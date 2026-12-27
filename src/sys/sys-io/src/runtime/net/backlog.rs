//! How large a listening-socket pool may grow under demand.
//!
//! A listener pre-creates `DEFAULT_NUM_LISTENING_SOCKETS` sockets per address it
//! binds, and a socket that takes a SYN is replaced one for one. Between the
//! netstack taking a SYN and the executor running that replacement lies a whole
//! `poll()`, so a burst arriving together can only ever be as deep as the pool.
//! Measured against the default pool of 4, half of sixteen simultaneous connects
//! found no socket in `Listen`; each of them was reset, and an RST is terminal
//! for the peer. Such a request is now dropped instead, so the peer retransmits
//! into whatever the pool has grown to by then -- a port nothing listens on
//! keeps its reset.
//!
//! Sizing the pool for bursts up front is what costs: the floor rings are
//! committed when the socket is created, so a pool of 32 is 1 MiB standing
//! idle on a listener that never sees a second connection. Instead the pool starts at what
//! the client asked for and doubles whenever a burst drains it, up to a cap --
//! demand pays for the memory, and only the first burst of a given depth is
//! refused.
//!
//! Growth is bounded twice. Per pool, so one listener cannot commit more than it
//! could have requested at bind; and globally over the *extra* sockets growth
//! added, so many listeners cannot each grow to their own cap. The base pools
//! are never charged against the global bound: a bind must not fail because
//! somebody else's listener grew.
//!
//! Growth is also returned. A sweep every [`SWEEP_INTERVAL`] takes back the
//! sockets that sat in `Listen` through a whole window, down to what the client
//! asked for at bind, so one burst -- or a scan of a few dozen ports -- does not
//! pin the memory for the listener's life. The sweep exists only while there is
//! growth to reclaim: the first growth arms it and the sweep that finds the
//! global bound empty again ends it, so a VM that never meets a burst never runs
//! a timer, and boot arms nothing.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::rc::Rc;
use std::time::Duration;

use super::stats::NetStats;

/// How long a socket must sit unused before a sweep may take it back. Two
/// windows pass between a burst and the return of what it added: the window the
/// burst is in saw the pool drained, so it returns nothing. Long enough that the
/// bursts of one page load keep the depth they paid for; short enough that the
/// memory does not outlast the traffic by much.
const SWEEP_INTERVAL: Duration = Duration::from_secs(5);

/// At 32 KiB of floor rings per listening socket, 4 MiB of growth across all
/// listeners. Guests below 256 MiB of RAM get a quarter (see
/// [`super::config::ram_scaled`]). `max_backlog_global` in
/// `/system/cfg/sys-net.toml` overrides it.
pub(crate) const DEFAULT_MAX_BACKLOG_GLOBAL: NonZeroUsize = NonZeroUsize::new(128).unwrap();

/// Growth stops where an explicit request would have been refused: this matches
/// `MAX_NUM_LISTENING_SOCKETS`, 1 MiB per address. Scaled like the global cap;
/// `max_backlog_per_listener` in `/system/cfg/sys-net.toml` overrides it.
pub(crate) const DEFAULT_MAX_BACKLOG_PER_LISTENER: NonZeroUsize = NonZeroUsize::new(32).unwrap();

/// A listener binds one pool per address, so the address is part of the key.
pub(super) type PoolKey = (u64, SocketAddr);

struct Pool {
    /// What the client asked for at bind. Never charged globally, and the floor
    /// a shrink may return to.
    base: usize,
    /// How many sockets replenishment currently aims to keep in `Listen`.
    target: usize,
    /// How many are in `Listen` right now.
    listening: usize,
    /// The smallest `listening` demand drove this pool to since the last sweep.
    /// Sockets that sat above it through the whole window are what a sweep
    /// returns: they were never needed.
    low_water: usize,
    /// Sockets a sweep dropped whose departures have not arrived yet. They
    /// reach [`BacklogBudget::left_listen`] like any other, and must be read as
    /// neither demand nor exhaustion -- a pool shrunk to what it uses would
    /// otherwise take its own reclamation for a burst and double straight back.
    reclaiming: usize,
}

/// Per-pool targets and the global bound on what growth added.
pub(crate) struct BacklogBudget {
    /// Growth beyond the base, summed over pools, stops here. The type excludes
    /// zero, which would be a config that reads as "no global room" -- every
    /// pool pinned to its base, which is the behavior this module exists to fix.
    max_global_extra: NonZeroUsize,
    max_per_pool: NonZeroUsize,

    extra: Cell<usize>,
    pools: RefCell<HashMap<PoolKey, Pool>>,

    /// Where [`Self::extra`] is published, so what the global bound holds is
    /// visible without a debug build.
    stats: Rc<NetStats>,

    /// Whether a sweep task is running. It is spawned by the growth that first
    /// makes `extra` nonzero and ends when a sweep leaves it zero again.
    sweeping: Cell<bool>,
}

impl BacklogBudget {
    pub(crate) fn new(
        stats: Rc<NetStats>,
        max_global_extra: NonZeroUsize,
        max_per_pool: NonZeroUsize,
    ) -> Self {
        Self {
            max_global_extra,
            max_per_pool,
            extra: Cell::new(0),
            pools: RefCell::new(HashMap::new()),
            stats,
            sweeping: Cell::new(false),
        }
    }

    fn set_extra(&self, extra: usize) {
        self.extra.set(extra);
        self.stats.tcp_backlog_extra.set(extra as u64);
    }

    /// Register a pool at bind, with the size the client asked for.
    pub(super) fn open(&self, key: PoolKey, base: usize) {
        self.pools.borrow_mut().insert(
            key,
            Pool {
                base,
                target: base,
                listening: 0,
                low_water: 0,
                reclaiming: 0,
            },
        );
    }

    pub(super) fn try_open(&self, key: PoolKey, base: usize) -> std::io::Result<()> {
        self.pools
            .borrow_mut()
            .try_reserve(1)
            .map_err(|_| std::io::ErrorKind::OutOfMemory)?;
        self.open(key, base);
        Ok(())
    }

    /// Drop a pool and return what it held globally. Called once the listener
    /// can no longer replenish, or its growth is charged for the process's life.
    pub(super) fn close(&self, key: PoolKey) {
        if let Some(pool) = self.pools.borrow_mut().remove(&key) {
            self.set_extra(self.extra.get().saturating_sub(pool.target - pool.base));
        }
    }

    /// A socket of `key` entered `Listen`.
    pub(super) fn entered_listen(&self, key: PoolKey) {
        if let Some(pool) = self.pools.borrow_mut().get_mut(&key) {
            pool.listening += 1;
        }
    }

    /// A socket of `key` left `Listen`, having taken a SYN or died trying.
    ///
    /// A pool that hits zero doubles: emptying is the last warning before a
    /// request is refused, and growing now costs a connection less than
    /// growing after. Exhaustion rather than a rate is the trigger, so a pool
    /// that never empties never grows, however busy -- but it is only half the
    /// signal, and [`Self::refused`] is the other half.
    pub(super) fn left_listen(&self, key: PoolKey) {
        let mut pools = self.pools.borrow_mut();
        let Some(pool) = pools.get_mut(&key) else {
            return;
        };
        pool.listening = pool.listening.saturating_sub(1);

        // A socket a sweep dropped, leaving the way one that took a SYN does.
        // It is this pool's own reclamation: neither demand for the window's
        // low-water mark nor evidence that the pool was too shallow.
        if pool.reclaiming > 0 {
            pool.reclaiming -= 1;
            return;
        }

        pool.low_water = pool.low_water.min(pool.listening);
        if pool.listening == 0 {
            self.grow(pool);
        }
    }

    /// A connection request for `addr` found no socket in `Listen`.
    ///
    /// This is the exhaustion [`Self::left_listen`] can miss, and the reason it
    /// cannot be the only trigger: the netstack hands out and refuses SYNs
    /// inside one poll, while the departures it caused are counted afterwards,
    /// interleaved with the replenishment each one spawns. A pool that was
    /// empty for the netstack can therefore never read zero here. A refused
    /// request is the unambiguous evidence, and it also says the pool used
    /// everything it had, so the window's low-water mark goes with it.
    pub(super) fn refused(&self, addr: SocketAddr) {
        let mut pools = self.pools.borrow_mut();
        let Some((_, pool)) = pools
            .iter_mut()
            .find(|((_, pool_addr), _)| *pool_addr == addr)
        else {
            // The netstack reports only endpoints a listener owns, so this is
            // the listener going away between that poll and this: there is no
            // pool left to deepen.
            return;
        };
        pool.low_water = 0;
        self.grow(pool);
    }

    /// Double a pool that demand has outrun, within both bounds.
    fn grow(&self, pool: &mut Pool) {
        // A client may bind a pool deeper than the configured growth cap, so the
        // cap is a ceiling on growth, never a reason to aim below the base.
        let room = self.max_global_extra.get().saturating_sub(self.extra.get());
        let target = pool
            .target
            .saturating_mul(2)
            .min(self.max_per_pool.get().max(pool.base))
            .min(pool.target + room);
        self.set_extra(self.extra.get() + (target - pool.target));
        pool.target = target;
    }

    /// Whether the caller must start a sweep task: there is growth to return
    /// and nothing is returning it. Claims the task, so two callers racing
    /// cannot both start one.
    pub(super) fn needs_sweeper(&self) -> bool {
        if self.extra.get() == 0 || self.sweeping.get() {
            return false;
        }
        self.sweeping.set(true);
        true
    }

    /// Take back the growth no burst used in the last window.
    ///
    /// Returns how many sockets each pool must drop, and whether any growth is
    /// left to sweep. Lowering the target alone frees the global bound at once
    /// and stops replacement, so a busy pool's surplus drains as connections
    /// arrive -- but a pool that grew and then went quiet holds its sockets
    /// until something takes them, and that pool is why this exists.
    pub(super) fn sweep(&self) -> (Vec<(PoolKey, usize)>, bool) {
        let mut drops = Vec::new();
        let mut extra = self.extra.get();

        for (key, pool) in self.pools.borrow_mut().iter_mut() {
            // Down to what was actually used, never below what was asked for,
            // and never more sockets than are there to drop.
            let unused = pool
                .low_water
                .min(pool.target - pool.base)
                .min(pool.listening);
            pool.target -= unused;
            pool.low_water = pool.listening - unused;
            extra = extra.saturating_sub(unused);
            if unused > 0 {
                pool.reclaiming += unused;
                drops.push((*key, unused));
            }
        }

        self.set_extra(extra);
        self.sweeping.set(extra > 0);
        (drops, extra > 0)
    }

    /// How many sockets replenishment should create for `key` right now.
    ///
    /// Replenishment is driven by departures, and every departure asks: the
    /// first to run covers the whole deficit and the rest find none, so a burst
    /// costs one refill rather than one per socket.
    pub(super) fn deficit(&self, key: PoolKey) -> usize {
        self.pools
            .borrow()
            .get(&key)
            .map_or(0, |pool| pool.target.saturating_sub(pool.listening))
    }
}

/// Return unused growth every [`SWEEP_INTERVAL`] until there is none left.
///
/// Started by the growth that first charges the global bound (see
/// [`BacklogBudget::left_listen`]), so an idle VM arms no timer.
pub(super) fn spawn_sweeper(runtime: super::NetRuntime) {
    moto_sdk::async_runtime::LocalRuntime::spawn(async move {
        loop {
            moto_sdk::async_runtime::sleep(SWEEP_INTERVAL).await;
            let (drops, more) = runtime.backlog.sweep();
            for (key, count) in drops {
                super::tcp_listener::TcpListener::shrink_pool(&runtime, key, count);
            }
            if !more {
                return;
            }
        }
    });
}
