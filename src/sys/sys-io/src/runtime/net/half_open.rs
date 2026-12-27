//! How many listening sockets may sit in SYN-RECEIVED at once.
//!
//! A listening socket that has taken a peer's SYN holds its 16 KiB floor
//! receive and transmit rings until the handshake finishes or the 15-second
//! timeout fires, and sys-io refills the listening pool as soon as a socket
//! leaves `Listen`. Unbounded, that is `SYN_rate * 15 s * 32 KiB` of memory
//! that unanswered SYNs command.
//!
//! What is capped is replenishment, not the SYN: by the time sys-io observes
//! `SynReceived` the netstack has already taken the segment. At the cap the
//! pool stops being refilled, so it drains. Half-open sockets are therefore
//! bounded by the cap plus whatever was still listening when the cap was
//! reached, not by the cap alone.
//!
//! The cap is also the seam SYN cookies engage on (2026-08-15): hitting it
//! puts the endpoint in cookie mode, so the SYNs the drained pool cannot
//! take are answered statelessly instead of dropped, and a fresh listening
//! socket -- the pool refilling once a slot frees -- disengages it. See the
//! engage/disengage calls in `socket/tcp.rs` and the netstack's
//! `iface/interface/syn_cookies.rs`.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::num::NonZeroUsize;

/// At 32 KiB of floor rings per half-open socket, 4 MiB. Guests below 256 MiB
/// of RAM get a quarter (see [`super::config::ram_scaled`]).
/// `max_half_open_global` in `/system/cfg/sys-net.toml` overrides it.
pub(super) const DEFAULT_MAX_HALF_OPEN_GLOBAL: NonZeroUsize = NonZeroUsize::new(128).unwrap();

/// One listener cannot hold more sockets half-open than it may keep listening:
/// this matches `MAX_NUM_LISTENING_SOCKETS`, 1 MiB. Scaled like the global cap;
/// `max_half_open_per_listener` in `/system/cfg/sys-net.toml` overrides it.
pub(super) const DEFAULT_MAX_HALF_OPEN_PER_LISTENER: NonZeroUsize = NonZeroUsize::new(32).unwrap();

/// What a deferred listening-pool replenishment needs to resume: the oneshot
/// the replacement task is parked on (see `socket/tcp.rs`).
pub(super) type DeferredReplenishment = (usize, moto_sdk::async_runtime::oneshot::Sender<()>);

/// Half-open slots in use, and the replenishments the cap is holding back.
pub(crate) struct HalfOpenBudget {
    /// Half-open sockets at which the listening pool stops being refilled.
    /// The type excludes zero, which would leave [`Self::release`] unable to
    /// ever resume a deferred replenishment: the pool would stay closed.
    max_global: NonZeroUsize,
    max_per_listener: NonZeroUsize,

    global: Cell<usize>,

    /// Per-listener counts. An entry is dropped when it reaches zero, so this
    /// cannot grow across a long-lived process as listener ids advance.
    per_listener: RefCell<HashMap<u64, usize>>,

    /// Replenishments held back at the cap, oldest first.
    deferred: RefCell<VecDeque<(u64, DeferredReplenishment)>>,
}

impl HalfOpenBudget {
    /// Build a budget with the configured caps. There is deliberately no
    /// `Default`: the caps come from `/system/cfg/sys-net.toml`, and a
    /// zero-argument constructor is how one silently starts ignoring it.
    pub(crate) fn new(max_global: NonZeroUsize, max_per_listener: NonZeroUsize) -> Self {
        Self {
            max_global,
            max_per_listener,
            global: Cell::new(0),
            per_listener: RefCell::new(HashMap::new()),
            deferred: RefCell::new(VecDeque::new()),
        }
    }

    /// Count one socket of `listener_id` into the budget.
    ///
    /// Returns whether the listening pool may be refilled right away. `false`
    /// means a cap is reached and the caller must hand its replenishment to
    /// [`Self::defer`], which resumes it once a slot frees.
    pub(super) fn admit(&self, listener_id: u64) -> bool {
        let global = self.global.get() + 1;
        self.global.set(global);

        let mut per_listener = self.per_listener.borrow_mut();
        let count = per_listener.entry(listener_id).or_insert(0);
        *count += 1;

        global < self.max_global.get() && *count < self.max_per_listener.get()
    }

    /// Park a replenishment that [`Self::admit`] refused to let through.
    pub(super) fn defer(&self, listener_id: u64, replenish: DeferredReplenishment) {
        self.deferred
            .borrow_mut()
            .push_back((listener_id, replenish));
    }

    /// Withdraw obsolete replenishments without changing active handshake counts.
    pub(super) fn discard_deferred(&self, mut discard: impl FnMut(&DeferredReplenishment) -> bool) {
        self.deferred
            .borrow_mut()
            .retain(|(_, value)| !discard(value));
    }

    /// Give back one slot, and return a replenishment to resume if the cap was
    /// holding one back. The caller resumes it, so no borrow of this struct is
    /// live while a parked task is woken.
    #[must_use]
    pub(super) fn release(&self, listener_id: u64) -> Option<DeferredReplenishment> {
        self.global.set(self.global.get().saturating_sub(1));

        let mut per_listener = self.per_listener.borrow_mut();
        if let Some(count) = per_listener.get_mut(&listener_id) {
            *count -= 1;
            if *count == 0 {
                per_listener.remove(&listener_id);
            }
        }

        if self.global.get() >= self.max_global.get() {
            return None;
        }

        // Oldest first, but skip listeners still at their own cap: a busy
        // listener must not hold the queue closed against the others.
        let max_per_listener = self.max_per_listener.get();
        let mut deferred = self.deferred.borrow_mut();
        let position = deferred
            .iter()
            .position(|(id, _)| per_listener.get(id).copied().unwrap_or(0) < max_per_listener)?;
        deferred.remove(position).map(|(_, replenish)| replenish)
    }
}
