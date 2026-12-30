//! The vDSO-owned channel pool, multiplexed onto [`crate::io_runtime`].
//!
//! Every vDSO stream, UDP socket, and listener lives on a pool-owned channel
//! driven as an async task on the process-wide `rt::io_runtime` thread rather
//! than spawning an OS thread per 4 sockets.
//!
//! The miss path coalesces provisioning: an unsatisfied `reserve` parks as a
//! pool waiter, one channel is started per `IO_SUBCHANNELS` of parked demand,
//! and a published channel satisfies up to its whole capacity of waiters
//! before another is started. Waiters are cancellation-aware: a dropped
//! `reserve` future removes its queue entry so cancelled demand starts no new
//! channel.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use moto_rt::mutex::Mutex;
use moto_sdk::io::net::NetClient;
use moto_sdk::io::net::{Reservation, ReserveError};

const IO_SUBCHANNELS: usize = moto_sdk::sys_io::api_net::IO_SUBCHANNELS as usize;

type WaiterTx = moto_sdk::async_runtime::oneshot::Sender<Result<Reservation, moto_rt::Error>>;

struct Waiter {
    id: u64,
    tx: WaiterTx,
}

/// Removes its waiter from the queue when a `reserve` future is dropped before
/// delivery. Disarmed after `rx.await` completes so delivered waiters skip the
/// pool lock; cancelled waiters already popped from the FIFO queue skip the
/// lookup via the front ID check.
struct WaiterGuard {
    pool: Option<&'static NetPool>,
    id: u64,
}

impl WaiterGuard {
    fn disarm(&mut self) {
        self.pool = None;
    }
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        let Some(pool) = self.pool else {
            return;
        };
        let mut inner = pool.inner.lock();
        if inner.waiters.front().is_some_and(|w| w.id <= self.id)
            && let Ok(idx) = inner.waiters.binary_search_by_key(&self.id, |w| w.id)
        {
            inner.waiters.remove(idx);
        }
    }
}

/// The process-wide pool. Design 6.1: it stores `NetClient`s and chooses
/// one by `try_reserve`; per-channel accounting (the subchannel bitmap,
/// full or not, teardown on the last release) stays behind that call in
/// `moto-io`.
pub static NET_POOL: NetPool = NetPool {
    inner: Mutex::new(PoolInner {
        clients: Vec::new(),
        next_client_idx: 0,
        waiters: VecDeque::new(),
        next_waiter_id: 0,
        provisions_in_flight: 0,
    }),
};

pub struct NetPool {
    inner: Mutex<PoolInner>,
}

struct PoolInner {
    clients: Vec<Arc<NetClient>>,
    /// Rotating start index in `clients`. Stays on the last-hit or freshly
    /// published partially-filled channel to pack remaining free slots first.
    next_client_idx: usize,
    /// Parked `reserve` callers, oldest first. Every waiter is covered by
    /// in-flight supply: `reserve` starts a channel whenever demand
    /// exceeds `provisions_in_flight * IO_SUBCHANNELS`, and a channel's
    /// publication consumes at least as much demand as the supply it
    /// retires, so no waiter is ever parked without a channel on the way.
    /// Cancellation only shrinks the queue, which only slackens that.
    waiters: VecDeque<Waiter>,
    next_waiter_id: u64,
    provisions_in_flight: usize,
}

impl PoolInner {
    /// Deliver `err` to every parked waiter. Failure policy (design 6.1
    /// step 6): one failed provision fails all current waiters, including
    /// any covered by other in-flight provisions -- sys-io is one process,
    /// so a connect that failed for one channel is failing for all of
    /// them, and over-failing keeps the accounting trivially hole-free (a
    /// later successful publish that finds no waiters shuts itself down).
    fn fail_waiters(&mut self, err: moto_rt::Error) {
        while let Some(waiter) = self.waiters.pop_front() {
            let _ = waiter.tx.send(Err(err));
        }
    }
}

fn try_reserve(client: &NetClient) -> Result<Option<Reservation>, moto_rt::Error> {
    match client.try_reserve() {
        Ok(reservation) => Ok(Some(reservation)),
        Err(ReserveError::AtCapacity | ReserveError::ShuttingDown) => Ok(None),
        Err(ReserveError::OutOfMemory) => Err(moto_rt::Error::OutOfMemory),
    }
}

impl NetPool {
    /// Reserve one socket slot, parking until a channel has room.
    /// Synchronous POSIX entry points bridge via
    /// `block_on_sync(NET_POOL.reserve())`; sys-io connect retries sleep on
    /// `rt::io_runtime`, never on that bridge.
    pub async fn reserve(&'static self) -> Result<Reservation, moto_rt::Error> {
        let (rx, need_spawn, id) = {
            let mut inner = self.inner.lock();
            let mut out_of_memory = false;
            let len = inner.clients.len();
            debug_assert!(inner.next_client_idx == 0 || inner.next_client_idx < len);
            let start = if inner.next_client_idx < len {
                inner.next_client_idx
            } else {
                0
            };
            for idx in (start..len).chain(0..start) {
                match try_reserve(&inner.clients[idx]) {
                    Ok(Some(reservation)) => {
                        inner.next_client_idx = idx;
                        return Ok(reservation);
                    }
                    Ok(None) => {}
                    Err(_) => out_of_memory = true,
                }
            }
            if out_of_memory {
                return Err(moto_rt::Error::OutOfMemory);
            }

            inner
                .waiters
                .try_reserve(1)
                .map_err(|_| moto_rt::Error::OutOfMemory)?;
            let (tx, rx) = moto_sdk::async_runtime::oneshot();
            let id = inner.next_waiter_id;
            inner.next_waiter_id += 1;
            inner.waiters.push_back(Waiter { id, tx });
            let supply = inner.provisions_in_flight * IO_SUBCHANNELS;
            let need_spawn = inner.waiters.len() > supply;
            if need_spawn {
                inner.provisions_in_flight += 1;
            }
            (rx, need_spawn, id)
        };
        let mut guard = WaiterGuard {
            pool: Some(self),
            id,
        };

        // Spawn onto `rt::io_runtime` outside the pool lock (re-entrant when
        // called from an `io_runtime` resident such as `AcceptPump`).
        if need_spawn {
            crate::io_runtime::spawn(move || run_channel(self));
        }

        let res = rx
            .await
            .expect("the pool dropped a parked reservation waiter");
        guard.disarm();
        res
    }

    fn remove(&self, client: &Arc<NetClient>) {
        let mut inner = self.inner.lock();
        let pos = inner.clients.iter().position(|c| Arc::ptr_eq(c, client));
        debug_assert!(pos.is_some());
        if let Some(pos) = pos {
            inner.clients.remove(pos);
            if pos < inner.next_client_idx {
                inner.next_client_idx -= 1;
            } else if inner.next_client_idx >= inner.clients.len() {
                inner.next_client_idx = 0;
            }
        }
    }
}

/// One pool channel's full vDSO lifecycle on `rt::io_runtime`: connect,
/// satisfy waiters, publish, drive, and unpublish on exit.
async fn run_channel(pool: &'static NetPool) {
    let (client, driver) = match moto_sdk::io::net::connect().await {
        Ok(pair) => pair,
        Err(err) => {
            let mut inner = pool.inner.lock();
            inner.provisions_in_flight -= 1;
            inner.fail_waiters(err);
            return;
        }
    };

    let client = match Arc::try_new(client) {
        Ok(client) => client,
        Err(_) => {
            let mut inner = pool.inner.lock();
            inner.provisions_in_flight -= 1;
            inner.fail_waiters(moto_rt::Error::OutOfMemory);
            return;
        }
    };
    let mut deliveries: [Option<(WaiterTx, Reservation)>; IO_SUBCHANNELS] =
        [const { None }; IO_SUBCHANNELS];
    {
        let mut inner = pool.inner.lock();
        inner.provisions_in_flight -= 1;

        if inner.waiters.is_empty() {
            return;
        }

        // Publication must not allocate after handing out reservations.
        if inner.clients.try_reserve(1).is_err() {
            inner.fail_waiters(moto_rt::Error::OutOfMemory);
            return;
        }

        // Reserve up to the channel's capacity of slots and publish `client`
        // before sending any oneshot: sibling reservations keep `client` open
        // even if an earlier waiter drops immediately, and the oneshot's
        // Release/Acquire edge synchronizes woken waiters with publication so
        // `WaiterGuard::drop` needs no pool lock after delivery.
        for slot in &mut deliveries {
            if inner.waiters.is_empty() {
                break;
            }
            let reservation = match try_reserve(&client) {
                Ok(Some(res)) => res,
                Ok(None) => unreachable!("fresh unpublished channel refused reservation"),
                Err(err) => {
                    inner.fail_waiters(err);
                    break;
                }
            };
            let waiter = inner.waiters.pop_front().unwrap();
            *slot = Some((waiter.tx, reservation));
        }

        if deliveries[0].is_none() {
            return;
        }
        let new_idx = inner.clients.len();
        inner.clients.push(client.clone());
        if deliveries[IO_SUBCHANNELS - 1].is_none() {
            inner.next_client_idx = new_idx;
        }
    }

    for (tx, reservation) in deliveries.into_iter().flatten() {
        let _ = tx.send(Ok(reservation));
    }

    driver.run().await;
    pool.remove(&client);
}
