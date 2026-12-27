//! Bounds detached pre-`TIME-WAIT` closing TCP sockets.
//!
//! `TIME-WAIT` wire handling and its 512/128 per-interface FIFO bound live
//! directly inside `moto_netstack::iface::Interface::time_wait`. This queue
//! bounds only pre-`TIME-WAIT` (`FIN-WAIT` / `CLOSING` / `LAST-ACK`) detached
//! sockets with zero runtime heap allocations under memory pressure.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::num::NonZeroUsize;

/// 256 detached pre-TIME-WAIT sockets at ~144 KiB of default rings (16 KiB RX
/// floor + 128 KiB TX) is ~36 MiB. Guests below 256 MiB of RAM get a quarter
/// (64 sockets, see [`super::config::ram_scaled`]).
pub(crate) const DEFAULT_MAX_FIN_WAIT: NonZeroUsize = NonZeroUsize::new(256).unwrap();

/// 512 per-interface `TIME-WAIT` entries in `moto-netstack` (fixed 10 s
/// lifetime). Guests below 256 MiB of RAM get a quarter (128 entries).
pub(crate) const DEFAULT_MAX_TIME_WAIT: NonZeroUsize =
    NonZeroUsize::new(moto_netstack::config::DEFAULT_TIME_WAIT_CAPACITY).unwrap();

/// Per-pass pressure eviction cap for pre-`TIME-WAIT` detached sockets.
pub(super) const LOW_MEMORY_FIN_WAIT_BATCH: usize = 16;

pub(crate) struct LingerBudget {
    max_fin_wait: usize,
    fin_wait: RefCell<VecDeque<u64>>,
}

impl LingerBudget {
    pub(crate) fn new(max_fin_wait: NonZeroUsize) -> Self {
        Self {
            max_fin_wait: max_fin_wait.get(),
            fin_wait: RefCell::new(VecDeque::with_capacity(max_fin_wait.get())),
        }
    }

    /// Track a newly detached pre-`TIME-WAIT` closing socket and return the
    /// oldest socket to evict if the cap was reached. Pops before pushing so
    /// the pre-allocated `VecDeque` never reallocates at runtime.
    #[must_use]
    pub(super) fn enter(&self, socket_id: u64) -> Option<u64> {
        let mut q = self.fin_wait.borrow_mut();
        debug_assert!(
            !q.contains(&socket_id),
            "socket 0x{socket_id:x} entered LingerBudget twice"
        );
        let cap = q.capacity();
        let evicted = (q.len() == self.max_fin_wait).then(|| q.pop_front().unwrap());
        q.push_back(socket_id);
        debug_assert_eq!(q.capacity(), cap);
        evicted
    }

    /// Remove `socket_id` if tracked. Idempotent for evicted/dropped sockets.
    pub(super) fn remove(&self, socket_id: u64) -> bool {
        let mut q = self.fin_wait.borrow_mut();
        if let Some(pos) = q.iter().position(|&id| id == socket_id) {
            q.remove(pos);
            return true;
        }
        false
    }

    /// Pop the oldest tracked socket, if any.
    #[must_use]
    pub(super) fn pop_oldest(&self) -> Option<u64> {
        self.fin_wait.borrow_mut().pop_front()
    }
}
