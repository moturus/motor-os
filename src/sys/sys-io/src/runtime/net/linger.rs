//! Bounds detached closing TCP sockets (pre-TIME-WAIT and TIME-WAIT).
//!
//! Live-server closes free the client's IPC subchannel immediately while
//! `sys-io` retains the TCP socket through FIN-WAIT / CLOSING / LAST-ACK and
//! TIME-WAIT. Pre-allocated FIFO queues bound both sets with zero runtime heap
//! allocations under memory pressure.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::num::NonZeroUsize;

/// 256 detached pre-TIME-WAIT sockets at ~144 KiB of default rings (16 KiB RX
/// floor + 128 KiB TX) is ~36 MiB. Guests below 256 MiB of RAM get a quarter
/// (64 sockets, see [`super::config::ram_scaled`]).
pub(crate) const DEFAULT_MAX_FIN_WAIT: NonZeroUsize = NonZeroUsize::new(256).unwrap();

/// 512 detached TIME-WAIT sockets (1-byte rings, fixed 10 s lifetime). Guests
/// below 256 MiB of RAM get a quarter (128 sockets).
pub(crate) const DEFAULT_MAX_TIME_WAIT: NonZeroUsize = NonZeroUsize::new(512).unwrap();

/// Per-pass pressure eviction caps: TIME-WAIT entries drop silently first;
/// once none remain, pre-TIME-WAIT entries abort synchronously in small batches.
pub(super) const LOW_MEMORY_TIME_WAIT_BATCH: usize = 64;
pub(super) const LOW_MEMORY_FIN_WAIT_BATCH: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LingerPhase {
    FinWait,
    TimeWait,
}

struct LingerBudgetInner {
    fin_wait: VecDeque<u64>,
    time_wait: VecDeque<u64>,
}

impl LingerBudgetInner {
    fn queue_mut(&mut self, phase: LingerPhase) -> &mut VecDeque<u64> {
        match phase {
            LingerPhase::FinWait => &mut self.fin_wait,
            LingerPhase::TimeWait => &mut self.time_wait,
        }
    }
}

pub(crate) struct LingerBudget {
    max_fin_wait: usize,
    max_time_wait: usize,
    inner: RefCell<LingerBudgetInner>,
}

impl LingerBudget {
    pub(crate) fn new(max_fin_wait: NonZeroUsize, max_time_wait: NonZeroUsize) -> Self {
        Self {
            max_fin_wait: max_fin_wait.get(),
            max_time_wait: max_time_wait.get(),
            inner: RefCell::new(LingerBudgetInner {
                fin_wait: VecDeque::with_capacity(max_fin_wait.get()),
                time_wait: VecDeque::with_capacity(max_time_wait.get()),
            }),
        }
    }

    fn limit(&self, phase: LingerPhase) -> usize {
        match phase {
            LingerPhase::FinWait => self.max_fin_wait,
            LingerPhase::TimeWait => self.max_time_wait,
        }
    }

    /// Track a newly detached closing socket and return the oldest socket in
    /// that phase to evict if its cap was reached. Pops before pushing so the
    /// pre-allocated `VecDeque` never reallocates at runtime.
    #[must_use]
    pub(super) fn enter(&self, socket_id: u64, phase: LingerPhase) -> Option<u64> {
        let mut inner = self.inner.borrow_mut();
        debug_assert!(
            !inner.fin_wait.contains(&socket_id) && !inner.time_wait.contains(&socket_id),
            "socket 0x{socket_id:x} entered LingerBudget twice"
        );
        let limit = self.limit(phase);
        let q = inner.queue_mut(phase);
        let cap = q.capacity();
        let evicted = (q.len() == limit).then(|| q.pop_front().unwrap());
        q.push_back(socket_id);
        debug_assert_eq!(q.capacity(), cap);
        evicted
    }

    /// Move a tracked pre-TIME-WAIT socket to TIME-WAIT (ordered by TIME-WAIT
    /// entry), returning the oldest TIME-WAIT socket to evict if full.
    /// Already-evicted or untracked sockets are ignored so a racing task can
    /// never re-insert them.
    #[must_use]
    pub(super) fn promote_to_time_wait(&self, socket_id: u64) -> Option<u64> {
        let mut inner = self.inner.borrow_mut();
        let pos = inner.fin_wait.iter().position(|&id| id == socket_id)?;
        inner.fin_wait.remove(pos);
        let cap = inner.time_wait.capacity();
        let evicted = (inner.time_wait.len() == self.max_time_wait)
            .then(|| inner.time_wait.pop_front().unwrap());
        inner.time_wait.push_back(socket_id);
        debug_assert_eq!(inner.time_wait.capacity(), cap);
        evicted
    }

    /// Remove `socket_id` if tracked. Idempotent for evicted/dropped sockets.
    pub(super) fn remove(&self, socket_id: u64) -> bool {
        let inner = &mut *self.inner.borrow_mut();
        for q in [&mut inner.time_wait, &mut inner.fin_wait] {
            if let Some(pos) = q.iter().position(|&id| id == socket_id) {
                q.remove(pos);
                return true;
            }
        }
        false
    }

    /// Pop the oldest tracked socket in `phase`, if any.
    #[must_use]
    pub(super) fn pop_oldest(&self, phase: LingerPhase) -> Option<u64> {
        self.inner.borrow_mut().queue_mut(phase).pop_front()
    }
}
