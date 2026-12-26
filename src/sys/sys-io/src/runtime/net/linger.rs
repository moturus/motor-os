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
pub(super) const DEFAULT_MAX_FIN_WAIT: NonZeroUsize = NonZeroUsize::new(256).unwrap();

/// 512 detached TIME-WAIT sockets (1-byte rings, fixed 10 s lifetime). Guests
/// below 256 MiB of RAM get a quarter (128 sockets).
pub(super) const DEFAULT_MAX_TIME_WAIT: NonZeroUsize = NonZeroUsize::new(512).unwrap();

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

pub(super) struct LingerBudget {
    max_fin_wait: usize,
    max_time_wait: usize,
    inner: RefCell<LingerBudgetInner>,
}

impl LingerBudget {
    pub(super) fn new(max_fin_wait: NonZeroUsize, max_time_wait: NonZeroUsize) -> Self {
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

    #[cfg(debug_assertions)]
    pub(super) fn counts(&self) -> (usize, usize) {
        let inner = self.inner.borrow();
        (inner.fin_wait.len(), inner.time_wait.len())
    }
}

#[cfg(debug_assertions)]
pub(crate) mod self_test {
    use super::*;
    use crate::self_test::{SelfTest, st_assert, st_assert_eq};

    pub(crate) const TESTS: &[SelfTest] = &[
        (
            "net::linger::caps_fin_wait_and_time_wait_fifo",
            caps_fin_wait_and_time_wait_fifo,
        ),
        (
            "net::linger::promote_to_time_wait_reorders_and_ignores_evicted",
            promote_to_time_wait_reorders_and_ignores_evicted,
        ),
    ];

    fn budget(fin_wait: usize, time_wait: usize) -> LingerBudget {
        LingerBudget::new(
            NonZeroUsize::new(fin_wait).unwrap(),
            NonZeroUsize::new(time_wait).unwrap(),
        )
    }

    fn caps_fin_wait_and_time_wait_fifo() -> Result<(), String> {
        let b = budget(2, 3);
        st_assert_eq!(b.enter(10, LingerPhase::FinWait), None);
        st_assert_eq!(b.enter(11, LingerPhase::FinWait), None);
        st_assert_eq!(b.enter(12, LingerPhase::FinWait), Some(10));
        st_assert_eq!(b.counts(), (2, 0));

        st_assert_eq!(b.enter(20, LingerPhase::TimeWait), None);
        st_assert_eq!(b.enter(21, LingerPhase::TimeWait), None);
        st_assert_eq!(b.enter(22, LingerPhase::TimeWait), None);
        st_assert_eq!(b.enter(23, LingerPhase::TimeWait), Some(20));
        st_assert_eq!(b.counts(), (2, 3));

        st_assert!(!b.remove(10));
        st_assert!(b.remove(11));
        st_assert_eq!(b.counts(), (1, 3));
        st_assert_eq!(b.enter(13, LingerPhase::FinWait), None);
        st_assert_eq!(b.pop_oldest(LingerPhase::TimeWait), Some(21));
        st_assert_eq!(b.pop_oldest(LingerPhase::FinWait), Some(12));
        st_assert_eq!(b.counts(), (1, 2));
        Ok(())
    }

    fn promote_to_time_wait_reorders_and_ignores_evicted() -> Result<(), String> {
        let b = budget(2, 2);
        st_assert_eq!(b.enter(1, LingerPhase::FinWait), None);
        st_assert_eq!(b.enter(2, LingerPhase::FinWait), None);
        st_assert_eq!(b.enter(3, LingerPhase::FinWait), Some(1));
        st_assert_eq!(b.promote_to_time_wait(1), None);
        st_assert_eq!(b.counts(), (2, 0));

        st_assert_eq!(b.promote_to_time_wait(3), None);
        st_assert_eq!(b.promote_to_time_wait(2), None);
        st_assert_eq!(b.counts(), (0, 2));
        st_assert_eq!(b.promote_to_time_wait(3), None);

        st_assert_eq!(b.enter(4, LingerPhase::TimeWait), Some(3));
        st_assert_eq!(b.counts(), (0, 2));
        Ok(())
    }
}
