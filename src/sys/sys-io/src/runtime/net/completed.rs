//! Bounds established sockets waiting for an application to accept them.

use super::stats::NetStats;
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    num::NonZeroUsize,
    rc::Rc,
};

/// 128 sockets at 256 KiB of default-sized rings: 32 MiB globally. Guests
/// below 256 MiB of RAM get a quarter (see [`super::config::ram_scaled`]).
pub(crate) const DEFAULT_MAX_GLOBAL: NonZeroUsize = NonZeroUsize::new(128).unwrap();
/// One listener may hold at most 8 MiB of default-sized completed sockets.
pub(crate) const DEFAULT_MAX_PER_LISTENER: NonZeroUsize = NonZeroUsize::new(32).unwrap();

pub(crate) struct CompletedBacklog {
    stats: Rc<NetStats>,
    max_global: usize,
    max_per_listener: usize,
    global: Cell<usize>,
    per_listener: RefCell<HashMap<u64, usize>>,
}

impl CompletedBacklog {
    pub(crate) fn new(
        stats: Rc<NetStats>,
        max_global: NonZeroUsize,
        max_per_listener: NonZeroUsize,
    ) -> Self {
        Self {
            stats,
            max_global: max_global.get(),
            max_per_listener: max_per_listener.get(),
            global: Cell::new(0),
            per_listener: RefCell::new(HashMap::new()),
        }
    }

    /// Reserve space for one completed connection, or count its refusal.
    pub(crate) fn try_admit(&self, listener_id: u64) -> bool {
        let per_listener = self
            .per_listener
            .borrow()
            .get(&listener_id)
            .copied()
            .unwrap_or(0);
        if self.global.get() >= self.max_global || per_listener >= self.max_per_listener {
            self.stats
                .tcp_accept_overflow
                .set(self.stats.tcp_accept_overflow.get() + 1);
            return false;
        }

        let global = self.global.get() + 1;
        self.global.set(global);
        self.stats.tcp_accept_backlog.set(global as u64);
        *self
            .per_listener
            .borrow_mut()
            .entry(listener_id)
            .or_insert(0) += 1;
        true
    }

    pub(crate) fn release(&self, listener_id: u64) {
        let global = self.global.get().checked_sub(1).unwrap();
        self.global.set(global);
        self.stats.tcp_accept_backlog.set(global as u64);

        let mut per_listener = self.per_listener.borrow_mut();
        let count = per_listener.get_mut(&listener_id).unwrap();
        *count -= 1;
        if *count == 0 {
            per_listener.remove(&listener_id);
        }
    }

    pub(crate) fn remaining_global(&self) -> usize {
        self.max_global.saturating_sub(self.global.get())
    }

    pub(crate) fn remaining_for_listener(&self, listener_id: u64) -> usize {
        let used = self
            .per_listener
            .borrow()
            .get(&listener_id)
            .copied()
            .unwrap_or(0);
        self.max_per_listener.saturating_sub(used)
    }
}
