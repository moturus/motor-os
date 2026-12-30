//! Bounds established passive sockets in `sys-io` prior to an IPC `accept` claim.
//!
//! Together with `ListenTable`'s half-open `SynRequest` caps, `max_backlog_global`
//! and `max_backlog_per_listener` bound server-side queues before `TcpListenerAccept`
//! matches a request. Matched sockets prefetched into the client-side `moto-sdk` /
//! `rt.vdso` ready queue leave `CompletedBacklog` (bounded by the listener's posted
//! accept slots) and likewise keep `16 KiB` RX / `0 B` TX floor rings until
//! application `accept()` (`TcpStreamRxAck`) or first `tcp_tx`.

use super::stats::NetStats;
use std::{cell::Cell, collections::VecDeque, net::SocketAddr, num::NonZeroUsize, rc::Rc};

pub(crate) type PendingSocket = (u64, SocketAddr);

/// 128 sockets at 16 KiB RX / 0 B TX floor rings: 2 MiB globally. Guests
/// below 256 MiB of RAM get a quarter (see [`super::config::ram_scaled`]).
pub(crate) const DEFAULT_MAX_GLOBAL: NonZeroUsize = NonZeroUsize::new(128).unwrap();
/// 32 floor-ring sockets per listener: 512 KiB (quartered below 256 MiB RAM).
pub(crate) const DEFAULT_MAX_PER_LISTENER: NonZeroUsize = NonZeroUsize::new(32).unwrap();

pub(crate) struct CompletedBacklog {
    stats: Rc<NetStats>,
    max_global: usize,
    max_per_listener: usize,
    global: Cell<usize>,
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
        }
    }

    /// Reserve queue space for one completed connection and charge the global
    /// count, or count an overflow refusal when either cap is full.
    pub(crate) fn try_admit(&self, queue: &mut VecDeque<PendingSocket>) -> bool {
        if self.global.get() >= self.max_global || queue.len() >= self.max_per_listener {
            self.stats
                .tcp_accept_overflow
                .set(self.stats.tcp_accept_overflow.get() + 1);
            return false;
        }
        if queue.try_reserve(1).is_err() {
            return false;
        }

        let global = self.global.get() + 1;
        self.global.set(global);
        self.stats.tcp_accept_backlog.set(global as u64);
        true
    }

    pub(crate) fn release(&self, count: usize) {
        if count == 0 {
            return;
        }
        let global = self.global.get().checked_sub(count).unwrap();
        self.global.set(global);
        self.stats.tcp_accept_backlog.set(global as u64);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.global.get() == 0
    }

    pub(crate) fn remaining_global(&self) -> usize {
        self.max_global.saturating_sub(self.global.get())
    }

    pub(crate) fn remaining_for_listener(&self, listener_queued: usize) -> usize {
        self.max_per_listener.saturating_sub(listener_queued)
    }
}
