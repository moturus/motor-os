//! Synchronous queue bounding detached pre-`TIME-WAIT` closing TCP sockets.
//!
//! `moto-netstack` owns the wire close handshake, ring shrinking, and
//! `orphan_deadline` auto-abort into `RstOutbox` (and `Interface::time_wait`
//! owns `TIME-WAIT`). This queue bounds how many pre-`TIME-WAIT` orphans
//! `sys-io` retains — both globally (`256` / `64` below 256 MiB RAM) and for
//! disconnected clients (`MAX_DEAD_CLIENT_ORPHANS = 8`) — with a pre-allocated
//! entry ring, a reusable batch scratch vector, and no per-socket linger tasks.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::num::NonZeroUsize;

use moto_sys::SysHandle;

/// 256 detached pre-TIME-WAIT sockets at ~144 KiB of default rings (16 KiB RX
/// floor + 128 KiB TX) is ~36 MiB. Guests below 256 MiB of RAM get a quarter
/// (64 sockets, see [`super::config::ram_scaled`]).
pub(crate) const DEFAULT_MAX_ORPHANS: NonZeroUsize = NonZeroUsize::new(256).unwrap();

/// 512 per-interface `TIME-WAIT` entries in `moto-netstack` (fixed 10 s
/// lifetime). Guests below 256 MiB of RAM get a quarter (128 entries).
pub(crate) const DEFAULT_MAX_TIME_WAIT: NonZeroUsize =
    NonZeroUsize::new(moto_netstack::config::DEFAULT_TIME_WAIT_CAPACITY).unwrap();

/// Per-pass pressure eviction cap for pre-`TIME-WAIT` detached sockets.
pub(super) const LOW_MEMORY_ORPHAN_BATCH: usize = 16;

/// Eight orphans from dead client channels retain bounded rings and ports;
/// excess dead-client closes reset synchronously instead of lingering.
pub(crate) const MAX_DEAD_CLIENT_ORPHANS: usize = 8;

#[derive(Clone, Copy, Debug)]
struct OrphanEntry {
    socket_id: u64,
    device_idx: usize,
    client_handle: SysHandle,
    dead_client: bool,
}

struct OrphanQueueInner {
    entries: VecDeque<OrphanEntry>,
    dead_client_count: usize,
}

pub(crate) struct OrphanQueue {
    max_orphans: usize,
    inner: RefCell<OrphanQueueInner>,
    scratch: RefCell<Vec<u64>>,
}

impl OrphanQueue {
    pub(crate) fn new(max_orphans: NonZeroUsize) -> Self {
        Self {
            max_orphans: max_orphans.get(),
            inner: RefCell::new(OrphanQueueInner {
                entries: VecDeque::with_capacity(max_orphans.get()),
                dead_client_count: 0,
            }),
            scratch: RefCell::new(Vec::new()),
        }
    }

    fn run_with_scratch(
        &self,
        collect: impl FnOnce(&mut OrphanQueueInner, &mut Vec<u64>),
        mut evict: impl FnMut(u64),
    ) {
        let mut batch = core::mem::take(&mut *self.scratch.borrow_mut());
        batch.clear();
        {
            let mut inner = self.inner.borrow_mut();
            collect(&mut inner, &mut batch);
        }
        for &socket_id in &batch {
            evict(socket_id);
        }
        batch.clear();
        let mut scratch = self.scratch.borrow_mut();
        if batch.capacity() > scratch.capacity() {
            *scratch = batch;
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.inner.borrow().entries.is_empty()
    }

    pub(crate) fn can_admit_dead_client(&self) -> bool {
        self.inner.borrow().dead_client_count < MAX_DEAD_CLIENT_ORPHANS
    }

    /// Track a newly detached pre-`TIME-WAIT` closing socket and return the
    /// oldest socket to evict synchronously if the cap was reached. Pops before
    /// pushing so the pre-allocated `VecDeque` never reallocates at runtime.
    #[must_use]
    pub(crate) fn enter(
        &self,
        socket_id: u64,
        device_idx: usize,
        client_handle: SysHandle,
        dead_client: bool,
    ) -> Option<u64> {
        let mut inner = self.inner.borrow_mut();
        debug_assert!(
            !inner.entries.iter().any(|e| e.socket_id == socket_id),
            "socket 0x{socket_id:x} entered OrphanQueue twice"
        );
        let cap = inner.entries.capacity();
        let evicted = if inner.entries.len() == self.max_orphans {
            let old = inner.entries.pop_front().unwrap();
            if old.dead_client {
                inner.dead_client_count -= 1;
            }
            Some(old.socket_id)
        } else {
            None
        };
        inner.entries.push_back(OrphanEntry {
            socket_id,
            device_idx,
            client_handle,
            dead_client,
        });
        if dead_client {
            inner.dead_client_count += 1;
        }
        debug_assert_eq!(inner.entries.capacity(), cap);
        evicted
    }

    /// Account all live-client orphans belonging to disconnected `conn_id`
    /// against `MAX_DEAD_CLIENT_ORPHANS` and invoke `evict` on any excess
    /// `socket_id`s after releasing internal borrows.
    pub(crate) fn evict_dead_client_excess(&self, conn_id: SysHandle, evict: impl FnMut(u64)) {
        self.run_with_scratch(
            |inner, evicted| {
                let OrphanQueueInner {
                    entries,
                    dead_client_count,
                } = inner;
                entries.retain_mut(|entry| {
                    if entry.client_handle != conn_id || entry.dead_client {
                        return true;
                    }
                    if *dead_client_count < MAX_DEAD_CLIENT_ORPHANS {
                        entry.dead_client = true;
                        *dead_client_count += 1;
                        true
                    } else {
                        evicted.push(entry.socket_id);
                        false
                    }
                });
            },
            evict,
        );
    }

    /// Drain all tracked orphans on `device_idx` for which `is_finished`
    /// returns `true` and invoke `evict` on each after releasing internal
    /// borrows.
    pub(crate) fn reap_finished_for_device(
        &self,
        device_idx: usize,
        mut is_finished: impl FnMut(u64) -> bool,
        evict: impl FnMut(u64),
    ) {
        self.run_with_scratch(
            |inner, finished| {
                let OrphanQueueInner {
                    entries,
                    dead_client_count,
                } = inner;
                entries.retain(|entry| {
                    if entry.device_idx != device_idx || !is_finished(entry.socket_id) {
                        return true;
                    }
                    if entry.dead_client {
                        *dead_client_count -= 1;
                    }
                    finished.push(entry.socket_id);
                    false
                });
            },
            evict,
        );
    }

    /// Remove `socket_id` if tracked. Idempotent for already-evicted sockets.
    pub(crate) fn remove(&self, socket_id: u64) -> bool {
        let mut inner = self.inner.borrow_mut();
        if let Some(pos) = inner.entries.iter().position(|e| e.socket_id == socket_id) {
            let entry = inner.entries.remove(pos).unwrap();
            if entry.dead_client {
                inner.dead_client_count -= 1;
            }
            return true;
        }
        false
    }

    /// Pop the oldest tracked orphan, if any.
    #[must_use]
    pub(crate) fn pop_oldest(&self) -> Option<u64> {
        let mut inner = self.inner.borrow_mut();
        let entry = inner.entries.pop_front()?;
        if entry.dead_client {
            inner.dead_client_count -= 1;
        }
        Some(entry.socket_id)
    }
}
