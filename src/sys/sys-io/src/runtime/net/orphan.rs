//! Synchronous queue bounding detached pre-`TIME-WAIT` closing TCP sockets.
//!
//! `moto-netstack` owns the wire close handshake, ring shrinking, and
//! `orphan_deadline` auto-abort into `RstOutbox` (and `Interface::time_wait`
//! owns `TIME-WAIT`). This queue bounds how many pre-`TIME-WAIT` orphans
//! `sys-io` retains — both globally (`256` / `64` below 256 MiB RAM) and for
//! disconnected clients (`MAX_DEAD_CLIENT_ORPHANS = 8`) — with pre-allocated
//! entry and batch scratch buffers and no per-socket linger tasks.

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

impl OrphanQueueInner {
    fn oldest_empty(
        &self,
        dead_only: bool,
        mut has_pending_tx: impl FnMut(u64, usize) -> bool,
    ) -> Option<usize> {
        self.entries.iter().position(|e| {
            (!dead_only || e.dead_client) && !has_pending_tx(e.socket_id, e.device_idx)
        })
    }

    fn remove_at(&mut self, pos: usize) -> OrphanEntry {
        let entry = self.entries.remove(pos).unwrap();
        if entry.dead_client {
            self.dead_client_count -= 1;
        }
        entry
    }
}

pub(crate) struct OrphanQueue {
    max_orphans: usize,
    inner: RefCell<OrphanQueueInner>,
    scratch: RefCell<Vec<u64>>,
}

impl OrphanQueue {
    pub(crate) fn new(max_orphans: NonZeroUsize) -> Self {
        let max_orphans = max_orphans.get();
        Self {
            max_orphans,
            inner: RefCell::new(OrphanQueueInner {
                entries: VecDeque::with_capacity(max_orphans),
                dead_client_count: 0,
            }),
            scratch: RefCell::new(Vec::with_capacity(max_orphans)),
        }
    }

    fn run_with_scratch(
        &self,
        collect: impl FnOnce(&mut OrphanQueueInner, &mut Vec<u64>),
        mut evict: impl FnMut(u64),
    ) {
        let mut batch = self.scratch.borrow_mut();
        let cap = batch.capacity();
        debug_assert!(cap >= self.max_orphans);
        batch.clear();
        {
            let mut inner = self.inner.borrow_mut();
            let entries_cap = inner.entries.capacity();
            collect(&mut inner, &mut batch);
            debug_assert_eq!(inner.entries.capacity(), entries_cap);
        }
        debug_assert_eq!(batch.capacity(), cap);
        for &socket_id in &*batch {
            evict(socket_id);
        }
        batch.clear();
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.inner.borrow().entries.is_empty()
    }

    /// Whether an incoming close can enter without violating
    /// `MAX_DEAD_CLIENT_ORPHANS` or evicting a pending-TX orphan for an empty
    /// close at `max_orphans`.
    pub(crate) fn can_admit(
        &self,
        dead_client: bool,
        incoming_has_tx: bool,
        has_pending_tx: impl FnMut(u64, usize) -> bool,
    ) -> bool {
        let inner = self.inner.borrow();
        if dead_client && inner.dead_client_count == MAX_DEAD_CLIENT_ORPHANS {
            incoming_has_tx && inner.oldest_empty(true, has_pending_tx).is_some()
        } else if inner.entries.len() == self.max_orphans {
            incoming_has_tx || inner.oldest_empty(false, has_pending_tx).is_some()
        } else {
            true
        }
    }

    /// Track a newly detached pre-`TIME-WAIT` closing socket, returning any
    /// synchronously evicted victim or `Err(())` when admission would exceed
    /// `MAX_DEAD_CLIENT_ORPHANS` or evict a pending-TX orphan for an empty
    /// close. Pops before pushing so `entries` never reallocates at runtime.
    pub(crate) fn enter(
        &self,
        socket_id: u64,
        device_idx: usize,
        client_handle: SysHandle,
        dead_client: bool,
        incoming_has_tx: bool,
        has_pending_tx: impl FnMut(u64, usize) -> bool,
    ) -> Result<Option<u64>, ()> {
        let mut inner = self.inner.borrow_mut();
        debug_assert!(
            !inner.entries.iter().any(|e| e.socket_id == socket_id),
            "socket 0x{socket_id:x} entered OrphanQueue twice"
        );
        let cap = inner.entries.capacity();
        let evicted = if dead_client && inner.dead_client_count == MAX_DEAD_CLIENT_ORPHANS {
            if !incoming_has_tx {
                return Err(());
            }
            let pos = inner.oldest_empty(true, has_pending_tx).ok_or(())?;
            Some(inner.remove_at(pos).socket_id)
        } else if inner.entries.len() == self.max_orphans {
            let pos = if let Some(pos) = inner.oldest_empty(false, has_pending_tx) {
                pos
            } else if incoming_has_tx {
                0
            } else {
                return Err(());
            };
            Some(inner.remove_at(pos).socket_id)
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
        debug_assert!(inner.dead_client_count <= MAX_DEAD_CLIENT_ORPHANS);
        Ok(evicted)
    }

    /// Account all live-client orphans belonging to disconnected `conn_id`
    /// against `MAX_DEAD_CLIENT_ORPHANS` — letting entries with pending TX
    /// displace older empty dead-client closes — and invoke `evict` on any
    /// evicted `socket_id`s after releasing internal borrows.
    pub(crate) fn evict_dead_client_excess(
        &self,
        conn_id: SysHandle,
        mut has_pending_tx: impl FnMut(u64, usize) -> bool,
        evict: impl FnMut(u64),
    ) {
        self.run_with_scratch(
            |inner, evicted| {
                let mut i = 0;
                while i < inner.entries.len() {
                    let entry = inner.entries[i];
                    if entry.client_handle != conn_id || entry.dead_client {
                        i += 1;
                        continue;
                    }
                    if inner.dead_client_count < MAX_DEAD_CLIENT_ORPHANS {
                        inner.entries[i].dead_client = true;
                        inner.dead_client_count += 1;
                        i += 1;
                    } else if has_pending_tx(entry.socket_id, entry.device_idx)
                        && let Some(victim_pos) = inner.oldest_empty(true, &mut has_pending_tx)
                    {
                        evicted.push(inner.remove_at(victim_pos).socket_id);
                        let promoted = if victim_pos < i { i - 1 } else { i };
                        inner.entries[promoted].dead_client = true;
                        inner.dead_client_count += 1;
                        if victim_pos > i {
                            i += 1;
                        }
                    } else {
                        evicted.push(inner.remove_at(i).socket_id);
                    }
                }
                debug_assert!(inner.dead_client_count <= MAX_DEAD_CLIENT_ORPHANS);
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
            inner.remove_at(pos);
            return true;
        }
        false
    }

    /// Pop the oldest tracked orphan without pending TX, falling back to the
    /// oldest orphan overall under memory pressure when every orphan has TX.
    #[must_use]
    pub(crate) fn pop_for_pressure(
        &self,
        has_pending_tx: impl FnMut(u64, usize) -> bool,
    ) -> Option<u64> {
        let mut inner = self.inner.borrow_mut();
        if inner.entries.is_empty() {
            return None;
        }
        let pos = inner.oldest_empty(false, has_pending_tx).unwrap_or(0);
        Some(inner.remove_at(pos).socket_id)
    }
}
