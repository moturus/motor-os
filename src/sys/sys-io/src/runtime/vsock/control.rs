use std::collections::VecDeque;
use std::io::ErrorKind;

use super::vsock_wire::{Operation, RawHeader};

const MAX_PENDING_CONTROLS: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PendingControl {
    Stream {
        socket_id: u64,
        operation: Operation,
        flags: u32,
    },
    Refusal(RawHeader),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ControlQueueError {
    Full,
    InvalidTransition,
}

/// Bounded global control queue with per-stream coalescing and reset
/// supersession. Each stream occupies at most one queued slot; queueing `RST`
/// upgrades any already-queued stream control in place without extra capacity.
pub(crate) struct ControlQueue {
    entries: VecDeque<PendingControl>,
}

impl ControlQueue {
    pub(crate) fn new() -> Self {
        Self {
            entries: VecDeque::new(),
        }
    }

    pub(crate) fn reserve(&mut self) -> std::io::Result<()> {
        self.entries
            .try_reserve_exact(MAX_PENDING_CONTROLS)
            .map_err(|_| ErrorKind::OutOfMemory.into())
    }

    pub(crate) fn has_space(&self) -> bool {
        self.entries.len() < MAX_PENDING_CONTROLS
    }

    pub(crate) fn pop_front(&mut self) -> Option<PendingControl> {
        self.entries.pop_front()
    }

    pub(crate) fn push_front(&mut self, control: PendingControl) {
        assert!(self.has_space());
        self.entries.push_front(control);
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }

    /// Queue one control frame, coalescing with any existing entry for the
    /// same stream. Returns `Ok(true)` when a new or upgraded entry should
    /// wake the TX pump, and `Ok(false)` when already covered.
    pub(crate) fn queue(&mut self, control: PendingControl) -> Result<bool, ControlQueueError> {
        if let PendingControl::Stream {
            socket_id,
            operation,
            flags,
        } = control
            && let Some(existing) = self.entries.iter_mut().find(|pending| {
                matches!(pending, PendingControl::Stream { socket_id: id, .. } if *id == socket_id)
            })
        {
            match existing {
                PendingControl::Stream {
                    operation: old_operation,
                    flags: old_flags,
                    ..
                } if operation == Operation::Reset => {
                    *old_operation = Operation::Reset;
                    *old_flags = 0;
                    return Ok(true);
                }
                PendingControl::Stream {
                    operation: Operation::CreditUpdate,
                    ..
                } if matches!(operation, Operation::Shutdown | Operation::CreditRequest) => {
                    *existing = control;
                    return Ok(true);
                }
                PendingControl::Stream {
                    operation: Operation::Shutdown,
                    flags: old_flags,
                    ..
                } if operation == Operation::Shutdown => {
                    *old_flags |= flags;
                    return Ok(true);
                }
                _ if operation == Operation::CreditUpdate => return Ok(false),
                PendingControl::Stream {
                    operation: Operation::CreditRequest | Operation::Reset,
                    ..
                } if operation == Operation::CreditRequest => return Ok(false),
                _ => return Err(ControlQueueError::InvalidTransition),
            }
        }
        if !self.has_space() {
            return Err(ControlQueueError::Full);
        }
        self.entries.push_back(control);
        Ok(true)
    }

    /// Remove any obsolete non-`RST` control queued for `socket_id`, such as
    /// after an incoming peer `RST` terminalizes the stream.
    pub(crate) fn drop_non_reset(&mut self, socket_id: u64) -> bool {
        let Some(index) = self.entries.iter().position(|pending| {
            matches!(
                pending,
                PendingControl::Stream {
                    socket_id: id,
                    operation,
                    ..
                } if *id == socket_id && *operation != Operation::Reset
            )
        }) else {
            return false;
        };
        self.entries.remove(index);
        true
    }
}
