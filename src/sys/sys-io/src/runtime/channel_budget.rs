//! Bounds client channels registered with the single-threaded IO runtime.

use core::ops::Deref;
use std::{cell::Cell, rc::Rc};

pub(crate) const KERNEL_MAX_WAIT_HANDLES: usize = 1024;
// Leaves room for IPC listeners, channels being refused, and VirtIO IRQs.
pub(crate) const MAX_CHANNELS: usize = KERNEL_MAX_WAIT_HANDLES - 64;
// Keep 64 slots available to the other subsystem.
pub(crate) const MAX_CHANNELS_PER_KIND: usize = MAX_CHANNELS - 64;

/// Runtime-owned channel counts. The two values are also exported as metrics.
#[derive(Default)]
pub(crate) struct ChannelBudget {
    net: Rc<Cell<usize>>,
    fs: Rc<Cell<usize>>,
}

impl ChannelBudget {
    pub(crate) fn admit_net(
        &self,
        sender: moto_sdk::ipc::io_channel::Sender,
    ) -> Result<ClientSender, moto_sdk::ipc::io_channel::Sender> {
        Self::admit(sender, &self.net, &self.fs)
    }

    pub(crate) fn admit_fs(
        &self,
        sender: moto_sdk::ipc::io_channel::Sender,
    ) -> Result<ClientSender, moto_sdk::ipc::io_channel::Sender> {
        Self::admit(sender, &self.fs, &self.net)
    }

    pub(crate) fn net_channels(&self) -> u64 {
        self.net.get() as u64
    }

    pub(crate) fn fs_channels(&self) -> u64 {
        self.fs.get() as u64
    }

    fn admit(
        sender: moto_sdk::ipc::io_channel::Sender,
        own: &Rc<Cell<usize>>,
        peer: &Cell<usize>,
    ) -> Result<ClientSender, moto_sdk::ipc::io_channel::Sender> {
        if !can_admit(own.get(), peer.get()) {
            return Err(sender);
        }
        own.set(own.get() + 1);
        Ok(ClientSender {
            sender,
            _slot: Rc::new(ChannelSlot(own.clone())),
        })
    }
}

pub(crate) fn can_admit(own: usize, peer: usize) -> bool {
    own < MAX_CHANNELS_PER_KIND && own + peer < MAX_CHANNELS
}

struct ChannelSlot(Rc<Cell<usize>>);

impl Drop for ChannelSlot {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}

/// A sender whose shared slot lives until its last clone is dropped.
#[derive(Clone)]
pub(crate) struct ClientSender {
    sender: moto_sdk::ipc::io_channel::Sender,
    _slot: Rc<ChannelSlot>,
}

impl Deref for ClientSender {
    type Target = moto_sdk::ipc::io_channel::Sender;

    fn deref(&self) -> &Self::Target {
        &self.sender
    }
}
