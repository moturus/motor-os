//! Stable device indices, with removed devices retained only for their users.
use std::collections::HashMap;
use std::ops::{Index, IndexMut};

use super::device::NetDev;

#[derive(Default)]
pub(crate) struct Devices {
    active: Vec<Option<NetDev<'static>>>,
    retiring: HashMap<usize, RetiringDevice>,
}

struct RetiringDevice {
    device: NetDev<'static>,
    cleanup_complete: bool,
}

impl Devices {
    pub(super) fn prepare_push(&mut self) -> std::io::Result<()> {
        self.active
            .try_reserve(1)
            .map_err(|_| std::io::ErrorKind::OutOfMemory)?;
        // Reserve retirement bookkeeping while registration can still fail.
        let active = self.iter().count();
        self.retiring
            .try_reserve(active + 1)
            .map_err(|_| std::io::ErrorKind::OutOfMemory)?;
        Ok(())
    }

    pub(crate) fn packet_count(&self) -> usize {
        self.iter().filter(|(_, device)| device.is_packet()).count()
            + self
                .retiring
                .values()
                .filter(|retired| retired.device.is_packet())
                .count()
    }

    pub(crate) fn external_net_device_pids(&self) -> Vec<u64> {
        let mut pids: Vec<_> = self
            .iter()
            .map(|(_, device)| device)
            .chain(self.retiring.values().map(|retired| &retired.device))
            .filter_map(|device| device.provider_pid)
            .collect();
        pids.sort_unstable();
        pids.dedup();
        pids
    }

    pub(crate) fn slot_count(&self) -> usize {
        self.active.len()
    }

    pub(super) fn slot_bytes(&self) -> usize {
        self.active.capacity() * std::mem::size_of::<Option<NetDev<'static>>>()
    }

    pub(crate) fn push(&mut self, device: NetDev<'static>) -> usize {
        let index = self.active.len();
        self.active.push(Some(device));
        index
    }

    pub(crate) fn get(&self, index: usize) -> Option<&NetDev<'static>> {
        self.active.get(index)?.as_ref()
    }

    pub(crate) fn get_mut(&mut self, index: usize) -> Option<&mut NetDev<'static>> {
        self.active.get_mut(index)?.as_mut()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (usize, &NetDev<'static>)> {
        self.active
            .iter()
            .enumerate()
            .filter_map(|(index, device)| Some((index, device.as_ref()?)))
    }

    /// Withdraw from routing before detaching users. Existing socket handles
    /// and provider discovery retain the device until cleanup releases it.
    pub(crate) fn retire(&mut self, index: usize) -> bool {
        let Some(mut device) = self.active.get_mut(index).and_then(Option::take) else {
            return false;
        };
        device.stop_polling();
        let retired = RetiringDevice {
            device,
            cleanup_complete: false,
        };
        assert!(self.retiring.insert(index, retired).is_none());
        true
    }

    /// Keep removal notifications charged to the retiring-device quota even
    /// when their clients are slow and all netstack sockets are already gone.
    pub(crate) fn finish_removal(&mut self, index: usize) {
        self.retiring.get_mut(&index).unwrap().cleanup_complete = true;
        self.reap(index);
    }

    pub(crate) fn reap(&mut self, index: usize) {
        if let Some(retired) = self.retiring.get(&index) {
            retired.device.device_runtime_notify.notify_all();
        }
        if self.retiring.get(&index).is_some_and(|retired| {
            retired.cleanup_complete
                && retired.device.pending_tasks == 0
                && retired.device.sockets.iter().next().is_none()
        }) {
            self.retiring.remove(&index);
        }
    }

    pub(super) fn is_retiring(&self, index: usize) -> bool {
        self.retiring.contains_key(&index)
    }

    pub(crate) fn retained_mut(&mut self, index: usize) -> Option<&mut NetDev<'static>> {
        self.active
            .get_mut(index)
            .and_then(Option::as_mut)
            .or_else(|| {
                self.retiring
                    .get_mut(&index)
                    .map(|retired| &mut retired.device)
            })
    }
}

// Indexing is for users that already own a socket or another device resource.
// New socket work must use get()/get_mut()/iter(), which exclude retirees.
impl Index<usize> for Devices {
    type Output = NetDev<'static>;

    fn index(&self, index: usize) -> &Self::Output {
        self.get(index)
            .or_else(|| self.retiring.get(&index).map(|retired| &retired.device))
            .expect("device user outlived its retained state")
    }
}

impl IndexMut<usize> for Devices {
    fn index_mut(&mut self, index: usize) -> &mut Self::Output {
        self.retained_mut(index)
            .expect("device user outlived its retained state")
    }
}
