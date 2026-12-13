#![allow(internal_features)]
#![feature(core_intrinsics)]
#![feature(local_waker)]
#![allow(unused)]

use std::cell::RefCell;
use std::io::Result;

mod pci;
mod virtio_blk;
mod virtio_device;
pub mod virtio_net;
mod virtio_queue;
mod virtio_vsock;
pub mod vsock {
    pub use crate::virtio_vsock::{
        DecodeError, DecodeErrorKind, Event, EventError, Operation, PacketHeader, RawHeader,
        SHUTDOWN_RECEIVE, SHUTDOWN_SEND, SocketType, VsockDevice,
    };
}
// Debug builds have the queue tests too: sys-io runs them as self-tests.
#[cfg(any(feature = "test-support", debug_assertions))]
pub use virtio_queue::tests::{
    test_descriptor_waiters, test_header_layout_rejection, test_ordered_completion_rejection,
    test_premature_completion_drop, test_used_id_rejection,
};
#[cfg(feature = "test-support")]
pub mod virtio_test_support {
    pub use crate::pci::{checked_virtio_notify_offset, valid_virtio_cap_access};
    pub use crate::virtio_blk::select_block_features;
    pub use crate::virtio_device::{
        msix_region_lengths, supported_virtio_cap, valid_msix_cap_offset, valid_virtio_cap_bar,
    };
}
#[cfg(feature = "test-support")]
pub mod vsock_test_support {
    use crate::virtio_device::VirtioDeviceKind;

    pub use crate::virtio_vsock::{
        DecodeErrorKind, EVENT_LEN, Event, EventError, HEADER_LEN, Operation, PacketHeader,
        RawHeader, SocketType, decode_event, decode_packet, select_features, validate_guest_cid,
    };

    pub fn classify_device_id(device_id: u16) -> VirtioDeviceKind {
        VirtioDeviceKind::from_device_id(device_id)
    }
}
// mod virtio_rng;

use moto_sys::SysHandle;
pub use pci::le16;
pub use pci::le32;
pub use pci::le64;

pub use virtio_blk::{BlockDevice, RawCompletion};
pub use virtio_device::{
    DiscoveredDevice, VirtioDevice, VirtioDeviceKind, discover_virtio_devices,
};
pub use virtio_queue::WriteCompletion;

pub(crate) use virtio_device::mapper;

pub const fn align_up(addr: u64, align: u64) -> u64 {
    (addr + align - 1) & !(align - 1)
}

// This is the kernel/syscall interface consumed by the library:
// see crate::init_virtio_devices().
#[allow(clippy::result_unit_err)]
pub trait KernelAdapter {
    fn virt_to_phys(&self, virt_addr: u64) -> Result<u64>;
    fn mmio_map(&self, phys_addr: u64, sz: u64) -> Result<u64>;

    // Allocate one or more contiguous physical pages with total size of at least sz;
    // map them into a contigous virtual memory area and return the virt start of it.
    fn alloc_contiguous_pages(&self, sz: u64) -> Result<u64>;

    // Register a custom IRQ and an associated wait handle; the library will then use
    // the wait handle with wait() below.
    fn create_irq_wait_handle(&self) -> Result<(SysHandle, u8)>;
}

#[allow(unused)]
fn log_to_cloud_hypervisor(c: u8) {
    unsafe {
        core::arch::asm!(
            "out 0x80, al",
            in("al") c,
            options(nomem, nostack, preserves_flags)
        )
    };
}
