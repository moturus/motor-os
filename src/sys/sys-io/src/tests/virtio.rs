//! The virtqueue tests against a memory-backed device. The queue code asks
//! for the DMA address of every buffer it hands to a device.

use crate::self_test::SelfTest;

pub(super) const TESTS: &[SelfTest] = &[("virtio::descriptor_waiters", descriptor_waiters)];

fn descriptor_waiters() -> Result<(), String> {
    // These tests assert: a failure panics, which stops sys-io at once
    // instead of at the summary.
    virtio_async::test_descriptor_waiters();
    Ok(())
}
