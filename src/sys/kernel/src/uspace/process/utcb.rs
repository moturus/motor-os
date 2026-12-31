//! A pinned user stack page is external memory from the kernel's perspective.
//! Pinning keeps its direct mapping live. Userspace can still change every
//! byte, so use volatile accesses without references or in-bounds pointer
//! arithmetic. Only `current_cpu` has an atomic ABI. The name is best effort,
//! and only the bytes copied into the kernel can be trusted after validation.

use crate::config::uCpus;
use crate::mm;
use core::mem::{align_of, offset_of, size_of};
use core::ptr::null_mut;
use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering};
use moto_sys::{SysHandle, UserThreadControlBlock as Utcb, MAX_THREAD_NAME_LEN};

use super::ThreadId;

pub(crate) const USER_TCB_GUARD: u64 = 0xdead_f00b_a4ba_22cd;
const _: () =
    assert!(size_of::<Utcb>() <= mm::PAGE_SIZE_SMALL as usize && align_of::<Utcb>() <= 16);

pub(crate) fn stack_addr(stack_top: u64) -> u64 {
    debug_assert_eq!(stack_top & (mm::PAGE_SIZE_SMALL - 1), 0);
    (stack_top - size_of::<Utcb>() as u64) & !15
}

// Check the access type against the ABI at compile time. Computing the field
// address needs only a byte offset, even when the page has no Rust allocation.
macro_rules! field {
    ($base:expr, $name:ident, $ty:ty) => {{
        const _: fn(Utcb) -> $ty = |u| u.$name;
        $base.wrapping_add(offset_of!(Utcb, $name)).cast::<$ty>()
    }};
}

/// Kernel direct-map pointer to a pinned UTCB, null outside the pin's lifetime.
pub(crate) struct UtcbPtr(AtomicPtr<u8>);

impl UtcbPtr {
    pub(crate) const fn new() -> Self {
        Self(AtomicPtr::new(null_mut()))
    }

    fn raw(&self) -> *mut u8 {
        self.0.load(Ordering::Acquire)
    }

    /// # Safety
    /// The writable, 16-byte-aligned UTCB at `base` must remain pinned until
    /// `clear()`. Initialization must be exclusive among kernel callers.
    pub(crate) unsafe fn init(&self, base: *mut u8, self_handle: SysHandle, tid: ThreadId) {
        debug_assert!(!base.is_null() && base.addr() & 15 == 0);

        field!(base, guard, u64).write_volatile(USER_TCB_GUARD);
        field!(base, kernel_version, u32).write_volatile(2); // v2 added libc_tcb.
        field!(base, user_version, u32).write_volatile(0);
        field!(base, tls, u64).write_volatile(0);
        field!(base, self_handle, u64).write_volatile(self_handle.as_u64());
        field!(base, self_tid, u64).write_volatile(tid.as_u64());
        field!(base, stack_guard, u64).write_volatile(USER_TCB_GUARD);
        field!(base, current_cpu, AtomicU32).store_volatile(0, Ordering::Relaxed);
        field!(base, reserved0, [u8; 3]).write_volatile([0; 3]);
        field!(base, name_len, u8).write_volatile(0);
        field!(base, name_bytes, [u8; MAX_THREAD_NAME_LEN])
            .write_volatile([0; MAX_THREAD_NAME_LEN]);
        field!(base, libc_tcb, u64).write_volatile(0);

        self.0.store(base, Ordering::Release);
    }

    pub(crate) fn clear(&self) {
        self.0.store(null_mut(), Ordering::Release);
    }

    /// # Safety
    /// The UTCB must be initialized and remain pinned for the duration of this call.
    pub(crate) unsafe fn set_current_cpu(&self, cpu: uCpus) {
        let base = self.raw();
        debug_assert!(!base.is_null());
        field!(base, current_cpu, AtomicU32).store_volatile(cpu.into(), Ordering::Relaxed);
    }

    /// # Safety
    /// The UTCB must be initialized and remain pinned for the duration of this call.
    pub(crate) unsafe fn check_guard(&self) -> bool {
        let base = self.raw();
        debug_assert!(!base.is_null());
        field!(base, guard, u64).read_volatile() == USER_TCB_GUARD
    }

    /// Returns the byte length of valid UTF-8 in `dst`, zeroing the unused tail.
    /// A length change rejects the sample. Equal lengths can still span two writes.
    ///
    /// # Safety
    /// The caller must prevent unpinning, e.g. by holding the thread's status
    /// lock, and supply a private kernel buffer.
    pub(crate) unsafe fn copy_thread_name(&self, dst: &mut [u8; MAX_THREAD_NAME_LEN]) -> u8 {
        *dst = [0; MAX_THREAD_NAME_LEN];
        let base = self.raw();
        if base.is_null() {
            return 0;
        }

        let length = field!(base, name_len, u8);
        let len = length.read_volatile();
        if len == 0 || usize::from(len) > dst.len() {
            return 0;
        }

        let src = field!(base, name_bytes, [u8; MAX_THREAD_NAME_LEN]).cast::<u8>();
        let name = &mut dst[..usize::from(len)];
        for (i, slot) in name.iter_mut().enumerate() {
            *slot = src.wrapping_add(i).read_volatile();
        }
        if length.read_volatile() != len || core::str::from_utf8(name).is_err() {
            *dst = [0; MAX_THREAD_NAME_LEN];
            return 0;
        }
        len
    }
}
