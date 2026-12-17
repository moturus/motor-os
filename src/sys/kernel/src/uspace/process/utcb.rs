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

const USER_TCB_GUARD: u64 = 0xdead_f00b_a4ba_22cd;
const _: () =
    assert!(size_of::<Utcb>() <= mm::PAGE_SIZE_SMALL as usize && align_of::<Utcb>() <= 16);

pub(super) fn stack_addr(stack_top: u64) -> u64 {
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
pub(super) struct UtcbPtr(AtomicPtr<u8>);

impl UtcbPtr {
    pub(super) const fn new() -> Self {
        Self(AtomicPtr::new(null_mut()))
    }

    pub(super) fn raw(&self) -> *mut u8 {
        self.0.load(Ordering::Acquire)
    }

    /// # Safety
    /// The writable, 16-byte-aligned UTCB at `base` must remain pinned until
    /// `clear()`. Initialization must be exclusive among kernel callers.
    pub(super) unsafe fn init(&self, base: *mut u8, self_handle: SysHandle, tid: ThreadId) {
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

    pub(super) fn clear(&self) {
        self.0.store(null_mut(), Ordering::Release);
    }

    /// # Safety
    /// The UTCB must be initialized and remain pinned for the duration of this call.
    pub(super) unsafe fn set_current_cpu(&self, cpu: uCpus) {
        let base = self.raw();
        debug_assert!(!base.is_null());
        field!(base, current_cpu, AtomicU32).store_volatile(cpu.into(), Ordering::Relaxed);
    }

    /// # Safety
    /// The UTCB must be initialized and remain pinned for the duration of this call.
    pub(super) unsafe fn check_guard(&self) -> bool {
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
    pub(super) unsafe fn copy_thread_name(&self, dst: &mut [u8; MAX_THREAD_NAME_LEN]) -> u8 {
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

#[cfg(debug_assertions)]
unsafe fn write_name_for_test(base: *mut u8, bytes: &[u8]) {
    assert!(bytes.len() <= MAX_THREAD_NAME_LEN);
    let dst = field!(base, name_bytes, [u8; MAX_THREAD_NAME_LEN]).cast::<u8>();
    for (i, &byte) in bytes.iter().enumerate() {
        dst.wrapping_add(i).write_volatile(byte);
    }
    field!(base, name_len, u8).write_volatile(bytes.len() as u8);
}

#[cfg(debug_assertions)]
pub(super) fn self_test() {
    use core::mem::MaybeUninit;

    #[repr(align(16))]
    struct AlignedUtcb(MaybeUninit<Utcb>);

    let stack_top = mm::PAGE_SIZE_SMALL * 2;
    let addr = stack_addr(stack_top);
    assert_eq!(addr & 15, 0);
    assert!(addr >= stack_top - mm::PAGE_SIZE_SMALL);
    assert!(addr + size_of::<Utcb>() as u64 <= stack_top);

    let mut backing = AlignedUtcb(MaybeUninit::uninit());
    let raw = backing.0.as_mut_ptr();
    let base = raw.cast::<u8>();
    let ptr = UtcbPtr::new();
    let mut dst = [0xaa_u8; MAX_THREAD_NAME_LEN];

    // SAFETY: This aligned kernel-local fixture is exclusively owned for the
    // entire test. Poison every byte so missing initialization is observable.
    unsafe {
        assert_eq!(ptr.copy_thread_name(&mut dst), 0);
        assert_eq!(dst, [0; MAX_THREAD_NAME_LEN]);

        raw.write_bytes(0xaa, 1);
        ptr.init(base, SysHandle::from_u64(0x77), ThreadId::from_u64(9));
        let initialized = &*raw;
        assert!(ptr.check_guard());
        assert_eq!(initialized.guard, USER_TCB_GUARD);
        assert_eq!(initialized.kernel_version, 2);
        assert_eq!(initialized.user_version, 0);
        assert_eq!(initialized.tls, 0);
        assert_eq!(initialized.self_handle, 0x77);
        assert_eq!(initialized.self_tid, 9);
        assert_eq!(initialized.stack_guard, USER_TCB_GUARD);
        assert_eq!(initialized.current_cpu.load(Ordering::Relaxed), 0);
        assert_eq!(initialized.reserved0, [0; 3]);
        assert_eq!(initialized.name_len, 0);
        assert_eq!(initialized.name_bytes, [0; MAX_THREAD_NAME_LEN]);
        assert_eq!(initialized.libc_tcb, 0);

        ptr.set_current_cpu(3);
        assert_eq!(initialized.current_cpu.load(Ordering::Relaxed), 3);

        let max_ascii = b"0123456789abcdef0123456789abcdef";
        write_name_for_test(base, max_ascii);
        assert_eq!(ptr.copy_thread_name(&mut dst) as usize, MAX_THREAD_NAME_LEN);
        assert_eq!(&dst, max_ascii);

        let utf8_name = "mötör".as_bytes();
        write_name_for_test(base, utf8_name);
        let len = ptr.copy_thread_name(&mut dst) as usize;
        assert_eq!(len, utf8_name.len());
        assert_eq!(&dst[..len], utf8_name);
        assert!(dst[len..].iter().all(|&b| b == 0));

        for bad_len in [0, (MAX_THREAD_NAME_LEN + 1) as u8, u8::MAX] {
            dst.fill(0xaa);
            field!(base, name_len, u8).write_volatile(bad_len);
            assert_eq!(ptr.copy_thread_name(&mut dst), 0);
            assert_eq!(dst, [0; MAX_THREAD_NAME_LEN]);
        }

        for bad in [&[0xff_u8][..], &[0x80], &[0xc3], &[0xed, 0xa0, 0x80]] {
            dst.fill(0xaa);
            write_name_for_test(base, bad);
            assert_eq!(ptr.copy_thread_name(&mut dst), 0);
            assert_eq!(dst, [0; MAX_THREAD_NAME_LEN]);
        }

        field!(base, guard, u64).write_volatile(0);
        assert!(!ptr.check_guard());

        write_name_for_test(base, b"live");
        ptr.clear();
        dst.fill(0xaa);
        assert_eq!(ptr.copy_thread_name(&mut dst), 0);
        assert_eq!(dst, [0; MAX_THREAD_NAME_LEN]);
    }

    crate::raw_log!("utcb raw-pointer tests PASS");
}

/// Exercise a real pinned page before the cleanup test tears down the thread.
///
/// # Safety
/// The caller must exclusively own a never-scheduled thread with no UTCB yet.
#[cfg(debug_assertions)]
pub(super) unsafe fn test_thread(thread: &super::Thread) {
    assert!(thread.user_tcb.raw().is_null());
    assert_eq!(thread.get_thread_data().thread_name(), "");
    {
        let status = thread.status.lock(line!());
        thread.init_user_tcb(&status);
    }

    let base = thread.user_tcb.raw();
    assert!(!base.is_null());
    assert!(thread.check_user_tcb_guard().is_ok());
    unsafe {
        let cpu = crate::arch::current_cpu();
        thread.set_user_cpu(cpu);
        assert_eq!(
            field!(base, current_cpu, AtomicU32).load_volatile(Ordering::Relaxed),
            u32::from(cpu)
        );

        write_name_for_test(base, "mötör".as_bytes());
        assert_eq!(thread.get_thread_data().thread_name(), "mötör");
        assert!(thread.debug_name().ends_with("- 'mötör'"));

        write_name_for_test(base, &[0xff, b'a', b'b', b'c']);
        let bad_utf8 = thread.get_thread_data();
        assert_eq!(bad_utf8.name_len, 0);
        assert_eq!(bad_utf8.name_bytes, [0; MAX_THREAD_NAME_LEN]);
        assert!(thread.debug_name().ends_with("- ''"));
    }
}
