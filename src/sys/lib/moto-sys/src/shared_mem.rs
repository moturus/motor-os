use core::sync::atomic::{fence, AtomicU32, AtomicU64, Ordering};

/// Exclusive end of the normal userspace region, including file-paged mappings.
pub const USERSPACE_REGION_END: u64 = 1_u64 << 45;

// Custom userspace region (1TB): the kernel will never allocate a vaddr in a userspace
// address space in this region, it is used by lib/iort.
pub const CUSTOM_USERSPACE_REGION_START: u64 = (1_u64 << 45) + (1_u64 << 40);
pub const CUSTOM_USERSPACE_REGION_END: u64 = CUSTOM_USERSPACE_REGION_START + (1_u64 << 40);

// Describes a global static page populated by the kernel and mapped
// into the address space of each user process (read-only).
// Readonly in the userspace.
// NOTE: this is considered private/unstable API and is subject to change.
#[doc(hidden)]
#[repr(C)]
pub struct KernelStaticPage {
    pub version: AtomicU64,

    // Motor OS assumes a fixed guest TSC rate for the lifetime of the VM.
    // Deadlines are raw ticks and moto-rt caches the ticks per second.
    pub tsc_scale: crate::TscScale,
    pub tsc_in_sec: u64,

    // The kernel refreshes the wall-clock anchor under `version`.
    pub tsc_ts: AtomicU64,
    pub system_time: AtomicU64,

    // Wallclock base from struct pvclock_wall_clock.
    // See https://www.kernel.org/doc/Documentation/virt/kvm/msr.rst
    pub base_nsec: AtomicU64, // Add this to system_time.

    // The kernel's view of system start time.
    pub system_start_time_tsc: u64,

    pub num_cpus: u32,

    // Formerly the memory-pressure flag; keeps the later offsets in place.
    pub reserved: u32,

    // Nonzero random boot identity, initialized once before starting userspace.
    pub boot_random_id: u64,

    // Free physical memory in 4 KiB pages: the allocator's live count, kept
    // by the kernel with one atomic add or subtract per allocation and free.
    pub free_pages: AtomicU64,
}

impl KernelStaticPage {
    pub const PAGE_SIZE: u64 = 4096;
    pub const VADDR: u64 = 0x3F7FFFE00000; // See STATIC_SHARED_PAGE_USER_VADDR in virt.rs in the kernel.

    /// Read one wall-clock generation. The closure may run again if
    /// publication overlapped its relaxed field loads.
    #[inline]
    pub fn read_clock<T>(&self, read: impl Fn(&Self) -> T) -> T {
        loop {
            let version = self.version.load(Ordering::Acquire);
            if version == 0 || version & 1 != 0 {
                core::hint::spin_loop();
                continue;
            }
            let result = read(self);
            fence(Ordering::Acquire);
            if self.version.load(Ordering::Relaxed) == version {
                return result;
            }
        }
    }

    #[cfg(feature = "userspace")]
    pub fn get() -> &'static Self {
        // Safety: the OS is supposed to have taken care of this.
        unsafe {
            (Self::VADDR as usize as *const KernelStaticPage)
                .as_ref()
                .unwrap_unchecked()
        }
    }
}
const _: () =
    assert!(core::mem::size_of::<KernelStaticPage>() as u64 <= KernelStaticPage::PAGE_SIZE);
const _: () = assert!(core::mem::offset_of!(KernelStaticPage, boot_random_id) == 64);
const _: () = assert!(core::mem::offset_of!(KernelStaticPage, free_pages) == 72);

/// Below this many free pages (4 MiB), services refuse new work that needs
/// memory: process starts and memfs mutations. The kernel applies the same
/// limit to process starts against its own allocator count.
pub const LOW_MEMORY_PAGES: u64 = 1024;

/// Free physical memory in 4 KiB pages. One shared-page load; exact up to
/// the allocations and frees still in flight on other CPUs.
#[cfg(feature = "userspace")]
pub fn free_pages() -> u64 {
    KernelStaticPage::get().free_pages.load(Ordering::Relaxed)
}

/// Whether free physical memory is below [`LOW_MEMORY_PAGES`].
#[cfg(feature = "userspace")]
pub fn low_memory() -> bool {
    free_pages() < LOW_MEMORY_PAGES
}

// Describes a per-process page shared between the kernel and the process.
// Readonly in the userspace.
#[derive(Debug)]
#[repr(C)]
pub struct ProcessStaticPage {
    pub version: u64,
    pub pid: u64,

    // The capabilities of the process.
    pub capabilities: u64,
    pub active_threads: AtomicU64, // Includes stdio relay threads.
}

impl ProcessStaticPage {
    pub const PAGE_SIZE: u64 = 4096;
    pub const VADDR: u64 = KernelStaticPage::VADDR - crate::sys_mem::PAGE_SIZE_MID;

    #[cfg(feature = "userspace")]
    pub fn get() -> &'static Self {
        // Safety: the OS is supposed to have taken care of this.
        unsafe {
            (Self::VADDR as usize as *const ProcessStaticPage)
                .as_ref()
                .unwrap_unchecked()
        }
    }
}
const _: () =
    assert!(core::mem::size_of::<ProcessStaticPage>() as u64 <= ProcessStaticPage::PAGE_SIZE);

/// Layout of the writable block at the top of each user stack. Live accessors
/// are available only in Motor OS userspace, where FS.base points to this block.
#[derive(Debug)]
#[repr(C)]
pub struct UserThreadControlBlock {
    pub guard: u64,          // For kernel use.
    pub kernel_version: u32, // The kernel tells the user the version of the struct.
    pub user_version: u32,   // The userspace tells the kernel the version of the struct.
    pub tls: u64,            // TLS. For userspace use.
    pub self_handle: u64,    // Used to wake this thread.
    pub self_tid: u64,       // This thread's tid.
    pub stack_guard: u64,    // fs:0x28 - this is what stack protectors use.
    pub current_cpu: AtomicU32,
    pub reserved0: [u8; 3],
    pub name_len: u8,
    pub name_bytes: [u8; crate::MAX_THREAD_NAME_LEN],

    /// The C library's thread control block pointer (pthread self).
    /// Owned by userspace; the kernel only zeroes it at thread start.
    /// Present iff kernel_version >= 2.
    pub libc_tcb: u64,
}

// The C library hard-codes this offset in its thread-pointer accessor
// (e.g. `mov %fs:0x58, %rax`); keep it pinned.
const _: () = assert!(core::mem::offset_of!(UserThreadControlBlock, libc_tcb) == 0x58);

#[cfg(all(target_os = "motor", feature = "userspace"))]
impl UserThreadControlBlock {
    /// Raw pointer to the calling thread's UTCB (FS.base).
    ///
    /// Project fields through raw pointers without forming `&Self` or
    /// `&mut Self`. The runtime can re-enter and mutate thread-owned fields,
    /// the kernel updates `current_cpu` asynchronously, and the page is
    /// unmapped when the thread exits.
    #[inline(always)]
    pub fn raw_ptr() -> *mut Self {
        let fsbase: usize;
        // SAFETY: The kernel sets FS.base to this thread's pinned UTCB.
        // Userspace must leave it unchanged. RDFSBASE only reads the register.
        unsafe {
            core::arch::asm!(
                "rdfsbase {}",
                out(reg) fsbase,
                options(nomem, nostack, preserves_flags),
            );
        }
        debug_assert_ne!(fsbase, 0);
        core::ptr::with_exposed_provenance_mut(fsbase)
    }

    #[inline]
    pub fn this_thread_handle() -> crate::SysHandle {
        // SAFETY: Initialized by the kernel before entering userspace and
        // immutable for the thread's lifetime.
        unsafe { (&raw const (*Self::raw_ptr()).self_handle).read().into() }
    }

    #[inline]
    pub fn this_thread_tid() -> u64 {
        // SAFETY: Initialized by the kernel before entering userspace and
        // immutable for the thread's lifetime.
        unsafe { (&raw const (*Self::raw_ptr()).self_tid).read() }
    }

    #[inline]
    pub fn current_cpu() -> u32 {
        // SAFETY: Projects directly to the `AtomicU32` field without forming a
        // reference to the enclosing UTCB.
        unsafe { (*Self::raw_ptr()).current_cpu.load(Ordering::Relaxed) }
    }
}

/// Validate the byte length before looking up the calling thread's UTCB.
///
/// # Safety
/// `get_utcb` must return the calling thread's writable UTCB or a pointer
/// to an exclusive test fixture. The name must not overlap the destination.
#[cfg(any(test, all(target_os = "motor", feature = "userspace")))]
unsafe fn write_thread_name(
    name: &str,
    get_utcb: impl FnOnce() -> *mut UserThreadControlBlock,
) -> Result<(), crate::ErrorCode> {
    let bytes = name.as_bytes();
    if bytes.len() > crate::MAX_THREAD_NAME_LEN {
        return Err(moto_rt::E_INVALID_ARGUMENT);
    }

    let utcb = get_utcb();
    // The kernel discards a snapshot if it sees zero or a length change.
    // Equal lengths can still hide a mix of old and new bytes that passes UTF-8 validation.
    (&raw mut (*utcb).name_len).write_volatile(0);
    fence(Ordering::Release);
    let dst = (&raw mut (*utcb).name_bytes).cast::<u8>();
    for (i, &byte) in bytes.iter().enumerate() {
        dst.add(i).write_volatile(byte);
    }
    fence(Ordering::Release);
    (&raw mut (*utcb).name_len).write_volatile(bytes.len() as u8);

    Ok(())
}

#[cfg(all(target_os = "motor", feature = "userspace"))]
pub fn set_current_thread_name(name: &str) -> Result<(), crate::ErrorCode> {
    // SAFETY: Only the calling thread writes its own UTCB name fields.
    unsafe { write_thread_name(name, UserThreadControlBlock::raw_ptr) }
}

#[cfg(all(doctest, feature = "userspace", not(target_os = "motor")))]
mod host {
    //! The default userspace feature must never expose host TLS as a UTCB.
    //! ```compile_fail,E0599
    //! let _ = moto_sys::UserThreadControlBlock::raw_ptr;
    //! ```
    //! ```compile_fail,E0425
    //! let _ = moto_sys::set_current_thread_name;
    //! ```
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX_NAME: &str = "0123456789abcdef0123456789abcdef";
    const TOO_LONG: &str = "0123456789abcdef0123456789abcdefX";

    #[test]
    fn oversized_name_skips_utcb_lookup() {
        assert_eq!(
            unsafe { write_thread_name(TOO_LONG, || panic!("unexpected UTCB lookup")) },
            Err(moto_rt::E_INVALID_ARGUMENT)
        );
    }

    #[test]
    fn write_thread_name_boundaries_and_preservation() {
        let mut utcb = UserThreadControlBlock {
            guard: 0x1111_2222_3333_4444,
            kernel_version: 2,
            user_version: 7,
            tls: 0x5555_6666_7777_8888,
            self_handle: 0x99,
            self_tid: 0xaa,
            stack_guard: 0xbbbb_cccc_dddd_eeee,
            current_cpu: AtomicU32::new(3),
            reserved0: [0x5a; 3],
            name_len: 0,
            name_bytes: [0xa5; crate::MAX_THREAD_NAME_LEN],
            libc_tcb: 0x1234_5678_9abc_def0,
        };
        let ptr = &raw mut utcb;
        // SAFETY: This test owns the fixture and all names come from literals.
        let publish = |name| unsafe { write_thread_name(name, || ptr) };

        assert_eq!(MAX_NAME.len(), crate::MAX_THREAD_NAME_LEN);
        assert_eq!(publish(MAX_NAME), Ok(()));
        assert_eq!(utcb.name_len as usize, crate::MAX_THREAD_NAME_LEN);
        assert_eq!(&utcb.name_bytes, MAX_NAME.as_bytes());

        let utf8 = "mötör";
        assert_eq!(publish(utf8), Ok(()));
        assert_eq!(utcb.name_len as usize, utf8.len());
        assert_eq!(&utcb.name_bytes[..utf8.len()], utf8.as_bytes());

        // An oversized update must fail before mutating the published name.
        let before = utcb.name_bytes;
        assert_eq!(publish(TOO_LONG), Err(moto_rt::E_INVALID_ARGUMENT));
        assert_eq!(utcb.name_len as usize, utf8.len());
        assert_eq!(utcb.name_bytes, before);

        assert_eq!(publish(""), Ok(()));
        assert_eq!(utcb.name_len, 0);

        // Adjacent UTCB fields must never be touched.
        assert_eq!(utcb.guard, 0x1111_2222_3333_4444);
        assert_eq!(utcb.kernel_version, 2);
        assert_eq!(utcb.user_version, 7);
        assert_eq!(utcb.tls, 0x5555_6666_7777_8888);
        assert_eq!(utcb.self_handle, 0x99);
        assert_eq!(utcb.self_tid, 0xaa);
        assert_eq!(utcb.stack_guard, 0xbbbb_cccc_dddd_eeee);
        assert_eq!(utcb.current_cpu.load(Ordering::Relaxed), 3);
        assert_eq!(utcb.reserved0, [0x5a; 3]);
        assert_eq!(utcb.libc_tcb, 0x1234_5678_9abc_def0);
    }

    #[cfg(all(target_os = "motor", feature = "userspace"))]
    #[test]
    fn live_utcb_accessors_and_thread_name() {
        extern crate std;

        let main_addr = UserThreadControlBlock::raw_ptr().addr();
        let main_tid = UserThreadControlBlock::this_thread_tid();
        let main_handle = UserThreadControlBlock::this_thread_handle();
        assert_ne!(main_addr, 0);
        assert_eq!(main_addr & 15, 0);
        assert_ne!(main_tid, 0);
        assert!(!main_handle.is_none());

        std::thread::spawn(move || {
            let ptr = UserThreadControlBlock::raw_ptr();
            let addr = ptr.addr();
            assert_ne!(addr, 0);
            assert_eq!(addr & 15, 0);
            assert_ne!(addr, main_addr);

            let tid = UserThreadControlBlock::this_thread_tid();
            let handle = UserThreadControlBlock::this_thread_handle();
            assert_ne!(tid, 0);
            assert_ne!(tid, main_tid);
            assert!(!handle.is_none());
            assert_ne!(handle, main_handle);
            assert_eq!(crate::SysHandle::this_thread(), handle);
            assert_eq!(crate::current_thread(), handle);
            assert!(UserThreadControlBlock::current_cpu() < crate::num_cpus());
            assert!(crate::current_cpu() < crate::num_cpus());

            // Keep a live TLS entry across both accepted and rejected updates.
            let key = moto_rt::tls::create(None);
            let mut slot = std::boxed::Box::new(0x55aa_u64);
            let slot_ptr = (&raw mut *slot).cast::<u8>();
            unsafe { moto_rt::tls::set(key, slot_ptr) };
            assert_eq!(unsafe { moto_rt::tls::get(key) }, slot_ptr);

            let utf8 = "utcb-live-mötör";
            for (name, result, expected) in [
                (MAX_NAME, Ok(()), MAX_NAME),
                (utf8, Ok(()), utf8),
                (TOO_LONG, Err(moto_rt::E_INVALID_ARGUMENT), utf8),
                ("", Ok(()), ""),
            ] {
                assert_eq!(set_current_thread_name(name), result);
                assert_eq!(unsafe { moto_rt::tls::get(key) }, slot_ptr);
                let snap =
                    crate::SysRay::dbg_get_thread_data_v1(crate::SysHandle::SELF, tid).unwrap();
                assert_eq!(snap.thread_name(), expected);
            }
            assert_eq!(UserThreadControlBlock::raw_ptr(), ptr);
            assert_eq!(UserThreadControlBlock::this_thread_tid(), tid);
            assert_eq!(UserThreadControlBlock::this_thread_handle(), handle);
            unsafe {
                moto_rt::tls::set(key, core::ptr::null_mut());
                moto_rt::tls::destroy(key);
            }
        })
        .join()
        .unwrap();
    }
}
