use core::sync::atomic::{fence, AtomicU64, Ordering};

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
    KernelStaticPage::get()
        .free_pages
        .load(core::sync::atomic::Ordering::Relaxed)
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

// Describes a static per-thread page shared between the kernel and the thread.
// Usually resides at the top of the stack and is pointed at by FS register on x64.
// Writable by the userspace.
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
    pub current_cpu: core::sync::atomic::AtomicU32,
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

impl UserThreadControlBlock {
    #[cfg(feature = "userspace")]
    pub fn get_mut() -> &'static mut Self {
        // Safety: the OS is supposed to have taken care of this.
        // The userspace MUST NOT write to FS register.
        unsafe {
            let mut fsbase: u64;
            core::arch::asm!("rdfsbase {}", out(reg) fsbase, options(nostack, preserves_flags));
            (fsbase as usize as *mut Self).as_mut().unwrap()
        }
    }

    #[cfg(feature = "userspace")]
    pub fn get() -> &'static Self {
        Self::get_mut()
    }

    #[cfg(feature = "userspace")]
    pub fn this_thread_handle() -> crate::SysHandle {
        Self::get().self_handle.into()
    }

    #[cfg(feature = "userspace")]
    pub fn this_thread_tid() -> u64 {
        Self::get().self_tid
    }

    pub fn get_thread_name(&self) -> &str {
        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
        let name_len = self.name_len as usize;
        if name_len > crate::MAX_THREAD_NAME_LEN {
            return "";
        }

        core::sync::atomic::fence(core::sync::atomic::Ordering::AcqRel);
        core::str::from_utf8(&self.name_bytes[0..name_len]).unwrap_or("")
    }
}

#[cfg(feature = "userspace")]
pub fn set_current_thread_name(name: &str) -> Result<(), crate::ErrorCode> {
    let bytes = name.as_bytes();
    if bytes.len() > crate::MAX_THREAD_NAME_LEN {
        return Err(moto_rt::E_INVALID_ARGUMENT);
    }

    let utcb = UserThreadControlBlock::get_mut();

    // Carefully order writes because reads can happen concurrently.
    utcb.name_len = 0;
    core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
    utcb.name_bytes[0..bytes.len()].copy_from_slice(bytes);
    core::sync::atomic::fence(core::sync::atomic::Ordering::AcqRel);
    utcb.name_len = bytes.len() as u8;
    core::sync::atomic::fence(core::sync::atomic::Ordering::Release);

    Ok(())
}
