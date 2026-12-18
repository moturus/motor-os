use core::alloc::{GlobalAlloc, Layout};
use moto_sys::{SysMem, sys_mem::PAGE_SIZE_SMALL};

const PAGE_4K: usize = PAGE_SIZE_SMALL as usize;

struct BackEndAllocator;

pub fn sys_alloc(size: usize) -> *mut u8 {
    let Some(alloc_size) = size.checked_next_multiple_of(PAGE_4K) else {
        return core::ptr::null_mut();
    };
    if alloc_size == 0 {
        return core::ptr::null_mut();
    }
    SysMem::alloc(PAGE_SIZE_SMALL, (alloc_size / PAGE_4K) as u64).unwrap_or(0) as *mut u8
}

unsafe impl GlobalAlloc for BackEndAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let align = layout.align();
        if align <= PAGE_4K {
            return sys_alloc(layout.size());
        }

        // `SysMem::alloc` returns 4 KiB-aligned segments and `SysMem::free`
        // requires the exact segment start. Reserve `align` extra bytes so the
        // next `align` boundary strictly above `raw` leaves at least one 4 KiB
        // page before `aligned` for the saved base. Since `align` is a page
        // multiple, sys_alloc can round the combined request once.
        let Some(alloc_size) = layout.size().checked_add(align) else {
            return core::ptr::null_mut();
        };
        let raw = sys_alloc(alloc_size);
        if raw.is_null() {
            return core::ptr::null_mut();
        }

        let raw_addr = raw as usize;
        debug_assert_eq!(raw_addr & (PAGE_4K - 1), 0);
        let aligned_addr = (raw_addr + align) & !(align - 1);
        debug_assert!(aligned_addr - raw_addr >= PAGE_4K);
        debug_assert!(aligned_addr - raw_addr <= align);
        debug_assert!(aligned_addr + layout.size() <= raw_addr + alloc_size);

        let aligned = raw.with_addr(aligned_addr);
        unsafe { (aligned as *mut usize).sub(1).write(raw_addr) };
        aligned
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let raw_addr = if layout.align() <= PAGE_4K {
            ptr as usize
        } else {
            debug_assert!(!ptr.is_null());
            debug_assert_eq!(ptr as usize & (layout.align() - 1), 0);
            let raw_addr = unsafe { (ptr as *const usize).sub(1).read() };
            debug_assert_eq!(raw_addr & (PAGE_4K - 1), 0);
            debug_assert!(raw_addr < ptr as usize && (ptr as usize - raw_addr) <= layout.align());
            raw_addr
        };
        SysMem::free(raw_addr as u64).unwrap();
    }
}

static BACK_END: BackEndAllocator = BackEndAllocator;

/// The process allocator. Every thread that has allocated holds a private
/// cache in its thread block (see `rt_tls`), which the global allocator
/// below consults; the runtime's own bookkeeping uses `FRUSA` directly.
pub(crate) static FRUSA: frusa::Frusa4K = frusa::Frusa4K::new(&BACK_END);

/// `FRUSA` through the calling thread's cache. A thread gets its block on
/// its first allocation; until then, and for the block itself, the shared
/// path serves.
struct CachedAlloc;

#[global_allocator]
static GLOBAL: CachedAlloc = CachedAlloc;

unsafe impl GlobalAlloc for CachedAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match super::rt_tls::thread_cache() {
            Some(cache) => unsafe { FRUSA.alloc_cached(cache, layout) },
            None => unsafe { FRUSA.alloc(layout) },
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        match super::rt_tls::existing_thread_cache() {
            Some(cache) => unsafe { FRUSA.dealloc_cached(cache, ptr, layout) },
            None => unsafe { FRUSA.dealloc(ptr, layout) },
        }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        match super::rt_tls::thread_cache() {
            Some(cache) => unsafe { FRUSA.realloc_cached(cache, ptr, layout, new_size) },
            None => unsafe { FRUSA.realloc(ptr, layout, new_size) },
        }
    }
}

/// Slack -- pages the slabs hold beyond what is in use -- tolerated before
/// the housekeeping resident returns it to the kernel. Frusa reclaims only
/// on explicit request, so without this a burst of small allocations stays
/// resident forever: a listener flood left sys-io holding ~76 MB of freed
/// slab memory (2026-08-15 probe, networking-remaining-steps.md step 2).
const RECLAIM_SLACK_BYTES: usize = 1 << 20;

/// The housekeeping resident, spawned with the process's IO runtime thread
/// (a process without one allocates too little to matter). Low free physical
/// memory (below 4 MiB) drops the threshold to a single page, so every
/// process gives back what it can.
///
/// A reclaim pass write-locks each slab it shrinks against concurrent
/// allocation, so the cadence stays coarse; the pass itself skips slabs
/// with less than a page of slack. Blocks held privately by a thread's
/// cache are never reclaimed; they return when that thread exits.
pub(crate) async fn reclaim_resident() {
    const TICK: core::time::Duration = core::time::Duration::from_secs(5);
    loop {
        moto_sdk::async_runtime::sleep(TICK).await;

        let stats = FRUSA.stats();
        // Metadata is never reclaimed; counting its slack would make every
        // tick call reclaim() to free nothing.
        let slack = stats
            .allocated_from_fallback
            .saturating_sub(stats.allocated_metadata)
            .saturating_sub(stats.in_use.saturating_sub(stats.in_use_metadata));
        let threshold = if moto_sys::low_memory() {
            moto_sys::sys_mem::PAGE_SIZE_SMALL as usize
        } else {
            RECLAIM_SLACK_BYTES
        };
        if slack >= threshold {
            FRUSA.reclaim();
        }
    }
}

// Layout accepts zero-sized blocks. GlobalAlloc requires a nonzero size,
// including the new size of a realloc.
fn allocation_layout(size: u64, align: u64) -> Option<Layout> {
    if size == 0 {
        return None;
    }
    Layout::from_size_align(size as usize, align as usize).ok()
}

pub unsafe extern "C" fn alloc(size: u64, align: u64) -> u64 {
    if align == 0 {
        sys_alloc(size as usize) as usize as u64
    } else {
        let Some(layout) = allocation_layout(size, align) else {
            return 0;
        };
        unsafe { GLOBAL.alloc(layout) as usize as u64 }
    }
}

pub unsafe extern "C" fn alloc_zeroed(size: u64, align: u64) -> u64 {
    if align == 0 {
        sys_alloc(size as usize) as usize as u64
    } else {
        let Some(layout) = allocation_layout(size, align) else {
            return 0;
        };
        unsafe { GLOBAL.alloc_zeroed(layout) as usize as u64 }
    }
}

pub unsafe extern "C" fn dealloc(ptr: u64, size: u64, align: u64) {
    if align == 0 {
        SysMem::free(ptr).unwrap();
        return;
    }
    let layout = allocation_layout(size, align).expect("invalid deallocation layout");
    unsafe { GLOBAL.dealloc(ptr as *mut u8, layout) }
}

pub unsafe extern "C" fn realloc(ptr: u64, size: u64, align: u64, new_size: u64) -> u64 {
    // Raw mappings (align == 0) have no allocation layout and cannot resize.
    let Some(layout) = allocation_layout(size, align) else {
        return 0;
    };
    if allocation_layout(new_size, align).is_none() {
        return 0;
    }
    unsafe { GLOBAL.realloc(ptr as usize as *mut u8, layout, new_size as usize) as usize as u64 }
}

pub extern "C" fn release_handle(handle: u64) -> moto_rt::ErrorCode {
    match moto_sys::SysObj::put(handle.into()) {
        Ok(()) => moto_rt::E_OK,
        Err(err) => err,
    }
}
