// Virtual memory management.

/*
    x64 Note: all kernel memory (excluding the full physical map) is mapped such that it
              is covered by a single L3 page table, so that the single L4 PTE can be
              installed into the UPT (user page table) to cover the kernel.

              This way all UPTs also have access to kernel memory when in ring 0, so that
              TLB invalidation/flushes are needed only on context switches between user
              processes, but not in normal syscalls, interrupts, and context switches
              between threads of the same process.

              TODO: actually make this happen; ATM we do PT flushes on all kernel/user
              context switches.

              TBD: do we also keep the full physical memory map in UPTs?
*/

use super::phys::Frame;
use super::slab::*;
use super::virt_intrusive::SegmentMap;
use super::virt_intrusive::VmemSegment;
use super::*;
use crate::util::LockGuard;
use crate::util::SpinLock;
use crate::util::StaticRef;
use crate::util::UnsafeRef;
use crate::xray::stats::MemStats;

use core::marker::PhantomPinned;
use core::sync::atomic::AtomicU64;

use crate::arch::paging::PAGING_DIRECT_MAP_OFFSET;

use super::{AllocationClass, AllocationFailure};
use alloc::sync::Arc;

const ONE_GB: u64 = 1u64 << 30;

// Most (all?) of the regions below are too large for our small kernel.
// But we have reserved 515GB for the kernel to keep it in a single L3 PT,
// so let's have these regions large enough to not think about it too much.

pub const VMEM_KERNEL_CODE_START: u64 = super::PAGING_DIRECT_MAP_OFFSET + super::KERNEL_PHYS_START;
const _: () = assert!(VMEM_KERNEL_CODE_START == 0x400001000000);
pub const VMEM_KERNEL_DATA_START: u64 = super::PAGING_DIRECT_MAP_OFFSET - (512 * super::ONE_GB);

// NOTE: all of kernel offsets below are relative to VMEM_KERNEL_DYNAMIC_START.
const VMEM_KSTATIC_START: u64 = VMEM_KERNEL_DATA_START + 4 * ONE_GB;
const VMEM_KSTATIC_END: u64 = VMEM_KSTATIC_START + 4 * ONE_GB; // 8 GB

const VMEM_KSTACKS_START: u64 = VMEM_KSTATIC_END;
const VMEM_KSTACKS_END: u64 = VMEM_KSTACKS_START + 8 * ONE_GB; // 16 GB

const VMEM_KHEAP_START: u64 = VMEM_KSTACKS_END;
const _: () = assert!(VMEM_KHEAP_START == 0x3F8400000000);
const VMEM_KHEAP_END: u64 = VMEM_KHEAP_START + 8 * ONE_GB; // 24 GB

const VMEM_K_MMIO_START: u64 = VMEM_KHEAP_END;
const VMEM_K_MMIO_END: u64 = VMEM_K_MMIO_START + ONE_GB; // 25 GB

const VMEM_K_SLABS_START: u64 = VMEM_K_MMIO_END; // 25GB
const VMEM_K_SLABS_END: u64 = VMEM_K_SLABS_START + 7 * ONE_GB; // 32 GB

// Init copies sys-io bytes from initrd here, as initrd memory may get reused.
pub const VMEM_K_SYS_IO_START: u64 = VMEM_K_SLABS_END; // 32 GB

// User virtual addresses start at zero and can go up to VMEM_USER_END.
const VMEM_USER_END: u64 = moto_sys::USERSPACE_REGION_END;

// Note: the address below must NOT be in the L4 region that is used by
//       the kernel, as we will either have to give the userspace access
//       to it, or will get #PF.
const KERNEL_STATIC_SHARED_PAGE_USER_VADDR: u64 = VMEM_KERNEL_DATA_START - PAGE_SIZE_MID;
const PROCESS_STATIC_SHARED_PAGE_USER_VADDR: u64 =
    KERNEL_STATIC_SHARED_PAGE_USER_VADDR - PAGE_SIZE_MID;

const _: () = assert!(moto_sys::KernelStaticPage::PAGE_SIZE == PAGE_SIZE_SMALL);
const _: () = assert!(moto_sys::KernelStaticPage::VADDR == KERNEL_STATIC_SHARED_PAGE_USER_VADDR);
const _: () = assert!(moto_sys::ProcessStaticPage::PAGE_SIZE == PAGE_SIZE_SMALL);
const _: () = assert!(core::mem::size_of::<moto_sys::ProcessStaticPage>() == 32);
const _: () = assert!(moto_sys::ProcessStaticPage::VADDR == PROCESS_STATIC_SHARED_PAGE_USER_VADDR);
const _: () = assert!(
    moto_sys::ProcessStaticPage::VADDR >= moto_sys::CUSTOM_USERSPACE_REGION_END
        && moto_sys::ProcessStaticPage::VADDR + PAGE_SIZE_SMALL <= VMEM_KERNEL_DATA_START
);
const _: () =
    assert!(core::mem::align_of::<moto_sys::ProcessStaticPage>() as u64 <= PAGE_SIZE_SMALL);

pub const fn kernel_vmem_offset() -> u64 {
    VMEM_KERNEL_DATA_START
}

pub fn kernel_mem_stats() -> Arc<MemStats> {
    KERNEL_ADDRESS_SPACE.mem_stats()
}

pub fn is_kernel_addr(vmem_addr: u64) -> bool {
    vmem_addr >= kernel_vmem_offset() // VMEM_USER_END
}

pub fn is_kernel_ip(vmem_addr: u64) -> bool {
    vmem_addr >= VMEM_KERNEL_CODE_START
}

// Only for the running stack, whose mapping stays live after we drop the lock.
pub(crate) fn kernel_stack_top(rsp: u64) -> Option<u64> {
    if !(VMEM_KSTACKS_START..VMEM_KSTACKS_END).contains(&rsp) {
        // x64.kloader aligns AP stacks and the BSP stack top to 16 KiB.
        // We can still be on one of these after memory_initialized().
        return (rsp < KERNEL_PHYS_START && !cpu_initialized())
            .then(|| align_up(rsp + 1, 16 * 1024));
    }

    let Some(stacks) = KERNEL_ADDRESS_SPACE.kernel_stacks.used_segments.try_lock() else {
        // A panic may have interrupted a stack allocation. The current page
        // is still safe to walk, and guards always start on page boundaries.
        return Some(align_up(rsp + 1, PAGE_SIZE_SMALL));
    };
    let stack = stacks.find(rsp)?.segment();
    let top = stack.end() - PAGE_SIZE_SMALL;
    (stack.start + PAGE_SIZE_SMALL <= rsp && rsp < top).then_some(top)
}

pub fn is_user(vmem_addr: u64) -> bool {
    vmem_addr < VMEM_USER_END
        || (moto_sys::CUSTOM_USERSPACE_REGION_START..moto_sys::CUSTOM_USERSPACE_REGION_END)
            .contains(&vmem_addr)
}

pub fn init() {
    KERNEL_ADDRESS_SPACE.set(KernelAddressSpace::new());
    // Userspace reads the live free-page count from the shared page.
    super::phys::publish_free_pages(&get_kernel_static_page().free_pages);
}

pub fn get_kernel_static_page() -> &'static moto_sys::KernelStaticPage {
    KERNEL_ADDRESS_SPACE.get_static_shared_page()
}

fn new_boot_random_id() -> u64 {
    assert!(
        x86::cpuid::CpuId::new()
            .get_feature_info()
            .is_some_and(|info| info.has_rdrand()),
        "boot identity requires RDRAND"
    );
    // Use the runtime's bounded hardware-reseed allowance; zero marks an older
    // kernel without boot identity support and must never be published.
    for _ in 0..10 {
        if let Ok(id @ 1..) = moto_sys::rdrand() {
            return id;
        }
    }
    panic!("RDRAND did not provide a nonzero boot identity");
}

// The most pages one slab takes; a `Frame` slab with its refcounts takes 21.
pub(super) const MAX_SLAB_PAGES: usize = 32;

/// The backing of one kernel slab: `num_pages` fresh pages mapped at the
/// next slab address, or `E_OUT_OF_MEMORY` with every page given back, also
/// once the region, which holds the descriptors of over a terabyte, is full.
/// The cursor lock is held across the mapping and the cursor advances only
/// on success, so a failed growth leaves no gap in the region.
/// Physical pages and page-table growth use the supplied recipient's class,
/// even though the slab's virtual region belongs to the kernel.
pub(super) fn map_slab_pages(
    num_pages: u64,
    class: AllocationClass,
) -> Result<u64, AllocationFailure> {
    let num_pages = num_pages as usize;
    assert!(num_pages <= MAX_SLAB_PAGES);
    let mut cursor = KERNEL_ADDRESS_SPACE.next_slab_addr.lock(line!());
    let start = *cursor;
    let size = (num_pages as u64) << PAGE_SIZE_SMALL_LOG2;
    if start + size > VMEM_K_SLABS_END {
        return Err(moto_rt::E_OUT_OF_MEMORY.into());
    }
    let vaddr = |idx: usize| start + ((idx as u64) << PAGE_SIZE_SMALL_LOG2);

    // The pages first, so that running short of them, the usual failure,
    // costs no TLB shootdown.
    let mut pages = [0_u64; MAX_SLAB_PAGES];
    for taken in 0..num_pages {
        match super::phys::phys_allocate_frameless(PageType::SmallPage, class) {
            Ok(phys) => pages[taken] = phys,
            Err(err) => {
                free_slab_pages(&pages[..taken]);
                return Err(err);
            }
        }
    }
    let table = &KERNEL_ADDRESS_SPACE.base.page_table;
    let options = MappingOptions::READABLE | MappingOptions::WRITABLE;
    for (idx, phys) in pages[..num_pages].iter().enumerate() {
        if let Err(err) = table.map_page(*phys, vaddr(idx), PageType::SmallPage, options, class) {
            let mapped = pages[..idx].iter().enumerate();
            table.unmap_pages(mapped.map(|(done, phys)| (*phys, vaddr(done), PageType::SmallPage)));
            free_slab_pages(&pages[..num_pages]);
            return Err(err);
        }
    }
    *cursor = start + size;
    Ok(start)
}

fn free_slab_pages(pages: &[u64]) {
    for phys in pages {
        super::phys::phys_deallocate_frameless(*phys, PageType::SmallPage);
    }
}

#[derive(Debug, PartialEq, Copy, Clone)]
pub enum VmemKind {
    Unassigned = 0,
    KernelBoot, // Allocated at boot time. Not managed later.
    KernelMM,   // A special frame-less and page-less "raw" memory region to manage MM slabs.
    KernelMMIO,
    KernelHeap,
    KernelStack,
    KernelStatic, // For things like entry pages, GS, etc.
    User,
    UserStack,
    Unmapped,
}

#[derive(Debug, PartialEq, Copy, Clone)]
pub enum VaddrMapStatus {
    Unallocated,
    Unmapped,
    ZeroPageMapped,
    Mmio,
    Private(u64),
    Shared(u64),
}

impl VaddrMapStatus {
    pub fn is_private(&self) -> bool {
        matches!(*self, Self::Private(_))
    }

    pub fn is_shared(&self) -> bool {
        matches!(*self, Self::Shared(_))
    }
}

pub(crate) fn vmem_allocate_pages(
    kind: VmemKind,
    num_pages: u64,
    class: AllocationClass,
) -> Result<MemorySegment, AllocationFailure> {
    KERNEL_ADDRESS_SPACE.vmem_allocate_pages(kind, num_pages, class)
}

/// Read-only kernel-static mapping of reserved physical pages (see
/// `VmemRegion::map_reserved_pages`).
pub(crate) fn vmem_map_reserved_pages(
    phys_start: u64,
    num_pages: u64,
) -> Result<MemorySegment, AllocationFailure> {
    KERNEL_ADDRESS_SPACE.kernel_static.map_reserved_pages(
        phys_start,
        num_pages,
        MappingOptions::READABLE,
    )
}

pub fn vmem_free(addr: u64, kind: VmemKind) -> u64 {
    KERNEL_ADDRESS_SPACE.free(addr, kind)
}

pub fn vaddr_map_status(vmem_addr: u64) -> VaddrMapStatus {
    KERNEL_ADDRESS_SPACE.vaddr_map_status(vmem_addr)
}

// Huge-mapping events, cumulative and including later undone maps: a
// successful huge PTE installation, and a candidate served small (also the
// candidates skipped after the first refusal). Produced once huge pages map.
pub(crate) static HUGE_PAGES_MAPPED: AtomicU64 = AtomicU64::new(0);
pub(crate) static HUGE_FALLBACKS: AtomicU64 = AtomicU64::new(0);

// The first `align`-aligned start of `size` bytes inside [gap_start,
// gap_end), with checked arithmetic and an exact end bound.
fn aligned_start(gap_start: u64, gap_end: u64, size: u64, align: u64) -> Option<u64> {
    debug_assert!(align.is_power_of_two());
    let start = gap_start.checked_add(align - 1)? & !(align - 1);
    let end = start.checked_add(size)?;
    (end <= gap_end).then_some(start)
}

#[cfg(debug_assertions)]
pub(crate) fn self_test() {
    let (small, mid) = (PAGE_SIZE_SMALL, PAGE_SIZE_MID);
    // Empty region, append and gap placement all reduce to this: an exact
    // fit, an aligned fit, a gap one byte short, and an aligned gap that is
    // too narrow once its start is rounded up.
    assert_eq!(aligned_start(0, 2 * small, small, small), Some(0));
    assert_eq!(aligned_start(small, 2 * small, small, small), Some(small));
    assert_eq!(aligned_start(small, 2 * small, 2 * small, small), None);
    assert_eq!(aligned_start(small, 2 * small - 1, small, small), None);
    assert_eq!(aligned_start(small, 4 * mid, small, mid), Some(mid));
    assert_eq!(aligned_start(mid + 1, 6 * mid, 2 * mid, mid), Some(2 * mid));
    assert_eq!(aligned_start(mid + 1, 4 * mid - 1, 2 * mid, mid), None);
    assert_eq!(aligned_start(mid, 3 * mid, 2 * mid, mid), Some(mid));
    assert_eq!(aligned_start(u64::MAX - 100, u64::MAX, small, small), None);
    assert_eq!(
        aligned_start(u64::MAX - small + 1, u64::MAX, 1, small),
        Some(u64::MAX - small + 1)
    );
    assert_eq!(
        aligned_start(u64::MAX - small + 1, u64::MAX, small, small),
        None
    );

    // The creation policy never reaches a page; guard handling is unchanged.
    use super::virt_intrusive::page_mapping_options;
    let rw = MappingOptions::READABLE | MappingOptions::WRITABLE;
    let eligible = rw | MappingOptions::HUGE_ELIGIBLE;
    assert_eq!(page_mapping_options(eligible, 0, 4), rw);
    assert_eq!(page_mapping_options(eligible, 3, 4), rw);
    let guarded = eligible | MappingOptions::GUARD | MappingOptions::LAZY;
    assert_eq!(page_mapping_options(guarded, 0, 4), MappingOptions::empty());
    assert_eq!(page_mapping_options(guarded, 3, 4), MappingOptions::empty());
    assert_eq!(page_mapping_options(guarded, 1, 4), rw);
    let stack = rw | MappingOptions::GUARD | MappingOptions::LAZY | MappingOptions::USER_STACK;
    assert_eq!(page_mapping_options(stack, 0, 4), MappingOptions::empty());
    assert_eq!(page_mapping_options(stack, 2, 4), rw);
    assert_eq!(
        page_mapping_options(rw | MappingOptions::LAZY, 2, 4),
        rw | MappingOptions::LAZY
    );
    crate::raw_log!("virt placement tests PASS");
}

pub(super) struct VmemRegion {
    segment: MemorySegment, // never changes, once set
    bytes_used: AtomicU64,
    // pub(super) used_segments: spin::Mutex<BTreeMap<u64, VmemSegment>>,
    pub(super) used_segments: SpinLock<SegmentMap>,
    pub(super) address_space: UnsafeRef<AddressSpaceBase>,
}

#[cfg(debug_assertions)]
impl Drop for VmemRegion {
    fn drop(&mut self) {
        assert_eq!(self.bytes_used.load(Ordering::Relaxed), 0);
        assert!(self.used_segments.lock(line!()).is_empty());
    }
}

impl VmemRegion {
    fn allocation_class(&self) -> AllocationClass {
        unsafe { self.address_space.get() }.allocation_class()
    }
    fn new(segment: MemorySegment) -> Self {
        VmemRegion {
            segment,
            bytes_used: AtomicU64::new(0),
            used_segments: SpinLock::new(SegmentMap::default()),
            address_space: UnsafeRef::const_default(),
        }
    }

    fn vaddr_map_status(&self, vmem_addr: u64) -> VaddrMapStatus {
        if !self.segment.contains(vmem_addr) {
            return VaddrMapStatus::Unallocated;
        }

        let segments = self.used_segments.lock(line!());
        if let Some(segment) = segments.find(vmem_addr) {
            debug_assert!(segment.segment().contains(vmem_addr));
            return segment.vaddr_map_status(vmem_addr);
        }
        // match segments.range(vmem_addr..).next() {
        //     Some((_, seg)) => {
        //         if seg.segment().contains(vmem_addr) {
        //             return seg.vaddr_map_status(vmem_addr);
        //         }
        //     }
        //     None => {}
        // }

        // match segments.range(..vmem_addr).next_back() {
        //     Some((_, seg)) => {
        //         if seg.segment().contains(vmem_addr) {
        //             return seg.vaddr_map_status(vmem_addr);
        //         }
        //     }
        //     None => {}
        // }

        VaddrMapStatus::Unallocated
    }

    fn pin_user_page(
        &self,
        addr: u64,
        access: MappingOptions,
    ) -> Result<(SlabArc<Frame>, u64), super::user_copy::UserCopyError> {
        let segments = self.used_segments.lock(line!());
        segments
            .find(addr)
            .ok_or(moto_rt::E_INVALID_ARGUMENT)?
            .pin_user_page(addr, access)
    }

    #[allow(unused)]
    pub(super) fn free(&self, addr: u64) -> Result<u64, moto_sys::ErrorCode> {
        if !self.segment.contains(addr) {
            return Err(moto_rt::E_INVALID_ARGUMENT);
        }

        let mut segments = self.used_segments.lock(line!());
        self.free_locked(&mut segments, addr)
    }

    pub(super) fn free_user_stack(&self, addr: u64) -> Result<u64, moto_sys::ErrorCode> {
        if !self.segment.contains(addr) {
            return Err(moto_rt::E_INVALID_ARGUMENT);
        }

        let mut segments = self.used_segments.lock(line!());
        self.free_matching_locked(&mut segments, addr, true)
    }

    fn free_locked(
        &self,
        segments: &mut SegmentMap,
        addr: u64,
    ) -> Result<u64, moto_sys::ErrorCode> {
        self.free_matching_locked(segments, addr, false)
    }

    fn free_matching_locked(
        &self,
        segments: &mut SegmentMap,
        addr: u64,
        user_stack: bool,
    ) -> Result<u64, moto_sys::ErrorCode> {
        if !segments
            .get(&addr)
            .is_some_and(|seg| seg.is_user_stack() == user_stack)
        {
            return Err(moto_rt::E_INVALID_ARGUMENT);
        }
        let deleted = segments.remove(addr).unwrap();
        let sz = VmemSegment::unmap(deleted); // Consumes deleted.
        self.stats_sub(sz);
        Ok(sz)
    }

    /// Frees the segments starting at `starts`, which must all exist, with
    /// one TLB flush for all of them. `starts` is drained under the region
    /// lock, except for its first item.
    fn free_segments(&self, starts: impl Iterator<Item = u64>) {
        let mut starts = starts.peekable();
        if starts.peek().is_none() {
            return; // Nothing to free: the region lock is not needed.
        }
        let mut segments = self.used_segments.lock(line!());
        self.stats_sub(segments.unmap_segments(starts));
    }

    // Takes freed segments' bytes off the region and its address space.
    fn stats_sub(&self, bytes: u64) {
        self.bytes_used.fetch_sub(bytes, Ordering::Relaxed);
        unsafe { self.address_space.get() }
            .mem_stats
            .sub(bytes >> PAGE_SIZE_SMALL_LOG2);
    }

    #[cfg(debug_assertions)]
    pub(super) fn is_closed(&self) -> bool {
        self.used_segments.lock(line!()).is_closed()
    }

    // Terminal: frees every segment and closes the region under its lock,
    // so that a later reservation is refused. A second call is a no-op.
    fn clear(&self) {
        let mut segments = self.used_segments.lock(line!());

        while let Some(deleted) = segments.pop_first() {
            self.stats_sub(VmemSegment::unmap(deleted)); // Consumes deleted.
        }

        segments.clear();
    }

    pub(super) fn allocate_pages(
        &self,
        num_pages: u64,
        mapping_options: MappingOptions,
    ) -> Result<MemorySegment, AllocationFailure> {
        let mut segments = self.used_segments.lock(line!());
        self.allocate_pages_locked(&mut segments, num_pages, mapping_options, None, None)
    }

    fn allocate_pages_for(
        &self,
        num_pages: u64,
        mapping_options: MappingOptions,
        class: AllocationClass,
    ) -> Result<MemorySegment, AllocationFailure> {
        let mut segments = self.used_segments.lock(line!());
        self.allocate_pages_locked(&mut segments, num_pages, mapping_options, Some(class), None)
    }

    fn allocate_pages_locked(
        &self,
        segments: &mut SegmentMap,
        num_pages: u64,
        mapping_options: MappingOptions,
        class: Option<AllocationClass>,
        shared_with: Option<&AddressSpaceBase>,
    ) -> Result<MemorySegment, AllocationFailure> {
        debug_assert!(!self.address_space.is_null());
        if segments.is_closed() {
            return Err(moto_rt::E_BAD_HANDLE.into());
        }
        let Some(size) = num_pages
            .checked_mul(PAGE_SIZE_SMALL)
            .filter(|&size| size > 0)
        else {
            return Err(moto_rt::E_INVALID_ARGUMENT.into());
        };
        segments.ensure_free_node(class.unwrap_or_else(|| self.allocation_class()))?;
        // Huge-eligible segments start on a 2 MiB boundary, whether or not
        // any candidate ends up huge.
        let align = if mapping_options.contains(MappingOptions::HUGE_ELIGIBLE) {
            PAGE_SIZE_MID
        } else {
            PAGE_SIZE_SMALL
        };
        let region_start = self.segment.start.max(PAGE_SIZE_SMALL);
        let region_end = self.segment.end();

        // Appending is the fastest. A map whose segments were all freed still
        // holds its node slabs, so the last segment, not the map, says
        // whether the region is empty.
        let mut start = match segments.last_segment() {
            None => aligned_start(region_start, region_end, size, align),
            Some(last_seg) => aligned_start(last_seg.segment().end(), region_end, size, align),
        };
        if start.is_none() {
            // The worst case: find a gap in the middle. This is a linear
            // search, but regions should be large enough to make this rare.
            let mut gap_start = region_start;
            for seg in segments.iter() {
                let next = seg.vmem_segment().segment();
                start = aligned_start(gap_start, next.start, size, align);
                if start.is_some() {
                    break;
                }
                gap_start = next.end();
            }
        }

        let Some(start) = start else {
            // A process can exhaust its own address space at will; that is
            // its error, not a kernel event.
            log::debug!(
                "vmem_allocate: have 0x{:x}, in use 0x{:x}, need 0x{:x}: no gap: OOM",
                self.segment.size,
                self.bytes_used.load(Ordering::Relaxed),
                size
            );
            return Err(moto_rt::E_OUT_OF_MEMORY.into());
        };

        let mut seg = VmemSegment::new(MemorySegment { start, size }, self, mapping_options, class);
        seg.allocate_pages(shared_with)?;
        self.bytes_used.fetch_add(size, Ordering::Relaxed);

        segments.insert(seg);

        unsafe { self.address_space.get() }.mem_stats.add(num_pages);

        Ok(MemorySegment { start, size })
    }

    // Maps `num_pages` physical pages at `phys_start`, already reserved in
    // the physical allocator, into a new segment that adopts them as its
    // frames. Boot-time only: a failure leaves the segment half built.
    pub(super) fn map_reserved_pages(
        &self,
        phys_start: u64,
        num_pages: u64,
        mapping_options: MappingOptions,
    ) -> Result<MemorySegment, AllocationFailure> {
        debug_assert_eq!(0, phys_start & (PAGE_SIZE_SMALL - 1));
        let mut segments = self.used_segments.lock(line!());
        let memory_segment = self.allocate_pages_locked(
            &mut segments,
            num_pages,
            MappingOptions::empty(),
            None,
            None,
        )?;
        let vmem_segment = segments.get_mut(&memory_segment.start).unwrap();
        let mut virt_addr = memory_segment.start;
        let mut phys_addr = phys_start;
        let options = mapping_options | MappingOptions::DONT_ZERO;
        for _ in 0..num_pages {
            let frame = super::phys::adopt_frame(phys_addr)?;
            unsafe {
                self.address_space.get().page_table.map_page(
                    phys_addr,
                    virt_addr,
                    PageType::SmallPage,
                    options,
                    self.allocation_class(),
                )?;
            }
            vmem_segment.set_frame(virt_addr, frame, options);
            virt_addr += PAGE_SIZE_SMALL;
            phys_addr += PAGE_SIZE_SMALL;
        }

        Ok(memory_segment)
    }

    fn allocate_contiguous_pages(
        &self,
        num_pages: u64,
        mapping_options: MappingOptions,
    ) -> Result<MemorySegment, AllocationFailure> {
        let mut frames: alloc::vec::Vec<SlabArc<Frame>> =
            super::phys::phys_allocate_contiguous_frames(
                PageType::SmallPage,
                num_pages,
                self.allocation_class(),
            )?;

        #[cfg(debug_assertions)]
        {
            assert!(!frames.is_empty());

            let mut prev_kind = None;
            let mut prev_start = None;

            for frame in &frames {
                let kind = frame.get().unwrap().kind();
                let start = frame.get().unwrap().start();

                if let Some(prev) = prev_kind {
                    assert_eq!(prev, kind);
                }
                if let Some(prev) = prev_start {
                    assert_eq!(prev + kind.page_size(), start);
                }

                prev_kind = Some(kind);
                prev_start = Some(start);
            }
        }

        // Do not expose a reservation that unmap can remove before mapping completes.
        let mut segments = self.used_segments.lock(line!());
        let memory_segment = self.allocate_pages_locked(
            &mut segments,
            num_pages,
            MappingOptions::empty(),
            None,
            None,
        )?;
        let vmem_segment = segments.get_mut(&memory_segment.start).unwrap();
        let mut virt_addr = vmem_segment.segment().start;
        for idx in 0..num_pages {
            let frame = frames[idx as usize].take();

            let result = unsafe {
                self.address_space.get().page_table.map_page(
                    frame.get().unwrap().start(),
                    virt_addr,
                    PageType::SmallPage,
                    mapping_options,
                    self.allocation_class(),
                )
            };
            if let Err(err) = result {
                // Unmap the successful prefix before its frames can be freed.
                self.free_locked(&mut segments, memory_segment.start)
                    .unwrap();
                return Err(err);
            }

            vmem_segment.set_frame(virt_addr, frame, mapping_options);
            virt_addr += PAGE_SIZE_SMALL;
        }

        Ok(memory_segment)
    }

    pub(super) fn mmio_map(
        &self,
        phys_addr: u64,
        num_pages: u64,
        user: bool,
    ) -> Result<MemorySegment, AllocationFailure> {
        // Reservation, mapping and rollback share the same lock as unmap.
        let mut segments = self.used_segments.lock(line!());
        let memory_segment = self.allocate_pages_locked(
            &mut segments,
            num_pages,
            MappingOptions::empty(),
            None,
            None,
        )?;
        let virt_addr = memory_segment.start;
        let segment = segments.get_mut(&virt_addr).unwrap();
        let size = segment.segment().size;
        let result = segment.mmio_map(phys_addr, user);
        if result.is_err() {
            // Tear down the mapped prefix before releasing the reservation lock.
            assert_eq!(self.free_locked(&mut segments, virt_addr).unwrap(), size);
            #[cfg(debug_assertions)]
            {
                assert!(segments.find(virt_addr).is_none());
                let pt = &unsafe { self.address_space.get() }.page_table;
                for offset in (0..size).step_by(PAGE_SIZE_SMALL as usize) {
                    assert!(pt.virt_to_phys(virt_addr + offset).is_none());
                }
            }
        }
        result.map(|()| memory_segment)
    }

    fn allocate_user_fixed(
        &self,
        vaddr_start: u64,
        num_pages: u64,
        mapping_options: MappingOptions,
    ) -> Result<MemorySegment, AllocationFailure> {
        let mut segments = self.used_segments.lock(line!());
        self.allocate_user_fixed_locked(&mut segments, vaddr_start, num_pages, mapping_options)
    }

    fn allocate_user_fixed_locked(
        &self,
        segments: &mut SegmentMap,
        vaddr_start: u64,
        num_pages: u64,
        mapping_options: MappingOptions,
    ) -> Result<MemorySegment, AllocationFailure> {
        debug_assert!(!self.address_space.is_null());
        if segments.is_closed() {
            return Err(moto_rt::E_BAD_HANDLE.into());
        }
        let Some(size) = num_pages
            .checked_mul(PAGE_SIZE_SMALL)
            .filter(|&size| size > 0)
        else {
            return Err(moto_rt::E_INVALID_ARGUMENT.into());
        };

        let memory_segment = MemorySegment {
            start: vaddr_start,
            size,
        };

        // The address is the caller's choice; unaligned or outside the
        // region is its error.
        if (vaddr_start & (PAGE_SIZE_SMALL - 1)) != 0
            || (vaddr_start < self.segment.start)
            || vaddr_start
                .checked_add(size)
                .is_none_or(|end| end > self.segment.end())
        {
            log::debug!("allocate_user_fixed failed for addr 0x{vaddr_start:x}");
            return Err(moto_rt::E_INVALID_ARGUMENT.into());
        }

        // Validate that there is no overlap with existing segments.
        if segments.intersects(&memory_segment) {
            log::debug!("allocate_user_fixed failed for addr 0x{vaddr_start:x}");
            return Err(moto_rt::E_INVALID_ARGUMENT.into());
        }

        segments.ensure_free_node(self.allocation_class())?;
        let mut seg = VmemSegment::new(memory_segment, self, mapping_options, None);
        seg.allocate_pages(None)?;
        self.bytes_used.fetch_add(size, Ordering::Relaxed);
        segments.insert(seg);

        unsafe { self.address_space.get() }.mem_stats.add(num_pages);

        Ok(memory_segment)
    }

    /// Runs `f` on the file-paged segment holding `addr`, under the region lock.
    fn with_file_segment<R>(
        &self,
        addr: u64,
        f: impl FnOnce(&mut super::virt_intrusive::VmemSegment) -> Result<R, AllocationFailure>,
    ) -> Result<R, AllocationFailure> {
        let mut segments = self.used_segments.lock(line!());
        match segments.find_mut(addr) {
            Some(segment) if segment.is_file_paged() => f(segment),
            _ => Err(moto_rt::E_INVALID_ARGUMENT.into()),
        }
    }

    fn fix_pagefault(&self, pf_addr: u64, error_code: u64) -> Result<(), AllocationFailure> {
        if !self.segment.contains(pf_addr) {
            return Err(moto_rt::E_INVALID_ARGUMENT.into());
        }

        let mut segments = self.used_segments.lock(line!());
        if let Some(seg) = segments.find_mut(pf_addr) {
            debug_assert!(seg.segment().contains(pf_addr));
            return seg.fix_pagefault(pf_addr, error_code);
        }

        Err(moto_rt::E_INVALID_ARGUMENT.into())
    }
}

pub(super) struct AddressSpaceBase {
    pub(super) page_table: PageTable,
    pub(super) page_allocator: super::virt_intrusive::PageAllocator,

    pub(super) mem_stats: Arc<crate::xray::stats::MemStats>,
    // 0 = unclaimed; 1/2 = claimed User/System; 255 = kernel.
    // One word publishes claim and class together, including claim rollback.
    allocation_owner: core::sync::atomic::AtomicU8,
}

impl AddressSpaceBase {
    pub(super) fn allocation_class(&self) -> AllocationClass {
        match self.allocation_owner.load(Ordering::Acquire) {
            0..=1 => AllocationClass::User,
            2 => AllocationClass::System,
            255 => AllocationClass::Kernel,
            _ => unreachable!("invalid address-space owner"),
        }
    }
    pub fn page_table(&self) -> u64 {
        self.page_table.phys_addr()
    }

    fn new(kernel: bool) -> Result<Self, AllocationFailure> {
        Ok(Self {
            allocation_owner: core::sync::atomic::AtomicU8::new(if kernel { 255 } else { 0 }),
            page_table: if kernel {
                PageTable::new_kernel_page_table()
            } else {
                PageTable::new_user_page_table()?
            },
            page_allocator: super::virt_intrusive::PageAllocator::default(),

            mem_stats: Arc::new(if kernel {
                // let stats = super::phys::PhysStats::get();
                // // log::debug and similare are not yet available.
                // crate::arch_raw_log!(
                //     "New kernel address space: s: {} m: {}",
                //     stats.small_pages_used,
                //     stats.mid_pages_used,
                // );

                // MemStats::new_with_data(stats.small_pages_used)

                // Note: while there is some (excessive) memory usage
                //       here, during boot, captured in the commented
                //       section above; it will mostly be freed
                //       later; and this freeing will not be captured
                //       properly, so it is more accurate to start with
                //       zero usage than to have ~30M of extra RAM
                //       attributed to the kernel.

                MemStats::new_kernel()
            } else {
                MemStats::new_user()
            }),
        })
    }
}

pub struct KernelAddressSpace {
    pub(super) base: AddressSpaceBase,

    kernel_static: VmemRegion,
    kernel_stacks: VmemRegion,
    kernel_heap: VmemRegion,
    kernel_mmio: VmemRegion,

    static_shared_page: UnsafeRef<moto_sys::KernelStaticPage>,
    // The next free address in the slab region; see `map_slab_pages`.
    pub(super) next_slab_addr: SpinLock<u64>,
    /// The executable pager's registry; see `uspace::pager`.
    pager: crate::uspace::pager::PagerRegistry,
    oom: crate::uspace::oom::OomState,

    _pin: PhantomPinned,
}

impl KernelAddressSpace {
    fn get_static_shared_page(&self) -> &'static moto_sys::KernelStaticPage {
        unsafe { self.static_shared_page.get() }
    }

    fn new() -> &'static mut Self {
        use alloc::boxed::Box;

        assert!(!KERNEL_ADDRESS_SPACE.is_set());

        let result = Box::leak(Box::new(KernelAddressSpace {
            kernel_static: VmemRegion::new(MemorySegment {
                start: VMEM_KSTATIC_START,
                size: VMEM_KSTATIC_END - VMEM_KSTATIC_START,
            }),
            kernel_stacks: VmemRegion::new(MemorySegment {
                start: VMEM_KSTACKS_START,
                size: VMEM_KSTACKS_END - VMEM_KSTACKS_START,
            }),
            kernel_heap: VmemRegion::new(MemorySegment {
                start: VMEM_KHEAP_START,
                size: VMEM_KHEAP_END - VMEM_KHEAP_START,
            }),
            kernel_mmio: VmemRegion::new(MemorySegment {
                start: VMEM_K_MMIO_START,
                size: VMEM_K_MMIO_END - VMEM_K_MMIO_START,
            }),
            base: AddressSpaceBase::new(true).unwrap(),

            static_shared_page: UnsafeRef::const_default(),
            next_slab_addr: SpinLock::new(VMEM_K_SLABS_START),
            pager: crate::uspace::pager::PagerRegistry::new(),
            oom: crate::uspace::oom::OomState::new(),

            _pin: PhantomPinned,
        }));

        let space = UnsafeRef::from(&result.base);

        result.kernel_heap.address_space.set_from(&space);
        result.kernel_mmio.address_space.set_from(&space);
        result.kernel_stacks.address_space.set_from(&space);
        result.kernel_static.address_space.set_from(&space);

        {
            let phys_addr =
                super::phys::phys_allocate_frameless(PageType::SmallPage, AllocationClass::Kernel)
                    .unwrap();
            let virt_addr = phys_addr + PAGING_DIRECT_MAP_OFFSET;
            super::zero_page(virt_addr, PageType::SmallPage);
            // The page is still private. In particular the allocator has no
            // reference to free_pages until virt::init publishes it.
            let page = unsafe { &mut *(virt_addr as *mut moto_sys::KernelStaticPage) };
            page.num_cpus = crate::arch::num_cpus() as u32;
            page.boot_random_id = new_boot_random_id();
            page.tsc_scale = crate::arch::time::tsc_scale();
            page.tsc_in_sec = crate::arch::time::tsc_in_sec();
            page.system_start_time_tsc = crate::arch::time::system_start_time().as_u64();
            result.static_shared_page = UnsafeRef::from(page);

            result.base.mem_stats.add(1);
            result.base.mem_stats.add_resident(1);
        }

        result
    }

    pub(super) fn static_shared_phys_addr(&self) -> u64 {
        // Safe because we carefully initialized self.static_ref.
        let virt_addr = unsafe { self.static_shared_page.get() } as *const _ as usize as u64;
        virt_addr - PAGING_DIRECT_MAP_OFFSET
    }

    pub fn mem_stats(&self) -> Arc<MemStats> {
        self.base.mem_stats.clone()
    }

    pub(super) fn vmem_allocate_pages(
        &self,
        kind: VmemKind,
        num_pages: u64,
        class: AllocationClass,
    ) -> Result<MemorySegment, AllocationFailure> {
        match kind {
            VmemKind::KernelMMIO => {
                self.kernel_mmio
                    .allocate_pages_for(num_pages, MappingOptions::empty(), class)
            }
            VmemKind::KernelHeap => {
                // assert_eq!(page_type, PageType::MidPage);
                self.kernel_heap.allocate_pages_for(
                    num_pages,
                    MappingOptions::READABLE | MappingOptions::WRITABLE | MappingOptions::DONT_ZERO,
                    class,
                )
            }
            VmemKind::KernelStack => self.kernel_stacks.allocate_pages_for(
                num_pages,
                MappingOptions::READABLE
                    | MappingOptions::WRITABLE
                    | MappingOptions::DONT_ZERO
                    | MappingOptions::GUARD,
                class,
            ),
            VmemKind::KernelStatic => self.kernel_static.allocate_pages_for(
                num_pages,
                MappingOptions::READABLE | MappingOptions::WRITABLE,
                class,
            ),
            _ => panic!(),
        }
    }

    #[allow(unused)]
    pub(super) fn free(&self, addr: u64, kind: VmemKind) -> u64 {
        match kind {
            VmemKind::KernelHeap => self.kernel_heap.free(addr).unwrap(),
            VmemKind::KernelStack => self.kernel_stacks.free(addr).unwrap(),
            VmemKind::KernelMMIO => self.kernel_mmio.free(addr).unwrap(),
            _ => panic!(),
        }
    }

    /// Frees the kernel stacks starting at `starts` with one TLB shootdown.
    pub(super) fn free_cached_stacks(&self, starts: impl Iterator<Item = u64>) {
        self.kernel_stacks.free_segments(starts)
    }

    // pub(super) fn ___free_segment(&self, addr: u64, size: u64) {
    //     self.kernel_heap.free_segment(addr, size);
    // }

    pub(super) fn vaddr_map_status(&self, vmem_addr: u64) -> VaddrMapStatus {
        let mut status = self.kernel_heap.vaddr_map_status(vmem_addr);
        if status == VaddrMapStatus::Unallocated {
            status = self.kernel_mmio.vaddr_map_status(vmem_addr);
        }
        if status == VaddrMapStatus::Unallocated {
            status = self.kernel_stacks.vaddr_map_status(vmem_addr);
        }

        status
    }

    pub(super) fn mmio_map(
        &self,
        phys_addr: u64,
        num_pages: u64,
    ) -> Result<MemorySegment, AllocationFailure> {
        self.kernel_mmio.mmio_map(phys_addr, num_pages, false)
    }
}

pub(super) static KERNEL_ADDRESS_SPACE: StaticRef<KernelAddressSpace> = StaticRef::default_const();

pub(crate) fn pager_registry() -> &'static crate::uspace::pager::PagerRegistry {
    &KERNEL_ADDRESS_SPACE.pager
}

pub(crate) fn oom_state() -> &'static crate::uspace::oom::OomState {
    &KERNEL_ADDRESS_SPACE.oom
}

// Uses the existing boot-test path, before pressure is armed. Existing user
// segments must see a claim's class; process stacks in kernel regions need an
// explicit class because their region belongs to the kernel address space.
#[cfg(debug_assertions)]
pub(super) fn allocation_role_self_test(
    space: &super::user::UserAddressSpace,
    inner: &UserAddressSpaceBase,
) {
    use AllocationClass::{System, User};
    assert_eq!(space.allocation_class(), AllocationClass::User);
    let lazy = space.alloc_user_lazy(1).unwrap();
    space.claim_for_process(System).unwrap();
    assert_eq!(space.allocation_class(), AllocationClass::System);
    assert_eq!(
        space.claim_for_process(User),
        Err(moto_rt::E_ALREADY_IN_USE.into())
    );
    assert_eq!(space.allocation_class(), AllocationClass::System);
    assert_eq!(
        inner
            .normal_memory
            .used_segments
            .lock(line!())
            .find(lazy.start)
            .unwrap()
            .allocation_class(),
        AllocationClass::System
    );
    let user_stack = space.alloc_user_stack(4).unwrap();
    let kernel_stack = space.alloc_kernel_stack(4).unwrap();
    let stacks = &KERNEL_ADDRESS_SPACE.kernel_stacks.used_segments;
    let bottom = kernel_stack.start + PAGE_SIZE_SMALL;
    let top = kernel_stack.end() - PAGE_SIZE_SMALL;
    assert_eq!(kernel_stack_top(bottom - 8), None);
    assert_eq!(kernel_stack_top(bottom), Some(top));
    assert_eq!(kernel_stack_top(top), None);
    {
        // Simulate a panic with the stack map locked. A failed try_lock
        // must leave the original guard in control.
        let _guard = stacks.lock(line!());
        assert_eq!(kernel_stack_top(bottom), Some(bottom + PAGE_SIZE_SMALL));
        assert!(stacks.try_lock().is_none());
    }
    assert_eq!(
        stacks
            .lock(line!())
            .find(kernel_stack.start)
            .unwrap()
            .allocation_class(),
        AllocationClass::System
    );
    assert_eq!(
        KERNEL_ADDRESS_SPACE.base.allocation_class(),
        AllocationClass::Kernel
    );
    space.drop_stacks(&user_stack, &Some(kernel_stack));
    space.release_claim();
    assert_eq!(space.allocation_class(), AllocationClass::User);
    for class in [User, System] {
        space.claim_for_process(class).unwrap();
        assert_eq!(space.allocation_class(), class);
        assert_eq!(
            space.claim_for_process(System),
            Err(moto_rt::E_ALREADY_IN_USE.into())
        );
        assert_eq!(space.allocation_class(), class);
        space.release_claim();
    }
    crate::raw_log!("allocation role tests PASS");
}

pub(super) struct UserAddressSpaceBase {
    pub(super) base: AddressSpaceBase,
    pub(super) normal_memory: VmemRegion, // "Normal" memory, managed by the kernel.
    pub(super) custom_memory: VmemRegion, // "Custom" memory, managed by the userspace.

    // Page-aligned frame, tagged once initialized, or zero after release.
    // The page-table lock serializes access until mark_dead excludes it.
    process_static_page_phys_addr: AtomicU64,
}

const PROCESS_STATIC_PAGE_PUBLISHED: u64 = 1;

impl Drop for UserAddressSpaceBase {
    fn drop(&mut self) {
        // UserAddressSpace, the only owner, has released the user memory.
        #[cfg(debug_assertions)]
        assert!(self.normal_memory.is_closed() && self.custom_memory.is_closed());

        // The kernel static page and the kernel's own L4 entries stay until
        // here; see UserAddressSpace::release_user_memory for why no CPU is
        // on this table any more.
        self.base.page_table.unmap_page(
            KERNEL_ADDRESS_SPACE.static_shared_phys_addr(),
            KERNEL_STATIC_SHARED_PAGE_USER_VADDR,
            PageType::SmallPage,
        );
        self.base.page_table.unmap_kernel_from_user();

        #[cfg(debug_assertions)]
        log::debug!("UserAddressSpaceBase::drop()");
    }
}

impl UserAddressSpaceBase {
    pub(super) fn claim_for_process(
        &self,
        class: AllocationClass,
    ) -> Result<(), AllocationFailure> {
        let owner = match class {
            AllocationClass::User => 1,
            AllocationClass::System => 2,
            AllocationClass::Kernel => unreachable!("process cannot own Kernel-class memory"),
        };
        self.base
            .allocation_owner
            .compare_exchange(0, owner, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|_| moto_rt::E_ALREADY_IN_USE.into())
    }

    pub(super) fn is_claimed(&self) -> bool {
        matches!(self.base.allocation_owner.load(Ordering::Acquire), 1 | 2)
    }

    pub(super) fn release_claim(&self) {
        self.base
            .page_table
            .with_live_user_memory(|| {
                let raw = self.process_static_page_phys_addr.load(Ordering::Relaxed);
                assert_eq!(
                    raw & PROCESS_STATIC_PAGE_PUBLISHED,
                    0,
                    "process already initialized"
                );
                self.base.allocation_owner.store(0, Ordering::Release);
            })
            .expect("cannot release a dead space's claim");
    }

    pub(super) fn allocation_class(&self) -> AllocationClass {
        self.base.allocation_class()
    }
    pub fn page_table(&self) -> u64 {
        self.base.page_table()
    }

    pub(super) fn page_table_ref(&self) -> &PageTable {
        &self.base.page_table
    }

    /// Frees both user regions with their page descriptors and the process
    /// static page, and closes the regions. Idempotent.
    ///
    /// # Safety
    /// The caller has moved every CPU off the page table and marked it dead.
    /// This also drains direct accesses to the process static page.
    pub(super) unsafe fn release_user_memory(&self) {
        self.normal_memory.clear();
        self.custom_memory.clear();
        self.base.page_allocator.clear();

        let phys_addr = self
            .process_static_page_phys_addr
            .swap(0, Ordering::Relaxed)
            & !PROCESS_STATIC_PAGE_PUBLISHED;
        if phys_addr != 0 {
            self.base.page_table.unmap_page(
                phys_addr,
                PROCESS_STATIC_SHARED_PAGE_USER_VADDR,
                PageType::SmallPage,
            );
            super::phys::phys_deallocate_frameless(phys_addr, PageType::SmallPage);
        }
    }

    #[cfg(debug_assertions)]
    pub(super) fn page_descriptors(&self) -> u64 {
        self.base.page_allocator.used_pages()
    }

    pub(super) fn new() -> Result<Self, AllocationFailure> {
        #[cfg(debug_assertions)]
        log::debug!("UserAddressSpaceBase::new()");

        let mut base = AddressSpaceBase::new(false)?;
        // We map kernel to user (with user accessible bit not set) for simplicity.
        // We may need to harden this against speculative execution attacks.
        base.page_table
            .map_kernel_to_user(&KERNEL_ADDRESS_SPACE.base.page_table);
        let process_static_page = match Self::map_static_pages(&base.page_table) {
            Ok(phys_addr) => phys_addr,
            Err(err) => {
                // The table goes back empty; see PageTable::drop.
                base.page_table.unmap_kernel_from_user();
                return Err(err);
            }
        };

        Ok(UserAddressSpaceBase {
            normal_memory: VmemRegion::new(MemorySegment {
                start: 0,
                size: VMEM_USER_END,
            }),
            custom_memory: VmemRegion::new(MemorySegment {
                start: moto_sys::CUSTOM_USERSPACE_REGION_START,
                size: moto_sys::CUSTOM_USERSPACE_REGION_END
                    - moto_sys::CUSTOM_USERSPACE_REGION_START,
            }),

            base,
            process_static_page_phys_addr: AtomicU64::new(process_static_page),
        })
    }

    /// Maps the kernel static page and a fresh process static page, whose
    /// physical address is returned. A failure leaves nothing mapped.
    fn map_static_pages(page_table: &PageTable) -> Result<u64, AllocationFailure> {
        const _: () = assert!(moto_sys::KernelStaticPage::PAGE_SIZE == PAGE_SIZE_SMALL);
        let kernel_static = KERNEL_ADDRESS_SPACE.static_shared_phys_addr();
        page_table.map_page(
            kernel_static,
            KERNEL_STATIC_SHARED_PAGE_USER_VADDR,
            PageType::SmallPage,
            MappingOptions::READABLE | MappingOptions::USER_ACCESSIBLE | MappingOptions::DONT_ZERO,
            AllocationClass::User,
        )?;
        match Self::map_process_static_page(page_table) {
            Ok(phys_addr) => Ok(phys_addr),
            Err(err) => {
                page_table.unmap_page(
                    kernel_static,
                    KERNEL_STATIC_SHARED_PAGE_USER_VADDR,
                    PageType::SmallPage,
                );
                Err(err)
            }
        }
    }

    /// A fresh process static page, mapped; nothing on failure.
    fn map_process_static_page(page_table: &PageTable) -> Result<u64, AllocationFailure> {
        let phys_addr =
            super::phys::phys_allocate_frameless(PageType::SmallPage, AllocationClass::User)?;
        assert_ne!(0, phys_addr, "process static page frame is null");
        assert_eq!(
            0,
            phys_addr & (PAGE_SIZE_SMALL - 1),
            "process static page frame is unaligned"
        );
        if let Err(err) = page_table.map_page(
            phys_addr,
            PROCESS_STATIC_SHARED_PAGE_USER_VADDR,
            PageType::SmallPage,
            MappingOptions::READABLE | MappingOptions::USER_ACCESSIBLE,
            AllocationClass::User,
        ) {
            super::phys::phys_deallocate_frameless(phys_addr, PageType::SmallPage);
            return Err(err);
        }
        Ok(phys_addr)
    }

    /// Links the regions to the base, which has its final address now.
    pub(super) fn init(&mut self) {
        let space = UnsafeRef::from(&self.base);
        self.normal_memory.address_space.set_from(&space);
        self.custom_memory.address_space.set_from(&space);
    }

    pub(super) fn init_process_static_page(
        &self,
        pid: u64,
        capabilities: u64,
    ) -> Result<(), moto_sys::ErrorCode> {
        self.base
            .page_table
            .with_live_user_memory(|| {
                let phys_addr = self.process_static_page_phys_addr.load(Ordering::Relaxed);
                if phys_addr & PROCESS_STATIC_PAGE_PUBLISHED != 0 {
                    return Err(moto_rt::E_ALREADY_IN_USE);
                }

                // SAFETY: A live space owns this aligned frame. The page-table lock
                // excludes other initializers, user copies and unmapping. The process
                // cannot run until initialization has finished.
                let vaddr = phys_addr + PAGING_DIRECT_MAP_OFFSET;
                unsafe {
                    (vaddr as *mut moto_sys::ProcessStaticPage).write(
                        moto_sys::ProcessStaticPage {
                            version: 0,
                            pid,
                            capabilities,
                            active_threads: AtomicU64::new(0),
                        },
                    );
                }
                self.process_static_page_phys_addr
                    .store(phys_addr | PROCESS_STATIC_PAGE_PUBLISHED, Ordering::Relaxed);
                Ok(())
            })
            .ok_or(moto_rt::E_BAD_HANDLE)?
    }

    /// The borrow ends before unlocking. A retained address-space handle alone
    /// cannot keep this frame live after the last thread exits.
    pub(super) fn with_process_static_page<R>(
        &self,
        access: impl FnOnce(&moto_sys::ProcessStaticPage) -> R,
    ) -> Option<R> {
        self.base.page_table.with_live_user_memory(|| {
            let raw = self.process_static_page_phys_addr.load(Ordering::Relaxed);
            if raw & PROCESS_STATIC_PAGE_PUBLISHED == 0 {
                return None;
            }
            let vaddr = (raw & !PROCESS_STATIC_PAGE_PUBLISHED) + PAGING_DIRECT_MAP_OFFSET;
            // SAFETY: Initialization completed under this lock. The user mapping
            // is read-only and mark_dead must take this lock before freeing the frame.
            Some(access(unsafe {
                &*(vaddr as *const moto_sys::ProcessStaticPage)
            }))
        })?
    }

    pub(super) fn mem_stats(&self) -> &Arc<MemStats> {
        &self.base.mem_stats
    }

    pub(super) fn vmem_allocate_pages(
        &self,
        kind: VmemKind,
        num_pages: u64,
        mapping_options: Option<MappingOptions>,
    ) -> Result<MemorySegment, AllocationFailure> {
        if let Some(m_o) = mapping_options {
            return self.normal_memory.allocate_pages(num_pages, m_o);
        };

        match kind {
            VmemKind::User => self.normal_memory.allocate_pages(
                num_pages,
                MappingOptions::READABLE
                    | MappingOptions::WRITABLE
                    | MappingOptions::USER_ACCESSIBLE,
            ),
            VmemKind::UserStack => self.normal_memory.allocate_pages(
                num_pages,
                MappingOptions::READABLE
                    | MappingOptions::WRITABLE
                    | MappingOptions::USER_ACCESSIBLE
                    | MappingOptions::LAZY
                    | MappingOptions::GUARD
                    | MappingOptions::USER_STACK,
            ),
            VmemKind::Unmapped => self
                .normal_memory
                .allocate_pages(num_pages, MappingOptions::empty()),
            _ => panic!("Unexpected VmemKind for userspace memory."),
        }
    }

    pub(super) fn vmem_allocate_contiguous_pages(
        &self,
        kind: VmemKind,
        num_pages: u64,
    ) -> Result<MemorySegment, AllocationFailure> {
        debug_assert_ne!(num_pages, 0);
        debug_assert_eq!(kind, VmemKind::User);
        self.normal_memory.allocate_contiguous_pages(
            num_pages,
            MappingOptions::READABLE | MappingOptions::WRITABLE | MappingOptions::USER_ACCESSIBLE,
        )
    }

    pub(super) fn vmem_allocate_user_fixed(
        &self,
        vaddr_start: u64,
        num_pages: u64,
        mapping_options: MappingOptions,
    ) -> Result<(), AllocationFailure> {
        // File faults and fills are served only in the normal region.
        let region = if mapping_options.contains(MappingOptions::FILE_PAGED) {
            &self.normal_memory
        } else {
            self.region_for(vaddr_start)
                .ok_or(moto_rt::E_INVALID_ARGUMENT)?
        };
        region
            .allocate_user_fixed(vaddr_start, num_pages, mapping_options)
            .map(|_| ())
    }

    pub(super) fn free_user(&self, addr: u64) -> Result<u64, moto_sys::ErrorCode> {
        self.region_for(addr)
            .ok_or(moto_rt::E_INVALID_ARGUMENT)?
            .free(addr)
    }

    pub(super) fn pin_user_page(
        &self,
        addr: u64,
        access: MappingOptions,
    ) -> Result<(SlabArc<Frame>, u64), super::user_copy::UserCopyError> {
        self.region_for(addr)
            .ok_or(moto_rt::E_INVALID_ARGUMENT)?
            .pin_user_page(addr, access)
    }

    pub(super) fn mmio_map(
        &self,
        phys_addr: u64,
        num_pages: u64,
    ) -> Result<MemorySegment, AllocationFailure> {
        self.normal_memory.mmio_map(phys_addr, num_pages, true)
    }

    /// The region holding `vaddr`.
    fn region_for(&self, vaddr: u64) -> Option<&VmemRegion> {
        if self.normal_memory.segment.contains(vaddr) {
            Some(&self.normal_memory)
        } else if self.custom_memory.segment.contains(vaddr) {
            Some(&self.custom_memory)
        } else {
            None
        }
    }

    pub(super) fn share_with(
        &self,
        addr_here: u64,
        other: &Self,
        addr_there: u64,
        mapping_options: MappingOptions,
    ) -> Result<(), AllocationFailure> {
        log::trace!("share_with: here: 0x{addr_here:x} there: 0x{addr_there:x}");
        if !self.normal_memory.segment.contains(addr_here)
            || !other.normal_memory.segment.contains(addr_there)
        {
            return Err(moto_rt::E_INVALID_ARGUMENT.into());
        }
        let (here, there) = (&self.normal_memory, &other.normal_memory);
        if core::ptr::eq(here, there) && addr_here == addr_there {
            log::debug!("map_shared: source and destination are identical");
            return Err(moto_rt::E_INVALID_ARGUMENT.into());
        }

        // TODO: we here only map if both address spaces have allocated
        // the segments to map exactly as they are being considered here.
        // We should allow mapping any allocated region to any allocated
        // region, regardless of the history of allocations.
        let (mut here_map, mut there_map) = lock_regions(here, there);
        let Some((source, dest)) = share_pair(
            &mut here_map,
            there_map.as_deref_mut(),
            addr_here,
            addr_there,
        ) else {
            log::debug!("map_shared: can't find the segments to map");
            return Err(moto_rt::E_INVALID_ARGUMENT.into());
        };
        share_segments(source, dest, mapping_options)
    }

    /// Reserves `num_pages` at `vaddr` here (anywhere when `vaddr` is
    /// `u64::MAX`), allocates `num_pages` read-write anywhere in `other`, and
    /// shares them here with `mapping_options`. The region locks are held from
    /// the first reservation to the end, so a failed step is undone before
    /// anything else can see, remove or replace either reservation.
    pub(super) fn alloc_shared(
        &self,
        vaddr: u64,
        num_pages: u64,
        mapping_options: MappingOptions,
        other: &Self,
    ) -> Result<(u64, u64), AllocationFailure> {
        crate::arch::paging::PageTable::check_options(
            mapping_options | MappingOptions::USER_ACCESSIBLE | MappingOptions::DONT_ZERO,
        )?;
        let here = if vaddr == u64::MAX {
            &self.normal_memory
        } else {
            self.region_for(vaddr).ok_or(moto_rt::E_INVALID_ARGUMENT)?
        };
        let there = &other.normal_memory;
        let (mut there_map, mut here_map) = lock_regions(there, here);

        let addr_here = {
            let map = here_map.as_deref_mut().unwrap_or(&mut there_map);
            if vaddr == u64::MAX {
                here.allocate_pages_locked(map, num_pages, MappingOptions::empty(), None, None)?
            } else {
                here.allocate_user_fixed_locked(map, vaddr, num_pages, MappingOptions::empty())?
            }
        }
        .start;

        // Consult `self`'s live class on each shared data frame so concurrent
        // claim or rollback transitions apply immediately, while keeping
        // `other`'s own class for its private metadata and page tables.
        let shared_with = (!core::ptr::eq(&self.base, &other.base)).then_some(&self.base);
        let alias_options =
            MappingOptions::READABLE | MappingOptions::WRITABLE | MappingOptions::USER_ACCESSIBLE;
        let allocated = there.allocate_pages_locked(
            &mut there_map,
            num_pages,
            alias_options,
            None,
            shared_with,
        );
        let addr_there = match allocated {
            Ok(segment) => segment.start,
            Err(err) => {
                here.free_locked(here_map.as_deref_mut().unwrap_or(&mut there_map), addr_here)
                    .unwrap();
                return Err(err);
            }
        };

        let (source, dest) = share_pair(
            &mut there_map,
            here_map.as_deref_mut(),
            addr_there,
            addr_here,
        )
        .unwrap();
        let shared = share_segments(source, dest, mapping_options);
        if let Err(err) = shared {
            there.free_locked(&mut there_map, addr_there).unwrap();
            here.free_locked(here_map.as_deref_mut().unwrap_or(&mut there_map), addr_here)
                .unwrap();
            return Err(err);
        }
        Ok((addr_here, addr_there))
    }

    /// Reserves `num_pages` at `vaddr` and maps `source`'s segment at
    /// `source_addr` into it, sharing the frames. Both region locks are
    /// held throughout, so a refused share removes the reservation before
    /// anything else can see it.
    pub(super) fn share_into_fixed(
        &self,
        vaddr: u64,
        num_pages: u64,
        source: &Self,
        source_addr: u64,
        mapping_options: MappingOptions,
    ) -> Result<(), AllocationFailure> {
        let dest = self.region_for(vaddr).ok_or(moto_rt::E_INVALID_ARGUMENT)?;
        let from = source
            .region_for(source_addr)
            .ok_or(moto_rt::E_INVALID_ARGUMENT)?;
        if core::ptr::eq(dest, from) && vaddr == source_addr {
            return Err(moto_rt::E_INVALID_ARGUMENT.into());
        }
        let (mut from_map, mut dest_map) = lock_regions(from, dest);
        dest.allocate_user_fixed_locked(
            dest_map.as_deref_mut().unwrap_or(&mut from_map),
            vaddr,
            num_pages,
            MappingOptions::empty(),
        )?;
        let shared = share_pair(&mut from_map, dest_map.as_deref_mut(), source_addr, vaddr)
            .ok_or(AllocationFailure::from(moto_rt::E_INVALID_ARGUMENT))
            .and_then(|(source, dest)| share_segments(source, dest, mapping_options));
        if shared.is_err() {
            dest.free_locked(dest_map.as_deref_mut().unwrap_or(&mut from_map), vaddr)
                .unwrap();
        }
        shared
    }

    pub(super) fn fix_pagefault(
        &self,
        pf_addr: u64,
        error_code: u64,
    ) -> Result<(), AllocationFailure> {
        self.normal_memory.fix_pagefault(pf_addr, error_code)
    }

    /// See `VmemRegion::with_file_segment`; file mappings are ordinary memory.
    pub(super) fn with_file_segment<R>(
        &self,
        addr: u64,
        f: impl FnOnce(&mut super::virt_intrusive::VmemSegment) -> Result<R, AllocationFailure>,
    ) -> Result<R, AllocationFailure> {
        if !self.normal_memory.segment.contains(addr) {
            return Err(moto_rt::E_INVALID_ARGUMENT.into());
        }
        self.normal_memory.with_file_segment(addr, f)
    }

    /// Reserves `num_pages` at `vaddr` and maps the kernel-static pages
    /// starting at `kernel_vaddr` (page-aligned) into it, sharing the
    /// frames: how sys-io's read-only segments are mapped from the
    /// kernel's copy of its ELF bytes. The user region lock is held from
    /// the reservation through the share or its rollback; the kernel-static
    /// lock nests inside it.
    pub(super) fn fill_kernel_static(
        &self,
        vaddr: u64,
        kernel_vaddr: u64,
        num_pages: u64,
        mapping_options: MappingOptions,
    ) -> Result<(), AllocationFailure> {
        let region = self.region_for(vaddr).ok_or(moto_rt::E_INVALID_ARGUMENT)?;
        let mut user_segments = region.used_segments.lock(line!());
        region.allocate_user_fixed_locked(
            &mut user_segments,
            vaddr,
            num_pages,
            MappingOptions::empty(),
        )?;
        let kernel_segments = KERNEL_ADDRESS_SPACE
            .kernel_static
            .used_segments
            .lock(line!());
        let shared = match kernel_segments.find(kernel_vaddr) {
            Some(source) => {
                let first_page = (kernel_vaddr - source.segment().start) >> PAGE_SIZE_SMALL_LOG2;
                let dest = user_segments.get_mut(&vaddr).unwrap();
                source.share_range_with(
                    first_page,
                    dest,
                    mapping_options | MappingOptions::USER_ACCESSIBLE | MappingOptions::DONT_ZERO,
                )
            }
            None => {
                log::debug!("fill_kernel_static: 0x{kernel_vaddr:x} is not kernel-static");
                Err(moto_rt::E_INVALID_ARGUMENT.into())
            }
        };
        drop(kernel_segments);
        if shared.is_err() {
            region.free_locked(&mut user_segments, vaddr).unwrap();
        }
        shared
    }
}

/// Locks the segment maps of `here` and `there` in the one order the kernel
/// uses for any two regions, the higher region address first, so that two
/// operations on the same pair of regions never wait for each other. One
/// guard, and `None`, when they are the same region.
fn lock_regions<'a>(
    here: &'a VmemRegion,
    there: &'a VmemRegion,
) -> (LockGuard<'a, SegmentMap>, Option<LockGuard<'a, SegmentMap>>) {
    if core::ptr::eq(here, there) {
        return (here.used_segments.lock(line!()), None);
    }
    if (here as *const VmemRegion as usize) > (there as *const VmemRegion as usize) {
        let here_map = here.used_segments.lock(line!());
        (here_map, Some(there.used_segments.lock(line!())))
    } else {
        let there_map = there.used_segments.lock(line!());
        (here.used_segments.lock(line!()), Some(there_map))
    }
}

/// A share's source segment at `addr_here` and destination segment at
/// `addr_there`, from one map or two. The addresses must differ when the
/// map is shared.
fn share_pair<'a>(
    here_map: &'a mut SegmentMap,
    there_map: Option<&'a mut SegmentMap>,
    addr_here: u64,
    addr_there: u64,
) -> Option<(&'a VmemSegment, &'a mut VmemSegment)> {
    match there_map {
        Some(there_map) => Some((here_map.get(&addr_here)?, there_map.get_mut(&addr_there)?)),
        None => here_map
            .get_two_mut(addr_here, addr_there)
            .map(|(here, there)| (&*here, there)),
    }
}

/// Shares `source` into `dest`, user-accessible, once their sizes match.
fn share_segments(
    source: &VmemSegment,
    dest: &mut VmemSegment,
    mapping_options: MappingOptions,
) -> Result<(), AllocationFailure> {
    if dest.segment().size != source.segment().size {
        log::debug!(
            "map_shared: segment sizes don't match: to: {} from: {}",
            dest.segment().size,
            source.segment().size,
        );
        return Err(moto_rt::E_INVALID_ARGUMENT.into());
    }
    source.share_with(
        dest,
        mapping_options | MappingOptions::USER_ACCESSIBLE | MappingOptions::DONT_ZERO,
    )
}
