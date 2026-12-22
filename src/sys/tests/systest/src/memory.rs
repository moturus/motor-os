//! Regressions for the kernel's mapping accounting and reclamation.

use moto_sys::SysMem;
use moto_sys::sys_mem::{PAGE_SIZE_SMALL, PAGE_SIZE_SMALL_LOG2};

/// Concurrent system activity (sys-io, sshd, the logger) moves the pool while
/// these tests run; allow it this much slack where an exact figure is not the
/// invariant under test.
pub(crate) const DRIFT_TOLERANCE_PAGES: u64 = 256; // 1M.

/// A kernel metric at a PID scope; the kernel's own per-CPU counters live
/// under `PID_KERNEL`.
pub(crate) fn kernel_metric_at(name: &str, scope: u64) -> u64 {
    use moto_sdk::stats::Collector;

    let kernel = Collector::kernel();
    let descs = Collector::describe(&kernel).unwrap();
    let desc = descs
        .iter()
        .find(|d| d.name == name)
        .unwrap_or_else(|| panic!("no kernel metric '{name}'"));
    Collector::read(&kernel, desc.id, scope)
        .unwrap_or_else(|err| panic!("kernel metric '{name}' at scope {scope}: {err:?}"))
}

pub(crate) fn used_pages() -> u64 {
    moto_sys::stats::MemoryStats::get().unwrap().used_pages
}

/// Wait for the pool to come back to `expected` pages, within `tolerance`,
/// then verify that filesystem service still works.
pub(crate) fn assert_recovered(expected: u64, tolerance: u64, after_what: &str) {
    const MAX_WAITS: u32 = 300;
    let wait = || std::thread::sleep(std::time::Duration::from_millis(50));

    let mut waits = 0;
    let mut used_after = used_pages();
    while used_after > expected + tolerance && waits < MAX_WAITS {
        wait();
        waits += 1;
        used_after = used_pages();
    }
    assert!(
        used_after <= expected + tolerance,
        "pool did not recover after {after_what}: {used_after} pages used, {expected} + {tolerance} allowed"
    );

    let mut fs_probe = std::fs::metadata("/system/cfg/sys-init.cfg");
    while fs_probe.is_err() && waits < MAX_WAITS {
        wait();
        waits += 1;
        fs_probe = std::fs::metadata("/system/cfg/sys-init.cfg");
    }
    assert!(
        fs_probe
            .expect("sys-io stopped serving FS requests")
            .is_file(),
        "sys-io did not keep serving after {after_what}"
    );
}

/// Map around slab and page-table boundaries, then check reclamation.
fn test_mapping_boundaries() {
    const SIZES: [u64; 16] = [
        1, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257, 511, 512, 513,
    ];

    let one_pass = || {
        for size in SIZES {
            let addr = SysMem::alloc(PAGE_SIZE_SMALL, size).unwrap();
            for idx in 0..size {
                unsafe { ((addr + (idx << PAGE_SIZE_SMALL_LOG2)) as *mut u8).write_volatile(1) };
            }
            SysMem::free(addr).unwrap();
        }
    };

    one_pass();
    let used_before = used_pages();
    one_pass();
    let used_after = used_pages();
    assert!(
        used_after <= used_before + DRIFT_TOLERANCE_PAGES,
        "pool drifted across warm boundary mappings: {used_before} -> {used_after} pages used"
    );

    println!("test_mapping_boundaries PASS");
}

/// The codes behind `SysMem::map` and `SysMem::unmap` are the memory
/// manager's own: an address, size or flag the caller got wrong is
/// `E_INVALID_ARGUMENT`, and only what it cannot have is `E_OUT_OF_MEMORY`.
pub(crate) fn test_map_error_codes() {
    use moto_sys::{SysHandle, SysObj};

    const RW: u32 = SysMem::F_READABLE | SysMem::F_WRITABLE;
    let map = |space, flags, virt_addr, num_pages| {
        SysMem::map(
            space,
            flags,
            u64::MAX,
            virt_addr,
            PAGE_SIZE_SMALL,
            num_pages,
        )
    };
    let invalid: Result<u64, moto_rt::ErrorCode> = Err(moto_rt::E_INVALID_ARGUMENT);
    let oom: Result<u64, moto_rt::ErrorCode> = Err(moto_rt::E_OUT_OF_MEMORY);

    // A size that overflows is malformed; one above the kernel's terabyte
    // cap is refused as unsatisfiable. A fixed address needs the custom
    // region's flag, and no page size but 4 KiB exists.
    assert_eq!(map(SysHandle::SELF, RW, u64::MAX, u64::MAX), invalid);
    assert_eq!(map(SysHandle::SELF, RW, u64::MAX, (1 << 28) + 1), oom);
    assert_eq!(map(SysHandle::SELF, RW, 1 << 30, 1), invalid);
    assert_eq!(
        SysMem::map(
            SysHandle::SELF,
            RW,
            u64::MAX,
            u64::MAX,
            2 * PAGE_SIZE_SMALL,
            1
        ),
        invalid
    );

    // Without CAP_IO_MANAGER, F_CUSTOM_USER is refused.
    if moto_sys::ProcessStaticPage::get().capabilities & moto_sys::caps::CAP_IO_MANAGER == 0 {
        assert_eq!(
            map(
                SysHandle::SELF,
                SysMem::F_CUSTOM_USER | RW,
                moto_sys::CUSTOM_USERSPACE_REGION_START,
                1
            ),
            Err(moto_rt::E_NOT_ALLOWED)
        );
    }

    // A share into another space at an address the kernel cannot use, not
    // page-aligned or in no user region, and an unmap of what was never
    // mapped: the caller's error, not a shortage. The final page before each
    // exclusive region end is valid; the end itself is outside the region.
    let space = SysObj::create(SysHandle::NONE, 0, "address_space:debug_name=map-errors").unwrap();
    let share = SysMem::F_SHARE_SELF | RW;
    assert_eq!(map(space, share, PAGE_SIZE_SMALL + 8, 1), invalid);
    assert_eq!(map(space, share, 1 << 50, 1), invalid);
    for region_end in [
        moto_sys::USERSPACE_REGION_END,
        moto_sys::CUSTOM_USERSPACE_REGION_END,
    ] {
        assert_eq!(map(space, share, region_end, 1), invalid);
        let last_page = region_end - PAGE_SIZE_SMALL;
        assert_eq!(map(space, share, last_page, 2), invalid);
        let (remote, local) =
            SysMem::map2(space, share, u64::MAX, last_page, PAGE_SIZE_SMALL, 1).unwrap();
        assert_eq!(remote, last_page);
        unsafe { (local as *mut u64).write_volatile(0x1234_5678) };
        SysMem::unmap(space, 0, u64::MAX, remote).unwrap();
        SysMem::unmap(SysHandle::SELF, 0, u64::MAX, local).unwrap();
    }
    SysObj::put(space).unwrap();
    assert_eq!(
        SysMem::unmap(SysHandle::SELF, 0, u64::MAX, 1 << 40),
        Err(moto_rt::E_INVALID_ARGUMENT)
    );

    // Running out of address space is a shortage. A lazy reservation costs
    // one segment node whatever its size, so terabyte ones exhaust the
    // 32 TiB region in at most 32 calls and no page, and the refusal is the
    // allocator's, past the size cap.
    let mut reserved = vec![];
    loop {
        match map(SysHandle::SELF, RW | SysMem::F_LAZY, u64::MAX, 1 << 28) {
            Ok(addr) => reserved.push(addr),
            Err(err) => {
                assert_eq!(err, moto_rt::E_OUT_OF_MEMORY);
                break;
            }
        }
    }
    assert!((16..=32).contains(&reserved.len()), "{}", reserved.len());
    for addr in reserved {
        SysMem::free(addr).unwrap();
    }
    println!("test_map_error_codes PASS");
}

/// Userspace must not be able to unmap a live thread's user stack (self or
/// sibling): the kernel pins the UTCB page on that stack for kernel->user
/// transitions and unmaps the segment only during thread teardown.
fn test_user_stack_unmap_refused() {
    use moto_sys::{SysHandle, UserThreadControlBlock};
    use std::sync::{Arc, Barrier};

    const STACK_PAGES: usize = 14; // +2 guard pages = 16-page power-of-two segment.
    let barrier = Arc::new(Barrier::new(2));
    let worker_barrier = barrier.clone();
    let (tx, rx) = std::sync::mpsc::channel();

    let worker = std::thread::Builder::new()
        .stack_size(STACK_PAGES * PAGE_SIZE_SMALL as usize)
        .spawn(move || {
            let utcb_addr = UserThreadControlBlock::raw_ptr().addr() as u64;
            let top_page = utcb_addr & !(PAGE_SIZE_SMALL - 1);
            let stack_start = top_page - (STACK_PAGES as u64) * PAGE_SIZE_SMALL;
            unsafe { ((stack_start + PAGE_SIZE_SMALL) as *mut u64).write_volatile(0x55aa) };

            // Self-unmap of the running thread's stack must be refused.
            assert_eq!(
                SysMem::unmap(SysHandle::SELF, 0, u64::MAX, stack_start),
                Err(moto_rt::E_INVALID_ARGUMENT)
            );
            assert_eq!(
                SysMem::unmap(SysHandle::SELF, 0, u64::MAX, top_page),
                Err(moto_rt::E_INVALID_ARGUMENT)
            );

            tx.send(stack_start).unwrap();
            worker_barrier.wait();
            assert_ne!(UserThreadControlBlock::this_thread_tid(), 0);
        })
        .unwrap();

    let worker_stack_start = rx.recv().unwrap();
    // Sibling unmap of a parked/running thread's stack must also be refused.
    assert_eq!(
        SysMem::unmap(SysHandle::SELF, 0, u64::MAX, worker_stack_start),
        Err(moto_rt::E_INVALID_ARGUMENT)
    );
    barrier.wait();
    worker.join().unwrap();

    // Main thread's default stack (254 pages + 2 guards = 256-page segment).
    let main_utcb = UserThreadControlBlock::raw_ptr().addr() as u64;
    let main_stack_start = (main_utcb & !(PAGE_SIZE_SMALL - 1)) - 254 * PAGE_SIZE_SMALL;
    assert_eq!(
        SysMem::unmap(SysHandle::SELF, 0, u64::MAX, main_stack_start),
        Err(moto_rt::E_INVALID_ARGUMENT)
    );

    println!("test_user_stack_unmap_refused PASS");
}

fn test_overaligned_alloc() {
    use core::alloc::Layout;
    use core::sync::atomic::Ordering;
    use moto_rt::RtVdsoVtable;
    use moto_sdk::iobuf::{IoBuf, VirtioIoBuf};

    let fill = |ptr: *mut u8, len: usize, tag: u8| unsafe {
        let mut off = 0;
        while off < len {
            *ptr.add(off) = tag.wrapping_add((off >> 12) as u8);
            off += PAGE_SIZE_SMALL as usize;
        }
        *ptr.add(len - 1) = tag ^ 0x5a;
    };
    let check = |ptr: *const u8, len: usize, tag: u8| unsafe {
        assert_eq!(*ptr.add(len - 1), tag ^ 0x5a);
        let mut off = 0;
        while off + 1 < len {
            assert_eq!(*ptr.add(off), tag.wrapping_add((off >> 12) as u8));
            off += PAGE_SIZE_SMALL as usize;
        }
    };

    let vtable = unsafe { RtVdsoVtable::get() };
    let vdso_alloc: unsafe extern "C" fn(u64, u64) -> u64 =
        unsafe { core::mem::transmute(vtable.alloc.load(Ordering::Relaxed) as usize as *const ()) };
    let vdso_alloc_zeroed: unsafe extern "C" fn(u64, u64) -> u64 = unsafe {
        core::mem::transmute(vtable.alloc_zeroed.load(Ordering::Relaxed) as usize as *const ())
    };
    let vdso_realloc: unsafe extern "C" fn(u64, u64, u64, u64) -> u64 = unsafe {
        core::mem::transmute(vtable.realloc.load(Ordering::Relaxed) as usize as *const ())
    };
    let vdso_dealloc: unsafe extern "C" fn(u64, u64, u64) = unsafe {
        core::mem::transmute(vtable.dealloc.load(Ordering::Relaxed) as usize as *const ())
    };

    let one_pass = || {
        let mut tag = 1u8;
        // Free per-alignment batch so small-RAM guests stay well within quota
        // while still interleaving 1-page spacers across aligned/unaligned bases.
        for align in [8192usize, 16384, 65536, 262144, 1 << 20, 2 << 20] {
            let mut spacers = Vec::new();
            let mut held = Vec::new();
            for size in [1usize, 64, 4096, 4097, 65536, (1 << 20) + 4096] {
                if align >= (2 << 20) && size > 65536 {
                    continue;
                }
                spacers.push(SysMem::alloc(PAGE_SIZE_SMALL, 1).unwrap());
                let layout = Layout::from_size_align(size, align).unwrap();
                let ptr = unsafe { std::alloc::alloc(layout) };
                assert!(!ptr.is_null(), "alloc({size}, {align}) returned null");
                assert_eq!(ptr as usize & (align - 1), 0);
                fill(ptr, size, tag);
                held.push((ptr, layout, tag));
                tag = tag.wrapping_add(3);
            }
            for (ptr, layout, expected_tag) in held {
                check(ptr, layout.size(), expected_tag);
                unsafe { std::alloc::dealloc(ptr, layout) };
            }
            for addr in spacers {
                SysMem::free(addr).unwrap();
            }
        }

        // Exercise the Rust global allocator through growth and shrinkage.
        let zlayout = Layout::from_size_align(12288, 65536).unwrap();
        let zptr = unsafe { std::alloc::alloc_zeroed(zlayout) };
        assert!(!zptr.is_null() && (zptr as usize & 65535) == 0);
        assert!(
            unsafe { core::slice::from_raw_parts(zptr, 12288) }
                .iter()
                .all(|&b| b == 0)
        );
        unsafe { std::alloc::dealloc(zptr, zlayout) };

        let (mut rsize, ralign) = (33usize, 65536usize);
        let mut rptr =
            unsafe { std::alloc::alloc(Layout::from_size_align(rsize, ralign).unwrap()) };
        assert!(!rptr.is_null() && (rptr as usize & (ralign - 1)) == 0);
        unsafe { rptr.write_bytes(0x3c, rsize) };
        for next_size in [8192usize, 131072, 19] {
            let old_layout = Layout::from_size_align(rsize, ralign).unwrap();
            let next_ptr = unsafe { std::alloc::realloc(rptr, old_layout, next_size) };
            assert!(!next_ptr.is_null() && (next_ptr as usize & (ralign - 1)) == 0);
            assert!(
                unsafe { core::slice::from_raw_parts(next_ptr, rsize.min(next_size)) }
                    .iter()
                    .all(|&b| b == 0x3c)
            );
            if next_size > rsize {
                unsafe { next_ptr.add(rsize).write_bytes(0x3c, next_size - rsize) };
            }
            rptr = next_ptr;
            rsize = next_size;
        }
        unsafe { std::alloc::dealloc(rptr, Layout::from_size_align(rsize, ralign).unwrap()) };

        // The vDSO must leave its own allocation intact on every failed resize.
        unsafe {
            let ptr = vdso_alloc(33, 65536);
            assert_ne!(ptr, 0);
            assert_eq!(ptr & 65535, 0);
            (ptr as *mut u8).write_bytes(0x3c, 33);
            for bad_new in [0, u64::MAX, (isize::MAX as u64) - 15, 1u64 << 41] {
                assert_eq!(vdso_realloc(ptr, 33, 65536, bad_new), 0);
                assert_eq!(
                    core::slice::from_raw_parts(ptr as *const u8, 33),
                    &[0x3c; 33]
                );
            }
            vdso_dealloc(ptr, 33, 65536);

            for (size, align) in [
                (0, 0),
                (0, 16),
                (0, 65536),
                (64, 3),
                (isize::MAX as u64, 4096),
                (u64::MAX, 0),
            ] {
                assert_eq!(vdso_alloc(size, align), 0);
                assert_eq!(vdso_alloc_zeroed(size, align), 0);
            }

            // Raw mappings are released by base address alone.
            let raw = vdso_alloc_zeroed(4096, 0);
            assert_ne!(raw, 0);
            assert_eq!(*(raw as *const u64), 0);
            *(raw as *mut u64) = 0x1122_3344_5566_7788;
            assert_eq!(vdso_realloc(raw, 4096, 0, 8192), 0);
            assert_eq!(*(raw as *const u64), 0x1122_3344_5566_7788);
            vdso_dealloc(raw, 0, 0);
        }

        // The general constructor preserves size alignment. The network
        // pool needs only page alignment, even for a 64 KiB packet.
        let mut iobuf = IoBuf::new_from_size_align(65536).unwrap();
        assert_eq!(iobuf.raw_ptr() as usize & 65535, 0);
        assert!(AsRef::<[u8]>::as_ref(&iobuf).iter().all(|&b| b == 0));
        AsMut::<[u8]>::as_mut(&mut iobuf)[0] = 0x11;
        AsMut::<[u8]>::as_mut(&mut iobuf)[65535] = 0x22;
        drop(iobuf);
        let mut vbuf = VirtioIoBuf::new_for_dma(65536).unwrap();
        assert_eq!(vbuf.raw_ptr() as usize & (PAGE_SIZE_SMALL as usize - 1), 0);
        AsMut::<[u8]>::as_mut(&mut vbuf)[65535] = 0x44;
    };

    // Ask the vDSO directly so the compiler cannot elide the allocation.
    for huge in [
        Layout::from_size_align(4096, 1 << 41).unwrap(),
        Layout::from_size_align(4096, 1 << 62).unwrap(),
        Layout::from_size_align((isize::MAX as usize) - 8191, 8192).unwrap(),
    ] {
        assert_eq!(
            unsafe { vdso_alloc(huge.size() as u64, huge.align() as u64) },
            0
        );
    }

    one_pass();
    let used_before = used_pages();
    one_pass();
    let used_after = used_pages();
    assert!(
        used_after <= used_before + DRIFT_TOLERANCE_PAGES,
        "pool drifted across overaligned allocations: {used_before} -> {used_after} pages used"
    );

    println!("test_overaligned_alloc PASS");
}

pub fn run_all_tests() {
    test_mapping_boundaries();
    test_overaligned_alloc();
    test_frame_churn();
    test_map_error_codes();
    test_user_stack_unmap_refused();
}
/// Concurrent alloc/touch/free churn: several threads drive the kernel frame
/// slab across the full<->partial boundary at once. Regression for
/// partial-list membership races (a slab pushed while still listed would
/// link the list into a cycle and hang allocation), and for reservation races
/// at the full boundary (all bitmap slots claimed while the count lagged).
fn test_frame_churn() {
    const THREADS: u64 = 4;
    const ITERS: usize = 512;
    const MAX_PAGES: u64 = 512; // 2M per allocation.
    const MAX_HELD: usize = 4;

    let mut workers = vec![];
    for t in 0..THREADS {
        workers.push(std::thread::spawn(move || {
            let mut seed = (t + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let mut held = std::collections::VecDeque::new();
            for _ in 0..ITERS {
                // xorshift64: cheap per-thread jitter in allocation sizes.
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let pages = 1 + seed % MAX_PAGES;

                match SysMem::alloc(PAGE_SIZE_SMALL, pages) {
                    Ok(addr) => held.push_back(addr),
                    Err(err) => {
                        assert_eq!(err, moto_rt::E_OUT_OF_MEMORY);
                        while let Some(addr) = held.pop_front() {
                            SysMem::free(addr).unwrap();
                        }
                        continue;
                    }
                }

                // Touch every page so a physical frame is committed even if
                // the mapping is lazy.
                let addr = *held.back().unwrap();
                for page in 0..pages {
                    unsafe {
                        ((addr + page * PAGE_SIZE_SMALL) as *mut u64).write_volatile(page);
                    }
                }

                // Free oldest-first so frees land in older, fuller slabs
                // while allocations fill newer ones.
                if held.len() > MAX_HELD {
                    SysMem::free(held.pop_front().unwrap()).unwrap();
                }
            }
            while let Some(addr) = held.pop_front() {
                SysMem::free(addr).unwrap();
            }
        }));
    }

    for worker in workers {
        worker.join().unwrap();
    }
    println!("test_frame_churn PASS");
}
