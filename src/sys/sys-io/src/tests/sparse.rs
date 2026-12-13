//! Guarded heaps by their translations: a guard page never has one, and a
//! lazy interior page gets one with its first touch.

use super::ok;
use crate::self_test::{SelfTest, st_assert, st_assert_eq};
use moto_sys::sys_mem::PAGE_SIZE_SMALL;
use moto_sys::{SysHandle, SysMem, SysObj};

pub(super) const TESTS: &[SelfTest] = &[
    ("sparse::guarded_maps", guarded_maps),
    ("sparse::guarded_listener", guarded_listener),
];

fn map_guarded(pages: u64, lazy: bool) -> Result<(u64, u64), String> {
    let lazy = if lazy { SysMem::F_LAZY } else { 0 };
    ok(SysMem::map2(
        SysHandle::SELF,
        SysMem::F_READABLE | SysMem::F_WRITABLE | SysMem::F_GUARDED | lazy,
        u64::MAX,
        u64::MAX,
        PAGE_SIZE_SMALL,
        pages,
    ))
}

fn present(addr: u64) -> bool {
    SysMem::virt_to_phys(addr).is_ok()
}

fn touch(addr: u64) {
    unsafe { (addr as *mut u64).write_volatile(addr) }
}

fn guarded_maps() -> Result<(), String> {
    const PAGES: u64 = 257; // A plain heap would round this to 512 pages.
    for (pages, lazy) in [(1, false), (1, true), (PAGES, false), (PAGES, true)] {
        let (start, size) = map_guarded(pages, lazy)?;
        st_assert_eq!(size, (pages + 2) * PAGE_SIZE_SMALL);
        let guards = [start, start + size - PAGE_SIZE_SMALL];
        let ends = [guards[0] + PAGE_SIZE_SMALL, guards[1] - PAGE_SIZE_SMALL];
        let interior = if pages == 1 { &ends[..1] } else { &ends[..] };
        st_assert!(!guards.into_iter().any(present));
        for addr in interior {
            // The case rides along so that a failure names it.
            st_assert_eq!((pages, lazy, present(*addr)), (pages, lazy, !lazy));
            touch(*addr);
            st_assert!(present(*addr));
        }
        st_assert!(!guards.into_iter().any(present));
        ok(SysMem::free(start))?;
    }
    Ok(())
}

/// IPC maps a client's pages into the listener's existing segment, so a
/// guarded listener buffer is refused, and keeps its guards and its frame.
fn guarded_listener() -> Result<(), String> {
    let (start, size) = map_guarded(4, false)?;
    let interior = start + PAGE_SIZE_SMALL;
    touch(interior);
    let phys = ok(SysMem::virt_to_phys(interior))?;
    let source = ok(SysMem::alloc(PAGE_SIZE_SMALL, 6))?;
    let url = |addr: u64| {
        format!("shared:url=sys-io-guarded-self-test;address={addr};page_type=small;page_num=6")
    };
    let listener = ok(SysObj::create(SysHandle::SELF, 0, &url(start)))?;
    st_assert_eq!(
        SysObj::get(SysHandle::SELF, 0, &url(source)),
        Err(moto_rt::E_INVALID_ARGUMENT)
    );
    st_assert!(!present(start));
    st_assert!(!present(start + size - PAGE_SIZE_SMALL));
    st_assert_eq!(SysMem::virt_to_phys(interior), Ok(phys));
    ok(SysObj::put(listener))?;
    ok(SysMem::free(source))?;
    ok(SysMem::free(start))
}
