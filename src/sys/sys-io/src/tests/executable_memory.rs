//! The two views of self-shared executable memory are one frame, and no
//! kernel address has a translation to give out.

use super::ok;
use crate::self_test::{SelfTest, st_assert, st_assert_eq};
use moto_sys::sys_mem::PAGE_SIZE_SMALL;
use moto_sys::{KernelStaticPage, ProcessStaticPage, SysHandle, SysMem};

pub(super) const TESTS: &[SelfTest] = &[
    (
        "executable_memory::views_share_a_frame",
        views_share_a_frame,
    ),
    ("executable_memory::kernel_addresses", kernel_addresses),
];

// A freed view is not queried: another thread may map at its address first.
// systest's MMIO tests check that a freed mapping stops translating.
fn views_share_a_frame() -> Result<(), String> {
    let (executable, writable) = ok(SysMem::map2(
        SysHandle::SELF,
        SysMem::F_SHARE_SELF | SysMem::F_READABLE | SysMem::F_EXECUTABLE,
        u64::MAX,
        u64::MAX,
        PAGE_SIZE_SMALL,
        1,
    ))?;
    st_assert!(executable != writable);
    st_assert_eq!(
        ok(SysMem::virt_to_phys(executable))?,
        ok(SysMem::virt_to_phys(writable))?
    );
    ok(SysMem::free(writable))?;
    ok(SysMem::free(executable))
}

/// The capability check passes here, so the address check is what refuses.
fn kernel_addresses() -> Result<(), String> {
    for addr in [
        KernelStaticPage::VADDR,
        ProcessStaticPage::VADDR,
        1_u64 << 46,
    ] {
        st_assert_eq!(
            (addr, SysMem::virt_to_phys(addr)),
            (addr, Err(moto_rt::E_INVALID_ARGUMENT))
        );
    }
    Ok(())
}
