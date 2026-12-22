//! A copy refused at an absent anonymous page leaves the page absent: such a
//! page is an ordinary copy error, never faulted in and never a pager retry.

use super::ok;
use crate::self_test::{SelfTest, st_assert_eq};
use moto_sys::sys_mem::PAGE_SIZE_SMALL;
use moto_sys::syscalls::{SYS_CPU, SYS_OBJ, do_syscall};
use moto_sys::{SysCpu, SysHandle, SysMem, SysObj};

pub(super) const TESTS: &[SelfTest] = &[
    (
        "checked_copy_in::lazy_page_stays_absent",
        lazy_page_stays_absent,
    ),
    (
        "checked_copy_in::vdso_vtable_readonly",
        vdso_vtable_readonly,
    ),
];

fn lazy_page_stays_absent() -> Result<(), String> {
    let invalid = moto_rt::E_INVALID_ARGUMENT;
    let lazy = ok(SysMem::map(
        SysHandle::SELF,
        SysMem::F_READABLE | SysMem::F_WRITABLE | SysMem::F_LAZY,
        u64::MAX,
        u64::MAX,
        PAGE_SIZE_SMALL,
        2,
    ))?;
    // The first page is touched, as the mapping under a real buffer would be.
    unsafe { (lazy as *mut u64).write_volatile(0) };
    let absent = lazy + PAGE_SIZE_SMALL;
    st_assert_eq!(SysMem::virt_to_phys(absent), Err(invalid));

    let usage = (u64::from(SYS_CPU) << 56) | (u64::from(SysCpu::OP_USAGE) << 48);
    let cpus = u64::from(moto_sys::num_cpus());
    st_assert_eq!(
        do_syscall(usage, absent, cpus, 0, 0, 0, 0).error_code(),
        invalid
    );
    st_assert_eq!(SysCpu::get_percpu_stats_v1(absent), Err(invalid));
    let get_object = (u64::from(SYS_OBJ) << 56) | (u64::from(SysObj::OP_GET) << 48);
    st_assert_eq!(
        do_syscall(get_object, SysHandle::SELF.as_u64(), absent, 1, 0, 0, 0).error_code(),
        invalid
    );

    st_assert_eq!(SysMem::virt_to_phys(absent), Err(invalid));
    ok(SysMem::free(lazy))
}

fn vdso_vtable_readonly() -> Result<(), String> {
    use crate::self_test::st_assert;
    use core::mem::size_of;
    use core::sync::atomic::AtomicU64;

    let invalid = moto_rt::E_INVALID_ARGUMENT;
    let vtable_addr = moto_rt::RT_VDSO_VTABLE_VADDR;
    let _ = ok(SysMem::virt_to_phys(vtable_addr))?;

    let word_count = size_of::<moto_rt::RtVdsoVtable>() / size_of::<AtomicU64>();
    let before =
        unsafe { core::slice::from_raw_parts(vtable_addr as *const u64, word_count).to_vec() };
    st_assert!(!before.contains(&0));

    let usage = (u64::from(SYS_CPU) << 56) | (u64::from(SysCpu::OP_USAGE) << 48);
    let cpus = u64::from(moto_sys::num_cpus());
    st_assert_eq!(
        do_syscall(usage, vtable_addr, cpus, 0, 0, 0, 0).error_code(),
        invalid
    );
    st_assert_eq!(SysCpu::get_percpu_stats_v1(vtable_addr), Err(invalid));
    let after = unsafe { core::slice::from_raw_parts(vtable_addr as *const u64, word_count) };
    st_assert_eq!(after, before.as_slice());
    Ok(())
}
