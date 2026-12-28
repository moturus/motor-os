#![no_std]
#![no_main]
#![allow(unused)]
#![feature(str_from_raw_parts)]
#![feature(box_into_inner)]
#![feature(cfg_version)]
#![cfg_attr(version("1.100"), feature(allocator_ext))]
#![cfg_attr(not(version("1.100")), feature(allocator_api))]

mod io_runtime;
mod posix;
mod proc_fd;
mod rt_alloc;
mod rt_fs;
mod rt_futex;
mod rt_poll;
mod rt_process;
mod rt_thread;
mod rt_time;
mod rt_tls;
mod runtime;
mod stdio;
mod stdio_relay;

#[warn(unused)]
mod net {
    pub mod accept_pump;
    pub mod pool;
    pub mod rt_net;
    pub mod rt_tcp;
    pub mod rt_udp;
    mod socket;
}

#[macro_use]
mod util {
    #[macro_use]
    pub mod logging;
    pub mod scopeguard;
}

pub(crate) use util::logging::moto_log;
extern crate alloc;

use core::{
    ptr::copy_nonoverlapping,
    sync::atomic::{AtomicU64, Ordering},
};
use moto_rt::RtVdsoVtable;

const RT_VERSION: u64 = 17;

// The entry point.
#[unsafe(no_mangle)]
pub extern "C" fn motor_start(version: u64) {
    if version != RT_VERSION {
        // Doing an assert or panic will #PF, so we use lower-level API.
        moto_log!("VDSO: requested version: {version}; available: {RT_VERSION}.");
        moto_sys::sys_cpu::SysCpu::exit_process(1)
    }

    // Enforce once-only startup via `log`'s atomic logger state before
    // touching the vtable or re-opening stdio rings.
    if crate::util::logging::init().is_err() {
        moto_sys::sys_cpu::SysCpu::exit_process(1);
    }

    let vtable_ptr = moto_rt::RT_VDSO_VTABLE_VADDR as usize as *const RtVdsoVtable;
    let self_addr = motor_start as *const () as usize as u64;
    // SAFETY: The loader maps `RT_VDSO_VTABLE_VADDR` and initializes
    // `vdso_entry` and `vdso_bytes_sz` before entering `motor_start`.
    // Relaxed 8-byte loads stay within Rust's read-only memory guarantee.
    let (vdso_entry, vdso_bytes_sz, alloc_slot) = unsafe {
        (
            (*vtable_ptr).vdso_entry.load(Ordering::Relaxed),
            (*vtable_ptr).vdso_bytes_sz.load(Ordering::Relaxed),
            (*vtable_ptr).alloc.load(Ordering::Relaxed),
        )
    };
    if vdso_entry != self_addr {
        moto_sys::sys_cpu::SysCpu::exit_process(1);
    }

    // `sys-io` shares its already-populated, read-only vtable page into child
    // processes; bootstrap (or any writable loader) populates and seals once.
    if alloc_slot == 0 {
        init_and_seal_vtable(vdso_entry, vdso_bytes_sz);
    }

    let _ = moto_sys::set_current_thread_name("main");
    stdio::init();
}

fn init_and_seal_vtable(vdso_entry: u64, vdso_bytes_sz: u64) {
    use moto_sys::{SysCpu, SysHandle, SysMem, sys_mem::PAGE_SIZE_SMALL};

    let tsc_in_sec = moto_sys::KernelStaticPage::get().tsc_in_sec;
    if vdso_bytes_sz == 0 || tsc_in_sec == 0 {
        SysCpu::exit_process(1);
    }

    if SysMem::unmap(SysHandle::SELF, 0, u64::MAX, moto_rt::RT_VDSO_VTABLE_VADDR).is_err() {
        SysCpu::exit_process(1);
    }

    let Ok((addr, rw_alias)) = SysMem::map2(
        SysHandle::SELF,
        SysMem::F_SHARE_SELF | SysMem::F_READABLE,
        u64::MAX,
        moto_rt::RT_VDSO_VTABLE_VADDR,
        PAGE_SIZE_SMALL,
        1,
    ) else {
        SysCpu::exit_process(1);
    };
    if addr != moto_rt::RT_VDSO_VTABLE_VADDR {
        SysCpu::exit_process(1);
    }

    // SAFETY: `rw_alias` is page-aligned and exclusively backs the fresh page
    // during single-threaded bootstrap until unmapped below. `sys-io` seals
    // the page before `main()` creates any child process via kernel syscalls
    // (`SysMem::map` + `SysObj::create_res1("process:...")`), which orders
    // these writes before any child thread runs.
    unsafe {
        (rw_alias as usize as *mut RtVdsoVtable).write(build_vtable(
            vdso_entry,
            vdso_bytes_sz,
            tsc_in_sec,
        ));
    }

    if SysMem::unmap(SysHandle::SELF, 0, u64::MAX, rw_alias).is_err() {
        SysCpu::exit_process(1);
    }
}

fn build_vtable(vdso_entry: u64, vdso_bytes_sz: u64, tsc_in_sec: u64) -> RtVdsoVtable {
    RtVdsoVtable {
        vdso_entry: AtomicU64::new(vdso_entry),
        vdso_bytes_sz: AtomicU64::new(vdso_bytes_sz),

        // Memory management.
        alloc: AtomicU64::new(rt_alloc::alloc as *const () as usize as u64),
        alloc_zeroed: AtomicU64::new(rt_alloc::alloc_zeroed as *const () as usize as u64),
        realloc: AtomicU64::new(rt_alloc::realloc as *const () as usize as u64),
        dealloc: AtomicU64::new(rt_alloc::dealloc as *const () as usize as u64),
        release_handle: AtomicU64::new(rt_alloc::release_handle as *const () as usize as u64),

        // Time management.
        time_instant_now: AtomicU64::new(rt_time::time_instant_now as *const () as usize as u64),
        time_ticks_to_nanos: AtomicU64::new(rt_time::ticks_to_nanos as *const () as usize as u64),
        time_nanos_to_ticks: AtomicU64::new(rt_time::nanos_to_ticks as *const () as usize as u64),
        time_ticks_in_sec: AtomicU64::new(tsc_in_sec),
        time_abs_ticks_to_nanos: AtomicU64::new(
            rt_time::abs_ticks_to_nanos as *const () as usize as u64,
        ),

        // Futex.
        futex_wait: AtomicU64::new(rt_futex::futex_wait as *const () as usize as u64),
        futex_wake: AtomicU64::new(rt_futex::futex_wake as *const () as usize as u64),
        futex_wake_all: AtomicU64::new(rt_futex::futex_wake_all as *const () as usize as u64),

        // Process-related.
        proc_args: AtomicU64::new(rt_process::args as *const () as usize as u64),
        proc_get_full_env: AtomicU64::new(rt_process::get_full_env as *const () as usize as u64),
        proc_getenv: AtomicU64::new(rt_process::getenv as *const () as usize as u64),
        proc_setenv: AtomicU64::new(rt_process::setenv as *const () as usize as u64),
        proc_spawn: AtomicU64::new(rt_process::spawn as *const () as usize as u64),
        proc_kill: AtomicU64::new(rt_process::kill as *const () as usize as u64),
        proc_wait: AtomicU64::new(rt_process::wait as *const () as usize as u64),
        proc_status: AtomicU64::new(rt_process::status as *const () as usize as u64),
        proc_exit: AtomicU64::new(rt_process::exit as *const () as usize as u64),

        // Thread Local Storage.
        tls_create: AtomicU64::new(rt_tls::create as *const () as usize as u64),
        tls_set: AtomicU64::new(rt_tls::set as *const () as usize as u64),
        tls_get: AtomicU64::new(rt_tls::get as *const () as usize as u64),
        tls_destroy: AtomicU64::new(rt_tls::destroy as *const () as usize as u64),

        // Thread management.
        thread_spawn: AtomicU64::new(rt_thread::spawn as *const () as usize as u64),
        thread_sleep: AtomicU64::new(rt_thread::sleep as *const () as usize as u64),
        thread_yield: AtomicU64::new(rt_thread::yield_now as *const () as usize as u64),
        thread_set_name: AtomicU64::new(rt_thread::set_name as *const () as usize as u64),
        thread_join: AtomicU64::new(rt_thread::join as *const () as usize as u64),

        // Filesystem.
        fs_is_terminal: AtomicU64::new(rt_fs::is_terminal as *const () as usize as u64),
        fs_open: AtomicU64::new(rt_fs::open as *const () as usize as u64),
        fs_close: AtomicU64::new(posix::posix_close as *const () as usize as u64),
        fs_get_file_attr: AtomicU64::new(rt_fs::get_file_attr as *const () as usize as u64),
        fs_fsync: AtomicU64::new(rt_fs::fsync as *const () as usize as u64),
        fs_datasync: AtomicU64::new(rt_fs::datasync as *const () as usize as u64),
        fs_truncate: AtomicU64::new(rt_fs::truncate as *const () as usize as u64),
        fs_read: AtomicU64::new(posix::posix_read as *const () as usize as u64),
        fs_read_vectored: AtomicU64::new(posix::posix_read_vectored as *const () as usize as u64),
        fs_write: AtomicU64::new(posix::posix_write as *const () as usize as u64),
        fs_write_vectored: AtomicU64::new(posix::posix_write_vectored as *const () as usize as u64),
        fs_flush: AtomicU64::new(posix::posix_flush as *const () as usize as u64),
        fs_seek: AtomicU64::new(rt_fs::seek as *const () as usize as u64),
        fs_mkdir: AtomicU64::new(rt_fs::mkdir as *const () as usize as u64),
        fs_unlink: AtomicU64::new(rt_fs::unlink as *const () as usize as u64),
        fs_rename: AtomicU64::new(rt_fs::rename as *const () as usize as u64),
        fs_rmdir: AtomicU64::new(rt_fs::rmdir as *const () as usize as u64),
        fs_rmdir_all: AtomicU64::new(rt_fs::rmdir_all as *const () as usize as u64),
        fs_set_perm: AtomicU64::new(rt_fs::set_perm as *const () as usize as u64),
        fs_set_file_perm: AtomicU64::new(rt_fs::set_file_perm as *const () as usize as u64),
        fs_stat: AtomicU64::new(rt_fs::stat as *const () as usize as u64),
        fs_canonicalize: AtomicU64::new(rt_fs::canonicalize as *const () as usize as u64),
        fs_copy: AtomicU64::new(rt_fs::copy as *const () as usize as u64),
        fs_opendir: AtomicU64::new(rt_fs::opendir as *const () as usize as u64),
        fs_closedir: AtomicU64::new(posix::closedir as *const () as usize as u64),
        fs_readdir: AtomicU64::new(rt_fs::readdir as *const () as usize as u64),
        fs_getcwd: AtomicU64::new(rt_fs::getcwd as *const () as usize as u64),
        fs_chdir: AtomicU64::new(rt_fs::chdir as *const () as usize as u64),
        fs_duplicate: AtomicU64::new(posix::posix_duplicate as *const () as usize as u64),
        fs_file_lock: AtomicU64::new(posix::posix_file_lock as *const () as usize as u64),
        fs_move_noreplace: AtomicU64::new(rt_fs::move_noreplace as *const () as usize as u64),

        // Networking.
        dns_lookup: AtomicU64::new(net::rt_net::dns_lookup as *const () as usize as u64),
        net_bind: AtomicU64::new(net::rt_net::bind as *const () as usize as u64),
        net_listen: AtomicU64::new(net::rt_net::listen as *const () as usize as u64),
        net_accept: AtomicU64::new(net::rt_net::accept as *const () as usize as u64),
        net_tcp_connect: AtomicU64::new(net::rt_net::tcp_connect as *const () as usize as u64),
        net_udp_connect: AtomicU64::new(net::rt_net::udp_connect as *const () as usize as u64),
        net_socket_addr: AtomicU64::new(net::rt_net::socket_addr as *const () as usize as u64),
        net_peer_addr: AtomicU64::new(net::rt_net::peer_addr as *const () as usize as u64),
        net_setsockopt: AtomicU64::new(net::rt_net::setsockopt as *const () as usize as u64),
        net_getsockopt: AtomicU64::new(net::rt_net::getsockopt as *const () as usize as u64),
        net_peek: AtomicU64::new(net::rt_net::peek as *const () as usize as u64),
        net_udp_recv_from: AtomicU64::new(net::rt_net::udp_recv_from as *const () as usize as u64),
        net_udp_peek_from: AtomicU64::new(net::rt_net::udp_peek_from as *const () as usize as u64),
        net_udp_send_to: AtomicU64::new(net::rt_net::udp_send_to as *const () as usize as u64),
        net_udp_multicast_op_v4: AtomicU64::new(
            net::rt_net::udp_multicast_op_v4 as *const () as usize as u64,
        ),
        net_udp_multicast_op_v6: AtomicU64::new(
            net::rt_net::udp_multicast_op_v6 as *const () as usize as u64,
        ),

        // Poll.
        poll_new: AtomicU64::new(rt_poll::new as *const () as usize as u64),
        poll_add: AtomicU64::new(rt_poll::add as *const () as usize as u64),
        poll_set: AtomicU64::new(rt_poll::set as *const () as usize as u64),
        poll_del: AtomicU64::new(rt_poll::del as *const () as usize as u64),
        poll_wait: AtomicU64::new(rt_poll::wait as *const () as usize as u64),
        poll_wake: AtomicU64::new(rt_poll::wake as *const () as usize as u64),

        // Misc.
        log_to_kernel: AtomicU64::new(util::logging::log_to_kernel as *const () as usize as u64),
        log_backtrace: AtomicU64::new(util::logging::log_backtrace as *const () as usize as u64),
        fill_random_bytes: AtomicU64::new(fill_random_bytes as *const () as usize as u64),
        num_cpus: AtomicU64::new(num_cpus as *const () as usize as u64),
        internal_helper: AtomicU64::new(vdso_internal_helper as *const () as usize as u64),
        current_exe: AtomicU64::new(rt_process::current_exe as *const () as usize as u64),
        current_pid: AtomicU64::new(rt_process::current_pid as *const () as usize as u64),
        ctrl_c_register_handler: AtomicU64::new(
            rt_process::ctrl_c_register_handler as *const () as usize as u64,
        ),
        ctrl_c_wait: AtomicU64::new(rt_process::ctrl_c_wait as *const () as usize as u64),
    }
}

/// # Safety
///
/// Assumes ptr is properly allocated.
pub unsafe extern "C" fn fill_random_bytes(ptr: *mut u8, size: usize) {
    // Only the carry flag says whether a draw succeeded. A zero with the flag
    // set is a legitimate one-in-2^64 value, and treating it as a failure --
    // which is what this used to do -- kills the process for drawing a valid
    // number. A real failure is the DRNG reseeding under load, so the Intel SDM
    // asks for a short retry; ten is its figure. There is no fallback to a
    // weaker source: callers key hashes and ciphers with these bytes, and
    // quietly handing them something guessable is worse than not continuing.
    const MAX_DRAWS: u32 = 10;

    let mut curr_pos = 0_usize;
    let mut remainder = size;
    unsafe {
        while remainder > 0 {
            let mut val = 0_u64;
            let mut draws = 0_u32;
            while core::arch::x86_64::_rdrand64_step(&mut val) != 1 {
                draws += 1;
                if draws == MAX_DRAWS {
                    panic!("RDRAND failed {MAX_DRAWS} times in a row: the CPU's RNG is broken");
                }
            }
            let to_copy = remainder.min(8);
            copy_nonoverlapping(
                &val as *const u64 as usize as *const u8,
                ptr.add(curr_pos),
                to_copy,
            );
            remainder -= to_copy;
            curr_pos += to_copy;
        }
    }
}

pub extern "C" fn num_cpus() -> usize {
    moto_sys::num_cpus() as usize
}

pub extern "C" fn vdso_internal_helper(
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> u64 {
    match a0 {
        0 => net::rt_net::vdso_internal_helper(a1, a2, a3, a4, a5),
        1 => util::logging::internal_test(a1),
        _ => panic!("Unrecognized option {a0}"),
    }
}

pub extern "C" fn vdso_unimplemented() {
    moto_log!("VDSO: unimplemented");
    panic!("unimplemented")
}
