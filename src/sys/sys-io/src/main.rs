#![allow(internal_features)]
#![feature(core_intrinsics)]
#![feature(io_error_more)]
#![feature(motor_ext)]

mod logger;
// mod net;
mod rt_vdso;
mod runtime;
#[cfg(debug_assertions)]
mod self_test;
mod stats_server;
#[cfg(debug_assertions)]
mod tests;
mod util;

extern crate alloc;

#[macro_export]
macro_rules! moto_log {
    ($($arg:tt)*) => {
        {
            // Note: don't do file!()/line!() here because it is done in logger.rs.
            moto_sys::SysRay::log(alloc::format!($($arg)*).as_str()).ok();
        }
    };
}

fn _log_to_cloud_hypervisor(c: u8) {
    unsafe {
        core::arch::asm!(
            "out 0x80, al",
            in("al") c,
            options(nomem, nostack, preserves_flags)
        )
    };
}

#[unsafe(no_mangle)]
pub extern "C" fn motor_has_proc_data() -> u8 {
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn motor_runtime_start() {
    // Can't panic before vdso has been loaded.
    let _ = logger::init();
    rt_vdso::load();

    // As we don't have stderr, install a custom panic hook to log to kernel.
    std::panic::set_hook(Box::new(|info| {
        moto_sys::SysRay::sys_panic_notify();

        static PANICKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if PANICKED.swap(true, std::sync::atomic::Ordering::SeqCst) {
            // Here we protect from concurrent panics: if we end up here, another
            // panic is being processed, so we just chill.
            std::thread::sleep(std::time::Duration::from_secs(100_000));
        }

        std::thread::sleep(std::time::Duration::from_millis(10));
        log::error!("{info}");
        moto_rt::error::log_backtrace(-1);
        moto_sys::SysCpu::exit_process(0xbadc0de)
    }));
}

fn main() {
    #[cfg(debug_assertions)]
    self_test::run_before_boot();

    runtime::init();
    runtime::spawn_async();

    let mut cmd = std::process::Command::new("/system/services/sys-init");

    // Init deals with stdio.
    cmd.stdin(std::process::Stdio::null());
    cmd.stdout(std::process::Stdio::null());
    cmd.stderr(std::process::Stdio::null());

    cmd.current_dir("/");

    // Give init the full caps.
    cmd.env(moto_sys::caps::MOTOR_OS_CAPS_ENV_KEY, "0xffffffffffffffff");

    // Start sys-init and wait on it (exit when sys-init exits).
    let mut init_join_handle = cmd.spawn().expect("Error starting sys-init: ");

    // Defer stats services start.
    std::thread::sleep(std::time::Duration::from_millis(500));
    stats_server::start();
    runtime::net::stats::start_socket_stats_service();

    #[cfg(debug_assertions)]
    self_test::run_at_boot();

    init_join_handle.wait().unwrap();

    #[cfg(debug_assertions)]
    moto_sys::SysRay::log("sys-io exiting").ok();
}
