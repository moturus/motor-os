use crate::uspace::serial_console;
use crate::util::{LockGuard, SpinLock};

struct Logger {
    serial: SpinLock<()>,
    in_log: [SpinLock<()>; crate::config::MAX_CPUS as usize],
}

static LOGGER: Logger = Logger {
    serial: SpinLock::new(()),
    in_log: [const { SpinLock::new(()) }; crate::config::MAX_CPUS as usize],
};

fn cpu_id() -> u32 {
    if crate::mm::cpu_initialized() {
        crate::arch::current_cpu().into()
    } else {
        crate::arch::apic_cpu_id_32()
    }
}

// Claim this CPU before formatting, allocating or taking any logging locks.
// Nested calls must go straight to serial, even during a console wake.
fn enter(cpu: u32) -> Option<LockGuard<'static, ()>> {
    LOGGER.in_log.get(cpu as usize)?.try_lock()
}

pub fn lock() -> Option<(LockGuard<'static, ()>, LockGuard<'static, ()>)> {
    let guard = enter(cpu_id())?;
    // Tuple fields drop in order. Release the serial port before the CPU.
    Some((LOGGER.serial.lock(line!()), guard))
}

impl log::Log for Logger {
    fn enabled(&self, _metadata: &log::Metadata) -> bool {
        true
    }

    fn log(&self, record: &log::Record) {
        let cpu = cpu_id();
        let guard = enter(cpu);
        let ms = crate::arch::time::system_start_time().elapsed().as_millis();
        let args = format_args!(
            "{:3}:{:03} {cpu:2}: {:6} {}:{} - {}\n\r",
            ms / 1000,
            ms % 1000,
            record.level(),
            record.target(),
            record.line().unwrap_or(0),
            record.args()
        );

        if guard.is_none() {
            return crate::arch::serial::write_serial_args(args);
        }
        if serial_console::logging_to_uspace() {
            let msg = alloc::fmt::format(args);
            if !serial_console::log_to_uspace(&msg) {
                let _lock = self.serial.lock(line!());
                crate::write_serial!("{msg}");
            }
        } else {
            let _lock = self.serial.lock(line!());
            crate::arch::serial::write_serial_args(args);
        }
    }

    fn flush(&self) {}
}

pub fn log_user(thread: &crate::uspace::process::Thread, msg: &str) {
    let cpu = crate::arch::current_cpu();
    let Some(_guard) = enter(cpu.into()) else {
        return crate::write_serial!("{msg}");
    };
    if serial_console::log_to_uspace(msg) {
        return;
    }

    let thr = thread.debug_name();
    let ms = crate::arch::time::system_start_time().elapsed().as_millis();
    let _lock = LOGGER.serial.lock(line!());
    crate::write_serial!(
        "{:3}:{:03} {cpu:2}: {:6} {thr}: {msg}",
        ms / 1000,
        ms % 1000,
        "USER"
    );
}

// Initializes the logger from crate log.
// Must be called after the global allocator has been set up.
pub fn init_logging() {
    assert!(log::set_logger(&LOGGER).is_ok());

    #[cfg(debug_assertions)]
    log::set_max_level(log::LevelFilter::Debug);
    #[cfg(not(debug_assertions))]
    log::set_max_level(log::LevelFilter::Info);

    // NOTE: init.rs sets max log level to INFO before starting
    // the userspace, as otherwise the kernel spams the console too much.
    // This can be overwritten via SysCtl from the userspace.
}
