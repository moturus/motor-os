pub mod process;
pub mod syscall;

pub use process::Process;

// Public because arch::irq interacts with serial_console.
pub mod serial_console;

pub(crate) mod oom;
pub(crate) mod pager;
pub(crate) mod shared;

mod sysobject;
pub use sysobject::SysObject;

// Syscalls.
mod sys_cpu;
mod sys_mem;
pub(crate) mod sys_obj;
mod sys_ray;
mod sys_ray_dbg;

pub use sysobject::process_wake_events;

pub fn init() {
    shared::init();
}
