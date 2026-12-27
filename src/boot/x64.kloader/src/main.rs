#![no_std]
#![no_main]

mod cpuid;
mod gdt;
mod mm;
mod pvh;
mod serial;
mod util;

use crate::serial::write_serial as raw_log;

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    raw_log!("PANIC: {info}\n");
    util::vmm_exit()
}

// The VMM loads this ELF directly into writable kernel RAM. Never create
// an immutable static alias of pages that will be relocated in place.
core::arch::global_asm!(
    concat!(
        r#".pushsection .kernel_image,"a"
.incbin ""#,
        env!("MOTO_KERNEL_ELF"),
        r#""
.popsection"#
    ),
    options(raw)
);
const KERNEL_IMAGE_LEN: usize = include_bytes!(env!("MOTO_KERNEL_ELF")).len();

// Keep the wire layout consumed in src/sys/kernel/src/init.rs.
const _: () = {
    use core::mem::{offset_of, size_of};
    use kloader::loader::KernelBootupInfo;
    assert!(size_of::<KernelBootupInfo>() == 32);
    assert!(offset_of!(KernelBootupInfo, pvh_addr) == 0);
    assert!(offset_of!(KernelBootupInfo, start_tsc) == 8);
    assert!(offset_of!(KernelBootupInfo, max_ram_offset) == 16);
    assert!(offset_of!(KernelBootupInfo, num_cpus) == 24);
};

// Called from bootup_bsp.s in 64-bit mode with a valid PVH header.
#[no_mangle]
pub extern "C" fn bsp_start(pvh_addr: u64) -> ! {
    let start = util::rdtsc();
    cpuid::validate();
    util::enable_sse();
    let mut records = unsafe { pvh::BootRecords::read(pvh_addr) };
    let inputs = records.inputs(start);
    let Some(ready) = (unsafe { mm::setup(&inputs) }) else {
        raw_log!("KLOADER: invalid boot layout, firmware or kernel image.\n");
        util::vmm_exit();
    };
    util::full_fence();
    // The kernel copies the boot info before switching away from our stack.
    unsafe { enter(core::ptr::addr_of!(ready.info) as u64, ready.entry) }
}

extern "C" fn ap_start(id: u64, entry: u64) -> ! {
    util::enable_sse();
    assert_eq!(id, cpuid::apic_id_32() as u64);
    unsafe { enter(0, entry) }
}

unsafe fn enter(arg: u64, entry: u64) -> ! {
    // A real SysV call, including its return-address slot. The kernel
    // entry point has signature extern "C" fn(u64) -> ! on every CPU.
    let start: extern "C" fn(u64) -> ! = unsafe { core::mem::transmute(entry) };
    start(arg)
}
