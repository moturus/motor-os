use core::arch::asm;
use core::sync::atomic::Ordering;

use moto_sys::KernelStaticPage;

pub extern "C" fn time_instant_now() -> u64 {
    rdtsc()
}

pub extern "C" fn abs_ticks_to_nanos(ticks: u64, out_hi_ptr: *mut u64, out_lo_ptr: *mut u64) {
    let page = KernelStaticPage::get();
    let (anchor, system, base) = page.read_clock(|page| {
        (
            page.tsc_ts.load(Ordering::Relaxed),
            page.system_time.load(Ordering::Relaxed),
            page.base_nsec.load(Ordering::Relaxed),
        )
    });
    let elapsed = page.tsc_scale.ticks_to_nanos(ticks.saturating_sub(anchor));
    let result = elapsed + system as u128 + base as u128;
    unsafe {
        *out_hi_ptr = (result >> 64) as u64;
        *out_lo_ptr = result as u64;
    }
}

pub extern "C" fn ticks_to_nanos(ticks: u64, out_hi_ptr: *mut u64, out_lo_ptr: *mut u64) {
    let result = KernelStaticPage::get().tsc_scale.ticks_to_nanos(ticks);
    unsafe {
        *out_hi_ptr = (result >> 64) as u64;
        *out_lo_ptr = result as u64;
    }
}

pub extern "C" fn nanos_to_ticks(nanos: u64) -> u64 {
    KernelStaticPage::get().tsc_scale.nanos_to_ticks(nanos)
}

fn rdtsc() -> u64 {
    let mut eax: u32;
    let mut edx: u32;

    unsafe {
        asm!(
            "lfence",  // Prevent the CPU from reordering.
            "rdtsc",
            lateout("eax") eax,
            lateout("edx") edx,
            options(nostack)  // Don't say "nomem", otherwise the compiler might reorder.
        );
    }
    ((edx as u64) << 32) | (eax as u64)
}
