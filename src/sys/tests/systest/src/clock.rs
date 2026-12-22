use moto_sys::KernelStaticPage;
use std::sync::atomic::Ordering;

type ToNanos = extern "C" fn(u64, *mut u64, *mut u64);

fn nanos(convert: ToNanos, ticks: u64) -> u128 {
    let (mut hi, mut lo) = (0, 0);
    convert(ticks, &mut hi, &mut lo);
    (u128::from(hi) << 64) | u128::from(lo)
}

pub fn test_conversions() -> u64 {
    let page = KernelStaticPage::get();
    assert!(page.version.load(Ordering::Acquire) >= 2);

    // Exercise the vDSO directly, including inputs larger than the subsecond
    // remainder passed by Instant's duration arithmetic.
    let vtable = unsafe { moto_rt::RtVdsoVtable::get() };
    let nanos_to_ticks: extern "C" fn(u64) -> u64 = unsafe {
        core::mem::transmute(
            vtable.time_nanos_to_ticks.load(Ordering::Relaxed) as usize as *const ()
        )
    };
    let ticks_to_nanos: ToNanos = unsafe {
        core::mem::transmute(
            vtable.time_ticks_to_nanos.load(Ordering::Relaxed) as usize as *const ()
        )
    };
    assert_eq!(
        vtable.time_ticks_in_sec.load(Ordering::Relaxed),
        page.tsc_in_sec
    );
    assert_eq!(nanos_to_ticks(1_000_000_000), page.tsc_in_sec);
    let tick_ns = 1_000_000_000_u64.div_ceil(page.tsc_in_sec);
    for ns in [
        (1 << 32) - 1,
        1 << 32,
        (1 << 32) + 1,
        60_000_000_000,
        100_000_000_000_000,
    ] {
        let back = nanos(ticks_to_nanos, nanos_to_ticks(ns));
        assert!(
            back <= ns as u128 && ns as u128 - back <= tick_ns as u128,
            "clock round trip for {ns}ns got {back}ns, tick {tick_ns}ns"
        );
    }
    let limit = nanos_to_ticks(u64::MAX);
    if page.tsc_in_sec >= 1_000_000_000 {
        assert_eq!(limit, u64::MAX);
    } else {
        assert!(nanos(ticks_to_nanos, u64::MAX) > u64::MAX as u128);
        let back = nanos(ticks_to_nanos, limit);
        assert!(back <= u64::MAX as u128 && u64::MAX as u128 - back <= tick_ns as u128);
    }
    let version = test_wall_clock(page);
    println!("clock conversions PASS");
    version
}

fn test_wall_clock(page: &KernelStaticPage) -> u64 {
    let absolute: ToNanos = unsafe {
        core::mem::transmute(
            moto_rt::RtVdsoVtable::get()
                .time_abs_ticks_to_nanos
                .load(Ordering::Relaxed) as usize as *const (),
        )
    };
    let (version, expected, actual) = page.read_clock(|page| {
        let anchor = page.tsc_ts.load(Ordering::Relaxed);
        let base = u128::from(page.system_time.load(Ordering::Relaxed))
            + u128::from(page.base_nsec.load(Ordering::Relaxed));
        // At 2^32 ticks the fixed-point denominator cancels.
        let (mul, shift) = page.tsc_scale.components();
        let mul = u128::from(mul);
        let delta = if shift < 0 {
            mul >> -shift
        } else {
            mul << shift
        };
        (
            page.version.load(Ordering::Relaxed),
            [base, base + delta],
            [nanos(absolute, anchor), nanos(absolute, anchor + (1 << 32))],
        )
    });
    assert_eq!(actual, expected);
    version
}

pub fn test_refresh(initial: u64) {
    // The intervening system tests span many one-second BSP updates.
    assert!(test_wall_clock(KernelStaticPage::get()) > initial);
    println!("clock refresh PASS");
}
