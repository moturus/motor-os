use core::mem::MaybeUninit;
use core::sync::atomic::*;

use core::arch::asm;
use core::time::Duration;
use moto_sys::TscScale;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Instant {
    tsc_val: u64,
}

pub const NANOS_IN_SEC: u64 = 1_000_000_000;

impl Instant {
    pub const fn nan() -> Self {
        Instant { tsc_val: 0 }
    }
    pub fn is_nan(&self) -> bool {
        self.tsc_val == 0
    }

    pub fn from_u64(val: u64) -> Self {
        Instant { tsc_val: val }
    }
    pub fn as_u64(&self) -> u64 {
        self.tsc_val
    }

    pub fn from_nanos(nanos: u64) -> Self {
        Instant {
            tsc_val: tsc_scale().nanos_to_ticks(nanos),
        }
    }

    pub fn now() -> Self {
        Instant { tsc_val: rdtsc() }
    }

    pub fn raw_tsc(&self) -> u64 {
        self.tsc_val
    }

    pub fn duration_since(&self, earlier: Instant) -> Duration {
        if earlier.tsc_val > self.tsc_val {
            // TODO: figure out why this happens in hyperv + qemu.
            log::error!(
                "time goes back: earlier: {:x} > later: {:x}",
                earlier.tsc_val,
                self.tsc_val
            );
            panic!();
        }

        let tsc_diff = self.tsc_val - earlier.tsc_val;
        if tsc_diff == 0 {
            return Duration::ZERO;
        }

        let tsc_in_sec = GLOBALS.tsc_in_sec.load(Ordering::Acquire);
        if core::intrinsics::unlikely(tsc_in_sec == 0) {
            return Duration::ZERO;
        }
        let secs = tsc_diff / tsc_in_sec;
        let nanos = tsc_scale().ticks_to_nanos(tsc_diff % tsc_in_sec);

        Duration::new(secs, nanos as u32)
    }

    pub fn elapsed(&self) -> Duration {
        Instant::now().duration_since(*self)
    }

    pub const fn infinite_future() -> Self {
        Instant { tsc_val: u64::MAX }
    }
}

fn duration_to_ticks(duration: Duration) -> u64 {
    let secs = duration
        .as_secs()
        .saturating_mul(GLOBALS.tsc_in_sec.load(Ordering::Acquire));
    let nanos = duration.subsec_nanos();
    if nanos == 0 {
        secs
    } else {
        secs.saturating_add(tsc_scale().nanos_to_ticks(nanos as u64))
    }
}

impl core::ops::Add<Duration> for Instant {
    type Output = Instant;

    fn add(self, other: Duration) -> Instant {
        Instant::from_u64(self.tsc_val.saturating_add(duration_to_ticks(other)))
    }
}

impl core::ops::Sub<Duration> for Instant {
    type Output = Instant;

    fn sub(self, other: Duration) -> Self::Output {
        Instant::from_u64(self.tsc_val.saturating_sub(duration_to_ticks(other)))
    }
}

fn rdtsc() -> u64 {
    let mut eax: u32;
    let mut edx: u32;

    // core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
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

// see https://www.kernel.org/doc/Documentation/virt/kvm/msr.rst
// see https://www.kernel.org/doc/html/latest/virt/kvm/cpuid.html
pub fn init_pvclock() {
    let cpu = crate::arch::apic_cpu_id_32() as usize;
    assert!(cpu < crate::config::MAX_CPUS as usize);
    let ti = &PVCLOCK.vcpu_time_info[cpu].info;
    enable_kvm_system_time(ti);

    if cpu != crate::arch::bsp() as usize {
        let _ = read_vcpu_time_info(ti);
        return;
    }

    // Keep KVM's wall-clock initialization before the boot logo (see init.rs).
    let _ = read_wall_clock();
    let (scale, _, _) = read_vcpu_time_info(ti);
    let (mul, shift) = scale.components();
    let ticks = scale.nanos_to_ticks(NANOS_IN_SEC);
    assert_ne!(ticks, 0);

    // The BSP publishes one rate for all CPUs and userspace. Deadlines
    // remain in these units across subsequent wall-clock updates.
    GLOBALS.tsc_shift.store(shift, Ordering::Relaxed);
    GLOBALS.tsc_mul.store(mul, Ordering::Release);
    GLOBALS.tsc_in_sec.store(ticks, Ordering::Release);
}

fn enable_kvm_system_time(ti: &PvClockVcpuTimeInfo) {
    let ptr_ti: *const PvClockVcpuTimeInfo = ti;
    let addr_ti = crate::arch::paging::virt_to_phys(ptr_ti as u64).unwrap();
    assert_eq!(addr_ti % 64, 0);

    const MSR_KVM_SYSTEM_TIME_NEW: u32 = 0x4b564d01;
    // Addr + 1 to enable.
    super::wrmsr(MSR_KVM_SYSTEM_TIME_NEW, addr_ti + 1);
}

fn read_wall_clock() -> u64 {
    assert_eq!(crate::arch::apic_cpu_id_32(), crate::arch::bsp() as u32);
    let ptr_wc: *const PvClockWallClock = &PVCLOCK.wall_clock as *const _;
    let addr_wc = crate::arch::paging::virt_to_phys(ptr_wc as usize as u64).unwrap();
    assert_eq!(addr_wc % 64, 0);

    const MSR_KVM_WALL_CLOCK_NEW: u32 = 0x4b564d00;
    super::wrmsr(MSR_KVM_WALL_CLOCK_NEW, addr_wc);

    // From https://www.kernel.org/doc/Documentation/virt/kvm/msr.rst:
    //     KVM is only guaranteed to update PvClockWallClock at the moment of MSR write.
    //     Users that want to reliably query this information more than once have
    //     to write more than once to this MSR.
    let (mut sec, mut nsec): (u32, u32);

    let mut iters = 0_u64;
    loop {
        if iters > 1_000_000 {
            panic!("PvClockWallClock update looping.");
        }
        if iters.is_multiple_of(10_000) {
            super::wrmsr(MSR_KVM_WALL_CLOCK_NEW, addr_wc);
            if iters > 0 {
                // If we don't trigger a VM exit, the host KVM sometimes
                // does not update system time. Which is a bug on their side, as
                // wrmsr above should trigger a VM exit.
                crate::raw_log!("\n");
            }
        }
        iters += 1;
        let ver = PVCLOCK.wall_clock.version.load(Ordering::Acquire);
        if (ver == 0) || (ver & 1 != 0) {
            continue;
        }

        sec = PVCLOCK.wall_clock.sec.load(Ordering::Relaxed);
        nsec = PVCLOCK.wall_clock.nsec.load(Ordering::Relaxed);

        // Seqlock re-check: the fence keeps the field loads above from being
        // reordered past the second version load (Linux: virt_rmb()).
        fence(Ordering::Acquire);
        if PVCLOCK.wall_clock.version.load(Ordering::Relaxed) == ver {
            break;
        }
    }

    sec as u64 * NANOS_IN_SEC + nsec as u64
}

fn read_vcpu_time_info(ti: &PvClockVcpuTimeInfo) -> (TscScale, u64, u64) {
    let mut iter = 0_u64;
    loop {
        iter += 1;
        let ver = ti.version.load(Ordering::Acquire);
        if iter > 100_000_000 {
            panic!("PvClockVcpuTimeInfo update looping: ver = {}", ver);
        }
        if ver == 0 || ver & 1 != 0 {
            core::hint::spin_loop();
            continue;
        }

        let tsc_mul = ti.tsc_to_system_mul.load(Ordering::Relaxed);
        let tsc_shift = ti.tsc_shift.load(Ordering::Relaxed);
        let tsc_ts = ti.tsc_timestamp.load(Ordering::Relaxed);
        let system_time = ti.system_time.load(Ordering::Relaxed);

        // Seqlock re-check: the fence keeps the field loads above from being
        // reordered past the second version load (Linux: virt_rmb()).
        fence(Ordering::Acquire);
        if ti.version.load(Ordering::Relaxed) == ver {
            let scale = TscScale::new(tsc_mul, tsc_shift).expect("invalid KVM clock scale");
            return (scale, tsc_ts, system_time);
        }
    }
}

pub fn tsc_scale() -> TscScale {
    TscScale::new(
        GLOBALS.tsc_mul.load(Ordering::Acquire),
        GLOBALS.tsc_shift.load(Ordering::Relaxed),
    )
    .unwrap()
}

pub fn tsc_in_sec() -> u64 {
    let val = GLOBALS.tsc_in_sec.load(Ordering::Acquire);
    assert_ne!(0, val);
    val
}

pub fn system_start_time() -> Instant {
    // CPU accounting starts at TSC zero, so uptime must start there too.
    Instant::from_u64(0)
}

pub fn populate_kernel_static_page(
    page: &moto_sys::KernelStaticPage,
    last_scale: &mut Option<TscScale>,
) {
    let base_nsec = read_wall_clock();
    let ti = &PVCLOCK.vcpu_time_info[crate::arch::bsp() as usize].info;
    let (scale, tsc_ts, system_time) = read_vcpu_time_info(ti);

    // Report each transition once, outside the publication window. Existing
    // deadlines and the runtime still use the original boot scale.
    let previous = last_scale.replace(scale).unwrap_or(page.tsc_scale);
    if scale != previous {
        #[cfg(debug_assertions)]
        panic!("KVM TSC scale changed from {previous:?} to {scale:?}");
        #[cfg(not(debug_assertions))]
        crate::raw_log!(
            "\nERROR: KVM TSC scale changed from {previous:?} to {scale:?}, keeping boot scale {:?}",
            page.tsc_scale
        );
    }

    // Odd/even seqlock publication (BSP is the sole writer).
    let prev = page.version.load(Ordering::Relaxed);
    debug_assert_eq!(prev & 1, 0);
    page.version.store(prev.wrapping_add(1), Ordering::Relaxed);
    // A reader seeing any new field must also see the odd version or later.
    fence(Ordering::Release);
    page.tsc_ts.store(tsc_ts, Ordering::Relaxed);
    page.system_time.store(system_time, Ordering::Relaxed);
    page.base_nsec.store(base_nsec, Ordering::Relaxed);
    page.version.store(prev.wrapping_add(2), Ordering::Release);
}

struct Globals {
    tsc_in_sec: AtomicU64,
    tsc_mul: AtomicU32,
    tsc_shift: AtomicI8,
}

#[derive(core::fmt::Debug)]
#[repr(C)]
struct PvClockWallClock {
    version: AtomicU32,
    sec: AtomicU32,
    nsec: AtomicU32,
}

// See https://www.kernel.org/doc/Documentation/virt/kvm/msr.rst.
#[derive(core::fmt::Debug)]
#[repr(C)]
struct PvClockVcpuTimeInfo {
    version: AtomicU32,
    pad0: u32,
    tsc_timestamp: AtomicU64,
    system_time: AtomicU64,
    tsc_to_system_mul: AtomicU32,
    tsc_shift: AtomicI8,
    flags: AtomicU8,
    pad: [u8; 2],
}

#[repr(C, align(64))]
struct AlignedPvClockVcpuTimeInfo {
    info: PvClockVcpuTimeInfo,
}

/// KVM-owned clock data. Each vCPU gets its own cache-line-sized ABI object.
/// KVM keeps each vCPU's time info in a single-page cache and silently
/// ignores an area that crosses a page boundary, so the 64-byte alignment
/// (4096 % 64 == 0) is what guarantees every 32-byte entry stays within a
/// page. The wall clock only needs 4-byte alignment.
#[repr(C, align(64))]
struct PvClockData {
    wall_clock: PvClockWallClock,
    vcpu_time_info: [AlignedPvClockVcpuTimeInfo; crate::config::MAX_CPUS as usize],
}

const _: () = {
    assert!(core::mem::size_of::<PvClockWallClock>() == 12);
    assert!(core::mem::size_of::<PvClockVcpuTimeInfo>() == 32);
    assert!(core::mem::size_of::<AlignedPvClockVcpuTimeInfo>() == 64);
    assert!(core::mem::offset_of!(PvClockData, vcpu_time_info) == 64);
    assert!(core::mem::size_of::<PvClockData>() == 64 * (1 + crate::config::MAX_CPUS as usize));
};

static GLOBALS: Globals = Globals {
    tsc_in_sec: AtomicU64::new(0),
    tsc_mul: AtomicU32::new(0),
    tsc_shift: AtomicI8::new(0),
};
static PVCLOCK: PvClockData = unsafe { MaybeUninit::<PvClockData>::zeroed().assume_init() };

#[cfg(debug_assertions)]
pub fn self_test() {
    let far = Instant::now() + Duration::MAX;
    assert_eq!(far.as_u64(), u64::MAX);
    assert_eq!((Instant::now() - Duration::MAX).as_u64(), 0);
}
