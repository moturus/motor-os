//! Fast in-process kernel self-tests run once at debug boot.

mod process;

use core::sync::atomic::AtomicU64;

use crate::util::StaticPerCpu;

pub(crate) fn run() {
    static_per_cpu();
}

pub(crate) fn run_post_uspace() {
    process::run();
}

pub(crate) fn run_post_sys_io_and_then(on_done: impl FnOnce() + Send + 'static) {
    process::run_post_sys_io_and_then(on_done);
}

fn static_per_cpu() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<StaticPerCpu<u64>>();
    assert_send_sync::<StaticPerCpu<AtomicU64>>();

    const VALUE: u64 = 0x511_cafe_babe;

    let cpu = crate::arch::current_cpu();
    let percpu = StaticPerCpu::<u64>::init();

    assert!(percpu.is_null());
    assert!(percpu.get().is_none());
    assert_eq!(percpu.count_set(), 0);

    let mut empty_visits = 0_usize;
    let mut visit_empty = |_, _: &u64| {
        empty_visits += 1;
        false
    };
    percpu.for_each_cpu(&mut visit_empty);
    assert_eq!(empty_visits, 0);

    let published: &'static u64 = percpu.set_per_cpu(&VALUE);
    assert!(!percpu.is_null());
    assert_eq!(percpu.count_set(), 1);

    // Nested/reentrant lookups must coexist as shared references.
    let outer: &'static u64 = percpu.get_per_cpu();
    let inner: &'static u64 = percpu.get_per_cpu();
    let opt: &'static u64 = percpu.get().expect("StaticPerCpu slot must be set");
    let by_cpu: &'static u64 = percpu.get_for_cpu(cpu);
    assert!(core::ptr::eq(published, outer));
    assert!(core::ptr::eq(outer, inner));
    assert!(core::ptr::eq(outer, opt));
    assert!(core::ptr::eq(outer, by_cpu));
    assert_eq!(
        (*outer, *inner, *opt, *by_cpu),
        (VALUE, VALUE, VALUE, VALUE)
    );

    let mut visited = 0_usize;
    let mut visit = |seen_cpu, seen_val: &u64| {
        assert_eq!(seen_cpu, cpu);
        assert!(core::ptr::eq(seen_val, outer));
        visited += 1;
        false
    };
    percpu.for_each_cpu(&mut visit);
    assert_eq!(visited, 1);

    let mut stopped = 0_usize;
    let mut stop = |seen_cpu, seen_val: &u64| {
        assert_eq!(seen_cpu, cpu);
        assert!(core::ptr::eq(seen_val, outer));
        stopped += 1;
        true
    };
    percpu.for_each_cpu(&mut stop);
    assert_eq!(stopped, 1);
}
