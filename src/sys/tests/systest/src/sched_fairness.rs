//! A thread that spends nearly all its time inside syscalls still gives its
//! CPU up every tick: a timer armed on that CPU fires on time, and the
//! kernel counts the syscall-exit yields that make it so. The same holds for
//! a thread that takes page faults all the time. And a page fault as such is
//! not a reason to give the CPU up, however busy the CPUs are. Nor does a
//! thread that another thread wakes wait behind the threads that compute.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use moto_sys::sys_mem::PAGE_SIZE_SMALL;
use moto_sys::{SysCpu, SysHandle, SysMem};

/// A sleep next to a kernel-bound thread may wait for the next tick and for
/// that thread's own re-queue, tens of milliseconds at most; if the tick
/// does not end that thread's slice, the sleep waits for a tick to land in
/// the thread's microseconds of user mode, which takes seconds.
const WORST_SLEEP: Duration = Duration::from_millis(150);

/// With every CPU busy, a thread that waited for a queue turn after each
/// page fault took 5 to 10 ms per fault; going on at once takes microseconds.
const BUSY_FAULTS: u64 = 512;
const BUSY_FAULTS_TIME: Duration = Duration::from_millis(500);

/// With more compute threads than CPUs, a woken thread that waited for a
/// queue turn took a tick or more per wake; going ahead of the threads
/// that were preempted, it takes microseconds.
const BUSY_EXCHANGES: u32 = 64;
const BUSY_EXCHANGES_TIME: Duration = Duration::from_millis(300);

pub fn run_all_tests() {
    test_page_faults_on_busy_cpus();
    test_wakes_on_busy_cpus();

    let num_cpus = moto_sys::num_cpus();
    if num_cpus < 2 {
        println!("sched_fairness::run_all_tests: SKIPPED (one cpu)");
        return;
    }
    // CPU 0 is reserved for the I/O manager's affinity.
    let cpu = num_cpus - 1;
    let yields_before =
        crate::memory::kernel_metric_at("sched.syscall_exit_yields", moto_sys::stats::PID_KERNEL);

    // The syscall-bound thread: each iteration zeroes 16 pages in the kernel
    // and spends a few instructions in user mode.
    let (median, worst) = sleeps_beside(cpu, "syscall-bound", || {
        let addr = SysMem::alloc(PAGE_SIZE_SMALL, 16).unwrap();
        SysMem::free(addr).unwrap();
    });
    let yields =
        crate::memory::kernel_metric_at("sched.syscall_exit_yields", moto_sys::stats::PID_KERNEL)
            - yields_before;
    assert!(yields > 0, "no syscall gave the CPU up at its exit");

    // The fault-bound thread: a page fault per page, two syscalls per 1024.
    // A tick that lands in a page fault must end its slice as one that
    // lands in a syscall does, or most sleeps wait for several ticks.
    let (median_faulting, worst_faulting) = sleeps_beside(cpu, "fault-bound", || {
        SysMem::free(map_and_touch(1024)).unwrap();
    });
    assert!(
        median_faulting < median * 3 / 2,
        "a 1 ms sleep next to a fault-bound thread took {median_faulting:?} as a rule, \
        and {median:?} next to a syscall-bound one"
    );
    println!(
        "sched_fairness::run_all_tests PASS: sleep {median:?}, worst {worst:?}, {yields} yields; \
        next to page faults {median_faulting:?}, worst {worst_faulting:?}"
    );
}

/// Maps `pages` pages lazily and writes to each: one page fault per page.
fn map_and_touch(pages: u64) -> u64 {
    let flags = SysMem::F_READABLE | SysMem::F_WRITABLE | SysMem::F_LAZY;
    let addr = SysMem::map(
        SysHandle::SELF,
        flags,
        u64::MAX,
        u64::MAX,
        PAGE_SIZE_SMALL,
        pages,
    )
    .unwrap();
    for page in 0..pages {
        unsafe { ((addr + page * PAGE_SIZE_SMALL) as *mut u8).write_volatile(1) };
    }
    addr
}

/// 50 one-millisecond sleeps on `cpu` while a thread pinned to it runs
/// `work` in a loop: the median and the longest. The sleeper's timeouts are
/// that CPU's software timers, popped only when its scheduler loop runs.
fn sleeps_beside(cpu: u32, what: &str, work: fn()) -> (Duration, Duration) {
    let stop = Arc::new(AtomicBool::new(false));
    let worker = std::thread::spawn({
        let stop = stop.clone();
        move || {
            // Affinity takes effect at the next scheduling; a thread that
            // then never reschedules would stay where it was.
            SysCpu::affine_to_cpu(Some(cpu)).unwrap();
            SysCpu::sched_yield();
            while !stop.load(Ordering::Relaxed) {
                work();
            }
        }
    });

    SysCpu::affine_to_cpu(Some(cpu)).unwrap();
    SysCpu::sched_yield();
    let mut sleeps = [Duration::ZERO; 50];
    for sleep in &mut sleeps {
        let started = Instant::now();
        std::thread::sleep(Duration::from_millis(1));
        *sleep = started.elapsed();
        assert!(
            *sleep < WORST_SLEEP,
            "a 1 ms sleep next to a {what} thread took {sleep:?}"
        );
    }
    SysCpu::affine_to_cpu(None).unwrap();
    stop.store(true, Ordering::Relaxed);
    worker.join().unwrap();
    sleeps.sort();
    (sleeps[sleeps.len() / 2], sleeps[sleeps.len() - 1])
}

/// Runs `work` while `per_cpu` compute threads per CPU keep the CPUs busy.
fn with_busy_cpus<T>(per_cpu: u32, work: impl FnOnce() -> T) -> T {
    let count = per_cpu * moto_sys::num_cpus();
    let stop = Arc::new(AtomicBool::new(false));
    let running = Arc::new(AtomicU32::new(0));
    let spinners: Vec<_> = (0..count)
        .map(|_| {
            let (stop, running) = (stop.clone(), running.clone());
            std::thread::spawn(move || {
                running.fetch_add(1, Ordering::Relaxed);
                while !stop.load(Ordering::Relaxed) {
                    core::hint::spin_loop();
                }
            })
        })
        .collect();
    while running.load(Ordering::Relaxed) < count {
        std::thread::sleep(Duration::from_millis(1));
    }
    let result = work();
    stop.store(true, Ordering::Relaxed);
    for spinner in spinners {
        spinner.join().unwrap();
    }
    result
}

fn test_page_faults_on_busy_cpus() {
    let (addr, elapsed) = with_busy_cpus(1, || {
        let started = Instant::now();
        (map_and_touch(BUSY_FAULTS), started.elapsed())
    });
    SysMem::free(addr).unwrap();
    assert!(
        elapsed < BUSY_FAULTS_TIME,
        "{BUSY_FAULTS} page faults on busy CPUs took {elapsed:?}"
    );
    println!("test_page_faults_on_busy_cpus PASS: {BUSY_FAULTS} faults in {elapsed:?}");
}

/// Two threads pass a message back and forth; each receive is a wait that
/// the other thread's send ends.
fn test_wakes_on_busy_cpus() {
    let (to_peer, peer_inbox) = std::sync::mpsc::channel::<()>();
    let (to_main, main_inbox) = std::sync::mpsc::channel::<()>();
    let peer = std::thread::spawn(move || {
        while peer_inbox.recv().is_ok() {
            to_main.send(()).unwrap();
        }
    });
    let elapsed = with_busy_cpus(2, || {
        let started = Instant::now();
        for _ in 0..BUSY_EXCHANGES {
            to_peer.send(()).unwrap();
            main_inbox.recv().unwrap();
        }
        started.elapsed()
    });
    drop(to_peer);
    peer.join().unwrap();
    assert!(
        elapsed < BUSY_EXCHANGES_TIME,
        "{BUSY_EXCHANGES} exchanges between two threads on busy CPUs took {elapsed:?}"
    );
    println!("test_wakes_on_busy_cpus PASS: {BUSY_EXCHANGES} exchanges in {elapsed:?}");
}
