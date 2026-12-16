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
    test_idle_wakeups(num_cpus);
    // CPU 0 is reserved for the I/O manager's affinity.
    let cpu = num_cpus - 1;
    let yields_before =
        crate::memory::kernel_metric_at("sched.syscall_exit_yields", moto_sys::stats::PID_KERNEL);

    // The syscall-bound thread: each iteration zeroes 16 pages in the kernel
    // and spends a few instructions in user mode.
    let worst = with_pinned_worker(
        cpu,
        || {
            let addr = SysMem::alloc(PAGE_SIZE_SMALL, 16).unwrap();
            SysMem::free(addr).unwrap();
        },
        || worst_sleep("syscall-bound"),
    );
    let yields =
        crate::memory::kernel_metric_at("sched.syscall_exit_yields", moto_sys::stats::PID_KERNEL)
            - yields_before;
    assert!(yields > 0, "no syscall gave the CPU up at its exit");

    let (worst_faulting, fault_yields) = with_pinned_worker(
        cpu,
        || {
            SysMem::free(map_and_touch(1024)).unwrap();
        },
        || {
            let fault_yields = || {
                crate::memory::kernel_metric_at(
                    "sched.page_fault_tick_yields",
                    moto_sys::current_pid(),
                )
            };
            // Yielding leaves this peer runnable on the faulting worker's CPU.
            // Its next turn can then come from a tick inside a page fault.
            let before = fault_yields();
            for _ in 0..16 {
                SysCpu::sched_yield();
            }
            let yields = fault_yields() - before;
            assert!(
                yields > 0,
                "no page fault yielded on a tick while its peer was runnable"
            );
            (worst_sleep("fault-bound"), yields)
        },
    );
    println!(
        "sched_fairness::run_all_tests PASS: worst sleep {worst:?}, {yields} syscall yields; \
        next to page faults {worst_faulting:?}, {fault_yields} page-fault tick yields"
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

fn with_pinned_worker<T: Send>(cpu: u32, work: fn(), peer: impl FnOnce() -> T + Send) -> T {
    let pin = || {
        // Affinity takes effect the next time the thread is scheduled.
        SysCpu::affine_to_cpu(Some(cpu)).unwrap();
        while moto_sys::current_cpu() != cpu {
            std::thread::sleep(Duration::from_millis(1));
        }
    };
    pin();
    std::thread::scope(|scope| {
        let peer = scope.spawn(|| {
            pin();
            peer()
        });
        while !peer.is_finished() {
            work();
        }
        SysCpu::affine_to_cpu(None).unwrap();
        peer.join().unwrap()
    })
}

/// The timeout belongs to the CPU shared with the worker.
fn worst_sleep(what: &str) -> Duration {
    let mut worst = Duration::ZERO;
    for _ in 0..50 {
        let started = Instant::now();
        std::thread::sleep(Duration::from_millis(1));
        let elapsed = started.elapsed();
        assert!(
            elapsed < WORST_SLEEP,
            "a 1 ms sleep next to a {what} thread took {elapsed:?}"
        );
        worst = worst.max(elapsed);
    }
    worst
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

/// Exercise real unpinned wakes on both sides of the halt-poll deadline.
fn test_idle_wakeups(num_cpus: u32) {
    const ROUNDS: u32 = 64;
    const TIMEOUT: Duration = Duration::from_secs(2);
    let peers = (num_cpus - 1) as usize;
    let (register, registrations) = std::sync::mpsc::channel();
    let step = AtomicU32::new(0);
    let awake = AtomicU32::new(0);
    let finished = std::sync::Barrier::new(peers + 1);

    std::thread::scope(|scope| {
        for _ in 0..peers {
            scope.spawn(|| {
                let tid = moto_sys::UserThreadControlBlock::this_thread_tid();
                register.send((tid, moto_sys::current_thread())).unwrap();
                for round in 1..=ROUNDS {
                    while step.load(Ordering::Acquire) < round {
                        SysCpu::wait(&mut [], SysHandle::NONE, SysHandle::NONE, None).unwrap();
                    }
                    awake.fetch_add(1, Ordering::Release);
                }
                // A spurious wake must not let this handle expire during the final batch.
                finished.wait();
            });
        }
        let targets: Vec<_> = (0..peers)
            .map(|_| {
                registrations
                    .recv_timeout(TIMEOUT)
                    .expect("peer did not start")
            })
            .collect();

        let started = Instant::now();
        for round in 1..=ROUNDS {
            let deadline = Instant::now() + TIMEOUT;
            for &(tid, _) in &targets {
                while !crate::parked_in_wait(tid) {
                    assert!(
                        Instant::now() < deadline,
                        "peer {tid} never parked in round {round}"
                    );
                    core::hint::spin_loop();
                }
            }
            awake.store(0, Ordering::Release);
            let pause = Duration::from_micros(u64::from((round % 22) + 1) * 10);
            let until = Instant::now() + pause;
            while Instant::now() < until {
                core::hint::spin_loop();
            }
            step.store(round, Ordering::Release);
            for &(_, handle) in &targets {
                SysCpu::wake(handle).unwrap();
            }
            while awake.load(Ordering::Acquire) < peers as u32 {
                assert!(
                    Instant::now() < deadline,
                    "idle wakeup stalled at round {round}"
                );
                core::hint::spin_loop();
            }
        }
        finished.wait();
        println!(
            "test_idle_wakeups PASS: {ROUNDS} rounds across {peers} peers in {:?}",
            started.elapsed()
        );
    });
}
