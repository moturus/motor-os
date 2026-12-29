#![cfg(target_os = "motor")]

use core::cell::Cell;
use core::future::Future;
use core::pin::{Pin, pin};
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::rc::Rc;
use std::sync::Arc;
use std::task::Wake;

use moto_sdk::async_runtime::channel::{self, Sender};
use moto_sdk::async_runtime::{
    AsFuture, Instant, LocalRuntime, SpinSource, SysHandleFuture, oneshot, register_spin_source,
    sleep_until, yield_now, yield_to_io,
};
use moto_sdk::io::ConnectBackoff;
use moto_sys::SysHandle;
use moto_sys::syscalls::RaiiHandle;

const POLL_BUDGET_BOUND: usize = 64;

struct Tracked(Arc<AtomicUsize>);

impl Drop for Tracked {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

struct ProbeWaker {
    sender: Sender<Option<Tracked>>,
    dropped: Arc<AtomicUsize>,
    wakes: AtomicUsize,
}

impl Wake for ProbeWaker {
    fn wake(self: Arc<Self>) {
        assert_eq!(self.dropped.load(Ordering::SeqCst), 0);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            pin!(self.sender.send(None)).poll(&mut cx),
            Poll::Ready(Err(None))
        ));
        self.wakes.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn channel_receiver_drop_disconnects_and_wakes_senders_before_draining() {
    let dropped = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = channel::channel(2);
    let send = || tx.send(Some(Tracked(dropped.clone())));
    let mut cx = Context::from_waker(Waker::noop());

    for _ in 0..2 {
        assert!(matches!(pin!(send()).poll(&mut cx), Poll::Ready(Ok(()))));
    }

    let probe = Arc::new(ProbeWaker {
        sender: tx.clone(),
        dropped: dropped.clone(),
        wakes: AtomicUsize::new(0),
    });
    let waker = Waker::from(probe.clone());
    let mut wait_cx = Context::from_waker(&waker);
    let mut blocked = [send(), send()];
    for pending in &mut blocked {
        assert!(Pin::new(pending).poll(&mut wait_cx).is_pending());
    }

    drop(rx);

    assert_eq!(probe.wakes.load(Ordering::SeqCst), blocked.len());
    assert_eq!(dropped.load(Ordering::SeqCst), 2);
    for pending in &mut blocked {
        assert!(matches!(
            Pin::new(pending).poll(&mut cx),
            Poll::Ready(Err(Some(_)))
        ));
    }
    assert_eq!(dropped.load(Ordering::SeqCst), 4);
}

#[test]
fn channel_receiver_drop_disconnects_unit_channel() {
    let (tx, rx) = channel::channel(1);
    let mut cx = Context::from_waker(Waker::noop());
    assert_eq!(pin!(tx.send(())).poll(&mut cx), Poll::Ready(Ok(())));
    drop(rx);
    assert_eq!(pin!(tx.send(())).poll(&mut cx), Poll::Ready(Err(())));
}

fn ipc_pair() -> (RaiiHandle, RaiiHandle) {
    let (a, b) = moto_sys::SysObj::create_ipc_pair(SysHandle::SELF, SysHandle::SELF, 0).unwrap();
    (RaiiHandle::from(a), RaiiHandle::from(b))
}

#[test]
fn poll_budget_counts_completed_roots() {
    let (wake, wait) = ipc_pair();
    let mut runtime = LocalRuntime::new();
    let signal = runtime.block_on(core::future::poll_fn(|_| {
        Poll::Ready(wait.syshandle().as_future())
    }));
    moto_sys::SysCpu::wake(wake.syshandle()).unwrap();

    let sample = || core::future::poll_fn(|cx| Poll::Ready(signal.do_poll(cx)));
    assert!(runtime.block_on(sample()).is_pending());

    let mut ready = false;
    for _ in 0..POLL_BUDGET_BOUND {
        if runtime.block_on(sample()) == Poll::Ready(Ok(())) {
            ready = true;
            break;
        }
    }
    assert!(ready, "completed roots starved pending handle wake");
}

#[test]
fn poll_budget_services_handle_under_yield_now() {
    let (wake, wait) = ipc_pair();
    LocalRuntime::new().block_on(async {
        let signal = wait.syshandle().as_future();
        moto_sys::SysCpu::wake(wake.syshandle()).unwrap();
        let sample = || core::future::poll_fn(|cx| Poll::Ready(signal.do_poll(cx)));
        assert!(sample().await.is_pending());
        for _ in 0..POLL_BUDGET_BOUND {
            yield_now().await;
            if sample().await == Poll::Ready(Ok(())) {
                return;
            }
        }
        panic!("yield_now loop starved pending handle wake");
    });
}

fn check_handle_serviced_under<F, Fut>(drive: F)
where
    F: FnOnce(Rc<Cell<bool>>) -> Fut,
    Fut: Future<Output = ()>,
{
    let (wake_handle, wait_handle) = ipc_pair();
    let wake_raw = wake_handle.syshandle();
    let wait_raw = wait_handle.syshandle();
    LocalRuntime::new().block_on(async move {
        let done = Rc::new(Cell::new(false));
        let waiter = LocalRuntime::spawn({
            let done = done.clone();
            async move {
                wait_raw.as_future().await.unwrap();
                done.set(true);
            }
        });
        yield_now().await;
        assert!(!done.get());
        moto_sys::SysCpu::wake(wake_raw).unwrap();

        drive(done).await;
        waiter.await;
    });
}

#[test]
fn poll_budget_services_handle_and_timer_under_spawned_yield_now() {
    let (wake_handle, wait_handle) = ipc_pair();
    let wake_raw = wake_handle.syshandle();
    let wait_raw = wait_handle.syshandle();

    LocalRuntime::new().block_on(async move {
        let handle_done = Rc::new(Cell::new(false));
        let timer_done = Rc::new(Cell::new(false));
        let deadline = Instant::now() + Duration::from_millis(5);

        let handle_waiter = LocalRuntime::spawn({
            let handle_done = handle_done.clone();
            async move {
                wait_raw.as_future().await.unwrap();
                handle_done.set(true);
            }
        });
        let timer_waiter = LocalRuntime::spawn({
            let timer_done = timer_done.clone();
            async move {
                sleep_until(deadline).await;
                timer_done.set(true);
            }
        });

        // Prime both waiters so the handle is armed and the timer is queued.
        yield_now().await;
        assert!(!handle_done.get() && !timer_done.get());

        while Instant::now() < deadline {
            core::hint::spin_loop();
        }
        moto_sys::SysCpu::wake(wake_raw).unwrap();

        let hot = LocalRuntime::spawn({
            let handle_done = handle_done.clone();
            let timer_done = timer_done.clone();
            async move {
                for _ in 0..=POLL_BUDGET_BOUND {
                    yield_now().await;
                    if handle_done.get() && timer_done.get() {
                        return;
                    }
                }
                panic!("poll budget did not service both handle and timer");
            }
        });

        hot.await;
        handle_waiter.await;
        timer_waiter.await;
    });
}

#[test]
fn poll_budget_counts_completing_spawned_tasks() {
    check_handle_serviced_under(|done| async move {
        fn spawn_next(done: Rc<Cell<bool>>, steps: usize, finish: oneshot::Sender<usize>) {
            drop(LocalRuntime::spawn(async move {
                if done.get() {
                    let _ = finish.send(steps);
                    return;
                }
                assert!(
                    steps < POLL_BUDGET_BOUND,
                    "completing-task chain bypassed poll budget"
                );
                spawn_next(done, steps + 1, finish);
            }));
        }

        let (tx, rx) = oneshot::oneshot();
        spawn_next(done, 0, tx);
        let steps = rx.await.unwrap();
        assert!(steps > 0 && steps <= POLL_BUDGET_BOUND);
    });
}

#[test]
fn poll_budget_survives_early_wait_returns() {
    struct ReadyOnSecondCheck(Cell<bool>);
    impl SpinSource for ReadyOnSecondCheck {
        fn ready(&self) -> bool {
            self.0.replace(true)
        }
    }

    check_handle_serviced_under(|done| async move {
        let mut polls = 0_usize;
        core::future::poll_fn(|cx| {
            if done.get() {
                return Poll::Ready(());
            }
            polls += 1;
            assert!(
                polls <= POLL_BUDGET_BOUND,
                "spin-source early wait return bypassed poll budget"
            );
            register_spin_source(
                Box::new(ReadyOnSecondCheck(Cell::new(false))),
                cx,
                1_000_000_000,
            );
            Poll::Pending
        })
        .await;
    });
}

#[test]
fn cancelling_sibling_waits_preserves_and_rearms_surviving_waits() {
    let (wake, wait) = ipc_pair();
    let (_other_wake, other) = ipc_pair();
    LocalRuntime::new().block_on(async {
        let handle = wait.syshandle();
        let _disarmed = SysHandleFuture::new_disarmed(handle);
        let first = handle.as_future();
        let cancelled: Vec<_> = (0..256).map(|_| handle.as_future()).collect();
        let mut second = handle.as_future();
        let _other = other.syshandle().as_future();
        cancelled.into_iter().rev().for_each(drop);

        moto_sys::SysCpu::wake(wake.syshandle()).unwrap();
        yield_to_io().await;
        first.await.unwrap();
        (&mut second).await.unwrap();

        second.rearm();
        moto_sys::SysCpu::wake(wake.syshandle()).unwrap();
        second.await.unwrap();
    });
}

#[test]
fn disarm_excludes_handle_and_preserves_reported_result() {
    async fn sample(f: &SysHandleFuture) -> Poll<moto_rt::Result<()>> {
        core::future::poll_fn(|cx| Poll::Ready(f.do_poll(cx))).await
    }

    let (wake, wait) = ipc_pair();
    let (other_wake, other_wait) = ipc_pair();

    LocalRuntime::new().block_on(async move {
        let mut fut = SysHandleFuture::new_disarmed(wait.syshandle());
        let mut other = other_wait.syshandle().as_future();

        // A disarmed future is omitted while another handle wakes, leaving its
        // signal latched in the kernel until rearmed.
        moto_sys::SysCpu::wake(wake.syshandle()).unwrap();
        moto_sys::SysCpu::wake(other_wake.syshandle()).unwrap();
        (&mut other).await.unwrap();

        fut.rearm();
        yield_to_io().await;
        assert_eq!(sample(&fut).await, Poll::Ready(Ok(())));

        // Arming, polling Pending, and explicitly disarming also omits the
        // handle from subsequent runtime waits without losing a latched signal.
        fut.rearm();
        assert_eq!(sample(&fut).await, Poll::Pending);
        fut.disarm();

        other.rearm();
        moto_sys::SysCpu::wake(wake.syshandle()).unwrap();
        moto_sys::SysCpu::wake(other_wake.syshandle()).unwrap();
        (&mut other).await.unwrap();
        yield_to_io().await;

        fut.rearm();
        assert_eq!(sample(&fut).await, Poll::Pending);
        yield_to_io().await;
        assert_eq!(sample(&fut).await, Poll::Ready(Ok(())));

        // Disarming after LocalRuntime already reported a wake on the armed
        // handle preserves the reported result across rearm() without losing
        // the wake or tripping debug_ready_done.
        fut.rearm();
        assert_eq!(sample(&fut).await, Poll::Pending);
        other.rearm();
        moto_sys::SysCpu::wake(wake.syshandle()).unwrap();
        moto_sys::SysCpu::wake(other_wake.syshandle()).unwrap();
        (&mut other).await.unwrap();

        fut.disarm();
        yield_to_io().await;
        fut.rearm();
        assert_eq!(sample(&fut).await, Poll::Ready(Ok(())));

        // Normal rearm() + .await cycles continue cleanly afterward, including
        // preserving a reported BadHandle across disarm() + rearm().
        fut.rearm();
        assert_eq!(sample(&fut).await, Poll::Pending);
        moto_sys::SysCpu::wake(wake.syshandle()).unwrap();
        (&mut fut).await.unwrap();

        fut.rearm();
        assert_eq!(sample(&fut).await, Poll::Pending);
        drop(wake);
        yield_to_io().await;
        fut.disarm();
        fut.rearm();
        assert_eq!((&mut fut).await, Err(moto_rt::Error::BadHandle));
    });
}

#[test]
fn dropped_sys_handle_future_disarms_and_preserves_latched_wake() {
    let (wake, wait) = ipc_pair();
    let mut runtime = LocalRuntime::new();
    let mut other_runtime = LocalRuntime::new();

    // Dropping outside the owning runtime context (including while another
    // runtime is active) unregisters cleanly.
    let outside = runtime.block_on(core::future::poll_fn(|_| {
        Poll::Ready(wait.syshandle().as_future())
    }));
    other_runtime.block_on(async move {
        drop(outside);
    });

    runtime.block_on(async {
        // A cancelled armed wait must not consume a kernel-latched wake on the
        // next I/O turn or keep a closed handle in the wait list.
        let cancelled = wait.syshandle().as_future();
        moto_sys::SysCpu::wake(wake.syshandle()).unwrap();
        drop(cancelled);

        let (closed_peer, closed_wait) =
            moto_sys::SysObj::create_ipc_pair(SysHandle::SELF, SysHandle::SELF, 0).unwrap();
        let closed_future = closed_wait.as_future();
        drop(closed_future);
        moto_sys::SysObj::put(closed_peer).unwrap();
        moto_sys::SysObj::put(closed_wait).unwrap();

        yield_to_io().await;
        let next = wait.syshandle().as_future();
        yield_to_io().await;
        assert_eq!(
            core::future::poll_fn(|cx| Poll::Ready(next.do_poll(cx))).await,
            Poll::Ready(Ok(())),
        );
    });

    // Teardown with both a future outliving its runtime and a runtime dropped
    // while a spawned task holds an armed wait.
    let mut outlived = None;
    runtime.block_on(async {
        let handle = wait.syshandle();
        drop(LocalRuntime::spawn(async move {
            let _ = handle.as_future().await;
        }));
        yield_now().await;
        outlived = Some(wait.syshandle().as_future());
    });
    drop(runtime);
    drop(outlived);
}

#[test]
fn connect_backoff_grows_and_ends_between_ten_and_fifteen_seconds() {
    let mut backoff = ConnectBackoff::default();
    let mut lower_total = Duration::ZERO;
    let mut upper_total = Duration::ZERO;
    let mut steps = 0usize;
    let mut first_upper = None;
    let mut last_upper = Duration::ZERO;

    loop {
        let before = Instant::now();
        let Some(wake) = backoff.next_wake() else {
            break;
        };
        let after = Instant::now();
        let lower = if wake > after {
            wake.duration_since(after)
        } else {
            Duration::ZERO
        };
        let upper = wake.duration_since(before);
        first_upper.get_or_insert(upper);
        last_upper = upper;
        lower_total += lower;
        upper_total += upper;
        steps += 1;
        assert!(steps <= 12, "connect backoff did not terminate");
    }

    assert!((10..=11).contains(&steps), "unexpected step count {steps}");
    assert!(last_upper > first_upper.unwrap());
    assert!(
        upper_total >= Duration::from_secs(10) && lower_total <= Duration::from_secs(15),
        "total backoff [{lower_total:?}, {upper_total:?}] outside 10..=15s"
    );
    assert_eq!(backoff.next_wake(), None);
}
