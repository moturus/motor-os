//! LocalExecutor runtime for Motor OS.
//!
//! We need our own runtime because runtimes depend on low-level system services which are not
//! portable across operating systems without abstraction layers like tokio::mio or Rust stdlib.
//! Yes, tokio has been ported to Motor OS, but it cannot be used at the lowest level (rt.vdso).
//!
//! Inspired by futures::executor::LocalPool.
//!
//! From tokio::runtime docs:
//!
//! Unlike other Rust programs, asynchronous applications require runtime
//! support. In particular, the following runtime services are necessary:
//!
//! * An **I/O event loop**, called the driver, which drives I/O resources and
//!   dispatches I/O events to tasks that depend on them.
//! * A **scheduler** to execute [tasks] that use these I/O resources.
//! * A **timer** for scheduling work to run after a set period of time.
//!
//! Motor OS Runtime bundles all of these services as a single type, allowing them to be started,
//! shut down, and configured together.

use alloc::boxed::Box;
use alloc::collections::btree_map::BTreeMap;
use alloc::collections::vec_deque::VecDeque;
use alloc::rc::{Rc, Weak};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::OnceCell;
use core::cell::RefCell;
use core::future::Future;
use core::marker::PhantomData;
use core::mem::ManuallyDrop;
use core::pin::Pin;
use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use core::task::Context;
use core::task::ContextBuilder;
use core::task::LocalWaker;
use core::task::Poll;
use core::task::RawWaker;
use core::task::RawWakerVTable;
use core::task::Waker;
use moto_rt::Result;
use moto_rt::time::Instant;
use moto_sys::SysHandle;

use crate::async_runtime::oneshot;

mod wake_queue;
use wake_queue::{Link, LocalQueue, WakeQueue};

extern crate alloc;

static RUNTIME_TLS_KEY: AtomicUsize = AtomicUsize::new(0);

fn get_runtime_tls_key() -> moto_rt::tls::Key {
    let key = RUNTIME_TLS_KEY.load(Ordering::Relaxed);
    if key != 0 {
        return key;
    }

    let key = moto_rt::tls::create(None);
    assert_ne!(key, 0);
    if let Err(prev) = RUNTIME_TLS_KEY.compare_exchange(0, key, Ordering::AcqRel, Ordering::Relaxed)
    {
        // Safety: we just created the key, so it is safe.
        unsafe { moto_rt::tls::destroy(key) };
        prev
    } else {
        key
    }
}

pub(crate) fn on_runtime_thread() -> bool {
    !get_local_runtime_context().is_null()
}

fn get_local_runtime_context() -> *const LocalRuntimeInner {
    // Safety: safe by construction.
    unsafe { moto_rt::tls::get(get_runtime_tls_key()) as usize as *const _ }
}

fn set_local_runtime_context(runtime: &LocalRuntime) {
    // Safety: safe by construction.
    unsafe {
        moto_rt::tls::set(
            get_runtime_tls_key(),
            Rc::as_ptr(&runtime.inner) as usize as *mut u8,
        )
    }
}

fn clear_local_runtime_context() {
    // Safety: safe by construction.
    unsafe { moto_rt::tls::set(get_runtime_tls_key(), core::ptr::null_mut()) }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TaskId(u64);

impl TaskId {
    fn default_root() -> Self {
        Self(0)
    }

    fn is_root(&self) -> bool {
        self.0 == 0
    }
}

// How many consecutive task polls may run without an I/O and timer poll.
const IO_POLL_BUDGET: u8 = 64;

// Executor run-state, for wake elision (design 3.4): a cross-thread wake
// enqueues its task (or coalesces into the pending entry), and pays the
// wake syscall only when the runtime is parked or committing to park.
const RUN_STATE_POLLING: u32 = 0;
const RUN_STATE_COMMITTING: u32 = 1;
const RUN_STATE_PARKED: u32 = 2;

// Cross-thread wakes that enqueued: issued (syscall) vs elided (runtime
// awake), process-wide. Coalesced wakes are not counted.
static WAKES_ISSUED: AtomicU64 = AtomicU64::new(0);
static WAKES_ELIDED: AtomicU64 = AtomicU64::new(0);

pub fn wake_counters() -> (u64, u64) {
    (
        WAKES_ISSUED.load(Ordering::Relaxed),
        WAKES_ELIDED.load(Ordering::Relaxed),
    )
}

/// Entries queued in the current runtime's timer queue, cancelled-but-not-yet-
/// compacted ones included. Diagnostic: lets a caller assert that a hot
/// register/cancel loop does not grow the queue without bound.
/// Must be called within a LocalRuntime context.
pub fn timer_queue_len() -> usize {
    LocalRuntimeInner::current().timeq.borrow().len()
}

/// A readiness check the executor polls instead of parking.
///
/// A task that goes Pending on a recently active source registers one (see
/// [`register_spin_source`]). While the registration lives the executor
/// checks the source on every scheduling turn, spins on it for a bounded
/// time when it has nothing else to run, and wakes the task without a
/// syscall or an IPI when it becomes ready. Between `begin` and `end` the
/// peer need not send wakes, so `end` runs exactly once per registration:
/// when readiness is observed, when the registration is replaced or expires,
/// or before the executor parks or leaves `block_on`.
pub trait SpinSource {
    fn ready(&self) -> bool;
    /// The executor now watches the source (e.g. clear the channel's
    /// "waiting" flag so the peer skips its wake syscall).
    fn begin(&self) {}
    /// The executor stops watching: ask the peer for wakes again, then
    /// report whether the source became ready meanwhile.
    fn end(&self) -> bool {
        self.ready()
    }
}

struct SpinEntry {
    source: Box<dyn SpinSource>,
    waker: core::task::LocalWaker,
    expires: u64, // TSC
}

/// How long an idle executor spins on its sources before parking.
const SPIN_BEFORE_PARK_NS: u64 = 20_000;
/// Registrations beyond this keep the normal wake path: a pass over more
/// sources would eat the spin window.
const MAX_SPIN_SOURCES: usize = 8;

fn tsc_now() -> u64 {
    moto_rt::time::Instant::now().as_u64()
}

fn ns_to_tsc(ns: u64) -> u64 {
    moto_sys::KernelStaticPage::get().tsc_in_sec * ns / 1_000_000_000
}

/// Register `source` for the current task for `active_for_ns` from now. A
/// no-op outside a LocalRuntime context or when the table is full.
pub fn register_spin_source(source: Box<dyn SpinSource>, cx: &mut Context<'_>, active_for_ns: u64) {
    let Some(inner) = LocalRuntimeInner::try_current() else {
        return;
    };
    let waker = cx.local_waker().clone();
    let mut sources = inner.spin_sources.borrow_mut();
    // One registration per task: a re-poll replaces the previous one.
    if let Some(idx) = sources
        .iter()
        .position(|entry| entry.waker.data() == waker.data())
    {
        let old = sources.swap_remove(idx);
        if old.source.end() {
            old.waker.wake_by_ref();
        }
    }
    if sources.len() >= MAX_SPIN_SOURCES {
        return;
    }
    source.begin();
    sources.push(SpinEntry {
        source,
        waker,
        expires: tsc_now() + ns_to_tsc(active_for_ns),
    });
}

const WAKE_IDLE: u8 = 0;
const WAKE_QUEUED: u8 = 1;
const WAKE_COMPLETE: u8 = 2;
// wake() claims with fetch_max, so the numeric order is load-bearing.
const _: () = assert!(WAKE_IDLE < WAKE_QUEUED && WAKE_QUEUED < WAKE_COMPLETE);

// Only this header is shared across threads; the future stays executor-local.
// Link must remain first so the intrusive queues can recover the Arc pointer.
#[repr(C)]
struct MotoWaker {
    link: Link,
    state: AtomicU8,
    runqueue: alloc::sync::Weak<WakeQueue>,
    run_state: Arc<AtomicU32>,
    task_id: TaskId,
    wake_handle: SysHandle, // The handle to call wake() on.
}

impl MotoWaker {
    fn new(queue: &Arc<WakeQueue>, run_state: &Arc<AtomicU32>, task_id: TaskId) -> Self {
        Self {
            link: Link::new(),
            state: AtomicU8::new(WAKE_IDLE),
            runqueue: Arc::downgrade(queue),
            run_state: run_state.clone(),
            task_id,
            wake_handle: moto_sys::current_thread(),
        }
    }

    // True if this wake must enqueue the header; false if the task is already
    // queued (the wake coalesces) or complete. Even a coalesced wake publishes
    // its prior writes to the acquire that clears WAKE_QUEUED before the poll.
    fn claim(&self) -> bool {
        self.state.fetch_max(WAKE_QUEUED, Ordering::AcqRel) == WAKE_IDLE
    }

    fn wake(self: &Arc<Self>, local: bool) {
        // A wake on the owning executor's own thread goes straight to its
        // local queue: no shared-queue traffic and nothing to notify.
        if local
            && let Some(inner) = LocalRuntimeInner::try_current()
            && core::ptr::eq(self.runqueue.as_ptr(), Arc::as_ptr(&inner.nonlocal_wakes))
        {
            if self.claim() {
                // Safety: the claim gives this wake exclusive use of the link.
                unsafe { inner.runqueue.borrow_mut().push(self.clone()) };
            }
            return;
        }

        // Keep the queue alive through both halves of publication and notification.
        let Some(queue) = self.runqueue.upgrade() else {
            return;
        };
        if !self.claim() {
            return;
        }
        // Safety: as above.
        unsafe { queue.push(self.clone()) };
        // SC fence pairs with the one in LocalRuntime::wait(): either our
        // link is visible to its recheck, or we see its COMMITTING store.
        core::sync::atomic::fence(Ordering::SeqCst);
        if self.run_state.load(Ordering::Relaxed) == RUN_STATE_POLLING {
            WAKES_ELIDED.fetch_add(1, Ordering::Relaxed);
        } else {
            WAKES_ISSUED.fetch_add(1, Ordering::Relaxed);
            let _ = moto_sys::SysCpu::wake(self.wake_handle);
        }
    }

    fn complete(&self) {
        self.state.store(WAKE_COMPLETE, Ordering::Release);
    }
}

// The vtables below receive `data` from Arc::into_raw or Arc::as_ptr, so it
// carries the allocation's provenance and may be turned back into an Arc.

unsafe fn waker_clone(data: *const ()) -> RawWaker {
    unsafe { Arc::increment_strong_count(data.cast::<MotoWaker>()) };
    RawWaker::new(data, &RAW_WAKER_VTABLE)
}

unsafe fn waker_wake(data: *const ()) {
    unsafe { Arc::from_raw(data.cast::<MotoWaker>()) }.wake(false);
}

unsafe fn waker_wake_by_ref(data: *const ()) {
    let header = unsafe { ManuallyDrop::new(Arc::from_raw(data.cast::<MotoWaker>())) };
    header.wake(false);
}

unsafe fn waker_drop(data: *const ()) {
    unsafe { Arc::decrement_strong_count(data.cast::<MotoWaker>()) };
}

static RAW_WAKER_VTABLE: RawWakerVTable =
    RawWakerVTable::new(waker_clone, waker_wake, waker_wake_by_ref, waker_drop);

unsafe fn local_waker_clone(data: *const ()) -> RawWaker {
    unsafe { Arc::increment_strong_count(data.cast::<MotoWaker>()) };
    RawWaker::new(data, &RAW_LOCAL_WAKER_VTABLE)
}

unsafe fn local_waker_wake(data: *const ()) {
    unsafe { Arc::from_raw(data.cast::<MotoWaker>()) }.wake(true);
}

unsafe fn local_waker_wake_by_ref(data: *const ()) {
    let header = unsafe { ManuallyDrop::new(Arc::from_raw(data.cast::<MotoWaker>())) };
    header.wake(true);
}

static RAW_LOCAL_WAKER_VTABLE: RawWakerVTable = RawWakerVTable::new(
    local_waker_clone,
    local_waker_wake,
    local_waker_wake_by_ref,
    waker_drop,
);

// The Waker and LocalWaker a future is polled with. They borrow the header
// instead of owning a reference to it, so a poll costs no reference-count
// traffic; a clone taken through either owns its own reference.
struct PollWakers<'a> {
    waker: ManuallyDrop<Waker>,
    local_waker: ManuallyDrop<LocalWaker>,
    _header: PhantomData<&'a Arc<MotoWaker>>,
}

impl<'a> PollWakers<'a> {
    fn new(header: &'a Arc<MotoWaker>) -> Self {
        let data = Arc::as_ptr(header).cast::<()>();
        // Safety: the vtables only touch the header, which `header` keeps
        // alive for 'a; the views are never dropped, so they release nothing.
        unsafe {
            Self {
                waker: ManuallyDrop::new(Waker::from_raw(RawWaker::new(data, &RAW_WAKER_VTABLE))),
                local_waker: ManuallyDrop::new(LocalWaker::from_raw(RawWaker::new(
                    data,
                    &RAW_LOCAL_WAKER_VTABLE,
                ))),
                _header: PhantomData,
            }
        }
    }

    fn context(&self) -> Context<'_> {
        ContextBuilder::from_waker(&self.waker)
            .local_waker(&self.local_waker)
            .build()
    }
}

struct Task {
    fut: Pin<Box<dyn Future<Output = ()>>>,
    header: Arc<MotoWaker>,

    #[cfg(debug_assertions)]
    debug_log: bool,
}

impl Drop for Task {
    fn drop(&mut self) {
        // Retire before the future's destructor can invoke any stale wakers.
        self.header.complete();
    }
}

// The sequence keeps siblings in registration order and lets a cancellation
// remove just its own wait without scanning or moving the other siblings.
type WaitKey = (SysHandle, u64);

// When a task is polled, it should be pinned, therefore borrowed.
// So its container gets borrowed. So LocalRuntimeInner gets borrowed.
//
// While LocalRuntimeInner::tasks::<task> are pinned/borrowed,
// the running code may add timers, spawn other tasks, etc., so
// we need interior mutability at runtime (=> RefCell).
struct LocalRuntimeInner {
    // The main (local) runqueue. Runnable tasks live there.
    runqueue: RefCell<LocalQueue>,

    // Registrations stay while their futures live, including between waits,
    // and are removed immediately when their future drops. Only armed futures
    // contribute to the kernel wait list.
    sys_handle_futures: RefCell<BTreeMap<WaitKey, Rc<RefCell<SysHandleFutureInner>>>>,
    next_wait_id: core::cell::Cell<u64>,
    weak_self: OnceCell<Weak<LocalRuntimeInner>>,

    // The wait list handed to the kernel, and the wakers of the futures it
    // reports. Reserved on registration and kept across parks, including the
    // first completion: at the memory floor, a refused allocation in a
    // process's stdio relay or IO runtime thread would abort that process.
    wait_handles: RefCell<Vec<SysHandle>>,
    reported_wakers: RefCell<VecDeque<LocalWaker>>,

    // Timers. Can be added to at runtime. Hold wakers, not task IDs:
    // a timer registered under a nested combinator (FuturesUnordered)
    // must fire the combinator's waker, or the child is never re-polled.
    timeq: RefCell<crate::async_runtime::timeq::TimeQ<core::task::LocalWaker>>,

    // New tasks (from spawn()). As they are added "at runtime",
    // when Self::tasks is borrowed, we need to temporarily
    // store them into Self::incoming for later processing.
    incoming: RefCell<VecDeque<Task>>,

    // All tasks present in this runtime (at most one can be running).
    tasks: RefCell<BTreeMap<TaskId, Task>>,
    next_task_id: RefCell<u64>,

    // Intrusive headers of wakes coming from wakers (!= LocalWaker).
    nonlocal_wakes: Arc<WakeQueue>,

    // The header every block_on future is polled with, created on the first
    // block_on. One per runtime, so a LocalWaker stored under an earlier
    // block_on (a Sleep keeps its timer's) still wakes the current one; a
    // stale root wake costs one spurious poll.
    root: OnceCell<Arc<MotoWaker>>,

    run_state: Arc<AtomicU32>,

    // Deferred peer wake (design 3.3): delivered exactly once, folded
    // into the next sleep syscall or issued if we resume polling.
    wake_on_sleep: core::cell::Cell<Option<SysHandle>>,

    currently_running_task: core::cell::Cell<Option<TaskId>>,

    // Set only by the task currently being polled. The scheduler consumes it
    // at the safe point after releasing that task's borrow.
    io_turn_requested: core::cell::Cell<bool>,

    // Consecutive task polls since the last non-blocking I/O poll or kernel wait.
    polls_since_io: core::cell::Cell<u8>,

    // See SpinSource.
    spin_sources: RefCell<Vec<SpinEntry>>,
}

impl LocalRuntimeInner {
    fn try_new() -> Result<Self> {
        let timeq = crate::async_runtime::timeq::TimeQ::try_new()?;
        let nonlocal_wakes = WakeQueue::try_new()?;
        let run_state = Arc::try_new(AtomicU32::new(RUN_STATE_POLLING))
            .map_err(|_| moto_rt::Error::OutOfMemory)?;
        Ok(Self {
            runqueue: Default::default(),
            sys_handle_futures: Default::default(),
            next_wait_id: Default::default(),
            weak_self: Default::default(),
            wait_handles: Default::default(),
            reported_wakers: Default::default(),
            timeq: RefCell::new(timeq),
            incoming: Default::default(),
            tasks: Default::default(),
            next_task_id: RefCell::new(1),
            nonlocal_wakes,
            root: OnceCell::new(),
            run_state,
            wake_on_sleep: core::cell::Cell::new(None),
            currently_running_task: Default::default(),
            io_turn_requested: Default::default(),
            polls_since_io: Default::default(),
            spin_sources: Default::default(),
        })
    }

    // About to park: nobody will watch the sources, so end every
    // registration. True if one turned ready.
    fn park_spin_sources(&self) -> bool {
        let entries = core::mem::take(&mut *self.spin_sources.borrow_mut());
        let mut woke = false;
        for entry in entries {
            if entry.source.end() {
                entry.waker.wake_by_ref();
                woke = true;
            }
        }
        woke
    }

    // A pass over the registered sources on every scheduling turn: a ready
    // one wakes its task, an expired one is dropped; both end the
    // registration.
    fn check_spin_sources(&self) {
        let mut sources = self.spin_sources.borrow_mut();
        if sources.is_empty() {
            return;
        }
        let now = tsc_now();
        sources.retain(|entry| {
            if entry.expires > now && !entry.source.ready() {
                return true;
            }
            if entry.source.end() {
                entry.waker.wake_by_ref();
            }
            false
        });
    }

    // Spin on the registered sources for a bounded time. True if a task
    // was woken or cross-thread work arrived, i.e. do not park yet.
    fn spin_for_sources(&self) -> bool {
        let mut entries = core::mem::take(&mut *self.spin_sources.borrow_mut());
        if entries.is_empty() {
            return false;
        }
        let now = tsc_now();
        let mut resume = false;
        entries.retain(|entry| {
            if entry.expires > now {
                return true;
            }
            if entry.source.end() {
                entry.waker.wake_by_ref();
                resume = true;
            }
            false
        });
        let deadline = now + ns_to_tsc(SPIN_BEFORE_PARK_NS);
        while !resume && !entries.is_empty() {
            if entries.iter().any(|entry| entry.source.ready()) {
                break;
            }
            self.merge_wakes();
            if !self.runqueue.borrow().is_empty() || !self.incoming.borrow().is_empty() {
                resume = true;
                break;
            }
            if tsc_now() >= deadline {
                break;
            }
            core::hint::spin_loop();
        }
        // A ready source ends its registration and wakes its task; the
        // rest stay registered (check_spin_sources watches them while tasks
        // run, park_spin_sources ends them before a park).
        entries.retain(|entry| {
            if !entry.source.ready() {
                return true;
            }
            entry.source.end();
            entry.waker.wake_by_ref();
            resume = true;
            false
        });
        let mut sources = self.spin_sources.borrow_mut();
        debug_assert!(sources.is_empty());
        *sources = entries;
        resume
    }

    fn new_header(&self, task_id: TaskId) -> Arc<MotoWaker> {
        Arc::new(MotoWaker::new(
            &self.nonlocal_wakes,
            &self.run_state,
            task_id,
        ))
    }

    fn next_task_id(&self) -> TaskId {
        let mut id_ref = self.next_task_id.borrow_mut();
        let result = *id_ref;
        (*id_ref) += 1;
        TaskId(result)
    }

    fn add_sys_handle_future(&self, future: Rc<RefCell<SysHandleFutureInner>>) {
        let key = future.borrow().key;
        let mut futures = self.sys_handle_futures.borrow_mut();
        assert!(futures.insert(key, future).is_none());

        // At most one handle and one waker per registration.
        let mut handles = self.wait_handles.borrow_mut();
        let additional = futures.len().saturating_sub(handles.len());
        handles.reserve(additional);
        let mut wakers = self.reported_wakers.borrow_mut();
        let additional = futures.len().saturating_sub(wakers.len());
        wakers.reserve(additional);
    }

    fn try_current<'a>() -> Option<&'a Self> {
        // Safety: the context guard sets the pointer and clears it before the
        // runtime can move or drop.
        unsafe { get_local_runtime_context().as_ref() }
    }

    fn current<'a>() -> &'a Self {
        Self::try_current().expect("No runtime.")
    }

    fn merge_wakes(&self) {
        let mut runqueue = self.runqueue.borrow_mut();
        // Only this runtime thread consumes the shared queue. A popped node
        // is fully unlinked, and remains claimed until removed for polling.
        while let Some(waker) = unsafe { self.nonlocal_wakes.pop() } {
            unsafe { runqueue.push(waker) };
        }
    }

    fn merge_incoming(&self) {
        self.merge_wakes();

        let mut incoming = VecDeque::new();
        core::mem::swap(&mut incoming, &mut self.incoming.borrow_mut());

        let mut tasks = self.tasks.borrow_mut();
        for task in incoming {
            assert!(tasks.insert(task.header.task_id, task).is_none());
        }
    }

    fn next_runnable(&self) -> Option<Arc<MotoWaker>> {
        loop {
            let header = self.runqueue.borrow_mut().pop()?;
            match header.state.compare_exchange(
                WAKE_QUEUED,
                WAKE_IDLE,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(header),
                // The task completed while queued; drop the stale entry.
                Err(actual) => debug_assert_eq!(actual, WAKE_COMPLETE),
            }
        }
    }

    fn request_io_turn(&self) {
        let already_requested = self.io_turn_requested.replace(true);
        debug_assert!(!already_requested);
    }

    fn after_task_poll(&self, header: &Arc<MotoWaker>, pending: bool) {
        let requested = self.io_turn_requested.take();
        debug_assert!(!requested || pending);
        let polls = self.polls_since_io.get().saturating_add(1);
        if !requested && polls < IO_POLL_BUDGET {
            self.polls_since_io.set(polls);
            return;
        }

        self.poll_io_nonblocking();
        if requested && pending {
            // Only yield_to_io owes a requeue behind the work discovered above.
            header.wake(true);
        }
    }

    /// Poll timers and registered system handles once without blocking.
    ///
    /// This runs only between task polls, when the scheduler holds no task-map
    /// borrow: timer wakers may run arbitrary code and newly spawned tasks must
    /// be free to enter the map.
    fn poll_io_nonblocking(&self) {
        self.polls_since_io.set(0);

        // The peer of a registered source sends no wakes (SpinSource::begin),
        // so a busy executor must check the sources on every IO turn too.
        self.check_spin_sources();

        // A deferred peer wake normally rides the executor's sleep syscall.
        // An explicitly requested I/O turn does not sleep, so deliver it the
        // same way LocalRuntime::wait does when runnable work reappears.
        if let Some(handle) = self.wake_on_sleep.take() {
            let _ = moto_sys::SysCpu::wake(handle);
        }

        self.enqueue_expired_timers();
        self.merge_incoming();

        // System-handle wakes are latched in the kernel until SysCpu::wait
        // reports them. Instant::nan() selects F_DONTBLOCK so this never sleeps.
        self.wait(Some(Instant::nan()), SysHandle::NONE);

        // The syscall and its wakers may have made more work ready.
        self.enqueue_expired_timers();
        self.merge_incoming();
    }

    fn wait(&self, mut timeo: Option<Instant>, mut wake_target: SysHandle) {
        loop {
            if !self.build_wait_list() {
                if timeo != Some(Instant::nan()) || wake_target != SysHandle::NONE {
                    let _ = moto_sys::SysCpu::wait(&mut [], SysHandle::NONE, wake_target, timeo);
                }
                return;
            }

            let result = moto_sys::SysCpu::wait(
                self.wait_handles.borrow_mut().as_mut_slice(),
                SysHandle::NONE,
                wake_target,
                timeo,
            );

            match result {
                Ok(()) | Err(moto_rt::E_TIMED_OUT) => {
                    self.complete_reported(Ok(()));
                    return;
                }
                Err(moto_rt::E_BAD_HANDLE) => {
                    // Preserve the old behavior for an unrelated bad wake
                    // target or a stale returned handle.
                    if !self.complete_reported(Err(moto_rt::Error::BadHandle)) {
                        return;
                    }
                    // The wake target was processed before wait-set validation.
                    // Each failed pass disarms a handle's futures, and the
                    // next list leaves it out, so this is finite. Error waiters
                    // are runnable now: subsequent passes must not sleep.
                    wake_target = SysHandle::NONE;
                    timeo = Some(Instant::nan());
                }
                Err(moto_rt::E_STORAGE_FULL) => {
                    panic!(
                        "SysCpu::wait(): too many handles: {}",
                        self.wait_handles.borrow().len()
                    );
                }
                Err(err) => panic!("Unexpected error {err} from SysCpu::wait()."),
            }
        }
    }

    /// Rebuilds the wait list from armed futures.
    fn build_wait_list(&self) -> bool {
        let waiters = self.sys_handle_futures.borrow();
        let mut wait_handles = self.wait_handles.borrow_mut();
        wait_handles.clear();
        for (&(handle, _), future) in waiters.iter() {
            if wait_handles.last() != Some(&handle) && future.borrow().armed {
                wait_handles.push(handle);
            }
        }
        !wait_handles.is_empty()
    }

    /// Completes, with `result`, every future armed on a handle the kernel
    /// reported in the wait list. Registrations stay for later re-arming.
    /// Returns whether any reported handle had an armed future.
    fn complete_reported(&self, result: Result<()>) -> bool {
        let mut any = false;
        {
            let wait_handles = self.wait_handles.borrow();
            let waiters = self.sys_handle_futures.borrow();
            let mut wakers = self.reported_wakers.borrow_mut();
            for &handle in wait_handles.iter() {
                if handle.is_none() {
                    break;
                }
                for (_, future) in waiters.range((handle, 0)..=(handle, u64::MAX)) {
                    let mut inner = future.borrow_mut();
                    if !inner.armed {
                        continue;
                    }
                    any = true;
                    inner.armed = false;
                    #[cfg(debug_assertions)]
                    {
                        if inner.debug_log {
                            log::debug!("{}: woke {:?}", inner.name(), result);
                        }
                    }
                    inner.result = Some(result);
                    wakers.extend(inner.waker.take());
                }
            }
        }
        // Wake with no borrows held: a foreign (combinator) waker runs
        // arbitrary code.
        loop {
            let Some(waker) = self.reported_wakers.borrow_mut().pop_front() else {
                break;
            };
            waker.wake();
        }
        any
    }

    fn enqueue_expired_timers(&self) {
        let now = Instant::now();
        // Wake with no borrows held: a foreign (combinator) waker runs
        // arbitrary code, which may add timers or wake tasks.
        loop {
            let Some(waker) = self.timeq.borrow_mut().pop_at(now) else {
                return;
            };
            waker.wake();
        }
    }
}

/// Local-thread async runtime, similar to futures::LocalPool and tokio::Runtime, but simpler.
pub struct LocalRuntime {
    // Need an indirection, to put a pointer to an "active" runtime into TLS,
    // while keeping the "outer" runtime movable.
    inner: Rc<LocalRuntimeInner>,
}

pub struct LocalRuntimeContextGuard {
    context: usize,
}

impl Drop for LocalRuntimeContextGuard {
    fn drop(&mut self) {
        assert_eq!(self.context, get_local_runtime_context() as usize);
        // No source is watched outside block_on, even if the runtime is kept.
        // End it while callback wakers still have their runtime context.
        LocalRuntimeInner::current().park_spin_sources();
        clear_local_runtime_context();
    }
}

impl LocalRuntimeContextGuard {
    fn new(rt: &LocalRuntime) -> Self {
        assert!(
            get_local_runtime_context().is_null(),
            "Nesting runtime contexts are not allowed."
        );
        set_local_runtime_context(rt);
        Self {
            context: Rc::as_ptr(&rt.inner) as usize,
        }
    }
}

impl Default for LocalRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalRuntime {
    pub fn new() -> Self {
        Self::try_new().expect("failed to allocate local runtime")
    }

    /// Construct a runtime without invoking the allocation-error handler.
    pub fn try_new() -> Result<Self> {
        let inner =
            Rc::try_new(LocalRuntimeInner::try_new()?).map_err(|_| moto_rt::Error::OutOfMemory)?;
        let _ = inner.weak_self.set(Rc::downgrade(&inner));
        Ok(Self { inner })
    }

    #[cfg(test)]
    pub(crate) fn sys_handle_wait_counts() -> (usize, usize) {
        let runtime = LocalRuntimeInner::current();
        let waiters = runtime.sys_handle_futures.borrow();
        let armed = waiters
            .values()
            .filter(|future| future.borrow().armed)
            .count();
        (armed, waiters.len())
    }

    fn enter(&mut self) -> LocalRuntimeContextGuard {
        LocalRuntimeContextGuard::new(self)
    }

    pub(crate) fn add_timer(
        when: Instant,
        cx: &mut Context<'_>,
    ) -> crate::async_runtime::timeq::Timer {
        LocalRuntimeInner::current()
            .timeq
            .borrow_mut()
            .add_at(when, cx.local_waker().clone())
    }

    /// Defer a peer wake to the executor (design 3.3): delivered exactly
    /// once, folded as the wake target of the next sleep syscall, or issued
    /// explicitly if the executor resumes polling instead of sleeping.
    /// The handle is only ever a wake target, never a swap target.
    /// Must be called within a LocalRuntime context.
    pub fn set_wake_on_sleep(handle: SysHandle) {
        let prev = LocalRuntimeInner::current()
            .wake_on_sleep
            .replace(Some(handle));
        // Same-handle sets coalesce; a second distinct handle would lose
        // the first wake.
        debug_assert!(prev.is_none() || prev == Some(handle));
    }

    /// Spawn a new asynchronous task. Must be called within a LocalRuntime context.
    pub fn spawn<F: Future + 'static>(f: F) -> JoinHandle<F::Output> {
        let inner = LocalRuntimeInner::current();
        let (tx, rx) = oneshot::oneshot::<F::Output>();

        // Box `f` before capturing it in the wrapper block: the wrapper's
        // generator layout stores the captured future AND its awaitee copy
        // without overlapping them, so capturing `f` inline would make the
        // task allocation ~2x the future size. Big tasks fall out of the
        // global allocator's slabs (> 2048 bytes) into per-alloc SysMem
        // map/unmap - a broadcast TLB shootdown on every free.
        let f = Box::pin(f);
        let task = Task {
            fut: Box::pin(async move {
                let _ = tx.send(f.await);
            }),
            header: inner.new_header(inner.next_task_id()),

            #[cfg(debug_assertions)]
            debug_log: false,
        };

        task.header.wake(true);
        inner.incoming.borrow_mut().push_back(task);

        JoinHandle { rx }
    }

    // Wait until a wakeup or next timeout.
    fn wait() {
        let inner = LocalRuntimeInner::current();

        loop {
            inner.enqueue_expired_timers();
            inner.merge_incoming();
            if !inner.runqueue.borrow().is_empty() {
                // Resuming polling instead of sleeping: the deferred
                // wake cannot be folded, so issue it (exactly once).
                if let Some(handle) = inner.wake_on_sleep.take() {
                    let _ = moto_sys::SysCpu::wake(handle);
                }
                return; // Always entered and left in POLLING.
            }

            // Nothing runnable: poll the active sources before parking.
            if inner.spin_for_sources() {
                continue;
            }
            // A parked executor watches nothing: end the registrations
            // (one that turned ready meanwhile makes us resume).
            if inner.park_spin_sources() {
                continue;
            }

            // Commit to park, then recheck: a waker that pushed before
            // seeing COMMITTING skipped its wake syscall (see the SC
            // fence pairing in MotoWaker::wake). A wake that lands
            // after this check is sticky in the kernel and makes the
            // wait below return immediately.
            inner
                .run_state
                .store(RUN_STATE_COMMITTING, Ordering::Relaxed);
            core::sync::atomic::fence(Ordering::SeqCst);
            // A producer paused between its head exchange and link store
            // will notify after publication. Recheck consumable nodes, not
            // just the head, so that gap cannot make us spin indefinitely.
            inner.merge_wakes();
            if !inner.runqueue.borrow().is_empty() {
                inner.run_state.store(RUN_STATE_POLLING, Ordering::Relaxed);
                continue;
            }

            let timeo = inner.timeq.borrow_mut().next();
            let wake_target = inner.wake_on_sleep.take().unwrap_or(SysHandle::NONE);
            inner.polls_since_io.set(0);
            inner.run_state.store(RUN_STATE_PARKED, Ordering::Relaxed);
            inner.wait(timeo, wake_target);
            inner.run_state.store(RUN_STATE_POLLING, Ordering::Relaxed);
        }
    }

    /// Run a future to completion. Similar to futures::LocalPool::run_until().
    pub fn block_on<F: Future>(&mut self, f: F) -> F::Output {
        let mut f = core::pin::pin!(f);
        let _guard = self.enter();
        let runtime = LocalRuntimeInner::current();
        if runtime.polls_since_io.get() >= IO_POLL_BUDGET {
            runtime.poll_io_nonblocking();
        }
        let root = runtime
            .root
            .get_or_init(|| runtime.new_header(TaskId::default_root()));
        let wakers = PollWakers::new(root);
        loop {
            let mut cx = wakers.context();

            runtime
                .currently_running_task
                .set(Some(TaskId::default_root()));
            let result = f.as_mut().poll(&mut cx);
            runtime.currently_running_task.set(None);

            if let Poll::Ready(output) = result {
                let requested = runtime.io_turn_requested.take();
                debug_assert!(!requested);
                // Count completed roots across repeated block_on calls without
                // polling the I/O driver after this call's output is ready.
                runtime
                    .polls_since_io
                    .set(runtime.polls_since_io.get().saturating_add(1));
                // The runtime exits instead of sleeping: still owes
                // the deferred wake, if one is pending.
                if let Some(handle) = runtime.wake_on_sleep.take() {
                    let _ = moto_sys::SysCpu::wake(handle);
                }
                return output;
            }

            runtime.after_task_poll(root, true);

            loop {
                if Self::poll_loop().is_ready() {
                    break;
                } else {
                    Self::wait();
                }
            }
        }
    }

    // Poll the runnable queue until there's nothing to do.
    // It is safe to sleep when poll_pool() returns.
    // Kinda like futures::LocalPool::poll_pool(), but much simpler.
    fn poll_loop() -> Poll<()> {
        loop {
            let inner = LocalRuntimeInner::current();

            // Spin-source callbacks run user code that may spawn, so merge
            // after them: every queued task is then in the map when dequeued.
            inner.check_spin_sources();
            inner.merge_incoming();

            let Some(header) = inner.next_runnable() else {
                return Poll::Pending;
            };
            let task_id = header.task_id;
            if task_id.is_root() {
                return Poll::Ready(());
            }

            let mut tasks_ref = inner.tasks.borrow_mut();
            let Some(task) = tasks_ref.get_mut(&task_id) else {
                // spawn() queues the header and the task together, the merge
                // above precedes the dequeue, and a completed task retires
                // its header before it is removed.
                unreachable!("runnable task {} is not in the task map", task_id.0);
            };
            let wakers = PollWakers::new(&header);
            let mut inner_cx = wakers.context();
            #[cfg(debug_assertions)]
            {
                if task.debug_log {
                    log::trace!("Running task {}", task_id.0);
                }
            }

            // This may call spawn, or add a timer, which borrows inner.
            inner.currently_running_task.set(Some(task_id));
            let poll_result = {
                let pinned = task.fut.as_mut();
                // --------- RUN A TASK ------------------
                pinned.poll(&mut inner_cx)
                // --------- DONE RUNNING THE TASK -------
            };
            inner.currently_running_task.set(None);
            #[cfg(debug_assertions)]
            {
                if task.debug_log {
                    log::trace!("task {} stopped running", task_id.0);
                }
            }

            // Release the map borrow before destructors or timer wakers can
            // run user code. Retire completed headers before polling I/O.
            let completed = poll_result
                .is_ready()
                .then(|| tasks_ref.remove(&task_id).unwrap());
            drop(tasks_ref);
            drop(completed);
            inner.after_task_poll(&header, poll_result.is_pending());
        }
    }
}

pub struct JoinHandle<T> {
    rx: oneshot::Receiver<T>,
}

impl<T> Future for JoinHandle<T> {
    type Output = T;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.rx)
            .poll(cx)
            .map(|result| result.expect("task dropped before completion"))
    }
}

/// Same as std::IntoFuture. Had to copy it here so that
/// it can be implemented for SysHandle.
pub trait AsFuture {
    /// The output that the future will produce on completion.
    type Output;

    /// Which kind of future are we turning this into?
    type AsFuture: Future<Output = Self::Output>;

    /// Creates a future from a value.
    fn as_future(&self) -> Self::AsFuture;
}

struct SysHandleFutureInner {
    key: WaitKey,
    runtime: Weak<LocalRuntimeInner>,
    // The latest poll's waker, taken when the handle completes. None before
    // the first poll: a completion then waits to be polled.
    waker: Option<LocalWaker>,
    result: Option<Result<()>>,
    // Set by as_future() or rearm(), cleared when the kernel reports the
    // handle. The registration itself stays until the future is dropped.
    armed: bool,

    #[cfg(debug_assertions)]
    debug_ready_done: bool,

    #[cfg(debug_assertions)]
    debug_log: bool,
}

#[cfg(debug_assertions)]
impl SysHandleFutureInner {
    fn name(&self) -> alloc::string::String {
        alloc::format!("\n\tSysHandleFuture: [handle: 0x{:x}]", self.key.0.as_u64())
    }
}

/// A wait for the next signal on a system handle, or for the handle to go
/// bad. Registered with the runtime on creation and completed once; a loop
/// that waits on the same handle repeatedly keeps one of these and calls
/// [`SysHandleFuture::rearm`] before each wait instead of creating a new one.
pub struct SysHandleFuture {
    inner: Rc<RefCell<SysHandleFutureInner>>,
}

impl Drop for SysHandleFuture {
    fn drop(&mut self) {
        let inner = self.inner.borrow();
        #[cfg(debug_assertions)]
        {
            if inner.debug_log && !inner.debug_ready_done {
                log::debug!(
                    "{}: dropping pending: woke: {}",
                    inner.name(),
                    inner.result.is_some()
                );
            } else if inner.debug_log {
                log::debug!("{}: dropping done", inner.name());
            }
        }
        if let Some(runtime) = inner.runtime.upgrade() {
            // Removing the registration disarms it. Our Rc keeps the waker
            // alive until after this destructor releases both borrows.
            let removed = runtime.sys_handle_futures.borrow_mut().remove(&inner.key);
            debug_assert!(removed.is_some_and(|wait| Rc::ptr_eq(&wait, &self.inner)));
        }
    }
}

impl AsFuture for SysHandle {
    type Output = Result<()>;

    type AsFuture = SysHandleFuture;

    fn as_future(&self) -> Self::AsFuture {
        let runtime = LocalRuntimeInner::current();
        let id = runtime.next_wait_id.get();
        runtime
            .next_wait_id
            .set(id.checked_add(1).expect("wait id exhausted"));
        let inner = Rc::new(RefCell::new(SysHandleFutureInner {
            key: (*self, id),
            runtime: runtime
                .weak_self
                .get()
                .expect("runtime self reference initialized")
                .clone(),
            waker: None,
            result: None,
            armed: true,

            #[cfg(debug_assertions)]
            debug_ready_done: false,

            #[cfg(debug_assertions)]
            debug_log: false,
        }));

        runtime.add_sys_handle_future(inner.clone());
        SysHandleFuture { inner }
    }
}

impl SysHandleFuture {
    /// Reuse an IPC wait across polls. A channel may be used by a different
    /// runtime on the same thread, which needs its own registration.
    pub(crate) fn for_wait(slot: &mut Option<Self>, handle: SysHandle) -> &mut Self {
        let reusable = slot.as_ref().is_some_and(|wait| {
            let inner = wait.inner.borrow();
            inner.key.0 == handle && inner.runtime.as_ptr() == get_local_runtime_context()
        });
        if !reusable {
            return slot.insert(handle.as_future());
        }
        let wait = slot.as_mut().unwrap();
        wait.rearm();
        wait
    }

    /// Registers a future on `handle` without arming it, for a loop that
    /// waits on the handle only now and then but must not allocate when it
    /// does: the handle is not waited on until [`Self::rearm`], which must
    /// precede every wait, the first included. An armed future kept across
    /// parks before it is awaited would instead include `handle` in kernel
    /// waits early and consume its latched signal.
    pub fn new_disarmed(handle: SysHandle) -> Self {
        let future = handle.as_future();
        future.inner.borrow_mut().armed = false;
        future
    }

    #[cfg(debug_assertions)]
    pub fn set_debug_log(&self, debug_log: bool) {
        self.inner.borrow_mut().debug_log = debug_log;
        log::debug!("debugging future {}", self.inner.borrow().name());
    }

    /// Arms the future after it completed, or after [`Self::new_disarmed`], so
    /// that the next poll waits for the next signal on the handle. A no-op
    /// while the future is still armed or holds a result not yet polled, so
    /// calling it before every wait loses nothing; nor does a signal that
    /// lands while it is disarmed, which the kernel keeps latched until the
    /// next wait.
    /// Allocates nothing, including after the runtime parks on other handles.
    /// Must be called within the LocalRuntime context that created the future.
    pub fn rearm(&mut self) {
        let mut inner = self.inner.borrow_mut();
        if inner.armed || inner.result.is_some() {
            return;
        }
        inner.armed = true;
        #[cfg(debug_assertions)]
        {
            inner.debug_ready_done = false;
        }
    }

    pub fn do_poll(&self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        #[cfg(debug_assertions)]
        if self.inner.borrow_mut().debug_ready_done {
            panic!("SysHandleFuture polled after Poll::Ready() was returned.");
        }

        let mut inner = self.inner.borrow_mut();
        debug_assert!(
            inner.armed || inner.result.is_some(),
            "SysHandleFuture polled while disarmed: rearm() it first."
        );

        if let Some(result) = inner.result.take() {
            #[cfg(debug_assertions)]
            {
                inner.debug_ready_done = true;
                if inner.debug_log {
                    log::debug!("{}: done", inner.name());
                }
            }

            return Poll::Ready(result);
        }

        // Re-register only if the waker changed (e.g. a nested combinator).
        let waker = &mut inner.waker;
        match waker {
            Some(waker) => waker.clone_from(cx.local_waker()),
            None => *waker = Some(cx.local_waker().clone()),
        }
        #[cfg(debug_assertions)]
        if inner.debug_log {
            log::debug!("{}: pending", inner.name());
        }
        Poll::Pending
    }
}

impl Future for SysHandleFuture {
    type Output = Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.do_poll(cx)
    }
}

/// Yields execution back to the `LocalRuntime`.
///
/// This function returns a future that completes after yielding once,
/// allowing other tasks multiplexed on the current thread to progress.
pub async fn yield_now() {
    struct YieldNow {
        yielded: bool,
    }

    impl Future for YieldNow {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            if self.yielded {
                return Poll::Ready(());
            }

            self.yielded = true;

            // Wake the current task immediately.
            // This ensures the `LocalRuntime` puts the task back into its run queue.
            cx.local_waker().wake_by_ref();

            Poll::Pending
        }
    }

    YieldNow { yielded: false }.await
}

/// Yields execution after asking the runtime to poll I/O and timers once.
///
/// Unlike [yield_now], this makes kernel-latched system-handle wakes and
/// expired timers runnable even when the caller keeps the run queue non-empty.
/// The poll never sleeps, and the caller is requeued behind the work it
/// discovers, unless another wake queued it during its poll.
///
/// This is more expensive than [yield_now]; use it as the bounded fairness
/// edge in a hot loop, not on every iteration.
pub async fn yield_to_io() {
    struct YieldToIo {
        yielded: bool,
    }

    impl Future for YieldToIo {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
            if self.yielded {
                return Poll::Ready(());
            }

            self.yielded = true;
            LocalRuntimeInner::current().request_io_turn();
            Poll::Pending
        }
    }

    YieldToIo { yielded: false }.await
}

#[cfg(debug_assertions)]
pub fn task_id(cx: &mut Context<'_>) -> u64 {
    let waker = cx.waker();
    let local_waker = cx.local_waker();
    // A combinator's context carries its own wakers, not the runtime's.
    assert!(core::ptr::eq(waker.vtable(), &RAW_WAKER_VTABLE));
    assert!(core::ptr::eq(local_waker.vtable(), &RAW_LOCAL_WAKER_VTABLE));
    assert!(core::ptr::eq(waker.data(), local_waker.data()));
    // Safety: the vtable check proves `data` is a header this context keeps alive.
    unsafe { &*waker.data().cast::<MotoWaker>() }.task_id.0
}

#[cfg(debug_assertions)]
pub fn current_task_id() -> u64 {
    LocalRuntimeInner::current()
        .currently_running_task
        .get()
        .as_ref()
        .unwrap()
        .0
}

#[cfg(debug_assertions)]
pub fn debug_current_task(debug: bool) {
    let current_task_id = TaskId(current_task_id());

    let runtime = LocalRuntimeInner::current();

    // TODO: refactor runtime so that runtime.tasks() is not borrowed
    // and the unsafe {} below can be removed.
    //
    // SAFETY: runtime.tasks() is borrowed at the moment. But it is
    // obviously safe to flip a bookean flag.
    unsafe {
        runtime
            .tasks
            .as_ptr()
            .as_mut_unchecked()
            .get_mut(&current_task_id)
            .unwrap()
            .debug_log = debug;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;
    use moto_sys::syscalls::RaiiHandle;

    fn ipc_pair() -> (RaiiHandle, RaiiHandle) {
        let (a, b) =
            moto_sys::SysObj::create_ipc_pair(SysHandle::SELF, SysHandle::SELF, 0).unwrap();
        (RaiiHandle::from(a), RaiiHandle::from(b))
    }

    #[test]
    fn poll_budget_counts_completed_roots() {
        let (wake, wait) = ipc_pair();
        let mut runtime = LocalRuntime::new();
        let signal = {
            let _guard = runtime.enter();
            wait.syshandle().as_future()
        };
        moto_sys::SysCpu::wake(wake.syshandle()).unwrap();

        // Each root completes immediately even when the handle is pending.
        let sample = || core::future::poll_fn(|cx| Poll::Ready(signal.do_poll(cx)));
        for _ in 0..IO_POLL_BUDGET {
            assert!(runtime.block_on(sample()).is_pending());
        }
        // Completing the last root must return before dispatching I/O.
        assert!(signal.inner.borrow().result.is_none());
        assert_eq!(runtime.block_on(sample()), Poll::Ready(Ok(())));
    }

    #[test]
    fn poll_budget_services_handle_at_exact_yield_boundary() {
        let (wake, wait) = ipc_pair();
        LocalRuntime::new().block_on(async {
            let signal = wait.syshandle().as_future();
            moto_sys::SysCpu::wake(wake.syshandle()).unwrap();
            let sample = || core::future::poll_fn(|cx| Poll::Ready(signal.do_poll(cx)));
            for _ in 0..IO_POLL_BUDGET {
                assert!(sample().await.is_pending());
                yield_now().await;
            }
            assert_eq!(sample().await, Poll::Ready(Ok(())));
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

            let handle_waiter = LocalRuntime::spawn({
                let handle_done = handle_done.clone();
                async move {
                    wait_raw.as_future().await.unwrap();
                    handle_done.set(true);
                }
            });

            let timer_waiter = LocalRuntime::spawn({
                let timer_done = timer_done.clone();
                let mut timer = None;
                core::future::poll_fn(move |cx| {
                    if timer.is_some() {
                        timer_done.set(true);
                        return Poll::Ready(());
                    }
                    timer = Some(LocalRuntime::add_timer(Instant::now(), cx));
                    Poll::Pending
                })
            });

            // Prime both waiters so the handle is armed and the timer is queued.
            yield_now().await;
            assert!(!handle_done.get() && !timer_done.get());

            moto_sys::SysCpu::wake(wake_raw).unwrap();

            let hot = LocalRuntime::spawn({
                let handle_done = handle_done.clone();
                let timer_done = timer_done.clone();
                async move {
                    for _ in 0..IO_POLL_BUDGET {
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
                        steps < usize::from(IO_POLL_BUDGET),
                        "completing-task chain bypassed poll budget"
                    );
                    spawn_next(done, steps + 1, finish);
                }));
            }

            let (tx, rx) = oneshot::oneshot();
            spawn_next(done, 0, tx);
            let steps = rx.await.unwrap();
            assert!(steps > 0 && steps <= usize::from(IO_POLL_BUDGET));
        });
    }

    #[test]
    fn poll_budget_survives_early_wait_returns() {
        struct ReadyOnSecondCheck(Cell<bool>);
        impl SpinSource for ReadyOnSecondCheck {
            fn ready(&self) -> bool {
                // Stay pending in poll_loop so wait's spin wakes the root.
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
                    polls <= usize::from(IO_POLL_BUDGET),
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
    fn cancelling_sibling_waits_keeps_one_kernel_entry_per_armed_handle() {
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
            assert_eq!(LocalRuntime::sys_handle_wait_counts(), (3, 4));
            let runtime = LocalRuntimeInner::current();
            assert!(runtime.build_wait_list());
            assert_eq!(runtime.wait_handles.borrow().len(), 2);
            moto_sys::SysCpu::wake(wake.syshandle()).unwrap();
            yield_to_io().await;
            assert_eq!(LocalRuntime::sys_handle_wait_counts(), (1, 4));
            first.await.unwrap();
            (&mut second).await.unwrap();
            second.rearm();
            assert_eq!(LocalRuntime::sys_handle_wait_counts(), (2, 3));
        });
    }

    #[test]
    fn dropped_sys_handle_future_disarms_and_preserves_latched_wake() {
        let (wake, wait) = ipc_pair();
        let mut runtime = LocalRuntime::new();
        let mut other_runtime = LocalRuntime::new();

        // Dropping outside the owning runtime context (including while another
        // runtime is active) still unregisters from the owning runtime.
        let outside = {
            let _guard = runtime.enter();
            let fut = wait.syshandle().as_future();
            assert_eq!(LocalRuntime::sys_handle_wait_counts(), (1, 1));
            fut
        };
        other_runtime.block_on(async move {
            drop(outside);
            assert_eq!(LocalRuntime::sys_handle_wait_counts(), (0, 0));
        });

        runtime.block_on(async {
            assert_eq!(LocalRuntime::sys_handle_wait_counts(), (0, 0));

            // A cancelled armed wait must not consume a kernel-latched wake on
            // the next I/O turn or keep a closed handle in the wait list.
            let cancelled = wait.syshandle().as_future();
            assert_eq!(LocalRuntime::sys_handle_wait_counts(), (1, 1));
            moto_sys::SysCpu::wake(wake.syshandle()).unwrap();
            drop(cancelled);
            assert_eq!(LocalRuntime::sys_handle_wait_counts(), (0, 0));

            let (closed_peer, closed_wait) =
                moto_sys::SysObj::create_ipc_pair(SysHandle::SELF, SysHandle::SELF, 0).unwrap();
            let closed_future = closed_wait.as_future();
            assert_eq!(LocalRuntime::sys_handle_wait_counts(), (1, 1));
            drop(closed_future);
            moto_sys::SysObj::put(closed_peer).unwrap();
            moto_sys::SysObj::put(closed_wait).unwrap();
            assert_eq!(LocalRuntime::sys_handle_wait_counts(), (0, 0));

            yield_to_io().await;
            let next = wait.syshandle().as_future();
            yield_to_io().await;
            assert_eq!(
                core::future::poll_fn(|cx| Poll::Ready(next.do_poll(cx))).await,
                Poll::Ready(Ok(())),
            );
        });

        // Both Weak::upgrade() == None teardown paths: a future outliving its
        // runtime, and a runtime dropped while a spawned task holds an armed wait.
        let outlived = {
            let _guard = runtime.enter();
            let handle = wait.syshandle();
            drop(LocalRuntime::spawn(async move {
                let _ = handle.as_future().await;
            }));
            wait.syshandle().as_future()
        };
        runtime.block_on(async {
            yield_now().await;
        });
        drop(runtime);
        drop(outlived);
    }
}
