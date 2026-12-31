//! The core IO runtime: one lazily created LocalRuntime thread per
//! process (design section 4). The FS client's dispatch loop is its
//! first resident; unmanaged-source readiness tasks and other
//! residents follow.

use alloc::boxed::Box;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use moto_sys::SysHandle;

type LocalBoxFuture = Pin<Box<dyn Future<Output = ()> + 'static>>;

// Task constructors cross threads, the futures they build do not:
// resident state (Rc and friends) stays on the runtime thread.
type TaskConstructor = Box<dyn FnOnce() -> LocalBoxFuture + Send + 'static>;

struct Spawner {
    tasks_tx: moto_sdk::async_runtime::channel::Sender<TaskConstructor>,
    // `SysHandle` of the `rt::io_runtime` thread itself (from `current_thread()`),
    // populated by `runtime_thread` before polling any resident task.
    self_handle: AtomicU64,
}

static SPAWNER: AtomicUsize = AtomicUsize::new(SPAWNER_NONE);

const SPAWNER_NONE: usize = 0;
const SPAWNER_PENDING: usize = 1;

/// Whether the calling thread is the `rt::io_runtime` thread itself.
/// Never spawns the runtime thread if it has not been initialized yet.
pub fn is_current_thread() -> bool {
    let addr = SPAWNER.load(Ordering::Acquire);
    if addr <= SPAWNER_PENDING {
        return false;
    }
    let spawner = unsafe { &*(addr as *const Spawner) };
    spawner.self_handle.load(Ordering::Acquire) == moto_sys::current_thread().as_u64()
}

/// Spawn the future `make_task` builds onto the core IO runtime, creating the
/// runtime thread on first use. Safe to call re-entrantly from tasks already
/// running on the IO runtime thread (spawns directly onto its `LocalRuntime`).
pub fn spawn<C, F>(make_task: C)
where
    C: FnOnce() -> F + Send + 'static,
    F: Future<Output = ()> + 'static,
{
    let spawner = get_spawner();
    if spawner.self_handle.load(Ordering::Acquire) == moto_sys::current_thread().as_u64() {
        core::mem::drop(moto_sdk::async_runtime::LocalRuntime::spawn(make_task()));
        return;
    }
    let ctor: TaskConstructor = Box::new(move || Box::pin(make_task()));
    moto_sdk::async_runtime::block_on_sync(async {
        let _ = spawner.tasks_tx.send(ctor).await;
    });
}

fn get_spawner() -> &'static Spawner {
    let addr = SPAWNER.load(Ordering::Acquire);
    if addr > SPAWNER_PENDING {
        return unsafe { &*(addr as *const Spawner) };
    }

    if addr == SPAWNER_NONE
        && SPAWNER
            .compare_exchange(
                SPAWNER_NONE,
                SPAWNER_PENDING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    {
        return create_spawner();
    }

    // Wait out a concurrent initialization.
    loop {
        let addr = SPAWNER.load(Ordering::Acquire);
        if addr > SPAWNER_PENDING {
            return unsafe { &*(addr as *const Spawner) };
        }
        moto_sys::SysCpu::sched_yield();
    }
}

fn create_spawner() -> &'static Spawner {
    let (tasks_tx, tasks_rx) = moto_sdk::async_runtime::channel(8);
    let spawner: &'static Spawner = Box::leak(Box::new(Spawner {
        tasks_tx,
        self_handle: AtomicU64::new(SysHandle::NONE.as_u64()),
    }));

    let thread_param = Box::into_raw(Box::new((tasks_rx, spawner)));
    moto_sys::SysCpu::spawn(
        SysHandle::SELF,
        4096 * 16,
        runtime_thread as *const () as usize as u64,
        thread_param as u64,
    )
    .expect("Error spawning the IO runtime thread.");

    SPAWNER.store(spawner as *const Spawner as usize, Ordering::Release);
    spawner
}

extern "C" fn runtime_thread(param: u64) {
    // Safety: uniquely owned; see create_spawner().
    let (mut tasks_rx, spawner) = *unsafe {
        Box::from_raw(
            param as usize
                as *mut (
                    moto_sdk::async_runtime::channel::Receiver<TaskConstructor>,
                    &'static Spawner,
                ),
        )
    };
    moto_sys::set_current_thread_name("rt::io_runtime").unwrap();

    moto_sdk::async_runtime::LocalRuntime::new().block_on(async move {
        // Publish this thread's own handle before any resident can call
        // `io_runtime::spawn` re-entrantly.
        spawner
            .self_handle
            .store(moto_sys::current_thread().as_u64(), Ordering::Release);
        // The allocator's housekeeping rides the IO runtime thread: it
        // returns slab slack to the kernel (see rt_alloc.rs).
        core::mem::drop(moto_sdk::async_runtime::LocalRuntime::spawn(
            crate::rt_alloc::reclaim_resident(),
        ));
        loop {
            let ctor = tasks_rx.recv().await.unwrap();
            // Residents run detached; dropping the JoinHandle does not
            // cancel the task.
            core::mem::drop(moto_sdk::async_runtime::LocalRuntime::spawn(ctor()));
        }
    });
}
