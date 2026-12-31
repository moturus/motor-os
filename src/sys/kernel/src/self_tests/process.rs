//! In-process self-tests for userspace process, handle table, UTCB, and
//! thread-status internals.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use core::mem::{offset_of, size_of, MaybeUninit};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::time::Duration;

use moto_sys::{SysHandle, UserThreadControlBlock as Utcb, MAX_THREAD_NAME_LEN};

use crate::arch::time::Instant;
use crate::mm;
use crate::mm::user::UserAddressSpace;
use crate::uspace::oom::wait::Retry;
use crate::uspace::process::handles::HandleTable;
use crate::uspace::process::utcb::{self, UtcbPtr, USER_TCB_GUARD};
use crate::uspace::process::{
    LiveThreadStatus, Process, ProcessStatus, Thread, ThreadId, ThreadKilledReason, ThreadStatus,
    WaitObject,
};
use crate::uspace::{serial_console, shared, sys_obj, SysObject};
use crate::util::SpinLock;

pub(super) fn run() {
    handles();
    utcb();
    process_status();
    thread_status();
}

pub(super) fn run_post_sys_io_and_then(on_done: impl FnOnce() + Send + 'static) {
    process_and_sys_obj(Box::new(on_done));
}

fn handles() {
    let live_table = HandleTable::new();
    let peer_table = HandleTable::new();
    let retry = Retry::default();

    // A closed listener must leave no client, permit, or consumed handle ID.
    let (listener, client) = shared::new_ipc_pair_objects(Weak::new(), Weak::new());
    shared::on_drop(&listener);
    let weak_client = Arc::downgrade(&client);
    assert_eq!(
        peer_table.reserve().unwrap().add_connected_endpoint(client),
        Err(moto_rt::E_INVALID_ARGUMENT)
    );
    assert!(weak_client.upgrade().is_none());
    assert!(peer_table
        .get(&SysHandle::from_u64(HandleTable::MIN_ID))
        .is_none());

    // A connect wake before listener handle insertion must remain pending.
    let (sharer, sharee) = shared::new_ipc_pair_objects(Weak::new(), Weak::new());
    assert_eq!(sharer.wake_count(), 0);
    let h_sharee = peer_table
        .reserve()
        .unwrap()
        .add_connected_endpoint(sharee.clone())
        .unwrap();
    assert_eq!(h_sharee, SysHandle::from_u64(HandleTable::MIN_ID));
    assert_eq!(sharer.wake_count(), 1);

    let h_sharer = live_table.reserve().unwrap().add_endpoint(sharer.clone());
    assert_eq!(live_table.get(&h_sharer).unwrap().wake_count, 0);
    assert!(!sharer.closed());
    assert!(!sharee.sibling_dropped());

    // dup() rejects unknown handles and gives duplicates an independent latch.
    assert_eq!(
        live_table
            .dup(&retry, mm::AllocationClass::User, &SysHandle::NONE)
            .err(),
        Some(moto_rt::E_BAD_HANDLE.into())
    );
    let h_sharer_dup = live_table
        .dup(&retry, mm::AllocationClass::User, &h_sharer)
        .unwrap();
    assert_ne!(h_sharer_dup, h_sharer);
    assert_eq!(live_table.get(&h_sharer).unwrap().wake_count, 0);
    let dup_obj = live_table.get(&h_sharer_dup).unwrap();
    assert!(Arc::ptr_eq(&dup_obj.sys_object, &sharer));
    assert_eq!(dup_obj.wake_count, 1);
    assert_eq!(live_table.put(&h_sharer_dup), Ok(()));
    assert!(!sharer.closed());
    assert!(!sharee.sibling_dropped());

    // Closing the table releases ownership even while kernel Arcs remain.
    assert_eq!(live_table.close(), 1);
    assert!(live_table.get(&h_sharer).is_none());
    assert_eq!(live_table.close(), 0);
    assert_eq!(
        live_table.reserve().err(),
        Some(moto_rt::E_INVALID_ARGUMENT)
    );
    assert!(sharer.closed());
    assert!(sharee.sibling_dropped());

    // Conditional removal returns the claimed value only after cleanup.
    assert_eq!(
        peer_table.put_if(&h_sharee, |obj| Arc::ptr_eq(obj, &sharer).then_some(())),
        Err(())
    );
    assert!(!sharee.closed());
    assert!(peer_table.get(&h_sharee).is_some());
    let claimed = peer_table
        .put_if(&h_sharee, |obj| Some(obj.clone()))
        .unwrap();
    assert!(Arc::ptr_eq(&claimed, &sharee));
    assert!(claimed.closed());
    assert_eq!(peer_table.put(&h_sharee), Err(()));

    // Permits that outlive close() must immediately close endpoints so peers see EOF.
    let exiting_table = HandleTable::new();
    let late_endpoint = exiting_table.reserve().unwrap();
    let late_add = exiting_table.reserve().unwrap();
    let late_drop = exiting_table.reserve().unwrap();

    assert_eq!(exiting_table.close(), 0);
    assert_eq!(
        exiting_table.reserve().err(),
        Some(moto_rt::E_INVALID_ARGUMENT)
    );

    let (listener, client) = shared::new_ipc_pair_objects(Weak::new(), Weak::new());
    let _h_client = peer_table.reserve().unwrap().add_endpoint(client.clone());
    let h_late = late_endpoint.add_endpoint(listener.clone());
    assert!(h_late.as_u64() >= HandleTable::MIN_ID);
    assert!(exiting_table.get(&h_late).is_none());
    assert!(listener.closed());
    assert!(client.sibling_dropped());

    let (ep1, ep2) = shared::new_ipc_pair_objects(Weak::new(), Weak::new());
    let _h_ep2 = peer_table.reserve().unwrap().add_endpoint(ep2.clone());
    let h_late_add = late_add.add(ep1.clone());
    assert!(h_late_add.as_u64() >= HandleTable::MIN_ID);
    assert!(exiting_table.get(&h_late_add).is_none());
    assert!(ep1.closed());
    assert!(ep2.sibling_dropped());

    drop(late_drop);
    assert_eq!(exiting_table.close(), 0);
    assert_eq!(peer_table.close(), 2);

    crate::raw_log!("handle permit tests PASS");
}

unsafe fn write_utcb_name(base: *mut u8, bytes: &[u8]) {
    assert!(bytes.len() <= MAX_THREAD_NAME_LEN);
    let dst = base.wrapping_add(offset_of!(Utcb, name_bytes));
    for (i, &byte) in bytes.iter().enumerate() {
        dst.wrapping_add(i).write_volatile(byte);
    }
    base.wrapping_add(offset_of!(Utcb, name_len))
        .write_volatile(bytes.len() as u8);
}

fn utcb() {
    #[repr(align(16))]
    struct AlignedUtcb(MaybeUninit<Utcb>);

    let stack_top = mm::PAGE_SIZE_SMALL * 2;
    let addr = utcb::stack_addr(stack_top);
    assert_eq!(addr & 15, 0);
    assert!(addr >= stack_top - mm::PAGE_SIZE_SMALL);
    assert!(addr + size_of::<Utcb>() as u64 <= stack_top);

    let mut backing = AlignedUtcb(MaybeUninit::uninit());
    let raw = backing.0.as_mut_ptr();
    let base = raw.cast::<u8>();
    let ptr = UtcbPtr::new();
    let mut dst = [0xaa_u8; MAX_THREAD_NAME_LEN];

    // SAFETY: This aligned kernel-local fixture is exclusively owned for the
    // entire test. Poison every byte so missing initialization is observable.
    unsafe {
        assert_eq!(ptr.copy_thread_name(&mut dst), 0);
        assert_eq!(dst, [0; MAX_THREAD_NAME_LEN]);

        raw.write_bytes(0xaa, 1);
        ptr.init(base, SysHandle::from_u64(0x77), ThreadId::from_u64(9));
        {
            let initialized = &*raw;
            assert!(ptr.check_guard());
            assert_eq!(initialized.guard, USER_TCB_GUARD);
            assert_eq!(initialized.kernel_version, 2);
            assert_eq!(initialized.user_version, 0);
            assert_eq!(initialized.tls, 0);
            assert_eq!(initialized.self_handle, 0x77);
            assert_eq!(initialized.self_tid, 9);
            assert_eq!(initialized.stack_guard, USER_TCB_GUARD);
            assert_eq!(initialized.current_cpu.load(Ordering::Relaxed), 0);
            assert_eq!(initialized.reserved0, [0; 3]);
            assert_eq!(initialized.name_len, 0);
            assert_eq!(initialized.name_bytes, [0; MAX_THREAD_NAME_LEN]);
            assert_eq!(initialized.libc_tcb, 0);
        }

        ptr.set_current_cpu(3);
        assert_eq!((*raw).current_cpu.load(Ordering::Relaxed), 3);

        let max_ascii = b"0123456789abcdef0123456789abcdef";
        write_utcb_name(base, max_ascii);
        assert_eq!(ptr.copy_thread_name(&mut dst) as usize, MAX_THREAD_NAME_LEN);
        assert_eq!(&dst, max_ascii);

        let utf8_name = "mötör".as_bytes();
        write_utcb_name(base, utf8_name);
        let len = ptr.copy_thread_name(&mut dst) as usize;
        assert_eq!(len, utf8_name.len());
        assert_eq!(&dst[..len], utf8_name);
        assert!(dst[len..].iter().all(|&b| b == 0));

        for bad_len in [0, (MAX_THREAD_NAME_LEN + 1) as u8, u8::MAX] {
            dst.fill(0xaa);
            base.wrapping_add(offset_of!(Utcb, name_len))
                .write_volatile(bad_len);
            assert_eq!(ptr.copy_thread_name(&mut dst), 0);
            assert_eq!(dst, [0; MAX_THREAD_NAME_LEN]);
        }

        for bad in [&[0xff_u8][..], &[0x80], &[0xc3], &[0xed, 0xa0, 0x80]] {
            dst.fill(0xaa);
            write_utcb_name(base, bad);
            assert_eq!(ptr.copy_thread_name(&mut dst), 0);
            assert_eq!(dst, [0; MAX_THREAD_NAME_LEN]);
        }

        base.wrapping_add(offset_of!(Utcb, guard))
            .cast::<u64>()
            .write_volatile(0);
        assert!(!ptr.check_guard());

        write_utcb_name(base, b"live");
        ptr.clear();
        dst.fill(0xaa);
        assert_eq!(ptr.copy_thread_name(&mut dst), 0);
        assert_eq!(dst, [0; MAX_THREAD_NAME_LEN]);
    }

    crate::raw_log!("utcb raw-pointer tests PASS");
}

fn process_status() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Process>();
    assert_send_sync::<Thread>();

    for alive in [
        ProcessStatus::Created,
        ProcessStatus::Running,
        ProcessStatus::PausedDebuggee,
    ] {
        assert!(alive.is_alive());
        assert!(!alive.is_exiting());
    }
    for exiting in [ProcessStatus::Exiting(0), ProcessStatus::ExitingKilled] {
        assert!(!exiting.is_alive());
        assert!(exiting.is_exiting());
    }
    for done in [
        ProcessStatus::Exited(0),
        ProcessStatus::Error(moto_rt::E_INTERNAL_ERROR),
        ProcessStatus::Killed,
    ] {
        assert!(!done.is_alive());
        assert!(!done.is_exiting());
    }

    // Emptying `threads` transitions immediately out of Running/PausedDebuggee
    // while preserving the Killed vs Exited(code) distinction through completion.
    let transitions = [
        (
            ProcessStatus::Running,
            ThreadStatus::Finished,
            ProcessStatus::Exiting(0),
            ProcessStatus::Exited(0),
        ),
        (
            ProcessStatus::Running,
            ThreadStatus::Exited(42),
            ProcessStatus::Exiting(42),
            ProcessStatus::Exited(42),
        ),
        (
            ProcessStatus::Running,
            ThreadStatus::Killed(ThreadKilledReason::SegFault),
            ProcessStatus::ExitingKilled,
            ProcessStatus::Killed,
        ),
        (
            ProcessStatus::PausedDebuggee,
            ThreadStatus::Finished,
            ProcessStatus::Exiting(0),
            ProcessStatus::Exited(0),
        ),
        (
            ProcessStatus::PausedDebuggee,
            ThreadStatus::Killed(ThreadKilledReason::PageFault),
            ProcessStatus::ExitingKilled,
            ProcessStatus::Killed,
        ),
        (
            ProcessStatus::Exiting(7),
            ThreadStatus::Killed(ThreadKilledReason::ProcessExited),
            ProcessStatus::Exiting(7),
            ProcessStatus::Exited(7),
        ),
        (
            ProcessStatus::Exiting(u64::MAX),
            ThreadStatus::Killed(ThreadKilledReason::ProcessKilled),
            ProcessStatus::Exiting(u64::MAX),
            ProcessStatus::Exited(u64::MAX),
        ),
        (
            ProcessStatus::ExitingKilled,
            ThreadStatus::Killed(ThreadKilledReason::ProcessKilled),
            ProcessStatus::ExitingKilled,
            ProcessStatus::Killed,
        ),
        (
            ProcessStatus::Error(moto_rt::E_INTERNAL_ERROR),
            ThreadStatus::Killed(ThreadKilledReason::ProcessKilled),
            ProcessStatus::Error(moto_rt::E_INTERNAL_ERROR),
            ProcessStatus::Error(moto_rt::E_INTERNAL_ERROR),
        ),
    ];
    for (initial, thread_status, expected_exiting, expected_final) in transitions {
        let mut status = initial;
        status.on_last_thread_exited(thread_status);
        assert_eq!(status, expected_exiting);
        status.complete_exit();
        assert_eq!(status, expected_final);
    }

    crate::raw_log!("process status tests PASS");
}

fn thread_status() {
    let wake_immediately = AtomicBool::new(false);
    let non_wait_states = [
        ThreadStatus::Created,
        ThreadStatus::Live(LiveThreadStatus::FirstEntry),
        ThreadStatus::Live(LiveThreadStatus::Running),
        ThreadStatus::Live(LiveThreadStatus::Preempted),
        ThreadStatus::Live(LiveThreadStatus::Runnable(3, 7)),
        ThreadStatus::PausingDebuggee(LiveThreadStatus::InWait(3, 7)),
        ThreadStatus::PausedDebuggee(LiveThreadStatus::InWait(3, 7)),
        ThreadStatus::PausingDebuggee(LiveThreadStatus::OomWait(3, 7)),
        ThreadStatus::PausedDebuggee(LiveThreadStatus::OomWait(3, 7)),
        ThreadStatus::Finished,
        ThreadStatus::Exited(0),
        ThreadStatus::Error(moto_rt::E_INTERNAL_ERROR),
        ThreadStatus::Killed(ThreadKilledReason::ProcessKilled),
    ];
    for original in non_wait_states {
        let mut status = original;
        assert!(!status.take_in_wait());
        assert_eq!(status, original);
        assert!(!status.resume_oom(&wake_immediately));
        assert_eq!(status, original);
        assert!(!wake_immediately.load(Ordering::Relaxed));
    }

    // Delayed oom_resume() must leave a thread's next userspace wait untouched.
    let mut in_wait = ThreadStatus::Live(LiveThreadStatus::InWait(3, 7));
    assert!(!in_wait.resume_oom(&wake_immediately));
    assert!(!wake_immediately.load(Ordering::Relaxed));
    assert_eq!(in_wait, ThreadStatus::Live(LiveThreadStatus::InWait(3, 7)));
    assert!(in_wait.take_in_wait());
    assert_eq!(
        in_wait,
        ThreadStatus::Live(LiveThreadStatus::Runnable(3, 7))
    );
    assert!(!in_wait.take_in_wait());

    // Delivery before pause defers the post until the context is saved.
    let mut syscall = ThreadStatus::Live(LiveThreadStatus::Syscall(5, 9));
    assert!(!syscall.take_in_wait());
    assert!(!syscall.resume_oom(&wake_immediately));
    assert_eq!(syscall, ThreadStatus::Live(LiveThreadStatus::Syscall(5, 9)));
    assert!(wake_immediately.swap(false, Ordering::AcqRel));

    // A second park in the same syscall needs its own delivery, even if
    // the scheduler removed the entry before the thread finished pausing.
    let mut oom_wait = ThreadStatus::Live(LiveThreadStatus::OomWait(5, 9));
    assert!(!wake_immediately.load(Ordering::Relaxed));
    assert!(!oom_wait.take_in_wait());
    assert_eq!(
        oom_wait,
        ThreadStatus::Live(LiveThreadStatus::OomWait(5, 9))
    );
    assert!(oom_wait.resume_oom(&wake_immediately));
    assert_eq!(
        oom_wait,
        ThreadStatus::Live(LiveThreadStatus::Runnable(5, 9))
    );
    assert!(!oom_wait.resume_oom(&wake_immediately));
    assert!(!wake_immediately.load(Ordering::Relaxed));

    // A queued wake is visible to the fast path, but the next wait cannot
    // park until the same critical section has finished its claim.
    let status = SpinLock::new(ThreadStatus::Live(LiveThreadStatus::Syscall(3, 7)));
    let queued = AtomicU64::new(0);
    {
        let mut locked = status.lock(line!());
        assert!(!locked.queue_wake(&queued));
        assert_eq!(queued.load(Ordering::Relaxed), 1);
        assert!(status.try_lock().is_none());
    }
    let mut locked = status.lock(line!());
    *locked = ThreadStatus::Live(LiveThreadStatus::InWait(3, 7));
    assert!(locked.queue_wake(&queued));
    assert_eq!(
        *locked,
        ThreadStatus::Live(LiveThreadStatus::Runnable(3, 7))
    );
    assert!(!locked.queue_wake(&queued));
    assert_eq!(queued.load(Ordering::Relaxed), 3);
    drop(locked);

    for live in [
        ThreadStatus::Created,
        ThreadStatus::Live(LiveThreadStatus::FirstEntry),
        ThreadStatus::Live(LiveThreadStatus::Running),
        ThreadStatus::Live(LiveThreadStatus::Preempted),
        ThreadStatus::Live(LiveThreadStatus::Runnable(1, 2)),
        ThreadStatus::Live(LiveThreadStatus::Syscall(1, 2)),
        ThreadStatus::Live(LiveThreadStatus::InWait(1, 2)),
        ThreadStatus::Live(LiveThreadStatus::OomWait(1, 2)),
        ThreadStatus::PausingDebuggee(LiveThreadStatus::Syscall(1, 2)),
        ThreadStatus::PausedDebuggee(LiveThreadStatus::Syscall(1, 2)),
    ] {
        assert!(!live.is_dead());
    }
    for dead in [
        ThreadStatus::Finished,
        ThreadStatus::Exited(0),
        ThreadStatus::Error(moto_rt::E_INTERNAL_ERROR),
        ThreadStatus::Killed(ThreadKilledReason::ProcessKilled),
    ] {
        assert!(dead.is_dead());
    }

    crate::raw_log!("thread status tests PASS");
}

fn sys_obj_wake_before_publish(thread: &Thread, process: Arc<SysObject>) {
    let owner = thread.owner();
    let parent = owner.reserve_handle().unwrap().add(process);
    let retry = Retry::default();
    let get = |parent, url: &str, wake| sys_obj::sys_handle_get(&retry, thread, parent, url, wake);
    let invalid = Err(moto_rt::E_INVALID_ARGUMENT.into());

    // CAP_IO_MANAGER is numerically SELF. A capability word must never
    // reach handle cleanup, where putting SELF would exit this thread.
    assert_eq!(
        get(SysHandle::SELF, "capabilities", false),
        Ok(SysHandle::SELF)
    );
    assert_eq!(get(SysHandle::SELF, "capabilities", true), invalid);
    assert_eq!(get(SysHandle::KERNEL, "irq_wait:64", true), invalid);

    // Supply a usable ring and control page before sys-tty owns the console.
    let size = moto_sys::kernel_log::KERNEL_LOG_RING_SIZE as u64;
    let ring = owner
        .address_space()
        .alloc_user_heap(size / mm::PAGE_SIZE_SMALL + 1)
        .unwrap();
    let console = alloc::format!("serial_console:{}:{}", ring.start, ring.start + size);
    assert_eq!(get(SysHandle::KERNEL, &console, true), invalid);
    assert!(!serial_console::logging_to_uspace());
    owner.address_space().unmap(ring.start).unwrap();

    // `main_thread` with `wake=false` publishes the handle without starting or
    // waking the Created fixture; `wake=true` is tested end-to-end in systest.
    assert!(!thread.has_pending_wakes());
    let main = get(parent, "main_thread", false).unwrap();
    assert_eq!(main.as_u64(), parent.as_u64() + 1);
    assert!(!thread.has_pending_wakes());
    assert_eq!(thread.diag.syscall_wakes.load(Ordering::Relaxed), 0);
    owner.put_object(&main).unwrap();
    owner.put_object(&parent).unwrap();

    crate::raw_log!("sys_obj wake-before-publish tests PASS");
}

struct PostSysIoState {
    test_pid: u64,
    space: Arc<UserAddressSpace>,
    proc_obj: Option<Arc<SysObject>>,
    proc_weak: Weak<Process>,
    thread: Arc<Thread>,
    wait_target: Arc<SysObject>,
    wait_handle: SysHandle,
    deadline: Instant,
    on_done: Box<dyn FnOnce() + Send>,
}

fn post_finish_job(state: Box<PostSysIoState>) {
    crate::sched::post(crate::sched::Job::new(
        finish_post_sys_io_job,
        Weak::default(),
        Box::into_raw(state) as usize as u64,
        crate::arch::bsp(),
    ));
}

fn finish_post_sys_io_job(_: Weak<Thread>, arg: u64) {
    // SAFETY: `arg` comes from `Box::into_raw` in `post_finish_job`, and each
    // posted job runs exactly once.
    let mut state = unsafe { Box::from_raw(arg as usize as *mut PostSysIoState) };

    if let Some(proc_obj) = state.proc_obj.as_ref() {
        if !proc_obj.done() {
            assert!(
                Instant::now() < state.deadline,
                "post-sys-io self-test teardown timed out waiting for process exit"
            );
            post_finish_job(state);
            return;
        }
        let proc = state.proc_weak.upgrade().unwrap();
        assert_eq!(proc.status(), ProcessStatus::Exited(u64::MAX));
        assert!(proc.main_thread().is_none());
        drop(proc);
        // Release the last external reference to `Process` once exit is done.
        state.proc_obj = None;
    }

    if state.proc_weak.strong_count() != 0
        || Arc::strong_count(&state.thread) != 1
        || Arc::weak_count(&state.thread) != 1
    {
        assert!(
            Instant::now() < state.deadline,
            "post-sys-io self-test teardown leaked refs: proc_strong={}, thread_strong={}, thread_weak={}",
            state.proc_weak.strong_count(),
            Arc::strong_count(&state.thread),
            Arc::weak_count(&state.thread),
        );
        post_finish_job(state);
        return;
    }

    // Synchronize with `Arc::drop` in `job_fn_on_thread_exited` before reading
    // state cleaned up on another CPU.
    core::sync::atomic::fence(Ordering::Acquire);

    let PostSysIoState {
        test_pid,
        space,
        proc_obj: _,
        proc_weak: _,
        thread,
        wait_target,
        wait_handle,
        deadline: _,
        on_done,
    } = *state;

    assert_eq!(
        thread.status(),
        ThreadStatus::Killed(ThreadKilledReason::ProcessKilled)
    );
    assert!(space.with_process_static_page(|_| ()).is_none());
    assert_eq!(space.virt_to_phys(moto_sys::ProcessStaticPage::VADDR), None);
    assert_eq!(Arc::strong_count(&wait_target), 1);
    // SAFETY: Teardown has completed and this thread will never run.
    assert_eq!(unsafe { thread.wait_handle_spill() }.capacity(), 0);
    assert!(!thread.has_pending_wakes());

    // Late object wakes racing removal must not re-populate a dead thread's wakers.
    thread.wake_by_object(wait_handle, false);
    assert!(thread
        .clone()
        .wake_by_object_for_switch(wait_handle)
        .is_none());
    assert!(!thread.has_pending_wakes());

    assert_eq!(Arc::strong_count(&thread), 1);
    // Only `thread.this` remains: no leaked `Weak<Thread>` in `Timers` or `SysObject`.
    assert_eq!(Arc::weak_count(&thread), 1);
    drop(wait_target);
    drop(space);
    drop(thread);
    assert!(crate::xray::stats::stats_from_pid(test_pid).is_none());

    crate::raw_log!("process self-tests PASS");
    on_done();
}

fn process_and_sys_obj(on_done: Box<dyn FnOnce() + Send>) {
    let space = UserAddressSpace::new().unwrap();
    space.claim_for_process(mm::AllocationClass::User).unwrap();
    // A failed Process::new must not publish or poison the process static page,
    // allowing claim rollback and re-claim on the same address space.
    assert_eq!(
        Process::new(
            crate::xray::stats::kernel_stats(),
            space.clone(),
            mm::PAGE_SIZE_SMALL,
            moto_sys::caps::CAP_IO_MANAGER,
            false,
            String::new(),
        )
        .err(),
        Some(moto_rt::E_INVALID_ARGUMENT)
    );
    space.release_claim();
    assert!(space.with_process_static_page(|_| ()).is_none());
    space.claim_for_process(mm::AllocationClass::User).unwrap();

    let (proc, proc_obj) = Process::new(
        crate::xray::stats::kernel_stats(),
        space.clone(),
        mm::PAGE_SIZE_SMALL,
        moto_sys::caps::CAP_IO_MANAGER,
        false,
        String::from("process-self-test"),
    )
    .unwrap();

    let test_pid = proc.pid().as_u64();
    space
        .with_process_static_page(|page| {
            assert_eq!(page.version, 0);
            assert_eq!(page.pid, test_pid);
            assert_eq!(page.capabilities, moto_sys::caps::CAP_IO_MANAGER);
            assert_eq!(page.active_threads.load(Ordering::Relaxed), 1);
        })
        .unwrap();

    let thread = proc.main_thread().unwrap();
    shared::self_test(&proc);
    sys_obj_wake_before_publish(&thread, proc_obj.clone());

    // Arm wait registrations, a far-future timer, a spilled wait buffer, and
    // queued wakers so exit teardown proves all of them are released cleanly.
    let wait_target = SysObject::new(Arc::new(String::from("test:wait-cleanup")));
    let wait_handle = SysHandle::from_u64(0x55);
    wait_target.add_waiting_thread(&thread, wait_handle);
    thread.add_wait_objects(core::iter::once(WaitObject::new(wait_target.clone())));
    thread.new_timeout(Instant::from_u64(u64::MAX - 1));
    // SAFETY: This test alone accesses the never-scheduled thread's buffer.
    unsafe { thread.wait_handle_spill() }.resize(128, wait_handle.as_u64());
    for raw in 1..=8 {
        thread.add_waker(SysHandle::from_u64(raw));
    }
    assert!(thread.has_pending_wakes());
    assert_eq!(Arc::strong_count(&wait_target), 2);

    assert_eq!(proc.status(), ProcessStatus::Created);
    let proc_weak = Arc::downgrade(&proc);
    assert!(proc.abandon_if_never_woken());
    assert!(matches!(
        proc.status(),
        ProcessStatus::Exiting(u64::MAX) | ProcessStatus::Exited(u64::MAX)
    ));
    drop(proc);

    post_finish_job(Box::new(PostSysIoState {
        test_pid,
        space,
        proc_obj: Some(proc_obj),
        proc_weak,
        thread,
        wait_target,
        wait_handle,
        deadline: Instant::now() + Duration::from_secs(5),
        on_done,
    }));
}
