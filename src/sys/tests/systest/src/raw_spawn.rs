//! Process creation through the raw kernel API, ahead of the sys-io loader:
//! creating a process on a requester's behalf is sys-io's alone, killing a
//! child that was never woken completes its exit (also when racing its first
//! wake, or its creation), a thread woken twice before it runs starts once,
//! and an unstarted detached child dies with its parent, since nobody else
//! can wake it.

use moto_sys::stats::ProcessInfoV1;
use moto_sys::{SysCpu, SysHandle, SysObj, SysRay};
use std::time::{Duration, Instant};

const DETACHED_SUITE: &str = "raw-spawn-detached";
const DETACHED_CHILD: &str = "raw-spawn-unstarted-detached-child";
const KILL_OWNER: &str = "raw-spawn-kill-owner";
const KILL_TARGET: &str = "raw-spawn-kill-target";

/// A process whose main thread never runs: an empty address space and an
/// entry point nothing jumps to.
fn create_unstarted(name: &str, detached: bool) -> SysHandle {
    let address_space = SysObj::create(
        SysHandle::NONE,
        0,
        &format!("address_space:debug_name={name}"),
    )
    .unwrap();
    let process = SysObj::create(
        address_space,
        0,
        &format!(
            "process:entry_point=4096;capabilities=0;detached={}",
            detached as u8
        ),
    )
    .unwrap();
    SysObj::put(address_space).unwrap();
    process
}

/// Gone, or listed as a zombie: a completed process stays listed while a
/// handle to it is held.
fn is_dead(pid: u64) -> bool {
    let mut info = [ProcessInfoV1::default(); 1];
    ProcessInfoV1::list(pid, &mut info).unwrap() == 0 || info[0].pid != pid || info[0].active == 0
}

fn wait_dead(pid: u64, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !is_dead(pid) {
        assert!(
            Instant::now() < deadline,
            "{what}: process {pid} is still alive"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Only sys-io creates processes on a requester's behalf; anyone else is
/// refused before the kernel looks at the handle.
fn test_requester_refused() {
    let address_space = SysObj::create(
        SysHandle::NONE,
        0,
        "address_space:debug_name=raw-spawn-requester",
    )
    .unwrap();
    let url = format!(
        "process:entry_point=4096;capabilities=0;requester={}",
        address_space.as_u64()
    );
    assert_eq!(
        SysObj::create(address_space, 0, &url),
        Err(moto_rt::E_NOT_ALLOWED)
    );
    SysObj::put(address_space).unwrap();
    println!("raw_spawn::test_requester_refused PASS");
}

/// Waits, bounded, for the process behind the handle to exit.
pub(crate) fn wait_exit(process: SysHandle, what: &str) {
    let deadline = moto_rt::time::Instant::now() + Duration::from_secs(10);
    loop {
        SysCpu::wait(
            &mut [process],
            SysHandle::NONE,
            SysHandle::NONE,
            Some(deadline),
        )
        .unwrap_or_else(|err| panic!("{what}: the exit did not complete: {err}"));
        if SysRay::process_status(process).unwrap().is_some() {
            break;
        }
    }
}

/// The kill of a child that was never woken completes its exit on its own:
/// the wait returns, and the process is gone once its last handle closes.
fn test_kill_unstarted_child() {
    let process = create_unstarted("raw-spawn-unstarted", false);
    let pid = SysRay::process_pid(process).unwrap();
    assert!(!is_dead(pid));
    SysCpu::kill(process).unwrap();
    wait_exit(process, "raw_spawn::test_kill_unstarted_child");
    SysObj::put(process).unwrap();
    wait_dead(pid, "raw_spawn::test_kill_unstarted_child");
    println!("raw_spawn::test_kill_unstarted_child PASS");
}

/// With no kill or second wake, only GET can start the child and let it
/// fault on the unmapped entry point.
fn test_get_wakes_main_thread() {
    let process = create_unstarted("raw-spawn-get-wake", false);
    assert_eq!(SysCpu::wake(process), Err(moto_rt::E_BAD_HANDLE));
    assert_eq!(
        SysCpu::wake_thread(moto_sys::current_thread(), SysHandle::SELF),
        Err(moto_rt::E_BAD_HANDLE)
    );
    let main = SysObj::get(process, SysObj::F_WAKE_PEER, "main_thread").unwrap();
    wait_exit(process, "raw_spawn::test_get_wakes_main_thread");
    SysObj::put(main).unwrap();
    SysObj::put(process).unwrap();
    println!("raw_spawn::test_get_wakes_main_thread PASS");
}

/// A kill racing the first wake: whichever the scheduler runs first, the
/// exit completes, and the start the wake queued must find nothing to do
/// when it runs after the process is gone with only a thread handle left.
fn test_kill_racing_a_wake() {
    for round in 0..64 {
        let process = create_unstarted("raw-spawn-race", false);
        let main_thread = if round & 1 == 0 {
            let mt = SysObj::get(process, 0, "main_thread").unwrap();
            SysCpu::wake(mt).unwrap();
            mt
        } else {
            SysObj::get(process, SysObj::F_WAKE_PEER, "main_thread").unwrap()
        };
        SysCpu::kill(process).unwrap();
        wait_exit(process, "raw_spawn::test_kill_racing_a_wake");
        SysObj::put(process).unwrap();
        SysCpu::sched_yield();
        SysObj::put(main_thread).unwrap();
    }
    println!("raw_spawn::test_kill_racing_a_wake PASS");
}

/// A detached child that was never woken has no one left to wake it once
/// its parent is gone: the parent's teardown kills it. Needs
/// `CAP_SPAWN_DETACHED`.
fn test_unstarted_detached_child_dies_with_parent() {
    let ours = moto_sys::ProcessStaticPage::get().capabilities;
    if ours & moto_sys::caps::CAP_SPAWN_DETACHED == 0 {
        return;
    }
    // Children do not inherit the detach capability unless given it.
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .arg(DETACHED_CHILD)
        .env(moto_sys::caps::MOTOR_OS_CAPS_ENV_KEY, format!("0x{ours:x}"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let pid: u64 = String::from_utf8(output.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    wait_dead(
        pid,
        "raw_spawn::test_unstarted_detached_child_dies_with_parent",
    );
    println!("raw_spawn::test_unstarted_detached_child_dies_with_parent PASS");
}

/// A kill by pid racing the creation: the child can be found by its pid
/// before its main thread and its handle object exist, and the kill must
/// trip over neither. The creator still gets a handle, to a child that died
/// at once. Match our parent pid and a unique round name before killing, so
/// concurrent spawns cannot make us target an unrelated process.
fn test_kill_racing_creation() {
    use std::sync::atomic::{AtomicU64, Ordering};

    const ROUNDS: u64 = 200;
    let what = "raw_spawn::test_kill_racing_creation";
    let parent_pid = moto_sys::current_pid();
    let child_name = |round| format!("raw-spawn-creation-race-{round}");
    let killed_pid = AtomicU64::new(0);
    std::thread::scope(|scope| {
        let killer = scope.spawn(|| {
            let mut processes = [ProcessInfoV1::default(); 32];
            for round in 0..ROUNDS {
                let name = child_name(round);
                let deadline = Instant::now() + Duration::from_secs(10);
                let mut start = 0;
                loop {
                    let count = ProcessInfoV1::list(start, &mut processes).unwrap();
                    if let Some(child) = processes[..count]
                        .iter()
                        .find(|p| p.parent_pid == parent_pid && p.debug_name() == name)
                    {
                        // Stats can be visible before the process's Arc is ready.
                        match SysCpu::kill_pid(child.pid) {
                            Ok(()) => {
                                killed_pid.store(child.pid, Ordering::Release);
                                break;
                            }
                            Err(moto_rt::E_INVALID_ARGUMENT) => {}
                            Err(err) => panic!("{what}: round {round}: kill failed: {err}"),
                        }
                    }
                    assert!(Instant::now() < deadline, "{what}: round {round}: no child");
                    start = if count == processes.len() {
                        processes[count - 1].pid + 1
                    } else {
                        0
                    };
                }
            }
        });
        for round in 0..ROUNDS {
            let process = create_unstarted(&child_name(round), false);
            let pid = SysRay::process_pid(process).unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            while killed_pid.load(Ordering::Acquire) != pid {
                assert!(
                    Instant::now() < deadline,
                    "{what}: round {round}: the kill never landed"
                );
                std::thread::yield_now();
            }
            wait_exit(process, what);
            SysObj::put(process).unwrap();
        }
        killer.join().unwrap();
    });
    println!("{what} PASS");
}

pub fn is_child(args: &[String]) -> bool {
    args.len() == 2
        && matches!(
            args[1].as_str(),
            DETACHED_SUITE | DETACHED_CHILD | KILL_OWNER | KILL_TARGET
        )
}

pub fn run_child(args: &[String]) -> ! {
    match args[1].as_str() {
        DETACHED_SUITE => {
            test_unstarted_detached_child_dies_with_parent();
            std::process::exit(0)
        }
        DETACHED_CHILD => {
            let process = create_unstarted("raw-spawn-detached", true);
            println!("{}", SysRay::process_pid(process).unwrap());
            std::process::exit(0)
        }
        KILL_OWNER => exit_during_kill(),
        KILL_TARGET => {
            crate::swap_cancel::move_to_cpu((moto_sys::num_cpus() > 1).then_some(1));
            println!("ready");
            loop {
                std::thread::park();
            }
        }
        _ => unreachable!(),
    }
}

/// A thread woken twice before it runs starts once; the second wake is
/// pending for its first wait, as it would be for a running thread.
fn test_double_wake() {
    for _ in 0..64 {
        let process = create_unstarted("raw-spawn-double-wake", false);
        let main_thread = SysObj::get(process, 0, "main_thread").unwrap();
        SysCpu::wake(main_thread).unwrap();
        SysCpu::wake(main_thread).unwrap();
        // Nothing is mapped at the entry point: the thread dies on its first
        // instruction, and with it the process.
        wait_exit(process, "raw_spawn::test_double_wake");
        SysObj::put(main_thread).unwrap();
        SysObj::put(process).unwrap();
    }
    println!("raw_spawn::test_double_wake PASS");
}

/// A refused creation answers with the kernel's own code, not an internal
/// error: a missing entry point is an invalid argument, one outside user
/// space is not allowed. The refusal leaves the space free for another
/// process, and a space that hosts one takes no second.
fn test_creation_error_codes() {
    let what = "raw_spawn::test_creation_error_codes";
    let space = SysObj::create(
        SysHandle::NONE,
        0,
        "address_space:debug_name=raw-spawn-codes",
    )
    .unwrap();
    let create = |url: &str| SysObj::create(space, 0, url);
    assert_eq!(
        create("process:capabilities=0"),
        Err(moto_rt::E_INVALID_ARGUMENT)
    );
    assert_eq!(
        create(&format!(
            "process:entry_point={};capabilities=0",
            1_u64 << 63
        )),
        Err(moto_rt::E_NOT_ALLOWED)
    );
    let process = create("process:entry_point=4096;capabilities=0").unwrap();
    assert_eq!(
        create("process:entry_point=4096;capabilities=0"),
        Err(moto_rt::E_ALREADY_IN_USE)
    );
    SysObj::put(space).unwrap();
    SysCpu::kill(process).unwrap();
    wait_exit(process, what);
    SysObj::put(process).unwrap();
    println!("{what} PASS");
}

/// Concurrent `SysCpu::kill(handle)` and `SysObj::put(handle)` must never panic
/// in the kernel; when `kill` wins, the child is already exited on return.
fn test_kill_racing_put() {
    let what = "raw_spawn::test_kill_racing_put";
    for _ in 0..64 {
        let process = create_unstarted("raw-spawn-kill-put-race", false);
        let pid = SysRay::process_pid(process).unwrap();
        let barrier = std::sync::Barrier::new(2);
        let kill_res = std::thread::scope(|scope| {
            let closer = scope.spawn(|| {
                barrier.wait();
                SysObj::put(process)
            });
            barrier.wait();
            let kill_res = SysCpu::kill(process);
            if kill_res.is_ok() {
                assert!(is_dead(pid), "{what}: kill returned before exit completed");
            }
            assert_eq!(closer.join().unwrap(), Ok(()));
            kill_res
        });
        match kill_res {
            Ok(()) => {}
            Err(moto_rt::E_NOT_FOUND) => {
                SysCpu::kill_pid(pid).unwrap();
                wait_dead(pid, what);
            }
            Err(err) => panic!("{what}: unexpected kill result: {err}"),
        }
    }
    println!("{what} PASS");
}

/// Unrelated pending wakes must neither make `SysCpu::kill(handle)` return
/// before the victim finishes exiting nor be lost for the caller's next wait.
fn test_kill_waits_past_unrelated_wakes() {
    let what = "raw_spawn::test_kill_waits_past_unrelated_wakes";
    for _ in 0..32 {
        let mut child = crate::subcommand::spawn();
        let pid = u64::from(child.std_child().id());
        let (peer, ipc) = SysObj::create_ipc_pair(SysHandle::SELF, SysHandle::SELF, 0).unwrap();
        SysCpu::wake(peer).unwrap();
        SysCpu::wake(moto_sys::current_thread()).unwrap();

        child.std_child().kill().unwrap();
        assert!(
            is_dead(pid),
            "{what}: kill returned while victim was still active"
        );

        let deadline = moto_rt::time::Instant::now() + Duration::from_secs(5);
        SysCpu::wait(&mut [], SysHandle::NONE, SysHandle::NONE, Some(deadline))
            .expect("pending thread wake was lost across kill");
        let mut handles = [ipc];
        SysCpu::wait(
            &mut handles,
            SysHandle::NONE,
            SysHandle::NONE,
            Some(deadline),
        )
        .expect("pending object wake was lost across kill");
        assert_eq!(handles[0], ipc);

        SysObj::put(peer).unwrap();
        SysObj::put(ipc).unwrap();
        let _ = child.wait().unwrap();
    }
    println!("{what} PASS");
}

/// The threads and the sleeping targets share one CPU. The sibling is
/// runnable before a kill queues its target's exit, so it can terminate the
/// caller while its kernel stack is parked in kill. Nothing holds a kill open,
/// though: a tick at the wrong moment moves the sibling behind that exit, and
/// the kill is over when the sibling runs. The caller kills one target after
/// another until the sibling finds it parked.
fn exit_during_kill() -> ! {
    use moto_sys::syscalls::{SYS_CPU, do_syscall};
    use std::io::Read;
    use std::process::{Command, Stdio};

    let cpu = (moto_sys::num_cpus() > 1).then_some(1);
    crate::swap_cancel::move_to_cpu(cpu);
    let tid = moto_sys::UserThreadControlBlock::this_thread_tid();
    let deadline = Instant::now() + Duration::from_secs(5);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            crate::swap_cancel::move_to_cpu(cpu);
            loop {
                let caller = SysRay::dbg_get_thread_data_v1(SysHandle::SELF, tid).unwrap();
                if matches!(caller.status, moto_sys::stats::ThreadStatus::LiveInWait)
                    && caller.syscall_num == SYS_CPU
                    && caller.syscall_op == SysCpu::OP_KILL
                {
                    // SysCpu::exit_process(0), through code that every pass
                    // runs: the kill would be over before the pager brought
                    // in code that has not run yet.
                    let exit =
                        (u64::from(SYS_CPU) << 56) | (u64::from(SysCpu::OP_EXIT_PROCESS) << 48);
                    do_syscall(exit, 0, 0, 0, 0, 0, 0);
                }
                assert!(Instant::now() < deadline, "caller never parked in kill");
                SysCpu::sched_yield();
            }
        });
        while Instant::now() < deadline {
            let mut target = Command::new(std::env::current_exe().unwrap())
                .arg(KILL_TARGET)
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut ready = [0; 6];
            target
                .stdout
                .take()
                .unwrap()
                .read_exact(&mut ready)
                .unwrap();
            assert_eq!(&ready, b"ready\n");
            // A wake still pending from the work above would keep the
            // caller runnable in kill, not parked: a wait takes it.
            SysCpu::sched_yield();
            target.kill().unwrap();
            let _ = target.wait();
        }
        panic!("every kill returned before the caller was cancelled");
    })
}

/// A leaked reference keeps the victim listed even after it becomes a zombie.
fn test_cancelled_kill_releases_target() {
    let mut owner = std::process::Command::new(std::env::current_exe().unwrap())
        .arg(KILL_OWNER)
        .spawn()
        .unwrap();
    let pid = u64::from(owner.id());
    assert!(owner.wait().unwrap().success());
    drop(owner);
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut children = [ProcessInfoV1::default(); 1];
    while ProcessInfoV1::list_children(pid, &mut children).unwrap() != 0 {
        assert!(
            Instant::now() < deadline,
            "kill retained process {}",
            children[0].pid
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    println!("raw_spawn::test_cancelled_kill_releases_target PASS");
}

pub fn run_all_tests() {
    test_requester_refused();
    test_creation_error_codes();
    test_kill_unstarted_child();
    test_get_wakes_main_thread();
    test_kill_racing_a_wake();
    test_kill_racing_put();
    test_kill_waits_past_unrelated_wakes();
    test_cancelled_kill_releases_target();
    test_double_wake();
    test_kill_racing_creation();
    test_unstarted_detached_child_dies_with_parent();
    println!("raw_spawn::run_all_tests PASS");
}
