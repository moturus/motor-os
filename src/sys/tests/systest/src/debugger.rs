use moto_sys::stats::{ThreadDataV1, ThreadStatus};
use moto_sys::syscalls::{SYS_RAY, do_syscall};
use moto_sys::{SysCpu, SysHandle, SysMem, SysObj, SysRay};
use std::io::{BufRead, BufReader, Write};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

const CHILD: &str = "debugger-kill-child";

pub fn is_child(args: &[String]) -> bool {
    args.len() >= 3 && args[1] == CHILD
}

fn mem_pattern(i: usize) -> u8 {
    let x = (i as u32)
        .wrapping_mul(37)
        .wrapping_add(((i >> 8) as u32).wrapping_mul(13))
        .wrapping_add(((i >> 12) as u32).wrapping_mul(97))
        .wrapping_add(11);
    (x ^ (x >> 8)) as u8
}

pub fn run_child(args: &[String]) -> ! {
    let mode = args[2].as_str();
    match mode {
        "spin-counter" => {
            use core::sync::atomic::{AtomicU64, Ordering};
            let total = (2 * moto_sys::sys_mem::PAGE_SIZE_SMALL) as usize;
            let base = SysMem::alloc(moto_sys::sys_mem::PAGE_SIZE_SMALL, 2).unwrap();
            unsafe {
                let slice = core::slice::from_raw_parts_mut(base as *mut u8, total);
                for (i, b) in slice.iter_mut().enumerate().skip(8) {
                    *b = mem_pattern(i);
                }
            }
            let main_tid = moto_sys::UserThreadControlBlock::this_thread_tid();
            std::thread::spawn(|| {
                let _ = std::io::stdin().read_line(&mut String::new());
                std::process::exit(0);
            });
            println!("{main_tid} {base}");
            std::io::stdout().flush().unwrap();
            let counter = unsafe { &*(base as *const AtomicU64) };
            loop {
                counter.fetch_add(1, Ordering::Relaxed);
                SysCpu::sched_yield();
            }
        }
        "pause-and-exit" => {
            let target_pid: u64 = args[3].parse().unwrap();
            let target_tid: u64 = args[4].parse().unwrap();
            let debug = SysRay::dbg_attach(target_pid).unwrap();
            SysRay::dbg_pause_process(debug).unwrap();
            wait_for(debug, target_tid, |d| d.paused_debuggee != 0);
            // Exit intentionally without dbg_detach or SysObj::put.
            std::process::exit(0);
        }
        "spawn-churn" => {
            use core::sync::atomic::{AtomicBool, Ordering};
            println!("ready");
            std::io::stdout().flush().unwrap();
            let mut go = String::new();
            std::io::stdin().read_line(&mut go).unwrap();
            assert_eq!(go.trim(), "go");

            let stop = Arc::new(AtomicBool::new(false));
            let stop_w = stop.clone();
            let watcher = std::thread::spawn(move || {
                let _ = std::io::stdin().read_line(&mut String::new());
                stop_w.store(true, Ordering::Release);
            });
            while !stop.load(Ordering::Acquire) {
                assert_eq!(std::thread::spawn(|| 7_u64).join().unwrap(), 7);
            }
            watcher.join().unwrap();
            std::process::exit(0);
        }
        _ => {}
    }
    SysMem::alloc(moto_sys::sys_mem::PAGE_SIZE_SMALL, 2048).unwrap();
    moto_sys::set_current_thread_name(mode).unwrap();
    loop {
        match mode {
            "spin" => core::hint::spin_loop(),
            "wait" => SysCpu::wait(&mut [], SysHandle::NONE, SysHandle::NONE, None).unwrap(),
            "syscall" => SysCpu::sched_yield(),
            _ => unreachable!(),
        }
    }
}

fn wait_for(debug: SysHandle, tid: u64, ready: impl Fn(&ThreadDataV1) -> bool) -> ThreadDataV1 {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let data = SysRay::dbg_get_thread_data_v1(debug, tid).unwrap();
        if ready(&data) {
            return data;
        }
        assert!(
            Instant::now() < deadline,
            "debuggee did not reach the required state"
        );
        SysCpu::sched_yield();
    }
}

/// Both fully paused threads and a pause racing a kill must release memory
/// without a debugger resume, even while process and debugger handles survive.
pub fn test_kill_paused() {
    if moto_sys::caps::ProcessRole::from_caps(moto_sys::ProcessStaticPage::get().capabilities)
        == moto_sys::caps::ProcessRole::None
    {
        println!("SKIP debugger::test_kill_paused: requires Interactive or System");
        return;
    }
    for mode in ["spin", "wait", "syscall"] {
        for settled in [true, false] {
            for round in 0..4 {
                let child = moto_rt::process::spawn(moto_rt::process::SpawnArgs {
                    program: std::env::current_exe()
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .to_owned(),
                    args: vec![CHILD.to_owned(), mode.to_owned()],
                    env: std::env::vars().collect(),
                    cwd: None,
                    stdin: moto_rt::process::STDIO_NULL,
                    stdout: moto_rt::process::STDIO_NULL,
                    stderr: moto_rt::process::STDIO_NULL,
                })
                .unwrap();
                let handle = SysHandle::from_u64(child.handle);
                let debug = SysRay::dbg_attach(child.pid as u64).unwrap();
                let main = SysObj::get(handle, 0, "main_thread").unwrap();
                let mut tids = [0; 1];
                assert_eq!(SysRay::dbg_list_threads(debug, 0, &mut tids), Ok(1));
                let tid = tids[0];
                wait_for(debug, tid, |data| {
                    data.thread_name() == mode
                        && (mode != "wait" || matches!(data.status, ThreadStatus::LiveInWait))
                });
                assert!(crate::kernel_metric("pages_user", child.pid as u64) >= 2048);

                SysRay::dbg_pause_process(debug).unwrap();
                if mode == "wait" {
                    // Leave the wait after the process pause: its syscall exit
                    // must pause in the kernel rather than returning to userspace.
                    SysCpu::wake(main).unwrap();
                }
                if settled {
                    let data = wait_for(debug, tid, |data| data.paused_debuggee != 0);
                    if mode == "spin" {
                        assert!(matches!(data.status, ThreadStatus::LivePreempted));
                    } else if mode == "wait" {
                        assert!(matches!(data.status, ThreadStatus::LiveRunning));
                    }
                    if round == 0 {
                        SysRay::dbg_resume_process(debug).unwrap();
                        SysRay::dbg_resume_thread(debug, tid).unwrap();
                        wait_for(debug, tid, |data| {
                            data.paused_debuggee == 0
                                && (mode != "wait"
                                    || matches!(data.status, ThreadStatus::LiveInWait))
                        });
                        SysRay::dbg_pause_process(debug).unwrap();
                        if mode == "wait" {
                            SysCpu::wake(main).unwrap();
                        }
                        wait_for(debug, tid, |data| data.paused_debuggee != 0);
                    }
                }
                if round % 2 == 0 {
                    SysCpu::kill(handle).unwrap();
                } else {
                    SysCpu::kill_pid(child.pid as u64).unwrap();
                }
                crate::raw_spawn::wait_exit(handle, "kill paused debuggee");
                assert_eq!(SysRay::process_status(handle), Ok(Some(u64::MAX)));
                assert_eq!(crate::kernel_metric("active_threads", child.pid as u64), 0);
                assert_eq!(crate::kernel_metric("pages_user", child.pid as u64), 0);
                SysRay::dbg_detach(debug).unwrap();
                SysObj::put(main).unwrap();
                moto_rt::alloc::release_handle(child.handle).unwrap();
            }
        }
    }
    println!("debugger::test_kill_paused PASS");
}

fn raw_dbg_get_mem(dbg_handle: SysHandle, start_addr: u64, buf_addr: u64, buf_len: u64) -> u16 {
    let nr = ((SYS_RAY as u64) << 56)
        | ((SysRay::OP_DBG as u64) << 48)
        | ((SysRay::F_DBG_GET_MEM as u64) << 16)
        | 1;
    do_syscall(nr, dbg_handle.as_u64(), start_addr, buf_addr, buf_len, 0, 0).error_code()
}

pub fn test_session_safety() {
    if moto_sys::caps::ProcessRole::from_caps(moto_sys::ProcessStaticPage::get().capabilities)
        == moto_sys::caps::ProcessRole::None
    {
        println!("SKIP debugger::test_session_safety: requires Interactive or System");
        return;
    }

    let exe = std::env::current_exe().unwrap();
    let spawned = moto_rt::process::spawn(moto_rt::process::SpawnArgs {
        program: exe.to_str().unwrap().to_owned(),
        args: vec![CHILD.into(), "spin-counter".into()],
        env: std::env::vars().collect(),
        cwd: None,
        stdin: moto_rt::process::STDIO_MAKE_PIPE,
        stdout: moto_rt::process::STDIO_MAKE_PIPE,
        stderr: moto_rt::process::STDIO_INHERIT,
    })
    .unwrap();
    let target_handle = SysHandle::from_u64(spawned.handle);
    let target_pid = spawned.pid as u64;
    let mut line_buf = Vec::new();
    let mut one = [0_u8; 1];
    while moto_rt::fs::read(spawned.stdout, &mut one) == Ok(1) && one[0] != b'\n' {
        line_buf.push(one[0]);
    }
    let mut parts = core::str::from_utf8(&line_buf)
        .unwrap()
        .split_ascii_whitespace();
    let main_tid: u64 = parts.next().unwrap().parse().unwrap();
    let base: u64 = parts.next().unwrap().parse().unwrap();

    // 1. Cross-page dbg_get_mem, overlapping shared mapping, and guarded cap check.
    let debug = SysRay::dbg_attach(target_pid).unwrap();
    let mut out = [0_u8; SysRay::MAX_DBG_MEM_LEN];
    assert_eq!(
        SysRay::dbg_get_mem(debug, base + 3500, &mut out),
        Ok(out.len())
    );
    for (i, &b) in out.iter().enumerate() {
        assert_eq!(b, mem_pattern(i + 3500), "mismatch at byte {i}");
    }
    assert_eq!(SysRay::dbg_get_mem(debug, base, &mut []), Ok(0));

    let rw = SysMem::F_READABLE | SysMem::F_WRITABLE;
    let page_sz = moto_sys::sys_mem::PAGE_SIZE_SMALL;
    let (remote_shared, local_shared) = SysMem::map2(
        target_handle,
        rw | SysMem::F_SHARE_SELF,
        u64::MAX,
        u64::MAX,
        page_sz,
        2,
    )
    .unwrap();
    unsafe {
        let shared =
            core::slice::from_raw_parts_mut(local_shared as *mut u8, (2 * page_sz) as usize);
        for (i, b) in shared.iter_mut().enumerate() {
            *b = mem_pattern(i + 500);
        }
        assert_eq!(
            SysRay::dbg_get_mem(
                debug,
                remote_shared,
                &mut shared[128..128 + SysRay::MAX_DBG_MEM_LEN]
            ),
            Ok(SysRay::MAX_DBG_MEM_LEN)
        );
        for i in 0..SysRay::MAX_DBG_MEM_LEN {
            assert_eq!(shared[128 + i], mem_pattern(i + 500));
        }
    }
    SysMem::free(local_shared).unwrap();

    let guarded_seg = SysMem::map(
        SysHandle::SELF,
        rw | SysMem::F_GUARDED,
        u64::MAX,
        u64::MAX,
        page_sz,
        1,
    )
    .unwrap();
    let guarded_dst = guarded_seg + page_sz;
    unsafe { core::ptr::write_bytes(guarded_dst as *mut u8, 0xa5, page_sz as usize) };
    for bad_len in [SysRay::MAX_DBG_MEM_LEN as u64 + 1, 1_u64 << 40, u64::MAX] {
        assert_eq!(
            raw_dbg_get_mem(debug, base, guarded_dst, bad_len),
            moto_rt::E_INVALID_ARGUMENT
        );
    }
    unsafe {
        assert!(
            core::slice::from_raw_parts(guarded_dst as *const u8, page_sz as usize)
                .iter()
                .all(|&b| b == 0xa5)
        );
    }
    SysMem::unmap(SysHandle::SELF, 0, u64::MAX, guarded_seg).unwrap();
    SysRay::dbg_detach(debug).unwrap();

    // 2. Auto-resume on put/exit, SysObj::dup semantics, and concurrent handoff.
    let read_counter = |dbg: SysHandle| -> u64 {
        let mut bytes = [0_u8; 8];
        assert_eq!(SysRay::dbg_get_mem(dbg, base, &mut bytes), Ok(8));
        u64::from_ne_bytes(bytes)
    };
    let assert_resumed = || {
        let probe = SysRay::dbg_attach(target_pid).unwrap();
        assert_eq!(
            SysRay::dbg_get_thread_data_v1(probe, main_tid)
                .unwrap()
                .paused_debuggee,
            0
        );
        let c0 = read_counter(probe);
        let deadline = Instant::now() + Duration::from_secs(10);
        while read_counter(probe) == c0 {
            assert!(Instant::now() < deadline, "target counter did not advance");
            SysCpu::sched_yield();
        }
        SysRay::dbg_detach(probe).unwrap();
    };

    let dbg1 = SysRay::dbg_attach(target_pid).unwrap();
    SysRay::dbg_pause_process(dbg1).unwrap();
    wait_for(dbg1, main_tid, |d| d.paused_debuggee != 0);
    SysObj::put(dbg1).unwrap();
    assert_resumed();

    assert!(
        std::process::Command::new(&exe)
            .args([
                CHILD,
                "pause-and-exit",
                &target_pid.to_string(),
                &main_tid.to_string()
            ])
            .status()
            .unwrap()
            .success()
    );
    assert_resumed();

    // Closing one duplicate handle keeps the session paused on the survivor;
    // detaching invalidates remaining duplicates and cannot clobber a new session.
    let d1 = SysRay::dbg_attach(target_pid).unwrap();
    let d2 = SysObj::dup(d1).unwrap();
    let d3 = SysObj::dup(d1).unwrap();
    SysRay::dbg_pause_process(d1).unwrap();
    wait_for(d1, main_tid, |d| d.paused_debuggee != 0);
    SysObj::put(d1).unwrap();
    assert_eq!(
        SysRay::dbg_attach(target_pid),
        Err(moto_rt::E_ALREADY_IN_USE)
    );
    assert_ne!(
        SysRay::dbg_get_thread_data_v1(d2, main_tid)
            .unwrap()
            .paused_debuggee,
        0
    );
    SysRay::dbg_detach(d2).unwrap();
    assert_eq!(SysRay::dbg_pause_process(d3), Err(moto_rt::E_BAD_HANDLE));
    assert_eq!(SysRay::dbg_detach(d3), Err(moto_rt::E_BAD_HANDLE));

    let s2 = SysRay::dbg_attach(target_pid).unwrap();
    SysRay::dbg_pause_process(s2).unwrap();
    wait_for(s2, main_tid, |d| d.paused_debuggee != 0);
    SysObj::put(d3).unwrap();
    assert_ne!(
        SysRay::dbg_get_thread_data_v1(s2, main_tid)
            .unwrap()
            .paused_debuggee,
        0
    );
    SysRay::dbg_detach(s2).unwrap();
    assert_resumed();

    // Concurrent detach/put races and session handoff to a replacement debugger.
    for round in 0..16 {
        let old_dbg = SysRay::dbg_attach(target_pid).unwrap();
        SysRay::dbg_pause_process(old_dbg).unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let b2 = barrier.clone();
        let worker = std::thread::spawn(move || {
            b2.wait();
            if round % 2 == 0 {
                SysRay::dbg_detach(old_dbg)
            } else {
                SysObj::put(old_dbg)
            }
        });
        barrier.wait();
        if round < 8 {
            let r1 = SysRay::dbg_detach(old_dbg);
            let r2 = worker.join().unwrap();
            assert!(
                (r1 == Ok(()) && r2 == Err(moto_rt::E_BAD_HANDLE))
                    || (r2 == Ok(()) && r1 == Err(moto_rt::E_BAD_HANDLE))
            );
        } else {
            let deadline = Instant::now() + Duration::from_secs(10);
            let new_dbg = loop {
                match SysRay::dbg_attach(target_pid) {
                    Ok(h) => break h,
                    Err(moto_rt::E_ALREADY_IN_USE) => {
                        assert!(Instant::now() < deadline, "reattach timed out");
                        core::hint::spin_loop();
                    }
                    Err(err) => panic!("unexpected dbg_attach error: {err}"),
                }
            };
            SysRay::dbg_pause_process(new_dbg).unwrap();
            worker.join().unwrap().unwrap();
            wait_for(new_dbg, main_tid, |d| d.paused_debuggee != 0);
            SysRay::dbg_resume_process(new_dbg).unwrap();
            SysRay::dbg_detach(new_dbg).unwrap();
        }
    }
    assert_resumed();
    moto_rt::fs::close(spawned.stdin).unwrap();
    moto_rt::fs::close(spawned.stdout).unwrap();
    crate::raw_spawn::wait_exit(target_handle, "spin-counter exit");
    moto_rt::alloc::release_handle(spawned.handle).unwrap();

    // 3. Pause/detach racing concurrent thread spawns.
    let mut churn = std::process::Command::new(&exe)
        .args([CHILD, "spawn-churn"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut ready = String::new();
    BufReader::new(churn.stdout.as_mut().unwrap())
        .read_line(&mut ready)
        .unwrap();
    assert_eq!(ready.trim(), "ready");
    churn.stdin.as_mut().unwrap().write_all(b"go\n").unwrap();
    let churn_pid = u64::from(churn.id());
    for _ in 0..8 {
        let dbg = SysRay::dbg_attach(churn_pid).unwrap();
        SysRay::dbg_pause_process(dbg).unwrap();
        SysCpu::sched_yield();
        SysRay::dbg_detach(dbg).unwrap();
        SysCpu::sched_yield();
    }
    drop(churn.stdin.take());
    let churn_deadline = Instant::now() + Duration::from_secs(10);
    while churn.try_wait().unwrap().is_none() {
        assert!(
            Instant::now() < churn_deadline,
            "spawn-churn exit timed out"
        );
        SysCpu::sched_yield();
    }
    assert!(churn.wait().unwrap().success());

    println!("debugger::test_session_safety PASS");
}

/// SELF uses the same kernel snapshot path as an attached debugger, even
/// when the caller has no permission to attach to another process.
pub fn test_thread_name_snapshot() {
    use moto_sys::UserThreadControlBlock;
    use std::sync::atomic::{AtomicU64, Ordering};

    const NAME: &str = "mötör-utcb-thread-name";
    const LEN: u8 = NAME.len() as u8;
    const CASES: &[(&[u8], u8, &str)] = &[
        (NAME.as_bytes(), LEN, NAME),
        (&[0xff; NAME.len()], LEN, ""),
        (&[], u8::MAX, ""),
        (&[0xc3], 1, ""),
        (&[], 0, ""),
    ];
    const BATCHES: usize = 20;

    fn publish(bytes: &[u8], len: u8) {
        assert!(bytes.len() <= moto_sys::MAX_THREAD_NAME_LEN);
        let utcb = UserThreadControlBlock::raw_ptr();
        // SAFETY: Only the owner writes its name. Keep intermediate writes
        // observable by the kernel, including deliberately malformed lengths,
        // without forming a reference to the live UTCB.
        unsafe {
            let dst = (&raw mut (*utcb).name_bytes).cast::<u8>();
            for (i, &byte) in bytes.iter().enumerate() {
                dst.add(i).write_volatile(byte);
            }
            (&raw mut (*utcb).name_len).write_volatile(len);
        }
    }

    let tid = AtomicU64::new(0);
    let phase = Barrier::new(2);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            tid.store(UserThreadControlBlock::this_thread_tid(), Ordering::Release);
            for &(bytes, len, _) in CASES {
                publish(bytes, len);
                phase.wait();
                phase.wait(); // Hold this state until the reader checks it.
            }
            for _ in 0..BATCHES {
                phase.wait();
                for _ in 0..1000 {
                    for &(bytes, len, _) in CASES {
                        publish(bytes, len);
                    }
                }
                assert!(moto_sys::current_cpu() < moto_sys::num_cpus());
            }
            phase.wait(); // Stay alive through the last read.
        });

        let check = |expected: Option<&str>| {
            let tid = tid.load(Ordering::Acquire);
            let data = SysRay::dbg_get_thread_data_v1(SysHandle::SELF, tid).unwrap();
            assert_eq!(data.tid, tid);
            let name = data.thread_name();
            if let Some(expected) = expected {
                assert_eq!(name, expected);
            }
            assert!(name.chars().all(|c| c.is_ascii_graphic() || c == 'ö'));
            assert!(data.name_bytes[name.len()..].iter().all(|&b| b == 0));
        };
        for &(_, _, expected) in CASES {
            phase.wait();
            check(Some(expected));
            phase.wait();
        }
        // Require progress from both threads between batches, even on one CPU.
        for _ in 0..BATCHES {
            phase.wait();
            for _ in 0..100 {
                check(None);
            }
        }
        phase.wait();
    });
    println!("debugger::test_thread_name_snapshot PASS");
}
