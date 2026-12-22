/*
 * Spawn a subprocess (subcommand) and manage it via stdio.
 */

use std::time::Duration;

pub struct Subcommand {
    inst: std::process::Child,
    stdin: std::process::ChildStdin,
}

pub fn spawn() -> Subcommand {
    let mut inst = std::process::Command::new(std::env::args().next().unwrap())
        .arg("subcommand")
        .env("some_key", "some_val")
        .env("none_key", "")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        // The helper never exposes stderr to callers. Keep diagnostics visible
        // without an unread pipe or a drain thread that perturbs memory tests.
        .stderr(std::process::Stdio::inherit())
        .spawn()
        .unwrap();

    let stdin = inst.stdin.take().unwrap();
    Subcommand { inst, stdin }
}

impl Subcommand {
    pub fn std_child(&mut self) -> &mut std::process::Child {
        &mut self.inst
    }

    pub fn do_exit(&mut self, code: i32) {
        use std::io::Write;
        self.stdin
            .write_all(format!("exit {code}\n").as_bytes())
            .unwrap();
        self.stdin.flush().unwrap();
    }

    pub fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        self.inst.wait()
    }

    pub fn spin(&mut self, duration: std::time::Duration) {
        use std::io::Write;
        self.stdin
            .write_all(format!("spin {}\n", duration.as_micros()).as_bytes())
            .unwrap();
        self.stdin.flush().unwrap();
    }

    pub fn sparse_exit(&mut self) {
        use std::io::Write;
        self.stdin.write_all(b"sparse_exit\n").unwrap();
        self.stdin.flush().unwrap();
    }

    pub fn guard_touch(&mut self, case: u64) {
        use std::io::Write;
        self.stdin
            .write_all(format!("guard_touch {case}\n").as_bytes())
            .unwrap();
        self.stdin.flush().unwrap();
    }

    pub fn bad_wait_array(&mut self, case: usize) {
        use std::io::{BufRead, BufReader, Write};
        self.stdin
            .write_all(format!("bad_wait_array {case}\n").as_bytes())
            .unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        BufReader::new(self.inst.stdout.as_mut().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line.trim(), "bad_wait_array: armed");
    }

    pub fn exec_heap(&mut self) {
        use std::io::Write;
        self.stdin.write_all(b"exec_heap\n").unwrap();
        self.stdin.flush().unwrap();
    }

    pub fn exec_stack(&mut self) {
        use std::io::Write;
        self.stdin.write_all(b"exec_stack\n").unwrap();
        self.stdin.flush().unwrap();
    }

    pub fn gsbase_ac_fault(&mut self) {
        use std::io::Write;
        self.stdin.write_all(b"gsbase_ac_fault\n").unwrap();
        self.stdin.flush().unwrap();
    }

    pub fn fp_poison(&mut self, encoded_url: &str) {
        use std::io::Write;
        writeln!(self.stdin, "fp_poison {encoded_url}").unwrap();
        self.stdin.flush().unwrap();
    }

    pub fn user_fault(&mut self, kind: &str) {
        use std::io::{BufRead, BufReader, Write};
        writeln!(self.stdin, "user_fault {kind}").unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        BufReader::new(self.inst.stdout.as_mut().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line.trim(), "user_fault: armed");
    }

    pub fn reinit_vdso(&mut self) {
        use std::io::{BufRead, BufReader, Write};
        self.stdin.write_all(b"reinit_vdso\n").unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        BufReader::new(self.inst.stdout.as_mut().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line.trim(), "reinit_vdso: armed");
    }

    /// Returns once the child is reading its commands.
    pub fn wait_ready(&mut self) {
        use std::io::{BufRead, BufReader, Write};
        self.stdin.write_all(b"echo1 ready\n").unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        BufReader::new(self.inst.stdout.as_mut().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line.trim(), "echo1 ready");
    }

    /// Has the child make one call, then exit with status 0. One write: after
    /// a failed call the child would not be there for a second.
    pub fn call_and_exit(&mut self, call: &str) {
        use std::io::Write;
        self.stdin
            .write_all(format!("{call}\nexit 0\n").as_bytes())
            .unwrap();
        self.stdin.flush().unwrap();
    }

    pub fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        self.inst.try_wait()
    }

    pub fn kill(&mut self) {
        self.inst.kill().unwrap()
    }

    pub fn start_xor_service(&mut self) {
        use std::io::Write;
        self.stdin.write_all(b"xor_service\n").unwrap();
        self.stdin.flush().unwrap();
    }

    pub fn malformed_udp_fragment(&mut self, kind: &str) {
        use std::io::{BufRead, BufReader, Write};

        self.stdin
            .write_all(format!("malformed_udp_fragment {kind}\n").as_bytes())
            .unwrap();
        self.stdin.flush().unwrap();

        let mut line = String::new();
        let stdout = self.inst.stdout.as_mut().unwrap();
        BufReader::new(stdout).read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "malformed_udp_fragment: armed");
    }
}

pub fn run_child(args: Vec<String>) -> ! {
    if args.len() != 2 || args[1] != "subcommand" {
        panic!("bad args: {args:?}")
    }

    assert_eq!(std::env::var("some_key").unwrap(), "some_val");
    assert_eq!(std::env::var("none_key").unwrap(), "");
    assert!(std::env::var("bad_key").is_err());

    loop {
        let mut cmd = String::new();
        std::io::stdin().read_line(&mut cmd).unwrap();
        do_command(cmd);
    }
}

fn do_command(cmd: String) {
    let words: Vec<&str> = cmd
        .split_ascii_whitespace()
        .filter(|s| !s.trim().is_empty())
        .collect();

    if words.is_empty() {
        return;
    }

    match words[0] {
        "echo1" => {
            println!("{}", cmd.trim());
        }
        "echo2" => {
            eprintln!("{}", cmd.trim());
        }
        "write_until_closed" => {
            for _ in 0..1024 {
                if moto_rt::fs::write(moto_rt::FD_STDOUT, &[0; 4096]).is_err() {
                    std::process::exit(0);
                }
            }
            std::process::exit(3);
        }
        "sparse_exit" => {
            assert_eq!(1, words.len());
            crate::sparse::run_exit_child()
        }
        "guard_touch" => {
            assert_eq!(2, words.len());
            crate::sparse::run_guard_touch_child(words[1].parse().unwrap())
        }
        "bad_wait_array" => {
            assert_eq!(2, words.len());
            crate::checked_copy_in::bad_wait_array_child(words[1].parse().unwrap())
        }
        // W^X: executing from R+W memory must get this process killed; if
        // it survives, exit(0) so the parent's !success() assert fires.
        "exec_heap" => {
            let addr =
                moto_sys::SysMem::alloc(moto_sys::sys_mem::PAGE_SIZE_SMALL, 1).unwrap() as usize;
            unsafe {
                (addr as *mut u8).write_volatile(0xc3); // ret
                let f: extern "C" fn() = core::mem::transmute(addr);
                f();
            }
            println!("exec_heap: still alive (NX not enforced)");
            std::process::exit(0);
        }
        "exec_stack" => {
            let code = [0xc3_u8]; // ret
            unsafe {
                let f: extern "C" fn() = core::mem::transmute(std::hint::black_box(code.as_ptr()));
                f();
            }
            println!("exec_stack: still alive (NX not enforced)");
            std::process::exit(0);
        }
        // A new process starts with GS_BASE 0, whatever its parent's is, and a
        // fatal #UD under wrgsbase + RFLAGS.AC=1 must get it killed; if either
        // fails, exit(0) so the parent's !success() assert fires.
        "gsbase_ac_fault" => {
            use core::arch::asm;
            use moto_sys::{SysHandle, SysMem, sys_mem::PAGE_SIZE_SMALL};

            let mut gs: u64;
            unsafe {
                asm!("rdgsbase {}", out(reg) gs, options(nomem, nostack, preserves_flags));
            }
            if gs != 0 {
                eprintln!("gsbase_ac_fault: GS_BASE is 0x{gs:x} in a new process");
                std::process::exit(0);
            }

            let fake_gs = SysMem::alloc(PAGE_SIZE_SMALL, 1).unwrap();
            unsafe {
                core::slice::from_raw_parts_mut(fake_gs as *mut u64, 512)
                    .fill(0xdead_beef_dead_beef);
                let lazy = SysMem::map(
                    SysHandle::SELF,
                    SysMem::F_READABLE | SysMem::F_WRITABLE | SysMem::F_LAZY,
                    u64::MAX,
                    u64::MAX,
                    PAGE_SIZE_SMALL,
                    1,
                )
                .unwrap();
                asm!(
                    "wrgsbase {fake_gs}",
                    "pushfq",
                    "bts qword ptr [rsp], 18",
                    "popfq",
                    "int 3",
                    "mov qword ptr [{lazy}], 1",
                    "ud2",
                    fake_gs = in(reg) fake_gs,
                    lazy = in(reg) lazy,
                );
            }
            std::process::exit(0);
        }
        "fp_poison" => {
            assert_eq!(2, words.len());
            crate::fp_regs::run_child(words[1])
        }
        "user_fault" => {
            use core::arch::asm;
            use moto_sys::{SysCpu, SysHandle, SysMem, sys_mem::PAGE_SIZE_SMALL};
            use std::io::Write;

            assert_eq!(2, words.len());
            let arm = || {
                println!("user_fault: armed");
                std::io::stdout().flush().unwrap();
            };
            match words[1] {
                "ss" => unsafe {
                    arm();
                    asm!(
                        "mov rcx, rsp",
                        "mov rsp, {bad}",
                        "mov rax, [rsp]",
                        "mov rsp, rcx",
                        bad = in(reg) 0x8000_0000_0000_0008_u64,
                        out("rcx") _,
                        out("rax") _,
                    );
                },
                "de" => unsafe {
                    arm();
                    asm!(
                        "xor edx, edx",
                        "div rcx",
                        inout("rax") 1_u64 => _,
                        in("rcx") 0_u64,
                        out("rdx") _,
                    );
                },
                "db" => unsafe {
                    arm();
                    asm!(".byte 0xf1", options(nomem, nostack));
                },
                "bad_syscall_rip" => {
                    assert_eq!(
                        SysMem::map2(
                            SysHandle::SELF,
                            SysMem::F_SHARE_SELF | SysMem::F_READABLE | SysMem::F_EXECUTABLE,
                            u64::MAX,
                            moto_sys::USERSPACE_REGION_END,
                            PAGE_SIZE_SMALL,
                            1,
                        ),
                        Err(moto_rt::E_INVALID_ARGUMENT),
                    );
                    std::thread::spawn(move || {
                        let page_vaddr = moto_sys::USERSPACE_REGION_END - PAGE_SIZE_SMALL;
                        let (executable, writable) = SysMem::map2(
                            SysHandle::SELF,
                            SysMem::F_SHARE_SELF | SysMem::F_READABLE | SysMem::F_EXECUTABLE,
                            u64::MAX,
                            page_vaddr,
                            PAGE_SIZE_SMALL,
                            1,
                        )
                        .unwrap();
                        assert_eq!(executable, page_vaddr);
                        let nr_exit = ((moto_sys::syscalls::SYS_CPU as u64) << 56)
                            | ((SysCpu::OP_EXIT_PROCESS as u64) << 48);
                        unsafe {
                            (writable as *mut u8)
                                .add(PAGE_SIZE_SMALL as usize - 2)
                                .write_volatile(0x0f);
                            (writable as *mut u8)
                                .add(PAGE_SIZE_SMALL as usize - 1)
                                .write_volatile(0x05);
                            SysMem::free(writable).unwrap();
                            arm();
                            asm!(
                                "jmp r12",
                                in("r12") executable + PAGE_SIZE_SMALL - 2,
                                in("rax") nr_exit,
                                in("rdi") 0_u64,
                                in("rsi") 0_u64,
                                in("rdx") 0_u64,
                                in("r10") 0_u64,
                                in("r8") 0_u64,
                                in("r9") 0_u64,
                                options(noreturn),
                            );
                        }
                    });
                    loop {
                        std::thread::park();
                    }
                }
                "utcb_guard" => {
                    arm();
                    unsafe {
                        (&raw mut (*moto_sys::UserThreadControlBlock::raw_ptr()).guard)
                            .write_volatile(0);
                    }
                    SysCpu::exit_process(0);
                }
                "vdso_vtable_write" => {
                    arm();
                    unsafe {
                        (moto_rt::RT_VDSO_VTABLE_VADDR as *mut u64).write_volatile(0);
                    }
                    SysCpu::exit_process(0);
                }
                other => panic!("unknown user_fault kind: {other}"),
            }
            std::process::exit(0);
        }
        "reinit_vdso" => {
            use std::io::Write;
            println!("reinit_vdso: armed");
            std::io::stdout().flush().unwrap();
            let _ = moto_rt::fs::close(moto_rt::FD_STDIN);
            let _ = moto_rt::fs::close(moto_rt::FD_STDOUT);
            let _ = moto_rt::fs::close(moto_rt::FD_STDERR);
            unsafe { moto_rt::init() };
            moto_sys::SysCpu::exit_process(0);
        }
        "stat_cwd" => {
            std::fs::metadata(".").unwrap();
        }
        "bind_udp" => {
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        }
        // A name from the image's hosts file: the resolver answers it itself.
        "dns_lookup" => {
            use std::net::ToSocketAddrs;
            ("motor-dns-test", 0).to_socket_addrs().unwrap();
        }
        "spin" => {
            assert_eq!(2, words.len());
            let ms = words[1].parse::<u128>().unwrap();
            let start = std::time::Instant::now();
            while start.elapsed().as_micros() < ms {
                core::hint::spin_loop();
            }
        }
        "exit" => {
            assert_eq!(2, words.len());
            let code = words[1].parse::<i32>().unwrap();

            let mut bytes = [0];
            moto_rt::fill_random_bytes(&mut bytes);

            if bytes[0] & 1 == 1 {
                std::process::exit(code)
            } else {
                // There was a bug when calling exit_process() from a non-main thread misbehaved.
                // A flood child asked to exit at the memory floor may have its
                // thread refused (OutOfMemory); that is not the bug this path
                // guards against, so exit directly then.
                let exiter = std::thread::Builder::new()
                    .spawn(move || moto_sys::SysCpu::exit_process(code as u64));
                match exiter {
                    Ok(handle) => {
                        let _ = handle.join();
                        loop {
                            core::hint::spin_loop();
                        }
                    }
                    Err(_) => std::process::exit(code),
                }
            }
        }
        // Poll this process's *own* stdio, which rt.vdso used to offer only
        // for a child's. The parent gates each half on the lines printed
        // here, so stdin is provably empty while the idle half runs.
        "poll_self_stdio" => {
            const STDIN_TOKEN: u64 = 71;
            const STDOUT_TOKEN: u64 = 72;
            const READABLE: u64 = moto_rt::poll::POLL_READABLE;
            const WRITABLE: u64 = moto_rt::poll::POLL_WRITABLE;

            let registry = moto_rt::poll::new().unwrap();
            let mut events = [moto_rt::poll::Event::default(); 2];
            let wait = |events: &mut [moto_rt::poll::Event; 2], timeout: Duration| {
                moto_rt::poll::wait(
                    registry,
                    events as *mut _,
                    2,
                    Some(moto_rt::time::Instant::now() + timeout),
                )
                .unwrap()
            };

            // An empty stdout has room, and says so without an edge to wait for.
            moto_rt::poll::add(registry, moto_rt::FD_STDOUT, STDOUT_TOKEN, WRITABLE).unwrap();
            assert_eq!(1, wait(&mut events, Duration::from_secs(5)));
            assert_eq!(events[0].token, STDOUT_TOKEN);
            assert_eq!(events[0].events, WRITABLE);
            moto_rt::poll::del(registry, moto_rt::FD_STDOUT).unwrap();

            // Nothing typed: no event, and a non-blocking read agrees.
            moto_rt::poll::add(registry, moto_rt::FD_STDIN, STDIN_TOKEN, READABLE).unwrap();
            assert_eq!(0, wait(&mut events, Duration::from_millis(20)));
            moto_rt::net::set_nonblocking(moto_rt::FD_STDIN, true).unwrap();
            let mut probe = [0_u8; 4];
            assert_eq!(
                moto_rt::Error::NotReady,
                moto_rt::fs::read(moto_rt::FD_STDIN, &mut probe)
                    .err()
                    .unwrap()
            );
            moto_rt::net::set_nonblocking(moto_rt::FD_STDIN, false).unwrap();
            println!("poll_self_stdio: idle");

            // The parent's next command is what wakes this; the read loop
            // above then consumes it as usual.
            assert_eq!(1, wait(&mut events, Duration::from_secs(5)));
            assert_eq!(events[0].token, STDIN_TOKEN);
            assert_eq!(events[0].events, READABLE);
            moto_rt::fs::close(registry).unwrap();
            println!("poll_self_stdio: readable");
        }
        // Alternate polling this process's own stdin with reading it: the
        // poll registration leaves a readiness task waiting on the very
        // handle the blocking read then waits on, so every round has two
        // threads of this process on one handle.
        "poll_stress" => {
            const STDIN_TOKEN: u64 = 73;
            assert_eq!(2, words.len());
            let rounds = words[1].parse::<usize>().unwrap();

            let registry = moto_rt::poll::new().unwrap();
            let mut events = [moto_rt::poll::Event::default(); 1];
            moto_rt::poll::add(
                registry,
                moto_rt::FD_STDIN,
                STDIN_TOKEN,
                moto_rt::poll::POLL_READABLE,
            )
            .unwrap();

            // The line read above was buffered by std; say so before the
            // parent sends anything else, or the first round's bytes are
            // taken by that buffer and never reach the pipe.
            println!("poll_stress: ready");

            // Reads coalesce, so this counts bytes rather than rounds.
            let total = rounds * 8;
            let mut echoed = 0_usize;
            let mut buf = [0_u8; 32];
            while echoed < total {
                let woke = moto_rt::poll::wait(
                    registry,
                    (&mut events) as *mut _,
                    1,
                    Some(moto_rt::time::Instant::now() + Duration::from_secs(10)),
                )
                .unwrap();
                assert_eq!(
                    1, woke,
                    "poll_stress: no readable event at {echoed}/{total}"
                );

                let sz = moto_rt::fs::read(moto_rt::FD_STDIN, &mut buf).unwrap();
                assert!(sz > 0);
                let mut written = 0;
                while written < sz {
                    written += moto_rt::fs::write(moto_rt::FD_STDOUT, &buf[written..sz]).unwrap();
                }
                echoed += sz;
            }

            moto_rt::fs::close(registry).unwrap();
            println!("poll_stress: done");
        }
        // Blocking reads of this process's own stdin *after* a poll of it,
        // which is what the shape of `poll_self_stdio` leaves behind: the
        // registry is gone but rt.vdso's readiness task still waits on the
        // handle the reads wait on.
        "read_stress" => {
            const STDIN_TOKEN: u64 = 74;
            assert_eq!(2, words.len());
            let rounds = words[1].parse::<usize>().unwrap();

            let registry = moto_rt::poll::new().unwrap();
            moto_rt::poll::add(
                registry,
                moto_rt::FD_STDIN,
                STDIN_TOKEN,
                moto_rt::poll::POLL_READABLE,
            )
            .unwrap();
            moto_rt::fs::close(registry).unwrap();
            println!("read_stress: ready");

            let total = rounds * 8;
            let mut echoed = 0_usize;
            let mut buf = [0_u8; 32];
            while echoed < total {
                let sz = moto_rt::fs::read(moto_rt::FD_STDIN, &mut buf).unwrap();
                assert!(sz > 0);
                let mut written = 0;
                while written < sz {
                    written += moto_rt::fs::write(moto_rt::FD_STDOUT, &buf[written..sz]).unwrap();
                }
                echoed += sz;
            }

            println!("read_stress: done");
        }
        // Write as fast as the pipe takes it, for a parent that is polling
        // this stdout rather than reading it.
        "spew" => {
            assert_eq!(2, words.len());
            let rounds = words[1].parse::<usize>().unwrap();
            for round in 0..rounds {
                let chunk = format!("{round:07}.");
                let mut written = 0;
                while written < chunk.len() {
                    written += moto_rt::fs::write(moto_rt::FD_STDOUT, &chunk.as_bytes()[written..])
                        .unwrap();
                }
                if round % 3 == 0 {
                    moto_sys::SysCpu::sched_yield();
                }
            }
        }
        "xor_service" => crate::xor_server::start(),
        "malformed_udp_fragment" => {
            assert_eq!(2, words.len());
            crate::udp::run_malformed_fragment_child(words[1]);
        }
        _ => panic!("unknown command: {words:?}"),
    }
}
