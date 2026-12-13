use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};

use moto_sys::caps::{
    CAP_FS_WRITE, CAP_INTERACTIVE, CAP_LOG, CAP_NET, CAP_SPAWN, CAP_SYS, MOTOR_OS_CAPS_ENV_KEY,
    ProcessRole,
};
use moto_sys::stats::ProcessInfoV2;
use moto_sys::syscalls::{SYS_RAY, do_syscall};
use moto_sys::{KernelStaticPage, ProcessStaticPage, SysCpu, SysHandle, SysMem, SysRay};

fn raw_panic_notify() -> moto_rt::ErrorCode {
    let nr = (u64::from(SYS_RAY) << 56) | (u64::from(SysRay::OP_SYS_PANIC_NOTIFY) << 48);
    do_syscall(nr, 0, 0, 0, 0, 0, 0).error_code()
}

fn command(mode: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command.args(["process-permissions-child", mode]);
    command
}

fn idle_child() -> Child {
    command("idle").stdin(Stdio::piped()).spawn().unwrap()
}

fn assert_none_role() {
    assert_eq!(
        ProcessRole::None,
        ProcessRole::from_caps(ProcessStaticPage::get().capabilities)
    );
}

pub fn run_child(args: &[String]) {
    match args[2].as_str() {
        "idle" => {
            // Keeping stdin open keeps this target alive without timing sleeps.
            let mut line = String::new();
            std::io::stdin().read_line(&mut line).unwrap();
        }
        "branch" => {
            let mut grandchild = idle_child();
            // Child::wait closes stdin first, which would let the target exit
            // on its own before the kill arrives; keep it open instead.
            let _stdin = grandchild.stdin.take();
            println!("{}", grandchild.id());
            std::io::stdout().flush().unwrap();
            assert_eq!(Some(-1), grandchild.wait().unwrap().code());
        }
        "kill" => {
            assert_none_role();
            assert_eq!(
                SysMem::reclaim(SysHandle::KERNEL),
                Err(moto_rt::E_NOT_ALLOWED)
            );
            assert_eq!(
                SysMem::virt_to_phys(KernelStaticPage::VADDR),
                Err(moto_rt::E_NOT_ALLOWED)
            );
            assert_eq!(raw_panic_notify(), moto_rt::E_NOT_ALLOWED);
            // Self, parent, and sibling are all outside our descendant tree.
            for pid in std::iter::once(moto_sys::current_pid())
                .chain(args[3..].iter().map(|pid| pid.parse::<u64>().unwrap()))
            {
                assert_eq!(SysCpu::kill_pid(pid), Err(moto_rt::E_NOT_ALLOWED));
            }

            let mut child = idle_child();
            SysCpu::kill_pid(u64::from(child.id())).unwrap();
            assert_eq!(Some(-1), child.wait().unwrap().code());

            // A grandchild must be permitted too, not just a direct child.
            let mut branch = command("branch").stdout(Stdio::piped()).spawn().unwrap();
            let mut stdout = BufReader::new(branch.stdout.take().unwrap());
            let mut pid = String::new();
            assert_ne!(0, stdout.read_line(&mut pid).unwrap());
            SysCpu::kill_pid(pid.trim().parse().unwrap()).unwrap();
            assert_eq!(Some(0), branch.wait().unwrap().code());
        }
        "kill-interactive" => {
            let own = ProcessStaticPage::get().capabilities;
            assert_eq!(own, CAP_INTERACTIVE);
            assert_eq!(
                SysCpu::kill_pid(moto_sys::current_pid()),
                Err(moto_rt::E_NOT_ALLOWED)
            );
            let parent_pid: u64 = args[3].parse().unwrap();
            assert_eq!(SysCpu::kill_pid(parent_pid), Err(moto_rt::E_NOT_ALLOWED));
            let sibling_pid: u64 = args[4].parse().unwrap();
            SysCpu::kill_pid(sibling_pid).unwrap();
        }
        "debug" => {
            assert_none_role();
            let mut child = idle_child();
            // Even our own child is forbidden; invalid PIDs cannot bypass the
            // role check either. Parent and sibling PIDs come from the runner.
            for pid in [u64::from(child.id()), moto_sys::current_pid(), u64::MAX]
                .into_iter()
                .chain(args[3..].iter().map(|pid| pid.parse::<u64>().unwrap()))
            {
                assert_eq!(SysRay::dbg_attach(pid), Err(moto_rt::E_NOT_ALLOWED));
            }
            assert!(child.try_wait().unwrap().is_none());
            drop(child.stdin.take());
            assert_eq!(Some(0), child.wait().unwrap().code());
        }
        "debug-subset" => {
            let own = ProcessStaticPage::get().capabilities;
            assert_eq!(ProcessRole::Interactive, ProcessRole::from_caps(own));
            let allowed_pid: u64 = args[3].parse().unwrap();
            if allowed_pid != 0 {
                assert_eq!(own & CAP_LOG, 0);
                let session = SysRay::dbg_attach(allowed_pid).unwrap();
                SysRay::dbg_detach(session).unwrap();
            }
            for pid in args[4..].iter().map(|pid| pid.parse::<u64>().unwrap()) {
                assert_eq!(SysRay::dbg_attach(pid), Err(moto_rt::E_NOT_ALLOWED));
            }
        }
        mode => panic!("unknown process permissions child: {mode}"),
    }
}

pub fn test_pid_kill_permissions() {
    assert_eq!(
        SysCpu::kill_pid(moto_sys::current_pid()),
        Err(moto_rt::E_NOT_ALLOWED)
    );
    if !crate::has_interactive() {
        assert_eq!(
            SysMem::reclaim(SysHandle::KERNEL),
            Err(moto_rt::E_NOT_ALLOWED)
        );
        assert_eq!(raw_panic_notify(), moto_rt::E_NOT_ALLOWED);
        return;
    }
    let own = ProcessStaticPage::get().capabilities;
    assert_eq!(ProcessRole::Interactive, ProcessRole::from_caps(own));
    SysMem::reclaim(SysHandle::KERNEL).unwrap();
    assert_eq!(raw_panic_notify(), moto_rt::E_NOT_ALLOWED);
    // Interactive may not translate even a page of its own.
    assert_eq!(
        SysMem::virt_to_phys(&raw const own as u64),
        Err(moto_rt::E_NOT_ALLOWED)
    );

    let mut processes = [ProcessInfoV2::default(); 128];
    let count = ProcessInfoV2::list(0, &mut processes).unwrap();
    for (name, required) in [
        ("/system/services/strobe", true),
        ("/system/services/sys-tty", true),
        ("/system/services/russhd", true),
        ("/system/services/dns-resolver", false),
    ] {
        if let Some(svc) = processes[..count]
            .iter()
            .find(|p| p.active != 0 && p.debug_name().starts_with(name))
        {
            assert_eq!(
                SysCpu::kill_pid(svc.pid),
                Err(moto_rt::E_NOT_ALLOWED),
                "{name}"
            );
        } else {
            assert!(!required, "missing service {name}");
        }
    }

    let mut sibling = idle_child();
    for caps in [CAP_SPAWN, own & !(CAP_SYS | CAP_INTERACTIVE)] {
        let status = command("kill")
            .args([
                moto_sys::current_pid().to_string(),
                sibling.id().to_string(),
            ])
            .env(MOTOR_OS_CAPS_ENV_KEY, format!("0x{caps:x}"))
            .status()
            .unwrap();
        assert_eq!(Some(0), status.code());
        assert!(sibling.try_wait().unwrap().is_none());
    }

    // Operational capabilities (CAP_LOG, CAP_SPAWN_DETACHED, CAP_NET, CAP_FS_WRITE)
    // do not restrict Interactive sibling kill_pid, while ancestors remain protected.
    let status = command("kill-interactive")
        .args([
            moto_sys::current_pid().to_string(),
            sibling.id().to_string(),
        ])
        .env(MOTOR_OS_CAPS_ENV_KEY, format!("0x{CAP_INTERACTIVE:x}"))
        .status()
        .unwrap();
    assert_eq!(Some(0), status.code());
    assert_eq!(Some(-1), sibling.wait().unwrap().code());
    println!("test_pid_kill_permissions PASS");
}

pub fn test_debug_attach_permissions() {
    if !crate::has_interactive() {
        return;
    }
    let own = ProcessStaticPage::get().capabilities;
    assert_eq!(ProcessRole::Interactive, ProcessRole::from_caps(own));
    let mut sibling = idle_child();
    for caps in [CAP_SPAWN, own & !(CAP_SYS | CAP_INTERACTIVE)] {
        let status = command("debug")
            .args([
                moto_sys::current_pid().to_string(),
                sibling.id().to_string(),
            ])
            .env(MOTOR_OS_CAPS_ENV_KEY, format!("0x{caps:x}"))
            .status()
            .unwrap();
        assert_eq!(Some(0), status.code());
        assert!(sibling.try_wait().unwrap().is_none());
    }
    // Interactive debuggers cannot attach to CAP_SYS, CAP_IO_MANAGER, or
    // targets holding non-CAP_LOG capabilities outside the debugger's mask.
    let mut processes = [ProcessInfoV2::default(); 128];
    let count = ProcessInfoV2::list(0, &mut processes).unwrap();
    let find_service = |name: &str| {
        *processes[..count]
            .iter()
            .find(|p| p.active != 0 && p.debug_name() == name)
            .unwrap_or_else(|| panic!("missing service {name}"))
    };
    for name in ["/system/services/strobe", "/system/services/sys-tty"] {
        let svc = find_service(name);
        assert_eq!(SysRay::dbg_attach(svc.pid), Err(moto_rt::E_NOT_ALLOWED));
    }

    let dns = find_service("/system/services/dns-resolver");
    assert_ne!(dns.capabilities & CAP_LOG, 0);
    assert_ne!(dns.capabilities & CAP_NET, 0);

    let net_interactive = CAP_INTERACTIVE | CAP_SPAWN | CAP_NET;
    let broader_interactive = net_interactive | CAP_FS_WRITE;
    assert_eq!(own & broader_interactive, broader_interactive);
    let mut broader_sibling = command("idle")
        .env(MOTOR_OS_CAPS_ENV_KEY, format!("0x{broader_interactive:x}"))
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();

    let narrow = CAP_INTERACTIVE | CAP_SPAWN;
    assert!(
        command("debug-subset")
            .args(["0", &broader_sibling.id().to_string(), &dns.pid.to_string()])
            .env(MOTOR_OS_CAPS_ENV_KEY, format!("0x{narrow:x}"))
            .status()
            .unwrap()
            .success()
    );
    // Without CAP_LOG or CAP_FS_WRITE, net_interactive is denied broader_sibling
    // (CAP_FS_WRITE) yet allowed dns-resolver (only extra bit is CAP_LOG).
    assert!(
        command("debug-subset")
            .args([&dns.pid.to_string(), &broader_sibling.id().to_string()])
            .env(MOTOR_OS_CAPS_ENV_KEY, format!("0x{net_interactive:x}"))
            .status()
            .unwrap()
            .success()
    );

    drop(broader_sibling.stdin.take());
    assert_eq!(Some(0), broader_sibling.wait().unwrap().code());

    // Interactive debuggers retain their existing authority over subset targets.
    let session = SysRay::dbg_attach(u64::from(sibling.id())).unwrap();
    SysRay::dbg_detach(session).unwrap();
    drop(sibling.stdin.take());
    assert_eq!(Some(0), sibling.wait().unwrap().code());
    println!("test_debug_attach_permissions PASS");
}
