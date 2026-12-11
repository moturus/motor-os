use core::arch::asm;
use core::sync::atomic::{AtomicU32, Ordering};
use moto_rt::time::Instant;
use moto_sys::{SysCpu, SysHandle, SysMem, SysObj, sys_mem::PAGE_SIZE_SMALL};
use std::time::Duration;

const READY: u32 = 1;
const POISONED: u32 = 2;
const STOP: u32 = 3;
const ROUNDS: usize = 16;

fn pin_to_shared_cpu() {
    crate::swap_cancel::move_to_cpu((moto_sys::num_cpus() > 1).then_some(1));
}

fn wait_for_signal(ipc: SysHandle, deadline: Option<Instant>) {
    loop {
        let mut wakers = [ipc];
        SysCpu::wait(&mut wakers, SysHandle::NONE, SysHandle::NONE, deadline).unwrap();
        if wakers[0] == ipc {
            return;
        }
    }
}

fn wait_number(flags: u32) -> u64 {
    (u64::from(moto_sys::syscalls::SYS_CPU) << 56)
        | (u64::from(SysCpu::OP_WAIT) << 48)
        | (u64::from(flags) << 16)
        | 1
}

pub(super) fn run_child(enc_url: &str) -> ! {
    pin_to_shared_cpu();
    let addr = SysMem::map(
        SysHandle::SELF,
        SysMem::F_READABLE | SysMem::F_WRITABLE,
        u64::MAX,
        u64::MAX,
        PAGE_SIZE_SMALL,
        1,
    )
    .unwrap();
    // Connecting maps this page into the parent and wakes it immediately.
    let turn = unsafe { &*(addr as *const AtomicU32) };
    turn.store(READY, Ordering::Release);
    let ipc = SysObj::get(
        SysHandle::SELF,
        0,
        &format!("shared:url={enc_url};address={addr};page_type=small;page_num=1"),
    )
    .unwrap();

    let h = ipc.as_u64();
    let mut waker = SysHandle::NONE.as_u64();
    loop {
        if waker != h {
            wait_for_signal(ipc, None);
        }
        let flags = turn.load(Ordering::Acquire);
        if flags == STOP {
            break;
        }
        assert!(matches!(
            flags,
            SysCpu::F_WAKE_TARGET | SysCpu::F_SWAP_TARGET
        ));
        let mut result = wait_number(flags);
        let mut original_fcw = 0_u16;
        turn.store(POISONED, Ordering::Release);
        // Fill all eight 80-bit x87 registers with 1.0, mark them occupied and
        // set C2 by examining a normal value. Every vector gets a fixed marker.
        unsafe {
            asm!(
                "fnstcw [r13]",
                "fninit",
                ".rept 8", "fld1", ".endr",
                "fxam",
                ".irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
                r"vmovdqu ymm\n, [r12]",
                ".endr",
                "syscall",
                "fninit",
                "fldcw [r13]",
                "vzeroupper",
                in("r12") &[0xa5_u8; 32],
                in("r13") &mut original_fcw,
                inout("rax") result,
                inout("rdi") h => waker,
                inout("rsi") h => _,
                inout("rdx") 0_u64 => _,
                inout("r10") 0_u64 => _,
                inout("r8") 0_u64 => _,
                inout("r9") 0_u64 => _,
                clobber_abi("C"),
                options(nostack),
            );
        }
        assert_eq!(result as u16, moto_rt::E_OK);
    }

    SysObj::put(ipc).unwrap();
    SysMem::unmap(SysHandle::SELF, 0, u64::MAX, addr).unwrap();
    std::process::exit(0);
}

#[repr(C)]
#[derive(Default)]
struct FpEnv {
    mxcsr: u32,
    fcw: u16,
}

// Flush-to-zero, denormals-are-zero, and a sticky precision flag. The x87
// control word selects 53-bit precision and rounding toward zero.
const TEST_ENV: FpEnv = FpEnv {
    mxcsr: 0x9fe0,
    fcw: 0x0e7f,
};

#[repr(C, align(16))]
#[derive(Default)]
struct Snapshot {
    fcw: u16,
    fsw: u16,
    ftw: u8,
    reserved_and_pointers: [u8; 19],
    mxcsr: u32,
    mxcsr_mask: u32,
    st: [[u8; 16]; 8],
    xmm: [[u8; 16]; 16],
    reserved: [[u8; 16]; 6],
    ymm_high: [[u8; 16]; 16],
}

// FXSAVE64 writes the legacy area. VEXTRACTF128 fills the AVX halves after it.
const _: () = assert!(core::mem::offset_of!(Snapshot, ymm_high) == 512);

// Keep the syscall and capture together so compiler-generated instructions
// cannot overwrite the returned registers. Restore the Rust caller's controls
// before leaving the assembly block.
fn wake_and_capture(ipc: SysHandle, deadline: Instant, snapshot: &mut Snapshot) -> SysHandle {
    let h = ipc.as_u64();
    let mut result = wait_number(SysCpu::F_WAKE_TARGET | SysCpu::F_TIMEOUT);
    let waker;
    let mut original = FpEnv::default();
    unsafe {
        asm!(
            "stmxcsr [r13]", "fnstcw [r13 + {fcw}]",
            "ldmxcsr [{env}]", "fldcw [{env} + {fcw}]",
            "vbroadcastss ymm0, dword ptr [{env}]",
            "syscall",
            "fxsave64 [r12]",
            ".irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
            r"vextractf128 [r12 + {high} + 16 * \n], ymm\n, 1",
            ".endr",
            "ldmxcsr [r13]", "fldcw [r13 + {fcw}]",
            "vzeroupper",
            env = in(reg) &TEST_ENV,
            fcw = const core::mem::offset_of!(FpEnv, fcw),
            high = const core::mem::offset_of!(Snapshot, ymm_high),
            in("r12") snapshot,
            in("r13") &mut original,
            inout("rax") result,
            inout("rdi") deadline.as_u64() => waker,
            inout("rsi") h => _,
            inout("rdx") h => _,
            inout("r10") 0_u64 => _,
            inout("r8") 0_u64 => _,
            inout("r9") 0_u64 => _,
            clobber_abi("C"),
            options(nostack),
        );
    }
    assert_eq!(result as u16, moto_rt::E_OK);
    SysHandle::from_u64(waker)
}

fn check_rounds(ipc: SysHandle, turn: &AtomicU32, flags: u32) -> usize {
    let mut snapshot = Snapshot {
        st: [[0xff; 16]; 8],
        xmm: [[0xff; 16]; 16],
        ymm_high: [[0xff; 16]; 16],
        ..Snapshot::default()
    };
    let mut checked = 0;
    for round in 0..ROUNDS {
        let deadline = Instant::now() + Duration::from_secs(10);
        turn.store(flags, Ordering::Release);
        let waker = wake_and_capture(ipc, deadline, &mut snapshot);
        if waker == ipc {
            assert_eq!(
                snapshot.fcw, TEST_ENV.fcw,
                "FCW, flags={flags} round={round}"
            );
            assert_eq!(
                snapshot.mxcsr, TEST_ENV.mxcsr,
                "MXCSR, flags={flags} round={round}"
            );
            assert_eq!(
                (snapshot.fsw, snapshot.ftw),
                (0, 0),
                "x87 status/tag, flags={flags} round={round}"
            );
            assert!(
                snapshot.st.iter().all(|st| st[..10] == [0; 10]),
                "x87 registers, flags={flags} round={round}"
            );
            assert!(
                snapshot.xmm == [[0; 16]; 16] && snapshot.ymm_high == [[0; 16]; 16],
                "vector registers, flags={flags} round={round}"
            );
            checked += 1;
        } else {
            // A handle-less wake can return before the child replies. Consume
            // the outstanding reply once; only a return from the peer counts.
            assert_eq!(waker, SysHandle::NONE);
            wait_for_signal(ipc, Some(deadline));
        }
        assert_eq!(turn.load(Ordering::Acquire), POISONED);
    }
    checked
}

pub(super) fn test_fp_regs_scrubbed_across_processes() {
    pin_to_shared_cpu();
    let addr = SysMem::map(SysHandle::SELF, 0, u64::MAX, u64::MAX, PAGE_SIZE_SMALL, 1).unwrap();
    let enc_url = moto_sys::url_encode(&format!("systest-fp-scrub-{}", std::process::id()));
    let ipc = SysObj::create(
        SysHandle::SELF,
        0,
        &format!("shared:url={enc_url};address={addr};page_type=small;page_num=1"),
    )
    .unwrap();
    let mut child = crate::subcommand::spawn();
    child.fp_poison(&enc_url);
    wait_for_signal(ipc, Some(Instant::now() + Duration::from_secs(10)));
    let turn = unsafe { &*(addr as *const AtomicU32) };
    assert_eq!(turn.load(Ordering::Acquire), READY);

    assert!(
        check_rounds(ipc, turn, SysCpu::F_WAKE_TARGET) > 0,
        "no scheduled replies"
    );
    // Only the child issues swap requests. Each fallback increments its miss
    // count, so at least one checked reply must have directly resumed us.
    let child_pid = u64::from(child.std_child().id());
    let misses = || crate::kernel_metric("direct_switch_miss", child_pid);
    let before = misses();
    let checked = check_rounds(ipc, turn, SysCpu::F_SWAP_TARGET);
    assert!(
        checked as u64 > misses() - before,
        "no direct child-to-parent reply"
    );

    turn.store(STOP, Ordering::Release);
    SysCpu::wake(ipc).unwrap();
    assert!(child.wait().unwrap().success());
    SysObj::put(ipc).unwrap();
    SysMem::unmap(SysHandle::SELF, 0, u64::MAX, addr).unwrap();
    crate::swap_cancel::move_to_cpu(None);
    println!("test_fp_regs_scrubbed_across_processes PASS");
}
