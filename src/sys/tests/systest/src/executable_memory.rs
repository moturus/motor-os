use moto_sys::{
    KernelStaticPage, ProcessStaticPage, SysHandle, SysMem, SysObj, caps, sys_mem::PAGE_SIZE_SMALL,
};

// x86-64: mov eax, 42; ret. No relocations or external state.
const CODE: [u8; 6] = [0xb8, 42, 0, 0, 0, 0xc3];
const ARMED: &[u8] = b"executable-memory-child: armed\n";

fn arm_fault() {
    // Write directly through moto_rt to avoid std::io::stdout()'s first-use
    // LineWriter heap allocation reusing the unmapped probe address.
    assert_eq!(
        moto_rt::fs::write(moto_rt::FD_STDOUT, ARMED),
        Ok(ARMED.len())
    );
    moto_rt::fs::flush(moto_rt::FD_STDOUT).unwrap();
}

fn shared_url(tag: &str, addr: u64, pages: u64) -> String {
    format!(
        "shared:url=exec-mem-{tag}-{};address={addr};page_type=small;page_num={pages}",
        moto_sys::current_pid()
    )
}

fn check_shared_cannot_escalate(executable: u64) {
    use core::sync::atomic::Ordering;

    const SENTINEL: u64 = 0x5ead_beef_cafe_f00d;
    let invalid = Err(moto_rt::E_INVALID_ARGUMENT);

    let (readonly, ro_writer) = SysMem::map2(
        SysHandle::SELF,
        SysMem::F_SHARE_SELF | SysMem::F_READABLE,
        u64::MAX,
        u64::MAX,
        PAGE_SIZE_SMALL,
        1,
    )
    .unwrap();
    unsafe { (ro_writer as *mut u64).write_volatile(SENTINEL) };
    SysMem::free(ro_writer).unwrap();

    let unmapped = SysMem::map(SysHandle::SELF, 0, u64::MAX, u64::MAX, PAGE_SIZE_SMALL, 1).unwrap();
    let heap = SysMem::alloc(PAGE_SIZE_SMALL, 1).unwrap();
    let heap_two = SysMem::alloc(PAGE_SIZE_SMALL, 2).unwrap();
    unsafe { (heap as *mut u64).write_volatile(0xdead_0000_0000_beef) };

    // 1. A listener on an unmapped reservation must refuse `get` from sealed
    // RO/RX segments, `custom_memory` / vDSO segments, bad ranges, or size
    // mismatches, and stay pooled for a valid writable client page.
    let listener = SysObj::create(SysHandle::SELF, 0, &shared_url("ro-src", unmapped, 1)).unwrap();
    for bad_src in [
        executable,
        readonly,
        moto_rt::RT_VDSO_START,
        moto_rt::RT_VDSO_BYTES_ADDR,
        moto_rt::RT_VDSO_VTABLE_VADDR,
        moto_sys::CUSTOM_USERSPACE_REGION_START,
        KernelStaticPage::VADDR,
        ProcessStaticPage::VADDR,
        heap + 1,
        heap_two,
    ] {
        assert_eq!(
            SysObj::get(SysHandle::SELF, 0, &shared_url("ro-src", bad_src, 1)),
            invalid,
            "shared::get accepted {bad_src:#x}"
        );
    }
    assert_eq!(
        SysObj::get(SysHandle::SELF, 0, &shared_url("ro-src", heap, 0)),
        invalid
    );

    // Exact vDSO bytes segment length must also be refused.
    let vdso_bytes_sz = unsafe { moto_rt::RtVdsoVtable::get() }
        .vdso_bytes_sz
        .load(Ordering::Relaxed);
    let vdso_pages = moto_sys::align_up(vdso_bytes_sz, PAGE_SIZE_SMALL) / PAGE_SIZE_SMALL;
    let unmapped_vdso = SysMem::map(
        SysHandle::SELF,
        0,
        u64::MAX,
        u64::MAX,
        PAGE_SIZE_SMALL,
        vdso_pages,
    )
    .unwrap();
    let vdso_listener = SysObj::create(
        SysHandle::SELF,
        0,
        &shared_url("vdso-bytes", unmapped_vdso, vdso_pages),
    )
    .unwrap();
    assert_eq!(
        SysObj::get(
            SysHandle::SELF,
            0,
            &shared_url("vdso-bytes", moto_rt::RT_VDSO_BYTES_ADDR, vdso_pages),
        ),
        invalid
    );
    SysObj::put(vdso_listener).unwrap();
    SysMem::free(unmapped_vdso).unwrap();

    // Valid writable 1-page share still connects to the pooled listener.
    let client = SysObj::get(SysHandle::SELF, 0, &shared_url("ro-src", heap, 1)).unwrap();
    assert_eq!(
        unsafe { (unmapped as *const u64).read_volatile() },
        0xdead_0000_0000_beef
    );
    SysObj::put(client).unwrap();
    SysObj::put(listener).unwrap();

    // 2. Reversing `create`/`get` must reject `custom_memory` / bad ranges at
    // `create` and refuse in-place `remap_page` overwrites of sealed RO/RX
    // segments in `normal_memory`.
    for (bad_dst, pages) in [
        (moto_rt::RT_VDSO_START, 1),
        (moto_rt::RT_VDSO_BYTES_ADDR, vdso_pages),
        (moto_rt::RT_VDSO_VTABLE_VADDR, 1),
        (moto_sys::CUSTOM_USERSPACE_REGION_START, 1),
        (moto_sys::USERSPACE_REGION_END, 1),
        (KernelStaticPage::VADDR, 1),
        (ProcessStaticPage::VADDR, 1),
        (heap + 1, 1),
        (heap, 0),
    ] {
        assert_eq!(
            SysObj::create(
                SysHandle::SELF,
                0,
                &shared_url("bad-create", bad_dst, pages)
            ),
            invalid,
            "shared::create accepted ({bad_dst:#x}, {pages})"
        );
    }
    for (tag, sealed_dst) in [("rx-dst", executable), ("ro-dst", readonly)] {
        let ro_listener =
            SysObj::create(SysHandle::SELF, 0, &shared_url(tag, sealed_dst, 1)).unwrap();
        assert_eq!(
            SysObj::get(SysHandle::SELF, 0, &shared_url(tag, heap, 1)),
            invalid
        );
        SysObj::put(ro_listener).unwrap();
    }
    assert_eq!(
        unsafe { (readonly as *const u64).read_volatile() },
        SENTINEL
    );

    SysMem::free(heap_two).unwrap();
    SysMem::free(heap).unwrap();
    SysMem::free(unmapped).unwrap();
    SysMem::free(readonly).unwrap();
}

pub fn run_child(mode: &str) {
    assert_eq!(ProcessStaticPage::get().capabilities, 0);
    let (executable, writable) = SysMem::map2(
        SysHandle::SELF,
        SysMem::F_SHARE_SELF | SysMem::F_READABLE | SysMem::F_EXECUTABLE,
        u64::MAX,
        u64::MAX,
        PAGE_SIZE_SMALL,
        1,
    )
    .unwrap();
    assert_ne!(executable, writable);
    assert_eq!(
        SysMem::virt_to_phys(executable),
        Err(moto_rt::E_NOT_ALLOWED)
    );
    assert_eq!(SysMem::virt_to_phys(writable), Err(moto_rt::E_NOT_ALLOWED));
    unsafe {
        for (offset, byte) in CODE.iter().enumerate() {
            (writable as *mut u8).add(offset).write_volatile(*byte);
            assert_eq!((executable as *const u8).add(offset).read_volatile(), *byte);
        }
    }

    let execute = |addr: u64| unsafe {
        let function: extern "C" fn() -> u32 = core::mem::transmute(addr);
        function()
    };
    match mode {
        "execute" => {
            // Drop the writable alias before entering the generated code.
            SysMem::free(writable).unwrap();
            assert_eq!(SysMem::virt_to_phys(writable), Err(moto_rt::E_NOT_ALLOWED));
            check_shared_cannot_escalate(executable);
            assert_eq!(execute(executable), 42);
            SysMem::free(executable).unwrap();
            assert_eq!(
                SysMem::virt_to_phys(executable),
                Err(moto_rt::E_NOT_ALLOWED)
            );
        }
        "write-rx" => {
            SysMem::free(writable).unwrap();
            let heap = SysMem::alloc(PAGE_SIZE_SMALL, 1).unwrap();
            let listener =
                SysObj::create(SysHandle::SELF, 0, &shared_url("write-rx", executable, 1)).unwrap();
            assert_eq!(
                SysObj::get(SysHandle::SELF, 0, &shared_url("write-rx", heap, 1)),
                Err(moto_rt::E_INVALID_ARGUMENT)
            );
            SysObj::put(listener).unwrap();
            SysMem::free(heap).unwrap();
            arm_fault();
            unsafe {
                (executable as *mut u8).write_volatile(0xc3);
            }
        }
        "execute-rw" => {
            arm_fault();
            execute(writable);
        }
        "write-unmapped" => {
            // The writes above populated the writable translation. No
            // allocation after unmap may reuse this address before the probe.
            SysMem::free(writable).unwrap();
            arm_fault();
            unsafe { (writable as *mut u8).write_volatile(0xc3) };
        }
        "execute-unmapped" => {
            SysMem::free(writable).unwrap();
            assert_eq!(execute(executable), 42);
            SysMem::free(executable).unwrap();
            arm_fault();
            execute(executable);
        }
        _ => panic!("unknown executable memory child: {mode}"),
    }
}

pub fn run_all_tests() {
    for (mode, expected) in [
        ("execute", 0),
        ("write-rx", -1),
        ("execute-rw", -1),
        ("write-unmapped", -1),
        ("execute-unmapped", -1),
    ] {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["executable-memory-child", mode])
            .env(caps::MOTOR_OS_CAPS_ENV_KEY, "0")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(expected), "{mode}: {output:?}");
        let expected_stdout = if expected == 0 { &b""[..] } else { ARMED };
        assert_eq!(
            output.stdout.as_slice(),
            expected_stdout,
            "{mode}: {output:?}"
        );
    }
    println!("test_self_executable_memory PASS");
}
