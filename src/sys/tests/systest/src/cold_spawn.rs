//! sys-io loading and demand paging: a requester gets a stopped child of
//! its own and is refused what it may not run, a demand-paged image holds the
//! right bytes, an executable stays locked while any child maps it and
//! unlocks when the last one exits, children die cleanly in every state,
//! syscall buffers in untouched pages work, and unusual or malformed images
//! fall back or are refused.

use moto_sdk::sys_io::api_fs::SpawnRequest;
use moto_sys::stats::ProcessInfoV1;
use moto_sys::{SysCpu, SysHandle, SysObj, SysRay};
use std::io::{BufRead, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::rc::Rc;

const CHILD: &str = "cold-spawn-child";
const EXEC: u64 = moto_rt::fs::PERM_READ | moto_rt::fs::PERM_EXEC;

const VALUES: usize = 1024;
static WORDS: [&str; 4] = ["alpha", "beta", "gamma", "delta"];
static mut COUNTER: u64 = 7;
static mut ZEROS: [u64; 4096] = [0; 4096];
static NUMBERS: [u64; VALUES] = {
    let mut values = [0; VALUES];
    let mut idx = 0;
    while idx < VALUES {
        values[idx] = (idx as u64) * 2654435761;
        idx += 1;
    }
    values
};
static POINTERS: [&u64; VALUES] = {
    let mut pointers = [&NUMBERS[0]; VALUES];
    let mut idx = 0;
    while idx < VALUES {
        pointers[idx] = &NUMBERS[VALUES - 1 - idx];
        idx += 1;
    }
    pointers
};

// A 9-byte stride walks every page offset, so some relocated pointers cross
// a page boundary and are written half by each page's fill.
#[derive(Clone, Copy)]
#[repr(C, packed)]
struct Unaligned {
    tag: u8,
    target: &'static u64,
}
const UNALIGNED: usize = 4096 + 512;
static CROSSING: [Unaligned; UNALIGNED] = {
    let mut entries = [Unaligned {
        tag: 0,
        target: &NUMBERS[0],
    }; UNALIGNED];
    let mut idx = 0;
    while idx < UNALIGNED {
        entries[idx] = Unaligned {
            tag: idx as u8,
            target: &NUMBERS[idx % VALUES],
        };
        idx += 1;
    }
    entries
};

// Read-only bytes spanning many pages, which nothing reads unless asked, so
// that a page of them lies untouched when a syscall is handed a slice of it.
const PROBE_PAGES: usize = 32;
const PROBE: &[u8; PROBE_PAGES * 4096] = &{
    let mut bytes = [b'p'; PROBE_PAGES * 4096];
    bytes[40960] = b'#';
    bytes
};

// Read-only bytes a writer toggles on disk while children map the image;
// a child compares its mapped copy with the file. The last byte toggles.
static MARKER: [u8; 32] = *b"cold-spawn-marker-7f3a9c1e-ab/A\n";

// Read-only bytes nothing checks: where a test points a relocation.
static RELOC_TARGET: [u8; 16] = [0; 16];
static RELOC_SOURCE: &u64 = &NUMBERS[0];

fn first() -> u64 {
    11
}
fn second() -> u64 {
    13
}
static FUNCTIONS: [fn() -> u64; 2] = [first, second];

/// Checks the relocated, initialized, read-only, and zeroed data of this
/// image against values computed here, and returns a digest that every
/// launch of it must reproduce.
fn image_digest() -> String {
    let mut digest = 0_u64;
    let mut mix = |value: u64| digest = (digest ^ value).wrapping_mul(0x100000001b3);
    // Contents are recomputed rather than compared with another copy of the
    // same read-only data: a page filled from the wrong bytes is caught.
    for (idx, value) in std::hint::black_box(&NUMBERS).iter().enumerate() {
        assert_eq!(*value, (idx as u64) * 2654435761);
    }
    let words = std::hint::black_box(&WORDS);
    let word_bytes: u64 = words.iter().flat_map(|w| w.bytes()).map(u64::from).sum();
    assert_eq!(word_bytes, 1967);
    assert!(
        std::hint::black_box(PROBE)
            .iter()
            .enumerate()
            .all(|(idx, byte)| *byte == if idx == 40960 { b'#' } else { b'p' })
    );
    for word in words {
        for byte in word.bytes() {
            mix(byte as u64);
        }
    }
    for (idx, pointer) in std::hint::black_box(&POINTERS).iter().enumerate() {
        assert_eq!(**pointer, (VALUES - 1 - idx) as u64 * 2654435761);
        mix(**pointer);
    }
    for (idx, entry) in std::hint::black_box(&CROSSING).iter().enumerate() {
        let target = unsafe { core::ptr::addr_of!(entry.target).read_unaligned() };
        assert_eq!(entry.tag, idx as u8);
        assert_eq!(*target, (idx % VALUES) as u64 * 2654435761);
    }
    for function in std::hint::black_box(&FUNCTIONS) {
        mix(function());
    }
    let zeros = unsafe { &mut *std::hint::black_box(core::ptr::addr_of_mut!(ZEROS)) };
    assert!(zeros.iter().all(|word| *word == 0));
    zeros[4095] = 1;
    let counter = unsafe { &mut *std::hint::black_box(core::ptr::addr_of_mut!(COUNTER)) };
    assert_eq!(*counter, 7);
    *counter += 1;
    mix(*counter);
    format!("image-ok {digest:x}")
}

pub fn is_child(args: &[String]) -> bool {
    args.get(1).is_some_and(|arg| arg == CHILD)
}

pub fn run_child(args: &[String]) -> ! {
    match args.get(2).map(String::as_str) {
        Some("digest") => println!("{}", image_digest()),
        Some("bss-relocations") => {
            let base: usize = args[3].parse().unwrap();
            // Fault the upper half first, so read-ahead cannot hide a
            // missing relocation on either side of the page boundary.
            unsafe {
                assert_eq!(((base + 4096) as *const u32).read_volatile(), 0x11223344);
                assert_eq!(((base + 4092) as *const u32).read_volatile(), 0x55667788);
                assert_eq!(((base + 8208) as *const u64).read_volatile(), 0xabcdef);
                let bytes = core::slice::from_raw_parts_mut(base as *mut u8, 4 * 4096);
                for (idx, byte) in bytes.iter().enumerate() {
                    if !(4092..4100).contains(&idx) && !(8208..8216).contains(&idx) {
                        assert_eq!(*byte, 0, "BSS byte {idx}");
                    }
                }
                bytes[4 * 4096 - 1] = 1;
                assert_eq!(std::hint::black_box(bytes)[4 * 4096 - 1], 1);
            }
            println!("bss-relocations-ok");
        }
        Some("syscall-buffer" | "syscall-zero") => {
            let (base, pages) = if args[2] == "syscall-zero" {
                // This image's first read-only segment starts at zero; its
                // first four bytes are the ASCII ELF magic. Use the raw API
                // because a Rust reference must be non-null, even if mapped.
                (0, 1)
            } else {
                (PROBE.as_ptr() as u64, PROBE_PAGES as u64)
            };
            // This process may not read its translations: the kernel's count
            // of absent syscall pages tells when a logged page was untouched.
            let misses = || {
                crate::memory::kernel_metric_at(
                    "mem.file_paged_syscall_misses",
                    moto_sys::stats::PID_KERNEL,
                )
            };
            let untouched = (0..pages).any(|idx| {
                let before = misses();
                let result = moto_sys::syscalls::do_syscall(
                    ((moto_sys::syscalls::SYS_RAY as u64) << 56) | ((SysRay::OP_LOG as u64) << 48),
                    base + idx * 4096,
                    4,
                    0,
                    0,
                    0,
                    0,
                );
                assert!(result.is_ok(), "{result:?}");
                misses() > before
            });
            assert!(untouched, "no untouched page to log from");
            println!("syscall-buffer-ok");
        }
        Some("hold") => {
            // Report readiness, then live until stdin closes.
            println!("ready");
            std::io::stdout().flush().unwrap();
            let mut line = String::new();
            while std::io::stdin().lock().read_line(&mut line).unwrap() > 0 {}
        }
        Some("marker-check") => {
            // The file must not change while this image maps it: the marker
            // on disk matches the mapped one for as long as this runs.
            let offset: u64 = args[3].parse().unwrap();
            let mapped = unsafe { core::ptr::addr_of!(MARKER).read_volatile() };
            let mut file = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
            let mut on_disk = [0_u8; 32];
            for _ in 0..200 {
                file.seek(SeekFrom::Start(offset)).unwrap();
                std::io::Read::read_exact(&mut file, &mut on_disk).unwrap();
                assert_eq!(on_disk, mapped, "the file changed under a mapped image");
            }
            println!("marker-ok");
        }
        Some("exit-while-faulting") => {
            // One thread faults through relocated pages while the main
            // thread exits; an in-flight relocation read may outlive it.
            std::thread::spawn(|| {
                let mut sum = 0_u64;
                loop {
                    for entry in std::hint::black_box(&CROSSING).iter().step_by(455) {
                        let target = unsafe { core::ptr::addr_of!(entry.target).read_unaligned() };
                        sum = sum.wrapping_add(std::hint::black_box(*target));
                    }
                    std::hint::black_box(sum);
                }
            });
            std::thread::yield_now();
            std::process::exit(7)
        }
        Some("admission-check") => {
            use moto_sys::caps::{CAP_IO_MANAGER, CAP_LOG, CAP_NET, CAP_SPAWN, CAP_SYS};
            let (not_elf, unexec) = (Path::new(&args[3]), Path::new(&args[4]));
            let mut requester = Requester::new();
            if our_capabilities() & CAP_SPAWN == 0 {
                assert_eq!(
                    requester.request_with(not_elf, 0, false, "no-spawn"),
                    Err(moto_rt::Error::NotAllowed)
                );
            } else {
                for (caps, detached) in [
                    (CAP_SPAWN | CAP_SYS, false),
                    (CAP_SPAWN | CAP_IO_MANAGER, false),
                    (CAP_SPAWN | CAP_NET, false),
                    (CAP_SPAWN | CAP_LOG, false),
                    (0, true),
                ] {
                    assert_eq!(
                        requester.request_with(not_elf, caps, detached, "denied"),
                        Err(moto_rt::Error::NotAllowed),
                        "caps={caps:#x} detached={detached}"
                    );
                }
                // Invalid debug_name fails upfront (InvalidArgument), before
                // executable_size would reject `unexec` with NotAllowed.
                for bad_name in ["   ".to_owned(), "a".repeat(232), "=".repeat(60)] {
                    assert_eq!(
                        requester.request_with(unexec, 0, false, &bad_name),
                        Err(moto_rt::Error::InvalidArgument)
                    );
                }
                assert_eq!(
                    requester.request_with(unexec, 0, false, "ok-name"),
                    Err(moto_rt::Error::NotAllowed)
                );
                assert_eq!(
                    requester.request_with(not_elf, 0, false, "ok-caps"),
                    Err(moto_rt::Error::InvalidArgument)
                );
            }
            println!("admission-ok");
        }
        other => panic!("unknown {CHILD} mode {other:?}"),
    }
    std::process::exit(0)
}

/// A child command with null stdin and inherited stderr.
fn child(program: &Path, mode: &str) -> Command {
    let mut command = Command::new(program);
    command
        .args([CHILD, mode])
        .stdin(Stdio::null())
        .stderr(Stdio::inherit());
    command
}

fn digest_of(program: &Path) -> String {
    let output = child(program, "digest").output().unwrap();
    assert!(output.status.success(), "{:?}", output.status);
    String::from_utf8(output.stdout).unwrap()
}

/// A holding child: alive, with its image mapped, until its stdin closes.
fn hold(program: &Path) -> Child {
    let mut child = child(program, "hold")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    std::io::BufReader::new(child.stdout.as_mut().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line, "ready\n");
    child
}

fn release(mut child: Child) {
    drop(child.stdin.take());
    assert!(child.wait().unwrap().success());
}

fn assert_refused<T: std::fmt::Debug>(what: &str, result: std::io::Result<T>) {
    let err = result.expect_err(what);
    assert_eq!(
        err.raw_os_error(),
        Some(moto_rt::E_NOT_ALLOWED as i32),
        "{what}: {err:?}"
    );
}

/// A copy of this executable, altered by `patch`, with `perm`.
fn copy(dir: &Path, name: &str, perm: u64, patch: impl FnOnce(&mut Vec<u8>)) -> PathBuf {
    let path = dir.join(name);
    let mut bytes = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    patch(&mut bytes);
    std::fs::write(&path, &bytes).unwrap();
    if perm == EXEC | moto_rt::fs::PERM_WRITE {
        // The own-role transitions are Rw -> Rx -> Rwx.
        moto_rt::fs::set_perm(path.to_str().unwrap(), EXEC).unwrap();
    }
    moto_rt::fs::set_perm(path.to_str().unwrap(), perm).unwrap();
    path
}

/// One FS connection for the whole suite. sys-io abandons a child whose
/// requester is gone right after the response, so the connection must
/// outlive every handle the tests hold, as rt.vdso's outlives its process.
struct Requester {
    runtime: moto_sdk::async_runtime::LocalRuntime,
    client: Rc<moto_sdk::io::fs::FsClient>,
}

impl Requester {
    fn new() -> Self {
        let mut runtime = moto_sdk::async_runtime::LocalRuntime::new();
        let client = runtime.block_on(async { moto_sdk::io::fs::FsClient::connect().unwrap() });
        Self { runtime, client }
    }

    /// Requests a child built from `program` with `capabilities`, as this
    /// process; the response is the child's handle in our table.
    fn request(&mut self, program: &Path, capabilities: u64, name: &str) -> moto_rt::Result<u64> {
        self.request_with(program, capabilities, false, name)
    }

    fn request_with(
        &mut self,
        program: &Path,
        capabilities: u64,
        detached: bool,
        name: &str,
    ) -> moto_rt::Result<u64> {
        let path = program.to_str().unwrap().to_owned();
        let client = &self.client;
        self.runtime.block_on(async {
            let (entry_id, _) = client.stat(&path).await?;
            client
                .spawn(&SpawnRequest {
                    entry_id,
                    capabilities,
                    detached,
                    debug_name: name.to_owned(),
                })
                .await
        })
    }
}

fn our_capabilities() -> u64 {
    moto_sys::ProcessStaticPage::get().capabilities
}

/// Kills a child that was never woken, which completes its exit, and lets
/// go of it.
fn kill_unstarted(handle: SysHandle, what: &str) {
    SysCpu::kill(handle).unwrap();
    crate::raw_spawn::wait_exit(handle, what);
    SysObj::put(handle).unwrap();
}

fn test_image_contents() {
    let faults = crate::tcp::read_sys_io_metric("pager.faults");
    let program = std::env::current_exe().unwrap();
    let digest = digest_of(&program);
    assert!(digest.starts_with("image-ok "), "{digest}");
    assert!(crate::tcp::read_sys_io_metric("pager.faults") > faults);
    println!("cold_spawn::test_image_contents PASS");
}

/// Eight children at once, with ordinary file I/O going on beside them.
fn test_concurrent_launches(dir: &Path) {
    let program = std::env::current_exe().unwrap();
    let expected = digest_of(&program);
    let data: Vec<u8> = (0..1_u32 << 20).map(|idx| (idx % 251) as u8).collect();
    let source = dir.join("io-source");
    std::fs::write(&source, &data).unwrap();

    let children: Vec<Child> = (0..8)
        .map(|_| {
            child(&program, "digest")
                .stdout(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    let copy = dir.join("io-copy");
    std::fs::copy(&source, &copy).unwrap();
    assert_eq!(std::fs::read(&copy).unwrap(), data);
    for child in children {
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        assert_eq!(expected, String::from_utf8(output.stdout).unwrap());
    }
    std::fs::remove_file(&source).unwrap();
    std::fs::remove_file(&copy).unwrap();
    println!("cold_spawn::test_concurrent_launches PASS");
}

fn test_executable_lock(dir: &Path) {
    let program = copy(dir, "locked", EXEC | moto_rt::fs::PERM_WRITE, |_| {});
    let other = copy(dir, "other", EXEC, |_| {});
    let first = hold(&program);
    let second = hold(&program);

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(&program)
        .unwrap();
    assert_refused("write", file.write_all(b"x").and_then(|_| file.flush()));
    assert_refused("truncate", file.set_len(0));
    drop(file);
    assert_refused("delete", std::fs::remove_file(&program));
    assert_refused("rename", std::fs::rename(&program, dir.join("renamed")));
    assert_refused("replace", std::fs::rename(&other, &program));
    let mut permissions = std::fs::metadata(&program).unwrap().permissions();
    permissions.set_readonly(true);
    assert_refused("chmod", std::fs::set_permissions(&program, permissions));
    assert!(
        std::fs::copy(&other, &program).is_err(),
        "copy onto a mapped executable"
    );

    // Both children map the file; it stays locked until the last one exits,
    // and is unlocked as soon as that exit is visible.
    release(first);
    assert_refused("delete with one child left", std::fs::remove_file(&program));
    release(second);
    std::fs::write(&program, b"unlocked").unwrap();
    std::fs::remove_file(&program).unwrap();
    std::fs::remove_file(&other).unwrap();

    // A relocation into read-only data selects eager loading. The stopped
    // child holds no executable reference once construction has finished.
    let eager = copy(dir, "eager", EXEC, |b| retarget_relocation_into_rodata(b));
    let mut requester = Requester::new();
    let handle = SysHandle::from_u64(
        requester
            .request(&eager, our_capabilities(), "eager")
            .unwrap(),
    );
    std::fs::rename(&eager, dir.join("eager-renamed")).unwrap();
    kill_unstarted(handle, "eager");
    std::fs::remove_file(dir.join("eager-renamed")).unwrap();
    println!("cold_spawn::test_executable_lock PASS");
}

/// The file offset of `MARKER` in `bytes`, found by its unchanging prefix.
fn marker_offset(bytes: &[u8]) -> usize {
    let prefix = &std::hint::black_box(&MARKER)[..MARKER.len() - 2];
    let mut found = bytes
        .windows(prefix.len())
        .enumerate()
        .filter(|(_, window)| *window == prefix)
        .map(|(offset, _)| offset);
    let offset = found.next().expect("the marker in the image");
    assert!(
        found.next().is_none(),
        "the marker appears twice in the image"
    );
    offset
}

/// A writer toggles a read-only byte of the image as fast as it can while
/// children are launched from it. Mutations check the executable lock
/// under the filesystem write guard: a write queued behind a spawn's
/// metadata read must see the lock that spawn then takes. Each child
/// compares the marker on disk with its mapped copy throughout its run.
fn test_write_race(dir: &Path) {
    use std::sync::atomic::{AtomicBool, Ordering};
    const CHILDREN: usize = 8;

    let program = copy(dir, "write-race", EXEC | moto_rt::fs::PERM_WRITE, |_| {});
    let offset = marker_offset(&std::fs::read(&program).unwrap());
    let stop = AtomicBool::new(false);
    let (refused, succeeded) = std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .open(&program)
                .unwrap();
            let (mut refused, mut succeeded) = (0_u64, 0_u64);
            let mut toggle = false;
            while !stop.load(Ordering::Acquire) {
                let byte = if toggle { b'B' } else { b'A' };
                toggle = !toggle;
                file.seek(SeekFrom::Start(offset as u64 + 30)).unwrap();
                match file.write_all(&[byte]) {
                    Ok(()) => succeeded += 1,
                    Err(err) if err.raw_os_error() == Some(moto_rt::E_NOT_ALLOWED as i32) => {
                        refused += 1
                    }
                    Err(err) => panic!("marker write failed: {err:?}"),
                }
            }
            (refused, succeeded)
        });
        for _ in 0..CHILDREN {
            let output = child(&program, "marker-check")
                .arg(offset.to_string())
                .stdout(Stdio::piped())
                .output()
                .unwrap();
            assert!(output.status.success(), "{:?}", output.status);
            assert_eq!(output.stdout, b"marker-ok\n");
        }
        stop.store(true, Ordering::Release);
        writer.join().unwrap()
    });
    // Every child lives for milliseconds, and the writer tries every few
    // microseconds: some writes were refused while a child was mapped.
    assert!(
        refused > 0,
        "no write met a mapped child ({succeeded} succeeded)"
    );
    std::fs::remove_file(&program).unwrap();
    println!("cold_spawn::test_write_race PASS: {refused} writes refused, {succeeded} landed");
}

/// A killed child releases its mapping references like an exiting one.
fn test_killed_child_unlocks(dir: &Path) {
    let program = copy(dir, "killed", EXEC, |_| {});
    let mut child = hold(&program);
    assert_refused("delete while mapped", std::fs::remove_file(&program));
    child.kill().unwrap();
    child.wait().unwrap();
    std::fs::remove_file(&program).unwrap();
    println!("cold_spawn::test_killed_child_unlocks PASS");
}

/// A child killed right after it was woken is most likely parked on its
/// first instruction fetch; its exit must complete and unlock the file.
fn test_kill_during_startup(dir: &Path) {
    let program = copy(dir, "startup", EXEC, |_| {});
    for _ in 0..20 {
        let mut child = child(&program, "hold")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success());
    }
    std::fs::remove_file(&program).unwrap();
    println!("cold_spawn::test_kill_during_startup PASS");
}

/// A process exit completes while another of its threads is faulting.
fn test_exit_while_faulting(dir: &Path) {
    let program = copy(dir, "exit", EXEC | moto_rt::fs::PERM_WRITE, |_| {});
    let bytes = std::fs::read(&program).unwrap();
    let (table, size) = rela_table(&bytes);
    let original = &bytes[table..table + size];
    let mut changed = original.to_vec();
    for record in changed.as_chunks_mut::<24>().0 {
        record[..8].fill(0xff); // An old serve must not decode this destination.
    }
    for _ in 0..20 {
        let status = child(&program, "exit-while-faulting")
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(7), "{status:?}");
        // Exit releases the executable lock even if a serve is still in
        // flight. Overwrite its records, then restore them for the next child.
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(&program)
            .unwrap();
        for records in [&changed[..], original] {
            file.seek(SeekFrom::Start(table as u64)).unwrap();
            file.write_all(records).unwrap();
            file.flush().unwrap();
        }
    }
    std::fs::remove_file(&program).unwrap();
    println!("cold_spawn::test_exit_while_faulting PASS");
}

/// A static string on a page no instruction touched is still a valid
/// syscall argument: the kernel names the absent page and the syscall
/// wrapper faults it in and retries.
fn test_syscall_buffer(mode: &str) {
    let misses_before = crate::memory::kernel_metric_at(
        "mem.file_paged_syscall_misses",
        moto_sys::stats::PID_KERNEL,
    );
    let output = child(&std::env::current_exe().unwrap(), mode)
        // Default child capabilities drop CAP_LOG; keep ours.
        .env(
            moto_sys::caps::MOTOR_OS_CAPS_ENV_KEY,
            format!("0x{:x}", moto_sys::ProcessStaticPage::get().capabilities),
        )
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.status);
    assert_eq!(output.stdout, b"syscall-buffer-ok\n");
    assert!(
        crate::memory::kernel_metric_at(
            "mem.file_paged_syscall_misses",
            moto_sys::stats::PID_KERNEL,
        ) > misses_before,
        "the kernel never reported the absent page"
    );
    println!("cold_spawn::test_syscall_buffer({mode}) PASS");
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PF_W: u32 = 2;

/// (type, flags, file offset, address, file size, memory size) per program
/// header.
fn program_headers(bytes: &[u8]) -> Vec<(u32, u32, u64, u64, u64, u64)> {
    let phoff = u64_at(bytes, 32) as usize;
    let phnum = u16::from_le_bytes([bytes[56], bytes[57]]) as usize;
    (0..phnum)
        .map(|idx| {
            let at = phoff + idx * 56;
            (
                u32_at(bytes, at),
                u32_at(bytes, at + 4),
                u64_at(bytes, at + 8),
                u64_at(bytes, at + 16),
                u64_at(bytes, at + 32),
                u64_at(bytes, at + 40),
            )
        })
        .collect()
}

/// The file offset of the first program header of type `p_type`.
fn phdr(bytes: &[u8], p_type: u32) -> usize {
    let phoff = u64_at(bytes, 32) as usize;
    let phnum = u16::from_le_bytes([bytes[56], bytes[57]]) as usize;
    (0..phnum)
        .map(|idx| phoff + idx * 56)
        .find(|at| u32_at(bytes, *at) == p_type)
        .unwrap()
}

/// GNU ld emits a build-id NOTE; native lld can omit it. Both linkers emit
/// GNU_STACK, which Motor's loader also ignores, after the load headers.
fn spare_phdr(bytes: &[u8]) -> usize {
    const PT_NOTE: u32 = 4;
    const PT_GNU_STACK: u32 = 0x6474_e551;
    let kind = if program_headers(bytes).iter().any(|h| h.0 == PT_NOTE) {
        PT_NOTE
    } else {
        PT_GNU_STACK
    };
    phdr(bytes, kind)
}

/// The file offset and byte size of the RELA table the dynamic section names.
fn rela_table(bytes: &[u8]) -> (usize, usize) {
    let headers = program_headers(bytes);
    let (_, _, dyn_offset, _, dyn_size, _) = headers
        .iter()
        .find(|h| h.0 == PT_DYNAMIC)
        .expect("a dynamic section");
    let (mut rela, mut relasz) = (0, 0);
    for entry in bytes[*dyn_offset as usize..(*dyn_offset + *dyn_size) as usize]
        .as_chunks::<16>()
        .0
    {
        match u64_at(entry, 0) {
            0 => break,
            7 => rela = u64_at(entry, 8),
            8 => relasz = u64_at(entry, 8),
            _ => {}
        }
    }
    let (_, _, offset, vaddr, _, _) = headers
        .iter()
        .find(|h| h.0 == PT_LOAD && (h.3..h.3 + h.4).contains(&rela))
        .expect("the relocation table inside a segment");
    ((rela - vaddr + offset) as usize, relasz as usize)
}

/// Points an otherwise unused relocation into read-only data. Images are
/// linked at their run address, so the parent's address of the target is the
/// child's too. sys-io cannot demand-page a relocated read-only page and
/// builds such an image eagerly.
fn retarget_relocation_into_rodata(bytes: &mut [u8]) {
    let (table, size) = rela_table(bytes);
    let source = core::ptr::addr_of!(RELOC_SOURCE) as u64;
    let at = (table..table + size)
        .step_by(24)
        .find(|at| u64_at(bytes, *at) == source)
        .expect("the unused pointer's relocation");
    let target = RELOC_TARGET.as_ptr() as u64;
    bytes[at..at + 8].copy_from_slice(&target.to_le_bytes());
}

/// The custom region supports eager mappings, but cannot be file-paged.
fn test_high_segment(dir: &Path) {
    let path = copy(dir, "high-segment", EXEC, |bytes| {
        let at = spare_phdr(bytes);
        bytes[at..at + 56].fill(0);
        bytes[at..at + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&4_u32.to_le_bytes()); // Read-only.
        // Leave the region's first page to the runtime's ProcessData.
        let address = moto_sys::CUSTOM_USERSPACE_REGION_START + (1 << 30);
        bytes[at + 16..at + 24].copy_from_slice(&address.to_le_bytes());
        for field in [32, 40, 48] {
            bytes[at + field..at + field + 8].copy_from_slice(&4096_u64.to_le_bytes());
        }
    });
    assert_eq!(
        digest_of(&path),
        digest_of(&std::env::current_exe().unwrap())
    );
    std::fs::remove_file(&path).unwrap();
    println!("cold_spawn::test_high_segment PASS");
}

/// Images the paged loader hands to a simpler plan still run correctly: a
/// relocation table not sorted by address loads its writable segments
/// eagerly, a relocation into read-only data loads the whole image eagerly.
fn test_relocation_fallbacks(dir: &Path) {
    const RECORD: usize = 24;
    let program = std::env::current_exe().unwrap();
    let expected = digest_of(&program);
    let bytes = std::fs::read(&program).unwrap();
    let (table, size) = rela_table(&bytes);
    let writable: Vec<(u64, u64)> = program_headers(&bytes)
        .iter()
        .filter(|h| h.0 == PT_LOAD && h.1 & PF_W != 0)
        .map(|h| (h.3, h.3 + h.5))
        .collect();
    let offsets: Vec<u64> = (0..size / RECORD)
        .map(|idx| u64_at(&bytes, table + idx * RECORD))
        .collect();
    let in_one_segment = |a: u64, b: u64| {
        writable
            .iter()
            .any(|(start, end)| (*start..*end).contains(&a) && (*start..*end).contains(&b))
    };
    let pair = (0..offsets.len().saturating_sub(1))
        .find(|&idx| {
            offsets[idx] < offsets[idx + 1] && in_one_segment(offsets[idx], offsets[idx + 1])
        })
        .expect("two ascending relocations in one writable segment");

    let unsorted = copy(dir, "unsorted", EXEC, |b| {
        let at = table + pair * RECORD;
        let (first, second) = b[at..at + 2 * RECORD].split_at_mut(RECORD);
        first.swap_with_slice(second);
    });
    assert_eq!(expected, digest_of(&unsorted));

    let rodata = copy(dir, "rodata-reloc", EXEC, |b| {
        retarget_relocation_into_rodata(b)
    });
    assert_eq!(expected, digest_of(&rodata));

    std::fs::remove_file(&unsorted).unwrap();
    std::fs::remove_file(&rodata).unwrap();
    println!("cold_spawn::test_relocation_fallbacks PASS");
}

/// Add a writable segment with a copied relocation table and targets in
/// its BSS. The final page has neither file bytes nor relocations.
fn test_bss_relocations(dir: &Path) {
    const ADDRESS: u64 = 1 << 30;
    let mut bss = 0;
    let path = copy(dir, "bss-relocations", EXEC, |bytes| {
        let (table, size) = rela_table(bytes);
        let offset = bytes.len().next_multiple_of(4096);
        let filesz = size + 2 * 24;
        bss = ADDRESS + filesz.next_multiple_of(4096) as u64;
        bytes.resize(offset, 0);
        bytes.extend_from_within(table..table + size);
        for (target, value) in [(bss + 4092, 0x1122334455667788_u64), (bss + 8208, 0xabcdef)] {
            bytes.extend_from_slice(&target.to_le_bytes());
            bytes.extend_from_slice(&8_u64.to_le_bytes()); // R_X86_64_RELATIVE.
            bytes.extend_from_slice(&value.to_le_bytes());
        }

        let at = spare_phdr(bytes);
        bytes[at..at + 56].fill(0);
        bytes[at..at + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&6_u32.to_le_bytes()); // R+W.
        for (field, value) in [
            (8, offset as u64),
            (16, ADDRESS),
            (32, filesz as u64),
            (40, bss - ADDRESS + 4 * 4096),
            (48, 4096),
        ] {
            bytes[at + field..at + field + 8].copy_from_slice(&value.to_le_bytes());
        }
        let dynamic = phdr(bytes, PT_DYNAMIC);
        let start = u64_at(bytes, dynamic + 8) as usize;
        let end = start + u64_at(bytes, dynamic + 32) as usize;
        for entry in bytes[start..end].as_chunks_mut::<16>().0 {
            let value = match u64_at(entry, 0) {
                0 => break,
                7 => ADDRESS,       // DT_RELA.
                8 => filesz as u64, // DT_RELASZ.
                _ => continue,
            };
            entry[8..].copy_from_slice(&value.to_le_bytes());
        }
    });
    for _ in 0..2 {
        let output = child(&path, "bss-relocations")
            .arg(bss.to_string())
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", output.status);
        assert_eq!(output.stdout, b"bss-relocations-ok\n");
    }
    std::fs::remove_file(&path).unwrap();
    println!("cold_spawn::test_bss_relocations PASS");
}

/// Images the parser refuses are refused as requests, and as spawns through
/// std; sys-io goes on serving.
fn test_malformed_images(dir: &Path, requester: &mut Requester) {
    type Patch = fn(&mut Vec<u8>);
    let cases: [(&str, Patch); 7] = [
        ("phoff-past-end", |b| {
            let len = b.len() as u64;
            b[32..40].copy_from_slice(&len.to_le_bytes());
        }),
        ("no-phdrs", |b| {
            b[56..58].copy_from_slice(&0_u16.to_le_bytes())
        }),
        ("truncated", |b| b.truncate(100)),
        ("wrong-machine", |b| {
            b[18..20].copy_from_slice(&3_u16.to_le_bytes())
        }),
        ("filesz-over-memsz", |b| {
            let at = phdr(b, PT_LOAD);
            let memsz = u64_at(b, at + 40);
            b[at + 32..at + 40].copy_from_slice(&(memsz + 1).to_le_bytes());
        }),
        ("file-range-past-end", |b| {
            let at = phdr(b, PT_LOAD);
            let len = b.len() as u64;
            b[at + 8..at + 16].copy_from_slice(&len.to_le_bytes());
        }),
        ("write-execute", |b| {
            let at = phdr(b, PT_LOAD);
            b[at + 4..at + 8].copy_from_slice(&7_u32.to_le_bytes());
        }),
    ];
    let ours = our_capabilities();
    for (name, patch) in cases {
        let path = copy(dir, name, EXEC, patch);
        assert_eq!(
            requester.request(&path, ours, name),
            Err(moto_rt::Error::InvalidArgument),
            "{name}"
        );
        let err = child(&path, "digest")
            .stdout(Stdio::null())
            .status()
            .expect_err(name);
        assert_eq!(
            err.raw_os_error(),
            Some(moto_rt::E_INVALID_ARGUMENT as i32),
            "{name}: {err:?}"
        );
        std::fs::remove_file(&path).unwrap();
    }
    // sys-io is unharmed.
    let program = std::env::current_exe().unwrap();
    assert!(digest_of(&program).starts_with("image-ok "));
    println!("cold_spawn::test_malformed_images PASS");
}

/// The request itself: the handle is ours, the child is ours and carries the
/// name we gave it, a never-woken child can be killed, and our capabilities
/// bound the child's.
fn test_direct_request(dir: &Path, requester: &mut Requester) {
    let what = "cold_spawn::test_direct_request";
    let program = copy(dir, "direct", EXEC, |_| {});
    let ours = our_capabilities();
    let handle = SysHandle::from_u64(
        requester
            .request(&program, ours, "cold-spawn-direct")
            .unwrap(),
    );
    let pid = SysRay::process_pid(handle).unwrap();
    let mut info = [ProcessInfoV1::default(); 1];
    assert_eq!(ProcessInfoV1::list(pid, &mut info).unwrap(), 1);
    assert_eq!(info[0].pid, pid);
    assert_eq!(info[0].parent_pid, moto_sys::current_pid());
    assert_eq!(info[0].debug_name(), "cold-spawn-direct");

    // A capability the requester lacks is refused by the kernel, as the
    // requester's own; a System requester may grant anything.
    if ours & moto_sys::caps::CAP_SYS == 0 {
        assert_eq!(
            requester.request(
                &program,
                ours | moto_sys::caps::CAP_IO_MANAGER,
                "cold-spawn-denied"
            ),
            Err(moto_rt::Error::NotAllowed)
        );
    } else {
        println!("{what}: System requester, denial not tested");
    }

    kill_unstarted(handle, what);
    std::fs::remove_file(&program).unwrap();
    println!("{what} PASS");
}

/// Only a regular file the requester may read and execute is loaded.
fn test_unauthorized_entries(dir: &Path, requester: &mut Requester) {
    let ours = our_capabilities();
    assert_eq!(
        requester.request(dir, ours, "cold-spawn-directory"),
        Err(moto_rt::Error::InvalidArgument)
    );
    let unexecutable = copy(dir, "unexecutable", moto_rt::fs::PERM_READ, |_| {});
    assert_eq!(
        requester.request(&unexecutable, ours, "cold-spawn-unexecutable"),
        Err(moto_rt::Error::NotAllowed)
    );
    std::fs::remove_file(&unexecutable).unwrap();
    println!("cold_spawn::test_unauthorized_entries PASS");
}

/// A requester that closes its channel before the response: sys-io serves
/// the request and abandons the child, which would otherwise sit in the
/// requester's handle table, stopped, until the requester exits. Two
/// arrangements make it deterministic: the channel is closed only once the
/// child exists, so it is the handoff that fails and not the request, and
/// the response ring is full by then, so sys-io cannot send the response
/// before it finds the client gone.
fn test_abandoned_request(dir: &Path, requester: &mut Requester) {
    use moto_sdk::ipc::io_channel::QUEUE_SIZE;
    use moto_sdk::sys_io::api_fs;
    use std::time::{Duration, Instant};

    // Match sys-io's MAX_CONCURRENT_SPAWNS so parking all of them on a full
    // response ring also proves SpawnSlot is released before response delivery.
    const STALLED: usize = 8;
    let program = copy(dir, "abandoned", EXEC, |_| {});
    let path = program.to_str().unwrap().to_owned();
    let our_pid = moto_sys::current_pid();
    let name = "cold-spawn-abandoned";
    let listed_count = || {
        let mut processes = vec![ProcessInfoV1::default(); 1024];
        let count = ProcessInfoV1::list(moto_sys::stats::PID_SYSTEM, &mut processes).unwrap();
        processes[..count]
            .iter()
            .filter(|process| {
                process.parent_pid == our_pid
                    && process.active != 0
                    && process.debug_name().contains(name)
            })
            .count()
    };
    let wait_listed = |expected: usize, what: &str| {
        let deadline = Instant::now() + Duration::from_secs(10);
        while listed_count() != expected {
            assert!(Instant::now() < deadline, "{what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    };

    let requests_before = crate::tcp::read_sys_io_metric("spawn.requests");
    let client = &requester.client;
    let channel = requester.runtime.block_on(async {
        let (entry_id, _) = client.stat(&path).await.unwrap();
        let (sender, mut receiver) = moto_sdk::ipc::io_channel::connect(api_fs::FS_URL).unwrap();
        // One request answered: the connection is accepted and served.
        let mut msg = api_fs::metadata_msg_encode(entry_id);
        msg.id = 1;
        sender.send(msg).await.unwrap();
        let resp = receiver.recv().await.unwrap();
        assert_eq!(resp.id, 1);
        api_fs::metadata_resp_decode(resp, &sender).unwrap();
        // Responses nobody reads, as many as the ring holds.
        for id in 2..2 + QUEUE_SIZE {
            let mut msg = api_fs::metadata_msg_encode(entry_id);
            msg.id = id;
            sender.send(msg).await.unwrap();
        }
        for idx in 0..STALLED as u64 {
            let page = sender.alloc_page(u64::MAX).await.unwrap();
            let mut msg = api_fs::spawn_msg_encode(
                &SpawnRequest {
                    entry_id,
                    capabilities: our_capabilities(),
                    detached: false,
                    debug_name: name.to_owned(),
                },
                page,
            );
            msg.id = 2 + QUEUE_SIZE + idx;
            sender.send(msg).await.unwrap();
        }
        (sender, receiver)
    });
    wait_listed(STALLED, "sys-io did not build all stalled children");
    assert!(crate::tcp::read_sys_io_metric("spawn.requests") >= requests_before + STALLED as u64);
    // An independent requester must still spawn while STALLED sends are parked.
    let unblocked = SysHandle::from_u64(
        requester
            .request(&program, our_capabilities(), "cold-spawn-unblocked")
            .unwrap(),
    );
    kill_unstarted(unblocked, "cold-spawn-unblocked");
    // Gone before any response can be delivered.
    drop(channel);
    wait_listed(
        0,
        "an abandoned child remains, held by a handle its requester never learned",
    );
    std::fs::remove_file(&program).unwrap();
    println!("cold_spawn::test_abandoned_request PASS");
}

/// Capabilities, detached permission, and debug_name/URL bounds are validated
/// before sys-io checks file permissions, parses ELF headers, or maps memory.
fn test_upfront_spawn_admission(requester: &mut Requester) {
    use moto_sdk::io::fs::AccessPermissions;
    use moto_sys::caps::{CAP_LOG, CAP_SPAWN, MOTOR_OS_CAPS_ENV_KEY};

    let pid = moto_sys::current_pid();
    let not_elf = crate::none_temp_path(&format!("systest-spawn-not-elf-{pid}"));
    let unexec = crate::none_temp_path(&format!("systest-spawn-unexec-{pid}"));

    // Transition the caller's role Rw -> Rx first so granting Rx to None
    // preserves None <= Interactive <= System under System, Interactive, and None.
    std::fs::write(&not_elf, b"not-an-elf-image").unwrap();
    moto_rt::fs::set_perm(not_elf.to_str().unwrap(), EXEC).unwrap();
    let s = not_elf.to_str().unwrap().to_owned();
    let client = &requester.client;
    requester.runtime.block_on(async {
        let (id, _) = client.stat(&s).await.unwrap();
        let mut perms = client.metadata(id).await.unwrap().permissions().unwrap();
        if perms.none != AccessPermissions::Rx {
            if !perms.interactive.can_narrow_to(AccessPermissions::Rx) {
                perms.interactive = AccessPermissions::Rx;
            }
            perms.none = AccessPermissions::Rx;
            client.set_all_permissions(id, perms).await.unwrap();
        }
    });

    // Narrowing the caller's role to R cascades to lower roles, so None sees R.
    std::fs::write(&unexec, b"not-an-elf-image").unwrap();
    moto_rt::fs::set_perm(unexec.to_str().unwrap(), moto_rt::fs::PERM_READ).unwrap();

    let mut masks = vec![0_u64, CAP_SPAWN];
    if crate::has_interactive() && crate::has_cap_log() {
        masks.push(CAP_SPAWN | CAP_LOG);
    }
    let program = std::env::current_exe().unwrap();
    for child_caps in masks {
        let output = child(&program, "admission-check")
            .args([&not_elf, &unexec])
            .env(MOTOR_OS_CAPS_ENV_KEY, format!("0x{child_caps:x}"))
            .output()
            .unwrap();
        assert!(output.status.success(), "caps={child_caps:#x}: {output:?}");
        assert_eq!(output.stdout, b"admission-ok\n");
    }

    std::fs::remove_file(&not_elf).unwrap();
    std::fs::remove_file(&unexec).unwrap();
    println!("cold_spawn::test_upfront_spawn_admission PASS");
}

/// Emits x86-64 code verifying each `(addr, expected)` u64 plus zero-init and
/// writability of `probe_addr`, exiting 0 on pass or the 1-based failing step.
fn emit_bss_check_code(checks: &[(u64, u64)], probe_addr: u64) -> Vec<u8> {
    let (mut code, mut jnes) = (vec![0xbf, 1, 0, 0, 0], Vec::new()); // mov edi, 1
    let mut cmp_or_fail = |code: &mut Vec<u8>, addr: u64, val: u64, write_first: bool| {
        code.extend_from_slice(&[0x48, 0xb9]); // mov rcx, addr
        code.extend_from_slice(&addr.to_le_bytes());
        code.extend_from_slice(&[0x48, 0xba]); // mov rdx, val
        code.extend_from_slice(&val.to_le_bytes());
        if write_first {
            code.extend_from_slice(&[0x48, 0x89, 0x11]); // mov [rcx], rdx
        }
        code.extend_from_slice(&[0x48, 0x39, 0x11, 0x0f, 0x85, 0, 0, 0, 0]); // cmp [rcx], rdx; jne
        jnes.push(code.len() - 4);
        code.extend_from_slice(&[0xff, 0xc7]); // inc edi
    };
    for &(addr, expected) in checks {
        cmp_or_fail(&mut code, addr, expected, false);
    }
    cmp_or_fail(&mut code, probe_addr, 0, false);
    cmp_or_fail(&mut code, probe_addr, 0x5a5a_a5a5_1234_5678, true);
    code.extend_from_slice(&[0x31, 0xff]); // xor edi, edi
    let exit_off = code.len();
    for patch in jnes {
        let rel = (exit_off as i32) - ((patch + 4) as i32);
        code[patch..patch + 4].copy_from_slice(&rel.to_le_bytes());
    }
    let exit_nr =
        ((moto_sys::syscalls::SYS_CPU as u64) << 56) | ((SysCpu::OP_EXIT_PROCESS as u64) << 48);
    code.extend_from_slice(&[0x48, 0xb8]);
    code.extend_from_slice(&exit_nr.to_le_bytes());
    code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]); // syscall; ud2
    code
}

/// Writes an ELF64 x86-64 PIE header, program headers, and optional RELA
/// `PT_DYNAMIC` table into `buf`.
fn write_elf_headers(
    buf: &mut [u8],
    entry: u64,
    phdrs: &[(u32, u32, u64, u64, u64, u64)],
    rela_dyn: Option<(usize, u64, u64)>,
) {
    buf[0..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    buf[16..24].copy_from_slice(&[3, 0, 62, 0, 1, 0, 0, 0]); // ET_DYN, EM_X86_64, v1
    buf[24..32].copy_from_slice(&entry.to_le_bytes());
    buf[32..40].copy_from_slice(&64_u64.to_le_bytes());
    buf[54..56].copy_from_slice(&56_u16.to_le_bytes());
    buf[56..58].copy_from_slice(&(phdrs.len() as u16).to_le_bytes());
    for (idx, &(ty, fl, off, va, f, m)) in phdrs.iter().enumerate() {
        let at = 64 + idx * 56;
        buf[at..at + 4].copy_from_slice(&ty.to_le_bytes());
        buf[at + 4..at + 8].copy_from_slice(&fl.to_le_bytes());
        for (o, v) in [(8, off), (16, va), (32, f), (40, m), (48, 4096)] {
            buf[at + o..at + o + 8].copy_from_slice(&v.to_le_bytes());
        }
    }
    if let Some((dyn_off, rela_va, relasz)) = rela_dyn {
        for (i, (tag, val)) in [(7_u64, rela_va), (8, relasz), (9, 24), (0, 0)]
            .into_iter()
            .enumerate()
        {
            let at = dyn_off + i * 16;
            buf[at..at + 8].copy_from_slice(&tag.to_le_bytes());
            buf[at + 8..at + 16].copy_from_slice(&val.to_le_bytes());
        }
    }
}

/// Builds a tiny (< 1 MiB) ELF64 x86-64 PIE with a code segment, `extra_loads`
/// `(offset, vaddr, filesz, memsz)` R+W segments, and optional relocations.
fn build_tiny_elf(
    code: &[u8],
    extra_loads: &[(u64, u64, u64, u64)],
    relocs: &[(u64, u64)],
) -> Vec<u8> {
    const CODE_VADDR: u64 = 0x1000;
    let phnum = 1 + extra_loads.len() + usize::from(!relocs.is_empty());
    let code_off = 64 + phnum * 56;
    let rela_off = (code_off + code.len()).next_multiple_of(8);
    let rela_size = (relocs.len() * 24) as u64;
    let dyn_off = rela_off + rela_size as usize;
    let dyn_size: u64 = if relocs.is_empty() { 0 } else { 4 * 16 };
    let seg0_filesz = dyn_off as u64 + dyn_size;
    assert!(seg0_filesz < 4096);

    let file_len = extra_loads
        .iter()
        .fold(seg0_filesz, |acc, &(off, _, fsz, _)| acc.max(off + fsz)) as usize;
    let mut phdrs = vec![(PT_LOAD, 5, 0, CODE_VADDR, seg0_filesz, seg0_filesz)];
    phdrs.extend(
        extra_loads
            .iter()
            .map(|&(off, va, fsz, msz)| (PT_LOAD, 6, off, va, fsz, msz)),
    );
    let rela_dyn = (!relocs.is_empty()).then(|| {
        let off = dyn_off as u64;
        phdrs.push((PT_DYNAMIC, 6, off, CODE_VADDR + off, dyn_size, dyn_size));
        (dyn_off, CODE_VADDR + rela_off as u64, rela_size)
    });
    let mut elf = vec![0_u8; file_len];
    write_elf_headers(&mut elf, CODE_VADDR + code_off as u64, &phdrs, rela_dyn);
    for (i, &(dst, addend)) in relocs.iter().enumerate() {
        let at = rela_off + i * 24;
        elf[at..at + 8].copy_from_slice(&dst.to_le_bytes());
        elf[at + 8..at + 16].copy_from_slice(&8_u64.to_le_bytes());
        elf[at + 16..at + 24].copy_from_slice(&addend.to_le_bytes());
    }
    elf[code_off..code_off + code.len()].copy_from_slice(code);
    elf
}

fn write_executable(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    moto_rt::fs::set_perm(path.to_str().unwrap(), EXEC).unwrap();
    path
}

/// Verifies < 1 MiB ELFs with 2 GiB BSS tails keep resident memory small,
/// release executable locks immediately, execute relocations + demand-zero BSS
/// after unlink, and reject custom-region, out-of-region, and overlapping-phdr
/// eager amplification payloads.
fn test_small_elf_large_bss(dir: &Path, requester: &mut Requester) {
    const DATA_VADDR: u64 = 0x10000;
    const TWO_GIB: u64 = 2 << 30;
    let probe = DATA_VADDR + (512 << 20);
    let relocs = [
        (DATA_VADDR + 0xffc, 0x1122_3344_5566_7788),
        (DATA_VADDR + 0x2ffc, 0x8877_6655_4433_2211),
        (DATA_VADDR + (1 << 30) + 16, 0xabcd_ef01_2345_6789),
    ];

    for (name, load, relocs) in [
        (
            "small-2gib-bss-reloc",
            (4096, DATA_VADDR, 4096, TWO_GIB),
            &relocs[..],
        ),
        (
            "small-2gib-bss-noncongruent",
            (0x100, DATA_VADDR, 0, TWO_GIB),
            &[][..],
        ),
    ] {
        let path = write_executable(
            dir,
            name,
            &build_tiny_elf(&emit_bss_check_code(relocs, probe), &[load], relocs),
        );
        let handle = SysHandle::from_u64(requester.request(&path, 0, name).unwrap());
        let resident = crate::memory::kernel_metric_at(
            "memory_resident",
            SysRay::process_pid(handle).unwrap(),
        );
        // Debug rt.vdso (~2 MiB, mapped both raw and loaded) puts baseline
        // child resident memory around ~4 MiB; an eager 2 GiB BSS would blow past 16 MiB.
        assert!(resident < 16 << 20, "{name}: {resident} resident bytes");
        // Unlinking before wake proves zero ExecLocks retention and in-kernel zero-fill.
        std::fs::remove_file(&path).unwrap();
        let main = SysObj::get(handle, SysObj::F_WAKE_PEER, "main_thread").unwrap();
        crate::raw_spawn::wait_exit(handle, name);
        assert_eq!(SysRay::process_status(handle).unwrap(), Some(0));
        SysObj::put(main).unwrap();
        SysObj::put(handle).unwrap();
    }

    // Reject huge custom-region BSS, out-of-region PT_LOAD, and 63x overlapping non-congruent loads.
    let overlap: Vec<_> = (0..63_u64)
        .map(|i| (1, DATA_VADDR + i * 0x20000, 65535, 65535))
        .collect();
    for (name, loads, expected) in [
        (
            "custom-2gib-bss",
            vec![(
                0,
                moto_sys::CUSTOM_USERSPACE_REGION_START + (1 << 30),
                0,
                TWO_GIB,
            )],
            moto_rt::Error::OutOfMemory,
        ),
        (
            "out-of-region",
            vec![(0, moto_sys::USERSPACE_REGION_END, 0, 4096)],
            moto_rt::Error::InvalidArgument,
        ),
        (
            "overlapping-noncongruent",
            overlap,
            moto_rt::Error::OutOfMemory,
        ),
    ] {
        let path = write_executable(dir, name, &build_tiny_elf(&[0xc3], &loads, &[]));
        assert_eq!(requester.request(&path, 0, name), Err(expected), "{name}");
        std::fs::remove_file(&path).unwrap();
    }
    println!("cold_spawn::test_small_elf_large_bss PASS");
}

/// Writes a sparse ELF64 PIE whose RELA table occupies a congruent read-only
/// segment at offset 0x1000 (vaddr 0x2000), leaving unpopulated records as
/// MemFs zero holes (`R_X86_64_NONE`).
fn write_sparse_rela_elf(
    dir: &Path,
    name: &str,
    code: &[u8],
    rela_seg_size: u64,
    relasz: u64,
    data_segs: &[(u64, u64, u64, u64)],
    sparse_relocs: &[(u64, u64, u64)],
) -> PathBuf {
    let dyn_off = 64 + (3 + data_segs.len()) * 56;
    let code_off = dyn_off + 64;
    assert!(code_off + code.len() <= 4096);

    let mut phdrs = vec![
        (PT_LOAD, 5, 0, 0x1000, 4096, 4096),
        (PT_LOAD, 4, 0x1000, 0x2000, rela_seg_size, rela_seg_size),
    ];
    phdrs.extend(
        data_segs
            .iter()
            .map(|&(o, v, f, m)| (PT_LOAD, 6, o, v, f, m)),
    );
    phdrs.push((
        PT_DYNAMIC,
        6,
        dyn_off as u64,
        0x1000 + dyn_off as u64,
        64,
        64,
    ));

    let mut page0 = [0_u8; 4096];
    write_elf_headers(
        &mut page0,
        0x1000 + code_off as u64,
        &phdrs,
        Some((dyn_off, 0x2000, relasz)),
    );
    page0[code_off..code_off + code.len()].copy_from_slice(code);

    let file_size = data_segs
        .iter()
        .fold(0x1000 + rela_seg_size, |acc, &(o, _, f, _)| acc.max(o + f));
    let path = dir.join(name);
    let mut file = std::fs::File::create(&path).unwrap();
    file.write_all(&page0).unwrap();
    file.set_len(file_size).unwrap();
    for &(idx, dst, addend) in sparse_relocs {
        let mut rec = [0_u8; 24];
        rec[0..8].copy_from_slice(&dst.to_le_bytes());
        rec[8..16].copy_from_slice(&8_u64.to_le_bytes()); // R_X86_64_RELATIVE.
        rec[16..24].copy_from_slice(&addend.to_le_bytes());
        file.seek(SeekFrom::Start(0x1000 + idx * 24)).unwrap();
        file.write_all(&rec).unwrap();
    }
    file.flush().unwrap();
    drop(file);
    moto_rt::fs::set_perm(path.to_str().unwrap(), EXEC).unwrap();
    path
}

/// Verifies oversized sparse `DT_RELASZ` tables are rejected upfront and that
/// multi-megabyte sparse `R_X86_64_NONE` + interleaved multi-segment
/// `R_X86_64_RELATIVE` tables scan and demand-page cleanly.
fn test_sparse_rela_bounds(dir: &Path, requester: &mut Requester) {
    for (name, seg_size, relasz) in [
        (
            "rela-over-cap",
            (64 << 20) + 4096,
            ((64 << 20) / 24 + 1) * 24,
        ),
        (
            "rela-1tib-sparse",
            (1_u64 << 40) - 0x2000,
            ((1_u64 << 40) - 0x2000) / 24 * 24,
        ),
    ] {
        let path = write_sparse_rela_elf(dir, name, &[0xc3], seg_size, relasz, &[], &[]);
        assert_eq!(
            requester.request(&path, 0, name),
            Err(moto_rt::Error::InvalidArgument),
            "{name}"
        );
        std::fs::remove_file(&path).unwrap();
    }

    // 6 MiB RELA table = 262,144 records (mostly MemFs holes). Interleave a
    // higher writable segment at idx 1 between two DATA_VADDR page-0 relocs to
    // exercise `pager::relocate`'s segment-bound early-exit guard, then fault
    // page 0 -> page 2 -> page 1 -> HIGH_VADDR -> BSS (each with window = 1).
    const RELA_BYTES: u64 = 6 << 20;
    const RECORDS: u64 = RELA_BYTES / 24;
    const DATA_VADDR: u64 = 0x70_0000;
    const HIGH_VADDR: u64 = 0x80_0000;
    let relocs = [
        (0, DATA_VADDR + 0x10, 0x1122_3344_5566_7788),
        (1, HIGH_VADDR + 0x10, 0x4455_6677_8899_aabb),
        (2, DATA_VADDR + 0x20, 0x5566_7788_99aa_bbcc),
        (3, DATA_VADDR + 0x1000, 0x2233_4455_6677_8899),
        (RECORDS - 1, DATA_VADDR + 0x2010, 0x3344_5566_7788_99aa),
    ];
    let checks = [
        (DATA_VADDR + 0x10, 0x1122_3344_5566_7788),
        (DATA_VADDR + 0x20, 0x5566_7788_99aa_bbcc),
        (DATA_VADDR + 0x2010, 0x3344_5566_7788_99aa),
        (DATA_VADDR + 0x1000, 0x2233_4455_6677_8899),
        (HIGH_VADDR + 0x10, 0x4455_6677_8899_aabb),
    ];
    let valid = write_sparse_rela_elf(
        dir,
        "sparse-6mib-rela",
        &emit_bss_check_code(&checks, DATA_VADDR + 0x3010),
        RELA_BYTES,
        RELA_BYTES,
        &[
            (0x1000 + RELA_BYTES, DATA_VADDR, 0x3000, 0x4000),
            (0, HIGH_VADDR, 0, 0x1000),
        ],
        &relocs,
    );
    let handle = SysHandle::from_u64(requester.request(&valid, 0, "sparse-6mib-rela").unwrap());
    let main = SysObj::get(handle, SysObj::F_WAKE_PEER, "main_thread").unwrap();
    crate::raw_spawn::wait_exit(handle, "sparse-6mib-rela");
    assert_eq!(SysRay::process_status(handle).unwrap(), Some(0));
    SysObj::put(main).unwrap();
    SysObj::put(handle).unwrap();
    std::fs::remove_file(&valid).unwrap();
    println!("cold_spawn::test_sparse_rela_bounds PASS");
}

pub fn run_all_tests() {
    run_tests();
    println!("cold_spawn::run_all_tests PASS");
}

/// Repeat beside unrelated workloads without driving them to the memory floor.
pub fn run_soak_tests() {
    run_tests();
    println!("paging-soak PASS");
}

fn run_tests() {
    let dir = crate::temp_path(&format!("systest-cold-spawn-{}", moto_sys::current_pid()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();

    test_image_contents();
    test_concurrent_launches(&dir);
    test_executable_lock(&dir);
    test_write_race(&dir);
    test_killed_child_unlocks(&dir);
    test_kill_during_startup(&dir);
    test_exit_while_faulting(&dir);
    if crate::has_cap_log() {
        test_syscall_buffer("syscall-buffer");
        test_syscall_buffer("syscall-zero");
    }
    test_high_segment(&dir);
    test_relocation_fallbacks(&dir);
    test_bss_relocations(&dir);
    let mut requester = Requester::new();
    test_malformed_images(&dir, &mut requester);
    test_direct_request(&dir, &mut requester);
    test_unauthorized_entries(&dir, &mut requester);
    test_upfront_spawn_admission(&mut requester);
    test_small_elf_large_bss(&dir, &mut requester);
    test_sparse_rela_bounds(&dir, &mut requester);
    test_abandoned_request(&dir, &mut requester);
    drop(requester);

    std::fs::remove_dir_all(&dir).unwrap();
}
