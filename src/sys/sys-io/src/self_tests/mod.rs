//! sys-io's own unit tests, run inside a live sys-io.
//!
//! sys-io cannot be tested on the host: `moto-async` refuses to build off a
//! Motor target, and nothing runs a Motor-target `cargo test`. Isolated cases
//! run here at debug boot; the two cases that write to live mounts run through
//! `systest live-filesystem-tests` on a disposable debug image.
//!
//! Kernel and virtqueue tests live here too because `SysMem::virt_to_phys`
//! answers only System processes and the IO manager.
//!
//! A test returns its failure rather than asserting, so that one failure does
//! not hide the rest: all of them are logged, and then sys-io stops.
//!
//! The tests run on the main thread while the runtime thread serves the
//! system. A test that builds its own runtime must leave alone what the
//! process has only one of, such as the kernel's pager queue.

mod checked_copy_in;
mod core;
mod executable_memory;
pub(crate) mod fs;
mod mem_blocks;
mod net;
mod sparse;
mod virtio;

/// A named test. Returning `Err` fails it; the string is what the caller sees.
pub(super) type SelfTest = (&'static str, fn() -> Result<(), String>);

/// `assert_eq!` that reports instead of aborting sys-io.
macro_rules! st_assert_eq {
    ($left:expr, $right:expr) => {{
        let (left, right) = ($left, $right);
        if left != right {
            return Err(format!("{}:{}: {left:?} != {right:?}", file!(), line!()));
        }
    }};
}

/// `assert!` that reports instead of aborting sys-io.
macro_rules! st_assert {
    ($cond:expr) => {{
        if !$cond {
            return Err(format!(
                "{}:{}: `{}` is false",
                file!(),
                line!(),
                stringify!($cond)
            ));
        }
    }};
}

pub(super) use {st_assert, st_assert_eq};

/// A failed syscall as a test failure that names the calling line.
#[track_caller]
fn ok<T>(result: Result<T, moto_rt::ErrorCode>) -> Result<T, String> {
    let at = std::panic::Location::caller();
    result.map_err(|err| format!("{at}: error {err}"))
}

/// Run the one test that needs a quiet system, before sys-io starts anything.
/// A failure stops sys-io like any other.
pub(crate) fn run_before_boot() {
    if let Err(err) = mem_blocks::placement() {
        panic!("sys-io self-test 'mem_blocks::placement' FAILED: {err}");
    }
}

/// Run the isolated boot self-tests. A failure stops sys-io, and with it the VM:
/// a debug boot with a failing test must not look like a working one.
pub(crate) fn run_at_boot() {
    let (mut tests_run, mut failures) = (0_u32, 0_u32);
    // The panic repeats what failed: the console can drop the lines above it.
    let mut failed = String::new();
    // Some tests drive error paths, whose WARN and ERROR lines land in the
    // kernel log between this line and the summary.
    log::info!("sys-io self-test: start; warnings and errors up to the summary are expected");

    // The virtio tests log an error for every queue they drop, more than the
    // console takes at once. They go first, so that it has caught up by the
    // time a failure is reported.
    let kernel_tests: &[&[SelfTest]] = &[
        virtio::TESTS,
        checked_copy_in::TESTS,
        executable_memory::TESTS,
        sparse::TESTS,
    ];

    for (name, test) in kernel_tests
        .iter()
        .chain(net::TESTS)
        .chain(fs::TESTS)
        .chain(core::TESTS)
        .copied()
        .flatten()
    {
        tests_run += 1;
        if let Err(err) = test() {
            failures += 1;
            log::error!("sys-io self-test '{name}' FAILED: {err}");
            failed.push_str(&format!(" [{name}: {err}]"));
        }
    }

    log::info!("sys-io self-test: {tests_run} run, {failures} failed");
    assert!(
        failures == 0,
        "sys-io self-test: {failures} of {tests_run} failed:{failed}"
    );
}
