//! Tests that read page translations.
//!
//! `SysMem::virt_to_phys` answers only System processes and the IO manager,
//! so what `systest` used to check with it is checked here, by sys-io itself.
//! See [`crate::self_test`] for when these run.
//!
//! sys-io's other threads map and unmap all the time: a test here may rely on
//! its own live mappings, but not on an address staying unused once freed.

mod checked_copy_in;
mod executable_memory;
pub(crate) mod mem_blocks;
mod sparse;
mod virtio;

// The virtio tests log an error for every queue they drop, more than the
// console takes at once. They go first, so that it has caught up by the time
// a failure is reported.
pub(crate) const SELF_TESTS: &[&[crate::self_test::SelfTest]] = &[
    virtio::TESTS,
    checked_copy_in::TESTS,
    executable_memory::TESTS,
    sparse::TESTS,
];

/// A failed syscall as a test failure that names the calling line.
#[track_caller]
fn ok<T>(result: Result<T, moto_rt::ErrorCode>) -> Result<T, String> {
    let at = std::panic::Location::caller();
    result.map_err(|err| format!("{at}: error {err}"))
}
