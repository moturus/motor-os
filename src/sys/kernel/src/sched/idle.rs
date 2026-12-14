//! The scheduler's last check before halting and the matching publication
//! by a CPU posting to the global queue.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

// Keep idle transitions off the queue lock's cache line.
#[derive(Default)]
#[repr(align(64))]
pub(super) struct IdleCpus(AtomicU64);

impl IdleCpus {
    pub(super) fn enter(&self, cpu: u8) {
        self.0.fetch_or(1 << cpu, Ordering::SeqCst);
    }

    pub(super) fn leave(&self, cpu: u8) {
        self.0.fetch_and(!(1 << cpu), Ordering::Release);
    }

    pub(super) fn mask(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }

    // Pair with enter() followed by has_ready_work(). If a CPU missed
    // this increment before hlt, its bit is already visible to the poster.
    pub(super) fn post_global(&self, global: &AtomicU32) -> u64 {
        global.fetch_add(1, Ordering::SeqCst);
        self.0.load(Ordering::SeqCst)
    }
}

// First idle CPU at or after the placement hint, wrapping around to CPU 0.
pub(super) fn first_cpu(mask: u64, start: u8) -> Option<u8> {
    if mask == 0 {
        return None;
    }
    let from_start = mask & (u64::MAX << start);
    let candidates = if from_start != 0 { from_start } else { mask };
    Some(candidates.trailing_zeros() as u8)
}

pub(super) fn has_ready_work(wake: &AtomicBool, local: &AtomicU32, global: &AtomicU32) -> bool {
    wake.load(Ordering::SeqCst)
        || local.load(Ordering::SeqCst) != 0
        || global.load(Ordering::SeqCst) != 0
}
