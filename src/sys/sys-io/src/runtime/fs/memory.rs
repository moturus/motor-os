//! Memfs physical-memory limit and reactive cache reclamation.
use memfs::FreeBlockCache;
use moto_sdk::sys_io::api_fs::{self, MountKind};
use std::cell::RefCell;
use std::io::{ErrorKind, Result};

#[derive(Default)]
pub(crate) struct FreeCaches(RefCell<Vec<FreeBlockCache>>);

impl FreeCaches {
    pub(crate) fn add(&self, cache: FreeBlockCache) {
        self.0.borrow_mut().push(cache);
    }

    pub(crate) fn reclaim(&self) {
        for cache in self.0.borrow().iter() {
            cache.release_free_blocks();
        }
    }

    pub(crate) fn reclaim_if_pressured(&self) {
        if moto_sys::low_memory() {
            self.reclaim();
        }
    }

    /// Re-evaluate the relevant signal exactly once after reclaiming. This
    /// runs before an operation, without FS locks, and never replays work.
    pub(crate) fn refused(&self, mut free_pages: impl FnMut() -> u64) -> bool {
        if free_pages() >= moto_sys::LOW_MEMORY_PAGES {
            return false;
        }
        self.reclaim();
        free_pages() < moto_sys::LOW_MEMORY_PAGES
    }

    // The 4 MiB limit applies to every guest size.
    pub(super) fn check(&self, stats: &super::stats::FsStats) -> Result<()> {
        if !self.refused(moto_sys::free_pages) {
            return Ok(());
        }
        stats.memory_refused.set(stats.memory_refused.get() + 1);
        Err(ErrorKind::StorageFull.into())
    }
}

pub(crate) fn needs_memory(command: u16, destination: MountKind) -> bool {
    destination == MountKind::MemFs
        && matches!(
            command,
            api_fs::CMD_WRITE
                | api_fs::CMD_CREATE_FILE
                | api_fs::CMD_CREATE_DIR
                | api_fs::CMD_CREATE_WITH_PERMISSIONS
                | api_fs::CMD_MOVE_ENTRY
                | api_fs::CMD_MOVE_NOREPLACE
                | api_fs::CMD_COPY_FILE_RANGE
        )
}

pub(crate) fn default_capacity(ram: u64) -> u64 {
    (ram & !((1 << 24) - 1))
        .saturating_sub(16 << 20)
        .max(8 << 20)
}

pub(crate) fn cache_capacity(ram: u64) -> u64 {
    if ram >= 256 << 20 {
        (ram / 20).max(16 << 20)
    } else if ram >= 128 << 20 {
        8 << 20
    } else if ram >= 64 << 20 {
        4 << 20
    } else {
        2 << 20
    }
}
