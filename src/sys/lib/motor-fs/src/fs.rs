//! Motor FS.
//!
//! Note: it is relatively easy to corrupt the FS by crafting file data blocks
//!       to resemble dir entry or tree blocks, and then issue operations like
//!       insert/delete. This should be fixed at a higher (OS?) level.

use async_trait::async_trait;
use moto_sdk::async_fs::Need;
use moto_sdk::async_fs::block_cache::BlockCache;
use moto_sdk::async_fs::{AsyncBlockDevice, BLOCK_SIZE, FileSystem};
use moto_sdk::async_fs::{EntryId, EntryKind, Role, RolePermissions};
use std::io::ErrorKind;
use std::io::Result;

#[cfg(not(target_os = "motor"))]
use moto_sdk::iobuf::IoBuf;
#[cfg(target_os = "motor")]
use moto_sdk::iobuf::VirtioIoBuf as IoBuf;

use crate::{
    DirEntryBlock, EntryIdInternal, INLINE_CAPACITY, INLINE_DATA_OFFSET, MAX_BLOCKS_IN_TXN_LOG,
    MAX_FILE_SIZE, RESERVED_BLOCKS, ROOT_DIR_ID_INTERNAL, Superblock, Txn, dir_entry,
    validate_filename,
};

pub const PARTITION_ID: u8 = 0x2e;

const CACHE_SIZE: usize = 4096; // 16MB.

#[cfg(test)]
pub const MAX_FLUSH_DELAY_MS: u64 = 50;

#[cfg(not(test))]
pub const MAX_FLUSH_DELAY_MS: u64 = 500;

/// Slots in [`MotorFs::lookup_cursors`]: how many files can have an active
/// sequential-lookup cursor at once (concurrent streams beyond this thrash,
/// costing only the full tree walk they would do anyway).
const LOOKUP_CURSORS: usize = 4;

pub struct MotorFs<BD: AsyncBlockDevice + 'static> {
    block_cache: moto_sdk::async_fs::block_cache::BlockCache<BD>,
    error: Result<()>,

    txn_logger: crate::txn_log::TxnLogger,

    /// Sequential-read accelerator: (file entry id, tree leaf block) of
    /// recent data-block lookups, so the next lookup for a nearby key reads
    /// the leaf directly instead of walking the tree from the root. Every
    /// mutating transaction clears this (see `Txn::drop`), so a cursor is
    /// only ever used while the tree is unchanged since it was set — which
    /// makes trusting the cached leaf sound even across cache eviction
    /// (re-reading the block from the device yields the same committed leaf).
    ///
    /// The key is the full [`EntryIdInternal`], not just its block number:
    /// block numbers are re-used, and the fast path below skips the
    /// `validate_entry` check that every other lookup performs, so dropping
    /// the generation here would make the cache ABA-vulnerable.
    lookup_cursors:
        core::cell::RefCell<[Option<(EntryIdInternal, crate::BlockNo)>; LOOKUP_CURSORS]>,
    /// Round-robin replacement position for `lookup_cursors`.
    lookup_cursor_next: core::cell::Cell<usize>,
    /// Bumped by every invalidation, so a cursor computed before an
    /// invalidation is not stored after it (the tree walk below awaits).
    lookup_cursor_epoch: core::cell::Cell<u64>,
}

impl<BD: AsyncBlockDevice + 'static> MotorFs<BD> {
    #[inline(always)]
    pub fn check_err(&self) -> Result<()> {
        match &self.error {
            Ok(_) => self.block_cache.check_write_error(),
            Err(err) => Err(err.kind().into()),
        }
    }

    /// The internal form of an entry id supplied by a caller, who may pass any
    /// value. `ROOT_ID` means the root directory. Block numbers that no entry
    /// can have are refused here, before they reach the block cache: the
    /// superblock, the transaction log and anything past the device. A wrong
    /// generation, or a block holding something other than an entry, is
    /// caught by `validate_entry` once the block is read.
    fn internal_id(&self, entry_id: EntryId) -> Result<EntryIdInternal> {
        if entry_id == moto_sdk::async_fs::ROOT_ID {
            return Ok(ROOT_DIR_ID_INTERNAL);
        }
        let id: EntryIdInternal = entry_id.into();
        let txn_log_start = self.block_cache.total_blocks() - MAX_BLOCKS_IN_TXN_LOG as u64;
        if id.block_no() == 0 || id.block_no() >= txn_log_start {
            return Err(ErrorKind::InvalidInput.into());
        }
        Ok(id)
    }

    #[cfg(all(feature = "image-admin", target_os = "linux"))]
    pub async fn set_all_permissions_image_admin(
        &mut self,
        caller: Role,
        entry_id: EntryId,
        permissions: RolePermissions,
    ) -> Result<()> {
        self.check_err()?;
        let entry_id = self.internal_id(entry_id)?;
        Txn::do_set_all_permissions_image_admin_txn(self, caller, entry_id, permissions).await
    }

    /// Give `entry_id` the permissions, timestamps and user extensions of
    /// `source` (an entry of another filesystem); kind and size are kept.
    #[cfg(all(feature = "image-admin", target_os = "linux"))]
    pub async fn copy_metadata_image_admin(
        &mut self,
        caller: Role,
        entry_id: EntryId,
        source: &moto_sdk::async_fs::Metadata,
    ) -> Result<()> {
        self.check_err()?;
        let entry_id = self.internal_id(entry_id)?;
        Txn::do_copy_metadata_image_admin_txn(self, caller, entry_id, source).await
    }

    /// Mode-E access enforcement: require that `role` holds the `need`
    /// permission on `entry_id`, keyed off the entry's own per-role permission
    /// byte. `r` gates `w` and `x`, so a write/execute check also implies read.
    /// Directory traversal/listing needs `Execute`; file read/write need
    /// `Read`/`Write`. See PERMISSIONS_DESIGN.md §5.
    async fn require_access(
        &self,
        role: Role,
        entry_id: EntryIdInternal,
        need: Need,
    ) -> Result<()> {
        let block = self
            .block_cache
            .get_block(entry_id.block_no())
            .await?
            .clone();
        dir_entry!(block).validate_entry(entry_id)?;
        let metadata = *dir_entry!(block).metadata();
        Self::check_access(&metadata, role, entry_id, need)
    }

    /// Runtime permission changes are gated like deletion: by `caller`'s write
    /// on the entry's current parent. Only System may change the root. The
    /// setters hold `&mut self`, so the parent cannot change before their
    /// transaction commits.
    async fn require_chmod_authority(&self, caller: Role, entry_id: EntryIdInternal) -> Result<()> {
        match self.get_parent(caller, entry_id.into()).await? {
            Some(parent) => {
                self.require_access(caller, parent.into(), Need::Write)
                    .await
            }
            None if caller == Role::System => Ok(()),
            None => Err(ErrorKind::PermissionDenied.into()),
        }
    }

    /// The permission check of [`Self::require_access`] on already-fetched
    /// entry metadata — hot paths that hold the entry block avoid fetching it
    /// a second time.
    fn check_access(
        metadata: &moto_sdk::async_fs::Metadata,
        role: Role,
        entry_id: EntryIdInternal,
        need: Need,
    ) -> Result<()> {
        moto_sdk::async_fs::check_access(metadata, role, need).inspect_err(|_| {
            log::debug!("access denied: {role:?} on {entry_id:?}");
        })
    }

    /// Drop all sequential-lookup cursors. Called by every mutating
    /// transaction (committed or aborted): cursors are only valid while the
    /// tree is unchanged.
    pub(crate) fn invalidate_lookup_cursors(&self) {
        *self.lookup_cursors.borrow_mut() = [None; LOOKUP_CURSORS];
        self.lookup_cursor_epoch
            .set(self.lookup_cursor_epoch.get().wrapping_add(1));
    }

    fn lookup_cursor(&self, file_id: EntryIdInternal) -> Option<crate::BlockNo> {
        self.lookup_cursors
            .borrow()
            .iter()
            .flatten()
            .find(|(file, _)| *file == file_id)
            .map(|(_, leaf)| *leaf)
    }

    fn remember_lookup_cursor(&self, file_id: EntryIdInternal, leaf_block_no: crate::BlockNo) {
        if file_id.block_no == leaf_block_no {
            // The "leaf" is the root node in the entry block itself: a full
            // walk is already a single cached-block read, nothing to gain.
            return;
        }
        let mut cursors = self.lookup_cursors.borrow_mut();
        if let Some(slot) = cursors
            .iter_mut()
            .find(|slot| matches!(slot, Some((file, _)) if *file == file_id))
        {
            *slot = Some((file_id, leaf_block_no));
            return;
        }
        let idx = self.lookup_cursor_next.get();
        cursors[idx] = Some((file_id, leaf_block_no));
        self.lookup_cursor_next.set((idx + 1) % LOOKUP_CURSORS);
    }

    /// [`DirEntryBlock::data_block_at_key`] with a per-file cursor: sequential
    /// reads keep hitting the same tree leaf, so probe it directly instead of
    /// walking the tree from the root every time (measured ~11 block-cache
    /// lookups per 4KB read message without this).
    async fn data_block_at_key_cached(
        &self,
        file_id: EntryIdInternal,
        key: u64,
    ) -> Result<Option<crate::BlockNo>> {
        use crate::bplus_tree::{LeafProbe, NonRootNode};

        if let Some(leaf_block_no) = self.lookup_cursor(file_id) {
            let block = self.block_cache.get_block(leaf_block_no.as_u64()).await?;
            let probe = {
                let block_ref = block.block();
                block_ref
                    .get_at_offset::<NonRootNode>(crate::BTREE_NODE_OFFSET)
                    .leaf_probe(key)
            };
            match probe {
                LeafProbe::Found(block_no) => return Ok(Some(block_no)),
                LeafProbe::Hole => return Ok(None),
                LeafProbe::Miss => {} // Fall through to the full walk.
            }
        }

        // The walk below awaits, so an invalidation can land while it runs;
        // storing the cursor afterwards would resurrect a stale leaf.
        let epoch = self.lookup_cursor_epoch.get();
        let mut txn = Txn::new_readonly(self);
        let (res, leaf_block_no) =
            DirEntryBlock::data_block_at_key_with_leaf(&mut txn, file_id.block_no, key).await?;
        drop(txn);
        if self.lookup_cursor_epoch.get() == epoch {
            self.remember_lookup_cursor(file_id, leaf_block_no);
        }
        Ok(res)
    }

    /// Look a name up in a directory *without* enforcing caller permissions --
    /// used both by `stat` (after it has checked `Execute`) and by internal
    /// bookkeeping (create/move existence checks), which are gated by their own
    /// `Write` checks rather than by traversal (`Execute`). Errors if
    /// `parent_id` is not a directory.
    #[allow(clippy::await_holding_refcell_ref)]
    pub(crate) async fn lookup_child(
        &self,
        parent_id: EntryIdInternal,
        filename: &str,
    ) -> Result<Option<(EntryId, EntryKind)>> {
        let parent_block = self
            .block_cache
            .get_block(parent_id.block_no())
            .await?
            .clone();
        dir_entry!(parent_block).validate_entry(parent_id)?;
        if dir_entry!(parent_block).kind() != EntryKind::Directory {
            return Err(ErrorKind::NotADirectory.into());
        }

        let hash = dir_entry!(parent_block).hash(filename);

        let mut txn = Txn::new_readonly(self);
        let Some(mut child_block_no) = dir_entry!(parent_block)
            .first_child_with_hash(&mut txn, hash)
            .await?
        else {
            return Ok(None);
        };
        drop(txn);

        loop {
            let child_block = self.block_cache.get_block(child_block_no.as_u64()).await?;
            assert_eq!(
                dir_entry!(parent_block).hash(dir_entry!(child_block).name()?),
                hash,
                "bad child hash: child: '{filename}', parent: {} child block: {}",
                parent_id.block_no.as_u64(),
                child_block_no.as_u64()
            );

            if dir_entry!(child_block).name()? == filename {
                let (id, kind) =
                    dir_entry!(child_block).entry_id_with_validation(child_block_no)?;
                return Ok(Some((id.into(), kind)));
            }

            child_block_no = if let Some(id) = dir_entry!(child_block).next_entry_id() {
                id.block_no
            } else {
                break;
            };
        }

        Ok(None)
    }

    /// `stat` without the traverse check. A replacing move needs only `w` on
    /// the directory, so sys-io protects mount points and running executables
    /// from replacement with this lookup; never answer a client with it.
    pub async fn lookup_unchecked(
        &self,
        parent_id: EntryId,
        filename: &str,
    ) -> Result<Option<(EntryId, EntryKind)>> {
        self.check_err()?;
        validate_filename(filename)?;
        self.lookup_child(self.internal_id(parent_id)?, filename)
            .await
    }

    pub(crate) fn block_cache(&self) -> &moto_sdk::async_fs::block_cache::BlockCache<BD> {
        &self.block_cache
    }

    /// Block cache hit/miss/dedup counters. Diagnostics only.
    pub fn cache_stats(&self) -> moto_sdk::async_fs::block_cache::BlockCacheStats {
        self.block_cache.cache_stats()
    }

    #[cfg(test)]
    pub(crate) async fn set_error_pct(&mut self, error_pct: u8) {
        self.txn_logger.set_error_pct(error_pct).await;
    }

    #[cfg(test)]
    pub(crate) fn queue_timeout(&self) -> tokio::sync::oneshot::Receiver<Result<()>> {
        self.txn_logger.queue_timeout()
    }

    pub fn replayed_txn_log_on_open(&self) -> bool {
        self.txn_logger.replayed_txn_log_on_open()
    }

    pub async fn format(dev: Box<BD>) -> Result<Self> {
        let num_blocks = dev.num_blocks();
        if num_blocks <= RESERVED_BLOCKS as u64 {
            return Err(ErrorKind::StorageFull.into());
        }
        let (superblock, root_dir) = Superblock::format(dev.num_blocks());

        let mut iobuf = IoBuf::new_from_size_align(BLOCK_SIZE).unwrap();
        AsMut::<[u8]>::as_mut(&mut iobuf).clone_from_slice(superblock.as_bytes());
        let (mut iobuf, res) = dev.write_block(0, iobuf).await;
        res?;

        AsMut::<[u8]>::as_mut(&mut iobuf).clone_from_slice(root_dir.as_bytes());
        let (_, res) = dev.write_block(1, iobuf).await;
        res?;

        let block_cache = BlockCache::new(
            dev,
            CACHE_SIZE,
            num_blocks - MAX_BLOCKS_IN_TXN_LOG as u64,
            MAX_BLOCKS_IN_TXN_LOG,
        )
        .await?;

        let txn_logger = crate::txn_log::TxnLogger::new(&block_cache).await?;

        Ok(Self {
            block_cache,
            txn_logger,
            error: Ok(()),
            lookup_cursors: Default::default(),
            lookup_cursor_next: Default::default(),
            lookup_cursor_epoch: Default::default(),
        })
    }

    pub async fn open(dev: Box<BD>) -> Result<Self> {
        Self::open_with_cache_size(dev, CACHE_SIZE).await
    }

    /// [`Self::open`] with a block cache of `cache_blocks` blocks.
    pub async fn open_with_cache_size(dev: Box<BD>, cache_blocks: usize) -> Result<Self> {
        Self::open_with_recovery_policy(dev, cache_blocks, crate::RecoveryPolicy::Recover).await
    }

    /// Open with an explicit journal policy, chosen from the backing device's
    /// write capability. A clean filesystem needs no writes or flushes.
    pub async fn open_with_recovery_policy(
        dev: Box<BD>,
        cache_blocks: usize,
        recovery: crate::RecoveryPolicy,
    ) -> Result<Self> {
        let num_blocks = dev.num_blocks();
        if num_blocks <= RESERVED_BLOCKS as u64 {
            return Err(ErrorKind::StorageFull.into());
        }

        log::debug!(
            "Opening a Motor FS partition: {} MB.",
            dev.num_blocks() / 256
        );

        let block_cache = BlockCache::new(
            dev,
            cache_blocks,
            num_blocks - MAX_BLOCKS_IN_TXN_LOG as u64,
            MAX_BLOCKS_IN_TXN_LOG,
        )
        .await?;

        let txn_logger = crate::txn_log::TxnLogger::open(&block_cache, recovery).await?;

        Ok(Self {
            block_cache,
            txn_logger,
            error: Ok(()),
            lookup_cursors: Default::default(),
            lookup_cursor_next: Default::default(),
            lookup_cursor_epoch: Default::default(),
        })
    }

    pub(crate) async fn log_txn(&mut self, blocks: &mut crate::TxnCache) -> Result<()> {
        let result = self.txn_logger.log_txn(blocks, &self.block_cache).await;
        // Exhausting the last journal ID leaves the filesystem readable.
        if let Err(err) = &result
            && err.kind() == ErrorKind::NotConnected
        {
            log::error!("FS error: {err:?}.");
            self.error = Err(err.kind().into());
        }
        result
    }

    #[cfg(test)]
    pub async fn test_remove_block_at_offset(
        &mut self,
        file_id: EntryId,
        offset: u64,
    ) -> Result<()> {
        Txn::test_remove_block_txn(self, file_id.into(), offset).await
    }

    /// Warm the block cache with up to `count` data blocks of `file_id`,
    /// starting at file block `first_key` (a file block key is
    /// `offset / BLOCK_SIZE`). Best-effort readahead: errors are swallowed,
    /// sparse holes are skipped. No data is returned, so no permission check
    /// is needed (callers issue this after a successful authorized read of
    /// the same file).
    pub async fn prefetch(&self, file_id: EntryId, first_key: u64, count: u64) {
        if count == 0 || self.check_err().is_err() {
            return;
        }
        let Ok(file_id) = self.internal_id(file_id) else {
            return;
        };
        let Ok(entry_block) = self.block_cache.get_block(file_id.block_no()).await else {
            return;
        };
        if dir_entry!(entry_block).validate_entry(file_id).is_err()
            || dir_entry!(entry_block).kind() != EntryKind::File
        {
            return;
        }
        let file_size = dir_entry!(entry_block).metadata().size;
        drop(entry_block);
        if file_size <= INLINE_CAPACITY || file_size > MAX_FILE_SIZE {
            return; // Inline files live in the entry block, already cached.
        }

        let last_key = (file_size - 1) / (BLOCK_SIZE as u64);
        let window_end = first_key.saturating_add(count - 1).min(last_key);
        if window_end < first_key {
            return; // The window lies entirely past EOF.
        }

        // If the window's last data block is already cached, assume the whole
        // window is, and skip it: repeated reads of a fully-cached file would
        // otherwise re-walk the tree `count` times per readahead trigger for
        // nothing. A wrong guess (partial eviction) only costs waiting for
        // the next trigger — readahead is best-effort.
        if let Ok(Some(block_no)) = self.data_block_at_key_cached(file_id, window_end).await
            && self.block_cache.is_cached(block_no.as_u64())
        {
            return;
        }

        // Group the window's data blocks into maximal runs of consecutive
        // device blocks; each run is fetched with scatter-gather device
        // reads (one request per up to 16 blocks) instead of one request
        // per block. Sequentially written files are laid out sequentially,
        // so a 32-block window is typically 2 device round trips.
        let mut run_first = 0_u64;
        let mut run_len = 0_u64;
        for key in first_key..=window_end {
            let block_no = match self.data_block_at_key_cached(file_id, key).await {
                Ok(Some(data_block_no)) => data_block_no.as_u64(),
                Ok(None) => continue, // A sparse hole.
                Err(_) => break,
            };
            if run_len > 0 && block_no == run_first + run_len {
                run_len += 1;
                continue;
            }
            if run_len > 0 {
                self.block_cache.prefetch_range(run_first, run_len).await;
            }
            run_first = block_no;
            run_len = 1;
        }
        if run_len > 0 {
            self.block_cache.prefetch_range(run_first, run_len).await;
        }
    }

    async fn move_entry_inner(
        &mut self,
        role: Role,
        entry_id: EntryId,
        new_parent_id: EntryId,
        new_name: &str,
        replace: bool,
    ) -> Result<()> {
        self.check_err()?;
        let entry_id = self.internal_id(entry_id)?;
        let new_parent_id = self.internal_id(new_parent_id)?;
        if entry_id == ROOT_DIR_ID_INTERNAL || entry_id == new_parent_id {
            return Err(ErrorKind::InvalidInput.into());
        }

        validate_filename(new_name)?;

        // Check that we are not moving an entry down to its own child,
        // which will create a detached cycle.
        let mut ancestor_id = new_parent_id;
        loop {
            let Some(grandparent_id) = self.get_parent(role, ancestor_id.into()).await? else {
                assert_eq!(ancestor_id, ROOT_DIR_ID_INTERNAL);
                break;
            };
            let grandparent_id = EntryIdInternal::from(grandparent_id);
            if grandparent_id == entry_id {
                log::debug!("MotorFS::move_entry: cannot move an entry under its own child.");
                return Err(ErrorKind::InvalidInput.into());
            }
            ancestor_id = grandparent_id;
        }

        let old_parent_id = self.get_parent(role, entry_id.into()).await?.unwrap();
        let old_parent_id = EntryIdInternal::from(old_parent_id);

        // Moving requires write on both the source and destination directories.
        self.require_access(role, old_parent_id, Need::Write)
            .await?;
        self.require_access(role, new_parent_id, Need::Write)
            .await?;

        log::trace!("move_entry {entry_id:?} to parent {new_parent_id:?} with name '{new_name}'");
        Txn::do_move_entry_txn(
            self,
            entry_id,
            old_parent_id,
            new_parent_id,
            new_name,
            replace,
        )
        .await
    }
}

#[async_trait(?Send)]
impl<BD: AsyncBlockDevice + 'static> FileSystem for MotorFs<BD> {
    async fn stat(
        &self,
        role: Role,
        parent_id: EntryId,
        filename: &str,
    ) -> Result<Option<(EntryId, EntryKind)>> {
        self.check_err()?;
        // Note: parent is required here, so "/" is always invalid.
        validate_filename(filename)?;

        let id = self.internal_id(parent_id)?;
        {
            let parent_block = self.block_cache.get_block(id.block_no()).await?.clone();
            // `kind` panics on a block that is not an entry: validate first.
            dir_entry!(parent_block).validate_entry(id)?;
            if dir_entry!(parent_block).kind() != EntryKind::Directory {
                return Err(ErrorKind::NotADirectory.into());
            }
        }

        // Resolving a name in a directory requires execute (traverse) on it;
        // `lookup_child` then performs the unenforced lookup.
        self.require_access(role, id, Need::Execute).await?;
        self.lookup_child(id, filename).await
    }

    async fn create_entry(
        &mut self,
        role: Role,
        parent_id: EntryId,
        kind: moto_sdk::async_fs::EntryKind,
        filename: &str, // Leaf name.
        permissions: RolePermissions,
    ) -> Result<EntryId> {
        self.check_err()?;
        validate_filename(filename)?;

        // Validate the requested initial permissions. Cross-role monotonicity
        // must hold, and the caller may set only its own and strictly-lower
        // roles (starting from the Rwx default, so any value is fine); a
        // strictly-higher role must be left fully permissive (Rwx), since the
        // caller cannot restrict what it does not control. (Note: this is the
        // corrected form of the may_set-based check in PERMISSIONS_DESIGN.md
        // §6.2 -- may_set forbids *touching* a higher role even to its unchanged
        // Rwx default, which would reject a lower-privileged caller using the
        // default perms.)
        if !moto_sdk::async_fs::perms_monotonic(permissions) {
            return Err(ErrorKind::PermissionDenied.into());
        }
        for target in [Role::None, Role::Interactive, Role::System] {
            let allowed = if (role as u8) >= (target as u8) {
                true
            } else {
                permissions.get(target) == moto_sdk::async_fs::AccessPermissions::Rwx
            };
            if !allowed {
                return Err(ErrorKind::PermissionDenied.into());
            }
        }

        let parent_id = self.internal_id(parent_id)?;

        // Creating an entry requires write on the parent directory. The
        // existence check uses the unenforced lookup so that `w` alone suffices
        // (it does not additionally require traverse/`x`).
        self.require_access(role, parent_id, Need::Write).await?;

        if self.lookup_child(parent_id, filename).await?.is_some() {
            return Err(ErrorKind::AlreadyExists.into());
        }

        log::trace!("create_entry: parent_id: {parent_id:?} kind: {kind:?} fname: '{filename}'");
        Txn::do_create_entry_txn(self, parent_id, kind, filename, permissions)
            .await
            .map(|e| e.into())
    }

    async fn set_permissions(
        &mut self,
        caller: Role,
        entry_id: EntryId,
        target: Role,
        access: moto_sdk::async_fs::AccessPermissions,
    ) -> Result<()> {
        self.check_err()?;
        let entry_id = self.internal_id(entry_id)?;
        self.require_chmod_authority(caller, entry_id).await?;
        Txn::do_set_permissions_txn(self, caller, entry_id, target, access).await
    }

    async fn set_all_permissions(
        &mut self,
        caller: Role,
        entry_id: EntryId,
        permissions: RolePermissions,
    ) -> Result<()> {
        self.check_err()?;
        let entry_id = self.internal_id(entry_id)?;
        self.require_chmod_authority(caller, entry_id).await?;
        Txn::do_set_all_permissions_txn(self, caller, entry_id, permissions).await
    }

    async fn delete_entry(&mut self, role: Role, entry_id: EntryId) -> Result<()> {
        self.check_err()?;
        let entry_id = self.internal_id(entry_id)?;
        if entry_id == ROOT_DIR_ID_INTERNAL {
            return Err(ErrorKind::InvalidInput.into());
        }

        // Deletion is gated by write on the parent directory.
        if let Some(parent) = self.get_parent(role, entry_id.into()).await? {
            self.require_access(role, parent.into(), Need::Write)
                .await?;
        }

        log::trace!("delete_entry {entry_id:?}");
        Txn::do_delete_entry_txn(self, entry_id).await
    }

    async fn move_entry(
        &mut self,
        role: Role,
        entry_id: EntryId,
        new_parent_id: EntryId,
        new_name: &str,
    ) -> Result<()> {
        self.move_entry_inner(role, entry_id, new_parent_id, new_name, true)
            .await
    }

    async fn move_noreplace(
        &mut self,
        role: Role,
        entry_id: EntryId,
        new_parent_id: EntryId,
        new_name: &str,
    ) -> Result<()> {
        self.move_entry_inner(role, entry_id, new_parent_id, new_name, false)
            .await
    }

    /// Get the first entry in a directory.
    #[allow(clippy::await_holding_refcell_ref)]
    async fn get_first_entry(&self, role: Role, parent_id: EntryId) -> Result<Option<EntryId>> {
        self.check_err()?;
        let parent_id = self.internal_id(parent_id)?;
        let parent_block = self
            .block_cache
            .get_block(parent_id.block_no())
            .await?
            .clone();
        dir_entry!(parent_block).validate_entry(parent_id)?;

        if dir_entry!(parent_block).kind() != EntryKind::Directory {
            return Err(ErrorKind::NotADirectory.into());
        }

        // Listing requires execute (traverse) on the directory.
        self.require_access(role, parent_id, Need::Execute).await?;

        let mut txn = Txn::new_readonly(self);
        let Some(child_block_no) = dir_entry!(parent_block).first_child(&mut txn).await? else {
            return Ok(None);
        };
        drop(txn);

        let child_block = self.block_cache.get_block(child_block_no.as_u64()).await?;
        let (id, _) = dir_entry!(child_block).entry_id_with_validation(child_block_no)?;

        Ok(Some(id.into()))
    }

    /// Get the next entry in a directory.
    #[allow(clippy::await_holding_refcell_ref)]
    async fn get_next_entry(&self, role: Role, entry_id: EntryId) -> Result<Option<EntryId>> {
        self.check_err()?;
        let entry_id = self.internal_id(entry_id)?;
        if entry_id == ROOT_DIR_ID_INTERNAL {
            return Ok(None);
        }

        // Listing is gated by execute (traverse) on the directory (the entry's
        // parent).
        if let Some(parent) = self.get_parent(role, entry_id.into()).await? {
            self.require_access(role, parent.into(), Need::Execute)
                .await?;
        }

        let entry_block = self
            .block_cache
            .get_block(entry_id.block_no())
            .await?
            .clone();
        dir_entry!(entry_block).validate_entry(entry_id)?;

        if let Some(next_id) = dir_entry!(entry_block).next_entry_id() {
            return Ok(Some(next_id.into()));
        }

        let parent_id = dir_entry!(entry_block).parent_id();
        let parent_block = self
            .block_cache
            .get_block(parent_id.block_no())
            .await?
            .clone();
        dir_entry!(parent_block).validate_entry(parent_id)?;

        if dir_entry!(parent_block).kind() != EntryKind::Directory {
            log::error!("Parent {parent_id:?} of {entry_id:?} is not a directory");
            return Err(ErrorKind::InvalidData.into());
        }

        let hash = dir_entry!(parent_block).hash(dir_entry!(entry_block).name()?);

        let mut txn = Txn::new_readonly(self);
        let Some(child_block_no) = dir_entry!(parent_block).next_child(&mut txn, hash).await?
        else {
            return Ok(None);
        };
        drop(txn);

        let child_block = self.block_cache.get_block(child_block_no.as_u64()).await?;
        let (id, _) = dir_entry!(child_block).entry_id_with_validation(child_block_no)?;
        Ok(Some(id.into()))
    }

    async fn get_parent(&self, _role: Role, entry_id: EntryId) -> Result<Option<EntryId>> {
        self.check_err()?;
        let id = self.internal_id(entry_id)?;
        if id == ROOT_DIR_ID_INTERNAL {
            return Ok(None);
        }

        let block = self.block_cache.get_block(id.block_no()).await?;
        dir_entry!(block).validate_entry(id)?;

        #[allow(clippy::let_and_return)]
        let res = Ok(Some(dir_entry!(block).parent_id().into()));
        res
    }

    async fn name(&self, _role: Role, entry_id: EntryId) -> Result<String> {
        self.check_err()?;
        let id = self.internal_id(entry_id)?;
        let block = self.block_cache.get_block(id.block_no()).await?;
        dir_entry!(block).validate_entry(id)?;

        #[allow(clippy::let_and_return)]
        let res = dir_entry!(block).name().map(|s| s.to_owned());
        res
    }

    async fn metadata(
        &self,
        _role: Role,
        entry_id: EntryId,
    ) -> Result<moto_sdk::async_fs::Metadata> {
        self.check_err()?;
        let id = self.internal_id(entry_id)?;
        let block = self.block_cache.get_block(id.block_no()).await?;
        dir_entry!(block).validate_entry(id)?;

        let res = *dir_entry!(block).metadata();
        Ok(res)
    }

    async fn read(
        &self,
        role: Role,
        file_id: EntryId,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        self.check_err()?;
        let file_id = self.internal_id(file_id)?;
        let entry_block = self.block_cache.get_block(file_id.block_no()).await?;
        dir_entry!(entry_block).validate_entry(file_id)?;
        // Inlined `require_access(role, file_id, Need::Read)`: reads are hot,
        // don't fetch the entry block a second time.
        Self::check_access(
            dir_entry!(entry_block).metadata(),
            role,
            file_id,
            Need::Read,
        )?;

        if dir_entry!(entry_block).kind() != EntryKind::File {
            return Err(ErrorKind::IsADirectory.into());
        }

        let file_size = dir_entry!(entry_block).metadata().size;
        if file_size > MAX_FILE_SIZE {
            return Err(ErrorKind::InvalidData.into());
        }

        let block_start = offset & !(BLOCK_SIZE as u64 - 1);
        if offset
            .checked_add(buf.len() as u64)
            .is_none_or(|end| end - block_start > BLOCK_SIZE as u64)
        {
            log::debug!("MotorFs::read() error: cross-block reads are not supported (yet?).");
            return Err(ErrorKind::InvalidInput.into());
        }
        if offset >= file_size {
            return Ok(0);
        }

        // Inline files keep their data in the entry block; the whole file is
        // below one block, so no read can cross a block boundary.
        if file_size <= INLINE_CAPACITY {
            let to_read = buf.len().min((file_size - offset) as usize);
            let start = INLINE_DATA_OFFSET + offset as usize;
            buf[..to_read].copy_from_slice(&entry_block.block().as_bytes()[start..start + to_read]);
            return Ok(to_read);
        }

        let block_key = block_start / (BLOCK_SIZE as u64);

        assert!(buf.len() <= BLOCK_SIZE);

        let to_read = if (file_size - offset) >= (BLOCK_SIZE as u64) {
            buf.len()
        } else {
            buf.len().min((file_size - offset) as usize)
        };

        let Some(data_block_no) = self.data_block_at_key_cached(file_id, block_key).await? else {
            log::debug!(
                "MotorFs::Read(): block not found:\n\tkey {block_key:x} offset {offset} file_block: {:x}.",
                file_id.block_no()
            );
            // No data block => "read" zeroes.
            for byte in &mut buf[..to_read] {
                *byte = 0;
            }

            return Ok(to_read);
        };

        if !(2..self.block_cache.pinned_blocks_start()).contains(&data_block_no.as_u64()) {
            return Err(ErrorKind::InvalidData.into());
        }
        let data_block = self.block_cache.get_block(data_block_no.as_u64()).await?;
        let offset_within_block = (offset - block_start) as usize;
        buf[..to_read].copy_from_slice(
            &data_block.block().as_bytes()[offset_within_block..(offset_within_block + to_read)],
        );

        Ok(to_read)
    }

    async fn write(
        &mut self,
        role: Role,
        file_id: EntryId,
        offset: u64,
        buf: &[u8],
    ) -> Result<usize> {
        self.check_err()?;
        let file_id = self.internal_id(file_id)?;
        self.require_access(role, file_id, Need::Write).await?;
        log::trace!(
            "write to file {file_id:?} at offset 0x{offset:x} len 0x{:x}",
            buf.len()
        );
        Txn::do_write_txn(self, file_id, offset, buf).await
    }

    async fn resize(&mut self, role: Role, file_id: EntryId, new_size: u64) -> Result<()> {
        self.check_err()?;
        let file_id = self.internal_id(file_id)?;
        self.require_access(role, file_id, Need::Write).await?;
        Txn::do_resize_txn(self, file_id, new_size).await
    }

    async fn empty_blocks(&self) -> Result<u64> {
        self.check_err()?;
        let sb = self.block_cache.get_block(0).await?;
        let res = sb.block().get_at_offset::<Superblock>(0).free_blocks();
        sb.block()
            .get_at_offset::<Superblock>(0)
            .check_accounting()?;
        Ok(res)
    }

    /// Copies bytes from one file to another.
    async fn copy_file_range(
        &mut self,
        role: Role,
        from: EntryId,
        from_offset: u64,
        to: EntryId,
        to_offset: u64,
        size: u64,
    ) -> Result<u64> {
        self.check_err()?;
        from_offset
            .checked_add(size)
            .ok_or(ErrorKind::InvalidInput)?;
        to_offset.checked_add(size).ok_or(ErrorKind::InvalidInput)?;

        let mut buf = [0_u8; BLOCK_SIZE];
        let mut from_offset = from_offset;
        let mut to_offset = to_offset;
        let mut remaining = size;
        let mut copied = 0_u64;

        while remaining > 0 {
            // Cross-block reads/writes are not supported, so each chunk must
            // stay within a single block on both the source and the dest side.
            let src_room = BLOCK_SIZE as u64 - (from_offset % BLOCK_SIZE as u64);
            let dst_room = BLOCK_SIZE as u64 - (to_offset % BLOCK_SIZE as u64);
            let chunk = remaining.min(src_room).min(dst_room) as usize;

            let read = match self.read(role, from, from_offset, &mut buf[..chunk]).await {
                Ok(0) => break, // Reached the end of the source file.
                Ok(read) => read,
                Err(_) if copied != 0 => break,
                Err(err) => return Err(err),
            };

            // `write` commits the whole single-block chunk or fails unchanged.
            let written = match self.write(role, to, to_offset, &buf[..read]).await {
                Ok(written) => written,
                Err(_) if copied != 0 => break,
                Err(err) => return Err(err),
            };
            debug_assert_eq!(written, read);

            from_offset += written as u64;
            to_offset += written as u64;
            copied += written as u64;
            remaining -= written as u64;
        }

        Ok(copied)
    }

    async fn flush(&mut self) -> Result<()> {
        if let Err(err) = &self.error {
            return Err(err.kind().into());
        }
        self.txn_logger.flush().await
    }

    fn num_blocks(&self) -> u64 {
        self.block_cache.total_blocks()
    }
}
