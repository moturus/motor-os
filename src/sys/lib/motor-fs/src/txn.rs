//! Each moderately complex FS operation is a transaction.
//!
//! Mutating transactions:
//! - create entry
//! - delete entry
//! - move entry
//! - write to file
//! - set file size
//!
//! How transactions work:
//! - all transactions have a counter;
//! - there there are two write-ahead areas to write ahead transactions
//! - each transaction has a transaction header: basically block #0 (superblock)
//!   with the current transaction ID with the list of blocks modified by this
//!   transaction
//! - on commit block #0 with the transaction header is written to the transaction
//!   area; then the remaining dirty blocks are written after it
//! - at this point the transaction returns, with an async flusher
//!   flushing the blocks into their normal places
//! - this async flusher is different from the async flusher the block cache
//!   uses to track completions

use crate::{
    BlockNo, DirEntryBlock, EntryIdInternal, INLINE_CAPACITY, INLINE_DATA_OFFSET,
    MAX_BLOCKS_IN_TXN, MAX_FILE_SIZE, MotorFs, Superblock, dir_entry,
};
use moto_sdk::async_fs::{
    AccessPermissions, AsyncBlockDevice, BLOCK_SIZE, EntryKind, Role, RolePermissions, Timestamp,
    block_cache::{BlockCache, CachedBlock},
};
use std::io::{ErrorKind, Result};

#[cfg(test)]
thread_local! {
    /// Test hook: caps how many `truncate_right_txn` levels
    /// [`Txn::do_large_truncate`] runs before bailing out early, simulating a
    /// crash partway through a large truncation. `usize::MAX` (the default)
    /// means "run to completion".
    pub(crate) static TRUNCATE_MAX_STEPS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(usize::MAX) };
}

/// How a transaction borrows the FS: read-only transactions borrow it shared
/// (so concurrent readers can interleave), mutating transactions borrow it
/// exclusively (writers are serialized by the caller, e.g. sys-io's RwLock).
enum FsHandle<'a, BD: AsyncBlockDevice + 'static> {
    Shared(&'a MotorFs<BD>),
    Exclusive(&'a mut MotorFs<BD>),
}

impl<'a, BD: AsyncBlockDevice + 'static> FsHandle<'a, BD> {
    fn fs(&self) -> &MotorFs<BD> {
        match self {
            FsHandle::Shared(fs) => fs,
            FsHandle::Exclusive(fs) => fs,
        }
    }

    fn fs_mut(&mut self) -> &mut MotorFs<BD> {
        match self {
            FsHandle::Shared(_) => panic!("read-only transaction"),
            FsHandle::Exclusive(fs) => fs,
        }
    }
}

/// The transaction object: accumulates "dirty" blocks, then either discards
/// them on error (so no changes to the underlying FS happen) or applies them
/// "atomically", i.e. either all or nothing.
pub struct Txn<'a, BD: AsyncBlockDevice + 'static> {
    fs: FsHandle<'a, BD>,
    txn_cache: micromap::Map<BlockNo, CachedBlock, MAX_BLOCKS_IN_TXN>,
    read_only: bool,
}

impl<'a, BD: AsyncBlockDevice + 'static> Drop for Txn<'a, BD> {
    fn drop(&mut self) {
        // A mutating transaction may have changed tree structure; the
        // sequential-lookup cursors are only valid while the tree is
        // unchanged. Every mutation ends here (commit and abort alike), so
        // this is the single invalidation point.
        if !self.read_only {
            self.fs.fs().invalidate_lookup_cursors();
        }

        for (block_no, block) in self.txn_cache.drain() {
            assert_eq!(block_no.as_u64(), block.block_no());
            if block.is_dirty() {
                assert!(!self.read_only);
                log::warn!("Dirty block {} on txn drop.", block_no.as_u64());
                block.discard_dirty();
            }
        }

        #[cfg(debug_assertions)]
        self.block_cache().debug_check_clean();
    }
}

impl<'a, BD: AsyncBlockDevice + 'static> Txn<'a, BD> {
    fn block_cache(&self) -> &BlockCache<BD> {
        self.fs.fs().block_cache()
    }

    pub(crate) fn fs(&self) -> &MotorFs<BD> {
        self.fs.fs()
    }

    pub(crate) async fn commit(mut self) -> Result<()> {
        log::trace!("{}:{} do a proper txn", file!(), line!());

        let Txn {
            ref mut fs,
            ref mut txn_cache,
            read_only,
        } = self;

        assert!(!read_only);

        let mut txn_blocks: [Option<(BlockNo, CachedBlock)>; MAX_BLOCKS_IN_TXN] =
            [const { None }; MAX_BLOCKS_IN_TXN];
        let mut next_idx = 0;

        // Collect dirty blocks.
        for (block_no, block) in txn_cache.drain() {
            debug_assert_eq!(block_no.as_u64(), block.block_no());
            if block.is_dirty() {
                txn_blocks[next_idx] = Some((block_no, block));
                next_idx += 1;
            }
        }

        fs.fs_mut().log_txn(txn_blocks).await
    }

    pub fn new_readonly(fs: &'a MotorFs<BD>) -> Self {
        Self {
            fs: FsHandle::Shared(fs),
            txn_cache: micromap::Map::new(),
            read_only: true,
        }
    }

    pub(crate) fn new_mut(fs: &'a mut MotorFs<BD>) -> Self {
        Self {
            fs: FsHandle::Exclusive(fs),
            txn_cache: micromap::Map::new(),
            read_only: false,
        }
    }

    // Neither reserved blocks nor the journal can be tree children.
    pub(crate) fn check_tree_block(&self, block: BlockNo) -> Result<()> {
        if !(2..self.block_cache().pinned_blocks_start()).contains(&block.as_u64()) {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(())
    }

    // Check capacity before obtaining a new block, especially before clearing
    // one. Every dirty block must be tracked so an aborted transaction can undo it.
    fn check_capacity(&self) -> Result<()> {
        if self.txn_cache.len() == MAX_BLOCKS_IN_TXN {
            return Err(std::io::Error::other(
                "Motor FS transaction block limit exceeded",
            ));
        }
        Ok(())
    }

    /// Track this block so any changes are included in the commit.
    pub async fn get_block(&mut self, block_no: BlockNo) -> std::io::Result<CachedBlock> {
        if let Some(block) = self.txn_cache.get(&block_no) {
            return Ok(block.clone());
        }

        self.check_capacity()?;
        let block = self.block_cache().get_block(block_no.as_u64()).await?;
        self.txn_cache.insert(block_no, block.clone());

        Ok(block)
    }

    /// Reads a block via the underlying block cache *without* registering it in
    /// the transaction. Use only for read-only tree walks where the block is
    /// not modified: tracked reads accumulate in `txn_cache`, which is bounded,
    /// so a walk that may visit many nodes must not use [`Self::get_block`].
    pub async fn get_block_untracked(&mut self, block_no: BlockNo) -> std::io::Result<CachedBlock> {
        self.block_cache().get_block(block_no.as_u64()).await
    }

    pub fn get_empty_block_mut(&mut self, block_no: BlockNo) -> Result<CachedBlock> {
        assert!(!self.read_only);

        if let Some(txn_block) = self.txn_cache.get_mut(&block_no) {
            txn_block.block_mut().clear();
            return Ok(txn_block.clone());
        }

        self.check_capacity()?;
        let block = self.block_cache().get_empty_block(block_no.as_u64());
        self.txn_cache.insert(block_no, block.clone());

        Ok(block)
    }

    pub async fn do_create_entry_txn(
        fs: &'a mut MotorFs<BD>,
        parent_id: EntryIdInternal,
        kind: EntryKind,
        filename: &'a str,
        permissions: RolePermissions,
    ) -> Result<EntryIdInternal> {
        log::trace!(
            "{}:{} - create entry: {parent_id:?} {kind:?} {filename}",
            file!(),
            line!()
        );
        let mut txn = Txn::new_mut(fs);

        let hash = DirEntryBlock::get_hash(&mut txn, parent_id, filename).await?;

        let entry_id = Superblock::allocate_entry(&mut txn).await?;
        DirEntryBlock::init_child_entry(
            &mut txn,
            parent_id,
            entry_id,
            kind,
            filename,
            permissions,
        )?;
        DirEntryBlock::link_child_block(&mut txn, parent_id.block_no, entry_id.block_no, hash)
            .await?;
        DirEntryBlock::increment_dir_size(&mut txn, parent_id).await?;
        txn.commit().await?;
        Ok(entry_id)
    }

    /// Change one role's permission on `entry_id`, enforcing authority
    /// (`may_set`) and cross-role monotonicity (cap on widening + cascade on
    /// narrowing). See PERMISSIONS_DESIGN.md §4a.
    pub async fn do_set_permissions_txn(
        fs: &'a mut MotorFs<BD>,
        caller: Role,
        entry_id: EntryIdInternal,
        target: Role,
        access: AccessPermissions,
    ) -> Result<()> {
        let mut txn = Txn::new_mut(fs);

        let entry_block = txn.get_block(entry_id.block_no).await?.clone();
        dir_entry!(entry_block).validate_entry(entry_id)?;

        // The immediately-higher role is the ceiling for widening (`System` has
        // none). Because the invariant already nests the higher roles, the
        // immediate ceiling is the tightest one.
        let ceiling_role = match target {
            Role::None => Some(Role::Interactive),
            Role::Interactive => Some(Role::System),
            Role::System => None,
        };

        // Authorize, then cap: the new value may not exceed the ceiling.
        let old = dir_entry!(entry_block).metadata().access(target)?;
        if !moto_sdk::async_fs::may_set(caller, target, old, access) {
            return Err(ErrorKind::PermissionDenied.into());
        }
        if let Some(ceiling_role) = ceiling_role {
            let ceiling = dir_entry!(entry_block).metadata().access(ceiling_role)?;
            if !ceiling.can_narrow_to(access) {
                return Err(ErrorKind::PermissionDenied.into());
            }
        }
        drop(entry_block);

        // Write the target, then cascade: clamp every strictly-lower role to a
        // subset of the new value. One pass suffices (the lower roles were
        // already nested).
        {
            let mut entry_block = txn.get_block(entry_id.block_no).await?;
            let mut entry_ref = entry_block.block_mut();
            let meta = DirEntryBlock::from_block_mut(&mut entry_ref).metadata_mut();
            meta.set_access(target, access);

            let lower: &[Role] = match target {
                Role::System => &[Role::Interactive, Role::None],
                Role::Interactive => &[Role::None],
                Role::None => &[],
            };
            for &role in lower {
                let clamped = meta.access(role)?.meet(access);
                meta.set_access(role, clamped);
            }

            meta.modified = Timestamp::now();
        }

        txn.commit().await
    }

    pub async fn do_delete_entry_txn(
        fs: &'a mut MotorFs<BD>,
        entry_id: EntryIdInternal,
    ) -> Result<()> {
        log::trace!("{}:{} - delete entry: {entry_id:?}", file!(), line!());

        let mut txn = Txn::new_mut(fs);

        DirEntryBlock::delete_entry(&mut txn, entry_id).await?;
        txn.commit().await
    }

    pub async fn do_move_entry_txn(
        fs: &'a mut MotorFs<BD>,
        entry_id: EntryIdInternal,
        old_parent_id: EntryIdInternal,
        new_parent_id: EntryIdInternal,
        new_name: &str,
        replace: bool,
    ) -> Result<()> {
        // Renaming is an atomic FS operation (both in Linux, Windows, and Rust).
        // If the target exists, it is deleted.
        log::trace!(
            "{}:{} - move entry: {old_parent_id:?} {new_parent_id:?} {new_name}",
            file!(),
            line!()
        );
        let mut txn = Txn::new_mut(fs);

        // Delete the target entry, if present (and not empty). This internal
        // existence check uses the unenforced lookup: the move is already gated
        // by write on both parents, so it must not additionally require
        // traverse/`x` on the destination.
        if let Some((target, target_kind)) = txn.fs().lookup_child(new_parent_id, new_name).await? {
            if !replace {
                return Err(ErrorKind::AlreadyExists.into());
            }
            let target_id: EntryIdInternal = target.into();
            if target_id == entry_id {
                return Err(ErrorKind::InvalidInput.into());
            }
            // A file replaces a file and a directory an empty directory, as
            // in POSIX: neither may replace the other kind.
            let entry_block = txn.get_block(entry_id.block_no).await?;
            let entry_kind = dir_entry!(entry_block).kind();
            drop(entry_block);
            match (entry_kind, target_kind) {
                (EntryKind::File, EntryKind::Directory) => {
                    return Err(ErrorKind::IsADirectory.into());
                }
                (EntryKind::Directory, EntryKind::File) => {
                    return Err(ErrorKind::NotADirectory.into());
                }
                _ => {}
            }
            log::debug!("move_entry: deleting target {target_id:?}");
            DirEntryBlock::delete_entry(&mut txn, target_id).await?;
        }

        // Unlink + re-link the entry record.
        {
            DirEntryBlock::unlink_entry(&mut txn, old_parent_id, entry_id, false).await?;
            let hash = DirEntryBlock::get_hash(&mut txn, new_parent_id, new_name).await?;
            DirEntryBlock::link_child_block(
                &mut txn,
                new_parent_id.block_no,
                entry_id.block_no,
                hash,
            )
            .await?;
            DirEntryBlock::increment_dir_size(&mut txn, new_parent_id).await?;
        }

        // Finally, update the entry record itself.
        {
            let mut entry_block = txn.get_block(entry_id.block_no).await?;
            let entry_ref = &mut *entry_block.block_mut();

            DirEntryBlock::from_block_mut(entry_ref)
                .set_name(new_name)
                .unwrap(); // new_name has been validated => unwrap().
            DirEntryBlock::from_block_mut(entry_ref).set_parent_id(new_parent_id);
            DirEntryBlock::from_block_mut(entry_ref)
                .metadata_mut()
                .modified = Timestamp::now();
        }

        txn.commit().await
    }

    pub async fn do_write_txn(
        fs: &'a mut MotorFs<BD>,
        file_id: EntryIdInternal,
        offset: u64,
        buf: &[u8],
    ) -> Result<usize> {
        let block = fs.block_cache().get_block(file_id.block_no()).await?;
        dir_entry!(block).validate_entry(file_id)?;
        if dir_entry!(block).metadata().kind() != EntryKind::File {
            return Err(ErrorKind::IsADirectory.into());
        }
        let prev_file_size = dir_entry!(block).metadata().size;
        drop(block);
        if prev_file_size > MAX_FILE_SIZE {
            return Err(ErrorKind::InvalidData.into());
        }
        // An empty write at aligned EOF has no last byte and owns no block.
        if buf.is_empty() {
            return Ok(0);
        }

        let block_start = offset & !(BLOCK_SIZE as u64 - 1);
        let new_file_size = offset
            .checked_add(buf.len() as u64)
            .ok_or(ErrorKind::InvalidInput)?;
        if new_file_size - block_start > BLOCK_SIZE as u64 {
            log::debug!("MotorFs::write() error: cross-block writes are not supported (yet?).");
            return Err(ErrorKind::InvalidInput.into());
        }
        if new_file_size > MAX_FILE_SIZE {
            return Err(ErrorKind::FileTooLarge.into());
        }
        let block_key = block_start / (BLOCK_SIZE as u64);
        let final_size = prev_file_size.max(new_file_size);

        let mut txn = Txn::new_mut(fs);

        // Inline path: the file fits in its entry block both before and after the
        // write, so the data lives in the entry block, not a tree.
        if final_size <= INLINE_CAPACITY {
            {
                let mut entry_block = txn.get_block(file_id.block_no).await?;
                let mut entry_ref = entry_block.block_mut();
                let bytes = entry_ref.as_bytes_mut();
                // A write starting past the current end leaves a hole; zero it.
                if offset > prev_file_size {
                    bytes[INLINE_DATA_OFFSET + prev_file_size as usize
                        ..INLINE_DATA_OFFSET + offset as usize]
                        .fill(0);
                }
                bytes[INLINE_DATA_OFFSET + offset as usize
                    ..INLINE_DATA_OFFSET + new_file_size as usize]
                    .copy_from_slice(buf);
            }
            DirEntryBlock::set_file_size_in_entry(&mut txn, file_id.block_no, final_size).await?;
            txn.commit().await?;
            return Ok(buf.len());
        }

        // Tree path. If the file is currently inline, migrate it to a tree first.
        if prev_file_size <= INLINE_CAPACITY {
            DirEntryBlock::convert_inline_to_tree(&mut txn, file_id, prev_file_size).await?;
        }

        // Step 1: find or insert the data block.
        let data_block_no =
            match DirEntryBlock::data_block_at_key(&mut txn, file_id.block_no, block_key).await? {
                Some(block_no) => block_no,
                None => DirEntryBlock::insert_data_block(&mut txn, file_id, block_key).await?,
            };

        // Step 2: update the data block.
        let mut data_block = txn.get_block(data_block_no).await?;
        data_block.block_mut().as_bytes_mut()
            [(offset - block_start) as usize..(new_file_size - block_start) as usize]
            .copy_from_slice(buf);

        // Step 3: update the file size & modified.
        DirEntryBlock::set_file_size_in_entry(&mut txn, file_id.block_no, final_size).await?;

        txn.commit().await?;

        Ok(buf.len())
    }

    pub async fn do_resize_txn(
        fs: &'a mut MotorFs<BD>,
        file_id: EntryIdInternal,
        new_size: u64,
    ) -> Result<()> {
        let block = fs
            .block_cache()
            .get_block(file_id.block_no())
            .await?
            .clone();
        dir_entry!(block).validate_entry(file_id)?;
        if dir_entry!(block).metadata().kind() != EntryKind::File {
            return Err(ErrorKind::IsADirectory.into());
        }
        let prev_size = dir_entry!(block).metadata().size;
        drop(block);
        if prev_size > MAX_FILE_SIZE {
            return Err(ErrorKind::InvalidData.into());
        }
        if new_size > MAX_FILE_SIZE {
            return Err(ErrorKind::FileTooLarge.into());
        }
        if new_size == prev_size {
            return Ok(());
        }

        // Storage is size-based: a file is inline iff its size is <=
        // INLINE_CAPACITY. A resize must keep that invariant, migrating between
        // inline and tree storage as the size crosses the cutoff.
        match (prev_size <= INLINE_CAPACITY, new_size <= INLINE_CAPACITY) {
            (true, true) => Self::resize_inline(fs, file_id, prev_size, new_size).await,
            (true, false) => Self::grow_inline_to_tree(fs, file_id, prev_size, new_size).await,
            (false, true) => Self::shrink_tree_to_inline(fs, file_id, prev_size, new_size).await,
            (false, false) => Self::resize_tree(fs, file_id, prev_size, new_size).await,
        }
    }

    /// Resizes a file that stays inline (both sizes <= INLINE_CAPACITY): only the
    /// entry block changes. Bytes that leave the file (shrink) or become a newly
    /// exposed hole (grow) are zeroed, then the size is recorded.
    async fn resize_inline(
        fs: &mut MotorFs<BD>,
        file_id: EntryIdInternal,
        prev_size: u64,
        new_size: u64,
    ) -> Result<()> {
        let mut txn = Txn::new_mut(fs);
        {
            let mut entry_block = txn.get_block(file_id.block_no).await?;
            let mut entry_ref = entry_block.block_mut();
            let bytes = entry_ref.as_bytes_mut();
            let lo = prev_size.min(new_size) as usize;
            let hi = prev_size.max(new_size) as usize;
            bytes[INLINE_DATA_OFFSET + lo..INLINE_DATA_OFFSET + hi].fill(0);
        }
        DirEntryBlock::set_file_size_in_entry(&mut txn, file_id.block_no, new_size).await?;
        txn.commit().await
    }

    /// Grows a file from inline storage past INLINE_CAPACITY: migrates the inline
    /// bytes into a tree, then records the larger (sparse) size.
    async fn grow_inline_to_tree(
        fs: &mut MotorFs<BD>,
        file_id: EntryIdInternal,
        prev_size: u64,
        new_size: u64,
    ) -> Result<()> {
        let mut txn = Txn::new_mut(fs);
        DirEntryBlock::convert_inline_to_tree(&mut txn, file_id, prev_size).await?;
        DirEntryBlock::set_file_size_in_entry(&mut txn, file_id.block_no, new_size).await?;
        txn.commit().await
    }

    /// Shrinks a file from tree storage down to inline (`new_size <=
    /// INLINE_CAPACITY < prev_size`). The surviving bytes `[0, new_size)` stay
    /// reachable at every committed step:
    ///
    /// - Phase 1 reduces the tree to a single data block (key 0) via the ordinary
    ///   truncation, with the recorded size held at `BLOCK_SIZE` -- still above
    ///   `INLINE_CAPACITY`, so the size-based invariant holds at every commit and
    ///   a crash leaves a valid (larger) tree file, never lost data.
    /// - Phase 2 atomically collapses that single block into inline storage.
    async fn shrink_tree_to_inline(
        fs: &mut MotorFs<BD>,
        file_id: EntryIdInternal,
        prev_size: u64,
        new_size: u64,
    ) -> Result<()> {
        // Truncate-to-empty is special: the ordinary truncation chops every child
        // of the root in a single transaction (cut == 0), flipping the entry
        // straight from a populated tree to an empty (size 0, hence inline) file.
        // No intermediate committed state has size <= cap with a populated tree,
        // and it walks nothing -- so do it directly.
        if new_size == 0 {
            return Self::do_large_truncate(fs, file_id, prev_size, 0).await;
        }

        // Phase 1: drop everything above the first data block, if there is more
        // than one block. The intermediate size (BLOCK_SIZE) stays above the
        // cutoff, so the file remains a valid tree at the commit boundary and a
        // crash leaves the surviving bytes [0, new_size) intact.
        if prev_size > BLOCK_SIZE as u64 {
            Self::resize_tree(fs, file_id, prev_size, BLOCK_SIZE as u64).await?;
        }
        // Phase 2: atomic collapse to inline.
        Self::collapse_to_inline(fs, file_id, new_size).await
    }

    /// Atomically collapses a file spanning at most one data block (key 0) into
    /// inline storage of `new_size` bytes. It reads the surviving `[0, new_size)`
    /// bytes, frees the whole (small) sub-tree, and rewrites the entry inline --
    /// all in one transaction, so a crash leaves the file either fully tree (old
    /// size) or fully inline (`new_size`), never torn.
    async fn collapse_to_inline(
        fs: &mut MotorFs<BD>,
        file_id: EntryIdInternal,
        new_size: u64,
    ) -> Result<()> {
        let mut txn = Txn::new_mut(fs);

        // The spine ends in data block 0, or is empty for a hole.
        const _: () = assert!(crate::bplus_tree::MAX_TREE_LEVELS + 2 <= MAX_BLOCKS_IN_TXN);
        let to_free = crate::bplus_tree::RootNode::inline_spine(&mut txn, file_id.block_no).await?;
        let freed_count = to_free.len() as u64;
        let data = match to_free.last() {
            Some(&block) => Some(txn.get_block(block).await?),
            None => None,
        };

        // Rewrite the entry as inline: clear the data region and lay down the
        // surviving bytes (the old tree root lived in this region).
        {
            let mut entry_block = txn.get_block(file_id.block_no).await?;
            let mut entry_ref = entry_block.block_mut();
            if DirEntryBlock::from_block(&entry_ref).blocks_in_use() != freed_count + 1 {
                return Err(ErrorKind::InvalidData.into());
            }
            let bytes = &mut entry_ref.as_bytes_mut()[INLINE_DATA_OFFSET..];
            bytes.fill(0);
            if let Some(block) = data {
                bytes[..new_size as usize]
                    .copy_from_slice(&block.block().as_bytes()[..new_size as usize]);
            }
        }
        // The file now occupies just its entry block.
        DirEntryBlock::set_file_size_in_entry(&mut txn, file_id.block_no, new_size).await?;
        if freed_count > 0 {
            DirEntryBlock::decrement_blocks_in_use(&mut txn, file_id.block_no, freed_count).await?;
        }

        // Free the now-detached sub-tree blocks.
        for block_no in to_free {
            Superblock::free_single_block(&mut txn, block_no).await?;
        }

        txn.commit().await
    }

    /// Resizes a file that stays in B+ tree storage. Both the old and new sizes
    /// are above `INLINE_CAPACITY` (or `new_size == BLOCK_SIZE`, the intermediate
    /// used by [`Self::shrink_tree_to_inline`]), so the file is and remains a tree.
    async fn resize_tree(
        fs: &mut MotorFs<BD>,
        file_id: EntryIdInternal,
        prev_size: u64,
        new_size: u64,
    ) -> Result<()> {
        debug_assert!(prev_size > INLINE_CAPACITY && new_size > INLINE_CAPACITY);
        let old_blocks = prev_size.div_ceil(BLOCK_SIZE as u64);
        let new_blocks = new_size.div_ceil(BLOCK_SIZE as u64);
        if old_blocks > new_blocks + 1 {
            return Self::do_large_truncate(fs, file_id, prev_size, new_size).await;
        }

        let mut txn = Txn::new_mut(fs);
        if old_blocks > new_blocks
            && let Some(data) =
                DirEntryBlock::data_block_at_key(&mut txn, file_id.block_no, old_blocks - 1).await?
        {
            DirEntryBlock::remove_data_block(&mut txn, file_id.block_no, data, old_blocks - 1)
                .await?;
        }
        txn.finish_tree_resize(file_id.block_no, prev_size, new_size)
            .await
    }

    // Commit the exact EOF together with any partial-block clearing. A shrink
    // within the same block only needs to clear bytes up to the old EOF.
    async fn finish_tree_resize(
        mut self,
        file: BlockNo,
        prev_size: u64,
        new_size: u64,
    ) -> Result<()> {
        let key = new_size / BLOCK_SIZE as u64;
        let start = (new_size % BLOCK_SIZE as u64) as usize;
        if new_size < prev_size
            && start != 0
            && let Some(data) = DirEntryBlock::data_block_at_key(&mut self, file, key).await?
        {
            let end = (prev_size - key * BLOCK_SIZE as u64).min(BLOCK_SIZE as u64) as usize;
            self.get_block(data).await?.block_mut().as_bytes_mut()[start..end].fill(0);
        }
        DirEntryBlock::set_file_size_in_entry(&mut self, file, new_size).await?;
        self.commit().await
    }

    /// Drops stale branches one level per transaction, including truncate-to-zero.
    ///
    /// The recorded file size is *not* set to `new_size` up front: instead each
    /// chopping transaction lowers it in step with the branches it removes (see
    /// `truncate_right`), and the exact `new_size` is pinned at the very end.
    /// This keeps the recorded size from ever sitting below the file's surviving
    /// extent at a committed step, so a crash mid-truncation can never leave
    /// stale data blocks reachable above EOF (which would otherwise resurface,
    /// un-zeroed, when the file is later grown again).
    async fn do_large_truncate(
        fs: &mut MotorFs<BD>,
        file_id: EntryIdInternal,
        prev_size: u64,
        new_size: u64,
    ) -> Result<()> {
        // Every block whose key is at or above this holds only data above new_size.
        let first_stale_key = new_size.div_ceil(BLOCK_SIZE as u64);

        // Seed the root's subtree total from the file's maintained block count:
        // every block the file occupies except the entry block itself sits below
        // the root node. This lets truncate_right count chopped blocks by
        // subtraction instead of walking the whole chopped-off forest.
        let blocks_below_root = {
            let entry_block = fs.block_cache().get_block(file_id.block_no()).await?;
            let total = DirEntryBlock::from_block(&entry_block.block()).blocks_in_use();
            total.checked_sub(1).ok_or(ErrorKind::InvalidData)?
        };

        // Stop only when the last transaction has no child left to visit.
        // A malformed path must not fall through to the final EOF update.
        let mut path = [BlockNo::null(); crate::bplus_tree::MAX_TREE_LEVELS];
        let mut next = Some((file_id.block_no, Some(blocks_below_root)));
        for level in 0.. {
            #[cfg(test)]
            if level == TRUNCATE_MAX_STEPS.with(|c| c.get()) {
                return Err(ErrorKind::Interrupted.into());
            }
            let Some((node, total)) = next else {
                break;
            };
            if level == path.len() || path[..level].contains(&node) {
                return Err(ErrorKind::InvalidData.into());
            }
            path[level] = node;
            next =
                Self::truncate_right_txn(fs, file_id.block_no, node, level, first_stale_key, total)
                    .await?;
        }

        Txn::new_mut(fs)
            .finish_tree_resize(file_id.block_no, prev_size, new_size)
            .await
    }

    /// Chops off the right-most stale branches at a single tree level, in one
    /// transaction. `subtree_total` is the number of blocks below `node_block_no`,
    /// when known (see [`crate::bplus_tree::Node::truncate_right`]). Returns the
    /// next node to process (the right-most surviving child) and its own subtree
    /// total, or `None` once the data (leaf) level has been reached.
    async fn truncate_right_txn(
        fs: &mut MotorFs<BD>,
        file_block_no: BlockNo,
        node_block_no: BlockNo,
        level: usize,
        first_stale_key: u64,
        subtree_total: Option<u64>,
    ) -> Result<Option<(BlockNo, Option<u64>)>> {
        let mut txn = Txn::new_mut(fs);

        let next = if level == 0 {
            crate::bplus_tree::RootNode::truncate_right(
                &mut txn,
                node_block_no,
                file_block_no,
                level,
                first_stale_key,
                subtree_total,
            )
            .await?
        } else {
            crate::bplus_tree::NonRootNode::truncate_right(
                &mut txn,
                node_block_no,
                file_block_no,
                level,
                first_stale_key,
                subtree_total,
            )
            .await?
        };

        txn.commit().await?;
        Ok(next)
    }

    #[cfg(test)]
    pub async fn test_remove_block_txn(
        fs: &'a mut MotorFs<BD>,
        file_id: EntryIdInternal,
        offset: u64,
    ) -> Result<()> {
        assert_eq!(0, offset & (BLOCK_SIZE as u64 - 1));

        let block_key = offset / (BLOCK_SIZE as u64);

        let mut txn = Txn::new_mut(fs);

        // let data_block_no = DirEntryBlock::data_block_at_key(&mut txn, file_id.block_no, block_key)
        //     .await?
        //     .expect(format!("data block at {block_key} not found").as_str());

        let Some(data_block_no) =
            DirEntryBlock::data_block_at_key(&mut txn, file_id.block_no, block_key).await?
        else {
            log::error!("\n\n data block for key {block_key} not found!\n\n");
            crate::bplus_tree::RootNode::test_log_tree(&mut txn, file_id.block_no).await?;
            panic!("\n\n");
        };
        DirEntryBlock::remove_data_block(&mut txn, file_id.block_no, data_block_no, block_key)
            .await?;

        txn.commit().await
    }

    pub async fn do_set_all_permissions_txn(
        fs: &'a mut MotorFs<BD>,
        caller: Role,
        entry_id: EntryIdInternal,
        permissions: RolePermissions,
    ) -> Result<()> {
        Self::do_set_all_permissions_txn_inner(
            fs,
            caller,
            entry_id,
            permissions,
            ExactPermissionAuthority::Runtime,
        )
        .await
    }

    #[cfg(all(feature = "image-admin", target_os = "linux"))]
    pub async fn do_set_all_permissions_image_admin_txn(
        fs: &'a mut MotorFs<BD>,
        caller: Role,
        entry_id: EntryIdInternal,
        permissions: RolePermissions,
    ) -> Result<()> {
        Self::do_set_all_permissions_txn_inner(
            fs,
            caller,
            entry_id,
            permissions,
            ExactPermissionAuthority::ImageAdmin,
        )
        .await
    }

    async fn do_set_all_permissions_txn_inner(
        fs: &'a mut MotorFs<BD>,
        caller: Role,
        entry_id: EntryIdInternal,
        permissions: RolePermissions,
        authority: ExactPermissionAuthority,
    ) -> Result<()> {
        let mut txn = Txn::new_mut(fs);

        let entry_block = txn.get_block(entry_id.block_no).await?.clone();
        dir_entry!(entry_block).validate_entry(entry_id)?;
        let old = dir_entry!(entry_block).metadata().permissions()?;

        match authority {
            ExactPermissionAuthority::Runtime => {
                for role in [Role::System, Role::Interactive, Role::None] {
                    let old_access = old.get(role);
                    let new_access = permissions.get(role);
                    if old_access != new_access
                        && !moto_sdk::async_fs::may_set(caller, role, old_access, new_access)
                    {
                        return Err(ErrorKind::PermissionDenied.into());
                    }
                }
            }
            #[cfg(all(feature = "image-admin", target_os = "linux"))]
            ExactPermissionAuthority::ImageAdmin => {
                if caller != Role::System {
                    return Err(ErrorKind::PermissionDenied.into());
                }
            }
        }
        if !moto_sdk::async_fs::perms_monotonic(permissions) {
            return Err(ErrorKind::PermissionDenied.into());
        }
        drop(entry_block);

        {
            let mut entry_block = txn.get_block(entry_id.block_no).await?;
            let mut entry_ref = entry_block.block_mut();
            let metadata = DirEntryBlock::from_block_mut(&mut entry_ref).metadata_mut();
            metadata.set_permissions(permissions);
            metadata.modified = Timestamp::now();
        }

        txn.commit().await
    }

    /// Make `entry_id` carry the permissions, timestamps and user extensions
    /// of `source`; its own kind and size stay. Host image tools copy entries
    /// between filesystems with this.
    #[cfg(all(feature = "image-admin", target_os = "linux"))]
    pub async fn do_copy_metadata_image_admin_txn(
        fs: &'a mut MotorFs<BD>,
        caller: Role,
        entry_id: EntryIdInternal,
        source: &moto_sdk::async_fs::Metadata,
    ) -> Result<()> {
        let permissions = source.permissions()?;
        if caller != Role::System || !moto_sdk::async_fs::perms_monotonic(permissions) {
            return Err(ErrorKind::PermissionDenied.into());
        }

        let mut txn = Txn::new_mut(fs);

        let mut entry_block = txn.get_block(entry_id.block_no).await?;
        dir_entry!(entry_block).validate_entry(entry_id)?;
        {
            let mut entry_ref = entry_block.block_mut();
            let metadata = DirEntryBlock::from_block_mut(&mut entry_ref).metadata_mut();
            metadata.set_permissions(permissions);
            metadata.created = source.created;
            metadata.modified = source.modified;
            metadata.accessed = source.accessed;
            metadata.user_extensions = source.user_extensions;
        }

        txn.commit().await
    }
}

#[derive(Clone, Copy)]
enum ExactPermissionAuthority {
    Runtime,
    #[cfg(all(feature = "image-admin", target_os = "linux"))]
    ImageAdmin,
}
