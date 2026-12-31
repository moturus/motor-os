//! Motor FS "on disk" layout.
//!
//! All names are UTF-8.
//!
//! Only files and directories are supported (no links).
//!
//! Once a directory entry (a file or a directory) is created,
//! it will keep its ID (block_no + generation) until it is deleted,
//! i.e. moves and renames preserve EntryId.
//!
//! Key facts:
//! - block #0 is superblock.
//! - block #1 is the root directory ("/").
//! - only blocks that contain file data/bytes are purely data blocks,
//!   all other blocks have BlockHeader.
//! - last 14 blocks are reserved for transaction (txn) management.

use std::io::ErrorKind;

use crate::Txn;
use crate::bplus_tree;
use crate::bplus_tree::Node;
use crate::bplus_tree::RootNode;
use bytemuck::Pod;
use moto_sdk::async_fs::AsyncBlockDevice;
pub use moto_sdk::async_fs::BLOCK_SIZE;
use moto_sdk::async_fs::Block;
pub use moto_sdk::async_fs::EntryId;
pub use moto_sdk::async_fs::EntryKind;
use moto_sdk::async_fs::Metadata;
use moto_sdk::async_fs::Timestamp;
use std::io::Result;

pub use moto_sdk::async_fs::{MAX_FILENAME_LEN, validate_filename};
pub const RESERVED_BLOCKS: usize = MAX_BLOCKS_IN_TXN_LOG + 2;

pub(crate) const MAX_BLOCKS_IN_TXN: usize = 32;
pub(crate) const MAX_BLOCKS_IN_TXN_LOG: usize = 64;

/// Maximum logical file size: 8 PiB (2^41 4 KiB blocks, <= 6 B+ tree levels).
pub const MAX_FILE_SIZE: u64 = 1 << 53;
pub(crate) const MAX_FILE_BLOCKS: u64 = MAX_FILE_SIZE / BLOCK_SIZE as u64;

#[cfg(test)]
thread_local! {
    /// Test instrumentation: counts calls to [`Superblock::allocate_block`], so
    /// tests can assert that a truncation allocates nothing -- it sources its
    /// orphan container blocks from the truncated blocks themselves.
    pub(crate) static ALLOC_BLOCK_CALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod)]
#[repr(transparent)]
pub(crate) struct BlockNo(u64);

unsafe impl bytemuck::Zeroable for BlockNo {}

impl BlockNo {
    pub fn null() -> Self {
        Self(0)
    }

    pub fn is_null(&self) -> bool {
        self.0 == 0
    }

    pub fn as_u64(&self) -> u64 {
        self.0
    }

    #[allow(unused)]
    pub const fn from_u64(val: u64) -> Self {
        Self(val)
    }
}

/// EntryId uniquely identifies a file or a directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod)]
#[repr(C, align(16))]
pub(crate) struct EntryIdInternal {
    /// The number of the block the Entry physically resides on.
    /// Never changes, but can be re-used.
    pub block_no: BlockNo,
    /// A unique number, to prevent ABA issues.
    /// Never changes and is never re-used.
    pub generation: u64,
}

unsafe impl bytemuck::Zeroable for EntryIdInternal {}

const _: () = assert!(16 == size_of::<EntryIdInternal>());
const _: () = assert!(size_of::<EntryId>() == size_of::<EntryIdInternal>());

impl From<EntryId> for EntryIdInternal {
    fn from(value: EntryId) -> Self {
        unsafe { core::mem::transmute(value) }
    }
}

impl From<EntryIdInternal> for EntryId {
    fn from(value: EntryIdInternal) -> Self {
        unsafe { core::mem::transmute(value) }
    }
}

impl EntryIdInternal {
    pub fn new(block_no: BlockNo, generation: u64) -> Self {
        Self {
            block_no,
            generation,
        }
    }

    /// A null id, used to terminate a hash-collision list (see
    /// [`DirEntryBlock::next_entry_id`]).
    pub fn null() -> Self {
        Self {
            block_no: BlockNo::null(),
            generation: 0,
        }
    }

    pub fn block_no(&self) -> u64 {
        self.block_no.0
    }
}

pub(crate) const ROOT_DIR_ID_INTERNAL: EntryIdInternal = EntryIdInternal {
    block_no: BlockNo(1),
    generation: 1,
};

pub const ROOT_DIR_ID: EntryId = unsafe { core::mem::transmute(ROOT_DIR_ID_INTERNAL) };

/// Just a random number.
pub(crate) const MAGIC: u64 = 0x0c51_a0bb_b108_3d15;
// Version 2 requires consistent tree block counts and typed non-root nodes.
const SUPERBLOCK_VERSION: u64 = 2;

/// Identifies a whole-device filesystem; opening still validates its header.
pub fn has_superblock_magic(bytes: &[u8]) -> bool {
    bytes.get(..8) == Some(MAGIC.to_le_bytes().as_slice())
}

#[derive(Pod, Clone, Copy)]
#[repr(C)]
pub(crate) struct TxnLogData {
    pub(crate) txn_id: u64,
    pub(crate) num_blocks: u64,
    pub(crate) txn_blocks: [u64; MAX_BLOCKS_IN_TXN_LOG],
}

unsafe impl bytemuck::Zeroable for TxnLogData {}

impl TxnLogData {
    fn validate(&self, txn_log_start: u64) -> Result<usize> {
        if !(1..MAX_BLOCKS_IN_TXN_LOG as u64).contains(&self.num_blocks) {
            return Err(ErrorKind::InvalidData.into());
        }
        let num_blocks = self.num_blocks as usize;
        if self.txn_blocks[0] != 0 {
            return Err(ErrorKind::InvalidData.into());
        }
        for idx in 1..num_blocks {
            let block_no = self.txn_blocks[idx];
            if !(1..txn_log_start).contains(&block_no)
                || self.txn_blocks[1..idx].contains(&block_no)
            {
                return Err(ErrorKind::InvalidData.into());
            }
        }
        Ok(num_blocks)
    }
}

/// Superblock (block #0).
#[derive(Pod, Clone, Copy)]
#[repr(C)]
pub(crate) struct Superblock {
    magic: u64, // MAGIC.
    version: u64,
    num_blocks: u64,        // Must match the extent: its end locates the journal.
    free_blocks: u64,       // The number of unused blocks.
    generation: u64,        // Incremented for new directory entries. Used in EntryId.
    freelist_head: BlockNo, // The head of the block freelist.
    empty_area_start: u64,  // All blocks after this one are unused.
    _reserved: u64,

    pub(crate) txn_log_data: TxnLogData,
}
const _: () = assert!(core::mem::size_of::<Superblock>() < BLOCK_SIZE);
unsafe impl bytemuck::Zeroable for Superblock {}

impl Superblock {
    pub(crate) fn validate(&self, extent_blocks: u64) -> Result<()> {
        if self.magic == MAGIC && self.version != SUPERBLOCK_VERSION {
            // Another format version is not damage: name it.
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                format!(
                    "invalid data: Motor FS version {} is not supported, \
                     this build reads version {SUPERBLOCK_VERSION}",
                    self.version
                ),
            ));
        }
        if self.magic != MAGIC
            || self.num_blocks != extent_blocks
            || extent_blocks <= RESERVED_BLOCKS as u64
        {
            return Err(ErrorKind::InvalidData.into());
        }
        let txn_log_start = extent_blocks - MAX_BLOCKS_IN_TXN_LOG as u64;
        if !(2..=txn_log_start).contains(&self.empty_area_start)
            || self.free_blocks > txn_log_start - 2
            || self.generation == 0
            || self.txn_log_data.txn_id == u64::MAX
        {
            return Err(ErrorKind::InvalidData.into());
        }
        // The free count includes the unused tail and every freelist block.
        if self.accounting_error().is_some()
            || (!self.freelist_head.is_null()
                && (!(2..self.empty_area_start).contains(&self.freelist_head.as_u64())
                    || self.free_blocks <= txn_log_start - self.empty_area_start))
        {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(())
    }

    /// Only a pending journal has a header to validate. A fresh one can be all zero.
    pub(crate) fn validate_replay(&self, main: &Self) -> Result<usize> {
        self.validate(main.num_blocks)?;
        if main.txn_log_data.txn_id.checked_add(1) != Some(self.txn_log_data.txn_id)
            || self.generation < main.generation
        {
            return Err(ErrorKind::InvalidData.into());
        }
        self.txn_log_data
            .validate(self.num_blocks - MAX_BLOCKS_IN_TXN_LOG as u64)
    }

    /// Returns the superblock and the root dir.
    pub fn format(num_blocks: u64) -> (Block, Block) {
        use bytemuck::Zeroable;

        assert!(num_blocks >= RESERVED_BLOCKS as u64);

        let mut block_0 = Block::new_zeroed();
        let sb = block_0.get_mut_at_offset::<Self>(0);
        *sb = Self {
            magic: MAGIC,
            version: SUPERBLOCK_VERSION,
            num_blocks,
            free_blocks: num_blocks - RESERVED_BLOCKS as u64,
            empty_area_start: 2,
            generation: 1,
            freelist_head: BlockNo::null(),
            txn_log_data: TxnLogData::zeroed(),
            _reserved: 0,
        };

        let mut block_1 = Block::new_zeroed();
        let root_dir = block_1.get_mut_at_offset::<DirEntryBlock>(0);

        root_dir.block_header.block_type = BlockType::DirEntry as u8;
        root_dir.block_header.in_use = 1;
        root_dir.block_header.blocks_in_use = 1;

        root_dir.entry_id = ROOT_DIR_ID_INTERNAL;

        // set_name() calls validate_name() which will fail on "/", so we do it manually.
        root_dir.name_bytes[0] = b'/';
        root_dir.name_len = 1;

        root_dir.hash_seed = std::random::random(..);

        let ts = Timestamp::now();
        root_dir.metadata.created = ts;
        root_dir.metadata.modified = ts;
        root_dir.metadata.set_kind(EntryKind::Directory);

        root_dir.btree_root.init_new_root();

        (block_0, block_1)
    }

    pub fn free_blocks(&self) -> u64 {
        self.free_blocks
    }

    #[cfg(test)]
    pub(crate) fn freelist_is_empty(&self) -> bool {
        self.freelist_head.is_null()
    }

    /// The free-block accounting error while the freelist is empty: positive
    /// for a deficit, negative for a surplus. The arithmetic is wide enough
    /// that a corrupt superblock yields an error instead of an overflow.
    fn accounting_error(&self) -> Option<i128> {
        if !self.freelist_head.is_null() {
            return None;
        }
        let accounted = self.empty_area_start as i128
            + self.free_blocks as i128
            + MAX_BLOCKS_IN_TXN_LOG as i128;
        let error = self.num_blocks as i128 - accounted;
        (error != 0).then_some(error)
    }

    #[inline]
    pub(crate) fn check_accounting(&self) -> Result<()> {
        let Some(error) = self.accounting_error() else {
            return Ok(());
        };
        log::error!(
            "Free block accounting error: num_blocks: {} empty_area_start: {} free_blocks: {}\n\tFree block {}: {}",
            self.num_blocks,
            self.empty_area_start,
            self.free_blocks,
            if error > 0 { "deficit" } else { "surplus" },
            error.unsigned_abs()
        );
        #[cfg(test)]
        {
            panic!();
        }
        #[cfg(not(test))]
        Err(ErrorKind::InvalidData.into())
    }

    /// Allocate a directory entry with a fresh generation, including for files.
    pub async fn allocate_entry<BD: AsyncBlockDevice>(
        txn: &mut Txn<'_, BD>,
    ) -> Result<EntryIdInternal> {
        let mut sb_block = txn.get_block(BlockNo(0)).await?;
        let generation = sb_block
            .block()
            .get_at_offset::<Self>(0)
            .generation
            .checked_add(1)
            .ok_or(ErrorKind::InvalidData)?;
        let block_no = Self::allocate_block(txn).await?;
        sb_block
            .block_mut()?
            .get_mut_at_offset::<Self>(0)
            .generation = generation;
        Ok(EntryIdInternal::new(block_no, generation))
    }

    // Allocate a new/empty block without assigning an entry generation.
    #[allow(clippy::await_holding_refcell_ref)]
    pub async fn allocate_block<BD: AsyncBlockDevice>(txn: &mut Txn<'_, BD>) -> Result<BlockNo> {
        #[cfg(test)]
        ALLOC_BLOCK_CALLS.with(|c| c.set(c.get() + 1));

        let mut sb_block = txn.get_block(BlockNo(0)).await?;
        let mut superblock_ref = sb_block.block_mut()?;
        let superblock = superblock_ref.get_mut_at_offset::<Self>(0);

        if superblock.free_blocks == 0 {
            log::warn!("Storage full. Total blocks: {}.", superblock.num_blocks);
            return Err(ErrorKind::StorageFull.into());
        }

        let head_bn = superblock.freelist_head;
        if head_bn.is_null() {
            superblock.check_accounting()?;
            superblock.free_blocks -= 1;
            superblock.empty_area_start += 1;
            return Ok(BlockNo(superblock.empty_area_start - 1));
        };

        // Refcell may get re-borrowed in Self::reallocate_first_block, so we should drop the ref.
        drop(superblock_ref);

        let head_block = txn.get_block(head_bn).await?.clone();
        let head_ref = head_block.block();
        let ebh = head_ref.get_at_offset::<EmptyBlockHeader>(0);
        let maybe_next = ebh.next_empty_block;

        let (opt_next_head, res) = match BlockType::from_u8(ebh.block_type)
            .inspect_err(|err| log::error!("allocate_block: {err:?}"))?
        {
            BlockType::FileEntry => {
                drop(head_ref);
                let res = Self::reallocate_first_block(txn, head_bn).await?;
                if res == head_bn {
                    (Some(maybe_next), res)
                } else {
                    (None, res)
                }
            }
            BlockType::DirEntry => panic!("This is a bug"),
            BlockType::TreeNode => panic!("This is a bug"),
            BlockType::EmptyBlock => (Some(maybe_next), head_bn),
        };

        let mut superblock_ref = sb_block.block_mut()?;
        let superblock = superblock_ref.get_mut_at_offset::<Self>(0);
        if let Some(next_head) = opt_next_head {
            superblock.freelist_head = next_head;
        }
        superblock.free_blocks -= 1;
        Ok(res)
    }

    /// Take the first block in use by the file entry, detach it from the file, and return it.
    async fn reallocate_first_block<BD: AsyncBlockDevice>(
        txn: &mut Txn<'_, BD>,
        file_block_no: BlockNo,
    ) -> Result<BlockNo> {
        let Some(kv) = RootNode::first_child(txn, file_block_no).await? else {
            #[cfg(all(test, debug_assertions))]
            {
                let target_block = txn.get_block(file_block_no).await?;
                let block_ref = target_block.block();
                let entry = DirEntryBlock::from_block(&block_ref);
                assert_eq!(entry.kind(), EntryKind::File);
                assert_eq!(1, entry.block_header.blocks_in_use);
                // log::warn!("ACCOUNTING MATCHES!");
            }
            // No children: use this (root/entry) block.
            return Ok(file_block_no);
        };

        // Prev accounting.
        let mut sb_block = txn.get_block(BlockNo(0)).await?;
        let free_blocks_prev = sb_block.block().get_at_offset::<Superblock>(0).free_blocks;

        // The main op.
        DirEntryBlock::unlink_child_block(txn, file_block_no, kv.child_block_no, kv.key).await?;

        // Now accounting.
        let free_blocks_now = sb_block.block().get_at_offset::<Superblock>(0).free_blocks;

        // We are reallocating: all "freed" blocks were already accounted as free,
        // so we must adjust the count to avoid double-counting them.
        sb_block
            .block_mut()?
            .get_mut_at_offset::<Superblock>(0)
            .free_blocks = free_blocks_prev;

        DirEntryBlock::decrement_blocks_in_use(
            txn,
            file_block_no,
            free_blocks_now - free_blocks_prev + 1,
        )
        .await?;

        #[cfg(all(test, debug_assertions))]
        sb_block
            .block()
            .get_at_offset::<Superblock>(0)
            .check_accounting()?;

        Ok(kv.child_block_no)
    }

    // Free a single block without looking inside: could be a data block, or an empty file/directory.
    #[allow(clippy::await_holding_refcell_ref)]
    pub async fn free_single_block<BD: AsyncBlockDevice>(
        txn: &mut Txn<'_, BD>,
        block_no: BlockNo,
    ) -> Result<()> {
        assert!(block_no.as_u64() > 1);
        let mut sb_block = txn.get_block(BlockNo(0)).await?.clone();
        let mut sb_mut_ref = sb_block.block_mut()?;
        let this = sb_mut_ref.get_mut_at_offset::<Self>(0);

        assert!(block_no.as_u64() < (this.num_blocks - MAX_BLOCKS_IN_TXN_LOG as u64));

        if block_no.as_u64() == (this.empty_area_start - 1) {
            this.free_blocks += 1;
            this.empty_area_start -= 1;
            return Ok(());
        }

        let mut target_block = txn.get_block(block_no).await?.clone();
        let mut target_mut_ref = target_block.block_mut()?;
        let ebh = target_mut_ref.get_mut_at_offset::<EmptyBlockHeader>(0);
        ebh.block_type = BlockType::EmptyBlock as u8;
        ebh.next_empty_block = this.freelist_head;
        this.freelist_head = block_no;
        this.free_blocks += 1;

        Ok(())
    }

    pub async fn free_complex_block<BD: AsyncBlockDevice>(
        txn: &mut Txn<'_, BD>,
        block_no: BlockNo,
    ) -> Result<()> {
        let mut target_block = txn.get_block(block_no).await?.clone();
        let mut sb_block = txn.get_block(BlockNo(0)).await?.clone();

        let mut target_mut_ref = target_block.block_mut()?;

        let bh = target_mut_ref.get_mut_at_offset::<BlockHeader>(0);
        let blocks_in_use = match BlockType::from_u8(bh.block_type)? {
            BlockType::FileEntry => bh.blocks_in_use,
            BlockType::DirEntry => panic!("This is a bug."),
            BlockType::TreeNode => panic!("This is a bug."),
            BlockType::EmptyBlock => panic!("This is a bug."),
        };

        let mut sb_mut_ref = sb_block.block_mut()?;
        let this = sb_mut_ref.get_mut_at_offset::<Self>(0);
        let ebh = target_mut_ref.get_mut_at_offset::<EmptyBlockHeader>(0);
        ebh.next_empty_block = this.freelist_head;
        this.free_blocks += blocks_in_use;
        this.freelist_head = block_no;

        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum BlockType {
    FileEntry = 1,  // Also B+ tree root node.
    DirEntry = 2,   // Also B+ tree root node.
    TreeNode = 3,   // B+ tree node.
    EmptyBlock = 4, // A standalone empty block.
}

impl BlockType {
    pub(crate) fn from_u8(val: u8) -> Result<Self> {
        match val {
            1 => Ok(Self::FileEntry),
            2 => Ok(Self::DirEntry),
            3 => Ok(Self::TreeNode),
            4 => Ok(Self::EmptyBlock),
            _ => Err(std::io::Error::from(ErrorKind::InvalidData)),
        }
    }
}

#[derive(Pod, Clone, Copy)]
#[repr(C)]
pub(crate) struct EmptyBlockHeader {
    block_type: u8, // Must be BlockType::EmptyBlock.
    in_use: u8,     // 1 => true, 0 => false; _ => block corrupted.
    _padding_1: [u8; 6],

    // The number of blocks, including this block and tree nodes, the entity is using.
    blocks_in_use: u64,
    next_empty_block: BlockNo, // Null if this is the last empty block.
}

const _: () = assert!(24 == core::mem::size_of::<EmptyBlockHeader>());
unsafe impl bytemuck::Zeroable for EmptyBlockHeader {}

#[derive(Pod, Clone, Copy)]
#[repr(C)]
pub(crate) struct BlockHeader {
    block_type: u8,
    in_use: u8, // 1 => true, 0 => false; _ => block corrupted.
    _padding_1: [u8; 6],

    // The number of blocks, including this block and tree nodes, the entity is using.
    blocks_in_use: u64,
}

impl BlockHeader {
    pub(crate) fn block_type(&self) -> Result<BlockType> {
        BlockType::from_u8(self.block_type)
    }

    pub fn set_block_type(&mut self, block_type: BlockType) {
        self.block_type = block_type as u8;
    }

    pub fn set_in_use(&mut self, in_use: bool) {
        self.in_use = u8::from(in_use);
    }

    pub fn set_blocks_in_use(&mut self, blocks_in_use: u64) {
        self.blocks_in_use = blocks_in_use;
    }
}

const _: () = assert!(16 == core::mem::size_of::<BlockHeader>());
unsafe impl bytemuck::Zeroable for BlockHeader {}

/// Directory Entry (file or directory) Header.
#[derive(Pod, Clone, Copy)]
#[repr(C, align(4096))]
pub(crate) struct DirEntryBlock {
    block_header: BlockHeader,
    entry_id: EntryIdInternal,  // offset 16. Overwritten in empty blocks.
    parent_id: EntryIdInternal, // offset 32.

    // When several entries hash names to the same value, they form an SLL.
    next_entry_id: EntryIdInternal, // offset 48.

    metadata: Metadata, // offset 64.

    name_bytes: [u8; MAX_FILENAME_LEN], // offset 192.
    name_len: u8,

    // We use Cityhash64 to hash entry names; each directory has a random hash seed.
    hash_seed: u64, // offset 432.

    btree_root: bplus_tree::Node<BTREE_ROOT_ORDER>,
    _padding: [u8; 16],
}

unsafe impl bytemuck::Zeroable for DirEntryBlock {}

pub(crate) const BTREE_ROOT_ORDER: usize = 226;
pub(crate) const BTREE_ROOT_OFFSET: usize = 456;

const _: () = assert!(BLOCK_SIZE == core::mem::size_of::<DirEntryBlock>());
const _: () = assert!(BTREE_ROOT_OFFSET == core::mem::offset_of!(DirEntryBlock, btree_root));

pub(crate) const BTREE_NODE_ORDER: usize = 253;
pub(crate) const BTREE_NODE_OFFSET: usize = 24;

/// Where a small file's inline data begins inside its entry block: the same
/// region the B+ tree root would occupy. A small file stores its bytes here
/// instead of in a separate data block reached through the tree.
pub(crate) const INLINE_DATA_OFFSET: usize = BTREE_ROOT_OFFSET;

/// The largest file size (in bytes) that is stored inline. A file is inline iff
/// `size <= INLINE_CAPACITY`; this is a hard invariant -- every operation that
/// changes a file's size keeps the representation in step (see
/// [`DirEntryBlock::convert_inline_to_tree`] and `Txn::do_resize_txn`).
pub(crate) const INLINE_CAPACITY: u64 = (BLOCK_SIZE - INLINE_DATA_OFFSET) as u64;

impl DirEntryBlock {
    pub fn from_block(block: &Block) -> &Self {
        block.get_at_offset(0)
    }

    pub fn from_block_mut(block: &mut Block) -> &mut Self {
        block.get_mut_at_offset(0)
    }

    pub fn kind(&self) -> EntryKind {
        match BlockType::from_u8(self.block_header.block_type).unwrap() {
            BlockType::FileEntry => EntryKind::File,
            BlockType::DirEntry => EntryKind::Directory,
            _ => panic!("Dir entries must be pre-validated."),
        }
    }

    pub fn next_entry_id(&self) -> Option<EntryIdInternal> {
        if self.next_entry_id.block_no.is_null() {
            None
        } else {
            Some(self.next_entry_id)
        }
    }

    pub fn in_use(&self) -> Result<bool> {
        let in_use = self.block_header.in_use;
        match in_use {
            0 => Ok(false),
            1 => Ok(true),
            _ => {
                // The user could have passed a bad entry_id, so this is not necessarily an error.
                log::warn!(
                    "Corrupt dir entry: block {:x}: in_use: {in_use}",
                    self.entry_id.block_no.as_u64()
                );
                Err(ErrorKind::InvalidData.into())
            }
        }
    }

    pub fn entry_id_with_validation(
        &self,
        block_no: BlockNo,
    ) -> Result<(EntryIdInternal, EntryKind)> {
        let entry_id = self.entry_id;
        if entry_id.block_no != block_no {
            log::error!("Corrupt dir entry: block no {block_no:?} does not match {entry_id:?}.");
            return Err(ErrorKind::InvalidData.into());
        }
        if self.block_header.in_use != 1 {
            log::error!("Corrupt dir entry {:?}: not in use.", self.entry_id);
            return Err(ErrorKind::InvalidData.into());
        }

        self.validate_entry(entry_id)?;
        Ok((entry_id, self.metadata.kind()))
    }

    #[cfg(all(test, debug_assertions))]
    pub(crate) fn hash_debug(filename: &str) -> u64 {
        // To test hash collisions, in debug tests we keep the first bytes as hash.
        let mut hash = 0_u64;
        for idx in 0..8.min(filename.len()) {
            let byte = filename.as_bytes()[idx];
            hash |= (byte as u64) << (idx * 8);
        }

        hash
    }

    pub fn hash(&self, filename: &str) -> u64 {
        assert_eq!(self.kind(), EntryKind::Directory);

        #[cfg(all(test, debug_assertions))]
        return Self::hash_debug(filename);

        #[cfg(not(all(test, debug_assertions)))]
        crate::city_hash::city_hash64_with_seed(filename.as_bytes(), self.hash_seed)
    }

    pub fn validate_entry(&self, entry_id: EntryIdInternal) -> Result<()> {
        if !self.in_use()? {
            // This can be a user error, so we don't log an error.
            log::trace!("{}:{} {entry_id:?} not in use.", file!(), line!());
            return Err(ErrorKind::InvalidInput.into());
        }

        if self.entry_id != entry_id {
            // Almost always a stale reference rather than damaged storage:
            // the block was freed and re-allocated, so the generations differ
            // while the block numbers still match. Print both fields --
            // printing block numbers alone produced the memorably useless
            // "Corrupt dir entry: 20280 != 20280".
            log::error!(
                "Stale dir entry: \n\tblock {:x} generation {} != block {:x} generation {}",
                self.entry_id.block_no.as_u64(),
                self.entry_id.generation,
                entry_id.block_no.as_u64(),
                entry_id.generation
            );
            return Err(ErrorKind::InvalidData.into());
        }

        match BlockType::from_u8(self.block_header.block_type)? {
            BlockType::FileEntry | BlockType::DirEntry => {}
            block_type => {
                log::error!(
                    "Corrupt dir entry {:?}: block_type: {block_type:?}",
                    self.entry_id
                );
                return Err(ErrorKind::InvalidInput.into());
            }
        }

        let _ = self.metadata.try_kind()?;

        Ok(())
    }

    pub async fn first_child<BD: AsyncBlockDevice>(
        &self,
        txn: &mut Txn<'_, BD>,
    ) -> Result<Option<BlockNo>> {
        assert_eq!(self.kind(), EntryKind::Directory);
        Node::<BTREE_ROOT_ORDER>::first_child(txn, self.entry_id.block_no)
            .await
            .map(|maybe_kv| maybe_kv.map(|kv| kv.child_block_no))
    }

    pub async fn next_child<BD: AsyncBlockDevice>(
        &self,
        txn: &mut Txn<'_, BD>,
        hash: u64,
    ) -> Result<Option<BlockNo>> {
        assert_eq!(self.kind(), EntryKind::Directory);
        Node::<BTREE_ROOT_ORDER>::next_child(txn, self.entry_id.block_no, BTREE_ROOT_OFFSET, hash)
            .await
    }

    pub async fn first_child_with_hash<BD: AsyncBlockDevice>(
        &self,
        txn: &mut Txn<'_, BD>,
        hash: u64,
    ) -> Result<Option<BlockNo>> {
        assert_eq!(self.kind(), EntryKind::Directory);
        Node::<BTREE_ROOT_ORDER>::first_child_with_key(txn, self.entry_id.block_no, hash).await
    }

    pub async fn data_block_at_key<BD: AsyncBlockDevice>(
        txn: &mut Txn<'_, BD>,
        file_block_no: BlockNo,
        block_key: u64,
    ) -> Result<Option<BlockNo>> {
        Node::<BTREE_ROOT_ORDER>::first_child_with_key(txn, file_block_no, block_key).await
    }

    /// As [`Self::data_block_at_key`], but also returns the tree node the
    /// search ended in, for use as a sequential-lookup cursor.
    pub async fn data_block_at_key_with_leaf<BD: AsyncBlockDevice>(
        txn: &mut Txn<'_, BD>,
        file_block_no: BlockNo,
        block_key: u64,
    ) -> Result<(Option<BlockNo>, BlockNo)> {
        Node::<BTREE_ROOT_ORDER>::first_child_with_key_and_leaf(txn, file_block_no, block_key).await
    }

    pub fn parent_id(&self) -> EntryIdInternal {
        self.parent_id
    }

    pub fn set_parent_id(&mut self, parent_id: EntryIdInternal) {
        self.parent_id = parent_id;
    }

    pub fn name(&self) -> Result<&str> {
        let name_len = self.name_len as usize;
        if name_len > self.name_bytes.len() {
            log::error!(
                "Corrupt dir entry {:?}: name_len: {name_len}",
                self.entry_id
            );
            return Err(ErrorKind::InvalidData.into());
        }
        let name_slice = &self.name_bytes[0..name_len];
        str::from_utf8(name_slice).map_err(|e| {
            log::error!("Corrupt dir entry {:?}: utf8 error: {e:?}", self.entry_id);
            ErrorKind::InvalidData.into()
        })
    }

    pub fn set_name(&mut self, filename: &str) -> Result<()> {
        validate_filename(filename)?;

        self.name_bytes[..filename.len()].clone_from_slice(filename.as_bytes());
        self.name_len = filename.len() as u8;

        Ok(())
    }

    pub fn metadata(&self) -> &Metadata {
        &self.metadata
    }

    pub fn metadata_mut(&mut self) -> &mut Metadata {
        &mut self.metadata
    }

    /// Total number of blocks this entry occupies: the entry block itself plus
    /// every tree node and data block reachable from it.
    pub fn blocks_in_use(&self) -> u64 {
        self.block_header.blocks_in_use
    }

    pub async fn get_hash<BD: AsyncBlockDevice>(
        txn: &mut Txn<'_, BD>,
        parent_id: EntryIdInternal,
        filename: &str,
    ) -> Result<u64> {
        let parent_block = txn.get_block(parent_id.block_no).await?;
        dir_entry!(parent_block).validate_entry(parent_id)?;

        Ok(dir_entry!(parent_block).hash(filename))
    }

    pub async fn insert_data_block<BD: AsyncBlockDevice>(
        txn: &mut Txn<'_, BD>,
        file_id: EntryIdInternal,
        block_key: u64,
    ) -> Result<BlockNo> {
        let sb_block = txn.get_block(BlockNo(0)).await?;
        let free_blocks_prev = sb_block.block().get_at_offset::<Superblock>(0).free_blocks;

        let data_block_no = Superblock::allocate_block(txn).await?;
        // We just allocated a new data block: need to zero it out.
        let _ = txn.get_empty_block_mut(data_block_no)?;

        Self::link_child_block(txn, file_id.block_no, data_block_no, block_key).await?;

        let used_blocks =
            free_blocks_prev - sb_block.block().get_at_offset::<Superblock>(0).free_blocks;

        Self::increment_blocks_in_use(txn, file_id.block_no, used_blocks).await?;

        Ok(data_block_no)
    }

    /// Unlinks and frees a single data block from `file_block_no`, accounting
    /// for both the data block and any B+ tree nodes freed during rebalancing.
    pub async fn remove_data_block<BD: AsyncBlockDevice>(
        txn: &mut Txn<'_, BD>,
        file_block_no: BlockNo,
        data_block_no: BlockNo,
        block_key: u64,
    ) -> Result<()> {
        let sb_block = txn.get_block(BlockNo(0)).await?;
        let free_blocks_prev = sb_block.block().get_at_offset::<Superblock>(0).free_blocks;

        Self::unlink_child_block(txn, file_block_no, data_block_no, block_key).await?;
        Superblock::free_single_block(txn, data_block_no).await?;

        let freed_blocks =
            sb_block.block().get_at_offset::<Superblock>(0).free_blocks - free_blocks_prev;
        Self::decrement_blocks_in_use(txn, file_block_no, freed_blocks).await
    }

    /// Converts a file from inline storage to B+ tree storage. The file's inline
    /// bytes `[0, inline_size)` (which fit in the entry block) become the contents
    /// of data block key 0, and the entry's data region becomes an empty-then-
    /// populated tree root. The recorded size is left unchanged -- the caller sets
    /// it. `inline_size` is the file's current size (`<= INLINE_CAPACITY`).
    ///
    /// Used when a write or grow pushes a file past [`INLINE_CAPACITY`].
    pub async fn convert_inline_to_tree<BD: AsyncBlockDevice>(
        txn: &mut Txn<'_, BD>,
        file_id: EntryIdInternal,
        inline_size: u64,
    ) -> Result<()> {
        // Capture the inline bytes before the tree root overwrites that region.
        let data: Vec<u8> = if inline_size > 0 {
            let entry_block = txn.get_block(file_id.block_no).await?;
            entry_block.block().as_bytes()
                [INLINE_DATA_OFFSET..INLINE_DATA_OFFSET + inline_size as usize]
                .to_vec()
        } else {
            Vec::new()
        };

        // Reset the entry's data region to an empty B+ tree root.
        {
            let mut entry_block = txn.get_block(file_id.block_no).await?;
            let mut entry_ref = entry_block.block_mut()?;
            Self::from_block_mut(&mut entry_ref)
                .btree_root
                .init_new_root();
        }

        // Move the captured bytes (if any) into data block key 0.
        if !data.is_empty() {
            let data_block_no = Self::insert_data_block(txn, file_id, 0).await?;
            let mut data_block = txn.get_block(data_block_no).await?;
            data_block.block_mut()?.as_bytes_mut()[..data.len()].copy_from_slice(&data);
        }

        Ok(())
    }

    #[allow(clippy::await_holding_refcell_ref)]
    pub async fn set_file_size_in_entry<BD: AsyncBlockDevice>(
        txn: &mut Txn<'_, BD>,
        file_block_no: BlockNo,
        new_size: u64,
    ) -> Result<()> {
        let mut entry_block = txn.get_block(file_block_no).await?;
        let mut entry_ref = entry_block.block_mut()?;
        let entry = DirEntryBlock::from_block_mut(&mut entry_ref);
        assert_eq!(entry.kind(), EntryKind::File);

        entry.metadata.modified = Timestamp::now();
        entry.metadata.size = new_size;

        Ok(())
    }

    pub fn init_child_entry<'a, 'b, BD: AsyncBlockDevice>(
        txn: &'b mut Txn<'a, BD>,
        parent_id: EntryIdInternal,
        entry_id: EntryIdInternal,
        kind: moto_sdk::async_fs::EntryKind,
        filename: &str,
        permissions: moto_sdk::async_fs::RolePermissions,
    ) -> Result<()> {
        let mut child_block = txn.get_empty_block_mut(entry_id.block_no)?;
        let mut child_block_ref = child_block.block_mut()?;
        let child = Self::from_block_mut(&mut child_block_ref);

        child.block_header.block_type = match kind {
            EntryKind::Directory => BlockType::DirEntry as u8,
            EntryKind::File => BlockType::FileEntry as u8,
        };

        child.block_header.in_use = 1;
        child.block_header.blocks_in_use = 1;

        child.entry_id = entry_id;
        child.set_name(filename).unwrap();

        child.metadata.set_kind(kind);
        child.metadata.set_permissions(permissions);
        child.parent_id = parent_id;

        child.hash_seed = std::random::random(..);

        let ts = Timestamp::now();
        child.metadata.created = ts;
        child.metadata.modified = ts;

        child.btree_root.init_new_root();
        Ok(())
    }

    pub async fn delete_entry<BD: AsyncBlockDevice>(
        txn: &mut Txn<'_, BD>,
        entry_id: EntryIdInternal,
    ) -> Result<()> {
        let entry_block = txn.get_block(entry_id.block_no).await?.clone();
        dir_entry!(entry_block).validate_entry(entry_id)?;
        let parent_id = dir_entry!(entry_block).parent_id();
        let size = dir_entry!(entry_block).metadata().size;

        if size == 0 {
            drop(entry_block);
            // Unlink first, in case there is a hash collision and this entry has a next poiner set.
            DirEntryBlock::unlink_entry(txn, parent_id, entry_id, true).await?;
            return Superblock::free_single_block(txn, entry_id.block_no).await;
        }

        let entry_kind = dir_entry!(entry_block).kind();
        drop(entry_block);

        match entry_kind {
            EntryKind::Directory => Err(ErrorKind::DirectoryNotEmpty.into()),
            EntryKind::File => {
                // Unlink first, in case there is a hash collision and this entry has a next poiner set.
                DirEntryBlock::unlink_entry(txn, parent_id, entry_id, true).await?;
                // An inline file is just its entry block (no tree); a tree file's
                // data blocks are reclaimed lazily via the free list.
                if size <= INLINE_CAPACITY {
                    Superblock::free_single_block(txn, entry_id.block_no).await
                } else {
                    Superblock::free_complex_block(txn, entry_id.block_no).await
                }
            }
        }
    }

    pub async fn unlink_entry<BD: AsyncBlockDevice>(
        txn: &mut Txn<'_, BD>,
        parent_id: EntryIdInternal,
        entry_id: EntryIdInternal,
        mark_not_used: bool,
    ) -> Result<()> {
        // Read the entry: validate its parent, optionally retire it, and capture
        // its successor in the hash-collision list plus its name (to recompute the
        // hash). Detach its own forward link so the block is clean if it is later
        // re-linked (a move/rename re-links the same block under a new name).
        let (entry_next, name_buf, name_len) = {
            let mut entry_block = txn.get_block(entry_id.block_no).await?;
            let mut entry_ref = entry_block.block_mut()?;
            let entry = DirEntryBlock::from_block_mut(&mut entry_ref);
            assert_eq!(entry.parent_id, parent_id); // The caller must ensure this.
            if mark_not_used {
                entry.block_header.in_use = 0;
            }
            let entry_next = entry.next_entry_id();
            entry.next_entry_id = EntryIdInternal::null();

            let name = entry.name()?;
            let mut name_buf = [0_u8; 256];
            let name_len = name.len();
            assert!(name_len <= name_buf.len());
            name_buf[..name_len].copy_from_slice(name.as_bytes());

            (entry_next, name_buf, name_len)
        };

        let hash = Self::get_hash(txn, parent_id, unsafe {
            str::from_utf8_unchecked(&name_buf[..name_len])
        })
        .await?;

        let Some(list_head_block_no) =
            Node::<BTREE_ROOT_ORDER>::first_child_with_key(txn, parent_id.block_no, hash).await?
        else {
            log::error!("Invalid hash for entry {entry_id:?}.");
            return Err(ErrorKind::InvalidData.into());
        };

        if list_head_block_no == entry_id.block_no {
            // The entry is the list head -- the block the tree points at for this
            // hash.
            match entry_next {
                // Sole entry for this hash: drop the tree link entirely.
                None => {
                    Node::<BTREE_ROOT_ORDER>::root_delete_link(
                        txn,
                        parent_id.block_no,
                        hash,
                        entry_id.block_no,
                    )
                    .await?;
                }
                // Promote the successor to head: the tree key is unchanged, only
                // its child pointer moves, so swap it in place (no rebalance).
                Some(next) => {
                    Node::<BTREE_ROOT_ORDER>::replace_link(
                        txn,
                        parent_id.block_no,
                        hash,
                        entry_id.block_no,
                        next.block_no,
                    )
                    .await?;
                }
            }
        } else {
            // The entry is past the head: walk the collision list to its
            // predecessor and splice the entry out. The list can be long, so the
            // traversal uses untracked reads; only the predecessor, which we
            // actually modify, is fetched tracked.
            let mut pred_block_no = list_head_block_no;
            loop {
                let pred_next = {
                    let pred_block = txn.get_block_untracked(pred_block_no).await?;
                    dir_entry!(pred_block).next_entry_id()
                };
                let Some(pred_next) = pred_next else {
                    log::error!("unlink_entry: {entry_id:?} not found in hash list");
                    return Err(ErrorKind::InvalidData.into());
                };
                if pred_next.block_no == entry_id.block_no {
                    let mut pred_block = txn.get_block(pred_block_no).await?;
                    Self::from_block_mut(&mut *pred_block.block_mut()?).next_entry_id =
                        entry_next.unwrap_or_else(EntryIdInternal::null);
                    break;
                }
                pred_block_no = pred_next.block_no;
            }
        }

        let mut parent_block = txn.get_block(parent_id.block_no).await?;
        Self::from_block_mut(&mut *parent_block.block_mut()?)
            .metadata
            .modified = Timestamp::now();
        Self::from_block_mut(&mut *parent_block.block_mut()?)
            .metadata
            .size -= 1;

        Ok(())
    }

    pub async fn link_child_block<BD: AsyncBlockDevice>(
        txn: &mut Txn<'_, BD>,
        parent_block_no: BlockNo,
        child_block_no: BlockNo,
        key: u64,
    ) -> Result<()> {
        let mut parent_block = txn.get_block(parent_block_no).await?;
        Self::from_block_mut(&mut *parent_block.block_mut()?)
            .metadata
            .modified = Timestamp::now();

        loop {
            let result = Node::<BTREE_ROOT_ORDER>::node_insert_link(
                txn,
                parent_block_no,
                key,
                child_block_no,
                BlockNo::null(),
                0,
            )
            .await;

            if let Err(err) = &result {
                match err.kind() {
                    ErrorKind::Interrupted => {
                        // A node split mid-insert; retry the descent.
                        log::trace!("link_child_block: interrupted: retry");
                        continue;
                    }
                    ErrorKind::AlreadyExists => {
                        // The key (name hash) already has a link in the tree: a
                        // hash collision. The tree keeps a single link per hash --
                        // the head of the collision list -- so append this entry
                        // to that list rather than touching the tree.
                        return Self::append_to_hash_list(
                            txn,
                            parent_block_no,
                            key,
                            child_block_no,
                        )
                        .await;
                    }
                    _ => {}
                }
            }

            return result;
        }
    }

    /// Appends `child_block_no` to the tail of the hash-collision list whose head
    /// the directory tree maps `key` to (see [`Self::next_entry_id`]). Called when
    /// an insert collides with an existing name hash.
    async fn append_to_hash_list<BD: AsyncBlockDevice>(
        txn: &mut Txn<'_, BD>,
        parent_block_no: BlockNo,
        key: u64,
        child_block_no: BlockNo,
    ) -> Result<()> {
        let Some(head_block_no) =
            Node::<BTREE_ROOT_ORDER>::first_child_with_key(txn, parent_block_no, key).await?
        else {
            log::error!("append_to_hash_list: no list head for key {key}");
            return Err(ErrorKind::InvalidData.into());
        };

        // The new entry's full id (with generation), to store in the tail's link.
        let child_id = {
            let child_block = txn.get_block(child_block_no).await?;
            dir_entry!(child_block).entry_id
        };

        // Walk to the tail of the list. The list can be long, so the read-only
        // traversal uses untracked reads (see `Txn::get_block_untracked`); only
        // the tail, which we actually modify, is fetched tracked.
        let mut tail_block_no = head_block_no;
        loop {
            if tail_block_no == child_block_no {
                log::error!("append_to_hash_list: {child_block_no:?} already linked");
                return Err(ErrorKind::InvalidData.into());
            }
            let next = {
                let tail_block = txn.get_block_untracked(tail_block_no).await?;
                dir_entry!(tail_block).next_entry_id()
            };
            match next {
                Some(next_id) => tail_block_no = next_id.block_no,
                None => break,
            }
        }

        let mut tail_block = txn.get_block(tail_block_no).await?;
        Self::from_block_mut(&mut *tail_block.block_mut()?).next_entry_id = child_id;
        Ok(())
    }

    pub async fn unlink_child_block<BD: AsyncBlockDevice>(
        txn: &mut Txn<'_, BD>,
        parent_block_no: BlockNo,
        child_block_no: BlockNo,
        key: u64,
    ) -> Result<()> {
        let mut parent_block = txn.get_block(parent_block_no).await?;
        Self::from_block_mut(&mut *parent_block.block_mut()?)
            .metadata
            .modified = Timestamp::now();

        Node::<BTREE_ROOT_ORDER>::root_delete_link(txn, parent_block_no, key, child_block_no).await
    }

    pub async fn increment_dir_size<BD: AsyncBlockDevice>(
        txn: &mut Txn<'_, BD>,
        dir_id: EntryIdInternal,
    ) -> Result<()> {
        let mut dir_block = txn.get_block(dir_id.block_no).await?;
        Self::from_block_mut(&mut *dir_block.block_mut()?)
            .metadata
            .size += 1;
        Self::from_block_mut(&mut *dir_block.block_mut()?)
            .metadata
            .modified = Timestamp::now();
        Ok(())
    }

    pub async fn increment_blocks_in_use<BD: AsyncBlockDevice>(
        txn: &mut Txn<'_, BD>,
        entry_block_no: BlockNo,
        val: u64,
    ) -> Result<()> {
        let mut entry_block = txn.get_block(entry_block_no).await?;
        let mut block_mut = entry_block.block_mut()?;
        let self_ = Self::from_block_mut(&mut block_mut);
        self_.block_header.blocks_in_use += val;
        self_.metadata.modified = Timestamp::now();
        Ok(())
    }

    pub async fn decrement_blocks_in_use<BD: AsyncBlockDevice>(
        txn: &mut Txn<'_, BD>,
        entry_block_no: BlockNo,
        val: u64,
    ) -> Result<()> {
        let mut entry_block = txn.get_block(entry_block_no).await?;
        let mut block_mut = entry_block.block_mut()?;
        let self_ = Self::from_block_mut(&mut block_mut);
        self_.metadata.modified = Timestamp::now();
        // Every block that leaves the entry was counted when it joined.
        self_.block_header.blocks_in_use = self_
            .block_header
            .blocks_in_use
            .checked_sub(val)
            .ok_or(ErrorKind::InvalidData)?;
        Ok(())
    }
}

// Note: this macro returns a refcell's ref, which clippy flags when held across .await.
// This may or may not be an issue. In any case, the worse that would happen is a panic,
// not a silent data corruption.
macro_rules! dir_entry {
    ($cached_block:ident) => {
        crate::layout::DirEntryBlock::from_block(&$cached_block.block())
    };
}

pub(crate) use dir_entry;

#[cfg(test)]
mod tests {
    use super::*;
    use bytemuck::Zeroable;

    #[test]
    fn superblock_accounting() {
        const N: u64 = crate::MIN_BLOCKS;
        let (block, _) = Superblock::format(N);
        let mut sb = *block.get_at_offset::<Superblock>(0);
        sb.validate(N).unwrap();
        sb.empty_area_start += 1;
        sb.free_blocks = 0;
        sb.validate(N).unwrap();
        sb.freelist_head = BlockNo(2);
        assert!(sb.validate(N).is_err());
        sb.free_blocks = 1;
        sb.validate(N).unwrap();
        sb.free_blocks = 2;
        assert!(sb.validate(N).is_err());
    }

    #[test]
    fn journal_bounds() {
        const LOG: u64 = MAX_BLOCKS_IN_TXN_LOG as u64;
        const LAST: usize = MAX_BLOCKS_IN_TXN_LOG - 1;
        let mut data = TxnLogData::zeroed();
        data.num_blocks = 1;
        assert_eq!(data.validate(LOG).unwrap(), 1);
        data.num_blocks = LAST as u64;
        for (i, target) in data.txn_blocks[1..LAST].iter_mut().enumerate() {
            *target = LOG - 1 - i as u64;
        }
        assert_eq!(data.validate(LOG).unwrap(), LAST);
        data.txn_blocks[LAST - 1] = data.txn_blocks[1];
        assert!(data.validate(LOG).is_err());
    }

    #[test]
    fn invalid_replay_headers() {
        const N: u64 = 256;
        const LOG: u64 = N - MAX_BLOCKS_IN_TXN_LOG as u64;
        let (block, _) = Superblock::format(N);
        let mut main = *block.get_at_offset::<Superblock>(0);
        main.generation = 3;
        main.empty_area_start = 7;
        main.free_blocks = LOG - 7;
        main.txn_log_data.txn_id = 1;
        let mut logged = main;
        logged.txn_log_data.txn_id = 2;
        logged.txn_log_data.num_blocks = 3;
        logged.txn_log_data.txn_blocks[..3].copy_from_slice(&[0, 2, 1]);
        assert_eq!(logged.validate_replay(&main).unwrap(), 3);

        tokio::runtime::LocalRuntime::new()
            .unwrap()
            .block_on(async {
                let reject = async |sb| crate::tests::reject_replay(main, sb, N).await;
                for count in [
                    0,
                    MAX_BLOCKS_IN_TXN_LOG as u64,
                    MAX_BLOCKS_IN_TXN_LOG as u64 + 1,
                    u64::MAX,
                ] {
                    let mut sb = logged;
                    sb.txn_log_data.num_blocks = count;
                    reject(sb).await?;
                }
                for (slot, target) in [(0, 1), (1, 0), (1, LOG), (1, N), (1, u64::MAX), (2, 2)] {
                    let mut sb = logged;
                    sb.txn_log_data.txn_blocks[slot] = target;
                    reject(sb).await?;
                }
                for id in [0, 3] {
                    let mut sb = logged;
                    sb.txn_log_data.txn_id = id;
                    reject(sb).await?;
                }
                for sb in [
                    Superblock {
                        generation: 0,
                        ..logged
                    },
                    Superblock {
                        generation: 1,
                        ..logged
                    },
                    Superblock {
                        free_blocks: N,
                        ..logged
                    },
                    Superblock {
                        free_blocks: main.free_blocks - 1,
                        ..logged
                    },
                    Superblock {
                        empty_area_start: LOG + 1,
                        ..logged
                    },
                    Superblock {
                        freelist_head: BlockNo(2),
                        ..logged
                    },
                    Superblock {
                        freelist_head: BlockNo(7),
                        free_blocks: main.free_blocks + 1,
                        ..logged
                    },
                    Superblock {
                        freelist_head: BlockNo(LOG),
                        free_blocks: main.free_blocks + 1,
                        ..logged
                    },
                ] {
                    reject(sb).await?;
                }
                for (old, new) in [(u64::MAX, 0), (u64::MAX - 1, u64::MAX)] {
                    main.txn_log_data.txn_id = old;
                    logged.txn_log_data.txn_id = new;
                    crate::tests::reject_replay(main, logged, N).await?;
                }
                Ok::<_, std::io::Error>(())
            })
            .unwrap();
    }

    #[test]
    fn generation_exhaustion() {
        use crate::tests::{create_fs, open_fs};
        use moto_sdk::async_fs::{AccessPermissions, FileSystem, Role, RolePermissions};
        const TAG: &str = "motor_fs_generation_exhaustion";
        tokio::runtime::LocalRuntime::new()
            .unwrap()
            .block_on(async {
                let mut fs = create_fs(TAG, 128).await?;
                let mut txn = Txn::new_mut(&mut fs);
                txn.get_block(BlockNo(0))
                    .await?
                    .block_mut()?
                    .get_mut_at_offset::<Superblock>(0)
                    .generation = u64::MAX - 1;
                txn.commit().await?;
                let perms = RolePermissions::all(AccessPermissions::Rwx);
                let file = fs
                    .create_entry(Role::System, ROOT_DIR_ID, EntryKind::File, "last", perms)
                    .await?;
                assert_eq!(EntryIdInternal::from(file).generation, u64::MAX);
                let free = fs.empty_blocks().await?;
                fs.flush().await?;
                drop(fs);

                let mut fs = open_fs(TAG).await?;
                let err = fs
                    .create_entry(
                        Role::System,
                        ROOT_DIR_ID,
                        EntryKind::File,
                        "overflow",
                        perms,
                    )
                    .await
                    .unwrap_err();
                assert_eq!(err.kind(), ErrorKind::InvalidData);
                assert_eq!(fs.empty_blocks().await?, free);
                assert_eq!(fs.write(Role::System, file, 0, b"x").await?, 1);
                fs.flush().await?;
                std::fs::remove_file(std::env::temp_dir().join(TAG))
            })
            .unwrap();
    }

    #[test]
    fn corrupt_accounting_does_not_overflow() {
        let mut sb = Superblock::zeroed();
        sb.num_blocks = 100;
        sb.empty_area_start = 2;
        sb.free_blocks = 100 - 2 - MAX_BLOCKS_IN_TXN_LOG as u64;
        assert_eq!(sb.accounting_error(), None);
        sb.free_blocks = u64::MAX;
        assert_eq!(
            sb.accounting_error(),
            Some(100 - 2 - u64::MAX as i128 - MAX_BLOCKS_IN_TXN_LOG as i128)
        );
        sb.empty_area_start = u64::MAX;
        sb.num_blocks = u64::MAX;
        assert!(sb.accounting_error().is_some_and(|error| error < 0));
        // Only an empty freelist is checked.
        sb.freelist_head = BlockNo(2);
        assert_eq!(sb.accounting_error(), None);
    }
}
