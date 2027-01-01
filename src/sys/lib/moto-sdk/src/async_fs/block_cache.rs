//! Block cache for async block devices.
//!
//! The interface could probably be made cleaner/simpler, but
//! the overall design tries to ensure that modified blocks must
//! be saved or have the modifications explicitly discarded.

#![allow(clippy::redundant_allocation)]

use crate::async_fs::{AsyncBlockDevice, BLOCK_SIZE, Block, Result};

use core::cell::{Cell, RefCell};
use core::num::NonZero;
use core::task::{Poll, Waker};
use lru::LruCache;

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::rc::Weak;
use alloc::vec::Vec;

#[cfg(not(feature = "std"))]
use moto_rt::Error;
#[cfg(feature = "std")]
use {alloc::string::ToString, std::io::Error};

#[cfg(not(target_os = "motor"))]
use crate::iobuf::IoBuf;
#[cfg(target_os = "motor")]
use crate::iobuf::VirtioIoBuf as IoBuf;

const MAX_COMPLETIONS_IN_FLIGHT: usize = 64;

/// Maximum free block buffers retained per cache for fast reuse (256 KiB).
/// Matches the 64-block journal batch size so normal bursts reuse buffers
/// without unbounded retention.
const MAX_FREE_BLOCKS: usize = 64;

use crate::async_fs::block_device::MAX_IO_RUN;

#[cfg(feature = "std")]
fn out_of_memory() -> Error {
    std::io::ErrorKind::OutOfMemory.into()
}

#[cfg(not(feature = "std"))]
fn out_of_memory() -> Error {
    Error::OutOfMemory
}

#[cfg(target_os = "motor")]
fn try_rc<T>(val: T) -> Result<Rc<T>> {
    Rc::try_new(val).map_err(|_| out_of_memory())
}

#[cfg(not(target_os = "motor"))]
fn try_rc<T>(val: T) -> Result<Rc<T>> {
    Ok(Rc::new(val))
}

/// Uniquely owned `Rc<BlockHolder>` passed to block-device reads without
/// tearing down and reallocating the `Rc` box around each miss.
struct OwnedBlock(Rc<BlockHolder>);

impl AsMut<IoBuf> for OwnedBlock {
    fn as_mut(&mut self) -> &mut IoBuf {
        Rc::get_mut(&mut self.0).expect("unique block").as_mut()
    }
}

pub struct BlockHolder {
    iobuf: IoBuf,
}

impl AsMut<IoBuf> for BlockHolder {
    fn as_mut(&mut self) -> &mut IoBuf {
        &mut self.iobuf
    }
}

impl AsRef<IoBuf> for BlockHolder {
    fn as_ref(&self) -> &IoBuf {
        &self.iobuf
    }
}

impl BlockHolder {
    pub fn try_new() -> Result<Self> {
        Ok(Self {
            iobuf: IoBuf::new_from_size_align(BLOCK_SIZE).ok_or_else(out_of_memory)?,
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.iobuf.as_ref()
    }

    pub fn as_block_mut(&mut self) -> &mut Block {
        let bytes_mut = self.iobuf.raw_ptr_mut();
        debug_assert!(!bytes_mut.is_null());
        debug_assert_eq!(0, (bytes_mut as usize) & 4095);
        debug_assert_eq!(self.iobuf.len(), 4096);

        // SAFETY: safe by construction.
        unsafe {
            (bytes_mut as *mut _ as usize as *mut Block)
                .as_mut()
                .unwrap_unchecked()
        }
    }

    pub fn as_block(&self) -> &Block {
        let bytes = self.iobuf.raw_ptr();
        debug_assert!(!bytes.is_null());
        debug_assert_eq!(0, (bytes as usize) & 4095);
        debug_assert_eq!(self.iobuf.len(), 4096);

        // SAFETY: safe by construction.
        unsafe {
            (bytes as *const _ as usize as *const Block)
                .as_ref()
                .unwrap_unchecked()
        }
    }

    pub fn clear(&mut self) {
        self.as_mut().clear();
    }
}

// Panics if dropped when dirty (= dirty_block.is_some()).
struct InnerCachedBlock {
    block_no: u64,

    // Always uniquely owned while stored here, so consume_dirty and
    // discard_dirty move it without allocating.
    dirty_block: Option<Rc<BlockHolder>>,
    // A full overwrite on a cache miss has no before-image. On abort the
    // cache must forget it so the next reader fetches the original bytes.
    clean_block: Option<Rc<BlockHolder>>,

    supporting_caches: Rc<RefCell<SupportingCaches>>,
}

impl Drop for InnerCachedBlock {
    fn drop(&mut self) {
        if self.dirty_block.is_some() {
            panic!("Block 0x{:x} is dirty when dropped.", self.block_no)
        }

        // A discarded cold overwrite is already unlinked. Its number may
        // belong to a different cached block by the time the last handle dies.
        let Some(mut clean) = self.clean_block.take() else {
            return;
        };
        let mut caches = self.supporting_caches.borrow_mut();
        caches.clear_expiring_block(self.block_no);
        if Rc::get_mut(&mut clean).is_some() {
            caches.push_free_block(clean);
        }
        // else: the block data is still referenced, e.g. by a CheckpointedBlock
        // held by the background writer; the last holder returns it to the
        // free list when it drops (see CheckpointedBlock::drop).
    }
}

/// Holder of a block to be written to BD.
#[derive(Clone)]
pub struct CheckpointedBlock {
    block: Option<Rc<BlockHolder>>, // Always Some until Drop.

    // Need to keep a reference of the cached block, otherwise
    // it may get dropped and a read will return old data.
    _inner: Rc<RefCell<InnerCachedBlock>>,
    caches: Rc<RefCell<SupportingCaches>>,
}

impl AsRef<[u8]> for CheckpointedBlock {
    fn as_ref(&self) -> &[u8] {
        self.block.as_deref().unwrap().as_bytes()
    }
}

impl AsRef<IoBuf> for CheckpointedBlock {
    fn as_ref(&self) -> &IoBuf {
        self.block.as_deref().unwrap().as_ref()
    }
}

impl CheckpointedBlock {
    pub fn new(cached_block: &CachedBlock) -> Self {
        debug_assert!(!cached_block.is_dirty());

        let inner = cached_block.inner.borrow();
        Self {
            block: Some(inner.clean_block.clone().unwrap()),
            _inner: cached_block.inner.clone(),
            caches: inner.supporting_caches.clone(),
        }
    }

    /// Snapshot `cached_block` (dirty or clean) into a uniquely owned buffer so
    /// subsequent [`Self::block_mut`] calls cannot fail with OOM until cloned.
    pub fn try_new_unshared(cached_block: &CachedBlock) -> Result<Self> {
        let inner = cached_block.inner.borrow();
        let src = inner
            .dirty_block
            .as_deref()
            .or(inner.clean_block.as_deref())
            .expect("discarded block");
        let mut copy = inner.supporting_caches.borrow_mut().pop_free_block()?;
        *Rc::get_mut(&mut copy).unwrap().as_block_mut() = *src.as_block();
        Ok(Self {
            block: Some(copy),
            _inner: cached_block.inner.clone(),
            caches: inner.supporting_caches.clone(),
        })
    }

    pub fn block_mut(&mut self) -> Result<&mut Block> {
        let block = self.block.as_mut().unwrap();
        if Rc::get_mut(block).is_none() {
            let mut copy = self.caches.borrow_mut().pop_free_block()?;
            *Rc::get_mut(&mut copy).unwrap().as_block_mut() = *block.as_block();
            *block = copy;
        }
        Ok(Rc::get_mut(block).unwrap().as_block_mut())
    }
}

impl Drop for CheckpointedBlock {
    fn drop(&mut self) {
        if let Some(mut block) = self.block.take()
            && Rc::get_mut(&mut block).is_some()
        {
            self.caches.borrow_mut().push_free_block(block);
        }
    }
}

#[derive(Clone)]
pub struct CachedBlock {
    inner: Rc<RefCell<InnerCachedBlock>>,
}

const _: () = assert!(size_of::<CachedBlock>() <= 32);

impl CachedBlock {
    fn new_clean(
        block_no: u64,
        clean_block: Rc<BlockHolder>,
        supporting_caches: Rc<RefCell<SupportingCaches>>,
    ) -> Result<Self> {
        // Install clean_block only after try_rc succeeds so an allocation
        // failure drops an empty InnerCachedBlock without touching caches.
        let inner = try_rc(RefCell::new(InnerCachedBlock {
            block_no,
            dirty_block: None,
            clean_block: None,
            supporting_caches,
        }))?;
        inner.borrow_mut().clean_block = Some(clean_block);
        Ok(Self { inner })
    }

    fn new_dirty(block_no: u64, supporting_caches: Rc<RefCell<SupportingCaches>>) -> Result<Self> {
        // Allocate the handle first so neither try_rc nor new_dirty_block
        // failure can drop a dirty InnerCachedBlock or skew dirty_blocks.
        let inner = try_rc(RefCell::new(InnerCachedBlock {
            block_no,
            dirty_block: None,
            clean_block: None,
            supporting_caches: supporting_caches.clone(),
        }))?;
        let mut dirty = supporting_caches.borrow_mut().new_dirty_block()?;
        Rc::get_mut(&mut dirty).unwrap().clear();
        inner.borrow_mut().dirty_block = Some(dirty);
        Ok(Self { inner })
    }

    pub fn block_no(&self) -> u64 {
        self.inner.borrow().block_no
    }

    /// Get a read-only reference to the underlying data. Does not
    /// modify dirty/clean state.
    #[inline]
    pub fn block(&self) -> core::cell::Ref<'_, Block> {
        core::cell::Ref::map(self.inner.borrow(), |inner| {
            if let Some(dirty) = inner.dirty_block.as_ref() {
                dirty.as_block()
            } else {
                inner.clean_block.as_deref().unwrap().as_block()
            }
        })
    }

    /// Get a read/write reference to the underlying data. Marks the block dirty.
    #[inline]
    pub fn block_mut(&mut self) -> Result<core::cell::RefMut<'_, Block>> {
        self.modify(false)
    }

    /// Zero the dirty copy without copying the original block first.
    #[inline]
    pub fn clear(&mut self) -> Result<()> {
        self.modify(true).map(|_| ())
    }

    #[inline]
    fn modify(&mut self, clear: bool) -> Result<core::cell::RefMut<'_, Block>> {
        let mut block_ref = self.inner.borrow_mut();

        if block_ref.dirty_block.is_none() {
            let clean = block_ref.clean_block.as_deref().expect("discarded block");
            let mut dirty = block_ref.supporting_caches.borrow_mut().new_dirty_block()?;
            if !clear {
                *Rc::get_mut(&mut dirty).unwrap().as_block_mut() = *clean.as_block();
            }
            block_ref.dirty_block = Some(dirty);
        }

        Ok(core::cell::RefMut::map(block_ref, |inner| {
            let dirty = Rc::get_mut(inner.dirty_block.as_mut().unwrap()).unwrap();
            if clear {
                dirty.clear();
            }
            dirty.as_block_mut()
        }))
    }

    pub fn is_dirty(&self) -> bool {
        self.inner.borrow().dirty_block.is_some()
    }

    #[inline(always)]
    pub fn unique_id(&self) -> usize {
        Rc::as_ptr(&self.inner) as usize
    }

    pub fn consume_dirty(&self) {
        let mut inner_ref = self.inner.borrow_mut();

        let dirty = inner_ref.dirty_block.take().unwrap();
        let clean = inner_ref.clean_block.replace(dirty);
        let mut caches = inner_ref.supporting_caches.borrow_mut();
        #[cfg(debug_assertions)]
        {
            caches.dirty_blocks -= 1;
        }
        if let Some(mut clean) = clean
            && Rc::get_mut(&mut clean).is_some()
        {
            caches.push_free_block(clean);
        }
    }
}

enum BackgroundMessage {
    /// Write blocks to consecutive device blocks starting at the given one.
    WriteBlocks((u64, Vec<CheckpointedBlock>)),
    Commit,

    #[cfg(target_os = "motor")]
    Flush(crate::async_runtime::oneshot::Sender<Result<()>>),

    #[cfg(not(target_os = "motor"))]
    Flush(tokio::sync::oneshot::Sender<Result<()>>),
}

impl core::fmt::Debug for BackgroundMessage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::WriteBlocks(_) => f.debug_tuple("WriteBlocks").finish(),
            Self::Commit => write!(f, "Commit"),
            Self::Flush(_) => f.debug_tuple("Flush").finish(),
        }
    }
}

/// Independently drainable handle to a [`BlockCache`]'s free-block pool.
///
/// Holds a weak reference so unmounted or dropped caches are not kept alive.
#[derive(Clone)]
pub struct FreeBlockCache {
    caches: Weak<RefCell<SupportingCaches>>,
}

impl FreeBlockCache {
    /// Bytes currently held in the free-block pool (`0` once dropped).
    pub fn cached_free_bytes(&self) -> u64 {
        self.caches
            .upgrade()
            .map_or(0, |caches| caches.borrow().cached_free_bytes())
    }

    /// Release all cached free buffers back to the allocator without acquiring
    /// filesystem locks. Returns `false` if the underlying cache was dropped.
    pub fn release_free_blocks(&self) -> bool {
        let Some(caches) = self.caches.upgrade() else {
            return false;
        };
        caches.borrow_mut().release_free_blocks();
        true
    }

    /// Whether the underlying [`BlockCache`] is still alive.
    pub fn is_alive(&self) -> bool {
        self.caches.strong_count() > 0
    }
}

struct SupportingCaches {
    free_blocks: Vec<Rc<BlockHolder>>,
    free_blocks_cap: usize,
    expiring_blocks: BTreeMap<u64, Weak<RefCell<InnerCachedBlock>>>,
    write_error: Option<Error>,
    /// How many blocks are dirty now. Debug builds check after every
    /// transaction that none is; counting keeps that check off the size of
    /// the cache.
    #[cfg(debug_assertions)]
    dirty_blocks: usize,
}

impl SupportingCaches {
    fn new(free_blocks_cap: usize) -> Self {
        Self {
            free_blocks: Vec::new(),
            free_blocks_cap,
            expiring_blocks: BTreeMap::new(),
            write_error: None,
            #[cfg(debug_assertions)]
            dirty_blocks: 0,
        }
    }

    #[cfg(feature = "std")]
    fn clone_error(error: &Error) -> Error {
        if let Some(code) = error.raw_os_error() {
            Error::from_raw_os_error(code)
        } else if error.get_ref().is_some() {
            Error::new(error.kind(), error.to_string())
        } else {
            error.kind().into()
        }
    }

    #[cfg(not(feature = "std"))]
    fn clone_error(error: &Error) -> Error {
        *error
    }

    fn check_write_error(&self) -> Result<()> {
        match &self.write_error {
            None => Ok(()),
            Some(error) => Err(Self::clone_error(error)),
        }
    }

    fn write_result(&mut self) -> Result<()> {
        let Some(error) = &mut self.write_error else {
            return Ok(());
        };
        let replacement = Self::clone_error(error);
        Err(core::mem::replace(error, replacement))
    }

    fn cached_free_bytes(&self) -> u64 {
        self.free_blocks.len() as u64 * BLOCK_SIZE as u64
    }

    fn release_free_blocks(&mut self) {
        self.free_blocks.clear();
        self.free_blocks.shrink_to_fit();
    }

    fn push_free_block(&mut self, block: Rc<BlockHolder>) {
        if self.free_blocks.len() < self.free_blocks_cap && self.free_blocks.try_reserve(1).is_ok()
        {
            self.free_blocks.push(block);
        }
    }

    fn pop_free_block(&mut self) -> Result<Rc<BlockHolder>> {
        if let Some(block) = self.free_blocks.pop() {
            return Ok(block);
        }
        try_rc(BlockHolder::try_new()?)
    }

    fn new_dirty_block(&mut self) -> Result<Rc<BlockHolder>> {
        let block = self.pop_free_block()?;
        #[cfg(debug_assertions)]
        {
            self.dirty_blocks += 1;
        }
        Ok(block)
    }

    fn push_expiring_block(&mut self, block_no: u64, block: &Rc<RefCell<InnerCachedBlock>>) {
        self.expiring_blocks.insert(block_no, Rc::downgrade(block));
    }

    fn pop_expiring_block(&mut self, block_no: u64) -> Option<Rc<RefCell<InnerCachedBlock>>> {
        self.expiring_blocks
            .remove(&block_no)
            .and_then(|weak| weak.upgrade())
    }

    fn clear_expiring_block(&mut self, block_no: u64) {
        self.expiring_blocks.remove(&block_no);
    }
}

#[derive(Clone)]
pub struct AsyncStub {
    num_blocks: u64,
    caches: Rc<RefCell<SupportingCaches>>,

    #[cfg(target_os = "motor")]
    completion_sink: crate::async_runtime::channel::Sender<BackgroundMessage>,
    #[cfg(not(target_os = "motor"))]
    completion_sink: tokio::sync::mpsc::Sender<BackgroundMessage>,
}

impl AsyncStub {
    /// Record a failed checkpoint for subsequent admission checks. Already
    /// queued writes still run in order until the device itself fails.
    pub fn fail_checkpoint(&self, error: Error) {
        self.caches.borrow_mut().write_error.get_or_insert(error);
    }

    /// Check whether to discard a batch without copying the stored error.
    pub fn has_write_error(&self) -> bool {
        self.caches.borrow().write_error.is_some()
    }

    pub async fn write_block(&self, block_no: u64, block: CheckpointedBlock) -> Result<()> {
        self.write_blocks(block_no, Vec::from([block])).await
    }

    /// Write `blocks.len()` consecutive device blocks starting at
    /// `first_block_no` (one scatter-gather request on devices that support
    /// it). This queues the request. Use [`Self::flush`] to await the result.
    pub async fn write_blocks(
        &self,
        first_block_no: u64,
        blocks: Vec<CheckpointedBlock>,
    ) -> Result<()> {
        self.completion_sink
            .send(BackgroundMessage::WriteBlocks((first_block_no, blocks)))
            .await
            .unwrap();
        Ok(())
    }

    /// Order later submissions after the pending completions without a
    /// round trip to the caller. A write failure stops subsequent submissions.
    pub async fn commit(&self) {
        self.completion_sink
            .send(BackgroundMessage::Commit)
            .await
            .unwrap_or_else(|_e| panic!()); // Impossible; but we can't just unwrap().
    }

    /// Wait for all preceding writes and the device flush, returning the first error.
    pub async fn flush(&self) -> Result<()> {
        #[cfg(target_os = "motor")]
        let (sender, receiver) = crate::async_runtime::oneshot();

        #[cfg(not(target_os = "motor"))]
        let (sender, receiver) = tokio::sync::oneshot::channel();

        self.completion_sink
            .send(BackgroundMessage::Flush(sender))
            .await
            .unwrap();

        // We need to wait for flush to complete.
        receiver.await.unwrap()
    }

    pub fn num_blocks(&self) -> u64 {
        self.num_blocks
    }
}

/// A device read in flight; concurrent `get_block()` callers for the same
/// block number wait on this instead of issuing a duplicate device read
/// (which would also create a second, divergent `CachedBlock` identity for
/// the same on-disk block).
#[derive(Default)]
struct PendingRead {
    wakers: Vec<Waker>,
}

/// LRU-based block cache.
///
/// All methods take `&self`: the cache supports concurrent (cooperatively
/// interleaved, single-threaded) readers. Interior borrows are never held
/// across an await; concurrent misses of the same block are deduplicated via
/// `pending_reads`.
pub struct BlockCache<BD: AsyncBlockDevice> {
    block_dev: Rc<BD>,
    cache_size: usize,

    // The main cache.
    lru_cache: RefCell<LruCache<u64, CachedBlock>>,
    supporting_caches: Rc<RefCell<SupportingCaches>>,

    // Device reads in flight, keyed by block number.
    pending_reads: RefCell<BTreeMap<u64, PendingRead>>,

    async_stub: AsyncStub,

    cache_misses: Cell<u64>,
    cache_hits: Cell<u64>,
    dedup_waits: Cell<u64>,

    // Pinned blocks are always cached. Used by txn log.
    pinned_blocks_start: u64,
    pinned_blocks_num: usize,
    pinned_blocks: Vec<CachedBlock>,

    // Block 0.
    superblock: CachedBlock,
}

/// Counters of [`BlockCache::get_block`] outcomes, for diagnostics.
/// Every `get_block` call increments exactly one of these.
#[derive(Clone, Copy, Debug, Default)]
pub struct BlockCacheStats {
    /// Served from the cache without waiting.
    pub hits: u64,
    /// Read from the device by this call.
    pub misses: u64,
    /// Waited for another task's in-flight device read of the same block.
    pub dedup_waits: u64,
    /// How many blocks the cache holds at most, besides the pinned ones.
    pub capacity: u64,
}

/// Cancel-safety for pending-read deduplication: whatever happens to the
/// first reader (success, device error, or its future being dropped at the
/// await point), the pending entry must be removed and the waiters woken so
/// one of them can retry.
struct PendingReadGuard<'a, BD: AsyncBlockDevice> {
    cache: &'a BlockCache<BD>,
    block_no: u64,
}

impl<BD: AsyncBlockDevice> Drop for PendingReadGuard<'_, BD> {
    fn drop(&mut self) {
        let pending = self.cache.pending_reads.borrow_mut().remove(&self.block_no);
        // Wake outside of the borrow.
        if let Some(pending) = pending {
            for waker in pending.wakers {
                waker.wake();
            }
        }
    }
}

impl<BD: AsyncBlockDevice + 'static> BlockCache<BD> {
    pub async fn new(
        block_dev: Box<BD>,
        cache_size: usize,
        pinned_blocks_start: u64,
        pinned_blocks_num: usize,
    ) -> Result<Self> {
        let cache_cap = NonZero::new(cache_size).expect("cache_size must be non-zero");
        let block_dev: Rc<BD> = try_rc(*block_dev)?;
        let supporting_caches = try_rc(RefCell::new(SupportingCaches::new(
            cache_size.min(MAX_FREE_BLOCKS),
        )))?;

        let mut pinned_blocks = Vec::new();
        pinned_blocks
            .try_reserve_exact(pinned_blocks_num)
            .map_err(|_| out_of_memory())?;
        for idx in 0..pinned_blocks_num {
            let block_no = pinned_blocks_start + idx as u64;
            let holder = OwnedBlock(try_rc(BlockHolder::try_new()?)?);
            let (OwnedBlock(block), result) = block_dev.read_block(block_no, holder).await;

            result.inspect_err(|err| {
                log::error!("Error reading block 0x{block_no:x}: {err:?}.");
            })?;

            pinned_blocks.push(CachedBlock::new_clean(
                block_no,
                block,
                supporting_caches.clone(),
            )?);
        }

        let holder = OwnedBlock(try_rc(BlockHolder::try_new()?)?);
        let (OwnedBlock(block), result) = block_dev.read_block(0, holder).await;

        result.inspect_err(|err| {
            log::error!("Error reading superblock: {err:?}.");
        })?;

        let superblock = CachedBlock::new_clean(0, block, supporting_caches.clone())?;

        let sender = {
            #[cfg(target_os = "motor")]
            let (sender, mut receiver) = crate::async_runtime::channel(MAX_COMPLETIONS_IN_FLIGHT);

            #[cfg(not(target_os = "motor"))]
            let (sender, mut receiver) = tokio::sync::mpsc::channel(MAX_COMPLETIONS_IN_FLIGHT);

            let bd = block_dev.clone();
            let caches = supporting_caches.clone();
            let background_task = async move {
                use alloc::collections::VecDeque;

                // A journal failure can be recorded ahead of our queue. Only
                // a device failure cuts off submissions already in that queue.
                enum DeviceState {
                    Ready,
                    NoFlush,
                    Failed,
                }
                let mut device = DeviceState::Ready;
                let fail = |error| {
                    log::error!("Block write or flush failed: {error:?}");
                    caches.borrow_mut().write_error.get_or_insert(error);
                    DeviceState::Failed
                };
                let mut completions: VecDeque<BD::Completion> = VecDeque::new();

                loop {
                    let msg = receiver.recv().await;
                    if let Some(BackgroundMessage::WriteBlocks((first, blocks))) = msg {
                        if !matches!(device, DeviceState::Failed) {
                            match bd.write_blocks_with_completion(first, blocks).await {
                                Ok(completion) => completions.push_back(completion),
                                Err(error) => device = fail(error),
                            }
                        }
                        continue;
                    }

                    // At commit, flush and shutdown, resolve *every* accepted
                    // request. Dropping an outstanding VirtIO reply is invalid.
                    while let Some(completion) = completions.pop_front() {
                        if let (_, Err(error)) = completion.await {
                            device = fail(error);
                        }
                    }
                    let sender = match msg {
                        None => break,
                        Some(BackgroundMessage::Flush(sender)) => sender,
                        _ => continue,
                    };
                    if matches!(device, DeviceState::Ready)
                        && let Err(error) = bd.flush().await
                    {
                        #[cfg(not(feature = "std"))]
                        let unsupported = error == Error::NotImplemented;
                        #[cfg(feature = "std")]
                        let unsupported = error.kind() == std::io::ErrorKind::Unsupported;
                        if unsupported {
                            // Firecracker does not support flushing.
                            device = DeviceState::NoFlush;
                        } else {
                            device = fail(error);
                        }
                    }
                    let result = caches.borrow_mut().write_result();
                    let _ = sender.send(result);
                }
            };

            #[cfg(target_os = "motor")]
            let _handle = crate::async_runtime::LocalRuntime::spawn(background_task);

            #[cfg(not(target_os = "motor"))]
            let _handle = tokio::task::spawn_local(background_task);

            sender
        };

        let async_stub = AsyncStub {
            num_blocks: block_dev.num_blocks(),
            caches: supporting_caches.clone(),
            completion_sink: sender,
        };

        Ok(Self {
            block_dev,
            cache_size,
            lru_cache: RefCell::new(LruCache::new(cache_cap)),
            supporting_caches,
            pending_reads: RefCell::new(BTreeMap::new()),
            async_stub,
            cache_misses: Cell::new(0),
            cache_hits: Cell::new(0),
            dedup_waits: Cell::new(0),
            pinned_blocks_start,
            pinned_blocks_num,
            pinned_blocks,
            superblock,
        })
    }

    pub fn free_block_cache(&self) -> FreeBlockCache {
        FreeBlockCache {
            caches: Rc::downgrade(&self.supporting_caches),
        }
    }

    pub fn cached_free_bytes(&self) -> u64 {
        self.supporting_caches.borrow().cached_free_bytes()
    }

    pub fn release_free_blocks(&self) {
        self.supporting_caches.borrow_mut().release_free_blocks();
    }

    /// Report the first checkpoint, device write or flush failure, if any.
    pub fn check_write_error(&self) -> Result<()> {
        self.supporting_caches.borrow().check_write_error()
    }

    pub fn async_stub(&self) -> AsyncStub {
        self.async_stub.clone()
    }

    fn is_pinned(&self, block_no: u64) -> bool {
        block_no >= self.pinned_blocks_start
            && (block_no < (self.pinned_blocks_start + self.pinned_blocks_num as u64))
    }

    pub fn total_blocks(&self) -> u64 {
        self.block_dev.num_blocks()
    }

    pub fn pinned_blocks_start(&self) -> u64 {
        self.pinned_blocks_start
    }

    pub fn pinned_blocks_num(&self) -> usize {
        self.pinned_blocks_num
    }

    fn push_block(&self, block_no: u64, block: CachedBlock) {
        assert_ne!(0, block_no);

        let evicted = self.lru_cache.borrow_mut().push(block_no, block.clone());
        if let Some((prev_block_no, prev_block)) = evicted {
            // LruCache::push() also returns the previous value if the key was
            // already present; that must not happen here (it would mean two
            // CachedBlock identities exist for one on-disk block).
            debug_assert_ne!(prev_block_no, block_no);
            let prev_ref = prev_block.inner.borrow();
            if 1 == Rc::strong_count(&prev_block.inner) {
                assert!(prev_ref.dirty_block.is_none());
            } else {
                drop(prev_ref);
                self.supporting_caches
                    .borrow_mut()
                    .push_expiring_block(prev_block_no, &prev_block.inner);
            }
        };
    }

    /// The synchronous fast path of get_block(): the block is pinned, cached,
    /// or expiring. Never awaits, never leaves a borrow live on return.
    fn get_cached(&self, block_no: u64) -> Option<CachedBlock> {
        if block_no == 0 {
            return Some(self.superblock.clone());
        }

        if self.is_pinned(block_no) {
            return Some(
                self.pinned_blocks[(block_no - self.pinned_blocks_start) as usize].clone(),
            );
        }

        if let Some(block) = self.lru_cache.borrow_mut().get(&block_no) {
            return Some(block.clone());
        }

        let expiring_block = self
            .supporting_caches
            .borrow_mut()
            .pop_expiring_block(block_no);

        if let Some(block) = expiring_block {
            let cached_block = CachedBlock { inner: block };
            self.push_block(block_no, cached_block.clone());
            return Some(cached_block);
        }

        None
    }

    /// Try to become the (sole) task reading `block_no` from the device.
    fn try_claim_pending_read(&self, block_no: u64) -> bool {
        let mut claimed = false;
        self.pending_reads
            .borrow_mut()
            .entry(block_no)
            .or_insert_with(|| {
                claimed = true;
                PendingRead::default()
            });
        claimed
    }

    /// Wait until the in-flight device read of `block_no` (if any) completes
    /// (successfully or not).
    async fn wait_pending_read(&self, block_no: u64) {
        core::future::poll_fn(|cx| {
            let mut pending = self.pending_reads.borrow_mut();
            if let Some(p) = pending.get_mut(&block_no) {
                if !p.wakers.iter().any(|w| w.will_wake(cx.waker())) {
                    p.wakers.push(cx.waker().clone());
                }
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        })
        .await
    }

    /// Counters of `get_block` outcomes since creation. Diagnostics only.
    pub fn cache_stats(&self) -> BlockCacheStats {
        BlockCacheStats {
            hits: self.cache_hits.get(),
            misses: self.cache_misses.get(),
            dedup_waits: self.dedup_waits.get(),
            capacity: self.cache_size as u64,
        }
    }

    /// Whether `block_no` is currently cached, without promoting it in the
    /// LRU order or reading it from the device. Used by readahead to skip
    /// already-cached windows.
    pub fn is_cached(&self, block_no: u64) -> bool {
        block_no == 0 || self.is_pinned(block_no) || self.lru_cache.borrow().contains(&block_no)
    }

    /// Get a reference to a cached block.
    pub async fn get_block(&self, block_no: u64) -> Result<CachedBlock> {
        let mut waited = false;
        loop {
            if let Some(block) = self.get_cached(block_no) {
                if waited {
                    self.dedup_waits.set(self.dedup_waits.get() + 1);
                } else {
                    self.cache_hits.set(self.cache_hits.get() + 1);
                }
                return Ok(block);
            }

            // The block must be read from the device. If another task is
            // already reading it, wait for that read and re-check the cache;
            // otherwise claim the read for ourselves.
            if self.try_claim_pending_read(block_no) {
                break;
            }
            waited = true;
            self.wait_pending_read(block_no).await;
        }

        // We hold the pending-read claim for block_no. The guard releases the
        // claim and wakes waiters on every exit path, including cancellation.
        let _guard = PendingReadGuard {
            cache: self,
            block_no,
        };

        self.cache_misses.set(self.cache_misses.get() + 1);
        let holder = OwnedBlock(self.supporting_caches.borrow_mut().pop_free_block()?);

        let (OwnedBlock(block), result) = self.block_dev.read_block(block_no, holder).await;
        if let Err(err) = result {
            self.supporting_caches.borrow_mut().push_free_block(block);
            return Err(err);
        }
        let cached_block = CachedBlock::new_clean(block_no, block, self.supporting_caches.clone())?;

        // Publish the block before the guard wakes the waiters (on drop), so
        // that they find it in the cache.
        self.push_block(block_no, cached_block.clone());

        Ok(cached_block)
    }

    /// Read `count` consecutive device blocks starting at `first_block_no`
    /// into the cache with as few device requests as possible: blocks that
    /// are cached or already being read are skipped, and each remaining run
    /// (up to [`MAX_IO_RUN`] blocks) is read with one scatter-gather
    /// device request. Best-effort: device errors are swallowed here —
    /// waiters retry via `get_block` and surface them there.
    pub async fn prefetch_range(&self, first_block_no: u64, count: u64) {
        let end = first_block_no + count;
        let mut next = first_block_no;
        while next < end {
            // Skip blocks that are cached or have a device read in flight.
            // (`get_cached`, not `is_cached`: it also resurrects expiring
            // blocks, which must not be re-read into a second identity.)
            if self.get_cached(next).is_some() || self.pending_reads.borrow().contains_key(&next) {
                next += 1;
                continue;
            }

            // Claim a maximal run of blocks needing a device read. No awaits
            // while claiming, so the checks cannot go stale.
            let run_first = next;
            let mut guards: Vec<PendingReadGuard<'_, BD>> = Vec::new();
            while next < end
                && guards.len() < MAX_IO_RUN
                && self.get_cached(next).is_none()
                && guards.try_reserve(1).is_ok()
                && self.try_claim_pending_read(next)
            {
                guards.push(PendingReadGuard {
                    cache: self,
                    block_no: next,
                });
                next += 1;
            }
            if guards.is_empty() {
                return;
            }

            if !self.read_claimed_run(run_first, guards.len()).await {
                return;
            }
            // The guards drop here: pending entries are removed and their
            // waiters woken — after the blocks were published above.
        }
    }

    /// Read `count` blocks at `first_block_no` — all claimed in
    /// `pending_reads` by the caller — with one device request, and publish
    /// them in the cache. Returns `false` if allocation failed under memory
    /// pressure so `prefetch_range` stops immediately.
    async fn read_claimed_run(&self, first_block_no: u64, count: usize) -> bool {
        let mut bufs = Vec::new();
        if bufs.try_reserve(count).is_err() {
            return false;
        }
        for _ in 0..count {
            let Ok(block) = self.supporting_caches.borrow_mut().pop_free_block() else {
                return false;
            };
            bufs.push(OwnedBlock(block));
        }

        self.cache_misses
            .set(self.cache_misses.get() + count as u64);
        let (bufs, result) = self.block_dev.read_blocks(first_block_no, bufs).await;
        match result {
            Ok(()) => {
                for (idx, OwnedBlock(block)) in bufs.into_iter().enumerate() {
                    let block_no = first_block_no + idx as u64;
                    let Ok(cached_block) =
                        CachedBlock::new_clean(block_no, block, self.supporting_caches.clone())
                    else {
                        return false;
                    };
                    self.push_block(block_no, cached_block);
                }
                true
            }
            Err(err) => {
                log::error!("Error reading {count} blocks at 0x{first_block_no:x}: {err:?}.");
                let mut caches = self.supporting_caches.borrow_mut();
                for OwnedBlock(block) in bufs {
                    caches.push_free_block(block);
                }
                true
            }
        }
    }

    /// Start a full-block overwrite without reading the old data on a miss.
    pub fn get_empty_block(&self, block_no: u64) -> Result<CachedBlock> {
        assert_ne!(0, block_no);
        assert!(!self.is_pinned(block_no));
        debug_assert!(!self.pending_reads.borrow().contains_key(&block_no));

        if let Some(mut block) = self.get_cached(block_no) {
            block.clear()?;
            return Ok(block);
        }

        let block = CachedBlock::new_dirty(block_no, self.supporting_caches.clone())?;
        self.push_block(block_no, block.clone());
        Ok(block)
    }

    /// Roll back an exclusive overwrite. A block obtained without reading
    /// the device has no clean copy to expose, including after LRU eviction.
    /// Discard any handles to such a block and fetch it again before use.
    pub fn discard_dirty(&self, block: CachedBlock) {
        let mut inner = block.inner.borrow_mut();
        assert!(Rc::ptr_eq(
            &inner.supporting_caches,
            &self.supporting_caches
        ));
        let dirty = inner.dirty_block.take().unwrap();
        let uncached = inner.clean_block.is_none();
        let block_no = inner.block_no;
        drop(inner);

        if uncached {
            self.lru_cache.borrow_mut().pop(&block_no);
        }
        let mut caches = self.supporting_caches.borrow_mut();
        if uncached {
            caches.clear_expiring_block(block_no);
        }
        #[cfg(debug_assertions)]
        {
            caches.dirty_blocks -= 1;
        }
        caches.push_free_block(dirty);
    }

    /// No block may be dirty between transactions.
    #[cfg(debug_assertions)]
    pub fn debug_check_clean(&self) {
        let dirty = self.supporting_caches.borrow().dirty_blocks;
        assert_eq!(0, dirty, "{dirty} blocks are dirty.");
    }
}
