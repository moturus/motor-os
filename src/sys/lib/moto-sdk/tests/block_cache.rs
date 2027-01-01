#![cfg(any(target_os = "motor", all(unix, feature = "std")))]

use core::future::Future;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::{Cell, RefCell};
use std::rc::Rc;

use moto_sdk::async_fs::block_cache::{BlockCache, BlockHolder, CheckpointedBlock};
use moto_sdk::async_fs::{AsyncBlockDevice, BLOCK_SIZE, Result};

#[cfg(not(target_os = "motor"))]
use moto_sdk::iobuf::IoBuf;
#[cfg(target_os = "motor")]
use moto_sdk::iobuf::VirtioIoBuf as IoBuf;

#[cfg(feature = "std")]
fn is_oom(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::OutOfMemory
}

#[cfg(not(feature = "std"))]
fn is_oom(err: &moto_rt::Error) -> bool {
    *err == moto_rt::Error::OutOfMemory
}

#[derive(Clone, Copy, Default)]
struct BlockAllocTracking {
    /// Fail every block-page allocation while true.
    fail_all: bool,
    /// If non-zero, fail the Nth subsequent block-page allocation (1-indexed).
    fail_at: usize,
    attempts: usize,
    live_blocks: isize,
}

thread_local! {
    #[allow(clippy::missing_const_for_thread_local)]
    static TRACKING: Cell<Option<BlockAllocTracking>> = const { Cell::new(None) };
}

struct BlockAllocGuard;

impl BlockAllocGuard {
    fn start() -> Self {
        TRACKING.set(Some(BlockAllocTracking::default()));
        Self
    }

    fn set_fail_all(&self, fail: bool) {
        TRACKING.with(|cell| {
            let mut state = cell.get().unwrap();
            state.fail_all = fail;
            state.fail_at = 0;
            cell.set(Some(state));
        });
    }

    fn set_fail_at(&self, fail_at: usize) {
        TRACKING.with(|cell| {
            let mut state = cell.get().unwrap();
            state.fail_all = false;
            state.fail_at = fail_at;
            state.attempts = 0;
            cell.set(Some(state));
        });
    }

    fn live_blocks(&self) -> isize {
        TRACKING.with(|cell| cell.get().unwrap().live_blocks)
    }
}

impl Drop for BlockAllocGuard {
    fn drop(&mut self) {
        TRACKING.set(None);
    }
}

struct TrackingAllocator;

fn is_block_layout(layout: Layout) -> bool {
    layout.size() == BLOCK_SIZE && layout.align() == BLOCK_SIZE
}

unsafe impl GlobalAlloc for TrackingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if is_block_layout(layout) {
            let fail = TRACKING
                .try_with(|cell| {
                    let Some(mut state) = cell.get() else {
                        return false;
                    };
                    state.attempts += 1;
                    let fail =
                        state.fail_all || (state.fail_at != 0 && state.attempts == state.fail_at);
                    cell.set(Some(state));
                    fail
                })
                .unwrap_or(false);
            if fail {
                return std::ptr::null_mut();
            }
        }
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() && is_block_layout(layout) {
            let _ = TRACKING.try_with(|cell| {
                if let Some(mut state) = cell.get() {
                    state.live_blocks += 1;
                    cell.set(Some(state));
                }
            });
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if is_block_layout(layout) {
            let _ = TRACKING.try_with(|cell| {
                if let Some(mut state) = cell.get() {
                    state.live_blocks -= 1;
                    cell.set(Some(state));
                }
            });
        }
        unsafe { System.dealloc(ptr, layout) };
    }
}

#[global_allocator]
static ALLOCATOR: TrackingAllocator = TrackingAllocator;

fn run_local<F: Future<Output = ()>>(fut: F) {
    #[cfg(target_os = "motor")]
    moto_sdk::async_runtime::LocalRuntime::new().block_on(fut);

    #[cfg(not(target_os = "motor"))]
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(fut));
    }
}

async fn yield_once() {
    #[cfg(target_os = "motor")]
    moto_sdk::async_runtime::yield_now().await;

    #[cfg(not(target_os = "motor"))]
    tokio::task::yield_now().await;
}

struct MemDevice {
    blocks: Rc<RefCell<Vec<[u8; BLOCK_SIZE]>>>,
}

impl MemDevice {
    fn new(num_blocks: usize) -> Self {
        let mut blocks = vec![[0u8; BLOCK_SIZE]; num_blocks];
        for (idx, block) in blocks.iter_mut().enumerate() {
            block[0] = (idx & 0xff) as u8;
            block[1] = ((idx >> 8) & 0xff) as u8;
        }
        Self {
            blocks: Rc::new(RefCell::new(blocks)),
        }
    }
}

#[async_trait::async_trait(?Send)]
impl AsyncBlockDevice for MemDevice {
    type Completion = core::future::Ready<(Vec<CheckpointedBlock>, Result<()>)>;

    fn num_blocks(&self) -> u64 {
        self.blocks.borrow().len() as u64
    }

    async fn read_block<T: AsMut<IoBuf> + Unpin>(&self, n: u64, mut block: T) -> (T, Result<()>) {
        AsMut::<[u8]>::as_mut(block.as_mut()).copy_from_slice(&self.blocks.borrow()[n as usize]);
        (block, Ok(()))
    }

    async fn write_block<T: AsRef<IoBuf> + Unpin>(&self, n: u64, block: T) -> (T, Result<()>) {
        self.blocks.borrow_mut()[n as usize].copy_from_slice(AsRef::<[u8]>::as_ref(block.as_ref()));
        (block, Ok(()))
    }

    async fn write_blocks_with_completion(
        &self,
        first: u64,
        blocks: Vec<CheckpointedBlock>,
    ) -> Result<Self::Completion> {
        for (idx, block) in blocks.iter().enumerate() {
            self.blocks.borrow_mut()[first as usize + idx].copy_from_slice(block.as_ref());
        }
        Ok(core::future::ready((blocks, Ok(()))))
    }

    async fn flush(&self) -> Result<()> {
        Ok(())
    }
}

#[test]
fn free_blocks_are_bounded_and_reclaimable() {
    run_local(async {
        let tracker = BlockAllocGuard::start();

        // Small cache: free pool is capped at min(cache_size, 64) = 4.
        let cache = BlockCache::new(Box::new(MemDevice::new(64)), 4, 60, 2)
            .await
            .unwrap();
        let handle = cache.free_block_cache();
        assert!(handle.is_alive());
        assert_eq!(handle.cached_free_bytes(), 0);
        // 1 superblock + 2 pinned blocks.
        assert_eq!(tracker.live_blocks(), 3);

        // Hold 16 distinct blocks simultaneously, evict them all from the 4-slot
        // LRU, then drop all 16 at once so 16 buffers try to enter free_blocks.
        let mut held = Vec::new();
        for b in 1..=16 {
            held.push(cache.get_block(b).await.unwrap());
        }
        for b in 17..=20 {
            let _ = cache.get_block(b).await.unwrap();
        }
        drop(held);

        assert_eq!(cache.cached_free_bytes(), 4 * BLOCK_SIZE as u64);
        assert_eq!(handle.cached_free_bytes(), 4 * BLOCK_SIZE as u64);
        // 1 superblock + 2 pinned + 4 cached + 4 free = 11.
        assert_eq!(tracker.live_blocks(), 11);

        // Cold overwrites discarded in a burst must not exceed the cap either.
        // The first cold overwrite evicts one clean LRU entry before
        // discard_dirty removes the cold entry, leaving 3 cached + 4 free.
        for b in 21..=40 {
            let dirty = cache.get_empty_block(b).unwrap();
            cache.discard_dirty(dirty);
        }
        assert_eq!(cache.cached_free_bytes(), 4 * BLOCK_SIZE as u64);
        assert_eq!(tracker.live_blocks(), 10);

        // Reclaim drains the free pool and returns the 4 pages to the allocator.
        assert!(handle.release_free_blocks());
        assert_eq!(cache.cached_free_bytes(), 0);
        assert_eq!(handle.cached_free_bytes(), 0);
        assert_eq!(tracker.live_blocks(), 6);

        // Dropping the cache releases all remaining pages once the writer exits.
        drop(cache);
        yield_once().await;
        assert!(!handle.is_alive());
        assert_eq!(handle.cached_free_bytes(), 0);
        assert!(!handle.release_free_blocks());
        assert_eq!(tracker.live_blocks(), 0);

        // Large cache (> 64): free pool is still capped at 64 blocks (256 KiB).
        let cache = BlockCache::new(Box::new(MemDevice::new(300)), 128, 290, 2)
            .await
            .unwrap();
        let mut held = Vec::new();
        for b in 1..=100 {
            held.push(cache.get_block(b).await.unwrap());
        }
        for b in 101..=228 {
            let _ = cache.get_block(b).await.unwrap();
        }
        drop(held);

        assert_eq!(cache.cached_free_bytes(), 64 * BLOCK_SIZE as u64);
        // 1 superblock + 2 pinned + 128 cached + 64 free = 195.
        assert_eq!(tracker.live_blocks(), 195);
        cache.release_free_blocks();
        assert_eq!(cache.cached_free_bytes(), 0);
        assert_eq!(tracker.live_blocks(), 131);

        drop(cache);
        yield_once().await;
        assert_eq!(tracker.live_blocks(), 0);
    });
}

#[test]
fn block_cache_propagates_oom_without_corruption() {
    run_local(async {
        let tracker = BlockAllocGuard::start();

        // Direct BlockHolder::try_new() fails cleanly under OOM.
        tracker.set_fail_all(true);
        assert!(is_oom(&BlockHolder::try_new().err().unwrap()));
        tracker.set_fail_all(false);
        assert_eq!(tracker.live_blocks(), 0);

        // BlockCache::new() failing at each pinned/superblock allocation leaks nothing.
        for fail_at in 1..=4 {
            tracker.set_fail_at(fail_at);
            let res = BlockCache::new(Box::new(MemDevice::new(64)), 8, 60, 3).await;
            assert!(is_oom(&res.err().unwrap()));
            assert_eq!(tracker.live_blocks(), 0);
        }

        // Build a working cache, prime block 1, and drain free_blocks so every
        // subsequent allocation hits BlockHolder::try_new().
        tracker.set_fail_all(false);
        let cache = BlockCache::new(Box::new(MemDevice::new(64)), 8, 60, 2)
            .await
            .unwrap();
        let mut cached = cache.get_block(1).await.unwrap();
        let orig_bytes = *cached.block();
        let mut checkpointed = CheckpointedBlock::new(&cached);
        cache.release_free_blocks();

        tracker.set_fail_all(true);

        // Uncached read fails with OOM and leaves pending_reads clear.
        assert!(is_oom(&cache.get_block(2).await.err().unwrap()));

        // Cold and warm get_empty_block fail with OOM without dirtying or caching.
        assert!(is_oom(&cache.get_empty_block(3).err().unwrap()));
        assert!(!cache.is_cached(3));
        assert!(is_oom(&cache.get_empty_block(1).err().unwrap()));
        assert!(!cached.is_dirty());
        assert_eq!(cached.block().as_bytes(), orig_bytes.as_bytes());

        // CachedBlock::block_mut and clear fail with OOM leaving block clean.
        assert!(is_oom(&cached.block_mut().err().unwrap()));
        assert!(!cached.is_dirty());
        assert!(is_oom(&cached.clear().err().unwrap()));
        assert!(!cached.is_dirty());
        assert_eq!(cached.block().as_bytes(), orig_bytes.as_bytes());

        // Shared CheckpointedBlock::block_mut and try_new_unshared fail with OOM.
        assert!(is_oom(&checkpointed.block_mut().err().unwrap()));
        assert_eq!(AsRef::<[u8]>::as_ref(&checkpointed), orig_bytes.as_bytes());
        assert!(is_oom(
            &CheckpointedBlock::try_new_unshared(&cached).err().unwrap()
        ));

        // Best-effort prefetch_range bails cleanly under OOM without stranding pending_reads.
        cache.prefetch_range(4, 8).await;
        assert!(!cache.is_cached(4));

        #[cfg(debug_assertions)]
        cache.debug_check_clean();

        // Once memory recovers, every previously failed operation succeeds cleanly.
        tracker.set_fail_all(false);
        let b2 = cache.get_block(2).await.unwrap();
        assert_eq!(b2.block().as_bytes()[0], 2);
        let b4 = cache.get_block(4).await.unwrap();
        assert_eq!(b4.block().as_bytes()[0], 4);

        let mut unshared_clean = CheckpointedBlock::try_new_unshared(&cached).unwrap();
        assert_eq!(
            AsRef::<[u8]>::as_ref(&unshared_clean),
            orig_bytes.as_bytes()
        );

        cached.block_mut().unwrap().as_bytes_mut()[0] = 0xaa;
        assert!(cached.is_dirty());
        let mut unshared_dirty = CheckpointedBlock::try_new_unshared(&cached).unwrap();
        assert!(cached.is_dirty());
        assert_eq!(AsRef::<[u8]>::as_ref(&unshared_dirty)[0], 0xaa);
        cached.consume_dirty();
        assert!(!cached.is_dirty());
        assert_eq!(cached.block().as_bytes()[0], 0xaa);
        assert_eq!(AsRef::<[u8]>::as_ref(&checkpointed)[0], 1);

        checkpointed.block_mut().unwrap().as_bytes_mut()[0] = 0xbb;
        assert_eq!(AsRef::<[u8]>::as_ref(&checkpointed)[0], 0xbb);

        // Unshared snapshots mutate in place under OOM without touching cached data.
        cache.release_free_blocks();
        tracker.set_fail_all(true);
        unshared_clean.block_mut().unwrap().as_bytes_mut()[0] = 0xcc;
        unshared_dirty.block_mut().unwrap().as_bytes_mut()[0] = 0xdd;
        assert_eq!(AsRef::<[u8]>::as_ref(&unshared_clean)[0], 0xcc);
        assert_eq!(AsRef::<[u8]>::as_ref(&unshared_dirty)[0], 0xdd);
        assert_eq!(cached.block().as_bytes()[0], 0xaa);
        let shared_again = unshared_dirty.clone();
        assert!(is_oom(&unshared_dirty.block_mut().err().unwrap()));
        drop(shared_again);
        unshared_dirty.block_mut().unwrap().as_bytes_mut()[0] = 0xee;
        assert_eq!(AsRef::<[u8]>::as_ref(&unshared_dirty)[0], 0xee);
        tracker.set_fail_all(false);

        #[cfg(debug_assertions)]
        cache.debug_check_clean();

        drop((
            b2,
            b4,
            cached,
            checkpointed,
            unshared_clean,
            unshared_dirty,
            cache,
        ));
        yield_once().await;
        assert_eq!(tracker.live_blocks(), 0);
    });
}
