//! Verify MotorFs mid-transaction OOM rolls back cleanly without corrupting
//! dirty-block accounting or on-disk/cached filesystem state.
use moto_sdk::async_fs::{
    AccessPermissions, AsyncBlockDevice, BLOCK_SIZE, EntryKind, FileSystem, ROOT_ID, Role,
    RolePermissions, block_cache::CheckpointedBlock,
};
use motor_fs::{MIN_BLOCKS, MotorFs};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::{Cell, RefCell};
use std::io::{ErrorKind, Result};
use std::rc::Rc;

#[cfg(target_os = "motor")]
use moto_sdk::{async_runtime::LocalRuntime, iobuf::VirtioIoBuf as IoBuf};
#[cfg(not(target_os = "motor"))]
use {moto_sdk::iobuf::IoBuf, tokio::runtime::LocalRuntime};

#[derive(Clone, Copy, Default)]
struct FailConfig {
    fail_all: bool,
    fail_at: usize,
    attempts: usize,
}

thread_local! {
    #[allow(clippy::missing_const_for_thread_local)]
    static BLOCK_ALLOC_FAIL: Cell<Option<FailConfig>> = const { Cell::new(None) };
}

struct FailingBlockAllocator;

fn is_block_layout(layout: Layout) -> bool {
    layout.size() == BLOCK_SIZE && layout.align() == BLOCK_SIZE
}

unsafe impl GlobalAlloc for FailingBlockAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if is_block_layout(layout) {
            let fail = BLOCK_ALLOC_FAIL
                .try_with(|cell| {
                    let Some(mut cfg) = cell.get() else {
                        return false;
                    };
                    cfg.attempts += 1;
                    let fail = cfg.fail_all || (cfg.fail_at != 0 && cfg.attempts == cfg.fail_at);
                    cell.set(Some(cfg));
                    fail
                })
                .unwrap_or(false);
            if fail {
                return std::ptr::null_mut();
            }
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
    }
}

#[global_allocator]
static ALLOCATOR: FailingBlockAllocator = FailingBlockAllocator;

struct FailGuard;

impl FailGuard {
    fn fail_all() -> Self {
        BLOCK_ALLOC_FAIL.set(Some(FailConfig {
            fail_all: true,
            fail_at: 0,
            attempts: 0,
        }));
        Self
    }

    fn fail_at(n: usize) -> Self {
        BLOCK_ALLOC_FAIL.set(Some(FailConfig {
            fail_all: false,
            fail_at: n,
            attempts: 0,
        }));
        Self
    }
}

impl Drop for FailGuard {
    fn drop(&mut self) {
        BLOCK_ALLOC_FAIL.set(None);
    }
}

const TEST_BLOCKS: u64 = MIN_BLOCKS + 16;

#[derive(Clone)]
struct MemDevice(Rc<RefCell<Vec<[u8; BLOCK_SIZE]>>>);

impl MemDevice {
    fn new(blocks: u64) -> Self {
        Self(Rc::new(RefCell::new(vec![
            [0; BLOCK_SIZE];
            blocks as usize
        ])))
    }
}

#[async_trait::async_trait(?Send)]
impl AsyncBlockDevice for MemDevice {
    type Completion = std::future::Ready<(Vec<CheckpointedBlock>, Result<()>)>;

    fn num_blocks(&self) -> u64 {
        self.0.borrow().len() as u64
    }

    async fn read_block<T: AsMut<IoBuf> + Unpin>(&self, n: u64, mut block: T) -> (T, Result<()>) {
        AsMut::<[u8]>::as_mut(block.as_mut()).copy_from_slice(&self.0.borrow()[n as usize]);
        (block, Ok(()))
    }

    async fn write_block<T: AsRef<IoBuf> + Unpin>(&self, n: u64, block: T) -> (T, Result<()>) {
        self.0.borrow_mut()[n as usize].copy_from_slice(AsRef::<[u8]>::as_ref(block.as_ref()));
        (block, Ok(()))
    }

    async fn write_blocks_with_completion(
        &self,
        first: u64,
        blocks: Vec<CheckpointedBlock>,
    ) -> Result<Self::Completion> {
        for (idx, block) in blocks.iter().enumerate() {
            self.0.borrow_mut()[first as usize + idx].copy_from_slice(block.as_ref());
        }
        Ok(std::future::ready((blocks, Ok(()))))
    }

    async fn flush(&self) -> Result<()> {
        Ok(())
    }
}

fn run_local<F: core::future::Future<Output = ()>>(fut: F) {
    #[cfg(target_os = "motor")]
    LocalRuntime::new().block_on(fut);

    #[cfg(not(target_os = "motor"))]
    LocalRuntime::new().unwrap().block_on(fut);
}

#[test]
fn format_and_mid_txn_oom_rollback_cleanly() {
    run_local(async {
        let perms = RolePermissions::all(AccessPermissions::Rwx);

        // Failing the very first IoBuf allocation in MotorFs::format returns OOM.
        {
            let _guard = FailGuard::fail_at(1);
            let err = MotorFs::format(Box::new(MemDevice::new(TEST_BLOCKS)))
                .await
                .err()
                .unwrap();
            assert_eq!(err.kind(), ErrorKind::OutOfMemory);
        }

        let mut fs = MotorFs::format(Box::new(MemDevice::new(TEST_BLOCKS)))
            .await
            .unwrap();
        let free_before_create = fs.empty_blocks().await.unwrap();

        // Fail on the cold root-dir read first, then warm root dir via stat.
        {
            let _guard = FailGuard::fail_at(1);
            let err = fs
                .create_entry(Role::System, ROOT_ID, EntryKind::File, "doom", perms)
                .await
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::OutOfMemory);
        }
        assert!(
            fs.stat(Role::System, ROOT_ID, "doom")
                .await
                .unwrap()
                .is_none()
        );

        // Fail create_entry at every block-allocation step (superblock, child
        // entry, parent dir, and log_txn's superblock checkpoint copy).
        for fail_at in 1..=4 {
            fs.release_free_blocks();
            let res = {
                let _guard = FailGuard::fail_at(fail_at);
                fs.create_entry(Role::System, ROOT_ID, EntryKind::File, "doom", perms)
                    .await
            };
            assert_eq!(res.unwrap_err().kind(), ErrorKind::OutOfMemory);
            assert!(fs.check_err().is_ok());
            assert_eq!(fs.empty_blocks().await.unwrap(), free_before_create);
            assert!(
                fs.stat(Role::System, ROOT_ID, "doom")
                    .await
                    .unwrap()
                    .is_none()
            );
        }

        // After memory recovers, creating and writing inline data succeeds.
        let file = fs
            .create_entry(Role::System, ROOT_ID, EntryKind::File, "live", perms)
            .await
            .unwrap();
        assert_eq!(fs.write(Role::System, file, 0, b"hello").await.unwrap(), 5);
        fs.flush().await.unwrap();
        assert!(fs.cached_free_bytes() > 0);
        assert!(fs.free_block_cache().release_free_blocks());
        assert_eq!(fs.cached_free_bytes(), 0);

        // Growing from inline to a B+ tree dirties entry, superblock, a new
        // data block, and log_txn's superblock checkpoint copy.
        let free_before_grow = fs.empty_blocks().await.unwrap();
        let payload = [0x5au8; BLOCK_SIZE];
        for fail_at in 1..=4 {
            fs.release_free_blocks();
            let res = {
                let _guard = FailGuard::fail_at(fail_at);
                fs.write(Role::System, file, 0, &payload).await
            };
            assert_eq!(res.unwrap_err().kind(), ErrorKind::OutOfMemory);
            assert!(fs.check_err().is_ok());
            assert_eq!(fs.empty_blocks().await.unwrap(), free_before_grow);
            assert_eq!(fs.metadata(Role::System, file).await.unwrap().size, 5);
            let mut buf = [0u8; 5];
            assert_eq!(fs.read(Role::System, file, 0, &mut buf).await.unwrap(), 5);
            assert_eq!(&buf, b"hello");
        }

        // Normal write + flush succeeds afterwards.
        assert_eq!(
            fs.write(Role::System, file, 0, &payload).await.unwrap(),
            BLOCK_SIZE
        );
        fs.flush().await.unwrap();
        let mut readback = [0u8; BLOCK_SIZE];
        assert_eq!(
            fs.read(Role::System, file, 0, &mut readback).await.unwrap(),
            BLOCK_SIZE
        );
        assert_eq!(readback, payload);
    });
}

#[test]
fn checkpoint_flush_and_rotation_survive_oom() {
    run_local(async {
        let perms = RolePermissions::all(AccessPermissions::Rwx);
        let dev = MemDevice::new(MIN_BLOCKS + 128);
        let mut fs = MotorFs::format(Box::new(dev.clone())).await.unwrap();

        // Batch two file creations (two superblock updates in one batch) and
        // inline writes, then flush while 4 KiB allocations fail.
        let f1 = fs
            .create_entry(Role::System, ROOT_ID, EntryKind::File, "f1", perms)
            .await
            .unwrap();
        assert_eq!(fs.write(Role::System, f1, 0, b"first").await.unwrap(), 5);
        let f2 = fs
            .create_entry(Role::System, ROOT_ID, EntryKind::File, "f2", perms)
            .await
            .unwrap();
        assert_eq!(fs.write(Role::System, f2, 0, b"second").await.unwrap(), 6);

        fs.release_free_blocks();
        assert_eq!(fs.cached_free_bytes(), 0);
        {
            let _guard = FailGuard::fail_all();
            fs.flush().await.unwrap();
            fs.check_err().unwrap();
            assert_eq!(fs.metadata(Role::System, f1).await.unwrap().size, 5);
            assert_eq!(fs.metadata(Role::System, f2).await.unwrap().size, 6);
            let mut buf = [0u8; 6];
            assert_eq!(
                fs.read(Role::System, f1, 0, &mut buf[..5]).await.unwrap(),
                5
            );
            assert_eq!(&buf[..5], b"first");
            assert_eq!(fs.read(Role::System, f2, 0, &mut buf).await.unwrap(), 6);
            assert_eq!(&buf, b"second");
        }

        // Subsequent write + flush succeeds once OOM lifts.
        assert_eq!(fs.write(Role::System, f1, 5, b"-more").await.unwrap(), 5);
        fs.flush().await.unwrap();
        let sb_before_rot = dev.0.borrow()[0];

        // Fill 63/64 journal slots (superblock + f1 entry + 61 data blocks).
        for idx in 0..61_u64 {
            let block = [idx as u8; BLOCK_SIZE];
            assert_eq!(
                fs.write(Role::System, f1, idx * BLOCK_SIZE as u64, &block)
                    .await
                    .unwrap(),
                BLOCK_SIZE
            );
        }
        let free_before_rot = fs.empty_blocks().await.unwrap();

        // Block 61 triggers batch rotation (enqueuing the 63-block batch), then
        // hits OOM on the new batch's superblock copy (alloc #4) and rolls back.
        fs.release_free_blocks();
        {
            let _guard = FailGuard::fail_at(4);
            let err = fs
                .write(Role::System, f1, 61 * BLOCK_SIZE as u64, &[61; BLOCK_SIZE])
                .await
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::OutOfMemory);
        }
        assert_eq!(fs.empty_blocks().await.unwrap(), free_before_rot);
        assert_eq!(
            fs.metadata(Role::System, f1).await.unwrap().size,
            61 * BLOCK_SIZE as u64
        );

        // Drain the rolled-back buffers and run the queued rotational checkpoint
        // under full OOM; the mount must stay healthy.
        fs.release_free_blocks();
        {
            let _guard = FailGuard::fail_all();
            fs.flush().await.unwrap();
            fs.check_err().unwrap();
            assert_eq!(
                fs.metadata(Role::System, f1).await.unwrap().size,
                61 * BLOCK_SIZE as u64
            );
            let mut buf = [0u8; BLOCK_SIZE];
            assert_eq!(
                fs.read(Role::System, f1, 60 * BLOCK_SIZE as u64, &mut buf)
                    .await
                    .unwrap(),
                BLOCK_SIZE
            );
            assert_eq!(buf, [60; BLOCK_SIZE]);
        }
        assert_ne!(dev.0.borrow()[0], sb_before_rot);

        // Write block 61 after OOM lifts, flush, and verify persistence on reopen.
        assert_eq!(
            fs.write(Role::System, f1, 61 * BLOCK_SIZE as u64, &[61; BLOCK_SIZE])
                .await
                .unwrap(),
            BLOCK_SIZE
        );
        fs.flush().await.unwrap();
        let expected_empty = fs.empty_blocks().await.unwrap();
        drop(fs);

        let mut reopened = MotorFs::open(Box::new(dev)).await.unwrap();
        assert!(!reopened.replayed_txn_log_on_open());
        assert_eq!(reopened.empty_blocks().await.unwrap(), expected_empty);

        let mut buf = [0u8; BLOCK_SIZE];
        for idx in 0..62_u64 {
            assert_eq!(
                reopened
                    .read(Role::System, f1, idx * BLOCK_SIZE as u64, &mut buf)
                    .await
                    .unwrap(),
                BLOCK_SIZE
            );
            assert_eq!(buf, [idx as u8; BLOCK_SIZE]);
        }
        assert_eq!(
            reopened
                .read(Role::System, f2, 0, &mut buf[..6])
                .await
                .unwrap(),
            6
        );
        assert_eq!(&buf[..6], b"second");

        // Allocating on the reopened mount verifies the refreshed superblock
        // freelist / empty_area_start was persisted accurately.
        let f3 = reopened
            .create_entry(Role::System, ROOT_ID, EntryKind::File, "f3", perms)
            .await
            .unwrap();
        assert_eq!(
            reopened.write(Role::System, f3, 0, b"third").await.unwrap(),
            5
        );
        reopened.flush().await.unwrap();
        assert_eq!(
            reopened
                .read(Role::System, f2, 0, &mut buf[..6])
                .await
                .unwrap(),
            6
        );
        assert_eq!(&buf[..6], b"second");
    });
}
