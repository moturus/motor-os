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

#[cfg(target_os = "motor")]
use moto_sdk::{async_runtime::LocalRuntime, iobuf::VirtioIoBuf as IoBuf};
#[cfg(not(target_os = "motor"))]
use {moto_sdk::iobuf::IoBuf, tokio::runtime::LocalRuntime};

#[derive(Clone, Copy, Default)]
struct FailConfig {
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
                    let fail = cfg.fail_at != 0 && cfg.attempts == cfg.fail_at;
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
    fn fail_at(n: usize) -> Self {
        BLOCK_ALLOC_FAIL.set(Some(FailConfig {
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

struct MemDevice(RefCell<Vec<[u8; BLOCK_SIZE]>>);

impl MemDevice {
    fn new() -> Self {
        Self(RefCell::new(vec![[0; BLOCK_SIZE]; TEST_BLOCKS as usize]))
    }
}

#[async_trait::async_trait(?Send)]
impl AsyncBlockDevice for MemDevice {
    type Completion = std::future::Ready<(Vec<CheckpointedBlock>, Result<()>)>;

    fn num_blocks(&self) -> u64 {
        TEST_BLOCKS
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
            let err = MotorFs::format(Box::new(MemDevice::new()))
                .await
                .err()
                .unwrap();
            assert_eq!(err.kind(), ErrorKind::OutOfMemory);
        }

        let mut fs = MotorFs::format(Box::new(MemDevice::new())).await.unwrap();
        let free_before_create = fs.empty_blocks().await.unwrap();

        // Fail create_entry at every block-allocation step (superblock, child
        // entry, parent dir). Every failure must roll back cleanly.
        for fail_at in 1..=3 {
            fs.release_free_blocks();
            let res = {
                let _guard = FailGuard::fail_at(fail_at);
                fs.create_entry(Role::System, ROOT_ID, EntryKind::File, "doom", perms)
                    .await
            };
            assert_eq!(res.unwrap_err().kind(), ErrorKind::OutOfMemory);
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

        // Growing from inline to a B+ tree dirties entry, superblock, and a
        // new data block. Failing mid-transaction must preserve the inline file.
        let free_before_grow = fs.empty_blocks().await.unwrap();
        let payload = [0x5au8; BLOCK_SIZE];
        for fail_at in 1..=3 {
            fs.release_free_blocks();
            let res = {
                let _guard = FailGuard::fail_at(fail_at);
                fs.write(Role::System, file, 0, &payload).await
            };
            assert_eq!(res.unwrap_err().kind(), ErrorKind::OutOfMemory);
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
