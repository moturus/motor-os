use camino::Utf8PathBuf;
use moto_sdk::async_fs::AccessPermissions;
use moto_sdk::async_fs::AsyncBlockDevice;
use moto_sdk::async_fs::EntryId;
use moto_sdk::async_fs::EntryKind;
use moto_sdk::async_fs::FileSystem;
use moto_sdk::async_fs::Role;
use moto_sdk::async_fs::RolePermissions;
use moto_sdk::async_fs::file_block_device::AsyncFileBlockDevice;
use rand::RngExt;
use std::cell::Cell;
use std::io::ErrorKind;
use std::io::Result;
use std::io::Write;
use std::rc::Rc;
use std::sync::Once;
use std::time::SystemTime;

use crate::RESERVED_BLOCKS;

pub(crate) type MotorFs = crate::MotorFs<AsyncFileBlockDevice>;
static LOGGER: Once = Once::new();
pub(crate) fn init_logger() {
    LOGGER.call_once(|| {
        env_logger::init();
    });
}

pub(crate) async fn create_fs(tag: &str, num_blocks: u64) -> Result<MotorFs> {
    let path = std::env::temp_dir().join(tag);
    let path = Utf8PathBuf::from_path_buf(path).unwrap();
    std::fs::remove_file(path.clone()).ok();

    let bd = moto_sdk::async_fs::file_block_device::AsyncFileBlockDevice::create(&path, num_blocks)
        .await?;
    MotorFs::format(Box::new(bd)).await
}

pub(crate) async fn open_fs(tag: &str) -> Result<MotorFs> {
    let path = std::env::temp_dir().join(tag);
    let path = Utf8PathBuf::from_path_buf(path).unwrap();

    let bd = moto_sdk::async_fs::file_block_device::AsyncFileBlockDevice::open(&path).await?;
    MotorFs::open(Box::new(bd)).await
}

async fn create_test_file(fs: &mut impl FileSystem, name: &str) -> Result<EntryId> {
    fs.create_entry(
        Role::System,
        crate::ROOT_DIR_ID,
        EntryKind::File,
        name,
        RolePermissions::all(AccessPermissions::Rwx),
    )
    .await
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeviceOp {
    Write(u64, usize),
    Flush,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    Submit(u64),
    Complete(u64),
    Flush(usize),
    FlushUnsupported,
}

#[derive(Default)]
struct DeviceState {
    failure: Cell<Option<Failure>>,
    ops: std::cell::RefCell<Vec<DeviceOp>>,
    completed: Cell<usize>,
    write_failed: tokio::sync::Notify,
}

impl DeviceState {
    fn flushes(&self) -> usize {
        self.ops
            .borrow()
            .iter()
            .filter(|op| **op == DeviceOp::Flush)
            .count()
    }

    fn writes(&self) -> usize {
        self.ops.borrow().len() - self.flushes()
    }

    async fn wait_for_failure(&self) {
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            self.write_failed.notified(),
        )
        .await
        .expect("timer checkpoint did not reach the failing device");
    }
}

struct TestCompletion {
    state: Rc<DeviceState>,
    output: Option<(
        Vec<moto_sdk::async_fs::block_cache::CheckpointedBlock>,
        Result<()>,
    )>,
}

impl Future for TestCompletion {
    type Output = (
        Vec<moto_sdk::async_fs::block_cache::CheckpointedBlock>,
        Result<()>,
    );

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        self.state.completed.set(self.state.completed.get() + 1);
        let output = self.output.take().unwrap();
        if output.1.is_err() {
            self.state.write_failed.notify_one();
        }
        std::task::Poll::Ready(output)
    }
}

struct FlushErrorBlockDevice {
    inner: AsyncFileBlockDevice,
    state: Rc<DeviceState>,
}

#[async_trait::async_trait(?Send)]
impl AsyncBlockDevice for FlushErrorBlockDevice {
    type Completion = TestCompletion;

    fn num_blocks(&self) -> u64 {
        self.inner.num_blocks()
    }

    async fn read_block<T: AsMut<moto_sdk::iobuf::IoBuf> + Unpin>(
        &self,
        block_no: u64,
        block: T,
    ) -> (T, Result<()>) {
        self.inner.read_block(block_no, block).await
    }

    async fn write_block<T: AsRef<moto_sdk::iobuf::IoBuf> + Unpin>(
        &self,
        block_no: u64,
        block: T,
    ) -> (T, Result<()>) {
        self.state
            .ops
            .borrow_mut()
            .push(DeviceOp::Write(block_no, 1));
        if self.state.failure.get() == Some(Failure::Submit(block_no)) {
            return (block, Err(std::io::Error::other("submission")));
        }
        if self.state.failure.get() == Some(Failure::Complete(block_no)) {
            return (block, Err(std::io::Error::other("completion")));
        }
        self.inner.write_block(block_no, block).await
    }

    async fn write_blocks_with_completion(
        &self,
        first: u64,
        blocks: Vec<moto_sdk::async_fs::block_cache::CheckpointedBlock>,
    ) -> Result<Self::Completion> {
        let state = self.state.clone();
        state
            .ops
            .borrow_mut()
            .push(DeviceOp::Write(first, blocks.len()));
        if state.failure.get() == Some(Failure::Submit(first)) {
            state.write_failed.notify_one();
            return Err(std::io::Error::other("submission"));
        }
        let (blocks, result) = if state.failure.get() == Some(Failure::Complete(first)) {
            (blocks, Err(std::io::Error::other("completion")))
        } else {
            let completion = self
                .inner
                .write_blocks_with_completion(first, blocks)
                .await?;
            // Finish Tokio's buffered file writes before inspecting a partial image.
            self.inner.flush().await?;
            completion.await
        };
        Ok(TestCompletion {
            state,
            output: Some((blocks, result)),
        })
    }

    async fn flush(&self) -> Result<()> {
        self.state.ops.borrow_mut().push(DeviceOp::Flush);
        self.inner.flush().await?;
        match self.state.failure.get() {
            Some(Failure::Flush(n)) if n == self.state.flushes() => {
                Err(std::io::Error::other("flush"))
            }
            Some(Failure::FlushUnsupported) => Err(ErrorKind::Unsupported.into()),
            _ => Ok(()),
        }
    }
}

#[test]
fn basic() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();

    rt.block_on(basic_test()).unwrap();
}

#[test]
fn generation_advances_only_for_entries() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();

    rt.block_on(async {
        let mut fs = create_fs("motor_fs_entry_generation_test", 1024).await?;
        let first = fs
            .create_entry(
                Role::System,
                crate::ROOT_DIR_ID,
                EntryKind::File,
                "first",
                RolePermissions::all(AccessPermissions::Rwx),
            )
            .await?;
        let first_generation = crate::EntryIdInternal::from(first).generation;

        let bytes = [0x5a; moto_sdk::async_fs::BLOCK_SIZE];
        for offset in (0..2 * 1024 * 1024).step_by(bytes.len()) {
            assert_eq!(
                fs.write(Role::System, first, offset as u64, &bytes).await?,
                bytes.len()
            );
        }

        let second = fs
            .create_entry(
                Role::System,
                crate::ROOT_DIR_ID,
                EntryKind::File,
                "second",
                RolePermissions::all(AccessPermissions::Rwx),
            )
            .await?;
        assert_eq!(
            crate::EntryIdInternal::from(second).generation,
            first_generation + 1
        );
        Ok::<(), std::io::Error>(())
    })
    .unwrap();
}

#[test]
fn flush_error() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();

    rt.block_on(flush_error_test("motor_fs_flush_error_test", false))
        .unwrap();
}

#[test]
fn cancelled_flush_error() {
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(flush_error_test("motor_fs_cancelled_flush_error", true))
        .unwrap();
}

#[test]
fn unsupported_flush() {
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(async {
        let (mut fs, state, path) = flush_test_fs("motor_fs_unsupported_flush").await?;
        state.failure.set(Some(Failure::FlushUnsupported));
        fs.flush().await?;
        create_test_file(&mut fs, "file").await?;
        fs.flush().await?;
        assert_eq!(state.flushes(), 1);
        assert_eq!(checkpoint_id(&path)?, 1);
        std::fs::remove_file(path)
    })
    .unwrap();
}

#[test]
fn flush_covers_timed_out_batch() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();

    rt.block_on(flush_covers_timed_out_batch_test()).unwrap();
}

pub(crate) async fn reject_replay(
    main: crate::Superblock,
    logged: crate::Superblock,
    blocks: u64,
) -> Result<()> {
    use std::io::{Seek, SeekFrom};
    let path =
        Utf8PathBuf::from_path_buf(std::env::temp_dir().join("motor_fs_invalid_replay")).unwrap();
    let _ = std::fs::remove_file(&path);
    let mut file = std::fs::File::create_new(&path)?;
    let len = blocks * crate::BLOCK_SIZE as u64;
    file.set_len(len)?;
    file.write_all(bytemuck::bytes_of(&main))?;
    file.seek(SeekFrom::Start(
        len - (crate::MAX_BLOCKS_IN_TXN_LOG * crate::BLOCK_SIZE) as u64,
    ))?;
    file.write_all(bytemuck::bytes_of(&logged))?;
    drop(file);
    let state = Rc::new(DeviceState::default());
    let device = FlushErrorBlockDevice {
        inner: AsyncFileBlockDevice::open(&path).await?,
        state: state.clone(),
    };
    let error = crate::MotorFs::open(Box::new(device))
        .await
        .err()
        .expect("invalid replay accepted");
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    assert_eq!(state.writes(), 0);
    assert_eq!(state.flushes(), 0);
    std::fs::remove_file(path)
}

#[test]
fn recovery_policy_and_completion() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(async {
        use crate::RecoveryPolicy::{Recover, RequireClean};
        use std::io::{Read, Seek, SeekFrom};

        let tag = "motor_fs_recovery_policy_test";
        let path = Utf8PathBuf::from_path_buf(std::env::temp_dir().join(tag)).unwrap();
        let mut fs = create_fs(tag, 1024).await?;
        fs.flush().await?;
        let mut old_main = [0; 2 * moto_sdk::async_fs::BLOCK_SIZE];
        std::fs::File::open(&path)?.read_exact(&mut old_main)?;
        fs.create_entry(
            Role::System,
            crate::ROOT_DIR_ID,
            EntryKind::Directory,
            "recovered",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await?;
        fs.flush().await?;
        drop(fs);

        // A valid main superblock cannot authorize replay of another format.
        // Reject the journal before submitting any writes to the backing device.
        let journal =
            (1024 - crate::MAX_BLOCKS_IN_TXN_LOG as u64) * moto_sdk::async_fs::BLOCK_SIZE as u64;
        let mut disk = std::fs::OpenOptions::new().write(true).open(&path)?;
        disk.write_all(&old_main)?;
        for version in [1_u64, 3] {
            disk.seek(SeekFrom::Start(journal + 8))?;
            disk.write_all(&version.to_le_bytes())?;
            let state = Rc::new(DeviceState::default());
            let device = FlushErrorBlockDevice {
                inner: AsyncFileBlockDevice::open(&path).await?,
                state: state.clone(),
            };
            let result =
                crate::MotorFs::open_with_recovery_policy(Box::new(device), 256, Recover).await;
            assert!(matches!(result, Err(e) if e.kind() == ErrorKind::InvalidData));
            assert_eq!(state.writes(), 0);
            assert_eq!(state.flushes(), 0);
        }
        disk.seek(SeekFrom::Start(journal + 8))?;
        disk.write_all(&old_main[8..16])?;
        drop(disk);

        // Restore the old main superblock and root while retaining the committed
        // journal. Each attempt starts at the same recovery boundary.
        for (policy, fail_write, fail_flush) in [
            (RequireClean, false, false),
            (Recover, true, false),
            (Recover, false, true),
            (Recover, false, false),
        ] {
            std::fs::OpenOptions::new()
                .write(true)
                .open(&path)?
                .write_all(&old_main)?;
            let state = Rc::new(DeviceState::default());
            if fail_write {
                state.failure.set(Some(Failure::Submit(1)));
            } else if fail_flush {
                state.failure.set(Some(Failure::Flush(1)));
            }
            let device = FlushErrorBlockDevice {
                inner: AsyncFileBlockDevice::open(&path).await?,
                state: state.clone(),
            };
            let result =
                crate::MotorFs::open_with_recovery_policy(Box::new(device), 256, policy).await;
            if policy == RequireClean {
                let error = result.err().expect("dirty journal accepted");
                assert_eq!(error.kind(), ErrorKind::InvalidData);
                assert!(error.to_string().contains("recovery required"));
                assert_eq!(state.writes(), 0);
                assert_eq!(state.flushes(), 0);
            } else if fail_write || fail_flush {
                assert_eq!(
                    result.err().expect("recovery must fail").kind(),
                    ErrorKind::Other
                );
                assert!(state.writes() > 0);
                if fail_flush {
                    assert!(state.flushes() > 0);
                }
            } else {
                let fs = result?;
                assert!(fs.replayed_txn_log_on_open());
                assert!(state.writes() > 0);
                assert!(state.flushes() > 0);
                assert!(
                    fs.stat(Role::System, crate::ROOT_DIR_ID, "recovered")
                        .await?
                        .is_some()
                );
            }
        }

        // Recovery was durable when open returned; a clean read-only reopen has
        // neither write submissions nor a flush, and sees the recovered entry.
        let state = Rc::new(DeviceState::default());
        let device = FlushErrorBlockDevice {
            inner: AsyncFileBlockDevice::open(&path).await?,
            state: state.clone(),
        };
        let fs =
            crate::MotorFs::open_with_recovery_policy(Box::new(device), 256, RequireClean).await?;
        assert!(!fs.replayed_txn_log_on_open());
        assert!(
            fs.stat(Role::System, crate::ROOT_DIR_ID, "recovered")
                .await?
                .is_some()
        );
        assert_eq!(state.writes(), 0);
        assert_eq!(state.flushes(), 0);
        Ok::<(), std::io::Error>(())
    })
    .unwrap();
}

#[test]
fn move_noreplace() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();

    rt.block_on(move_noreplace_test()).unwrap();
}

#[test]
fn move_replaces_same_kind_only() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();

    rt.block_on(move_replaces_same_kind_only_test()).unwrap();
}

#[test]
fn readdir() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();

    rt.block_on(readdir_test()).unwrap();
}

#[test]
fn midsize_file() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();

    rt.block_on(midsize_file_test()).unwrap();
}

#[test]
fn lookup_cursor() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();

    rt.block_on(lookup_cursor_test()).unwrap();
}

#[test]
fn hash_collision() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();

    rt.block_on(hash_collision_test()).unwrap();
}

#[test]
fn hash_collision_stress() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();

    rt.block_on(hash_collision_stress_test()).unwrap();
}

#[test]
fn hash_collision_move() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();

    rt.block_on(hash_collision_move_test()).unwrap();
}

#[test]
fn readdir_large_dir() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();

    rt.block_on(readdir_large_dir_test()).unwrap();
}

#[test]
fn delete_reopen() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();

    rt.block_on(delete_reopen_test()).unwrap();
}

#[test]
fn no_lost_commits() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();

    rt.block_on(no_lost_commits_test()).unwrap();
}

#[test]
fn random_file() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();

    rt.block_on(random_file_test()).unwrap();
}

#[test]
fn copy_file() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();

    rt.block_on(copy_file_test()).unwrap();
}

#[test]
fn empty_write_preserves_size_and_blocks() {
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(async {
        const TAG: &str = "motor_fs_empty_write";
        const BS: u64 = crate::BLOCK_SIZE as u64;
        let mut fs = create_fs(TAG, 256).await?;
        let full = fs.empty_blocks().await?;
        let root = crate::ROOT_DIR_ID;
        let role = Role::System;
        let perms = RolePermissions::new(
            AccessPermissions::Rw,
            AccessPermissions::R,
            AccessPermissions::None,
        );
        let file = fs
            .create_entry(role, root, EntryKind::File, "f", perms)
            .await?;
        let id = crate::EntryIdInternal::from(file);
        let stale = entry_id_at(id.block_no(), id.generation + 1);
        for (caller, target, error) in [
            (Role::None, file, ErrorKind::PermissionDenied),
            (role, root, ErrorKind::IsADirectory),
            (role, stale, ErrorKind::InvalidData),
        ] {
            assert_eq!(
                fs.write(caller, target, 0, &[]).await.unwrap_err().kind(),
                error
            );
        }

        for offset in [BS - 1, u64::MAX] {
            assert_eq!(
                fs.write(role, file, offset, &[1, 2])
                    .await
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidInput
            );
        }
        assert_eq!(fs.write(role, file, 3 * BS, &[]).await?, 0);
        resize_verify(&mut fs, file, 0).await;
        assert_eq!(fs.empty_blocks().await?, full - 1);
        resize_write_blocks(&mut fs, file, 2).await;
        let modified = fs.metadata(role, file).await?.modified.as_nanos();
        for offset in [2 * BS, 3 * BS, u64::MAX] {
            assert_eq!(fs.write(role, file, offset, &[]).await?, 0);
            assert_eq!(fs.metadata(role, file).await?.modified.as_nanos(), modified);
            assert_eq!(fs.empty_blocks().await?, full - 3);
        }
        resize_verify(&mut fs, file, 2 * BS).await;
        fs.resize(role, file, BS).await?;
        fs.flush().await?;
        drop(fs);

        let mut fs = open_fs(TAG).await?;
        resize_verify(&mut fs, file, BS).await;
        assert_eq!(fs.empty_blocks().await?, full - 2);
        let entry = fs.block_cache().get_block(id.block_no()).await?;
        assert_eq!(
            crate::DirEntryBlock::from_block(&entry.block()).blocks_in_use(),
            2
        );
        fs.delete_entry(role, file).await?;
        assert_eq!(fs.empty_blocks().await?, full);
        std::fs::remove_file(std::env::temp_dir().join(TAG))
    })
    .unwrap();
}

#[test]
fn partial_block_regrowth() {
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(async {
        const TAG: &str = "motor_fs_partial_regrowth";
        const BS: u64 = crate::BLOCK_SIZE as u64;
        let mut fs = create_fs(TAG, 256).await?;
        let role = Role::System;
        let file = fs
            .create_entry(
                role,
                crate::ROOT_DIR_ID,
                EntryKind::File,
                "f",
                RolePermissions::all(AccessPermissions::Rwx),
            )
            .await?;
        // Same block, adjacent blocks (both EOF alignments), and a larger cut.
        for old_size in [2 * BS - 1, 2 * BS, 2 * BS + 1, 3 * BS, 4 * BS] {
            resize_write_blocks(&mut fs, file, 4).await;
            fs.resize(role, file, old_size).await?;
            fs.resize(role, file, BS + 7).await?;
            resize_verify(&mut fs, file, BS + 7).await;
            fs.resize(role, file, 4 * BS).await?;
            for key in 1..4 {
                let mut buf = [0xff; crate::BLOCK_SIZE];
                assert_eq!(fs.read(role, file, key * BS, &mut buf).await?, buf.len());
                for (i, b) in buf.into_iter().enumerate() {
                    let expected = if key == 1 && i < 7 {
                        resize_pat(key, i)
                    } else {
                        0
                    };
                    assert_eq!(b, expected, "old_size={old_size}, key={key}, byte={i}");
                }
            }
        }
        std::fs::remove_file(std::env::temp_dir().join(TAG))
    })
    .unwrap();
}

#[test]
fn resize_truncate() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();

    rt.block_on(resize_truncate_test()).unwrap();
}

#[test]
fn resize_truncate_random() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();

    rt.block_on(resize_truncate_random_test()).unwrap();
}

#[test]
fn resize_truncate_wide_leaf() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();

    rt.block_on(resize_truncate_wide_leaf_test()).unwrap();
}

#[test]
fn inline_data() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();

    rt.block_on(inline_data_test()).unwrap();
}

#[test]
fn inline_truncate_spine() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();

    rt.block_on(inline_truncate_spine_test()).unwrap();
}

#[test]
fn transaction_block_limit() {
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(async {
        const TAG: &str = "motor_fs_txn_limit";
        let mut fs = create_fs(TAG, 1024).await?;
        let mut txn = crate::Txn::new_mut(&mut fs);
        for n in 2..2 + crate::MAX_BLOCKS_IN_TXN as u64 {
            txn.get_block(crate::BlockNo::from_u64(n)).await?;
        }
        // A full transaction can still revisit its blocks. A miss must not
        // touch a new block, even on the path that clears its contents.
        let hit = crate::BlockNo::from_u64(2);
        txn.get_block(hit).await?;
        let root = crate::BlockNo::from_u64(1);
        let original = txn.get_block_untracked(root).await?;
        let bytes = original.block().as_bytes().to_vec();
        assert!(txn.get_block(root).await.is_err());
        assert!(txn.get_empty_block_mut(root).is_err());
        assert_eq!(original.block().as_bytes(), &bytes[..]);
        assert!(!original.is_dirty());
        drop(txn);
        drop(fs);
        std::fs::remove_file(std::env::temp_dir().join(TAG))
    })
    .unwrap();
}

#[test]
fn rollback_after_cache_eviction() {
    const TAG: &str = "motor_fs_rollback_after_cache_eviction";
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(async {
        let path = Utf8PathBuf::from_path_buf(std::env::temp_dir().join(TAG)).unwrap();
        let mut fs = create_fs(TAG, 256).await?;
        fs.flush().await?;
        drop(fs);
        let dev = AsyncFileBlockDevice::open(&path).await?;
        let mut fs = MotorFs::open_with_cache_size(Box::new(dev), 1).await?;
        let cache = fs.block_cache();
        let root = &std::fs::read(&path)?[crate::BLOCK_SIZE..2 * crate::BLOCK_SIZE];

        // A cold overwrite has no original bytes in memory. Evict it while
        // dirty and keep a handle alive past rollback and the next read.
        let cold = cache.get_empty_block(1)?;
        cache.get_block(2).await?;
        cache.discard_dirty(cold.clone());
        let original = cache.get_block(1).await?;
        assert!(original.block().as_bytes() == root);
        cache.get_block(2).await?;
        drop(cold);

        // The old handle must not erase the new, evicted identity. A warm
        // overwrite can restore that same block without another device read.
        let warm = cache.get_empty_block(1)?;
        let warm_id = warm.unique_id();
        let cleared = warm.block().as_bytes().iter().all(|&b| b == 0);
        cache.discard_dirty(warm);
        assert_eq!(warm_id, original.unique_id());
        assert!(cleared);
        assert!(original.block().as_bytes() == root);

        // A tracked overwrite must clear both a clean hit and a subsequent
        // dirty hit, keeping the same original for transaction rollback.
        let mut txn = crate::Txn::new_mut(&mut fs);
        let id = crate::BlockNo::from_u64(1);
        let tracked = txn.get_block(id).await?;
        for _ in 0..2 {
            let mut block = txn.get_empty_block_mut(id)?;
            assert_eq!(block.unique_id(), tracked.unique_id());
            assert!(block.block().as_bytes().iter().all(|&b| b == 0));
            block.block_mut()?.as_bytes_mut()[0] = 7;
        }
        drop(txn);
        assert!(tracked.block().as_bytes() == root);
        #[cfg(debug_assertions)]
        fs.block_cache().debug_check_clean();
        std::fs::remove_file(path)
    })
    .unwrap();
}

#[test]
fn resize_truncate_crash_regrow() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();

    rt.block_on(resize_truncate_crash_regrow_test()).unwrap();
}

#[test]
fn resize_truncate_accounting_walk() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();

    rt.block_on(resize_truncate_accounting_walk_test()).unwrap();
}

#[test]
fn resize_truncate_no_alloc() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();

    rt.block_on(resize_truncate_no_alloc_test()).unwrap();
}

#[test]
#[ignore]
fn write_speed() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();

    rt.block_on(write_speed_test()).unwrap();
}

#[test]
#[ignore]
fn native_write_speed() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();

    rt.block_on(native_write_speed_test()).unwrap();
}

#[test]
#[ignore]
fn native_write_speed_async() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();

    rt.block_on(native_write_speed_async_test()).unwrap();
}

#[test]
fn txn_log_replay() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();

    rt.block_on(txn_log_replay_test()).unwrap();
}

async fn flush_test_fs(
    tag: &str,
) -> Result<(
    crate::MotorFs<FlushErrorBlockDevice>,
    Rc<DeviceState>,
    Utf8PathBuf,
)> {
    const NUM_BLOCKS: u64 = 256;
    let path = std::env::temp_dir().join(tag);
    let path = Utf8PathBuf::from_path_buf(path).unwrap();
    std::fs::remove_file(path.clone()).ok();

    let inner = AsyncFileBlockDevice::create(&path, NUM_BLOCKS).await?;
    let state = Rc::new(DeviceState::default());
    let block_device = FlushErrorBlockDevice {
        inner,
        state: state.clone(),
    };
    let fs = crate::MotorFs::format(Box::new(block_device)).await?;
    Ok((fs, state, path))
}

async fn flush_error_test(tag: &str, cancel: bool) -> Result<()> {
    let (mut fs, state, path) = flush_test_fs(tag).await?;
    let file = create_test_file(&mut fs, "pending").await?;
    state.failure.set(Some(Failure::Flush(1)));
    if cancel {
        cancel_pending(fs.flush());
    }
    // Only the first device flush fails. Its error must survive even when
    // the original requester abandoned the response before completion.
    let err = fs.flush().await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Other);
    assert_eq!(err.to_string(), "flush");
    let err = fs.write(Role::System, file, 0, b"x").await.unwrap_err();
    assert_eq!(err.to_string(), "flush");
    assert_eq!(fs.flush().await.unwrap_err().to_string(), "flush");
    assert_eq!(state.flushes(), 1);
    std::fs::remove_file(path)
}

// A txn logged before a successful flush() must survive a crash right after
// it, even when the batch's flush timer fires around the flush() call.
async fn flush_covers_timed_out_batch_test() -> Result<()> {
    const FS_TAG: &str = "motor_fs_flush_covers_timed_out_batch_test";
    const SNAPSHOT_TAG: &str = "motor_fs_flush_covers_timed_out_batch_test_snapshot";
    let root = crate::ROOT_DIR_ID;

    let mut fs = create_fs(FS_TAG, 256).await?;
    for name in ["a", "b"] {
        fs.create_entry(
            Role::System,
            root,
            EntryKind::Directory,
            name,
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await?;
        fs.flush().await?;
        if name == "a" {
            // Let the flush timer of the (still empty) next batch lapse.
            let delay = std::time::Duration::from_millis(crate::MAX_FLUSH_DELAY_MS + 10);
            tokio::time::sleep(delay).await;
        }
    }

    // The "crash": a synchronous copy of the image as flush() left it.
    let tmp = std::env::temp_dir();
    std::fs::copy(tmp.join(FS_TAG), tmp.join(SNAPSHOT_TAG))?;
    drop(fs);

    let fs = open_fs(SNAPSHOT_TAG).await?;
    assert!(fs.stat(Role::System, root, "b").await?.is_some());
    Ok(())
}

async fn basic_test() -> Result<()> {
    const NUM_BLOCKS: u64 = 256;

    let ts_format = SystemTime::now();
    let mut fs = create_fs("motor_fs_basic_test", NUM_BLOCKS).await?;

    assert_eq!(NUM_BLOCKS, fs.num_blocks());
    assert_eq!(
        NUM_BLOCKS - RESERVED_BLOCKS as u64,
        fs.empty_blocks().await?
    );

    let root = crate::ROOT_DIR_ID;
    assert!(fs.get_parent(Role::System, root).await?.is_none());

    assert!(ts_format <= fs.metadata(Role::System, root).await?.created.into());
    assert!(ts_format <= fs.metadata(Role::System, root).await?.modified.into());

    assert_eq!(0, fs.metadata(Role::System, root).await?.size);
    assert!(fs.stat(Role::System, root, "first").await?.is_none());

    let ts_first_dir = SystemTime::now();

    let first = fs
        .create_entry(
            Role::System,
            root,
            moto_sdk::async_fs::EntryKind::Directory,
            "first",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await?;
    assert_eq!(1, fs.metadata(Role::System, root).await?.size);

    assert_eq!(0, fs.metadata(Role::System, first).await?.size);
    assert_eq!(
        moto_sdk::async_fs::ROOT_ID,
        fs.get_parent(Role::System, first).await?.unwrap()
    );
    assert!(
        fs.get_parent(Role::System, moto_sdk::async_fs::ROOT_ID)
            .await?
            .is_none()
    );

    assert_eq!(
        fs.create_entry(
            Role::System,
            first,
            moto_sdk::async_fs::EntryKind::Directory,
            "/",
            RolePermissions::all(AccessPermissions::Rwx)
        )
        .await
        .err()
        .unwrap()
        .kind(),
        ErrorKind::InvalidFilename
    );

    assert_eq!(
        (first, EntryKind::Directory),
        fs.stat(Role::System, root, "first").await?.unwrap()
    );

    // Check timestamps.
    let root_metadata = fs.metadata(Role::System, root).await?;
    let first_metadata = fs.metadata(Role::System, first).await?;
    let ts_now = SystemTime::now();

    assert_eq!(root_metadata.kind(), EntryKind::Directory);
    assert_eq!(first_metadata.kind(), EntryKind::Directory);

    assert!(ts_format <= root_metadata.created.into());
    assert!(ts_format <= root_metadata.modified.into());

    assert!(ts_first_dir >= root_metadata.created.into());
    assert!(ts_first_dir <= root_metadata.modified.into());

    assert!(ts_first_dir <= first_metadata.created.into());
    assert!(ts_first_dir <= first_metadata.modified.into());

    assert!(ts_now >= root_metadata.modified.into());
    assert!(ts_now >= first_metadata.created.into());
    assert!(ts_now >= first_metadata.modified.into());

    fs.delete_entry(Role::System, first).await.unwrap();
    assert_eq!(
        ErrorKind::InvalidInput,
        fs.delete_entry(Role::System, first)
            .await
            .err()
            .unwrap()
            .kind()
    );
    assert_eq!(
        ErrorKind::InvalidInput,
        fs.delete_entry(Role::System, root)
            .await
            .err()
            .unwrap()
            .kind()
    );

    assert_eq!(
        fs.empty_blocks().await.unwrap(),
        NUM_BLOCKS - RESERVED_BLOCKS as u64
    );
    let root_metadata = fs.metadata(Role::System, root).await?;
    assert!(ts_now <= root_metadata.modified.into());

    let dir1 = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::Directory,
            "dir1",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await?;
    let dir2 = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::Directory,
            "dir2",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await?;
    let dir3 = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::Directory,
            "dir3",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await?;
    assert_eq!(3, fs.metadata(Role::System, root).await?.size);
    assert_eq!(
        fs.empty_blocks().await.unwrap(),
        NUM_BLOCKS - RESERVED_BLOCKS as u64 - 3
    );

    let dir22 = fs
        .create_entry(
            Role::System,
            dir2,
            EntryKind::Directory,
            "dir22",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await?;
    assert_eq!(dir2, fs.get_parent(Role::System, dir22).await?.unwrap());

    // File.
    let file = fs
        .create_entry(
            Role::System,
            dir2,
            EntryKind::File,
            "file",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await?;
    assert_eq!(dir2, fs.get_parent(Role::System, file).await?.unwrap());
    assert_eq!(2, fs.metadata(Role::System, dir2).await?.size);

    const BYTES: &[u8] = "once upon a time there was a tree upon a hill".as_bytes();
    assert_eq!(
        BYTES.len(),
        fs.write(Role::System, file, 0, BYTES).await.unwrap()
    );
    assert_eq!(
        BYTES.len() as u64,
        fs.metadata(Role::System, file).await?.size
    );
    // This file (45 bytes) is stored inline in its entry block: no data block.
    assert_eq!(
        fs.empty_blocks().await.unwrap(),
        NUM_BLOCKS - RESERVED_BLOCKS as u64 - 5
    );

    let mut buf = [0_u8; 256];
    assert_eq!(
        BYTES.len(),
        fs.read(Role::System, file, 0, &mut buf).await.unwrap()
    );
    for idx in 0..BYTES.len() {
        assert_eq!(BYTES[idx], buf[idx]);
    }

    // Truncate.
    fs.resize(Role::System, file, 3).await.unwrap();
    assert_eq!(3, fs.read(Role::System, file, 0, &mut buf).await.unwrap());
    for idx in 0..3 {
        assert_eq!(BYTES[idx], buf[idx]);
    }

    fs.resize(Role::System, file, 0).await.unwrap();
    assert_eq!(0, fs.read(Role::System, file, 0, &mut buf).await.unwrap());
    assert_eq!(
        fs.empty_blocks().await.unwrap(),
        NUM_BLOCKS - RESERVED_BLOCKS as u64 - 5
    );

    // Resize up: populate with zeroes.
    fs.resize(Role::System, file, BYTES.len() as u64)
        .await
        .unwrap();
    assert_eq!(
        BYTES.len(),
        fs.read(Role::System, file, 0, &mut buf).await.unwrap()
    );
    for value in buf.iter().take(BYTES.len()) {
        assert_eq!(0, *value);
    }
    assert_eq!(
        fs.empty_blocks().await.unwrap(),
        NUM_BLOCKS - RESERVED_BLOCKS as u64 - 5
    );

    // Move.
    assert_eq!("dir22", fs.name(Role::System, dir22).await?);
    fs.move_entry(Role::System, dir22, dir2, "dir22_new")
        .await?;
    assert_eq!("dir22_new", fs.name(Role::System, dir22).await?);
    fs.move_entry(Role::System, dir22, root, "dir22").await?;
    assert_eq!("dir22", fs.name(Role::System, dir22).await?);
    assert_eq!(4, fs.metadata(Role::System, root).await.unwrap().size);
    assert_eq!(
        moto_sdk::async_fs::ROOT_ID,
        fs.get_parent(Role::System, dir22).await?.unwrap()
    );
    assert_eq!(
        fs.empty_blocks().await.unwrap(),
        NUM_BLOCKS - RESERVED_BLOCKS as u64 - 5
    );

    // Grow the file past the inline cutoff before deleting it, so it migrates to
    // tree storage (a data block) -- exercising inline->tree and the multi-block
    // delete path.
    assert_eq!(
        BYTES.len(),
        fs.write(Role::System, file, 0, BYTES).await.unwrap()
    );
    assert_eq!(
        BYTES.len(),
        fs.write(Role::System, file, crate::INLINE_CAPACITY, BYTES)
            .await
            .unwrap()
    );
    assert_eq!(
        fs.empty_blocks().await.unwrap(),
        NUM_BLOCKS - RESERVED_BLOCKS as u64 - 6
    );

    // Clear out.
    fs.delete_entry(Role::System, file).await.unwrap();
    fs.delete_entry(Role::System, dir1).await.unwrap();
    fs.delete_entry(Role::System, dir2).await.unwrap();
    fs.delete_entry(Role::System, dir3).await.unwrap();
    fs.delete_entry(Role::System, dir22).await.unwrap();
    assert_eq!(0, fs.metadata(Role::System, root).await.unwrap().size);
    assert_eq!(
        NUM_BLOCKS - RESERVED_BLOCKS as u64,
        fs.empty_blocks().await?
    );

    println!("basic_test PASS");
    Ok(())
}

async fn move_noreplace_test() -> Result<()> {
    const NUM_BLOCKS: u64 = 256;
    let mut fs = create_fs("motor_fs_move_noreplace_test", NUM_BLOCKS).await?;
    let root = crate::ROOT_DIR_ID;

    let from = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::Directory,
            "from",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await?;
    let to = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::Directory,
            "to",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await?;
    let source = fs
        .create_entry(
            Role::System,
            from,
            EntryKind::File,
            "source",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await?;
    let target = fs
        .create_entry(
            Role::System,
            to,
            EntryKind::File,
            "target",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await?;

    let err = fs
        .move_noreplace(Role::System, source, to, "target")
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AlreadyExists);
    assert_eq!(
        fs.stat(Role::System, from, "source").await?,
        Some((source, EntryKind::File))
    );
    assert_eq!(
        fs.stat(Role::System, to, "target").await?,
        Some((target, EntryKind::File))
    );

    fs.move_noreplace(Role::System, source, to, "moved").await?;
    assert!(fs.stat(Role::System, from, "source").await?.is_none());
    assert_eq!(
        fs.stat(Role::System, to, "moved").await?,
        Some((source, EntryKind::File))
    );

    println!("move_noreplace_test PASS");
    Ok(())
}

/// A rename replaces a file with a file and an empty directory with a
/// directory, never one kind with the other.
async fn move_replaces_same_kind_only_test() -> Result<()> {
    const NUM_BLOCKS: u64 = 256;
    let mut fs = create_fs("motor_fs_move_replaces_same_kind_only_test", NUM_BLOCKS).await?;
    let root = crate::ROOT_DIR_ID;
    let mode = RolePermissions::all(AccessPermissions::Rwx);
    let (dir, file) = (EntryKind::Directory, EntryKind::File);

    let source_file = fs
        .create_entry(Role::System, root, file, "sf", mode)
        .await?;
    let source_dir = fs.create_entry(Role::System, root, dir, "sd", mode).await?;
    let target_file = fs
        .create_entry(Role::System, root, file, "tf", mode)
        .await?;
    let target_dir = fs.create_entry(Role::System, root, dir, "td", mode).await?;

    let err = fs
        .move_entry(Role::System, source_file, root, "td")
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::IsADirectory);
    let err = fs
        .move_entry(Role::System, source_dir, root, "tf")
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotADirectory);
    for (name, id, kind) in [
        ("sf", source_file, file),
        ("sd", source_dir, dir),
        ("tf", target_file, file),
        ("td", target_dir, dir),
    ] {
        assert_eq!(fs.stat(Role::System, root, name).await?, Some((id, kind)));
    }

    fs.move_entry(Role::System, source_file, root, "tf").await?;
    fs.move_entry(Role::System, source_dir, root, "td").await?;
    assert_eq!(
        fs.stat(Role::System, root, "tf").await?,
        Some((source_file, file))
    );
    assert_eq!(
        fs.stat(Role::System, root, "td").await?,
        Some((source_dir, dir))
    );
    assert!(fs.stat(Role::System, root, "sf").await?.is_none());
    assert!(fs.stat(Role::System, root, "sd").await?.is_none());

    println!("move_replaces_same_kind_only_test PASS");
    Ok(())
}

async fn readdir_test() -> Result<()> {
    const NUM_BLOCKS: u64 = 256;

    let mut fs = create_fs("motor_fs_readdir_test", NUM_BLOCKS).await?;

    let root = crate::ROOT_DIR_ID;
    let parent_id = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::Directory,
            "parent",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();

    let mut entries = std::collections::HashMap::<EntryId, (EntryKind, String)>::new();

    // Insert some dirs and files, while keeping track of them in entries.
    for idx in 0..23 {
        let name = format!("dir_{idx}");
        entries.insert(
            fs.create_entry(
                Role::System,
                parent_id,
                EntryKind::Directory,
                name.as_str(),
                RolePermissions::all(AccessPermissions::Rwx),
            )
            .await
            .unwrap(),
            (EntryKind::Directory, name),
        );
    }
    for idx in 0..44 {
        let name = format!("file_{idx}");
        entries.insert(
            fs.create_entry(
                Role::System,
                parent_id,
                EntryKind::File,
                name.as_str(),
                RolePermissions::all(AccessPermissions::Rwx),
            )
            .await
            .unwrap(),
            (EntryKind::File, name),
        );
    }

    // Now "readdir" parent.
    let mut entry_id = fs
        .get_first_entry(Role::System, parent_id)
        .await
        .unwrap()
        .unwrap();
    loop {
        let stored_data = entries.remove(&entry_id).unwrap();
        let metadata = fs.metadata(Role::System, entry_id).await.unwrap();
        assert_eq!(stored_data.0, metadata.kind());
        assert_eq!(
            stored_data.1,
            fs.name(Role::System, entry_id).await.unwrap()
        );

        if let Some(next_entry_id) = fs.get_next_entry(Role::System, entry_id).await.unwrap() {
            entry_id = next_entry_id;
        } else {
            break;
        };
    }

    println!("readdir_test PASS");
    Ok(())
}

/// Collect all entry names in a directory by walking `get_first`/`get_next`.
/// This traverses both the per-hash collision lists and the directory tree.
async fn collect_dir_names(fs: &mut MotorFs, dir: EntryId) -> Vec<String> {
    let mut names = Vec::new();
    let mut cur = fs.get_first_entry(Role::System, dir).await.unwrap();
    while let Some(id) = cur {
        names.push(fs.name(Role::System, id).await.unwrap());
        cur = fs.get_next_entry(Role::System, id).await.unwrap();
    }
    names
}

async fn hash_collision_test() -> Result<()> {
    const NUM_BLOCKS: u64 = 256;
    let mut fs = create_fs("motor_fs_hash_collision_test", NUM_BLOCKS).await?;
    let full = fs.empty_blocks().await.unwrap();

    let root = crate::ROOT_DIR_ID;
    let dir = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::Directory,
            "d",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();

    // In debug test builds the name hash is the first 8 bytes of the name, so
    // these four (sharing the prefix "collide_") land in one hash bucket and
    // exercise the collision list; in release the hash is seeded CityHash and
    // they simply land in distinct buckets (still a valid functional test).
    let colliding = ["collide_a", "collide_b", "collide_c", "collide_d"];
    #[cfg(debug_assertions)]
    {
        use crate::layout::DirEntryBlock;
        let h = DirEntryBlock::hash_debug(colliding[0]);
        for name in &colliding {
            assert_eq!(DirEntryBlock::hash_debug(name), h, "names must collide");
        }
        assert_ne!(DirEntryBlock::hash_debug("zzz"), h);
    }

    let mut ids = std::collections::HashMap::new();
    for name in colliding {
        let id = fs
            .create_entry(
                Role::System,
                dir,
                EntryKind::File,
                name,
                RolePermissions::all(AccessPermissions::Rwx),
            )
            .await
            .unwrap();
        assert!(ids.insert(name, id).is_none());
    }
    // Two non-colliding entries, to keep the tree non-trivial.
    for name in ["zzz", "yyy"] {
        fs.create_entry(
            Role::System,
            dir,
            EntryKind::File,
            name,
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    }

    // Re-creating a colliding name must still fail with AlreadyExists.
    assert_eq!(
        fs.create_entry(
            Role::System,
            dir,
            EntryKind::File,
            "collide_b",
            RolePermissions::all(AccessPermissions::Rwx)
        )
        .await
        .unwrap_err()
        .kind(),
        ErrorKind::AlreadyExists
    );

    // Every colliding name resolves, each to its own distinct block.
    let mut blocks = std::collections::HashSet::new();
    for name in colliding {
        let (id, kind) = fs.stat(Role::System, dir, name).await.unwrap().unwrap();
        assert_eq!(kind, EntryKind::File);
        assert_eq!(id, ids[name]);
        assert!(blocks.insert(id));
    }

    // readdir sees all six.
    let listed = collect_dir_names(&mut fs, dir).await;
    assert_eq!(listed.len(), 6);
    for name in colliding {
        assert!(
            listed.iter().any(|n| n == name),
            "missing {name} in {listed:?}"
        );
    }

    // Delete in an order that exercises every collision-list case. The list is
    // a -> b -> c -> d (append order; `a` is the head).

    // 1. Middle: delete `c` (splice out of the list).
    fs.delete_entry(Role::System, ids["collide_c"])
        .await
        .unwrap();
    assert!(
        fs.stat(Role::System, dir, "collide_c")
            .await
            .unwrap()
            .is_none()
    );
    for name in ["collide_a", "collide_b", "collide_d"] {
        assert!(
            fs.stat(Role::System, dir, name).await.unwrap().is_some(),
            "{name} gone"
        );
    }
    assert_eq!(collect_dir_names(&mut fs, dir).await.len(), 5);

    // 2. Head with a successor: delete `a` (promote `b` to head).
    fs.delete_entry(Role::System, ids["collide_a"])
        .await
        .unwrap();
    assert!(
        fs.stat(Role::System, dir, "collide_a")
            .await
            .unwrap()
            .is_none()
    );
    for name in ["collide_b", "collide_d"] {
        assert!(
            fs.stat(Role::System, dir, name).await.unwrap().is_some(),
            "{name} gone"
        );
    }
    assert_eq!(collect_dir_names(&mut fs, dir).await.len(), 4);

    // 3. Tail: delete `d` (splice out the last list element).
    fs.delete_entry(Role::System, ids["collide_d"])
        .await
        .unwrap();
    assert!(
        fs.stat(Role::System, dir, "collide_d")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        fs.stat(Role::System, dir, "collide_b")
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(collect_dir_names(&mut fs, dir).await.len(), 3);

    // 4. Sole remaining of the bucket: delete `b` (the tree link goes away).
    fs.delete_entry(Role::System, ids["collide_b"])
        .await
        .unwrap();
    assert!(
        fs.stat(Role::System, dir, "collide_b")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(collect_dir_names(&mut fs, dir).await.len(), 2);

    // The non-colliding entries are untouched throughout.
    for name in ["zzz", "yyy"] {
        assert!(fs.stat(Role::System, dir, name).await.unwrap().is_some());
    }

    // Re-create colliding names after the bucket was fully emptied.
    for name in ["collide_a", "collide_b"] {
        fs.create_entry(
            Role::System,
            dir,
            EntryKind::File,
            name,
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
        assert!(fs.stat(Role::System, dir, name).await.unwrap().is_some());
    }
    assert_eq!(collect_dir_names(&mut fs, dir).await.len(), 4);

    // Tear everything down and confirm the free-block accounting is exact.
    for name in ["collide_a", "collide_b", "zzz", "yyy"] {
        let (id, _) = fs.stat(Role::System, dir, name).await.unwrap().unwrap();
        fs.delete_entry(Role::System, id).await.unwrap();
    }
    assert_eq!(collect_dir_names(&mut fs, dir).await.len(), 0);
    fs.delete_entry(Role::System, dir).await.unwrap();
    assert_eq!(fs.empty_blocks().await.unwrap(), full);

    println!("hash_collision_test PASS");
    Ok(())
}

async fn hash_collision_stress_test() -> Result<()> {
    const NUM_BLOCKS: u64 = 512;
    let mut fs = create_fs("motor_fs_hash_collision_stress_test", NUM_BLOCKS).await?;
    let full = fs.empty_blocks().await.unwrap();

    let root = crate::ROOT_DIR_ID;
    let dir = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::Directory,
            "stress",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();

    // All share the prefix "samehash" (8 bytes) => one collision bucket in debug.
    // N is deliberately larger than the transaction block cache (16): building
    // and unlinking within such a list must walk it with untracked reads, so a
    // long bucket does not overflow the cache.
    const N: usize = 25;
    let names: Vec<String> = (0..N).map(|i| format!("samehash{i:02}")).collect();
    #[cfg(debug_assertions)]
    {
        use crate::layout::DirEntryBlock;
        let h = DirEntryBlock::hash_debug(&names[0]);
        for name in &names {
            assert_eq!(DirEntryBlock::hash_debug(name), h);
        }
    }

    for name in &names {
        fs.create_entry(
            Role::System,
            dir,
            EntryKind::File,
            name,
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    }
    assert_eq!(collect_dir_names(&mut fs, dir).await.len(), N);

    // Delete in a deliberately mixed order (heads, tails, middles, and the
    // current head repeatedly), checking the whole bucket stays consistent after
    // each deletion. `7` is coprime to `N`, so this visits every index once.
    let order: Vec<usize> = (0..N).map(|i| (i * 7) % N).collect();
    let mut deleted = std::collections::HashSet::new();
    for &idx in &order {
        let (id, _) = fs
            .stat(Role::System, dir, &names[idx])
            .await
            .unwrap()
            .unwrap();
        fs.delete_entry(Role::System, id).await.unwrap();
        deleted.insert(idx);

        let mut expected = 0;
        for (i, name) in names.iter().enumerate() {
            if deleted.contains(&i) {
                assert!(
                    fs.stat(Role::System, dir, name).await.unwrap().is_none(),
                    "{name} resurrected"
                );
            } else {
                assert!(
                    fs.stat(Role::System, dir, name).await.unwrap().is_some(),
                    "{name} vanished"
                );
                expected += 1;
            }
        }
        assert_eq!(collect_dir_names(&mut fs, dir).await.len(), expected);
    }

    assert_eq!(collect_dir_names(&mut fs, dir).await.len(), 0);
    fs.delete_entry(Role::System, dir).await.unwrap();
    assert_eq!(fs.empty_blocks().await.unwrap(), full);

    println!("hash_collision_stress_test PASS");
    Ok(())
}

async fn hash_collision_move_test() -> Result<()> {
    const NUM_BLOCKS: u64 = 256;
    let mut fs = create_fs("motor_fs_hash_collision_move_test", NUM_BLOCKS).await?;
    let full = fs.empty_blocks().await.unwrap();

    let root = crate::ROOT_DIR_ID;
    let a = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::Directory,
            "a",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    let b = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::Directory,
            "b",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();

    // All names share the prefix "movehash" (8 bytes): one bucket per directory
    // in debug builds.
    let a1 = fs
        .create_entry(
            Role::System,
            a,
            EntryKind::File,
            "movehash_a1",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    let _a2 = fs
        .create_entry(
            Role::System,
            a,
            EntryKind::File,
            "movehash_a2",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    let a3 = fs
        .create_entry(
            Role::System,
            a,
            EntryKind::File,
            "movehash_a3",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    fs.create_entry(
        Role::System,
        b,
        EntryKind::File,
        "movehash_b1",
        RolePermissions::all(AccessPermissions::Rwx),
    )
    .await
    .unwrap();

    // Move the MIDDLE of A's list (a2) into B's bucket (collides with b1 there).
    // A: a1 -> a2 -> a3  =>  a1 -> a3 ; B: b1  =>  b1 -> b2.
    fs.move_entry(Role::System, _a2, b, "movehash_b2")
        .await
        .unwrap();
    assert!(
        fs.stat(Role::System, a, "movehash_a2")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        fs.stat(Role::System, b, "movehash_b2")
            .await
            .unwrap()
            .is_some()
    );
    for name in ["movehash_a1", "movehash_a3"] {
        assert!(
            fs.stat(Role::System, a, name).await.unwrap().is_some(),
            "{name} lost"
        );
    }
    assert!(
        fs.stat(Role::System, b, "movehash_b1")
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(collect_dir_names(&mut fs, a).await.len(), 2);
    assert_eq!(collect_dir_names(&mut fs, b).await.len(), 2);

    // Move the HEAD of A's list (a1) into B (promotes a3 to A's head).
    fs.move_entry(Role::System, a1, b, "movehash_b3")
        .await
        .unwrap();
    assert!(
        fs.stat(Role::System, a, "movehash_a1")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        fs.stat(Role::System, a, "movehash_a3")
            .await
            .unwrap()
            .is_some()
    );
    for name in ["movehash_b1", "movehash_b2", "movehash_b3"] {
        assert!(
            fs.stat(Role::System, b, name).await.unwrap().is_some(),
            "{name} lost"
        );
    }
    assert_eq!(collect_dir_names(&mut fs, a).await.len(), 1);
    assert_eq!(collect_dir_names(&mut fs, b).await.len(), 3);

    // Rename the now-sole entry in A to another colliding name (sole-entry
    // unlink + sole-entry relink).
    fs.move_entry(Role::System, a3, a, "movehash_a9")
        .await
        .unwrap();
    assert!(
        fs.stat(Role::System, a, "movehash_a3")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        fs.stat(Role::System, a, "movehash_a9")
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(collect_dir_names(&mut fs, a).await.len(), 1);

    // Tear down and confirm accounting.
    for (parent, name) in [
        (a, "movehash_a9"),
        (b, "movehash_b1"),
        (b, "movehash_b2"),
        (b, "movehash_b3"),
    ] {
        let (id, _) = fs.stat(Role::System, parent, name).await.unwrap().unwrap();
        fs.delete_entry(Role::System, id).await.unwrap();
    }
    fs.delete_entry(Role::System, a).await.unwrap();
    fs.delete_entry(Role::System, b).await.unwrap();
    assert_eq!(fs.empty_blocks().await.unwrap(), full);

    println!("hash_collision_move_test PASS");
    Ok(())
}

async fn readdir_large_dir_test() -> Result<()> {
    const NUM_BLOCKS: u64 = 1024;
    let mut fs = create_fs("motor_fs_readdir_large_dir_test", NUM_BLOCKS).await?;
    let full = fs.empty_blocks().await.unwrap();

    let root = crate::ROOT_DIR_ID;
    let dir = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::Directory,
            "big",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();

    // Enough distinct-hash names to split the directory's B+ tree root into
    // multiple levels (the root's order is 226), so iterating must step between
    // leaves through internal nodes -- exercising `Node::next_child`'s non-leaf
    // path. Eight-character names are distinct hashes in debug builds.
    const N: usize = 300;
    let mut expected = std::collections::HashSet::new();
    for i in 0..N {
        let name = format!("{i:08}");
        fs.create_entry(
            Role::System,
            dir,
            EntryKind::File,
            &name,
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
        assert!(expected.insert(name));
    }
    // A few colliding names too, so iteration also steps from a multi-entry hash
    // bucket to the next key across the tree.
    for name in ["zzzzzzzzA", "zzzzzzzzB", "zzzzzzzzC"] {
        fs.create_entry(
            Role::System,
            dir,
            EntryKind::File,
            name,
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
        assert!(expected.insert(name.to_string()));
    }

    // Iterating the directory must return every entry exactly once.
    let listed = collect_dir_names(&mut fs, dir).await;
    assert_eq!(listed.len(), expected.len(), "duplicate or missing entries");
    let listed_set: std::collections::HashSet<String> = listed.into_iter().collect();
    assert_eq!(listed_set, expected);

    // Each is reachable individually too.
    for name in &expected {
        assert!(
            fs.stat(Role::System, dir, name).await.unwrap().is_some(),
            "{name} missing"
        );
    }

    // Tear down (collapsing the tree back) and confirm exact accounting.
    for name in &expected {
        let (id, _) = fs.stat(Role::System, dir, name).await.unwrap().unwrap();
        fs.delete_entry(Role::System, id).await.unwrap();
    }
    assert_eq!(collect_dir_names(&mut fs, dir).await.len(), 0);
    fs.delete_entry(Role::System, dir).await.unwrap();
    assert_eq!(fs.empty_blocks().await.unwrap(), full);

    println!("readdir_large_dir_test PASS");
    Ok(())
}

/// Create a ~9MB file on a 16MB partition. Should easily fit.
async fn midsize_file_test() -> Result<()> {
    const NUM_BLOCKS: u64 = 1024 * 1024 * 16 / 4096;

    let mut fs = create_fs("motor_fs_midsize_file_test", NUM_BLOCKS).await?;
    assert_eq!(
        NUM_BLOCKS - RESERVED_BLOCKS as u64,
        fs.empty_blocks().await.unwrap()
    );

    let root = crate::ROOT_DIR_ID;
    let parent_id = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::Directory,
            "parent dir",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();

    let mut bytes = vec![0_u8; 1024 * 1024 * 11 + 1001];
    for byte in &mut bytes {
        *byte = std::random::random(..);
    }

    let file_id = fs
        .create_entry(
            Role::System,
            parent_id,
            EntryKind::File,
            "foo",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();

    // Write.
    let mut file_offset = 0;
    while file_offset < bytes.len() {
        let len = 4096.min(bytes.len() - file_offset);
        let buf = &bytes.as_slice()[file_offset..(file_offset + len)];

        let written = fs
            .write(Role::System, file_id, file_offset as u64, buf)
            .await
            .unwrap();
        assert_eq!(written, len);
        file_offset += written;
    }

    // Read.
    let mut bytes_back = vec![0; bytes.len()];

    let mut offset = 0;

    while offset < bytes.len() {
        let len = 4096.min(bytes.len() - offset);
        let buf = &mut bytes_back.as_mut_slice()[offset..(offset + len)];

        let read = fs
            .read(Role::System, file_id, offset as u64, buf)
            .await
            .unwrap();
        assert_eq!(read, len);

        offset += read;
    }

    // Clear: test free block accounting.
    fs.delete_entry(Role::System, file_id).await.unwrap();
    assert!(
        fs.read(
            Role::System,
            file_id,
            4096,
            &mut bytes.as_mut_slice()[..4096]
        )
        .await
        .is_err()
    );
    assert!(
        fs.write(Role::System, file_id, 4096, &bytes.as_slice()[..4096])
            .await
            .is_err()
    );
    fs.delete_entry(Role::System, parent_id).await.unwrap();
    assert_eq!(
        NUM_BLOCKS - RESERVED_BLOCKS as u64,
        fs.empty_blocks().await.unwrap()
    );

    // Recreate a large file: this tests reallocating blocks from a deleted file.
    let file_id = fs
        .create_entry(
            Role::System,
            crate::ROOT_DIR_ID,
            EntryKind::File,
            "bar",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();

    // Write.
    let mut file_offset = 0;
    while file_offset < bytes.len() {
        let len = 4096.min(bytes.len() - file_offset);
        let buf = &bytes.as_slice()[file_offset..(file_offset + len)];

        let written = fs
            .write(Role::System, file_id, file_offset as u64, buf)
            .await
            .unwrap();
        assert_eq!(written, len);
        file_offset += written;
    }

    fs.delete_entry(Role::System, file_id).await.unwrap();
    assert_eq!(
        NUM_BLOCKS - RESERVED_BLOCKS as u64,
        fs.empty_blocks().await.unwrap()
    );

    println!("midsize_file_test PASS");
    Ok(())
}

/// Exercises the sequential-lookup cursor (`data_block_at_key_cached`):
/// sequential reads of a multi-leaf file (the root node holds ~226 keys, so
/// a >1MB file has non-root leaves), sparse-hole reads answered by a cursor
/// probe, and reads after mutations (which must invalidate the cursor).
async fn lookup_cursor_test() -> Result<()> {
    const NUM_BLOCKS: u64 = 1024 * 1024 * 16 / 4096;
    // Spans several tree leaves; deliberately not block-aligned.
    const FILE_SIZE: usize = 1024 * 1024 * 3 + 1001;
    const BLOCK: usize = 4096;

    async fn verify(fs: &MotorFs, file_id: EntryId, expected: &[u8]) {
        let mut back = vec![0_u8; expected.len()];
        let mut offset = 0;
        while offset < expected.len() {
            let len = BLOCK.min(expected.len() - offset);
            let read = fs
                .read(
                    Role::System,
                    file_id,
                    offset as u64,
                    &mut back[offset..(offset + len)],
                )
                .await
                .unwrap();
            assert_eq!(read, len);
            offset += len;
        }
        assert_eq!(back, expected);
    }

    let mut fs = create_fs("motor_fs_lookup_cursor_test", NUM_BLOCKS).await?;
    let root = crate::ROOT_DIR_ID;
    let file_id = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::File,
            "cursor",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();

    let mut bytes = vec![0_u8; FILE_SIZE];
    for byte in &mut bytes {
        *byte = std::random::random(..);
    }

    // Write the file sparsely: skip every 8th block. Holes must read as
    // zeroes, including via the cursor's leaf probe (`LeafProbe::Hole`).
    let mut offset = 0;
    while offset < bytes.len() {
        let len = BLOCK.min(bytes.len() - offset);
        if (offset / BLOCK) % 8 == 7 {
            for byte in &mut bytes[offset..(offset + len)] {
                *byte = 0;
            }
        } else {
            let written = fs
                .write(
                    Role::System,
                    file_id,
                    offset as u64,
                    &bytes[offset..(offset + len)],
                )
                .await
                .unwrap();
            assert_eq!(written, len);
        }
        offset += len;
    }
    // The file size is where the last write ended; sizes must match for
    // the verification below (the last block, key % 8 == 7, is a hole iff
    // FILE_SIZE makes it so - resize to be explicit).
    fs.resize(Role::System, file_id, FILE_SIZE as u64)
        .await
        .unwrap();

    // Two sequential passes: the first populates the cursor, the second runs
    // fully cursor-hot.
    verify(&fs, file_id, &bytes).await;
    verify(&fs, file_id, &bytes).await;

    // Mutate: overwrite a block in the first leaf, fill a former hole (a key
    // *insert* — changes tree structure), and overwrite one far away. A stale
    // cursor would keep reporting the filled hole as absent (zeroes).
    for &key in &[3_usize, 7, 700] {
        let offset = key * BLOCK;
        for byte in &mut bytes[offset..(offset + BLOCK)] {
            *byte = std::random::random(..);
        }
        let written = fs
            .write(
                Role::System,
                file_id,
                offset as u64,
                &bytes[offset..(offset + BLOCK)],
            )
            .await
            .unwrap();
        assert_eq!(written, BLOCK);
    }
    verify(&fs, file_id, &bytes).await;

    // Truncate to half (rebalances/chops the tree), then verify the
    // remainder and that reads past EOF return nothing.
    const HALF: usize = FILE_SIZE / 2;
    fs.resize(Role::System, file_id, HALF as u64).await.unwrap();
    verify(&fs, file_id, &bytes[..HALF]).await;
    let mut one = [0_u8; 1];
    assert_eq!(
        0,
        fs.read(Role::System, file_id, HALF as u64, &mut one)
            .await
            .unwrap()
    );

    fs.delete_entry(Role::System, file_id).await.unwrap();

    println!("lookup_cursor_test PASS");
    Ok(())
}

async fn assert_empty(fs: &mut MotorFs) {
    let root = crate::ROOT_DIR_ID;
    assert_eq!(0, fs.metadata(Role::System, root).await.unwrap().size);
    let num_blocks = fs.num_blocks();
    assert_eq!(
        num_blocks - RESERVED_BLOCKS as u64,
        fs.empty_blocks().await.unwrap()
    );
}

async fn delete_reopen_test() -> Result<()> {
    const NUM_BLOCKS: u64 = 1024 * 1024 * 16 / 4096;
    const FS_TAG: &str = "motor_fs_delete_reopen_test";
    let mut fs = create_fs(FS_TAG, NUM_BLOCKS).await?;

    let root = crate::ROOT_DIR_ID;

    assert_eq!(NUM_BLOCKS, fs.num_blocks());
    assert_empty(&mut fs).await;

    let foo_id = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::File,
            "foo",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    fs.write(Role::System, foo_id, 0, b"foobar").await.unwrap();
    assert_eq!(
        fs.stat(Role::System, root, "foo").await.unwrap().unwrap(),
        (foo_id, EntryKind::File)
    );

    let bar_id = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::File,
            "bar",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    fs.write(Role::System, bar_id, 0, b"foobarbaz")
        .await
        .unwrap();
    assert_eq!(
        fs.stat(Role::System, root, "bar").await.unwrap().unwrap(),
        (bar_id, EntryKind::File)
    );

    fs.flush().await?;

    let mut fs = open_fs(FS_TAG).await?;
    assert_eq!(
        fs.stat(Role::System, root, "foo").await.unwrap().unwrap(),
        (foo_id, EntryKind::File)
    );
    assert_eq!(
        fs.stat(Role::System, root, "bar").await.unwrap().unwrap(),
        (bar_id, EntryKind::File)
    );

    fs.delete_entry(Role::System, foo_id).await.unwrap();

    let baz_id = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::File,
            "baz",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    fs.write(Role::System, baz_id, 0, b"baz").await.unwrap();
    assert_eq!(
        fs.stat(Role::System, root, "baz").await.unwrap().unwrap(),
        (baz_id, EntryKind::File)
    );

    fs.delete_entry(Role::System, bar_id).await.unwrap();
    assert!(fs.stat(Role::System, root, "foo").await.unwrap().is_none());
    assert!(fs.stat(Role::System, root, "bar").await.unwrap().is_none());

    fs.flush().await?;

    let mut fs = open_fs(FS_TAG).await?;
    assert!(fs.stat(Role::System, root, "foo").await.unwrap().is_none());
    assert!(fs.stat(Role::System, root, "bar").await.unwrap().is_none());
    fs.delete_entry(Role::System, baz_id).await.unwrap();
    assert!(fs.delete_entry(Role::System, baz_id).await.is_err());
    fs.flush().await?;

    assert_empty(&mut fs).await;

    println!("delete_reopen_test PASS");
    Ok(())
}

async fn no_lost_commits_test() -> Result<()> {
    const NUM_BLOCKS: u64 = 1024 * 1024 * 4 / 4096;
    const FS_TAG: &str = "motor_fs_no_lost_commits_test";
    let mut fs = create_fs(FS_TAG, NUM_BLOCKS).await?;

    let root = crate::ROOT_DIR_ID;
    let foo_id = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::File,
            "foo",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();

    // Wait for flush timeout.
    tokio::time::sleep(std::time::Duration::from_millis(
        crate::fs::MAX_FLUSH_DELAY_MS + 10,
    ))
    .await;

    // Note: no explicit flushing.
    core::mem::drop(fs);

    let fs = open_fs(FS_TAG).await?;
    assert_eq!(
        fs.stat(Role::System, root, "foo").await.unwrap().unwrap(),
        (foo_id, EntryKind::File)
    );

    println!("no_lost_commits_test PASS");
    Ok(())
}

async fn txn_log_replay_test() -> Result<()> {
    const NUM_BLOCKS: u64 = 1024 * 1024 * 4 / 4096;
    const FS_TAG: &str = "motor_fs_txn_log_replay_test";

    let mut replay_cnt = 0;
    for _ in 0..100 {
        let mut fs = create_fs(FS_TAG, NUM_BLOCKS).await?;
        fs.set_error_pct(0).await;

        let foo_id = fs
            .create_entry(
                Role::System,
                crate::ROOT_DIR_ID,
                EntryKind::File,
                "foo",
                RolePermissions::all(AccessPermissions::Rwx),
            )
            .await
            .unwrap();

        let bar_id = fs
            .create_entry(
                Role::System,
                crate::ROOT_DIR_ID,
                EntryKind::File,
                "bar",
                RolePermissions::all(AccessPermissions::Rwx),
            )
            .await
            .unwrap();

        fs.set_error_pct(20).await;

        // Wait for flush timeout.
        tokio::time::sleep(std::time::Duration::from_millis(
            crate::fs::MAX_FLUSH_DELAY_MS + 10,
        ))
        .await;

        // Note: no explicit flushing.
        core::mem::drop(fs);

        let mut fs = open_fs(FS_TAG).await?;
        if let Some(maybe_stat) = fs
            .stat(Role::System, crate::ROOT_DIR_ID, "foo")
            .await
            .unwrap()
        {
            assert_eq!(maybe_stat, (foo_id, EntryKind::File));
            fs.delete_entry(Role::System, foo_id).await.unwrap();
        }
        if let Some(maybe_stat) = fs
            .stat(Role::System, crate::ROOT_DIR_ID, "bar")
            .await
            .unwrap()
        {
            assert_eq!(maybe_stat, (bar_id, EntryKind::File));
            fs.delete_entry(Role::System, bar_id).await.unwrap();
        }

        if fs.replayed_txn_log_on_open() {
            replay_cnt += 1;
            if replay_cnt >= 3 {
                break;
            }
        }
    }
    if replay_cnt >= 3 {
        println!("txn_log_replay_test PASS");
        Ok(())
    } else {
        Err(std::io::Error::from(ErrorKind::InvalidData))
    }
}

#[test]
fn test_hash_debug() {
    #[cfg(debug_assertions)]
    {
        assert_eq!(
            crate::DirEntryBlock::hash_debug("012345678"),
            crate::DirEntryBlock::hash_debug("0123456789")
        );
    }
}

async fn random_file_test() -> Result<()> {
    use rand::Rng;
    let mut rng = rand::rng();

    const PARTITION_SZ: u64 = 1024 * 1024 * 8;
    const NUM_BLOCKS: u64 = PARTITION_SZ / 4096;

    // B+ tree overhead should be less than one block per 100.
    const FILE_SZ: u64 = PARTITION_SZ - (RESERVED_BLOCKS as u64 + NUM_BLOCKS / 100 + 1) * 4096;

    let mut fs = create_fs("motor_fs_random_file_test", NUM_BLOCKS).await?;
    assert_eq!(
        NUM_BLOCKS - RESERVED_BLOCKS as u64,
        fs.empty_blocks().await.unwrap()
    );

    let file_id = fs
        .create_entry(
            Role::System,
            crate::ROOT_DIR_ID,
            EntryKind::File,
            "foo",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();

    let mut bytes = std::collections::HashMap::new();

    let mut blocks = Vec::with_capacity(FILE_SZ as usize / 4096);
    for idx in 0..(FILE_SZ / 4096) {
        blocks.push(idx as usize);
    }

    // Fill the file up to FILE_SZ at random offsets: this tests btree insertion.
    while !blocks.is_empty() {
        let block_idx = rng.random_range(0..blocks.len());
        let block_no = blocks.remove(block_idx);

        let mut block = Box::new(moto_sdk::async_fs::Block::new_zeroed());
        rng.fill_bytes(block.as_bytes_mut());

        fs.write(
            Role::System,
            file_id,
            (block_no * 4096) as u64,
            block.as_bytes(),
        )
        .await
        .unwrap();

        bytes.insert(block_no, block);
    }

    assert_eq!(FILE_SZ, fs.metadata(Role::System, file_id).await?.size);

    // Fill the remainder.
    loop {
        let block_no = bytes.len();
        let mut block = Box::new(moto_sdk::async_fs::Block::new_zeroed());
        rng.fill_bytes(block.as_bytes_mut());

        match fs
            .write(
                Role::System,
                file_id,
                (block_no * 4096) as u64,
                block.as_bytes(),
            )
            .await
        {
            Ok(_) => {}
            Err(err) => {
                assert_eq!(err.kind(), ErrorKind::StorageFull);
                break;
            }
        }

        bytes.insert(block_no, block);
    }

    // "Essentially full", not "exactly full": the write that draws
    // StorageFull needs its data block plus whatever btree blocks its
    // split path wants, so a refusal can strand a few free blocks; how
    // many depends on the random insertion order (seen: 1, once in ~9
    // full-suite runs, 2026-08-10). A space LEAK shows fewer empty
    // blocks, never more, so the loosened bound conceals no leak. The
    // sequential-fill siblings of this assert keep their strict form --
    // their btree shape is deterministic.
    let empty_blocks = fs.empty_blocks().await.unwrap();
    assert!(
        empty_blocks < 4,
        "too much headroom at StorageFull: {empty_blocks}"
    );
    let file_sz = fs.metadata(Role::System, file_id).await?.size;
    log::debug!("file size: {file_sz}; blocks: {}", file_sz / 4096);
    assert_eq!((file_sz / 4096) as usize, bytes.len());

    // Check the data.
    let mut file_bytes = moto_sdk::async_fs::Block::new_zeroed();
    for idx in 0..bytes.len() {
        fs.read(
            Role::System,
            file_id,
            (idx * 4096) as u64,
            file_bytes.as_bytes_mut(),
        )
        .await
        .unwrap();

        let block = bytes.get(&idx).unwrap();
        assert!(file_bytes.as_bytes() == block.as_bytes());
    }

    // Remove blocks at random offsets: this tests btree deletion.
    let mut blocks = (0..bytes.len()).collect::<Vec<_>>();
    while !blocks.is_empty() {
        let block_idx = rng.random_range(0..blocks.len());
        let block_no = blocks.remove(block_idx);

        fs.test_remove_block_at_offset(file_id, (block_no * 4096) as u64)
            .await
            .unwrap();
    }

    assert_eq!(file_sz, fs.metadata(Role::System, file_id).await?.size);
    assert_eq!(
        NUM_BLOCKS - RESERVED_BLOCKS as u64 - 1, // The entry block is still there.
        fs.empty_blocks().await.unwrap()
    );

    println!("random_file_test PASS");
    Ok(())
}

async fn copy_file_test() -> Result<()> {
    const NUM_BLOCKS: u64 = 1024 * 1024 * 16 / 4096;

    let mut fs = create_fs("motor_fs_copy_file_test", NUM_BLOCKS).await?;

    let root = crate::ROOT_DIR_ID;

    // Source data spanning several blocks plus a partial tail.
    let src_bytes: Vec<u8> = (0..(4096 * 3 + 777)).map(|idx| (idx % 251) as u8).collect();

    let src = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::File,
            "src",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();

    // Write the source file, respecting block boundaries.
    let mut off = 0;
    while off < src_bytes.len() {
        let len = 4096.min(src_bytes.len() - off);
        let written = fs
            .write(Role::System, src, off as u64, &src_bytes[off..off + len])
            .await
            .unwrap();
        assert_eq!(written, len);
        off += written;
    }

    // Helper to read back a whole file into a Vec.
    async fn read_all(fs: &mut MotorFs, file_id: EntryId, size: usize) -> Vec<u8> {
        let mut out = vec![0_u8; size];
        let mut off = 0;
        while off < size {
            let len = 4096.min(size - off);
            let read = fs
                .read(Role::System, file_id, off as u64, &mut out[off..off + len])
                .await
                .unwrap();
            assert_eq!(read, len);
            off += read;
        }
        out
    }

    // 1. Full-file copy into a fresh, aligned destination.
    let dst = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::File,
            "dst",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    let copied = fs
        .copy_file_range(Role::System, src, 0, dst, 0, src_bytes.len() as u64)
        .await
        .unwrap();
    assert_eq!(copied, src_bytes.len() as u64);
    assert_eq!(
        src_bytes.len() as u64,
        fs.metadata(Role::System, dst).await?.size
    );
    assert_eq!(src_bytes, read_all(&mut fs, dst, src_bytes.len()).await);

    // 2. Copy a sub-range with unaligned source and dest offsets, crossing
    //    block boundaries on both sides.
    let from_offset = 100;
    let to_offset = 5000; // Into the second block of the dest.
    let range = 4096 * 2 + 33;
    let dst2 = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::File,
            "dst2",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    let copied = fs
        .copy_file_range(
            Role::System,
            src,
            from_offset as u64,
            dst2,
            to_offset as u64,
            range as u64,
        )
        .await
        .unwrap();
    assert_eq!(copied, range as u64);

    let dst2_back = read_all(&mut fs, dst2, to_offset + range).await;
    // The skipped prefix in the dest is a hole, i.e. zeroes.
    assert!(dst2_back[..to_offset].iter().all(|b| *b == 0));
    assert_eq!(
        &src_bytes[from_offset..from_offset + range],
        &dst2_back[to_offset..to_offset + range]
    );

    // 3. Request more bytes than the source has: only the available bytes
    //    are copied, and the returned count reflects that.
    let dst3 = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::File,
            "dst3",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    let from_offset = src_bytes.len() - 500;
    let copied = fs
        .copy_file_range(Role::System, src, from_offset as u64, dst3, 0, 100_000)
        .await
        .unwrap();
    assert_eq!(copied, 500);
    assert_eq!(
        &src_bytes[from_offset..],
        read_all(&mut fs, dst3, 500).await.as_slice()
    );

    // 4. Copying from an offset at or past the source EOF copies nothing.
    let dst4 = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::File,
            "dst4",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    let copied = fs
        .copy_file_range(Role::System, src, src_bytes.len() as u64, dst4, 0, 4096)
        .await
        .unwrap();
    assert_eq!(copied, 0);
    assert_eq!(0, fs.metadata(Role::System, dst4).await?.size);

    // Clean up.
    fs.delete_entry(Role::System, src).await.unwrap();
    fs.delete_entry(Role::System, dst).await.unwrap();
    fs.delete_entry(Role::System, dst2).await.unwrap();
    fs.delete_entry(Role::System, dst3).await.unwrap();
    fs.delete_entry(Role::System, dst4).await.unwrap();
    assert_eq!(
        NUM_BLOCKS - RESERVED_BLOCKS as u64,
        fs.empty_blocks().await.unwrap()
    );

    println!("copy_file_test PASS");
    Ok(())
}

// Position-dependent byte pattern, used to validate resize truncation.
pub(crate) fn resize_pat(block_idx: u64, off: usize) -> u8 {
    block_idx
        .wrapping_mul(131)
        .wrapping_add((off as u64).wrapping_mul(7))
        .wrapping_add(off as u64) as u8
}

pub(crate) async fn resize_write_blocks(fs: &mut MotorFs, file: EntryId, count: u64) {
    let mut buf = vec![0u8; 4096];
    for b in 0..count {
        for (i, byte) in buf.iter_mut().enumerate() {
            *byte = resize_pat(b, i);
        }
        assert_eq!(
            4096,
            fs.write(Role::System, file, b * 4096, &buf).await.unwrap()
        );
    }
}

/// Reads the first `size` bytes of `file`, block by block, and checks them
/// against [`resize_pat`].
pub(crate) async fn resize_verify(fs: &mut MotorFs, file: EntryId, size: u64) {
    assert_eq!(size, fs.metadata(Role::System, file).await.unwrap().size);
    let mut buf = vec![0u8; 4096];
    let mut off = 0u64;
    while off < size {
        let block_idx = off / 4096;
        let len = 4096.min((size - off) as usize);
        assert_eq!(
            len,
            fs.read(Role::System, file, off, &mut buf[..len])
                .await
                .unwrap()
        );
        for (i, &byte) in buf[..len].iter().enumerate() {
            assert_eq!(
                byte,
                resize_pat(block_idx, i),
                "content mismatch at block {block_idx} byte {i} (size {size})"
            );
        }
        off += len as u64;
    }
}

/// Writes `size` (< one block) bytes into block 0 of `file`, matching
/// [`resize_pat`] for block 0, so [`resize_verify`] can check it.
async fn resize_write_partial(fs: &mut MotorFs, file: EntryId, size: u64) {
    assert!(size <= 4096);
    if size == 0 {
        return;
    }
    let buf: Vec<u8> = (0..size as usize).map(|i| resize_pat(0, i)).collect();
    assert_eq!(
        size as usize,
        fs.write(Role::System, file, 0, &buf).await.unwrap()
    );
}

/// Exercises inline small-file storage and every transition across the cutoff:
/// inline read/write, inline<->tree on write and on resize, and (carefully)
/// tree->inline truncation, with exact free-block accounting throughout.
async fn inline_data_test() -> Result<()> {
    const NUM_BLOCKS: u64 = 256;
    let cap = crate::INLINE_CAPACITY; // 3640
    let mut fs = create_fs("motor_fs_inline_data_test", NUM_BLOCKS).await?;
    let full = fs.empty_blocks().await.unwrap();
    let root = crate::ROOT_DIR_ID;

    // --- Inline basics and the exact cutoff boundary. ---
    let file = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::File,
            "f",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    assert_eq!(full - 1, fs.empty_blocks().await.unwrap());

    // A file of exactly `cap` bytes is inline: no data block.
    resize_write_partial(&mut fs, file, cap).await;
    resize_verify(&mut fs, file, cap).await;
    assert_eq!(
        full - 1,
        fs.empty_blocks().await.unwrap(),
        "exactly cap bytes must stay inline"
    );

    // One more byte crosses the cutoff: the file migrates to a data block.
    let b = [resize_pat(0, cap as usize)];
    assert_eq!(1, fs.write(Role::System, file, cap, &b).await.unwrap());
    resize_verify(&mut fs, file, cap + 1).await;
    assert_eq!(
        full - 2,
        fs.empty_blocks().await.unwrap(),
        "cap+1 bytes must use a data block"
    );

    // Truncate back to cap: tree -> inline, the data block is freed.
    fs.resize(Role::System, file, cap).await.unwrap();
    resize_verify(&mut fs, file, cap).await;
    assert_eq!(full - 1, fs.empty_blocks().await.unwrap(), "back to inline");

    // Truncate to tiny, then to zero, then delete: accounting returns to full.
    fs.resize(Role::System, file, 7).await.unwrap();
    resize_verify(&mut fs, file, 7).await;
    fs.resize(Role::System, file, 0).await.unwrap();
    assert_eq!(0, fs.metadata(Role::System, file).await.unwrap().size);
    assert_eq!(
        0,
        fs.read(Role::System, file, 0, &mut [0u8; 4]).await.unwrap()
    );
    assert_eq!(full - 1, fs.empty_blocks().await.unwrap());
    fs.delete_entry(Role::System, file).await.unwrap();
    assert_eq!(full, fs.empty_blocks().await.unwrap());

    // --- tree -> inline from a genuinely multi-block file. ---
    let file = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::File,
            "big",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    resize_write_blocks(&mut fs, file, 5).await; // 5 full blocks => tree
    resize_verify(&mut fs, file, 5 * 4096).await;
    fs.resize(Role::System, file, 100).await.unwrap(); // tree -> inline; [0,100) survive
    resize_verify(&mut fs, file, 100).await;
    assert_eq!(
        full - 1,
        fs.empty_blocks().await.unwrap(),
        "tree->inline frees everything but the entry"
    );
    fs.delete_entry(Role::System, file).await.unwrap();
    assert_eq!(full, fs.empty_blocks().await.unwrap());

    // --- inline -> tree by growing (sparse), then tree -> inline back. ---
    let file = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::File,
            "g",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    resize_write_partial(&mut fs, file, 50).await; // inline
    assert_eq!(full - 1, fs.empty_blocks().await.unwrap());
    fs.resize(Role::System, file, 10 * 4096).await.unwrap(); // grow past cutoff: sparse tree
    assert_eq!(
        10 * 4096,
        fs.metadata(Role::System, file).await.unwrap().size
    );
    {
        let mut buf = vec![0xAAu8; 4096];
        assert_eq!(
            4096,
            fs.read(Role::System, file, 0, &mut buf).await.unwrap()
        );
        for (i, &byte) in buf.iter().enumerate() {
            let expected = if i < 50 { resize_pat(0, i) } else { 0 };
            assert_eq!(byte, expected, "byte {i}");
        }
        // A block deep in the hole reads as zeros.
        assert_eq!(
            4096,
            fs.read(Role::System, file, 8192, &mut buf).await.unwrap()
        );
        assert!(buf.iter().all(|&x| x == 0));
    }
    // Growing 50 inline bytes created exactly one data block (block 0).
    assert_eq!(full - 2, fs.empty_blocks().await.unwrap());
    fs.resize(Role::System, file, 50).await.unwrap(); // tree -> inline, [0,50) survive
    resize_verify(&mut fs, file, 50).await;
    assert_eq!(full - 1, fs.empty_blocks().await.unwrap());
    fs.delete_entry(Role::System, file).await.unwrap();
    assert_eq!(full, fs.empty_blocks().await.unwrap());

    // --- sparse hole: data only at a high offset, then truncate into the hole. ---
    let file = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::File,
            "s",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    {
        let buf: Vec<u8> = (0..100).map(|i| resize_pat(2, i)).collect();
        assert_eq!(
            100,
            fs.write(Role::System, file, 2 * 4096, &buf).await.unwrap()
        ); // block 2 => tree
    }
    assert_eq!(
        2 * 4096 + 100,
        fs.metadata(Role::System, file).await.unwrap().size
    );
    fs.resize(Role::System, file, 80).await.unwrap(); // truncate into the (block 0) hole
    {
        let mut buf = vec![0xFFu8; 80];
        assert_eq!(80, fs.read(Role::System, file, 0, &mut buf).await.unwrap());
        assert!(buf.iter().all(|&x| x == 0), "hole must read back as zero");
    }
    assert_eq!(full - 1, fs.empty_blocks().await.unwrap());
    fs.delete_entry(Role::System, file).await.unwrap();
    assert_eq!(full, fs.empty_blocks().await.unwrap());

    println!("inline_data_test PASS");
    Ok(())
}

/// Tree -> inline collapse when the surviving single block hangs off a thin tree
/// spine (left behind by truncating a multi-level tree without rebalancing), plus
/// truncating a large file straight to inline and to zero.
async fn inline_truncate_spine_test() -> Result<()> {
    const NUM_BLOCKS: u64 = 512;
    let cap = crate::INLINE_CAPACITY;
    let mut fs = create_fs("motor_fs_inline_truncate_spine_test", NUM_BLOCKS).await?;
    let full = fs.empty_blocks().await.unwrap();
    let root = crate::ROOT_DIR_ID;

    // 300 blocks => the tree has internal nodes (root order is 226).
    let file = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::File,
            "f",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    resize_write_blocks(&mut fs, file, 300).await;
    resize_verify(&mut fs, file, 300 * 4096).await;

    // Truncate to just above the cutoff but within one block: this keeps only
    // block 0 but leaves a thin tree spine above it (no rebalance on truncate).
    fs.resize(Role::System, file, cap + 1).await.unwrap();
    resize_verify(&mut fs, file, cap + 1).await;

    // Now collapse to inline: the collapse must free that whole spine plus the
    // data block, leaving just the entry.
    fs.resize(Role::System, file, 64).await.unwrap();
    resize_verify(&mut fs, file, 64).await;
    assert_eq!(
        full - 1,
        fs.empty_blocks().await.unwrap(),
        "spine fully freed"
    );
    fs.delete_entry(Role::System, file).await.unwrap();
    assert_eq!(full, fs.empty_blocks().await.unwrap());

    // Truncate a large multi-level file straight to a small inline size.
    let file = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::File,
            "f2",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    resize_write_blocks(&mut fs, file, 300).await;
    fs.resize(Role::System, file, 1234).await.unwrap(); // tree -> inline directly
    resize_verify(&mut fs, file, 1234).await;
    assert_eq!(full - 1, fs.empty_blocks().await.unwrap());

    // ...and straight to zero.
    fs.resize(Role::System, file, 0).await.unwrap();
    assert_eq!(0, fs.metadata(Role::System, file).await.unwrap().size);
    assert_eq!(full - 1, fs.empty_blocks().await.unwrap());
    fs.delete_entry(Role::System, file).await.unwrap();
    assert_eq!(full, fs.empty_blocks().await.unwrap());

    println!("inline_truncate_spine_test PASS");
    Ok(())
}

async fn resize_truncate_test() -> Result<()> {
    const NUM_BLOCKS: u64 = 1024 * 1024 * 8 / 4096; // 8 MB.
    const BS: u64 = 4096;
    let full = NUM_BLOCKS - RESERVED_BLOCKS as u64;

    let mut fs = create_fs("motor_fs_resize_truncate_test", NUM_BLOCKS).await?;
    assert_eq!(full, fs.empty_blocks().await.unwrap());

    let root = crate::ROOT_DIR_ID;
    let file = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::File,
            "big",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();

    // > 226 blocks forces a multi-level B+ tree, so truncation must walk it.
    const N0: u64 = 600;
    resize_write_blocks(&mut fs, file, N0).await;
    resize_verify(&mut fs, file, N0 * BS).await;

    // (1) Aligned multi-block truncation (resize case (c)).
    fs.resize(Role::System, file, 350 * BS).await.unwrap();
    resize_verify(&mut fs, file, 350 * BS).await;

    // (2) Unaligned multi-block truncation: the kept tail must be zeroed.
    let unaligned = 100 * BS + 1000;
    fs.resize(Role::System, file, unaligned).await.unwrap();
    resize_verify(&mut fs, file, unaligned).await;

    // Grow back over the dropped tail; it must read back as zeroes.
    fs.resize(Role::System, file, 101 * BS).await.unwrap();
    let mut buf = vec![0u8; 4096];
    assert_eq!(
        4096,
        fs.read(Role::System, file, 100 * BS, &mut buf)
            .await
            .unwrap()
    );
    for (i, &byte) in buf.iter().enumerate().take(1000) {
        assert_eq!(byte, resize_pat(100, i), "live tail byte {i}");
    }
    for (i, byte) in buf.iter().enumerate().take(4096).skip(1000) {
        assert_eq!(*byte, 0, "stale tail byte {i} was not zeroed");
    }

    // (3) Truncate the whole file away (still multi-block => case (c)).
    fs.resize(Role::System, file, 0).await.unwrap();
    assert_eq!(0, fs.metadata(Role::System, file).await?.size);
    // Everything but the entry block has been freed.
    assert_eq!(full - 1, fs.empty_blocks().await.unwrap());

    // (4) Re-grow and re-write: this drains the free list (allocating from the
    //     orphan files created during truncation), exercising their structure.
    resize_write_blocks(&mut fs, file, 200).await;
    resize_verify(&mut fs, file, 200 * BS).await;

    // (5) Fill the device, draining every orphan and forcing free-block accounting
    //     checks on empty-area allocations (a wrong count would panic there).
    let filler = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::File,
            "filler",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    let zero = vec![0u8; 4096];
    let mut k = 0u64;
    loop {
        match fs.write(Role::System, filler, k * BS, &zero).await {
            Ok(_) => k += 1,
            Err(err) => {
                assert_eq!(err.kind(), ErrorKind::StorageFull);
                break;
            }
        }
    }
    assert!(fs.empty_blocks().await.unwrap() < 1);

    // (6) Delete everything; every block must be reclaimed.
    fs.delete_entry(Role::System, file).await.unwrap();
    fs.delete_entry(Role::System, filler).await.unwrap();
    assert_eq!(full, fs.empty_blocks().await.unwrap());

    println!("resize_truncate_test PASS");
    Ok(())
}

async fn resize_truncate_random_test() -> Result<()> {
    const NUM_BLOCKS: u64 = 1024 * 1024 * 8 / 4096; // 8 MB.
    const BS: u64 = 4096;
    let full = NUM_BLOCKS - RESERVED_BLOCKS as u64;

    let mut fs = create_fs("motor_fs_resize_truncate_random_test", NUM_BLOCKS).await?;

    let root = crate::ROOT_DIR_ID;
    let file = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::File,
            "f",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();

    // A wider file: truncating to a size landing inside a full leaf chops off
    // more branches than the orphan root node can hold, exercising the orphan's
    // intermediate-node path.
    const N0: u64 = 1200;
    resize_write_blocks(&mut fs, file, N0).await;
    resize_verify(&mut fs, file, N0 * BS).await;

    // Truncate down through a sequence of decreasing sizes, mixing aligned and
    // unaligned cuts; the surviving prefix must stay intact after every step.
    for &(blocks, extra) in &[
        (900u64, 17u64),
        (640, 0),
        (250, 4095),
        (137, 1),
        (3, 100),
        (1, 0),
    ] {
        let new_size = blocks * BS + extra;
        fs.resize(Role::System, file, new_size).await.unwrap();
        resize_verify(&mut fs, file, new_size).await;
    }

    // Back to empty, then reuse the freed space.
    fs.resize(Role::System, file, 0).await.unwrap();
    assert_eq!(full - 1, fs.empty_blocks().await.unwrap());

    resize_write_blocks(&mut fs, file, 300).await;
    resize_verify(&mut fs, file, 300 * BS).await;

    fs.delete_entry(Role::System, file).await.unwrap();
    assert_eq!(full, fs.empty_blocks().await.unwrap());

    println!("resize_truncate_random_test PASS");
    Ok(())
}

async fn resize_truncate_wide_leaf_test() -> Result<()> {
    const NUM_BLOCKS: u64 = 1024 * 1024 * 8 / 4096; // 8 MB.
    const BS: u64 = 4096;
    let full = NUM_BLOCKS - RESERVED_BLOCKS as u64;

    let mut fs = create_fs("motor_fs_resize_truncate_wide_leaf_test", NUM_BLOCKS).await?;

    let root = crate::ROOT_DIR_ID;

    // Sequential appends grow the right-most leaf up to a full node before it
    // splits. By stopping while that leaf is near-full and truncating near its
    // start, a single leaf-level chop removes more branches than an orphan root
    // node can hold, forcing the orphan's intermediate-node path.
    for &build in &[367u64, 494, 621, 748] {
        let file = fs
            .create_entry(
                Role::System,
                root,
                EntryKind::File,
                "w",
                RolePermissions::all(AccessPermissions::Rwx),
            )
            .await
            .unwrap();
        resize_write_blocks(&mut fs, file, build).await;

        // first_stale_key lands a little past the start of the right-most leaf.
        let new_size = (build - 247) * BS;
        fs.resize(Role::System, file, new_size).await.unwrap();
        resize_verify(&mut fs, file, new_size).await;

        fs.resize(Role::System, file, 0).await.unwrap();
        assert_eq!(full - 1, fs.empty_blocks().await.unwrap());

        fs.delete_entry(Role::System, file).await.unwrap();
        assert_eq!(full, fs.empty_blocks().await.unwrap());
    }

    println!("resize_truncate_wide_leaf_test PASS");
    Ok(())
}

/// Interrupt after exactly `steps` committed levels, or let the resize finish.
/// Verify both the per-file count and the filesystem total after reopening.
pub(crate) async fn resize_and_reopen(
    tag: &str,
    mut fs: MotorFs,
    file: EntryId,
    target: u64,
    steps: Option<usize>,
    full: u64,
    expected_used: u64,
) -> Result<MotorFs> {
    crate::txn::TRUNCATE_MAX_STEPS.with(|c| c.set(steps.unwrap_or(usize::MAX)));
    let result = fs.resize(Role::System, file, target).await;
    crate::txn::TRUNCATE_MAX_STEPS.with(|c| c.set(usize::MAX));
    if steps.is_some() {
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::Interrupted);
    } else {
        result?;
    }
    fs.flush().await?;
    drop(fs);

    let fs = open_fs(tag).await?;
    assert_eq!(fs.empty_blocks().await?, full - expected_used);
    let entry = fs
        .block_cache()
        .get_block(crate::EntryIdInternal::from(file).block_no())
        .await?;
    assert_eq!(
        crate::DirEntryBlock::from_block(&entry.block()).blocks_in_use(),
        expected_used
    );
    Ok(fs)
}

/// An unaligned target distinguishes the final leaf commit from the exact EOF.
async fn resize_truncate_crash_regrow_test() -> Result<()> {
    const BS: u64 = 4096;
    const TAG: &str = "motor_fs_resize_truncate_crash_regrow_test";
    const TARGET: u64 = 200 * BS - 19;
    // 600 sequential writes produce leaves starting at 0, 114, 241 and 368.
    for (steps, recovered, used) in [
        (Some(0), 600 * BS, 605),
        (Some(1), 241 * BS, 244),
        (Some(2), 200 * BS, 203),
        (None, TARGET, 203),
    ] {
        let mut fs = create_fs(TAG, 2048).await?;
        let full = fs.empty_blocks().await?;
        let file = fs
            .create_entry(
                Role::System,
                crate::ROOT_DIR_ID,
                EntryKind::File,
                "f",
                RolePermissions::all(AccessPermissions::Rwx),
            )
            .await?;
        resize_write_blocks(&mut fs, file, 600).await;
        fs.flush().await?;
        let mut fs = resize_and_reopen(TAG, fs, file, TARGET, steps, full, used).await?;
        resize_verify(&mut fs, file, recovered).await;
        fs.resize(Role::System, file, 600 * BS).await?;
        let mut buf = [0xff; BS as usize];
        let mut off = recovered;
        while off < 600 * BS {
            let len = (BS - off % BS) as usize;
            assert_eq!(
                len,
                fs.read(Role::System, file, off, &mut buf[..len]).await?
            );
            assert!(
                buf[..len].iter().all(|&byte| byte == 0),
                "stale bytes at {off}, steps {steps:?}"
            );
            off += len as u64;
        }
        fs.delete_entry(Role::System, file).await?;
        assert_eq!(fs.empty_blocks().await?, full);
    }
    std::fs::remove_file(std::env::temp_dir().join(TAG))
}

/// The block accounting during a multi-block truncation must walk the *smaller*
/// of the surviving / chopped-off sides, deriving the other by subtraction from
/// the file's recorded block count. In particular truncate-to-zero must not walk
/// the chopped-off tree at all.
async fn resize_truncate_accounting_walk_test() -> Result<()> {
    const NUM_BLOCKS: u64 = 1024 * 1024 * 8 / 4096; // 8 MB.
    const BS: u64 = 4096;
    let full = NUM_BLOCKS - RESERVED_BLOCKS as u64;
    let root = crate::ROOT_DIR_ID;

    let mut fs = create_fs("motor_fs_resize_truncate_accounting_walk_test", NUM_BLOCKS).await?;
    let file = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::File,
            "f",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();

    // > 226 blocks => the tree has internal nodes, so the chopped-off forest holds
    // several tree nodes that a naive count would walk.
    const N0: u64 = 1200;
    resize_write_blocks(&mut fs, file, N0).await;

    // (1) Truncate to zero: the surviving side is empty, so the chopped count is
    //     the whole (known) subtree total -- nothing to walk.
    crate::bplus_tree::COUNT_SUBTREE_VISITS.with(|c| c.set(0));
    fs.resize(Role::System, file, 0).await.unwrap();
    let visits = crate::bplus_tree::COUNT_SUBTREE_VISITS.with(|c| c.get());
    assert_eq!(
        visits, 0,
        "truncate-to-zero visited {visits} tree nodes; expected 0"
    );
    // Accounting must still be exact: only the entry block remains in use.
    assert_eq!(full - 1, fs.empty_blocks().await.unwrap());

    // (2) Truncate-to-tiny: only the thin surviving spine is walked, never the
    //     large chopped-off remainder.
    resize_write_blocks(&mut fs, file, N0).await;
    resize_verify(&mut fs, file, N0 * BS).await;

    crate::bplus_tree::COUNT_SUBTREE_VISITS.with(|c| c.set(0));
    fs.resize(Role::System, file, BS).await.unwrap();
    let visits = crate::bplus_tree::COUNT_SUBTREE_VISITS.with(|c| c.get());
    // The surviving spine is at most one node per tree level (<= 4); walking the
    // chopped-off side would instead visit every leaf (and any middle nodes).
    assert!(
        visits <= 4,
        "truncate-to-tiny visited {visits} tree nodes; expected the spine only"
    );
    resize_verify(&mut fs, file, BS).await;

    // Accounting is still exact end-to-end: everything is reclaimed on delete.
    fs.delete_entry(Role::System, file).await.unwrap();
    assert_eq!(full, fs.empty_blocks().await.unwrap());

    println!("resize_truncate_accounting_walk_test PASS");
    Ok(())
}

/// A multi-block truncation must allocate nothing: its orphan container blocks
/// come from the blocks being truncated away. This is verified directly with the
/// `ALLOC_BLOCK_CALLS` counter, and the free-block accounting is checked before,
/// during and after -- including a truncation on a completely full device, which
/// can only succeed if it allocates nothing.
async fn resize_truncate_no_alloc_test() -> Result<()> {
    const NUM_BLOCKS: u64 = 1024 * 1024 * 8 / 4096; // 8 MB.
    const BS: u64 = 4096;
    const FS_TAG: &str = "motor_fs_resize_truncate_no_alloc_test";
    // > 226 blocks => a multi-level tree, so truncation chops subtree roots and
    // must source its orphan container from inside the chopped-off forest.
    const N0: u64 = 600;
    let full = NUM_BLOCKS - RESERVED_BLOCKS as u64;
    let root = crate::ROOT_DIR_ID;

    let mut fs = create_fs(FS_TAG, NUM_BLOCKS).await?;
    let file = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::File,
            "big",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    resize_write_blocks(&mut fs, file, N0).await;
    resize_verify(&mut fs, file, N0 * BS).await;

    let before = fs.empty_blocks().await.unwrap();

    // (1) A multi-block truncation allocates nothing, and only frees blocks.
    crate::layout::ALLOC_BLOCK_CALLS.with(|c| c.set(0));
    fs.resize(Role::System, file, 137 * BS).await.unwrap();
    assert_eq!(
        0,
        crate::layout::ALLOC_BLOCK_CALLS.with(|c| c.get()),
        "truncation allocated a block"
    );
    resize_verify(&mut fs, file, 137 * BS).await;
    let after = fs.empty_blocks().await.unwrap();
    assert!(
        after > before,
        "empty_blocks did not grow: {before} -> {after}"
    );

    // (2) Truncate the rest away (also allocation-free); only the entry remains.
    crate::layout::ALLOC_BLOCK_CALLS.with(|c| c.set(0));
    fs.resize(Role::System, file, 0).await.unwrap();
    assert_eq!(0, crate::layout::ALLOC_BLOCK_CALLS.with(|c| c.get()));
    assert_eq!(full - 1, fs.empty_blocks().await.unwrap());

    // (3) Re-grow to a multi-level tree and fill the device completely. A
    //     truncation on a full device must still succeed -- it allocates nothing
    //     -- which the previous allocate-based design could not do.
    resize_write_blocks(&mut fs, file, N0).await;
    let filler = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::File,
            "filler",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    let zero = vec![0u8; BS as usize];
    let mut k = 0u64;
    loop {
        match fs.write(Role::System, filler, k * BS, &zero).await {
            Ok(_) => k += 1,
            Err(err) => {
                assert_eq!(err.kind(), ErrorKind::StorageFull);
                break;
            }
        }
    }
    assert!(fs.empty_blocks().await.unwrap() < 1, "device is not full");

    crate::layout::ALLOC_BLOCK_CALLS.with(|c| c.set(0));
    fs.resize(Role::System, file, 100 * BS).await.unwrap(); // StorageFull if it allocated.
    assert_eq!(0, crate::layout::ALLOC_BLOCK_CALLS.with(|c| c.get()));
    resize_verify(&mut fs, file, 100 * BS).await;

    // (4) Everything is reclaimed on delete: the accounting is exact end-to-end.
    fs.delete_entry(Role::System, file).await.unwrap();
    fs.delete_entry(Role::System, filler).await.unwrap();
    assert_eq!(full, fs.empty_blocks().await.unwrap());

    println!("resize_truncate_no_alloc_test PASS");
    Ok(())
}

async fn write_speed_test() -> Result<()> {
    // use futures::StreamExt;
    use rand::Rng;

    let mut rng = rand::rng();

    const PARTITION_SZ: u64 = 1024 * 1024 * 256;
    const NUM_BLOCKS: u64 = PARTITION_SZ / 4096;

    // B+ tree overhead should be less than one block per 100.
    const FILE_BLOCKS: u64 = NUM_BLOCKS - (RESERVED_BLOCKS as u64 + NUM_BLOCKS / 100 + 1);

    let mut fs = create_fs("motor_fs_write_speed_test", NUM_BLOCKS).await?;

    let mut block = Box::new(moto_sdk::async_fs::Block::new_zeroed());
    rng.fill_bytes(block.as_bytes_mut());

    let file_id = fs
        .create_entry(
            Role::System,
            crate::ROOT_DIR_ID,
            EntryKind::File,
            "foo",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();

    let started = std::time::Instant::now();
    // let mut completion_queue = futures::stream::FuturesUnordered::new();

    for idx in 0..FILE_BLOCKS {
        // completion_queue.push(fs.write(Role::System, file_id, idx * 4096, block.as_bytes()));
        fs.write(Role::System, file_id, idx * 4096, block.as_bytes())
            .await
            .unwrap();
    }

    // while let Some(completion) = completion_queue.next().await {
    //     completion.unwrap();
    // }

    let elapsed = started.elapsed();

    // let file_sz = fs.metadata(Role::System, file_id).await?.size;
    // assert_eq!(file_sz, FILE_BLOCKS * 4096);
    let file_sz = FILE_BLOCKS * 4096;

    let write_speed_mbps = (file_sz as f64) / elapsed.as_secs_f64() / (1024.0 * 1024.0);
    println!("Write speed: {:.3} MB/s", write_speed_mbps);

    println!("write_speed_test PASS");
    Ok(())
}

async fn native_write_speed_test() -> Result<()> {
    use rand::Rng;

    let mut rng = rand::rng();

    const PARTITION_SZ: u64 = 1024 * 1024 * 256;
    const NUM_BLOCKS: u64 = PARTITION_SZ / 4096;

    const FILE_BLOCKS: u64 = NUM_BLOCKS - (RESERVED_BLOCKS as u64 + NUM_BLOCKS / 100 + 1);

    let mut block = Box::new(moto_sdk::async_fs::Block::new_zeroed());
    rng.fill_bytes(block.as_bytes_mut());

    let mut file = std::fs::File::create("/tmp/motor_fs_native_write_speed_test").unwrap();

    let started = std::time::Instant::now();
    for _idx in 0..FILE_BLOCKS {
        file.write_all(block.as_bytes()).unwrap();
    }

    file.flush().unwrap();
    let elapsed = started.elapsed();

    let file_sz = FILE_BLOCKS * 4096;

    let write_speed_mbps = (file_sz as f64) / elapsed.as_secs_f64() / (1024.0 * 1024.0);
    println!("Native write speed: {:.3} MB/s", write_speed_mbps);

    println!("native_write_speed_test PASS");
    Ok(())
}

async fn native_write_speed_async_test() -> Result<()> {
    use rand::Rng;
    use tokio::io::AsyncWriteExt;

    let mut rng = rand::rng();

    const PARTITION_SZ: u64 = 1024 * 1024 * 256;
    const NUM_BLOCKS: u64 = PARTITION_SZ / 4096;

    const FILE_BLOCKS: u64 = NUM_BLOCKS - (RESERVED_BLOCKS as u64 + NUM_BLOCKS / 100 + 1);

    let mut block = Box::new(moto_sdk::async_fs::Block::new_zeroed());
    rng.fill_bytes(block.as_bytes_mut());

    let mut file = tokio::fs::File::create("/tmp/motor_fs_native_write_speed_async_test")
        .await
        .unwrap();

    let started = std::time::Instant::now();

    for _idx in 0..FILE_BLOCKS {
        file.write_all(block.as_bytes()).await.unwrap();
    }

    file.flush().await.unwrap();

    let elapsed = started.elapsed();

    // let file_sz = fs.metadata(Role::System, file_id).await?.size;
    // assert_eq!(file_sz, FILE_BLOCKS * 4096);
    let file_sz = FILE_BLOCKS * 4096;

    let write_speed_mbps = (file_sz as f64) / elapsed.as_secs_f64() / (1024.0 * 1024.0);
    println!("Native async write speed: {:.3} MB/s", write_speed_mbps);

    println!("native_write_speed_async_test PASS");
    Ok(())
}

// ---------------------------------------------------------------------------
// Permissions (Phase 1 / Mode S). See PERMISSIONS_DESIGN.md.
// ---------------------------------------------------------------------------

#[test]
fn access_encoding_roundtrip() {
    // (§8.1) try_from round-trips 0..=4, rejects the rest; (§8.2) zero == Rwx.
    for (byte, acc) in [
        (0u8, AccessPermissions::Rwx),
        (1, AccessPermissions::Rx),
        (2, AccessPermissions::Rw),
        (3, AccessPermissions::R),
        (4, AccessPermissions::None),
    ] {
        assert_eq!(AccessPermissions::try_from(byte).unwrap(), acc);
        assert_eq!(acc as u8, byte);
    }
    for byte in 5u8..=255 {
        assert!(
            AccessPermissions::try_from(byte).is_err(),
            "byte {byte} should be invalid"
        );
    }
    assert_eq!(
        AccessPermissions::try_from(0).unwrap(),
        AccessPermissions::Rwx
    );
}

#[test]
fn access_triple_and_gate() {
    // (§8.3) triple() correctness + the "r gates w,x" invariant.
    assert_eq!(AccessPermissions::Rwx.triple(), (true, true, true));
    assert_eq!(AccessPermissions::Rx.triple(), (true, false, true));
    assert_eq!(AccessPermissions::Rw.triple(), (true, true, false));
    assert_eq!(AccessPermissions::R.triple(), (true, false, false));
    assert_eq!(AccessPermissions::None.triple(), (false, false, false));
    for a in [
        AccessPermissions::Rwx,
        AccessPermissions::Rx,
        AccessPermissions::Rw,
        AccessPermissions::R,
        AccessPermissions::None,
    ] {
        let (r, w, x) = a.triple();
        assert!(r || (!w && !x), "{a:?} grants w/x without r");
    }
}

#[test]
fn access_zeroed_metadata_is_rwx() {
    // (§8.2) A zeroed Metadata reads back as fully permissive for every role.
    let m = moto_sdk::async_fs::Metadata::zeroed();
    for role in [Role::None, Role::Interactive, Role::System] {
        assert_eq!(m.access(role).unwrap(), AccessPermissions::Rwx);
    }
}

#[test]
fn access_can_narrow_to_lattice() {
    // (§8.4) can_narrow_to over the lattice, incl. the Rx<->Rw incomparability.
    use AccessPermissions::{R, Rw, Rwx, Rx};
    for t in [Rwx, Rx, Rw, R, AccessPermissions::None] {
        assert!(Rwx.can_narrow_to(t)); // Rwx narrows to everything
        assert!(t.can_narrow_to(t)); // reflexive
    }
    assert!(!Rx.can_narrow_to(Rw)); // incomparable
    assert!(!Rw.can_narrow_to(Rx));
    assert!(Rx.can_narrow_to(R));
    assert!(Rx.can_narrow_to(AccessPermissions::None));
    assert!(!Rx.can_narrow_to(Rwx));
    assert!(R.can_narrow_to(AccessPermissions::None));
    assert!(!R.can_narrow_to(Rw));
    assert!(AccessPermissions::None.can_narrow_to(AccessPermissions::None));
    assert!(!AccessPermissions::None.can_narrow_to(R));
}

#[test]
fn access_meet_is_glb() {
    // (§8.5) meet() is a valid, commutative, idempotent greatest-lower-bound.
    use AccessPermissions::{R, Rw, Rwx, Rx};
    let all = [Rwx, Rx, Rw, R, AccessPermissions::None];
    for a in all {
        assert_eq!(a.meet(a), a);
        for b in all {
            let m = a.meet(b);
            assert_eq!(m, b.meet(a)); // commutative
            assert!(a.can_narrow_to(m) && b.can_narrow_to(m)); // lower bound
            assert_eq!(AccessPermissions::try_from(m as u8).unwrap(), m); // always valid
        }
    }
    assert_eq!(Rx.meet(Rw), R); // keep only the shared 'r'
    assert_eq!(Rwx.meet(Rw), Rw);
    assert_eq!(R.meet(AccessPermissions::None), AccessPermissions::None);
}

#[test]
fn perms_monotonic_check() {
    // (§8.6) accepts nested arrays, rejects inversions and incomparable pairs.
    use AccessPermissions::{R, Rw, Rwx, Rx};
    let idx = |n: AccessPermissions, i: AccessPermissions, s: AccessPermissions| {
        RolePermissions::new(s, i, n)
    };
    assert!(moto_sdk::async_fs::perms_monotonic(idx(R, Rw, Rwx)));
    assert!(moto_sdk::async_fs::perms_monotonic(idx(
        AccessPermissions::None,
        R,
        Rwx
    )));
    assert!(moto_sdk::async_fs::perms_monotonic(idx(Rwx, Rwx, Rwx)));
    assert!(!moto_sdk::async_fs::perms_monotonic(idx(Rwx, R, R))); // None wider than Interactive
    assert!(!moto_sdk::async_fs::perms_monotonic(idx(
        AccessPermissions::None,
        Rx,
        Rw
    ))); // Rx not ⊆ Rw
}

#[test]
fn may_set_matrix() {
    // (§8.7) exhaustive authority matrix and the two self-role exceptions.
    use AccessPermissions::{R, Rw, Rwx, Rx};
    use moto_sdk::async_fs::may_set;
    let roles = [Role::None, Role::Interactive, Role::System];
    for &c in &roles {
        for &t in &roles {
            let widen = may_set(c, t, R, Rwx);
            let narrow = may_set(c, t, Rwx, R);
            match (c as u8).cmp(&(t as u8)) {
                core::cmp::Ordering::Greater => assert!(widen && narrow, "{c:?}->{t:?}"),
                core::cmp::Ordering::Equal => assert!(!widen && narrow, "own {c:?}"),
                core::cmp::Ordering::Less => assert!(!widen && !narrow, "{c:?}->{t:?}"),
            }
        }
    }
    // Adding write remains forbidden for every self role, including System.
    assert!(!may_set(Role::System, Role::System, R, Rwx));
    assert!(may_set(Role::System, Role::System, Rwx, R));
    for role in roles {
        assert!(may_set(role, role, Rw, Rx), "own Rw -> Rx: {role:?}");
        assert!(may_set(role, role, Rx, Rwx), "own Rx -> Rwx: {role:?}");
        assert!(!may_set(role, role, Rw, Rwx), "own Rw -> Rwx: {role:?}");
        assert!(!may_set(role, role, Rx, Rw), "own Rx -> Rw: {role:?}");
    }
}

#[test]
fn permissions_storage() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(permissions_storage_test()).unwrap();
}

async fn permissions_storage_test() -> Result<()> {
    // (§8.8/8.9/8.14) create with default & restricted perms, reject
    // non-monotonic / over-privileged creation, and persist across reopen.
    const NUM_BLOCKS: u64 = 1024 * 1024 * 16 / 4096;
    const FS_TAG: &str = "motor_fs_permissions_storage_test";
    let mut fs = create_fs(FS_TAG, NUM_BLOCKS).await?;
    let root = crate::ROOT_DIR_ID;

    // Default perms => every role is Rwx.
    let f = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::File,
            "f",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    for role in [Role::None, Role::Interactive, Role::System] {
        assert_eq!(
            fs.metadata(Role::System, f).await?.access(role).unwrap(),
            AccessPermissions::Rwx
        );
    }

    // Restricted but monotonic: None=R ⊆ Interactive=Rw ⊆ System=Rwx.
    let p = RolePermissions::new(
        AccessPermissions::Rwx,
        AccessPermissions::Rw,
        AccessPermissions::R,
    );
    let g = fs
        .create_entry(Role::System, root, EntryKind::File, "g", p)
        .await
        .unwrap();
    assert_eq!(
        fs.metadata(Role::System, g)
            .await?
            .access(Role::None)
            .unwrap(),
        AccessPermissions::R
    );
    assert_eq!(
        fs.metadata(Role::System, g)
            .await?
            .access(Role::Interactive)
            .unwrap(),
        AccessPermissions::Rw
    );
    assert_eq!(
        fs.metadata(Role::System, g)
            .await?
            .access(Role::System)
            .unwrap(),
        AccessPermissions::Rwx
    );

    // A lower-privileged caller may create with the default perms (the higher
    // roles stay Rwx) and may restrict its own/lower roles monotonically.
    let i = fs
        .create_entry(
            Role::Interactive,
            root,
            EntryKind::File,
            "i",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    assert_eq!(
        fs.metadata(Role::System, i)
            .await?
            .access(Role::System)
            .unwrap(),
        AccessPermissions::Rwx
    );
    let ip = RolePermissions::new(
        AccessPermissions::Rwx,
        AccessPermissions::Rw,
        AccessPermissions::R,
    );
    fs.create_entry(Role::Interactive, root, EntryKind::File, "i2", ip)
        .await
        .unwrap();

    // Non-monotonic creation is rejected.
    // None(Rwx) is wider than Interactive(R).
    let bad = RolePermissions::new(
        AccessPermissions::Rwx,
        AccessPermissions::R,
        AccessPermissions::Rwx,
    );
    assert_eq!(
        fs.create_entry(Role::System, root, EntryKind::File, "bad", bad)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::PermissionDenied
    );

    // An Interactive caller cannot restrict the System byte at creation.
    let sysrestrict = RolePermissions::new(
        AccessPermissions::R,
        AccessPermissions::R,
        AccessPermissions::R,
    );
    assert_eq!(
        fs.create_entry(
            Role::Interactive,
            root,
            EntryKind::File,
            "nope",
            sysrestrict
        )
        .await
        .unwrap_err()
        .kind(),
        ErrorKind::PermissionDenied
    );

    // Restricted perms survive a flush + reopen; fresh entries stay Rwx.
    fs.flush().await?;
    let fs = open_fs(FS_TAG).await?;
    assert_eq!(
        fs.metadata(Role::System, g)
            .await?
            .access(Role::Interactive)
            .unwrap(),
        AccessPermissions::Rw
    );
    assert_eq!(
        fs.metadata(Role::System, g)
            .await?
            .access(Role::None)
            .unwrap(),
        AccessPermissions::R
    );
    assert_eq!(
        fs.metadata(Role::System, f)
            .await?
            .access(Role::None)
            .unwrap(),
        AccessPermissions::Rwx
    );
    Ok(())
}

#[test]
fn permissions_authority() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(permissions_authority_test()).unwrap();
}

#[test]
fn permissions_require_parent_write() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(permissions_require_parent_write_test())
        .unwrap();
}

async fn permissions_require_parent_write_test() -> Result<()> {
    let mut fs = create_fs("motor_fs_permissions_parent_test", 4096).await?;
    let root = crate::ROOT_DIR_ID;
    let all = RolePermissions::all(AccessPermissions::Rwx);
    let protected = fs
        .create_entry(Role::System, root, EntryKind::Directory, "protected", all)
        .await?;
    fs.set_all_permissions(
        Role::System,
        protected,
        RolePermissions::new(
            AccessPermissions::Rwx,
            AccessPermissions::Rx,
            AccessPermissions::Rx,
        ),
    )
    .await?;

    for (name, kind) in [("file", EntryKind::File), ("dir", EntryKind::Directory)] {
        let entry = fs
            .create_entry(Role::System, protected, kind, name, all)
            .await?;
        let before = fs.metadata(Role::System, entry).await?;
        for caller in [Role::Interactive, Role::None] {
            // Even narrowing, changing a lower role, or an unchanged request
            // must not touch mode or modification time under this parent.
            for access in [AccessPermissions::Rx, AccessPermissions::Rwx] {
                assert_eq!(
                    ErrorKind::PermissionDenied,
                    fs.set_permissions(caller, entry, caller, access)
                        .await
                        .unwrap_err()
                        .kind()
                );
            }
            assert_eq!(
                ErrorKind::PermissionDenied,
                fs.set_all_permissions(caller, entry, all)
                    .await
                    .unwrap_err()
                    .kind()
            );
        }
        assert_eq!(
            before.permissions()?,
            fs.metadata(Role::System, entry).await?.permissions()?
        );
        assert_eq!(
            before.modified.as_nanos(),
            fs.metadata(Role::System, entry).await?.modified.as_nanos()
        );
        fs.set_permissions(Role::System, entry, Role::None, AccessPermissions::Rx)
            .await?;
    }

    let root_before = fs.metadata(Role::System, root).await?;
    for root_id in [root, moto_sdk::async_fs::ROOT_ID] {
        assert_eq!(
            ErrorKind::PermissionDenied,
            fs.set_permissions(
                Role::Interactive,
                root_id,
                Role::Interactive,
                AccessPermissions::Rx,
            )
            .await
            .unwrap_err()
            .kind()
        );
        assert_eq!(
            ErrorKind::PermissionDenied,
            fs.set_all_permissions(Role::Interactive, root_id, root_before.permissions()?)
                .await
                .unwrap_err()
                .kind()
        );
    }
    assert_eq!(
        root_before.modified.as_nanos(),
        fs.metadata(Role::System, root).await?.modified.as_nanos()
    );
    fs.set_all_permissions(
        Role::System,
        moto_sdk::async_fs::ROOT_ID,
        root_before.permissions()?,
    )
    .await?;

    // Known entry IDs need only parent write, even without traversal.
    let rw_parent = fs
        .create_entry(Role::System, root, EntryKind::Directory, "rw-parent", all)
        .await?;
    fs.set_all_permissions(
        Role::System,
        rw_parent,
        RolePermissions::new(
            AccessPermissions::Rwx,
            AccessPermissions::Rw,
            AccessPermissions::Rw,
        ),
    )
    .await?;
    let child = fs
        .create_entry(Role::System, rw_parent, EntryKind::File, "child", all)
        .await?;
    fs.set_permissions(Role::None, child, Role::None, AccessPermissions::Rx)
        .await?;
    fs.set_all_permissions(
        Role::Interactive,
        child,
        RolePermissions::new(
            AccessPermissions::Rwx,
            AccessPermissions::Rx,
            AccessPermissions::Rx,
        ),
    )
    .await?;

    // The caller's role decides, not the target's: Interactive may change
    // None's byte under a parent that denies None `w`, while None may not.
    let interactive_parent = fs
        .create_entry(Role::System, root, EntryKind::Directory, "int-parent", all)
        .await?;
    fs.set_all_permissions(
        Role::System,
        interactive_parent,
        RolePermissions::new(
            AccessPermissions::Rwx,
            AccessPermissions::Rwx,
            AccessPermissions::Rx,
        ),
    )
    .await?;
    let entry = fs
        .create_entry(
            Role::System,
            interactive_parent,
            EntryKind::File,
            "entry",
            all,
        )
        .await?;
    fs.set_permissions(Role::Interactive, entry, Role::None, AccessPermissions::Rx)
        .await?;
    assert_eq!(
        ErrorKind::PermissionDenied,
        fs.set_permissions(Role::None, entry, Role::None, AccessPermissions::R)
            .await
            .unwrap_err()
            .kind()
    );
    assert_eq!(
        AccessPermissions::Rx,
        perm_of(&mut fs, entry, Role::None).await
    );

    // The entry's current parent decides, even when the caller retains its ID.
    fs.move_entry(Role::System, child, protected, "moved")
        .await?;
    let before = fs.metadata(Role::System, child).await?;
    assert_eq!(
        ErrorKind::PermissionDenied,
        fs.set_permissions(
            Role::Interactive,
            child,
            Role::None,
            AccessPermissions::None
        )
        .await
        .unwrap_err()
        .kind()
    );
    assert_eq!(
        ErrorKind::PermissionDenied,
        fs.set_all_permissions(Role::Interactive, child, before.permissions()?)
            .await
            .unwrap_err()
            .kind()
    );
    assert_eq!(
        before.modified.as_nanos(),
        fs.metadata(Role::System, child).await?.modified.as_nanos()
    );
    Ok(())
}

/// The decoded permission for `role` on `id` (queried as System).
async fn perm_of(fs: &mut MotorFs, id: EntryId, role: Role) -> AccessPermissions {
    fs.metadata(Role::System, id)
        .await
        .unwrap()
        .access(role)
        .unwrap()
}

async fn permissions_authority_test() -> Result<()> {
    // (§8.10/8.11/8.12/8.13) set_permissions authority, cap, cascade, sealing.
    const NUM_BLOCKS: u64 = 1024 * 1024 * 16 / 4096;
    const FS_TAG: &str = "motor_fs_permissions_authority_test";
    let mut fs = create_fs(FS_TAG, NUM_BLOCKS).await?;
    let root = crate::ROOT_DIR_ID;

    // --- Authority (item 10) ---
    let a = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::File,
            "auth",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    // Own-byte narrow ok.
    fs.set_permissions(
        Role::Interactive,
        a,
        Role::Interactive,
        AccessPermissions::Rx,
    )
    .await
    .unwrap();
    assert_eq!(
        perm_of(&mut fs, a, Role::Interactive).await,
        AccessPermissions::Rx
    );
    // Rx may restore write while retaining execute.
    fs.set_permissions(
        Role::Interactive,
        a,
        Role::Interactive,
        AccessPermissions::Rwx,
    )
    .await
    .unwrap();
    assert_eq!(
        perm_of(&mut fs, a, Role::Interactive).await,
        AccessPermissions::Rwx
    );
    // Strictly-higher target forbidden (None cannot touch System).
    assert_eq!(
        fs.set_permissions(Role::None, a, Role::System, AccessPermissions::R)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::PermissionDenied
    );
    // System may narrow a lower role freely.
    fs.set_permissions(Role::System, a, Role::None, AccessPermissions::None)
        .await
        .unwrap();
    assert_eq!(
        perm_of(&mut fs, a, Role::None).await,
        AccessPermissions::None
    );

    // --- Cascade (item 12) ---
    let c = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::File,
            "cascade",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    fs.set_permissions(Role::System, c, Role::System, AccessPermissions::Rx)
        .await
        .unwrap(); // drop w
    for role in [Role::None, Role::Interactive, Role::System] {
        assert!(
            !perm_of(&mut fs, c, role).await.can_write(),
            "{role:?} kept write"
        );
        assert!(AccessPermissions::Rx.can_narrow_to(perm_of(&mut fs, c, role).await)); // ⊆ System
    }

    // --- Cap (item 11) ---
    let d = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::File,
            "cap",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    fs.set_permissions(Role::System, d, Role::System, AccessPermissions::R)
        .await
        .unwrap(); // cascade -> all R
    assert_eq!(
        perm_of(&mut fs, d, Role::Interactive).await,
        AccessPermissions::R
    );
    // Widening Interactive past the System=R ceiling is denied.
    assert_eq!(
        fs.set_permissions(Role::System, d, Role::Interactive, AccessPermissions::Rw)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::PermissionDenied
    );
    // Widening None past the Interactive=R ceiling is denied.
    assert_eq!(
        fs.set_permissions(Role::System, d, Role::None, AccessPermissions::Rw)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::PermissionDenied
    );

    // --- Sealing (item 13) ---
    let s = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::File,
            "seal",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    fs.set_permissions(Role::System, s, Role::System, AccessPermissions::Rx)
        .await
        .unwrap(); // seal writes
    for role in [Role::None, Role::Interactive, Role::System] {
        assert!(!perm_of(&mut fs, s, role).await.can_write());
    }
    // No role may replace execute with write on its own byte.
    for role in [Role::None, Role::Interactive, Role::System] {
        assert_eq!(
            fs.set_permissions(role, s, role, AccessPermissions::Rw)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );
    }
    // Executable state survives reopen.
    fs.flush().await?;
    let mut fs = open_fs(FS_TAG).await?;
    assert!(
        !fs.metadata(Role::System, s)
            .await?
            .access(Role::System)
            .unwrap()
            .can_write()
    );

    // Both non-narrowing self transitions are available to every role.
    // Rw -> Rx cascades write away; Rx -> Rwx leaves lower roles unchanged.
    for (idx, role) in [Role::None, Role::Interactive, Role::System]
        .into_iter()
        .enumerate()
    {
        let permissions = match role {
            Role::None => RolePermissions::new(
                AccessPermissions::Rwx,
                AccessPermissions::Rwx,
                AccessPermissions::Rw,
            ),
            Role::Interactive => RolePermissions::new(
                AccessPermissions::Rwx,
                AccessPermissions::Rw,
                AccessPermissions::Rw,
            ),
            Role::System => RolePermissions::all(AccessPermissions::Rw),
        };
        let entry = fs
            .create_entry(
                Role::System,
                root,
                EntryKind::File,
                &format!("self-rx-{idx}"),
                permissions,
            )
            .await?;
        assert_eq!(
            fs.set_permissions(role, entry, role, AccessPermissions::Rwx)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );
        fs.set_permissions(role, entry, role, AccessPermissions::Rx)
            .await?;
        assert_eq!(perm_of(&mut fs, entry, role).await, AccessPermissions::Rx);
        assert_eq!(
            fs.set_permissions(role, entry, role, AccessPermissions::Rw)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );
        fs.set_permissions(role, entry, role, AccessPermissions::Rwx)
            .await?;
        assert_eq!(perm_of(&mut fs, entry, role).await, AccessPermissions::Rwx);
        for lower in [Role::None, Role::Interactive]
            .into_iter()
            .filter(|lower| (*lower as u8) < role as u8)
        {
            assert!(!perm_of(&mut fs, entry, lower).await.can_write());
        }
    }

    for (idx, old, new) in [
        (0, AccessPermissions::Rw, AccessPermissions::Rx),
        (1, AccessPermissions::Rx, AccessPermissions::Rwx),
    ] {
        let permissions = RolePermissions::all(old);
        let capped = fs
            .create_entry(
                Role::System,
                root,
                EntryKind::File,
                &format!("self-capped-{idx}"),
                permissions,
            )
            .await?;
        assert_eq!(
            fs.set_permissions(Role::Interactive, capped, Role::Interactive, new)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );
        assert_eq!(
            fs.metadata(Role::System, capped).await?.permissions()?,
            permissions
        );
    }
    Ok(())
}

#[test]
fn exact_permissions_authority() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(exact_permissions_authority_test()).unwrap();
}

async fn exact_permissions_authority_test() -> Result<()> {
    const NUM_BLOCKS: u64 = 1024 * 1024 * 16 / 4096;
    const FS_TAG: &str = "motor_fs_exact_permissions_authority_test";
    let mut fs = create_fs(FS_TAG, NUM_BLOCKS).await?;
    let entry = fs
        .create_entry(
            Role::System,
            crate::ROOT_DIR_ID,
            EntryKind::File,
            "exact",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await?;

    // An Interactive caller may leave System unchanged, narrow itself, and
    // choose any monotonic value for None in the same atomic request.
    let interactive = RolePermissions::new(
        AccessPermissions::Rwx,
        AccessPermissions::Rx,
        AccessPermissions::R,
    );
    fs.set_all_permissions(Role::Interactive, entry, interactive)
        .await?;
    assert_eq!(
        interactive,
        fs.metadata(Role::System, entry).await?.permissions()?
    );

    // Changing a higher role is forbidden. None of the otherwise-authorized
    // fields may be installed when the complete request is rejected.
    let higher_role = RolePermissions::new(
        AccessPermissions::R,
        AccessPermissions::R,
        AccessPermissions::None,
    );
    assert_eq!(
        ErrorKind::PermissionDenied,
        fs.set_all_permissions(Role::Interactive, entry, higher_role)
            .await
            .unwrap_err()
            .kind()
    );
    assert_eq!(
        interactive,
        fs.metadata(Role::System, entry).await?.permissions()?
    );

    // System may narrow itself and independently set both lower roles.
    let sealed = RolePermissions::new(
        AccessPermissions::Rx,
        AccessPermissions::R,
        AccessPermissions::None,
    );
    fs.set_all_permissions(Role::System, entry, sealed).await?;
    assert_eq!(
        sealed,
        fs.metadata(Role::System, entry).await?.permissions()?
    );

    // Lower-role authority cannot bypass whole-state monotonicity, and a
    // rejected request rolls every field back.
    let non_monotonic = RolePermissions::new(
        AccessPermissions::Rx,
        AccessPermissions::Rw,
        AccessPermissions::None,
    );
    assert_eq!(
        ErrorKind::PermissionDenied,
        fs.set_all_permissions(Role::System, entry, non_monotonic)
            .await
            .unwrap_err()
            .kind()
    );
    assert_eq!(
        sealed,
        fs.metadata(Role::System, entry).await?.permissions()?
    );

    // Runtime System may restore write on its own Rx byte, and may freely set
    // lower roles in the same monotonic request.
    let restored = RolePermissions::all(AccessPermissions::Rwx);
    fs.set_all_permissions(Role::System, entry, restored)
        .await?;
    assert_eq!(
        restored,
        fs.metadata(Role::System, entry).await?.permissions()?
    );

    // The exact update API cannot bypass the direct Rw -> Rwx denial, and a
    // rejected request leaves all role bytes unchanged.
    let writable = RolePermissions::all(AccessPermissions::Rw);
    fs.set_all_permissions(Role::System, entry, writable)
        .await?;
    assert_eq!(
        ErrorKind::PermissionDenied,
        fs.set_all_permissions(Role::System, entry, restored)
            .await
            .unwrap_err()
            .kind()
    );
    assert_eq!(
        writable,
        fs.metadata(Role::System, entry).await?.permissions()?
    );
    Ok(())
}

#[cfg(feature = "image-admin")]
#[test]
fn image_admin_exact_permissions() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(image_admin_exact_permissions_test()).unwrap();
}

#[cfg(feature = "image-admin")]
async fn image_admin_exact_permissions_test() -> Result<()> {
    const NUM_BLOCKS: u64 = 1024 * 1024 * 16 / 4096;
    const FS_TAG: &str = "motor_fs_image_admin_exact_permissions_test";
    let mut fs = create_fs(FS_TAG, NUM_BLOCKS).await?;
    let entry = fs
        .create_entry(
            Role::System,
            crate::ROOT_DIR_ID,
            EntryKind::File,
            "admin",
            RolePermissions::all(AccessPermissions::R),
        )
        .await?;
    let widened = RolePermissions::all(AccessPermissions::Rwx);

    assert!(
        fs.set_all_permissions(Role::System, entry, widened)
            .await
            .is_err()
    );
    assert!(
        fs.set_all_permissions_image_admin(Role::Interactive, entry, widened)
            .await
            .is_err()
    );
    fs.set_all_permissions_image_admin(Role::System, entry, widened)
        .await?;
    assert_eq!(
        widened,
        fs.metadata(Role::System, entry).await?.permissions()?
    );

    let invalid = RolePermissions::new(
        AccessPermissions::R,
        AccessPermissions::Rwx,
        AccessPermissions::R,
    );
    assert!(
        fs.set_all_permissions_image_admin(Role::System, entry, invalid)
            .await
            .is_err()
    );
    assert_eq!(
        widened,
        fs.metadata(Role::System, entry).await?.permissions()?
    );
    Ok(())
}

#[test]
fn permissions_enforcement() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(permissions_enforcement_test()).unwrap();
}

async fn permissions_enforcement_test() -> Result<()> {
    // (§8.15, Mode E) data-path enforcement: read/write/resize on files, and
    // create/delete/move/list gated by the parent directory.
    const NUM_BLOCKS: u64 = 1024 * 1024 * 16 / 4096;
    const FS_TAG: &str = "motor_fs_permissions_enforcement_test";
    let mut fs = create_fs(FS_TAG, NUM_BLOCKS).await?;
    let root = crate::ROOT_DIR_ID;
    let denied = |r: Result<()>| assert_eq!(r.unwrap_err().kind(), ErrorKind::PermissionDenied);

    let dir = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::Directory,
            "d",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    let file = fs
        .create_entry(
            Role::System,
            dir,
            EntryKind::File,
            "f",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    fs.write(Role::System, file, 0, b"hello").await.unwrap();

    // --- read (r on the file) ---
    fs.set_permissions(Role::System, file, Role::None, AccessPermissions::None)
        .await
        .unwrap();
    let mut buf = [0u8; 8];
    assert_eq!(
        fs.read(Role::None, file, 0, &mut buf)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::PermissionDenied
    );
    assert!(fs.read(Role::System, file, 0, &mut buf).await.unwrap() > 0); // System still can

    // --- write / resize (w on the file) ---
    fs.set_permissions(Role::System, file, Role::None, AccessPermissions::R)
        .await
        .unwrap();
    denied(fs.write(Role::None, file, 0, b"x").await.map(|_| ()));
    denied(fs.resize(Role::None, file, 0).await);
    assert!(fs.read(Role::None, file, 0, &mut buf).await.is_ok()); // R still grants read

    // --- listing/lookup requires execute (x); modification requires write (w) ---
    // Rx: traverse + read, no write -> can stat/list, cannot create/delete.
    fs.set_permissions(Role::System, dir, Role::None, AccessPermissions::Rx)
        .await
        .unwrap();
    assert!(fs.stat(Role::None, dir, "f").await.unwrap().is_some()); // x grants lookup
    assert!(fs.get_first_entry(Role::None, dir).await.unwrap().is_some()); // x grants listing
    denied(
        fs.create_entry(
            Role::None,
            dir,
            EntryKind::File,
            "new",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .map(|_| ()),
    );
    denied(fs.delete_entry(Role::None, file).await);

    // R (no execute): lookup/listing denied even though read is present.
    fs.set_permissions(Role::System, dir, Role::None, AccessPermissions::R)
        .await
        .unwrap();
    denied(fs.stat(Role::None, dir, "f").await.map(|_| ()));
    denied(fs.get_first_entry(Role::None, dir).await.map(|_| ()));

    // None: still denied.
    fs.set_permissions(Role::System, dir, Role::None, AccessPermissions::None)
        .await
        .unwrap();
    denied(fs.stat(Role::None, dir, "f").await.map(|_| ()));
    denied(fs.get_first_entry(Role::None, dir).await.map(|_| ()));

    // --- move (w on BOTH parents) ---
    let a = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::Directory,
            "a",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    let b = fs
        .create_entry(
            Role::System,
            root,
            EntryKind::Directory,
            "b",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    let m = fs
        .create_entry(
            Role::System,
            a,
            EntryKind::File,
            "m",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();
    // No write on the source dir 'a' -> denied.
    fs.set_permissions(Role::System, a, Role::None, AccessPermissions::R)
        .await
        .unwrap();
    denied(fs.move_entry(Role::None, m, b, "m2").await);
    // Restore 'a', deny the destination dir 'b' -> still denied.
    fs.set_permissions(Role::System, a, Role::None, AccessPermissions::Rwx)
        .await
        .unwrap();
    fs.set_permissions(Role::System, b, Role::None, AccessPermissions::R)
        .await
        .unwrap();
    denied(fs.move_entry(Role::None, m, b, "m2").await);
    // System has write on both -> succeeds.
    fs.move_entry(Role::System, m, b, "m2").await.unwrap();
    Ok(())
}

// ------------------------- Concurrency tests -------------------------------
//
// Read-only FS operations take &self and may interleave (single-threaded,
// cooperative). Writers require &mut self, so reader/writer exclusion is
// enforced by the type system here and by an async RwLock in sys-io. The
// tests below exercise concurrent readers and the block cache's
// pending-read deduplication.

/// Tracks the number of device reads currently in flight, and the maximum
/// that was ever in flight (i.e. the achieved read concurrency).
#[derive(Default)]
struct InFlightStats {
    current: std::cell::Cell<u64>,
    max: std::cell::Cell<u64>,
}

/// A block device wrapper that counts per-block device reads and widens the
/// read window (via yield_now) so that concurrent cache misses of the same
/// block actually collide.
struct CountingBlockDevice {
    inner: AsyncFileBlockDevice,
    reads: std::rc::Rc<std::cell::RefCell<std::collections::BTreeMap<u64, u64>>>,
    in_flight: std::rc::Rc<InFlightStats>,
}

#[async_trait::async_trait(?Send)]
impl moto_sdk::async_fs::AsyncBlockDevice for CountingBlockDevice {
    type Completion = <AsyncFileBlockDevice as moto_sdk::async_fs::AsyncBlockDevice>::Completion;

    fn num_blocks(&self) -> u64 {
        self.inner.num_blocks()
    }

    async fn read_block<T: AsMut<moto_sdk::iobuf::IoBuf> + Unpin>(
        &self,
        block_no: u64,
        block: T,
    ) -> (T, Result<()>) {
        *self.reads.borrow_mut().entry(block_no).or_insert(0) += 1;
        let current = self.in_flight.current.get() + 1;
        self.in_flight.current.set(current);
        self.in_flight
            .max
            .set(self.in_flight.max.get().max(current));
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        let result = self.inner.read_block(block_no, block).await;
        self.in_flight.current.set(self.in_flight.current.get() - 1);
        result
    }

    async fn write_block<T: AsRef<moto_sdk::iobuf::IoBuf> + Unpin>(
        &self,
        block_no: u64,
        block: T,
    ) -> (T, Result<()>) {
        self.inner.write_block(block_no, block).await
    }

    async fn write_blocks_with_completion(
        &self,
        first_block_no: u64,
        blocks: Vec<moto_sdk::async_fs::block_cache::CheckpointedBlock>,
    ) -> Result<Self::Completion> {
        self.inner
            .write_blocks_with_completion(first_block_no, blocks)
            .await
    }

    async fn flush(&self) -> Result<()> {
        self.inner.flush().await
    }
}

type ReadCounts = std::rc::Rc<std::cell::RefCell<std::collections::BTreeMap<u64, u64>>>;

/// Creates a MotorFs over a counting block device, with one file of
/// `num_file_blocks` blocks, where block `i` is filled with byte
/// `(i * 31 + 7) as u8`. Returns (fs, file_id, read counters,
/// in-flight read stats).
///
/// The FS is written with a plain device, flushed, and reopened through the
/// counting device, so the block cache is cold and every test read hits the
/// device (a freshly written FS keeps everything cached, which would make
/// the read counts vacuous).
async fn create_concurrency_test_fs(
    tag: &str,
    num_file_blocks: u64,
) -> Result<(
    std::rc::Rc<crate::MotorFs<CountingBlockDevice>>,
    EntryId,
    ReadCounts,
    std::rc::Rc<InFlightStats>,
)> {
    const NUM_BLOCKS: u64 = 1024 * 1024 * 16 / 4096;
    let path = std::env::temp_dir().join(tag);
    let path = Utf8PathBuf::from_path_buf(path).unwrap();
    std::fs::remove_file(path.clone()).ok();

    let bd = AsyncFileBlockDevice::create(&path, NUM_BLOCKS).await?;
    let mut fs = crate::MotorFs::format(Box::new(bd)).await?;

    let file_id = fs
        .create_entry(
            Role::System,
            crate::ROOT_DIR_ID,
            EntryKind::File,
            "concurrent",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await
        .unwrap();

    let mut block = [0_u8; 4096];
    for key in 0..num_file_blocks {
        block.fill((key * 31 + 7) as u8);
        let written = fs
            .write(Role::System, file_id, key * 4096, &block)
            .await
            .unwrap();
        assert_eq!(written, 4096);
    }

    fs.flush().await?;
    drop(fs);

    let bd = AsyncFileBlockDevice::open(&path).await?;
    let reads: ReadCounts = Default::default();
    let in_flight: std::rc::Rc<InFlightStats> = Default::default();
    let bd = CountingBlockDevice {
        inner: bd,
        reads: reads.clone(),
        in_flight: in_flight.clone(),
    };
    let fs = crate::MotorFs::open(Box::new(bd)).await?;

    // Only count reads from here on (opening did its own).
    reads.borrow_mut().clear();
    in_flight.max.set(0);
    Ok((std::rc::Rc::new(fs), file_id, reads, in_flight))
}

fn expected_block_byte(key: u64) -> u8 {
    (key * 31 + 7) as u8
}

/// N tasks concurrently read the whole file (each starting at a different
/// phase); every task must see the correct content, and, thanks to
/// pending-read deduplication + the (large enough) cache, no block may be
/// read from the device more than once.
async fn concurrent_reads_test() -> Result<()> {
    const FILE_BLOCKS: u64 = 128;
    const NUM_READERS: u64 = 8;

    let (fs, file_id, reads, _) =
        create_concurrency_test_fs("motor_fs_concurrent_reads_test", FILE_BLOCKS).await?;

    let mut join_handles = vec![];
    for reader in 0..NUM_READERS {
        let fs = fs.clone();
        join_handles.push(tokio::task::spawn_local(async move {
            let mut buf = [0_u8; 4096];
            for step in 0..FILE_BLOCKS {
                // Each reader starts at its own phase to mix hits, misses,
                // and concurrent misses of the same block.
                let key = (step + reader * FILE_BLOCKS / NUM_READERS) % FILE_BLOCKS;
                let read = fs
                    .read(Role::System, file_id, key * 4096, &mut buf)
                    .await
                    .unwrap();
                assert_eq!(read, 4096);
                assert!(
                    buf.iter().all(|b| *b == expected_block_byte(key)),
                    "corrupt read of block {key}"
                );
            }
        }));
    }

    for handle in join_handles {
        handle.await.unwrap();
    }

    for (block_no, count) in reads.borrow().iter() {
        assert_eq!(
            *count, 1,
            "block {block_no} was read {count} times from the device"
        );
    }

    Ok(())
}

#[test]
fn concurrent_reads() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(concurrent_reads_test()).unwrap();
}

/// Prefetch warms the cache: after prefetch(0..N), reading the file causes
/// no further device reads of its data blocks.
async fn prefetch_test() -> Result<()> {
    const FILE_BLOCKS: u64 = 64;

    let (fs, file_id, reads, _) =
        create_concurrency_test_fs("motor_fs_prefetch_test", FILE_BLOCKS).await?;

    fs.prefetch(file_id, 0, FILE_BLOCKS).await;
    let reads_after_prefetch = reads.borrow().clone();

    let mut buf = [0_u8; 4096];
    for key in 0..FILE_BLOCKS {
        let read = fs
            .read(Role::System, file_id, key * 4096, &mut buf)
            .await
            .unwrap();
        assert_eq!(read, 4096);
        assert!(buf.iter().all(|b| *b == expected_block_byte(key)));
    }

    assert_eq!(
        *reads.borrow(),
        reads_after_prefetch,
        "reading a prefetched file must not touch the device"
    );

    // Prefetching past EOF or with a bogus id must not panic or read.
    fs.prefetch(file_id, FILE_BLOCKS * 2, 16).await;
    fs.prefetch(file_id ^ 0xdead_beef, 0, 16).await;

    Ok(())
}

#[test]
fn prefetch() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(prefetch_test()).unwrap();
}

/// Many tasks concurrently read the *same* single block of a cold file:
/// exactly one device read per block may happen (dedup), and everyone gets
/// the right data.
async fn concurrent_miss_dedup_test() -> Result<()> {
    const FILE_BLOCKS: u64 = 4;
    const NUM_READERS: usize = 16;

    let (fs, file_id, reads, _) =
        create_concurrency_test_fs("motor_fs_concurrent_miss_dedup_test", FILE_BLOCKS).await?;

    let mut join_handles = vec![];
    for _ in 0..NUM_READERS {
        let fs = fs.clone();
        join_handles.push(tokio::task::spawn_local(async move {
            let mut buf = [0_u8; 4096];
            for key in 0..FILE_BLOCKS {
                let read = fs
                    .read(Role::System, file_id, key * 4096, &mut buf)
                    .await
                    .unwrap();
                assert_eq!(read, 4096);
                assert!(buf.iter().all(|b| *b == expected_block_byte(key)));
            }
        }));
    }

    for handle in join_handles {
        handle.await.unwrap();
    }

    for (block_no, count) in reads.borrow().iter() {
        assert_eq!(
            *count, 1,
            "block {block_no} was read {count} times from the device"
        );
    }

    Ok(())
}

#[test]
fn concurrent_miss_dedup() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(concurrent_miss_dedup_test()).unwrap();
}

/// Serves `inner`, but records and refuses any access past the device instead
/// of forwarding it: the filesystem must never issue one, whatever entry ids a
/// caller passes.
struct RangeCheckingBlockDevice {
    inner: AsyncFileBlockDevice,
    out_of_range: Rc<Cell<Option<u64>>>,
}

impl RangeCheckingBlockDevice {
    fn check(&self, block_no: u64) -> Result<()> {
        if block_no < self.inner.num_blocks() {
            return Ok(());
        }
        self.out_of_range.set(Some(block_no));
        Err(ErrorKind::InvalidInput.into())
    }
}

#[async_trait::async_trait(?Send)]
impl AsyncBlockDevice for RangeCheckingBlockDevice {
    type Completion = <AsyncFileBlockDevice as AsyncBlockDevice>::Completion;

    fn num_blocks(&self) -> u64 {
        self.inner.num_blocks()
    }

    async fn read_block<T: AsMut<moto_sdk::iobuf::IoBuf> + Unpin>(
        &self,
        block_no: u64,
        block: T,
    ) -> (T, Result<()>) {
        if let Err(err) = self.check(block_no) {
            return (block, Err(err));
        }
        self.inner.read_block(block_no, block).await
    }

    async fn write_block<T: AsRef<moto_sdk::iobuf::IoBuf> + Unpin>(
        &self,
        block_no: u64,
        block: T,
    ) -> (T, Result<()>) {
        if let Err(err) = self.check(block_no) {
            return (block, Err(err));
        }
        self.inner.write_block(block_no, block).await
    }

    async fn write_blocks_with_completion(
        &self,
        first_block_no: u64,
        blocks: Vec<moto_sdk::async_fs::block_cache::CheckpointedBlock>,
    ) -> Result<Self::Completion> {
        self.check(first_block_no)?;
        self.inner
            .write_blocks_with_completion(first_block_no, blocks)
            .await
    }

    async fn flush(&self) -> Result<()> {
        self.inner.flush().await
    }
}

fn entry_id_at(block_no: u64, generation: u64) -> EntryId {
    crate::EntryIdInternal::new(crate::BlockNo::from_u64(block_no), generation).into()
}

fn assert_refused<T>(result: Result<T>, operation: &str, block_no: u64) {
    match result {
        Err(err) if err.kind() == ErrorKind::InvalidInput => {}
        Err(err) => panic!("{operation} on block {block_no:#x}: {err:?}, not InvalidInput"),
        Ok(_) => panic!("{operation} on block {block_no:#x} succeeded"),
    }
}

// Entry ids come from untrusted callers. Block numbers that cannot hold an
// entry (the superblock, the transaction log, anything past the device) are
// refused by every operation, and the device never sees them.
async fn entry_id_range_test() -> Result<()> {
    const NUM_BLOCKS: u64 = 1024;
    let path = std::env::temp_dir().join("motor_fs_entry_id_range_test");
    let path = Utf8PathBuf::from_path_buf(path).unwrap();
    std::fs::remove_file(path.clone()).ok();

    let out_of_range = Rc::new(Cell::new(None));
    let device = RangeCheckingBlockDevice {
        inner: AsyncFileBlockDevice::create(&path, NUM_BLOCKS).await?,
        out_of_range: out_of_range.clone(),
    };
    let mut fs = crate::MotorFs::format(Box::new(device)).await?;
    let role = Role::System;
    let root = crate::ROOT_DIR_ID;
    let all = RolePermissions::all(AccessPermissions::Rwx);
    let file = fs
        .create_entry(role, root, EntryKind::File, "file", all)
        .await?;
    assert_eq!(fs.write(role, file, 0, b"original").await?, 8);

    let generation = crate::EntryIdInternal::from(file).generation;
    let txn_log_start = NUM_BLOCKS - crate::MAX_BLOCKS_IN_TXN_LOG as u64;
    let mut buf = [0_u8; 8];
    for block_no in [
        0,
        txn_log_start,
        NUM_BLOCKS - 1,
        NUM_BLOCKS,
        1 << 56,
        u64::MAX,
    ] {
        let id = entry_id_at(block_no, generation);
        assert_refused(fs.stat(role, id, "file").await, "stat", block_no);
        assert_refused(
            fs.create_entry(role, id, EntryKind::File, "new", all).await,
            "create_entry",
            block_no,
        );
        assert_refused(
            fs.set_permissions(role, id, role, AccessPermissions::Rw)
                .await,
            "set_permissions",
            block_no,
        );
        assert_refused(
            fs.set_all_permissions(role, id, all).await,
            "set_all_permissions",
            block_no,
        );
        assert_refused(fs.delete_entry(role, id).await, "delete_entry", block_no);
        assert_refused(
            fs.move_entry(role, id, root, "moved").await,
            "move_entry",
            block_no,
        );
        assert_refused(
            fs.move_entry(role, file, id, "moved").await,
            "move_entry into",
            block_no,
        );
        assert_refused(
            fs.move_noreplace(role, id, root, "moved").await,
            "move_noreplace",
            block_no,
        );
        assert_refused(
            fs.move_noreplace(role, file, id, "moved").await,
            "move_noreplace into",
            block_no,
        );
        assert_refused(
            fs.get_first_entry(role, id).await,
            "get_first_entry",
            block_no,
        );
        assert_refused(
            fs.get_next_entry(role, id).await,
            "get_next_entry",
            block_no,
        );
        assert_refused(fs.get_parent(role, id).await, "get_parent", block_no);
        assert_refused(fs.name(role, id).await, "name", block_no);
        assert_refused(fs.metadata(role, id).await, "metadata", block_no);
        assert_refused(fs.read(role, id, 0, &mut buf).await, "read", block_no);
        assert_refused(fs.write(role, id, 0, b"x").await, "write", block_no);
        assert_refused(fs.resize(role, id, 0).await, "resize", block_no);
        assert_refused(
            fs.copy_file_range(role, id, 0, file, 0, 8).await,
            "copy_file_range from",
            block_no,
        );
        assert_refused(
            fs.copy_file_range(role, file, 0, id, 0, 8).await,
            "copy_file_range into",
            block_no,
        );
        fs.prefetch(id, 0, 1).await;
    }
    assert_eq!(
        out_of_range.get(),
        None,
        "the device saw a block past its end"
    );

    // Nothing above touched the filesystem, and the root is still reachable
    // both as `ROOT_ID` and by its own entry id.
    assert_eq!(fs.metadata(role, root).await?.size, 1);
    assert!(
        fs.stat(role, moto_sdk::async_fs::ROOT_ID, "file")
            .await?
            .is_some()
    );
    assert!(fs.stat(role, root, "file").await?.is_some());
    assert_eq!(fs.read(role, file, 0, &mut buf).await?, 8);
    assert_eq!(&buf, b"original");
    Ok(())
}

#[test]
fn entry_id_range() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(entry_id_range_test()).unwrap();
}

// A block inside the entry area that holds no entry: `stat` used to read the
// parent's kind before validating the block, and `kind` panics on anything
// that is not an entry. Both a never-written block and a file data block,
// whose bytes the caller chose, must be refused like any other bad id.
async fn stat_non_entry_parent_test() -> Result<()> {
    const NUM_BLOCKS: u64 = 256;
    let mut fs = create_fs("motor_fs_stat_non_entry_parent_test", NUM_BLOCKS).await?;
    let role = Role::System;
    let all = RolePermissions::all(AccessPermissions::Rwx);
    let file = fs
        .create_entry(role, crate::ROOT_DIR_ID, EntryKind::File, "file", all)
        .await?;
    // A whole block of data does not fit inline, so it gets a block of its own.
    let data = [0xa5_u8; moto_sdk::async_fs::BLOCK_SIZE];
    assert_eq!(fs.write(role, file, 0, &data).await?, data.len());

    let txn_log_start = NUM_BLOCKS - crate::MAX_BLOCKS_IN_TXN_LOG as u64;
    let mut data_block = None;
    for block_no in 2..txn_log_start {
        if fs
            .block_cache()
            .get_block(block_no)
            .await?
            .block()
            .as_bytes()
            == &data[..]
        {
            data_block = Some(block_no);
            break;
        }
    }
    let data_block = data_block.expect("the file's data block");

    let generation = crate::EntryIdInternal::from(file).generation;
    let never_written = txn_log_start - 1;
    assert_refused(
        fs.stat(role, entry_id_at(never_written, generation), "x")
            .await,
        "stat",
        never_written,
    );
    assert!(
        fs.stat(role, entry_id_at(data_block, generation), "x")
            .await
            .is_err()
    );
    Ok(())
}

#[test]
fn stat_non_entry_parent() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(stat_non_entry_parent_test()).unwrap();
}

// sys-io protects replacement targets with this lookup: the backends let a
// caller replace an entry with only `w` on the directory.
async fn lookup_unchecked_test() -> Result<()> {
    let mut fs = create_fs("motor_fs_lookup_unchecked_test", 256).await?;
    let role = Role::System;
    let all = RolePermissions::all(AccessPermissions::Rwx);
    let dir = fs
        .create_entry(role, crate::ROOT_DIR_ID, EntryKind::Directory, "dir", all)
        .await?;
    let file = fs
        .create_entry(role, dir, EntryKind::File, "file", all)
        .await?;
    fs.set_all_permissions(role, dir, RolePermissions::all(AccessPermissions::Rw))
        .await?;
    assert_eq!(
        fs.stat(role, dir, "file").await.unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    assert_eq!(
        fs.lookup_unchecked(dir, "file").await?,
        Some((file, EntryKind::File))
    );
    assert_eq!(fs.lookup_unchecked(dir, "absent").await?, None);
    assert_eq!(
        fs.lookup_unchecked(file, "x").await.unwrap_err().kind(),
        ErrorKind::NotADirectory
    );
    Ok(())
}

#[test]
fn lookup_unchecked() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(lookup_unchecked_test()).unwrap();
}

#[test]
fn superblock_header_validation() {
    use std::io::{Read, Seek, SeekFrom};
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(async {
        const TAG: &str = "motor_fs_superblock_header_validation";
        let mut fs = create_fs(TAG, 1024).await?;
        fs.flush().await?;
        drop(fs);
        let path = std::env::temp_dir().join(TAG);
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)?;
        let mut original = [0; 24];
        file.read_exact(&mut original)?;
        assert!(crate::has_superblock_magic(&original));
        assert!(!crate::has_superblock_magic(&original[..7]));
        assert_eq!(&original[8..16], &2_u64.to_le_bytes());
        for (offset, value) in [
            (0, crate::MAGIC ^ 1),
            (8, 1),
            (8, 3),
            (16, 1023),
            (16, 1025),
        ] {
            let mut bad = original;
            bad[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
            file.seek(SeekFrom::Start(0))?;
            file.write_all(&bad)?;
            let error = open_fs(TAG).await.err().unwrap();
            assert_eq!(error.kind(), ErrorKind::InvalidData);
            // Another version is named; other damage is not taken for one.
            assert_eq!(
                error.to_string().contains(&format!("version {value} ")),
                offset == 8
            );
        }
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&original)?;
        drop(open_fs(TAG).await?);
        // Extending the backing file must not silently move the journal.
        file.set_len(1025 * 4096)?;
        assert!(matches!(open_fs(TAG).await, Err(error) if error.kind() == ErrorKind::InvalidData));
        drop(file);
        std::fs::remove_file(path)?;
        Ok::<(), std::io::Error>(())
    })
    .unwrap();
}

#[test]
fn max_file_size_cap() {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(async {
        const TAG: &str = "motor_fs_max_file_size";
        let mut fs = create_fs(TAG, 256).await?;
        let full = fs.empty_blocks().await?;
        let role = Role::System;
        let file = fs
            .create_entry(
                role,
                crate::ROOT_DIR_ID,
                EntryKind::File,
                "f",
                RolePermissions::all(AccessPermissions::Rwx),
            )
            .await?;

        for bad_size in [crate::MAX_FILE_SIZE + 1, u64::MAX] {
            assert_eq!(
                fs.resize(role, file, bad_size).await.unwrap_err().kind(),
                ErrorKind::FileTooLarge
            );
        }
        assert_eq!(
            fs.write(role, file, crate::MAX_FILE_SIZE, &[1])
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::FileTooLarge
        );
        assert_eq!(fs.metadata(role, file).await?.size, 0);
        assert_eq!(fs.empty_blocks().await?, full - 1);

        assert_eq!(
            fs.read(role, file, u64::MAX, &mut [0; 1])
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(fs.read(role, file, u64::MAX, &mut []).await?, 0);

        // Exact 8 PiB boundary: sparse resize, sparse read, and writing the final bytes.
        fs.resize(role, file, crate::MAX_FILE_SIZE).await?;
        assert_eq!(fs.metadata(role, file).await?.size, crate::MAX_FILE_SIZE);
        let mut tail = [0xff_u8; 4];
        assert_eq!(
            fs.read(role, file, crate::MAX_FILE_SIZE - 4, &mut tail)
                .await?,
            4
        );
        assert_eq!(tail, [0; 4]);
        assert_eq!(
            fs.read(role, file, crate::MAX_FILE_SIZE, &mut tail).await?,
            0
        );
        assert_eq!(
            fs.write(role, file, crate::MAX_FILE_SIZE - 4, b"end!")
                .await?,
            4
        );
        assert_eq!(
            fs.read(role, file, crate::MAX_FILE_SIZE - 4, &mut tail)
                .await?,
            4
        );
        assert_eq!(&tail, b"end!");
        assert_eq!(
            fs.write(role, file, crate::MAX_FILE_SIZE, &[0])
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::FileTooLarge
        );

        let src = fs
            .create_entry(
                role,
                crate::ROOT_DIR_ID,
                EntryKind::File,
                "src",
                RolePermissions::all(AccessPermissions::Rwx),
            )
            .await?;
        fs.resize(role, src, 8192).await?;
        assert_eq!(
            fs.copy_file_range(role, src, u64::MAX - 3, file, 0, 4)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            fs.copy_file_range(role, src, 0, file, crate::MAX_FILE_SIZE, 4)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::FileTooLarge
        );
        assert_eq!(
            fs.copy_file_range(role, src, 0, file, crate::MAX_FILE_SIZE - 4096, 8192)
                .await?,
            4096
        );
        fs.delete_entry(role, src).await?;

        fs.resize(role, file, 0).await?;
        assert_eq!(fs.empty_blocks().await?, full - 1);

        // Corrupt on-disk metadata size above `MAX_FILE_SIZE` must fail cleanly.
        {
            let id = crate::EntryIdInternal::from(file);
            let mut txn = crate::Txn::new_mut(&mut fs);
            crate::DirEntryBlock::set_file_size_in_entry(
                &mut txn,
                id.block_no,
                crate::MAX_FILE_SIZE + 1,
            )
            .await?;
            txn.commit().await?;
        }
        assert_eq!(
            fs.read(role, file, 0, &mut tail).await.unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(
            fs.write(role, file, 0, &[]).await.unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(
            fs.write(role, file, 0, b"x").await.unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(
            fs.resize(role, file, 0).await.unwrap_err().kind(),
            ErrorKind::InvalidData
        );

        std::fs::remove_file(std::env::temp_dir().join(TAG))
    })
    .unwrap();
}

// Create two main-area runs, 1..=2 and 4..=6, separated by an unchanged file.
async fn journal_image(tag: &str) -> Result<(Utf8PathBuf, EntryId, EntryId, u64)> {
    use crate::{BLOCK_SIZE as BS, ROOT_DIR_ID};
    let path = Utf8PathBuf::from_path_buf(std::env::temp_dir().join(tag)).unwrap();
    let mut fs = create_fs(tag, 256).await?;
    let perms = RolePermissions::all(AccessPermissions::Rwx);
    let a = fs
        .create_entry(Role::System, ROOT_DIR_ID, EntryKind::File, "a", perms)
        .await?;
    fs.create_entry(Role::System, ROOT_DIR_ID, EntryKind::File, "spacer", perms)
        .await?;
    fs.flush().await?;
    let old = std::fs::read(&path)?;
    assert_eq!(fs.write(Role::System, a, 0, b"alpha").await?, 5);
    let b = fs
        .create_entry(Role::System, ROOT_DIR_ID, EntryKind::File, "b", perms)
        .await?;
    assert_eq!(fs.write(Role::System, b, 0, &[0x7b; BS]).await?, BS);
    assert_eq!(fs.write(Role::System, b, BS as u64, &[0x3c; BS]).await?, BS);
    fs.flush().await?;
    let free = fs.empty_blocks().await?;
    drop(fs);

    let mut image = std::fs::read(&path)?;
    let start = image.len() - crate::MAX_BLOCKS_IN_TXN_LOG * BS;
    let sb = bytemuck::pod_read_unaligned::<crate::Superblock>(
        &image[start..start + size_of::<crate::Superblock>()],
    );
    assert_eq!(sb.txn_log_data.num_blocks, 6);
    assert_eq!(sb.txn_log_data.txn_blocks[..6], [0, 1, 2, 4, 5, 6]);

    // Restore the old main superblock and make successful recovery observable.
    image[..BS].copy_from_slice(&old[..BS]);
    for &block in &sb.txn_log_data.txn_blocks[1..6] {
        let off = block as usize * BS;
        image[off..off + BS].fill(0xa5);
    }
    std::fs::write(&path, image)?;
    Ok((path, a, b, free))
}

#[test]
fn transaction_id_exhaustion() {
    use crate::{BLOCK_SIZE as BS, BlockNo, Superblock, Txn};
    const TAG: &str = "motor_fs_transaction_id_exhaustion";
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(async {
        let (path, a, b, free) = journal_image(TAG).await?;
        let mut image = std::fs::read(&path)?;
        let start = image.len() - crate::MAX_BLOCKS_IN_TXN_LOG * BS;
        for (offset, id) in [(0, u64::MAX - 3), (start, u64::MAX - 2)] {
            let header = &mut image[offset..offset + size_of::<Superblock>()];
            let mut sb = bytemuck::pod_read_unaligned::<Superblock>(header);
            sb.txn_log_data.txn_id = id;
            header.copy_from_slice(bytemuck::bytes_of(&sb));
        }
        std::fs::write(&path, image)?;
        let mut fs = open_fs(TAG).await?;
        assert!(fs.replayed_txn_log_on_open());
        fs.block_cache()
            .get_block(crate::EntryIdInternal::from(b).block_no())
            .await?;

        // Fill the last batch without yielding to the timer. Replacing an
        // existing slot still fits, but truncating b would need a new batch.
        for range in [8..40, 40..70, 8..9] {
            let mut txn = Txn::new_mut(&mut fs);
            for n in range {
                txn.get_empty_block_mut(BlockNo::from_u64(n))?;
            }
            txn.commit().await?;
        }
        assert!(!fs.block_cache().is_cached(6));
        let err = fs.resize(Role::System, b, 0).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        assert_eq!(fs.empty_blocks().await?, free);
        let mut buf = [0; BS];
        assert_eq!(fs.read(Role::System, b, BS as u64, &mut buf).await?, BS);
        assert!(buf.iter().all(|&byte| byte == 0x3c));
        fs.flush().await?;
        assert_eq!(
            fs.write(Role::System, a, 0, b"nope")
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(fs.read(Role::System, a, 0, &mut buf).await?, 5);
        assert_eq!(&buf[..5], b"alpha");
        drop(fs);

        let mut fs = open_fs(TAG).await?;
        let err = fs.resize(Role::System, b, 0).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        let err = fs.write(Role::System, a, 0, b"nope").await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        assert_eq!(fs.empty_blocks().await?, free);
        assert_eq!(fs.read(Role::System, a, 0, &mut buf).await?, 5);
        assert_eq!(&buf[..5], b"alpha");
        assert_eq!(fs.read(Role::System, b, BS as u64, &mut buf).await?, BS);
        assert!(buf.iter().all(|&byte| byte == 0x3c));
        std::fs::remove_file(path)
    })
    .unwrap();
}

#[test]
fn failed_journal_write_stops_checkpoint() {
    check_failed_journal_write("motor_fs_failed_journal_write", false);
}

#[test]
fn failed_timer_write_rejects_next_txn() {
    check_failed_journal_write("motor_fs_failed_timer_write", true);
}

fn check_failed_journal_write(tag: &str, timer: bool) {
    use crate::{BlockNo, Txn};
    const FIRST_SLOT: u64 = 256 - crate::MAX_BLOCKS_IN_TXN_LOG as u64 + 1;
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(async {
        let path = Utf8PathBuf::from_path_buf(std::env::temp_dir().join(tag)).unwrap();
        let mut fs = create_fs(tag, 256).await?;
        fs.flush().await?;
        drop(fs);
        let before = std::fs::read(&path)?;
        for (failure, message) in [
            (Failure::Submit(FIRST_SLOT), "submission"),
            (Failure::Complete(FIRST_SLOT), "completion"),
        ] {
            let state = Rc::new(DeviceState::default());
            state.failure.set(Some(failure));
            let dev = FlushErrorBlockDevice {
                inner: AsyncFileBlockDevice::open(&path).await?,
                state: state.clone(),
            };
            let mut fs = crate::MotorFs::open(Box::new(dev)).await?;
            let file = create_test_file(&mut fs, "pending").await?;
            if timer {
                // Observe the write itself. No flush or other FS operation
                // may propagate the device error before the next transaction.
                state.wait_for_failure().await;
                let mut txn = Txn::new_mut(&mut fs);
                txn.get_empty_block_mut(BlockNo::from_u64(42))?;
                let err = txn.commit().await.unwrap_err();
                assert_eq!(err.kind(), ErrorKind::Other);
                assert_eq!(err.to_string(), message);
                assert!(!fs.block_cache().is_cached(42));
            } else {
                let flush_err = fs.flush().await.unwrap_err();
                assert_eq!(flush_err.kind(), ErrorKind::Other);
                assert_eq!(flush_err.to_string(), message);
            }
            // Readahead and subsequent operations must not strip the latched error.
            fs.prefetch(file, 0, 1).await;
            let write_err = fs.write(Role::System, file, 0, b"x").await.unwrap_err();
            assert_eq!(write_err.kind(), ErrorKind::Other);
            assert_eq!(write_err.to_string(), message);
            let second_flush = fs.flush().await.unwrap_err();
            assert_eq!(second_flush.kind(), ErrorKind::Other);
            assert_eq!(second_flush.to_string(), message);
            assert_eq!(*state.ops.borrow(), [DeviceOp::Write(FIRST_SLOT, 2)]);
            assert!(std::fs::read(&path)? == before);
        }
        std::fs::remove_file(path)
    })
    .unwrap();
}

#[test]
fn replay_io_errors() {
    use crate::BLOCK_SIZE as BS;
    use DeviceOp::{Flush, Write};
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(async {
        let (path, _, _, _) = journal_image("motor_fs_replay_io_errors").await?;
        let before = std::fs::read(&path)?;
        let start = before.len() - crate::MAX_BLOCKS_IN_TXN_LOG * BS;
        let ops = [Write(1, 2), Write(4, 3), Flush, Write(0, 1), Flush];
        for (failure, message, issued, completed) in [
            (Failure::Submit(1), "submission", 1, 0),
            (Failure::Submit(4), "submission", 2, 1),
            (Failure::Complete(1), "completion", 2, 2),
            (Failure::Complete(4), "completion", 2, 2),
            (Failure::Flush(1), "flush", 3, 2),
            (Failure::Submit(0), "submission", 4, 2),
            (Failure::Complete(0), "completion", 4, 3),
            (Failure::Flush(2), "flush", 5, 3),
        ] {
            std::fs::write(&path, &before)?;
            let state = Rc::new(DeviceState::default());
            state.failure.set(Some(failure));
            let dev = FlushErrorBlockDevice {
                inner: AsyncFileBlockDevice::open(&path).await?,
                state: state.clone(),
            };
            let error = crate::MotorFs::open(Box::new(dev))
                .await
                .err()
                .expect("replay must fail");
            assert_eq!(error.kind(), ErrorKind::Other, "{failure:?}");
            assert_eq!(error.to_string(), message, "{failure:?}");
            assert_eq!(*state.ops.borrow(), ops[..issued], "{failure:?}");
            assert_eq!(state.completed.get(), completed, "{failure:?}");
            let after = std::fs::read(&path)?;
            assert!(
                after[start..] == before[start..],
                "{failure:?} changed the journal"
            );
            if failure != Failure::Flush(2) {
                assert!(
                    after[..BS] == before[..BS],
                    "{failure:?} advanced block zero"
                );
                let dev = AsyncFileBlockDevice::open(&path).await?;
                let clean = MotorFs::open_with_recovery_policy(
                    Box::new(dev),
                    1,
                    crate::RecoveryPolicy::RequireClean,
                )
                .await;
                assert_eq!(clean.err().unwrap().kind(), ErrorKind::InvalidData);
            }
        }
        std::fs::remove_file(path)
    })
    .unwrap();
}

#[test]
fn journal_replay_idempotency() {
    use crate::{BLOCK_SIZE as BS, RecoveryPolicy::RequireClean, Superblock};
    use DeviceOp::{Flush, Write};
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(async {
        let (path, a, b, free) = journal_image("motor_fs_replay_idempotency").await?;
        let mut before = std::fs::read(&path)?;
        let start = before.len() - crate::MAX_BLOCKS_IN_TXN_LOG * BS;
        // Older writers could put slots in any order. Swap both targets and
        // their payloads, leaving 1 and 6 in each other's former slots.
        let header = &mut before[start..start + size_of::<Superblock>()];
        let mut sb = bytemuck::pod_read_unaligned::<Superblock>(header);
        sb.txn_log_data.txn_blocks.swap(1, 5);
        header.copy_from_slice(bytemuck::bytes_of(&sb));
        let (left, right) = before[start..].split_at_mut(5 * BS);
        left[BS..2 * BS].swap_with_slice(&mut right[..BS]);
        std::fs::write(&path, &before)?;

        let state = Rc::new(DeviceState::default());
        state.failure.set(Some(Failure::Complete(4)));
        let dev = FlushErrorBlockDevice {
            inner: AsyncFileBlockDevice::open(&path).await?,
            state: state.clone(),
        };
        let err = crate::MotorFs::open(Box::new(dev)).await.err().unwrap();
        assert_eq!(err.to_string(), "completion");
        let partial = std::fs::read(&path)?;
        assert!(partial[..BS] == before[..BS]);
        assert!(partial[BS..2 * BS] == before[start + 5 * BS..start + 6 * BS]);
        assert!(partial[2 * BS..3 * BS] == before[start + 2 * BS..start + 3 * BS]);
        assert!(partial[3 * BS..] == before[3 * BS..]);

        let state = Rc::new(DeviceState::default());
        let dev = FlushErrorBlockDevice {
            inner: AsyncFileBlockDevice::open(&path).await?,
            state: state.clone(),
        };
        let mut fs = crate::MotorFs::open_with_cache_size(Box::new(dev), 1).await?;
        assert!(fs.replayed_txn_log_on_open());
        assert_eq!(
            *state.ops.borrow(),
            [Write(1, 2), Write(4, 3), Flush, Write(0, 1), Flush]
        );
        let recovered = std::fs::read(&path)?;
        assert!(recovered[start..] == before[start..]);
        for (idx, &target) in sb.txn_log_data.txn_blocks[..6].iter().enumerate() {
            let dest = target as usize * BS;
            let src = start + idx * BS;
            assert!(
                recovered[dest..dest + BS] == before[src..src + BS],
                "target {target}"
            );
        }
        assert_eq!(fs.empty_blocks().await?, free);
        assert_eq!(fs.write(Role::System, a, 5, b"-ok").await?, 3);
        fs.flush().await?;
        drop(fs);

        let state = Rc::new(DeviceState::default());
        let dev = FlushErrorBlockDevice {
            inner: AsyncFileBlockDevice::open(&path).await?,
            state: state.clone(),
        };
        let fs = crate::MotorFs::open_with_recovery_policy(Box::new(dev), 1, RequireClean).await?;
        assert!(!fs.replayed_txn_log_on_open());
        let mut buf = [0; BS];
        assert_eq!(fs.read(Role::System, a, 0, &mut buf).await?, 8);
        assert_eq!(&buf[..8], b"alpha-ok");
        for (offset, byte) in [(0, 0x7b), (BS as u64, 0x3c)] {
            assert_eq!(fs.read(Role::System, b, offset, &mut buf).await?, BS);
            assert!(buf.iter().all(|&x| x == byte));
        }
        assert!(state.ops.borrow().is_empty());
        std::fs::remove_file(path)
    })
    .unwrap();
}

fn cancel_pending(future: impl Future) {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(std::pin::pin!(future).poll(&mut cx).is_pending());
}

fn checkpoint_id(path: &camino::Utf8Path) -> Result<u64> {
    use bytemuck::Zeroable;
    use std::io::Read;
    let mut sb = crate::Superblock::zeroed();
    std::fs::File::open(path)?.read_exact(bytemuck::bytes_of_mut(&mut sb))?;
    Ok(sb.txn_log_data.txn_id)
}

#[test]
fn cancelled_flush_preserves_checkpoint_order() {
    use crate::{BLOCK_SIZE as BS, RecoveryPolicy::RequireClean};
    const TAG: &str = "motor_fs_cancelled_flush";
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(async {
        let path = Utf8PathBuf::from_path_buf(std::env::temp_dir().join(TAG)).unwrap();
        let mut fs = create_fs(TAG, 256).await?;
        let file = create_test_file(&mut fs, "file").await?;
        fs.flush().await?;
        let initial_id = checkpoint_id(&path)?;

        // Fill the batch with the superblock, the file entry and its data.
        // Queue a flush, then rotate before the committer can run.
        let end = (crate::MAX_BLOCKS_IN_TXN_LOG - 3) * BS;
        for offset in (0..end).step_by(BS) {
            assert_eq!(
                fs.write(Role::System, file, offset as u64, &[1; BS])
                    .await?,
                BS
            );
        }
        cancel_pending(fs.flush());
        assert_eq!(
            fs.write(Role::System, file, end as u64, &[2; BS]).await?,
            BS
        );
        let free = fs.empty_blocks().await?;
        fs.flush().await?;
        drop(fs);

        let dev = AsyncFileBlockDevice::open(&path).await?;
        let fs = MotorFs::open_with_recovery_policy(Box::new(dev), 1, RequireClean).await?;
        let mut buf = [0; BS];
        assert_eq!(fs.read(Role::System, file, end as u64, &mut buf).await?, BS);
        assert!(buf.iter().all(|&b| b == 2));
        assert_eq!(fs.empty_blocks().await?, free);
        assert_eq!(checkpoint_id(&path)?, initial_id + 2);
        std::fs::remove_file(path)
    })
    .unwrap();
}

#[test]
fn timeout_during_cancelled_rotation() {
    use crate::{BlockNo, Txn};
    const TAG: &str = "motor_fs_timeout_during_cancelled_rotation";
    tokio::runtime::LocalRuntime::new()
        .unwrap()
        .block_on(async {
            let path = Utf8PathBuf::from_path_buf(std::env::temp_dir().join(TAG)).unwrap();
            let mut fs = create_fs(TAG, 256).await?;
            // Fill the first batch, then queue its timeout and a device barrier.
            for range in [2..34, 34..64] {
                let mut txn = Txn::new_mut(&mut fs);
                for n in range {
                    txn.get_empty_block_mut(BlockNo::from_u64(n))?;
                }
                txn.commit().await?;
            }
            let barrier = fs.queue_timeout();
            {
                let mut txn = Txn::new_mut(&mut fs);
                txn.get_empty_block_mut(BlockNo::from_u64(64))?;
                let mut rotation = std::pin::pin!(txn.commit());
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                assert!(rotation.as_mut().poll(&mut cx).is_pending());
                // Let the committer handle the timeout before dropping the send.
                barrier.await.unwrap()?;
            }
            assert_eq!(checkpoint_id(&path)?, 1);
            assert!(!fs.block_cache().is_cached(64));
            std::fs::remove_file(path)
        })
        .unwrap();
}

#[test]
fn cancelled_batch_rotation_preserves_batch() {
    use crate::{BLOCK_SIZE as BS, BlockNo, RecoveryPolicy::RequireClean, Txn};
    const TAG: &str = "motor_fs_cancelled_batch_rotation";
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(async {
        let path = Utf8PathBuf::from_path_buf(std::env::temp_dir().join(TAG)).unwrap();
        let mut fs = create_fs(TAG, 256).await?;
        let a = create_test_file(&mut fs, "a").await?;
        let b = create_test_file(&mut fs, "b").await?;
        assert_eq!(fs.write(Role::System, b, 0, b"before").await?, 6);
        fs.flush().await?;
        let initial_id = checkpoint_id(&path)?;

        // Fill the two-slot committer queue synchronously and stage "alpha"
        // in the third batch (63/64 slots used).
        for range in [10..42, 42..73, 73..105] {
            let mut txn = Txn::new_mut(&mut fs);
            for n in range {
                txn.get_empty_block_mut(BlockNo::from_u64(n))?;
            }
            txn.commit().await?;
        }
        assert_eq!(fs.write(Role::System, a, 0, b"alpha").await?, 5);
        {
            let mut txn = Txn::new_mut(&mut fs);
            for n in 105..134 {
                txn.get_empty_block_mut(BlockNo::from_u64(n))?;
            }
            txn.commit().await?;
        }
        cancel_pending(fs.write(Role::System, b, 0, b"after!"));

        // Check the rollback in memory and never restage the entry holding "alpha".
        let mut buf = [0; BS];
        assert_eq!(fs.read(Role::System, b, 0, &mut buf).await?, 6);
        assert_eq!(&buf[..6], b"before");
        fs.flush().await?;
        drop(fs);

        let dev = AsyncFileBlockDevice::open(&path).await?;
        let fs = crate::MotorFs::open_with_recovery_policy(Box::new(dev), 64, RequireClean).await?;
        assert_eq!(fs.read(Role::System, a, 0, &mut buf).await?, 5);
        assert_eq!(&buf[..5], b"alpha");
        assert_eq!(fs.read(Role::System, b, 0, &mut buf).await?, 6);
        assert_eq!(&buf[..6], b"before");
        assert_eq!(checkpoint_id(&path)?, initial_id + 3);
        std::fs::remove_file(path)
    })
    .unwrap();
}

#[test]
fn committer_failure_rejects_subsequent_txns() {
    use crate::{BLOCK_SIZE as BS, BlockNo, RecoveryPolicy::RequireClean, Txn};
    const TAG: &str = "motor_fs_committer_failure_timeout";

    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(async {
        let path = Utf8PathBuf::from_path_buf(std::env::temp_dir().join(TAG)).unwrap();
        let mut fs = create_fs(TAG, 256).await?;
        let file = create_test_file(&mut fs, "persisted").await?;
        assert_eq!(fs.write(Role::System, file, 0, b"stable").await?, 6);
        fs.flush().await?;

        fs.set_error_pct(100).await;
        assert_eq!(fs.write(Role::System, file, 0, b"staged").await?, 6);
        let barrier = fs.queue_timeout();
        let err = barrier
            .await
            .expect("missing checkpoint reply")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);

        let file_block_no = crate::EntryIdInternal::from(file).block_no;
        let before_txn = *fs
            .block_cache()
            .get_block(file_block_no.as_u64())
            .await?
            .block();
        {
            let mut txn = Txn::new_mut(&mut fs);
            txn.get_block(file_block_no)
                .await?
                .block_mut()?
                .as_bytes_mut()
                .fill(0xee);
            txn.get_empty_block_mut(BlockNo::from_u64(42))?;
            let err = txn.commit().await.unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidData);
        }
        assert!(!fs.block_cache().is_cached(42));
        assert!(
            fs.block_cache()
                .get_block(file_block_no.as_u64())
                .await?
                .block()
                .as_bytes()
                == before_txn.as_bytes()
        );
        assert_eq!(fs.check_err().unwrap_err().kind(), ErrorKind::InvalidData);
        assert_eq!(
            fs.write(Role::System, file, 0, b"after")
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(
            create_test_file(&mut fs, "never").await.unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        let mut buf = [0; BS];
        assert_eq!(
            fs.read(Role::System, file, 0, &mut buf)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(
            fs.stat(Role::System, crate::ROOT_DIR_ID, "persisted")
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
        for _ in 0..2 {
            assert_eq!(fs.flush().await.unwrap_err().kind(), ErrorKind::InvalidData);
        }
        drop(fs);

        let dev = AsyncFileBlockDevice::open(&path).await?;
        let fs = crate::MotorFs::open_with_recovery_policy(Box::new(dev), 16, RequireClean).await?;
        assert_eq!(fs.read(Role::System, file, 0, &mut buf).await?, 6);
        assert_eq!(&buf[..6], b"stable");
        drop(fs);
        std::fs::remove_file(path)
    })
    .unwrap();
}

#[test]
fn queued_flush_reports_checkpoint_failure() {
    use crate::{BlockNo, Txn};
    const TAG: &str = "motor_fs_committer_failure_queued_flush";
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(async {
        let path = Utf8PathBuf::from_path_buf(std::env::temp_dir().join(TAG)).unwrap();
        let mut fs = create_fs(TAG, 256).await?;
        fs.set_error_pct(100).await;
        for range in [2..34, 34..64, 64..65] {
            let mut txn = Txn::new_mut(&mut fs);
            for n in range {
                txn.get_empty_block_mut(BlockNo::from_u64(n))?;
            }
            txn.commit().await?;
        }
        assert_eq!(fs.flush().await.unwrap_err().kind(), ErrorKind::InvalidData);
        drop(fs);
        std::fs::remove_file(path)
    })
    .unwrap();
}

#[test]
fn failed_rotation_rolls_back_truncate_step() {
    use crate::{BLOCK_SIZE as BS, BlockNo, Txn};
    const TAG: &str = "motor_fs_committer_failure_rotation";
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(async {
        let path = Utf8PathBuf::from_path_buf(std::env::temp_dir().join(TAG)).unwrap();
        let mut fs = create_fs(TAG, 1024).await?;
        let big = create_test_file(&mut fs, "big").await?;
        for idx in 0..230_u64 {
            assert_eq!(
                fs.write(Role::System, big, idx * BS as u64, &[0x5a])
                    .await?,
                1
            );
        }
        let initial_big_size = fs.metadata(Role::System, big).await?.size;
        fs.flush().await?;
        fs.set_error_pct(100).await;
        // Fill two queued batches and leave 60/64 slots in the active batch so
        // `do_large_truncate` commits level 0 (+3 blocks -> 63/64) and blocks
        // level 1 (+2 blocks -> 65 >= 64) on rotation behind the failing worker.
        for range in [300..332, 332..362, 362..394, 394..424, 424..456, 456..483] {
            let mut txn = Txn::new_mut(&mut fs);
            for n in range {
                txn.get_empty_block_mut(BlockNo::from_u64(n))?;
            }
            txn.commit().await?;
        }
        assert_eq!(
            fs.resize(Role::System, big, BS as u64 + 16)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
        let big_block = fs
            .block_cache()
            .get_block(crate::EntryIdInternal::from(big).block_no())
            .await?;
        let big_size = crate::dir_entry!(big_block).metadata().size;
        drop(big_block);
        assert!(big_size > 2 * BS as u64 && big_size < initial_big_size);
        {
            let mut txn = Txn::new_mut(&mut fs);
            txn.get_empty_block_mut(BlockNo::from_u64(500))?;
            assert_eq!(
                txn.commit().await.unwrap_err().kind(),
                ErrorKind::InvalidData
            );
        }
        assert!(!fs.block_cache().is_cached(500));
        assert_eq!(fs.flush().await.unwrap_err().kind(), ErrorKind::InvalidData);
        drop(fs);
        std::fs::remove_file(path)
    })
    .unwrap();
}

#[test]
fn checkpoint_error_precedes_device_flush_failure() {
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(async {
        let (mut fs, state, path) = flush_test_fs("motor_fs_committer_first_error").await?;
        state.failure.set(Some(Failure::Flush(1)));
        fs.set_error_pct(100).await;
        let file = create_test_file(&mut fs, "first_err").await?;
        assert_eq!(fs.flush().await.unwrap_err().kind(), ErrorKind::InvalidData);
        assert_eq!(fs.check_err().unwrap_err().kind(), ErrorKind::InvalidData);
        assert_eq!(
            fs.write(Role::System, file, 0, b"x")
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(fs.flush().await.unwrap_err().kind(), ErrorKind::InvalidData);
        assert_eq!(state.flushes(), 1);
        drop(fs);
        std::fs::remove_file(path)
    })
    .unwrap();
}

#[test]
fn checkpoint_failure_drains_accepted_writes() {
    use moto_sdk::async_fs::block_cache::CheckpointedBlock;
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(async {
        let (mut fs, state, path) = flush_test_fs("motor_fs_drain_after_failure").await?;
        let stub = fs.block_cache().async_stub();
        let block = fs.block_cache().get_block(0).await?;
        // Model failure partway through building a checkpoint. Both writes
        // are queued, but the cache worker has not run yet.
        state.ops.borrow_mut().clear();
        for n in [10, 12] {
            stub.write_block(n, CheckpointedBlock::new(&block)).await?;
        }
        assert!(state.ops.borrow().is_empty());
        stub.fail_checkpoint(ErrorKind::InvalidData.into());
        assert_eq!(fs.flush().await.unwrap_err().kind(), ErrorKind::InvalidData);
        assert_eq!(state.completed.get(), 2);
        assert_eq!(
            *state.ops.borrow(),
            [
                DeviceOp::Write(10, 1),
                DeviceOp::Write(12, 1),
                DeviceOp::Flush
            ]
        );
        std::fs::remove_file(path)
    })
    .unwrap();
}

#[test]
fn runtime_drop_preserves_unobserved_write_error() -> Result<()> {
    let rt = tokio::runtime::LocalRuntime::new()?;
    let (mut fs, path) = rt.block_on(async {
        let (mut fs, state, path) = flush_test_fs("motor_fs_error_on_shutdown").await?;
        let first_slot = fs.num_blocks() - crate::MAX_BLOCKS_IN_TXN_LOG as u64 + 1;
        state.failure.set(Some(Failure::Submit(first_slot)));
        create_test_file(&mut fs, "pending").await?;
        state.wait_for_failure().await;
        Ok::<_, std::io::Error>((fs, path))
    })?;
    drop(rt);

    assert_eq!(fs.check_err().unwrap_err().to_string(), "submission");
    let err = tokio::runtime::LocalRuntime::new()?
        .block_on(fs.flush())
        .unwrap_err();
    assert_eq!(err.to_string(), "submission");
    std::fs::remove_file(path)
}
