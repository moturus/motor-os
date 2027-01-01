//! Filesystem subsystem unit self-tests (entry IDs, lock manager, mounts,
//! mount config, memfs memory, MBR, block devices, and VirtIO partitions).

use super::{live, memfs, runtime};
use crate::runtime::fs::{
    FS, config, devices, entry_ids, lock_manager, mbr, memory, mounts, stats, virtio_partition,
};
use crate::self_tests::{SelfTest, st_assert, st_assert_eq};
use moto_sdk::async_fs::{
    AccessPermissions, AsyncBlockDevice, EntryKind, FileSystem, ROOT_ID, Role, RolePermissions,
};
use moto_sdk::async_runtime::channel;
use moto_sdk::iobuf::VirtioIoBuf;
use moto_sdk::sys_io::api_fs::{self, MountBlockSource, MountKind};
use std::io::ErrorKind;
use std::rc::Rc;
use std::task::Poll;

pub(super) const TESTS: &[SelfTest] = &[
    ("fs::entry_ids", entry_ids_codecs),
    (
        "fs::lock_manager::compatibility_fifo_and_shared_batching",
        lock_compatibility_fifo_and_shared_batching,
    ),
    (
        "fs::lock_manager::disconnect_releases_and_cancels",
        lock_disconnect_releases_and_cancels,
    ),
    (
        "fs::lock_manager::finds_stale_holder_and_waiter",
        lock_finds_stale_holder_and_waiter,
    ),
    (
        "fs::lock_manager::release_rejects_queued_owner",
        lock_release_rejects_queued_owner,
    ),
    (
        "fs::lock_manager::queued_owner_cannot_queue_twice",
        lock_queued_owner_cannot_queue_twice,
    ),
    (
        "fs::lock_manager::per_connection_limits_and_cleanup",
        lock_per_connection_limits_and_cleanup,
    ),
    (
        "fs::lock_manager::cancel_queued_granted_and_starting",
        lock_cancel_queued_granted_and_starting,
    ),
    ("fs::mounts", mounts_check),
    ("fs::mount_config", mount_config),
    ("fs::disk_mount_config", disk_mount_config),
    ("fs::memfs_memory", memfs_memory),
    ("fs::mbr_extents", mbr_extents),
    ("fs::block_sources", block_sources),
    ("fs::partition_bounds", partition_bounds),
];

fn entry_ids_round_trips(codec: &entry_ids::EntryIds) -> Result<(), String> {
    let ids = [
        0,
        1,
        1 << 63,
        1 << 64,
        1 << 127,
        u128::MAX,
        codec.mask,
        !codec.mask,
    ];
    st_assert_eq!(codec.encode(0), 0);
    st_assert_eq!(codec.decode(0), 0);
    for id in ids.into_iter().chain(1..4096) {
        let wire = codec.encode(id);
        st_assert_eq!(wire == 0, id == 0);
        st_assert_eq!(codec.decode(wire), id);
        st_assert_eq!(codec.encode(codec.decode(id)), id);
    }
    Ok(())
}

fn entry_ids_codecs() -> Result<(), String> {
    for mask in [1, 1 << 127, u128::MAX, 0x123456789abcdef] {
        let xor = entry_ids::EntryIds { keys: None, mask };
        st_assert_eq!(xor.encode(mask), mask);
        st_assert_eq!(xor.decode(mask), mask);
        st_assert_eq!(
            xor.encode(!mask),
            if mask == u128::MAX { 0 } else { u128::MAX }
        );
        entry_ids_round_trips(&xor)?;
    }
    if entry_ids::aes_available() {
        // NIST AES_Core128.pdf, first ECB block. The literals spell bytes
        // in publication order; IDs interpret those bytes as little-endian.
        let key = 0x2b7e151628aed2a6abf7158809cf4f3cu128.to_be_bytes();
        let plain = u128::from_le_bytes(0x6bc1bee22e409f96e93d7e117393172au128.to_be_bytes());
        let cipher = u128::from_le_bytes(0x3ad77bb40d7a3660a89ecaf32466ef97u128.to_be_bytes());
        let keys = unsafe { entry_ids::AesKeys::new(key) };
        st_assert_eq!(unsafe { keys.encrypt(plain) }, cipher);
        st_assert_eq!(unsafe { keys.decrypt(cipher) }, plain);
        let mask = unsafe { keys.encrypt(0) };
        let aes = entry_ids::EntryIds {
            keys: Some(keys),
            mask,
        };
        st_assert_eq!(aes.encode(plain), cipher ^ mask);
        st_assert!(aes.encode(plain) != plain);
        entry_ids_round_trips(&aes)?;
    }
    Ok(())
}

fn req(entry: u128, connection: u64, open: u64, request_id: u64) -> lock_manager::LockRequest {
    lock_manager::LockRequest {
        entry,
        connection,
        open,
        request_id,
    }
}

fn acq(
    m: &mut lock_manager::LockManager<u64>,
    entry: u128,
    conn: u64,
    open: u64,
    id: u64,
    mode: lock_manager::Mode,
    blocking: bool,
) -> lock_manager::Acquire<u64> {
    m.acquire(req(entry, conn, open, id), mode, blocking, id)
}

fn lock_compatibility_fifo_and_shared_batching() -> Result<(), String> {
    use lock_manager::{Acquire, LockManager, Mode};
    let mut m = LockManager::default();
    st_assert_eq!(
        acq(&mut m, 1, 1, 1, 1, Mode::Shared, true),
        Acquire::Granted
    );
    st_assert_eq!(
        acq(&mut m, 1, 2, 2, 2, Mode::Shared, true),
        Acquire::Granted
    );
    st_assert_eq!(
        acq(&mut m, 1, 3, 3, 3, Mode::Exclusive, true),
        Acquire::Queued
    );
    st_assert_eq!(
        acq(&mut m, 1, 4, 4, 4, Mode::Shared, false),
        Acquire::WouldBlock
    );
    st_assert_eq!(m.release(1, 1, 1), Ok(vec![]));
    st_assert_eq!(m.release(1, 2, 2), Ok(vec![3]));
    st_assert_eq!(acq(&mut m, 1, 4, 4, 4, Mode::Shared, true), Acquire::Queued);
    st_assert_eq!(acq(&mut m, 1, 5, 5, 5, Mode::Shared, true), Acquire::Queued);
    st_assert_eq!(m.release(1, 3, 3), Ok(vec![4, 5]));
    Ok(())
}

fn lock_disconnect_releases_and_cancels() -> Result<(), String> {
    use lock_manager::{Acquire, LockManager, Mode};
    let mut m = LockManager::default();
    st_assert_eq!(
        acq(&mut m, 1, 1, 1, 1, Mode::Exclusive, true),
        Acquire::Granted
    );
    st_assert_eq!(
        acq(&mut m, 1, 2, 2, 2, Mode::Exclusive, true),
        Acquire::Queued
    );
    st_assert_eq!(
        acq(&mut m, 1, 3, 3, 3, Mode::Exclusive, true),
        Acquire::Queued
    );
    st_assert!(m.disconnect(2).is_empty());
    st_assert_eq!(m.disconnect(1), vec![3]);
    st_assert!(m.owns(1, 3, 3));
    Ok(())
}

fn lock_finds_stale_holder_and_waiter() -> Result<(), String> {
    use lock_manager::{Acquire, LockManager, Mode};
    let mut m = LockManager::default();
    st_assert_eq!(
        acq(&mut m, 1, 1, 1, 1, Mode::Exclusive, true),
        Acquire::Granted
    );
    st_assert_eq!(
        acq(&mut m, 1, 2, 2, 2, Mode::Exclusive, true),
        Acquire::Queued
    );
    st_assert_eq!(acq(&mut m, 1, 3, 3, 3, Mode::Shared, true), Acquire::Queued);

    st_assert_eq!(
        m.find_connection_if_contended(1, Mode::Exclusive, |connection| {
            Ok::<_, String>(connection == 2)
        }),
        Ok(Some(2))
    );
    st_assert!(m.disconnect(2).is_empty());
    st_assert_eq!(
        m.find_connection_if_contended(1, Mode::Exclusive, |connection| {
            Ok::<_, String>(connection == 1)
        }),
        Ok(Some(1))
    );
    st_assert_eq!(m.disconnect(1), vec![3]);
    st_assert!(m.owns(1, 3, 3));

    let mut predicate_calls = 0;
    st_assert_eq!(
        m.find_connection_if_contended(1, Mode::Shared, |_| {
            predicate_calls += 1;
            Ok::<_, String>(false)
        }),
        Ok(None)
    );
    st_assert_eq!(predicate_calls, 0);
    st_assert_eq!(
        m.find_connection_if_contended(1, Mode::Exclusive, |_| {
            Err::<bool, _>("liveness query failed".to_owned())
        }),
        Err("liveness query failed".to_owned())
    );
    st_assert!(m.owns(1, 3, 3));
    Ok(())
}

fn lock_release_rejects_queued_owner() -> Result<(), String> {
    use lock_manager::{Acquire, LockManager, Mode, ReleaseError};
    let mut m = LockManager::default();
    st_assert_eq!(
        acq(&mut m, 1, 1, 1, 1, Mode::Exclusive, true),
        Acquire::Granted
    );
    st_assert_eq!(
        acq(&mut m, 1, 2, 2, 2, Mode::Exclusive, true),
        Acquire::Queued
    );

    st_assert_eq!(m.release(1, 2, 2), Err(ReleaseError::AcquisitionPending));
    st_assert_eq!(m.release(1, 1, 1), Ok(vec![2]));
    st_assert!(m.owns(1, 2, 2));
    Ok(())
}

fn lock_queued_owner_cannot_queue_twice() -> Result<(), String> {
    use lock_manager::{Acquire, LockManager, Mode};
    let mut m = LockManager::default();
    st_assert_eq!(
        acq(&mut m, 1, 1, 1, 1, Mode::Exclusive, true),
        Acquire::Granted
    );
    st_assert_eq!(
        acq(&mut m, 1, 2, 2, 2, Mode::Exclusive, true),
        Acquire::Queued
    );
    st_assert_eq!(
        acq(&mut m, 1, 2, 2, 3, Mode::Shared, true),
        Acquire::AlreadyOwned(3)
    );

    st_assert_eq!(m.release(1, 1, 1), Ok(vec![2]));
    st_assert_eq!(m.release(1, 2, 2), Ok(vec![]));
    st_assert!(!m.owns(1, 2, 2));
    Ok(())
}

fn lock_per_connection_limits_and_cleanup() -> Result<(), String> {
    use lock_manager::{
        Acquire, LockManager, MAX_LOCKS_PER_CONNECTION, MAX_QUEUED_PER_CONNECTION, Mode,
    };

    let mut m = LockManager::default();
    let cap = MAX_LOCKS_PER_CONNECTION as u64;
    let qcap = MAX_QUEUED_PER_CONNECTION as u64;

    // Fill connection 1 to MAX_LOCKS_PER_CONNECTION across distinct entries.
    for i in 1..=cap {
        st_assert_eq!(
            acq(&mut m, i as u128, 1, i, i, Mode::Exclusive, false),
            Acquire::Granted
        );
    }
    st_assert_eq!(
        acq(&mut m, 9999, 1, cap + 1, 77, Mode::Shared, false),
        Acquire::LimitReached(77)
    );
    st_assert_eq!(
        acq(&mut m, 1, 1, 1, 88, Mode::Exclusive, false),
        Acquire::AlreadyOwned(88)
    );

    // Contended try-lock reports WouldBlock even at the connection cap.
    st_assert_eq!(
        acq(&mut m, 8000, 2, 1, 1, Mode::Exclusive, false),
        Acquire::Granted
    );
    st_assert_eq!(
        acq(&mut m, 8000, 1, cap + 2, 2, Mode::Exclusive, false),
        Acquire::WouldBlock
    );

    // Double-release on an unheld lock must not free an extra slot.
    st_assert_eq!(m.release(1, 1, 1), Ok(vec![]));
    st_assert_eq!(m.release(1, 1, 1), Ok(vec![]));
    st_assert_eq!(
        acq(&mut m, 9999, 1, cap + 1, 77, Mode::Shared, false),
        Acquire::Granted
    );
    st_assert_eq!(
        acq(&mut m, 9998, 1, cap + 2, 78, Mode::Shared, false),
        Acquire::LimitReached(78)
    );

    // Queued cap and held+queued accounting across promotion.
    let mut m = LockManager::default();
    st_assert_eq!(
        acq(&mut m, 1, 1, 1, 1, Mode::Exclusive, false),
        Acquire::Granted
    );
    for i in 1..=qcap {
        st_assert_eq!(acq(&mut m, 1, 2, i, i, Mode::Shared, true), Acquire::Queued);
    }
    st_assert_eq!(
        acq(&mut m, 1, 2, qcap + 1, 999, Mode::Shared, true),
        Acquire::LimitReached(999)
    );
    for i in (qcap + 1)..=cap {
        st_assert_eq!(
            acq(&mut m, i as u128, 2, i, i, Mode::Exclusive, false),
            Acquire::Granted
        );
    }
    st_assert_eq!(
        acq(&mut m, 9999, 2, cap + 1, 1000, Mode::Exclusive, false),
        Acquire::LimitReached(1000)
    );

    // Promoting all queued shared waiters preserves held + queued == cap.
    let promoted = m.release(1, 1, 1).unwrap();
    st_assert_eq!(promoted.len(), MAX_QUEUED_PER_CONNECTION);
    st_assert_eq!(
        acq(&mut m, 9999, 2, cap + 1, 1001, Mode::Exclusive, false),
        Acquire::LimitReached(1001)
    );

    // Disconnecting releases every held slot so the connection starts fresh.
    st_assert!(m.disconnect(2).is_empty());
    st_assert_eq!(
        acq(&mut m, 1, 2, 1, 1, Mode::Exclusive, false),
        Acquire::Granted
    );
    Ok(())
}

fn lock_cancel_queued_granted_and_starting() -> Result<(), String> {
    use lock_manager::{
        Acquire::*,
        BeginError, LockManager, MAX_LOCKS_PER_CONNECTION, MAX_QUEUED_PER_CONNECTION,
        Mode::{Exclusive as X, Shared as S},
    };

    // Pre-acquire `starting`: duplicate, cancel across unrelated release, disconnect.
    let mut m = LockManager::default();
    st_assert_eq!(m.begin_acquire(req(1, 1, 1, 50)), Ok(()));
    st_assert_eq!(
        m.begin_acquire(req(1, 1, 1, 50)),
        Err(BeginError::Duplicate)
    );
    st_assert_eq!(acq(&mut m, 2, 1, 2, 51, X, false), Granted);
    st_assert_eq!(m.release(2, 1, 2), Ok(vec![]));
    st_assert_eq!(m.cancel(req(1, 1, 1, 50)), (None, vec![]));
    st_assert!(m.finish_acquire(req(1, 1, 1, 50)));
    st_assert_eq!(m.begin_acquire(req(1, 1, 1, 52)), Ok(()));
    st_assert!(!m.finish_acquire(req(1, 1, 1, 52)));
    st_assert_eq!(m.begin_acquire(req(1, 1, 1, 53)), Ok(()));
    st_assert!(m.disconnect(1).is_empty());
    st_assert!(m.finish_acquire(req(1, 1, 1, 53)));

    // Queued cancel & disconnect behind Shared holder promote Shared waiters.
    st_assert_eq!(acq(&mut m, 1, 1, 1, 1, S, true), Granted);
    st_assert_eq!(acq(&mut m, 1, 2, 2, 2, X, true), Queued);
    st_assert_eq!(acq(&mut m, 1, 3, 3, 3, S, true), Queued);
    st_assert_eq!(acq(&mut m, 1, 4, 4, 4, X, true), Queued);
    st_assert_eq!(acq(&mut m, 1, 5, 5, 5, S, true), Queued);
    st_assert_eq!(m.cancel(req(1, 2, 2, 99)), (None, vec![]));
    st_assert_eq!(m.cancel(req(1, 2, 2, 0)), (None, vec![]));
    st_assert_eq!(m.cancel(req(1, 2, 2, 2)), (Some(2), vec![3]));
    st_assert_eq!(m.disconnect(4), vec![5]);
    st_assert!(m.owns(1, 1, 1) && m.owns(1, 3, 3) && m.owns(1, 5, 5));

    // Granted cancel & release_request require matching request_id.
    let mut m = LockManager::default();
    st_assert_eq!(acq(&mut m, 1, 1, 1, 10, X, true), Granted);
    st_assert_eq!(acq(&mut m, 1, 2, 1, 20, X, true), Queued);
    st_assert_eq!(m.cancel(req(1, 1, 1, 9)), (None, vec![]));
    st_assert_eq!(m.cancel(req(1, 1, 1, 10)), (None, vec![20]));
    st_assert_eq!(m.release(1, 2, 1), Ok(vec![]));
    st_assert_eq!(acq(&mut m, 1, 2, 1, 21, S, true), Granted);
    st_assert!(m.release_request(req(1, 2, 1, 20)).is_empty());
    st_assert_eq!(m.cancel(req(1, 2, 1, 20)), (None, vec![]));
    st_assert!(m.owns(1, 2, 1));
    st_assert_eq!(m.cancel(req(1, 2, 1, 21)), (None, vec![]));
    st_assert!(!m.owns(1, 2, 1));

    // Cancelling a queued waiter or held lock frees its slot.
    let (cap, qcap) = (
        MAX_LOCKS_PER_CONNECTION as u64,
        MAX_QUEUED_PER_CONNECTION as u64,
    );
    st_assert_eq!(acq(&mut m, 1, 1, 1, 1, X, false), Granted);
    for i in 1..=qcap {
        st_assert_eq!(acq(&mut m, 1, 2, i, i, S, true), Queued);
    }
    st_assert_eq!(m.cancel(req(1, 2, 1, 1)), (Some(1), vec![]));
    st_assert_eq!(acq(&mut m, 1, 2, qcap + 1, qcap + 1, S, true), Queued);
    for i in 1..=cap {
        st_assert_eq!(acq(&mut m, 100 + i as u128, 3, i, i, X, false), Granted);
    }
    st_assert_eq!(m.cancel(req(101, 3, 1, 1)), (None, vec![]));
    st_assert_eq!(acq(&mut m, 999, 3, cap + 1, cap + 1, X, false), Granted);
    Ok(())
}

fn mounts_check() -> std::result::Result<(), String> {
    moto_sdk::async_runtime::LocalRuntime::new()
        .block_on(async {
            use mounts::{
                LOCAL_MASK, MAX_MOUNT_ID, MountPoint, disk_free, disk_usage, flush, info, join,
                split, stat_path,
            };
            st_assert_eq!(disk_usage(10, 4), Some(6 * 4096));
            st_assert_eq!(disk_usage(10, 11), None);
            st_assert_eq!(disk_usage(u64::MAX, 0), None);
            st_assert_eq!(disk_free(10, 4), Some(4 * 4096));
            st_assert_eq!(disk_free(10, 11), None);
            st_assert_eq!(disk_free(u64::MAX, u64::MAX), None);
            let checked = async {
                for mount in [0, 1, 65535, 65536, MAX_MOUNT_ID] {
                    for local in [0, 1, 1 << 64, LOCAL_MASK] {
                        if split(join(mount, local)) != (mount, local) {
                            return Err(std::io::Error::other("mount packing"));
                        }
                    }
                }
                let runtime = runtime()?;
                let root = runtime.root()?;
                let shadowed = root
                    .write()
                    .await?
                    .create_entry(
                        Role::System,
                        ROOT_ID,
                        EntryKind::Directory,
                        "mounted",
                        RolePermissions::all(AccessPermissions::Rwx),
                    )
                    .await?;
                root.check_local(shadowed)?;
                let id = runtime.mounts.borrow_mut().insert(
                    memfs(1 << 20)?,
                    MountPoint {
                        mount: 0,
                        shadowed,
                        path: "/mounted".into(),
                    },
                )?;
                let canonical = join(id, ROOT_ID);
                if root.export(shadowed)? != canonical
                    || runtime.resolve(shadowed)?.id != canonical
                    || stat_path(&runtime.mounts, Role::None, "/mounted").await?.0 != canonical
                {
                    return Err(std::io::Error::other("mount aliases"));
                }
                let forwarded = runtime.resolve(canonical)?.namespace_entry()?;
                if forwarded.mount != 0
                    || forwarded.local != shadowed
                    || forwarded.read().await?.name(Role::None, shadowed).await? != "mounted"
                {
                    return Err(std::io::Error::other("name forwarding"));
                }
                Ok((runtime, root, id, shadowed))
            }
            .await
            .map_err(|err: std::io::Error| err.to_string())?;
            let (runtime, root, id, shadowed) = checked;
            st_assert_eq!(
                runtime.resolve(join(id + 1, 0)).err().unwrap().kind(),
                ErrorKind::InvalidInput
            );
            st_assert!(!runtime.mounts.borrow().find(0).unwrap().corrupted);

            // A queued accessor must recheck quarantine after acquiring its guard.
            let entry = runtime
                .resolve(join(id, 0))
                .map_err(|err| err.to_string())?;
            let forwarded = runtime
                .resolve(entry.id)
                .unwrap()
                .namespace_entry()
                .unwrap();
            let writer = entry.write().await.map_err(|err| err.to_string())?;
            let mut pending = core::pin::pin!(entry.read());
            st_assert!(
                core::future::poll_fn(|cx| Poll::Ready(pending.as_mut().poll(cx).is_pending()))
                    .await
            );
            st_assert_eq!(
                entry.check_local(1 << 112).unwrap_err().kind(),
                ErrorKind::InvalidData
            );
            drop(writer);
            st_assert_eq!(pending.await.err().unwrap().kind(), ErrorKind::InvalidData);
            st_assert_eq!(
                forwarded.read().await.err().unwrap().kind(),
                ErrorKind::InvalidData
            );
            live::quarantined_read(&runtime, entry.id).await?;
            st_assert_eq!(
                root.export(shadowed).unwrap_err().kind(),
                ErrorKind::InvalidData
            );
            st_assert_eq!(
                runtime.resolve(shadowed).err().unwrap().kind(),
                ErrorKind::InvalidData
            );
            let record = info(&runtime.mounts, 1)
                .await
                .map_err(|err| err.to_string())?;
            st_assert!(
                record.corrupted
                    && record.used.is_none()
                    && record.cap.is_none()
                    && record.entries.is_none()
            );
            st_assert_eq!(
                flush(&runtime.mounts).await.unwrap_err().kind(),
                ErrorKind::InvalidData
            );
            st_assert!(root.read().await.is_ok());

            // Conversely, a corrupted parent blocks forwarding but leaves already
            // known IDs on another healthy mount usable.
            let healthy = runtime
                .mounts
                .borrow_mut()
                .insert(
                    memfs(1 << 20).map_err(|err| err.to_string())?,
                    MountPoint {
                        mount: 0,
                        shadowed: shadowed + 1,
                        path: "/other".into(),
                    },
                )
                .map_err(|err| err.to_string())?;
            let alias = runtime
                .resolve(shadowed + 1)
                .map_err(|err| err.to_string())?;
            st_assert_eq!(
                root.check_local(1 << 56).unwrap_err().kind(),
                ErrorKind::InvalidData
            );
            st_assert_eq!(
                alias.read().await.err().unwrap().kind(),
                ErrorKind::InvalidData
            );
            st_assert!(
                runtime
                    .resolve(join(healthy, 0))
                    .unwrap()
                    .read()
                    .await
                    .is_ok()
            );
            st_assert_eq!(
                runtime
                    .resolve(join(healthy, 0))
                    .unwrap()
                    .namespace_entry()
                    .err()
                    .unwrap()
                    .kind(),
                ErrorKind::InvalidData
            );
            st_assert_eq!(
                runtime
                    .root_fs()
                    .read_root_file("/system/cfg/sys-net.toml")
                    .await
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidData
            );
            st_assert!(stats::entries(&runtime).await.iter().all(|metric| {
                ![1000, 1001, 1002, 1003, 1004, 1017, 1028, 1029, 1030].contains(&metric.metric)
            }));

            let runtime = super::runtime().map_err(|err| err.to_string())?;
            runtime.mounts.borrow_mut().next_id = MAX_MOUNT_ID + 1;
            st_assert_eq!(
                runtime
                    .mounts
                    .borrow_mut()
                    .insert(
                        memfs(1 << 20).map_err(|err| err.to_string())?,
                        MountPoint {
                            mount: 0,
                            shadowed: 1,
                            path: "/full".into(),
                        },
                    )
                    .unwrap_err()
                    .kind(),
                ErrorKind::StorageFull
            );
            Ok(())
        })
        .map_err(|err: String| err)
}

fn parse_mount_config(text: &str) -> std::io::Result<Vec<config::ValidatedMount>> {
    parse_mount_config_with(
        text,
        Some(MountBlockSource {
            device: 0,
            partition: Some(3),
        }),
        4096,
    )
}

fn parse_mount_config_with(
    text: &str,
    root_source: Option<MountBlockSource>,
    budget: usize,
) -> std::io::Result<Vec<config::ValidatedMount>> {
    let parsed = config::parse(text, root_source, budget)?;
    parsed.mounts.into_iter().collect()
}

fn disk_mount_config() -> Result<(), String> {
    use config::Backend;
    let entry = |path: &str, device: u32, fields: &str| {
        format!("[[mount]]\ntype='motor-fs'\npath='{path}'\ndevice={device}\n{fields}\n")
    };
    for fields in [
        "partition=0",
        "partition=5",
        "partition=-1",
        "partition=1.0",
        "cache_mb=0",
        "cache_mb=-1",
        "cache_mb='1'",
        "cache_mb=1.0",
        "cache_mb=9223372036854775807",
        "read_only=1",
        "max_size='1M'",
        "mode='rwxrwxrwx'",
        "unknown=1",
    ] {
        st_assert!(
            parse_mount_config(&entry("/named", 1, fields))
                .is_err_and(|error| error.to_string().contains("/named"))
        );
    }
    for cfg in [
        "[[mount]]\ntype='motor-fs'\npath='/a'",
        "[[mount]]\ntype='motor-fs'\npath='/a'\ndevice=-1",
        "[[mount]]\ntype='memfs'\npath='/a'\ndevice=1",
        "[[mount]]\ntype='memfs'\npath='/a'\ncache_mb=1",
        "[[mount]]\ntype='memfs'\npath='/a'\nread_only=false",
        "[root]\nunknown=true",
        "[root]\nread_only='true'",
        "[root]\ncache_mb=1",
    ] {
        st_assert!(parse_mount_config(cfg).is_err());
    }
    for pair in [
        entry("/a", 0, "partition=3"),
        entry("/a", 0, ""),
        entry("/a", 1, "partition=1") + &entry("/b", 1, "partition=1"),
        entry("/a", 1, "") + &entry("/b", 1, "partition=1"),
        entry("/a", 1, "partition=1") + &entry("/b", 1, ""),
    ] {
        st_assert!(parse_mount_config(&pair).is_err());
    }
    st_assert!(
        parse_mount_config(&(entry("/a", 0, "partition=4") + &entry("/a/b", 1, ""))).is_ok()
    );
    let bare_root = Some(MountBlockSource {
        device: 0,
        partition: None,
    });
    st_assert!(parse_mount_config_with(&entry("/a", 0, "partition=1"), bare_root, 4096).is_err());

    let two = entry("/a", 1, "") + &entry("/b", 2, "partition=4");
    for budget in [1024, 4096] {
        let mounts = parse_mount_config_with(&two, None, budget).unwrap();
        for mount in mounts {
            st_assert!(
                matches!(mount.backend, Backend::MotorFs { cache_blocks, .. } if cache_blocks == budget / 2)
            );
        }
    }
    let overridden = entry("/a", 1, "cache_mb=32") + &entry("/b", 2, "");
    let mounts = parse_mount_config(&overridden).unwrap();
    st_assert!(matches!(
        mounts[0].backend,
        Backend::MotorFs {
            cache_blocks: 8192,
            ..
        }
    ));
    st_assert!(matches!(
        mounts[1].backend,
        Backend::MotorFs {
            cache_blocks: 2048,
            ..
        }
    ));
    let four: String = (1..=4)
        .map(|device| entry(&format!("/m{device}"), device, ""))
        .collect();
    st_assert!(parse_mount_config_with(&four, None, 1024).is_ok());
    st_assert!(parse_mount_config_with(&(four + &entry("/fifth", 5, "")), None, 1024).is_err());

    let root = "[root]\nread_only=true\n";
    st_assert!(parse_mount_config(root).is_err());
    for bad in [
        entry("/system/logs/child", 1, ""),
        entry("/system/logs", 1, "read_only=true"),
    ] {
        st_assert!(parse_mount_config(&(root.to_owned() + &bad)).is_err());
    }
    for logs in [
        "[[mount]]\ntype='memfs'\npath='/system/logs'\n".to_owned(),
        entry("/system/logs", 1, ""),
    ] {
        st_assert!(
            config::parse(&(root.to_owned() + &logs), None, 4096)
                .unwrap()
                .root_read_only
        );
    }
    Ok(())
}

fn mount_config() -> Result<(), String> {
    use config::{Backend, Size, ValidatedMount, load, mount_one, size};
    for path in [
        "/",
        "relative",
        "/a/",
        "//a",
        "/a//b",
        "/a/./b",
        "/a/../b",
        "/system",
        "/system/cfg",
        "/system/cfg/libc",
    ] {
        st_assert!(parse_mount_config(&format!("[[mount]]\ntype='memfs'\npath='{path}'")).is_err());
    }
    for cfg in [
        "[[mount]]\ntype='other'\npath='/a'",
        "[[mount]]\ntype='memfs'\npath='/a'\nunknown=1",
        "[[mount]]\ntype='memfs'\npath='/a'\nmax_size=-1",
        "[[mount]]\ntype='memfs'\npath='/a'\nmax_size='18446744073709551615G'",
        "[[mount]]\ntype='memfs'\npath='/a'\nmode='r--rwxrwx'",
        "[[mount]]\ntype='memfs'\npath='/a/b'\n[[mount]]\ntype='memfs'\npath='/a'",
        "[[mount]]\ntype='memfs'\npath='/a'\n[[mount]]\ntype='memfs'\npath='/a'",
    ] {
        st_assert!(parse_mount_config(cfg).is_err());
    }
    // Errors in an entry name it.
    for value in [
        "max_size='12X'",
        "mode='rwx'",
        "max_size=-1",
        "mode=123",
        "unknown=1",
    ] {
        st_assert!(
            parse_mount_config(&format!("[[mount]]\ntype='memfs'\npath='/named'\n{value}"))
                .is_err_and(|err| err.to_string().contains("/named"))
        );
    }
    st_assert!(
        parse_mount_config("[[mount]]\ntype='memfs'\npath='/a'\n[[mount]]\ntype='memfs'\npath=5")
            .is_err_and(|err| err.to_string().contains("mount #2:"))
    );
    st_assert!(
        parse_mount_config(&format!(
            "[[mount]]\ntype='memfs'\npath='/{}'",
            "a".repeat(1024)
        ))
        .is_err()
    );
    let many: String = (0..256)
        .map(|i| format!("[[mount]]\ntype='memfs'\npath='/m{i}'\n"))
        .collect();
    st_assert!(parse_mount_config(&many).is_err());
    st_assert!(parse_mount_config(&many[..many.rfind("[[mount]]").unwrap()]).is_ok());
    let valid = parse_mount_config(
        "[[mount]]\ntype='memfs'\npath='/system/cfg2'\nmax_size='64M'\nmode='rwxr-x---'",
    )
    .map_err(|err| err.to_string())?;
    st_assert!(
        matches!(valid[0].backend, Backend::MemFs { max_size: Some(cap), .. } if cap == 64 << 20)
    );
    for (path, expected) in [
        ("/system", true),
        ("/system/tmp", true),
        ("/user", true),
        ("/user/data/nested", true),
        ("/", false),
        ("/system2", false),
        ("/username", false),
        ("/none/system", false),
    ] {
        st_assert_eq!(mounts::is_protected_tree_path(path), expected);
    }
    for bad in [
        "[[mount]]\ntype='memfs'\npath='/system/tmp'\nmode='rwxrwxrwx'",
        "[[mount]]\ntype='memfs'\npath='/user/tmp'\nmode='rw-rw-rw-'",
        "[[mount]]\ntype='memfs'\npath='/user/data'\nmode='rwxrwxrwx'",
    ] {
        st_assert!(parse_mount_config(bad).is_err());
    }
    for ok in [
        "[[mount]]\ntype='memfs'\npath='/user/tmp'\nmode='rwxrwxr-x'",
        "[[mount]]\ntype='memfs'\npath='/none/tmp'\nmode='rwxrwxrwx'",
        "[[mount]]\ntype='memfs'\npath='/username'\nmode='rwxrwxrwx'",
    ] {
        st_assert!(parse_mount_config(ok).is_ok());
    }
    for (value, expected) in [("1024", 1024), ("2K", 2048), ("3G", 3 << 30)] {
        st_assert_eq!(size(Size::Text(value.into())).unwrap(), expected);
    }
    st_assert!(
        parse_mount_config(
            "[[mount]]\ntype='memfs'\npath='/a'\n[[mount]]\ntype='memfs'\npath='/a/b'"
        )
        .is_ok()
    );
    st_assert!(
        parse_mount_config(
            "[[mount]]\ntype='memfs'\npath='/ab'\n[[mount]]\ntype='memfs'\npath='/a'"
        )
        .is_ok()
    );

    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let runtime = runtime().map_err(|err| err.to_string())?;
        let mut devices = devices::Devices::new(Vec::new(), runtime.fs_stats.clone());
        load(&runtime.mounts, &runtime.free_caches, &mut devices)
            .await
            .map_err(|err| err.to_string())?;
        st_assert_eq!(runtime.mounts.borrow().iter().count(), 1);
        let root = runtime.root().map_err(|err| err.to_string())?;
        let parent_mode = RolePermissions::new(
            AccessPermissions::Rwx,
            AccessPermissions::Rx,
            AccessPermissions::R,
        );
        let point = root
            .write()
            .await
            .map_err(|err| err.to_string())?
            .create_entry(
                Role::System,
                ROOT_ID,
                EntryKind::Directory,
                "a",
                parent_mode,
            )
            .await
            .map_err(|err| err.to_string())?;
        root.check_local(point).map_err(|err| err.to_string())?;
        root.write()
            .await
            .map_err(|err| err.to_string())?
            .create_entry(Role::System, point, EntryKind::Directory, "b", parent_mode)
            .await
            .map_err(|err| err.to_string())?;
        mount_one(
            &runtime.mounts,
            &runtime.free_caches,
            ValidatedMount {
                path: "/a".into(),
                backend: Backend::MemFs {
                    max_size: Some(4096),
                    mode: None,
                },
            },
            Role::System,
        )
        .await
        .map_err(|err| err.to_string())?;
        let point = runtime.resolve(point).map_err(|err| err.to_string())?;
        st_assert_eq!(
            point
                .read()
                .await
                .unwrap()
                .metadata(Role::System, point.local)
                .await
                .unwrap()
                .permissions()
                .unwrap(),
            parent_mode
        );
        st_assert_eq!(
            mount_one(
                &runtime.mounts,
                &runtime.free_caches,
                ValidatedMount {
                    path: "/a/b".into(),
                    backend: Backend::MemFs {
                        max_size: None,
                        mode: None,
                    },
                },
                Role::System,
            )
            .await
            .unwrap_err()
            .kind(),
            ErrorKind::NotFound
        );
        // Inherited `rwxrwxrwx` shadowed mode under `/user` is rejected;
        // explicit non-None-writable `mode` succeeds.
        let user = root
            .write()
            .await
            .map_err(|err| err.to_string())?
            .create_entry(
                Role::System,
                ROOT_ID,
                EntryKind::Directory,
                "user",
                RolePermissions::new(
                    AccessPermissions::Rwx,
                    AccessPermissions::Rwx,
                    AccessPermissions::Rx,
                ),
            )
            .await
            .map_err(|err| err.to_string())?;
        root.write()
            .await
            .map_err(|err| err.to_string())?
            .create_entry(
                Role::System,
                user,
                EntryKind::Directory,
                "bad",
                RolePermissions::all(AccessPermissions::Rwx),
            )
            .await
            .map_err(|err| err.to_string())?;
        st_assert_eq!(
            mount_one(
                &runtime.mounts,
                &runtime.free_caches,
                ValidatedMount {
                    path: "/user/bad".into(),
                    backend: Backend::MemFs {
                        max_size: Some(4096),
                        mode: None,
                    },
                },
                Role::System,
            )
            .await
            .unwrap_err()
            .kind(),
            ErrorKind::InvalidInput
        );
        mount_one(
            &runtime.mounts,
            &runtime.free_caches,
            ValidatedMount {
                path: "/user/bad".into(),
                backend: Backend::MemFs {
                    max_size: Some(4096),
                    mode: Some(parent_mode),
                },
            },
            Role::System,
        )
        .await
        .map_err(|err| err.to_string())?;

        // Mounting needs no `x` on the directory, and a configured mode
        // replaces the shadowed directory's.
        let closed = root
            .write()
            .await
            .map_err(|err| err.to_string())?
            .create_entry(
                Role::System,
                ROOT_ID,
                EntryKind::Directory,
                "closed",
                RolePermissions::all(AccessPermissions::Rw),
            )
            .await
            .map_err(|err| err.to_string())?;
        let configured = RolePermissions::all(AccessPermissions::Rwx);
        mount_one(
            &runtime.mounts,
            &runtime.free_caches,
            ValidatedMount {
                path: "/closed".into(),
                backend: Backend::MemFs {
                    max_size: Some(4096),
                    mode: Some(configured),
                },
            },
            Role::System,
        )
        .await
        .map_err(|err| err.to_string())?;
        let closed = runtime.resolve(closed).map_err(|err| err.to_string())?;
        let mounted = closed
            .read()
            .await
            .map_err(|err| err.to_string())?
            .metadata(Role::System, closed.local)
            .await
            .map_err(|err| err.to_string())?;
        st_assert_eq!(
            mounted.permissions().map_err(|err| err.to_string())?,
            configured
        );
        Ok(())
    })
}

fn memfs_memory() -> Result<(), String> {
    use memory::{FreeCaches, cache_capacity, default_capacity, needs_memory};
    for command in api_fs::CMD_STAT..=api_fs::CMD_GET_MOUNTS {
        st_assert!(!needs_memory(command, MountKind::MotorFs));
        st_assert_eq!(
            needs_memory(command, MountKind::MemFs),
            [
                api_fs::CMD_CREATE_FILE,
                api_fs::CMD_CREATE_DIR,
                api_fs::CMD_WRITE,
                api_fs::CMD_MOVE_ENTRY,
                api_fs::CMD_COPY_FILE_RANGE,
                api_fs::CMD_MOVE_NOREPLACE,
                api_fs::CMD_CREATE_WITH_PERMISSIONS,
            ]
            .contains(&command)
        );
    }
    for (ram, cap, cache) in [
        (16, 8, 2),
        (31, 8, 2),
        (32, 16, 2),
        (63, 32, 2),
        (64, 48, 4),
        (128, 112, 8),
        (256, 240, 16),
        (1024, 1008, 51),
    ] {
        st_assert_eq!(default_capacity(ram << 20) >> 20, cap);
        st_assert_eq!(cache_capacity(ram << 20) >> 20, cache);
    }
    let FS::MemFs(mut fs) = memfs(1 << 20).map_err(|err| err.to_string())? else {
        return Err("memfs fixture".into());
    };
    let entry = fs
        .create_entry_sync(
            Role::None,
            0,
            EntryKind::File,
            "cache",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .map_err(|err| err.to_string())?;
    fs.write_sync(Role::None, entry, 0, &[42; 4096])
        .map_err(|err| err.to_string())?;
    fs.delete_entry_sync(Role::None, entry)
        .map_err(|err| err.to_string())?;
    let caches = FreeCaches::default();
    caches.add(fs.free_block_cache());
    st_assert_eq!(fs.cached_free_bytes(), 4096);
    let mut samples = 0;
    st_assert!(!caches.refused(|| {
        samples += 1;
        moto_sys::LOW_MEMORY_PAGES
    }));
    st_assert_eq!(samples, 1);
    st_assert_eq!(fs.cached_free_bytes(), 4096);
    samples = 0;
    st_assert!(!caches.refused(|| {
        samples += 1;
        moto_sys::LOW_MEMORY_PAGES - u64::from(fs.cached_free_bytes() != 0)
    }));
    st_assert_eq!(samples, 2);
    st_assert_eq!(fs.cached_free_bytes(), 0);
    st_assert!(caches.refused(|| moto_sys::LOW_MEMORY_PAGES - 1));
    st_assert!(!caches.refused(|| moto_sys::LOW_MEMORY_PAGES + 1));
    caches.reclaim(); // Empty and repeated drains free no page twice.

    // BlockCache free-block pools join the same FreeCaches list via weak handles.
    use moto_sdk::async_fs::{
        BLOCK_SIZE,
        block_cache::{BlockCache, CheckpointedBlock},
    };
    struct DummyDevice;

    #[async_trait::async_trait(?Send)]
    impl AsyncBlockDevice for DummyDevice {
        type Completion = core::future::Ready<(Vec<CheckpointedBlock>, std::io::Result<()>)>;

        fn num_blocks(&self) -> u64 {
            4
        }

        async fn read_block<T: AsMut<VirtioIoBuf> + Unpin>(
            &self,
            _: u64,
            mut block: T,
        ) -> (T, std::io::Result<()>) {
            block.as_mut().clear();
            (block, Ok(()))
        }

        async fn write_block<T: AsRef<VirtioIoBuf> + Unpin>(
            &self,
            _: u64,
            block: T,
        ) -> (T, std::io::Result<()>) {
            (block, Ok(()))
        }

        async fn write_blocks_with_completion(
            &self,
            _: u64,
            blocks: Vec<CheckpointedBlock>,
        ) -> std::io::Result<Self::Completion> {
            Ok(core::future::ready((blocks, Ok(()))))
        }

        async fn flush(&self) -> std::io::Result<()> {
            Ok(())
        }
    }

    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let block_cache = BlockCache::new(Box::new(DummyDevice), 1, 2, 1)
            .await
            .map_err(|err| err.to_string())?;
        let handle = block_cache.free_block_cache();
        caches.add(handle.clone());
        let dirty = block_cache
            .get_empty_block(1)
            .map_err(|err| err.to_string())?;
        block_cache.discard_dirty(dirty);
        st_assert_eq!(block_cache.cached_free_bytes(), BLOCK_SIZE as u64);

        caches.reclaim();
        st_assert_eq!(block_cache.cached_free_bytes(), 0);

        drop(block_cache);
        moto_sdk::async_runtime::yield_now().await;
        st_assert!(!handle.is_alive());
        caches.reclaim();
        st_assert!(!handle.release_free_blocks());
        Ok(())
    })
}

fn mbr_extents() -> Result<(), String> {
    use mbr::{ENTRY_SIZE, MBR_SUFFIX, Mbr, TABLE_OFFSET};
    let disk = |entries: &[(usize, u8, u32, u32)]| -> [u8; 512] {
        let mut bytes = [0; 512];
        bytes[510..].copy_from_slice(&MBR_SUFFIX);
        for &(slot, kind, start, length) in entries {
            let offset = TABLE_OFFSET + (slot - 1) * ENTRY_SIZE;
            bytes[offset + 4] = kind;
            bytes[offset + 8..offset + 12].copy_from_slice(&start.to_le_bytes());
            bytes[offset + 12..offset + 16].copy_from_slice(&length.to_le_bytes());
        }
        bytes
    };

    let motor = motor_fs::PARTITION_ID;
    let bytes = disk(&[(1, 0x83, 1, 4), (3, motor, 5, 16), (4, motor, 21, 8)]);
    let table = Mbr::parse(&bytes, 29).unwrap();
    st_assert_eq!(table.first_motor_fs().unwrap().0, 3);
    st_assert_eq!(table.motor_fs(3).unwrap().lba, 5);
    st_assert_eq!(table.motor_fs(4).unwrap().lba, 21);
    for slot in [0, 1, 2, 5, 255] {
        st_assert!(table.motor_fs(slot).is_err());
    }
    st_assert!(Mbr::parse(&bytes[..511], 29).is_err());
    st_assert!(Mbr::parse(&bytes, 28).is_err());
    st_assert!(Mbr::parse(&[0; 512], 29).is_err());
    for (start, length) in [(0, 8), (5, 0), (5, 25), (u32::MAX, 8)] {
        st_assert!(Mbr::parse(&disk(&[(3, motor, start, length)]), 29).is_err());
    }
    for other in [(1, 6), (6, 2), (20, 8)] {
        st_assert!(
            Mbr::parse(&disk(&[(3, motor, 5, 16), (4, 0x83, other.0, other.1)]), 29).is_err()
        );
    }
    // Do not renumber empty slots, or fall through an invalid lowest Motor FS slot.
    let table = Mbr::parse(&disk(&[(2, motor, 1, 7), (4, motor, 8, 8)]), 16).unwrap();
    st_assert!(
        table
            .first_motor_fs()
            .is_err_and(|error| error.to_string().contains("slot 2"))
    );
    st_assert!(table.motor_fs(4).is_ok());
    st_assert!(
        Mbr::parse(&disk(&[(1, 0x83, 1, 8)]), 9)
            .unwrap()
            .first_motor_fs()
            .is_err()
    );
    Ok(())
}

fn block_sources() -> Result<(), String> {
    use devices::{Devices, Source};
    let whole = MountBlockSource {
        device: 0,
        partition: None,
    };
    for sectors in [0, 8, 66 * 8, 67 * 8 + 1] {
        st_assert!(Source::new(whole, 0, sectors, sectors).is_err());
    }
    st_assert!(Source::new(whole, 0, 67 * 8, 67 * 8).is_ok());
    let partition = MountBlockSource {
        device: 1,
        partition: Some(4),
    };
    st_assert!(Source::new(partition, 1, 67 * 8, 67 * 8 + 1).is_ok());
    st_assert!(Source::new(partition, 1, 67 * 8, 67 * 8).is_err());
    st_assert!(Source::new(partition, u64::MAX - 7, 67 * 8, u64::MAX).is_err());
    // A failed earlier function must not renumber later devices.
    let mut devs = Devices::new(
        vec![
            Err(ErrorKind::InvalidData.into()),
            Err(ErrorKind::Unsupported.into()),
        ],
        Rc::new(stats::FsStats::default()),
    );
    st_assert!(
        devs.owner(1)
            .is_err_and(|error| error.kind() == ErrorKind::Unsupported)
    );
    st_assert!(
        devs.owner(0)
            .is_err_and(|error| error.kind() == ErrorKind::InvalidData)
    );
    st_assert!(
        devs.owner(2)
            .is_err_and(|error| error.kind() == ErrorKind::NotFound)
    );
    Ok(())
}

fn partition_bounds() -> Result<(), String> {
    use virtio_partition::{FS_BLOCK_SIZE, VirtioPartition};
    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let (sender, receiver) = channel::channel(4);
        drop(receiver);
        for (offset, sectors) in [(0, 0), (0, 7), (u64::MAX - 7, 8)] {
            st_assert!(
                VirtioPartition::from_virtio_bd(sender.clone(), false, offset, sectors)
                    .await
                    .is_err()
            );
        }
        // Sector-aligned extents need not start at a filesystem-block boundary.
        let device = VirtioPartition::from_virtio_bd(sender, false, 5, 16)
            .await
            .unwrap();
        st_assert_eq!(device.first_sector(0, 1).unwrap(), 5);
        st_assert_eq!(device.first_sector(1, 1).unwrap(), 13);
        st_assert_eq!(device.first_sector(2, 0).unwrap(), 21);
        for (first, count) in [(2, 1), (1, 2), (u64::MAX, 0), (1, usize::MAX)] {
            st_assert_eq!(
                device.first_sector(first, count).unwrap_err().kind(),
                ErrorKind::InvalidInput
            );
        }
        // Invalid requests must fail before reaching the closed device inbox.
        let buffer = || VirtioIoBuf::new_from_size_align(FS_BLOCK_SIZE).unwrap();
        let (block, result) = device.read_block(2, buffer()).await;
        st_assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidInput);
        let (_, result) = device.write_block(2, block).await;
        st_assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidInput);
        let (blocks, result) = device.read_blocks(1, vec![buffer(), buffer()]).await;
        st_assert_eq!(blocks.len(), 2);
        st_assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidInput);
        st_assert!(
            device
                .write_blocks_with_completion(u64::MAX, Vec::new())
                .await
                .is_err_and(|error| error.kind() == ErrorKind::InvalidInput)
        );
        let (sender, receiver) = channel::channel(4);
        drop(receiver);
        let mut whole = VirtioPartition::from_virtio_bd(sender, false, 0, 16)
            .await
            .unwrap();
        let mut header = buffer();
        AsMut::<[u8]>::as_mut(&mut header).fill(0x5a);
        whole.seed_first_block(header);
        let (block, result) = whole.read_block(0, buffer()).await;
        st_assert!(result.is_ok());
        st_assert!(
            AsRef::<[u8]>::as_ref(&block)
                .iter()
                .all(|byte| *byte == 0x5a)
        );
        // The probe read seeds only the first open, never later reads.
        let (_, result) = whole.read_block(0, block).await;
        st_assert_eq!(result.unwrap_err().kind(), ErrorKind::NotConnected);
        Ok(())
    })
}
