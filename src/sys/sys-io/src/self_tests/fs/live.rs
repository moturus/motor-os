//! Live-filesystem spawn lock and executable-pager self-tests.

use crate::runtime::fs::{
    self, FsRuntime,
    spawn::{
        ConstructionLock, elf,
        pager::{Mapping, PAGE, PageBuf, serve},
        read_range,
    },
};
use crate::self_tests::{st_assert, st_assert_eq};
use moto_sdk::async_fs::{
    AccessPermissions, EntryId, EntryKind, FileSystem, Role, RolePermissions,
};
use moto_sdk::ipc::io_channel;
use moto_sdk::sys_io::api_fs;
use moto_sys::{SysHandle, SysMem, SysObj, syscalls::RaiiHandle};
use std::task::Poll;

/// A construction reference on an executable for tests outside this module,
/// released on drop.
pub(super) struct HeldExecutable {
    _lock: ConstructionLock,
}

pub(super) fn hold_executable(runtime: &FsRuntime, entry: EntryId) -> HeldExecutable {
    HeldExecutable {
        _lock: ConstructionLock::new(runtime, entry),
    }
}

pub(super) async fn quarantined_read(runtime: &FsRuntime, entry: EntryId) -> Result<(), String> {
    let mut page = [0; 4096];
    st_assert_eq!(
        read_range(runtime, Role::System, entry, 0, &mut page)
            .await
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidData
    );
    Ok(())
}

/// The System test runner provides a disposable image with both writable backends.
pub(crate) async fn test_live_filesystems(runtime: &FsRuntime) -> Result<(), String> {
    use api_fs::MountKind;
    for (path, kind) in [("/", MountKind::MotorFs), ("/none/tmp", MountKind::MemFs)] {
        let parent = runtime
            .mounts
            .borrow()
            .iter()
            .find(|mount| mount.path() == path && mount.kind == kind && !mount.read_only)
            .map(|mount| fs::mounts::join(mount.id, moto_sdk::async_fs::ROOT_ID))
            .ok_or_else(|| format!("expected a writable {kind:?} at {path}"))?;
        queued_mutations(runtime, parent)
            .await
            .map_err(|err| format!("queued mutations on {path}: {err}"))?;
        coalesced_windows(runtime, parent)
            .await
            .map_err(|err| format!("pager windows on {path}: {err}"))?;
    }
    let root = runtime.root().map_err(|err| err.to_string())?;
    let fs = root.read().await.map_err(|err| err.to_string())?;
    if let fs::FS::MotorFs(motor_fs) = &*fs {
        st_assert!(
            !root
                .in_protected_tree(&fs)
                .await
                .map_err(|e| e.to_string())?
        );
        st_assert!(
            root.target_in_protected_tree(&fs, "user")
                .await
                .map_err(|e| e.to_string())?
        );
        st_assert_eq!(
            runtime
                .resolve(motor_fs::ROOT_DIR_ID)
                .err()
                .map(|e| e.kind()),
            Some(std::io::ErrorKind::InvalidInput)
        );
        for (name, expected) in [("system", true), ("user", true), ("none", false)] {
            let (id, _) = fs
                .stat(Role::System, moto_sdk::async_fs::ROOT_ID, name)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("missing /{name}"))?;
            let entry = runtime.resolve(id).map_err(|e| e.to_string())?;
            st_assert_eq!(
                entry
                    .in_protected_tree(&fs)
                    .await
                    .map_err(|e| e.to_string())?,
                expected
            );
            if name == "system"
                && let Some((cfg_id, _)) = fs
                    .stat(Role::System, id, "cfg")
                    .await
                    .map_err(|e| e.to_string())?
            {
                let cfg = runtime.resolve(cfg_id).map_err(|e| e.to_string())?;
                st_assert!(
                    cfg.in_protected_tree(&fs)
                        .await
                        .map_err(|e| e.to_string())?
                );
            }
        }
        runtime.free_caches.reclaim();
        st_assert_eq!(motor_fs.cached_free_bytes(), 0);
    }
    Ok(())
}

async fn queued_mutations(runtime: &FsRuntime, parent: EntryId) -> Result<(), String> {
    let name = format!(
        ".spawn-lock-test-{}",
        moto_rt::time::Instant::now().as_u64()
    );
    let parent = runtime.resolve(parent).map_err(|err| err.to_string())?;
    let dir = parent
        .write()
        .await
        .map_err(|err| err.to_string())?
        .create_entry(
            Role::System,
            parent.local,
            EntryKind::Directory,
            &name,
            RolePermissions::new(
                AccessPermissions::Rwx,
                AccessPermissions::None,
                AccessPermissions::None,
            ),
        )
        .await
        .map_err(|err| err.to_string())?;
    let dir = parent.export(dir).map_err(|err| err.to_string())?;

    let result = check_mutations(runtime, dir).await;
    // Clean up even when a broken handler changed, renamed, or deleted a file.
    let cleanup = async {
        let directory = runtime.resolve(dir)?;
        let mut fs = directory.write().await?;
        while let Some(entry) = fs.get_first_entry(Role::System, directory.local).await? {
            directory.check_local(entry)?;
            fs.delete_entry(Role::System, entry).await?;
        }
        fs.delete_entry(Role::System, directory.local).await
    }
    .await
    .map_err(|err| err.to_string());
    result.and(cleanup)
}

async fn check_mutations(runtime: &FsRuntime, dir: EntryId) -> Result<(), String> {
    let directory = runtime.resolve(dir).map_err(|err| err.to_string())?;
    let (entry, other) = {
        let mut fs = directory.write().await.map_err(|err| err.to_string())?;
        let mut entries = Vec::new();
        for name in ["executable", "other"] {
            let entry = fs
                .create_entry(
                    Role::System,
                    directory.local,
                    EntryKind::File,
                    name,
                    RolePermissions::all(AccessPermissions::Rwx),
                )
                .await
                .map_err(|err| err.to_string())?;
            directory
                .check_local(entry)
                .map_err(|err| err.to_string())?;
            fs.write(Role::System, entry, 0, b"original")
                .await
                .map_err(|err| err.to_string())?;
            entries.push(directory.export(entry).map_err(|err| err.to_string())?);
        }
        (entries[0], entries[1])
    };

    let listener = io_channel::listen("sys-io-exec-lock-test");
    let (client, mut replies) =
        io_channel::connect("sys-io-exec-lock-test").map_err(|err| err.to_string())?;
    let (server, _requests) = listener.await.map_err(|err| err.to_string())?;
    let server = runtime
        .channel_budget
        .admit_fs(server)
        .map_err(|_| "self-test channel budget exhausted")?;

    let wire_entry = runtime.entry_ids.encode(entry);
    let wire_other = runtime.entry_ids.encode(other);
    let wire_dir = runtime.entry_ids.encode(dir);
    for case in 0..10 {
        let (name, mut msg) = match case {
            0 => ("truncate", api_fs::resize_msg_encode(wire_entry, 0)),
            1 => (
                "chmod",
                api_fs::set_permissions_msg_encode(wire_entry, AccessPermissions::Rw),
            ),
            2 => (
                "chmod-all",
                api_fs::set_all_permissions_msg_encode(
                    wire_entry,
                    RolePermissions::all(AccessPermissions::Rw),
                ),
            ),
            3 | 4 => {
                let page = client
                    .alloc_page(u64::MAX)
                    .await
                    .map_err(|err| err.to_string())?;
                page.bytes_mut().fill(b'x');
                if case == 3 {
                    ("write", api_fs::write_msg_encode(wire_entry, 0, 1, page))
                } else {
                    let tail = client
                        .alloc_page(u64::MAX)
                        .await
                        .map_err(|err| err.to_string())?;
                    tail.bytes_mut().fill(b'x');
                    (
                        "write-multi",
                        api_fs::write_multi_msg_encode(wire_entry, 0, 4097, vec![page, tail]),
                    )
                }
            }
            5..=7 => {
                let page = client
                    .alloc_page(u64::MAX)
                    .await
                    .map_err(|err| err.to_string())?;
                match case {
                    5 => (
                        "rename",
                        api_fs::move_entry_req_encode(wire_entry, wire_dir, "renamed", page),
                    ),
                    6 => (
                        "rename-noreplace",
                        api_fs::move_noreplace_req_encode(wire_entry, wire_dir, "renamed", page),
                    ),
                    _ => (
                        "rename-onto",
                        api_fs::move_entry_req_encode(wire_other, wire_dir, "executable", page),
                    ),
                }
            }
            8 => (
                "copy",
                api_fs::copy_file_range_req_encode(wire_other, wire_entry, 0, 8),
            ),
            _ => ("delete", api_fs::delete_entry_msg_encode(wire_entry)),
        };
        msg.id = case;

        // Hold the metadata reader while the real handler queues for writing.
        // Its first poll must reach the write-lock wait, not finish the request.
        let reader = directory.read().await.map_err(|err| err.to_string())?;
        let mut mutation = core::pin::pin!(fs::on_msg(
            msg,
            server.clone(),
            runtime.clone(),
            moto_sys::caps::CAP_SYS | moto_sys::caps::CAP_FS_WRITE | moto_sys::caps::CAP_SPAWN,
        ));
        let waiting =
            core::future::poll_fn(|cx| Poll::Ready(mutation.as_mut().poll(cx).is_pending())).await;
        drop(reader);
        // Match build's read-guard release and synchronous lock acquisition.
        let lock = ConstructionLock::new(runtime, entry);
        if waiting {
            mutation.await;
        }
        let response = replies.recv().await.map_err(|err| err.to_string())?;
        drop(lock);
        if !waiting || response.status() != Err(moto_rt::Error::NotAllowed) {
            return Err(format!(
                "{name}: queued={waiting}, response={:?}",
                response.status()
            ));
        }
    }

    let entry = runtime.resolve(entry).map_err(|err| err.to_string())?;
    let reader = entry.read().await.map_err(|err| err.to_string())?;
    let metadata = reader
        .metadata(Role::System, entry.local)
        .await
        .map_err(|err| err.to_string())?;
    st_assert_eq!(metadata.size, 8);
    st_assert_eq!(
        metadata
            .access(Role::System)
            .map_err(|err| err.to_string())?,
        AccessPermissions::Rwx
    );
    let mut bytes = [0; 8];
    st_assert_eq!(
        reader
            .read(Role::System, entry.local, 0, &mut bytes)
            .await
            .map_err(|err| err.to_string())?,
        8
    );
    st_assert_eq!(&bytes, b"original");
    Ok(())
}

async fn coalesced_windows(runtime: &FsRuntime, parent: EntryId) -> Result<(), String> {
    let name = format!(
        ".pager-window-test-{}",
        moto_rt::time::Instant::now().as_u64()
    );
    let parent = runtime.resolve(parent).map_err(|err| err.to_string())?;
    let local = parent
        .write()
        .await
        .map_err(|err| err.to_string())?
        .create_entry(
            Role::System,
            parent.local,
            EntryKind::File,
            &name,
            RolePermissions::new(
                AccessPermissions::Rwx,
                AccessPermissions::None,
                AccessPermissions::None,
            ),
        )
        .await
        .map_err(|err| err.to_string())?;
    let entry = parent.export(local).map_err(|err| err.to_string())?;

    let result = async {
        let bytes = vec![b'x'; moto_sdk::async_fs::BLOCK_SIZE];
        {
            let mut fs = parent.write().await.map_err(|err| err.to_string())?;
            for offset in (0..8 * PAGE).step_by(bytes.len()) {
                let written = fs
                    .write(Role::System, local, offset, &bytes)
                    .await
                    .map_err(|err| err.to_string())?;
                st_assert_eq!(written, bytes.len());
            }
        }

        let space = RaiiHandle::from(
            SysObj::create(
                SysHandle::NONE,
                0,
                "address_space:debug_name=pager-window-test",
            )
            .map_err(|err| err.to_string())?,
        );
        let id = SysMem::pager_reserve(space.syshandle(), PAGE, 8, true, false)
            .map_err(|err| err.to_string())?;
        runtime.pager.add(
            id,
            Mapping::new(
                entry,
                Role::System,
                elf::Segment {
                    vaddr: PAGE,
                    offset: 0,
                    filesz: 8 * PAGE,
                    memsz: 8 * PAGE,
                    writable: true,
                    executable: false,
                },
                None,
            ),
        );
        let result = check_windows(runtime, id, entry).await;
        drop(space);
        runtime.pager.drain();
        st_assert!(!runtime.pager.is_live(id));
        result
    }
    .await;

    let cleanup = parent
        .write()
        .await
        .map_err(|err| err.to_string())?
        .delete_entry(Role::System, local)
        .await
        .map_err(|err| err.to_string());
    result.and(cleanup)
}

async fn check_windows(runtime: &FsRuntime, id: u64, entry: EntryId) -> Result<(), String> {
    serve(runtime.clone(), id, PAGE).await;
    serve(runtime.clone(), id, 2 * PAGE).await;
    check_skips(runtime, id, entry, &[2 * PAGE, 3 * PAGE]).await?;

    // Both reads start before either can fill. The wider request covers the
    // other; finishing the latter must not replace that window with a smaller one.
    let resolved = runtime.resolve(entry).map_err(|err| err.to_string())?;
    let writer = resolved.write().await.map_err(|err| err.to_string())?;
    let mut wide = core::pin::pin!(serve(runtime.clone(), id, 4 * PAGE));
    let mut overlap = core::pin::pin!(serve(runtime.clone(), id, 5 * PAGE));
    let waiting = core::future::poll_fn(|cx| {
        let wide_waiting = wide.as_mut().poll(cx).is_pending();
        let overlap_waiting = overlap.as_mut().poll(cx).is_pending();
        Poll::Ready(wide_waiting && overlap_waiting)
    })
    .await;
    st_assert!(waiting);
    drop(writer);
    futures::join!(wide, overlap);
    check_skips(runtime, id, entry, &[4 * PAGE, 7 * PAGE]).await?;

    // The end is exclusive. Fill the remaining page, then ask the kernel to
    // confirm that all eight pages are already installed.
    serve(runtime.clone(), id, 8 * PAGE).await;
    let buf = PageBuf::new(8).ok_or("pager self-test buffer allocation failed")?;
    st_assert_eq!(SysMem::pager_fill(id, PAGE, buf.ptr as u64, 8), Ok(0));
    Ok(())
}

async fn check_skips(
    runtime: &FsRuntime,
    id: u64,
    entry: EntryId,
    pages: &[u64],
) -> Result<(), String> {
    let resolved = runtime.resolve(entry).map_err(|err| err.to_string())?;
    let _writer = resolved.write().await.map_err(|err| err.to_string())?;
    for &page in pages {
        let faults = runtime.pager.faults.get();
        let mut request = core::pin::pin!(serve(runtime.clone(), id, page));
        // A covered request must finish without reaching the blocked FS read.
        let done =
            core::future::poll_fn(|cx| Poll::Ready(request.as_mut().poll(cx).is_ready())).await;
        if !done || runtime.pager.faults.get() != faults {
            return Err(format!("covered page 0x{page:x} was served again"));
        }
    }
    Ok(())
}
