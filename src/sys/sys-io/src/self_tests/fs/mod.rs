//! Native filesystem self-tests on isolated, bounded filesystems.

mod components;
mod live;

use super::{SelfTest, st_assert, st_assert_eq};
use crate::runtime::channel_budget;
use crate::runtime::fs::{
    FS, FsRuntime, copy_file_range, entry_ids, mounts, move_entry, on_cmd_delete_entry,
    on_cmd_read, on_cmd_resize, on_msg, request_task, spawn,
};
use crate::util::map_native_error;
use moto_sdk::async_fs::{AccessPermissions, EntryKind, FileSystem, Role, RolePermissions};
use moto_sdk::ipc::io_channel;
use moto_sdk::sys_io::api_fs::{self, MountInfo, MountKind};
use std::cell::RefCell;
use std::io::{ErrorKind, Result};
use std::rc::Rc;

pub(crate) use live::test_live_filesystems;

pub(super) const TESTS: &[&[SelfTest]] = &[
    components::TESTS,
    &[
        ("fs::mount_requests", run),
        ("fs::mount_records", records),
        ("fs::replace_without_traverse", replace_without_traverse),
        ("fs::quarantined_unlock", quarantined_unlock),
        ("fs::flush_after_error", flush_after_error),
        ("fs::dhcp_snapshot", dhcp_snapshot),
        ("fs::protected_trees", protected_trees),
        ("fs::remote_page_pool_isolation", remote_page_pool_isolation),
        ("fs::spawn_cooperative_yield", spawn_cooperative_yield),
    ],
];

pub(super) fn memfs(cap: u64) -> Result<FS> {
    Ok(FS::MemFs(memfs::MemFs::new(memfs::MemFsConfig {
        max_size: cap,
        free_cache_cap: 16384,
        root_mode: RolePermissions::all(AccessPermissions::Rwx),
    })?))
}

pub(super) fn runtime() -> Result<FsRuntime> {
    let exec_locks: Rc<RefCell<spawn::ExecLocks>> = Default::default();
    Ok(FsRuntime {
        mounts: Rc::new(RefCell::new(mounts::MountTable::new(memfs(1 << 20)?))),
        free_caches: Default::default(),
        entry_ids: Rc::new(entry_ids::EntryIds::new()),
        fs_stats: Default::default(),
        locks: Default::default(),
        channel_budget: Default::default(),
        exec_locks: exec_locks.clone(),
        spawn_stats: Default::default(),
        spawn_limiter: Default::default(),
        pager: Rc::new(spawn::pager::Pager::new_isolated(exec_locks)),
    })
}

fn ensure(condition: bool, what: &str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(std::io::Error::other(what.to_owned()))
    }
}

fn dhcp_snapshot() -> std::result::Result<(), String> {
    moto_sdk::async_runtime::LocalRuntime::new()
        .block_on(async {
            let runtime = runtime()?;
            let mode = RolePermissions::new(
                AccessPermissions::Rwx,
                AccessPermissions::Rx,
                AccessPermissions::None,
            );
            let root = runtime.root()?;
            let mut fs = root.write().await?;
            let system = fs
                .create_entry(Role::System, 0, EntryKind::Directory, "system", mode)
                .await?;
            let shadowed = fs
                .create_entry(Role::System, system, EntryKind::Directory, "tmp", mode)
                .await?;
            drop(fs);
            let child = FS::MemFs(memfs::MemFs::new(memfs::MemFsConfig {
                max_size: 64 * 1024,
                free_cache_cap: 0,
                root_mode: mode,
            })?);
            runtime.mounts.borrow_mut().insert(
                child,
                mounts::MountPoint {
                    mount: 0,
                    shadowed,
                    path: "/system/tmp".into(),
                },
            )?;
            runtime.mounts.borrow_mut().find_mut(0).unwrap().read_only = true;
            for contents in ["x".repeat(9000), "[devices]\n".to_owned()] {
                runtime.root_fs().publish_dhcp(&contents).await?;
                let path = "/system/tmp/sys-io/dhcp.toml";
                ensure(
                    mounts::stat_path(&runtime.mounts, Role::None, path)
                        .await
                        .is_err(),
                    "None read DHCP",
                )?;
                let (id, _) = mounts::stat_path(&runtime.mounts, Role::Interactive, path).await?;
                let entry = runtime.resolve(id)?;
                ensure(entry.mount != 0, "DHCP wrote the root filesystem")?;
                let fs = entry.read().await?;
                let metadata = fs.metadata(Role::Interactive, entry.local).await?;
                ensure(metadata.size == contents.len() as u64, "stale DHCP tail")?;
                ensure(
                    metadata.permissions()?
                        == RolePermissions::new(
                            AccessPermissions::Rw,
                            AccessPermissions::R,
                            AccessPermissions::None,
                        ),
                    "DHCP permissions",
                )?;
                let mut bytes = vec![0; contents.len()];
                for offset in (0..bytes.len()).step_by(moto_sdk::async_fs::BLOCK_SIZE) {
                    let end = (offset + moto_sdk::async_fs::BLOCK_SIZE).min(bytes.len());
                    fs.read(
                        Role::Interactive,
                        entry.local,
                        offset as u64,
                        &mut bytes[offset..end],
                    )
                    .await?;
                }
                ensure(bytes == contents.as_bytes(), "incomplete DHCP snapshot")?;
                drop(fs);
                ensure(
                    entry
                        .write()
                        .await?
                        .write(Role::Interactive, entry.local, 0, b"bad")
                        .await
                        .is_err(),
                    "Interactive wrote DHCP",
                )?;
            }
            Ok(())
        })
        .map_err(|error: std::io::Error| error.to_string())
}

fn flush_after_error() -> std::result::Result<(), String> {
    use std::future::{Future, poll_fn};
    use std::task::Poll;
    moto_sdk::async_runtime::LocalRuntime::new()
        .block_on(async {
            let runtime = runtime()?;
            let mut entries = Vec::new();
            for index in 1..=3 {
                let id = runtime.mounts.borrow_mut().insert(
                    memfs(8192)?,
                    mounts::MountPoint {
                        mount: 0,
                        shadowed: index,
                        path: format!("/flush-{index}"),
                    },
                )?;
                entries.push(mounts::Resolved::on_mount(&runtime.mounts, id, 0)?);
            }
            let first = entries[0].write().await?;
            let read_only = entries[1].write().await?;
            let last = entries[2].write().await?;
            runtime.mounts.borrow_mut().find_mut(2).unwrap().read_only = true;
            ensure(
                runtime.root()?.check_local(1 << 112).is_err(),
                "quarantine flush root",
            )?;
            let mut flush = core::pin::pin!(mounts::flush(&runtime.mounts));
            // The first failure must not prevent later writable mounts from locking.
            ensure(
                poll_fn(|cx| Poll::Ready(flush.as_mut().poll(cx)))
                    .await
                    .is_pending(),
                "flush stopped before first healthy mount",
            )?;
            drop(first);
            ensure(
                poll_fn(|cx| Poll::Ready(flush.as_mut().poll(cx)))
                    .await
                    .is_pending(),
                "flush stopped before last healthy mount",
            )?;
            drop(last);
            match poll_fn(|cx| Poll::Ready(flush.as_mut().poll(cx))).await {
                Poll::Ready(result) => ensure(
                    result.is_err_and(|error| error.kind() == ErrorKind::InvalidData),
                    "flush lost original error",
                )?,
                Poll::Pending => return Err(std::io::Error::other("flush locked read-only mount")),
            }
            drop(read_only);
            Ok(())
        })
        .map_err(|error: std::io::Error| error.to_string())
}

fn run() -> std::result::Result<(), String> {
    moto_sdk::async_runtime::LocalRuntime::new()
        .block_on(requests())
        .map_err(|err| err.to_string())
}

async fn requests() -> Result<()> {
    let runtime = runtime()?;
    let root = runtime.root()?;
    let shadowed = root
        .write()
        .await?
        .create_entry(
            Role::System,
            0,
            EntryKind::Directory,
            "mounted",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await?;
    root.check_local(shadowed)?;
    let child = memfs(8192)?;
    runtime.free_caches.add(child.free_cache());
    let id = runtime.mounts.borrow_mut().insert(
        child,
        mounts::MountPoint {
            mount: 0,
            shadowed,
            path: "/mounted".into(),
        },
    )?;
    let mounted = runtime.resolve(mounts::join(id, 0))?;
    let local = mounted
        .write()
        .await?
        .create_entry(
            Role::None,
            0,
            EntryKind::File,
            "file",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await?;
    let entry = mounted.export(local)?;
    let wire = runtime.entry_ids.encode(entry);
    let source = root
        .write()
        .await?
        .create_entry(
            Role::System,
            0,
            EntryKind::File,
            "source",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await?;
    let source = root.export(source)?;
    ensure(
        move_entry(&runtime, Role::System, entry, 0, "mounted", true)
            .await
            .unwrap_err()
            .raw_os_error()
            == Some(moto_rt::E_NOT_ALLOWED as i32),
        "replacement root precedence",
    )?;
    ensure(
        move_entry(&runtime, Role::System, mounted.id, 0, "elsewhere", false)
            .await
            .unwrap_err()
            .raw_os_error()
            == Some(moto_rt::E_NOT_ALLOWED as i32),
        "source root protection",
    )?;
    ensure(
        move_entry(&runtime, Role::System, source, mounted.id, "source", false)
            .await
            .unwrap_err()
            .kind()
            == ErrorKind::CrossesDevices,
        "cross-mount rename",
    )?;
    let root_file = runtime.resolve(source)?;
    root.write()
        .await?
        .write(Role::System, root_file.local, 0, &[7; 4096])
        .await?;
    ensure(
        copy_file_range(&runtime, Role::System, source, 5, entry, 11, 4000).await? == 4000,
        "unaligned cross-mount copy",
    )?;
    let mut bytes = [0; 4000];
    ensure(
        mounted
            .read()
            .await?
            .read(Role::None, local, 11, &mut bytes)
            .await?
            == 4000
            && bytes.iter().all(|byte| *byte == 7),
        "copy data",
    )?;

    // Exercise the mount gate independently of its backend. Memfs remains
    // writable in configuration; these isolated flags model Motor FS mounts.
    for ro_mount in [0, id] {
        runtime
            .mounts
            .borrow_mut()
            .find_mut(ro_mount)
            .unwrap()
            .read_only = true;
        let (ro_file, rw_file, ro_parent, rw_parent) = if ro_mount == 0 {
            (source, entry, 0, mounted.id)
        } else {
            (entry, source, mounted.id, 0)
        };
        let ro = runtime.resolve(ro_file)?;
        ensure(ro.read().await.is_ok(), "read-only read lock")?;
        ensure(
            ro.write().await.err().unwrap().raw_os_error() == Some(moto_rt::E_NOT_ALLOWED as i32),
            "read-only write lock",
        )?;
        for role in [Role::System, Role::Interactive, Role::None] {
            for replace in [false, true] {
                for (file, parent) in [(ro_file, rw_parent), (rw_file, ro_parent)] {
                    ensure(
                        move_entry(&runtime, role, file, parent, "moved", replace)
                            .await
                            .unwrap_err()
                            .raw_os_error()
                            == Some(moto_rt::E_NOT_ALLOWED as i32),
                        "read-only rename must precede CrossesDevices",
                    )?;
                }
            }
            ensure(
                copy_file_range(&runtime, role, ro_file, 0, rw_file, 0, 1).await? == 1,
                "copy out of read-only mount",
            )?;
            for size in [0, 1] {
                ensure(
                    copy_file_range(&runtime, role, rw_file, 0, ro_file, 0, size)
                        .await
                        .unwrap_err()
                        .raw_os_error()
                        == Some(moto_rt::E_NOT_ALLOWED as i32),
                    "copy into read-only mount",
                )?;
            }
        }
        mounts::flush(&runtime.mounts).await?;
        if ro_mount == 0 {
            ensure(
                runtime.resolve(shadowed)?.write().await.is_ok(),
                "writable mount under read-only root",
            )?;
        }
        runtime
            .mounts
            .borrow_mut()
            .find_mut(ro_mount)
            .unwrap()
            .read_only = false;
    }

    let listener = io_channel::listen("sys-io-mount-test");
    let (client, mut responses) =
        io_channel::connect("sys-io-mount-test").map_err(map_native_error)?;
    let (server, _requests) = listener.await.map_err(map_native_error)?;
    let server = runtime
        .channel_budget
        .admit_fs(server)
        .map_err(|_| std::io::Error::other("self-test channel budget"))?;
    async fn request(
        runtime: &FsRuntime,
        server: &channel_budget::ClientSender,
        responses: &mut io_channel::Receiver,
        mut msg: io_channel::Msg,
    ) -> Result<io_channel::Msg> {
        msg.id = 1;
        on_msg(
            msg,
            server.clone(),
            runtime.clone(),
            moto_sys::caps::CAP_FS_WRITE | moto_sys::caps::CAP_SPAWN,
        )
        .await;
        responses.recv().await.map_err(map_native_error)
    }

    // Every request allocates its task: keep it within frusa's 4 KiB slabs.
    let (tickets, _) = moto_sdk::async_runtime::channel(1);
    let task = request_task(
        api_fs::flush_msg_encode(),
        server.clone(),
        runtime.clone(),
        moto_sys::caps::CAP_FS_WRITE | moto_sys::caps::CAP_SPAWN,
        tickets,
    );
    ensure(
        core::mem::size_of_val(&task) <= 4096,
        "request task exceeds frusa's largest slab",
    )?;
    drop(task);

    // Alias locks share one canonical identity in either wire-codec mode.
    let alias = runtime.entry_ids.encode(shadowed);
    let canonical = runtime.entry_ids.encode(mounted.id);
    let response = request(
        &runtime,
        &server,
        &mut responses,
        api_fs::file_lock_msg_encode(alias, 1, moto_rt::fs::TRY_LOCK_EXCLUSIVE),
    )
    .await?;
    response.status().map_err(map_native_error)?;
    let response = request(
        &runtime,
        &server,
        &mut responses,
        api_fs::file_lock_msg_encode(canonical, 2, moto_rt::fs::TRY_LOCK_EXCLUSIVE),
    )
    .await?;
    ensure(
        response.status() == Err(moto_rt::Error::NotReady),
        "alias lock conflict",
    )?;
    request(
        &runtime,
        &server,
        &mut responses,
        api_fs::file_lock_msg_encode(canonical, 1, moto_rt::fs::UNLOCK),
    )
    .await?
    .status()
    .map_err(map_native_error)?;

    // Shared and exclusive locks remain allowed on a read-only mount.
    runtime.mounts.borrow_mut().find_mut(id).unwrap().read_only = true;
    for op in [
        moto_rt::fs::TRY_LOCK_SHARED,
        moto_rt::fs::TRY_LOCK_EXCLUSIVE,
    ] {
        request(
            &runtime,
            &server,
            &mut responses,
            api_fs::file_lock_msg_encode(wire, 1, op),
        )
        .await?
        .status()
        .map_err(map_native_error)?;
        request(
            &runtime,
            &server,
            &mut responses,
            api_fs::file_lock_msg_encode(wire, 1, moto_rt::fs::UNLOCK),
        )
        .await?
        .status()
        .map_err(map_native_error)?;
    }
    runtime.mounts.borrow_mut().find_mut(id).unwrap().read_only = false;

    // A single-block quota failure is atomic; a multi-page request reports
    // its complete prefix when a later block cannot be allocated.
    let before = mounted.read().await?.metadata(Role::None, local).await?;
    let used_before = mounts::info(&runtime.mounts, 1).await?.used;
    let mut bytes_before = [0; 4096];
    mounted
        .read()
        .await?
        .read(Role::None, local, 0, &mut bytes_before)
        .await?;
    let page = client
        .alloc_page(u64::MAX)
        .await
        .map_err(map_native_error)?;
    page.bytes_mut().fill(9);
    let response = request(
        &runtime,
        &server,
        &mut responses,
        api_fs::write_msg_encode(wire, 4096, 4096, page),
    )
    .await?;
    ensure(
        response.status() == Err(moto_rt::Error::StorageFull),
        "classic quota error",
    )?;
    ensure(
        mounted
            .read()
            .await?
            .metadata(Role::None, local)
            .await?
            .size
            == before.size,
        "failed write size atomicity",
    )?;
    let mut bytes_after = [0; 4096];
    mounted
        .read()
        .await?
        .read(Role::None, local, 0, &mut bytes_after)
        .await?;
    ensure(
        bytes_after == bytes_before && mounts::info(&runtime.mounts, 1).await?.used == used_before,
        "failed write data/quota atomicity",
    )?;
    root.write()
        .await?
        .write(Role::System, root_file.local, 4096, &[13; 4096])
        .await?;
    ensure(
        copy_file_range(&runtime, Role::None, source, 0, entry, 0, 8192).await? == 4096,
        "cross-mount copy prefix on later quota failure",
    )?;
    root.read()
        .await?
        .read(Role::None, root_file.local, 4096, &mut bytes_after)
        .await?;
    ensure(
        bytes_after.iter().all(|byte| *byte == 13),
        "copy preserved source",
    )?;
    let pages = client
        .alloc_pages(2, u64::MAX)
        .await
        .map_err(map_native_error)?;
    for page in &pages {
        page.bytes_mut().fill(11);
    }
    let response = request(
        &runtime,
        &server,
        &mut responses,
        api_fs::write_multi_msg_encode(wire, 0, 8192, pages),
    )
    .await?;
    ensure(
        api_fs::write_multi_resp_decode(response).map_err(map_native_error)? == 4096,
        "write prefix",
    )?;
    let readahead = runtime.fs_stats.readahead_spawns.get();
    for len in [4096, 8192] {
        let response = request(
            &runtime,
            &server,
            &mut responses,
            api_fs::read_msg_encode(wire, 0, len),
        )
        .await?;
        // Recover every returned page just as a client would.
        if len == 4096 {
            let (_, page) =
                api_fs::read_resp_decode(response, &client).map_err(map_native_error)?;
            drop(page);
        } else {
            let (_, pages) =
                api_fs::read_multi_resp_decode(response, &client).map_err(map_native_error)?;
            drop(pages);
        }
    }
    ensure(
        runtime.fs_stats.readahead_spawns.get() == readahead,
        "memfs spawned readahead",
    )?;
    for cursor in [0, 1] {
        let response = request(
            &runtime,
            &server,
            &mut responses,
            api_fs::get_mounts_req_encode(cursor),
        )
        .await?;
        let (record, next) =
            api_fs::get_mounts_resp_decode(response, &client).map_err(map_native_error)?;
        ensure(
            record.id == cursor && next == if cursor == 1 { api_fs::MOUNTS_END } else { 1 },
            "mount cursor",
        )?;
    }
    for cursor in [2, api_fs::MOUNTS_END] {
        let response = request(
            &runtime,
            &server,
            &mut responses,
            api_fs::get_mounts_req_encode(cursor),
        )
        .await?;
        ensure(
            response.status() == Err(moto_rt::Error::InvalidArgument),
            "invalid mount cursor",
        )?;
    }
    // The table's paths exceed one channel page, and retain spaces, quotes,
    // newlines and UTF-8 without depending on a text delimiter.
    for index in 0..8 {
        let path = format!("/m{index}/'雪\n/{}/{}", "x/".repeat(390), "tail");
        runtime.mounts.borrow_mut().insert(
            memfs(8192)?,
            mounts::MountPoint {
                mount: 0,
                shadowed: 100 + index,
                path,
            },
        )?;
    }
    let mut path_bytes = 0;
    for cursor in 0..10 {
        let response = request(
            &runtime,
            &server,
            &mut responses,
            api_fs::get_mounts_req_encode(cursor),
        )
        .await?;
        let (record, next) =
            api_fs::get_mounts_resp_decode(response, &client).map_err(map_native_error)?;
        path_bytes += record.path.len();
        ensure(
            record.path == runtime.mounts.borrow().find(record.id).unwrap().path(),
            "paginated mount path",
        )?;
        ensure(
            next == if cursor == 9 {
                api_fs::MOUNTS_END
            } else {
                cursor + 1
            },
            "long table cursor",
        )?;
    }
    ensure(
        path_bytes > io_channel::PAGE_SIZE,
        "pagination fixture too small",
    )?;

    on_cmd_resize(
        api_fs::resize_msg_encode(wire, 0),
        &server,
        runtime.clone(),
        Role::None,
    )
    .await?;
    responses
        .recv()
        .await
        .map_err(map_native_error)?
        .status()
        .map_err(map_native_error)?;
    on_cmd_delete_entry(
        api_fs::delete_entry_msg_encode(wire),
        &server,
        runtime.clone(),
        Role::None,
    )
    .await?;
    responses
        .recv()
        .await
        .map_err(map_native_error)?
        .status()
        .map_err(map_native_error)?;
    ensure(
        mounted
            .read()
            .await?
            .stat(Role::None, 0, "file")
            .await?
            .is_none(),
        "pressure delete",
    )?;
    // Keep an alias's origin across the multi-read dispatch and lock wait.
    let writer = mounted.write().await?;
    let mut pending = core::pin::pin!(on_cmd_read(
        api_fs::read_msg_encode(alias, 0, 8192),
        &server,
        runtime.clone(),
        Role::None,
    ));
    ensure(
        core::future::poll_fn(|cx| std::task::Poll::Ready(pending.as_mut().poll(cx).is_pending()))
            .await,
        "multi-read should wait for the mount lock",
    )?;
    ensure(
        root.check_local(1 << 112).unwrap_err().kind() == ErrorKind::InvalidData,
        "quarantine alias origin",
    )?;
    drop(writer);
    ensure(
        pending.await.unwrap_err().kind() == ErrorKind::InvalidData,
        "multi-read rechecks alias origin after waiting",
    )?;
    Ok(())
}

/// A replacing rename needs only `w` on the destination directory, as in the
/// backends, while mount roots and running executables there stay protected.
fn replace_without_traverse() -> std::result::Result<(), String> {
    moto_sdk::async_runtime::LocalRuntime::new()
        .block_on(replacements())
        .map_err(|err| err.to_string())
}

async fn replacements() -> Result<()> {
    let runtime = runtime()?;
    let root = runtime.root()?;
    let all = RolePermissions::all(AccessPermissions::Rwx);
    let mut fs = root.write().await?;
    let dir = fs
        .create_entry(
            Role::System,
            0,
            EntryKind::Directory,
            "w-only",
            RolePermissions::all(AccessPermissions::Rw),
        )
        .await?;
    let mut targets = Vec::new();
    for (name, kind) in [
        ("existing", EntryKind::File),
        ("running", EntryKind::File),
        ("point", EntryKind::Directory),
    ] {
        targets.push(fs.create_entry(Role::System, dir, kind, name, all).await?);
    }
    let mut sources = Vec::new();
    for name in ["a", "b", "c", "d"] {
        sources.push(
            fs.create_entry(Role::None, 0, EntryKind::File, name, all)
                .await?,
        );
    }
    drop(fs);

    // Mount 0's local IDs are its internal IDs.
    move_entry(&runtime, Role::None, sources[0], dir, "absent", true).await?;
    move_entry(&runtime, Role::None, sources[1], dir, "existing", true).await?;
    ensure(
        root.read().await?.lookup_unchecked(dir, "existing").await?
            == Some((sources[1], EntryKind::File)),
        "replaced entry",
    )?;

    let not_allowed = |result: Result<()>| {
        result.err().and_then(|err| err.raw_os_error()) == Some(moto_rt::E_NOT_ALLOWED as i32)
    };
    let held = live::hold_executable(&runtime, targets[1]);
    let replaced = move_entry(&runtime, Role::None, sources[2], dir, "running", true).await;
    drop(held);
    ensure(not_allowed(replaced), "running executable replaced")?;
    runtime.mounts.borrow_mut().insert(
        memfs(1 << 20)?,
        mounts::MountPoint {
            mount: 0,
            shadowed: targets[2],
            path: "/w-only/point".into(),
        },
    )?;
    ensure(
        not_allowed(move_entry(&runtime, Role::None, sources[3], dir, "point", true).await),
        "mount root replaced",
    )
}

/// A lock holder can still unlock on a quarantined mount; its queued waiter
/// then gets the mount's error instead of waiting for a disconnect.
fn quarantined_unlock() -> std::result::Result<(), String> {
    moto_sdk::async_runtime::LocalRuntime::new()
        .block_on(unlock_after_quarantine())
        .map_err(|err| err.to_string())
}

async fn unlock_after_quarantine() -> Result<()> {
    let runtime = runtime()?;
    let root = runtime.root()?;
    let file = root
        .write()
        .await?
        .create_entry(
            Role::System,
            0,
            EntryKind::File,
            "locked",
            RolePermissions::all(AccessPermissions::Rwx),
        )
        .await?;
    let wire = runtime.entry_ids.encode(file);
    let listener = io_channel::listen("sys-io-quarantined-unlock-test");
    let (_client, mut responses) =
        io_channel::connect("sys-io-quarantined-unlock-test").map_err(map_native_error)?;
    let (server, _requests) = listener.await.map_err(map_native_error)?;
    let server = runtime
        .channel_budget
        .admit_fs(server)
        .map_err(|_| std::io::Error::other("self-test channel budget"))?;
    let lock = |id, open_id, operation| {
        let mut msg = api_fs::file_lock_msg_encode(wire, open_id, operation);
        msg.id = id;
        on_msg(
            msg,
            server.clone(),
            runtime.clone(),
            moto_sys::caps::CAP_FS_WRITE | moto_sys::caps::CAP_SPAWN,
        )
    };

    lock(1, 1, moto_rt::fs::LOCK_EXCLUSIVE).await;
    let locked = responses.recv().await.map_err(map_native_error)?;
    ensure(locked.id == 1 && locked.status() == Ok(()), "lock")?;
    // Queued behind the holder: no response until the lock is released.
    lock(2, 2, moto_rt::fs::LOCK_EXCLUSIVE).await;
    ensure(root.check_local(1 << 112).is_err(), "quarantine")?;
    lock(3, 1, moto_rt::fs::UNLOCK).await;
    let unlocked = responses.recv().await.map_err(map_native_error)?;
    ensure(
        unlocked.id == 3 && unlocked.status() == Ok(()),
        "unlock on a quarantined mount",
    )?;
    let waiter = responses.recv().await.map_err(map_native_error)?;
    ensure(
        waiter.id == 2 && waiter.status() == Err(moto_rt::Error::InvalidData),
        "queued waiter on a quarantined mount",
    )?;
    lock(4, 3, moto_rt::fs::TRY_LOCK_EXCLUSIVE).await;
    let refused = responses.recv().await.map_err(map_native_error)?;
    ensure(
        refused.id == 4 && refused.status() == Err(moto_rt::Error::InvalidData),
        "new lock on a quarantined mount",
    )
}

fn records() -> std::result::Result<(), String> {
    let mut bytes = [0; io_channel::PAGE_SIZE];
    for path in [
        "/".to_owned(),
        "/odd ' \" \t\n雪".into(),
        format!("/{}", "x".repeat(1023)),
    ] {
        for corrupted in [false, true] {
            let record = MountInfo {
                id: (1 << 24) - 1,
                kind: MountKind::MemFs,
                path: path.clone(),
                corrupted,
                read_only: false,
                source: None,
                used: (!corrupted).then_some(0),
                entries: None,
                cap: (!corrupted).then_some(u64::MAX),
            };
            let len = record.encode(&mut bytes).map_err(|err| err.to_string())?;
            st_assert_eq!(MountInfo::decode(&bytes[..len]).unwrap(), record);
            st_assert!(MountInfo::decode(&bytes[..len - 1]).is_err());
            st_assert!(MountInfo::decode(&bytes[..len + 1]).is_err());
            bytes[5] = 255;
            st_assert!(MountInfo::decode(&bytes[..len]).is_err());
        }
    }
    for partition in [None, Some(1), Some(4)] {
        for read_only in [false, true] {
            for corrupted in [false, true] {
                let mut record = MountInfo {
                    id: 0,
                    kind: MountKind::MotorFs,
                    path: "/".into(),
                    corrupted,
                    read_only,
                    source: Some(api_fs::MountBlockSource {
                        device: u32::MAX,
                        partition,
                    }),
                    used: (!corrupted).then_some(0),
                    entries: None,
                    cap: (!corrupted).then_some(u64::MAX),
                };
                let len = record.encode(&mut bytes).map_err(|err| err.to_string())?;
                st_assert_eq!(MountInfo::decode(&bytes[..len]).unwrap(), record.clone());
                for (offset, value) in [(5, 64), (36, 5), (37, 1), (38, 1), (39, 1)] {
                    let saved = bytes[offset];
                    bytes[offset] = value;
                    st_assert!(MountInfo::decode(&bytes[..len]).is_err());
                    bytes[offset] = saved;
                }
                // A source payload without its presence bit is not canonical.
                bytes[5] &= !32;
                st_assert!(MountInfo::decode(&bytes[..len]).is_err());
                record.kind = MountKind::MemFs;
                st_assert!(record.encode(&mut bytes).is_err());
                record.kind = MountKind::MotorFs;
                record.source.as_mut().unwrap().partition = Some(0);
                st_assert!(record.encode(&mut bytes).is_err());
                record.source.as_mut().unwrap().partition = Some(5);
                st_assert!(record.encode(&mut bytes).is_err());
                record.source = None;
                let len = record.encode(&mut bytes).map_err(|err| err.to_string())?;
                st_assert_eq!(MountInfo::decode(&bytes[..len]).unwrap(), record);
            }
        }
    }
    let mut malformed = api_fs::get_mounts_req_encode(0);
    malformed.payload.args_64_mut()[0] = 1 << 32;
    st_assert_eq!(
        api_fs::get_mounts_req_decode(malformed),
        Err(moto_rt::Error::InvalidArgument)
    );
    Ok(())
}

fn remote_page_pool_isolation() -> std::result::Result<(), String> {
    use moto_sdk::ipc::io_channel::{IoPage, Msg};

    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let runtime = runtime().map_err(|err| err.to_string())?;
        let listener = io_channel::listen("sys-io-fs-pool-isolation-test");
        let (client, mut responses) = io_channel::connect("sys-io-fs-pool-isolation-test").unwrap();
        let (server, _requests) = listener.await.unwrap();
        let server = runtime.channel_budget.admit_fs(server).ok().unwrap();

        // Hold server slot 0 (`0x8000`) live while forged client requests name it.
        let held_server = server.alloc_page(1).await.unwrap();
        held_server.bytes_mut().fill(0xa5);
        st_assert!(!server.may_alloc_page(1));
        let forged_server_idx = 1_u16 << 15;

        let mut next_id = 0_u64;
        for (can_write, can_spawn) in [(true, true), (false, false)] {
            let caps = if can_write {
                moto_sys::caps::CAP_FS_WRITE
            } else {
                0
            } | if can_spawn {
                moto_sys::caps::CAP_SPAWN
            } else {
                0
            };
            for cmd in [
                api_fs::CMD_STAT,
                api_fs::CMD_STAT_PATH,
                api_fs::CMD_CREATE_FILE,
                api_fs::CMD_CREATE_DIR,
                api_fs::CMD_CREATE_WITH_PERMISSIONS,
                api_fs::CMD_WRITE,
                api_fs::CMD_MOVE_ENTRY,
                api_fs::CMD_MOVE_NOREPLACE,
                api_fs::CMD_SPAWN,
            ] {
                next_id += 1;
                let mut msg = Msg::new();
                msg.id = next_id;
                msg.command = cmd;
                msg.payload.args_8_mut()[16] = EntryKind::File as u8;
                msg.payload.shared_pages_mut()[api_fs::SINGLE_PAGE_SLOT] = forged_server_idx;
                on_msg(msg, server.clone(), runtime.clone(), caps).await;
                let expected = if (!can_write && !api_fs::is_read_command(cmd))
                    || (!can_spawn && cmd == api_fs::CMD_SPAWN)
                {
                    moto_rt::Error::NotAllowed
                } else {
                    moto_rt::Error::InvalidArgument
                };
                st_assert_eq!(responses.recv().await.unwrap().status(), Err(expected));
                st_assert!(!server.may_alloc_page(1));
                st_assert!(held_server.bytes().iter().all(|&b| b == 0xa5));
            }

            // Multi-page CMD_WRITE: reclaim valid client prefix without freeing held server slot 0.
            let donated = client.alloc_page(1).await.unwrap();
            next_id += 1;
            let mut multi = Msg::new();
            multi.id = next_id;
            multi.command = api_fs::CMD_WRITE;
            multi.flags = (io_channel::PAGE_SIZE + 16) as u32;
            multi.payload.shared_pages_mut()[0] = IoPage::into_u16(donated);
            multi.payload.shared_pages_mut()[1] = forged_server_idx;
            on_msg(multi, server.clone(), runtime.clone(), caps).await;
            let expected = if can_write {
                moto_rt::Error::InvalidArgument
            } else {
                moto_rt::Error::NotAllowed
            };
            st_assert_eq!(responses.recv().await.unwrap().status(), Err(expected));
            st_assert!(client.may_alloc_page(1));
            st_assert!(!server.may_alloc_page(1));
            st_assert!(held_server.bytes().iter().all(|&b| b == 0xa5));
        }

        // Malformed `EntryKind` on `CMD_CREATE_WITH_PERMISSIONS` must still release the donated page.
        let donated = client.alloc_page(1).await.unwrap();
        let mut bad_kind = api_fs::create_with_permissions_msg_encode(
            0,
            EntryKind::File,
            "leaf",
            RolePermissions::all(AccessPermissions::Rw),
            donated,
        );
        bad_kind.id = next_id + 1;
        bad_kind.payload.args_8_mut()[16] = 0xff;
        on_msg(
            bad_kind,
            server.clone(),
            runtime.clone(),
            moto_sys::caps::CAP_FS_WRITE | moto_sys::caps::CAP_SPAWN,
        )
        .await;
        st_assert_eq!(
            responses.recv().await.unwrap().status(),
            Err(moto_rt::Error::InvalidData)
        );
        st_assert!(client.may_alloc_page(1));

        // Client response decoders must reject client-pool indices and oversized `get_name` lengths.
        let held_client = client.alloc_page(1).await.unwrap();
        held_client.bytes_mut().fill(0x5a);
        let mut forged_resp = Msg::new();
        forged_resp.status = moto_rt::E_OK;
        forged_resp.flags = 16 | (1 << 20);
        forged_resp.payload.shared_pages_mut()[0] = 0;
        forged_resp.payload.shared_pages_mut()[api_fs::SINGLE_PAGE_SLOT] = 0;
        st_assert!(api_fs::read_resp_decode(forged_resp, &client).is_err());
        st_assert!(api_fs::read_multi_resp_decode(forged_resp, &client).is_err());
        st_assert!(api_fs::metadata_resp_decode(forged_resp, &client).is_err());
        st_assert!(api_fs::get_name_resp_decode(forged_resp, &client).is_err());
        st_assert!(api_fs::get_mounts_resp_decode(forged_resp, &client).is_err());
        st_assert!(!client.may_alloc_page(1));
        st_assert!(held_client.bytes().iter().all(|&b| b == 0x5a));

        let bad_name_page = server.alloc_page(2).await.unwrap();
        let mut bad_name_resp = api_fs::get_name_resp_encode(1, "ok", bad_name_page);
        bad_name_resp.payload.args_16_mut()[10] = (io_channel::PAGE_SIZE + 1) as u16;
        st_assert_eq!(
            api_fs::get_name_resp_decode(bad_name_resp, &client),
            Err(moto_rt::Error::InvalidData)
        );
        st_assert!(server.may_alloc_page(2));

        drop((held_client, held_server));
        st_assert!(client.may_alloc_page(1));
        st_assert!(server.may_alloc_page(1));
        Ok(())
    })
}

fn spawn_cooperative_yield() -> std::result::Result<(), String> {
    moto_sdk::async_runtime::LocalRuntime::new()
        .block_on(check_spawn_yield())
        .map_err(|err| err.to_string())
}

async fn check_spawn_yield() -> Result<()> {
    async fn ran_sibling_during<T>(fut: impl std::future::Future<Output = T>) -> (T, bool) {
        let done = Rc::new(std::cell::Cell::new(false));
        let interleaved = Rc::new(std::cell::Cell::new(false));
        let (d, i) = (done.clone(), interleaved.clone());
        let probe = moto_sdk::async_runtime::LocalRuntime::spawn(async move { i.set(!d.get()) });
        let out = fut.await;
        done.set(true);
        probe.await;
        (out, interleaved.get())
    }

    fn sparse_rela_header(relasz: u64) -> [u8; 4096] {
        let mut p = [0_u8; 4096];
        p[0..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
        p[16..24].copy_from_slice(&[3, 0, 62, 0, 1, 0, 0, 0]);
        p[24..32].copy_from_slice(&0x1240_u64.to_le_bytes());
        p[32..40].copy_from_slice(&64_u64.to_le_bytes());
        p[54..58].copy_from_slice(&[56, 0, 3, 0]);
        for (i, (ty, fl, off, va, sz)) in [
            (1_u32, 5_u32, 0_u64, 0x1000_u64, 0x1000_u64),
            (1, 4, 0x1000, 0x2000, 1 << 20),
            (2, 6, 0x200, 0x1200, 64),
        ]
        .into_iter()
        .enumerate()
        {
            let a = 64 + i * 56;
            p[a..a + 4].copy_from_slice(&ty.to_le_bytes());
            p[a + 4..a + 8].copy_from_slice(&fl.to_le_bytes());
            for (o, v) in [(8, off), (16, va), (32, sz), (40, sz), (48, 4096)] {
                p[a + o..a + o + 8].copy_from_slice(&v.to_le_bytes());
            }
        }
        for (i, (tag, val)) in [(7_u64, 0x2000_u64), (8, relasz), (9, 24), (0, 0)]
            .into_iter()
            .enumerate()
        {
            p[0x200 + i * 16..0x208 + i * 16].copy_from_slice(&tag.to_le_bytes());
            p[0x208 + i * 16..0x210 + i * 16].copy_from_slice(&val.to_le_bytes());
        }
        p
    }

    let runtime = runtime()?;
    let root = runtime.root()?;
    let all = RolePermissions::all(AccessPermissions::Rwx);
    let file = root
        .write()
        .await?
        .create_entry(Role::System, 0, EntryKind::File, "sparse", all)
        .await?;
    root.write()
        .await?
        .resize(Role::System, file, 512 * 1024)
        .await?;

    // `read_range` stays synchronous for <= 256 KiB and yields on larger reads.
    let mut buf = vec![0_u8; 512 * 1024];
    for (len, expect_yield) in [(256 * 1024, false), (512 * 1024, true)] {
        let (res, yielded) = ran_sibling_during(spawn::read_range(
            &runtime,
            Role::System,
            file,
            0,
            &mut buf[..len],
        ))
        .await;
        res?;
        ensure(yielded == expect_yield, "unexpected read_range yield")?;
    }

    let listener = io_channel::listen("sys-io-spawn-yield-test");
    let (client, mut responses) =
        io_channel::connect("sys-io-spawn-yield-test").map_err(map_native_error)?;
    let (server, _requests) = listener.await.map_err(map_native_error)?;
    let server = runtime
        .channel_budget
        .admit_fs(server)
        .map_err(|_| std::io::Error::other("self-test channel budget"))?;
    let wire = runtime.entry_ids.encode(file);

    const CHUNK: u64 = 2730 * spawn::elf::RELA_ENTRY_SIZE;
    for (idx, (relasz, expect_yield)) in [(4 * CHUNK, false), (5 * CHUNK, true)]
        .into_iter()
        .enumerate()
    {
        let mut fs = root.write().await?;
        fs.resize(Role::System, file, 0).await?;
        fs.write(Role::System, file, 0, &sparse_rela_header(relasz))
            .await?;
        fs.resize(Role::System, file, 0x1000 + (1 << 20)).await?;
        // Low byte of `r_info` in the final record: invalid relocation type 99.
        fs.write(Role::System, file, 0x1000 + relasz - 16, &[99])
            .await?;
        drop(fs);

        let page = client
            .alloc_page(u64::MAX)
            .await
            .map_err(map_native_error)?;
        let req = api_fs::SpawnRequest {
            entry_id: wire,
            capabilities: 0,
            detached: false,
            debug_name: "yield-test".to_owned(),
        };
        let mut msg = api_fs::spawn_msg_encode(&req, page);
        msg.id = idx as u64 + 1;
        let caps = moto_sys::caps::CAP_SPAWN;
        let ((), yielded) =
            ran_sibling_during(on_msg(msg, server.clone(), runtime.clone(), caps)).await;
        let resp = responses.recv().await.map_err(map_native_error)?;
        ensure(
            resp.status() == Err(moto_rt::Error::InvalidArgument),
            "unexpected CMD_SPAWN status",
        )?;
        ensure(yielded == expect_yield, "unexpected scan_relocations yield")?;
    }
    Ok(())
}

/// Verifies internal IO-30 invariants on synthetic fixtures: backend-seeded
/// `rwxrwxrwx` entries under `/system` and `/user` (mount 0 and sub-mounts),
/// `Role::System` mode rejections on `/system` and mount roots, cross-tree
/// sub-mount import denial, and `ROOT_ID` creation of `/system` and `/user`.
fn protected_trees() -> std::result::Result<(), String> {
    moto_sdk::async_runtime::LocalRuntime::new()
        .block_on(protected_trees_inner())
        .map_err(|err| err.to_string())
}

async fn protected_trees_inner() -> Result<()> {
    use AccessPermissions as A;
    use moto_sdk::async_fs::ROOT_ID;
    use moto_sys::caps::{CAP_FS_WRITE, CAP_SYS};

    let all = RolePermissions::all(A::Rwx);
    let clean_dir = RolePermissions::new(A::Rwx, A::Rwx, A::Rx);
    let clean_file = RolePermissions::new(A::Rwx, A::Rw, A::R);
    let none_rw = RolePermissions::new(A::Rwx, A::Rw, A::Rw);
    let (sys_caps, none_caps) = (CAP_SYS | CAP_FS_WRITE, CAP_FS_WRITE);

    let runtime = runtime()?;
    let root = runtime.root()?;
    let mk = async |parent, kind, name, mode, data: Option<&[u8]>| -> Result<u128> {
        let mut fs = root.write().await?;
        let id = fs
            .create_entry(Role::System, parent, kind, name, mode)
            .await?;
        if let Some(bytes) = data {
            fs.write(Role::System, id, 0, bytes).await?;
        }
        Ok(id)
    };
    let system = mk(ROOT_ID, EntryKind::Directory, "system", all, None).await?;
    let sys_file = mk(system, EntryKind::File, "file", all, Some(b"sys")).await?;
    let sys_tmp_sh = mk(system, EntryKind::Directory, "tmp", all, None).await?;
    let user = mk(ROOT_ID, EntryKind::Directory, "user", all, None).await?;
    let user_dir = mk(user, EntryKind::Directory, "dir", all, None).await?;
    let user_file = mk(user_dir, EntryKind::File, "file", all, Some(b"usr")).await?;
    let user_data_sh = mk(user, EntryKind::Directory, "data", all, None).await?;
    let none_dir = mk(ROOT_ID, EntryKind::Directory, "none", all, None).await?;
    let none_file = mk(none_dir, EntryKind::File, "file", all, Some(b"non")).await?;
    let holder = mk(none_dir, EntryKind::Directory, "holder", clean_dir, None).await?;
    let holder_mnt = mk(holder, EntryKind::Directory, "mnt", clean_dir, None).await?;
    let none_tmp_sh = mk(none_dir, EntryKind::Directory, "tmp", all, None).await?;
    let uname_dir = mk(ROOT_ID, EntryKind::Directory, "username", all, None).await?;
    let uname_file = mk(uname_dir, EntryKind::File, "file", all, Some(b"ok")).await?;

    let add_mount = async |shadowed, path: &str, data: Option<&[u8]>| -> Result<(u128, u128)> {
        let point = mounts::MountPoint {
            mount: 0,
            shadowed,
            path: path.into(),
        };
        let mid = runtime
            .mounts
            .borrow_mut()
            .insert(memfs(64 * 1024)?, point)?;
        let mroot = mounts::join(mid, ROOT_ID);
        let Some(bytes) = data else {
            return Ok((mroot, mroot));
        };
        let m = mounts::Resolved::on_mount(&runtime.mounts, mid, ROOT_ID)?;
        let mut fs = m.write().await?;
        let f = fs
            .create_entry(Role::System, ROOT_ID, EntryKind::File, "pre", all)
            .await?;
        fs.write(Role::System, f, 0, bytes).await?;
        Ok((mroot, m.export(f)?))
    };
    let (sys_tmp_root, sub_sys) = add_mount(sys_tmp_sh, "/system/tmp", Some(b"ss")).await?;
    let (user_data_root, sub_user) = add_mount(user_data_sh, "/user/data", Some(b"su")).await?;
    let (none_tmp_root, none_tmp_file) = add_mount(none_tmp_sh, "/none/tmp", Some(b"nt")).await?;
    add_mount(holder_mnt, "/none/holder/mnt", None).await?;

    let listener = io_channel::listen("sys-io-protected-trees-test");
    let (client, mut responses) =
        io_channel::connect("sys-io-protected-trees-test").map_err(map_native_error)?;
    let (server, _requests) = listener.await.map_err(map_native_error)?;
    let server = runtime
        .channel_budget
        .admit_fs(server)
        .map_err(|_| std::io::Error::other("self-test channel budget"))?;

    let mut seq = 1_u64;
    let mut rpc =
        async |rt: &FsRuntime, caps, mut msg: io_channel::Msg| -> Result<io_channel::Msg> {
            msg.id = seq;
            seq += 1;
            on_msg(msg, server.clone(), rt.clone(), caps).await;
            responses.recv().await.map_err(map_native_error)
        };
    let enc = |id| runtime.entry_ids.encode(id);
    let denied = |res: Result<()>| {
        res.err().and_then(|e| e.raw_os_error()) == Some(moto_rt::E_NOT_ALLOWED as i32)
    };
    let page = async || client.alloc_page(u64::MAX).await.map_err(map_native_error);
    let cwp = async |dir, kind, name, mode| -> Result<io_channel::Msg> {
        Ok(api_fs::create_with_permissions_msg_encode(
            dir,
            kind,
            name,
            mode,
            page().await?,
        ))
    };

    // 1. Role::None mutations denied on worst-case `rwxrwxrwx` entries; read/copy-out/lock work.
    for (dir, file) in [
        (system, sys_file),
        (user_dir, user_file),
        (sys_tmp_root, sub_sys),
        (user_data_root, sub_user),
    ] {
        let pages = client
            .alloc_pages(2, u64::MAX)
            .await
            .map_err(map_native_error)?;
        for msg in [
            api_fs::write_msg_encode(enc(file), 0, 1, page().await?),
            api_fs::write_multi_msg_encode(enc(file), 0, 4097, pages),
            api_fs::resize_msg_encode(enc(file), 0),
            api_fs::create_entry_msg_encode(enc(dir), false, "f", page().await?),
            api_fs::create_entry_msg_encode(enc(dir), true, "d", page().await?),
            cwp(enc(dir), EntryKind::File, "p", clean_file).await?,
            api_fs::delete_entry_msg_encode(enc(file)),
            api_fs::set_permissions_msg_encode(enc(file), A::R),
            api_fs::set_all_permissions_msg_encode(enc(file), clean_file),
        ] {
            ensure(
                rpc(&runtime, none_caps, msg).await?.status() == Err(moto_rt::Error::NotAllowed),
                "None mutation in protected tree",
            )?;
        }
        for (src, dst) in [
            (file, dir),
            (file, none_dir),
            (file, none_tmp_root),
            (none_file, dir),
            (none_tmp_file, dir),
        ] {
            ensure(
                denied(move_entry(&runtime, Role::None, src, dst, "mv", false).await),
                "None move touching protected tree",
            )?;
        }
        for (src, sz) in [(none_file, 0), (none_tmp_file, 2)] {
            ensure(
                denied(
                    copy_file_range(&runtime, Role::None, src, 0, file, 0, sz)
                        .await
                        .map(|_| ()),
                ),
                "None copy into protected tree",
            )?;
        }
        let resp = rpc(
            &runtime,
            none_caps,
            api_fs::read_msg_encode(enc(file), 0, 2),
        )
        .await?;
        let (n, p) = api_fs::read_resp_decode(resp, &client).map_err(map_native_error)?;
        drop(p);
        ensure(
            n == 2
                && copy_file_range(&runtime, Role::None, file, 0, none_tmp_file, 0, 2).await? == 2,
            "None read/copy-out in protected tree",
        )?;
        for op in [moto_rt::fs::TRY_LOCK_EXCLUSIVE, moto_rt::fs::UNLOCK] {
            rpc(
                &runtime,
                none_caps,
                api_fs::file_lock_msg_encode(enc(file), 1, op),
            )
            .await?
            .status()
            .map_err(map_native_error)?;
        }
    }
    for file in [uname_file, none_tmp_file] {
        rpc(
            &runtime,
            none_caps,
            api_fs::write_msg_encode(enc(file), 0, 1, page().await?),
        )
        .await?
        .status()
        .map_err(map_native_error)?;
    }

    // 2. Role::System cannot grant None write on `/system` or protected mount roots.
    for (dir, target) in [
        (system, system),
        (system, sys_file),
        (sys_tmp_root, sys_tmp_root),
        (sys_tmp_root, sub_sys),
        (user_data_root, user_data_root),
    ] {
        for forbidden in [none_rw, all] {
            for msg in [
                cwp(enc(dir), EntryKind::File, "nope", forbidden).await?,
                api_fs::set_all_permissions_msg_encode(enc(target), forbidden),
            ] {
                ensure(
                    rpc(&runtime, sys_caps, msg).await?.status() == Err(moto_rt::Error::NotAllowed),
                    "System granting None write in protected tree",
                )?;
            }
        }
    }
    for msg in [
        api_fs::set_all_permissions_msg_encode(enc(user_data_root), clean_dir),
        api_fs::set_all_permissions_msg_encode(enc(uname_dir), all),
    ] {
        rpc(&runtime, sys_caps, msg)
            .await?
            .status()
            .map_err(map_native_error)?;
    }

    // 3. Cross-tree rename rejects importing a directory shadowing an unprotected sub-mount.
    ensure(
        denied(move_entry(&runtime, Role::System, holder, user_dir, "imp-mnt", false).await),
        "cross-tree move imported unprotected sub-mount",
    )?;

    // 4. Empty mount-0 ROOT_ID enforces the same rule for creating `/system` and `/user`.
    let fresh = self::runtime()?;
    for name in ["system", "user"] {
        for (caps, msg) in [
            (
                none_caps,
                api_fs::create_entry_msg_encode(0, true, name, page().await?),
            ),
            (sys_caps, cwp(0, EntryKind::Directory, name, all).await?),
        ] {
            ensure(
                rpc(&fresh, caps, msg).await?.status() == Err(moto_rt::Error::NotAllowed),
                "forbidden /system or /user creation at ROOT_ID",
            )?;
        }
        rpc(
            &fresh,
            sys_caps,
            cwp(0, EntryKind::Directory, name, clean_dir).await?,
        )
        .await?
        .status()
        .map_err(map_native_error)?;
    }
    Ok(())
}
