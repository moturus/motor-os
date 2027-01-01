use std::{io::Seek, path::PathBuf};

/// sys-io FS metric ids read by the benchmarks below (see
/// `sys-io/src/runtime/fs/stats.rs`).
const FS_METRICS: std::ops::Range<u32> = 1002..1014;

/// Read every metric in [`FS_METRICS`] from one snapshot.
///
/// Two reasons not to call `Collector::read()` per metric: it issues a full
/// query per call (12 RPCs, each round-tripping into sys-io's FS runtime), and
/// each call samples a different instant. It is also flaky under load — sys-io
/// assembles this list by asking its FS/NET runtimes for a snapshot, and that
/// request's failure mode is an empty or short metric set returned as success,
/// so an individual read can report NotFound for a metric that always exists.
/// Retry until a complete snapshot arrives; only a persistent absence fails.
pub(crate) fn read_sys_io_fs_metrics(provider: &moto_sdk::stats::ProviderInfo) -> [u64; 12] {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let snapshot = moto_sdk::stats::Collector::query(provider).unwrap_or_default();
        let mut vals = [0_u64; 12];
        let missing = FS_METRICS.clone().position(|metric| {
            match snapshot.iter().find(|e| e.metric == metric) {
                Some(entry) => {
                    vals[(metric - FS_METRICS.start) as usize] = entry.value;
                    false
                }
                None => true,
            }
        });
        let Some(missing) = missing else {
            return vals;
        };
        assert!(
            std::time::Instant::now() < deadline,
            "sys-io stats: metric {} absent from {} entries",
            FS_METRICS.start + missing as u32,
            snapshot.len()
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

fn temp_dir() -> PathBuf {
    let mut path = std::env::temp_dir();
    path.push("systest");
    path
}

/// A busy filesystem connection must not prevent kernel wakes from admitting
/// another connection or delivering that client's intermittent requests.
pub fn concurrent_client_progress_test() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    };
    use std::time::Duration;

    const REQUESTS: usize = 16;
    let stop = Arc::new(AtomicBool::new(false));
    let busy_requests = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicUsize::new(0));
    let (ready_tx, ready_rx) = mpsc::channel();
    let busy_stop = stop.clone();
    let busy_count = busy_requests.clone();
    let busy = std::thread::spawn(move || {
        moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
            let client = moto_sdk::io::fs::FsClient::connect().unwrap();
            client.stat("/user").await.unwrap();
            ready_tx.send(()).unwrap();
            while !busy_stop.load(Ordering::Relaxed) {
                client.stat("/user").await.unwrap();
                busy_count.fetch_add(1, Ordering::Relaxed);
            }
        });
    });
    ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    let (done_tx, done_rx) = mpsc::channel();
    let intermittent_count = completed.clone();
    let started = std::time::Instant::now();
    let intermittent = std::thread::spawn(move || {
        moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
            let client = moto_sdk::io::fs::FsClient::connect().unwrap();
            for _ in 0..REQUESTS {
                // Let this receiver's shared-memory spin window expire, so
                // the server must poll kernel I/O to see its next request.
                std::thread::sleep(Duration::from_millis(5));
                client.stat("/user").await.unwrap();
                intermittent_count.fetch_add(1, Ordering::Relaxed);
            }
            done_tx.send(()).unwrap();
        });
    });

    let outcome = done_rx.recv_timeout(Duration::from_secs(5));
    stop.store(true, Ordering::Relaxed);
    assert!(
        outcome.is_ok(),
        "filesystem client made {}/{} requests while the busy client made {}: {outcome:?}",
        completed.load(Ordering::Relaxed),
        REQUESTS,
        busy_requests.load(Ordering::Relaxed),
    );
    busy.join().unwrap();
    intermittent.join().unwrap();
    println!(
        "    ---- FS: concurrent_client_progress_test PASS ({:?}, {} busy requests)",
        started.elapsed(),
        busy_requests.load(Ordering::Relaxed),
    );
}

fn create_dir_with_children(root: &std::path::Path, depth: u8) {
    assert!(!std::fs::exists(root).unwrap());
    std::fs::create_dir_all(root).unwrap();
    assert!(std::fs::exists(root).unwrap());
    let stats = std::fs::metadata(root).unwrap();
    assert!(stats.is_dir());

    if depth == 0 {
        return;
    }

    for i in 0..2 {
        let mut child = root.to_owned();
        child.push(format!("child 1.{i}"));
        create_dir_with_children(&child, depth - 1);

        std::fs::create_dir(PathBuf::from(root).join(format!("child 2.{i}"))).unwrap();
        std::fs::write(
            PathBuf::from(root).join(format!("file_{i}")),
            b"foo bar baz",
        )
        .unwrap();
    }
}

fn remove_dir_test() {
    use std::io::ErrorKind;

    for dir in [
        crate::temp_path("systest-rmdir"),
        crate::disk_temp_path("systest-rmdir"),
    ] {
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("file");
        std::fs::write(&file, b"keep").unwrap();

        let err = std::fs::remove_dir(&file).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotADirectory, "{file:?}");
        assert!(std::fs::remove_dir(&dir).is_err());
        assert_eq!(std::fs::read(&file).unwrap(), b"keep");

        std::fs::remove_file(&file).unwrap();
        std::fs::remove_dir(&dir).unwrap();
        assert_eq!(
            std::fs::remove_dir(&dir).unwrap_err().kind(),
            ErrorKind::NotFound
        );
    }
    println!("    ---- FS: remove_dir_test PASS");
}

fn remove_dir_all_test() {
    let root = temp_dir();
    let _ = std::fs::remove_dir_all(&root);

    create_dir_with_children(&root, 2);

    assert!(std::fs::exists(&root).unwrap());
    let stats = std::fs::metadata(&root).unwrap();
    assert!(stats.is_dir());
    std::fs::remove_dir_all(&root).unwrap();

    assert!(!std::fs::exists(&root).unwrap());

    println!("    ---- FS: remove_dir_all_test PASS");
}

fn vectored_shared_position_test() {
    const THREADS: u64 = 4;
    const RECORDS: u64 = 128;
    let path = crate::temp_path("systest-vectored-position");
    let path_str = path.to_str().unwrap();

    let _ = std::fs::remove_file(&path);
    let fd = moto_rt::fs::open(
        path_str,
        moto_rt::fs::O_CREATE
            | moto_rt::fs::O_TRUNCATE
            | moto_rt::fs::O_READ
            | moto_rt::fs::O_WRITE,
    )
    .unwrap();
    moto_rt::net::set_nonblocking(fd, true).unwrap();

    assert_eq!(
        moto_rt::fs::write_vectored(fd, &[b"ab", b"", b"cd"]).unwrap(),
        4
    );
    assert_eq!(moto_rt::fs::seek(fd, 0, moto_rt::fs::SEEK_SET).unwrap(), 0);
    let mut first = [0_u8; 1];
    let mut empty = [];
    let mut rest = [0_u8; 3];
    let mut bufs: [&mut [u8]; 3] = [&mut first, &mut empty, &mut rest];
    assert_eq!(moto_rt::fs::read_vectored(fd, &mut bufs).unwrap(), 4);
    assert_eq!([first.as_slice(), rest.as_slice()].concat(), b"abcd");

    moto_rt::fs::truncate(fd, 0).unwrap();
    assert_eq!(moto_rt::fs::seek(fd, 0, moto_rt::fs::SEEK_SET).unwrap(), 0);

    let mut threads = Vec::new();
    for thread_id in 0..THREADS {
        let duplicate = moto_rt::fs::duplicate(fd).unwrap();
        threads.push(std::thread::spawn(move || {
            for record_id in 0..RECORDS {
                let value = (thread_id << 32) | record_id;
                let first = value.to_le_bytes();
                let second = (!value).to_le_bytes();
                assert_eq!(
                    moto_rt::fs::write_vectored(duplicate, &[&first, &second]).unwrap(),
                    16
                );
            }
            moto_rt::fs::close(duplicate).unwrap();
        }));
    }
    for thread in threads {
        thread.join().unwrap();
    }

    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(bytes.len(), (THREADS * RECORDS * 16) as usize);
    let mut records = std::collections::HashSet::new();
    for record in bytes.chunks(16) {
        let value = u64::from_le_bytes(record[..8].try_into().unwrap());
        let complement = u64::from_le_bytes(record[8..].try_into().unwrap());
        assert_eq!(complement, !value, "vectored write was interleaved");
        assert!(records.insert(value), "shared position overwrote a record");
    }
    assert_eq!(records.len(), (THREADS * RECORDS) as usize);

    moto_rt::net::set_nonblocking(fd, false).unwrap();
    moto_rt::fs::close(fd).unwrap();
    std::fs::remove_file(&path).unwrap();
    println!("    ---- FS: vectored_shared_position_test PASS");
}

fn readdir_error_exhausts_stream_test() {
    let root = temp_dir().join("readdir-error-exhausts-stream");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let first_path = root.join("first");
    let second_path = root.join("second");
    std::fs::write(&first_path, b"").unwrap();
    std::fs::write(&second_path, b"").unwrap();

    let fd = moto_rt::fs::opendir(root.to_str().unwrap()).unwrap();
    let returned = moto_rt::fs::readdir(fd).unwrap().unwrap();
    let returned_name =
        std::str::from_utf8(&returned.fname[..returned.fname_size as usize]).unwrap();
    let prefetched = match returned_name {
        "first" => &second_path,
        "second" => &first_path,
        name => panic!("unexpected directory entry {name:?}"),
    };

    // readdir() prefetched this entry as its cursor. Removing it makes the
    // next cursor lookup fail; the error must be returned once, then EOF.
    std::fs::remove_file(prefetched).unwrap();
    assert!(moto_rt::fs::readdir(fd).is_err());
    assert!(moto_rt::fs::readdir(fd).unwrap().is_none());
    moto_rt::fs::closedir(fd).unwrap();

    std::fs::remove_dir_all(&root).unwrap();
    println!("    ---- FS: readdir_error_exhausts_stream_test PASS");
}

fn move_noreplace_test() {
    let root = temp_dir();
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    let source = root.join("move_noreplace_source");
    let target = root.join("move_noreplace_target");
    std::fs::write(&source, b"source").unwrap();
    std::fs::write(&target, b"target").unwrap();

    assert_eq!(
        moto_rt::fs::move_noreplace(source.to_str().unwrap(), target.to_str().unwrap()),
        Err(moto_rt::Error::AlreadyInUse)
    );
    assert_eq!(std::fs::read(&source).unwrap(), b"source");
    assert_eq!(std::fs::read(&target).unwrap(), b"target");

    std::fs::remove_file(&target).unwrap();
    moto_rt::fs::move_noreplace(source.to_str().unwrap(), target.to_str().unwrap()).unwrap();
    assert!(!std::fs::exists(&source).unwrap());
    assert_eq!(std::fs::read(&target).unwrap(), b"source");

    let source_dir = root.join("move_noreplace_source_dir");
    let target_dir = root.join("move_noreplace_target_dir");
    std::fs::create_dir(&source_dir).unwrap();
    std::fs::create_dir(&target_dir).unwrap();
    assert_eq!(
        moto_rt::fs::move_noreplace(source_dir.to_str().unwrap(), target_dir.to_str().unwrap()),
        Err(moto_rt::Error::AlreadyInUse)
    );
    std::fs::remove_dir(&target_dir).unwrap();
    moto_rt::fs::move_noreplace(source_dir.to_str().unwrap(), target_dir.to_str().unwrap())
        .unwrap();
    assert!(!std::fs::exists(&source_dir).unwrap());
    assert!(std::fs::metadata(&target_dir).unwrap().is_dir());

    competing_move_noreplace_test(&root);
    std::fs::remove_dir_all(&root).unwrap();
    println!("    ---- FS: move_noreplace_test PASS");
}

/// A rename replaces a file with a file and an empty directory with a
/// directory, on the RAM filesystem and on the disk. It refuses the other two
/// combinations and leaves both entries as they were.
fn rename_kinds_test() {
    use std::io::ErrorKind;

    for root in [
        crate::temp_path("systest-rename-kinds"),
        crate::disk_temp_path("systest-rename-kinds"),
    ] {
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let (file, dir) = (root.join("file"), root.join("dir"));
        let (target_file, target_dir) = (root.join("target-file"), root.join("target-dir"));
        std::fs::write(&file, b"file").unwrap();
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(&target_file, b"target").unwrap();
        std::fs::create_dir(&target_dir).unwrap();

        // Motor OS has no error code of its own for "is a directory" yet.
        let err = std::fs::rename(&file, &target_dir).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput, "{root:?}");
        let err = std::fs::rename(&dir, &target_file).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotADirectory, "{root:?}");
        assert_eq!(std::fs::read(&file).unwrap(), b"file");
        assert!(std::fs::metadata(&dir).unwrap().is_dir());
        assert_eq!(std::fs::read(&target_file).unwrap(), b"target");
        assert!(std::fs::metadata(&target_dir).unwrap().is_dir());

        std::fs::rename(&file, &target_file).unwrap();
        assert_eq!(std::fs::read(&target_file).unwrap(), b"file");
        std::fs::rename(&dir, &target_dir).unwrap();
        assert!(!std::fs::exists(&dir).unwrap());
        assert!(std::fs::metadata(&target_dir).unwrap().is_dir());
        std::fs::remove_dir_all(&root).unwrap();
    }
    println!("    ---- FS: rename_kinds_test PASS");
}

fn competing_move_noreplace_test(root: &std::path::Path) {
    let target = root.join("published");
    let start = root.join("publish-start");
    let mut children = Vec::new();
    for name in ["first", "second"] {
        let source = root.join(format!("{name}-source"));
        let ready = root.join(format!("{name}-ready"));
        let result = root.join(format!("{name}-result"));
        std::fs::create_dir(&source).unwrap();
        std::fs::write(source.join("value"), name).unwrap();
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "move-noreplace-child",
                source.to_str().unwrap(),
                target.to_str().unwrap(),
                ready.to_str().unwrap(),
                start.to_str().unwrap(),
                result.to_str().unwrap(),
            ])
            .spawn()
            .unwrap();
        children.push((name, child, ready, result));
    }
    for (_, _, ready, _) in &children {
        while !ready.exists() {
            std::thread::yield_now();
        }
    }
    std::fs::write(&start, b"go").unwrap();

    let mut winners = Vec::new();
    for (name, mut child, _, result) in children {
        assert!(child.wait().unwrap().success());
        if std::fs::read_to_string(result).unwrap() == "won" {
            winners.push(name);
        }
    }
    assert_eq!(winners.len(), 1);
    assert_eq!(
        std::fs::read_to_string(target.join("value")).unwrap(),
        winners[0]
    );
}

pub fn move_noreplace_child(args: &[String]) {
    assert_eq!(args.len(), 7);
    let source = &args[2];
    let target = &args[3];
    let ready = &args[4];
    let start = &args[5];
    let result = &args[6];
    std::fs::write(ready, b"ready").unwrap();
    while !std::path::Path::new(start).exists() {
        std::thread::yield_now();
    }
    let outcome = match moto_rt::fs::move_noreplace(source, target) {
        Ok(()) => "won",
        Err(moto_rt::Error::AlreadyInUse) => "lost",
        Err(error) => panic!("competing move_noreplace failed: {error}"),
    };
    std::fs::write(result, outcome).unwrap();
}

fn copy_test() {
    use moto_sdk::io::fs::{AccessPermissions, EntryKind, FsClient, Role, RolePermissions};

    let interactive = crate::has_interactive();
    let role = if interactive {
        Role::Interactive
    } else {
        Role::None
    };

    // A panic aborts systest without cleanup. Keep this fixture outside the
    // shared test directory, where a sealed leftover would break other
    // tests, and heal whatever an earlier run left before starting over.
    let root = crate::none_temp_path("systest-copy");
    let _ = crate::set_directory_access(&root.join("protected"), AccessPermissions::Rwx);
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    let src = root.join("copy_src");
    let dst = root.join("copy_dst");

    // Generate some random source data larger than a single block to exercise
    // the copy loop.
    const LEN: usize = 1024 * 1024 * 3 + 333;
    let mut bytes = vec![0_u8; LEN];
    for byte in &mut bytes {
        *byte = std::random::random(..);
    }

    std::fs::write(&src, bytes.as_slice()).unwrap();

    // Copy to a fresh destination.
    let copied = std::fs::copy(&src, &dst).unwrap();
    assert_eq!(copied, LEN as u64);

    assert!(std::fs::exists(&dst).unwrap());
    let dst_meta = std::fs::metadata(&dst).unwrap();
    assert!(dst_meta.is_file());
    assert_eq!(dst_meta.len(), LEN as u64);

    let dst_bytes = std::fs::read(&dst).unwrap();
    assert_eq!(dst_bytes.len(), LEN);
    assert_eq!(
        moto_rt::fnv1a_hash_64(bytes.as_slice()),
        moto_rt::fnv1a_hash_64(dst_bytes.as_slice())
    );

    // The source must be left untouched.
    let src_meta = std::fs::metadata(&src).unwrap();
    assert!(src_meta.is_file());
    assert_eq!(src_meta.len(), LEN as u64);

    // Copying over an existing file must truncate/overwrite it: first write a
    // smaller file at the destination, then copy a larger one over it.
    let small = b"small contents";
    std::fs::write(&dst, small).unwrap();
    assert_eq!(std::fs::metadata(&dst).unwrap().len(), small.len() as u64);
    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let client = FsClient::connect().unwrap();
        let (destination, EntryKind::File) = client.stat(dst.to_str().unwrap()).await.unwrap()
        else {
            panic!("copy destination is not a file")
        };
        client
            .set_permissions(destination, AccessPermissions::Rx)
            .await
            .unwrap();
        client
            .set_permissions(destination, AccessPermissions::Rwx)
            .await
            .unwrap();
    });

    let copied = std::fs::copy(&src, &dst).unwrap();
    assert_eq!(copied, LEN as u64);
    assert_eq!(std::fs::metadata(&dst).unwrap().len(), LEN as u64);
    let dst_bytes = std::fs::read(&dst).unwrap();
    assert_eq!(
        moto_rt::fnv1a_hash_64(bytes.as_slice()),
        moto_rt::fnv1a_hash_64(dst_bytes.as_slice())
    );
    // Under a writable parent the destination takes the source's mode: the
    // executable became a plain `Rw` file like `src`.
    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let client = FsClient::connect().unwrap();
        let (destination, _) = client.stat(dst.to_str().unwrap()).await.unwrap();
        let permissions = client
            .metadata(destination)
            .await
            .unwrap()
            .permissions()
            .unwrap();
        assert_eq!(AccessPermissions::Rwx, permissions.system);
        if interactive {
            assert_eq!(AccessPermissions::Rw, permissions.interactive);
            assert_eq!(AccessPermissions::R, permissions.none);
        } else {
            assert_eq!(AccessPermissions::Rwx, permissions.interactive);
            assert_eq!(AccessPermissions::Rw, permissions.none);
        }
    });

    // Copying a non-existent source must fail with NotFound.
    let missing = root.join("does_not_exist");
    assert_eq!(
        std::fs::copy(&missing, &dst).err().unwrap().kind(),
        std::io::ErrorKind::NotFound
    );

    // Copying an empty file must succeed and produce an empty file.
    let empty_src = root.join("empty_src");
    let empty_dst = root.join("empty_dst");
    std::fs::write(&empty_src, b"").unwrap();
    let copied = std::fs::copy(&empty_src, &empty_dst).unwrap();
    assert_eq!(copied, 0);
    assert_eq!(std::fs::metadata(&empty_dst).unwrap().len(), 0);

    // A copy installs the source's mode, so a parent that denies the caller
    // `w` refuses it before truncation even though the file itself is
    // writable and already has that mode. The file's own `w` still permits
    // ordinary writes.
    let protected = root.join("protected");
    std::fs::create_dir(&protected).unwrap();
    let protected_dst = protected.join("existing");
    std::fs::write(&protected_dst, b"before copy").unwrap();
    crate::set_directory_access(&protected, AccessPermissions::Rx).unwrap();
    let before = std::fs::metadata(&protected_dst).unwrap();
    assert_eq!(
        std::io::ErrorKind::PermissionDenied,
        std::fs::copy(&src, &protected_dst).unwrap_err().kind()
    );
    assert_eq!(
        b"before copy",
        std::fs::read(&protected_dst).unwrap().as_slice()
    );
    let after = std::fs::metadata(&protected_dst).unwrap();
    assert_eq!(before.permissions(), after.permissions());
    assert_eq!(before.modified().unwrap(), after.modified().unwrap());
    std::fs::write(&protected_dst, b"ordinary write").unwrap();
    assert_eq!(
        b"ordinary write",
        std::fs::read(&protected_dst).unwrap().as_slice()
    );
    let private = root.join("private");
    std::fs::write(&private, b"private contents").unwrap();
    // Interactive can deny None access; None can restrict its own source to R.
    let private_none = if interactive {
        AccessPermissions::None
    } else {
        AccessPermissions::R
    };
    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let client = FsClient::connect().unwrap();
        let (id, _) = client.stat(private.to_str().unwrap()).await.unwrap();
        client
            .set_all_permissions(
                id,
                RolePermissions::new(
                    AccessPermissions::Rwx,
                    if interactive {
                        AccessPermissions::Rw
                    } else {
                        AccessPermissions::Rwx
                    },
                    private_none,
                ),
            )
            .await
            .unwrap();
    });
    let before = std::fs::metadata(&protected_dst).unwrap();
    assert_eq!(
        std::io::ErrorKind::PermissionDenied,
        std::fs::copy(&private, &protected_dst).unwrap_err().kind()
    );
    assert_eq!(
        b"ordinary write",
        std::fs::read(&protected_dst).unwrap().as_slice()
    );
    let after = std::fs::metadata(&protected_dst).unwrap();
    assert_eq!(before.permissions(), after.permissions());
    assert_eq!(before.modified().unwrap(), after.modified().unwrap());

    // Under a writable parent the copy installs the source's private mode.
    crate::set_directory_access(&protected, AccessPermissions::Rwx).unwrap();
    assert_eq!(16, std::fs::copy(&private, &protected_dst).unwrap());
    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let client = FsClient::connect().unwrap();
        let (id, _) = client.stat(protected_dst.to_str().unwrap()).await.unwrap();
        assert_eq!(
            private_none,
            client
                .metadata(id)
                .await
                .unwrap()
                .access(Role::None)
                .unwrap()
        );
    });
    // Sealing the parent again refuses the next copy although the destination
    // already carries the source's mode.
    crate::set_directory_access(&protected, AccessPermissions::Rx).unwrap();
    assert_eq!(
        std::io::ErrorKind::PermissionDenied,
        std::fs::copy(&private, &protected_dst).unwrap_err().kind()
    );
    crate::set_directory_access(&protected, AccessPermissions::Rwx).unwrap();

    let expected = [
        (
            AccessPermissions::R,
            AccessPermissions::R,
            AccessPermissions::R,
            moto_rt::fs::PERM_READ,
        ),
        (
            AccessPermissions::Rw,
            AccessPermissions::Rw,
            AccessPermissions::Rw,
            moto_rt::fs::PERM_READ | moto_rt::fs::PERM_WRITE,
        ),
        (
            AccessPermissions::Rx,
            AccessPermissions::Rx,
            AccessPermissions::R,
            moto_rt::fs::PERM_READ | moto_rt::fs::PERM_EXEC,
        ),
        (
            AccessPermissions::Rwx,
            AccessPermissions::Rx,
            AccessPermissions::Rx,
            moto_rt::fs::PERM_READ | moto_rt::fs::PERM_EXEC,
        ),
    ];
    for (index, (source_access, final_interactive, final_none, destination_perm)) in
        expected.into_iter().enumerate()
    {
        let source = root.join(format!("mode-source-{index}"));
        let destination = root.join(format!("mode-destination-{index}"));
        moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
            let client = FsClient::connect().unwrap();
            let (parent, EntryKind::Directory) = client.stat(root.to_str().unwrap()).await.unwrap()
            else {
                panic!("copy test root is not a directory")
            };
            let staging = if source_access == AccessPermissions::Rwx {
                AccessPermissions::Rwx
            } else {
                AccessPermissions::Rw
            };
            let source_id = client
                .create_entry_with_permissions(
                    parent,
                    EntryKind::File,
                    source.file_name().unwrap().to_str().unwrap(),
                    RolePermissions::new(
                        AccessPermissions::Rwx,
                        if interactive {
                            staging
                        } else {
                            AccessPermissions::Rwx
                        },
                        staging,
                    ),
                )
                .await
                .unwrap();
            client.write(source_id, 0, b"mode").await.unwrap();
            if staging != source_access {
                client
                    .set_permissions(source_id, source_access)
                    .await
                    .unwrap();
            }
            assert_eq!(
                source_access,
                client
                    .metadata(source_id)
                    .await
                    .unwrap()
                    .access(role)
                    .unwrap()
            );
        });

        assert_eq!(4, std::fs::copy(&source, &destination).unwrap());
        assert_eq!(
            destination_perm,
            moto_rt::fs::stat(destination.to_str().unwrap())
                .unwrap()
                .perm
        );
        moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
            let client = FsClient::connect().unwrap();
            let (destination_id, EntryKind::File) =
                client.stat(destination.to_str().unwrap()).await.unwrap()
            else {
                panic!("copy destination is not a file")
            };
            let metadata = client.metadata(destination_id).await.unwrap();
            assert_eq!(
                AccessPermissions::Rwx,
                metadata.access(Role::System).unwrap()
            );
            assert_eq!(
                if interactive {
                    final_interactive
                } else {
                    AccessPermissions::Rwx
                },
                metadata.access(Role::Interactive).unwrap()
            );
            assert_eq!(
                if interactive {
                    final_none
                } else {
                    final_interactive
                },
                metadata.access(Role::None).unwrap()
            );
        });
    }

    std::fs::remove_dir_all(&root).unwrap();
    assert!(!std::fs::exists(&root).unwrap());

    println!("    ---- FS: copy_test PASS");
}

/// A copy whose finished mode a higher role's byte cannot hold is refused
/// before the destination changes, not after its contents were replaced.
fn copy_ceiling_test() {
    use moto_sdk::io::fs::{AccessPermissions, EntryKind, FsClient, RolePermissions};

    // The setup edits Interactive's byte and runs the denied copy as None.
    if !crate::has_interactive() {
        println!("    ---- FS: copy_ceiling_test runs under Interactive with a None child");
        return;
    }

    let root = crate::none_temp_path("systest-copy-ceiling");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let source = root.join("executable");
    let destination = root.join("plain");
    let script = b"#!/user/bin/rush\nexit 0\n";
    std::fs::write(&source, script).unwrap();
    std::fs::write(&destination, b"before copy").unwrap();
    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let client = FsClient::connect().unwrap();
        let (root_id, EntryKind::Directory) = client.stat(root.to_str().unwrap()).await.unwrap()
        else {
            panic!("copy root is not a directory")
        };
        client
            .set_all_permissions(root_id, RolePermissions::all(AccessPermissions::Rwx))
            .await
            .unwrap();
        let (source_id, EntryKind::File) = client.stat(source.to_str().unwrap()).await.unwrap()
        else {
            panic!("copy source is not a file")
        };
        let executable = RolePermissions::new(
            AccessPermissions::Rwx,
            AccessPermissions::Rx,
            AccessPermissions::Rx,
        );
        client
            .set_all_permissions(source_id, executable)
            .await
            .unwrap();
        let (destination_id, EntryKind::File) =
            client.stat(destination.to_str().unwrap()).await.unwrap()
        else {
            panic!("copy destination is not a file")
        };
        let plain = RolePermissions::new(
            AccessPermissions::Rwx,
            AccessPermissions::Rw,
            AccessPermissions::Rw,
        );
        client
            .set_all_permissions(destination_id, plain)
            .await
            .unwrap();
    });

    // A None copy would make the None byte `Rx`, which Interactive's `Rw`
    // cannot hold.
    let before = std::fs::metadata(&destination).unwrap();
    let output = std::process::Command::new("/user/bin/sysbox")
        .args([
            "cp",
            source.to_str().unwrap(),
            destination.to_str().unwrap(),
        ])
        .env(
            moto_sys::caps::MOTOR_OS_CAPS_ENV_KEY,
            format!("0x{:x}", crate::IO_CAPS),
        )
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "ceiling copy succeeded: {output:?}"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("NotAllowed"),
        "ceiling copy: {output:?}"
    );
    assert_eq!(
        b"before copy",
        std::fs::read(&destination).unwrap().as_slice()
    );
    let after = std::fs::metadata(&destination).unwrap();
    assert_eq!(before.permissions(), after.permissions());
    assert_eq!(before.modified().unwrap(), after.modified().unwrap());

    // Interactive's `Rx` fits under System's `Rwx`: the same copy succeeds.
    assert_eq!(
        script.len() as u64,
        std::fs::copy(&source, &destination).unwrap()
    );
    assert_eq!(script, std::fs::read(&destination).unwrap().as_slice());

    std::fs::remove_dir_all(&root).unwrap();
    println!("    ---- FS: copy_ceiling_test PASS");
}

fn directory_data_requests_test() {
    use moto_sdk::io::fs::{EntryKind, FsClient};

    let root = temp_dir();
    std::fs::create_dir_all(&root).unwrap();
    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let client = FsClient::connect().unwrap();
        let (directory, EntryKind::Directory) = client.stat(root.to_str().unwrap()).await.unwrap()
        else {
            panic!("filesystem test root is not a directory")
        };
        let mut byte = [0_u8; 1];
        assert_eq!(
            Err(moto_rt::Error::InvalidArgument),
            client.read(directory, 0, &mut byte).await
        );
        assert_eq!(
            Err(moto_rt::Error::InvalidArgument),
            client.write(directory, 0, &byte).await
        );
        assert_eq!(
            Err(moto_rt::Error::InvalidArgument),
            client.resize(directory, 1).await
        );
        client.stat(root.to_str().unwrap()).await.unwrap();
    });
    println!("    ---- FS: directory_data_requests_test PASS");
}

pub fn smoke_test() {
    let source_path = crate::temp_path("systest-fs-foo");
    let target_path = crate::temp_path("systest-fs-bar");
    if std::fs::metadata(&source_path).is_ok() {
        std::fs::remove_file(&source_path).unwrap();
    }
    if std::fs::metadata(&target_path).is_ok() {
        std::fs::remove_file(&target_path).unwrap();
    }

    assert_eq!(
        std::fs::metadata(&source_path).err().unwrap().kind(),
        std::io::ErrorKind::NotFound
    );
    assert_eq!(
        std::fs::metadata(&target_path).err().unwrap().kind(),
        std::io::ErrorKind::NotFound
    );

    std::fs::write(&source_path, "bar").expect("async write failed");
    let bytes = std::fs::read(&source_path).expect("async read failed");
    assert_eq!(bytes.as_slice(), "bar".as_bytes());

    // The read-back holds a second copy, so a small guest gets a quarter of
    // its spare memory per copy.
    let spare_bytes = crate::spare_pages() as usize * moto_sys::sys_mem::PAGE_SIZE_SMALL as usize;
    let len = (1024 * 1024 * 19).min(spare_bytes / 4) + 1001;

    let mut bytes = vec![0; len];
    for byte in &mut bytes {
        *byte = std::random::random(..);
    }

    // add stats
    let sys_io_provider = moto_sdk::stats::Collector::providers()
        .into_iter()
        .find(|p| p.id == 2)
        .unwrap();

    let stats_before = read_sys_io_fs_metrics(&sys_io_provider);

    // WRITE.
    let ts0 = std::time::Instant::now();
    std::fs::write(&target_path, bytes.as_slice()).unwrap();
    let dur_write = ts0.elapsed();
    let cpu_usage_write = crate::mpmc::get_cpu_usage();

    // Sleep to let async writes to flush and not pollute read time/stats.
    std::thread::sleep(std::time::Duration::from_millis(100));

    // READ.
    run_pstat("before");
    let ts1 = std::time::Instant::now();
    let bytes_back = std::fs::read(&target_path).unwrap();
    let dur_read = ts1.elapsed();
    let cpu_usage_read = crate::mpmc::get_cpu_usage();
    run_pstat("after");

    let stats_after = read_sys_io_fs_metrics(&sys_io_provider);

    for idx in 0..12 {
        println!(
            "sys-io::{} metric values before/after write+read: {} - {}",
            idx + 1002,
            stats_before[idx],
            stats_after[idx]
        );
    }

    assert_eq!(
        moto_rt::fnv1a_hash_64(bytes.as_slice()),
        moto_rt::fnv1a_hash_64(bytes_back.as_slice())
    );

    let write_mbps = (bytes.len() as f64) / dur_write.as_secs_f64() / (1024.0 * 1024.0);
    let read_mbps = (bytes.len() as f64) / dur_read.as_secs_f64() / (1024.0 * 1024.0);
    println!(
        "async FS smoke test: write {:.3} mbps; read: {:.3} mbps",
        write_mbps, read_mbps
    );

    print!("\tcpu usage writing: ");
    for n in &cpu_usage_write {
        print!("{: >5.1}% ", (*n) * 100.0);
    }
    println!();
    print!("\tcpu usage reading: ");
    for n in &cpu_usage_read {
        print!("{: >5.1}% ", (*n) * 100.0);
    }
    println!();
    let metadata = std::fs::metadata(&target_path).unwrap();
    assert!(metadata.is_file());
    assert_eq!(metadata.len(), bytes.len() as u64);

    std::fs::remove_file(&source_path).unwrap();
    std::fs::remove_file(&target_path).unwrap();

    assert_eq!(
        std::fs::metadata(&source_path).err().unwrap().kind(),
        std::io::ErrorKind::NotFound
    );
    assert_eq!(
        std::fs::metadata(&target_path).err().unwrap().kind(),
        std::io::ErrorKind::NotFound
    );

    println!("    ---- FS: smoke_test PASS");
}

/// Check the capacity reported by the mounted root filesystem.
fn block_cache_capacity_test() {
    let ram_mib = crate::guest_ram_mib();
    let expected_mib = match ram_mib {
        0..256 => (ram_mib / 32).max(1),
        256..1639 => 16,
        _ => (ram_mib / 1024 + 1) * 16,
    };
    assert_eq!(
        crate::tcp::read_sys_io_metric("fs.cache.capacity_bytes"),
        expected_mib << 20,
        "block cache capacity for {ram_mib} MiB of estimated RAM"
    );
    println!("    ---- FS: block_cache_capacity_test PASS ({expected_mib} MiB)");
}

/// Repeatedly reads a file that fits entirely in sys-io's block cache (at
/// least 2 MiB from 64 MiB of RAM up): the same per-message pipeline as
/// `smoke_test`'s streaming read, but with zero device reads and no
/// readahead. Comparing
/// its MB/s and sys-io CPU/block against the streaming benchmark splits
/// per-message CPU costs from per-device-miss CPU costs.
pub fn hot_cache_read_test() {
    println!("    ---- FS: hot_cache_read_test starting...");

    const LEN: usize = 1024 * 1024 + 512 * 1024; // 1.5MB: fits in the block cache.
    const PASSES: usize = 13; // ~19.5MB total, comparable to smoke_test's read.

    let mut bytes = vec![0; LEN];
    for byte in &mut bytes {
        *byte = std::random::random(..);
    }
    let path = crate::disk_temp_path("systest-fs-hot");
    std::fs::write(&path, bytes.as_slice()).unwrap();

    // Warm the cache; also verifies the content.
    let bytes_back = std::fs::read(&path).unwrap();
    assert_eq!(
        moto_rt::fnv1a_hash_64(bytes.as_slice()),
        moto_rt::fnv1a_hash_64(bytes_back.as_slice())
    );

    let sys_io_provider = moto_sdk::stats::Collector::providers()
        .into_iter()
        .find(|p| p.id == 2)
        .unwrap();

    let stats_before = read_sys_io_fs_metrics(&sys_io_provider);

    run_pstat("hot before");
    let ts = std::time::Instant::now();
    let mut total_read = 0_usize;
    for _ in 0..PASSES {
        total_read += std::fs::read(&path).unwrap().len();
    }
    let dur = ts.elapsed();
    let cpu_usage = crate::mpmc::get_cpu_usage();
    run_pstat("hot after");

    let stats_after = read_sys_io_fs_metrics(&sys_io_provider);

    for idx in 0..12 {
        println!(
            "sys-io::{} metric values before/after hot read: {} - {}",
            idx + 1002,
            stats_before[idx],
            stats_after[idx]
        );
    }

    let read_mbps = (total_read as f64) / dur.as_secs_f64() / (1024.0 * 1024.0);
    println!(
        "hot cache read: {:.3} mbps ({} passes x {} bytes in {:?})",
        read_mbps, PASSES, LEN, dur
    );
    print!("\tcpu usage hot reading: ");
    for n in &cpu_usage {
        print!("{: >5.1}% ", (*n) * 100.0);
    }
    println!();

    // The timed loop above measures throughput and so only sums lengths; a
    // cache handing back a right-sized wrong page would pass it. Re-verify
    // the content once the measurement is done.
    let bytes_back = std::fs::read(&path).unwrap();
    assert_eq!(
        moto_rt::fnv1a_hash_64(bytes.as_slice()),
        moto_rt::fnv1a_hash_64(bytes_back.as_slice()),
        "hot cache returned wrong content after {PASSES} passes"
    );

    std::fs::remove_file(&path).unwrap();
    println!("    ---- FS: hot_cache_read_test PASS");
}

fn run_pstat(timing: &str) {
    let this_pid = moto_sys::current_pid();

    let kernel = moto_sdk::stats::Collector::kernel();
    let kernel_cpu = moto_sdk::stats::Collector::read(&kernel, 1, 1).unwrap();
    let sys_io_cpu = moto_sdk::stats::Collector::read(&kernel, 1, 2).unwrap();
    let systest_cpu = moto_sdk::stats::Collector::read(&kernel, 1, this_pid).unwrap();

    println!(
        "CPU usage {timing}:\n    kernel: {kernel_cpu} sys-io: {sys_io_cpu} systest: {systest_cpu}"
    );

    // SysCpuWaits = metric 8, SysCpuWakes = metric 9: how often each side
    // blocks/wakes the other (per-response wake/sleep thrash shows up here).
    let sys_io_waits = moto_sdk::stats::Collector::read(&kernel, 8, 2).unwrap();
    let sys_io_wakes = moto_sdk::stats::Collector::read(&kernel, 9, 2).unwrap();
    let systest_waits = moto_sdk::stats::Collector::read(&kernel, 8, this_pid).unwrap();
    let systest_wakes = moto_sdk::stats::Collector::read(&kernel, 9, this_pid).unwrap();
    println!(
        "waits/wakes {timing}:\n    sys-io: {sys_io_waits}/{sys_io_wakes} systest: {systest_waits}/{systest_wakes}"
    );

    // Large (>4KB) heap allocations bypass frusa and hit SysMem alloc/free
    // directly; each freed 4KB page triggers a broadcast TLB shootdown
    // (kernel tlb.rs::invalidate: IPI all CPUs + spin for acks) charged to
    // the caller. SysMem* = metrics 4/5/6 (systest scope); shootdown/wakeup
    // IPIs = metrics 19/18 (kernel scope, remote CPUs only); IrqPfFired = 20.
    let mem_calls = moto_sdk::stats::Collector::read(&kernel, 4, this_pid).unwrap();
    let mem_maps = moto_sdk::stats::Collector::read(&kernel, 5, this_pid).unwrap();
    let mem_unmaps = moto_sdk::stats::Collector::read(&kernel, 6, this_pid).unwrap();
    let tlb_shootdowns = moto_sdk::stats::Collector::read(&kernel, 19, 1).unwrap();
    let wakeup_irqs = moto_sdk::stats::Collector::read(&kernel, 18, 1).unwrap();
    let pf_irqs = moto_sdk::stats::Collector::read(&kernel, 20, 1).unwrap();
    println!(
        "systest mem calls/maps/unmaps {timing}: {mem_calls}/{mem_maps}/{mem_unmaps}\n\
         kernel irqs tlb_shootdown/wakeup/pf {timing}: {tlb_shootdowns}/{wakeup_irqs}/{pf_irqs}"
    );
    println!(
        "Time since UNIX_EPOCH {timing}: {:?}",
        std::time::SystemTime::now().duration_since(std::time::SystemTime::UNIX_EPOCH)
    );
}

fn resize_test() {
    println!("    ---- FS: resize_test starting...");
    const LEN: usize = 1024 * 1024 * 7 + 131;

    let mut bytes = vec![0; LEN];
    for byte in &mut bytes {
        *byte = std::random::random(..);
    }

    let path = crate::temp_path("systest-fs-resize");
    std::fs::write(&path, bytes.as_slice()).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(file.metadata().unwrap().len(), LEN as u64);

    println!("    ---- FS: resize_test resizing...");
    // A read-only handle must be refused before anything is resized.
    assert_eq!(
        std::io::ErrorKind::PermissionDenied,
        file.set_len(8192 + 11).unwrap_err().kind()
    );
    assert_eq!(file.metadata().unwrap().len(), LEN as u64);
    drop(file);

    let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.set_len(8192 + 11).unwrap();
    assert_eq!(file.metadata().unwrap().len(), 8192 + 11);

    drop(file);
    std::fs::remove_file(&path).unwrap();

    // Exercise MotorFs 2-level B+-tree underflow, 1-key right-leaf emptying,
    // single-child root collapse, and leading sparse-hole truncation on disk.
    use std::io::{Read, Seek, SeekFrom, Write};
    const BS: u64 = 4096;
    let disk_path = crate::disk_temp_path("systest-fs-truncated-underflow");
    let _ = std::fs::remove_file(&disk_path);
    {
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&disk_path)
            .unwrap();
        let mut blk = [0_u8; BS as usize];
        for b in 0..235_u64 {
            blk.fill((b as u8).wrapping_mul(37).wrapping_add(3));
            f.write_all(&blk).unwrap();
        }
        // Leave 114 keys in the left leaf and 1 key (114) in the right leaf,
        // then shrink one block at a time across empty-leaf removal and root collapse.
        f.set_len(115 * BS).unwrap();
        for remaining in (107..=114_u64).rev() {
            f.set_len(remaining * BS).unwrap();
        }
        f.seek(SeekFrom::Start(106 * BS)).unwrap();
        f.read_exact(&mut blk).unwrap();
        assert!(
            blk.iter()
                .all(|&x| x == (106_u8).wrapping_mul(37).wrapping_add(3))
        );
    }
    std::fs::remove_file(&disk_path).unwrap();

    {
        let mut sparse = std::fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&disk_path)
            .unwrap();
        sparse.seek(SeekFrom::Start(100 * BS)).unwrap();
        let blk = [0xa7_u8; BS as usize];
        for _ in 100..345_u64 {
            sparse.write_all(&blk).unwrap();
        }
        sparse.set_len(50 * BS).unwrap();
        sparse.seek(SeekFrom::Start(0)).unwrap();
        let mut got = [0xff_u8; BS as usize];
        sparse.read_exact(&mut got).unwrap();
        assert!(got.iter().all(|&x| x == 0));
        sparse.seek(SeekFrom::Start(0)).unwrap();
        sparse.write_all(&[0x5a_u8; BS as usize]).unwrap();
        assert_eq!(
            sparse.set_len((1_u64 << 53) + 1).unwrap_err().kind(),
            std::io::ErrorKind::FileTooLarge
        );
    }
    std::fs::remove_file(&disk_path).unwrap();
    println!("    ---- FS: resize_test PASS");
}

/// Retained write completions used to exhaust CHV's 128-entry block queue
/// before the worker could reach Commit and release their descriptors.
pub fn scattered_writes_test() {
    use std::os::fd::AsRawFd;

    const FILES: usize = 248;
    const STRIDE: usize = 4;
    const LEN: usize = 1024; // Inline data: each file occupies one entry block.
    let root = crate::disk_temp_path("systest-fs-scattered-writes");
    std::fs::create_dir(&root).unwrap();
    let paths: Vec<_> = (0..FILES).map(|i| root.join(format!("{i:03}"))).collect();
    for (i, path) in paths.iter().enumerate() {
        std::fs::write(path, [i as u8; LEN]).unwrap();
    }

    // Right after boot sys-io's stats provider can be absent for a moment;
    // wait for it as read_sys_io_fs_metrics waits for its metrics.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let sys_io_provider = loop {
        if let Some(provider) = moto_sdk::stats::Collector::providers()
            .into_iter()
            .find(|p| p.id == 2)
        {
            break provider;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "sys-io stats provider absent"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    // Open during setup: debug logging from open must not split the write batch.
    let files: Vec<_> = paths
        .iter()
        .enumerate()
        .step_by(STRIDE)
        .map(|(i, path)| {
            (
                i,
                std::fs::OpenOptions::new().write(true).open(path).unwrap(),
            )
        })
        .collect();
    let flush_file = std::fs::File::open(&paths[0]).unwrap();
    let overwrites: Vec<_> = files
        .iter()
        .map(|(i, file)| {
            (
                moto_rt::fs::get_file_attr(file.as_raw_fd())
                    .unwrap()
                    .entry_id,
                !(*i as u8),
            )
        })
        .collect();
    let mut runtime = moto_sdk::async_runtime::LocalRuntime::new();
    let client = moto_sdk::io::fs::FsClient::connect().unwrap();
    // Empty the creation batch before measuring the 62 one-block overwrites.
    moto_rt::fs::flush(flush_file.as_raw_fd()).unwrap();
    let before = read_sys_io_fs_metrics(&sys_io_provider);
    let started = std::time::Instant::now();
    // Submit the whole batch before waiting for completions. Blocking round
    // trips can outlast the automatic flush interval on oversubscribed CPUs.
    runtime.block_on(async {
        client.enable_response_pump();
        moto_sdk::async_runtime::LocalRuntime::spawn(client.clone().run_response_pump());
        let writes: Vec<_> = overwrites
            .into_iter()
            .map(|(entry_id, byte)| {
                let client = client.clone();
                moto_sdk::async_runtime::LocalRuntime::spawn(async move {
                    assert_eq!(client.write(entry_id, 0, &[byte; LEN]).await.unwrap(), LEN);
                })
            })
            .collect();
        for write in writes {
            write.await;
        }
    });
    let overwrite_elapsed = started.elapsed();
    moto_rt::fs::flush(flush_file.as_raw_fd()).unwrap();
    let after = read_sys_io_fs_metrics(&sys_io_provider);
    let requests = after[8] - before[8]; // FS_DEVICE_WRITES (1010).
    let blocks = after[11] - before[11]; // FS_DEVICE_WRITE_BLOCKS (1013).
    println!(
        "    ---- FS: scattered writes: {requests} global requests, {blocks} global blocks; \
         overwrites {overwrite_elapsed:?}, through flush {:?}",
        started.elapsed()
    );
    // Debug builds log filesystem activity to the kernel log, whose writes
    // share these counters, so the batch shape is asserted in release only:
    // 62 log blocks in 4 requests, the superblock to the log, `runs`
    // main-area requests for 62 blocks, and the superblock again, i.e. 126
    // blocks and runs + 6 requests. Fewer than 34 runs would fit a 128-entry
    // queue and not reproduce the hang: a broken precondition, not a fix.
    #[cfg(not(debug_assertions))]
    {
        assert_eq!(blocks, 126, "the overwrites did not form one batch");
        let runs = requests.checked_sub(6).unwrap();
        assert!(runs >= 34, "only {runs} main-area runs; at least 34 needed");
    }

    drop(files);
    for (i, path) in paths.iter().enumerate() {
        let expected = if i % STRIDE == 0 { !(i as u8) } else { i as u8 };
        assert_eq!(std::fs::read(path).unwrap(), [expected; LEN]);
    }
    drop(flush_file);
    std::fs::remove_dir_all(&root).unwrap();
    println!("    ---- FS: scattered_writes_test PASS");
}

/// Regression test for a sys-io reentrancy panic: a `RefCell` double-borrow in
/// motor-fs's txn_log committer (`spawn_txn_committer_task`).
///
/// sys-io is single-threaded but cooperatively concurrent. The txn committer,
/// the timeout flushers, and `log_txn` all share one `Rc<RefCell<TxnBatch>>`.
/// A `CMD_FLUSH` that found the txn batch already empty used to make the
/// committer hold `borrow_mut()` across the block-device flush await
/// (`AsyncStub::flush`, which suspends on a background-task oneshot). A timeout
/// flusher waking in that window then called `borrow_mut()` again and panicked,
/// taking sys-io — and thus all of the VM's I/O — down.
///
/// The race is internal to sys-io, so a single client stream can drive it:
/// every write makes the batch non-empty (sys-io spawns a ~50ms timeout
/// flusher); the first flush commits the batch, the second finds it empty and
/// exercises the vulnerable branch. Hammering write+flush+flush keeps many
/// timeout flushers firing while empty flushes are in flight, so the coincidence
/// is hit within a fraction of a second. Extra threads just keep the sys-io
/// pipeline full and interleave flushes across batches.
///
/// Without the fix sys-io panics (the serial console shows "RefCell already
/// borrowed" pointing at txn_log.rs, and this test then hangs on an I/O that
/// never completes). With the fix it runs to completion.
pub fn concurrent_flush_stress_test() {
    use std::io::{SeekFrom, Write};
    use std::os::fd::AsRawFd;

    println!("    ---- FS: concurrent_flush_stress_test starting...");

    const THREADS: usize = 4;
    const ITERS: usize = 4000;
    /// Wall-clock cap on the stress loop.
    ///
    /// The iteration count alone is not a bound on duration: this loop is
    /// throughput-limited by sys-io's FS runtime, so on a host that
    /// oversubscribes vCPUs (the stress-soak configuration) it runs roughly 25x
    /// slower and 4000 iterations take ~5.5 min -- past the soak's 240s
    /// per-suite timeout, which then killed systest mid-test and reported it as
    /// a hang. Stop early instead; the race this guards (the flush-batch
    /// double-borrow) is hit thousands of times either way.
    const BUDGET: std::time::Duration = std::time::Duration::from_secs(45);

    // Per-thread progress, so a stall here is distinguishable from mere
    // slowness (this test is the heaviest fs load systest generates).
    let progress: std::sync::Arc<Vec<std::sync::atomic::AtomicUsize>> =
        std::sync::Arc::new((0..THREADS).map(|_| Default::default()).collect());
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let watchdog = {
        let (progress, done) = (progress.clone(), done.clone());
        std::thread::spawn(move || {
            let start = std::time::Instant::now();
            while !done.load(std::sync::atomic::Ordering::Relaxed) {
                std::thread::sleep(std::time::Duration::from_secs(5));
                if done.load(std::sync::atomic::Ordering::Relaxed) {
                    break;
                }
                let counts: Vec<usize> = progress
                    .iter()
                    .map(|c| c.load(std::sync::atomic::Ordering::Relaxed))
                    .collect();
                println!(
                    "    ---- FS: concurrent_flush_stress_test +{}s: {counts:?} of {ITERS}",
                    start.elapsed().as_secs()
                );
            }
        })
    };

    let started = std::time::Instant::now();
    let mut handles = Vec::with_capacity(THREADS);
    for t in 0..THREADS {
        let progress = progress.clone();
        handles.push(std::thread::spawn(move || {
            let path = crate::disk_temp_path(&format!("systest-flush-stress-{t}"));
            let _ = std::fs::remove_file(&path);
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&path)
                .unwrap();
            // Flush directly via moto_rt so we always emit CMD_FLUSH regardless
            // of how std maps `Write::flush` for files.
            let fd = file.as_raw_fd();

            for i in 0..ITERS {
                // Keep the file a single block; each write dirties it, so sys-io
                // opens a txn batch and (when it was empty) spawns a timeout
                // flusher that fires ~MAX_FLUSH_DELAY_MS later.
                file.seek(SeekFrom::Start(0)).unwrap();
                file.write_all(&[i as u8, (i >> 8) as u8]).unwrap();

                // First flush commits the (non-empty) batch; the second finds
                // the batch empty -> the branch that used to double-borrow.
                moto_rt::fs::flush(fd).unwrap();
                moto_rt::fs::flush(fd).unwrap();
                progress[t].store(i + 1, std::sync::atomic::Ordering::Relaxed);

                if (i & 63) == 63 && started.elapsed() > BUDGET {
                    break;
                }
            }

            drop(file);
            let _ = std::fs::remove_file(&path);
        }));
    }

    for h in handles {
        h.join().unwrap();
    }
    done.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = watchdog.join();

    let iters: Vec<usize> = progress
        .iter()
        .map(|c| c.load(std::sync::atomic::Ordering::Relaxed))
        .collect();
    println!(
        "    ---- FS: concurrent_flush_stress_test PASS ({}ms, {iters:?} of {ITERS} per thread)",
        started.elapsed().as_millis()
    );
}

fn permissions_vdso_test() {
    use std::os::fd::AsRawFd;

    const RW: u64 = moto_rt::fs::PERM_READ | moto_rt::fs::PERM_WRITE;
    const RX: u64 = moto_rt::fs::PERM_READ | moto_rt::fs::PERM_EXEC;
    const RWX: u64 = RW | moto_rt::fs::PERM_EXEC;

    let path = crate::temp_path("systest-permissions-vdso");
    let path_str = path.to_str().unwrap();
    let _ = std::fs::remove_file(&path);
    std::fs::write(&path, b"permissions").unwrap();

    assert_eq!(moto_rt::fs::stat(path_str).unwrap().perm, RW);
    assert_eq!(
        moto_rt::fs::set_perm(path_str, RWX),
        Err(moto_rt::Error::NotAllowed)
    );
    moto_rt::fs::set_perm(path_str, RX).unwrap();
    assert_eq!(moto_rt::fs::stat(path_str).unwrap().perm, RX);

    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(
        moto_rt::fs::get_file_attr(file.as_raw_fd()).unwrap().perm,
        RX
    );
    moto_rt::fs::set_file_perm(file.as_raw_fd(), RWX).unwrap();
    assert_eq!(
        moto_rt::fs::get_file_attr(file.as_raw_fd()).unwrap().perm,
        RWX
    );
    moto_rt::fs::set_file_perm(file.as_raw_fd(), moto_rt::fs::PERM_READ).unwrap();
    assert_eq!(
        moto_rt::fs::get_file_attr(file.as_raw_fd()).unwrap().perm,
        moto_rt::fs::PERM_READ
    );

    assert_eq!(
        moto_rt::fs::set_perm(path_str, moto_rt::fs::PERM_WRITE),
        Err(moto_rt::Error::InvalidArgument)
    );
    assert_eq!(
        moto_rt::fs::set_file_perm(-1, moto_rt::fs::PERM_READ),
        Err(moto_rt::Error::BadHandle)
    );

    drop(file);
    std::fs::remove_file(&path).unwrap();
    println!("    ---- FS: permissions_vdso_test PASS");
}

// ---------------------------------------------------------------------------
// Concurrent large-file reads.
//
// Every other FS test here reads a file from a single thread of a single
// process, at idle, and the largest of them is 19 MB. That leaves the read
// path's concurrent behaviour untested: the shared block cache, the B+tree
// lookup cursors, readahead, and multi-page read responses are all global to
// sys-io and only interesting when several readers stream at once. It also
// leaves wrong-data reads undetectable where they are checked at all --
// `hot_cache_read_test` asserts only the length it read back.
//
// The file below is written with a self-describing pattern: the u64 at offset
// `o` is `o`. A reader therefore validates position as well as content, and a
// block served from the wrong place in the file names its true origin in the
// assertion instead of just reporting a mismatch.
// ---------------------------------------------------------------------------

/// Three times sys-io's 16 MB block cache, so most reads miss it and reach
/// the device. A multiple of [`PATTERN_CHUNK`].
const PATTERN_FILE_LEN: u64 = 48 * 1024 * 1024;
const PATTERN_CHUNK: usize = 64 * 1024;
fn write_pattern_file(path: &str, len: u64) {
    use std::io::Write;

    let mut file = std::fs::File::create(path).unwrap();
    let mut chunk = vec![0_u8; PATTERN_CHUNK];
    let mut offset = 0_u64;
    while offset < len {
        let this = ((len - offset) as usize).min(PATTERN_CHUNK);
        for idx in (0..this).step_by(8) {
            chunk[idx..idx + 8].copy_from_slice(&(offset + idx as u64).to_le_bytes());
        }
        file.write_all(&chunk[..this]).unwrap();
        offset += this as u64;
    }
    file.flush().unwrap();
}

fn check_pattern(buf: &[u8], file_offset: u64, label: &str) {
    for idx in (0..buf.len()).step_by(8) {
        let got = u64::from_le_bytes(buf[idx..idx + 8].try_into().unwrap());
        let want = file_offset + idx as u64;
        assert_eq!(
            got, want,
            "{label}: wrong data at offset {want}: this block belongs at offset {got}"
        );
    }
}

/// Stream the whole file and verify every byte, then re-read a few
/// non-block-aligned ranges. Used by both the in-process threads and the
/// child processes below.
pub fn verify_pattern_file(path: &str, len: u64, label: &str) {
    use std::io::Read;

    let mut file = std::fs::File::open(path).unwrap();
    let mut buf = vec![0_u8; PATTERN_CHUNK];
    for chunk_idx in 0..(len / PATTERN_CHUNK as u64) {
        file.read_exact(&mut buf).unwrap();
        check_pattern(&buf, chunk_idx * PATTERN_CHUNK as u64, label);
    }

    // Odd offsets and lengths: nothing else in this file reads at a
    // non-block-aligned position.
    let mut small = [0_u8; 8 * 16];
    for offset in [8_u64, 4088, 4096 + 24, 1024 * 1024 + 512, len - 1024] {
        file.seek(std::io::SeekFrom::Start(offset)).unwrap();
        if let Err(err) = file.read_exact(&mut small) {
            panic!(
                "{label}: reading {} bytes at offset {offset} failed: {err}",
                small.len()
            );
        }
        check_pattern(&small, offset, label);
    }
}

/// Several processes and threads stream the same large file at once and
/// verify its contents.
fn concurrent_large_file_read_test() {
    let path = crate::disk_temp_path("systest-concurrent-read");
    let path_str = path.to_str().unwrap();
    if std::fs::metadata(&path).is_ok() {
        std::fs::remove_file(&path).unwrap();
    }
    write_pattern_file(path_str, PATTERN_FILE_LEN);

    let mut children = Vec::new();
    for idx in 0..2 {
        children.push(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "concurrent-read-child",
                    path_str,
                    &PATTERN_FILE_LEN.to_string(),
                    &format!("child-{idx}"),
                ])
                .spawn()
                .unwrap(),
        );
    }

    let threads: Vec<_> = (0..std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4)
        .max(2))
        .map(|idx| {
            let path = path.clone();
            std::thread::spawn(move || {
                verify_pattern_file(
                    path.to_str().unwrap(),
                    PATTERN_FILE_LEN,
                    &format!("thread-{idx}"),
                )
            })
        })
        .collect();

    for thread in threads {
        thread.join().unwrap();
    }
    for mut child in children {
        assert!(
            child.wait().unwrap().success(),
            "a concurrent reader process failed"
        );
    }

    std::fs::remove_file(&path).unwrap();
    println!("    ---- FS: concurrent_large_file_read_test PASS");
}

/// Seek does not consult the file size except for SeekFrom::End: a position
/// past the end is valid (reads return 0, a write zero-fills the gap), a
/// negative one is rejected and leaves the position unchanged.
fn seek_test() {
    use std::io::{Read, Seek, SeekFrom, Write};
    println!("    ---- FS: seek_test starting...");
    let path = crate::temp_path("systest-fs-seek");
    let _ = std::fs::remove_file(&path);
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    file.write_all(b"0123456789").unwrap();

    assert_eq!(file.seek(SeekFrom::Start(100)).unwrap(), 100);
    assert_eq!(file.stream_position().unwrap(), 100);
    let mut buf = [1_u8; 4];
    assert_eq!(file.read(&mut buf).unwrap(), 0);
    assert_eq!(file.seek(SeekFrom::Current(-90)).unwrap(), 10);
    assert_eq!(file.seek(SeekFrom::End(-3)).unwrap(), 7);
    let mut tail = String::new();
    file.read_to_string(&mut tail).unwrap();
    assert_eq!(tail, "789");

    assert_eq!(file.seek(SeekFrom::End(2)).unwrap(), 12);
    file.write_all(b"ab").unwrap();
    assert_eq!(file.metadata().unwrap().len(), 14);
    assert_eq!(file.seek(SeekFrom::Start(0)).unwrap(), 0);
    let mut all = Vec::new();
    file.read_to_end(&mut all).unwrap();
    assert_eq!(all, b"0123456789\0\0ab");

    assert_eq!(file.seek(SeekFrom::Start(5)).unwrap(), 5);
    assert_eq!(
        file.seek(SeekFrom::Current(-6)).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert_eq!(
        file.seek(SeekFrom::End(-15)).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert_eq!(file.stream_position().unwrap(), 5);

    drop(file);
    std::fs::remove_file(&path).unwrap();
    println!("    ---- FS: seek_test PASS");
}

/// Path resolution goes to sys-io as one request per path (CMD_STAT_PATH),
/// with the same per-component outcome as a component-by-component walk.
fn path_resolution_test() {
    println!("    ---- FS: path_resolution_test starting...");
    let root = temp_dir().join("systest-fs-path");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("a/b")).unwrap();
    std::fs::write(root.join("a/b/file"), "x").unwrap();

    let expected = root.join("a/b/file");
    for suffix in ["a/b", "a/b/"] {
        let mut entries = std::fs::read_dir(root.join(suffix)).unwrap();
        let entry = entries.next().unwrap().unwrap();
        assert!(entries.next().is_none());
        assert_eq!(
            entry.path().as_os_str().as_encoded_bytes(),
            expected.as_os_str().as_encoded_bytes()
        );
    }

    assert!(std::fs::metadata(root.join("a/b/file")).unwrap().is_file());
    assert!(std::fs::metadata(root.join("a/b")).unwrap().is_dir());
    assert!(
        std::fs::metadata(root.join("a/./b/../b//file"))
            .unwrap()
            .is_file()
    );
    assert_eq!(std::fs::read(root.join("a/b/file")).unwrap(), b"x");

    // A file in the middle of the path, and a missing component.
    assert_eq!(
        std::fs::metadata(root.join("a/b/file/x"))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::NotFound
    );
    assert_eq!(
        std::fs::metadata(root.join("a/nope/file"))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::NotFound
    );
    assert_eq!(
        std::fs::File::open(root.join("a/b/nope"))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::NotFound
    );

    std::fs::write(root.join("a/b/second"), "y").unwrap();
    assert_eq!(std::fs::read(root.join("a/b/second")).unwrap(), b"y");

    std::fs::remove_dir_all(&root).unwrap();
    println!("    ---- FS: path_resolution_test PASS");
}

/// Cached requests on one connection must not starve a new client's handshake.
pub fn service_progress_test() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, mpsc};
    use std::time::Duration;

    const ROUNDS: usize = 32;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_hot = stop.clone();
    let (ready_tx, ready_rx) = mpsc::channel();
    let hot = std::thread::spawn(move || {
        let mut completed = 0;
        while !stop_hot.load(Ordering::Acquire) {
            assert_eq!(
                std::fs::metadata("/user/bin/.systest-missing-progress")
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::NotFound,
            );
            completed += 1;
            if completed == 256 {
                ready_tx.send(()).unwrap();
            }
            std::thread::yield_now();
        }
    });

    ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let (done_tx, done_rx) = mpsc::channel();
    let rounds = Arc::new(AtomicUsize::new(0));
    let newcomer_rounds = rounds.clone();
    let newcomer = std::thread::spawn(move || {
        // Exercise fresh listeners repeatedly while the original client stays hot.
        for _ in 0..ROUNDS {
            let client = moto_sdk::io::fs::FsClient::connect().unwrap();
            moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
                client.stat("/user/bin").await.unwrap();
            });
            newcomer_rounds.fetch_add(1, Ordering::Relaxed);
        }
        done_tx.send(()).unwrap();
    });
    let progress = done_rx.recv_timeout(Duration::from_secs(2));
    // Release the load first so the hot thread always exits, then judge
    // before joining the newcomer: if it is stuck, that join never returns.
    stop.store(true, Ordering::Release);
    hot.join().unwrap();
    assert!(
        progress.is_ok(),
        "a busy filesystem client starved another client: {}/{ROUNDS} rounds done: {progress:?}",
        rounds.load(Ordering::Relaxed),
    );
    newcomer.join().unwrap();
    println!("    ---- FS: service_progress_test PASS");
}

/// A client withholding response pages must not hold up another client's writer.
pub fn metadata_page_pressure_test() {
    use moto_sdk::ipc::io_channel::{self, CHANNEL_PAGE_COUNT};
    use moto_sdk::sys_io::api_fs;
    use std::time::Duration;

    crate::ensure_temp_dir();
    let root = std::env::temp_dir();
    let name = format!("systest-metadata-page-pressure-{}", std::process::id());
    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let (sender, mut receiver) = io_channel::connect(api_fs::FS_URL).unwrap();
        let (writer, mut writer_receiver) = io_channel::connect(api_fs::FS_URL).unwrap();
        let mut stat = api_fs::stat_path_msg_encode(
            root.to_str().unwrap(),
            sender.alloc_page(u64::MAX).await.unwrap(),
        );
        stat.id = 1;
        sender.send(stat).await.unwrap();
        let (entry, _) = api_fs::stat_resp_decode(receiver.recv().await.unwrap()).unwrap();

        // Keep the donated server pages occupied by deferring response decoding.
        let mut held = Vec::new();
        for id in 2..2 + CHANNEL_PAGE_COUNT as u64 {
            let mut msg = api_fs::metadata_msg_encode(entry);
            msg.id = id;
            sender.send(msg).await.unwrap();
        }
        for _ in 0..CHANNEL_PAGE_COUNT {
            let response = receiver.recv().await.unwrap();
            response.status().unwrap();
            held.push(response);
        }

        let pending_id = 2 + CHANNEL_PAGE_COUNT as u64;
        let mut metadata = api_fs::metadata_msg_encode(entry);
        metadata.id = pending_id;
        sender.send(metadata).await.unwrap();

        // A later page-free request proves the service has processed this channel
        // while its metadata response is still waiting for a server page.
        let mut barrier = api_fs::stat_path_msg_encode(
            root.to_str().unwrap(),
            sender.alloc_page(u64::MAX).await.unwrap(),
        );
        barrier.id = pending_id + 1;
        sender.send(barrier).await.unwrap();
        let response = receiver.recv().await.unwrap();
        assert_eq!(response.id, barrier.id);
        response.status().unwrap();

        let mut create = api_fs::create_entry_msg_encode(
            entry,
            false,
            &name,
            writer.alloc_page(u64::MAX).await.unwrap(),
        );
        create.id = 1;
        writer.send(create).await.unwrap();
        let result = {
            let response = std::pin::pin!(writer_receiver.recv());
            let deadline = std::pin::pin!(moto_sdk::async_runtime::sleep(Duration::from_secs(2)));
            match futures::future::select(response, deadline).await {
                futures::future::Either::Left((response, _)) => Some(response.unwrap()),
                futures::future::Either::Right(_) => None,
            }
        };

        // Release backpressure even on failure, so the old bug cannot wedge the
        // service while the test reports its assertion or removes its file.
        api_fs::metadata_resp_decode(held.pop().unwrap(), &sender).unwrap();
        let response = receiver.recv().await.unwrap();
        assert_eq!(response.id, pending_id);
        api_fs::metadata_resp_decode(response, &sender).unwrap();
        let created = match result {
            Some(response) => response,
            None => writer_receiver.recv().await.unwrap(),
        };
        assert_eq!(created.id, create.id);
        created.status().unwrap();
        for response in held {
            api_fs::metadata_resp_decode(response, &sender).unwrap();
        }
        std::fs::remove_file(root.join(name)).unwrap();
        assert!(
            result.is_some(),
            "metadata page backpressure blocked a writer on another connection"
        );
    });
    println!("    ---- FS: metadata_page_pressure_test PASS");
}

pub fn concurrent_create_test() {
    use std::fs::{self, OpenOptions};
    use std::sync::{Arc, Barrier};

    const WRITERS: usize = 16;
    let name = format!("create-race-{}", std::process::id());
    for root in [crate::temp_path(&name), crate::disk_temp_path(&name)] {
        for exclusive in [false, true] {
            let path = root.with_extension(if exclusive { "exclusive" } else { "shared" });
            assert!(!path.exists(), "stale create-race input: {path:?}");
            let barrier = Arc::new(Barrier::new(WRITERS));
            let threads = (0..WRITERS)
                .map(|_| {
                    let path = path.clone();
                    let barrier = barrier.clone();
                    std::thread::spawn(move || {
                        barrier.wait();
                        OpenOptions::new()
                            .read(true)
                            .write(true)
                            .create(!exclusive)
                            .create_new(exclusive)
                            .open(path)
                    })
                })
                .collect::<Vec<_>>();
            let mut created = 0;
            for thread in threads {
                match thread.join().unwrap() {
                    Ok(file) => {
                        assert!(file.metadata().unwrap().is_file());
                        created += 1;
                    }
                    Err(error) if exclusive => {
                        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
                    }
                    Err(error) => panic!("non-exclusive create failed: {error}"),
                }
            }
            assert_eq!(created, if exclusive { 1 } else { WRITERS });
            fs::remove_file(path).unwrap();
        }
    }
    println!("concurrent_create_test PASS");
}

pub fn run_tests() {
    println!("running FS tests ...");
    concurrent_create_test();
    concurrent_client_progress_test();
    service_progress_test();
    metadata_page_pressure_test();
    block_cache_capacity_test();
    scattered_writes_test();
    permissions_vdso_test();
    concurrent_flush_stress_test();
    concurrent_large_file_read_test();
    vectored_shared_position_test();
    move_noreplace_test();
    rename_kinds_test();
    smoke_test();
    hot_cache_read_test();
    copy_test();
    copy_ceiling_test();
    directory_data_requests_test();
    readdir_error_exhausts_stream_test();
    remove_dir_test();
    remove_dir_all_test();
    resize_test();
    seek_test();
    path_resolution_test();

    println!("FS tests PASS");
}
