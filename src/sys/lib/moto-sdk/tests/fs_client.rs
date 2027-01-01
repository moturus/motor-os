#![cfg(target_os = "motor")]

use core::future::Future;
use core::pin::pin;
use core::task::Poll;
use core::time::Duration;
use std::rc::Rc;
use std::time::Instant;

use moto_sdk::async_fs::{AccessPermissions, EntryId, EntryKind, ROOT_ID};
use moto_sdk::async_runtime::{LocalRuntime, sleep, yield_now};
use moto_sdk::io::fs::FsClient;
use moto_sdk::ipc::io_channel::{self, PAGE_SIZE, QUEUE_SIZE};
use moto_sdk::sys_io::api_fs::{self, SpawnRequest};
use moto_sys::stats::ProcessInfoV1;
use moto_sys::{SysCpu, SysHandle, SysObj, SysRay};

async fn poll_once<F: Future + Unpin>(fut: &mut F) -> Poll<F::Output> {
    core::future::poll_fn(|cx| Poll::Ready(core::pin::Pin::new(&mut *fut).poll(cx))).await
}

async fn cancel_once<F: Future>(fut: F) {
    let mut fut = pin!(fut);
    let _ = poll_once(&mut fut).await;
}

fn with_client<F: Future<Output = ()>>(pumped: bool, body: impl FnOnce(Rc<FsClient>) -> F) {
    LocalRuntime::new().block_on(async move {
        let client = FsClient::connect_with_backoff().await.unwrap();
        if pumped {
            client.enable_response_pump();
            LocalRuntime::spawn(client.clone().run_response_pump());
        }
        body(client).await;
    });
}

fn has_child_named(parent_pid: u64, debug_name: &str) -> bool {
    let mut children = [ProcessInfoV1::default(); 64];
    let count = SysRay::list_processes_v1(parent_pid, false, &mut children).unwrap();
    children[..count]
        .iter()
        .any(|info| info.debug_name() == debug_name)
}

fn close_child(raw: u64) {
    let handle = SysHandle::from_u64(raw);
    SysCpu::kill(handle).unwrap();
    SysObj::put(handle).unwrap();
}

fn spin_for(dur: Duration) {
    let until = Instant::now() + dur;
    while Instant::now() < until {
        core::hint::spin_loop();
    }
}

fn alloc_handle_watermark() -> u64 {
    let (a, b) = SysObj::create_ipc_pair(SysHandle::SELF, SysHandle::SELF, 0).unwrap();
    let id = a.as_u64();
    SysObj::put(a).unwrap();
    SysObj::put(b).unwrap();
    id
}

fn leaked_process_handles(start: u64, end: u64) -> Vec<(u64, u64)> {
    (start + 1..end)
        .filter_map(|raw| {
            SysRay::process_pid(SysHandle::from_u64(raw))
                .ok()
                .map(|pid| (raw, pid))
        })
        .collect()
}

#[test]
fn cancelled_page_requests_do_not_deadlock_or_leak() {
    for pumped in [false, true] {
        with_client(pumped, |client| async move {
            let tmp_dir = std::env::temp_dir();
            let tmp_path = tmp_dir.to_str().unwrap();
            let (dir_id, kind) = client.stat(tmp_path).await.unwrap();
            assert_eq!(kind, EntryKind::Directory);

            let fname = format!("fs_client_cancel_{}_{}", std::process::id(), pumped as u8);
            let full_path = format!("{tmp_path}/{fname}");
            let file_id = client
                .create_entry(dir_id, EntryKind::File, &fname)
                .await
                .unwrap();

            let seed = vec![0x3Cu8; 2 * api_fs::READ_MAX_BYTES];
            assert_eq!(client.write(file_id, 0, &seed).await.unwrap(), seed.len());

            let mut small_buf = [0u8; PAGE_SIZE];
            let mut multi_buf = vec![0u8; 2 * api_fs::READ_MAX_BYTES];
            let small_write = [0x4Bu8; PAGE_SIZE];
            let multi_write = vec![0x6Du8; api_fs::WRITE_MAX_BYTES];

            // Cancel >128 page-bearing and page-donating requests across all formats.
            for _ in 0..150 {
                cancel_once(client.metadata(file_id)).await;
                cancel_once(client.read(file_id, 0, &mut small_buf)).await;
                cancel_once(client.stat(&full_path)).await;
            }
            for _ in 0..80 {
                cancel_once(client.name(file_id)).await;
                cancel_once(client.mounts()).await;
                cancel_once(client.read(file_id, 0, &mut multi_buf)).await;
                cancel_once(client.write(file_id, 0, &small_write)).await;
                cancel_once(client.write(file_id, 0, &multi_write)).await;
            }

            // Hold 64 live metadata futures to saturate the channel, cancel >64
            // page-donating stat/write futures under pressure, then drop the batch.
            let mut held = Vec::with_capacity(QUEUE_SIZE as usize);
            for _ in 0..QUEUE_SIZE {
                let mut fut = Box::pin(client.metadata(file_id));
                let _ = poll_once(&mut fut).await;
                held.push(fut);
            }
            for _ in 0..70 {
                cancel_once(client.stat(&full_path)).await;
            }
            for _ in 0..16 {
                cancel_once(client.write(file_id, 0, &multi_write)).await;
            }
            drop(held);

            assert_eq!(
                client.stat(&full_path).await.unwrap(),
                (file_id, EntryKind::File)
            );
            assert_eq!(client.name(file_id).await.unwrap(), fname);
            assert!(!client.mounts().await.unwrap().is_empty());
            assert_eq!(
                client.metadata(file_id).await.unwrap().size as usize,
                seed.len()
            );

            let verify = vec![0x5Au8; api_fs::READ_MAX_BYTES + 123];
            assert_eq!(
                client.write(file_id, 0, &verify).await.unwrap(),
                verify.len()
            );
            let mut read_back = vec![0u8; verify.len()];
            assert_eq!(
                client.read(file_id, 0, &mut read_back).await.unwrap(),
                verify.len()
            );
            assert_eq!(read_back, verify);
            client.delete_entry(file_id).await.unwrap();
        });
    }
}

#[test]
fn cancelled_spawn_kills_and_closes_stopped_child() {
    let my_pid = u64::from(std::process::id());
    let exe_path = std::env::current_exe().unwrap();
    let exe_str = exe_path.to_str().unwrap();

    // 1. Keep FsClient open after cancelling spawn (direct and pumped modes).
    for pumped in [false, true] {
        with_client(pumped, |client| async move {
            let (exe_id, kind) = client.stat(exe_str).await.unwrap();
            assert_eq!(kind, EntryKind::File);
            let debug_name = if pumped { "fs-cancel-p" } else { "fs-cancel-d" };
            let req = SpawnRequest {
                entry_id: exe_id,
                capabilities: 0,
                detached: false,
                debug_name: String::from(debug_name),
            };
            {
                let mut fut = pin!(client.spawn(&req));
                assert!(poll_once(&mut fut).await.is_pending());
            }
            let appear = Instant::now() + Duration::from_secs(2);
            while !has_child_named(my_pid, debug_name) && Instant::now() < appear {
                std::thread::sleep(Duration::from_millis(1));
            }
            let exit = Instant::now() + Duration::from_secs(5);
            loop {
                client.flush().await.unwrap();
                if !has_child_named(my_pid, debug_name) {
                    break;
                }
                assert!(Instant::now() < exit, "cancelled child {debug_name} leaked");
                sleep(Duration::from_millis(2)).await;
            }
        });
    }

    // 2. Drop FsClient directly after cancelling spawn while its reply sits
    // unread in server_queue.
    LocalRuntime::new().block_on(async {
        let client = FsClient::connect_with_backoff().await.unwrap();
        let observer = FsClient::connect_with_backoff().await.unwrap();
        let (exe_id, _) = client.stat(exe_str).await.unwrap();
        // Enable pump mode without spawning run_response_pump so neither
        // poll_once nor drop(fut) drains io_receiver before FsClient::drop.
        client.enable_response_pump();
        let debug_name = "fs-cancel-drop";
        let req = SpawnRequest {
            entry_id: exe_id,
            capabilities: 0,
            detached: false,
            debug_name: String::from(debug_name),
        };
        {
            let mut fut = pin!(client.spawn(&req));
            assert!(poll_once(&mut fut).await.is_pending());
        }
        let appear = Instant::now() + Duration::from_secs(2);
        while !has_child_named(my_pid, debug_name) {
            assert!(
                Instant::now() < appear,
                "sys-io did not create stopped child {debug_name}"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        // Barrier on sys-io's single-threaded FS runtime: on_cmd_spawn has now
        // enqueued the reply into client's server_queue and dropped its handle.
        observer.flush().await.unwrap();
        assert!(has_child_named(my_pid, debug_name));
        drop(client);

        let exit = Instant::now() + Duration::from_secs(5);
        while has_child_named(my_pid, debug_name) {
            assert!(
                Instant::now() < exit,
                "FsClient::drop leaked child {debug_name}"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    });

    // 3. Drop FsClient while CMD_SPAWN is still in flight (without waiting for
    // the child or reply before dropping), racing FsClient::drop against
    // on_cmd_spawn across CPUs in both direct (RecvSpin-active) and pump modes.
    LocalRuntime::new().block_on(async {
        let tmp_exe_path = std::env::temp_dir().join(format!("fs_cancel_race_{my_pid}"));
        let tmp_exe_str = tmp_exe_path.to_str().unwrap().to_owned();
        std::fs::copy(&exe_path, &tmp_exe_path).unwrap();

        let observer = FsClient::connect_with_backoff().await.unwrap();
        let (tmp_exe_id, kind) = observer.stat(&tmp_exe_str).await.unwrap();
        assert_eq!(kind, EntryKind::File);
        observer
            .set_permissions(tmp_exe_id, AccessPermissions::Rx)
            .await
            .unwrap();
        let debug_name = "fs-cancel-race";

        // Warm the executable copy in sys-io's cache and measure one spawn's
        // build time so the delay sweep straddles on_cmd_spawn's reply window.
        let probe_req = SpawnRequest {
            entry_id: tmp_exe_id,
            capabilities: 0,
            detached: false,
            debug_name: String::from("fs-cancel-probe"),
        };
        let started = Instant::now();
        let probe = observer.spawn(&probe_req).await.unwrap();
        let build_time = started.elapsed().min(Duration::from_millis(20));
        close_child(probe);
        drop(observer);

        let handle_start = alloc_handle_watermark();
        const STEPS: usize = 12;
        for step in 0..STEPS {
            for pumped in [false, true] {
                let client = FsClient::connect_with_backoff().await.unwrap();
                // Fresh reply keeps direct-mode spawn within RecvSpin's window.
                let (exe_id, _) = client.stat(&tmp_exe_str).await.unwrap();
                assert_eq!(exe_id, tmp_exe_id);
                if pumped {
                    client.enable_response_pump();
                }
                let req = SpawnRequest {
                    entry_id: exe_id,
                    capabilities: 0,
                    detached: false,
                    debug_name: String::from(debug_name),
                };
                {
                    let mut fut = pin!(client.spawn(&req));
                    match poll_once(&mut fut).await {
                        Poll::Pending => {}
                        Poll::Ready(Ok(raw)) => close_child(raw),
                        Poll::Ready(Err(err)) => panic!("spawn failed: {err:?}"),
                    }
                }
                if step == 1 {
                    yield_now().await;
                } else if step >= 2 {
                    spin_for(build_time * (step - 1) as u32 / 8);
                }
                drop(client);
                if !pumped {
                    spin_for((build_time / 4).min(Duration::from_micros(150)));
                }
            }
        }

        // True completion barrier via sys-io's ExecLocks: a fresh connection
        // plus stat harvests all dropped clients' queued CMD_SPAWN messages,
        // and delete_entry succeeds only once every ConstructionLock and Pager
        // mapping on tmp_exe_id has retired (any later unstarted build fails
        // NotFound before creating a child).
        let barrier = FsClient::connect_with_backoff().await.unwrap();
        barrier.stat(&tmp_exe_str).await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match barrier.delete_entry(tmp_exe_id).await {
                Ok(()) => break,
                Err(moto_rt::Error::NotAllowed) => {
                    assert!(
                        Instant::now() < deadline,
                        "ExecLocks on {tmp_exe_str} stayed held past deadline"
                    );
                    sleep(Duration::from_millis(1)).await;
                }
                Err(err) => panic!("delete_entry({tmp_exe_str}) failed: {err:?}"),
            }
        }
        let handle_end = alloc_handle_watermark();

        let leaked = leaked_process_handles(handle_start, handle_end);
        assert!(
            leaked.is_empty(),
            "in-flight FsClient::drop leaked process handles {leaked:?}"
        );
        let exit = Instant::now() + Duration::from_secs(5);
        while has_child_named(my_pid, debug_name) {
            assert!(
                Instant::now() < exit,
                "in-flight FsClient::drop leaked child {debug_name}"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    });
}

#[test]
fn cancelled_error_replies_do_not_double_free() {
    for pumped in [false, true] {
        with_client(pumped, |client| async move {
            let bad_id = u128::MAX;
            let bad_spawn = SpawnRequest {
                entry_id: bad_id,
                capabilities: 0,
                detached: false,
                debug_name: String::from("fs-cancel-err"),
            };
            let mut small_buf = [0u8; PAGE_SIZE];
            let mut multi_buf = vec![0u8; api_fs::READ_MAX_BYTES];
            for _ in 0..80 {
                cancel_once(client.metadata(bad_id)).await;
                cancel_once(client.name(bad_id)).await;
                cancel_once(client.read(bad_id, 0, &mut small_buf)).await;
                cancel_once(client.read(bad_id, 0, &mut multi_buf)).await;
                cancel_once(client.spawn(&bad_spawn)).await;
            }
            client.flush().await.unwrap();
            assert_eq!(
                client.stat("/").await.unwrap(),
                (ROOT_ID, EntryKind::Directory)
            );
            let _ = client.metadata(ROOT_ID).await.unwrap();
        });
    }
}

#[test]
fn direct_mode_cancelling_second_waiter_wakes_surviving_waiter() {
    with_client(false, |client| async move {
        for _ in 0..16 {
            let client_a = client.clone();
            let task_a = LocalRuntime::spawn(async move { client_a.metadata(ROOT_ID).await });
            yield_now().await;
            cancel_once(client.mounts()).await;
            let _ = task_a.await.unwrap();
        }
        client.flush().await.unwrap();
    });
}

async fn saturate_and_cancel_locks<'a>(
    client: &'a Rc<FsClient>,
    dir_id: EntryId,
    file_id: EntryId,
    open_base: u64,
) -> impl Drop + 'a {
    let mut queued = Vec::with_capacity(48);
    for i in 0..48u64 {
        let mut fut = Box::pin(client.file_lock(file_id, open_base + i, moto_rt::fs::LOCK_SHARED));
        assert!(poll_once(&mut fut).await.is_pending());
        queued.push(fut);
    }
    let mut held = Vec::with_capacity(QUEUE_SIZE as usize);
    for _ in 0..QUEUE_SIZE {
        let mut fut = Box::pin(client.get_first_entry(dir_id));
        let _ = poll_once(&mut fut).await;
        held.push(fut);
    }
    drop(queued);
    held
}

#[test]
fn direct_client_wakes_on_new_runtime_after_lock_cancellation() {
    use moto_rt::fs::{LOCK_EXCLUSIVE, UNLOCK};
    use moto_sdk::async_runtime::oneshot;

    let (holder, client, file) = LocalRuntime::new().block_on(async {
        let holder = FsClient::connect_with_backoff().await.unwrap();
        let client = FsClient::connect_with_backoff().await.unwrap();
        let (dir, _) = holder
            .stat(std::env::temp_dir().to_str().unwrap())
            .await
            .unwrap();
        let name = format!("fs_lock_reuse_{}", std::process::id());
        let file = holder
            .create_entry(dir, EntryKind::File, &name)
            .await
            .unwrap();
        holder.file_lock(file, 1, LOCK_EXCLUSIVE).await.unwrap();

        // Finish block_on in the same poll that queues cancellation, leaving
        // the new task unpolled when this temporary runtime is dropped.
        {
            let mut lock = pin!(client.file_lock(file, 2, LOCK_EXCLUSIVE));
            assert!(poll_once(&mut lock).await.is_pending());
        }
        (holder, client, file)
    });

    LocalRuntime::new().block_on(async move {
        let (started, pending) = oneshot();
        let mut waiter = pin!(LocalRuntime::spawn(async move {
            let mut lock = pin!(client.file_lock(file, 3, LOCK_EXCLUSIVE));
            assert!(poll_once(&mut lock).await.is_pending());
            started.send(()).unwrap();
            lock.await.unwrap();
            client.file_lock(file, 3, UNLOCK).await.unwrap();
        }));
        pending.await.unwrap();
        holder.file_lock(file, 1, UNLOCK).await.unwrap();

        // Only the parent polls the timer. It cannot wake the lock task.
        let mut timer = pin!(sleep(Duration::from_secs(5)));
        core::future::poll_fn(|cx| {
            if waiter.as_mut().poll(cx).is_ready() {
                return Poll::Ready(());
            }
            assert!(
                timer.as_mut().poll(cx).is_pending(),
                "lock grant did not wake the reused client"
            );
            Poll::Pending
        })
        .await;
        holder.delete_entry(file).await.unwrap();
    });
}

#[test]
fn cancelled_file_lock_unblocks_other_clients() {
    use moto_rt::fs::{LOCK_EXCLUSIVE, LOCK_SHARED, TRY_LOCK_EXCLUSIVE, UNLOCK};

    for pumped in [false, true] {
        with_client(pumped, |client2| async move {
            let client1 = FsClient::connect_with_backoff().await.unwrap();
            let client3 = FsClient::connect_with_backoff().await.unwrap();
            let (dir_id, kind) = client1
                .stat(std::env::temp_dir().to_str().unwrap())
                .await
                .unwrap();
            assert_eq!(kind, EntryKind::Directory);
            let fname = format!("fs_lock_cancel_{}_{}", std::process::id(), pumped as u8);
            let file_id = client1
                .create_entry(dir_id, EntryKind::File, &fname)
                .await
                .unwrap();

            // 0. Raw FILE_LOCK_CANCEL with target_id == 0 is rejected.
            if !pumped {
                let (tx, mut rx) = io_channel::connect(api_fs::FS_URL).unwrap();
                let mut bad = api_fs::file_lock_cancel_msg_encode(file_id, 1, 0);
                bad.id = 1;
                tx.send(bad).await.unwrap();
                assert_eq!(
                    rx.recv().await.unwrap().status(),
                    Err(moto_rt::Error::InvalidArgument)
                );
            }

            // 1. Cancel a queued exclusive lock while keeping client2 connected.
            client1.file_lock(file_id, 1, LOCK_EXCLUSIVE).await.unwrap();
            {
                let mut fut = pin!(client2.file_lock(file_id, 7, LOCK_EXCLUSIVE));
                assert!(poll_once(&mut fut).await.is_pending());
            }
            client1.file_lock(file_id, 1, UNLOCK).await.unwrap();
            client2.flush().await.unwrap();
            client3
                .file_lock(file_id, 1, TRY_LOCK_EXCLUSIVE)
                .await
                .unwrap();
            client3.file_lock(file_id, 1, UNLOCK).await.unwrap();
            client2
                .file_lock(file_id, 7, TRY_LOCK_EXCLUSIVE)
                .await
                .unwrap();
            client2.file_lock(file_id, 7, UNLOCK).await.unwrap();

            // 2. An uncontended lock can complete on its first poll. Hold the
            // lock until client2 has queued its request, then drain the grant
            // via metadata without polling the lock future again.
            client1.file_lock(file_id, 1, LOCK_EXCLUSIVE).await.unwrap();
            {
                let mut fut = pin!(client2.file_lock(file_id, 7, LOCK_EXCLUSIVE));
                assert!(poll_once(&mut fut).await.is_pending());
                let _ = client2.metadata(file_id).await.unwrap();
                client1.file_lock(file_id, 1, UNLOCK).await.unwrap();
                let _ = client2.metadata(file_id).await.unwrap();
                assert_eq!(
                    client3.file_lock(file_id, 1, TRY_LOCK_EXCLUSIVE).await,
                    Err(moto_rt::Error::NotReady)
                );
            }
            client2.flush().await.unwrap();
            client3
                .file_lock(file_id, 1, TRY_LOCK_EXCLUSIVE)
                .await
                .unwrap();
            client3.file_lock(file_id, 1, UNLOCK).await.unwrap();

            // 3. Cancelling a head Exclusive waiter behind a Shared holder
            // promotes a queued Shared waiter on client3 immediately.
            client1.file_lock(file_id, 1, LOCK_SHARED).await.unwrap();
            let mut excl_waiter = Box::pin(client2.file_lock(file_id, 7, LOCK_EXCLUSIVE));
            assert!(poll_once(&mut excl_waiter).await.is_pending());
            let _ = client2.metadata(file_id).await.unwrap();
            let mut shared_waiter = pin!(client3.file_lock(file_id, 1, LOCK_SHARED));
            assert!(poll_once(&mut shared_waiter).await.is_pending());
            drop(excl_waiter);
            client2.flush().await.unwrap();
            shared_waiter.await.unwrap();
            client3.file_lock(file_id, 1, UNLOCK).await.unwrap();
            client1.file_lock(file_id, 1, UNLOCK).await.unwrap();

            client1.delete_entry(file_id).await.unwrap();
        });
    }
}

#[test]
fn cancelled_file_lock_under_queue_saturation() {
    use moto_rt::fs::{LOCK_EXCLUSIVE, LOCK_SHARED, TRY_LOCK_EXCLUSIVE, UNLOCK};

    for pumped in [false, true] {
        with_client(pumped, |client2| async move {
            let client1 = FsClient::connect_with_backoff().await.unwrap();
            let client3 = FsClient::connect_with_backoff().await.unwrap();
            let (dir_id, _) = client1
                .stat(std::env::temp_dir().to_str().unwrap())
                .await
                .unwrap();
            let fname = format!("fs_lock_sat_{}_{}", std::process::id(), pumped as u8);
            let file_id = client1
                .create_entry(dir_id, EntryKind::File, &fname)
                .await
                .unwrap();

            // 1. FIFO flush before re-lock of the same open_id under saturation.
            client1.file_lock(file_id, 1, LOCK_EXCLUSIVE).await.unwrap();
            let held = saturate_and_cancel_locks(&client2, dir_id, file_id, 100).await;
            assert_eq!(
                client2.file_lock(file_id, 100, TRY_LOCK_EXCLUSIVE).await,
                Err(moto_rt::Error::NotReady)
            );
            drop(held);

            // 2. Idle client2 flushes buffered cancels via its Weak<FsClient> task.
            let held = saturate_and_cancel_locks(&client2, dir_id, file_id, 200).await;
            client1.file_lock(file_id, 1, UNLOCK).await.unwrap();
            client3.file_lock(file_id, 1, LOCK_EXCLUSIVE).await.unwrap();
            client3.file_lock(file_id, 1, UNLOCK).await.unwrap();
            drop(held);

            // 3. Deterministic 192-reply stall: 64 queued cancels (128 replies
            // in client_queue) + 64 held cancels (64 replies in pending_cancels).
            client2.flush().await.unwrap();
            client1.file_lock(file_id, 1, LOCK_EXCLUSIVE).await.unwrap();
            let mut batch1 = Vec::with_capacity(64);
            for i in 0..64u64 {
                let mut fut = Box::pin(client2.file_lock(file_id, 400 + i, LOCK_SHARED));
                assert!(poll_once(&mut fut).await.is_pending());
                batch1.push(fut);
            }
            client2.flush().await.unwrap();
            client1.file_lock(file_id, 1, UNLOCK).await.unwrap();
            let mut c1_excl = pin!(client1.file_lock(file_id, 1, LOCK_EXCLUSIVE));
            assert!(poll_once(&mut c1_excl).await.is_pending());
            client1.flush().await.unwrap();
            let mut batch2 = Vec::with_capacity(64);
            for i in 0..64u64 {
                let mut fut = Box::pin(client2.file_lock(file_id, 500 + i, LOCK_SHARED));
                assert!(poll_once(&mut fut).await.is_pending());
                batch2.push(fut);
            }
            client2.flush().await.unwrap();
            drop(batch2);
            drop(batch1);
            c1_excl.await.unwrap();
            client1.file_lock(file_id, 1, UNLOCK).await.unwrap();

            // 4a. Deterministic try_send_cancel -> Ok(true) (pending_cancels
            // stays empty) with 63 * 2 = 126 > 64 replies on an idle client2.
            let fname_b = format!("fs_lock_sat_b_{}_{}", std::process::id(), pumped as u8);
            let file_b = client1
                .create_entry(dir_id, EntryKind::File, &fname_b)
                .await
                .unwrap();
            client2.flush().await.unwrap();
            client1.file_lock(file_id, 1, LOCK_EXCLUSIVE).await.unwrap();
            client1.file_lock(file_b, 1, LOCK_EXCLUSIVE).await.unwrap();
            let mut c3_shared = pin!(client3.file_lock(file_b, 1, LOCK_SHARED));
            assert!(poll_once(&mut c3_shared).await.is_pending());
            client3.flush().await.unwrap();
            let mut c2_shared = Box::pin(client2.file_lock(file_b, 700, LOCK_SHARED));
            assert!(poll_once(&mut c2_shared).await.is_pending());
            client2.flush().await.unwrap();
            let mut queued63 = Vec::with_capacity(63);
            for i in 0..63u64 {
                let mut fut = Box::pin(client2.file_lock(file_id, 600 + i, LOCK_SHARED));
                assert!(poll_once(&mut fut).await.is_pending());
                queued63.push(fut);
            }
            client2.flush().await.unwrap();
            yield_now().await;
            drop(queued63);
            // Two flushes cross sys-io's IO_YIELD_BUDGET (32) so all 63 cancels
            // (126 > 64 replies) saturate client2 before file_b unlocks (LIFO).
            client1.flush().await.unwrap();
            client1.flush().await.unwrap();
            client1.file_lock(file_b, 1, UNLOCK).await.unwrap();
            c3_shared.await.unwrap();
            drop(c2_shared);
            client3.file_lock(file_b, 1, UNLOCK).await.unwrap();
            client1.file_lock(file_id, 1, UNLOCK).await.unwrap();

            // 4b. Deterministic waker-steal check: hold CancelFlush parked with
            // in_flight_cancels == 1 via a stalled blocker in send_lock_grants,
            // poll a second future once, then emit 2 + 62 = 64 replies before
            // LIFO-granting thief (#65) ahead of c3_shared on file_b.
            let fname_c = format!("fs_lock_sat_c_{}_{}", std::process::id(), pumped as u8);
            let file_c = client1
                .create_entry(dir_id, EntryKind::File, &fname_c)
                .await
                .unwrap();
            client2.flush().await.unwrap();
            yield_now().await;
            let blocker = FsClient::connect_with_backoff().await.unwrap();
            blocker.enable_response_pump();
            let mut blocker_fill = Vec::with_capacity(QUEUE_SIZE as usize);
            for _ in 0..QUEUE_SIZE {
                let mut fut = Box::pin(blocker.get_first_entry(dir_id));
                assert!(poll_once(&mut fut).await.is_pending());
                blocker_fill.push(fut);
            }
            client1.flush().await.unwrap();
            client1.flush().await.unwrap();
            client1.file_lock(file_id, 1, LOCK_SHARED).await.unwrap();
            client1.file_lock(file_b, 1, LOCK_EXCLUSIVE).await.unwrap();
            client1.file_lock(file_c, 1, LOCK_EXCLUSIVE).await.unwrap();
            let mut excl = Box::pin(client2.file_lock(file_id, 700, LOCK_EXCLUSIVE));
            assert!(poll_once(&mut excl).await.is_pending());
            client2.flush().await.unwrap();
            let mut blocker_lock = Box::pin(blocker.file_lock(file_id, 1, LOCK_SHARED));
            assert!(poll_once(&mut blocker_lock).await.is_pending());
            client1.flush().await.unwrap();
            let mut c3_shared = pin!(client3.file_lock(file_b, 1, LOCK_SHARED));
            assert!(poll_once(&mut c3_shared).await.is_pending());
            client3.flush().await.unwrap();
            let mut batch_c = Vec::with_capacity(62);
            for i in 0..62u64 {
                let mut fut = Box::pin(client2.file_lock(file_c, 800 + i, LOCK_SHARED));
                assert!(poll_once(&mut fut).await.is_pending());
                batch_c.push(fut);
            }
            client2.flush().await.unwrap();
            yield_now().await;
            drop(excl);
            client1.flush().await.unwrap();
            yield_now().await;
            let mut thief = Box::pin(client2.file_lock(file_b, 701, LOCK_SHARED));
            assert!(poll_once(&mut thief).await.is_pending());
            client1.flush().await.unwrap();
            drop(blocker_lock);
            drop(blocker_fill);
            drop(blocker);
            client1.file_lock(file_c, 1, UNLOCK).await.unwrap();
            client1.flush().await.unwrap();
            client1.file_lock(file_b, 1, UNLOCK).await.unwrap();
            c3_shared.await.unwrap();
            drop(thief);
            drop(batch_c);
            client3.file_lock(file_b, 1, UNLOCK).await.unwrap();
            client1.file_lock(file_id, 1, UNLOCK).await.unwrap();
            client1.delete_entry(file_b).await.unwrap();
            client1.delete_entry(file_c).await.unwrap();

            // 5. Dropping FsClient right after saturating cancels is not pinned.
            client1.file_lock(file_id, 1, LOCK_EXCLUSIVE).await.unwrap();
            {
                let ephemeral = FsClient::connect_with_backoff().await.unwrap();
                if pumped {
                    ephemeral.enable_response_pump();
                    LocalRuntime::spawn(ephemeral.clone().run_response_pump());
                }
                let held = saturate_and_cancel_locks(&ephemeral, dir_id, file_id, 300).await;
                yield_now().await;
                drop(held);
                let weak = Rc::downgrade(&ephemeral);
                drop(ephemeral);
                if !pumped {
                    assert!(weak.upgrade().is_none(), "flush task pinned Rc<FsClient>");
                }
            }
            client1.file_lock(file_id, 1, UNLOCK).await.unwrap();
            client3.file_lock(file_id, 1, LOCK_EXCLUSIVE).await.unwrap();
            client3.file_lock(file_id, 1, UNLOCK).await.unwrap();
            client1.delete_entry(file_id).await.unwrap();
        });
    }
}
