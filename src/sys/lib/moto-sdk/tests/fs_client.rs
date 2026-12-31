#![cfg(target_os = "motor")]

use core::future::Future;
use core::pin::pin;
use core::task::Poll;
use core::time::Duration;
use std::rc::Rc;
use std::time::Instant;

use moto_sdk::async_fs::{EntryKind, ROOT_ID};
use moto_sdk::async_runtime::{LocalRuntime, sleep, yield_now};
use moto_sdk::io::fs::FsClient;
use moto_sdk::ipc::io_channel::{PAGE_SIZE, QUEUE_SIZE};
use moto_sdk::sys_io::api_fs::{self, SpawnRequest};
use moto_sys::SysRay;
use moto_sys::stats::ProcessInfoV1;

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
    let mut children = [ProcessInfoV1::default(); 16];
    let count = SysRay::list_processes_v1(parent_pid, false, &mut children).unwrap();
    children[..count]
        .iter()
        .any(|info| info.debug_name() == debug_name)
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
