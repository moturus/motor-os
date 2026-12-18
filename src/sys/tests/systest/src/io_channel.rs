use std::sync::atomic::Ordering;

pub fn test_remote_page_validation() {
    use moto_sdk::async_runtime::AsFuture;
    use moto_sdk::ipc::io_channel::{
        ClientConnection, IoPage, Msg, QUEUE_SIZE, ServerConnection, connect, listen,
    };
    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let listener = listen("systest_remote_page_validation");
        let (client, mut client_rx) = connect("systest_remote_page_validation").unwrap();
        let (server, mut server_rx) = listener.await.unwrap();
        for (local, remote, receiver) in [
            (&client, &server, &mut server_rx),
            (&server, &client, &mut client_rx),
        ] {
            for via_sender in [false, true] {
                let page = local.alloc_page(u64::MAX).await.unwrap();
                page.bytes_mut()[0] = 42;
                let index = IoPage::into_u16(page);
                let mut msg = Msg::new();
                msg.payload.shared_pages_mut()[0] = index;
                local.send_with_owned_page(msg, index).await.unwrap();
                let index = receiver.recv().await.unwrap().payload.shared_pages()[0];
                // Reject our own pool, either out-of-range index and the
                // sentinel without constructing an owning page guard.
                for invalid in [index ^ (1 << 15), 64, (1 << 15) | 64, u16::MAX] {
                    assert!(matches!(
                        remote.get_remote_page(invalid),
                        Err(moto_rt::Error::InvalidArgument)
                    ));
                    assert!(matches!(
                        receiver.get_remote_page(invalid),
                        Err(moto_rt::Error::InvalidArgument)
                    ));
                }
                let page = if via_sender {
                    remote.get_remote_page(index).unwrap()
                } else {
                    receiver.get_remote_page(index).unwrap()
                };
                assert_eq!(page.bytes()[0], 42);
            }
        }

        // Synchronous ClientConnection and ServerConnection enforce the same pool boundary.
        let mut raw_server = ServerConnection::create("systest_raw_conn_remote_page").unwrap();
        let raw_client = ClientConnection::connect("systest_raw_conn_remote_page").unwrap();
        raw_server.wait_handle().as_future().await.unwrap();
        raw_server.accept().unwrap();

        let message = |index| {
            let mut msg = Msg::new();
            msg.payload.shared_pages_mut()[0] = index;
            msg
        };
        for _ in 0..QUEUE_SIZE {
            raw_client.send(Msg::new()).unwrap();
            raw_server.send(Msg::new()).unwrap();
        }
        let client_idx = IoPage::into_u16(raw_client.alloc_page(1).unwrap());
        let server_idx = IoPage::into_u16(raw_server.alloc_page(1).unwrap());
        assert_eq!(
            raw_client.send_with_owned_page(message(server_idx), server_idx),
            Err(moto_rt::Error::InvalidArgument)
        );
        assert_eq!(
            raw_server.send_with_owned_page(message(client_idx), client_idx),
            Err(moto_rt::Error::InvalidArgument)
        );
        assert!(!raw_client.may_alloc_page(1));
        assert!(!raw_server.may_alloc_page(1));
        assert_eq!(
            raw_client.send_with_owned_page(message(client_idx), client_idx),
            Err(moto_rt::Error::NotReady)
        );
        assert_eq!(
            raw_server.send_with_owned_page(message(server_idx), server_idx),
            Err(moto_rt::Error::NotReady)
        );
        assert!(raw_client.may_alloc_page(1));
        assert!(raw_server.may_alloc_page(1));
        for _ in 0..QUEUE_SIZE {
            raw_server.recv().unwrap();
            raw_client.recv().unwrap();
        }

        let client_page = raw_client.alloc_page(1).unwrap();
        client_page.bytes_mut()[0] = 0x11;
        let client_idx = IoPage::into_u16(client_page);
        let server_page = raw_server.alloc_page(1).unwrap();
        server_page.bytes_mut()[0] = 0x22;
        let server_idx = IoPage::into_u16(server_page);
        raw_client
            .send_with_owned_page(message(client_idx), client_idx)
            .unwrap();
        raw_server
            .send_with_owned_page(message(server_idx), server_idx)
            .unwrap();
        let client_idx = raw_server.recv().unwrap().payload.shared_pages()[0];
        let server_idx = raw_client.recv().unwrap().payload.shared_pages()[0];

        for invalid in [client_idx, 64, (1 << 15) | 64, u16::MAX] {
            assert!(matches!(
                raw_client.get_remote_page(invalid),
                Err(moto_rt::Error::InvalidArgument)
            ));
        }
        for invalid in [server_idx, 64, (1 << 15) | 64, u16::MAX] {
            assert!(matches!(
                raw_server.get_remote_page(invalid),
                Err(moto_rt::Error::InvalidArgument)
            ));
        }
        assert!(!raw_client.may_alloc_page(1));
        assert!(!raw_server.may_alloc_page(1));

        assert_eq!(
            raw_server.get_remote_page(client_idx).unwrap().bytes()[0],
            0x11
        );
        assert_eq!(
            raw_client.get_remote_page(server_idx).unwrap().bytes()[0],
            0x22
        );
        assert!(raw_client.may_alloc_page(1));
        assert!(raw_server.may_alloc_page(1));
    });
    println!("----- io_channel::test_remote_page_validation PASS");
}

pub fn test_canceled_page_send() {
    use core::future::Future;
    use core::task::Context;
    use futures::FutureExt;
    use moto_sdk::ipc::io_channel::{ClientConnection, IoPage, Msg, listen};
    use std::sync::{Arc, atomic::AtomicBool};

    struct WakeFlag(AtomicBool);
    impl std::task::Wake for WakeFlag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }

    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let listener = listen("systest_canceled_page_send");
        let client = ClientConnection::connect("systest_canceled_page_send").unwrap();
        let (sender, _receiver) = listener.await.unwrap();
        for _ in 0..moto_sdk::ipc::io_channel::QUEUE_SIZE {
            assert_eq!(sender.send(Msg::new()).now_or_never(), Some(Ok(())));
        }
        assert!(sender.send(Msg::new()).now_or_never().is_none());
        for polled in [false, true] {
            let page = sender.alloc_page(1).await.unwrap();
            let mut msg = Msg::new();
            let index = IoPage::into_u16(page);
            msg.payload.shared_pages_mut()[0] = index;
            let mut pending = Box::pin(sender.send_with_owned_page(msg, index));
            let flag = Arc::new(WakeFlag(AtomicBool::new(false)));
            let waker = std::task::Waker::from(flag.clone());
            let mut cx = Context::from_waker(&waker);
            if polled {
                assert!(pending.as_mut().poll(&mut cx).is_pending());
            }
            let mut allocation = Box::pin(sender.alloc_page(1));
            assert!(allocation.as_mut().poll(&mut cx).is_pending());
            drop(pending);
            assert!(
                flag.0.load(Ordering::Acquire),
                "local page allocator was not woken"
            );
            drop(
                crate::net_harness::bounded_output(allocation, 2)
                    .await
                    .unwrap()
                    .unwrap(),
            );
        }
        for _ in 0..moto_sdk::ipc::io_channel::QUEUE_SIZE {
            client.recv().unwrap();
        }
        assert_eq!(client.recv().err(), Some(moto_rt::Error::NotReady));
        let page = sender.alloc_page(1).await.unwrap();
        page.bytes_mut()[0] = 42;
        let mut msg = Msg::new();
        let index = IoPage::into_u16(page);
        msg.payload.shared_pages_mut()[0] = index;
        sender.send_with_owned_page(msg, index).await.unwrap();
        let received = client.recv().unwrap();
        let page = client
            .get_remote_page(received.payload.shared_pages()[0])
            .unwrap();
        assert_eq!(page.bytes()[0], 42);
        drop(page);
        drop(sender.alloc_page(1).await.unwrap());
    });
    println!("----- io_channel::test_canceled_page_send PASS");
}

pub fn test_listener_cleanup() {
    use core::future::{Future, poll_fn};
    use core::task::Poll;
    use moto_sdk::ipc::io_channel::{ClientConnection, Msg, listen};

    let url = format!("systest_listener_cleanup_{}", std::process::id());

    // Registration happens before the first poll, even outside a runtime.
    drop(listen(&url));
    assert_eq!(
        ClientConnection::connect(&url).err(),
        Some(moto_rt::Error::NotFound)
    );

    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        for polled in [false, true] {
            for connected in [false, true] {
                let mut listener = Box::pin(listen(&url));
                if polled {
                    poll_fn(|cx| {
                        assert!(listener.as_mut().poll(cx).is_pending());
                        Poll::Ready(())
                    })
                    .await;
                }
                let client = connected.then(|| ClientConnection::connect(&url).unwrap());
                drop(listener);
                if let Some(client) = client {
                    assert!(
                        client.wake_server().is_err(),
                        "cancelled listener is still alive"
                    );
                }
                assert_eq!(
                    ClientConnection::connect(&url).err(),
                    Some(moto_rt::Error::NotFound)
                );
            }
        }

        // The peer can disconnect before the accept future resumes.
        let mut listener = Box::pin(listen(&url));
        poll_fn(|cx| {
            assert!(listener.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(ClientConnection::connect(&url).unwrap());
        assert!(listener.as_mut().await.is_err());
        drop(listener);

        // A completed future no longer owns the channel. Each returned half
        // keeps it alive independently; only dropping both disconnects it.
        let mut listener = Box::pin(listen(&url));
        let client = ClientConnection::connect(&url).unwrap();
        let (sender, mut receiver) = listener.as_mut().await.unwrap();
        drop(listener);
        client.wake_server().unwrap();

        let mut msg = Msg::new();
        msg.id = 41;
        client.send(msg).unwrap();
        assert_eq!(receiver.recv().await.unwrap().id, 41);
        msg.id = 42;
        sender.send(msg).await.unwrap();
        assert_eq!(client.recv().unwrap().id, 42);
        drop(sender);
        client.wake_server().unwrap();
        drop(receiver);
        assert!(client.wake_server().is_err());
    });

    println!("----- io_channel::test_listener_cleanup PASS");
}

fn basic_test() {
    let server_started = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let waiter = server_started.clone();

    let server_thread = std::thread::spawn(move || {
        moto_sdk::async_runtime::LocalRuntime::new().block_on(async move {
            let listener = moto_sdk::ipc::io_channel::listen("systest_foo");
            server_started.store(true, Ordering::Release);

            let (sender, mut receiver) = listener.await.unwrap();
            // Receive ping.
            let mut msg = receiver.recv().await.unwrap();
            assert_eq!(msg.id, 1);

            // Send pong.
            msg.id = 2;
            sender.send(msg).await.unwrap();
        }); // block_on
    }); // thread::spawn

    while !waiter.load(Ordering::Relaxed) {
        core::hint::spin_loop();
    }

    let client_thread = std::thread::spawn(move || {
        moto_sdk::async_runtime::LocalRuntime::new().block_on(async move {
            let (sender, mut receiver) = moto_sdk::ipc::io_channel::connect("systest_foo").unwrap();

            // Send ping.
            let mut msg = moto_sdk::ipc::io_channel::Msg::new();
            msg.id = 1;
            sender.send(msg).await.unwrap();

            // Receive pong.
            msg = receiver.recv().await.unwrap();
            assert_eq!(msg.id, 2);
        }); // block_on
    }); // thread::spawn

    let _ = server_thread.join();
    let _ = client_thread.join();

    println!("----- io_channel::basic_test PASS");
}

fn test_ping_pong() {
    const ITERS: u64 = 20000;

    let server_started = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let waiter = server_started.clone();

    let server_thread = std::thread::spawn(move || {
        moto_sdk::async_runtime::LocalRuntime::new().block_on(async move {
            let listener = moto_sdk::ipc::io_channel::listen("systest_foo");
            server_started.store(true, Ordering::Release);

            let (sender, mut receiver) = listener.await.unwrap();

            for idx in 0..ITERS {
                // Receive ping.
                let mut msg = receiver.recv().await.unwrap();
                assert_eq!(msg.id, idx * 2);

                // Send pong.
                msg.id = idx * 2 + 1;
                sender.send(msg).await.unwrap();
            }
        }); // block_on
    }); // thread::spawn

    while !waiter.load(Ordering::Relaxed) {
        core::hint::spin_loop();
    }

    let client_thread = std::thread::spawn(move || {
        let start = std::time::Instant::now();
        moto_sdk::async_runtime::LocalRuntime::new().block_on(async move {
            let (sender, mut receiver) = moto_sdk::ipc::io_channel::connect("systest_foo").unwrap();

            for idx in 0..ITERS {
                // Send ping.
                let mut msg = moto_sdk::ipc::io_channel::Msg::new();
                msg.id = idx * 2;
                sender.send(msg).await.unwrap();

                // Receive pong.
                msg = receiver.recv().await.unwrap();
                assert_eq!(msg.id, idx * 2 + 1);
            }
        }); // block_on

        let elapsed_nanos = start.elapsed().as_nanos();
        println!(
            "      io_channel::test_ping_pong: {ITERS} roundtrips; {} nanos/roudtrip.",
            elapsed_nanos / (ITERS as u128)
        );
    }); // thread::spawn

    let _ = server_thread.join();
    let _ = client_thread.join();

    println!("----- io_channel::test_ping_pong PASS");
}

fn test_pipelined_queue_wakeups() {
    const ROUNDS: u64 = 250;
    const BATCH: u64 = moto_sdk::ipc::io_channel::QUEUE_SIZE * 2;
    const DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

    let server_started = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let waiter = server_started.clone();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let server_done = done_tx.clone();

    let server = std::thread::spawn(move || {
        moto_sdk::async_runtime::LocalRuntime::new().block_on(async move {
            let listener = moto_sdk::ipc::io_channel::listen("systest_pipelined_wakeups");
            server_started.store(true, Ordering::Release);
            let (sender, mut receiver) = listener.await.unwrap();

            for request_id in (0..ROUNDS * BATCH).map(|id| id * 2) {
                let mut msg = receiver.recv().await.unwrap();
                assert_eq!(msg.id, request_id);
                msg.id += 1;
                sender.send(msg).await.unwrap();
            }
        });
        server_done.send(()).unwrap();
    });

    while !waiter.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }

    let client_done = done_tx;
    let client = std::thread::spawn(move || {
        moto_sdk::async_runtime::LocalRuntime::new().block_on(async move {
            let (sender, mut receiver) =
                moto_sdk::ipc::io_channel::connect("systest_pipelined_wakeups").unwrap();

            for round in 0..ROUNDS {
                for index in 0..BATCH {
                    let mut msg = moto_sdk::ipc::io_channel::Msg::new();
                    msg.id = (round * BATCH + index) * 2;
                    sender.send(msg).await.unwrap();
                }
                for index in 0..BATCH {
                    let msg = receiver.recv().await.unwrap();
                    assert_eq!(msg.id, (round * BATCH + index) * 2 + 1);
                }
            }
        });
        client_done.send(()).unwrap();
    });

    done_rx
        .recv_timeout(DEADLINE)
        .expect("pipelined io_channel endpoint stopped making progress");
    done_rx
        .recv_timeout(DEADLINE)
        .expect("pipelined io_channel endpoint stopped making progress");
    client.join().unwrap();
    server.join().unwrap();

    println!("----- io_channel::test_pipelined_queue_wakeups PASS");
}

fn test_page_alloc() {
    // We test that a waiter to allocate a page is properly woken when a page becomes available.
    let server_started = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let waiter = server_started.clone();

    let step_synchronizer_receiver = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let step_synchronizer_sender = step_synchronizer_receiver.clone();
    let step_synchronizer_allocator = step_synchronizer_receiver.clone();

    let server_thread = std::thread::spawn(move || {
        moto_sdk::async_runtime::LocalRuntime::new().block_on(async move {
            let listener = moto_sdk::ipc::io_channel::listen("systest_foo");
            server_started.store(true, Ordering::Release);

            let (sender, mut receiver) = listener.await.unwrap();
            // Receive ping.
            let mut msg = receiver.recv().await.unwrap();
            assert_eq!(msg.id, 1);

            // This is the page that will be deallocated.
            let page = receiver
                .get_remote_page(msg.payload.shared_pages()[0])
                .unwrap();

            assert_eq!(1, step_synchronizer_receiver.fetch_add(1, Ordering::AcqRel));
            assert_eq!(page.bytes()[0], 42);

            // Send pong.
            msg.id = 2;
            sender.send(msg).await.unwrap();
        }); // block_on
    }); // thread::spawn

    while !waiter.load(Ordering::Relaxed) {
        core::hint::spin_loop();
    }

    let client_thread = std::thread::spawn(move || {
        moto_sdk::async_runtime::LocalRuntime::new().block_on(async move {
            use futures::FutureExt;

            let (sender, mut receiver) = moto_sdk::ipc::io_channel::connect("systest_foo").unwrap();

            let mut pages = vec![];

            // Can allocate 3 pages (7 means pages # 0, 1, and 2)
            for _ in 0..3 {
                let page = sender.alloc_page(7).await.unwrap();
                pages.push(page);
            }

            let sender_allocator = sender.clone();
            let join_handle = moto_sdk::async_runtime::LocalRuntime::spawn(async move {
                // Can't allocate another page now.
                let allocated = futures::select! {
                    _ = sender_allocator.alloc_page(7).fuse() => true,
                    _ = moto_sdk::async_runtime::sleep(std::time::Duration::from_millis(20)).fuse() => false,
                };
                assert!(!allocated);

                // Raise flag so that one of the pre-allocated pages is sent to the receiver.
                assert_eq!(
                    0,
                    step_synchronizer_allocator.fetch_add(1, Ordering::AcqRel)
                );

                // Now should be able to allocate (after some time).
                let page = sender_allocator.alloc_page(7).await.unwrap();
                assert_eq!(2, step_synchronizer_allocator.load(Ordering::Acquire));
                core::mem::drop(page);
            });

            // Wait for the send flag.
            while step_synchronizer_sender.load(Ordering::Relaxed) != 1 {
                moto_sdk::async_runtime::sleep(std::time::Duration::from_millis(1)).await;
            }

            // Send a page.
            let mut msg = moto_sdk::ipc::io_channel::Msg::new();
            msg.id = 1;
            let page = pages.pop().unwrap();
            page.bytes_mut()[0] = 42;
            msg.payload.shared_pages_mut()[0] = moto_sdk::ipc::io_channel::IoPage::into_u16(page);
            sender.send(msg).await.unwrap();

            // Receive pong.
            msg = receiver.recv().await.unwrap();
            assert_eq!(msg.id, 2);

            join_handle.await;
        }); // block_on
    }); // thread::spawn

    let _ = server_thread.join();
    let _ = client_thread.join();

    println!("----- io_channel::test_page_alloc PASS");
}

fn test_local_page_free_wakes_waiter() {
    use std::future::Future;
    use std::task::Poll;
    use std::time::Duration;

    let server_started = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let waiter = server_started.clone();
    let server = std::thread::spawn(move || {
        moto_sdk::async_runtime::LocalRuntime::new().block_on(async move {
            let listener = moto_sdk::ipc::io_channel::listen("systest_local_page_free");
            server_started.store(true, Ordering::Release);
            let (_sender, mut receiver) = listener.await.unwrap();
            receiver.recv().await.unwrap();
        });
    });
    while !waiter.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }

    let client = std::thread::spawn(move || {
        moto_sdk::async_runtime::LocalRuntime::new().block_on(async move {
            let (sender, _receiver) =
                moto_sdk::ipc::io_channel::connect("systest_local_page_free").unwrap();
            let mut pages = sender.alloc_pages(3, 7).await.unwrap();
            let (pending_tx, pending_rx) = std::sync::mpsc::sync_channel(0);
            let (allocated_tx, allocated_rx) = std::sync::mpsc::channel();
            let allocator_sender = sender.clone();
            let allocator = std::thread::spawn(move || {
                moto_sdk::async_runtime::LocalRuntime::new().block_on(async move {
                    let mut allocation = Box::pin(allocator_sender.alloc_pages(2, 7));
                    futures::future::poll_fn(|cx| match allocation.as_mut().poll(cx) {
                        Poll::Pending => {
                            pending_tx.send(()).unwrap();
                            Poll::Ready(())
                        }
                        Poll::Ready(_) => panic!("page allocation unexpectedly completed"),
                    })
                    .await;
                    allocated_tx.send(allocation.await.unwrap()).unwrap();
                });
            });

            pending_rx.recv().unwrap();
            pages.truncate(1);
            let allocated = allocated_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("locally freed pages did not wake the allocator");
            drop(allocated);
            allocator.join().unwrap();

            let mut done = moto_sdk::ipc::io_channel::Msg::new();
            done.id = 1;
            sender.send(done).await.unwrap();
        });
    });

    client.join().unwrap();
    server.join().unwrap();
    println!("----- io_channel::test_local_page_free_wakes_waiter PASS");
}

fn test_remote_page_free_preserves_other_waiters() {
    use std::future::Future;
    use std::task::Poll;
    use std::time::Duration;

    const PAGE_MASK: u64 = 7;
    let server_started = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let waiter = server_started.clone();
    let stage = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let server_stage = stage.clone();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let server_done = done_tx.clone();

    let server = std::thread::spawn(move || {
        moto_sdk::async_runtime::LocalRuntime::new().block_on(async move {
            let listener = moto_sdk::ipc::io_channel::listen("systest_remote_page_free");
            server_started.store(true, Ordering::Release);
            let (_sender, mut receiver) = listener.await.unwrap();
            let msg = receiver.recv().await.unwrap();
            let mut pages = (0..3)
                .map(|idx| {
                    receiver
                        .get_remote_page(msg.payload.shared_pages()[idx])
                        .unwrap()
                })
                .collect::<Vec<_>>();
            server_stage.store(1, Ordering::Release);

            while server_stage.load(Ordering::Acquire) < 2 {
                moto_sdk::async_runtime::sleep(Duration::from_millis(1)).await;
            }
            drop(pages.pop());
            server_stage.store(3, Ordering::Release);

            while server_stage.load(Ordering::Acquire) < 4 {
                moto_sdk::async_runtime::sleep(Duration::from_millis(1)).await;
            }
            drop(pages);
            server_stage.store(5, Ordering::Release);

            while server_stage.load(Ordering::Acquire) < 6 {
                moto_sdk::async_runtime::sleep(Duration::from_millis(1)).await;
            }
        });
        server_done.send(()).unwrap();
    });

    while !waiter.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }

    let client_stage = stage;
    let client = std::thread::spawn(move || {
        moto_sdk::async_runtime::LocalRuntime::new().block_on(async move {
            let (sender, _receiver) =
                moto_sdk::ipc::io_channel::connect("systest_remote_page_free").unwrap();
            let pages = sender.alloc_pages(3, PAGE_MASK).await.unwrap();
            let mut msg = moto_sdk::ipc::io_channel::Msg::new();
            for (idx, page) in pages.into_iter().enumerate() {
                msg.payload.shared_pages_mut()[idx] =
                    moto_sdk::ipc::io_channel::IoPage::into_u16(page);
            }
            sender.send(msg).await.unwrap();

            while client_stage.load(Ordering::Acquire) < 1 {
                moto_sdk::async_runtime::sleep(Duration::from_millis(1)).await;
            }

            let poll_count = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
            let allocator_poll_count = poll_count.clone();
            let allocator_sender = sender.clone();
            let (pending_tx, pending_rx) = moto_sdk::async_runtime::oneshot();
            let allocator = moto_sdk::async_runtime::LocalRuntime::spawn(async move {
                let mut allocation = Box::pin(allocator_sender.alloc_pages(2, PAGE_MASK));
                let mut pending_tx = Some(pending_tx);
                core::future::poll_fn(move |cx| {
                    allocator_poll_count.fetch_add(1, Ordering::Release);
                    match allocation.as_mut().poll(cx) {
                        Poll::Pending => {
                            if let Some(pending_tx) = pending_tx.take() {
                                pending_tx.send(()).unwrap();
                            }
                            Poll::Pending
                        }
                        Poll::Ready(result) => Poll::Ready(result),
                    }
                })
                .await
                .unwrap()
            });
            pending_rx.await.unwrap();

            client_stage.store(2, Ordering::Release);
            while client_stage.load(Ordering::Acquire) < 3 || poll_count.load(Ordering::Acquire) < 2
            {
                moto_sdk::async_runtime::sleep(Duration::from_millis(1)).await;
            }

            // This succeeds from the one free page. It must not clear the
            // overlapping remote wait registration owned by `allocator`.
            let single_page = sender.alloc_page(PAGE_MASK).await.unwrap();
            client_stage.store(4, Ordering::Release);
            while client_stage.load(Ordering::Acquire) < 5 {
                moto_sdk::async_runtime::sleep(Duration::from_millis(1)).await;
            }

            let allocated = allocator.await;
            drop(allocated);
            drop(single_page);
            client_stage.store(6, Ordering::Release);
        });
        done_tx.send(()).unwrap();
    });

    done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("remote page allocator stopped making progress");
    done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("remote page allocator stopped making progress");
    client.join().unwrap();
    server.join().unwrap();
    println!("----- io_channel::test_remote_page_free_preserves_other_waiters PASS");
}

fn test_error_handler_on_double_free() {
    use moto_sdk::ipc::io_channel::{self, ChannelError, IoPage, Msg};
    use std::sync::atomic::AtomicU64;

    static REMOTE: AtomicU64 = AtomicU64::new(0);

    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let listener = io_channel::listen("systest_err_handler");
        let (client, _rx) = io_channel::connect("systest_err_handler").unwrap();
        let (server, mut receiver) = listener.await.unwrap();
        let idx = IoPage::into_u16(client.alloc_page(1).await.unwrap());
        let mut msg = Msg::new();
        msg.payload.shared_pages_mut()[0] = idx;
        client.send_with_owned_page(msg, idx).await.unwrap();
        let idx = receiver.recv().await.unwrap().payload.shared_pages()[0];

        // Only the second drop should report the peer that supplied the page.
        let first = receiver.get_remote_page(idx).unwrap();
        let second = receiver.get_remote_page(idx).unwrap();
        io_channel::set_error_handler(|remote, error| {
            assert!(matches!(
                error,
                ChannelError::FreeingUnusedPage {
                    page_idx: 0,
                    server_page: false
                }
            ));
            assert_eq!(REMOTE.swap(u64::from(remote), Ordering::SeqCst), 0);
        });
        drop(first);
        assert_eq!(REMOTE.load(Ordering::SeqCst), 0);
        drop(second);
        assert!(client.may_alloc_page(1));
        assert_eq!(
            REMOTE.load(Ordering::SeqCst),
            u64::from(server.remote_handle())
        );
        io_channel::set_error_handler(|_, error| panic!("unexpected channel error: {error:?}"));
    });
    println!("----- io_channel::test_error_handler_on_double_free PASS");
}

const SPAWN_READ_CHILD: &str = "io-channel-spawn-read-child";

pub fn is_spawn_read_child(args: &[String]) -> bool {
    args.len() == 2 && args[1] == SPAWN_READ_CHILD
}

fn test_concurrent_spawn_reads() {
    let exe = std::env::current_exe().unwrap();
    // A live systest child takes about 9 MiB; a small guest cannot hold
    // eight at once, so the fan-out stays within half of free memory.
    const MAX_CONCURRENT_SPAWNS: usize = 8;
    const CHILD_BYTES: u64 = 12 << 20;
    let stats = moto_sys::stats::MemoryStats::get().unwrap();
    let concurrent = (((stats.available - stats.used()) / 2 / CHILD_BYTES) as usize)
        .clamp(2, MAX_CONCURRENT_SPAWNS);
    println!("      io_channel::test_concurrent_spawn_reads: {concurrent} concurrent spawns");
    for _ in 0..2 {
        let barrier = std::sync::Barrier::new(concurrent);
        std::thread::scope(|scope| {
            for _ in 0..concurrent {
                scope.spawn(|| {
                    barrier.wait();
                    assert!(
                        std::process::Command::new(&exe)
                            .arg(SPAWN_READ_CHILD)
                            .status()
                            .unwrap()
                            .success()
                    );
                });
            }
        });
    }
    println!("----- io_channel::test_concurrent_spawn_reads PASS");
}

/// Both runtimes poll a recently active channel instead of parking (the
/// Receiver registers a moto_sdk::async_runtime::SpinSource), so a ping-pong costs a
/// small fraction of a wait syscall per round trip instead of about two.
/// Polling only pays off when the peer runs on another available CPU: when
/// vCPUs share one host CPU, the count is also reported but not asserted.
pub fn test_active_channel_polls(available_cpus: usize) {
    const ITERS: u64 = 20000;
    let pid = moto_sys::current_pid();
    let waits_0 = crate::kernel_metric("sys_cpu_waits", pid);

    let server_started = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let waiter = server_started.clone();
    let server_thread = std::thread::spawn(move || {
        moto_sdk::async_runtime::LocalRuntime::new().block_on(async move {
            let listener = moto_sdk::ipc::io_channel::listen("systest_polls");
            server_started.store(true, Ordering::Release);
            let (sender, mut receiver) = listener.await.unwrap();
            for idx in 0..ITERS {
                let mut msg = receiver.recv().await.unwrap();
                assert_eq!(msg.id, idx * 2);
                msg.id = idx * 2 + 1;
                sender.send(msg).await.unwrap();
            }
        });
    });
    while !waiter.load(Ordering::Relaxed) {
        core::hint::spin_loop();
    }
    let client_thread = std::thread::spawn(move || {
        moto_sdk::async_runtime::LocalRuntime::new().block_on(async move {
            let (sender, mut receiver) =
                moto_sdk::ipc::io_channel::connect("systest_polls").unwrap();
            for idx in 0..ITERS {
                let mut msg = moto_sdk::ipc::io_channel::Msg::new();
                msg.id = idx * 2;
                sender.send(msg).await.unwrap();
                msg = receiver.recv().await.unwrap();
                assert_eq!(msg.id, idx * 2 + 1);
            }
        });
    });
    server_thread.join().unwrap();
    client_thread.join().unwrap();

    let waits = crate::kernel_metric("sys_cpu_waits", pid) - waits_0;
    println!(
        "      io_channel::test_active_channel_polls: {ITERS} roundtrips, {waits} wait syscalls"
    );
    if !crate::under_load() && available_cpus >= 2 {
        assert!(
            waits < ITERS / 2,
            "{waits} wait syscalls for {ITERS} roundtrips"
        );
    }
    println!("----- io_channel::test_active_channel_polls PASS");
}

pub fn run_all_tests(available_cpus: usize) {
    test_remote_page_validation();
    test_canceled_page_send();
    test_listener_cleanup();
    basic_test();
    test_ping_pong();
    test_pipelined_queue_wakeups();
    test_page_alloc();
    test_local_page_free_wakes_waiter();
    test_remote_page_free_preserves_other_waiters();
    test_error_handler_on_double_free();
    test_concurrent_spawn_reads();
    test_active_channel_polls(available_cpus);

    println!("io_channel: ALL PASS");
}
