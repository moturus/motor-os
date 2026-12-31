#![cfg(target_os = "motor")]

use core::future::Future;
use core::pin::pin;
use core::task::Poll;
use std::sync::Barrier;

use moto_sdk::async_runtime::{LocalRuntime, yield_now, yield_to_io};
use moto_sdk::ipc::io_channel::{
    ClientConnection, Msg, QUEUE_SIZE, ServerConnection, connect, listen,
};
use moto_sdk::ipc::stdio_pipe::{CtrlCAction, StdioPipe, make_pair};
use moto_sys::SysHandle;

fn pipe_pair() -> (StdioPipe, StdioPipe) {
    let (rx, tx) = make_pair(SysHandle::SELF, SysHandle::SELF).unwrap();
    unsafe { (StdioPipe::new_reader(rx), StdioPipe::new_writer(tx)) }
}

#[test]
fn stdio_writes_classify_a_cached_peer_error_using_the_close_flag() {
    for (closing, expected) in [
        (true, moto_rt::E_NOT_CONNECTED),
        (false, moto_rt::E_BAD_HANDLE),
    ] {
        let (reader, writer) = pipe_pair();
        assert_eq!(writer.write(b"a"), Ok(1));
        if closing {
            reader.close_reader().unwrap();
        }
        drop(reader);
        assert_eq!(writer.flush_nonblocking(), Err(expected));
        assert_eq!(writer.write(b"b"), Err(expected));
        assert_eq!(writer.nonblocking_write_progress(b"c"), (0, Err(expected)));
        assert_eq!(writer.total_written(), 1);
    }
}

#[test]
fn stdio_flush_reports_reader_loss_and_preserves_the_unread_tail() {
    for (closing, expected) in [
        (false, moto_rt::E_BAD_HANDLE),
        (true, moto_rt::E_NOT_CONNECTED),
    ] {
        let (reader, writer) = pipe_pair();
        assert_eq!(writer.write(b"abcd"), Ok(4));
        assert_eq!(reader.nonblocking_read(&mut [0; 2]), Ok(2));
        if closing {
            reader.close_reader().unwrap();
        }
        drop(reader);
        assert_eq!(writer.flush(), Err(expected));
        assert_eq!(writer.flush_nonblocking(), Err(expected));
        assert_eq!(writer.take_unread().unwrap(), b"cd");
        assert_eq!(writer.flush(), Ok(()));
        assert_eq!(writer.flush_nonblocking(), Ok(()));
    }
}

#[test]
fn stdio_ctrl_c_classification_forward_and_scan() {
    let (reader, writer) = pipe_pair();
    assert_eq!(writer.ctrl_c_raise(), Ok(CtrlCAction::Default));

    let route = reader.ctrl_c_install_forward().unwrap();
    assert_eq!(writer.ctrl_c_raise(), Ok(CtrlCAction::Forward(route, 1)));
    assert_eq!(writer.ctrl_c_raise(), Ok(CtrlCAction::Forward(route, 2)));
    assert_eq!(reader.ctrl_c_forward_count(route), Ok(Some(2)));

    assert_eq!(reader.ctrl_c_register_handler(), Ok(0));
    assert_eq!(
        reader.ctrl_c_register_handler(),
        Err(moto_rt::E_ALREADY_IN_USE)
    );
    assert_eq!(writer.ctrl_c_raise(), Ok(CtrlCAction::Forward(route, 3)));
    assert_eq!(reader.ctrl_c_handler_sequence(), Ok(0));
    assert_eq!(reader.ctrl_c_clear_forward(route), Ok(true));

    assert_eq!(writer.ctrl_c_raise(), Ok(CtrlCAction::Handler(1)));
    assert_eq!(writer.ctrl_c_raise(), Ok(CtrlCAction::Handler(2)));
    assert_eq!(reader.ctrl_c_handler_sequence(), Ok(2));

    let batch = b"old\x03middle\x03tail";
    let mut actions = Vec::new();
    let consumed = writer
        .ctrl_c_scan(batch, |action| actions.push(action))
        .unwrap()
        .unwrap();
    assert_eq!(actions, [CtrlCAction::Handler(3), CtrlCAction::Handler(4)]);
    assert_eq!(&batch[consumed..], b"tail");
}

#[test]
fn stdio_ctrl_c_handler_publication_does_not_lose_post_registration_event() {
    let (reader, writer) = pipe_pair();
    let barrier = Barrier::new(2);
    let (baseline, action) = std::thread::scope(|scope| {
        let register = scope.spawn(|| {
            barrier.wait();
            reader.ctrl_c_register_handler().unwrap()
        });
        let raise = scope.spawn(|| {
            barrier.wait();
            writer.ctrl_c_raise().unwrap()
        });
        (register.join().unwrap(), raise.join().unwrap())
    });

    assert_eq!(baseline, 0);
    assert!(matches!(
        action,
        CtrlCAction::Default | CtrlCAction::Handler(1)
    ));
    if action == CtrlCAction::Handler(1) {
        assert!(reader.ctrl_c_handler_sequence().unwrap() > baseline);
    }
}

#[test]
fn stdio_ctrl_c_scan_does_not_need_ring_space_and_unscanned_keeps_data() {
    let (reader, writer) = pipe_pair();
    assert_eq!(writer.write(b"a\x03b"), Ok(3));
    let mut read = [0; 3];
    assert_eq!(reader.read(&mut read), Ok(3));
    assert_eq!(&read, b"a\x03b");

    let chunk = [0u8; 256];
    while writer.nonblocking_write(&chunk).is_ok() {}
    assert!(!writer.can_write());

    let mut action = None;
    assert_eq!(
        writer.ctrl_c_scan(b"\x03", |raised| action = Some(raised)),
        Ok(Some(1))
    );
    assert_eq!(action, Some(CtrlCAction::Default));
    assert!(!writer.can_write());
}

#[test]
fn stdio_peek_nonconsuming_wraparound_eof_and_empty() {
    let mut peeked = [0; 8];
    assert_eq!(
        StdioPipe::new_empty(false).nonblocking_peek(&mut peeked),
        Err(moto_rt::E_INVALID_ARGUMENT)
    );
    assert_eq!(
        StdioPipe::new_empty(true).nonblocking_peek(&mut peeked),
        Ok(0)
    );

    let (rx, tx) = make_pair(SysHandle::SELF, SysHandle::SELF).unwrap();
    let ring_capacity = rx.buf_size / 2;
    let reader = unsafe { StdioPipe::new_reader(rx) };
    let writer = unsafe { StdioPipe::new_writer(tx) };

    assert_eq!(
        reader.nonblocking_peek(&mut peeked),
        Err(moto_rt::E_NOT_READY)
    );
    assert_eq!(writer.write(b"abcdef"), Ok(6));
    assert_eq!(reader.nonblocking_peek(&mut peeked), Ok(6));
    assert_eq!(&peeked[..6], b"abcdef");
    assert_eq!(reader.total_read(), 0);
    let mut short = [0; 2];
    assert_eq!(reader.nonblocking_peek(&mut short), Ok(2));
    assert_eq!(&short, b"ab");

    let mut read = [0; 8];
    assert_eq!(reader.nonblocking_read(&mut read), Ok(6));
    assert_eq!(&read[..6], b"abcdef");
    assert_eq!(
        reader.nonblocking_peek(&mut peeked),
        Err(moto_rt::E_NOT_READY)
    );

    // Advance near the end of the ring so the next write wraps across it.
    let filler = vec![0u8; ring_capacity - 9];
    assert_eq!(writer.write(&filler), Ok(filler.len()));
    let mut drained = vec![0u8; filler.len()];
    assert_eq!(reader.nonblocking_read(&mut drained), Ok(filler.len()));

    assert_eq!(writer.write(b"wrapped"), Ok(7));
    writer.close_writer().unwrap();
    assert_eq!(reader.nonblocking_peek(&mut peeked), Ok(7));
    assert_eq!(&peeked[..7], b"wrapped");
    assert_eq!(reader.nonblocking_read(&mut read), Ok(7));
    assert_eq!(&read[..7], b"wrapped");
    assert_eq!(reader.nonblocking_peek(&mut peeked), Ok(0));
}

#[test]
fn io_channel_try_send_reports_full_ring_and_drains() {
    LocalRuntime::new().block_on(async {
        let listener = listen("sdk_try_send");
        let (client, _rx) = connect("sdk_try_send").unwrap();
        let (_server, mut requests) = listener.await.unwrap();
        for _ in 0..QUEUE_SIZE {
            client.try_send(Msg::new()).unwrap();
        }
        assert_eq!(client.try_send(Msg::new()), Err(moto_rt::Error::NotReady));
        for _ in 0..QUEUE_SIZE {
            requests.recv().await.unwrap();
        }
        client.try_send(Msg::new()).unwrap();
        requests.recv().await.unwrap();
    });
}

#[test]
fn io_channel_concurrent_and_cancelled_sends_wake_remaining_waiters() {
    LocalRuntime::new().block_on(async {
        let listener = listen("sdk_send_wait_refcount");
        let (client, _rx) = connect("sdk_send_wait_refcount").unwrap();
        let (_server, mut requests) = listener.await.unwrap();
        for _ in 0..QUEUE_SIZE {
            client.try_send(Msg::new()).unwrap();
        }

        let client_a = client.clone();
        let client_b = client.clone();
        let mut send_a = Box::pin(client_a.send(Msg::new()));
        let mut send_b = Box::pin(client_b.send(Msg::new()));
        core::future::poll_fn(|cx| {
            assert!(send_a.as_mut().poll(cx).is_pending());
            assert!(send_b.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;

        // A fast-path send claiming a freed slot must not drop wakes owed to
        // tasks still parked on the ring.
        requests.recv().await.unwrap();
        core::future::poll_fn(|cx| {
            assert_eq!(pin!(client.send(Msg::new())).poll(cx), Poll::Ready(Ok(())));
            Poll::Ready(())
        })
        .await;

        // Completing send_a must keep wake delivery intact for send_b.
        requests.recv().await.unwrap();
        yield_to_io().await;
        core::future::poll_fn(|cx| {
            assert_eq!(send_a.as_mut().poll(cx), Poll::Ready(Ok(())));
            Poll::Ready(())
        })
        .await;

        requests.recv().await.unwrap();
        yield_to_io().await;
        core::future::poll_fn(|cx| {
            assert_eq!(send_b.as_mut().poll(cx), Poll::Ready(Ok(())));
            Poll::Ready(())
        })
        .await;
    });
}

#[test]
fn io_channel_receiver_moves_between_runtimes() {
    let mut first = LocalRuntime::new();
    let (client, _server, mut requests) = first.block_on(async {
        let listener = listen("sdk_move_receiver");
        let (client, _rx) = connect("sdk_move_receiver").unwrap();
        let (server, mut requests) = listener.await.unwrap();
        core::future::poll_fn(|cx| {
            assert!(requests.poll_recv(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        (client, server, requests)
    });

    LocalRuntime::new().block_on(async {
        core::future::poll_fn(|cx| {
            assert!(requests.poll_recv(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        client.send(Msg::new()).await.unwrap();
        yield_to_io().await;
        requests.recv().await.unwrap();
    });
}

#[test]
fn io_channel_cancelled_sends_and_page_waits_recover_cleanly() {
    LocalRuntime::new().block_on(async {
        let listener = listen("sdk_cancelled_send_waits");
        let (client, _rx) = connect("sdk_cancelled_send_waits").unwrap();
        let (_server, mut requests) = listener.await.unwrap();
        for _ in 0..QUEUE_SIZE {
            client.try_send(Msg::new()).unwrap();
        }

        for _ in 0..256 {
            {
                let mut send = pin!(client.send(Msg::new()));
                core::future::poll_fn(|cx| {
                    assert!(send.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                })
                .await;
            }
            requests.recv().await.unwrap();
            client.try_send(Msg::new()).unwrap();
        }
        yield_to_io().await;

        let mut pages = Vec::new();
        while client.may_alloc_page(1) {
            pages.push(client.alloc_page(1).await.unwrap());
        }
        {
            let mut alloc = pin!(client.alloc_page(1));
            core::future::poll_fn(|cx| {
                assert!(alloc.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
        }

        let waiter = LocalRuntime::spawn({
            let client = client.clone();
            async move { client.alloc_page(1).await.unwrap() }
        });
        yield_now().await;
        drop(pages.pop().unwrap());
        let page = waiter.await;
        drop(page);
    });
}

#[test]
fn io_channel_server_requires_accept() {
    let invalid = moto_rt::Error::InvalidArgument;
    let mut server = ServerConnection::create("sdk_server_requires_accept").unwrap();
    assert_eq!(server.get_remote_page(0).err(), Some(invalid));
    assert_eq!(server.alloc_page(1).err(), Some(invalid));
    assert_eq!(
        server.send_with_owned_page(Msg::new(), 1 << 15),
        Err(invalid)
    );
    assert_eq!(server.send(Msg::new()), Err(invalid));
    assert_eq!(server.recv().err(), Some(invalid));
    assert!(!server.may_alloc_page(1));
    assert!(!server.client_queue_full());
    assert!(!server.server_queue_full());

    let client = ClientConnection::connect("sdk_server_requires_accept").unwrap();
    server.accept().unwrap();
    let mut msg = Msg::new();
    msg.id = 42;
    client.send(msg).unwrap();
    let received = server.recv().unwrap();
    assert_eq!(received.id, 42);
}

#[test]
fn sync_raw_channel_validates_bounds_and_overflow() {
    use moto_sdk::ipc::sync::{ChannelSize, ClientConnection as SyncClientConnection};

    const INV: moto_sys::ErrorCode = moto_rt::E_INVALID_ARGUMENT;
    let mut client = SyncClientConnection::new(ChannelSize::Small).unwrap();
    let base = client.data_mut().as_mut_ptr();
    let raw = client.raw_channel();
    let len = raw.size();
    let end = unsafe { base.add(len) };

    unsafe {
        assert_eq!(raw.put_bytes(b"ping", base), Ok(()));
        let src = raw.get_bytes(base, 4).unwrap();
        assert_eq!(src, b"ping");
        assert_eq!(raw.put_bytes(src, base.add(2)), Err(INV));
        assert_eq!(raw.put_bytes(src, base.add(4)), Ok(()));
        assert_eq!(raw.get_bytes(base.add(4), 4), Ok(&b"ping"[..]));
        assert_eq!(raw.get_bytes(end, 0), Ok(&[][..]));
        assert_eq!(raw.put_bytes(&[], end), Ok(()));
        assert_eq!(
            raw.get_at::<u64>(base.cast(), len / 8).map(|s| s.len()),
            Ok(len / 8)
        );
        assert_eq!(raw.get_at_mut::<u64>(end.cast(), 0), Ok(&mut [][..]));

        let wrap_to_zero = usize::MAX - (base as usize + 16) + 1;
        assert_eq!(raw.get_bytes(base.add(16), wrap_to_zero), Err(INV));
        assert_eq!(raw.get_bytes_mut(base, usize::MAX), Err(INV));
        assert_eq!(raw.get_bytes(end, 1), Err(INV));
        assert_eq!(raw.get_bytes(base.wrapping_sub(8), 1), Err(INV));
        assert_eq!(raw.get_bytes(core::ptr::null(), 0), Err(INV));
        assert_eq!(raw.put_bytes(&[1], end), Err(INV));
        assert_eq!(raw.put_bytes(&[1], usize::MAX as *mut u8), Err(INV));
        assert_eq!(
            raw.get_at::<u64>(base.cast(), (usize::MAX / 8) + 1),
            Err(INV)
        );
        assert_eq!(
            raw.get_at_mut::<u32>(base.cast(), (usize::MAX / 4) + 1),
            Err(INV)
        );
        assert_eq!(raw.get_at::<u64>(base.add(4).cast(), 0), Err(INV));
        assert_eq!(raw.get_at_mut::<u32>(base.add(2).cast(), 1), Err(INV));
        assert_eq!(
            raw.get_at::<()>(base.cast(), (isize::MAX as usize) + 1),
            Err(INV)
        );
    }
}

#[test]
fn stdio_pipe_rejects_corrupt_counters_and_handles_wraparound() {
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    let counter = |addr, offset| unsafe { &*((addr + offset) as *const AtomicUsize) };
    let u64_at = |addr, offset| unsafe { &*((addr + offset) as *const AtomicU64) };

    let (rx, tx) = make_pair(SysHandle::SELF, SysHandle::SELF).unwrap();
    let addr = tx.buf_addr;
    let _reader = unsafe { StdioPipe::new_reader(rx) };
    let writer = unsafe { StdioPipe::new_writer(tx) };
    counter(addr, 0).store(usize::MAX, Ordering::SeqCst);
    assert!(writer.can_write());
    assert_eq!(writer.write(b"abc"), Err(moto_rt::E_INVALID_DATA));
    assert_eq!(writer.flush(), Err(moto_rt::E_INVALID_DATA));
    assert_eq!(writer.take_unread(), Err(moto_rt::E_INVALID_DATA));
    assert_eq!(writer.peer_bytes_read(), Err(moto_rt::E_INVALID_DATA));

    let mut big_buf = [0u8; 4096];
    for (bad_r, bad_w) in [(0, 2049), (10, 0)] {
        let (rx, tx) = make_pair(SysHandle::SELF, SysHandle::SELF).unwrap();
        let addr = rx.buf_addr;
        let reader = unsafe { StdioPipe::new_reader(rx) };
        let _writer = unsafe { StdioPipe::new_writer(tx) };
        counter(addr, 0).store(bad_r, Ordering::SeqCst);
        counter(addr, 64).store(bad_w, Ordering::SeqCst);
        assert!(reader.can_read());
        assert_eq!(
            reader.nonblocking_peek(&mut big_buf),
            Err(moto_rt::E_INVALID_DATA)
        );
        assert_eq!(reader.read(&mut big_buf), Err(moto_rt::E_INVALID_DATA));
    }

    let (rx, tx) = make_pair(SysHandle::SELF, SysHandle::SELF).unwrap();
    let addr = rx.buf_addr;
    let reader = unsafe { StdioPipe::new_reader(rx) };
    let writer = unsafe { StdioPipe::new_writer(tx) };
    assert_eq!(reader.ctrl_c_register_handler(), Ok(0));
    u64_at(addr, 48).store(u64::MAX, Ordering::SeqCst);
    assert_eq!(writer.ctrl_c_raise(), Err(moto_rt::E_INVALID_DATA));

    let (rx, tx) = make_pair(SysHandle::SELF, SysHandle::SELF).unwrap();
    let start = usize::MAX - 3;
    counter(rx.buf_addr, 0).store(start, Ordering::SeqCst);
    counter(rx.buf_addr, 64).store(start, Ordering::SeqCst);
    let reader = unsafe { StdioPipe::new_reader(rx) };
    let writer = unsafe { StdioPipe::new_writer(tx) };
    assert_eq!(writer.write(b"wrapped!"), Ok(8));
    let mut got = [0u8; 8];
    assert_eq!(reader.read(&mut got), Ok(8));
    assert_eq!(&got, b"wrapped!");
    assert_eq!(writer.peer_bytes_read(), Ok(start.wrapping_add(8)));
}
