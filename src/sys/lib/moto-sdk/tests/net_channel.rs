#![cfg(target_os = "motor")]

use core::future::Future;
use core::net::SocketAddr;
use core::task::Poll;
use core::time::Duration;
use std::sync::Arc;

use moto_sdk::async_runtime::{LocalRuntime, sleep, yield_now};
use moto_sdk::io::net::tcp::{TcpListener, TcpStream};
use moto_sdk::io::net::{NetClient, ReserveError, Shutdown, connect};
use moto_sdk::ipc::io_channel::PAGE_SIZE;

async fn read_all_until_eof(stream: &TcpStream) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let mut bufs = [&mut chunk[..]];
        let n = stream.read_future(&mut bufs, false).await.unwrap();
        if n == 0 {
            return out;
        }
        out.extend_from_slice(&chunk[..n]);
    }
}

async fn write_all(stream: &TcpStream, mut data: &[u8]) {
    while !data.is_empty() {
        let bufs = [data];
        let n = stream.write_future(&bufs).await.unwrap();
        assert!(n > 0);
        data = &data[n..];
    }
}

async fn reserve_with_retry(client: &NetClient) -> moto_sdk::io::net::Reservation {
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        match client.try_reserve() {
            Ok(res) => return res,
            Err(ReserveError::AtCapacity) if std::time::Instant::now() < deadline => {
                sleep(Duration::from_millis(1)).await;
            }
            Err(err) => panic!("try_reserve failed unexpectedly: {err:?}"),
        }
    }
}

#[test]
fn four_slot_stream_write_shut_wr_close_and_slot_reuse() {
    LocalRuntime::new().block_on(async {
        let (client, driver) = connect().await.unwrap();
        let driver_task = LocalRuntime::spawn(driver.run());

        // Pin slot 0 with a loopback listener on this channel.
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let listener = TcpListener::bind_reserved(client.try_reserve().unwrap(), &addr, None, None)
            .await
            .unwrap();
        let bound_addr = *listener.socket_addr();

        // Fill all remaining 3 slots (slot 1: accept, slot 2: connect, slot 3: held).
        listener.post_accept(client.try_reserve().unwrap());
        let client_res = client.try_reserve().unwrap();
        let held_res = client.try_reserve().unwrap();
        assert_eq!(client.reservations(), client.capacity());
        assert_eq!(client.try_reserve().err(), Some(ReserveError::AtCapacity));

        let (stream_res, accept_res) = futures_join(
            TcpStream::connect_reserved(client_res, &bound_addr, None, None, None),
            listener.accept(),
        )
        .await;
        let writer = stream_res.unwrap();
        let (reader, _) = accept_res.unwrap();

        // Stage multi-page TX into the inline 16-page slot ring, stage a
        // SHUT_WR RPC onto the same slot, cancel the shutdown future, and
        // immediately drop the writer. Strict slot drain order
        // (tx_pages -> pending_shut_wr -> close -> slot release) must deliver
        // every byte + clean EOF and free the slot for reuse.
        let payload: Vec<u8> = (0..(3 * PAGE_SIZE + 123))
            .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
            .collect();
        let mut off = 0;
        while off < payload.len() {
            let bufs = [&payload[off..]];
            let n = writer.write_future(&bufs).await.unwrap();
            assert!(n > 0);
            off += n;
        }

        let mut shut = Box::pin(writer.shutdown_async(Shutdown::Write));
        core::future::poll_fn(|cx| {
            let _ = shut.as_mut().poll(cx);
            Poll::Ready(())
        })
        .await;
        drop(shut);
        drop(writer);

        let received = read_all_until_eof(&reader).await;
        assert_eq!(received, payload);

        // Wait for the writer's close to drain and free its subchannel slot,
        // then reuse that freed slot on the same NetClient for a fresh stream.
        drop(reader);
        drop(held_res);
        let reused_accept = reserve_with_retry(&client).await;
        let reused_connect = reserve_with_retry(&client).await;
        listener.post_accept(reused_accept);
        let (c2, a2) = futures_join(
            TcpStream::connect_reserved(reused_connect, &bound_addr, None, None, None),
            listener.accept(),
        )
        .await;
        let c2 = c2.unwrap();
        let (s2, _) = a2.unwrap();

        write_all(&c2, b"slot-reused").await;
        c2.shutdown_async(Shutdown::Write).await.unwrap();
        assert_eq!(read_all_until_eof(&s2).await, b"slot-reused");

        drop(c2);
        drop(s2);
        drop(listener);
        driver_task.await;
    });
}

#[test]
fn late_canceled_open_cleanup_and_slot_reuse() {
    // Both NetDrivers share one LocalRuntime (exercising multi-handle
    // LocalRuntime::set_wake_on_sleep).
    LocalRuntime::new().block_on(async {
        let (client, driver) = connect().await.unwrap();
        let driver_task = LocalRuntime::spawn(driver.run());

        let (peer_client, peer_driver) = connect().await.unwrap();
        let peer_driver_task = LocalRuntime::spawn(peer_driver.run());

        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let keepalive =
            TcpListener::bind_reserved(client.try_reserve().unwrap(), &addr, None, None)
                .await
                .unwrap();

        let peer_listener =
            TcpListener::bind_reserved(peer_client.try_reserve().unwrap(), &addr, None, None)
                .await
                .unwrap();
        let peer_addr = *peer_listener.socket_addr();

        let cancel_listener =
            TcpListener::bind_reserved(peer_client.try_reserve().unwrap(), &addr, None, None)
                .await
                .unwrap();
        let cancel_addr = *cancel_listener.socket_addr();

        // Repeatedly stage and cancel connects on `client` (more than 4 times
        // to force slot reuse while late replies trigger orphan close cleanup).
        for _ in 0..8 {
            let res = reserve_with_retry(&client).await;
            let mut fut = Box::pin(TcpStream::connect_reserved(
                res,
                &cancel_addr,
                None,
                None,
                None,
            ));
            let mut done = false;
            core::future::poll_fn(|cx| {
                done = fut.as_mut().poll(cx).is_ready();
                Poll::Ready(())
            })
            .await;
            drop(fut);
            if !done {
                yield_now().await;
            }
        }
        drop(cancel_listener);

        // Also donate an accept from `client` to a listener that is dropped
        // immediately so the late canceled Accept cleans up cleanly.
        let doomed_listener =
            TcpListener::bind_reserved(reserve_with_retry(&peer_client).await, &addr, None, None)
                .await
                .unwrap();
        doomed_listener.post_accept(reserve_with_retry(&client).await);
        yield_now().await;
        drop(doomed_listener);

        // Reuse `client` after all canceled opens for a normal live connection.
        peer_listener.post_accept(reserve_with_retry(&peer_client).await);
        let c_res = reserve_with_retry(&client).await;
        let (c_stream, p_accept) = futures_join(
            TcpStream::connect_reserved(c_res, &peer_addr, None, None, None),
            peer_listener.accept(),
        )
        .await;
        let c_stream: Arc<TcpStream> = c_stream.unwrap();
        let (p_stream, _) = p_accept.unwrap();

        write_all(&c_stream, b"after-cancels").await;
        c_stream.shutdown_async(Shutdown::Write).await.unwrap();
        assert_eq!(read_all_until_eof(&p_stream).await, b"after-cancels");

        drop(c_stream);
        drop(p_stream);
        drop(peer_listener);
        drop(keepalive);
        driver_task.await;
        peer_driver_task.await;
    });
}

#[test]
fn multiple_drivers_share_one_local_runtime() {
    // Drive 6 simultaneous stream pairs (12 streams + 1 listener = 13 slots
    // across 4 NetDrivers) on a single LocalRuntime to verify multi-handle
    // wake-on-sleep delivers every peer wake without stalling.
    LocalRuntime::new().block_on(async {
        let mut clients = Vec::new();
        let mut drivers = Vec::new();
        for _ in 0..4 {
            let (client, driver) = connect().await.unwrap();
            clients.push(client);
            drivers.push(LocalRuntime::spawn(driver.run()));
        }

        let reserve_any = |clients: &[NetClient]| {
            clients
                .iter()
                .find_map(|c| c.try_reserve().ok())
                .expect("pool of 4 channels has 16 slots")
        };

        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let listener = TcpListener::bind_reserved(reserve_any(&clients), &addr, None, None)
            .await
            .unwrap();
        let bound_addr = *listener.socket_addr();

        let mut pairs = Vec::new();
        for _ in 0..6 {
            listener.post_accept(reserve_any(&clients));
            let res = reserve_any(&clients);
            let (c, a) = futures_join(
                TcpStream::connect_reserved(res, &bound_addr, None, None, None),
                listener.accept(),
            )
            .await;
            pairs.push((c.unwrap(), a.unwrap().0));
        }

        // Exchange payloads across all 6 pairs concurrently on the single runtime.
        let mut tasks = Vec::new();
        for (i, (c, s)) in pairs.into_iter().enumerate() {
            let msg = vec![(i as u8).wrapping_add(1); PAGE_SIZE + 77 + i];
            tasks.push(LocalRuntime::spawn(async move {
                let ((), received) = futures_join(
                    async {
                        write_all(&c, &msg).await;
                        c.shutdown_async(Shutdown::Write).await.unwrap();
                    },
                    read_all_until_eof(&s),
                )
                .await;
                assert_eq!(received, msg);
            }));
        }
        for task in tasks {
            task.await;
        }

        drop(listener);
        for driver in drivers {
            driver.await;
        }
    });
}

#[test]
fn tcp_stream_ignores_id_zero_rx_ack_error_echo() {
    use moto_sdk::ipc::io_channel::Msg;
    use moto_sdk::sys_io::api_net::NetCmd;

    LocalRuntime::new().block_on(async {
        let (client, driver) = connect().await.unwrap();
        let driver_task = LocalRuntime::spawn(driver.run());

        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let listener = TcpListener::bind_reserved(client.try_reserve().unwrap(), &addr, None, None)
            .await
            .unwrap();
        let bound_addr = *listener.socket_addr();
        listener.post_accept(client.try_reserve().unwrap());

        let (writer, accepted) = futures_join(
            TcpStream::connect_reserved(
                client.try_reserve().unwrap(),
                &bound_addr,
                None,
                None,
                None,
            ),
            listener.accept(),
        )
        .await;
        let writer = writer.unwrap();
        let (reader, _) = accepted.unwrap();

        // Empty read/peek on an idle stream returns Ok(0) immediately without
        // blocking or returning E_NOT_READY.
        assert_eq!(reader.try_read(&mut [], false), Ok(0));
        assert_eq!(reader.try_read(&mut [&mut []], false), Ok(0));
        assert_eq!(reader.try_read(&mut [&mut []], true), Ok(0));
        assert_eq!(reader.read_future(&mut [&mut []], false).await, Ok(0));
        assert_eq!(
            reader.try_read(&mut [&mut [0u8; 1]], false),
            Err(moto_rt::E_NOT_READY)
        );

        let mut rx_ack_err = Msg::new();
        rx_ack_err.command = NetCmd::TcpStreamRxAck as u16;
        rx_ack_err.handle = reader.handle();
        rx_ack_err.status = moto_rt::E_NOT_FOUND;

        // Must be ignored both when recv_queue is empty and when RX bytes are queued.
        reader.process_incoming_msg(rx_ack_err);
        write_all(&writer, b"hello").await;
        reader.readable().await;
        assert!(reader.has_rx_bytes());
        reader.process_incoming_msg(rx_ack_err);

        writer.shutdown_async(Shutdown::Write).await.unwrap();
        assert_eq!(read_all_until_eof(&reader).await, b"hello");

        drop(writer);
        drop(reader);
        drop(listener);
        driver_task.await;
    });
}

#[test]
fn tcp_stream_established_reset_records_and_signals_error_once() {
    use moto_sdk::io::net::readiness::{NetEventListener, Readiness};
    use moto_sdk::ipc::io_channel::Msg;
    use moto_sdk::sys_io::api_net::{NetCmd, TCP_STATE_CHANGE_CAUSE_RESET, TcpState};
    use std::sync::Mutex;

    #[derive(Default)]
    struct EdgeRecorder(Mutex<Vec<Readiness>>);

    impl EdgeRecorder {
        fn take(&self) -> Vec<Readiness> {
            core::mem::take(&mut *self.0.lock().unwrap())
        }
    }

    impl NetEventListener for EdgeRecorder {
        fn on_readiness(&self, edges: Readiness) {
            self.0.lock().unwrap().push(edges);
        }
    }

    fn state_msg(handle: u64, state: TcpState, reset: bool) -> Msg {
        let mut msg = Msg::new();
        msg.command = NetCmd::EvtTcpStreamStateChanged as u16;
        msg.handle = handle;
        msg.status = moto_rt::E_OK;
        msg.payload.args_32_mut()[0] = state.into();
        if reset {
            msg.payload.args_32_mut()[1] = TCP_STATE_CHANGE_CAUSE_RESET;
        }
        msg
    }

    LocalRuntime::new().block_on(async {
        let (client, driver) = connect().await.unwrap();
        let driver_task = LocalRuntime::spawn(driver.run());

        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let listener = TcpListener::bind_reserved(client.try_reserve().unwrap(), &addr, None, None)
            .await
            .unwrap();
        let bound_addr = *listener.socket_addr();

        let connect_pair = || async {
            listener.post_accept(reserve_with_retry(&client).await);
            let res = reserve_with_retry(&client).await;
            let (writer, accepted) = futures_join(
                TcpStream::connect_reserved(res, &bound_addr, None, None, None),
                listener.accept_observed(&|| Arc::new(EdgeRecorder::default())),
            )
            .await;
            let (reader, edges, _) = accepted.unwrap();
            (writer.unwrap(), reader, edges)
        };

        // 1. Empty RX: first reset records SO_ERROR and signals ERROR once;
        // twin state notification must not restore consumed SO_ERROR or re-fire ERROR.
        let (writer, reader, edges) = connect_pair().await;
        edges.take();
        reader.process_incoming_msg(state_msg(reader.handle(), TcpState::ReadOnly, true));
        assert_eq!(
            edges.take(),
            vec![Readiness::WRITABLE | Readiness::WRITE_CLOSED | Readiness::ERROR]
        );
        assert!(reader.peer_reset());
        assert_eq!(reader.pending_error(), moto_rt::E_CONNECTION_RESET);
        assert_eq!(reader.try_write(&[b"x"]), Err(moto_rt::E_CONNECTION_RESET));
        assert_eq!(reader.take_error(), moto_rt::E_CONNECTION_RESET);
        assert_eq!(reader.pending_error(), moto_rt::E_OK);
        assert_eq!(reader.take_error(), moto_rt::E_OK);

        reader.process_incoming_msg(state_msg(reader.handle(), TcpState::WriteOnly, true));
        assert_eq!(
            edges.take(),
            vec![Readiness::READABLE | Readiness::READ_CLOSED]
        );
        assert_eq!(reader.pending_error(), moto_rt::E_OK);
        let mut buf = [0u8; 8];
        assert_eq!(
            reader.try_read(&mut [&mut buf], false),
            Err(moto_rt::E_CONNECTION_RESET)
        );
        drop((writer, reader));

        // 2. Behind buffered RX: WriteOnly+RESET immediately closes writes,
        // records SO_ERROR, and fires WRITABLE|WRITE_CLOSED|ERROR while
        // preserving buffered reads; twin ReadOnly+RESET and draining the
        // queued WriteOnly+RESET must not restore consumed SO_ERROR.
        let (writer, reader, edges) = connect_pair().await;
        write_all(&writer, b"hello").await;
        reader.readable().await;
        assert!(reader.has_rx_bytes());
        edges.take();

        reader.process_incoming_msg(state_msg(reader.handle(), TcpState::WriteOnly, true));
        assert_eq!(
            edges.take(),
            vec![Readiness::WRITABLE | Readiness::WRITE_CLOSED | Readiness::ERROR]
        );
        assert_eq!(reader.tcp_state(), TcpState::ReadOnly);
        assert_eq!(reader.try_write(&[b"x"]), Err(moto_rt::E_CONNECTION_RESET));
        assert_eq!(reader.pending_error(), moto_rt::E_CONNECTION_RESET);
        assert_eq!(reader.take_error(), moto_rt::E_CONNECTION_RESET);
        assert_eq!(reader.take_error(), moto_rt::E_OK);

        reader.process_incoming_msg(state_msg(reader.handle(), TcpState::ReadOnly, true));
        assert!(edges.take().is_empty());
        assert_eq!(reader.pending_error(), moto_rt::E_OK);

        assert_eq!(reader.try_read(&mut [&mut buf], false), Ok(5));
        assert_eq!(&buf[..5], b"hello");
        assert_eq!(
            reader.try_read(&mut [&mut buf], false),
            Err(moto_rt::E_CONNECTION_RESET)
        );
        assert_eq!(
            edges.take(),
            vec![Readiness::READABLE | Readiness::READ_CLOSED]
        );
        assert_eq!(reader.pending_error(), moto_rt::E_OK);
        assert_eq!(reader.take_error(), moto_rt::E_OK);
        drop((writer, reader));

        // 3. Closed+RESET behind buffered RX and SHUT_RD (both after and before
        // reset) preserve clean EOF on read() while reporting SO_ERROR once.
        let (writer, reader, edges) = connect_pair().await;
        write_all(&writer, b"data").await;
        reader.readable().await;
        edges.take();

        reader.process_incoming_msg(state_msg(reader.handle(), TcpState::Closed, true));
        assert_eq!(
            edges.take(),
            vec![Readiness::WRITABLE | Readiness::WRITE_CLOSED | Readiness::ERROR]
        );
        assert_eq!(reader.tcp_state(), TcpState::ReadOnly);
        assert_eq!(reader.take_error(), moto_rt::E_CONNECTION_RESET);
        reader.shutdown_async(Shutdown::Read).await.unwrap();
        assert_eq!(reader.try_read(&mut [&mut buf], false), Ok(0));
        assert_eq!(reader.try_write(&[b"x"]), Err(moto_rt::E_CONNECTION_RESET));
        assert_eq!(reader.pending_error(), moto_rt::E_OK);
        drop((writer, reader));

        let (writer, reader, edges) = connect_pair().await;
        reader.shutdown_async(Shutdown::Read).await.unwrap();
        edges.take();
        reader.process_incoming_msg(state_msg(reader.handle(), TcpState::ReadOnly, true));
        assert_eq!(
            edges.take(),
            vec![Readiness::WRITABLE | Readiness::WRITE_CLOSED | Readiness::ERROR]
        );
        reader.process_incoming_msg(state_msg(reader.handle(), TcpState::WriteOnly, true));
        assert!(edges.take().is_empty());
        assert_eq!(reader.take_error(), moto_rt::E_CONNECTION_RESET);
        assert_eq!(reader.take_error(), moto_rt::E_OK);
        assert_eq!(reader.try_read(&mut [&mut buf], false), Ok(0));
        assert_eq!(reader.try_write(&[b"x"]), Err(moto_rt::E_CONNECTION_RESET));
        drop((writer, reader));

        // 4. Late Closed+RESET after both halves already closed cleanly
        // (CloseWait + SHUT_WR or SHUT_BOTH) still latches SO_ERROR and ERROR once.
        let (writer, reader, edges) = connect_pair().await;
        reader.process_incoming_msg(state_msg(reader.handle(), TcpState::WriteOnly, false));
        reader.shutdown_async(Shutdown::Write).await.unwrap();
        reader.process_incoming_msg(state_msg(reader.handle(), TcpState::ReadOnly, false));
        assert_eq!(reader.tcp_state(), TcpState::Closed);
        assert_eq!(reader.pending_error(), moto_rt::E_OK);
        edges.take();

        reader.process_incoming_msg(state_msg(reader.handle(), TcpState::Closed, true));
        assert_eq!(edges.take(), vec![Readiness::ERROR]);
        assert!(reader.peer_reset());
        assert_eq!(reader.take_error(), moto_rt::E_CONNECTION_RESET);
        assert_eq!(reader.take_error(), moto_rt::E_OK);
        drop((writer, reader));

        let (writer, reader, edges) = connect_pair().await;
        reader.shutdown_async(Shutdown::Both).await.unwrap();
        reader.process_incoming_msg(state_msg(reader.handle(), TcpState::ReadOnly, false));
        reader.process_incoming_msg(state_msg(reader.handle(), TcpState::WriteOnly, false));
        assert_eq!(reader.pending_error(), moto_rt::E_OK);
        edges.take();

        reader.process_incoming_msg(state_msg(reader.handle(), TcpState::Closed, true));
        assert_eq!(edges.take(), vec![Readiness::ERROR]);
        assert_eq!(reader.take_error(), moto_rt::E_CONNECTION_RESET);
        assert_eq!(reader.take_error(), moto_rt::E_OK);
        assert_eq!(reader.try_read(&mut [&mut buf], false), Ok(0));
        assert_eq!(reader.try_write(&[b"x"]), Err(moto_rt::E_CONNECTION_RESET));
        drop((writer, reader));

        drop(listener);
        driver_task.await;
    });
}

/// Bind an initial explicit loopback port below `EPHEMERAL_PORT_MIN` (49152) so
/// concurrent `#[test]` threads calling `bind("127.0.0.1:0")` or `connect`
/// cannot be handed `bound_addr` between `close_async()` and immediate rebind.
async fn bind_initial_rebind_target(
    client: &NetClient,
    ports: core::ops::Range<u16>,
) -> Arc<TcpListener> {
    for port in ports {
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        match TcpListener::bind_reserved(client.try_reserve().unwrap(), &addr, None, None).await {
            Ok(listener) => return listener,
            Err(moto_rt::E_ALREADY_IN_USE) => continue,
            Err(err) => panic!("bind_reserved({addr}) failed unexpectedly: {err}"),
        }
    }
    panic!("no free explicit loopback port in test range");
}

#[test]
fn tcp_listener_and_stream_close_are_idempotent_while_arc_held() {
    LocalRuntime::new().block_on(async {
        let (client1, driver1) = connect().await.unwrap();
        let driver1_task = LocalRuntime::spawn(driver1.run());
        let (client2, driver2) = connect().await.unwrap();
        let driver2_task = LocalRuntime::spawn(driver2.run());

        // Keep client1 open across close_async so we also test slot reuse on it.
        let keep_c1 = client1.try_reserve().unwrap();

        let listener = bind_initial_rebind_target(&client1, 41200..41264).await;
        let bound_addr = *listener.socket_addr();

        // Hold an extra Arc clone across close_async(); synchronous port release
        // must free `bound_addr` for an immediate cross-channel rebind on client2.
        let keep_listener = listener.clone();
        listener.close_async().await;
        assert!(listener.is_closed());
        assert_eq!(listener.try_accept().err(), Some(moto_rt::E_NOT_CONNECTED));
        assert_eq!(listener.ttl_async().await, Err(moto_rt::E_NOT_CONNECTED));

        let rebound =
            TcpListener::bind_reserved(client2.try_reserve().unwrap(), &bound_addr, None, None)
                .await
                .unwrap();
        assert_eq!(*rebound.socket_addr(), bound_addr);

        // Repeated close / close_async / Drop must be idempotent.
        listener.close();
        listener.close_async().await;
        drop(keep_listener);
        drop(listener);

        // Connect a stream pair, hold an extra Arc clone of the client stream,
        // and verify close() delivers FIN to peer while the Arc is still alive.
        rebound.post_accept(client2.try_reserve().unwrap());
        let (stream, accepted) = futures_join(
            TcpStream::connect_reserved(
                reserve_with_retry(&client1).await,
                &bound_addr,
                None,
                None,
                None,
            ),
            rebound.accept(),
        )
        .await;
        let stream = stream.unwrap();
        let (peer, _) = accepted.unwrap();
        let keep_stream = stream.clone();

        write_all(&stream, b"before-close").await;
        stream.close();
        let mut buf = [0u8; 8];
        assert_eq!(
            stream.try_read(&mut [&mut buf], false),
            Err(moto_rt::E_NOT_CONNECTED)
        );
        assert_eq!(stream.try_write(&[b"x"]), Err(moto_rt::E_NOT_CONNECTED));
        assert_eq!(read_all_until_eof(&peer).await, b"before-close");
        peer.set_linger_async(Some(Duration::ZERO)).await.unwrap();

        // Repeated close() and final Drop must be idempotent.
        stream.close();
        drop(keep_stream);
        drop(stream);
        drop(peer);

        // Verify unread prefetched RX emits RST on close() while Arc is held.
        rebound.post_accept(reserve_with_retry(&client2).await);
        let (unread, accepted2) = futures_join(
            TcpStream::connect_reserved(
                reserve_with_retry(&client1).await,
                &bound_addr,
                None,
                None,
                None,
            ),
            rebound.accept(),
        )
        .await;
        let unread = unread.unwrap();
        let (peer2, _) = accepted2.unwrap();
        let keep_unread = unread.clone();
        write_all(&peer2, b"unread-bytes").await;
        unread.readable().await;
        assert!(unread.has_rx_bytes());
        unread.close();
        let mut pbuf = [0u8; 8];
        assert_eq!(
            peer2.read_future(&mut [&mut pbuf], false).await,
            Err(moto_rt::E_CONNECTION_RESET)
        );
        drop(keep_unread);
        drop(unread);
        drop(peer2);

        rebound.close_async().await;
        drop(rebound);
        drop(keep_c1);
        driver1_task.await;
        driver2_task.await;
    });
}

#[test]
fn tcp_listener_cancelled_close_async_keeps_slot_until_reply() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context, Wake, Waker};

    #[derive(Default)]
    struct Notified(AtomicBool);

    impl Wake for Notified {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }

    LocalRuntime::new().block_on(async {
        let (client1, driver1) = connect().await.unwrap();
        let driver1_task = LocalRuntime::spawn(driver1.run());
        let (client2, driver2) = connect().await.unwrap();
        let driver2_task = LocalRuntime::spawn(driver2.run());
        let keep_c2 = client2.try_reserve().unwrap();

        // Cancel the caller that started the close before the driver can run.
        let init_keep = client1.try_reserve().unwrap();
        let listener = bind_initial_rebind_target(&client1, 41300..41364).await;
        drop(init_keep);
        let bound_addr = *listener.socket_addr();
        assert_eq!(client1.reservations(), 1);

        let cancelled = Arc::new(Notified::default());
        {
            let mut close = core::pin::pin!(listener.close_async());
            let waker = Waker::from(cancelled.clone());
            assert!(
                close
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
        }
        assert!(listener.is_closed());
        assert_eq!(client1.reservations(), 1);

        // Rebind on another channel immediately after the second await, before
        // joining the first driver or dropping the listener.
        within_timeout(
            Duration::from_secs(2),
            listener.close_async(),
            "second close",
        )
        .await;
        assert!(!cancelled.0.load(Ordering::Acquire));
        assert_eq!(client1.reservations(), 0);
        let rebound =
            TcpListener::bind_reserved(client2.try_reserve().unwrap(), &bound_addr, None, None)
                .await
                .unwrap();
        drop(listener);
        driver1_task.await;
        assert_eq!(client2.reservations(), 2);

        // A nonblocking close can also be joined by two independent waiters.
        rebound.close();
        {
            let notified = Arc::new(Notified::default());
            let waker = Waker::from(notified.clone());
            let mut other = core::pin::pin!(rebound.close_async());
            assert!(
                other
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            assert_eq!(client2.reservations(), 2);
            within_timeout(
                Duration::from_secs(2),
                rebound.close_async(),
                "concurrent close",
            )
            .await;
            assert!(notified.0.load(Ordering::Acquire));
            assert!(
                other
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_ready()
            );
        }
        assert_eq!(client2.reservations(), 1);
        drop(rebound);

        let rebound2 =
            TcpListener::bind_reserved(client2.try_reserve().unwrap(), &bound_addr, None, None)
                .await
                .unwrap();
        // Acknowledgement must work even after extracting the listener.
        let rebound2 = Arc::try_unwrap(rebound2).ok().unwrap();
        within_timeout(
            Duration::from_secs(2),
            rebound2.close_async(),
            "unwrapped listener close",
        )
        .await;
        assert_eq!(client2.reservations(), 1);
        drop(rebound2);
        drop(keep_c2);
        driver2_task.await;
    });
}

#[test]
fn closing_during_connect_on_last_slot_closes_late_connection() {
    LocalRuntime::new().block_on(async {
        let (peer_client, peer_driver) = connect().await.unwrap();
        let peer_driver_task = LocalRuntime::spawn(peer_driver.run());

        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let peer_listener =
            TcpListener::bind_reserved(peer_client.try_reserve().unwrap(), &addr, None, None)
                .await
                .unwrap();
        let peer_addr = *peer_listener.socket_addr();

        // 1. A nonblocking connect closed on the sole slot. Normal exit sends
        // an orphan close. Explicit shutdown can exit RX before TX runs.
        for forced in [false, true] {
            peer_listener.post_accept(peer_client.try_reserve().unwrap());
            let (client, driver) = connect().await.unwrap();

            let stream = TcpStream::connect_nonblocking_reserved(
                client.try_reserve().unwrap(),
                &peer_addr,
                None,
                None,
            )
            .unwrap();
            stream.close();
            assert_eq!(client.reservations(), 0);
            assert_eq!(client.try_reserve().err(), Some(ReserveError::ShuttingDown));
            if forced {
                client.request_shutdown();
            }

            within_timeout(
                Duration::from_secs(5),
                async {
                    // Start RX and TX, then let the peer accept before the
                    // driver can finish and disconnect the channel.
                    let mut run = core::pin::pin!(driver.run());
                    core::future::poll_fn(|cx| {
                        assert!(run.as_mut().poll(cx).is_pending());
                        Poll::Ready(())
                    })
                    .await;
                    let (peer_stream, _) = peer_listener.accept().await.unwrap();
                    run.await;
                    assert_peer_eof_or_reset(&peer_stream).await;
                },
                "nonblocking connect close on sole slot",
            )
            .await;

            // Keep `stream` alive across both driver exit and peer EOF so
            // closing cannot rely on `Arc<NetChannel>` drop.
            drop(stream);
        }

        // 2. Cancelled async `connect_reserved` on the sole remaining slot
        // while a previously closed socket `Arc` still retains `Arc<NetChannel>`.
        {
            let (client, driver) = connect().await.unwrap();
            let driver_task = LocalRuntime::spawn(driver.run());

            let sole_slot = client.try_reserve().unwrap();
            peer_listener.post_accept(reserve_with_retry(&peer_client).await);
            let (retained_res, peer1_res) = futures_join(
                TcpStream::connect_reserved(
                    client.try_reserve().unwrap(),
                    &peer_addr,
                    None,
                    None,
                    None,
                ),
                peer_listener.accept(),
            )
            .await;
            let retained = retained_res.unwrap();
            let (peer1, _) = peer1_res.unwrap();
            retained.close();
            assert_eq!(read_all_until_eof(&peer1).await, b"");
            drop(peer1);
            assert_eq!(client.reservations(), 1);

            peer_listener.post_accept(reserve_with_retry(&peer_client).await);
            {
                let mut fut = Box::pin(TcpStream::connect_reserved(
                    sole_slot, &peer_addr, None, None, None,
                ));
                let mut polled_pending = false;
                core::future::poll_fn(|cx| {
                    polled_pending = fut.as_mut().poll(cx).is_pending();
                    Poll::Ready(())
                })
                .await;
                assert!(polled_pending);
            }
            assert_eq!(client.reservations(), 0);
            assert_eq!(client.try_reserve().err(), Some(ReserveError::ShuttingDown));

            let ((), peer2) = within_timeout(
                Duration::from_secs(5),
                futures_join(driver_task, async {
                    let (peer2, _) = peer_listener.accept().await.unwrap();
                    assert_peer_eof_or_reset(&peer2).await;
                    peer2
                }),
                "cancelled connect_reserved on sole slot",
            )
            .await;

            drop(retained);
            drop(peer2);
        }

        // 3. Failed connect reply after `stream.close()` on the sole slot must
        // release the open claim and exit the driver while `stream` is held.
        let closed_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        {
            let (client, driver) = connect().await.unwrap();
            let driver_task = LocalRuntime::spawn(driver.run());

            let stream = TcpStream::connect_nonblocking_reserved(
                client.try_reserve().unwrap(),
                &closed_addr,
                None,
                None,
            )
            .unwrap();
            stream.close();
            assert_eq!(client.reservations(), 0);
            assert_eq!(client.try_reserve().err(), Some(ReserveError::ShuttingDown));

            within_timeout(
                Duration::from_secs(5),
                driver_task,
                "failed connect close on sole slot",
            )
            .await;
            drop(stream);
        }

        // 4. Forced shutdown prevents acquiring new open claims on an already
        // exiting channel.
        {
            let (client, driver) = connect().await.unwrap();
            let res = client.try_reserve().unwrap();
            client.request_shutdown();
            assert_eq!(
                TcpStream::connect_nonblocking_reserved(res, &closed_addr, None, None).err(),
                Some(moto_rt::E_NOT_CONNECTED)
            );
            within_timeout(Duration::from_secs(5), driver.run(), "forced shutdown exit").await;
        }

        drop(peer_listener);
        peer_driver_task.await;
    });
}

async fn assert_peer_eof_or_reset(peer: &TcpStream) {
    let mut buf = [0u8; 16];
    let mut bufs = [&mut buf[..]];
    match peer.read_future(&mut bufs, false).await {
        Ok(0) | Err(moto_rt::E_CONNECTION_RESET) => {}
        other => panic!("expected peer EOF or reset after late connect close, got {other:?}"),
    }
}

async fn within_timeout<F: Future>(dur: Duration, fut: F, context: &str) -> F::Output {
    let mut fut = core::pin::pin!(fut);
    let mut timer = core::pin::pin!(sleep(dur));
    core::future::poll_fn(|cx| {
        if let Poll::Ready(out) = fut.as_mut().poll(cx) {
            Poll::Ready(out)
        } else if timer.as_mut().poll(cx).is_ready() {
            panic!("timed out waiting for {context}");
        } else {
            Poll::Pending
        }
    })
    .await
}

async fn futures_join<F1: Future, F2: Future>(f1: F1, f2: F2) -> (F1::Output, F2::Output) {
    let mut f1 = core::pin::pin!(f1);
    let mut f2 = core::pin::pin!(f2);
    let mut r1 = None;
    let mut r2 = None;
    core::future::poll_fn(|cx| {
        if r1.is_none()
            && let Poll::Ready(v) = f1.as_mut().poll(cx)
        {
            r1 = Some(v);
        }
        if r2.is_none()
            && let Poll::Ready(v) = f2.as_mut().poll(cx)
        {
            r2 = Some(v);
        }
        if r1.is_some() && r2.is_some() {
            Poll::Ready((r1.take().unwrap(), r2.take().unwrap()))
        } else {
            Poll::Pending
        }
    })
    .await
}
