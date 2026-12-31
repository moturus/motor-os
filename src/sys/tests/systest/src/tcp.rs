#![allow(unused)]
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::{Arc, atomic::*};
use std::task::{Context, Poll};
use std::time::Duration;

use moto_sdk::io::net::tcp::{
    Shutdown as NativeShutdown, TcpListener as NativeTcpListener, TcpStream as NativeTcpStream,
};

/// sys-io's default TCP ring size for this guest: 128 KiB from 256 MiB of
/// RAM, 64 KiB from 128 MiB, 32 KiB below.
fn default_tcp_ring() -> usize {
    match crate::guest_ram_mib() {
        ram if ram >= 256 => 128 * 1024,
        ram if ram >= 128 => 64 * 1024,
        _ => 32 * 1024,
    }
}

/// sys-io's per-listener limit on established connections waiting to be
/// accepted: 32, a quarter of that below 256 MiB of RAM.
fn completed_backlog_cap() -> usize {
    if crate::guest_ram_mib() >= 256 { 32 } else { 8 }
}

pub(crate) fn read_sys_io_metric(name: &str) -> u64 {
    read_sys_io_metric_opt(name)
        .unwrap_or_else(|| panic!("sys-io metric {name:?} is not described"))
}

/// Reads a system-wide sys-io metric by name; `None` if sys-io does not
/// describe it.
pub(crate) fn read_sys_io_metric_opt(name: &str) -> Option<u64> {
    // Discovery is best effort and can omit live providers under contention.
    // Registry discovery itself is covered by stats::test_stats_provider.
    let provider = moto_sdk::stats::ProviderInfo {
        id: moto_sys::stats::PID_SYS_IO,
        name: "sys-io".into(),
        url: "sys-io-stats".into(),
    };
    // Both describe() and read() open a connection to sys-io's stats server,
    // which fails with NotReady while other clients hold its small listener
    // pool. read() also polls sys-io's net runtime for a live snapshot; under
    // load that round-trip can come back empty and surface as NotFound for a
    // metric that always exists (same race as fs.rs::read_sys_io_fs_metrics).
    // Keep both within one snapshot deadline.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let busy = |err: moto_rt::ErrorCode| {
        assert!(
            matches!(err, moto_rt::E_NOT_FOUND | moto_rt::E_NOT_READY)
                && std::time::Instant::now() < deadline,
            "read sys-io metric {name:?}: {err}"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    let metric = loop {
        match moto_sdk::stats::Collector::describe(&provider) {
            Ok(metrics) => break metrics.into_iter().find(|metric| metric.name == name)?,
            Err(err) => busy(err),
        }
    };
    loop {
        match moto_sdk::stats::Collector::read(&provider, metric.id, moto_sdk::stats::SCOPE_GLOBAL)
        {
            Ok(value) => return Some(value),
            Err(err) => busy(err),
        }
    }
}

fn read_tcp_socket_stats() -> Vec<moto_sdk::sys_io::stats::TcpSocketStatsV1> {
    let mut service = moto_sdk::sys_io::stats::IoStatsService::connect().unwrap();
    let mut result = Vec::new();
    let mut start_id = 0;
    loop {
        let page = service.get_tcp_socket_stats(start_id).unwrap();
        let Some(last) = page.last() else {
            return result;
        };
        let next_id = last.id + 1;
        let done = page.len() < moto_sdk::sys_io::stats::MAX_TCP_SOCKET_STATS;
        result.extend_from_slice(page);
        if done {
            return result;
        }
        start_id = next_id;
    }
}

pub(crate) fn wait_for_sys_io_metric(name: &str, predicate: impl Fn(u64) -> bool) -> u64 {
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        let value = read_sys_io_metric(name);
        if predicate(value) {
            return value;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for {name}; last value was {value}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

pub(crate) fn recv_raw_net_response(
    connection: &moto_sdk::ipc::io_channel::ClientConnection,
) -> moto_sdk::ipc::io_channel::Msg {
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        match connection.recv() {
            Ok(msg) => return msg,
            Err(moto_rt::Error::NotReady) => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "timed out waiting for raw sys-io response"
                );
                std::thread::yield_now();
            }
            Err(err) => panic!("raw sys-io receive failed: {err:?}"),
        }
    }
}

/// Whether a socket has left ESTABLISHED for one of the closing states, i.e.
/// whether something on this side has closed it.
///
/// This is what "sys-io reclaimed the abandoned socket" looks like while its
/// peer is still held open: the close is a FIN, so the socket sits in FIN-WAIT
/// until the peer answers it, and only then is it dropped. Testing for the
/// socket's *disappearance* instead would be testing that the close was a
/// reset, which it is only for SO_LINGER(0).
fn is_closing(state: moto_sdk::sys_io::stats::TcpProtocolState) -> bool {
    use moto_sdk::sys_io::stats::TcpProtocolState;

    match state {
        TcpProtocolState::FinWait1
        | TcpProtocolState::FinWait2
        | TcpProtocolState::Closing
        | TcpProtocolState::LastAck
        | TcpProtocolState::TimeWait
        | TcpProtocolState::Closed => true,
        TcpProtocolState::Listen
        | TcpProtocolState::SynSent
        | TcpProtocolState::SynReceived
        | TcpProtocolState::Established
        | TcpProtocolState::CloseWait => false,
    }
}

fn wait_for_tcp_socket_state(
    local_addr: SocketAddr,
    remote_addr: Option<SocketAddr>,
    tcp_state: moto_sdk::sys_io::api_net::TcpState,
    protocol_state: moto_sdk::sys_io::stats::TcpProtocolState,
) {
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        let sockets = read_tcp_socket_stats();
        let matching: Vec<_> = sockets
            .iter()
            .filter(|socket| {
                socket.local_addr() == Some(local_addr) && socket.remote_addr() == remote_addr
            })
            .collect();
        if matching
            .iter()
            .any(|socket| socket.tcp_state == tcp_state && socket.protocol_state == protocol_state)
        {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for {tcp_state:?}/{protocol_state:?}; matching sockets: {matching:?}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn cancelled_connects_reclaimed(pairs: &[(SocketAddr, SocketAddr)]) -> bool {
    use moto_sdk::sys_io::stats::TcpProtocolState;

    let sockets = read_tcp_socket_stats();
    pairs.iter().all(|(listener_addr, client_addr)| {
        let server_in_close_wait = sockets.iter().any(|socket| {
            socket.local_addr() == Some(*listener_addr)
                && socket.remote_addr() == Some(*client_addr)
                && socket.protocol_state == TcpProtocolState::CloseWait
        });
        // The server half is held open by the caller, so the abandoned
        // connect is reclaimed only after it lets go; until then closing
        // is what it can reach.
        let abandoned_connect_is_live = sockets.iter().any(|socket| {
            socket.local_addr() == Some(*client_addr)
                && socket.remote_addr() == Some(*listener_addr)
                && !is_closing(socket.protocol_state)
        });
        server_in_close_wait && !abandoned_connect_is_live
    })
}

/// A dropped native connect future must not strand the socket that sys-io
/// creates when the already-posted connect RPC later completes. The held
/// NetClient keeps the channel open after each future releases its own
/// reservation, reproducing the leak's required condition.
fn test_cancelled_native_connect_closes_socket() {
    use std::future::Future;

    const CONNECTIONS: usize = 4;

    let total_before = read_sys_io_metric("net.total_tcp_sockets");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listener_addr = listener.local_addr().unwrap();

    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let (client, driver_task) = crate::net_harness::host_channel().await;
        // Releasing a client's last reservation shuts the channel down; the
        // keeper holds it open across the reserve/drop cycles below (the
        // role the pool version gave a keeper listener).
        let keeper = client.try_reserve().unwrap();

        for _ in 0..CONNECTIONS {
            let mut connect = Box::pin(NativeTcpStream::connect_reserved(
                client.try_reserve().unwrap(),
                &listener_addr,
                None,
                None,
                None,
            ));
            let waker = futures::task::noop_waker();
            let mut context = Context::from_waker(&waker);
            assert!(matches!(connect.as_mut().poll(&mut context), Poll::Pending));
            drop(connect);
        }

        // The queued connect requests only reach sys-io when the driver runs;
        // waiting on the monotonic total drives it and proves the sockets
        // were created (so the reclaim below means something).
        crate::net_harness::wait_until("cancelled connects to reach sys-io", || {
            read_sys_io_metric("net.total_tcp_sockets") >= total_before + (CONNECTIONS as u64) * 2
        })
        .await;

        let mut servers = Vec::with_capacity(CONNECTIONS);
        let mut pairs = Vec::with_capacity(CONNECTIONS);
        for _ in 0..CONNECTIONS {
            let (server, client_addr) = listener.accept().unwrap();
            pairs.push((listener_addr, client_addr));
            servers.push(server);
        }

        crate::net_harness::wait_until("cancelled connect reclaim", || {
            cancelled_connects_reclaimed(&pairs)
        })
        .await;

        // Releasing the server halves answers the abandoned sockets' FINs with
        // passive FINs: each server closes outright and each abandoned client
        // socket completes into compact TIME-WAIT (releasing its MotoSocket).
        drop(servers);
        for (_, client_addr) in &pairs {
            crate::net_harness::wait_until("cancelled connect time-wait", || {
                in_time_wait(*client_addr)
            })
            .await;
        }

        drop(listener);
        crate::net_harness::wait_until("cancelled connect listener release", || {
            sockets_on_addr_released(listener_addr)
        })
        .await;
        drop(keeper);
        crate::net_harness::drain_host_channel(client, driver_task).await;
    });
    println!("test_cancelled_native_connect_closes_socket() PASS");
}

fn test_native_async_shutdown() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let expected = vec![0x5a_u8; 256 * 1024];
    let peer = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).unwrap();
        received
    });

    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let (client, driver_task) = crate::net_harness::host_channel().await;
        let stream = NativeTcpStream::connect_reserved(
            client.try_reserve().unwrap(),
            &listener_addr,
            None,
            None,
            None,
        )
        .await
        .unwrap();

        let mut written = 0;
        while written < expected.len() {
            let bufs = [&expected[written..]];
            let n = stream.write_future(&bufs).await.unwrap();
            assert!(n > 0);
            written += n;
        }
        stream.shutdown_async(NativeShutdown::Write).await.unwrap();
        assert_eq!(
            stream.try_write(&[b"after shutdown"]),
            Err(moto_rt::E_NOT_CONNECTED)
        );

        drop(stream);
        crate::net_harness::drain_host_channel(client, driver_task).await;
    });
    assert_eq!(peer.join().unwrap(), expected);
    println!("test_native_async_shutdown() PASS");
}

fn test_native_shutdown_write_wakes_blocked_write() {
    use std::future::Future;

    struct WakeFlag(AtomicBool);
    impl std::task::Wake for WakeFlag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let (start_read_tx, start_read_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let peer = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        start_read_rx.recv().unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).unwrap();
        let _ = done_rx.recv();
        received
    });

    let mut expected = Vec::new();
    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let (client, driver_task) = crate::net_harness::host_channel().await;
        let stream = NativeTcpStream::connect_reserved(
            client.try_reserve().unwrap(),
            &listener_addr,
            None,
            None,
            None,
        )
        .await
        .unwrap();

        // Fill the send path against a non-reading peer until try_write blocks.
        let chunk = [0x6b_u8; 4096];
        loop {
            match stream.try_write(&[&chunk]) {
                Ok(n) => {
                    assert!(n > 0);
                    expected.extend_from_slice(&chunk[..n]);
                }
                Err(moto_rt::E_NOT_READY) => break,
                Err(err) => panic!("unexpected try_write error: {err}"),
            }
        }
        assert!(!expected.is_empty());

        let write_wake = Arc::new(WakeFlag(AtomicBool::new(false)));
        let write_waker = std::task::Waker::from(write_wake.clone());
        let mut write_cx = Context::from_waker(&write_waker);
        let bufs: [&[u8]; 1] = [b"blocked"];
        let mut write_fut = Box::pin(stream.write_future(&bufs));
        assert!(matches!(
            write_fut.as_mut().poll(&mut write_cx),
            Poll::Pending
        ));

        let writable_wake = Arc::new(WakeFlag(AtomicBool::new(false)));
        let writable_waker = std::task::Waker::from(writable_wake.clone());
        let mut writable_cx = Context::from_waker(&writable_waker);
        let mut writable_fut = Box::pin(stream.writable());
        assert!(matches!(
            writable_fut.as_mut().poll(&mut writable_cx),
            Poll::Pending
        ));

        // Check the local wakes before the driver can deliver a reply.
        let mut shutdown = Box::pin(stream.shutdown_async(NativeShutdown::Write));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(shutdown.as_mut().poll(&mut cx).is_pending());
        assert!(write_wake.0.load(Ordering::Acquire));
        assert!(writable_wake.0.load(Ordering::Acquire));
        assert_eq!(
            write_fut.as_mut().poll(&mut write_cx),
            Poll::Ready(Err(moto_rt::E_NOT_CONNECTED))
        );
        assert_eq!(
            writable_fut.as_mut().poll(&mut writable_cx),
            Poll::Ready(())
        );
        drop(write_fut);
        drop(writable_fut);
        shutdown.await.unwrap();

        // Once the peer begins reading, all accepted bytes must arrive intact
        // followed by a clean EOF from the deferred FIN.
        start_read_tx.send(()).unwrap();
        drop(stream);
        crate::net_harness::drain_host_channel(client, driver_task).await;
    });
    let _ = done_tx.send(());
    assert_eq!(peer.join().unwrap(), expected);
    println!("test_native_shutdown_write_wakes_blocked_write() PASS");
}

fn test_native_cancelled_shutdown_write_before_drop_preserves_tx() {
    use std::future::Future;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let expected: Vec<u8> = (0..moto_sdk::sys_io::api_net::TCP_TX_MAX_BYTES + 37)
        .map(|i| (i ^ (i >> 12)) as u8)
        .collect();
    let peer = std::thread::spawn(move || {
        let (mut primary, _) = listener.accept().unwrap();
        let (_other, _) = listener.accept().unwrap();
        let mut received = Vec::new();
        primary.read_to_end(&mut received).unwrap();
        received
    });

    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let (client, driver_task) = crate::net_harness::host_channel().await;
        let stream = NativeTcpStream::connect_reserved(
            client.try_reserve().unwrap(),
            &listener_addr,
            None,
            None,
            None,
        )
        .await
        .unwrap();
        let other = NativeTcpStream::connect_reserved(
            client.try_reserve().unwrap(),
            &listener_addr,
            None,
            None,
            None,
        )
        .await
        .unwrap();

        // Queue a full TX batch and a partial tail, cancel SHUT_WR, and
        // drop both streams before the driver gets to run.
        assert_eq!(stream.try_write(&[&expected]), Ok(expected.len()));
        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut shut = Box::pin(stream.shutdown_async(NativeShutdown::Write));
        assert!(matches!(shut.as_mut().poll(&mut cx), Poll::Pending));
        drop(shut);
        drop(other);
        drop(stream);

        crate::net_harness::drain_host_channel(client, driver_task).await;
    });
    assert_eq!(peer.join().unwrap(), expected);
    println!("test_native_cancelled_shutdown_write_before_drop_preserves_tx() PASS");
}

/// Bind the same address until it is free, or fail once the cancelled bind's
/// rollback is clearly not coming. A stranded listener holds the port forever,
/// so this converges only if the rollback really closed the handle. Sleeping
/// async keeps the caller's channel driver running between attempts.
async fn wait_for_bind_to_succeed(
    client: &moto_sdk::io::net::NetClient,
    addr: SocketAddr,
) -> Arc<NativeTcpListener> {
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        let result =
            NativeTcpListener::bind_reserved(client.try_reserve().unwrap(), &addr, None, None)
                .await;
        match result {
            Ok(listener) => return listener,
            Err(err) => assert!(
                err == moto_rt::E_ALREADY_IN_USE && std::time::Instant::now() < deadline,
                "cancelled bind never released {addr}: {err}"
            ),
        }
        moto_sdk::async_runtime::sleep(Duration::from_millis(10)).await;
    }
}

/// A native bind future cancelled after its request reached the staging queue
/// must not strand the listener sys-io then creates: the address it took has
/// to come back. Uses a fixed port so the leak is directly observable.
fn test_cancelled_native_bind_releases_addr() {
    use std::future::Future;

    let addr: SocketAddr = "127.0.0.1:3342".parse().unwrap();

    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let (client, driver_task) = crate::net_harness::host_channel().await;
        // Releasing a client's last reservation shuts the channel down; hold
        // it open across the cancel/rebind cycle.
        let keeper = client.try_reserve().unwrap();

        // The first poll takes the reservation and queues the bind request,
        // so the drop below is the post-send cancellation this covers.
        let mut bind = Box::pin(NativeTcpListener::bind_reserved(
            client.try_reserve().unwrap(),
            &addr,
            None,
            None,
        ));
        let waker = futures::task::noop_waker();
        let mut context = Context::from_waker(&waker);
        assert!(matches!(bind.as_mut().poll(&mut context), Poll::Pending));
        drop(bind);

        // Yield once so the driver flushes the queued bind to sys-io before
        // we probe rebinding; if rollback did not drop the created listener,
        // wait_for_bind_to_succeed times out on E_ALREADY_IN_USE.
        moto_sdk::async_runtime::yield_now().await;

        let listener = wait_for_bind_to_succeed(&client, addr).await;
        assert_eq!(*listener.socket_addr(), addr);
        drop(listener);
        drop(keeper);
        crate::net_harness::drain_host_channel(client, driver_task).await;
    });
    println!("test_cancelled_native_bind_releases_addr() PASS");
}

/// Cancellation after the bind response reached the one-shot but before the
/// future consumed it must release the address too. This rolls back from the
/// caller's thread rather than from response dispatch.
fn test_delivered_then_cancelled_native_bind_releases_addr() {
    use std::future::Future;

    struct WakeFlag(AtomicBool);

    impl std::task::Wake for WakeFlag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }

    let addr: SocketAddr = "127.0.0.1:3343".parse().unwrap();

    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let (client, driver_task) = crate::net_harness::host_channel().await;
        // Releasing a client's last reservation shuts the channel down; hold
        // it open across the cancel/rebind cycle.
        let keeper = client.try_reserve().unwrap();

        let mut bind = Box::pin(NativeTcpListener::bind_reserved(
            client.try_reserve().unwrap(),
            &addr,
            None,
            None,
        ));
        let wake_flag = Arc::new(WakeFlag(AtomicBool::new(false)));
        let waker = std::task::Waker::from(wake_flag.clone());
        let mut context = Context::from_waker(&waker);
        assert!(matches!(bind.as_mut().poll(&mut context), Poll::Pending));

        // The driver task delivers the response (and fires the waker) while
        // this wait sleeps.
        crate::net_harness::wait_until("bind response delivery", || {
            wake_flag.0.load(Ordering::Acquire)
        })
        .await;

        // Do not poll the woken future: dropping it must drop the successful
        // PendingBind still sitting in the one-shot, which closes the
        // listener.
        drop(bind);

        let listener = wait_for_bind_to_succeed(&client, addr).await;
        assert_eq!(*listener.socket_addr(), addr);
        drop(listener);
        drop(keeper);
        crate::net_harness::drain_host_channel(client, driver_task).await;
    });
    println!("test_delivered_then_cancelled_native_bind_releases_addr() PASS");
}

// Run after stats are ready, before other networking tests: their closing
// sockets can retain channels whose release changes this global baseline.
pub fn test_disconnect_before_rx_ready_releases_channels() {
    use moto_sdk::sys_io::api_net;

    let clients_before = read_sys_io_metric("net.active_clients");
    let channels_before = read_sys_io_metric("net.channels");
    let listener_connection =
        moto_sdk::ipc::io_channel::ClientConnection::connect("sys-io").unwrap();
    wait_for_sys_io_metric("net.active_clients", |value| value == clients_before + 1);

    let bind_addr = "127.0.0.1:0".parse().unwrap();
    listener_connection
        .send(api_net::bind_tcp_listener_request(&bind_addr, Some(1)))
        .unwrap();
    let bind_resp = recv_raw_net_response(&listener_connection);
    bind_resp.status().unwrap();
    let listener_id = bind_resp.handle;
    let listener_addr = api_net::get_socket_addr(&bind_resp.payload);

    let client_connection = moto_sdk::ipc::io_channel::ClientConnection::connect("sys-io").unwrap();
    wait_for_sys_io_metric("net.active_clients", |value| value == clients_before + 2);
    client_connection
        .send(api_net::tcp_stream_connect_request(&listener_addr, 0))
        .unwrap();
    recv_raw_net_response(&client_connection).status().unwrap();

    listener_connection
        .send(api_net::accept_tcp_listener_request(listener_id, 0))
        .unwrap();
    recv_raw_net_response(&listener_connection)
        .status()
        .unwrap();

    // Deliberately omit TcpStreamRxAck on both raw streams. Their RX tasks are
    // now waiting at the pre-I/O gate when connection teardown drops the sockets.
    drop(client_connection);
    drop(listener_connection);
    wait_for_sys_io_metric("net.active_clients", |value| value == clients_before);
    // A departed client's lingering sockets keep its channel slot until
    // they reach TIME_WAIT, so slots left by earlier tests can be released
    // during this wait: the count may end below the baseline, never above it.
    wait_for_sys_io_metric("net.channels", |value| value <= channels_before);

    println!("test_disconnect_before_rx_ready_releases_channels() PASS");
}

/// Once the raw client channel dies, a committed close may keep its bounded
/// protocol state, but it must advance to FIN-WAIT-2 rather than retaining an
/// active socket or resetting a completed stream.
fn test_client_death_reclaims_tcp_sockets() {
    use moto_sdk::sys_io::api_net;
    use moto_sdk::sys_io::stats::TcpProtocolState;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let clients_before = read_sys_io_metric("net.active_clients");

    let connection = moto_sdk::ipc::io_channel::ClientConnection::connect("sys-io").unwrap();
    wait_for_sys_io_metric("net.active_clients", |value| value == clients_before + 1);
    connection
        .send(api_net::tcp_stream_connect_request(&listener_addr, 0))
        .unwrap();
    let connect_resp = recv_raw_net_response(&connection);
    connect_resp.status().unwrap();
    let handle = connect_resp.handle;
    let client_addr = api_net::get_socket_addr(&connect_resp.payload);
    let (mut peer, _) = listener.accept().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

    let page = connection.alloc_page(u64::MAX).unwrap();
    page.bytes_mut()[0] = b'x';
    connection
        .send(api_net::tcp_stream_tx_msg(handle, page, 1, 0))
        .unwrap();
    let mut byte = [0_u8; 1];
    peer.read_exact(&mut byte).unwrap();

    let mut set_linger = moto_sdk::ipc::io_channel::Msg::new();
    set_linger.command = api_net::NetCmd::TcpStreamSetOption as u16;
    set_linger.handle = handle;
    set_linger.payload.args_64_mut()[0] = api_net::TCP_OPTION_LINGER;
    set_linger.payload.args_32_mut()[2] = 1;
    set_linger.payload.args_32_mut()[3] = 60_000;
    connection.send(set_linger).unwrap();
    recv_raw_net_response(&connection).status().unwrap();

    let mut close = moto_sdk::ipc::io_channel::Msg::new();
    close.id = 1;
    close.command = api_net::NetCmd::TcpStreamClose as u16;
    close.handle = handle;
    connection.send(close).unwrap();
    assert_eq!(peer.read(&mut byte).unwrap(), 0);
    assert!(!sockets_on_addr_released(client_addr));

    drop(connection);
    wait_for_sys_io_metric("net.active_clients", |value| value == clients_before);
    wait_for_tcp_socket_state(
        client_addr,
        Some(listener_addr),
        api_net::TcpState::Closed,
        TcpProtocolState::FinWait2,
    );
    drop(peer);
    // The peer closes gracefully with FIN, moving the retained FIN-WAIT-2
    // orphan into compact TIME-WAIT (releasing its MotoSocket) and closing
    // the passive peer immediately.
    wait_for_tcp_socket_state(
        client_addr,
        Some(listener_addr),
        api_net::TcpState::Closed,
        TcpProtocolState::TimeWait,
    );

    // A channel that dies before issuing close must not turn its active
    // socket into a default 60-second orphan either.
    let connection = moto_sdk::ipc::io_channel::ClientConnection::connect("sys-io").unwrap();
    wait_for_sys_io_metric("net.active_clients", |value| value == clients_before + 1);
    connection
        .send(api_net::tcp_stream_connect_request(&listener_addr, 0))
        .unwrap();
    let connect_resp = recv_raw_net_response(&connection);
    connect_resp.status().unwrap();
    let handle = connect_resp.handle;
    let client_addr = api_net::get_socket_addr(&connect_resp.payload);
    let (mut peer, _) = listener.accept().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

    let page = connection.alloc_page(u64::MAX).unwrap();
    page.bytes_mut()[0] = b'y';
    connection
        .send(api_net::tcp_stream_tx_msg(handle, page, 1, 0))
        .unwrap();
    peer.read_exact(&mut byte).unwrap();
    drop(connection);
    wait_for_sys_io_metric("net.active_clients", |value| value == clients_before);
    wait_for_tcp_socket_state(
        client_addr,
        Some(listener_addr),
        api_net::TcpState::Closed,
        TcpProtocolState::FinWait2,
    );

    drop(peer);
    wait_for_tcp_socket_state(
        client_addr,
        Some(listener_addr),
        api_net::TcpState::Closed,
        TcpProtocolState::TimeWait,
    );
    drop(listener);
    wait_for_sockets_released(listener_addr);
    println!("test_client_death_reclaims_tcp_sockets() PASS");
}

/// Fill every layer between a writer and a peer that never reads, then let a
/// positive linger expire. The queued client pages belong to sys-io by then;
/// dropping the socket must release them instead of tripping its destructor.
fn test_positive_linger_timeout_discards_stalled_tx() {
    use std::os::fd::AsRawFd;

    let send_ring_size = default_tcp_ring();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let mut client = std::net::TcpStream::connect(listener_addr).unwrap();
    let client_addr = client.local_addr().unwrap();
    let (peer, _) = listener.accept().unwrap();

    moto_rt::net::set_linger(client.as_raw_fd(), Some(Duration::from_secs(1))).unwrap();
    moto_rt::net::set_linger(peer.as_raw_fd(), Some(Duration::ZERO)).unwrap();
    client
        .set_write_timeout(Some(Duration::from_millis(100)))
        .unwrap();

    let chunk = [0x5a_u8; 16 * 1024];
    let mut sent = 0_usize;
    let mut hit_timeout = false;
    for _ in 0..4096 {
        match client.write(&chunk) {
            Ok(n) => {
                assert!(n > 0, "write returned Ok(0)");
                sent += n;
            }
            Err(err) => {
                assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
                hit_timeout = true;
                break;
            }
        }
    }
    assert!(hit_timeout, "write never timed out against a stalled peer");
    assert!(
        sent > send_ring_size,
        "writer stalled before filling the {send_ring_size}-byte send ring: {sent} bytes"
    );

    drop(client);
    wait_for_sockets_released(client_addr);

    drop(peer);
    drop(listener);
    wait_for_sockets_released(listener_addr);
    println!("test_positive_linger_timeout_discards_stalled_tx() PASS");
}

pub fn test_native_net_cancellation() {
    test_cancelled_native_connect_closes_socket();
    test_native_async_shutdown();
    test_native_shutdown_write_wakes_blocked_write();
    test_native_cancelled_shutdown_write_before_drop_preserves_tx();
    test_cancelled_native_bind_releases_addr();
    test_delivered_then_cancelled_native_bind_releases_addr();
    test_positive_linger_timeout_discards_stalled_tx();
    test_client_death_reclaims_tcp_sockets();
}

pub fn test_outgoing_ports_exclude_listeners() {
    use std::net::{IpAddr, TcpListener};

    for (ip, wildcard) in [("127.0.0.1", "0.0.0.0"), ("::1", "::")] {
        let ip: IpAddr = ip.parse().unwrap();
        for bind_ip in [ip, wildcard.parse().unwrap()] {
            // Find the current bottom of the free range, then bind that port
            // explicitly so the listener owns no ephemeral-port reservation.
            let probe = TcpListener::bind(SocketAddr::new(ip, 0)).unwrap();
            let destination = probe.local_addr().unwrap();
            drop(probe);
            wait_for_sockets_released(destination);
            let listener = TcpListener::bind(SocketAddr::new(bind_ip, destination.port())).unwrap();
            exchange_avoiding_listener_port(&listener, destination, destination.port());

            // Also exclude the listening port when connecting elsewhere: the
            // fix must check listener occupancy, not just unequal endpoints.
            let other = TcpListener::bind(SocketAddr::new(ip, 0)).unwrap();
            let other_addr = other.local_addr().unwrap();
            exchange_avoiding_listener_port(&other, other_addr, destination.port());
            drop((other, listener));
            wait_for_sockets_released(other_addr);
            wait_for_sockets_released(destination);
        }
    }
    println!("test_outgoing_ports_exclude_listeners() PASS");
}

fn exchange_avoiding_listener_port(
    listener: &std::net::TcpListener,
    destination: SocketAddr,
    forbidden_port: u16,
) {
    use std::os::fd::AsRawFd;

    let mut client =
        std::net::TcpStream::connect_timeout(&destination, Duration::from_secs(2)).unwrap();
    let local = client.local_addr().unwrap();
    assert_ne!(
        local.port(),
        forbidden_port,
        "outgoing socket reused a listening port"
    );
    assert_ne!(local, destination, "outgoing socket connected to itself");
    listener.set_nonblocking(true).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let (mut accepted, peer) = loop {
        match listener.accept() {
            Ok(accepted) => break accepted,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "listener did not accept the connection"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => panic!("accept failed: {error:?}"),
        }
    };
    assert_eq!(peer, local);
    accepted.set_nonblocking(false).unwrap();
    for stream in [&client, &accepted] {
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        moto_rt::net::set_linger(stream.as_raw_fd(), Some(Duration::ZERO)).unwrap();
    }
    let mut buffer = [0; 8];
    client.write_all(b"listener").unwrap();
    accepted.read_exact(&mut buffer).unwrap();
    assert_eq!(&buffer, b"listener");
    accepted.write_all(b"accepted").unwrap();
    client.read_exact(&mut buffer).unwrap();
    assert_eq!(&buffer, b"accepted");
    drop((client, accepted));
    wait_for_connection_released(local, destination);
}

fn test_connect_reset_is_not_a_timeout() {
    let error = std::net::TcpStream::connect_timeout(
        &"127.0.0.1:1".parse().unwrap(),
        Duration::from_secs(2),
    )
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::NotConnected);
    println!("test_connect_reset_is_not_a_timeout() PASS");
}

fn test_short_connect_timeout() {
    use std::os::fd::AsRawFd;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let server_stop = stop.clone();
    let server = std::thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        while !server_stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = moto_rt::net::set_linger(stream.as_raw_fd(), Some(Duration::ZERO));
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(err) => panic!("accept failed: {err:?}"),
            }
        }
    });

    // Span at least one 2^27-tick bucket across 32 connects so >> 27 deadline
    // truncation would expire most short timeouts immediately.
    let tsc_in_sec = u128::from(moto_sys::KernelStaticPage::get().tsc_in_sec.max(1));
    let step_ns =
        (((1_u128 << 27) * 1_000_000_000) / tsc_in_sec / 32).clamp(1_000_000, 8_000_000) as u64;
    let step = Duration::from_nanos(step_ns);
    let closed: SocketAddr = "127.0.0.1:1".parse().unwrap();

    for i in 0..32 {
        let stream =
            std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(15)).unwrap();
        moto_rt::net::set_linger(stream.as_raw_fd(), Some(Duration::ZERO)).unwrap();
        drop(stream);
        if i % 4 == 0 {
            let err = std::net::TcpStream::connect_timeout(&closed, Duration::from_millis(15))
                .unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::NotConnected);
        }
        std::thread::sleep(step);
    }

    // Already-expired deadlines must fail with TimedOut even against a live
    // loopback listener, without creating a socket.
    assert_eq!(
        moto_rt::net::tcp_connect(&addr.into(), Duration::ZERO, false),
        Err(moto_rt::Error::TimedOut)
    );
    let raw_conn = moto_sdk::ipc::io_channel::ClientConnection::connect("sys-io").unwrap();
    let mut expired = moto_sdk::sys_io::api_net::tcp_stream_connect_timeout_request(
        &addr,
        0,
        moto_rt::time::Instant::from_u64(1),
    );
    expired.id = 1;
    raw_conn.send(expired).unwrap();
    let resp = recv_raw_net_response(&raw_conn);
    assert_eq!(
        (resp.id, resp.handle, resp.status),
        (1, 0, moto_rt::E_TIMED_OUT)
    );
    drop(raw_conn);

    // An overflowing Instant + Duration (u64::MAX - 1 ns avoids moto-rt's
    // u64::MAX no-timeout sentinel) falls back cleanly to the default lifetime.
    let stream =
        std::net::TcpStream::connect_timeout(&addr, Duration::from_nanos(u64::MAX - 1)).unwrap();
    moto_rt::net::set_linger(stream.as_raw_fd(), Some(Duration::ZERO)).unwrap();
    drop(stream);

    stop.store(true, Ordering::Release);
    server.join().unwrap();
    wait_for_sockets_released(addr);
    println!("test_short_connect_timeout() PASS");
}

/// Wait until sys-io holds no socket bound to `addr`, which for an ephemeral
/// `addr` is also when its port is released: the port reservation is dropped
/// with the last socket holding it.
fn sockets_on_addr_released(addr: SocketAddr) -> bool {
    read_tcp_socket_stats()
        .iter()
        .all(|socket| socket.local_addr() != Some(addr))
}

/// Waits until neither end of the connection between `a` and `b` is left.
/// Both addresses together identify it: a port alone can also belong to an
/// earlier connection that is still draining.
fn wait_for_connection_released(a: SocketAddr, b: SocketAddr) {
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while read_tcp_socket_stats().iter().any(|socket| {
        let ends = (socket.local_addr(), socket.remote_addr());
        ends == (Some(a), Some(b)) || ends == (Some(b), Some(a))
    }) {
        assert!(
            std::time::Instant::now() < deadline,
            "the connection between {a} and {b} was not released"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn wait_for_sockets_released(addr: SocketAddr) {
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        if sockets_on_addr_released(addr) {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "sockets on {addr} were not released"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Set up the self-connect for `test_simultaneous_open`: bind port zero,
/// release it, and reconnect, so sys-io's lowest-free ephemeral allocation
/// hands the connect the port the listener just gave back.
///
/// That is deterministic only while no other socket frees a lower ephemeral
/// port between the release and the connect; a previous test's sockets can
/// still be draining (close lingers up to 60 seconds), and one of them
/// getting there first sends the SYN from the stolen port to the dead one,
/// which RSTs the connect. Rebind and retry: every success still exercises
/// the real assertions, and exhaustion surfaces the last error.
fn simultaneous_open_self_connect() -> (std::net::TcpStream, SocketAddr) {
    const ATTEMPTS: u32 = 16;
    for attempt in 1..=ATTEMPTS {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        wait_for_sockets_released(addr);

        match std::net::TcpStream::connect(addr) {
            Ok(stream) => return (stream, addr),
            Err(err) => assert!(
                attempt < ATTEMPTS,
                "self-connect failed after {ATTEMPTS} attempts: {err:?}"
            ),
        }
    }
    unreachable!()
}

/// RFC 9293 simultaneous open: a bare SYN arriving in SYN-SENT moves the
/// socket to SYN-RECEIVED, the state the connect task used to `panic!` on --
/// one packet from the peer we dialed, no handshake needed. A self-connect
/// drives that exact transition.
fn test_simultaneous_open() {
    use std::os::fd::AsRawFd;

    const PROBE: &[u8] = b"simultaneous";

    let (mut stream, addr) = simultaneous_open_self_connect();
    assert_eq!(
        stream.local_addr().unwrap(),
        addr,
        "connect did not reuse the freed ephemeral port: not a self-connect"
    );
    assert_eq!(stream.peer_addr().unwrap(), addr);

    stream.write_all(PROBE).unwrap();
    let mut buf = [0_u8; PROBE.len()];
    stream.read_exact(&mut buf).unwrap();
    assert_eq!(buf, PROBE);

    // The socket's own ACK of PROBE is still outstanding, so an ordinary close
    // would linger for a second and drop the socket under a later test's
    // gauge baseline. Measured: 1.008s vs 0 with SO_LINGER.
    moto_rt::net::set_linger(stream.as_raw_fd(), Some(Duration::ZERO)).unwrap();
    drop(stream);
    wait_for_sockets_released(addr);
    println!("test_simultaneous_open() PASS");
}

pub fn test_loopback_peer_time_wait() {
    use moto_sdk::sys_io::api_net::TcpState;
    use moto_sdk::sys_io::stats::TcpProtocolState;
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::os::fd::AsRawFd;

    for ip in ["127.0.0.1", "::1"] {
        let listener = TcpListener::bind(SocketAddr::new(ip.parse().unwrap(), 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        let client_addr = client.local_addr().unwrap();
        let (mut server, _) = listener.accept().unwrap();

        // The server closes first and retains TIME-WAIT; the passive client
        // completes its close and releases its ephemeral port independently.
        server.shutdown(Shutdown::Write).unwrap();
        assert_eq!(client.read(&mut [0]).unwrap(), 0);
        client.shutdown(Shutdown::Write).unwrap();
        assert_eq!(server.read(&mut [0]).unwrap(), 0);
        wait_for_tcp_socket_state(
            addr,
            Some(client_addr),
            TcpState::ReadOnly,
            TcpProtocolState::TimeWait,
        );
        drop(client);
        wait_for_sockets_released(client_addr);

        let mut next = TcpStream::connect_timeout(&addr, Duration::from_secs(1)).unwrap();
        assert_ne!(next.local_addr().unwrap(), client_addr);
        let (mut accepted, peer) = listener.accept().unwrap();
        assert_eq!(peer, next.local_addr().unwrap());
        next.write_all(b"new connection").unwrap();
        accepted
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut data = [0; 14];
        accepted.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"new connection");

        // The assertion needed real TIME-WAIT. Once done, release all test
        // sockets explicitly so retention cannot affect later gauge checks.
        for stream in [&server, &next, &accepted] {
            moto_rt::net::set_linger(stream.as_raw_fd(), Some(Duration::ZERO)).unwrap();
        }
        drop((server, next, accepted, listener));
        wait_for_sockets_released(peer);
        wait_for_sockets_released(addr);
    }
    println!("test_loopback_peer_time_wait() PASS");
}

/// The child half of `test_time_wait_releases_client_channel`: one loopback
/// connection whose server end closes the way an HTTP/1.1 server does
/// (respond, shut down writing, read the peer's EOF, drop), so that end is in
/// TIME-WAIT when this process exits. Prints the server's address.
pub fn time_wait_child() {
    use std::net::{Shutdown, TcpListener, TcpStream};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut client = TcpStream::connect(addr).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    // Exchange a byte each way to model a short request/response.
    client.write_all(b"x").unwrap();
    let mut byte = [0_u8];
    server.read_exact(&mut byte).unwrap();
    server.write_all(b"y").unwrap();
    server.shutdown(Shutdown::Write).unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).unwrap();
    assert_eq!(response, b"y");
    drop(client);
    assert_eq!(server.read(&mut byte).unwrap(), 0);
    drop(server);
    println!("{addr}");
}

/// Waits until `addr`, a socket retired to TIME-WAIT, is gone, so that it
/// cannot move later gauge checks.
fn wait_for_time_wait_end(addr: SocketAddr) {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while !sockets_on_addr_released(addr) {
        assert!(
            std::time::Instant::now() < deadline,
            "TIME-WAIT on {addr} did not end"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn in_time_wait(addr: SocketAddr) -> bool {
    read_tcp_socket_stats().iter().any(|socket| {
        socket.local_addr() == Some(addr)
            && socket.protocol_state == moto_sdk::sys_io::stats::TcpProtocolState::TimeWait
    })
}

/// A client's socket in TIME-WAIT must not keep its channel: the channel maps
/// 512 KiB of pages shared with the client, and a server's closed connections
/// held them for ten seconds after the server was gone.
pub fn test_time_wait_releases_client_channel() {
    use moto_sdk::sys_io::stats::TcpProtocolState;

    // An isolated baseline: a departed client's closing socket keeps its
    // channel until TIME-WAIT, so let any that earlier tests left get there.
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while read_tcp_socket_stats().iter().any(|socket| {
        matches!(
            socket.protocol_state,
            TcpProtocolState::FinWait1
                | TcpProtocolState::FinWait2
                | TcpProtocolState::Closing
                | TcpProtocolState::LastAck
        )
    }) {
        assert!(
            std::time::Instant::now() < deadline,
            "sockets still closing"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let channels_before = read_sys_io_metric("net.channels");

    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("tcp-time-wait-child")
        .output()
        .unwrap();
    assert!(child.status.success());
    let addr: SocketAddr = String::from_utf8(child.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap();

    wait_for_sys_io_metric("net.channels", |value| value == channels_before);
    // Checked after the channel went: TIME-WAIT ending would release it too.
    assert!(in_time_wait(addr), "{addr} left TIME-WAIT");
    wait_for_time_wait_end(addr);
    println!("test_time_wait_releases_client_channel() PASS");
}

fn test_tcp_socket_state_transitions() {
    use moto_sdk::sys_io::api_net::TcpState;
    use moto_sdk::sys_io::stats::TcpProtocolState;
    use std::os::fd::AsRawFd;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listener_addr = listener.local_addr().unwrap();
    wait_for_tcp_socket_state(
        listener_addr,
        None,
        TcpState::Listening,
        TcpProtocolState::Listen,
    );

    let mut client = std::net::TcpStream::connect(listener_addr).unwrap();
    let client_addr = client.local_addr().unwrap();
    let (mut server, peer_addr) = listener.accept().unwrap();
    assert_eq!(peer_addr, client_addr);

    wait_for_tcp_socket_state(
        client_addr,
        Some(listener_addr),
        TcpState::ReadWrite,
        TcpProtocolState::Established,
    );
    wait_for_tcp_socket_state(
        listener_addr,
        Some(client_addr),
        TcpState::ReadWrite,
        TcpProtocolState::Established,
    );

    client.shutdown(std::net::Shutdown::Write).unwrap();
    let mut byte = [0_u8; 1];
    assert_eq!(server.read(&mut byte).unwrap(), 0);
    wait_for_tcp_socket_state(
        client_addr,
        Some(listener_addr),
        TcpState::ReadOnly,
        TcpProtocolState::FinWait2,
    );
    wait_for_tcp_socket_state(
        listener_addr,
        Some(client_addr),
        TcpState::WriteOnly,
        TcpProtocolState::CloseWait,
    );

    server.write_all(b"z").unwrap();
    client.read_exact(&mut byte).unwrap();
    assert_eq!(&byte, b"z");
    server.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(client.read(&mut byte).unwrap(), 0);

    moto_rt::net::set_linger(client.as_raw_fd(), Some(Duration::ZERO)).unwrap();
    moto_rt::net::set_linger(server.as_raw_fd(), Some(Duration::ZERO)).unwrap();
    drop(client);
    drop(server);
    drop(listener);
    wait_for_sockets_released(client_addr);
    wait_for_sockets_released(listener_addr);
    println!("test_tcp_socket_state_transitions() PASS");
}

fn handle_client(mut stream: std::net::TcpStream, stop: Arc<AtomicBool>) {
    stream.set_read_timeout(Some(Duration::from_millis(1000)));
    let mut data = [0_u8; 17];
    loop {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        match stream.read(&mut data) {
            Ok(size) => {
                if size == 0 {
                    break;
                }
                for byte in &mut data {
                    *byte = 255 - *byte;
                }
                stream.write_all(&data[0..size]).unwrap();
            }
            Err(_) => {
                break;
            }
        }
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

fn server_thread(start: Arc<AtomicBool>, stop: Arc<AtomicBool>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:3333").unwrap();
    assert!(std::net::TcpListener::bind("127.0.0.1:3333").is_err());
    start.store(true, Ordering::Release);

    loop {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                let stop_clone = stop.clone();
                std::thread::spawn(move || handle_client(stream, stop_clone));
            }
            Err(e) => {
                std::thread::sleep(std::time::Duration::from_secs(1));
                println!("Error: ----------- {e} ----------------");
                panic!("{e}")
                /* connection failed */
            }
        }
    }
}

fn client_iter() -> SocketAddr {
    let addrs: Vec<_> = "localhost:3333".to_socket_addrs().unwrap().collect();
    assert_eq!(addrs.len(), 1);
    let mut stream =
        std::net::TcpStream::connect_timeout(&addrs[0], Duration::from_millis(1000)).unwrap();
    let local_addr = stream.local_addr().unwrap();
    let tx: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
    stream.write_all(&tx).unwrap();

    let mut rx = [0_u8; 8];
    match stream.read_exact(&mut rx) {
        Ok(_) => {
            assert_eq!(rx, [254, 253, 252, 251, 250, 249, 248, 247]);
        }
        Err(e) => {
            println!("Failed to receive data: {e}");
            panic!("{e:?}")
        }
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
    local_addr
}

fn test_io_latency() {
    let addrs: Vec<_> = "localhost:3333".to_socket_addrs().unwrap().collect();
    assert_eq!(addrs.len(), 1);
    let stream =
        std::net::TcpStream::connect_timeout(&addrs[0], Duration::from_millis(1000)).unwrap();

    // set_nodelay() is a good way to measure local I/O latency, as for the loopback
    // device it is a NOOP.
    let mut iters = 0_u64;
    const DUR: Duration = Duration::from_millis(500);
    let start = std::time::Instant::now();
    while start.elapsed() < DUR {
        stream.set_nodelay(true).unwrap();
        iters += 1;
    }

    let elapsed = start.elapsed();
    let _ = stream.shutdown(std::net::Shutdown::Both);
    println!(
        "IO latency of TcpStream::set_nodelay(): {:.3} usec/IO",
        elapsed.as_secs_f64() * 1000.0 * 1000.0 / (iters as f64)
    );
}

fn test_read_timeout() {
    let started_listener = Arc::new(AtomicBool::new(false));
    let started_sender = started_listener.clone();
    let stop_sender = Arc::new(AtomicBool::new(false));
    let stop_listener = stop_sender.clone();
    let server = std::thread::spawn(move || {
        let listener = std::net::TcpListener::bind("127.0.0.1:3334").unwrap();
        assert!(std::net::TcpListener::bind("127.0.0.1:3334").is_err());
        started_sender.store(true, Ordering::Release);

        let mut stream = listener.incoming().next().unwrap().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        // Read, don't write.
        let mut data = [0_u8; 64];
        while !stop_listener.load(Ordering::Relaxed) {
            let _ = stream.read(&mut data);
        }
        let _ = stream.shutdown(std::net::Shutdown::Both);
    });

    while !started_listener.load(Ordering::Relaxed) {
        core::hint::spin_loop()
    }

    let addrs: Vec<_> = "localhost:3334".to_socket_addrs().unwrap().collect();
    assert_eq!(addrs.len(), 1);
    let mut stream =
        std::net::TcpStream::connect_timeout(&addrs[0], Duration::from_millis(1000)).unwrap();
    let tx: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
    stream.write_all(&tx).unwrap();

    assert!(stream.read_timeout().unwrap().is_none());
    stream
        .set_read_timeout(Some(Duration::from_millis(600)))
        .unwrap();

    let mut rx = [0_u8; 8];
    let start = std::time::Instant::now();
    match stream.read(&mut rx) {
        Ok(_) => {
            panic!("test_read_timeout: did read something")
        }
        Err(e) => {
            assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
        }
    }
    let timo = std::time::Instant::now() - start;
    assert!(timo.as_millis() >= 600);

    assert_eq!(stream.read_timeout().unwrap().unwrap().as_millis(), 600);
    stream.set_read_timeout(None).unwrap();
    assert!(stream.read_timeout().unwrap().is_none());

    assert!(stream.write_timeout().unwrap().is_none());
    stream
        .set_write_timeout(Some(Duration::from_millis(2)))
        .unwrap();
    assert_eq!(stream.write_timeout().unwrap().unwrap().as_millis(), 2);
    stream.set_write_timeout(None).unwrap();
    assert!(stream.write_timeout().unwrap().is_none());

    // Test nodelay get/set.
    stream.set_nodelay(true).unwrap();
    assert!(stream.nodelay().unwrap());
    stream.set_nodelay(false).unwrap();
    assert!(!stream.nodelay().unwrap());

    stream.set_ttl(43).unwrap();
    assert_eq!(43, stream.ttl().unwrap());

    let _ = stream.shutdown(std::net::Shutdown::Both);
    stop_sender.store(true, Ordering::Relaxed);

    // TODO: server.join() below sometimes (rarely) hangs, indicating that stream.shutdown()
    //       above and in the server thread don't fully mesh together.
    //       This is a bug that needs fixing.
    // server.join();
}

fn test_tcp_loopback() {
    assert!(std::net::TcpStream::connect("localhost:3333").is_err());
    let start = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let start_server = start.clone();
    let stop_server = stop.clone();
    let server = std::thread::spawn(|| server_thread(start_server, stop_server));

    while !start.load(Ordering::Acquire) {
        core::hint::spin_loop()
    }

    for _ in 0..3 {
        let client_addr = client_iter();
        wait_for_tcp_socket_state(
            client_addr,
            Some("127.0.0.1:3333".parse().unwrap()),
            moto_sdk::sys_io::api_net::TcpState::Closed,
            moto_sdk::sys_io::stats::TcpProtocolState::TimeWait,
        );
    }
    std::thread::sleep(Duration::from_millis(100));
    println!("will test latency");
    std::thread::sleep(Duration::from_millis(100));
    test_io_latency();

    stop.store(true, Ordering::Release);
    // Kick the listener.
    // TODO: is there a better way?
    while !server.is_finished() {
        std::thread::sleep(std::time::Duration::from_millis(100));
        let socket_addr = std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            3333,
        );
        let stream = std::net::TcpStream::connect_timeout(&socket_addr, Duration::from_millis(100));
        std::thread::sleep(std::time::Duration::from_millis(100));
        if let Ok(stream) = stream {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    }
    server.join().unwrap();

    std::thread::sleep(std::time::Duration::from_millis(10));
    test_read_timeout();
    // TODO: how can we test write timeout?

    // Wrap the output in sleeps to avoid debug console output mangling.
    std::thread::sleep(std::time::Duration::from_millis(10));
    println!("test_tcp_loopback() PASS");
    std::thread::sleep(std::time::Duration::from_millis(10));
}

/// The listener TTL option through the POSIX ABI: the only caller of the
/// listener's remote option RPCs outside the native tests.
fn test_tcp_listener_ttl() {
    use std::os::fd::AsRawFd;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let fd = listener.as_raw_fd();

    moto_rt::net::set_ttl(fd, 41).unwrap();
    assert_eq!(moto_rt::net::ttl(fd).unwrap(), 41);
    assert_eq!(
        moto_rt::net::set_ttl(fd, u8::MAX as u32 + 1),
        Err(moto_rt::Error::InvalidArgument)
    );
    assert_eq!(moto_rt::net::ttl(fd).unwrap(), 41);

    println!("test_tcp_listener_ttl() PASS");
}

#[allow(deprecated)]
fn test_tcp_wildcards_are_family_scoped() {
    use std::os::fd::AsRawFd;

    let v4_wildcard: SocketAddr = "0.0.0.0:3342".parse().unwrap();
    let v6_wildcard: SocketAddr = "[::]:3342".parse().unwrap();
    let v4 = std::net::TcpListener::bind(v4_wildcard).unwrap();
    let v6 = std::net::TcpListener::bind(v6_wildcard).unwrap();
    assert_eq!(v4.local_addr().unwrap(), v4_wildcard);
    assert_eq!(v6.local_addr().unwrap(), v6_wildcard);

    assert!(v6.only_v6().unwrap());
    v6.set_only_v6(true).unwrap();
    assert_eq!(
        v6.set_only_v6(false).unwrap_err().kind(),
        std::io::ErrorKind::Unsupported
    );

    for (listener, wildcard, target) in [
        (&v4, v4_wildcard, "127.0.0.1:3342"),
        (&v6, v6_wildcard, "[::1]:3342"),
    ] {
        let target: SocketAddr = target.parse().unwrap();
        let client = std::net::TcpStream::connect(target).unwrap();
        let (server, peer) = listener.accept().unwrap();
        assert_eq!(listener.local_addr().unwrap(), wildcard);
        assert_eq!(peer, client.local_addr().unwrap());
        assert_eq!(server.peer_addr().unwrap(), peer);
        assert_eq!(server.local_addr().unwrap(), target);
        for stream in [&client, &server] {
            moto_rt::net::set_linger(stream.as_raw_fd(), Some(Duration::ZERO)).unwrap();
        }
    }

    println!("test_tcp_wildcards_are_family_scoped() PASS");
}

#[allow(deprecated)]
fn test_unsupported_tcp_options_return_errors() {
    use std::os::fd::AsRawFd;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    assert_eq!(
        listener.set_only_v6(true).unwrap_err().kind(),
        std::io::ErrorKind::Unsupported
    );
    assert_eq!(
        listener.only_v6().unwrap_err().kind(),
        std::io::ErrorKind::Unsupported
    );

    let addr = listener.local_addr().unwrap();
    let client = std::thread::spawn(move || std::net::TcpStream::connect(addr).unwrap());
    let stream = listener.accept().unwrap().0;
    let _client = client.join().unwrap();
    let fd = stream.as_raw_fd();
    assert_eq!(
        moto_rt::net::set_only_v6(fd, true),
        Err(moto_rt::Error::NotImplemented)
    );
    assert_eq!(
        moto_rt::net::only_v6(fd),
        Err(moto_rt::Error::NotImplemented)
    );

    println!("test_unsupported_tcp_options_return_errors() PASS");
}

/// Pre-SYN buffer sizes on the native API: the requested sizes ride the
/// connect and bind requests themselves (payload bytes 18/19) and read
/// back effective -- rounded up to the wire's power-of-two granularity.
fn test_native_buffer_options() {
    use moto_sdk::io::net::tcp::TcpSocketOptions;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let accept_thread = std::thread::spawn(move || listener.accept().unwrap().0);

    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let (client, driver_task) = crate::net_harness::host_channel().await;

        let stream = moto_sdk::io::net::tcp::TcpStream::connect_reserved(
            client.try_reserve().unwrap(),
            &addr,
            None,
            None,
            Some(&TcpSocketOptions {
                rx_buf: 512 * 1024,
                tx_buf: 100_000,
            }),
        )
        .await
        .expect("connect with options");
        // rx is a power of two within the cap, honored exactly; the tx
        // request rounds up to the next 16 KiB power-of-two step.
        assert_eq!(stream.buffer_size_async(true).await.unwrap(), 512 * 1024);
        assert_eq!(stream.buffer_size_async(false).await.unwrap(), 128 * 1024);
        drop(stream);

        let native_listener = moto_sdk::io::net::tcp::TcpListener::bind_reserved(
            client.try_reserve().unwrap(),
            &"127.0.0.1:0".parse().unwrap(),
            None,
            Some(&TcpSocketOptions {
                rx_buf: 256 * 1024,
                tx_buf: 64 * 1024,
            }),
        )
        .await
        .expect("bind with options");
        assert_eq!(
            native_listener.buffer_size_async(true).await.unwrap(),
            256 * 1024
        );
        assert_eq!(
            native_listener.buffer_size_async(false).await.unwrap(),
            64 * 1024
        );
        drop(native_listener);

        crate::net_harness::drain_host_channel(client, driver_task).await;
    });

    let _peer = accept_thread.join().unwrap();
    println!("test_native_buffer_options() PASS");
}

fn assert_not_connected<T>(result: Result<T, moto_sys::ErrorCode>) {
    assert_eq!(result.err(), Some(moto_rt::E_NOT_CONNECTED));
}

async fn assert_remote_options_not_connected(stream: &NativeTcpStream) {
    assert_not_connected(stream.shutdown_async(NativeShutdown::Both).await);
    assert_not_connected(stream.set_linger_async(None).await);
    assert_not_connected(stream.linger_async().await);
    assert_not_connected(stream.set_nodelay_async(true).await);
    assert_not_connected(stream.nodelay_async().await);
    assert_not_connected(stream.set_ttl_async(42).await);
    assert_not_connected(stream.ttl_async().await);
    assert_not_connected(stream.set_buffer_size_async(true, 64 * 1024).await);
    assert_not_connected(stream.buffer_size_async(true).await);
    assert_not_connected(stream.set_buffer_size_async(false, 64 * 1024).await);
    assert_not_connected(stream.buffer_size_async(false).await);
}

fn test_unconnected_native_options_return_errors() {
    let closed_addr = "127.0.0.1:1".parse().unwrap();

    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let (client, driver_task) = crate::net_harness::host_channel().await;
        let stream = NativeTcpStream::connect_nonblocking_reserved(
            client.try_reserve().unwrap(),
            &closed_addr,
            None,
            None,
        )
        .unwrap();

        // The driver is another local task and has not run since connect
        // queued its request, so this is deterministically pre-response.
        assert_eq!(
            stream.tcp_state(),
            moto_sdk::sys_io::api_net::TcpState::Connecting
        );
        assert_remote_options_not_connected(&stream).await;

        crate::net_harness::wait_until("refused native connect", || {
            stream.tcp_state() == moto_sdk::sys_io::api_net::TcpState::Closed
        })
        .await;
        assert_remote_options_not_connected(&stream).await;
        assert_ne!(stream.take_error(), moto_rt::E_OK);

        drop(stream);
        crate::net_harness::drain_host_channel(client, driver_task).await;
    });

    println!("test_unconnected_native_options_return_errors() PASS");
}

fn test_tcp_buffer_sizes() {
    use std::os::fd::AsRawFd;

    let default = default_tcp_ring() as u64;
    // The receive window scale a ring of this size announces.
    let scale = (u64::BITS - default.leading_zeros()).saturating_sub(16);

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let lfd = listener.as_raw_fd();

    // The listener reports its accepted-socket configuration.
    assert_eq!(moto_rt::net::recv_buffer_size(lfd).unwrap(), default);
    assert_eq!(moto_rt::net::send_buffer_size(lfd).unwrap(), default);

    // A connected stream starts at the defaults.
    let client = std::net::TcpStream::connect(addr).unwrap();
    let (peer, _) = listener.accept().unwrap();
    let cfd = client.as_raw_fd();
    assert_eq!(moto_rt::net::recv_buffer_size(cfd).unwrap(), default);
    assert_eq!(moto_rt::net::send_buffer_size(cfd).unwrap(), default);

    // SNDBUF grows and reads back effective.
    moto_rt::net::set_send_buffer_size(cfd, 512 * 1024).unwrap();
    assert_eq!(moto_rt::net::send_buffer_size(cfd).unwrap(), 512 * 1024);

    // RCVBUF growth clamps at what the announced window scale can express:
    // a 128 KiB socket announced scale 2, so its ceiling is 65535 << 2 --
    // and the getter must report the clamp, not the request.
    moto_rt::net::set_recv_buffer_size(cfd, 1024 * 1024).unwrap();
    assert_eq!(moto_rt::net::recv_buffer_size(cfd).unwrap(), 65535 << scale);

    // Shrinking is not supported: a smaller request leaves the size as is.
    moto_rt::net::set_recv_buffer_size(cfd, 16 * 1024).unwrap();
    assert_eq!(moto_rt::net::recv_buffer_size(cfd).unwrap(), 65535 << scale);

    drop(client);
    drop(peer);

    // Sizes configured on an armed listener apply to accepts served by
    // backlog sockets built after the change. The pool pre-builds sockets
    // with the old sizes and its demux order is not specified, so drain:
    // the new sizes must appear within a bounded number of accepts.
    moto_rt::net::set_recv_buffer_size(lfd, 512 * 1024).unwrap();
    moto_rt::net::set_send_buffer_size(lfd, 256 * 1024).unwrap();
    assert_eq!(moto_rt::net::recv_buffer_size(lfd).unwrap(), 512 * 1024);
    assert_eq!(moto_rt::net::send_buffer_size(lfd).unwrap(), 256 * 1024);

    let mut inherited = false;
    for _ in 0..16 {
        let client = std::net::TcpStream::connect(addr).unwrap();
        let (peer, _) = listener.accept().unwrap();
        let pfd = peer.as_raw_fd();
        let rx = moto_rt::net::recv_buffer_size(pfd).unwrap();
        let tx = moto_rt::net::send_buffer_size(pfd).unwrap();
        drop(client);
        drop(peer);
        if rx == 512 * 1024 && tx == 256 * 1024 {
            inherited = true;
            break;
        }
        // Until then only the old configuration may appear.
        assert_eq!(rx, default);
        assert_eq!(tx, default);
    }
    assert!(
        inherited,
        "listener buffer config never reached accepted sockets"
    );

    println!("test_tcp_buffer_sizes() PASS");
}

fn test_tcp_linger() {
    use std::os::fd::AsRawFd;

    const PAYLOAD_SUB_MS: &[u8] = b"sub-millisecond-linger";

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    // 1. Posix/moto-rt SO_LINGER round-trips and subsecond graceful close.
    std::thread::scope(|scope| {
        let accept = scope.spawn(|| listener.accept().unwrap().0);
        let mut client = std::net::TcpStream::connect(addr).unwrap();
        let mut peer = accept.join().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let fd = client.as_raw_fd();

        assert_eq!(moto_rt::net::linger(fd).unwrap(), None);

        moto_rt::net::set_linger(fd, Some(Duration::ZERO)).unwrap();
        assert_eq!(moto_rt::net::linger(fd).unwrap(), Some(Duration::ZERO));

        moto_rt::net::set_linger(fd, Some(Duration::new(0, 1))).unwrap();
        assert_eq!(
            moto_rt::net::linger(fd).unwrap(),
            Some(Duration::from_millis(1))
        );

        moto_rt::net::set_linger(fd, Some(Duration::from_micros(500))).unwrap();
        assert_eq!(
            moto_rt::net::linger(fd).unwrap(),
            Some(Duration::from_millis(1))
        );

        moto_rt::net::set_linger(fd, Some(Duration::from_secs(7))).unwrap();
        assert_eq!(
            moto_rt::net::linger(fd).unwrap(),
            Some(Duration::from_secs(7))
        );

        moto_rt::net::set_linger(fd, Some(Duration::from_secs(120))).unwrap();
        assert_eq!(
            moto_rt::net::linger(fd).unwrap(),
            Some(Duration::from_secs(60))
        );

        moto_rt::net::set_linger(fd, None).unwrap();
        assert_eq!(moto_rt::net::linger(fd).unwrap(), None);

        moto_rt::net::set_linger(fd, Some(Duration::from_millis(500))).unwrap();
        assert_eq!(
            moto_rt::net::linger(fd).unwrap(),
            Some(Duration::from_millis(500))
        );

        moto_rt::net::set_linger(fd, Some(Duration::from_micros(500))).unwrap();
        assert_eq!(
            moto_rt::net::linger(fd).unwrap(),
            Some(Duration::from_millis(1))
        );

        peer.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(client.read(&mut [0_u8; 1]).unwrap(), 0);
        client.write_all(PAYLOAD_SUB_MS).unwrap();
        drop(client);

        let mut received = Vec::new();
        peer.read_to_end(&mut received).unwrap();
        assert_eq!(received, PAYLOAD_SUB_MS);
        assert_eq!(peer.read(&mut [0_u8; 1]).unwrap(), 0);
    });

    // 2. Native sub-millisecond linger rounds up to 1 ms and closes gracefully.
    std::thread::scope(|scope| {
        let accept = scope.spawn(|| listener.accept().unwrap().0);
        let mut peer = None;
        moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
            let (client, driver_task) = crate::net_harness::host_channel().await;
            let stream = NativeTcpStream::connect_reserved(
                client.try_reserve().unwrap(),
                &addr,
                None,
                None,
                None,
            )
            .await
            .unwrap();

            let accepted = accept.join().unwrap();
            accepted
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            accepted.shutdown(std::net::Shutdown::Write).unwrap();
            let mut eof = [0_u8; 1];
            assert_eq!(stream.read_future(&mut [&mut eof], false).await.unwrap(), 0);

            assert_eq!(stream.linger_async().await.unwrap(), None);
            stream.set_linger_async(Some(Duration::MAX)).await.unwrap();
            assert_eq!(
                stream.linger_async().await.unwrap(),
                Some(Duration::from_secs(60))
            );
            stream
                .set_linger_async(Some(Duration::from_micros(500)))
                .await
                .unwrap();
            assert_eq!(
                stream.linger_async().await.unwrap(),
                Some(Duration::from_millis(1))
            );

            assert_eq!(
                stream.try_write(&[PAYLOAD_SUB_MS]),
                Ok(PAYLOAD_SUB_MS.len())
            );
            drop(stream);
            crate::net_harness::drain_host_channel(client, driver_task).await;
            peer = Some(accepted);
        });

        let mut peer = peer.unwrap();
        let mut received = Vec::new();
        peer.read_to_end(&mut received).unwrap();
        assert_eq!(received, PAYLOAD_SUB_MS);
        assert_eq!(peer.read(&mut [0_u8; 1]).unwrap(), 0);
    });

    // 3. Explicit Duration::ZERO still aborts immediately without orphan retention.
    std::thread::scope(|scope| {
        let accept = scope.spawn(|| listener.accept().unwrap().0);
        let mut client = std::net::TcpStream::connect(addr).unwrap();
        let client_addr = client.local_addr().unwrap();
        let mut peer = accept.join().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

        moto_rt::net::set_linger(client.as_raw_fd(), Some(Duration::ZERO)).unwrap();
        assert_eq!(
            moto_rt::net::linger(client.as_raw_fd()).unwrap(),
            Some(Duration::ZERO)
        );
        client.write_all(b"abort-zero").unwrap();
        drop(client);

        wait_for_sockets_released(client_addr);
        let mut received = Vec::new();
        let err = peer.read_to_end(&mut received).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
    });

    std::thread::scope(|scope| {
        let accept = scope.spawn(|| listener.accept().unwrap().0);
        let mut peer_and_addr = None;
        moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
            let (client, driver_task) = crate::net_harness::host_channel().await;
            let stream = NativeTcpStream::connect_reserved(
                client.try_reserve().unwrap(),
                &addr,
                None,
                None,
                None,
            )
            .await
            .unwrap();
            let stream_addr = stream.socket_addr().unwrap();
            let accepted = accept.join().unwrap();
            accepted
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();

            stream.set_linger_async(Some(Duration::ZERO)).await.unwrap();
            assert_eq!(stream.linger_async().await.unwrap(), Some(Duration::ZERO));
            assert_eq!(stream.try_write(&[b"native-abort"]), Ok(12));
            drop(stream);
            crate::net_harness::drain_host_channel(client, driver_task).await;
            peer_and_addr = Some((accepted, stream_addr));
        });

        let (mut peer, stream_addr) = peer_and_addr.unwrap();
        wait_for_sockets_released(stream_addr);
        let mut received = Vec::new();
        let err = peer.read_to_end(&mut received).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
    });

    println!("test_tcp_linger() PASS");
}

pub fn test_zero_port_listen() {
    static HELLO: &[u8] = b"hello";
    static BYE: &[u8] = b"see you later";

    let port = Arc::new(AtomicU16::new(0));
    let response_received = AtomicBool::new(false);

    std::thread::scope(|scope| {
        // server/listener
        scope.spawn(|| {
            let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
            let listener = std::net::TcpListener::bind(addr).unwrap();
            port.store(listener.local_addr().unwrap().port(), Ordering::Release);

            let (mut conn, _) = listener.accept().unwrap();

            let mut buf = [0_u8; HELLO.len()];
            conn.read_exact(&mut buf).unwrap();
            assert_eq!(buf, HELLO);
            conn.write_all(BYE).unwrap();
            // If the server is dropped now, the write above may not be delivered.
            while !response_received.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        });

        // Client: wait for the listener to start.
        while port.load(Ordering::Relaxed) == 0 {
            core::hint::spin_loop();
        }

        let addr: SocketAddr = format!("127.0.0.1:{}", port.load(Ordering::Relaxed))
            .parse()
            .unwrap();
        let mut conn = std::net::TcpStream::connect(addr).unwrap();
        conn.write_all(HELLO).unwrap();
        let mut buf = [0_u8; BYE.len()];
        conn.read_exact(&mut buf).unwrap();
        assert_eq!(buf, BYE);
        response_received.store(true, Ordering::Relaxed);
    });
    std::thread::sleep(std::time::Duration::from_millis(10));
    println!("test_zero_port_listen() PASS");
    std::thread::sleep(std::time::Duration::from_millis(10));
}

fn test_peek() {
    const N: usize = 1024 * 1024 * 3 + 1001;

    let listener = std::net::TcpListener::bind("127.0.0.1:333").unwrap();
    let done_reading = AtomicBool::new(false);

    std::thread::scope(|s| {
        s.spawn(|| {
            let (mut server, _) = listener.accept().unwrap();

            let mut buf = [0_u8; 1024];
            #[allow(clippy::needless_range_loop)]
            #[allow(clippy::manual_slice_fill)]
            for pos in 0..buf.len() {
                buf[pos] = (pos & 255) as u8;
            }

            let mut total_written = 0;
            while total_written < N {
                total_written += server.write(&buf).unwrap();
            }

            // If we drop `server` here, some written bytes in flight may get lost.
            while !done_reading.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        });

        let mut client = std::net::TcpStream::connect("127.0.0.1:333").unwrap();
        let mut buf = [0_u8; 1024];
        let mut total_received = 0;
        let mut peek = false;
        while total_received < N {
            if peek {
                let sz = client.peek(&mut buf).unwrap();
                assert!(sz > 0);
                #[allow(clippy::needless_range_loop)]
                for pos in 0..sz {
                    assert_eq!(buf[pos], ((total_received + pos) & 255) as u8);
                }
            }
            let sz = client.read(&mut buf).unwrap();
            assert!(sz > 0);
            #[allow(clippy::needless_range_loop)]
            for pos in 0..sz {
                assert_eq!(buf[pos], ((total_received + pos) & 255) as u8);
            }
            total_received += sz;
        }

        done_reading.store(true, Ordering::Relaxed);
    });

    // Wrap the output in sleeps to avoid debug console output mangling.
    std::thread::sleep(std::time::Duration::from_millis(10));
    println!("test_peek() PASS");
    std::thread::sleep(std::time::Duration::from_millis(10));
}

fn test_empty_reads() {
    use std::io::{ErrorKind, IoSliceMut};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut client = std::net::TcpStream::connect(addr).unwrap();
    let (mut server, _) = listener.accept().unwrap();

    // Blocking idle stream: zero-length read, peek, and vectored reads must
    // return Ok(0) immediately instead of parking until SO_RCVTIMEO.
    client
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    assert_eq!(client.read(&mut []).unwrap(), 0);
    assert_eq!(client.peek(&mut []).unwrap(), 0);
    assert_eq!(client.read_vectored(&mut []).unwrap(), 0);
    let (mut e0, mut e1) = ([], []);
    let mut empty_vecs = [IoSliceMut::new(&mut e0), IoSliceMut::new(&mut e1)];
    assert_eq!(client.read_vectored(&mut empty_vecs).unwrap(), 0);

    // Nonblocking idle stream: zero-length reads return Ok(0) rather than
    // WouldBlock, while a non-empty read still reports WouldBlock.
    client.set_nonblocking(true).unwrap();
    assert_eq!(client.read(&mut []).unwrap(), 0);
    assert_eq!(client.peek(&mut []).unwrap(), 0);
    assert_eq!(client.read_vectored(&mut []).unwrap(), 0);
    assert_eq!(client.read_vectored(&mut empty_vecs).unwrap(), 0);
    assert_eq!(
        client.read(&mut [0u8; 1]).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    assert_eq!(
        client.peek(&mut [0u8; 1]).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );

    // With payload queued, zero-length reads/peeks must leave every byte intact.
    client.set_nonblocking(false).unwrap();
    server.write_all(b"abc").unwrap();
    let mut probe = [0u8; 3];
    assert_eq!(client.peek(&mut probe[..1]).unwrap(), 1);
    assert_eq!(client.read(&mut []).unwrap(), 0);
    assert_eq!(client.peek(&mut []).unwrap(), 0);
    assert_eq!(client.read_vectored(&mut empty_vecs).unwrap(), 0);
    client.read_exact(&mut probe).unwrap();
    assert_eq!(&probe, b"abc");

    println!("test_empty_reads() PASS");
}

pub(crate) fn test_ipv6() {
    const N: usize = 1024 * 1024 * 3 + 1001;

    let done_reading = AtomicBool::new(false);
    let listener = std::net::TcpListener::bind("[::1]:333").unwrap();

    std::thread::scope(|s| {
        s.spawn(|| {
            let (mut server, _) = listener.accept().unwrap();

            let mut buf = [0_u8; 1024];
            #[allow(clippy::needless_range_loop)]
            #[allow(clippy::manual_slice_fill)]
            for pos in 0..buf.len() {
                buf[pos] = (pos & 255) as u8;
            }

            let mut total_written = 0;
            while total_written < N {
                server.write_all(&buf).unwrap();
                total_written += buf.len();
            }

            // If we drop `server` now, some of the queued TX bytes
            // may get dropped.
            while !done_reading.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        });

        let mut client = std::net::TcpStream::connect("[::1]:333").unwrap();
        let mut buf = [0_u8; 1024];
        let mut total_received = 0;
        while total_received < N {
            let sz = client.read(&mut buf).unwrap();
            assert!(sz > 0);
            #[allow(clippy::needless_range_loop)]
            for pos in 0..sz {
                assert_eq!(buf[pos], ((total_received + pos) & 255) as u8);
            }
            total_received += sz;
        }

        done_reading.store(true, Ordering::Relaxed);
    });

    // Wrap the output in sleeps to avoid debug console output mangling.
    std::thread::sleep(std::time::Duration::from_millis(10));
    println!("test_ipv6() PASS");
    std::thread::sleep(std::time::Duration::from_millis(10));
}

// A blocking write with SO_SNDTIMEO against a peer that never reads makes
// partial progress while the pipeline has room, then returns Err(TimedOut)
// once every buffer fills -- a deterministic zero-progress stall. A peer
// that frees room before the deadline may instead keep writes progressing;
// the stop-and-go case below exercises stalls longer than SO_SNDTIMEO. The
// peer stays silent until released, then drains to EOF so the scope join can
// never strand on it.
fn test_write_timeout() {
    let listener = std::net::TcpListener::bind("127.0.0.1:3335").unwrap();
    let release = Arc::new(AtomicBool::new(false));

    std::thread::scope(|s| {
        let release_ref = &release;
        s.spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            // Read nothing until released: the writer's pipeline fills and
            // its write times out.
            while !release_ref.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(10));
            }
            let mut sink = [0_u8; 4096];
            loop {
                match conn.read(&mut sink) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        });

        let mut client = std::net::TcpStream::connect("127.0.0.1:3335").unwrap();
        client
            .set_write_timeout(Some(Duration::from_millis(100)))
            .unwrap();

        let chunk = [0xa5_u8; 16 * 1024];
        let mut sent = 0_usize;
        let mut hit_timeout = false;
        for _ in 0..4096 {
            match std::io::Write::write(&mut client, &chunk) {
                Ok(n) => {
                    assert!(n > 0, "write returned Ok(0)");
                    sent += n;
                }
                Err(e) => {
                    assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
                    hit_timeout = true;
                    break;
                }
            }
        }
        assert!(hit_timeout, "write never timed out against a silent peer");
        assert!(sent > 0, "no partial progress before the timeout");

        // Release the peer and close so it drains to EOF and returns.
        release.store(true, Ordering::Release);
        let _ = client.shutdown(std::net::Shutdown::Write);
    });

    std::thread::sleep(Duration::from_millis(10));
    println!("test_write_timeout() PASS");
    std::thread::sleep(Duration::from_millis(10));
}

// One backpressure exchange: bulk-write `N` bytes to a deliberately slow
// reader (forcing send-queue backpressure), then shutdown(Write). Returns
// (bytes the reader received, whether every received byte was correct). A
// correct stack yields (N, true): shutdown must drain the accepted send queue
// before FIN, so the reader sees every acknowledged byte then a clean EOF.
// `port` differs per call so a lingering socket from the previous iteration
// cannot collide on rebind.
fn run_write_backpressure_once(port: u16, n: usize) -> (usize, bool) {
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    let received = Arc::new(AtomicUsize::new(0));
    let ok = Arc::new(AtomicBool::new(true));

    std::thread::scope(|s| {
        let received_ref = &received;
        let ok_ref = &ok;
        s.spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buf = [0_u8; 4096];
            let mut total = 0_usize;
            loop {
                match conn.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        for (pos, b) in buf[..n].iter().enumerate() {
                            if *b != ((total + pos) & 255) as u8 {
                                ok_ref.store(false, Ordering::Release);
                            }
                        }
                        total += n;
                        // Slow consumer: keep the writer's send queue full.
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => {
                        ok_ref.store(false, Ordering::Release);
                        break;
                    }
                }
            }
            received_ref.store(total, Ordering::Release);
        });

        let mut client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let mut chunk = [0_u8; 64 * 1024];
        let mut sent = 0_usize;
        while sent < n {
            for (pos, b) in chunk.iter_mut().enumerate() {
                *b = ((sent + pos) & 255) as u8;
            }
            let want = (n - sent).min(chunk.len());
            match std::io::Write::write(&mut client, &chunk[..want]) {
                Ok(w) => {
                    assert!(w > 0, "write returned Ok(0)");
                    sent += w;
                }
                Err(e) => panic!("unexpected write error: {e:?}"),
            }
        }
        client.shutdown(std::net::Shutdown::Write).unwrap();
    });

    (received.load(Ordering::Acquire), ok.load(Ordering::Acquire))
}

// Bulk write to a slow reader forces send-queue backpressure -- the write
// future's retract-and-recopy path -- with no write timeout set, so writes
// block until they progress. Every byte must arrive exactly once and in
// order: a double-count or a loss in that path is the bug being hunted. A
// lost backpressure wake would hang here (the watchdog flags it), not fail.
fn test_write_backpressure_integrity() {
    const N: usize = 2 * 1024 * 1024;
    let (received, ok) = run_write_backpressure_once(3338, N);
    assert!(ok, "reader saw wrong bytes");
    assert_eq!(received, N, "byte count mismatch");

    std::thread::sleep(Duration::from_millis(10));
    println!("test_write_backpressure_integrity() PASS");
    std::thread::sleep(Duration::from_millis(10));
}

// Data arriving well before the deadline must complete a timed read
// immediately (the deadline rides the parker; the wake is the rx task's).
// The peer reads to EOF and returns, so it can never be stranded by a
// failed assertion in the client closure.
fn test_read_timeout_early_data() {
    let listener = std::net::TcpListener::bind("127.0.0.1:3336").unwrap();
    let elapsed = std::thread::scope(|s| {
        s.spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            std::thread::sleep(Duration::from_millis(100));
            let _ = std::io::Write::write_all(&mut conn, b"hello");
            // Block until the client closes, then return (no flag spin).
            let mut sink = [0_u8; 8];
            let _ = conn.read(&mut sink);
        });

        let mut client = std::net::TcpStream::connect("127.0.0.1:3336").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let start = std::time::Instant::now();
        let mut buf = [0_u8; 64];
        let n = client.read(&mut buf).unwrap();
        let elapsed = start.elapsed();
        assert_eq!(&buf[..n], b"hello");
        // Dropping the client closes it, releasing the peer's read.
        elapsed
    });

    assert!(elapsed < Duration::from_secs(4));
    std::thread::sleep(Duration::from_millis(10));
    println!("test_read_timeout_early_data() PASS");
    std::thread::sleep(Duration::from_millis(10));
}

// Two threads blocking-read one stream through dup'd FDs (try_clone).
// Every byte goes to exactly one reader, and at EOF BOTH must wake and
// see Ok(0) - the wake-all-and-recheck contract of the stream's waker
// list. A lost wake strands a reader forever (the watchdog would flag
// the hang).
fn test_concurrent_readers() {
    const N: usize = 1024 * 1024;
    let listener = std::net::TcpListener::bind("127.0.0.1:3337").unwrap();
    let done = AtomicBool::new(false);

    let bad = AtomicBool::new(false);
    let sum = std::thread::scope(|s| {
        let done_ref = &done;
        s.spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let buf = [0xa5_u8; 8192];
            let mut written = 0_usize;
            while written < N {
                let n = (N - written).min(buf.len());
                if std::io::Write::write_all(&mut conn, &buf[..n]).is_err() {
                    return;
                }
                written += n;
            }
            let _ = conn.shutdown(std::net::Shutdown::Write);
            // Hold the connection open until both readers hit EOF, then
            // return; never blocks on an assertion's outcome.
            while !done_ref.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(10));
            }
        });

        let client = std::net::TcpStream::connect("127.0.0.1:3337").unwrap();
        let client2 = client.try_clone().unwrap();

        let bad_ref = &bad;
        let reader = move |mut conn: std::net::TcpStream| {
            move || -> usize {
                let mut buf = [0_u8; 4096];
                let mut total = 0_usize;
                loop {
                    match conn.read(&mut buf) {
                        Ok(0) => return total,
                        Ok(n) => {
                            if !buf[..n].iter().all(|b| *b == 0xa5) {
                                bad_ref.store(true, Ordering::Release);
                            }
                            total += n;
                        }
                        Err(_) => {
                            bad_ref.store(true, Ordering::Release);
                            return total;
                        }
                    }
                }
            }
        };
        let r1 = s.spawn(reader(client));
        let r2 = s.spawn(reader(client2));
        let sum = r1.join().unwrap() + r2.join().unwrap();
        // Both readers reached EOF; release the writer thread.
        done.store(true, Ordering::Release);
        sum
    });

    assert!(
        !bad.load(Ordering::Acquire),
        "reader saw wrong bytes or errored"
    );
    assert_eq!(sum, N, "concurrent readers lost or duplicated bytes");
    std::thread::sleep(Duration::from_millis(10));
    println!("test_concurrent_readers() PASS");
    std::thread::sleep(Duration::from_millis(10));
}

// A timeout storm during a live transfer: the peer drains stop-and-go, so the
// client's pipeline repeatedly fills during stalls and its short-timeout writes
// alternate between short writes on backpressure (Ok(n)) and zero-progress
// timeouts (Err(TimedOut), retried) that drop pending write futures. Every byte
// must still arrive exactly once and in order: a drop that lost or double-counted
// bytes trips the order check, and a lost backpressure wake would hang (the
// watchdog flags it).
fn test_timeout_storm_during_transfer() {
    const N: usize = 1024 * 1024;
    let listener = std::net::TcpListener::bind("127.0.0.1:3339").unwrap();
    let received = Arc::new(AtomicUsize::new(0));
    let ok = Arc::new(AtomicBool::new(true));

    std::thread::scope(|s| {
        let received_ref = &received;
        let ok_ref = &ok;
        s.spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buf = [0_u8; 4096];
            let mut total = 0_usize;
            while total < N {
                match conn.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        for (pos, b) in buf[..n].iter().enumerate() {
                            if *b != ((total + pos) & 255) as u8 {
                                ok_ref.store(false, Ordering::Release);
                            }
                        }
                        total += n;
                        // Stall longer than the client's write timeout so the
                        // pipeline fills and storms the client's write futures.
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => {
                        ok_ref.store(false, Ordering::Release);
                        break;
                    }
                }
            }
            received_ref.store(total, Ordering::Release);
        });

        let mut client = std::net::TcpStream::connect("127.0.0.1:3339").unwrap();
        client
            .set_write_timeout(Some(Duration::from_millis(2)))
            .unwrap();

        let mut chunk = [0_u8; 8192];
        let mut sent = 0_usize;
        let mut timeouts = 0_usize;
        while sent < N {
            for (pos, b) in chunk.iter_mut().enumerate() {
                *b = ((sent + pos) & 255) as u8;
            }
            let want = (N - sent).min(chunk.len());
            match std::io::Write::write(&mut client, &chunk[..want]) {
                Ok(n) => {
                    assert!(n > 0, "write returned Ok(0)");
                    sent += n;
                }
                Err(e) => {
                    assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
                    timeouts += 1;
                }
            }
        }
        client.shutdown(std::net::Shutdown::Write).unwrap();
        // The storm premise -- writer outpaces reader, so the send queue fills
        // and a 2ms write hits a zero-progress timeout -- only holds when the
        // writer runs at full speed. Under --under-load the writer is itself
        // starved of CPU, so the (deliberately slow) reader keeps the queue
        // drained and no write times out. That is a coverage assumption, not a
        // correctness property; the integrity checks below still run in both
        // modes. Require a timeout only when the writer isn't CPU-starved.
        assert!(
            timeouts > 0 || crate::under_load(),
            "the storm produced no zero-progress timeout"
        );
    });

    assert!(ok.load(Ordering::Acquire), "peer saw wrong bytes");
    assert_eq!(received.load(Ordering::Acquire), N, "byte count mismatch");
    std::thread::sleep(Duration::from_millis(10));
    println!("test_timeout_storm_during_transfer() PASS");
    std::thread::sleep(Duration::from_millis(10));
}

/// Every frame the virtio device delivered this boot passed the driver's RX
/// header validation and the netstack's checksum policy.
///
/// systest arrives over ssh, so by the time it runs the device has delivered
/// thousands of ordinary frames. The driver counts (and re-posts the buffer
/// of) every completion it rejects instead of delivering it, so a validation
/// rule that is wrong about what the host actually writes surfaces here as a
/// nonzero counter rather than as silently lost traffic.
///
/// The checksum counter is the same check for the per-frame verdict: the
/// netstack now verifies every frame the device did not vouch for, so a
/// verdict that is wrong about which frames carry a complete checksum shows up
/// here instead of as a connection that mysteriously stalls.
fn test_device_rx_validation() {
    let received = read_sys_io_metric("net.device.rx_packets");
    assert!(received > 0, "the virtio device delivered no frames");
    assert_eq!(
        read_sys_io_metric("net.device.rx_dropped"),
        0,
        "the virtio driver rejected receive completions ({received} frames delivered)"
    );
    assert_eq!(
        read_sys_io_metric("net.rx.csum_failed"),
        0,
        "the netstack dropped frames on checksum verification \
         ({received} frames delivered)"
    );

    println!("-- test_device_rx_validation() PASS");
}

/// Ordinary traffic never needs more neighbors than the cache holds.
///
/// An ARP request or a neighbor solicitation is unsolicited -- any peer on the
/// segment can send one -- so it may take a free slot or refresh a mapping but
/// may never displace one; without that rule a handful of forged requests
/// flushes every legitimate mapping, the gateway included. The counter is what
/// says the rule never fires on real traffic: systest arrives over ssh, so the
/// VM has already resolved and used its gateway by the time this runs.
fn test_neighbor_admission() {
    let received = read_sys_io_metric("net.device.rx_packets");
    assert!(received > 0, "the virtio device delivered no frames");
    assert_eq!(
        read_sys_io_metric("net.neighbor.admission_refused"),
        0,
        "the netstack refused neighbor mappings a full cache could not hold \
         ({received} frames delivered)"
    );

    println!("-- test_neighbor_admission() PASS");
}

/// A host absent from systest's dedicated tap must fail at neighbor discovery,
/// not leave an active open retrying until its caller-supplied deadline.
pub fn test_unresolved_neighbor_fails_connect() {
    let absent = "192.168.4.254:9".parse().unwrap();
    let err = std::net::TcpStream::connect_timeout(&absent, Duration::from_secs(2)).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::NotConnected);

    println!("-- test_unresolved_neighbor_fails_connect() PASS");
}

// `O_NONBLOCK` and `SO_*TIMEO` belong to the open file description, so two FDs
// from one `try_clone` share them. That is why they live on the vdso's
// `RtTcpStream` -- the object the FD table shares between dups -- rather than
// on the native stream or per descriptor, and nothing else in the suite pins
// it. Each flag is both *read back* through the other FD and *acted on*
// through it, because the getter and the blocking path are separate readers
// and only the second one is the behavior.
//
// The accepted stream's inherited `O_NONBLOCK` is pinned here too. Motor's
// accept copies the listener's flag into the stream it returns, and mio's
// Motor shim depends on that: it marks only the listener, so a stream that did
// not inherit would block tokio's reactor. That copy moved into the vdso with
// the flag, which is what makes it this test's second claim.
fn test_tcp_dup_shares_posix_flags() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let s1 = std::net::TcpStream::connect(addr).unwrap();
    // Held so the reads below block on an idle connection rather than see EOF.
    let peer = listener.accept().unwrap().0;
    let s2 = s1.try_clone().unwrap();
    let buf = &mut [0_u8; 64];

    // The inherited flag is a copy, so both of its values have to be pinned.
    // This listener is blocking, so its accepted stream must be too: a stream
    // that came back nonblocking regardless of the listener would satisfy the
    // nonblocking half at the end of this test and still be wrong.
    peer.set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    assert_eq!(
        (&peer).read(buf).err().unwrap().kind(),
        std::io::ErrorKind::TimedOut,
        "a stream accepted from a blocking listener was nonblocking"
    );

    assert!(s2.read_timeout().unwrap().is_none());
    assert!(s2.write_timeout().unwrap().is_none());

    let timo = Duration::from_millis(1);
    s1.set_read_timeout(Some(timo)).unwrap();
    s1.set_write_timeout(Some(timo)).unwrap();
    assert_eq!(timo, s2.read_timeout().unwrap().unwrap());
    assert_eq!(timo, s2.write_timeout().unwrap().unwrap());
    assert_eq!(
        (&s2).read(buf).err().unwrap().kind(),
        std::io::ErrorKind::TimedOut,
        "a receive timeout set on one FD did not bound a read on its dup"
    );

    s2.set_read_timeout(None).unwrap();
    assert!(s1.read_timeout().unwrap().is_none());

    // A deadline stays set here only so that an unshared `O_NONBLOCK` fails the
    // assertion below instead of hanging: the blocking path consults the flag
    // first, so a shared one returns WouldBlock at once and an unshared one
    // gets as far as parking and comes back TimedOut.
    s1.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    s1.set_nonblocking(true).unwrap();
    assert_eq!(
        (&s2).read(buf).err().unwrap().kind(),
        std::io::ErrorKind::WouldBlock,
        "O_NONBLOCK set on one FD did not reach its dup"
    );

    listener.set_nonblocking(true).unwrap();
    let client = std::net::TcpStream::connect(addr).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let accepted = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "a connected peer never became acceptable"
                );
                std::thread::yield_now();
            }
            Err(err) => panic!("accept failed: {err:?}"),
        }
    };
    // Bounded for the same reason as the dup above: without a deadline, a
    // stream that failed to inherit the flag parks forever and the regression
    // arrives as a harness timeout instead of an assertion.
    accepted
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    assert_eq!(
        (&accepted).read(buf).err().unwrap().kind(),
        std::io::ErrorKind::WouldBlock,
        "an accepted stream did not inherit its listener's O_NONBLOCK"
    );
    drop(client);

    println!("test_tcp_dup_shares_posix_flags() PASS");
}

// A listener's only POSIX flag is `O_NONBLOCK`, and it belongs to the open file
// description just as the stream's do, so two FDs from one `try_clone` share
// it. That is why it lives on the vdso's `RtTcpListener` rather than on the
// native listener, and nothing else in the suite pins it. Both of its values
// are pinned, because a build that ignored the flag in one direction would
// still satisfy the other half.
//
// The flag is checked through what reads it rather than through a getter: the
// accept path, the stream it hands back, and `listen()`, which the ABI accepts
// only for a nonblocking descriptor.
fn test_tcp_listener_dup_shares_posix_flags() {
    use std::os::fd::AsRawFd;

    let l1 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l1.local_addr().unwrap();
    let l2 = l1.try_clone().unwrap();
    let buf = &mut [0_u8; 64];

    // Blocking, which is the state a fresh listener starts in: a stream
    // accepted through the dup must be blocking too. Deliberately first, while
    // no async accept is armed, so this accept answers from its own request.
    let client = std::net::TcpStream::connect(addr).unwrap();
    let accepted = l2.accept().unwrap().0;
    accepted
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    assert_eq!(
        (&accepted).read(buf).err().unwrap().kind(),
        std::io::ErrorKind::TimedOut,
        "a stream accepted from a blocking listener was nonblocking"
    );
    drop(accepted);
    drop(client);

    // Set through one FD, read through the other. `listen()` is checked first
    // because it is the one reader that answers without waiting: an unshared
    // flag fails it here, rather than parking the accept below on a listener
    // nothing is connecting to.
    l1.set_nonblocking(true).unwrap();
    assert_eq!(
        moto_rt::net::listen(l2.as_raw_fd(), 8),
        Ok(()),
        "O_NONBLOCK set on one listener FD did not reach its dup"
    );
    assert_eq!(
        l2.accept().err().unwrap().kind(),
        std::io::ErrorKind::WouldBlock,
        "the accept path did not read the O_NONBLOCK its dup was told"
    );

    let client = std::net::TcpStream::connect(addr).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let accepted = loop {
        match l2.accept() {
            Ok((stream, _)) => break stream,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "a connected peer never became acceptable"
                );
                std::thread::yield_now();
            }
            Err(err) => panic!("accept failed: {err:?}"),
        }
    };
    // Bounded for the same reason the dup assertions above are: without a
    // deadline, a stream that failed to inherit the flag parks forever and the
    // regression arrives as a harness timeout instead of an assertion.
    accepted
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    assert_eq!(
        (&accepted).read(buf).err().unwrap().kind(),
        std::io::ErrorKind::WouldBlock,
        "a stream accepted through a dup did not inherit O_NONBLOCK"
    );
    drop(client);

    // Clearing it reaches the dup too, which `listen()` states for the same
    // reason: a blocking descriptor has no accept queue for it to arm.
    l2.set_nonblocking(false).unwrap();
    assert_eq!(
        moto_rt::net::listen(l1.as_raw_fd(), 8),
        Err(moto_rt::Error::InvalidArgument),
        "O_NONBLOCK cleared on one listener FD did not reach its dup"
    );

    println!("test_tcp_listener_dup_shares_posix_flags() PASS");
}

// A blocking `accept()` must not be starved by an accept request the listener
// already had outstanding. sys-io answers the oldest request, which need not be
// the one this caller posted, so a caller keyed to its own request used to wait
// for a *second* connection that nothing was going to make. Callers should not
// mix the two modes on one listener, but the failure was a silent hang, so it
// is pinned rather than left to be rediscovered.
fn test_blocking_accept_is_not_starved() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    // Arms the async accept backlog and then puts the descriptor back to
    // blocking: the armed request outlives the flag that created it.
    listener.set_nonblocking(true).unwrap();
    listener.set_nonblocking(false).unwrap();

    // The accept runs on its own thread so that starvation fails this
    // assertion instead of hanging the suite until the harness times out.
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let accepting = std::thread::spawn(move || {
        let accepted = listener.accept();
        let _ = done_tx.send(());
        accepted
    });

    let client = std::net::TcpStream::connect(addr).unwrap();
    assert!(
        done_rx.recv_timeout(Duration::from_secs(5)).is_ok(),
        "a blocking accept was starved by the listener's own outstanding accept"
    );
    let (accepted, peer) = accepting.join().unwrap().unwrap();
    assert_eq!(peer.ip(), client.local_addr().unwrap().ip());
    drop(accepted);
    drop(client);

    println!("test_blocking_accept_is_not_starved() PASS");
}

// A socket its client drops without ever writing a byte closes gracefully
// with FIN (clean EOF and no SO_ERROR, including across a concurrent
// nonblocking connect), while subsequent peer payload hitting that orphaned
// socket still triggers a prompt RST via `RxClosure::Orphaned` instead of
// stalling for `DEFAULT_LINGER_MS`.
//
// Bounded rather than open-ended: the failure this guards against is either a
// spurious reset on read/connect or a write stall for the orphan linger.
fn test_write_to_dropped_peer_fails_fast() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let peer = std::thread::spawn(move || {
        let (conn, _) = listener.accept().unwrap();
        drop(conn); // Never read a byte, never wrote one.
    });

    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    peer.join().unwrap();

    // Clean EOF from peer's FIN, with no pending socket error.
    assert_eq!(stream.read(&mut [0_u8; 1]).unwrap(), 0);
    assert!(stream.take_error().unwrap().is_none());

    // Without this a blocking write parks inside the kernel once the send
    // buffer fills, and a stall arrives as a hang rather than as this
    // assertion.
    stream
        .set_write_timeout(Some(Duration::from_millis(200)))
        .unwrap();

    let buf = [0_u8; 4096];
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        match stream.write(&buf) {
            Ok(_) => assert!(
                std::time::Instant::now() < deadline,
                "writing to a dropped peer kept succeeding: orphaned peer did not reset"
            ),
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut =>
            {
                assert!(
                    std::time::Instant::now() < deadline,
                    "writing to a dropped peer never failed: its data was absorbed for the linger"
                );
            }
            Err(err) => {
                assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
                assert_eq!(
                    err.raw_os_error(),
                    Some(i32::from(moto_rt::E_CONNECTION_RESET))
                );
                break;
            }
        }
    }

    // Concurrent nonblocking connect racing an acceptor that immediately drops
    // the 0-TX-byte socket: must observe clean EOF and no SO_ERROR, while
    // writing subsequent payload still trips ConnectionReset promptly.
    const ITERS: usize = 16;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let peer = std::thread::spawn(move || {
        for _ in 0..ITERS {
            let (conn, _) = listener.accept().unwrap();
            drop(conn);
        }
    });

    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let (client, driver_task) = crate::net_harness::host_channel().await;
        let keeper = client.try_reserve().unwrap();
        for iter in 0..ITERS {
            let reserve_deadline = std::time::Instant::now() + Duration::from_secs(5);
            let reservation = loop {
                match client.try_reserve() {
                    Ok(res) => break res,
                    Err(_) => {
                        assert!(
                            std::time::Instant::now() < reserve_deadline,
                            "timed out reserving channel slot on iteration {iter}"
                        );
                        moto_sdk::async_runtime::sleep(Duration::from_millis(1)).await;
                    }
                }
            };
            let stream =
                NativeTcpStream::connect_nonblocking_reserved(reservation, &addr, None, None)
                    .unwrap();
            assert!(
                crate::net_harness::bounded(stream.writable(), 5).await,
                "nonblocking connect {iter} did not complete"
            );
            assert_eq!(stream.take_error(), moto_rt::E_OK);
            let mut byte = [0_u8; 1];
            let mut bufs: [&mut [u8]; 1] = [&mut byte];
            let read_res =
                crate::net_harness::bounded_output(stream.read_future(&mut bufs, false), 5)
                    .await
                    .expect("nonblocking connect read timed out");
            assert_eq!(read_res, Ok(0));
            assert_eq!(stream.take_error(), moto_rt::E_OK);

            if iter == 0 {
                let payload = [0x55_u8; 4096];
                let bufs: [&[u8]; 1] = [&payload];
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                loop {
                    let res = crate::net_harness::bounded_output(stream.write_future(&bufs), 2)
                        .await
                        .expect("write to dropped 0-TX peer stalled");
                    match res {
                        Ok(_) => assert!(std::time::Instant::now() < deadline),
                        Err(err) => {
                            assert_eq!(err, moto_rt::E_CONNECTION_RESET);
                            break;
                        }
                    }
                }
            }
            drop(stream);
        }
        drop(keeper);
        crate::net_harness::drain_host_channel(client, driver_task).await;
    });
    peer.join().unwrap();

    println!("test_write_to_dropped_peer_fails_fast() PASS");
}

/// Writing to a peer that closed gracefully (FIN, not abort) is answered
/// with an RST: the peer's reader is gone for good, so the writer must see
/// a reset promptly, not a zero-window stall for the peer's linger. Covers
/// both orphaning paths: a full close and a shutdown(Both) that keeps the
/// fd alive.
fn test_write_after_peer_graceful_close_resets() {
    fn write_until_reset(stream: &mut std::net::TcpStream, context: &str) {
        // Without this a blocking write parks inside the kernel once the
        // send buffer fills, and a stall arrives as a hang rather than as
        // the assertions below.
        stream
            .set_write_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let buf = [0_u8; 4096];
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            match stream.write(&buf) {
                Ok(_) => assert!(
                    std::time::Instant::now() < deadline,
                    "{context}: writes kept succeeding; data after FIN was absorbed"
                ),
                Err(err)
                    if err.kind() == std::io::ErrorKind::WouldBlock
                        || err.kind() == std::io::ErrorKind::TimedOut =>
                {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "{context}: writes never failed; data after FIN was absorbed"
                    );
                }
                Err(err) => {
                    // The reset cause is plumbed end to end (netstack flag,
                    // event args_32[1], moto-io peer_reset()) and the
                    // toolchain's moto-rt knows E_CONNECTION_RESET (22), so
                    // the claim is the exact code, not just promptness.
                    assert_eq!(
                        err.raw_os_error(),
                        Some(i32::from(moto_rt::E_CONNECTION_RESET)),
                        "{context}: unexpected error: {err:?}"
                    );
                    assert_eq!(
                        err.kind(),
                        std::io::ErrorKind::ConnectionReset,
                        "{context}: unexpected error kind: {err:?}"
                    );
                    break;
                }
            }
        }
    }

    // Exchange a byte each way before graceful close, leaving nothing unread
    // on the peer.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let peer = std::thread::spawn(move || {
        let (mut conn, _) = listener.accept().unwrap();
        conn.write_all(b"x").unwrap();
        let mut byte = [0_u8; 1];
        conn.read_exact(&mut byte).unwrap();
        drop(conn);
    });
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    let mut byte = [0_u8; 1];
    stream.read_exact(&mut byte).unwrap();
    stream.write_all(b"y").unwrap();
    peer.join().unwrap();
    // EOF first: the FIN is in, the peer socket is orphaned in FIN-WAIT.
    assert_eq!(stream.read(&mut byte).unwrap(), 0);
    write_until_reset(&mut stream, "close");

    // Same, via shutdown(Both) with the fd held open: only the shutdown
    // speaks for the reader being gone.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (hold_tx, hold_rx) = std::sync::mpsc::channel::<()>();
    let peer = std::thread::spawn(move || {
        let (mut conn, _) = listener.accept().unwrap();
        conn.write_all(b"x").unwrap();
        let mut byte = [0_u8; 1];
        conn.read_exact(&mut byte).unwrap();
        conn.shutdown(std::net::Shutdown::Both).unwrap();
        let _ = hold_rx.recv();
        drop(conn);
    });
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    let mut byte = [0_u8; 1];
    stream.read_exact(&mut byte).unwrap();
    stream.write_all(b"y").unwrap();
    assert_eq!(stream.read(&mut byte).unwrap(), 0);
    write_until_reset(&mut stream, "shutdown(Both)");
    hold_tx.send(()).unwrap();
    peer.join().unwrap();

    println!("test_write_after_peer_graceful_close_resets() PASS");
}

fn test_read_after_peer_reset_reports_error() {
    use std::os::fd::AsRawFd;

    fn connected_pair() -> (std::net::TcpStream, std::net::TcpStream) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        (client, peer)
    }

    fn abort(peer: std::net::TcpStream) {
        moto_rt::net::set_linger(peer.as_raw_fd(), Some(Duration::ZERO)).unwrap();
        drop(peer);
    }

    fn assert_reset(result: std::io::Result<usize>, context: &str) {
        let err = result.expect_err(context);
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset, "{context}");
        assert_eq!(
            err.raw_os_error(),
            Some(i32::from(moto_rt::E_CONNECTION_RESET)),
            "{context}"
        );
    }

    fn wait_for_reset(stream: &mut std::net::TcpStream) {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            match stream.write(b"x") {
                Ok(_) => assert!(
                    std::time::Instant::now() < deadline,
                    "peer reset did not reach the write path"
                ),
                Err(err)
                    if err.kind() == std::io::ErrorKind::WouldBlock
                        || err.kind() == std::io::ErrorKind::TimedOut =>
                {
                    assert!(std::time::Instant::now() < deadline);
                }
                Err(err) => {
                    assert_reset(Err(err), "peer reset synchronization");
                    return;
                }
            }
        }
    }

    let (mut client, peer) = connected_pair();
    abort(peer);
    assert_reset(client.read(&mut [0_u8; 1]), "immediate peer reset");

    let (mut client, mut peer) = connected_pair();
    client
        .set_write_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    peer.write_all(b"x").unwrap();
    let mut byte = [0_u8; 1];
    assert_eq!(client.peek(&mut byte).unwrap(), 1);
    assert_eq!(&byte, b"x");
    abort(peer);
    wait_for_reset(&mut client);
    byte = [0_u8; 1];
    client.read_exact(&mut byte).unwrap();
    assert_eq!(&byte, b"x");
    assert_reset(client.read(&mut byte), "peer reset after queued data");

    let (mut client, peer) = connected_pair();
    client.shutdown(std::net::Shutdown::Read).unwrap();
    client
        .set_write_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    abort(peer);
    wait_for_reset(&mut client);
    assert_eq!(client.read(&mut byte).unwrap(), 0);

    println!("test_read_after_peer_reset_reports_error() PASS");
}

fn test_unread_prefetched_rx_resets_on_close() {
    const PAYLOAD: &[u8] = b"hello-world";
    const REPLY: &[u8] = b"reply";

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    // Return `(local, peer)` once `PAYLOAD` has been prefetched out of sys-io's
    // netstack socket into moto-sdk (`peek()` observes all `PAYLOAD.len()` bytes).
    let setup = || -> (std::net::TcpStream, std::net::TcpStream) {
        let local = std::net::TcpStream::connect(addr).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        local
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        peer.write_all(PAYLOAD).unwrap();

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut buf = [0_u8; PAYLOAD.len()];
        loop {
            let n = local.peek(&mut buf).unwrap();
            if n == PAYLOAD.len() {
                assert_eq!(&buf, PAYLOAD);
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for full peek ({n}/{})",
                PAYLOAD.len()
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        (local, peer)
    };

    let assert_peer_reset = |mut peer: std::net::TcpStream, context: &str| {
        let mut seen = 0_usize;
        let mut buf = [0_u8; REPLY.len() + 1];
        loop {
            match peer.read(&mut buf) {
                Ok(0) => panic!("{context}: expected ConnectionReset, got clean EOF"),
                Ok(n) => {
                    seen += n;
                    assert!(
                        seen <= REPLY.len(),
                        "{context}: read {seen} bytes past expected reply"
                    );
                }
                Err(err) => {
                    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset, "{context}");
                    assert_eq!(
                        err.raw_os_error(),
                        Some(i32::from(moto_rt::E_CONNECTION_RESET)),
                        "{context}"
                    );
                    return;
                }
            }
        }
    };

    // Case A: 0 bytes consumed (only peeked), writes response, closes -> RST.
    let (mut local, peer) = setup();
    local.write_all(REPLY).unwrap();
    drop(local);
    assert_peer_reset(peer, "peek-only unread RX");

    // Case B: partial read leaving trailing prefetched bytes unread -> RST.
    let (mut local, peer) = setup();
    let mut head = [0_u8; 5];
    local.read_exact(&mut head).unwrap();
    assert_eq!(&head, &PAYLOAD[..5]);
    local.write_all(REPLY).unwrap();
    drop(local);
    assert_peer_reset(peer, "partially-read prefetched RX");

    // Case C: shutdown(Read) discarding unread prefetched bytes -> RST.
    let (mut local, peer) = setup();
    local.shutdown(std::net::Shutdown::Read).unwrap();
    local.write_all(REPLY).unwrap();
    drop(local);
    assert_peer_reset(peer, "SHUT_RD with unread prefetched RX");

    // Case D: all bytes consumed (with and without shutdown(Read)) -> graceful FIN.
    for shut_rd in [false, true] {
        let (mut local, mut peer) = setup();
        let mut full = [0_u8; PAYLOAD.len()];
        local.read_exact(&mut full).unwrap();
        assert_eq!(&full, PAYLOAD);
        if shut_rd {
            local.shutdown(std::net::Shutdown::Read).unwrap();
        }
        local.write_all(REPLY).unwrap();
        drop(local);

        let mut reply = [0_u8; REPLY.len()];
        peer.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, REPLY);
        assert_eq!(peer.read(&mut [0_u8; 1]).unwrap(), 0);
    }

    drop(listener);
    wait_for_sockets_released(addr);
    println!("test_unread_prefetched_rx_resets_on_close() PASS");
}

fn test_late_reset_after_half_close_reports_so_error_and_poll_error() {
    use moto_rt::poll;
    use moto_sdk::sys_io::api_net::TcpState;
    use moto_sdk::sys_io::stats::TcpProtocolState;
    use std::os::fd::AsRawFd;

    const PAYLOAD_LEN: usize = 112 * 1024;
    let payload = vec![0x5a_u8; PAYLOAD_LEN];

    let open_pinned = |peer_fin: bool| {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        moto_rt::net::set_recv_buffer_size(listener.as_raw_fd(), 16 * 1024).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = std::net::TcpStream::connect(addr).unwrap();
        moto_rt::net::set_send_buffer_size(client.as_raw_fd(), 128 * 1024).unwrap();
        let (peer, _) = listener.accept().unwrap();
        if peer_fin {
            peer.shutdown(std::net::Shutdown::Write).unwrap();
            assert_eq!(client.read(&mut [0_u8; 1]).unwrap(), 0);
        }
        client.write_all(&payload).unwrap();
        (listener, client, peer)
    };

    let arm_poll = |client: &std::net::TcpStream| {
        let reg = poll::new().unwrap();
        poll::add(
            reg,
            client.as_raw_fd(),
            1,
            poll::POLL_READABLE | poll::POLL_WRITABLE,
        )
        .unwrap();
        let mut ev = poll::Event::default();
        let deadline = moto_rt::time::Instant::now() + Duration::from_secs(5);
        assert_eq!(poll::wait(reg, &mut ev, 1, Some(deadline)).unwrap(), 1);
        assert_eq!(ev.events & poll::POLL_ERROR, 0);
        assert!(client.take_error().unwrap().is_none());
        reg
    };

    // 1. CloseWait -> shutdown(Write) (LastAck) -> peer RST surfaces SO_ERROR + POLL_ERROR.
    // 2. shutdown(Write) + shutdown(Read) (FinWait1) -> peer RST surfaces SO_ERROR + POLL_ERROR.
    for (peer_fin, expected_proto) in [
        (true, TcpProtocolState::LastAck),
        (false, TcpProtocolState::FinWait1),
    ] {
        let (listener, mut client, peer) = open_pinned(peer_fin);
        let client_addr = client.local_addr().unwrap();
        let peer_addr = peer.local_addr().unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        if !peer_fin {
            client.shutdown(std::net::Shutdown::Read).unwrap();
        }
        wait_for_tcp_socket_state(
            client_addr,
            Some(peer_addr),
            TcpState::Closed,
            expected_proto,
        );
        let reg = arm_poll(&client);

        moto_rt::net::set_linger(peer.as_raw_fd(), Some(Duration::ZERO)).unwrap();
        drop(peer);

        let mut ev = poll::Event::default();
        let deadline = moto_rt::time::Instant::now() + Duration::from_secs(5);
        assert_eq!(poll::wait(reg, &mut ev, 1, Some(deadline)).unwrap(), 1);
        assert_ne!(ev.events & poll::POLL_ERROR, 0);

        let err = client.take_error().unwrap().expect("expected SO_ERROR");
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
        assert!(client.take_error().unwrap().is_none());
        if !peer_fin {
            assert_eq!(client.read(&mut [0_u8; 1]).unwrap(), 0);
        }

        poll::del(reg, client.as_raw_fd()).unwrap();
        moto_rt::fs::close(reg).unwrap();
        drop((client, listener));
        wait_for_sockets_released(client_addr);
        wait_for_sockets_released(peer_addr);
    }

    // 3. Orderly drain in LastAck -> Closed leaves SO_ERROR clear and raises no POLL_ERROR.
    let (listener, client, mut peer) = open_pinned(true);
    let client_addr = client.local_addr().unwrap();
    let peer_addr = peer.local_addr().unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    wait_for_tcp_socket_state(
        client_addr,
        Some(peer_addr),
        TcpState::Closed,
        TcpProtocolState::LastAck,
    );
    let reg = arm_poll(&client);

    let mut received = Vec::with_capacity(PAYLOAD_LEN);
    peer.read_to_end(&mut received).unwrap();
    assert_eq!(received.len(), PAYLOAD_LEN);

    wait_for_tcp_socket_state(
        client_addr,
        Some(peer_addr),
        TcpState::Closed,
        TcpProtocolState::Closed,
    );
    let mut ev = poll::Event::default();
    let now = moto_rt::time::Instant::now();
    assert_eq!(poll::wait(reg, &mut ev, 1, Some(now)).unwrap(), 0);
    assert!(client.take_error().unwrap().is_none());

    poll::del(reg, client.as_raw_fd()).unwrap();
    moto_rt::fs::close(reg).unwrap();
    // Peer initiated active close and is in TIME-WAIT; evict explicitly on
    // teardown so TIME-WAIT retention does not linger into later gauge tests.
    moto_rt::net::set_linger(peer.as_raw_fd(), Some(Duration::ZERO)).unwrap();
    drop((peer, client, listener));
    wait_for_sockets_released(client_addr);
    wait_for_sockets_released(peer_addr);
    println!("test_late_reset_after_half_close_reports_so_error_and_poll_error() PASS");
}

/// Backlog saturation, staying within the API's guarantees: fill the ready
/// queue exactly to the backlog (the pump stops donating), drain part of
/// it, and prove donations resume -- later connects complete and every
/// accepted stream is live. Overflowing the backlog would be refused by
/// design, so this never does.
fn test_backlog_saturation_liveness() {
    use std::os::fd::AsRawFd;

    const BACKLOG: usize = 4;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    // listen() only accepts a nonblocking listener; the accepts below want
    // the blocking path back.
    listener.set_nonblocking(true).unwrap();
    moto_rt::net::listen(listener.as_raw_fd(), BACKLOG as u32).unwrap();
    listener.set_nonblocking(false).unwrap();
    let addr = listener.local_addr().unwrap();

    let connect = || std::thread::spawn(move || std::net::TcpStream::connect(addr).unwrap());

    // Saturate: all BACKLOG connects complete without a single accept().
    let first: Vec<_> = (0..BACKLOG).map(|_| connect()).collect();
    let mut clients: Vec<_> = first.into_iter().map(|t| t.join().unwrap()).collect();

    // Drain half, then two more connects must complete: the pump resumed.
    let mut accepted = Vec::new();
    for _ in 0..2 {
        accepted.push(listener.accept().unwrap());
    }
    let second: Vec<_> = (0..2).map(|_| connect()).collect();
    clients.extend(second.into_iter().map(|t| t.join().unwrap()));

    for _ in 0..(BACKLOG - 2 + 2) {
        accepted.push(listener.accept().unwrap());
    }
    assert_eq!(accepted.len(), BACKLOG + 2);
    drop((accepted, clients, listener));
    println!("test_backlog_saturation_liveness() PASS");
}

/// Established sockets waiting for accept are independently bounded even
/// when the listener is driven through sys-io directly, with no vDSO backlog.
fn test_completed_accept_backlog_is_bounded() {
    use moto_sdk::sys_io::api_net;

    let per_listener_cap = completed_backlog_cap();

    let backlog_before = read_sys_io_metric("net.tcp.accept_backlog");
    let overflow_before = read_sys_io_metric("net.tcp.accept_overflow");
    let clients_before = read_sys_io_metric("net.active_clients");
    let listener_connection =
        moto_sdk::ipc::io_channel::ClientConnection::connect("sys-io").unwrap();
    wait_for_sys_io_metric("net.active_clients", |value| value == clients_before + 1);

    // The bound counts sockets, not bytes: the smallest encodable rings on
    // both ends keep the connections within a small guest's memory. A std
    // stream would take the default rings, so the held clients are raw.
    const RING_CODE: u8 = api_net::tcp_buf_size_to_code(32 * 1024);
    let small_rings = |msg: &mut moto_sdk::ipc::io_channel::Msg| {
        msg.payload.args_8_mut()[api_net::TCP_BUF_SIZE_POS_RX] = RING_CODE;
        msg.payload.args_8_mut()[api_net::TCP_BUF_SIZE_POS_TX] = RING_CODE;
    };

    let bind_addr = "127.0.0.1:0".parse().unwrap();
    let mut bind = api_net::bind_tcp_listener_request(&bind_addr, Some(per_listener_cap as u8));
    small_rings(&mut bind);
    listener_connection.send(bind).unwrap();
    let bind_resp = recv_raw_net_response(&listener_connection);
    bind_resp.status().unwrap();
    let listener_addr = api_net::get_socket_addr(&bind_resp.payload);

    for _ in 0..per_listener_cap {
        let mut connect = api_net::tcp_stream_connect_request(&listener_addr, 0);
        small_rings(&mut connect);
        listener_connection.send(connect).unwrap();
        recv_raw_net_response(&listener_connection)
            .status()
            .unwrap();
    }
    wait_for_sys_io_metric("net.tcp.accept_backlog", |value| {
        value == backlog_before + per_listener_cap as u64
    });

    let overflow = std::net::TcpStream::connect_timeout(&listener_addr, Duration::from_secs(2));
    wait_for_sys_io_metric("net.tcp.accept_overflow", |value| value > overflow_before);
    assert_eq!(
        read_sys_io_metric("net.tcp.accept_backlog"),
        backlog_before + per_listener_cap as u64
    );
    match overflow {
        Err(err) => assert!(matches!(
            err.kind(),
            std::io::ErrorKind::NotConnected | std::io::ErrorKind::ConnectionReset
        )),
        Ok(mut stream) => {
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            // The connect response can cross the abort notification: Motor's
            // first read then reports either the reset or its terminal EOF.
            // Data or a timeout would mean the overflow socket stayed alive.
            match stream.read(&mut [0_u8; 1]) {
                Ok(0) => {}
                Err(err) => assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset),
                Ok(count) => panic!("overflowing connection delivered {count} unexpected byte(s)"),
            }
        }
    }

    drop(listener_connection);
    wait_for_sys_io_metric("net.active_clients", |value| value == clients_before);
    wait_for_sys_io_metric("net.tcp.accept_backlog", |value| value == backlog_before);
    println!("test_completed_accept_backlog_is_bounded() PASS");
}

/// A raw IPC client writing against a stalled (zero-window) peer must be capped
/// at one subchannel's worth of queued TX pages in `TcpState::tx_queue`, with
/// excess single- and multi-page batches rejected cleanly without leaking
/// `IoPage`s or corrupting queued stream data.
fn test_tcp_tx_queue_is_bounded() {
    use moto_sdk::ipc::io_channel::{self, ClientConnection, IoPage, Msg, PAGE_SIZE};
    use moto_sdk::sys_io::api_net::{self, NetCmd};

    const MAX_PENDING_TX_PAGES: usize =
        io_channel::CHANNEL_PAGE_COUNT / (api_net::IO_SUBCHANNELS as usize);
    const RING_CODE: u8 = api_net::tcp_buf_size_to_code(32 * 1024);

    let clients_before = read_sys_io_metric("net.active_clients");
    let listener_conn = ClientConnection::connect("sys-io").unwrap();
    let client_conn = ClientConnection::connect("sys-io").unwrap();
    wait_for_sys_io_metric("net.active_clients", |value| value == clients_before + 2);

    let set_small_rings = |msg: &mut Msg| {
        msg.payload.args_8_mut()[api_net::TCP_BUF_SIZE_POS_RX] = RING_CODE;
        msg.payload.args_8_mut()[api_net::TCP_BUF_SIZE_POS_TX] = RING_CODE;
    };

    let mut bind_req = api_net::bind_tcp_listener_request(&"127.0.0.1:0".parse().unwrap(), Some(1));
    set_small_rings(&mut bind_req);
    listener_conn.send(bind_req).unwrap();
    let bind_resp = recv_raw_net_response(&listener_conn);
    bind_resp.status().unwrap();
    let (listener_id, listener_addr) = (
        bind_resp.handle,
        api_net::get_socket_addr(&bind_resp.payload),
    );

    let mut accept_req =
        api_net::accept_tcp_listener_request(listener_id, api_net::io_subchannel_mask(0));
    accept_req.id = 1;
    listener_conn.send(accept_req).unwrap();

    let mut connect_req = api_net::tcp_stream_connect_request(&listener_addr, 0);
    connect_req.id = 1;
    set_small_rings(&mut connect_req);
    client_conn.send(connect_req).unwrap();

    let connect_resp = recv_raw_net_response(&client_conn);
    connect_resp.status().unwrap();
    let client_handle = connect_resp.handle;

    let accept_resp = recv_raw_net_response(&listener_conn);
    accept_resp.status().unwrap();
    let server_handle = accept_resp.handle;

    let free_pages = || -> usize {
        let mut held = Vec::new();
        while let Ok(page) = client_conn.alloc_page(u64::MAX) {
            held.push(page);
        }
        held.len()
    };
    assert_eq!(free_pages(), io_channel::CHANNEL_PAGE_COUNT);

    let send_pages =
        |next_id: &mut u64, count: usize, tag: u8, mut record: Option<&mut Vec<u8>>| -> u64 {
            let id = *next_id;
            *next_id += 1;
            let mut alloc = |byte: u8| {
                let page = client_conn.alloc_page(u64::MAX).unwrap();
                page.bytes_mut().fill(byte);
                if let Some(buf) = record.as_deref_mut() {
                    buf.extend_from_slice(page.bytes());
                }
                page
            };
            let mut msg = if count == 1 {
                api_net::tcp_stream_tx_msg(client_handle, alloc(tag), PAGE_SIZE, 0)
            } else {
                let mut ids = [0_u16; api_net::TCP_TX_MAX_PAGES];
                for (i, slot) in ids[..count].iter_mut().enumerate() {
                    *slot = IoPage::into_u16(alloc(tag.wrapping_add(i as u8)));
                }
                api_net::tcp_stream_tx_multi_msg(
                    client_handle,
                    &ids[..count],
                    (count * PAGE_SIZE) as u32,
                    0,
                )
            };
            msg.id = id;
            client_conn.send(msg).unwrap();
            id
        };

    // Both TcpStreamTx and TcpStreamSetOption run inline in FIFO order on the
    // channel, so awaiting a setsockopt reply flushes every preceding TX error.
    let sync_barrier = |next_id: &mut u64| -> Vec<Msg> {
        let barrier_id = *next_id;
        *next_id += 1;
        let mut opt = Msg::new();
        opt.id = barrier_id;
        opt.command = NetCmd::TcpStreamSetOption as u16;
        opt.handle = client_handle;
        opt.payload.args_64_mut()[0] = api_net::TCP_OPTION_NODELAY;
        opt.payload.args_64_mut()[1] = 1;
        client_conn.send(opt).unwrap();

        let mut replies = Vec::new();
        loop {
            let resp = recv_raw_net_response(&client_conn);
            if resp.id == barrier_id {
                resp.status().unwrap();
                return replies;
            }
            replies.push(resp);
        }
    };

    let assert_tx_rejected = |errs: &[Msg], expected_ids: &[u64]| {
        assert_eq!(errs.len(), expected_ids.len());
        for (err, &expected_id) in errs.iter().zip(expected_ids) {
            assert_eq!(
                (err.id, err.command, err.handle, err.status),
                (
                    expected_id,
                    NetCmd::TcpStreamTx as u16,
                    client_handle,
                    moto_rt::E_INVALID_ARGUMENT
                )
            );
        }
    };

    // Phase 1: fill the peer's 16 KiB unadmitted RX floor ring (no TcpStreamRxAck
    // sent yet) plus the client's 32 KiB TX ring (48 KiB = 12 pages total).
    let mut next_id = 10_u64;
    let mut expected = Vec::new();
    send_pages(&mut next_id, 8, 0x10, Some(&mut expected));
    send_pages(&mut next_id, 4, 0x18, Some(&mut expected));
    assert!(sync_barrier(&mut next_id).is_empty());

    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while free_pages() < io_channel::CHANNEL_PAGE_COUNT {
        assert!(
            std::time::Instant::now() < deadline,
            "stalled waiting for rings to absorb initial 48 KiB; free={}",
            free_pages()
        );
        std::thread::sleep(Duration::from_millis(2));
    }

    // Phase 2: queue 12 pages, reject an 8-page batch (12 + 8 > 16) whole
    // without leaking pages, fill to 16, accept 0-byte TX, and flood 32 over-cap
    // single- and multi-page batches (144 pages beyond the cap).
    send_pages(&mut next_id, 8, 0x20, Some(&mut expected));
    send_pages(&mut next_id, 4, 0x28, Some(&mut expected));
    assert!(sync_barrier(&mut next_id).is_empty());
    assert_eq!(free_pages(), io_channel::CHANNEL_PAGE_COUNT - 12);

    let reject_multi = send_pages(&mut next_id, 8, 0xee, None);
    assert_tx_rejected(&sync_barrier(&mut next_id), &[reject_multi]);
    assert_eq!(free_pages(), io_channel::CHANNEL_PAGE_COUNT - 12);

    send_pages(&mut next_id, 4, 0x30, Some(&mut expected));
    let mut empty_msg = api_net::tcp_stream_tx_msg(
        client_handle,
        client_conn.alloc_page(u64::MAX).unwrap(),
        0,
        0,
    );
    empty_msg.id = next_id;
    next_id += 1;
    client_conn.send(empty_msg).unwrap();
    assert!(sync_barrier(&mut next_id).is_empty());
    let at_cap_free = io_channel::CHANNEL_PAGE_COUNT - MAX_PENDING_TX_PAGES;
    assert_eq!(free_pages(), at_cap_free);

    for _ in 0..8 {
        let ids = [
            send_pages(&mut next_id, 1, 0xdd, None),
            send_pages(&mut next_id, 8, 0xd0, None),
            send_pages(&mut next_id, 1, 0xdc, None),
            send_pages(&mut next_id, 8, 0xc0, None),
        ];
        assert_tx_rejected(&sync_barrier(&mut next_id), &ids);
        assert_eq!(free_pages(), at_cap_free);
    }

    // Phase 3: unstall peer, verify exact FIFO delivery with zero poison data,
    // verify all 16 queued IoPages return, then send one final page + SHUT_WR.
    let mut rx_ack = Msg::new();
    rx_ack.command = NetCmd::TcpStreamRxAck as u16;
    rx_ack.handle = server_handle;
    listener_conn.send(rx_ack).unwrap();

    let mut received = Vec::with_capacity(expected.len() + PAGE_SIZE);
    let recv_rx_or_eof = |out: &mut Vec<u8>| -> bool {
        let msg = recv_raw_net_response(&listener_conn);
        assert_eq!(msg.handle, server_handle);
        if msg.command == NetCmd::TcpStreamRx as u16 {
            let page = listener_conn
                .get_remote_page(msg.payload.shared_pages()[0])
                .unwrap();
            out.extend_from_slice(&page.bytes()[..msg.payload.args_64()[1] as usize]);
            false
        } else {
            assert_eq!(
                (
                    msg.command,
                    msg.payload.args_32()[0],
                    msg.payload.args_32()[1]
                ),
                (
                    NetCmd::EvtTcpStreamStateChanged as u16,
                    api_net::TcpState::WriteOnly as u32,
                    0
                )
            );
            true
        }
    };

    while received.len() < expected.len() {
        assert!(!recv_rx_or_eof(&mut received));
    }
    assert_eq!(received, expected);
    assert_eq!(free_pages(), io_channel::CHANNEL_PAGE_COUNT);

    send_pages(&mut next_id, 1, 0x99, Some(&mut expected));
    let mut shut_wr = Msg::new();
    shut_wr.id = next_id;
    shut_wr.command = NetCmd::TcpStreamSetOption as u16;
    shut_wr.handle = client_handle;
    shut_wr.payload.args_64_mut()[0] = api_net::TCP_OPTION_SHUT_WR;
    client_conn.send(shut_wr).unwrap();
    loop {
        let resp = recv_raw_net_response(&client_conn);
        if resp.id == next_id {
            resp.status().unwrap();
            break;
        }
        assert_eq!(resp.command, NetCmd::EvtTcpStreamStateChanged as u16);
    }

    while !recv_rx_or_eof(&mut received) {}
    assert_eq!(received, expected);
    assert_eq!(free_pages(), io_channel::CHANNEL_PAGE_COUNT);

    for (conn, handle) in [
        (&client_conn, client_handle),
        (&listener_conn, server_handle),
    ] {
        let mut close = Msg::new();
        close.command = NetCmd::TcpStreamClose as u16;
        close.handle = handle;
        close.flags = api_net::TCP_CLOSE_ABORT;
        conn.send(close).unwrap();
    }
    let mut drop_listener = Msg::new();
    drop_listener.command = NetCmd::TcpListenerDrop as u16;
    drop_listener.handle = listener_id;
    listener_conn.send(drop_listener).unwrap();

    drop((client_conn, listener_conn));
    wait_for_sys_io_metric("net.active_clients", |value| value == clients_before);
    wait_for_sockets_released(listener_addr);
    println!("test_tcp_tx_queue_is_bounded() PASS");
}

fn test_tcp_listener_close_wakes_accept_and_rebinds() {
    use std::os::fd::AsRawFd;
    use std::sync::Barrier;

    let listeners_before = read_sys_io_metric("net.tcp_listening_sockets");

    // 1. Closing the last listener FD while another thread is blocked inside
    // `accept()` (holding `Arc<RtTcpListener>`) must wake `accept()` with an
    // error AND synchronously free the port so an immediate re-bind succeeds
    // even before the blocked thread is joined.
    let mut woke_parked_accept = false;
    for attempt in 0..8 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let fd = listener.as_raw_fd();
        let ready = Barrier::new(2);

        let accept_res = std::thread::scope(|scope| {
            let acceptor = scope.spawn(|| {
                ready.wait();
                moto_rt::net::accept(fd)
            });
            ready.wait();
            std::thread::sleep(Duration::from_millis(5 * (attempt + 1)));
            drop(listener);
            // Must succeed immediately without waiting for `acceptor` to exit.
            let rebound = std::net::TcpListener::bind(addr).unwrap_or_else(|err| {
                panic!("attempt {attempt}: immediate rebind({addr}) failed: {err:?}")
            });
            let res = acceptor.join().unwrap();
            drop(rebound);
            res
        });

        match accept_res {
            Err(moto_rt::Error::NotConnected) => {
                woke_parked_accept = true;
                break;
            }
            Err(moto_rt::Error::BadHandle) => continue,
            Err(err) => panic!("unexpected accept() error after close: {err:?}"),
            Ok((accepted_fd, _)) => {
                let _ = moto_rt::fs::close(accepted_fd);
                panic!("accept() unexpectedly succeeded after close");
            }
        }
    }
    assert!(
        woke_parked_accept,
        "never observed close() waking an active accept() waiter"
    );

    // 2. Tight 32-iteration close + immediate rebind on the exact same address,
    // including with nonblocking `AcceptPump` active and unaccepted peers.
    let mut listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    for idx in 0..32 {
        let unaccepted = if idx % 2 == 0 {
            listener.set_nonblocking(true).unwrap();
            if idx % 4 == 0 {
                let client = std::net::TcpStream::connect(addr).unwrap();
                client
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                Some(client)
            } else {
                None
            }
        } else {
            None
        };
        drop(listener);
        listener = std::net::TcpListener::bind(addr)
            .unwrap_or_else(|err| panic!("iteration {idx}: immediate rebind({addr}): {err:?}"));

        if let Some(mut client) = unaccepted {
            let err = client.read(&mut [0u8; 1]).unwrap_err();
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset,
                "iteration {idx}: unaccepted peer was not aborted on listener close: {err:?}"
            );
        }
    }
    drop(listener);
    wait_for_sys_io_metric("net.tcp_listening_sockets", |v| v == listeners_before);
    println!("test_tcp_listener_close_wakes_accept_and_rebinds() PASS");
}

fn test_tcp_stream_close_wakes_blocked_io() {
    use std::os::fd::AsRawFd;
    use std::sync::Barrier;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    // Cases 1 & 2: closing the last FD while another thread is blocked in
    // `read()` wakes the reader immediately and sends FIN (default) or RST
    // (`SO_LINGER(0)`) to the peer without waiting for the reader's `Arc`.
    let run_blocked_read_close =
        |linger: Option<Duration>, label: &str, check_peer: &dyn Fn(&mut std::net::TcpStream)| {
            let mut woke_reader = false;
            for attempt in 0..8 {
                let local = std::net::TcpStream::connect(addr).unwrap();
                let (mut peer, _) = listener.accept().unwrap();
                peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                if linger.is_some() {
                    moto_rt::net::set_linger(local.as_raw_fd(), linger).unwrap();
                }
                let fd = local.as_raw_fd();
                let ready = Barrier::new(2);

                let read_res = std::thread::scope(|scope| {
                    let reader = scope.spawn(|| {
                        let mut buf = [0u8; 16];
                        ready.wait();
                        moto_rt::fs::read(fd, &mut buf)
                    });
                    ready.wait();
                    std::thread::sleep(Duration::from_millis(5 * (attempt + 1)));
                    drop(local);
                    check_peer(&mut peer);
                    reader.join().unwrap()
                });

                match read_res {
                    Err(moto_rt::Error::NotConnected) => {
                        woke_reader = true;
                        break;
                    }
                    Err(moto_rt::Error::BadHandle) => continue,
                    other => panic!("unexpected read() result after {label} close: {other:?}"),
                }
            }
            assert!(
                woke_reader,
                "never observed {label} close() waking a blocked read()"
            );
        };

    run_blocked_read_close(None, "FIN", &|peer| {
        assert_eq!(
            peer.read(&mut [0u8; 16]).unwrap(),
            0,
            "peer did not observe clean FIN on last close"
        );
        moto_rt::net::set_linger(peer.as_raw_fd(), Some(Duration::ZERO)).unwrap();
    });
    run_blocked_read_close(Some(Duration::ZERO), "SO_LINGER(0)", &|peer| {
        assert_eq!(
            peer.read(&mut [0u8; 16]).unwrap_err().kind(),
            std::io::ErrorKind::ConnectionReset,
            "peer did not observe RST on SO_LINGER(0) last close"
        );
    });

    // 3. Closing while another thread is blocked in `write()` on a full /
    // zero-window stream wakes the writer immediately with NotConnected.
    let local = std::net::TcpStream::connect(addr).unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    moto_rt::net::set_linger(local.as_raw_fd(), Some(Duration::ZERO)).unwrap();
    let fd = local.as_raw_fd();
    let writes = AtomicU64::new(0);
    let writer_done = AtomicBool::new(false);

    let write_res = std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            let chunk = [0x5au8; 4096];
            loop {
                match moto_rt::fs::write(fd, &chunk) {
                    Ok(n) => {
                        assert!(n > 0);
                        writes.fetch_add(1, Ordering::Release);
                    }
                    Err(err) => {
                        writer_done.store(true, Ordering::Release);
                        return err;
                    }
                }
            }
        });

        // Wait until the peer's receive window and TX buffers saturate and the
        // writer blocks inside `write()`.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut last = 0u64;
        let mut stable_ms = 0u32;
        while std::time::Instant::now() < deadline {
            assert!(
                !writer_done.load(Ordering::Acquire),
                "writer exited before close()"
            );
            let cur = writes.load(Ordering::Acquire);
            if cur > 0 && cur == last {
                stable_ms += 5;
                if stable_ms >= 25 {
                    break;
                }
            } else {
                last = cur;
                stable_ms = 0;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            last > 0 && stable_ms >= 25,
            "writer did not reach backpressure block"
        );

        drop(local);
        writer.join().unwrap()
    });
    assert_eq!(write_res, moto_rt::Error::NotConnected);

    // Drain any already-buffered bytes until the peer sees the abortive RST.
    let mut drain = [0u8; 4096];
    loop {
        match peer.read(&mut drain) {
            Ok(0) => panic!("expected ConnectionReset after SO_LINGER(0) close, got EOF"),
            Ok(_) => continue,
            Err(err) => {
                assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
                break;
            }
        }
    }

    drop((peer, listener));
    wait_for_sockets_released(addr);
    println!("test_tcp_stream_close_wakes_blocked_io() PASS");
}

fn test_tcp_dup_last_close_semantics() {
    use std::os::fd::AsRawFd;
    use std::sync::Barrier;

    // 1. Duplicated TcpListener: closing the first FD keeps the listener live;
    // closing the second (last) FD synchronously releases the port.
    let l1 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l1.local_addr().unwrap();
    let l2 = l1.try_clone().unwrap();
    drop(l1);

    assert_eq!(
        moto_rt::net::bind(moto_rt::net::PROTO_TCP, &addr.into()),
        Err(moto_rt::Error::AlreadyInUse),
        "closing non-last listener FD released the bound port"
    );
    let mut client = std::net::TcpStream::connect(addr).unwrap();
    let (mut server, _) = l2.accept().unwrap();
    client.write_all(b"dup-ok").unwrap();
    let mut buf = [0u8; 6];
    server.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"dup-ok");
    moto_rt::net::set_linger(client.as_raw_fd(), Some(Duration::ZERO)).unwrap();
    drop((client, server));

    drop(l2);
    drop(std::net::TcpListener::bind(addr).unwrap());

    // 2. Concurrent `duplicate(fd)` vs `close(fd)` on a TcpListener.
    for _ in 0..16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let fd = listener.as_raw_fd();
        let start = Barrier::new(2);
        let duplicate = std::thread::scope(|scope| {
            let dup = scope.spawn(|| {
                start.wait();
                moto_rt::fs::duplicate(fd)
            });
            start.wait();
            drop(listener);
            dup.join().unwrap()
        });
        match duplicate {
            Ok(alias) => {
                assert_eq!(
                    moto_rt::net::bind(moto_rt::net::PROTO_TCP, &addr.into()),
                    Err(moto_rt::Error::AlreadyInUse),
                    "a live listener duplicate lost its port"
                );
                moto_rt::fs::close(alias).unwrap();
            }
            Err(moto_rt::Error::BadHandle) => {}
            Err(err) => panic!("TCP listener duplicate failed: {err:?}"),
        }
        drop(std::net::TcpListener::bind(addr).unwrap());
    }

    // 3. Duplicated TcpStream: closing the first FD keeps the stream live and
    // does not send FIN; closing the last FD triggers immediate FIN.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let stream_addr = listener.local_addr().unwrap();
    let s1 = std::net::TcpStream::connect(stream_addr).unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    peer.set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let mut s2 = s1.try_clone().unwrap();
    drop(s1);

    assert_eq!(
        peer.read(&mut [0u8; 8]).unwrap_err().kind(),
        std::io::ErrorKind::TimedOut,
        "closing non-last stream FD closed the connection"
    );
    s2.write_all(b"via-dup").unwrap();
    let mut msg = [0u8; 7];
    peer.read_exact(&mut msg).unwrap();
    assert_eq!(&msg, b"via-dup");
    peer.write_all(b"ack").unwrap();
    let mut ack = [0u8; 3];
    s2.read_exact(&mut ack).unwrap();
    assert_eq!(&ack, b"ack");

    drop(s2);
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    assert_eq!(peer.read(&mut [0u8; 8]).unwrap(), 0);

    moto_rt::net::set_linger(peer.as_raw_fd(), Some(Duration::ZERO)).unwrap();
    drop((peer, listener));
    wait_for_sockets_released(stream_addr);
    println!("test_tcp_dup_last_close_semantics() PASS");
}

pub fn run_all_tests() {
    test_device_rx_validation();
    test_neighbor_admission();
    test_completed_accept_backlog_is_bounded();
    test_tcp_tx_queue_is_bounded();
    test_backlog_saturation_liveness();
    // Needs a quiet ephemeral port space: its self-connect relies on being
    // handed the port it just freed.
    test_simultaneous_open();
    test_outgoing_ports_exclude_listeners();
    test_native_net_cancellation();
    test_connect_reset_is_not_a_timeout();
    test_short_connect_timeout();
    test_loopback_peer_time_wait();
    test_time_wait_releases_client_channel();
    test_tcp_socket_state_transitions();
    test_ipv6();
    test_zero_port_listen();
    test_tcp_loopback();
    test_tcp_dup_shares_posix_flags();
    test_tcp_listener_dup_shares_posix_flags();
    test_tcp_listener_close_wakes_accept_and_rebinds();
    test_tcp_stream_close_wakes_blocked_io();
    test_tcp_dup_last_close_semantics();
    test_blocking_accept_is_not_starved();
    test_write_to_dropped_peer_fails_fast();
    test_write_after_peer_graceful_close_resets();
    test_read_after_peer_reset_reports_error();
    test_unread_prefetched_rx_resets_on_close();
    test_late_reset_after_half_close_reports_so_error_and_poll_error();
    test_tcp_listener_ttl();
    test_tcp_wildcards_are_family_scoped();
    test_unsupported_tcp_options_return_errors();
    test_tcp_buffer_sizes();
    test_native_buffer_options();
    test_unconnected_native_options_return_errors();
    test_tcp_linger();
    test_peek();
    test_empty_reads();
    test_read_timeout_early_data();
    test_write_timeout();
    test_write_backpressure_integrity();
    test_timeout_storm_during_transfer();
    test_concurrent_readers();
}
