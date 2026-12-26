//! Native `NetDriver` host tests (vdso-rewrite.md, git history, section 4).
//!
//! The executable statement of what vDSO Stage 4 delivers, grown patch by
//! patch: a native host that names nothing from the vdso creates its own
//! LocalRuntime, connects a `NetClient`/`NetDriver` pair, drives the driver
//! explicitly, and observes a clean driver exit.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use moto_sdk::io::net::ReserveError;

use crate::net_harness::{bounded, bounded_output, host_channel};

const VSOCK_DISCOVERY_DENIED_CHILD: &str = "vsock-discovery-denied-child";
const VSOCK_FOREIGN_ACCEPT_CHILD: &str = "vsock-foreign-accept-child";
const VSOCK_EXIT_ACCEPT_CHILD: &str = "vsock-exit-accept-child";
const VSOCK_IDLE_SAMPLE: Duration = Duration::from_millis(100);

#[derive(Clone, Copy)]
struct VsockMeasurement {
    memory_bytes: u64,
    cpu_tsc: u64,
    waits: u64,
    wakes: u64,
    observed_tsc: u64,
}

struct VsockMetrics {
    kernel: moto_sdk::stats::ProviderInfo,
    memory: u32,
    cpu: u32,
    waits: u32,
    wakes: u32,
}

impl VsockMetrics {
    fn new() -> Self {
        let kernel = moto_sdk::stats::Collector::kernel();
        let descriptions = moto_sdk::stats::Collector::describe(&kernel).unwrap();
        let metric = |name: &str| {
            descriptions
                .iter()
                .find(|metric| metric.name == name)
                .unwrap_or_else(|| panic!("missing kernel metric {name}"))
                .id
        };
        Self {
            kernel,
            memory: metric("memory_usage"),
            cpu: metric("cpu_usage"),
            waits: metric("sys_cpu_waits"),
            wakes: metric("sys_cpu_wakes"),
        }
    }

    fn snapshot(&self) -> VsockMeasurement {
        let read = |metric| {
            moto_sdk::stats::Collector::read(&self.kernel, metric, moto_sys::stats::PID_SYS_IO)
                .unwrap()
        };
        VsockMeasurement {
            memory_bytes: read(self.memory),
            waits: read(self.waits),
            wakes: read(self.wakes),
            cpu_tsc: read(self.cpu),
            observed_tsc: moto_rt::time::Instant::now().as_u64(),
        }
    }

    async fn measure_idle(&self, topology: &str, state: &str) -> VsockMeasurement {
        let before = self.snapshot();
        moto_sdk::async_runtime::sleep(VSOCK_IDLE_SAMPLE).await;
        let after = self.snapshot();
        // observed_tsc follows the CPU read in both snapshots, so this
        // denominator spans the same cumulative CPU samples. It includes the
        // ending snapshot's other three kernel queries.
        let elapsed_tsc = after.observed_tsc.saturating_sub(before.observed_tsc);
        let elapsed_ns = moto_rt::time::Instant::from_u64(after.observed_tsc)
            .duration_since(moto_rt::time::Instant::from_u64(before.observed_tsc))
            .as_nanos();
        let cpu_tsc = after.cpu_tsc.saturating_sub(before.cpu_tsc);
        let cpu_fraction = if elapsed_tsc == 0 {
            0.0
        } else {
            cpu_tsc as f64 / elapsed_tsc as f64
        };
        println!(
            "vsock measurement: topology={topology} state={state} requested_idle_ms={} \
             sample_interval_ns={elapsed_ns} sample_interval_tsc_ticks={elapsed_tsc} \
             sys_io_cpu_tsc_delta={cpu_tsc} \
             sys_io_cpu_fraction={cpu_fraction:.6} sys_io_waits_delta={} \
             sys_io_wakes_delta={} sys_io_memory_bytes={}",
            VSOCK_IDLE_SAMPLE.as_millis(),
            after.waits.saturating_sub(before.waits),
            after.wakes.saturating_sub(before.wakes),
            after.memory_bytes,
        );
        after
    }
}

fn report_vsock_memory(
    topology: &str,
    transition: &str,
    before: VsockMeasurement,
    after: VsockMeasurement,
) {
    let delta = i128::from(after.memory_bytes) - i128::from(before.memory_bytes);
    println!(
        "vsock measurement: topology={topology} transition={transition} \
         sys_io_memory_before_bytes={} sys_io_memory_after_bytes={} \
         sys_io_memory_delta_bytes={delta}",
        before.memory_bytes, after.memory_bytes,
    );
}

async fn expect_raw_vsock_error(
    sender: &moto_sdk::ipc::io_channel::Sender,
    receiver: &mut moto_sdk::ipc::io_channel::Receiver,
    request: moto_sdk::ipc::io_channel::Msg,
    expected: moto_rt::Error,
) {
    sender.send(request).await.unwrap();
    let response = bounded_output(receiver.recv(), 2)
        .await
        .unwrap_or_else(|| panic!("timed out waiting for raw vsock response {:#x}", request.id))
        .unwrap();
    assert_eq!(response.id, request.id);
    assert_eq!(response.command, request.command);
    assert_eq!(response.handle, request.handle);
    assert_eq!(response.wake_handle, request.wake_handle);
    assert_eq!(response.flags, request.flags);
    assert_eq!(response.payload.args_64(), request.payload.args_64());
    assert_eq!(response.status(), Err(expected));
}

fn raw_vsock_controls(first_id: u64) -> [moto_sdk::ipc::io_channel::Msg; 3] {
    let mut shutdown = moto_sdk::sys_io::api_vsock::shutdown_request(
        0xfeed_cafe,
        moto_sdk::sys_io::api_vsock::SHUTDOWN_SEND,
    )
    .unwrap();
    shutdown.id = first_id;
    let mut close = moto_sdk::sys_io::api_vsock::close_request(0xfeed_cafe);
    close.id = first_id + 1;
    let mut drop = moto_sdk::sys_io::api_vsock::listener_drop_request(0xfeed_cafe);
    drop.id = first_id + 2;
    [shutdown, close, drop]
}

fn raw_vsock_bind(id: u64) -> moto_sdk::ipc::io_channel::Msg {
    let mut bind = moto_sdk::sys_io::api_vsock::listener_bind_request(70_000).unwrap();
    bind.id = id;
    bind
}

async fn raw_vsock_response(
    sender: &moto_sdk::ipc::io_channel::Sender,
    receiver: &mut moto_sdk::ipc::io_channel::Receiver,
    request: moto_sdk::ipc::io_channel::Msg,
) -> moto_sdk::ipc::io_channel::Msg {
    sender.send(request).await.unwrap();
    let response = bounded_output(receiver.recv(), 2)
        .await
        .unwrap_or_else(|| panic!("timed out waiting for raw vsock response {:#x}", request.id))
        .unwrap();
    assert_eq!(response.id, request.id);
    assert_eq!(response.command, request.command);
    assert_eq!(response.wake_handle, request.wake_handle);
    response
}

async fn raw_vsock_listener_drop(
    sender: &moto_sdk::ipc::io_channel::Sender,
    receiver: &mut moto_sdk::ipc::io_channel::Receiver,
    handle: u64,
    id: u64,
) {
    let mut request = moto_sdk::sys_io::api_vsock::listener_drop_request(handle);
    request.id = id;
    let response = raw_vsock_response(sender, receiver, request).await;
    assert_eq!(response.handle, handle);
    assert_eq!(response.flags, 0);
    assert_eq!(response.payload.args_64(), &[0; 3]);
    assert_eq!(response.status(), Ok(()));
}

pub struct RawVsockListener {
    owner: moto_sdk::ipc::io_channel::Sender,
    owner_rx: moto_sdk::ipc::io_channel::Receiver,
    handle: u64,
    next_id: u64,
}

impl RawVsockListener {
    pub async fn bind(port: u32) -> Self {
        let (owner, mut owner_rx) = moto_sdk::ipc::io_channel::connect("sys-io").unwrap();
        let mut request = moto_sdk::sys_io::api_vsock::listener_bind_request(port).unwrap();
        request.id = 0x564f_7000;
        let response = raw_vsock_response(&owner, &mut owner_rx, request).await;
        let listener = moto_sdk::sys_io::api_vsock::decode_listener_bind_response(&response)
            .unwrap_or_else(|error| panic!("binding vsock port {port}: {error:?}"));
        assert_eq!(listener.local.port, port);
        Self {
            owner,
            owner_rx,
            handle: listener.handle,
            next_id: request.id + 1,
        }
    }

    pub async fn close(mut self) {
        raw_vsock_listener_drop(&self.owner, &mut self.owner_rx, self.handle, self.next_id).await;
    }

    pub async fn accept_early(&self, local_port: u32) {
        let (accept_tx, mut accept_rx) = moto_sdk::ipc::io_channel::connect("sys-io").unwrap();
        let mut request =
            moto_sdk::sys_io::api_vsock::listener_accept_request(self.handle, 0).unwrap();
        request.id = 0x564f_7800;
        accept_tx.send(request).await.unwrap();

        // The RESPONSE must precede data buffered before this accept.
        let response = bounded_output(accept_rx.recv(), 2)
            .await
            .expect("timed out waiting for raw vsock accept response")
            .unwrap();
        assert_eq!(response.id, request.id);
        let accepted =
            moto_sdk::sys_io::api_vsock::decode_listener_accept_response(&response).unwrap();
        assert_eq!(accepted.local.cid, 3);
        assert_eq!(accepted.local.port, local_port);
        assert_eq!(accepted.peer.cid, 2);
        assert_eq!(
            response.payload.args_32()[..4],
            [3, local_port, 2, accepted.peer.port]
        );
        assert_eq!(response.payload.args_64()[2], 0);

        let rx = bounded_output(accept_rx.recv(), 2)
            .await
            .expect("timed out waiting for early accepted bytes")
            .unwrap();
        assert_eq!(
            rx.command,
            moto_sdk::sys_io::api_net::NetCmd::VsockStreamRx as u16
        );
        assert_eq!(rx.handle, accepted.handle);
        assert_eq!(rx.payload.args_64()[1], 5);
        let page = accept_rx
            .get_remote_page(rx.payload.shared_pages()[0])
            .unwrap();
        assert_eq!(&page.bytes()[..5], b"early");
        drop(page);

        let mut wrong_kind =
            moto_sdk::sys_io::api_vsock::listener_accept_request(accepted.handle, 0).unwrap();
        wrong_kind.id = request.id + 1;
        expect_raw_vsock_error(
            &accept_tx,
            &mut accept_rx,
            wrong_kind,
            moto_rt::Error::NotFound,
        )
        .await;

        accept_tx
            .send(moto_sdk::sys_io::api_vsock::close_request(accepted.handle))
            .await
            .unwrap();
    }

    pub async fn accept_with_full_reply_ring(&self) -> moto_sdk::ipc::io_channel::ClientConnection {
        use moto_sdk::sys_io::api_net::{self, NetCmd};

        let total_udp = crate::tcp::read_sys_io_metric("net.total_udp_sockets");
        let connection = moto_sdk::ipc::io_channel::ClientConnection::connect("sys-io").unwrap();
        for id in 1..=moto_sdk::ipc::io_channel::QUEUE_SIZE {
            let mut request = moto_sdk::ipc::io_channel::Msg::new();
            request.command = NetCmd::VsockAvailability as u16;
            request.id = id;
            connection.send(request).unwrap();
        }
        crate::net_harness::wait_until("full vsock accept reply ring", || {
            connection.server_queue_full()
        })
        .await;

        let mut accept =
            moto_sdk::sys_io::api_vsock::listener_accept_request(self.handle, 0).unwrap();
        accept.id = moto_sdk::ipc::io_channel::QUEUE_SIZE + 1;
        connection.send(accept).unwrap();
        let mut barrier = api_net::bind_udp_socket_request(&"127.0.0.1:0".parse().unwrap(), 0);
        barrier.id = accept.id + 1;
        connection.send(barrier).unwrap();
        // The following FIFO control task creates a socket before sending its
        // own blocked reply. Its counter proves accept was dispatched while
        // the destination's reply ring was full.
        crate::tcp::wait_for_sys_io_metric("net.total_udp_sockets", |n| n == total_udp + 1);
        assert!(connection.server_queue_full());
        connection
    }

    pub async fn accept_with_blocked_tcp_teardown(
        mut self,
    ) -> (
        moto_sdk::ipc::io_channel::ClientConnection,
        moto_sdk::ipc::io_channel::ClientConnection,
    ) {
        use moto_sdk::sys_io::api_net::{self, NetCmd};

        let mut bind = api_net::bind_tcp_listener_request(&"127.0.0.1:0".parse().unwrap(), Some(1));
        bind.id = self.next_id;
        let response = raw_vsock_response(&self.owner, &mut self.owner_rx, bind).await;
        response.status().unwrap();
        let tcp = moto_sdk::ipc::io_channel::ClientConnection::connect("sys-io").unwrap();
        let mut accept =
            api_net::accept_tcp_listener_request(response.handle, api_net::io_subchannel_mask(0));
        accept.id = 0x564f_d000;
        tcp.send(accept).unwrap();
        let mut query = moto_sdk::ipc::io_channel::Msg::new();
        query.command = NetCmd::VsockAvailability as u16;
        query.id = accept.id + 1;
        tcp.send(query).unwrap();
        let response = crate::tcp::recv_raw_net_response(&tcp);
        assert_eq!(response.id, query.id);
        response.status().unwrap();
        // The FIFO query proves TCP accept is queued. Keep its cancellation
        // reply blocked until after the vsock peer has observed listener loss.
        for id in 1..=moto_sdk::ipc::io_channel::QUEUE_SIZE {
            query.id = id;
            tcp.send(query).unwrap();
        }
        crate::net_harness::wait_until("full TCP teardown reply ring", || tcp.server_queue_full())
            .await;
        let vsock = self.accept_with_full_reply_ring().await;
        drop(self);
        (tcp, vsock)
    }
}

pub fn finish_blocked_owner_accepts(
    tcp: moto_sdk::ipc::io_channel::ClientConnection,
    vsock: moto_sdk::ipc::io_channel::ClientConnection,
) {
    use moto_sdk::sys_io::api_net::NetCmd;

    for (connection, command, count) in [
        (vsock, NetCmd::VsockListenerAccept as u16, 2),
        (tcp, NetCmd::TcpListenerAccept as u16, 1),
    ] {
        for id in 1..=moto_sdk::ipc::io_channel::QUEUE_SIZE {
            let response = crate::tcp::recv_raw_net_response(&connection);
            assert_eq!(response.id, id);
            response.status().unwrap();
        }
        let mut canceled = false;
        for _ in 0..count {
            let response = crate::tcp::recv_raw_net_response(&connection);
            if response.command == command {
                assert_eq!(response.status(), Err(moto_rt::Error::NotConnected));
                assert!(!std::mem::replace(&mut canceled, true));
            } else {
                assert_eq!(response.command, NetCmd::UdpSocketBind as u16);
                response.status().unwrap();
            }
        }
        assert!(canceled);
    }
}

pub async fn test_raw_vsock_pending_accepts() {
    use moto_sdk::sys_io::{api_net, api_vsock};

    const PORT: u32 = 80_004;
    const ACCEPT_LIMIT: usize = 8;
    const LISTENERS: usize = 8;
    const FIRST_ID: u64 = 0x564f_8000;

    let (accept_tx, mut accept_rx) = moto_sdk::ipc::io_channel::connect("sys-io").unwrap();
    let mut handles = [0; LISTENERS];
    for (index, handle) in handles.iter_mut().enumerate() {
        let mut bind = api_vsock::listener_bind_request(PORT + index as u32).unwrap();
        bind.id = FIRST_ID - index as u64 - 1;
        let response = raw_vsock_response(&accept_tx, &mut accept_rx, bind).await;
        *handle = api_vsock::decode_listener_bind_response(&response)
            .unwrap()
            .handle;
    }
    for (listener, handle) in handles.iter().enumerate() {
        for index in 0..ACCEPT_LIMIT {
            let mut request = api_vsock::listener_accept_request(*handle, index as u8 % 4).unwrap();
            request.id = FIRST_ID + (listener * ACCEPT_LIMIT + index) as u64;
            accept_tx.send(request).await.unwrap();
        }
    }
    // All 64 dispatch tickets used to remain held by these unmatched accepts.
    let mut query = moto_sdk::ipc::io_channel::Msg::new();
    query.command = api_net::NetCmd::VsockAvailability as u16;
    query.id = FIRST_ID + 64;
    raw_vsock_response(&accept_tx, &mut accept_rx, query)
        .await
        .status()
        .unwrap();
    let mut udp = api_net::bind_udp_socket_request(&"127.0.0.1:0".parse().unwrap(), 0);
    udp.id = query.id + 1;
    let response = raw_vsock_response(&accept_tx, &mut accept_rx, udp).await;
    response.status().unwrap();
    let mut drop_udp = moto_sdk::ipc::io_channel::Msg::new();
    drop_udp.command = api_net::NetCmd::UdpSocketDrop as u16;
    drop_udp.handle = response.handle;
    drop_udp.id = udp.id + 1;
    accept_tx.send(drop_udp).await.unwrap();
    query.id = drop_udp.id + 1;
    raw_vsock_response(&accept_tx, &mut accept_rx, query)
        .await
        .status()
        .unwrap();

    for (listener, handle) in handles.iter().enumerate() {
        let mut overflow = api_vsock::listener_accept_request(*handle, 0).unwrap();
        overflow.id = FIRST_ID + 128 + listener as u64;
        expect_raw_vsock_error(
            &accept_tx,
            &mut accept_rx,
            overflow,
            moto_rt::Error::OutOfMemory,
        )
        .await;
    }
    for (listener, handle) in handles.iter().enumerate() {
        let mut drop = api_vsock::listener_drop_request(*handle);
        drop.id = FIRST_ID + 256 + listener as u64;
        accept_tx.send(drop).await.unwrap();
        let mut seen = [false; ACCEPT_LIMIT + 1];
        for _ in 0..=ACCEPT_LIMIT {
            let response = bounded_output(accept_rx.recv(), 2)
                .await
                .expect("timed out waiting for dropped-listener response")
                .unwrap();
            assert_eq!(response.handle, *handle);
            let index = if response.id == drop.id {
                assert_eq!(response.command, api_net::NetCmd::VsockListenerDrop as u16);
                response.status().unwrap();
                ACCEPT_LIMIT
            } else {
                assert_eq!(
                    response.command,
                    api_net::NetCmd::VsockListenerAccept as u16
                );
                assert_eq!(response.status(), Err(moto_rt::Error::NotConnected));
                let index = (response.id - FIRST_ID) as usize - listener * ACCEPT_LIMIT;
                assert!(index < ACCEPT_LIMIT);
                index
            };
            assert!(!std::mem::replace(&mut seen[index], true));
        }
        assert!(seen.into_iter().all(|seen| seen));
    }

    let mut stale = api_vsock::listener_accept_request(handles[0], 0).unwrap();
    stale.id = FIRST_ID + 512;
    expect_raw_vsock_error(&accept_tx, &mut accept_rx, stale, moto_rt::Error::NotFound).await;
    RawVsockListener::bind(PORT).await.close().await;
    println!("vsock pending accept dispatch: PASS");
}

pub async fn test_raw_vsock_listener_bind() {
    const EXPLICIT_PORT: u32 = 0xf123_4567;
    const QUOTA_PORT_START: u32 = 0xf200_0000;
    const LISTENER_LIMIT: usize = 32;

    let (owner, mut owner_rx) = moto_sdk::ipc::io_channel::connect("sys-io").unwrap();
    let mut bind = moto_sdk::sys_io::api_vsock::listener_bind_request(EXPLICIT_PORT).unwrap();
    bind.id = 0x564f_6000;
    bind.wake_handle = 0x1234;
    let response = raw_vsock_response(&owner, &mut owner_rx, bind).await;
    let explicit = moto_sdk::sys_io::api_vsock::decode_listener_bind_response(&response).unwrap();
    assert_eq!(explicit.local.port, EXPLICIT_PORT);

    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .arg(VSOCK_FOREIGN_ACCEPT_CHILD)
        .arg(explicit.handle.to_string())
        .status()
        .unwrap();
    assert_eq!(Some(0), status.code());

    let mut conflict = moto_sdk::sys_io::api_vsock::listener_bind_request(EXPLICIT_PORT).unwrap();
    conflict.id = bind.id + 1;
    expect_raw_vsock_error(
        &owner,
        &mut owner_rx,
        conflict,
        moto_rt::Error::AlreadyInUse,
    )
    .await;

    let mut auto = moto_sdk::sys_io::api_vsock::listener_bind_request(0).unwrap();
    auto.id = bind.id + 2;
    let response = raw_vsock_response(&owner, &mut owner_rx, auto).await;
    let auto = moto_sdk::sys_io::api_vsock::decode_listener_bind_response(&response).unwrap();
    assert!((49_152..u32::MAX).contains(&auto.local.port));
    assert_eq!(auto.local.cid, explicit.local.cid);
    assert_ne!(auto.local.port, explicit.local.port);
    assert_ne!(auto.handle, explicit.handle);

    let (foreign, mut foreign_rx) = moto_sdk::ipc::io_channel::connect("sys-io").unwrap();
    let mut foreign_drop = moto_sdk::sys_io::api_vsock::listener_drop_request(explicit.handle);
    foreign_drop.id = bind.id + 3;
    expect_raw_vsock_error(
        &foreign,
        &mut foreign_rx,
        foreign_drop,
        moto_rt::Error::NotFound,
    )
    .await;

    raw_vsock_listener_drop(&owner, &mut owner_rx, explicit.handle, bind.id + 4).await;
    let mut stale_drop = moto_sdk::sys_io::api_vsock::listener_drop_request(explicit.handle);
    stale_drop.id = bind.id + 5;
    expect_raw_vsock_error(&owner, &mut owner_rx, stale_drop, moto_rt::Error::NotFound).await;
    let mut rebound = moto_sdk::sys_io::api_vsock::listener_bind_request(EXPLICIT_PORT).unwrap();
    rebound.id = bind.id + 6;
    let response = raw_vsock_response(&owner, &mut owner_rx, rebound).await;
    let rebound = moto_sdk::sys_io::api_vsock::decode_listener_bind_response(&response).unwrap();
    assert_eq!(rebound.local.cid, explicit.local.cid);
    assert_eq!(rebound.local.port, EXPLICIT_PORT);
    assert_ne!(rebound.handle, explicit.handle);

    raw_vsock_listener_drop(&owner, &mut owner_rx, auto.handle, bind.id + 7).await;
    raw_vsock_listener_drop(&owner, &mut owner_rx, rebound.handle, bind.id + 8).await;

    let first_quota_id = bind.id + 9;
    let mut listeners: Vec<moto_sdk::sys_io::api_vsock::ListenerBindResponse> =
        Vec::with_capacity(LISTENER_LIMIT);
    for index in 0..LISTENER_LIMIT {
        let port = QUOTA_PORT_START + index as u32;
        let mut request = moto_sdk::sys_io::api_vsock::listener_bind_request(port).unwrap();
        request.id = first_quota_id + index as u64;
        let response = raw_vsock_response(&owner, &mut owner_rx, request).await;
        let listener =
            moto_sdk::sys_io::api_vsock::decode_listener_bind_response(&response).unwrap();
        assert_eq!(listener.local.cid, explicit.local.cid);
        assert_eq!(listener.local.port, port);
        assert!(listeners.iter().all(|existing| {
            existing.handle != listener.handle && existing.local != listener.local
        }));
        listeners.push(listener);
    }

    let mut overflow = moto_sdk::sys_io::api_vsock::listener_bind_request(
        QUOTA_PORT_START + LISTENER_LIMIT as u32,
    )
    .unwrap();
    overflow.id = first_quota_id + LISTENER_LIMIT as u64;
    expect_raw_vsock_error(&owner, &mut owner_rx, overflow, moto_rt::Error::OutOfMemory).await;

    let released = listeners.pop().unwrap();
    let release_id = overflow.id + 1;
    raw_vsock_listener_drop(&owner, &mut owner_rx, released.handle, release_id).await;
    let mut replacement =
        moto_sdk::sys_io::api_vsock::listener_bind_request(released.local.port).unwrap();
    replacement.id = release_id + 1;
    let response = raw_vsock_response(&owner, &mut owner_rx, replacement).await;
    let replacement =
        moto_sdk::sys_io::api_vsock::decode_listener_bind_response(&response).unwrap();
    assert_eq!(replacement.local, released.local);
    assert_ne!(replacement.handle, released.handle);
    listeners.push(replacement);

    for (index, listener) in listeners.into_iter().enumerate() {
        raw_vsock_listener_drop(
            &owner,
            &mut owner_rx,
            listener.handle,
            release_id + 2 + index as u64,
        )
        .await;
    }
    println!("net_driver::test_raw_vsock_listener_bind PASS");
}

pub fn is_vsock_discovery_denied_child(args: &[String]) -> bool {
    (args.len() == 2 || (args.len() == 3 && args[2] == "with-ip"))
        && args[1] == VSOCK_DISCOVERY_DENIED_CHILD
}

pub fn is_vsock_foreign_accept_child(args: &[String]) -> bool {
    args.len() == 3 && args[1] == VSOCK_FOREIGN_ACCEPT_CHILD
}

pub fn run_vsock_foreign_accept_child(handle: u64) -> ! {
    assert_ne!(
        moto_sys::ProcessStaticPage::get().capabilities & moto_sys::caps::CAP_VSOCK,
        0,
        "foreign accept child lacks CAP_VSOCK"
    );
    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let (sender, mut receiver) = moto_sdk::ipc::io_channel::connect("sys-io").unwrap();
        let mut accept = moto_sdk::sys_io::api_vsock::listener_accept_request(handle, 0).unwrap();
        accept.id = 0x564f_7200;
        expect_raw_vsock_error(&sender, &mut receiver, accept, moto_rt::Error::NotFound).await;
    });
    std::process::exit(0)
}

pub fn is_vsock_exit_accept_child(args: &[String]) -> bool {
    (args.len() == 4 || (args.len() == 5 && args[4] == "--idle"))
        && args[1] == VSOCK_EXIT_ACCEPT_CHILD
}

pub fn run_vsock_exit_accept_child(port: u32, peer_port: u32, idle: bool) -> ! {
    const ACCEPT_LIMIT: usize = 8;
    const FIRST_ID: u64 = 0x564f_8300;

    assert_ne!(
        moto_sys::ProcessStaticPage::get().capabilities & moto_sys::caps::CAP_VSOCK,
        0,
        "exit accept child lacks CAP_VSOCK"
    );
    let _owners = moto_sdk::async_runtime::LocalRuntime::new().block_on(async move {
        use std::io::Write;

        let marker = |bytes: &[u8]| {
            let mut stdout = std::io::stdout().lock();
            stdout.write_all(bytes).unwrap();
            stdout.flush().unwrap();
        };
        let (sender, mut receiver) = moto_sdk::ipc::io_channel::connect("sys-io").unwrap();
        let mut bind = moto_sdk::sys_io::api_vsock::listener_bind_request(port).unwrap();
        bind.id = 0x564f_8200;
        let response = raw_vsock_response(&sender, &mut receiver, bind).await;
        let listener =
            moto_sdk::sys_io::api_vsock::decode_listener_bind_response(&response).unwrap();
        assert_eq!(listener.local.port, port);

        for index in 0..ACCEPT_LIMIT {
            let mut accept = moto_sdk::sys_io::api_vsock::listener_accept_request(
                listener.handle,
                index as u8 % moto_sdk::sys_io::api_net::IO_SUBCHANNELS,
            )
            .unwrap();
            accept.id = FIRST_ID + index as u64;
            sender.send(accept).await.unwrap();
        }
        let mut overflow =
            moto_sdk::sys_io::api_vsock::listener_accept_request(listener.handle, 0).unwrap();
        overflow.id = FIRST_ID + ACCEPT_LIMIT as u64;
        let response = raw_vsock_response(&sender, &mut receiver, overflow).await;
        assert_eq!(response.status(), Err(moto_rt::Error::OutOfMemory));
        marker(b"queued\n");

        let response = bounded_output(receiver.recv(), 2)
            .await
            .expect("timed out waiting for child accept response")
            .unwrap();
        assert_eq!(response.id, FIRST_ID);
        let accepted =
            moto_sdk::sys_io::api_vsock::decode_listener_accept_response(&response).unwrap();
        assert_eq!(accepted.local.port, port);
        assert_eq!(accepted.peer.cid, 2);
        marker(b"accepted\n");

        let rx = bounded_output(receiver.recv(), 2)
            .await
            .expect("timed out waiting for child RX page")
            .unwrap();
        assert_eq!(
            rx.command,
            moto_sdk::sys_io::api_net::NetCmd::VsockStreamRx as u16
        );
        assert_eq!(rx.handle, accepted.handle);
        assert_eq!(rx.payload.args_64()[1], 1);
        let claimed_rx = receiver
            .get_remote_page(rx.payload.shared_pages()[0])
            .unwrap();
        assert_eq!(claimed_rx.bytes()[0], b'r');

        let tx_page = sender
            .alloc_page(moto_sdk::sys_io::api_net::io_subchannel_mask(0))
            .await
            .unwrap();
        tx_page.bytes_mut()[0] = b't';
        sender
            .send(moto_sdk::sys_io::api_vsock::stream_tx_msg(
                accepted.handle,
                tx_page,
                1,
                0,
            ))
            .await
            .unwrap();
        let mut connect = moto_sdk::sys_io::api_vsock::connect_request(
            moto_sdk::sys_io::api_vsock::VsockAddr {
                cid: 2,
                port: peer_port,
            },
            1,
        )
        .unwrap();
        connect.id = FIRST_ID + ACCEPT_LIMIT as u64 + 1;
        sender.send(connect).await.unwrap();
        marker(b"armed\n");

        if idle {
            let response = bounded_output(receiver.recv(), 2)
                .await
                .expect("timed out waiting for idle child's connect response")
                .unwrap();
            assert_eq!(response.id, connect.id);
            moto_sdk::sys_io::api_vsock::decode_connect_response(&response).unwrap();
            core::future::poll_fn(|cx| {
                assert!(receiver.poll_recv(cx).is_pending());
                core::task::Poll::Ready(())
            })
            .await;
            return (sender, receiver, claimed_rx);
        }

        let mut exit = String::new();
        std::io::stdin().read_line(&mut exit).unwrap();
        assert_eq!(exit, "exit\n");
        assert_eq!(claimed_rx.bytes()[0], b'r');

        // Keep the listener, accepted anchor, seven accepts, claimed RX page,
        // submitted TX, unread connect response, and raw channel live until
        // process teardown; no explicit/native Drop may close them.
        std::process::exit(0)
    });
    // Leaving block_on ends adaptive IPC spinning and re-arms WaitingToRecv.
    // Retain every owner without polling again, so the parent kills a client
    // whose idle receiver definitely requires a wake for the next message.
    println!("idle");
    std::io::Write::flush(&mut std::io::stdout()).unwrap();
    loop {
        std::thread::park();
    }
}

pub fn run_vsock_discovery_denied_child(with_ip: bool) -> ! {
    assert_eq!(
        0x34c,
        moto_sys::ProcessStaticPage::get().capabilities,
        "discovery child unexpectedly has CAP_VSOCK"
    );

    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let (client, driver_task) = host_channel().await;
        assert_eq!(
            moto_sdk::io::net::vsock::availability(&client).await,
            Err(moto_rt::Error::NotAllowed)
        );
        assert_eq!(
            moto_sdk::io::net::vsock::local_cid(&client).await,
            Err(moto_rt::Error::NotAllowed)
        );
        assert_eq!(client.reservations(), 0);

        if with_ip {
            let socket = moto_sdk::io::net::udp::UdpSocket::bind_reserved(
                client.try_reserve().unwrap(),
                &"127.0.0.1:0".parse().unwrap(),
                None,
            )
            .await
            .unwrap();
            drop(socket);
            assert!(bounded(driver_task, 5).await);
        } else {
            crate::net_harness::drain_host_channel(client, driver_task).await;
        }

        let (sender, mut receiver) = moto_sdk::ipc::io_channel::connect("sys-io").unwrap();
        let mut request = moto_sdk::sys_io::api_vsock::availability_request();
        request.id = 0x564f_434b;
        assert_eq!(request.handle, 0);
        assert_eq!(request.flags, 0);
        assert_eq!(request.payload.args_64(), &[0; 3]);
        sender.send(request).await.unwrap();
        let response = bounded_output(receiver.recv(), 2)
            .await
            .expect("timed out waiting for raw vsock discovery response")
            .unwrap();
        assert_eq!(response.id, request.id);
        assert_eq!(response.command, request.command);
        assert_eq!(response.status(), Err(moto_rt::Error::NotAllowed));

        let mut cid = moto_sdk::sys_io::api_vsock::local_cid_request();
        cid.id = request.id + 1;
        expect_raw_vsock_error(&sender, &mut receiver, cid, moto_rt::Error::NotAllowed).await;
        cid.id += 1;
        cid.flags = 1;
        expect_raw_vsock_error(&sender, &mut receiver, cid, moto_rt::Error::NotAllowed).await;

        let mut malformed = moto_sdk::sys_io::api_vsock::availability_request();
        malformed.id = request.id + 1;
        malformed.flags = 1;
        sender.send(malformed).await.unwrap();
        let response = bounded_output(receiver.recv(), 2)
            .await
            .expect("timed out waiting for denied malformed discovery response")
            .unwrap();
        assert_eq!(response.id, malformed.id);
        assert_eq!(response.command, malformed.command);
        assert_eq!(response.flags, malformed.flags);
        assert_eq!(response.status(), Err(moto_rt::Error::NotAllowed));

        let peer = moto_sdk::sys_io::api_vsock::VsockAddr {
            cid: 2,
            port: 70_000,
        };
        let mut connect = moto_sdk::sys_io::api_vsock::connect_request(peer, 0).unwrap();
        connect.id = 0x564f_5000;
        expect_raw_vsock_error(&sender, &mut receiver, connect, moto_rt::Error::NotAllowed).await;
        let mut malformed_connect = connect;
        malformed_connect.id += 1;
        malformed_connect.flags = 1;
        expect_raw_vsock_error(
            &sender,
            &mut receiver,
            malformed_connect,
            moto_rt::Error::NotAllowed,
        )
        .await;
        let mut accept =
            moto_sdk::sys_io::api_vsock::listener_accept_request(0xfeed_cafe, 0).unwrap();
        accept.id = connect.id + 2;
        expect_raw_vsock_error(&sender, &mut receiver, accept, moto_rt::Error::NotAllowed).await;
        let mut malformed_accept = accept;
        malformed_accept.id += 1;
        malformed_accept.flags = 1;
        expect_raw_vsock_error(
            &sender,
            &mut receiver,
            malformed_accept,
            moto_rt::Error::NotAllowed,
        )
        .await;
        for request in raw_vsock_controls(connect.id + 4) {
            expect_raw_vsock_error(&sender, &mut receiver, request, moto_rt::Error::NotAllowed)
                .await;
        }
        expect_raw_vsock_error(
            &sender,
            &mut receiver,
            raw_vsock_bind(connect.id + 7),
            moto_rt::Error::NotAllowed,
        )
        .await;
    });
    std::process::exit(0)
}

fn test_vsock_discovery_inner(mode: &str, with_ip: bool) {
    let topology = match (mode, with_ip) {
        ("present", false) => "system-ip-disabled/vsock-present",
        ("disabled", false) => "system-ip-disabled/shared-endpoint-disabled",
        ("absent", true) => "standard-nic-present/vsock-absent",
        _ => "nonstandard",
    };
    let metrics = VsockMetrics::new();
    println!(
        "vsock measurement: topology={topology} observer=4-kernel-queries-per-snapshot \
         interval=cpu-sample-to-cpu-sample memory_scope=whole-sys-io-process"
    );
    let initial_state = match mode {
        "present" => "attached-unused",
        "absent" => "device-absent",
        "disabled" => "shared-endpoint-disabled",
        _ => panic!("unknown vsock discovery mode: {mode}"),
    };
    let initial = moto_sdk::async_runtime::LocalRuntime::new()
        .block_on(metrics.measure_idle(topology, initial_state));

    if mode == "disabled" {
        assert_eq!(
            moto_sdk::ipc::io_channel::ClientConnection::connect("sys-io").err(),
            Some(moto_rt::Error::NotFound)
        );
        println!("vsock discovery: disabled PASS");
        return;
    }
    let expected = match mode {
        "present" => Ok(()),
        "absent" => Err(moto_rt::Error::NotFound),
        _ => panic!("unknown vsock discovery mode: {mode}"),
    };
    let expected_cid = match mode {
        "present" => Ok(3_u32),
        "absent" => Err(moto_rt::Error::NotFound),
        _ => unreachable!(),
    };

    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let (client, driver_task) = host_channel().await;
        assert_eq!(
            moto_sdk::io::net::vsock::availability(&client).await,
            expected
        );
        assert_eq!(
            moto_sdk::io::net::vsock::availability(&client).await,
            expected
        );
        let after_availability = metrics.snapshot();
        let dormant = if mode == "present" {
            // This transition also contains the NET channel and availability
            // RPC. memory_usage covers the whole sys-io process, so neither
            // transition is an exact allocator or device-residency measure.
            report_vsock_memory(
                topology,
                "attached-unused-to-dormant",
                initial,
                after_availability,
            );
            metrics
                .measure_idle(topology, "dormant-after-availability")
                .await
        } else {
            after_availability
        };

        let first_started = moto_rt::time::Instant::now();
        let first_cid = moto_sdk::io::net::vsock::local_cid(&client).await;
        let first_elapsed = first_started.elapsed();
        assert_eq!(first_cid, expected_cid);
        let warm_started = moto_rt::time::Instant::now();
        let warm_cid = moto_sdk::io::net::vsock::local_cid(&client).await;
        let warm_elapsed = warm_started.elapsed();
        assert_eq!(warm_cid, expected_cid);

        if mode == "present" {
            let activated = metrics.snapshot();
            report_vsock_memory(topology, "dormant-to-activated", dormant, activated);
            println!(
                "vsock measurement: topology={topology} first_local_cid_ns={} \
                 warm_local_cid_ns={} permanent_cid={}",
                first_elapsed.as_nanos(),
                warm_elapsed.as_nanos(),
                first_cid.unwrap(),
            );
            metrics.measure_idle(topology, "activated").await;
        }
        assert_eq!(client.reservations(), 0);
        crate::net_harness::drain_host_channel(client, driver_task).await;

        let (sender, mut receiver) = moto_sdk::ipc::io_channel::connect("sys-io").unwrap();
        let mut malformed = [
            moto_sdk::sys_io::api_vsock::availability_request(),
            moto_sdk::sys_io::api_vsock::availability_request(),
            moto_sdk::sys_io::api_vsock::availability_request(),
        ];
        malformed[0].handle = 1;
        malformed[1].flags = 1;
        malformed[2].payload.args_64_mut()[0] = 1;
        for (idx, mut request) in malformed.into_iter().enumerate() {
            request.id = 0x564f_4300 + idx as u64;
            sender.send(request).await.unwrap();
            let response = bounded_output(receiver.recv(), 2)
                .await
                .expect("timed out waiting for malformed discovery response")
                .unwrap();
            assert_eq!(response.id, request.id);
            assert_eq!(response.command, request.command);
            assert_eq!(response.handle, request.handle);
            assert_eq!(response.flags, request.flags);
            assert_eq!(response.payload.args_64(), request.payload.args_64());
            assert_eq!(response.status(), Err(moto_rt::Error::InvalidArgument));
        }

        let mut malformed_cid = moto_sdk::sys_io::api_vsock::local_cid_request();
        malformed_cid.id = 0x564f_4400;
        malformed_cid.flags = 1;
        expect_raw_vsock_error(
            &sender,
            &mut receiver,
            malformed_cid,
            moto_rt::Error::InvalidArgument,
        )
        .await;

        let mut cid = moto_sdk::sys_io::api_vsock::local_cid_request();
        cid.id = malformed_cid.id + 1;
        let response = raw_vsock_response(&sender, &mut receiver, cid).await;
        assert_eq!(
            moto_sdk::sys_io::api_vsock::decode_local_cid_response(&response),
            expected_cid
        );

        let peer = moto_sdk::sys_io::api_vsock::VsockAddr {
            cid: 2,
            port: 70_000,
        };
        let mut connect = moto_sdk::sys_io::api_vsock::connect_request(peer, 0).unwrap();
        connect.id = 0x564f_5000;
        let mut malformed_connect = connect;
        malformed_connect.id += 1;
        malformed_connect.flags = 1;
        expect_raw_vsock_error(
            &sender,
            &mut receiver,
            malformed_connect,
            moto_rt::Error::InvalidArgument,
        )
        .await;

        if mode == "absent" {
            expect_raw_vsock_error(&sender, &mut receiver, connect, moto_rt::Error::NotFound).await;
            expect_raw_vsock_error(
                &sender,
                &mut receiver,
                raw_vsock_bind(connect.id + 5),
                moto_rt::Error::NotFound,
            )
            .await;
        }
        for request in raw_vsock_controls(connect.id + 2) {
            expect_raw_vsock_error(&sender, &mut receiver, request, moto_rt::Error::NotFound).await;
        }
    });

    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .arg(VSOCK_DISCOVERY_DENIED_CHILD)
        .args(with_ip.then_some("with-ip"))
        .env(moto_sys::caps::MOTOR_OS_CAPS_ENV_KEY, "0x34c")
        .status()
        .unwrap();
    assert_eq!(Some(0), status.code());
    println!("vsock discovery: {mode} PASS");
}

pub fn test_vsock_discovery(mode: &str) {
    test_vsock_discovery_inner(mode, false);
}

/// Connect, drive, shut down: a host-owned channel comes up without a
/// thread, a pool entry, or a vdso object, and `request_shutdown` alone (no
/// reservation was ever taken) drains its driver to completion. I/O through
/// a host-owned channel becomes provable once explicit reservations land;
/// the driver's liveness is meanwhile covered by every other net test, since
/// the compatibility host runs the same `NetDriver::run`.
fn test_connect_drive_shutdown() {
    let completed = moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let (client, driver_task) = host_channel().await;
        client.request_shutdown();
        bounded(driver_task, 5).await
    });
    assert!(
        completed,
        "the NetDriver did not exit after request_shutdown()"
    );

    println!("net_driver::test_connect_drive_shutdown PASS");
}

/// Dropping a driver immediately after connect, before staging any work,
/// disconnects without allocation and leaves the retained client unusable.
fn test_drop_driver_immediately_after_connect() {
    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let (client, driver) = moto_sdk::io::net::connect()
            .await
            .expect("async connect to sys-io failed");
        drop(driver);
        assert_eq!(client.reservations(), 0);
        assert_eq!(client.try_reserve().err(), Some(ReserveError::ShuttingDown));
        assert_eq!(
            moto_sdk::io::net::vsock::availability(&client).await,
            Err(moto_rt::Error::NotConnected)
        );
    });

    println!("net_driver::test_drop_driver_immediately_after_connect PASS");
}

/// Threads that each connect a channel at the same moment. sys-io keeps
/// fewer listeners waiting than there are threads here, so most of these
/// connects are refused at first: `connect()` has to wait for a listener.
fn test_threads_that_start_together_all_connect() {
    const THREADS: usize = 32;
    let clients_before = crate::tcp::read_sys_io_metric("net.active_clients");
    for _ in 0..4 {
        let start = Arc::new(std::sync::Barrier::new(THREADS));
        let threads: Vec<_> = (0..THREADS)
            .map(|_| {
                let start = start.clone();
                std::thread::spawn(move || {
                    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
                        start.wait();
                        let (client, driver_task) = host_channel().await;
                        // The first request: a client that sys-io refused
                        // for want of a listener would learn it here.
                        moto_sdk::io::net::udp::UdpSocket::bind_reserved(
                            client.try_reserve().unwrap(),
                            &"127.0.0.1:0".parse().unwrap(),
                            None,
                        )
                        .await
                        .unwrap();
                        crate::net_harness::drain_host_channel(client, driver_task).await;
                    });
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
    }
    // Later tests count clients: let sys-io finish closing these first.
    crate::tcp::wait_for_sys_io_metric("net.active_clients", |n| n <= clients_before);

    println!("net_driver::test_threads_that_start_together_all_connect PASS");
}

/// Reservation-free RPCs staged before a closing driver starts cannot hold
/// that driver open or be reused after its RX task has exited.
fn test_queued_queries_fail_after_driver_exit() {
    use std::future::Future;
    use std::task::{Context, Poll};

    struct WakeFlag(std::sync::atomic::AtomicBool);

    impl std::task::Wake for WakeFlag {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }

    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let (client, driver) = moto_sdk::io::net::connect()
            .await
            .expect("async connect to sys-io failed");
        let mut availability = Box::pin(moto_sdk::io::net::vsock::availability(&client));
        let mut local_cid = Box::pin(moto_sdk::io::net::vsock::local_cid(&client));
        let availability_woke = Arc::new(WakeFlag(std::sync::atomic::AtomicBool::new(false)));
        let local_cid_woke = Arc::new(WakeFlag(std::sync::atomic::AtomicBool::new(false)));
        {
            let waker = std::task::Waker::from(availability_woke.clone());
            let mut context = Context::from_waker(&waker);
            assert!(matches!(
                availability.as_mut().poll(&mut context),
                Poll::Pending
            ));
            let waker = std::task::Waker::from(local_cid_woke.clone());
            let mut context = Context::from_waker(&waker);
            assert!(matches!(
                local_cid.as_mut().poll(&mut context),
                Poll::Pending
            ));
        }

        // Closing precedes task creation. RX therefore observes an empty
        // response ring and exits before TX publishes either queued request.
        client.request_shutdown();
        driver.run().await;
        assert_eq!(client.try_reserve().err(), Some(ReserveError::ShuttingDown));
        assert!(availability_woke.0.load(Ordering::Acquire));
        assert!(local_cid_woke.0.load(Ordering::Acquire));

        let waker = std::task::Waker::noop();
        let mut context = Context::from_waker(waker);
        assert_eq!(
            availability.as_mut().poll(&mut context),
            Poll::Ready(Err(moto_rt::Error::NotConnected))
        );
        assert_eq!(
            local_cid.as_mut().poll(&mut context),
            Poll::Ready(Err(moto_rt::Error::NotConnected))
        );
        drop((availability, local_cid));

        assert_eq!(client.reservations(), 0);
        assert_eq!(
            moto_sdk::io::net::vsock::availability(&client).await,
            Err(moto_rt::Error::NotConnected)
        );
    });

    println!("net_driver::test_queued_queries_fail_after_driver_exit PASS");
}

/// The reservation protocol: `try_reserve` fills exactly `capacity()`
/// slots, refuses the next with `AtCapacity`, and releasing the last
/// reservation -- with no `request_shutdown` anywhere -- closes the channel
/// to new reservations and exits the driver.
fn test_reservation_lifecycle() {
    let completed = moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let (client, driver_task) = host_channel().await;

        let capacity = client.capacity();
        assert!(capacity > 0);
        let mut reservations = Vec::new();
        for held in 0..capacity {
            assert_eq!(client.reservations(), held);
            reservations.push(client.try_reserve().expect("reserve within capacity"));
        }
        assert_eq!(
            client.try_reserve().err(),
            Some(ReserveError::AtCapacity),
            "a full channel accepted a fifth reservation"
        );

        // Not the last release: the channel must stay open.
        drop(reservations.pop());
        assert_eq!(client.reservations(), capacity - 1);
        reservations.push(client.try_reserve().expect("a freed slot was not reusable"));

        drop(reservations);
        assert_eq!(client.reservations(), 0);
        assert_eq!(
            client.try_reserve().err(),
            Some(ReserveError::ShuttingDown),
            "the last release did not close the channel"
        );
        bounded(driver_task, 5).await
    });
    assert!(
        completed,
        "the NetDriver did not exit after the last reservation was released"
    );

    println!("net_driver::test_reservation_lifecycle PASS");
}

/// Real I/O over a host-owned channel. Two UDP sockets bound with this
/// client's reservations exchange a datagram, and a TCP stream connected
/// with a third writes to a std echo peer (which runs on the ordinary pool
/// path) and reads its own bytes back -- all progress made only because
/// this host drives the channel's `NetDriver`. Dropping the sockets then
/// releases the last reservation and the driver exits on its own.
fn test_reserved_socket_io() {
    let echo_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_thread = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let (mut peer, _) = echo_listener.accept().unwrap();
        let mut buf = [0u8; 4];
        peer.read_exact(&mut buf).unwrap();
        peer.write_all(&buf).unwrap();
    });

    let completed = moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let (client, driver_task) = host_channel().await;

        let loopback: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
        let a = moto_sdk::io::net::udp::UdpSocket::bind_reserved(
            client.try_reserve().unwrap(),
            &loopback,
            None,
        )
        .await
        .expect("reserved UDP bind (a)");
        let b = moto_sdk::io::net::udp::UdpSocket::bind_reserved(
            client.try_reserve().unwrap(),
            &loopback,
            None,
        )
        .await
        .expect("reserved UDP bind (b)");

        assert_eq!(
            a.try_send_to(b"host channel", b.local_addr()),
            Ok(b"host channel".len())
        );
        let mut buf = [0u8; 64];
        let (len, from) = b
            .recv_from_future(&mut buf, false)
            .await
            .expect("reserved UDP recv");
        assert_eq!(&buf[..len], b"host channel");
        assert_eq!(&from, a.local_addr());

        let stream = moto_sdk::io::net::tcp::TcpStream::connect_reserved(
            client.try_reserve().unwrap(),
            &echo_addr,
            None,
            None,
            None,
        )
        .await
        .expect("reserved TCP connect");
        let mut written = 0;
        while written < 4 {
            match stream.try_write(&[&b"ping"[written..]]) {
                Ok(n) => written += n,
                Err(moto_rt::E_NOT_READY) => stream.writable().await,
                Err(err) => panic!("reserved TCP write failed: {err:?}"),
            }
        }
        let mut echoed = Vec::new();
        while echoed.len() < 4 {
            let mut buf = [0u8; 8];
            match stream.try_read(&mut [&mut buf], false) {
                Ok(0) => panic!("reserved TCP stream closed before the echo"),
                Ok(n) => echoed.extend_from_slice(&buf[..n]),
                Err(moto_rt::E_NOT_READY) => stream.readable().await,
                Err(err) => panic!("reserved TCP read failed: {err:?}"),
            }
        }
        assert_eq!(&echoed, b"ping");

        assert_eq!(client.reservations(), 3);
        drop((a, b, stream));
        bounded(driver_task, 5).await && client.reservations() == 0
    });
    assert!(
        completed,
        "the NetDriver did not exit after the reserved sockets dropped"
    );
    echo_thread.join().unwrap();

    println!("net_driver::test_reserved_socket_io PASS");
}

/// A host-owned listener: bound on one reservation, accepts armed only by
/// donation (`post_accept`), served by `try_accept`. This is the decision 2
/// flow end to end: sys-io completes the pre-posted request when the
/// connection arrives, this host's own driver poll queues it locally, and
/// `try_accept` claims it -- with no request posted, `try_accept` could
/// never succeed. The donated reservation becomes the accepted stream's
/// channel slot, and everything releases back to zero.
fn test_reserved_listener_accept() {
    let loopback: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();

    let mut runtime = moto_sdk::async_runtime::LocalRuntime::new();
    let (completed, peer_thread) = runtime.block_on(async {
        let (client, driver_task) = host_channel().await;

        let listener = moto_sdk::io::net::tcp::TcpListener::bind_reserved(
            client.try_reserve().unwrap(),
            &loopback,
            None,
            None,
        )
        .await
        .expect("reserved TCP listener bind");
        // The accept load the vdso pump's policy reads: nothing before the
        // donation, one posted request after it.
        assert_eq!(listener.accept_load(), (0, 0));
        listener.post_accept(client.try_reserve().unwrap());
        assert_eq!(listener.accept_load(), (1, 0));
        assert_eq!(client.reservations(), 2);

        // Nothing is queued before a connection arrives.
        assert_eq!(listener.try_accept().err(), Some(moto_rt::E_NOT_READY));

        let listener_addr = *listener.socket_addr();
        let peer_thread = std::thread::spawn(move || {
            use std::io::{Read, Write};
            let mut peer = std::net::TcpStream::connect(listener_addr).unwrap();
            peer.write_all(b"ping").unwrap();
            let mut buf = [0u8; 4];
            peer.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"pong");
        });

        // The completion is local: it is queued only once this host's
        // driver polls it in. Wait for the ready queue, bounded; the
        // posted request has then become the queued connection, and the
        // load must track that transition and empty after the claim.
        let mut arrived = false;
        for _ in 0..2000 {
            if listener.has_async_accepts() {
                arrived = true;
                break;
            }
            moto_sdk::async_runtime::sleep(Duration::from_millis(5)).await;
        }
        assert!(arrived, "no connection within 10s");
        assert_eq!(listener.accept_load(), (0, 1));
        let (stream, _remote_addr) = listener.try_accept().expect("queued reserved accept");
        assert_eq!(listener.accept_load(), (0, 0));
        // The donated slot became the stream's; the listener keeps its own.
        assert_eq!(client.reservations(), 2);

        let mut pinged = Vec::new();
        while pinged.len() < 4 {
            let mut buf = [0u8; 8];
            match stream.try_read(&mut [&mut buf], false) {
                Ok(0) => panic!("reserved accepted stream closed early"),
                Ok(n) => pinged.extend_from_slice(&buf[..n]),
                Err(moto_rt::E_NOT_READY) => stream.readable().await,
                Err(err) => panic!("reserved accepted read failed: {err:?}"),
            }
        }
        assert_eq!(&pinged, b"ping");
        let mut written = 0;
        while written < 4 {
            match stream.try_write(&[&b"pong"[written..]]) {
                Ok(n) => written += n,
                Err(moto_rt::E_NOT_READY) => stream.writable().await,
                Err(err) => panic!("reserved accepted write failed: {err:?}"),
            }
        }

        drop(stream);
        drop(listener);
        let exited = bounded(driver_task, 5).await;
        (exited && client.reservations() == 0, peer_thread)
    });
    assert!(
        completed,
        "the NetDriver did not exit after the reserved listener and stream dropped"
    );
    peer_thread.join().unwrap();

    println!("net_driver::test_reserved_listener_accept PASS");
}

/// Spawn a std-path peer that connects, pings, and expects the pong. The
/// byte round-trip is what proves a redelivered connection live.
fn spawn_pingpong_peer(addr: std::net::SocketAddr) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        let mut peer = std::net::TcpStream::connect(addr).unwrap();
        peer.write_all(b"ping").unwrap();
        let mut buf = [0u8; 4];
        peer.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"pong");
    })
}

/// Serve one ping/pong exchange on the native side of an accepted stream.
async fn serve_pingpong(stream: &moto_sdk::io::net::tcp::TcpStream) {
    let mut pinged = Vec::new();
    while pinged.len() < 4 {
        let mut buf = [0u8; 8];
        match stream.try_read(&mut [&mut buf], false) {
            Ok(0) => panic!("peer closed before the ping"),
            Ok(n) => pinged.extend_from_slice(&buf[..n]),
            Err(moto_rt::E_NOT_READY) => stream.readable().await,
            Err(err) => panic!("native read failed: {err:?}"),
        }
    }
    assert_eq!(&pinged, b"ping");
    let mut written = 0;
    while written < 4 {
        match stream.try_write(&[&b"pong"[written..]]) {
            Ok(n) => written += n,
            Err(moto_rt::E_NOT_READY) => stream.writable().await,
            Err(err) => panic!("native write failed: {err:?}"),
        }
    }
}

/// Decision 2's park contract, pinned from the sharp side: with a
/// connection already established and waiting inside sys-io, an accept on
/// a host-owned listener with no donation outstanding must NOT complete --
/// nothing was posted, so nothing may arrive. The donation then completes
/// the same accept flow and serves that waiting connection.
fn test_reserved_accept_parks_until_donation() {
    let loopback: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();

    let mut runtime = moto_sdk::async_runtime::LocalRuntime::new();
    let (completed, peer_thread) = runtime.block_on(async {
        let (client, driver_task) = host_channel().await;

        let listener = moto_sdk::io::net::tcp::TcpListener::bind_reserved(
            client.try_reserve().unwrap(),
            &loopback,
            None,
            None,
        )
        .await
        .expect("reserved TCP listener bind");
        let peer_thread = spawn_pingpong_peer(*listener.socket_addr());

        // The peer's connect establishes inside sys-io regardless; the
        // undonated accept still must sit out the whole bound.
        assert!(
            !bounded(listener.accept(), 2).await,
            "an accept with no donation outstanding completed"
        );

        listener.post_accept(client.try_reserve().unwrap());
        let (stream, _addr) = bounded_output(listener.accept(), 5)
            .await
            .expect("donated accept did not complete")
            .expect("donated accept failed");
        serve_pingpong(&stream).await;

        drop(stream);
        drop(listener);
        let exited = bounded(driver_task, 5).await;
        (exited && client.reservations() == 0, peer_thread)
    });
    assert!(completed, "the NetDriver did not exit after teardown");
    peer_thread.join().unwrap();

    println!("net_driver::test_reserved_accept_parks_until_donation PASS");
}

/// Reserved sibling of `test_cancelled_native_accept_redelivers_connection`
/// (Stage 4 decision 5): an accept cancelled while parked on a host-owned
/// listener spends nothing -- the donated request's connection reaches the
/// next caller, alive.
fn test_reserved_cancelled_accept_redelivers() {
    let loopback: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();

    let mut runtime = moto_sdk::async_runtime::LocalRuntime::new();
    let (completed, peer_thread) = runtime.block_on(async {
        let (client, driver_task) = host_channel().await;

        let listener = moto_sdk::io::net::tcp::TcpListener::bind_reserved(
            client.try_reserve().unwrap(),
            &loopback,
            None,
            None,
        )
        .await
        .expect("reserved TCP listener bind");
        listener.post_accept(client.try_reserve().unwrap());

        // Park a caller (the donation is the outstanding request; parking
        // posts nothing), then cancel it before any connection exists.
        {
            let mut accept = Box::pin(listener.accept());
            let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
            assert!(accept.as_mut().poll(&mut cx).is_pending());
        }

        let peer_thread = spawn_pingpong_peer(*listener.socket_addr());
        let (stream, _addr) = bounded_output(listener.accept(), 5)
            .await
            .expect("the connection was not redelivered to the next caller")
            .expect("redelivered accept failed");
        serve_pingpong(&stream).await;

        drop(stream);
        drop(listener);
        let exited = bounded(driver_task, 5).await;
        (exited && client.reservations() == 0, peer_thread)
    });
    assert!(completed, "the NetDriver did not exit after teardown");
    peer_thread.join().unwrap();

    println!("net_driver::test_reserved_cancelled_accept_redelivers PASS");
}

/// Reserved sibling of `test_delivered_then_cancelled_native_accept_
/// redelivers` (Stage 4 decision 5): the response reaches the cancelled
/// caller's one-shot, the caller drops without polling, and the rollback
/// re-queues the live connection for the next caller.
fn test_reserved_delivered_then_cancelled_accept_redelivers() {
    struct WakeFlag(std::sync::atomic::AtomicBool);

    impl std::task::Wake for WakeFlag {
        fn wake(self: std::sync::Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &std::sync::Arc<Self>) {
            self.0.store(true, std::sync::atomic::Ordering::Release);
        }
    }

    let loopback: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();

    let mut runtime = moto_sdk::async_runtime::LocalRuntime::new();
    let (completed, peer_thread) = runtime.block_on(async {
        let (client, driver_task) = host_channel().await;

        let listener = moto_sdk::io::net::tcp::TcpListener::bind_reserved(
            client.try_reserve().unwrap(),
            &loopback,
            None,
            None,
        )
        .await
        .expect("reserved TCP listener bind");
        listener.post_accept(client.try_reserve().unwrap());

        let mut accept = Box::pin(listener.accept());
        let flag = std::sync::Arc::new(WakeFlag(std::sync::atomic::AtomicBool::new(false)));
        let waker = std::task::Waker::from(flag.clone());
        let mut cx = core::task::Context::from_waker(&waker);
        assert!(accept.as_mut().poll(&mut cx).is_pending());

        let peer_thread = spawn_pingpong_peer(*listener.socket_addr());

        // The driver task delivers the response into the parked caller's
        // one-shot and fires this waker; only then is dropping the future
        // the delivered-then-cancelled window.
        let mut waited = 0;
        while !flag.0.load(std::sync::atomic::Ordering::Acquire) {
            assert!(waited < 2000, "accept response was never delivered");
            moto_sdk::async_runtime::sleep(Duration::from_millis(5)).await;
            waited += 1;
        }
        drop(accept);

        let (stream, _addr) = bounded_output(listener.accept(), 5)
            .await
            .expect("the connection was not redelivered after cancellation")
            .expect("redelivered accept failed");
        serve_pingpong(&stream).await;

        drop(stream);
        drop(listener);
        let exited = bounded(driver_task, 5).await;
        (exited && client.reservations() == 0, peer_thread)
    });
    assert!(completed, "the NetDriver did not exit after teardown");
    peer_thread.join().unwrap();

    println!("net_driver::test_reserved_delivered_then_cancelled_accept_redelivers PASS");
}

/// Accept requests riding donations from two different channels must not
/// collide in the listener's in-flight map. Request ids were per-channel
/// counters, each starting at 1, and the map is keyed by bare id: with one
/// accept outstanding on channel A (its id 2, after the bind's id 1), the
/// second accept on a fresh channel B also drew id 2 and hit the
/// `post_accept_reservation` uniqueness assert -- a vdso panic that killed
/// the process with 0xbadc0de (observed as systest dying with ssh status
/// 222). Ids are process-global now; this pins the cross-channel shape the
/// vdso accept pump produces whenever the pool hands it another channel's
/// slot.
fn test_accept_ids_unique_across_channels() {
    let loopback: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();

    // Channel B on its own runtime thread, as in production: one
    // LocalRuntime hosts one channel driver (the wake-on-sleep slot is
    // single-handle). The thread ends when B's last reservation releases.
    let (client_b_tx, client_b_rx) = std::sync::mpsc::channel();
    let driver_b_thread = std::thread::spawn(move || {
        moto_sdk::async_runtime::LocalRuntime::new().block_on(async move {
            let (client, driver) = moto_sdk::io::net::connect()
                .await
                .expect("async connect to sys-io failed");
            client_b_tx.send(client).unwrap();
            driver.run().await;
        });
    });
    let client_b = client_b_rx.recv().unwrap();

    let mut runtime = moto_sdk::async_runtime::LocalRuntime::new();
    let result = runtime.block_on(async {
        let (client_a, driver_a) = host_channel().await;

        let listener = moto_sdk::io::net::tcp::TcpListener::bind_reserved(
            client_a.try_reserve().unwrap(),
            &loopback,
            None,
            None,
        )
        .await
        .expect("reserved TCP listener bind");

        // One in-flight accept on A, then two on B: the pre-fix
        // per-channel id counters made the second B request reuse A's
        // outstanding id.
        listener.post_accept(client_a.try_reserve().unwrap());
        listener.post_accept(client_b.try_reserve().unwrap());
        listener.post_accept(client_b.try_reserve().unwrap());
        assert_eq!(listener.accept_load(), (3, 0));

        let listener_addr = *listener.socket_addr();
        let peer_threads: Vec<_> = (0..3)
            .map(|_| {
                std::thread::spawn(move || {
                    use std::io::Write;
                    let mut peer = std::net::TcpStream::connect(listener_addr).unwrap();
                    peer.write_all(b"ping").unwrap();
                })
            })
            .collect();

        // Hold the accepted streams until the peers are done: dropping one
        // eagerly closes it, and a peer whose 4-byte write loses that race
        // sees NotConnected (observed as a release-gate flake).
        let mut accepted = Vec::new();
        let mut all_accepted = true;
        for _ in 0..3 {
            match bounded_output(listener.accept(), 5).await {
                Some(result) => accepted.push(result.expect("cross-channel accept failed")),
                None => all_accepted = false,
            }
        }
        (all_accepted, accepted, peer_threads, driver_a)
    });
    let (all_accepted, accepted, peer_threads, driver_a) = result;
    assert!(all_accepted, "cross-channel accept did not complete");
    for peer in peer_threads {
        peer.join().unwrap();
    }
    drop(accepted);
    // Socket drops queue their closes; keep A running until it sends them.
    assert!(
        runtime.block_on(async { bounded(driver_a, 5).await }),
        "cross-channel accept driver A did not exit"
    );
    drop(client_b);
    driver_b_thread.join().unwrap();
    println!("net_driver::test_accept_ids_unique_across_channels PASS");
}

/// A readiness check made while TX pages are exhausted must subscribe to
/// the page-release edge, even when the caller has not attempted a write.
fn test_writable_check_arms_page_waiter() {
    use moto_sdk::io::net::readiness::{NetEventListener, Readiness};

    struct Observer(AtomicUsize);
    impl NetEventListener for Observer {
        fn on_readiness(&self, edges: Readiness) {
            if edges.contains(Readiness::WRITABLE) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let peer = std::thread::spawn(move || {
        let (_stream, _) = listener.accept().unwrap();
        done_rx.recv().unwrap();
    });

    let observer = Arc::new(Observer(AtomicUsize::new(0)));
    let mut runtime = moto_sdk::async_runtime::LocalRuntime::new();
    runtime.block_on(async {
        let (client, driver_task) = host_channel().await;
        let stream = moto_sdk::io::net::tcp::TcpStream::connect_reserved(
            client.try_reserve().unwrap(),
            &addr,
            None,
            Some(observer.clone() as Arc<dyn NetEventListener>),
            None,
        )
        .await
        .unwrap();

        let before = observer.0.load(Ordering::SeqCst);
        stream.with_tx_pages_exhausted_for_test(|| {
            assert!(!stream.have_write_buffer_space());
            // This is the native operation the VDSO calls when a WRITABLE
            // interest is registered. No write is needed to arm the waiter.
            stream.maybe_can_write();
            assert_eq!(observer.0.load(Ordering::SeqCst), before);
        });
        assert!(stream.have_write_buffer_space());
        assert!(
            observer.0.load(Ordering::SeqCst) > before,
            "TX-page release did not restore WRITABLE"
        );

        drop(stream);
        assert!(bounded(driver_task, 5).await, "driver did not exit");
    });
    done_tx.send(()).unwrap();
    peer.join().unwrap();
    println!("net_driver::test_writable_check_arms_page_waiter PASS");
}

/// A partial nonblocking write must be answered by a WRITABLE edge once
/// space returns. Under epoll semantics a partial write means "buffer
/// full, an edge is owed when it drains", and tokio's PollEvented clears
/// its cached WRITABLE on `n < buf.len()` without ever seeing a
/// WouldBlock; before the fix only an E_NOT_READY armed the re-raise, so
/// a mid-write page-pool exhaustion parked such a writer forever (the
/// russhd SFTP stall).
///
/// The channel TX pool is finite and the peer reads nothing during the
/// fill, so exhaustion is deterministic. A 4-page write returns partial
/// when fewer than 4 pages remain; if the pool size is an exact multiple
/// of 4 the first fill ends in E_NOT_READY instead -- then the peer
/// drains, and a second fill led by one 1-page write shifts alignment so
/// its tail is guaranteed partial.
fn test_partial_write_raises_writable() {
    use moto_sdk::io::net::readiness::{NetEventListener, Readiness};

    struct CountingObserver {
        writable: AtomicUsize,
    }
    impl NetEventListener for CountingObserver {
        fn on_readiness(&self, edges: Readiness) {
            if edges.contains(Readiness::WRITABLE) {
                self.writable.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    const PAGE: usize = moto_sdk::ipc::io_channel::PAGE_SIZE;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let (drain_tx, drain_rx) = std::sync::mpsc::channel::<()>();
    let peer_thread = std::thread::spawn(move || {
        use std::io::Read;
        let (mut peer, _) = listener.accept().unwrap();
        // Bounded reads: each drain pass ends at a timeout, not at EOF.
        peer.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let mut total = 0usize;
        let mut buf = vec![0u8; 64 * 1024];
        // Drain on demand; EOF or a dropped sender ends the loop.
        while drain_rx.recv().is_ok() {
            loop {
                match peer.read(&mut buf) {
                    Ok(0) => return total,
                    Ok(n) => total += n,
                    Err(_) => break, // timeout: drained for now
                }
            }
        }
        total
    });

    let observer = Arc::new(CountingObserver {
        writable: AtomicUsize::new(0),
    });

    let mut runtime = moto_sdk::async_runtime::LocalRuntime::new();
    let saw_edge = runtime.block_on(async {
        let (client, driver_task) = host_channel().await;

        let stream = moto_sdk::io::net::tcp::TcpStream::connect_reserved(
            client.try_reserve().unwrap(),
            &peer_addr,
            None,
            Some(observer.clone() as Arc<dyn NetEventListener>),
            None,
        )
        .await
        .expect("reserved TCP connect");

        let big = vec![7u8; 4 * PAGE];
        let lead = vec![7u8; PAGE];

        let mut partial = false;
        for fill in 0..2 {
            if fill == 1 {
                // Exact-multiple pool: drain, then shift alignment by one
                // page so this fill's tail cannot land on a boundary.
                drain_tx.send(()).unwrap();
                let mut spins = 0;
                loop {
                    match stream.try_write(&[&lead]) {
                        Ok(n) if n == PAGE => break,
                        Ok(_) | Err(_) => {
                            spins += 1;
                            assert!(spins < 2000, "pool never refilled after drain");
                            moto_sdk::async_runtime::sleep(Duration::from_millis(5)).await;
                        }
                    }
                }
            }
            loop {
                match stream.try_write(&[&big]) {
                    Ok(n) if n == big.len() => continue,
                    Ok(n) => {
                        assert!(n > 0 && n < big.len());
                        partial = true;
                        break;
                    }
                    Err(err) => {
                        assert_eq!(err, moto_rt::E_NOT_READY);
                        break;
                    }
                }
            }
            if partial {
                break;
            }
        }
        assert!(partial, "the fill never produced a partial write");

        // The claim: draining (space returning) must raise WRITABLE even
        // though the last write was partial, not E_NOT_READY.
        let edges_before = observer.writable.load(Ordering::SeqCst);
        drain_tx.send(()).unwrap();
        let mut saw_edge = false;
        for _ in 0..2000 {
            if observer.writable.load(Ordering::SeqCst) > edges_before {
                saw_edge = true;
                break;
            }
            moto_sdk::async_runtime::sleep(Duration::from_millis(5)).await;
        }
        drop(stream);
        assert!(
            bounded(driver_task, 5).await,
            "partial-write test driver did not exit"
        );
        saw_edge
    });
    assert!(saw_edge, "no WRITABLE edge after a partial write");

    drop(drain_tx);
    drop(runtime);
    let _ = peer_thread.join().unwrap();
    println!("net_driver::test_partial_write_raises_writable PASS");
}

/// A connected UDP socket must not raise READABLE for a foreign
/// datagram: the source filter ran only at read time, so an arrival from
/// a non-peer raised a spurious READABLE with nothing readable -- the
/// mio udp discard contract (kernel-side filtering on Linux), seen as a
/// storm-soak mio-test flake. The observer is installed at bind and the
/// sends happen after, so the arrival exercises the edge path, not the
/// registration-time synthesis.
fn test_connected_udp_ignores_foreign_datagrams() {
    use moto_sdk::io::net::readiness::{NetEventListener, Readiness};

    struct CountingObserver {
        readable: AtomicUsize,
    }
    impl NetEventListener for CountingObserver {
        fn on_readiness(&self, edges: Readiness) {
            if edges.contains(Readiness::READABLE) {
                self.readable.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    let observer = Arc::new(CountingObserver {
        readable: AtomicUsize::new(0),
    });

    let mut runtime = moto_sdk::async_runtime::LocalRuntime::new();
    runtime.block_on(async {
        let (client, driver_task) = host_channel().await;
        let loopback: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();

        let rx = moto_sdk::io::net::udp::UdpSocket::bind_reserved(
            client.try_reserve().unwrap(),
            &loopback,
            Some(observer.clone() as Arc<dyn NetEventListener>),
        )
        .await
        .expect("reserved UDP bind (rx)");
        let peer = moto_sdk::io::net::udp::UdpSocket::bind_reserved(
            client.try_reserve().unwrap(),
            &loopback,
            None,
        )
        .await
        .expect("reserved UDP bind (peer)");
        let outside = moto_sdk::io::net::udp::UdpSocket::bind_reserved(
            client.try_reserve().unwrap(),
            &loopback,
            None,
        )
        .await
        .expect("reserved UDP bind (outside)");

        rx.connect(peer.local_addr());

        assert_eq!(
            outside.try_send_to(b"foreign", rx.local_addr()),
            Ok(b"foreign".len())
        );
        // Bounded settle for the negative claim; the spurious edge fired
        // within delivery latency (milliseconds) when present.
        for _ in 0..100 {
            if observer.readable.load(Ordering::SeqCst) > 0 {
                break;
            }
            moto_sdk::async_runtime::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            observer.readable.load(Ordering::SeqCst),
            0,
            "spurious READABLE for a foreign datagram on a connected socket"
        );
        let mut buf = [0u8; 64];
        assert_eq!(
            rx.try_recv_from(&mut buf, false).err(),
            Some(moto_rt::E_NOT_READY),
            "a foreign datagram was delivered to a connected socket"
        );

        // The peer's datagram must still raise the edge and arrive.
        assert_eq!(
            peer.try_send_to(b"from-peer", rx.local_addr()),
            Ok(b"from-peer".len())
        );
        let mut edged = false;
        for _ in 0..2000 {
            if observer.readable.load(Ordering::SeqCst) > 0 {
                edged = true;
                break;
            }
            moto_sdk::async_runtime::sleep(Duration::from_millis(5)).await;
        }
        assert!(edged, "no READABLE for the connected peer's datagram");
        let (len, from) = rx
            .try_recv_from(&mut buf, false)
            .expect("the peer's datagram was not readable");
        assert_eq!(&buf[..len], b"from-peer");
        assert_eq!(&from, peer.local_addr());
        drop((rx, peer, outside));
        assert!(
            bounded(driver_task, 5).await,
            "connected-UDP test driver did not exit"
        );
    });
    println!("net_driver::test_connected_udp_ignores_foreign_datagrams PASS");
}

/// The enabling invariant of the vDSO recheck removal (networking plan
/// step 3): dropping parked futures on a quiet socket leaves every waiter
/// count at zero on its own -- no later packet, page-free, or recheck tick
/// cleans up after them. The RX counts are exact (nothing ever arrives);
/// the TX round tolerates sys-io still draining early fills and only
/// commits once registrations stick.
fn test_dropped_futures_leave_no_waiters() {
    use core::pin::Pin;
    use core::task::Poll;

    const PAGE: usize = moto_sdk::ipc::io_channel::PAGE_SIZE;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let (drain_tx, drain_rx) = std::sync::mpsc::channel::<()>();
    let peer_thread = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let (mut peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        // Quiet until asked; a drain request empties what is queued (the
        // timeout ends a pass), then acks so the test can read something.
        let mut buf = vec![0u8; 64 * 1024];
        while drain_rx.recv().is_ok() {
            loop {
                match peer.read(&mut buf) {
                    Ok(0) => return,
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
            peer.write_all(b"ack!").unwrap();
        }
    });

    let mut runtime = moto_sdk::async_runtime::LocalRuntime::new();
    runtime.block_on(async {
        let (client, driver_task) = host_channel().await;

        let stream = moto_sdk::io::net::tcp::TcpStream::connect_reserved(
            client.try_reserve().unwrap(),
            &peer_addr,
            None,
            None,
            None,
        )
        .await
        .expect("reserved TCP connect");
        let loopback: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
        let udp = moto_sdk::io::net::udp::UdpSocket::bind_reserved(
            client.try_reserve().unwrap(),
            &loopback,
            None,
        )
        .await
        .expect("reserved UDP bind");

        // RX: park readiness futures and full read futures on sockets with
        // nothing readable, then drop them.
        let mut tcp_readables: Vec<_> = (0..16).map(|_| stream.readable()).collect();
        let mut udp_readables: Vec<_> = (0..16).map(|_| udp.readable()).collect();
        let mut tcp_buf = [0u8; 8];
        let mut tcp_bufs = [&mut tcp_buf[..]];
        let mut tcp_read = stream.read_future(&mut tcp_bufs, false);
        let mut udp_buf = [0u8; 8];
        let mut udp_read = udp.recv_from_future(&mut udp_buf, false);
        core::future::poll_fn(|cx| {
            for f in tcp_readables.iter_mut() {
                assert!(Pin::new(f).poll(cx).is_pending());
            }
            for f in udp_readables.iter_mut() {
                assert!(Pin::new(f).poll(cx).is_pending());
            }
            assert!(Pin::new(&mut tcp_read).poll(cx).is_pending());
            assert!(Pin::new(&mut udp_read).poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert_eq!(stream.rx_waiter_count(), 17);
        assert_eq!(udp.rx_waiter_count(), 17);

        drop((tcp_readables, tcp_read, udp_readables, udp_read));
        assert_eq!(stream.rx_waiter_count(), 0, "TCP rx waiters retained");
        assert_eq!(udp.rx_waiter_count(), 0, "UDP rx waiters retained");

        // TX: exhaust the channel page pool, park writers, drop them. A
        // round where everything still polls Ready (sys-io mid-drain) is
        // retried; with the peer not reading, capacity is finite.
        let big = vec![7u8; 4 * PAGE];
        let wbufs = [&big[..]];
        let mut registered = 0;
        for _round in 0..100 {
            loop {
                match stream.try_write(&[&big]) {
                    Ok(_) => continue,
                    Err(err) => {
                        assert_eq!(err, moto_rt::E_NOT_READY);
                        break;
                    }
                }
            }
            let mut writables: Vec<_> = (0..16).map(|_| stream.writable()).collect();
            let mut tcp_write = stream.write_future(&wbufs);
            let pending = core::future::poll_fn(|cx| {
                let mut pending = 0;
                for f in writables.iter_mut() {
                    if Pin::new(f).poll(cx).is_pending() {
                        pending += 1;
                    }
                }
                if Pin::new(&mut tcp_write).poll(cx).is_pending() {
                    pending += 1;
                }
                Poll::Ready(pending)
            })
            .await;
            drop((writables, tcp_write));
            if pending > 0 {
                registered = pending;
                break;
            }
        }
        assert!(registered > 0, "no TX waiter ever registered");
        assert_eq!(stream.tx_waiter_count(), 0, "TX waiters retained");

        // Functional tail: the same socket still moves data both ways, and
        // the drain-driven page-free wake reaches a fresh writable().
        drain_tx.send(()).unwrap();
        let mut done = 0;
        while done < 4 {
            match stream.try_write(&[&b"tail"[done..]]) {
                Ok(n) => done += n,
                Err(moto_rt::E_NOT_READY) => stream.writable().await,
                Err(err) => panic!("post-drop write failed: {err:?}"),
            }
        }
        let mut acked = Vec::new();
        while acked.len() < 4 {
            let mut buf = [0u8; 8];
            match stream.try_read(&mut [&mut buf], false) {
                Ok(0) => panic!("peer closed before the ack"),
                Ok(n) => acked.extend_from_slice(&buf[..n]),
                Err(moto_rt::E_NOT_READY) => stream.readable().await,
                Err(err) => panic!("post-drop read failed: {err:?}"),
            }
        }
        assert_eq!(&acked, b"ack!");
        drop((stream, udp));
        assert!(
            bounded(driver_task, 5).await,
            "dropped-future test driver did not exit"
        );
    });

    drop(drain_tx);
    peer_thread.join().unwrap();
    println!("net_driver::test_dropped_futures_leave_no_waiters PASS");
}

/// Losing sys-io fails every kind of work parked on the channel and retires
/// the driver instead of spinning on the dead server handle.
fn test_channel_failure_wakes_every_waiter() {
    use moto_sdk::ipc::io_channel::PAGE_SIZE;
    use std::future::Future;
    use std::sync::atomic::AtomicBool;
    use std::task::Poll;

    let peer_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let peer_addr = peer_listener.local_addr().unwrap();
    let release_peer = Arc::new(AtomicBool::new(false));
    let peer_release = release_peer.clone();
    let peer = std::thread::spawn(move || {
        let (_stream, _) = peer_listener.accept().unwrap();
        while !peer_release.load(Ordering::Acquire) {
            std::thread::yield_now();
        }
    });

    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let (client, driver_task) = host_channel().await;
        let stream = moto_sdk::io::net::tcp::TcpStream::connect_reserved(
            client.try_reserve().unwrap(),
            &peer_addr,
            None,
            None,
            None,
        )
        .await
        .unwrap();
        let loopback: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
        let udp = moto_sdk::io::net::udp::UdpSocket::bind_reserved(
            client.try_reserve().unwrap(),
            &loopback,
            None,
        )
        .await
        .unwrap();
        let listener = moto_sdk::io::net::tcp::TcpListener::bind_reserved(
            client.try_reserve().unwrap(),
            &loopback,
            None,
            None,
        )
        .await
        .unwrap();
        listener.post_accept(client.try_reserve().unwrap());

        let mut tcp_byte = [0_u8; 1];
        let mut tcp_bufs = [&mut tcp_byte[..]];
        let mut tcp_read = Box::pin(stream.read_future(&mut tcp_bufs, false));
        let mut udp_byte = [0_u8; 1];
        let mut udp_read = Box::pin(udp.recv_from_future(&mut udp_byte, false));
        let mut accept = Box::pin(listener.accept());
        let mut ttl = Box::pin(stream.ttl_async());
        let mut local_cid = Box::pin(moto_sdk::io::net::vsock::local_cid(&client));

        core::future::poll_fn(|cx| {
            assert!(tcp_read.as_mut().poll(cx).is_pending());
            assert!(udp_read.as_mut().poll(cx).is_pending());
            assert!(accept.as_mut().poll(cx).is_pending());
            assert!(ttl.as_mut().poll(cx).is_pending());
            assert!(local_cid.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert_eq!(stream.rx_waiter_count(), 1);
        assert_eq!(udp.rx_waiter_count(), 1);
        assert_eq!(listener.channel_rpc_waiter_count_for_test(), 3);

        // Accept a prefix into the pending page, then park on the full queue.
        assert_eq!(stream.try_write(&[b"x"]), Ok(1));
        stream.fill_stream_drop_send_queue_for_test();
        let mut write = stream.write_future(&[&[0; PAGE_SIZE]]);
        assert!(futures::poll!(&mut write).is_pending());
        client.fail_for_test();
        assert_eq!(futures::poll!(write), Poll::Ready(Ok(PAGE_SIZE - 1)));
        assert_eq!(stream.try_write(&[b"x"]), Err(moto_rt::E_NOT_CONNECTED));
        assert_eq!(stream.tx_waiter_count(), 0);

        core::future::poll_fn(|cx| {
            assert_eq!(
                tcp_read.as_mut().poll(cx),
                Poll::Ready(Err(moto_rt::E_NOT_CONNECTED))
            );
            assert!(matches!(
                udp_read.as_mut().poll(cx),
                Poll::Ready(Err(moto_rt::E_NOT_CONNECTED))
            ));
            assert!(matches!(
                accept.as_mut().poll(cx),
                Poll::Ready(Err(moto_rt::E_NOT_CONNECTED))
            ));
            assert_eq!(
                ttl.as_mut().poll(cx),
                Poll::Ready(Err(moto_rt::E_NOT_CONNECTED))
            );
            assert_eq!(
                local_cid.as_mut().poll(cx),
                Poll::Ready(Err(moto_rt::Error::NotConnected))
            );
            Poll::Ready(())
        })
        .await;
        assert_eq!(stream.rx_waiter_count(), 0);
        assert_eq!(udp.rx_waiter_count(), 0);
        assert_eq!(listener.channel_rpc_waiter_count_for_test(), 0);
        assert_eq!(client.try_reserve().err(), Some(ReserveError::ShuttingDown));

        drop((tcp_read, udp_read, accept, ttl, local_cid));
        drop((stream, udp, listener));
        assert_eq!(client.reservations(), 0);
        assert!(
            bounded(driver_task, 5).await,
            "failed NetDriver did not exit"
        );
    });

    release_peer.store(true, Ordering::Release);
    peer.join().unwrap();
    println!("net_driver::test_channel_failure_wakes_every_waiter PASS");
}

/// A terminal UDP event reaches even a bind whose caller has not resumed,
/// wakes blocked I/O, and leaves another binding on the same channel usable.
fn test_udp_binding_invalidation() {
    use core::future::Future;
    use core::task::{Context, Poll};
    use moto_sdk::io::net::udp::UdpSocket;

    struct Wakes(AtomicUsize);
    impl std::task::Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    // Only the DNS listener persists in the standard/developer image. The preceding driver's
    // exit closes its channel before sys-io necessarily finishes teardown;
    // do not capture those disappearing sockets as a persistent baseline.
    crate::tcp::wait_for_sys_io_metric("net.udp_sockets", |n| n == 1);
    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let (client, driver_task) = host_channel().await;
        let anchor = client.try_reserve().unwrap();
        let loopback = "127.0.0.1:0".parse().unwrap();
        let mut bind = Box::pin(UdpSocket::bind_reserved(
            client.try_reserve().unwrap(),
            &loopback,
            None,
        ));
        core::future::poll_fn(|cx| {
            assert!(bind.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        // Drive the response, but do not poll the bind future again yet.
        crate::net_harness::wait_until("UDP registration before bind resumes", || {
            client.udp_handles_for_test().len() == 1
        })
        .await;
        let handle = client.udp_handles_for_test()[0];
        client.invalidate_udp_for_test(handle);
        let invalid = bind.await.unwrap();
        let destination = "127.0.0.1:12345".parse().unwrap();
        assert_eq!(
            invalid.try_send_to(b"closed", &destination),
            Err(moto_rt::E_NOT_CONNECTED)
        );
        assert_eq!(client.reservations(), 1);
        drop(invalid);

        let socket = UdpSocket::bind_reserved(client.try_reserve().unwrap(), &loopback, None)
            .await
            .unwrap();
        let survivor = UdpSocket::bind_reserved(client.try_reserve().unwrap(), &loopback, None)
            .await
            .unwrap();
        let wakes = Arc::new(Wakes(AtomicUsize::new(0)));
        let waker = std::task::Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        let mut byte = [0];
        let mut receive = Box::pin(socket.recv_from_future(&mut byte, false));
        assert!(receive.as_mut().poll(&mut cx).is_pending());
        socket.with_tx_pages_exhausted_for_test(|| {
            for _ in 0..moto_sdk::io_internal::udp_queues::UDP_QUEUE_MAX_DATAGRAMS {
                assert_eq!(socket.try_send_to(b"queued", &destination), Ok(6));
            }
            let mut send = core::pin::pin!(socket.send_to_future(b"blocked", &destination));
            let mut writable = core::pin::pin!(socket.writable());
            assert!(send.as_mut().poll(&mut cx).is_pending());
            assert!(writable.as_mut().poll(&mut cx).is_pending());
            let before = wakes.0.load(Ordering::Relaxed);
            client.invalidate_udp_for_test(socket.handle());
            assert!(wakes.0.load(Ordering::Relaxed) >= before + 3);
            assert_eq!(
                send.as_mut().poll(&mut cx),
                Poll::Ready(Err(moto_rt::E_NOT_CONNECTED))
            );
            assert!(writable.as_mut().poll(&mut cx).is_ready());
            assert!(matches!(
                receive.as_mut().poll(&mut cx),
                Poll::Ready(Err(moto_rt::E_NOT_CONNECTED))
            ));
        });
        assert_eq!(socket.rx_waiter_count(), 0);
        assert_eq!(socket.tx_waiter_count(), 0);
        assert_eq!(client.reservations(), 2);
        // Late events are harmless after the handle has been unregistered.
        client.invalidate_udp_for_test(socket.handle());
        assert_eq!(survivor.try_send_to(b"live", survivor.local_addr()), Ok(4));
        let mut bytes = [0; 4];
        let (length, _) = bounded_output(survivor.recv_from_future(&mut bytes, false), 5)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&bytes[..length], b"live");
        drop(receive);
        drop((socket, survivor, anchor));
        assert!(
            bounded(driver_task, 5).await,
            "UDP invalidation driver did not exit"
        );
        assert_eq!(client.reservations(), 0);
    });
    // Test events model server removal; closing the test channel reclaims the
    // real server handles left behind by that injection.
    crate::tcp::wait_for_sys_io_metric("net.udp_sockets", |n| n == 1);
    println!("net_driver::test_udp_binding_invalidation PASS");
}

/// A pending invalidation at the end of a full ring wins over both
/// writable callbacks and parked writers. The next event needs a fresh wait.
fn test_pending_invalidation_precedes_tx_wake() {
    use moto_sdk::async_runtime::AsFuture;
    use moto_sdk::io::net::readiness::{NetEventListener, Readiness};
    use moto_sdk::io::net::udp::UdpSocket;
    use moto_sdk::ipc::io_channel::{ClientConnection, Msg, QUEUE_SIZE, ServerConnection};
    use moto_sdk::sys_io::api_net::{self, NetCmd};

    #[derive(Default)]
    struct Observer(AtomicUsize);
    impl NetEventListener for Observer {
        fn on_readiness(&self, edges: Readiness) {
            if edges == Readiness::WRITABLE {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let url = "systest_net_driver_tx_rx_order";
        let mut server = ServerConnection::create(url).unwrap();
        let raw_client = ClientConnection::connect(url).unwrap();
        server.wait_handle().as_future().await.unwrap();
        server.accept().unwrap();

        // Hold a page on the first socket's subchannel. Returning a local
        // page frees space without waking RX through the kernel handle.
        let held = raw_client
            .alloc_page(api_net::io_subchannel_mask(0))
            .unwrap();
        let (client, driver) = moto_sdk::io::net::channel::from_conn_for_test(raw_client).unwrap();
        let driver_task = moto_sdk::async_runtime::LocalRuntime::spawn(driver.run());

        async fn bind_mock_udp(
            client: &moto_sdk::io::net::NetClient,
            server: &mut ServerConnection,
            handle: u64,
            port: u16,
            events: Arc<Observer>,
        ) -> Arc<UdpSocket> {
            let requested: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
            let reply_future = async {
                let mut req = loop {
                    if let Ok(msg) = server.recv() {
                        break msg;
                    }
                    moto_sdk::async_runtime::yield_now().await;
                };
                assert_eq!(req.command, NetCmd::UdpSocketBind as u16);
                req.handle = handle;
                req.status = moto_rt::E_OK;
                api_net::put_socket_addr(&mut req.payload, &([127, 0, 0, 1], port).into());
                server.send(req).unwrap();
                server.wake_client().unwrap();
            };
            let (bound, ()) = futures::join!(
                UdpSocket::bind_reserved(client.try_reserve().unwrap(), &requested, Some(events)),
                reply_future
            );
            bound.unwrap()
        }

        let events = Arc::new(Observer::default());
        let live_events = Arc::new(Observer::default());
        let udp = bind_mock_udp(&client, &mut server, 1, 41001, events.clone()).await;
        let survivor = bind_mock_udp(&client, &mut server, 2, 41002, live_events.clone()).await;
        // Drain latched bind wakes so they cannot mask a missing RX rearm.
        moto_sdk::async_runtime::yield_to_io().await;

        // Without yielding, stage all subchannel page-backed sends (waking
        // `tx_task`) and fill the local datagram queue so `send_to_future` parks.
        let subchannel_pages =
            moto_sdk::ipc::io_channel::CHANNEL_PAGE_COUNT / usize::from(api_net::IO_SUBCHANNELS);
        let fill_limit =
            subchannel_pages - 1 + moto_sdk::io_internal::udp_queues::UDP_QUEUE_MAX_DATAGRAMS;
        let destination: std::net::SocketAddr = "127.0.0.1:9999".parse().unwrap();
        let payload = [0x42_u8; 512];
        for _ in 0..fill_limit {
            assert_eq!(udp.try_send_to(&payload, &destination), Ok(512));
        }
        assert_eq!(
            udp.try_send_to(&payload, &destination),
            Err(moto_rt::E_NOT_READY)
        );

        {
            let datagram = udp.send_to_future(&payload, &destination);
            // Poll the writer first and let its waker drive the next poll.
            let publish = async {
                assert_eq!(udp.tx_waiter_count(), 1);
                drop(held);
                // Publish a full ring without signaling the handle. TX must
                // arrange for RX to process it before advertising progress.
                for i in 0..(QUEUE_SIZE - 1) {
                    let mut ack = Msg::new();
                    ack.command = NetCmd::UdpSocketTxRxAck as u16;
                    ack.handle = if i == 0 {
                        survivor.handle()
                    } else {
                        udp.handle()
                    };
                    server.send(ack).unwrap();
                }
                let mut invalidate = Msg::new();
                invalidate.command = NetCmd::EvtUdpSocketInvalidated as u16;
                invalidate.handle = udp.handle();
                server.send(invalidate).unwrap();
            };

            assert_eq!(
                bounded_output(futures::future::join(datagram, publish), 2)
                    .await
                    .unwrap(),
                (Err(moto_rt::E_NOT_CONNECTED), ())
            );

            assert_eq!(events.0.load(Ordering::Relaxed), 0);
            assert_eq!(live_events.0.load(Ordering::Relaxed), 1);
            // The server sends only after observing WaitingToRecv again.
            let mut byte = [0_u8; 1];
            let survivor_recv = survivor.recv_from_future(&mut byte, false);
            futures::pin_mut!(survivor_recv);
            assert!(futures::poll!(&mut survivor_recv).is_pending());
            let notify = async {
                while !server.client_waiting_to_recv_for_test() {
                    moto_sdk::async_runtime::yield_now().await;
                }
                let mut event = Msg::new();
                event.command = NetCmd::EvtUdpSocketInvalidated as u16;
                event.handle = survivor.handle();
                server.send(event).unwrap();
                server.wake_client().unwrap();
                survivor_recv.await
            };
            assert_eq!(
                bounded_output(notify, 2)
                    .await
                    .expect("RX did not rearm after a full ring"),
                Err(moto_rt::E_NOT_CONNECTED)
            );
        }

        drop((udp, survivor));
        assert!(
            bounded(driver_task, 2).await,
            "pending-invalidation test driver did not exit"
        );
        assert_eq!(client.reservations(), 0);
        let mut udp_tx_seen = 0;
        while let Ok(msg) = server.recv() {
            if msg.command == NetCmd::UdpSocketTxRx as u16 {
                udp_tx_seen += 1;
                drop(
                    server
                        .get_remote_page(msg.payload.shared_pages()[11])
                        .unwrap(),
                );
            }
        }
        assert_eq!(udp_tx_seen, subchannel_pages - 1);
    });
    println!("net_driver::test_pending_invalidation_precedes_tx_wake PASS");
}

/// Requires the test harness's standard image with a NIC and no vsock device.
pub fn test_vsock_discovery_on_standard_image() {
    test_vsock_discovery_inner("absent", true);
}

pub fn run_all_tests() {
    test_connect_drive_shutdown();
    test_drop_driver_immediately_after_connect();
    test_threads_that_start_together_all_connect();
    test_queued_queries_fail_after_driver_exit();
    test_reservation_lifecycle();
    test_reserved_socket_io();
    test_reserved_listener_accept();
    test_reserved_accept_parks_until_donation();
    test_reserved_cancelled_accept_redelivers();
    test_reserved_delivered_then_cancelled_accept_redelivers();
    test_accept_ids_unique_across_channels();
    test_writable_check_arms_page_waiter();
    test_partial_write_raises_writable();
    test_connected_udp_ignores_foreign_datagrams();
    test_dropped_futures_leave_no_waiters();
    test_channel_failure_wakes_every_waiter();
    test_udp_binding_invalidation();
    test_pending_invalidation_precedes_tx_wake();
    crate::net_caps::test_admission();
}
