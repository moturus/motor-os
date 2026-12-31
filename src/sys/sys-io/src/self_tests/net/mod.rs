//! Native network runtime self-tests on isolated runtimes.

mod config;
mod device;
mod protocols;

use super::{SelfTest, st_assert, st_assert_eq};
use crate::runtime::channel_budget;
use crate::runtime::net::{
    ClientConnection, INLINE_DATA_YIELD_BUDGET, MAX_IN_FLIGHT, NetRuntime, NetRuntimeInner,
    completed, config as net_config, device as net_device, icmp, orphan, socket::MotoSocket, stats,
    tcp_listener, vsock,
};
use futures::FutureExt;
use moto_sdk::ipc::io_channel::{self, Msg};
use moto_sdk::sys_io::api_net::{self, NetCmd};
use moto_sys::SysHandle;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

pub(super) const TESTS: &[&[SelfTest]] = &[
    config::TESTS,
    device::TESTS,
    protocols::TESTS,
    &[
        (
            "net::removal_waits_for_unpolled_tasks",
            removal_waits_for_unpolled_tasks,
        ),
        (
            "net::removal_with_pending_replies",
            removal_with_pending_replies,
        ),
        (
            "net::removal_orders_reset_after_deferred_accept",
            removal_orders_reset_after_deferred_accept,
        ),
        (
            "net::remote_page_pool_isolation",
            remote_page_pool_isolation,
        ),
        (
            "net::udp_tx_dispatches_inline_and_yields_to_io",
            udp_tx_dispatches_inline_and_yields_to_io,
        ),
        ("net::udp_tx_full_reply_ring", udp_tx_full_reply_ring),
        (
            "net::udp_close_precedes_stale_tx",
            udp_close_precedes_stale_tx,
        ),
        (
            "net::udp_tx_ack_queue_saturation",
            udp_tx_ack_queue_saturation,
        ),
        (
            "net::tcp_tx_fast_path_backpressure_fifo_and_shut_wr",
            tcp_tx_fast_path_backpressure_fifo_and_shut_wr,
        ),
        (
            "net::tcp_multi_page_staged_orphan_close_and_batch_reap",
            tcp_multi_page_staged_orphan_close_and_batch_reap,
        ),
        (
            "net::tcp_orphan_prioritizes_unfinished_writes_over_empty_closes",
            tcp_orphan_prioritizes_unfinished_writes_over_empty_closes,
        ),
        (
            "net::passive_backlog_keeps_floor_rings_until_accept",
            passive_backlog_keeps_floor_rings_until_accept,
        ),
        (
            "net::time_wait_stats_do_not_outlive_table_entry",
            time_wait_stats_do_not_outlive_table_entry,
        ),
        (
            "net::tcp_address_loss_preserves_rx_and_reports_reset",
            tcp_address_loss_preserves_rx_and_reports_reset,
        ),
        (
            "net::tcp_idle_writer_notified_on_reset_after_rx_exit",
            tcp_idle_writer_notified_on_reset_after_rx_exit,
        ),
        (
            "net::tcp_late_error_watched_after_dual_half_close",
            tcp_late_error_watched_after_dual_half_close,
        ),
        (
            "net::waiting_accept_stays_local_and_revokes_on_disconnect",
            waiting_accept_stays_local_and_revokes_on_disconnect,
        ),
        (
            "net::tcp_accept_skips_empty_failed_connections",
            tcp_accept_skips_empty_failed_connections,
        ),
        (
            "net::wildcard_listener_expansion_and_registration_rollback",
            wildcard_listener_expansion_and_registration_rollback,
        ),
        (
            "net::wildcard_accept_reports_concrete_local_addr",
            wildcard_accept_reports_concrete_local_addr,
        ),
        (
            "net::wildcard_listener_recovers_after_transient_add_failure",
            wildcard_listener_recovers_after_transient_add_failure,
        ),
        (
            "net::tcp_connect_deadline_precision",
            tcp_connect_deadline_precision,
        ),
    ],
];

pub(super) fn runtime() -> Result<NetRuntime, String> {
    let fs = crate::self_tests::fs::runtime().map_err(|error| error.to_string())?;
    let stats = Rc::new(stats::NetStats::default());
    let cfg: net_config::NetConfig =
        toml::from_str("auto_icmp_echo_reply = false\nloopback = true\n[devices]\n").unwrap();
    Ok(NetRuntime {
        interface_policy: (&cfg).into(),
        inner: Rc::new(RefCell::new(NetRuntimeInner {
            id_counter: Arc::new(AtomicU64::new(1)),
            sockets: HashMap::new(),
            tcp_listeners: HashMap::new(),
            devices: Default::default(),
            ip_addresses: HashMap::new(),
            unreconciled_listeners: false,
            vsock: vsock::VsockRuntime::new(None),
            clients: HashMap::new(),
        })),
        completed: Rc::new(completed::CompletedBacklog::new(
            stats.clone(),
            16.try_into().unwrap(),
            8.try_into().unwrap(),
        )),
        orphans: Rc::new(orphan::OrphanQueue::new(orphan::DEFAULT_MAX_ORPHANS)),
        stats,
        free_caches: fs.free_caches.clone(),
        fs: fs.root_fs(),
        dhcp_write_lock: Rc::new(moto_sdk::async_runtime::LocalMutex::new(())),
        channel_budget: Default::default(),
    })
}

pub(super) fn add_device(runtime: &NetRuntime, name: &str, address: &str) -> usize {
    add_device_cidrs(runtime, name, &[address])
}

pub(super) fn add_device_cidrs(runtime: &NetRuntime, name: &str, cidrs: &[&str]) -> usize {
    let cfg: net_config::NetConfig =
        toml::from_str("auto_icmp_echo_reply = false\nloopback = true\n[devices]\n").unwrap();
    let mut dev_cfg = net_config::DeviceCfg::new("02:00:00:00:00:01");
    for cidr in cidrs {
        dev_cfg.cidrs.push(cidr.parse().unwrap());
    }
    let id_counter = runtime.inner.borrow().id_counter.clone();
    let dev = net_device::NetDev::new(
        name,
        &dev_cfg,
        &cfg,
        net_device::NetstackDevice::Loopback(moto_netstack::phy::Loopback::new(
            moto_netstack::phy::Medium::Ip,
        )),
        id_counter,
    );
    let index = runtime.inner.borrow_mut().devices.push(dev);
    runtime
        .stats
        .num_devices
        .set(runtime.stats.num_devices.get() + 1);
    runtime.rebuild_ip_addresses();
    runtime.spawn_device_runtime(index);
    index
}

pub(super) async fn channel(
    runtime: &NetRuntime,
) -> (
    channel_budget::ClientSender,
    io_channel::Sender,
    io_channel::Receiver,
    io_channel::Receiver,
) {
    let listener = io_channel::listen("sys_io_net_udp_test");
    let (client, receiver) = io_channel::connect("sys_io_net_udp_test").unwrap();
    let (sender, server_receiver) = listener.await.unwrap();
    let sender = runtime.channel_budget.admit_net(sender).ok().unwrap();
    runtime.inner.borrow_mut().clients.insert(
        sender.remote_handle(),
        ClientConnection::new(sender.clone(), u64::MAX),
    );
    runtime
        .stats
        .active_clients
        .set(runtime.stats.active_clients.get() + 1);
    (sender, client, receiver, server_receiver)
}

fn serve(
    runtime: &NetRuntime,
    sender: channel_budget::ClientSender,
    first: Msg,
    receiver: io_channel::Receiver,
) -> moto_sdk::async_runtime::JoinHandle<()> {
    let runtime = runtime.clone();
    moto_sdk::async_runtime::LocalRuntime::spawn(async move {
        runtime.serve_net_client(first, &sender, receiver).await;
        runtime.on_connection_done(sender.remote_handle()).await;
    })
}

async fn bind_udp(
    runtime: &NetRuntime,
    sender: &channel_budget::ClientSender,
    replies: &mut io_channel::Receiver,
    address: &SocketAddr,
    subchannel: u8,
) -> Result<u64, String> {
    MotoSocket::udp_bind(
        runtime,
        api_net::bind_udp_socket_request(address, subchannel),
        sender,
    )
    .await
    .unwrap();
    let bound = replies.recv().await.unwrap();
    st_assert_eq!(bound.status, moto_rt::E_OK);
    Ok(bound.handle)
}

fn send_udp_page(client: &io_channel::Sender, tx: Msg) -> Result<(), String> {
    let sent = client
        .send_with_owned_page(tx, tx.payload.shared_pages()[11])
        .now_or_never();
    st_assert_eq!(sent, Some(Ok(())));
    Ok(())
}

fn removal_waits_for_unpolled_tasks() -> Result<(), String> {
    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let runtime = runtime()?;
        let index = add_device(&runtime, "wg0", "10.21.0.1/24");
        let life = Rc::downgrade(&runtime.inner.borrow().devices[index].device_runtime_notify);
        let notify = life.upgrade().unwrap();
        let started = Rc::new(Cell::new(false));
        let started_task = started.clone();
        let (resume, resumed) = moto_sdk::async_runtime::oneshot();
        let (done, completed) = moto_sdk::async_runtime::oneshot();
        runtime.spawn_device_task(index, async move {
            started_task.set(true);
            resumed.await.unwrap();
            done.send(()).unwrap();
        });
        st_assert!(!started.get());
        st_assert_eq!(runtime.inner.borrow().devices[index].pending_tasks, 2);
        st_assert!(runtime.inner.borrow_mut().devices.retire(index));
        runtime.inner.borrow_mut().devices.finish_removal(index);
        st_assert!(life.upgrade().is_some());

        let rejected = Rc::new(());
        let captured = rejected.clone();
        runtime.spawn_device_task(index, async move { drop(captured) });
        st_assert_eq!(Rc::strong_count(&rejected), 1);
        resume.send(()).unwrap();
        completed.await.unwrap();
        st_assert!(started.get());
        loop {
            let changed = notify.notified();
            if runtime
                .inner
                .borrow_mut()
                .devices
                .retained_mut(index)
                .is_none()
            {
                break;
            }
            changed.await;
        }
        drop(notify);
        st_assert!(life.upgrade().is_none());
        Ok(())
    })
}

fn removal_with_pending_replies() -> Result<(), String> {
    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let runtime = runtime()?;
        let first = add_device(&runtime, "wg0", "10.21.0.1/24");
        let listener = io_channel::listen("sys_io_net_removal_self_test");
        let client = io_channel::ClientConnection::connect("sys_io_net_removal_self_test").unwrap();
        let (sender, _receiver) = listener.await.unwrap();
        let sender = runtime.channel_budget.admit_net(sender).ok().unwrap();
        runtime.inner.borrow_mut().clients.insert(
            sender.remote_handle(),
            ClientConnection::new(sender.clone(), u64::MAX),
        );
        runtime.stats.active_clients.set(1);

        for address in ["0.0.0.0:1234", "10.21.0.1:1235"] {
            tcp_listener::TcpListener::bind(
                &runtime,
                api_net::bind_tcp_listener_request(&address.parse().unwrap(), Some(1)),
                &sender,
            )
            .await
            .unwrap();
        }
        let wildcard = client.recv().unwrap().handle;
        let explicit = client.recv().unwrap().handle;
        let other = add_device(&runtime, "wg1", "10.22.0.1/24");
        st_assert!(
            runtime.inner.borrow().tcp_listeners[&wildcard]
                .borrow()
                .has_device(other)
        );
        let mut accept = api_net::accept_tcp_listener_request(explicit, 0xffff);
        accept.id = 91;
        tcp_listener::TcpListener::accept(&runtime, accept, &sender)
            .await
            .unwrap();

        let mut connect =
            api_net::tcp_stream_connect_request(&"10.21.0.2:1234".parse().unwrap(), 0);
        connect.id = 93;
        MotoSocket::tcp_connect(&runtime, connect, &sender)
            .await
            .unwrap();

        for _ in 0..io_channel::QUEUE_SIZE {
            st_assert_eq!(sender.send(Msg::new()).now_or_never(), Some(Ok(())));
        }
        st_assert!(sender.send(Msg::new()).now_or_never().is_none());
        let mut request = Msg::new();
        request.command = NetCmd::UdpSocketBind as u16;
        request.id = 92;
        api_net::put_socket_addr(&mut request.payload, &"10.21.0.1:0".parse().unwrap());
        let bind = MotoSocket::udp_bind(&runtime, request, &sender);
        futures::pin_mut!(bind);
        st_assert!(futures::poll!(&mut bind).is_pending());

        let mut ping = api_net::icmp_echo_request(
            "10.21.0.2".parse().unwrap(),
            1,
            16,
            std::time::Duration::from_secs(1),
        )
        .unwrap();
        ping.id = 94;
        let probe = icmp::echo(&runtime, ping, &sender);
        futures::pin_mut!(probe);
        st_assert_eq!(
            futures::poll!(&mut probe).map(|result| result.map_err(|err| err.kind())),
            std::task::Poll::Pending
        );

        let life = Rc::downgrade(&runtime.inner.borrow().devices[first].device_runtime_notify);
        let removal = runtime.remove_device(first);
        futures::pin_mut!(removal);
        st_assert!(futures::poll!(&mut removal).is_pending());
        st_assert!(runtime.find_route(&"10.21.0.2".parse().unwrap()).is_none());
        st_assert!(runtime.inner.borrow().devices.get(first).is_none());
        st_assert!(life.upgrade().is_some());
        st_assert!(!runtime.inner.borrow().tcp_listeners.contains_key(&explicit));
        for _ in 0..io_channel::QUEUE_SIZE {
            client.recv().unwrap();
        }
        bind.await.unwrap();
        st_assert!(futures::poll!(&mut removal).is_pending());
        let bound = client.recv().unwrap();
        st_assert_eq!(bound.id, 92);
        let mut seen = [false; 3];
        for _ in 0..3 {
            let message = client.recv().unwrap();
            if message.id == 91 {
                st_assert!(!seen[0]);
                seen[0] = true;
                st_assert_eq!(message.status, moto_rt::E_NOT_CONNECTED);
            } else if message.id == 93 {
                st_assert!(!seen[1]);
                seen[1] = true;
                st_assert_eq!(message.status, moto_rt::E_NOT_CONNECTED);
            } else {
                st_assert!(!seen[2]);
                seen[2] = true;
                st_assert_eq!(message.command, NetCmd::EvtUdpSocketInvalidated as u16);
                st_assert_eq!(message.handle, bound.handle);
            }
        }
        st_assert!(seen.into_iter().all(|seen| seen));
        st_assert_eq!(runtime.stats.udp_sockets.get(), 0);
        st_assert!(life.upgrade().is_some());
        st_assert_eq!(probe.await.unwrap_err().kind(), ErrorKind::NotConnected);
        removal.await;
        st_assert!(life.upgrade().is_none());
        st_assert_eq!(
            runtime.find_route(&"10.22.0.2".parse().unwrap()),
            Some((other, "10.22.0.1".parse().unwrap()))
        );
        let replacement = add_device(&runtime, "wg0", "10.21.0.1/24");
        st_assert!(replacement > other);
        runtime.remove_device(replacement).await;
        runtime.remove_device(other).await;
        runtime.on_connection_done(sender.remote_handle()).await;
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 0);
        st_assert_eq!(runtime.stats.tcp_sockets.get(), 0);
        st_assert!(runtime.inner.borrow().sockets.is_empty());
        Ok(())
    })
}

fn removal_orders_reset_after_deferred_accept() -> Result<(), String> {
    use moto_sdk::async_runtime::{LocalRuntime, yield_now, yield_to_io};

    LocalRuntime::new().block_on(async {
        let runtime = runtime()?;
        let device = add_device(&runtime, "wg0", "10.21.0.1/24");
        let (accept_sender, accept_client, mut accept_replies, accept_requests) =
            channel(&runtime).await;
        let (peer_sender, peer_client, mut peer_replies, peer_requests) = channel(&runtime).await;

        let mut bind_req =
            api_net::bind_tcp_listener_request(&"10.21.0.1:0".parse().unwrap(), Some(1));
        bind_req.id = 40;
        tcp_listener::TcpListener::bind(&runtime, bind_req, &accept_sender)
            .await
            .unwrap();
        let bound = accept_replies.recv().await.unwrap();
        st_assert_eq!(bound.status, moto_rt::E_OK);
        let listen_addr = api_net::get_socket_addr(&bound.payload);

        let mut accept_req =
            api_net::accept_tcp_listener_request(bound.handle, api_net::io_subchannel_mask(0));
        accept_req.id = 41;
        tcp_listener::TcpListener::accept(&runtime, accept_req, &accept_sender)
            .await
            .unwrap();

        let mut connect_req = api_net::tcp_stream_connect_request(&listen_addr, 0);
        connect_req.id = 42;
        MotoSocket::tcp_connect(&runtime, connect_req, &peer_sender)
            .await
            .unwrap();

        // Fill the accepting client's reply ring so on_socket_accepted hits
        // NotReady and schedules deferred publication.
        for _ in 0..io_channel::QUEUE_SIZE {
            accept_sender.try_send(Msg::new()).unwrap();
        }
        st_assert_eq!(
            accept_sender.try_send(Msg::new()),
            Err(moto_rt::Error::NotReady)
        );

        while runtime.stats.tcp_sockets.get() < 2 {
            yield_now().await;
        }
        let connected = peer_replies.recv().now_or_never().unwrap().unwrap();
        st_assert_eq!(connected.id, 42);
        st_assert_eq!(connected.status, moto_rt::E_OK);

        // Start device removal before draining accept_replies: the deferred
        // publish task must not retain MotoSocket, and removal must queue a
        // reset ordered strictly behind the accept E_OK reply.
        let removal = runtime.remove_device(device);
        futures::pin_mut!(removal);
        st_assert!(futures::poll!(&mut removal).is_pending());
        st_assert_eq!(runtime.stats.tcp_sockets.get(), 0);
        st_assert!(runtime.inner.borrow().sockets.is_empty());

        for _ in 0..io_channel::QUEUE_SIZE {
            st_assert_eq!(accept_replies.recv().await.unwrap().command, 0);
        }
        removal.await;

        let accepted = accept_replies.recv().await.unwrap();
        st_assert_eq!(accepted.id, 41);
        st_assert_eq!(accepted.status, moto_rt::E_OK);
        st_assert!(accepted.handle != 0);

        let reset = accept_replies.recv().await.unwrap();
        st_assert_eq!(reset.id, 0);
        st_assert_eq!(reset.command, NetCmd::EvtTcpStreamStateChanged as u16);
        st_assert_eq!(reset.handle, accepted.handle);
        st_assert_eq!(reset.payload.args_32()[0], api_net::TcpState::Closed as u32);
        st_assert_eq!(
            reset.payload.args_32()[1],
            api_net::TCP_STATE_CHANGE_CAUSE_RESET
        );

        // A late fire-and-forget TcpStreamRxAck for the invalidated handle
        // must be counted and ignored without emitting an error reply.
        let acks_before = runtime.stats.tcp_rx_acks.get();
        let mut rx_ack = Msg::new();
        rx_ack.command = NetCmd::TcpStreamRxAck as u16;
        rx_ack.handle = accepted.handle;
        let server_task = serve(&runtime, accept_sender, rx_ack, accept_requests);
        yield_to_io().await;
        yield_now().await;
        st_assert_eq!(runtime.stats.tcp_rx_acks.get(), acks_before + 1);
        st_assert!(accept_replies.recv().now_or_never().is_none());

        drop((accept_client, accept_replies));
        server_task.await;
        drop((peer_client, peer_replies, peer_requests));
        runtime
            .on_connection_done(peer_sender.remote_handle())
            .await;
        drop(peer_sender);
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 0);
        st_assert_eq!(runtime.stats.tcp_sockets.get(), 0);
        st_assert!(runtime.inner.borrow().sockets.is_empty());
        Ok(())
    })
}

fn remote_page_pool_isolation() -> Result<(), String> {
    use moto_sdk::ipc::io_channel::IoPage;
    use moto_sdk::sys_io::api_vsock;

    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let runtime = runtime()?;
        let listener = io_channel::listen("sys_io_net_pool_isolation_self_test");
        let (client, mut client_rx) =
            io_channel::connect("sys_io_net_pool_isolation_self_test").unwrap();
        let (sender, _server_rx) = listener.await.unwrap();
        let sender = runtime.channel_budget.admit_net(sender).ok().unwrap();
        let handle = sender.remote_handle();
        runtime.inner.borrow_mut().clients.insert(
            handle,
            ClientConnection::new(
                sender.clone(),
                moto_sys::caps::CAP_NET | moto_sys::caps::CAP_VSOCK,
            ),
        );
        runtime.stats.active_clients.set(1);

        // Hold server slot 0 (`0x8000`) live across forged TCP, UDP, and vsock TX requests.
        let held_server = sender.alloc_page(1).await.unwrap();
        held_server.bytes_mut().fill(0xc3);
        st_assert!(!sender.may_alloc_page(1));
        let forged_server_idx = 1_u16 << 15;

        // 1. Single- and multi-page TcpStreamTx (forged, suffix, duplicate).
        let mut tcp_single = Msg::new();
        tcp_single.command = NetCmd::TcpStreamTx as u16;
        tcp_single.handle = 0xdead;
        tcp_single.payload.shared_pages_mut()[0] = forged_server_idx;
        tcp_single.payload.args_64_mut()[1] = 16;
        st_assert_eq!(
            MotoSocket::tcp_tx(&runtime, tcp_single, &sender)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
        st_assert!(!sender.may_alloc_page(1));

        let donated = client.alloc_page(1).await.unwrap();
        let tcp_multi = api_net::tcp_stream_tx_multi_msg(
            0xdead,
            &[IoPage::into_u16(donated), forged_server_idx],
            (io_channel::PAGE_SIZE + 8) as u32,
            0,
        );
        st_assert_eq!(
            MotoSocket::tcp_tx(&runtime, tcp_multi, &sender)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
        st_assert!(client.may_alloc_page(1));
        st_assert!(!sender.may_alloc_page(1));

        // Forged entry followed by a valid suffix page must still free the suffix.
        let donated = client.alloc_page(1).await.unwrap();
        let tcp_suffix = api_net::tcp_stream_tx_multi_msg(
            0xdead,
            &[forged_server_idx, IoPage::into_u16(donated)],
            (io_channel::PAGE_SIZE + 8) as u32,
            0,
        );
        st_assert_eq!(
            MotoSocket::tcp_tx(&runtime, tcp_suffix, &sender)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
        st_assert!(client.may_alloc_page(1));
        st_assert!(!sender.may_alloc_page(1));

        // Duplicate client page index must be rejected without double-freeing.
        let donated = client.alloc_page(1).await.unwrap();
        let dup_idx = IoPage::into_u16(donated);
        let tcp_dup = api_net::tcp_stream_tx_multi_msg(
            0xdead,
            &[dup_idx, dup_idx],
            (io_channel::PAGE_SIZE + 8) as u32,
            0,
        );
        st_assert_eq!(
            MotoSocket::tcp_tx(&runtime, tcp_dup, &sender)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
        st_assert!(client.may_alloc_page(1));
        st_assert!(!sender.may_alloc_page(1));

        // 2. Undeliverable UdpSocketTxRx.
        let mut udp_msg =
            api_net::udp_socket_tx_rx_empty_msg(0xbeef, &"127.0.0.1:9".parse().unwrap());
        udp_msg.payload.args_16_mut()[10] = 6;
        udp_msg.payload.shared_pages_mut()[11] = forged_server_idx;
        st_assert!(MotoSocket::udp_tx(&runtime, udp_msg, &sender).is_none());
        st_assert!(!sender.may_alloc_page(1));
        st_assert!(held_server.bytes().iter().all(|&b| b == 0xc3));

        // 3. Single- and multi-page VsockStreamTx (authorized and CAP_VSOCK-denied).
        let mut vsock_single = Msg::new();
        vsock_single.id = 1;
        vsock_single.command = NetCmd::VsockStreamTx as u16;
        vsock_single.handle = 0xdead;
        vsock_single.payload.shared_pages_mut()[0] = forged_server_idx;
        vsock_single.payload.args_64_mut()[1] = 16;
        runtime.on_vsock_msg(vsock_single, &sender).await;
        st_assert_eq!(
            client_rx.recv().await.unwrap().status(),
            Err(moto_rt::Error::InvalidArgument)
        );
        st_assert!(!sender.may_alloc_page(1));

        let donated = client.alloc_page(1).await.unwrap();
        let mut vsock_multi = api_vsock::stream_tx_multi_msg(
            0xdead,
            &[IoPage::into_u16(donated), forged_server_idx],
            (io_channel::PAGE_SIZE + 8) as u32,
            0,
        );
        vsock_multi.id = 2;
        runtime.on_vsock_msg(vsock_multi, &sender).await;
        st_assert_eq!(
            client_rx.recv().await.unwrap().status(),
            Err(moto_rt::Error::InvalidArgument)
        );
        st_assert!(client.may_alloc_page(1));
        st_assert!(!sender.may_alloc_page(1));

        runtime
            .inner
            .borrow_mut()
            .clients
            .get_mut(&handle)
            .unwrap()
            .capabilities = moto_sys::caps::CAP_NET;
        let donated = client.alloc_page(1).await.unwrap();
        let mut denied_single = api_vsock::stream_tx_msg(0xdead, donated, 4, 0);
        denied_single.id = 3;
        runtime.on_vsock_msg(denied_single, &sender).await;
        st_assert_eq!(
            client_rx.recv().await.unwrap().status(),
            Err(moto_rt::Error::NotAllowed)
        );
        st_assert!(client.may_alloc_page(1));

        let donated = client.alloc_page(1).await.unwrap();
        let mut denied_multi = api_vsock::stream_tx_multi_msg(
            0xdead,
            &[IoPage::into_u16(donated), forged_server_idx],
            (io_channel::PAGE_SIZE + 8) as u32,
            0,
        );
        denied_multi.id = 4;
        runtime.on_vsock_msg(denied_multi, &sender).await;
        st_assert_eq!(
            client_rx.recv().await.unwrap().status(),
            Err(moto_rt::Error::NotAllowed)
        );
        st_assert!(client.may_alloc_page(1));
        st_assert!(!sender.may_alloc_page(1));
        st_assert!(held_server.bytes().iter().all(|&b| b == 0xc3));

        drop(held_server);
        st_assert!(sender.may_alloc_page(1));
        runtime.on_connection_done(handle).await;
        Ok(())
    })
}

fn udp_close_precedes_stale_tx() -> Result<(), String> {
    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let runtime = runtime()?;
        let device = add_device(&runtime, "wg0", "10.21.0.1/24");
        let a = "10.21.0.1:4500".parse().unwrap();
        let b = "10.21.0.1:4501".parse().unwrap();
        let (sender, client, mut replies, requests) = channel(&runtime).await;
        let old = bind_udp(&runtime, &sender, &mut replies, &a, 0).await?;
        bind_udp(&runtime, &sender, &mut replies, &b, 1).await?;

        // Hand the dispatcher close(A), TX(A -> B), bind(A) in a single batch.
        let mut close = Msg::new();
        close.command = NetCmd::UdpSocketDrop.as_u16();
        close.handle = old;
        let page = client.alloc_page(1).await.unwrap();
        page.bytes_mut()[0] = 42;
        send_udp_page(&client, api_net::udp_socket_tx_rx_msg(old, page, 0, 1, &b))?;
        let mut bind = api_net::bind_udp_socket_request(&a, 0);
        bind.id = 1;
        client.try_send(bind).unwrap();
        let server = serve(&runtime, sender, close, requests);

        // The stale TX must neither reach B nor generate an acknowledgment.
        let rebound = replies.recv().await.unwrap();
        st_assert_eq!(rebound.id, bind.id);
        st_assert_eq!(rebound.status, moto_rt::E_OK);
        st_assert!(rebound.handle != old);
        st_assert!(client.may_alloc_page(1));
        st_assert_eq!(runtime.stats.udp_tx_dropped.get(), 1);
        st_assert!(replies.recv().now_or_never().is_none());
        drop((client, replies));
        server.await;
        runtime.remove_device(device).await;
        Ok(())
    })
}

fn udp_tx_full_reply_ring() -> Result<(), String> {
    use moto_sdk::async_runtime::{LocalRuntime, yield_now, yield_to_io};

    LocalRuntime::new().block_on(async {
        let runtime = runtime()?;
        let device = add_device(&runtime, "wg0", "10.21.0.1/24");
        let address = "10.21.0.1:4500".parse().unwrap();
        let other_address = "10.21.0.1:4501".parse().unwrap();
        let destination = "10.21.0.2:9999".parse().unwrap();
        for disconnect in [false, true] {
            let (sender, client, mut replies, requests) = channel(&runtime).await;
            let bound = bind_udp(&runtime, &sender, &mut replies, &address, 0).await?;
            let other = bind_udp(&runtime, &sender, &mut replies, &other_address, 1).await?;
            for _ in 0..io_channel::QUEUE_SIZE {
                sender.try_send(Msg::new()).unwrap();
            }
            st_assert_eq!(sender.try_send(Msg::new()), Err(moto_rt::Error::NotReady));

            let page = client.alloc_page(1).await.unwrap();
            page.bytes_mut()[0] = 42;
            let tx = api_net::udp_socket_tx_rx_msg(bound, page, 0, 1, &destination);
            if !disconnect {
                let mut close = Msg::new();
                close.command = NetCmd::UdpSocketDrop.as_u16();
                close.handle = bound;
                client.try_send(close).unwrap();
            }
            let server = serve(&runtime, sender, tx, requests);
            yield_now().await;
            st_assert!(client.may_alloc_page(1));
            yield_now().await;
            if !disconnect {
                st_assert_eq!(runtime.stats.udp_sockets.get(), 1);
                st_assert_eq!(replies.recv().await.unwrap().command, 0);
                let second_page = client.alloc_page(1).await.unwrap();
                second_page.bytes_mut()[0] = 43;
                let second_tx =
                    api_net::udp_socket_tx_rx_msg(other, second_page, 0, 1, &destination);
                send_udp_page(&client, second_tx)?;
                yield_to_io().await;
                yield_now().await;

                st_assert_eq!(replies.recv().await.unwrap().command, 0);
                yield_to_io().await;
                yield_now().await;
                for _ in 2..io_channel::QUEUE_SIZE {
                    st_assert_eq!(replies.recv().await.unwrap().command, 0);
                }
                for expected in [bound, other] {
                    let ack = replies.recv().now_or_never();
                    st_assert_eq!(
                        ack.map(|res| res.map(|msg| (msg.command, msg.handle))),
                        Some(Ok((NetCmd::UdpSocketTxRxAck.as_u16(), expected)))
                    );
                }
            }
            drop((client, replies));
            server.await;
            st_assert_eq!(runtime.stats.udp_sockets.get(), 0);
            st_assert_eq!(runtime.channel_budget.net_channels(), 0);
        }
        runtime.remove_device(device).await;
        Ok(())
    })
}

fn udp_tx_ack_queue_saturation() -> Result<(), String> {
    use moto_sdk::async_runtime::{LocalRuntime, yield_now, yield_to_io};

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Mode {
        Unsaturated,
        Recover,
        Disconnect,
    }

    const NONBLOCKING_ACK_CAP: usize = 1 + MAX_IN_FLIGHT;

    LocalRuntime::new().block_on(async {
        let runtime = runtime()?;
        let device = add_device(&runtime, "wg0", "10.21.0.1/24");
        let address: SocketAddr = "10.21.0.1:4500".parse().unwrap();
        let other_address: SocketAddr = "10.21.0.1:4501".parse().unwrap();
        let destination: SocketAddr = "10.21.0.2:9999".parse().unwrap();
        let (probe_sender, probe_client, mut probe_replies, probe_requests) =
            channel(&runtime).await;

        async fn assert_rebind_succeeds(
            runtime: &NetRuntime,
            address: &SocketAddr,
            probe_sender: &channel_budget::ClientSender,
            probe_replies: &mut io_channel::Receiver,
        ) -> Result<(), String> {
            let mut drop_rebound = Msg::new();
            drop_rebound.command = NetCmd::UdpSocketDrop.as_u16();
            drop_rebound.handle =
                bind_udp(runtime, probe_sender, probe_replies, address, 0).await?;
            MotoSocket::udp_socket_drop(runtime, drop_rebound, probe_sender).unwrap();
            Ok(())
        }

        async fn assert_rebind_in_use(
            runtime: &NetRuntime,
            address: &SocketAddr,
            probe_sender: &channel_budget::ClientSender,
        ) -> Result<(), String> {
            let err = MotoSocket::udp_bind(
                runtime,
                api_net::bind_udp_socket_request(address, 0),
                probe_sender,
            )
            .await
            .unwrap_err();
            st_assert_eq!(err.kind(), ErrorKind::AddrInUse);
            Ok(())
        }

        async fn drain_ring_and_acks(
            replies: &mut io_channel::Receiver,
            remaining_filler: u64,
            expected: &[u64],
        ) -> Result<(), String> {
            for _ in 0..remaining_filler {
                st_assert_eq!(replies.recv().await.unwrap().command, 0);
                yield_to_io().await;
                yield_now().await;
            }
            for &handle in expected {
                let ack = replies.recv().await.unwrap();
                st_assert_eq!(ack.command, NetCmd::UdpSocketTxRxAck.as_u16());
                st_assert_eq!(ack.handle, handle);
                yield_to_io().await;
                yield_now().await;
            }
            Ok(())
        }

        for mode in [Mode::Unsaturated, Mode::Recover, Mode::Disconnect] {
            let blocked_acks = match mode {
                Mode::Unsaturated => NONBLOCKING_ACK_CAP,
                Mode::Recover | Mode::Disconnect => NONBLOCKING_ACK_CAP + 1,
            };

            let (sender, client, mut replies, requests) = channel(&runtime).await;
            let bound = bind_udp(&runtime, &sender, &mut replies, &address, 0).await?;
            let other = bind_udp(&runtime, &sender, &mut replies, &other_address, 1).await?;

            for _ in 0..io_channel::QUEUE_SIZE {
                sender.try_send(Msg::new()).unwrap();
            }
            st_assert_eq!(sender.try_send(Msg::new()), Err(moto_rt::Error::NotReady));

            let expected: Vec<u64> = (0..blocked_acks)
                .map(|idx| if idx % 2 == 0 { bound } else { other })
                .collect();

            let first_page = client.alloc_page(1).await.unwrap();
            first_page.bytes_mut()[0] = 0;
            let first_tx =
                api_net::udp_socket_tx_rx_msg(expected[0], first_page, 0, 1, &destination);
            let server = serve(&runtime, sender, first_tx, requests);

            for (idx, &handle) in expected.iter().enumerate().skip(1) {
                let page = client.alloc_page(1).await.unwrap();
                page.bytes_mut()[0] = idx as u8;
                let tx = api_net::udp_socket_tx_rx_msg(handle, page, 0, 1, &destination);
                send_udp_page(&client, tx)?;
                if idx % 16 == 0 {
                    yield_to_io().await;
                    yield_now().await;
                }
            }
            yield_to_io().await;
            yield_now().await;
            yield_now().await;

            let mut close = Msg::new();
            close.command = NetCmd::UdpSocketDrop.as_u16();
            close.handle = bound;
            client.try_send(close).unwrap();
            yield_to_io().await;
            yield_now().await;
            yield_now().await;

            match mode {
                Mode::Unsaturated => {
                    st_assert_eq!(runtime.stats.udp_sockets.get(), 1);
                    assert_rebind_succeeds(&runtime, &address, &probe_sender, &mut probe_replies)
                        .await?;
                    drain_ring_and_acks(&mut replies, io_channel::QUEUE_SIZE, &expected).await?;
                }
                Mode::Recover => {
                    st_assert_eq!(runtime.stats.udp_sockets.get(), 2);
                    assert_rebind_in_use(&runtime, &address, &probe_sender).await?;

                    st_assert_eq!(replies.recv().await.unwrap().command, 0);
                    yield_to_io().await;
                    yield_now().await;
                    yield_now().await;

                    st_assert_eq!(runtime.stats.udp_sockets.get(), 1);
                    assert_rebind_succeeds(&runtime, &address, &probe_sender, &mut probe_replies)
                        .await?;
                    drain_ring_and_acks(&mut replies, io_channel::QUEUE_SIZE - 1, &expected)
                        .await?;
                }
                Mode::Disconnect => {
                    st_assert_eq!(runtime.stats.udp_sockets.get(), 2);
                    assert_rebind_in_use(&runtime, &address, &probe_sender).await?;
                }
            }

            drop((client, replies));
            server.await;
            st_assert_eq!(runtime.stats.udp_sockets.get(), 0);
            assert_rebind_succeeds(&runtime, &address, &probe_sender, &mut probe_replies).await?;
        }

        st_assert_eq!(runtime.stats.udp_tx_dropped.get(), 0);
        st_assert_eq!(runtime.stats.udp_tx_buffer_full_drops.get(), 0);
        drop((probe_client, probe_replies, probe_requests));
        runtime
            .on_connection_done(probe_sender.remote_handle())
            .await;
        drop(probe_sender);
        st_assert_eq!(runtime.channel_budget.net_channels(), 0);
        st_assert_eq!(runtime.stats.active_clients.get(), 0);
        runtime.remove_device(device).await;
        Ok(())
    })
}

fn udp_tx_dispatches_inline_and_yields_to_io() -> Result<(), String> {
    use core::task::Poll;
    use moto_sdk::async_runtime::AsFuture;
    use moto_sys::syscalls::RaiiHandle;

    const BURST: usize = INLINE_DATA_YIELD_BUDGET + 8;

    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let runtime = runtime()?;
        let device = add_device(&runtime, "wg0", "10.21.0.1/24");
        let (sender, client, mut client_rx, server_rx) = channel(&runtime).await;
        let mut bind = api_net::bind_udp_socket_request(&"10.21.0.1:0".parse().unwrap(), 0);
        bind.id = 1;
        let server_task = serve(&runtime, sender, bind, server_rx);

        let bound = client_rx.recv().await.unwrap();
        st_assert_eq!(bound.id, 1);
        st_assert_eq!(bound.status, moto_rt::E_OK);
        let socket_id = bound.handle;

        // Hold every control-path dispatch ticket on unanswered ICMP probes so
        // UdpSocketTxRx can only make progress via the inline data fast path.
        for seq in 0..u16::try_from(MAX_IN_FLIGHT).unwrap() {
            let mut ping = api_net::icmp_echo_request(
                "10.21.0.2".parse().unwrap(),
                seq,
                8,
                std::time::Duration::from_secs(30),
            )
            .unwrap();
            ping.id = 100 + u64::from(seq);
            client.send(ping).await.unwrap();
        }
        moto_sdk::async_runtime::yield_to_io().await;
        moto_sdk::async_runtime::yield_now().await;
        let pending = runtime.inner.borrow().devices[device]
            .sockets
            .iter()
            .filter(|(_, socket)| matches!(socket, moto_netstack::socket::Socket::Icmp(_)))
            .count();
        st_assert_eq!(pending, MAX_IN_FLIGHT);

        let (wake_raw, wait_raw) =
            moto_sys::SysObj::create_ipc_pair(SysHandle::SELF, SysHandle::SELF, 0).unwrap();
        let wake_handle = RaiiHandle::from(wake_raw);
        let wait_handle = RaiiHandle::from(wait_raw);
        let wait_fut = wait_handle.syshandle().as_future();
        let observer = moto_sdk::async_runtime::LocalRuntime::spawn(async move {
            wait_fut.await.map_err(|err| format!("wait_fut: {err:?}"))?;
            let mut count = 0;
            while let Poll::Ready(res) =
                core::future::poll_fn(|cx| Poll::Ready(client_rx.poll_recv(cx))).await
            {
                let ack = res.map_err(|err| format!("poll_recv: {err:?}"))?;
                st_assert_eq!(ack.command, NetCmd::UdpSocketTxRxAck as u16);
                st_assert_eq!(ack.handle, socket_id);
                count += 1;
            }
            Ok::<_, String>((client_rx, count))
        });
        moto_sdk::async_runtime::yield_now().await;

        let destination: SocketAddr = "10.21.0.2:9999".parse().unwrap();
        for idx in 0..BURST {
            let page = client.alloc_page(u64::MAX).await.unwrap();
            page.bytes_mut()[0] = idx as u8;
            let msg = api_net::udp_socket_tx_rx_msg(socket_id, page, 0, 1, &destination);
            send_udp_page(&client, msg)?;
        }

        let wake_target = wake_handle.syshandle();
        moto_sdk::async_runtime::LocalRuntime::spawn(async move {
            moto_sys::SysCpu::wake(wake_target).unwrap();
        });
        moto_sdk::async_runtime::yield_to_io().await;

        let (mut client_rx, acks_at_io_yield) = observer.await?;
        st_assert_eq!(acks_at_io_yield, INLINE_DATA_YIELD_BUDGET);

        for _ in INLINE_DATA_YIELD_BUDGET..BURST {
            let ack = client_rx.recv().await.unwrap();
            st_assert_eq!(ack.command, NetCmd::UdpSocketTxRxAck as u16);
            st_assert_eq!(ack.handle, socket_id);
        }
        st_assert_eq!(runtime.stats.udp_tx_dropped.get(), 0);
        st_assert_eq!(runtime.stats.udp_tx_buffer_full_drops.get(), 0);

        drop((client, client_rx));
        server_task.await;
        runtime.remove_device(device).await;
        st_assert_eq!(runtime.stats.udp_sockets.get(), 0);
        st_assert!(runtime.inner.borrow().sockets.is_empty());
        Ok(())
    })
}

fn tcp_tx_fast_path_backpressure_fifo_and_shut_wr() -> Result<(), String> {
    use moto_netstack::socket::tcp::{Socket as NetstackTcpSocket, State as TcpProtoState};
    use moto_sdk::async_runtime::{LocalRuntime, sleep};
    use moto_sdk::ipc::io_channel::{IoPage, PAGE_SIZE};

    LocalRuntime::new().block_on(async {
        let runtime = runtime()?;
        let device = add_device(&runtime, "lo", "127.0.0.1/8");
        let (sender, client, mut replies, _requests) = channel(&runtime).await;

        let mask = api_net::io_subchannel_mask(0);
        let free_pages = |client: &io_channel::Sender| -> usize {
            let mut held = Vec::new();
            while let Some(Ok(page)) = client.alloc_page(mask).now_or_never() {
                held.push(page);
            }
            held.len()
        };
        let total_pages = free_pages(&client);
        st_assert_eq!(total_pages, 16);

        // Bind listener on 127.0.0.1:0, accept on subchannel 1, connect on
        // subchannel 0 with a 32 KiB (8-page) TX ring so we can fill it cleanly.
        let mut bind_req =
            api_net::bind_tcp_listener_request(&"127.0.0.1:0".parse().unwrap(), Some(1));
        bind_req.id = 1;
        tcp_listener::TcpListener::bind(&runtime, bind_req, &sender)
            .await
            .unwrap();
        let bound = replies.recv().await.unwrap();
        st_assert_eq!(bound.status, moto_rt::E_OK);
        let listener_id = bound.handle;
        let listen_addr = api_net::get_socket_addr(&bound.payload);

        let mut accept_req =
            api_net::accept_tcp_listener_request(listener_id, api_net::io_subchannel_mask(1));
        accept_req.id = 2;
        tcp_listener::TcpListener::accept(&runtime, accept_req, &sender)
            .await
            .unwrap();

        let mut connect_req = api_net::tcp_stream_connect_request(&listen_addr, 0);
        connect_req.id = 3;
        connect_req.payload.args_8_mut()[api_net::TCP_BUF_SIZE_POS_TX] =
            api_net::tcp_buf_size_to_code(32 * 1024);
        MotoSocket::tcp_connect(&runtime, connect_req, &sender)
            .await
            .unwrap();

        let mut client_id = None;
        let mut server_id = None;
        for _ in 0..2 {
            let reply = replies.recv().await.unwrap();
            st_assert_eq!(reply.status, moto_rt::E_OK);
            if reply.id == 2 {
                server_id = Some(reply.handle);
            } else if reply.id == 3 {
                client_id = Some(reply.handle);
            }
        }
        let client_id = client_id.unwrap();
        let server_id = server_id.unwrap();

        let send_queue_and_state = |socket_id: u64| -> (usize, usize, TcpProtoState) {
            let inner = runtime.inner.borrow();
            let sock = inner.devices[device]
                .sockets
                .get::<NetstackTcpSocket>(socket_id.into());
            (sock.send_queue(), sock.send_capacity(), sock.state())
        };
        let (_, tx_cap, state) = send_queue_and_state(client_id);
        st_assert_eq!(tx_cap, 32 * 1024);
        st_assert_eq!(state, TcpProtoState::Established);

        // Helper to build filled pages from subchannel 0 without yielding.
        let alloc_filled = |byte: u8| -> IoPage {
            let page = client.alloc_page(mask).now_or_never().unwrap().unwrap();
            page.bytes_mut().fill(byte);
            page
        };

        // 1. Single-page sync fast path (1 KiB): enters netstack ring directly
        // and frees the donated IoPage synchronously with zero yields.
        let p0 = alloc_filled(0x11);
        let msg = api_net::tcp_stream_tx_msg(client_id, p0, 1024, 0);
        MotoSocket::tcp_tx(&runtime, msg, &sender).unwrap();
        st_assert_eq!(free_pages(&client), total_pages);
        st_assert_eq!(send_queue_and_state(client_id).0, 1024);

        // 2. Multi-page sync fast path (2 pages = 6 KiB): both pages return
        // synchronously and bytes land directly in netstack tx_buffer.
        let p1 = IoPage::into_u16(alloc_filled(0x22));
        let p2 = IoPage::into_u16(alloc_filled(0x33));
        let msg = api_net::tcp_stream_tx_multi_msg(client_id, &[p1, p2], 6144, 0);
        MotoSocket::tcp_tx(&runtime, msg, &sender).unwrap();
        st_assert_eq!(free_pages(&client), total_pages);
        st_assert_eq!(send_queue_and_state(client_id).0, 7168);

        // Fill 5 more pages (20 KiB -> 27,648 B), leaving 5,120 B (1 page + 1 KiB) free.
        let fill5: Vec<u16> = (0..5)
            .map(|i| IoPage::into_u16(alloc_filled(0x40 + i)))
            .collect();
        let msg = api_net::tcp_stream_tx_multi_msg(client_id, &fill5, (5 * PAGE_SIZE) as u32, 0);
        MotoSocket::tcp_tx(&runtime, msg, &sender).unwrap();
        st_assert_eq!(free_pages(&client), total_pages);
        st_assert_eq!(send_queue_and_state(client_id).0, 27_648);

        // 3. Partial fast-path spill (3 pages = 12 KiB into 5,120 B free):
        // page 0 (0x55) is consumed and freed immediately; page 1 (0x66) spills
        // with 3,072 B left; page 2 (0x77) spills behind it -> 2 pages held.
        let s0 = IoPage::into_u16(alloc_filled(0x55));
        let s1 = IoPage::into_u16(alloc_filled(0x66));
        let s2 = IoPage::into_u16(alloc_filled(0x77));
        let msg =
            api_net::tcp_stream_tx_multi_msg(client_id, &[s0, s1, s2], (3 * PAGE_SIZE) as u32, 0);
        MotoSocket::tcp_tx(&runtime, msg, &sender).unwrap();
        st_assert_eq!(free_pages(&client), total_pages - 2);
        st_assert_eq!(send_queue_and_state(client_id).0, tx_cap);

        // 4. Subsequent write while tx_queue is non-empty queues strictly behind
        // existing pages (no bypass) -> 3 pages held.
        let tail_page = alloc_filled(0x88);
        let msg = api_net::tcp_stream_tx_msg(client_id, tail_page, 512, 0);
        MotoSocket::tcp_tx(&runtime, msg, &sender).unwrap();
        st_assert_eq!(free_pages(&client), total_pages - 3);

        // 5. SHUT_WR must defer FIN while tx_queue still holds staged pages.
        let mut shut_wr = Msg::new();
        shut_wr.command = NetCmd::TcpStreamSetOption as u16;
        shut_wr.handle = client_id;
        shut_wr.payload.args_64_mut()[0] = api_net::TCP_OPTION_SHUT_WR;
        MotoSocket::tcp_setsockopt(&runtime, &mut shut_wr, &sender).unwrap();
        st_assert_eq!(
            send_queue_and_state(client_id).2,
            TcpProtoState::Established
        );

        // Enable RX on server_id and drain every byte + EOF in FIFO order.
        let mut rx_ack = Msg::new();
        rx_ack.command = NetCmd::TcpStreamRxAck as u16;
        rx_ack.handle = server_id;
        MotoSocket::tcp_rx_ack_received(&runtime, &rx_ack, &sender);

        let mut received = Vec::new();
        let mut server_saw_eof = false;
        while !server_saw_eof {
            let msg = replies.recv().await.unwrap();
            if msg.command == NetCmd::TcpStreamRx as u16 && msg.handle == server_id {
                let page = client
                    .get_remote_page(msg.payload.shared_pages()[0])
                    .unwrap();
                let sz = msg.payload.args_64()[1] as usize;
                received.extend_from_slice(&page.bytes()[..sz]);
            } else if msg.command == NetCmd::EvtTcpStreamStateChanged as u16
                && msg.handle == server_id
                && msg.payload.args_32()[0] == api_net::TcpState::WriteOnly as u32
            {
                server_saw_eof = true;
            }
        }

        let mut expected = Vec::new();
        expected.extend(std::iter::repeat_n(0x11_u8, 1024));
        expected.extend(std::iter::repeat_n(0x22_u8, PAGE_SIZE));
        expected.extend(std::iter::repeat_n(0x33_u8, 2048));
        for i in 0..5_u8 {
            expected.extend(std::iter::repeat_n(0x40 + i, PAGE_SIZE));
        }
        expected.extend(std::iter::repeat_n(0x55_u8, PAGE_SIZE));
        expected.extend(std::iter::repeat_n(0x66_u8, PAGE_SIZE));
        expected.extend(std::iter::repeat_n(0x77_u8, PAGE_SIZE));
        expected.extend(std::iter::repeat_n(0x88_u8, 512));

        st_assert_eq!(received.len(), expected.len());
        st_assert_eq!(received, expected);

        st_assert_eq!(free_pages(&client), total_pages);
        for _ in 0..25 {
            if send_queue_and_state(client_id).2 != TcpProtoState::FinWait1 {
                break;
            }
            sleep(std::time::Duration::from_millis(2)).await;
        }
        st_assert_eq!(send_queue_and_state(client_id).2, TcpProtoState::FinWait2);

        runtime.on_connection_done(sender.remote_handle()).await;
        drop((client, replies, sender));
        runtime.remove_device(device).await;
        st_assert_eq!(runtime.stats.tcp_sockets.get(), 0);
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 0);
        st_assert!(runtime.inner.borrow().sockets.is_empty());
        Ok(())
    })
}

fn passive_backlog_keeps_floor_rings_until_accept() -> Result<(), String> {
    use moto_netstack::socket::tcp::{Socket as NetstackTcpSocket, State as TcpProtoState};
    use moto_sdk::async_runtime::{LocalRuntime, yield_now};
    use std::collections::HashSet;

    LocalRuntime::new().block_on(async {
        let runtime = runtime()?;
        let device = add_device(&runtime, "lo", "127.0.0.1/8");
        let (sender, client, mut replies, _requests) = channel(&runtime).await;

        let mut bind_req =
            api_net::bind_tcp_listener_request(&"127.0.0.1:0".parse().unwrap(), Some(1));
        bind_req.id = 1;
        let code = api_net::tcp_buf_size_to_code(128 * 1024);
        bind_req.payload.args_8_mut()[api_net::TCP_BUF_SIZE_POS_RX] = code;
        bind_req.payload.args_8_mut()[api_net::TCP_BUF_SIZE_POS_TX] = code;
        tcp_listener::TcpListener::bind(&runtime, bind_req, &sender)
            .await
            .unwrap();
        let bound = replies.recv().await.unwrap();
        st_assert_eq!(bound.status, moto_rt::E_OK);
        let (listener_id, listen_addr) = (bound.handle, api_net::get_socket_addr(&bound.payload));

        // Establish 8 backlogged connections sequentially so FIFO order in
        // CompletedBacklog is deterministic (per-listener backlog cap == 8).
        let mut known_handles = HashSet::new();
        let mut client_handles = [0u64; 8];
        for (i, slot) in client_handles.iter_mut().enumerate() {
            let mut req = api_net::tcp_stream_connect_request(&listen_addr, 0);
            req.id = 10 + i as u64;
            MotoSocket::tcp_connect(&runtime, req, &sender)
                .await
                .unwrap();
            let reply = replies.recv().await.unwrap();
            st_assert_eq!((reply.id, reply.status), (10 + i as u64, moto_rt::E_OK));
            *slot = reply.handle;
            known_handles.insert(reply.handle);
            while runtime.stats.tcp_accept_backlog.get() < (i + 1) as u64 {
                yield_now().await;
            }
        }
        let first_client = client_handles[0];
        st_assert_eq!(runtime.stats.tcp_accept_backlog.get(), 8);
        st_assert_eq!(runtime.stats.tcp_accept_overflow.get(), 0);
        st_assert_eq!(runtime.stats.total_tcp_sockets.get(), 16);

        // 9th connect hits AcceptOverflow RST on its completing ACK without
        // allocating a 9th server MotoSocket. If loopback completes SYN|ACK ->
        // ACK -> RST before tcp_connect_task polls, on_connect_failed replies
        // E_NOT_CONNECTED directly; otherwise drain its two CAUSE_RESET events.
        let mut req9 = api_net::tcp_stream_connect_request(&listen_addr, 0);
        req9.id = 18;
        MotoSocket::tcp_connect(&runtime, req9, &sender)
            .await
            .unwrap();
        let c9 = replies.recv().await.unwrap();
        st_assert_eq!(c9.id, 18);
        if c9.status == moto_rt::E_OK {
            known_handles.insert(c9.handle);
            let mut c9_ack = Msg::new();
            c9_ack.command = NetCmd::TcpStreamRxAck as u16;
            c9_ack.handle = c9.handle;
            MotoSocket::tcp_rx_ack_received(&runtime, &c9_ack, &sender);

            let mut reset_states = 0u32;
            for _ in 0..2 {
                let ev = replies.recv().await.unwrap();
                st_assert_eq!(ev.id, 0);
                st_assert_eq!(ev.command, NetCmd::EvtTcpStreamStateChanged as u16);
                st_assert_eq!(ev.handle, c9.handle);
                st_assert_eq!(
                    ev.payload.args_32()[1],
                    api_net::TCP_STATE_CHANGE_CAUSE_RESET
                );
                reset_states |= 1 << ev.payload.args_32()[0];
            }
            let expected_reset_states = (1 << (api_net::TcpState::ReadOnly as u32))
                | (1 << (api_net::TcpState::WriteOnly as u32));
            st_assert_eq!(reset_states, expected_reset_states);
        } else {
            st_assert_eq!(c9.status, moto_rt::E_NOT_CONNECTED);
        }
        st_assert!(replies.recv().now_or_never().is_none());
        st_assert_eq!(runtime.stats.tcp_accept_backlog.get(), 8);
        st_assert_eq!(runtime.stats.tcp_accept_overflow.get(), 1);
        st_assert_eq!(runtime.stats.total_tcp_sockets.get(), 17);

        // Deliver 1024 B on client 0 before accept so backlogged socket 0 holds unread RX data.
        let page = client
            .alloc_page(api_net::io_subchannel_mask(0))
            .await
            .unwrap();
        page.bytes_mut()[..1024].fill(0x5a);
        MotoSocket::tcp_tx(
            &runtime,
            api_net::tcp_stream_tx_msg(first_client, page, 1024, 0),
            &sender,
        )
        .unwrap();
        loop {
            let delivered = runtime.inner.borrow().devices[device]
                .sockets
                .iter()
                .any(|(h, s)| {
                    !known_handles.contains(&u64::from(h))
                        && matches!(s, moto_netstack::socket::Socket::Tcp(t) if t.recv_queue() == 1024)
                });
            if delivered {
                break;
            }
            yield_now().await;
        }

        let assert_backlogged = |exclude: &HashSet<u64>, expected: usize| -> Result<(), String> {
            let inner = runtime.inner.borrow();
            let mut count = 0usize;
            for (handle, sock) in inner.devices[device].sockets.iter() {
                if !exclude.contains(&u64::from(handle))
                    && let moto_netstack::socket::Socket::Tcp(tcp) = sock
                {
                    count += 1;
                    st_assert_eq!((tcp.recv_capacity(), tcp.send_capacity()), (16 * 1024, 0));
                    st_assert_eq!(tcp.effective_recv_capacity(), 128 * 1024);
                    st_assert_eq!(tcp.effective_send_capacity(), 128 * 1024);
                }
            }
            st_assert_eq!(count, expected);
            Ok(())
        };
        assert_backlogged(&known_handles, 8)?;

        let ring_caps = |id: u64| -> (usize, usize, usize, bool) {
            let inner = runtime.inner.borrow();
            let tcp = inner.devices[device]
                .sockets
                .get::<NetstackTcpSocket>(id.into());
            (
                tcp.recv_capacity(),
                tcp.send_capacity(),
                tcp.recv_queue(),
                tcp.is_passive_unadmitted(),
            )
        };

        // Simulate AcceptPump prefetching 5 sockets into moto-sdk's ready queue
        // (both from CompletedBacklog and via a pre-posted waiting accept): every
        // published TcpListenerAccept socket keeps (16 KiB, 0 B) floor rings.
        let mut prefetched = [0u64; 6];
        for (idx, slot) in prefetched[..5].iter_mut().enumerate() {
            let id = 100 + idx as u64;
            let mut req =
                api_net::accept_tcp_listener_request(listener_id, api_net::io_subchannel_mask(1));
            req.id = id;
            tcp_listener::TcpListener::accept(&runtime, req, &sender)
                .await
                .unwrap();
            let acc = replies.recv().await.unwrap();
            st_assert_eq!((acc.id, acc.status), (id, moto_rt::E_OK));
            let expected_rx_q = if idx == 0 { 1024 } else { 0 };
            st_assert_eq!(ring_caps(acc.handle), (16 * 1024, 0, expected_rx_q, true));
            *slot = acc.handle;
            known_handles.insert(acc.handle);
        }
        st_assert_eq!(runtime.stats.tcp_accept_backlog.get(), 3);

        // Pre-post an accept before connecting so on_socket_accepted matches directly.
        let mut direct_accept =
            api_net::accept_tcp_listener_request(listener_id, api_net::io_subchannel_mask(1));
        direct_accept.id = 105;
        tcp_listener::TcpListener::accept(&runtime, direct_accept, &sender)
            .await
            .unwrap();
        let mut direct_connect = api_net::tcp_stream_connect_request(&listen_addr, 0);
        direct_connect.id = 19;
        MotoSocket::tcp_connect(&runtime, direct_connect, &sender)
            .await
            .unwrap();
        for _ in 0..2 {
            let reply = replies.recv().await.unwrap();
            st_assert_eq!(reply.status, moto_rt::E_OK);
            match reply.id {
                19 => {
                    known_handles.insert(reply.handle);
                }
                105 => {
                    prefetched[5] = reply.handle;
                    known_handles.insert(reply.handle);
                }
                _ => unreachable!(),
            }
        }
        st_assert_eq!(ring_caps(prefetched[5]), (16 * 1024, 0, 0, true));

        // getsockopt reports target 128 KiB capacities without growing floor rings.
        for (idx, opt) in [
            (0u64, api_net::TCP_OPTION_RCVBUF),
            (1, api_net::TCP_OPTION_SNDBUF),
        ] {
            let mut get = Msg::new();
            get.id = 110 + idx;
            get.command = NetCmd::TcpStreamGetOption as u16;
            get.handle = prefetched[1];
            get.payload.args_64_mut()[0] = opt;
            MotoSocket::tcp_getsockopt(&runtime, get, &sender)
                .await
                .unwrap();
            let resp = replies.recv().await.unwrap();
            st_assert_eq!((resp.id, resp.status), (110 + idx, moto_rt::E_OK));
            st_assert_eq!(resp.payload.args_64()[1], 128 * 1024);
        }
        st_assert_eq!(ring_caps(prefetched[1]), (16 * 1024, 0, 0, true));

        // 1. Socket 0 (with 1024 B unread RX) grows TX on TcpStreamRxAck and RX upon drain.
        let mut rx_ack0 = Msg::new();
        rx_ack0.command = NetCmd::TcpStreamRxAck as u16;
        rx_ack0.handle = prefetched[0];
        MotoSocket::tcp_rx_ack_received(&runtime, &rx_ack0, &sender);
        let rx_msg = replies.recv().await.unwrap();
        st_assert_eq!(rx_msg.command, NetCmd::TcpStreamRx as u16);
        st_assert_eq!(rx_msg.payload.args_64()[1], 1024);
        let rx_page = client
            .get_remote_page(rx_msg.payload.shared_pages()[0])
            .unwrap();
        st_assert!(rx_page.bytes()[..1024].iter().all(|&b| b == 0x5a));
        drop(rx_page);
        st_assert_eq!(ring_caps(prefetched[0]), (128 * 1024, 128 * 1024, 0, false));

        // 2. Empty prefetched socket 1 grows immediately to (128 KiB, 128 KiB) on TcpStreamRxAck.
        let mut rx_ack1 = Msg::new();
        rx_ack1.command = NetCmd::TcpStreamRxAck as u16;
        rx_ack1.handle = prefetched[1];
        MotoSocket::tcp_rx_ack_received(&runtime, &rx_ack1, &sender);
        st_assert_eq!(ring_caps(prefetched[1]), (128 * 1024, 128 * 1024, 0, false));

        // 3a. Unclaimed prefetched socket 2 closed with TCP_CLOSE_ABORT aborts
        // immediately without allocating 128 KiB rings or entering OrphanQueue.
        let mut unclaimed_abort = Msg::new();
        unclaimed_abort.command = NetCmd::TcpStreamClose as u16;
        unclaimed_abort.handle = prefetched[2];
        unclaimed_abort.flags = api_net::TCP_CLOSE_ABORT;
        MotoSocket::tcp_close(&runtime, &unclaimed_abort, &sender);
        st_assert!(
            !runtime
                .inner
                .borrow()
                .sockets
                .contains_key(&prefetched[2])
        );
        st_assert!(runtime.orphans.is_empty());
        loop {
            let peer_closed = {
                let inner = runtime.inner.borrow();
                let peer = inner.devices[device]
                    .sockets
                    .get::<NetstackTcpSocket>(client_handles[2].into());
                peer.state() == TcpProtoState::Closed && peer.reset_received()
            };
            if peer_closed {
                break;
            }
            yield_now().await;
        }
        let rst_ev = replies.recv().await.unwrap();
        st_assert_eq!(rst_ev.command, NetCmd::EvtTcpStreamStateChanged as u16);
        st_assert_eq!(rst_ev.handle, client_handles[2]);
        st_assert_eq!(
            rst_ev.payload.args_32()[0],
            api_net::TcpState::ReadOnly as u32
        );
        st_assert_eq!(
            rst_ev.payload.args_32()[1],
            api_net::TCP_STATE_CHANGE_CAUSE_RESET
        );

        // 3b. Accepted unadmitted 0-TX socket closed gracefully (flags == 0)
        // sends FIN at (16 KiB, 0 B) floor rings; peer sees clean EOF and its
        // 0-TX CloseWait close completes into TimeWait and reaps both orphans.
        let mut accept_req =
            api_net::accept_tcp_listener_request(listener_id, api_net::io_subchannel_mask(1));
        accept_req.id = 106;
        tcp_listener::TcpListener::accept(&runtime, accept_req, &sender)
            .await
            .unwrap();
        let acc = replies.recv().await.unwrap();
        st_assert_eq!((acc.id, acc.status), (106, moto_rt::E_OK));
        let accepted_zero_tx = acc.handle;
        known_handles.insert(accepted_zero_tx);
        st_assert_eq!(ring_caps(accepted_zero_tx), (16 * 1024, 0, 0, true));

        let mut graceful_close = Msg::new();
        graceful_close.command = NetCmd::TcpStreamClose as u16;
        graceful_close.handle = accepted_zero_tx;
        MotoSocket::tcp_close(&runtime, &graceful_close, &sender);
        st_assert!(
            runtime
                .inner
                .borrow()
                .sockets
                .contains_key(&accepted_zero_tx)
        );
        st_assert!(!runtime.orphans.is_empty());
        st_assert_eq!(ring_caps(accepted_zero_tx), (16 * 1024, 0, 0, false));
        loop {
            let peer_close_wait = {
                let inner = runtime.inner.borrow();
                let peer = inner.devices[device]
                    .sockets
                    .get::<NetstackTcpSocket>(client_handles[6].into());
                peer.state() == TcpProtoState::CloseWait && !peer.reset_received()
            };
            if peer_close_wait {
                break;
            }
            yield_now().await;
        }
        let mut rx_ack_c6 = Msg::new();
        rx_ack_c6.command = NetCmd::TcpStreamRxAck as u16;
        rx_ack_c6.handle = client_handles[6];
        MotoSocket::tcp_rx_ack_received(&runtime, &rx_ack_c6, &sender);
        let eof_ev = replies.recv().await.unwrap();
        st_assert_eq!(eof_ev.command, NetCmd::EvtTcpStreamStateChanged as u16);
        st_assert_eq!(eof_ev.handle, client_handles[6]);
        st_assert_eq!(
            eof_ev.payload.args_32()[0],
            api_net::TcpState::WriteOnly as u32
        );
        st_assert_eq!(eof_ev.payload.args_32()[1], 0);
        let mut peer_close = Msg::new();
        peer_close.command = NetCmd::TcpStreamClose as u16;
        peer_close.handle = client_handles[6];
        MotoSocket::tcp_close(&runtime, &peer_close, &sender);
        while !runtime.orphans.is_empty() {
            yield_now().await;
        }
        st_assert!(
            !runtime
                .inner
                .borrow()
                .sockets
                .contains_key(&accepted_zero_tx)
        );
        st_assert!(
            !runtime
                .inner
                .borrow()
                .sockets
                .contains_key(&client_handles[6])
        );

        // 4. Write arriving before TcpStreamRxAck on socket 3 admits (128 KiB, 128 KiB) rings;
        // closing it after TX enrolls a live detached orphan in FinWait2.
        let tx_page = client
            .alloc_page(api_net::io_subchannel_mask(1))
            .await
            .unwrap();
        tx_page.bytes_mut()[..512].fill(0x3c);
        MotoSocket::tcp_tx(
            &runtime,
            api_net::tcp_stream_tx_msg(prefetched[3], tx_page, 512, 0),
            &sender,
        )
        .unwrap();
        st_assert_eq!(ring_caps(prefetched[3]), (128 * 1024, 128 * 1024, 0, false));
        let mut rx_ack3 = Msg::new();
        rx_ack3.command = NetCmd::TcpStreamRxAck as u16;
        rx_ack3.handle = prefetched[3];
        MotoSocket::tcp_rx_ack_received(&runtime, &rx_ack3, &sender);
        loop {
            let delivered = runtime.inner.borrow().devices[device]
                .sockets
                .get::<NetstackTcpSocket>(client_handles[3].into())
                .recv_queue()
                == 512;
            if delivered {
                break;
            }
            yield_now().await;
        }
        let mut orphan_close = Msg::new();
        orphan_close.command = NetCmd::TcpStreamClose as u16;
        orphan_close.handle = prefetched[3];
        MotoSocket::tcp_close(&runtime, &orphan_close, &sender);
        st_assert!(!runtime.orphans.is_empty());
        st_assert!(runtime.inner.borrow().sockets.contains_key(&prefetched[3]));

        // 5. SHUT_WR before TcpStreamRxAck on socket 4 leaves TX at 0 B and grows RX to 128 KiB.
        let mut shut_wr = Msg::new();
        shut_wr.command = NetCmd::TcpStreamSetOption as u16;
        shut_wr.handle = prefetched[4];
        shut_wr.payload.args_64_mut()[0] = api_net::TCP_OPTION_SHUT_WR;
        MotoSocket::tcp_setsockopt(&runtime, &mut shut_wr, &sender).unwrap();
        let shut_ev = replies.recv().await.unwrap();
        st_assert_eq!(shut_ev.command, NetCmd::EvtTcpStreamStateChanged as u16);
        st_assert_eq!(shut_ev.handle, prefetched[4]);
        st_assert_eq!(
            shut_ev.payload.args_32()[0],
            api_net::TcpState::ReadOnly as u32
        );
        st_assert_eq!(ring_caps(prefetched[4]), (16 * 1024, 0, 0, true));
        let mut rx_ack4 = Msg::new();
        rx_ack4.command = NetCmd::TcpStreamRxAck as u16;
        rx_ack4.handle = prefetched[4];
        MotoSocket::tcp_rx_ack_received(&runtime, &rx_ack4, &sender);
        st_assert_eq!(ring_caps(prefetched[4]), (128 * 1024, 0, 0, false));

        // 6. OOM target on direct-matched socket 5 evicts the detached orphan and falls
        // back to the 16 KiB TX floor rather than wedging on a 0 B send ring.
        runtime.inner.borrow_mut().devices[device]
            .sockets
            .get_mut::<NetstackTcpSocket>(prefetched[5].into())
            .grow_tx_capacity(usize::MAX);
        st_assert_eq!(ring_caps(prefetched[5]), (16 * 1024, 0, 0, true));
        let mut rx_ack5 = Msg::new();
        rx_ack5.command = NetCmd::TcpStreamRxAck as u16;
        rx_ack5.handle = prefetched[5];
        MotoSocket::tcp_rx_ack_received(&runtime, &rx_ack5, &sender);
        st_assert!(runtime.orphans.is_empty());
        st_assert!(
            !runtime
                .inner
                .borrow()
                .sockets
                .contains_key(&prefetched[3])
        );
        st_assert_eq!(ring_caps(prefetched[5]), (128 * 1024, 16 * 1024, 0, false));

        st_assert_eq!(runtime.stats.tcp_accept_backlog.get(), 2);
        assert_backlogged(&known_handles, 2)?;

        runtime.on_connection_done(sender.remote_handle()).await;
        drop((client, replies, sender));
        runtime.remove_device(device).await;
        st_assert_eq!(runtime.stats.tcp_accept_backlog.get(), 0);
        st_assert_eq!(runtime.stats.tcp_sockets.get(), 0);
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 0);
        st_assert!(runtime.inner.borrow().sockets.is_empty());
        Ok(())
    })
}

fn time_wait_stats_do_not_outlive_table_entry() -> Result<(), String> {
    use moto_netstack::socket::tcp::{Socket as NetstackTcpSocket, State as TcpProtoState};
    use moto_sdk::async_runtime::{LocalRuntime, yield_now};
    use moto_sdk::sys_io::stats::TcpProtocolState;

    const PAYLOAD: &[u8] = b"tail-before-fin";

    LocalRuntime::new().block_on(async {
        let runtime = runtime()?;
        let device = add_device(&runtime, "lo", "127.0.0.1/8");
        let (sender, client, mut replies, _requests) = channel(&runtime).await;

        let mut bind_req =
            api_net::bind_tcp_listener_request(&"127.0.0.1:0".parse().unwrap(), Some(1));
        bind_req.id = 1;
        tcp_listener::TcpListener::bind(&runtime, bind_req, &sender)
            .await
            .unwrap();
        let bound = replies.recv().await.unwrap();
        st_assert_eq!(bound.status, moto_rt::E_OK);
        let (listener_id, listen_addr) = (bound.handle, api_net::get_socket_addr(&bound.payload));

        let mut accept_req =
            api_net::accept_tcp_listener_request(listener_id, api_net::io_subchannel_mask(1));
        accept_req.id = 2;
        tcp_listener::TcpListener::accept(&runtime, accept_req, &sender)
            .await
            .unwrap();

        let mut connect_req = api_net::tcp_stream_connect_request(&listen_addr, 0);
        connect_req.id = 3;
        MotoSocket::tcp_connect(&runtime, connect_req, &sender)
            .await
            .unwrap();

        let (mut client_id, mut server_id) = (None, None);
        for _ in 0..2 {
            let reply = replies.recv().await.unwrap();
            st_assert_eq!(reply.status, moto_rt::E_OK);
            match reply.id {
                2 => server_id = Some(reply.handle),
                3 => client_id = Some(reply.handle),
                _ => unreachable!(),
            }
        }
        let (client_id, server_id) = (client_id.unwrap(), server_id.unwrap());

        // Omit TcpStreamRxAck on client_id so incoming bytes stay buffered on
        // the attached TIME-WAIT socket while we inspect stats.
        let mut shut_wr = Msg::new();
        shut_wr.command = NetCmd::TcpStreamSetOption as u16;
        shut_wr.handle = client_id;
        shut_wr.payload.args_64_mut()[0] = api_net::TCP_OPTION_SHUT_WR;
        MotoSocket::tcp_setsockopt(&runtime, &mut shut_wr, &sender).unwrap();

        loop {
            let in_close_wait = runtime.inner.borrow().devices[device]
                .sockets
                .get::<NetstackTcpSocket>(server_id.into())
                .state()
                == TcpProtoState::CloseWait;
            if in_close_wait {
                break;
            }
            yield_now().await;
        }
        let shut_msg = replies.recv().await.unwrap();
        st_assert_eq!(shut_msg.command, NetCmd::EvtTcpStreamStateChanged as u16);
        st_assert_eq!(shut_msg.handle, client_id);
        st_assert_eq!(
            shut_msg.payload.args_32()[0],
            api_net::TcpState::ReadOnly as u32
        );

        let page = client
            .alloc_page(api_net::io_subchannel_mask(1))
            .await
            .unwrap();
        page.bytes_mut()[..PAYLOAD.len()].copy_from_slice(PAYLOAD);
        MotoSocket::tcp_tx(
            &runtime,
            api_net::tcp_stream_tx_msg(server_id, page, PAYLOAD.len(), 0),
            &sender,
        )
        .unwrap();

        let mut server_close = Msg::new();
        server_close.command = NetCmd::TcpStreamClose as u16;
        server_close.handle = server_id;
        MotoSocket::tcp_close(&runtime, &server_close, &sender);

        loop {
            let ready = {
                let inner = runtime.inner.borrow();
                let sock = inner.devices[device]
                    .sockets
                    .get::<NetstackTcpSocket>(client_id.into());
                sock.state() == TcpProtoState::TimeWait
                    && sock.recv_queue() == PAYLOAD.len()
                    && !inner.sockets.contains_key(&server_id)
            };
            if ready {
                break;
            }
            yield_now().await;
        }

        // While the TimeWaitTable entry is live, the attached socket reports
        // TimeWait exactly once (deduplicated against TimeWaitTable).
        let live = stats::collect_tcp_socket_stats(&runtime, 0);
        let tw_count = live
            .iter()
            .filter(|s| s.protocol_state == TcpProtocolState::TimeWait)
            .count();
        st_assert_eq!(tw_count, 1);
        let client_live: Vec<_> = live.iter().filter(|s| s.id == client_id).collect();
        st_assert_eq!(client_live.len(), 1);
        st_assert_eq!(client_live[0].tcp_state, api_net::TcpState::ReadOnly);
        st_assert_eq!(client_live[0].protocol_state, TcpProtocolState::TimeWait);

        // An Instant at/after the 10 s deadline filters the entry before poll().
        let after_expiry = moto_netstack::time::Instant::from_micros(i64::MAX);
        st_assert_eq!(
            runtime.inner.borrow().devices[device]
                .iface
                .time_wait_entries_at(after_expiry)
                .count(),
            0
        );

        // Once the TimeWaitTable entry is evicted/expired while client_id stays
        // open, protocol_state drops to Closed while unread RX bytes stay intact.
        st_assert!(
            runtime.inner.borrow_mut().devices[device]
                .iface
                .remove_time_wait_by_id(client_id)
        );
        let after = stats::collect_tcp_socket_stats(&runtime, 0);
        st_assert!(
            after
                .iter()
                .all(|s| s.protocol_state != TcpProtocolState::TimeWait)
        );
        let client_after: Vec<_> = after.iter().filter(|s| s.id == client_id).collect();
        st_assert_eq!(client_after.len(), 1);
        st_assert_eq!(client_after[0].tcp_state, api_net::TcpState::ReadOnly);
        st_assert_eq!(client_after[0].protocol_state, TcpProtocolState::Closed);

        let mut rx_ack = Msg::new();
        rx_ack.command = NetCmd::TcpStreamRxAck as u16;
        rx_ack.handle = client_id;
        MotoSocket::tcp_rx_ack_received(&runtime, &rx_ack, &sender);

        let rx_msg = replies.recv().await.unwrap();
        st_assert_eq!(rx_msg.command, NetCmd::TcpStreamRx as u16);
        st_assert_eq!(rx_msg.handle, client_id);
        let sz = rx_msg.payload.args_64()[1] as usize;
        let rx_page = client
            .get_remote_page(rx_msg.payload.shared_pages()[0])
            .unwrap();
        st_assert_eq!(&rx_page.bytes()[..sz], PAYLOAD);
        drop(rx_page);

        let eof_msg = replies.recv().await.unwrap();
        st_assert_eq!(eof_msg.command, NetCmd::EvtTcpStreamStateChanged as u16);
        st_assert_eq!(eof_msg.handle, client_id);
        st_assert_eq!(
            eof_msg.payload.args_32()[0],
            api_net::TcpState::WriteOnly as u32
        );

        let mut client_close = Msg::new();
        client_close.command = NetCmd::TcpStreamClose as u16;
        client_close.handle = client_id;
        client_close.payload.args_64_mut()[0] = PAYLOAD.len() as u64;
        MotoSocket::tcp_close(&runtime, &client_close, &sender);
        st_assert!(
            stats::collect_tcp_socket_stats(&runtime, 0)
                .iter()
                .all(|s| s.id != client_id)
        );

        // An expired SynRequest must also be omitted by collect_tcp_socket_stats
        // between its expiry timestamp and the next device.poll() reaping pass.
        {
            use moto_netstack::phy::{ChecksumCapabilities, Device, Loopback, Medium, TxToken};
            use moto_netstack::time::{Duration, Instant};
            use moto_netstack::wire::{
                IpAddress, IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket,
                TcpRepr, TcpSeqNumber,
            };

            let since_boot =
                moto_rt::time::Instant::now().duration_since(moto_rt::time::Instant::from_u64(0));
            let now = Instant::from_micros(since_boot.as_micros().min(i64::MAX as u128) as i64);
            let csum = ChecksumCapabilities::default();
            let src_ip = Ipv4Address::new(127, 0, 0, 2);
            let dst_ip = Ipv4Address::new(127, 0, 0, 1);

            let mut inner = runtime.inner.borrow_mut();
            let dev = &mut inner.devices[device];
            for (src_port, at) in [(50_011u16, now), (50_010u16, now - Duration::from_secs(16))] {
                let tcp = TcpRepr {
                    src_port,
                    dst_port: listen_addr.port(),
                    control: TcpControl::Syn,
                    seq_number: TcpSeqNumber(40_000 + i32::from(src_port)),
                    ack_number: None,
                    window_len: 16_384,
                    window_scale: None,
                    max_seg_size: Some(1460),
                    sack_permitted: false,
                    sack_ranges: [None, None, None],
                    timestamp: None,
                    payload: &[],
                };
                let ip = Ipv4Repr {
                    src_addr: src_ip,
                    dst_addr: dst_ip,
                    next_header: IpProtocol::Tcp,
                    payload_len: tcp.buffer_len(),
                    hop_limit: 64,
                };
                let mut pkt = vec![0u8; ip.buffer_len() + tcp.buffer_len()];
                ip.emit(
                    &mut Ipv4Packet::new_unchecked(&mut pkt[..ip.buffer_len()]),
                    &csum,
                );
                tcp.emit(
                    &mut TcpPacket::new_unchecked(&mut pkt[ip.buffer_len()..]),
                    &IpAddress::Ipv4(src_ip),
                    &IpAddress::Ipv4(dst_ip),
                    &csum,
                );
                let mut inject = Loopback::new(Medium::Ip);
                inject
                    .transmit(at)
                    .unwrap()
                    .consume(pkt.len(), |buf| buf.copy_from_slice(&pkt))
                    .unwrap();
                let _ = dev
                    .iface
                    .poll_ingress_single(at, &mut inject, &mut dev.sockets);
            }
            st_assert_eq!(dev.iface.tcp_half_open_len(), 2);
        }

        let snap = stats::collect_tcp_socket_stats(&runtime, 0);
        let syn_received: Vec<_> = snap
            .iter()
            .filter(|s| s.protocol_state == TcpProtocolState::SynReceived)
            .collect();
        st_assert_eq!(syn_received.len(), 1);
        st_assert_eq!(syn_received[0].remote_port, 50_011);
        st_assert_eq!(syn_received[0].tcp_state, api_net::TcpState::PendingAccept);

        runtime.inner.borrow().devices[device]
            .device_runtime_notify
            .notify_one();
        while runtime.inner.borrow().devices[device]
            .iface
            .tcp_half_open_len()
            != 1
        {
            yield_now().await;
        }

        runtime.on_connection_done(sender.remote_handle()).await;
        drop((client, replies, sender));
        runtime.remove_device(device).await;
        st_assert_eq!(runtime.stats.tcp_sockets.get(), 0);
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 0);
        st_assert!(runtime.inner.borrow().sockets.is_empty());
        Ok(())
    })
}

fn tcp_address_loss_preserves_rx_and_reports_reset() -> Result<(), String> {
    use moto_netstack::socket::tcp::{Socket as NetstackTcpSocket, State as TcpProtoState};
    use moto_sdk::async_runtime::{LocalRuntime, yield_now};

    const RX_LEN: usize = 100;
    const TX_PAYLOAD: &[u8] = b"0123456789";

    LocalRuntime::new().block_on(async {
        let runtime = runtime()?;
        let device = add_device(&runtime, "nic0", "10.81.0.1/24");
        let (sender, client, mut replies, _requests) = channel(&runtime).await;

        let mut bind_req =
            api_net::bind_tcp_listener_request(&"10.81.0.1:0".parse().unwrap(), Some(1));
        bind_req.id = 1;
        tcp_listener::TcpListener::bind(&runtime, bind_req, &sender)
            .await
            .unwrap();
        let bound = replies.recv().await.unwrap();
        st_assert_eq!(bound.status, moto_rt::E_OK);
        let (listener_id, listen_addr) = (bound.handle, api_net::get_socket_addr(&bound.payload));

        let mut accept_req =
            api_net::accept_tcp_listener_request(listener_id, api_net::io_subchannel_mask(1));
        accept_req.id = 2;
        tcp_listener::TcpListener::accept(&runtime, accept_req, &sender)
            .await
            .unwrap();

        let mut connect_req = api_net::tcp_stream_connect_request(&listen_addr, 0);
        connect_req.id = 3;
        MotoSocket::tcp_connect(&runtime, connect_req, &sender)
            .await
            .unwrap();

        let (mut client_id, mut server_id) = (None, None);
        for _ in 0..2 {
            let reply = replies.recv().await.unwrap();
            st_assert_eq!(reply.status, moto_rt::E_OK);
            match reply.id {
                2 => server_id = Some(reply.handle),
                3 => client_id = Some(reply.handle),
                _ => unreachable!(),
            }
        }
        let (client_id, server_id) = (client_id.unwrap(), server_id.unwrap());

        // Buffer 100 received bytes on client_id before enabling its RX pump.
        let rx_expected: Vec<u8> = (0..RX_LEN as u8).map(|i| i ^ 0xa5).collect();
        let rx_src = client
            .alloc_page(api_net::io_subchannel_mask(1))
            .await
            .unwrap();
        rx_src.bytes_mut()[..RX_LEN].copy_from_slice(&rx_expected);
        MotoSocket::tcp_tx(
            &runtime,
            api_net::tcp_stream_tx_msg(server_id, rx_src, RX_LEN, 0),
            &sender,
        )
        .unwrap();

        loop {
            let delivered = {
                let inner = runtime.inner.borrow();
                let c = inner.devices[device]
                    .sockets
                    .get::<NetstackTcpSocket>(client_id.into());
                let s = inner.devices[device]
                    .sockets
                    .get::<NetstackTcpSocket>(server_id.into());
                c.recv_queue() == RX_LEN && s.send_queue() == 0
            };
            if delivered {
                break;
            }
            yield_now().await;
        }

        // Queue 10 outbound bytes on client_id synchronously, then deconfigure
        // the local interface address before the device poll loop dispatches.
        let tx_page = client
            .alloc_page(api_net::io_subchannel_mask(0))
            .await
            .unwrap();
        tx_page.bytes_mut()[..TX_PAYLOAD.len()].copy_from_slice(TX_PAYLOAD);
        MotoSocket::tcp_tx(
            &runtime,
            api_net::tcp_stream_tx_msg(client_id, tx_page, TX_PAYLOAD.len(), 0),
            &sender,
        )
        .unwrap();
        runtime.inner.borrow_mut().devices[device]
            .iface
            .update_ip_addrs(|addrs| addrs.clear());
        runtime.rebuild_ip_addresses();

        loop {
            let aborted = {
                let inner = runtime.inner.borrow();
                let c = inner.devices[device]
                    .sockets
                    .get::<NetstackTcpSocket>(client_id.into());
                c.state() == TcpProtoState::Closed
                    && c.closed_with_error()
                    && c.send_queue() == 0
                    && c.recv_queue() == RX_LEN
            };
            if aborted {
                break;
            }
            yield_now().await;
        }

        // The idle peer half on the same interface stays Established (and got no RST).
        st_assert_eq!(
            runtime.inner.borrow().devices[device]
                .sockets
                .get::<NetstackTcpSocket>(server_id.into())
                .state(),
            TcpProtoState::Established
        );

        let mut rx_ack = Msg::new();
        rx_ack.command = NetCmd::TcpStreamRxAck as u16;
        rx_ack.handle = client_id;
        MotoSocket::tcp_rx_ack_received(&runtime, &rx_ack, &sender);

        let mut saw_rx = false;
        let mut saw_read_only = false;
        let mut saw_write_only = false;
        for _ in 0..3 {
            let msg = replies.recv().await.unwrap();
            st_assert_eq!(msg.handle, client_id);
            if msg.command == NetCmd::TcpStreamRx as u16 {
                st_assert!(!saw_rx);
                saw_rx = true;
                let sz = msg.payload.args_64()[1] as usize;
                let page = client
                    .get_remote_page(msg.payload.shared_pages()[0])
                    .unwrap();
                st_assert_eq!(&page.bytes()[..sz], &rx_expected[..]);
            } else {
                st_assert_eq!(msg.command, NetCmd::EvtTcpStreamStateChanged as u16);
                // Already-received bytes must already be queued ahead of WriteOnly.
                if msg.payload.args_32()[0] == api_net::TcpState::WriteOnly as u32 {
                    st_assert!(saw_rx);
                    saw_write_only = true;
                } else {
                    st_assert_eq!(msg.payload.args_32()[0], api_net::TcpState::ReadOnly as u32);
                    saw_read_only = true;
                }
                st_assert_eq!(
                    msg.payload.args_32()[1],
                    api_net::TCP_STATE_CHANGE_CAUSE_RESET
                );
            }
        }
        st_assert!(saw_rx && saw_read_only && saw_write_only);
        st_assert!(replies.recv().now_or_never().is_none());

        runtime.on_connection_done(sender.remote_handle()).await;
        drop((client, replies, sender));
        runtime.remove_device(device).await;
        st_assert_eq!(runtime.stats.tcp_sockets.get(), 0);
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 0);
        st_assert!(runtime.inner.borrow().sockets.is_empty());
        Ok(())
    })
}

fn tcp_idle_writer_notified_on_reset_after_rx_exit() -> Result<(), String> {
    use moto_netstack::socket::tcp::{Socket as NetstackTcpSocket, State as TcpProtoState};
    use moto_sdk::async_runtime::{LocalRuntime, yield_now};

    fn expect_state(
        msg: &Msg,
        handle: u64,
        expected: api_net::TcpState,
        cause: u32,
    ) -> Result<(), String> {
        st_assert_eq!(msg.command, NetCmd::EvtTcpStreamStateChanged as u16);
        st_assert_eq!(msg.handle, handle);
        st_assert_eq!(msg.payload.args_32()[0], expected as u32);
        st_assert_eq!(msg.payload.args_32()[1], cause);
        Ok(())
    }

    LocalRuntime::new().block_on(async {
        let runtime = runtime()?;
        let device = add_device(&runtime, "lo", "127.0.0.1/8");
        let (sender, client, mut replies, _requests) = channel(&runtime).await;

        let mut bind_req =
            api_net::bind_tcp_listener_request(&"127.0.0.1:0".parse().unwrap(), Some(1));
        bind_req.id = 1;
        tcp_listener::TcpListener::bind(&runtime, bind_req, &sender)
            .await
            .unwrap();
        let bound = replies.recv().await.unwrap();
        st_assert_eq!(bound.status, moto_rt::E_OK);
        let (listener_id, listen_addr) = (bound.handle, api_net::get_socket_addr(&bound.payload));

        let mut next_id = 10u64;
        let mut open_pair =
            async |replies: &mut io_channel::Receiver| -> Result<(u64, u64), String> {
                let (accept_id, connect_id) = (next_id, next_id + 1);
                next_id += 2;

                let mut accept_req = api_net::accept_tcp_listener_request(
                    listener_id,
                    api_net::io_subchannel_mask(1),
                );
                accept_req.id = accept_id;
                tcp_listener::TcpListener::accept(&runtime, accept_req, &sender)
                    .await
                    .unwrap();

                let mut connect_req = api_net::tcp_stream_connect_request(&listen_addr, 0);
                connect_req.id = connect_id;
                MotoSocket::tcp_connect(&runtime, connect_req, &sender)
                    .await
                    .unwrap();

                let (mut client_id, mut server_id) = (None, None);
                for _ in 0..2 {
                    let reply = replies.recv().await.unwrap();
                    st_assert_eq!(reply.status, moto_rt::E_OK);
                    if reply.id == accept_id {
                        server_id = Some(reply.handle);
                    } else if reply.id == connect_id {
                        client_id = Some(reply.handle);
                    } else {
                        return Err(format!("unexpected reply id {}", reply.id));
                    }
                }
                Ok((client_id.unwrap(), server_id.unwrap()))
            };

        let close_sock = |id: u64| {
            let mut close = Msg::new();
            close.command = NetCmd::TcpStreamClose as u16;
            close.handle = id;
            MotoSocket::tcp_close(&runtime, &close, &sender);
        };
        let abort_peer = |peer_id: u64| {
            let mut linger = Msg::new();
            linger.command = NetCmd::TcpStreamSetOption as u16;
            linger.handle = peer_id;
            linger.payload.args_64_mut()[0] = api_net::TCP_OPTION_LINGER;
            linger.payload.args_32_mut()[2] = 1;
            linger.payload.args_32_mut()[3] = 0;
            MotoSocket::tcp_setsockopt(&runtime, &mut linger, &sender).unwrap();
            close_sock(peer_id);
        };
        let send_rx_ack = |id: u64| {
            let mut rx_ack = Msg::new();
            rx_ack.command = NetCmd::TcpStreamRxAck as u16;
            rx_ack.handle = id;
            MotoSocket::tcp_rx_ack_received(&runtime, &rx_ack, &sender);
        };
        // Drive client_id past its initial pre-RX-ack send_waker registration so
        // tcp_write_task parks in WaitForData { watch_socket: false } (tx_waker empty).
        let arm_steady_state = async |client_id: u64, server_id: u64| {
            runtime.inner.borrow_mut().devices[device]
                .sockets
                .get_mut::<NetstackTcpSocket>(server_id.into())
                .set_ack_delay(None);
            send_rx_ack(client_id);
            yield_now().await;
            let page = client
                .alloc_page(api_net::io_subchannel_mask(0))
                .await
                .unwrap();
            page.bytes_mut()[0] = b'x';
            MotoSocket::tcp_tx(
                &runtime,
                api_net::tcp_stream_tx_msg(client_id, page, 1, 0),
                &sender,
            )
            .unwrap();
            loop {
                let acked = {
                    let inner = runtime.inner.borrow();
                    let c = inner.devices[device]
                        .sockets
                        .get::<NetstackTcpSocket>(client_id.into());
                    let s = inner.devices[device]
                        .sockets
                        .get::<NetstackTcpSocket>(server_id.into());
                    c.send_queue() == 0 && s.recv_queue() == 1
                };
                if acked {
                    break;
                }
                yield_now().await;
            }
            yield_now().await;
        };

        // 1. Peer FIN exits tcp_read_task in CloseWait; later peer RST wakes idle writer.
        let (client_1, server_1) = open_pair(&mut replies).await?;
        arm_steady_state(client_1, server_1).await;

        let mut shut_wr = Msg::new();
        shut_wr.command = NetCmd::TcpStreamSetOption as u16;
        shut_wr.handle = server_1;
        shut_wr.payload.args_64_mut()[0] = api_net::TCP_OPTION_SHUT_WR;
        MotoSocket::tcp_setsockopt(&runtime, &mut shut_wr, &sender).unwrap();

        let (mut saw_server_ro, mut saw_client_wo) = (false, false);
        for _ in 0..2 {
            let msg = replies.recv().await.unwrap();
            if msg.handle == server_1 {
                expect_state(&msg, server_1, api_net::TcpState::ReadOnly, 0)?;
                saw_server_ro = true;
            } else {
                expect_state(&msg, client_1, api_net::TcpState::WriteOnly, 0)?;
                saw_client_wo = true;
            }
        }
        st_assert!(saw_server_ro && saw_client_wo);
        st_assert_eq!(
            runtime.inner.borrow().devices[device]
                .sockets
                .get::<NetstackTcpSocket>(client_1.into())
                .state(),
            TcpProtoState::CloseWait
        );
        st_assert!(replies.recv().now_or_never().is_none());

        yield_now().await;
        abort_peer(server_1);
        expect_state(
            &replies.recv().await.unwrap(),
            client_1,
            api_net::TcpState::ReadOnly,
            api_net::TCP_STATE_CHANGE_CAUSE_RESET,
        )?;
        close_sock(client_1);

        // 2. Local SHUT_RD + incoming data exits tcp_read_task while Established; later RST wakes idle writer.
        let (client_2, server_2) = open_pair(&mut replies).await?;
        arm_steady_state(client_2, server_2).await;

        let mut shut_rd = Msg::new();
        shut_rd.command = NetCmd::TcpStreamSetOption as u16;
        shut_rd.handle = client_2;
        shut_rd.payload.args_64_mut()[0] = api_net::TCP_OPTION_SHUT_RD;
        MotoSocket::tcp_setsockopt(&runtime, &mut shut_rd, &sender).unwrap();

        let page = client
            .alloc_page(api_net::io_subchannel_mask(1))
            .await
            .unwrap();
        page.bytes_mut()[..4].copy_from_slice(b"ping");
        MotoSocket::tcp_tx(
            &runtime,
            api_net::tcp_stream_tx_msg(server_2, page, 4, 0),
            &sender,
        )
        .unwrap();

        expect_state(
            &replies.recv().await.unwrap(),
            client_2,
            api_net::TcpState::WriteOnly,
            0,
        )?;
        st_assert_eq!(
            runtime.inner.borrow().devices[device]
                .sockets
                .get::<NetstackTcpSocket>(client_2.into())
                .state(),
            TcpProtoState::Established
        );

        yield_now().await;
        abort_peer(server_2);
        expect_state(
            &replies.recv().await.unwrap(),
            client_2,
            api_net::TcpState::ReadOnly,
            api_net::TCP_STATE_CHANGE_CAUSE_RESET,
        )?;
        close_sock(client_2);

        // 3. Before initial TcpStreamRxAck, peer RST still wakes idle writer immediately.
        let (client_3, server_3) = open_pair(&mut replies).await?;
        yield_now().await;
        abort_peer(server_3);
        expect_state(
            &replies.recv().await.unwrap(),
            client_3,
            api_net::TcpState::ReadOnly,
            api_net::TCP_STATE_CHANGE_CAUSE_RESET,
        )?;
        send_rx_ack(client_3);
        expect_state(
            &replies.recv().await.unwrap(),
            client_3,
            api_net::TcpState::WriteOnly,
            api_net::TCP_STATE_CHANGE_CAUSE_RESET,
        )?;
        close_sock(client_3);

        // 4. While tcp_read_loop is parked on RX page backpressure (alloc_page),
        // peer RST immediately wakes idle writer before client frees RX pages.
        let (client_4, server_4) = open_pair(&mut replies).await?;
        arm_steady_state(client_4, server_4).await;
        let waits_before = runtime.stats.tcp_rx_alloc_waits.get();

        for _ in 0..17 {
            let page = client
                .alloc_page(api_net::io_subchannel_mask(1))
                .await
                .unwrap();
            page.bytes_mut().fill(0x7e);
            MotoSocket::tcp_tx(
                &runtime,
                api_net::tcp_stream_tx_msg(server_4, page, io_channel::PAGE_SIZE, 0),
                &sender,
            )
            .unwrap();
        }
        while runtime.stats.tcp_rx_alloc_waits.get() == waits_before {
            yield_now().await;
        }

        let mut held_pages = Vec::with_capacity(16);
        for _ in 0..16 {
            let msg = replies.recv().await.unwrap();
            st_assert_eq!(msg.command, NetCmd::TcpStreamRx as u16);
            st_assert_eq!(msg.handle, client_4);
            st_assert_eq!(msg.payload.args_64()[1] as usize, io_channel::PAGE_SIZE);
            held_pages.push(
                client
                    .get_remote_page(msg.payload.shared_pages()[0])
                    .unwrap(),
            );
        }
        st_assert_eq!(
            runtime.inner.borrow().devices[device]
                .sockets
                .get::<NetstackTcpSocket>(client_4.into())
                .recv_queue(),
            io_channel::PAGE_SIZE
        );
        st_assert!(replies.recv().now_or_never().is_none());

        yield_now().await;
        abort_peer(server_4);
        expect_state(
            &replies.recv().await.unwrap(),
            client_4,
            api_net::TcpState::ReadOnly,
            api_net::TCP_STATE_CHANGE_CAUSE_RESET,
        )?;
        st_assert!(replies.recv().now_or_never().is_none());

        drop(held_pages);
        let tail_rx = replies.recv().await.unwrap();
        st_assert_eq!(tail_rx.command, NetCmd::TcpStreamRx as u16);
        st_assert_eq!(tail_rx.handle, client_4);
        st_assert_eq!(tail_rx.payload.args_64()[1] as usize, io_channel::PAGE_SIZE);
        drop(
            client
                .get_remote_page(tail_rx.payload.shared_pages()[0])
                .unwrap(),
        );
        expect_state(
            &replies.recv().await.unwrap(),
            client_4,
            api_net::TcpState::WriteOnly,
            api_net::TCP_STATE_CHANGE_CAUSE_RESET,
        )?;
        close_sock(client_4);

        st_assert!(replies.recv().now_or_never().is_none());
        runtime.on_connection_done(sender.remote_handle()).await;
        drop((client, replies, sender));
        runtime.remove_device(device).await;
        st_assert_eq!(runtime.stats.tcp_sockets.get(), 0);
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 0);
        st_assert!(runtime.inner.borrow().sockets.is_empty());
        Ok(())
    })
}

fn tcp_v4_packet(
    addrs: (
        moto_netstack::wire::Ipv4Address,
        moto_netstack::wire::Ipv4Address,
    ),
    src_port: u16,
    dst_port: u16,
    control: moto_netstack::wire::TcpControl,
    seq_number: moto_netstack::wire::TcpSeqNumber,
    ack_number: Option<moto_netstack::wire::TcpSeqNumber>,
    payload: &[u8],
) -> Vec<u8> {
    use moto_netstack::phy::ChecksumCapabilities;
    use moto_netstack::wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, TcpPacket, TcpRepr};

    let (src_addr, dst_addr) = addrs;
    let csum = ChecksumCapabilities::default();
    let tcp = TcpRepr {
        src_port,
        dst_port,
        control,
        seq_number,
        ack_number,
        window_len: 16_384,
        window_scale: None,
        max_seg_size: (control == moto_netstack::wire::TcpControl::Syn).then_some(1460),
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload,
    };
    let ip = Ipv4Repr {
        src_addr,
        dst_addr,
        next_header: IpProtocol::Tcp,
        payload_len: tcp.buffer_len(),
        hop_limit: 64,
    };
    let mut bytes = vec![0u8; ip.buffer_len() + tcp.buffer_len()];
    ip.emit(
        &mut Ipv4Packet::new_unchecked(&mut bytes[..ip.buffer_len()]),
        &csum,
    );
    tcp.emit(
        &mut TcpPacket::new_unchecked(&mut bytes[ip.buffer_len()..]),
        &IpAddress::Ipv4(src_addr),
        &IpAddress::Ipv4(dst_addr),
        &csum,
    );
    bytes
}

fn parse_tcp_v4(
    bytes: &[u8],
) -> (
    u8,
    u16,
    u16,
    moto_netstack::wire::TcpControl,
    moto_netstack::wire::TcpSeqNumber,
    Option<moto_netstack::wire::TcpSeqNumber>,
) {
    use moto_netstack::phy::ChecksumCapabilities;
    use moto_netstack::wire::{IpAddress, Ipv4Packet, Ipv4Repr, TcpPacket, TcpRepr};

    let csum = ChecksumCapabilities::default();
    let ip_pkt = Ipv4Packet::new_checked(bytes).unwrap();
    let ip = Ipv4Repr::parse(&ip_pkt, &csum).unwrap();
    let hdr = usize::from(ip_pkt.header_len());
    let total = usize::from(ip_pkt.total_len());
    let tcp_pkt = TcpPacket::new_checked(&bytes[hdr..total]).unwrap();
    let tcp = TcpRepr::parse(
        &tcp_pkt,
        &IpAddress::Ipv4(ip.src_addr),
        &IpAddress::Ipv4(ip.dst_addr),
        &csum,
    )
    .unwrap();
    (
        ip.hop_limit,
        tcp.src_port,
        tcp.dst_port,
        tcp.control,
        tcp.seq_number,
        tcp.ack_number,
    )
}

fn waiting_accept_stays_local_and_revokes_on_disconnect() -> Result<(), String> {
    use ipnetwork::IpNetwork;
    use moto_netstack::wire::{IpCidr, Ipv4Address, Ipv4Cidr, TcpControl, TcpSeqNumber};
    use moto_sdk::async_runtime::{LocalRuntime, yield_now};
    use moto_sdk::sys_io::api_ip_device::{Cidr, Registration};

    const LOCAL_IP: Ipv4Address = Ipv4Address::new(10, 54, 0, 1);
    const PEER_IP: Ipv4Address = Ipv4Address::new(10, 54, 0, 2);

    LocalRuntime::new().block_on(async {
        let mut runtime = runtime()?;
        runtime.completed = Rc::new(completed::CompletedBacklog::new(
            runtime.stats.clone(),
            1.try_into().unwrap(),
            1.try_into().unwrap(),
        ));
        let (device, packet) = runtime
            .register_packet_device(Registration {
                name: "wg-acc".into(),
                mtu: 1420,
                addresses: vec![Cidr {
                    address: "10.54.0.1".parse().unwrap(),
                    prefix_len: 24,
                }],
                routes: Vec::new(),
            })
            .await
            .unwrap();

        let (sender_1, client_1, mut replies_1, req_1) = channel(&runtime).await;
        let (sender_2, client_2, replies_2, _req_2) = channel(&runtime).await;

        let mut listeners = [0u64; 3];
        for (i, port) in [8001u16, 8002, 8003].into_iter().enumerate() {
            let mut req = api_net::bind_tcp_listener_request(
                &SocketAddr::new("10.54.0.1".parse().unwrap(), port),
                Some(1),
            );
            req.id = 10 + i as u64;
            tcp_listener::TcpListener::bind(&runtime, req, &sender_1)
                .await
                .unwrap();
            let bound = replies_1.recv().await.unwrap();
            st_assert_eq!((bound.id, bound.status), (10 + i as u64, moto_rt::E_OK));
            listeners[i] = bound.handle;
        }
        let [listener_a, listener_b, listener_c] = listeners;

        // Listener A has 1 live waiting accept on channel 1. Listener C gets a
        // waiting accept on secondary channel 2, which disconnects before any
        // handshake completes so its waiter credit must be revoked immediately.
        let mut accept_a =
            api_net::accept_tcp_listener_request(listener_a, api_net::io_subchannel_mask(0));
        accept_a.id = 201;
        tcp_listener::TcpListener::accept(&runtime, accept_a, &sender_1)
            .await
            .unwrap();

        let mut accept_c =
            api_net::accept_tcp_listener_request(listener_c, api_net::io_subchannel_mask(0));
        accept_c.id = 202;
        tcp_listener::TcpListener::accept(&runtime, accept_c, &sender_2)
            .await
            .unwrap();
        st_assert_eq!(
            runtime.inner.borrow().clients[&sender_2.remote_handle()]
                .accept_listeners
                .get(&listener_c)
                .copied(),
            Some(1)
        );
        runtime.on_connection_done(sender_2.remote_handle()).await;
        drop((client_2, replies_2, sender_2));

        // Open half-open SYN requests on B (8002), C (8003), and A (8001).
        for (peer_port, local_port) in [(50_001u16, 8002u16), (50_002, 8003), (50_003, 8001)] {
            packet.submit(&tcp_v4_packet(
                (PEER_IP, LOCAL_IP),
                peer_port,
                local_port,
                TcpControl::Syn,
                TcpSeqNumber(10_000 + i32::from(peer_port)),
                None,
                &[],
            ));
        }
        let mut synacks = Vec::new();
        while synacks.len() < 3 {
            while let Some(out) = packet.take_outbound() {
                synacks.push(parse_tcp_v4(out.bytes()));
            }
            if synacks.len() < 3 {
                yield_now().await;
            }
        }
        st_assert_eq!(runtime.stats.tcp_half_open.get(), 3);

        // Deliver completing ACKs for B, C, then A in one poll batch:
        // B claims the 1 global CompletedBacklog slot, C hits AcceptOverflow RST
        // at ListenTable (neither A's live waiter nor channel 2's revoked waiter
        // leaks into shared space), and A promotes into channel 1's accept.
        for local_port in [8002u16, 8003, 8001] {
            let &(_, src_port, dst_port, ctrl, seq, ack) = synacks
                .iter()
                .find(|&&(_, s, _, _, _, _)| s == local_port)
                .unwrap();
            st_assert_eq!(ctrl, TcpControl::Syn);
            packet.submit(&tcp_v4_packet(
                (PEER_IP, LOCAL_IP),
                dst_port,
                src_port,
                TcpControl::None,
                ack.unwrap(),
                Some(seq + 1),
                &[],
            ));
        }
        while runtime.stats.tcp_half_open.get() != 0 {
            yield_now().await;
        }

        st_assert_eq!(runtime.stats.tcp_accept_backlog.get(), 1);
        st_assert_eq!(runtime.stats.tcp_accept_overflow.get(), 1);
        st_assert_eq!(runtime.stats.tcp_sockets.get(), 2);

        let rst = packet
            .take_outbound()
            .ok_or_else(|| "expected AcceptOverflow RST for listener C".to_owned())?;
        let (_, rst_src, rst_dst, rst_ctrl, _, _) = parse_tcp_v4(rst.bytes());
        st_assert_eq!(
            (rst_src, rst_dst, rst_ctrl),
            (8003, 50_002, TcpControl::Rst)
        );
        drop(rst);
        st_assert!(packet.take_outbound().is_none());

        let acc_a = replies_1.recv().await.unwrap();
        st_assert_eq!((acc_a.id, acc_a.status), (201, moto_rt::E_OK));
        st_assert_eq!(
            api_net::get_socket_addr(&acc_a.payload),
            "10.54.0.2:50003".parse().unwrap()
        );
        st_assert!(
            runtime.inner.borrow().clients[&sender_1.remote_handle()]
                .accept_listeners
                .is_empty()
        );

        // With listener B still holding the sole global backlog slot, exercise
        // per-device grouped budgets & options on a middle device (`0 < 1 < 2`)
        // across bind, set_option, accept, partial/full removal, and re-add.
        let ip2 = |host| Ipv4Address::new(10, 54, 1, host);
        let (device_2, packet_2) = runtime
            .register_packet_device(Registration {
                name: "wg-acc2".into(),
                mtu: 1420,
                addresses: [ip2(1), ip2(2)]
                    .map(|ip| Cidr {
                        address: ip.into(),
                        prefix_len: 24,
                    })
                    .into(),
                routes: Vec::new(),
            })
            .await
            .unwrap();
        let tail = add_device(&runtime, "wg-tail", "10.54.2.1/24");
        st_assert!(device < device_2 && device_2 < tail);

        let mut bind_w =
            api_net::bind_tcp_listener_request(&"0.0.0.0:8004".parse().unwrap(), Some(2));
        bind_w.id = 13;
        tcp_listener::TcpListener::bind(&runtime, bind_w, &sender_1)
            .await
            .unwrap();
        let bound_w = replies_1.recv().await.unwrap();
        st_assert_eq!((bound_w.id, bound_w.status), (13, moto_rt::E_OK));
        let wildcard = bound_w.handle;
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 7);

        let mut set_ttl = Msg::new();
        (set_ttl.id, set_ttl.command, set_ttl.handle) =
            (14, NetCmd::TcpListenerSetOption as u16, wildcard);
        set_ttl.payload.args_64_mut()[0] = api_net::TCP_OPTION_TTL;
        set_ttl.payload.args_8_mut()[23] = 42;
        let server_1 = serve(&runtime, sender_1.clone(), set_ttl, req_1);
        let ttl_resp = replies_1.recv().await.unwrap();
        st_assert_eq!((ttl_resp.id, ttl_resp.status), (14, moto_rt::E_OK));

        let set_dev2_addrs = |addrs: &[Ipv4Address]| {
            let mut inner = runtime.inner.borrow_mut();
            let dev = &mut inner.devices[device_2];
            dev.config.cidrs = addrs
                .iter()
                .map(|&ip| IpNetwork::new(ip.into(), 24).unwrap())
                .collect();
            dev.iface.update_ip_addrs(|ip_addrs| {
                ip_addrs.clear();
                ip_addrs.extend(addrs.iter().map(|&ip| IpCidr::Ipv4(Ipv4Cidr::new(ip, 24))));
            });
            drop(inner);
            runtime.rebuild_ip_addresses();
        };
        let post_accept = async |id| {
            let mut req =
                api_net::accept_tcp_listener_request(wildcard, api_net::io_subchannel_mask(0));
            req.id = id;
            tcp_listener::TcpListener::accept(&runtime, req, &sender_1)
                .await
                .unwrap();
        };
        let mut accept_dev2 = async |id, dst: Ipv4Address, peer_port| -> Result<u64, String> {
            let addrs = (ip2(9), dst);
            let seq = TcpSeqNumber(20_000 + i32::from(peer_port));
            packet_2.submit(&tcp_v4_packet(
                addrs,
                peer_port,
                8004,
                TcpControl::Syn,
                seq,
                None,
                &[],
            ));
            let (sp, dp, s, a) = loop {
                if let Some(out) = packet_2.take_outbound() {
                    let (ttl, sp, dp, ctrl, s, a) = parse_tcp_v4(out.bytes());
                    if dp == peer_port && ctrl == TcpControl::Syn {
                        st_assert_eq!(ttl, 42);
                        break (sp, dp, s, a.unwrap());
                    }
                } else {
                    yield_now().await;
                }
            };
            packet_2.submit(&tcp_v4_packet(
                addrs,
                dp,
                sp,
                TcpControl::None,
                a,
                Some(s + 1),
                &[],
            ));
            let acc = replies_1.recv().await.unwrap();
            st_assert_eq!((acc.id, acc.status), (id, moto_rt::E_OK));
            st_assert_eq!(
                api_net::get_accepted_local_addr(&acc),
                Some(SocketAddr::new(dst.into(), 8004))
            );
            Ok(acc.handle)
        };

        // 2 -> 1 on middle device preserves waiting accept and updated TTL.
        post_accept(204).await;
        set_dev2_addrs(&[ip2(2)]);
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 6);
        let h_w1 = accept_dev2(204, ip2(2), 50_004).await?;
        let mut close_w1 = Msg::new();
        (close_w1.command, close_w1.handle) = (NetCmd::TcpStreamClose as u16, h_w1);
        MotoSocket::tcp_close(&runtime, &close_w1, &sender_1);

        // 1 -> 0 clears device_2; 0 -> 2 re-initializes budget on 1st add and keeps it on 2nd.
        post_accept(205).await;
        set_dev2_addrs(&[]);
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 5);
        set_dev2_addrs(&[ip2(3), ip2(4)]);
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 7);
        accept_dev2(205, ip2(4), 50_005).await?;

        let mut accept_b =
            api_net::accept_tcp_listener_request(listener_b, api_net::io_subchannel_mask(1));
        accept_b.id = 203;
        tcp_listener::TcpListener::accept(&runtime, accept_b, &sender_1)
            .await
            .unwrap();
        let acc_b = replies_1.recv().await.unwrap();
        st_assert_eq!((acc_b.id, acc_b.status), (203, moto_rt::E_OK));
        st_assert_eq!(
            api_net::get_socket_addr(&acc_b.payload),
            "10.54.0.2:50001".parse().unwrap()
        );
        st_assert_eq!(runtime.stats.tcp_accept_backlog.get(), 0);
        st_assert!(replies_1.recv().now_or_never().is_none());

        drop((packet, packet_2));
        drop((client_1, replies_1));
        server_1.await;
        drop(sender_1);
        runtime.remove_device(tail).await;
        runtime.remove_device(device_2).await;
        runtime.remove_device(device).await;
        st_assert_eq!(runtime.stats.tcp_accept_backlog.get(), 0);
        st_assert_eq!(runtime.stats.tcp_sockets.get(), 0);
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 0);
        st_assert!(runtime.inner.borrow().sockets.is_empty());
        Ok(())
    })
}

fn wildcard_listener_expansion_and_registration_rollback() -> Result<(), String> {
    use moto_sdk::async_runtime::LocalRuntime;
    use moto_sdk::sys_io::api_ip_device::{Cidr, Registration};

    let packet_reg = || Registration {
        name: "wg-exp".into(),
        mtu: 1420,
        addresses: vec![
            Cidr {
                address: "10.55.1.1".parse().unwrap(),
                prefix_len: 32,
            },
            Cidr {
                address: "10.55.2.1".parse().unwrap(),
                prefix_len: 32,
            },
        ],
        routes: Vec::new(),
    };

    LocalRuntime::new().block_on(async {
        let runtime = runtime()?;
        let boot = add_device(&runtime, "boot", "10.55.0.1/24");
        let old = add_device(&runtime, "old", "10.55.2.1/32");

        let (sender_1, client_1, mut replies_1, _req_1) = channel(&runtime).await;
        let (sender_2, client_2, mut replies_2, _req_2) = channel(&runtime).await;

        tcp_listener::TcpListener::bind(
            &runtime,
            api_net::bind_tcp_listener_request(&"0.0.0.0:1234".parse().unwrap(), Some(1)),
            &sender_1,
        )
        .await
        .unwrap();
        let wildcard_id = replies_1.recv().await.unwrap().handle;
        let mut accept_req =
            api_net::accept_tcp_listener_request(wildcard_id, api_net::io_subchannel_mask(0));
        accept_req.id = 77;
        tcp_listener::TcpListener::accept(&runtime, accept_req, &sender_1)
            .await
            .unwrap();

        tcp_listener::TcpListener::bind(
            &runtime,
            api_net::bind_tcp_listener_request(&"10.55.2.1:5678".parse().unwrap(), Some(1)),
            &sender_2,
        )
        .await
        .unwrap();
        let explicit_id = replies_2.recv().await.unwrap().handle;
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 3);

        // Withdraw `old` while preserving `explicit_id`, then mark client 2 shutting down.
        runtime.remove_device_inner(old, false).await;
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 1);
        runtime
            .inner
            .borrow_mut()
            .clients
            .get_mut(&sender_2.remote_handle())
            .unwrap()
            .shutting_down = true;

        // 1. Dynamic address addition expands active wildcard and ignores shutting-down explicit.
        {
            let mut inner = runtime.inner.borrow_mut();
            let dev = &mut inner.devices[boot];
            st_assert!(net_device::apply_dhcp_update(
                "boot",
                &mut dev.config,
                &mut dev.iface,
                &mut dev.dhcp_lease,
                net_device::DhcpUpdate::Configured {
                    address: "10.55.2.1/32".parse().unwrap(),
                    router: None,
                },
            ));
        }
        runtime.rebuild_ip_addresses();
        runtime.rebuild_ip_addresses();
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 2);
        st_assert!(
            !runtime.inner.borrow().tcp_listeners[&explicit_id]
                .borrow()
                .has_device(boot)
        );

        {
            let mut inner = runtime.inner.borrow_mut();
            let dev = &mut inner.devices[boot];
            st_assert!(net_device::apply_dhcp_update(
                "boot",
                &mut dev.config,
                &mut dev.iface,
                &mut dev.dhcp_lease,
                net_device::DhcpUpdate::Deconfigured,
            ));
        }
        runtime.rebuild_ip_addresses();
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 1);

        // 2. Packet-device registration fails on `explicit_id` after expanding `wildcard_id`
        // onto `10.55.1.1` and `10.55.2.1`, and rolls back every partial endpoint cleanly.
        let err = runtime
            .register_packet_device(packet_reg())
            .await
            .err()
            .ok_or_else(|| "expected shutting-down listener to abort registration".to_owned())?;
        st_assert_eq!(err.kind(), ErrorKind::NotConnected);
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 1);
        st_assert_eq!(runtime.stats.num_devices.get(), 1);
        st_assert_eq!(runtime.stats.packet_buffer_bytes.get(), 0);
        st_assert_eq!(runtime.inner.borrow().ip_addresses.len(), 1);

        // 3. Once client 2 finishes disconnecting, packet-device registration expands
        // the wildcard listener across both new addresses cleanly.
        runtime
            .inner
            .borrow_mut()
            .clients
            .get_mut(&sender_2.remote_handle())
            .unwrap()
            .shutting_down = false;
        runtime.on_connection_done(sender_2.remote_handle()).await;
        drop((client_2, replies_2, sender_2));

        let (pkt_idx, packet) = runtime.register_packet_device(packet_reg()).await.unwrap();
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 3);
        st_assert!(
            runtime.inner.borrow().tcp_listeners[&wildcard_id]
                .borrow()
                .has_device(pkt_idx)
        );

        drop(packet);
        runtime.remove_device(pkt_idx).await;
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 1);
        st_assert_eq!(runtime.stats.packet_buffer_bytes.get(), 0);
        runtime.on_connection_done(sender_1.remote_handle()).await;
        let cancelled = replies_1.recv().await.unwrap();
        st_assert_eq!(
            (cancelled.id, cancelled.status),
            (77, moto_rt::E_NOT_CONNECTED)
        );
        drop((client_1, replies_1, sender_1));
        runtime.remove_device(boot).await;
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 0);
        Ok(())
    })
}

fn wildcard_accept_reports_concrete_local_addr() -> Result<(), String> {
    use moto_sdk::async_runtime::{LocalRuntime, yield_now};

    LocalRuntime::new().block_on(async {
        let runtime = runtime()?;
        let dev_a = add_device_cidrs(
            &runtime,
            "lo_multi",
            &["127.0.0.1/8", "10.77.0.1/24", "::1/128", "fd77::1/64"],
        );
        let dev_b = add_device_cidrs(
            &runtime,
            "nic_multi",
            &["10.77.1.1/24", "2001:db8:77::1/64"],
        );

        let (sender, client, mut replies, _server_rx) = channel(&runtime).await;

        let mut bind_v4 =
            api_net::bind_tcp_listener_request(&"0.0.0.0:4321".parse().unwrap(), Some(2));
        bind_v4.id = 1;
        tcp_listener::TcpListener::bind(&runtime, bind_v4, &sender)
            .await
            .unwrap();
        let v4_resp = replies.recv().await.unwrap();
        st_assert_eq!((v4_resp.id, v4_resp.status), (1, moto_rt::E_OK));
        let v4_listener = v4_resp.handle;

        let mut bind_v6 =
            api_net::bind_tcp_listener_request(&"[::]:4321".parse().unwrap(), Some(2));
        bind_v6.id = 2;
        tcp_listener::TcpListener::bind(&runtime, bind_v6, &sender)
            .await
            .unwrap();
        let v6_resp = replies.recv().await.unwrap();
        st_assert_eq!((v6_resp.id, v6_resp.status), (2, moto_rt::E_OK));
        let v6_listener = v6_resp.handle;
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 6);

        let mut next_id = 10u64;

        // 1. Direct-matched waiting accepts across distinct IPv4 and IPv6 endpoints.
        for (listener_id, target_str) in [
            (v4_listener, "127.0.0.1:4321"),
            (v4_listener, "10.77.0.1:4321"),
            (v6_listener, "[::1]:4321"),
            (v6_listener, "[2001:db8:77::1]:4321"),
        ] {
            let target: SocketAddr = target_str.parse().unwrap();
            let accept_id = next_id;
            let connect_id = next_id + 1;
            next_id += 2;

            let mut accept_req =
                api_net::accept_tcp_listener_request(listener_id, api_net::io_subchannel_mask(1));
            accept_req.id = accept_id;
            tcp_listener::TcpListener::accept(&runtime, accept_req, &sender)
                .await
                .unwrap();

            let mut connect_req = api_net::tcp_stream_connect_request(&target, 0);
            connect_req.id = connect_id;
            MotoSocket::tcp_connect(&runtime, connect_req, &sender)
                .await
                .unwrap();

            let mut client_local = None;
            let mut accept_reply = None;
            for _ in 0..2 {
                let reply = replies.recv().await.unwrap();
                st_assert_eq!(reply.status, moto_rt::E_OK);
                if reply.id == connect_id {
                    client_local = Some(api_net::get_socket_addr(&reply.payload));
                } else {
                    st_assert_eq!(reply.id, accept_id);
                    accept_reply = Some(reply);
                }
            }
            let accept_reply = accept_reply.unwrap();
            st_assert_eq!(
                api_net::get_accepted_local_addr(&accept_reply),
                Some(target)
            );
            st_assert_eq!(
                api_net::get_socket_addr(&accept_reply.payload),
                client_local.unwrap()
            );
            st_assert_eq!(runtime.stats.tcp_accept_backlog.get(), 0);
        }

        // 2. CompletedBacklog-queued accepts across multiple distinct endpoints per listener.
        for (listener_id, targets) in [
            (v4_listener, ["10.77.1.1:4321", "10.77.0.1:4321"]),
            (v6_listener, ["[fd77::1]:4321", "[::1]:4321"]),
        ] {
            let mut expected = Vec::new();
            for (idx, target_str) in targets.into_iter().enumerate() {
                let target: SocketAddr = target_str.parse().unwrap();
                let connect_id = next_id;
                next_id += 1;

                let mut connect_req = api_net::tcp_stream_connect_request(&target, 0);
                connect_req.id = connect_id;
                MotoSocket::tcp_connect(&runtime, connect_req, &sender)
                    .await
                    .unwrap();
                let connect_reply = replies.recv().await.unwrap();
                st_assert_eq!(
                    (connect_reply.id, connect_reply.status),
                    (connect_id, moto_rt::E_OK)
                );
                let client_local = api_net::get_socket_addr(&connect_reply.payload);
                while runtime.stats.tcp_accept_backlog.get() < (idx + 1) as u64 {
                    yield_now().await;
                }
                expected.push((target, client_local));
            }
            st_assert_eq!(runtime.stats.tcp_accept_backlog.get(), 2);

            for (target, client_local) in expected {
                let accept_id = next_id;
                next_id += 1;
                let mut accept_req = api_net::accept_tcp_listener_request(
                    listener_id,
                    api_net::io_subchannel_mask(1),
                );
                accept_req.id = accept_id;
                tcp_listener::TcpListener::accept(&runtime, accept_req, &sender)
                    .await
                    .unwrap();
                let accept_reply = replies.recv().await.unwrap();
                st_assert_eq!(
                    (accept_reply.id, accept_reply.status),
                    (accept_id, moto_rt::E_OK)
                );
                st_assert_eq!(
                    api_net::get_accepted_local_addr(&accept_reply),
                    Some(target)
                );
                st_assert_eq!(
                    api_net::get_socket_addr(&accept_reply.payload),
                    client_local
                );
            }
            st_assert_eq!(runtime.stats.tcp_accept_backlog.get(), 0);
        }

        runtime.on_connection_done(sender.remote_handle()).await;
        drop((client, replies, sender));
        runtime.remove_device(dev_b).await;
        runtime.remove_device(dev_a).await;
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 0);
        Ok(())
    })
}

fn tcp_multi_page_staged_orphan_close_and_batch_reap() -> Result<(), String> {
    use moto_netstack::socket::tcp::{Socket as NetstackTcpSocket, State as TcpProtoState};
    use moto_sdk::async_runtime::{LocalRuntime, yield_now};
    use moto_sdk::ipc::io_channel::{IoPage, PAGE_SIZE};

    LocalRuntime::new().block_on(async {
        let runtime = runtime()?;
        let device = add_device(&runtime, "lo", "127.0.0.1/8");
        let (sender, client, mut replies, _requests) = channel(&runtime).await;

        let tx_mask = api_net::io_subchannel_mask(0);
        let free_pages = |client: &io_channel::Sender| -> usize {
            let mut held = Vec::new();
            while let Some(Ok(page)) = client.alloc_page(tx_mask).now_or_never() {
                held.push(page);
            }
            held.len()
        };
        let total_pages = free_pages(&client);
        st_assert_eq!(total_pages, 16);

        let mut bind_req =
            api_net::bind_tcp_listener_request(&"127.0.0.1:0".parse().unwrap(), Some(1));
        bind_req.id = 1;
        tcp_listener::TcpListener::bind(&runtime, bind_req, &sender)
            .await
            .unwrap();
        let bound = replies.recv().await.unwrap();
        st_assert_eq!(bound.status, moto_rt::E_OK);
        let (listener_id, listen_addr) = (bound.handle, api_net::get_socket_addr(&bound.payload));

        let mut next_id = 10u64;
        // Round 0 closes and reaps a 2-socket batch; round 1 reaps a 1-socket batch
        // reusing `OrphanQueue`'s scratch `Vec<u64>`.
        for (round, batch_len) in [(0u8, 2usize), (1u8, 1usize)] {
            let mut ids = Vec::with_capacity(batch_len);
            for _ in 0..batch_len {
                let accept_id = next_id;
                let connect_id = next_id + 1;
                next_id += 2;

                let mut accept_req = api_net::accept_tcp_listener_request(
                    listener_id,
                    api_net::io_subchannel_mask(1),
                );
                accept_req.id = accept_id;
                tcp_listener::TcpListener::accept(&runtime, accept_req, &sender)
                    .await
                    .unwrap();

                let mut connect_req = api_net::tcp_stream_connect_request(&listen_addr, 0);
                connect_req.id = connect_id;
                connect_req.payload.args_8_mut()[api_net::TCP_BUF_SIZE_POS_TX] =
                    api_net::tcp_buf_size_to_code(32 * 1024);
                MotoSocket::tcp_connect(&runtime, connect_req, &sender)
                    .await
                    .unwrap();

                let (mut client_id, mut server_id) = (None, None);
                for _ in 0..2 {
                    let reply = replies.recv().await.unwrap();
                    st_assert_eq!(reply.status, moto_rt::E_OK);
                    if reply.id == accept_id {
                        server_id = Some(reply.handle);
                    } else if reply.id == connect_id {
                        client_id = Some(reply.handle);
                    }
                }
                ids.push((client_id.unwrap(), server_id.unwrap()));
            }

            // Stage multi-page TX spills across all sockets synchronously (no `.await`
            // before `tcp_close`, so `tcp_write_task` cannot pre-drain `tx_queue`).
            let mut pairs = Vec::with_capacity(batch_len);
            for (slot, (client_id, server_id)) in ids.into_iter().enumerate() {
                let seed = (round as usize * 17) + (slot * 53) + 7;
                let mut expected = Vec::new();
                let mut alloc_patterned = |tag: usize, len: usize| -> u16 {
                    let page = client.alloc_page(tx_mask).now_or_never().unwrap().unwrap();
                    for (i, b) in page.bytes_mut()[..len].iter_mut().enumerate() {
                        *b = ((seed + tag * 31 + i) % 251) as u8;
                    }
                    expected.extend_from_slice(&page.bytes()[..len]);
                    IoPage::into_u16(page)
                };

                // Fill 29,696 B of the 32 KiB TX ring synchronously (leaving 3,072 B free).
                let mut head_pages = Vec::with_capacity(8);
                for p in 0..7 {
                    head_pages.push(alloc_patterned(p, PAGE_SIZE));
                }
                head_pages.push(alloc_patterned(7, 1024));
                MotoSocket::tcp_tx(
                    &runtime,
                    api_net::tcp_stream_tx_multi_msg(
                        client_id,
                        &head_pages,
                        (7 * PAGE_SIZE + 1024) as u32,
                        0,
                    ),
                    &sender,
                )
                .unwrap();

                // Spill 3 pages (9,692 B): 3,072 B of page 0 enter the ring, leaving a
                // 1,024 B unconsumed tail on page 0 + full page 1 + 1,500 B page 2 in tx_queue.
                let s0 = alloc_patterned(8, PAGE_SIZE);
                let s1 = alloc_patterned(9, PAGE_SIZE);
                let s2 = alloc_patterned(10, 1500);
                MotoSocket::tcp_tx(
                    &runtime,
                    api_net::tcp_stream_tx_multi_msg(
                        client_id,
                        &[s0, s1, s2],
                        (2 * PAGE_SIZE + 1500) as u32,
                        0,
                    ),
                    &sender,
                )
                .unwrap();

                pairs.push((client_id, server_id, expected));
            }

            st_assert_eq!(free_pages(&client), total_pages - 3 * batch_len);

            // Close every client socket synchronously: staged IoPages must append
            // directly into the netstack TX ring and return to the pool immediately.
            for &(client_id, _, ref expected) in &pairs {
                let mut close_msg = Msg::new();
                close_msg.command = NetCmd::TcpStreamClose as u16;
                close_msg.handle = client_id;
                MotoSocket::tcp_close(&runtime, &close_msg, &sender);
                let inner = runtime.inner.borrow();
                let sock = inner.devices[device]
                    .sockets
                    .get::<NetstackTcpSocket>(client_id.into());
                st_assert_eq!(sock.state(), TcpProtoState::FinWait1);
                st_assert_eq!(sock.send_capacity(), expected.len());
            }
            st_assert_eq!(free_pages(&client), total_pages);
            st_assert!(!runtime.orphans.is_empty());

            // Drain every byte + EOF on each server socket in exact order.
            for &(_, server_id, ref expected) in &pairs {
                let mut rx_ack = Msg::new();
                rx_ack.command = NetCmd::TcpStreamRxAck as u16;
                rx_ack.handle = server_id;
                MotoSocket::tcp_rx_ack_received(&runtime, &rx_ack, &sender);

                let mut got = Vec::with_capacity(expected.len());
                let mut saw_eof = false;
                while !saw_eof {
                    let msg = replies.recv().await.unwrap();
                    if msg.command == NetCmd::TcpStreamRx as u16 && msg.handle == server_id {
                        let page = client
                            .get_remote_page(msg.payload.shared_pages()[0])
                            .unwrap();
                        let sz = msg.payload.args_64()[1] as usize;
                        got.extend_from_slice(&page.bytes()[..sz]);
                    } else if msg.command == NetCmd::EvtTcpStreamStateChanged as u16
                        && msg.handle == server_id
                        && msg.payload.args_32()[0] == api_net::TcpState::WriteOnly as u32
                    {
                        saw_eof = true;
                    }
                }
                st_assert_eq!(got.len(), expected.len());
                st_assert_eq!(&got, expected);
            }

            // Close all server sockets back-to-back so the detached client orphans
            // reach TimeWait and reap together via OrphanQueue's reused scratch buffer.
            for &(_, server_id, ref expected) in &pairs {
                let mut srv_close = Msg::new();
                srv_close.command = NetCmd::TcpStreamClose as u16;
                srv_close.handle = server_id;
                srv_close.payload.args_64_mut()[0] = expected.len() as u64;
                MotoSocket::tcp_close(&runtime, &srv_close, &sender);
            }
            while !runtime.orphans.is_empty() {
                yield_now().await;
            }
            st_assert!(runtime.inner.borrow().sockets.is_empty());
        }

        runtime.on_connection_done(sender.remote_handle()).await;
        drop((client, replies, sender));
        runtime.remove_device(device).await;
        st_assert_eq!(runtime.stats.tcp_sockets.get(), 0);
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 0);
        st_assert!(runtime.inner.borrow().sockets.is_empty());
        Ok(())
    })
}

fn tcp_orphan_prioritizes_unfinished_writes_over_empty_closes() -> Result<(), String> {
    use moto_netstack::socket::tcp::{Socket as NetstackTcpSocket, State as TcpProtoState};
    use moto_sdk::async_runtime::{LocalRuntime, yield_now};
    use moto_sdk::ipc::io_channel::{IoPage, PAGE_SIZE};

    const WRITE_PAGES: usize = 5; // 20 KiB > 16 KiB passive floor RX ring

    struct Env {
        rt: NetRuntime,
        srv_s: channel_budget::ClientSender,
        srv_c: io_channel::Sender,
        srv_r: io_channel::Receiver,
        listener: (u64, SocketAddr),
        next_id: u64,
    }

    impl Env {
        async fn bind(&mut self, id: u64) -> Result<(), String> {
            let mut req =
                api_net::bind_tcp_listener_request(&"127.0.0.1:0".parse().unwrap(), Some(16));
            req.id = id;
            tcp_listener::TcpListener::bind(&self.rt, req, &self.srv_s)
                .await
                .unwrap();
            let m = loop {
                let m = self.srv_r.recv().await.unwrap();
                if m.id == id {
                    break m;
                }
            };
            st_assert_eq!(m.status, moto_rt::E_OK);
            self.listener = (m.handle, api_net::get_socket_addr(&m.payload));
            Ok(())
        }

        async fn open(
            &mut self,
            cli: Option<(&channel_budget::ClientSender, &mut io_channel::Receiver)>,
        ) -> Result<(u64, u64), String> {
            let (aid, cid) = (self.next_id, self.next_id + 1);
            self.next_id += 2;
            let mut acc = api_net::accept_tcp_listener_request(
                self.listener.0,
                api_net::io_subchannel_mask(1),
            );
            acc.id = aid;
            tcp_listener::TcpListener::accept(&self.rt, acc, &self.srv_s)
                .await
                .unwrap();
            let mut con = api_net::tcp_stream_connect_request(&self.listener.1, 0);
            con.id = cid;
            con.payload.args_8_mut()[api_net::TCP_BUF_SIZE_POS_TX] =
                api_net::tcp_buf_size_to_code(16 * 1024);
            let cli_s = cli.as_ref().map_or(&self.srv_s, |(s, _)| *s);
            MotoSocket::tcp_connect(&self.rt, con, cli_s).await.unwrap();
            let (mut c, mut s) = (None, None);
            if let Some((_, cli_r)) = cli {
                while c.is_none() {
                    let m = cli_r.recv().await.unwrap();
                    if m.id == cid {
                        st_assert_eq!(m.status, moto_rt::E_OK);
                        c = Some(m.handle);
                    }
                }
            }
            while c.is_none() || s.is_none() {
                let m = self.srv_r.recv().await.unwrap();
                if m.id == aid || m.id == cid {
                    st_assert_eq!(m.status, moto_rt::E_OK);
                    *(if m.id == aid { &mut s } else { &mut c }) = Some(m.handle);
                }
            }
            Ok((c.unwrap(), s.unwrap()))
        }

        fn write_20k(
            &self,
            sender: &channel_budget::ClientSender,
            client: &io_channel::Sender,
            handle: u64,
            tag: u8,
        ) -> Vec<u8> {
            let mut expected = Vec::with_capacity(WRITE_PAGES * PAGE_SIZE);
            let pages: Vec<u16> = (0..WRITE_PAGES)
                .map(|p| {
                    let page = client
                        .alloc_page(api_net::io_subchannel_mask(0))
                        .now_or_never()
                        .unwrap()
                        .unwrap();
                    page.bytes_mut().fill(tag.wrapping_add(p as u8));
                    expected.extend_from_slice(page.bytes());
                    IoPage::into_u16(page)
                })
                .collect();
            let total = (WRITE_PAGES * PAGE_SIZE) as u32;
            MotoSocket::tcp_tx(
                &self.rt,
                api_net::tcp_stream_tx_multi_msg(handle, &pages, total, 0),
                sender,
            )
            .unwrap();
            expected
        }

        fn close(&self, s: &channel_budget::ClientSender, handle: u64, rx: u64, abort: bool) {
            let mut msg = Msg::new();
            msg.command = NetCmd::TcpStreamClose as u16;
            msg.handle = handle;
            msg.payload.args_64_mut()[0] = rx;
            msg.flags = if abort { api_net::TCP_CLOSE_ABORT } else { 0 };
            MotoSocket::tcp_close(&self.rt, &msg, s);
        }

        async fn drain_eof(&mut self, sid: u64, expected: &[u8]) -> Result<(), String> {
            let mut ack = Msg::new();
            ack.command = NetCmd::TcpStreamRxAck as u16;
            ack.handle = sid;
            MotoSocket::tcp_rx_ack_received(&self.rt, &ack, &self.srv_s);
            let mut got = Vec::with_capacity(expected.len());
            loop {
                let m = self.srv_r.recv().await.unwrap();
                if m.handle != sid {
                    continue;
                }
                if m.command == NetCmd::TcpStreamRx as u16 {
                    let p = self
                        .srv_c
                        .get_remote_page(m.payload.shared_pages()[0])
                        .unwrap();
                    got.extend_from_slice(&p.bytes()[..m.payload.args_64()[1] as usize]);
                } else if m.command == NetCmd::EvtTcpStreamStateChanged as u16
                    && m.payload.args_32()[0] == api_net::TcpState::WriteOnly as u32
                {
                    st_assert_eq!(m.payload.args_32()[1], 0);
                    break;
                }
            }
            st_assert_eq!(got, expected);
            Ok(())
        }

        fn has_tx(&self, id: u64, dev: usize) -> bool {
            let inner = self.rt.inner.borrow();
            inner.sockets.contains_key(&id)
                && inner.devices[dev]
                    .sockets
                    .get::<NetstackTcpSocket>(id.into())
                    .send_queue()
                    > 0
        }

        async fn wait_fw2(&self, dev: usize, id: u64) {
            while self.rt.inner.borrow().devices[dev]
                .sockets
                .get::<NetstackTcpSocket>(id.into())
                .state()
                != TcpProtoState::FinWait2
            {
                yield_now().await;
            }
        }
    }

    LocalRuntime::new().block_on(async {
        let rt = runtime()?;
        let dev = add_device(&rt, "lo", "127.0.0.1/8");
        let (srv_s, srv_c, srv_r, _srv_q) = channel(&rt).await;
        let mut env = Env {
            rt,
            srv_s,
            srv_c,
            srv_r,
            listener: (0, "127.0.0.1:0".parse().unwrap()),
            next_id: 10,
        };
        env.bind(1).await?;

        // 1. One channel fills all 8 dead-client slots with FinWait2 zero-TX closes.
        let (c1s, c1c, mut c1r, _c1q) = channel(&env.rt).await;
        let mut empty = Vec::with_capacity(orphan::MAX_DEAD_CLIENT_ORPHANS);
        for _ in 0..orphan::MAX_DEAD_CLIENT_ORPHANS {
            let p = env.open(Some((&c1s, &mut c1r))).await?;
            env.close(&c1s, p.0, 0, false);
            empty.push(p);
        }
        env.rt.on_connection_done(c1s.remote_handle()).await;
        drop((c1s, c1c, c1r));
        for &(cid, _) in &empty {
            env.wait_fw2(dev, cid).await;
            st_assert!(!env.has_tx(cid, dev));
        }

        // 2. Mixed channel teardown: 1 excess empty aborts, 7 closed unacked writes
        //    displace empty[0..7] via evict_dead_client_excess, and 1 unclosed unacked
        //    write (with tx_queue spill) displaces empty[7] via reclaim_tcp_socket.
        let (c2s, c2c, mut c2r, _c2q) = channel(&env.rt).await;
        let (mix_e, mix_es) = env.open(Some((&c2s, &mut c2r))).await?;
        env.close(&c2s, mix_e, 0, false);
        let mut tx = Vec::with_capacity(orphan::MAX_DEAD_CLIENT_ORPHANS);
        for i in 0..orphan::MAX_DEAD_CLIENT_ORPHANS {
            let (cid, sid) = env.open(Some((&c2s, &mut c2r))).await?;
            let data = env.write_20k(&c2s, &c2c, cid, (i + 1) as u8 * 11);
            if i + 1 < orphan::MAX_DEAD_CLIENT_ORPHANS {
                env.close(&c2s, cid, 0, false);
            }
            tx.push((cid, sid, data));
        }
        env.rt.on_connection_done(c2s.remote_handle()).await;
        drop((c2s, c2c, c2r));
        st_assert!(!env.rt.inner.borrow().sockets.contains_key(&mix_e));
        for &(cid, _) in &empty {
            st_assert!(!env.rt.inner.borrow().sockets.contains_key(&cid));
        }
        for &(cid, _, _) in &tx {
            st_assert!(env.has_tx(cid, dev));
        }

        // 3. 9th unacked write aborts synchronously on both closed and direct-reclaim
        //    paths while all 8 surviving unfinished writes deliver full payloads + EOF.
        let (c3s, c3c, mut c3r, _c3q) = channel(&env.rt).await;
        let (n1, ns1) = env.open(Some((&c3s, &mut c3r))).await?;
        let _ = env.write_20k(&c3s, &c3c, n1, 90);
        env.close(&c3s, n1, 0, false);
        let (n2, ns2) = env.open(Some((&c3s, &mut c3r))).await?;
        let _ = env.write_20k(&c3s, &c3c, n2, 91);
        env.rt.on_connection_done(c3s.remote_handle()).await;
        drop((c3s, c3c, c3r));
        st_assert!(!env.rt.inner.borrow().sockets.contains_key(&n1));
        st_assert!(!env.rt.inner.borrow().sockets.contains_key(&n2));

        for (cid, sid, data) in tx {
            st_assert!(env.rt.inner.borrow().sockets.contains_key(&cid));
            env.drain_eof(sid, &data).await?;
            env.close(&env.srv_s, sid, data.len() as u64, false);
        }
        for sid in empty.into_iter().map(|(_, s)| s).chain([mix_es, ns1, ns2]) {
            env.close(&env.srv_s, sid, 0, true);
        }
        while !env.rt.orphans.is_empty() {
            yield_now().await;
        }
        st_assert!(env.rt.inner.borrow().sockets.is_empty());

        // 4. Reuse rt/srv with max_orphans = 2: empty close aborts when both slots
        //    hold unacked writes, evicts o2 once ACKed into FinWait2, and yields to
        //    pop_for_pressure ahead of older unacked o1.
        env.rt.remove_device(dev).await;
        env.rt.orphans = Rc::new(orphan::OrphanQueue::new(
            std::num::NonZeroUsize::new(2).unwrap(),
        ));
        let dev = add_device(&env.rt, "lo", "127.0.0.1/8");
        env.bind(2).await?;

        let (o1, s1) = env.open(None).await?;
        let p1 = env.write_20k(&env.srv_s, &env.srv_c, o1, 71);
        env.close(&env.srv_s, o1, 0, false);
        let (o2, s2) = env.open(None).await?;
        let p2 = env.write_20k(&env.srv_s, &env.srv_c, o2, 72);
        env.close(&env.srv_s, o2, 0, false);

        let (rej, s_rej) = env.open(None).await?;
        env.close(&env.srv_s, rej, 0, false);
        st_assert!(!env.rt.inner.borrow().sockets.contains_key(&rej));
        st_assert!(env.has_tx(o1, dev) && env.has_tx(o2, dev));

        env.drain_eof(s2, &p2).await?;
        env.wait_fw2(dev, o2).await;
        st_assert!(!env.has_tx(o2, dev));

        let (o3, s3) = env.open(None).await?;
        env.close(&env.srv_s, o3, 0, false);
        st_assert!(!env.rt.inner.borrow().sockets.contains_key(&o2));
        st_assert!(env.rt.inner.borrow().sockets.contains_key(&o1));
        env.wait_fw2(dev, o3).await;

        st_assert_eq!(
            env.rt.orphans.pop_for_pressure(|id, d| env.has_tx(id, d)),
            Some(o3)
        );
        let o3_sock = env.rt.inner.borrow().sockets.get(&o3).cloned().unwrap();
        MotoSocket::drop_tcp_socket(o3_sock);

        env.drain_eof(s1, &p1).await?;
        env.close(&env.srv_s, s1, p1.len() as u64, false);
        for sid in [s2, s_rej, s3] {
            env.close(&env.srv_s, sid, 0, true);
        }
        while !env.rt.orphans.is_empty() {
            yield_now().await;
        }
        env.rt.on_connection_done(env.srv_s.remote_handle()).await;
        let rt = env.rt;
        drop((env.srv_c, env.srv_r, env.srv_s));
        rt.remove_device(dev).await;
        st_assert_eq!(rt.stats.tcp_sockets.get(), 0);
        st_assert_eq!(rt.stats.tcp_listening_sockets.get(), 0);
        st_assert!(rt.inner.borrow().sockets.is_empty());
        Ok(())
    })
}

fn wildcard_listener_recovers_after_transient_add_failure() -> Result<(), String> {
    use ipnetwork::IpNetwork;
    use moto_netstack::iface::TcpListenConfig;
    use moto_netstack::wire::{IpCidr, Ipv6Address, Ipv6Cidr};
    use moto_sdk::async_runtime::{LocalRuntime, yield_now};
    use std::net::IpAddr;

    let dummy_listen_cfg = TcpListenConfig {
        rx_capacity: 16_384,
        tx_capacity: 16_384,
        hop_limit: 64,
        nagle: false,
        ack_delay: None,
        keep_alive: None,
        timeout: None,
    };

    LocalRuntime::new().block_on(async {
        let runtime = runtime()?;
        let nic = add_device_cidrs(&runtime, "nic_rec", &["10.88.0.1/24", "fe80::2/64"]);
        let (sender_1, client_1, mut replies_1, _req_1) = channel(&runtime).await;

        tcp_listener::TcpListener::bind(
            &runtime,
            api_net::bind_tcp_listener_request(&"0.0.0.0:8080".parse().unwrap(), Some(2)),
            &sender_1,
        )
        .await
        .unwrap();
        let v4_listener = replies_1.recv().await.unwrap().handle;

        tcp_listener::TcpListener::bind(
            &runtime,
            api_net::bind_tcp_listener_request(&"[::]:8080".parse().unwrap(), Some(2)),
            &sender_1,
        )
        .await
        .unwrap();
        let v6_listener = replies_1.recv().await.unwrap().handle;
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 2);
        st_assert!(!runtime.inner.borrow().unreconciled_listeners);

        let mut next_id = 100u64;
        let mut check_handshake = async |replies: &mut io_channel::Receiver,
                                         listener_id: u64,
                                         target: SocketAddr|
               -> Result<(), String> {
            let (accept_id, connect_id) = (next_id, next_id + 1);
            next_id += 2;
            let mut accept_req =
                api_net::accept_tcp_listener_request(listener_id, api_net::io_subchannel_mask(1));
            accept_req.id = accept_id;
            tcp_listener::TcpListener::accept(&runtime, accept_req, &sender_1)
                .await
                .unwrap();
            let mut connect_req = api_net::tcp_stream_connect_request(&target, 0);
            connect_req.id = connect_id;
            MotoSocket::tcp_connect(&runtime, connect_req, &sender_1)
                .await
                .unwrap();

            let mut handles = Vec::with_capacity(2);
            let mut accepted_local = None;
            for _ in 0..2 {
                let reply = replies.recv().await.unwrap();
                st_assert_eq!(reply.status, moto_rt::E_OK);
                handles.push(reply.handle);
                if reply.id == accept_id {
                    accepted_local = api_net::get_accepted_local_addr(&reply);
                }
            }
            st_assert_eq!(accepted_local, Some(target));
            for h in handles {
                let mut close = Msg::new();
                close.command = NetCmd::TcpStreamClose as u16;
                close.handle = h;
                MotoSocket::tcp_close(&runtime, &close, &sender_1);
            }
            while !runtime.orphans.is_empty() {
                yield_now().await;
            }
            Ok(())
        };

        // 1. Transient ListenTable failure during DHCPv4 addition records the live IP in
        //    `ip_addresses`, keeps the listener marked unreconciled, and recovers on an
        //    unchanged `rebuild_ip_addresses()` reconciliation.
        let v4_new: IpAddr = "10.88.1.10".parse().unwrap();
        let v4_new_ep = SocketAddr::new(v4_new, 8080);
        {
            let mut inner = runtime.inner.borrow_mut();
            let dev = &mut inner.devices[nic];
            dev.iface
                .tcp_listen(999_001, v4_new_ep, dummy_listen_cfg)
                .unwrap();
            st_assert!(net_device::apply_dhcp_update(
                "nic_rec",
                &mut dev.config,
                &mut dev.iface,
                &mut dev.dhcp_lease,
                net_device::DhcpUpdate::Configured {
                    address: "10.88.1.10/24".parse().unwrap(),
                    router: None,
                },
            ));
        }
        runtime.rebuild_ip_addresses();
        st_assert_eq!(
            runtime.inner.borrow().ip_addresses.get(&v4_new).copied(),
            Some(nic)
        );
        st_assert!(runtime.inner.borrow().unreconciled_listeners);
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 2);

        runtime.rebuild_ip_addresses();
        st_assert!(runtime.inner.borrow().unreconciled_listeners);

        runtime.inner.borrow_mut().devices[nic]
            .iface
            .tcp_unlisten_endpoint(v4_new_ep);
        runtime.rebuild_ip_addresses();
        st_assert!(!runtime.inner.borrow().unreconciled_listeners);
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 3);
        check_handshake(&mut replies_1, v4_listener, v4_new_ep).await?;

        // 2. Transient failure during IPv6 addition recovers on an unchanged IPv6 autoconf
        //    renewal (`addresses_changed == false && addresses_renewed == true`) in `device.poll`.
        let v6_raw = Ipv6Address::new(0x2001, 0xdb8, 0x88, 0, 0, 0, 0, 1);
        let v6_new = IpAddr::V6(v6_raw);
        let v6_new_ep = SocketAddr::new(v6_new, 8080);
        {
            let mut inner = runtime.inner.borrow_mut();
            let dev = &mut inner.devices[nic];
            dev.config.ipv6_autoconf = true;
            dev.config.cidrs.push(IpNetwork::new(v6_new, 64).unwrap());
            dev.iface
                .update_ip_addrs(|addrs| addrs.push(IpCidr::Ipv6(Ipv6Cidr::new(v6_raw, 64))));
            let _ = dev.iface.take_ipv6_autoconf_changes();
            dev.iface
                .tcp_listen(999_002, v6_new_ep, dummy_listen_cfg)
                .unwrap();
        }
        runtime.rebuild_ip_addresses();
        st_assert_eq!(
            runtime.inner.borrow().ip_addresses.get(&v6_new).copied(),
            Some(nic)
        );
        st_assert!(runtime.inner.borrow().unreconciled_listeners);
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 3);

        let notify = {
            let mut inner = runtime.inner.borrow_mut();
            let dev = &mut inner.devices[nic];
            dev.iface.tcp_unlisten_endpoint(v6_new_ep);
            dev.iface
                .routes_mut()
                .add_default_ipv6_route(Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
            dev.device_runtime_notify.clone()
        };
        notify.notify_one();
        while runtime.inner.borrow().unreconciled_listeners {
            yield_now().await;
        }
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 4);
        check_handshake(&mut replies_1, v6_listener, v6_new_ep).await?;

        // 3. Coexisting withdrawn explicit listener + wildcard listener conflict on a
        //    returning IP: closing the explicit listener reconciles the wildcard immediately.
        let old = add_device(&runtime, "old_rec", "10.88.2.1/32");
        let (sender_2, client_2, mut replies_2, _req_2) = channel(&runtime).await;
        let shared_ep: SocketAddr = "10.88.2.1:9090".parse().unwrap();
        tcp_listener::TcpListener::bind(
            &runtime,
            api_net::bind_tcp_listener_request(&shared_ep, Some(1)),
            &sender_2,
        )
        .await
        .unwrap();
        let _ = replies_2.recv().await.unwrap();
        runtime.remove_device_inner(old, false).await;

        tcp_listener::TcpListener::bind(
            &runtime,
            api_net::bind_tcp_listener_request(&"0.0.0.0:9090".parse().unwrap(), Some(2)),
            &sender_1,
        )
        .await
        .unwrap();
        let wildcard_9090 = replies_1.recv().await.unwrap().handle;

        {
            let mut inner = runtime.inner.borrow_mut();
            let dev = &mut inner.devices[nic];
            st_assert!(net_device::apply_dhcp_update(
                "nic_rec",
                &mut dev.config,
                &mut dev.iface,
                &mut dev.dhcp_lease,
                net_device::DhcpUpdate::Configured {
                    address: "10.88.2.1/24".parse().unwrap(),
                    router: None,
                },
            ));
        }
        runtime.rebuild_ip_addresses();
        st_assert!(runtime.inner.borrow().unreconciled_listeners);

        runtime.on_connection_done(sender_2.remote_handle()).await;
        drop((client_2, replies_2, sender_2));
        st_assert!(!runtime.inner.borrow().unreconciled_listeners);
        check_handshake(&mut replies_1, wildcard_9090, shared_ep).await?;

        runtime.on_connection_done(sender_1.remote_handle()).await;
        drop((client_1, replies_1, sender_1));
        runtime.remove_device(nic).await;
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 0);
        Ok(())
    })
}

fn tcp_accept_skips_empty_failed_connections() -> Result<(), String> {
    use moto_netstack::socket::tcp::{Socket as NetstackTcpSocket, State as TcpProtoState};
    use moto_netstack::wire::{Ipv4Address, TcpControl, TcpSeqNumber};
    use moto_sdk::async_runtime::{LocalRuntime, yield_now};
    use moto_sdk::sys_io::api_ip_device::{Cidr, Registration};

    const LOCAL_IP: Ipv4Address = Ipv4Address::new(10, 55, 0, 1);
    const PEER_IP: Ipv4Address = Ipv4Address::new(10, 55, 0, 2);
    const LISTEN_PORT: u16 = 8080;

    let tcp_pkt = |src_port, control, seq, ack, payload: &[u8]| {
        tcp_v4_packet(
            (PEER_IP, LOCAL_IP),
            src_port,
            LISTEN_PORT,
            control,
            seq,
            ack,
            payload,
        )
    };

    LocalRuntime::new().block_on(async {
        let mut runtime = runtime()?;
        runtime.completed = Rc::new(completed::CompletedBacklog::new(
            runtime.stats.clone(),
            2.try_into().unwrap(),
            2.try_into().unwrap(),
        ));
        let (device, packet) = runtime
            .register_packet_device(Registration {
                name: "wg-rst".into(),
                mtu: 1420,
                addresses: vec![Cidr {
                    address: "10.55.0.1".parse().unwrap(),
                    prefix_len: 24,
                }],
                routes: Vec::new(),
            })
            .await
            .unwrap();

        let (sender, client, mut replies, _requests) = channel(&runtime).await;
        let mut bind_req =
            api_net::bind_tcp_listener_request(&"10.55.0.1:8080".parse().unwrap(), Some(1));
        bind_req.id = 1;
        tcp_listener::TcpListener::bind(&runtime, bind_req, &sender)
            .await
            .unwrap();
        let bound = replies.recv().await.unwrap();
        st_assert_eq!((bound.id, bound.status), (1, moto_rt::E_OK));
        let listener_id = bound.handle;

        let syn_and_synack = async |peer_port: u16, isn: i32| -> (TcpSeqNumber, TcpSeqNumber) {
            packet.submit(&tcp_pkt(
                peer_port,
                TcpControl::Syn,
                TcpSeqNumber(isn),
                None,
                &[],
            ));
            loop {
                while let Some(out) = packet.take_outbound() {
                    let (_, src, dst, ctrl, seq, ack) = parse_tcp_v4(out.bytes());
                    if src == LISTEN_PORT && dst == peer_port && ctrl == TcpControl::Syn {
                        return (ack.unwrap(), seq + 1);
                    }
                }
                yield_now().await;
            }
        };
        let close_abort = |handle: u64| {
            let mut msg = Msg::new();
            msg.command = NetCmd::TcpStreamClose as u16;
            msg.handle = handle;
            msg.flags = api_net::TCP_CLOSE_ABORT;
            MotoSocket::tcp_close(&runtime, &msg, &sender);
        };

        // 1. Same-poll 3WHS + empty RST keeps a waiting accept pending until a live peer arrives.
        let mut acc1 =
            api_net::accept_tcp_listener_request(listener_id, api_net::io_subchannel_mask(0));
        acc1.id = 101;
        tcp_listener::TcpListener::accept(&runtime, acc1, &sender)
            .await
            .unwrap();

        let (p1, s1) = syn_and_synack(52_001, 10_000).await;
        packet.submit(&tcp_pkt(52_001, TcpControl::None, p1, Some(s1), &[]));
        packet.submit(&tcp_pkt(52_001, TcpControl::Rst, p1, None, &[]));
        while runtime.stats.tcp_half_open.get() != 0 {
            yield_now().await;
        }
        yield_now().await;
        st_assert!(replies.recv().now_or_never().is_none());
        st_assert_eq!(runtime.stats.tcp_sockets.get(), 0);
        st_assert_eq!(runtime.stats.tcp_accept_backlog.get(), 0);

        let (p2, s2) = syn_and_synack(52_002, 20_000).await;
        packet.submit(&tcp_pkt(52_002, TcpControl::None, p2, Some(s2), &[]));
        let accepted1 = replies.recv().await.unwrap();
        st_assert_eq!((accepted1.id, accepted1.status), (101, moto_rt::E_OK));
        st_assert_eq!(
            api_net::get_socket_addr(&accepted1.payload),
            "10.55.0.2:52002".parse().unwrap()
        );
        close_abort(accepted1.handle);

        // 2. A CompletedBacklog-queued connection reset before accept() is reaped on poll,
        //    releasing its backlog charge and floor ring immediately.
        let (p3, s3) = syn_and_synack(52_003, 30_000).await;
        packet.submit(&tcp_pkt(52_003, TcpControl::None, p3, Some(s3), &[]));
        while runtime.stats.tcp_accept_backlog.get() != 1 {
            yield_now().await;
        }
        st_assert_eq!(runtime.stats.tcp_sockets.get(), 1);
        packet.submit(&tcp_pkt(52_003, TcpControl::Rst, p3, None, &[]));
        while runtime.stats.tcp_accept_backlog.get() != 0 {
            yield_now().await;
        }
        st_assert_eq!(runtime.stats.tcp_sockets.get(), 0);
        st_assert!(runtime.inner.borrow().sockets.is_empty());

        // 3. Stage-2 accept() also skips an empty failed pending socket aborted before reaping
        //    and parks the accept request until a live connection arrives.
        let (p4, s4) = syn_and_synack(52_004, 40_000).await;
        packet.submit(&tcp_pkt(52_004, TcpControl::None, p4, Some(s4), &[]));
        while runtime.stats.tcp_accept_backlog.get() != 1 {
            yield_now().await;
        }
        let aborted_id = *runtime.inner.borrow().sockets.keys().next().unwrap();
        runtime.inner.borrow_mut().devices[device]
            .sockets
            .tcp_abort(aborted_id.into());

        let mut acc2 =
            api_net::accept_tcp_listener_request(listener_id, api_net::io_subchannel_mask(0));
        acc2.id = 102;
        tcp_listener::TcpListener::accept(&runtime, acc2, &sender)
            .await
            .unwrap();
        st_assert!(replies.recv().now_or_never().is_none());
        st_assert_eq!(runtime.stats.tcp_accept_backlog.get(), 0);
        st_assert_eq!(runtime.stats.tcp_sockets.get(), 0);

        let (p5, s5) = syn_and_synack(52_005, 50_000).await;
        packet.submit(&tcp_pkt(52_005, TcpControl::None, p5, Some(s5), &[]));
        let accepted2 = replies.recv().await.unwrap();
        st_assert_eq!((accepted2.id, accepted2.status), (102, moto_rt::E_OK));
        st_assert_eq!(
            api_net::get_socket_addr(&accepted2.payload),
            "10.55.0.2:52005".parse().unwrap()
        );
        close_abort(accepted2.handle);

        // 4. Both half-closed (CloseWait, empty FIN) and data+RST connections survive
        //    CompletedBacklog reaping and accept() with clean EOF and data+reset intact.
        let (p6, s6) = syn_and_synack(52_006, 60_000).await;
        packet.submit(&tcp_pkt(52_006, TcpControl::Fin, p6, Some(s6), &[]));
        while runtime.stats.tcp_accept_backlog.get() != 1 {
            yield_now().await;
        }
        let (p7, s7) = syn_and_synack(52_007, 70_000).await;
        packet.submit(&tcp_pkt(52_007, TcpControl::None, p7, Some(s7), b"kept"));
        packet.submit(&tcp_pkt(52_007, TcpControl::Rst, p7 + 4, None, &[]));
        while runtime.stats.tcp_accept_backlog.get() != 2 || runtime.stats.tcp_half_open.get() != 0
        {
            yield_now().await;
        }
        let runs = runtime.stats.poll_runs.get();
        runtime.inner.borrow().devices[device]
            .device_runtime_notify
            .notify_one();
        while runtime.stats.poll_runs.get() == runs {
            yield_now().await;
        }
        st_assert_eq!(runtime.stats.tcp_accept_backlog.get(), 2);
        st_assert_eq!(runtime.stats.tcp_sockets.get(), 2);

        let mut acc3 =
            api_net::accept_tcp_listener_request(listener_id, api_net::io_subchannel_mask(0));
        acc3.id = 103;
        tcp_listener::TcpListener::accept(&runtime, acc3, &sender)
            .await
            .unwrap();
        let half_closed = replies.recv().await.unwrap();
        st_assert_eq!((half_closed.id, half_closed.status), (103, moto_rt::E_OK));
        st_assert_eq!(
            api_net::get_socket_addr(&half_closed.payload),
            "10.55.0.2:52006".parse().unwrap()
        );
        {
            let inner = runtime.inner.borrow();
            let sock = inner.devices[device]
                .sockets
                .get::<NetstackTcpSocket>(half_closed.handle.into());
            st_assert_eq!(sock.state(), TcpProtoState::CloseWait);
            st_assert!(sock.may_send());
        }
        let mut rx_ack3 = Msg::new();
        rx_ack3.command = NetCmd::TcpStreamRxAck as u16;
        rx_ack3.handle = half_closed.handle;
        MotoSocket::tcp_rx_ack_received(&runtime, &rx_ack3, &sender);
        let eof = replies.recv().await.unwrap();
        st_assert_eq!(eof.command, NetCmd::EvtTcpStreamStateChanged as u16);
        st_assert_eq!(eof.handle, half_closed.handle);
        st_assert_eq!(
            eof.payload.args_32()[0],
            api_net::TcpState::WriteOnly as u32
        );
        st_assert_eq!(eof.payload.args_32()[1], 0);
        close_abort(half_closed.handle);

        let mut acc4 =
            api_net::accept_tcp_listener_request(listener_id, api_net::io_subchannel_mask(1));
        acc4.id = 104;
        tcp_listener::TcpListener::accept(&runtime, acc4, &sender)
            .await
            .unwrap();
        let data_rst = replies.recv().await.unwrap();
        st_assert_eq!((data_rst.id, data_rst.status), (104, moto_rt::E_OK));
        st_assert_eq!(
            api_net::get_socket_addr(&data_rst.payload),
            "10.55.0.2:52007".parse().unwrap()
        );
        {
            let inner = runtime.inner.borrow();
            let sock = inner.devices[device]
                .sockets
                .get::<NetstackTcpSocket>(data_rst.handle.into());
            st_assert_eq!(sock.state(), TcpProtoState::Closed);
            st_assert!(sock.closed_with_error());
            st_assert_eq!(sock.recv_queue(), 4);
        }
        let mut rx_ack4 = Msg::new();
        rx_ack4.command = NetCmd::TcpStreamRxAck as u16;
        rx_ack4.handle = data_rst.handle;
        MotoSocket::tcp_rx_ack_received(&runtime, &rx_ack4, &sender);

        let mut saw_rx = false;
        let mut saw_wo = false;
        let mut saw_ro = false;
        for _ in 0..3 {
            let msg = replies.recv().await.unwrap();
            st_assert_eq!(msg.handle, data_rst.handle);
            if msg.command == NetCmd::TcpStreamRx as u16 {
                st_assert!(!saw_rx);
                saw_rx = true;
                let sz = msg.payload.args_64()[1] as usize;
                let page = client
                    .get_remote_page(msg.payload.shared_pages()[0])
                    .unwrap();
                st_assert_eq!(&page.bytes()[..sz], b"kept");
            } else {
                st_assert_eq!(msg.command, NetCmd::EvtTcpStreamStateChanged as u16);
                if msg.payload.args_32()[0] == api_net::TcpState::WriteOnly as u32 {
                    st_assert!(saw_rx);
                    saw_wo = true;
                } else {
                    st_assert_eq!(msg.payload.args_32()[0], api_net::TcpState::ReadOnly as u32);
                    saw_ro = true;
                }
                st_assert_eq!(
                    msg.payload.args_32()[1],
                    api_net::TCP_STATE_CHANGE_CAUSE_RESET
                );
            }
        }
        st_assert!(saw_rx && saw_wo && saw_ro);
        close_abort(data_rst.handle);

        runtime.on_connection_done(sender.remote_handle()).await;
        drop((client, replies, sender));
        runtime.remove_device(device).await;
        st_assert_eq!(runtime.stats.tcp_accept_backlog.get(), 0);
        st_assert_eq!(runtime.stats.tcp_sockets.get(), 0);
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 0);
        st_assert!(runtime.inner.borrow().sockets.is_empty());
        Ok(())
    })
}

fn tcp_late_error_watched_after_dual_half_close() -> Result<(), String> {
    use moto_netstack::socket::tcp::{Socket as NetstackTcpSocket, State as TcpProtoState};
    use moto_netstack::wire::{Ipv4Address, TcpControl, TcpSeqNumber};
    use moto_sdk::async_runtime::{LocalRuntime, yield_now};
    use moto_sdk::sys_io::api_ip_device::{Cidr, Registration};

    const LOCAL_IP: Ipv4Address = Ipv4Address::new(10, 56, 0, 1);
    const PEER_IP: Ipv4Address = Ipv4Address::new(10, 56, 0, 2);
    const LISTEN_PORT: u16 = 8080;

    let tcp_pkt = |port, ctrl, seq, ack| {
        tcp_v4_packet((PEER_IP, LOCAL_IP), port, LISTEN_PORT, ctrl, seq, ack, &[])
    };
    let expect_state = |msg: &Msg, handle: u64, state: api_net::TcpState, cause: u32| {
        st_assert_eq!(msg.command, NetCmd::EvtTcpStreamStateChanged as u16);
        st_assert_eq!(msg.handle, handle);
        st_assert_eq!(msg.payload.args_32()[0], state as u32);
        st_assert_eq!(msg.payload.args_32()[1], cause);
        Ok::<(), String>(())
    };

    LocalRuntime::new().block_on(async {
        let runtime = runtime()?;
        let (device, packet) = runtime
            .register_packet_device(Registration {
                name: "wg-half".into(),
                mtu: 1420,
                addresses: vec![Cidr {
                    address: "10.56.0.1".parse().unwrap(),
                    prefix_len: 24,
                }],
                routes: Vec::new(),
            })
            .await
            .unwrap();
        let (sender, _client, mut replies, _requests) = channel(&runtime).await;

        let mut bind_req =
            api_net::bind_tcp_listener_request(&"10.56.0.1:8080".parse().unwrap(), Some(1));
        bind_req.id = 1;
        tcp_listener::TcpListener::bind(&runtime, bind_req, &sender)
            .await
            .unwrap();
        let bound = replies.recv().await.unwrap();
        st_assert_eq!(bound.status, moto_rt::E_OK);
        let listener_id = bound.handle;
        let base_tasks = runtime.inner.borrow().devices[device].pending_tasks;

        let next_id = Cell::new(10u64);
        let open = async |replies: &mut io_channel::Receiver,
                          port: u16,
                          isn: i32,
                          ack_rx: bool|
               -> Result<(u64, TcpSeqNumber, TcpSeqNumber), String> {
            let mut acc =
                api_net::accept_tcp_listener_request(listener_id, api_net::io_subchannel_mask(0));
            let id = next_id.get();
            next_id.set(id + 1);
            acc.id = id;
            tcp_listener::TcpListener::accept(&runtime, acc, &sender)
                .await
                .unwrap();
            packet.submit(&tcp_pkt(port, TcpControl::Syn, TcpSeqNumber(isn), None));
            let (p_seq, s_seq) = loop {
                if let Some(out) = packet.take_outbound() {
                    let (_, src, dst, ctrl, seq, ack) = parse_tcp_v4(out.bytes());
                    if src == LISTEN_PORT && dst == port && ctrl == TcpControl::Syn {
                        break (ack.unwrap(), seq + 1);
                    }
                } else {
                    yield_now().await;
                }
            };
            packet.submit(&tcp_pkt(port, TcpControl::None, p_seq, Some(s_seq)));
            let accepted = replies.recv().await.unwrap();
            st_assert_eq!(accepted.status, moto_rt::E_OK);
            if ack_rx {
                let mut rx_ack = Msg::new();
                rx_ack.command = NetCmd::TcpStreamRxAck as u16;
                rx_ack.handle = accepted.handle;
                MotoSocket::tcp_rx_ack_received(&runtime, &rx_ack, &sender);
            }
            yield_now().await;
            yield_now().await;
            Ok((accepted.handle, p_seq, s_seq))
        };
        let shut = |handle: u64, opt: u64| {
            let mut msg = Msg::new();
            msg.command = NetCmd::TcpStreamSetOption as u16;
            msg.handle = handle;
            msg.payload.args_64_mut()[0] = opt;
            MotoSocket::tcp_setsockopt(&runtime, &mut msg, &sender).unwrap();
        };
        let close = |handle: u64, flags: u32| {
            let mut msg = Msg::new();
            msg.command = NetCmd::TcpStreamClose as u16;
            msg.handle = handle;
            msg.flags = flags;
            MotoSocket::tcp_close(&runtime, &msg, &sender);
        };
        let proto_state = |handle: u64| {
            let inner = runtime.inner.borrow();
            let s = inner.devices[device]
                .sockets
                .get::<NetstackTcpSocket>(handle.into());
            (s.state(), s.closed_with_error())
        };
        let wait_tasks = async |want: usize| {
            while runtime.inner.borrow().devices[device].pending_tasks != want {
                yield_now().await;
            }
        };
        let wait_fin = async |port: u16| {
            loop {
                if let Some(out) = packet.take_outbound() {
                    let (_, src, dst, ctrl, _, _) = parse_tcp_v4(out.bytes());
                    if src == LISTEN_PORT && dst == port && ctrl == TcpControl::Fin {
                        return;
                    }
                } else {
                    yield_now().await;
                }
            }
        };
        let enter_last_ack = async |replies: &mut io_channel::Receiver,
                                    port: u16,
                                    isn: i32|
               -> Result<(u64, TcpSeqNumber, TcpSeqNumber), String> {
            let (h, p, s) = open(replies, port, isn, true).await?;
            packet.submit(&tcp_pkt(port, TcpControl::Fin, p, Some(s)));
            expect_state(
                &replies.recv().await.unwrap(),
                h,
                api_net::TcpState::WriteOnly,
                0,
            )?;
            shut(h, api_net::TCP_OPTION_SHUT_WR);
            expect_state(
                &replies.recv().await.unwrap(),
                h,
                api_net::TcpState::ReadOnly,
                0,
            )?;
            wait_fin(port).await;
            wait_tasks(base_tasks + 1).await;
            st_assert_eq!(proto_state(h), (TcpProtoState::LastAck, false));
            Ok((h, p, s))
        };
        let enter_closing = async |replies: &mut io_channel::Receiver,
                                   port: u16,
                                   isn: i32|
               -> Result<(u64, TcpSeqNumber, TcpSeqNumber), String> {
            let (h, p, s) = open(replies, port, isn, true).await?;
            shut(h, api_net::TCP_OPTION_SHUT_WR);
            expect_state(
                &replies.recv().await.unwrap(),
                h,
                api_net::TcpState::ReadOnly,
                0,
            )?;
            wait_fin(port).await;
            packet.submit(&tcp_pkt(port, TcpControl::Fin, p, Some(s)));
            expect_state(
                &replies.recv().await.unwrap(),
                h,
                api_net::TcpState::WriteOnly,
                0,
            )?;
            wait_tasks(base_tasks + 1).await;
            st_assert_eq!(proto_state(h), (TcpProtoState::Closing, false));
            Ok((h, p, s))
        };

        // 1. SHUT_RD wakes tcp_read_loop immediately both before and after TcpStreamRxAck.
        for (port, isn, ack_rx) in [(53_001, 1_000, false), (53_002, 2_000, true)] {
            let (h, _, _) = open(&mut replies, port, isn, ack_rx).await?;
            shut(h, api_net::TCP_OPTION_SHUT_RD);
            expect_state(
                &replies.recv().await.unwrap(),
                h,
                api_net::TcpState::WriteOnly,
                0,
            )?;
            close(h, api_net::TCP_CLOSE_ABORT);
            wait_tasks(base_tasks).await;
        }

        // 2. LastAck timeout expiry surfaces Closed(RESET) and exits watcher.
        let (h3, _, _) = enter_last_ack(&mut replies, 53_003, 3_000).await?;
        {
            let mut inner = runtime.inner.borrow_mut();
            let dev = &mut inner.devices[device];
            dev.sockets
                .get_mut::<NetstackTcpSocket>(h3.into())
                .set_timeout(Some(moto_netstack::time::Duration::ZERO));
            dev.device_runtime_notify.notify_one();
        }
        expect_state(
            &replies.recv().await.unwrap(),
            h3,
            api_net::TcpState::Closed,
            api_net::TCP_STATE_CHANGE_CAUSE_RESET,
        )?;
        wait_tasks(base_tasks).await;
        close(h3, 0);

        // 3. Orderly final ACK in Closing -> TimeWait exits watcher with zero extra IPC.
        let (h4, p4, s4) = enter_closing(&mut replies, 53_004, 4_000).await?;
        packet.submit(&tcp_pkt(53_004, TcpControl::None, p4 + 1, Some(s4 + 1)));
        wait_tasks(base_tasks).await;
        st_assert_eq!(proto_state(h4), (TcpProtoState::TimeWait, false));
        st_assert!(replies.recv().now_or_never().is_none());
        close(h4, 0);

        // 4. Local close() detaching an orphan cancels watcher immediately for both
        //    tcp_write_task (LastAck, tx_queue_notify) and tcp_read_task (FinWait1, cancel_rx).
        let (h5, _, _) = enter_last_ack(&mut replies, 53_005, 5_000).await?;
        close(h5, 0);
        wait_tasks(base_tasks).await;
        st_assert!(runtime.inner.borrow().sockets.contains_key(&h5));

        let (h6, _, _) = open(&mut replies, 53_006, 6_000, true).await?;
        shut(h6, api_net::TCP_OPTION_SHUT_WR);
        expect_state(
            &replies.recv().await.unwrap(),
            h6,
            api_net::TcpState::ReadOnly,
            0,
        )?;
        wait_fin(53_006).await;
        wait_tasks(base_tasks + 1).await;
        shut(h6, api_net::TCP_OPTION_SHUT_RD);
        expect_state(
            &replies.recv().await.unwrap(),
            h6,
            api_net::TcpState::WriteOnly,
            0,
        )?;
        yield_now().await;
        st_assert_eq!(proto_state(h6), (TcpProtoState::FinWait1, false));
        st_assert_eq!(
            runtime.inner.borrow().devices[device].pending_tasks,
            base_tasks + 1
        );
        close(h6, 0);
        wait_tasks(base_tasks).await;
        st_assert!(runtime.inner.borrow().sockets.contains_key(&h6));

        // 5. Closing + local IP withdrawal aborts without RST and reports Closed(RESET).
        let (h7, _, _) = enter_closing(&mut replies, 53_007, 7_000).await?;
        while packet.take_outbound().is_some() {}
        {
            let mut inner = runtime.inner.borrow_mut();
            let dev = &mut inner.devices[device];
            dev.sockets
                .get_mut::<NetstackTcpSocket>(h7.into())
                .set_timeout(Some(moto_netstack::time::Duration::ZERO));
            dev.iface.update_ip_addrs(|addrs| addrs.clear());
            dev.device_runtime_notify.notify_one();
        }
        runtime.rebuild_ip_addresses();
        expect_state(
            &replies.recv().await.unwrap(),
            h7,
            api_net::TcpState::Closed,
            api_net::TCP_STATE_CHANGE_CAUSE_RESET,
        )?;
        wait_tasks(base_tasks).await;
        st_assert!(packet.take_outbound().is_none());
        close(h7, 0);

        runtime.on_connection_done(sender.remote_handle()).await;
        drop((_client, replies, sender));
        runtime.remove_device(device).await;
        st_assert_eq!(runtime.stats.tcp_sockets.get(), 0);
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 0);
        st_assert!(runtime.inner.borrow().sockets.is_empty());
        Ok(())
    })
}

fn tcp_connect_deadline_precision() -> Result<(), String> {
    use moto_netstack::socket::tcp::{Socket as TcpSock, State as TcpProtoState};
    use moto_netstack::time::Duration as NsDur;
    use moto_netstack::wire::{Ipv4Address, TcpControl, TcpSeqNumber};
    use moto_rt::time::Instant;
    use moto_sdk::async_runtime::{LocalRuntime, yield_now};
    use moto_sdk::sys_io::api_ip_device::{Cidr, Registration};
    use std::time::Duration;

    const LOCAL: Ipv4Address = Ipv4Address::new(10, 57, 0, 1);
    const PEER: Ipv4Address = Ipv4Address::new(10, 57, 0, 2);

    LocalRuntime::new().block_on(async {
        let runtime = runtime()?;
        let (dev, pkt) = runtime
            .register_packet_device(Registration {
                name: "wg-deadline".into(),
                mtu: 1420,
                addresses: vec![Cidr {
                    address: "10.57.0.1".parse().unwrap(),
                    prefix_len: 24,
                }],
                routes: Vec::new(),
            })
            .await
            .unwrap();
        let (sender, _client, mut replies, _requests) = channel(&runtime).await;
        let target: SocketAddr = "10.57.0.2:8080".parse().unwrap();

        // 1. Expired deadline fails upfront before allocating a socket or emitting SYN.
        let expired = api_net::tcp_stream_connect_timeout_request(&target, 0, Instant::from_u64(1));
        let err = MotoSocket::tcp_connect(&runtime, expired, &sender)
            .await
            .unwrap_err();
        st_assert_eq!(err.kind(), ErrorKind::TimedOut);
        st_assert!(runtime.inner.borrow().sockets.is_empty() && pkt.take_outbound().is_none());

        // 2. No deadline and infinite_future cap at DEFAULT_CONNECT_TIMEOUT (123 s).
        for req in [
            api_net::tcp_stream_connect_request(&target, 0),
            api_net::tcp_stream_connect_timeout_request(&target, 0, Instant::infinite_future()),
        ] {
            MotoSocket::tcp_connect(&runtime, req, &sender)
                .await
                .unwrap();
            let (sock, timeout) = {
                let inner = runtime.inner.borrow();
                let (&id, s) = inner.sockets.iter().next().ok_or("missing socket")?;
                (
                    s.clone(),
                    inner.devices[dev]
                        .sockets
                        .get::<TcpSock>(id.into())
                        .timeout(),
                )
            };
            st_assert_eq!(timeout, Some(NsDur::from_secs(123)));
            MotoSocket::drop_tcp_socket(sock);
            yield_now().await;
            while pkt.take_outbound().is_some() {}
        }

        // 3. Short 20 ms deadline is preserved; a pre-deadline peer RST still reports
        //    E_NOT_CONNECTED when on_connect_failed runs after deadline.
        let deadline = Instant::now() + Duration::from_millis(20);
        let mut short = api_net::tcp_stream_connect_timeout_request(&target, 0, deadline);
        short.id = 1;
        MotoSocket::tcp_connect(&runtime, short, &sender)
            .await
            .unwrap();
        let (handle, short_timeout) = {
            let inner = runtime.inner.borrow();
            let (&id, _) = inner.sockets.iter().next().ok_or("missing socket")?;
            (
                id,
                inner.devices[dev]
                    .sockets
                    .get::<TcpSock>(id.into())
                    .timeout(),
            )
        };
        let short_timeout = short_timeout.ok_or("missing short connect timeout")?;
        st_assert!(
            short_timeout >= NsDur::from_millis(5) && short_timeout <= NsDur::from_millis(21)
        );
        let (src_port, syn_seq) = loop {
            match pkt.take_outbound().map(|out| parse_tcp_v4(out.bytes())) {
                Some((_, src, 8080, TcpControl::Syn, seq, _)) => break (src, seq),
                _ => yield_now().await,
            }
        };
        pkt.submit(&tcp_v4_packet(
            (PEER, LOCAL),
            8080,
            src_port,
            TcpControl::Rst,
            TcpSeqNumber(0),
            Some(syn_seq + 1),
            &[],
        ));
        {
            let mut inner = runtime.inner.borrow_mut();
            inner.devices[dev].poll(&runtime.stats);
            let s = inner.devices[dev].sockets.get::<TcpSock>(handle.into());
            st_assert!(
                s.state() == TcpProtoState::Closed
                    && s.closed_with_error()
                    && !s.connect_timed_out()
            );
        }
        while Instant::now() <= deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        let reply = replies.recv().await.unwrap();
        st_assert_eq!(
            (reply.id, reply.handle, reply.status),
            (1, handle, moto_rt::E_NOT_CONNECTED)
        );

        runtime.on_connection_done(sender.remote_handle()).await;
        drop((_client, replies, sender));
        runtime.remove_device(dev).await;
        st_assert!(
            runtime.stats.tcp_sockets.get() == 0 && runtime.inner.borrow().sockets.is_empty()
        );
        Ok(())
    })
}
