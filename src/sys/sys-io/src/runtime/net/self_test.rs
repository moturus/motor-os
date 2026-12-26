//! Isolated native network runtimes for device-lifetime regressions.
use super::*;
use crate::self_test::{SelfTest, st_assert, st_assert_eq};
use futures::FutureExt;
use moto_sdk::ipc::io_channel::{self, Msg};

pub(super) const TESTS: &[SelfTest] = &[
    (
        "net::listener_expansion_can_roll_back",
        listener_expansion_can_roll_back,
    ),
    (
        "net::removal_waits_for_unpolled_tasks",
        removal_waits_for_unpolled_tasks,
    ),
    (
        "net::removal_with_pending_replies",
        removal_with_pending_replies,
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
        "net::tcp_deferred_rx_shutdown_rst_waits_for_tx_capacity",
        tcp_deferred_rx_shutdown_rst_waits_for_tx_capacity,
    ),
    (
        "net::tcp_shutdown_write_zero_window_drains_and_sends_fin",
        tcp_shutdown_write_zero_window_drains_and_sends_fin,
    ),
    (
        "net::tcp_detached_linger_bounds_and_eviction",
        tcp_detached_linger_bounds_and_eviction,
    ),
];

pub(super) fn runtime() -> std::result::Result<NetRuntime, String> {
    let fs = crate::runtime::fs::self_test::runtime().map_err(|error| error.to_string())?;
    let stats = Rc::new(stats::NetStats::default());
    let config: config::NetConfig =
        toml::from_str("auto_icmp_echo_reply = false\nloopback = true\n[devices]\n").unwrap();
    Ok(NetRuntime {
        interface_policy: (&config).into(),
        inner: Rc::new(RefCell::new(NetRuntimeInner {
            next_socket_id: 1,
            sockets: HashMap::new(),
            tcp_listeners: HashMap::new(),
            devices: Default::default(),
            ip_addresses: HashMap::new(),
            vsock: vsock::VsockRuntime::new(None),
            clients: HashMap::new(),
        })),
        half_open: Rc::new(HalfOpenBudget::new(
            16.try_into().unwrap(),
            8.try_into().unwrap(),
        )),
        backlog: Rc::new(backlog::BacklogBudget::new(
            stats.clone(),
            32.try_into().unwrap(),
            16.try_into().unwrap(),
        )),
        completed: Rc::new(completed::CompletedBacklog::new(
            stats.clone(),
            16.try_into().unwrap(),
            8.try_into().unwrap(),
        )),
        linger: Rc::new(linger::LingerBudget::new(
            linger::DEFAULT_MAX_FIN_WAIT,
            linger::DEFAULT_MAX_TIME_WAIT,
        )),
        stats,
        free_caches: fs.free_caches.clone(),
        orphan_lingers: Rc::new(Cell::new(0)),
        fs: fs.root_fs(),
        dhcp_write_lock: Rc::new(moto_sdk::async_runtime::LocalMutex::new(())),
        channel_budget: Default::default(),
    })
}

pub(super) fn add_device(runtime: &NetRuntime, name: &str, address: &str) -> usize {
    let config: config::NetConfig =
        toml::from_str("auto_icmp_echo_reply = false\nloopback = true\n[devices]\n").unwrap();
    let mut cfg = config::DeviceCfg::new("02:00:00:00:00:01");
    cfg.cidrs.push(address.parse().unwrap());
    let device = device::NetDev::new(
        name,
        &cfg,
        &config,
        device::NetstackDevice::Loopback(moto_netstack::phy::Loopback::new(
            moto_netstack::phy::Medium::Ip,
        )),
    );
    let index = runtime.inner.borrow_mut().devices.push(device);
    runtime
        .stats
        .num_devices
        .set(runtime.stats.num_devices.get() + 1);
    runtime.rebuild_ip_addresses();
    runtime.spawn_device_runtime(index);
    index
}

fn removal_waits_for_unpolled_tasks() -> std::result::Result<(), String> {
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

fn removal_with_pending_replies() -> std::result::Result<(), String> {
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

fn listener_expansion_can_roll_back() -> std::result::Result<(), String> {
    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let runtime = runtime()?;
        let boot = add_device(&runtime, "boot", "10.22.0.1/24");
        let channel = io_channel::listen("sys_io_listener_expansion_self_test");
        let client =
            io_channel::ClientConnection::connect("sys_io_listener_expansion_self_test").unwrap();
        let (sender, _receiver) = channel.await.unwrap();
        let sender = runtime.channel_budget.admit_net(sender).ok().unwrap();
        let handle = sender.remote_handle();
        runtime
            .inner
            .borrow_mut()
            .clients
            .insert(handle, ClientConnection::new(sender.clone(), u64::MAX));
        runtime.stats.active_clients.set(1);
        tcp_listener::TcpListener::bind(
            &runtime,
            api_net::bind_tcp_listener_request(&"0.0.0.0:1234".parse().unwrap(), Some(2)),
            &sender,
        )
        .await
        .unwrap();
        let id = client.recv().unwrap().handle;
        let listener = runtime.inner.borrow().tcp_listeners[&id].clone();
        st_assert!(
            listener
                .borrow()
                .accepts_address("10.21.0.1".parse().unwrap())
        );
        st_assert!(
            !listener
                .borrow()
                .accepts_address("fd21::1".parse().unwrap())
        );
        st_assert_eq!(listener.borrow().port(), 1234);
        let baseline = runtime.stats.tcp_listening_sockets.get();
        for fail in [false, true] {
            let config: config::NetConfig =
                toml::from_str("auto_icmp_echo_reply = false\nloopback = true\n[devices]\n")
                    .unwrap();
            let mut cfg = config::DeviceCfg::new("02:00:00:00:00:01");
            cfg.cidrs.push("10.21.0.1/24".parse().unwrap());
            let device = device::NetDev::new(
                "wg0",
                &cfg,
                &config,
                device::NetstackDevice::Loopback(moto_netstack::phy::Loopback::new(
                    moto_netstack::phy::Medium::Ip,
                )),
            );
            let index = runtime.inner.borrow_mut().devices.push(device);
            runtime
                .stats
                .num_devices
                .set(runtime.stats.num_devices.get() + 1);
            runtime
                .inner
                .borrow_mut()
                .ip_addresses
                .insert("10.21.0.1".parse().unwrap(), index);
            runtime
                .inner
                .borrow_mut()
                .clients
                .get_mut(&handle)
                .unwrap()
                .shutting_down = fail;
            let expanded = tcp_listener::TcpListener::try_add_address(
                &listener,
                "10.21.0.1".parse().unwrap(),
                index,
            );
            st_assert_eq!(expanded.is_err(), fail);
            runtime
                .inner
                .borrow_mut()
                .clients
                .get_mut(&handle)
                .unwrap()
                .shutting_down = false;
            st_assert!(listener.borrow().has_device(index));
            if !fail {
                st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), baseline + 2);
            }
            runtime.remove_device(index).await;
            st_assert!(!listener.borrow().has_device(index));
            st_assert!(listener.borrow().has_device(boot));
            st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), baseline);
        }
        runtime.remove_device(boot).await;
        runtime.on_connection_done(handle).await;
        st_assert_eq!(runtime.stats.tcp_sockets.get(), 0);
        Ok(())
    })
}

fn remote_page_pool_isolation() -> std::result::Result<(), String> {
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

        // 1. Single- and multi-page TcpStreamTx.
        let mut tcp_single = Msg::new();
        tcp_single.command = NetCmd::TcpStreamTx as u16;
        tcp_single.handle = 0xdead;
        tcp_single.payload.shared_pages_mut()[0] = forged_server_idx;
        tcp_single.payload.args_64_mut()[1] = 16;
        st_assert_eq!(
            MotoSocket::tcp_tx(&runtime, tcp_single, &sender)
                .await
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
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
        st_assert!(client.may_alloc_page(1));
        st_assert!(!sender.may_alloc_page(1));

        // 2. Undeliverable UdpSocketTxRx (live-socket forged page kill is covered
        // across processes in `systest::udp` so `SysCpu::kill_remote` targets a child).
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

        // Without CAP_VSOCK, both single- and multi-page VsockStreamTx refusals
        // must release valid client pages without touching held server pages.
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
) -> std::result::Result<u64, String> {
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

fn send_udp_page(client: &io_channel::Sender, tx: Msg) -> std::result::Result<(), String> {
    let sent = client
        .send_with_owned_page(tx, tx.payload.shared_pages()[11])
        .now_or_never();
    st_assert_eq!(sent, Some(Ok(())));
    Ok(())
}

fn udp_close_precedes_stale_tx() -> std::result::Result<(), String> {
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

fn udp_tx_full_reply_ring() -> std::result::Result<(), String> {
    use moto_sdk::async_runtime::{LocalRuntime, yield_now, yield_to_io};

    LocalRuntime::new().block_on(async {
        let runtime = runtime()?;
        let device = add_device(&runtime, "wg0", "10.21.0.1/24");
        let address = "10.21.0.1:4500".parse().unwrap();
        let other_address = "10.21.0.1:4501".parse().unwrap();
        let destination = "10.21.0.2:9999".parse().unwrap();
        for disconnect in [false, true] {
            let (sender, client, mut replies, requests) = channel(&runtime).await;
            // The next iteration must reclaim the exact addresses released here.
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
            yield_now().await; // The dispatcher consumes TX and queues the blocked ack.
            st_assert!(client.may_alloc_page(1));
            yield_now().await; // The ack parks.
            if !disconnect {
                st_assert_eq!(runtime.stats.udp_sockets.get(), 1);
                // Free one slot, then send on the second socket before the
                // flusher wakes: the new ack must queue behind the first one.
                st_assert_eq!(replies.recv().await.unwrap().command, 0);
                let second_page = client.alloc_page(1).await.unwrap();
                second_page.bytes_mut()[0] = 43;
                let second_tx =
                    api_net::udp_socket_tx_rx_msg(other, second_page, 0, 1, &destination);
                send_udp_page(&client, second_tx)?;
                yield_to_io().await;
                yield_now().await;

                // Free a second slot so the second queued ack also enters the ring.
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

fn udp_tx_ack_queue_saturation() -> std::result::Result<(), String> {
    use moto_sdk::async_runtime::{LocalRuntime, yield_now, yield_to_io};

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Mode {
        Unsaturated,
        Recover,
        Disconnect,
    }

    // One ack parked in the flusher plus MAX_IN_FLIGHT queued behind it.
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
        ) -> std::result::Result<(), String> {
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
        ) -> std::result::Result<(), String> {
            let err = MotoSocket::udp_bind(
                runtime,
                api_net::bind_udp_socket_request(address, 0),
                probe_sender,
            )
            .await
            .unwrap_err();
            st_assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
            Ok(())
        }

        async fn drain_ring_and_acks(
            replies: &mut io_channel::Receiver,
            remaining_filler: u64,
            expected: &[u64],
        ) -> std::result::Result<(), String> {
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

            // Alternate across two sockets so neither 64-slot netstack TX
            // buffer overflows and every ack's FIFO order is distinguishable.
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
                    // The 66th blocked ack saturates UdpAckQueue, stalling the
                    // following close until one reply slot opens.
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

fn udp_tx_dispatches_inline_and_yields_to_io() -> std::result::Result<(), String> {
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
        // Wake the dispatcher, then run the probes it enqueued.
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

        // Queue the kernel handle wake right ahead of serve_net_client's batch
        // so only serve_net_client's mid-burst yield_to_io() can service it.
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

async fn packet_outbound(dev: &packet_device::PacketDevice) -> packet_device::Token {
    loop {
        if let Some(pkt) = dev.take_outbound() {
            return pkt;
        }
        dev.tx_ready.notified().await;
    }
}

fn emit_ipv4_tcp(
    src: moto_netstack::wire::Ipv4Address,
    dst: moto_netstack::wire::Ipv4Address,
    tcp: moto_netstack::wire::TcpRepr<'_>,
) -> Vec<u8> {
    use moto_netstack::phy::ChecksumCapabilities;
    use moto_netstack::wire::{IpProtocol, Ipv4Packet, Ipv4Repr, TcpPacket};

    let ip = Ipv4Repr {
        src_addr: src,
        dst_addr: dst,
        next_header: IpProtocol::Tcp,
        payload_len: tcp.buffer_len(),
        hop_limit: 64,
    };
    let mut bytes = vec![0u8; ip.buffer_len() + tcp.buffer_len()];
    ip.emit(
        &mut Ipv4Packet::new_unchecked(&mut bytes),
        &ChecksumCapabilities::default(),
    );
    tcp.emit(
        &mut TcpPacket::new_unchecked(&mut bytes[ip.buffer_len()..]),
        &src.into(),
        &dst.into(),
        &ChecksumCapabilities::default(),
    );
    bytes
}

fn add_packet_device(
    runtime: &NetRuntime,
    address: &str,
) -> std::result::Result<(usize, packet_device::PacketDevice), String> {
    let packet_dev =
        packet_device::PacketDevice::new(1420, runtime.stats.clone()).map_err(|e| e.to_string())?;
    let config: config::NetConfig =
        toml::from_str("auto_icmp_echo_reply = false\nloopback = true\n[devices]\n").unwrap();
    let mut cfg = config::DeviceCfg::new("02:00:00:00:00:01");
    cfg.cidrs.push(address.parse().unwrap());
    let dev = device::NetDev::new(
        "wg0",
        &cfg,
        &config,
        device::NetstackDevice::Packet(packet_dev.clone()),
    );
    let device = runtime.inner.borrow_mut().devices.push(dev);
    runtime
        .stats
        .num_devices
        .set(runtime.stats.num_devices.get() + 1);
    runtime.rebuild_ip_addresses();
    runtime.spawn_device_runtime(device);
    Ok((device, packet_dev))
}

fn tcp_deferred_rx_shutdown_rst_waits_for_tx_capacity() -> std::result::Result<(), String> {
    use moto_netstack::phy::Device;
    use moto_netstack::wire::{
        Ipv4Address, Ipv4Packet, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber,
    };
    use moto_sdk::async_runtime::LocalRuntime;

    LocalRuntime::new().block_on(async {
        let runtime = runtime()?;
        let (device, packet_dev) = add_packet_device(&runtime, "10.21.0.1/24")?;

        let local_ip = Ipv4Address::new(10, 21, 0, 1);
        let remote_ip = Ipv4Address::new(10, 21, 0, 2);
        let (sender, client, mut replies, requests) = channel(&runtime).await;

        let mut connect = api_net::tcp_stream_connect_request(&"10.21.0.2:80".parse().unwrap(), 0);
        connect.id = 1;
        let server_task = serve(&runtime, sender, connect, requests);

        let syn_pkt = packet_outbound(&packet_dev).await;
        let syn_ip = Ipv4Packet::new_checked(syn_pkt.bytes()).unwrap();
        let syn_tcp = TcpPacket::new_checked(syn_ip.payload()).unwrap();
        let local_port = syn_tcp.src_port();
        let server_isn = syn_tcp.seq_number();
        drop(syn_pkt);

        let peer_isn = TcpSeqNumber(70_000);
        let syn_ack = TcpRepr {
            src_port: 80,
            dst_port: local_port,
            control: TcpControl::Syn,
            seq_number: peer_isn,
            ack_number: Some(server_isn + 1),
            window_len: 4096,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: true,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        packet_dev.submit(&emit_ipv4_tcp(remote_ip, local_ip, syn_ack));

        let connected = replies.recv().await.unwrap();
        st_assert_eq!(connected.id, 1);
        st_assert_eq!(connected.status, moto_rt::E_OK);
        let socket_id = connected.handle;
        while packet_dev.take_outbound().is_some() {}

        // Send payload bytes so close() performs a graceful FIN linger rather
        // than an immediate zero-byte abort.
        let page = client.alloc_page(1).await.unwrap();
        page.bytes_mut()[..4].copy_from_slice(b"ping");
        let tx = api_net::tcp_stream_tx_msg(socket_id, page, 4, u64::MAX);
        st_assert_eq!(
            client
                .send_with_owned_page(tx, tx.payload.shared_pages()[0])
                .now_or_never(),
            Some(Ok(()))
        );
        let data_pkt = packet_outbound(&packet_dev).await;
        drop(data_pkt);

        let mut close = Msg::new();
        close.id = 2;
        close.command = NetCmd::TcpStreamClose as u16;
        close.handle = socket_id;
        client.send(close).await.unwrap();
        loop {
            let msg = replies.recv().await.unwrap();
            if msg.id == 2 {
                st_assert_eq!(msg.status, moto_rt::E_OK);
                break;
            }
        }
        let fin_pkt = packet_outbound(&packet_dev).await;
        let fin_ip = Ipv4Packet::new_checked(fin_pkt.bytes()).unwrap();
        let fin_tcp = TcpPacket::new_checked(fin_ip.payload()).unwrap();
        st_assert!(fin_tcp.fin());
        let fin_end = fin_tcp.seq_number() + fin_tcp.segment_len();
        drop(fin_pkt);
        st_assert_eq!(runtime.stats.tcp_sockets.get(), 1);

        // Exhaust all 64 PacketDevice TX slots, then deliver post-FIN peer data.
        let mut tx_clone = packet_dev.clone();
        let now = moto_netstack::time::Instant::now();
        let mut held_tx = Vec::new();
        for _ in 0..packet_device::QUEUE_SIZE {
            held_tx.push(tx_clone.transmit(now).unwrap());
        }
        st_assert!(tx_clone.transmit(now).is_none());

        packet_dev.submit(&emit_ipv4_tcp(
            remote_ip,
            local_ip,
            TcpRepr {
                control: TcpControl::None,
                seq_number: peer_isn + 1,
                ack_number: Some(fin_end),
                sack_permitted: false,
                payload: b"late",
                ..syn_ack
            },
        ));
        let polled = runtime.inner.borrow_mut().devices[device].poll_completion();
        polled
            .await
            .map_err(|_| "device stopped before processing post-FIN data")?;
        {
            let inner = runtime.inner.borrow();
            let socket = inner.devices[device]
                .sockets
                .iter()
                .find_map(|(_, socket)| match socket {
                    moto_netstack::socket::Socket::Tcp(tcp) => Some(tcp),
                    _ => None,
                })
                .ok_or("lingering socket removed before reset")?;
            st_assert_eq!(socket.state(), moto_netstack::socket::tcp::State::Closed);
            st_assert_eq!(
                socket.remote_endpoint(),
                Some(moto_netstack::wire::IpEndpoint::new(remote_ip.into(), 80))
            );
        }

        // tcp_linger_task must retain the CLOSED socket until its deferred RST
        // actually transmits and clears remote_endpoint().
        st_assert!(packet_dev.take_outbound().is_none());
        st_assert_eq!(runtime.stats.tcp_sockets.get(), 1);
        st_assert_eq!(runtime.stats.tcp_abort_failed.get(), 0);

        drop(held_tx.pop());
        let rst_pkt = packet_outbound(&packet_dev).await;
        let rst_ip = Ipv4Packet::new_checked(rst_pkt.bytes()).unwrap();
        let rst_tcp = TcpPacket::new_checked(rst_ip.payload()).unwrap();
        st_assert!(rst_tcp.rst());
        st_assert_eq!(rst_tcp.seq_number(), fin_end);
        drop(rst_pkt);
        drop(held_tx);

        let polled = runtime.inner.borrow_mut().devices[device].poll_completion();
        polled.await.map_err(|_| "device stopped after reset")?;
        st_assert_eq!(runtime.stats.tcp_sockets.get(), 0);
        st_assert_eq!(runtime.stats.tcp_abort_failed.get(), 0);

        drop((client, replies));
        server_task.await;
        runtime.remove_device(device).await;
        st_assert!(runtime.inner.borrow().sockets.is_empty());
        Ok(())
    })
}

fn tcp_shutdown_write_zero_window_drains_and_sends_fin() -> std::result::Result<(), String> {
    use moto_netstack::socket::tcp::State as TcpProtoState;
    use moto_netstack::wire::{
        Ipv4Address, Ipv4Packet, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber,
    };
    use moto_sdk::async_runtime::{LocalRuntime, yield_now, yield_to_io};

    const TX_BUF_BYTES: usize = 32 * 1024;
    const TX_BUF_PAGES: usize = TX_BUF_BYTES / io_channel::PAGE_SIZE;
    const SUBCHANNEL_PAGES: usize =
        io_channel::CHANNEL_PAGE_COUNT / api_net::IO_SUBCHANNELS as usize;

    fn pattern_byte(offset: usize) -> u8 {
        ((offset.wrapping_mul(31)) ^ (offset >> 8)) as u8
    }

    fn tcp_socket_snapshot(runtime: &NetRuntime, device: usize) -> Option<(TcpProtoState, usize)> {
        let inner = runtime.inner.borrow();
        inner.devices[device]
            .sockets
            .iter()
            .find_map(|(_, socket)| match socket {
                moto_netstack::socket::Socket::Tcp(tcp) => Some((tcp.state(), tcp.send_queue())),
                _ => None,
            })
    }

    async fn wait_for_tx_state(
        runtime: &NetRuntime,
        device: usize,
        pred: impl Fn(TcpProtoState, usize) -> bool,
    ) -> std::result::Result<(TcpProtoState, usize), String> {
        for _ in 0..256 {
            if let Some((state, send_q)) = tcp_socket_snapshot(runtime, device)
                && pred(state, send_q)
            {
                return Ok((state, send_q));
            }
            yield_to_io().await;
            yield_now().await;
        }
        Err(format!(
            "timed out waiting for TCP TX state; last={:?}",
            tcp_socket_snapshot(runtime, device)
        ))
    }

    async fn run_case(
        runtime: &NetRuntime,
        packet_dev: &packet_device::PacketDevice,
        device: usize,
        remote_port: u16,
        total_pages: usize,
        close_while_zero_window: bool,
    ) -> std::result::Result<(), String> {
        let local_ip = Ipv4Address::new(10, 21, 0, 1);
        let remote_ip = Ipv4Address::new(10, 21, 0, 2);
        let (sender, client, mut replies, requests) = channel(runtime).await;

        let mut connect =
            api_net::tcp_stream_connect_request(&SocketAddr::new(remote_ip.into(), remote_port), 0);
        connect.id = 1;
        connect.payload.args_8_mut()[api_net::TCP_BUF_SIZE_POS_TX] =
            api_net::tcp_buf_size_to_code(TX_BUF_BYTES as u64);
        let server_task = serve(runtime, sender, connect, requests);

        let syn_pkt = packet_outbound(packet_dev).await;
        let syn_ip = Ipv4Packet::new_checked(syn_pkt.bytes()).unwrap();
        let syn_tcp = TcpPacket::new_checked(syn_ip.payload()).unwrap();
        let local_port = syn_tcp.src_port();
        let server_isn = syn_tcp.seq_number();
        let data_start = server_isn + 1;
        drop(syn_pkt);

        // Complete handshake advertising zero receive window so nothing leaves
        // the netstack send buffer until the peer explicitly opens its window.
        let peer_isn = TcpSeqNumber(90_000 + i32::from(remote_port));
        let peer_base = TcpRepr {
            src_port: remote_port,
            dst_port: local_port,
            control: TcpControl::None,
            seq_number: peer_isn + 1,
            ack_number: Some(data_start),
            window_len: 0,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        packet_dev.submit(&emit_ipv4_tcp(
            remote_ip,
            local_ip,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: peer_isn,
                sack_permitted: true,
                ..peer_base
            },
        ));

        let connected = replies.recv().await.unwrap();
        st_assert_eq!(connected.id, 1);
        st_assert_eq!(connected.status, moto_rt::E_OK);
        let socket_id = connected.handle;
        while packet_dev.take_outbound().is_some() {}

        let total_bytes = total_pages * io_channel::PAGE_SIZE;
        let subchannel_mask = api_net::io_subchannel_mask(0);
        for page_idx in 0..total_pages {
            let page = client.alloc_page(subchannel_mask).await.unwrap();
            let base = page_idx * io_channel::PAGE_SIZE;
            for (i, byte) in page.bytes_mut().iter_mut().enumerate() {
                *byte = pattern_byte(base + i);
            }
            let tx = api_net::tcp_stream_tx_msg(socket_id, page, io_channel::PAGE_SIZE, 0);
            st_assert_eq!(
                client
                    .send_with_owned_page(tx, tx.payload.shared_pages()[0])
                    .now_or_never(),
                Some(Ok(()))
            );
            // Let tcp_write_task drain the first TX_BUF_PAGES into the netstack
            // ring so the remaining staged pages can occupy the entire subchannel.
            if page_idx + 1 == TX_BUF_PAGES {
                wait_for_tx_state(runtime, device, |state, send_q| {
                    state == TcpProtoState::Established && send_q == TX_BUF_BYTES
                })
                .await?;
            }
        }

        let (state, send_q) = wait_for_tx_state(runtime, device, |state, send_q| {
            state == TcpProtoState::Established && send_q == TX_BUF_BYTES
        })
        .await?;
        st_assert_eq!(state, TcpProtoState::Established);
        st_assert_eq!(send_q, TX_BUF_BYTES);

        // SHUT_WR must reply promptly even while peer window == 0 and the send
        // ring is completely full.
        let mut shut = Msg::new();
        shut.id = 2;
        shut.command = NetCmd::TcpStreamSetOption as u16;
        shut.handle = socket_id;
        shut.payload.args_64_mut()[0] = api_net::TCP_OPTION_SHUT_WR;
        client.send(shut).await.unwrap();
        let pipeline = total_pages == TX_BUF_PAGES + 1;
        if pipeline {
            let page = client.alloc_page(subchannel_mask).await.unwrap();
            let tx = api_net::tcp_stream_tx_msg(socket_id, page, 1, 0);
            st_assert_eq!(
                client
                    .send_with_owned_page(tx, tx.payload.shared_pages()[0])
                    .now_or_never(),
                Some(Ok(()))
            );
        }

        let mut saw_read_only_evt = false;
        let deadline = moto_sdk::async_runtime::sleep(std::time::Duration::from_secs(2)).fuse();
        futures::pin_mut!(deadline);
        let mut recv = async || {
            futures::select! {
                msg = replies.recv().fuse() => Ok(msg.unwrap()),
                _ = deadline => Err("SHUT_WR or subsequent TX blocked with a full send ring"),
            }
        };
        loop {
            let msg = recv().await?;
            if msg.id == 2 {
                st_assert_eq!(msg.status, moto_rt::E_OK);
                break;
            }
            st_assert_eq!(msg.command, NetCmd::EvtTcpStreamStateChanged as u16);
            st_assert_eq!(
                msg.payload.args_32()[0],
                u32::from(api_net::TcpState::ReadOnly)
            );
            saw_read_only_evt = true;
        }

        let has_staged = total_pages > TX_BUF_PAGES;
        if pipeline {
            st_assert_eq!(recv().await?.status, moto_rt::E_NOT_CONNECTED);
        }
        let (state_after_shut, _) = tcp_socket_snapshot(runtime, device).unwrap();
        if has_staged {
            // Staged pages remain in tx_queue: FIN must wait behind them.
            st_assert_eq!(state_after_shut, TcpProtoState::Established);
            st_assert!(!saw_read_only_evt);
        } else {
            // Empty tx_queue: FIN is queued in netstack immediately even with
            // a full send ring (!can_send()).
            st_assert_eq!(state_after_shut, TcpProtoState::FinWait1);
            if !saw_read_only_evt {
                let evt = replies.recv().await.unwrap();
                st_assert_eq!(evt.command, NetCmd::EvtTcpStreamStateChanged as u16);
                st_assert_eq!(
                    evt.payload.args_32()[0],
                    u32::from(api_net::TcpState::ReadOnly)
                );
                saw_read_only_evt = true;
            }
        }

        if close_while_zero_window {
            // All 16 subchannel pages are currently pinned in tx_queue.
            st_assert!(!client.may_alloc_page(subchannel_mask));

            // Closing while peer window == 0 must detach tx_queue from client
            // IoPages immediately so a recycled subchannel never stalls.
            let mut close = Msg::new();
            close.id = 3;
            close.command = NetCmd::TcpStreamClose as u16;
            close.handle = socket_id;
            client.send(close).await.unwrap();
            let close_reply = replies.recv().await.unwrap();
            st_assert_eq!(close_reply.id, 3);
            st_assert_eq!(close_reply.status, moto_rt::E_OK);

            // A lingering socket must reject subsequent option RPCs with NotFound.
            let mut late_opt = Msg::new();
            late_opt.id = 4;
            late_opt.command = NetCmd::TcpStreamGetOption as u16;
            late_opt.handle = socket_id;
            late_opt.payload.args_64_mut()[0] = api_net::TCP_OPTION_NODELAY;
            client.send(late_opt).await.unwrap();
            let late_reply = replies.recv().await.unwrap();
            st_assert_eq!(late_reply.id, 4);
            st_assert_eq!(late_reply.status, moto_rt::E_NOT_FOUND);

            let mut recycled = Vec::with_capacity(SUBCHANNEL_PAGES);
            for _ in 0..SUBCHANNEL_PAGES {
                let page = client
                    .alloc_page(subchannel_mask)
                    .now_or_never()
                    .ok_or("subchannel IoPage remained pinned after TcpStreamClose")?
                    .map_err(|err| format!("alloc_page failed: {err:?}"))?;
                recycled.push(page);
            }
            st_assert!(!client.may_alloc_page(subchannel_mask));
            drop(recycled);
        } else {
            // Subsequent TX after SHUT_WR is rejected and returns its client page.
            let rejected_page = client.alloc_page(subchannel_mask).await.unwrap();
            let rejected_tx = api_net::tcp_stream_tx_msg(socket_id, rejected_page, 4, 0);
            st_assert_eq!(
                client
                    .send_with_owned_page(rejected_tx, rejected_tx.payload.shared_pages()[0])
                    .now_or_never(),
                Some(Ok(()))
            );
            let rejected_reply = replies.recv().await.unwrap();
            st_assert_eq!(rejected_reply.command, NetCmd::TcpStreamTx as u16);
            st_assert_eq!(rejected_reply.status, moto_rt::E_NOT_CONNECTED);
        }

        let mut received = Vec::with_capacity(total_bytes);
        let mut peer_ack = data_start;
        let mut fin_seq: Option<TcpSeqNumber> = None;

        // Drain outbound segments up to `window_limit` total payload bytes,
        // tightening the advertised window back to 0 as `window_limit` is met.
        #[allow(clippy::too_many_arguments)]
        async fn drain_step(
            packet_dev: &packet_device::PacketDevice,
            local_ip: Ipv4Address,
            remote_ip: Ipv4Address,
            peer_base: TcpRepr<'_>,
            received: &mut Vec<u8>,
            peer_ack: &mut TcpSeqNumber,
            fin_seq: &mut Option<TcpSeqNumber>,
            window_limit: usize,
            allow_fin: bool,
        ) {
            let initial_win = window_limit.saturating_sub(received.len()).min(32_768) as u16;
            packet_dev.submit(&emit_ipv4_tcp(
                remote_ip,
                local_ip,
                TcpRepr {
                    ack_number: Some(*peer_ack),
                    window_len: initial_win,
                    ..peer_base
                },
            ));
            while received.len() < window_limit || (allow_fin && fin_seq.is_none()) {
                let pkt = packet_outbound(packet_dev).await;
                let ip = Ipv4Packet::new_checked(pkt.bytes()).unwrap();
                let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
                let payload = tcp.payload();
                let seg_seq = tcp.seq_number();
                let seg_end = seg_seq + payload.len();
                if seg_end > *peer_ack && seg_seq <= *peer_ack {
                    let skip = (*peer_ack - seg_seq) as usize;
                    received.extend_from_slice(&payload[skip..]);
                    *peer_ack = seg_end;
                }
                if tcp.fin() && seg_end == *peer_ack {
                    *fin_seq = Some(seg_end);
                    *peer_ack = seg_end + 1;
                }
                drop(pkt);
                let next_win = window_limit.saturating_sub(received.len()).min(32_768) as u16;
                packet_dev.submit(&emit_ipv4_tcp(
                    remote_ip,
                    local_ip,
                    TcpRepr {
                        ack_number: Some(*peer_ack),
                        window_len: next_win,
                        ..peer_base
                    },
                ));
            }
        }

        if has_staged && !close_while_zero_window {
            // Open window for exactly the excess staged bytes, then close it
            // back to 0. Draining the last staged page refills the netstack
            // send ring to 100%, yet FIN must still be queued immediately.
            let step = total_bytes - TX_BUF_BYTES;
            drain_step(
                packet_dev,
                local_ip,
                remote_ip,
                peer_base,
                &mut received,
                &mut peer_ack,
                &mut fin_seq,
                step,
                false,
            )
            .await;
            st_assert!(fin_seq.is_none());
            let (state, send_q) = wait_for_tx_state(runtime, device, |state, send_q| {
                state == TcpProtoState::FinWait1 && send_q == TX_BUF_BYTES
            })
            .await?;
            st_assert_eq!(state, TcpProtoState::FinWait1);
            st_assert_eq!(send_q, TX_BUF_BYTES);
            if !saw_read_only_evt {
                let evt = replies.recv().await.unwrap();
                st_assert_eq!(evt.command, NetCmd::EvtTcpStreamStateChanged as u16);
                st_assert_eq!(
                    evt.payload.args_32()[0],
                    u32::from(api_net::TcpState::ReadOnly)
                );
                saw_read_only_evt = true;
            }
        }
        if !close_while_zero_window {
            st_assert!(saw_read_only_evt);
        }

        // Open window for the rest of the stream and verify FIN follows every byte.
        drain_step(
            packet_dev,
            local_ip,
            remote_ip,
            peer_base,
            &mut received,
            &mut peer_ack,
            &mut fin_seq,
            total_bytes,
            true,
        )
        .await;
        st_assert_eq!(received.len(), total_bytes);
        st_assert_eq!(fin_seq, Some(data_start + total_bytes));
        for (i, &b) in received.iter().enumerate() {
            st_assert_eq!(b, pattern_byte(i));
        }

        // Complete peer close with RST so the socket drops without waiting on TIME-WAIT.
        packet_dev.submit(&emit_ipv4_tcp(
            remote_ip,
            local_ip,
            TcpRepr {
                control: TcpControl::Rst,
                ack_number: Some(peer_ack),
                ..peer_base
            },
        ));
        let polled = runtime.inner.borrow_mut().devices[device].poll_completion();
        polled.await.map_err(|_| "device stopped before RST")?;
        if !close_while_zero_window {
            let mut close = Msg::new();
            close.id = 3;
            close.command = NetCmd::TcpStreamClose as u16;
            close.handle = socket_id;
            client.send(close).await.unwrap();
            loop {
                let msg = replies.recv().await.unwrap();
                if msg.id == 3 {
                    st_assert_eq!(msg.status, moto_rt::E_OK);
                    break;
                }
            }
        } else {
            for _ in 0..64 {
                if runtime.stats.tcp_sockets.get() == 0 {
                    break;
                }
                yield_to_io().await;
                yield_now().await;
            }
        }
        drop((client, replies));
        server_task.await;
        st_assert_eq!(runtime.stats.tcp_sockets.get(), 0);
        Ok(())
    }

    LocalRuntime::new().block_on(async {
        let runtime = runtime()?;
        let (device, packet_dev) = add_packet_device(&runtime, "10.21.0.1/24")?;

        // Case A: staged tx_queue page behind a full netstack send ring.
        run_case(&runtime, &packet_dev, device, 8080, TX_BUF_PAGES + 1, false).await?;
        // Case B: empty tx_queue with a full netstack send ring (!can_send()).
        run_case(&runtime, &packet_dev, device, 8081, TX_BUF_PAGES, false).await?;
        // Case C: full 16-page subchannel staged in tx_queue, closed while
        // peer window == 0 -> all 16 IoPages detach immediately and drain + FIN.
        run_case(
            &runtime,
            &packet_dev,
            device,
            8082,
            TX_BUF_PAGES + SUBCHANNEL_PAGES,
            true,
        )
        .await?;

        runtime.remove_device(device).await;
        st_assert!(runtime.inner.borrow().sockets.is_empty());
        Ok(())
    })
}

fn tcp_detached_linger_bounds_and_eviction() -> std::result::Result<(), String> {
    use moto_netstack::socket::tcp::State as TcpProtoState;
    use moto_netstack::wire::{
        Ipv4Address, Ipv4Packet, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber,
    };
    use moto_sdk::async_runtime::{LocalRuntime, yield_now, yield_to_io};

    const LOCAL_IP: Ipv4Address = Ipv4Address::new(10, 21, 0, 1);
    const REMOTE_IP: Ipv4Address = Ipv4Address::new(10, 21, 0, 2);

    struct PeerFlow {
        id: u64,
        local_port: u16,
        remote_port: u16,
        peer_isn: TcpSeqNumber,
        data_start: TcpSeqNumber,
    }

    fn peer_seg(
        src_port: u16,
        dst_port: u16,
        control: TcpControl,
        seq_number: TcpSeqNumber,
        ack_number: TcpSeqNumber,
        window_len: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        emit_ipv4_tcp(
            REMOTE_IP,
            LOCAL_IP,
            TcpRepr {
                src_port,
                dst_port,
                control,
                seq_number,
                ack_number: Some(ack_number),
                window_len,
                window_scale: None,
                max_seg_size: None,
                sack_permitted: false,
                sack_ranges: [None, None, None],
                timestamp: None,
                payload,
            },
        )
    }

    fn socket_rings(runtime: &NetRuntime, device: usize, id: u64) -> (TcpProtoState, usize, usize) {
        let inner = runtime.inner.borrow();
        let tcp = inner.devices[device]
            .sockets
            .get::<moto_netstack::socket::tcp::Socket>(id.into());
        (tcp.state(), tcp.recv_capacity(), tcp.send_capacity())
    }

    struct Harness<'a> {
        runtime: &'a NetRuntime,
        packet_dev: &'a packet_device::PacketDevice,
        device: usize,
        client: &'a io_channel::Sender,
    }

    async fn open_and_close(
        h: &Harness<'_>,
        replies: &mut io_channel::Receiver,
        remote_port: u16,
        tx_buf_bytes: u64,
        tx_bytes: usize,
        req_id: &mut u64,
    ) -> std::result::Result<PeerFlow, String> {
        let mut connect =
            api_net::tcp_stream_connect_request(&SocketAddr::new(REMOTE_IP.into(), remote_port), 0);
        *req_id += 1;
        let connect_id = *req_id;
        connect.id = connect_id;
        connect.payload.args_8_mut()[api_net::TCP_BUF_SIZE_POS_RX] =
            api_net::tcp_buf_size_to_code(64 * 1024);
        connect.payload.args_8_mut()[api_net::TCP_BUF_SIZE_POS_TX] =
            api_net::tcp_buf_size_to_code(tx_buf_bytes);
        h.client.send(connect).await.unwrap();

        let (local_port, server_isn) = loop {
            let pkt = packet_outbound(h.packet_dev).await;
            let ip = Ipv4Packet::new_checked(pkt.bytes()).unwrap();
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            if tcp.syn() && tcp.dst_port() == remote_port {
                break (tcp.src_port(), tcp.seq_number());
            }
        };
        let data_start = server_isn + 1;
        let peer_isn = TcpSeqNumber(50_000 + i32::from(remote_port));
        h.packet_dev.submit(&peer_seg(
            remote_port,
            local_port,
            TcpControl::Syn,
            peer_isn,
            data_start,
            0,
            &[],
        ));
        let id = loop {
            let msg = replies.recv().await.unwrap();
            if msg.id == connect_id {
                st_assert_eq!(msg.status, moto_rt::E_OK);
                break msg.handle;
            }
        };
        while h.packet_dev.take_outbound().is_some() {}

        let mask = api_net::io_subchannel_mask(0);
        let mut remaining = tx_bytes;
        while remaining > 0 {
            let chunk = remaining.min(io_channel::PAGE_SIZE);
            remaining -= chunk;
            let page = h.client.alloc_page(mask).await.unwrap();
            page.bytes_mut()[..chunk].fill(b'x');
            let tx = api_net::tcp_stream_tx_msg(id, page, chunk, 0);
            st_assert_eq!(
                h.client
                    .send_with_owned_page(tx, tx.payload.shared_pages()[0])
                    .now_or_never(),
                Some(Ok(()))
            );
        }
        let expect_ring = tx_bytes.min(tx_buf_bytes as usize);
        for _ in 0..64 {
            let queued = h.runtime.inner.borrow().devices[h.device]
                .sockets
                .get::<moto_netstack::socket::tcp::Socket>(id.into())
                .send_queue();
            if queued == expect_ring {
                break;
            }
            yield_to_io().await;
            yield_now().await;
        }

        let mut close = Msg::new();
        *req_id += 1;
        let close_id = *req_id;
        close.id = close_id;
        close.command = NetCmd::TcpStreamClose as u16;
        close.handle = id;
        h.client.send(close).await.unwrap();
        loop {
            let msg = replies.recv().await.unwrap();
            if msg.id == close_id {
                st_assert_eq!(msg.status, moto_rt::E_OK);
                break;
            }
        }
        Ok(PeerFlow {
            id,
            local_port,
            remote_port,
            peer_isn,
            data_start,
        })
    }

    async fn wait_rst_and_count(
        runtime: &NetRuntime,
        packet_dev: &packet_device::PacketDevice,
        local_port: u16,
        expected_sockets: u64,
    ) -> std::result::Result<(), String> {
        let mut saw_rst = false;
        for _ in 0..128 {
            while let Some(pkt) = packet_dev.take_outbound() {
                let ip = Ipv4Packet::new_checked(pkt.bytes()).unwrap();
                let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
                if tcp.src_port() == local_port && tcp.rst() {
                    saw_rst = true;
                }
            }
            if saw_rst && runtime.stats.tcp_sockets.get() == expected_sockets {
                return Ok(());
            }
            yield_to_io().await;
            yield_now().await;
        }
        Err(format!(
            "port {local_port}: saw_rst={saw_rst}, sockets={}",
            runtime.stats.tcp_sockets.get()
        ))
    }

    async fn finish_to_time_wait(
        runtime: &NetRuntime,
        packet_dev: &packet_device::PacketDevice,
        device: usize,
        flow: &PeerFlow,
    ) -> std::result::Result<(), String> {
        packet_dev.submit(&peer_seg(
            flow.remote_port,
            flow.local_port,
            TcpControl::None,
            flow.peer_isn + 1,
            flow.data_start,
            16_384,
            &[],
        ));
        let fin_end = loop {
            let pkt = packet_outbound(packet_dev).await;
            let ip = Ipv4Packet::new_checked(pkt.bytes()).unwrap();
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            if tcp.src_port() == flow.local_port && tcp.fin() {
                break tcp.seq_number() + tcp.segment_len();
            }
        };
        packet_dev.submit(&peer_seg(
            flow.remote_port,
            flow.local_port,
            TcpControl::Fin,
            flow.peer_isn + 1,
            fin_end,
            16_384,
            &[],
        ));
        let polled = runtime.inner.borrow_mut().devices[device].poll_completion();
        polled
            .await
            .map_err(|_| "device stopped before TIME-WAIT")?;
        for _ in 0..64 {
            if socket_rings(runtime, device, flow.id) == (TcpProtoState::TimeWait, 1, 1) {
                break;
            }
            yield_to_io().await;
            yield_now().await;
        }
        while packet_dev.take_outbound().is_some() {}
        Ok(())
    }

    LocalRuntime::new().block_on(async {
        let mut runtime = runtime()?;
        runtime.linger = Rc::new(linger::LingerBudget::new(
            2.try_into().unwrap(),
            2.try_into().unwrap(),
        ));
        let (device, packet_dev) = add_packet_device(&runtime, "10.21.0.1/24")?;
        let (sender, client, mut replies, requests) = channel(&runtime).await;

        let mut req_id = 1u64;
        let mut kick = Msg::new();
        kick.id = req_id;
        kick.command = NetCmd::TcpStreamGetOption as u16;
        kick.handle = 0xdead;
        let server_task = serve(&runtime, sender, kick, requests);
        st_assert_eq!(replies.recv().await.unwrap().status, moto_rt::E_NOT_FOUND);
        let h = Harness {
            runtime: &runtime,
            packet_dev: &packet_dev,
            device,
            client: &client,
        };

        // (a) Zero-window FinWait1 shrinks RX to 16 KiB floor immediately; a 3rd
        // FinWait1 evicts the oldest (flow_a) FIFO with an RST.
        let flow_a = open_and_close(&h, &mut replies, 9001, 64 * 1024, 4, &mut req_id).await?;
        st_assert_eq!(
            socket_rings(&runtime, device, flow_a.id),
            (TcpProtoState::FinWait1, 16 * 1024, 64 * 1024)
        );
        let flow_b = open_and_close(&h, &mut replies, 9002, 64 * 1024, 4, &mut req_id).await?;
        while packet_dev.take_outbound().is_some() {}
        let flow_c = open_and_close(&h, &mut replies, 9003, 64 * 1024, 4, &mut req_id).await?;
        wait_rst_and_count(&runtime, &packet_dev, flow_a.local_port, 2).await?;
        st_assert_eq!(runtime.linger.counts(), (2, 0));

        // (b) FinWait -> TimeWait promotion + silent FIFO TimeWait eviction.
        finish_to_time_wait(&runtime, &packet_dev, device, &flow_b).await?;
        finish_to_time_wait(&runtime, &packet_dev, device, &flow_c).await?;
        for _ in 0..64 {
            if runtime.linger.counts() == (0, 2) {
                break;
            }
            yield_to_io().await;
            yield_now().await;
        }
        st_assert_eq!(runtime.linger.counts(), (0, 2));
        let flow_d = open_and_close(&h, &mut replies, 9004, 64 * 1024, 4, &mut req_id).await?;
        finish_to_time_wait(&runtime, &packet_dev, device, &flow_d).await?;
        for _ in 0..128 {
            if runtime.stats.tcp_sockets.get() == 2 {
                break;
            }
            yield_to_io().await;
            yield_now().await;
        }
        st_assert_eq!(runtime.stats.tcp_sockets.get(), 2);
        st_assert!(!runtime.inner.borrow().sockets.contains_key(&flow_b.id));
        while let Some(pkt) = packet_dev.take_outbound() {
            let tcp =
                TcpPacket::new_checked(Ipv4Packet::new_checked(pkt.bytes()).unwrap().payload())
                    .unwrap();
            st_assert!(!(tcp.src_port() == flow_b.local_port && tcp.rst()));
        }

        // (c) DrainThenFinish (detached Established socket) shrinks RX to 16 KiB
        // and resets on incoming peer payload instead of silently ACKing it.
        let flow_drain = open_and_close(
            &h,
            &mut replies,
            9005,
            32 * 1024,
            9 * io_channel::PAGE_SIZE,
            &mut req_id,
        )
        .await?;
        st_assert_eq!(
            socket_rings(&runtime, device, flow_drain.id),
            (TcpProtoState::Established, 16 * 1024, 32 * 1024)
        );
        while packet_dev.take_outbound().is_some() {}
        packet_dev.submit(&peer_seg(
            flow_drain.remote_port,
            flow_drain.local_port,
            TcpControl::None,
            flow_drain.peer_isn + 1,
            flow_drain.data_start,
            0,
            b"late",
        ));
        wait_rst_and_count(&runtime, &packet_dev, flow_drain.local_port, 2).await?;
        st_assert_eq!(runtime.linger.counts(), (0, 2));

        // (d) Pressure eviction drops TIME-WAIT silently first, then aborts
        // FinWait1 synchronously (shrinking both rings to 1 B before yielding).
        let flow_e = open_and_close(&h, &mut replies, 9006, 64 * 1024, 4, &mut req_id).await?;
        st_assert_eq!(runtime.linger.counts(), (1, 2));
        while packet_dev.take_outbound().is_some() {}

        st_assert!(runtime.evict_detached_for_pressure());
        for _ in 0..128 {
            if runtime.stats.tcp_sockets.get() == 1 {
                break;
            }
            yield_to_io().await;
            yield_now().await;
        }
        st_assert_eq!(runtime.linger.counts(), (1, 0));
        while let Some(pkt) = packet_dev.take_outbound() {
            let tcp =
                TcpPacket::new_checked(Ipv4Packet::new_checked(pkt.bytes()).unwrap().payload())
                    .unwrap();
            st_assert!(!tcp.rst());
        }

        st_assert!(runtime.evict_detached_for_pressure());
        // Synchronous reclamation: rings are already 1 B and state is Closed
        // before the executor even yields to tcp_linger_task.
        st_assert_eq!(
            socket_rings(&runtime, device, flow_e.id),
            (TcpProtoState::Closed, 1, 1)
        );
        wait_rst_and_count(&runtime, &packet_dev, flow_e.local_port, 0).await?;
        st_assert!(!runtime.evict_detached_for_pressure());
        st_assert_eq!(runtime.linger.counts(), (0, 0));

        drop((client, replies));
        server_task.await;
        runtime.remove_device(device).await;
        st_assert!(runtime.inner.borrow().sockets.is_empty());
        Ok(())
    })
}
