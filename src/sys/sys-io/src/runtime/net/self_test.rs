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
        MotoSocket::udp_tx(&runtime, udp_msg, &sender)
            .await
            .unwrap();
        st_assert!(!sender.may_alloc_page(1));
        st_assert!(held_server.bytes().iter().all(|&b| b == 0xc3));

        // 3. Single- and multi-page VsockStreamTx (authorized and CAP_VSOCK-denied).
        let mut vsock_single = Msg::new();
        vsock_single.id = 1;
        vsock_single.command = NetCmd::VsockStreamTx as u16;
        vsock_single.handle = 0xdead;
        vsock_single.payload.shared_pages_mut()[0] = forged_server_idx;
        vsock_single.payload.args_64_mut()[1] = 16;
        runtime.on_vsock_msg(vsock_single, sender.clone()).await;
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
        runtime.on_vsock_msg(vsock_multi, sender.clone()).await;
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
        runtime.on_vsock_msg(denied_single, sender.clone()).await;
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
        runtime.on_vsock_msg(denied_multi, sender.clone()).await;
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
