use futures::FutureExt;
use std::io::ErrorKind;
use std::rc::Weak;
use std::{cell::RefCell, net::SocketAddr, rc::Rc, task::Poll};

use moto_sdk::io_internal::udp_queues::{UdpDefragmentingQueue, UdpFragmentingQueue};
use moto_sdk::sys_io::api_net;
use moto_sys::SysHandle;

use crate::runtime::channel_budget::ClientSender;

use super::super::NetRuntime;
use super::MotoSocket;
use super::SocketBase;
use super::SocketState;

pub struct UdpState {
    pub(super) physical_transport: bool,
    tx_queue: UdpDefragmentingQueue,
    rx_queue: Rc<RefCell<UdpFragmentingQueue>>,
    cancel_rx: Option<moto_sdk::async_runtime::oneshot::Sender<()>>,
}

enum UdpPeerRoute {
    InvalidPeer,
    BoundaryBlocked,
    NoSource,
    Selected {
        src_ip: std::net::IpAddr,
        local_device: Option<usize>,
    },
}

fn resolve_udp_peer_source(
    inner: &super::super::NetRuntimeInner,
    device_idx: usize,
    bind_addr: SocketAddr,
    physical_transport: bool,
    peer_addr: SocketAddr,
) -> UdpPeerRoute {
    let dst_ip = peer_addr.ip();
    if peer_addr.is_ipv4() != bind_addr.is_ipv4()
        || dst_ip.is_unspecified()
        || peer_addr.port() == 0
    {
        return UdpPeerRoute::InvalidPeer;
    }

    // A binding keeps its source and device. Only explicit physical transports
    // bypass packet-device routes, including default routes.
    if !physical_transport && !inner.udp_route_allowed(device_idx, &dst_ip) {
        return UdpPeerRoute::BoundaryBlocked;
    }

    // Local delivery follows boundary policy. Physical transports must also
    // bypass local packet-device addresses, not just their routes.
    let local_device = inner.ip_addresses.get(&dst_ip).copied().filter(|&index| {
        inner.devices.get(index).is_some_and(|dev| {
            (!physical_transport || !dev.is_packet()) && dev.iface.has_ip_addr(dst_ip)
        })
    });
    let src_ip = if !bind_addr.ip().is_unspecified() {
        let bound_ip = bind_addr.ip();
        if !inner
            .devices
            .get(device_idx)
            .is_some_and(|dev| dev.iface.has_ip_addr(bound_ip))
        {
            return UdpPeerRoute::NoSource;
        }
        bound_ip
    } else {
        let Some(src_ip) = inner
            .devices
            .get(device_idx)
            .and_then(|dev| dev.select_udp_source(dst_ip, local_device.is_some()))
        else {
            return UdpPeerRoute::NoSource;
        };
        src_ip
    };
    UdpPeerRoute::Selected {
        src_ip,
        local_device,
    }
}

fn resolve_udp_local_addr(
    inner: &super::super::NetRuntimeInner,
    device_idx: usize,
    bind_addr: SocketAddr,
    physical_transport: bool,
    peer_addr: Option<SocketAddr>,
) -> SocketAddr {
    if !bind_addr.ip().is_unspecified() {
        return bind_addr;
    }
    let ip = match peer_addr {
        Some(peer) => {
            match resolve_udp_peer_source(inner, device_idx, bind_addr, physical_transport, peer) {
                UdpPeerRoute::Selected { src_ip, .. } => Some(src_ip),
                _ => None,
            }
        }
        None => inner
            .devices
            .get(device_idx)
            .and_then(|dev| dev.representative_udp_ip(bind_addr.is_ipv4()))
            .map(|(_, ip)| ip),
    }
    .unwrap_or(bind_addr.ip());
    SocketAddr::new(ip, bind_addr.port())
}

impl MotoSocket {
    pub(super) fn with_udp_netstack_socket<F, T>(socket: &Rc<RefCell<Self>>, f: F) -> T
    where
        F: FnOnce(u64, &mut moto_netstack::socket::udp::Socket, &mut UdpState) -> T,
    {
        let mut socket_ref = socket.borrow_mut();
        let socket_mut = &mut *socket_ref;
        let Self { base, state } = socket_mut;

        let udp_state = state.unwrap_udp();

        let mut inner = base.runtime.inner.borrow_mut();
        let device = &mut inner.devices[base.ip_backend().device_idx];
        let netstack_socket = device
            .sockets
            .get_mut::<moto_netstack::socket::udp::Socket>(
                base.ip_backend().handle(base.socket_id),
            );
        f(base.socket_id(), netstack_socket, udp_state)
    }

    fn create_udp_socket(
        runtime: &NetRuntime,
        device_idx: usize,
        bind_addr: SocketAddr,
        client_sender: ClientSender,
        subchannel_mask: u64,
        physical_transport: bool,
    ) -> std::io::Result<Rc<RefCell<MotoSocket>>> {
        fn buffer(
            slots: usize,
            bytes: usize,
        ) -> std::io::Result<moto_netstack::socket::udp::PacketBuffer> {
            let mut metadata = Vec::new();
            metadata
                .try_reserve_exact(slots)
                .map_err(|_| ErrorKind::OutOfMemory)?;
            metadata.resize(slots, moto_netstack::socket::udp::PacketMetadata::EMPTY);
            let mut payload = Vec::new();
            payload
                .try_reserve_exact(bytes)
                .map_err(|_| ErrorKind::OutOfMemory)?;
            payload.resize(bytes, 0);
            Ok(moto_netstack::socket::udp::PacketBuffer::new(
                metadata, payload,
            ))
        }
        // Device polling can deliver a burst before the tunnel transport's
        // receive task runs. Reserve room for it only on these bindings.
        let rx_buffer = if physical_transport {
            buffer(256, 256 * 1024)?
        } else {
            buffer(64, 64 * 1024)?
        };
        let tx_buffer = buffer(64, 64 * 1024)?;

        let netstack_socket = moto_netstack::socket::udp::Socket::new(rx_buffer, tx_buffer);
        let runtime = runtime.clone();

        // Bind through the set: binding is the socket's demux identity, and
        // only the set's operations may change one.
        let socket_id = {
            let mut inner = runtime.inner.borrow_mut();
            let socket_id = inner.next_socket_id();
            let sockets = &mut inner.devices[device_idx].sockets;
            let handle = sockets.add(socket_id, netstack_socket);
            if sockets.udp_bind(handle, bind_addr).is_err() {
                sockets.remove(handle);
                return Err(ErrorKind::InvalidInput.into());
            }
            socket_id
        };

        let base = SocketBase::new_ip(socket_id, runtime, device_idx, bind_addr, client_sender);
        MotoSocket::new_ip(
            base,
            SocketState::Udp(UdpState {
                physical_transport,
                cancel_rx: None,
                tx_queue: UdpDefragmentingQueue::new_bounded(),
                rx_queue: Rc::new(RefCell::new(UdpFragmentingQueue::new(
                    socket_id,
                    subchannel_mask,
                ))),
            }),
        )
    }

    async fn udp_rx(weak_socket: Weak<RefCell<MotoSocket>>) -> bool {
        let weak_clone = weak_socket.clone();

        // Poll for packet.
        let cont = std::future::poll_fn(move |cx| {
            let Some(socket) = weak_clone.upgrade() else {
                return Poll::Ready(false); // The socket is gone.
            };

            Self::with_udp_netstack_socket(&socket, |socket_id, netstack_socket, udp_state| {
                if netstack_socket.can_recv() {
                    let (buf, metadata) = netstack_socket.recv().unwrap();
                    let addr: SocketAddr =
                        crate::runtime::net::config::socket_addr_from_endpoint(metadata.endpoint);
                    log::debug!(
                        "UDP socket 0x{:x} got {} bytes from {:?}",
                        u64::from(socket_id),
                        buf.len(),
                        addr
                    );
                    let _ = udp_state.rx_queue.borrow_mut().push_back(buf, addr);
                    Poll::Ready(true)
                } else {
                    #[cfg(debug_assertions)]
                    log::debug!(
                        "rx empty/pending: task id: {}",
                        moto_sdk::async_runtime::task_id(cx)
                    );

                    netstack_socket.register_recv_waker(cx.waker());
                    Poll::Pending
                }
            })
        })
        .await;

        if !cont {
            return false;
        }

        let Some(socket) = weak_socket.upgrade() else {
            return false; // The socket is gone.
        };
        let mut socket_ref = socket.borrow_mut();
        let socket_mut = &mut *socket_ref;
        let Self { base, state } = socket_mut;
        let udp_state = state.unwrap_udp();

        let sender = base.sender().clone();
        let page_allocator = async |subchannel_mask| {
            sender
                .alloc_page(subchannel_mask)
                .await
                .map_err(|err| err as u16)
        };

        let rx_queue = udp_state.rx_queue.clone();
        let socket_id = base.socket_id();
        drop(socket_ref);
        // Drop the socket reference before awaiting channel space so a close
        // handled while a send is parked can immediately release the bound
        // address. `rx_queue` and `sender` are separately owned, so queued
        // datagrams still reach the client (as orphans if it closed the socket).
        drop(socket);

        // Note: rx_queue is only used in this fn, so we can safely keep the borrow.
        while let Some(mut msg) = rx_queue.borrow_mut().pop_front_async(page_allocator).await {
            msg.status = moto_rt::E_OK;

            log::debug!("RX msg for UDP socket 0x{socket_id:x}");
            if msg.payload.args_16()[10] == 0 {
                let _ = sender.send(msg).await;
            } else {
                let _ = sender
                    .send_with_owned_page(msg, msg.payload.shared_pages()[11])
                    .await;
            }
        }

        true
    }

    fn spawn_udp_rx_task(weak_socket: Weak<RefCell<MotoSocket>>) {
        let Some(socket) = weak_socket.upgrade() else {
            return;
        };
        let (cancel, removed) = moto_sdk::async_runtime::oneshot();
        {
            let mut socket = socket.borrow_mut();
            // Removal can overtake a bind reply blocked on channel capacity.
            if socket
                .base
                .runtime
                .inner
                .borrow()
                .devices
                .get(socket.base.ip_backend().device_idx)
                .is_none()
            {
                return;
            }
            assert!(
                socket
                    .state
                    .unwrap_udp()
                    .cancel_rx
                    .replace(cancel)
                    .is_none()
            );
        }
        let (runtime, device_idx) = {
            let socket = socket.borrow();
            (
                socket.base.runtime.clone(),
                socket.base.ip_backend().device_idx,
            )
        };
        drop(socket);
        runtime.spawn_device_task(device_idx, async move {
            let receive = async {
                while Self::udp_rx(weak_socket.clone()).await {
                    moto_sdk::async_runtime::yield_now().await;
                }
            }
            .fuse();
            let removed = removed.fuse();
            futures::pin_mut!(receive, removed);
            // Cancellation also interrupts a receive waiting for IPC pages
            // or reply space, releasing its privately queued datagrams.
            futures::select_biased! {
                _ = removed => (),
                _ = receive => (),
            }
        });
    }

    pub(super) fn on_udp_socket_drop(base: &mut super::SocketBase, state: &mut UdpState) {
        state.cancel_rx.take();
        // UDP sockets don't linger.
        let runtime = base.runtime.clone();
        let device_idx = base.ip_backend().device_idx;
        let bind_addr = base.ip_backend().local_addr;
        let netstack_handle = base.ip_backend().handle(base.socket_id);
        let socket_id = base.socket_id;

        log::debug!("UDP socket 0x{socket_id:x} dropped.");

        runtime
            .stats
            .udp_sockets
            .set(runtime.stats.udp_sockets.get() - 1);

        {
            let mut inner = runtime.inner.borrow_mut();

            #[cfg(debug_assertions)]
            {
                let sockets = &mut inner.devices[device_idx].sockets;
                if sockets
                    .get_mut::<moto_netstack::socket::udp::Socket>(netstack_handle)
                    .send_queue()
                    != 0
                {
                    // TODO: linger? UDP sockets don't linger, but we may?
                    log::debug!("Dropped UDP socket 0x{socket_id:x} with unsent bytes.");
                } else {
                    log::debug!("Dropped UDP socket 0x{socket_id:x}.");
                }
            }

            // Wake the RX task parked on this socket so it can see the socket
            // gone and exit: removal alone drops the waker unwoken.
            inner.devices[device_idx].sockets.udp_close(netstack_handle);
            inner.devices[device_idx].remove_udp_addr_in_use(&bind_addr);
        }
    }

    /* ----------------------------------- API calls ------------------------------------ */
    pub async fn udp_bind_for_remote(
        runtime: &NetRuntime,
        msg: moto_sdk::ipc::io_channel::Msg,
        sender: &ClientSender,
    ) -> std::io::Result<()> {
        let remote_addr = api_net::get_socket_addr(&msg.payload);
        if msg.flags != 0 || remote_addr.ip().is_unspecified() {
            return Err(ErrorKind::InvalidInput.into());
        }

        let Some((device_idx, local_ip_addr)) = runtime.find_route(&remote_addr.ip()) else {
            log::debug!(
                "sys-io: 0x{:x}: UDP route to {:?} not found",
                sender.remote_handle().as_u64(),
                remote_addr
            );
            return Err(ErrorKind::NetworkUnreachable.into());
        };

        let local_addr = SocketAddr::new(local_ip_addr, 0);
        Self::udp_bind_on_device(runtime, msg, sender, local_addr, local_ip_addr, device_idx).await
    }

    pub async fn udp_bind(
        runtime: &NetRuntime,
        msg: moto_sdk::ipc::io_channel::Msg,
        sender: &ClientSender,
    ) -> std::io::Result<()> {
        let requested = api_net::get_socket_addr(&msg.payload);
        if msg.flags & !api_net::UDP_BIND_PHYSICAL_TRANSPORT != 0 {
            return Err(ErrorKind::InvalidInput.into());
        }
        let physical_transport = msg.flags & api_net::UDP_BIND_PHYSICAL_TRANSPORT != 0;
        if physical_transport && requested.ip().is_unspecified() {
            return Err(ErrorKind::InvalidInput.into());
        }
        let (bind_ip, repr_ip, device_idx) = if requested.ip().is_unspecified() {
            let inner = runtime.inner.borrow();
            let mut selected: Option<((bool, u8), std::net::IpAddr, usize)> = None;
            for (device_idx, device) in inner.devices.iter() {
                if device.is_packet() {
                    continue;
                }
                if let Some((score, ip_addr)) = device.representative_udp_ip(requested.is_ipv4())
                    && selected.is_none_or(|(best, _, _)| score > best)
                {
                    selected = Some((score, ip_addr, device_idx));
                }
            }
            let (_, repr_ip, device_idx) = selected.ok_or(ErrorKind::InvalidInput)?;
            (requested.ip(), repr_ip, device_idx)
        } else {
            let ip_addr = requested.ip();
            let Some(device_idx) = runtime.inner.borrow().ip_addresses.get(&ip_addr).copied()
            else {
                #[cfg(debug_assertions)]
                log::debug!("IP addr {ip_addr:?} not found");
                return Err(ErrorKind::InvalidInput.into());
            };
            (ip_addr, ip_addr, device_idx)
        };

        if physical_transport {
            let inner = runtime.inner.borrow();
            let device = &inner.devices[device_idx];
            if !device.is_external() || device.is_packet() {
                return Err(ErrorKind::InvalidInput.into());
            }
        }

        let bind_addr = SocketAddr::new(bind_ip, requested.port());
        Self::udp_bind_on_device(runtime, msg, sender, bind_addr, repr_ip, device_idx).await
    }

    async fn udp_bind_on_device(
        runtime: &NetRuntime,
        msg: moto_sdk::ipc::io_channel::Msg,
        sender: &ClientSender,
        mut bind_addr: SocketAddr,
        repr_ip: std::net::IpAddr,
        device_idx: usize,
    ) -> std::io::Result<()> {
        // The single socket-creating UDP path, covering both bind entry points.
        let subchannel_idx = msg.payload.args_8()[23];
        if subchannel_idx >= api_net::IO_SUBCHANNELS {
            return Err(ErrorKind::InvalidInput.into());
        }
        let subchannel_mask = api_net::io_subchannel_mask(subchannel_idx);
        let mut runtime_mut = runtime.inner.borrow_mut();
        let mut resp = msg;

        if bind_addr.port() == 0 {
            let bind_ip = bind_addr.ip();
            let Some(local_port) = runtime_mut.devices[device_idx].get_ephemeral_udp_port(&bind_ip)
            else {
                log::warn!("get_ephemeral_udp_port({bind_ip:?}) failed");
                return Err(ErrorKind::OutOfMemory.into());
            };
            bind_addr.set_port(local_port);
        }

        let repr_addr = SocketAddr::new(repr_ip, bind_addr.port());
        api_net::put_socket_addr(&mut resp.payload, &repr_addr);

        runtime_mut.devices[device_idx].add_udp_addr_in_use(bind_addr)?;
        drop(runtime_mut);

        let udp_socket = match Self::create_udp_socket(
            runtime,
            device_idx,
            bind_addr,
            sender.clone(),
            subchannel_mask,
            msg.flags & api_net::UDP_BIND_PHYSICAL_TRANSPORT != 0,
        ) {
            Ok(socket) => socket,
            Err(err) => {
                runtime.inner.borrow_mut().devices[device_idx].remove_udp_addr_in_use(&bind_addr);
                return Err(err);
            }
        };

        let socket_id = udp_socket.borrow().socket_id();
        let weak_socket = Rc::downgrade(&udp_socket);

        runtime
            .stats
            .udp_sockets
            .set(runtime.stats.udp_sockets.get() + 1);
        runtime
            .stats
            .total_udp_sockets
            .set(runtime.stats.total_udp_sockets.get() + 1);

        #[cfg(debug_assertions)]
        log::debug!(
            "new udp socket 0x{socket_id:x} on {:?}, conn: 0x{:x}",
            bind_addr,
            sender.remote_handle().as_u64()
        );

        resp.handle = socket_id;
        resp.status = moto_rt::E_OK;
        if Self::publish_ip_socket(udp_socket, resp).await {
            Self::spawn_udp_rx_task(weak_socket);
        }

        Ok(())
    }

    /// Reclaim the io page of a TX request that cannot be delivered, and
    /// answer nothing.
    ///
    /// A UDP TX is fire-and-forget (`msg.id` is always zero), so the client
    /// has no waiter for it; echoing an error reply holding the page index
    /// reclaimed here would make the client free the same page a second time
    /// through its orphan handler, or -- if it still has the socket --
    /// mistake the reply for an inbound datagram. An empty datagram carries no
    /// page at all, so the size field, not the page index, decides whether
    /// there is one.
    fn drop_undeliverable_udp_tx(
        runtime: &NetRuntime,
        msg: &moto_sdk::ipc::io_channel::Msg,
        sender: &moto_sdk::ipc::io_channel::Sender,
    ) {
        if msg.payload.args_16()[10] != 0 {
            let _io_page = sender.get_remote_page(msg.payload.shared_pages()[11]);
        }
        runtime
            .stats
            .udp_tx_dropped
            .set(runtime.stats.udp_tx_dropped.get() + 1);
    }

    /// Consume fragments in channel order. Return only the socket ID when
    /// an ack is owed so a blocked reply cannot keep the socket alive.
    pub fn udp_tx(
        runtime: &NetRuntime,
        msg: moto_sdk::ipc::io_channel::Msg,
        sender: &moto_sdk::ipc::io_channel::Sender,
    ) -> Option<u64> {
        let socket_id = msg.handle;

        let Some(socket) = runtime.inner.borrow().sockets.get(&socket_id).cloned() else {
            log::debug!("UDP TX: no socket 0x{socket_id:x}");
            Self::drop_undeliverable_udp_tx(runtime, &msg, sender);
            return None;
        };

        let mut socket_ref = socket.borrow_mut();
        let socket_mut = &mut *socket_ref;
        let Self { base, state } = socket_mut;

        if base.client_handle() != sender.remote_handle() {
            log::debug!("UDP TX: wrong client for socket");
            Self::drop_undeliverable_udp_tx(runtime, &msg, sender);
            return None;
        }

        #[allow(irrefutable_let_patterns)]
        let SocketState::Udp(udp_state) = state else {
            log::debug!("UDP TX: bad socket kind");
            Self::drop_undeliverable_udp_tx(runtime, &msg, sender);
            return None;
        };

        let fragment_id = msg.payload.args_16()[9];
        let fragment_size = msg.payload.args_16()[10];
        let admission_dropped = match udp_state.tx_queue.push_back(msg, |idx| {
            sender.get_remote_page(idx).map_err(|err| err.into())
        }) {
            Ok(dropped) => dropped,
            Err(_) => {
                if let Ok(pid) = moto_sys::SysObj::get_pid(sender.remote_handle()) {
                    log::info!("Killing process 0x{:x} due to bad UDP fragment", pid);
                } else {
                    log::warn!("UDP TX: can't determine client PID.");
                };
                let _ = moto_sys::SysCpu::kill_remote(sender.remote_handle());
                return None;
            }
        };

        if admission_dropped {
            runtime
                .stats
                .udp_tx_admission_drops
                .set(runtime.stats.udp_tx_admission_drops.get() + 1);
        }

        let mut need_udp_tx_ack = fragment_id != 0 || (admission_dropped && fragment_size != 0);

        let mut inner_ref = runtime.inner.borrow_mut();
        let inner = &mut *inner_ref;
        let device_idx = base.ip_backend().device_idx;
        let bind_addr = base.ip_backend().local_addr;

        loop {
            let Ok(datagram) = udp_state.tx_queue.next_datagram() else {
                if let Ok(pid) = moto_sys::SysObj::get_pid(sender.remote_handle()) {
                    log::info!("Killing process 0x{:x} due to bad UDP fragment", pid);
                } else {
                    log::warn!("UDP TX: can't determine client PID.");
                };
                let _ = moto_sys::SysCpu::kill_remote(sender.remote_handle());
                return None;
            };

            let Some(datagram) = datagram else {
                break;
            };

            let (src_ip, local_device) = match resolve_udp_peer_source(
                inner,
                device_idx,
                bind_addr,
                udp_state.physical_transport,
                datagram.addr,
            ) {
                UdpPeerRoute::Selected {
                    src_ip,
                    local_device,
                } => (src_ip, local_device),
                UdpPeerRoute::BoundaryBlocked => {
                    need_udp_tx_ack |= !datagram.slice().is_empty();
                    runtime
                        .stats
                        .udp_tx_boundary_drops
                        .set(runtime.stats.udp_tx_boundary_drops.get() + 1);
                    continue;
                }
                UdpPeerRoute::NoSource => {
                    need_udp_tx_ack |= !datagram.slice().is_empty();
                    runtime
                        .stats
                        .udp_tx_unreachable_drops
                        .set(runtime.stats.udp_tx_unreachable_drops.get() + 1);
                    log::debug!("Cannot select owned UDP source for {:?}.", datagram.addr);
                    continue;
                }
                UdpPeerRoute::InvalidPeer => {
                    need_udp_tx_ack |= !datagram.slice().is_empty();
                    log::debug!("Cannot send UDP packet to {:?}.", datagram.addr);
                    continue;
                }
            };
            let result = if let Some(index) = local_device {
                inner.devices[index].sockets.udp_deliver_local(
                    SocketAddr::new(src_ip, bind_addr.port()).into(),
                    datagram.addr.into(),
                    datagram.slice(),
                )
            } else {
                let meta = moto_netstack::socket::udp::UdpMetadata {
                    endpoint: datagram.addr.into(),
                    local_address: Some(src_ip.into()),
                    meta: Default::default(),
                };
                inner.devices[device_idx]
                    .sockets
                    .get_mut::<moto_netstack::socket::udp::Socket>(
                        base.ip_backend().handle(base.socket_id),
                    )
                    .send_slice(datagram.slice(), meta)
            };
            if let Err(err) = result {
                match err {
                    moto_netstack::socket::udp::SendError::Unaddressable => {
                        need_udp_tx_ack |= !datagram.slice().is_empty();
                        log::debug!("Cannot send UDP packet to {:?}.", datagram.addr);
                        // TODO: do we need to notify the user?
                        continue;
                    }
                    moto_netstack::socket::udp::SendError::BufferFull => {
                        need_udp_tx_ack |= !datagram.slice().is_empty();
                        runtime
                            .stats
                            .udp_tx_buffer_full_drops
                            .set(runtime.stats.udp_tx_buffer_full_drops.get() + 1);
                        log::debug!("dropping UDP datagram: netstack TX buffer full");
                    }
                }
            } else {
                need_udp_tx_ack = true;
                log::debug!(
                    "UDP: socket 0x{:x} sent {} bytes to {:?}",
                    u64::from(socket_id),
                    datagram.slice().len(),
                    datagram.addr
                );
                if local_device.is_none() {
                    base.ip_backend().device_notify.notify_one();
                }
            }
        }

        need_udp_tx_ack.then_some(socket_id)
    }

    pub async fn udp_getsockopt(
        runtime: &NetRuntime,
        msg: moto_sdk::ipc::io_channel::Msg,
        sender: &moto_sdk::ipc::io_channel::Sender,
    ) -> std::io::Result<()> {
        let resp = {
            let socket_id = msg.handle;
            let Some(moto_socket) = runtime.inner.borrow().sockets.get(&socket_id).cloned() else {
                return Err(ErrorKind::NotFound.into());
            };

            let (device_idx, bind_addr, physical_transport) = {
                let socket_ref = moto_socket.borrow();
                if socket_ref.base.client_handle() != sender.remote_handle() {
                    return Err(ErrorKind::NotFound.into());
                }
                let SocketState::Udp(udp_state) = &socket_ref.state else {
                    return Err(ErrorKind::InvalidData.into());
                };
                (
                    socket_ref.base.ip_backend().device_idx,
                    socket_ref.base.ip_backend().local_addr,
                    udp_state.physical_transport,
                )
            };

            let mut resp = msg;
            match msg.payload.args_64()[0] {
                api_net::UDP_OPTION_TTL => {
                    let ttl = Self::with_udp_netstack_socket(
                        &moto_socket,
                        |_socket_id, netstack_socket, _state| {
                            netstack_socket.hop_limit().unwrap_or(64)
                        },
                    );
                    resp.payload.args_32_mut()[0] = ttl as u32;
                }
                api_net::UDP_OPTION_LOCAL_ADDR => {
                    let peer = api_net::decode_udp_get_local_addr_peer(&msg)
                        .map_err(|_| std::io::Error::from(ErrorKind::InvalidInput))?;
                    let resolved = resolve_udp_local_addr(
                        &runtime.inner.borrow(),
                        device_idx,
                        bind_addr,
                        physical_transport,
                        peer,
                    );
                    resp.flags = 0;
                    resp.payload = moto_sdk::ipc::io_channel::Payload::new_zeroed();
                    api_net::put_socket_addr(&mut resp.payload, &resolved);
                }
                _ => return Err(ErrorKind::InvalidInput.into()),
            }
            resp.status = moto_rt::E_OK;
            resp
        };
        let _ = sender.send(resp).await;
        Ok(())
    }

    pub async fn udp_setsockopt(
        runtime: &NetRuntime,
        msg: moto_sdk::ipc::io_channel::Msg,
        sender: &moto_sdk::ipc::io_channel::Sender,
    ) -> std::io::Result<()> {
        let socket_id = msg.handle;
        let Some(moto_socket) = runtime.inner.borrow().sockets.get(&socket_id).cloned() else {
            return Err(ErrorKind::NotFound.into());
        };

        {
            let socket_ref = moto_socket.borrow();
            if socket_ref.base.client_handle() != sender.remote_handle() {
                return Err(ErrorKind::NotFound.into());
            }
            if !matches!(socket_ref.state, SocketState::Udp(_)) {
                return Err(ErrorKind::InvalidData.into());
            }
        }

        if msg.payload.args_64()[0] != api_net::UDP_OPTION_TTL {
            return Err(ErrorKind::InvalidInput.into());
        }
        let ttl = msg.payload.args_32()[2];
        if ttl == 0 || ttl > u8::MAX as u32 {
            return Err(ErrorKind::InvalidInput.into());
        }

        Self::with_udp_netstack_socket(&moto_socket, |_socket_id, netstack_socket, _state| {
            netstack_socket.set_hop_limit(Some(ttl as u8));
        });
        let mut resp = msg;
        resp.status = moto_rt::E_OK;
        core::mem::drop(moto_socket); // Not held across the await; see `udp_rx`.
        let _ = sender.send(resp).await;
        Ok(())
    }

    pub fn udp_socket_drop(
        runtime: &NetRuntime,
        msg: moto_sdk::ipc::io_channel::Msg,
        sender: &moto_sdk::ipc::io_channel::Sender,
    ) -> std::io::Result<()> {
        let socket_id = msg.handle;

        let Some(moto_socket) = runtime.inner.borrow().sockets.get(&socket_id).cloned() else {
            return Err(ErrorKind::NotFound.into());
        };

        {
            let socket_ref = moto_socket.borrow();
            let Self { base, state } = &*socket_ref;

            if base.client_handle() != sender.remote_handle() {
                log::debug!("UDP Drop: wrong client for socket");
                return Err(ErrorKind::NotFound.into());
            }

            #[allow(irrefutable_let_patterns)]
            let SocketState::Udp(_) = state else {
                log::debug!("UDP Drop: bad socket kind");
                return Err(ErrorKind::InvalidInput.into());
            };
        }

        // UDP sockets are simple: just drop. TCP sockets may linger, which is a pain...
        {
            let mut runtime_ref = runtime.inner.borrow_mut();
            assert!(
                runtime_ref
                    .clients
                    .get_mut(&sender.remote_handle())
                    .unwrap()
                    .sockets
                    .remove(&socket_id)
            );

            runtime_ref.sockets.remove(&socket_id);
        }

        // `sockets` is the only lasting owner, so the removal above must leave
        // this clone the last one: the address is free once this message has
        // been handled only because `MotoSocket::drop` runs as it dies.
        #[cfg(debug_assertions)]
        assert_eq!(
            1,
            Rc::strong_count(&moto_socket),
            "udp socket 0x{socket_id:x}: a live reference defers its release"
        );

        Ok(())
    }
}
