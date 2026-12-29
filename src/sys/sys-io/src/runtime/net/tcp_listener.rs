use super::socket::MotoSocket;
use crate::runtime::channel_budget::ClientSender;
use moto_sys::SysHandle;
use std::{
    cell::RefCell,
    collections::VecDeque,
    io::ErrorKind,
    net::{IpAddr, SocketAddr},
    rc::Rc,
};

const MAX_NUM_LISTENING_SOCKETS: usize = 32;
const MAX_PENDING_ACCEPTS: usize = 1024;

type PendingSocket = (u64, SocketAddr);
type PendingAccept = (moto_sdk::ipc::io_channel::Msg, ClientSender);

#[derive(Clone, Copy)]
struct BoundEndpoint {
    endpoint: SocketAddr,
    device_idx: usize,
    stats_id: u64,
}

pub(crate) struct TcpListener {
    listener_id: u64,
    runtime: super::NetRuntime,

    // What the user gave us, with one caveat:
    // - either a fully specified IPADDR:PORT,
    // - or a family-specific unspecified address and fixed port.
    // - or, if the user gave us IPADDR:0, this will have IPADDR:EPHEMERAL_PORT.
    socket_addr: SocketAddr,
    client_sender: ClientSender,

    // If listener::accept() is called first, its sqe will be added
    // to pending_accepts.
    pending_accepts: VecDeque<PendingAccept>,

    // Connected sockets promoted by ListenTable waiting for accept().
    pending_sockets: VecDeque<PendingSocket>,

    // Only present if the IP addr is specified. Which means that
    // in multi-device listeners this value is None.
    ephemeral_tcp_port: Option<Rc<super::EphemeralTcpPort>>,

    // All specific IPs this listener listens on, with their devices and `ss` ids.
    listening_on: Vec<BoundEndpoint>,

    // Will be applied to all new handshakes via TcpListenConfig.
    ttl: u8,

    // Buffer sizes applied to new passive handshakes via TcpListenConfig.
    buffer_sizes: super::socket::tcp::TcpBufferSizes,
}

impl Drop for TcpListener {
    fn drop(&mut self) {
        assert!(
            self.pending_accepts.is_empty()
                && self.pending_sockets.is_empty()
                && self.listening_on.is_empty()
        );
    }
}

impl TcpListener {
    pub(super) fn client_sender(&self) -> &ClientSender {
        &self.client_sender
    }

    pub(super) fn ephemeral_port(&self) -> Option<Rc<super::EphemeralTcpPort>> {
        self.ephemeral_tcp_port.clone()
    }

    pub(super) fn listens_on(&self, socket_addr: SocketAddr, device_idx: usize) -> bool {
        self.listening_on
            .iter()
            .any(|bound| bound.endpoint == socket_addr && bound.device_idx == device_idx)
    }

    pub(super) fn accepts_address(&self, address: IpAddr) -> bool {
        let bound = self.socket_addr.ip();
        (bound.is_unspecified() && bound.is_ipv4() == address.is_ipv4()) || bound == address
    }

    pub(crate) fn has_device(&self, device_idx: usize) -> bool {
        self.listening_on
            .iter()
            .any(|bound| bound.device_idx == device_idx)
    }

    pub(super) fn sync_accept_budgets(&self) {
        if self.listening_on.is_empty() {
            return;
        }
        let mut inner = self.runtime.inner.borrow_mut();
        self.sync_accept_budgets_locked(&mut inner);
    }

    fn sync_accept_budgets_locked(&self, inner: &mut super::NetRuntimeInner) {
        let waiting = self.pending_accepts.len();
        let rem = self
            .runtime
            .completed
            .remaining_for_listener(self.listener_id);
        for bound in &self.listening_on {
            if let Some(device) = inner.devices.get_mut(bound.device_idx) {
                device
                    .iface
                    .set_tcp_listener_accept_budgets(self.listener_id, waiting, rem);
            }
        }
    }

    pub(super) fn purge_pending_accepts_for(&mut self, conn_id: SysHandle) {
        let before = self.pending_accepts.len();
        self.pending_accepts
            .retain(|(_, sender)| sender.remote_handle() != conn_id);
        if self.pending_accepts.len() != before {
            self.sync_accept_budgets();
        }
    }

    pub(super) fn port(&self) -> u16 {
        self.socket_addr.port()
    }

    pub(super) fn stats_snapshot(&self) -> (u64, SysHandle, Vec<(u64, usize, SocketAddr)>) {
        let endpoints = self
            .listening_on
            .iter()
            .map(|bound| (bound.stats_id, bound.device_idx, bound.endpoint))
            .collect();
        (
            self.listener_id,
            self.client_sender.remote_handle(),
            endpoints,
        )
    }

    fn build_listen_config(
        ttl: u8,
        buffer_sizes: super::socket::tcp::TcpBufferSizes,
    ) -> moto_netstack::iface::TcpListenConfig {
        moto_netstack::iface::TcpListenConfig {
            rx_capacity: buffer_sizes.rx,
            tx_capacity: buffer_sizes.tx,
            hop_limit: ttl,
            nagle: false,
            ack_delay: Some(moto_netstack::time::Duration::from_millis(10)),
            keep_alive: Some(moto_netstack::time::Duration::from_millis(20_000)),
            timeout: Some(moto_netstack::time::Duration::from_millis(300_000)),
        }
    }

    fn listen_config(&self) -> moto_netstack::iface::TcpListenConfig {
        Self::build_listen_config(self.ttl, self.buffer_sizes)
    }

    /// Registration must fail if an expanded endpoint cannot be constructed;
    /// the caller rolls back every endpoint belonging to the new device.
    pub(super) fn try_add_address(
        this: &Rc<RefCell<Self>>,
        address: IpAddr,
        device_idx: usize,
    ) -> std::io::Result<()> {
        let mut listener = this.borrow_mut();
        if !listener.accepts_address(address) {
            return Ok(());
        }
        if !listener
            .runtime
            .client_is_active(listener.client_sender.remote_handle())
        {
            return Err(ErrorKind::NotConnected.into());
        }
        let endpoint = SocketAddr::new(address, listener.socket_addr.port());
        if listener.listens_on(endpoint, device_idx) {
            return Ok(());
        }
        listener
            .listening_on
            .try_reserve(1)
            .map_err(|_| ErrorKind::OutOfMemory)?;
        let cfg = listener.listen_config();
        let waiting = listener.pending_accepts.len();
        let rem = listener
            .runtime
            .completed
            .remaining_for_listener(listener.listener_id);
        let stats_id = {
            let mut inner = listener.runtime.inner.borrow_mut();
            let device = &mut inner.devices[device_idx];
            device
                .iface
                .tcp_listen(listener.listener_id, endpoint, cfg)
                .map_err(|_| ErrorKind::AddrInUse)?;
            device
                .iface
                .set_tcp_listener_accept_budgets(listener.listener_id, waiting, rem);
            inner.next_socket_id()
        };
        listener.listening_on.push(BoundEndpoint {
            endpoint,
            device_idx,
            stats_id,
        });
        listener
            .runtime
            .stats
            .tcp_listening_sockets
            .set(listener.runtime.stats.tcp_listening_sockets.get() + 1);
        Ok(())
    }

    pub(super) fn add_address(this: &Rc<RefCell<Self>>, address: IpAddr, device_idx: usize) {
        let mut listener = this.borrow_mut();
        let endpoint = SocketAddr::new(address, listener.socket_addr.port());
        if !listener.accepts_address(address)
            || listener.listens_on(endpoint, device_idx)
            || !listener
                .runtime
                .client_is_active(listener.client_sender.remote_handle())
        {
            return;
        }
        let cfg = listener.listen_config();
        let waiting = listener.pending_accepts.len();
        let rem = listener
            .runtime
            .completed
            .remaining_for_listener(listener.listener_id);
        let stats_id = {
            let mut inner = listener.runtime.inner.borrow_mut();
            let Some(device) = inner.devices.get_mut(device_idx) else {
                return;
            };
            if device
                .iface
                .tcp_listen(listener.listener_id, endpoint, cfg)
                .is_err()
            {
                return;
            }
            device
                .iface
                .set_tcp_listener_accept_budgets(listener.listener_id, waiting, rem);
            inner.next_socket_id()
        };
        listener.listening_on.push(BoundEndpoint {
            endpoint,
            device_idx,
            stats_id,
        });
        listener
            .runtime
            .stats
            .tcp_listening_sockets
            .set(listener.runtime.stats.tcp_listening_sockets.get() + 1);
    }

    pub(super) fn remove_address(this: &Rc<RefCell<Self>>, address: IpAddr, device_idx: usize) {
        let mut listener = this.borrow_mut();
        let endpoint = SocketAddr::new(address, listener.socket_addr.port());
        let Some(position) = listener
            .listening_on
            .iter()
            .position(|bound| bound.endpoint == endpoint && bound.device_idx == device_idx)
        else {
            return;
        };
        listener.listening_on.swap_remove(position);
        let mut inner = listener.runtime.inner.borrow_mut();
        if inner.devices[device_idx]
            .iface
            .tcp_unlisten_endpoint(endpoint)
        {
            listener
                .runtime
                .stats
                .tcp_listening_sockets
                .set(listener.runtime.stats.tcp_listening_sockets.get() - 1);
        }
        inner.devices[device_idx].device_runtime_notify.notify_one();
    }

    pub(super) fn detach_device(
        this: &Rc<RefCell<Self>>,
        device_idx: usize,
        detach_listener: bool,
    ) -> VecDeque<PendingAccept> {
        let mut listener = this.borrow_mut();
        let runtime = listener.runtime.clone();
        let before = listener.pending_sockets.len();
        listener.pending_sockets.retain(|(socket_id, _)| {
            runtime
                .inner
                .borrow()
                .sockets
                .get(socket_id)
                .is_some_and(|socket| socket.borrow().device_index() != Some(device_idx))
        });
        for _ in listener.pending_sockets.len()..before {
            runtime.completed.release(listener.listener_id);
        }
        if !detach_listener
            || listener.socket_addr.ip().is_unspecified()
            || !listener.listening_on.is_empty()
        {
            if listener.pending_sockets.len() != before {
                listener.sync_accept_budgets();
            }
            return VecDeque::new();
        }

        // Address hooks have already unregistered this listener's endpoints.
        let mut inner = runtime.inner.borrow_mut();
        inner.tcp_listeners.remove(&listener.listener_id);
        if let Some(client) = inner
            .clients
            .get_mut(&listener.client_sender.remote_handle())
        {
            client.tcp_listeners.remove(&listener.listener_id);
        }
        listener.take_all_pending_accepts(&mut inner)
    }

    // Called on conn drop or explicit listener drop.
    pub(super) async fn hard_reset(this: Rc<RefCell<Self>>) {
        let (runtime, socket_ids, pending_accepts) = {
            let mut listener = this.borrow_mut();
            let runtime = listener.runtime.clone();
            let pending_accepts = {
                let mut inner = runtime.inner.borrow_mut();
                listener.unregister_endpoints_locked(&mut inner);
                listener.take_all_pending_accepts(&mut inner)
            };
            let mut socket_ids = Vec::with_capacity(listener.pending_sockets.len());
            while let Some((socket_id, _)) = listener.pop_pending_socket() {
                socket_ids.push(socket_id);
            }
            (runtime, socket_ids, pending_accepts)
        };
        drop(this);
        for socket_id in socket_ids {
            let maybe_socket = runtime.inner.borrow().sockets.get(&socket_id).cloned();
            if let Some(moto_socket) = maybe_socket {
                MotoSocket::drop_tcp_socket(moto_socket);
            }
        }
        Self::cancel_pending_accepts(pending_accepts).await;
    }

    pub(super) async fn cancel_pending_accepts(mut pending: VecDeque<PendingAccept>) {
        while let Some((mut msg, client)) = pending.pop_front() {
            msg.status = moto_rt::E_NOT_CONNECTED;
            let _ = client.send(msg).await;
        }
    }

    fn pop_pending_accept(&mut self) -> Option<PendingAccept> {
        let (msg, sender) = self.pending_accepts.pop_front()?;
        let mut inner = self.runtime.inner.borrow_mut();
        if let Some(client) = inner.clients.get_mut(&sender.remote_handle())
            && let Some(count) = client.accept_listeners.get_mut(&self.listener_id)
        {
            *count -= 1;
            if *count == 0 {
                client.accept_listeners.remove(&self.listener_id);
            }
        }
        self.sync_accept_budgets_locked(&mut inner);
        Some((msg, sender))
    }

    fn take_all_pending_accepts(
        &mut self,
        inner: &mut super::NetRuntimeInner,
    ) -> VecDeque<PendingAccept> {
        let pending = std::mem::take(&mut self.pending_accepts);
        for (_, sender) in &pending {
            if let Some(client) = inner.clients.get_mut(&sender.remote_handle()) {
                client.accept_listeners.remove(&self.listener_id);
            }
        }
        pending
    }

    fn queue_pending_socket(
        &mut self,
        socket: PendingSocket,
        at_front: bool,
    ) -> Result<(), PendingSocket> {
        if !self.runtime.completed.try_admit(self.listener_id) {
            return Err(socket);
        }
        if at_front {
            self.pending_sockets.push_front(socket);
        } else {
            self.pending_sockets.push_back(socket);
        }
        self.sync_accept_budgets();
        Ok(())
    }

    fn pop_pending_socket(&mut self) -> Option<PendingSocket> {
        let socket = self.pending_sockets.pop_front()?;
        self.runtime.completed.release(self.listener_id);
        self.sync_accept_budgets();
        Some(socket)
    }

    fn unregister_endpoints_locked(&mut self, inner: &mut super::NetRuntimeInner) {
        for bound in self.listening_on.drain(..) {
            if inner.devices[bound.device_idx]
                .iface
                .tcp_unlisten_endpoint(bound.endpoint)
            {
                self.runtime
                    .stats
                    .tcp_listening_sockets
                    .set(self.runtime.stats.tcp_listening_sockets.get() - 1);
            }
            inner.devices[bound.device_idx]
                .device_runtime_notify
                .notify_one();
        }
    }

    fn resolve_bind_addresses(
        runtime: &super::NetRuntime,
        socket_addr: &mut SocketAddr,
    ) -> std::io::Result<(
        Vec<(SocketAddr, usize)>,
        Option<Rc<super::EphemeralTcpPort>>,
    )> {
        let mut runtime_mut = runtime.inner.borrow_mut();
        let ip_addr = socket_addr.ip();

        let (l, p) = if ip_addr.is_unspecified() {
            if socket_addr.port() == 0 {
                // We don't allow listening on an unspecified port if the IP is also unspecified.
                return Err(ErrorKind::InvalidInput.into());
            }

            let mut listening_on = Vec::with_capacity(runtime_mut.ip_addresses.len());
            for (addr, device_idx) in &runtime_mut.ip_addresses {
                if addr.is_ipv4() == ip_addr.is_ipv4() {
                    listening_on.push((SocketAddr::new(*addr, socket_addr.port()), *device_idx));
                }
            }
            if listening_on.is_empty() {
                return Err(ErrorKind::InvalidInput.into());
            }

            (listening_on, None)
        } else {
            let device_idx = match runtime_mut.ip_addresses.get(&ip_addr) {
                Some(idx) => *idx,
                None => {
                    #[cfg(debug_assertions)]
                    log::debug!("IP addr {ip_addr:?} not found");
                    return Err(ErrorKind::InvalidInput.into());
                }
            };
            if socket_addr.port() == 0 {
                let ephemeral_tcp_port = runtime_mut
                    .get_ephemeral_tcp_port(runtime, device_idx, ip_addr)
                    .ok_or_else(|| {
                        log::info!("get_ephemeral_port({ip_addr:?}) failed");
                        std::io::Error::from(ErrorKind::OutOfMemory)
                    })?;
                socket_addr.set_port(ephemeral_tcp_port.port);

                (vec![(*socket_addr, device_idx)], Some(ephemeral_tcp_port))
            } else {
                (vec![(*socket_addr, device_idx)], None)
            }
        };

        Ok((l, p))
    }

    async fn unregister_and_drop(runtime: &super::NetRuntime, tcp_listener: Rc<RefCell<Self>>) {
        let (listener_id, remote_handle) = {
            let listener = tcp_listener.borrow();
            (listener.listener_id, listener.client_sender.remote_handle())
        };

        {
            let mut inner = runtime.inner.borrow_mut();
            inner.tcp_listeners.remove(&listener_id);
            if let Some(client) = inner.clients.get_mut(&remote_handle) {
                client.tcp_listeners.remove(&listener_id);
            }
        }

        Self::hard_reset(tcp_listener).await;
    }

    fn prepare_matched_accept(
        this: &Rc<RefCell<Self>>,
        moto_socket: Rc<RefCell<MotoSocket>>,
        remote_addr: SocketAddr,
        mut accept_req: moto_sdk::ipc::io_channel::Msg,
        client_sender: &ClientSender,
    ) -> Option<(Rc<RefCell<MotoSocket>>, moto_sdk::ipc::io_channel::Msg)> {
        let socket_id = moto_socket.borrow().socket_id();
        let registered = {
            let mut socket_ref = moto_socket.borrow_mut();
            if socket_ref.set_client_sender(client_sender) {
                socket_ref
                    .unwrap_tcp_mut()
                    .set_subchannel_mask(accept_req.payload.args_64()[0]);
                true
            } else {
                false
            }
        };
        if !registered {
            log::debug!(
                "Discarding accept for closed connection 0x{:x}.",
                client_sender.remote_handle().as_u64()
            );
            if this
                .borrow_mut()
                .queue_pending_socket((socket_id, remote_addr), true)
                .is_err()
            {
                MotoSocket::drop_tcp_socket(moto_socket);
            }
            return None;
        }

        log::debug!("Incoming TCP conn 0x{socket_id:x} <= {remote_addr:?} accepted.");
        accept_req.handle = socket_id;
        moto_sdk::sys_io::api_net::put_socket_addr(&mut accept_req.payload, &remote_addr);
        accept_req.status = moto_rt::E_OK;
        Some((moto_socket, accept_req))
    }

    /// Synchronously handle a passive connection promoted by `ListenTable`
    /// right after `device.poll()`. Never blocks device polling on a full
    /// client reply ring: falls back to a device task only when `try_send`
    /// reports `NotReady`.
    pub(super) fn on_socket_accepted(
        this: Rc<RefCell<Self>>,
        moto_socket: Rc<RefCell<MotoSocket>>,
    ) {
        let (socket_id, remote_addr, device_idx) = {
            let socket_ref = moto_socket.borrow();
            (
                socket_ref.socket_id(),
                socket_ref.unwrap_tcp().remote_addr().unwrap(),
                socket_ref.device_index().unwrap(),
            )
        };

        log::debug!("TCP Listener: incoming conn {remote_addr:?} on socket 0x{socket_id:x}");

        {
            let mut this_ref = this.borrow_mut();
            if this_ref.pending_accepts.is_empty() {
                if this_ref
                    .queue_pending_socket((socket_id, remote_addr), false)
                    .is_err()
                {
                    drop(this_ref);
                    log::debug!("TCP accept backlog full; resetting socket 0x{socket_id:x}.");
                    MotoSocket::drop_tcp_socket(moto_socket);
                }
                return;
            }
        }

        if !MotoSocket::admit_accepted_tcp_rings(&moto_socket) {
            this.borrow().sync_accept_budgets();
            drop(this);
            MotoSocket::drop_tcp_socket(moto_socket);
            return;
        }

        let (accept_req, client_sender) = this
            .borrow_mut()
            .pop_pending_accept()
            .expect("pending_accepts emptied across synchronous ring admission");

        if let Some((moto_socket, resp)) = Self::prepare_matched_accept(
            &this,
            moto_socket,
            remote_addr,
            accept_req,
            &client_sender,
        ) {
            let runtime = this.borrow().runtime.clone();
            drop(this);
            let weak = Rc::downgrade(&moto_socket);
            match MotoSocket::try_publish_ip_socket(&moto_socket, resp) {
                Ok(true) => MotoSocket::spawn_tcp_read_task(&runtime, device_idx, weak),
                Ok(false) => MotoSocket::drop_tcp_socket(moto_socket),
                Err(resp) => {
                    let publish = MotoSocket::defer_publish_ip_socket(moto_socket, resp);
                    let task_runtime = runtime.clone();
                    runtime.spawn_device_task(device_idx, async move {
                        if publish.await {
                            MotoSocket::spawn_tcp_read_task(&task_runtime, device_idx, weak);
                        } else if let Some(moto_socket) = weak.upgrade() {
                            MotoSocket::drop_tcp_socket(moto_socket);
                        }
                    });
                }
            }
        }
    }

    /* ----------------------------------- API calls ------------------------------------ */
    pub(crate) async fn bind(
        runtime: &super::NetRuntime,
        msg: moto_sdk::ipc::io_channel::Msg,
        client_sender: &ClientSender,
    ) -> std::io::Result<()> {
        let mut resp = msg;
        let mut socket_addr = moto_sdk::sys_io::api_net::get_socket_addr(&msg.payload);

        let (listening_on, ephemeral_tcp_port) =
            Self::resolve_bind_addresses(runtime, &mut socket_addr)?;

        if ephemeral_tcp_port.is_some() {
            moto_sdk::sys_io::api_net::put_socket_addr(&mut resp.payload, &socket_addr);
        }

        if msg.flags as usize > MAX_NUM_LISTENING_SOCKETS {
            return Err(ErrorKind::InvalidInput.into());
        }

        let listener_id = {
            let mut runtime_mut = runtime.inner.borrow_mut();

            let overlaps_existing = listening_on.iter().any(|(addr, device_idx)| {
                runtime_mut
                    .tcp_listeners
                    .values()
                    .any(|listener| listener.borrow().listens_on(*addr, *device_idx))
            });
            if overlaps_existing {
                return Err(ErrorKind::AddrInUse.into());
            }

            let listener_id = runtime_mut.next_socket_id();
            let ttl = 64; // https://www.iana.org/assignments/ip-parameters/ip-parameters.xhtml
            let buffer_sizes = super::socket::tcp::TcpBufferSizes::from_payload(&msg.payload);
            let listen_cfg = Self::build_listen_config(ttl, buffer_sizes);
            let rem = runtime.completed.remaining_for_listener(listener_id);

            let mut bound_endpoints: Vec<BoundEndpoint> = Vec::with_capacity(listening_on.len());
            for (addr, device_idx) in listening_on {
                if runtime_mut.devices[device_idx]
                    .iface
                    .tcp_listen(listener_id, addr, listen_cfg)
                    .is_err()
                {
                    for prev in bound_endpoints {
                        if runtime_mut.devices[prev.device_idx]
                            .iface
                            .tcp_unlisten_endpoint(prev.endpoint)
                        {
                            runtime
                                .stats
                                .tcp_listening_sockets
                                .set(runtime.stats.tcp_listening_sockets.get() - 1);
                        }
                    }
                    return Err(ErrorKind::AddrInUse.into());
                }
                runtime_mut.devices[device_idx]
                    .iface
                    .set_tcp_listener_accept_budgets(listener_id, 0, rem);
                let stats_id = runtime_mut.next_socket_id();
                runtime
                    .stats
                    .tcp_listening_sockets
                    .set(runtime.stats.tcp_listening_sockets.get() + 1);
                bound_endpoints.push(BoundEndpoint {
                    endpoint: addr,
                    device_idx,
                    stats_id,
                });
            }

            let listener = Rc::new(RefCell::new(TcpListener {
                listener_id,
                runtime: runtime.clone(),
                socket_addr,
                client_sender: client_sender.clone(),
                pending_accepts: Default::default(),
                pending_sockets: Default::default(),
                ephemeral_tcp_port,
                listening_on: bound_endpoints,
                ttl,
                buffer_sizes,
            }));

            runtime_mut
                .tcp_listeners
                .insert(listener_id, listener.clone());
            assert!(
                runtime_mut
                    .clients
                    .get_mut(&client_sender.remote_handle())
                    .unwrap()
                    .tcp_listeners
                    .insert(listener_id)
            );
            listener_id
        };

        #[cfg(debug_assertions)]
        log::debug!(
            "sys-io: new tcp listener on {:?}, conn: 0x{:x}",
            socket_addr,
            client_sender.remote_handle().as_u64()
        );

        resp.handle = listener_id;
        resp.status = moto_rt::E_OK;
        let _ = client_sender.send(resp).await;

        Ok(())
    }

    /// Refuse a request that arrives on a channel other than the one the
    /// listener was created on, unless both belong to the same process.
    ///
    /// A pid that cannot be read is refused rather than trusted, and that is
    /// the ordinary case here, not a corrupt one: `get_pid` answers
    /// `BadHandle` once a client's connection is torn down, which any request
    /// still queued in shared memory can race. Every accept takes this path,
    /// because each one is posted on a freshly reserved channel, so the two
    /// handles always differ.
    fn check_same_process(
        tcp_listener: &Rc<RefCell<Self>>,
        sender: &moto_sdk::ipc::io_channel::Sender,
        what: &str,
        listener_id: u64,
    ) -> std::io::Result<()> {
        let listener_handle = tcp_listener.borrow().client_sender.remote_handle();
        if listener_handle == sender.remote_handle() {
            return Ok(());
        }

        let pids = (
            moto_sys::SysObj::get_pid(listener_handle),
            moto_sys::SysObj::get_pid(sender.remote_handle()),
        );
        if let (Ok(pid1), Ok(pid2)) = pids
            && pid1 == pid2
        {
            return Ok(());
        }

        log::debug!(
            "{what}: refusing listener 0x{listener_id:x}: clients 0x{:x} ({:?}) vs 0x{:x} ({:?})",
            listener_handle.as_u64(),
            pids.0,
            sender.remote_handle().as_u64(),
            pids.1
        );
        Err(ErrorKind::InvalidData.into())
    }

    pub(crate) async fn accept(
        runtime: &super::NetRuntime,
        msg: moto_sdk::ipc::io_channel::Msg,
        sender: &ClientSender,
    ) -> std::io::Result<()> {
        let listener_id = msg.handle;
        let tcp_listener = runtime
            .inner
            .borrow()
            .tcp_listeners
            .get(&listener_id)
            .cloned()
            .ok_or_else(|| {
                log::debug!("TCP listener 0x{listener_id:x} not found.");
                std::io::Error::from(ErrorKind::InvalidData)
            })?;

        Self::check_same_process(&tcp_listener, sender, "Accept", listener_id)?;
        if !runtime.client_is_active(sender.remote_handle()) {
            log::debug!(
                "Discarding accept for closed connection 0x{:x}.",
                sender.remote_handle().as_u64()
            );
            return Ok(());
        }

        loop {
            let Some((socket_id, remote_addr)) = tcp_listener.borrow_mut().pop_pending_socket()
            else {
                break;
            };
            let Some(moto_socket) = runtime.inner.borrow().sockets.get(&socket_id).cloned() else {
                continue;
            };
            if !MotoSocket::admit_accepted_tcp_rings(&moto_socket) {
                MotoSocket::drop_tcp_socket(moto_socket);
                continue;
            }
            if let Some((moto_socket, resp)) =
                Self::prepare_matched_accept(&tcp_listener, moto_socket, remote_addr, msg, sender)
            {
                let device_idx = moto_socket.borrow().device_index().unwrap();
                drop(tcp_listener);
                let weak = Rc::downgrade(&moto_socket);
                if MotoSocket::publish_ip_socket(moto_socket, resp).await {
                    MotoSocket::spawn_tcp_read_task(runtime, device_idx, weak);
                } else if let Some(moto_socket) = weak.upgrade() {
                    MotoSocket::drop_tcp_socket(moto_socket);
                }
            }
            return Ok(());
        }

        log::debug!("Pending accept request for TCP listener 0x{listener_id:x}.");
        let mut listener = tcp_listener.borrow_mut();
        if listener.pending_accepts.len() >= MAX_PENDING_ACCEPTS {
            return Err(ErrorKind::OutOfMemory.into());
        }
        listener
            .pending_accepts
            .try_reserve(1)
            .map_err(|_| ErrorKind::OutOfMemory)?;
        let mut inner = runtime.inner.borrow_mut();
        let Some(client) = inner
            .clients
            .get_mut(&sender.remote_handle())
            .filter(|client| !client.shutting_down)
        else {
            log::debug!(
                "Discarding accept for closed connection 0x{:x}.",
                sender.remote_handle().as_u64()
            );
            return Ok(());
        };
        if !client.accept_listeners.contains_key(&listener_id) {
            client
                .accept_listeners
                .try_reserve(1)
                .map_err(|_| ErrorKind::OutOfMemory)?;
        }
        *client.accept_listeners.entry(listener_id).or_insert(0) += 1;
        listener.pending_accepts.push_back((msg, sender.clone()));
        listener.sync_accept_budgets_locked(&mut inner);

        Ok(())
    }

    pub(super) async fn get_option(
        runtime: &super::NetRuntime,
        msg: moto_sdk::ipc::io_channel::Msg,
        sender: &moto_sdk::ipc::io_channel::Sender,
    ) -> std::io::Result<()> {
        let listener_id = msg.handle;
        let tcp_listener = runtime
            .inner
            .borrow()
            .tcp_listeners
            .get(&listener_id)
            .cloned()
            .ok_or_else(|| {
                log::debug!("TCP listener 0x{listener_id:x} not found.");
                std::io::Error::from(ErrorKind::NotFound)
            })?;

        if tcp_listener.borrow().client_sender.remote_handle() != sender.remote_handle() {
            log::debug!("TCP listener 0x{listener_id:x} not found.");
            return Err(ErrorKind::NotFound.into());
        }

        let options = msg.payload.args_64()[0];
        let mut resp = msg;
        match options {
            moto_sdk::sys_io::api_net::TCP_OPTION_TTL => {
                resp.payload.args_8_mut()[23] = tcp_listener.borrow().ttl;
            }
            moto_sdk::sys_io::api_net::TCP_OPTION_RCVBUF => {
                resp.payload.args_64_mut()[1] = tcp_listener.borrow().buffer_sizes.rx as u64;
            }
            moto_sdk::sys_io::api_net::TCP_OPTION_SNDBUF => {
                resp.payload.args_64_mut()[1] = tcp_listener.borrow().buffer_sizes.tx as u64;
            }
            moto_sdk::sys_io::api_net::TCP_OPTION_ONLY_V6 => {
                if !tcp_listener.borrow().socket_addr.is_ipv6() {
                    return Err(ErrorKind::Unsupported.into());
                }
                resp.payload.args_8_mut()[23] = 1;
            }
            _ => return Err(ErrorKind::InvalidInput.into()),
        }
        resp.status = moto_rt::E_OK;

        let _ = sender.send(resp).await;
        Ok(())
    }

    pub(super) async fn set_option(
        runtime: &super::NetRuntime,
        msg: moto_sdk::ipc::io_channel::Msg,
        sender: &moto_sdk::ipc::io_channel::Sender,
    ) -> std::io::Result<()> {
        let listener_id = msg.handle;
        let tcp_listener = runtime
            .inner
            .borrow()
            .tcp_listeners
            .get(&listener_id)
            .cloned()
            .ok_or_else(|| {
                log::debug!("TCP listener 0x{listener_id:x} not found.");
                std::io::Error::from(ErrorKind::NotFound)
            })?;

        if tcp_listener.borrow().client_sender.remote_handle() != sender.remote_handle() {
            log::debug!("TCP listener 0x{listener_id:x} not found.");
            return Err(ErrorKind::NotFound.into());
        }

        let options = msg.payload.args_64()[0];
        let mut resp = msg;
        let update = {
            let mut listener = tcp_listener.borrow_mut();
            let mut config_changed = false;
            match options {
                moto_sdk::sys_io::api_net::TCP_OPTION_TTL => {
                    let ttl = msg.payload.args_8()[23];
                    if ttl == 0 {
                        return Err(ErrorKind::InvalidInput.into());
                    }
                    listener.ttl = ttl;
                    config_changed = true;
                }
                moto_sdk::sys_io::api_net::TCP_OPTION_RCVBUF => {
                    let bytes =
                        super::socket::tcp::TcpBufferSizes::normalize(msg.payload.args_64()[1]);
                    listener.buffer_sizes.rx = bytes;
                    resp.payload.args_64_mut()[1] = bytes as u64;
                    config_changed = true;
                }
                moto_sdk::sys_io::api_net::TCP_OPTION_SNDBUF => {
                    let bytes =
                        super::socket::tcp::TcpBufferSizes::normalize(msg.payload.args_64()[1]);
                    listener.buffer_sizes.tx = bytes;
                    resp.payload.args_64_mut()[1] = bytes as u64;
                    config_changed = true;
                }
                moto_sdk::sys_io::api_net::TCP_OPTION_ONLY_V6 => {
                    if msg.payload.args_8()[23] > 1 {
                        return Err(ErrorKind::InvalidInput.into());
                    }
                    if !listener.socket_addr.is_ipv6() || msg.payload.args_8()[23] == 0 {
                        return Err(ErrorKind::Unsupported.into());
                    }
                }
                _ => return Err(ErrorKind::InvalidInput.into()),
            }
            config_changed.then(|| {
                (
                    listener.listener_id,
                    listener.listen_config(),
                    listener
                        .listening_on
                        .iter()
                        .map(|bound| bound.device_idx)
                        .collect::<Vec<_>>(),
                )
            })
        };
        if let Some((listener_id, config, devices)) = update {
            let mut inner = runtime.inner.borrow_mut();
            for device_idx in devices {
                inner.devices[device_idx]
                    .iface
                    .tcp_update_listen_config(listener_id, config);
            }
        }
        resp.status = moto_rt::E_OK;

        let _ = sender.send(resp).await;
        Ok(())
    }

    pub(super) async fn drop_from_client(
        runtime: &super::NetRuntime,
        msg: moto_sdk::ipc::io_channel::Msg,
        sender: &moto_sdk::ipc::io_channel::Sender,
    ) -> std::io::Result<()> {
        let listener_id = msg.handle;
        let tcp_listener = runtime
            .inner
            .borrow()
            .tcp_listeners
            .get(&listener_id)
            .cloned()
            .ok_or_else(|| {
                log::debug!("TCP listener 0x{listener_id:x} not found.");
                std::io::Error::from(ErrorKind::InvalidData)
            })?;

        Self::check_same_process(&tcp_listener, sender, "Drop", listener_id)?;

        Self::unregister_and_drop(runtime, tcp_listener).await;

        Ok(())
    }
}
