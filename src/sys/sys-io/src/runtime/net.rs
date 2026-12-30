use ipnetwork::IpNetwork;
use moto_netstack::wire::{IpCidr, IpEndpoint, Ipv4Cidr, Ipv6Cidr};
use moto_sdk::sys_io::api_net::{self, NetCmd};
use moto_sys::SysHandle;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::{
    io::{ErrorKind, Result},
    net::{IpAddr, Ipv4Addr},
    rc::Rc,
};

use crate::runtime::channel_budget;
use crate::runtime::net::socket::MotoSocket;
use crate::util::map_err_into_native;

pub(crate) mod completed;
pub(crate) mod config;
pub(crate) mod device;
pub(crate) mod devices;
pub(crate) mod dhcp;
pub(crate) mod icmp;
pub(crate) mod orphan;
pub(crate) mod packet_device;
mod registration;
pub(crate) mod socket;
pub(crate) mod stats;
pub(crate) mod stream_io;
pub(crate) mod tcp_listener;
pub(crate) mod vsock;

pub(crate) const MAX_IN_FLIGHT: usize = 64;
pub(crate) const INLINE_DATA_YIELD_BUDGET: usize = 32;

// The front entry stays in the queue while its send is parked.
const MAX_PENDING_UDP_ACKS: usize = 1 + MAX_IN_FLIGHT;

#[derive(Default)]
pub(crate) struct UdpAcks {
    queue: Option<Rc<UdpAckQueue>>,
    flusher: Option<moto_sdk::async_runtime::JoinHandle<()>>,
}

#[derive(Default)]
struct UdpAckQueue {
    pending: RefCell<VecDeque<u64>>,
    space: moto_sdk::async_runtime::LocalNotify,
    closed: Cell<bool>,
}

fn udp_tx_ack(handle: u64) -> moto_sdk::ipc::io_channel::Msg {
    let mut ack = moto_sdk::ipc::io_channel::Msg::new();
    ack.command = NetCmd::UdpSocketTxRxAck.as_u16();
    ack.handle = handle;
    ack
}

impl UdpAcks {
    pub(crate) async fn send(&mut self, sender: &channel_budget::ClientSender, handle: u64) {
        if let Some(queue) = &self.queue {
            // Only this dispatcher enqueues. No other task can run between
            // checking capacity and registering the space waiter.
            while queue.pending.borrow().len() == MAX_PENDING_UDP_ACKS {
                queue.space.notified().await;
            }
            if queue.closed.get() {
                return;
            }
            let mut pending = queue.pending.borrow_mut();
            if !pending.is_empty() {
                pending.push_back(handle);
                return;
            }
        }

        let Err(err) = sender.try_send(udp_tx_ack(handle)) else {
            return;
        };
        let queue = self.queue.get_or_insert_with(Rc::default);
        if err != moto_rt::Error::NotReady {
            // The ack was published, but the peer wake failed.
            queue.closed.set(true);
            return;
        }

        queue.pending.borrow_mut().push_back(handle);
        let queue = queue.clone();
        let sender = sender.clone();
        self.flusher = Some(moto_sdk::async_runtime::LocalRuntime::spawn(async move {
            loop {
                let Some(handle) = queue.pending.borrow().front().copied() else {
                    return;
                };
                if sender.send(udp_tx_ack(handle)).await.is_err() {
                    queue.closed.set(true);
                    queue.pending.borrow_mut().clear();
                    queue.space.notify_all();
                    return;
                }
                let was_full = {
                    let mut pending = queue.pending.borrow_mut();
                    let full = pending.len() == MAX_PENDING_UDP_ACKS;
                    pending.pop_front();
                    full
                };
                if was_full {
                    queue.space.notify_all();
                }
            }
        }));
    }
}

pub(crate) struct ClientConnection {
    sender: channel_budget::ClientSender,
    sockets: HashSet<u64>,
    tcp_listeners: HashSet<u64>,
    pub(crate) accept_listeners: HashMap<u64, usize>,
    pub(crate) shutting_down: bool,
    pid: u64,
    /// The peer's capabilities, queried once at admission; they are immutable.
    pub(crate) capabilities: u64,
}

impl Drop for ClientConnection {
    fn drop(&mut self) {
        assert!(self.sockets.is_empty());
        assert!(self.tcp_listeners.is_empty());
        assert!(self.accept_listeners.is_empty());
    }
}

impl ClientConnection {
    pub(crate) fn new(sender: channel_budget::ClientSender, capabilities: u64) -> Self {
        Self {
            sender,
            sockets: HashSet::new(),
            tcp_listeners: HashSet::new(),
            accept_listeners: HashMap::new(),
            shutting_down: false,
            pid: 0,
            capabilities,
        }
    }
}

/// Net Runtime. Contains (owns) sockets, devices, client connections.
/// All of them directly owned (rather than via Rc<RefCell>), as
/// we never hold a reference over .await, and any cross-references
/// happen via Rc<RefCell<NetRuntime>>.
pub(crate) struct NetRuntimeInner {
    pub(crate) id_counter: Arc<AtomicU64>,

    pub(crate) sockets: HashMap<u64, Rc<RefCell<socket::MotoSocket>>>,
    pub(crate) tcp_listeners: HashMap<u64, Rc<RefCell<tcp_listener::TcpListener>>>,

    pub(crate) devices: devices::Devices,

    // IP => Dev idx.
    pub(crate) ip_addresses: HashMap<IpAddr, usize>,
    pub(crate) unreconciled_listeners: bool,

    pub(crate) vsock: vsock::VsockRuntime,

    pub(crate) clients: HashMap<SysHandle, ClientConnection>,
}

impl NetRuntimeInner {
    fn find_route(&self, ip_addr: &IpAddr) -> Option<(usize, IpAddr)> {
        if let Some(device_idx) = self.ip_addresses.get(ip_addr) {
            return Some((*device_idx, *ip_addr));
        }
        config::find_route(
            self.devices
                .iter()
                .map(|(device_idx, device)| (device_idx, device.config())),
            *ip_addr,
        )
    }

    pub(crate) fn udp_route_allowed(&self, device_idx: usize, destination: &IpAddr) -> bool {
        let packet_device = self.devices[device_idx].is_packet();
        let Some((selected, _)) = self.find_route(destination) else {
            return !packet_device;
        };
        selected == device_idx || (!packet_device && !self.devices[selected].is_packet())
    }

    fn next_socket_id(&self) -> u64 {
        self.id_counter.fetch_add(1, Ordering::Relaxed)
    }

    fn get_ephemeral_tcp_port(
        &mut self,
        runtime: &NetRuntime,
        device_idx: usize,
        ip_addr: IpAddr,
    ) -> Option<Rc<EphemeralTcpPort>> {
        let local_port =
            self.devices[device_idx].get_ephemeral_tcp_port(&ip_addr, None, |_| false)?;
        Some(Rc::new(EphemeralTcpPort {
            dev_idx: device_idx,
            port: local_port,
            runtime: runtime.clone(),
        }))
    }
}

#[derive(Clone)]
pub(crate) struct NetRuntime {
    pub(crate) interface_policy: device::InterfacePolicy,
    pub(crate) inner: Rc<RefCell<NetRuntimeInner>>,

    pub(crate) stats: Rc<stats::NetStats>,

    // Bounds established sockets waiting for accept().
    pub(crate) completed: Rc<completed::CompletedBacklog>,

    // Bounds detached pre-TIME-WAIT closing TCP sockets synchronously.
    pub(crate) orphans: Rc<orphan::OrphanQueue>,

    // Reclaim unused filesystem cache blocks when requests observe pressure.
    pub(crate) free_caches: Rc<super::fs::memory::FreeCaches>,

    // DHCP state is published through the mounted filesystem namespace.
    pub(crate) fs: super::fs::RootFs,

    // A fixed temporary filename is safe only while DHCP publications are
    // serialized; each waiter snapshots current state after acquiring.
    pub(crate) dhcp_write_lock: Rc<moto_sdk::async_runtime::LocalMutex<()>>,

    pub(crate) channel_budget: Rc<channel_budget::ChannelBudget>,
}

// A canceled task may still own pages or queues after its socket disappears.
// Count it before spawning, including the interval before its first poll.
struct DeviceTask {
    inner: Rc<RefCell<NetRuntimeInner>>,
    device_idx: usize,
}

impl Drop for DeviceTask {
    fn drop(&mut self) {
        let mut inner = self.inner.borrow_mut();
        inner.devices[self.device_idx].pending_tasks -= 1;
        inner.devices.reap(self.device_idx);
    }
}

impl NetRuntime {
    pub(super) fn reclaim_if_pressured(&self) {
        if !moto_sys::low_memory() {
            return;
        }
        self.free_caches.reclaim();
        if moto_sys::low_memory() {
            self.evict_detached_for_pressure();
        }
    }

    pub(super) fn orphan_has_pending_tx(&self, socket_id: u64, device_idx: usize) -> bool {
        let inner = self.inner.borrow();
        let Some(device) = inner.devices.get(device_idx) else {
            return false;
        };
        inner.sockets.contains_key(&socket_id)
            && device
                .sockets
                .get::<moto_netstack::socket::tcp::Socket>(socket_id.into())
                .send_queue()
                > 0
    }

    pub(super) fn evict_detached_for_pressure(&self) -> bool {
        let mut evicted_any = false;
        let started_low = moto_sys::low_memory();
        for _ in 0..orphan::LOW_MEMORY_ORPHAN_BATCH {
            let Some(socket_id) = self
                .orphans
                .pop_for_pressure(|id, dev| self.orphan_has_pending_tx(id, dev))
            else {
                break;
            };
            self.evict_orphan_socket(socket_id);
            evicted_any = true;
            // Synchronous drop releases netstack rings immediately; stop
            // aborting peers once low-memory pressure clears.
            if started_low && !moto_sys::low_memory() {
                break;
            }
        }
        evicted_any
    }

    pub(super) fn evict_orphan_socket(&self, socket_id: u64) {
        let socket = self.inner.borrow().sockets.get(&socket_id).cloned();
        if let Some(socket) = socket {
            socket.borrow_mut().base.lingering = false;
            socket::MotoSocket::drop_tcp_socket(socket);
        }
    }

    /// Reap every orphan on `device_idx` whose netstack socket is no longer
    /// open (entered `TimeWait` where `Interface::time_wait` owns wire state,
    /// or reached `Closed` via `LastAck`, peer `RST`, peer data, or
    /// `orphan_deadline` expiry into `RstOutbox`).
    pub(super) fn reap_orphans(&self, device_idx: usize) {
        if self.orphans.is_empty() {
            return;
        }
        self.orphans.reap_finished_for_device(
            device_idx,
            |socket_id| {
                let inner = self.inner.borrow();
                let Some(device) = inner.devices.get(device_idx) else {
                    return true;
                };
                !inner.sockets.contains_key(&socket_id)
                    || !device
                        .sockets
                        .get::<moto_netstack::socket::tcp::Socket>(socket_id.into())
                        .is_open()
            },
            |socket_id| self.evict_orphan_socket(socket_id),
        );
    }

    pub(super) fn refresh_tcp_half_open(&self) {
        let count: u64 = self
            .inner
            .borrow()
            .devices
            .iter()
            .map(|(_, device)| device.iface.tcp_half_open_len() as u64)
            .sum();
        self.stats.tcp_half_open.set(count);
    }

    pub(crate) fn sync_tcp_accept_budgets(&self, device_idx: usize) {
        let rem_global = self.completed.remaining_global();
        let mut inner = self.inner.borrow_mut();
        if let Some(device) = inner.devices.get_mut(device_idx) {
            device.iface.set_tcp_accept_budget_global(rem_global);
        }
    }

    fn drain_tcp_accepted(&self, device_idx: usize) {
        loop {
            let accepted = {
                let mut inner = self.inner.borrow_mut();
                let Some(device) = inner.devices.get_mut(device_idx) else {
                    return;
                };
                device.iface.pop_tcp_accepted()
            };
            let Some(accepted) = accepted else {
                return;
            };
            socket::MotoSocket::adopt_accepted_tcp(self, device_idx, accepted);
        }
    }

    pub(crate) fn spawn_device_task(
        &self,
        device_idx: usize,
        task: impl Future<Output = ()> + 'static,
    ) {
        {
            let mut inner = self.inner.borrow_mut();
            let Some(device) = inner.devices.get_mut(device_idx) else {
                return;
            };
            device.pending_tasks += 1;
        }
        let work = DeviceTask {
            inner: self.inner.clone(),
            device_idx,
        };
        // Map keeps the task in place rather than duplicating its storage in
        // another async block, and needs no additional heap allocation.
        moto_sdk::async_runtime::LocalRuntime::spawn(futures::FutureExt::map(task, move |()| {
            drop(work);
        }));
    }

    fn client_is_active(&self, handle: SysHandle) -> bool {
        self.inner
            .borrow()
            .clients
            .get(&handle)
            .is_some_and(|client| !client.shutting_down)
    }

    fn vsock_availability_status(
        &self,
        handle: SysHandle,
        msg: &moto_sdk::ipc::io_channel::Msg,
    ) -> moto_rt::ErrorCode {
        let inner = self.inner.borrow();
        if inner.clients.get(&handle).unwrap().capabilities & moto_sys::caps::CAP_VSOCK == 0 {
            moto_rt::E_NOT_ALLOWED
        } else if msg.handle != 0 || msg.flags != 0 || msg.payload.args_64() != &[0; 3] {
            moto_rt::E_INVALID_ARGUMENT
        } else {
            match inner.vsock.availability() {
                Ok(()) => moto_rt::E_OK,
                Err(error) => error.into(),
            }
        }
    }

    async fn vsock_availability(
        &self,
        mut msg: moto_sdk::ipc::io_channel::Msg,
        sender: &channel_budget::ClientSender,
    ) {
        msg.status = self.vsock_availability_status(sender.remote_handle(), &msg);
        if msg.status == moto_rt::E_OK {
            let _ = self.send_vsock_success(msg, sender).await;
        } else {
            let _ = sender.send(msg).await;
        }
    }

    async fn spawn_net_runtime(&self) {
        const NUM_LISTENERS: usize = 8;

        let num_slots = self.inner.borrow().devices.slot_count();
        for idx in 0..num_slots {
            self.spawn_device_runtime(idx);
        }

        for _ in 0..NUM_LISTENERS {
            self.spawn_new_listener().await;
        }

        // Note: we must not return until there is a started listener.
    }

    pub(crate) fn spawn_device_runtime(&self, device_idx: usize) {
        let this = self.clone();

        self.spawn_device_task(device_idx, async move {
            let (notify, name) = {
                let inner = this.inner.borrow();
                let Some(device) = inner.devices.get(device_idx) else {
                    return;
                };
                (
                    device.device_runtime_notify.clone(),
                    device.name().to_owned(),
                )
            };

            // The timer armed for poll_delay(), kept across iterations. Under
            // load the notify branch below wins nearly every time, so arming a
            // fresh timer per iteration would queue -- and immediately cancel
            // -- ~80K timers/sec.
            let mut timer: Option<moto_sdk::async_runtime::Sleep> = None;

            loop {
                this.stats.poll_runs.set(this.stats.poll_runs.get() + 1);
                this.sync_tcp_accept_budgets(device_idx);
                let outcome = {
                    let mut inner = this.inner.borrow_mut();
                    let Some(device) = inner.devices.get_mut(device_idx) else {
                        return;
                    };
                    device.poll(&this.stats)
                };
                this.refresh_tcp_half_open();
                this.reap_orphans(device_idx);
                tcp_listener::TcpListener::reap_failed_pending_sockets(&this, device_idx);
                this.drain_tcp_accepted(device_idx);
                if outcome.passive_oom || outcome.tx_alloc_oom {
                    this.free_caches.reclaim();
                    let _ = this.evict_detached_for_pressure();
                }
                if outcome.addresses_changed {
                    this.rebuild_ip_addresses();
                } else if outcome.addresses_renewed {
                    this.reconcile_listeners();
                }
                if outcome.dhcp_changed {
                    this.publish_dhcp();
                }
                match outcome.activity {
                    moto_netstack::iface::PollResult::None => {
                        // A full software TX queue leaves ready sockets at
                        // PollAt::Now, where repolling egress cannot make
                        // progress. Still arm any non-TX maintenance/expiry
                        // deadline so fragment, SLAAC, DHCP, and TIME-WAIT
                        // timers are never stranded under TX backpressure.
                        let delay = {
                            let mut inner = this.inner.borrow_mut();
                            let device = &mut inner.devices[device_idx];
                            if outcome.tx_exhausted {
                                device.poll_maintenance_delay()
                            } else if outcome.tx_alloc_oom {
                                let retry = device
                                    .poll_delay()
                                    .map(|d| d.max(std::time::Duration::from_millis(50)));
                                match (retry, device.poll_maintenance_delay()) {
                                    (Some(a), Some(b)) => Some(a.min(b)),
                                    (a, b) => a.or(b),
                                }
                            } else {
                                device.poll_delay()
                            }
                        };
                        if let Some(delay) = delay {
                            use futures::FutureExt;

                            // Re-arm only when the armed timer has fired, or
                            // would now fire too late: waking early just costs
                            // one extra poll() of an idle device, whereas
                            // waking late stalls it. Since poll_delay() is
                            // measured from now, an unchanged delay moves the
                            // deadline *later* every iteration, which is
                            // exactly the case this keeps out of the queue.
                            let now = moto_sdk::async_runtime::Instant::now();
                            let deadline = now + delay;
                            let reusable = timer.as_ref().is_some_and(|armed| {
                                armed.deadline() > now && armed.deadline() <= deadline
                            });
                            if !reusable {
                                timer = Some(moto_sdk::async_runtime::sleep_until(deadline));
                            }

                            // Dropping the select! only drops the borrow, so
                            // the timer stays armed for the next iteration.
                            let armed = timer.as_mut().unwrap();
                            futures::select! {
                            _ = notify.notified().fuse() => (),
                            _ = armed.fuse() => (),
                            }
                        } else {
                            notify.notified().await;
                        }
                    }
                    moto_netstack::iface::PollResult::SocketStateChanged => {
                        // Yield back to the executor: this allows the awakened socket tasks
                        // to run and read their data.
                        moto_sdk::async_runtime::yield_now().await;
                    }
                }
            }
        });
    }

    async fn spawn_new_listener(&self) {
        let (started_tx, started_rx) = moto_sdk::async_runtime::oneshot();

        // The listener counts from here, before its task first runs: clients
        // that take every listener at once must each find, when accepted,
        // that the replacements are on their way (see the floor below).
        let armed = &self.stats.net_listeners_armed;
        armed.set(armed.get() + 1);

        let this = self.clone();
        moto_sdk::async_runtime::LocalRuntime::spawn(async move {
            // net_listener() replenishes the accept pool itself once a client
            // connects (before serving it), so a consumed listener is replaced
            // at connect time rather than at disconnect time. An Err is a
            // listener slot that did not turn into a served client -- arming
            // failed (at memory exhaustion `listen()`'s synchronous shared-
            // region map fails outright) or its client was refused -- so this
            // task keeps the slot, retrying with backoff rather than
            // spinning; the armed-listener floor below is what keeps clients
            // failing fast in the meantime.
            let mut started_tx = Some(started_tx);
            let mut backoff_ms = 10;
            loop {
                match this.net_listener(started_tx.take()).await {
                    Ok(()) => return,
                    Err(err) => {
                        log::debug!("net_listener() failed: {err:?}");
                        moto_sdk::async_runtime::sleep(std::time::Duration::from_millis(
                            backoff_ms,
                        ))
                        .await;
                        backoff_ms = (backoff_ms * 10).min(1000);
                        // The next attempt counts again.
                        let armed = &this.stats.net_listeners_armed;
                        armed.set(armed.get() + 1);
                    }
                }
            }
        });

        // Note: we must not return until there is a started listener,
        //       otherwise networking is not yet functional.
        let _ = started_rx.await;
    }

    /// The explicit no. This client connected, so it must never see the
    /// kernel's `NotReady` -- that is the one answer its connect waits on,
    /// for 10 to 15 seconds (the 2026-08-10 bind-at-exhaustion crawl). Its
    /// first RPC is answered with `E_OUT_OF_MEMORY` and the channel closes;
    /// the wait is bounded so a client that never sends cannot pin the slot.
    async fn refuse_client(
        sender: moto_sdk::ipc::io_channel::Sender,
        mut receiver: moto_sdk::ipc::io_channel::Receiver,
    ) {
        use futures::FutureExt;

        let mut deadline = core::pin::pin!(
            moto_sdk::async_runtime::sleep(std::time::Duration::from_secs(2)).fuse()
        );
        let mut first_rpc = core::pin::pin!(receiver.recv().fuse());
        futures::select! {
            msg = first_rpc => {
                if let Ok(msg) = msg {
                    let mut resp = msg;
                    resp.status = moto_rt::E_OUT_OF_MEMORY;
                    let _ = sender.send(resp).await;
                }
            }
            _ = deadline => {}
        }
    }

    async fn net_listener(
        &self,
        started_tx: Option<moto_sdk::async_runtime::oneshot::Sender<()>>,
    ) -> Result<()> {
        let mut listener = core::pin::pin!(moto_sdk::ipc::io_channel::listen("sys-io"));

        // Do a poll to ensure the listener has started listening.
        let (sender, mut receiver) = {
            let first_poll = core::future::poll_fn(|cx| match listener.as_mut().poll(cx) {
                std::task::Poll::Ready(res) => std::task::Poll::Ready(Some(res)),
                std::task::Poll::Pending => std::task::Poll::Ready(None),
            })
            .await;

            if let Some(started_tx) = started_tx {
                let _ = started_tx.send(());
            }

            let res = match first_poll {
                Some(res) => res,
                None => listener.await,
            };
            // No longer waiting: its client is here, or it could not be
            // armed. The gauge is what the floor below reads -- while it is
            // zero, every connect would answer `NotReady`.
            let armed = &self.stats.net_listeners_armed;
            armed.set(armed.get() - 1);
            res.map_err(|err| std::io::Error::from_raw_os_error(err as u16 as i32))?
        };

        // The armed-listener floor: with no other listener armed or on its
        // way (memory exhaustion stopped replenishment), serving this client
        // would leave connects answering `NotReady`. Refuse it explicitly
        // instead -- dropping the refused connection frees its channel pages,
        // which is exactly what this task's backoff retry needs to re-arm.
        let at_floor = self.stats.net_listeners_armed.get() == 0;
        self.reclaim_if_pressured();
        if at_floor {
            self.stats
                .clients_refused
                .set(self.stats.clients_refused.get() + 1);
            Self::refuse_client(sender, receiver).await;
            return Err(ErrorKind::OutOfMemory.into());
        }

        // Network admission, after sys-io's own protection above: only a peer
        // holding CAP_NET is served. A denial is not a resource failure, so
        // it must not keep this slot in spawn_new_listener's backoff:
        // replenish the pool as for a served client, drop the channel before
        // it holds any budget, client entry, or socket, and return Ok.
        let capabilities = match moto_sys::SysObj::get_capabilities(sender.remote_handle()) {
            Ok(capabilities) if capabilities & moto_sys::caps::CAP_NET != 0 => capabilities,
            result => {
                log::debug!(
                    "NET: dropping client 0x{:x}: capabilities {result:x?}",
                    sender.remote_handle().as_u64()
                );
                self.spawn_new_listener().await;
                drop((sender, receiver));
                return Ok(());
            }
        };

        // The wait-handle budget: past it, serving this channel would
        // eventually make the runtime thread's SysCpu::wait exceed the
        // kernel's handle cap, which is fatal (see channel_budget).
        let sender = match self.channel_budget.admit_net(sender) {
            Ok(sender) => sender,
            Err(sender) => {
                self.stats
                    .clients_refused
                    .set(self.stats.clients_refused.get() + 1);
                Self::refuse_client(sender, receiver).await;
                return Err(ErrorKind::OutOfMemory.into());
            }
        };

        self.inner.borrow_mut().clients.insert(
            sender.remote_handle(),
            ClientConnection::new(sender.clone(), capabilities),
        );

        self.stats
            .active_clients
            .set(self.stats.active_clients.get() + 1);

        self.stats
            .total_clients
            .set(self.stats.total_clients.get() + 1);

        log::debug!("new NET connection 0x{:x}", sender.remote_handle().as_u64());

        // Replenish the accept pool now that this listener has a connection, so
        // NUM_LISTENERS bounds in-flight accepts rather than the number of
        // concurrent clients. Per the note in spawn_new_listener, this function
        // must not return Err below this point, or each disconnect would leak an
        // extra listener into the pool.
        self.spawn_new_listener().await;

        let first = match receiver.recv().await {
            Ok(first) => first,
            Err(_) => {
                self.on_connection_done(sender.remote_handle()).await;
                return Ok(());
            }
        };
        if first.command == NetCmd::IpDeviceRegister.as_u16() {
            self.serve_packet_provider(first, &sender, receiver).await;
        } else {
            self.serve_net_client(first, &sender, receiver).await;
        }
        self.on_connection_done(sender.remote_handle()).await;
        log::debug!(
            "NET connection 0x{:x} done.",
            sender.remote_handle().as_u64()
        );

        // The replacement listener was already spawned at accept, so
        // return Ok — returning Err would spawn a second one.
        Ok(())
    }

    pub(crate) async fn serve_net_client(
        &self,
        first: moto_sdk::ipc::io_channel::Msg,
        sender: &channel_budget::ClientSender,
        mut receiver: moto_sdk::ipc::io_channel::Receiver,
    ) {
        // Control commands may genuinely await (accept, connect, close, ...),
        // so mpsc tickets bound their concurrency while keeping the inline data
        // fast path below dispatchable per message without spawning tasks.
        let (ticket_tx, mut ticket_rx) = moto_sdk::async_runtime::channel(MAX_IN_FLIGHT);
        for _ in 0..MAX_IN_FLIGHT {
            ticket_tx.send(()).await.unwrap();
        }

        // Successful inline sends need no queue. The FIFO holds socket IDs,
        // so a following close can release its socket with a full reply ring.
        // Above MAX_PENDING_UDP_ACKS ingress waits for space or disconnect.
        let mut udp_acks = UdpAcks::default();

        let mut inline_data_messages = 0;
        let mut first = Some(first);
        while let Ok(mut msg) = match first.take() {
            Some(first) => Ok(first),
            None => receiver.recv().await,
        } {
            let cmd = NetCmd::try_from(msg.command);
            let defer = match cmd {
                Ok(NetCmd::UdpSocketTxRx) => {
                    self.reclaim_if_pressured();
                    log::trace!("Got msg UdpSocketTxRx for handle 0x{:x}", msg.handle);
                    if let Some(handle) = MotoSocket::udp_tx(self, msg, sender) {
                        udp_acks.send(sender, handle).await;
                    }
                    false
                }
                Ok(NetCmd::TcpStreamSetOption) => {
                    // Apply SHUT_WR between preceding and following TX. Only
                    // delivery of a reply to a full ring may be deferred.
                    self.reclaim_if_pressured();
                    msg.status = match MotoSocket::tcp_setsockopt(self, &mut msg, sender) {
                        Ok(()) => moto_rt::E_OK,
                        Err(err) => map_err_into_native(err).into(),
                    };
                    matches!(sender.try_send(msg), Err(moto_rt::Error::NotReady))
                }
                Ok(NetCmd::TcpStreamRxAck) => {
                    self.reclaim_if_pressured();
                    MotoSocket::tcp_rx_ack_received(self, &msg, sender);
                    false
                }
                Ok(NetCmd::TcpStreamClose) => {
                    // Fire-and-forget inline close: ordered strictly after
                    // preceding TX and setsockopt messages with zero task spawn.
                    self.reclaim_if_pressured();
                    MotoSocket::tcp_close(self, &msg, sender);
                    false
                }
                // Close must retire the UDP handle before the next inline TX.
                // As with stream data, only an error reply may need to wait.
                Ok(
                    NetCmd::UdpSocketDrop
                    | NetCmd::TcpStreamTx
                    | NetCmd::VsockStreamTx
                    | NetCmd::VsockStreamShutdown,
                ) => {
                    self.on_msg(msg, sender).await;
                    false
                }
                _ => true,
            };

            if defer {
                ticket_rx.recv().await.unwrap();
                let sender = sender.clone();
                let this = self.clone();
                let ticket_tx = ticket_tx.clone();
                moto_sdk::async_runtime::LocalRuntime::spawn(async move {
                    if this.client_is_active(sender.remote_handle()) {
                        if matches!(cmd, Ok(NetCmd::TcpStreamSetOption)) {
                            let _ = sender.send(msg).await;
                        } else {
                            this.on_msg(msg, &sender).await;
                        }
                    } else {
                        log::debug!(
                            "Dropping queued NET control message for closed connection 0x{:x}.",
                            sender.remote_handle().as_u64()
                        );
                    }
                    let _ = ticket_tx.send(()).await;
                });
                continue;
            }

            inline_data_messages += 1;
            if inline_data_messages == INLINE_DATA_YIELD_BUDGET {
                inline_data_messages = 0;
                // A client can keep this ring permanently ready.
                moto_sdk::async_runtime::yield_to_io().await;
            }
        }

        if let Some(flusher) = udp_acks.flusher {
            flusher.await;
        }
    }

    fn connection_pid(&self, conn_id: SysHandle) -> u64 {
        let mut inner = self.inner.borrow_mut();
        let Some(client) = inner.clients.get_mut(&conn_id) else {
            // Sockets can linger after their client is gone, so the pid may be unknown.
            return 0;
        };

        if client.pid == 0 {
            client.pid = moto_sys::SysObj::get_pid(conn_id).unwrap_or(0);
        }

        client.pid
    }

    pub(crate) async fn on_connection_done(&self, conn_id: SysHandle) {
        // First remove listeners, otherwise dropped listening sockets will spawn new ones.
        let (tcp_listeners, accept_listeners) = {
            let mut inner = self.inner.borrow_mut();
            let client = inner.clients.get_mut(&conn_id).unwrap();
            if client.shutting_down {
                // Avoid concurrent shutdown routines.
                return;
            }
            client.shutting_down = true;
            let listener_ids = core::mem::take(&mut client.tcp_listeners);
            let accept_ids = core::mem::take(&mut client.accept_listeners);

            let mut listeners = Vec::with_capacity(listener_ids.len());
            for listener_id in listener_ids {
                listeners.push(inner.tcp_listeners.remove(&listener_id).unwrap());
            }
            let mut surviving = Vec::new();
            for listener_id in accept_ids.into_keys() {
                if let Some(listener) = inner.tcp_listeners.get(&listener_id).cloned() {
                    surviving.push(listener);
                }
            }
            (listeners, surviving)
        };
        for tcp_listener in accept_listeners {
            tcp_listener.borrow_mut().purge_pending_accepts_for(conn_id);
        }

        // Invalidate matched vsock accepts before any TCP teardown can yield.
        // Otherwise they can publish into a live destination after the old
        // owner's socket set has been drained below.
        let mut vsock_accepts = self.disconnect_vsock_listeners(conn_id);
        let listener_cnt = tcp_listeners.len();
        for tcp_listener in tcp_listeners {
            tcp_listener::TcpListener::hard_reset(tcp_listener).await;
        }
        // All listeners should be dropped by now.

        // Account already-detached orphans from this client against the
        // dead-client orphan cap, prioritizing unfinished writes over empty closes.
        self.orphans.evict_dead_client_excess(
            conn_id,
            |id, dev| self.orphan_has_pending_tx(id, dev),
            |socket_id| self.evict_orphan_socket(socket_id),
        );

        // Then remove sockets. Client death reclaims active TCP sockets
        // synchronously within the dead-client orphan cap.
        let socket_cnt = {
            let mut socket_ids = {
                let mut inner = self.inner.borrow_mut();
                let client = inner.clients.get_mut(&conn_id).unwrap();

                let mut socket_ids = Vec::with_capacity(client.sockets.len());
                for socket_id in client.sockets.drain() {
                    socket_ids.push(socket_id);
                }

                socket_ids
            };

            // The client's socket set should mirror the runtime's. Nothing
            // has awaited since it was drained, so a missing entry is an
            // accounting defect -- but the loop below already tolerates one,
            // and it is not worth killing every other client over.
            for socket_id in &socket_ids {
                if self.inner.borrow().sockets.get(socket_id).is_none() {
                    log::error!(
                        "Client 0x{:x} listed unknown socket 0x{socket_id:x}.",
                        conn_id.as_u64()
                    );
                }
            }

            for socket_id in &socket_ids {
                // Because the loop below is asynchronous, removing one socket may trigger
                // another terminating/quitting, so not every client socket may be present.
                let socket_kind = {
                    let socket = self.inner.borrow().sockets.get(socket_id).cloned();

                    socket.map(|moto_socket| {
                        if moto_socket.borrow().is_tcp() {
                            (Some(moto_socket), false, false)
                        } else if moto_socket.borrow().is_vsock() {
                            (Some(moto_socket), true, false)
                        } else if moto_socket.borrow().is_vsock_listener() {
                            (Some(moto_socket), false, true)
                        } else {
                            assert!(self.inner.borrow_mut().sockets.remove(socket_id).is_some());
                            (None, false, false)
                        }
                    })
                };
                if let Some((Some(moto_socket), is_vsock, is_vsock_listener)) = socket_kind {
                    if is_vsock_listener {
                        drop(moto_socket);
                        if let Ok(mut accepts) = self.remove_vsock_listener(*socket_id, conn_id) {
                            vsock_accepts.append(&mut accepts);
                        }
                    } else if is_vsock {
                        self.disconnect_vsock_client(&moto_socket);
                    } else {
                        MotoSocket::reclaim_tcp_socket(moto_socket);
                    }
                }
            }

            socket_ids.len()
        };

        // Finally, drop the client.
        let _ = self.inner.borrow_mut().clients.remove(&conn_id);

        self.stats
            .active_clients
            .set(self.stats.active_clients.get() - 1);

        log::debug!(
            "NET conn {} dropped with {} sockets and {} tcp listeners.",
            conn_id.as_u64(),
            socket_cnt,
            listener_cnt
        );
        // Cleanup must not wait for another channel's accept reply space.
        self.fail_vsock_accepts(vsock_accepts, moto_rt::Error::NotConnected)
            .await;
        // Note: client will drop here.
    }

    // Find the device to route through.
    pub(crate) fn find_route(&self, ip_addr: &IpAddr) -> Option<(usize, IpAddr)> {
        self.inner.borrow().find_route(ip_addr)
    }

    fn has_unreconciled_listeners(&self) -> bool {
        self.inner.borrow().unreconciled_listeners
    }

    /// Retry previously failed dynamic listener additions against the live
    /// address table without allocating.
    pub(crate) fn reconcile_listeners(&self) {
        if !self.has_unreconciled_listeners() {
            return;
        }
        for attempt in 0..2 {
            let mut saw_oom = false;
            let still_pending = {
                let mut inner = self.inner.borrow_mut();
                let NetRuntimeInner {
                    id_counter,
                    tcp_listeners,
                    devices,
                    ip_addresses,
                    clients,
                    unreconciled_listeners,
                    ..
                } = &mut *inner;
                *unreconciled_listeners = false;
                for listener in tcp_listeners.values() {
                    let mut listener = listener.borrow_mut();
                    if !listener.is_unreconciled() {
                        continue;
                    }
                    let mut listener_pending = false;
                    for (&address, &device_idx) in ip_addresses.iter() {
                        if let Err(err) = listener.try_add_address_locked(
                            address, device_idx, devices, clients, id_counter,
                        ) && tcp_listener::TcpListener::is_retryable_add_error(&err)
                        {
                            listener_pending = true;
                            saw_oom |= err.kind() == ErrorKind::OutOfMemory;
                        }
                    }
                    listener.set_unreconciled(listener_pending);
                    *unreconciled_listeners |= listener_pending;
                }
                *unreconciled_listeners
            };
            if !still_pending || !saw_oom || attempt > 0 {
                break;
            }
            self.free_caches.reclaim();
            let _ = self.evict_detached_for_pressure();
        }
    }

    pub(crate) fn rebuild_ip_addresses(&self) {
        let (removed, added, listeners) = {
            let mut inner = self.inner.borrow_mut();
            let addresses: HashMap<IpAddr, usize> = inner
                .devices
                .iter()
                .flat_map(|(device_idx, device)| {
                    device
                        .ip_addesses()
                        .into_iter()
                        .map(move |address| (address, device_idx))
                })
                .collect();
            let removed = inner
                .ip_addresses
                .iter()
                .filter(|(address, device_idx)| addresses.get(address) != Some(device_idx))
                .map(|(address, device_idx)| (*address, *device_idx))
                .collect::<Vec<_>>();
            let added = addresses
                .iter()
                .filter(|(address, device_idx)| inner.ip_addresses.get(address) != Some(device_idx))
                .map(|(address, device_idx)| (*address, *device_idx))
                .collect::<Vec<_>>();
            inner.ip_addresses = addresses;
            let listeners = inner.tcp_listeners.values().cloned().collect::<Vec<_>>();
            (removed, added, listeners)
        };

        for (address, device_idx) in removed {
            if let Some(device) = self.inner.borrow_mut().devices.get_mut(device_idx) {
                device.discard_queued_source(address);
            }
            for listener in &listeners {
                tcp_listener::TcpListener::remove_address(listener, address, device_idx);
            }
            let transports = self
                .inner
                .borrow()
                .sockets
                .values()
                .filter(|socket| socket.borrow().is_udp_transport_on(address, device_idx))
                .cloned()
                .collect::<Vec<_>>();
            for transport in transports {
                if let Some(notice) = MotoSocket::invalidate_udp_socket(transport)
                    && let Err(notice) = notice.try_send()
                {
                    self.spawn_device_task(device_idx, notice.send());
                }
            }
        }
        let had_unreconciled = self.has_unreconciled_listeners();
        if had_unreconciled {
            self.reconcile_listeners();
        }
        let mut new_failure = false;
        let mut saw_oom = false;
        for (address, device_idx) in added {
            for listener in &listeners {
                if let Err(err) =
                    tcp_listener::TcpListener::try_add_address(listener, address, device_idx)
                    && tcp_listener::TcpListener::is_retryable_add_error(&err)
                {
                    listener.borrow_mut().set_unreconciled(true);
                    new_failure = true;
                    saw_oom |= err.kind() == ErrorKind::OutOfMemory;
                }
            }
        }
        if new_failure {
            self.inner.borrow_mut().unreconciled_listeners = true;
            if saw_oom {
                self.free_caches.reclaim();
                let _ = self.evict_detached_for_pressure();
                self.reconcile_listeners();
            }
        }
    }

    pub(crate) async fn remove_device(&self, device_idx: usize) {
        self.remove_device_inner(device_idx, true).await;
    }

    // A failed registration may briefly expand a listener whose old physical
    // address was withdrawn. Rollback preserves that listener and its accepts.
    pub(crate) async fn remove_device_inner(&self, device_idx: usize, detach_listeners: bool) {
        if !self.inner.borrow_mut().devices.retire(device_idx) {
            return;
        }
        let (listeners, sockets) = {
            let inner = self.inner.borrow();
            (
                inner
                    .tcp_listeners
                    .values()
                    .map(|listener| (listener.clone(), listener.borrow().has_device(device_idx)))
                    .collect::<Vec<_>>(),
                inner
                    .sockets
                    .values()
                    .filter(|socket| socket.borrow().device_index() == Some(device_idx))
                    .cloned()
                    .collect::<Vec<_>>(),
            )
        };
        self.rebuild_ip_addresses();
        self.stats.num_devices.set(self.stats.num_devices.get() - 1);
        let mut accepts = Vec::new();
        for (listener, had_device) in listeners {
            let pending = tcp_listener::TcpListener::detach_device(
                &listener,
                device_idx,
                detach_listeners && had_device,
            );
            if !pending.is_empty() {
                accepts.push(pending);
            }
        }
        let mut notices = Vec::new();
        for socket in sockets {
            // A retired device cannot transmit a reset, so socket teardown
            // completes without waiting for either the device or the client.
            if let Some(notice) = MotoSocket::invalidate_ip_socket(socket) {
                notices.push(notice);
            }
        }
        {
            let mut inner = self.inner.borrow_mut();
            let device = &mut inner.devices[device_idx];
            while let Some(accepted) = device.iface.pop_tcp_accepted() {
                device.tcp_abort_and_remove(accepted.handle, false);
            }
        }
        self.refresh_tcp_half_open();
        futures::join!(
            futures::future::join_all(notices.into_iter().map(|notice| notice.send())),
            futures::future::join_all(
                accepts
                    .into_iter()
                    .map(tcp_listener::TcpListener::cancel_pending_accepts)
            ),
        );
        let notify = self.inner.borrow().devices[device_idx]
            .device_runtime_notify
            .clone();
        self.inner.borrow_mut().devices.finish_removal(device_idx);
        loop {
            let changed = notify.notified();
            if !self.inner.borrow().devices.is_retiring(device_idx) {
                break;
            }
            changed.await;
        }
    }

    fn publish_dhcp(&self) {
        let this = self.clone();
        moto_sdk::async_runtime::LocalRuntime::spawn(async move {
            let _writer = this.dhcp_write_lock.lock().await;
            let snapshot = dhcp::snapshot(&this.inner.borrow().devices);
            match snapshot {
                Ok(snapshot) => {
                    if let Err(error) = this.fs.publish_dhcp(&snapshot).await {
                        log::error!("failed to publish DHCP state: {error}");
                    }
                }
                Err(error) => log::error!("failed to encode DHCP state: {error}"),
            }
        });
    }

    fn get_ephemeral_tcp_port(
        &self,
        device_idx: usize,
        ip_addr: IpAddr,
        remote_addr: SocketAddr,
    ) -> Option<Rc<EphemeralTcpPort>> {
        let mut inner = self.inner.borrow_mut();
        let NetRuntimeInner {
            devices, sockets, ..
        } = &mut *inner;
        let local_port =
            devices[device_idx].get_ephemeral_tcp_port(&ip_addr, Some(remote_addr), |port| {
                let local_addr = SocketAddr::new(ip_addr, port);
                sockets.values().any(|socket| {
                    socket::MotoSocket::occupies_tcp_tuple(
                        socket,
                        device_idx,
                        local_addr,
                        remote_addr,
                    )
                })
            })?;
        Some(Rc::new(EphemeralTcpPort {
            dev_idx: device_idx,
            port: local_port,
            runtime: self.clone(),
        }))
    }

    async fn on_msg(
        &self,
        msg: moto_sdk::ipc::io_channel::Msg,
        sender: &channel_budget::ClientSender,
    ) {
        self.reclaim_if_pressured();
        let Ok(net_cmd) = NetCmd::try_from(msg.command) else {
            let remote_handle = sender.remote_handle();

            #[cfg(debug_assertions)]
            log::debug!(
                "unrecognized command {} from endpoint 0x{:x}.",
                msg.command,
                remote_handle.as_u64()
            );

            let _ = moto_sys::SysCpu::kill_remote(remote_handle);
            return;
        };

        log::trace!("Got msg {net_cmd:?} for handle 0x{:x}", msg.handle);

        if matches!(
            net_cmd,
            NetCmd::VsockStreamConnect
                | NetCmd::VsockLocalCid
                | NetCmd::VsockStreamTx
                | NetCmd::VsockStreamShutdown
                | NetCmd::VsockStreamClose
                | NetCmd::VsockListenerBind
                | NetCmd::VsockListenerAccept
                | NetCmd::VsockListenerDrop
        ) {
            self.on_vsock_msg(msg, sender).await;
            return;
        }

        if let Err(err) = match net_cmd {
            NetCmd::TcpListenerBind => tcp_listener::TcpListener::bind(self, msg, sender).await,
            NetCmd::TcpListenerAccept => tcp_listener::TcpListener::accept(self, msg, sender).await,
            NetCmd::TcpListenerGetOption => {
                tcp_listener::TcpListener::get_option(self, msg, sender).await
            }
            NetCmd::TcpListenerSetOption => {
                tcp_listener::TcpListener::set_option(self, msg, sender).await
            }
            NetCmd::TcpListenerDrop => {
                tcp_listener::TcpListener::drop_from_client(self, msg, sender).await
            }

            NetCmd::TcpStreamConnect => socket::MotoSocket::tcp_connect(self, msg, sender).await,
            NetCmd::TcpStreamGetOption => {
                socket::MotoSocket::tcp_getsockopt(self, msg, sender).await
            }
            NetCmd::TcpStreamTx => socket::MotoSocket::tcp_tx(self, msg, sender),

            NetCmd::UdpSocketBind => socket::MotoSocket::udp_bind(self, msg, sender).await,
            NetCmd::UdpSocketBindForRemote => {
                socket::MotoSocket::udp_bind_for_remote(self, msg, sender).await
            }
            NetCmd::UdpSocketSetOption => {
                socket::MotoSocket::udp_setsockopt(self, msg, sender).await
            }
            NetCmd::UdpSocketGetOption => {
                socket::MotoSocket::udp_getsockopt(self, msg, sender).await
            }
            NetCmd::TcpStreamRxAck
            | NetCmd::TcpStreamSetOption
            | NetCmd::TcpStreamClose
            | NetCmd::UdpSocketTxRx => {
                unreachable!("handled inline in serve_net_client")
            }
            NetCmd::UdpSocketDrop => socket::MotoSocket::udp_socket_drop(self, msg, sender),
            NetCmd::IcmpEcho => icmp::echo(self, msg, sender).await,
            NetCmd::VsockAvailability => {
                self.vsock_availability(msg, sender).await;
                return;
            }

            cmd => {
                log::warn!(
                    "Unrecognized NET command: {cmd:?} from endpoint 0x{:x}.",
                    sender.remote_handle().as_u64()
                );
                let _ = moto_sys::SysCpu::kill_remote(sender.remote_handle());
                return;
            }
        } {
            log::debug!(
                "Cmd {net_cmd:?} for conn 0x{:x} failed: {err:?}.",
                sender.remote_handle().as_u64()
            );
            let mut resp = msg;
            resp.status = map_err_into_native(err).into();
            // Ignore errors below because it will be handled when the caller calls recv() next.
            let _ = sender.send(resp).await;
        }
    }
}

/// Initialize NetRuntime (and spawn runtime tasks in the current local executor).
/// Takes filesystem parameter to read net config.
pub(super) async fn init(
    mut virtio_devices: Vec<Rc<virtio_async::virtio_net::NetDevice>>,
    vsock_device: Option<virtio_async::VirtioDevice>,
    fs: super::fs::FsRuntime,
    channel_budget: Rc<channel_budget::ChannelBudget>,
) -> Result<Vec<Rc<virtio_async::virtio_net::NetDevice>>> {
    let config = config::load(&fs.root_fs()).await?;
    log::debug!("NET cfg loaded:\n{config:#?}.");

    // Created before the devices: their rx/tx tasks bump the device counters.
    let net_stats = Rc::new(stats::NetStats::default());
    let id_counter = Arc::new(AtomicU64::new(1));

    let mut devices = devices::Devices::default();

    if config.loopback {
        let mut loopback_cfg = config::DeviceCfg::new("02:00:00:00:00:01");
        loopback_cfg
            .cidrs
            .push(ipnetwork::IpNetwork::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8).unwrap());
        loopback_cfg
            .cidrs
            .push(ipnetwork::IpNetwork::V6("::1/128".parse().unwrap()));
        let loopback_dev = moto_netstack::phy::Loopback::new(moto_netstack::phy::Medium::Ip);
        let dev = device::NetDev::new(
            "loopback",
            &loopback_cfg,
            &config,
            device::NetstackDevice::Loopback(loopback_dev),
            id_counter.clone(),
        );
        devices.push(dev);
    }

    for (device_name, device_cfg) in &config.devices {
        let pos = match &device_cfg.mac {
            Some(mac) => virtio_devices
                .iter()
                .position(|dev| dev.mac() == &mac.raw()),
            None => (!virtio_devices.is_empty()).then_some(0),
        };
        if let Some(pos) = pos {
            let dev = virtio_devices.remove(pos);
            devices.push(device::NetDev::new(
                device_name,
                device_cfg,
                &config,
                device::NetstackDevice::VirtIo(device::VirtioDevice::new(dev, net_stats.clone())),
                id_counter.clone(),
            ));
        } else {
            log::warn!("Cannot find NET device for {device_name}: {device_cfg:?}.");
        }
    }

    for device in &virtio_devices {
        log::warn!("VirtioNET device {:?} not configured.", device.mac());
    }

    fs.root_fs()
        .publish_dhcp(&dhcp::snapshot(&devices)?)
        .await?;

    if devices.iter().next().is_none() && vsock_device.is_none() {
        log::warn!(
            "NET runtime intentionally disabled: valid configuration produced zero usable devices."
        );
        return Ok(virtio_devices);
    }

    let mut device_idx = 0;
    let mut ip_addresses = HashMap::new();
    for (index, device) in devices.iter() {
        for address in device.ip_addesses() {
            ip_addresses.insert(address, index);
        }
        device_idx += 1;
    }

    let runtime = NetRuntime {
        interface_policy: (&config).into(),
        inner: Rc::new(RefCell::new(NetRuntimeInner {
            id_counter,
            sockets: HashMap::new(),
            tcp_listeners: HashMap::new(),
            devices,
            ip_addresses,
            unreconciled_listeners: false,
            vsock: vsock::VsockRuntime::new(vsock_device),
            clients: HashMap::new(),
        })),
        stats: net_stats.clone(),
        completed: Rc::new(completed::CompletedBacklog::new(
            net_stats.clone(),
            config.max_backlog_global,
            config.max_backlog_per_listener,
        )),
        orphans: Rc::new(orphan::OrphanQueue::new(config::ram_scaled(
            orphan::DEFAULT_MAX_ORPHANS,
        ))),
        free_caches: fs.free_caches.clone(),
        fs: fs.root_fs(),
        dhcp_write_lock: Rc::new(moto_sdk::async_runtime::LocalMutex::new(())),
        channel_budget,
    };

    runtime.stats.num_devices.set(device_idx as u64);
    if device_idx != 0 {
        stats::spawn_stats_responder(runtime.clone());
    }

    runtime.spawn_net_runtime().await;
    log::debug!("NET runtime started");

    Ok(virtio_devices)
}

struct EphemeralTcpPort {
    pub dev_idx: usize,
    pub port: u16,
    pub runtime: NetRuntime,
}

impl Drop for EphemeralTcpPort {
    fn drop(&mut self) {
        let mut inner = self.runtime.inner.borrow_mut();
        // The socket's last drop can already have reaped the whole device.
        if let Some(device) = inner.devices.retained_mut(self.dev_idx) {
            device.free_ephemeral_tcp_port(self.port);
        }
    }
}
