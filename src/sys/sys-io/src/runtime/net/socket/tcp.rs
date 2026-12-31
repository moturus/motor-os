use std::collections::VecDeque;
/*
  RFC 793: https://datatracker.ietf.org/doc/html/rfc793

  TCP states:

    LISTEN - represents waiting for a connection request from any remote
    TCP and port.

    SYN-SENT - represents waiting for a matching connection request
    after having sent a connection request.

    SYN-RECEIVED - represents waiting for a confirming connection
    request acknowledgment after having both received and sent a
    connection request.

    ESTABLISHED - represents an open connection, data received can be
    delivered to the user.  The normal state for the data transfer phase
    of the connection.

    FIN-WAIT-1 - represents waiting for a connection termination request
    from the remote TCP, or an acknowledgment of the connection
    termination request previously sent.

    FIN-WAIT-2 - represents waiting for a connection termination request
    from the remote TCP.

    CLOSE-WAIT - represents waiting for a connection termination request
    from the local user.

    CLOSING - represents waiting for a connection termination request
    acknowledgment from the remote TCP.

    LAST-ACK - represents waiting for an acknowledgment of the
    connection termination request previously sent to the remote TCP
    (which includes an acknowledgment of its connection termination
    request).


                             +---------+ ---------\      active OPEN
                             |  CLOSED |            \    -----------
                             +---------+<---------\   \   create TCB
                               |     ^              \   \  snd SYN
                  passive OPEN |     |   CLOSE        \   \
                  ------------ |     | ----------       \   \
                   create TCB  |     | delete TCB         \   \
                               V     |                      \   \
                             +---------+            CLOSE    |    \
                             |  LISTEN |          ---------- |     |
                             +---------+          delete TCB |     |
                  rcv SYN      |     |     SEND              |     |
                 -----------   |     |    -------            |     V
+---------+      snd SYN,ACK  /       \   snd SYN          +---------+
|         |<-----------------           ------------------>|         |
|   SYN   |                    rcv SYN                     |   SYN   |
|   RCVD  |<-----------------------------------------------|   SENT  |
|         |                    snd ACK                     |         |
|         |------------------           -------------------|         |
+---------+   rcv ACK of SYN  \       /  rcv SYN,ACK       +---------+
  |           --------------   |     |   -----------
  |                  x         |     |     snd ACK
  |                            V     V
  |  CLOSE                   +---------+
  | -------                  |  ESTAB  |
  | snd FIN                  +---------+
  |                   CLOSE    |     |    rcv FIN
  V                  -------   |     |    -------
+---------+          snd FIN  /       \   snd ACK          +---------+
|  FIN    |<-----------------           ------------------>|  CLOSE  |
| WAIT-1  |------------------                              |   WAIT  |
+---------+          rcv FIN  \                            +---------+
  | rcv ACK of FIN   -------   |                            CLOSE  |
  | --------------   snd ACK   |                           ------- |
  V        x                   V                           snd FIN V
+---------+                  +---------+                   +---------+
|FINWAIT-2|                  | CLOSING |                   | LAST-ACK|
+---------+                  +---------+                   +---------+
  |                rcv ACK of FIN |                 rcv ACK of FIN |
  |  rcv FIN       -------------- |    Timeout=2MSL -------------- |
  |  -------              x       V    ------------        x       V
   \ snd ACK                 +---------+delete TCB         +---------+
    ------------------------>|TIME WAIT|------------------>| CLOSED  |
                             +---------+                   +---------+
*/
use std::io::ErrorKind;
use std::rc::Weak;
use std::{cell::RefCell, net::SocketAddr, rc::Rc, task::Poll};

use moto_netstack::socket::tcp::State as NetstackTcpState;
use moto_sdk::sys_io::api_net;
use moto_sdk::sys_io::stats::TcpProtocolState;

use crate::runtime::channel_budget::ClientSender;
use crate::runtime::net::stream_io::{
    MAX_PENDING_TX_PAGES, StreamRxPage, StreamTxBatch, StreamTxPage,
};
use crate::runtime::net::tcp_listener::TcpListener;

use super::super::EphemeralTcpPort;
use super::super::NetRuntime;
use super::MotoSocket;
use super::SocketBase;
use super::SocketState;

/// For how long detached orphans linger upon close.
const DEFAULT_LINGER_MS: u32 = 60_000;
/// Bound explicit linger to the same interval as an ordinary close. This is
/// enforced here, at the service boundary, so every client ABI gets the cap.
const MAX_LINGER_MS: u32 = DEFAULT_LINGER_MS;

/// Six SYN retransmissions with the netstack's 1, 2, 4, 8, 16, 32, then
/// 60-second RTO schedule exhaust at 123 seconds.
const DEFAULT_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(123);

/// Per-direction TCP buffer sizes a socket is configured for, decoded from
/// the connect/bind request's spare payload bytes and clamped to sys-io's
/// floor and cap (requests outside the range clamp, POSIX-style; no error).
#[derive(Clone, Copy, Debug)]
pub(in crate::runtime::net) struct TcpBufferSizes {
    pub rx: usize,
    pub tx: usize,
}

impl TcpBufferSizes {
    /// The default size of each ring. The receive buffer caps the advertised
    /// TCP window and the send buffer caps unacked bytes in flight; 32 KiB
    /// sat exactly at the measured 321 MiB/s * ~100 us BDP. Guests from 256
    /// MiB up get 128 KiB; smaller ones trade throughput for memory: 64 KiB
    /// from 128 MiB, 32 KiB below. Raising the default further is a decision
    /// gate in docs/plans/networking-remaining-steps.md.
    fn default_size() -> usize {
        let ram_mib = crate::runtime::guest_ram_mib();
        if ram_mib >= crate::runtime::SMALL_GUEST_MIB {
            128 * 1024
        } else if ram_mib >= 128 {
            64 * 1024
        } else {
            32 * 1024
        }
    }
    /// Below 16 KiB the TSO/page interplay wastes more than it saves.
    const FLOOR: usize = 16 * 1024;
    /// 8 MiB per direction is WAN-relevant (~670 Mbit/s at 100 ms) and
    /// bounds the per-socket worst case (affirmed in design review).
    const CAP: usize = 8 * 1024 * 1024;

    pub(in crate::runtime::net) fn from_payload(
        payload: &moto_sdk::ipc::io_channel::Payload,
    ) -> Self {
        let size = |pos: usize| match api_net::tcp_buf_size_from_code(payload.args_8()[pos]) {
            None => Self::default_size(),
            Some(bytes) => (bytes as usize).clamp(Self::FLOOR, Self::CAP),
        };
        Self {
            rx: size(api_net::TCP_BUF_SIZE_POS_RX),
            tx: size(api_net::TCP_BUF_SIZE_POS_TX),
        }
    }

    /// Normalize a setsockopt byte count: 0 asks for the default, anything
    /// else clamps to the floor and cap.
    pub(in crate::runtime::net) fn normalize(bytes: u64) -> usize {
        if bytes == 0 {
            Self::default_size()
        } else {
            (bytes as usize).clamp(Self::FLOOR, Self::CAP)
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ConnectAction {
    Pending,
    Connected,
    Failed,
}

const fn connect_action(state: NetstackTcpState) -> ConnectAction {
    match state {
        // A bare SYN during an active open is RFC 9293 simultaneous open.
        NetstackTcpState::SynSent | NetstackTcpState::SynReceived => ConnectAction::Pending,
        // CLOSE-WAIT means the handshake completed before the peer's FIN.
        NetstackTcpState::Established | NetstackTcpState::CloseWait => ConnectAction::Connected,
        NetstackTcpState::Closed
        | NetstackTcpState::Listen
        | NetstackTcpState::FinWait1
        | NetstackTcpState::FinWait2
        | NetstackTcpState::Closing
        | NetstackTcpState::LastAck
        | NetstackTcpState::TimeWait => ConnectAction::Failed,
    }
}

const fn verify_connect_state_actions() {
    use ConnectAction::{Connected, Failed, Pending};
    use NetstackTcpState::*;

    assert!(matches!(connect_action(Closed), Failed));
    assert!(matches!(connect_action(Listen), Failed));
    assert!(matches!(connect_action(SynSent), Pending));
    assert!(matches!(connect_action(SynReceived), Pending));
    assert!(matches!(connect_action(Established), Connected));
    assert!(matches!(connect_action(FinWait1), Failed));
    assert!(matches!(connect_action(FinWait2), Failed));
    assert!(matches!(connect_action(CloseWait), Connected));
    assert!(matches!(connect_action(Closing), Failed));
    assert!(matches!(connect_action(LastAck), Failed));
    assert!(matches!(connect_action(TimeWait), Failed));
}

const _: () = verify_connect_state_actions();

pub struct TcpState {
    ephemeral_port: Option<Rc<EphemeralTcpPort>>,
    subchannel_mask: u64,
    connect_req: Option<moto_sdk::ipc::io_channel::Msg>,

    remote_addr: Option<SocketAddr>,

    tx_queue: VecDeque<StreamTxPage>,
    tx_queue_notify: Rc<moto_sdk::async_runtime::LocalNotify>,

    stat_rx_bytes: u64,

    // The client has closed its RX (in posix sense).
    // The underlying moto-netstack socket can't have its RX closed.
    rx_closed: bool,
    // Whether tcp_read_loop is actively watching netstack_socket's rx_waker.
    rx_watching: bool,

    // We cannot send RX bytes/messages to clients until
    // they are ready to process; otherwise if we start sending
    // RX bytes immediately after a listening socket accepted
    // a remote connection, and the client delays processing
    // the accept, the client won't know which connection the
    // incoming RX bytes should be routed to...
    rx_ready: Rc<moto_sdk::async_runtime::LocalNotify>,
    cancel_rx: Option<moto_sdk::async_runtime::oneshot::Sender<()>>,

    // The client has closed its TX (in posix sense).
    // The TX queue above may still have bytes to send.
    // The underlying moto-netstack socket may still have bytes to send.
    tx_closed: bool,

    // Live per-socket I/O tasks (tcp_read_task + tcp_write_task). Whichever
    // finishes second watches netstack_socket until !is_open() so late errors
    // in FinWait1/FinWait2/Closing/LastAck still reach the open client FD.
    io_tasks_alive: u8,
    // Set once any EvtTcpStreamStateChanged with TCP_STATE_CHANGE_CAUSE_RESET
    // has been queued, preventing a redundant Closed(RESET).
    reset_notified: bool,

    // See SO_LINGER in Linux and TcpStream::set_linger() in Rust.
    linger_ms: Option<u32>,
}

impl TcpState {
    pub fn remote_addr(&self) -> &Option<SocketAddr> {
        &self.remote_addr
    }

    pub fn set_subchannel_mask(&mut self, subchannel_mask: u64) {
        self.subchannel_mask = subchannel_mask;
    }

    fn drain_tx(
        &mut self,
        socket: &mut moto_netstack::socket::tcp::Socket,
    ) -> Result<bool, moto_netstack::socket::tcp::SendError> {
        let mut sent_any = false;
        while let Some(buf) = self.tx_queue.front_mut()
            && socket.can_send()
        {
            let sent = socket.send_slice(buf.bytes())?;
            if sent == 0 {
                break;
            }
            sent_any = true;
            if buf.advance(sent) {
                self.tx_queue.pop_front();
            } else {
                break;
            }
        }
        Ok(sent_any)
    }
}

impl MotoSocket {
    pub fn occupies_tcp_tuple(
        moto_socket: &Rc<RefCell<Self>>,
        device_idx: usize,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
    ) -> bool {
        let socket = moto_socket.borrow();
        let super::SocketState::Tcp(state) = &socket.state else {
            return false;
        };
        if socket.base.ip_backend().device_idx != device_idx {
            return false;
        }
        // A local peer can retain the reverse tuple in TIME-WAIT after the
        // client releases its port. Reusing it sends the SYN to that retired
        // connection instead of the listener, so reserve both orientations.
        (socket.base.ip_backend().local_addr == local_addr
            && state.remote_addr == Some(remote_addr))
            || (socket.base.ip_backend().local_addr == remote_addr
                && state.remote_addr == Some(local_addr))
    }

    #[inline]
    pub(super) fn with_tcp_netstack_socket<F, T>(socket: &Rc<RefCell<Self>>, f: F) -> T
    where
        F: FnOnce(u64, &mut moto_netstack::socket::tcp::Socket, &mut TcpState) -> T,
    {
        let mut socket_ref = socket.borrow_mut();
        let socket_mut = &mut *socket_ref;
        let Self { base, state } = socket_mut;

        let tcp_state = state.unwrap_tcp_mut();

        let mut inner = base.runtime.inner.borrow_mut();
        let device = &mut inner.devices[base.ip_backend().device_idx];
        let netstack_socket = device
            .sockets
            .get_mut::<moto_netstack::socket::tcp::Socket>(
                base.ip_backend().handle(base.socket_id),
            );
        f(base.socket_id, netstack_socket, tcp_state)
    }

    /// Like [`Self::with_tcp_netstack_socket`], but hands the closure the
    /// device's socket set and this socket's handle instead of the bare
    /// socket: the identity-changing operations (listen/connect/close/abort/
    /// cookie restore) exist only on the set, so any path that may use one
    /// goes through here.
    #[inline]
    pub(super) fn with_tcp_socket_set<F, T>(socket: &Rc<RefCell<Self>>, f: F) -> T
    where
        F: FnOnce(
            u64,
            &mut moto_netstack::iface::SocketSet,
            moto_netstack::iface::SocketHandle,
            &mut TcpState,
        ) -> T,
    {
        let mut socket_ref = socket.borrow_mut();
        let socket_mut = &mut *socket_ref;
        let Self { base, state } = socket_mut;

        let tcp_state = state.unwrap_tcp_mut();

        let mut inner = base.runtime.inner.borrow_mut();
        let device = &mut inner.devices[base.ip_backend().device_idx];
        f(
            base.socket_id,
            &mut device.sockets,
            base.ip_backend().handle(base.socket_id),
            tcp_state,
        )
    }

    /// Build a best-effort stats snapshot for this TCP socket, used by the
    /// `sys-io-stats-service` socket listing (see [`crate::runtime::net::stats`]).
    pub(crate) fn collect_tcp_stats(
        moto_socket: &Rc<RefCell<Self>>,
    ) -> moto_sdk::sys_io::stats::TcpSocketStatsV1 {
        use moto_sdk::sys_io::stats::TcpSocketStatsV1;

        // Read the netstack state first: with_tcp_netstack_socket() borrows both the
        // socket and the runtime inner, so we must not hold a borrow across it.
        let netstack_state =
            Self::with_tcp_netstack_socket(moto_socket, |_socket_id, netstack_socket, _state| {
                netstack_socket.state()
            });

        let socket_ref = moto_socket.borrow();
        let Self { base, state } = &*socket_ref;
        let tcp_state = state.unwrap_tcp();

        let pid = base.runtime.connection_pid(base.client_handle());

        let (local_addr, local_port) = addr_to_octets(&base.ip_backend().local_addr);
        let (remote_addr, remote_port) = match tcp_state.remote_addr {
            Some(addr) => addr_to_octets(&addr),
            None => ([0u8; 16], 0),
        };

        let pending_accept =
            base.ip_backend().is_private() && tcp_state.connect_req.is_none() && !base.lingering;

        TcpSocketStatsV1 {
            id: base.socket_id(),
            device_id: base.ip_backend().device_idx as u64,
            pid,
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            tcp_state: api_tcp_state(
                netstack_state,
                pending_accept,
                tcp_state.rx_closed,
                tcp_state.tx_closed,
            ),
            protocol_state: tcp_protocol_state(netstack_state),
        }
    }

    fn create_tcp_socket(
        runtime: &NetRuntime,
        device_idx: usize,
        local_addr: SocketAddr,
        client_sender: ClientSender,
        subchannel_mask: u64,
        sizes: TcpBufferSizes,
    ) -> std::io::Result<Rc<RefCell<MotoSocket>>> {
        if runtime.inner.borrow().devices.get(device_idx).is_none() {
            return Err(ErrorKind::NotConnected.into());
        }
        let buffer = |bytes: usize| -> std::io::Result<_> {
            let mut storage = Vec::new();
            if storage.try_reserve_exact(bytes).is_err() {
                runtime.free_caches.reclaim();
                while storage.try_reserve_exact(bytes).is_err() {
                    if !runtime.evict_detached_for_pressure() {
                        return Err(ErrorKind::OutOfMemory.into());
                    }
                }
            }
            storage.resize(bytes, 0);
            Ok(moto_netstack::socket::tcp::SocketBuffer::new(storage))
        };
        let mut netstack_socket =
            moto_netstack::socket::tcp::Socket::new(buffer(sizes.rx)?, buffer(sizes.tx)?);
        // RFC 7323 timestamps: offer timestamps on every outbound SYN so PAWS
        // protects high-throughput links against wrapped sequence numbers.
        netstack_socket.set_tsval_generator(Some(super::super::device::tsval::generator));

        let socket_id = {
            let mut inner = runtime.inner.borrow_mut();
            let socket_id = inner.next_socket_id();
            inner.devices[device_idx]
                .sockets
                .add(socket_id, netstack_socket);
            socket_id
        };

        let base = SocketBase::new_ip(
            socket_id,
            runtime.clone(),
            device_idx,
            local_addr,
            client_sender,
        );

        let socket = MotoSocket::new_ip(
            base,
            SocketState::Tcp(TcpState {
                ephemeral_port: None,
                subchannel_mask,
                connect_req: None,
                remote_addr: None,
                tx_queue: VecDeque::new(),
                tx_queue_notify: Rc::new(moto_sdk::async_runtime::LocalNotify::new()),
                rx_ready: Rc::new(moto_sdk::async_runtime::LocalNotify::new()),
                cancel_rx: None,
                stat_rx_bytes: 0,
                rx_closed: false,
                rx_watching: false,
                tx_closed: false,
                io_tasks_alive: 0,
                reset_notified: false,
                linger_ms: None,
            }),
        )?;

        runtime
            .stats
            .tcp_sockets
            .set(runtime.stats.tcp_sockets.get() + 1);
        runtime
            .stats
            .total_tcp_sockets
            .set(runtime.stats.total_tcp_sockets.get() + 1);

        Ok(socket)
    }

    pub(in crate::runtime::net) fn is_empty_failed_tcp(socket: &Rc<RefCell<Self>>) -> bool {
        Self::with_tcp_netstack_socket(socket, |_socket_id, netstack_socket, state| {
            state.stat_rx_bytes == 0 && netstack_socket.is_empty_failed()
        })
    }

    pub(in crate::runtime::net) fn is_empty_failed_tcp_on_device(
        &self,
        device_idx: usize,
        sockets: &moto_netstack::iface::SocketSet,
    ) -> bool {
        let SocketState::Tcp(tcp_state) = &self.state else {
            return false;
        };
        let ip = self.base.ip_backend();
        ip.device_idx == device_idx
            && tcp_state.stat_rx_bytes == 0
            && sockets
                .get::<moto_netstack::socket::tcp::Socket>(ip.handle(self.base.socket_id))
                .is_empty_failed()
    }

    /// Wrap a passive connection already promoted into `device.sockets` by
    /// `ListenTable` and hand it to its `TcpListener` synchronously. Aborts
    /// via `RstOutbox` if the listener, endpoint, owner client, or connection
    /// is already gone (with zero unread RX bytes).
    pub(in crate::runtime::net) fn adopt_accepted_tcp(
        runtime: &NetRuntime,
        device_idx: usize,
        accepted: moto_netstack::iface::TcpAccepted,
    ) {
        let local_addr = super::super::config::socket_addr_from_endpoint(accepted.local);
        let remote_addr = super::super::config::socket_addr_from_endpoint(accepted.remote);

        let tcp_listener = runtime
            .inner
            .borrow()
            .tcp_listeners
            .get(&accepted.listener_id)
            .cloned();
        let Some(tcp_listener) = tcp_listener else {
            runtime.inner.borrow_mut().devices[device_idx]
                .tcp_abort_and_remove(accepted.handle, false);
            return;
        };

        let (client_sender, ephemeral_port, active) = {
            let listener = tcp_listener.borrow();
            let active = runtime.client_is_active(listener.client_sender().remote_handle())
                && listener.listens_on(local_addr, device_idx);
            (
                listener.client_sender().clone(),
                listener.ephemeral_port(),
                active,
            )
        };
        let empty_failed = active
            && runtime.inner.borrow().devices[device_idx]
                .sockets
                .get::<moto_netstack::socket::tcp::Socket>(accepted.handle)
                .is_empty_failed();
        if !active || empty_failed {
            runtime.inner.borrow_mut().devices[device_idx]
                .tcp_abort_and_remove(accepted.handle, false);
            tcp_listener.borrow().sync_accept_budgets();
            return;
        }

        let socket_id = u64::from(accepted.handle);
        let base = SocketBase::new_ip(
            socket_id,
            runtime.clone(),
            device_idx,
            local_addr,
            client_sender,
        );
        let Ok(moto_socket) = MotoSocket::new_ip(
            base,
            SocketState::Tcp(TcpState {
                ephemeral_port,
                subchannel_mask: 0,
                connect_req: None,
                remote_addr: Some(remote_addr),
                tx_queue: VecDeque::new(),
                tx_queue_notify: Rc::new(moto_sdk::async_runtime::LocalNotify::new()),
                rx_ready: Rc::new(moto_sdk::async_runtime::LocalNotify::new()),
                cancel_rx: None,
                stat_rx_bytes: 0,
                rx_closed: false,
                rx_watching: false,
                tx_closed: false,
                io_tasks_alive: 0,
                reset_notified: false,
                linger_ms: None,
            }),
        ) else {
            tcp_listener.borrow().sync_accept_budgets();
            return;
        };

        runtime
            .stats
            .tcp_sockets
            .set(runtime.stats.tcp_sockets.get() + 1);
        runtime
            .stats
            .total_tcp_sockets
            .set(runtime.stats.total_tcp_sockets.get() + 1);

        TcpListener::on_socket_accepted(tcp_listener, moto_socket);
    }

    /// Grow a passively accepted socket from its floor rings (`16 KiB` RX /
    /// `0 B` TX) to its configured sizes on initial `TcpStreamRxAck` or first
    /// `tcp_tx`, reclaiming caches and evicting detached orphans on OOM.
    /// Returns `false` only when an open send half remains at `0 B` despite a
    /// non-zero target under extreme OOM.
    fn ensure_accepted_tcp_rings(socket: &Rc<RefCell<Self>>) -> bool {
        let admit_step = |netstack_socket: &mut moto_netstack::socket::tcp::Socket| {
            let prev_rx = netstack_socket.recv_capacity();
            let ok = netstack_socket.admit_accepted_rings();
            let has_tx = !netstack_socket.may_send()
                || netstack_socket.send_capacity() > 0
                || netstack_socket.effective_send_capacity() == 0;
            (ok, netstack_socket.recv_capacity() > prev_rx, has_tx)
        };
        let Some((mut ok, mut rx_grew, mut has_tx)) =
            Self::with_tcp_netstack_socket(socket, |_, netstack_socket, _| {
                netstack_socket
                    .is_passive_unadmitted()
                    .then(|| admit_step(netstack_socket))
            })
        else {
            return true;
        };
        if !ok {
            let runtime = socket.borrow().base.runtime.clone();
            runtime.free_caches.reclaim();
            loop {
                let (retry_ok, retry_grew, retry_has_tx) =
                    Self::with_tcp_netstack_socket(socket, |_, netstack_socket, _| {
                        admit_step(netstack_socket)
                    });
                ok = retry_ok;
                rx_grew |= retry_grew;
                has_tx = retry_has_tx;
                if ok || !runtime.evict_detached_for_pressure() {
                    break;
                }
            }
            if !ok {
                has_tx = Self::with_tcp_netstack_socket(socket, |_, netstack_socket, _| {
                    let target_tx = netstack_socket.effective_send_capacity();
                    if netstack_socket.may_send()
                        && netstack_socket.send_capacity() == 0
                        && target_tx > 0
                    {
                        netstack_socket.grow_tx_capacity(TcpBufferSizes::FLOOR.min(target_tx));
                        if target_tx > netstack_socket.send_capacity() {
                            netstack_socket.grow_tx_capacity(target_tx);
                        }
                    }
                    !netstack_socket.may_send()
                        || netstack_socket.send_capacity() > 0
                        || netstack_socket.effective_send_capacity() == 0
                });
            }
        }
        if has_tx && rx_grew {
            socket
                .borrow()
                .base
                .ip_backend()
                .device_notify()
                .notify_one();
        }
        has_tx
    }

    fn reclaim_for_tx_queue(runtime: &NetRuntime, socket: &Rc<RefCell<Self>>) -> bool {
        let try_reserve = || {
            let mut socket_ref = socket.borrow_mut();
            let tx_queue = &mut socket_ref.unwrap_tcp_mut().tx_queue;
            tx_queue.capacity() >= MAX_PENDING_TX_PAGES
                || tx_queue
                    .try_reserve_exact(MAX_PENDING_TX_PAGES - tx_queue.len())
                    .is_ok()
        };
        runtime.free_caches.reclaim();
        loop {
            if try_reserve() {
                return true;
            }
            if !runtime.evict_detached_for_pressure() {
                return false;
            }
        }
    }

    fn abort_tcp_socket_on_oom(runtime: &NetRuntime, moto_socket: Rc<RefCell<Self>>) {
        let device_idx = moto_socket.borrow().base.ip_backend().device_idx;
        if let Some(notice) = Self::invalidate_ip_socket(moto_socket)
            && let Err(notice) = notice.try_send()
        {
            runtime.spawn_device_task(device_idx, notice.send());
        }
    }

    pub(in crate::runtime::net) fn spawn_tcp_read_task(
        runtime: &NetRuntime,
        device_idx: usize,
        weak_socket: Weak<RefCell<Self>>,
    ) {
        runtime.spawn_device_task(device_idx, async move {
            Self::tcp_read_task(weak_socket).await;
        });
    }

    async fn tcp_connect_task(weak_socket: Weak<RefCell<Self>>) {
        let socket_id = {
            let Some(moto_socket) = weak_socket.upgrade() else {
                return;
            };
            moto_socket.borrow().socket_id()
        };
        log::debug!("tcp_connect_task for socket 0x{socket_id:x}.");

        let weak_clone = weak_socket.clone();
        let terminal = std::future::poll_fn(move |cx| {
            let Some(moto_socket) = weak_clone.upgrade() else {
                return Poll::Ready(None);
            };

            Self::with_tcp_netstack_socket(&moto_socket, |_socket_id, netstack_socket, _state| {
                let state = netstack_socket.state();
                match connect_action(state) {
                    ConnectAction::Pending => {
                        netstack_socket.register_recv_waker(cx.waker());
                        Poll::Pending
                    }
                    action => Poll::Ready(Some((state, action))),
                }
            })
        })
        .await;

        let Some((state, action)) = terminal else {
            return;
        };
        log::debug!("TCP connect socket 0x{socket_id:x} reached {state:?}");

        match action {
            ConnectAction::Connected => Self::on_socket_connected(weak_socket).await,
            ConnectAction::Failed | ConnectAction::Pending => {
                Self::on_connect_failed(weak_socket).await
            }
        }
    }

    async fn on_connect_failed(weak_socket: Weak<RefCell<Self>>) {
        let Some(moto_socket) = weak_socket.upgrade() else {
            return;
        };

        let connect_timed_out =
            Self::with_tcp_netstack_socket(&moto_socket, |_socket_id, netstack_socket, _state| {
                netstack_socket.connect_timed_out()
            });

        let reply = {
            let mut socket_ref = moto_socket.borrow_mut();
            let socket_mut = &mut *socket_ref;
            let Self { base, state } = socket_mut;

            let tcp_state = state.unwrap_tcp_mut();
            tcp_state.connect_req.take().map(|mut msg| {
                msg.handle = base.socket_id;
                msg.status = if connect_timed_out {
                    moto_rt::E_TIMED_OUT
                } else {
                    moto_rt::E_NOT_CONNECTED
                };
                (base.sender().clone(), msg)
            })
        };

        Self::drop_tcp_socket(moto_socket);

        if let Some((sender, msg)) = reply {
            let _ = sender.send(msg).await;
        }
    }

    async fn on_socket_connected(weak_socket: Weak<RefCell<Self>>) {
        let Some(moto_socket) = weak_socket.upgrade() else {
            return;
        };

        Self::with_tcp_netstack_socket(&moto_socket, |socket_id, netstack_socket, _state| {
            log::debug!("Socket 0x{socket_id:x} connected.");
            // Without these, remotely dropped sockets may hang around indefinitely.
            netstack_socket
                .set_keep_alive(Some(moto_netstack::time::Duration::from_millis(20_000)));
            netstack_socket.set_timeout(Some(moto_netstack::time::Duration::from_millis(300_000)));
            netstack_socket.set_nagle_enabled(false); // A good idea, generally.
            // Delayed ACKs — see the comment on the accept side
            // (on_incoming_connection); keep the two in sync.
            netstack_socket.set_ack_delay(Some(moto_netstack::time::Duration::from_millis(10)));
        });

        let msg = {
            let mut socket_ref = moto_socket.borrow_mut();
            let socket_mut = &mut *socket_ref;
            let Self { base, state } = socket_mut;

            let tcp_state = state.unwrap_tcp_mut();
            let Some(mut msg) = tcp_state.connect_req.take() else {
                return;
            };
            msg.handle = base.socket_id;
            api_net::put_socket_addr(&mut msg.payload, &base.ip_backend().local_addr);
            msg.status = moto_rt::E_OK;

            msg
        };

        let (runtime, device_idx) = {
            let socket = moto_socket.borrow();
            (
                socket.base.runtime.clone(),
                socket.base.ip_backend().device_idx,
            )
        };
        if Self::publish_ip_socket(moto_socket, msg).await {
            Self::spawn_tcp_read_task(&runtime, device_idx, weak_socket);
        }
    }

    async fn tcp_read_task(weak_socket: Weak<RefCell<Self>>) {
        use futures::FutureExt;

        let Some(moto_socket) = weak_socket.upgrade() else {
            return;
        };
        let (cancel, removed) = moto_sdk::async_runtime::oneshot();
        {
            let mut socket = moto_socket.borrow_mut();
            if socket.base.lingering
                || socket.base.client_sender.is_none()
                || socket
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
            let state = socket.unwrap_tcp_mut();
            assert!(state.cancel_rx.replace(cancel).is_none());
            state.io_tasks_alive = 2;
        }
        let (runtime, device_idx) = {
            let socket = moto_socket.borrow();
            (
                socket.base.runtime.clone(),
                socket.base.ip_backend().device_idx,
            )
        };
        drop(moto_socket);
        let weak_socket_cloned = weak_socket.clone();
        runtime.spawn_device_task(device_idx, async move {
            Self::tcp_write_task(weak_socket_cloned).await
        });

        let receive = Self::tcp_read_loop(weak_socket).fuse();
        let removed = removed.fuse();
        futures::pin_mut!(receive, removed);
        // Netstack wakers do not reach a receive parked on IPC capacity.
        futures::select_biased! {
            _ = removed => (),
            _ = receive => (),
        }
    }

    async fn tcp_read_loop(weak_socket: Weak<RefCell<Self>>) {
        let (socket_id, sender, subchannel_mask, rx_ready, stats, device_notify) = {
            let Some(moto_socket) = weak_socket.upgrade() else {
                return;
            };
            let socket_ref = moto_socket.borrow();
            let Some(sender) = socket_ref.base.client_sender.clone() else {
                return;
            };
            (
                socket_ref.base.socket_id,
                sender,
                socket_ref.unwrap_tcp().subchannel_mask,
                socket_ref.unwrap_tcp().rx_ready.clone(),
                socket_ref.base.runtime.stats.clone(),
                socket_ref.base.ip_backend().device_notify(),
            )
        };
        rx_ready.notified().await;

        log::debug!(
            "TCP RX task for socket 0x{socket_id:x} conn 0x{:x}",
            sender.remote_handle().as_u64()
        );

        // Note: RX messages carry a single page each. Multi-page RX (the
        // mirror of the multi-page TX) was implemented and A/B-measured on
        // 2026-07-11: no throughput change — unlike the client->server
        // direction, where every message costs a task spawn etc., messages
        // in this direction are nearly free on both sides (the pump pushes
        // into the ring directly, the client io thread handles inline), so
        // there is nothing to amortize and the RX costs are per-page.
        loop {
            // Step 1: wait for the socket to become readable.
            let can_recv = std::future::poll_fn(|cx| {
                let Some(moto_socket) = weak_socket.upgrade() else {
                    log::debug!("RX: socket 0x{socket_id:x} gone.");
                    return Poll::Ready(false);
                };
                if moto_socket.borrow().base.lingering {
                    return Poll::Ready(false);
                }

                Self::with_tcp_netstack_socket(
                    &moto_socket,
                    |_socket_id, netstack_socket, state| {
                        if !netstack_socket.may_send() && !state.tx_closed {
                            state.tx_queue_notify.notify_one();
                        }
                        if state.rx_closed {
                            return Poll::Ready(false);
                        }
                        if netstack_socket.can_recv() {
                            log::trace!("RX: socket 0x{socket_id:x} can_recv.");
                            return Poll::Ready(true);
                        }
                        if !netstack_socket.may_recv() {
                            log::debug!(
                                "RX: socket 0x{socket_id:x} !may_recv: {:?}.",
                                netstack_socket.state()
                            );
                            return Poll::Ready(false);
                        }

                        #[cfg(debug_assertions)]
                        {
                            let (state, can_recv) =
                                (netstack_socket.state(), netstack_socket.can_recv());
                            log::trace!(
                                "RX: socket 0x{_socket_id:x} can_recv: {can_recv} in {state:?}"
                            );
                        }

                        state.rx_watching = true;
                        netstack_socket.register_recv_waker(cx.waker());
                        Poll::Pending
                    },
                )
            })
            .await;

            if !can_recv {
                break;
            }

            // Step 3: allocate a page. This is where backpressure happens.
            if !sender.may_alloc_page(subchannel_mask) {
                stats
                    .tcp_rx_alloc_waits
                    .set(stats.tcp_rx_alloc_waits.get() + 1);
            }
            let Ok(page) =
                Self::await_rx_ipc(&weak_socket, sender.alloc_page(subchannel_mask)).await
            else {
                // The client's whole connection went away (the process exited
                // or panicked) while we awaited a free RX page under
                // backpressure. Stop delivering to a dead client rather than
                // unwrapping BadHandle and crashing sys-io.
                log::debug!("RX: socket 0x{socket_id:x} sender gone; stopping RX.");
                break;
            };

            // Step 4: read bytes from the socket. Note that we read at most one page,
            // because to read more, we need to check if the socket has more bytes to read,
            // which is done in step 1 above.
            let mut rx_buf = StreamRxPage::new(page);
            {
                let Some(moto_socket) = weak_socket.upgrade() else {
                    break;
                };
                if moto_socket.borrow().base.lingering {
                    break;
                }

                Self::with_tcp_netstack_socket(&moto_socket, |_, netstack_socket, tcp_state| {
                    if !tcp_state.rx_closed {
                        match netstack_socket.recv_slice(rx_buf.bytes_mut()) {
                            Ok(len) => {
                                rx_buf.consume(len);
                                tcp_state.stat_rx_bytes += len as u64;
                                log::trace!("TCP socket 0x{socket_id:x} RX {len} bytes.");
                            }
                            Err(err) => {
                                if netstack_socket.may_recv() {
                                    log::warn!(
                                        "Unexpected error {err:?} reading bytes from socket 0x{socket_id:x}"
                                    );
                                }
                            }
                        }
                    }
                });
            }
            let sz = rx_buf.len();
            if sz == 0 {
                break;
            }

            // Draining the buffer may reopen a closed receive window, but the
            // window update is only ever *transmitted* by an `iface.poll()`,
            // and the poll task may be asleep with a pre-drain `poll_delay()`.
            // Without this wake a zero-window stall recovers only via the
            // peer's persist probes (~32KB per probe; RX measured at
            // 0.78 MiB/s instead of 16+). moto-netstack's `window_to_update()`
            // gates the actual emission, so this cannot cause an ACK storm.
            device_notify.notify_one();

            // Step 5. Send bytes to the client.
            {
                stats.tcp_rx_msgs.set(stats.tcp_rx_msgs.get() + 1);
                stats.tcp_rx_bytes.set(stats.tcp_rx_bytes.get() + sz as u64);
                let msg = rx_buf.into_tcp_msg(socket_id);
                let page_idx = msg.payload.shared_pages()[0];
                let _ =
                    Self::await_rx_ipc(&weak_socket, sender.send_with_owned_page(msg, page_idx))
                        .await;
            }
        } // loop

        log::debug!("Socket 0x{socket_id:x}: RX task done.");

        // Hand socket-state monitoring to the TX task now that RX is exiting.
        if let Some(moto_socket) = weak_socket.upgrade() {
            let mut socket = moto_socket.borrow_mut();
            let tcp_state = socket.unwrap_tcp_mut();
            tcp_state.rx_watching = false;
            tcp_state.tx_queue_notify.notify_one();
        }

        let sent =
            Self::tcp_state_change_notify(weak_socket.clone(), api_net::TcpState::WriteOnly).await;
        Self::finish_io_task(weak_socket, sent).await;
    }

    /// Await an RX IPC step (`alloc_page` or `send_with_owned_page`), handing
    /// socket-state monitoring to `tcp_write_task` only if the step suspends.
    async fn await_rx_ipc<F>(weak_socket: &Weak<RefCell<Self>>, fut: F) -> F::Output
    where
        F: std::future::Future,
    {
        let mut fut = std::pin::pin!(fut);
        let mut handed_off = false;
        std::future::poll_fn(|cx| {
            if let Poll::Ready(val) = fut.as_mut().poll(cx) {
                return Poll::Ready(val);
            }
            if !handed_off {
                handed_off = true;
                if let Some(moto_socket) = weak_socket.upgrade() {
                    let mut socket = moto_socket.borrow_mut();
                    let tcp_state = socket.unwrap_tcp_mut();
                    if std::mem::replace(&mut tcp_state.rx_watching, false) {
                        tcp_state.tx_queue_notify.notify_one();
                    }
                }
            }
            Poll::Pending
        })
        .await
    }

    async fn tcp_write_task(weak_socket: Weak<RefCell<Self>>) {
        let (tx_queue_notify, device_notify, socket_id) = {
            let Some(socket) = weak_socket.upgrade() else {
                return;
            };
            let socket = socket.borrow();
            if socket.base.lingering {
                return;
            }
            (
                socket.unwrap_tcp().tx_queue_notify.clone(),
                socket.base.ip_backend().device_notify(),
                socket.base.socket_id,
            )
        };

        enum Step {
            WaitForData { watch_socket: bool },
            Sent,
            Done,
        }

        loop {
            let step = std::future::poll_fn(|cx| {
                let Some(socket) = weak_socket.upgrade() else {
                    return Poll::Ready(Step::Done);
                };
                if socket.borrow().base.lingering {
                    return Poll::Ready(Step::Done);
                }
                Self::with_tcp_netstack_socket(&socket, |_, tcp, state| {
                    // FIN must follow the last staged byte even when that byte
                    // filled the send ring. Check before arming its waker.
                    if !tcp.may_send() || (state.tx_closed && state.tx_queue.is_empty()) {
                        return Poll::Ready(Step::Done);
                    }
                    if !tcp.can_send() {
                        tcp.register_send_waker(cx.waker());
                        return Poll::Pending;
                    }
                    if state.tx_queue.is_empty() {
                        return Poll::Ready(Step::WaitForData {
                            watch_socket: !state.rx_watching,
                        });
                    }
                    match state.drain_tx(tcp) {
                        Ok(true) => Poll::Ready(Step::Sent),
                        Ok(false) => {
                            tcp.register_send_waker(cx.waker());
                            Poll::Pending
                        }
                        Err(err) => {
                            log::error!("TCP TX: socket 0x{socket_id:x} rejected send: {err:?}.");
                            Poll::Ready(Step::Done)
                        }
                    }
                })
            })
            .await;
            match step {
                Step::WaitForData {
                    watch_socket: false,
                } => tx_queue_notify.notified().await,
                Step::WaitForData { watch_socket: true } => {
                    let mut notified = std::pin::pin!(tx_queue_notify.notified());
                    std::future::poll_fn(|cx| {
                        if notified.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(());
                        }
                        let Some(socket) = weak_socket.upgrade() else {
                            return Poll::Ready(());
                        };
                        if socket.borrow().base.lingering {
                            return Poll::Ready(());
                        }
                        Self::with_tcp_netstack_socket(&socket, |_, tcp, state| {
                            if !tcp.may_send() || state.tx_closed || !state.tx_queue.is_empty() {
                                return Poll::Ready(());
                            }
                            if !state.rx_watching {
                                tcp.register_send_waker(cx.waker());
                            }
                            Poll::Pending
                        })
                    })
                    .await;
                }
                Step::Sent => device_notify.notify_one(),
                Step::Done => break,
            }
        }

        log::debug!("Socket 0x{socket_id:x} TX task done.");
        if let Some(moto_socket) = weak_socket.upgrade() {
            if moto_socket.borrow().base.lingering {
                return;
            }
            let closed =
                Self::with_tcp_socket_set(&moto_socket, |_socket_id, sockets, handle, state| {
                    let may_send = sockets
                        .get::<moto_netstack::socket::tcp::Socket>(handle)
                        .may_send();
                    if may_send {
                        sockets.tcp_close(handle);
                    }
                    state.tx_closed = true;
                    state.tx_queue.clear();

                    may_send
                });
            if closed {
                device_notify.notify_one();
            }
        }
        let sent =
            Self::tcp_state_change_notify(weak_socket.clone(), api_net::TcpState::ReadOnly).await;
        Self::finish_io_task(weak_socket, sent).await;
    }

    async fn finish_io_task(weak_socket: Weak<RefCell<Self>>, sent_ok: bool) {
        let should_watch = {
            let Some(moto_socket) = weak_socket.upgrade() else {
                return;
            };
            let mut socket = moto_socket.borrow_mut();
            if socket.base.lingering {
                return;
            }
            let state = socket.unwrap_tcp_mut();
            debug_assert!(state.io_tasks_alive > 0);
            state.io_tasks_alive = state.io_tasks_alive.saturating_sub(1);
            sent_ok && state.io_tasks_alive == 0 && !state.reset_notified
        };
        if should_watch {
            Self::watch_tcp_close(weak_socket).await;
        }
    }

    async fn watch_tcp_close(weak_socket: Weak<RefCell<Self>>) {
        let tx_queue_notify = {
            let Some(socket) = weak_socket.upgrade() else {
                return;
            };
            let socket_ref = socket.borrow();
            if socket_ref.base.lingering {
                return;
            }
            socket_ref.unwrap_tcp().tx_queue_notify.clone()
        };

        let mut notified = std::pin::pin!(tx_queue_notify.notified());
        let closed_with_error = std::future::poll_fn(|cx| {
            loop {
                let Some(socket) = weak_socket.upgrade() else {
                    return Poll::Ready(false);
                };
                if socket.borrow().base.lingering {
                    return Poll::Ready(false);
                }
                let done = Self::with_tcp_netstack_socket(&socket, |_, tcp, _| {
                    if !tcp.is_open() {
                        Some(tcp.closed_with_error())
                    } else {
                        tcp.register_recv_waker(cx.waker());
                        None
                    }
                });
                if let Some(err) = done {
                    return Poll::Ready(err);
                }
                if notified.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                // Consume any pre-existing permit (e.g. from SHUT_WR or RX
                // handoff) and re-arm so close/detach cancels immediately.
                notified.set(tx_queue_notify.notified());
            }
        })
        .await;

        if closed_with_error {
            Self::tcp_state_change_notify(weak_socket, api_net::TcpState::Closed).await;
        }
    }

    async fn tcp_state_change_notify(
        weak_socket: Weak<RefCell<Self>>,
        new_state: api_net::TcpState,
    ) -> bool {
        let Some(moto_socket) = weak_socket.upgrade() else {
            return false;
        };

        // The cause rides with the state so the client can report
        // ECONNRESET faithfully; every non-reset death leaves it zero.
        let (socket_id, sender, cause_reset) = {
            let mut socket_ref = moto_socket.borrow_mut();
            if socket_ref.base.lingering
                || !matches!(
                    socket_ref.base.ip_backend().publication,
                    super::IpSocketPublication::Published
                )
            {
                return false;
            }
            // A socket retired to TIME-WAIT has no client to tell.
            let Some(sender) = socket_ref.base.client_sender.clone() else {
                return false;
            };
            let socket_id = socket_ref.base.socket_id;
            let device_idx = socket_ref.base.ip_backend().device_idx;
            let handle = socket_ref.base.ip_backend().handle(socket_id);
            let cause_reset = socket_ref.base.runtime.inner.borrow().devices[device_idx]
                .sockets
                .get::<moto_netstack::socket::tcp::Socket>(handle)
                .closed_with_error();
            if cause_reset {
                socket_ref.unwrap_tcp_mut().reset_notified = true;
            }
            (socket_id, sender, cause_reset)
        };

        let mut msg = moto_sdk::ipc::io_channel::Msg::new();
        msg.command = api_net::NetCmd::EvtTcpStreamStateChanged as u16;
        msg.handle = socket_id;
        msg.payload.args_32_mut()[0] = new_state.into();
        if cause_reset {
            msg.payload.args_32_mut()[1] = api_net::TCP_STATE_CHANGE_CAUSE_RESET;
        }

        msg.status = moto_rt::E_OK;
        drop(moto_socket);
        sender.send(msg).await.is_ok()
    }

    pub(super) fn on_tcp_socket_drop(base: &mut super::SocketBase, state: &mut TcpState) {
        assert!(!base.lingering);
        assert!(state.tx_closed);
        assert!(state.rx_closed);
        assert!(state.tx_queue.is_empty());

        base.runtime
            .stats
            .tcp_sockets
            .set(base.runtime.stats.tcp_sockets.get() - 1);
    }

    pub(super) fn prepare_removed_tcp(
        socket: &Rc<RefCell<Self>>,
    ) -> Option<moto_sdk::ipc::io_channel::Msg> {
        let (orphan_cleanup, connect_req) = {
            let mut socket = socket.borrow_mut();
            let was_lingering = std::mem::replace(&mut socket.base.lingering, false);
            let orphan_cleanup =
                was_lingering.then(|| (socket.base.runtime.clone(), socket.base.socket_id));
            let connect_req = socket.unwrap_tcp_mut().connect_req.take();
            (orphan_cleanup, connect_req)
        };
        if let Some((runtime, socket_id)) = orphan_cleanup {
            runtime.orphans.remove(socket_id);
        }
        connect_req
    }

    /// Drop the TCP socket synchronously, queuing any owed RST into the
    /// interface's outbox and removing the netstack socket immediately while
    /// preserving any `Interface::time_wait` entry.
    pub fn drop_tcp_socket(moto_socket: Rc<RefCell<Self>>) {
        Self::drop_tcp_socket_inner(moto_socket, false);
    }

    /// Like [`Self::drop_tcp_socket`], but also evict any `Interface::time_wait`
    /// entry for this socket without emitting an RST (explicit `SO_LINGER(0)`
    /// or device teardown).
    pub(super) fn drop_tcp_socket_evicting_time_wait(moto_socket: Rc<RefCell<Self>>) {
        Self::drop_tcp_socket_inner(moto_socket, true);
    }

    fn drop_tcp_socket_inner(moto_socket: Rc<RefCell<Self>>, evict_time_wait: bool) {
        let socket_id = {
            let mut socket_ref = moto_socket.borrow_mut();
            let socket_mut = &mut *socket_ref;
            let Self { base, state } = socket_mut;
            let socket_id = base.socket_id;
            let client_handle = base.client_handle();
            let device_idx = base.ip_backend().device_idx;
            let handle = base.ip_backend().handle(socket_id);
            let tcp_state = state.unwrap_tcp_mut();

            let was_lingering = std::mem::replace(&mut base.lingering, false);
            if was_lingering {
                base.runtime.orphans.remove(socket_id);
            }
            tcp_state.rx_closed = true;
            tcp_state.tx_closed = true;
            // A stream can be dropped before its client enables RX. Wake
            // that pre-I/O gate so its task can observe socket teardown.
            tcp_state.rx_ready.notify_one();
            tcp_state.cancel_rx.take();
            tcp_state.tx_queue_notify.notify_one();
            tcp_state.tx_queue.clear();

            let already_removed =
                std::mem::replace(&mut base.ip_backend_mut().netstack_removed, true);
            let mut runtime_ref = base.runtime.inner.borrow_mut();
            if !already_removed {
                runtime_ref.devices[device_idx].tcp_abort_and_remove(handle, evict_time_wait);
            }

            // Sockets can linger long after their clients are gone.
            if let Some(client) = runtime_ref.clients.get_mut(&client_handle) {
                let _ = client.sockets.remove(&socket_id);
            }
            runtime_ref.sockets.remove(&socket_id);
            runtime_ref.devices.reap(device_idx);
            socket_id
        };

        log::debug!("Dropping TCP socket 0x{socket_id:x}.");
        drop(moto_socket);
    }

    /// Synchronously close a TCP socket: either drop/abort immediately or hand
    /// its remaining TX bytes and close deadline to `moto-netstack` and enroll
    /// it in `runtime.orphans` (zero tasks spawned).
    fn close_tcp_socket_sync(
        moto_socket: Rc<RefCell<MotoSocket>>,
        consumed_rx: Option<u64>,
        dead_client: bool,
    ) {
        enum Decision {
            Abort,
            DropTimeWait,
            Orphan {
                linger_ms: u32,
                has_pending_tx: bool,
            },
        }

        let (runtime, socket_id, device_idx, client_handle, handle) = {
            let socket = moto_socket.borrow();
            let socket_id = socket.base.socket_id;
            (
                socket.base.runtime.clone(),
                socket_id,
                socket.base.ip_backend().device_idx,
                socket.base.client_handle(),
                socket.base.ip_backend().handle(socket_id),
            )
        };
        runtime.reclaim_if_pressured();

        let decision =
            Self::with_tcp_socket_set(&moto_socket, |_socket_id, sockets, handle, state| {
                let netstack_socket = sockets.get_mut::<moto_netstack::socket::tcp::Socket>(handle);

                if matches!(
                    netstack_socket.state(),
                    NetstackTcpState::Closed
                        | NetstackTcpState::Listen
                        | NetstackTcpState::SynSent
                        | NetstackTcpState::SynReceived
                ) {
                    state.tx_queue.clear();
                    return Decision::Abort;
                }
                if Some(0) == state.linger_ms {
                    return Decision::Abort;
                }
                if netstack_socket.state() == NetstackTcpState::TimeWait {
                    state.tx_queue.clear();
                    return Decision::DropTimeWait;
                }
                let unread_rx = netstack_socket.recv_queue() > 0
                    || consumed_rx.is_some_and(|read| read < state.stat_rx_bytes);
                if unread_rx {
                    return Decision::Abort;
                }
                if dead_client && netstack_socket.is_passive_unadmitted() {
                    return Decision::Abort;
                }
                if state.drain_tx(netstack_socket).is_err() {
                    return Decision::Abort;
                }
                if !netstack_socket.may_send() {
                    state.tx_queue.clear();
                }

                Decision::Orphan {
                    linger_ms: state.linger_ms.take().unwrap_or(DEFAULT_LINGER_MS),
                    has_pending_tx: netstack_socket.send_queue() > 0 || !state.tx_queue.is_empty(),
                }
            });

        let (linger_ms, has_pending_tx) = match decision {
            Decision::Abort => {
                log::debug!("TCP socket 0x{socket_id:x}: aborting on close.");
                Self::drop_tcp_socket_evicting_time_wait(moto_socket);
                return;
            }
            Decision::DropTimeWait => {
                log::debug!("TCP socket 0x{socket_id:x}: detaching already-TIME-WAIT socket.");
                Self::drop_tcp_socket(moto_socket);
                return;
            }
            Decision::Orphan {
                linger_ms,
                has_pending_tx,
            } => (linger_ms, has_pending_tx),
        };

        if !runtime
            .orphans
            .can_admit(dead_client, has_pending_tx, |id, dev| {
                runtime.orphan_has_pending_tx(id, dev)
            })
        {
            log::debug!("TCP socket 0x{socket_id:x}: orphan cap reached; aborting.");
            Self::drop_tcp_socket_evicting_time_wait(moto_socket);
            return;
        }

        let linger = std::time::Duration::from_millis(u64::from(linger_ms));
        let try_enroll = || -> Option<bool> {
            let mut socket_ref = moto_socket.borrow_mut();
            let state = socket_ref.unwrap_tcp_mut();
            let mut inner = runtime.inner.borrow_mut();
            let device = &mut inner.devices[device_idx];
            if !device.try_tcp_close_orphaned_slices(
                handle,
                state.tx_queue.iter().map(StreamTxPage::bytes),
                linger,
            ) {
                return None;
            }
            state.tx_queue.clear();
            Some(
                device
                    .sockets
                    .get::<moto_netstack::socket::tcp::Socket>(handle)
                    .is_open(),
            )
        };

        let still_open = match try_enroll() {
            Some(still_open) => still_open,
            None => {
                runtime.free_caches.reclaim();
                loop {
                    if let Some(still_open) = try_enroll() {
                        break still_open;
                    }
                    if !runtime.evict_detached_for_pressure() {
                        Self::drop_tcp_socket_evicting_time_wait(moto_socket);
                        return;
                    }
                }
            }
        };

        if !still_open {
            Self::drop_tcp_socket(moto_socket);
            return;
        }

        {
            let mut socket_ref = moto_socket.borrow_mut();
            socket_ref.base.lingering = true;
            socket_ref.base.release_client_sender();
            let state = socket_ref.unwrap_tcp_mut();
            state.rx_closed = true;
            state.tx_closed = true;
            state.cancel_rx.take();
            state.rx_ready.notify_one();
            state.tx_queue_notify.notify_one();
        }
        if let Some(client) = runtime.inner.borrow_mut().clients.get_mut(&client_handle) {
            client.sockets.remove(&socket_id);
        }

        debug_assert_eq!(
            has_pending_tx,
            runtime.orphan_has_pending_tx(socket_id, device_idx)
        );
        match runtime.orphans.enter(
            socket_id,
            device_idx,
            client_handle,
            dead_client,
            has_pending_tx,
            |id, dev| runtime.orphan_has_pending_tx(id, dev),
        ) {
            Ok(Some(evicted)) => runtime.evict_orphan_socket(evicted),
            Ok(None) => {}
            Err(()) => {
                Self::drop_tcp_socket_evicting_time_wait(moto_socket);
                return;
            }
        }
        log::debug!("TCP socket 0x{socket_id:x}: detached orphan ({linger_ms}ms deadline).");
    }

    /// Channel teardown is a resource boundary: a small dead-client orphan
    /// budget lets accepted writes finish before their bounded deadline expires.
    pub fn reclaim_tcp_socket(moto_socket: Rc<RefCell<Self>>) {
        if moto_socket.borrow().base.lingering {
            return;
        }
        Self::close_tcp_socket_sync(moto_socket, None, true);
    }

    /* ----------------------------------- API calls ------------------------------------ */
    pub async fn tcp_connect(
        runtime: &NetRuntime,
        msg: moto_sdk::ipc::io_channel::Msg,
        sender: &ClientSender,
    ) -> std::io::Result<()> {
        let subchannel_idx = msg.payload.args_8()[23];
        if subchannel_idx >= api_net::IO_SUBCHANNELS {
            return Err(ErrorKind::InvalidInput.into());
        }
        let subchannel_mask = api_net::io_subchannel_mask(subchannel_idx);
        let remote_addr = api_net::get_socket_addr(&msg.payload);

        log::debug!(
            "sys-io: 0x{:x}: tcp connect to {:?}",
            sender.remote_handle().as_u64(),
            remote_addr
        );

        let Some((device_idx, local_ip_addr)) = runtime.find_route(&remote_addr.ip()) else {
            log::debug!(
                "sys-io: 0x{:x}: tcp connect to {:?}: route not found",
                sender.remote_handle().as_u64(),
                remote_addr
            );

            return Err(ErrorKind::NetworkUnreachable.into());
        };

        // A caller deadline may shorten, but never extend, the protocol's
        // bounded active-open lifetime; reject already-expired deadlines
        // before allocating a port or socket rings.
        let default_timeout =
            moto_netstack::time::Duration::from_micros(DEFAULT_CONNECT_TIMEOUT.as_micros() as u64);
        let timeout = match api_net::tcp_stream_connect_timeout(&msg) {
            None => default_timeout,
            Some(deadline) => {
                let now = moto_rt::time::Instant::now();
                if deadline <= now {
                    return Err(ErrorKind::TimedOut.into());
                }
                let micros = deadline
                    .duration_since(now)
                    .as_nanos()
                    .div_ceil(1_000)
                    .max(1);
                moto_netstack::time::Duration::from_micros(
                    u64::try_from(micros).unwrap_or(u64::MAX),
                )
                .min(default_timeout)
            }
        };

        let local_port = runtime
            .get_ephemeral_tcp_port(device_idx, local_ip_addr, remote_addr)
            .ok_or_else(|| {
                log::warn!("Failed to allocate local port for {local_ip_addr:?}.");
                std::io::Error::from(ErrorKind::OutOfMemory)
            })?;

        let local_addr = SocketAddr::new(local_ip_addr, local_port.port);

        // Create the socket.
        let weak_socket = {
            let moto_socket = Self::create_tcp_socket(
                runtime,
                device_idx,
                local_addr,
                sender.clone(),
                subchannel_mask,
                TcpBufferSizes::from_payload(&msg.payload),
            )?;

            Self::with_tcp_netstack_socket(&moto_socket, |_socket_id, netstack_socket, _state| {
                netstack_socket.set_timeout(Some(timeout));
            });

            // Issue the moto-netstack connect request.
            let connect_result = {
                let mut socket_ref = moto_socket.borrow_mut();
                let socket_mut = &mut *socket_ref;
                let Self { base, state } = socket_mut;
                let state = state.unwrap_tcp_mut();

                state.ephemeral_port = Some(local_port);
                state.connect_req = Some(msg);
                state.remote_addr = Some(remote_addr);

                log::debug!(
                    "TCP connect: socket 0x{:x} {local_addr:?} => {remote_addr:?}.",
                    base.socket_id
                );
                base.runtime.inner.borrow_mut().devices[base.ip_backend().device_idx].tcp_connect(
                    base.ip_backend().handle(base.socket_id),
                    local_addr,
                    remote_addr,
                )
            };
            if connect_result.is_err() {
                log::debug!("Discarding TCP socket after connect setup failed.");
                Self::drop_tcp_socket(moto_socket);
                return Err(ErrorKind::ConnectionRefused.into());
            }

            Rc::downgrade(&moto_socket)
        };

        // Spawn the socket task.

        runtime.spawn_device_task(device_idx, async move {
            Self::tcp_connect_task(weak_socket).await;
        });

        Ok(())
    }

    pub fn tcp_tx(
        runtime: &NetRuntime,
        msg: moto_sdk::ipc::io_channel::Msg,
        sender: &moto_sdk::ipc::io_channel::Sender,
    ) -> std::io::Result<()> {
        let mut batch =
            StreamTxBatch::decode(&msg, sender, true).map_err(|_| ErrorKind::InvalidInput)?;

        let moto_socket = Self::lookup_client_tcp_socket(runtime, &msg, sender)?;
        if moto_socket.borrow().unwrap_tcp().tx_closed {
            return Err(ErrorKind::NotConnected.into());
        }
        if !Self::ensure_accepted_tcp_rings(&moto_socket) {
            drop(batch);
            Self::abort_tcp_socket_on_oom(runtime, moto_socket);
            return Err(ErrorKind::OutOfMemory.into());
        }
        let total = batch.total_bytes();
        let page_count = batch.page_count();
        let sent_any = loop {
            let step = Self::with_tcp_netstack_socket(
                &moto_socket,
                |socket_id, netstack_socket, state| {
                    if state.tx_closed {
                        return Err(ErrorKind::NotConnected.into());
                    }
                    if state.tx_queue.len() + page_count > MAX_PENDING_TX_PAGES {
                        return Err(ErrorKind::InvalidInput.into());
                    }
                    let fast_path = state.tx_queue.is_empty() && netstack_socket.can_send();
                    let may_spill = page_count > 0
                        && (!fast_path
                            || netstack_socket
                                .send_capacity()
                                .saturating_sub(netstack_socket.send_queue())
                                < total);
                    if may_spill
                        && state.tx_queue.capacity() < MAX_PENDING_TX_PAGES
                        && state
                            .tx_queue
                            .try_reserve_exact(MAX_PENDING_TX_PAGES - state.tx_queue.len())
                            .is_err()
                    {
                        return Ok(None);
                    }

                    runtime
                        .stats
                        .tcp_tx_msgs
                        .set(runtime.stats.tcp_tx_msgs.get() + 1);
                    runtime
                        .stats
                        .tcp_tx_bytes
                        .set(runtime.stats.tcp_tx_bytes.get() + total as u64);

                    let mut sent_any = false;
                    if fast_path {
                        for idx in 0..page_count {
                            let Some(mut page) = batch.take_next(idx) else {
                                continue;
                            };
                            while page.remaining() > 0 && netstack_socket.can_send() {
                                match netstack_socket.send_slice(page.bytes()) {
                                    Ok(0) => break,
                                    Ok(sent) => {
                                        sent_any = true;
                                        if page.advance(sent) {
                                            break;
                                        }
                                    }
                                    Err(err) => {
                                        log::error!(
                                            "TCP TX: socket 0x{socket_id:x} rejected send: {err:?}."
                                        );
                                        state.tx_closed = true;
                                        state.tx_queue_notify.notify_one();
                                        return Err(ErrorKind::NotConnected.into());
                                    }
                                }
                            }
                            if page.remaining() > 0 {
                                state.tx_queue.push_back(page);
                                batch.drain_into(&mut state.tx_queue);
                                state.tx_queue_notify.notify_one();
                                break;
                            }
                            // Fully consumed page drops here, freeing its IoPage immediately.
                        }
                    } else if page_count > 0 {
                        batch.drain_into(&mut state.tx_queue);
                        state.tx_queue_notify.notify_one();
                    }

                    debug_assert!(state.tx_queue.len() <= MAX_PENDING_TX_PAGES);
                    Ok::<_, std::io::Error>(Some(sent_any))
                },
            )?;
            if let Some(sent_any) = step {
                break sent_any;
            }
            // TcpStreamTx is fire-and-forget on moto-sdk, so silently dropping a
            // batch on OOM would punch a hole in the TCP byte stream; reclaim
            // caches/orphans first and reset the stream if OOM is unrecoverable.
            if !Self::reclaim_for_tx_queue(runtime, &moto_socket) {
                drop(batch);
                Self::abort_tcp_socket_on_oom(runtime, moto_socket);
                return Err(ErrorKind::OutOfMemory.into());
            }
        };

        if sent_any {
            moto_socket
                .borrow()
                .base
                .ip_backend()
                .device_notify()
                .notify_one();
        }
        Ok(())
    }

    pub fn tcp_rx_ack_received(
        runtime: &NetRuntime,
        msg: &moto_sdk::ipc::io_channel::Msg,
        sender: &moto_sdk::ipc::io_channel::Sender,
    ) {
        runtime
            .stats
            .tcp_rx_acks
            .set(runtime.stats.tcp_rx_acks.get() + 1);
        if let Ok(socket) = Self::lookup_client_tcp_socket(runtime, msg, sender) {
            if !Self::ensure_accepted_tcp_rings(&socket) {
                Self::abort_tcp_socket_on_oom(runtime, socket);
                return;
            }
            socket.borrow().unwrap_tcp().rx_ready.notify_one();
        }
    }

    fn lookup_client_tcp_socket(
        runtime: &NetRuntime,
        msg: &moto_sdk::ipc::io_channel::Msg,
        sender: &moto_sdk::ipc::io_channel::Sender,
    ) -> std::io::Result<Rc<RefCell<Self>>> {
        let socket = runtime
            .inner
            .borrow()
            .sockets
            .get(&msg.handle)
            .cloned()
            .ok_or(ErrorKind::NotFound)?;
        let socket_ref = socket.borrow();
        if socket_ref.base.client_handle() != sender.remote_handle() {
            return Err(ErrorKind::NotFound.into());
        }
        let data = msg.command == api_net::NetCmd::TcpStreamTx as u16
            || msg.command == api_net::NetCmd::TcpStreamRxAck as u16;
        if !matches!(socket_ref.state, SocketState::Tcp(_)) {
            return Err(if data {
                ErrorKind::InvalidInput
            } else {
                ErrorKind::InvalidData
            }
            .into());
        }
        // Late data messages keep their normal semantics during linger:
        // TX sees tx_closed and a final RX ACK is harmless.
        if (!data && socket_ref.base.lingering)
            || !matches!(
                socket_ref.base.ip_backend().publication,
                super::IpSocketPublication::Published
            )
        {
            return Err(ErrorKind::NotFound.into());
        }
        drop(socket_ref);
        Ok(socket)
    }

    pub async fn tcp_getsockopt(
        runtime: &NetRuntime,
        msg: moto_sdk::ipc::io_channel::Msg,
        sender: &moto_sdk::ipc::io_channel::Sender,
    ) -> std::io::Result<()> {
        let moto_socket = Self::lookup_client_tcp_socket(runtime, &msg, sender)?;

        let options = msg.payload.args_64()[0];
        if options == 0 {
            return Err(ErrorKind::InvalidInput.into());
        }

        let mut resp = msg;
        match options {
            api_net::TCP_OPTION_NODELAY => {
                let nagle_enabled = Self::with_tcp_netstack_socket(
                    &moto_socket,
                    |_socket_id, netstack_socket, _state| netstack_socket.nagle_enabled(),
                );
                let nodelay = !nagle_enabled;
                resp.payload.args_64_mut()[0] = if nodelay { 1 } else { 0 };
            }
            api_net::TCP_OPTION_LINGER => {
                let linger = moto_socket.borrow().unwrap_tcp().linger_ms;
                if let Some(ms) = linger {
                    resp.payload.args_32_mut()[2] = 1;
                    resp.payload.args_32_mut()[3] = ms;
                } else {
                    resp.payload.args_32_mut()[2] = 0;
                }
            }
            api_net::TCP_OPTION_TTL => {
                let hop_limit = Self::with_tcp_netstack_socket(
                    &moto_socket,
                    |_socket_id, netstack_socket, _state| netstack_socket.hop_limit(),
                );
                let ttl = if let Some(hop_limit) = hop_limit {
                    hop_limit as u32
                } else {
                    64 // This is what moto-netstack documentation implies.
                };
                resp.payload.args_32_mut()[0] = ttl;
            }
            api_net::TCP_OPTION_RCVBUF | api_net::TCP_OPTION_SNDBUF => {
                let effective = Self::with_tcp_netstack_socket(
                    &moto_socket,
                    |_socket_id, netstack_socket, _state| {
                        if options == api_net::TCP_OPTION_RCVBUF {
                            netstack_socket.effective_recv_capacity()
                        } else {
                            netstack_socket.effective_send_capacity()
                        }
                    },
                );
                resp.payload.args_64_mut()[1] = effective as u64;
            }
            _ => {
                log::debug!("Invalid option 0x{options}");
                return Err(ErrorKind::InvalidInput.into());
            }
        }

        resp.status = moto_rt::E_OK;
        let _ = sender.send(resp).await;

        Ok(())
    }

    pub fn tcp_setsockopt(
        runtime: &NetRuntime,
        msg: &mut moto_sdk::ipc::io_channel::Msg,
        sender: &moto_sdk::ipc::io_channel::Sender,
    ) -> std::io::Result<()> {
        let socket_id = msg.handle;
        let moto_socket = Self::lookup_client_tcp_socket(runtime, msg, sender)?;

        let options = msg.payload.args_64()[0];
        if options == 0 {
            return Err(ErrorKind::InvalidInput.into());
        }

        log::debug!("TCP setsockopt 0x{options:x} for socket 0x{socket_id:x}.");

        if options == api_net::TCP_OPTION_NODELAY {
            let nodelay_u64 = msg.payload.args_64()[1];
            let nodelay = match nodelay_u64 {
                1 => true,
                0 => false,
                _ => {
                    return Err(ErrorKind::InvalidInput.into());
                }
            };

            log::debug!("TCP setsockopt NODELAY({nodelay}) for socket 0x{socket_id:x}.");
            Self::with_tcp_netstack_socket(&moto_socket, |_socket_id, netstack_socket, _state| {
                netstack_socket.set_nagle_enabled(!nodelay);
            });
        } else if options == api_net::TCP_OPTION_LINGER {
            let linger_ms = if msg.payload.args_32()[2] == 0 {
                None
            } else {
                Some(msg.payload.args_32()[3].min(MAX_LINGER_MS))
            };

            log::debug!("TCP setsockopt LINGER({linger_ms:?}) for socket 0x{socket_id:x}.");
            moto_socket.borrow_mut().unwrap_tcp_mut().linger_ms = linger_ms;
        } else if options == api_net::TCP_OPTION_TTL {
            let ttl = msg.payload.args_32()[2];
            if ttl == 0 || ttl > 255 {
                return Err(ErrorKind::InvalidInput.into());
            };

            Self::with_tcp_netstack_socket(&moto_socket, |_socket_id, netstack_socket, _state| {
                netstack_socket.set_hop_limit(Some(ttl as u8));
            });
        } else if options == api_net::TCP_OPTION_RCVBUF || options == api_net::TCP_OPTION_SNDBUF {
            let bytes = TcpBufferSizes::normalize(msg.payload.args_64()[1]);
            let effective = Self::with_tcp_netstack_socket(
                &moto_socket,
                |_socket_id, netstack_socket, _state| {
                    if options == api_net::TCP_OPTION_RCVBUF {
                        netstack_socket.grow_rx_capacity(bytes);
                        netstack_socket.effective_recv_capacity()
                    } else {
                        netstack_socket.grow_tx_capacity(bytes);
                        netstack_socket.effective_send_capacity()
                    }
                },
            );
            // The reply reports the effective size: a clamped request must
            // read back clamped, never as the number the caller asked for.
            msg.payload.args_64_mut()[1] = effective as u64;
        } else {
            let shut_rd = options & api_net::TCP_OPTION_SHUT_RD != 0;
            let shut_wr = options & api_net::TCP_OPTION_SHUT_WR != 0;
            if options & !(api_net::TCP_OPTION_SHUT_RD | api_net::TCP_OPTION_SHUT_WR) != 0 {
                log::debug!("Unknown TCP option 0x{options:x}.");
                return Err(ErrorKind::InvalidInput.into());
            }

            log::debug!(
                "TCP setsockopt SHUTDOWN(rd: {shut_rd}, wr: {shut_wr}) for socket 0x{socket_id:x}."
            );
            let notify_device =
                Self::with_tcp_socket_set(&moto_socket, |_socket_id, sockets, handle, state| {
                    let netstack_socket =
                        sockets.get_mut::<moto_netstack::socket::tcp::Socket>(handle);
                    if shut_rd {
                        state.rx_closed = true;
                        // Data after our FIN now earns an RST (Linux
                        // RCV_SHUTDOWN semantics); before the FIN the
                        // netstack keeps absorbing, as Linux does.
                        netstack_socket.set_rx_shutdown();
                        state.rx_ready.notify_one();
                    }

                    if shut_wr {
                        state.tx_closed = true;
                        // Record tx_closed in FIFO order behind queued TX pages
                        // and acknowledge immediately without waiting on peer
                        // window space. Queue FIN now if tx_queue is empty;
                        // otherwise tcp_write_task drains tx_queue first.
                        let closed_now = state.tx_queue.is_empty() && netstack_socket.may_send();
                        if closed_now {
                            sockets.tcp_close(handle);
                        }
                        state.tx_queue_notify.notify_one();
                        closed_now
                    } else {
                        false
                    }
                });
            if notify_device {
                moto_socket
                    .borrow()
                    .base
                    .ip_backend()
                    .device_notify()
                    .notify_one();
            }
        }

        Ok(())
    }

    pub fn tcp_close(
        runtime: &NetRuntime,
        msg: &moto_sdk::ipc::io_channel::Msg,
        sender: &moto_sdk::ipc::io_channel::Sender,
    ) {
        if let Ok(moto_socket) = Self::lookup_client_tcp_socket(runtime, msg, sender) {
            if msg.flags & api_net::TCP_CLOSE_ABORT != 0 {
                Self::drop_tcp_socket(moto_socket);
                return;
            }
            let consumed_rx = msg.payload.args_64()[0];
            Self::close_tcp_socket_sync(moto_socket, Some(consumed_rx), false);
        }
    }
}

/// Convert a socket address into the IPv6 (IPv4-mapped) octets + port form used
/// by [`moto_sdk::sys_io::stats::TcpSocketStatsV1`].
pub(in crate::runtime::net) fn addr_to_octets(addr: &SocketAddr) -> ([u8; 16], u16) {
    match addr {
        SocketAddr::V4(v4) => (v4.ip().to_ipv6_mapped().octets(), v4.port()),
        SocketAddr::V6(v6) => (v6.ip().octets(), v6.port()),
    }
}

const fn tcp_protocol_state(state: NetstackTcpState) -> TcpProtocolState {
    match state {
        NetstackTcpState::Closed => TcpProtocolState::Closed,
        NetstackTcpState::Listen => TcpProtocolState::Listen,
        NetstackTcpState::SynSent => TcpProtocolState::SynSent,
        NetstackTcpState::SynReceived => TcpProtocolState::SynReceived,
        NetstackTcpState::Established => TcpProtocolState::Established,
        NetstackTcpState::FinWait1 => TcpProtocolState::FinWait1,
        NetstackTcpState::FinWait2 => TcpProtocolState::FinWait2,
        NetstackTcpState::CloseWait => TcpProtocolState::CloseWait,
        NetstackTcpState::Closing => TcpProtocolState::Closing,
        NetstackTcpState::LastAck => TcpProtocolState::LastAck,
        NetstackTcpState::TimeWait => TcpProtocolState::TimeWait,
    }
}

const _: () = {
    assert!(size_of::<TcpProtocolState>() == size_of::<NetstackTcpState>());
    assert!(align_of::<TcpProtocolState>() == align_of::<NetstackTcpState>());
    assert!(tcp_protocol_state(NetstackTcpState::Closed) as u32 == NetstackTcpState::Closed as u32);
    assert!(tcp_protocol_state(NetstackTcpState::Listen) as u32 == NetstackTcpState::Listen as u32);
    assert!(
        tcp_protocol_state(NetstackTcpState::SynSent) as u32 == NetstackTcpState::SynSent as u32
    );
    assert!(
        tcp_protocol_state(NetstackTcpState::SynReceived) as u32
            == NetstackTcpState::SynReceived as u32
    );
    assert!(
        tcp_protocol_state(NetstackTcpState::Established) as u32
            == NetstackTcpState::Established as u32
    );
    assert!(
        tcp_protocol_state(NetstackTcpState::FinWait1) as u32 == NetstackTcpState::FinWait1 as u32
    );
    assert!(
        tcp_protocol_state(NetstackTcpState::FinWait2) as u32 == NetstackTcpState::FinWait2 as u32
    );
    assert!(
        tcp_protocol_state(NetstackTcpState::CloseWait) as u32
            == NetstackTcpState::CloseWait as u32
    );
    assert!(
        tcp_protocol_state(NetstackTcpState::Closing) as u32 == NetstackTcpState::Closing as u32
    );
    assert!(
        tcp_protocol_state(NetstackTcpState::LastAck) as u32 == NetstackTcpState::LastAck as u32
    );
    assert!(
        tcp_protocol_state(NetstackTcpState::TimeWait) as u32 == NetstackTcpState::TimeWait as u32
    );
};

/// Best-effort mapping of a socket's netstack state (plus our shutdown flags) onto
/// the Motor OS-level [`api_net::TcpState`] reported in stats.
fn api_tcp_state(
    netstack_state: moto_netstack::socket::tcp::State,
    pending_accept: bool,
    rx_closed: bool,
    tx_closed: bool,
) -> api_net::TcpState {
    use api_net::TcpState as T;
    use moto_netstack::socket::tcp::State as S;

    if pending_accept && !matches!(netstack_state, S::Closed | S::Listen) {
        return T::PendingAccept;
    }

    match netstack_state {
        S::Closed => T::Closed,
        S::Listen => T::Listening,
        // Passive SYN-RECEIVED lives in ListenTable (reported directly as
        // PendingAccept in stats.rs); any Socket in SynReceived is an active
        // simultaneous open.
        S::SynSent | S::SynReceived => T::Connecting,
        // Established: reflect which directions are still open.
        S::Established => match (rx_closed, tx_closed) {
            (false, false) => T::ReadWrite,
            (false, true) => T::ReadOnly,
            (true, false) => T::WriteOnly,
            (true, true) => T::Closed,
        },
        // Remote initiated the close; we may still have data to send.
        S::CloseWait | S::LastAck => {
            if tx_closed {
                T::Closed
            } else {
                T::WriteOnly
            }
        }
        // We initiated the close; we may still have data to receive.
        S::FinWait1 | S::FinWait2 | S::Closing | S::TimeWait => {
            if rx_closed {
                T::Closed
            } else {
                T::ReadOnly
            }
        }
    }
}
