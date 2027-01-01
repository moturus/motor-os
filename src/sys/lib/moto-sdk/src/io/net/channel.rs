//! The net channel runtime: one `NetChannel` per sys-io connection hosting
//! fixed 4-slot subchannel state (`[SubchannelSlot; 4]`), a pre-allocated
//! control/UDP TX ring, and a pre-allocated RPC waiter table.

use crate::async_runtime::SysHandleFuture;
use crate::io::connect_backoff::retry_not_ready;
use crate::ipc::io_channel;
use crate::sys_io::api_net::{self, IO_SUBCHANNELS};
use crate::sys_io::api_vsock;
use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::future::Future;
use core::sync::atomic::*;
use core::task::Poll;
use crossbeam::utils::CachePadded;
use moto_rt::mutex::Mutex;
use moto_sys::ErrorCode;

use super::stream::{InnerRxStream, StreamKind};
use super::tcp::{TcpListener, TcpStream};
use super::udp::UdpSocket;
use super::vsock::VsockStream;
use super::wait::{WaitSet, WaiterId};

const NUM_SLOTS: usize = IO_SUBCHANNELS as usize;
const PAGES_PER_SUBCHANNEL: usize = io_channel::CHANNEL_PAGE_COUNT / NUM_SLOTS;
const _: () = assert!(NUM_SLOTS == 4 && PAGES_PER_SUBCHANNEL == 16);

const MAX_OPEN_RPCS: usize = 16;
const MAX_ORDINARY_RPCS: usize = 16;
const RPC_TABLE_CAP: usize = MAX_OPEN_RPCS + MAX_ORDINARY_RPCS + NUM_SLOTS;

const ORDINARY_TX_CAP: usize = io_channel::CHANNEL_PAGE_COUNT;
const CONTROL_TX_CAP: usize = ORDINARY_TX_CAP + MAX_OPEN_RPCS + NUM_SLOTS;

/// `client_state` bit layout:
/// - bits 0..4:   active `SubchannelSlot` occupancy mask (`0..=4` bits set)
/// - bits 8..16:  in-flight open-capable RPCs + queued orphan-close messages (`0..=16`)
/// - bit 16:      `CLIENT_EVER` (set on first reserve)
/// - bit 17:      `CLIENT_CLOSED` (set when last slot releases or on shutdown/failure)
///
/// Normal exit drains open claims after the last slot, except for canceled
/// vsock accepts that can wait indefinitely on another channel's listener.
const SLOT_MASK: u32 = (1 << NUM_SLOTS) - 1;
const OPEN_CLAIMS_SHIFT: u32 = 8;
const OPEN_CLAIMS_MASK: u32 = 0xFF;
const CLIENT_EVER: u32 = 1 << 16;
const CLIENT_CLOSED: u32 = 1 << 17;

/// Connect one new channel to sys-io.
///
/// Returns the host-facing `NetClient` handle and `NetDriver` to be driven on
/// a `LocalRuntime`. No thread is spawned and no global state is touched.
pub async fn connect() -> Result<(NetClient, NetDriver), moto_rt::Error> {
    let conn = retry_not_ready(|| io_channel::ClientConnection::connect("sys-io")).await?;
    let channel = NetChannel::with_conn(conn)?;
    Ok((
        NetClient {
            channel: Arc::downgrade(&channel),
        },
        NetDriver { channel },
    ))
}

/// Why [`NetClient::try_reserve`] refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReserveError {
    /// All `capacity()` slots are reserved (or in-flight orphan opens saturate
    /// the channel's pre-allocated RPC/cleanup budget).
    AtCapacity,
    /// Allocation failure during reservation.
    OutOfMemory,
    /// The channel is shutting down and takes no new reservations.
    ShuttingDown,
}

/// One reserved socket slot on a host-owned channel.
///
/// Dropping it releases the slot; releasing the last one closes the channel
/// to new reservations and asks its driver to drain and exit once any
/// in-flight open claims resolve.
pub struct Reservation(ChannelReservation);

impl Reservation {
    pub(super) fn into_channel_reservation(self) -> ChannelReservation {
        self.0
    }
}

/// The host-facing handle to one sys-io channel.
pub struct NetClient {
    channel: Weak<NetChannel>,
}

impl NetClient {
    pub(super) async fn rpc(&self, req: io_channel::Msg) -> io_channel::Msg {
        let Some(channel) = self.channel.upgrade() else {
            return not_connected_response(req);
        };
        channel.rpc(req).await
    }

    /// Reserve one socket slot, unless the channel is full or shutting down.
    pub fn try_reserve(&self) -> Result<Reservation, ReserveError> {
        self.channel
            .upgrade()
            .ok_or(ReserveError::ShuttingDown)?
            .client_try_reserve()
    }

    /// Socket slots per channel.
    pub fn capacity(&self) -> usize {
        NUM_SLOTS
    }

    /// Currently reserved slots; primarily diagnostics.
    pub fn reservations(&self) -> usize {
        self.channel.upgrade().map_or(0, |channel| {
            (channel.client_state.load(Ordering::Acquire) & SLOT_MASK).count_ones() as usize
        })
    }

    /// Ask the channel's driver to drain and exit.
    pub fn request_shutdown(&self) {
        if let Some(channel) = self.channel.upgrade() {
            channel
                .client_state
                .fetch_or(CLIENT_CLOSED, Ordering::AcqRel);
            channel.begin_exit();
        }
    }
}

/// One channel's progress driver: hosts the rx and tx tasks on a `LocalRuntime`.
pub struct NetDriver {
    channel: Arc<NetChannel>,
}

impl NetDriver {
    /// Drive the channel until teardown completes.
    pub async fn run(self) {
        let rx = {
            let channel = self.channel.clone();
            crate::async_runtime::LocalRuntime::spawn(async move { channel.rx_task().await })
        };
        let tx = {
            let channel = self.channel.clone();
            crate::async_runtime::LocalRuntime::spawn(async move { channel.tx_task().await })
        };
        rx.await;
        tx.await;
        // Forced shutdown can abandon a connect reply. Let sys-io reclaim
        // the socket even when a closed stream still owns the channel.
        self.channel.conn.disconnect();
        self.channel.fail();
    }
}

impl Drop for NetDriver {
    fn drop(&mut self) {
        self.channel
            .client_state
            .fetch_or(CLIENT_CLOSED, Ordering::AcqRel);
        self.channel.begin_exit();
    }
}

fn not_connected_response(mut req: io_channel::Msg) -> io_channel::Msg {
    req.status = moto_rt::E_NOT_CONNECTED;
    req
}

pub(super) fn tcp_stream_close_msg(handle: u64, consumed_rx_bytes: u64) -> io_channel::Msg {
    debug_assert_ne!(0, handle);
    let mut msg = io_channel::Msg::new();
    msg.command = api_net::NetCmd::TcpStreamClose as u16;
    msg.handle = handle;
    msg.payload.args_64_mut()[0] = consumed_rx_bytes;
    msg
}

pub(super) fn tcp_stream_abort_msg(handle: u64) -> io_channel::Msg {
    let mut msg = tcp_stream_close_msg(handle, 0);
    msg.flags = api_net::TCP_CLOSE_ABORT;
    msg
}

// --------------------------- Inline SubchannelSlot ------------------------- //

struct PendingTxPage {
    page: io_channel::IoPage,
    filled: usize,
}

/// Fixed 16-page inline ring for one subchannel's staged stream TX pages.
/// Since each subchannel owns 16 pages in the 64-page bitmap, `push` never
/// overflows and needs no heap allocation or staging-queue markers.
struct StreamTxRing {
    pages: [Option<PendingTxPage>; PAGES_PER_SUBCHANNEL],
    head: usize,
    len: usize,
}

impl StreamTxRing {
    const fn new() -> Self {
        Self {
            pages: [const { None }; PAGES_PER_SUBCHANNEL],
            head: 0,
            len: 0,
        }
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn has_room(&self) -> bool {
        if self.len == 0 {
            return false;
        }
        let back = (self.head + self.len - 1) % PAGES_PER_SUBCHANNEL;
        self.pages[back].as_ref().unwrap().filled < io_channel::PAGE_SIZE
    }

    fn append(&mut self, bufs: &[&[u8]], offset: usize) -> usize {
        if self.len == 0 {
            return 0;
        }
        let back = (self.head + self.len - 1) % PAGES_PER_SUBCHANNEL;
        let entry = self.pages[back].as_mut().unwrap();
        if entry.filled == io_channel::PAGE_SIZE {
            return 0;
        }
        let copied = copy_at(bufs, offset, &mut entry.page.bytes_mut()[entry.filled..]);
        entry.filled += copied;
        copied
    }

    fn push(&mut self, page: io_channel::IoPage, bufs: &[&[u8]], offset: usize) -> usize {
        assert!(self.len < PAGES_PER_SUBCHANNEL);
        let filled = copy_at(bufs, offset, page.bytes_mut());
        debug_assert!(filled > 0);
        let tail = (self.head + self.len) % PAGES_PER_SUBCHANNEL;
        self.pages[tail] = Some(PendingTxPage { page, filled });
        self.len += 1;
        filled
    }

    fn pop_front(&mut self) -> Option<PendingTxPage> {
        if self.len == 0 {
            return None;
        }
        let entry = self.pages[self.head].take();
        self.head = (self.head + 1) % PAGES_PER_SUBCHANNEL;
        self.len -= 1;
        entry
    }

    fn claim(&mut self, command: api_net::NetCmd, handle: u64) -> Option<io_channel::Msg> {
        let first = self.pop_front()?;
        let timestamp = moto_rt::time::Instant::now().as_u64();
        if first.filled < io_channel::PAGE_SIZE || self.len == 0 {
            return Some(api_net::stream_page_msg(
                command,
                handle,
                first.page,
                first.filled,
                timestamp,
            ));
        }
        let mut ids = [0; api_net::TCP_TX_MAX_PAGES];
        ids[0] = io_channel::IoPage::into_u16(first.page);
        let mut count = 1;
        let mut total = first.filled;
        while count < ids.len()
            && let Some(entry) = self.pop_front()
        {
            ids[count] = io_channel::IoPage::into_u16(entry.page);
            count += 1;
            total += entry.filled;
            if entry.filled < io_channel::PAGE_SIZE {
                break;
            }
        }
        Some(api_net::stream_tx_multi_msg(
            command,
            handle,
            &ids[..count],
            total as u32,
            timestamp,
        ))
    }

    fn clear(&mut self) {
        while self.pop_front().is_some() {}
    }
}

fn copy_at(src: &[&[u8]], mut offset: usize, dst: &mut [u8]) -> usize {
    let mut written = 0;
    for buf in src {
        if offset >= buf.len() {
            offset -= buf.len();
            continue;
        }
        let src_bytes = &buf[offset..];
        offset = 0;

        let to_write = src_bytes.len().min(dst.len() - written);
        dst[written..(written + to_write)].copy_from_slice(&src_bytes[..to_write]);
        written += to_write;
        if written == dst.len() {
            break;
        }
    }
    written
}

enum WeakSocket {
    None,
    TcpStream(Weak<TcpStream>),
    VsockStream(Weak<VsockStream>),
    PendingAccept(Arc<Mutex<InnerRxStream>>),
    TcpListener(Weak<TcpListener>),
    UdpSocket(Weak<UdpSocket>),
}

/// Per-subchannel routing, stream TX ring, and ordered control/teardown state.
struct SubchannelSlot {
    handle: u64,
    tx_kind: Option<StreamKind>,
    socket: WeakSocket,
    tx_pages: StreamTxRing,
    pending_rx_ack: bool,
    pending_shut_wr: Option<io_channel::Msg>,
    close: Option<(io_channel::Msg, ChannelReservation)>,
}

impl SubchannelSlot {
    const fn new() -> Self {
        Self {
            handle: 0,
            tx_kind: None,
            socket: WeakSocket::None,
            tx_pages: StreamTxRing::new(),
            pending_rx_ack: false,
            pending_shut_wr: None,
            close: None,
        }
    }

    fn has_tx_work(&self) -> bool {
        self.pending_rx_ack
            || !self.tx_pages.is_empty()
            || self.pending_shut_wr.is_some()
            || self.close.is_some()
    }

    fn take_ready_close(&mut self) -> Option<PendingSend> {
        if !self.pending_rx_ack
            && self.tx_pages.is_empty()
            && self.pending_shut_wr.is_none()
            && let Some((msg, reservation)) = self.close.take()
        {
            return Some(PendingSend {
                msg,
                reservation: Some(reservation),
                release_open_claim: false,
            });
        }
        None
    }

    fn next_tx(&mut self) -> Option<PendingSend> {
        if self.pending_rx_ack {
            self.pending_rx_ack = false;
            let mut msg = io_channel::Msg::new();
            msg.command = api_net::NetCmd::TcpStreamRxAck as u16;
            msg.handle = self.handle;
            return Some(PendingSend::msg(msg));
        }
        if let Some(kind) = self.tx_kind
            && let Some(msg) = self.tx_pages.claim(kind.tx_cmd(), self.handle)
        {
            return Some(PendingSend::msg(msg));
        }
        if let Some(msg) = self.pending_shut_wr.take() {
            return Some(PendingSend::msg(msg));
        }
        if let Some((msg, reservation)) = self.close.take() {
            return Some(PendingSend {
                msg,
                reservation: Some(reservation),
                release_open_claim: false,
            });
        }
        None
    }
}

// ------------------------ Pre-allocated RPC & TX rings --------------------- //

/// How the rx task completes an in-flight RPC (`msg.id != 0`).
pub(super) enum RpcWaiter {
    Response(crate::async_runtime::oneshot::Sender<io_channel::Msg>),
    Connect {
        stream: Weak<TcpStream>,
        tx: Option<crate::async_runtime::oneshot::Sender<io_channel::Msg>>,
    },
    VsockOpen {
        stream: Weak<VsockStream>,
        expected_command: u16,
        tx: crate::async_runtime::oneshot::Sender<io_channel::Msg>,
    },
    Accept {
        listener: Weak<TcpListener>,
    },
    Bind {
        reservation: ChannelReservation,
        drop_command: u16,
        tx: crate::async_runtime::oneshot::Sender<PendingBind>,
    },
    UdpBind {
        reservation: ChannelReservation,
        request: io_channel::Msg,
        event_listener: Option<Arc<dyn super::readiness::NetEventListener>>,
        tx: crate::async_runtime::oneshot::Sender<Result<Arc<UdpSocket>, ErrorCode>>,
    },
    Teardown {
        reservation: ChannelReservation,
        tx: crate::async_runtime::oneshot::Sender<io_channel::Msg>,
    },
}

impl RpcWaiter {
    fn is_open_claim(&self) -> bool {
        matches!(
            self,
            Self::Connect { .. }
                | Self::VsockOpen { .. }
                | Self::Accept { .. }
                | Self::Bind { .. }
                | Self::UdpBind { .. }
        )
    }

    fn is_ordinary(&self) -> bool {
        matches!(self, Self::Response(_))
    }
}

struct RpcEntry {
    id: u64,
    waiter: RpcWaiter,
}

/// Fixed-capacity table of in-flight RPC waiters (16 open-capable slots +
/// 16 ordinary RPC slots + `NUM_SLOTS` per-slot teardown slots). Zero heap
/// allocations after `NetChannel::with_conn`.
struct RpcTable {
    entries: Box<[Option<RpcEntry>]>,
    ordinary_count: usize,
}

impl RpcTable {
    fn try_new() -> moto_rt::Result<Self> {
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(RPC_TABLE_CAP)
            .map_err(|_| moto_rt::Error::OutOfMemory)?;
        entries.resize_with(RPC_TABLE_CAP, || None);
        Ok(Self {
            entries: entries.into_boxed_slice(),
            ordinary_count: 0,
        })
    }

    fn insert_open(&mut self, id: u64, waiter: RpcWaiter) {
        debug_assert!(waiter.is_open_claim());
        debug_assert!(!self.contains(id));
        let slot = self
            .entries
            .iter_mut()
            .find(|slot| slot.is_none())
            .expect("open RPC table capacity exhausted");
        *slot = Some(RpcEntry { id, waiter });
    }

    fn insert_teardown(&mut self, id: u64, waiter: RpcWaiter) {
        debug_assert!(matches!(waiter, RpcWaiter::Teardown { .. }));
        debug_assert!(!self.contains(id));
        let slot = self
            .entries
            .iter_mut()
            .find(|slot| slot.is_none())
            .expect("teardown RPC table capacity exhausted");
        *slot = Some(RpcEntry { id, waiter });
    }

    fn try_insert_ordinary(&mut self, id: u64, waiter: RpcWaiter) -> Result<(), RpcWaiter> {
        debug_assert!(waiter.is_ordinary());
        debug_assert!(!self.contains(id));
        if self.ordinary_count == MAX_ORDINARY_RPCS {
            return Err(waiter);
        }
        let slot = self
            .entries
            .iter_mut()
            .find(|slot| slot.is_none())
            .expect("RPC table slot missing");
        *slot = Some(RpcEntry { id, waiter });
        self.ordinary_count += 1;
        Ok(())
    }

    fn remove(&mut self, id: u64) -> Option<RpcWaiter> {
        for slot in self.entries.iter_mut() {
            if slot.as_ref().is_some_and(|e| e.id == id) {
                let entry = slot.take().unwrap();
                if entry.waiter.is_ordinary() {
                    self.ordinary_count -= 1;
                }
                return Some(entry.waiter);
            }
        }
        None
    }

    fn drain_into(&mut self, out: &mut [Option<RpcEntry>; RPC_TABLE_CAP]) {
        self.ordinary_count = 0;
        for (dst, src) in out.iter_mut().zip(self.entries.iter_mut()) {
            *dst = src.take();
        }
    }

    fn contains(&self, id: u64) -> bool {
        self.entries
            .iter()
            .any(|slot| slot.as_ref().is_some_and(|e| e.id == id))
    }

    fn pending_vsock_accepts(&self) -> usize {
        self.entries
            .iter()
            .flatten()
            .filter(|entry| {
                matches!(
                    entry.waiter,
                    RpcWaiter::VsockOpen { expected_command, .. }
                        if expected_command == api_net::NetCmd::VsockListenerAccept as u16
                )
            })
            .count()
    }
}

/// A bind response whose handle is not owned by a socket object yet.
/// Dropping it uncommitted rolls back the server handle.
pub(super) struct PendingBind {
    reservation: Option<ChannelReservation>,
    drop_command: u16,
    resp: io_channel::Msg,
}

impl PendingBind {
    pub(super) fn response(&self) -> &io_channel::Msg {
        &self.resp
    }

    pub(super) fn into_result(
        mut self,
    ) -> Result<(ChannelReservation, io_channel::Msg), ErrorCode> {
        self.resp.status()?;
        if self.reservation.as_ref().unwrap().channel().is_failed() {
            return Err(moto_rt::E_NOT_CONNECTED);
        }
        Ok((self.reservation.take().unwrap(), self.resp))
    }
}

impl Drop for PendingBind {
    fn drop(&mut self) {
        let Some(reservation) = self.reservation.take() else {
            return;
        };
        if self.resp.status().is_err() || reservation.channel().is_failed() {
            return;
        }
        let mut msg = io_channel::Msg::new();
        msg.command = self.drop_command;
        msg.handle = self.resp.handle;
        let channel = reservation.channel().clone();
        channel.enqueue_teardown(reservation, msg);
    }
}

enum ControlTxEntry {
    Ordinary(io_channel::Msg),
    Driver {
        msg: io_channel::Msg,
        reservation: Option<ChannelReservation>,
    },
    OrphanClose(io_channel::Msg),
}

/// Pre-allocated FIFO ring for control RPCs, UDP datagrams, listener/UDP
/// teardowns, `post_accept` requests, and late-canceled-open orphan closes.
struct ControlTxRing {
    entries: Box<[Option<ControlTxEntry>]>,
    head: usize,
    len: usize,
    ordinary: usize,
}

impl ControlTxRing {
    fn try_new() -> moto_rt::Result<Self> {
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(CONTROL_TX_CAP)
            .map_err(|_| moto_rt::Error::OutOfMemory)?;
        entries.resize_with(CONTROL_TX_CAP, || None);
        Ok(Self {
            entries: entries.into_boxed_slice(),
            head: 0,
            len: 0,
            ordinary: 0,
        })
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn is_ordinary_full(&self) -> bool {
        self.ordinary == ORDINARY_TX_CAP
    }

    fn push_ordinary(&mut self, msg: io_channel::Msg) -> Result<(), ()> {
        if self.ordinary == ORDINARY_TX_CAP {
            return Err(());
        }
        debug_assert!(self.len < CONTROL_TX_CAP);
        let tail = (self.head + self.len) % CONTROL_TX_CAP;
        self.entries[tail] = Some(ControlTxEntry::Ordinary(msg));
        self.len += 1;
        self.ordinary += 1;
        Ok(())
    }

    fn push_reserved(&mut self, entry: ControlTxEntry) {
        assert!(self.len < CONTROL_TX_CAP, "control TX ring overflow");
        let tail = (self.head + self.len) % CONTROL_TX_CAP;
        self.entries[tail] = Some(entry);
        self.len += 1;
    }

    fn pop(&mut self) -> Option<ControlTxEntry> {
        if self.len == 0 {
            return None;
        }
        let entry = self.entries[self.head].take().unwrap();
        self.head = (self.head + 1) % CONTROL_TX_CAP;
        self.len -= 1;
        if matches!(entry, ControlTxEntry::Ordinary(_)) {
            self.ordinary -= 1;
        }
        Some(entry)
    }
}

struct PendingSend {
    msg: io_channel::Msg,
    reservation: Option<ChannelReservation>,
    release_open_claim: bool,
}

impl PendingSend {
    fn msg(msg: io_channel::Msg) -> Self {
        Self {
            msg,
            reservation: None,
            release_open_claim: false,
        }
    }
}

enum TxBatch {
    Drained { sent_any: bool },
    RingFull,
    BatchLimit,
}

// -------------------------------- NetChannel ------------------------------- //

/// A communication channel between the current process and sys-io.
pub(crate) struct NetChannel {
    conn: io_channel::ClientConnection,
    client_state: AtomicU32,
    slots: [Mutex<SubchannelSlot>; NUM_SLOTS],
    control_tx: Mutex<ControlTxRing>,
    rpc_table: Mutex<RpcTable>,
    /// Bitmask of `SubchannelSlot` indices waiting for a `TcpStream` WRITABLE edge.
    write_waiters: AtomicU8,
    tx_waiters: WaitSet,
    tx_task_waker: Mutex<Option<core::task::Waker>>,
    rx_task_waker: Mutex<Option<core::task::Waker>>,
    exiting: CachePadded<AtomicBool>,
    failed: CachePadded<AtomicBool>,
}

struct TxWaiter<'a> {
    channel: &'a NetChannel,
    id: Option<WaiterId>,
}

impl Drop for TxWaiter<'_> {
    fn drop(&mut self) {
        self.channel.remove_tx_waker(&mut self.id);
    }
}

struct OpenRpcRegistration<'a> {
    channel: &'a NetChannel,
    id: u64,
    sent: bool,
}

impl Drop for OpenRpcRegistration<'_> {
    fn drop(&mut self) {
        if self.sent {
            return;
        }
        let waiter = self.channel.rpc_table.lock().remove(self.id);
        if let Some(waiter) = waiter {
            debug_assert!(waiter.is_open_claim());
            self.channel.release_open_claim();
            drop(waiter);
        }
    }
}

impl Drop for NetChannel {
    fn drop(&mut self) {
        debug_assert!(self.exiting.load(Ordering::Acquire));
        debug_assert_eq!(0, self.client_state.load(Ordering::Relaxed) & SLOT_MASK);
    }
}

impl NetChannel {
    fn with_conn(conn: io_channel::ClientConnection) -> moto_rt::Result<Arc<Self>> {
        let control_tx = ControlTxRing::try_new()?;
        let rpc_table = RpcTable::try_new()?;
        Arc::try_new(NetChannel {
            conn,
            client_state: AtomicU32::new(0),
            slots: [const { Mutex::new(SubchannelSlot::new()) }; NUM_SLOTS],
            control_tx: Mutex::new(control_tx),
            rpc_table: Mutex::new(rpc_table),
            write_waiters: AtomicU8::new(0),
            tx_waiters: WaitSet::new(),
            tx_task_waker: Mutex::new(None),
            rx_task_waker: Mutex::new(None),
            exiting: CachePadded::new(AtomicBool::new(false)),
            failed: CachePadded::new(AtomicBool::new(false)),
        })
        .map_err(|_| moto_rt::Error::OutOfMemory)
    }

    /// Dispatch one incoming message to its slot (`msg.id == 0`) or its RPC
    /// waiter (`msg.id != 0`).
    fn dispatch_incoming(&self, msg: io_channel::Msg) {
        fence(Ordering::SeqCst);

        #[cfg(debug_assertions)]
        {
            if let Ok(cmd) = api_net::NetCmd::try_from(msg.command) {
                log::trace!("got msg {}:0x{:x}:{cmd:?}", msg.id, msg.handle);
            } else {
                log::trace!("got msg {}:0x{:x}:{}", msg.id, msg.handle, msg.command);
            }
        }

        if msg.id == 0 {
            enum Target {
                Tcp(Arc<TcpStream>),
                Vsock(Arc<VsockStream>),
                Udp(Arc<UdpSocket>),
                Queued,
                Orphan,
            }
            let mut target = Target::Orphan;
            if msg.handle != 0 {
                for slot in &self.slots {
                    let guard = slot.lock();
                    if guard.handle != msg.handle {
                        continue;
                    }
                    target = match &guard.socket {
                        WeakSocket::TcpStream(w) => w.upgrade().map_or(Target::Orphan, Target::Tcp),
                        WeakSocket::VsockStream(w) => {
                            w.upgrade().map_or(Target::Orphan, Target::Vsock)
                        }
                        WeakSocket::UdpSocket(w) => w.upgrade().map_or(Target::Orphan, Target::Udp),
                        WeakSocket::PendingAccept(queue) => {
                            if !matches!(
                                api_net::NetCmd::try_from(msg.command),
                                Ok(api_net::NetCmd::TcpStreamTx | api_net::NetCmd::TcpStreamRxAck)
                            ) {
                                // Push under the slot lock so PendingAcceptCleanup::drop
                                // cannot clear `queue` before this push completes.
                                queue.lock().push_back(msg);
                            }
                            Target::Queued
                        }
                        WeakSocket::None | WeakSocket::TcpListener(_) => Target::Orphan,
                    };
                    break;
                }
            }
            match target {
                Target::Tcp(stream) => stream.process_incoming_msg(msg),
                Target::Vsock(stream) => stream.process_incoming_msg(msg),
                Target::Udp(socket) => socket.process_incoming_msg(msg),
                Target::Queued => {}
                Target::Orphan => self.on_orphan_message(msg),
            }
            return;
        }

        let waiter = self.rpc_table.lock().remove(msg.id);
        match waiter {
            Some(RpcWaiter::Response(tx)) => {
                let _ = tx.send(msg);
            }
            Some(RpcWaiter::Connect { stream, tx }) => {
                let orphan = if let Some(stream) = stream.upgrade() {
                    stream.on_connect_response(msg)
                } else if msg.status().is_ok() {
                    Some(tcp_stream_close_msg(msg.handle, 0))
                } else {
                    None
                };
                self.finish_open_claim(orphan);
                if let Some(tx) = tx {
                    let _ = tx.send(msg);
                }
            }
            Some(RpcWaiter::VsockOpen {
                stream,
                expected_command,
                tx,
            }) => {
                let mut msg = msg;
                let orphan = if let Some(stream) = stream.upgrade() {
                    stream.on_open_response(&mut msg, expected_command)
                } else if msg.status().is_ok() && msg.handle != 0 {
                    Some(api_vsock::close_request(msg.handle))
                } else {
                    None
                };
                self.finish_open_claim(orphan);
                let _ = tx.send(msg);
            }
            Some(RpcWaiter::Accept { listener }) => {
                let orphan = if let Some(listener) = listener.upgrade() {
                    listener.on_accept_response(msg);
                    None
                } else if msg.status().is_ok() {
                    Some(tcp_stream_abort_msg(msg.handle))
                } else {
                    None
                };
                self.finish_open_claim(orphan);
            }
            Some(RpcWaiter::Bind {
                reservation,
                drop_command,
                tx,
            }) => {
                self.release_open_claim();
                let pending = PendingBind {
                    reservation: Some(reservation),
                    drop_command,
                    resp: msg,
                };
                let _ = tx.send(pending);
            }
            Some(RpcWaiter::UdpBind {
                reservation,
                request,
                event_listener,
                tx,
            }) => {
                self.release_open_claim();
                let _ = tx.send(UdpSocket::on_bind_response(
                    reservation,
                    request,
                    msg,
                    event_listener,
                ));
            }
            Some(RpcWaiter::Teardown { reservation, tx }) => {
                drop(reservation);
                let _ = tx.send(msg);
            }
            None if self.is_failed() => {}
            None => panic!("unexpected msg"),
        }
    }

    fn finish_open_claim(&self, orphan_close: Option<io_channel::Msg>) {
        let Some(msg) = orphan_close else {
            self.release_open_claim();
            return;
        };
        let mut queue = self.control_tx.lock();
        if self.is_failed() {
            drop(queue);
            self.release_open_claim();
            return;
        }
        queue.push_reserved(ControlTxEntry::OrphanClose(msg));
        drop(queue);
        if self.is_failed() {
            self.discard_queued_work();
        }
        self.maybe_wake_io_thread();
    }

    fn next_control_tx(&self) -> Option<PendingSend> {
        let entry = self.control_tx.lock().pop()?;
        Some(match entry {
            ControlTxEntry::Ordinary(msg) => PendingSend::msg(msg),
            ControlTxEntry::Driver { msg, reservation } => PendingSend {
                msg,
                reservation,
                release_open_claim: false,
            },
            ControlTxEntry::OrphanClose(msg) => PendingSend {
                msg,
                reservation: None,
                release_open_claim: true,
            },
        })
    }

    fn next_tx(&self, turn: &mut usize) -> Option<PendingSend> {
        // Emit ready stream closes before `control_tx` so a subsequent bind or
        // connect on the same channel never overtakes a prior `drop(stream)`.
        for slot in &self.slots {
            if let Some(pending) = slot.lock().take_ready_close() {
                return Some(pending);
            }
        }
        for _ in 0..=NUM_SLOTS {
            let cur = *turn;
            *turn = (cur + 1) % (NUM_SLOTS + 1);
            if cur < NUM_SLOTS {
                if let Some(pending) = self.slots[cur].lock().next_tx() {
                    return Some(pending);
                }
            } else if let Some(pending) = self.next_control_tx() {
                return Some(pending);
            }
        }
        None
    }

    fn has_send_work(&self) -> bool {
        if !self.control_tx.lock().is_empty() {
            return true;
        }
        self.slots.iter().any(|slot| slot.lock().has_tx_work())
    }

    fn tx_send_batch(&self, carry: &mut Option<PendingSend>, turn: &mut usize) -> TxBatch {
        let mut sent_messages = 0;
        while let Some(pending) = carry.take().or_else(|| self.next_tx(turn)) {
            fence(Ordering::SeqCst);
            if let Err(err) = self.conn.send(pending.msg) {
                assert_eq!(err, moto_rt::Error::NotReady);
                *carry = Some(pending);
                return TxBatch::RingFull;
            }
            if pending.release_open_claim {
                self.release_open_claim();
            }
            drop(pending.reservation);

            sent_messages += 1;
            if sent_messages == 32 {
                return TxBatch::BatchLimit;
            }
        }

        TxBatch::Drained {
            sent_any: sent_messages > 0,
        }
    }

    fn progress_udp_tx(&self) {
        let mut sockets: [Option<Arc<UdpSocket>>; NUM_SLOTS] = core::array::from_fn(|_| None);
        for (dst, slot) in sockets.iter_mut().zip(&self.slots) {
            if let WeakSocket::UdpSocket(w) = &slot.lock().socket {
                *dst = w.upgrade();
            }
        }
        for socket in sockets.into_iter().flatten() {
            socket.on_channel_tx_progress();
        }
    }

    fn wake_waiters(&self) {
        let mask = self.write_waiters.swap(0, Ordering::AcqRel);
        if mask != 0 {
            for (idx, slot) in self.slots.iter().enumerate() {
                if mask & (1 << idx) != 0 {
                    let stream = match &slot.lock().socket {
                        WeakSocket::TcpStream(w) => w.upgrade(),
                        _ => None,
                    };
                    if let Some(stream) = stream {
                        stream.maybe_can_write();
                    }
                }
            }
        }
        if self.control_tx.lock().is_ordinary_full() {
            self.wake_driver();
        }
        self.wake_tx_wakers();
        self.progress_udp_tx();
    }

    pub(super) fn wake_tx_wakers(&self) {
        self.tx_waiters.wake_all();
    }

    fn finish_tx_batch(&self) {
        if self.conn.has_incoming() && !self.exiting.load(Ordering::Acquire) && !self.is_failed() {
            if let Some(waker) = &*self.rx_task_waker.lock() {
                waker.wake_by_ref();
            }
        } else {
            self.wake_waiters();
        }
    }

    async fn rx_task(&self) {
        let mut conn_fut = SysHandleFuture::new_disarmed(self.conn.server_handle());
        loop {
            let mut received_messages = 0;
            while received_messages < io_channel::QUEUE_SIZE
                && let Ok(msg) = self.conn.recv()
            {
                received_messages += 1;
                self.dispatch_incoming(msg);
            }
            self.wake_waiters();
            if received_messages > 0 {
                crate::async_runtime::LocalRuntime::set_wake_on_sleep(self.conn.server_handle());
            }
            if received_messages == io_channel::QUEUE_SIZE {
                crate::async_runtime::yield_now().await;
                continue;
            }
            if self.exiting.load(Ordering::Acquire) {
                return;
            }
            if !self.rx_park(&mut conn_fut).await {
                self.fail();
                return;
            }
        }
    }

    async fn rx_park(&self, conn_fut: &mut SysHandleFuture) -> bool {
        struct DisarmOnDrop<'a>(&'a mut SysHandleFuture);
        impl Drop for DisarmOnDrop<'_> {
            fn drop(&mut self) {
                self.0.disarm();
            }
        }

        conn_fut.rearm();
        let guard = DisarmOnDrop(conn_fut);
        let mut parked = false;
        core::future::poll_fn(|cx| {
            if !parked {
                *self.rx_task_waker.lock() = Some(cx.waker().clone());
            }
            if self.exiting.load(Ordering::Acquire) {
                return Poll::Ready(true);
            }
            let was_parked = core::mem::replace(&mut parked, true);
            match guard.0.do_poll(cx) {
                Poll::Ready(Ok(())) => Poll::Ready(true),
                Poll::Ready(Err(_)) => Poll::Ready(was_parked && self.conn.has_incoming()),
                Poll::Pending if was_parked && self.conn.has_incoming() => Poll::Ready(true),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
    }

    async fn tx_task(&self) {
        let mut carry: Option<PendingSend> = None;
        let mut ring_wait = None;
        let mut turn = 0;

        loop {
            if self.failed.load(Ordering::Acquire) {
                if let Some(pending) = carry.take() {
                    if pending.release_open_claim {
                        self.release_open_claim();
                    }
                    drop(pending.reservation);
                }
                self.discard_queued_work();
                return;
            }
            let batch = self.tx_send_batch(&mut carry, &mut turn);

            match batch {
                TxBatch::Drained { sent_any } => {
                    turn = 0;
                    if sent_any {
                        self.wake_driver();
                        crate::async_runtime::LocalRuntime::set_wake_on_sleep(
                            self.conn.server_handle(),
                        );
                        self.finish_tx_batch();

                        for _ in 0..16 {
                            crate::async_runtime::yield_now().await;
                            if self.has_send_work() {
                                break;
                            }
                        }
                        continue;
                    }
                    self.finish_tx_batch();
                    if self.exiting.load(Ordering::Acquire) {
                        if !self.has_send_work() {
                            return;
                        }
                        crate::async_runtime::yield_now().await;
                        continue;
                    }
                    self.park_until_send_work().await;
                }
                TxBatch::RingFull => {
                    self.wake_driver();
                    self.finish_tx_batch();
                    if SysHandleFuture::for_wait(&mut ring_wait, self.conn.server_handle())
                        .await
                        .is_err()
                    {
                        self.fail();
                    }
                }
                TxBatch::BatchLimit => {
                    self.wake_driver();
                    self.finish_tx_batch();
                    crate::async_runtime::yield_now().await;
                }
            }
        }
    }

    fn park_until_send_work(&self) -> impl Future<Output = ()> + '_ {
        core::future::poll_fn(move |cx| {
            *self.tx_task_waker.lock() = Some(cx.waker().clone());
            if self.has_send_work() || self.exiting.load(Ordering::Acquire) {
                return Poll::Ready(());
            }
            Poll::Pending
        })
    }

    pub(super) fn add_write_waiter(&self, slot_idx: u8) {
        self.write_waiters.fetch_or(1 << slot_idx, Ordering::AcqRel);
    }

    pub(super) fn add_tx_waker(&self, id: &mut Option<WaiterId>, waker: &core::task::Waker) {
        self.tx_waiters.register(id, waker);
    }

    pub(super) fn remove_tx_waker(&self, id: &mut Option<WaiterId>) {
        self.tx_waiters.unregister(id);
    }

    pub fn maybe_wake_io_thread(&self) {
        if let Some(waker) = &*self.tx_task_waker.lock() {
            waker.wake_by_ref();
        }
    }

    fn acquire_open_claim(&self) {
        let prev = self
            .client_state
            .fetch_add(1 << OPEN_CLAIMS_SHIFT, Ordering::AcqRel);
        debug_assert!(((prev >> OPEN_CLAIMS_SHIFT) & OPEN_CLAIMS_MASK) < MAX_OPEN_RPCS as u32);
    }

    fn release_open_claim(&self) {
        let step = 1 << OPEN_CLAIMS_SHIFT;
        let prev = self.client_state.fetch_sub(step, Ordering::AcqRel);
        debug_assert!(((prev >> OPEN_CLAIMS_SHIFT) & OPEN_CLAIMS_MASK) > 0);
        self.maybe_exit(prev - step);
    }

    /// Reserve one of the 4 `SubchannelSlot`s atomically alongside the open
    /// RPC/cleanup budget and closing bit.
    fn client_try_reserve(self: &Arc<Self>) -> Result<Reservation, ReserveError> {
        let mut state = self.client_state.load(Ordering::Acquire);
        loop {
            if state & CLIENT_CLOSED != 0 {
                return Err(ReserveError::ShuttingDown);
            }
            let mask = state & SLOT_MASK;
            let active = mask.count_ones();
            let open = (state >> OPEN_CLAIMS_SHIFT) & OPEN_CLAIMS_MASK;
            if active >= NUM_SLOTS as u32 || active + open >= MAX_OPEN_RPCS as u32 {
                return Err(ReserveError::AtCapacity);
            }
            let slot_idx = (!mask).trailing_zeros() as u8;
            debug_assert!((slot_idx as usize) < NUM_SLOTS);
            let next = state | (1 << slot_idx) | CLIENT_EVER;
            match self.client_state.compare_exchange_weak(
                state,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(Reservation(ChannelReservation {
                        channel: self.clone(),
                        slot_idx,
                    }));
                }
                Err(current) => state = current,
            }
        }
    }

    fn client_release_reservation(&self, slot_idx: u8) {
        let bit = 1_u32 << slot_idx;
        let mut state = self.client_state.load(Ordering::Acquire);
        let next = loop {
            debug_assert_ne!(state & bit, 0, "released an unreserved slot");
            let next_mask = (state & SLOT_MASK) & !bit;
            let next = (state & !bit) | if next_mask == 0 { CLIENT_CLOSED } else { 0 };
            match self.client_state.compare_exchange_weak(
                state,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break next,
                Err(current) => state = current,
            }
        };
        self.maybe_exit(next);
    }

    fn maybe_exit(&self, state: u32) {
        if state & CLIENT_CLOSED == 0 || state & SLOT_MASK != 0 {
            return;
        }
        // With no slots left, all pending accepts are canceled. Disconnect
        // removes their server waiters. Claims can only decrease now, and
        // each release rechecks, including after a queued orphan close.
        let claims = ((state >> OPEN_CLAIMS_SHIFT) & OPEN_CLAIMS_MASK) as usize;
        if claims == 0 || self.rpc_table.lock().pending_vsock_accepts() == claims {
            self.begin_exit();
        }
    }

    fn begin_exit(&self) {
        self.exiting.store(true, Ordering::Release);
        if let Some(waker) = &*self.tx_task_waker.lock() {
            waker.wake_by_ref();
        }
        if let Some(waker) = &*self.rx_task_waker.lock() {
            waker.wake_by_ref();
        }
    }

    fn fail(&self) {
        if self.failed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.client_state.fetch_or(CLIENT_CLOSED, Ordering::AcqRel);

        enum FailedTarget {
            TcpStream(Arc<TcpStream>),
            VsockStream(Arc<VsockStream>),
            TcpListener(Arc<TcpListener>),
            UdpSocket(Arc<UdpSocket>),
        }
        let mut targets: [Option<FailedTarget>; NUM_SLOTS] = core::array::from_fn(|_| None);
        for (dst, slot) in targets.iter_mut().zip(&self.slots) {
            *dst = match &slot.lock().socket {
                WeakSocket::TcpStream(w) => w.upgrade().map(FailedTarget::TcpStream),
                WeakSocket::VsockStream(w) => w.upgrade().map(FailedTarget::VsockStream),
                WeakSocket::TcpListener(w) => w.upgrade().map(FailedTarget::TcpListener),
                WeakSocket::UdpSocket(w) => w.upgrade().map(FailedTarget::UdpSocket),
                WeakSocket::None | WeakSocket::PendingAccept(_) => None,
            };
        }
        for target in targets.into_iter().flatten() {
            match target {
                FailedTarget::TcpStream(s) => s.on_channel_failed(),
                FailedTarget::VsockStream(s) => s.on_channel_failed(),
                FailedTarget::TcpListener(l) => l.on_channel_failed(),
                FailedTarget::UdpSocket(u) => u.on_channel_failed(),
            }
        }

        let mut drained: [Option<RpcEntry>; RPC_TABLE_CAP] = core::array::from_fn(|_| None);
        self.rpc_table.lock().drain_into(&mut drained);
        for entry in drained.into_iter().flatten() {
            if entry.waiter.is_open_claim() {
                self.release_open_claim();
            }
            self.fail_rpc_waiter(entry.id, entry.waiter);
        }

        self.discard_queued_work();
        self.wake_tx_wakers();
        self.begin_exit();
    }

    fn fail_rpc_waiter(&self, id: u64, waiter: RpcWaiter) {
        let mut resp = io_channel::Msg::new();
        resp.id = id;
        resp.status = moto_rt::E_NOT_CONNECTED;
        match waiter {
            RpcWaiter::Response(tx) => {
                let _ = tx.send(resp);
            }
            RpcWaiter::Connect { stream, tx } => {
                if let Some(stream) = stream.upgrade() {
                    let _ = stream.on_connect_response(resp);
                }
                if let Some(tx) = tx {
                    let _ = tx.send(resp);
                }
            }
            RpcWaiter::VsockOpen {
                stream,
                expected_command,
                tx,
            } => {
                if let Some(stream) = stream.upgrade() {
                    let _ = stream.on_open_response(&mut resp, expected_command);
                }
                let _ = tx.send(resp);
            }
            RpcWaiter::Accept { listener } => {
                if let Some(listener) = listener.upgrade() {
                    listener.on_accept_response(resp);
                }
            }
            RpcWaiter::Bind {
                reservation,
                drop_command,
                tx,
            } => {
                let _ = tx.send(PendingBind {
                    reservation: Some(reservation),
                    drop_command,
                    resp,
                });
            }
            RpcWaiter::UdpBind { tx, .. } => {
                let _ = tx.send(Err(moto_rt::E_NOT_CONNECTED));
            }
            RpcWaiter::Teardown { reservation, tx } => {
                drop(reservation);
                let _ = tx.send(resp);
            }
        }
    }

    fn discard_queued_work(&self) {
        loop {
            let entry = self.control_tx.lock().pop();
            let Some(entry) = entry else { break };
            match entry {
                ControlTxEntry::Ordinary(_) => {}
                ControlTxEntry::Driver { reservation, .. } => drop(reservation),
                ControlTxEntry::OrphanClose(_) => self.release_open_claim(),
            }
        }
        for slot in &self.slots {
            let close = {
                let mut guard = slot.lock();
                guard.tx_pages.clear();
                guard.pending_rx_ack = false;
                guard.pending_shut_wr = None;
                guard.close.take()
            };
            drop(close);
        }
    }

    pub(super) fn is_failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    // ------------------------- Slot registration --------------------------- //

    fn register_slot(
        &self,
        slot_idx: u8,
        handle: u64,
        tx_kind: Option<StreamKind>,
        socket: WeakSocket,
    ) {
        assert_ne!(handle, 0);
        let old = {
            let mut slot = self.slots[slot_idx as usize].lock();
            slot.handle = handle;
            slot.tx_kind = tx_kind;
            core::mem::replace(&mut slot.socket, socket)
        };
        debug_assert!(matches!(
            old,
            WeakSocket::None | WeakSocket::PendingAccept(_)
        ));
        drop(old);
    }

    pub(super) fn register_pending_accept(
        &self,
        slot_idx: u8,
        handle: u64,
        recv_queue: Arc<Mutex<InnerRxStream>>,
    ) {
        self.register_slot(
            slot_idx,
            handle,
            None,
            WeakSocket::PendingAccept(recv_queue),
        );
    }

    pub(super) fn unregister_pending_accept(&self, slot_idx: u8, handle: u64) {
        let old = {
            let mut slot = self.slots[slot_idx as usize].lock();
            if slot.handle == handle && matches!(slot.socket, WeakSocket::PendingAccept(_)) {
                core::mem::replace(&mut slot.socket, WeakSocket::None)
            } else {
                WeakSocket::None
            }
        };
        drop(old);
    }

    pub(super) fn register_tcp_stream(&self, slot_idx: u8, stream: &TcpStream) {
        self.register_slot(
            slot_idx,
            stream.handle(),
            Some(StreamKind::Tcp),
            WeakSocket::TcpStream(stream.weak()),
        );
    }

    pub(super) fn register_vsock_stream(&self, slot_idx: u8, stream: &VsockStream, handle: u64) {
        self.register_slot(
            slot_idx,
            handle,
            Some(StreamKind::Vsock),
            WeakSocket::VsockStream(stream.weak()),
        );
    }

    pub(super) fn register_tcp_listener(&self, slot_idx: u8, listener: &Arc<TcpListener>) {
        self.register_slot(
            slot_idx,
            listener.handle(),
            None,
            WeakSocket::TcpListener(Arc::downgrade(listener)),
        );
        if self.is_failed() {
            listener.on_channel_failed();
        }
    }

    pub(super) fn register_udp_socket(&self, slot_idx: u8, socket: &UdpSocket) {
        self.register_slot(
            slot_idx,
            socket.handle(),
            None,
            WeakSocket::UdpSocket(socket.weak()),
        );
        if self.is_failed() {
            socket.on_channel_failed();
        }
    }

    pub(super) fn unregister_socket(&self, slot_idx: u8, handle: u64) {
        let old = {
            let mut slot = self.slots[slot_idx as usize].lock();
            debug_assert_eq!(slot.handle, handle);
            core::mem::replace(&mut slot.socket, WeakSocket::None)
        };
        debug_assert!(!matches!(old, WeakSocket::None));
        drop(old);
    }

    pub(super) fn request_rx_ack(&self, slot_idx: u8) {
        self.slots[slot_idx as usize].lock().pending_rx_ack = true;
        self.maybe_wake_io_thread();
    }

    /// Close a live stream on `reservation`'s slot without heap allocation.
    /// `tx_task` drains remaining TX pages and `pending_shut_wr` before
    /// sending `close_msg` and dropping `reservation`.
    pub(super) fn close_stream(&self, reservation: ChannelReservation, close_msg: io_channel::Msg) {
        debug_assert!(core::ptr::eq(self, reservation.channel().as_ref()));
        let slot_idx = reservation.slot_idx as usize;
        let (old_socket, drop_res) = {
            let mut slot = self.slots[slot_idx].lock();
            let old = core::mem::replace(&mut slot.socket, WeakSocket::None);
            slot.pending_rx_ack = false;
            if self.is_failed() {
                slot.tx_pages.clear();
                slot.pending_shut_wr = None;
                (old, Some(reservation))
            } else {
                debug_assert!(slot.close.is_none());
                slot.close = Some((close_msg, reservation));
                (old, None)
            }
        };
        drop(old_socket);
        if let Some(res) = drop_res {
            drop(res);
            return;
        }
        if self.is_failed() {
            self.discard_queued_work();
        }
        self.maybe_wake_io_thread();
    }

    // -------------------------- Control & RPC API -------------------------- //

    pub(super) fn stage_msg(&self, msg: io_channel::Msg) -> Result<(), ErrorCode> {
        let mut queue = self.control_tx.lock();
        if self.is_failed() {
            return Err(moto_rt::E_NOT_CONNECTED);
        }
        queue.push_ordinary(msg).map_err(|()| moto_rt::E_NOT_READY)
    }

    async fn send_with(
        &self,
        mut stage: impl FnMut() -> Result<(), ErrorCode>,
    ) -> Result<(), ErrorCode> {
        let mut waiter = TxWaiter {
            channel: self,
            id: None,
        };
        core::future::poll_fn(|cx| {
            let mut result = stage();
            if result == Err(moto_rt::E_NOT_READY) {
                self.add_tx_waker(&mut waiter.id, cx.waker());
                result = stage();
                if result == Err(moto_rt::E_NOT_READY) {
                    return Poll::Pending;
                }
            }
            if result.is_ok() {
                self.maybe_wake_io_thread();
            }
            Poll::Ready(result)
        })
        .await
    }

    async fn send_control(&self, msg: io_channel::Msg) {
        let _ = self.send_with(|| self.stage_msg(msg)).await;
    }

    pub(super) async fn rpc(&self, req: io_channel::Msg) -> io_channel::Msg {
        self.rpc_with(req, |msg| self.stage_msg(msg), || {}).await
    }

    /// Register an ordinary RPC waiter and stage `req` atomically with respect
    /// to cancellation. If the 16 ordinary RPC slots or staging target are
    /// temporarily full, parks on `tx_waiters` until space frees.
    pub(super) async fn rpc_with(
        &self,
        mut req: io_channel::Msg,
        stage: impl Fn(io_channel::Msg) -> Result<(), ErrorCode>,
        after_send: impl FnOnce(),
    ) -> io_channel::Msg {
        let (tx, rx) = crate::async_runtime::oneshot();
        req.id = self.new_req_id();
        let mut tx = Some(tx);

        let staged = self
            .send_with(|| {
                {
                    let mut rpc_table = self.rpc_table.lock();
                    if self.is_failed()
                        || self.client_state.load(Ordering::Acquire) & CLIENT_CLOSED != 0
                    {
                        return Err(moto_rt::E_NOT_CONNECTED);
                    }
                    let sender = tx.take().expect("rpc sender missing");
                    if let Err(RpcWaiter::Response(returned)) =
                        rpc_table.try_insert_ordinary(req.id, RpcWaiter::Response(sender))
                    {
                        tx = Some(returned);
                        return Err(moto_rt::E_NOT_READY);
                    }
                }
                match stage(req) {
                    Ok(()) => Ok(()),
                    Err(err) => {
                        if let Some(RpcWaiter::Response(returned)) =
                            self.rpc_table.lock().remove(req.id)
                        {
                            tx = Some(returned);
                        }
                        Err(err)
                    }
                }
            })
            .await;

        if let Err(err) = staged {
            req.status = err;
            return req;
        }
        after_send();
        rx.await.expect("RPC sender dropped")
    }

    async fn send_open_rpc(&self, mut req: io_channel::Msg, waiter: RpcWaiter) {
        req.id = self.new_req_id();
        {
            let mut rpc_table = self.rpc_table.lock();
            if self.is_failed() || self.exiting.load(Ordering::Acquire) {
                drop(rpc_table);
                self.fail_rpc_waiter(req.id, waiter);
                return;
            }
            self.acquire_open_claim();
            rpc_table.insert_open(req.id, waiter);
        }
        let mut registration = OpenRpcRegistration {
            channel: self,
            id: req.id,
            sent: false,
        };
        self.send_control(req).await;
        registration.sent = true;
    }

    pub(super) async fn rpc_bind(
        &self,
        req: io_channel::Msg,
        reservation: ChannelReservation,
        drop_command: u16,
    ) -> PendingBind {
        debug_assert!(core::ptr::eq(self, reservation.channel().as_ref()));
        let (tx, rx) = crate::async_runtime::oneshot();
        self.send_open_rpc(
            req,
            RpcWaiter::Bind {
                reservation,
                drop_command,
                tx,
            },
        )
        .await;
        rx.await.expect("bind RPC sender dropped")
    }

    pub(super) async fn rpc_bind_udp(
        &self,
        request: io_channel::Msg,
        reservation: ChannelReservation,
        event_listener: Option<Arc<dyn super::readiness::NetEventListener>>,
    ) -> Result<Arc<UdpSocket>, ErrorCode> {
        debug_assert!(core::ptr::eq(self, reservation.channel().as_ref()));
        let (tx, rx) = crate::async_runtime::oneshot();
        self.send_open_rpc(
            request,
            RpcWaiter::UdpBind {
                reservation,
                request,
                event_listener,
                tx,
            },
        )
        .await;
        rx.await.expect("UDP bind RPC sender dropped")
    }

    pub(super) async fn rpc_connect(
        &self,
        req: io_channel::Msg,
        stream: Weak<TcpStream>,
    ) -> io_channel::Msg {
        let (tx, rx) = crate::async_runtime::oneshot();
        self.send_open_rpc(
            req,
            RpcWaiter::Connect {
                stream,
                tx: Some(tx),
            },
        )
        .await;
        rx.await.expect("connect RPC sender dropped")
    }

    pub(super) async fn rpc_vsock_open(
        &self,
        req: io_channel::Msg,
        stream: Weak<VsockStream>,
    ) -> io_channel::Msg {
        let expected_command = req.command;
        debug_assert!(matches!(
            api_net::NetCmd::try_from(expected_command),
            Ok(api_net::NetCmd::VsockStreamConnect | api_net::NetCmd::VsockListenerAccept)
        ));
        let (tx, rx) = crate::async_runtime::oneshot();
        self.send_open_rpc(
            req,
            RpcWaiter::VsockOpen {
                stream,
                expected_command,
                tx,
            },
        )
        .await;
        rx.await.expect("vsock open RPC sender dropped")
    }

    /// Synchronously queue an accept RPC using the reservation's guaranteed
    /// open-RPC + driver-TX budget. Returns `false` without invoking the
    /// listener if the channel has already failed.
    pub(super) fn enqueue_accept_rpc(
        &self,
        req: io_channel::Msg,
        listener: Weak<TcpListener>,
    ) -> bool {
        assert_ne!(0, req.id);
        let waiter = RpcWaiter::Accept { listener };
        {
            let mut rpc_table = self.rpc_table.lock();
            if self.is_failed() || self.exiting.load(Ordering::Acquire) {
                return false;
            }
            self.acquire_open_claim();
            rpc_table.insert_open(req.id, waiter);
        }
        let mut queue = self.control_tx.lock();
        if self.is_failed() {
            drop(queue);
            return true;
        }
        queue.push_reserved(ControlTxEntry::Driver {
            msg: req,
            reservation: None,
        });
        drop(queue);
        if self.is_failed() {
            self.discard_queued_work();
        }
        self.maybe_wake_io_thread();
        true
    }

    /// Nonblocking connect RPC: stages immediately or removes the waiter and
    /// returns `E_NOT_READY`.
    pub(super) fn post_rpc(
        &self,
        req: io_channel::Msg,
        waiter: RpcWaiter,
    ) -> Result<(), ErrorCode> {
        assert_ne!(0, req.id);
        debug_assert!(waiter.is_open_claim());
        {
            let mut rpc_table = self.rpc_table.lock();
            if self.is_failed() || self.exiting.load(Ordering::Acquire) {
                return Err(moto_rt::E_NOT_CONNECTED);
            }
            self.acquire_open_claim();
            rpc_table.insert_open(req.id, waiter);
        }
        if let Err(err) = self.stage_msg(req) {
            let removed = self.rpc_table.lock().remove(req.id);
            if removed.is_some() {
                self.release_open_claim();
            }
            return Err(err);
        }
        self.maybe_wake_io_thread();
        Ok(())
    }

    /// Process-global nonzero RPC request ID (accept requests can span
    /// channels while sharing one listener's `accept_requests` table).
    pub fn new_req_id(&self) -> u64 {
        static NEXT_MSG_ID: AtomicU64 = AtomicU64::new(1);
        NEXT_MSG_ID.fetch_add(1, Ordering::Relaxed)
    }

    pub fn post_msg(&self, req: io_channel::Msg) -> Result<(), io_channel::Msg> {
        self.stage_msg(req).map_err(|_| req)?;
        self.maybe_wake_io_thread();
        Ok(())
    }

    /// Enqueue listener/UDP/PendingBind/PendingAccept teardown in the control
    /// FIFO so it stays ordered behind prior UDP datagrams and ahead of
    /// subsequent binds.
    pub(super) fn enqueue_teardown(&self, reservation: ChannelReservation, msg: io_channel::Msg) {
        debug_assert!(core::ptr::eq(self, reservation.channel().as_ref()));
        let mut queue = self.control_tx.lock();
        if self.is_failed() {
            drop(queue);
            drop(reservation);
            return;
        }
        queue.push_reserved(ControlTxEntry::Driver {
            msg,
            reservation: Some(reservation),
        });
        drop(queue);
        if self.is_failed() {
            self.discard_queued_work();
        }
        self.maybe_wake_io_thread();
    }

    /// Synchronously register a teardown RPC (`msg.id != 0`) using the slot's
    /// reserved RPC + driver-TX budget. `reservation` moves into `rpc_table`
    /// and is released only when `sys-io` replies (or the channel fails), so
    /// cancelling the awaiting future keeps `rx_task` and the slot alive until
    /// teardown completes. Falls back to fire-and-forget `enqueue_teardown` if
    /// `CLIENT_CLOSED` is already set.
    pub(super) fn start_teardown_rpc(
        &self,
        reservation: ChannelReservation,
        mut msg: io_channel::Msg,
    ) -> Option<crate::async_runtime::oneshot::Receiver<io_channel::Msg>> {
        debug_assert!(core::ptr::eq(self, reservation.channel().as_ref()));
        debug_assert_eq!(msg.id, 0);
        if self.is_failed() {
            drop(reservation);
            return None;
        }
        if self.client_state.load(Ordering::Acquire) & CLIENT_CLOSED != 0 {
            self.enqueue_teardown(reservation, msg);
            return None;
        }

        let (tx, rx) = crate::async_runtime::oneshot();
        let msg = {
            let mut rpc_table = self.rpc_table.lock();
            if self.is_failed() {
                drop(rpc_table);
                drop(reservation);
                return None;
            }
            if self.client_state.load(Ordering::Acquire) & CLIENT_CLOSED != 0 {
                drop(rpc_table);
                self.enqueue_teardown(reservation, msg);
                return None;
            }
            msg.id = self.new_req_id();
            rpc_table.insert_teardown(msg.id, RpcWaiter::Teardown { reservation, tx });
            msg
        };

        let mut queue = self.control_tx.lock();
        if self.is_failed() {
            drop(queue);
            return Some(rx);
        }
        queue.push_reserved(ControlTxEntry::Driver {
            msg,
            reservation: None,
        });
        drop(queue);
        if self.is_failed() {
            self.discard_queued_work();
        }
        self.maybe_wake_io_thread();
        Some(rx)
    }

    fn on_orphan_message(&self, msg: io_channel::Msg) {
        let Ok(cmd) = api_net::NetCmd::try_from(msg.command) else {
            log::warn!(
                "orphan incoming message {} for 0x{:x}; release i/o page?",
                msg.command,
                msg.handle
            );
            return;
        };

        match cmd {
            api_net::NetCmd::TcpStreamTx | api_net::NetCmd::TcpStreamRxAck => {
                log::debug!("Orphan TX/RX-ack reply for socket 0x{:x}", msg.handle);
            }
            api_net::NetCmd::TcpStreamRx => {
                log::debug!("Orphan RX for socket 0x{:x}", msg.handle);
                super::stream::claim_rx_page(
                    self,
                    &msg,
                    api_net::NetCmd::TcpStreamRx as u16,
                    &mut |_page, _len| {},
                );
            }
            api_net::NetCmd::EvtTcpStreamStateChanged
            | api_net::NetCmd::TcpListenerDrop
            | api_net::NetCmd::TcpStreamClose
            | api_net::NetCmd::VsockStreamTx
            | api_net::NetCmd::EvtVsockStreamStateChanged
            | api_net::NetCmd::VsockStreamClose
            | api_net::NetCmd::UdpSocketTxRxAck
            | api_net::NetCmd::EvtUdpSocketInvalidated => {}
            api_net::NetCmd::VsockStreamRx => {
                super::stream::claim_rx_page(
                    self,
                    &msg,
                    api_net::NetCmd::VsockStreamRx as u16,
                    &mut |_page, _len| {},
                );
            }
            api_net::NetCmd::UdpSocketTxRx => {
                let sz = msg.payload.args_16()[10];
                if sz != 0 {
                    let _ = self.conn.get_remote_page(msg.payload.shared_pages()[11]);
                }
            }
            _ => {
                log::warn!(
                    "orphan incoming message {:?} for 0x{:x}; release i/o page?",
                    cmd,
                    msg.handle
                );
            }
        }
    }

    #[inline]
    fn wake_driver(&self) {
        let _ = self.conn.wake_server();
    }

    pub fn alloc_page(&self, subchannel_mask: u64) -> Result<io_channel::IoPage, ErrorCode> {
        self.conn
            .alloc_page(subchannel_mask)
            .map_err(|err| err.into())
    }

    pub fn may_alloc_page(&self, subchannel_mask: u64) -> bool {
        self.conn.may_alloc_page(subchannel_mask)
    }

    pub(super) fn get_remote_page(&self, page_idx: u16) -> Result<io_channel::IoPage, u16> {
        self.conn
            .get_remote_page(page_idx)
            .map_err(|err| err.into())
    }

    pub(super) fn get_local_page(&self, page_idx: u16) -> Result<io_channel::IoPage, u16> {
        self.conn.get_local_page(page_idx).map_err(|err| err.into())
    }
}

// --------------------------- ChannelReservation ---------------------------- //

pub(crate) struct ChannelReservation {
    channel: Arc<NetChannel>,
    slot_idx: u8,
}

impl Drop for ChannelReservation {
    fn drop(&mut self) {
        let idx = self.slot_idx as usize;
        self.channel
            .write_waiters
            .fetch_and(!(1 << self.slot_idx), Ordering::AcqRel);
        let old_socket = {
            let mut slot = self.channel.slots[idx].lock();
            slot.tx_pages.clear();
            slot.pending_rx_ack = false;
            slot.pending_shut_wr = None;
            debug_assert!(slot.close.is_none());
            slot.handle = 0;
            slot.tx_kind = None;
            core::mem::replace(&mut slot.socket, WeakSocket::None)
        };
        drop(old_socket);
        self.channel.client_release_reservation(self.slot_idx);
    }
}

impl ChannelReservation {
    pub fn channel(&self) -> &Arc<NetChannel> {
        &self.channel
    }

    pub fn slot_idx(&self) -> u8 {
        self.slot_idx
    }

    pub fn subchannel_mask(&self) -> u64 {
        api_net::io_subchannel_mask(self.slot_idx)
    }

    pub(super) fn has_tx_room(&self) -> bool {
        self.channel.slots[self.slot_idx as usize]
            .lock()
            .tx_pages
            .has_room()
    }

    pub(super) fn append_tx(&self, bufs: &[&[u8]], offset: usize) -> usize {
        self.channel.slots[self.slot_idx as usize]
            .lock()
            .tx_pages
            .append(bufs, offset)
    }

    pub(super) fn push_tx(&self, page: io_channel::IoPage, bufs: &[&[u8]], offset: usize) -> usize {
        let filled = self.channel.slots[self.slot_idx as usize]
            .lock()
            .tx_pages
            .push(page, bufs, offset);
        self.channel.maybe_wake_io_thread();
        filled
    }

    pub(super) fn clear_tx_pages(&self) {
        self.channel.slots[self.slot_idx as usize]
            .lock()
            .tx_pages
            .clear();
    }

    pub(super) fn stage_shut_wr(&self, msg: io_channel::Msg) -> Result<(), ErrorCode> {
        let mut slot = self.channel.slots[self.slot_idx as usize].lock();
        if self.channel.is_failed() {
            return Err(moto_rt::E_NOT_CONNECTED);
        }
        if slot.pending_shut_wr.is_some() {
            return Err(moto_rt::E_NOT_READY);
        }
        slot.pending_shut_wr = Some(msg);
        Ok(())
    }
}
