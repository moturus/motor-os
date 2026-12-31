//! Shared byte-stream core for [`super::tcp::TcpStream`] and
//! [`super::vsock::VsockStream`]: RX page queue, waiter set, readiness edge
//! emission, half-close/terminal state flags, write staging, and async
//! data-path futures.

use crate::ipc::io_channel;
use crate::sys_io::{api_net, api_vsock};
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Poll};
use moto_rt::mutex::Mutex;
use moto_sys::ErrorCode;

use super::channel::{ChannelReservation, NetChannel};
use super::readiness::{NetEventListener, Readiness};
use super::wait::{WaitSet, WaiterId};

// ------------------------- InnerRxStream & helpers ------------------------- //

struct RxBuf {
    page: io_channel::IoPage, // Releases the page back to the channel on drop.
    len: usize,
    consumed: usize,
}

impl RxBuf {
    fn bytes(&self) -> &[u8] {
        &self.page.bytes()[self.consumed..self.len]
    }

    fn consume(&mut self, sz: usize) {
        self.consumed += sz;
        assert!(self.consumed <= self.len);
    }

    fn is_consumed(&self) -> bool {
        self.consumed == self.len
    }
}

/// Shared-page storage for a native byte stream's receive side.
pub(super) struct InnerRxStream {
    recv_queue: VecDeque<io_channel::Msg>,
    // Pages claimed out of stream RX messages but not yet consumed by the
    // application, in stream order. Each page is freed when dropped.
    rx_bufs: VecDeque<RxBuf>,
    consumed_bytes: u64,
}

impl InnerRxStream {
    pub(super) fn new() -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            recv_queue: VecDeque::new(),
            rx_bufs: VecDeque::new(),
            consumed_bytes: 0,
        }))
    }

    pub(super) fn is_empty(&self) -> bool {
        self.recv_queue.is_empty() && self.rx_bufs.is_empty()
    }

    pub(super) fn push_back(&mut self, msg: io_channel::Msg) {
        self.recv_queue.push_back(msg);
    }

    pub(super) fn retain(&mut self, f: impl FnMut(&io_channel::Msg) -> bool) {
        self.recv_queue.retain(f);
    }

    pub(super) fn pop_front(&mut self) -> Option<io_channel::Msg> {
        self.recv_queue.pop_front()
    }

    pub(super) fn front(&self) -> Option<&io_channel::Msg> {
        self.recv_queue.front()
    }

    pub(super) fn have_loose_bytes(&self) -> bool {
        !self.rx_bufs.is_empty()
    }

    pub(super) fn push_bytes(&mut self, page: io_channel::IoPage, len: usize) {
        self.rx_bufs.push_back(RxBuf {
            page,
            len,
            consumed: 0,
        })
    }

    /// Drop (and thus free) all claimed pages.
    pub(super) fn clear_rx_bufs(&mut self) {
        self.rx_bufs.clear();
    }

    /// Copy claimed bytes into `dst`, crossing page boundaries, until either
    /// side runs out. When `peek`, nothing is consumed.
    pub(super) fn copy_out(&mut self, dst: &mut [&mut [u8]], peek: bool) -> usize {
        let mut copied = 0;
        let mut src_idx = 0;
        let mut src_off = 0;
        let mut dst_idx = 0;
        let mut dst_off = 0;
        while dst_idx < dst.len() {
            let Some(src) = self.rx_bufs.get_mut(src_idx) else {
                break;
            };
            let src_bytes = &src.bytes()[src_off..];
            let dst_buf = &mut dst[dst_idx][dst_off..];
            let sz = src_bytes.len().min(dst_buf.len());
            dst_buf[..sz].copy_from_slice(&src_bytes[..sz]);
            copied += sz;

            dst_off += sz;
            if dst_off == dst[dst_idx].len() {
                dst_idx += 1;
                dst_off = 0;
            }

            if peek {
                src_off += sz;
                if src_off == src.bytes().len() {
                    src_idx += 1;
                    src_off = 0;
                }
            } else {
                src.consume(sz);
                if src.is_consumed() {
                    self.rx_bufs.pop_front();
                }
            }
        }
        if !peek {
            self.consumed_bytes += copied as u64;
        }
        copied
    }
}

impl Drop for InnerRxStream {
    fn drop(&mut self) {
        assert!(self.is_empty());
    }
}

/// Claim the `IoPage` carried by a `TcpStreamRx` or `VsockStreamRx` message
/// (one page, length in `args_64[1]`; zero-length messages carry no page).
pub(super) fn claim_rx_page(
    channel: &NetChannel,
    msg: &io_channel::Msg,
    rx_cmd: u16,
    f: &mut dyn FnMut(io_channel::IoPage, usize),
) {
    debug_assert_eq!(msg.command, rx_cmd);
    let sz = msg.payload.args_64()[1] as usize;
    assert!(sz <= io_channel::PAGE_SIZE);
    if sz > 0 {
        let page = channel
            .get_remote_page(msg.payload.shared_pages()[0])
            .unwrap();
        f(page, sz);
    }
}

pub(super) fn clear_rx_queue(
    rx_queue: &Arc<Mutex<InnerRxStream>>,
    channel: &NetChannel,
    kind: StreamKind,
) -> u64 {
    let mut rxq = rx_queue.lock();
    clear_rx_queue_locked(&mut rxq, channel, kind);
    rxq.consumed_bytes
}

pub(super) fn clear_rx_queue_locked(
    rxq: &mut InnerRxStream,
    channel: &NetChannel,
    kind: StreamKind,
) {
    let rx_cmd = kind.rx_cmd();
    let state_cmd = kind.state_cmd();
    while let Some(msg) = rxq.pop_front() {
        if msg.command == state_cmd {
            continue;
        }
        assert_eq!(msg.command, rx_cmd);
        claim_rx_page(channel, &msg, rx_cmd, &mut |_page, _len| {});
    }
    rxq.clear_rx_bufs();
}

// ------------------------------- StreamCore -------------------------------- //

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum StreamKind {
    Tcp,
    Vsock,
}

impl StreamKind {
    pub(super) const fn rx_cmd(self) -> u16 {
        match self {
            Self::Tcp => api_net::NetCmd::TcpStreamRx as u16,
            Self::Vsock => api_net::NetCmd::VsockStreamRx as u16,
        }
    }

    pub(super) const fn tx_cmd(self) -> api_net::NetCmd {
        match self {
            Self::Tcp => api_net::NetCmd::TcpStreamTx,
            Self::Vsock => api_net::NetCmd::VsockStreamTx,
        }
    }

    pub(super) const fn state_cmd(self) -> u16 {
        match self {
            Self::Tcp => api_net::NetCmd::EvtTcpStreamStateChanged as u16,
            Self::Vsock => api_net::NetCmd::EvtVsockStreamStateChanged as u16,
        }
    }
}

// Low 32 bits of `StreamCore::state`: cumulative status flags.
// Bits 32..48: terminal cause (`ErrorCode`, monotonic).
// Bits 48..64: pending `SO_ERROR` (`ErrorCode`, cleared by `take_error`).
const FLAG_CONNECTING: u32 = 1 << 0;
const FLAG_READ_CLOSED: u32 = 1 << 1;
const FLAG_WRITE_CLOSED: u32 = 1 << 2;
const FLAG_TERMINAL: u32 = 1 << 3;
const FLAG_LOCAL_RX_SHUTDOWN: u32 = 1 << 4;
const FLAG_LOCAL_TX_SHUTDOWN: u32 = 1 << 5;
const FLAG_PEER_RESET: u32 = 1 << 6;
const FLAG_DEVICE_FAILED: u32 = 1 << 7;
const FLAG_LOCAL_CLOSED: u32 = 1 << 8;

const SO_ERROR_SHIFT: u32 = 48;
const SO_ERROR_MASK: u64 = (u16::MAX as u64) << SO_ERROR_SHIFT;
const _: () = assert!(moto_rt::E_OK == 0);

/// Shared stream state embedded in [`super::tcp::TcpStream`] and
/// [`super::vsock::VsockStream`].
pub(super) struct StreamCore {
    kind: StreamKind,
    channel: Arc<NetChannel>,
    // Owns the subchannel slot while open and serializes byte staging,
    // SHUT_WR, and connect completion against `close()`. Held only across
    // nonblocking steps, never across await or external callbacks.
    reservation: Mutex<Option<ChannelReservation>>,
    handle: AtomicU64,
    subchannel_mask: u64,
    event_listener: Option<Arc<dyn NetEventListener>>,
    recv_queue: Arc<Mutex<InnerRxStream>>,
    rx_waiters: WaitSet,
    state: AtomicU64,
}

impl StreamCore {
    pub(super) fn new(
        kind: StreamKind,
        channel_reservation: ChannelReservation,
        handle: u64,
        connecting: bool,
        recv_queue: Arc<Mutex<InnerRxStream>>,
        event_listener: Option<Arc<dyn NetEventListener>>,
    ) -> Self {
        let channel = channel_reservation.channel().clone();
        let subchannel_mask = channel_reservation.subchannel_mask();
        let initial_flags = if connecting { FLAG_CONNECTING } else { 0 };
        Self {
            kind,
            channel,
            reservation: Mutex::new(Some(channel_reservation)),
            handle: AtomicU64::new(handle),
            subchannel_mask,
            event_listener,
            recv_queue,
            rx_waiters: WaitSet::new(),
            state: AtomicU64::new(initial_flags as u64),
        }
    }

    pub(super) fn reservation(&self) -> &Mutex<Option<ChannelReservation>> {
        &self.reservation
    }

    pub(super) fn channel(&self) -> &NetChannel {
        &self.channel
    }

    pub(super) fn handle_value(&self) -> u64 {
        self.handle.load(Ordering::Acquire)
    }

    pub(super) fn set_handle(&self, handle: u64) {
        self.handle.store(handle, Ordering::Release);
    }

    pub(super) fn subchannel_mask(&self) -> u64 {
        self.subchannel_mask
    }

    pub(super) fn recv_queue(&self) -> &Arc<Mutex<InnerRxStream>> {
        &self.recv_queue
    }

    pub(super) fn has_rx_bytes(&self) -> bool {
        !self.recv_queue.lock().is_empty()
    }

    pub(super) fn raise_readiness(&self, edges: Readiness) {
        if let Some(listener) = &self.event_listener {
            listener.on_readiness(edges);
        }
    }

    pub(super) fn wake_rx_waiters(&self) {
        self.rx_waiters.wake_all();
    }

    fn flags(&self) -> u32 {
        self.state.load(Ordering::Acquire) as u32
    }

    fn terminal_cause(&self) -> ErrorCode {
        (self.state.load(Ordering::Acquire) >> 32) as ErrorCode
    }

    pub(super) fn is_read_closed(&self) -> bool {
        self.flags() & FLAG_READ_CLOSED != 0
    }

    pub(super) fn is_read_closed_or_local_shutdown(&self) -> bool {
        self.flags() & (FLAG_READ_CLOSED | FLAG_LOCAL_RX_SHUTDOWN | FLAG_LOCAL_CLOSED) != 0
    }

    pub(super) fn local_rx_shutdown(&self) -> bool {
        self.flags() & FLAG_LOCAL_RX_SHUTDOWN != 0
    }

    pub(super) fn is_local_closed(&self) -> bool {
        self.flags() & FLAG_LOCAL_CLOSED != 0
    }

    pub(super) fn is_terminal(&self) -> bool {
        self.flags() & FLAG_TERMINAL != 0
    }

    pub(super) fn peer_reset(&self) -> bool {
        self.flags() & FLAG_PEER_RESET != 0
    }

    pub(super) fn pending_error(&self) -> ErrorCode {
        (self.state.load(Ordering::Acquire) >> SO_ERROR_SHIFT) as ErrorCode
    }

    pub(super) fn take_error(&self) -> ErrorCode {
        (self.state.fetch_and(!SO_ERROR_MASK, Ordering::AcqRel) >> SO_ERROR_SHIFT) as ErrorCode
    }

    pub(super) fn device_failed(&self) -> bool {
        self.flags() & FLAG_DEVICE_FAILED != 0
            || (self.is_terminal() && self.terminal_cause() == moto_rt::E_INTERNAL_ERROR)
    }

    /// Block new writes atomically while `write_admission` is held, before
    /// `on_staged` commits the half-close and raises readiness outside locks.
    pub(super) fn mark_local_tx_shutdown(&self) {
        let bits = match self.kind {
            StreamKind::Tcp => FLAG_LOCAL_TX_SHUTDOWN,
            StreamKind::Vsock => FLAG_LOCAL_TX_SHUTDOWN | FLAG_WRITE_CLOSED,
        };
        self.state.fetch_or(bits as u64, Ordering::AcqRel);
    }

    /// Commit local `SHUT_RD` and discard all queued RX pages atomically under
    /// `recv_queue`'s lock so no in-flight RX page slips past shutdown.
    pub(super) fn shutdown_rx_local(&self, close_read_flag: bool) {
        let mut queue = self.recv_queue.lock();
        let bits = if close_read_flag {
            FLAG_LOCAL_RX_SHUTDOWN | FLAG_READ_CLOSED
        } else {
            FLAG_LOCAL_RX_SHUTDOWN
        };
        self.state.fetch_or(bits as u64, Ordering::AcqRel);
        clear_rx_queue_locked(&mut queue, self.channel(), self.kind);
    }

    pub(super) fn tcp_state(&self) -> api_net::TcpState {
        let f = self.flags();
        if f & FLAG_CONNECTING != 0 {
            return api_net::TcpState::Connecting;
        }
        match (f & FLAG_READ_CLOSED == 0, f & FLAG_WRITE_CLOSED == 0) {
            (true, true) => api_net::TcpState::ReadWrite,
            (true, false) => api_net::TcpState::ReadOnly,
            (false, true) => api_net::TcpState::WriteOnly,
            (false, false) => api_net::TcpState::Closed,
        }
    }

    pub(super) fn finish_tcp_connect_ok(&self, handle: u64) {
        self.set_handle(handle);
        let prev = self
            .state
            .fetch_and(!(FLAG_CONNECTING as u64), Ordering::AcqRel) as u32;
        assert_ne!(prev & FLAG_CONNECTING, 0);
    }

    pub(super) fn record_tcp_connect_err(&self, err: ErrorCode) {
        let next = (FLAG_READ_CLOSED | FLAG_WRITE_CLOSED | FLAG_TERMINAL) as u64
            | (u64::from(err) << SO_ERROR_SHIFT);
        let prev = self.state.swap(next, Ordering::AcqRel) as u32;
        assert_ne!(prev & FLAG_CONNECTING, 0);
    }

    pub(super) fn notify_tcp_connect_err(&self) {
        // READABLE|WRITABLE ride along like epoll's EPOLLOUT on a failed
        // connect (mio's is_writable requires the OUT bit).
        self.raise_readiness(
            Readiness::READABLE
                | Readiness::WRITABLE
                | Readiness::READ_CLOSED
                | Readiness::WRITE_CLOSED
                | Readiness::ERROR,
        );
        self.wake_rx_waiters();
        self.channel.wake_tx_wakers();
    }

    /// Apply TCP half-close and peer-reset bits atomically. `SO_ERROR` and
    /// `Readiness::ERROR` are recorded once on the first reset observation so
    /// duplicate state notifications or later queue drains cannot restore a
    /// consumed error.
    pub(super) fn apply_tcp_state(&self, new_state: api_net::TcpState, peer_reset: bool) {
        let mut add = 0_u32;
        if !new_state.can_read() {
            add |= FLAG_READ_CLOSED;
        }
        if !new_state.can_write() {
            add |= FLAG_WRITE_CLOSED;
        }
        if peer_reset {
            // A reset socket's TX is already dead in sys-io even when
            // WriteOnly+RESET races ahead of ReadOnly+RESET.
            add |= FLAG_PEER_RESET | FLAG_WRITE_CLOSED;
        }
        if add == 0 {
            return;
        }

        let Ok(prev) = self
            .state
            .try_update(Ordering::AcqRel, Ordering::Acquire, |prev| {
                let prev_flags = prev as u32;
                if prev_flags & FLAG_LOCAL_CLOSED != 0 {
                    return None;
                }
                let mut next = prev | add as u64;
                if peer_reset
                    && prev_flags & (FLAG_PEER_RESET | FLAG_TERMINAL) == 0
                    && (prev >> SO_ERROR_SHIFT) as ErrorCode == moto_rt::E_OK
                {
                    next |= u64::from(moto_rt::E_CONNECTION_RESET) << SO_ERROR_SHIFT;
                }
                (next != prev).then_some(next)
            })
        else {
            return;
        };

        let prev_flags = prev as u32;
        let next_flags = prev_flags | add;
        let prev_connected = prev_flags & FLAG_CONNECTING == 0;
        let notify_rx_done = prev_connected
            && (prev_flags & FLAG_READ_CLOSED == 0)
            && (next_flags & FLAG_READ_CLOSED != 0);
        let notify_tx_done = prev_connected
            && (prev_flags & FLAG_WRITE_CLOSED == 0)
            && (next_flags & FLAG_WRITE_CLOSED != 0);
        let notify_error =
            prev_connected && peer_reset && (prev_flags & (FLAG_PEER_RESET | FLAG_TERMINAL) == 0);

        let mut edges = Readiness::EMPTY;
        if notify_rx_done {
            edges |= Readiness::READABLE | Readiness::READ_CLOSED;
            self.wake_rx_waiters();
        }
        if notify_tx_done {
            edges |= Readiness::WRITABLE | Readiness::WRITE_CLOSED;
            self.channel().wake_tx_wakers();
        }
        if notify_error {
            edges |= Readiness::ERROR;
        }
        if !edges.is_empty() {
            self.raise_readiness(edges);
        }
    }

    pub(super) fn apply_tcp_state_msg(&self, msg: &io_channel::Msg) {
        let new_state = api_net::TcpState::try_from(msg.payload.args_32()[0]).unwrap();
        let peer_reset = msg.payload.args_32()[1] == api_net::TCP_STATE_CHANGE_CAUSE_RESET;
        self.apply_tcp_state(new_state, peer_reset);
    }

    pub(super) fn apply_vsock_state(&self, vsock_flags: u32, cause: Option<moto_rt::Error>) {
        let mut add = 0_u32;
        if vsock_flags & api_vsock::STATE_READ_CLOSED != 0 {
            add |= FLAG_READ_CLOSED;
        }
        if vsock_flags & api_vsock::STATE_WRITE_CLOSED != 0 {
            add |= FLAG_WRITE_CLOSED;
        }
        if vsock_flags & api_vsock::STATE_TERMINAL != 0 {
            add |= FLAG_TERMINAL;
        }
        self.record_flags(add, cause.map(ErrorCode::from));
        if add & (FLAG_WRITE_CLOSED | FLAG_TERMINAL) != 0 {
            self.channel().wake_tx_wakers();
        }
    }

    pub(super) fn record_terminal(&self, cause: ErrorCode) {
        self.record_flags(
            FLAG_READ_CLOSED | FLAG_WRITE_CLOSED | FLAG_TERMINAL,
            Some(cause),
        );
        self.wake_rx_waiters();
        self.channel().wake_tx_wakers();
    }

    pub(super) fn record_device_failure(&self) {
        let reservation = self.reservation.lock();
        if let Some(reservation) = reservation.as_ref() {
            reservation.clear_tx_pages();
        }
        let mut queue = self.recv_queue.lock();
        clear_rx_queue_locked(&mut queue, self.channel(), self.kind);
        let add = FLAG_READ_CLOSED | FLAG_WRITE_CLOSED | FLAG_TERMINAL | FLAG_DEVICE_FAILED;
        let _ = self
            .state
            .try_update(Ordering::AcqRel, Ordering::Acquire, |prev| {
                let next_flags = ((prev as u32) & !FLAG_CONNECTING) | add;
                Some(next_flags as u64 | (moto_rt::E_INTERNAL_ERROR as u64) << 32)
            });
        drop(queue);
        drop(reservation);
        self.wake_rx_waiters();
        self.channel.wake_tx_wakers();
    }

    pub(super) fn on_channel_failed(&self) {
        {
            let reservation = self.reservation.lock();
            let Some(reservation) = reservation.as_ref() else {
                return;
            };
            reservation.clear_tx_pages();
            let add = FLAG_READ_CLOSED | FLAG_WRITE_CLOSED | FLAG_TERMINAL;
            let _ = self
                .state
                .try_update(Ordering::AcqRel, Ordering::Acquire, |prev| {
                    let prev_flags = prev as u32;
                    let next_flags = (prev_flags & !FLAG_CONNECTING) | add;
                    let mut next = (prev & !0xffff_ffff_u64) | next_flags as u64;
                    if prev_flags & FLAG_TERMINAL == 0 {
                        next |= (moto_rt::E_NOT_CONNECTED as u64) << 32;
                    }
                    if (prev >> SO_ERROR_SHIFT) as ErrorCode == moto_rt::E_OK {
                        next |= u64::from(moto_rt::E_NOT_CONNECTED) << SO_ERROR_SHIFT;
                    }
                    Some(next)
                });
        }
        self.wake_rx_waiters();
        self.channel.wake_tx_wakers();
        self.raise_readiness(
            Readiness::READABLE
                | Readiness::WRITABLE
                | Readiness::READ_CLOSED
                | Readiness::WRITE_CLOSED
                | Readiness::ERROR,
        );
    }

    /// Close the stream immediately, waking parked readers/writers and handing
    /// buffered TX and close teardown to the channel driver. Idempotent so
    /// both `on_last_close()` and `Drop` can call it.
    pub(super) fn close(&self) {
        let (reservation, handle, consumed_rx_bytes) = {
            let mut reservation_guard = self.reservation.lock();
            let Some(reservation) = reservation_guard.take() else {
                return;
            };
            let handle = self.handle_value();
            let consumed_rx_bytes = {
                let mut rxq = self.recv_queue.lock();
                let _ = self
                    .state
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |prev| {
                        let next_flags = ((prev as u32) & !FLAG_CONNECTING)
                            | FLAG_LOCAL_CLOSED
                            | FLAG_READ_CLOSED
                            | FLAG_WRITE_CLOSED
                            | FLAG_TERMINAL;
                        Some((prev & !0xffff_ffff_u64) | next_flags as u64)
                    });
                clear_rx_queue_locked(&mut rxq, &self.channel, self.kind);
                rxq.consumed_bytes
            };
            (reservation, handle, consumed_rx_bytes)
        };

        self.wake_rx_waiters();
        self.channel.wake_tx_wakers();

        if handle == 0 {
            drop(reservation);
            return;
        }

        let close_msg = match self.kind {
            StreamKind::Tcp => super::channel::tcp_stream_close_msg(handle, consumed_rx_bytes),
            StreamKind::Vsock => api_vsock::close_request(handle),
        };
        self.channel.close_stream(reservation, close_msg);
    }

    fn record_flags(&self, add: u32, cause: Option<ErrorCode>) {
        let _ = self
            .state
            .try_update(Ordering::AcqRel, Ordering::Acquire, |prev| {
                let prev_flags = prev as u32;
                if prev_flags & FLAG_DEVICE_FAILED != 0 {
                    return None;
                }
                let mut next = prev | add as u64;
                if prev_flags & FLAG_TERMINAL == 0 && add & FLAG_TERMINAL != 0 {
                    next |= (cause.unwrap_or(moto_rt::E_OK) as u64) << 32;
                }
                Some(next)
            });
    }

    pub(super) fn zero_io_result(&self) -> Result<usize, ErrorCode> {
        if self.device_failed() {
            Err(moto_rt::E_INTERNAL_ERROR)
        } else if self.is_local_closed() {
            Err(moto_rt::E_NOT_CONNECTED)
        } else {
            Ok(0)
        }
    }

    pub(super) fn can_write_now(&self) -> bool {
        self.flags()
            & (FLAG_CONNECTING
                | FLAG_WRITE_CLOSED
                | FLAG_LOCAL_TX_SHUTDOWN
                | FLAG_LOCAL_CLOSED
                | FLAG_TERMINAL)
            == 0
            && !self.channel.is_failed()
    }

    pub(super) fn have_write_buffer_space(&self) -> bool {
        let guard = self.reservation.lock();
        let Some(reservation) = guard.as_ref() else {
            return false;
        };
        reservation.has_tx_room() || self.channel.may_alloc_page(self.subchannel_mask)
    }

    /// Check for TX room while holding `reservation` so `close()` cannot release
    /// and reuse the subchannel slot during the probe; when full, optionally arm
    /// `write_waiters` and touch `alloc_page` to arm sys-io's page-wait bits.
    pub(super) fn probe_write_buffer_space(&self, arm_write_waiter: bool) -> bool {
        let guard = self.reservation.lock();
        let Some(reservation) = guard.as_ref() else {
            return false;
        };
        if !self.can_write_now() {
            return false;
        }
        if reservation.has_tx_room() || self.channel.may_alloc_page(self.subchannel_mask) {
            return true;
        }
        if arm_write_waiter {
            self.channel.add_write_waiter(reservation.slot_idx());
            if reservation.has_tx_room() || self.channel.may_alloc_page(self.subchannel_mask) {
                return true;
            }
        }
        match self.channel.alloc_page(self.subchannel_mask) {
            Ok(page) => {
                drop(page);
                true
            }
            Err(_) => {
                reservation.has_tx_room() || self.channel.may_alloc_page(self.subchannel_mask)
            }
        }
    }

    pub(super) fn read_ready(&self) -> bool {
        self.is_read_closed_or_local_shutdown() || self.has_rx_bytes()
    }

    pub(super) fn dead_read_result(&self) -> Result<usize, ErrorCode> {
        if self.device_failed() {
            return Err(moto_rt::E_INTERNAL_ERROR);
        }
        if self.is_local_closed() {
            return Err(moto_rt::E_NOT_CONNECTED);
        }
        match self.kind {
            StreamKind::Tcp => {
                if self.channel.is_failed() {
                    Err(moto_rt::E_NOT_CONNECTED)
                } else if self.peer_reset() && !self.local_rx_shutdown() {
                    Err(moto_rt::E_CONNECTION_RESET)
                } else {
                    Ok(0)
                }
            }
            StreamKind::Vsock => {
                if self.local_rx_shutdown() {
                    return Ok(0);
                }
                let cause = self.terminal_cause();
                if self.is_terminal() && cause != moto_rt::E_OK {
                    Err(cause)
                } else {
                    Ok(0)
                }
            }
        }
    }

    pub(super) fn dead_write_error(&self) -> ErrorCode {
        if self.is_local_closed() {
            return moto_rt::E_NOT_CONNECTED;
        }
        match self.kind {
            StreamKind::Tcp => {
                if self.peer_reset() {
                    moto_rt::E_CONNECTION_RESET
                } else {
                    moto_rt::E_NOT_CONNECTED
                }
            }
            StreamKind::Vsock => {
                let cause = self.terminal_cause();
                if cause == moto_rt::E_OK {
                    moto_rt::E_NOT_CONNECTED
                } else {
                    cause
                }
            }
        }
    }

    pub(super) fn poll_rx(&self, bufs: &mut [&mut [u8]], peek: bool) -> Result<usize, ErrorCode> {
        if bufs.iter().all(|b| b.is_empty()) {
            return self.zero_io_result();
        }
        let mut recv_q = self.recv_queue.lock();
        if self.device_failed() {
            return Err(moto_rt::E_INTERNAL_ERROR);
        }
        if self.is_local_closed() {
            return Err(moto_rt::E_NOT_CONNECTED);
        }
        if self.kind == StreamKind::Vsock && self.local_rx_shutdown() {
            return Ok(0);
        }

        let rx_cmd = self.kind.rx_cmd();
        let state_cmd = self.kind.state_cmd();
        loop {
            while recv_q.front().is_some_and(|msg| msg.command == rx_cmd) {
                let msg = recv_q.pop_front().unwrap();
                claim_rx_page(self.channel(), &msg, rx_cmd, &mut |page, len| {
                    recv_q.push_bytes(page, len)
                });
            }

            let copied = recv_q.copy_out(bufs, peek);
            if copied > 0 || recv_q.have_loose_bytes() {
                return Ok(copied);
            }

            let Some(msg) = recv_q.pop_front() else {
                if self.is_read_closed_or_local_shutdown() {
                    return self.dead_read_result();
                }
                return Err(moto_rt::E_NOT_READY);
            };

            if msg.command != state_cmd {
                if self.kind == StreamKind::Vsock {
                    return Err(moto_rt::E_INTERNAL_ERROR);
                }
                panic!("bad cmd: {} {}", msg.command, msg.status);
            }

            drop(recv_q);
            match self.kind {
                StreamKind::Tcp => {
                    self.apply_tcp_state_msg(&msg);
                    if self.is_read_closed() {
                        return self.dead_read_result();
                    }
                }
                StreamKind::Vsock => {
                    let change = api_vsock::decode_state_changed(&msg)
                        .map_err(|_| moto_rt::E_INTERNAL_ERROR)?;
                    self.apply_vsock_state(change.flags, change.cause);
                }
            }
            recv_q = self.recv_queue.lock();
        }
    }

    /// Stage as many bytes from `bufs` as fit without blocking. Once any byte
    /// has been committed (`written > 0`), backpressure or closure returns
    /// `Ok(written)` immediately, so `Err(E_NOT_READY)` implies zero committed
    /// bytes.
    pub(super) fn stage_write(&self, bufs: &[&[u8]], total: usize) -> Result<usize, ErrorCode> {
        if total == 0 {
            return self.zero_io_result();
        }
        let mut written = 0;
        while written < total {
            let guard = self.reservation.lock();
            if !self.can_write_now() {
                return if written == 0 {
                    Err(self.dead_write_error())
                } else {
                    Ok(written)
                };
            }
            let Some(reservation) = guard.as_ref() else {
                return if written == 0 {
                    Err(self.dead_write_error())
                } else {
                    Ok(written)
                };
            };
            let handle = self.handle_value();
            if handle == 0 {
                return if written == 0 {
                    Err(moto_rt::E_NOT_CONNECTED)
                } else {
                    Ok(written)
                };
            }
            written += reservation.append_tx(bufs, written);
            if written == total {
                break;
            }
            let Ok(page) = self.channel.alloc_page(self.subchannel_mask) else {
                return if written == 0 {
                    Err(moto_rt::E_NOT_READY)
                } else {
                    Ok(written)
                };
            };
            written += reservation.push_tx(page, bufs, written);
        }
        Ok(written)
    }

    pub(super) fn read_future<'a, 'b, 'c>(
        &'a self,
        bufs: &'b mut [&'c mut [u8]],
        peek: bool,
    ) -> StreamReadFuture<'a, 'b, 'c> {
        StreamReadFuture {
            core: self,
            bufs,
            peek,
            waiter_id: None,
        }
    }

    pub(super) fn write_future<'a, 'b, 'c>(
        &'a self,
        bufs: &'b [&'c [u8]],
    ) -> StreamWriteFuture<'a, 'b, 'c> {
        let total = bufs.iter().map(|b| b.len()).sum();
        StreamWriteFuture {
            core: self,
            bufs,
            total,
            written: 0,
            waiter_id: None,
        }
    }

    pub(super) fn readable(&self) -> StreamReadable<'_> {
        StreamReadable {
            core: self,
            waiter_id: None,
        }
    }

    pub(super) fn writable(&self) -> StreamWritable<'_> {
        StreamWritable {
            core: self,
            waiter_id: None,
        }
    }
}

impl Drop for StreamCore {
    fn drop(&mut self) {
        self.close();
    }
}

// --------------------------- Shared data futures --------------------------- //

/// Cancel-safe async read/peek future shared by [`super::tcp::TcpStream`] and
/// [`super::vsock::VsockStream`].
pub struct StreamReadFuture<'a, 'b, 'c> {
    core: &'a StreamCore,
    bufs: &'b mut [&'c mut [u8]],
    peek: bool,
    waiter_id: Option<WaiterId>,
}

impl Drop for StreamReadFuture<'_, '_, '_> {
    fn drop(&mut self) {
        self.core.rx_waiters.unregister(&mut self.waiter_id);
    }
}

impl core::future::Future for StreamReadFuture<'_, '_, '_> {
    type Output = Result<usize, ErrorCode>;

    fn poll(self: core::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        match this.core.poll_rx(this.bufs, this.peek) {
            Err(moto_rt::E_NOT_READY) => {}
            res => {
                this.core.rx_waiters.unregister(&mut this.waiter_id);
                return Poll::Ready(res);
            }
        }
        // Register-then-recheck closes the race with the rx task queueing
        // between the check above and the registration.
        this.core
            .rx_waiters
            .register(&mut this.waiter_id, cx.waker());
        match this.core.poll_rx(this.bufs, this.peek) {
            Err(moto_rt::E_NOT_READY) => Poll::Pending,
            res => {
                this.core.rx_waiters.unregister(&mut this.waiter_id);
                Poll::Ready(res)
            }
        }
    }
}

/// Cancel-safe async write future shared by [`super::tcp::TcpStream`] and
/// [`super::vsock::VsockStream`]. Backpressure after partial progress returns
/// a short count immediately, so `Poll::Pending` implies zero committed bytes
/// (`written == 0`). `written` records the ready byte count and is preserved
/// for SDK API compatibility.
pub struct StreamWriteFuture<'a, 'b, 'c> {
    core: &'a StreamCore,
    bufs: &'b [&'c [u8]],
    total: usize,
    pub written: usize,
    waiter_id: Option<WaiterId>,
}

impl Drop for StreamWriteFuture<'_, '_, '_> {
    fn drop(&mut self) {
        self.core.channel().remove_tx_waker(&mut self.waiter_id);
    }
}

impl core::future::Future for StreamWriteFuture<'_, '_, '_> {
    type Output = Result<usize, ErrorCode>;

    fn poll(self: core::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let core = this.core;
        let mut result = core.stage_write(this.bufs, this.total);
        if result == Err(moto_rt::E_NOT_READY) {
            core.channel().add_tx_waker(&mut this.waiter_id, cx.waker());
            result = core.stage_write(this.bufs, this.total);
            if result == Err(moto_rt::E_NOT_READY) {
                return Poll::Pending;
            }
        }
        core.channel().remove_tx_waker(&mut this.waiter_id);
        if let Ok(n) = result {
            this.written = n;
        }
        Poll::Ready(result)
    }
}

/// Cancel-safe read-readiness future shared by [`super::tcp::TcpStream`] and
/// [`super::vsock::VsockStream`].
pub struct StreamReadable<'a> {
    core: &'a StreamCore,
    waiter_id: Option<WaiterId>,
}

impl Drop for StreamReadable<'_> {
    fn drop(&mut self) {
        self.core.rx_waiters.unregister(&mut self.waiter_id);
    }
}

impl core::future::Future for StreamReadable<'_> {
    type Output = ();

    fn poll(self: core::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        let core = this.core;
        if core.read_ready() {
            core.rx_waiters.unregister(&mut this.waiter_id);
            return Poll::Ready(());
        }
        core.rx_waiters.register(&mut this.waiter_id, cx.waker());
        if core.read_ready() {
            core.rx_waiters.unregister(&mut this.waiter_id);
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

/// Cancel-safe write-readiness future shared by [`super::tcp::TcpStream`] and
/// [`super::vsock::VsockStream`]. Arms cross-process subchannel page-wait bits
/// when pages are exhausted so `sys-io` wakes the channel on page free.
pub struct StreamWritable<'a> {
    core: &'a StreamCore,
    waiter_id: Option<WaiterId>,
}

impl Drop for StreamWritable<'_> {
    fn drop(&mut self) {
        self.core.channel().remove_tx_waker(&mut self.waiter_id);
    }
}

impl core::future::Future for StreamWritable<'_> {
    type Output = ();

    fn poll(self: core::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        let core = this.core;
        if !core.can_write_now() || core.have_write_buffer_space() {
            core.channel().remove_tx_waker(&mut this.waiter_id);
            return Poll::Ready(());
        }
        core.channel().add_tx_waker(&mut this.waiter_id, cx.waker());
        if !core.can_write_now() || core.probe_write_buffer_space(false) || !core.can_write_now() {
            core.channel().remove_tx_waker(&mut this.waiter_id);
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}
