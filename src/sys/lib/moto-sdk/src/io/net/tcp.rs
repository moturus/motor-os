//! The TCP socket state machines (design section 5): `TcpStream` and
//! `TcpListener`, plus their async data-path futures. Everything here talks to
//! sys-io through the channel runtime in [`super::channel`] and emits readiness
//! through an abstract [`crate::io::net::readiness::NetEventListener`], so it names
//! no vdso type.
//!
//! Nothing POSIX lives on either type. `O_NONBLOCK`,
//! `SO_RCVTIMEO`/`SO_SNDTIMEO` and the raw option-pointer dispatch belong to
//! the descriptor, not the socket, so they are the vdso `RtTcpStream` and
//! `RtTcpListener` wrappers' (design 6.3); a native owner has no descriptor
//! and wants none of them. What stays is what sys-io must be told, such as the
//! typed [`TcpStream::set_nodelay_async`] and [`TcpListener::set_ttl_async`].

use crate::ipc::io_channel;
use crate::sys_io::api_net;
use crate::sys_io::api_net::TcpState;
use alloc::collections::BTreeMap;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::sync::Weak;
use core::net::SocketAddr;
use core::sync::atomic::*;
use core::time::Duration;
use moto_rt::moto_log;
use moto_rt::mutex::Mutex;
use moto_rt::time::Instant;
use moto_sys::ErrorCode;
use moto_sys::SysHandle;

pub use super::Shutdown;
use super::channel::ChannelReservation;
use super::channel::NetChannel;
use super::channel::RpcWaiter;
use super::stream::{InnerRxStream, StreamCore, StreamKind, claim_rx_page, clear_rx_queue};
use crate::io::net::readiness::NetEventListener;
use crate::io::net::readiness::Readiness;

pub type TcpReadFuture<'a, 'b, 'c> = super::stream::StreamReadFuture<'a, 'b, 'c>;
pub type TcpWriteFuture<'a, 'b, 'c> = super::stream::StreamWriteFuture<'a, 'b, 'c>;
pub type Readable<'a> = super::stream::StreamReadable<'a>;
pub type Writable<'a> = super::stream::StreamWritable<'a>;

/// An accepted-but-not-yet-claimed connection: the accept response plus
/// the channel reservation made when the accept was posted. Dropping it
/// unclaimed re-queues a live connection on its listener (a cancelled
/// accept spends nothing); without a listener it rolls the stream back.
pub(super) struct PendingAccept {
    cleanup: PendingAcceptCleanup,
}

struct PendingAcceptCleanup {
    listener: Weak<TcpListener>,
    reservation: Option<ChannelReservation>,
    recv_queue: Option<Arc<Mutex<InnerRxStream>>>,
    handle: u64,
    resp: crate::ipc::io_channel::Msg,
}

impl PendingAcceptCleanup {
    fn commit(mut self) -> (ChannelReservation, Arc<Mutex<InnerRxStream>>) {
        (
            self.reservation.take().unwrap(),
            self.recv_queue.take().unwrap(),
        )
    }
}

impl Drop for PendingAcceptCleanup {
    fn drop(&mut self) {
        let Some(reservation) = self.reservation.take() else {
            return; // Committed into a stream.
        };
        let Some(recv_queue) = self.recv_queue.take() else {
            return;
        };

        // An unclaimed live connection is not spent by its caller going
        // away: while the listener is alive it is redelivered or re-queued
        // for the next claimant. Error responses never re-queue -- they
        // would cycle between the queue and the error path forever.
        if self.resp.status().is_ok()
            && let Some(listener) = self.listener.upgrade()
            && listener.error.load(Ordering::Acquire) == moto_rt::E_OK
        {
            listener.requeue_pending_accept(PendingAccept {
                cleanup: PendingAcceptCleanup {
                    listener: self.listener.clone(),
                    reservation: Some(reservation),
                    recv_queue: Some(recv_queue),
                    handle: self.handle,
                    resp: self.resp,
                },
            });
            return;
        }

        let channel = reservation.channel().clone();
        if let Some(listener) = self.listener.upgrade() {
            let removed = listener.pending_accept_queues.lock().remove(&self.handle);
            debug_assert!(
                removed
                    .as_ref()
                    .is_none_or(|queue| Arc::ptr_eq(queue, &recv_queue))
            );
        }

        clear_rx_queue(&recv_queue, &channel, StreamKind::Tcp);
        if self.resp.status().is_ok() && !channel.is_failed() {
            channel.enqueue_teardown(
                reservation,
                super::channel::tcp_stream_close_msg(self.handle),
            );
        }
    }
}

/// The listener's accept hand-off state. One lock covers both queues so a
/// caller that finds `ready` empty parks atomically: a completion cannot
/// slip between the check and the park and strand a connection in `ready`
/// while the caller waits.
#[derive(Default)]
struct AcceptDispatch {
    /// Awaiting `accept()` callers, in arrival order. A response is handed
    /// to the first of these rather than to the request that happens to
    /// carry it: sys-io answers the oldest outstanding request, which need
    /// not be the one this caller posted, and a caller keyed to its own
    /// request would wait for a connection it has no reason to expect.
    waiters: VecDeque<crate::async_runtime::oneshot::Sender<Result<PendingAccept, ErrorCode>>>,
    /// Completed accepts no caller has claimed yet, in arrival order; a
    /// reclaimed (cancelled-caller) connection re-enters at the front.
    ready: VecDeque<Result<PendingAccept, ErrorCode>>,
}

pub struct TcpListener {
    socket_addr: SocketAddr,
    channel_reservation: Option<ChannelReservation>,
    handle: u64,
    // Where state-machine edges are emitted (raise_readiness), if a host
    // asked for push delivery. None for a native owner, which reads the
    // readiness futures instead. No poll-registry type sits in the struct:
    // the vdso wrapper that installed this keeps the concrete source itself.
    event_listener: Option<Arc<dyn NetEventListener>>,

    // In-flight accept requests: req_id => the reservation the accepted
    // stream will use.
    accept_requests: Mutex<BTreeMap<u64, ChannelReservation>>,

    // Awaiting callers and completed-but-unclaimed connections; see
    // [`AcceptDispatch`] for why they share one lock.
    accept_dispatch: Mutex<AcceptDispatch>,

    // In sys-io, connected sockets may generate tcp stream messages such as
    // rx, rx_done, close, etc. Here (vdso), the stream is not created until
    // the user calls accept() asynchronously (vs the I/O thread), so
    // we need a place to store messages for not-yet-accepted TCP streams.
    // MIO test actually tests this scenario.
    pending_accept_queues: Mutex<BTreeMap<u64, Arc<Mutex<InnerRxStream>>>>,

    error: AtomicU16,

    me: Weak<TcpListener>,
}

impl Drop for TcpListener {
    fn drop(&mut self) {
        let mut msg = io_channel::Msg::new();
        msg.command = api_net::NetCmd::TcpListenerDrop as u16;
        msg.handle = self.handle;

        while let Some((_, stream)) = { self.pending_accept_queues.lock().pop_first() } {
            // Free up server-allocated pages.
            clear_rx_queue(&stream, self.channel(), StreamKind::Tcp);
        }

        self.channel().tcp_listener_dropped(self.handle);

        // Transfer both the close and the reservation to the driver. Drop
        // never waits for staging/ring room, and the reservation keeps this
        // channel alive until sys-io accepts the close.
        let reservation = self.channel_reservation.take().unwrap();
        let channel = reservation.channel().clone();
        if channel.is_failed() {
            drop(reservation);
        } else {
            channel.enqueue_teardown(reservation, msg);
        }
    }
}

impl TcpListener {
    // Called inline from rx dispatch: the pending_accept_queue must
    // exist before the next message for the new stream is dispatched.
    pub(super) fn on_accept_response(&self, resp: io_channel::Msg) {
        let reservation = self.accept_requests.lock().remove(&resp.id).unwrap();

        if resp.status().is_err() {
            drop(reservation);
            if self.error.load(Ordering::Acquire) == moto_rt::E_OK
                && self.dispatch_accept(Err(resp.status), false)
            {
                self.raise_readiness(Readiness::READABLE | Readiness::ERROR);
            }
            return;
        }

        // First, create the pending_accept_queue; only then publish the
        // pending accept (a racing accept must not miss the queue).
        let recv_queue = InnerRxStream::new();
        self.pending_accept_queues
            .lock()
            .insert(resp.handle, recv_queue.clone());

        let cleanup = PendingAcceptCleanup {
            listener: self.me.clone(),
            reservation: Some(reservation),
            recv_queue: Some(recv_queue),
            handle: resp.handle,
            resp,
        };
        if !self.dispatch_accept(Ok(PendingAccept { cleanup }), false) {
            return;
        }

        self.raise_readiness(Readiness::READABLE);
    }

    /// Hand a connection to the longest-waiting `accept()` caller, or --
    /// atomically with the last waiter check -- queue it as ready; returns
    /// whether it was queued. A cancelled caller spends nothing: its dead
    /// sender returns the connection and the next waiter is tried, which is
    /// what `test_cancelled_native_accept_redelivers_connection` pins. A
    /// `reclaimed` connection re-enters at the queue front -- it is older
    /// than anything queued behind it.
    fn dispatch_accept(
        &self,
        mut result: Result<PendingAccept, ErrorCode>,
        reclaimed: bool,
    ) -> bool {
        loop {
            let waiter = {
                let mut dispatch = self.accept_dispatch.lock();
                let Some(waiter) = dispatch.waiters.pop_front() else {
                    if reclaimed {
                        dispatch.ready.push_front(result);
                    } else {
                        dispatch.ready.push_back(result);
                    }
                    return true;
                };
                waiter
            };
            // Sent outside the lock: a successful send wakes the caller.
            match waiter.send(result) {
                Ok(()) => return false,
                Err(returned) => result = returned,
            }
        }
    }

    /// Take back a connection whose claimant went away: redeliver or queue
    /// it, re-raising readiness -- the original READABLE edge for it was
    /// consumed.
    fn requeue_pending_accept(&self, pending: PendingAccept) {
        if self.dispatch_accept(Ok(pending), true) {
            self.raise_readiness(Readiness::READABLE);
        }
    }

    pub(super) fn on_channel_failed(&self) {
        self.error
            .store(moto_rt::E_NOT_CONNECTED, Ordering::Release);
        let (ready, waiters) = {
            let mut dispatch = self.accept_dispatch.lock();
            (
                core::mem::take(&mut dispatch.ready),
                core::mem::take(&mut dispatch.waiters),
            )
        };
        drop(ready);
        for waiter in waiters {
            let _ = waiter.send(Err(moto_rt::E_NOT_CONNECTED));
        }
        self.raise_readiness(
            Readiness::READABLE
                | Readiness::WRITABLE
                | Readiness::READ_CLOSED
                | Readiness::WRITE_CLOSED
                | Readiness::ERROR,
        );
    }

    fn raise_readiness(&self, edges: Readiness) {
        if let Some(listener) = &self.event_listener {
            listener.on_readiness(edges);
        }
    }

    /// Whether an async accept is already queued (the veneer raises READABLE
    /// on interest registration if so).
    pub fn has_async_accepts(&self) -> bool {
        !self.accept_dispatch.lock().ready.is_empty()
    }

    /// The listener's current accept load: posted requests sys-io has not
    /// answered, and completed connections no caller has claimed. The vdso
    /// accept pump donates one request while none is posted and the ready
    /// queue is below its backlog -- the pool path's arming discipline. The
    /// requests are read before the ready queue, so a completion moving
    /// between the two is counted in both, never in neither -- the pump may
    /// transiently under-post, never overshoot.
    pub fn accept_load(&self) -> (usize, usize) {
        let requests = self.accept_requests.lock().len();
        (requests, self.accept_dispatch.lock().ready.len())
    }
}

impl TcpListener {
    pub fn handle(&self) -> u64 {
        self.handle
    }

    fn channel(&self) -> &super::channel::NetChannel {
        self.channel_reservation.as_ref().unwrap().channel()
    }

    /// Bind on a host-owned channel: the reservation is the listener's own
    /// channel slot (design section 4). Accept slots are separate -- the
    /// host arms each one with [`Self::post_accept`].
    pub async fn bind_reserved(
        reservation: super::channel::Reservation,
        socket_addr: &SocketAddr,
        event_listener: Option<Arc<dyn NetEventListener>>,
        options: Option<&TcpSocketOptions>,
    ) -> Result<Arc<TcpListener>, ErrorCode> {
        Self::bind_inner(
            reservation.into_channel_reservation(),
            socket_addr,
            event_listener,
            options,
        )
        .await
    }

    async fn bind_inner(
        channel_reservation: ChannelReservation,
        socket_addr: &SocketAddr,
        event_listener: Option<Arc<dyn NetEventListener>>,
        options: Option<&TcpSocketOptions>,
    ) -> Result<Arc<TcpListener>, ErrorCode> {
        let mut socket_addr = *socket_addr;
        if socket_addr.port() == 0 && socket_addr.ip().is_unspecified() {
            moto_log!("we don't currently allow binding to/listening on 0.0.0.0:0");
            return Err(moto_rt::E_INVALID_ARGUMENT);
        }

        let mut req = api_net::bind_tcp_listener_request(&socket_addr, None);
        TcpSocketOptions::encode(options, &mut req);
        let channel = channel_reservation.channel().clone();
        let (channel_reservation, resp) = channel
            .rpc_bind(
                req,
                channel_reservation,
                api_net::NetCmd::TcpListenerDrop as u16,
            )
            .await
            .into_result()?;

        if socket_addr.port() == 0 {
            let actual_addr = api_net::get_socket_addr(&resp.payload);
            assert_eq!(socket_addr.ip(), actual_addr.ip());
            assert_ne!(0, actual_addr.port());
            socket_addr.set_port(actual_addr.port());
        }

        let tcp_listener = Arc::new_cyclic(|me| TcpListener {
            socket_addr,
            channel_reservation: Some(channel_reservation),
            handle: resp.handle,
            event_listener,
            accept_requests: Mutex::new(BTreeMap::new()),
            accept_dispatch: Mutex::new(AcceptDispatch::default()),
            pending_accept_queues: Mutex::new(BTreeMap::new()),
            error: AtomicU16::new(moto_rt::E_OK),
            me: me.clone(),
        });
        tcp_listener.channel().tcp_listener_created(&tcp_listener);

        log::debug!("new TcpListener {:?}", tcp_listener.socket_addr);

        Ok(tcp_listener)
    }

    pub fn add_to_pending_queue(&self, msg: io_channel::Msg) -> bool {
        let queues = self.pending_accept_queues.lock();
        for (id, queue) in &*queues {
            if *id == msg.handle {
                queue.lock().push_back(msg);
                return true;
            }
        }

        false
    }

    pub fn socket_addr(&self) -> &SocketAddr {
        &self.socket_addr
    }

    /// Pop a ready incoming connection or await the next one. The vdso veneer
    /// drives this with `block_on_sync`; a native user awaits it.
    async fn next_pending_accept(&self) -> Result<PendingAccept, ErrorCode> {
        let rx = {
            let mut dispatch = self.accept_dispatch.lock();
            if let Some(pending_accept) = dispatch.ready.pop_front() {
                return pending_accept;
            }
            let error = self.error.load(Ordering::Acquire);
            if error != moto_rt::E_OK {
                return Err(error);
            }
            // Park atomically with the emptiness check just made, and before
            // posting: the request posted below may not be the one sys-io
            // answers first, and whichever response arrives must find this
            // caller already waiting for it.
            let (tx, rx) = crate::async_runtime::oneshot();
            dispatch.waiters.push_back(tx);
            rx
        };
        // The host's donations (`post_accept`) are the only outstanding
        // requests; a caller with none outstanding parks until a donation
        // produces a completion (decision 2, 2026-08-07).
        // The sender cannot be dropped unresolved while we hold &self.
        rx.await.expect("accept RPC dropped")
    }

    /// Nonblocking accept: an already-queued incoming connection, or
    /// `E_NOT_READY`. The accepted stream gets no readiness observer.
    pub fn try_accept(&self) -> Result<(Arc<TcpStream>, SocketAddr), ErrorCode> {
        let pending = {
            let mut dispatch = self.accept_dispatch.lock();
            match dispatch.ready.pop_front() {
                Some(result) => result?,
                None => {
                    let error = self.error.load(Ordering::Acquire);
                    return Err(if error == moto_rt::E_OK {
                        moto_rt::E_NOT_READY
                    } else {
                        error
                    });
                }
            }
        };
        self.build_accepted_stream(pending, None)
    }

    /// Accept, resolving once an incoming connection is available. A native
    /// user awaits this; the vdso drives the observed variant below.
    pub async fn accept(&self) -> Result<(Arc<TcpStream>, SocketAddr), ErrorCode> {
        let pending = self.next_pending_accept().await?;
        self.build_accepted_stream(pending, None)
    }

    /// [`Self::try_accept`] for a host that wants the accepted stream to push
    /// its readiness. The observer is returned rather than left for the caller
    /// to recover: a host that keeps a concrete source (the vdso wrapper does)
    /// would otherwise have to downcast an abstract handle back.
    ///
    /// It is a factory rather than a ready-made `Arc` because this must be
    /// able to report `E_NOT_READY` without allocating one -- that is every
    /// turn of mio's accept loop.
    pub fn try_accept_observed<L: NetEventListener + 'static>(
        &self,
        make_observer: &dyn Fn() -> Arc<L>,
    ) -> Result<(Arc<TcpStream>, Arc<L>, SocketAddr), ErrorCode> {
        let pending = {
            let mut dispatch = self.accept_dispatch.lock();
            match dispatch.ready.pop_front() {
                Some(result) => result?,
                None => {
                    let error = self.error.load(Ordering::Acquire);
                    return Err(if error == moto_rt::E_OK {
                        moto_rt::E_NOT_READY
                    } else {
                        error
                    });
                }
            }
        };
        self.build_observed_stream(pending, make_observer)
    }

    /// [`Self::accept`] for a host that wants the accepted stream to push its
    /// readiness. See [`Self::try_accept_observed`] for why it takes a factory.
    pub async fn accept_observed<L: NetEventListener + 'static>(
        &self,
        make_observer: &dyn Fn() -> Arc<L>,
    ) -> Result<(Arc<TcpStream>, Arc<L>, SocketAddr), ErrorCode> {
        let pending = self.next_pending_accept().await?;
        self.build_observed_stream(pending, make_observer)
    }

    /// Build the stream with a fresh observer installed, and hand the
    /// concrete observer back alongside it.
    fn build_observed_stream<L: NetEventListener + 'static>(
        &self,
        pending: PendingAccept,
        make_observer: &dyn Fn() -> Arc<L>,
    ) -> Result<(Arc<TcpStream>, Arc<L>, SocketAddr), ErrorCode> {
        let observer = make_observer();
        let (stream, remote_addr) = self.build_accepted_stream(pending, Some(observer.clone()))?;
        Ok((stream, observer, remote_addr))
    }

    /// Turn an accepted `PendingAccept` into a live `TcpStream`. Shared by the
    /// blocking and nonblocking paths, observed or not.
    fn build_accepted_stream(
        &self,
        pending: PendingAccept,
        event_listener: Option<Arc<dyn NetEventListener>>,
    ) -> Result<(Arc<TcpStream>, SocketAddr), ErrorCode> {
        let error = self.error.load(Ordering::Acquire);
        if error != moto_rt::E_OK {
            drop(pending);
            return Err(error);
        }
        if pending.cleanup.resp.status().is_err() {
            let status = pending.cleanup.resp.status;
            drop(pending);
            return Err(status);
        }

        let PendingAccept { cleanup } = pending;
        let resp = cleanup.resp;

        let remote_addr = api_net::get_socket_addr(&resp.payload);
        let (channel_reservation, recv_queue) = cleanup.commit();
        let new_stream = Arc::new_cyclic(|me| TcpStream {
            core: StreamCore::new(
                StreamKind::Tcp,
                channel_reservation,
                resp.handle,
                false,
                recv_queue,
                event_listener,
            ),
            local_addr: Mutex::new(Some(self.socket_addr)),
            remote_addr,
            me: me.clone(),
            error: AtomicU16::new(moto_rt::E_OK),
        });

        new_stream.channel().tcp_stream_created(&new_stream);
        // Now we can remove the queue.
        assert!(
            self.pending_accept_queues
                .lock()
                .remove(&resp.handle)
                .is_some()
        );

        new_stream.ack_rx();
        new_stream.on_accepted();

        #[cfg(debug_assertions)]
        log::debug!(
            "New incoming TcpStream {:?} <- {:?} 0x{:x} mask: 0x{:x}",
            new_stream.local_addr.lock().unwrap(),
            new_stream.remote_addr,
            new_stream.handle(),
            new_stream.core.subchannel_mask()
        );

        Ok((new_stream, remote_addr))
    }

    /// Donate one accept slot (decisions 2 and 4, 2026-08-07): post one
    /// accept request now, carrying this reservation as the channel slot
    /// the accepted stream will live on. Infallible -- the enqueue is a
    /// guaranteed post, and there is no supply-full condition. The host
    /// re-arms by donating again; each accepted connection spends one
    /// donation.
    pub fn post_accept(&self, reservation: super::channel::Reservation) {
        self.post_accept_reservation(reservation.into_channel_reservation());
    }

    /// Transfer one accept RPC and its reservation to the reservation's
    /// channel driver. The listener owns the reservation until a response
    /// arrives; dropping it closes the listener, and sys-io answers each
    /// canceled pending accept with `NotConnected`.
    fn post_accept_reservation(&self, mut channel_reservation: ChannelReservation) {
        let channel = channel_reservation.channel().clone();

        channel_reservation.reserve_subchannel();
        let subchannel_mask = channel_reservation.subchannel_mask();

        let mut req = api_net::accept_tcp_listener_request(self.handle, subchannel_mask);
        req.id = channel.new_req_id();

        let request_credit = channel_reservation.driver_credit();
        let cleanup = channel_reservation.driver_credit();
        assert!(
            self.accept_requests
                .lock()
                .insert(req.id, channel_reservation)
                .is_none()
        );

        let waiter = RpcWaiter::Accept {
            listener: self.me.clone(),
            cleanup,
        };
        channel.enqueue_rpc(req, waiter, request_credit);
    }

    /// Set the listener TTL without blocking the polling thread.
    pub async fn set_ttl_async(&self, ttl: u32) -> Result<(), ErrorCode> {
        if ttl > u8::MAX as u32 {
            return Err(moto_rt::E_INVALID_ARGUMENT);
        }
        let mut req = io_channel::Msg::new();
        req.command = api_net::NetCmd::TcpListenerSetOption as u16;
        req.handle = self.handle;
        req.payload.args_64_mut()[0] = api_net::TCP_OPTION_TTL;
        req.payload.args_8_mut()[23] = ttl as u8;
        let resp = self.channel().rpc(req).await;
        if resp.status().is_ok() {
            Ok(())
        } else {
            Err(resp.status)
        }
    }

    /// Read the listener TTL without blocking the polling thread.
    pub async fn ttl_async(&self) -> Result<u32, ErrorCode> {
        let mut req = io_channel::Msg::new();
        req.command = api_net::NetCmd::TcpListenerGetOption as u16;
        req.handle = self.handle;
        req.payload.args_64_mut()[0] = api_net::TCP_OPTION_TTL;
        let resp = self.channel().rpc(req).await;
        if resp.status().is_ok() {
            Ok(resp.payload.args_8()[23] as u32)
        } else {
            Err(resp.status)
        }
    }

    /// Set the effective IPv6-only state. Motor listeners are bound
    /// atomically, so an IPv6 listener is always created IPv6-only; asking
    /// for dual-stack service is unsupported rather than silently ignored.
    pub async fn set_only_v6_async(&self, only_v6: bool) -> Result<(), ErrorCode> {
        let mut req = io_channel::Msg::new();
        req.command = api_net::NetCmd::TcpListenerSetOption as u16;
        req.handle = self.handle;
        req.payload.args_64_mut()[0] = api_net::TCP_OPTION_ONLY_V6;
        req.payload.args_8_mut()[23] = only_v6 as u8;
        let resp = self.channel().rpc(req).await;
        if resp.status().is_ok() {
            Ok(())
        } else {
            Err(resp.status)
        }
    }

    /// Read whether this listener accepts only IPv6 connections.
    pub async fn only_v6_async(&self) -> Result<bool, ErrorCode> {
        let mut req = io_channel::Msg::new();
        req.command = api_net::NetCmd::TcpListenerGetOption as u16;
        req.handle = self.handle;
        req.payload.args_64_mut()[0] = api_net::TCP_OPTION_ONLY_V6;
        let resp = self.channel().rpc(req).await;
        if resp.status().is_ok() {
            Ok(resp.payload.args_8()[23] != 0)
        } else {
            Err(resp.status)
        }
    }

    /// Configure the buffer size accepted sockets are built with; applies
    /// to accepts served by sockets constructed after the change.
    pub async fn set_buffer_size_async(&self, rcv: bool, bytes: u64) -> Result<(), ErrorCode> {
        buffer_size_rpc(
            self.channel(),
            api_net::NetCmd::TcpListenerSetOption,
            self.handle,
            rcv,
            Some(bytes),
        )
        .await
        .map(|_| ())
    }

    /// Read the configured accepted-socket buffer size.
    pub async fn buffer_size_async(&self, rcv: bool) -> Result<u64, ErrorCode> {
        buffer_size_rpc(
            self.channel(),
            api_net::NetCmd::TcpListenerGetOption,
            self.handle,
            rcv,
            None,
        )
        .await
    }
}

/// Requested per-direction buffer sizes for a socket under construction
/// (0 = build default). The request rides the connect or bind message
/// itself, so the receive size shapes the announced window scale before
/// any SYN; sys-io rounds to its power-of-two granularity and clamps to
/// its floor and cap, and the effective sizes read back through the
/// buffer-size getters.
#[derive(Clone, Copy, Debug, Default)]
pub struct TcpSocketOptions {
    pub rx_buf: u32,
    pub tx_buf: u32,
}

impl TcpSocketOptions {
    fn encode(options: Option<&Self>, req: &mut io_channel::Msg) {
        let Some(options) = options else { return };
        req.payload.args_8_mut()[api_net::TCP_BUF_SIZE_POS_RX] =
            api_net::tcp_buf_size_to_code(options.rx_buf as u64);
        req.payload.args_8_mut()[api_net::TCP_BUF_SIZE_POS_TX] =
            api_net::tcp_buf_size_to_code(options.tx_buf as u64);
    }
}

/// Shared set/get RPC for [`api_net::TCP_OPTION_RCVBUF`] /
/// [`api_net::TCP_OPTION_SNDBUF`]: the byte count travels in
/// `args_64[1]`, and the response reports the effective size.
async fn buffer_size_rpc(
    channel: &NetChannel,
    command: api_net::NetCmd,
    handle: u64,
    rcv: bool,
    set_bytes: Option<u64>,
) -> Result<u64, ErrorCode> {
    let mut req = io_channel::Msg::new();
    req.command = command as u16;
    req.handle = handle;
    req.payload.args_64_mut()[0] = if rcv {
        api_net::TCP_OPTION_RCVBUF
    } else {
        api_net::TCP_OPTION_SNDBUF
    };
    if let Some(bytes) = set_bytes {
        req.payload.args_64_mut()[1] = bytes;
    }
    let resp = channel.rpc(req).await;
    if resp.status().is_ok() {
        Ok(resp.payload.args_64()[1])
    } else {
        Err(resp.status)
    }
}

pub struct TcpStream {
    core: StreamCore,
    local_addr: Mutex<Option<SocketAddr>>,
    remote_addr: SocketAddr,
    me: Weak<TcpStream>,
    error: AtomicU16, // Error during async ops (SO_ERROR).
}

impl TcpStream {
    pub fn handle(&self) -> u64 {
        let handle = self.core.handle_value();
        assert_ne!(0, handle);
        handle
    }

    fn option_handle(&self) -> Result<u64, ErrorCode> {
        if self.tcp_state() == api_net::TcpState::Connecting {
            return Err(moto_rt::E_NOT_CONNECTED);
        }
        let handle = self.core.handle_value();
        if handle == 0 {
            Err(moto_rt::E_NOT_CONNECTED)
        } else {
            Ok(handle)
        }
    }

    pub fn weak(&self) -> Weak<Self> {
        self.me.clone()
    }

    fn channel(&self) -> &NetChannel {
        self.core.channel()
    }

    /// Whether the receive queue holds anything (the veneer raises READABLE
    /// on interest registration only when it does).
    pub fn has_rx_bytes(&self) -> bool {
        self.core.has_rx_bytes()
    }

    /// Tell sys-io this stream is ready to receive: sys-io's RX pump does
    /// not send anything until the first TcpStreamRxAck arrives, so this is
    /// sent once per stream, on connect/accept.
    fn ack_rx(&self) {
        let mut req = io_channel::Msg::new();
        req.command = api_net::NetCmd::TcpStreamRxAck as u16;
        req.handle = self.handle();
        let credit = self.core.reservation().driver_credit();
        self.channel().enqueue_control(credit, req);
    }

    pub fn tcp_state(&self) -> api_net::TcpState {
        self.core.tcp_state()
    }

    // Called inline from the rx task; must not sleep.
    pub fn process_incoming_msg(&self, msg: io_channel::Msg) {
        #[cfg(debug_assertions)]
        log::trace!(
            "incoming msg {:?} for stream 0x{:x}",
            api_net::NetCmd::try_from(msg.command).unwrap(),
            msg.handle
        );

        // sys-io returns the original id-zero TX message only when an
        // asynchronous write fails (normally because it raced a close). It
        // carries no RX page and must never enter recv_queue.
        if msg.command == (api_net::NetCmd::TcpStreamTx as u16) {
            debug_assert_ne!(msg.status, moto_rt::E_OK);
            log::debug!("TX reply for stream 0x{:x}", msg.handle);
            self.core.wake_rx_waiters();
            return;
        }

        let mut recv_q = self.core.recv_queue().lock();

        // After local SHUT_RD (or read close), drop in-flight RX pages so we
        // do not spuriously queue bytes or raise READABLE after READ_CLOSED.
        if msg.command == (api_net::NetCmd::TcpStreamRx as u16)
            && self.core.is_read_closed_or_local_shutdown()
        {
            claim_rx_page(
                self.channel(),
                &msg,
                StreamKind::Tcp.rx_cmd(),
                &mut |_page, _len| {},
            );
            self.core.wake_rx_waiters();
            return;
        }

        let have_rx_bytes = !recv_q.is_empty();
        if have_rx_bytes {
            recv_q.push_back(msg);
            drop(recv_q);

            if msg.command == (api_net::NetCmd::EvtTcpStreamStateChanged as u16) {
                if msg.payload.args_32()[1] == api_net::TCP_STATE_CHANGE_CAUSE_RESET {
                    self.core.mark_peer_reset();
                }
                let new_state = TcpState::try_from(msg.payload.args_32()[0]).unwrap();
                if !new_state.can_write() {
                    // Delay READ_CLOSED until queued RX bytes drain.
                    self.core.apply_tcp_state(TcpState::ReadOnly);
                }
            }
            self.core.wake_rx_waiters();
            return;
        }

        // RXQ is empty.
        if msg.command == (api_net::NetCmd::TcpStreamRx as u16) {
            recv_q.push_back(msg);
            drop(recv_q);
            self.core.raise_readiness(Readiness::READABLE);
        } else if msg.command == (api_net::NetCmd::EvtTcpStreamStateChanged as u16) {
            drop(recv_q);
            self.core.apply_tcp_state_msg(&msg);
        } else {
            panic!(
                "{}:{}: Unrecognized msg {} for stream 0x{:x}",
                file!(),
                line!(),
                msg.command,
                msg.handle
            );
        }

        self.core.wake_rx_waiters();
    }

    // Messages may have arrived while accept was in flight; trigger initial
    // readiness / state transitions for the front message.
    fn on_accepted(&self) {
        let mut recv_q = self.core.recv_queue().lock();
        if recv_q.is_empty() || recv_q.have_loose_bytes() {
            return;
        }

        let msg = recv_q.pop_front().unwrap();
        if msg.command == (api_net::NetCmd::TcpStreamRx as u16) {
            let sz_read = msg.payload.args_64()[1] as usize;
            if sz_read > 0 {
                recv_q.push_front(msg);
                drop(recv_q);
                self.core.raise_readiness(Readiness::READABLE);
            }
        } else if msg.command == (api_net::NetCmd::EvtTcpStreamStateChanged as u16) {
            drop(recv_q);
            self.core.apply_tcp_state_msg(&msg);
        } else {
            panic!(
                "{}:{}: Unrecognized msg {} for stream 0x{:x}",
                file!(),
                line!(),
                msg.command,
                msg.handle
            );
        }
    }

    /// Build the Connecting stream + connect request on the given channel
    /// slot; shared by the blocking and nonblocking connect paths.
    fn connect_setup(
        mut channel_reservation: super::channel::ChannelReservation,
        socket_addr: &SocketAddr,
        timeout: Option<Duration>,
        event_listener: Option<Arc<dyn NetEventListener>>,
        options: Option<&TcpSocketOptions>,
    ) -> (Arc<TcpStream>, io_channel::Msg) {
        channel_reservation.reserve_subchannel();

        let mut req = if let Some(timo) = timeout {
            api_net::tcp_stream_connect_timeout_request(
                socket_addr,
                channel_reservation.subchannel_idx(),
                Instant::now() + timo,
            )
        } else {
            api_net::tcp_stream_connect_request(socket_addr, channel_reservation.subchannel_idx())
        };
        TcpSocketOptions::encode(options, &mut req);

        let new_stream = Arc::new_cyclic(|me| TcpStream {
            core: StreamCore::new(
                StreamKind::Tcp,
                channel_reservation,
                SysHandle::NONE.into(),
                true,
                InnerRxStream::new(),
                event_listener,
            ),
            local_addr: Mutex::new(None),
            remote_addr: *socket_addr,
            me: me.clone(),
            error: AtomicU16::new(moto_rt::E_OK),
        });

        (new_stream, req)
    }

    /// [`Self::connect_nonblocking`] on a host-owned channel (design
    /// section 4); the global pool is not consulted.
    pub fn connect_nonblocking_reserved(
        reservation: super::channel::Reservation,
        socket_addr: &SocketAddr,
        timeout: Option<Duration>,
        event_listener: Option<Arc<dyn NetEventListener>>,
    ) -> Result<Arc<TcpStream>, ErrorCode> {
        Self::connect_nonblocking_inner(
            reservation.into_channel_reservation(),
            socket_addr,
            timeout,
            event_listener,
        )
    }

    fn connect_nonblocking_inner(
        channel_reservation: super::channel::ChannelReservation,
        socket_addr: &SocketAddr,
        timeout: Option<Duration>,
        event_listener: Option<Arc<dyn NetEventListener>>,
    ) -> Result<Arc<TcpStream>, ErrorCode> {
        let (new_stream, mut req) = Self::connect_setup(
            channel_reservation,
            socket_addr,
            timeout,
            event_listener,
            None,
        );
        req.id = new_stream.channel().new_req_id();
        new_stream.channel().post_rpc(
            req,
            RpcWaiter::Connect {
                stream: new_stream.me.clone(),
                tx: None,
                cleanup: new_stream.core.reservation().driver_credit(),
            },
        )?;
        Ok(new_stream)
    }

    /// Connect on a host-owned channel: the reservation names the channel
    /// the stream lives on (design section 4), and the global pool is not
    /// consulted.
    pub async fn connect_reserved(
        reservation: super::channel::Reservation,
        socket_addr: &SocketAddr,
        timeout: Option<Duration>,
        event_listener: Option<Arc<dyn NetEventListener>>,
        options: Option<&TcpSocketOptions>,
    ) -> Result<Arc<TcpStream>, ErrorCode> {
        Self::connect_inner(
            reservation.into_channel_reservation(),
            socket_addr,
            timeout,
            event_listener,
            options,
        )
        .await
    }

    async fn connect_inner(
        channel_reservation: super::channel::ChannelReservation,
        socket_addr: &SocketAddr,
        timeout: Option<Duration>,
        event_listener: Option<Arc<dyn NetEventListener>>,
        options: Option<&TcpSocketOptions>,
    ) -> Result<Arc<TcpStream>, ErrorCode> {
        let (new_stream, req) = Self::connect_setup(
            channel_reservation,
            socket_addr,
            timeout,
            event_listener,
            options,
        );

        let resp = new_stream
            .channel()
            .rpc_connect(
                req,
                new_stream.me.clone(),
                new_stream.core.reservation().driver_credit(),
            )
            .await;
        if resp.status().is_err() {
            return Err(resp.status);
        }

        Ok(new_stream)
    }

    // Called inline from rx dispatch: the stream-map registration must
    // exist before the next message for the stream is dispatched.
    pub(super) fn on_connect_response(&self, resp: io_channel::Msg) -> Result<(), ErrorCode> {
        if resp.status().is_err() {
            log::debug!("TcpStream::connect {:?} failed", self.remote_addr);
            self.error.store(resp.status, Ordering::Release);
            self.core.finish_tcp_connect_err();
            return Err(resp.status);
        }

        assert_ne!(0, resp.handle);
        *self.local_addr.lock() = Some(api_net::get_socket_addr(&resp.payload));
        self.core.finish_tcp_connect_ok(resp.handle);
        self.channel().tcp_stream_created(self);

        self.core.raise_readiness(Readiness::WRITABLE);
        self.ack_rx();

        log::debug!(
            "new outgoing TcpStream {:?} -> {:?} 0x{:x}, mask: 0x{:x}",
            self.local_addr.lock().unwrap(),
            self.remote_addr,
            self.handle(),
            self.core.subchannel_mask()
        );

        Ok(())
    }

    pub(super) fn on_channel_failed(&self) {
        debug_assert!(!self.can_write_now());
        let _ = self.error.compare_exchange(
            moto_rt::E_OK,
            moto_rt::E_NOT_CONNECTED,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        self.core.on_channel_failed();
    }

    // ---------------------- async-first data-path API ---------------------- //

    /// Nonblocking read or peek: `Ok(n)` when bytes are copied, `Ok(0)` at
    /// EOF, `E_NOT_READY` when the socket would block.
    pub fn try_read(&self, bufs: &mut [&mut [u8]], peek: bool) -> Result<usize, ErrorCode> {
        self.core.poll_rx(bufs, peek)
    }

    /// The read/peek future the veneer parks on and a native reactor awaits.
    /// Cancel-safe: dropping it unregisters its waker immediately.
    pub fn read_future<'a, 'b, 'c>(
        &'a self,
        bufs: &'b mut [&'c mut [u8]],
        peek: bool,
    ) -> TcpReadFuture<'a, 'b, 'c> {
        self.core.read_future(bufs, peek)
    }

    /// Resolves once a read would not block (data buffered or read half
    /// closed). A native reactor awaits this, then calls `try_read`.
    pub fn readable(&self) -> Readable<'_> {
        self.core.readable()
    }

    /// Nonblocking write: writes what fits now (`Ok(n)`, at least one byte),
    /// `E_NOT_READY` when fully backpressured, `dead_write_error` on a
    /// closed write half.
    pub fn try_write(&self, bufs: &[&[u8]]) -> Result<usize, ErrorCode> {
        let total = bufs.iter().map(|b| b.len()).sum();
        let mut written = 0;
        let result = self.core.stage_write(bufs, total, &mut written);
        // A partial write is also a backpressure edge. Tokio can clear
        // WRITABLE on a short write without ever seeing WouldBlock.
        if result == Err(moto_rt::E_NOT_READY) || (written > 0 && written < total) {
            self.maybe_can_write();
        }
        if written > 0 { Ok(written) } else { result }
    }

    /// The write future the veneer parks on and a native reactor awaits. Its
    /// `written` field carries committed bytes, so a cancelled instance can
    /// surrender partial progress (design rule 7).
    pub fn write_future<'a, 'b, 'c>(&'a self, bufs: &'b [&'c [u8]]) -> TcpWriteFuture<'a, 'b, 'c> {
        self.core.write_future(bufs)
    }

    /// Resolves once a write would not block (send-queue room or write half
    /// closed). A native reactor awaits this, then calls `try_write`.
    pub fn writable(&self) -> Writable<'_> {
        self.core.writable()
    }

    pub fn maybe_can_write(&self) {
        if self.have_write_buffer_space() {
            self.core.raise_readiness(Readiness::WRITABLE);
            return;
        }
        self.channel().add_write_waiter(self);
        // Re-check after registering to close the race with a channel pass
        // draining write_waiters between the check and registration.
        if self.have_write_buffer_space() {
            self.core.raise_readiness(Readiness::WRITABLE);
            return;
        }
        if !self.channel().may_alloc_page(self.core.subchannel_mask()) {
            // A failed alloc arms the subchannel's page-wait bits that sys-io watches.
            match self.channel().alloc_page(self.core.subchannel_mask()) {
                Ok(page) => {
                    let ready = !self.channel().send_queue_is_full();
                    drop(page);
                    if ready || self.have_write_buffer_space() {
                        self.core.raise_readiness(Readiness::WRITABLE);
                    }
                }
                Err(_) => {
                    if self.have_write_buffer_space() {
                        self.core.raise_readiness(Readiness::WRITABLE);
                    }
                }
            }
        }
    }

    pub fn have_write_buffer_space(&self) -> bool {
        self.core.have_write_buffer_space()
    }

    /// Whether the write half is open, ignoring backpressure.
    pub fn can_write_now(&self) -> bool {
        self.core.can_write_now()
    }

    /// Whether the peer reset this connection -- the recorded cause behind
    /// a dead stream, for native callers that want ECONNRESET fidelity.
    pub fn peer_reset(&self) -> bool {
        self.core.peer_reset()
    }

    /// The error a write on a dead write half reports: the recorded reset
    /// cause wins over the generic not-connected.
    pub fn dead_write_error(&self) -> ErrorCode {
        self.core.dead_write_error()
    }

    pub fn peer_addr(&self) -> Result<SocketAddr, ErrorCode> {
        core::sync::atomic::fence(Ordering::Acquire);
        match self.tcp_state() {
            api_net::TcpState::Closed => Err(moto_rt::E_NOT_CONNECTED),
            api_net::TcpState::Listening => Err(moto_rt::E_INVALID_ARGUMENT),
            api_net::TcpState::PendingAccept => Err(moto_rt::E_INVALID_ARGUMENT),
            api_net::TcpState::Connecting => Err(moto_rt::E_NOT_CONNECTED),
            api_net::TcpState::ReadWrite => Ok(self.remote_addr),
            api_net::TcpState::ReadOnly => Ok(self.remote_addr),
            api_net::TcpState::WriteOnly => Ok(self.remote_addr),
            api_net::TcpState::_Max => unreachable!(),
        }
    }

    pub fn socket_addr(&self) -> Option<SocketAddr> {
        *self.local_addr.lock()
    }

    /// Shut down one or both halves without blocking the polling thread.
    ///
    /// Cancellation before the request enters the channel leaves the stream
    /// unchanged. Once queued, the local shutdown remains committed even if
    /// the future is dropped, matching the request sys-io now owns.
    pub async fn shutdown_async(&self, shutdown: Shutdown) -> Result<(), ErrorCode> {
        let (option, target) = match shutdown {
            Shutdown::Read => (api_net::TCP_OPTION_SHUT_RD, TcpState::WriteOnly),
            Shutdown::Write => (api_net::TCP_OPTION_SHUT_WR, TcpState::ReadOnly),
            Shutdown::Both => (
                api_net::TCP_OPTION_SHUT_RD | api_net::TCP_OPTION_SHUT_WR,
                TcpState::Closed,
            ),
        };
        let mut req = io_channel::Msg::new();
        req.command = api_net::NetCmd::TcpStreamSetOption as u16;
        req.handle = self.option_handle()?;
        req.payload.args_64_mut()[0] = option;

        let channel = self.channel();
        let resp = channel
            .rpc_with(
                req,
                |msg| {
                    // No writer may publish a marker between SHUT_WR and tx_closed.
                    let _admission = self.core.write_admission().lock();
                    channel.stage_msg(msg)?;
                    if !target.can_write() {
                        self.core.mark_local_tx_shutdown();
                    }
                    Ok(())
                },
                || {
                    if !target.can_read() {
                        self.core.shutdown_rx_local(false);
                    }
                    self.core.apply_tcp_state(target);
                },
            )
            .await;
        resp.status().map_err(ErrorCode::from)
    }

    /// Set the stream's linger behavior without blocking the polling thread.
    pub async fn set_linger_async(&self, duration: Option<Duration>) -> Result<(), ErrorCode> {
        let mut req = io_channel::Msg::new();
        req.command = api_net::NetCmd::TcpStreamSetOption as u16;
        req.handle = self.option_handle()?;
        req.payload.args_64_mut()[0] = api_net::TCP_OPTION_LINGER;
        if let Some(duration) = duration {
            req.payload.args_32_mut()[2] = 1;
            req.payload.args_32_mut()[3] = u32::try_from(duration.as_secs()).unwrap_or(u32::MAX);
        }
        let resp = self.channel().rpc(req).await;
        if resp.status().is_ok() {
            Ok(())
        } else {
            Err(resp.status)
        }
    }

    /// Read the stream's linger behavior without blocking the polling thread.
    pub async fn linger_async(&self) -> Result<Option<Duration>, ErrorCode> {
        let mut req = io_channel::Msg::new();
        req.command = api_net::NetCmd::TcpStreamGetOption as u16;
        req.handle = self.option_handle()?;
        req.payload.args_64_mut()[0] = api_net::TCP_OPTION_LINGER;
        let resp = self.channel().rpc(req).await;
        if !resp.status().is_ok() {
            return Err(resp.status);
        }
        if resp.payload.args_32()[2] == 0 {
            Ok(None)
        } else {
            Ok(Some(Duration::from_secs(resp.payload.args_32()[3] as u64)))
        }
    }

    /// Set `TCP_NODELAY` without blocking the polling thread.
    pub async fn set_nodelay_async(&self, nodelay: bool) -> Result<(), ErrorCode> {
        let mut req = io_channel::Msg::new();
        req.command = api_net::NetCmd::TcpStreamSetOption as u16;
        req.handle = self.option_handle()?;
        req.payload.args_64_mut()[0] = api_net::TCP_OPTION_NODELAY;
        req.payload.args_64_mut()[1] = nodelay as u64;
        let resp = self.channel().rpc(req).await;
        if resp.status().is_ok() {
            Ok(())
        } else {
            Err(resp.status)
        }
    }

    /// Read `TCP_NODELAY` without blocking the polling thread.
    pub async fn nodelay_async(&self) -> Result<bool, ErrorCode> {
        let mut req = io_channel::Msg::new();
        req.command = api_net::NetCmd::TcpStreamGetOption as u16;
        req.handle = self.option_handle()?;
        req.payload.args_64_mut()[0] = api_net::TCP_OPTION_NODELAY;
        let resp = self.channel().rpc(req).await;
        if resp.status().is_ok() {
            Ok(resp.payload.args_64()[0] != 0)
        } else {
            Err(resp.status)
        }
    }

    /// Set the stream TTL without blocking the polling thread.
    pub async fn set_ttl_async(&self, ttl: u32) -> Result<(), ErrorCode> {
        let mut req = io_channel::Msg::new();
        req.command = api_net::NetCmd::TcpStreamSetOption as u16;
        req.handle = self.option_handle()?;
        req.payload.args_64_mut()[0] = api_net::TCP_OPTION_TTL;
        req.payload.args_32_mut()[2] = ttl;
        let resp = self.channel().rpc(req).await;
        if resp.status().is_ok() {
            Ok(())
        } else {
            Err(resp.status)
        }
    }

    /// Read the stream TTL without blocking the polling thread.
    pub async fn ttl_async(&self) -> Result<u32, ErrorCode> {
        let mut req = io_channel::Msg::new();
        req.command = api_net::NetCmd::TcpStreamGetOption as u16;
        req.handle = self.option_handle()?;
        req.payload.args_64_mut()[0] = api_net::TCP_OPTION_TTL;
        let resp = self.channel().rpc(req).await;
        if resp.status().is_ok() {
            Ok(resp.payload.args_32()[0])
        } else {
            Err(resp.status)
        }
    }

    /// Request a buffer size for the stream; growth applies at the
    /// netstack's drain points, and the returned value is the effective
    /// size (rounded, clamped, and for the receive side bounded by the
    /// connection's announced window scale).
    pub async fn set_buffer_size_async(&self, rcv: bool, bytes: u64) -> Result<u64, ErrorCode> {
        buffer_size_rpc(
            self.channel(),
            api_net::NetCmd::TcpStreamSetOption,
            self.option_handle()?,
            rcv,
            Some(bytes),
        )
        .await
    }

    /// Read the stream's effective buffer size.
    pub async fn buffer_size_async(&self, rcv: bool) -> Result<u64, ErrorCode> {
        buffer_size_rpc(
            self.channel(),
            api_net::NetCmd::TcpStreamGetOption,
            self.option_handle()?,
            rcv,
            None,
        )
        .await
    }

    /// Take and clear the error an async operation left behind; this is what
    /// `SO_ERROR` reports, and reading it is what clears it.
    pub fn take_error(&self) -> ErrorCode {
        let err = self.error.swap(moto_rt::E_OK, Ordering::Relaxed);
        err as ErrorCode
    }
}
