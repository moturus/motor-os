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
use super::wait::{WaitSet, WaiterId};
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
        channel.unregister_pending_accept(reservation.slot_idx(), self.handle);

        let _ = clear_rx_queue(&recv_queue, &channel, StreamKind::Tcp);
        if self.resp.status().is_ok() && !channel.is_failed() {
            channel.enqueue_teardown(
                reservation,
                super::channel::tcp_stream_abort_msg(self.handle),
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

/// The teardown RPC shares only the completion state. It neither retains the
/// listener nor depends on its original Arc surviving until the reply.
pub(super) struct ListenerClose {
    state: AtomicU8,
    waiters: WaitSet,
}

impl ListenerClose {
    const OPEN: u8 = 0;
    const CLOSING: u8 = 1;
    const CLOSED: u8 = 2;

    pub(super) fn finish(&self, reservation: ChannelReservation) {
        drop(reservation);
        self.state.store(Self::CLOSED, Ordering::Release);
        self.waiters.wake_all();
    }
}

pub struct TcpListener {
    socket_addr: SocketAddr,
    channel: Arc<NetChannel>,
    // Taken by close()/close_async(); `channel` above keeps the channel alive
    // for any concurrent waiters or RPCs until all `Arc<TcpListener>` drop.
    channel_reservation: Mutex<Option<ChannelReservation>>,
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

    error: AtomicU16,
    teardown: Arc<ListenerClose>,

    me: Weak<TcpListener>,
}

impl Drop for TcpListener {
    fn drop(&mut self) {
        // No caller can wait for acknowledgement after the final Arc drops.
        self.start_close(false);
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

        // Register the pending RX queue on the donated reservation's channel
        // slot before publishing the accept so early RX messages never orphan.
        let recv_queue = InnerRxStream::new();
        reservation.channel().register_pending_accept(
            reservation.slot_idx(),
            resp.handle,
            recv_queue.clone(),
        );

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
                if self.error.load(Ordering::Acquire) != moto_rt::E_OK {
                    drop(dispatch);
                    drop(result);
                    return false;
                }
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

    fn close_local_state(&self, remote_closed: bool) -> Option<ChannelReservation> {
        {
            // Serialize with `post_accept_reservation` so no accept RPC can be
            // inserted or queued after closing starts.
            let _requests = self.accept_requests.lock();
            if self.is_closed() {
                return None;
            }
            self.teardown
                .state
                .store(ListenerClose::CLOSING, Ordering::Release);
        }
        let (ready, waiters) = {
            let mut dispatch = self.accept_dispatch.lock();
            self.error
                .store(moto_rt::E_NOT_CONNECTED, Ordering::Release);
            (
                core::mem::take(&mut dispatch.ready),
                core::mem::take(&mut dispatch.waiters),
            )
        };
        drop(ready);
        for waiter in waiters {
            let _ = waiter.send(Err(moto_rt::E_NOT_CONNECTED));
        }
        if remote_closed {
            self.raise_readiness(
                Readiness::READABLE
                    | Readiness::WRITABLE
                    | Readiness::READ_CLOSED
                    | Readiness::WRITE_CLOSED
                    | Readiness::ERROR,
            );
        }
        let reservation = self.channel_reservation.lock().take().unwrap();
        self.channel
            .unregister_socket(reservation.slot_idx(), self.handle);
        Some(reservation)
    }

    fn start_close(&self, acknowledge: bool) {
        let Some(reservation) = self.close_local_state(false) else {
            return;
        };
        let mut msg = io_channel::Msg::new();
        msg.command = api_net::NetCmd::TcpListenerDrop as u16;
        msg.handle = self.handle;
        if acknowledge {
            self.channel
                .start_teardown_rpc(reservation, msg, self.teardown.clone());
        } else {
            self.channel.enqueue_teardown(reservation, msg);
        }
    }

    /// Close immediately, waking parked accepts and dropping unclaimed connections.
    /// A later [`Self::close_async`] can still wait for port release.
    pub fn close(&self) {
        self.start_close(true);
    }

    /// Close the listener and wait for `sys-io` to release its bound port and
    /// cancel pending accepts. All callers wait for the same reply or channel
    /// failure, even if the caller that started the close was cancelled.
    pub async fn close_async(&self) {
        use core::task::Poll;

        struct Waiter<'a>(&'a WaitSet, Option<WaiterId>);
        impl Drop for Waiter<'_> {
            fn drop(&mut self) {
                self.0.unregister(&mut self.1);
            }
        }

        self.close();
        if self.teardown.state.load(Ordering::Acquire) == ListenerClose::CLOSED {
            return;
        }
        let mut waiter = Waiter(&self.teardown.waiters, None);
        core::future::poll_fn(|cx| {
            waiter.0.register(&mut waiter.1, cx.waker());
            if self.teardown.state.load(Ordering::Acquire) == ListenerClose::CLOSED {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await
    }

    pub fn is_closed(&self) -> bool {
        self.teardown.state.load(Ordering::Acquire) != ListenerClose::OPEN
    }

    pub(super) fn on_channel_failed(&self) {
        if let Some(reservation) = self.close_local_state(true) {
            self.teardown.finish(reservation);
        }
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
        &self.channel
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

        let slot_idx = channel_reservation.slot_idx();
        let tcp_listener = Arc::new_cyclic(|me| TcpListener {
            socket_addr,
            channel: channel_reservation.channel().clone(),
            channel_reservation: Mutex::new(Some(channel_reservation)),
            handle: resp.handle,
            event_listener,
            accept_requests: Mutex::new(BTreeMap::new()),
            accept_dispatch: Mutex::new(AcceptDispatch::default()),
            error: AtomicU16::new(moto_rt::E_OK),
            teardown: Arc::new(ListenerClose {
                state: AtomicU8::new(ListenerClose::OPEN),
                waiters: WaitSet::new(),
            }),
            me: me.clone(),
        });
        tcp_listener
            .channel()
            .register_tcp_listener(slot_idx, &tcp_listener);

        log::debug!("new TcpListener {:?}", tcp_listener.socket_addr);

        Ok(tcp_listener)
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

        let local_addr = api_net::get_accepted_local_addr(&resp).unwrap_or(self.socket_addr);
        let remote_addr = api_net::get_socket_addr(&resp.payload);
        let (channel_reservation, recv_queue) = cleanup.commit();
        let slot_idx = channel_reservation.slot_idx();
        let new_stream = Arc::new_cyclic(|me| TcpStream {
            core: StreamCore::new(
                StreamKind::Tcp,
                channel_reservation,
                resp.handle,
                false,
                recv_queue,
                event_listener,
            ),
            local_addr: Mutex::new(Some(local_addr)),
            remote_addr,
            me: me.clone(),
        });

        new_stream
            .channel()
            .register_tcp_stream(slot_idx, &new_stream);
        if new_stream.channel().is_failed() {
            new_stream.on_channel_failed();
        }

        new_stream.on_accepted();
        new_stream.channel().request_rx_ack(slot_idx);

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
    fn post_accept_reservation(&self, channel_reservation: ChannelReservation) {
        let channel = channel_reservation.channel().clone();
        let subchannel_mask = channel_reservation.subchannel_mask();

        let mut req = api_net::accept_tcp_listener_request(self.handle, subchannel_mask);
        req.id = channel.new_req_id();

        let failed_reservation = {
            let mut requests = self.accept_requests.lock();
            if self.is_closed() {
                drop(requests);
                drop(channel_reservation);
                return;
            }
            assert!(requests.insert(req.id, channel_reservation).is_none());
            if channel.enqueue_accept_rpc(req, self.me.clone()) {
                None
            } else {
                requests.remove(&req.id)
            }
        };

        if let Some(reservation) = failed_reservation {
            drop(reservation);
            if self.error.load(Ordering::Acquire) == moto_rt::E_OK
                && self.dispatch_accept(Err(moto_rt::E_NOT_CONNECTED), false)
            {
                self.raise_readiness(Readiness::READABLE | Readiness::ERROR);
            }
        }
    }

    /// Set the listener TTL without blocking the polling thread.
    pub async fn set_ttl_async(&self, ttl: u32) -> Result<(), ErrorCode> {
        if self.is_closed() {
            return Err(moto_rt::E_NOT_CONNECTED);
        }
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
        if self.is_closed() {
            return Err(moto_rt::E_NOT_CONNECTED);
        }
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
        if self.is_closed() {
            return Err(moto_rt::E_NOT_CONNECTED);
        }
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
        if self.is_closed() {
            return Err(moto_rt::E_NOT_CONNECTED);
        }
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
        if self.is_closed() {
            return Err(moto_rt::E_NOT_CONNECTED);
        }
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
        if self.is_closed() {
            return Err(moto_rt::E_NOT_CONNECTED);
        }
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
}

impl TcpStream {
    /// Close the stream immediately, waking parked readers/writers and
    /// starting peer teardown without waiting for all `Arc` clones to drop.
    /// Idempotent so both closing descriptors and [`Drop`] can invoke it.
    pub fn close(&self) {
        self.core.close();
    }

    pub fn handle(&self) -> u64 {
        let handle = self.core.handle_value();
        assert_ne!(0, handle);
        handle
    }

    fn option_handle(&self) -> Result<u64, ErrorCode> {
        if self.core.is_local_closed() || self.tcp_state() == api_net::TcpState::Connecting {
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

        // Ignore id-zero TX / RX-ack error echoes so they never enter recv_queue.
        if matches!(
            api_net::NetCmd::try_from(msg.command),
            Ok(api_net::NetCmd::TcpStreamTx | api_net::NetCmd::TcpStreamRxAck)
        ) {
            debug_assert_ne!(msg.status, moto_rt::E_OK);
            log::debug!("TX/RX-ack reply for stream 0x{:x}", msg.handle);
            self.core.wake_rx_waiters();
            return;
        }

        if msg.command == (api_net::NetCmd::EvtTcpStreamStateChanged as u16) {
            let new_state = TcpState::try_from(msg.payload.args_32()[0]).unwrap();
            let peer_reset = msg.payload.args_32()[1] == api_net::TCP_STATE_CHANGE_CAUSE_RESET;
            let immediate = if !new_state.can_read() {
                let mut recv_q = self.core.recv_queue().lock();
                if !self.core.is_read_closed_or_local_shutdown() && !recv_q.is_empty() {
                    // Delay READ_CLOSED until queued RX bytes drain, while
                    // recording write closure and reset error immediately.
                    recv_q.push_back(msg);
                    if !new_state.can_write() {
                        TcpState::ReadOnly
                    } else {
                        TcpState::ReadWrite
                    }
                } else {
                    new_state
                }
            } else {
                new_state
            };
            self.core.apply_tcp_state(immediate, peer_reset);
            self.core.wake_rx_waiters();
            return;
        }

        if msg.command != (api_net::NetCmd::TcpStreamRx as u16) {
            panic!(
                "{}:{}: Unrecognized msg {} for stream 0x{:x}",
                file!(),
                line!(),
                msg.command,
                msg.handle
            );
        }

        let mut recv_q = self.core.recv_queue().lock();

        // After local SHUT_RD (or read close), drop in-flight RX pages so we
        // do not spuriously queue bytes or raise READABLE after READ_CLOSED.
        if self.core.is_read_closed_or_local_shutdown() {
            drop(recv_q);
            claim_rx_page(
                self.channel(),
                &msg,
                StreamKind::Tcp.rx_cmd(),
                &mut |_page, _len| {},
            );
            self.core.wake_rx_waiters();
            return;
        }

        let was_empty = recv_q.is_empty();
        recv_q.push_back(msg);
        drop(recv_q);
        if was_empty {
            self.core.raise_readiness(Readiness::READABLE);
        }
        self.core.wake_rx_waiters();
    }

    // Messages may have arrived while accept was in flight; trigger initial
    // readiness / state transitions for everything queued.
    fn on_accepted(&self) {
        let mut close_read = false;
        let mut close_write = false;
        let mut saw_reset = false;
        let mut has_rx = false;
        {
            let mut recv_q = self.core.recv_queue().lock();
            debug_assert!(!recv_q.have_loose_bytes());
            if recv_q.is_empty() {
                return;
            }
            recv_q.retain(|msg| {
                if matches!(
                    api_net::NetCmd::try_from(msg.command),
                    Ok(api_net::NetCmd::TcpStreamTx | api_net::NetCmd::TcpStreamRxAck)
                ) {
                    debug_assert_ne!(msg.status, moto_rt::E_OK);
                    return false;
                }
                if msg.command == (api_net::NetCmd::TcpStreamRx as u16) {
                    if msg.payload.args_64()[1] > 0 {
                        has_rx = true;
                        return true;
                    }
                    return false;
                }
                if msg.command == (api_net::NetCmd::EvtTcpStreamStateChanged as u16) {
                    let new_state = TcpState::try_from(msg.payload.args_32()[0]).unwrap();
                    if msg.payload.args_32()[1] == api_net::TCP_STATE_CHANGE_CAUSE_RESET {
                        saw_reset = true;
                    }
                    if !new_state.can_write() {
                        close_write = true;
                    }
                    if !new_state.can_read() {
                        if has_rx {
                            return true;
                        }
                        close_read = true;
                    }
                    return false;
                }
                panic!(
                    "{}:{}: Unrecognized msg {} for stream 0x{:x}",
                    file!(),
                    line!(),
                    msg.command,
                    msg.handle
                );
            });
        }

        let immediate = match (!close_read, !close_write) {
            (true, true) => TcpState::ReadWrite,
            (true, false) => TcpState::ReadOnly,
            (false, true) => TcpState::WriteOnly,
            (false, false) => TcpState::Closed,
        };
        if immediate != TcpState::ReadWrite || saw_reset {
            self.core.apply_tcp_state(immediate, saw_reset);
        }
        if has_rx {
            self.core.raise_readiness(Readiness::READABLE);
        }
    }

    /// Build the Connecting stream + connect request on the given channel
    /// slot; shared by the blocking and nonblocking connect paths.
    fn connect_setup(
        channel_reservation: super::channel::ChannelReservation,
        socket_addr: &SocketAddr,
        timeout: Option<Duration>,
        event_listener: Option<Arc<dyn NetEventListener>>,
        options: Option<&TcpSocketOptions>,
    ) -> (Arc<TcpStream>, io_channel::Msg) {
        let mut req = match timeout.and_then(|timo| Instant::now().checked_add_duration(&timo)) {
            Some(deadline) => api_net::tcp_stream_connect_timeout_request(
                socket_addr,
                channel_reservation.slot_idx(),
                deadline,
            ),
            None => {
                api_net::tcp_stream_connect_request(socket_addr, channel_reservation.slot_idx())
            }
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
            .rpc_connect(req, new_stream.me.clone())
            .await;
        if resp.status().is_err() {
            return Err(resp.status);
        }

        Ok(new_stream)
    }

    // Called inline from rx dispatch: the stream-map registration must
    // exist before the next message for the stream is dispatched. Returns an
    // orphan close when the stream was closed before the connect reply arrived.
    pub(super) fn on_connect_response(&self, resp: io_channel::Msg) -> Option<io_channel::Msg> {
        let guard = self.core.reservation().lock();
        let Some(reservation) = guard.as_ref() else {
            return resp
                .status()
                .is_ok()
                .then(|| super::channel::tcp_stream_close_msg(resp.handle, 0));
        };

        if resp.status().is_err() {
            log::debug!("TcpStream::connect {:?} failed", self.remote_addr);
            self.core.record_tcp_connect_err(resp.status);
            drop(guard);
            self.core.notify_tcp_connect_err();
            return None;
        }

        assert_ne!(0, resp.handle);
        let slot_idx = reservation.slot_idx();
        *self.local_addr.lock() = Some(api_net::get_socket_addr(&resp.payload));
        self.core.finish_tcp_connect_ok(resp.handle);
        self.channel().register_tcp_stream(slot_idx, self);
        self.channel().request_rx_ack(slot_idx);
        drop(guard);

        if self.channel().is_failed() {
            self.on_channel_failed();
            return None;
        }

        self.core.raise_readiness(Readiness::WRITABLE);

        log::debug!(
            "new outgoing TcpStream {:?} -> {:?} 0x{:x}, mask: 0x{:x}",
            self.local_addr.lock().unwrap(),
            self.remote_addr,
            self.handle(),
            self.core.subchannel_mask()
        );

        None
    }

    pub(super) fn on_channel_failed(&self) {
        debug_assert!(!self.can_write_now());
        self.core.on_channel_failed();
    }

    // ---------------------- async-first data-path API ---------------------- //

    /// Nonblocking read or peek: `Ok(n)` when bytes are copied, `Ok(0)` at
    /// EOF or for empty destination buffers, `E_NOT_READY` when the socket
    /// would block.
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
        let result = self.core.stage_write(bufs, total);
        // A partial write is also a backpressure edge. Tokio can clear
        // WRITABLE on a short write without ever seeing WouldBlock.
        if result == Err(moto_rt::E_NOT_READY) || matches!(result, Ok(n) if n < total) {
            self.maybe_can_write();
        }
        result
    }

    /// The write future the veneer parks on and a native reactor awaits.
    /// Cancel-safe: `Poll::Pending` implies zero committed bytes.
    pub fn write_future<'a, 'b, 'c>(&'a self, bufs: &'b [&'c [u8]]) -> TcpWriteFuture<'a, 'b, 'c> {
        self.core.write_future(bufs)
    }

    /// Resolves once a write would not block (send-queue room or write half
    /// closed). A native reactor awaits this, then calls `try_write`.
    pub fn writable(&self) -> Writable<'_> {
        self.core.writable()
    }

    pub fn maybe_can_write(&self) {
        if self.core.probe_write_buffer_space(true) {
            self.core.raise_readiness(Readiness::WRITABLE);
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
                    // No writer may stage bytes after SHUT_WR commits.
                    let guard = self.core.reservation().lock();
                    let Some(reservation) = guard.as_ref() else {
                        return Err(moto_rt::E_NOT_CONNECTED);
                    };
                    if !target.can_write() {
                        reservation.stage_shut_wr(msg)?;
                        self.core.mark_local_tx_shutdown();
                    } else {
                        channel.stage_msg(msg)?;
                    }
                    Ok(())
                },
                || {
                    if !target.can_read() {
                        self.core.shutdown_rx_local(false);
                    }
                    self.core.apply_tcp_state(target, false);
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
            req.payload.args_32_mut()[3] = if duration.is_zero() {
                0
            } else {
                u32::try_from(duration.as_millis())
                    .unwrap_or(u32::MAX)
                    .max(1)
            };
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
            Ok(Some(Duration::from_millis(u64::from(
                resp.payload.args_32()[3],
            ))))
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

    /// Peek any pending `SO_ERROR` without consuming it (`E_OK` when none).
    pub fn pending_error(&self) -> ErrorCode {
        self.core.pending_error()
    }

    /// Take and clear the pending socket error (`SO_ERROR`); reading it is
    /// what clears it.
    pub fn take_error(&self) -> ErrorCode {
        self.core.take_error()
    }
}
