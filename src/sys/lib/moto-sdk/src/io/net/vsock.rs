//! Native virtio-vsock streams driven by the existing networking channel.

use alloc::sync::{Arc, Weak};

use crate::ipc::io_channel;
use crate::sys_io::{api_net, api_vsock};
use moto_rt::mutex::Mutex;
use moto_sys::ErrorCode;

use super::channel::{ChannelReservation, NetChannel, Reservation};
use super::stream::{InnerRxStream, StreamCore, StreamKind, claim_rx_page};

pub use super::Shutdown;
pub use crate::sys_io::api_vsock::VsockAddr;

pub type VsockReadFuture<'a, 'b, 'c> = super::stream::StreamReadFuture<'a, 'b, 'c>;
pub type VsockWriteFuture<'a, 'b, 'c> = super::stream::StreamWriteFuture<'a, 'b, 'c>;
pub type Readable<'a> = super::stream::StreamReadable<'a>;
pub type Writable<'a> = super::stream::StreamWritable<'a>;

/// Query whether sys-io discovered a vsock device.
///
/// The caller must drive the client's [`super::NetDriver`]. This reserves no
/// socket and does not initialize the device, queues, or guest CID.
/// Returns [`moto_rt::Error::NotAllowed`] when the caller lacks CAP_VSOCK and
/// [`moto_rt::Error::NotFound`] when no device was discovered. Native errors
/// from capability lookup and channel operation are preserved.
pub async fn availability(client: &super::NetClient) -> Result<(), moto_rt::Error> {
    let response = client
        .rpc(crate::sys_io::api_vsock::availability_request())
        .await;
    crate::sys_io::api_vsock::availability_response(&response)
}

/// Return the device's current local CID, lazily activating it if needed.
///
/// The caller must drive the client's [`super::NetDriver`]. This takes no
/// socket reservation. Capability, absence, and cached initialization errors
/// are returned directly from sys-io.
pub async fn local_cid(client: &super::NetClient) -> Result<u32, moto_rt::Error> {
    let response = client
        .rpc(crate::sys_io::api_vsock::local_cid_request())
        .await;
    // Failed channels synthesize only a native status, not a success shape.
    response.status()?;
    crate::sys_io::api_vsock::decode_local_cid_response(&response)
}

/// A bound native listener on the caller's explicitly driven
/// [`super::NetDriver`].
///
/// The bound port is stable. [`Self::socket_addr_async`] queries sys-io so a
/// permanent device failure is reported instead of returning stale metadata.
pub struct VsockListener {
    channel_reservation: Option<ChannelReservation>,
    port: u32,
    handle: u64,
}

impl VsockListener {
    /// Bind through one explicitly reserved slot. Port zero requests an
    /// ephemeral port; `u32::MAX` is invalid.
    pub async fn bind_reserved(
        reservation: Reservation,
        port: u32,
    ) -> Result<Arc<Self>, ErrorCode> {
        let request = api_vsock::listener_bind_request(port).map_err(ErrorCode::from)?;
        let channel_reservation = reservation.into_channel_reservation();
        let channel = channel_reservation.channel().clone();
        let pending = channel
            .rpc_bind(
                request,
                channel_reservation,
                api_net::NetCmd::VsockListenerDrop as u16,
            )
            .await;

        // Failed-channel responses carry no canonical command or payload.
        pending.response().status()?;
        let decoded = api_vsock::decode_listener_bind_response(pending.response())
            .map_err(ErrorCode::from)?;
        let (channel_reservation, response) = pending.into_result()?;
        debug_assert_eq!(decoded.handle, response.handle);

        Ok(Arc::new(Self {
            channel_reservation: Some(channel_reservation),
            port: decoded.local.port,
            handle: decoded.handle,
        }))
    }

    /// Return the bound port paired with the device's current local CID.
    pub async fn socket_addr_async(&self) -> Result<VsockAddr, ErrorCode> {
        let response = self.channel().rpc(api_vsock::local_cid_request()).await;
        response.status()?;
        let cid = api_vsock::decode_local_cid_response(&response).map_err(ErrorCode::from)?;
        Ok(VsockAddr {
            cid,
            port: self.port,
        })
    }

    /// Accept through a slot reserved on any channel owned by this process.
    ///
    /// The future borrows this listener. Canceling a sent accept releases the
    /// reservation. The server waiter lasts until a peer arrives, the listener
    /// closes, or the accept channel disconnects. A successful late reply is closed.
    pub async fn accept_reserved(
        &self,
        reservation: Reservation,
    ) -> Result<Arc<VsockStream>, ErrorCode> {
        let reservation = reservation.into_channel_reservation();
        let request = api_vsock::listener_accept_request(self.handle, reservation.slot_idx())
            .map_err(ErrorCode::from)?;
        let stream = VsockStream::new_pending(reservation, None);
        let response = stream
            .channel()
            .rpc_vsock_open(request, stream.me.clone())
            .await;
        response.status()?;
        Ok(stream)
    }

    fn channel(&self) -> &NetChannel {
        self.channel_reservation.as_ref().unwrap().channel()
    }
}

impl Drop for VsockListener {
    fn drop(&mut self) {
        let reservation = self.channel_reservation.take().unwrap();
        let channel = reservation.channel().clone();
        if channel.is_failed() {
            drop(reservation);
        } else {
            channel.enqueue_teardown(reservation, api_vsock::listener_drop_request(self.handle));
        }
    }
}

/// A native stream on the caller's explicitly driven [`super::NetDriver`].
/// Share the returned `Arc` for concurrent reads and writes. Writes report
/// local byte acceptance, not peer receipt; an accepted prefix is returned
/// immediately, so canceling a pending write has accepted no bytes.
///
/// Drop queues accepted TX and close without blocking. Keep driving the
/// channel until its driver exits so queued teardown can reach sys-io.
pub struct VsockStream {
    core: StreamCore,
    local_addr: Mutex<Option<VsockAddr>>,
    peer_addr: Mutex<Option<VsockAddr>>,
    me: Weak<Self>,
}

impl VsockStream {
    /// Connect through an explicitly reserved slot on an existing NetDriver.
    pub async fn connect_reserved(
        reservation: Reservation,
        peer: VsockAddr,
    ) -> Result<Arc<Self>, ErrorCode> {
        let reservation = reservation.into_channel_reservation();
        let request =
            api_vsock::connect_request(peer, reservation.slot_idx()).map_err(ErrorCode::from)?;
        let stream = Self::new_pending(reservation, Some(peer));

        let response = stream
            .channel()
            .rpc_vsock_open(request, stream.me.clone())
            .await;
        response.status()?;
        Ok(stream)
    }

    fn new_pending(reservation: ChannelReservation, peer: Option<VsockAddr>) -> Arc<Self> {
        Arc::new_cyclic(|me| Self {
            core: StreamCore::new(
                StreamKind::Vsock,
                reservation,
                0,
                false,
                InnerRxStream::new(),
                None,
            ),
            local_addr: Mutex::new(None),
            peer_addr: Mutex::new(peer),
            me: me.clone(),
        })
    }

    pub fn peer_addr(&self) -> Result<VsockAddr, ErrorCode> {
        if self.core.handle_value() == 0 {
            Err(moto_rt::E_NOT_CONNECTED)
        } else {
            Ok(self.peer_addr.lock().unwrap())
        }
    }

    pub fn socket_addr(&self) -> Option<VsockAddr> {
        *self.local_addr.lock()
    }

    pub fn try_read(&self, bufs: &mut [&mut [u8]]) -> Result<usize, ErrorCode> {
        self.core.poll_rx(bufs, false)
    }

    pub fn read_future<'a, 'b, 'c>(
        &'a self,
        bufs: &'b mut [&'c mut [u8]],
    ) -> VsockReadFuture<'a, 'b, 'c> {
        self.core.read_future(bufs, false)
    }

    pub fn readable(&self) -> Readable<'_> {
        self.core.readable()
    }

    pub fn try_write(&self, bufs: &[&[u8]]) -> Result<usize, ErrorCode> {
        let total = bufs.iter().map(|buf| buf.len()).sum();
        self.core.stage_write(bufs, total)
    }

    pub fn write_future<'a, 'b, 'c>(
        &'a self,
        bufs: &'b [&'c [u8]],
    ) -> VsockWriteFuture<'a, 'b, 'c> {
        self.core.write_future(bufs)
    }

    pub fn writable(&self) -> Writable<'_> {
        self.core.writable()
    }

    /// Queue shutdown before committing the corresponding local closure.
    /// Cancellation before queue ownership changes nothing; cancellation
    /// afterwards leaves sys-io responsible for completing the operation.
    pub async fn shutdown_async(&self, shutdown: Shutdown) -> Result<(), ErrorCode> {
        if self.core.device_failed() {
            return Err(moto_rt::E_INTERNAL_ERROR);
        }
        let flags = match shutdown {
            Shutdown::Read => api_vsock::SHUTDOWN_RECEIVE,
            Shutdown::Write => api_vsock::SHUTDOWN_SEND,
            Shutdown::Both => api_vsock::SHUTDOWN_RECEIVE | api_vsock::SHUTDOWN_SEND,
        };
        let request =
            api_vsock::shutdown_request(self.handle()?, flags).map_err(ErrorCode::from)?;
        let channel = self.channel();
        let response = channel
            .rpc_with(
                request,
                |msg| {
                    let guard = self.core.reservation().lock();
                    let Some(reservation) = guard.as_ref() else {
                        return Err(moto_rt::E_NOT_CONNECTED);
                    };
                    if self.core.device_failed() {
                        return Err(moto_rt::E_INTERNAL_ERROR);
                    }
                    if flags & api_vsock::SHUTDOWN_SEND != 0 {
                        reservation.stage_shut_wr(msg)?;
                        self.core.mark_local_tx_shutdown();
                    } else {
                        channel.stage_msg(msg)?;
                    }
                    Ok(())
                },
                || {
                    if flags & api_vsock::SHUTDOWN_RECEIVE != 0 {
                        self.core.shutdown_rx_local(true);
                        self.core.wake_rx_waiters();
                    }
                    if flags & api_vsock::SHUTDOWN_SEND != 0 {
                        channel.wake_tx_wakers();
                    }
                },
            )
            .await;
        if self.core.device_failed() {
            return Err(moto_rt::E_INTERNAL_ERROR);
        }
        match response.status().map_err(ErrorCode::from) {
            // sys-io reclaims a stream once it has published its terminal
            // state, and that ordered notification precedes this reply: as
            // for TX, the stream's terminal result is authoritative.
            Err(moto_rt::E_NOT_FOUND) if self.core.is_terminal() => {
                Err(self.core.dead_write_error())
            }
            result => result,
        }
    }

    pub(super) fn weak(&self) -> Weak<Self> {
        self.me.clone()
    }

    pub(super) fn handle_value(&self) -> u64 {
        self.core.handle_value()
    }

    /// Returns an orphan close request to queue if a malformed response carried
    /// a nonzero server handle that must be rolled back.
    pub(super) fn on_open_response(
        &self,
        response: &mut io_channel::Msg,
        expected_command: u16,
    ) -> Option<io_channel::Msg> {
        if response.status().is_err() {
            return None;
        }
        let decoded = match api_net::NetCmd::try_from(expected_command) {
            Ok(api_net::NetCmd::VsockStreamConnect) if response.command == expected_command => {
                api_vsock::decode_connect_response(response)
                    .map(|decoded| (decoded.handle, decoded.local, None))
            }
            Ok(api_net::NetCmd::VsockListenerAccept) if response.command == expected_command => {
                api_vsock::decode_listener_accept_response(response)
                    .map(|decoded| (decoded.handle, decoded.local, Some(decoded.peer)))
            }
            _ => Err(moto_rt::Error::InvalidData),
        };
        let (handle, local, peer) = match decoded {
            Ok(decoded) => decoded,
            Err(error) => {
                response.status = error.into();
                return (response.handle != 0).then(|| api_vsock::close_request(response.handle));
            }
        };

        let guard = self.core.reservation().lock();
        let Some(reservation) = guard.as_ref() else {
            return Some(api_vsock::close_request(handle));
        };
        *self.local_addr.lock() = Some(local);
        if let Some(peer) = peer {
            *self.peer_addr.lock() = Some(peer);
        }
        debug_assert!(self.peer_addr.lock().is_some());
        self.channel()
            .register_vsock_stream(reservation.slot_idx(), self, handle);
        // Publish the usable handle only after endpoints and routing exist.
        self.core.set_handle(handle);
        drop(guard);
        if self.channel().is_failed() {
            self.on_channel_failed();
        }
        self.channel().wake_tx_wakers();
        None
    }

    pub(super) fn on_channel_failed(&self) {
        self.core.on_channel_failed();
    }

    /// Called inline by the channel RX task and never awaits.
    pub(super) fn process_incoming_msg(&self, msg: io_channel::Msg) {
        let command = api_net::NetCmd::try_from(msg.command).ok();
        match command {
            Some(api_net::NetCmd::VsockStreamTx) => {
                // sys-io already recovered the TX page(s). The ordered state
                // notification is authoritative for terminal semantics.
                self.channel().wake_tx_wakers();
            }
            Some(api_net::NetCmd::VsockStreamRx) => {
                // Serialize the local RECEIVE check with queue insertion.
                // Shutdown commits its flag and clears under this same lock,
                // so an in-flight page is rejected here or included in clear.
                let mut queue = self.core.recv_queue().lock();
                if self.core.local_rx_shutdown()
                    || self.core.is_local_closed()
                    || self.core.device_failed()
                {
                    drop(queue);
                    claim_rx_page(
                        self.channel(),
                        &msg,
                        StreamKind::Vsock.rx_cmd(),
                        &mut |_page, _len| {},
                    );
                } else {
                    queue.push_back(msg);
                    drop(queue);
                }
                self.core.wake_rx_waiters();
            }
            Some(api_net::NetCmd::EvtVsockStreamStateChanged) => {
                match api_vsock::decode_state_changed(&msg) {
                    Ok(change)
                        if change.flags & api_vsock::STATE_TERMINAL != 0
                            && change.cause == Some(moto_rt::Error::InternalError) =>
                    {
                        self.core.record_device_failure();
                    }
                    Ok(change) if change.flags & api_vsock::STATE_READ_CLOSED != 0 => {
                        // Keep final read closure behind every preceding RX
                        // page. Early terminal/write closure is deliberately
                        // not queued: more validated RX may still follow.
                        let mut queue = self.core.recv_queue().lock();
                        if !self.core.is_local_closed() && !self.core.device_failed() {
                            queue.push_back(msg);
                        }
                        drop(queue);
                        self.core.apply_vsock_state(change.flags, change.cause);
                        self.core.wake_rx_waiters();
                    }
                    Ok(change) => self.core.apply_vsock_state(change.flags, change.cause),
                    Err(_) => self.core.record_terminal(moto_rt::E_INTERNAL_ERROR),
                }
            }
            _ => self.core.record_terminal(moto_rt::E_INTERNAL_ERROR),
        }
    }

    fn handle(&self) -> Result<u64, ErrorCode> {
        let handle = self.handle_value();
        if handle == 0 {
            Err(moto_rt::E_NOT_CONNECTED)
        } else {
            Ok(handle)
        }
    }

    fn channel(&self) -> &NetChannel {
        self.core.channel()
    }
}
