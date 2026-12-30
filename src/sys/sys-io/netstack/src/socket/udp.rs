use alloc::vec::Vec;
use core::cmp::min;
#[cfg(feature = "async")]
use core::task::Waker;

use crate::iface::Context;
use crate::phy::PacketMeta;
use crate::socket::PollAt;
#[cfg(feature = "async")]
use crate::socket::WakerRegistration;
use crate::storage::Empty;
use crate::time::{Duration, Instant};
use crate::wire::{IpAddress, IpEndpoint, IpListenEndpoint, IpProtocol, IpRepr, UdpRepr};

/// Metadata for a sent or received UDP packet.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct UdpMetadata {
    /// The IP endpoint from which an incoming datagram was received, or to which an outgoing
    /// datagram will be sent.
    pub endpoint: IpEndpoint,
    /// The IP address to which an incoming datagram was sent, or from which an outgoing datagram
    /// will be sent. Incoming datagrams always have this set. On outgoing datagrams, if it is not
    /// set, and the socket is not bound to a single address anyway, a suitable address will be
    /// determined using the algorithms of RFC 6724 (candidate source address selection) or some
    /// heuristic (for IPv4).
    pub local_address: Option<IpAddress>,
    pub meta: PacketMeta,
}

impl<T: Into<IpEndpoint>> From<T> for UdpMetadata {
    fn from(value: T) -> Self {
        Self {
            endpoint: value.into(),
            local_address: None,
            meta: PacketMeta::default(),
        }
    }
}

impl core::fmt::Display for UdpMetadata {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.endpoint)
    }
}

/// A UDP packet metadata.
pub type PacketMetadata = crate::storage::PacketMetadata<UdpMetadata>;

/// A UDP packet ring buffer.
pub type PacketBuffer = crate::storage::PacketBuffer<UdpMetadata>;

const RECENT_SEND_CAPACITY: usize = 8;
const RECENT_SEND_LIFETIME: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy)]
struct RecentSend {
    local: IpEndpoint,
    remote: IpEndpoint,
    expires_at: Instant,
}

/// Error returned by [`Socket::bind`]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum BindError {
    InvalidState,
    Unaddressable,
}

impl core::fmt::Display for BindError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            BindError::InvalidState => write!(f, "invalid state"),
            BindError::Unaddressable => write!(f, "unaddressable"),
        }
    }
}

impl std::error::Error for BindError {}

/// Error returned by [`Socket::send`]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum SendError {
    Unaddressable,
    BufferFull,
}

impl core::fmt::Display for SendError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SendError::Unaddressable => write!(f, "unaddressable"),
            SendError::BufferFull => write!(f, "buffer full"),
        }
    }
}

impl std::error::Error for SendError {}

/// Error returned by [`Socket::recv`]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum RecvError {
    Exhausted,
    Truncated,
}

impl core::fmt::Display for RecvError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            RecvError::Exhausted => write!(f, "exhausted"),
            RecvError::Truncated => write!(f, "truncated"),
        }
    }
}

impl std::error::Error for RecvError {}

/// A User Datagram Protocol socket.
///
/// A UDP socket is bound to a specific endpoint, and owns transmit and receive
/// packet buffers.
#[derive(Debug)]
pub struct Socket {
    endpoint: IpListenEndpoint,
    rx_buffer: PacketBuffer,
    tx_buffer: PacketBuffer,
    recent_sends: Vec<RecentSend>,
    /// The time-to-live (IPv4) or hop limit (IPv6) value used in outgoing packets.
    hop_limit: Option<u8>,
    #[cfg(feature = "async")]
    rx_waker: WakerRegistration,
    #[cfg(feature = "async")]
    tx_waker: WakerRegistration,
}

impl Socket {
    /// Create an UDP socket with the given buffers.
    pub fn new(rx_buffer: PacketBuffer, tx_buffer: PacketBuffer) -> Socket {
        Socket {
            endpoint: IpListenEndpoint::default(),
            rx_buffer,
            tx_buffer,
            recent_sends: Vec::new(),
            hop_limit: None,
            #[cfg(feature = "async")]
            rx_waker: WakerRegistration::new(),
            #[cfg(feature = "async")]
            tx_waker: WakerRegistration::new(),
        }
    }

    /// Register a waker for receive operations.
    ///
    /// The waker is woken on state changes that might affect the return value
    /// of `recv` method calls, such as receiving data, or the socket closing.
    ///
    /// Notes:
    ///
    /// - Only one waker can be registered at a time. If another waker was previously registered,
    ///   it is overwritten and will no longer be woken.
    /// - The Waker is woken only once. Once woken, you must register it again to receive more wakes.
    /// - "Spurious wakes" are allowed: a wake doesn't guarantee the result of `recv` has
    ///   necessarily changed.
    #[cfg(feature = "async")]
    pub fn register_recv_waker(&mut self, waker: &Waker) {
        self.rx_waker.register(waker)
    }

    /// Register a waker for send operations.
    ///
    /// The waker is woken on state changes that might affect the return value
    /// of `send` method calls, such as space becoming available in the transmit
    /// buffer, or the socket closing.
    ///
    /// Notes:
    ///
    /// - Only one waker can be registered at a time. If another waker was previously registered,
    ///   it is overwritten and will no longer be woken.
    /// - The Waker is woken only once. Once woken, you must register it again to receive more wakes.
    /// - "Spurious wakes" are allowed: a wake doesn't guarantee the result of `send` has
    ///   necessarily changed.
    #[cfg(feature = "async")]
    pub fn register_send_waker(&mut self, waker: &Waker) {
        self.tx_waker.register(waker)
    }

    #[cfg(feature = "async")]
    pub(crate) fn wake(&mut self) {
        self.rx_waker.wake();
        self.tx_waker.wake();
    }

    /// Return the bound endpoint.
    #[inline]
    pub fn endpoint(&self) -> IpListenEndpoint {
        self.endpoint
    }

    /// Return the time-to-live (IPv4) or hop limit (IPv6) value used in outgoing packets.
    ///
    /// See also the [set_hop_limit](#method.set_hop_limit) method
    pub fn hop_limit(&self) -> Option<u8> {
        self.hop_limit
    }

    /// Set the time-to-live (IPv4) or hop limit (IPv6) value used in outgoing packets.
    ///
    /// A socket without an explicitly set hop limit value uses the default [IANA recommended]
    /// value (64).
    ///
    /// # Panics
    ///
    /// This function panics if a hop limit value of 0 is given. See [RFC 1122 § 3.2.1.7].
    ///
    /// [IANA recommended]: https://www.iana.org/assignments/ip-parameters/ip-parameters.xhtml
    /// [RFC 1122 § 3.2.1.7]: https://tools.ietf.org/html/rfc1122#section-3.2.1.7
    pub fn set_hop_limit(&mut self, hop_limit: Option<u8>) {
        // A host MUST NOT send a datagram with a hop limit value of 0
        if let Some(0) = hop_limit {
            panic!("the time-to-live value of a packet must not be zero")
        }

        self.hop_limit = hop_limit
    }

    /// The key ingress demux finds this socket under: its bound endpoint.
    /// `None` mirrors what `accepts()` refuses -- an unbound (port 0) socket
    /// matches nothing.
    pub(crate) fn demux_key(&self) -> Option<crate::socket::DemuxKey> {
        if self.endpoint.port != 0 {
            Some(crate::socket::DemuxKey::UdpBind(self.endpoint))
        } else {
            None
        }
    }

    /// Bind the socket to the given endpoint.
    ///
    /// External callers reach this through
    /// [`SocketSet::udp_bind`](crate::iface::SocketSet::udp_bind), which
    /// keeps the socket's demux identity set-visible.
    ///
    /// This function returns `Err(Error::Illegal)` if the socket was open
    /// (see [is_open](#method.is_open)), and `Err(Error::Unaddressable)`
    /// if the port in the given endpoint is zero.
    pub(crate) fn bind<T: Into<IpListenEndpoint>>(&mut self, endpoint: T) -> Result<(), BindError> {
        let endpoint = endpoint.into();
        if endpoint.port == 0 {
            return Err(BindError::Unaddressable);
        }

        if self.is_open() {
            return Err(BindError::InvalidState);
        }

        self.endpoint = endpoint;

        #[cfg(feature = "async")]
        {
            self.rx_waker.wake();
            self.tx_waker.wake();
        }

        Ok(())
    }

    /// Close the socket. External callers reach this through
    /// [`SocketSet::udp_close`](crate::iface::SocketSet::udp_close).
    pub(crate) fn close(&mut self) {
        // Clear the bound endpoint of the socket.
        self.endpoint = IpListenEndpoint::default();

        // Reset the RX and TX buffers of the socket.
        self.tx_buffer.reset();
        self.rx_buffer.reset();
        self.recent_sends.clear();

        #[cfg(feature = "async")]
        {
            self.rx_waker.wake();
            self.tx_waker.wake();
        }
    }

    /// Check whether the socket is open.
    #[inline]
    pub fn is_open(&self) -> bool {
        self.endpoint.port != 0
    }

    /// Check whether the transmit buffer is full.
    #[inline]
    pub fn can_send(&self) -> bool {
        !self.tx_buffer.is_full()
    }

    /// Check whether the receive buffer is not empty.
    #[inline]
    pub fn can_recv(&self) -> bool {
        !self.rx_buffer.is_empty()
    }

    /// Return the maximum number packets the socket can receive.
    #[inline]
    pub fn packet_recv_capacity(&self) -> usize {
        self.rx_buffer.packet_capacity()
    }

    /// Return the maximum number packets the socket can transmit.
    #[inline]
    pub fn packet_send_capacity(&self) -> usize {
        self.tx_buffer.packet_capacity()
    }

    /// Return the maximum number of bytes inside the recv buffer.
    #[inline]
    pub fn payload_recv_capacity(&self) -> usize {
        self.rx_buffer.payload_capacity()
    }

    /// Return the maximum number of bytes inside the transmit buffer.
    #[inline]
    pub fn payload_send_capacity(&self) -> usize {
        self.tx_buffer.payload_capacity()
    }

    fn check_send(&self, meta: &UdpMetadata) -> Result<(), SendError> {
        if self.endpoint.port == 0 || meta.endpoint.addr.is_unspecified() || meta.endpoint.port == 0
        {
            return Err(SendError::Unaddressable);
        }
        if let Some(bound) = self.endpoint.addr
            && bound.version() != meta.endpoint.addr.version()
        {
            return Err(SendError::Unaddressable);
        }
        if let Some(local) = meta.local_address {
            if !local.is_unicast() || local.version() != meta.endpoint.addr.version() {
                return Err(SendError::Unaddressable);
            }
            if let Some(bound) = self.endpoint.addr
                && !bound.is_unspecified()
                && bound != local
            {
                return Err(SendError::Unaddressable);
            }
        }
        Ok(())
    }

    /// Enqueue a packet to be sent to a given remote endpoint, and return a pointer
    /// to its payload.
    ///
    /// This function returns `Err(Error::Exhausted)` if the transmit buffer is full,
    /// `Err(Error::Unaddressable)` if local or remote port, or remote address are unspecified,
    /// and `Err(Error::Truncated)` if there is not enough transmit buffer capacity
    /// to ever send this packet.
    pub fn send(
        &mut self,
        size: usize,
        meta: impl Into<UdpMetadata>,
    ) -> Result<&mut [u8], SendError> {
        let meta = meta.into();
        self.check_send(&meta)?;

        let payload_buf = self
            .tx_buffer
            .enqueue(size, meta)
            .map_err(|_| SendError::BufferFull)?;

        net_trace!(
            "udp:{}:{}: buffer to send {} octets",
            self.endpoint,
            meta.endpoint,
            size
        );
        Ok(payload_buf)
    }

    /// Enqueue a packet to be send to a given remote endpoint and pass the buffer
    /// to the provided closure. The closure then returns the size of the data written
    /// into the buffer.
    ///
    /// Also see [send](#method.send).
    pub fn send_with<F>(
        &mut self,
        max_size: usize,
        meta: impl Into<UdpMetadata>,
        f: F,
    ) -> Result<usize, SendError>
    where
        F: FnOnce(&mut [u8]) -> usize,
    {
        let meta = meta.into();
        self.check_send(&meta)?;

        let size = self
            .tx_buffer
            .enqueue_with_infallible(max_size, meta, f)
            .map_err(|_| SendError::BufferFull)?;

        net_trace!(
            "udp:{}:{}: buffer to send {} octets",
            self.endpoint,
            meta.endpoint,
            size
        );
        Ok(size)
    }

    /// Enqueue a packet to be sent to a given remote endpoint, and fill it from a slice.
    ///
    /// See also [send](#method.send).
    pub fn send_slice(
        &mut self,
        data: &[u8],
        meta: impl Into<UdpMetadata>,
    ) -> Result<(), SendError> {
        self.send(data.len(), meta)?.copy_from_slice(data);
        Ok(())
    }

    /// Dequeue a packet received from a remote endpoint, and return the endpoint as well
    /// as a pointer to the payload.
    ///
    /// This function returns `Err(Error::Exhausted)` if the receive buffer is empty.
    pub fn recv(&mut self) -> Result<(&[u8], UdpMetadata), RecvError> {
        let (remote_endpoint, payload_buf) =
            self.rx_buffer.dequeue().map_err(|_| RecvError::Exhausted)?;

        net_trace!(
            "udp:{}:{}: receive {} buffered octets",
            self.endpoint,
            remote_endpoint.endpoint,
            payload_buf.len()
        );
        Ok((payload_buf, remote_endpoint))
    }

    /// Dequeue a packet received from a remote endpoint, copy the payload into the given slice,
    /// and return the amount of octets copied as well as the endpoint.
    ///
    /// **Note**: when the size of the provided buffer is smaller than the size of the payload,
    /// the packet is dropped and a `RecvError::Truncated` error is returned.
    ///
    /// See also [recv](#method.recv).
    pub fn recv_slice(&mut self, data: &mut [u8]) -> Result<(usize, UdpMetadata), RecvError> {
        let (buffer, endpoint) = self.recv().map_err(|_| RecvError::Exhausted)?;

        if data.len() < buffer.len() {
            return Err(RecvError::Truncated);
        }

        let length = min(data.len(), buffer.len());
        data[..length].copy_from_slice(&buffer[..length]);
        Ok((length, endpoint))
    }

    /// Peek at a packet received from a remote endpoint, and return the endpoint as well
    /// as a pointer to the payload without removing the packet from the receive buffer.
    /// This function otherwise behaves identically to [recv](#method.recv).
    ///
    /// It returns `Err(Error::Exhausted)` if the receive buffer is empty.
    pub fn peek(&mut self) -> Result<(&[u8], &UdpMetadata), RecvError> {
        let endpoint = self.endpoint;
        self.rx_buffer.peek().map_err(|_| RecvError::Exhausted).map(
            |(remote_endpoint, payload_buf)| {
                net_trace!(
                    "udp:{}:{}: peek {} buffered octets",
                    endpoint,
                    remote_endpoint.endpoint,
                    payload_buf.len()
                );
                (payload_buf, remote_endpoint)
            },
        )
    }

    /// Peek at a packet received from a remote endpoint, copy the payload into the given slice,
    /// and return the amount of octets copied as well as the endpoint without removing the
    /// packet from the receive buffer.
    /// This function otherwise behaves identically to [recv_slice](#method.recv_slice).
    ///
    /// **Note**: when the size of the provided buffer is smaller than the size of the payload,
    /// no data is copied into the provided buffer and a `RecvError::Truncated` error is returned.
    ///
    /// See also [peek](#method.peek).
    pub fn peek_slice(&mut self, data: &mut [u8]) -> Result<(usize, &UdpMetadata), RecvError> {
        let (buffer, endpoint) = self.peek()?;

        if data.len() < buffer.len() {
            return Err(RecvError::Truncated);
        }

        let length = min(data.len(), buffer.len());
        data[..length].copy_from_slice(&buffer[..length]);
        Ok((length, endpoint))
    }

    /// Return the amount of octets queued in the transmit buffer.
    ///
    /// Note that the Berkeley sockets interface does not have an equivalent of this API.
    pub fn send_queue(&self) -> usize {
        self.tx_buffer.payload_bytes_count()
    }

    /// Return the amount of octets queued in the receive buffer. This value can be larger than
    /// the slice read by the next `recv` or `peek` call because it includes all queued octets,
    /// and not only the octets that may be returned as a contiguous slice.
    ///
    /// Note that the Berkeley sockets interface does not have an equivalent of this API.
    pub fn recv_queue(&self) -> usize {
        self.rx_buffer.payload_bytes_count()
    }

    pub(crate) fn accepts(&self, cx: &mut Context, ip_repr: &IpRepr, repr: &UdpRepr) -> bool {
        if self.endpoint.port != repr.dst_port {
            return false;
        }
        let dst = ip_repr.dst_addr();
        match self.endpoint.addr {
            None => true,
            Some(addr) if addr.version() != dst.version() => false,
            Some(addr) => {
                addr == dst || addr.is_unspecified() || cx.is_broadcast(&dst) || dst.is_multicast()
            }
        }
    }

    pub(crate) fn process(
        &mut self,
        cx: &mut Context,
        meta: PacketMeta,
        ip_repr: &IpRepr,
        repr: &UdpRepr,
        payload: &[u8],
    ) {
        debug_assert!(self.accepts(cx, ip_repr, repr));

        self.enqueue_rx(
            UdpMetadata {
                endpoint: IpEndpoint::new(ip_repr.src_addr(), repr.src_port),
                local_address: Some(ip_repr.dst_addr()),
                meta,
            },
            payload,
        );
    }

    pub(crate) fn enqueue_rx(&mut self, metadata: UdpMetadata, payload: &[u8]) {
        net_trace!(
            "udp:{}:{}: receiving {} octets",
            self.endpoint,
            metadata.endpoint,
            payload.len()
        );

        match self.rx_buffer.enqueue(payload.len(), metadata) {
            Ok(buf) => buf.copy_from_slice(payload),
            Err(_) => net_trace!(
                "udp:{}:{}: buffer full, dropped incoming packet",
                self.endpoint,
                metadata.endpoint
            ),
        }

        #[cfg(feature = "async")]
        self.rx_waker.wake();
    }

    fn resolve_source_addr(
        endpoint: IpListenEndpoint,
        cx: &Context,
        meta: &UdpMetadata,
    ) -> Option<IpAddress> {
        match meta
            .local_address
            .or_else(|| endpoint.addr.filter(|addr| !addr.is_unspecified()))
        {
            Some(addr) => cx.has_ip_addr(addr).then_some(addr),
            None => cx.get_source_address(&meta.endpoint.addr),
        }
    }

    pub(crate) fn dispatch<F, E>(&mut self, cx: &mut Context, emit: F) -> Result<bool, E>
    where
        F: FnOnce(&mut Context, PacketMeta, (IpRepr, UdpRepr, &[u8])) -> Result<(), E>,
    {
        let endpoint = self.endpoint;
        let hop_limit = self.hop_limit.unwrap_or(64);
        let mut emitted_flow = None;

        let res = self.tx_buffer.dequeue_with(|packet_meta, payload_buf| {
            let Some(src_addr) = Self::resolve_source_addr(endpoint, cx, packet_meta) else {
                net_trace!(
                    "udp:{}:{}: no owned source address, dropping.",
                    endpoint,
                    packet_meta.endpoint
                );
                cx.record_udp_tx_unreachable_drop();
                return Ok(());
            };

            net_trace!(
                "udp:{}:{}: sending {} octets",
                endpoint,
                packet_meta.endpoint,
                payload_buf.len()
            );

            let repr = UdpRepr {
                src_port: endpoint.port,
                dst_port: packet_meta.endpoint.port,
            };
            let ip_repr = IpRepr::new(
                src_addr,
                packet_meta.endpoint.addr,
                IpProtocol::Udp,
                repr.header_len() + payload_buf.len(),
                hop_limit,
            );

            let result = emit(cx, packet_meta.meta, (ip_repr, repr, payload_buf));
            if result.is_ok() {
                emitted_flow = Some((
                    IpEndpoint::new(src_addr, endpoint.port),
                    packet_meta.endpoint,
                ));
            }
            result
        });
        match res {
            Err(Empty) => Ok(false),
            Ok(Err(e)) => Err(e),
            Ok(Ok(())) => {
                if let Some((local, remote)) = emitted_flow {
                    self.record_recent_send(local, remote, cx.now());
                }
                #[cfg(feature = "async")]
                self.tx_waker.wake();
                Ok(true)
            }
        }
    }

    pub(crate) fn maintenance_poll_at(&self, cx: &Context) -> Option<Instant> {
        self.tx_buffer
            .peek_header()
            .is_some_and(|meta| Self::resolve_source_addr(self.endpoint, cx, meta).is_none())
            .then(|| Instant::ZERO.min(cx.now()))
    }

    pub(crate) fn maintain(&mut self, cx: &mut Context) -> bool {
        let endpoint = self.endpoint;
        let mut dropped = false;
        while self
            .tx_buffer
            .peek_header()
            .is_some_and(|meta| Self::resolve_source_addr(endpoint, cx, meta).is_none())
        {
            let _ = self.tx_buffer.dequeue();
            cx.record_udp_tx_unreachable_drop();
            dropped = true;
        }
        #[cfg(feature = "async")]
        if dropped {
            self.tx_waker.wake();
        }
        dropped
    }

    /// Discard the datagram blocking the transmit queue after a terminal
    /// egress failure. Returns whether there was one to discard.
    pub(crate) fn discard_tx_head(&mut self) -> bool {
        let discarded = self.tx_buffer.dequeue().is_ok();
        #[cfg(feature = "async")]
        if discarded {
            self.tx_waker.wake();
        }
        discarded
    }

    fn expire_recent_sends(&mut self, timestamp: Instant) {
        self.recent_sends.retain(|send| timestamp < send.expires_at);
    }

    fn record_recent_send(&mut self, local: IpEndpoint, remote: IpEndpoint, timestamp: Instant) {
        self.expire_recent_sends(timestamp);
        if let Some(index) = self
            .recent_sends
            .iter()
            .position(|send| send.local == local && send.remote == remote)
        {
            self.recent_sends.remove(index);
        } else if self.recent_sends.len() >= RECENT_SEND_CAPACITY {
            self.recent_sends.remove(0);
        }
        self.recent_sends.push(RecentSend {
            local,
            remote,
            expires_at: timestamp + RECENT_SEND_LIFETIME,
        });
    }

    pub(crate) fn has_recent_send(
        &mut self,
        local: IpEndpoint,
        remote: IpEndpoint,
        timestamp: Instant,
    ) -> bool {
        self.expire_recent_sends(timestamp);
        self.recent_sends
            .iter()
            .any(|send| send.local == local && send.remote == remote)
    }

    #[inline]
    pub(crate) fn has_pending_tx(&self) -> bool {
        !self.tx_buffer.is_empty()
    }

    pub(crate) fn poll_at(&self, _cx: &mut Context) -> PollAt {
        if self.tx_buffer.is_empty() {
            PollAt::Ingress
        } else {
            PollAt::Now
        }
    }
}
