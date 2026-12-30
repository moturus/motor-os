/*! Communication between endpoints.

The `socket` module deals with *network endpoints* and *buffering*.
It provides interfaces for accessing buffers of data, and protocol state machines
for filling and emptying these buffers.

The programming interface implemented here differs greatly from the common Berkeley socket
interface. Specifically, in the Berkeley interface the buffering is implicit:
the operating system decides on the good size for a buffer and manages it.
The interface implemented by this module uses explicit buffering: you decide on the good
size for a buffer, allocate it, and let the networking stack use it.
*/

use crate::iface::Context;
use crate::time::Instant;

#[cfg(feature = "socket-dhcpv4")]
pub mod dhcpv4;
#[cfg(feature = "socket-dhcpv6")]
pub mod dhcpv6;
#[cfg(feature = "socket-icmp")]
pub mod icmp;
#[cfg(feature = "socket-tcp")]
pub mod tcp;
#[cfg(feature = "socket-udp")]
pub mod udp;

#[cfg(feature = "async")]
mod waker;

#[cfg(feature = "async")]
pub(crate) use self::waker::WakerRegistration;

/// Gives an indication on the next time the socket should be polled.
#[derive(Debug, Default, PartialOrd, Ord, PartialEq, Eq, Clone, Copy)]
pub(crate) enum PollAt {
    /// The socket needs to be polled immediately.
    Now,
    /// The socket needs to be polled at given [Instant][struct.Instant].
    Time(Instant),
    /// The socket does not need to be polled unless there are external changes.
    #[default]
    Ingress,
}

/// A network socket.
///
/// This enumeration abstracts the various types of sockets based on the IP protocol.
/// To downcast a `Socket` value to a concrete socket, use the [AnySocket] trait,
/// e.g. to get `udp::Socket`, call `udp::Socket::downcast(socket)`.
///
/// It is usually more convenient to use [SocketSet::get] instead.
///
/// [AnySocket]: trait.AnySocket.html
/// [SocketSet::get]: struct.SocketSet.html#method.get
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Socket {
    #[cfg(feature = "socket-icmp")]
    Icmp(icmp::Socket),
    #[cfg(feature = "socket-udp")]
    Udp(udp::Socket),
    #[cfg(feature = "socket-tcp")]
    Tcp(tcp::Socket),
    #[cfg(feature = "socket-dhcpv4")]
    Dhcpv4(dhcpv4::Socket),
    #[cfg(feature = "socket-dhcpv6")]
    Dhcpv6(dhcpv6::Socket),
}

/// The identity ingress demux finds a socket under: the exact 4-tuple of an
/// open TCP connection, or a bound UDP endpoint. Kept current in the socket's
/// `Meta` by the `SocketSet` operations and the interface loops -- the one
/// record the demux maps are maintained from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DemuxKey {
    TcpTuple {
        local: crate::wire::IpEndpoint,
        remote: crate::wire::IpEndpoint,
    },
    UdpBind(crate::wire::IpListenEndpoint),
}

impl Socket {
    pub(crate) fn poll_at(&self, cx: &mut Context) -> PollAt {
        match self {
            #[cfg(feature = "socket-icmp")]
            Socket::Icmp(s) => s.poll_at(cx),
            #[cfg(feature = "socket-udp")]
            Socket::Udp(s) => s.poll_at(cx),
            #[cfg(feature = "socket-tcp")]
            Socket::Tcp(s) => s.poll_at(cx),
            #[cfg(feature = "socket-dhcpv4")]
            Socket::Dhcpv4(s) => s.poll_at(cx),
            #[cfg(feature = "socket-dhcpv6")]
            Socket::Dhcpv6(s) => s.poll_at(cx),
        }
    }

    /// Whether this socket may still have immediate egress work queued after a
    /// successful packet dispatch in the current poll pass.
    #[inline]
    pub(crate) fn may_have_more_tx(&self) -> bool {
        match self {
            #[cfg(feature = "socket-icmp")]
            Socket::Icmp(s) => s.has_pending_tx(),
            #[cfg(feature = "socket-udp")]
            Socket::Udp(s) => s.has_pending_tx(),
            #[cfg(feature = "socket-tcp")]
            Socket::Tcp(s) => s.may_have_more_tx(),
            #[allow(unreachable_patterns)]
            _ => false,
        }
    }

    /// The socket's current demux identity, or `None` if no ingress packet
    /// should reach it. ICMP sockets keep their linear walk: ICMP is not a
    /// data path.
    pub(crate) fn demux_key(&self) -> Option<DemuxKey> {
        match self {
            #[cfg(feature = "socket-tcp")]
            Socket::Tcp(s) => s.demux_key(),
            #[cfg(feature = "socket-udp")]
            Socket::Udp(s) => s.demux_key(),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    /// Earliest non-TX expiry deadline this socket can advance in
    /// [`Socket::maintain`] without transmitting any packet.
    pub(crate) fn maintenance_poll_at(&self, _cx: &Context) -> Option<Instant> {
        match self {
            #[cfg(feature = "socket-udp")]
            Socket::Udp(s) => s.maintenance_poll_at(_cx),
            #[cfg(feature = "socket-tcp")]
            Socket::Tcp(s) => s.maintenance_poll_at(_cx),
            #[cfg(feature = "socket-dhcpv4")]
            Socket::Dhcpv4(s) => s.maintenance_poll_at(),
            #[cfg(feature = "socket-dhcpv6")]
            Socket::Dhcpv6(s) => s.maintenance_poll_at(_cx),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    /// Advance non-TX expiry transitions (`TIME-WAIT`, `SYN-SENT` timeout,
    /// DHCPv4/DHCPv6 lease expiry and DAD promotion, stale-source UDP drops)
    /// when TX backpressure prevented egress dispatch. Returns whether socket
    /// state changed.
    pub(crate) fn maintain(&mut self, _cx: &mut Context, _now: Instant) -> bool {
        match self {
            #[cfg(feature = "socket-udp")]
            Socket::Udp(s) => s.maintain(_cx),
            #[cfg(feature = "socket-tcp")]
            Socket::Tcp(s) => s.maintain(_cx, _now),
            #[cfg(feature = "socket-dhcpv4")]
            Socket::Dhcpv4(s) => s.maintain(_now),
            #[cfg(feature = "socket-dhcpv6")]
            Socket::Dhcpv6(s) => s.maintain(_cx, _now),
            #[allow(unreachable_patterns)]
            _ => false,
        }
    }

    /// Wake every async waker registered on this socket.
    #[cfg(feature = "async")]
    pub(crate) fn wake(&mut self) {
        match self {
            #[cfg(feature = "socket-icmp")]
            Socket::Icmp(s) => s.wake(),
            #[cfg(feature = "socket-udp")]
            Socket::Udp(s) => s.wake(),
            #[cfg(feature = "socket-tcp")]
            Socket::Tcp(s) => s.wake(),
            #[cfg(feature = "socket-dhcpv4")]
            Socket::Dhcpv4(s) => s.wake(),
            #[cfg(feature = "socket-dhcpv6")]
            Socket::Dhcpv6(s) => s.wake(),
        }
    }
}

/// A conversion trait for network sockets.
pub trait AnySocket {
    fn upcast(self) -> Socket;
    fn downcast(socket: &Socket) -> Option<&Self>
    where
        Self: Sized;
    fn downcast_mut(socket: &mut Socket) -> Option<&mut Self>
    where
        Self: Sized;
}

impl AnySocket for Socket {
    #[inline]
    fn upcast(self) -> Socket {
        self
    }

    #[inline]
    fn downcast(socket: &Socket) -> Option<&Self>
    where
        Self: Sized,
    {
        Some(socket)
    }

    #[inline]
    fn downcast_mut(socket: &mut Socket) -> Option<&mut Self>
    where
        Self: Sized,
    {
        Some(socket)
    }
}

macro_rules! from_socket {
    ($socket:ty, $variant:ident) => {
        impl AnySocket for $socket {
            fn upcast(self) -> Socket {
                Socket::$variant(self)
            }

            fn downcast(socket: &Socket) -> Option<&Self> {
                #[allow(unreachable_patterns)]
                match socket {
                    Socket::$variant(socket) => Some(socket),
                    _ => None,
                }
            }

            fn downcast_mut(socket: &mut Socket) -> Option<&mut Self> {
                #[allow(unreachable_patterns)]
                match socket {
                    Socket::$variant(socket) => Some(socket),
                    _ => None,
                }
            }
        }
    };
}

#[cfg(feature = "socket-icmp")]
from_socket!(icmp::Socket, Icmp);
#[cfg(feature = "socket-udp")]
from_socket!(udp::Socket, Udp);
#[cfg(feature = "socket-tcp")]
from_socket!(tcp::Socket, Tcp);
#[cfg(feature = "socket-dhcpv4")]
from_socket!(dhcpv4::Socket, Dhcpv4);
#[cfg(feature = "socket-dhcpv6")]
from_socket!(dhcpv6::Socket, Dhcpv6);
