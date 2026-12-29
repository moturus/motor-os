/*! Network interface logic.

The `iface` module deals with the *network interfaces*. It filters incoming frames,
provides lookup and caching of hardware addresses, and handles management packets.
*/

mod fragmentation;
mod interface;
#[cfg(feature = "medium-ethernet")]
mod neighbor;
mod route;
#[cfg(feature = "proto-ipv6-slaac")]
mod slaac;
mod socket_meta;
mod socket_set;

mod packet;

#[cfg(feature = "socket-dhcpv6")]
pub(crate) use self::interface::AutoconfSource;
#[cfg(all(feature = "proto-ipv6", feature = "medium-ethernet"))]
pub use self::interface::Ipv6DadState;
#[cfg(feature = "socket-tcp")]
pub(crate) use self::interface::TimeWaitEntry;
pub use self::interface::{
    Config, Interface, InterfaceInner as Context, IpPacketStats, Ipv6AutoconfChanges,
    PollIngressSingleResult, PollResult,
};
#[cfg(feature = "socket-tcp")]
pub use self::interface::{SynRequestInfo, TcpAccepted, TcpListenConfig, TimeWaitInfo};

pub use self::route::{Route, Routes};
#[cfg(feature = "proto-ipv6-slaac")]
pub use self::slaac::Slaac;
pub use self::socket_set::{SocketHandle, SocketSet};
