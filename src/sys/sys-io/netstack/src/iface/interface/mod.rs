// Heads up! Before working on this file you should read the parts
// of RFC 1122 that discuss Ethernet, ARP and IP for any IPv4 work
// and RFCs 8200 and 4861 for any IPv6 and NDISC work.

#[cfg(feature = "medium-ethernet")]
mod ethernet;

#[cfg(feature = "proto-ipv4")]
mod ipv4;
#[cfg(feature = "proto-ipv6")]
mod ipv6;
#[cfg(any(feature = "proto-ipv4", feature = "proto-ipv6"))]
mod pmtu;

#[cfg(feature = "socket-tcp")]
mod listen;
mod rate_limit;
#[cfg(feature = "socket-tcp")]
mod syn_cookies;
#[cfg(feature = "socket-tcp")]
mod tcp;
#[cfg(feature = "socket-tcp")]
mod time_wait;
#[cfg(feature = "socket-udp")]
mod udp;

#[cfg(feature = "socket-dhcpv6")]
pub(crate) use self::ipv6::AutoconfSource;
#[cfg(all(feature = "proto-ipv6", feature = "medium-ethernet"))]
pub use self::ipv6::Ipv6DadState;
#[cfg(feature = "socket-tcp")]
pub use self::listen::{SynRequestInfo, TcpAccepted, TcpListenConfig};
#[cfg(feature = "socket-tcp")]
pub(crate) use self::time_wait::TimeWaitEntry;
#[cfg(feature = "socket-tcp")]
pub use self::time_wait::TimeWaitInfo;

use super::packet::*;

use alloc::vec::Vec;
use core::result::Result;

#[cfg(feature = "proto-ipv4-fragmentation")]
use super::fragmentation::Ipv4ReassemblyContext;
#[cfg(feature = "proto-ipv6-fragmentation")]
use super::fragmentation::Ipv6FragKey;
#[cfg(any(
    feature = "proto-ipv4-fragmentation",
    feature = "proto-ipv6-fragmentation"
))]
use super::fragmentation::{AssemblerError, AssemblerOutcome};
#[cfg(feature = "_proto-fragmentation")]
use super::fragmentation::{FragKey, PacketAssemblerSet};
use super::fragmentation::{Fragmenter, FragmentsBuffer};

#[cfg(feature = "medium-ethernet")]
use super::neighbor::{Answer as NeighborAnswer, Cache as NeighborCache};
use super::socket_set::SocketSet;
use crate::iface::Routes;
#[cfg(feature = "proto-ipv6-slaac")]
use crate::iface::Slaac;
#[cfg(feature = "proto-ipv4-fragmentation")]
use crate::phy::IPV4_FRAGMENT_PAYLOAD_ALIGNMENT;
use crate::phy::PacketMeta;
use crate::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use crate::rand::Rand;
#[cfg(any(feature = "socket-tcp", feature = "proto-ipv4-fragmentation"))]
use crate::siphash::SipHasher24;
use crate::socket::*;
use crate::time::{Duration, Instant, earlier_instant};

use crate::wire::*;

const NEIGHBOR_FAILURE_HOLD_DOWN: Duration = Duration::from_millis(1_000);

#[cfg(feature = "proto-ipv6")]
fn ipv6_device_eligible(caps: &DeviceCapabilities) -> bool {
    caps.ip_mtu() >= IPV6_MIN_MTU
}

#[cfg(all(feature = "proto-ipv6", feature = "medium-ethernet"))]
pub(super) fn ipv6_dad_eligible(caps: &DeviceCapabilities) -> bool {
    ipv6_device_eligible(caps)
        && match caps.medium {
            Medium::Ethernet => true,
            #[cfg(feature = "medium-ip")]
            Medium::Ip => false,
        }
}

macro_rules! check {
    ($e:expr) => {
        match $e {
            Ok(x) => x,
            Err(_) => {
                net_trace!(concat!("iface: malformed ", stringify!($e)));
                return Default::default();
            }
        }
    };
}
use check;

/// Result returned by [`Interface::poll`].
///
/// This contains information on whether socket states might have changed.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum PollResult {
    /// Socket state is guaranteed to not have changed.
    None,
    /// You should check the state of sockets again for received data or completion of operations.
    SocketStateChanged,
}

/// Drain-on-read IP fragmentation, reassembly, and PMTU counters.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct IpPacketStats {
    pub ipv4_fragments_rx: u64,
    pub ipv6_fragments_rx: u64,
    pub ipv4_fragments_tx: u64,
    pub ipv6_fragments_tx: u64,
    pub reassemblies_completed: u64,
    pub reassembly_malformed_drops: u64,
    pub reassembly_no_slot_drops: u64,
    pub reassembly_allocation_drops: u64,
    pub reassembly_expiry_drops: u64,
    pub reassembly_duplicates: u64,
    pub reassembly_range_limit_drops: u64,
    pub egress_fragment_stage_busy_drops: u64,
    pub pmtu_updates_accepted: u64,
    pub icmp_pmtu_messages_rejected: u64,
}

/// Drain-on-read summary of post-DAD IPv6 address, CIDR, deprecation, and route changes.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6AutoconfChanges {
    pub addrs: bool,
    pub cidrs: bool,
    pub deprecated: bool,
    pub routes: bool,
}

impl Ipv6AutoconfChanges {
    #[cfg(feature = "proto-ipv6")]
    pub(crate) fn merge(&mut self, other: Self) {
        self.addrs |= other.addrs;
        self.cidrs |= other.cidrs;
        self.deprecated |= other.deprecated;
        self.routes |= other.routes;
    }
}

/// Result returned by [`Interface::poll_ingress_single`].
///
/// This contains information on whether a packet was processed or not,
/// and whether it might've affected socket states.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum PollIngressSingleResult {
    /// No packet was processed. You don't need to call [`Interface::poll_ingress_single`]
    /// again, until more packets arrive.
    ///
    /// Socket state is guaranteed to not have changed.
    None,
    /// A packet was processed.
    ///
    /// There may be more packets in the device's RX queue, so you should call [`Interface::poll_ingress_single`] again.
    ///
    /// Socket state is guaranteed to not have changed.
    PacketProcessed,
    /// A packet was processed, which might have caused socket state to change.
    ///
    /// There may be more packets in the device's RX queue, so you should call [`Interface::poll_ingress_single`] again.
    ///
    /// You should check the state of sockets again for received data or completion of operations.
    SocketStateChanged,
}

/// A network interface.
pub struct Interface {
    pub(crate) inner: InterfaceInner,
    fragments: FragmentsBuffer,
    fragmenter: Fragmenter,
    /// Where the next egress pass starts; see [`Interface::socket_egress`].
    egress_cursor: u64,
    /// A refused socket owns the next shared TX slot and is first at `egress_cursor`.
    socket_refused: bool,
    /// `poll_egress` stopped early because the device had no TX token available.
    egress_exhausted: bool,
    /// The pass's iteration order, kept to reuse its allocation.
    egress_order: alloc::vec::Vec<u64>,
}

/// The device independent part of an Ethernet network interface.
///
/// Separating the device from the data required for processing and dispatching makes
/// it possible to borrow them independently. For example, the tx and rx tokens borrow
/// the `device` mutably until they're used, which makes it impossible to call other
/// methods on the `Interface` in this time (since its `device` field is borrowed
/// exclusively). However, it is still possible to call methods on its `inner` field.
pub struct InterfaceInner {
    caps: DeviceCapabilities,
    now: Instant,
    rand: Rand,

    #[cfg(feature = "medium-ethernet")]
    neighbor_cache: NeighborCache,
    /// A neighbor or local address changed; socket poll caches must refresh.
    neighbor_learned: bool,
    hardware_addr: HardwareAddress,
    #[cfg(feature = "proto-ipv4-fragmentation")]
    ipv4_fragment_ids: ipv4::Ipv4FragmentIds,
    /// Grows to hold whatever the owner configures; the owner's own config
    /// bounds it, not this crate. SLAAC's inflow is bounded on its side.
    ip_addrs: Vec<IpCidr>,
    any_ip: bool,
    ipv6_autoconf_changes: Ipv6AutoconfChanges,
    #[cfg(all(feature = "proto-ipv6", feature = "medium-ethernet"))]
    addr_unassigned: bool,
    #[cfg(all(feature = "proto-ipv6", feature = "medium-ethernet"))]
    ipv6_dad: ipv6::Ipv6Dad,
    #[cfg(feature = "proto-ipv6-slaac")]
    slaac_enabled: bool,
    #[cfg(feature = "proto-ipv6-slaac")]
    slaac: Slaac,
    #[cfg(feature = "proto-ipv6-slaac")]
    slaac_updated: Instant,
    #[cfg(feature = "proto-ipv6-slaac")]
    slaac_synced: bool,
    routes: Routes,

    auto_icmp_echo_reply: bool,
    discovery_silent_time: Duration,

    #[cfg(feature = "medium-ethernet")]
    neighbor_solicit_limiter: rate_limit::TokenBucket,
    #[cfg(feature = "medium-ethernet")]
    neighbor_solicit_reserve: u32,
    #[cfg(feature = "medium-ethernet")]
    neighbor_solicit_suppressed: u64,

    /// Received TCP and UDP segments dropped because their checksum did not
    /// verify, since the last [`Interface::take_rx_csum_failed`]. Frames the
    /// device vouched for are not verified, so they cannot land here.
    rx_csum_failed: u64,

    /// Fragmentation, reassembly, and PMTU events since the last stats drain.
    ip_packet_stats: IpPacketStats,

    /// Limits automatically generated ICMP error replies, from
    /// [`Config::icmp_error_rate_limit`].
    icmp_error_limiter: rate_limit::TokenBucket,

    /// ICMP error replies the bucket above suppressed, since the last
    /// [`Interface::take_icmp_error_suppressed`].
    icmp_error_suppressed: u64,

    /// Neighbor mappings an unsolicited packet offered while the cache was
    /// full, since the last [`Interface::take_neighbor_admission_refused`].
    /// Such a packet may not displace an entry, so the mapping is not learned.
    #[cfg(feature = "medium-ethernet")]
    neighbor_admission_refused: u64,

    /// UDP datagrams discarded because no owned source address, route, or
    /// next-hop neighbor was available, since the last stats drain.
    #[cfg(feature = "socket-udp")]
    udp_tx_unreachable_drops: u64,

    /// Passive Listen -> SynReceived transitions since the last stats drain.
    #[cfg(feature = "socket-tcp")]
    tcp_half_open_total: u64,

    /// Connection requests that drew the reset path because nothing was
    /// listening for them, since the last
    /// [`Interface::take_tcp_syn_rst_unmatched`]. When the reflector's bucket
    /// is dry the reset itself is suppressed and counted again under
    /// [`InterfaceInner::tcp_rst_suppressed`].
    #[cfg(feature = "socket-tcp")]
    tcp_syn_rst_unmatched: u64,

    /// Limits the resets sent for segments no socket owns, from
    /// [`Config::tcp_rst_rate_limit`].
    #[cfg(feature = "socket-tcp")]
    tcp_rst_limiter: rate_limit::TokenBucket,

    /// Reflector resets the bucket above suppressed, since the last
    /// [`Interface::take_tcp_rst_suppressed`].
    #[cfg(feature = "socket-tcp")]
    tcp_rst_suppressed: u64,

    /// Limits the cookie SYN|ACKs, from [`Config::tcp_cookie_rate_limit`].
    #[cfg(feature = "socket-tcp")]
    tcp_cookie_limiter: rate_limit::TokenBucket,

    /// Cookie SYN|ACKs the bucket above suppressed, since the last
    /// [`Interface::take_tcp_syn_cookies_suppressed`].
    #[cfg(feature = "socket-tcp")]
    tcp_syn_cookies_suppressed: u64,

    /// Keys [`InterfaceInner::tcp_isn`], from [`Config::tcp_isn_key`].
    #[cfg(feature = "socket-tcp")]
    tcp_isn_key: SipHasher24,

    /// Keys the SYN cookies minted by `ListenTable`, from
    /// [`Config::tcp_cookie_key`].
    #[cfg(feature = "socket-tcp")]
    tcp_cookie_key: SipHasher24,

    /// The RFC 7323 timestamp clock for segments emitted without a socket
    /// (`ListenTable` `SYN|ACK`s and cookie `SYN|ACK`s). `None` disables
    /// timestamps on passive handshakes.
    #[cfg(feature = "socket-tcp")]
    tsval_generator: Option<TcpTimestampGenerator>,

    /// Cookie SYN|ACKs sent, since the last
    /// [`Interface::take_tcp_syn_cookies_sent`].
    #[cfg(feature = "socket-tcp")]
    tcp_syn_cookies_sent: u64,

    /// Verified SYN cookies promoted to `Established` sockets, since the last
    /// [`Interface::take_tcp_syn_cookies_accepted`].
    #[cfg(feature = "socket-tcp")]
    tcp_syn_cookies_accepted: u64,

    /// Unmatched ACKs at cookie-verifying endpoints that failed validation,
    /// since the last [`Interface::take_tcp_syn_cookies_rejected`].
    #[cfg(feature = "socket-tcp")]
    tcp_syn_cookies_rejected: u64,

    /// Verified restorations lost to allocation failure, since the last
    /// [`Interface::take_tcp_cookie_restores_dropped`].
    #[cfg(feature = "socket-tcp")]
    tcp_cookie_restores_dropped: u64,

    /// Completed passive 3WHS handshakes reset because the unpopped accept
    /// budget was full, since the last [`Interface::take_tcp_accept_overflow`].
    #[cfg(feature = "socket-tcp")]
    tcp_accept_overflow: u64,

    /// Passive 3WHS promotions that failed floor-ring allocation on OOM, since
    /// the last [`Interface::take_tcp_passive_alloc_failed`].
    #[cfg(feature = "socket-tcp")]
    tcp_passive_alloc_failed: u64,

    /// Queued synchronous abort RSTs dropped due to outbox overflow or
    /// terminal egress failure, since the last [`Interface::take_tcp_abort_failed`].
    #[cfg(feature = "socket-tcp")]
    tcp_abort_failed: u64,

    /// Fixed-capacity FIFO outbox of deferred TCP resets.
    #[cfg(feature = "socket-tcp")]
    rst_outbox: tcp::RstOutbox,

    /// Per-interface TCP listener registry and lightweight `SYN-RECEIVED` table.
    #[cfg(feature = "socket-tcp")]
    listen_table: listen::ListenTable,

    /// Compact per-interface `TIME-WAIT` table taking over wire handling once
    /// a TCP socket completes its close handshake.
    #[cfg(feature = "socket-tcp")]
    time_wait: time_wait::TimeWaitTable,
    /// Pending `TIME-WAIT` ACKs need reconciliation after neighbor or address updates.
    #[cfg(feature = "socket-tcp")]
    time_wait_reconcile_needed: bool,

    /// From [`Config::loopback`].
    #[cfg(any(feature = "proto-ipv4", feature = "proto-ipv6"))]
    loopback: bool,

    /// Frames dropped because a loopback address arrived on an interface that
    /// is not [`Config::loopback`], since the last
    /// [`Interface::take_rx_loopback_dropped`].
    #[cfg(any(feature = "proto-ipv4", feature = "proto-ipv6"))]
    rx_loopback_dropped: u64,

    ingress_reply: IngressReply,
}

// A TX token allows an attempt. Only successful dispatch commits a socket's
// or TIME-WAIT entry's response, since buffer OOM or neighbor discovery can
// block it.
enum IngressReply {
    Unavailable,
    Available,
    #[cfg(feature = "socket-tcp")]
    Tcp(
        crate::iface::SocketHandle,
        crate::wire::TcpControl,
        crate::socket::tcp::WireSackRanges,
    ),
    #[cfg(feature = "socket-tcp")]
    TimeWaitAck(u32),
}

/// Configuration structure used for creating a network interface.
#[non_exhaustive]
pub struct Config {
    /// Random seed.
    ///
    /// It is strongly recommended that the random seed is different on each boot,
    /// to avoid problems with TCP port/sequence collisions.
    ///
    /// The seed doesn't have to be cryptographically secure.
    pub random_seed: u64,

    /// Key for assigning IPv4 fragment identifiers to tuple buckets.
    ///
    /// Draw this independently from the platform entropy source for every
    /// interface. Tests may use a fixed value for deterministic identifiers.
    #[cfg(feature = "proto-ipv4-fragmentation")]
    pub ipv4_fragment_id_key: [u8; 16],

    /// Key for the TCP initial sequence number hash (RFC 6528).
    ///
    /// Unlike [`Config::random_seed`], this one does have to be unpredictable
    /// and must not be derived from that seed: a peer who learns it can compute
    /// the sequence numbers of connections between two other machines, which is
    /// the whole of what the hash defends against. Draw it from the platform's
    /// entropy source, once per interface.
    #[cfg(feature = "socket-tcp")]
    pub tcp_isn_key: [u8; 16],

    /// Key for the SYN-cookie hash. As unpredictable as
    /// [`Config::tcp_isn_key`] and drawn independently of it: a peer must
    /// not learn one keyed hash from outputs of the other.
    #[cfg(feature = "socket-tcp")]
    pub tcp_cookie_key: [u8; 16],

    /// Token-bucket rate, per second, for automatically generated ICMP errors;
    /// zero (the default) leaves them unlimited. Echo replies are exempt. A
    /// suppressed error leaves the triggering packet unanswered.
    pub icmp_error_rate_limit: u32,

    /// Token-bucket rate, per second, for the resets answering segments no
    /// socket owns; zero (the default) leaves them unlimited. Every such
    /// reset is one reply per unsolicited segment, so without a bound a peer
    /// spraying segments from spoofed sources turns this interface into a
    /// reset reflector aimed at whoever the sources name. A suppressed reset
    /// costs a real peer one retransmission round, not the connection.
    #[cfg(feature = "socket-tcp")]
    pub tcp_rst_rate_limit: u32,

    /// The same bound for cookie SYN|ACKs, separate because the two answer
    /// opposite populations: resets go where nothing listens, cookies where a
    /// flooded listener does -- and a flood must not spend the resets'
    /// budget, nor the reverse. Zero (the default) is unlimited.
    #[cfg(feature = "socket-tcp")]
    pub tcp_cookie_rate_limit: u32,

    /// Fixed capacity of the per-interface TCP `TIME-WAIT` table (defaults to
    /// [`crate::config::DEFAULT_TIME_WAIT_CAPACITY`]).
    #[cfg(feature = "socket-tcp")]
    pub time_wait_capacity: usize,

    /// Global cap on half-open `SYN-RECEIVED` entries in [`Interface`]'s
    /// `ListenTable` before SYN cookies engage (defaults to
    /// [`crate::config::TCP_MAX_HALF_OPEN_GLOBAL`]).
    #[cfg(feature = "socket-tcp")]
    pub tcp_max_half_open_global: usize,

    /// Per-listener cap on half-open `SYN-RECEIVED` entries before SYN cookies
    /// engage for that listener (defaults to
    /// [`crate::config::TCP_MAX_HALF_OPEN_PER_LISTENER`]).
    #[cfg(feature = "socket-tcp")]
    pub tcp_max_half_open_per_listener: usize,

    /// Initial global cap on unpopped promoted passive TCP sockets queued in
    /// [`Interface`]'s `ListenTable` (defaults to
    /// [`crate::config::TCP_MAX_HALF_OPEN_GLOBAL`]).
    #[cfg(feature = "socket-tcp")]
    pub tcp_max_backlog_global: usize,

    /// Initial per-listener cap on unpopped promoted passive TCP sockets queued
    /// in [`Interface`]'s `ListenTable` (defaults to
    /// [`crate::config::TCP_MAX_HALF_OPEN_PER_LISTENER`]).
    #[cfg(feature = "socket-tcp")]
    pub tcp_max_backlog_per_listener: usize,

    /// Set the Hardware address the interface will use.
    ///
    /// # Panics
    /// Creating the interface panics if the address is not unicast.
    pub hardware_addr: HardwareAddress,

    /// Enable stateless address autoconfiguration on the interface.
    #[cfg(feature = "proto-ipv6")]
    pub slaac: bool,

    /// This interface is a loopback interface: everything it carries stays on
    /// this machine.
    ///
    /// IPv4 127/8 and IPv6 ::1 mean "this machine" and nothing else, so on any
    /// other interface such an address is either spoofed or misrouted, and
    /// ingress drops it. The default is `false`, which is the checked
    /// direction: an interface that never says what it is gets the check, not
    /// the exemption.
    #[cfg(any(feature = "proto-ipv4", feature = "proto-ipv6"))]
    pub loopback: bool,

    /// Reply to ICMP echo requests addressed to this interface.
    pub auto_icmp_echo_reply: bool,

    /// Minimum delay between neighbor discovery requests for one destination.
    /// A destination that never answers therefore costs one request per delay
    /// and does not delay discovery of any other address.
    pub discovery_silent_time: Duration,

    /// Aggregate neighbor solicitations permitted per second. The bucket can
    /// burst up to one second's allowance; zero leaves discovery unlimited.
    #[cfg(feature = "medium-ethernet")]
    pub neighbor_solicit_rate_limit: u32,

    /// Tokens inside the aggregate allowance reserved for locally initiated
    /// and established socket traffic. Values above the rate are clamped.
    #[cfg(feature = "medium-ethernet")]
    pub neighbor_solicit_reserve: u32,
}

impl Config {
    pub(crate) const DEFAULT_DISCOVERY_SILENT_TIME: Duration = Duration::from_millis(1_000);

    pub fn new(hardware_addr: HardwareAddress) -> Self {
        Config {
            random_seed: 0,
            #[cfg(feature = "proto-ipv4-fragmentation")]
            ipv4_fragment_id_key: [0; 16],
            #[cfg(feature = "socket-tcp")]
            tcp_isn_key: [0; 16],
            #[cfg(feature = "socket-tcp")]
            tcp_cookie_key: [0; 16],
            icmp_error_rate_limit: 0,
            #[cfg(feature = "socket-tcp")]
            tcp_rst_rate_limit: 0,
            #[cfg(feature = "socket-tcp")]
            tcp_cookie_rate_limit: 0,
            #[cfg(feature = "socket-tcp")]
            time_wait_capacity: crate::config::DEFAULT_TIME_WAIT_CAPACITY,
            #[cfg(feature = "socket-tcp")]
            tcp_max_half_open_global: crate::config::TCP_MAX_HALF_OPEN_GLOBAL,
            #[cfg(feature = "socket-tcp")]
            tcp_max_half_open_per_listener: crate::config::TCP_MAX_HALF_OPEN_PER_LISTENER,
            #[cfg(feature = "socket-tcp")]
            tcp_max_backlog_global: crate::config::TCP_MAX_HALF_OPEN_GLOBAL,
            #[cfg(feature = "socket-tcp")]
            tcp_max_backlog_per_listener: crate::config::TCP_MAX_HALF_OPEN_PER_LISTENER,
            hardware_addr,
            #[cfg(feature = "proto-ipv6")]
            slaac: false,
            #[cfg(any(feature = "proto-ipv4", feature = "proto-ipv6"))]
            loopback: false,
            auto_icmp_echo_reply: false,
            discovery_silent_time: Self::DEFAULT_DISCOVERY_SILENT_TIME,
            #[cfg(feature = "medium-ethernet")]
            neighbor_solicit_rate_limit: 0,
            #[cfg(feature = "medium-ethernet")]
            neighbor_solicit_reserve: 0,
        }
    }
}

impl Interface {
    /// Create a network interface using the previously provided configuration.
    ///
    /// # Panics
    /// This function panics if [`Config::hardware_addr`] does not match the
    /// medium of the device, or if interface tables cannot be allocated.
    pub fn new(config: Config, device: &mut (impl Device + ?Sized), now: Instant) -> Self {
        Self::try_new(config, device, now).expect("cannot allocate network interface")
    }

    /// Fallibly create a network interface using the previously provided configuration.
    ///
    /// Returns `None` if interface tables or staging buffers cannot be allocated.
    ///
    /// # Panics
    /// This function panics if [`Config::hardware_addr`] does not match the
    /// medium of the device.
    pub fn try_new(
        config: Config,
        device: &mut (impl Device + ?Sized),
        now: Instant,
    ) -> Option<Self> {
        let caps = device.capabilities();
        assert_eq!(
            config.hardware_addr.medium(),
            caps.medium,
            "The hardware address does not match the medium of the interface."
        );

        let fragmenter = Fragmenter::try_new()?;
        #[cfg(feature = "socket-tcp")]
        let listen_table = listen::ListenTable::try_new(
            config.tcp_max_half_open_global,
            config.tcp_max_half_open_per_listener,
            config.tcp_max_backlog_global,
            config.tcp_max_backlog_per_listener,
        )?;
        #[cfg(feature = "socket-tcp")]
        let time_wait = time_wait::TimeWaitTable::try_new(config.time_wait_capacity)?;

        let rand = Rand::new(config.random_seed);

        #[allow(unused_mut)]
        let mut routes = Routes::new();
        #[cfg(feature = "proto-ipv6")]
        if !ipv6_device_eligible(&caps) {
            routes.disable_ipv6();
        }
        #[cfg(feature = "proto-ipv6-slaac")]
        let slaac_enabled = config.slaac && ipv6_dad_eligible(&caps);

        Some(Interface {
            fragments: FragmentsBuffer {
                #[cfg(feature = "_proto-fragmentation")]
                assembler: PacketAssemblerSet::new(),
                #[cfg(feature = "_proto-fragmentation")]
                reassembly_timeout: Duration::from_secs(60),
            },
            fragmenter,
            egress_cursor: 0,
            socket_refused: false,
            egress_exhausted: false,
            egress_order: Vec::new(),
            inner: InterfaceInner {
                now,
                caps,
                hardware_addr: config.hardware_addr,
                ip_addrs: Vec::new(),
                any_ip: false,
                ipv6_autoconf_changes: Ipv6AutoconfChanges::default(),
                #[cfg(all(feature = "proto-ipv6", feature = "medium-ethernet"))]
                addr_unassigned: false,
                #[cfg(all(feature = "proto-ipv6", feature = "medium-ethernet"))]
                ipv6_dad: ipv6::Ipv6Dad::new(),
                routes,
                #[cfg(feature = "medium-ethernet")]
                neighbor_cache: NeighborCache::new(),
                neighbor_learned: false,
                #[cfg(feature = "proto-ipv4-fragmentation")]
                ipv4_fragment_ids: ipv4::Ipv4FragmentIds::new(config.ipv4_fragment_id_key),
                #[cfg(feature = "proto-ipv6-slaac")]
                slaac_enabled,
                #[cfg(feature = "proto-ipv6-slaac")]
                slaac: Slaac::new(),
                #[cfg(feature = "proto-ipv6-slaac")]
                slaac_updated: Instant::from_millis(0),
                #[cfg(feature = "proto-ipv6-slaac")]
                slaac_synced: false,
                rand,
                auto_icmp_echo_reply: config.auto_icmp_echo_reply,
                discovery_silent_time: config.discovery_silent_time,
                #[cfg(feature = "medium-ethernet")]
                neighbor_solicit_limiter: rate_limit::TokenBucket::new(
                    config.neighbor_solicit_rate_limit,
                    now,
                ),
                #[cfg(feature = "medium-ethernet")]
                neighbor_solicit_reserve: config.neighbor_solicit_reserve,
                #[cfg(feature = "medium-ethernet")]
                neighbor_solicit_suppressed: 0,
                rx_csum_failed: 0,
                ip_packet_stats: IpPacketStats::default(),
                icmp_error_limiter: rate_limit::TokenBucket::new(config.icmp_error_rate_limit, now),
                icmp_error_suppressed: 0,
                #[cfg(feature = "medium-ethernet")]
                neighbor_admission_refused: 0,
                #[cfg(feature = "socket-udp")]
                udp_tx_unreachable_drops: 0,
                #[cfg(feature = "socket-tcp")]
                tcp_half_open_total: 0,
                #[cfg(feature = "socket-tcp")]
                tcp_syn_rst_unmatched: 0,
                #[cfg(feature = "socket-tcp")]
                tcp_rst_limiter: rate_limit::TokenBucket::new(config.tcp_rst_rate_limit, now),
                #[cfg(feature = "socket-tcp")]
                tcp_rst_suppressed: 0,
                #[cfg(feature = "socket-tcp")]
                tcp_cookie_limiter: rate_limit::TokenBucket::new(config.tcp_cookie_rate_limit, now),
                #[cfg(feature = "socket-tcp")]
                tcp_syn_cookies_suppressed: 0,
                #[cfg(feature = "socket-tcp")]
                tcp_isn_key: SipHasher24::new(config.tcp_isn_key),
                #[cfg(feature = "socket-tcp")]
                tcp_cookie_key: SipHasher24::new(config.tcp_cookie_key),
                #[cfg(feature = "socket-tcp")]
                tsval_generator: None,
                #[cfg(feature = "socket-tcp")]
                tcp_syn_cookies_sent: 0,
                #[cfg(feature = "socket-tcp")]
                tcp_syn_cookies_accepted: 0,
                #[cfg(feature = "socket-tcp")]
                tcp_syn_cookies_rejected: 0,
                #[cfg(feature = "socket-tcp")]
                tcp_cookie_restores_dropped: 0,
                #[cfg(feature = "socket-tcp")]
                tcp_accept_overflow: 0,
                #[cfg(feature = "socket-tcp")]
                tcp_passive_alloc_failed: 0,
                #[cfg(feature = "socket-tcp")]
                tcp_abort_failed: 0,
                #[cfg(feature = "socket-tcp")]
                rst_outbox: tcp::RstOutbox::new(),
                #[cfg(feature = "socket-tcp")]
                listen_table,
                #[cfg(feature = "socket-tcp")]
                time_wait,
                #[cfg(feature = "socket-tcp")]
                time_wait_reconcile_needed: false,
                #[cfg(any(feature = "proto-ipv4", feature = "proto-ipv6"))]
                loopback: config.loopback,
                #[cfg(any(feature = "proto-ipv4", feature = "proto-ipv6"))]
                rx_loopback_dropped: 0,
                ingress_reply: IngressReply::Available,
            },
        })
    }

    /// Received TCP and UDP segments dropped because their checksum did not
    /// verify. Reading the count clears it, so the caller accumulates.
    pub fn take_rx_csum_failed(&mut self) -> u64 {
        core::mem::take(&mut self.inner.rx_csum_failed)
    }

    /// Fragmentation, reassembly, and PMTU events. Reading clears the counters.
    pub fn take_ip_packet_stats(&mut self) -> IpPacketStats {
        core::mem::take(&mut self.inner.ip_packet_stats)
    }

    /// Post-DAD IPv6 address, CIDR, deprecation, and route changes since the last drain.
    pub fn take_ipv6_autoconf_changes(&mut self) -> Ipv6AutoconfChanges {
        let mut changes = core::mem::take(&mut self.inner.ipv6_autoconf_changes);
        changes.routes |= self.inner.routes.take_ipv6_changed();
        changes
    }

    /// Whether SLAAC processed a Router Advertisement or synchronized prefix/route
    /// state since the last drain, including unchanged lifetime renewals.
    #[cfg(feature = "proto-ipv6-slaac")]
    pub fn take_slaac_synced(&mut self) -> bool {
        core::mem::take(&mut self.inner.slaac_synced)
    }

    /// ICMP error replies [`Config::icmp_error_rate_limit`] suppressed.
    /// Reading the count clears it, so the caller accumulates.
    pub fn take_icmp_error_suppressed(&mut self) -> u64 {
        core::mem::take(&mut self.inner.icmp_error_suppressed)
    }

    /// Frames dropped because a loopback address arrived on an interface that
    /// is not [`Config::loopback`]. Reading the count clears it, so the caller
    /// accumulates.
    #[cfg(any(feature = "proto-ipv4", feature = "proto-ipv6"))]
    pub fn take_rx_loopback_dropped(&mut self) -> u64 {
        core::mem::take(&mut self.inner.rx_loopback_dropped)
    }

    /// Neighbor mappings refused because an unsolicited packet -- an ARP
    /// request or a neighbor solicitation -- offered one while the cache was
    /// full. Reading the count clears it, so the caller accumulates.
    #[cfg(feature = "medium-ethernet")]
    pub fn take_neighbor_admission_refused(&mut self) -> u64 {
        core::mem::take(&mut self.inner.neighbor_admission_refused)
    }

    /// Neighbor solicitations suppressed by the aggregate interface limit.
    /// Reading clears the count, so the caller accumulates.
    #[cfg(feature = "medium-ethernet")]
    pub fn take_neighbor_solicit_suppressed(&mut self) -> u64 {
        core::mem::take(&mut self.inner.neighbor_solicit_suppressed)
    }

    /// UDP datagrams discarded after terminal egress failure. Reading clears
    /// the count, so the caller accumulates.
    #[cfg(feature = "socket-udp")]
    pub fn take_udp_tx_unreachable_drops(&mut self) -> u64 {
        core::mem::take(&mut self.inner.udp_tx_unreachable_drops)
    }

    /// Passive sockets that entered SynReceived, even if they left it before
    /// the caller observed their state. Reading the count clears it.
    #[cfg(feature = "socket-tcp")]
    pub fn take_tcp_half_open_total(&mut self) -> u64 {
        core::mem::take(&mut self.inner.tcp_half_open_total)
    }

    /// Connection requests reset because nothing was listening for them.
    /// Reading the count clears it, so the caller accumulates.
    #[cfg(feature = "socket-tcp")]
    pub fn take_tcp_syn_rst_unmatched(&mut self) -> u64 {
        core::mem::take(&mut self.inner.tcp_syn_rst_unmatched)
    }

    /// Resets [`Config::tcp_rst_rate_limit`] suppressed: the offending
    /// segment was dropped unanswered instead. Reading the count clears it.
    #[cfg(feature = "socket-tcp")]
    pub fn take_tcp_rst_suppressed(&mut self) -> u64 {
        core::mem::take(&mut self.inner.tcp_rst_suppressed)
    }

    /// Cookie SYN|ACKs [`Config::tcp_cookie_rate_limit`] suppressed: the
    /// request was dropped for the peer to retransmit. Reading the count clears it.
    #[cfg(feature = "socket-tcp")]
    pub fn take_tcp_syn_cookies_suppressed(&mut self) -> u64 {
        core::mem::take(&mut self.inner.tcp_syn_cookies_suppressed)
    }

    /// Install the TCP timestamp clock used for `ListenTable` passive
    /// handshakes (`SynRequest`s and SYN cookies). Without it passive
    /// handshakes carry no timestamps.
    #[cfg(feature = "socket-tcp")]
    pub fn set_tsval_generator(&mut self, generator: Option<TcpTimestampGenerator>) {
        self.inner.tsval_generator = generator;
    }

    /// Abort the TCP socket `handle`, queuing any owed `RST` in the interface's
    /// fixed-capacity outbox, and remove it from `sockets` synchronously.
    ///
    /// Returns `true` if a reset was queued for transmission.
    ///
    /// # Panics
    /// Panics if `handle` does not refer to a live TCP socket in `sockets`.
    #[cfg(feature = "socket-tcp")]
    pub fn tcp_abort_and_remove(
        &mut self,
        sockets: &mut SocketSet,
        handle: crate::iface::SocketHandle,
    ) -> bool {
        let Socket::Tcp(mut socket) = sockets.remove(handle) else {
            panic!("handle does not refer to a TCP socket");
        };
        let _ = self.inner.listen_table.remove_accepted(handle);
        let rst = socket.take_abort_rst();
        self.inner.queue_abort_rst(rst)
    }

    /// Try to close TCP socket `handle` as a netstack-owned closing orphan
    /// bounded by `deadline`, fallibly appending `tail` slices in order onto
    /// its transmit buffer.
    ///
    /// Returns `true` after updating `sockets`'s demux index if `handle`
    /// transitioned cleanly, or `false` leaving `handle` un-aborted in
    /// `sockets` if overflow or OOM prevented growing its transmit buffer.
    ///
    /// # Panics
    /// Panics if `handle` does not refer to a live TCP socket in `sockets`.
    #[cfg(feature = "socket-tcp")]
    #[must_use]
    pub fn try_tcp_close_orphaned_slices<'a, I>(
        &mut self,
        sockets: &mut SocketSet,
        handle: crate::iface::SocketHandle,
        tail: I,
        deadline: Instant,
    ) -> bool
    where
        I: IntoIterator<Item = &'a [u8]>,
        I::IntoIter: Clone,
    {
        if sockets
            .get_mut::<crate::socket::tcp::Socket>(handle)
            .close_orphaned_slices(tail, deadline)
        {
            sockets.sync_demux(handle);
            true
        } else {
            false
        }
    }

    /// Close TCP socket `handle` as a netstack-owned closing orphan bounded by
    /// `deadline`, fallibly appending `tail` onto its transmit buffer.
    ///
    /// Returns `true` if `handle` remains in `sockets` as an orphan (or was
    /// already closed/TIME-WAIT/unsynchronized), or `false` if OOM prevented
    /// appending `tail` — in which case `handle` has already been aborted into
    /// `RstOutbox` and removed from `sockets`.
    ///
    /// # Panics
    /// Panics if `handle` does not refer to a live TCP socket in `sockets`.
    #[cfg(feature = "socket-tcp")]
    pub fn tcp_close_orphaned(
        &mut self,
        sockets: &mut SocketSet,
        handle: crate::iface::SocketHandle,
        tail: &[u8],
        deadline: Instant,
    ) -> bool {
        if self.try_tcp_close_orphaned_slices(sockets, handle, core::iter::once(tail), deadline) {
            true
        } else {
            let _ = self.tcp_abort_and_remove(sockets, handle);
            false
        }
    }

    /// Synchronous abort resets dropped because the outbox was full or egress
    /// dispatch failed. Reading the count clears it, so the caller accumulates.
    #[cfg(feature = "socket-tcp")]
    pub fn take_tcp_abort_failed(&mut self) -> u64 {
        core::mem::take(&mut self.inner.tcp_abort_failed)
    }

    /// Whether `(local, remote)` is currently reserved in the interface's
    /// `TIME-WAIT` table.
    #[cfg(feature = "socket-tcp")]
    pub fn has_time_wait_tuple(&self, local: IpEndpoint, remote: IpEndpoint) -> bool {
        self.inner.has_time_wait_tuple(local, remote)
    }

    /// Whether any active `TIME-WAIT` entry on this interface uses local `port`.
    #[cfg(feature = "socket-tcp")]
    pub fn has_time_wait_local_port(&self, port: u16) -> bool {
        self.inner.time_wait.contains_local_port(port)
    }

    /// Iterate all active entries in the interface's `TIME-WAIT` table (FIFO order).
    #[cfg(feature = "socket-tcp")]
    pub fn time_wait_entries(&self) -> impl Iterator<Item = TimeWaitInfo> + '_ {
        self.time_wait_entries_at(self.inner.now)
    }

    /// Iterate entries in the interface's `TIME-WAIT` table not yet expired at `now` (FIFO order).
    #[cfg(feature = "socket-tcp")]
    pub fn time_wait_entries_at(&self, now: Instant) -> impl Iterator<Item = TimeWaitInfo> + '_ {
        self.inner.time_wait.iter_at(now)
    }

    /// Evict the `TIME-WAIT` entry originating from socket `id`, if present,
    /// without emitting an `RST` (for explicit `SO_LINGER(0)` / device teardown).
    #[cfg(feature = "socket-tcp")]
    pub fn remove_time_wait_by_id(&mut self, id: u64) -> bool {
        self.inner.time_wait.remove_by_id(id)
    }

    /// Cookie SYN|ACKs sent. Reading the count clears it, so the caller
    /// accumulates.
    #[cfg(feature = "socket-tcp")]
    pub fn take_tcp_syn_cookies_sent(&mut self) -> u64 {
        core::mem::take(&mut self.inner.tcp_syn_cookies_sent)
    }

    /// Verified SYN cookies promoted to `Established` sockets in `ListenTable`.
    /// Reading the count clears it, so the caller accumulates.
    #[cfg(feature = "socket-tcp")]
    pub fn take_tcp_syn_cookies_accepted(&mut self) -> u64 {
        core::mem::take(&mut self.inner.tcp_syn_cookies_accepted)
    }

    /// Register a TCP listener endpoint on this interface's `ListenTable`.
    ///
    /// Exact `(Some(addr), port)` registrations outrank wildcard `(None, port)`
    /// registrations on the same port.
    #[cfg(feature = "socket-tcp")]
    pub fn tcp_listen<T: Into<IpListenEndpoint>>(
        &mut self,
        listener_id: u64,
        endpoint: T,
        config: TcpListenConfig,
    ) -> Result<(), crate::socket::tcp::ListenError> {
        self.inner
            .listen_table
            .register(listener_id, endpoint.into(), config)
    }

    /// Unregister a single TCP listener `endpoint` and purge any pending
    /// half-open `SynRequest`s owned by it.
    #[cfg(feature = "socket-tcp")]
    pub fn tcp_unlisten_endpoint<T: Into<IpListenEndpoint>>(&mut self, endpoint: T) -> bool {
        self.inner.listen_table.unregister_endpoint(endpoint.into())
    }

    /// Unregister every endpoint belonging to `listener_id` and purge any
    /// pending half-open `SynRequest`s owned by it.
    #[cfg(feature = "socket-tcp")]
    pub fn tcp_unlisten(&mut self, listener_id: u64) -> bool {
        self.inner.listen_table.unregister_listener(listener_id)
    }

    /// Update the passive-open socket configuration for all endpoints owned by
    /// `listener_id`.
    #[cfg(feature = "socket-tcp")]
    pub fn tcp_update_listen_config(&mut self, listener_id: u64, config: TcpListenConfig) -> bool {
        self.inner.listen_table.update_config(listener_id, config)
    }

    /// Whether any listener on this interface is bound to local `port`.
    #[cfg(feature = "socket-tcp")]
    pub fn has_listen_local_port(&self, port: u16) -> bool {
        self.inner.listen_table.has_listen_local_port(port)
    }

    /// Whether `(local, remote)` is currently reserved by a half-open
    /// `SynRequest` in this interface's `ListenTable`.
    #[cfg(feature = "socket-tcp")]
    pub fn has_syn_request_tuple(&self, local: IpEndpoint, remote: IpEndpoint) -> bool {
        self.inner.has_syn_request_tuple(local, remote)
    }

    /// Number of active half-open `SYN-RECEIVED` requests currently tracked in
    /// this interface's `ListenTable`.
    #[cfg(feature = "socket-tcp")]
    pub fn tcp_half_open_len(&self) -> usize {
        self.inner.listen_table.half_open_len()
    }

    /// Iterate active half-open `SYN-RECEIVED` requests on this interface.
    #[cfg(feature = "socket-tcp")]
    pub fn tcp_syn_requests(&self) -> impl Iterator<Item = SynRequestInfo> + '_ {
        self.tcp_syn_requests_at(self.inner.now)
    }

    /// Iterate half-open `SYN-RECEIVED` requests on this interface not yet expired at `now`.
    #[cfg(feature = "socket-tcp")]
    pub fn tcp_syn_requests_at(&self, now: Instant) -> impl Iterator<Item = SynRequestInfo> + '_ {
        self.inner.listen_table.syn_requests_at(now)
    }

    /// Dynamically update the global shared-backlog bound on unpopped promoted
    /// TCP connections queued in this interface's `ListenTable`.
    #[cfg(feature = "socket-tcp")]
    pub fn set_tcp_accept_budget_global(&mut self, budget: usize) {
        self.inner.listen_table.set_accept_budget_global(budget);
    }

    /// Dynamically update the shared-backlog bound on unpopped promoted TCP
    /// connections queued for `listener_id` (with zero local waiting accepts).
    #[cfg(feature = "socket-tcp")]
    pub fn set_tcp_listener_accept_budget(&mut self, listener_id: u64, budget: usize) {
        self.set_tcp_listener_accept_budgets(listener_id, 0, budget);
    }

    /// Dynamically update `listener_id`'s local waiting-accept count and
    /// shared-backlog bound in this interface's `ListenTable`.
    #[cfg(feature = "socket-tcp")]
    pub fn set_tcp_listener_accept_budgets(
        &mut self,
        listener_id: u64,
        waiting_accepts: usize,
        accept_budget: usize,
    ) {
        self.inner.listen_table.set_listener_accept_budgets(
            listener_id,
            waiting_accepts,
            accept_budget,
        );
    }

    /// Pop the next passive connection promoted into `SocketSet` by
    /// `ListenTable`.
    #[cfg(feature = "socket-tcp")]
    pub fn pop_tcp_accepted(&mut self) -> Option<TcpAccepted> {
        self.inner.listen_table.pop_accepted()
    }

    /// Whether [`Interface::pop_tcp_accepted`] has pending accepted sockets.
    #[cfg(feature = "socket-tcp")]
    pub fn has_tcp_accepted(&self) -> bool {
        self.inner.listen_table.has_accepted()
    }

    /// Unmatched ACKs at cookie-verifying endpoints that failed validation
    /// -- a forged or expired cookie, or a timestamp echo that did not
    /// decode -- and were reset. Reading the count clears it.
    #[cfg(feature = "socket-tcp")]
    pub fn take_tcp_syn_cookies_rejected(&mut self) -> u64 {
        core::mem::take(&mut self.inner.tcp_syn_cookies_rejected)
    }

    /// Verified cookie restorations dropped due to socket allocation failure;
    /// each cost the peer a retransmission. Reading the count clears it.
    #[cfg(feature = "socket-tcp")]
    pub fn take_tcp_cookie_restores_dropped(&mut self) -> u64 {
        core::mem::take(&mut self.inner.tcp_cookie_restores_dropped)
    }

    /// Completed passive 3WHS handshakes reset because the unpopped accept
    /// budget was full. Reading the count clears it.
    #[cfg(feature = "socket-tcp")]
    pub fn take_tcp_accept_overflow(&mut self) -> u64 {
        core::mem::take(&mut self.inner.tcp_accept_overflow)
    }

    /// Passive 3WHS promotions that failed floor-ring allocation on OOM.
    /// Reading the count clears it.
    #[cfg(feature = "socket-tcp")]
    pub fn take_tcp_passive_alloc_failed(&mut self) -> u64 {
        core::mem::take(&mut self.inner.tcp_passive_alloc_failed)
    }

    /// Get the socket context.
    ///
    /// The context is needed for some socket methods.
    pub fn context(&mut self) -> &mut InterfaceInner {
        &mut self.inner
    }

    /// Get the HardwareAddress address of the interface.
    ///
    /// # Panics
    /// This function panics if the medium is not Ethernet.
    #[cfg(feature = "medium-ethernet")]
    pub fn hardware_addr(&self) -> HardwareAddress {
        assert!(self.inner.caps.medium == Medium::Ethernet);
        self.inner.hardware_addr
    }

    /// Set the HardwareAddress address of the interface.
    ///
    /// # Panics
    /// This function panics if the address is not unicast, and if the medium is not Ethernet.
    #[cfg(feature = "medium-ethernet")]
    pub fn set_hardware_addr(&mut self, addr: HardwareAddress) {
        assert!(self.inner.caps.medium == Medium::Ethernet);
        InterfaceInner::check_hardware_addr(&addr);
        self.inner.hardware_addr = addr;
    }

    /// Get the IP addresses of the interface.
    pub fn ip_addrs(&self) -> &[IpCidr] {
        self.inner.ip_addrs.as_ref()
    }

    /// Get the first IPv4 address if present.
    #[cfg(feature = "proto-ipv4")]
    pub fn ipv4_addr(&self) -> Option<Ipv4Address> {
        self.inner.ipv4_addr()
    }

    /// Get the first IPv6 address if present.
    #[cfg(feature = "proto-ipv6")]
    pub fn ipv6_addr(&self) -> Option<Ipv6Address> {
        self.inner.ipv6_addr()
    }

    /// Get an address from the interface that could be used as source address.
    /// For IPv4, this function tries to find a registered IPv4 address in the same
    /// subnet as the destination, falling back to the first IPv4 address if none is
    /// found. For IPv6, the selection is based on RFC6724.
    pub fn get_source_address(&self, dst_addr: &IpAddress) -> Option<IpAddress> {
        self.inner.get_source_address(dst_addr)
    }

    /// Get an IPv4 source address based on a destination address. This function tries
    /// to find the first IPv4 address from the interface that is in the same subnet as
    /// the destination address. If no such address is found, the first IPv4 address
    /// from the interface is returned.
    #[cfg(feature = "proto-ipv4")]
    pub fn get_source_address_ipv4(&self, dst_addr: &Ipv4Address) -> Option<Ipv4Address> {
        self.inner.get_source_address_ipv4(dst_addr)
    }

    /// Get an address from the interface that could be used as source address. The selection is
    /// based on RFC6724.
    #[cfg(feature = "proto-ipv6")]
    pub fn get_source_address_ipv6(&self, dst_addr: &Ipv6Address) -> Ipv6Address {
        self.inner.get_source_address_ipv6(dst_addr)
    }

    /// Update the IP addresses of the interface. The table grows to hold
    /// whatever the closure pushes.
    ///
    /// # Panics
    /// This function panics if any of the addresses are not unicast.
    pub fn update_ip_addrs<F: FnOnce(&mut alloc::vec::Vec<IpCidr>)>(&mut self, f: F) {
        #[cfg(feature = "proto-ipv6")]
        let prev_v6 = {
            let v6_iter = self.inner.ip_addrs.iter().filter_map(|cidr| match cidr {
                IpCidr::Ipv6(c) => Some(*c),
                #[allow(unreachable_patterns)]
                _ => None,
            });
            let count = v6_iter.clone().count();
            let mut buf = Vec::new();
            if count == 0 || buf.try_reserve_exact(count).is_ok() {
                buf.extend(v6_iter);
                Some(buf)
            } else {
                None
            }
        };
        f(&mut self.inner.ip_addrs);
        InterfaceInner::flush_neighbor_cache(&mut self.inner);
        #[cfg(feature = "proto-ipv6")]
        if !ipv6_device_eligible(&self.inner.caps)
            && self
                .inner
                .ip_addrs
                .iter()
                .any(|cidr| matches!(cidr, IpCidr::Ipv6(_)))
        {
            self.inner
                .ip_addrs
                .retain(|cidr| !matches!(cidr, IpCidr::Ipv6(_)));
            panic!("IPv6 addresses require an interface MTU of at least 1280");
        }
        InterfaceInner::check_ip_addrs(&self.inner.ip_addrs);
        #[cfg(all(feature = "proto-ipv6", feature = "medium-ethernet"))]
        {
            self.inner.ipv6_dad.reconcile_ip_addrs(&self.inner.ip_addrs);
            self.inner.addr_unassigned = false;
        }
        #[cfg(feature = "proto-ipv6")]
        {
            let next_v6 = self.inner.ip_addrs.iter().filter_map(|cidr| match cidr {
                IpCidr::Ipv6(c) => Some(*c),
                #[allow(unreachable_patterns)]
                _ => None,
            });
            match prev_v6 {
                Some(prev) => {
                    if !prev.iter().copied().eq(next_v6.clone()) {
                        let addrs = !prev
                            .iter()
                            .map(Ipv6Cidr::address)
                            .eq(next_v6.map(|c| c.address()));
                        self.inner.ipv6_autoconf_changes.merge(Ipv6AutoconfChanges {
                            addrs,
                            cidrs: true,
                            deprecated: addrs,
                            routes: false,
                        });
                    }
                }
                None => {
                    self.inner.ipv6_autoconf_changes.merge(Ipv6AutoconfChanges {
                        addrs: true,
                        cidrs: true,
                        deprecated: true,
                        routes: false,
                    });
                }
            }
        }
        self.inner.mark_neighbor_learned();
        self.reset_stale_fragmenter();
    }

    pub(super) fn reset_stale_fragmenter(&mut self) {
        #[cfg(feature = "_proto-fragmentation")]
        if self.fragmenter.is_empty() {
            return;
        }
        // A partially emitted datagram must not retain a withdrawn source
        // after its socket and the device's queued frames have been removed.
        #[cfg(feature = "proto-ipv4-fragmentation")]
        if self.fragmenter.ip_version == Some(IpVersion::Ipv4)
            && !self.inner.has_ip_addr(self.fragmenter.ipv4.repr.src_addr)
        {
            #[cfg(feature = "socket-udp")]
            if !self.fragmenter.finished()
                && self.fragmenter.ipv4.repr.next_header == IpProtocol::Udp
            {
                self.inner.record_udp_tx_unreachable_drop();
            }
            self.fragmenter.reset();
        }
        #[cfg(feature = "proto-ipv6-fragmentation")]
        if self.fragmenter.ip_version == Some(IpVersion::Ipv6)
            && !self.inner.has_ip_addr(self.fragmenter.ipv6.repr.src_addr)
        {
            #[cfg(feature = "socket-udp")]
            if !self.fragmenter.finished()
                && self.fragmenter.ipv6.repr.next_header == IpProtocol::Udp
            {
                self.inner.record_udp_tx_unreachable_drop();
            }
            self.fragmenter.reset();
        }
    }

    /// Check whether the interface has the given IP address assigned.
    pub fn has_ip_addr<T: Into<IpAddress>>(&self, addr: T) -> bool {
        self.inner.has_ip_addr(addr)
    }

    pub fn routes(&self) -> &Routes {
        &self.inner.routes
    }

    pub fn routes_mut(&mut self) -> &mut Routes {
        &mut self.inner.routes
    }

    /// Enable or disable the AnyIP capability.
    ///
    /// AnyIP allowins packets to be received
    /// locally on IP addresses other than the interface's configured [ip_addrs].
    /// When AnyIP is enabled and a route prefix in [`routes`](Self::routes) specifies one of
    /// the interface's [`ip_addrs`](Self::ip_addrs) as its gateway, the interface will accept
    /// packets addressed to that prefix.
    pub fn set_any_ip(&mut self, any_ip: bool) {
        if self.inner.any_ip != any_ip {
            self.inner.any_ip = any_ip;
            self.inner.mark_neighbor_learned();
        }
    }

    /// Get whether AnyIP is enabled.
    ///
    /// See [`set_any_ip`](Self::set_any_ip) for details on AnyIP
    pub fn any_ip(&self) -> bool {
        self.inner.any_ip
    }

    /// Get the packet reassembly timeout.
    #[cfg(feature = "_proto-fragmentation")]
    pub fn reassembly_timeout(&self) -> Duration {
        self.fragments.reassembly_timeout
    }

    /// Set the packet reassembly timeout.
    #[cfg(feature = "_proto-fragmentation")]
    pub fn set_reassembly_timeout(&mut self, timeout: Duration) {
        if timeout > Duration::from_secs(60) {
            net_debug!(
                "RFC 4944 specifies that the reassembly timeout MUST be set to a maximum of 60 seconds"
            );
        }
        self.fragments.reassembly_timeout = timeout;
    }

    /// Transmit packets queued in the sockets, and receive packets queued
    /// in the device.
    ///
    /// This function returns a value indicating whether the state of any socket
    /// might have changed.
    ///
    /// ## DoS warning
    ///
    /// This function processes all packets in the device's queue. This can
    /// be an unbounded amount of work if packets arrive faster than they're
    /// processed.
    ///
    /// If this is a concern for your application (i.e. your environment doesn't
    /// have preemptive scheduling, or `poll()` is called from a main loop where
    /// other important things are processed), you may use the lower-level methods
    /// [`poll_egress()`](Self::poll_egress), [`poll_maintenance()`](Self::poll_maintenance)
    /// and [`poll_ingress_single()`](Self::poll_ingress_single).
    /// This allows you to insert yields or process other events between processing
    /// individual ingress packets. Note that tentative IPv6 DAD promotion requires
    /// draining device ingress via `poll()` or [`poll_ingress_single()`](Self::poll_ingress_single).
    pub fn poll(
        &mut self,
        timestamp: Instant,
        device: &mut (impl Device + ?Sized),
        sockets: &mut SocketSet,
    ) -> PollResult {
        self.poll_maintenance(timestamp);

        if self.inner.take_neighbor_learned() {
            sockets.mark_all_poll_stale();
        }

        // The poll edge: sockets mutated since the last poll recompute
        // their cached poll obligation, and in debug builds the whole
        // index is verified against a from-scratch recomputation.
        self.refresh_stale_poll_at(sockets);
        #[cfg(debug_assertions)]
        self.assert_poll_index_coherent(sockets);

        let mut res = PollResult::None;

        // Process ingress while there's packets available.
        loop {
            match self.socket_ingress(device, sockets) {
                PollIngressSingleResult::None => break,
                PollIngressSingleResult::PacketProcessed => {}
                PollIngressSingleResult::SocketStateChanged => res = PollResult::SocketStateChanged,
            }
        }
        #[cfg(feature = "socket-tcp")]
        self.inner.listen_table.flush_deadlines();

        // Complete DAD only after queued conflict NAs/NSes have been processed.
        #[cfg(all(feature = "proto-ipv6", feature = "medium-ethernet"))]
        self.poll_dad_maintenance(timestamp);

        // A neighbor learned during ingress (or DAD promotion) unsilences
        // whoever waited on it; no single mark covers that, so everything is
        // recomputed.
        if self.inner.take_neighbor_learned() {
            sockets.mark_all_poll_stale();
        }
        self.refresh_stale_poll_at(sockets);

        // Apply due DHCPv6 withdrawals once before any egress stage runs.
        #[cfg(feature = "socket-dhcpv6")]
        if self.maintain_due_dhcpv6(timestamp, sockets) {
            res = PollResult::SocketStateChanged;
        }

        // Process egress.
        self.egress_exhausted = false;
        loop {
            match self.poll_egress_step(timestamp, device, sockets) {
                PollResult::None => break,
                PollResult::SocketStateChanged => res = PollResult::SocketStateChanged,
            }
        }

        // If egress stopped on TX exhaustion before visiting due timers, still
        // advance non-TX socket expiries (TIME-WAIT, SYN-SENT timeout, DHCPv4
        // lease expiry) so backpressure never strands them.
        if self.egress_exhausted && self.poll_socket_maintenance(timestamp, sockets) {
            res = PollResult::SocketStateChanged;
        }

        res
    }

    fn poll_socket_maintenance(&mut self, timestamp: Instant, sockets: &mut SocketSet) -> bool {
        let mut changed = false;
        let (items, demux, poll_index) = sockets.parts_mut();
        items.retain(|_, item| {
            #[cfg(feature = "socket-tcp")]
            if let Socket::Tcp(socket) = &mut item.socket
                && let Some(rst) = socket.abort_expired_orphan(timestamp)
            {
                self.inner.queue_abort_rst(rst);
                item.meta.reset_egress();
                demux.resync(item);
                refresh_poll_at(&mut self.inner, poll_index, item);
                changed = true;
                return true;
            }
            let maintained = item.socket.maintain(&mut self.inner, timestamp);
            #[cfg(feature = "socket-tcp")]
            if self
                .inner
                .retire_empty_failed_accepted_item(item, demux, poll_index)
            {
                changed = true;
                return false;
            }
            if maintained {
                item.meta.reset_egress();
                demux.resync(item);
                refresh_poll_at(&mut self.inner, poll_index, item);
                changed = true;
            }
            true
        });
        #[cfg(all(feature = "proto-ipv6", feature = "medium-ethernet"))]
        if self.inner.take_addr_unassigned() {
            self.reset_stale_fragmenter();
        }
        changed
    }

    /// Recompute the cached poll obligation of every socket marked stale.
    fn refresh_stale_poll_at(&mut self, sockets: &mut SocketSet) {
        if sockets.poll_stale_is_empty() {
            return;
        }
        let (items, _demux, poll_index) = sockets.parts_mut();
        while let Some(id) = poll_index.pop_stale() {
            // A stale mark may outlive its socket or have been refreshed inline.
            if let Some(item) = items.get_mut(&id)
                && item.meta.poll_stale
            {
                refresh_poll_at(&mut self.inner, poll_index, item);
            }
        }
    }

    /// The poll index oracle: every socket's cached obligation, recomputed
    /// from scratch, may never promise a later wake than the truth -- a
    /// too-early cache costs one empty visit, a too-late one is a socket
    /// that never transmits again. Runs at the poll edge in debug builds.
    #[cfg(debug_assertions)]
    fn assert_poll_index_coherent(&mut self, sockets: &mut SocketSet) {
        let now = self.inner.now;
        let (items, _demux, poll_index) = sockets.parts_mut();
        assert!(poll_index.stale_is_empty());
        for item in items.values_mut() {
            assert!(
                !item.meta.poll_stale,
                "poll_stale remained set after refresh on {}",
                item.meta.handle
            );
            let truth = item_poll_at(&mut self.inner, item, now);
            let cached = item.meta.poll_at_cache;
            let wake = |value: PollAt| match value {
                PollAt::Now => Some(now),
                PollAt::Time(t) => Some(t),
                PollAt::Ingress => None,
            };
            let coherent = match (wake(cached), wake(truth)) {
                (_, None) => true,
                (Some(promised), Some(true_at)) => promised <= true_at.max(now),
                (None, Some(_)) => false,
            };
            assert!(
                coherent,
                "poll cache incoherent for {}: cached {:?}, true {:?}, now {}",
                item.meta.handle, cached, truth, now
            );
            assert!(
                poll_index.entry_matches(&item.meta),
                "poll index entry mismatch for {}: cached {:?}",
                item.meta.handle,
                cached
            );
        }
    }

    #[cfg(any(
        feature = "proto-ipv4-fragmentation",
        feature = "proto-ipv6-fragmentation"
    ))]
    fn ip_fragment_egress(&mut self, device: &mut (impl Device + ?Sized)) -> bool {
        #[cfg(feature = "proto-ipv4-fragmentation")]
        if self.fragmenter.ip_version == Some(IpVersion::Ipv4) {
            return self.ipv4_egress(device);
        }
        #[cfg(feature = "proto-ipv6-fragmentation")]
        if self.fragmenter.ip_version == Some(IpVersion::Ipv6) {
            return self.ipv6_egress(device);
        }
        false
    }

    /// Advance due DHCPv6 non-TX state transitions (lease expiry, pending
    /// withdrawals, mode changes) before any egress stage can transmit from a
    /// withdrawn address.
    #[cfg(feature = "socket-dhcpv6")]
    fn maintain_due_dhcpv6(&mut self, timestamp: Instant, sockets: &mut SocketSet) -> bool {
        let mut changed = false;
        let (dhcpv6_ids, items, demux, poll_index) = sockets.dhcpv6_parts_mut();
        if dhcpv6_ids.is_empty() || !poll_index.has_due(timestamp) {
            return false;
        }
        for &id in dhcpv6_ids {
            let Some(item) = items.get_mut(&id) else {
                continue;
            };
            if item.meta.poll_at_cache > PollAt::Time(timestamp) {
                continue;
            }
            if item.socket.maintain(&mut self.inner, timestamp) {
                item.meta.reset_egress();
                demux.resync(item);
                refresh_poll_at(&mut self.inner, poll_index, item);
                changed = true;
            }
        }
        if changed {
            if self.inner.take_addr_unassigned() {
                self.reset_stale_fragmenter();
            }
            if self.inner.take_neighbor_learned() {
                sockets.mark_all_poll_stale();
                self.refresh_stale_poll_at(sockets);
            }
        }
        changed
    }

    /// Transmit packets queued in the sockets.
    ///
    /// This function returns a value indicating whether the state of any socket
    /// might have changed.
    ///
    /// This is guaranteed to always perform a bounded amount of work.
    pub fn poll_egress(
        &mut self,
        timestamp: Instant,
        device: &mut (impl Device + ?Sized),
        sockets: &mut SocketSet,
    ) -> PollResult {
        self.inner.now = timestamp;

        #[cfg(feature = "proto-ipv6-slaac")]
        if self.inner.slaac_enabled && self.inner.slaac.sync_required(timestamp) {
            self.sync_slaac_state(timestamp);
        }

        // A direct caller may arrive with mutations or neighbor/route updates
        // the poll edge has not seen; the due set is complete only after they
        // are refreshed.
        if self.inner.take_neighbor_learned() {
            sockets.mark_all_poll_stale();
        }
        self.refresh_stale_poll_at(sockets);

        #[cfg(feature = "socket-dhcpv6")]
        let maintained = self.maintain_due_dhcpv6(timestamp, sockets);
        #[cfg(not(feature = "socket-dhcpv6"))]
        let maintained = false;

        let step_res = self.poll_egress_step(timestamp, device, sockets);
        if maintained {
            PollResult::SocketStateChanged
        } else {
            step_res
        }
    }

    fn poll_egress_step(
        &mut self,
        timestamp: Instant,
        device: &mut (impl Device + ?Sized),
        sockets: &mut SocketSet,
    ) -> PollResult {
        self.inner.now = timestamp;

        // Free inside `poll()`'s own loop unless an egress action (such as
        // DHCPv6 Decline) updated local addresses or neighbors.
        if self.inner.take_neighbor_learned() {
            sockets.mark_all_poll_stale();
        }
        self.refresh_stale_poll_at(sockets);

        #[allow(unused_mut)]
        let mut changed = false;

        #[cfg(any(
            feature = "proto-ipv4-fragmentation",
            feature = "proto-ipv6-fragmentation"
        ))]
        let fragment_emitted = self.ip_fragment_egress(device);

        #[cfg(feature = "_proto-fragmentation")]
        if !self.fragmenter.is_empty() {
            self.socket_refused = false;
            if !fragment_emitted {
                self.egress_exhausted = true;
            }
            return if fragment_emitted {
                PollResult::SocketStateChanged
            } else {
                PollResult::None
            };
        }

        #[cfg(feature = "socket-tcp")]
        {
            let rst_emitted = self.rst_outbox_egress(device);
            changed |= rst_emitted;
            if !self.inner.rst_outbox.is_empty() {
                if !rst_emitted {
                    self.egress_exhausted = true;
                }
                return if changed {
                    PollResult::SocketStateChanged
                } else {
                    PollResult::None
                };
            }

            self.inner.time_wait.remove_expired(timestamp);
            let tw_ack_emitted = self.time_wait_ack_egress(device);
            changed |= tw_ack_emitted;
            if self.inner.time_wait.has_ready_ack() {
                if !tw_ack_emitted {
                    self.egress_exhausted = true;
                }
                return if changed {
                    PollResult::SocketStateChanged
                } else {
                    PollResult::None
                };
            }

            let _ = self.inner.listen_table.remove_expired(timestamp);
            let synack_emitted = self.listen_synack_egress(device);
            changed |= synack_emitted;
            if self.inner.listen_table.has_due_retransmit(timestamp) {
                if !synack_emitted {
                    self.egress_exhausted = true;
                }
                return if changed {
                    PollResult::SocketStateChanged
                } else {
                    PollResult::None
                };
            }
        }

        #[cfg(all(feature = "proto-ipv6", feature = "medium-ethernet"))]
        {
            let dad_emitted = self.ndisc_dad_egress(device);
            changed |= dad_emitted;
            if self.inner.ipv6_dad.has_unsent_probe() {
                if !dad_emitted {
                    self.egress_exhausted = true;
                }
                return if changed {
                    PollResult::SocketStateChanged
                } else {
                    PollResult::None
                };
            }
        }

        #[cfg(feature = "proto-ipv6-slaac")]
        if self.inner.slaac_enabled && !self.ndisc_rs_egress(device) {
            self.egress_exhausted = true;
            return if changed {
                PollResult::SocketStateChanged
            } else {
                PollResult::None
            };
        }

        let socket_res = self.socket_egress(device, sockets);
        if changed {
            PollResult::SocketStateChanged
        } else {
            socket_res
        }
    }

    /// Process one incoming packet queued in the device.
    ///
    /// Returns a value indicating:
    /// - whether a packet was processed, in which case you have to call this method again in case there's more packets queued.
    /// - whether the state of any socket might have changed.
    ///
    /// Once the device RX queue is empty ([`PollIngressSingleResult::None`]), due
    /// tentative IPv6 DAD addresses are promoted. Since it processes at most one
    /// packet, this is guaranteed to always perform a bounded amount of work.
    pub fn poll_ingress_single(
        &mut self,
        timestamp: Instant,
        device: &mut (impl Device + ?Sized),
        sockets: &mut SocketSet,
    ) -> PollIngressSingleResult {
        self.poll_maintenance(timestamp);
        let res = self.socket_ingress(device, sockets);
        #[cfg(feature = "socket-tcp")]
        if res == PollIngressSingleResult::None {
            self.inner.listen_table.flush_deadlines();
        }
        #[cfg(all(feature = "proto-ipv6", feature = "medium-ethernet"))]
        if res == PollIngressSingleResult::None {
            self.poll_dad_maintenance(timestamp);
        }
        res
    }

    /// Advance non-RX-dependent interface expiry and deprecation maintenance.
    ///
    /// Tentative IPv6 DAD promotion requires confirming the device RX queue is
    /// empty via [`poll()`](Self::poll) or [`poll_ingress_single()`](Self::poll_ingress_single).
    /// This is guaranteed to always perform a bounded amount of work.
    pub fn poll_maintenance(&mut self, timestamp: Instant) {
        self.inner.now = timestamp;

        #[cfg(feature = "_proto-fragmentation")]
        self.remove_expired_fragments(timestamp);

        #[cfg(feature = "socket-tcp")]
        {
            self.inner.time_wait.remove_expired(timestamp);
            let _ = self.inner.listen_table.remove_expired(timestamp);
        }

        #[cfg(feature = "proto-ipv6-slaac")]
        if self.inner.slaac_enabled && self.inner.slaac.sync_required(timestamp) {
            self.sync_slaac_state(timestamp)
        }

        #[cfg(all(feature = "proto-ipv6", feature = "medium-ethernet"))]
        if self.inner.ipv6_dad.observe_due_deprecations(timestamp) {
            #[cfg(feature = "proto-ipv6-slaac")]
            {
                self.inner.slaac_updated = timestamp;
            }
            self.inner.ipv6_autoconf_changes.deprecated = true;
            self.inner.mark_neighbor_learned();
        }
    }

    /// Return a _soft deadline_ for calling [poll] the next time.
    /// The [Instant] returned is the time at which you should call [poll] next.
    /// It is harmless (but wastes energy) to call it before the [Instant], and
    /// potentially harmful (impacting quality of service) to call it after the
    /// [Instant]
    ///
    /// [poll]: #method.poll
    /// [Instant]: struct.Instant.html
    pub fn poll_at(&mut self, timestamp: Instant, sockets: &SocketSet) -> Option<Instant> {
        self.inner.now = timestamp;

        #[cfg(feature = "_proto-fragmentation")]
        if !self.fragmenter.is_empty() {
            return Some(Instant::from_millis(0));
        }

        #[cfg(feature = "socket-tcp")]
        if !self.inner.rst_outbox.is_empty()
            || self.inner.listen_table.has_due_retransmit(timestamp)
        {
            return Some(Instant::from_millis(0));
        }

        #[cfg(all(feature = "proto-ipv6", feature = "medium-ethernet"))]
        if self.inner.ipv6_dad.has_unsent_probe() {
            return Some(Instant::from_millis(0));
        }

        #[cfg(feature = "socket-tcp")]
        {
            self.inner.flush_pending_time_wait_acks();
            if self.inner.time_wait.has_due_ack(timestamp) {
                return Some(Instant::from_millis(0));
            }
        }

        #[allow(unused_mut)]
        let mut res = if sockets.poll_stale_is_empty() && !self.inner.has_neighbor_learned() {
            // The index answers for every socket at once; `poll()` drained
            // the stale marks, so it is current.
            match sockets.poll_index_min() {
                PollAt::Ingress => None,
                PollAt::Time(instant) => Some(instant),
                PollAt::Now => Some(Instant::from_millis(0)),
            }
        } else {
            // Mutations since the last poll edge: the index cannot answer
            // yet, so this caller pays the recomputation the edge would.
            sockets
                .items()
                .filter_map(
                    |item| match item_poll_at(&mut self.inner, item, timestamp) {
                        PollAt::Ingress => None,
                        PollAt::Time(instant) => Some(instant),
                        PollAt::Now => Some(Instant::from_millis(0)),
                    },
                )
                .min()
        };

        #[cfg(feature = "_proto-fragmentation")]
        {
            res = earlier_instant(res, self.fragments.assembler.next_expiry());
        }

        #[cfg(feature = "socket-tcp")]
        {
            res = earlier_instant(res, self.inner.time_wait.next_deadline());
            res = earlier_instant(res, self.inner.listen_table.next_deadline());
        }

        #[cfg(feature = "proto-ipv6-slaac")]
        if self.inner.slaac_enabled {
            res = earlier_instant(res, self.inner.slaac.poll_at(timestamp));
        }

        #[cfg(all(feature = "proto-ipv6", feature = "medium-ethernet"))]
        {
            res = earlier_instant(res, self.inner.ipv6_dad.next_completion());
            res = earlier_instant(res, self.inner.ipv6_dad.next_deprecation());
        }

        // The retired scan lives on as the oracle: the index may never
        // promise a later wake than a from-scratch recomputation.
        #[cfg(debug_assertions)]
        if sockets.poll_stale_is_empty() && !self.inner.has_neighbor_learned() {
            let promised = res.map(|instant| instant.max(timestamp));
            let socket_wake = sockets
                .items()
                .filter_map(
                    |item| match item_poll_at(&mut self.inner, item, timestamp) {
                        PollAt::Ingress => None,
                        PollAt::Time(instant) => Some(instant.max(timestamp)),
                        PollAt::Now => Some(timestamp),
                    },
                )
                .min();
            if let Some(true_at) = socket_wake {
                assert!(
                    promised.is_some_and(|at| at <= true_at),
                    "poll_at promises {promised:?} against a true wake of {true_at:?}"
                );
            }
        }

        res
    }

    /// Return an _advisory wait time_ for calling [poll] the next time.
    /// The [Duration] returned is the time left to wait before calling [poll] next.
    /// It is harmless (but wastes energy) to call it before the [Duration] has passed,
    /// and potentially harmful (impacting quality of service) to call it after the
    /// [Duration] has passed.
    ///
    /// [poll]: #method.poll
    /// [Duration]: struct.Duration.html
    pub fn poll_delay(&mut self, timestamp: Instant, sockets: &SocketSet) -> Option<Duration> {
        match self.poll_at(timestamp, sockets) {
            Some(poll_at) if timestamp < poll_at => Some(poll_at - timestamp),
            Some(_) => Some(Duration::from_millis(0)),
            _ => None,
        }
    }

    /// Return the earliest deadline for non-TX maintenance and expiry work
    /// (fragment reassembly expiry, SLAAC prefix/route expiry, TCP
    /// `TIME-WAIT` / `SYN-SENT` timeout expiry, and DHCPv4 lease expiry) that
    /// [`Interface::poll`] can advance without a TX token.
    pub fn poll_maintenance_at(&self, _timestamp: Instant, sockets: &SocketSet) -> Option<Instant> {
        #[allow(unused_mut)]
        let mut res = None;

        #[cfg(feature = "_proto-fragmentation")]
        {
            res = earlier_instant(res, self.fragments.assembler.next_expiry());
        }

        #[cfg(feature = "socket-tcp")]
        {
            res = earlier_instant(res, self.inner.time_wait.next_expiry());
            res = earlier_instant(res, self.inner.listen_table.next_expiry());
        }

        #[cfg(feature = "proto-ipv6-slaac")]
        if self.inner.slaac_enabled {
            res = earlier_instant(res, self.inner.slaac.maintenance_poll_at(_timestamp));
        }

        #[cfg(all(feature = "proto-ipv6", feature = "medium-ethernet"))]
        {
            res = earlier_instant(res, self.inner.ipv6_dad.next_completion());
            res = earlier_instant(res, self.inner.ipv6_dad.next_deprecation());
        }

        let socket_expiry = sockets
            .items()
            .filter_map(|item| item.socket.maintenance_poll_at(&self.inner))
            .min();
        earlier_instant(res, socket_expiry)
    }

    /// Advisory wait time until the next non-TX maintenance or expiry event.
    pub fn poll_maintenance_delay(
        &self,
        timestamp: Instant,
        sockets: &SocketSet,
    ) -> Option<Duration> {
        match self.poll_maintenance_at(timestamp, sockets) {
            Some(poll_at) if timestamp < poll_at => Some(poll_at - timestamp),
            Some(_) => Some(Duration::from_millis(0)),
            None => None,
        }
    }

    #[cfg(feature = "_proto-fragmentation")]
    fn remove_expired_fragments(&mut self, timestamp: Instant) {
        let expired = self.fragments.assembler.remove_expired(timestamp);
        self.inner.ip_packet_stats.reassembly_expiry_drops = self
            .inner
            .ip_packet_stats
            .reassembly_expiry_drops
            .wrapping_add(expired.incomplete as u64);
    }

    fn record_socketless_dispatch_error(_stats: &mut IpPacketStats, error: DispatchError) {
        #[cfg(any(
            feature = "proto-ipv4-fragmentation",
            feature = "proto-ipv6-fragmentation"
        ))]
        if error == DispatchError::FragmenterBusy {
            let counter = &mut _stats.egress_fragment_stage_busy_drops;
            *counter = counter.wrapping_add(1);
        }
        net_debug!("Failed to send response: {:?}", error);
    }

    #[cfg(feature = "socket-tcp")]
    fn rst_outbox_egress(&mut self, device: &mut (impl Device + ?Sized)) -> bool {
        let mut sent_any = false;
        while let Some(entry) = self.inner.rst_outbox.peek() {
            #[cfg(feature = "_proto-fragmentation")]
            if !self.fragmenter.is_empty() {
                break;
            }
            if !self.inner.has_ip_addr(entry.local.addr) {
                self.inner.rst_outbox.pop();
                continue;
            }
            let Some(tx_token) = device.transmit(self.inner.now) else {
                net_debug!("failed to transmit queued TCP RST: device exhausted");
                break;
            };

            let tcp_repr = TcpRepr {
                src_port: entry.local.port,
                dst_port: entry.remote.port,
                control: TcpControl::Rst,
                seq_number: entry.seq_number,
                ack_number: Some(entry.ack_number),
                window_len: 0,
                window_scale: None,
                max_seg_size: None,
                sack_permitted: false,
                sack_ranges: [None, None, None],
                timestamp: None,
                payload: &[],
            };
            let ip_repr = IpRepr::new(
                entry.local.addr,
                entry.remote.addr,
                IpProtocol::Tcp,
                tcp_repr.buffer_len(),
                entry.hop_limit,
            );
            let meta = PacketMeta {
                tcp_reset: true,
                ..PacketMeta::default()
            };

            match self.inner.dispatch_ip(
                tx_token,
                meta,
                Packet::new(ip_repr, IpPayload::Tcp(tcp_repr)),
                &mut self.fragmenter,
            ) {
                Ok(()) => {
                    self.inner.rst_outbox.pop();
                    sent_any = true;
                }
                Err(DispatchError::TxBufferExhausted) => {
                    net_debug!("failed to transmit queued TCP RST: TX buffer exhausted");
                    break;
                }
                Err(err) => {
                    self.inner.rst_outbox.pop();
                    self.inner.tcp_abort_failed = self.inner.tcp_abort_failed.wrapping_add(1);
                    Self::record_socketless_dispatch_error(&mut self.inner.ip_packet_stats, err);
                }
            }
        }
        sent_any
    }

    #[cfg(feature = "socket-tcp")]
    fn time_wait_ack_egress(&mut self, device: &mut (impl Device + ?Sized)) -> bool {
        self.inner.flush_pending_time_wait_acks();
        self.inner.time_wait.wake_due_parked_acks(self.inner.now);
        let mut sent_any = false;
        while let Some((slot_idx, local_addr, ip_repr, tcp_repr)) =
            self.inner.time_wait.peek_ready_ack()
        {
            #[cfg(feature = "_proto-fragmentation")]
            if !self.fragmenter.is_empty() {
                break;
            }
            if !self.inner.has_ip_addr(local_addr) {
                self.inner
                    .time_wait
                    .set_pending_ack(slot_idx, time_wait::PendingAck::None);
                continue;
            }
            let Some(tx_token) = device.transmit(self.inner.now) else {
                net_debug!("failed to transmit deferred TIME-WAIT ACK: device exhausted");
                break;
            };
            let res = self.inner.dispatch_ip_with_neighbor_reserve(
                tx_token,
                PacketMeta::default(),
                Packet::new(ip_repr, IpPayload::Tcp(tcp_repr)),
                &mut self.fragmenter,
                true,
            );
            let retry_later = match res {
                Err(DispatchError::TxBufferExhausted) => true,
                #[cfg(feature = "_proto-fragmentation")]
                Err(DispatchError::FragmenterBusy) => true,
                _ => false,
            };
            if self
                .inner
                .finish_time_wait_ack_dispatch(slot_idx, false, res)
            {
                sent_any = true;
            } else if retry_later {
                net_debug!("failed to transmit deferred TIME-WAIT ACK: TX buffer exhausted");
                break;
            }
        }
        sent_any
    }

    #[cfg(feature = "socket-tcp")]
    fn listen_synack_egress(&mut self, device: &mut (impl Device + ?Sized)) -> bool {
        let now = self.inner.now;
        let Some(mut batch) = self.inner.listen_table.take_due_retransmits(now) else {
            return false;
        };
        let tsval_gen = self.inner.tsval_generator;
        let sent_any = batch.process(now, tsval_gen, |candidate| {
            if !self.inner.has_ip_addr(candidate.local_addr()) {
                return listen::SynAckTx::DropAddressLost;
            }
            #[cfg(feature = "_proto-fragmentation")]
            if !self.fragmenter.is_empty() {
                return listen::SynAckTx::Exhausted;
            }
            let Some(tx_token) = device.transmit(now) else {
                net_debug!("failed to transmit ListenTable SYN|ACK: device exhausted");
                return listen::SynAckTx::Exhausted;
            };
            let (ip_repr, tcp_repr) = candidate.build();
            match self.inner.dispatch_ip_with_neighbor_reserve(
                tx_token,
                PacketMeta::default(),
                Packet::new(ip_repr, IpPayload::Tcp(tcp_repr)),
                &mut self.fragmenter,
                false,
            ) {
                Ok(()) => listen::SynAckTx::Sent,
                Err(DispatchError::TxBufferExhausted) => {
                    net_debug!("failed to transmit ListenTable SYN|ACK: TX buffer exhausted");
                    listen::SynAckTx::Exhausted
                }
                Err(err) => {
                    Self::record_socketless_dispatch_error(&mut self.inner.ip_packet_stats, err);
                    listen::SynAckTx::AdvanceOnError
                }
            }
        });
        self.inner.listen_table.restore_due_retransmits(batch);
        sent_any
    }

    fn reservation_needed(&mut self, sockets: &mut SocketSet) -> bool {
        #[cfg(feature = "_proto-fragmentation")]
        if !self.fragmenter.is_empty() {
            return true;
        }
        #[cfg(feature = "socket-tcp")]
        if !self.inner.rst_outbox.is_empty()
            || self.inner.listen_table.has_due_retransmit(self.inner.now)
        {
            return true;
        }
        #[cfg(all(feature = "proto-ipv6", feature = "medium-ethernet"))]
        if self.inner.ipv6_dad.has_unsent_probe() {
            return true;
        }
        #[cfg(feature = "proto-ipv6-slaac")]
        if self.inner.slaac_enabled && self.inner.slaac.rs_required(self.inner.now) {
            return true;
        }

        // Only the refused socket can claim this slot. An ACK or RST may have
        // cancelled its send. Unrelated timers may only need maintenance.
        if self.socket_refused
            && sockets
                .parts_mut()
                .0
                .get(&self.egress_cursor)
                .is_some_and(|item| {
                    item.socket.poll_at(&mut self.inner) <= PollAt::Time(self.inner.now)
                })
        {
            return true;
        }

        #[cfg(feature = "socket-tcp")]
        {
            self.inner.flush_pending_time_wait_acks();
            if self.inner.time_wait.has_due_ack(self.inner.now) {
                return true;
            }
        }
        false
    }

    fn socket_ingress(
        &mut self,
        device: &mut (impl Device + ?Sized),
        sockets: &mut SocketSet,
    ) -> PollIngressSingleResult {
        if device.reply_slot_reserved() && !self.reservation_needed(sockets) {
            device.clear_egress_reservation();
        }

        let Some((rx_token, tx_token)) = device.receive(self.inner.now) else {
            return PollIngressSingleResult::None;
        };

        let rx_meta = rx_token.meta();
        let can_reply = tx_token.is_some();
        #[cfg(feature = "_proto-fragmentation")]
        let can_reply = can_reply && self.fragmenter.finished();
        self.inner.ingress_reply = if can_reply {
            IngressReply::Available
        } else {
            IngressReply::Unavailable
        };
        let result = rx_token.consume(|frame| {
            if frame.is_empty() {
                return PollIngressSingleResult::PacketProcessed;
            }

            let dispatched = match self.inner.caps.medium {
                #[cfg(feature = "medium-ethernet")]
                Medium::Ethernet => self
                    .inner
                    .process_ethernet(sockets, rx_meta, frame, &mut self.fragments)
                    .zip(tx_token)
                    .map(|(packet, tx)| self.inner.dispatch(tx, packet, &mut self.fragmenter)),
                #[cfg(feature = "medium-ip")]
                Medium::Ip => self
                    .inner
                    .process_ip(sockets, rx_meta, frame, &mut self.fragments)
                    .zip(tx_token)
                    .map(|(packet, tx)| {
                        self.inner.dispatch_ip(
                            tx,
                            PacketMeta::default(),
                            packet,
                            &mut self.fragmenter,
                        )
                    }),
            };
            match (dispatched, &self.inner.ingress_reply) {
                #[cfg(feature = "socket-tcp")]
                (Some(res), &IngressReply::TimeWaitAck(slot_idx)) => {
                    let _ = self
                        .inner
                        .finish_time_wait_ack_dispatch(slot_idx, true, res);
                }
                #[cfg(feature = "socket-tcp")]
                (Some(Ok(())), &IngressReply::Tcp(handle, control, sacks)) => {
                    sockets
                        .get_mut::<crate::socket::tcp::Socket>(handle)
                        .commit_ingress_reply(control, sacks);
                }
                (Some(Err(err)), _) => {
                    Self::record_socketless_dispatch_error(&mut self.inner.ip_packet_stats, err)
                }
                _ => {}
            }

            // TODO: Propagate the PollIngressSingleResult from deeper.
            // There's many received packets that we process but can't cause sockets
            // to change state. For example IP fragments, multicast stuff, ICMP pings
            // if they dont't match any raw socket...
            // We should return `PacketProcessed` for these to save the user from
            // doing useless socket polls.
            PollIngressSingleResult::SocketStateChanged
        });
        self.inner.ingress_reply = IngressReply::Available;
        #[cfg(feature = "proto-ipv6-slaac")]
        if self.inner.slaac_enabled && self.inner.slaac.has_ra_update() {
            self.sync_slaac_state(self.inner.now);
        }
        #[cfg(all(feature = "proto-ipv6", feature = "medium-ethernet"))]
        if self.inner.take_addr_unassigned() {
            self.reset_stale_fragmenter();
        }
        result
    }

    fn socket_egress(
        &mut self,
        device: &mut (impl Device + ?Sized),
        sockets: &mut SocketSet,
    ) -> PollResult {
        enum EgressError {
            Exhausted,
            Dispatch(DispatchError),
        }

        self.socket_refused = false;
        let (items, demux, poll_index) = sockets.parts_mut();
        if !poll_index.has_due(self.inner.now) {
            return PollResult::None;
        }
        let mut result = PollResult::None;

        // The pass visits only the sockets due right now -- the poll
        // index's ready set plus its expired timers -- so egress work
        // follows the ready population, not the socket count. It rotates:
        // it starts at the cursor, not at the lowest id. Ids are
        // allocation-ordered and never reused, so a pass that always
        // started at the beginning handed the oldest sockets first claim on
        // the TX ring every time -- under device exhaustion the youngest
        // starved in tiers.
        let mut order = core::mem::take(&mut self.egress_order);
        order.clear();
        poll_index.extend_with_due(self.inner.now, self.egress_cursor, &mut order);

        let mut first_served = None;
        for &id in &order {
            let Some(item) = items.get_mut(&id) else {
                continue;
            };
            #[cfg(feature = "socket-tcp")]
            if let Socket::Tcp(socket) = &mut item.socket
                && let Some(rst) = socket.abort_expired_orphan(self.inner.now)
            {
                self.inner.queue_abort_rst(rst);
                item.meta.reset_egress();
                demux.resync(item);
                refresh_poll_at(&mut self.inner, poll_index, item);
                result = PollResult::SocketStateChanged;
                continue;
            }
            if item
                .meta
                .neighbor_resolution_failed(self.inner.now, |ip_addr| {
                    self.inner.has_neighbor(&ip_addr)
                })
            {
                #[cfg(feature = "socket-udp")]
                if let Socket::Udp(socket) = &mut item.socket {
                    if socket.discard_tx_head() {
                        self.inner.udp_tx_unreachable_drops =
                            self.inner.udp_tx_unreachable_drops.wrapping_add(1);
                        result = PollResult::SocketStateChanged;
                    }
                    item.meta.reset_egress();
                    refresh_poll_at(&mut self.inner, poll_index, item);
                    continue;
                }

                #[cfg(feature = "socket-tcp")]
                if let Socket::Tcp(socket) = &mut item.socket
                    && socket.state() == crate::socket::tcp::State::SynSent
                {
                    socket.fail_connect();
                    demux.resync(item);
                    refresh_poll_at(&mut self.inner, poll_index, item);
                    result = PollResult::SocketStateChanged;
                    continue;
                }

                let now = self.inner.now;
                let maintained = item.socket.maintain(&mut self.inner, now);
                #[cfg(feature = "socket-tcp")]
                if self
                    .inner
                    .retire_empty_failed_accepted_item(item, demux, poll_index)
                {
                    items.remove(&id);
                    result = PollResult::SocketStateChanged;
                    continue;
                }
                if maintained {
                    item.meta.reset_egress();
                    demux.resync(item);
                    refresh_poll_at(&mut self.inner, poll_index, item);
                    result = PollResult::SocketStateChanged;
                    continue;
                }

                item.meta
                    .neighbor_hold_down(self.inner.now, NEIGHBOR_FAILURE_HOLD_DOWN);
                refresh_poll_at(&mut self.inner, poll_index, item);
                continue;
            }
            if !item
                .meta
                .egress_permitted(self.inner.now, |ip_addr| self.inner.has_neighbor(&ip_addr))
            {
                let now = self.inner.now;
                let maintained = item.socket.maintain(&mut self.inner, now);
                #[cfg(feature = "socket-tcp")]
                if self
                    .inner
                    .retire_empty_failed_accepted_item(item, demux, poll_index)
                {
                    items.remove(&id);
                    result = PollResult::SocketStateChanged;
                    continue;
                }
                if maintained {
                    item.meta.reset_egress();
                    demux.resync(item);
                    result = PollResult::SocketStateChanged;
                }
                // `egress_permitted` / `maintain` can unsilence; the cache follows.
                refresh_poll_at(&mut self.inner, poll_index, item);
                continue;
            }

            // Passive SYN-RECEIVED lives in ListenTable (whose egress passes
            // `can_use_neighbor_reserve = false`); every socket in SocketSet is
            // locally initiated or established and may use the neighbor reserve.
            let mut neighbor_addr = None;
            let mut served = false;
            let mut respond = |inner: &mut InterfaceInner, meta: PacketMeta, response: Packet| {
                neighbor_addr = Some(response.ip_repr().dst_addr());
                let t = device.transmit(inner.now).ok_or_else(|| {
                    net_debug!("failed to transmit IP: device exhausted");
                    EgressError::Exhausted
                })?;

                inner
                    .dispatch_ip_with_neighbor_reserve(
                        t,
                        meta,
                        response,
                        &mut self.fragmenter,
                        true,
                    )
                    .map_err(EgressError::Dispatch)?;

                result = PollResult::SocketStateChanged;
                served = true;

                Ok(())
            };

            let dispatch_result = match &mut item.socket {
                #[cfg(feature = "socket-icmp")]
                Socket::Icmp(socket) => {
                    socket.dispatch(&mut self.inner, |inner, response| match response {
                        #[cfg(feature = "proto-ipv4")]
                        (IpRepr::Ipv4(ipv4_repr), IcmpRepr::Ipv4(icmpv4_repr)) => respond(
                            inner,
                            PacketMeta::default(),
                            Packet::new_ipv4(ipv4_repr, IpPayload::Icmpv4(icmpv4_repr)),
                        ),
                        #[cfg(feature = "proto-ipv6")]
                        (IpRepr::Ipv6(ipv6_repr), IcmpRepr::Ipv6(icmpv6_repr)) => respond(
                            inner,
                            PacketMeta::default(),
                            Packet::new_ipv6(ipv6_repr, IpPayload::Icmpv6(icmpv6_repr)),
                        ),
                        #[allow(unreachable_patterns)]
                        _ => unreachable!(),
                    })
                }
                #[cfg(feature = "socket-udp")]
                Socket::Udp(socket) => {
                    match socket.dispatch(&mut self.inner, |inner, meta, (ip, udp, payload)| {
                        respond(inner, meta, Packet::new(ip, IpPayload::Udp(udp, payload)))
                    }) {
                        Ok(true) => {
                            item.meta.reset_egress();
                            result = PollResult::SocketStateChanged;
                            Ok(())
                        }
                        Ok(false) => Ok(()),
                        Err(err) => Err(err),
                    }
                }
                #[cfg(feature = "socket-tcp")]
                Socket::Tcp(socket) => {
                    socket.dispatch(&mut self.inner, |inner, meta, (ip, tcp)| {
                        respond(inner, meta, Packet::new(ip, IpPayload::Tcp(tcp)))
                    })
                }
                #[cfg(feature = "socket-dhcpv4")]
                Socket::Dhcpv4(socket) => {
                    socket.dispatch(&mut self.inner, |inner, (ip, udp, dhcp)| {
                        respond(
                            inner,
                            PacketMeta::default(),
                            Packet::new_ipv4(ip, IpPayload::Dhcpv4(udp, dhcp)),
                        )
                    })
                }
                #[cfg(feature = "socket-dhcpv6")]
                Socket::Dhcpv6(socket) => {
                    match socket.dispatch(&mut self.inner, |inner, (ip, udp, dhcp)| {
                        respond(
                            inner,
                            PacketMeta::default(),
                            Packet::new_ipv6(ip, IpPayload::Dhcpv6(udp, dhcp)),
                        )
                    }) {
                        Ok(true) => {
                            result = PollResult::SocketStateChanged;
                            Ok(())
                        }
                        Ok(false) => Ok(()),
                        Err(err) => Err(err),
                    }
                }
            };

            #[cfg(feature = "socket-tcp")]
            if self
                .inner
                .retire_empty_failed_accepted_item(item, demux, poll_index)
            {
                items.remove(&id);
                result = PollResult::SocketStateChanged;
                if served && first_served.is_none() {
                    first_served = Some(id);
                }
                if matches!(
                    dispatch_result,
                    Err(EgressError::Exhausted
                        | EgressError::Dispatch(DispatchError::TxBufferExhausted))
                ) {
                    self.egress_cursor = id.wrapping_add(1);
                    first_served = None;
                    self.egress_exhausted = true;
                    break;
                }
                continue;
            }

            // `dispatch` runs the timers: TimeWait expiry, the timeout abort,
            // the post-abort RST emission, the lost-source-address reset all
            // change the socket's demux identity in here; the poll cache
            // follows the same rule -- except that a socket which just
            // emitted while already marked ready and still holding immediate
            // TX work stays ready unexamined so bulk transfer pays no
            // recomputation per segment.
            if demux.resync(item) {
                result = PollResult::SocketStateChanged;
            }
            if !(served && item.meta.poll_at_cache == PollAt::Now && item.socket.may_have_more_tx())
            {
                refresh_poll_at(&mut self.inner, poll_index, item);
            }

            if served && first_served.is_none() {
                first_served = Some(id);
            }

            match dispatch_result {
                Err(
                    EgressError::Exhausted
                    | EgressError::Dispatch(DispatchError::TxBufferExhausted),
                ) => {
                    self.egress_cursor = id;
                    self.socket_refused = true;
                    self.egress_exhausted = true;
                    break;
                }
                Err(EgressError::Dispatch(DispatchError::NeighborPending(
                    pending @ (NeighborPending::Solicited(_) | NeighborPending::Waiting(_)),
                ))) => {
                    // The cache limits discovery per destination; the socket
                    // delay prevents every waiter on it from spinning.
                    item.meta.neighbor_missing(
                        self.inner.now,
                        neighbor_addr.expect("non-IP response packet"),
                        self.inner.discovery_silent_time,
                    );
                    if matches!(pending, NeighborPending::Solicited(_)) && first_served.is_none() {
                        first_served = Some(id);
                    }
                    refresh_poll_at(&mut self.inner, poll_index, item);
                }
                Err(EgressError::Dispatch(DispatchError::NeighborPending(
                    NeighborPending::Deferred,
                ))) => {
                    item.meta.neighbor_deferred(
                        self.inner.now,
                        neighbor_addr.expect("non-IP response packet"),
                        self.inner.discovery_silent_time,
                    );
                    refresh_poll_at(&mut self.inner, poll_index, item);
                }
                Err(EgressError::Dispatch(DispatchError::NoRoute)) => {
                    #[cfg(feature = "socket-udp")]
                    if let Socket::Udp(socket) = &mut item.socket {
                        if socket.discard_tx_head() {
                            self.inner.udp_tx_unreachable_drops =
                                self.inner.udp_tx_unreachable_drops.wrapping_add(1);
                            result = PollResult::SocketStateChanged;
                        }
                        item.meta.reset_egress();
                        refresh_poll_at(&mut self.inner, poll_index, item);
                        continue;
                    }
                    item.meta
                        .defer(self.inner.now, self.inner.discovery_silent_time);
                    refresh_poll_at(&mut self.inner, poll_index, item);
                }
                #[cfg(feature = "_proto-fragmentation")]
                Err(EgressError::Dispatch(DispatchError::FragmenterBusy)) => {
                    item.meta
                        .defer(self.inner.now, self.inner.discovery_silent_time);
                    refresh_poll_at(&mut self.inner, poll_index, item);
                }
                Ok(()) => {}
            }
        }
        if !self.socket_refused
            && let Some(id) = first_served
        {
            // One past the completed pass's lead, so the ring's early slots
            // move around the set even when every pass completes.
            self.egress_cursor = id.wrapping_add(1);
        }
        self.egress_order = order;
        #[cfg(all(feature = "proto-ipv6", feature = "medium-ethernet"))]
        if self.inner.take_addr_unassigned() {
            self.reset_stale_fragmenter();
        }
        result
    }
}

fn item_poll_at(
    inner: &mut InterfaceInner,
    item: &crate::iface::socket_set::Item,
    timestamp: Instant,
) -> PollAt {
    if let Some(until) = item
        .meta
        .deferred_until(timestamp, |addr| inner.has_neighbor(&addr))
    {
        return match item.socket.maintenance_poll_at(inner) {
            Some(at) => PollAt::Time(until.min(at)),
            None => PollAt::Time(until),
        };
    }
    let res = item.socket.poll_at(inner);
    #[cfg(debug_assertions)]
    debug_assert!(
        item.socket
            .maintenance_poll_at(inner)
            .is_none_or(|at| res <= PollAt::Time(at))
    );
    res
}

/// Recompute `item`'s poll obligation and move its index entry to match.
/// Called wherever the interface's own loops may have changed what the
/// socket would transmit -- the counterpart of the stale marks the
/// [`SocketSet`]'s mutable accessors leave for everyone else.
fn refresh_poll_at(
    inner: &mut InterfaceInner,
    poll_index: &mut crate::iface::socket_set::PollIndex,
    item: &mut crate::iface::socket_set::Item,
) {
    let value = item_poll_at(inner, item, inner.now);
    poll_index.set(&mut item.meta, value);
}

impl InterfaceInner {
    /// If `item` is an unpopped passive TCP socket that failed with no unread
    /// RX bytes, detach it from `ListenTable::accepted`, queue any owed RST
    /// into `RstOutbox`, retire its set indices, and return `true` for removal.
    #[cfg(feature = "socket-tcp")]
    fn retire_empty_failed_accepted_item(
        &mut self,
        item: &mut crate::iface::socket_set::Item,
        demux: &mut crate::iface::socket_set::DemuxIndex,
        poll_index: &mut crate::iface::socket_set::PollIndex,
    ) -> bool {
        let Socket::Tcp(socket) = &mut item.socket else {
            return false;
        };
        if !socket.is_empty_failed() || !self.listen_table.remove_accepted(item.meta.handle) {
            return false;
        }
        let rst = socket.take_abort_rst();
        self.queue_abort_rst(rst);
        demux.retire(&item.meta);
        poll_index.retire(&item.meta);
        #[cfg(feature = "async")]
        item.socket.wake();
        true
    }

    /// Whether `(local, remote)` is held in this interface's `TIME-WAIT` table.
    #[cfg(feature = "socket-tcp")]
    pub(crate) fn has_time_wait_tuple(&self, local: IpEndpoint, remote: IpEndpoint) -> bool {
        self.time_wait.contains(local, remote)
    }

    /// Whether `(local, remote)` is held in this interface's `ListenTable`.
    #[cfg(feature = "socket-tcp")]
    pub(crate) fn has_syn_request_tuple(&self, local: IpEndpoint, remote: IpEndpoint) -> bool {
        self.listen_table.contains_syn_request(local, remote)
    }
    fn has_neighbor_learned(&self) -> bool {
        self.neighbor_learned
    }

    pub(super) fn mark_neighbor_learned(&mut self) {
        self.neighbor_learned = true;
        #[cfg(feature = "socket-tcp")]
        {
            self.time_wait_reconcile_needed = self.time_wait.has_pending_ack();
        }
    }

    #[cfg(feature = "socket-tcp")]
    fn flush_pending_time_wait_acks(&mut self) {
        if !self.time_wait_reconcile_needed {
            return;
        }
        self.time_wait_reconcile_needed = false;
        let Some(mut batch) = self.time_wait.take_pending_reconcile() else {
            return;
        };
        batch.reconcile(
            |addr| self.has_ip_addr(addr),
            |addr| self.has_neighbor(&addr),
        );
        self.time_wait.restore_pending_reconcile(batch);
    }

    #[cfg(feature = "socket-tcp")]
    fn finish_time_wait_ack_dispatch(
        &mut self,
        slot_idx: u32,
        from_ingress: bool,
        result: Result<(), DispatchError>,
    ) -> bool {
        let current = self.time_wait.pending_ack(slot_idx);
        let next = match result {
            Ok(()) => time_wait::PendingAck::None,
            Err(err @ DispatchError::NoRoute) => {
                Interface::record_socketless_dispatch_error(&mut self.ip_packet_stats, err);
                time_wait::PendingAck::None
            }
            Err(_) if from_ingress && matches!(current, time_wait::PendingAck::Parked { .. }) => {
                return false;
            }
            Err(DispatchError::TxBufferExhausted) => time_wait::PendingAck::Ready {
                attempts: current.attempts(),
            },
            #[cfg(feature = "_proto-fragmentation")]
            Err(DispatchError::FragmenterBusy) => time_wait::PendingAck::Ready {
                attempts: current.attempts(),
            },
            Err(DispatchError::NeighborPending(pending)) => {
                let attempts = match pending {
                    NeighborPending::Solicited(_) | NeighborPending::Waiting(_) => {
                        current.attempts().saturating_add(1)
                    }
                    NeighborPending::Deferred => current.attempts(),
                };
                time_wait::PendingAck::Parked {
                    retry_at: pending.retry_at(self.now, self.discovery_silent_time),
                    attempts,
                }
            }
        };
        self.time_wait.set_pending_ack(slot_idx, next);
        result.is_ok()
    }

    fn take_neighbor_learned(&mut self) -> bool {
        core::mem::take(&mut self.neighbor_learned)
    }

    #[cfg(all(feature = "proto-ipv6", feature = "medium-ethernet"))]
    #[inline]
    pub(super) fn take_addr_unassigned(&mut self) -> bool {
        if self.addr_unassigned {
            self.addr_unassigned = false;
            true
        } else {
            false
        }
    }

    #[allow(unused)] // unused depending on which sockets are enabled
    pub(crate) fn now(&self) -> Instant {
        self.now
    }

    #[cfg(feature = "medium-ethernet")]
    #[allow(unused)] // unused depending on which sockets are enabled
    pub(crate) fn hardware_addr(&self) -> HardwareAddress {
        self.hardware_addr
    }

    #[allow(unused)] // unused depending on which sockets are enabled
    pub(crate) fn checksum_caps(&self) -> ChecksumCapabilities {
        self.caps.checksum.clone()
    }

    #[allow(unused)] // unused depending on which sockets are enabled
    pub(crate) fn ip_mtu(&self) -> usize {
        self.caps.ip_mtu()
    }

    #[allow(unused)] // unused depending on which sockets are enabled
    pub(crate) fn ip_mtu_for(&mut self, destination: IpAddress) -> usize {
        let interface_mtu = self.caps.ip_mtu();
        if destination.is_unicast() {
            self.routes
                .effective_pmtu(destination, interface_mtu, self.now)
        } else {
            interface_mtu
        }
    }

    /// See [`DeviceCapabilities::max_tso_size`]. 0 = the device does not
    /// support TCP segmentation offload.
    #[allow(unused)]
    pub(crate) fn max_tso_size(&self) -> usize {
        self.caps.max_tso_size
    }

    #[allow(unused)] // unused depending on which sockets are enabled, and in tests
    pub(crate) fn rand(&mut self) -> &mut Rand {
        &mut self.rand
    }

    #[cfg(feature = "socket-udp")]
    pub(crate) fn record_udp_tx_unreachable_drop(&mut self) {
        self.udp_tx_unreachable_drops = self.udp_tx_unreachable_drops.wrapping_add(1);
    }

    #[allow(unused)] // unused depending on which sockets are enabled
    pub(crate) fn get_source_address(&self, dst_addr: &IpAddress) -> Option<IpAddress> {
        match dst_addr {
            #[cfg(feature = "proto-ipv4")]
            IpAddress::Ipv4(addr) if !addr.is_unspecified() => {
                self.get_source_address_ipv4(addr).map(|a| a.into())
            }
            #[cfg(feature = "proto-ipv4")]
            IpAddress::Ipv4(_) => None,
            #[cfg(feature = "proto-ipv6")]
            IpAddress::Ipv6(addr) if ipv6_device_eligible(&self.caps) => {
                self.select_source_address_ipv6(addr).map(Into::into)
            }
            #[cfg(feature = "proto-ipv6")]
            IpAddress::Ipv6(_) => None,
        }
    }

    #[cfg(feature = "medium-ethernet")]
    fn check_hardware_addr(addr: &HardwareAddress) {
        if !addr.is_unicast() {
            panic!("Hardware address {addr} is not unicast")
        }
    }

    fn check_ip_addrs(addrs: &[IpCidr]) {
        for cidr in addrs {
            if !cidr.address().is_unicast() && !cidr.address().is_unspecified() {
                panic!("IP address {} is not unicast", cidr.address())
            }
        }
    }

    /// Check whether the interface has the given IP address assigned.
    ///
    /// Always returns true if [`InterfaceInner::any_ip`].
    pub(crate) fn has_ip_addr<T: Into<IpAddress>>(&self, addr: T) -> bool {
        // If any IP is set to true, we don't bother about checking the IP.
        if self.any_ip {
            return true;
        }

        let addr = addr.into();
        self.ip_addrs.iter().any(|probe| probe.address() == addr)
    }

    /// Check whether the interface listens to given destination multicast IP address.
    fn has_multicast_group<T: Into<IpAddress>>(&self, addr: T) -> bool {
        let addr = addr.into();

        match addr {
            #[cfg(feature = "proto-ipv4")]
            IpAddress::Ipv4(key) => key == IPV4_MULTICAST_ALL_SYSTEMS,
            #[cfg(feature = "proto-ipv6")]
            IpAddress::Ipv6(key) => {
                key == IPV6_LINK_LOCAL_ALL_NODES || self.has_solicited_node(key)
            }
        }
    }

    #[cfg(feature = "medium-ip")]
    fn process_ip<'frame>(
        &mut self,
        sockets: &mut SocketSet,
        meta: PacketMeta,
        ip_payload: &'frame [u8],
        frag: &'frame mut FragmentsBuffer,
    ) -> Option<Packet<'frame>> {
        match IpVersion::of_packet(ip_payload) {
            #[cfg(feature = "proto-ipv4")]
            Ok(IpVersion::Ipv4) => {
                let ipv4_packet = check!(Ipv4Packet::new_checked(ip_payload));
                self.process_ipv4(sockets, meta, HardwareAddress::Ip, &ipv4_packet, frag)
            }
            #[cfg(feature = "proto-ipv6")]
            Ok(IpVersion::Ipv6) => {
                let ipv6_packet = check!(Ipv6Packet::new_checked(ip_payload));
                self.process_ipv6(sockets, meta, HardwareAddress::Ip, &ipv6_packet, Some(frag))
            }
            // Drop all other traffic.
            _ => None,
        }
    }

    /// Checks if an address is broadcast, taking into account ipv4 subnet-local
    /// broadcast addresses.
    pub(crate) fn is_broadcast(&self, address: &IpAddress) -> bool {
        match address {
            #[cfg(feature = "proto-ipv4")]
            IpAddress::Ipv4(address) => self.is_broadcast_v4(*address),
            #[cfg(feature = "proto-ipv6")]
            IpAddress::Ipv6(_) => false,
        }
    }

    #[cfg(feature = "medium-ethernet")]
    fn dispatch<Tx>(
        &mut self,
        tx_token: Tx,
        packet: EthernetPacket,
        frag: &mut Fragmenter,
    ) -> Result<(), DispatchError>
    where
        Tx: TxToken,
    {
        match packet {
            #[cfg(feature = "proto-ipv4")]
            EthernetPacket::Arp(arp_repr) => {
                let dst_hardware_addr = match arp_repr {
                    ArpRepr::EthernetIpv4 {
                        target_hardware_addr,
                        ..
                    } => target_hardware_addr,
                };

                self.dispatch_ethernet(tx_token, arp_repr.buffer_len(), |mut frame| {
                    frame.set_dst_addr(dst_hardware_addr);
                    frame.set_ethertype(EthernetProtocol::Arp);

                    let mut packet = ArpPacket::new_unchecked(frame.payload_mut());
                    arp_repr.emit(&mut packet);
                })
            }
            EthernetPacket::Ip(packet) => {
                #[cfg(feature = "socket-tcp")]
                let can_use_neighbor_reserve =
                    matches!(self.ingress_reply, IngressReply::TimeWaitAck(_));
                #[cfg(not(feature = "socket-tcp"))]
                let can_use_neighbor_reserve = false;
                self.dispatch_ip_with_neighbor_reserve(
                    tx_token,
                    PacketMeta::default(),
                    packet,
                    frag,
                    can_use_neighbor_reserve,
                )
            }
        }
    }

    fn on_link_prefix_len(&self, addr: &IpAddress, timestamp: Instant) -> Option<u8> {
        let mut best = None;
        for cidr in &self.ip_addrs {
            if cidr.address() == *addr {
                let host_len = match *addr {
                    #[cfg(feature = "proto-ipv4")]
                    IpAddress::Ipv4(_) => 32,
                    #[cfg(feature = "proto-ipv6")]
                    IpAddress::Ipv6(_) => 128,
                };
                return Some(host_len);
            }
            if cidr.contains_addr(addr) {
                best = Some(best.map_or(cidr.prefix_len(), |p: u8| p.max(cidr.prefix_len())));
            }
        }
        #[cfg(feature = "proto-ipv6-slaac")]
        if self.slaac_enabled
            && let IpAddress::Ipv6(v6) = *addr
        {
            for cidr in self.slaac.on_link_prefixes(timestamp) {
                if cidr.contains_addr(&v6) {
                    best = Some(best.map_or(cidr.prefix_len(), |p: u8| p.max(cidr.prefix_len())));
                }
            }
        }
        #[cfg(not(feature = "proto-ipv6-slaac"))]
        let _ = timestamp;
        best
    }

    pub(crate) fn in_same_network(&self, addr: &IpAddress) -> bool {
        self.on_link_prefix_len(addr, self.now).is_some()
    }

    fn route(&self, addr: &IpAddress, timestamp: Instant) -> Option<IpAddress> {
        #[cfg(feature = "proto-ipv6")]
        if matches!(addr, IpAddress::Ipv6(_)) && !ipv6_device_eligible(&self.caps) {
            return None;
        }

        if self.is_broadcast(addr) {
            return Some(*addr);
        }
        if !addr.is_unicast() {
            return None;
        }

        // Longest matching prefix wins; connected/on-link prefixes win ties.
        let on_link = self.on_link_prefix_len(addr, timestamp);
        let route = self.routes.lookup_route(addr, timestamp, |gw| match gw {
            #[cfg(feature = "proto-ipv4")]
            IpAddress::Ipv4(v4) => {
                !self.is_broadcast_v4(v4) && self.best_ipv4_source_for(&v4).is_some()
            }
            #[cfg(feature = "proto-ipv6")]
            IpAddress::Ipv6(_) => true,
        });
        match (on_link, route) {
            (Some(on_link_len), Some(route)) if route.cidr.prefix_len() > on_link_len => {
                Some(route.via_router.unwrap_or(*addr))
            }
            (Some(_), _) => Some(*addr),
            (None, Some(route)) => Some(route.via_router.unwrap_or(*addr)),
            (None, None) => None,
        }
    }

    fn has_neighbor(&self, addr: &IpAddress) -> bool {
        match self.route(addr, self.now) {
            Some(_routed_addr) => match self.caps.medium {
                #[cfg(feature = "medium-ethernet")]
                Medium::Ethernet => self.neighbor_cache.lookup(&_routed_addr, self.now).found(),
                #[cfg(feature = "medium-ip")]
                Medium::Ip => true,
            },
            None => false,
        }
    }

    #[cfg(feature = "medium-ethernet")]
    fn lookup_hardware_addr_with_neighbor_reserve<Tx>(
        &mut self,
        tx_token: Tx,
        dst_addr: &IpAddress,
        fragmenter: &mut Fragmenter,
        can_use_reserve: bool,
    ) -> Result<(HardwareAddress, Tx), DispatchError>
    where
        Tx: TxToken,
    {
        if self.is_broadcast(dst_addr) {
            let hardware_addr = match self.caps.medium {
                Medium::Ethernet => HardwareAddress::Ethernet(EthernetAddress::BROADCAST),
                #[cfg(feature = "medium-ip")]
                Medium::Ip => unreachable!(),
            };

            return Ok((hardware_addr, tx_token));
        }

        if dst_addr.is_multicast() {
            let hardware_addr = match *dst_addr {
                #[cfg(feature = "proto-ipv4")]
                IpAddress::Ipv4(addr) => match self.caps.medium {
                    Medium::Ethernet => {
                        let b = addr.octets();
                        HardwareAddress::Ethernet(EthernetAddress::from_bytes(&[
                            0x01,
                            0x00,
                            0x5e,
                            b[1] & 0x7F,
                            b[2],
                            b[3],
                        ]))
                    }
                    #[cfg(feature = "medium-ip")]
                    Medium::Ip => unreachable!(),
                },
                #[cfg(feature = "proto-ipv6")]
                IpAddress::Ipv6(addr) => match self.caps.medium {
                    Medium::Ethernet => {
                        let b = addr.octets();
                        HardwareAddress::Ethernet(EthernetAddress::from_bytes(&[
                            0x33, 0x33, b[12], b[13], b[14], b[15],
                        ]))
                    }
                    #[cfg(feature = "medium-ip")]
                    Medium::Ip => unreachable!(),
                },
            };

            return Ok((hardware_addr, tx_token));
        }

        let dst_addr = self
            .route(dst_addr, self.now)
            .ok_or(DispatchError::NoRoute)?;

        match self.neighbor_cache.lookup(&dst_addr, self.now) {
            NeighborAnswer::Found(hardware_addr) => return Ok((hardware_addr, tx_token)),
            NeighborAnswer::RateLimited(silent_until) => {
                return Err(DispatchError::NeighborPending(NeighborPending::Waiting(
                    silent_until,
                )));
            }
            _ => (), // XXX
        }

        let reserve = if can_use_reserve {
            0
        } else {
            self.neighbor_solicit_reserve
        };
        if !self
            .neighbor_solicit_limiter
            .try_take_above_reserve(self.now, reserve)
        {
            self.neighbor_solicit_suppressed = self.neighbor_solicit_suppressed.wrapping_add(1);
            return Err(DispatchError::NeighborPending(NeighborPending::Deferred));
        }

        match dst_addr {
            #[cfg(all(feature = "medium-ethernet", feature = "proto-ipv4"))]
            IpAddress::Ipv4(dst_addr) if matches!(self.caps.medium, Medium::Ethernet) => {
                net_debug!(
                    "address {} not in neighbor cache, sending ARP request",
                    dst_addr
                );
                let src_hardware_addr = self.hardware_addr.ethernet_or_panic();

                let arp_repr = ArpRepr::EthernetIpv4 {
                    operation: ArpOperation::Request,
                    source_hardware_addr: src_hardware_addr,
                    source_protocol_addr: self
                        .best_ipv4_source_for(&dst_addr)
                        .or_else(|| self.ipv4_addr())
                        .ok_or(DispatchError::NoRoute)?,
                    target_hardware_addr: EthernetAddress::BROADCAST,
                    target_protocol_addr: dst_addr,
                };

                if let Err(e) =
                    self.dispatch_ethernet(tx_token, arp_repr.buffer_len(), |mut frame| {
                        frame.set_dst_addr(EthernetAddress::BROADCAST);
                        frame.set_ethertype(EthernetProtocol::Arp);

                        arp_repr.emit(&mut ArpPacket::new_unchecked(frame.payload_mut()))
                    })
                {
                    net_debug!("Failed to dispatch ARP request: {:?}", e);
                    if e == DispatchError::TxBufferExhausted {
                        return Err(e);
                    }
                    return Err(DispatchError::NeighborPending(NeighborPending::Deferred));
                }
            }

            #[cfg(feature = "proto-ipv6")]
            IpAddress::Ipv6(dst_addr) => {
                net_debug!(
                    "address {} not in neighbor cache, sending Neighbor Solicitation",
                    dst_addr
                );

                let solicit = Icmpv6Repr::Ndisc(NdiscRepr::NeighborSolicit {
                    target_addr: dst_addr,
                    lladdr: Some(self.hardware_addr.into()),
                });

                let packet = Packet::new_ipv6(
                    Ipv6Repr {
                        src_addr: self.get_source_address_ipv6(&dst_addr),
                        dst_addr: dst_addr.solicited_node(),
                        next_header: IpProtocol::Icmpv6,
                        payload_len: solicit.buffer_len(),
                        hop_limit: 0xff,
                    },
                    IpPayload::Icmpv6(solicit),
                );

                if let Err(e) =
                    self.dispatch_ip(tx_token, PacketMeta::default(), packet, fragmenter)
                {
                    net_debug!("Failed to dispatch NDISC solicit: {:?}", e);
                    if e == DispatchError::TxBufferExhausted {
                        return Err(e);
                    }
                    return Err(DispatchError::NeighborPending(NeighborPending::Deferred));
                }
            }

            #[allow(unreachable_patterns)]
            _ => (),
        }

        // The request got dispatched; hold back further requests for this
        // destination, and for this destination only.
        let silent_until =
            self.neighbor_cache
                .limit_rate(dst_addr, self.now, self.discovery_silent_time);
        Err(DispatchError::NeighborPending(NeighborPending::Solicited(
            silent_until,
        )))
    }

    fn flush_neighbor_cache(&mut self) {
        #[cfg(feature = "medium-ethernet")]
        self.neighbor_cache.flush()
    }

    /// Cache a neighbor learned from an unsolicited packet -- an ARP request or
    /// a neighbor solicitation -- counting the mapping when a full cache
    /// refuses it. See [`NeighborCache::fill_unsolicited`].
    #[cfg(feature = "medium-ethernet")]
    fn fill_neighbor_unsolicited(
        &mut self,
        protocol_addr: IpAddress,
        hardware_addr: HardwareAddress,
        timestamp: Instant,
    ) {
        if !self
            .neighbor_cache
            .fill_unsolicited(protocol_addr, hardware_addr, timestamp)
        {
            self.neighbor_admission_refused = self.neighbor_admission_refused.wrapping_add(1);
        } else {
            self.mark_neighbor_learned();
        }
    }

    /// Cache a neighbor learned from a reply to a request of our own -- an ARP
    /// reply or a neighbor advertisement -- which may evict, but never a router
    /// we route through. See [`NeighborCache::fill_solicited`].
    #[cfg(feature = "medium-ethernet")]
    fn fill_neighbor_solicited(
        &mut self,
        protocol_addr: IpAddress,
        hardware_addr: HardwareAddress,
        timestamp: Instant,
    ) {
        let routes = &self.routes;
        self.neighbor_cache
            .fill_solicited(protocol_addr, hardware_addr, timestamp, |addr| {
                routes.is_active_router(addr, timestamp)
            });
        self.mark_neighbor_learned();
    }

    #[cfg(any(
        feature = "proto-ipv4-fragmentation",
        feature = "proto-ipv6-fragmentation"
    ))]
    fn count_reassembly_error(&mut self, error: AssemblerError) {
        let counter = match error {
            AssemblerError::Invalid
            | AssemblerError::SizeLimit
            | AssemblerError::FinalSize
            | AssemblerError::Overlap => &mut self.ip_packet_stats.reassembly_malformed_drops,
            AssemblerError::RangeLimit => &mut self.ip_packet_stats.reassembly_range_limit_drops,
            AssemblerError::Allocation => &mut self.ip_packet_stats.reassembly_allocation_drops,
            AssemblerError::Poisoned => return,
        };
        *counter = counter.wrapping_add(1);
    }

    pub(crate) fn ingress_can_reply(&self) -> bool {
        !matches!(self.ingress_reply, IngressReply::Unavailable)
    }

    fn icmp_error_permitted(&mut self) -> bool {
        if !self.ingress_can_reply() {
            return false;
        }
        if self.icmp_error_limiter.try_take(self.now) {
            true
        } else {
            self.icmp_error_suppressed = self.icmp_error_suppressed.wrapping_add(1);
            false
        }
    }

    fn count_pmtu_message(&mut self, accepted: bool) {
        let counter = if accepted {
            &mut self.ip_packet_stats.pmtu_updates_accepted
        } else {
            &mut self.ip_packet_stats.icmp_pmtu_messages_rejected
        };
        *counter = counter.wrapping_add(1);
    }

    fn dispatch_ip<Tx: TxToken>(
        &mut self,
        // NOTE(unused_mut): tx_token isn't always mutated, depending on
        // the feature set that is used.
        #[allow(unused_mut)] mut tx_token: Tx,
        meta: PacketMeta,
        packet: Packet,
        frag: &mut Fragmenter,
    ) -> Result<(), DispatchError> {
        self.dispatch_ip_with_neighbor_reserve(tx_token, meta, packet, frag, false)
    }

    fn dispatch_ip_with_neighbor_reserve<Tx: TxToken>(
        &mut self,
        #[allow(unused_mut)] mut tx_token: Tx,
        meta: PacketMeta,
        packet: Packet,
        frag: &mut Fragmenter,
        _can_use_neighbor_reserve: bool,
    ) -> Result<(), DispatchError> {
        #[cfg(feature = "_proto-fragmentation")]
        if !frag.is_empty() && frag.finished() {
            frag.reset();
        }
        #[cfg(feature = "_proto-fragmentation")]
        if !frag.is_empty() {
            return Err(DispatchError::FragmenterBusy);
        }
        let mut ip_repr = packet.ip_repr();
        assert!(!ip_repr.dst_addr().is_unspecified());
        let path_mtu = self.ip_mtu_for(ip_repr.dst_addr());

        // Dispatch IP/Ethernet:

        // First we calculate the total length that we will have to emit.
        let total_ip_len = ip_repr.buffer_len();
        let mut total_len = total_ip_len;

        // Add the size of the Ethernet header if the medium is Ethernet.
        #[cfg(feature = "medium-ethernet")]
        if matches!(self.caps.medium, Medium::Ethernet) {
            total_len = EthernetFrame::<&[u8]>::buffer_len(total_len);
        }

        // If the medium is Ethernet, then we need to retrieve the destination hardware address.
        #[cfg(feature = "medium-ethernet")]
        let (dst_hardware_addr, mut tx_token) = match self.caps.medium {
            Medium::Ethernet => {
                let (hardware_addr, tx_token) = self.lookup_hardware_addr_with_neighbor_reserve(
                    tx_token,
                    &ip_repr.dst_addr(),
                    frag,
                    _can_use_neighbor_reserve,
                )?;
                (hardware_addr.ethernet_or_panic(), tx_token)
            }
            #[cfg(feature = "medium-ip")]
            _ => (EthernetAddress([0; 6]), tx_token),
        };

        // Direct-emit fast path when no fragmentation is needed (including TSO
        // super-segments, which the device segments).
        if meta.tso_seg_size != 0 || total_ip_len <= path_mtu {
            tx_token.set_meta(meta);
            let caps = &self.caps;
            #[cfg(feature = "medium-ethernet")]
            let is_ethernet = matches!(caps.medium, Medium::Ethernet);
            #[cfg(feature = "medium-ethernet")]
            let src_hw = self.hardware_addr;
            return tx_token
                .consume(total_len, |mut tx_buffer| {
                    #[cfg(feature = "medium-ethernet")]
                    if is_ethernet {
                        let mut frame = EthernetFrame::new_unchecked(&mut *tx_buffer);
                        frame.set_src_addr(src_hw.ethernet_or_panic());
                        frame.set_dst_addr(dst_hardware_addr);
                        match ip_repr.version() {
                            #[cfg(feature = "proto-ipv4")]
                            IpVersion::Ipv4 => frame.set_ethertype(EthernetProtocol::Ipv4),
                            #[cfg(feature = "proto-ipv6")]
                            IpVersion::Ipv6 => frame.set_ethertype(EthernetProtocol::Ipv6),
                        }
                        tx_buffer = &mut tx_buffer[EthernetFrame::<&[u8]>::header_len()..];
                    }
                    ip_repr.emit(&mut *tx_buffer, &caps.checksum);
                    packet.emit_payload(&ip_repr, &mut tx_buffer[ip_repr.header_len()..], caps);
                })
                .ok_or(DispatchError::TxBufferExhausted);
        }

        match &mut ip_repr {
            #[cfg(feature = "proto-ipv4")]
            IpRepr::Ipv4(_repr) => {
                #[cfg(feature = "proto-ipv4-fragmentation")]
                {
                    net_debug!("start fragmentation");
                    if frag.buffer.len() < _repr.payload_len {
                        net_debug!(
                            "Fragmentation buffer is too small, at least {} needed. Dropping",
                            _repr.payload_len
                        );
                        return Ok(());
                    }

                    // Stage only the fragmentable payload; each fragment
                    // receives a freshly emitted IP header.
                    packet.emit_payload(
                        &IpRepr::Ipv4(*_repr),
                        &mut frag.buffer[.._repr.payload_len],
                        &self.caps,
                    );
                    frag.ipv4.repr = *_repr;
                    frag.ipv4.path_mtu = path_mtu;
                    #[cfg(feature = "medium-ethernet")]
                    {
                        frag.ipv4.dst_hardware_addr = dst_hardware_addr;
                    }
                    frag.ipv4.ident = self.ipv4_fragment_ids.next(
                        _repr.src_addr,
                        _repr.dst_addr,
                        _repr.next_header,
                    );
                    frag.ipv4.frag_offset = 0;
                    frag.sent_bytes = 0;
                    frag.ip_version = Some(IpVersion::Ipv4);
                    frag.packet_len = _repr.payload_len;
                    if let Err(err) = self.dispatch_ipv4_frag(tx_token, frag) {
                        frag.reset();
                        return Err(err);
                    }
                    Ok(())
                }

                #[cfg(not(feature = "proto-ipv4-fragmentation"))]
                {
                    net_debug!(
                        "Enable the `proto-ipv4-fragmentation` feature for fragmentation support."
                    );
                    Ok(())
                }
            }
            #[cfg(feature = "proto-ipv6")]
            IpRepr::Ipv6(_repr) => {
                #[cfg(feature = "proto-ipv6-fragmentation")]
                {
                    if _repr.next_header != IpProtocol::Udp {
                        net_debug!("IPv6 source fragmentation is supported only for UDP.");
                        return Ok(());
                    }
                    if frag.buffer.len() < _repr.payload_len {
                        return Ok(());
                    }

                    packet.emit_payload(
                        &IpRepr::Ipv6(*_repr),
                        &mut frag.buffer[.._repr.payload_len],
                        &self.caps,
                    );
                    frag.ipv6.repr = *_repr;
                    frag.ipv6.path_mtu = path_mtu;
                    #[cfg(feature = "medium-ethernet")]
                    {
                        frag.ipv6.dst_hardware_addr = dst_hardware_addr;
                    }
                    let ident = self.rand.rand_u32();
                    frag.ipv6.ident = if ident == 0 { 1 } else { ident };
                    frag.sent_bytes = 0;
                    frag.ip_version = Some(IpVersion::Ipv6);
                    frag.packet_len = _repr.payload_len;
                    if let Err(err) = self.dispatch_ipv6_frag(tx_token, frag) {
                        frag.reset();
                        return Err(err);
                    }
                    Ok(())
                }
                #[cfg(not(feature = "proto-ipv6-fragmentation"))]
                {
                    net_debug!(
                        "Enable the proto-ipv6-fragmentation feature for fragmentation support."
                    );
                    Ok(())
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NeighborPending {
    /// This dispatch emitted the request for the shared response window.
    Solicited(Instant),
    /// Another dispatch already emitted the request for this destination.
    Waiting(Instant),
    /// No request went out; retry without consuming a socket attempt.
    Deferred,
}

impl NeighborPending {
    #[cfg(feature = "socket-tcp")]
    fn retry_at(self, now: Instant, discovery_silent_time: Duration) -> Instant {
        match self {
            NeighborPending::Solicited(until) | NeighborPending::Waiting(until) => until,
            NeighborPending::Deferred => now.saturating_add(discovery_silent_time),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DispatchError {
    /// Device had a TX token slot, but could not allocate a transmit buffer.
    TxBufferExhausted,
    #[cfg(feature = "_proto-fragmentation")]
    /// Another fragmented datagram owns the single bounded staging slot.
    FragmenterBusy,
    /// No route to dispatch this packet. Retrying won't help unless
    /// configuration is changed.
    NoRoute,
    /// We have a route, but its next-hop neighbor is not resolved yet.
    NeighborPending(NeighborPending),
}
