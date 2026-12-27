#![cfg(all(feature = "proto-ipv6-slaac", feature = "medium-ethernet"))]

use std::collections::VecDeque;

use moto_netstack::iface::{Config, Interface, SocketSet};
use moto_netstack::phy::{
    ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken,
};
use moto_netstack::time::{Duration, Instant};
use moto_netstack::wire::{
    EthernetAddress, EthernetFrame, EthernetProtocol, EthernetRepr, HardwareAddress,
    IPV6_LINK_LOCAL_ALL_NODES, IPV6_LINK_LOCAL_ALL_ROUTERS, Icmpv6Packet, Icmpv6Repr, IpAddress,
    IpCidr, IpProtocol, Ipv6Address, Ipv6Cidr, Ipv6Packet, Ipv6Repr, NdiscPrefixInfoFlags,
    NdiscPrefixInformation, NdiscRepr, NdiscRouterFlags,
};

const LOCAL_MAC: EthernetAddress = EthernetAddress([0x02, 0x02, 0x02, 0x02, 0x02, 0x02]);
const ROUTER_MAC: EthernetAddress = EthernetAddress([0x52, 0x54, 0x00, 0x00, 0x00, 0x01]);
const PEER_MAC: EthernetAddress = EthernetAddress([0x52, 0x54, 0x00, 0x00, 0x00, 0x02]);

const ROUTER_LL: Ipv6Address = Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
const LOCAL_LL: Ipv6Address = Ipv6Address::new(0xfe80, 0, 0, 0, 0x0002, 0x02ff, 0xfe02, 0x0202);
const PREFIX_A: Ipv6Address = Ipv6Address::new(0x2001, 0xdb8, 0x3, 0, 0, 0, 0, 0);
const LOCAL_A: Ipv6Address =
    Ipv6Address::new(0x2001, 0xdb8, 0x3, 0, 0x0002, 0x02ff, 0xfe02, 0x0202);
const PREFIX_B: Ipv6Address = Ipv6Address::new(0x2001, 0xdb8, 0x4, 0, 0, 0, 0, 0);
const LOCAL_B: Ipv6Address =
    Ipv6Address::new(0x2001, 0xdb8, 0x4, 0, 0x0002, 0x02ff, 0xfe02, 0x0202);

fn secs(s: i64) -> Instant {
    Instant::from_secs(s)
}

struct TestDevice {
    medium: Medium,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
    tx_capacity: Option<usize>,
}

impl TestDevice {
    fn new(medium: Medium) -> Self {
        Self {
            medium,
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
            tx_capacity: None,
        }
    }

    fn push_rx(&mut self, frame: Vec<u8>) {
        self.rx_queue.push_back(frame);
    }

    fn drain_tx(&mut self) -> Vec<Vec<u8>> {
        self.tx_queue.drain(..).collect()
    }

    fn has_tx_capacity(&self) -> bool {
        self.tx_capacity.is_none_or(|cap| self.tx_queue.len() < cap)
    }
}

struct TestRxToken(Vec<u8>);
impl RxToken for TestRxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

struct TestTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl TxToken for TestTxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for TestDevice {
    type RxToken<'a> = TestRxToken;
    type TxToken<'a> = TestTxToken<'a>;

    fn receive(&mut self, _: Instant) -> Option<(Self::RxToken<'_>, Option<Self::TxToken<'_>>)> {
        let frame = self.rx_queue.pop_front()?;
        let tx = self
            .has_tx_capacity()
            .then_some(TestTxToken(&mut self.tx_queue));
        Some((TestRxToken(frame), tx))
    }

    fn transmit(&mut self, _: Instant) -> Option<Self::TxToken<'_>> {
        self.has_tx_capacity()
            .then_some(TestTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = self.medium;
        caps.max_transmission_unit = match self.medium {
            Medium::Ethernet => 1514,
            #[cfg(feature = "medium-ip")]
            Medium::Ip => 1500,
            #[cfg(feature = "medium-ieee802154")]
            Medium::Ieee802154 => 127,
        };
        caps
    }
}

fn slaac_iface(dev: &mut TestDevice, with_ll: bool, auto_echo: bool) -> Interface {
    let mut cfg = Config::new(HardwareAddress::Ethernet(LOCAL_MAC));
    cfg.slaac = true;
    cfg.auto_icmp_echo_reply = auto_echo;
    let mut iface = Interface::new(cfg, dev, Instant::ZERO);
    if with_ll {
        iface.update_ip_addrs(|a| a.push(IpCidr::Ipv6(Ipv6Cidr::new(LOCAL_LL, 64))));
    }
    iface
}

fn icmpv6_frame(
    src_mac: EthernetAddress,
    dst_mac: EthernetAddress,
    src_ip: Ipv6Address,
    dst_ip: Ipv6Address,
    hop_limit: u8,
    icmp: Icmpv6Repr<'_>,
) -> Vec<u8> {
    let ip = Ipv6Repr {
        src_addr: src_ip,
        dst_addr: dst_ip,
        next_header: IpProtocol::Icmpv6,
        payload_len: icmp.buffer_len(),
        hop_limit,
    };
    let eth = EthernetRepr {
        src_addr: src_mac,
        dst_addr: dst_mac,
        ethertype: EthernetProtocol::Ipv6,
    };
    let mut buf = vec![0u8; eth.buffer_len() + ip.buffer_len() + icmp.buffer_len()];
    eth.emit(&mut EthernetFrame::new_unchecked(&mut buf));
    let ip_end = eth.buffer_len() + ip.buffer_len();
    ip.emit(&mut Ipv6Packet::new_unchecked(
        &mut buf[eth.buffer_len()..ip_end],
    ));
    icmp.emit(
        &src_ip,
        &dst_ip,
        &mut Icmpv6Packet::new_unchecked(&mut buf[ip_end..]),
        &ChecksumCapabilities::default(),
    );
    buf
}

fn ra_raw(
    src_ip: Ipv6Address,
    dst_ip: Ipv6Address,
    hop_limit: u8,
    router_lt_s: u64,
    prefix_info: Option<NdiscPrefixInformation>,
) -> Vec<u8> {
    let dst_mac = if dst_ip == IPV6_LINK_LOCAL_ALL_NODES {
        EthernetAddress([0x33, 0x33, 0x00, 0x00, 0x00, 0x01])
    } else {
        LOCAL_MAC
    };
    let ra = Icmpv6Repr::Ndisc(NdiscRepr::RouterAdvert {
        hop_limit: 64,
        flags: NdiscRouterFlags::empty(),
        router_lifetime: Duration::from_secs(router_lt_s),
        reachable_time: Duration::ZERO,
        retrans_time: Duration::ZERO,
        lladdr: None,
        mtu: None,
        prefix_info,
    });
    icmpv6_frame(ROUTER_MAC, dst_mac, src_ip, dst_ip, hop_limit, ra)
}

fn ra(router_lt_s: u64, prefix_info: Option<NdiscPrefixInformation>) -> Vec<u8> {
    ra_raw(
        ROUTER_LL,
        IPV6_LINK_LOCAL_ALL_NODES,
        255,
        router_lt_s,
        prefix_info,
    )
}

fn pio(prefix: Ipv6Address, prefix_len: u8, valid_s: u64) -> NdiscPrefixInformation {
    NdiscPrefixInformation {
        prefix_len,
        flags: NdiscPrefixInfoFlags::ADDRCONF,
        valid_lifetime: Duration::from_secs(valid_s),
        preferred_lifetime: Duration::from_secs(valid_s / 2),
        prefix,
    }
}

fn parse_rs(frames: &[Vec<u8>]) -> Vec<(Ipv6Repr, NdiscRepr<'_>)> {
    frames
        .iter()
        .filter_map(|frame| {
            let eth = EthernetFrame::new_checked(frame.as_slice()).ok()?;
            if eth.ethertype() != EthernetProtocol::Ipv6 {
                return None;
            }
            let ip_pkt = Ipv6Packet::new_checked(eth.payload()).ok()?;
            let ip = Ipv6Repr::parse(&ip_pkt).ok()?;
            if ip.next_header != IpProtocol::Icmpv6 {
                return None;
            }
            let icmp_pkt = Icmpv6Packet::new_checked(ip_pkt.payload()).ok()?;
            match Icmpv6Repr::parse(
                &ip.src_addr,
                &ip.dst_addr,
                &icmp_pkt,
                &ChecksumCapabilities::default(),
            )
            .ok()?
            {
                Icmpv6Repr::Ndisc(nd @ NdiscRepr::RouterSolicit { .. }) => Some((ip, nd)),
                _ => None,
            }
        })
        .collect()
}

fn drain_rs_count(dev: &mut TestDevice) -> usize {
    parse_rs(&dev.drain_tx()).len()
}

#[test]
fn unanswered_rs_finishes_discovery_without_busy_loop() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = slaac_iface(&mut dev, true, false);
    let mut sockets = SocketSet::new();

    assert_eq!(iface.poll_delay(secs(0), &sockets), Some(Duration::ZERO));

    // RS #1 at t=0 -> next RS scheduled at t=4s.
    iface.poll(secs(0), &mut dev, &mut sockets);
    let tx = dev.drain_tx();
    let rs = parse_rs(&tx);
    assert_eq!(rs.len(), 1);
    assert_eq!(rs[0].0.src_addr, LOCAL_LL);
    assert_eq!(rs[0].0.dst_addr, IPV6_LINK_LOCAL_ALL_ROUTERS);
    assert_eq!(rs[0].0.hop_limit, 255);
    assert_eq!(
        rs[0].1,
        NdiscRepr::RouterSolicit {
            lladdr: Some(LOCAL_MAC.into())
        }
    );
    assert_eq!(iface.poll_at(secs(0), &sockets), Some(secs(4)));

    // Before t=4s: nothing emitted, deadline unchanged.
    iface.poll(secs(3), &mut dev, &mut sockets);
    assert_eq!(drain_rs_count(&mut dev), 0);
    assert_eq!(iface.poll_at(secs(3), &sockets), Some(secs(4)));

    // RS #2 at t=4s -> next at t=8s; RS #3 (final) at t=8s -> Done (None).
    iface.poll(secs(4), &mut dev, &mut sockets);
    assert_eq!(drain_rs_count(&mut dev), 1);
    assert_eq!(iface.poll_at(secs(4), &sockets), Some(secs(8)));

    iface.poll(secs(8), &mut dev, &mut sockets);
    assert_eq!(drain_rs_count(&mut dev), 1);
    assert_eq!(iface.poll_at(secs(8), &sockets), None);
    assert_eq!(iface.poll_delay(secs(8), &sockets), None);

    for s in [12, 60] {
        iface.poll(secs(s), &mut dev, &mut sockets);
        assert_eq!(drain_rs_count(&mut dev), 0);
        assert_eq!(iface.poll_at(secs(s), &sockets), None);
    }
}

#[cfg(feature = "socket-tcp")]
#[test]
fn poll_at_merges_socket_and_slaac_deadlines_without_masking() {
    use moto_netstack::socket::tcp;

    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut cfg = Config::new(HardwareAddress::Ethernet(LOCAL_MAC));
    cfg.slaac = true;
    cfg.discovery_silent_time = Duration::from_secs(10);
    let mut iface = Interface::new(cfg, &mut dev, Instant::ZERO);
    iface.update_ip_addrs(|a| a.push(IpCidr::Ipv6(Ipv6Cidr::new(LOCAL_LL, 64))));
    let mut sockets = SocketSet::new();

    // 1. Socket None + SLAAC Some(4s) -> Some(4s).
    iface.poll(secs(0), &mut dev, &mut sockets);
    dev.drain_tx();
    assert_eq!(iface.poll_at(secs(0), &sockets), Some(secs(4)));

    // 2. Socket Some(10s) + SLAAC Some(4s) -> Some(4s) (SLAAC earlier).
    let sock = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 1024]),
        tcp::SocketBuffer::new(vec![0; 1024]),
    );
    let handle = sockets.add(1, sock);
    let peer = Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 99);
    sockets
        .tcp_connect(handle, iface.context(), (peer, 80), 40000)
        .unwrap();
    iface.poll(secs(0), &mut dev, &mut sockets);
    dev.drain_tx();
    assert_eq!(iface.poll_at(secs(0), &sockets), Some(secs(4)));

    // 3. Exhaust RSes -> SLAAC None + Socket Some(10s) -> Some(10s).
    iface.poll(secs(4), &mut dev, &mut sockets);
    dev.drain_tx();
    assert_eq!(iface.poll_at(secs(4), &sockets), Some(secs(8)));
    iface.poll(secs(8), &mut dev, &mut sockets);
    dev.drain_tx();
    assert_eq!(iface.poll_at(secs(8), &sockets), Some(secs(10)));

    // 4. Socket Some(10s) + SLAAC Some(68s) -> Some(10s) (socket earlier).
    dev.push_rx(ra(60, None));
    iface.poll(secs(8), &mut dev, &mut sockets);
    dev.drain_tx();
    assert_eq!(iface.poll_at(secs(8), &sockets), Some(secs(10)));
}

#[test]
fn solicited_ra_applies_immediately_in_poll_and_expires_on_schedule() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = slaac_iface(&mut dev, true, false);
    let mut sockets = SocketSet::new();

    iface.poll(secs(0), &mut dev, &mut sockets);
    assert_eq!(drain_rs_count(&mut dev), 1);

    // Unicast solicited RA (route 600s, prefix 700s) applies in a single poll().
    dev.push_rx(ra_raw(
        ROUTER_LL,
        LOCAL_LL,
        255,
        600,
        Some(pio(PREFIX_A, 64, 700)),
    ));
    iface.poll(secs(1), &mut dev, &mut sockets);
    assert_eq!(drain_rs_count(&mut dev), 0);
    assert!(iface.has_ip_addr(LOCAL_A));
    assert_eq!(
        iface
            .routes()
            .get_default_ipv6_route()
            .and_then(|r| r.via_router),
        Some(IpAddress::Ipv6(ROUTER_LL))
    );
    assert_eq!(iface.slaac_updated_at(), secs(1));
    assert_eq!(iface.poll_at(secs(1), &sockets), Some(secs(601)));

    // Past old RS retry instant: no more RSes.
    iface.poll(secs(5), &mut dev, &mut sockets);
    assert_eq!(drain_rs_count(&mut dev), 0);
    assert_eq!(iface.poll_at(secs(5), &sockets), Some(secs(601)));

    // Exact route expiry (before polling): poll_delay must be 0.
    assert_eq!(iface.poll_delay(secs(601), &sockets), Some(Duration::ZERO));
    iface.poll(secs(601), &mut dev, &mut sockets);
    assert!(iface.routes().get_default_ipv6_route().is_none());
    assert!(iface.has_ip_addr(LOCAL_A));
    assert_eq!(iface.slaac_updated_at(), secs(601));
    assert_eq!(iface.poll_at(secs(601), &sockets), Some(secs(701)));

    // Overshot prefix expiry (before polling): poll_delay must still be 0.
    assert_eq!(iface.poll_delay(secs(702), &sockets), Some(Duration::ZERO));
    iface.poll(secs(702), &mut dev, &mut sockets);
    assert!(!iface.has_ip_addr(LOCAL_A));
    assert!(iface.has_ip_addr(LOCAL_LL));
    assert_eq!(iface.slaac_updated_at(), secs(702));
    assert_eq!(iface.poll_at(secs(702), &sockets), None);
}

#[test]
fn same_batch_packet_and_poll_ingress_single_replacement() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = slaac_iface(&mut dev, true, true);
    let mut sockets = SocketSet::new();

    iface.poll(secs(0), &mut dev, &mut sockets);
    dev.drain_tx();

    // RA + Echo Request to the newly advertised address in the same poll().
    let peer = Ipv6Address::new(0x2001, 0xdb8, 0x3, 0, 0, 0, 0, 9);
    dev.push_rx(ra(600, Some(pio(PREFIX_A, 64, 10))));
    dev.push_rx(icmpv6_frame(
        PEER_MAC,
        LOCAL_MAC,
        peer,
        LOCAL_A,
        64,
        Icmpv6Repr::EchoRequest {
            ident: 7,
            seq_no: 1,
            data: b"ping",
        },
    ));
    iface.poll(secs(1), &mut dev, &mut sockets);
    assert!(iface.has_ip_addr(LOCAL_A));
    let saw_from_slaac = dev.drain_tx().iter().any(|f| {
        EthernetFrame::new_checked(f.as_slice())
            .ok()
            .filter(|e| e.ethertype() == EthernetProtocol::Ipv6)
            .and_then(|e| Ipv6Packet::new_checked(e.payload()).ok())
            .and_then(|p| Ipv6Repr::parse(&p).ok())
            .is_some_and(|ip| ip.src_addr == LOCAL_A)
    });
    assert!(
        saw_from_slaac,
        "expected reply or NS sourced from {LOCAL_A}"
    );

    // At t=11s PREFIX_A is expired; poll_ingress_single must reap it first so
    // PREFIX_B fits into the single prefix slot immediately.
    dev.push_rx(ra(600, Some(pio(PREFIX_B, 64, 500))));
    iface.poll_ingress_single(secs(11), &mut dev, &mut sockets);
    assert!(!iface.has_ip_addr(LOCAL_A));
    assert!(iface.has_ip_addr(LOCAL_B));
    assert_eq!(iface.poll_at(secs(11), &sockets), Some(secs(511)));

    // Explicit invalidation removes both prefix and default route immediately.
    dev.push_rx(ra(0, Some(pio(PREFIX_B, 64, 0))));
    iface.poll(secs(20), &mut dev, &mut sockets);
    assert!(!iface.has_ip_addr(LOCAL_B));
    assert!(iface.routes().get_default_ipv6_route().is_none());
    assert_eq!(iface.poll_at(secs(20), &sockets), None);
}

#[test]
fn unsolicited_ra_in_initial_and_done_phases_is_maintained_and_expired() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = slaac_iface(&mut dev, true, false);
    let mut sockets = SocketSet::new();

    // Unsolicited RA before any RS (Initial): installs immediately and still sends RS #1.
    dev.push_rx(ra(2, Some(pio(PREFIX_A, 64, 20))));
    iface.poll(secs(0), &mut dev, &mut sockets);
    assert!(iface.has_ip_addr(LOCAL_A));
    assert!(iface.routes().get_default_ipv6_route().is_some());
    assert_eq!(drain_rs_count(&mut dev), 1);
    assert_eq!(iface.poll_at(secs(0), &sockets), Some(secs(2)));

    // Route expires at t=2s while solicitation retries at t=4s and t=8s.
    iface.poll(secs(2), &mut dev, &mut sockets);
    assert!(iface.routes().get_default_ipv6_route().is_none());
    assert_eq!(drain_rs_count(&mut dev), 0);
    assert_eq!(iface.poll_at(secs(2), &sockets), Some(secs(4)));

    iface.poll(secs(4), &mut dev, &mut sockets);
    assert_eq!(drain_rs_count(&mut dev), 1);
    iface.poll(secs(8), &mut dev, &mut sockets);
    assert_eq!(drain_rs_count(&mut dev), 1);
    assert_eq!(iface.poll_at(secs(8), &sockets), Some(secs(20)));

    iface.poll(secs(20), &mut dev, &mut sockets);
    assert!(!iface.has_ip_addr(LOCAL_A));
    assert_eq!(iface.poll_at(secs(20), &sockets), None);

    // Unsolicited RA after discovery finished (Done): maintained and expired cleanly.
    dev.push_rx(ra(30, Some(pio(PREFIX_B, 64, 60))));
    iface.poll(secs(50), &mut dev, &mut sockets);
    assert_eq!(drain_rs_count(&mut dev), 0);
    assert!(iface.has_ip_addr(LOCAL_B));
    assert_eq!(iface.poll_at(secs(50), &sockets), Some(secs(80)));

    iface.poll(secs(80), &mut dev, &mut sockets);
    assert!(iface.routes().get_default_ipv6_route().is_none());
    assert_eq!(iface.poll_at(secs(80), &sockets), Some(secs(110)));

    iface.poll(secs(110), &mut dev, &mut sockets);
    assert!(!iface.has_ip_addr(LOCAL_B));
    assert_eq!(iface.poll_at(secs(110), &sockets), None);
}

#[test]
fn tx_backpressure_and_zero_router_lifetime_preserve_solicitation() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = slaac_iface(&mut dev, true, false);
    let mut sockets = SocketSet::new();

    // TX exhaustion defers RS without burning attempts.
    dev.tx_capacity = Some(0);
    for s in [0, 2] {
        iface.poll(secs(s), &mut dev, &mut sockets);
        assert!(dev.drain_tx().is_empty());
        assert_eq!(iface.poll_delay(secs(s), &sockets), Some(Duration::ZERO));
    }

    // TX frees at t=3s -> RS #1 sent; router_lifetime=0 RA installs prefix but keeps soliciting.
    dev.tx_capacity = None;
    iface.poll(secs(3), &mut dev, &mut sockets);
    assert_eq!(drain_rs_count(&mut dev), 1);
    assert_eq!(iface.poll_at(secs(3), &sockets), Some(secs(7)));

    dev.push_rx(ra(0, Some(pio(PREFIX_A, 64, 60))));
    iface.poll(secs(4), &mut dev, &mut sockets);
    assert!(iface.has_ip_addr(LOCAL_A));
    assert!(iface.routes().get_default_ipv6_route().is_none());
    assert_eq!(iface.poll_at(secs(4), &sockets), Some(secs(7)));

    // RS #2 at t=7s and RS #3 at t=11s complete all 3 attempts; prefix stays until t=64s.
    iface.poll(secs(7), &mut dev, &mut sockets);
    assert_eq!(drain_rs_count(&mut dev), 1);
    assert_eq!(iface.poll_at(secs(7), &sockets), Some(secs(11)));

    iface.poll(secs(11), &mut dev, &mut sockets);
    assert_eq!(drain_rs_count(&mut dev), 1);
    assert_eq!(iface.poll_at(secs(11), &sockets), Some(secs(64)));
}

#[test]
fn infinite_prefix_lifetime_and_large_instant_do_not_wrap_or_schedule_spurious_wake() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = slaac_iface(&mut dev, true, false);
    let mut sockets = SocketSet::new();

    iface.poll(secs(0), &mut dev, &mut sockets);
    dev.drain_tx();

    // RFC 4861 § 4.6.2: valid_lifetime = u32::MAX means infinity (no expiry timer).
    dev.push_rx(ra(60, Some(pio(PREFIX_A, 64, u32::MAX as u64))));
    iface.poll(secs(1), &mut dev, &mut sockets);
    assert!(iface.has_ip_addr(LOCAL_A));
    assert_eq!(iface.poll_at(secs(1), &sockets), Some(secs(61)));

    // Once the finite default route expires, poll_at becomes None while LOCAL_A persists.
    iface.poll(secs(61), &mut dev, &mut sockets);
    assert!(iface.routes().get_default_ipv6_route().is_none());
    assert!(iface.has_ip_addr(LOCAL_A));
    assert_eq!(iface.poll_at(secs(61), &sockets), None);

    // Explicit invalidation (valid_lifetime = 0) still removes an infinite prefix.
    dev.push_rx(ra(0, Some(pio(PREFIX_A, 64, 0))));
    iface.poll(secs(10_000_000), &mut dev, &mut sockets);
    assert!(!iface.has_ip_addr(LOCAL_A));
    assert_eq!(iface.poll_at(secs(10_000_000), &sockets), None);

    // Large Instant near i64::MAX micros must saturate rather than panic or wrap negative.
    let near_max = Instant::from_micros(i64::MAX - 1_000_000);
    dev.push_rx(ra(600, Some(pio(PREFIX_B, 64, 700))));
    iface.poll(near_max, &mut dev, &mut sockets);
    assert!(iface.has_ip_addr(LOCAL_B));
    assert!(iface.routes().get_default_ipv6_route().is_some());
    assert_eq!(
        iface.poll_at(near_max, &sockets),
        Some(Instant::from_micros(i64::MAX))
    );
}

#[test]
fn missing_link_local_malformed_ras_and_ip_medium_do_not_panic() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = slaac_iface(&mut dev, false, false);
    let mut sockets = SocketSet::new();

    // Without a link-local address, RS uses :: and omits SLLA (RFC 4861 § 4.1).
    iface.poll(secs(0), &mut dev, &mut sockets);
    let tx = dev.drain_tx();
    let rs = parse_rs(&tx);
    assert_eq!(rs.len(), 1);
    assert_eq!(rs[0].0.src_addr, Ipv6Address::UNSPECIFIED);
    assert_eq!(rs[0].1, NdiscRepr::RouterSolicit { lladdr: None });

    for frame in [
        ra(0, Some(pio(PREFIX_A, 200, 60))),
        ra(0, Some(pio(PREFIX_A, 48, 60))),
        ra(
            0,
            Some(pio(Ipv6Address::new(0xff02, 0, 0, 0, 0, 0, 0, 0), 64, 60)),
        ),
        ra(
            0,
            Some(pio(Ipv6Address::new(0, 0, 0, 0, 0, 0, 0, 2), 64, 60)),
        ),
        ra_raw(
            ROUTER_LL,
            IPV6_LINK_LOCAL_ALL_NODES,
            64,
            600,
            Some(pio(PREFIX_A, 64, 60)),
        ),
        ra_raw(
            Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            IPV6_LINK_LOCAL_ALL_NODES,
            255,
            600,
            Some(pio(PREFIX_A, 64, 60)),
        ),
    ] {
        dev.push_rx(frame);
    }
    iface.poll(secs(1), &mut dev, &mut sockets);
    assert!(iface.ip_addrs().is_empty());
    assert!(iface.routes().get_default_ipv6_route().is_none());

    #[cfg(feature = "medium-ip")]
    {
        let mut ip_dev = TestDevice::new(Medium::Ip);
        let mut cfg = Config::new(HardwareAddress::Ip);
        cfg.slaac = true;
        let mut ip_iface = Interface::new(cfg, &mut ip_dev, Instant::ZERO);
        let mut ip_sockets = SocketSet::new();
        ip_iface.poll(secs(0), &mut ip_dev, &mut ip_sockets);
        assert!(ip_dev.drain_tx().is_empty());
        assert_eq!(ip_iface.poll_at(secs(0), &ip_sockets), None);
    }
}
