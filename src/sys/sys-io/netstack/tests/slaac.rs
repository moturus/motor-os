#![cfg(all(feature = "proto-ipv6-slaac", feature = "medium-ethernet"))]

mod common;

use common::{
    LOCAL_MAC, PEER_MAC, ROUTER_MAC, TestDevice, build_icmpv6, eth_wrap, make_iface, millis, secs,
};
use moto_netstack::iface::{Config, Interface, Ipv6DadState, SocketSet};
use moto_netstack::phy::{ChecksumCapabilities, Medium};
use moto_netstack::time::{Duration, Instant};
use moto_netstack::wire::{
    EthernetAddress, EthernetFrame, EthernetProtocol, HardwareAddress, IPV6_LINK_LOCAL_ALL_NODES,
    IPV6_LINK_LOCAL_ALL_ROUTERS, Icmpv6Packet, Icmpv6Repr, IpAddress, IpCidr, IpProtocol,
    Ipv6Address, Ipv6Cidr, Ipv6Packet, Ipv6Repr, NdiscNeighborFlags, NdiscPrefixInfoFlags,
    NdiscPrefixInformation, NdiscRepr, NdiscRouterFlags,
};

const ROUTER_LL: Ipv6Address = Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
const LOCAL_LL: Ipv6Address = Ipv6Address::new(0xfe80, 0, 0, 0, 0x0002, 0x02ff, 0xfe02, 0x0202);
const PREFIX_A: Ipv6Address = Ipv6Address::new(0x2001, 0xdb8, 0x3, 0, 0, 0, 0, 0);
const LOCAL_A: Ipv6Address =
    Ipv6Address::new(0x2001, 0xdb8, 0x3, 0, 0x0002, 0x02ff, 0xfe02, 0x0202);
const PREFIX_B: Ipv6Address = Ipv6Address::new(0x2001, 0xdb8, 0x4, 0, 0, 0, 0, 0);
const LOCAL_B: Ipv6Address =
    Ipv6Address::new(0x2001, 0xdb8, 0x4, 0, 0x0002, 0x02ff, 0xfe02, 0x0202);

fn slaac_iface(dev: &mut TestDevice, with_ll: bool, auto_echo: bool) -> Interface {
    let addrs = if with_ll {
        vec![IpCidr::Ipv6(Ipv6Cidr::new(LOCAL_LL, 64))]
    } else {
        Vec::new()
    };
    make_iface(
        dev,
        HardwareAddress::Ethernet(LOCAL_MAC),
        &addrs,
        Instant::ZERO,
        |cfg| {
            cfg.slaac = true;
            cfg.auto_icmp_echo_reply = auto_echo;
        },
    )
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
    eth_wrap(
        ROUTER_MAC,
        dst_mac,
        EthernetProtocol::Ipv6,
        &build_icmpv6(src_ip, dst_ip, hop_limit, ra),
    )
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

fn parse_dad_ns_targets(frames: &[Vec<u8>]) -> Vec<Ipv6Address> {
    frames
        .iter()
        .filter_map(|frame| {
            let eth = EthernetFrame::new_checked(frame.as_slice()).ok()?;
            if eth.ethertype() != EthernetProtocol::Ipv6 {
                return None;
            }
            let ip_pkt = Ipv6Packet::new_checked(eth.payload()).ok()?;
            let ip = Ipv6Repr::parse(&ip_pkt).ok()?;
            if ip.next_header != IpProtocol::Icmpv6 || !ip.src_addr.is_unspecified() {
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
                Icmpv6Repr::Ndisc(NdiscRepr::NeighborSolicit {
                    target_addr,
                    lladdr: None,
                }) => Some(target_addr),
                _ => None,
            }
        })
        .collect()
}

#[test]
fn unanswered_rs_finishes_discovery_without_busy_loop() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = slaac_iface(&mut dev, true, false);
    let mut sockets = SocketSet::new();

    assert_eq!(iface.poll_delay(secs(0), &sockets), Some(Duration::ZERO));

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

    iface.poll(secs(3), &mut dev, &mut sockets);
    assert_eq!(drain_rs_count(&mut dev), 0);
    assert_eq!(iface.poll_at(secs(3), &sockets), Some(secs(4)));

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
    let mut iface = make_iface(
        &mut dev,
        HardwareAddress::Ethernet(LOCAL_MAC),
        &[IpCidr::Ipv6(Ipv6Cidr::new(LOCAL_LL, 64))],
        Instant::ZERO,
        |cfg| {
            cfg.slaac = true;
            cfg.discovery_silent_time = Duration::from_secs(10);
        },
    );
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

    dev.push_rx(ra_raw(
        ROUTER_LL,
        LOCAL_LL,
        255,
        600,
        Some(pio(PREFIX_A, 64, 700)),
    ));
    iface.poll(secs(1), &mut dev, &mut sockets);
    let tx = dev.drain_tx();
    assert_eq!(parse_rs(&tx).len(), 0);
    assert_eq!(parse_dad_ns_targets(&tx), vec![LOCAL_A]);
    assert_eq!(iface.ipv6_dad_state(LOCAL_A), Ipv6DadState::Tentative);
    assert!(!iface.has_ip_addr(LOCAL_A));
    assert_eq!(
        iface
            .routes()
            .get_default_ipv6_route()
            .and_then(|r| r.via_router),
        Some(IpAddress::Ipv6(ROUTER_LL))
    );
    assert_eq!(iface.slaac_updated_at(), secs(1));
    assert_eq!(iface.poll_at(secs(1), &sockets), Some(secs(2)));
    assert_eq!(iface.poll_maintenance_at(secs(1), &sockets), Some(secs(2)));

    iface.poll(secs(2), &mut dev, &mut sockets);
    assert_eq!(iface.ipv6_dad_state(LOCAL_A), Ipv6DadState::Assigned);
    assert!(iface.has_ip_addr(LOCAL_A));
    assert_eq!(iface.slaac_updated_at(), secs(2));
    assert_eq!(iface.poll_at(secs(2), &sockets), Some(secs(601)));

    iface.poll(secs(5), &mut dev, &mut sockets);
    assert_eq!(drain_rs_count(&mut dev), 0);
    assert_eq!(iface.poll_at(secs(5), &sockets), Some(secs(601)));

    assert_eq!(iface.poll_delay(secs(601), &sockets), Some(Duration::ZERO));
    iface.poll(secs(601), &mut dev, &mut sockets);
    assert!(iface.routes().get_default_ipv6_route().is_none());
    assert!(iface.has_ip_addr(LOCAL_A));
    assert_eq!(iface.slaac_updated_at(), secs(601));
    assert_eq!(iface.poll_at(secs(601), &sockets), Some(secs(701)));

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

    let peer = Ipv6Address::new(0x2001, 0xdb8, 0x3, 0, 0, 0, 0, 9);
    let echo_frame = || {
        eth_wrap(
            PEER_MAC,
            LOCAL_MAC,
            EthernetProtocol::Ipv6,
            &build_icmpv6(
                peer,
                LOCAL_A,
                64,
                Icmpv6Repr::EchoRequest {
                    ident: 7,
                    seq_no: 1,
                    data: b"ping",
                },
            ),
        )
    };
    dev.push_rx(ra(600, Some(pio(PREFIX_A, 64, 10))));
    dev.push_rx(echo_frame());
    iface.poll(secs(1), &mut dev, &mut sockets);
    // While tentative, the same-batch EchoRequest must be ignored; only the DAD NS goes out.
    assert!(!iface.has_ip_addr(LOCAL_A));
    assert_eq!(iface.ipv6_dad_state(LOCAL_A), Ipv6DadState::Tentative);
    let tx = dev.drain_tx();
    assert_eq!(tx.len(), 1);
    assert_eq!(parse_dad_ns_targets(&tx), vec![LOCAL_A]);

    // After 1s DAD completes; a subsequent EchoRequest is answered sourced from LOCAL_A.
    dev.push_rx(echo_frame());
    iface.poll(secs(2), &mut dev, &mut sockets);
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

    // Fill all remaining prefix slots (expiring at t=11s) and verify surplus is ignored.
    let cap = moto_netstack::config::IFACE_MAX_PREFIX_COUNT;
    let extra_prefix = |i: u16| Ipv6Address::new(0x2001, 0xdb8, 0x10 + i, 0, 0, 0, 0, 0);
    let extra_local =
        |i: u16| Ipv6Address::new(0x2001, 0xdb8, 0x10 + i, 0, 0x0002, 0x02ff, 0xfe02, 0x0202);
    for i in 0..(cap - 1) {
        dev.push_rx(ra(600, Some(pio(extra_prefix(i as u16), 64, 9))));
    }
    dev.push_rx(ra(600, Some(pio(extra_prefix(cap as u16), 64, 9))));
    iface.poll(secs(2), &mut dev, &mut sockets);
    dev.drain_tx();
    iface.poll(secs(3), &mut dev, &mut sockets);
    dev.drain_tx();
    for i in 0..(cap - 1) {
        assert!(iface.has_ip_addr(extra_local(i as u16)));
    }
    assert!(!iface.has_ip_addr(extra_local(cap as u16)));

    // At t=11s all `cap` prefixes are expired; poll_ingress_single reaps them before inserting PREFIX_B.
    dev.push_rx(ra(600, Some(pio(PREFIX_B, 64, 500))));
    iface.poll_ingress_single(secs(11), &mut dev, &mut sockets);
    assert!(!iface.has_ip_addr(LOCAL_A));
    for i in 0..(cap - 1) {
        assert!(!iface.has_ip_addr(extra_local(i as u16)));
    }
    assert_eq!(iface.ipv6_dad_state(LOCAL_B), Ipv6DadState::Tentative);
    assert!(!iface.has_ip_addr(LOCAL_B));
    assert_eq!(iface.poll_delay(secs(11), &sockets), Some(Duration::ZERO));

    iface.poll_egress(secs(11), &mut dev, &mut sockets);
    assert_eq!(parse_dad_ns_targets(&dev.drain_tx()), vec![LOCAL_B]);
    assert_eq!(iface.poll_at(secs(11), &sockets), Some(secs(12)));

    iface.poll(secs(12), &mut dev, &mut sockets);
    assert!(iface.has_ip_addr(LOCAL_B));
    assert_eq!(iface.poll_at(secs(12), &sockets), Some(secs(511)));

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

    // Unsolicited RA before any RS (Initial): installs route, starts DAD, and still sends RS #1.
    dev.push_rx(ra(2, Some(pio(PREFIX_A, 64, 20))));
    iface.poll(secs(0), &mut dev, &mut sockets);
    assert!(!iface.has_ip_addr(LOCAL_A));
    assert_eq!(iface.ipv6_dad_state(LOCAL_A), Ipv6DadState::Tentative);
    assert!(iface.routes().get_default_ipv6_route().is_some());
    let tx = dev.drain_tx();
    assert_eq!(parse_rs(&tx).len(), 1);
    assert_eq!(parse_dad_ns_targets(&tx), vec![LOCAL_A]);
    assert_eq!(iface.poll_at(secs(0), &sockets), Some(secs(1)));

    iface.poll(secs(1), &mut dev, &mut sockets);
    assert!(iface.has_ip_addr(LOCAL_A));
    assert_eq!(iface.poll_at(secs(1), &sockets), Some(secs(2)));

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

    // Unsolicited RA after discovery finished (Done): runs DAD, maintained and expired cleanly.
    dev.push_rx(ra(30, Some(pio(PREFIX_B, 64, 60))));
    iface.poll(secs(50), &mut dev, &mut sockets);
    let tx = dev.drain_tx();
    assert_eq!(parse_rs(&tx).len(), 0);
    assert_eq!(parse_dad_ns_targets(&tx), vec![LOCAL_B]);
    assert!(!iface.has_ip_addr(LOCAL_B));
    assert_eq!(iface.poll_at(secs(50), &sockets), Some(secs(51)));

    iface.poll(secs(51), &mut dev, &mut sockets);
    assert!(iface.has_ip_addr(LOCAL_B));
    assert_eq!(iface.poll_at(secs(51), &sockets), Some(secs(80)));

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

    dev.tx_capacity = Some(0);
    for s in [0, 2] {
        iface.poll(secs(s), &mut dev, &mut sockets);
        assert!(dev.drain_tx().is_empty());
        assert_eq!(iface.poll_delay(secs(s), &sockets), Some(Duration::ZERO));
        // TX-blocked RS solicitation must not arm a maintenance wake.
        assert_eq!(iface.poll_maintenance_at(secs(s), &sockets), None);
    }

    dev.tx_capacity = None;
    iface.poll(secs(3), &mut dev, &mut sockets);
    assert_eq!(drain_rs_count(&mut dev), 1);
    assert_eq!(iface.poll_at(secs(3), &sockets), Some(secs(7)));

    dev.push_rx(ra(0, Some(pio(PREFIX_A, 64, 60))));
    iface.poll(secs(4), &mut dev, &mut sockets);
    assert_eq!(parse_dad_ns_targets(&dev.drain_tx()), vec![LOCAL_A]);
    assert!(!iface.has_ip_addr(LOCAL_A));
    assert!(iface.routes().get_default_ipv6_route().is_none());
    assert_eq!(iface.poll_at(secs(4), &sockets), Some(secs(5)));
    assert_eq!(iface.poll_maintenance_at(secs(4), &sockets), Some(secs(5)));

    iface.poll(secs(5), &mut dev, &mut sockets);
    assert!(iface.has_ip_addr(LOCAL_A));
    assert_eq!(iface.poll_at(secs(5), &sockets), Some(secs(7)));
    // Maintenance deadline tracks prefix expiry (64s), ignoring TX RS retry (7s).
    assert_eq!(iface.poll_maintenance_at(secs(5), &sockets), Some(secs(64)));

    // Under indefinite TX exhaustion, prefix still expires on its maintenance deadline.
    dev.tx_capacity = Some(0);
    iface.poll(secs(64), &mut dev, &mut sockets);
    assert!(!iface.has_ip_addr(LOCAL_A));
    assert_eq!(iface.poll_maintenance_at(secs(64), &sockets), None);

    // Reopen TX and verify remaining solicitations still proceed.
    dev.tx_capacity = None;
    iface.poll(secs(65), &mut dev, &mut sockets);
    assert_eq!(drain_rs_count(&mut dev), 1);
    assert_eq!(iface.poll_at(secs(65), &sockets), Some(secs(69)));

    iface.poll(secs(69), &mut dev, &mut sockets);
    assert_eq!(drain_rs_count(&mut dev), 1);
    assert_eq!(iface.poll_at(secs(69), &sockets), None);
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
    dev.drain_tx();
    assert!(!iface.has_ip_addr(LOCAL_A));
    assert_eq!(iface.poll_at(secs(1), &sockets), Some(secs(2)));

    iface.poll(secs(2), &mut dev, &mut sockets);
    assert!(iface.has_ip_addr(LOCAL_A));
    assert_eq!(iface.poll_at(secs(2), &sockets), Some(secs(61)));

    iface.poll(secs(61), &mut dev, &mut sockets);
    assert!(iface.routes().get_default_ipv6_route().is_none());
    assert!(iface.has_ip_addr(LOCAL_A));
    assert_eq!(iface.poll_at(secs(61), &sockets), None);

    dev.push_rx(ra(0, Some(pio(PREFIX_A, 64, 0))));
    iface.poll(secs(10_000_000), &mut dev, &mut sockets);
    assert!(!iface.has_ip_addr(LOCAL_A));
    assert_eq!(iface.poll_at(secs(10_000_000), &sockets), None);

    let near_max = Instant::from_micros(i64::MAX - 500_000);
    dev.push_rx(ra(600, Some(pio(PREFIX_B, 64, u32::MAX as u64))));
    iface.poll(near_max, &mut dev, &mut sockets);
    assert_eq!(parse_dad_ns_targets(&dev.drain_tx()), vec![LOCAL_B]);
    assert!(iface.routes().get_default_ipv6_route().is_some());
    assert_eq!(
        iface.poll_at(near_max, &sockets),
        Some(Instant::from_micros(i64::MAX))
    );
    iface.poll(Instant::from_micros(i64::MAX), &mut dev, &mut sockets);
    assert!(iface.has_ip_addr(LOCAL_B));
    assert!(iface.routes().get_default_ipv6_route().is_none());
}

#[test]
fn missing_link_local_malformed_ras_and_ip_medium_do_not_panic() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = slaac_iface(&mut dev, false, false);
    let mut sockets = SocketSet::new();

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

#[test]
fn slaac_tentative_link_local_rs_and_duplicate_prefix_not_reprobed() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = slaac_iface(&mut dev, false, false);
    let mut sockets = SocketSet::new();
    #[cfg(feature = "socket-udp")]
    {
        use moto_netstack::socket::udp;
        let h = sockets.add(
            1,
            udp::Socket::new(
                udp::PacketBuffer::new(vec![], vec![]),
                udp::PacketBuffer::new(vec![], vec![]),
            ),
        );
        sockets.udp_bind(h, 4000).unwrap();
    }

    // Autoconf link-local starts tentative: initial RS uses `::` with no SLLA.
    assert!(iface.add_autoconf_ipv6_cidr(Ipv6Cidr::new(LOCAL_LL, 64)));
    iface.poll(secs(0), &mut dev, &mut sockets);
    let tx = dev.drain_tx();
    assert_eq!(parse_dad_ns_targets(&tx), vec![LOCAL_LL]);
    let rs = parse_rs(&tx);
    assert_eq!(rs.len(), 1);
    assert_eq!(rs[0].0.src_addr, Ipv6Address::UNSPECIFIED);
    assert_eq!(rs[0].1, NdiscRepr::RouterSolicit { lladdr: None });

    // Once link-local passes DAD, subsequent RS retries use it with SLLA.
    iface.poll(secs(1), &mut dev, &mut sockets);
    assert!(iface.has_ip_addr(LOCAL_LL));
    iface.poll(secs(4), &mut dev, &mut sockets);
    let tx = dev.drain_tx();
    let rs = parse_rs(&tx);
    assert_eq!(rs.len(), 1);
    assert_eq!(rs[0].0.src_addr, LOCAL_LL);
    assert_eq!(
        rs[0].1,
        NdiscRepr::RouterSolicit {
            lladdr: Some(LOCAL_MAC.into())
        }
    );

    // Receive RA for PREFIX_A -> DAD NS sent, peer defends with NA -> Duplicate.
    dev.push_rx(ra(600, Some(pio(PREFIX_A, 64, 60))));
    iface.poll(secs(5), &mut dev, &mut sockets);
    assert_eq!(parse_dad_ns_targets(&dev.drain_tx()), vec![LOCAL_A]);
    assert_eq!(iface.ipv6_dad_state(LOCAL_A), Ipv6DadState::Tentative);

    let defend_na = eth_wrap(
        PEER_MAC,
        EthernetAddress([0x33, 0x33, 0x00, 0x00, 0x00, 0x01]),
        EthernetProtocol::Ipv6,
        &build_icmpv6(
            LOCAL_A,
            IPV6_LINK_LOCAL_ALL_NODES,
            255,
            Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
                flags: NdiscNeighborFlags::OVERRIDE,
                target_addr: LOCAL_A,
                lladdr: Some(PEER_MAC.into()),
            }),
        ),
    );
    dev.push_rx(defend_na);
    iface.poll(millis(5_100), &mut dev, &mut sockets);
    assert_eq!(iface.ipv6_dad_state(LOCAL_A), Ipv6DadState::Duplicate);
    assert_eq!(iface.slaac_updated_at(), millis(5_100));
    assert!(!iface.has_ip_addr(LOCAL_A));

    // Past the 1s window and across repeated RAs for PREFIX_A, LOCAL_A is never re-probed
    // or assigned, while PREFIX_B still probes and assigns cleanly.
    iface.poll(secs(6), &mut dev, &mut sockets);
    assert!(!iface.has_ip_addr(LOCAL_A));
    dev.push_rx(ra(600, Some(pio(PREFIX_A, 64, 60))));
    dev.push_rx(ra(600, Some(pio(PREFIX_B, 64, 60))));
    iface.poll(secs(10), &mut dev, &mut sockets);
    assert_eq!(parse_dad_ns_targets(&dev.drain_tx()), vec![LOCAL_B]);
    assert_eq!(iface.ipv6_dad_state(LOCAL_A), Ipv6DadState::Duplicate);
    assert!(!iface.has_ip_addr(LOCAL_A));

    iface.poll(secs(11), &mut dev, &mut sockets);
    assert_eq!(iface.ipv6_dad_state(LOCAL_B), Ipv6DadState::Assigned);
    assert!(iface.has_ip_addr(LOCAL_B));
    assert_eq!(iface.ipv6_dad_state(LOCAL_A), Ipv6DadState::Duplicate);

    // When PREFIX_A expires at t=70s, its Duplicate slot is reclaimed.
    iface.poll(secs(70), &mut dev, &mut sockets);
    assert_eq!(iface.ipv6_dad_state(LOCAL_A), Ipv6DadState::Unconfigured);
}
