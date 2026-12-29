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
    flags: NdiscRouterFlags,
    router_lt_s: u64,
    prefixes: &[NdiscPrefixInformation],
) -> Vec<u8> {
    let dst_mac = if dst_ip == IPV6_LINK_LOCAL_ALL_NODES {
        EthernetAddress([0x33, 0x33, 0x00, 0x00, 0x00, 0x01])
    } else {
        LOCAL_MAC
    };
    let mut prefix_info = [None; moto_netstack::config::IFACE_MAX_PREFIX_COUNT];
    for (slot, &pio) in prefix_info.iter_mut().zip(prefixes.iter()) {
        *slot = Some(pio);
    }
    let ra = Icmpv6Repr::Ndisc(NdiscRepr::RouterAdvert {
        hop_limit: 64,
        flags,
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
    let slice: Vec<_> = prefix_info.into_iter().collect();
    ra_raw(
        ROUTER_LL,
        IPV6_LINK_LOCAL_ALL_NODES,
        255,
        NdiscRouterFlags::empty(),
        router_lt_s,
        &slice,
    )
}

fn pio(prefix: Ipv6Address, prefix_len: u8, valid_s: u64) -> NdiscPrefixInformation {
    let pref_s = if valid_s == u32::MAX as u64 {
        valid_s
    } else {
        valid_s / 2
    };
    NdiscPrefixInformation {
        prefix_len,
        flags: NdiscPrefixInfoFlags::ON_LINK | NdiscPrefixInfoFlags::ADDRCONF,
        valid_lifetime: Duration::from_secs(valid_s),
        preferred_lifetime: Duration::from_secs(pref_s),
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
        NdiscRouterFlags::empty(),
        600,
        &[pio(PREFIX_A, 64, 700)],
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
    assert_eq!(iface.poll_at(secs(2), &sockets), Some(secs(351)));

    iface.poll(secs(5), &mut dev, &mut sockets);
    assert_eq!(drain_rs_count(&mut dev), 0);
    assert_eq!(iface.poll_at(secs(5), &sockets), Some(secs(351)));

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
    iface.poll(secs(2), &mut dev, &mut sockets);
    assert!(iface.has_ip_addr(LOCAL_A));
    dev.push_rx(echo_frame());
    iface.poll(secs(2), &mut dev, &mut sockets);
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
    assert_eq!(iface.poll_at(secs(12), &sockets), Some(secs(261)));

    dev.push_rx(ra(0, Some(pio(PREFIX_B, 64, 0))));
    iface.poll(secs(20), &mut dev, &mut sockets);
    assert!(iface.routes().get_default_ipv6_route().is_none());
    assert_eq!(iface.slaac_on_link_prefixes().count(), 0);
    assert!(iface.has_ip_addr(LOCAL_B) && iface.is_ipv6_addr_deprecated(LOCAL_B));
    assert!(
        iface
            .ip_addrs()
            .contains(&IpCidr::Ipv6(Ipv6Cidr::new(LOCAL_B, 128)))
    );
    assert_eq!(iface.poll_at(secs(20), &sockets), Some(secs(511)));

    iface.poll(secs(511), &mut dev, &mut sockets);
    assert!(!iface.has_ip_addr(LOCAL_B));
    assert_eq!(iface.poll_at(secs(511), &sockets), None);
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
    assert_eq!(iface.poll_at(secs(8), &sockets), Some(secs(10)));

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
    // Maintenance deadline tracks prefix deprecation (34s), ignoring TX RS retry (7s).
    assert_eq!(iface.poll_maintenance_at(secs(5), &sockets), Some(secs(34)));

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
    assert_eq!(iface.slaac_on_link_prefixes().count(), 0);
    assert!(iface.has_ip_addr(LOCAL_A) && iface.is_ipv6_addr_deprecated(LOCAL_A));
    assert!(
        iface
            .ip_addrs()
            .contains(&IpCidr::Ipv6(Ipv6Cidr::new(LOCAL_A, 128)))
    );
    assert_eq!(
        iface.poll_at(secs(10_000_000), &sockets),
        Some(secs(10_007_200))
    );

    iface.poll(secs(10_007_200), &mut dev, &mut sockets);
    assert!(!iface.has_ip_addr(LOCAL_A));
    assert_eq!(iface.poll_at(secs(10_007_200), &sockets), None);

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
            NdiscRouterFlags::empty(),
            600,
            &[pio(PREFIX_A, 64, 60)],
        ),
        ra_raw(
            Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            IPV6_LINK_LOCAL_ALL_NODES,
            255,
            NdiscRouterFlags::empty(),
            600,
            &[pio(PREFIX_A, 64, 60)],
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

#[cfg(feature = "socket-udp")]
#[test]
fn ra_flags_multi_pio_on_link_and_off_link_prefixes() {
    use moto_netstack::socket::udp;

    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = slaac_iface(&mut dev, true, false);
    let mut sockets = SocketSet::new();

    // 1. RA with router_lifetime == 0 still updates M/O flags and slaac_updated_at without
    //    installing a default route or stopping RS retries.
    iface.poll(secs(0), &mut dev, &mut sockets);
    assert_eq!(drain_rs_count(&mut dev), 1);
    dev.push_rx(ra_raw(
        ROUTER_LL,
        IPV6_LINK_LOCAL_ALL_NODES,
        255,
        NdiscRouterFlags::MANAGED | NdiscRouterFlags::OTHER,
        0,
        &[],
    ));
    iface.poll(secs(1), &mut dev, &mut sockets);
    assert_eq!(
        iface.slaac_router_flags(),
        NdiscRouterFlags::MANAGED | NdiscRouterFlags::OTHER
    );
    assert_eq!(iface.slaac_updated_at(), secs(1));
    assert!(iface.routes().get_default_ipv6_route().is_none());
    assert_eq!(iface.poll_at(secs(1), &sockets), Some(secs(4)));

    // 2. Multi-PIO RA:
    //    - PREFIX_A: L=1, A=0 (on-link only, no SLAAC address)
    //    - PREFIX_B: L=0, A=1 (SLAAC /128 off-link per RFC 5942 §4)
    //    - PREFIX_C: L=1, A=1 with preferred > valid (L=1 kept, A=1 rejected per RFC 4862 §5.5.3)
    let prefix_c = Ipv6Address::new(0x2001, 0xdb8, 5, 0, 0, 0, 0, 0);
    let local_c = Ipv6Address::new(0x2001, 0xdb8, 5, 0, 0x0002, 0x02ff, 0xfe02, 0x0202);
    let dhcp_ip = Ipv6Address::new(0x2001, 0xdb8, 3, 0, 0, 0, 0, 0x42);
    iface.update_ip_addrs(|a| a.push(IpCidr::Ipv6(Ipv6Cidr::new(dhcp_ip, 128))));

    let pios = [
        NdiscPrefixInformation {
            prefix_len: 64,
            flags: NdiscPrefixInfoFlags::ON_LINK,
            valid_lifetime: Duration::from_secs(60),
            preferred_lifetime: Duration::ZERO,
            prefix: PREFIX_A,
        },
        NdiscPrefixInformation {
            prefix_len: 64,
            flags: NdiscPrefixInfoFlags::ADDRCONF,
            valid_lifetime: Duration::from_secs(60),
            preferred_lifetime: Duration::from_secs(30),
            prefix: PREFIX_B,
        },
        NdiscPrefixInformation {
            prefix_len: 64,
            flags: NdiscPrefixInfoFlags::ON_LINK | NdiscPrefixInfoFlags::ADDRCONF,
            valid_lifetime: Duration::from_secs(60),
            preferred_lifetime: Duration::from_secs(90),
            prefix: prefix_c,
        },
    ];
    dev.push_rx(ra_raw(
        ROUTER_LL,
        IPV6_LINK_LOCAL_ALL_NODES,
        255,
        NdiscRouterFlags::MANAGED,
        600,
        &pios,
    ));
    iface.poll(secs(2), &mut dev, &mut sockets);
    assert_eq!(parse_dad_ns_targets(&dev.drain_tx()), vec![LOCAL_B]);
    assert_eq!(iface.slaac_router_flags(), NdiscRouterFlags::MANAGED);
    assert_eq!(
        iface.slaac_on_link_prefixes().collect::<Vec<_>>(),
        vec![Ipv6Cidr::new(PREFIX_A, 64), Ipv6Cidr::new(prefix_c, 64)]
    );

    // Promote LOCAL_B after 1s DAD; verify /128 CIDR and absence of LOCAL_A / local_c.
    iface.poll(secs(3), &mut dev, &mut sockets);
    assert!(!iface.has_ip_addr(LOCAL_A) && !iface.has_ip_addr(local_c));
    assert!(
        iface
            .ip_addrs()
            .contains(&IpCidr::Ipv6(Ipv6Cidr::new(LOCAL_B, 128)))
    );

    // Verify routing: peer in L=1 PREFIX_A resolves directly (NS target == peer);
    // peer in L=0 PREFIX_B resolves via default router (NS target == ROUTER_LL).
    let ns_target = |frames: &[Vec<u8>]| -> Option<Ipv6Address> {
        frames.iter().find_map(|f| {
            let eth = EthernetFrame::new_checked(f.as_slice()).ok()?;
            let ip_pkt = Ipv6Packet::new_checked(eth.payload()).ok()?;
            let ip = Ipv6Repr::parse(&ip_pkt).ok()?;
            let icmp_pkt = Icmpv6Packet::new_checked(ip_pkt.payload()).ok()?;
            match Icmpv6Repr::parse(
                &ip.src_addr,
                &ip.dst_addr,
                &icmp_pkt,
                &ChecksumCapabilities::default(),
            )
            .ok()?
            {
                Icmpv6Repr::Ndisc(NdiscRepr::NeighborSolicit { target_addr, .. }) => {
                    Some(target_addr)
                }
                _ => None,
            }
        })
    };
    let h = sockets.add(
        1,
        udp::Socket::new(
            udp::PacketBuffer::new(vec![], vec![]),
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 128]),
        ),
    );
    sockets.udp_bind(h, 5000).unwrap();

    let peer_a = Ipv6Address::new(0x2001, 0xdb8, 3, 0, 0, 0, 0, 0x99);
    sockets
        .get_mut::<udp::Socket>(h)
        .send_slice(b"onlink", (peer_a, 6000))
        .unwrap();
    iface.poll(secs(4), &mut dev, &mut sockets);
    assert_eq!(ns_target(&dev.drain_tx()), Some(peer_a));

    // Drop queued datagram by switching to a fresh socket for off-link PREFIX_B peer.
    let h2 = sockets.add(
        2,
        udp::Socket::new(
            udp::PacketBuffer::new(vec![], vec![]),
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 2], vec![0; 64]),
        ),
    );
    sockets.udp_bind(h2, 5001).unwrap();
    let peer_b = Ipv6Address::new(0x2001, 0xdb8, 4, 0, 0, 0, 0, 0x99);
    sockets
        .get_mut::<udp::Socket>(h2)
        .send_slice(b"offlink", (peer_b, 6000))
        .unwrap();
    iface.poll(secs(5), &mut dev, &mut sockets);
    assert_eq!(ns_target(&dev.drain_tx()), Some(ROUTER_LL));

    // Expire L=1 PREFIX_A explicitly (valid_lifetime = 0) -> no longer on-link.
    dev.push_rx(ra_raw(
        ROUTER_LL,
        IPV6_LINK_LOCAL_ALL_NODES,
        255,
        NdiscRouterFlags::MANAGED,
        600,
        &[NdiscPrefixInformation {
            prefix_len: 64,
            flags: NdiscPrefixInfoFlags::ON_LINK,
            valid_lifetime: Duration::ZERO,
            preferred_lifetime: Duration::ZERO,
            prefix: PREFIX_A,
        }],
    ));
    iface.poll(secs(6), &mut dev, &mut sockets);
    assert_eq!(
        iface.slaac_on_link_prefixes().collect::<Vec<_>>(),
        vec![Ipv6Cidr::new(prefix_c, 64)]
    );

    // Toggling L=1 on an active A=1 prefix upgrades LOCAL_B /128 -> /64 and downgrades /64 -> /128.
    dev.push_rx(ra_raw(
        ROUTER_LL,
        IPV6_LINK_LOCAL_ALL_NODES,
        255,
        NdiscRouterFlags::MANAGED,
        600,
        &[NdiscPrefixInformation {
            prefix_len: 64,
            flags: NdiscPrefixInfoFlags::ON_LINK,
            valid_lifetime: Duration::from_secs(60),
            preferred_lifetime: Duration::ZERO,
            prefix: PREFIX_B,
        }],
    ));
    iface.poll(secs(7), &mut dev, &mut sockets);
    assert!(
        iface
            .ip_addrs()
            .contains(&IpCidr::Ipv6(Ipv6Cidr::new(LOCAL_B, 64)))
    );
    assert_eq!(iface.slaac_updated_at(), secs(7));

    dev.push_rx(ra_raw(
        ROUTER_LL,
        IPV6_LINK_LOCAL_ALL_NODES,
        255,
        NdiscRouterFlags::MANAGED,
        600,
        &[NdiscPrefixInformation {
            prefix_len: 64,
            flags: NdiscPrefixInfoFlags::ON_LINK,
            valid_lifetime: Duration::ZERO,
            preferred_lifetime: Duration::ZERO,
            prefix: PREFIX_B,
        }],
    ));
    iface.poll(secs(8), &mut dev, &mut sockets);
    assert!(
        iface
            .ip_addrs()
            .contains(&IpCidr::Ipv6(Ipv6Cidr::new(LOCAL_B, 128)))
    );
    assert!(
        !iface
            .ip_addrs()
            .contains(&IpCidr::Ipv6(Ipv6Cidr::new(LOCAL_B, 64)))
    );
    assert_eq!(iface.slaac_updated_at(), secs(8));
}

#[test]
fn rfc6724_source_selection_avoids_deprecated_and_orders_rules_lexicographically() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = slaac_iface(&mut dev, false, false);
    let mut sockets = SocketSet::new();

    // Put a static global address BEFORE link-local to verify Rule 2 is order-independent.
    let static_global = Ipv6Address::new(0x2001, 0xdb8, 9, 0, 0, 0, 0, 1);
    iface.update_ip_addrs(|a| {
        a.push(IpCidr::Ipv6(Ipv6Cidr::new(static_global, 64)));
        a.push(IpCidr::Ipv6(Ipv6Cidr::new(LOCAL_LL, 64)));
    });
    assert_eq!(iface.get_source_address_ipv6(&ROUTER_LL), LOCAL_LL);
    assert_eq!(
        iface.get_source_address_ipv6(&Ipv6Address::new(0xff02, 0, 0, 0, 0, 0, 1, 2)),
        LOCAL_LL
    );

    // Replace static global with two SLAAC prefixes: PREFIX_A deprecates at t=11s, PREFIX_B at t=61s.
    iface.update_ip_addrs(|a| *a = vec![IpCidr::Ipv6(Ipv6Cidr::new(LOCAL_LL, 64))]);
    let pio_a = NdiscPrefixInformation {
        prefix_len: 64,
        flags: NdiscPrefixInfoFlags::ON_LINK | NdiscPrefixInfoFlags::ADDRCONF,
        valid_lifetime: Duration::from_secs(60),
        preferred_lifetime: Duration::from_secs(10),
        prefix: PREFIX_A,
    };
    let pio_b = NdiscPrefixInformation {
        prefix_len: 64,
        flags: NdiscPrefixInfoFlags::ON_LINK | NdiscPrefixInfoFlags::ADDRCONF,
        valid_lifetime: Duration::from_secs(60),
        preferred_lifetime: Duration::from_secs(60),
        prefix: PREFIX_B,
    };
    dev.push_rx(ra_raw(
        ROUTER_LL,
        IPV6_LINK_LOCAL_ALL_NODES,
        255,
        NdiscRouterFlags::empty(),
        600,
        &[pio_a, pio_b],
    ));
    iface.poll(secs(1), &mut dev, &mut sockets);
    dev.drain_tx();
    iface.poll(secs(2), &mut dev, &mut sockets);
    assert!(iface.has_ip_addr(LOCAL_A) && iface.has_ip_addr(LOCAL_B));
    assert!(!iface.is_ipv6_addr_deprecated(LOCAL_A) && !iface.is_ipv6_addr_deprecated(LOCAL_B));

    let dst_a = Ipv6Address::new(0x2001, 0xdb8, 3, 0, 0, 0, 0, 0x99);
    let dst_b = Ipv6Address::new(0x2001, 0xdb8, 4, 0, 0, 0, 0, 0x99);
    assert_eq!(iface.get_source_address_ipv6(&dst_a), LOCAL_A);
    assert_eq!(iface.get_source_address_ipv6(&dst_b), LOCAL_B);

    // At t=11s, LOCAL_A is deprecated while LOCAL_B is preferred:
    // - Rule 3 beats Rule 8: dst_a prefers non-deprecated LOCAL_B over longer-prefix LOCAL_A.
    // - Rule 1 beats Rule 3: exact destination LOCAL_A still selects LOCAL_A.
    iface.poll(secs(11), &mut dev, &mut sockets);
    assert!(iface.is_ipv6_addr_deprecated(LOCAL_A) && !iface.is_ipv6_addr_deprecated(LOCAL_B));
    assert_eq!(iface.get_source_address_ipv6(&dst_a), LOCAL_B);
    assert_eq!(iface.get_source_address_ipv6(&LOCAL_A), LOCAL_A);

    // Deprecate LOCAL_B immediately (preferred_lifetime = 0):
    // - Immediate deprecation bumps slaac_updated_at.
    // - Rule 2 beats Rule 3: global dst_b and NAT64 64:ff9b::1 select deprecated global over LOCAL_LL.
    dev.push_rx(ra_raw(
        ROUTER_LL,
        IPV6_LINK_LOCAL_ALL_NODES,
        255,
        NdiscRouterFlags::empty(),
        600,
        &[NdiscPrefixInformation {
            preferred_lifetime: Duration::ZERO,
            ..pio_b
        }],
    ));
    iface.poll(secs(12), &mut dev, &mut sockets);
    assert!(iface.is_ipv6_addr_deprecated(LOCAL_B));
    assert_eq!(iface.slaac_updated_at(), secs(12));
    assert_eq!(iface.get_source_address_ipv6(&dst_b), LOCAL_B);
    let nat64 = Ipv6Address::new(0x0064, 0xff9b, 0, 0, 0, 0, 0xc000, 0x0201);
    assert_ne!(iface.get_source_address_ipv6(&nat64), LOCAL_LL);
    assert_eq!(iface.get_source_address_ipv6(&ROUTER_LL), LOCAL_LL);
}

#[test]
fn preferred_lifetime_wakes_poll_marks_deprecated_and_refreshes_without_busy_loop() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = slaac_iface(&mut dev, true, false);
    let mut sockets = SocketSet::new();

    iface.poll(secs(0), &mut dev, &mut sockets);
    assert_eq!(drain_rs_count(&mut dev), 1);

    // Install PREFIX_A at t=1s with 60s preferred lifetime and 120s valid lifetime.
    dev.push_rx(ra(300, Some(pio(PREFIX_A, 64, 120))));
    iface.poll(secs(1), &mut dev, &mut sockets);
    assert_eq!(parse_dad_ns_targets(&dev.drain_tx()), vec![LOCAL_A]);
    assert_eq!(iface.poll_at(secs(1), &sockets), Some(secs(2)));
    assert_eq!(iface.poll_maintenance_at(secs(1), &sockets), Some(secs(2)));

    // DAD completes at t=2s; both poll_at and poll_maintenance_at wake at preferred_until (61s).
    iface.poll(secs(2), &mut dev, &mut sockets);
    assert!(iface.has_ip_addr(LOCAL_A) && !iface.is_ipv6_addr_deprecated(LOCAL_A));
    assert_eq!(iface.poll_at(secs(2), &sockets), Some(secs(61)));
    assert_eq!(iface.poll_maintenance_at(secs(2), &sockets), Some(secs(61)));

    // Polling at t=61s observes deprecation, updates slaac_updated_at, and advances to valid_until (121s).
    iface.poll(secs(61), &mut dev, &mut sockets);
    assert!(iface.has_ip_addr(LOCAL_A) && iface.is_ipv6_addr_deprecated(LOCAL_A));
    assert_eq!(iface.slaac_updated_at(), secs(61));
    assert_eq!(iface.poll_at(secs(61), &sockets), Some(secs(121)));
    assert_eq!(
        iface.poll_maintenance_at(secs(61), &sockets),
        Some(secs(121))
    );

    // Refreshing preferred_lifetime un-deprecates and re-arms; refreshing again while still
    // preferred propagates the extended preferred_until into Ipv6Dad.
    dev.push_rx(ra(
        300,
        Some(NdiscPrefixInformation {
            preferred_lifetime: Duration::from_secs(20),
            valid_lifetime: Duration::from_secs(120),
            ..pio(PREFIX_A, 64, 120)
        }),
    ));
    iface.poll(secs(70), &mut dev, &mut sockets);
    assert!(!iface.is_ipv6_addr_deprecated(LOCAL_A));
    assert_eq!(iface.slaac_updated_at(), secs(70));
    assert_eq!(iface.poll_at(secs(70), &sockets), Some(secs(90)));
    assert_eq!(
        iface.poll_maintenance_at(secs(70), &sockets),
        Some(secs(90))
    );

    dev.push_rx(ra(
        300,
        Some(NdiscPrefixInformation {
            preferred_lifetime: Duration::from_secs(30),
            valid_lifetime: Duration::from_secs(120),
            ..pio(PREFIX_A, 64, 120)
        }),
    ));
    iface.poll(secs(80), &mut dev, &mut sockets);
    assert!(!iface.is_ipv6_addr_deprecated(LOCAL_A));
    assert_eq!(iface.poll_at(secs(80), &sockets), Some(secs(110)));
    assert_eq!(
        iface.poll_maintenance_at(secs(80), &sockets),
        Some(secs(110))
    );

    iface.poll(secs(110), &mut dev, &mut sockets);
    assert!(iface.is_ipv6_addr_deprecated(LOCAL_A));
    assert_eq!(iface.slaac_updated_at(), secs(110));
    assert_eq!(iface.poll_at(secs(110), &sockets), Some(secs(200)));
}

#[test]
fn rfc4862_valid_lifetime_two_hour_rule_and_independent_on_link_router_expiry() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = slaac_iface(&mut dev, true, false);
    let mut sockets = SocketSet::new();

    let pio_flags =
        |flags: NdiscPrefixInfoFlags, pref_s: u64, valid_s: u64| NdiscPrefixInformation {
            prefix_len: 64,
            flags,
            valid_lifetime: Duration::from_secs(valid_s),
            preferred_lifetime: Duration::from_secs(pref_s),
            prefix: PREFIX_A,
        };
    let both = NdiscPrefixInfoFlags::ON_LINK | NdiscPrefixInfoFlags::ADDRCONF;
    let addrconf = NdiscPrefixInfoFlags::ADDRCONF;

    iface.poll(secs(0), &mut dev, &mut sockets);
    assert_eq!(drain_rs_count(&mut dev), 1);

    // 1. RFC 4862 § 5.5.3(d): unassigned prefix ignores valid_lifetime == 0.
    dev.push_rx(ra(600, Some(pio_flags(both, 0, 0))));
    iface.poll(secs(1), &mut dev, &mut sockets);
    assert!(dev.drain_tx().is_empty());
    assert_eq!(iface.ipv6_dad_state(LOCAL_A), Ipv6DadState::Unconfigured);
    assert!(!iface.has_ip_addr(LOCAL_A));
    assert_eq!(iface.slaac_on_link_prefixes().count(), 0);
    assert!(iface.routes().get_default_ipv6_route().is_some());
    assert_eq!(iface.poll_at(secs(1), &sockets), Some(secs(601)));

    // 2. Remaining > 2h (finite 4h -> valid_until = 14_410s, preferred_until = 7_210s).
    dev.push_rx(ra(600, Some(pio_flags(both, 7_200, 14_400))));
    iface.poll(secs(10), &mut dev, &mut sockets);
    assert_eq!(parse_dad_ns_targets(&dev.drain_tx()), vec![LOCAL_A]);
    iface.poll(secs(11), &mut dev, &mut sockets);
    assert!(iface.has_ip_addr(LOCAL_A) && !iface.is_ipv6_addr_deprecated(LOCAL_A));
    assert_eq!(iface.poll_at(secs(11), &sockets), Some(secs(610)));

    // Advertised valid = 3h (> 2h) sets valid_until = now + 3h (10_900s) directly; withdrawing
    // router + L=1 on-link leaves PREFIX_A's valid_until as the sole deadline.
    dev.push_rx(ra_raw(
        ROUTER_LL,
        IPV6_LINK_LOCAL_ALL_NODES,
        255,
        NdiscRouterFlags::empty(),
        0,
        &[
            pio_flags(NdiscPrefixInfoFlags::ON_LINK, 0, 0),
            pio_flags(addrconf, 0, 10_800),
        ],
    ));
    iface.poll(secs(100), &mut dev, &mut sockets);
    assert!(iface.routes().get_default_ipv6_route().is_none());
    assert_eq!(iface.slaac_on_link_prefixes().count(), 0);
    assert!(iface.is_ipv6_addr_deprecated(LOCAL_A));
    assert_eq!(iface.poll_at(secs(100), &sockets), Some(secs(10_900)));
    assert_eq!(
        iface.poll_maintenance_at(secs(100), &sockets),
        Some(secs(10_900))
    );

    // Remaining > 2h (10_700s) shortened by valid = 600s (<= 2h) clamps SLAAC valid_until to
    // now + 2h (7_400s), while preferred (300s -> 500s) and L=1 on-link (600s -> 800s) apply now.
    dev.push_rx(ra(0, Some(pio_flags(both, 300, 600))));
    iface.poll(secs(200), &mut dev, &mut sockets);
    assert!(!iface.is_ipv6_addr_deprecated(LOCAL_A));
    assert!(
        iface
            .ip_addrs()
            .contains(&IpCidr::Ipv6(Ipv6Cidr::new(LOCAL_A, 64)))
    );
    assert_eq!(iface.poll_at(secs(200), &sockets), Some(secs(500)));

    iface.poll(secs(500), &mut dev, &mut sockets);
    assert!(iface.is_ipv6_addr_deprecated(LOCAL_A));
    assert_eq!(iface.poll_at(secs(500), &sockets), Some(secs(800)));

    iface.poll(secs(800), &mut dev, &mut sockets);
    assert_eq!(iface.slaac_on_link_prefixes().count(), 0);
    assert!(iface.has_ip_addr(LOCAL_A));
    assert!(
        iface
            .ip_addrs()
            .contains(&IpCidr::Ipv6(Ipv6Cidr::new(LOCAL_A, 128)))
    );
    assert_eq!(iface.poll_at(secs(800), &sockets), Some(secs(7_400)));

    // Infinite valid_lifetime (u32::MAX): valid = 3h (> 2h) sets now + 3h; valid = 600s (<= 2h)
    // clamps to now + 2h.
    dev.push_rx(ra(
        0,
        Some(pio_flags(addrconf, u32::MAX as u64, u32::MAX as u64)),
    ));
    iface.poll(secs(1_000), &mut dev, &mut sockets);
    assert!(!iface.is_ipv6_addr_deprecated(LOCAL_A));
    assert_eq!(iface.poll_at(secs(1_000), &sockets), None);

    dev.push_rx(ra(0, Some(pio_flags(addrconf, 0, 10_800))));
    iface.poll(secs(1_100), &mut dev, &mut sockets);
    assert!(iface.is_ipv6_addr_deprecated(LOCAL_A));
    assert_eq!(iface.poll_at(secs(1_100), &sockets), Some(secs(11_900)));

    dev.push_rx(ra(
        0,
        Some(pio_flags(addrconf, u32::MAX as u64, u32::MAX as u64)),
    ));
    iface.poll(secs(1_200), &mut dev, &mut sockets);
    assert_eq!(iface.poll_at(secs(1_200), &sockets), None);

    dev.push_rx(ra(0, Some(pio_flags(addrconf, 100, 600))));
    iface.poll(secs(2_000), &mut dev, &mut sockets);
    assert_eq!(iface.poll_at(secs(2_000), &sockets), Some(secs(2_100)));
    iface.poll(secs(2_100), &mut dev, &mut sockets);
    assert!(iface.is_ipv6_addr_deprecated(LOCAL_A));
    assert_eq!(iface.poll_at(secs(2_100), &sockets), Some(secs(9_200)));

    // 3. Remaining <= 2h (at t=7_400s, remaining is 1_800s -> valid_until = 9_200s):
    //    - advertised valid = 600s (<= remaining) is ignored for valid_until, but updates preferred;
    //    - advertised valid = 0 with router_lifetime = 0 and L=1 withdraws router + on-link,
    //      downgrades /64 -> /128, and deprecates immediately while retaining valid_until = 9_200s;
    //    - advertised valid = 3_600s (> remaining, <= 2h) extends valid_until to now + 3_600s.
    dev.push_rx(ra(600, Some(pio_flags(both, 900, 1_800))));
    iface.poll(secs(7_400), &mut dev, &mut sockets);
    assert!(!iface.is_ipv6_addr_deprecated(LOCAL_A));
    assert!(
        iface
            .ip_addrs()
            .contains(&IpCidr::Ipv6(Ipv6Cidr::new(LOCAL_A, 64)))
    );
    assert_eq!(iface.poll_at(secs(7_400), &sockets), Some(secs(8_000)));

    dev.push_rx(ra(600, Some(pio_flags(addrconf, 200, 600))));
    iface.poll(secs(7_500), &mut dev, &mut sockets);
    assert!(!iface.is_ipv6_addr_deprecated(LOCAL_A));
    assert_eq!(iface.poll_at(secs(7_500), &sockets), Some(secs(7_700)));

    dev.push_rx(ra(0, Some(pio_flags(both, 0, 0))));
    iface.poll(secs(7_600), &mut dev, &mut sockets);
    assert!(iface.routes().get_default_ipv6_route().is_none());
    assert_eq!(iface.slaac_on_link_prefixes().count(), 0);
    assert!(iface.has_ip_addr(LOCAL_A) && iface.is_ipv6_addr_deprecated(LOCAL_A));
    assert!(
        iface
            .ip_addrs()
            .contains(&IpCidr::Ipv6(Ipv6Cidr::new(LOCAL_A, 128)))
    );
    assert_eq!(iface.slaac_updated_at(), secs(7_600));
    assert_eq!(iface.poll_at(secs(7_600), &sockets), Some(secs(9_200)));
    assert_eq!(
        iface.poll_maintenance_at(secs(7_600), &sockets),
        Some(secs(9_200))
    );

    dev.push_rx(ra(0, Some(pio_flags(addrconf, 1_800, 3_600))));
    iface.poll(secs(8_000), &mut dev, &mut sockets);
    assert!(!iface.is_ipv6_addr_deprecated(LOCAL_A));
    assert_eq!(iface.poll_at(secs(8_000), &sockets), Some(secs(9_800)));

    iface.poll(secs(9_800), &mut dev, &mut sockets);
    assert!(iface.is_ipv6_addr_deprecated(LOCAL_A));
    assert_eq!(iface.poll_at(secs(9_800), &sockets), Some(secs(11_600)));

    iface.poll(secs(11_600), &mut dev, &mut sockets);
    assert!(!iface.has_ip_addr(LOCAL_A));
    assert_eq!(iface.ipv6_dad_state(LOCAL_A), Ipv6DadState::Unconfigured);
    assert_eq!(iface.poll_at(secs(11_600), &sockets), None);

    // Expired prefix ignores subsequent valid_lifetime == 0 PIO.
    dev.push_rx(ra(0, Some(pio_flags(both, 0, 0))));
    iface.poll(secs(11_601), &mut dev, &mut sockets);
    assert!(!iface.has_ip_addr(LOCAL_A));
    assert_eq!(iface.ipv6_dad_state(LOCAL_A), Ipv6DadState::Unconfigured);
    assert_eq!(iface.poll_at(secs(11_601), &sockets), None);
}

#[test]
fn ipv6_autoconf_changes_distinguish_addrs_cidrs_deprecation_and_routes() {
    use moto_netstack::iface::Ipv6AutoconfChanges;

    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = slaac_iface(&mut dev, false, false);
    let mut sockets = SocketSet::new();
    let pio_flags =
        |flags: NdiscPrefixInfoFlags, pref_s: u64, valid_s: u64| NdiscPrefixInformation {
            prefix_len: 64,
            flags,
            valid_lifetime: Duration::from_secs(valid_s),
            preferred_lifetime: Duration::from_secs(pref_s),
            prefix: PREFIX_A,
        };
    let both = NdiscPrefixInfoFlags::ON_LINK | NdiscPrefixInfoFlags::ADDRCONF;

    assert_eq!(
        iface.take_ipv6_autoconf_changes(),
        Ipv6AutoconfChanges::default()
    );

    // Tentative DAD addition emits no post-DAD change until DAD promotes.
    assert!(iface.add_autoconf_ipv6_cidr(Ipv6Cidr::new(LOCAL_LL, 64)));
    iface.poll(secs(0), &mut dev, &mut sockets);
    assert_eq!(
        iface.take_ipv6_autoconf_changes(),
        Ipv6AutoconfChanges::default()
    );

    iface.poll(secs(1), &mut dev, &mut sockets);
    assert_eq!(
        iface.take_ipv6_autoconf_changes(),
        Ipv6AutoconfChanges {
            addrs: true,
            cidrs: true,
            deprecated: true,
            routes: false,
        }
    );
    assert_eq!(
        iface.take_ipv6_autoconf_changes(),
        Ipv6AutoconfChanges::default()
    );

    // RA with router + L=1/A=1 prefix: routes change immediately, address promotes 1s later.
    dev.push_rx(ra(600, Some(pio_flags(both, 10, 7_200))));
    iface.poll(secs(1), &mut dev, &mut sockets);
    assert_eq!(
        iface.take_ipv6_autoconf_changes(),
        Ipv6AutoconfChanges {
            addrs: false,
            cidrs: false,
            deprecated: false,
            routes: true,
        }
    );

    iface.poll(secs(2), &mut dev, &mut sockets);
    assert_eq!(
        iface.take_ipv6_autoconf_changes(),
        Ipv6AutoconfChanges {
            addrs: true,
            cidrs: true,
            deprecated: true,
            routes: false,
        }
    );

    // Preferred lifetime expiry and subsequent refresh toggle `deprecated` only.
    iface.poll(secs(11), &mut dev, &mut sockets);
    assert_eq!(
        iface.take_ipv6_autoconf_changes(),
        Ipv6AutoconfChanges {
            addrs: false,
            cidrs: false,
            deprecated: true,
            routes: false,
        }
    );

    dev.push_rx(ra(
        600,
        Some(pio_flags(NdiscPrefixInfoFlags::ADDRCONF, 100, 7_200)),
    ));
    iface.poll(secs(12), &mut dev, &mut sockets);
    assert_eq!(
        iface.take_ipv6_autoconf_changes(),
        Ipv6AutoconfChanges {
            addrs: false,
            cidrs: false,
            deprecated: true,
            routes: false,
        }
    );

    // Withdrawing L=1 on-link prefix downgrades /64 -> /128 (`cidrs`) and updates `routes`
    // without changing active IPv6 address membership (`addrs == false`).
    dev.push_rx(ra(
        600,
        Some(pio_flags(NdiscPrefixInfoFlags::ON_LINK, 0, 0)),
    ));
    iface.poll(secs(13), &mut dev, &mut sockets);
    assert_eq!(
        iface.take_ipv6_autoconf_changes(),
        Ipv6AutoconfChanges {
            addrs: false,
            cidrs: true,
            deprecated: false,
            routes: true,
        }
    );

    // IPv4-only address/route mutations leave IPv6 autoconf flags clean, while external
    // IPv6 route removal sets `routes` only.
    #[cfg(feature = "proto-ipv4")]
    {
        use moto_netstack::wire::{Ipv4Address, Ipv4Cidr};
        iface.update_ip_addrs(|a| {
            a.push(IpCidr::Ipv4(Ipv4Cidr::new(
                Ipv4Address::new(192, 0, 2, 10),
                24,
            )));
        });
        iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(192, 0, 2, 1));
        assert_eq!(
            iface.take_ipv6_autoconf_changes(),
            Ipv6AutoconfChanges::default()
        );
    }
    assert!(iface.routes_mut().remove_default_ipv6_route().is_some());
    assert_eq!(
        iface.take_ipv6_autoconf_changes(),
        Ipv6AutoconfChanges {
            addrs: false,
            cidrs: false,
            deprecated: false,
            routes: true,
        }
    );

    // Valid lifetime expiry withdraws `LOCAL_A` (`addrs = true`).
    iface.poll(secs(7_212), &mut dev, &mut sockets);
    assert_eq!(
        iface.take_ipv6_autoconf_changes(),
        Ipv6AutoconfChanges {
            addrs: true,
            cidrs: true,
            deprecated: true,
            routes: false,
        }
    );
}

#[test]
fn coincident_slaac_sync_and_deprecation_publishes_both_and_switches_source() {
    use moto_netstack::iface::Ipv6AutoconfChanges;

    let both = NdiscPrefixInfoFlags::ON_LINK | NdiscPrefixInfoFlags::ADDRCONF;
    let dst_a = Ipv6Address::new(0x2001, 0xdb8, 3, 0, 0, 0, 0, 0x99);
    let pio_for = |prefix: Ipv6Address, flags: NdiscPrefixInfoFlags, pref_s: u64, valid_s: u64| {
        NdiscPrefixInformation {
            prefix_len: 64,
            flags,
            valid_lifetime: Duration::from_secs(valid_s),
            preferred_lifetime: Duration::from_secs(pref_s),
            prefix,
        }
    };

    // 1. Coincident default-route expiry and SLAAC address deprecation (via both
    //    `poll` and `poll_maintenance`) reports both `routes` and `deprecated`
    //    and switches source selection to the preferred alternative.
    for maintenance_only in [false, true] {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = slaac_iface(&mut dev, true, false);
        let mut sockets = SocketSet::new();

        dev.push_rx(ra_raw(
            ROUTER_LL,
            IPV6_LINK_LOCAL_ALL_NODES,
            255,
            NdiscRouterFlags::empty(),
            10,
            &[
                pio_for(PREFIX_A, both, 10, 120),
                pio_for(PREFIX_B, both, 60, 120),
            ],
        ));
        iface.poll(secs(1), &mut dev, &mut sockets);
        dev.drain_tx();
        iface.poll(secs(2), &mut dev, &mut sockets);
        let _ = iface.take_ipv6_autoconf_changes();
        assert_eq!(iface.get_source_address_ipv6(&dst_a), LOCAL_A);

        if maintenance_only {
            iface.poll_maintenance(secs(11));
        } else {
            iface.poll(secs(11), &mut dev, &mut sockets);
        }
        assert!(iface.routes().get_default_ipv6_route().is_none());
        assert!(iface.is_ipv6_addr_deprecated(LOCAL_A) && !iface.is_ipv6_addr_deprecated(LOCAL_B));
        assert_eq!(iface.get_source_address_ipv6(&dst_a), LOCAL_B);
        assert_eq!(
            iface.take_ipv6_autoconf_changes(),
            Ipv6AutoconfChanges {
                addrs: false,
                cidrs: false,
                deprecated: true,
                routes: true,
            }
        );

        if !maintenance_only {
            // Re-preferring LOCAL_A with coincident 10s L=1 on-link + preferred lifetime:
            // at t=22s, L=1 expiry (/64 -> /128) and deprecation both publish together.
            dev.push_rx(ra_raw(
                ROUTER_LL,
                IPV6_LINK_LOCAL_ALL_NODES,
                255,
                NdiscRouterFlags::empty(),
                600,
                &[
                    pio_for(PREFIX_A, NdiscPrefixInfoFlags::ON_LINK, 0, 10),
                    pio_for(PREFIX_A, NdiscPrefixInfoFlags::ADDRCONF, 10, 120),
                ],
            ));
            iface.poll(secs(12), &mut dev, &mut sockets);
            assert!(!iface.is_ipv6_addr_deprecated(LOCAL_A));
            assert_eq!(iface.get_source_address_ipv6(&dst_a), LOCAL_A);
            assert_eq!(
                iface.take_ipv6_autoconf_changes(),
                Ipv6AutoconfChanges {
                    addrs: false,
                    cidrs: false,
                    deprecated: true,
                    routes: true,
                }
            );

            iface.poll(secs(22), &mut dev, &mut sockets);
            assert!(iface.is_ipv6_addr_deprecated(LOCAL_A));
            assert_eq!(iface.get_source_address_ipv6(&dst_a), LOCAL_B);
            assert_eq!(
                iface.take_ipv6_autoconf_changes(),
                Ipv6AutoconfChanges {
                    addrs: false,
                    cidrs: true,
                    deprecated: true,
                    routes: true,
                }
            );

            // Adding and then removing a preferred Manual claim on deprecated LOCAL_A
            // toggles `deprecated` on both transitions.
            assert!(iface.add_autoconf_ipv6_cidr(Ipv6Cidr::new(LOCAL_A, 128)));
            assert!(!iface.is_ipv6_addr_deprecated(LOCAL_A));
            assert_eq!(
                iface.take_ipv6_autoconf_changes(),
                Ipv6AutoconfChanges {
                    addrs: false,
                    cidrs: false,
                    deprecated: true,
                    routes: false,
                }
            );
            assert!(iface.remove_autoconf_ipv6_addr(LOCAL_A));
            assert!(iface.is_ipv6_addr_deprecated(LOCAL_A));
            assert_eq!(
                iface.take_ipv6_autoconf_changes(),
                Ipv6AutoconfChanges {
                    addrs: false,
                    cidrs: false,
                    deprecated: true,
                    routes: false,
                }
            );

            // An unchanged periodic RA on PREFIX_B leaves `Ipv6AutoconfChanges` empty
            // while signaling `take_slaac_synced()`.
            let _ = iface.take_slaac_synced();
            dev.push_rx(ra(600, Some(pio_for(PREFIX_B, both, 60, 120))));
            iface.poll(secs(25), &mut dev, &mut sockets);
            assert_eq!(
                iface.take_ipv6_autoconf_changes(),
                Ipv6AutoconfChanges::default()
            );
            assert!(iface.take_slaac_synced());
            assert!(!iface.take_slaac_synced());
        }
    }
}
