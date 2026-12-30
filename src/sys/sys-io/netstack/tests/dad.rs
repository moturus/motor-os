#![cfg(all(feature = "proto-ipv6", feature = "medium-ethernet"))]

mod common;

#[cfg(feature = "proto-ipv6-fragmentation")]
use common::build_ipv6;
use common::{LOCAL_MAC, PEER_MAC, TestDevice, build_icmpv6, eth_wrap, make_iface, millis, secs};
use moto_netstack::iface::{Config, Interface, Ipv6DadState, SocketSet};
use moto_netstack::phy::{ChecksumCapabilities, Medium};
use moto_netstack::time::Duration;
use moto_netstack::wire::*;

const LOCAL_LL: Ipv6Address = Ipv6Address::new(0xfe80, 0, 0, 0, 0x0002, 0x02ff, 0xfe02, 0x0202);
const STATIC_GLOBAL: Ipv6Address = Ipv6Address::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x10);
const PEER_GLOBAL: Ipv6Address = Ipv6Address::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x11);
const DHCP_ADDR: Ipv6Address = Ipv6Address::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 0x42);
const PEER_LL: Ipv6Address = Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 9);
const ALL_NODES: Ipv6Address = IPV6_LINK_LOCAL_ALL_NODES;
const ALL_NODES_MAC: EthernetAddress = EthernetAddress([0x33, 0x33, 0x00, 0x00, 0x00, 0x01]);
const OVERRIDE: NdiscNeighborFlags = NdiscNeighborFlags::OVERRIDE;
const SOLICITED: NdiscNeighborFlags = NdiscNeighborFlags::SOLICITED;

fn v6(addr: Ipv6Address, len: u8) -> Ipv6Cidr {
    Ipv6Cidr::new(addr, len)
}

fn eth_iface(dev: &mut TestDevice, static_v6: Option<Ipv6Cidr>, echo: bool) -> Interface {
    let addrs: Vec<IpCidr> = static_v6.into_iter().map(IpCidr::Ipv6).collect();
    let hw = HardwareAddress::Ethernet(LOCAL_MAC);
    make_iface(dev, hw, &addrs, secs(0), |c| c.auto_icmp_echo_reply = echo)
}

fn sn(addr: Ipv6Address) -> Ipv6Address {
    let [.., b13, b14, b15] = addr.octets();
    Ipv6Address::from([
        0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, b13, b14, b15,
    ])
}

fn dst_mac(dst: Ipv6Address) -> EthernetAddress {
    if !dst.is_multicast() {
        return LOCAL_MAC;
    }
    let [.., b12, b13, b14, b15] = dst.octets();
    EthernetAddress([0x33, 0x33, b12, b13, b14, b15])
}

fn icmpv6_eth(
    mac: EthernetAddress,
    src: Ipv6Address,
    dst: Ipv6Address,
    hop: u8,
    icmp: Icmpv6Repr<'_>,
) -> Vec<u8> {
    let pkt = build_icmpv6(src, dst, hop, icmp);
    eth_wrap(mac, dst_mac(dst), EthernetProtocol::Ipv6, &pkt)
}

fn dad_ns(dst: Ipv6Address, hop: u8, target: Ipv6Address, ll: Option<EthernetAddress>) -> Vec<u8> {
    let lladdr = ll.map(Into::into);
    let ns = Icmpv6Repr::Ndisc(NdiscRepr::NeighborSolicit {
        target_addr: target,
        lladdr,
    });
    icmpv6_eth(PEER_MAC, Ipv6Address::UNSPECIFIED, dst, hop, ns)
}

fn na_eth(
    mac: EthernetAddress,
    hop: u8,
    flags: NdiscNeighborFlags,
    target: Ipv6Address,
    ll: Option<EthernetAddress>,
) -> Vec<u8> {
    let (src, lladdr) = (
        if ll.is_some() { target } else { PEER_LL },
        ll.map(Into::into),
    );
    let na = Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
        flags,
        target_addr: target,
        lladdr,
    });
    icmpv6_eth(mac, src, ALL_NODES, hop, na)
}

fn peer_na(flags: NdiscNeighborFlags, target: Ipv6Address, ll: Option<EthernetAddress>) -> Vec<u8> {
    na_eth(PEER_MAC, 255, flags, target, ll)
}

fn parse_ndisc(frame: &[u8]) -> (EthernetRepr, Ipv6Repr, NdiscRepr<'_>) {
    let eth_pkt = EthernetFrame::new_checked(frame).unwrap();
    let eth = EthernetRepr::parse(&eth_pkt).unwrap();
    assert_eq!(eth.ethertype, EthernetProtocol::Ipv6);
    let ip_pkt = Ipv6Packet::new_checked(eth_pkt.payload()).unwrap();
    let ip = Ipv6Repr::parse(&ip_pkt).unwrap();
    assert_eq!(ip.next_header, IpProtocol::Icmpv6);
    let icmp_pkt = Icmpv6Packet::new_checked(ip_pkt.payload()).unwrap();
    let csum = ChecksumCapabilities::default();
    let Icmpv6Repr::Ndisc(nd) =
        Icmpv6Repr::parse(&ip.src_addr, &ip.dst_addr, &icmp_pkt, &csum).unwrap()
    else {
        panic!("expected NDISC frame");
    };
    (eth, ip, nd)
}

fn assert_na(
    dev: &mut TestDevice,
    mac: EthernetAddress,
    dst: Ipv6Address,
    flags: NdiscNeighborFlags,
    target_addr: Ipv6Address,
) {
    let tx = dev.drain_tx();
    assert_eq!(tx.len(), 1);
    let (eth, ip, nd) = parse_ndisc(&tx[0]);
    assert_eq!((eth.src_addr, eth.dst_addr), (LOCAL_MAC, mac));
    assert_eq!(
        (ip.src_addr, ip.dst_addr, ip.hop_limit),
        (target_addr, dst, 255)
    );
    let exp = NdiscRepr::NeighborAdvert {
        flags,
        target_addr,
        lladdr: Some(LOCAL_MAC.into()),
    };
    assert_eq!(nd, exp);
}

#[test]
fn static_ipv6_has_no_dad_delay_and_defends_against_dad_and_unicast_ns() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = eth_iface(&mut dev, Some(v6(STATIC_GLOBAL, 64)), false);
    let mut sockets = SocketSet::new();

    // Static IPv6 address is assigned immediately with no DAD probes or timers.
    assert!(iface.has_ip_addr(STATIC_GLOBAL));
    assert_eq!(iface.ipv6_dad_state(STATIC_GLOBAL), Ipv6DadState::Assigned);
    assert_eq!(iface.poll_at(secs(0), &sockets), None);
    assert_eq!(iface.poll_maintenance_at(secs(0), &sockets), None);
    iface.poll(secs(0), &mut dev, &mut sockets);
    assert!(dev.drain_tx().is_empty());

    // Peer DAD NS for static address -> defending NA to ff02::1 with OVERRIDE (SOLICITED=0).
    dev.push_rx(dad_ns(sn(STATIC_GLOBAL), 255, STATIC_GLOBAL, None));
    iface.poll(secs(1), &mut dev, &mut sockets);
    assert_na(&mut dev, ALL_NODES_MAC, ALL_NODES, OVERRIDE, STATIC_GLOBAL);

    // Unicast NUD NS (dst == target) and solicited-node NS both get SOLICITED|OVERRIDE NA.
    for dst in [sn(STATIC_GLOBAL), STATIC_GLOBAL] {
        let ns = NdiscRepr::NeighborSolicit {
            target_addr: STATIC_GLOBAL,
            lladdr: Some(PEER_MAC.into()),
        };
        dev.push_rx(icmpv6_eth(
            PEER_MAC,
            PEER_GLOBAL,
            dst,
            255,
            Icmpv6Repr::Ndisc(ns),
        ));
        iface.poll(secs(2), &mut dev, &mut sockets);
        assert_na(
            &mut dev,
            PEER_MAC,
            PEER_GLOBAL,
            SOLICITED | OVERRIDE,
            STATIC_GLOBAL,
        );
    }
}

#[test]
fn autoconf_ipv6_tentative_lifecycle_loopback_ignore_and_post_dad_defense() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = eth_iface(&mut dev, None, true);
    let mut sockets = SocketSet::new();

    assert_eq!(iface.ipv6_dad_state(DHCP_ADDR), Ipv6DadState::Unconfigured);
    assert!(iface.add_autoconf_ipv6_cidr(v6(DHCP_ADDR, 128)));
    assert_eq!(iface.ipv6_dad_state(DHCP_ADDR), Ipv6DadState::Tentative);
    assert!(!iface.has_ip_addr(DHCP_ADDR) && iface.ip_addrs().is_empty());
    assert_eq!(iface.poll_delay(secs(0), &sockets), Some(Duration::ZERO));
    assert_eq!(iface.poll_maintenance_at(secs(0), &sockets), None);

    // First poll transmits DAD NS from `::` to solicited-node with no SLLA.
    iface.poll(secs(0), &mut dev, &mut sockets);
    let tx = dev.drain_tx();
    assert_eq!(tx.len(), 1);
    let (eth, ip, nd) = parse_ndisc(&tx[0]);
    assert_eq!(
        (eth.src_addr, eth.dst_addr),
        (LOCAL_MAC, dst_mac(sn(DHCP_ADDR)))
    );
    assert_eq!(
        (ip.src_addr, ip.dst_addr, ip.hop_limit),
        (Ipv6Address::UNSPECIFIED, sn(DHCP_ADDR), 255)
    );
    let exp_ns = NdiscRepr::NeighborSolicit {
        target_addr: DHCP_ADDR,
        lladdr: None,
    };
    assert_eq!(nd, exp_ns);
    assert_eq!(iface.poll_at(secs(0), &sockets), Some(secs(1)));
    assert_eq!(iface.poll_maintenance_at(secs(0), &sockets), Some(secs(1)));

    // While tentative: own looped-back NS/NA, unicast NS, and EchoRequest cause no conflict/reply.
    let unicast_ns = Icmpv6Repr::Ndisc(NdiscRepr::NeighborSolicit {
        target_addr: DHCP_ADDR,
        lladdr: Some(PEER_MAC.into()),
    });
    let echo = Icmpv6Repr::EchoRequest {
        ident: 1,
        seq_no: 1,
        data: b"tentative",
    };
    for frame in [
        tx[0].clone(),
        na_eth(LOCAL_MAC, 255, OVERRIDE, DHCP_ADDR, Some(LOCAL_MAC)),
        icmpv6_eth(PEER_MAC, PEER_LL, sn(DHCP_ADDR), 255, unicast_ns),
        icmpv6_eth(PEER_MAC, PEER_LL, DHCP_ADDR, 64, echo),
    ] {
        dev.push_rx(frame);
    }
    iface.poll(millis(999), &mut dev, &mut sockets);
    assert!(dev.drain_tx().is_empty() && !iface.has_ip_addr(DHCP_ADDR));
    assert_eq!(iface.ipv6_dad_state(DHCP_ADDR), Ipv6DadState::Tentative);

    // At 1000ms (even under TX exhaustion), DAD promotes the address to Assigned.
    dev.tx_capacity = Some(0);
    iface.poll(secs(1), &mut dev, &mut sockets);
    assert_eq!(iface.ipv6_dad_state(DHCP_ADDR), Ipv6DadState::Assigned);
    assert_eq!(iface.ip_addrs(), &[IpCidr::Ipv6(v6(DHCP_ADDR, 128))]);
    assert_eq!(iface.poll_at(secs(1), &sockets), None);
    assert_eq!(iface.poll_maintenance_at(secs(1), &sockets), None);

    // Post-DAD assigned address defends against another host's DAD NS.
    dev.tx_capacity = None;
    dev.push_rx(dad_ns(sn(DHCP_ADDR), 255, DHCP_ADDR, None));
    iface.poll(secs(2), &mut dev, &mut sockets);
    assert_na(&mut dev, ALL_NODES_MAC, ALL_NODES, OVERRIDE, DHCP_ADDR);
}

#[test]
fn dad_conflict_from_peer_na_and_simultaneous_ns_never_assigns() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = eth_iface(&mut dev, None, false);
    let mut sockets = SocketSet::new();
    // Keep a live socket so debug `assert_poll_index_coherent` runs across Tentative -> Duplicate.
    #[cfg(feature = "socket-udp")]
    {
        use moto_netstack::socket::udp;
        let empty = || udp::PacketBuffer::new(vec![], vec![]);
        let h = sockets.add(1, udp::Socket::new(empty(), empty()));
        sockets.udp_bind(h, 5000).unwrap();
    }

    // 1. Post-probe conflicts: peer NA (with/without TLLA) and simultaneous DAD NS (no NA reply).
    let a1 = Ipv6Address::new(0x2001, 0xdb8, 10, 0, 0, 0, 0, 1);
    let a2 = Ipv6Address::new(0x2001, 0xdb8, 10, 0, 0, 0, 0, 2);
    let cases = [
        (a1, peer_na(OVERRIDE, a1, Some(PEER_MAC))),
        (a2, peer_na(NdiscNeighborFlags::empty(), a2, None)),
        (LOCAL_LL, dad_ns(sn(LOCAL_LL), 255, LOCAL_LL, None)),
    ];
    for (idx, (addr, conflict)) in cases.into_iter().enumerate() {
        let t = idx as i64;
        assert!(iface.add_autoconf_ipv6_cidr(v6(addr, 64)));
        iface.poll(secs(t), &mut dev, &mut sockets);
        assert_eq!(dev.drain_tx().len(), 1);
        dev.push_rx(conflict);
        iface.poll(millis(t * 1_000 + 100), &mut dev, &mut sockets);
        assert!(dev.drain_tx().is_empty());
        assert_eq!(iface.ipv6_dad_state(addr), Ipv6DadState::Duplicate);
        assert!(!iface.has_ip_addr(addr) && !iface.add_autoconf_ipv6_cidr(v6(addr, 64)));
        assert_eq!(iface.poll_at(millis(t * 1_000 + 100), &sockets), None);
    }

    // 2. Conflict arriving before our own DAD NS is transmitted suppresses probe emission.
    let a3 = Ipv6Address::new(0x2001, 0xdb8, 10, 0, 0, 0, 0, 3);
    assert!(iface.add_autoconf_ipv6_cidr(v6(a3, 128)));
    dev.push_rx(dad_ns(sn(a3), 255, a3, None));
    iface.poll(secs(3), &mut dev, &mut sockets);
    assert!(dev.drain_tx().is_empty());
    assert_eq!(iface.ipv6_dad_state(a3), Ipv6DadState::Duplicate);

    // Past all 1s windows, duplicates never enter ip_addrs or answer DAD probes.
    dev.push_rx(dad_ns(sn(a1), 255, a1, None));
    iface.poll(secs(10), &mut dev, &mut sockets);
    assert!(dev.drain_tx().is_empty() && iface.ip_addrs().is_empty());
    assert!(iface.remove_autoconf_ipv6_addr(a1));
    assert_eq!(iface.ipv6_dad_state(a1), Ipv6DadState::Unconfigured);
}

#[test]
fn malformed_dad_ns_na_and_unspecified_source_packets_are_dropped() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = eth_iface(&mut dev, Some(v6(STATIC_GLOBAL, 64)), true);
    let mut sockets = SocketSet::new();

    assert!(iface.add_autoconf_ipv6_cidr(v6(DHCP_ADDR, 128)));
    iface.poll(secs(0), &mut dev, &mut sockets);
    assert_eq!(dev.drain_tx().len(), 1);

    let (sn_d, sn_s) = (sn(DHCP_ADDR), sn(STATIC_GLOBAL));
    let mcast_mac = EthernetAddress([0x33, 0x33, 0x00, 0x00, 0x00, 0x09]);
    let echo = Icmpv6Repr::EchoRequest {
        ident: 1,
        seq_no: 2,
        data: b"bad",
    };
    for frame in [
        // DAD NS: SLLA present, bad hop limit, wrong solicited-node group, non-unicast target.
        dad_ns(sn_d, 255, DHCP_ADDR, Some(PEER_MAC)),
        dad_ns(sn_s, 255, STATIC_GLOBAL, Some(PEER_MAC)),
        dad_ns(sn_d, 64, DHCP_ADDR, None),
        dad_ns(sn_s, 64, STATIC_GLOBAL, None),
        dad_ns(sn_s, 255, DHCP_ADDR, None),
        dad_ns(sn_s, 255, ALL_NODES, None),
        dad_ns(sn_s, 255, Ipv6Address::UNSPECIFIED, None),
        // Non-NS ICMPv6 EchoRequest from `::` (RFC 4443 §2.4(e)).
        icmpv6_eth(PEER_MAC, Ipv6Address::UNSPECIFIED, sn_s, 255, echo),
        // Malformed NAs: multicast dst with SOLICITED, bad hop limit, multicast TLLA.
        peer_na(SOLICITED | OVERRIDE, DHCP_ADDR, Some(PEER_MAC)),
        na_eth(PEER_MAC, 64, OVERRIDE, DHCP_ADDR, Some(PEER_MAC)),
        peer_na(OVERRIDE, DHCP_ADDR, Some(mcast_mac)),
    ] {
        dev.push_rx(frame);
    }

    // Fragmented packet with `::` source must be dropped before entering reassembly.
    #[cfg(feature = "proto-ipv6-fragmentation")]
    {
        let frag = Ipv6FragmentRepr {
            next_header: IpProtocol::Icmpv6,
            frag_offset: 0,
            more_frags: true,
            ident: 0x1234,
        };
        let mut buf = vec![0u8; frag.buffer_len() + 24];
        frag.emit(&mut Ipv6FragmentHeader::new_unchecked(&mut buf[..8]));
        let pkt = build_ipv6(
            Ipv6Address::UNSPECIFIED,
            sn_s,
            IpProtocol::Ipv6Frag,
            255,
            &buf,
        );
        dev.push_rx(eth_wrap(
            PEER_MAC,
            dst_mac(sn_s),
            EthernetProtocol::Ipv6,
            &pkt,
        ));
    }

    iface.poll(millis(500), &mut dev, &mut sockets);
    assert!(dev.drain_tx().is_empty());
    assert_eq!(iface.take_ip_packet_stats().ipv6_fragments_rx, 0);
    assert_eq!(iface.ipv6_dad_state(DHCP_ADDR), Ipv6DadState::Tentative);

    iface.poll(secs(1), &mut dev, &mut sockets);
    assert_eq!(iface.ipv6_dad_state(DHCP_ADDR), Ipv6DadState::Assigned);
}

#[test]
fn dad_tx_backpressure_capacity_reconcile_and_fragmenter_withdrawal() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = eth_iface(&mut dev, Some(v6(STATIC_GLOBAL, 64)), false);
    let mut sockets = SocketSet::new();

    // 1. Invalid addresses rejected; static address untouched by remove_autoconf_ipv6_addr.
    for bad in [Ipv6Address::UNSPECIFIED, Ipv6Address::LOCALHOST, ALL_NODES] {
        assert!(!iface.add_autoconf_ipv6_cidr(v6(bad, 64)));
    }
    assert!(!iface.remove_autoconf_ipv6_addr(STATIC_GLOBAL) && iface.has_ip_addr(STATIC_GLOBAL));

    // 2. Under TX exhaustion, DAD probe stays unsent and never promotes early.
    dev.tx_capacity = Some(0);
    assert!(iface.add_autoconf_ipv6_cidr(v6(DHCP_ADDR, 128)));
    for s in [0, 2, 5] {
        iface.poll(secs(s), &mut dev, &mut sockets);
        assert!(dev.drain_tx().is_empty());
        assert_eq!(iface.ipv6_dad_state(DHCP_ADDR), Ipv6DadState::Tentative);
        assert_eq!(iface.poll_delay(secs(s), &sockets), Some(Duration::ZERO));
        assert_eq!(iface.poll_maintenance_at(secs(s), &sockets), None);
    }
    dev.tx_capacity = None;
    iface.poll(secs(5), &mut dev, &mut sockets);
    assert_eq!(dev.drain_tx().len(), 1);
    assert_eq!(iface.poll_at(secs(5), &sockets), Some(secs(6)));
    iface.poll(secs(6), &mut dev, &mut sockets);
    assert_eq!(iface.ipv6_dad_state(DHCP_ADDR), Ipv6DadState::Assigned);

    // 3. Capacity bound: IFACE_MAX_AUTOCONF_IPV6_ADDRS accepted; next rejected until freed.
    let cap = moto_netstack::config::IFACE_MAX_AUTOCONF_IPV6_ADDRS;
    let extra = |i: u16| Ipv6Address::new(0x2001, 0xdb8, 0x20, 0, 0, 0, 0, i + 1);
    for i in 0..(cap - 1) {
        assert!(iface.add_autoconf_ipv6_cidr(v6(extra(i as u16), 128)));
    }
    assert!(!iface.add_autoconf_ipv6_cidr(v6(extra(cap as u16), 128)));
    assert!(iface.remove_autoconf_ipv6_addr(extra(0)));
    assert!(iface.add_autoconf_ipv6_cidr(v6(extra(cap as u16), 128)));
    for i in (1..cap - 1).chain([cap]) {
        assert!(iface.remove_autoconf_ipv6_addr(extra(i as u16)));
    }

    // 4. Withdrawing an assigned autoconf address mid-fragmentation resets the IPv6 fragmenter.
    #[cfg(all(feature = "proto-ipv6-fragmentation", feature = "socket-udp"))]
    {
        use moto_netstack::socket::udp;
        let peer = Ipv6Address::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 0x99);
        iface.routes_mut().add_default_ipv6_route(peer);
        dev.push_rx(peer_na(OVERRIDE, peer, Some(PEER_MAC)));
        iface.poll(secs(6), &mut dev, &mut sockets);

        let rx = udp::PacketBuffer::new(vec![], vec![]);
        let tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 2], vec![0; 4096]);
        let h = sockets.add(1, udp::Socket::new(rx, tx));
        sockets
            .udp_bind(h, IpEndpoint::new(DHCP_ADDR.into(), 5000))
            .unwrap();
        sockets
            .get_mut::<udp::Socket>(h)
            .send_slice(&vec![0xab; 3200], (peer, 6000))
            .unwrap();

        dev.tx_capacity = Some(1);
        iface.poll(secs(7), &mut dev, &mut sockets);
        assert_eq!(dev.drain_tx().len(), 1);
        assert!(iface.remove_autoconf_ipv6_addr(DHCP_ADDR));
        assert_eq!(iface.take_udp_tx_unreachable_drops(), 1);
        assert_eq!(iface.ipv6_dad_state(DHCP_ADDR), Ipv6DadState::Unconfigured);
        dev.tx_capacity = None;
        iface.poll(secs(7), &mut dev, &mut sockets);
        assert!(dev.drain_tx().is_empty());
        sockets.remove(h);
    }

    // 5. `update_ip_addrs` clearing an assigned autoconf address reconciles DAD state.
    assert!(iface.add_autoconf_ipv6_cidr(v6(LOCAL_LL, 64)));
    iface.poll(secs(8), &mut dev, &mut sockets);
    dev.drain_tx();
    iface.poll(secs(9), &mut dev, &mut sockets);
    assert_eq!(iface.ipv6_dad_state(LOCAL_LL), Ipv6DadState::Assigned);
    iface.update_ip_addrs(|a| a.clear());
    assert_eq!(iface.ipv6_dad_state(LOCAL_LL), Ipv6DadState::Unconfigured);

    // 6. Medium::Ip and sub-1280 MTU Ethernet interfaces reject autoconf DAD.
    #[cfg(feature = "medium-ip")]
    {
        let mut ip_dev = TestDevice::new(Medium::Ip);
        let mut ip_iface = Interface::new(Config::new(HardwareAddress::Ip), &mut ip_dev, secs(0));
        assert!(!ip_iface.add_autoconf_ipv6_cidr(v6(DHCP_ADDR, 128)));
    }
    let mut small_dev = TestDevice::new(Medium::Ethernet).with_mtu(1279);
    let cfg = Config::new(HardwareAddress::Ethernet(LOCAL_MAC));
    let mut small_iface = Interface::new(cfg, &mut small_dev, secs(0));
    assert!(!small_iface.add_autoconf_ipv6_cidr(v6(DHCP_ADDR, 128)));
}

#[test]
fn dad_conflict_queued_at_completion_deadline_beats_promotion() {
    use moto_netstack::iface::PollIngressSingleResult;

    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = eth_iface(&mut dev, Some(v6(STATIC_GLOBAL, 64)), false);
    let mut sockets = SocketSet::new();

    #[cfg(feature = "proto-ipv6-fragmentation")]
    {
        iface.set_reassembly_timeout(Duration::from_millis(500));
        let frag = Ipv6FragmentRepr {
            next_header: IpProtocol::Udp,
            frag_offset: 0,
            more_frags: true,
            ident: 0xbeef,
        };
        let mut buf = vec![0u8; frag.buffer_len() + 16];
        frag.emit(&mut Ipv6FragmentHeader::new_unchecked(&mut buf[..8]));
        let pkt = build_ipv6(PEER_GLOBAL, STATIC_GLOBAL, IpProtocol::Ipv6Frag, 64, &buf);
        dev.push_rx(eth_wrap(PEER_MAC, LOCAL_MAC, EthernetProtocol::Ipv6, &pkt));
    }

    let a_na = Ipv6Address::new(0x2001, 0xdb8, 30, 0, 0, 0, 0, 1);
    let a_ns = Ipv6Address::new(0x2001, 0xdb8, 30, 0, 0, 0, 0, 2);
    assert!(iface.add_autoconf_ipv6_cidr(v6(a_na, 64)));
    assert!(iface.add_autoconf_ipv6_cidr(v6(a_ns, 64)));
    iface.poll(secs(0), &mut dev, &mut sockets);
    assert_eq!(dev.drain_tx().len(), 2);

    // Both conflict frames arrive queued before the poll at the exact 1000ms DAD deadline.
    dev.push_rx(peer_na(OVERRIDE, a_na, Some(PEER_MAC)));
    dev.push_rx(dad_ns(sn(a_ns), 255, a_ns, None));
    iface.poll(millis(1_000), &mut dev, &mut sockets);
    assert!(dev.drain_tx().is_empty());
    assert_eq!(iface.ipv6_dad_state(a_na), Ipv6DadState::Duplicate);
    assert_eq!(iface.ipv6_dad_state(a_ns), Ipv6DadState::Duplicate);
    assert!(!iface.has_ip_addr(a_na) && !iface.has_ip_addr(a_ns));
    #[cfg(feature = "proto-ipv6-fragmentation")]
    assert_eq!(iface.take_ip_packet_stats().reassembly_expiry_drops, 1);

    // Same ordering guarantee across multi-packet `poll_ingress_single` drains.
    let a_dup = Ipv6Address::new(0x2001, 0xdb8, 30, 0, 0, 0, 0, 3);
    let a_ok = Ipv6Address::new(0x2001, 0xdb8, 30, 0, 0, 0, 0, 4);
    assert!(iface.add_autoconf_ipv6_cidr(v6(a_dup, 64)));
    assert!(iface.add_autoconf_ipv6_cidr(v6(a_ok, 64)));
    iface.poll(secs(1), &mut dev, &mut sockets);
    assert_eq!(dev.drain_tx().len(), 2);

    let echo = Icmpv6Repr::EchoRequest {
        ident: 7,
        seq_no: 1,
        data: b"x",
    };
    dev.push_rx(icmpv6_eth(PEER_MAC, PEER_GLOBAL, STATIC_GLOBAL, 64, echo));
    dev.push_rx(peer_na(OVERRIDE, a_dup, Some(PEER_MAC)));

    assert_ne!(
        iface.poll_ingress_single(secs(2), &mut dev, &mut sockets),
        PollIngressSingleResult::None
    );
    assert_eq!(iface.ipv6_dad_state(a_dup), Ipv6DadState::Tentative);
    assert_eq!(iface.ipv6_dad_state(a_ok), Ipv6DadState::Tentative);

    assert_ne!(
        iface.poll_ingress_single(secs(2), &mut dev, &mut sockets),
        PollIngressSingleResult::None
    );
    assert_eq!(iface.ipv6_dad_state(a_dup), Ipv6DadState::Duplicate);
    assert_eq!(iface.ipv6_dad_state(a_ok), Ipv6DadState::Tentative);

    assert_eq!(
        iface.poll_ingress_single(secs(2), &mut dev, &mut sockets),
        PollIngressSingleResult::None
    );
    assert_eq!(iface.ipv6_dad_state(a_dup), Ipv6DadState::Duplicate);
    assert_eq!(iface.ipv6_dad_state(a_ok), Ipv6DadState::Assigned);
    assert!(iface.has_ip_addr(a_ok) && !iface.has_ip_addr(a_dup));
}

#[test]
fn poll_maintenance_does_not_promote_dad_before_ingress_drains() {
    use moto_netstack::iface::PollIngressSingleResult;

    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = eth_iface(&mut dev, None, false);
    let mut sockets = SocketSet::new();
    #[cfg(feature = "socket-udp")]
    {
        use moto_netstack::socket::udp;
        let empty = || udp::PacketBuffer::new(vec![], vec![]);
        let h = sockets.add(1, udp::Socket::new(empty(), empty()));
        sockets.udp_bind(h, 5000).unwrap();
    }

    let a_na = Ipv6Address::new(0x2001, 0xdb8, 40, 0, 0, 0, 0, 1);
    let a_ns = Ipv6Address::new(0x2001, 0xdb8, 40, 0, 0, 0, 0, 2);
    let a_ok = Ipv6Address::new(0x2001, 0xdb8, 40, 0, 0, 0, 0, 3);
    for addr in [a_na, a_ns, a_ok] {
        assert!(iface.add_autoconf_ipv6_cidr(v6(addr, 64)));
    }
    iface.poll(secs(0), &mut dev, &mut sockets);
    assert_eq!(dev.drain_tx().len(), 3);

    dev.push_rx(peer_na(OVERRIDE, a_na, Some(PEER_MAC)));
    dev.push_rx(dad_ns(sn(a_ns), 255, a_ns, None));

    // `poll_maintenance` cannot inspect device RX and must leave tentative entries unpromoted.
    iface.poll_maintenance(secs(1));
    for addr in [a_na, a_ns, a_ok] {
        assert_eq!(iface.ipv6_dad_state(addr), Ipv6DadState::Tentative);
        assert!(!iface.has_ip_addr(addr));
    }
    assert_eq!(iface.poll_delay(secs(1), &sockets), Some(Duration::ZERO));

    // Draining queued conflicts marks duplicates; only empty RX promotes `a_ok`.
    assert_ne!(
        iface.poll_ingress_single(secs(1), &mut dev, &mut sockets),
        PollIngressSingleResult::None
    );
    assert_eq!(iface.ipv6_dad_state(a_na), Ipv6DadState::Duplicate);
    assert_eq!(iface.ipv6_dad_state(a_ns), Ipv6DadState::Tentative);
    assert_eq!(iface.ipv6_dad_state(a_ok), Ipv6DadState::Tentative);

    assert_ne!(
        iface.poll_ingress_single(secs(1), &mut dev, &mut sockets),
        PollIngressSingleResult::None
    );
    assert!(dev.drain_tx().is_empty());
    assert_eq!(iface.ipv6_dad_state(a_ns), Ipv6DadState::Duplicate);
    assert_eq!(iface.ipv6_dad_state(a_ok), Ipv6DadState::Tentative);

    assert_eq!(
        iface.poll_ingress_single(secs(1), &mut dev, &mut sockets),
        PollIngressSingleResult::None
    );
    assert_eq!(iface.ipv6_dad_state(a_na), Ipv6DadState::Duplicate);
    assert_eq!(iface.ipv6_dad_state(a_ns), Ipv6DadState::Duplicate);
    assert_eq!(iface.ipv6_dad_state(a_ok), Ipv6DadState::Assigned);
    assert!(iface.has_ip_addr(a_ok) && !iface.has_ip_addr(a_na) && !iface.has_ip_addr(a_ns));
    assert_eq!(iface.poll_at(secs(1), &sockets), None);
    iface.poll(secs(1), &mut dev, &mut sockets);
}

#[test]
fn dad_probe_retried_after_tx_buffer_oom() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = eth_iface(&mut dev, None, false);
    let mut sockets = SocketSet::new();

    dev.tx_buffer_oom = true;
    assert!(iface.add_autoconf_ipv6_cidr(v6(DHCP_ADDR, 128)));
    for s in [0, 1, 2] {
        iface.poll(secs(s), &mut dev, &mut sockets);
        assert!(dev.drain_tx().is_empty());
        assert_eq!(iface.ipv6_dad_state(DHCP_ADDR), Ipv6DadState::Tentative);
        assert!(!iface.has_ip_addr(DHCP_ADDR));
        assert_eq!(iface.poll_maintenance_at(secs(s), &sockets), None);
        assert_eq!(iface.poll_delay(secs(s), &sockets), Some(Duration::ZERO));
    }

    dev.tx_buffer_oom = false;
    iface.poll(secs(2), &mut dev, &mut sockets);
    let tx = dev.drain_tx();
    assert_eq!(tx.len(), 1);
    let (_, _, nd) = parse_ndisc(&tx[0]);
    assert_eq!(
        nd,
        NdiscRepr::NeighborSolicit {
            target_addr: DHCP_ADDR,
            lladdr: None,
        }
    );
    assert_eq!(iface.ipv6_dad_state(DHCP_ADDR), Ipv6DadState::Tentative);
    assert_eq!(iface.poll_at(secs(2), &sockets), Some(secs(3)));
    assert_eq!(iface.poll_maintenance_at(secs(2), &sockets), Some(secs(3)));

    iface.poll(millis(2_999), &mut dev, &mut sockets);
    assert_eq!(iface.ipv6_dad_state(DHCP_ADDR), Ipv6DadState::Tentative);

    iface.poll(secs(3), &mut dev, &mut sockets);
    assert_eq!(iface.ipv6_dad_state(DHCP_ADDR), Ipv6DadState::Assigned);
    assert!(iface.has_ip_addr(DHCP_ADDR));

    // Fragmented egress (first + continuation) and RstOutbox also retain state on `tx_buffer_oom`.
    #[cfg(all(feature = "proto-ipv6-fragmentation", feature = "socket-udp"))]
    {
        use moto_netstack::socket::udp;
        iface.routes_mut().add_default_ipv6_route(PEER_GLOBAL);
        dev.push_rx(peer_na(OVERRIDE, PEER_GLOBAL, Some(PEER_MAC)));
        iface.poll(secs(3), &mut dev, &mut sockets);

        let rx = udp::PacketBuffer::new(vec![], vec![]);
        let tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 2], vec![0; 4096]);
        let h = sockets.add(1, udp::Socket::new(rx, tx));
        sockets
            .udp_bind(h, IpEndpoint::new(DHCP_ADDR.into(), 5000))
            .unwrap();
        sockets
            .get_mut::<udp::Socket>(h)
            .send_slice(&vec![0xcd; 3200], (PEER_GLOBAL, 6000))
            .unwrap();

        dev.tx_buffer_oom = true;
        iface.poll(secs(4), &mut dev, &mut sockets);
        assert!(dev.drain_tx().is_empty());

        dev.tx_buffer_oom = false;
        dev.tx_capacity = Some(1);
        iface.poll(secs(4), &mut dev, &mut sockets);
        assert_eq!(dev.drain_tx().len(), 1);

        dev.tx_capacity = None;
        dev.tx_buffer_oom = true;
        iface.poll(secs(4), &mut dev, &mut sockets);
        assert!(dev.drain_tx().is_empty());

        dev.tx_buffer_oom = false;
        iface.poll(secs(4), &mut dev, &mut sockets);
        assert_eq!(dev.drain_tx().len(), 2);
        assert_eq!(iface.take_ip_packet_stats().ipv6_fragments_tx, 3);
        sockets.remove(h);
    }

    #[cfg(feature = "socket-tcp")]
    {
        use moto_netstack::socket::tcp;
        let rx = tcp::SocketBuffer::new(vec![0; 256]);
        let tx = tcp::SocketBuffer::new(vec![0; 256]);
        let c = sockets.add(2, tcp::Socket::new(rx, tx));
        sockets
            .tcp_connect(
                c,
                iface.context(),
                (PEER_GLOBAL, 80),
                IpEndpoint::new(DHCP_ADDR.into(), 50000),
            )
            .unwrap();
        iface.poll(secs(5), &mut dev, &mut sockets);
        let syn_tx = dev.drain_tx();
        assert_eq!(syn_tx.len(), 1);
        let (_, syn) = common::parse_tcp_ip(&syn_tx[0][14..]);
        let syn_ack = TcpRepr {
            src_port: 80,
            dst_port: 50000,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(9000),
            ack_number: Some(syn.seq_number + 1),
            window_len: 4096,
            window_scale: None,
            max_seg_size: Some(1220),
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        let pkt = common::build_tcp_ip(PEER_GLOBAL.into(), DHCP_ADDR.into(), syn_ack);
        dev.push_rx(eth_wrap(PEER_MAC, LOCAL_MAC, EthernetProtocol::Ipv6, &pkt));
        iface.poll(secs(5), &mut dev, &mut sockets);
        dev.drain_tx();

        assert!(iface.tcp_abort_and_remove(&mut sockets, c));
        dev.tx_buffer_oom = true;
        iface.poll(secs(5), &mut dev, &mut sockets);
        assert!(dev.drain_tx().is_empty());
        assert_eq!(iface.take_tcp_abort_failed(), 0);

        dev.tx_buffer_oom = false;
        iface.poll(secs(5), &mut dev, &mut sockets);
        let rst_tx = dev.drain_tx_captured();
        assert_eq!(rst_tx.len(), 1);
        assert!(rst_tx[0].meta.tcp_reset);
        assert_eq!(iface.take_tcp_abort_failed(), 0);
    }
}
