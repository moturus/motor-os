#![cfg(any(feature = "medium-ethernet", feature = "medium-ip"))]

mod common;

#[allow(unused_imports)]
use common::{
    LOCAL_MAC, PEER_MAC, ROUTER_MAC, TestDevice, build_icmpv4, build_icmpv6, build_ipv4,
    build_ipv6, build_tcp_ip, build_udp_ip, eth_wrap, make_iface, millis, parse_ip_packet, secs,
};
use moto_netstack::iface::{Config, Interface, Route, SocketSet};
use moto_netstack::phy::{ChecksumCapabilities, Medium, PacketMeta};
use moto_netstack::time::{Duration, Instant};
use moto_netstack::wire::*;

#[cfg(all(feature = "medium-ip", feature = "medium-ethernet"))]
#[test]
#[should_panic(expected = "The hardware address does not match the medium of the interface.")]
fn hardware_addr_medium_mismatch_panics() {
    let mut dev = TestDevice::new(Medium::Ip);
    let _ = Interface::new(
        Config::new(HardwareAddress::Ethernet(LOCAL_MAC)),
        &mut dev,
        Instant::ZERO,
    );
}

#[cfg(feature = "medium-ip")]
#[test]
fn interface_try_new_and_listen_error_checks() {
    let mut dev = TestDevice::new(Medium::Ip);
    assert!(
        Interface::try_new(Config::new(HardwareAddress::Ip), &mut dev, Instant::ZERO).is_some()
    );

    #[cfg(feature = "socket-tcp")]
    {
        use moto_netstack::iface::TcpListenConfig;
        use moto_netstack::socket::tcp::ListenError;

        let mut zero_cfg = Config::new(HardwareAddress::Ip);
        zero_cfg.time_wait_capacity = 0;
        zero_cfg.tcp_max_half_open_global = 0;
        zero_cfg.tcp_max_backlog_global = 0;
        let mut iface = Interface::try_new(zero_cfg, &mut dev, Instant::ZERO)
            .expect("zero-capacity tables must allocate cleanly");

        let cfg = TcpListenConfig::new(4096, 4096);
        assert_eq!(iface.tcp_listen(1, 0, cfg), Err(ListenError::Unaddressable));
        assert_eq!(
            iface.tcp_listen(1, 8080, TcpListenConfig::new((1 << 30) + 1, 4096)),
            Err(ListenError::InvalidState)
        );
        iface.tcp_listen(1, 8080, cfg).unwrap();
        assert_eq!(
            iface.tcp_listen(2, 8080, cfg),
            Err(ListenError::InvalidState)
        );
        assert_eq!(ListenError::OutOfMemory.to_string(), "out of memory");
        assert!(iface.tcp_unlisten(1));
        assert!(!iface.has_listen_local_port(8080));

        for mutate in [
            |c: &mut Config| c.time_wait_capacity = usize::MAX,
            |c: &mut Config| c.tcp_max_half_open_global = usize::MAX,
            |c: &mut Config| c.tcp_max_backlog_global = usize::MAX,
        ] {
            let mut bad = Config::new(HardwareAddress::Ip);
            mutate(&mut bad);
            assert!(Interface::try_new(bad, &mut dev, Instant::ZERO).is_none());
        }
    }
}

#[cfg(all(feature = "medium-ip", feature = "proto-ipv6"))]
#[test]
fn sub_minimum_mtu_rejects_ipv6_and_allows_ipv4() {
    let mut dev = TestDevice::new(Medium::Ip).with_mtu(1279);
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut dev, Instant::ZERO);
    assert_eq!(
        iface.get_source_address(&IpAddress::v6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        None
    );

    let add_v6 = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        iface.update_ip_addrs(|a| {
            a.push(IpCidr::new(
                IpAddress::v6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
                64,
            ));
        });
    }));
    assert!(add_v6.is_err());
    assert!(iface.ip_addrs().is_empty());

    #[cfg(feature = "proto-ipv4")]
    {
        iface.update_ip_addrs(|a| a.push(IpCidr::new(IpAddress::v4(192, 0, 2, 1), 24)));
        assert!(iface.has_ip_addr(Ipv4Address::new(192, 0, 2, 1)));
    }
}

#[cfg(all(feature = "medium-ip", feature = "socket-udp"))]
#[test]
fn loopback_addresses_refused_off_loopback_and_accepted_on_loopback() {
    use moto_netstack::socket::udp;

    let check = |loopback: bool, local: IpCidr, src: IpAddress, dst: IpAddress| -> (bool, u64) {
        let mut dev = TestDevice::new(Medium::Ip);
        let mut iface = make_iface(&mut dev, HardwareAddress::Ip, &[local], secs(0), |cfg| {
            cfg.loopback = loopback;
        });
        let mut sockets = SocketSet::new();
        let sock = udp::Socket::new(
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 2], vec![0; 64]),
            udp::PacketBuffer::new(vec![], vec![]),
        );
        let h = sockets.add(1, sock);
        sockets.udp_bind(h, 5000).unwrap();

        dev.push_rx(build_udp_ip(src, dst, 4000, 5000, b"hi"));
        iface.poll(secs(0), &mut dev, &mut sockets);
        let received = sockets.get_mut::<udp::Socket>(h).recv().is_ok();
        (received, iface.take_rx_loopback_dropped())
    };

    #[cfg(feature = "proto-ipv4")]
    {
        let lo = IpAddress::v4(127, 0, 0, 1);
        let ext = IpAddress::v4(192, 0, 2, 1);
        assert_eq!(check(false, IpCidr::new(ext, 24), lo, ext), (false, 1));
        assert_eq!(check(false, IpCidr::new(lo, 8), ext, lo), (false, 1));
        assert_eq!(check(true, IpCidr::new(lo, 8), lo, lo), (true, 0));
    }

    #[cfg(feature = "proto-ipv6")]
    {
        let lo = IpAddress::Ipv6(Ipv6Address::LOCALHOST);
        let ext = IpAddress::v6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        assert_eq!(check(false, IpCidr::new(ext, 64), lo, ext), (false, 1));
        assert_eq!(check(false, IpCidr::new(lo, 128), ext, lo), (false, 1));
        assert_eq!(check(true, IpCidr::new(lo, 128), lo, lo), (true, 0));
    }
}

#[cfg(feature = "medium-ip")]
#[test]
fn routing_and_source_address_selection() {
    #[cfg(feature = "proto-ipv4")]
    {
        let mut dev = TestDevice::new(Medium::Ip);
        let a1 = Ipv4Address::new(192, 0, 2, 10);
        let a2 = Ipv4Address::new(10, 0, 0, 5);
        let iface = make_iface(
            &mut dev,
            HardwareAddress::Ip,
            &[IpCidr::new(a1.into(), 24), IpCidr::new(a2.into(), 8)],
            secs(0),
            |_| {},
        );
        // Same-subnet preferred; falls back to first address otherwise.
        assert_eq!(
            iface.get_source_address_ipv4(&Ipv4Address::new(10, 1, 2, 3)),
            Some(a2)
        );
        assert_eq!(
            iface.get_source_address_ipv4(&Ipv4Address::new(198, 51, 100, 1)),
            Some(a1)
        );

        let mut empty_dev = TestDevice::new(Medium::Ip);
        let empty = Interface::new(Config::new(HardwareAddress::Ip), &mut empty_dev, secs(0));
        assert_eq!(
            empty.get_source_address_ipv4(&Ipv4Address::new(192, 0, 2, 1)),
            None
        );
    }

    #[cfg(feature = "proto-ipv6")]
    {
        let mut dev = TestDevice::new(Medium::Ip);
        let ll = Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        let g1 = Ipv6Address::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1);
        let g2 = Ipv6Address::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 1);
        let iface = make_iface(
            &mut dev,
            HardwareAddress::Ip,
            &[
                IpCidr::new(ll.into(), 64),
                IpCidr::new(g1.into(), 64),
                IpCidr::new(g2.into(), 64),
            ],
            secs(0),
            |_| {},
        );
        assert_eq!(
            iface.get_source_address_ipv6(&Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 9)),
            ll
        );
        assert_eq!(
            iface.get_source_address_ipv6(&Ipv6Address::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 99)),
            g2
        );
        assert_eq!(
            iface.get_source_address_ipv6(&Ipv6Address::LOCALHOST),
            Ipv6Address::LOCALHOST
        );

        let mut empty_dev = TestDevice::new(Medium::Ip);
        let empty = Interface::new(Config::new(HardwareAddress::Ip), &mut empty_dev, secs(0));
        assert_eq!(
            empty.get_source_address_ipv6(&Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            Ipv6Address::LOCALHOST
        );
    }

    // Interface route reaches outside local CIDR until expiry, then falls back to NoRoute.
    #[cfg(all(
        feature = "medium-ethernet",
        feature = "proto-ipv4",
        feature = "socket-udp"
    ))]
    {
        use moto_netstack::socket::udp;

        let mut dev = TestDevice::new(Medium::Ethernet);
        let local = Ipv4Address::new(192, 0, 2, 1);
        let remote = Ipv4Address::new(198, 51, 100, 7);
        let mut iface = make_iface(
            &mut dev,
            HardwareAddress::Ethernet(LOCAL_MAC),
            &[IpCidr::new(local.into(), 24)],
            secs(0),
            |_| {},
        );
        iface.routes_mut().update(|routes| {
            routes.push(Route {
                expires_at: Some(secs(10)),
                ..Route::new_interface(IpCidr::new(IpAddress::v4(0, 0, 0, 0), 0))
            });
        });

        let mut sockets = SocketSet::new();
        let sock = udp::Socket::new(
            udp::PacketBuffer::new(vec![], vec![]),
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 2], vec![0; 64]),
        );
        let h = sockets.add(1, sock);
        sockets.udp_bind(h, 4000).unwrap();

        // While live (t=5s), interface route resolves directly (emits ARP for remote).
        sockets
            .get_mut::<udp::Socket>(h)
            .send_slice(b"ok", (remote, 5000))
            .unwrap();
        iface.poll(secs(5), &mut dev, &mut sockets);
        assert_eq!(dev.drain_tx().len(), 1);

        // Past expiry (t=11s), no route exists -> UDP datagram dropped as unreachable.
        iface.poll(secs(11), &mut dev, &mut sockets);
        assert!(dev.drain_tx().is_empty());
        assert_eq!(iface.take_udp_tx_unreachable_drops(), 1);
    }
}

#[cfg(all(feature = "medium-ethernet", feature = "proto-ipv4"))]
fn arp_frame(
    op: ArpOperation,
    src_mac: EthernetAddress,
    src_ip: Ipv4Address,
    dst_mac: EthernetAddress,
    dst_ip: Ipv4Address,
) -> Vec<u8> {
    let repr = ArpRepr::EthernetIpv4 {
        operation: op,
        source_hardware_addr: src_mac,
        source_protocol_addr: src_ip,
        target_hardware_addr: dst_mac,
        target_protocol_addr: dst_ip,
    };
    let mut payload = vec![0u8; repr.buffer_len()];
    repr.emit(&mut ArpPacket::new_unchecked(&mut payload));
    eth_wrap(src_mac, dst_mac, EthernetProtocol::Arp, &payload)
}

#[cfg(all(
    feature = "medium-ethernet",
    feature = "proto-ipv4",
    feature = "socket-udp"
))]
#[test]
fn arp_resolution_cache_eviction_and_gateway_protection() {
    use moto_netstack::socket::udp;

    let cap = moto_netstack::config::IFACE_NEIGHBOR_CACHE_COUNT;
    let local = Ipv4Address::new(192, 0, 2, 1);
    let gw = Ipv4Address::new(192, 0, 2, 254);

    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = make_iface(
        &mut dev,
        HardwareAddress::Ethernet(LOCAL_MAC),
        &[IpCidr::new(local.into(), 24)],
        secs(0),
        |_| {},
    );
    iface.routes_mut().add_default_ipv4_route(gw);

    let mut sockets = SocketSet::new();
    let sock = udp::Socket::new(
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 2], vec![0; 64]),
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 256]),
    );
    let h = sockets.add(1, sock);
    sockets.udp_bind(h, 4000).unwrap();

    // 1. Outbound traffic to off-link host triggers ARP for default gateway; reply delivers UDP.
    let offlink = Ipv4Address::new(198, 51, 100, 9);
    sockets
        .get_mut::<udp::Socket>(h)
        .send_slice(b"via-gw", (offlink, 5000))
        .unwrap();
    iface.poll(secs(0), &mut dev, &mut sockets);
    let tx = dev.drain_tx();
    assert_eq!(tx.len(), 1);
    let eth = EthernetFrame::new_checked(tx[0].as_slice()).unwrap();
    assert_eq!(eth.ethertype(), EthernetProtocol::Arp);
    assert_eq!(
        ArpRepr::parse(&ArpPacket::new_checked(eth.payload()).unwrap()).unwrap(),
        ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Request,
            source_hardware_addr: LOCAL_MAC,
            source_protocol_addr: local,
            target_hardware_addr: EthernetAddress::BROADCAST,
            target_protocol_addr: gw,
        }
    );

    // Gateway ARP reply teaches gateway at t=0 (oldest entry in cache!) and releases UDP.
    dev.push_rx(arp_frame(
        ArpOperation::Reply,
        ROUTER_MAC,
        gw,
        LOCAL_MAC,
        local,
    ));
    iface.poll(secs(0), &mut dev, &mut sockets);
    let tx = dev.drain_tx();
    assert_eq!(tx.len(), 1);
    let eth = EthernetFrame::new_checked(tx[0].as_slice()).unwrap();
    assert_eq!(eth.ethertype(), EthernetProtocol::Ipv4);
    assert_eq!(eth.dst_addr(), ROUTER_MAC);

    // 2. Fill the remaining (cap - 1) neighbor slots at timestamps 1..cap via ARP requests.
    for i in 1..cap {
        let peer_ip = Ipv4Address::new(192, 0, 2, (10 + i) as u8);
        let peer_mac = EthernetAddress([0x02, 0x00, 0x00, 0x00, (i >> 8) as u8, i as u8]);
        dev.push_rx(arp_frame(
            ArpOperation::Request,
            peer_mac,
            peer_ip,
            EthernetAddress::BROADCAST,
            local,
        ));
        iface.poll(millis(i as i64), &mut dev, &mut sockets);
        // Should emit an ARP reply to each request.
        assert_eq!(dev.drain_tx().len(), 1);
    }

    // 3. Cache is now full: an unsolicited ARP request must NOT displace any entry.
    let stranger_ip = Ipv4Address::new(192, 0, 2, 200);
    let stranger_mac = EthernetAddress([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
    dev.push_rx(arp_frame(
        ArpOperation::Request,
        stranger_mac,
        stranger_ip,
        EthernetAddress::BROADCAST,
        local,
    ));
    iface.poll(secs(2), &mut dev, &mut sockets);
    dev.drain_tx();
    assert_eq!(iface.take_neighbor_admission_refused(), 1);

    // 4. Solicited ARP resolution for a new on-link peer evicts the oldest non-gateway
    //    entry (slot 1), NOT the even-older active default gateway (timestamp 0).
    let newcomer_ip = Ipv4Address::new(192, 0, 2, 201);
    let newcomer_mac = EthernetAddress([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    sockets
        .get_mut::<udp::Socket>(h)
        .send_slice(b"new", (newcomer_ip, 5000))
        .unwrap();
    iface.poll(secs(3), &mut dev, &mut sockets);
    assert_eq!(dev.drain_tx().len(), 1); // ARP request for newcomer
    dev.push_rx(arp_frame(
        ArpOperation::Reply,
        newcomer_mac,
        newcomer_ip,
        LOCAL_MAC,
        local,
    ));
    iface.poll(secs(3), &mut dev, &mut sockets);
    assert_eq!(dev.drain_tx().len(), 1); // UDP sent to newcomer

    // Gateway MUST still be cached: sending off-link emits IPv4 immediately, NOT ARP.
    sockets
        .get_mut::<udp::Socket>(h)
        .send_slice(b"still-gw", (offlink, 5000))
        .unwrap();
    iface.poll(secs(3), &mut dev, &mut sockets);
    let tx = dev.drain_tx();
    assert_eq!(tx.len(), 1);
    let eth = EthernetFrame::new_checked(tx[0].as_slice()).unwrap();
    assert_eq!(eth.ethertype(), EthernetProtocol::Ipv4);
    assert_eq!(eth.dst_addr(), ROUTER_MAC);
}

#[cfg(all(
    feature = "medium-ethernet",
    feature = "proto-ipv6",
    feature = "socket-udp"
))]
#[test]
fn ndisc_neighbor_resolution_and_override() {
    use moto_netstack::socket::udp;

    let local = Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let peer = Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);

    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = make_iface(
        &mut dev,
        HardwareAddress::Ethernet(LOCAL_MAC),
        &[IpCidr::new(local.into(), 64)],
        secs(0),
        |_| {},
    );
    let mut sockets = SocketSet::new();
    let sock = udp::Socket::new(
        udp::PacketBuffer::new(vec![], vec![]),
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 2], vec![0; 64]),
    );
    let h = sockets.add(1, sock);
    sockets.udp_bind(h, 4000).unwrap();

    // Egress to uncached peer triggers Neighbor Solicitation.
    sockets
        .get_mut::<udp::Socket>(h)
        .send_slice(b"v6", (peer, 5000))
        .unwrap();
    iface.poll(secs(0), &mut dev, &mut sockets);
    let tx = dev.drain_tx();
    assert_eq!(tx.len(), 1);
    let eth = EthernetFrame::new_checked(tx[0].as_slice()).unwrap();
    assert_eq!(eth.ethertype(), EthernetProtocol::Ipv6);
    let ip_pkt = Ipv6Packet::new_checked(eth.payload()).unwrap();
    let ip = Ipv6Repr::parse(&ip_pkt).unwrap();
    assert_eq!(ip.next_header, IpProtocol::Icmpv6);
    let icmp = Icmpv6Repr::parse(
        &ip.src_addr,
        &ip.dst_addr,
        &Icmpv6Packet::new_checked(ip_pkt.payload()).unwrap(),
        &ChecksumCapabilities::default(),
    )
    .unwrap();
    assert_eq!(
        icmp,
        Icmpv6Repr::Ndisc(NdiscRepr::NeighborSolicit {
            target_addr: peer,
            lladdr: Some(LOCAL_MAC.into()),
        })
    );

    // Solicited Neighbor Advertisement teaches peer MAC and delivers queued UDP.
    let na = build_icmpv6(
        peer,
        local,
        255,
        Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
            flags: NdiscNeighborFlags::SOLICITED | NdiscNeighborFlags::OVERRIDE,
            target_addr: peer,
            lladdr: Some(PEER_MAC.into()),
        }),
    );
    dev.push_rx(eth_wrap(PEER_MAC, LOCAL_MAC, EthernetProtocol::Ipv6, &na));
    iface.poll(secs(0), &mut dev, &mut sockets);
    let tx = dev.drain_tx();
    assert_eq!(tx.len(), 1);
    let eth = EthernetFrame::new_checked(tx[0].as_slice()).unwrap();
    assert_eq!(eth.dst_addr(), PEER_MAC);

    // Unsolicited NA without OVERRIDE must NOT overwrite cached MAC; with OVERRIDE must update.
    let alt_mac = EthernetAddress([0x52, 0x54, 0x00, 0x00, 0x00, 0x99]);
    for (flags, expected_mac) in [
        (NdiscNeighborFlags::empty(), PEER_MAC),
        (NdiscNeighborFlags::OVERRIDE, alt_mac),
    ] {
        let na = build_icmpv6(
            peer,
            IPV6_LINK_LOCAL_ALL_NODES,
            255,
            Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
                flags,
                target_addr: peer,
                lladdr: Some(alt_mac.into()),
            }),
        );
        dev.push_rx(eth_wrap(
            alt_mac,
            EthernetAddress([0x33, 0x33, 0x00, 0x00, 0x00, 0x01]),
            EthernetProtocol::Ipv6,
            &na,
        ));
        sockets
            .get_mut::<udp::Socket>(h)
            .send_slice(b"check", (peer, 5000))
            .unwrap();
        iface.poll(secs(1), &mut dev, &mut sockets);
        let tx = dev.drain_tx();
        assert_eq!(tx.len(), 1);
        assert_eq!(
            EthernetFrame::new_checked(tx[0].as_slice())
                .unwrap()
                .dst_addr(),
            expected_mac
        );
    }
}

#[cfg(all(
    feature = "medium-ethernet",
    feature = "proto-ipv4",
    feature = "socket-udp",
    feature = "socket-tcp"
))]
#[test]
fn neighbor_rate_limit_and_exhaustion_drop_udp_and_abort_tcp_connect() {
    use moto_netstack::socket::{tcp, udp};

    let local = Ipv4Address::new(192, 0, 2, 1);
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = make_iface(
        &mut dev,
        HardwareAddress::Ethernet(LOCAL_MAC),
        &[IpCidr::new(local.into(), 24)],
        secs(0),
        |cfg| {
            cfg.discovery_silent_time = Duration::from_secs(1);
            cfg.neighbor_solicit_rate_limit = 1;
        },
    );
    let mut sockets = SocketSet::new();
    let udp_h = sockets.add(
        1,
        udp::Socket::new(
            udp::PacketBuffer::new(vec![], vec![]),
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 2], vec![0; 64]),
        ),
    );
    sockets.udp_bind(udp_h, 4000).unwrap();
    let tcp_h = sockets.add(
        2,
        tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 512]),
            tcp::SocketBuffer::new(vec![0; 512]),
        ),
    );

    // Two distinct unreachable peers at t=0: rate limit of 1/s suppresses the second ARP.
    sockets
        .get_mut::<udp::Socket>(udp_h)
        .send_slice(b"u", (Ipv4Address::new(192, 0, 2, 10), 5000))
        .unwrap();
    sockets
        .tcp_connect(
            tcp_h,
            iface.context(),
            (Ipv4Address::new(192, 0, 2, 11), 80),
            40001,
        )
        .unwrap();
    iface.poll(secs(0), &mut dev, &mut sockets);
    assert_eq!(dev.drain_tx().len(), 1);
    assert_eq!(iface.take_neighbor_solicit_suppressed(), 1);

    // Advance 1s per tick until both sockets exhaust 3 unanswered ARP attempts.
    for s in 1..=8 {
        iface.poll(secs(s), &mut dev, &mut sockets);
        dev.drain_tx();
    }
    assert_eq!(iface.take_udp_tx_unreachable_drops(), 1);
    let tcp_sock = sockets.get::<tcp::Socket>(tcp_h);
    assert_eq!(tcp_sock.state(), tcp::State::Closed);
    assert_eq!(tcp_sock.remote_endpoint(), None);
}

#[cfg(all(
    feature = "medium-ip",
    feature = "proto-ipv4-fragmentation",
    feature = "socket-udp"
))]
#[test]
fn ipv4_fragmentation_reassembly_poison_and_vouched_csum() {
    use moto_netstack::socket::udp;

    let local = Ipv4Address::new(192, 0, 2, 1);
    let peer = Ipv4Address::new(192, 0, 2, 2);

    // 1. Source fragmentation of an oversized UDP datagram, plus withdrawal discard.
    let mut dev = TestDevice::new(Medium::Ip).with_mtu(68);
    let mut iface = make_iface(
        &mut dev,
        HardwareAddress::Ip,
        &[IpCidr::new(local.into(), 24)],
        secs(0),
        |_| {},
    );
    let mut sockets = SocketSet::new();
    let h = sockets.add(
        1,
        udp::Socket::new(
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 512]),
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 512]),
        ),
    );
    sockets.udp_bind(h, 5000).unwrap();

    let big_payload = vec![0xab; 120];
    sockets
        .get_mut::<udp::Socket>(h)
        .send_slice(&big_payload, (peer, 6000))
        .unwrap();
    iface.poll(secs(0), &mut dev, &mut sockets);
    let frags = dev.drain_tx();
    assert!(frags.len() >= 3);
    assert!(iface.take_ip_packet_stats().ipv4_fragments_tx >= 3);

    // Withdraw local address mid-fragmentation: pending fragments must be dropped.
    dev.tx_capacity = Some(1);
    sockets
        .get_mut::<udp::Socket>(h)
        .send_slice(&big_payload, (peer, 6000))
        .unwrap();
    iface.poll(secs(1), &mut dev, &mut sockets);
    assert_eq!(dev.drain_tx().len(), 1);
    iface.update_ip_addrs(|a| a.clear());
    assert_eq!(iface.take_udp_tx_unreachable_drops(), 1);
    dev.tx_capacity = None;
    iface.poll(secs(1), &mut dev, &mut sockets);
    assert!(dev.drain_tx().is_empty());

    // 2. Reassembly: feed the emitted fragments (reversed order + duplicate) into a receiver.
    let mut rdev = TestDevice::new(Medium::Ip);
    let mut riface = make_iface(
        &mut rdev,
        HardwareAddress::Ip,
        &[IpCidr::new(peer.into(), 24)],
        secs(0),
        |_| {},
    );
    let mut rsockets = SocketSet::new();
    let rh = rsockets.add(
        1,
        udp::Socket::new(
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 512]),
            udp::PacketBuffer::new(vec![], vec![]),
        ),
    );
    rsockets.udp_bind(rh, 6000).unwrap();

    // Reverse order + duplicate fragment 0 with tampered byte (first arrival wins).
    let mut rx_frags = frags.clone();
    rx_frags.reverse();
    let mut dup = frags[0].clone();
    let hdr_len = Ipv4Packet::new_checked(&dup).unwrap().header_len() as usize;
    dup[hdr_len + 8] ^= 0xff;
    // Recompute IPv4 header checksum on dup (payload byte didn't change header).
    for f in rx_frags {
        rdev.push_rx(f);
    }
    rdev.push_rx(dup);
    riface.poll(secs(0), &mut rdev, &mut rsockets);
    let (data, meta) = rsockets.get_mut::<udp::Socket>(rh).recv().unwrap();
    assert_eq!(data, big_payload.as_slice());
    assert_eq!(meta.endpoint, IpEndpoint::new(local.into(), 5000));
    let stats = riface.take_ip_packet_stats();
    assert_eq!(stats.reassemblies_completed, 1);

    // 3. Reassembled datagram MUST verify L4 checksum even when fragments were vouched.
    let mut bad_frags = frags.clone();
    let last_hdr = Ipv4Packet::new_checked(&bad_frags[1]).unwrap().header_len() as usize;
    bad_frags[1][last_hdr] ^= 0x55;
    for f in bad_frags {
        rdev.push_rx_meta(f, PacketMeta::default().with_l4_csum_vouched(true));
    }
    riface.poll(secs(1), &mut rdev, &mut rsockets);
    assert!(rsockets.get_mut::<udp::Socket>(rh).recv().is_err());
    assert_eq!(riface.take_rx_csum_failed(), 1);

    // 4. Incomplete fragment expires after reassembly_timeout and increments expiry counter.
    rdev.push_rx(frags[0].clone());
    riface.poll(secs(2), &mut rdev, &mut rsockets);
    riface.poll(secs(70), &mut rdev, &mut rsockets);
    assert_eq!(riface.take_ip_packet_stats().reassembly_expiry_drops, 1);
}

#[cfg(all(
    feature = "medium-ip",
    feature = "proto-ipv6-fragmentation",
    feature = "socket-udp"
))]
#[test]
fn ipv6_fragmentation_and_out_of_order_reassembly() {
    use moto_netstack::socket::udp;

    let local = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let peer = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);

    let mut sdev = TestDevice::new(Medium::Ip).with_mtu(1280);
    let mut siface = make_iface(
        &mut sdev,
        HardwareAddress::Ip,
        &[IpCidr::new(local.into(), 64)],
        secs(0),
        |_| {},
    );
    let mut ssockets = SocketSet::new();
    let sh = ssockets.add(
        1,
        udp::Socket::new(
            udp::PacketBuffer::new(vec![], vec![]),
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 2], vec![0; 4096]),
        ),
    );
    ssockets.udp_bind(sh, 5000).unwrap();

    let payload = vec![0xcd; 2600];
    ssockets
        .get_mut::<udp::Socket>(sh)
        .send_slice(&payload, (peer, 6000))
        .unwrap();
    siface.poll(secs(0), &mut sdev, &mut ssockets);
    let mut frags = sdev.drain_tx();
    assert!(frags.len() >= 3);
    assert_eq!(
        siface.take_ip_packet_stats().ipv6_fragments_tx as usize,
        frags.len()
    );

    // Deliver reversed fragments to receiver and verify intact UDP reassembly.
    let mut rdev = TestDevice::new(Medium::Ip).with_mtu(1280);
    let mut riface = make_iface(
        &mut rdev,
        HardwareAddress::Ip,
        &[IpCidr::new(peer.into(), 64)],
        secs(0),
        |_| {},
    );
    let mut rsockets = SocketSet::new();
    let rh = rsockets.add(
        1,
        udp::Socket::new(
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 2], vec![0; 4096]),
            udp::PacketBuffer::new(vec![], vec![]),
        ),
    );
    rsockets.udp_bind(rh, 6000).unwrap();

    frags.reverse();
    for f in frags {
        rdev.push_rx(f);
    }
    riface.poll(secs(0), &mut rdev, &mut rsockets);
    let (data, _) = rsockets.get_mut::<udp::Socket>(rh).recv().unwrap();
    assert_eq!(data, payload.as_slice());
    assert_eq!(riface.take_ip_packet_stats().reassemblies_completed, 1);
}

#[cfg(all(feature = "medium-ip", feature = "socket-icmp"))]
#[test]
fn icmp_echo_error_rate_limit_and_socket_roundtrip() {
    use moto_netstack::socket::icmp;

    #[cfg(feature = "proto-ipv4")]
    {
        let local = Ipv4Address::new(192, 0, 2, 1);
        let peer = Ipv4Address::new(192, 0, 2, 2);
        let mut dev = TestDevice::new(Medium::Ip);
        let mut iface = make_iface(
            &mut dev,
            HardwareAddress::Ip,
            &[IpCidr::new(local.into(), 24)],
            secs(0),
            |cfg| {
                cfg.auto_icmp_echo_reply = true;
                cfg.icmp_error_rate_limit = 1;
            },
        );
        let mut sockets = SocketSet::new();

        // Two unmatched UDP packets trigger 1 PortUnreachable + 1 suppressed; echo is exempt.
        #[cfg(feature = "socket-udp")]
        {
            dev.push_rx(build_udp_ip(peer.into(), local.into(), 1000, 9999, b"a"));
            dev.push_rx(build_udp_ip(peer.into(), local.into(), 1000, 9999, b"b"));
            dev.push_rx(build_icmpv4(
                peer,
                local,
                Icmpv4Repr::EchoRequest {
                    ident: 1,
                    seq_no: 2,
                    data: b"ping",
                },
            ));
            iface.poll(secs(0), &mut dev, &mut sockets);
            assert_eq!(dev.drain_tx().len(), 2); // 1 error + 1 echo reply
            assert_eq!(iface.take_icmp_error_suppressed(), 1);
        }

        // ICMP socket send & receive echo by ident.
        let h = sockets.add(
            1,
            icmp::Socket::new(
                icmp::PacketBuffer::new(vec![icmp::PacketMetadata::EMPTY; 2], vec![0; 128]),
                icmp::PacketBuffer::new(vec![icmp::PacketMetadata::EMPTY; 2], vec![0; 128]),
            ),
        );
        sockets
            .get_mut::<icmp::Socket>(h)
            .bind(icmp::Endpoint::Ident(0x55))
            .unwrap();
        let req = Icmpv4Repr::EchoRequest {
            ident: 0x55,
            seq_no: 1,
            data: b"hi",
        };
        let buf = sockets
            .get_mut::<icmp::Socket>(h)
            .send(req.buffer_len(), peer.into())
            .unwrap();
        req.emit(
            &mut Icmpv4Packet::new_unchecked(buf),
            &ChecksumCapabilities::default(),
        );
        iface.poll(secs(1), &mut dev, &mut sockets);
        assert_eq!(dev.drain_tx().len(), 1);

        dev.push_rx(build_icmpv4(
            peer,
            local,
            Icmpv4Repr::EchoReply {
                ident: 0x55,
                seq_no: 1,
                data: b"hi",
            },
        ));
        iface.poll(secs(1), &mut dev, &mut sockets);
        let (pkt, from) = sockets.get_mut::<icmp::Socket>(h).recv().unwrap();
        assert_eq!(from, IpAddress::Ipv4(peer));
        assert_eq!(
            Icmpv4Repr::parse(
                &Icmpv4Packet::new_checked(pkt).unwrap(),
                &ChecksumCapabilities::default()
            )
            .unwrap(),
            Icmpv4Repr::EchoReply {
                ident: 0x55,
                seq_no: 1,
                data: b"hi",
            }
        );
    }

    #[cfg(feature = "proto-ipv6")]
    {
        let local = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let peer = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
        let mut dev = TestDevice::new(Medium::Ip);
        let mut iface = make_iface(
            &mut dev,
            HardwareAddress::Ip,
            &[IpCidr::new(local.into(), 64)],
            secs(0),
            |cfg| cfg.auto_icmp_echo_reply = true,
        );
        let mut sockets = SocketSet::new();
        dev.push_rx(build_icmpv6(
            peer,
            local,
            64,
            Icmpv6Repr::EchoRequest {
                ident: 3,
                seq_no: 4,
                data: b"v6",
            },
        ));
        iface.poll(secs(0), &mut dev, &mut sockets);
        let tx = dev.drain_tx();
        assert_eq!(tx.len(), 1);
        let (ip, payload) = parse_ip_packet(&tx[0]);
        assert_eq!(ip.next_header(), IpProtocol::Icmpv6);
        assert_eq!(
            Icmpv6Repr::parse(
                &local,
                &peer,
                &Icmpv6Packet::new_checked(payload).unwrap(),
                &ChecksumCapabilities::default()
            )
            .unwrap(),
            Icmpv6Repr::EchoReply {
                ident: 3,
                seq_no: 4,
                data: b"v6",
            }
        );
    }
}

#[cfg(all(
    feature = "medium-ip",
    feature = "proto-ipv4",
    feature = "proto-ipv4-fragmentation",
    feature = "socket-udp"
))]
#[test]
fn pmtu_updates_from_live_udp_flow_rejects_spoofed_and_expires() {
    use moto_netstack::socket::udp;

    let local = Ipv4Address::new(192, 0, 2, 1);
    let peer = Ipv4Address::new(192, 0, 2, 2);
    let mut dev = TestDevice::new(Medium::Ip).with_mtu(1500);
    let mut iface = make_iface(
        &mut dev,
        HardwareAddress::Ip,
        &[IpCidr::new(local.into(), 24)],
        secs(0),
        |_| {},
    );
    let mut sockets = SocketSet::new();
    let h = sockets.add(
        1,
        udp::Socket::new(
            udp::PacketBuffer::new(vec![], vec![]),
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 4096]),
        ),
    );
    sockets.udp_bind(h, 4000).unwrap();

    // Send a 1200-byte UDP packet to establish a recent flow.
    let data = vec![0x42; 1200];
    sockets
        .get_mut::<udp::Socket>(h)
        .send_slice(&data, (peer, 5000))
        .unwrap();
    iface.poll(secs(0), &mut dev, &mut sockets);
    let sent = dev.drain_tx();
    assert_eq!(sent.len(), 1);

    // Spoofed FragNeeded for an unrelated destination port must be rejected.
    let bad_quote = build_udp_ip(local.into(), peer.into(), 4000, 9999, &data[..8]);
    let bad_ip = Ipv4Repr::parse(
        &Ipv4Packet::new_checked(&bad_quote).unwrap(),
        &ChecksumCapabilities::default(),
    )
    .unwrap();
    dev.push_rx(build_icmpv4(
        peer,
        local,
        Icmpv4Repr::DstUnreachable {
            reason: Icmpv4DstUnreachable::FragRequired,
            next_hop_mtu: Some(600),
            header: bad_ip,
            data: &bad_quote[20..28],
        },
    ));
    iface.poll(secs(1), &mut dev, &mut sockets);
    let stats = iface.take_ip_packet_stats();
    assert_eq!(stats.pmtu_updates_accepted, 0);
    assert_eq!(stats.icmp_pmtu_messages_rejected, 1);

    // Valid FragNeeded quoting our sent UDP packet lowers PMTU to 600 -> next send fragments!
    let sent_ip = Ipv4Repr::parse(
        &Ipv4Packet::new_checked(&sent[0]).unwrap(),
        &ChecksumCapabilities::default(),
    )
    .unwrap();
    dev.push_rx(build_icmpv4(
        peer,
        local,
        Icmpv4Repr::DstUnreachable {
            reason: Icmpv4DstUnreachable::FragRequired,
            next_hop_mtu: Some(600),
            header: sent_ip,
            data: &sent[0][20..28],
        },
    ));
    iface.poll(secs(2), &mut dev, &mut sockets);
    assert_eq!(iface.take_ip_packet_stats().pmtu_updates_accepted, 1);

    sockets
        .get_mut::<udp::Socket>(h)
        .send_slice(&data, (peer, 5000))
        .unwrap();
    iface.poll(secs(3), &mut dev, &mut sockets);
    assert!(dev.drain_tx().len() >= 3);

    // After 10-minute PMTU lifetime expires, 1200-byte UDP goes out unfragmented again.
    sockets
        .get_mut::<udp::Socket>(h)
        .send_slice(&data, (peer, 5000))
        .unwrap();
    iface.poll(secs(700), &mut dev, &mut sockets);
    assert_eq!(dev.drain_tx().len(), 1);
}

#[cfg(all(feature = "medium-ip", feature = "proto-ipv4", feature = "socket-udp"))]
#[test]
fn l4_csum_vouched_udp_and_local_demux_and_egress_rotation() {
    use moto_netstack::socket::udp;

    let local = Ipv4Address::new(192, 0, 2, 1);
    let peer = Ipv4Address::new(192, 0, 2, 2);
    let mut dev = TestDevice::new(Medium::Ip);
    let mut iface = make_iface(
        &mut dev,
        HardwareAddress::Ip,
        &[IpCidr::new(local.into(), 24)],
        secs(0),
        |_| {},
    );
    let mut sockets = SocketSet::new();
    let h = sockets.add(
        1,
        udp::Socket::new(
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 128]),
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 128]),
        ),
    );
    sockets.udp_bind(h, 5000).unwrap();

    // Corrupt UDP checksum rejected unless device vouched for it.
    let mut pkt = build_udp_ip(peer.into(), local.into(), 4000, 5000, b"data");
    pkt[26] ^= 0xff;
    if pkt[26] == 0 && pkt[27] == 0 {
        pkt[27] = 1;
    }
    dev.push_rx(pkt.clone());
    iface.poll(secs(0), &mut dev, &mut sockets);
    assert!(sockets.get_mut::<udp::Socket>(h).recv().is_err());
    assert_eq!(iface.take_rx_csum_failed(), 1);

    dev.push_rx_meta(pkt, PacketMeta::default().with_l4_csum_vouched(true));
    iface.poll(secs(0), &mut dev, &mut sockets);
    assert_eq!(sockets.get_mut::<udp::Socket>(h).recv().unwrap().0, b"data");
    assert_eq!(iface.take_rx_csum_failed(), 0);

    // Local UDP delivery prefers exact IP bind over wildcard bind.
    let exact = sockets.add(
        2,
        udp::Socket::new(
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 2], vec![0; 64]),
            udp::PacketBuffer::new(vec![], vec![]),
        ),
    );
    sockets
        .udp_bind(exact, IpEndpoint::new(local.into(), 5000))
        .unwrap();
    sockets
        .udp_deliver_local(
            IpEndpoint::new(local.into(), 4001),
            IpEndpoint::new(local.into(), 5000),
            b"local",
        )
        .unwrap();
    assert_eq!(
        sockets.get_mut::<udp::Socket>(exact).recv().unwrap().0,
        b"local"
    );
    assert!(sockets.get_mut::<udp::Socket>(h).recv().is_err());

    // Egress rotation across TX exhaustion: two queued senders take turns when cap = 1.
    let s2 = sockets.add(
        3,
        udp::Socket::new(
            udp::PacketBuffer::new(vec![], vec![]),
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 64]),
        ),
    );
    sockets.udp_bind(s2, 5001).unwrap();
    for _ in 0..2 {
        sockets
            .get_mut::<udp::Socket>(h)
            .send_slice(b"a", (peer, 6000))
            .unwrap();
        sockets
            .get_mut::<udp::Socket>(s2)
            .send_slice(b"b", (peer, 6001))
            .unwrap();
    }
    let mut ports = Vec::new();
    for _ in 0..4 {
        dev.tx_capacity = Some(1);
        iface.poll(secs(1), &mut dev, &mut sockets);
        let tx = dev.drain_tx();
        assert_eq!(tx.len(), 1);
        let (_, payload) = parse_ip_packet(&tx[0]);
        ports.push(UdpPacket::new_checked(payload).unwrap().src_port());
    }
    assert_eq!(ports, vec![5000, 5001, 5000, 5001]);
}

#[cfg(all(feature = "medium-ip", feature = "proto-ipv6", feature = "socket-udp"))]
#[test]
fn udp_ipv6_zero_checksum_rejected_unless_vouched() {
    use moto_netstack::socket::udp;

    let local = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let peer = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
    let mut dev = TestDevice::new(Medium::Ip);
    let mut iface = make_iface(
        &mut dev,
        HardwareAddress::Ip,
        &[IpCidr::new(local.into(), 64)],
        secs(0),
        |_| {},
    );
    let mut sockets = SocketSet::new();
    let h = sockets.add(
        1,
        udp::Socket::new(
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 128]),
            udp::PacketBuffer::new(vec![], vec![]),
        ),
    );
    sockets.udp_bind(h, 5000).unwrap();

    // RFC 8200 § 8.1: zero UDP checksum over IPv6 is dropped and counted as csum failure.
    let mut pkt = build_udp_ip(peer.into(), local.into(), 4000, 5000, b"v6zero");
    pkt[46] = 0;
    pkt[47] = 0;
    dev.push_rx(pkt.clone());
    iface.poll(secs(1), &mut dev, &mut sockets);
    assert!(sockets.get_mut::<udp::Socket>(h).recv().is_err());
    assert_eq!(iface.take_rx_csum_failed(), 1);
    assert!(dev.drain_tx().is_empty());

    // Zero checksum on an unbound IPv6 port is also silently dropped (no ICMPv6 Port Unreachable).
    let mut unbound = build_udp_ip(peer.into(), local.into(), 4000, 5999, b"drop");
    unbound[46] = 0;
    unbound[47] = 0;
    dev.push_rx(unbound);
    iface.poll(secs(1), &mut dev, &mut sockets);
    assert_eq!(iface.take_rx_csum_failed(), 1);
    assert!(dev.drain_tx().is_empty());

    // When the device vouches for the L4 checksum, the datagram is accepted.
    dev.push_rx_meta(pkt, PacketMeta::default().with_l4_csum_vouched(true));
    iface.poll(secs(2), &mut dev, &mut sockets);
    assert_eq!(
        sockets.get_mut::<udp::Socket>(h).recv().unwrap().0,
        b"v6zero"
    );
    assert_eq!(iface.take_rx_csum_failed(), 0);
}

#[cfg(all(
    feature = "medium-ethernet",
    feature = "proto-ipv4",
    feature = "proto-ipv6",
    feature = "proto-ipv6-slaac",
    feature = "socket-udp"
))]
#[test]
fn family_wildcard_udp_demux_coexistence_and_destination_source_selection() {
    use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use moto_netstack::socket::udp::{self, SendError, UdpMetadata};

    let local_v4 = Ipv4Address::new(192, 0, 2, 10);
    let peer_v4 = Ipv4Address::new(192, 0, 2, 99);
    let local_ll = Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let router_ll = Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 0xfe);
    let pref_global = Ipv6Address::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1);
    let late_global = Ipv6Address::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 2);
    let offlink_global = Ipv6Address::new(0x2001, 0xdb8, 0x99, 0, 0, 0, 0, 1);

    let make_udp = || {
        udp::Socket::new(
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 8], vec![0; 512]),
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 8], vec![0; 512]),
        )
    };

    // Start with IPv4 + IPv6 link-local only and a default IPv6 route via router_ll.
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = make_iface(
        &mut dev,
        HardwareAddress::Ethernet(LOCAL_MAC),
        &[
            IpCidr::new(local_v4.into(), 24),
            IpCidr::new(local_ll.into(), 64),
        ],
        secs(0),
        |cfg| cfg.slaac = true,
    );
    iface.routes_mut().add_default_ipv6_route(router_ll);
    dev.push_rx(eth_wrap(
        ROUTER_MAC,
        EthernetAddress([0x33, 0x33, 0, 0, 0, 1]),
        EthernetProtocol::Ipv6,
        &build_icmpv6(
            router_ll,
            IPV6_LINK_LOCAL_ALL_NODES,
            255,
            Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
                flags: NdiscNeighborFlags::OVERRIDE,
                target_addr: router_ll,
                lladdr: Some(ROUTER_MAC.into()),
            }),
        ),
    ));

    let mut sockets = SocketSet::new();
    let v4_wild = sockets.add(1, make_udp());
    let v6_wild = sockets.add(2, make_udp());
    sockets
        .udp_bind(v4_wild, SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 5000))
        .unwrap();
    sockets
        .udp_bind(v6_wild, SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 5000))
        .unwrap();

    // Family mismatches on send are rejected upfront with Unaddressable.
    assert_eq!(
        sockets
            .get_mut::<udp::Socket>(v4_wild)
            .send_slice(b"bad", (offlink_global, 6000)),
        Err(SendError::Unaddressable)
    );
    assert_eq!(
        sockets
            .get_mut::<udp::Socket>(v6_wild)
            .send_slice(b"bad", (peer_v4, 6000)),
        Err(SendError::Unaddressable)
    );
    assert_eq!(
        sockets.get_mut::<udp::Socket>(v6_wild).send_slice(
            b"bad-src",
            UdpMetadata {
                endpoint: IpEndpoint::new(offlink_global.into(), 6000),
                local_address: Some(local_v4.into()),
                meta: PacketMeta::default(),
            },
        ),
        Err(SendError::Unaddressable)
    );

    // With only fe80::1 configured, sending to global destination drops without leaking
    // fe80::1 or ::1, while a subsequent link-local send in the same queue still drains.
    assert_eq!(iface.get_source_address(&offlink_global.into()), None);
    assert_eq!(
        iface.get_source_address(&router_ll.into()),
        Some(local_ll.into())
    );
    sockets
        .get_mut::<udp::Socket>(v6_wild)
        .send_slice(b"drop-global", (offlink_global, 6000))
        .unwrap();
    sockets
        .get_mut::<udp::Socket>(v6_wild)
        .send_slice(b"ok-ll", (router_ll, 6000))
        .unwrap();
    iface.poll(secs(0), &mut dev, &mut sockets);
    assert_eq!(iface.take_udp_tx_unreachable_drops(), 1);
    let tx: Vec<_> = dev
        .drain_tx()
        .into_iter()
        .filter_map(|frame| {
            let eth = EthernetFrame::new_checked(frame.as_slice()).ok()?;
            let v6 = Ipv6Packet::new_checked(eth.payload()).ok()?;
            (v6.next_header() == IpProtocol::Udp).then(|| {
                (
                    v6.src_addr(),
                    v6.dst_addr(),
                    UdpPacket::new_checked(v6.payload())
                        .unwrap()
                        .payload()
                        .to_vec(),
                )
            })
        })
        .collect();
    assert_eq!(tx, vec![(local_ll, router_ll, b"ok-ll".to_vec())]);

    // Install deprecated SLAAC 2001:db8:99::/64 + preferred global 2001:db8:1::1/64 after bind.
    assert!(iface.add_autoconf_ipv6_cidr(Ipv6Cidr::new(pref_global, 64)));
    let ra = build_icmpv6(
        router_ll,
        IPV6_LINK_LOCAL_ALL_NODES,
        255,
        Icmpv6Repr::Ndisc(NdiscRepr::RouterAdvert {
            hop_limit: 64,
            flags: NdiscRouterFlags::empty(),
            router_lifetime: Duration::from_secs(600),
            reachable_time: Duration::ZERO,
            retrans_time: Duration::ZERO,
            lladdr: Some(ROUTER_MAC.into()),
            mtu: None,
            prefix_info: [
                Some(NdiscPrefixInformation {
                    prefix_len: 64,
                    flags: NdiscPrefixInfoFlags::ADDRCONF,
                    valid_lifetime: Duration::from_secs(600),
                    preferred_lifetime: Duration::ZERO,
                    prefix: Ipv6Address::new(0x2001, 0xdb8, 0x99, 0, 0, 0, 0, 0),
                }),
                None,
                None,
                None,
            ],
        }),
    );
    dev.push_rx(eth_wrap(ROUTER_MAC, LOCAL_MAC, EthernetProtocol::Ipv6, &ra));
    iface.poll(secs(1), &mut dev, &mut sockets);
    dev.drain_tx();
    iface.poll(secs(2), &mut dev, &mut sockets);
    dev.drain_tx();
    let dep_slaac = iface
        .ip_addrs()
        .iter()
        .find_map(|c| match c {
            IpCidr::Ipv6(v6) if iface.is_ipv6_addr_deprecated(v6.address()) => Some(v6.address()),
            _ => None,
        })
        .expect("deprecated SLAAC global address");

    // Link-local dst picks fe80::1; global dst (even in dep_slaac's /64!) picks pref_global.
    sockets
        .get_mut::<udp::Socket>(v6_wild)
        .send_slice(b"to-ll", (router_ll, 6001))
        .unwrap();
    sockets
        .get_mut::<udp::Socket>(v6_wild)
        .send_slice(b"to-global", (offlink_global, 6002))
        .unwrap();
    iface.poll(secs(3), &mut dev, &mut sockets);
    let udp_tx: Vec<_> = dev
        .drain_tx()
        .into_iter()
        .filter_map(|frame| {
            let eth = EthernetFrame::new_checked(frame.as_slice()).ok()?;
            let v6 = Ipv6Packet::new_checked(eth.payload()).ok()?;
            (v6.next_header() == IpProtocol::Udp).then_some((v6.src_addr(), v6.dst_addr()))
        })
        .collect();
    assert_eq!(
        udp_tx,
        vec![(local_ll, router_ll), (pref_global, offlink_global)]
    );

    // Same-port coexistence without cross-family delivery + reception across all local IPs.
    iface.update_ip_addrs(|a| a.push(IpCidr::new(late_global.into(), 64)));
    for (pkt, is_v4, expected) in [
        (
            eth_wrap(
                PEER_MAC,
                LOCAL_MAC,
                EthernetProtocol::Ipv4,
                &build_udp_ip(peer_v4.into(), local_v4.into(), 4100, 5000, b"v4-uni"),
            ),
            true,
            &b"v4-uni"[..],
        ),
        (
            eth_wrap(
                PEER_MAC,
                EthernetAddress::BROADCAST,
                EthernetProtocol::Ipv4,
                &build_udp_ip(
                    peer_v4.into(),
                    Ipv4Address::BROADCAST.into(),
                    4101,
                    5000,
                    b"v4-bcast",
                ),
            ),
            true,
            &b"v4-bcast"[..],
        ),
        (
            eth_wrap(
                ROUTER_MAC,
                LOCAL_MAC,
                EthernetProtocol::Ipv6,
                &build_udp_ip(router_ll.into(), local_ll.into(), 4200, 5000, b"v6-ll"),
            ),
            false,
            &b"v6-ll"[..],
        ),
        (
            eth_wrap(
                ROUTER_MAC,
                LOCAL_MAC,
                EthernetProtocol::Ipv6,
                &build_udp_ip(
                    offlink_global.into(),
                    pref_global.into(),
                    4201,
                    5000,
                    b"v6-pref",
                ),
            ),
            false,
            &b"v6-pref"[..],
        ),
        (
            eth_wrap(
                ROUTER_MAC,
                LOCAL_MAC,
                EthernetProtocol::Ipv6,
                &build_udp_ip(
                    offlink_global.into(),
                    dep_slaac.into(),
                    4202,
                    5000,
                    b"v6-dep",
                ),
            ),
            false,
            &b"v6-dep"[..],
        ),
        (
            eth_wrap(
                ROUTER_MAC,
                LOCAL_MAC,
                EthernetProtocol::Ipv6,
                &build_udp_ip(
                    offlink_global.into(),
                    late_global.into(),
                    4203,
                    5000,
                    b"v6-late",
                ),
            ),
            false,
            &b"v6-late"[..],
        ),
        (
            eth_wrap(
                ROUTER_MAC,
                EthernetAddress([0x33, 0x33, 0, 0, 0, 1]),
                EthernetProtocol::Ipv6,
                &build_udp_ip(
                    router_ll.into(),
                    IPV6_LINK_LOCAL_ALL_NODES.into(),
                    4204,
                    5000,
                    b"v6-mcast",
                ),
            ),
            false,
            &b"v6-mcast"[..],
        ),
    ] {
        dev.push_rx(pkt);
        iface.poll(secs(4), &mut dev, &mut sockets);
        let (target, other) = if is_v4 {
            (v4_wild, v6_wild)
        } else {
            (v6_wild, v4_wild)
        };
        assert_eq!(
            sockets.get_mut::<udp::Socket>(target).recv().unwrap().0,
            expected
        );
        assert!(sockets.get_mut::<udp::Socket>(other).recv().is_err());
    }

    // Precedence on port 5000: exact > family-wildcard > dual-wildcard (`u16`).
    let dual_wild = sockets.add(0, make_udp());
    let v6_exact = sockets.add(3, make_udp());
    sockets.udp_bind(dual_wild, 5000).unwrap();
    sockets
        .udp_bind(v6_exact, SocketAddr::new(late_global.into(), 5000))
        .unwrap();

    sockets
        .udp_deliver_local(
            IpEndpoint::new(pref_global.into(), 4300),
            IpEndpoint::new(late_global.into(), 5000),
            b"exact-wins",
        )
        .unwrap();
    assert_eq!(
        sockets.get_mut::<udp::Socket>(v6_exact).recv().unwrap().0,
        b"exact-wins"
    );
    assert!(sockets.get_mut::<udp::Socket>(v6_wild).recv().is_err());
    assert!(sockets.get_mut::<udp::Socket>(dual_wild).recv().is_err());

    sockets
        .udp_deliver_local(
            IpEndpoint::new(late_global.into(), 4301),
            IpEndpoint::new(pref_global.into(), 5000),
            b"family-wild-wins",
        )
        .unwrap();
    assert_eq!(
        sockets.get_mut::<udp::Socket>(v6_wild).recv().unwrap().0,
        b"family-wild-wins"
    );
    assert!(sockets.get_mut::<udp::Socket>(dual_wild).recv().is_err());
}

#[cfg(all(feature = "medium-ethernet", feature = "socket-dhcpv4"))]
#[test]
fn dhcpv4_discover_lease_renew_rebind_nak_and_expiry() {
    use moto_netstack::socket::dhcpv4;

    let server_ip = Ipv4Address::new(192, 0, 2, 1);
    let client_ip = Ipv4Address::new(192, 0, 2, 50);
    let mask = Ipv4Address::new(255, 255, 255, 0);

    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = make_iface(
        &mut dev,
        HardwareAddress::Ethernet(LOCAL_MAC),
        &[],
        secs(0),
        |cfg| cfg.random_seed = 0x1234_5678,
    );
    let mut sockets = SocketSet::new();
    let h = sockets.add(1, dhcpv4::Socket::new());

    let extract_dhcp = |dev: &mut TestDevice| -> (DhcpMessageType, u32) {
        let tx = dev.drain_tx();
        assert_eq!(tx.len(), 1);
        let eth = EthernetFrame::new_checked(tx[0].as_slice()).unwrap();
        let (_, ip_payload) = parse_ip_packet(eth.payload());
        let udp = UdpPacket::new_checked(ip_payload).unwrap();
        let dhcp_pkt = DhcpPacket::new_checked(udp.payload()).unwrap();
        let repr = DhcpRepr::parse(&dhcp_pkt).unwrap();
        (repr.message_type, repr.transaction_id)
    };

    let server_reply = |msg_type: DhcpMessageType, xid: u32, lease_s: u32| -> Vec<u8> {
        let dns = vec![Ipv4Address::new(8, 8, 8, 8)];
        let repr = DhcpRepr {
            message_type: msg_type,
            transaction_id: xid,
            secs: 0,
            client_hardware_address: LOCAL_MAC,
            client_ip: Ipv4Address::UNSPECIFIED,
            your_ip: if msg_type == DhcpMessageType::Nak {
                Ipv4Address::UNSPECIFIED
            } else {
                client_ip
            },
            server_ip,
            router: Some(server_ip),
            subnet_mask: Some(mask),
            relay_agent_ip: Ipv4Address::UNSPECIFIED,
            broadcast: false,
            requested_ip: None,
            client_identifier: None,
            server_identifier: Some(server_ip),
            parameter_request_list: None,
            dns_servers: Some(dns),
            max_size: None,
            lease_duration: Some(lease_s),
            renew_duration: Some(lease_s / 2),
            rebind_duration: Some(lease_s * 3 / 4),
            additional_options: &[],
        };
        let mut dhcp_buf = vec![0u8; repr.buffer_len()];
        repr.emit(&mut DhcpPacket::new_unchecked(&mut dhcp_buf))
            .unwrap();
        let ip = build_udp_ip(
            server_ip.into(),
            Ipv4Address::BROADCAST.into(),
            DHCP_SERVER_PORT,
            DHCP_CLIENT_PORT,
            &dhcp_buf,
        );
        eth_wrap(
            ROUTER_MAC,
            EthernetAddress::BROADCAST,
            EthernetProtocol::Ipv4,
            &ip,
        )
    };

    // 1. Discover -> Offer -> Request -> Ack.
    iface.poll(secs(0), &mut dev, &mut sockets);
    let (ty, xid) = extract_dhcp(&mut dev);
    assert_eq!(ty, DhcpMessageType::Discover);
    assert_eq!(
        sockets.get_mut::<dhcpv4::Socket>(h).poll(),
        Some(dhcpv4::Event::Deconfigured)
    );

    dev.push_rx(server_reply(DhcpMessageType::Offer, xid, 120));
    iface.poll(secs(1), &mut dev, &mut sockets);
    let (ty, req_xid) = extract_dhcp(&mut dev);
    assert_eq!(ty, DhcpMessageType::Request);
    assert_eq!(req_xid, xid);

    dev.push_rx(server_reply(DhcpMessageType::Ack, req_xid, 120));
    iface.poll(secs(2), &mut dev, &mut sockets);
    match sockets.get_mut::<dhcpv4::Socket>(h).poll() {
        Some(dhcpv4::Event::Configured(cfg)) => {
            assert_eq!(cfg.address, Ipv4Cidr::new(client_ip, 24));
            assert_eq!(cfg.router, Some(server_ip));
            assert_eq!(cfg.dns_servers.as_slice(), &[Ipv4Address::new(8, 8, 8, 8)]);
        }
        other => panic!("expected Configured, got {other:?}"),
    }
    iface.update_ip_addrs(|a| a.push(IpCidr::Ipv4(Ipv4Cidr::new(client_ip, 24))));
    // Next poll_at should schedule T1 renewal at t = 2 + 60 = 62s.
    assert_eq!(iface.poll_at(secs(2), &sockets), Some(secs(62)));

    // 2. Teach server neighbor via ARP so unicast renewal goes out at T1, then NAK deconfigures.
    dev.push_rx(arp_frame(
        ArpOperation::Reply,
        ROUTER_MAC,
        server_ip,
        LOCAL_MAC,
        client_ip,
    ));
    iface.poll(secs(62), &mut dev, &mut sockets);
    let (ty, renew_xid) = extract_dhcp(&mut dev);
    assert_eq!(ty, DhcpMessageType::Request);

    dev.push_rx(server_reply(DhcpMessageType::Nak, renew_xid, 0));
    iface.poll(secs(63), &mut dev, &mut sockets);
    assert_eq!(
        sockets.get_mut::<dhcpv4::Socket>(h).poll(),
        Some(dhcpv4::Event::Deconfigured)
    );

    // 3. Re-acquire short lease (20s) and let it expire under TX exhaustion.
    let (ty, xid2) = extract_dhcp(&mut dev);
    assert_eq!(ty, DhcpMessageType::Discover);
    dev.push_rx(server_reply(DhcpMessageType::Offer, xid2, 20));
    iface.poll(secs(64), &mut dev, &mut sockets);
    let (_, req_xid2) = extract_dhcp(&mut dev);
    dev.push_rx(server_reply(DhcpMessageType::Ack, req_xid2, 20));
    iface.poll(secs(65), &mut dev, &mut sockets);
    assert!(matches!(
        sockets.get_mut::<dhcpv4::Socket>(h).poll(),
        Some(dhcpv4::Event::Configured(_))
    ));
    // Maintenance deadline tracks lease expiry (85s), ignoring T1 renewal (75s).
    assert_eq!(
        iface.poll_maintenance_at(secs(65), &sockets),
        Some(secs(85))
    );

    // Even with TX exhausted at T1 and through expiry, the lease still expires at 85s.
    dev.tx_capacity = Some(0);
    iface.poll(secs(75), &mut dev, &mut sockets);
    assert_eq!(sockets.get_mut::<dhcpv4::Socket>(h).poll(), None);
    assert_eq!(
        iface.poll_maintenance_at(secs(75), &sockets),
        Some(secs(85))
    );

    iface.poll(secs(85), &mut dev, &mut sockets);
    assert_eq!(
        sockets.get_mut::<dhcpv4::Socket>(h).poll(),
        Some(dhcpv4::Event::Deconfigured)
    );
    assert_eq!(iface.poll_maintenance_at(secs(85), &sockets), None);
}

#[cfg(all(
    feature = "medium-ethernet",
    feature = "proto-ipv4",
    feature = "socket-tcp",
    feature = "socket-udp",
))]
#[test]
fn poll_index_stale_dedup_cache_coherence_and_removal() {
    use moto_netstack::iface::TcpListenConfig;
    use moto_netstack::socket::{tcp, udp};

    let ip_a = Ipv4Address::new(192, 0, 2, 1);
    let ip_b = Ipv4Address::new(192, 0, 2, 2);
    let mut dev_a = TestDevice::new(Medium::Ethernet);
    let mut dev_b = TestDevice::new(Medium::Ethernet);
    let mut iface_a = make_iface(
        &mut dev_a,
        HardwareAddress::Ethernet(LOCAL_MAC),
        &[IpCidr::new(ip_a.into(), 24)],
        secs(0),
        |_| {},
    );
    let mut iface_b = make_iface(
        &mut dev_b,
        HardwareAddress::Ethernet(PEER_MAC),
        &[IpCidr::new(ip_b.into(), 24)],
        secs(0),
        |_| {},
    );
    let mut socks_a = SocketSet::new();
    let mut socks_b = SocketSet::new();

    let mk_udp = || {
        let rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 2], vec![0; 128]);
        let tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 2], vec![0; 128]);
        udp::Socket::new(rx, tx)
    };
    let mk_tcp = || {
        tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 512]),
            tcp::SocketBuffer::new(vec![0; 512]),
        )
    };

    let u1 = socks_a.add(socks_a.alloc_id(), mk_udp());
    let u2 = socks_a.add(socks_a.alloc_id(), mk_udp());
    let t_cli = socks_a.add(socks_a.alloc_id(), mk_tcp());
    socks_a.udp_bind(u1, 9001).unwrap();
    socks_a.udp_bind(u2, 9002).unwrap();

    // Repeated mutable borrows on already-stale sockets + removing both middle and tail stale
    // sockets before `poll` must leave `poll_at` and `assert_poll_index_coherent` exact.
    for _ in 0..4 {
        let _ = socks_a.get_mut::<udp::Socket>(u1);
        let _ = socks_a.get_mut::<udp::Socket>(u2);
        let _ = socks_a.get_mut::<tcp::Socket>(t_cli);
    }
    let u3 = socks_a.add(socks_a.alloc_id(), mk_udp());
    let _ = socks_a.get_mut::<udp::Socket>(u3);
    let _ = socks_a.remove(u2);
    let _ = socks_a.remove(u3);
    assert_eq!(iface_a.poll_at(secs(0), &socks_a), None);
    iface_a.poll(secs(0), &mut dev_a, &mut socks_a);
    assert_eq!(iface_a.poll_at(secs(0), &socks_a), None);

    // Repeated no-op `get_mut` when cached PollAt::Ingress does not change keeps index coherent.
    for _ in 0..3 {
        let _ = socks_a.get_mut::<udp::Socket>(u1);
    }
    iface_a.poll(secs(0), &mut dev_a, &mut socks_a);
    assert_eq!(iface_a.poll_at(secs(0), &socks_a), None);

    // Connect TCP across ARP discovery (`mark_all_poll_stale` on neighbor learn while `u1` was
    // also mutably borrowed), then run multiple echo rounds over the established demux fast path.
    iface_b
        .tcp_listen(1, 7000, TcpListenConfig::new(512, 512))
        .unwrap();
    socks_a
        .tcp_connect(t_cli, iface_a.context(), (ip_b, 7000), 50000)
        .unwrap();
    let _ = socks_a.get_mut::<udp::Socket>(u1);

    let pump = |now: Instant,
                ia: &mut Interface,
                da: &mut TestDevice,
                sa: &mut SocketSet,
                ib: &mut Interface,
                db: &mut TestDevice,
                sb: &mut SocketSet| {
        for _ in 0..4 {
            ia.poll(now, da, sa);
            let a_tx = da.drain_tx();
            for f in &a_tx {
                db.push_rx(f.clone());
            }
            ib.poll(now, db, sb);
            let b_tx = db.drain_tx();
            for f in &b_tx {
                da.push_rx(f.clone());
            }
            if a_tx.is_empty() && b_tx.is_empty() {
                break;
            }
        }
    };

    pump(
        millis(10),
        &mut iface_a,
        &mut dev_a,
        &mut socks_a,
        &mut iface_b,
        &mut dev_b,
        &mut socks_b,
    );
    let accepted = iface_b.pop_tcp_accepted().expect("3WHS completed");
    let t_srv = accepted.handle;

    for round in 0..4u8 {
        let msg = [round; 64];
        assert_eq!(
            socks_a
                .get_mut::<tcp::Socket>(t_cli)
                .send_slice(&msg)
                .unwrap(),
            64
        );
        // Duplicate `get_mut` while PollAt is already Now.
        let _ = socks_a.get_mut::<tcp::Socket>(t_cli);
        pump(
            millis(20 + i64::from(round) * 10),
            &mut iface_a,
            &mut dev_a,
            &mut socks_a,
            &mut iface_b,
            &mut dev_b,
            &mut socks_b,
        );
        let mut buf = [0u8; 64];
        assert_eq!(
            socks_b
                .get_mut::<tcp::Socket>(t_srv)
                .recv_slice(&mut buf)
                .unwrap(),
            64
        );
        assert_eq!(buf, msg);
        assert_eq!(
            socks_b
                .get_mut::<tcp::Socket>(t_srv)
                .send_slice(&buf)
                .unwrap(),
            64
        );
        pump(
            millis(25 + i64::from(round) * 10),
            &mut iface_a,
            &mut dev_a,
            &mut socks_a,
            &mut iface_b,
            &mut dev_b,
            &mut socks_b,
        );
        let mut out = [0u8; 64];
        assert_eq!(
            socks_a
                .get_mut::<tcp::Socket>(t_cli)
                .recv_slice(&mut out)
                .unwrap(),
            64
        );
        assert_eq!(out, msg);
    }

    // Active close exercises state-changing `process_tcp_on_socket` -> TIME-WAIT demux retirement.
    socks_a.tcp_close(t_cli);
    pump(
        millis(100),
        &mut iface_a,
        &mut dev_a,
        &mut socks_a,
        &mut iface_b,
        &mut dev_b,
        &mut socks_b,
    );
    socks_b.tcp_close(t_srv);
    pump(
        millis(110),
        &mut iface_a,
        &mut dev_a,
        &mut socks_a,
        &mut iface_b,
        &mut dev_b,
        &mut socks_b,
    );
    assert!(iface_a.has_time_wait_tuple(IpEndpoint::new(ip_a.into(), 50000), (ip_b, 7000).into()));
}

#[cfg(all(
    feature = "medium-ethernet",
    feature = "proto-ipv4",
    feature = "proto-ipv6",
    feature = "proto-ipv6-slaac",
    feature = "socket-udp"
))]
#[test]
fn longest_prefix_gateway_within_connected_subnet_and_ties() {
    use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use moto_netstack::socket::udp;

    let v4 = Ipv4Address::new;
    let v6 = |net, host| Ipv6Address::new(0x2001, 0xdb8, net, 0, 0, 0, 0, host);
    let gw = |addr, len, via, expires_at| Route {
        cidr: IpCidr::new(addr, len),
        via_router: Some(via),
        preferred_until: None,
        expires_at,
    };
    let make_udp = || {
        let b = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 256]);
        udp::Socket::new(b(), b())
    };

    let (local_a, local_b) = (v4(10, 0, 0, 2), v4(192, 168, 1, 2));
    let (gw_a, gw_b) = (v4(10, 0, 0, 1), v4(192, 168, 1, 1));
    let gw_b_mac = EthernetAddress([0x02, 0, 0, 0, 0, 0xee]);
    let (host_a, host_b, host_tie) = (v4(10, 0, 0, 99), v4(10, 0, 0, 98), v4(10, 0, 0, 97));
    let (host_exp, host_bad, peer_v4) = (v4(10, 0, 0, 77), v4(10, 0, 0, 66), v4(10, 0, 0, 50));
    let ll = Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
    let router_ll = Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let router2_ll = Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x22);
    let (local_v6, v6_gw, v6_dir, ol_gw, ol_dir) =
        (v6(1, 2), v6(1, 0x99), v6(1, 0x50), v6(2, 0x99), v6(2, 0x50));

    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = make_iface(
        &mut dev,
        HardwareAddress::Ethernet(LOCAL_MAC),
        &[
            IpCidr::new(local_a.into(), 24),
            IpCidr::new(local_b.into(), 24),
            IpCidr::new(ll.into(), 64),
            IpCidr::new(local_v6.into(), 64),
        ],
        secs(0),
        |cfg| cfg.slaac = true,
    );
    let mut sockets = SocketSet::new();
    // Teach SLAAC L=1, A=0 on-link prefix 2001:db8:2::/64 without caching router_ll's MAC.
    let ra = build_icmpv6(
        router_ll,
        IPV6_LINK_LOCAL_ALL_NODES,
        255,
        Icmpv6Repr::Ndisc(NdiscRepr::RouterAdvert {
            hop_limit: 64,
            flags: NdiscRouterFlags::empty(),
            router_lifetime: Duration::ZERO,
            reachable_time: Duration::ZERO,
            retrans_time: Duration::ZERO,
            lladdr: None,
            mtu: None,
            prefix_info: [
                Some(NdiscPrefixInformation {
                    prefix_len: 64,
                    flags: NdiscPrefixInfoFlags::ON_LINK,
                    valid_lifetime: Duration::from_secs(600),
                    preferred_lifetime: Duration::from_secs(600),
                    prefix: v6(2, 0),
                }),
                None,
                None,
                None,
            ],
        }),
    );
    dev.push_rx(eth_wrap(ROUTER_MAC, LOCAL_MAC, EthernetProtocol::Ipv6, &ra));
    iface.poll(secs(0), &mut dev, &mut sockets);
    dev.drain_tx();

    iface.routes_mut().update(|routes| {
        for (dst, len, via) in [
            (host_a.into(), 32, gw_a.into()),
            (host_b.into(), 32, gw_b.into()),
            // Equal-prefix gateways: first-inserted (gw_a) beats gw_b.
            (host_tie.into(), 32, gw_a.into()),
            (host_tie.into(), 32, gw_b.into()),
            // Unusable /32 gateways (off-link, wrong-family, unspecified, subnet broadcast).
            (host_bad.into(), 32, v4(172, 16, 0, 1).into()),
            (host_bad.into(), 32, router_ll.into()),
            (host_bad.into(), 32, Ipv4Address::UNSPECIFIED.into()),
            (host_bad.into(), 32, v4(10, 0, 0, 255).into()),
            // Tying /24, shorter /16, and bogus own-IP /32 routes lose to connected.
            (v4(10, 0, 0, 0).into(), 24, gw_b.into()),
            (v4(10, 0, 0, 0).into(), 16, gw_b.into()),
            (local_a.into(), 32, gw_b.into()),
            // IPv6: wrong-family skipped; first valid /128 beats second; /64 ties lose.
            (v6_gw.into(), 128, gw_a.into()),
            (v6_gw.into(), 128, router_ll.into()),
            (v6_gw.into(), 128, router2_ll.into()),
            (v6(1, 0).into(), 64, router_ll.into()),
            (ol_gw.into(), 128, router_ll.into()),
            (v6(2, 0).into(), 64, router_ll.into()),
        ] {
            routes.push(gw(dst, len, via, None));
        }
        routes.push(gw(host_exp.into(), 32, gw_a.into(), Some(secs(5))));
    });

    for (dst, expected) in [
        (host_a, local_a),
        (host_b, local_b),
        (host_tie, local_a),
        (host_bad, local_a),
        (peer_v4, local_a),
        (local_a, local_a),
    ] {
        assert_eq!(iface.get_source_address_ipv4(&dst), Some(expected));
    }

    let (v4_sock, v6_sock) = (sockets.add(1, make_udp()), sockets.add(2, make_udp()));
    sockets
        .udp_bind(v4_sock, SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 4000))
        .unwrap();
    sockets
        .udp_bind(v6_sock, SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 4000))
        .unwrap();

    let arp_reply = |mac, src, dst| arp_frame(ArpOperation::Reply, mac, src, LOCAL_MAC, dst);
    let peer_na = |mac: EthernetAddress, src, dst| {
        let na = NdiscRepr::NeighborAdvert {
            flags: NdiscNeighborFlags::SOLICITED | NdiscNeighborFlags::OVERRIDE,
            target_addr: src,
            lladdr: Some(mac.into()),
        };
        eth_wrap(
            mac,
            LOCAL_MAC,
            EthernetProtocol::Ipv6,
            &build_icmpv6(src, dst, 255, Icmpv6Repr::Ndisc(na)),
        )
    };
    let udp_tx = |frames: &[Vec<u8>]| -> Vec<_> {
        frames
            .iter()
            .filter_map(|f| {
                let eth = EthernetFrame::new_checked(f.as_slice()).ok()?;
                matches!(
                    eth.ethertype(),
                    EthernetProtocol::Ipv4 | EthernetProtocol::Ipv6
                )
                .then(|| parse_ip_packet(eth.payload()).0)
                .filter(|r| r.next_header() == IpProtocol::Udp)
                .map(|r| (eth.dst_addr(), r.src_addr(), r.dst_addr()))
            })
            .collect()
    };
    let expect_arp = |frames: &[Vec<u8>], src, target| {
        assert_eq!(frames.len(), 1);
        let eth = EthernetFrame::new_checked(frames[0].as_slice()).unwrap();
        assert_eq!(eth.ethertype(), EthernetProtocol::Arp);
        assert_eq!(
            ArpRepr::parse(&ArpPacket::new_checked(eth.payload()).unwrap()).unwrap(),
            ArpRepr::EthernetIpv4 {
                operation: ArpOperation::Request,
                source_hardware_addr: LOCAL_MAC,
                source_protocol_addr: src,
                target_hardware_addr: EthernetAddress::BROADCAST,
                target_protocol_addr: target,
            }
        );
    };
    let ns_tx = |frames: &[Vec<u8>]| -> Vec<_> {
        frames
            .iter()
            .filter_map(|f| {
                let ip6 =
                    Ipv6Packet::new_checked(EthernetFrame::new_checked(f).ok()?.payload()).ok()?;
                let icmp = (ip6.next_header() == IpProtocol::Icmpv6)
                    .then(|| Icmpv6Packet::new_checked(ip6.payload()).ok())??;
                match Icmpv6Repr::parse(
                    &ip6.src_addr(),
                    &ip6.dst_addr(),
                    &icmp,
                    &Default::default(),
                )
                .ok()?
                {
                    Icmpv6Repr::Ndisc(NdiscRepr::NeighborSolicit { target_addr, .. }) => {
                        Some((ip6.src_addr(), target_addr))
                    }
                    _ => None,
                }
            })
            .collect()
    };

    // IPv4: /32 via gw_a, /32 via gw_b, tying /24 on-link, and unusable /32 fallback.
    for (idx, (dst, src, target, mac)) in [
        (host_a, local_a, gw_a, ROUTER_MAC),
        (host_b, local_b, gw_b, gw_b_mac),
        (peer_v4, local_a, peer_v4, PEER_MAC),
        (host_bad, local_a, host_bad, PEER_MAC),
    ]
    .into_iter()
    .enumerate()
    {
        let t = secs(idx as i64);
        sockets
            .get_mut::<udp::Socket>(v4_sock)
            .send_slice(b"v4", (dst, 5000 + idx as u16))
            .unwrap();
        iface.poll(t, &mut dev, &mut sockets);
        expect_arp(&dev.drain_tx(), src, target);
        dev.push_rx(arp_reply(mac, target, src));
        iface.poll(t, &mut dev, &mut sockets);
        assert_eq!(udp_tx(&dev.drain_tx()), vec![(mac, src.into(), dst.into())]);
    }

    // Equal-prefix /32 gateways pick first-inserted gw_a; expiring /32 falls back at t=6.
    for dst in [host_tie, host_exp] {
        sockets
            .get_mut::<udp::Socket>(v4_sock)
            .send_slice(b"gw", (dst, 5010))
            .unwrap();
        iface.poll(secs(4), &mut dev, &mut sockets);
        assert_eq!(
            udp_tx(&dev.drain_tx()),
            vec![(ROUTER_MAC, local_a.into(), dst.into())]
        );
    }
    sockets
        .get_mut::<udp::Socket>(v4_sock)
        .send_slice(b"exp", (host_exp, 5011))
        .unwrap();
    iface.poll(secs(6), &mut dev, &mut sockets);
    expect_arp(&dev.drain_tx(), local_a, host_exp);

    // IPv6: /128 beats connected /64 (wrong-family skipped, first-match router_ll) and SLAAC L=1 /64.
    sockets
        .get_mut::<udp::Socket>(v6_sock)
        .send_slice(b"v6", (v6_gw, 6000))
        .unwrap();
    iface.poll(secs(7), &mut dev, &mut sockets);
    assert_eq!(ns_tx(&dev.drain_tx()), vec![(ll, router_ll)]);
    dev.push_rx(peer_na(ROUTER_MAC, router_ll, ll));
    iface.poll(secs(7), &mut dev, &mut sockets);
    assert_eq!(
        udp_tx(&dev.drain_tx()),
        vec![(ROUTER_MAC, local_v6.into(), v6_gw.into())]
    );

    sockets
        .get_mut::<udp::Socket>(v6_sock)
        .send_slice(b"ol", (ol_gw, 6001))
        .unwrap();
    iface.poll(secs(7), &mut dev, &mut sockets);
    assert_eq!(
        udp_tx(&dev.drain_tx()),
        vec![(ROUTER_MAC, local_v6.into(), ol_gw.into())]
    );

    // Tying /64 gateway loses to both connected /64 and SLAAC L=1 /64 on-link.
    for (idx, dst) in [v6_dir, ol_dir].into_iter().enumerate() {
        let t = secs(8 + idx as i64);
        sockets
            .get_mut::<udp::Socket>(v6_sock)
            .send_slice(b"dir", (dst, 6010 + idx as u16))
            .unwrap();
        iface.poll(t, &mut dev, &mut sockets);
        assert_eq!(ns_tx(&dev.drain_tx()), vec![(local_v6, dst)]);
        dev.push_rx(peer_na(PEER_MAC, dst, local_v6));
        iface.poll(t, &mut dev, &mut sockets);
        assert_eq!(
            udp_tx(&dev.drain_tx()),
            vec![(PEER_MAC, local_v6.into(), dst.into())]
        );
    }
}

#[cfg(all(
    feature = "medium-ethernet",
    feature = "proto-ipv4",
    feature = "proto-ipv6",
    feature = "socket-udp"
))]
#[test]
fn queued_udp_drops_retired_source_across_ipv4_and_ipv6_stalls() {
    use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use moto_netstack::socket::udp::{self, UdpMetadata};

    let (a4, b4, c4) = (
        Ipv4Address::new(192, 0, 2, 10),
        Ipv4Address::new(192, 0, 2, 20),
        Ipv4Address::new(192, 0, 2, 30),
    );
    let (p4, pm) = (
        Ipv4Address::new(192, 0, 2, 99),
        Ipv4Address::new(192, 0, 2, 98),
    );
    let (a6, b6, p6) = (
        Ipv6Address::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1),
        Ipv6Address::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 2),
        Ipv6Address::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x99),
    );

    let add_udp = |s: &mut SocketSet, id, ep: IpListenEndpoint| {
        let tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 256]);
        let h = s.add(
            id,
            udp::Socket::new(udp::PacketBuffer::new(vec![], vec![]), tx),
        );
        s.udp_bind(h, ep).unwrap();
        h
    };
    let send = |s: &mut SocketSet, h, body: &[u8], dst: IpAddress, port, local_address| {
        let meta = UdpMetadata {
            endpoint: IpEndpoint::new(dst, port),
            local_address,
            meta: PacketMeta::default(),
        };
        s.get_mut::<udp::Socket>(h).send_slice(body, meta).unwrap();
    };
    let arp = |spa, tpa| arp_frame(ArpOperation::Reply, PEER_MAC, spa, LOCAL_MAC, tpa);
    let udp_tx = |frames: &[Vec<u8>]| -> Vec<(IpAddress, IpAddress, Vec<u8>)> {
        frames
            .iter()
            .filter_map(|frame| {
                let eth = EthernetFrame::new_checked(frame).ok()?;
                let ip_eth = matches!(
                    eth.ethertype(),
                    EthernetProtocol::Ipv4 | EthernetProtocol::Ipv6
                );
                let (ip, payload) = ip_eth.then(|| parse_ip_packet(eth.payload()))?;
                (ip.next_header() == IpProtocol::Udp).then(|| {
                    let udp = UdpPacket::new_checked(payload).unwrap();
                    (ip.src_addr(), ip.dst_addr(), udp.payload().to_vec())
                })
            })
            .collect()
    };

    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = make_iface(
        &mut dev,
        HardwareAddress::Ethernet(LOCAL_MAC),
        &[IpCidr::new(a4.into(), 24)],
        secs(0),
        |_| {},
    );
    let mut s = SocketSet::new();
    let v4_w = add_udp(
        &mut s,
        2,
        SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 5000).into(),
    );
    let v4_e = add_udp(&mut s, 3, IpEndpoint::new(a4.into(), 5001).into());

    // 1. IPv4 TX-exhaustion stall: dispatch drops retired metadata and concrete binds.
    dev.tx_capacity = Some(0);
    send(&mut s, v4_w, b"stale-m", p4.into(), 6000, Some(a4.into()));
    send(&mut s, v4_e, b"stale-b", p4.into(), 6001, None);
    iface.poll(secs(0), &mut dev, &mut s);
    assert!(dev.drain_tx().is_empty());

    iface.update_ip_addrs(|a| *a = vec![IpCidr::new(b4.into(), 24)]);
    dev.push_rx(arp(p4, b4));
    send(&mut s, v4_w, b"fresh-v4", p4.into(), 6000, Some(b4.into()));
    dev.tx_capacity = None;
    iface.poll(secs(1), &mut dev, &mut s);
    assert_eq!(
        udp_tx(&dev.drain_tx()),
        vec![(b4.into(), p4.into(), b"fresh-v4".to_vec())]
    );
    assert_eq!(iface.take_udp_tx_unreachable_drops(), 2);
    assert_eq!(s.get::<udp::Socket>(v4_w).send_queue(), 0);
    assert_eq!(s.get::<udp::Socket>(v4_e).send_queue(), 0);
    assert_eq!(iface.poll_at(secs(1), &s), None);

    // 2. IPv4 neighbor-pending stall: maintenance drops stalled head before ARP silence expires.
    send(&mut s, v4_w, b"arp-stale", pm.into(), 6002, Some(b4.into()));
    iface.poll(secs(2), &mut dev, &mut s);
    assert_eq!(dev.drain_tx().len(), 1);
    assert_eq!(iface.poll_at(secs(2), &s), Some(secs(3)));

    iface.update_ip_addrs(|a| *a = vec![IpCidr::new(c4.into(), 24)]);
    dev.push_rx(arp(p4, c4));
    send(&mut s, v4_w, b"arp-fresh", p4.into(), 6003, Some(c4.into()));
    iface.poll(millis(2_200), &mut dev, &mut s);
    assert_eq!(
        udp_tx(&dev.drain_tx()),
        vec![(c4.into(), p4.into(), b"arp-fresh".to_vec())]
    );
    assert_eq!(iface.take_udp_tx_unreachable_drops(), 1);
    assert_eq!(iface.poll_at(millis(2_200), &s), None);

    // 3. IPv6 autoconf withdrawal under TX exhaustion behind a blocker: maintenance drains with 0 TX.
    assert!(iface.add_autoconf_ipv6_cidr(Ipv6Cidr::new(a6, 64)));
    assert!(iface.add_autoconf_ipv6_cidr(Ipv6Cidr::new(b6, 64)));
    iface.poll(secs(4), &mut dev, &mut s);
    dev.drain_tx();
    iface.poll(secs(5), &mut dev, &mut s);
    let na = NdiscRepr::NeighborAdvert {
        flags: NdiscNeighborFlags::OVERRIDE,
        target_addr: p6,
        lladdr: Some(PEER_MAC.into()),
    };
    dev.push_rx(eth_wrap(
        PEER_MAC,
        LOCAL_MAC,
        EthernetProtocol::Ipv6,
        &build_icmpv6(p6, b6, 255, Icmpv6Repr::Ndisc(na)),
    ));
    iface.poll(secs(5), &mut dev, &mut s);
    dev.drain_tx();

    let blk = add_udp(&mut s, 1, IpEndpoint::new(c4.into(), 5099).into());
    let v6_w = add_udp(
        &mut s,
        4,
        SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 5100).into(),
    );
    let v6_e = add_udp(&mut s, 5, IpEndpoint::new(a6.into(), 5101).into());

    dev.tx_capacity = Some(0);
    send(&mut s, blk, b"block", p4.into(), 6099, None);
    send(&mut s, v6_w, b"v6-stale", p6.into(), 6100, Some(a6.into()));
    send(&mut s, v6_w, b"v6-fresh", p6.into(), 6100, Some(b6.into()));
    send(&mut s, v6_e, b"v6-exact", p6.into(), 6101, None);
    iface.poll(secs(5), &mut dev, &mut s);
    assert!(dev.drain_tx().is_empty());

    assert!(iface.remove_autoconf_ipv6_addr(a6));
    assert_eq!(iface.poll_maintenance_at(secs(5), &s), Some(Instant::ZERO));
    iface.poll(secs(5), &mut dev, &mut s);
    assert!(dev.drain_tx().is_empty());
    assert_eq!(iface.take_udp_tx_unreachable_drops(), 2);
    assert_eq!(s.get::<udp::Socket>(v6_e).send_queue(), 0);
    assert_eq!(s.get::<udp::Socket>(v6_w).send_queue(), b"v6-fresh".len());
    assert_eq!(iface.poll_maintenance_at(secs(5), &s), None);

    dev.tx_capacity = None;
    iface.poll(secs(5), &mut dev, &mut s);
    assert_eq!(
        udp_tx(&dev.drain_tx()),
        vec![
            (c4.into(), p4.into(), b"block".to_vec()),
            (b6.into(), p6.into(), b"v6-fresh".to_vec()),
        ]
    );
    assert_eq!(iface.take_udp_tx_unreachable_drops(), 0);
}
