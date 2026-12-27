use core::str::FromStr;

use moto_netstack::phy::ChecksumCapabilities;
#[cfg(feature = "proto-ipv6")]
use moto_netstack::time::Duration;
use moto_netstack::wire::*;

#[cfg(feature = "medium-ethernet")]
#[test]
fn ethernet_address_and_frame_roundtrip() {
    assert!(EthernetAddress::BROADCAST.is_broadcast());
    assert!(!EthernetAddress::BROADCAST.is_unicast());
    assert!(EthernetAddress::BROADCAST.is_multicast());
    assert!(EthernetAddress::BROADCAST.is_local());

    let src = EthernetAddress([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    let dst = EthernetAddress([0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
    assert!(src.is_unicast() && src.is_local());
    assert!(dst.is_unicast() && !dst.is_local());

    let repr = EthernetRepr {
        src_addr: src,
        dst_addr: dst,
        ethertype: EthernetProtocol::Ipv4,
    };
    let mut buf = vec![0u8; repr.buffer_len() + 6];
    let mut frame = EthernetFrame::new_unchecked(&mut buf);
    repr.emit(&mut frame);
    frame.payload_mut().copy_from_slice(b"hello!");

    let parsed = EthernetFrame::new_checked(&buf).unwrap();
    assert_eq!(EthernetRepr::parse(&parsed).unwrap(), repr);
    assert_eq!(parsed.payload(), b"hello!");
    assert!(EthernetFrame::new_checked(&buf[..13]).is_err());
}

#[cfg(all(feature = "medium-ethernet", feature = "proto-ipv4"))]
#[test]
fn arp_ethernet_ipv4_roundtrip_and_rejection() {
    let repr = ArpRepr::EthernetIpv4 {
        operation: ArpOperation::Request,
        source_hardware_addr: EthernetAddress([0x02, 1, 2, 3, 4, 5]),
        source_protocol_addr: Ipv4Address::new(192, 0, 2, 1),
        target_hardware_addr: EthernetAddress([0; 6]),
        target_protocol_addr: Ipv4Address::new(192, 0, 2, 2),
    };
    let mut buf = vec![0u8; repr.buffer_len()];
    repr.emit(&mut ArpPacket::new_unchecked(&mut buf));
    let pkt = ArpPacket::new_checked(&buf).unwrap();
    assert_eq!(ArpRepr::parse(&pkt).unwrap(), repr);

    // Truncated or unknown hardware type rejected.
    assert!(ArpPacket::new_checked(&buf[..10]).is_err());
    buf[1] = 99;
    assert!(ArpRepr::parse(&ArpPacket::new_checked(&buf).unwrap()).is_err());
}

#[cfg(feature = "proto-ipv4")]
#[test]
fn ipv4_cidr_parsing_and_packet_checksums() {
    let cidr = Ipv4Cidr::new(Ipv4Address::new(192, 0, 2, 10), 24);
    assert_eq!(
        cidr.network(),
        Ipv4Cidr::new(Ipv4Address::new(192, 0, 2, 0), 24)
    );
    assert_eq!(cidr.broadcast(), Some(Ipv4Address::new(192, 0, 2, 255)));
    assert!(cidr.contains_addr(&Ipv4Address::new(192, 0, 2, 99)));
    assert!(!cidr.contains_addr(&Ipv4Address::new(192, 0, 3, 1)));
    assert_eq!(
        IpCidr::from_str("192.0.2.10/24").unwrap(),
        IpCidr::Ipv4(cidr)
    );
    assert_eq!(
        IpEndpoint::from_str("192.0.2.1:8080").unwrap(),
        IpEndpoint::new(IpAddress::v4(192, 0, 2, 1), 8080)
    );

    let repr = Ipv4Repr {
        src_addr: Ipv4Address::new(192, 0, 2, 1),
        dst_addr: Ipv4Address::new(192, 0, 2, 2),
        next_header: IpProtocol::Udp,
        payload_len: 8,
        hop_limit: 64,
    };
    let mut buf = vec![0u8; repr.buffer_len() + 8];
    repr.emit(
        &mut Ipv4Packet::new_unchecked(&mut buf[..repr.buffer_len()]),
        &ChecksumCapabilities::default(),
    );
    let pkt = Ipv4Packet::new_checked(&buf).unwrap();
    assert_eq!(
        Ipv4Repr::parse(&pkt, &ChecksumCapabilities::default()).unwrap(),
        repr
    );

    // Corrupt header checksum is rejected when Rx checksum verification is enabled.
    let mut bad = buf.clone();
    bad[10] ^= 0xff;
    let bad_pkt = Ipv4Packet::new_checked(&bad).unwrap();
    assert!(Ipv4Repr::parse(&bad_pkt, &ChecksumCapabilities::default()).is_err());
    assert!(Ipv4Repr::parse(&bad_pkt, &ChecksumCapabilities::ignored()).is_ok());

    // Wrong version or short buffer rejected.
    let mut bad_ver = buf.clone();
    bad_ver[0] = (6 << 4) | 5;
    assert!(
        Ipv4Repr::parse(
            &Ipv4Packet::new_checked(&bad_ver).unwrap(),
            &ChecksumCapabilities::ignored()
        )
        .is_err()
    );
    assert!(Ipv4Packet::new_checked(&buf[..19]).is_err());
}

#[cfg(feature = "proto-ipv6")]
#[test]
fn ipv6_cidr_packet_fragment_and_hop_by_hop_roundtrip() {
    let prefix = Ipv6Cidr::new(Ipv6Address::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0), 64);
    assert!(prefix.contains_addr(&Ipv6Address::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 42)));
    assert!(!prefix.contains_addr(&Ipv6Address::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 42)));
    assert_eq!(
        IpCidr::from_str("2001:db8:1::/64").unwrap(),
        IpCidr::Ipv6(prefix)
    );
    assert_eq!(
        IpEndpoint::from_str("[2001:db8::1]:443").unwrap(),
        IpEndpoint::new(IpAddress::v6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 443)
    );

    #[cfg(feature = "medium-ethernet")]
    {
        let mac = EthernetAddress([0x02, 0x02, 0x02, 0x02, 0x02, 0x02]);
        let derived = Ipv6Cidr::from_link_prefix(&prefix, HardwareAddress::Ethernet(mac)).unwrap();
        assert_eq!(
            derived,
            Ipv6Cidr::new(
                Ipv6Address::new(0x2001, 0xdb8, 1, 0, 0x0002, 0x02ff, 0xfe02, 0x0202),
                64
            )
        );
        let bad_len = Ipv6Cidr::new(prefix.address(), 48);
        assert!(Ipv6Cidr::from_link_prefix(&bad_len, HardwareAddress::Ethernet(mac)).is_none());
    }

    let ip_repr = Ipv6Repr {
        src_addr: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
        dst_addr: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
        next_header: IpProtocol::Ipv6Frag,
        payload_len: 16,
        hop_limit: 64,
    };
    let mut ip_buf = vec![0u8; ip_repr.buffer_len() + 16];
    ip_repr.emit(&mut Ipv6Packet::new_unchecked(&mut ip_buf));
    assert_eq!(
        Ipv6Repr::parse(&Ipv6Packet::new_checked(&ip_buf).unwrap()).unwrap(),
        ip_repr
    );
    assert!(Ipv6Packet::new_checked(&ip_buf[..39]).is_err());

    // IPv6 Fragment header round-trip.
    let frag = Ipv6FragmentRepr {
        next_header: IpProtocol::Udp,
        frag_offset: 1280,
        more_frags: true,
        ident: 0x1234_5678,
    };
    let mut fbuf = vec![0u8; frag.buffer_len()];
    frag.emit(&mut Ipv6FragmentHeader::new_unchecked(&mut fbuf));
    assert_eq!(
        Ipv6FragmentRepr::parse(&Ipv6FragmentHeader::new_checked(&fbuf).unwrap()).unwrap(),
        frag
    );
    assert!(Ipv6FragmentHeader::new_checked(&fbuf[..7]).is_err());

    // IPv6 Extension + Hop-by-Hop header round-trip.
    let mut hbh = Ipv6HopByHopRepr {
        options: Default::default(),
    };
    hbh.push_padn_option(4);
    let mut opt_buf = vec![0u8; hbh.buffer_len()];
    hbh.emit(&mut Ipv6HopByHopHeader::new_unchecked(&mut opt_buf));
    let ext_emit = Ipv6ExtHeaderRepr {
        next_header: IpProtocol::Icmpv6,
        length: 0,
        data: &opt_buf,
    };
    let mut hbuf = vec![0u8; ext_emit.header_len() + opt_buf.len()];
    ext_emit.emit(&mut Ipv6ExtHeader::new_unchecked(&mut hbuf));
    hbuf[ext_emit.header_len()..].copy_from_slice(&opt_buf);
    let parsed_ext = Ipv6ExtHeader::new_checked(&hbuf).unwrap();
    let parsed_ext_repr = Ipv6ExtHeaderRepr::parse(&parsed_ext).unwrap();
    assert_eq!(parsed_ext_repr.next_header, IpProtocol::Icmpv6);
    let parsed_hbh = Ipv6HopByHopHeader::new_checked(parsed_ext_repr.data).unwrap();
    assert_eq!(Ipv6HopByHopRepr::parse(&parsed_hbh).unwrap(), hbh);

    // Hop-by-hop option count is bounded by IPV6_HBH_MAX_OPTIONS.
    let many_pad1 = vec![0u8; moto_netstack::config::IPV6_HBH_MAX_OPTIONS + 2];
    let many_hbh = Ipv6HopByHopHeader::new_checked(&many_pad1).unwrap();
    assert_eq!(
        Ipv6HopByHopRepr::parse(&many_hbh).unwrap().options.len(),
        moto_netstack::config::IPV6_HBH_MAX_OPTIONS
    );
}

#[cfg(feature = "proto-ipv4")]
#[test]
fn icmpv4_roundtrip_and_checksum() {
    let cases = [
        Icmpv4Repr::EchoRequest {
            ident: 0x1234,
            seq_no: 7,
            data: b"echo-data",
        },
        Icmpv4Repr::EchoReply {
            ident: 0x1234,
            seq_no: 7,
            data: b"echo-data",
        },
        Icmpv4Repr::DstUnreachable {
            reason: Icmpv4DstUnreachable::FragRequired,
            next_hop_mtu: Some(1200),
            header: Ipv4Repr {
                src_addr: Ipv4Address::new(192, 0, 2, 1),
                dst_addr: Ipv4Address::new(192, 0, 2, 2),
                next_header: IpProtocol::Udp,
                payload_len: 16,
                hop_limit: 64,
            },
            data: &[0x11; 8],
        },
        Icmpv4Repr::TimeExceeded {
            reason: Icmpv4TimeExceeded::TtlExpired,
            header: Ipv4Repr {
                src_addr: Ipv4Address::new(192, 0, 2, 1),
                dst_addr: Ipv4Address::new(192, 0, 2, 2),
                next_header: IpProtocol::Udp,
                payload_len: 8,
                hop_limit: 1,
            },
            data: &[0x22; 8],
        },
    ];
    for repr in cases {
        let mut buf = vec![0u8; repr.buffer_len()];
        repr.emit(
            &mut Icmpv4Packet::new_unchecked(&mut buf),
            &ChecksumCapabilities::default(),
        );
        let pkt = Icmpv4Packet::new_checked(&buf).unwrap();
        assert_eq!(
            Icmpv4Repr::parse(&pkt, &ChecksumCapabilities::default()).unwrap(),
            repr
        );

        let mut bad = buf.clone();
        bad[2] ^= 0xff;
        assert!(
            Icmpv4Repr::parse(
                &Icmpv4Packet::new_checked(&bad).unwrap(),
                &ChecksumCapabilities::default()
            )
            .is_err()
        );
    }
}

#[cfg(feature = "proto-ipv6")]
#[test]
fn icmpv6_and_ndisc_roundtrip_and_option_validation() {
    let src = Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let dst = Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);

    let mut cases: Vec<Icmpv6Repr<'_>> = vec![
        Icmpv6Repr::EchoRequest {
            ident: 0x42,
            seq_no: 9,
            data: b"v6ping",
        },
        Icmpv6Repr::PktTooBig {
            mtu: 1280,
            header: Ipv6Repr {
                src_addr: src,
                dst_addr: dst,
                next_header: IpProtocol::Udp,
                payload_len: 16,
                hop_limit: 64,
            },
            data: &[0xaa; 8],
        },
        Icmpv6Repr::DstUnreachable {
            reason: Icmpv6DstUnreachable::PortUnreachable,
            header: Ipv6Repr {
                src_addr: src,
                dst_addr: dst,
                next_header: IpProtocol::Udp,
                payload_len: 8,
                hop_limit: 64,
            },
            data: &[0xbb; 8],
        },
    ];

    #[cfg(feature = "medium-ethernet")]
    {
        let mac = EthernetAddress([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        let pio = NdiscPrefixInformation {
            prefix_len: 64,
            flags: NdiscPrefixInfoFlags::ON_LINK | NdiscPrefixInfoFlags::ADDRCONF,
            valid_lifetime: Duration::from_secs(600),
            preferred_lifetime: Duration::from_secs(300),
            prefix: Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
        };
        assert!(pio.is_valid_prefix_info());
        assert!(
            !NdiscPrefixInformation {
                preferred_lifetime: Duration::from_secs(900),
                ..pio
            }
            .is_valid_prefix_info()
        );
        assert!(
            !NdiscPrefixInformation {
                prefix: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 0),
                ..pio
            }
            .is_valid_prefix_info()
        );

        cases.extend([
            Icmpv6Repr::Ndisc(NdiscRepr::RouterSolicit {
                lladdr: Some(mac.into()),
            }),
            Icmpv6Repr::Ndisc(NdiscRepr::RouterAdvert {
                hop_limit: 64,
                flags: NdiscRouterFlags::MANAGED | NdiscRouterFlags::OTHER,
                router_lifetime: Duration::from_secs(900),
                reachable_time: Duration::from_millis(30_000),
                retrans_time: Duration::from_millis(1_000),
                lladdr: Some(mac.into()),
                mtu: Some(1500),
                prefix_info: Some(pio),
            }),
            Icmpv6Repr::Ndisc(NdiscRepr::NeighborSolicit {
                target_addr: dst,
                lladdr: Some(mac.into()),
            }),
            Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
                flags: NdiscNeighborFlags::SOLICITED | NdiscNeighborFlags::OVERRIDE,
                target_addr: src,
                lladdr: Some(mac.into()),
            }),
        ]);
    }

    for repr in cases {
        let mut buf = vec![0u8; repr.buffer_len()];
        repr.emit(
            &src,
            &dst,
            &mut Icmpv6Packet::new_unchecked(&mut buf),
            &ChecksumCapabilities::default(),
        );
        let pkt = Icmpv6Packet::new_checked(&buf).unwrap();
        assert_eq!(
            Icmpv6Repr::parse(&src, &dst, &pkt, &ChecksumCapabilities::default()).unwrap(),
            repr
        );

        let mut bad = buf.clone();
        bad[2] ^= 0xff;
        assert!(
            Icmpv6Repr::parse(
                &src,
                &dst,
                &Icmpv6Packet::new_checked(&bad).unwrap(),
                &ChecksumCapabilities::default()
            )
            .is_err()
        );
    }

    // Zero-length NDISC option must be rejected (guards against infinite parse loop).
    assert!(NdiscOption::new_checked(&[0x01, 0x00, 0, 0, 0, 0, 0, 0]).is_err());
}

#[cfg(feature = "socket-udp")]
#[test]
fn udp_ipv4_and_ipv6_roundtrip_and_checksum_rules() {
    let payload = b"udp-payload";
    let repr = UdpRepr {
        src_port: 12345,
        dst_port: 53,
    };

    #[cfg(feature = "proto-ipv4")]
    {
        let src = IpAddress::v4(192, 0, 2, 1);
        let dst = IpAddress::v4(192, 0, 2, 2);
        let mut buf = vec![0u8; repr.header_len() + payload.len()];
        repr.emit(
            &mut UdpPacket::new_unchecked(&mut buf),
            &src,
            &dst,
            payload.len(),
            |b| b.copy_from_slice(payload),
            &ChecksumCapabilities::default(),
        );
        let pkt = UdpPacket::new_checked(&buf).unwrap();
        assert_eq!(
            UdpRepr::parse(&pkt, &src, &dst, &ChecksumCapabilities::default()).unwrap(),
            repr
        );
        assert_eq!(pkt.payload(), payload);

        // IPv4 zero UDP checksum means omitted (RFC 768) and is accepted.
        let mut zero_csum = buf.clone();
        zero_csum[6] = 0;
        zero_csum[7] = 0;
        let zero_pkt = UdpPacket::new_checked(&zero_csum).unwrap();
        assert!(zero_pkt.verify_checksum(&src, &dst));
        assert!(UdpRepr::parse(&zero_pkt, &src, &dst, &ChecksumCapabilities::default()).is_ok());

        // Non-zero corrupt checksum is rejected.
        let mut bad = buf.clone();
        bad[6] ^= 0x01;
        if bad[6] == 0 && bad[7] == 0 {
            bad[7] = 1;
        }
        let bad_pkt = UdpPacket::new_checked(&bad).unwrap();
        assert!(!bad_pkt.verify_checksum(&src, &dst));
        assert!(UdpRepr::parse(&bad_pkt, &src, &dst, &ChecksumCapabilities::default()).is_err());
    }

    #[cfg(feature = "proto-ipv6")]
    {
        let src = IpAddress::v6(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        let dst = IpAddress::v6(0xfe80, 0, 0, 0, 0, 0, 0, 2);
        let mut buf = vec![0u8; repr.header_len() + payload.len()];
        repr.emit(
            &mut UdpPacket::new_unchecked(&mut buf),
            &src,
            &dst,
            payload.len(),
            |b| b.copy_from_slice(payload),
            &ChecksumCapabilities::default(),
        );
        let pkt = UdpPacket::new_checked(&buf).unwrap();
        assert!(pkt.verify_checksum(&src, &dst));
        assert_eq!(
            UdpRepr::parse(&pkt, &src, &dst, &ChecksumCapabilities::default()).unwrap(),
            repr
        );

        // RFC 8200 § 8.1: zero UDP checksum over IPv6 must be rejected unless rx checks are ignored.
        let mut zero_csum = buf.clone();
        zero_csum[6] = 0;
        zero_csum[7] = 0;
        let zero_pkt = UdpPacket::new_checked(&zero_csum).unwrap();
        assert!(!zero_pkt.verify_checksum(&src, &dst));
        assert!(UdpRepr::parse(&zero_pkt, &src, &dst, &ChecksumCapabilities::default()).is_err());
        assert_eq!(
            UdpRepr::parse(&zero_pkt, &src, &dst, &ChecksumCapabilities::ignored()).unwrap(),
            repr
        );

        // Even when the 1's-complement sum without the checksum field is 0xffff
        // (valid wire checksum 0xffff), an all-zero checksum on IPv6 must be rejected.
        let mut ffff_buf = vec![0u8; repr.header_len() + 2];
        repr.emit(
            &mut UdpPacket::new_unchecked(&mut ffff_buf),
            &src,
            &dst,
            2,
            |b| b.copy_from_slice(&[0, 0]),
            &ChecksumCapabilities::default(),
        );
        let compensate = UdpPacket::new_checked(&ffff_buf)
            .unwrap()
            .checksum()
            .to_be_bytes();
        repr.emit(
            &mut UdpPacket::new_unchecked(&mut ffff_buf),
            &src,
            &dst,
            2,
            |b| b.copy_from_slice(&compensate),
            &ChecksumCapabilities::default(),
        );
        let ffff_pkt = UdpPacket::new_checked(&ffff_buf).unwrap();
        assert_eq!(ffff_pkt.checksum(), 0xffff);
        assert!(ffff_pkt.verify_checksum(&src, &dst));
        ffff_buf[6] = 0;
        ffff_buf[7] = 0;
        let ffff_zero = UdpPacket::new_checked(&ffff_buf).unwrap();
        assert!(!ffff_zero.verify_checksum(&src, &dst));
        assert!(UdpRepr::parse(&ffff_zero, &src, &dst, &ChecksumCapabilities::default()).is_err());

        // Non-zero corrupt IPv6 UDP checksum must also be rejected.
        let mut bad = buf.clone();
        bad[6] ^= 0xff;
        if bad[6] == 0 && bad[7] == 0 {
            bad[7] = 1;
        }
        let bad_pkt = UdpPacket::new_checked(&bad).unwrap();
        assert!(!bad_pkt.verify_checksum(&src, &dst));
        assert!(UdpRepr::parse(&bad_pkt, &src, &dst, &ChecksumCapabilities::default()).is_err());
    }
}

#[cfg(feature = "socket-tcp")]
#[test]
fn tcp_options_timestamps_sack_and_seq_wraparound() {
    // Sequence number modular arithmetic and ordering across i32 wrap boundary.
    let near_max = TcpSeqNumber(i32::MAX - 5);
    let wrapped = near_max + 10;
    assert!(wrapped > near_max);
    assert_eq!(wrapped - near_max, 10);
    assert_eq!(wrapped - 10, near_max);

    let syn_repr = TcpRepr {
        src_port: 40000,
        dst_port: 443,
        control: TcpControl::Syn,
        seq_number: near_max,
        ack_number: Some(TcpSeqNumber(42)),
        window_len: 65535,
        window_scale: Some(7),
        max_seg_size: Some(1460),
        sack_permitted: true,
        sack_ranges: [None, None, None],
        timestamp: Some(TcpTimestampRepr::new(0, 0x1234_5678)),
        payload: &[],
    };
    let ack_repr = TcpRepr {
        src_port: 40000,
        dst_port: 443,
        control: TcpControl::Psh,
        seq_number: wrapped,
        ack_number: Some(TcpSeqNumber(42)),
        window_len: 65535,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [Some((100, 200)), Some((300, 450)), None],
        timestamp: Some(TcpTimestampRepr::new(0, 0x1234_5678)),
        payload: b"hello-tcp",
    };

    let pairs: Vec<(IpAddress, IpAddress)> = vec![
        #[cfg(feature = "proto-ipv4")]
        (IpAddress::v4(192, 0, 2, 1), IpAddress::v4(192, 0, 2, 2)),
        #[cfg(feature = "proto-ipv6")]
        (
            IpAddress::v6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            IpAddress::v6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
        ),
    ];
    for (src, dst) in pairs {
        for repr in [syn_repr, ack_repr] {
            let mut buf = vec![0u8; repr.buffer_len()];
            repr.emit(
                &mut TcpPacket::new_unchecked(&mut buf),
                &src,
                &dst,
                &ChecksumCapabilities::default(),
            );
            let pkt = TcpPacket::new_checked(&buf).unwrap();
            let parsed =
                TcpRepr::parse(&pkt, &src, &dst, &ChecksumCapabilities::default()).unwrap();
            assert_eq!(parsed, repr);
            // TSval == 0 must round-trip faithfully.
            assert_eq!(parsed.timestamp.unwrap().tsval, 0);

            let mut bad = buf.clone();
            bad[16] ^= 0xff;
            assert!(
                TcpRepr::parse(
                    &TcpPacket::new_checked(&bad).unwrap(),
                    &src,
                    &dst,
                    &ChecksumCapabilities::default()
                )
                .is_err()
            );
        }
    }

    assert!(TcpPacket::new_checked(&[0u8; 19]).is_err());
}

#[cfg(all(feature = "medium-ethernet", feature = "proto-dhcpv4"))]
#[test]
fn dhcpv4_roundtrip_and_malformed_rejection() {
    let dns = vec![Ipv4Address::new(8, 8, 8, 8), Ipv4Address::new(1, 1, 1, 1)];

    let t1 = 1800u32.to_be_bytes();
    let t2 = 3150u32.to_be_bytes();
    let extra = [
        DhcpOption {
            kind: 58,
            data: &t1,
        },
        DhcpOption {
            kind: 59,
            data: &t2,
        },
    ];
    let repr = DhcpRepr {
        message_type: DhcpMessageType::Ack,
        transaction_id: 0xdead_beef,
        secs: 3,
        client_hardware_address: EthernetAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
        client_ip: Ipv4Address::UNSPECIFIED,
        your_ip: Ipv4Address::new(192, 0, 2, 50),
        server_ip: Ipv4Address::new(192, 0, 2, 1),
        router: Some(Ipv4Address::new(192, 0, 2, 1)),
        subnet_mask: Some(Ipv4Address::new(255, 255, 255, 0)),
        relay_agent_ip: Ipv4Address::UNSPECIFIED,
        broadcast: true,
        requested_ip: Some(Ipv4Address::new(192, 0, 2, 50)),
        client_identifier: Some(EthernetAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x01])),
        server_identifier: Some(Ipv4Address::new(192, 0, 2, 1)),
        parameter_request_list: Some(&[1, 3, 6]),
        dns_servers: Some(dns),
        max_size: Some(1400),
        lease_duration: Some(3600),
        renew_duration: None,
        rebind_duration: None,
        additional_options: &extra,
    };

    let mut buf = vec![0u8; repr.buffer_len()];
    repr.emit(&mut DhcpPacket::new_unchecked(&mut buf)).unwrap();
    let pkt = DhcpPacket::new_checked(&buf).unwrap();
    let parsed = DhcpRepr::parse(&pkt).unwrap();
    assert_eq!(parsed.message_type, DhcpMessageType::Ack);
    assert_eq!(parsed.transaction_id, 0xdead_beef);
    assert_eq!(parsed.your_ip, repr.your_ip);
    assert_eq!(parsed.router, repr.router);
    assert_eq!(parsed.subnet_mask, repr.subnet_mask);
    assert_eq!(parsed.dns_servers, repr.dns_servers);
    assert_eq!(parsed.lease_duration, Some(3600));
    assert_eq!(parsed.renew_duration, Some(1800));
    assert_eq!(parsed.rebind_duration, Some(3150));

    // Oversized DNS server lists are bounded to DHCP_MAX_DNS_SERVER_COUNT on emit and parse.
    let over_dns = (1..=(DHCP_MAX_DNS_SERVER_COUNT as u8 + 2))
        .map(|i| Ipv4Address::new(192, 0, 2, i))
        .collect::<Vec<_>>();
    let over_repr = DhcpRepr {
        dns_servers: Some(over_dns.clone()),
        additional_options: &[],
        ..repr.clone()
    };
    let mut over_buf = vec![0u8; over_repr.buffer_len()];
    over_repr
        .emit(&mut DhcpPacket::new_unchecked(&mut over_buf))
        .unwrap();
    let over_pkt = DhcpPacket::new_checked(&over_buf).unwrap();
    let parsed_over = DhcpRepr::parse(&over_pkt).unwrap();
    assert_eq!(
        parsed_over.dns_servers.as_deref(),
        Some(&over_dns[..DHCP_MAX_DNS_SERVER_COUNT])
    );

    let wire_dns_bytes: Vec<u8> = over_dns.iter().flat_map(|ip| ip.octets()).collect();
    let wire_dns_opt = [DhcpOption {
        kind: 6,
        data: &wire_dns_bytes,
    }];
    let wire_over_repr = DhcpRepr {
        dns_servers: None,
        additional_options: &wire_dns_opt,
        ..repr
    };
    let mut wire_over_buf = vec![0u8; wire_over_repr.buffer_len()];
    wire_over_repr
        .emit(&mut DhcpPacket::new_unchecked(&mut wire_over_buf))
        .unwrap();
    let wire_over_pkt = DhcpPacket::new_checked(&wire_over_buf).unwrap();
    let parsed_wire_over = DhcpRepr::parse(&wire_over_pkt).unwrap();
    assert_eq!(
        parsed_wire_over.dns_servers.as_deref(),
        Some(&over_dns[..DHCP_MAX_DNS_SERVER_COUNT])
    );

    // Corrupt magic cookie must fail parse.
    let mut bad_cookie = buf.clone();
    bad_cookie[236] ^= 0xff;
    assert!(DhcpRepr::parse(&DhcpPacket::new_checked(&bad_cookie).unwrap()).is_err());
    assert!(DhcpPacket::new_checked(&buf[..100]).is_err());
}
