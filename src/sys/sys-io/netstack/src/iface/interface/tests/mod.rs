#[cfg(feature = "proto-ipv4")]
mod ipv4;
#[cfg(feature = "proto-ipv6")]
mod ipv6;
#[cfg(feature = "proto-sixlowpan")]
mod sixlowpan;

#[allow(unused)]
use std::vec::Vec;

use crate::tests::setup;

use rstest::*;

use super::*;

#[cfg(all(feature = "medium-ethernet", feature = "medium-ip"))]
use crate::iface::Interface;
use crate::phy::ChecksumCapabilities;
#[cfg(all(feature = "medium-ethernet", feature = "medium-ip"))]
use crate::phy::Loopback;
use crate::time::Instant;

#[allow(unused)]
fn fill_slice(s: &mut [u8], val: u8) {
    for x in s.iter_mut() {
        *x = val
    }
}

#[test]
#[cfg(all(
    feature = "medium-ip",
    feature = "socket-udp",
    feature = "proto-ipv4-fragmentation",
    feature = "proto-ipv6-fragmentation"
))]
fn address_withdrawal_discards_pending_fragments() {
    use crate::socket::udp;
    for (local, remote, other) in [
        (
            IpAddress::v4(192, 0, 2, 1),
            IpAddress::v4(192, 0, 2, 2),
            IpAddress::v4(192, 0, 2, 3),
        ),
        (
            IpAddress::v6(0xfd80, 0, 0, 0, 0, 0, 0, 1),
            IpAddress::v6(0xfd80, 0, 0, 0, 0, 0, 0, 2),
            IpAddress::v6(0xfd80, 0, 0, 0, 0, 0, 0, 3),
        ),
    ] {
        let prefix = if matches!(local, IpAddress::Ipv4(_)) {
            24
        } else {
            64
        };
        let (mut iface, mut sockets, mut device) = setup(Medium::Ip);
        iface.update_ip_addrs(|addresses| *addresses = vec![IpCidr::new(local, prefix)]);
        device.tx_capacity = Some(1);
        let buffer = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 2], vec![0; 4096]);
        let handle = sockets.add(1, udp::Socket::new(buffer(), buffer()));
        sockets.udp_bind(handle, (local, 1234)).unwrap();
        sockets
            .get_mut::<udp::Socket>(handle)
            .send_slice(&[7; 3000], (remote, 1234))
            .unwrap();
        iface.poll(Instant::ZERO, &mut device, &mut sockets);
        assert_eq!(device.tx_queue.len(), 1);
        assert!(!iface.fragmenter.is_empty());
        iface.update_ip_addrs(|addresses| addresses.push(IpCidr::new(other, prefix)));
        assert!(
            !iface.fragmenter.is_empty(),
            "adding an address must preserve staged output"
        );
        iface.update_ip_addrs(|addresses| addresses.retain(|address| address.address() != local));
        assert!(iface.fragmenter.is_empty());
        device.tx_queue.clear();
        iface.poll(Instant::from_millis(1), &mut device, &mut sockets);
        assert!(
            device.tx_queue.is_empty(),
            "remaining fragments retained a withdrawn source"
        );
    }
}

#[allow(unused)]
fn recv_all(device: &mut crate::tests::TestingDevice, timestamp: Instant) -> Vec<Vec<u8>> {
    let mut pkts = Vec::new();
    while let Some(pkt) = device.tx_queue.pop_front() {
        pkts.push(pkt)
    }
    pkts
}

#[derive(Debug, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
struct MockTxToken;

impl TxToken for MockTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut junk = [0; 1536];
        f(&mut junk[..len])
    }
}

#[test]
#[should_panic(expected = "The hardware address does not match the medium of the interface.")]
#[cfg(all(feature = "medium-ip", feature = "medium-ethernet"))]
fn test_new_panic() {
    let mut device = Loopback::new(Medium::Ethernet);
    let config = Config::new(HardwareAddress::Ip);
    Interface::new(config, &mut device, Instant::ZERO);
}

#[test]
#[cfg(all(feature = "medium-ip", feature = "proto-ipv6"))]
fn sub_minimum_mtu_rejects_ipv6_configuration_and_selection() {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    let mut device = crate::tests::TestingDevice::new(Medium::Ip);
    device.set_mtu(IPV6_MIN_MTU - 1);
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut device, Instant::ZERO);
    let address = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let destination = IpAddress::Ipv6(Ipv6Address::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1));

    #[cfg(feature = "proto-ipv4")]
    iface.update_ip_addrs(|addrs| {
        addrs.push(IpCidr::new(Ipv4Address::new(192, 0, 2, 1).into(), 24));
    });

    assert!(
        catch_unwind(AssertUnwindSafe(|| {
            iface.update_ip_addrs(|addrs| addrs.push(IpCidr::new(address.into(), 64)));
        }))
        .is_err()
    );
    assert!(!iface.has_ip_addr(address));

    assert!(
        catch_unwind(AssertUnwindSafe(|| {
            iface.routes_mut().add_default_ipv6_route(address);
        }))
        .is_err()
    );
    assert_eq!(iface.inner.get_source_address(&destination), None);
    assert_eq!(iface.inner.route(&destination, Instant::ZERO), None);
}

#[test]
#[cfg(feature = "medium-ip")]
fn ip_interface_route_reaches_outside_the_local_cidr() {
    let cases = [
        #[cfg(feature = "proto-ipv4")]
        (
            IpCidr::new(IpAddress::v4(10, 20, 0, 1), 32),
            IpAddress::v4(10, 20, 0, 7),
            24,
        ),
        #[cfg(feature = "proto-ipv6")]
        (
            IpCidr::new(IpAddress::v6(0x2001, 0xdb8, 20, 0, 0, 0, 0, 1), 128),
            IpAddress::v6(0x2001, 0xdb8, 20, 0, 0, 0, 0, 7),
            64,
        ),
    ];
    for (local, destination, prefix) in cases {
        let mut device = crate::tests::TestingDevice::new(Medium::Ip);
        let mut iface =
            Interface::new(Config::new(HardwareAddress::Ip), &mut device, Instant::ZERO);
        iface.update_ip_addrs(|addrs| addrs.push(local));
        assert_eq!(iface.inner.route(&destination, Instant::ZERO), None);
        assert!(!iface.inner.has_neighbor(&destination));

        iface.routes_mut().update(|routes| {
            routes.push(crate::iface::Route::new_interface(IpCidr::new(
                destination,
                prefix,
            )));
        });
        assert_eq!(
            iface.inner.route(&destination, Instant::ZERO),
            Some(destination)
        );
        assert!(iface.inner.has_neighbor(&destination));
    }
}

#[cfg(feature = "socket-udp")]
#[rstest]
#[cfg_attr(feature = "medium-ip", case::ip(Medium::Ip))]
#[cfg_attr(feature = "medium-ethernet", case::ethernet(Medium::Ethernet))]
#[cfg_attr(feature = "medium-ieee802154", case::ieee802154(Medium::Ieee802154))]
fn test_handle_udp_broadcast(#[case] medium: Medium) {
    use crate::socket::udp;
    use crate::wire::IpEndpoint;

    static UDP_PAYLOAD: [u8; 5] = [0x48, 0x65, 0x6c, 0x6c, 0x6f];

    let (mut iface, mut sockets, _device) = setup(medium);

    let rx_buffer = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY], vec![0; 15]);
    let tx_buffer = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY], vec![0; 15]);

    let udp_socket = udp::Socket::new(rx_buffer, tx_buffer);

    let mut udp_bytes = vec![0u8; 13];
    let mut packet = UdpPacket::new_unchecked(&mut udp_bytes);

    let socket_handle = sockets.add(0, udp_socket);

    #[cfg(feature = "proto-ipv6")]
    let src_ip = Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    #[cfg(all(not(feature = "proto-ipv6"), feature = "proto-ipv4"))]
    let src_ip = Ipv4Address::new(0x7f, 0x00, 0x00, 0x02);

    let udp_repr = UdpRepr {
        src_port: 67,
        dst_port: 68,
    };

    #[cfg(feature = "proto-ipv6")]
    let ip_repr = IpRepr::Ipv6(Ipv6Repr {
        src_addr: src_ip,
        dst_addr: IPV6_LINK_LOCAL_ALL_NODES,
        next_header: IpProtocol::Udp,
        payload_len: udp_repr.header_len() + UDP_PAYLOAD.len(),
        hop_limit: 0x40,
    });
    #[cfg(all(not(feature = "proto-ipv6"), feature = "proto-ipv4"))]
    let ip_repr = IpRepr::Ipv4(Ipv4Repr {
        src_addr: src_ip,
        dst_addr: Ipv4Address::BROADCAST,
        next_header: IpProtocol::Udp,
        payload_len: udp_repr.header_len() + UDP_PAYLOAD.len(),
        hop_limit: 0x40,
    });
    let dst_addr = ip_repr.dst_addr();

    udp_repr.emit(
        &mut packet,
        &ip_repr.src_addr(),
        &ip_repr.dst_addr(),
        UDP_PAYLOAD.len(),
        |buf| buf.copy_from_slice(&UDP_PAYLOAD),
        &ChecksumCapabilities::default(),
    );
    drop(packet);

    // An unclaimed multicast/broadcast datagram is silently discarded.
    assert_eq!(
        iface.inner.process_udp(
            &mut sockets,
            PacketMeta::default(),
            false,
            ip_repr.clone(),
            &udp_bytes,
        ),
        None
    );

    // Bind the socket to port 68.
    assert_eq!(sockets.udp_bind(socket_handle, 68), Ok(()));
    let socket = sockets.get_mut::<udp::Socket>(socket_handle);
    assert!(!socket.can_recv());
    assert!(socket.can_send());

    // Packet should be handled by bound UDP socket
    assert_eq!(
        iface.inner.process_udp(
            &mut sockets,
            PacketMeta::default(),
            false,
            ip_repr,
            &udp_bytes,
        ),
        None
    );

    // Make sure the payload to the UDP packet processed by process_udp is
    // appended to the bound sockets rx_buffer
    let socket = sockets.get_mut::<udp::Socket>(socket_handle);
    assert!(socket.can_recv());
    assert_eq!(
        socket.recv(),
        Ok((
            &UDP_PAYLOAD[..],
            udp::UdpMetadata {
                local_address: Some(dst_addr),
                ..IpEndpoint::new(src_ip.into(), 67).into()
            }
        ))
    );
}

#[test]
#[cfg(all(feature = "medium-ip", feature = "socket-tcp", feature = "proto-ipv6"))]
pub fn tcp_not_accepted() {
    let (mut iface, mut sockets, _) = setup(Medium::Ip);
    let tcp = TcpRepr {
        src_port: 4242,
        dst_port: 4243,
        control: TcpControl::Syn,
        seq_number: TcpSeqNumber(-10001),
        ack_number: None,
        window_len: 256,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
    };

    let mut tcp_bytes = vec![0u8; tcp.buffer_len()];

    tcp.emit(
        &mut TcpPacket::new_unchecked(&mut tcp_bytes),
        &Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2).into(),
        &Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).into(),
        &ChecksumCapabilities::default(),
    );

    assert_eq!(
        iface.inner.process_tcp(
            &mut sockets,
            PacketMeta::default(),
            false,
            IpRepr::Ipv6(Ipv6Repr {
                src_addr: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
                dst_addr: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
                next_header: IpProtocol::Tcp,
                payload_len: tcp.buffer_len(),
                hop_limit: 64,
            }),
            &tcp_bytes,
        ),
        Some(Packet::new_ipv6(
            Ipv6Repr {
                src_addr: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
                dst_addr: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
                next_header: IpProtocol::Tcp,
                payload_len: tcp.buffer_len(),
                hop_limit: 64,
            },
            IpPayload::Tcp(TcpRepr {
                src_port: 4243,
                dst_port: 4242,
                control: TcpControl::Rst,
                seq_number: TcpSeqNumber(0),
                ack_number: Some(TcpSeqNumber(-10000)),
                window_len: 0,
                window_scale: None,
                max_seg_size: None,
                sack_permitted: false,
                sack_ranges: [None, None, None],
                timestamp: None,
                payload: &[],
            })
        ))
    );
    // Unspecified destination address.
    tcp.emit(
        &mut TcpPacket::new_unchecked(&mut tcp_bytes),
        &Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2).into(),
        &Ipv6Address::UNSPECIFIED.into(),
        &ChecksumCapabilities::default(),
    );

    assert_eq!(
        iface.inner.process_tcp(
            &mut sockets,
            PacketMeta::default(),
            false,
            IpRepr::Ipv6(Ipv6Repr {
                src_addr: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
                dst_addr: Ipv6Address::UNSPECIFIED,
                next_header: IpProtocol::Tcp,
                payload_len: tcp.buffer_len(),
                hop_limit: 64,
            }),
            &tcp_bytes,
        ),
        None,
    );

    // TCP never answers a multicast destination with a socketless reset.
    tcp.emit(
        &mut TcpPacket::new_unchecked(&mut tcp_bytes),
        &Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2).into(),
        &IPV6_LINK_LOCAL_ALL_NODES.into(),
        &ChecksumCapabilities::default(),
    );
    assert_eq!(
        iface.inner.process_tcp(
            &mut sockets,
            PacketMeta::default(),
            false,
            IpRepr::Ipv6(Ipv6Repr {
                src_addr: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
                dst_addr: IPV6_LINK_LOCAL_ALL_NODES,
                next_header: IpProtocol::Tcp,
                payload_len: tcp.buffer_len(),
                hop_limit: 64,
            }),
            &tcp_bytes,
        ),
        None,
    );
}

#[test]
#[cfg(all(feature = "medium-ip", feature = "socket-tcp", feature = "proto-ipv4"))]
fn tcp_broadcast_not_accepted() {
    let (mut iface, mut sockets, _) = setup(Medium::Ip);
    let src_addr = Ipv4Address::new(192, 168, 1, 2);
    let dst_addr = Ipv4Address::new(192, 168, 1, 255);
    let tcp = TcpRepr {
        src_port: 4242,
        dst_port: 4243,
        control: TcpControl::Syn,
        seq_number: TcpSeqNumber(-10001),
        ack_number: None,
        window_len: 256,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
    };
    let mut tcp_bytes = vec![0; tcp.buffer_len()];
    tcp.emit(
        &mut TcpPacket::new_unchecked(&mut tcp_bytes),
        &src_addr.into(),
        &dst_addr.into(),
        &ChecksumCapabilities::default(),
    );

    assert_eq!(
        iface.inner.process_tcp(
            &mut sockets,
            PacketMeta::default(),
            false,
            Ipv4Repr {
                src_addr,
                dst_addr,
                next_header: IpProtocol::Tcp,
                payload_len: tcp.buffer_len(),
                hop_limit: 64,
            }
            .into(),
            &tcp_bytes,
        ),
        None
    );
}

#[cfg(all(feature = "medium-ip", feature = "socket-tcp", feature = "proto-ipv4"))]
mod tx_backpressure {
    use super::*;
    use crate::iface::SocketHandle;
    use crate::socket::tcp;
    use crate::tests::TestingDevice;

    const LOCAL: Ipv4Address = Ipv4Address::new(192, 168, 1, 1);
    const PEER: Ipv4Address = Ipv4Address::new(192, 168, 1, 2);
    const SND: TcpSeqNumber = TcpSeqNumber(10_000);
    const RCV: TcpSeqNumber = TcpSeqNumber(20_000);
    const DATA: TcpRepr<'static> = TcpRepr {
        src_port: 49500,
        dst_port: 80,
        seq_number: RCV,
        ack_number: Some(SND),
        control: TcpControl::None,
        window_len: 4096,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: Some(TcpTimestampRepr {
            tsval: 5679,
            tsecr: 1234,
        }),
        payload: &[],
    };
    const SYN: TcpRepr<'static> = TcpRepr {
        control: TcpControl::Syn,
        ack_number: None,
        sack_permitted: true,
        timestamp: None,
        ..DATA
    };

    fn socket() -> tcp::Socket<'static> {
        let buffer = || tcp::SocketBuffer::new(vec![0; 4096]);
        let mut socket = tcp::Socket::new(buffer(), buffer());
        socket.set_ack_delay(Some(Duration::from_millis(10)));
        socket.set_tsval_generator(Some(|| 1234));
        socket
    }

    fn established(medium: Medium) -> (Interface, SocketSet<'static>, TestingDevice, SocketHandle) {
        let (mut iface, mut sockets, device) = setup(medium);
        let handle = add_connection(&mut iface, &mut sockets, 1, DATA.src_port);
        (iface, sockets, device, handle)
    }

    fn add_connection(
        iface: &mut Interface,
        sockets: &mut SocketSet<'static>,
        id: u64,
        port: u16,
    ) -> SocketHandle {
        let handle = sockets.add(id, socket());
        sockets
            .tcp_restore_from_cookie(
                handle,
                iface.context(),
                &tcp::TcpCookieRestore {
                    local: IpEndpoint::new(LOCAL.into(), DATA.dst_port),
                    remote: IpEndpoint::new(PEER.into(), port),
                    rcv_nxt: RCV,
                    snd_nxt: SND,
                    remote_mss: 1460,
                    remote_window: DATA.window_len,
                    peer_wscale: None,
                    peer_sack: true,
                    peer_tsval: Some(5678),
                },
            )
            .unwrap();
        handle
    }

    fn inbound(proto: IpProtocol, len: usize, payload: IpPayload<'_>) -> Vec<u8> {
        let ip = Ipv4Repr {
            src_addr: PEER,
            dst_addr: LOCAL,
            next_header: proto,
            payload_len: len,
            hop_limit: 64,
        };
        let mut bytes = vec![0; ip.buffer_len() + len];
        ip.emit(
            &mut Ipv4Packet::new_unchecked(&mut bytes),
            &ChecksumCapabilities::default(),
        );
        Packet::new_ipv4(ip, payload).emit_payload(
            &ip.into(),
            &mut bytes[ip.buffer_len()..],
            &DeviceCapabilities::default(),
        );
        bytes
    }

    fn segment(tcp: TcpRepr<'_>) -> Vec<u8> {
        inbound(IpProtocol::Tcp, tcp.buffer_len(), IpPayload::Tcp(tcp))
    }

    #[cfg(feature = "socket-udp")]
    fn probe() -> Vec<u8> {
        let udp = UdpRepr {
            src_port: 55555,
            dst_port: 9999,
        };
        inbound(
            IpProtocol::Udp,
            udp.header_len() + 5,
            IpPayload::Udp(udp, b"probe"),
        )
    }

    fn outbound(bytes: &[u8]) -> TcpRepr<'_> {
        let ip = Ipv4Packet::new_checked(bytes).unwrap();
        assert_eq!(ip.next_header(), IpProtocol::Tcp);
        TcpRepr::parse(
            &TcpPacket::new_checked(ip.payload()).unwrap(),
            &LOCAL.into(),
            &PEER.into(),
            &ChecksumCapabilities::default(),
        )
        .unwrap()
    }

    #[test]
    fn rx_progresses_when_tx_exhausted() {
        let (mut iface, mut sockets, mut dev, handle) = established(Medium::Ip);
        let t = Instant::ZERO;
        sockets
            .get_mut::<tcp::Socket>(handle)
            .send_slice(b"in-flight")
            .unwrap();
        iface.poll(t, &mut dev, &mut sockets);
        assert_eq!(
            outbound(&dev.tx_queue.pop_front().unwrap()).payload,
            b"in-flight"
        );
        assert_eq!(sockets.get::<tcp::Socket>(handle).send_queue(), 9);

        // An incoming ACK must drain the send queue even when its accompanying
        // bytes need an immediate reply. Then fill the gap and repeat old bytes.
        for (offset, bytes, ack, sack) in [
            (5, b"world", RCV, Some((20005, 20010))),
            (0, b"hello", RCV + 10, None),
            (0, b"hello", RCV + 10, Some((20000, 20005))),
        ] {
            dev.tx_capacity = Some(0);
            dev.push_rx(segment(TcpRepr {
                seq_number: RCV + offset,
                ack_number: Some(SND + 9),
                payload: bytes,
                ..DATA
            }));
            iface.poll(t, &mut dev, &mut sockets);
            assert!(dev.rx_queue.is_empty() && dev.tx_queue.is_empty());
            assert_eq!(sockets.get::<tcp::Socket>(handle).send_queue(), 0);
            assert_eq!(iface.poll_delay(t, &sockets), Some(Duration::ZERO));
            dev.tx_capacity = None;
            iface.poll(t, &mut dev, &mut sockets);
            assert_eq!(dev.tx_queue.len(), 1);
            let bytes = dev.tx_queue.pop_front().unwrap();
            let reply = outbound(&bytes);
            assert_eq!(reply.ack_number, Some(ack));
            assert_eq!(reply.sack_ranges, [sack, None, None]);
        }
        let mut received = [0; 10];
        assert_eq!(
            sockets
                .get_mut::<tcp::Socket>(handle)
                .recv_slice(&mut received),
            Ok(10)
        );
        assert_eq!(&received, b"helloworld");
        iface.poll(Instant::from_millis(20), &mut dev, &mut sockets);
        assert!(dev.tx_queue.is_empty());
        assert_eq!(iface.poll_delay(Instant::from_millis(20), &sockets), None);
    }

    #[test]
    fn deferred_dsack_precedes_its_containing_range() {
        let (mut iface, mut sockets, mut dev, _) = established(Medium::Ip);
        dev.tx_capacity = Some(0);
        for offset in [4, 4, 6, 20] {
            dev.push_rx(segment(TcpRepr {
                seq_number: RCV + offset,
                payload: b"ab",
                ..DATA
            }));
        }
        iface.poll(Instant::ZERO, &mut dev, &mut sockets);
        assert!(dev.tx_queue.is_empty());
        dev.tx_capacity = None;
        iface.poll(Instant::ZERO, &mut dev, &mut sockets);
        assert_eq!(
            outbound(&dev.tx_queue.pop_front().unwrap()).sack_ranges,
            [
                Some((20004, 20006)),
                Some((20004, 20008)),
                Some((20020, 20022))
            ]
        );
        dev.push_rx(segment(TcpRepr {
            seq_number: RCV + 12,
            payload: b"ab",
            ..DATA
        }));
        iface.poll(Instant::ZERO, &mut dev, &mut sockets);
        assert_eq!(
            outbound(&dev.tx_queue.pop_front().unwrap()).sack_ranges,
            [
                Some((20012, 20014)),
                Some((20004, 20008)),
                Some((20020, 20022))
            ]
        );
        assert!(dev.tx_queue.is_empty());
    }

    #[test]
    #[cfg(feature = "socket-udp")]
    fn refused_ack_gets_the_next_slot_before_fresh_replies() {
        let (mut iface, mut sockets, mut dev, _) = established(Medium::Ip);
        dev.tx_capacity = Some(0);
        dev.push_rx(segment(TcpRepr {
            seq_number: RCV + 5,
            payload: b"world",
            ..DATA
        }));
        iface.poll(Instant::ZERO, &mut dev, &mut sockets);
        dev.tx_capacity = Some(1);
        dev.push_rx(probe());
        iface.poll(Instant::from_secs(1), &mut dev, &mut sockets);
        assert!(dev.rx_queue.is_empty());
        assert_eq!(
            outbound(&dev.tx_queue.pop_front().unwrap()).ack_number,
            Some(RCV)
        );
        assert_eq!(iface.poll_delay(Instant::from_secs(1), &sockets), None);
    }

    #[test]
    #[cfg(feature = "medium-ethernet")]
    fn arp_consuming_the_reply_token_does_not_consume_the_dsack() {
        let (mut iface, mut sockets, mut dev, _) = established(Medium::Ethernet);
        // Keep the IPv4 exchange isolated from IPv6 multicast join reports.
        iface.update_ip_addrs(|addrs| *addrs = vec![IpCidr::new(LOCAL.into(), 24)]);
        let peer = EthernetAddress([0x02, 3, 4, 5, 6, 7]);
        let duplicate = segment(TcpRepr {
            seq_number: RCV - 3,
            payload: b"old",
            ..DATA
        });
        let mut frame =
            EthernetFrame::new_unchecked(vec![0; ETHERNET_HEADER_LEN + duplicate.len()]);
        frame.set_src_addr(peer);
        frame.set_dst_addr(iface.hardware_addr().ethernet_or_panic());
        frame.set_ethertype(EthernetProtocol::Ipv4);
        frame.payload_mut().copy_from_slice(&duplicate);
        dev.push_rx(frame.into_inner());
        iface.poll(Instant::ZERO, &mut dev, &mut sockets);
        assert_eq!(dev.tx_queue.len(), 1);
        let mut arp = EthernetFrame::new_checked(dev.tx_queue.pop_front().unwrap()).unwrap();
        assert_eq!(arp.ethertype(), EthernetProtocol::Arp);

        let local = arp.src_addr();
        arp.set_src_addr(peer);
        arp.set_dst_addr(local);
        ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Reply,
            source_hardware_addr: peer,
            source_protocol_addr: PEER,
            target_hardware_addr: local,
            target_protocol_addr: LOCAL,
        }
        .emit(&mut ArpPacket::new_unchecked(arp.payload_mut()));
        dev.push_rx(arp.into_inner());
        iface.poll(Instant::ZERO, &mut dev, &mut sockets);
        assert_eq!(dev.tx_queue.len(), 1);
        let bytes = dev.tx_queue.pop_front().unwrap();
        let ack = EthernetFrame::new_checked(&bytes).unwrap();
        assert_eq!(
            outbound(ack.payload()).sack_ranges,
            [Some((19997, 20000)), None, None]
        );
        assert_eq!(iface.poll_delay(Instant::ZERO, &sockets), None);
    }

    #[test]
    #[cfg(all(feature = "socket-udp", feature = "proto-ipv4-fragmentation"))]
    fn fragment_in_flight_preserves_ack_and_reset() {
        use crate::socket::udp;
        for reset in [false, true] {
            let (mut iface, mut sockets, mut dev, handle) = established(Medium::Ip);
            let t = Instant::ZERO;
            if reset {
                sockets.get_mut::<tcp::Socket>(handle).set_rx_shutdown();
                sockets.tcp_close(handle);
                iface.poll(t, &mut dev, &mut sockets);
                assert_eq!(
                    outbound(&dev.tx_queue.pop_front().unwrap()).control,
                    TcpControl::Fin
                );
            }
            let buffer = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY], vec![0; 4096]);
            let udp = sockets.add(2, udp::Socket::new(buffer(), buffer()));
            sockets.udp_bind(udp, (LOCAL, 1234)).unwrap();
            sockets
                .get_mut::<udp::Socket>(udp)
                .send_slice(&[7; 3000], (PEER, 1234))
                .unwrap();
            dev.tx_capacity = Some(1);
            iface.poll(t, &mut dev, &mut sockets);
            assert!(!iface.fragmenter.is_empty());
            if !reset {
                dev.push_rx(segment(TcpRepr {
                    seq_number: RCV + 5,
                    payload: b"world",
                    ..DATA
                }));
                iface.poll(t, &mut dev, &mut sockets);
                assert!(dev.rx_queue.is_empty());
            }
            // A token is now available but the fragmenter still owns dispatch.
            dev.tx_queue.pop_front().unwrap();
            dev.tx_capacity = None;
            dev.push_rx(segment(TcpRepr {
                ack_number: Some(SND + usize::from(reset)),
                payload: b"hello",
                ..DATA
            }));
            iface.poll(t, &mut dev, &mut sockets);
            let bytes = dev.tx_queue.pop_back().unwrap();
            let reply = outbound(&bytes);
            assert_eq!(dev.tx_queue.len(), 2);
            assert_eq!(
                iface
                    .take_ip_packet_stats()
                    .egress_fragment_stage_busy_drops,
                0
            );
            if reset {
                assert_eq!(reply.control, TcpControl::Rst);
                assert_eq!(reply.seq_number, SND + 1);
                assert!(
                    sockets
                        .get::<tcp::Socket>(handle)
                        .remote_endpoint()
                        .is_none()
                );
            } else {
                assert_eq!(sockets.get::<tcp::Socket>(handle).recv_queue(), 10);
                assert_eq!(reply.ack_number, Some(RCV + 10));
            }
            assert_eq!(iface.poll_delay(t, &sockets), None);
        }
    }

    #[test]
    fn sack_ack_respects_pmtu_without_changing_data_segments() {
        for (mtu, payload) in [(68, 32), (1200, 3000)] {
            let (mut iface, mut sockets, mut dev, handle) = established(Medium::Ip);
            dev.tx_capacity = Some(0);
            for offset in [4, 12, 20] {
                dev.push_rx(segment(TcpRepr {
                    seq_number: RCV + offset,
                    payload: b"ab",
                    ..DATA
                }));
            }
            iface.poll(Instant::ZERO, &mut dev, &mut sockets);
            assert!(dev.tx_queue.is_empty());
            let socket = sockets.get_mut::<tcp::Socket>(handle);
            socket.set_nagle_enabled(false);
            assert_eq!(socket.send_slice(&vec![0; payload]), Ok(payload));
            dev.tx_capacity = None;
            iface.poll(Instant::ZERO, &mut dev, &mut sockets);
            let ack = dev.tx_queue.pop_front().unwrap();
            let reply = outbound(&ack);
            assert!(reply.payload.is_empty());
            assert_eq!(reply.sack_ranges[0], Some((20020, 20022)));
            assert!(reply.sack_ranges.contains(&Some((20004, 20006))));
            assert!(reply.sack_ranges.contains(&Some((20012, 20014))));

            let first = dev.tx_queue.pop_front().unwrap();
            let sent = outbound(&first);
            assert_eq!(sent.sack_ranges, [None; 3]);
            assert_eq!(sent.payload.len(), payload.min(1448));
            dev.tx_queue.clear();
            assert!(iface.inner.update_pmtu_from_quote(
                &mut sockets,
                pmtu::Quote {
                    local: IpEndpoint::new(LOCAL.into(), DATA.dst_port),
                    remote: IpEndpoint::new(PEER.into(), DATA.src_port),
                    packet_len: first.len(),
                    transport: pmtu::Transport::Tcp { seq: SND },
                },
                mtu
            ));
            dev.push_rx(segment(TcpRepr {
                seq_number: RCV + 28,
                payload: b"ab",
                ..DATA
            }));
            iface.poll(Instant::from_millis(1), &mut dev, &mut sockets);
            let ack = dev.tx_queue.pop_front().unwrap();
            let ip = Ipv4Packet::new_checked(&ack).unwrap();
            assert!(!ip.more_frags(), "SACK options forced ACK fragmentation");
            let reply = outbound(&ack);
            assert!(reply.payload.is_empty() && ack.len() <= mtu);
            assert_eq!(reply.sack_ranges[0], Some((20028, 20030)));
            assert_eq!(
                reply.sack_ranges.iter().flatten().count(),
                if mtu == 68 { 2 } else { 3 }
            );

            // Repair exactly one original segment, even when a second follows it.
            let mut repaired = 0;
            for bytes in dev.tx_queue.drain(..) {
                let tcp = outbound(&bytes);
                assert_eq!(tcp.seq_number, SND + repaired);
                assert_eq!(tcp.sack_ranges, [None; 3]);
                assert!(!tcp.payload.is_empty() && bytes.len() <= mtu);
                repaired += tcp.payload.len();
            }
            assert_eq!(repaired, sent.payload.len());

            // Fresh data still fits 16 bytes with timestamps at the IPv4 floor.
            let fresh = b"0123456789abcdef";
            let socket = sockets.get_mut::<tcp::Socket>(handle);
            assert_eq!(socket.send_slice(fresh), Ok(fresh.len()));
            iface.poll(Instant::from_millis(2), &mut dev, &mut sockets);
            assert_eq!(dev.tx_queue.len(), 1);
            let bytes = dev.tx_queue.pop_front().unwrap();
            assert!(bytes.len() <= mtu);
            let tcp = outbound(&bytes);
            assert_eq!(tcp.seq_number, SND + payload);
            assert_eq!(tcp.payload, fresh);
            assert_eq!(tcp.sack_ranges, [None; 3]);
        }
    }

    #[test]
    #[cfg(feature = "socket-udp")]
    fn unavailable_replies_preserve_rate_limits() {
        let mut dev = TestingDevice::new(Medium::Ip);
        let mut config = Config::new(HardwareAddress::Ip);
        config.icmp_error_rate_limit = 1;
        config.tcp_rst_rate_limit = 1;
        config.tcp_cookie_rate_limit = 1;
        let mut iface = Interface::new(config, &mut dev, Instant::ZERO);
        iface.update_ip_addrs(|addrs| addrs.push(IpCidr::new(LOCAL.into(), 24)));
        let mut sockets = SocketSet::new();
        assert!(iface.engage_tcp_syn_cookies(
            IpEndpoint::new(LOCAL.into(), 8080),
            TcpSynCookieConfig {
                window_len: 4096,
                wscale: 0
            },
        ));
        for capacity in [Some(0), None] {
            dev.tx_capacity = capacity;
            for dst_port in [8080, 9999] {
                dev.push_rx(segment(TcpRepr { dst_port, ..SYN }));
            }
            dev.push_rx(probe());
            iface.poll(Instant::ZERO, &mut dev, &mut sockets);
            let sent = u64::from(capacity.is_none());
            assert!(dev.rx_queue.is_empty());
            assert_eq!(dev.tx_queue.len(), 3 * sent as usize);
            assert_eq!(iface.take_tcp_syn_cookies_sent(), sent);
            assert_eq!(iface.take_tcp_syn_cookies_suppressed(), 0);
            assert_eq!(iface.take_tcp_syn_rst_unmatched(), sent);
            assert_eq!(iface.take_tcp_rst_suppressed(), 0);
            assert_eq!(iface.take_icmp_error_suppressed(), 0);
        }
    }

    #[test]
    fn deferred_reset_retains_peer_and_sequence_past_fin_timeout() {
        let (mut iface, mut sockets, mut dev, handle) = established(Medium::Ip);
        sockets.get_mut::<tcp::Socket>(handle).set_rx_shutdown();
        sockets.tcp_close(handle);
        iface.poll(Instant::ZERO, &mut dev, &mut sockets);
        assert_eq!(
            outbound(&dev.tx_queue.pop_front().unwrap()).control,
            TcpControl::Fin
        );
        dev.tx_capacity = Some(0);
        dev.push_rx(segment(TcpRepr {
            ack_number: Some(SND + 1),
            payload: b"late",
            ..DATA
        }));
        iface.poll(Instant::ZERO, &mut dev, &mut sockets);
        assert!(dev.rx_queue.is_empty() && dev.tx_queue.is_empty());
        let socket = sockets.get::<tcp::Socket>(handle);
        assert_eq!(socket.state(), tcp::State::Closed);
        assert!(socket.remote_endpoint().is_some());

        dev.tx_capacity = None;
        iface.poll(Instant::from_secs(10), &mut dev, &mut sockets);
        assert_eq!(dev.tx_queue.len(), 1);
        let bytes = dev.tx_queue.pop_front().unwrap();
        let rst = outbound(&bytes);
        assert_eq!(rst.control, TcpControl::Rst);
        assert_eq!(rst.seq_number, SND + 1);
        assert!(
            sockets
                .get::<tcp::Socket>(handle)
                .remote_endpoint()
                .is_none()
        );
    }

    #[test]
    fn blocked_half_open_duplicate_does_not_retransmit_or_leak_dsack() {
        let (mut iface, mut sockets, mut dev) = setup(Medium::Ip);
        let handle = sockets.add(1, socket());
        sockets.tcp_listen(handle, (LOCAL, DATA.dst_port)).unwrap();
        dev.push_rx(segment(SYN));
        iface.poll(Instant::ZERO, &mut dev, &mut sockets);
        let ack = outbound(&dev.tx_queue.pop_front().unwrap()).seq_number + 1;
        let peer = TcpRepr {
            ack_number: Some(ack),
            timestamp: None,
            ..DATA
        };
        dev.tx_capacity = Some(0);
        dev.push_rx(segment(TcpRepr {
            seq_number: RCV - 2,
            payload: b"xy",
            ..peer
        }));
        iface.poll(Instant::ZERO, &mut dev, &mut sockets);
        assert_eq!(
            sockets.get::<tcp::Socket>(handle).state(),
            tcp::State::SynReceived
        );
        dev.tx_capacity = None;
        iface.poll(Instant::ZERO, &mut dev, &mut sockets);
        assert!(dev.tx_queue.is_empty());
        dev.push_rx(segment(TcpRepr {
            seq_number: RCV + 1,
            payload: b"ok",
            ..peer
        }));
        iface.poll(Instant::from_millis(20), &mut dev, &mut sockets);
        assert_eq!(
            sockets.get::<tcp::Socket>(handle).state(),
            tcp::State::Established
        );
        assert!(dev.tx_queue.is_empty());
        iface.poll(Instant::from_millis(30), &mut dev, &mut sockets);
        assert_eq!(
            outbound(&dev.tx_queue.pop_front().unwrap()).sack_ranges,
            [None; 3]
        );
    }

    #[test]
    fn duplicate_flood_under_tx_backpressure_does_not_starve_outbound_data() {
        let (mut iface, mut sockets, mut dev, handle) = established(Medium::Ip);
        let socket = sockets.get_mut::<tcp::Socket>(handle);
        socket.set_nagle_enabled(false);
        assert_eq!(socket.send_slice(&[b'd'; 3000]), Ok(3000));

        // Drain at most 1 TX packet per poll while the peer injects a 1-byte
        // below-window duplicate before every poll: data and DSACK must alternate.
        let mut data_bytes = 0;
        let mut dsacks = 0;
        for step in 0..4i64 {
            dev.tx_capacity = Some(0);
            dev.push_rx(segment(TcpRepr {
                seq_number: RCV - 1,
                payload: b"x",
                ..DATA
            }));
            iface.poll(Instant::from_millis(step), &mut dev, &mut sockets);
            assert!(dev.tx_queue.is_empty());

            dev.tx_capacity = Some(1);
            iface.poll(Instant::from_millis(step), &mut dev, &mut sockets);
            assert_eq!(dev.tx_queue.len(), 1);
            let pkt = dev.tx_queue.pop_front().unwrap();
            let tcp = outbound(&pkt);
            if tcp.payload.is_empty() {
                assert_eq!(tcp.sack_ranges[0], Some((19999, 20000)));
                dsacks += 1;
            } else {
                assert_eq!(tcp.sack_ranges, [None; 3]);
                data_bytes += tcp.payload.len();
            }
        }
        assert_eq!(dsacks, 2);
        assert_eq!(data_bytes, 2 * 1448);
    }

    fn echo_request(id: u16) -> Vec<u8> {
        let icmp = Icmpv4Repr::EchoRequest {
            ident: id,
            seq_no: 1,
            data: b"test",
        };
        inbound(IpProtocol::Icmp, icmp.buffer_len(), IpPayload::Icmpv4(icmp))
    }

    #[test]
    fn deferred_sack_ack_does_not_consume_due_tlp_probe() {
        for ack_before_probe in [false, true] {
            let (mut iface, mut sockets, mut dev, handle) = established(Medium::Ip);
            let s = sockets.get_mut::<tcp::Socket>(handle);
            s.set_nagle_enabled(false);
            // Prime SRTT so subsequent flights arm a tail-loss probe (`tlp_pto`).
            s.send_slice(b"prime").unwrap();
            iface.poll(Instant::ZERO, &mut dev, &mut sockets);
            let _ = dev.tx_queue.pop_front().unwrap();
            dev.push_rx(segment(TcpRepr {
                ack_number: Some(SND + 5),
                ..DATA
            }));
            iface.poll(Instant::from_millis(10), &mut dev, &mut sockets);

            // Put a tail segment in flight (arms `tlp_pto`), then queue a deferred DSACK while TX is full.
            sockets
                .get_mut::<tcp::Socket>(handle)
                .send_slice(b"tail-probe")
                .unwrap();
            iface.poll(Instant::from_millis(10), &mut dev, &mut sockets);
            assert_eq!(
                outbound(&dev.tx_queue.pop_front().unwrap()).payload,
                b"tail-probe"
            );
            dev.tx_capacity = Some(0);
            dev.push_rx(segment(TcpRepr {
                seq_number: RCV - 1,
                ack_number: Some(SND + 5),
                payload: b"x",
                ..DATA
            }));
            iface.poll(Instant::from_millis(11), &mut dev, &mut sockets);
            assert!(dev.tx_queue.is_empty());

            // Advance past `tlp_pto` (2 * SRTT = 20 ms) but before RTO with 1 TX slot:
            // poll 1 emits only the deferred DSACK without arming `tlp_high_seq` early.
            let t_pto = Instant::from_millis(40);
            dev.tx_capacity = Some(1);
            iface.poll(t_pto, &mut dev, &mut sockets);
            let ack_pkt = dev.tx_queue.pop_front().unwrap();
            let ack = outbound(&ack_pkt);
            assert!(ack.payload.is_empty());
            assert_eq!(ack.sack_ranges[0], Some((19999, 20000)));

            if ack_before_probe {
                // If the peer's cumulative ACK for the original flight arrives before
                // the TLP probe ever transmitted, `cwnd` must not be slashed for tail loss.
                dev.tx_capacity = None;
                dev.push_rx(segment(TcpRepr {
                    ack_number: Some(SND + 15),
                    window_len: 16384,
                    ..DATA
                }));
                sockets
                    .get_mut::<tcp::Socket>(handle)
                    .grow_tx_capacity(16384);
                iface.poll(t_pto, &mut dev, &mut sockets);
                sockets
                    .get_mut::<tcp::Socket>(handle)
                    .send_slice(&[b'z'; 10 * 1448])
                    .unwrap();
                iface.poll(t_pto, &mut dev, &mut sockets);
                let burst: usize = dev
                    .tx_queue
                    .drain(..)
                    .map(|p| outbound(&p).payload.len())
                    .sum();
                assert_eq!(burst, 10 * 1448, "premature TLP staging slashed cwnd");
            } else {
                dev.tx_capacity = Some(1);
                iface.poll(t_pto, &mut dev, &mut sockets);
                let probe_pkt = dev.tx_queue.pop_front().unwrap();
                let probe = outbound(&probe_pkt);
                assert_eq!(probe.seq_number, SND + 5);
                assert_eq!(probe.payload, b"tail-probe");
            }
        }

        // A shrunken non-zero window (`0 < remote_win_len <= probe_start - SND.UNA`)
        // must not stage an unsendable TLP rewind that strands `retransmit_resume`.
        let (mut iface, mut sockets, mut dev, handle) = established(Medium::Ip);
        let s = sockets.get_mut::<tcp::Socket>(handle);
        s.set_nagle_enabled(false);
        s.send_slice(b"prime").unwrap();
        iface.poll(Instant::ZERO, &mut dev, &mut sockets);
        let _ = dev.tx_queue.pop_front().unwrap();
        dev.push_rx(segment(TcpRepr {
            ack_number: Some(SND + 5),
            ..DATA
        }));
        iface.poll(Instant::from_millis(10), &mut dev, &mut sockets);

        let s = sockets.get_mut::<tcp::Socket>(handle);
        s.send_slice(&[b'a'; 1448]).unwrap();
        s.send_slice(&[b'b'; 500]).unwrap();
        iface.poll(Instant::from_millis(10), &mut dev, &mut sockets);
        assert_eq!(dev.tx_queue.drain(..).count(), 2);
        // Peer shrinks window to 488 (`1948 - remote_mss(1460)`), excluding the TLP tail.
        dev.push_rx(segment(TcpRepr {
            ack_number: Some(SND + 5),
            window_len: 488,
            ..DATA
        }));
        iface.poll(Instant::from_millis(11), &mut dev, &mut sockets);
        // At TLP deadline (40 ms), nothing fits in the shrunken window; once the
        // peer reopens and ACKs all 1948 bytes, fresh data continues at SND + 1953.
        iface.poll(Instant::from_millis(40), &mut dev, &mut sockets);
        assert!(dev.tx_queue.is_empty());
        dev.push_rx(segment(TcpRepr {
            ack_number: Some(SND + 5 + 1948),
            window_len: 4096,
            ..DATA
        }));
        sockets
            .get_mut::<tcp::Socket>(handle)
            .send_slice(b"next")
            .unwrap();
        iface.poll(Instant::from_millis(41), &mut dev, &mut sockets);
        let next = dev.tx_queue.pop_front().unwrap();
        assert_eq!(outbound(&next).seq_number, SND + 5 + 1948);
        assert_eq!(outbound(&next).payload, b"next");
    }

    #[test]
    #[cfg(feature = "socket-udp")]
    fn queued_rx_is_processed_before_reopened_egress_slot_transmits() {
        let (mut iface, mut sockets, mut dev, handle) = established(Medium::Ip);
        // Prime an RTT estimate and put 10 bytes in flight, then arm RTO while TX is full.
        sockets
            .get_mut::<tcp::Socket>(handle)
            .send_slice(b"0123456789")
            .unwrap();
        iface.poll(Instant::ZERO, &mut dev, &mut sockets);
        assert_eq!(
            outbound(&dev.tx_queue.pop_front().unwrap()).payload,
            b"0123456789"
        );

        dev.tx_capacity = Some(0);
        let t_rto = Instant::from_secs(5);
        iface.poll(t_rto, &mut dev, &mut sockets);
        sockets
            .get_mut::<tcp::Socket>(handle)
            .send_slice(b"fresh")
            .unwrap();

        // Reopen 1 TX slot while an ACK for the 10 in-flight bytes AND a closed-port
        // UDP probe sit in rx_queue: RX must update SND.UNA first without spending
        // the reopened slot on the probe's ICMP reply, so egress sends b"fresh".
        dev.tx_capacity = Some(1);
        dev.push_rx(segment(TcpRepr {
            ack_number: Some(SND + 10),
            ..DATA
        }));
        dev.push_rx(probe());
        iface.poll(t_rto + Duration::from_millis(1), &mut dev, &mut sockets);
        assert!(dev.rx_queue.is_empty());
        assert_eq!(dev.tx_queue.len(), 1);
        let pkt = dev.tx_queue.pop_front().unwrap();
        let tcp = outbound(&pkt);
        assert_eq!(tcp.seq_number, SND + 10);
        assert_eq!(tcp.payload, b"fresh");
    }

    #[test]
    fn unrelated_timer_cannot_claim_a_cancelled_senders_slot() {
        // Cover the early timer left after the FIN is acknowledged and
        // the actual TIME-WAIT expiry. Neither transmits a packet.
        for advance in [1, 100] {
            let (mut iface, mut sockets, mut dev, tw) = established(Medium::Ip);
            sockets.tcp_close(tw);
            iface.poll(Instant::ZERO, &mut dev, &mut sockets);
            dev.push_rx(segment(TcpRepr {
                control: TcpControl::Fin,
                ack_number: Some(SND + 1),
                ..DATA
            }));
            iface.poll(Instant::from_millis(1), &mut dev, &mut sockets);
            assert_eq!(sockets.get::<tcp::Socket>(tw).state(), tcp::State::TimeWait);
            dev.tx_queue.clear();
            let now = Instant::from_millis(advance);
            iface.poll(now, &mut dev, &mut sockets);
            let expires = iface.poll_at(now, &sockets).unwrap();
            let h = add_connection(&mut iface, &mut sockets, 2, 49501);
            dev.tx_capacity = Some(0);
            sockets.get_mut::<tcp::Socket>(h).send_slice(b"x").unwrap();
            iface.poll(expires - Duration::from_millis(1), &mut dev, &mut sockets);

            assert!(iface.engage_tcp_syn_cookies(
                IpEndpoint::new(LOCAL.into(), 8080),
                TcpSynCookieConfig {
                    window_len: 4096,
                    wscale: 0
                },
            ));
            dev.tx_capacity = Some(1);
            dev.push_rx(segment(TcpRepr {
                src_port: 49501,
                control: TcpControl::Rst,
                ..DATA
            }));
            dev.push_rx(segment(TcpRepr {
                dst_port: 8080,
                ..SYN
            }));
            iface.poll(expires, &mut dev, &mut sockets);
            assert_eq!(sockets.get::<tcp::Socket>(h).state(), tcp::State::Closed);
            assert_eq!(iface.take_tcp_syn_cookies_sent(), 1);
            assert_eq!(dev.tx_queue.len(), 1);
        }
    }

    #[test]
    #[cfg(feature = "medium-ethernet")]
    fn reservation_checks_leave_neighbor_refresh_batched() {
        let (mut iface, mut sockets, mut dev, h) = established(Medium::Ethernet);
        iface.update_ip_addrs(|addrs| *addrs = vec![IpCidr::new(LOCAL.into(), 24)]);
        dev.tx_capacity = Some(0);
        sockets.get_mut::<tcp::Socket>(h).send_slice(b"x").unwrap();
        iface.poll(Instant::ZERO, &mut dev, &mut sockets);

        // Simulate neighbor learning between two ingress calls. Refreshing
        // every socket belongs at the batch boundary, even with one slot free.
        dev.tx_capacity = Some(1);
        iface.inner.fill_neighbor_unsolicited(
            PEER.into(),
            EthernetAddress([2, 3, 4, 5, 6, 7]).into(),
            Instant::ZERO,
        );
        dev.push_rx(Vec::new());
        iface.poll_ingress_single(Instant::ZERO, &mut dev, &mut sockets);
        assert!(iface.inner.take_neighbor_learned());
    }

    #[test]
    fn spare_reopened_slots_serve_replies_and_cancelled_egress_releases_holdback() {
        // Two reopened slots serve both an incoming echo request and the deferred TCP ACK.
        let (mut iface, mut sockets, mut dev, _) = established(Medium::Ip);
        dev.tx_capacity = Some(0);
        dev.push_rx(segment(TcpRepr {
            seq_number: RCV + 5,
            payload: b"world",
            ..DATA
        }));
        iface.poll(Instant::ZERO, &mut dev, &mut sockets);
        assert!(dev.rx_queue.is_empty() && dev.tx_queue.is_empty());

        dev.tx_capacity = Some(2);
        dev.push_rx(echo_request(10));
        iface.poll(Instant::from_millis(1), &mut dev, &mut sockets);
        assert!(dev.rx_queue.is_empty());
        assert_eq!(dev.tx_queue.len(), 2);
        assert!(
            dev.tx_queue
                .iter()
                .any(|b| Ipv4Packet::new_checked(b).unwrap().next_header() == IpProtocol::Icmp)
        );
        assert!(
            dev.tx_queue
                .iter()
                .any(|b| Ipv4Packet::new_checked(b).unwrap().next_header() == IpProtocol::Tcp)
        );

        // When an incoming RST cancels the only blocked send, even 1 (or 64) reopened
        // slots immediately become available to a subsequent SYN cookie in the same batch.
        for reopened in [1, 64] {
            let (mut iface, mut sockets, mut dev, h) = established(Medium::Ip);
            assert!(iface.engage_tcp_syn_cookies(
                IpEndpoint::new(LOCAL.into(), 8080),
                TcpSynCookieConfig {
                    window_len: 4096,
                    wscale: 0,
                },
            ));
            dev.tx_capacity = Some(0);
            sockets.get_mut::<tcp::Socket>(h).send_slice(b"x").unwrap();
            iface.poll(Instant::ZERO, &mut dev, &mut sockets);
            assert!(dev.tx_queue.is_empty());

            dev.tx_capacity = Some(reopened);
            dev.push_rx(segment(TcpRepr {
                control: TcpControl::Rst,
                ..DATA
            }));
            dev.push_rx(segment(TcpRepr {
                dst_port: 8080,
                ..SYN
            }));
            iface.poll(Instant::from_millis(1), &mut dev, &mut sockets);
            assert!(dev.rx_queue.is_empty());
            assert_eq!(sockets.get::<tcp::Socket>(h).state(), tcp::State::Closed);
            assert_eq!(iface.take_tcp_syn_cookies_sent(), 1);
        }

        // Repeated partial drains with both traffic classes continuously ready
        // make steady progress for both replies and queued socket egress.
        let (mut iface, mut sockets, mut dev, h) = established(Medium::Ip);
        let s = sockets.get_mut::<tcp::Socket>(h);
        s.set_nagle_enabled(false);
        s.send_slice(&[b'p'; 4000]).unwrap();
        dev.tx_capacity = Some(1);
        iface.poll(Instant::ZERO, &mut dev, &mut sockets);
        assert_eq!(dev.tx_queue.drain(..).count(), 1);

        let mut icmp_replies = 0;
        let mut tcp_segments = 0;
        for step in 1..=3i64 {
            dev.tx_capacity = Some(2);
            dev.push_rx(echo_request(step as u16));
            dev.push_rx(echo_request(100 + step as u16));
            iface.poll(Instant::from_millis(step), &mut dev, &mut sockets);
            for pkt in dev.tx_queue.drain(..) {
                match Ipv4Packet::new_checked(&pkt).unwrap().next_header() {
                    IpProtocol::Icmp => icmp_replies += 1,
                    IpProtocol::Tcp => tcp_segments += 1,
                    other => panic!("unexpected protocol {other:?}"),
                }
            }
        }
        // Steps 1-2 each split the 2 slots (1 echo reply + 1 TCP segment);
        // once TCP finishes on step 2, step 3 releases holdback and serves both echoes.
        assert_eq!(icmp_replies, 4);
        assert_eq!(tcp_segments, 2);

        // Multi-socket rotated pass: Pass 1 drains 3 slots across 3 sockets (leaving
        // sockets 1 and 3 with `PollAt::Now` bulk shortcuts and rotating cursor to 2);
        // Pass 2 hits Exhausted at pos 0 on socket 2's 2nd segment. Resetting socket 2
        // must still release the single reopened slot for a SYN cookie.
        let (mut iface, mut sockets, mut dev) = setup(Medium::Ip);
        assert!(iface.engage_tcp_syn_cookies(
            IpEndpoint::new(LOCAL.into(), 8080),
            TcpSynCookieConfig {
                window_len: 4096,
                wscale: 0,
            },
        ));
        let mut handles = Vec::new();
        for (idx, port) in [(1u64, 49501u16), (2, 49502), (3, 49503)] {
            let h = add_connection(&mut iface, &mut sockets, idx, port);
            let s = sockets.get_mut::<tcp::Socket>(h);
            s.set_nagle_enabled(false);
            let len = if idx == 2 { 2000 } else { 100 };
            s.send_slice(&vec![b'm'; len]).unwrap();
            handles.push((h, port));
        }
        dev.tx_capacity = Some(3);
        iface.poll(Instant::ZERO, &mut dev, &mut sockets);
        assert_eq!(dev.tx_queue.drain(..).count(), 3);

        dev.tx_capacity = Some(1);
        dev.push_rx(segment(TcpRepr {
            src_port: handles[1].1,
            control: TcpControl::Rst,
            ..DATA
        }));
        dev.push_rx(segment(TcpRepr {
            dst_port: 8080,
            ..SYN
        }));
        iface.poll(Instant::from_millis(1), &mut dev, &mut sockets);
        assert_eq!(
            sockets.get::<tcp::Socket>(handles[1].0).state(),
            tcp::State::Closed
        );
        assert_eq!(iface.take_tcp_syn_cookies_sent(), 1);
    }

    #[test]
    #[cfg(all(feature = "proto-ipv6-slaac", feature = "medium-ethernet"))]
    fn exhausted_slaac_discovery_does_not_latch_egress_holdback() {
        let mut dev = TestingDevice::new(Medium::Ethernet);
        let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress([
            0x02, 0, 0, 0, 0, 1,
        ])));
        config.slaac = true;
        config.auto_icmp_echo_reply = true;
        let mut iface = Interface::new(config, &mut dev, Instant::ZERO);
        iface.update_ip_addrs(|addrs| {
            addrs.push(IpCidr::new(LOCAL.into(), 24));
            addrs.push(IpCidr::new(IpAddress::v6(0xfe80, 0, 0, 0, 0, 0, 0, 1), 64));
        });
        let mut sockets = SocketSet::new();
        assert!(iface.engage_tcp_syn_cookies(
            IpEndpoint::new(LOCAL.into(), 8080),
            TcpSynCookieConfig {
                window_len: 4096,
                wscale: 0,
            },
        ));
        // Exhaust all 3 SLAAC router solicitations with no router on link.
        for sec in [0, 4, 8, 12] {
            iface.poll(Instant::from_secs(sec), &mut dev, &mut sockets);
            dev.tx_queue.clear();
        }
        let h = add_connection(&mut iface, &mut sockets, 1, DATA.src_port);
        let peer_mac = EthernetAddress([0x02, 0, 0, 0, 0, 2]);
        let eth_wrap = |ip_pkt: Vec<u8>| -> Vec<u8> {
            let repr = EthernetRepr {
                src_addr: peer_mac,
                dst_addr: EthernetAddress([0x02, 0, 0, 0, 0, 1]),
                ethertype: EthernetProtocol::Ipv4,
            };
            let mut frame = vec![0; repr.buffer_len() + ip_pkt.len()];
            repr.emit(&mut EthernetFrame::new_unchecked(&mut frame));
            frame[repr.buffer_len()..].copy_from_slice(&ip_pkt);
            frame
        };
        // Teach peer neighbor, then stall TCP egress and cancel it with RST.
        dev.push_rx(eth_wrap(echo_request(1)));
        iface.poll(Instant::from_secs(13), &mut dev, &mut sockets);
        dev.tx_queue.clear();

        dev.tx_capacity = Some(0);
        sockets.get_mut::<tcp::Socket>(h).send_slice(b"x").unwrap();
        iface.poll(Instant::from_secs(13), &mut dev, &mut sockets);
        assert!(dev.tx_queue.is_empty());

        dev.tx_capacity = Some(1);
        dev.push_rx(eth_wrap(segment(TcpRepr {
            control: TcpControl::Rst,
            ..DATA
        })));
        dev.push_rx(eth_wrap(segment(TcpRepr {
            dst_port: 8080,
            ..SYN
        })));
        iface.poll(Instant::from_secs(14), &mut dev, &mut sockets);
        assert_eq!(iface.take_tcp_syn_cookies_sent(), 1);
    }

    fn established_peer() -> (Interface, SocketSet<'static>, TestingDevice, SocketHandle) {
        let (mut peer, mut ps, pd) = setup(Medium::Ip);
        peer.update_ip_addrs(|ips| *ips = vec![IpCidr::new(PEER.into(), 24)]);
        let mut peer_socket = socket();
        peer_socket.set_tsval_generator(Some(|| 5679));
        let ph = ps.add(1, peer_socket);
        ps.tcp_restore_from_cookie(
            ph,
            peer.context(),
            &tcp::TcpCookieRestore {
                local: IpEndpoint::new(PEER.into(), DATA.src_port),
                remote: IpEndpoint::new(LOCAL.into(), DATA.dst_port),
                rcv_nxt: SND,
                snd_nxt: RCV,
                remote_mss: 1460,
                remote_window: DATA.window_len,
                peer_wscale: None,
                peer_sack: true,
                peer_tsval: Some(1234),
            },
        )
        .unwrap();
        (peer, ps, pd, ph)
    }

    #[test]
    fn crossed_fins_acknowledge_each_other_across_a_blocked_retransmission() {
        let (mut iface, mut sockets, mut dev, h) = established(Medium::Ip);
        let (mut peer, mut ps, mut pd, ph) = established_peer();
        sockets.tcp_close(h);
        ps.tcp_close(ph);
        // Stagger the two FINs by 1 ms, cross them, and lose both ACKs.
        let t = Instant::from_millis(1);
        peer.poll(Instant::ZERO, &mut pd, &mut ps);
        iface.poll(t, &mut dev, &mut sockets);
        dev.push_rx(pd.tx_queue.pop_front().unwrap());
        pd.push_rx(dev.tx_queue.pop_front().unwrap());
        iface.poll(t, &mut dev, &mut sockets);
        peer.poll(t, &mut pd, &mut ps);
        assert_eq!(sockets.get::<tcp::Socket>(h).state(), tcp::State::Closing);
        assert_eq!(ps.get::<tcp::Socket>(ph).state(), tcp::State::Closing);
        assert!(outbound(&dev.tx_queue.pop_front().unwrap()).is_empty());
        assert!(outbound(&pd.tx_queue.pop_front().unwrap()).is_empty());

        // The peer retries first. Reopen TX at our own RTO. An ACK on
        // the old FIN alone is outside the peer's receive window.
        let retry = Instant::from_secs(1);
        peer.poll(retry, &mut pd, &mut ps);
        dev.tx_capacity = Some(0);
        dev.push_rx(pd.tx_queue.pop_front().unwrap());
        iface.poll(retry, &mut dev, &mut sockets);
        assert!(dev.rx_queue.is_empty() && dev.tx_queue.is_empty());
        let reopen = retry + Duration::from_millis(1);
        dev.tx_capacity = Some(1);
        for _ in 0..2 {
            iface.poll(reopen, &mut dev, &mut sockets);
            pd.push_rx(dev.tx_queue.pop_front().unwrap());
        }
        peer.poll(reopen, &mut pd, &mut ps);
        assert_eq!(ps.get::<tcp::Socket>(ph).state(), tcp::State::TimeWait);
        for frame in pd.tx_queue.drain(..) {
            dev.push_rx(frame);
        }
        iface.poll(reopen, &mut dev, &mut sockets);
        assert_eq!(sockets.get::<tcp::Socket>(h).state(), tcp::State::TimeWait);
    }

    #[test]
    fn continuous_plain_acks_share_one_slot_with_a_due_zero_window_probe() {
        let (mut iface, mut sockets, mut dev, h) = established(Medium::Ip);
        let data = TcpRepr {
            window_len: 0,
            ..DATA
        };
        dev.push_rx(segment(data));
        iface.poll(Instant::ZERO, &mut dev, &mut sockets);
        sockets.get_mut::<tcp::Socket>(h).send_slice(b"x").unwrap();

        // Two segments force a new ACK on every pass. The overdue probe
        // gets the second slot and leaves the cumulative ACK pending.
        // The third burst crosses the old receive window's right edge.
        dev.tx_capacity = Some(1);
        let mut next = RCV;
        for expected in [b"".as_slice(), b"x", b""] {
            for _ in 0..2 {
                dev.push_rx(segment(TcpRepr {
                    seq_number: next,
                    payload: &[0; 900],
                    ..data
                }));
                next += 900;
            }
            iface.poll(Instant::from_secs(5), &mut dev, &mut sockets);
            let bytes = dev.tx_queue.pop_front().unwrap();
            let sent = outbound(&bytes);
            assert_eq!(sent.payload, expected);
            assert_eq!(sent.ack_number, Some(next));
            if !sent.payload.is_empty() {
                assert_eq!(
                    iface.poll_at(Instant::from_secs(5), &sockets),
                    Some(Instant::ZERO)
                );
            }
            assert_eq!(
                sockets.get_mut::<tcp::Socket>(h).recv_slice(&mut [0; 1800]),
                Ok(1800)
            );
        }
    }

    #[test]
    fn deferred_ack_precedes_due_keepalive_and_zero_window_probe() {
        // Two-endpoint duplicate-FIN recovery on both sides of the keepalive deadline.
        for (block_ms, reopen_ms) in [(19_997, 19_999), (19_999, 20_001)] {
            let (mut iface, mut sockets, mut dev, h) = established(Medium::Ip);
            sockets
                .get_mut::<tcp::Socket>(h)
                .set_keep_alive(Some(Duration::from_secs(20)));
            let (mut peer, mut ps, mut pd, ph) = established_peer();
            ps.tcp_close(ph);
            peer.poll(Instant::ZERO, &mut pd, &mut ps);
            let fin = pd.tx_queue.pop_front().unwrap();
            dev.push_rx(fin.clone());
            iface.poll(Instant::ZERO, &mut dev, &mut sockets);
            assert_eq!(sockets.get::<tcp::Socket>(h).state(), tcp::State::CloseWait);
            assert_eq!(
                outbound(&dev.tx_queue.pop_front().unwrap()).ack_number,
                Some(RCV + 1)
            );

            // Drop the first ACK and deliver the retransmitted FIN while TX is full.
            let block = Instant::from_millis(block_ms);
            let reopen = Instant::from_millis(reopen_ms);
            peer.poll(block, &mut pd, &mut ps);
            let retransmitted_fin = pd.tx_queue.pop_front().unwrap();
            assert_eq!(retransmitted_fin, fin);
            dev.tx_capacity = Some(0);
            dev.push_rx(retransmitted_fin);
            iface.poll(block, &mut dev, &mut sockets);
            assert!(dev.tx_queue.is_empty());

            // With 1 reopened slot, the acceptable plain ACK goes first; when
            // past the keepalive deadline, the due keepalive probe follows next.
            dev.tx_capacity = Some(1);
            iface.poll(reopen, &mut dev, &mut sockets);
            let first = dev.tx_queue.pop_front().unwrap();
            let ack = outbound(&first);
            assert_eq!(ack.seq_number, SND);
            assert_eq!(ack.ack_number, Some(RCV + 1));
            assert!(ack.payload.is_empty());
            pd.push_rx(first);

            dev.tx_capacity = None;
            iface.poll(reopen, &mut dev, &mut sockets);
            if reopen_ms > 20_000 {
                let ka = dev.tx_queue.pop_front().unwrap();
                let ka_tcp = outbound(&ka);
                assert_eq!(ka_tcp.seq_number, SND - 1);
                assert_eq!(ka_tcp.payload, b"\x00");
                pd.push_rx(ka);
            }
            assert!(dev.tx_queue.is_empty());
            peer.poll(reopen, &mut pd, &mut ps);
            assert_eq!(ps.get::<tcp::Socket>(ph).state(), tcp::State::FinWait2);
        }

        // Zero-window probe must likewise follow an acceptable plain FIN ACK
        // without canceling its own probe obligation.
        let (mut iface, mut sockets, mut dev, h) = established(Medium::Ip);
        let fin = TcpRepr {
            control: TcpControl::Fin,
            window_len: 0,
            ..DATA
        };
        dev.push_rx(segment(fin));
        iface.poll(Instant::ZERO, &mut dev, &mut sockets);
        assert_eq!(
            outbound(&dev.tx_queue.pop_front().unwrap()).ack_number,
            Some(RCV + 1)
        );
        sockets.get_mut::<tcp::Socket>(h).send_slice(b"x").unwrap();
        dev.tx_capacity = Some(0);
        dev.push_rx(segment(fin));
        iface.poll(Instant::from_millis(1), &mut dev, &mut sockets);
        assert!(dev.tx_queue.is_empty());

        dev.tx_capacity = None;
        iface.poll(Instant::from_secs(5), &mut dev, &mut sockets);
        assert_eq!(dev.tx_queue.len(), 2);
        let ack_pkt = dev.tx_queue.pop_front().unwrap();
        let ack = outbound(&ack_pkt);
        assert_eq!(ack.seq_number, SND);
        assert_eq!(ack.ack_number, Some(RCV + 1));
        assert!(ack.is_empty());
        let zwp_pkt = dev.tx_queue.pop_front().unwrap();
        let zwp = outbound(&zwp_pkt);
        assert_eq!(zwp.seq_number, SND);
        assert_eq!(zwp.payload, b"x");
    }

    #[test]
    fn deferred_ack_only_send_respects_nagle() {
        for stall in [false, true] {
            let (mut iface, mut sockets, mut dev, h) = established(Medium::Ip);
            let s = sockets.get_mut::<tcp::Socket>(h);
            s.set_nagle_enabled(true);
            s.send_slice(b"1").unwrap();
            iface.poll(Instant::ZERO, &mut dev, &mut sockets);
            assert_eq!(outbound(&dev.tx_queue.pop_front().unwrap()).payload, b"1");
            sockets.get_mut::<tcp::Socket>(h).send_slice(b"2").unwrap();
            iface.poll(Instant::from_millis(1), &mut dev, &mut sockets);
            assert!(dev.tx_queue.is_empty());

            dev.tx_capacity = stall.then_some(0);
            dev.push_rx(segment(TcpRepr {
                seq_number: RCV + 1,
                payload: b"b",
                ..DATA
            }));
            dev.push_rx(segment(TcpRepr {
                seq_number: RCV,
                payload: b"a",
                ..DATA
            }));
            iface.poll(Instant::from_millis(2), &mut dev, &mut sockets);
            dev.tx_capacity = None;
            iface.poll(Instant::from_millis(3), &mut dev, &mut sockets);
            assert!(
                dev.tx_queue
                    .iter()
                    .all(|pkt| outbound(pkt).payload.is_empty())
            );
            let last = dev.tx_queue.pop_back().unwrap();
            assert_eq!(outbound(&last).ack_number, Some(RCV + 2));
            dev.tx_queue.clear();

            // Once the first write is acknowledged, the withheld byte goes out.
            dev.push_rx(segment(TcpRepr {
                seq_number: RCV + 2,
                ack_number: Some(SND + 1),
                ..DATA
            }));
            iface.poll(Instant::from_millis(4), &mut dev, &mut sockets);
            let sent = dev.tx_queue.pop_front().unwrap();
            assert_eq!(outbound(&sent).seq_number, SND + 1);
            assert_eq!(outbound(&sent).payload, b"2");
        }
    }
}
