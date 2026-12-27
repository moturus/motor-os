#[cfg(feature = "proto-ipv4")]
use crate::wire::Ipv4Packet;
use crate::wire::{IpEndpoint, IpProtocol, TcpPacket, TcpSeqNumber, UdpPacket};
#[cfg(feature = "proto-ipv6")]
use crate::wire::{Ipv6ExtHeader, Ipv6FragmentHeader, Ipv6FragmentRepr, Ipv6Packet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Transport {
    Udp,
    Tcp { seq: TcpSeqNumber },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Quote {
    pub local: IpEndpoint,
    pub remote: IpEndpoint,
    pub packet_len: usize,
    pub transport: Transport,
}

fn parse_transport(
    protocol: IpProtocol,
    payload: &[u8],
    fragmented: bool,
) -> Option<(u16, u16, Transport)> {
    if payload.len() < 8 {
        return None;
    }

    match protocol {
        IpProtocol::Udp => {
            let packet = UdpPacket::new_unchecked(payload);
            (packet.len() as usize >= crate::wire::UDP_HEADER_LEN)
                .then(|| (packet.src_port(), packet.dst_port(), Transport::Udp))
        }
        IpProtocol::Tcp if !fragmented => {
            let packet = TcpPacket::new_unchecked(payload);
            Some((
                packet.src_port(),
                packet.dst_port(),
                Transport::Tcp {
                    seq: packet.seq_number(),
                },
            ))
        }
        _ => None,
    }
}

#[cfg(feature = "proto-ipv4")]
pub(super) fn parse_ipv4(data: &[u8]) -> Option<Quote> {
    let packet = Ipv4Packet::new_checked_header(data).ok()?;
    if packet.version() != 4 || !packet.verify_checksum() || packet.reserved() {
        return None;
    }

    let offset = packet.frag_offset();
    let more = packet.more_frags();
    let fragmented = offset != 0 || more;
    if offset != 0 || (more && packet.dont_frag()) {
        return None;
    }

    let header_len = packet.header_len() as usize;
    let packet_len = packet.total_len() as usize;
    let quoted_end = core::cmp::min(data.len(), packet_len);
    let (src_port, dst_port, transport) = parse_transport(
        packet.next_header(),
        &data[header_len..quoted_end],
        fragmented,
    )?;
    let local = IpEndpoint::new(packet.src_addr().into(), src_port);
    let remote = IpEndpoint::new(packet.dst_addr().into(), dst_port);
    if !remote.addr.is_unicast() {
        return None;
    }

    Some(Quote {
        local,
        remote,
        packet_len,
        transport,
    })
}

#[cfg(feature = "proto-ipv6")]
pub(super) fn parse_ipv6(data: &[u8]) -> Option<Quote> {
    let packet = Ipv6Packet::new_checked_header(data).ok()?;
    if packet.version() != 6 {
        return None;
    }

    let packet_len = packet.total_len();
    let quoted_end = core::cmp::min(data.len(), packet_len);
    let mut payload = &data[packet.header_len()..quoted_end];
    let mut protocol = packet.next_header();

    if protocol == IpProtocol::HopByHop {
        let header = Ipv6ExtHeader::new_checked(payload).ok()?;
        let header_len = 2 + header.payload().len();
        protocol = header.next_header();
        payload = &payload[header_len..];
    }

    let fragmented = protocol == IpProtocol::Ipv6Frag;
    if fragmented {
        let header = Ipv6FragmentHeader::new_checked(payload).ok()?;
        let repr = Ipv6FragmentRepr::parse(&header).ok()?;
        if repr.frag_offset != 0 || !repr.more_frags || repr.next_header != IpProtocol::Udp {
            return None;
        }
        protocol = repr.next_header;
        payload = &payload[repr.buffer_len()..];
    }

    let (src_port, dst_port, transport) = parse_transport(protocol, payload, fragmented)?;
    let local = IpEndpoint::new(packet.src_addr().into(), src_port);
    let remote = IpEndpoint::new(packet.dst_addr().into(), dst_port);
    if !remote.addr.is_unicast() {
        return None;
    }

    Some(Quote {
        local,
        remote,
        packet_len,
        transport,
    })
}

impl super::InterfaceInner {
    pub(super) fn update_pmtu_from_quote(
        &mut self,
        _sockets: &mut crate::iface::SocketSet,
        quote: Quote,
        advertised_mtu: usize,
    ) -> bool {
        if !self.has_ip_addr(quote.local.addr) {
            return false;
        }

        let interface_mtu = self.caps.ip_mtu();
        #[cfg(feature = "socket-tcp")]
        let mut tcp_loss = None;

        let associated = match quote.transport {
            Transport::Udp => {
                #[cfg(feature = "socket-udp")]
                {
                    let Some(handle) = _sockets.udp_socket(quote.local, false) else {
                        return false;
                    };
                    _sockets
                        .get_mut::<crate::socket::udp::Socket>(handle)
                        .has_recent_send(quote.local, quote.remote, self.now)
                }
                #[cfg(not(feature = "socket-udp"))]
                {
                    false
                }
            }
            Transport::Tcp { seq: _seq } => {
                #[cfg(feature = "socket-tcp")]
                {
                    let Some(handle) = _sockets.tcp_tuple(quote.local, quote.remote) else {
                        return false;
                    };
                    let socket = _sockets.get::<crate::socket::tcp::Socket>(handle);
                    if !socket.has_outstanding_unsacked(_seq) {
                        return false;
                    }
                    let old_path_mtu =
                        self.routes
                            .effective_pmtu(quote.remote.addr, interface_mtu, self.now);
                    tcp_loss = Some((handle, _seq, socket.effective_mss_for_pmtu(old_path_mtu)));
                    true
                }
                #[cfg(not(feature = "socket-tcp"))]
                {
                    false
                }
            }
        };
        if !associated {
            return false;
        }

        if !self.routes.update_pmtu(
            quote.remote.addr,
            advertised_mtu,
            quote.packet_len,
            interface_mtu,
            self.now,
        ) {
            return false;
        }

        #[cfg(feature = "socket-tcp")]
        if let Some((handle, seq, old_mss)) = tcp_loss {
            _sockets
                .get_mut::<crate::socket::tcp::Socket>(handle)
                .mark_pmtu_loss(seq, old_mss);
        }
        true
    }
}
