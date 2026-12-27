use super::*;

#[cfg(feature = "proto-ipv6-slaac")]
use crate::iface::Route;

#[cfg(feature = "proto-ipv6-fragmentation")]
fn validate_ipv6_fragment(
    repr: Ipv6FragmentRepr,
    payload: &[u8],
    unfragmentable_len: usize,
) -> Result<(), AssemblerError> {
    if repr.next_header == IpProtocol::Ipv6Frag {
        return Err(AssemblerError::Invalid);
    }
    if repr.more_frags && (payload.is_empty() || !payload.len().is_multiple_of(8)) {
        return Err(AssemblerError::Invalid);
    }

    let end = (repr.frag_offset as usize)
        .checked_add(payload.len())
        .ok_or(AssemblerError::SizeLimit)?;
    if end > u16::MAX as usize - unfragmentable_len {
        return Err(AssemblerError::SizeLimit);
    }

    if repr.frag_offset == 0 && repr.more_frags {
        let header_complete = match repr.next_header {
            IpProtocol::Tcp => TcpPacket::new_checked(payload).is_ok(),
            IpProtocol::Udp | IpProtocol::Icmpv6 => payload.len() >= UDP_HEADER_LEN,
            _ => true,
        };
        if !header_complete {
            return Err(AssemblerError::Invalid);
        }
    }

    Ok(())
}

#[cfg(feature = "proto-ipv6-fragmentation")]
impl Interface {
    pub(super) fn ipv6_egress(&mut self, device: &mut (impl Device + ?Sized)) -> bool {
        if self.fragmenter.finished() {
            self.fragmenter.reset();
        }
        if self.fragmenter.is_empty() {
            return false;
        }

        let path_mtu = self
            .inner
            .ip_mtu_for(self.fragmenter.ipv6.repr.dst_addr.into());
        if path_mtu < self.fragmenter.ipv6.path_mtu {
            self.fragmenter.sent_bytes = 0;
            self.fragmenter.ipv6.path_mtu = path_mtu;
            let ident = self.inner.rand.rand_u32();
            self.fragmenter.ipv6.ident = if ident == 0 { 1 } else { ident };
        }

        if let Some(tx_token) = device.transmit(self.inner.now) {
            self.inner
                .dispatch_ipv6_frag(tx_token, &mut self.fragmenter);
            if self.fragmenter.finished() {
                self.fragmenter.reset();
            }
            return true;
        }
        false
    }
}

#[cfg(feature = "proto-ipv6-fragmentation")]
impl InterfaceInner {
    pub(super) fn dispatch_ipv6_frag<Tx: TxToken>(&mut self, tx_token: Tx, frag: &mut Fragmenter) {
        const ALIGNMENT: usize = 8;

        let caps = self.caps.clone();
        let ip_header_len = frag.ipv6.repr.buffer_len();
        let mut fragment_repr = Ipv6FragmentRepr {
            next_header: frag.ipv6.repr.next_header,
            frag_offset: frag.sent_bytes as u16,
            more_frags: false,
            ident: frag.ipv6.ident,
        };
        let fragment_header_len = fragment_repr.buffer_len();
        let payload_mtu = frag
            .ipv6
            .path_mtu
            .checked_sub(ip_header_len + fragment_header_len)
            .expect("IPv6 fragmentation requires an eligible interface");
        let max_fragment_size = payload_mtu - payload_mtu % ALIGNMENT;
        assert_ne!(max_fragment_size, 0, "IPv6 fragment payload is empty");
        let payload_len = (frag.packet_len - frag.sent_bytes).min(max_fragment_size);
        fragment_repr.more_frags = frag.packet_len - frag.sent_bytes != payload_len;

        let mut ip_repr = frag.ipv6.repr;
        ip_repr.next_header = IpProtocol::Ipv6Frag;
        ip_repr.payload_len = fragment_header_len + payload_len;
        let mut tx_len = ip_header_len + ip_repr.payload_len;
        #[cfg(feature = "medium-ethernet")]
        if matches!(caps.medium, Medium::Ethernet) {
            tx_len += EthernetFrame::<&[u8]>::header_len();
        }

        tx_token.consume(tx_len, |mut tx_buffer| {
            #[cfg(feature = "medium-ethernet")]
            if matches!(caps.medium, Medium::Ethernet) {
                let mut frame = EthernetFrame::new_unchecked(&mut *tx_buffer);
                frame.set_src_addr(self.hardware_addr.ethernet_or_panic());
                frame.set_dst_addr(frag.ipv6.dst_hardware_addr);
                frame.set_ethertype(EthernetProtocol::Ipv6);
                tx_buffer = &mut tx_buffer[EthernetFrame::<&[u8]>::header_len()..];
            }

            ip_repr.emit(&mut Ipv6Packet::new_unchecked(
                &mut tx_buffer[..ip_header_len],
            ));
            fragment_repr.emit(&mut Ipv6FragmentHeader::new_unchecked(
                &mut tx_buffer[ip_header_len..][..fragment_header_len],
            ));
            tx_buffer[ip_header_len + fragment_header_len..][..payload_len]
                .copy_from_slice(&frag.buffer[frag.sent_bytes..][..payload_len]);
        });
        frag.sent_bytes += payload_len;
        self.ip_packet_stats.ipv6_fragments_tx =
            self.ip_packet_stats.ipv6_fragments_tx.wrapping_add(1);
    }
}

/// Enum used for the process_hopbyhop function. In some cases, when discarding a packet, an ICMP
/// parameter problem message needs to be transmitted to the source of the address. In other cases,
/// the processing of the IP packet can continue.
#[allow(clippy::large_enum_variant)]
enum HopByHopResponse<'frame> {
    /// Continue processing the IPv6 packet.
    Continue((IpProtocol, &'frame [u8])),
    /// Discard the packet and maybe send back an ICMPv6 packet.
    Discard(Option<Packet<'frame>>),
}

// We implement `Default` such that we can use the check! macro.
impl Default for HopByHopResponse<'_> {
    fn default() -> Self {
        Self::Discard(None)
    }
}

impl InterfaceInner {
    /// Return the IPv6 address that is a candidate source address for the given destination
    /// address, based on RFC 6724.
    ///
    /// # Panics
    /// This function panics if the destination address is unspecified.
    #[allow(unused)]
    pub(crate) fn get_source_address_ipv6(&self, dst_addr: &Ipv6Address) -> Ipv6Address {
        assert!(!dst_addr.is_unspecified());

        // See RFC 6724 Section 4: Candidate source address
        fn is_candidate_source_address(dst_addr: &Ipv6Address, src_addr: &Ipv6Address) -> bool {
            // For all multicast and link-local destination addresses, the candidate address MUST
            // only be an address from the same link.
            if dst_addr.is_link_local() && !src_addr.is_link_local() {
                return false;
            }

            if dst_addr.is_multicast()
                && matches!(dst_addr.x_multicast_scope(), Ipv6MulticastScope::LinkLocal)
                && src_addr.is_multicast()
                && !matches!(src_addr.x_multicast_scope(), Ipv6MulticastScope::LinkLocal)
            {
                return false;
            }

            // Unspecified addresses and multicast address can not be in the candidate source address
            // list. Except when the destination multicast address has a link-local scope, then the
            // source address can also be link-local multicast.
            if src_addr.is_unspecified() || src_addr.is_multicast() {
                return false;
            }

            true
        }

        // See RFC 6724 Section 2.2: Common Prefix Length
        fn common_prefix_length(dst_addr: &Ipv6Cidr, src_addr: &Ipv6Address) -> usize {
            let addr = dst_addr.address();
            let mut bits = 0;
            for (l, r) in addr.octets().iter().zip(src_addr.octets().iter()) {
                if l == r {
                    bits += 8;
                } else {
                    bits += (l ^ r).leading_zeros();
                    break;
                }
            }

            bits = bits.min(dst_addr.prefix_len() as u32);

            bits as usize
        }

        // If the destination address is a loopback address, or when there are no IPv6 addresses in
        // the interface, then the loopback address is the only candidate source address.
        if dst_addr.is_loopback()
            || self
                .ip_addrs
                .iter()
                .filter(|a| matches!(a, IpCidr::Ipv6(_)))
                .count()
                == 0
        {
            return Ipv6Address::LOCALHOST;
        }

        let mut candidate = self
            .ip_addrs
            .iter()
            .find_map(|a| match a {
                #[cfg(feature = "proto-ipv4")]
                IpCidr::Ipv4(_) => None,
                IpCidr::Ipv6(a) => Some(a),
            })
            .unwrap(); // NOTE: we check above that there is at least one IPv6 address.

        for addr in self.ip_addrs.iter().filter_map(|a| match a {
            #[cfg(feature = "proto-ipv4")]
            IpCidr::Ipv4(_) => None,
            #[cfg(feature = "proto-ipv6")]
            IpCidr::Ipv6(a) => Some(a),
        }) {
            if !is_candidate_source_address(dst_addr, &addr.address()) {
                continue;
            }

            // Rule 1: prefer the address that is the same as the output destination address.
            if candidate.address() != *dst_addr && addr.address() == *dst_addr {
                candidate = addr;
            }

            // Rule 2: prefer appropriate scope.
            if (candidate.address().x_multicast_scope() as u8)
                < (addr.address().x_multicast_scope() as u8)
            {
                if (candidate.address().x_multicast_scope() as u8)
                    < (dst_addr.x_multicast_scope() as u8)
                {
                    candidate = addr;
                }
            } else if (addr.address().x_multicast_scope() as u8)
                > (dst_addr.x_multicast_scope() as u8)
            {
                candidate = addr;
            }

            // Rule 3: avoid deprecated addresses (TODO)
            // Rule 4: prefer home addresses (TODO)
            // Rule 5: prefer outgoing interfaces (TODO)
            // Rule 5.5: prefer addresses in a prefix advertises by the next-hop (TODO).
            // Rule 6: prefer matching label (TODO)
            // Rule 7: prefer temporary addresses (TODO)
            // Rule 8: use longest matching prefix
            if common_prefix_length(candidate, dst_addr) < common_prefix_length(addr, dst_addr) {
                candidate = addr;
            }
        }

        candidate.address()
    }

    /// Determine if the given `Ipv6Address` is the solicited node
    /// multicast address for a IPv6 addresses assigned to the interface.
    /// See [RFC 4291 § 2.7.1] for more details.
    ///
    /// [RFC 4291 § 2.7.1]: https://tools.ietf.org/html/rfc4291#section-2.7.1
    pub fn has_solicited_node(&self, addr: Ipv6Address) -> bool {
        self.ip_addrs.iter().any(|cidr| match *cidr {
            IpCidr::Ipv6(cidr) if cidr.address() != Ipv6Address::LOCALHOST => {
                addr == cidr.address().solicited_node()
            }
            _ => false,
        })
    }

    /// Get the first IPv6 address if present.
    pub fn ipv6_addr(&self) -> Option<Ipv6Address> {
        self.ip_addrs.iter().find_map(|addr| match *addr {
            IpCidr::Ipv6(cidr) => Some(cidr.address()),
            #[allow(unreachable_patterns)]
            _ => None,
        })
    }

    /// Get the first link-local IPv6 address of the interface, if present.
    #[cfg(any(feature = "multicast", feature = "proto-ipv6-slaac"))]
    fn link_local_ipv6_address(&self) -> Option<Ipv6Address> {
        self.ip_addrs.iter().find_map(|addr| match *addr {
            #[cfg(feature = "proto-ipv4")]
            IpCidr::Ipv4(_) => None,
            #[cfg(feature = "proto-ipv6")]
            IpCidr::Ipv6(cidr) => {
                let addr = cidr.address();
                if addr.is_link_local() {
                    Some(addr)
                } else {
                    None
                }
            }
        })
    }

    pub(super) fn process_ipv6<'frame>(
        &mut self,
        sockets: &mut SocketSet,
        meta: PacketMeta,
        source_hardware_addr: HardwareAddress,
        ipv6_packet: &Ipv6Packet<&'frame [u8]>,
        fragments: Option<&'frame mut FragmentsBuffer>,
    ) -> Option<Packet<'frame>> {
        #[cfg(not(feature = "proto-ipv6-fragmentation"))]
        let _ = fragments;
        #[cfg(feature = "proto-ipv6-fragmentation")]
        let mut fragments = fragments;
        #[cfg(feature = "proto-ipv6-fragmentation")]
        let mut ipv6_repr = check!(Ipv6Repr::parse(ipv6_packet));
        #[cfg(not(feature = "proto-ipv6-fragmentation"))]
        let ipv6_repr = check!(Ipv6Repr::parse(ipv6_packet));

        if !ipv6_repr.src_addr.x_is_unicast() {
            // Discard packets with non-unicast source addresses.
            net_debug!("non-unicast source address");
            return None;
        }

        // ::1 names this machine, so it cannot legitimately arrive from an
        // external peer or name one.
        if !self.loopback && (ipv6_repr.src_addr.is_loopback() || ipv6_repr.dst_addr.is_loopback())
        {
            net_debug!("loopback address on a non-loopback interface");
            self.rx_loopback_dropped = self.rx_loopback_dropped.wrapping_add(1);
            return None;
        }

        if !self.has_ip_addr(ipv6_repr.dst_addr)
            && !self.has_multicast_group(ipv6_repr.dst_addr)
            && !ipv6_repr.dst_addr.is_loopback()
        {
            if !ipv6_repr.dst_addr.x_is_unicast() {
                net_trace!(
                    "Rejecting IPv6 packet; {} is not a unicast address",
                    ipv6_repr.dst_addr
                );
                return None;
            }

            if self
                .routes
                .lookup(&IpAddress::Ipv6(ipv6_repr.dst_addr), self.now)
                .is_none_or(|router_addr| !self.has_ip_addr(router_addr))
            {
                net_trace!("Rejecting IPv6 packet; no matching routes");
                return None;
            }

            net_trace!("Rejecting IPv6 packet; no assigned address");
            return None;
        }

        let (next_header, ip_payload) = if ipv6_repr.next_header == IpProtocol::HopByHop {
            match self.process_hopbyhop(ipv6_repr, ipv6_packet.payload()) {
                HopByHopResponse::Discard(e) => return e,
                HopByHopResponse::Continue(next) => next,
            }
        } else {
            (ipv6_repr.next_header, ipv6_packet.payload())
        };

        #[cfg(feature = "proto-ipv6-fragmentation")]
        let (next_header, ip_payload, meta) = if next_header == IpProtocol::Ipv6Frag {
            self.ip_packet_stats.ipv6_fragments_rx =
                self.ip_packet_stats.ipv6_fragments_rx.wrapping_add(1);
            let header = match Ipv6FragmentHeader::new_checked(ip_payload) {
                Ok(header) => header,
                Err(_) => {
                    self.count_reassembly_error(AssemblerError::Invalid);
                    return None;
                }
            };
            let key = FragKey::Ipv6(Ipv6FragKey {
                src_addr: ipv6_repr.src_addr,
                dst_addr: ipv6_repr.dst_addr,
                ident: header.ident(),
            });
            let repr = match Ipv6FragmentRepr::parse(&header) {
                Ok(repr) => repr,
                Err(_) => {
                    let error =
                        fragments
                            .as_deref_mut()
                            .map_or(AssemblerError::Invalid, |fragments| {
                                fragments
                                    .assembler
                                    .reject_existing(&key, AssemblerError::Invalid)
                            });
                    self.count_reassembly_error(error);
                    return None;
                }
            };
            let fragment_payload = &ip_payload[repr.buffer_len()..];
            let unfragmentable_len = ipv6_packet.payload().len() - ip_payload.len();
            if let Err(error) = validate_ipv6_fragment(repr, fragment_payload, unfragmentable_len) {
                let error = fragments.as_deref_mut().map_or(error, |fragments| {
                    fragments.assembler.reject_existing(&key, error)
                });
                self.count_reassembly_error(error);
                return None;
            }

            if repr.frag_offset == 0 && !repr.more_frags {
                ipv6_repr.payload_len = ipv6_repr.payload_len.checked_sub(repr.buffer_len())?;
                (
                    repr.next_header,
                    fragment_payload,
                    meta.with_l4_csum_vouched(false),
                )
            } else {
                let fragments = fragments?;
                let f = match fragments
                    .assembler
                    .get(&key, self.now + fragments.reassembly_timeout)
                {
                    Ok(f) => f,
                    Err(_) => {
                        let counter = &mut self.ip_packet_stats.reassembly_no_slot_drops;
                        *counter = counter.wrapping_add(1);
                        net_debug!("No available packet assembler for fragmented packet");
                        return None;
                    }
                };
                if let Err(error) = f.observe_ipv6_context(
                    ipv6_repr,
                    repr.next_header,
                    unfragmentable_len,
                    repr.frag_offset == 0,
                ) {
                    self.count_reassembly_error(error);
                    net_debug!("fragmentation error: {:?}", error);
                    return None;
                }
                let incoming_end = repr.frag_offset as usize + fragment_payload.len();
                if let Err(error) =
                    f.enforce_max_size(u16::MAX as usize - unfragmentable_len, incoming_end)
                {
                    self.count_reassembly_error(error);
                    net_debug!("fragmentation error: {:?}", error);
                    return None;
                }
                if !repr.more_frags
                    && let Err(error) = f.set_total_size(incoming_end)
                {
                    self.count_reassembly_error(error);
                    net_debug!("fragmentation error: {:?}", error);
                    return None;
                }
                match f.add(fragment_payload, repr.frag_offset as usize) {
                    Ok(AssemblerOutcome::Duplicate) => {
                        let counter = &mut self.ip_packet_stats.reassembly_duplicates;
                        *counter = counter.wrapping_add(1);
                    }
                    Ok(_) => {}
                    Err(error) => {
                        self.count_reassembly_error(error);
                        net_debug!("fragmentation error: {:?}", error);
                        return None;
                    }
                }
                if !f.is_complete() {
                    return None;
                }
                let context = match f.ipv6_context() {
                    Some(context) if context.repr.is_some() => context,
                    _ => {
                        f.reset();
                        return None;
                    }
                };
                let payload = f.assemble()?;
                self.ip_packet_stats.reassemblies_completed =
                    self.ip_packet_stats.reassemblies_completed.wrapping_add(1);
                ipv6_repr = context.repr.unwrap();
                ipv6_repr.payload_len = context.unfragmentable_len + payload.len();
                (
                    context.next_header,
                    payload,
                    meta.with_l4_csum_vouched(false),
                )
            }
        } else {
            (next_header, ip_payload, meta)
        };

        #[cfg(feature = "socket-raw")]
        let handled_by_raw_socket = self.raw_socket_filter(sockets, &ipv6_repr.into(), ip_payload);
        #[cfg(not(feature = "socket-raw"))]
        let handled_by_raw_socket = false;

        #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))]
        if ipv6_repr.dst_addr.x_is_unicast() {
            self.neighbor_cache.reset_expiry_if_existing(
                IpAddress::Ipv6(ipv6_repr.src_addr),
                source_hardware_addr,
                self.now,
            );
        }

        self.process_nxt_hdr(
            sockets,
            meta,
            ipv6_repr,
            next_header,
            handled_by_raw_socket,
            ip_payload,
        )
    }

    fn process_hopbyhop<'frame>(
        &mut self,
        ipv6_repr: Ipv6Repr,
        ip_payload: &'frame [u8],
    ) -> HopByHopResponse<'frame> {
        let mut param_problem = || {
            let payload_len =
                icmp_reply_payload_len(ip_payload.len(), IPV6_MIN_MTU, ipv6_repr.buffer_len());
            self.icmpv6_reply(
                ipv6_repr,
                Icmpv6Repr::ParamProblem {
                    reason: Icmpv6ParamProblem::UnrecognizedOption,
                    pointer: ipv6_repr.buffer_len() as u32,
                    header: ipv6_repr,
                    data: &ip_payload[0..payload_len],
                },
            )
        };

        let ext_hdr = check!(Ipv6ExtHeader::new_checked(ip_payload));
        let ext_repr = check!(Ipv6ExtHeaderRepr::parse(&ext_hdr));
        let hbh_hdr = check!(Ipv6HopByHopHeader::new_checked(ext_repr.data));
        let hbh_repr = check!(Ipv6HopByHopRepr::parse(&hbh_hdr));

        for opt_repr in &hbh_repr.options {
            match opt_repr {
                Ipv6OptionRepr::Pad1 | Ipv6OptionRepr::PadN(_) | Ipv6OptionRepr::RouterAlert(_) => {
                }
                #[cfg(feature = "proto-rpl")]
                Ipv6OptionRepr::Rpl(_) => {}

                Ipv6OptionRepr::Unknown { type_, .. } => {
                    match Ipv6OptionFailureType::from(*type_) {
                        Ipv6OptionFailureType::Skip => (),
                        Ipv6OptionFailureType::Discard => {
                            return HopByHopResponse::Discard(None);
                        }
                        Ipv6OptionFailureType::DiscardSendAll => {
                            return HopByHopResponse::Discard(param_problem());
                        }
                        Ipv6OptionFailureType::DiscardSendUnicast => {
                            if !ipv6_repr.dst_addr.is_multicast() {
                                return HopByHopResponse::Discard(param_problem());
                            } else {
                                return HopByHopResponse::Discard(None);
                            }
                        }
                    }
                }
            }
        }

        HopByHopResponse::Continue((
            ext_repr.next_header,
            &ip_payload[ext_repr.header_len() + ext_repr.data.len()..],
        ))
    }

    /// Given the next header value forward the payload onto the correct process
    /// function.
    fn process_nxt_hdr<'frame>(
        &mut self,
        sockets: &mut SocketSet,
        meta: PacketMeta,
        ipv6_repr: Ipv6Repr,
        nxt_hdr: IpProtocol,
        handled_by_raw_socket: bool,
        ip_payload: &'frame [u8],
    ) -> Option<Packet<'frame>> {
        match nxt_hdr {
            IpProtocol::Icmpv6 => self.process_icmpv6(sockets, ipv6_repr, ip_payload),

            #[cfg(any(feature = "socket-udp", feature = "socket-dns"))]
            IpProtocol::Udp => self.process_udp(
                sockets,
                meta,
                handled_by_raw_socket,
                ipv6_repr.into(),
                ip_payload,
            ),

            #[cfg(feature = "socket-tcp")]
            IpProtocol::Tcp => self.process_tcp(
                sockets,
                meta,
                handled_by_raw_socket,
                ipv6_repr.into(),
                ip_payload,
            ),

            #[cfg(feature = "socket-raw")]
            _ if handled_by_raw_socket => None,

            _ => {
                // Send back as much of the original payload as we can.
                let payload_len =
                    icmp_reply_payload_len(ip_payload.len(), IPV6_MIN_MTU, ipv6_repr.buffer_len());
                let icmp_reply_repr = Icmpv6Repr::ParamProblem {
                    reason: Icmpv6ParamProblem::UnrecognizedNxtHdr,
                    // The offending packet is after the IPv6 header.
                    pointer: ipv6_repr.buffer_len() as u32,
                    header: ipv6_repr,
                    data: &ip_payload[0..payload_len],
                };
                self.icmpv6_reply(ipv6_repr, icmp_reply_repr)
            }
        }
    }

    pub(super) fn process_icmpv6<'frame>(
        &mut self,
        sockets: &mut SocketSet,
        ip_repr: Ipv6Repr,
        ip_payload: &'frame [u8],
    ) -> Option<Packet<'frame>> {
        let icmp_packet = check!(Icmpv6Packet::new_checked(ip_payload));
        let icmp_repr = check!(Icmpv6Repr::parse(
            &ip_repr.src_addr,
            &ip_repr.dst_addr,
            &icmp_packet,
            &self.caps.checksum,
        ));

        #[cfg(feature = "socket-icmp")]
        let mut handled_by_icmp_socket = false;

        #[cfg(feature = "socket-icmp")]
        {
            use crate::socket::icmp::Socket as IcmpSocket;
            for icmp_socket in sockets
                .items_mut()
                .filter_map(|i| IcmpSocket::downcast_mut(&mut i.socket))
            {
                if icmp_socket.accepts_v6(self, &ip_repr, &icmp_repr) {
                    icmp_socket.process_v6(self, &ip_repr, &icmp_repr);
                    handled_by_icmp_socket = true;
                }
            }
        }

        match icmp_repr {
            // Respond to echo requests.
            Icmpv6Repr::EchoRequest {
                ident,
                seq_no,
                data,
            } if self.auto_icmp_echo_reply => {
                let icmp_reply_repr = Icmpv6Repr::EchoReply {
                    ident,
                    seq_no,
                    data,
                };
                self.icmpv6_reply(ip_repr, icmp_reply_repr)
            }

            // Ignore any echo replies.
            Icmpv6Repr::EchoReply { .. } => None,

            Icmpv6Repr::PktTooBig { mtu, .. } => {
                let accepted = super::pmtu::parse_ipv6(icmp_packet.payload())
                    .is_some_and(|quote| self.update_pmtu_from_quote(sockets, quote, mtu as usize));
                self.count_pmtu_message(accepted);
                None
            }

            // Forward any NDISC packets to the ndisc packet handler
            #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))]
            Icmpv6Repr::Ndisc(repr) if ip_repr.hop_limit == 0xff => match self.caps.medium {
                #[cfg(feature = "medium-ethernet")]
                Medium::Ethernet => self.process_ndisc(ip_repr, repr),
                #[cfg(feature = "medium-ieee802154")]
                Medium::Ieee802154 => self.process_ndisc(ip_repr, repr),
                #[cfg(feature = "medium-ip")]
                Medium::Ip => None,
            },
            #[cfg(feature = "multicast")]
            Icmpv6Repr::Mld(repr) => match repr {
                // [RFC 3810 § 6.2], reception checks
                MldRepr::Query { .. }
                    if ip_repr.hop_limit == 1 && ip_repr.src_addr.is_link_local() =>
                {
                    self.process_mldv2(ip_repr, repr)
                }
                _ => None,
            },

            // Don't report an error if a packet with unknown type
            // has been handled by an ICMP socket
            #[cfg(feature = "socket-icmp")]
            _ if handled_by_icmp_socket => None,

            // FIXME: do something correct here?
            // By doing nothing, this arm handles the case when auto echo replies are disabled.
            _ => None,
        }
    }

    #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))]
    pub(super) fn process_ndisc<'frame>(
        &mut self,
        ip_repr: Ipv6Repr,
        repr: NdiscRepr<'frame>,
    ) -> Option<Packet<'frame>> {
        match repr {
            NdiscRepr::NeighborAdvert {
                lladdr,
                target_addr,
                flags,
            } => {
                if !target_addr.x_is_unicast()
                    || (ip_repr.dst_addr.is_multicast()
                        && flags.contains(NdiscNeighborFlags::SOLICITED))
                {
                    return None;
                }

                if let Some(lladdr) = lladdr {
                    let lladdr = check!(lladdr.parse(self.caps.medium));
                    if !lladdr.is_unicast() {
                        return None;
                    }

                    let target = IpAddress::Ipv6(target_addr);
                    let current = self.neighbor_cache.lookup(&target, self.now);
                    let can_update = flags.contains(NdiscNeighborFlags::OVERRIDE)
                        || !matches!(current, NeighborAnswer::Found(old) if old != lladdr);
                    if can_update {
                        let correlated = flags.contains(NdiscNeighborFlags::SOLICITED)
                            && self.neighbor_cache.take_probe(&target, self.now);
                        if correlated {
                            self.fill_neighbor_solicited(target, lladdr, self.now);
                        } else {
                            self.fill_neighbor_unsolicited(target, lladdr, self.now);
                        }
                    }
                }
                None
            }
            NdiscRepr::NeighborSolicit {
                target_addr,
                lladdr,
                ..
            } => {
                if let Some(lladdr) = lladdr {
                    let lladdr = check!(lladdr.parse(self.caps.medium));
                    if !lladdr.is_unicast() || !target_addr.x_is_unicast() {
                        return None;
                    }
                    // A solicitation is the IPv6 counterpart of an ARP request:
                    // unsolicited, so it may not displace a cached neighbor.
                    self.fill_neighbor_unsolicited(ip_repr.src_addr.into(), lladdr, self.now);
                }

                if self.has_solicited_node(ip_repr.dst_addr) && self.has_ip_addr(target_addr) {
                    let advert = Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
                        flags: NdiscNeighborFlags::SOLICITED,
                        target_addr,
                        #[cfg(any(feature = "medium-ethernet", feature = "medium-ieee802154"))]
                        lladdr: Some(self.hardware_addr.into()),
                    });
                    let ip_repr = Ipv6Repr {
                        src_addr: target_addr,
                        dst_addr: ip_repr.src_addr,
                        next_header: IpProtocol::Icmpv6,
                        hop_limit: 0xff,
                        payload_len: advert.buffer_len(),
                    };
                    Some(Packet::new_ipv6(ip_repr, IpPayload::Icmpv6(advert)))
                } else {
                    None
                }
            }
            #[cfg(feature = "proto-ipv6-slaac")]
            NdiscRepr::RouterAdvert {
                hop_limit: _,
                flags: _,
                router_lifetime,
                reachable_time: _,
                retrans_time: _,
                lladdr: _,
                mtu: _,
                prefix_info,
            } if self.slaac_enabled => {
                if ip_repr.src_addr.is_link_local()
                    && (ip_repr.dst_addr == IPV6_LINK_LOCAL_ALL_NODES
                        || ip_repr.dst_addr.is_link_local())
                    && ip_repr.hop_limit == 255
                {
                    self.slaac.process_advertisement(
                        &ip_repr.src_addr,
                        router_lifetime,
                        prefix_info,
                        self.now,
                    )
                }
                None
            }
            _ => None,
        }
    }

    pub(super) fn icmpv6_reply<'frame, 'icmp: 'frame>(
        &mut self,
        ipv6_repr: Ipv6Repr,
        icmp_repr: Icmpv6Repr<'icmp>,
    ) -> Option<Packet<'frame>> {
        let is_error = matches!(
            icmp_repr,
            Icmpv6Repr::DstUnreachable { .. }
                | Icmpv6Repr::PktTooBig { .. }
                | Icmpv6Repr::TimeExceeded { .. }
                | Icmpv6Repr::ParamProblem { .. }
        );
        if is_error {
            let multicast_exception = matches!(
                icmp_repr,
                Icmpv6Repr::PktTooBig { .. }
                    | Icmpv6Repr::ParamProblem {
                        reason: Icmpv6ParamProblem::UnrecognizedOption,
                        ..
                    }
            );
            if (ipv6_repr.dst_addr.is_multicast() && !multicast_exception)
                || !self.icmp_error_permitted()
            {
                return None;
            }
        }
        let src_addr = ipv6_repr.dst_addr;
        let dst_addr = ipv6_repr.src_addr;

        let src_addr = if src_addr.x_is_unicast() {
            src_addr
        } else {
            self.get_source_address_ipv6(&dst_addr)
        };

        let ipv6_reply_repr = Ipv6Repr {
            src_addr,
            dst_addr,
            next_header: IpProtocol::Icmpv6,
            payload_len: icmp_repr.buffer_len(),
            hop_limit: 64,
        };
        Some(Packet::new_ipv6(
            ipv6_reply_repr,
            IpPayload::Icmpv6(icmp_repr),
        ))
    }

    #[cfg(feature = "multicast")]
    pub(super) fn mldv2_report_packet<'any>(
        &self,
        records: &'any [MldAddressRecordRepr<'any>],
    ) -> Option<Packet<'any>> {
        // Per [RFC 3810 § 5.2.13], source addresses must be link-local, falling
        // back to the unspecified address if we haven't acquired one.
        // [RFC 3810 § 5.2.13]: https://tools.ietf.org/html/rfc3810#section-5.2.13
        let src_addr = self
            .link_local_ipv6_address()
            .unwrap_or(Ipv6Address::UNSPECIFIED);

        // Per [RFC 3810 § 5.2.14], all MLDv2 reports are sent to ff02::16.
        // [RFC 3810 § 5.2.14]: https://tools.ietf.org/html/rfc3810#section-5.2.14
        let dst_addr = IPV6_LINK_LOCAL_ALL_MLDV2_ROUTERS;

        // Create a dummy IPv6 extension header so we can calculate the total length of the packet.
        // The actual extension header will be created later by Packet::emit_payload().
        let dummy_ext_hdr = Ipv6ExtHeaderRepr {
            next_header: IpProtocol::Unknown(0),
            length: 0,
            data: &[],
        };

        let mut hbh_repr = Ipv6HopByHopRepr::mldv2_router_alert();
        hbh_repr.push_padn_option(0);

        let mld_repr = MldRepr::ReportRecordReprs(records);
        let records_len = records
            .iter()
            .map(MldAddressRecordRepr::buffer_len)
            .sum::<usize>();

        // All MLDv2 messages must be sent with an IPv6 Hop limit of 1.
        Some(Packet::new_ipv6(
            Ipv6Repr {
                src_addr,
                dst_addr,
                next_header: IpProtocol::HopByHop,
                payload_len: dummy_ext_hdr.header_len()
                    + hbh_repr.buffer_len()
                    + mld_repr.buffer_len()
                    + records_len,
                hop_limit: 1,
            },
            IpPayload::HopByHopIcmpv6(hbh_repr, Icmpv6Repr::Mld(mld_repr)),
        ))
    }
}

impl Interface {
    /// Synchronize the slaac address and router state with the interface state.
    #[cfg(feature = "proto-ipv6-slaac")]
    pub(super) fn sync_slaac_state(&mut self, timestamp: Instant) {
        let required_addresses: Vec<_, IFACE_MAX_PREFIX_COUNT> = self
            .inner
            .slaac
            .prefix()
            .iter()
            .filter_map(|(prefix, prefixinfo)| {
                if prefixinfo.is_valid(timestamp) {
                    Ipv6Cidr::from_link_prefix(prefix, self.inner.hardware_addr())
                } else {
                    None
                }
            })
            .collect();
        let removed_addresses: Vec<_, IFACE_MAX_PREFIX_COUNT> = self
            .inner
            .slaac
            .prefix()
            .iter()
            .filter_map(|(prefix, prefixinfo)| {
                if !prefixinfo.is_valid(timestamp) {
                    Ipv6Cidr::from_link_prefix(prefix, self.inner.hardware_addr())
                } else {
                    None
                }
            })
            .collect();

        let addrs_changed =
            required_addresses
                .iter()
                .any(|addr| !self.inner.ip_addrs.contains(&IpCidr::Ipv6(*addr)))
                || self.inner.ip_addrs.iter().any(
                    |addr| matches!(addr, IpCidr::Ipv6(addr) if removed_addresses.contains(addr)),
                );

        if addrs_changed {
            self.update_ip_addrs(|addresses| {
                for address in required_addresses {
                    if !addresses.contains(&IpCidr::Ipv6(address)) {
                        addresses.push(IpCidr::Ipv6(address));
                    }
                }
                addresses.retain(|address| {
                    !matches!(address, IpCidr::Ipv6(address) if removed_addresses.contains(address))
                });
            });
        }

        let matches_route = |entry: &Route, slaac_route: &crate::iface::slaac::Route| match (
            &entry.cidr,
            &entry.via_router,
        ) {
            (IpCidr::Ipv6(cidr), Some(IpAddress::Ipv6(via_router))) => {
                slaac_route.same_route(cidr, via_router)
            }
            _ => false,
        };

        let routes_changed = {
            let existing = self.inner.routes.entries();
            self.inner.slaac.routes().iter().any(|r| {
                let present = existing.iter().any(|e| matches_route(e, r));
                r.is_valid(timestamp) != present
            })
        };

        if routes_changed {
            let required_routes = self
                .inner
                .slaac
                .routes()
                .iter()
                .filter(|r| r.is_valid(timestamp));
            let removed_routes = self
                .inner
                .slaac
                .routes()
                .iter()
                .filter(|r| !r.is_valid(timestamp));

            self.inner.routes.update(|routes| {
                routes.retain(|r| !removed_routes.clone().any(|f| matches_route(r, f)));

                for route in required_routes {
                    if !routes.iter().any(|r| matches_route(r, route)) {
                        routes.push(Route {
                            cidr: route.cidr.into(),
                            via_router: Some(route.via_router.into()),
                            preferred_until: None,
                            expires_at: None,
                        });
                    }
                }
            });
        }

        if addrs_changed || routes_changed {
            self.inner.slaac_updated = timestamp;
            self.inner.mark_neighbor_learned();
        }
        self.inner.slaac.update_slaac_state(timestamp);
    }

    /// Retrieve the timestamp at which the slaac state was last updated.
    #[cfg(feature = "proto-ipv6-slaac")]
    pub fn slaac_updated_at(&self) -> Instant {
        self.inner.slaac_updated
    }

    /// Emit a router solicitation when required by the interface's slaac state machine.
    #[cfg(feature = "proto-ipv6-slaac")]
    pub(super) fn ndisc_rs_egress(&mut self, device: &mut (impl Device + ?Sized)) {
        if !self.inner.slaac.rs_required(self.inner.now) {
            return;
        }
        let (src_addr, lladdr) = match self.inner.link_local_ipv6_address() {
            Some(addr) => (addr, Some(self.hardware_addr().into())),
            // RFC 4861 § 4.1: if no address is assigned, use :: and omit SLLA.
            None => (Ipv6Address::UNSPECIFIED, None),
        };
        let rs_repr = Icmpv6Repr::Ndisc(NdiscRepr::RouterSolicit { lladdr });
        let ipv6_repr = Ipv6Repr {
            src_addr,
            dst_addr: IPV6_LINK_LOCAL_ALL_ROUTERS,
            next_header: IpProtocol::Icmpv6,
            payload_len: rs_repr.buffer_len(),
            hop_limit: 255,
        };
        let packet = Packet::new_ipv6(ipv6_repr, IpPayload::Icmpv6(rs_repr));
        let Some(tx_token) = device.transmit(self.inner.now) else {
            return;
        };
        match self.inner.dispatch_ip(
            tx_token,
            PacketMeta::default(),
            packet,
            &mut self.fragmenter,
        ) {
            Ok(()) => self.inner.slaac.rs_sent(self.inner.now),
            Err(err) => {
                Self::record_socketless_dispatch_error(&mut self.inner.ip_packet_stats, err)
            }
        }
    }
}
