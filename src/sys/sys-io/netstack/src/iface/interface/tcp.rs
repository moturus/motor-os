use super::*;

use crate::iface::SocketHandle;
use crate::socket::tcp::{Socket, State};

/// Best-effort outgoing TCP reset queued by [`Interface::tcp_abort_and_remove`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct RstEntry {
    pub(crate) local: IpEndpoint,
    pub(crate) remote: IpEndpoint,
    pub(crate) seq_number: TcpSeqNumber,
    pub(crate) ack_number: TcpSeqNumber,
    pub(crate) hop_limit: u8,
}

/// Fixed-capacity FIFO ring of pending TCP resets (zero dynamic growth).
pub(crate) struct RstOutbox {
    entries: [Option<RstEntry>; crate::config::TCP_RST_OUTBOX_CAPACITY],
    head: usize,
    len: usize,
}

impl RstOutbox {
    pub(crate) const fn new() -> Self {
        Self {
            entries: [None; crate::config::TCP_RST_OUTBOX_CAPACITY],
            head: 0,
            len: 0,
        }
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(crate) fn push(&mut self, entry: RstEntry) -> bool {
        if self.len == self.entries.len() {
            return false;
        }
        let idx = (self.head + self.len) % self.entries.len();
        self.entries[idx] = Some(entry);
        self.len += 1;
        true
    }

    pub(crate) fn peek(&self) -> Option<RstEntry> {
        if self.len == 0 {
            None
        } else {
            self.entries[self.head]
        }
    }

    pub(crate) fn pop(&mut self) -> Option<RstEntry> {
        if self.len == 0 {
            return None;
        }
        let entry = self.entries[self.head].take();
        self.head = (self.head + 1) % self.entries.len();
        self.len -= 1;
        entry
    }
}

impl InterfaceInner {
    pub(crate) fn queue_abort_rst(&mut self, rst: Option<crate::socket::tcp::AbortRst>) -> bool {
        let Some((local, remote, seq_number, ack_number, hop_limit)) = rst else {
            return false;
        };
        if !self.has_ip_addr(local.addr) {
            return false;
        }
        let entry = RstEntry {
            local,
            remote,
            seq_number,
            ack_number,
            hop_limit,
        };
        if self.rst_outbox.push(entry) {
            true
        } else {
            self.tcp_abort_failed = self.tcp_abort_failed.wrapping_add(1);
            false
        }
    }

    /// The initial sequence number a connection between these two endpoints
    /// starts from. See [`tcp_isn`].
    pub(crate) fn tcp_isn(&self, local: IpEndpoint, remote: IpEndpoint) -> TcpSeqNumber {
        tcp_isn(&self.tcp_isn_key, self.now, local, remote)
    }

    pub(crate) fn process_tcp<'frame>(
        &mut self,
        sockets: &mut SocketSet,
        meta: PacketMeta,
        ip_repr: IpRepr,
        ip_payload: &'frame [u8],
    ) -> Option<Packet<'frame>> {
        let (src_addr, dst_addr) = (ip_repr.src_addr(), ip_repr.dst_addr());
        if self.is_broadcast(&dst_addr) || dst_addr.is_multicast() {
            return None;
        }
        let tcp_packet = check!(TcpPacket::new_checked(ip_payload));
        let checksum_caps = self.caps.checksum.rx_vouched(meta.l4_csum_vouched);
        let tcp_repr = match TcpRepr::parse(&tcp_packet, &src_addr, &dst_addr, &checksum_caps) {
            Ok(tcp_repr) => tcp_repr,
            Err(_) => {
                // Attribute the drop when a failed checksum is why. It is the
                // only parse failure worth counting separately: a corrupted or
                // spoofed segment is otherwise indistinguishable from silence.
                if checksum_caps.tcp.rx() && !tcp_packet.verify_checksum(&src_addr, &dst_addr) {
                    self.rx_csum_failed = self.rx_csum_failed.wrapping_add(1);
                }
                net_trace!("iface: malformed tcp packet");
                return None;
            }
        };

        // 1. Exact 4-tuple outranks everything: a segment matching a live
        // connection reaches that connection (RFC 5961 challenge handling),
        // never TIME-WAIT or a listener sharing the port. The index is
        // authoritative: a miss means no socket holds this tuple.
        let local = IpEndpoint::new(ip_repr.dst_addr(), tcp_repr.dst_port);
        let remote = IpEndpoint::new(ip_repr.src_addr(), tcp_repr.src_port);
        let taker = sockets.tcp_tuple(local, remote);
        #[cfg(debug_assertions)]
        match taker {
            // A hit must accept the packet it was handed.
            Some(handle) => assert!(
                sockets
                    .get::<Socket>(handle)
                    .accepts(self, &ip_repr, &tcp_repr),
                "the demux index named a socket that refuses the packet"
            ),
            // A miss is authoritative: no socket at all may accept. The
            // retired linear scan survives as this debug-only oracle.
            None => {
                let acceptor = sockets.items().find(|item| {
                    Socket::downcast(&item.socket)
                        .is_some_and(|socket| socket.accepts(self, &ip_repr, &tcp_repr))
                });
                assert!(
                    acceptor.is_none(),
                    "socket {} accepts a packet the demux index missed",
                    acceptor.unwrap().meta.handle
                );
            }
        }
        if let Some(handle) = taker {
            return self.process_tcp_on_socket(sockets, handle, &ip_repr, &tcp_repr);
        }

        // 2. Per-interface TIME-WAIT table.
        if let Some(outcome) =
            self.time_wait
                .process(local, remote, self.now, self.ingress_can_reply(), &tcp_repr)
        {
            if let Some(slot_idx) = outcome.commit_slot {
                self.ingress_reply = IngressReply::TimeWaitAck(slot_idx);
            }
            return outcome
                .reply
                .map(|(ip, tcp)| Packet::new(ip, IpPayload::Tcp(tcp)));
        }

        // 3. Per-interface ListenTable (existing SynRequests + registered
        // listeners with seamless SYN-cookie overflow).
        let now = self.now;
        let can_reply = self.ingress_can_reply();
        let ip_mtu = self.ip_mtu_for(remote.addr);
        let tsval_generator = self.tsval_generator;
        let tcp_isn_key = &self.tcp_isn_key;
        let tcp_cookie_key = &self.tcp_cookie_key;
        let mut half_open_total = self.tcp_half_open_total;
        let mut cookies_rejected = self.tcp_syn_cookies_rejected;

        let outcome = self.listen_table.process(
            local,
            remote,
            now,
            can_reply,
            &ip_repr,
            &tcp_repr,
            ip_mtu,
            tsval_generator,
            || tcp_isn(tcp_isn_key, now, local, remote),
            || sockets.alloc_id(),
            || {
                syn_cookies::check_cookie_ack(
                    tcp_cookie_key,
                    now,
                    tsval_generator,
                    local,
                    remote,
                    &tcp_repr,
                )
            },
            &mut half_open_total,
            &mut cookies_rejected,
        );
        self.tcp_half_open_total = half_open_total;
        self.tcp_syn_cookies_rejected = cookies_rejected;

        let listen_unmatched_ack = match outcome {
            listen::ListenIngress::NotMatched => false,
            listen::ListenIngress::Handled(reply) => {
                return reply.map(|(ip, tcp)| Packet::new(ip, IpPayload::Tcp(tcp)));
            }
            listen::ListenIngress::SendCookie { config, hop_limit } => {
                if !self.ingress_can_reply() {
                    return None;
                }
                if !self.tcp_cookie_limiter.try_take(self.now) {
                    self.tcp_syn_cookies_suppressed =
                        self.tcp_syn_cookies_suppressed.wrapping_add(1);
                    return None;
                }
                self.tcp_syn_cookies_sent = self.tcp_syn_cookies_sent.wrapping_add(1);
                let (ip, tcp) = self.cookie_syn_ack(config, hop_limit, local, remote, &tcp_repr);
                return Some(Packet::new(ip, IpPayload::Tcp(tcp)));
            }
            listen::ListenIngress::AcceptOverflow { hop_limit } => {
                self.tcp_accept_overflow = self.tcp_accept_overflow.wrapping_add(1);
                if self.ingress_can_reply() {
                    let (ip, tcp) = tcp::Socket::rst_reply(&ip_repr, &tcp_repr);
                    return Some(Packet::new(ip, IpPayload::Tcp(tcp)));
                }
                let _ = self.queue_abort_rst(Some((
                    local,
                    remote,
                    tcp_repr.ack_number.unwrap_or_default(),
                    tcp_repr.seq_number + tcp_repr.segment_len(),
                    hop_limit,
                )));
                return None;
            }
            listen::ListenIngress::Promote {
                id,
                listener_id,
                from_syn_request,
                params,
            } => {
                let Some(socket) = self
                    .listen_table
                    .try_reserve_accepted()
                    .then(|| Socket::try_new_accepted(self.now, params))
                    .flatten()
                else {
                    self.tcp_passive_alloc_failed = self.tcp_passive_alloc_failed.wrapping_add(1);
                    if !from_syn_request {
                        self.tcp_cookie_restores_dropped =
                            self.tcp_cookie_restores_dropped.wrapping_add(1);
                    }
                    return None;
                };
                if from_syn_request {
                    self.listen_table.remove_syn_request(local, remote);
                } else {
                    self.tcp_syn_cookies_accepted = self.tcp_syn_cookies_accepted.wrapping_add(1);
                }
                let handle = sockets.add(id, socket);
                self.listen_table.push_accepted(TcpAccepted {
                    listener_id,
                    handle,
                    local,
                    remote,
                });
                // Process the completing ACK (plus any piggybacked payload
                // or FIN) on the newly materialized socket immediately.
                return self.process_tcp_on_socket(sockets, handle, &ip_repr, &tcp_repr);
            }
            listen::ListenIngress::UnmatchedAck => true,
        };

        if tcp_repr.control == TcpControl::Rst
            || ip_repr.dst_addr().is_unspecified()
            || ip_repr.src_addr().is_unspecified()
            || !self.ingress_can_reply()
        {
            // Never reply to a TCP RST packet with another TCP RST packet.
            // Never send a TCP RST packet with unspecified addresses.
            return None;
        }
        if !listen_unmatched_ack
            && tcp_repr.control == TcpControl::Syn
            && tcp_repr.ack_number.is_none()
        {
            // Nothing is listening. `ECONNREFUSED` is the honest answer and
            // what applications expect from a closed port.
            self.tcp_syn_rst_unmatched = self.tcp_syn_rst_unmatched.wrapping_add(1);
        }
        // The packet wasn't handled by any connection or listener; send a TCP
        // RST through the reflector's bucket.
        if !self.tcp_rst_limiter.try_take(self.now) {
            self.tcp_rst_suppressed = self.tcp_rst_suppressed.wrapping_add(1);
            return None;
        }
        let (ip, tcp) = tcp::Socket::rst_reply(&ip_repr, &tcp_repr);
        Some(Packet::new(ip, IpPayload::Tcp(tcp)))
    }

    fn process_tcp_on_socket<'frame>(
        &mut self,
        sockets: &mut SocketSet,
        handle: SocketHandle,
        ip_repr: &IpRepr,
        tcp_repr: &TcpRepr<'frame>,
    ) -> Option<Packet<'frame>> {
        let socket = sockets.get_mut::<Socket>(handle);
        let prev_state = socket.state();
        #[cfg(debug_assertions)]
        let prev_demux_key = socket.demux_key();
        let reply = socket.process(self, ip_repr, tcp_repr);
        let new_state = socket.state();
        if socket.is_empty_failed() && self.listen_table.remove_accepted(handle) {
            let crate::socket::Socket::Tcp(mut removed) = sockets.remove(handle) else {
                unreachable!();
            };
            if reply.is_none() {
                let rst = removed.take_abort_rst();
                self.queue_abort_rst(rst);
            }
            return reply.map(|(ip, tcp)| Packet::new(ip, IpPayload::Tcp(tcp)));
        }
        if prev_state != State::TimeWait && new_state == State::TimeWait {
            let tw_reply = if let Some((entry, need_ack)) =
                socket.detach_to_time_wait(u64::from(handle), self.now)
            {
                let ack = reply.or_else(|| {
                    (need_ack && self.ingress_can_reply()).then(|| entry.build_ack(tcp_repr))
                });
                let defer_ack = need_ack && ack.is_none();
                if let Some(slot_idx) = self.time_wait.insert(entry, defer_ack)
                    && need_ack
                    && ack.is_some()
                {
                    self.ingress_reply = IngressReply::TimeWaitAck(slot_idx);
                }
                ack
            } else {
                reply
            };
            sockets.sync_demux(handle);
            return tw_reply.map(|(ip, tcp)| Packet::new(ip, IpPayload::Tcp(tcp)));
        }
        if let Some((_, tcp)) = &reply {
            self.ingress_reply = IngressReply::Tcp(handle, tcp.control, tcp.sack_ranges);
        }
        if prev_state != new_state || prev_state == State::Closed {
            sockets.sync_demux(handle);
        } else {
            #[cfg(debug_assertions)]
            debug_assert_eq!(socket.demux_key(), prev_demux_key);
        }
        reply.map(|(ip, tcp)| Packet::new(ip, IpPayload::Tcp(tcp)))
    }
}

/// The widest 4-tuple: two IPv6 addresses and two ports.
pub(super) const MAX_TUPLE_LEN: usize = 36;

/// RFC 6528's initial sequence number: `ISN = M + F(4-tuple, key)`.
///
/// `M` is a timer, so a connection that reuses a 4-tuple starts ahead of where
/// the last one did and a straggling segment from that one cannot be taken for
/// new data. `F` is a keyed hash, so what a peer learns from the sequence
/// numbers of its own connections is one point of a function it cannot invert,
/// rather than -- as with one generator per interface -- the state behind every
/// other connection's numbers too.
///
/// The key must be unpredictable and per-interface; `M` need not be either, and
/// is the interface's own clock rounded to the RFC's four microseconds.
fn tcp_isn(key: &SipHasher24, now: Instant, local: IpEndpoint, remote: IpEndpoint) -> TcpSeqNumber {
    let mut tuple = [0_u8; MAX_TUPLE_LEN];
    let len = write_tuple(&mut tuple, local, remote);

    // Arithmetic, not a logical, shift: `Instant` is signed, and flooring keeps
    // the timer monotone either side of its origin.
    let m = (now.total_micros() >> 2) as u32;
    TcpSeqNumber(m.wrapping_add(key.hash(&tuple[..len]) as u32) as i32)
}

/// Writes the 4-tuple into `out` -- both addresses in network order, then both
/// ports -- and returns how many bytes that took.
///
/// An IPv4 tuple is twelve bytes and an IPv6 one thirty-six. SipHash mixes the
/// message length in, so the two families cannot hash alike even where their
/// bytes agree.
pub(super) fn write_tuple(
    out: &mut [u8; MAX_TUPLE_LEN],
    local: IpEndpoint,
    remote: IpEndpoint,
) -> usize {
    let mut len = 0;

    for addr in [local.addr, remote.addr] {
        match addr {
            #[cfg(feature = "proto-ipv4")]
            IpAddress::Ipv4(addr) => {
                out[len..len + 4].copy_from_slice(&addr.octets());
                len += 4;
            }
            #[cfg(feature = "proto-ipv6")]
            IpAddress::Ipv6(addr) => {
                out[len..len + 16].copy_from_slice(&addr.octets());
                len += 16;
            }
        }
    }

    out[len..len + 2].copy_from_slice(&local.port.to_be_bytes());
    out[len + 2..len + 4].copy_from_slice(&remote.port.to_be_bytes());
    len + 4
}
