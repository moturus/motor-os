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

        // The exact tuple outranks everything: a segment matching a live
        // connection reaches that connection (RFC 5961 challenge handling),
        // never a listener sharing the port. The index is authoritative:
        // a miss means no socket holds this tuple.
        let local = IpEndpoint::new(ip_repr.dst_addr(), tcp_repr.dst_port);
        let remote = IpEndpoint::new(ip_repr.src_addr(), tcp_repr.src_port);
        let mut taker = sockets.tcp_tuple(local, remote);
        if taker.is_none()
            && let Some(reply) =
                self.time_wait
                    .process(local, remote, self.now, self.ingress_can_reply(), &tcp_repr)
        {
            return reply.map(|(ip, tcp)| Packet::new(ip, IpPayload::Tcp(tcp)));
        }

        // 3. Per-interface ListenTable (existing SynRequests + registered
        // listeners with seamless SYN-cookie overflow).
        let mut listen_unmatched_ack = false;
        if taker.is_none() {
            let now = self.now;
            let can_reply = self.ingress_can_reply();
            let ip_mtu = self.ip_mtu_for(remote.addr);
            let tsval_generator = self.tsval_generator;
            let tcp_isn_key = &self.tcp_isn_key;
            let tcp_cookie_key = &self.tcp_cookie_key;
            let mut half_open_total = self.tcp_half_open_total;
            let mut cookies_rejected = self.tcp_syn_cookies_rejected;
            let mut cookie_restores_dropped = self.tcp_cookie_restores_dropped;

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
                    let ack = tcp_repr.ack_number?;
                    let client_isn = tcp_repr.seq_number - 1;
                    let remote_mss = syn_cookies::verify(
                        tcp_cookie_key,
                        local,
                        remote,
                        client_isn,
                        syn_cookies::counter(now),
                        ack - 1,
                    )?;
                    let echo = match tcp_repr.timestamp {
                        Some(ts) => Some((
                            syn_cookies::validate_tsecr(ts.tsecr, (tsval_generator?)())?,
                            ts.tsval,
                        )),
                        None => None,
                    };
                    Some(crate::socket::tcp::TcpCookieRestore {
                        local,
                        remote,
                        rcv_nxt: tcp_repr.seq_number,
                        snd_nxt: ack,
                        remote_mss,
                        remote_window: tcp_repr.window_len,
                        peer_wscale: echo.as_ref().and_then(|(e, _)| e.peer_wscale),
                        peer_sack: echo.as_ref().is_some_and(|(e, _)| e.peer_sack),
                        peer_tsval: echo.map(|(_, tsval)| tsval),
                    })
                },
                &mut half_open_total,
                &mut cookies_rejected,
                &mut cookie_restores_dropped,
            );
            self.tcp_half_open_total = half_open_total;
            self.tcp_syn_cookies_rejected = cookies_rejected;
            self.tcp_cookie_restores_dropped = cookie_restores_dropped;

            match outcome {
                listen::ListenIngress::NotMatched => {}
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
                    let (ip, tcp) =
                        self.cookie_syn_ack(config, hop_limit, local, remote, &tcp_repr);
                    return Some(Packet::new(ip, IpPayload::Tcp(tcp)));
                }
                listen::ListenIngress::Promote {
                    id,
                    listener_id,
                    from_syn_request,
                    params,
                } => {
                    let Some(socket) = Socket::try_new_accepted(self.now, params) else {
                        if !from_syn_request {
                            self.tcp_cookie_restores_dropped =
                                self.tcp_cookie_restores_dropped.wrapping_add(1);
                        }
                        return None;
                    };
                    if from_syn_request {
                        self.listen_table.remove_syn_request(local, remote);
                    } else {
                        self.tcp_syn_cookies_accepted =
                            self.tcp_syn_cookies_accepted.wrapping_add(1);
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
                listen::ListenIngress::UnmatchedAck => {
                    listen_unmatched_ack = true;
                }
            }
        }
        // What no connection claims may reach a legacy Listen socket -- but only
        // what a Listen socket would accept: nothing carrying an ACK and no RST.
        if !listen_unmatched_ack
            && taker.is_none()
            && tcp_repr.ack_number.is_none()
            && tcp_repr.control != TcpControl::Rst
        {
            taker = sockets.tcp_listener(local);
        }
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
        // Find, then process: the accepting socket's identity can change
        // under `process()` (a listener taking a SYN, an RST emptying a
        // connection), so its recorded demux key is re-derived after.
        if let Some(handle) = taker {
            return self.process_tcp_on_socket(sockets, handle, &ip_repr, &tcp_repr);
        }

        if tcp_repr.control == TcpControl::Rst
            || ip_repr.dst_addr().is_unspecified()
            || ip_repr.src_addr().is_unspecified()
        {
            // Never reply to a TCP RST packet with another TCP RST packet.
            // Never send a TCP RST packet with unspecified addresses.
            None
        } else {
            // A connection request no socket took: nothing is listening, or
            // every listening socket is already spoken for. The two answers
            // differ, and only the second is a backlog running out.
            let endpoint = IpEndpoint::new(ip_repr.dst_addr(), tcp_repr.dst_port);
            if !listen_unmatched_ack
                && tcp_repr.control == TcpControl::Syn
                && tcp_repr.ack_number.is_none()
            {
                // At the half-open cap the listener runs on SYN cookies: the
                // request is answered without a socket, and the completing
                // ACK will prove it came through here. The mode table
                // outranks the socket walk below -- under a long flood every
                // socket carrying the listen endpoint can expire, while the
                // table is owned by the listener's admission.
                if let Some(config) = self.syn_cookie_config(&endpoint) {
                    if !self.ingress_can_reply() {
                        return None;
                    }
                    // Past the bucket's rate the request is dropped for the
                    // peer to retransmit -- the pre-cookie behavior, not the
                    // reset below, which would refuse a service that is
                    // merely flooded.
                    if !self.tcp_cookie_limiter.try_take(self.now) {
                        self.tcp_syn_cookies_suppressed =
                            self.tcp_syn_cookies_suppressed.wrapping_add(1);
                        return None;
                    }
                    self.tcp_syn_cookies_sent = self.tcp_syn_cookies_sent.wrapping_add(1);
                    let remote = IpEndpoint::new(ip_repr.src_addr(), tcp_repr.src_port);
                    let (ip, tcp) = self.cookie_syn_ack(config, 64, endpoint, remote, &tcp_repr);
                    return Some(Packet::new(ip, IpPayload::Tcp(tcp)));
                }
                if listener_owns(sockets, &endpoint) {
                    // A reset is terminal -- the peer gets `ECONNREFUSED` for a
                    // service that is running and merely busy -- while a dropped
                    // SYN is retransmitted, by which time the pool it drained
                    // has been replenished and deepened. Recorded so the
                    // listener can be deepened rather than left to lose the
                    // next burst too.
                    self.tcp_syn_backlog_dropped = self.tcp_syn_backlog_dropped.wrapping_add(1);
                    if !self.tcp_backlog_endpoints.contains(&endpoint)
                        && self.tcp_backlog_endpoints.len() < MAX_BACKLOG_ENDPOINTS
                    {
                        self.tcp_backlog_endpoints.push(endpoint);
                    }
                    return None;
                }
                if !self.ingress_can_reply() {
                    return None;
                }
                // Nothing is listening. `ECONNREFUSED` is the honest answer and
                // what applications expect from a closed port, so this one
                // keeps its reset.
                self.tcp_syn_rst_unmatched = self.tcp_syn_rst_unmatched.wrapping_add(1);
            } else if !listen_unmatched_ack
                && tcp_repr.ack_number.is_some()
                && tcp_repr.control != TcpControl::Syn
                && self.syn_cookie_verifies(&endpoint)
            {
                // Possibly the completing ACK of a stateless handshake. Only
                // endpoints that minted recently are checked, so a prober
                // cannot grind the cookie hash against an idle listener.
                if let Some(restore) = self.check_cookie_ack(&ip_repr, &tcp_repr) {
                    if self.tcp_cookie_restores.iter().any(|pending| {
                        pending.local == restore.local && pending.remote == restore.remote
                    }) {
                        return None;
                    }
                    if self.tcp_cookie_restores.len() < MAX_COOKIE_RESTORES {
                        self.tcp_cookie_restores.push(restore);
                    } else {
                        // The peer retransmits into a drained queue later;
                        // a reset would kill its established connection.
                        self.tcp_cookie_restores_dropped =
                            self.tcp_cookie_restores_dropped.wrapping_add(1);
                    }
                    return None;
                }
                self.tcp_syn_cookies_rejected = self.tcp_syn_cookies_rejected.wrapping_add(1);
            }
            if !self.ingress_can_reply() {
                return None;
            }
            // The packet wasn't handled by a socket, send a TCP RST packet --
            // through the reflector's bucket, because each of these is one
            // reply per unsolicited segment and the segment's source address
            // is whatever its sender wrote.
            if !self.tcp_rst_limiter.try_take(self.now) {
                self.tcp_rst_suppressed = self.tcp_rst_suppressed.wrapping_add(1);
                return None;
            }
            let (ip, tcp) = tcp::Socket::rst_reply(&ip_repr, &tcp_repr);
            Some(Packet::new(ip, IpPayload::Tcp(tcp)))
        }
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
        let reply = socket.process(self, ip_repr, tcp_repr);
        if prev_state == State::Listen && socket.state() == State::SynReceived {
            self.tcp_half_open_total = self.tcp_half_open_total.wrapping_add(1);
        }
        if prev_state != State::TimeWait && socket.state() == State::TimeWait {
            let tw_reply = if let Some((mut entry, need_ack)) =
                socket.detach_to_time_wait(u64::from(handle), self.now)
            {
                let ack = reply.or_else(|| {
                    (need_ack && self.ingress_can_reply()).then(|| entry.build_ack(tcp_repr))
                });
                if need_ack && ack.is_none() {
                    entry.pending_ack = true;
                }
                self.time_wait.insert(entry);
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
        sockets.sync_demux(handle);
        reply.map(|(ip, tcp)| Packet::new(ip, IpPayload::Tcp(tcp)))
    }
}

/// Whether a listener still owns `endpoint`, even with no socket left in
/// `Listen` for it.
///
/// `listen_endpoint` is set by [`Socket::listen`] and survives into every state
/// a socket that took a SYN moves through; [`Socket::connect`] resets it, so an
/// outbound connection's local port never answers here. A socket whose listen
/// endpoint would have accepted this request is therefore proof that a listener
/// is there and out of sockets, which is the one case where a reset is the
/// wrong answer. Walked only for a request nothing took, never on the data path.
fn listener_owns(sockets: &SocketSet, endpoint: &IpEndpoint) -> bool {
    sockets
        .items()
        .filter_map(|i| Socket::downcast(&i.socket))
        .any(|socket| {
            let listen = socket.listen_endpoint();
            listen.port != 0
                && listen.port == endpoint.port
                && listen.addr.is_none_or(|addr| addr == endpoint.addr)
        })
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
