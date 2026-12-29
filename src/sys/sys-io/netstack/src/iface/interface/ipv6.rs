use super::*;

#[cfg(feature = "proto-ipv6-slaac")]
use crate::iface::Route;

/// RFC 4862 § 5.1 / RFC 4861 `RetransTimer` (`DupAddrDetectTransmits = 1`).
#[cfg(feature = "medium-ethernet")]
const DAD_RETRANS_TIMER: Duration = Duration::from_millis(1_000);

/// RFC 4862 Duplicate Address Detection status for an IPv6 address.
#[cfg(feature = "medium-ethernet")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ipv6DadState {
    /// Address is not configured or tracked on the interface.
    Unconfigured,
    /// DAD is in progress; the address must not be used yet.
    Tentative,
    /// Address is assigned to the interface (statically or after passing DAD).
    Assigned,
    /// A conflict was detected during DAD; the address must not be used.
    Duplicate,
}

/// Configuration source claiming an autoconfigured IPv6 address in [`Ipv6Dad`].
#[cfg(feature = "medium-ethernet")]
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AutoconfSource {
    Manual = 0,
    Slaac = 1,
    Dhcpv6 = 2,
}

#[cfg(feature = "medium-ethernet")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DadEntryState {
    ProbePending,
    Waiting { complete_at: Instant },
    Assigned,
    Duplicate,
}

#[cfg(feature = "medium-ethernet")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SourceClaim {
    prefix_len: u8,
    preferred_until: Option<Instant>,
}

#[cfg(feature = "medium-ethernet")]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct DadRemove {
    pub(super) claim_removed: bool,
    pub(super) changes: Ipv6AutoconfChanges,
    pub(super) addr_unassigned: bool,
}

#[cfg(feature = "medium-ethernet")]
#[derive(Debug, Clone, Copy)]
struct DadEntry {
    addr: Ipv6Address,
    state: DadEntryState,
    claims: [Option<SourceClaim>; 3],
    deprecated_observed: bool,
}

#[cfg(feature = "medium-ethernet")]
impl DadEntry {
    fn dad_state(&self) -> Ipv6DadState {
        match self.state {
            DadEntryState::ProbePending | DadEntryState::Waiting { .. } => Ipv6DadState::Tentative,
            DadEntryState::Assigned => Ipv6DadState::Assigned,
            DadEntryState::Duplicate => Ipv6DadState::Duplicate,
        }
    }

    fn is_tentative(&self) -> bool {
        self.dad_state() == Ipv6DadState::Tentative
    }

    fn has_any_claim(&self) -> bool {
        self.claims.iter().any(Option::is_some)
    }

    fn effective_cidr(&self) -> Option<Ipv6Cidr> {
        let prefix_len = self.claims.iter().flatten().map(|c| c.prefix_len).min()?;
        Some(Ipv6Cidr::new(self.addr, prefix_len))
    }

    fn effective_deprecation_at(&self) -> Option<Instant> {
        let mut max_until: Option<Instant> = None;
        for claim in self.claims.iter().flatten() {
            let until = claim.preferred_until?;
            max_until = Some(max_until.map_or(until, |cur| cur.max(until)));
        }
        max_until
    }

    fn is_deprecated_at(&self, now: Instant) -> bool {
        self.state == DadEntryState::Assigned
            && self.effective_deprecation_at().is_some_and(|at| at <= now)
    }

    fn pending_deprecation_at(&self) -> Option<Instant> {
        (self.state == DadEntryState::Assigned && !self.deprecated_observed)
            .then(|| self.effective_deprecation_at())
            .flatten()
    }

    fn sync_after_claim_change(
        &mut self,
        prev_cidr: Option<Ipv6Cidr>,
        prev_deprecated: bool,
        now: Instant,
        ip_addrs: &mut [IpCidr],
    ) -> Ipv6AutoconfChanges {
        let next_cidr = self
            .effective_cidr()
            .expect("active claim yields an effective CIDR");
        let next_deprecated = self.is_deprecated_at(now);
        self.deprecated_observed = next_deprecated;
        if self.state != DadEntryState::Assigned {
            return Ipv6AutoconfChanges::default();
        }
        let cidrs = prev_cidr != Some(next_cidr);
        if cidrs {
            for slot in ip_addrs.iter_mut() {
                if matches!(slot, IpCidr::Ipv6(c) if c.address() == self.addr) {
                    *slot = IpCidr::Ipv6(next_cidr);
                }
            }
        }
        Ipv6AutoconfChanges {
            addrs: false,
            cidrs,
            deprecated: prev_deprecated != next_deprecated,
            routes: false,
        }
    }
}

/// Bounded per-interface RFC 4862 DAD table for autoconfigured IPv6 addresses.
#[cfg(feature = "medium-ethernet")]
pub(super) struct Ipv6Dad {
    entries: alloc::vec::Vec<DadEntry>,
}

#[cfg(feature = "medium-ethernet")]
impl Ipv6Dad {
    pub(super) fn new() -> Self {
        Self {
            entries: alloc::vec::Vec::new(),
        }
    }

    fn find_mut(&mut self, addr: Ipv6Address) -> Option<&mut DadEntry> {
        self.entries.iter_mut().find(|e| e.addr == addr)
    }

    pub(super) fn state(&self, addr: Ipv6Address) -> Option<Ipv6DadState> {
        self.entries
            .iter()
            .find(|e| e.addr == addr)
            .map(DadEntry::dad_state)
    }

    pub(super) fn is_tentative(&self, addr: Ipv6Address) -> bool {
        self.state(addr) == Some(Ipv6DadState::Tentative)
    }

    pub(super) fn has_tentative_solicited_node(&self, addr: Ipv6Address) -> bool {
        self.entries
            .iter()
            .any(|e| e.is_tentative() && addr == e.addr.solicited_node())
    }

    /// Queue `cidr` for `source` in DAD or update `source`'s claim on an
    /// existing non-duplicate entry. Returns `(ok, assigned_changes)`.
    pub(super) fn add(
        &mut self,
        source: AutoconfSource,
        cidr: Ipv6Cidr,
        preferred_until: Option<Instant>,
        now: Instant,
        ip_addrs: &mut [IpCidr],
    ) -> (bool, Ipv6AutoconfChanges) {
        let addr = cidr.address();
        let claim = SourceClaim {
            prefix_len: cidr.prefix_len(),
            preferred_until,
        };
        if let Some(entry) = self.find_mut(addr) {
            if entry.state == DadEntryState::Duplicate {
                return (false, Ipv6AutoconfChanges::default());
            }
            let (prev_cidr, prev_dep) = (entry.effective_cidr(), entry.is_deprecated_at(now));
            entry.claims[source as usize] = Some(claim);
            return (
                true,
                entry.sync_after_claim_change(prev_cidr, prev_dep, now, ip_addrs),
            );
        }
        if self.entries.len() >= crate::config::IFACE_MAX_AUTOCONF_IPV6_ADDRS {
            return (false, Ipv6AutoconfChanges::default());
        }
        let mut claims = [None; 3];
        claims[source as usize] = Some(claim);
        self.entries.push(DadEntry {
            addr,
            state: DadEntryState::ProbePending,
            claims,
            deprecated_observed: false,
        });
        (true, Ipv6AutoconfChanges::default())
    }

    pub(super) fn is_deprecated(&self, addr: Ipv6Address, now: Instant) -> bool {
        self.entries
            .iter()
            .any(|e| e.addr == addr && e.is_deprecated_at(now))
    }

    pub(super) fn remove(
        &mut self,
        source: AutoconfSource,
        addr: Ipv6Address,
        now: Instant,
        ip_addrs: &mut alloc::vec::Vec<IpCidr>,
    ) -> DadRemove {
        let Some(idx) = self.entries.iter().position(|e| e.addr == addr) else {
            return DadRemove::default();
        };
        let (prev_cidr, prev_dep) = (
            self.entries[idx].effective_cidr(),
            self.entries[idx].is_deprecated_at(now),
        );
        if self.entries[idx].claims[source as usize].take().is_none() {
            return DadRemove::default();
        }
        if !self.entries[idx].has_any_claim() {
            let addr_unassigned = self.entries.remove(idx).state == DadEntryState::Assigned;
            let changes = if addr_unassigned {
                ip_addrs.retain(|cidr| !matches!(cidr, IpCidr::Ipv6(c) if c.address() == addr));
                Ipv6AutoconfChanges {
                    addrs: true,
                    cidrs: true,
                    deprecated: true,
                    routes: false,
                }
            } else {
                Ipv6AutoconfChanges::default()
            };
            return DadRemove {
                claim_removed: true,
                changes,
                addr_unassigned,
            };
        }
        let changes = self.entries[idx].sync_after_claim_change(prev_cidr, prev_dep, now, ip_addrs);
        DadRemove {
            claim_removed: true,
            changes,
            addr_unassigned: false,
        }
    }

    pub(super) fn has_unsent_probe(&self) -> bool {
        self.next_unsent().is_some()
    }

    pub(super) fn next_unsent(&self) -> Option<Ipv6Address> {
        self.entries
            .iter()
            .find(|e| e.state == DadEntryState::ProbePending)
            .map(|e| e.addr)
    }

    pub(super) fn mark_probe_sent(&mut self, addr: Ipv6Address, now: Instant) {
        if let Some(e) = self.find_mut(addr)
            && e.state == DadEntryState::ProbePending
        {
            e.state = DadEntryState::Waiting {
                complete_at: now.saturating_add(DAD_RETRANS_TIMER),
            };
        }
    }

    pub(super) fn mark_duplicate_if_tentative(&mut self, addr: Ipv6Address) -> bool {
        if let Some(e) = self.find_mut(addr)
            && e.is_tentative()
        {
            e.state = DadEntryState::Duplicate;
            true
        } else {
            false
        }
    }

    pub(super) fn next_completion(&self) -> Option<Instant> {
        self.entries
            .iter()
            .filter_map(|e| match e.state {
                DadEntryState::Waiting { complete_at } => Some(complete_at),
                _ => None,
            })
            .min()
    }

    pub(super) fn next_deprecation(&self) -> Option<Instant> {
        self.entries
            .iter()
            .filter_map(DadEntry::pending_deprecation_at)
            .min()
    }

    pub(super) fn observe_due_deprecations(&mut self, now: Instant) -> bool {
        let mut observed = false;
        for e in &mut self.entries {
            if !e.deprecated_observed && e.is_deprecated_at(now) {
                e.deprecated_observed = true;
                observed = true;
            }
        }
        observed
    }

    pub(super) fn promote_due(
        &mut self,
        now: Instant,
        ip_addrs: &mut alloc::vec::Vec<IpCidr>,
    ) -> bool {
        let mut promoted = false;
        for e in &mut self.entries {
            if let DadEntryState::Waiting { complete_at } = e.state
                && complete_at <= now
            {
                e.state = DadEntryState::Assigned;
                e.deprecated_observed = e.is_deprecated_at(now);
                if let Some(cidr) = e.effective_cidr()
                    && !ip_addrs
                        .iter()
                        .any(|c| matches!(c, IpCidr::Ipv6(c) if c.address() == e.addr))
                {
                    ip_addrs.push(IpCidr::Ipv6(cidr));
                }
                promoted = true;
            }
        }
        promoted
    }

    pub(super) fn reconcile_ip_addrs(&mut self, ip_addrs: &[IpCidr]) {
        self.entries.retain(|e| {
            let present = ip_addrs
                .iter()
                .any(|c| matches!(c, IpCidr::Ipv6(c) if c.address() == e.addr));
            (e.state == DadEntryState::Assigned) == present
        });
    }
}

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

        if let Some(tx_token) = device.transmit(self.inner.now)
            && self
                .inner
                .dispatch_ipv6_frag(tx_token, &mut self.fragmenter)
                .is_ok()
        {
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
    pub(super) fn dispatch_ipv6_frag<Tx: TxToken>(
        &mut self,
        tx_token: Tx,
        frag: &mut Fragmenter,
    ) -> Result<(), DispatchError> {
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

        tx_token
            .try_consume(tx_len, |mut tx_buffer| {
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
            })
            .ok_or(DispatchError::TxBufferExhausted)?;
        frag.sent_bytes += payload_len;
        self.ip_packet_stats.ipv6_fragments_tx =
            self.ip_packet_stats.ipv6_fragments_tx.wrapping_add(1);
        Ok(())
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
    /// Query whether `addr` is a deprecated autoconfigured IPv6 address.
    pub(crate) fn is_ipv6_addr_deprecated(&self, addr: Ipv6Address) -> bool {
        #[cfg(feature = "medium-ethernet")]
        {
            self.ipv6_dad.is_deprecated(addr, self.now)
        }
        #[cfg(not(feature = "medium-ethernet"))]
        {
            let _ = addr;
            false
        }
    }

    /// Latest RA `M`/`O` flags observed on this interface.
    #[cfg(feature = "proto-ipv6-slaac")]
    #[allow(dead_code)]
    pub(crate) fn slaac_router_flags(&self) -> NdiscRouterFlags {
        if self.slaac_enabled {
            self.slaac.router_flags()
        } else {
            NdiscRouterFlags::empty()
        }
    }

    /// Return the IPv6 address that is a candidate source address for the given destination
    /// address, based on RFC 6724 § 5 (Rules 1 -> 2 -> 3 -> 8, lexicographically).
    ///
    /// # Panics
    /// This function panics if the destination address is unspecified.
    #[allow(unused)]
    pub(crate) fn get_source_address_ipv6(&self, dst_addr: &Ipv6Address) -> Ipv6Address {
        assert!(!dst_addr.is_unspecified());

        if dst_addr.is_loopback() {
            return Ipv6Address::LOCALHOST;
        }

        let mut best = None;

        for cidr in self.ip_addrs.iter().filter_map(|a| match a {
            IpCidr::Ipv6(cidr) => Some(cidr),
            #[allow(unreachable_patterns)]
            _ => None,
        }) {
            let src = cidr.address();
            if !src.x_is_unicast() || src.is_loopback() {
                continue;
            }

            let rank = ipv6_source_rank(
                src,
                cidr.prefix_len(),
                self.is_ipv6_addr_deprecated(src),
                *dst_addr,
            );
            if best.is_none_or(|(_, best_rank)| rank > best_rank) {
                best = Some((src, rank));
            }
        }

        best.map_or(Ipv6Address::LOCALHOST, |(addr, _)| addr)
    }

    /// Select a scope-safe RFC 6724 § 4–§ 5 IPv6 source address on this
    /// interface for `dst_addr`, returning `None` when no eligible source is
    /// assigned.
    #[allow(unused)]
    pub(crate) fn select_source_address_ipv6(&self, dst_addr: &Ipv6Address) -> Option<Ipv6Address> {
        if dst_addr.is_unspecified() || (dst_addr.is_loopback() && !self.loopback) {
            return None;
        }
        let dst_is_link_local = dst_addr.is_unicast_link_local()
            || (dst_addr.is_multicast() && dst_addr.x_multicast_scope() <= 0x02);
        let mut best = None;

        for cidr in self.ip_addrs.iter().filter_map(|a| match a {
            IpCidr::Ipv6(cidr) => Some(cidr),
            #[allow(unreachable_patterns)]
            _ => None,
        }) {
            let src = cidr.address();
            if !src.x_is_unicast()
                || (src.is_loopback() && !(self.loopback && dst_addr.is_loopback()))
                || src.is_unicast_link_local() != dst_is_link_local
            {
                continue;
            }

            let rank = ipv6_source_rank(
                src,
                cidr.prefix_len(),
                self.is_ipv6_addr_deprecated(src),
                *dst_addr,
            );
            if best.is_none_or(|(_, best_rank)| rank > best_rank) {
                best = Some((src, rank));
            }
        }

        best.map(|(addr, _)| addr)
    }

    /// Determine if the given `Ipv6Address` is the solicited node
    /// multicast address for an assigned or tentative IPv6 address on the interface.
    /// See [RFC 4291 § 2.7.1] for more details.
    ///
    /// [RFC 4291 § 2.7.1]: https://tools.ietf.org/html/rfc4291#section-2.7.1
    pub fn has_solicited_node(&self, addr: Ipv6Address) -> bool {
        if !addr.is_solicited_node_multicast() {
            return false;
        }
        let in_assigned = self.ip_addrs.iter().any(|cidr| match *cidr {
            IpCidr::Ipv6(cidr)
                if cidr.address().x_is_unicast() && !cidr.address().is_loopback() =>
            {
                addr == cidr.address().solicited_node()
            }
            _ => false,
        });
        if in_assigned {
            return true;
        }
        #[cfg(feature = "medium-ethernet")]
        {
            self.ipv6_dad.has_tentative_solicited_node(addr)
        }
        #[cfg(not(feature = "medium-ethernet"))]
        {
            false
        }
    }

    #[cfg(feature = "medium-ethernet")]
    pub(super) fn has_assigned_ipv6_addr(&self, addr: Ipv6Address) -> bool {
        self.ip_addrs
            .iter()
            .any(|cidr| matches!(cidr, IpCidr::Ipv6(c) if c.address() == addr))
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
    #[cfg(any(feature = "proto-ipv6-slaac", feature = "socket-dhcpv6"))]
    pub(crate) fn link_local_ipv6_address(&self) -> Option<Ipv6Address> {
        self.ip_addrs.iter().find_map(|addr| match *addr {
            #[cfg(feature = "proto-ipv4")]
            IpCidr::Ipv4(_) => None,
            #[cfg(feature = "proto-ipv6")]
            IpCidr::Ipv6(cidr) => {
                let addr = cidr.address();
                if addr.is_unicast_link_local() {
                    Some(addr)
                } else {
                    None
                }
            }
        })
    }

    #[cfg(feature = "medium-ethernet")]
    pub(crate) fn add_autoconf_ipv6_cidr(
        &mut self,
        source: AutoconfSource,
        cidr: Ipv6Cidr,
        preferred_until: Option<Instant>,
    ) -> (bool, bool) {
        let addr = cidr.address();
        if !ipv6_dad_eligible(&self.caps) || !addr.x_is_unicast() || addr.is_loopback() {
            return (false, false);
        }
        if self.ipv6_dad.state(addr).is_none() && self.has_assigned_ipv6_addr(addr) {
            return (true, false);
        }
        let (ok, changes) =
            self.ipv6_dad
                .add(source, cidr, preferred_until, self.now, &mut self.ip_addrs);
        let changed = changes != Ipv6AutoconfChanges::default();
        if changed {
            self.ipv6_autoconf_changes.merge(changes);
            self.mark_neighbor_learned();
        }
        (ok, changed)
    }

    #[cfg(feature = "medium-ethernet")]
    pub(crate) fn remove_autoconf_ipv6_addr(
        &mut self,
        source: AutoconfSource,
        addr: Ipv6Address,
    ) -> DadRemove {
        let res = self
            .ipv6_dad
            .remove(source, addr, self.now, &mut self.ip_addrs);
        self.ipv6_autoconf_changes.merge(res.changes);
        if res.addr_unassigned {
            self.addr_unassigned = true;
        }
        if res.claim_removed {
            self.mark_neighbor_learned();
        }
        res
    }

    #[cfg(feature = "medium-ethernet")]
    pub(crate) fn ipv6_dad_state(&self, addr: Ipv6Address) -> Ipv6DadState {
        if let Some(state) = self.ipv6_dad.state(addr) {
            return state;
        }
        if self.has_assigned_ipv6_addr(addr) {
            Ipv6DadState::Assigned
        } else {
            Ipv6DadState::Unconfigured
        }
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

        if ipv6_repr.src_addr.is_unspecified() {
            // RFC 4862 § 5.4: accept `::` only for unfragmented NDISC DAD probes
            // addressed to a joined solicited-node multicast group.
            #[cfg(feature = "medium-ethernet")]
            if matches!(self.caps.medium, Medium::Ethernet)
                && ipv6_repr.next_header == IpProtocol::Icmpv6
                && ipv6_repr.hop_limit == 0xff
                && ipv6_repr.dst_addr.is_solicited_node_multicast()
                && self.has_solicited_node(ipv6_repr.dst_addr)
            {
                return self.process_icmpv6(
                    sockets,
                    source_hardware_addr,
                    ipv6_repr,
                    ipv6_packet.payload(),
                );
            }
            net_debug!("unspecified source address");
            return None;
        }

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

        #[cfg(feature = "medium-ethernet")]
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
            source_hardware_addr,
            ipv6_repr,
            next_header,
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
        source_hardware_addr: HardwareAddress,
        ipv6_repr: Ipv6Repr,
        nxt_hdr: IpProtocol,
        ip_payload: &'frame [u8],
    ) -> Option<Packet<'frame>> {
        match nxt_hdr {
            IpProtocol::Icmpv6 => {
                self.process_icmpv6(sockets, source_hardware_addr, ipv6_repr, ip_payload)
            }

            #[cfg(any(feature = "socket-udp", feature = "socket-dhcpv6"))]
            IpProtocol::Udp => {
                #[cfg(feature = "socket-dhcpv6")]
                if matches!(self.caps.medium, Medium::Ethernet)
                    && ipv6_repr.dst_addr.x_is_unicast()
                    && let Ok(udp_packet) = UdpPacket::new_checked(ip_payload)
                    && udp_packet.src_port() == DHCPV6_SERVER_PORT
                    && udp_packet.dst_port() == DHCPV6_CLIENT_PORT
                    && let Some(dhcp_socket) = sockets
                        .items_mut()
                        .find_map(|i| crate::socket::dhcpv6::Socket::downcast_mut(&mut i.socket))
                {
                    let checksum_caps = self.caps.checksum.rx_vouched(meta.l4_csum_vouched);
                    match UdpRepr::parse(
                        &udp_packet,
                        &ipv6_repr.src_addr.into(),
                        &ipv6_repr.dst_addr.into(),
                        &checksum_caps,
                    ) {
                        Ok(udp_repr) => {
                            dhcp_socket.process(self, &ipv6_repr, &udp_repr, udp_packet.payload());
                        }
                        Err(_) => {
                            if checksum_caps.udp.rx()
                                && !udp_packet.verify_checksum(
                                    &ipv6_repr.src_addr.into(),
                                    &ipv6_repr.dst_addr.into(),
                                )
                            {
                                self.rx_csum_failed = self.rx_csum_failed.wrapping_add(1);
                            }
                            net_trace!("iface: malformed dhcpv6 udp packet");
                        }
                    }
                    return None;
                }
                #[cfg(feature = "socket-udp")]
                {
                    self.process_udp(sockets, meta, ipv6_repr.into(), ip_payload)
                }
                #[cfg(not(feature = "socket-udp"))]
                {
                    let _ = (sockets, meta);
                    None
                }
            }

            #[cfg(feature = "socket-tcp")]
            IpProtocol::Tcp => self.process_tcp(sockets, meta, ipv6_repr.into(), ip_payload),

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
        #[allow(unused_variables)] source_hardware_addr: HardwareAddress,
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

        if ip_repr.src_addr.is_unspecified() {
            #[cfg(feature = "medium-ethernet")]
            if matches!(self.caps.medium, Medium::Ethernet)
                && ip_repr.hop_limit == 0xff
                && let Icmpv6Repr::Ndisc(repr @ NdiscRepr::NeighborSolicit { .. }) = icmp_repr
            {
                return self.process_ndisc(source_hardware_addr, ip_repr, repr);
            }
            return None;
        }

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
            #[cfg(feature = "medium-ethernet")]
            Icmpv6Repr::Ndisc(repr) if ip_repr.hop_limit == 0xff => match self.caps.medium {
                Medium::Ethernet => self.process_ndisc(source_hardware_addr, ip_repr, repr),
                #[cfg(feature = "medium-ip")]
                Medium::Ip => None,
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

    #[cfg(feature = "medium-ethernet")]
    fn mark_dad_duplicate(&mut self, addr: Ipv6Address) -> bool {
        if self.ipv6_dad.mark_duplicate_if_tentative(addr) {
            #[cfg(feature = "proto-ipv6-slaac")]
            {
                self.slaac_updated = self.now;
            }
            self.mark_neighbor_learned();
            true
        } else {
            false
        }
    }

    #[cfg(feature = "medium-ethernet")]
    fn parse_unicast_lladdr(
        &self,
        raw: Option<RawHardwareAddress>,
    ) -> Option<Option<HardwareAddress>> {
        match raw {
            Some(raw) => {
                let parsed = raw.parse(self.caps.medium).ok()?;
                parsed.is_unicast().then_some(Some(parsed))
            }
            None => Some(None),
        }
    }

    #[cfg(feature = "medium-ethernet")]
    fn neighbor_advert_reply<'frame>(
        &self,
        flags: NdiscNeighborFlags,
        target_addr: Ipv6Address,
        dst_addr: Ipv6Address,
    ) -> Packet<'frame> {
        let advert = Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
            flags,
            target_addr,
            lladdr: Some(self.hardware_addr.into()),
        });
        Packet::new_ipv6(
            Ipv6Repr {
                src_addr: target_addr,
                dst_addr,
                next_header: IpProtocol::Icmpv6,
                hop_limit: 0xff,
                payload_len: advert.buffer_len(),
            },
            IpPayload::Icmpv6(advert),
        )
    }

    #[cfg(feature = "medium-ethernet")]
    pub(super) fn process_ndisc<'frame>(
        &mut self,
        source_hardware_addr: HardwareAddress,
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

                let parsed_lladdr = self.parse_unicast_lladdr(lladdr)?;

                // RFC 4862 § 5.4.4: any non-self NA for a tentative address marks it duplicate.
                if source_hardware_addr != self.hardware_addr
                    && parsed_lladdr != Some(self.hardware_addr)
                {
                    self.mark_dad_duplicate(target_addr);
                }

                if let Some(lladdr) = parsed_lladdr {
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
            } => {
                if !target_addr.x_is_unicast() {
                    return None;
                }

                if ip_repr.src_addr.is_unspecified() {
                    // RFC 4861 § 7.1.1: DAD NS must omit SLLA and target `target.solicited_node()`.
                    if lladdr.is_some()
                        || ip_repr.dst_addr != target_addr.solicited_node()
                        || source_hardware_addr == self.hardware_addr
                        || target_addr.is_loopback()
                    {
                        return None;
                    }
                    // RFC 4862 § 5.4.3: simultaneous DAD conflict; send no NA.
                    if self.mark_dad_duplicate(target_addr) {
                        return None;
                    }
                    // RFC 4861 § 7.2.4: defend any assigned address (static or post-DAD).
                    return self.has_assigned_ipv6_addr(target_addr).then(|| {
                        self.neighbor_advert_reply(
                            NdiscNeighborFlags::OVERRIDE,
                            target_addr,
                            IPV6_LINK_LOCAL_ALL_NODES,
                        )
                    });
                }

                let parsed_lladdr = self.parse_unicast_lladdr(lladdr)?;
                if !(ip_repr.dst_addr == target_addr
                    || ip_repr.dst_addr == target_addr.solicited_node())
                    || self.ipv6_dad.is_tentative(target_addr)
                    || !self.has_ip_addr(target_addr)
                {
                    return None;
                }

                if let Some(lladdr) = parsed_lladdr {
                    // A solicitation is the IPv6 counterpart of an ARP request:
                    // unsolicited, so it may not displace a cached neighbor.
                    self.fill_neighbor_unsolicited(ip_repr.src_addr.into(), lladdr, self.now);
                }

                Some(self.neighbor_advert_reply(
                    NdiscNeighborFlags::SOLICITED | NdiscNeighborFlags::OVERRIDE,
                    target_addr,
                    ip_repr.src_addr,
                ))
            }
            #[cfg(feature = "proto-ipv6-slaac")]
            NdiscRepr::RouterAdvert {
                hop_limit: _,
                flags,
                router_lifetime,
                reachable_time: _,
                retrans_time: _,
                lladdr: _,
                mtu: _,
                prefix_info,
            } if self.slaac_enabled => {
                if ip_repr.src_addr.is_unicast_link_local()
                    && (ip_repr.dst_addr == IPV6_LINK_LOCAL_ALL_NODES
                        || ip_repr.dst_addr.is_unicast_link_local())
                    && ip_repr.hop_limit == 255
                {
                    self.slaac.process_advertisement(
                        &ip_repr.src_addr,
                        flags,
                        router_lifetime,
                        &prefix_info,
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
        // RFC 4443 § 2.4(e): never reply to unspecified or multicast sources.
        if !ipv6_repr.src_addr.x_is_unicast() {
            return None;
        }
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
}

impl Interface {
    /// Queue an autoconfigured IPv6 CIDR (link-local, SLAAC, or DHCPv6) for
    /// RFC 4862 Duplicate Address Detection on an Ethernet interface.
    ///
    /// The address stays tentative (absent from [`Interface::ip_addrs`]) until
    /// its Neighbor Solicitation probe goes unanswered for 1 second. Returns
    /// `false` if the interface is ineligible, the address is invalid or
    /// already marked [`Ipv6DadState::Duplicate`], or the bounded DAD table is
    /// full.
    #[cfg(feature = "medium-ethernet")]
    pub fn add_autoconf_ipv6_cidr(&mut self, cidr: Ipv6Cidr) -> bool {
        self.inner
            .add_autoconf_ipv6_cidr(AutoconfSource::Manual, cidr, None)
            .0
    }

    /// Withdraw an autoconfigured IPv6 address from DAD tracking and, if
    /// already assigned, from [`Interface::ip_addrs`]. Static addresses are not
    /// affected. Returns `true` if a tracked entry was removed.
    #[cfg(feature = "medium-ethernet")]
    pub fn remove_autoconf_ipv6_addr(&mut self, addr: Ipv6Address) -> bool {
        let res = self
            .inner
            .remove_autoconf_ipv6_addr(AutoconfSource::Manual, addr);
        if self.inner.take_addr_unassigned() {
            self.reset_stale_fragmenter();
        }
        res.claim_removed
    }

    /// Query the RFC 4862 DAD status of `addr` on this interface.
    #[cfg(feature = "medium-ethernet")]
    pub fn ipv6_dad_state(&self, addr: Ipv6Address) -> Ipv6DadState {
        self.inner.ipv6_dad_state(addr)
    }

    /// Transmit pending RFC 4862 DAD Neighbor Solicitations (`src = ::`, no SLLA).
    #[cfg(feature = "medium-ethernet")]
    pub(super) fn ndisc_dad_egress(&mut self, device: &mut (impl Device + ?Sized)) -> bool {
        let mut sent_any = false;
        while let Some(target_addr) = self.inner.ipv6_dad.next_unsent() {
            let Some(tx_token) = device.transmit(self.inner.now) else {
                net_debug!("failed to transmit DAD Neighbor Solicitation: device exhausted");
                break;
            };
            let solicit = Icmpv6Repr::Ndisc(NdiscRepr::NeighborSolicit {
                target_addr,
                lladdr: None,
            });
            let packet = Packet::new_ipv6(
                Ipv6Repr {
                    src_addr: Ipv6Address::UNSPECIFIED,
                    dst_addr: target_addr.solicited_node(),
                    next_header: IpProtocol::Icmpv6,
                    payload_len: solicit.buffer_len(),
                    hop_limit: 0xff,
                },
                IpPayload::Icmpv6(solicit),
            );
            match self.inner.dispatch_ip(
                tx_token,
                PacketMeta::default(),
                packet,
                &mut self.fragmenter,
            ) {
                Ok(()) => {
                    self.inner
                        .ipv6_dad
                        .mark_probe_sent(target_addr, self.inner.now);
                    sent_any = true;
                }
                Err(err) => {
                    Self::record_socketless_dispatch_error(&mut self.inner.ip_packet_stats, err);
                    break;
                }
            }
        }
        sent_any
    }

    /// Promote tentative DAD entries whose `RetransTimer` has elapsed without conflict.
    #[cfg(feature = "medium-ethernet")]
    pub(super) fn poll_dad_maintenance(&mut self, timestamp: Instant) {
        if self
            .inner
            .ipv6_dad
            .promote_due(timestamp, &mut self.inner.ip_addrs)
        {
            #[cfg(feature = "proto-ipv6-slaac")]
            {
                self.inner.slaac_updated = timestamp;
            }
            self.inner.ipv6_autoconf_changes.merge(Ipv6AutoconfChanges {
                addrs: true,
                cidrs: true,
                deprecated: true,
                routes: false,
            });
            self.inner.mark_neighbor_learned();
        }
    }

    /// Query whether `addr` is a deprecated autoconfigured IPv6 address.
    pub fn is_ipv6_addr_deprecated(&self, addr: Ipv6Address) -> bool {
        self.inner.is_ipv6_addr_deprecated(addr)
    }

    /// Return the latest Router Advertisement `M`/`O` flags observed on this interface.
    #[cfg(feature = "proto-ipv6-slaac")]
    pub fn slaac_router_flags(&self) -> NdiscRouterFlags {
        self.inner.slaac_router_flags()
    }

    /// Iterate currently active `L=1` on-link IPv6 prefixes learned from Router Advertisements.
    #[cfg(feature = "proto-ipv6-slaac")]
    pub fn slaac_on_link_prefixes(&self) -> impl Iterator<Item = Ipv6Cidr> + '_ {
        let now = self.inner.now;
        let enabled = self.inner.slaac_enabled;
        self.inner
            .slaac
            .on_link_prefixes(now)
            .filter(move |_| enabled)
    }

    /// Synchronize the slaac address and router state with the interface state.
    #[cfg(feature = "proto-ipv6-slaac")]
    pub(super) fn sync_slaac_state(&mut self, timestamp: Instant) {
        let required_addresses: alloc::vec::Vec<_> = self
            .inner
            .slaac
            .prefix()
            .iter()
            .filter_map(|(prefix, prefixinfo)| {
                if prefixinfo.is_valid(timestamp) {
                    let addr = Ipv6Address::from_link_prefix(prefix, self.inner.hardware_addr())?;
                    // RFC 5942 § 4: L=1 installs /64; L=0 installs /128 so peers are not assumed on-link.
                    let prefix_len = if self.inner.slaac.has_on_link_prefix(prefix, timestamp) {
                        64
                    } else {
                        128
                    };
                    Some((
                        Ipv6Cidr::new(addr, prefix_len),
                        prefixinfo.preferred_until(),
                    ))
                } else {
                    None
                }
            })
            .collect();
        let removed_addresses: alloc::vec::Vec<_> = self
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

        let mut addrs_changed = false;
        for cidr in removed_addresses {
            let res = self
                .inner
                .remove_autoconf_ipv6_addr(AutoconfSource::Slaac, cidr.address());
            addrs_changed |= res.changes != Ipv6AutoconfChanges::default();
        }
        if self.inner.take_addr_unassigned() {
            self.reset_stale_fragmenter();
        }

        for (cidr, preferred_until) in required_addresses {
            let (_, changed) =
                self.inner
                    .add_autoconf_ipv6_cidr(AutoconfSource::Slaac, cidr, preferred_until);
            addrs_changed |= changed;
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

        if self.inner.slaac.has_on_link_change(timestamp) {
            self.inner.ipv6_autoconf_changes.routes = true;
        }
        let meta_changed = self.inner.slaac.has_meta_change(timestamp);
        if addrs_changed || routes_changed || meta_changed {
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
    ///
    /// Returns `false` if a due solicitation was blocked by TX exhaustion.
    #[cfg(feature = "proto-ipv6-slaac")]
    pub(super) fn ndisc_rs_egress(&mut self, device: &mut (impl Device + ?Sized)) -> bool {
        if !self.inner.slaac.rs_required(self.inner.now) {
            return true;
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
            return false;
        };
        match self.inner.dispatch_ip(
            tx_token,
            PacketMeta::default(),
            packet,
            &mut self.fragmenter,
        ) {
            Ok(()) => {
                self.inner.slaac.rs_sent(self.inner.now);
                true
            }
            Err(DispatchError::TxBufferExhausted) => {
                Self::record_socketless_dispatch_error(
                    &mut self.inner.ip_packet_stats,
                    DispatchError::TxBufferExhausted,
                );
                false
            }
            Err(err) => {
                Self::record_socketless_dispatch_error(&mut self.inner.ip_packet_stats, err);
                true
            }
        }
    }
}
