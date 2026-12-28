// RFC 9915 (DHCPv6) and RFC 3646 (DNS Recursive Name Server option) wire format.

use byteorder::{ByteOrder, NetworkEndian};
use core::fmt;

use super::{Error, Result};
#[cfg(feature = "medium-ethernet")]
use crate::wire::EthernetAddress;
use crate::wire::{Ipv6Address, Ipv6AddressExt};

pub const CLIENT_PORT: u16 = 546;
pub const SERVER_PORT: u16 = 547;
pub const ALL_DHCP_RELAY_AGENTS_AND_SERVERS: Ipv6Address =
    Ipv6Address::new(0xff02, 0, 0, 0, 0, 0, 1, 2);

pub const MAX_DNS_SERVER_COUNT: usize = 4;
/// RFC 9915 §11.1: 2-octet DUID type + 1..=128 octets = 3..=130 bytes total.
pub const MAX_DUID_LEN: usize = 130;
pub const MAX_ORO_COUNT: usize = 8;

pub const OPT_CLIENTID: u16 = 1;
pub const OPT_SERVERID: u16 = 2;
pub const OPT_IA_NA: u16 = 3;
pub const OPT_IAADDR: u16 = 5;
pub const OPT_ORO: u16 = 6;
pub const OPT_PREFERENCE: u16 = 7;
pub const OPT_ELAPSED_TIME: u16 = 8;
pub const OPT_STATUS_CODE: u16 = 13;
pub const OPT_DNS_SERVERS: u16 = 23;
pub const OPT_INFO_REFRESH_TIME: u16 = 32;
pub const OPT_SOL_MAX_RT: u16 = 82;
pub const OPT_INF_MAX_RT: u16 = 83;

/// RFC 9915 §7.6 / RFC 4242 §3.1 default and floor for `OPT_INFO_REFRESH_TIME` (seconds).
pub const IRT_DEFAULT: u32 = 86_400;
pub const IRT_MINIMUM: u32 = 600;

const HEADER_LEN: usize = 4;
const OPT_HDR_LEN: usize = 4;
const IA_NA_HDR_LEN: usize = 12;
const IAADDR_HDR_LEN: usize = 24;
const MAX_XID: u32 = 0x00ff_ffff;

enum_with_unknown! {
    /// RFC 9915 §7.3 client/server DHCPv6 message types.
    pub enum MessageType(u8) {
        Solicit = 1,
        Advertise = 2,
        Request = 3,
        Confirm = 4,
        Renew = 5,
        Rebind = 6,
        Reply = 7,
        Release = 8,
        Decline = 9,
        Reconfigure = 10,
        InformationRequest = 11,
    }
}

enum_with_unknown! {
    /// RFC 9915 §21.13 DHCPv6 status codes.
    pub enum StatusCode(u16) {
        Success = 0,
        UnspecFail = 1,
        NoAddrsAvail = 2,
        NoBinding = 3,
        NotOnLink = 4,
        UseMulticast = 5,
        NoPrefixAvail = 6,
    }
}

/// Bounded inline DHCPv6 Unique Identifier (3..=130 octets).
#[derive(Clone, Copy)]
pub struct Duid {
    bytes: [u8; MAX_DUID_LEN],
    len: u8,
}

impl Duid {
    /// Parse a DUID slice, enforcing RFC 9915 §11.1 length bounds (`3..=130`).
    pub fn from_slice(data: &[u8]) -> Result<Self> {
        if !(3..=MAX_DUID_LEN).contains(&data.len()) {
            return Err(Error);
        }
        let mut bytes = [0u8; MAX_DUID_LEN];
        bytes[..data.len()].copy_from_slice(data);
        Ok(Self {
            bytes,
            len: data.len() as u8,
        })
    }

    /// Construct an RFC 9915 §11.4 DUID-LL for an Ethernet link-layer address.
    #[cfg(feature = "medium-ethernet")]
    pub fn ll_ethernet(mac: EthernetAddress) -> Self {
        let mut bytes = [0u8; MAX_DUID_LEN];
        NetworkEndian::write_u16(&mut bytes[0..2], 3); // DUID-LL
        NetworkEndian::write_u16(&mut bytes[2..4], 1); // Ethernet hardware type
        bytes[4..10].copy_from_slice(mac.as_bytes());
        Self { bytes, len: 10 }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    pub const fn len(&self) -> usize {
        self.len as usize
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl PartialEq for Duid {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for Duid {}

impl fmt::Debug for Duid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Duid").field(&self.as_bytes()).finish()
    }
}

/// RFC 9915 §21.6 IA Address option (`OPT_IAADDR`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IaAddr {
    pub addr: Ipv6Address,
    pub preferred_lifetime: u32,
    pub valid_lifetime: u32,
    pub status: StatusCode,
}

impl IaAddr {
    /// Whether this `IAADDR` carries a usable non-zero-lifetime unicast lease address.
    pub fn is_usable(&self) -> bool {
        self.status == StatusCode::Success
            && self.valid_lifetime > 0
            && self.preferred_lifetime <= self.valid_lifetime
            && self.addr.x_is_unicast()
            && !self.addr.is_unicast_link_local()
            && !self.addr.is_loopback()
    }
}

/// RFC 9915 §21.4 Identity Association for Non-temporary Addresses (`OPT_IA_NA`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IaNa {
    pub iaid: u32,
    pub t1: u32,
    pub t2: u32,
    pub addr: Option<IaAddr>,
    pub status: StatusCode,
}

impl IaNa {
    /// RFC 9915 §21.4: an `IA_NA` with `T1 > T2` when both are nonzero MUST be discarded.
    pub const fn has_valid_timers(&self) -> bool {
        self.t1 == 0 || self.t2 == 0 || self.t1 <= self.t2
    }
}

/// A read/write wrapper around a DHCPv6 client/server packet buffer.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Packet<T: AsRef<[u8]>> {
    buffer: T,
}

impl<T: AsRef<[u8]>> Packet<T> {
    pub const fn new_unchecked(buffer: T) -> Self {
        Self { buffer }
    }

    pub fn new_checked(buffer: T) -> Result<Self> {
        let packet = Self::new_unchecked(buffer);
        packet.check_len()?;
        Ok(packet)
    }

    pub fn check_len(&self) -> Result<()> {
        if self.buffer.as_ref().len() < HEADER_LEN {
            Err(Error)
        } else {
            Ok(())
        }
    }

    pub fn into_inner(self) -> T {
        self.buffer
    }

    pub fn msg_type(&self) -> MessageType {
        MessageType::from(self.buffer.as_ref()[0])
    }

    pub fn transaction_id(&self) -> u32 {
        NetworkEndian::read_u24(&self.buffer.as_ref()[1..4])
    }

    pub fn options(&self) -> &[u8] {
        &self.buffer.as_ref()[HEADER_LEN..]
    }
}

impl<T: AsRef<[u8]> + AsMut<[u8]>> Packet<T> {
    pub fn set_msg_type(&mut self, msg_type: MessageType) {
        self.buffer.as_mut()[0] = u8::from(msg_type);
    }

    pub fn set_transaction_id(&mut self, xid: u32) {
        debug_assert!(xid <= MAX_XID);
        NetworkEndian::write_u24(&mut self.buffer.as_mut()[1..4], xid & MAX_XID);
    }

    pub fn options_mut(&mut self) -> &mut [u8] {
        &mut self.buffer.as_mut()[HEADER_LEN..]
    }
}

/// High-level, zero-allocation representation of a DHCPv6 client/server message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Repr {
    pub msg_type: MessageType,
    pub transaction_id: u32,
    pub client_id: Option<Duid>,
    pub server_id: Option<Duid>,
    pub ia_na: Option<IaNa>,
    pub oro: [u16; MAX_ORO_COUNT],
    pub oro_len: u8,
    pub preference: Option<u8>,
    pub elapsed_time: Option<u16>,
    pub status: Option<StatusCode>,
    pub dns_servers: [Ipv6Address; MAX_DNS_SERVER_COUNT],
    pub dns_servers_len: u8,
    pub info_refresh_time: Option<u32>,
    pub sol_max_rt: Option<u32>,
    pub inf_max_rt: Option<u32>,
}

fn next_tlv<'a>(rest: &mut &'a [u8]) -> Result<Option<(u16, &'a [u8])>> {
    if rest.is_empty() {
        return Ok(None);
    }
    if rest.len() < OPT_HDR_LEN {
        return Err(Error);
    }
    let code = NetworkEndian::read_u16(&rest[0..2]);
    let len = NetworkEndian::read_u16(&rest[2..4]) as usize;
    if rest.len() < OPT_HDR_LEN + len {
        return Err(Error);
    }
    let val = &rest[OPT_HDR_LEN..OPT_HDR_LEN + len];
    *rest = &rest[OPT_HDR_LEN + len..];
    Ok(Some((code, val)))
}

fn parse_status_code(val: &[u8]) -> Result<StatusCode> {
    if val.len() < 2 {
        return Err(Error);
    }
    Ok(StatusCode::from(NetworkEndian::read_u16(&val[0..2])))
}

fn parse_iaaddr(val: &[u8]) -> Result<IaAddr> {
    if val.len() < IAADDR_HDR_LEN {
        return Err(Error);
    }
    let addr = Ipv6Address::from_octets(val[0..16].try_into().unwrap());
    let preferred_lifetime = NetworkEndian::read_u32(&val[16..20]);
    let valid_lifetime = NetworkEndian::read_u32(&val[20..24]);
    let mut status = None;
    let mut sub = &val[IAADDR_HDR_LEN..];
    while let Some((code, sval)) = next_tlv(&mut sub)? {
        if code == OPT_STATUS_CODE {
            if status.is_some() {
                return Err(Error);
            }
            status = Some(parse_status_code(sval)?);
        }
    }
    Ok(IaAddr {
        addr,
        preferred_lifetime,
        valid_lifetime,
        status: status.unwrap_or(StatusCode::Success),
    })
}

fn parse_ia_na(val: &[u8]) -> Result<IaNa> {
    if val.len() < IA_NA_HDR_LEN {
        return Err(Error);
    }
    let iaid = NetworkEndian::read_u32(&val[0..4]);
    let t1 = NetworkEndian::read_u32(&val[4..8]);
    let t2 = NetworkEndian::read_u32(&val[8..12]);
    let mut addr = None;
    let mut status = None;
    let mut sub = &val[IA_NA_HDR_LEN..];
    while let Some((code, sval)) = next_tlv(&mut sub)? {
        match code {
            OPT_IAADDR => {
                let parsed = parse_iaaddr(sval)?;
                if addr.is_none_or(|prev: IaAddr| parsed.is_usable() && !prev.is_usable()) {
                    addr = Some(parsed);
                }
            }
            OPT_STATUS_CODE => {
                if status.is_some() {
                    return Err(Error);
                }
                status = Some(parse_status_code(sval)?);
            }
            _ => {}
        }
    }
    Ok(IaNa {
        iaid,
        t1,
        t2,
        addr,
        status: status.unwrap_or(StatusCode::Success),
    })
}

fn write_tlv_hdr(out: &mut [u8], pos: &mut usize, code: u16, len: usize) {
    NetworkEndian::write_u16(&mut out[*pos..*pos + 2], code);
    NetworkEndian::write_u16(&mut out[*pos + 2..*pos + 4], len as u16);
    *pos += OPT_HDR_LEN;
}

fn write_tlv(out: &mut [u8], pos: &mut usize, code: u16, val: &[u8]) {
    write_tlv_hdr(out, pos, code, val.len());
    out[*pos..*pos + val.len()].copy_from_slice(val);
    *pos += val.len();
}

fn write_status(out: &mut [u8], pos: &mut usize, status: StatusCode) {
    let raw = u16::from(status).to_be_bytes();
    write_tlv(out, pos, OPT_STATUS_CODE, &raw);
}

impl Repr {
    /// Create a minimal DHCPv6 representation with no options populated.
    pub const fn new(msg_type: MessageType, transaction_id: u32) -> Self {
        Self {
            msg_type,
            transaction_id,
            client_id: None,
            server_id: None,
            ia_na: None,
            oro: [0; MAX_ORO_COUNT],
            oro_len: 0,
            preference: None,
            elapsed_time: None,
            status: None,
            dns_servers: [Ipv6Address::UNSPECIFIED; MAX_DNS_SERVER_COUNT],
            dns_servers_len: 0,
            info_refresh_time: None,
            sol_max_rt: None,
            inf_max_rt: None,
        }
    }

    pub fn oro_slice(&self) -> &[u16] {
        &self.oro[..usize::from(self.oro_len).min(MAX_ORO_COUNT)]
    }

    pub fn set_oro(&mut self, codes: &[u16]) {
        self.oro = [0; MAX_ORO_COUNT];
        let n = codes.len().min(MAX_ORO_COUNT);
        self.oro[..n].copy_from_slice(&codes[..n]);
        self.oro_len = n as u8;
    }

    pub fn dns_servers_slice(&self) -> &[Ipv6Address] {
        &self.dns_servers[..usize::from(self.dns_servers_len).min(MAX_DNS_SERVER_COUNT)]
    }

    pub fn set_dns_servers(&mut self, servers: &[Ipv6Address]) {
        self.dns_servers = [Ipv6Address::UNSPECIFIED; MAX_DNS_SERVER_COUNT];
        let n = servers.len().min(MAX_DNS_SERVER_COUNT);
        self.dns_servers[..n].copy_from_slice(&servers[..n]);
        self.dns_servers_len = n as u8;
    }

    /// Parse a DHCPv6 client/server packet with strict RFC 9915 TLV validation.
    pub fn parse<T: AsRef<[u8]> + ?Sized>(packet: &Packet<&T>) -> Result<Self> {
        packet.check_len()?;
        let msg_type = packet.msg_type();
        if matches!(msg_type, MessageType::Unknown(_)) {
            return Err(Error);
        }

        let mut repr = Self::new(msg_type, packet.transaction_id());
        let (mut seen_oro, mut seen_dns) = (false, false);
        let mut rest = packet.options();

        while let Some((code, val)) = next_tlv(&mut rest)? {
            match code {
                OPT_CLIENTID => {
                    if repr.client_id.is_some() {
                        return Err(Error);
                    }
                    repr.client_id = Some(Duid::from_slice(val)?);
                }
                OPT_SERVERID => {
                    if repr.server_id.is_some() {
                        return Err(Error);
                    }
                    repr.server_id = Some(Duid::from_slice(val)?);
                }
                OPT_IA_NA => {
                    let parsed = parse_ia_na(val)?;
                    if repr
                        .ia_na
                        .is_none_or(|prev| parsed.has_valid_timers() && !prev.has_valid_timers())
                    {
                        repr.ia_na = Some(parsed);
                    }
                }
                OPT_ORO => {
                    if seen_oro || !val.len().is_multiple_of(2) {
                        return Err(Error);
                    }
                    seen_oro = true;
                    let mut n = 0;
                    for chunk in val.as_chunks::<2>().0 {
                        if n < MAX_ORO_COUNT {
                            repr.oro[n] = u16::from_be_bytes(*chunk);
                            n += 1;
                        }
                    }
                    repr.oro_len = n as u8;
                }
                OPT_PREFERENCE => {
                    if repr.preference.is_some() || val.len() != 1 {
                        return Err(Error);
                    }
                    repr.preference = Some(val[0]);
                }
                OPT_ELAPSED_TIME => {
                    if repr.elapsed_time.is_some() || val.len() != 2 {
                        return Err(Error);
                    }
                    repr.elapsed_time = Some(NetworkEndian::read_u16(val));
                }
                OPT_STATUS_CODE => {
                    if repr.status.is_some() {
                        return Err(Error);
                    }
                    repr.status = Some(parse_status_code(val)?);
                }
                OPT_DNS_SERVERS => {
                    if seen_dns || val.is_empty() || !val.len().is_multiple_of(16) {
                        return Err(Error);
                    }
                    seen_dns = true;
                    let mut n = 0;
                    for chunk in val.as_chunks::<16>().0 {
                        let addr = Ipv6Address::from_octets(*chunk);
                        if addr.x_is_unicast() && !addr.is_loopback() && n < MAX_DNS_SERVER_COUNT {
                            repr.dns_servers[n] = addr;
                            n += 1;
                        }
                    }
                    repr.dns_servers_len = n as u8;
                }
                OPT_INFO_REFRESH_TIME => {
                    if repr.info_refresh_time.is_some() || val.len() != 4 {
                        return Err(Error);
                    }
                    repr.info_refresh_time = Some(NetworkEndian::read_u32(val));
                }
                OPT_SOL_MAX_RT => {
                    if repr.sol_max_rt.is_some() || val.len() != 4 {
                        return Err(Error);
                    }
                    repr.sol_max_rt = Some(NetworkEndian::read_u32(val));
                }
                OPT_INF_MAX_RT => {
                    if repr.inf_max_rt.is_some() || val.len() != 4 {
                        return Err(Error);
                    }
                    repr.inf_max_rt = Some(NetworkEndian::read_u32(val));
                }
                _ => {}
            }
        }

        Ok(repr)
    }

    fn ia_na_payload_len(ia: &IaNa) -> usize {
        let mut len = IA_NA_HDR_LEN;
        if let Some(addr) = ia.addr {
            len += OPT_HDR_LEN + IAADDR_HDR_LEN;
            if addr.status != StatusCode::Success {
                len += OPT_HDR_LEN + 2;
            }
        }
        if ia.status != StatusCode::Success {
            len += OPT_HDR_LEN + 2;
        }
        len
    }

    /// Return the exact encoded byte length of this message.
    pub fn buffer_len(&self) -> usize {
        let mut len = HEADER_LEN;
        if let Some(duid) = self.client_id {
            len += OPT_HDR_LEN + duid.len();
        }
        if let Some(duid) = self.server_id {
            len += OPT_HDR_LEN + duid.len();
        }
        if let Some(ia) = &self.ia_na {
            len += OPT_HDR_LEN + Self::ia_na_payload_len(ia);
        }
        let oro_n = usize::from(self.oro_len).min(MAX_ORO_COUNT);
        if oro_n > 0 {
            len += OPT_HDR_LEN + oro_n * 2;
        }
        if self.preference.is_some() {
            len += OPT_HDR_LEN + 1;
        }
        if self.elapsed_time.is_some() {
            len += OPT_HDR_LEN + 2;
        }
        if self.status.is_some() {
            len += OPT_HDR_LEN + 2;
        }
        let dns_n = usize::from(self.dns_servers_len).min(MAX_DNS_SERVER_COUNT);
        if dns_n > 0 {
            len += OPT_HDR_LEN + dns_n * 16;
        }
        if self.info_refresh_time.is_some() {
            len += OPT_HDR_LEN + 4;
        }
        if self.sol_max_rt.is_some() {
            len += OPT_HDR_LEN + 4;
        }
        if self.inf_max_rt.is_some() {
            len += OPT_HDR_LEN + 4;
        }
        len
    }

    /// Emit this representation into a buffer of at least [`Self::buffer_len`] bytes.
    pub fn emit<T: AsRef<[u8]> + AsMut<[u8]> + ?Sized>(&self, packet: &mut Packet<&mut T>) {
        packet.set_msg_type(self.msg_type);
        packet.set_transaction_id(self.transaction_id);

        let out = packet.options_mut();
        let mut pos = 0;

        if let Some(duid) = self.client_id {
            write_tlv(out, &mut pos, OPT_CLIENTID, duid.as_bytes());
        }
        if let Some(duid) = self.server_id {
            write_tlv(out, &mut pos, OPT_SERVERID, duid.as_bytes());
        }
        if let Some(ia) = &self.ia_na {
            write_tlv_hdr(out, &mut pos, OPT_IA_NA, Self::ia_na_payload_len(ia));
            NetworkEndian::write_u32(&mut out[pos..pos + 4], ia.iaid);
            NetworkEndian::write_u32(&mut out[pos + 4..pos + 8], ia.t1);
            NetworkEndian::write_u32(&mut out[pos + 8..pos + 12], ia.t2);
            pos += IA_NA_HDR_LEN;
            if let Some(addr) = ia.addr {
                let addr_len = IAADDR_HDR_LEN + usize::from(addr.status != StatusCode::Success) * 6;
                write_tlv_hdr(out, &mut pos, OPT_IAADDR, addr_len);
                out[pos..pos + 16].copy_from_slice(&addr.addr.octets());
                NetworkEndian::write_u32(&mut out[pos + 16..pos + 20], addr.preferred_lifetime);
                NetworkEndian::write_u32(&mut out[pos + 20..pos + 24], addr.valid_lifetime);
                pos += IAADDR_HDR_LEN;
                if addr.status != StatusCode::Success {
                    write_status(out, &mut pos, addr.status);
                }
            }
            if ia.status != StatusCode::Success {
                write_status(out, &mut pos, ia.status);
            }
        }
        let oro = self.oro_slice();
        if !oro.is_empty() {
            write_tlv_hdr(out, &mut pos, OPT_ORO, oro.len() * 2);
            for &code in oro {
                NetworkEndian::write_u16(&mut out[pos..pos + 2], code);
                pos += 2;
            }
        }
        if let Some(pref) = self.preference {
            write_tlv(out, &mut pos, OPT_PREFERENCE, &[pref]);
        }
        if let Some(elapsed) = self.elapsed_time {
            write_tlv(out, &mut pos, OPT_ELAPSED_TIME, &elapsed.to_be_bytes());
        }
        if let Some(status) = self.status {
            write_status(out, &mut pos, status);
        }
        let dns = self.dns_servers_slice();
        if !dns.is_empty() {
            write_tlv_hdr(out, &mut pos, OPT_DNS_SERVERS, dns.len() * 16);
            for addr in dns {
                out[pos..pos + 16].copy_from_slice(&addr.octets());
                pos += 16;
            }
        }
        if let Some(v) = self.info_refresh_time {
            write_tlv(out, &mut pos, OPT_INFO_REFRESH_TIME, &v.to_be_bytes());
        }
        if let Some(v) = self.sol_max_rt {
            write_tlv(out, &mut pos, OPT_SOL_MAX_RT, &v.to_be_bytes());
        }
        if let Some(v) = self.inf_max_rt {
            write_tlv(out, &mut pos, OPT_INF_MAX_RT, &v.to_be_bytes());
        }
        debug_assert_eq!(HEADER_LEN + pos, self.buffer_len());
    }
}
