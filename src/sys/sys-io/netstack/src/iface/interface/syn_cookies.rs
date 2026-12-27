//! SYN cookies: the stateless half of a listener under SYN flood.
//!
//! When admission would refuse a SYN, the SYN|ACK's sequence number is minted
//! here instead of a socket being built, and the connection state rides the
//! wire: the peer's completing ACK returns `cookie + 1`, and [`verify`]
//! decides whether that number could only have come from [`mint`]. What the
//! ISN cannot carry -- the peer's window scale and SACK offer, normally lost
//! with the unrecorded SYN -- rides the timestamp option: [`pack_tsval`] puts
//! it in the six low bits of TSval, and the peer's echo brings it home to
//! [`validate_tsecr`].
//!
//! Everything here is a pure function of its arguments; engagement policy and
//! socket restoration live with the callers.

use crate::siphash::SipHasher24;
use crate::socket::tcp::{MIN_REMOTE_MSS, TcpCookieRestore};
use crate::time::{Duration, Instant};
use crate::wire::{
    IpEndpoint, IpProtocol, IpRepr, TCP_HEADER_LEN, TcpControl, TcpRepr, TcpSeqNumber,
    TcpTimestampRepr,
};

use super::InterfaceInner;
use super::tcp::{MAX_TUPLE_LEN, write_tuple};

/// What a stateless SYN|ACK advertises for one listening endpoint: the same
/// numbers a socket from this listener's backlog pool would have put in its
/// SYN|ACK, so restoration reproduces the connection the peer was promised.
/// Supplied when the listener engages cookies, because only its owner knows
/// its configured buffer sizing.
#[derive(Clone, Copy, Debug)]
pub struct TcpSynCookieConfig {
    /// The initial receive window, unscaled (RFC 7323: SYN segments carry
    /// unscaled windows): a backlog socket's floor ring.
    pub window_len: u16,
    /// The receive window shift a backlog socket would announce, sized for
    /// the buffer the listener is configured to grow to.
    pub wscale: u8,
}

/// One listening endpoint's cookie-mode entry.
///
/// Minting while engaged, verifying-only for one cookie validity window
/// after disengagement -- cookies already on the wire must still complete.
/// The gate is what an endpoint that never engaged gets from this table:
/// no verification surface at all, so a prober cannot brute-force the
/// 21-bit tag into a phantom connection on an idle listener.
pub(super) struct SynCookieListener {
    pub(super) config: TcpSynCookieConfig,
    /// `None` while engaged; once disengaged, the instant verification ends.
    pub(super) draining_until: Option<Instant>,
}

/// How long a disengaged endpoint keeps verifying: the two counter periods
/// a cookie is honored for. Past this, every cookie it could refer to is
/// dead anyway.
pub(super) const DRAIN_WINDOW: Duration = Duration::from_secs(128);

impl InterfaceInner {
    /// The minting configuration of `endpoint`: engaged entries only, a
    /// draining one no longer answers new SYNs.
    pub(super) fn syn_cookie_config(&self, endpoint: &IpEndpoint) -> Option<TcpSynCookieConfig> {
        self.syn_cookie_listeners
            .iter()
            .find(|(e, entry)| e == endpoint && entry.draining_until.is_none())
            .map(|(_, entry)| entry.config)
    }

    /// Whether an unmatched ACK at `endpoint` deserves cookie verification:
    /// the endpoint is minting, or stopped recently enough that cookies it
    /// minted may still be live.
    pub(super) fn syn_cookie_verifies(&self, endpoint: &IpEndpoint) -> bool {
        self.syn_cookie_listeners.iter().any(|(e, entry)| {
            e == endpoint && entry.draining_until.is_none_or(|until| self.now <= until)
        })
    }

    /// Whether an unmatched ACK completes a stateless handshake: the cookie
    /// must verify, and a timestamp echo, when present, is a second factor
    /// that must decode as one this interface packed recently. `None` leaves
    /// the segment to the reset path.
    pub(super) fn check_cookie_ack(
        &self,
        ip_repr: &IpRepr,
        repr: &TcpRepr,
    ) -> Option<TcpCookieRestore> {
        let local = IpEndpoint::new(ip_repr.dst_addr(), repr.dst_port);
        let remote = IpEndpoint::new(ip_repr.src_addr(), repr.src_port);
        let ack = repr.ack_number?;

        let client_isn = repr.seq_number - 1;
        let remote_mss = verify(
            &self.tcp_cookie_key,
            local,
            remote,
            client_isn,
            counter(self.now),
            ack - 1,
        )?;

        // A timestamp on the ACK from a machine that has no timestamp clock
        // is one this machine cannot have asked for; `?` refuses it.
        let echo = match repr.timestamp {
            Some(ts) => Some((
                validate_tsecr(ts.tsecr, (self.tsval_generator?)())?,
                ts.tsval,
            )),
            None => None,
        };

        Some(TcpCookieRestore {
            local,
            remote,
            rcv_nxt: repr.seq_number,
            snd_nxt: ack,
            remote_mss,
            remote_window: repr.window_len,
            peer_wscale: echo.as_ref().and_then(|(e, _)| e.peer_wscale),
            peer_sack: echo.as_ref().is_some_and(|(e, _)| e.peer_sack),
            peer_tsval: echo.map(|(_, tsval)| tsval),
        })
    }

    /// The stateless answer to a SYN nothing could admit: a SYN|ACK whose
    /// sequence number is the cookie and whose TSval carries the peer's own
    /// offer, with no socket behind any of it.
    ///
    /// Option for option this mirrors what a listening socket sends from
    /// SYN-RECEIVED: wscale and SACK are advertised only if the SYN offered
    /// them, the timestamp only if the SYN carried one -- and only if this
    /// interface has a timestamp clock at all, without which the peer gets no
    /// echo and the eventual restoration degrades to no scaling and no SACK.
    pub(super) fn cookie_syn_ack(
        &mut self,
        config: TcpSynCookieConfig,
        hop_limit: u8,
        local: IpEndpoint,
        remote: IpEndpoint,
        repr: &TcpRepr,
    ) -> (IpRepr, TcpRepr<'static>) {
        let mut ip_reply = IpRepr::new(local.addr, remote.addr, IpProtocol::Tcp, 0, hop_limit);

        let timestamp = repr.timestamp.and_then(|peer_ts| {
            self.tsval_generator.map(|generate| {
                TcpTimestampRepr::new(
                    pack_tsval(generate(), repr.window_scale, repr.sack_permitted),
                    peer_ts.tsval,
                )
            })
        });

        let reply = TcpRepr {
            src_port: local.port,
            dst_port: remote.port,
            control: TcpControl::Syn,
            seq_number: mint(
                &self.tcp_cookie_key,
                local,
                remote,
                repr.seq_number,
                counter(self.now),
                repr.max_seg_size,
            ),
            // The SYN alone: a payload the SYN smuggled in is not
            // acknowledged, since nothing exists to hold it.
            ack_number: Some(repr.seq_number + 1),
            window_len: config.window_len,
            window_scale: repr.window_scale.map(|_| config.wscale),
            max_seg_size: Some((self.ip_mtu() - ip_reply.header_len() - TCP_HEADER_LEN) as u16),
            sack_permitted: repr.sack_permitted,
            sack_ranges: [None, None, None],
            timestamp,
            payload: &[],
        };

        ip_reply.set_payload_len(reply.buffer_len());
        (ip_reply, reply)
    }
}

/// The MSS values a cookie can carry, ascending. Three index bits leave room
/// for eight; these five cover the real world (RFC 1122's default, the IPv6
/// minimum-MTU path, tunneled Ethernet, plain Ethernet). A peer's advertised
/// MSS rounds down to one of them, so a restored connection never sends larger
/// segments than the peer asked for.
const MSS_TABLE: [u16; 5] = [MIN_REMOTE_MSS, 536, 1220, 1440, 1460];

/// Bits 20..0 of the cookie hold the tag; bits 23..21 the MSS index; bits
/// 31..24 the counter's low byte.
const TAG_MASK: u32 = 0x1f_ffff;

/// The cookie counter: one period per 64 seconds. A cookie is honored for the
/// current and the previous period (128 seconds), Linux parity. Arithmetic
/// shift, like [`super::tcp`]'s ISN timer: `Instant` is signed and flooring
/// keeps the counter monotone either side of its origin.
pub(crate) fn counter(now: Instant) -> i64 {
    now.secs() >> 6
}

/// The ISN a cookie SYN|ACK carries, bound to the 4-tuple, `client_isn`,
/// `counter`, and advertised MSS (`None` when the SYN carried no MSS option).
pub(crate) fn mint(
    key: &SipHasher24,
    local: IpEndpoint,
    remote: IpEndpoint,
    client_isn: TcpSeqNumber,
    counter: i64,
    peer_mss: Option<u16>,
) -> TcpSeqNumber {
    let mss = peer_mss.unwrap_or(536);
    let mss_idx = MSS_TABLE.iter().rposition(|&v| v <= mss).unwrap_or(0);

    let raw = ((counter as u32) << 24)
        | ((mss_idx as u32) << 21)
        | (tag(key, local, remote, client_isn, counter) & TAG_MASK);
    TcpSeqNumber(raw.wrapping_add(client_isn.0 as u32) as i32)
}

/// Whether `isn` (the completing ACK's `ack - 1`) is a cookie this machine
/// minted for `(local, remote, client_isn)` within the validity window. `Some`
/// carries the MSS the mint recorded.
///
/// Shifting `client_isn` (`ack_repr.seq_number - 1`) invalidates both the
/// modular offset and the keyed SipHash tag, preventing forged `rcv_nxt`.
pub(crate) fn verify(
    key: &SipHasher24,
    local: IpEndpoint,
    remote: IpEndpoint,
    client_isn: TcpSeqNumber,
    counter_now: i64,
    isn: TcpSeqNumber,
) -> Option<u16> {
    let raw = (isn.0 as u32).wrapping_sub(client_isn.0 as u32);
    for t in [counter_now, counter_now - 1] {
        if t as u32 & 0xff == raw >> 24
            && tag(key, local, remote, client_isn, t) & TAG_MASK == raw & TAG_MASK
        {
            return MSS_TABLE.get((raw >> 21 & 0x7) as usize).copied();
        }
    }
    None
}

/// The keyed tag binding a cookie to its 4-tuple, `client_isn`, and full counter.
fn tag(
    key: &SipHasher24,
    local: IpEndpoint,
    remote: IpEndpoint,
    client_isn: TcpSeqNumber,
    counter: i64,
) -> u32 {
    let mut tuple = [0_u8; MAX_TUPLE_LEN];
    let len = write_tuple(&mut tuple, local, remote);

    let mut msg = [0_u8; MAX_TUPLE_LEN + 12];
    msg[..len].copy_from_slice(&tuple[..len]);
    msg[len..len + 4].copy_from_slice(&client_isn.0.to_le_bytes());
    msg[len + 4..len + 12].copy_from_slice(&counter.to_le_bytes());
    key.hash(&msg[..len + 12]) as u32
}

/// What the peer's SYN offered, recovered from its timestamp echo.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TsEcho {
    /// `None` when the SYN carried no window-scale option: RFC 7323 then
    /// forbids scaling in either direction, which is not the same as scaling
    /// by zero.
    pub(crate) peer_wscale: Option<u8>,
    pub(crate) peer_sack: bool,
}

/// The wscale nibble value that stands for "no window-scale option".
const WSCALE_NONE: u32 = 0xf;

/// How stale a TSecr's clock may be: the cookie validity window (128 s) in
/// the 64 ms ticks that survive the six-bit shift.
const TS_FRESH_TICKS: u32 = 2000;

/// The TSval a cookie SYN|ACK advertises: rounded downward to the largest
/// timestamp `<= ts_now` (in RFC 7323 mod-2^32 order) whose six low bits carry
/// the peer's own offer back to us -- wscale nibble, SACK bit, and a spare bit
/// kept zero. Rounding downward guarantees a restored socket's subsequent
/// `TSval` values never step backwards behind the SYN|ACK's `TSval`.
pub(crate) fn pack_tsval(ts_now: u32, peer_wscale: Option<u8>, peer_sack: bool) -> u32 {
    // RFC 7323 caps the shift at 14; a larger advertisement means the peer is
    // broken and gets the cap, which is also all the nibble can hold.
    let wscale = match peer_wscale {
        Some(w) => (w as u32).min(14),
        None => WSCALE_NONE,
    };
    let low6 = (wscale << 2) | ((peer_sack as u32) << 1);
    if low6 <= (ts_now & 0x3f) {
        (ts_now & !0x3f) | low6
    } else {
        (ts_now & !0x3f).wrapping_sub(0x40) | low6
    }
}

/// The second validation factor: whether `tsecr` is a TSval [`pack_tsval`]
/// could have produced at or before `ts_now` within the validity window.
/// `None` refuses the restoration even when the cookie's tag verified.
pub(crate) fn validate_tsecr(tsecr: u32, ts_now: u32) -> Option<TsEcho> {
    if tsecr & 1 != 0 {
        return None;
    }
    // Rejects both stale (> 128 s + 63 ms downward rounding) and future
    // (wrapping past 2^31) values in a single unsigned comparison.
    if ts_now.wrapping_sub(tsecr) > (TS_FRESH_TICKS << 6) + 0x3f {
        return None;
    }

    let wscale = tsecr >> 2 & 0xf;
    Some(TsEcho {
        peer_wscale: (wscale != WSCALE_NONE).then_some(wscale as u8),
        peer_sack: tsecr & 0b10 != 0,
    })
}
