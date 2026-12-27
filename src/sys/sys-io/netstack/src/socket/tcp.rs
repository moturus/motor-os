// Heads up! Before working on this file you should read, at least, RFC 793 and
// the parts of RFC 1122 that discuss TCP, as well as RFC 7323 for some of the TCP options.
// Consult RFC 7414 when implementing a new feature.

use core::fmt::Display;
#[cfg(feature = "async")]
use core::task::Waker;
use core::{fmt, mem};

use crate::phy::PacketMeta;
#[cfg(feature = "async")]
use crate::socket::WakerRegistration;
use crate::socket::{Context, PollAt};
use crate::storage::{Assembler, RingBuffer};
use crate::time::{Duration, Instant};
use crate::wire::{
    IpAddress, IpEndpoint, IpListenEndpoint, IpProtocol, IpRepr, TCP_HEADER_LEN, TcpControl,
    TcpRepr, TcpSeqNumber, TcpTimestampGenerator, TcpTimestampRepr,
};

mod congestion;
mod scoreboard;

macro_rules! tcp_trace {
    ($($arg:expr),*) => (net_log!(trace, $($arg),*));
}

/// Error returned by [`Socket::listen`]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ListenError {
    InvalidState,
    Unaddressable,
}

impl Display for ListenError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            ListenError::InvalidState => write!(f, "invalid state"),
            ListenError::Unaddressable => write!(f, "unaddressable destination"),
        }
    }
}

impl std::error::Error for ListenError {}

/// The connection a verified SYN-cookie ACK proves, as
/// [`Socket::restore_from_cookie`] adopts it. Produced where the cookie is
/// verified; every field comes from the cookie, the timestamp echo, or the
/// Parameters required to materialize an `Established` passive socket once a
/// `ListenTable` `SynRequest` or verified SYN cookie receives its completing ACK.
pub(crate) struct AcceptedParams {
    pub(crate) local: IpEndpoint,
    pub(crate) remote: IpEndpoint,
    pub(crate) snd_nxt: TcpSeqNumber,
    pub(crate) rcv_nxt: TcpSeqNumber,
    pub(crate) advertised_win: u16,
    pub(crate) local_wscale: Option<u8>,
    pub(crate) remote_mss: u16,
    pub(crate) remote_window: u16,
    pub(crate) peer_wscale: Option<u8>,
    pub(crate) peer_sack: bool,
    pub(crate) peer_tsval: Option<u32>,
    pub(crate) tsval_generator: Option<TcpTimestampGenerator>,
    pub(crate) initial_rtt_us: Option<u32>,
    pub(crate) config: crate::iface::TcpListenConfig,
}

/// restoring segment itself, because nothing else about the handshake was
/// kept.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct TcpCookieRestore {
    pub local: IpEndpoint,
    pub remote: IpEndpoint,
    /// RCV.NXT: the restoring segment's sequence number. When that segment
    /// is the handshake ACK this is the peer's ISN plus one; a later segment
    /// restoring a lost-ACK handshake starts the window at its own seq, and
    /// whatever the peer sent before it is gone unacknowledged.
    pub rcv_nxt: TcpSeqNumber,
    /// SND.UNA and SND.NXT both: the minted cookie plus one, as the
    /// restoring segment's acknowledgment number echoed it.
    pub snd_nxt: TcpSeqNumber,
    /// The peer's MSS as the cookie recorded it, rounded down to canonical.
    pub remote_mss: u16,
    /// SEG.WND of the restoring segment, not yet scaled by `peer_wscale`.
    pub remote_window: u16,
    /// The peer's window-scale offer, recovered from the timestamp echo.
    /// `None` disables scaling in both directions, RFC 7323 parity for a
    /// SYN whose options are no longer known.
    pub peer_wscale: Option<u8>,
    /// Whether the peer offered SACK, recovered from the timestamp echo.
    pub peer_sack: bool,
    /// The restoring segment's own TSval, seeding TS.Recent. `None` turns
    /// timestamps off for the connection.
    pub peer_tsval: Option<u32>,
}

/// Error returned by [`Socket::connect`]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ConnectError {
    InvalidState,
    Unaddressable,
}

impl Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            ConnectError::InvalidState => write!(f, "invalid state"),
            ConnectError::Unaddressable => write!(f, "unaddressable destination"),
        }
    }
}

impl std::error::Error for ConnectError {}

/// Error returned by [`Socket::send`]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum SendError {
    InvalidState,
}

impl Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            SendError::InvalidState => write!(f, "invalid state"),
        }
    }
}

impl std::error::Error for SendError {}

/// Error returned by [`Socket::recv`]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum RecvError {
    InvalidState,
    Finished,
}

impl Display for RecvError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            RecvError::InvalidState => write!(f, "invalid state"),
            RecvError::Finished => write!(f, "operation finished"),
        }
    }
}

impl std::error::Error for RecvError {}

/// A TCP socket ring buffer.
pub type SocketBuffer = RingBuffer<u8>;

/// The state of a TCP socket, according to [RFC 793].
///
/// [RFC 793]: https://tools.ietf.org/html/rfc793
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum State {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
}

impl fmt::Display for State {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            State::Closed => write!(f, "CLOSED"),
            State::Listen => write!(f, "LISTEN"),
            State::SynSent => write!(f, "SYN-SENT"),
            State::SynReceived => write!(f, "SYN-RECEIVED"),
            State::Established => write!(f, "ESTABLISHED"),
            State::FinWait1 => write!(f, "FIN-WAIT-1"),
            State::FinWait2 => write!(f, "FIN-WAIT-2"),
            State::CloseWait => write!(f, "CLOSE-WAIT"),
            State::Closing => write!(f, "CLOSING"),
            State::LastAck => write!(f, "LAST-ACK"),
            State::TimeWait => write!(f, "TIME-WAIT"),
        }
    }
}

// Every constant here, and every field of `RttEstimator`, is in **microseconds**.
// They were milliseconds, which is coarser than the paths this stack runs on:
// `Instant` counts microseconds, and a millisecond sample truncates a 60-usec
// LAN round trip to zero. Each one keeps the physical value it had; only the
// unit is finer.

/// RFC 6298: (2.1) Until a round-trip time (RTT) measurement has been made for a
/// segment sent between the sender and receiver, the sender SHOULD
/// set RTO <- 1 second,
const RTTE_INITIAL_RTO: u32 = 1_000_000;

// Minimum "safety margin" for the RTO that kicks in when the
// variance gets very low. RFC 6298 (2.4) spends this term on `G`, the clock
// granularity; 5 ms is far coarser than this clock and is really a floor under
// how tight an RTO the variance alone may ask for. Microsecond sampling is what
// makes that floor reachable -- it now binds on any path whose variance is under
// 1.25 ms -- so the value belongs to whatever decides `RTTE_MIN_RTO`, and is
// left alone until then.
const RTTE_MIN_MARGIN: u32 = 5_000;

/// K, according to RFC 6298
const RTTE_K: u32 = 4;

// RFC 6298 (2.4): Whenever RTO is computed, if it is less than 1 second, then the
// RTO SHOULD be rounded up to 1 second.
//
// 200 ms, not the RFC's second, matching Linux: `TCP_RTO_MIN` is `HZ / 5` in
// `include/net/tcp.h`, and `net.ipv4.tcp_rto_min_us` defaults to 200000. The
// RFC's own (2.4) allows this -- "a lower minimum SHOULD be used when it is
// known that a path has a shorter RTT" -- and every path this stack serves is a
// virtio link to its own host. A second here costs a full second of stall for
// one lost segment on a path whose round trip is measured in tens of
// microseconds.
//
// This floor still binds on that path: the estimate under it is about 5 ms, of
// which 5 ms is `RTTE_MIN_MARGIN`. Lowering it further is a separate question
// from matching Linux, and would want the delayed ACK of whatever is at the
// other end -- `TCP_DELACK_MAX` is *also* `HZ / 5`, so a Linux peer may sit on
// an ACK for exactly as long as this timer now waits. What keeps that from
// being a spurious retransmit is that an ACK's delay is inside the RTT sample
// that sets `srtt`, which is the thing this floor is a floor under.
const RTTE_MIN_RTO: u32 = 200_000;

// RFC 6298 (2.5) A maximum value MAY be placed on RTO provided it is at least 60
// seconds
const RTTE_MAX_RTO: u32 = 60_000_000;

/// Linux's default active-open policy: the initial SYN plus six retries.
const MAX_SYN_RETRANSMISSIONS: u8 = 6;

#[derive(Debug, Clone, Copy)]
struct RttEstimator {
    /// true if we have made at least one rtt measurement.
    have_measurement: bool,
    // Using u32 instead of Duration to save space (Duration is i64)
    /// Smoothed RTT, in microseconds.
    srtt: u32,
    /// RTT variance, in microseconds.
    rttvar: u32,
    /// Retransmission Time-Out, in microseconds.
    rto: u32,
    timestamp: Option<(Instant, TcpSeqNumber)>,
    max_seq_sent: Option<TcpSeqNumber>,
    rto_count: u8,
    /// The RTO floor; `RTTE_MIN_RTO` in production, adjustable by the
    /// loss harness so the floor can be measured rather than argued.
    min_rto: u32,
}

impl Default for RttEstimator {
    fn default() -> Self {
        Self {
            have_measurement: false,
            srtt: 0,   // ignored, will be overwritten on first measurement.
            rttvar: 0, // ignored, will be overwritten on first measurement.
            rto: RTTE_INITIAL_RTO,
            timestamp: None,
            max_seq_sent: None,
            rto_count: 0,
            min_rto: RTTE_MIN_RTO,
        }
    }
}

impl RttEstimator {
    fn smoothed_rtt(&self) -> Option<Duration> {
        if self.have_measurement {
            Some(Duration::from_micros(self.srtt as u64))
        } else {
            None
        }
    }

    fn retransmission_timeout(&self) -> Duration {
        Duration::from_micros(self.rto as _)
    }

    fn sample(&mut self, new_rtt: u32) {
        // A sample longer than the longest RTO cannot inform a timer that never
        // waits longer than one, so nothing is lost by capping it -- and the cap
        // is also what keeps the smoothing inside `u32`. Microseconds put the
        // top of the type at 71 minutes, which `srtt * 7` below would clear on
        // any path past ten; capped at a minute, that product has an order of
        // magnitude to spare.
        let new_rtt = new_rtt.min(RTTE_MAX_RTO);

        if self.have_measurement {
            // RFC 6298 (2.3) When a subsequent RTT measurement R' is made, a host MUST set (...)
            let diff = (self.srtt as i32 - new_rtt as i32).unsigned_abs();
            self.rttvar = (self.rttvar * 3 + diff).div_ceil(4);
            self.srtt = (self.srtt * 7 + new_rtt).div_ceil(8);
        } else {
            // RFC 6298 (2.2) When the first RTT measurement R is made, the host MUST set (...)
            self.have_measurement = true;
            self.srtt = new_rtt;
            self.rttvar = new_rtt / 2;
        }

        // RFC 6298 (2.2), (2.3)
        let margin = RTTE_MIN_MARGIN.max(self.rttvar * RTTE_K);
        self.rto = (self.srtt + margin).clamp(self.min_rto, RTTE_MAX_RTO);

        self.rto_count = 0;

        tcp_trace!(
            "rtte: sample={:?} srtt={:?} rttvar={:?} rto={:?}",
            new_rtt,
            self.srtt,
            self.rttvar,
            self.rto
        );
    }

    fn on_send(&mut self, timestamp: Instant, seq: TcpSeqNumber) {
        if self
            .max_seq_sent
            .map(|max_seq_sent| seq > max_seq_sent)
            .unwrap_or(true)
        {
            self.max_seq_sent = Some(seq);
            if self.timestamp.is_none() {
                self.timestamp = Some((timestamp, seq));
                tcp_trace!("rtte: sampling at seq={:?}", seq);
            }
        }
    }

    fn on_ack(&mut self, timestamp: Instant, seq: TcpSeqNumber) {
        if let Some((sent_timestamp, sent_seq)) = self.timestamp
            && seq >= sent_seq
        {
            // Saturating rather than `as`: milliseconds made an implausible RTT
            // unrepresentable, microseconds do not, and truncating a
            // stall of over 71 minutes would report it as a *short* round trip.
            let rtt = (timestamp - sent_timestamp).total_micros();
            self.sample(rtt.min(u32::MAX as u64) as u32);
            self.timestamp = None;
        }
    }

    /// A SACK block covering the timed segment reports its arrival too. During
    /// loss the cumulative ACK waits behind a hole, and the retransmission
    /// that fills it discards the sample. Linux takes RTT from SACK likewise.
    fn on_sack(&mut self, timestamp: Instant, start: TcpSeqNumber, end: TcpSeqNumber) {
        if let Some((_, sent_seq)) = self.timestamp
            && start < sent_seq
            && sent_seq <= end
        {
            self.on_ack(timestamp, sent_seq);
        }
    }

    fn on_retransmit(&mut self, rto_expired: bool) {
        if self.timestamp.is_some() {
            tcp_trace!("rtte: abort sampling due to retransmit");
        }
        self.timestamp = None;
        // Only an expired timer backs off (RFC 6298 5.5). Doubling for
        // every fast retransmit as well grew the RTO with each repair, and
        // a repair that was lost again then waited up to a minute.
        if !rto_expired {
            return;
        }

        // RFC 6298 (5.5) The host MUST set RTO <- RTO * 2 ("back off the timer").  The
        // maximum value discussed in (2.5) above may be used to provide
        // an upper bound to this doubling operation.
        self.rto = (self.rto * 2).min(RTTE_MAX_RTO);
        tcp_trace!("rtte: doubling rto to {:?}", self.rto);

        // RFC 6298: a TCP implementation MAY clear SRTT and RTTVAR after
        // backing off the timer multiple times as it is likely that the current
        // SRTT and RTTVAR are bogus in this situation.  Once SRTT and RTTVAR
        // are cleared, they should be initialized with the next RTT sample
        // taken per (2.2) rather than using (2.3).
        self.rto_count += 1;
        if self.rto_count >= 3 {
            self.rto_count = 0;
            self.have_measurement = false;
            tcp_trace!("rtte: too many retransmissions, clearing srtt, rttvar.");
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Timer {
    Idle {
        keep_alive_at: Option<Instant>,
    },
    Retransmit {
        expires_at: Instant,
    },
    FastRetransmit,
    ZeroWindowProbe {
        expires_at: Instant,
        delay: Duration,
    },
}

pub(crate) const ACK_DELAY_DEFAULT: Duration = Duration::from_millis(10);

/// RACK-TLP per-connection state (RFC 8985): the most recently sent
/// segment known delivered, the RTT that delivery measured, and the
/// inputs of the adaptive reordering window.
#[derive(Debug)]
struct RackState {
    /// Transmit time of the most recently sent segment known delivered,
    /// with `end_seq` as the `sent_after` tiebreak. None until the first
    /// delivery.
    xmit_ts: Option<Instant>,
    end_seq: TcpSeqNumber,
    /// The RTT the most recent delivery measured.
    rtt: Duration,
    /// Running minimum of delivery RTT samples (original copies only).
    min_rtt: Option<Duration>,
    /// Highest delivered sequence seen (`FACK`); a later original copy
    /// landing below it means the path reorders.
    fack: Option<TcpSeqNumber>,
    /// An original transmission was delivered after a later-sent segment.
    /// Until observed, recovery may presume loss without a wait.
    reordering_seen: bool,
    /// DSACK-driven growth (RFC 8985 7.4.2): multiplier on min_rtt/4 and
    /// how many recovery episodes it persists.
    reo_wnd_mult: u8,
    reo_wnd_persist: u8,
    /// rx_dsack_count as of the last growth, so each report counts once.
    last_dsack_count: u32,
}

impl RackState {
    const fn new() -> Self {
        RackState {
            xmit_ts: None,
            end_seq: TcpSeqNumber(0),
            rtt: Duration::ZERO,
            min_rtt: None,
            fack: None,
            reordering_seen: false,
            reo_wnd_mult: 1,
            reo_wnd_persist: 0,
            last_dsack_count: 0,
        }
    }

    /// RFC 8985 `sent_after`: (t1, seq1) was transmitted after (t2, seq2).
    fn sent_after(t1: Instant, seq1: TcpSeqNumber, t2: Instant, seq2: TcpSeqNumber) -> bool {
        t1 > t2 || (t1 == t2 && seq1 > seq2)
    }
}

/// What an orphaned socket's rings shrink to for the rest of the close
/// handshake. Matches sys-io's ring floor; not zero, because a zero rx
/// ring would advertise a zero window, against which the peer's FIN (one
/// octet of sequence space) is not acceptable.
const ORPHAN_RING_FLOOR: usize = 16 * 1024;

/// Empty send-closed orphan TX rings and post-peer-FIN orphan RX rings shrink
/// all the way to zero capacity, releasing their `Vec` backing completely.
const ORPHAN_EMPTY_RING_FLOOR: usize = 0;

pub(crate) type AbortRst = (IpEndpoint, IpEndpoint, TcpSeqNumber, TcpSeqNumber, u8);

impl Timer {
    fn new() -> Timer {
        Timer::Idle {
            keep_alive_at: None,
        }
    }

    fn should_keep_alive(&self, timestamp: Instant) -> bool {
        match *self {
            Timer::Idle {
                keep_alive_at: Some(keep_alive_at),
            } if timestamp >= keep_alive_at => true,
            _ => false,
        }
    }

    fn should_retransmit(&self, timestamp: Instant) -> bool {
        match *self {
            Timer::Retransmit { expires_at } if timestamp >= expires_at => true,
            Timer::FastRetransmit => true,
            _ => false,
        }
    }

    fn should_zero_window_probe(&self, timestamp: Instant) -> bool {
        match *self {
            Timer::ZeroWindowProbe { expires_at, .. } if timestamp >= expires_at => true,
            _ => false,
        }
    }

    fn poll_at(&self) -> PollAt {
        match *self {
            Timer::Idle {
                keep_alive_at: Some(keep_alive_at),
            } => PollAt::Time(keep_alive_at),
            Timer::Idle {
                keep_alive_at: None,
            } => PollAt::Ingress,
            Timer::ZeroWindowProbe { expires_at, .. } => PollAt::Time(expires_at),
            Timer::Retransmit { expires_at, .. } => PollAt::Time(expires_at),
            Timer::FastRetransmit => PollAt::Now,
        }
    }

    fn set_for_idle(&mut self, timestamp: Instant, interval: Option<Duration>) {
        *self = Timer::Idle {
            keep_alive_at: interval.map(|interval| timestamp + interval),
        }
    }

    fn set_keep_alive(&mut self) {
        if let Timer::Idle { keep_alive_at } = self
            && keep_alive_at.is_none()
        {
            *keep_alive_at = Some(Instant::from_millis(0))
        }
    }

    fn rewind_keep_alive(&mut self, timestamp: Instant, interval: Option<Duration>) {
        if let Timer::Idle { keep_alive_at } = self {
            *keep_alive_at = interval.map(|interval| timestamp + interval)
        }
    }

    fn set_for_retransmit(&mut self, timestamp: Instant, delay: Duration) {
        *self = Timer::Retransmit {
            expires_at: timestamp + delay,
        };
    }

    fn set_for_fast_retransmit(&mut self) {
        *self = Timer::FastRetransmit
    }

    fn set_for_zero_window_probe(&mut self, timestamp: Instant, delay: Duration) {
        *self = Timer::ZeroWindowProbe {
            expires_at: timestamp + delay,
            delay,
        }
    }

    fn rewind_zero_window_probe(&mut self, timestamp: Instant) {
        if let Timer::ZeroWindowProbe { mut delay, .. } = *self {
            delay = (delay * 2).min(Duration::from_micros(RTTE_MAX_RTO as _));
            *self = Timer::ZeroWindowProbe {
                expires_at: timestamp + delay,
                delay,
            }
        }
    }

    fn is_idle(&self) -> bool {
        matches!(self, Timer::Idle { .. })
    }

    fn is_zero_window_probe(&self) -> bool {
        matches!(self, Timer::ZeroWindowProbe { .. })
    }

    fn is_retransmit(&self) -> bool {
        matches!(self, Timer::Retransmit { .. } | Timer::FastRetransmit)
    }
}

/// Local receive-half closure state.
///
/// `Shutdown` models POSIX `SHUT_RD` on a live socket: before our FIN the
/// receive ring stays intact and absorbs data (Linux `RCV_SHUTDOWN` semantics).
/// `Orphaned` models a closed/detached socket: no reader will ever return, so
/// empty rings shrink immediately and any new peer payload resets even while
/// `Established` (e.g., while draining staged TX writes before `FIN`).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum RxClosure {
    Open,
    Shutdown,
    Orphaned,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum AckDelayTimer {
    Idle,
    Waiting(Instant),
    Immediate,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
struct Tuple {
    local: IpEndpoint,
    remote: IpEndpoint,
}

impl Display for Tuple {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.local, self.remote)
    }
}

/// A Transmission Control Protocol socket.
///
/// A TCP socket may passively listen for connections or actively connect to another endpoint.
/// Note that, for listening sockets, there is no "backlog"; to be able to simultaneously
/// accept several connections, as many sockets must be allocated, or any new connection
/// attempts will be reset.
#[derive(Debug)]
pub struct Socket {
    state: State,
    timer: Timer,
    rtte: RttEstimator,
    assembler: Assembler,
    rx_buffer: SocketBuffer,
    rx_fin_received: bool,
    /// The peer tore the connection down with an RST, as opposed to every
    /// other way a socket reaches Closed. The owner reads it through
    /// [`Socket::reset_received`] to report ECONNRESET faithfully.
    rst_received: bool,
    /// The most recent active open ended because its deadline or retry budget
    /// expired, rather than because a peer refused it.
    connect_timed_out: bool,
    /// SYN retransmissions emitted by the current active open. The initial
    /// SYN is not included.
    syn_retransmits: u8,
    /// Local receive-half closure state (live `SHUT_RD` vs. detached `close`).
    rx_closure: RxClosure,
    /// Deadline after which an orphaned closing socket auto-aborts into `RstOutbox`.
    orphan_deadline: Option<Instant>,
    tx_buffer: SocketBuffer,
    /// Interval after which, if no inbound packets are received, the connection is aborted.
    timeout: Option<Duration>,
    /// Interval at which keep-alive packets will be sent.
    keep_alive: Option<Duration>,
    /// The time-to-live (IPv4) or hop limit (IPv6) value used in outgoing packets.
    hop_limit: Option<u8>,
    /// Address passed to listen(). Listen address is set when listen() is called and
    /// used every time the socket is reset back to the LISTEN state.
    listen_endpoint: IpListenEndpoint,
    /// Current 4-tuple (local and remote endpoints).
    tuple: Option<Tuple>,
    /// The sequence number corresponding to the beginning of the transmit buffer.
    /// I.e. an ACK(local_seq_no+n) packet removes n bytes from the transmit buffer.
    local_seq_no: TcpSeqNumber,
    /// The sequence number corresponding to the beginning of the receive buffer.
    /// I.e. userspace reading n bytes adds n to remote_seq_no.
    remote_seq_no: TcpSeqNumber,
    /// The last sequence number sent.
    /// I.e. in an idle socket, local_seq_no+tx_buffer.len().
    remote_last_seq: TcpSeqNumber,
    /// The highest sequence-space edge successfully transmitted (SND.MAX).
    /// Unlike `remote_last_seq`, retransmission staging never rewinds it.
    local_seq_max: TcpSeqNumber,
    /// The last acknowledgement number sent.
    /// I.e. in an idle socket, remote_seq_no+rx_buffer.len().
    remote_last_ack: Option<TcpSeqNumber>,
    /// The last window length sent, in bytes: SYN/SYN|ACK window fields are
    /// recorded verbatim (they are never scaled), all others scaled back up
    /// by `remote_win_shift`. Consumers must not shift this value.
    remote_last_win: u32,
    /// The sending window scaling factor advertised to remotes which support RFC 1323.
    /// It is zero if the window <= 64KiB and/or the remote does not support it.
    remote_win_shift: u8,
    /// When set, `remote_win_shift` announces this value instead of the one
    /// derived from the rx ring, and `reset` restores it: the ring may start
    /// smaller than the configured capacity the scale was chosen for.
    win_shift_override: Option<u8>,
    /// Latched rx capacity target; applies once the connection is
    /// synchronized and neither the ring nor assembler holds bytes.
    pending_rx_capacity: Option<usize>,
    /// Latched tx capacity target; applies once the connection is
    /// synchronized and the ring is fully acked and drained.
    pending_tx_capacity: Option<usize>,
    /// The remote window size, relative to local_seq_no
    /// I.e. we're allowed to send octets until local_seq_no+remote_win_len
    remote_win_len: usize,
    /// The receive window scaling factor for remotes which support RFC 1323, None if unsupported.
    remote_win_scale: Option<u8>,
    /// Whether or not the remote supports selective ACK as described in RFC 2018.
    remote_has_sack: bool,
    /// The maximum number of data octets that the remote side may receive.
    remote_mss: usize,
    /// The timestamp of the last packet received.
    remote_last_ts: Option<Instant>,
    /// The sequence number of the last packet received, used for sACK
    local_rx_last_seq: Option<TcpSeqNumber>,
    /// The ACK number of the last packet received.
    local_rx_last_ack: Option<TcpSeqNumber>,
    /// The number of packets received directly after
    /// each other which have the same ACK number.
    local_rx_dup_acks: u8,
    /// The NewReno recovery point (RFC 6582): SND.NXT when the current
    /// loss-recovery episode began; None outside recovery. Partial ACKs
    /// below it retransmit at once, with no fresh dupack run and no second
    /// congestion charge; the episode ends when the cumulative ACK passes
    /// it.
    recovery_point: Option<TcpSeqNumber>,
    /// Where the send edge returns after a staged retransmission, so the
    /// rest of the flight is not resent go-back-N style.
    retransmit_resume: Option<TcpSeqNumber>,
    /// The staged retransmission does not reach past this: the run after
    /// it may be in the peer's hands already.
    retransmit_cap: Option<TcpSeqNumber>,
    /// SND.UNA at the last marks-based RTO; a second RTO with it unmoved
    /// means the receiver reneged on what it SACKed.
    last_rto_una: Option<TcpSeqNumber>,
    /// The sender's transmission scoreboard (see the module doc). Fed by
    /// every dispatch and pruned by every cumulative ACK; SACK marking and
    /// RACK consumption arrive in the following series patches.
    tx_scoreboard: scoreboard::Scoreboard,
    /// DSACK duplicate reports received (RFC 2883) -- each one is peer
    /// evidence of a spurious retransmission. Feeds the adaptive reorder
    /// window and the loss-harness counters.
    rx_dsack_count: u32,
    /// RACK delivery state (RFC 8985).
    rack: RackState,
    /// When the earliest still-open reordering window closes; a parallel
    /// timer folded into `poll_at`, since it can be armed while the
    /// retransmission timer runs.
    rack_reo_timeout: Option<Instant>,
    /// Recently reported SACK first blocks (RFC 2018's suggested queue),
    /// re-reported at current bounds while the data is still held.
    recent_sacks: [Option<(TcpSeqNumber, TcpSeqNumber)>; 3],
    /// A duplicate arrival to report once as a DSACK first block
    /// (RFC 2883) in the next ACK.
    pending_dsack: Option<(TcpSeqNumber, TcpSeqNumber)>,
    /// After a standalone ACK wins a contested slot, give the next one
    /// to data or a due persist probe.
    ack_yields_to_data: bool,
    /// The tail-loss probe timer (RFC 8985 TLP): fires 2 x srtt after the
    /// last send when the flight is quiet, well before the RTO would.
    tlp_pto: Option<Instant>,
    /// The send edge when the probe went out; Some means a probe is
    /// outstanding, and only one flies per flight. A cumulative ACK past
    /// it without a DSACK means the probe repaired a real tail loss.
    tlp_high_seq: Option<TcpSeqNumber>,

    /// Duration for Delayed ACK. If None no ACKs will be delayed.
    ack_delay: Option<Duration>,
    /// Delayed ack timer. If set, packets containing exclusively
    /// ACK or window updates (ie, no data) won't be sent until expiry.
    ack_delay_timer: AckDelayTimer,

    /// Used for rate-limiting: No more challenge ACKs will be sent until this instant.
    challenge_ack_timer: Instant,

    /// Nagle's Algorithm enabled.
    nagle: bool,

    /// The congestion control algorithm.
    congestion_controller: congestion::Cubic,

    /// Configured timestamp generator (socket-level; preserved across resets).
    tsval_generator: Option<TcpTimestampGenerator>,

    /// Whether TCP timestamps are active for the current connection.
    timestamps_enabled: bool,

    /// Most recent peer timestamp accepted (`TS.Recent`, RFC 7323), or `None`
    /// before one has been observed on this connection.
    last_remote_tsval: Option<u32>,

    #[cfg(feature = "async")]
    rx_waker: WakerRegistration,
    #[cfg(feature = "async")]
    tx_waker: WakerRegistration,
}

pub(crate) const DEFAULT_MSS: usize = 536;

/// Lowest peer-advertised MSS honored, preventing packet-per-byte output.
pub(crate) const MIN_REMOTE_MSS: u16 = 48;

fn clamp_remote_mss(mss: u16) -> usize {
    usize::from(mss.max(MIN_REMOTE_MSS))
}

/// The window scale [`Socket::new`] derives for a ring of `capacity` bytes:
/// what a caller constructing a smaller ring passes to
/// [`Socket::new_with_win_shift`] for its configured capacity.
pub fn win_shift_for_capacity(capacity: usize) -> u8 {
    let cap_log2 = mem::size_of::<usize>() * 8 - capacity.leading_zeros() as usize;
    cap_log2.saturating_sub(16) as u8
}

pub(crate) type WireSackRanges = [Option<(u32, u32)>; 3];

impl Socket {
    #[allow(unused_comparisons)] // small usize platforms always pass rx_capacity check
    /// Create a socket using the given buffers.
    /// The out-of-order ceiling a receive ring this size earns: one
    /// recorded run per 4 KiB -- about one hole per three MSS-sized
    /// segments -- capped at 2048 runs (32 KiB of bookkeeping); the
    /// assembler floors it at the deployed constant on its own.
    fn assembler_bound(rx_capacity: usize) -> usize {
        (rx_capacity / 4096).min(2048)
    }

    pub fn new(rx_buffer: SocketBuffer, tx_buffer: SocketBuffer) -> Socket {
        let rx_capacity = rx_buffer.capacity();

        // From RFC 1323:
        // [...] the above constraints imply that 2 * the max window size must be less
        // than 2**31 [...] Thus, the shift count must be limited to 14 (which allows
        // windows of 2**30 = 1 Gbyte).
        #[cfg(not(target_pointer_width = "16"))] // Prevent overflow
        if rx_capacity > (1 << 30) {
            panic!("receiving buffer too large, cannot exceed 1 GiB")
        }

        let mut assembler = Assembler::new();
        assembler.set_bound(Self::assembler_bound(rx_capacity));

        Socket {
            state: State::Closed,
            timer: Timer::new(),
            rtte: RttEstimator::default(),
            assembler,
            tx_buffer,
            rx_buffer,
            rx_fin_received: false,
            rst_received: false,
            connect_timed_out: false,
            syn_retransmits: 0,
            rx_closure: RxClosure::Open,
            orphan_deadline: None,
            timeout: None,
            keep_alive: None,
            hop_limit: None,
            listen_endpoint: IpListenEndpoint::default(),
            tuple: None,
            local_seq_no: TcpSeqNumber::default(),
            remote_seq_no: TcpSeqNumber::default(),
            remote_last_seq: TcpSeqNumber::default(),
            local_seq_max: TcpSeqNumber::default(),
            remote_last_ack: None,
            remote_last_win: 0,
            remote_win_len: 0,
            remote_win_shift: win_shift_for_capacity(rx_capacity),
            win_shift_override: None,
            pending_rx_capacity: None,
            pending_tx_capacity: None,
            remote_win_scale: None,
            remote_has_sack: false,
            remote_mss: DEFAULT_MSS,
            remote_last_ts: None,
            local_rx_last_ack: None,
            local_rx_last_seq: None,
            local_rx_dup_acks: 0,
            recovery_point: None,
            retransmit_resume: None,
            retransmit_cap: None,
            last_rto_una: None,
            tx_scoreboard: scoreboard::Scoreboard::new(),
            rx_dsack_count: 0,
            rack: RackState::new(),
            rack_reo_timeout: None,
            recent_sacks: [None; 3],
            pending_dsack: None,
            ack_yields_to_data: false,
            tlp_pto: None,
            tlp_high_seq: None,
            ack_delay: Some(ACK_DELAY_DEFAULT),
            ack_delay_timer: AckDelayTimer::Idle,
            challenge_ack_timer: Instant::from_secs(0),
            nagle: true,
            tsval_generator: None,
            timestamps_enabled: false,
            last_remote_tsval: None,
            congestion_controller: congestion::Cubic::new(),

            #[cfg(feature = "async")]
            rx_waker: WakerRegistration::new(),
            #[cfg(feature = "async")]
            tx_waker: WakerRegistration::new(),
        }
    }

    /// Create a socket using the given buffers, announcing the given window
    /// scale instead of the one derived from the rx ring.
    ///
    /// This lets a socket start with a small rx ring and grow it later
    /// (`SocketBuffer::grow_to`) up to what the scale can express: the scale
    /// is announced in our SYN or SYN|ACK and is immutable for the
    /// connection thereafter (RFC 7323), so it must be chosen from the
    /// configured capacity, not the allocated one. A ring smaller than
    /// `65535 << win_shift` is wire-legal; the window field simply reads
    /// small.
    ///
    /// # Panics
    /// Panics if `win_shift` exceeds 14, the largest scale RFC 7323 permits.
    pub fn new_with_win_shift(
        rx_buffer: SocketBuffer,
        tx_buffer: SocketBuffer,
        win_shift: u8,
    ) -> Socket {
        assert!(
            win_shift <= 14,
            "window scale must not exceed 14 (RFC 7323)"
        );
        let mut socket = Self::new(rx_buffer, tx_buffer);
        socket.win_shift_override = Some(win_shift);
        socket.remote_win_shift = win_shift;
        socket
    }

    /// Enable or disable TCP Timestamp.
    pub fn set_tsval_generator(&mut self, generator: Option<TcpTimestampGenerator>) {
        self.tsval_generator = generator;
        self.timestamps_enabled = generator.is_some();
    }

    /// Return whether TCP Timestamp is enabled.
    pub fn timestamp_enabled(&self) -> bool {
        self.active_tsval_generator().is_some()
    }

    #[inline]
    fn active_tsval_generator(&self) -> Option<TcpTimestampGenerator> {
        if self.timestamps_enabled {
            self.tsval_generator
        } else {
            None
        }
    }

    fn negotiate_timestamp(&mut self, peer_tsval: Option<u32>) {
        match peer_tsval {
            Some(tsval) if self.timestamp_enabled() => self.last_remote_tsval = Some(tsval),
            None => self.timestamps_enabled = false,
            _ => {}
        }
    }

    /// Register a waker for receive operations.
    ///
    /// The waker is woken on state changes that might affect the return value
    /// of `recv` method calls, such as receiving data, or the socket closing.
    ///
    /// Notes:
    ///
    /// - Only one waker can be registered at a time. If another waker was previously registered,
    ///   it is overwritten and will no longer be woken.
    /// - The Waker is woken only once. Once woken, you must register it again to receive more wakes.
    /// - "Spurious wakes" are allowed: a wake doesn't guarantee the result of `recv` has
    ///   necessarily changed.
    #[cfg(feature = "async")]
    pub fn register_recv_waker(&mut self, waker: &Waker) {
        self.rx_waker.register(waker)
    }

    /// Register a waker for send operations.
    ///
    /// The waker is woken on state changes that might affect the return value
    /// of `send` method calls, such as space becoming available in the transmit
    /// buffer, or the socket closing.
    ///
    /// Notes:
    ///
    /// - Only one waker can be registered at a time. If another waker was previously registered,
    ///   it is overwritten and will no longer be woken.
    /// - The Waker is woken only once. Once woken, you must register it again to receive more wakes.
    /// - "Spurious wakes" are allowed: a wake doesn't guarantee the result of `send` has
    ///   necessarily changed.
    #[cfg(feature = "async")]
    pub fn register_send_waker(&mut self, waker: &Waker) {
        self.tx_waker.register(waker)
    }

    #[cfg(feature = "async")]
    pub(crate) fn wake(&mut self) {
        self.rx_waker.wake();
        self.tx_waker.wake();
    }

    /// Return the timeout duration.
    ///
    /// See also the [set_timeout](#method.set_timeout) method.
    pub fn timeout(&self) -> Option<Duration> {
        self.timeout
    }

    /// Return the ACK delay duration.
    ///
    /// See also the [set_ack_delay](#method.set_ack_delay) method.
    pub fn ack_delay(&self) -> Option<Duration> {
        self.ack_delay
    }

    /// Return whether Nagle's Algorithm is enabled.
    ///
    /// See also the [set_nagle_enabled](#method.set_nagle_enabled) method.
    pub fn nagle_enabled(&self) -> bool {
        self.nagle
    }

    /// Return the current window field value, including scaling according to RFC 1323.
    ///
    /// Used in internal calculations as well as packet generation.
    #[inline]
    fn scaled_window(&self) -> u16 {
        u16::try_from(self.rx_buffer.window() >> self.remote_win_shift).unwrap_or(u16::MAX)
    }

    /// Return the last window field value, including scaling according to RFC 1323.
    ///
    /// Used in internal calculations as well as packet generation.
    ///
    /// Unlike `remote_last_win`, we take into account new packets received (but not acknowledged)
    /// since the last window update and adjust the window length accordingly. This ensures a fair
    /// comparison between the last window length and the new window length we're going to
    /// advertise.
    #[inline]
    fn last_scaled_window(&self) -> Option<u16> {
        let last_ack = self.remote_last_ack?;
        let next_ack = self.remote_seq_no + self.rx_buffer.len();

        let last_win = self.remote_last_win as usize;
        // The advertised right edge covers everything the receive path
        // accepted, so this cannot go negative; if it ever did, report no
        // previous window rather than panicking on the dispatch path.
        let last_win_adjusted = (last_ack + last_win).checked_sub(next_ack)?;

        Some(u16::try_from(last_win_adjusted >> self.remote_win_shift).unwrap_or(u16::MAX))
    }

    /// Set the timeout duration.
    ///
    /// A socket with a timeout duration set will abort the connection if either of the following
    /// occurs:
    ///
    ///   * After a [connect](#method.connect) call, the remote endpoint does not respond within
    ///     the specified duration;
    ///   * After establishing a connection, there is data in the transmit buffer and the remote
    ///     endpoint exceeds the specified duration between any two packets it sends;
    ///   * After enabling [keep-alive](#method.set_keep_alive), the remote endpoint exceeds
    ///     the specified duration between any two packets it sends.
    pub fn set_timeout(&mut self, duration: Option<Duration>) {
        self.timeout = duration
    }

    /// Set the ACK delay duration.
    ///
    /// By default, the ACK delay is set to 10ms.
    pub fn set_ack_delay(&mut self, duration: Option<Duration>) {
        self.ack_delay = duration
    }

    /// Enable or disable Nagle's Algorithm.
    ///
    /// Also known as "tinygram prevention". By default, it is enabled.
    /// Disabling it is equivalent to Linux's TCP_NODELAY flag.
    ///
    /// When enabled, Nagle's Algorithm prevents sending segments smaller than MSS if
    /// there is data in flight (sent but not acknowledged). In other words, it ensures
    /// at most only one segment smaller than MSS is in flight at a time.
    ///
    /// It ensures better network utilization by preventing sending many very small packets,
    /// at the cost of increased latency in some situations, particularly when the remote peer
    /// has ACK delay enabled.
    pub fn set_nagle_enabled(&mut self, enabled: bool) {
        self.nagle = enabled
    }

    /// Return the keep-alive interval.
    ///
    /// See also the [set_keep_alive](#method.set_keep_alive) method.
    pub fn keep_alive(&self) -> Option<Duration> {
        self.keep_alive
    }

    /// Set the keep-alive interval.
    ///
    /// An idle socket with a keep-alive interval set will transmit a "keep-alive ACK" packet
    /// every time it receives no communication during that interval. As a result, three things
    /// may happen:
    ///
    ///   * The remote endpoint is fine and answers with an ACK packet.
    ///   * The remote endpoint has rebooted and answers with an RST packet.
    ///   * The remote endpoint has crashed and does not answer.
    ///
    /// The keep-alive functionality together with the timeout functionality allows to react
    /// to these error conditions.
    pub fn set_keep_alive(&mut self, interval: Option<Duration>) {
        self.keep_alive = interval;
        if self.keep_alive.is_some() {
            // If the connection is idle and we've just set the option, it would not take effect
            // until the next packet, unless we wind up the timer explicitly.
            self.timer.set_keep_alive();
        }
    }

    /// Return the time-to-live (IPv4) or hop limit (IPv6) value used in outgoing packets.
    ///
    /// See also the [set_hop_limit](#method.set_hop_limit) method
    pub fn hop_limit(&self) -> Option<u8> {
        self.hop_limit
    }

    /// Set the time-to-live (IPv4) or hop limit (IPv6) value used in outgoing packets.
    ///
    /// A socket without an explicitly set hop limit value uses the default [IANA recommended]
    /// value (64).
    ///
    /// # Panics
    ///
    /// This function panics if a hop limit value of 0 is given. See [RFC 1122 § 3.2.1.7].
    ///
    /// [IANA recommended]: https://www.iana.org/assignments/ip-parameters/ip-parameters.xhtml
    /// [RFC 1122 § 3.2.1.7]: https://tools.ietf.org/html/rfc1122#section-3.2.1.7
    pub fn set_hop_limit(&mut self, hop_limit: Option<u8>) {
        // A host MUST NOT send a datagram with a hop limit value of 0
        if let Some(0) = hop_limit {
            panic!("the time-to-live value of a packet must not be zero")
        }

        self.hop_limit = hop_limit
    }

    /// Return the listen endpoint
    #[inline]
    /// The key ingress demux finds this socket under, if any. `None` mirrors
    /// exactly what `accepts()` would refuse outright: a Closed socket has no
    /// identity even while its tuple field lingers ahead of the departing RST,
    /// and a never-listened socket (port 0) matches nothing.
    pub(crate) fn demux_key(&self) -> Option<crate::socket::DemuxKey> {
        use crate::socket::DemuxKey;

        if matches!(self.state, State::Closed | State::TimeWait) {
            return None;
        }
        if let Some(tuple) = &self.tuple {
            return Some(DemuxKey::TcpTuple {
                local: tuple.local,
                remote: tuple.remote,
            });
        }
        if self.state == State::Listen && self.listen_endpoint.port != 0 {
            return Some(DemuxKey::TcpListen(self.listen_endpoint));
        }
        None
    }

    pub fn listen_endpoint(&self) -> IpListenEndpoint {
        self.listen_endpoint
    }

    /// Return the local endpoint, or None if not connected.
    #[inline]
    pub fn local_endpoint(&self) -> Option<IpEndpoint> {
        Some(self.tuple?.local)
    }

    /// Return the remote endpoint, or None if not connected.
    #[inline]
    pub fn remote_endpoint(&self) -> Option<IpEndpoint> {
        Some(self.tuple?.remote)
    }

    /// Whether an ICMP quote names sequence space that was transmitted,
    /// remains outstanding, and has not been reported through SACK.
    pub(crate) fn has_outstanding_unsacked(&self, seq: TcpSeqNumber) -> bool {
        self.local_seq_no <= seq
            && seq < self.local_seq_max
            && self.tx_scoreboard.contains_unsacked(seq)
    }

    /// The payload MSS used on this path before a PMTU decrease.
    pub(crate) fn effective_mss_for_pmtu(&self, path_mtu: usize) -> usize {
        let ip_header_len = match self.tuple.unwrap().local.addr {
            #[cfg(feature = "proto-ipv4")]
            IpAddress::Ipv4(_) => crate::wire::IPV4_HEADER_LEN,
            #[cfg(feature = "proto-ipv6")]
            IpAddress::Ipv6(_) => crate::wire::IPV6_HEADER_LEN,
        };
        // A timestamp option occupies ten bytes plus two bytes of padding.
        let tcp_header_len = TCP_HEADER_LEN + if self.timestamp_enabled() { 12 } else { 0 };
        self.remote_mss
            .min(path_mtu - ip_header_len - tcp_header_len)
    }

    /// Mark no more than one pre-decrease wire segment for retransmission.
    pub(crate) fn mark_pmtu_loss(&mut self, seq: TcpSeqNumber, old_mss: usize) {
        debug_assert!(self.has_outstanding_unsacked(seq));
        let end = (seq + old_mss).min(self.local_seq_max);
        self.tx_scoreboard.mark_lost(seq, end);
        self.tlp_pto = None;
    }

    /// Return the connection state, in terms of the TCP state machine.
    #[inline]
    pub fn state(&self) -> State {
        self.state
    }

    /// Whether the peer tore this connection down with an RST -- the one
    /// road to Closed that owes the owner ECONNRESET rather than a plain
    /// not-connected. Sticky until the socket is reused.
    #[inline]
    pub fn reset_received(&self) -> bool {
        self.rst_received
    }

    /// Whether the current active open ended by exhausting a local bound.
    #[inline]
    pub fn connect_timed_out(&self) -> bool {
        self.connect_timed_out
    }

    /// Clear all per-connection and per-peer state while preserving
    /// socket-level and listener-configured properties. Exhaustively
    /// destructures `Self` so any new field must be classified explicitly.
    fn clear_connection_state(&mut self) {
        let rx_capacity = self.rx_buffer.capacity();
        let Self {
            state: _,
            timeout: _,
            keep_alive: _,
            hop_limit: _,
            listen_endpoint: _,
            win_shift_override,
            pending_rx_capacity: _,
            pending_tx_capacity: _,
            ack_delay: _,
            challenge_ack_timer: _,
            nagle: _,
            tsval_generator,
            #[cfg(feature = "async")]
                rx_waker: _,
            #[cfg(feature = "async")]
                tx_waker: _,
            timer,
            rtte,
            assembler,
            rx_buffer,
            rx_fin_received,
            rst_received,
            connect_timed_out,
            syn_retransmits,
            rx_closure,
            orphan_deadline,
            tx_buffer,
            tuple,
            local_seq_no,
            remote_seq_no,
            remote_last_seq,
            local_seq_max,
            remote_last_ack,
            remote_last_win,
            remote_win_shift,
            remote_win_len,
            remote_win_scale,
            remote_has_sack,
            remote_mss,
            remote_last_ts,
            local_rx_last_seq,
            local_rx_last_ack,
            local_rx_dup_acks,
            recovery_point,
            retransmit_resume,
            retransmit_cap,
            last_rto_una,
            tx_scoreboard,
            rx_dsack_count,
            rack,
            rack_reo_timeout,
            recent_sacks,
            pending_dsack,
            ack_yields_to_data,
            tlp_pto,
            tlp_high_seq,
            ack_delay_timer,
            congestion_controller,
            timestamps_enabled,
            last_remote_tsval,
        } = self;

        *timer = Timer::new();
        *rtte = RttEstimator::default();
        *assembler = Assembler::new();
        assembler.set_bound(Self::assembler_bound(rx_capacity));
        tx_buffer.clear();
        rx_buffer.clear();
        *rx_fin_received = false;
        *rst_received = false;
        *connect_timed_out = false;
        *syn_retransmits = 0;
        *rx_closure = RxClosure::Open;
        *orphan_deadline = None;
        *tuple = None;
        *local_seq_no = TcpSeqNumber::default();
        *remote_seq_no = TcpSeqNumber::default();
        *remote_last_seq = TcpSeqNumber::default();
        *local_seq_max = TcpSeqNumber::default();
        *remote_last_ack = None;
        *remote_last_win = 0;
        *remote_win_shift =
            win_shift_override.unwrap_or_else(|| win_shift_for_capacity(rx_capacity));
        *remote_win_len = 0;
        *remote_win_scale = None;
        *remote_has_sack = false;
        *remote_mss = DEFAULT_MSS;
        *remote_last_ts = None;
        *local_rx_last_seq = None;
        *local_rx_last_ack = None;
        *local_rx_dup_acks = 0;
        *recovery_point = None;
        *retransmit_resume = None;
        *retransmit_cap = None;
        *last_rto_una = None;
        tx_scoreboard.clear();
        *rx_dsack_count = 0;
        *rack = RackState::new();
        *rack_reo_timeout = None;
        *recent_sacks = [None; 3];
        *pending_dsack = None;
        *ack_yields_to_data = false;
        *tlp_pto = None;
        *tlp_high_seq = None;
        *ack_delay_timer = AckDelayTimer::Idle;
        *congestion_controller = congestion::Cubic::new();
        *timestamps_enabled = tsval_generator.is_some();
        *last_remote_tsval = None;
    }

    fn reset(&mut self) {
        self.clear_connection_state();
        self.state = State::Closed;
        self.listen_endpoint = IpListenEndpoint::default();
        // A latched growth must not survive into a reused socket's next
        // connection: its owner re-decides the sizes.
        self.pending_rx_capacity = None;
        self.pending_tx_capacity = None;
        self.challenge_ack_timer = Instant::from_secs(0);

        #[cfg(feature = "async")]
        {
            self.rx_waker.wake();
            self.tx_waker.wake();
        }
    }

    /// Start listening on the given endpoint.
    ///
    /// This function returns `Err(Error::InvalidState)` if the socket was already open
    /// (see [is_open](#method.is_open)), and `Err(Error::Unaddressable)`
    /// if the port in the given endpoint is zero.
    pub(crate) fn listen<T>(&mut self, local_endpoint: T) -> Result<(), ListenError>
    where
        T: Into<IpListenEndpoint>,
    {
        let local_endpoint = local_endpoint.into();
        if local_endpoint.port == 0 {
            return Err(ListenError::Unaddressable);
        }

        if self.is_open() {
            // If we were already listening to same endpoint there is nothing to do; exit early.
            //
            // In the past listening on an socket that was already listening was an error,
            // however this makes writing an acceptor loop with multiple sockets impossible.
            // Without this early exit, if you tried to listen on a socket that's already listening you'll
            // immediately get an error. The only way around this is to abort the socket first
            // before listening again, but this means that incoming connections can actually
            // get aborted between the abort() and the next listen().
            if matches!(self.state, State::Listen) && self.listen_endpoint == local_endpoint {
                return Ok(());
            } else {
                return Err(ListenError::InvalidState);
            }
        }

        self.reset();
        self.listen_endpoint = local_endpoint;
        self.tuple = None;
        self.set_state(State::Listen);
        Ok(())
    }

    /// Materialize an `Established` passive socket from a completed
    /// `ListenTable` `SynRequest` or verified SYN cookie. Returns `None` on OOM
    /// without panicking so the peer can retransmit.
    pub(crate) fn try_new_accepted(now: Instant, params: AcceptedParams) -> Option<Self> {
        let rx_buffer = SocketBuffer::try_new(params.config.rx_capacity)?;
        let tx_buffer = SocketBuffer::try_new(params.config.tx_capacity)?;
        let mut socket = Socket::new(rx_buffer, tx_buffer);
        socket.set_hop_limit(Some(params.config.hop_limit));
        socket.set_nagle_enabled(params.config.nagle);
        socket.set_ack_delay(params.config.ack_delay);
        socket.set_keep_alive(params.config.keep_alive);
        socket.set_timeout(params.config.timeout);
        socket.set_tsval_generator(params.tsval_generator);

        socket.tuple = Some(Tuple {
            local: params.local,
            remote: params.remote,
        });
        socket.local_seq_no = params.snd_nxt;
        socket.remote_last_seq = params.snd_nxt;
        socket.local_seq_max = params.snd_nxt;
        socket.remote_seq_no = params.rcv_nxt;
        socket.remote_last_ack = Some(params.rcv_nxt);
        socket.remote_last_win = u32::from(params.advertised_win);

        socket.remote_mss = clamp_remote_mss(params.remote_mss);
        socket.congestion_controller.set_mss(socket.remote_mss);
        socket.remote_has_sack = params.peer_sack;
        socket.remote_win_scale = params.peer_wscale;
        socket.remote_win_shift = params.local_wscale.unwrap_or(0);
        socket.remote_win_len = (params.remote_window as usize) << params.peer_wscale.unwrap_or(0);
        socket
            .congestion_controller
            .set_remote_window(socket.remote_win_len);

        socket.negotiate_timestamp(params.peer_tsval);
        if let Some(rtt_us) = params.initial_rtt_us {
            socket.rtte.sample(rtt_us);
        }
        socket.remote_last_ts = Some(now);
        socket.set_state(State::Established);
        socket.timer.set_for_idle(now, socket.keep_alive);
        Some(socket)
    }

    /// Adopt the connection a verified SYN cookie proves, going straight to
    /// ESTABLISHED: the stateless replacement for the handshake a socket
    /// would have carried.
    ///
    /// The socket must be fresh: its rings and announced window shift are
    /// taken as built, so the caller must construct it with the same sizing
    /// the cookie SYN|ACK advertised for this listener. Configured growth is
    /// requested after this returns -- the socket is established with empty
    /// rings, so it applies immediately. What a normal handshake would have
    /// learned and cannot be recovered stays at its defaults -- most notably
    /// the RTT estimate, which seeds from the first data exchange instead.
    pub(crate) fn restore_from_cookie(
        &mut self,
        cx: &mut Context,
        restore: &TcpCookieRestore,
    ) -> Result<(), ListenError> {
        if self.is_open() {
            return Err(ListenError::InvalidState);
        }
        if restore.local.port == 0
            || restore.remote.port == 0
            || restore.remote.addr.is_unspecified()
        {
            return Err(ListenError::Unaddressable);
        }
        if cx.has_time_wait_tuple(restore.local, restore.remote)
            || cx.has_syn_request_tuple(restore.local, restore.remote)
        {
            return Err(ListenError::InvalidState);
        }

        self.reset();
        self.tuple = Some(Tuple {
            local: restore.local,
            remote: restore.remote,
        });

        self.local_seq_no = restore.snd_nxt;
        self.remote_last_seq = restore.snd_nxt;
        self.local_seq_max = restore.snd_nxt;
        self.remote_seq_no = restore.rcv_nxt;
        self.remote_last_ack = Some(restore.rcv_nxt);
        // What the SYN|ACK advertised: the fresh ring, unscaled (RFC 7323:
        // SYN segments carry unscaled windows). Growth applied at the
        // ESTABLISHED edge below widens past this, and the next segment we
        // send updates the peer.
        self.remote_last_win = u16::try_from(self.rx_buffer.window())
            .unwrap_or(u16::MAX)
            .into();

        self.remote_mss = clamp_remote_mss(restore.remote_mss);
        self.congestion_controller.set_mss(self.remote_mss);
        self.remote_has_sack = restore.peer_sack;
        self.remote_win_scale = restore.peer_wscale;
        if self.remote_win_scale.is_none() {
            self.remote_win_shift = 0;
        }
        self.remote_win_len = (restore.remote_window as usize) << restore.peer_wscale.unwrap_or(0);
        self.congestion_controller
            .set_remote_window(self.remote_win_len);

        self.negotiate_timestamp(restore.peer_tsval);
        self.remote_last_ts = Some(cx.now());

        self.set_state(State::Established);
        self.timer.set_for_idle(cx.now(), self.keep_alive);
        Ok(())
    }

    /// Connect to a given endpoint.
    ///
    /// External callers reach this through
    /// [`SocketSet::tcp_connect`](crate::iface::SocketSet::tcp_connect), which
    /// keeps the socket's demux identity set-visible. The local port must be
    /// provided explicitly. Assuming `fn get_ephemeral_port() -> u16`
    /// allocates a port between 49152 and 65535, a connection may be
    /// established as follows:
    ///
    /// ```no_run
    /// # #[cfg(all(
    /// #     feature = "medium-ethernet",
    /// #     feature = "proto-ipv4",
    /// # ))]
    /// # {
    /// # use moto_netstack::socket::tcp::{Socket, SocketBuffer};
    /// # use moto_netstack::iface::{Interface, SocketSet};
    /// # use moto_netstack::wire::IpAddress;
    /// #
    /// # fn get_ephemeral_port() -> u16 {
    /// #     49152
    /// # }
    /// #
    /// # let mut sockets = SocketSet::new();
    /// # let handle = sockets.add(0, Socket::new(
    /// #     SocketBuffer::new(vec![0; 1200]),
    /// #     SocketBuffer::new(vec![0; 1200])
    /// # ));
    /// #
    /// # let mut iface: Interface = todo!();
    /// #
    /// sockets.tcp_connect(
    ///     handle,
    ///     iface.context(),
    ///     (IpAddress::v4(10, 0, 0, 1), 80),
    ///     get_ephemeral_port()
    /// ).unwrap();
    /// # }
    /// ```
    ///
    /// The local address may optionally be provided.
    ///
    /// This function returns an error if the socket was open; see [is_open](#method.is_open).
    /// It also returns an error if the local or remote port is zero, or if the remote address
    /// is unspecified.
    pub(crate) fn connect<T, U>(
        &mut self,
        cx: &mut Context,
        remote_endpoint: T,
        local_endpoint: U,
    ) -> Result<(), ConnectError>
    where
        T: Into<IpEndpoint>,
        U: Into<IpListenEndpoint>,
    {
        let remote_endpoint: IpEndpoint = remote_endpoint.into();
        let local_endpoint: IpListenEndpoint = local_endpoint.into();

        if self.is_open() {
            return Err(ConnectError::InvalidState);
        }
        if remote_endpoint.port == 0 || remote_endpoint.addr.is_unspecified() {
            return Err(ConnectError::Unaddressable);
        }
        if local_endpoint.port == 0 {
            return Err(ConnectError::Unaddressable);
        }

        // If local address is not provided, choose it automatically.
        let local_endpoint = IpEndpoint {
            addr: match local_endpoint.addr {
                Some(addr) => {
                    if addr.is_unspecified() {
                        return Err(ConnectError::Unaddressable);
                    }
                    addr
                }
                None => cx
                    .get_source_address(&remote_endpoint.addr)
                    .ok_or(ConnectError::Unaddressable)?,
            },
            port: local_endpoint.port,
        };

        if local_endpoint.addr.version() != remote_endpoint.addr.version() {
            return Err(ConnectError::Unaddressable);
        }
        if cx.has_time_wait_tuple(local_endpoint, remote_endpoint)
            || cx.has_syn_request_tuple(local_endpoint, remote_endpoint)
        {
            return Err(ConnectError::Unaddressable);
        }

        self.reset();
        self.tuple = Some(Tuple {
            local: local_endpoint,
            remote: remote_endpoint,
        });
        self.set_state(State::SynSent);

        let seq = Self::initial_seq_no(cx, local_endpoint, remote_endpoint);
        self.local_seq_no = seq;
        self.remote_last_seq = seq;
        self.local_seq_max = seq;
        Ok(())
    }

    fn initial_seq_no(cx: &Context, local: IpEndpoint, remote: IpEndpoint) -> TcpSeqNumber {
        cx.tcp_isn(local, remote)
    }

    /// Close the transmit half of the full-duplex connection.
    ///
    /// Note that there is no corresponding function for the receive half of the full-duplex
    /// connection; only the remote end can close it. If you no longer wish to receive any
    /// data and would like to reuse the socket right away, use [abort](#method.abort).
    pub(crate) fn close(&mut self) {
        match self.state {
            // In LISTEN and SYN-SENT there is no synchronized connection
            // (RFC 9293 §3.10.3); delete the TCB without sending an RST.
            State::Listen | State::SynSent => self.reset(),
            // In the SYN-RECEIVED, ESTABLISHED and CLOSE-WAIT states the transmit half
            // of the connection is open, and needs to be explicitly closed with a FIN.
            State::SynReceived | State::Established => self.set_state(State::FinWait1),
            State::CloseWait => self.set_state(State::LastAck),
            // In the FIN-WAIT-1, FIN-WAIT-2, CLOSING, LAST-ACK, TIME-WAIT and CLOSED states,
            // the transmit half of the connection is already closed, and no further
            // action is needed.
            State::FinWait1
            | State::FinWait2
            | State::Closing
            | State::TimeWait
            | State::LastAck
            | State::Closed => (),
        }
    }

    /// Mark the receive half shut down on a live socket (POSIX `SHUT_RD`).
    ///
    /// While `Established`, the receive ring stays intact and keeps absorbing
    /// peer data (Linux `RCV_SHUTDOWN` semantics). Once the send half closes
    /// (or peer FIN arrives), un-ACKed out-of-order segments are reneged,
    /// empty rings shrink to their floors, and new data in `FinWait1 |
    /// FinWait2` triggers an RST. Does not downgrade `Orphaned`.
    pub fn set_rx_shutdown(&mut self) {
        if self.rx_closure == RxClosure::Open {
            self.rx_closure = RxClosure::Shutdown;
        }
        self.release_orphan_rings();
    }

    /// Mark the socket orphaned (owner closed and detached it).
    ///
    /// Immediately reneges un-ACKed out-of-order segments, shrinks an empty
    /// receive ring even in `Established`, shrinks both rings to 1 byte on
    /// `Closed`, and answers any new incoming payload before the peer's FIN
    /// with an RST so detached TX drains never silently swallow unread data.
    pub fn set_orphaned(&mut self) {
        self.rx_closure = RxClosure::Orphaned;
        self.release_orphan_rings();
    }

    /// Aborts the connection, if any.
    ///
    /// This function instantly closes the socket. One reset packet will be sent to the remote
    /// endpoint.
    ///
    /// In terms of the TCP state machine, the socket may be in any state and is moved to
    /// the `CLOSED` state.
    pub(crate) fn abort(&mut self) {
        self.finish_staged_retransmit();
        match self.state {
            State::Closed => {}
            // RFC 9293 §3.10.4: ABORT in LISTEN, SYN-SENT, or TIME-WAIT deletes
            // the TCB without sending an RST.
            State::Listen | State::SynSent | State::TimeWait => self.reset(),
            State::SynReceived
            | State::Established
            | State::FinWait1
            | State::FinWait2
            | State::CloseWait
            | State::Closing
            | State::LastAck => self.set_state(State::Closed),
        }
    }

    /// Detach the socket as a closing orphan bounded by `deadline`.
    ///
    /// Fallibly appends `tail` to `tx_buffer` when the send half is still open,
    /// transitions `SynReceived | Established -> FinWait1` and `CloseWait ->
    /// LastAck`, shrinks empty rings (`rx_buffer` to `ORPHAN_RING_FLOOR` or `0`
    /// once peer `FIN` is received, empty send-closed `tx_buffer` to `0`), and
    /// arms `orphan_deadline`. Returns `false` without mutating protocol state
    /// if `tail` cannot be allocated.
    pub(crate) fn close_orphaned(&mut self, tail: &[u8], deadline: Instant) -> bool {
        match self.state {
            State::Closed | State::TimeWait => {
                self.rx_closure = RxClosure::Orphaned;
                self.orphan_deadline = None;
                self.release_orphan_rings();
                return true;
            }
            State::Listen | State::SynSent => {
                self.reset();
                return true;
            }
            State::SynReceived
            | State::Established
            | State::FinWait1
            | State::FinWait2
            | State::CloseWait
            | State::Closing
            | State::LastAck => {}
        }

        if !tail.is_empty() && self.may_send() {
            if !self.tx_buffer.try_append_slice(tail) {
                return false;
            }
            self.pending_tx_capacity = None;
        }

        self.rx_closure = RxClosure::Orphaned;
        self.orphan_deadline = Some(deadline);
        self.close();
        self.release_orphan_rings();
        true
    }

    /// Abort an expired orphan, returning `Some(rst)` (where `rst` is any owed
    /// RST tuple for `RstOutbox`) after releasing both rings to 0 bytes and
    /// resetting the socket to `Closed`. Returns `None` if not expired.
    pub(crate) fn abort_expired_orphan(&mut self, now: Instant) -> Option<Option<AbortRst>> {
        if !self.is_open() || !self.orphan_deadline.is_some_and(|d| now >= d) {
            return None;
        }
        let rst = self.take_abort_rst();
        // Keep RxClosure::Orphaned across set_state(Closed) so release_orphan_rings()
        // drops both ring allocations to 0 bytes before reset() clears protocol state.
        self.set_state(State::Closed);
        self.reset();
        Some(rst)
    }

    /// Extract the `(local, remote, seq, ack, hop_limit)` reset owed on an
    /// immediate abort, or `None` when the state owes no RST (RFC 9293 §3.10.4).
    pub(crate) fn take_abort_rst(&mut self) -> Option<AbortRst> {
        self.finish_staged_retransmit();
        match self.state {
            State::Listen | State::SynSent | State::TimeWait => None,
            State::Closed
            | State::SynReceived
            | State::Established
            | State::FinWait1
            | State::FinWait2
            | State::CloseWait
            | State::Closing
            | State::LastAck => {
                let tuple = self.tuple.take()?;
                Some((
                    tuple.local,
                    tuple.remote,
                    self.remote_last_seq,
                    self.remote_seq_no + self.rx_buffer.len(),
                    self.hop_limit.unwrap_or(64),
                ))
            }
        }
    }

    /// Hand wire ownership to `Interface::time_wait`, detaching this socket
    /// from wire demux and timers while keeping `State::TimeWait` and any
    /// unread bytes in `rx_buffer` readable by an attached client.
    ///
    /// Returns `(entry, need_ack)` where `need_ack` is true when peer's `FIN`
    /// still requires an immediate `ACK`.
    pub(crate) fn detach_to_time_wait(
        &mut self,
        id: u64,
        now: Instant,
    ) -> Option<(crate::iface::TimeWaitEntry, bool)> {
        self.finish_staged_retransmit();
        let tuple = self.tuple.take()?;
        let snd_nxt = self.local_seq_no.max(self.remote_last_seq);
        let rcv_nxt = self.remote_seq_no + self.rx_buffer.len();
        let need_ack = self.ack_to_transmit();
        let rcv_wnd = match self.remote_last_ack {
            Some(last_ack) => {
                (last_ack + self.remote_last_win as usize)
                    .max(rcv_nxt)
                    .min(rcv_nxt + self.rx_buffer.window())
                    - rcv_nxt
            }
            None => self.rx_buffer.window(),
        }
        .min(u32::MAX as usize) as u32;
        let ts_recent = if self.timestamp_enabled() {
            self.last_remote_tsval
        } else {
            None
        };
        let tsval_generator = self.active_tsval_generator();
        let hop_limit = self.hop_limit.unwrap_or(64);

        self.timer = Timer::new();
        self.orphan_deadline = None;
        self.assembler = Assembler::new();
        self.recent_sacks = [None; 3];
        self.ack_delay_timer = AckDelayTimer::Idle;
        self.rack_reo_timeout = None;
        self.tlp_pto = None;
        self.remote_last_ack = Some(rcv_nxt);

        let entry = crate::iface::TimeWaitEntry {
            id,
            local: tuple.local,
            remote: tuple.remote,
            snd_nxt,
            rcv_nxt,
            rcv_wnd,
            ts_recent,
            tsval_generator,
            hop_limit,
            expires_at: crate::iface::TimeWaitEntry::expires_from(now),
            challenge_ack_at: crate::iface::TimeWaitEntry::INITIAL_CHALLENGE_ACK_AT,
            pending_ack: false,
        };
        Some((entry, need_ack))
    }

    /// Fail an active open before its SYN reached the peer.
    pub(crate) fn fail_connect(&mut self) {
        debug_assert_eq!(self.state, State::SynSent);
        // There is no peer to reset when neighbor discovery failed, and
        // retaining the tuple would make CLOSED dispatch try to resolve it.
        self.reset();
    }

    /// Return whether the socket is passively listening for incoming connections.
    ///
    /// In terms of the TCP state machine, the socket must be in the `LISTEN` state.
    #[inline]
    pub fn is_listening(&self) -> bool {
        match self.state {
            State::Listen => true,
            _ => false,
        }
    }

    /// Return whether the socket is open.
    ///
    /// This function returns true if the socket will process incoming or dispatch outgoing
    /// packets. Note that this does not mean that it is possible to send or receive data through
    /// the socket; for that, use [can_send](#method.can_send) or [can_recv](#method.can_recv).
    ///
    /// In terms of the TCP state machine, the socket must not be in the `CLOSED`
    /// or `TIME-WAIT` states.
    #[inline]
    pub fn is_open(&self) -> bool {
        match self.state {
            State::Closed => false,
            State::TimeWait => false,
            _ => true,
        }
    }

    /// Return whether a connection is active.
    ///
    /// This function returns true if the socket is actively exchanging packets with
    /// a remote endpoint. Note that this does not mean that it is possible to send or receive
    /// data through the socket; for that, use [can_send](#method.can_send) or
    /// [can_recv](#method.can_recv).
    ///
    /// If a connection is established, [abort](#method.close) will send a reset to
    /// the remote endpoint.
    ///
    /// In terms of the TCP state machine, the socket must not be in the `CLOSED`, `TIME-WAIT`,
    /// or `LISTEN` state.
    #[inline]
    pub fn is_active(&self) -> bool {
        match self.state {
            State::Closed => false,
            State::TimeWait => false,
            State::Listen => false,
            _ => true,
        }
    }

    /// Return whether the transmit half of the full-duplex connection is open.
    ///
    /// This function returns true if it's possible to send data and have it arrive
    /// to the remote endpoint. However, it does not make any guarantees about the state
    /// of the transmit buffer, and even if it returns true, [send](#method.send) may
    /// not be able to enqueue any octets.
    ///
    /// In terms of the TCP state machine, the socket must be in the `ESTABLISHED` or
    /// `CLOSE-WAIT` state.
    #[inline]
    pub fn may_send(&self) -> bool {
        match self.state {
            State::Established => true,
            // In CLOSE-WAIT, the remote endpoint has closed our receive half of the connection
            // but we still can transmit indefinitely.
            State::CloseWait => true,
            _ => false,
        }
    }

    /// Return whether the receive half of the full-duplex connection is open.
    ///
    /// This function returns true if it's possible to receive data from the remote endpoint.
    /// It will return true while there is data in the receive buffer, and if there isn't,
    /// as long as the remote endpoint has not closed the connection.
    ///
    /// In terms of the TCP state machine, the socket must be in the `ESTABLISHED`,
    /// `FIN-WAIT-1`, or `FIN-WAIT-2` state, or have data in the receive buffer instead.
    #[inline]
    pub fn may_recv(&self) -> bool {
        match self.state {
            State::Established => true,
            // In FIN-WAIT-1/2, we have closed our transmit half of the connection but
            // we still can receive indefinitely.
            State::FinWait1 | State::FinWait2 => true,
            // If we have something in the receive buffer, we can receive that.
            _ if self.can_recv() => true,
            _ => false,
        }
    }

    /// Check whether the transmit half of the full-duplex connection is open
    /// (see [may_send](#method.may_send)), and the transmit buffer is not full.
    #[inline]
    pub fn can_send(&self) -> bool {
        if !self.may_send() {
            return false;
        }

        !self.tx_buffer.is_full()
    }

    /// Return the maximum number of bytes inside the recv buffer.
    #[inline]
    pub fn recv_capacity(&self) -> usize {
        self.rx_buffer.capacity()
    }

    /// Return the maximum number of bytes inside the transmit buffer.
    #[inline]
    pub fn send_capacity(&self) -> usize {
        self.tx_buffer.capacity()
    }

    /// Return the receive capacity the socket is committed to: the ring
    /// capacity, or the pending growth target if one is latched.
    #[inline]
    pub fn effective_recv_capacity(&self) -> usize {
        self.pending_rx_capacity
            .unwrap_or_else(|| self.rx_buffer.capacity())
    }

    /// Return the transmit capacity the socket is committed to: the ring
    /// capacity, or the pending growth target if one is latched.
    #[inline]
    pub fn effective_send_capacity(&self) -> usize {
        self.pending_tx_capacity
            .unwrap_or_else(|| self.tx_buffer.capacity())
    }

    /// Growth waits until the connection is synchronized: applying a
    /// configured size to a listener-pool or handshaking socket would
    /// defeat lazily-built backlog rings.
    fn growth_deferred(&self) -> bool {
        matches!(
            self.state,
            State::Closed | State::Listen | State::SynSent | State::SynReceived
        )
    }

    /// Request that the receive ring grow to `bytes` capacity.
    ///
    /// The request is clamped to `65535 << shift`, the most the announced
    /// window scale can express; growth never re-announces the shift
    /// (RFC 7323 makes the scale immutable once sent). It applies at the
    /// first moment the connection is synchronized and neither the ring nor
    /// out-of-order assembler holds bytes: immediately if those conditions
    /// already hold, at the ESTABLISHED edge, or when the ring is fully read
    /// out. A request at or below the current capacity clears any pending growth
    /// (shrinking is not supported).
    pub fn grow_rx_capacity(&mut self, bytes: usize) {
        if self.rx_ring_reclaimable() {
            self.pending_rx_capacity = None;
            return;
        }
        let target = bytes.min(65535usize << self.remote_win_shift);
        if target <= self.rx_buffer.capacity() {
            self.pending_rx_capacity = None;
            return;
        }
        self.pending_rx_capacity = Some(target);
        self.apply_pending_rx_growth();
    }

    /// Request that the transmit ring grow to `bytes` capacity.
    ///
    /// Applies at the first moment the connection is synchronized and the
    /// ring is fully acked and drained; latches until then. A request at
    /// or below the current capacity clears any pending growth.
    pub fn grow_tx_capacity(&mut self, bytes: usize) {
        if self.orphan_tx_closed() {
            self.pending_tx_capacity = None;
            return;
        }
        if bytes <= self.tx_buffer.capacity() {
            self.pending_tx_capacity = None;
            return;
        }
        self.pending_tx_capacity = Some(bytes);
        self.apply_pending_tx_growth();
    }

    fn rx_ring_reclaimable(&self) -> bool {
        match self.rx_closure {
            RxClosure::Open => false,
            RxClosure::Shutdown => !self.may_send() || self.state == State::CloseWait,
            RxClosure::Orphaned => true,
        }
    }

    fn orphan_tx_closed(&self) -> bool {
        self.rx_closure != RxClosure::Open
            && matches!(
                self.state,
                State::FinWait1
                    | State::FinWait2
                    | State::Closing
                    | State::LastAck
                    | State::TimeWait
                    | State::Closed
            )
    }

    fn apply_pending_rx_growth(&mut self) {
        if self.rx_ring_reclaimable() {
            self.pending_rx_capacity = None;
            return;
        }
        if self.growth_deferred() || !self.rx_buffer.is_empty() || !self.assembler.is_empty() {
            return;
        }
        let Some(target) = self.pending_rx_capacity else {
            return;
        };
        // Re-clamp: the shift may have shrunk since the request
        // latched (a peer without window scaling zeroes it).
        let target = target.min(65535usize << self.remote_win_shift);
        if target > self.rx_buffer.capacity() {
            // A refused growth stays latched: the socket keeps the ring it
            // has, and the next time the ring is empty tries again.
            if !self.rx_buffer.grow_to(target) {
                return;
            }
            self.assembler.set_bound(Self::assembler_bound(target));
        }
        self.pending_rx_capacity = None;
    }

    fn apply_pending_tx_growth(&mut self) {
        if self.orphan_tx_closed() {
            self.pending_tx_capacity = None;
            return;
        }
        if self.growth_deferred() || !self.tx_buffer.is_empty() {
            return;
        }
        // As for the receive ring: a refused growth stays latched.
        if let Some(target) = self.pending_tx_capacity
            && (target <= self.tx_buffer.capacity() || self.tx_buffer.grow_to(target))
        {
            self.pending_tx_capacity = None;
        }
    }

    /// Check whether the receive buffer is not empty.
    #[inline]
    pub fn can_recv(&self) -> bool {
        !self.rx_buffer.is_empty()
    }

    fn send_impl<'b, F, R>(&'b mut self, f: F) -> Result<R, SendError>
    where
        F: FnOnce(&'b mut SocketBuffer) -> (usize, R),
    {
        if !self.may_send() {
            return Err(SendError::InvalidState);
        }

        let old_length = self.tx_buffer.len();
        let (size, result) = f(&mut self.tx_buffer);
        if size > 0 {
            // The connection might have been idle for a long time, and so remote_last_ts
            // would be far in the past. Unless we clear it here, we'll abort the connection
            // down over in dispatch() by erroneously detecting it as timed out.
            if old_length == 0 {
                self.remote_last_ts = None
            }

            // if remote win is zero and we go from having no data to some data pending to
            // send, start the zero window probe timer.
            if self.remote_win_len == 0 && self.timer.is_idle() {
                let delay = self.rtte.retransmission_timeout();
                tcp_trace!("starting zero-window-probe timer for t+{}", delay);

                // We don't have access to the current time here, so use Instant::ZERO instead.
                // this will cause the first ZWP to be sent immediately, but that's okay.
                self.timer.set_for_zero_window_probe(Instant::ZERO, delay);
            }

            #[cfg(feature = "verbose")]
            tcp_trace!(
                "tx buffer: enqueueing {} octets (now {})",
                size,
                old_length + size
            );
        }
        Ok(result)
    }

    /// Call `f` with the largest contiguous slice of octets in the transmit buffer,
    /// and enqueue the amount of elements returned by `f`.
    ///
    /// This function returns `Err(Error::Illegal)` if the transmit half of
    /// the connection is not open; see [may_send](#method.may_send).
    pub fn send<'b, F, R>(&'b mut self, f: F) -> Result<R, SendError>
    where
        F: FnOnce(&'b mut [u8]) -> (usize, R),
    {
        self.send_impl(|tx_buffer| tx_buffer.enqueue_many_with(f))
    }

    /// Enqueue a sequence of octets to be sent, and fill it from a slice.
    ///
    /// This function returns the amount of octets actually enqueued, which is limited
    /// by the amount of free space in the transmit buffer; down to zero.
    ///
    /// See also [send](#method.send).
    pub fn send_slice(&mut self, data: &[u8]) -> Result<usize, SendError> {
        self.send_impl(|tx_buffer| {
            let size = tx_buffer.enqueue_slice(data);
            (size, size)
        })
    }

    fn recv_error_check(&mut self) -> Result<(), RecvError> {
        // We may have received some data inside the initial SYN, but until the connection
        // is fully open we must not dequeue any data, as it may be overwritten by e.g.
        // another (stale) SYN. (We do not support TCP Fast Open.)
        if !self.may_recv() {
            if self.rx_fin_received {
                return Err(RecvError::Finished);
            }
            return Err(RecvError::InvalidState);
        }

        Ok(())
    }

    fn recv_impl<'b, F, R>(&'b mut self, f: F) -> Result<R, RecvError>
    where
        F: FnOnce(&'b mut SocketBuffer) -> (usize, R),
    {
        self.recv_error_check()?;

        let _old_length = self.rx_buffer.len();
        let (size, result) = f(&mut self.rx_buffer);
        self.remote_seq_no += size;
        if size > 0 {
            #[cfg(feature = "verbose")]
            tcp_trace!(
                "rx buffer: dequeueing {} octets (now {})",
                size,
                _old_length - size
            );
        }
        Ok(result)
    }

    /// Call `f` with the largest contiguous slice of octets in the receive buffer,
    /// and dequeue the amount of elements returned by `f`.
    ///
    /// This function errors if the receive half of the connection is not open.
    ///
    /// If the receive half has been gracefully closed (with a FIN packet), `Err(Error::Finished)`
    /// is returned. In this case, the previously received data is guaranteed to be complete.
    ///
    /// In all other cases, `Err(Error::Illegal)` is returned and previously received data (if any)
    /// may be incomplete (truncated).
    pub fn recv<'b, F, R>(&'b mut self, f: F) -> Result<R, RecvError>
    where
        F: FnOnce(&'b mut [u8]) -> (usize, R),
    {
        self.recv_impl(|rx_buffer| rx_buffer.dequeue_many_with(f))
    }

    /// Dequeue a sequence of received octets, and fill a slice from it.
    ///
    /// This function returns the amount of octets actually dequeued, which is limited
    /// by the amount of occupied space in the receive buffer; down to zero.
    ///
    /// See also [recv](#method.recv).
    pub fn recv_slice(&mut self, data: &mut [u8]) -> Result<usize, RecvError> {
        let result = self.recv_impl(|rx_buffer| {
            let size = rx_buffer.dequeue_slice(data);
            (size, size)
        });
        self.apply_pending_rx_growth();
        result
    }

    /// Peek at a sequence of received octets without removing them from
    /// the receive buffer, and return a pointer to it.
    ///
    /// This function otherwise behaves identically to [recv](#method.recv).
    pub fn peek(&mut self, size: usize) -> Result<&[u8], RecvError> {
        self.recv_error_check()?;

        let buffer = self.rx_buffer.get_allocated(0, size);
        if !buffer.is_empty() {
            #[cfg(feature = "verbose")]
            tcp_trace!("rx buffer: peeking at {} octets", buffer.len());
        }
        Ok(buffer)
    }

    /// Peek at a sequence of received octets without removing them from
    /// the receive buffer, and fill a slice from it.
    ///
    /// This function otherwise behaves identically to [recv_slice](#method.recv_slice).
    pub fn peek_slice(&mut self, data: &mut [u8]) -> Result<usize, RecvError> {
        Ok(self.rx_buffer.read_allocated(0, data))
    }

    /// Return the amount of octets queued in the transmit buffer.
    ///
    /// Note that the Berkeley sockets interface does not have an equivalent of this API.
    pub fn send_queue(&self) -> usize {
        self.tx_buffer.len()
    }

    /// Return the amount of octets queued in the receive buffer. This value can be larger than
    /// the slice read by the next `recv` or `peek` call because it includes all queued octets,
    /// and not only the octets that may be returned as a contiguous slice.
    ///
    /// Note that the Berkeley sockets interface does not have an equivalent of this API.
    pub fn recv_queue(&self) -> usize {
        self.rx_buffer.len()
    }

    /// The RACK reordering window (RFC 8985 7.4.2): a quarter of the
    /// minimum RTT, DSACK-grown, capped at the smoothed RTT -- and zero
    /// during recovery until the path has actually shown reordering.
    fn rack_reo_wnd(&self) -> Duration {
        let Some(min_rtt) = self.rack.min_rtt else {
            return Duration::ZERO;
        };
        // Until the path has shown reordering, loss needs no waiting
        // period -- in recovery, and also whenever a DupThresh worth of
        // data is already SACKed above a hole (RFC 8985 7.4.2): that much
        // delivered past a gap is the classic three-dupack signal.
        if !self.rack.reordering_seen
            && (self.recovery_point.is_some()
                || self.tx_scoreboard.sacked_octets_above_first_hole() >= 3 * self.remote_mss)
        {
            return Duration::ZERO;
        }
        let wnd = Duration::from_micros(
            (min_rtt.total_micros() / 4).saturating_mul(self.rack.reo_wnd_mult as u64),
        );
        match self.rtte.smoothed_rtt() {
            Some(srtt) if wnd > srtt => srtt,
            _ => wnd,
        }
    }

    /// Update RACK delivery state from this ACK: every SACKed run and
    /// every run the cumulative ACK is about to prune counts as
    /// delivered. Runs before the pruning, so the delivered runs'
    /// timestamps are still on the board.
    fn rack_update(&mut self, now: Instant, new_una: TcpSeqNumber) {
        // Each DSACK report says a retransmission was spurious: the path
        // reorders past the current window, so the window grows.
        if self.rx_dsack_count > self.rack.last_dsack_count {
            self.rack.last_dsack_count = self.rx_dsack_count;
            self.rack.reo_wnd_mult = (self.rack.reo_wnd_mult + 1).min(16);
            self.rack.reo_wnd_persist = 16;
        }

        let prev_fack = self.rack.fack;
        let mut fack = prev_fack;
        for run in self.tx_scoreboard.runs() {
            let delivered = run.sacked || run.end <= new_una;
            if !delivered {
                continue;
            }
            let sample = now - run.xmit_ts;
            // A retransmitted run's delivery may be of the original copy;
            // only a sample at least the minimum RTT plausibly measures
            // the retransmission (RFC 8985 step 1).
            if run.retransmitted && self.rack.min_rtt.map_or(true, |m| sample < m) {
                continue;
            }
            if !run.retransmitted {
                self.rack.min_rtt = Some(match self.rack.min_rtt {
                    Some(m) if m < sample => m,
                    _ => sample,
                });
                // An original copy landing below already-delivered data
                // arrived out of order: the path reorders.
                if prev_fack.is_some_and(|f| run.end < f) {
                    self.rack.reordering_seen = true;
                }
            }
            if fack.map_or(true, |f| run.end > f) {
                fack = Some(run.end);
            }
            let advance = match self.rack.xmit_ts {
                None => true,
                Some(ts) => RackState::sent_after(run.xmit_ts, run.end, ts, self.rack.end_seq),
            };
            if advance {
                self.rack.xmit_ts = Some(run.xmit_ts);
                self.rack.end_seq = run.end;
                self.rack.rtt = sample;
            }
        }
        self.rack.fack = fack;
    }

    /// RFC 8985 loss detection: a run sent before the most recent
    /// delivery is lost once its reordering window has passed -- by the
    /// delivery cursor, or by the clock when the timer re-checks. Arms
    /// the reorder timer for the earliest window still open.
    fn rack_detect_loss(&mut self, now: Instant) {
        let Some(rack_ts) = self.rack.xmit_ts else {
            return;
        };
        let rack_end = self.rack.end_seq;
        let rack_rtt = self.rack.rtt;
        let reo_wnd = self.rack_reo_wnd();

        let mut next: Option<Instant> = None;
        let newly = self.tx_scoreboard.apply_loss_marks(|run| {
            if !RackState::sent_after(rack_ts, rack_end, run.xmit_ts, run.end) {
                return false;
            }
            let mature_by_cursor =
                RackState::sent_after(rack_ts, rack_end, run.xmit_ts + reo_wnd, run.end);
            let deadline = run.xmit_ts + rack_rtt + reo_wnd;
            if mature_by_cursor || now >= deadline {
                true
            } else {
                next = Some(match next {
                    Some(t) if t < deadline => t,
                    _ => deadline,
                });
                false
            }
        });
        if newly > 0 {
            net_debug!("RACK marked {} run(s) lost", newly);
            // Real loss is in play: recovery owns the timers now.
            self.tlp_pto = None;
            // A RACK conviction opens the recovery episode when none is
            // active: detection is the primary loss signal, the dupack
            // edge the fallback. One congestion charge per episode.
            if self.recovery_point.is_none() {
                self.recovery_point = Some(self.remote_last_seq);
                self.congestion_controller.on_duplicate_ack(now);
            }
        }
        self.rack_reo_timeout = next;
    }

    /// (Re)arm the tail-loss probe: 2 x srtt after now, floored at 10 ms
    /// and never later than the RTO would fire anyway. Armed only while a
    /// flight is outstanding with no loss in play and no probe already
    /// out; without an RTT measurement the RTO alone covers the tail.
    fn tlp_arm(&mut self, now: Instant) {
        if self.tlp_high_seq.is_some()
            || self.tx_scoreboard.has_lost()
            || self.recovery_point.is_some()
            || matches!(self.timer, Timer::FastRetransmit)
            || self.remote_last_seq <= self.local_seq_no
        {
            self.tlp_pto = None;
            return;
        }
        let Some(srtt) = self.rtte.smoothed_rtt() else {
            self.tlp_pto = None;
            return;
        };
        let pto = (srtt + srtt)
            .max(Duration::from_millis(10))
            .min(self.rtte.retransmission_timeout());
        self.tlp_pto = Some(now + pto);
    }

    /// Whether a staged lost-run retransmission could go out right now:
    /// the head of the flight always may (the ACK clock paces it); later
    /// runs wait for pipe room -- in flight, minus what the peer holds,
    /// minus what is written off as lost.
    fn lost_retransmit_ready(&self) -> bool {
        if self.retransmit_resume.is_some() {
            // A staged rewind is already in progress.
            return false;
        }
        if !matches!(
            self.state,
            State::Established
                | State::FinWait1
                | State::Closing
                | State::CloseWait
                | State::LastAck
        ) {
            return false;
        }
        let Some((start, end)) = self.tx_scoreboard.first_lost_run() else {
            return false;
        };
        let (una, edge) = (self.local_seq_no, self.remote_last_seq);
        if start < una || start >= edge {
            return false;
        }
        if start == una {
            return true;
        }
        let pipe = (edge - una)
            .saturating_sub(self.tx_scoreboard.sacked_octets())
            .saturating_sub(self.tx_scoreboard.lost_octets());
        let seg = self.remote_mss.min(end - start);
        pipe + seg <= self.congestion_controller.window()
    }

    fn finish_staged_retransmit(&mut self) {
        if let Some(resume) = self.retransmit_resume.take() {
            self.remote_last_seq = self.remote_last_seq.max(resume);
        }
        self.retransmit_cap = None;
    }

    fn set_state(&mut self, state: State) {
        if self.state != state {
            tcp_trace!("state={}=>{}", self.state, state);
        }

        let established_edge = state == State::Established && self.state != State::Established;
        self.state = state;
        // Both rings are empty at this instant, before any payload carried
        // by the handshake-completing segment can queue.
        if established_edge {
            self.apply_pending_rx_growth();
            self.apply_pending_tx_growth();
        }

        self.release_orphan_rings();

        #[cfg(feature = "async")]
        {
            // Wake all tasks waiting. Even if we haven't received/sent data, this
            // is needed because return values of functions may change depending on the state.
            // For example, a pending read has to fail with an error if the socket is closed.
            self.rx_waker.wake();
            self.tx_waker.wake();
        }
    }

    /// Release ring memory once `rx_ring_reclaimable()` guarantees no reader
    /// will return.
    ///
    /// On `Closed`, both rings are cleared (preserving `RCV.NXT`) and dropped
    /// to `ORPHAN_EMPTY_RING_FLOOR` (0 bytes) synchronously so eviction
    /// immediately returns physical pages. Otherwise an empty receive ring
    /// shrinks to `ORPHAN_RING_FLOOR` (keeping a nonzero scaled window for the
    /// peer's FIN) or `0` once the peer's FIN is consumed, and an empty
    /// send-closed transmit ring shrinks to `0`.
    fn release_orphan_rings(&mut self) {
        if !self.rx_ring_reclaimable() {
            return;
        }

        if self.state == State::Closed {
            self.remote_seq_no += self.rx_buffer.len();
            self.rx_buffer.clear();
            self.tx_buffer.clear();
        }

        if self.rx_buffer.is_empty() {
            self.pending_rx_capacity = None;
            let rx_floor = if matches!(
                self.state,
                State::CloseWait
                    | State::Closing
                    | State::LastAck
                    | State::TimeWait
                    | State::Closed
            ) {
                ORPHAN_EMPTY_RING_FLOOR
            } else {
                ORPHAN_RING_FLOOR
            };
            if self.rx_buffer.capacity() > rx_floor {
                self.rx_buffer.release_to(rx_floor);
            }
        }

        // Unconditionally reset the assembler (freeing any grown heap vector
        // even when empty) and renege un-ACKed out-of-order segments (RFC 2018 §8).
        self.assembler = Assembler::new();
        self.assembler
            .set_bound(Self::assembler_bound(self.rx_buffer.capacity()));
        self.recent_sacks = [None; 3];

        if self.orphan_tx_closed() && self.tx_buffer.is_empty() {
            self.pending_tx_capacity = None;
            if self.tx_buffer.capacity() > ORPHAN_EMPTY_RING_FLOOR {
                self.tx_buffer.release_to(ORPHAN_EMPTY_RING_FLOOR);
            }
        }
    }

    pub(crate) fn reply(ip_repr: &IpRepr, repr: &TcpRepr) -> (IpRepr, TcpRepr<'static>) {
        let reply_repr = TcpRepr {
            src_port: repr.dst_port,
            dst_port: repr.src_port,
            control: TcpControl::None,
            seq_number: TcpSeqNumber(0),
            ack_number: None,
            window_len: 0,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        let ip_reply_repr = IpRepr::new(
            ip_repr.dst_addr(),
            ip_repr.src_addr(),
            IpProtocol::Tcp,
            reply_repr.buffer_len(),
            64,
        );
        (ip_reply_repr, reply_repr)
    }

    pub(crate) fn rst_reply(ip_repr: &IpRepr, repr: &TcpRepr) -> (IpRepr, TcpRepr<'static>) {
        debug_assert!(repr.control != TcpControl::Rst);

        let (ip_reply_repr, mut reply_repr) = Self::reply(ip_repr, repr);

        // See https://www.snellman.net/blog/archive/2016-02-01-tcp-rst/ for explanation
        // of why we sometimes send an RST and sometimes an RST|ACK
        reply_repr.control = TcpControl::Rst;
        reply_repr.seq_number = repr.ack_number.unwrap_or_default();
        if repr.control == TcpControl::Syn && repr.ack_number.is_none() {
            reply_repr.ack_number = Some(repr.seq_number + repr.segment_len());
        }

        (ip_reply_repr, reply_repr)
    }

    fn immediate_ack_reply(
        &mut self,
        cx: &mut Context,
        ip_repr: &IpRepr,
        repr: &TcpRepr,
    ) -> Option<(IpRepr, TcpRepr<'static>)> {
        // Until dispatch succeeds we still owe the peer an ACK, even if
        // RCV.NXT did not advance. A half-open socket sends SYN|ACK instead.
        if self.state != State::SynReceived {
            self.ack_delay_timer = AckDelayTimer::Immediate;
        }
        cx.ingress_can_reply()
            .then(|| self.ack_reply(cx, ip_repr, repr))
    }

    fn ack_reply(
        &self,
        cx: &mut Context,
        ip_repr: &IpRepr,
        repr: &TcpRepr,
    ) -> (IpRepr, TcpRepr<'static>) {
        let (mut ip_reply_repr, mut reply_repr) = Self::reply(ip_repr, repr);
        // TSecr echoes TS.Recent, not the incoming segment's TSval (RFC 7323
        // section 4.3): this reply path answers exactly the out-of-order and
        // out-of-window arrivals whose stamps TS.Recent refuses, and echoing
        // their newer TSval back understated the peer's RTT samples right
        // when it was retransmitting. Before any in-window segment has set
        // TS.Recent, the incoming TSval is the only stamp there is.
        reply_repr.timestamp = repr.timestamp.and_then(|tcp_ts| {
            let tsecr = self.last_remote_tsval.unwrap_or(tcp_ts.tsval);
            TcpTimestampRepr::generate_reply_with_tsval(self.active_tsval_generator(), tsecr)
        });

        // From RFC 793:
        // [...] an empty acknowledgment segment containing the current send-sequence number
        // and an acknowledgment indicating the next sequence number expected
        // to be received.
        reply_repr.seq_number = self.retransmit_resume.unwrap_or(self.remote_last_seq);
        reply_repr.ack_number = Some(self.remote_seq_no + self.rx_buffer.len());
        reply_repr.window_len = self.scaled_window();
        self.fill_sack(cx, &mut ip_reply_repr, &mut reply_repr);
        (ip_reply_repr, reply_repr)
    }

    /// Complete a socket-owned reply only after the interface accepted it.
    pub(crate) fn commit_ingress_reply(&mut self, control: TcpControl, sacks: WireSackRanges) {
        if self.state == State::Closed {
            self.tuple = None;
            return;
        }
        if control == TcpControl::None {
            self.commit_ack(&sacks);
        }
    }

    fn commit_ack(&mut self, sacks: &WireSackRanges) {
        self.remote_last_ack = Some(self.remote_seq_no + self.rx_buffer.len());
        self.remote_last_win = (self.scaled_window() as u32) << self.remote_win_shift;
        self.ack_delay_timer = AckDelayTimer::Idle;

        // Remember only ordinary blocks. The first block of a DSACK is a
        // one-time duplicate report, even when the second has the same bounds.
        let skip = usize::from(self.pending_dsack.take().is_some());
        self.recent_sacks = [None; 3];
        for (dst, src) in self.recent_sacks.iter_mut().zip(&sacks[skip..]) {
            *dst = src.map(|(l, r)| (TcpSeqNumber(l as i32), TcpSeqNumber(r as i32)));
        }
    }

    fn has_sack_reply(&self) -> bool {
        self.remote_has_sack && (self.pending_dsack.is_some() || !self.assembler.is_empty())
    }

    fn fill_sack(&self, cx: &mut Context, ip: &mut IpRepr, tcp: &mut TcpRepr) {
        if self.has_sack_reply() {
            tcp.sack_ranges = self.sack_blocks(tcp.ack_number.unwrap());
            // At the IPv4 minimum PMTU (68), timestamps leave room for two
            // blocks. Use the wire encoder's option padding calculation.
            let mtu = cx.ip_mtu_for(ip.dst_addr());
            for i in (0..tcp.sack_ranges.len()).rev() {
                if ip.header_len() + tcp.header_len() <= mtu {
                    break;
                }
                tcp.sack_ranges[i] = None;
            }
        }
        ip.set_payload_len(tcp.buffer_len());
    }

    fn sack_blocks(&self, ack: TcpSeqNumber) -> WireSackRanges {
        let ranges = || self.assembler.iter_data().map(|(l, r)| (ack + l, ack + r));
        let mut blocks = [None; 3];
        let mut n = 0;

        // An above-ACK duplicate is recognizable only when the next block
        // contains it, even if a newer segment arrived while TX was blocked.
        if let Some((start, end)) = self.pending_dsack {
            blocks[0] = self.pending_dsack;
            n = 1;
            if end > ack {
                blocks[1] = ranges().find(|&(l, r)| l <= start && end <= r);
                if blocks[1].is_some() {
                    n = 2;
                }
            }
        }
        let first = usize::from(self.pending_dsack.is_some());
        let latest = self
            .local_rx_last_seq
            .and_then(|seq| ranges().find(|&(l, r)| l <= seq && seq < r))
            .or_else(|| ranges().next());
        let recent = self
            .recent_sacks
            .iter()
            .flatten()
            .filter_map(|&(start, end)| ranges().find(|&(l, r)| l < end && start < r));

        // Prefer the triggering segment, then recent reports at their
        // current bounds. Fill unused slots with as-yet unreported ranges.
        for block in latest.into_iter().chain(recent).chain(ranges()) {
            if !blocks[first..n].contains(&Some(block)) {
                blocks[n] = Some(block);
                n += 1;
                if n == blocks.len() {
                    break;
                }
            }
        }
        blocks.map(|b| b.map(|(l, r)| (l.0 as u32, r.0 as u32)))
    }

    fn challenge_ack_reply(
        &mut self,
        cx: &mut Context,
        ip_repr: &IpRepr,
        repr: &TcpRepr,
    ) -> Option<(IpRepr, TcpRepr<'static>)> {
        if !cx.ingress_can_reply() || cx.now() < self.challenge_ack_timer {
            return None;
        }

        // Rate-limit to 1 per second max.
        self.challenge_ack_timer = cx.now() + Duration::from_secs(1);

        Some(self.ack_reply(cx, ip_repr, repr))
    }

    pub(crate) fn accepts(&self, _cx: &mut Context, ip_repr: &IpRepr, repr: &TcpRepr) -> bool {
        if matches!(self.state, State::Closed | State::TimeWait) {
            return false;
        }

        // If we're still listening for SYNs and the packet has an ACK or a RST,
        // it cannot be destined to this socket, but another one may well listen
        // on the same local endpoint.
        if self.state == State::Listen
            && (repr.ack_number.is_some() || repr.control == TcpControl::Rst)
        {
            return false;
        }
        if self.state == State::Listen && ip_repr.src_addr().is_unspecified() {
            return false;
        }

        if let Some(tuple) = &self.tuple {
            // Reject packets not matching the 4-tuple
            ip_repr.dst_addr() == tuple.local.addr
                && repr.dst_port == tuple.local.port
                && ip_repr.src_addr() == tuple.remote.addr
                && repr.src_port == tuple.remote.port
        } else {
            // We're listening, reject packets not matching the listen endpoint.
            let addr_ok = match self.listen_endpoint.addr {
                Some(addr) => ip_repr.dst_addr() == addr,
                None => true,
            };
            addr_ok && repr.dst_port != 0 && repr.dst_port == self.listen_endpoint.port
        }
    }

    /// Return the part of `payload` that lies inside the receive window,
    /// together with its offset past the last allocated receive octet, or
    /// `None` if the two cannot be derived from consistent bounds.
    ///
    /// `rx_window` is how many octets the receive ring can still hold: the
    /// accepted part must fit, because `write_unallocated` truncates silently
    /// and the assembler would then record octets that were never stored.
    fn receive_overlap(
        payload: &[u8],
        segment_start: TcpSeqNumber,
        window_start: TcpSeqNumber,
        window_end: TcpSeqNumber,
        rx_window: usize,
    ) -> Option<(&[u8], usize)> {
        let segment_end = segment_start + payload.len();
        let overlap_start = window_start.max(segment_start);
        let overlap_end = window_end.min(segment_end);

        let start = overlap_start.checked_sub(segment_start)?;
        let end = overlap_end.checked_sub(segment_start)?;
        let offset = overlap_start.checked_sub(window_start)?;
        if start > end || end > payload.len() {
            return None;
        }
        // The accepted octets are stored at `offset..offset + len` past the
        // ring's last allocated octet, so all of that must be free space.
        if offset.checked_add(end - start)? > rx_window {
            return None;
        }

        Some((&payload[start..end], offset))
    }

    pub(crate) fn process(
        &mut self,
        cx: &mut Context,
        ip_repr: &IpRepr,
        repr: &TcpRepr,
    ) -> Option<(IpRepr, TcpRepr<'static>)> {
        debug_assert!(self.accepts(cx, ip_repr, repr));

        // Consider how much the sequence number space differs from the transmit buffer space.
        let (sent_syn, sent_fin) = match self.state {
            // In SYN-SENT or SYN-RECEIVED, we've just sent a SYN.
            State::SynSent | State::SynReceived => (true, false),
            // In FIN-WAIT-1, LAST-ACK, or CLOSING, we've just sent a FIN.
            State::FinWait1 | State::LastAck | State::Closing => (false, true),
            // In all other states we've already got acknowledgements for
            // all of the control flags we sent.
            _ => (false, false),
        };
        // RFC 9293 3.10.7.4, from RFC 5961 section 4: once the connection is
        // synchronized a SYN earns a rate-limited challenge ACK and nothing
        // else, irrespective of its sequence number -- hence ahead of both the
        // acknowledgement and the window checks below, which a rebooted peer's
        // SYN fails on both counts. That peer is who this is for: its SYN used
        // to be dropped in silence, stranding it behind our half of a
        // connection it has forgotten, and the challenge ACK draws the
        // correctly sequenced reset that frees the tuple for its next try.
        // SYN-RECEIVED is left out: there a repeated SYN asks for the SYN|ACK
        // it missed, which our own retransmit already answers.
        if repr.control == TcpControl::Syn
            && !matches!(
                self.state,
                State::Listen | State::SynSent | State::SynReceived
            )
        {
            net_debug!(
                "received a SYN at {} in state {}, sending a challenge ACK",
                repr.seq_number,
                self.state
            );
            return self.challenge_ack_reply(cx, ip_repr, repr);
        }

        // Reject unacceptable acknowledgements.
        match (self.state, repr.control, repr.ack_number) {
            // An RST received in response to initial SYN is acceptable if it acknowledges
            // the initial SYN.
            (State::SynSent, TcpControl::Rst, None) => {
                net_debug!("unacceptable RST (expecting RST|ACK) in response to initial SYN");
                return None;
            }
            (State::SynSent, TcpControl::Rst, Some(ack_number)) => {
                if ack_number != self.local_seq_no + 1 {
                    net_debug!("unacceptable RST|ACK in response to initial SYN");
                    return None;
                }
            }
            // Any other RST carries no acknowledgement worth checking; its
            // sequence number is validated against RCV.NXT further down.
            (_, TcpControl::Rst, _) => (),
            // The initial SYN cannot contain an acknowledgement.
            (State::Listen, _, None) => (),
            // `accepts()` rejects this; drop it as well if a future demux
            // regression reaches the state machine directly.
            (State::Listen, _, Some(_)) => return None,
            // SYN|ACK in the SYN-SENT state must have the exact ACK number.
            (State::SynSent, TcpControl::Syn, Some(ack_number)) => {
                if ack_number != self.local_seq_no + 1 {
                    net_debug!("unacceptable SYN|ACK in response to initial SYN");
                    return Some(Self::rst_reply(ip_repr, repr));
                }
            }
            // TCP simultaneous open.
            // This is required by RFC 9293, which states "A TCP implementation MUST support
            // simultaneous open attempts (MUST-10)."
            (State::SynSent, TcpControl::Syn, None) => (),
            // ACKs in the SYN-SENT state are invalid.
            (State::SynSent, TcpControl::None, Some(ack_number)) => {
                // If the sequence number matches, ignore it instead of RSTing.
                // I'm not sure why, I think it may be a workaround for broken TCP
                // servers, or a defense against reordering. Either way, if Linux
                // does it, we do too.
                if ack_number == self.local_seq_no + 1 {
                    net_debug!(
                        "expecting a SYN|ACK, received an ACK with the right ack_number, ignoring."
                    );
                    return None;
                }

                net_debug!(
                    "expecting a SYN|ACK, received an ACK with the wrong ack_number, sending RST."
                );
                return Some(Self::rst_reply(ip_repr, repr));
            }
            // Anything else in the SYN-SENT state is invalid.
            (State::SynSent, _, _) => {
                net_debug!("expecting a SYN|ACK");
                return None;
            }
            // Every packet after the initial SYN must be an acknowledgement.
            (_, _, None) => {
                net_debug!("expecting an ACK");
                return None;
            }
            // ACK in the SYN-RECEIVED state must have the exact ACK number, or we RST it.
            (State::SynReceived, _, Some(ack_number)) => {
                if ack_number != self.local_seq_no + 1 {
                    net_debug!("unacceptable ACK in response to SYN|ACK");
                    return Some(Self::rst_reply(ip_repr, repr));
                }
            }
            // Every acknowledgement must be for transmitted but unacknowledged data.
            (_, _, Some(ack_number)) => {
                // Acceptable ACK range (both inclusive)
                let mut ack_min = self.local_seq_no;
                let ack_max = self.local_seq_max;

                // If we have sent a SYN, it MUST be acknowledged.
                if sent_syn {
                    ack_min += 1;
                }

                if ack_number < ack_min {
                    net_debug!(
                        "duplicate ACK ({} not in {}...{})",
                        ack_number,
                        ack_min,
                        ack_max
                    );
                    return None;
                }

                if ack_number > ack_max {
                    net_debug!(
                        "unacceptable ACK ({} not in {}...{})",
                        ack_number,
                        ack_min,
                        ack_max
                    );
                    return self.challenge_ack_reply(cx, ip_repr, repr);
                }
            }
        }

        // The two edges come from different epochs: the left one from the
        // octets received and read so far, the right one from the window we
        // advertised when we last acknowledged. Both are consistent today, but
        // nothing below enforces it, and the acceptance test's comparisons wrap
        // -- so bound the right edge by the left one and by the octets the
        // receive ring can still hold, and the accepted payload can never
        // exceed what `write_unallocated` will store.
        let window_start = self.remote_seq_no + self.rx_buffer.len();
        let ring_end = window_start + self.rx_buffer.window();
        let window_end = match self.remote_last_ack {
            Some(last_ack) => (last_ack + self.remote_last_win as usize)
                .max(window_start)
                .min(ring_end),
            None => window_start,
        };
        let segment_start = repr.seq_number;
        let segment_end = repr.seq_number + repr.payload.len();

        // RFC 9293 3.10.7.4, from RFC 5961 section 3: in every state past
        // SYN-SENT a reset is acted on only at exactly RCV.NXT. One elsewhere
        // in the window earns a rate-limited challenge ACK, which a peer that
        // really has torn the connection down answers with a correctly
        // sequenced reset; one outside the window is dropped unanswered. An
        // off-path attacker must therefore guess the one sequence number we
        // expect rather than any of the window's worth that used to do.
        if repr.control == TcpControl::Rst
            && !matches!(self.state, State::Listen | State::SynSent)
            && segment_start != window_start
        {
            return if window_start < segment_start && segment_start < window_end {
                net_debug!(
                    "received an RST at {} rather than {}, sending a challenge ACK",
                    segment_start,
                    window_start
                );
                self.challenge_ack_reply(cx, ip_repr, repr)
            } else {
                net_debug!(
                    "received an RST at {} outside the receive window {}..{}, dropping",
                    segment_start,
                    window_start,
                    window_end
                );
                None
            };
        }

        // Once the sequence check above accepts an RST, it takes precedence
        // over every other field in the segment. In particular, payload on an
        // RST must not reach the rx-shutdown data check below and draw a reset
        // in response.
        if repr.control == TcpControl::Rst {
            if self.state == State::SynReceived && self.listen_endpoint.port != 0 {
                // This SYN-RECEIVED socket came from LISTEN, so a reset returns
                // it to the listening pool. Simultaneous open has no endpoint.
                tcp_trace!("received RST");
                self.clear_connection_state();
                self.set_state(State::Listen);
            } else if self.state != State::Listen {
                tcp_trace!("received RST");
                self.rst_received = true;
                self.set_state(State::Closed);
                self.tuple = None;
            }
            return None;
        }

        // RFC 7323 section 5.3, check R1 -- PAWS. A segment whose timestamp
        // predates the newest one we have accepted is an old duplicate that
        // wrapped the sequence space, however plausible its sequence number
        // looks. At this link's rates that is not hypothetical: 4 GiB of
        // sequence space goes by in a few seconds, and the acceptance test
        // above has nothing else to tell the wrapped copy from the real thing.
        //
        // It earns an acknowledgement, per RFC 793 page 69, so a peer that has
        // genuinely fallen out of step can resynchronize -- rate-limited,
        // because otherwise a spoofed segment with a stale timestamp would be
        // an amplification vector, and a healthy connection never comes here.
        //
        // The exclusions are the RFC's. LISTEN and SYN-SENT have no TS.Recent
        // to compare against; a reset is never subject to the check, since
        // refusing one would keep a connection the peer has already torn down;
        // and `None` means no peer timestamp has been observed yet.
        if self.timestamp_enabled()
            && let Some(ts_recent) = self.last_remote_tsval
            && repr.control != TcpControl::Rst
            && !matches!(self.state, State::Listen | State::SynSent)
            && let Some(timestamp) = repr.timestamp
            // Modular, not numeric: the timestamp clock wraps every 49 days,
            // and "before" has to keep meaning "before" across that.
            && (timestamp.tsval.wrapping_sub(ts_recent) as i32) < 0
        {
            net_debug!(
                "PAWS: timestamp {} predates {}, dropping as an old duplicate",
                timestamp.tsval,
                ts_recent
            );
            return self.challenge_ack_reply(cx, ip_repr, repr);
        }

        let (payload, payload_offset) = match self.state {
            // In LISTEN and SYN-SENT states, we have not yet synchronized with the remote end.
            State::Listen | State::SynSent => (&[][..], 0),
            _ => {
                // https://www.rfc-editor.org/rfc/rfc9293.html#name-segment-acceptability-tests
                let segment_in_window = match (
                    segment_start == segment_end,
                    window_start == window_end,
                ) {
                    (true, _) if segment_end == window_start - 1 => {
                        net_debug!(
                            "received a keep-alive or window probe packet, will send an ACK"
                        );
                        false
                    }
                    (true, true) => {
                        if window_start == segment_start {
                            true
                        } else {
                            net_debug!(
                                "zero-length segment not inside zero-length window, will send an ACK."
                            );
                            false
                        }
                    }
                    (true, false) => {
                        if window_start <= segment_start && segment_start < window_end {
                            true
                        } else {
                            net_debug!("zero-length segment not inside window, will send an ACK.");
                            false
                        }
                    }
                    (false, true) => {
                        net_debug!(
                            "non-zero-length segment with zero receive window, will only send an ACK"
                        );
                        false
                    }
                    (false, false) => {
                        if (window_start <= segment_start && segment_start < window_end)
                            || (window_start < segment_end && segment_end <= window_end)
                        {
                            true
                        } else {
                            net_debug!(
                                "segment not in receive window ({}..{} not intersecting {}..{}), will send challenge ACK",
                                segment_start,
                                segment_end,
                                window_start,
                                window_end
                            );
                            false
                        }
                    }
                };

                if segment_in_window {
                    // The checks above are meant to imply an ordered overlap,
                    // but they compare wrapping sequence numbers, so derive the
                    // bounds with checked arithmetic and drop the segment
                    // rather than panic if they crossed after all.
                    let Some((payload, payload_offset)) = Self::receive_overlap(
                        repr.payload,
                        segment_start,
                        window_start,
                        window_end,
                        self.rx_buffer.window(),
                    ) else {
                        net_debug!(
                            "segment {}..{} inconsistent with receive window {}..{}, dropping",
                            segment_start,
                            segment_end,
                            window_start,
                            window_end
                        );
                        return None;
                    };

                    self.local_rx_last_seq = Some(repr.seq_number);

                    (payload, payload_offset)
                } else {
                    // RFC 2883: data entirely below the window arrived
                    // twice; the ACK reports the duplicate span.
                    if self.remote_has_sack
                        && self.state != State::SynReceived
                        && !repr.payload.is_empty()
                        && segment_end <= window_start
                        && repr.control != TcpControl::Syn
                    {
                        self.pending_dsack = Some((segment_start, segment_end));
                    }

                    // Data or a FIN outside the window is a retransmission
                    // whose sender waits for this ACK, so every one is
                    // answered, as in Linux. Only empty segments can keep an
                    // ACK loop going, and those stay rate-limited.
                    if repr.segment_len() > 0 && repr.control != TcpControl::Syn {
                        return self.immediate_ack_reply(cx, ip_repr, repr);
                    }

                    return self.challenge_ack_reply(cx, ip_repr, repr);
                }
            }
        };

        // New data on a socket whose reader is gone earns an RST: for live
        // SHUT_RD after our FIN (Linux RCV_SHUTDOWN), and for an orphaned
        // closed socket even while Established (draining staged TX before FIN)
        // so unread data is never silently ACKed and lost.
        let rst_on_payload = match self.rx_closure {
            RxClosure::Open => false,
            RxClosure::Shutdown => matches!(self.state, State::FinWait1 | State::FinWait2),
            RxClosure::Orphaned => matches!(
                self.state,
                State::SynReceived | State::Established | State::FinWait1 | State::FinWait2
            ),
        };
        if rst_on_payload && !payload.is_empty() {
            net_debug!("new data on an rx-closed socket, sending RST");
            self.finish_staged_retransmit();
            if let Some(ack_number) = repr.ack_number {
                self.remote_last_seq = ack_number;
            }
            self.abort();
            return cx
                .ingress_can_reply()
                .then(|| Self::rst_reply(ip_repr, repr));
        }

        // Text past the peer's FIN is invalid, and RFC 9293 ignores it. An
        // orphan must not take it: the ACK below may release the rings it was
        // admitted to.
        let payload = if self.rx_closure != RxClosure::Open
            && matches!(
                self.state,
                State::CloseWait | State::Closing | State::LastAck
            ) {
            &[][..]
        } else {
            payload
        };

        // Compute the amount of acknowledged octets, removing the SYN and FIN bits
        // from the sequence space.
        let mut ack_len = 0;
        let mut ack_of_fin = false;
        let mut ack_all = false;
        if repr.control != TcpControl::Rst
            && let Some(ack_number) = repr.ack_number
        {
            // Sequence number corresponding to the first byte in `tx_buffer`.
            // This normally equals `local_seq_no`, but is 1 higher if we have sent a SYN,
            // as the SYN occupies 1 sequence number "before" the data.
            let tx_buffer_start_seq = self.local_seq_no + (sent_syn as usize);

            if let Some(acked) = ack_number.checked_sub(tx_buffer_start_seq) {
                ack_len = acked;

                // We could've sent data before the FIN, so only remove FIN from the sequence
                // space if all of that data is acknowledged.
                if sent_fin && self.tx_buffer.len() + 1 == ack_len {
                    ack_len -= 1;
                    tcp_trace!("received ACK of FIN");
                    ack_of_fin = true;
                }

                // The acceptable-ACK test above bounds this by the octets we
                // have unacknowledged, but it compares wrapping sequence
                // numbers: never dequeue more than the buffer holds.
                if ack_len > self.tx_buffer.len() {
                    net_debug!(
                        "ACK of {} octets exceeds the {} unacknowledged, clamping",
                        ack_len,
                        self.tx_buffer.len()
                    );
                    ack_len = self.tx_buffer.len();
                }

                // A retransmit may have rewound the send cursor into the
                // flight. Only an ACK reaching SND.MAX drains the flight.
                ack_all = self.local_seq_max <= ack_number;
            }

            self.rtte.on_ack(cx.now(), ack_number);
            self.congestion_controller
                .on_ack(cx.now(), ack_len, &self.rtte);
        }

        // Disregard control flags we don't care about or shouldn't act on yet.
        let mut control = repr.control;
        control = control.quash_psh();

        // A FIN is valid only after every preceding payload octet is inside
        // the receive window and contiguous. Defer it if there is a hole on
        // the left or the segment's payload tail was clipped on the right.
        if control == TcpControl::Fin && (window_start < segment_start || segment_end > window_end)
        {
            tcp_trace!(
                "ignoring FIN outside contiguous receive window. window={}..{} segment={}..{}",
                window_start,
                window_end,
                segment_start,
                segment_end
            );
            control = TcpControl::None;
        }

        // Validate and update the state.
        match (self.state, control) {
            // SYN packets in the LISTEN state change it to SYN-RECEIVED.
            (State::Listen, TcpControl::Syn) => {
                if ip_repr.src_addr().is_unspecified() {
                    return None;
                }
                tcp_trace!("received SYN");
                if let Some(max_seg_size) = repr.max_seg_size {
                    if max_seg_size == 0 {
                        tcp_trace!("received SYNACK with zero MSS, ignoring");
                        return None;
                    }
                    self.remote_mss = clamp_remote_mss(max_seg_size);
                    self.congestion_controller.set_mss(self.remote_mss);
                }

                let local = IpEndpoint::new(ip_repr.dst_addr(), repr.dst_port);
                let remote = IpEndpoint::new(ip_repr.src_addr(), repr.src_port);
                self.tuple = Some(Tuple { local, remote });
                self.local_seq_no = Self::initial_seq_no(cx, local, remote);
                self.remote_seq_no = repr.seq_number + 1;
                self.remote_last_seq = self.local_seq_no;
                self.local_seq_max = self.local_seq_no;
                self.remote_has_sack = repr.sack_permitted;
                self.remote_win_scale = repr.window_scale;
                // Remote doesn't support window scaling, don't do it.
                if self.remote_win_scale.is_none() {
                    self.remote_win_shift = 0;
                }
                // Seed TS.Recent from the incoming SYN, or disable timestamps
                // for this connection if the peer did not offer them.
                self.negotiate_timestamp(repr.timestamp.map(|ts| ts.tsval));
                self.set_state(State::SynReceived);
                self.timer.set_for_idle(cx.now(), self.keep_alive);
            }

            // ACK packets in the SYN-RECEIVED state change it to ESTABLISHED.
            (State::SynReceived, TcpControl::None) => {
                self.set_state(State::Established);
            }

            // FIN packets in the SYN-RECEIVED state change it to CLOSE-WAIT.
            // It's not obvious from RFC 793 that this is permitted, but
            // 7th and 8th steps in the "SEGMENT ARRIVES" event describe this behavior.
            (State::SynReceived, TcpControl::Fin) => {
                self.remote_seq_no += 1;
                self.rx_fin_received = true;
                self.set_state(State::CloseWait);
            }

            // SYN|ACK packets in the SYN-SENT state change it to ESTABLISHED.
            // SYN packets in the SYN-SENT state change it to SYN-RECEIVED.
            (State::SynSent, TcpControl::Syn) => {
                if repr.ack_number.is_some() {
                    tcp_trace!("received SYN|ACK");
                } else {
                    tcp_trace!("received SYN");
                }
                if let Some(max_seg_size) = repr.max_seg_size {
                    if max_seg_size == 0 {
                        tcp_trace!("received SYNACK with zero MSS, ignoring");
                        return None;
                    }
                    self.remote_mss = clamp_remote_mss(max_seg_size);
                    self.congestion_controller.set_mss(self.remote_mss);
                }

                self.remote_seq_no = repr.seq_number + 1;
                self.remote_last_seq = self.local_seq_no + 1;
                self.local_seq_max = self.local_seq_max.max(self.remote_last_seq);
                self.remote_last_ack = Some(repr.seq_number);
                self.remote_has_sack = repr.sack_permitted;
                self.remote_win_scale = repr.window_scale;
                // Remote doesn't support window scaling, don't do it.
                if self.remote_win_scale.is_none() {
                    self.remote_win_shift = 0;
                }
                // Seed TS.Recent from the incoming SYN/SYN|ACK, or disable
                // timestamps for this connection if the peer did not offer them.
                self.negotiate_timestamp(repr.timestamp.map(|ts| ts.tsval));

                if repr.ack_number.is_some() {
                    self.set_state(State::Established);
                } else {
                    self.set_state(State::SynReceived);
                }
            }

            (State::Established, TcpControl::None) => {}

            // FIN packets in ESTABLISHED state indicate the remote side has closed.
            (State::Established, TcpControl::Fin) => {
                self.remote_seq_no += 1;
                self.rx_fin_received = true;
                self.set_state(State::CloseWait);
            }

            // ACK packets in FIN-WAIT-1 state change it to FIN-WAIT-2, if we've already
            // sent everything in the transmit buffer. If not, they reset the retransmit timer.
            (State::FinWait1, TcpControl::None) => {
                if ack_of_fin {
                    self.set_state(State::FinWait2);
                }
            }

            // FIN packets in FIN-WAIT-1 state change it to CLOSING, or to TIME-WAIT
            // if they also acknowledge our FIN.
            (State::FinWait1, TcpControl::Fin) => {
                self.remote_seq_no += 1;
                self.rx_fin_received = true;
                if ack_of_fin {
                    self.set_state(State::TimeWait);
                } else {
                    self.set_state(State::Closing);
                }
            }

            (State::FinWait2, TcpControl::None) => {}

            // FIN packets in FIN-WAIT-2 state change it to TIME-WAIT.
            (State::FinWait2, TcpControl::Fin) => {
                self.remote_seq_no += 1;
                self.rx_fin_received = true;
                self.set_state(State::TimeWait);
            }

            // ACK packets in CLOSING state change it to TIME-WAIT.
            (State::Closing, TcpControl::None) => {
                if ack_of_fin {
                    self.set_state(State::TimeWait);
                }
            }

            (State::CloseWait, TcpControl::None) => {}

            // ACK packets in LAST-ACK state change it to CLOSED.
            (State::LastAck, TcpControl::None) => {
                if ack_of_fin {
                    // Clear the remote endpoint, or we'll send an RST there.
                    self.set_state(State::Closed);
                    self.tuple = None;
                } else if ack_len == 0 {
                    // Duplicate ACK; our FIN has not been acknowledged.
                    // Per RFC 9293 (3.10.7.4), send a challenge ACK.
                    return self.challenge_ack_reply(cx, ip_repr, repr);
                }
                // Partial ACK: fall through to advance SND.UNA normally.
            }

            _ => {
                net_debug!("unexpected packet {}", repr);
                return None;
            }
        }

        // Update remote state.
        self.remote_last_ts = Some(cx.now());

        // RFC 1323: The window field (SEG.WND) in the header of every incoming segment, with the
        // exception of SYN segments, is left-shifted by Snd.Wind.Scale bits before updating SND.WND.
        let scale = match repr.control {
            TcpControl::Syn => 0,
            _ => self.remote_win_scale.unwrap_or(0),
        };
        let new_remote_win_len = (repr.window_len as usize) << (scale as usize);
        let is_window_update = new_remote_win_len != self.remote_win_len;
        self.remote_win_len = new_remote_win_len;

        self.congestion_controller
            .set_remote_window(new_remote_win_len);

        if ack_len > 0 {
            // Dequeue acknowledged octets.
            debug_assert!(self.tx_buffer.len() >= ack_len);
            tcp_trace!(
                "tx buffer: dequeueing {} octets (now {})",
                ack_len,
                self.tx_buffer.len() - ack_len
            );
            self.tx_buffer.dequeue_allocated(ack_len);

            // The ACK of our FIN usually acknowledges the last data too, and
            // the state change above ran before that data left the ring.
            self.release_orphan_rings();
            self.apply_pending_tx_growth();

            // There's new room available in tx_buffer, wake the waiting task if any.
            #[cfg(feature = "async")]
            self.tx_waker.wake();
        }

        // Fold the segment's SACK blocks into the scoreboard (RFC 2018),
        // recognizing DSACK duplicate reports (RFC 2883): a first block
        // ending at or below the cumulative ACK, or nested inside the
        // second, says an arrival was a duplicate -- evidence of a spurious
        // retransmission, not of new delivery. `newly_sacked` feeds the
        // RFC 6675 duplicate-ACK definition below.
        let dsack_before = self.rx_dsack_count;
        let mut newly_sacked = false;
        if self.remote_has_sack
            && repr.control != TcpControl::Rst
            && let Some(ack_number) = repr.ack_number
        {
            let mut skip_first = false;
            if let Some((s0, e0)) = repr.sack_ranges[0] {
                let start = TcpSeqNumber(s0 as i32);
                let end = TcpSeqNumber(e0 as i32);
                let nested = repr.sack_ranges[1].is_some_and(|(s1, e1)| {
                    TcpSeqNumber(s1 as i32) <= start && end <= TcpSeqNumber(e1 as i32)
                });
                if start < end && (end <= ack_number || nested) {
                    self.rx_dsack_count = self.rx_dsack_count.saturating_add(1);
                    net_debug!("DSACK: peer reports {}..{} as a duplicate", start, end);
                    skip_first = true;
                }
            }
            for (i, range) in repr.sack_ranges.iter().enumerate() {
                if i == 0 && skip_first {
                    continue;
                }
                if let Some((s, e)) = range {
                    let start = TcpSeqNumber(*s as i32);
                    let end = TcpSeqNumber(*e as i32);
                    if start < end && self.tx_scoreboard.mark_sacked(start, end) {
                        newly_sacked = true;
                        self.rtte.on_sack(cx.now(), start, end);
                    }
                }
            }
        }

        // The probe's verdict (RFC 8985 TLP): a DSACK says the probed
        // tail had arrived all along -- a duplicate, not a loss, no
        // charge; a cumulative ACK past the probe without one says the
        // probe repaired a real tail loss the ACK clock never reported.
        if let Some(high) = self.tlp_high_seq
            && let Some(ack_number) = repr.ack_number
        {
            if self.rx_dsack_count > dsack_before {
                self.tlp_high_seq = None;
            } else if ack_number >= high {
                self.congestion_controller.on_duplicate_ack(cx.now());
                self.tlp_high_seq = None;
            }
        }

        // The RACK update runs before the cumulative prune so the
        // delivered runs' timestamps are still on the board; detection
        // runs after it so a just-delivered run cannot arm the timer.
        if let Some(ack_number) = repr.ack_number {
            self.rack_update(cx.now(), ack_number);
            self.tx_scoreboard.on_cumulative_ack(ack_number);
            self.rack_detect_loss(cx.now());
        }

        if let Some(ack_number) = repr.ack_number {
            // TODO: When flow control is implemented,
            // refractor the following block within that implementation

            // Detect and react to duplicate ACKs by:
            // 1. Check if duplicate ACK and change self.local_rx_dup_acks accordingly
            // 2. If exactly 3 duplicate ACKs received, set for fast retransmit
            // 3. Update the last received ACK (self.local_rx_last_ack)
            match self.local_rx_last_ack {
                // Duplicate ACK if payload empty and ACK doesn't move send window ->
                // Increment duplicate ACK count and set for retransmit if we just received
                // the third duplicate ACK.
                // RFC 6675: an ACK that SACKs previously un-SACKed data is a
                // duplicate even when it also updates the window -- the peer
                // took delivery of something past a hole.
                Some(last_rx_ack)
                    if repr.payload.is_empty()
                        && last_rx_ack == ack_number
                        && ack_number < self.remote_last_seq
                        && (!is_window_update || newly_sacked) =>
                {
                    // Increment duplicate ACK count
                    self.local_rx_dup_acks = self.local_rx_dup_acks.saturating_add(1);

                    net_debug!(
                        "received duplicate ACK for seq {} (duplicate nr {}{})",
                        ack_number,
                        self.local_rx_dup_acks,
                        if self.local_rx_dup_acks == u8::MAX {
                            "+"
                        } else {
                            ""
                        }
                    );

                    if self.local_rx_dup_acks == 3 {
                        self.timer.set_for_fast_retransmit();
                        self.tlp_pto = None;
                        net_debug!("started fast retransmit");

                        // RFC 5681 section 3.2: the first and second duplicate
                        // ACKs say nothing about congestion -- they are as
                        // likely to be reordering -- and the window is reduced
                        // once per loss event, on the third, by the same signal
                        // that arms the fast retransmit above. Telling the
                        // controller on every duplicate turned one loss into as
                        // many congestion events as the peer had segments left
                        // to acknowledge; for Cubic, whose reduction is
                        // multiplicative, that is `beta` raised to the size of
                        // the flight.
                        //
                        // The recovery point (RFC 6582) is what keeps this to
                        // one signal per episode: a partial ACK resets the
                        // counter, and without the point a multi-loss flight
                        // re-charged on every fresh run of three.
                        //
                        // With SACK, RACK owns conviction, episode, and charge
                        // -- three duplicates on a reordering path are not
                        // loss evidence by themselves. The edge here is the
                        // fallback for peers that starve RACK of feedback.
                        if !self.remote_has_sack && self.recovery_point.is_none() {
                            self.recovery_point = Some(self.remote_last_seq);
                            self.congestion_controller.on_duplicate_ack(cx.now());
                        }
                    }
                }
                // No duplicate ACK -> Reset state and update last received ACK
                _ => {
                    if self.local_rx_dup_acks > 0 {
                        self.local_rx_dup_acks = 0;
                        net_debug!("reset duplicate ACK count");
                    }
                    self.local_rx_last_ack = Some(ack_number);

                    // RFC 6582: inside recovery, an ACK that advances but
                    // stays below the recovery point means the next segment
                    // of the same flight is lost too -- retransmit it now,
                    // with no fresh dupack run and no second congestion
                    // charge. Passing the point ends the episode.
                    if let Some(point) = self.recovery_point {
                        if ack_number >= point {
                            self.recovery_point = None;
                            // RFC 8985 7.4.2: a DSACK-grown reorder window
                            // survives sixteen recoveries past the last
                            // report, then resets.
                            if self.rack.reo_wnd_persist > 0 {
                                self.rack.reo_wnd_persist -= 1;
                                if self.rack.reo_wnd_persist == 0 {
                                    self.rack.reo_wnd_mult = 1;
                                }
                            }
                        } else if ack_len > 0 {
                            self.timer.set_for_fast_retransmit();
                            net_debug!("partial ACK in recovery, retransmitting the next segment");
                        }
                    }
                }
            };
            // We've processed everything in the incoming segment, so advance the local
            // sequence number past it.
            self.local_seq_no = ack_number;
            if self.retransmit_cap.is_some_and(|end| end <= ack_number) {
                self.finish_staged_retransmit();
            }
            // During retransmission, if an earlier segment got lost but later was
            // successfully received, self.local_seq_no can move past self.remote_last_seq.
            // Do not attempt to retransmit the latter segments; not only this is pointless
            // in theory but also impossible in practice, since they have been already
            // deallocated from the buffer.
            if self.remote_last_seq < self.local_seq_no {
                self.remote_last_seq = self.local_seq_no
            }
            // Arm or disarm TLP after SND.UNA, remote_last_seq, and recovery
            // state reflect this ACK so an emptied flight never schedules a
            // spurious PTO wake.
            self.tlp_arm(cx.now());
        }

        // RFC 7323 section 5.3, check R3: TS.Recent advances only for a segment
        // that starts at or before the next byte we expect. Taking the
        // timestamp off *any* accepted segment -- which is what this used to do
        // -- lets one that arrived early, while a hole ahead of it is still
        // open, push TS.Recent past the timestamp of the retransmission that
        // will fill that hole. R1 above would then reject the repair, and the
        // connection would stall on exactly the loss it was recovering from.
        //
        // The RFC writes the condition as `SEG.SEQ <= Last.ACK.sent <
        // SEG.SEQ + SEG.LEN`, which excludes segments carrying no data at all;
        // this is Linux's reading of it (`tcp_replace_ts_recent`), and keeps a
        // stream of pure ACKs from freezing TS.Recent while the clock runs on.
        if self.timestamp_enabled()
            && repr.control != TcpControl::Syn
            && let Some(timestamp) = repr.timestamp
            && segment_start <= window_start
        {
            self.last_remote_tsval = Some(timestamp.tsval);
        }

        // update timers.
        match self.timer {
            Timer::Retransmit { .. } | Timer::FastRetransmit => {
                if ack_all {
                    // RFC 6298: (5.2) ACK of all outstanding data turn off the retransmit timer.
                    self.timer.set_for_idle(cx.now(), self.keep_alive);
                } else if ack_len > 0 && !matches!(self.timer, Timer::FastRetransmit) {
                    // (5.3) ACK of new data in ESTABLISHED state restart the
                    // retransmit timer -- unless an immediate retransmit is
                    // armed: a partial ACK in recovery must resend now, not
                    // wait out a fresh RTO.
                    let rto = self.rtte.retransmission_timeout();
                    self.timer.set_for_retransmit(cx.now(), rto);
                }
            }
            Timer::Idle { .. } => {
                // any packet on idle refresh the keepalive timer.
                self.timer.set_for_idle(cx.now(), self.keep_alive);
            }
            _ => {}
        }

        // start/stop the Zero Window Probe timer. Only an empty flight arms
        // it: the probe transmits from the send edge and can never carry an
        // unacked tail, so while data is outstanding the retransmit timer
        // restarted above stays the one recovery driver. Arming here on a
        // partial ACK used to replace that timer and wedge the connection
        // once the peer -- one that shrank its window across the flight,
        // which RFC 9293 MUST-34 requires surviving -- reopened it.
        if self.remote_win_len == 0
            && !self.tx_buffer.is_empty()
            && self.remote_last_seq == self.local_seq_no
            && (self.timer.is_idle() || ack_len > 0)
        {
            let delay = self.rtte.retransmission_timeout();
            tcp_trace!("starting zero-window-probe timer for t+{}", delay);
            self.timer.set_for_zero_window_probe(cx.now(), delay);
        }
        if self.remote_win_len != 0 && self.timer.is_zero_window_probe() {
            tcp_trace!("stopping zero-window-probe timer");
            self.timer.set_for_idle(cx.now(), self.keep_alive);
        }

        let payload_len = payload.len();
        if payload_len == 0 {
            return None;
        }

        // The acceptance test above already bounds the payload by the ring's
        // free space; check again before the assembler records the octets.
        // Two invariants rest on this single bound. A short write must never
        // make us acknowledge data we did not store, and the assembler has no
        // notion of the ring's capacity: a hole recorded past it can never be
        // filled, so `is_empty()` would stay false and a phantom SACK block
        // would be advertised for the rest of the connection. Assert it in
        // debug builds -- the acceptance arithmetic is what upholds it, and a
        // later change there is caught here rather than silently dropping
        // every segment.
        let rx_window = self.rx_buffer.window();
        debug_assert!(
            payload_offset + payload_len <= rx_window,
            "receive window admitted {payload_len} octets at offset {payload_offset}, \
             but the receive ring can hold only {rx_window} more"
        );
        if payload_offset + payload_len > rx_window {
            net_debug!(
                "rx buffer: no room for {} octets at offset {}, dropping",
                payload_len,
                payload_offset
            );
            return None;
        }

        let assembler_was_empty = self.assembler.is_empty();

        // RFC 2883: an arrival entirely inside out-of-order data already
        // held is a duplicate to report, not new state. Offsets here and
        // in the assembler share the same base, RCV.NXT.
        if self.remote_has_sack
            && payload_len > 0
            && self.assembler.iter_data().any(|(left, right)| {
                left <= payload_offset && payload_offset + payload_len <= right
            })
        {
            let base = self.remote_seq_no + self.rx_buffer.len();
            self.pending_dsack = Some((base + payload_offset, base + payload_offset + payload_len));
        }

        // Try adding payload octets to the assembler.
        let Ok(contig_len) = self
            .assembler
            .add_then_remove_front(payload_offset, payload_len)
        else {
            net_debug!(
                "assembler: too many holes to add {} octets at offset {}",
                payload_len,
                payload_offset
            );
            return None;
        };

        // Place payload octets into the buffer.
        tcp_trace!(
            "rx buffer: receiving {} octets at offset {}",
            payload_len,
            payload_offset
        );
        let len_written = self.rx_buffer.write_unallocated(payload_offset, payload);
        debug_assert!(len_written == payload_len);

        if contig_len != 0 {
            // Enqueue the contiguous data octets in front of the buffer.
            tcp_trace!(
                "rx buffer: enqueueing {} octets (now {})",
                contig_len,
                self.rx_buffer.len() + contig_len
            );
            self.rx_buffer.enqueue_unallocated(contig_len);

            // There's new data in rx_buffer, notify waiting task if any.
            #[cfg(feature = "async")]
            self.rx_waker.wake();
        }

        if !self.assembler.is_empty() {
            // Print the ranges recorded in the assembler.
            tcp_trace!("assembler: {}", self.assembler);
        }

        // Handle delayed acks
        if let Some(ack_delay) = self.ack_delay
            && self.ack_to_transmit()
        {
            self.ack_delay_timer = match self.ack_delay_timer {
                AckDelayTimer::Idle => {
                    tcp_trace!("starting delayed ack timer");
                    AckDelayTimer::Waiting(cx.now() + ack_delay)
                }
                AckDelayTimer::Waiting(_) if self.immediate_ack_to_transmit() => {
                    tcp_trace!("delayed ack timer already started, forcing expiry");
                    AckDelayTimer::Immediate
                }
                timer @ AckDelayTimer::Waiting(_) => {
                    tcp_trace!("waiting until delayed ack timer expires");
                    timer
                }
                AckDelayTimer::Immediate => {
                    tcp_trace!("delayed ack timer already force-expired");
                    AckDelayTimer::Immediate
                }
            };
        }

        // Per RFC 5681, we should send an immediate ACK when either:
        //  1) an out-of-order segment is received, or
        //  2) a segment arrives that fills in all or part of a gap in sequence space.
        if !self.assembler.is_empty() || !assembler_was_empty {
            self.immediate_ack_reply(cx, ip_repr, repr)
        } else {
            None
        }
    }

    fn timed_out(&self, timestamp: Instant) -> bool {
        match (self.remote_last_ts, self.timeout) {
            (Some(remote_last_ts), Some(timeout)) => timestamp >= remote_last_ts + timeout,
            (_, _) => false,
        }
    }

    /// How many more octets the congestion window permits us to put on the wire.
    ///
    /// RFC 5681 section 4: `cwnd` bounds the data *outstanding* -- SND.NXT minus
    /// SND.UNA. It used to bound neither call site correctly: `seq_to_transmit`
    /// compared it against the data still *unsent*, and the segment sizer in
    /// `dispatch` did not consult it at all, so what actually left the socket
    /// was bounded by the remote window alone. Every congestion signal was
    /// being delivered and acted on; none of it reached the wire.
    fn congestion_window_headroom(&self) -> usize {
        if let Some(end) = self.retransmit_cap {
            // Loss recovery already admitted this repair using pipe. SACKed
            // bytes between SND.UNA and the hole consume no pipe credit.
            // Stop at the run's end. Dispatch limits it to one wire segment.
            return end.checked_sub(self.remote_last_seq).unwrap_or(0);
        }
        let cwnd = self.congestion_controller.window();

        // Sequence-number subtraction panics on underflow, and sys-io aborts on
        // panic. The ACK path restores this ordering right after it advances
        // SND.UNA, but do not make that an invariant this has to rely on.
        if self.remote_last_seq >= self.local_seq_no {
            cwnd.saturating_sub(self.remote_last_seq - self.local_seq_no)
        } else {
            cwnd
        }
    }

    fn seq_to_transmit(&self, cx: &mut Context) -> bool {
        let tuple = self.tuple.unwrap();
        let ip_header_len = match tuple.local.addr {
            #[cfg(feature = "proto-ipv4")]
            IpAddress::Ipv4(_) => crate::wire::IPV4_HEADER_LEN,
            #[cfg(feature = "proto-ipv6")]
            IpAddress::Ipv6(_) => crate::wire::IPV6_HEADER_LEN,
        };

        // Max segment size we're able to send due to path MTU limitations.
        let local_mss = cx.ip_mtu_for(tuple.remote.addr) - ip_header_len - TCP_HEADER_LEN;

        // The effective max segment size, taking into account our and remote's limits.
        let effective_mss = local_mss.min(self.remote_mss);

        // Have we sent data that hasn't been ACKed yet?
        let data_in_flight = self.remote_last_seq != self.local_seq_no;

        // If we want to send a SYN and we haven't done so, do it!
        if matches!(self.state, State::SynSent | State::SynReceived) && !data_in_flight {
            return true;
        }

        // max sequence number we can send.
        let max_send_seq =
            self.local_seq_no + core::cmp::min(self.remote_win_len, self.tx_buffer.len());

        // Max amount of octets we can send.
        let max_send = if max_send_seq >= self.remote_last_seq {
            max_send_seq - self.remote_last_seq
        } else {
            0
        };

        // Compare max_send with what is left of the congestion window.
        let max_send = max_send.min(self.congestion_window_headroom());

        // Can we send at least 1 octet?
        let mut can_send = max_send != 0;
        // Can we send at least 1 full segment?
        let can_send_full = max_send >= effective_mss;

        // Do we have to send a FIN?
        let want_fin = match self.state {
            State::FinWait1 => true,
            State::Closing => true,
            State::LastAck => true,
            _ => false,
        };

        // If we're applying the Nagle algorithm we don't want to send more
        // until one of:
        // * There's no data in flight
        // * We can send a full packet
        // * We have all the data we'll ever send (we're closing send)
        if self.nagle
            && self.retransmit_cap.is_none()
            && data_in_flight
            && !can_send_full
            && !want_fin
        {
            can_send = false;
        }

        // Can we actually send the FIN? We can send it if:
        // 1. We have unsent data that fits in the remote window.
        // 2. We have no unsent data.
        // This condition matches only if #2, because #1 is already covered by can_data and we're ORing them.
        let can_fin = want_fin && self.remote_last_seq == self.local_seq_no + self.tx_buffer.len();

        can_send || can_fin
    }

    fn ack_due(&self, now: Instant) -> bool {
        let delayed = matches!(self.ack_delay_timer, AckDelayTimer::Waiting(t) if t > now);
        (!delayed && self.ack_to_transmit()) || self.window_to_update()
    }

    fn ack_to_transmit(&self) -> bool {
        if let Some(remote_last_ack) = self.remote_last_ack {
            matches!(self.ack_delay_timer, AckDelayTimer::Immediate)
                || remote_last_ack < self.remote_seq_no + self.rx_buffer.len()
        } else {
            false
        }
    }

    /// Return whether to send ACK immediately due to the amount of unacknowledged data.
    ///
    /// RFC 9293 states "An ACK SHOULD be generated for at least every second full-sized segment or
    /// 2*RMSS bytes of new data (where RMSS is the MSS specified by the TCP endpoint receiving the
    /// segments to be acknowledged, or the default value if not specified) (SHLD-19)."
    ///
    /// Note that the RFC above only says "at least 2*RMSS bytes", which is not a hard requirement.
    /// In practice, we follow the Linux kernel's empirical value of sending an ACK for every RMSS
    /// byte of new data. For details, see
    /// <https://elixir.bootlin.com/linux/v6.11.4/source/net/ipv4/tcp_input.c#L5747>.
    fn immediate_ack_to_transmit(&self) -> bool {
        if let Some(remote_last_ack) = self.remote_last_ack {
            remote_last_ack + self.remote_mss < self.remote_seq_no + self.rx_buffer.len()
        } else {
            false
        }
    }

    /// Return whether we should send ACK immediately due to significant window updates.
    ///
    /// ACKs with significant window updates should be sent immediately to let the sender know that
    /// more data can be sent. According to the Linux kernel implementation, "significant" means
    /// doubling the receive window. The Linux kernel implementation can be found at
    /// <https://elixir.bootlin.com/linux/v6.9.9/source/net/ipv4/tcp.c#L1472>.
    fn window_to_update(&self) -> bool {
        match self.state {
            // Not before the handshake completes: `remote_last_win` records
            // the unscaled SYN|ACK advertisement, which understates a scaled
            // socket's window, but correcting it from SYN-RECEIVED would add
            // a second reply to every SYN. The update goes out on reaching
            // ESTABLISHED. (SYN-SENT could never fire: `remote_last_ack` is
            // None until the SYN|ACK arrives, which leaves SYN-SENT.)
            State::Established | State::FinWait1 | State::FinWait2 => {
                let new_win = self.scaled_window();
                if let Some(last_win) = self.last_scaled_window() {
                    new_win > 0 && new_win / 2 >= last_win
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    fn prepare_transmit(&mut self, cx: &mut Context) -> Option<Tuple> {
        let tuple = self.tuple?;

        // Check if the interface still has our source IP address.
        // If not (e.g. the interface's IP changed), reset the socket.
        // We use reset() instead of set_state(Closed) to avoid sending
        // an RST packet with the now-invalid source IP.
        if !cx.has_ip_addr(tuple.local.addr) {
            net_debug!("source IP address no longer available, closing socket");
            self.reset();
            return None;
        }

        // No timers or retransmit decisions can change a pending reset's
        // sequence number, even after the FIN retransmission deadline.
        if self.state == State::Closed {
            return Some(tuple);
        }

        // A growth latched behind a borrowing `recv` applies here, before
        // this pass computes the window it will advertise.
        {
            self.apply_pending_rx_growth();
            self.apply_pending_tx_growth();
        }

        if self.remote_last_ts.is_none() {
            // We get here in exactly two cases:
            //  1) This socket just transitioned into SYN-SENT.
            //  2) This socket had an empty transmit buffer and some data was added there.
            // Both are similar in that the socket has been quiet for an indefinite
            // period of time, it isn't anymore, and the local endpoint is talking.
            // So, we start counting the timeout not from the last received packet
            // but from the first transmitted one.
            self.remote_last_ts = Some(cx.now());
        }

        self.congestion_controller.pre_transmit(cx.now());

        // The reordering window can close between ACKs; the timer
        // re-checks with the same rack cursor once the clock passes it.
        if let Some(at) = self.rack_reo_timeout
            && cx.now() >= at
        {
            self.rack_detect_loss(cx.now());
        }

        // Check if any state needs to be changed because of a connection timeout.
        let syn_retries_exhausted = self.state == State::SynSent
            && self.syn_retransmits >= MAX_SYN_RETRANSMISSIONS
            && matches!(
                self.timer,
                Timer::Retransmit { expires_at } if cx.now() >= expires_at
            );
        if self.timed_out(cx.now()) || syn_retries_exhausted {
            net_debug!("timeout exceeded");
            match self.state {
                State::SynSent => {
                    // RFC 9293 §3.10.3: an unsynchronized active open must not
                    // send an RST or retain its tuple when timing out.
                    self.reset();
                    self.connect_timed_out = true;
                    return None;
                }
                State::TimeWait => {
                    self.reset();
                    return None;
                }
                _ => {
                    self.finish_staged_retransmit();
                    self.set_state(State::Closed);
                }
            }
        }

        Some(tuple)
    }

    fn stage_retransmits(&mut self, cx: &mut Context) -> Option<Instant> {
        if matches!(self.state, State::Closed | State::TimeWait) {
            return None;
        }

        let mut staged_tlp = None;

        // The tail-loss probe: the flight has been quiet for two RTTs --
        // if its tail was lost, no dupack will ever say so. Resend the
        // last segment to draw the peer's SACK/DSACK verdict, once per
        // flight, staged through the same rewind the lost runs use.
        if let Some(at) = self.tlp_pto
            && cx.now() >= at
        {
            self.tlp_pto = None;
            let flight_out = self.remote_last_seq > self.local_seq_no;
            if self.tlp_high_seq.is_none()
                && !self.tx_scoreboard.has_lost()
                && self.recovery_point.is_none()
                && flight_out
                && self.retransmit_resume.is_none()
                && !self.seq_to_transmit(cx)
                && matches!(
                    self.state,
                    State::Established
                        | State::FinWait1
                        | State::Closing
                        | State::CloseWait
                        | State::LastAck
                )
            {
                let edge = self.remote_last_seq;
                // A FIN in flight rides free of the MSS -- it is sequence
                // space, not payload -- so the probe stays segment-aligned
                // instead of starting mid-segment.
                let fin_in_flight = matches!(
                    self.state,
                    State::FinWait1 | State::Closing | State::LastAck
                ) && edge == self.local_seq_no + self.tx_buffer.len() + 1;
                let len = (edge - self.local_seq_no).min(self.remote_mss + fin_in_flight as usize);
                let probe_start = edge - len;
                let fits_window = self.local_seq_no + self.remote_win_len > probe_start
                    || (fin_in_flight && probe_start == self.local_seq_no + self.tx_buffer.len());
                if fits_window {
                    self.retransmit_resume = Some(edge);
                    self.retransmit_cap = Some(edge);
                    self.remote_last_seq = probe_start;
                    staged_tlp = Some(at);
                    net_debug!("TLP: probing the tail");
                }
            }
        }

        if !self.seq_to_transmit(cx) && self.timer.should_retransmit(cx.now()) {
            // If a retransmit timer expired, we should resend data starting at the last ACK.
            net_debug!("retransmitting");

            // A fast retransmit is the same loss event the third duplicate
            // ACK already reported to the controller; reporting it again
            // here applied a multiplicative reduction twice (beta squared,
            // 0.49) per lost segment. Only an expired RTO is news.
            let rto_expired = !matches!(self.timer, Timer::FastRetransmit);
            if rto_expired && self.state == State::SynSent {
                self.syn_retransmits += 1;
            }

            let data_state = matches!(
                self.state,
                State::Established
                    | State::FinWait1
                    | State::Closing
                    | State::CloseWait
                    | State::LastAck
            );

            if rto_expired {
                // Re-evaluate the whole outstanding flight, including a repair
                // whose earlier send was blocked by the peer's receive window.
                self.finish_staged_retransmit();
                if !data_state
                    || self.tx_scoreboard.is_empty()
                    || self.last_rto_una == Some(self.local_seq_no)
                {
                    // Handshake retransmissions, an empty board, and a
                    // receiver that reneged on what it SACKed (SND.UNA
                    // pinned across consecutive RTOs) take the blanket
                    // rewind: resend everything from the last ACK.
                    self.tx_scoreboard.clear();
                    self.remote_last_seq = self.local_seq_no;
                    self.retransmit_resume = None;
                    self.retransmit_cap = None;
                } else {
                    // Everything the peer does not hold is written off as
                    // lost and retransmits in order, skipping SACKed runs.
                    self.last_rto_una = Some(self.local_seq_no);
                    self.tx_scoreboard.apply_loss_marks(|_| true);
                }
                // The episode dies with the timeout: it is a fresh loss
                // event with its own charge, and any probe with it.
                self.recovery_point = None;
                self.tlp_pto = None;
                self.tlp_high_seq = None;
                staged_tlp = None;
            } else if !self.remote_has_sack && !self.tx_scoreboard.has_lost() {
                // The dupack fallback fired with nothing convicted -- a
                // peer without SACK gives RACK nothing to time. Mark one
                // MSS at the head so the staging below has a target. With
                // SACK, a deliberate non-conviction (an open reorder
                // window) stands: nothing goes out until it closes.
                let una = self.local_seq_no;
                self.tx_scoreboard.mark_lost(una, una + self.remote_mss);
            }

            // Use the old RTO for a persist probe. The retransmission timer
            // restarts with the current RTO, which only an expired timer has
            // backed off. A RACK decision can defer emission.
            let previous_rto = self.rtte.retransmission_timeout();
            self.rtte.on_retransmit(rto_expired);
            if self.remote_win_len == 0 && !self.tx_buffer.is_empty() && data_state {
                // A zero window blocks the staged retransmission from going
                // out below. Hand the flight to the probe timer -- it sends
                // from the rewound edge, so it carries the head byte the
                // peer waits for -- or a lost reopening ACK leaves the
                // connection driverless.
                self.timer.set_for_zero_window_probe(cx.now(), previous_rto);
            } else if data_state && self.local_seq_max > self.local_seq_no {
                self.timer
                    .set_for_retransmit(cx.now(), self.rtte.retransmission_timeout());
            } else {
                self.timer.set_for_idle(cx.now(), self.keep_alive);
            }

            if rto_expired {
                self.congestion_controller
                    .on_retransmission_timeout(cx.now());
            }
        }

        // Stage a lost-run retransmission: rewind the send edge to the
        // first lost run, bounded to it, and let the emission below carry
        // it; the edge returns to the flight's end afterwards. One run
        // segment per dispatch pass, like every other emission.
        if self.lost_retransmit_ready()
            && let Some((start, end)) = self.tx_scoreboard.first_lost_run()
        {
            self.retransmit_resume = Some(self.remote_last_seq);
            self.retransmit_cap = Some(end);
            self.remote_last_seq = start;
        }
        staged_tlp
    }

    fn emit_ack<F, E>(
        &mut self,
        cx: &mut Context,
        tuple: Tuple,
        emit: F,
        yields: bool,
    ) -> Result<(), E>
    where
        F: FnOnce(&mut Context, PacketMeta, (IpRepr, TcpRepr)) -> Result<(), E>,
    {
        let mut ip_repr = IpRepr::new(
            tuple.local.addr,
            tuple.remote.addr,
            IpProtocol::Tcp,
            0,
            self.hop_limit.unwrap_or(64),
        );
        let mut repr = TcpRepr {
            src_port: tuple.local.port,
            dst_port: tuple.remote.port,
            control: TcpControl::None,
            seq_number: self.retransmit_resume.unwrap_or(self.remote_last_seq),
            ack_number: Some(self.remote_seq_no + self.rx_buffer.len()),
            window_len: self.scaled_window(),
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: TcpTimestampRepr::generate_reply_with_tsval(
                self.active_tsval_generator(),
                self.last_remote_tsval.unwrap_or(0),
            ),
            payload: &[],
        };
        self.fill_sack(cx, &mut ip_repr, &mut repr);
        emit(cx, PacketMeta::default(), (ip_repr, repr))?;
        if !self.timer.should_keep_alive(cx.now()) {
            self.timer.rewind_keep_alive(cx.now(), self.keep_alive);
        }
        self.commit_ack(&repr.sack_ranges);
        self.ack_yields_to_data = yields;
        Ok(())
    }

    pub(crate) fn dispatch<F, E>(&mut self, cx: &mut Context, emit: F) -> Result<(), E>
    where
        F: FnOnce(&mut Context, PacketMeta, (IpRepr, TcpRepr)) -> Result<(), E>,
    {
        let Some(tuple) = self.prepare_transmit(cx) else {
            return Ok(());
        };

        let can_standalone_ack = !matches!(
            self.state,
            State::Closed | State::Listen | State::SynSent | State::SynReceived
        ) && self.remote_last_ack.is_some();

        let want_sack_ack = can_standalone_ack
            && self.ack_delay_timer == AckDelayTimer::Immediate
            && self.has_sack_reply();

        // SACK needs its own segment. A persist probe may be rejected even
        // with the right ACK number. Give the ACK the first slot before
        // staging any retransmission, then let the competing packet through.
        if !self.ack_yields_to_data
            && (want_sack_ack
                || (self.timer.should_zero_window_probe(cx.now())
                    && can_standalone_ack
                    && self.ack_due(cx.now())))
        {
            return self.emit_ack(cx, tuple, emit, true);
        }

        let staged_tlp = self.stage_retransmits(cx);
        let can_send = self.seq_to_transmit(cx);
        if self.state == State::Closed {
            tcp_trace!("outgoing segment will abort connection");
        } else if can_send {
            tcp_trace!("outgoing segment will send data or flags");
        } else if self.timer.should_zero_window_probe(cx.now()) {
            tcp_trace!("sending zero-window probe");
        } else if self.ack_due(cx.now()) {
            if can_standalone_ack {
                return self.emit_ack(cx, tuple, emit, false);
            }
        } else if self.timer.should_keep_alive(cx.now()) {
            tcp_trace!("keep-alive timer expired");
        } else {
            return Ok(());
        }

        // Construct the lowered IP representation.
        // We might need this to calculate the MSS, so do it early.
        let mut ip_repr = IpRepr::new(
            tuple.local.addr,
            tuple.remote.addr,
            IpProtocol::Tcp,
            0,
            self.hop_limit.unwrap_or(64),
        );

        // Construct the basic TCP representation, an empty ACK packet.
        // We'll adjust this to be more specific as needed.
        let mut repr = TcpRepr {
            src_port: tuple.local.port,
            dst_port: tuple.remote.port,
            control: TcpControl::None,
            seq_number: self.remote_last_seq,
            ack_number: Some(self.remote_seq_no + self.rx_buffer.len()),
            window_len: self.scaled_window(),
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: TcpTimestampRepr::generate_reply_with_tsval(
                self.active_tsval_generator(),
                self.last_remote_tsval.unwrap_or(0),
            ),
            payload: &[],
        };

        let mut is_zero_window_probe = false;
        match self.state {
            // We transmit an RST in the CLOSED state. If we ended up in the CLOSED state
            // with a specified endpoint, it means that the socket was aborted.
            State::Closed => {
                repr.control = TcpControl::Rst;
            }

            // We never transmit anything in the LISTEN state.
            State::Listen => return Ok(()),

            // We transmit a SYN in the SYN-SENT state.
            // We transmit a SYN|ACK in the SYN-RECEIVED state.
            State::SynSent | State::SynReceived => {
                repr.control = TcpControl::Syn;
                repr.seq_number = self.local_seq_no;
                // window len must NOT be scaled in SYNs.
                repr.window_len = u16::try_from(self.rx_buffer.window()).unwrap_or(u16::MAX);
                if self.state == State::SynSent {
                    repr.ack_number = None;
                    repr.window_scale = Some(self.remote_win_shift);
                    repr.sack_permitted = true;
                } else {
                    repr.sack_permitted = self.remote_has_sack;
                    repr.window_scale = self.remote_win_scale.map(|_| self.remote_win_shift);
                }
            }

            // We transmit data in all states where we may have data in the buffer,
            // or the transmit half of the connection is still open.
            State::Established
            | State::FinWait1
            | State::Closing
            | State::CloseWait
            | State::LastAck
                if can_send || self.timer.should_zero_window_probe(cx.now()) =>
            {
                // Extract as much data as the remote side can receive in this packet
                // from the transmit buffer.

                // Right edge of window, ie the max sequence number we're allowed to send.
                let win_right_edge = self.local_seq_no + self.remote_win_len;

                // Max amount of octets we're allowed to send according to the remote window.
                let mut win_limit = if win_right_edge >= self.remote_last_seq {
                    win_right_edge - self.remote_last_seq
                } else {
                    // This can happen if we've sent some data and later the remote side
                    // has shrunk its window so that data is no longer inside the window.
                    // This should be very rare and is strongly discouraged by the RFCs,
                    // but it does happen in practice.
                    // http://www.tcpipguide.com/free/t_TCPWindowManagementIssues.htm
                    0
                };

                // ... and no more than the congestion window still allows. This
                // has to happen before the zero-window probe below, which is
                // exempt: a probe is what reopens a connection whose peer
                // advertised a zero window, and it must go out even when the
                // congestion window has nothing left.
                win_limit = win_limit.min(self.congestion_window_headroom());

                // To send a zero-window-probe, force the window limit to at least 1 byte.
                if win_limit == 0 && self.timer.should_zero_window_probe(cx.now()) {
                    win_limit = 1;
                    is_zero_window_probe = true;
                }

                // Maximum size we're allowed to send. This can be limited by 3 factors:
                // 1. remote window
                // 2. MSS the remote is willing to accept, probably determined by their MTU
                // 3. MSS we can send, determined by our MTU.
                //
                // Factor 3 has to subtract the header this segment will really
                // carry, not the 20-byte minimum: our options travel inside the
                // packet the MTU bounds, and with RFC 7323 timestamps on there
                // are 12 bytes of them on every single segment. Factor 2 does
                // not -- an MSS bounds payload alone (RFC 6691), so the peer's
                // number is already the right bound on ours.
                let tcp_header_len = repr.header_len();
                let path_mtu = cx.ip_mtu_for(tuple.remote.addr);
                let effective_mss = self.remote_mss.min(
                    path_mtu
                        .saturating_sub(ip_repr.header_len() + tcp_header_len)
                        .max(1),
                );

                // With TCP segmentation offload, a single emitted packet may
                // carry many effective-MSS units of payload — the device
                // splits it into wire segments (PacketMeta::tso_seg_size
                // tells it the per-segment payload size). The remote window
                // still bounds the total, and the IPv4 total-length field
                // bounds a single packet to u16::MAX.
                // Recovery admitted one wire segment even if the recorded
                // lost run spans a whole TSO submission.
                let max_seg = match (self.retransmit_cap, cx.max_tso_size()) {
                    (Some(_), _) | (_, 0) => effective_mss,
                    (None, tso_max) => tso_max
                        .min(65535usize.saturating_sub(ip_repr.header_len() + tcp_header_len))
                        .max(effective_mss),
                };
                let size = win_limit.min(max_seg);

                let offset = self.remote_last_seq - self.local_seq_no;
                repr.payload = self.tx_buffer.get_allocated(offset, size);

                // If we've sent everything we had in the buffer, follow it with the PSH or FIN
                // flags, depending on whether the transmit half of the connection is open.
                if offset + repr.payload.len() == self.tx_buffer.len() {
                    match self.state {
                        State::FinWait1 | State::LastAck | State::Closing => {
                            repr.control = TcpControl::Fin
                        }
                        State::Established | State::CloseWait if !repr.payload.is_empty() => {
                            repr.control = TcpControl::Psh
                        }
                        _ => (),
                    }
                }
            }

            // In FIN-WAIT-2 and TIME-WAIT states (or keep-alive passes with
            // `can_send == false`) we emit no buffered payload or FIN here.
            State::Established
            | State::FinWait1
            | State::Closing
            | State::CloseWait
            | State::LastAck
            | State::FinWait2
            | State::TimeWait => {}
        }

        // There might be more than one reason to send a packet. E.g. the keep-alive timer
        // has expired, and we also have data in transmit buffer. Since any packet that occupies
        // sequence space will elicit an ACK, we only need to send an explicit packet if we
        // couldn't fill the sequence space with anything.
        let is_keep_alive = if self.timer.should_keep_alive(cx.now()) && repr.is_empty() {
            repr.seq_number = repr.seq_number - 1;
            repr.payload = b"\x00"; // RFC 1122 says we should do this
            true
        } else {
            false
        };

        // Trace a summary of what will be sent.
        if is_keep_alive {
            tcp_trace!("sending a keep-alive");
        } else if !repr.payload.is_empty() {
            tcp_trace!(
                "tx buffer: sending {} octets at offset {}",
                repr.payload.len(),
                self.remote_last_seq - self.local_seq_no
            );
        }
        if repr.control != TcpControl::None || repr.payload.is_empty() {
            let flags = match (repr.control, repr.ack_number) {
                (TcpControl::Syn, None) => "SYN",
                (TcpControl::Syn, Some(_)) => "SYN|ACK",
                (TcpControl::Fin, Some(_)) => "FIN|ACK",
                (TcpControl::Rst, Some(_)) => "RST|ACK",
                (TcpControl::Psh, Some(_)) => "PSH|ACK",
                (TcpControl::None, Some(_)) => "ACK",
                _ => "<unreachable>",
            };
            tcp_trace!("sending {}", flags);
        }

        if repr.control == TcpControl::Syn {
            // Fill the MSS option. See RFC 6691 for an explanation of this calculation.
            let max_segment_size = cx.ip_mtu() - ip_repr.header_len() - TCP_HEADER_LEN;
            repr.max_seg_size = Some(max_segment_size as u16);
        }

        // Actually send the packet. If this succeeds, it means the packet is in
        // the device buffer, and its transmission is imminent. If not, we might have
        // a number of problems, e.g. we need neighbor discovery.
        //
        // Bailing out if the packet isn't placed in the device buffer allows us
        // to not waste time waiting for the retransmit timer on packets that we know
        // for sure will not be successfully transmitted.
        ip_repr.set_payload_len(repr.buffer_len());

        let mut meta = PacketMeta::default();
        meta.tcp_reset = repr.control == TcpControl::Rst;
        {
            // Segments larger than the effective MSS exist only when the
            // device advertised TSO (see the sizing above); tell it the
            // per-segment payload size to split by.
            //
            // The device copies this header onto every wire segment it makes,
            // options included, so the same subtraction the sizing above does
            // has to happen here -- otherwise each of them is over the MTU by
            // the length of the options, which is the whole super-segment's
            // worth of oversized frames rather than one.
            let path_mtu = cx.ip_mtu_for(tuple.remote.addr);
            let effective_mss = self.remote_mss.min(
                path_mtu
                    .saturating_sub(ip_repr.header_len() + repr.header_len())
                    .max(1),
            );
            if repr.payload.len() > effective_mss {
                meta.tso_seg_size = effective_mss as u16;
            }
        }
        if let Err(err) = emit(cx, meta, (ip_repr, repr)) {
            if let Some(at) = staged_tlp {
                self.tlp_pto = Some(at);
                self.finish_staged_retransmit();
            }
            return Err(err);
        }

        // SND.MAX advances on every successful transmission, including a
        // zero-window probe whose byte may be acknowledged even though the
        // normal send cursor deliberately stays put.
        let retransmitted = repr.seq_number < self.local_seq_max;
        let sent_edge = repr.seq_number + repr.segment_len();
        self.local_seq_max = self.local_seq_max.max(sent_edge);
        if staged_tlp.is_some() && repr.segment_len() > 0 {
            self.tlp_high_seq = Some(sent_edge);
        }

        // We've sent something, whether useful data or a keep-alive packet, so rewind
        // the keep-alive timer.
        self.timer.rewind_keep_alive(cx.now(), self.keep_alive);

        self.ack_yields_to_data = false;

        if is_keep_alive {
            return Ok(());
        }

        // A peer may reject a retransmission or persist probe before looking
        // at its ACK. Keep a pending ACK due at the normal send edge, but
        // accept data up to the advertised window if the peer did see it.
        self.ack_delay_timer = if want_sack_ack
            || ((retransmitted || is_zero_window_probe)
                && can_standalone_ack
                && (self.ack_to_transmit() || self.window_to_update()))
        {
            AckDelayTimer::Immediate
        } else {
            AckDelayTimer::Idle
        };

        self.remote_last_ack = repr.ack_number;
        // A SYN/SYN|ACK window field is never scaled (RFC 7323 2.2); every
        // other segment's is. Record what the peer was told, in bytes.
        self.remote_last_win = if repr.control == TcpControl::Syn {
            repr.window_len as u32
        } else {
            (repr.window_len as u32) << self.remote_win_shift
        };

        if is_zero_window_probe {
            self.timer.rewind_zero_window_probe(cx.now());
            return Ok(());
        }

        // We've sent a packet successfully, so we can update the internal state now.
        self.remote_last_seq = sent_edge;
        // The staged retransmission is out; the send edge returns to the
        // flight's end so the rest is not resent go-back-N style. Guarded on
        // a real (re)transmission: a pure ACK slipping out first (say, under
        // a zero window) must not consume the pending resume.
        if repr.segment_len() > 0 {
            if let Some(resume) = self.retransmit_resume.take() {
                self.remote_last_seq = self.remote_last_seq.max(resume);
            }
            self.retransmit_cap = None;
        }

        let mut fresh_send = false;
        if repr.segment_len() > 0 {
            self.rtte
                .on_send(cx.now(), repr.seq_number + repr.segment_len());
            fresh_send = self.tx_scoreboard.on_transmit(
                repr.seq_number,
                repr.seq_number + repr.segment_len(),
                cx.now(),
            );
        }

        if repr.segment_len() > 0 && !self.timer.is_retransmit() {
            // RFC 6298 (5.1) Every time a packet containing data is sent (including a
            // retransmission), if the timer is not running, start it running
            // so that it will expire after RTO seconds.
            let rto = self.rtte.retransmission_timeout();
            self.timer.set_for_retransmit(cx.now(), rto);
        }

        // Only an original send arms the probe: retransmissions probing
        // themselves would ping-pong with the RTO on a silent peer.
        if fresh_send {
            self.tlp_arm(cx.now());
        }

        if self.state == State::Closed {
            // When aborting a connection, forget about it after sending a single RST packet.
            self.tuple = None;
            #[cfg(feature = "async")]
            {
                // Wake tx now so that async users can wait for the RST to be sent
                self.tx_waker.wake();
            }
        }

        Ok(())
    }

    /// Earliest non-TX expiry deadline (`SYN-SENT` timeout or orphan deadline).
    pub(crate) fn maintenance_poll_at(&self) -> Option<Instant> {
        let orphan_at = self.is_open().then_some(self.orphan_deadline).flatten();
        if self.state != State::SynSent {
            return orphan_at;
        }
        let timeout_at = match (self.remote_last_ts, self.timeout) {
            (Some(ts), Some(timeout)) => Some(ts + timeout),
            _ => None,
        };
        let syn_at = match self.timer {
            Timer::Retransmit { expires_at } if self.syn_retransmits >= MAX_SYN_RETRANSMISSIONS => {
                Some(expires_at)
            }
            _ => None,
        };
        crate::time::earlier_instant(orphan_at, crate::time::earlier_instant(syn_at, timeout_at))
    }

    /// Advance non-TX expiry transitions when egress is blocked on TX capacity.
    pub(crate) fn maintain(&mut self, cx: &Context, now: Instant) -> bool {
        if let Some(tuple) = self.tuple
            && !cx.has_ip_addr(tuple.local.addr)
        {
            net_debug!("source IP address no longer available, closing socket");
            self.reset();
            return true;
        }
        if self.state != State::SynSent {
            return false;
        }
        // If TX was already exhausted before this socket's first
        // dispatch(), anchor its connect timeout at the first poll.
        if self.tuple.is_some() && self.remote_last_ts.is_none() {
            self.remote_last_ts = Some(now);
        }
        let syn_retries_exhausted = self.syn_retransmits >= MAX_SYN_RETRANSMISSIONS
            && matches!(
                self.timer,
                Timer::Retransmit { expires_at } if now >= expires_at
            );
        if self.timed_out(now) || syn_retries_exhausted {
            net_debug!("timeout exceeded");
            self.reset();
            self.connect_timed_out = true;
            return true;
        }
        false
    }

    #[allow(clippy::if_same_then_else)]
    pub(crate) fn poll_at(&self, cx: &mut Context) -> PollAt {
        // The logic here mirrors the beginning of dispatch() closely.
        if self.tuple.is_none() {
            // No one to talk to, nothing to transmit.
            PollAt::Ingress
        } else if self.remote_last_ts.is_none() {
            // Socket stopped being quiet recently, we need to acquire a timestamp.
            PollAt::Now
        } else if self.state == State::Closed {
            // Socket was aborted, we have an RST packet to transmit.
            PollAt::Now
        } else if self.seq_to_transmit(cx) {
            // We have a data or flag packet to transmit.
            PollAt::Now
        } else if self.lost_retransmit_ready() {
            // A lost run is ready to stage for retransmission.
            PollAt::Now
        } else if self.window_to_update() {
            // The receive window has been raised significantly.
            PollAt::Now
        } else {
            let want_ack = self.ack_to_transmit();

            let delayed_ack_poll_at = match (want_ack, self.ack_delay_timer) {
                (false, _) => PollAt::Ingress,
                (true, AckDelayTimer::Idle) => PollAt::Now,
                (true, AckDelayTimer::Waiting(t)) => PollAt::Time(t),
                (true, AckDelayTimer::Immediate) => PollAt::Now,
            };

            let timeout_poll_at = match (self.remote_last_ts, self.timeout) {
                // If we're transmitting or retransmitting data, we need to poll at the moment
                // when the timeout would expire.
                (Some(remote_last_ts), Some(timeout)) => PollAt::Time(remote_last_ts + timeout),
                // Otherwise we have no timeout.
                (_, _) => PollAt::Ingress,
            };

            let rack_poll_at = match self.rack_reo_timeout {
                Some(t) => PollAt::Time(t),
                None => PollAt::Ingress,
            };

            let tlp_poll_at = match self.tlp_pto {
                Some(t) => PollAt::Time(t),
                None => PollAt::Ingress,
            };

            let orphan_poll_at = match self.orphan_deadline {
                Some(t) if self.is_open() => PollAt::Time(t),
                _ => PollAt::Ingress,
            };

            // We wait for the earliest of our timers to fire.
            *[
                self.timer.poll_at(),
                timeout_poll_at,
                delayed_ack_poll_at,
                rack_poll_at,
                tlp_poll_at,
                orphan_poll_at,
            ]
            .iter()
            .min()
            .unwrap_or(&PollAt::Ingress)
        }
    }
}

impl fmt::Write for Socket {
    fn write_str(&mut self, slice: &str) -> fmt::Result {
        let slice = slice.as_bytes();
        if self.send_slice(slice) == Ok(slice.len()) {
            Ok(())
        } else {
            Err(fmt::Error)
        }
    }
}
