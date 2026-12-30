// RFC 9915 DHCPv6 client state machine (stateless Information-Request and
// stateful IA_NA with integrated RFC 4862 DAD and Decline).

use alloc::vec::Vec;
#[cfg(feature = "async")]
use core::task::Waker;

use crate::iface::{AutoconfSource, Context, Ipv6DadState};
use crate::rand::Rand;
use crate::time::{Duration, Instant, earlier_instant};
#[cfg(feature = "proto-ipv6-slaac")]
use crate::wire::NdiscRouterFlags;
use crate::wire::dhcpv6::{IRT_DEFAULT, IRT_MINIMUM};
use crate::wire::{
    DHCPV6_CLIENT_PORT, DHCPV6_MAX_IAADDR_COUNT, DHCPV6_OPT_DNS_SERVERS, DHCPV6_OPT_INF_MAX_RT,
    DHCPV6_OPT_INFO_REFRESH_TIME, DHCPV6_OPT_SOL_MAX_RT, DHCPV6_SERVER_PORT,
    Dhcpv6CurrentAddrUpdate, Dhcpv6Duid, Dhcpv6IaAddr, Dhcpv6IaNa, Dhcpv6MessageType, Dhcpv6Packet,
    Dhcpv6Repr, Dhcpv6StatusCode, EthernetAddress, HardwareAddress,
    IPV6_ALL_DHCP_RELAY_AGENTS_AND_SERVERS, IpProtocol, Ipv6Address, Ipv6AddressExt, Ipv6Cidr,
    Ipv6Repr, UdpRepr,
};

use super::PollAt;
#[cfg(feature = "async")]
use super::WakerRegistration;

const SOL_TIMEOUT: Duration = Duration::from_secs(1);
const SOL_MAX_RT_DEFAULT: Duration = Duration::from_secs(3_600);
const REQ_TIMEOUT: Duration = Duration::from_secs(1);
const REQ_MAX_RT: Duration = Duration::from_secs(30);
const REQ_MAX_RC: u8 = 10;
const REN_TIMEOUT: Duration = Duration::from_secs(10);
const REN_MAX_RT: Duration = Duration::from_secs(600);
const REB_TIMEOUT: Duration = Duration::from_secs(10);
const REB_MAX_RT: Duration = Duration::from_secs(600);
const INF_TIMEOUT: Duration = Duration::from_secs(1);
const INF_MAX_RT_DEFAULT: Duration = Duration::from_secs(3_600);
const DEC_TIMEOUT: Duration = Duration::from_secs(1);
const DEC_MAX_RC: u8 = 4;
const MAX_RT_MIN_SECS: u32 = 60;
const MAX_RT_MAX_SECS: u32 = 86_400;
const XID_MASK: u32 = 0x00ff_ffff;
/// Maximum retiring/overlapping leases tracked alongside the primary lease.
/// Steady-state DHCPv6 holds at most `1 + 2 = 3` addresses, leaving room in
/// `IFACE_MAX_AUTOCONF_IPV6_ADDRS` (8) for link-local (1) and 4 SLAAC prefixes.
const MAX_RETAINED_LEASES: usize = 2;
const _: () = assert!(MAX_RETAINED_LEASES < DHCPV6_MAX_IAADDR_COUNT);

/// Operational mode for the DHCPv6 client socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    /// Transmit nothing and withdraw any active leased address.
    Disabled,
    /// Follow Router Advertisement `M`/`O` flags (`M=1` stateful, `O=1` stateless).
    #[default]
    Auto,
    /// Stateless `Information-Request` (RFC 9915 §18.2.6) for DNS configuration.
    Stateless,
    /// Stateful `IA_NA` address and DNS lease acquisition (RFC 9915 §18.2.1).
    Stateful,
}

/// IPv6 configuration data provided by a DHCPv6 server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Leased `/128` IPv6 address (`Some` for stateful leases, `None` for stateless).
    pub address: Option<Ipv6Cidr>,
    /// Recursive DNS servers from option 23.
    pub dns_servers: Vec<Ipv6Address>,
    /// Server DUID that provided this configuration.
    pub server_id: Dhcpv6Duid,
}

/// Event yielded by [`Socket::poll`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Previously published DHCPv6 configuration was lost or revoked.
    Deconfigured,
    /// Configuration was acquired or renewed (after DAD completes for stateful addresses).
    Configured(Config),
}

/// Active stateful lease timers; `None` denotes an infinite (`u32::MAX`) lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseTimes {
    pub renew_at: Option<Instant>,
    pub rebind_at: Option<Instant>,
    pub expires_at: Option<Instant>,
}

fn rand_below(rand: &mut Rand, count: u64) -> u64 {
    debug_assert!(count > 0);
    let threshold = count.wrapping_neg() % count;
    loop {
        let r = (u64::from(rand.rand_u32()) << 32) | u64::from(rand.rand_u32());
        let m = u128::from(r) * u128::from(count);
        if (m as u64) >= threshold {
            return (m >> 64) as u64;
        }
    }
}

/// RFC 9915 §18.2.1: initial `Solicit` `RT = IRT + RAND * IRT` with `RAND` in `(0, +0.1]`.
fn jitter_positive(rand: &mut Rand, base: Duration) -> Duration {
    let b = u128::from(base.total_micros());
    let span = (b / 10).max(1) as u64;
    let micro = (b + 1 + u128::from(rand_below(rand, span))).min(u128::from(u64::MAX)) as u64;
    Duration::from_micros(micro)
}

/// RFC 9915 §15: `RT = mult * base + RAND * base` with `RAND` uniform in `[-0.1, +0.1]`.
fn jitter_symmetric(rand: &mut Rand, mult: u128, base: Duration) -> Duration {
    let b = u128::from(base.total_micros());
    let span = b / 10;
    let low = mult * b - span;
    let count = u64::try_from(2 * span + 1).unwrap_or(u64::MAX);
    let micro = (low + u128::from(rand_below(rand, count))).min(u128::from(u64::MAX)) as u64;
    Duration::from_micros(micro)
}

#[derive(Debug, Clone, Copy)]
struct Exchange {
    started_at: Option<Instant>,
    retry_at: Instant,
    rt: Duration,
    transmissions: u8,
}

impl Exchange {
    fn new(now: Instant, irt: Duration) -> Self {
        Self {
            started_at: None,
            retry_at: now,
            rt: irt,
            transmissions: 0,
        }
    }

    fn elapsed_hundredths(&self, now: Instant) -> u16 {
        match self.started_at {
            Some(s) if now > s => ((now - s).total_millis() / 10).min(u16::MAX as u64) as u16,
            _ => 0,
        }
    }

    fn on_sent(
        &mut self,
        rand: &mut Rand,
        now: Instant,
        positive_initial_jitter: bool,
        max_rt: Duration,
        cap: Option<Instant>,
    ) {
        self.started_at.get_or_insert(now);
        let mut rt = if self.transmissions == 0 {
            if positive_initial_jitter {
                jitter_positive(rand, self.rt)
            } else {
                jitter_symmetric(rand, 1, self.rt)
            }
        } else {
            jitter_symmetric(rand, 2, self.rt)
        };
        if max_rt > Duration::ZERO && rt > max_rt {
            rt = jitter_symmetric(rand, 1, max_rt);
        }
        self.rt = rt;
        self.transmissions = self.transmissions.saturating_add(1);
        let next = now.saturating_add(rt);
        self.retry_at = cap.map_or(next, |limit| next.min(limit));
    }
}

#[derive(Debug, Clone)]
struct ActiveLease {
    config: Config,
    times: LeaseTimes,
}

impl ActiveLease {
    fn addr(&self) -> Ipv6Address {
        self.config.address.unwrap().address()
    }
}

#[derive(Debug)]
struct Renewal {
    rebinding: bool,
    exchange: Exchange,
}

#[derive(Debug, Clone, Copy)]
struct OfferedLease {
    server_id: Dhcpv6Duid,
    addr: Ipv6Address,
    preference: u8,
    preferred_lifetime: u32,
    valid_lifetime: u32,
}

impl OfferedLease {
    fn rank(&self) -> (u8, u32, u32) {
        (
            self.preference,
            self.preferred_lifetime,
            self.valid_lifetime,
        )
    }
}

/// Top two eligible `Advertise` offers from distinct servers, ordered `best >= fallback`.
#[derive(Debug, Clone, Copy, Default)]
struct OfferSet {
    best: Option<OfferedLease>,
    fallback: Option<OfferedLease>,
}

impl OfferSet {
    fn record(&mut self, offer: OfferedLease) {
        match (self.best, self.fallback) {
            (None, _) => self.best = Some(offer),
            (Some(b), f) if b.server_id == offer.server_id => {
                if let Some(fb) = f
                    && fb.rank() > offer.rank()
                {
                    (self.best, self.fallback) = (Some(fb), Some(offer));
                } else {
                    self.best = Some(offer);
                }
            }
            (Some(b), Some(fb)) if fb.server_id == offer.server_id => {
                if offer.rank() > b.rank() {
                    (self.best, self.fallback) = (Some(offer), Some(b));
                } else {
                    self.fallback = Some(offer);
                }
            }
            (Some(b), f) => {
                if offer.rank() > b.rank() {
                    (self.best, self.fallback) = (Some(offer), Some(b));
                } else if f.is_none_or(|fb| offer.rank() > fb.rank()) {
                    self.fallback = Some(offer);
                }
            }
        }
    }
}

/// Per-option `SOL_MAX_RT`/`INF_MAX_RT` consensus during one `Solicit` exchange
/// (RFC 9915 §18.2.9): a sole server may update its value, agreeing servers keep
/// it, and conflicting values from distinct servers lock to the RFC default.
#[derive(Debug, Clone, Copy, Default)]
enum MaxRtConsensus {
    #[default]
    None,
    Single {
        server_id: Dhcpv6Duid,
        value: Duration,
    },
    Multiple(Duration),
    Conflict,
}

impl MaxRtConsensus {
    fn record(&mut self, server_id: Dhcpv6Duid, value: Duration, default: Duration) -> Duration {
        match *self {
            Self::None => {
                *self = Self::Single { server_id, value };
                value
            }
            Self::Single { server_id: sid, .. } if sid == server_id => {
                *self = Self::Single { server_id, value };
                value
            }
            Self::Single { value: prev, .. } if prev == value => {
                *self = Self::Multiple(value);
                value
            }
            Self::Multiple(prev) if prev == value => value,
            Self::Single { .. } | Self::Multiple(_) | Self::Conflict => {
                *self = Self::Conflict;
                default
            }
        }
    }
}

#[derive(Debug)]
enum State {
    Idle,
    InformationRequesting(Exchange),
    StatelessBound {
        refresh_at: Option<Instant>,
    },
    Soliciting {
        exchange: Exchange,
        offers: OfferSet,
        sol_max_rt: MaxRtConsensus,
        inf_max_rt: MaxRtConsensus,
    },
    Requesting {
        exchange: Exchange,
        server_id: Dhcpv6Duid,
        offered_addr: Ipv6Address,
        fallback: Option<OfferedLease>,
    },
    VerifyingDad {
        candidate: ActiveLease,
        fallback: Option<ActiveLease>,
    },
    Declining {
        exchange: Exchange,
        server_id: Dhcpv6Duid,
        declined_addr: Ipv6Address,
        fallback: Option<ActiveLease>,
    },
    Bound {
        lease: ActiveLease,
        renewal: Option<Renewal>,
    },
}

impl State {
    fn soliciting(now: Instant) -> Self {
        Self::Soliciting {
            exchange: Exchange::new(now, SOL_TIMEOUT),
            offers: OfferSet::default(),
            sol_max_rt: MaxRtConsensus::default(),
            inf_max_rt: MaxRtConsensus::default(),
        }
    }

    fn requesting(
        now: Instant,
        server_id: Dhcpv6Duid,
        offered_addr: Ipv6Address,
        fallback: Option<OfferedLease>,
    ) -> Self {
        Self::Requesting {
            exchange: Exchange::new(now, REQ_TIMEOUT),
            server_id,
            offered_addr,
            fallback,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct RetainedLease {
    addr: Ipv6Address,
    expires_at: Option<Instant>,
    owns_config: bool,
}

/// RFC 9915 DHCPv6 client socket.
#[derive(Debug)]
pub struct Socket {
    mode: Mode,
    state: State,
    xid: u32,
    configured: bool,
    stale_dns_until: Option<Instant>,
    retained: [Option<RetainedLease>; MAX_RETAINED_LEASES],
    pending_event: Option<Event>,
    pending_withdraw: [Option<Ipv6Address>; MAX_RETAINED_LEASES + 2],
    sol_max_rt: Duration,
    inf_max_rt: Duration,
    #[cfg(feature = "async")]
    waker: WakerRegistration,
}

fn parse_max_rt(opt: Option<u32>) -> Option<Duration> {
    opt.filter(|s| (MAX_RT_MIN_SECS..=MAX_RT_MAX_SECS).contains(s))
        .map(|s| Duration::from_secs(u64::from(s)))
}

fn compute_info_refresh_at(now: Instant, irt: Option<u32>) -> Option<Instant> {
    let secs = match irt {
        None => IRT_DEFAULT,
        Some(u32::MAX) => return None,
        Some(s) => s.max(IRT_MINIMUM),
    };
    Some(now.saturating_add(Duration::from_secs(u64::from(secs))))
}

fn ia_na_opt(iaid: u32, addrs: &[Ipv6Address]) -> Dhcpv6IaNa {
    let mut entries = [Dhcpv6IaAddr::EMPTY; DHCPV6_MAX_IAADDR_COUNT];
    let n = addrs.len().min(DHCPV6_MAX_IAADDR_COUNT);
    for (dst, &addr) in entries[..n].iter_mut().zip(&addrs[..n]) {
        *dst = Dhcpv6IaAddr {
            addr,
            preferred_lifetime: 0,
            valid_lifetime: 0,
            status: Dhcpv6StatusCode::Success,
        };
    }
    Dhcpv6IaNa::with_addrs(iaid, 0, 0, &entries[..n], Dhcpv6StatusCode::Success)
}

fn compute_lease_times(
    now: Instant,
    t1: u32,
    t2: u32,
    ia_addr: &Dhcpv6IaAddr,
) -> (LeaseTimes, Option<Instant>) {
    debug_assert!(t1 == 0 || t2 == 0 || t1 <= t2);
    let secs = |s: u32| Duration::from_secs(u64::from(s));
    let finite = |s: u32| (s != u32::MAX).then(|| secs(s));
    let (valid_s, pref_s) = (ia_addr.valid_lifetime, ia_addr.preferred_lifetime);
    let valid_dur = finite(valid_s);
    let base_s = if pref_s > 0 { pref_s } else { valid_s };
    let def_t1 = (base_s != u32::MAX).then(|| Duration::from_millis(u64::from(base_s) * 500));
    let def_t2 = (base_s != u32::MAX).then(|| Duration::from_millis(u64::from(base_s) * 800));

    // RFC 9915 §21.4 & §14.2: preserve explicit finite timers verbatim, keep
    // 0xffff_ffff disabled, and derive only zero-valued timers with T1 <= T2.
    let (t1, t2) = match (t1, t2) {
        (u32::MAX, _) => (None, None),
        (0, 0) => (def_t1, def_t2),
        (0, u32::MAX) => (def_t1, None),
        (0, t2) => {
            let d2 = secs(t2);
            (Some(def_t1.filter(|&a| a < d2).unwrap_or(d2 / 2)), Some(d2))
        }
        (t1, u32::MAX) => (Some(secs(t1)), None),
        (t1, 0) => {
            let d1 = secs(t1);
            let d2 = def_t2
                .filter(|&b| b > d1)
                .unwrap_or_else(|| match valid_dur {
                    Some(v) if d1 < v => d1 + (v - d1) / 2,
                    Some(_) => d1,
                    None => Duration::from_millis(u64::from(t1) * 1600),
                });
            (Some(d1), Some(d2))
        }
        (t1, t2) => (Some(secs(t1)), Some(secs(t2))),
    };
    let times = LeaseTimes {
        renew_at: t1.map(|d| now.saturating_add(d)),
        rebind_at: t2.map(|d| now.saturating_add(d)),
        expires_at: valid_dur.map(|d| now.saturating_add(d)),
    };
    (times, finite(pref_s).map(|d| now.saturating_add(d)))
}

impl Socket {
    /// Create a DHCPv6 client socket in [`Mode::Auto`].
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self {
            mode: Mode::Auto,
            state: State::Idle,
            xid: 0,
            configured: false,
            stale_dns_until: None,
            retained: [None; MAX_RETAINED_LEASES],
            pending_event: None,
            pending_withdraw: [None; MAX_RETAINED_LEASES + 2],
            sol_max_rt: SOL_MAX_RT_DEFAULT,
            inf_max_rt: INF_MAX_RT_DEFAULT,
            #[cfg(feature = "async")]
            waker: WakerRegistration::new(),
        }
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Change operational mode. Switching to [`Mode::Disabled`] immediately
    /// schedules withdrawal of any leased `/128` address and deconfigures DNS.
    pub fn set_mode(&mut self, mode: Mode) {
        if self.mode == mode {
            return;
        }
        self.mode = mode;
        if mode == Mode::Disabled {
            self.schedule_withdraw();
            self.state = State::Idle;
        }
    }

    /// Clear active state and schedule withdrawal of any leased `/128` address.
    pub fn reset(&mut self) {
        self.schedule_withdraw();
        self.state = State::Idle;
        self.sol_max_rt = SOL_MAX_RT_DEFAULT;
        self.inf_max_rt = INF_MAX_RT_DEFAULT;
    }

    /// Whether [`Self::poll`] has a pending configuration event.
    pub fn has_event(&self) -> bool {
        self.pending_event.is_some()
    }

    /// Retrieve the next pending configuration event, if any.
    pub fn poll(&mut self) -> Option<Event> {
        self.pending_event.take()
    }

    /// Current stateful lease timers for the lease owning the published
    /// configuration, or `None` when unconfigured or owned by stateless DNS.
    /// Retiring leases that still own configuration report `expires_at` with
    /// `renew_at` and `rebind_at` cleared.
    pub fn lease_times(&self) -> Option<LeaseTimes> {
        let retiring = |expires_at| LeaseTimes {
            renew_at: None,
            rebind_at: None,
            expires_at,
        };
        match &self.state {
            State::VerifyingDad {
                fallback: Some(lease),
                ..
            }
            | State::Declining {
                fallback: Some(lease),
                ..
            }
            | State::Bound { lease, .. } => Some(if self.mode == Mode::Stateless {
                retiring(lease.times.expires_at)
            } else {
                lease.times
            }),
            _ => self
                .retained_config_owner()
                .map(|ret| retiring(ret.expires_at)),
        }
    }

    #[cfg(feature = "async")]
    pub fn register_waker(&mut self, waker: &Waker) {
        self.waker.register(waker);
    }

    #[cfg(feature = "async")]
    pub(crate) fn wake(&mut self) {
        self.waker.wake();
    }

    fn emit_event(&mut self, event: Event) {
        self.pending_event = Some(event);
        #[cfg(feature = "async")]
        self.waker.wake();
    }

    fn emit_config(&mut self, config: Config) {
        self.configured = true;
        self.stale_dns_until = None;
        for ret in self.retained.iter_mut().flatten() {
            ret.owns_config = false;
        }
        self.emit_event(Event::Configured(config));
    }

    fn deconfigure(&mut self) {
        self.stale_dns_until = None;
        for ret in self.retained.iter_mut().flatten() {
            ret.owns_config = false;
        }
        if core::mem::take(&mut self.configured) {
            self.emit_event(Event::Deconfigured);
        }
    }

    fn has_pending_withdraw(&self) -> bool {
        self.pending_withdraw.iter().any(Option::is_some)
    }

    fn queue_withdraw(&mut self, addr: Ipv6Address) {
        if self.pending_withdraw.contains(&Some(addr)) {
            return;
        }
        if let Some(slot) = self.pending_withdraw.iter_mut().find(|s| s.is_none()) {
            *slot = Some(addr);
        } else {
            debug_assert!(false, "pending_withdraw capacity exceeded");
        }
    }

    fn schedule_withdraw(&mut self) {
        for ret in core::mem::take(&mut self.retained).into_iter().flatten() {
            self.queue_withdraw(ret.addr);
        }
        match &self.state {
            State::VerifyingDad {
                candidate,
                fallback,
            } => {
                let c_addr = candidate.addr();
                let f_addr = fallback.as_ref().map(ActiveLease::addr);
                self.queue_withdraw(c_addr);
                if let Some(addr) = f_addr {
                    self.queue_withdraw(addr);
                }
            }
            State::Declining {
                declined_addr,
                fallback,
                ..
            } => {
                let d_addr = *declined_addr;
                let f_addr = fallback.as_ref().map(ActiveLease::addr);
                self.queue_withdraw(d_addr);
                if let Some(addr) = f_addr {
                    self.queue_withdraw(addr);
                }
            }
            State::Bound { lease, .. } => self.queue_withdraw(lease.addr()),
            _ => {}
        }
        self.deconfigure();
    }

    fn lease_is_active(cx: &Context, now: Instant, lease: &ActiveLease) -> bool {
        lease.times.expires_at.is_none_or(|exp| exp > now)
            && cx.ipv6_dad_state(lease.addr()) == Ipv6DadState::Assigned
    }

    fn retained_index(&self, addr: Ipv6Address) -> Option<usize> {
        self.retained
            .iter()
            .position(|slot| slot.is_some_and(|ret| ret.addr == addr))
    }

    fn retained_config_owner(&self) -> Option<RetainedLease> {
        self.retained
            .iter()
            .flatten()
            .copied()
            .find(|ret| ret.owns_config)
    }

    fn take_retained_slot(&mut self, idx: usize) -> Option<RetainedLease> {
        let removed = self.retained[idx].take()?;
        self.retained.copy_within(idx + 1.., idx);
        self.retained[MAX_RETAINED_LEASES - 1] = None;
        Some(removed)
    }

    fn withdraw_if_unretained(&self, cx: &mut Context, addr: Ipv6Address) {
        if self.retained_index(addr).is_none() {
            cx.remove_autoconf_ipv6_addr(AutoconfSource::Dhcpv6, addr);
        }
    }

    fn withdraw_retained_slot(&mut self, cx: &mut Context, idx: usize) {
        if let Some(ret) = self.take_retained_slot(idx) {
            cx.remove_autoconf_ipv6_addr(AutoconfSource::Dhcpv6, ret.addr);
            if ret.owns_config {
                self.deconfigure();
            }
        }
    }

    fn withdraw_retained_addr(&mut self, cx: &mut Context, addr: Ipv6Address) {
        if let Some(idx) = self.retained_index(addr) {
            self.withdraw_retained_slot(cx, idx);
        }
    }

    fn withdraw_all_retained(&mut self, cx: &mut Context) {
        while self.retained[0].is_some() {
            self.withdraw_retained_slot(cx, 0);
        }
    }

    fn withdraw_marked_retained(
        &mut self,
        cx: &mut Context,
        addrs: &[Option<Ipv6Address>],
        updates: &[Dhcpv6CurrentAddrUpdate],
    ) {
        for (addr, update) in addrs.iter().zip(updates) {
            if let Some(addr) = *addr
                && *update == Dhcpv6CurrentAddrUpdate::Withdrawn
            {
                self.withdraw_retained_addr(cx, addr);
            }
        }
    }

    fn evict_soonest_retained(&mut self, cx: &mut Context, exclude: Option<Ipv6Address>) -> bool {
        let Some(idx) = self
            .retained
            .iter()
            .enumerate()
            .filter_map(|(i, slot)| (*slot).filter(|r| Some(r.addr) != exclude).map(|r| (i, r)))
            .min_by_key(|&(i, r)| (r.owns_config, r.expires_at.is_none(), r.expires_at, i))
            .map(|(i, _)| i)
        else {
            return false;
        };
        self.withdraw_retained_slot(cx, idx);
        true
    }

    fn retain_lease(&mut self, cx: &mut Context, lease: RetainedLease) {
        if let Some(idx) = self.retained_index(lease.addr) {
            self.retained[idx] = Some(lease);
        } else if let Some(slot) = self.retained.iter_mut().find(|s| s.is_none()) {
            *slot = Some(lease);
        } else if self.evict_soonest_retained(cx, None) {
            self.retained[MAX_RETAINED_LEASES - 1] = Some(lease);
        } else {
            cx.remove_autoconf_ipv6_addr(AutoconfSource::Dhcpv6, lease.addr);
        }
    }

    fn deprecate_retained(&self, cx: &mut Context, now: Instant) {
        for ret in self.retained.iter().flatten() {
            cx.add_autoconf_ipv6_cidr(
                AutoconfSource::Dhcpv6,
                Ipv6Cidr::new(ret.addr, 128),
                Some(now),
            );
        }
    }

    fn refresh_assigned_claim(
        cx: &mut Context,
        now: Instant,
        t1: u32,
        t2: u32,
        cur_addr: &Dhcpv6IaAddr,
        deprecate: bool,
    ) -> Option<LeaseTimes> {
        let (times, pref) = compute_lease_times(now, t1, t2, cur_addr);
        if times.expires_at.is_none_or(|exp| exp > now)
            && cx.ipv6_dad_state(cur_addr.addr) == Ipv6DadState::Assigned
        {
            cx.add_autoconf_ipv6_cidr(
                AutoconfSource::Dhcpv6,
                Ipv6Cidr::new(cur_addr.addr, 128),
                if deprecate { Some(now) } else { pref },
            );
            Some(times)
        } else {
            None
        }
    }

    fn bind_lease(
        &mut self,
        cx: &mut Context,
        now: Instant,
        candidate: ActiveLease,
        fallback: Option<ActiveLease>,
    ) {
        let cand_addr = candidate.addr();
        if let Some(idx) = self.retained_index(cand_addr) {
            let _ = self.take_retained_slot(idx);
        }
        if let Some(old) = fallback
            && old.addr() != cand_addr
        {
            if Self::lease_is_active(cx, now, &old) {
                self.retain_lease(
                    cx,
                    RetainedLease {
                        addr: old.addr(),
                        expires_at: old.times.expires_at,
                        owns_config: false,
                    },
                );
            } else {
                self.withdraw_if_unretained(cx, old.addr());
            }
        }
        // When the bound primary is preferred, keep all retained DHCPv6 claims
        // deprecated so RFC 6724 selects the primary for fresh flows regardless
        // of `iface.ip_addrs` order while existing flows on retained leases live.
        if !cx.is_ipv6_addr_deprecated(cand_addr) {
            self.deprecate_retained(cx, now);
        }

        let config = candidate.config.clone();
        self.state = State::Bound {
            lease: candidate,
            renewal: None,
        };
        self.emit_config(config);
    }

    /// Resolve `Mode::Auto` against RA `M`/`O` flags to `Some(Stateful | Stateless)` or `None`.
    fn target_mode(&self, cx: &Context) -> Option<Mode> {
        match self.mode {
            Mode::Disabled => None,
            Mode::Stateless | Mode::Stateful => Some(self.mode),
            Mode::Auto => {
                #[cfg(feature = "proto-ipv6-slaac")]
                {
                    let flags = cx.slaac_router_flags();
                    if flags.contains(NdiscRouterFlags::MANAGED) {
                        Some(Mode::Stateful)
                    } else if flags.contains(NdiscRouterFlags::OTHER) {
                        Some(Mode::Stateless)
                    } else {
                        None
                    }
                }
                #[cfg(not(feature = "proto-ipv6-slaac"))]
                {
                    let _ = cx;
                    None
                }
            }
        }
    }

    fn ethernet_mac(cx: &Context) -> Option<EthernetAddress> {
        match cx.hardware_addr() {
            HardwareAddress::Ethernet(mac) => Some(mac),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    fn restart(&mut self, cx: &Context, now: Instant) {
        self.state = match self.target_mode(cx) {
            Some(Mode::Stateful) => State::soliciting(now),
            Some(Mode::Stateless) => State::InformationRequesting(Exchange::new(now, INF_TIMEOUT)),
            _ => State::Idle,
        };
    }

    fn fallback_or_restart(&mut self, cx: &Context, now: Instant) {
        if let State::Requesting {
            fallback: Some(next),
            ..
        } = &self.state
            && self.target_mode(cx) == Some(Mode::Stateful)
        {
            let next = *next;
            self.state = State::requesting(now, next.server_id, next.addr, None);
            return;
        }
        self.restart(cx, now);
    }

    fn recover_or_restart(&mut self, cx: &mut Context, now: Instant) {
        if let State::VerifyingDad {
            fallback: Some(old),
            ..
        }
        | State::Declining {
            fallback: Some(old),
            ..
        } = core::mem::replace(&mut self.state, State::Idle)
        {
            if Self::lease_is_active(cx, now, &old) {
                self.state = State::Bound {
                    lease: old,
                    renewal: None,
                };
                return;
            }
            self.withdraw_if_unretained(cx, old.addr());
            self.deconfigure();
        }
        self.restart(cx, now);
    }

    fn apply_max_rt_options(&mut self, repr: &Dhcpv6Repr) {
        if let Some(d) = parse_max_rt(repr.sol_max_rt) {
            self.sol_max_rt = d;
        }
        if let Some(d) = parse_max_rt(repr.inf_max_rt) {
            self.inf_max_rt = d;
        }
    }

    fn needs_mode_maintenance(&self, target: Option<Mode>) -> bool {
        matches!(
            (&self.state, target),
            (
                State::InformationRequesting(_) | State::StatelessBound { .. },
                None | Some(Mode::Stateful),
            ) | (
                State::Soliciting { .. }
                    | State::Requesting { .. }
                    | State::VerifyingDad { .. }
                    | State::Declining { .. }
                    | State::Bound { .. },
                Some(Mode::Stateless),
            ) | (
                State::Soliciting { .. }
                    | State::Requesting { .. }
                    | State::VerifyingDad { .. }
                    | State::Declining { .. }
                    | State::Bound {
                        renewal: Some(_),
                        ..
                    },
                None,
            )
        )
    }

    fn needs_immediate_maintenance(&self, cx: &Context) -> bool {
        if self.has_pending_withdraw() {
            return true;
        }
        if Self::ethernet_mac(cx).is_none() {
            return false;
        }
        if self
            .retained
            .iter()
            .flatten()
            .any(|ret| cx.ipv6_dad_state(ret.addr) != Ipv6DadState::Assigned)
        {
            return true;
        }
        if self.needs_mode_maintenance(self.target_mode(cx)) {
            return true;
        }
        match &self.state {
            State::VerifyingDad {
                candidate,
                fallback,
            } => {
                fallback
                    .as_ref()
                    .is_some_and(|f| cx.ipv6_dad_state(f.addr()) != Ipv6DadState::Assigned)
                    || matches!(
                        cx.ipv6_dad_state(candidate.addr()),
                        Ipv6DadState::Assigned | Ipv6DadState::Unconfigured
                    )
            }
            State::Declining {
                fallback: Some(f), ..
            } => cx.ipv6_dad_state(f.addr()) != Ipv6DadState::Assigned,
            _ => false,
        }
    }

    fn next_expiry_at(&self) -> Option<Instant> {
        let state_exp = match &self.state {
            State::VerifyingDad {
                candidate,
                fallback,
            } => earlier_instant(
                candidate.times.expires_at,
                fallback.as_ref().and_then(|f| f.times.expires_at),
            ),
            State::Declining { fallback, .. } => fallback.as_ref().and_then(|f| f.times.expires_at),
            State::Bound { lease, .. } => lease.times.expires_at,
            _ => None,
        };
        let mut exp = earlier_instant(self.stale_dns_until, state_exp);
        for ret in self.retained.iter().flatten() {
            exp = earlier_instant(exp, ret.expires_at);
        }
        exp
    }

    pub(crate) fn poll_at(&self, cx: &mut Context) -> PollAt {
        if self.needs_immediate_maintenance(cx) {
            return PollAt::Now;
        }
        if Self::ethernet_mac(cx).is_none() {
            return PollAt::Ingress;
        }
        let has_ll = cx.link_local_ipv6_address().is_some();
        let target = self.target_mode(cx);
        let tx_wake = if has_ll {
            match (&self.state, target) {
                (State::Idle, Some(_)) => return PollAt::Now,
                (State::InformationRequesting(ex), Some(Mode::Stateless)) => Some(ex.retry_at),
                (State::StatelessBound { refresh_at }, Some(Mode::Stateless)) => *refresh_at,
                (
                    State::Soliciting {
                        exchange: ex,
                        offers,
                        ..
                    },
                    Some(Mode::Stateful),
                ) => {
                    if offers
                        .best
                        .is_some_and(|b| b.preference == 255 || ex.transmissions > 1)
                    {
                        return PollAt::Now;
                    }
                    Some(ex.retry_at)
                }
                (
                    State::Requesting { exchange: ex, .. } | State::Declining { exchange: ex, .. },
                    Some(Mode::Stateful),
                ) => Some(ex.retry_at),
                (State::VerifyingDad { candidate, .. }, Some(Mode::Stateful))
                    if cx.ipv6_dad_state(candidate.addr()) == Ipv6DadState::Duplicate =>
                {
                    return PollAt::Now;
                }
                (State::Bound { lease, renewal }, Some(Mode::Stateful)) => match renewal {
                    Some(r) if r.rebinding => Some(r.exchange.retry_at),
                    Some(r) => earlier_instant(Some(r.exchange.retry_at), lease.times.rebind_at),
                    None => earlier_instant(lease.times.renew_at, lease.times.rebind_at),
                },
                _ => None,
            }
        } else {
            None
        };
        earlier_instant(self.next_expiry_at(), tx_wake).map_or(PollAt::Ingress, PollAt::Time)
    }

    pub(crate) fn maintenance_poll_at(&self, cx: &Context) -> Option<Instant> {
        if self.needs_immediate_maintenance(cx) {
            return Some(Instant::from_millis(0));
        }
        Self::ethernet_mac(cx)?;
        self.next_expiry_at()
    }

    /// Advance non-TX transitions (pending withdrawals, mode retirement/handover,
    /// DAD completion, and lease/DNS expiry) so TX backpressure never strands state.
    pub(crate) fn maintain(&mut self, cx: &mut Context, now: Instant) -> bool {
        let mut changed = false;
        for slot in &mut self.pending_withdraw {
            if let Some(addr) = slot.take() {
                cx.remove_autoconf_ipv6_addr(AutoconfSource::Dhcpv6, addr);
                changed = true;
            }
        }
        if Self::ethernet_mac(cx).is_none() {
            return changed;
        }
        let mut i = 0;
        while i < MAX_RETAINED_LEASES {
            if let Some(ret) = self.retained[i]
                && (ret.expires_at.is_some_and(|exp| exp <= now)
                    || cx.ipv6_dad_state(ret.addr) != Ipv6DadState::Assigned)
            {
                self.withdraw_retained_slot(cx, i);
                changed = true;
            } else {
                i += 1;
            }
        }
        if self.stale_dns_until.is_some_and(|until| until <= now) {
            self.deconfigure();
            changed = true;
        }

        let target = self.target_mode(cx);
        match (&mut self.state, target) {
            (
                State::InformationRequesting(_)
                | State::StatelessBound { .. }
                | State::Soliciting { .. }
                | State::Requesting { .. },
                None,
            ) => {
                self.state = State::Idle;
                if self.retained_config_owner().is_none() {
                    self.deconfigure();
                }
                return true;
            }
            (State::StatelessBound { refresh_at }, Some(Mode::Stateful)) => {
                let refresh_at = *refresh_at;
                self.state = State::soliciting(now);
                match refresh_at {
                    Some(at) if at <= now => self.deconfigure(),
                    Some(at) => self.stale_dns_until = Some(at),
                    None => {}
                }
                return true;
            }
            (State::InformationRequesting(_), Some(Mode::Stateful)) => {
                self.state = State::soliciting(now);
                if self.stale_dns_until.is_none() && self.retained_config_owner().is_none() {
                    self.deconfigure();
                }
                return true;
            }
            (State::Soliciting { .. } | State::Requesting { .. }, Some(Mode::Stateless)) => {
                self.state = State::InformationRequesting(Exchange::new(now, INF_TIMEOUT));
                if self.retained_config_owner().is_none() && self.stale_dns_until.is_none() {
                    self.deconfigure();
                }
                return true;
            }
            (
                State::VerifyingDad { .. } | State::Declining { .. } | State::Bound { .. },
                Some(Mode::Stateless),
            ) => {
                let keep = match core::mem::replace(
                    &mut self.state,
                    State::InformationRequesting(Exchange::new(now, INF_TIMEOUT)),
                ) {
                    State::VerifyingDad {
                        candidate,
                        fallback,
                    } => {
                        self.withdraw_if_unretained(cx, candidate.addr());
                        fallback
                    }
                    State::Declining {
                        declined_addr,
                        fallback,
                        ..
                    } => {
                        self.withdraw_if_unretained(cx, declined_addr);
                        fallback
                    }
                    State::Bound { lease, .. } => Some(lease),
                    _ => unreachable!(),
                };
                match keep {
                    Some(old) if Self::lease_is_active(cx, now, &old) => {
                        self.retain_lease(
                            cx,
                            RetainedLease {
                                addr: old.addr(),
                                expires_at: old.times.expires_at,
                                owns_config: self.configured,
                            },
                        );
                    }
                    Some(old) => {
                        self.withdraw_if_unretained(cx, old.addr());
                        self.deconfigure();
                    }
                    None if self.retained_config_owner().is_none()
                        && self.stale_dns_until.is_none() =>
                    {
                        self.deconfigure();
                    }
                    None => {}
                }
                return true;
            }
            (State::VerifyingDad { .. } | State::Declining { .. }, None) => {
                let drop_addr = match &self.state {
                    State::VerifyingDad { candidate, .. } => candidate.addr(),
                    State::Declining { declined_addr, .. } => *declined_addr,
                    _ => unreachable!(),
                };
                self.withdraw_if_unretained(cx, drop_addr);
                self.recover_or_restart(cx, now);
                if matches!(self.state, State::Idle) && self.retained_config_owner().is_none() {
                    self.deconfigure();
                }
                return true;
            }
            (
                State::Bound {
                    renewal: renewal @ Some(_),
                    ..
                },
                None,
            ) => {
                *renewal = None;
                changed = true;
            }
            _ => {}
        }

        match &mut self.state {
            State::VerifyingDad {
                candidate,
                fallback,
            } => {
                let (addr, cand_exp) = (candidate.addr(), candidate.times.expires_at);
                let mut deconf = false;
                if let Some(old) = fallback
                    && !Self::lease_is_active(cx, now, old)
                {
                    let old_addr = old.addr();
                    *fallback = None;
                    self.withdraw_if_unretained(cx, old_addr);
                    deconf = cand_exp.is_some_and(|exp| exp <= now)
                        || cx.ipv6_dad_state(addr) != Ipv6DadState::Assigned;
                    changed = true;
                }
                if deconf {
                    self.deconfigure();
                }
                if cand_exp.is_some_and(|exp| exp <= now) {
                    self.withdraw_if_unretained(cx, addr);
                    self.recover_or_restart(cx, now);
                    return true;
                }
                match cx.ipv6_dad_state(addr) {
                    Ipv6DadState::Assigned => {
                        let State::VerifyingDad {
                            candidate,
                            fallback,
                        } = core::mem::replace(&mut self.state, State::Idle)
                        else {
                            unreachable!();
                        };
                        self.bind_lease(cx, now, candidate, fallback);
                        return true;
                    }
                    Ipv6DadState::Unconfigured => {
                        self.recover_or_restart(cx, now);
                        return true;
                    }
                    Ipv6DadState::Tentative | Ipv6DadState::Duplicate => {}
                }
            }
            State::Declining { fallback, .. } => {
                if let Some(old) = fallback
                    && !Self::lease_is_active(cx, now, old)
                {
                    let old_addr = old.addr();
                    *fallback = None;
                    self.withdraw_if_unretained(cx, old_addr);
                    self.deconfigure();
                    changed = true;
                }
            }
            State::Bound { lease, .. } if lease.times.expires_at.is_some_and(|exp| exp <= now) => {
                let addr = lease.addr();
                cx.remove_autoconf_ipv6_addr(AutoconfSource::Dhcpv6, addr);
                self.deconfigure();
                self.restart(cx, now);
                return true;
            }
            _ => {}
        }
        changed
    }

    pub(crate) fn process(
        &mut self,
        cx: &mut Context,
        ip_repr: &Ipv6Repr,
        udp_repr: &UdpRepr,
        payload: &[u8],
    ) {
        assert!(udp_repr.src_port == DHCPV6_SERVER_PORT && udp_repr.dst_port == DHCPV6_CLIENT_PORT);
        if !ip_repr.dst_addr.is_unicast_link_local()
            || !ip_repr.src_addr.x_is_unicast()
            || ip_repr.src_addr.is_loopback()
            || (!ip_repr.src_addr.is_unicast_link_local()
                && !cx.in_same_network(&ip_repr.src_addr.into()))
        {
            return;
        }
        let Some(mac) = Self::ethernet_mac(cx) else {
            return;
        };
        let Ok(pkt) = Dhcpv6Packet::new_checked(payload) else {
            return;
        };
        let Ok(repr) = Dhcpv6Repr::parse(&pkt) else {
            return;
        };
        if repr.client_id != Some(Dhcpv6Duid::ll_ethernet(mac)) {
            return;
        }
        let Some(server_id) = repr.server_id else {
            return;
        };

        let iaid = u32::from_be_bytes(mac.as_bytes()[2..6].try_into().unwrap());
        let now = cx.now();
        let top_status = repr.status.unwrap_or(Dhcpv6StatusCode::Success);
        let target = self.target_mode(cx);

        match (&self.state, repr.msg_type) {
            (State::InformationRequesting(ex), Dhcpv6MessageType::Reply)
                if target == Some(Mode::Stateless)
                    && ex.started_at.is_some()
                    && repr.transaction_id == self.xid =>
            {
                self.apply_max_rt_options(&repr);
                if top_status == Dhcpv6StatusCode::Success {
                    self.state = State::StatelessBound {
                        refresh_at: compute_info_refresh_at(now, repr.info_refresh_time),
                    };
                    self.emit_config(Config {
                        address: None,
                        dns_servers: repr.dns_servers_slice().to_vec(),
                        server_id,
                    });
                }
            }
            (State::Soliciting { exchange: ex, .. }, Dhcpv6MessageType::Advertise)
                if target == Some(Mode::Stateful)
                    && ex.started_at.is_some()
                    && repr.transaction_id == self.xid =>
            {
                let State::Soliciting {
                    offers,
                    sol_max_rt,
                    inf_max_rt,
                    ..
                } = &mut self.state
                else {
                    unreachable!();
                };
                if let Some(d) = parse_max_rt(repr.sol_max_rt) {
                    self.sol_max_rt = sol_max_rt.record(server_id, d, SOL_MAX_RT_DEFAULT);
                }
                if let Some(d) = parse_max_rt(repr.inf_max_rt) {
                    self.inf_max_rt = inf_max_rt.record(server_id, d, INF_MAX_RT_DEFAULT);
                }
                // RFC 9915 §18.2.1 & §18.2.9: collect eligible offers through the first RT,
                // keeping one distinct fallback server alongside the winner.
                if top_status == Dhcpv6StatusCode::Success
                    && let Ok(Some(ia)) = pkt.scan_ia_na(iaid, None, None)
                    && ia.status == Dhcpv6StatusCode::Success
                    && let Some(ia_addr) = ia.candidate
                {
                    offers.record(OfferedLease {
                        server_id,
                        addr: ia_addr.addr,
                        preference: repr.preference.unwrap_or(0),
                        preferred_lifetime: ia_addr.preferred_lifetime,
                        valid_lifetime: ia_addr.valid_lifetime,
                    });
                }
            }
            (
                State::Declining {
                    exchange,
                    server_id: expected_sid,
                    ..
                },
                Dhcpv6MessageType::Reply,
            ) if target == Some(Mode::Stateful)
                && exchange.started_at.is_some()
                && repr.transaction_id == self.xid
                && server_id == *expected_sid =>
            {
                self.apply_max_rt_options(&repr);
                self.recover_or_restart(cx, now);
            }
            (
                State::Requesting {
                    exchange,
                    server_id: expected_sid,
                    ..
                },
                Dhcpv6MessageType::Reply,
            ) if target == Some(Mode::Stateful)
                && exchange.started_at.is_some()
                && repr.transaction_id == self.xid
                && server_id == *expected_sid =>
            {
                self.handle_stateful_reply(cx, now, &repr, &pkt, server_id, iaid);
            }
            (
                State::Bound {
                    lease,
                    renewal: Some(r),
                },
                Dhcpv6MessageType::Reply,
            ) if target == Some(Mode::Stateful)
                && r.exchange.started_at.is_some()
                && repr.transaction_id == self.xid
                && (r.rebinding || server_id == lease.config.server_id) =>
            {
                self.handle_stateful_reply(cx, now, &repr, &pkt, server_id, iaid);
            }
            _ => {}
        }
    }

    fn handle_stateful_reply(
        &mut self,
        cx: &mut Context,
        now: Instant,
        repr: &Dhcpv6Repr,
        pkt: &Dhcpv6Packet<&[u8]>,
        server_id: Dhcpv6Duid,
        iaid: u32,
    ) {
        self.apply_max_rt_options(repr);
        let top_status = repr.status.unwrap_or(Dhcpv6StatusCode::Success);
        let (bound_addr, keep_addr) = match &self.state {
            State::Bound { lease, .. } => {
                let addr = lease.addr();
                (Some(addr), Some(addr))
            }
            State::Requesting { offered_addr, .. } => (None, Some(*offered_addr)),
            _ => return,
        };
        let mut tracked = [None; 1 + MAX_RETAINED_LEASES];
        tracked[0] = bound_addr;
        for (dst, slot) in tracked[1..].iter_mut().zip(&self.retained) {
            *dst = slot.map(|r| r.addr);
        }
        let Ok(ia_na) = pkt.scan_ia_na_tracked(iaid, &tracked, keep_addr) else {
            return;
        };

        let not_on_link = top_status == Dhcpv6StatusCode::NotOnLink
            || ia_na
                .as_ref()
                .is_some_and(|ia| ia.status == Dhcpv6StatusCode::NotOnLink);
        let bound_withdrawn = not_on_link
            || ia_na
                .as_ref()
                .is_some_and(|ia| ia.tracked[0] == Dhcpv6CurrentAddrUpdate::Withdrawn);

        if let Some(prev) = bound_addr {
            // RFC 9915 §18.2.10.1: NoBinding during Renew/Rebind triggers Request.
            if top_status == Dhcpv6StatusCode::NoBinding
                || ia_na
                    .as_ref()
                    .is_some_and(|ia| ia.status == Dhcpv6StatusCode::NoBinding)
            {
                cx.remove_autoconf_ipv6_addr(AutoconfSource::Dhcpv6, prev);
                self.withdraw_all_retained(cx);
                self.deconfigure();
                self.state = State::requesting(now, server_id, prev, None);
                return;
            }
            if not_on_link {
                cx.remove_autoconf_ipv6_addr(AutoconfSource::Dhcpv6, prev);
                self.withdraw_all_retained(cx);
                self.deconfigure();
                self.restart(cx, now);
                return;
            }
            if top_status != Dhcpv6StatusCode::Success {
                return;
            }
        } else {
            if not_on_link {
                self.withdraw_all_retained(cx);
            } else if let Some(ia) = &ia_na {
                self.withdraw_marked_retained(cx, &tracked[1..], &ia.tracked[1..]);
            }
            if top_status != Dhcpv6StatusCode::Success {
                self.fallback_or_restart(cx, now);
                return;
            }
        }

        let Some(ia_na) = ia_na else {
            return;
        };
        if ia_na.status != Dhcpv6StatusCode::Success {
            self.withdraw_marked_retained(cx, &tracked[1..], &ia_na.tracked[1..]);
            if let Some(prev) = bound_addr {
                if bound_withdrawn {
                    cx.remove_autoconf_ipv6_addr(AutoconfSource::Dhcpv6, prev);
                    self.deconfigure();
                    self.restart(cx, now);
                }
            } else {
                self.fallback_or_restart(cx, now);
            }
            return;
        }

        // Apply updates or withdrawals to the bound address and all retained leases
        // independently of replacement candidate selection.
        let cand_addr = ia_na.candidate.map(|a| a.addr);
        let (mut fallback, mut prev_updated) = (None, false);
        if let Some(prev) = bound_addr
            && cand_addr != Some(prev)
        {
            match ia_na.tracked[0] {
                Dhcpv6CurrentAddrUpdate::Withdrawn => {
                    cx.remove_autoconf_ipv6_addr(AutoconfSource::Dhcpv6, prev);
                }
                Dhcpv6CurrentAddrUpdate::Updated(cur_addr) => {
                    if let Some(cur_times) =
                        Self::refresh_assigned_claim(cx, now, ia_na.t1, ia_na.t2, &cur_addr, false)
                    {
                        fallback = Some(ActiveLease {
                            config: Config {
                                address: Some(Ipv6Cidr::new(prev, 128)),
                                dns_servers: repr.dns_servers_slice().to_vec(),
                                server_id,
                            },
                            times: cur_times,
                        });
                        prev_updated = true;
                    } else {
                        cx.remove_autoconf_ipv6_addr(AutoconfSource::Dhcpv6, prev);
                    }
                }
                Dhcpv6CurrentAddrUpdate::Omitted => {
                    if let State::Bound { lease, .. } = &self.state
                        && Self::lease_is_active(cx, now, lease)
                    {
                        fallback = Some(lease.clone());
                    } else {
                        cx.remove_autoconf_ipv6_addr(AutoconfSource::Dhcpv6, prev);
                    }
                }
            }
        }

        // Keep refreshed retained claims deprecated whenever a preferred primary
        // or fallback lease remains active so older addresses cannot outrank it.
        let clamp_retained_dep = fallback
            .as_ref()
            .is_some_and(|fb| !cx.is_ipv6_addr_deprecated(fb.addr()))
            || (bound_addr.is_some()
                && cand_addr == bound_addr
                && ia_na.candidate.is_some_and(|c| c.preferred_lifetime > 0));
        let mut retained_config_updated = None;
        for (addr, update) in tracked[1..].iter().zip(&ia_na.tracked[1..]) {
            let Some(addr) = *addr else {
                continue;
            };
            if cand_addr == Some(addr) {
                continue;
            }
            match *update {
                Dhcpv6CurrentAddrUpdate::Withdrawn => self.withdraw_retained_addr(cx, addr),
                Dhcpv6CurrentAddrUpdate::Updated(cur_addr) => {
                    if let Some(cur_times) = Self::refresh_assigned_claim(
                        cx,
                        now,
                        ia_na.t1,
                        ia_na.t2,
                        &cur_addr,
                        clamp_retained_dep,
                    ) {
                        if let Some(idx) = self.retained_index(addr)
                            && let Some(slot) = &mut self.retained[idx]
                        {
                            slot.expires_at = cur_times.expires_at;
                            if slot.owns_config {
                                retained_config_updated = Some(addr);
                            }
                        }
                    } else {
                        self.withdraw_retained_addr(cx, addr);
                    }
                }
                Dhcpv6CurrentAddrUpdate::Omitted => {
                    let active = self
                        .retained_index(addr)
                        .and_then(|i| self.retained[i])
                        .is_some_and(|slot| slot.expires_at.is_none_or(|exp| exp > now))
                        && cx.ipv6_dad_state(addr) == Ipv6DadState::Assigned;
                    if !active {
                        self.withdraw_retained_addr(cx, addr);
                    }
                }
            }
        }

        let Some(ia_addr) = ia_na.candidate else {
            if fallback.is_none() {
                if bound_addr.is_some() {
                    self.deconfigure();
                }
                self.fallback_or_restart(cx, now);
            }
            return;
        };

        let (times, preferred_until) = compute_lease_times(now, ia_na.t1, ia_na.t2, &ia_addr);
        let cidr = Ipv6Cidr::new(ia_addr.addr, 128);
        let mut added = cx
            .add_autoconf_ipv6_cidr(AutoconfSource::Dhcpv6, cidr, preferred_until)
            .0;
        while !added
            && cx.ipv6_dad_state(ia_addr.addr) != Ipv6DadState::Duplicate
            && self.evict_soonest_retained(cx, Some(ia_addr.addr))
        {
            added = cx
                .add_autoconf_ipv6_cidr(AutoconfSource::Dhcpv6, cidr, preferred_until)
                .0;
        }
        if !added && cx.ipv6_dad_state(ia_addr.addr) != Ipv6DadState::Duplicate {
            if let Some(fb) = fallback {
                if prev_updated {
                    let config = fb.config.clone();
                    self.state = State::Bound {
                        lease: fb,
                        renewal: None,
                    };
                    self.emit_config(config);
                }
            } else {
                if bound_addr.is_some() {
                    self.deconfigure();
                }
                self.restart(cx, now);
            }
            return;
        }

        let candidate = ActiveLease {
            config: Config {
                address: Some(cidr),
                dns_servers: repr.dns_servers_slice().to_vec(),
                server_id,
            },
            times,
        };
        match cx.ipv6_dad_state(ia_addr.addr) {
            Ipv6DadState::Assigned => self.bind_lease(cx, now, candidate, fallback),
            dad_state @ (Ipv6DadState::Tentative
            | Ipv6DadState::Duplicate
            | Ipv6DadState::Unconfigured) => {
                if let Some(idx) = self.retained_index(ia_addr.addr)
                    && let Some(ret) = self.take_retained_slot(idx)
                    && ret.owns_config
                {
                    self.deconfigure();
                }
                if let Some(ref fb) = fallback {
                    if prev_updated {
                        self.emit_config(fb.config.clone());
                    }
                } else if bound_addr.is_some() {
                    self.deconfigure();
                } else if let Some(addr) = retained_config_updated
                    && self
                        .retained_config_owner()
                        .is_some_and(|ret| ret.addr == addr)
                {
                    debug_assert!(self.configured);
                    self.emit_event(Event::Configured(Config {
                        address: Some(Ipv6Cidr::new(addr, 128)),
                        dns_servers: repr.dns_servers_slice().to_vec(),
                        server_id,
                    }));
                }
                self.state = State::VerifyingDad {
                    candidate,
                    fallback,
                };
                if dad_state == Ipv6DadState::Unconfigured {
                    self.recover_or_restart(cx, now);
                }
            }
        }
    }

    pub(crate) fn dispatch<F, E>(&mut self, cx: &mut Context, emit: F) -> Result<bool, E>
    where
        F: FnOnce(&mut Context, (Ipv6Repr, UdpRepr, Dhcpv6Repr)) -> Result<(), E>,
    {
        let now = cx.now();
        if self.maintain(cx, now) {
            return Ok(true);
        }
        let (Some(mac), Some(ll_src)) = (Self::ethernet_mac(cx), cx.link_local_ipv6_address())
        else {
            return Ok(false);
        };
        let target = self.target_mode(cx);

        match (&self.state, target) {
            (State::Idle, Some(Mode::Stateless)) => {
                self.state = State::InformationRequesting(Exchange::new(now, INF_TIMEOUT));
            }
            (
                State::StatelessBound {
                    refresh_at: Some(at),
                },
                Some(Mode::Stateless),
            ) if now >= *at => {
                self.state = State::InformationRequesting(Exchange::new(now, INF_TIMEOUT));
            }
            (State::Idle, Some(Mode::Stateful)) => {
                self.state = State::soliciting(now);
            }
            (
                State::Soliciting {
                    exchange,
                    offers:
                        OfferSet {
                            best: Some(best),
                            fallback,
                        },
                    ..
                },
                Some(Mode::Stateful),
            ) if best.preference == 255
                || exchange.transmissions > 1
                || now >= exchange.retry_at =>
            {
                let (best, fallback) = (*best, *fallback);
                self.state = State::requesting(now, best.server_id, best.addr, fallback);
            }
            _ => {}
        }

        let duid = Dhcpv6Duid::ll_ethernet(mac);
        let iaid = u32::from_be_bytes(mac.as_bytes()[2..6].try_into().unwrap());

        let send = |cx: &mut Context, repr: Dhcpv6Repr, emit: F| -> Result<(), E> {
            let udp = UdpRepr {
                src_port: DHCPV6_CLIENT_PORT,
                dst_port: DHCPV6_SERVER_PORT,
            };
            let ip = Ipv6Repr {
                src_addr: ll_src,
                dst_addr: IPV6_ALL_DHCP_RELAY_AGENTS_AND_SERVERS,
                next_header: IpProtocol::Udp,
                payload_len: udp.header_len() + repr.buffer_len(),
                hop_limit: 1,
            };
            emit(cx, (ip, udp, repr))
        };

        if let State::VerifyingDad { candidate, .. } = &self.state {
            if cx.ipv6_dad_state(candidate.addr()) != Ipv6DadState::Duplicate {
                return Ok(false);
            }
            let State::VerifyingDad {
                candidate,
                fallback,
            } = core::mem::replace(&mut self.state, State::Idle)
            else {
                unreachable!();
            };
            self.state = State::Declining {
                exchange: Exchange::new(now, DEC_TIMEOUT),
                server_id: candidate.config.server_id,
                declined_addr: candidate.addr(),
                fallback,
            };
        }

        match &self.state {
            State::Requesting { exchange, .. }
                if now >= exchange.retry_at && exchange.transmissions >= REQ_MAX_RC =>
            {
                self.fallback_or_restart(cx, now);
                return Ok(true);
            }
            State::Declining { exchange, .. }
                if now >= exchange.retry_at && exchange.transmissions >= DEC_MAX_RC =>
            {
                self.recover_or_restart(cx, now);
                return Ok(true);
            }
            _ => {}
        }

        if target == Some(Mode::Stateful)
            && let State::Bound { lease, renewal } = &mut self.state
        {
            let at_rebind = lease.times.rebind_at.is_some_and(|t2| now >= t2);
            let at_renew = lease.times.renew_at.is_some_and(|t1| now >= t1);
            if at_rebind && !renewal.as_ref().is_some_and(|r| r.rebinding) {
                *renewal = Some(Renewal {
                    rebinding: true,
                    exchange: Exchange::new(now, REB_TIMEOUT),
                });
            } else if !at_rebind && at_renew && renewal.is_none() {
                *renewal = Some(Renewal {
                    rebinding: false,
                    exchange: Exchange::new(now, REN_TIMEOUT),
                });
            }
        }

        let mut withdraw_declined = None;
        let (msg_type, server_id, ia_na, oro, ex, max_rt, cap) = match &mut self.state {
            State::InformationRequesting(ex) => (
                Dhcpv6MessageType::InformationRequest,
                None,
                None,
                &[
                    DHCPV6_OPT_DNS_SERVERS,
                    DHCPV6_OPT_INF_MAX_RT,
                    DHCPV6_OPT_INFO_REFRESH_TIME,
                ][..],
                ex,
                self.inf_max_rt,
                None,
            ),
            State::Soliciting { exchange: ex, .. } => (
                Dhcpv6MessageType::Solicit,
                None,
                Some(ia_na_opt(iaid, &[])),
                &[DHCPV6_OPT_DNS_SERVERS, DHCPV6_OPT_SOL_MAX_RT][..],
                ex,
                self.sol_max_rt,
                None,
            ),
            State::Requesting {
                exchange,
                server_id,
                offered_addr,
                ..
            } => (
                Dhcpv6MessageType::Request,
                Some(*server_id),
                Some(ia_na_opt(iaid, &[*offered_addr])),
                &[DHCPV6_OPT_DNS_SERVERS, DHCPV6_OPT_SOL_MAX_RT][..],
                exchange,
                REQ_MAX_RT,
                None,
            ),
            State::Declining {
                exchange,
                server_id,
                declined_addr,
                ..
            } => {
                if exchange.started_at.is_none() {
                    withdraw_declined = Some(*declined_addr);
                }
                (
                    Dhcpv6MessageType::Decline,
                    Some(*server_id),
                    Some(ia_na_opt(iaid, &[*declined_addr])),
                    &[][..],
                    exchange,
                    Duration::ZERO,
                    None,
                )
            }
            State::Bound {
                lease,
                renewal: Some(r),
            } => {
                // RFC 9915 §18.2.4 & §18.2.5: include all assigned IA_NA addresses;
                // Rebind MUST NOT include a Server Identifier.
                let mut addrs = [Ipv6Address::UNSPECIFIED; 1 + MAX_RETAINED_LEASES];
                addrs[0] = lease.addr();
                let mut n = 1;
                for ret in self.retained.iter().flatten() {
                    addrs[n] = ret.addr;
                    n += 1;
                }
                let (mt, sid, max_rt, cap) = if r.rebinding {
                    (
                        Dhcpv6MessageType::Rebind,
                        None,
                        REB_MAX_RT,
                        lease.times.expires_at,
                    )
                } else {
                    (
                        Dhcpv6MessageType::Renew,
                        Some(lease.config.server_id),
                        REN_MAX_RT,
                        earlier_instant(lease.times.rebind_at, lease.times.expires_at),
                    )
                };
                (
                    mt,
                    sid,
                    Some(ia_na_opt(iaid, &addrs[..n])),
                    &[DHCPV6_OPT_DNS_SERVERS, DHCPV6_OPT_SOL_MAX_RT][..],
                    &mut r.exchange,
                    max_rt,
                    cap,
                )
            }
            _ => return Ok(false),
        };

        if now < ex.retry_at {
            return Ok(false);
        }
        let xid = if ex.started_at.is_none() {
            cx.rand().rand_u32() & XID_MASK
        } else {
            self.xid
        };
        let mut repr = Dhcpv6Repr::new(msg_type, xid);
        repr.client_id = Some(duid);
        repr.server_id = server_id;
        repr.set_ia_nas(ia_na.as_slice());
        repr.elapsed_time = Some(ex.elapsed_hundredths(now));
        repr.set_oro(oro);
        send(cx, repr, emit)?;
        self.xid = xid;
        ex.on_sent(
            cx.rand(),
            now,
            msg_type == Dhcpv6MessageType::Solicit,
            max_rt,
            cap,
        );
        if let Some(dup) = withdraw_declined {
            self.withdraw_if_unretained(cx, dup);
        }
        Ok(true)
    }
}
