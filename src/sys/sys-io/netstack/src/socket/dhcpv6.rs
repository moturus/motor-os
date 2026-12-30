// RFC 9915 DHCPv6 client state machine (stateless Information-Request and
// stateful IA_NA with integrated RFC 4862 DAD and Decline).

use alloc::vec::Vec;
use core::cmp::Reverse;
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
const STATEFUL_ORO: &[u16] = &[DHCPV6_OPT_DNS_SERVERS, DHCPV6_OPT_SOL_MAX_RT];
const STATELESS_ORO: &[u16] = &[
    DHCPV6_OPT_DNS_SERVERS,
    DHCPV6_OPT_INF_MAX_RT,
    DHCPV6_OPT_INFO_REFRESH_TIME,
];
/// Maximum DHCPv6 leases tracked per socket (active IA + retiring).
/// Keeps steady-state DHCPv6 <= 3 slots in `IFACE_MAX_AUTOCONF_IPV6_ADDRS` (8),
/// leaving room for link-local (1) and 4 SLAAC prefixes.
const MAX_IA_LEASES: usize = 3;
const _: () = assert!(MAX_IA_LEASES <= DHCPV6_MAX_IAADDR_COUNT);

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
    /// Configuration was acquired, renewed, or had its effective lease timers updated
    /// (after DAD completes for stateful addresses).
    Configured(Config),
}

/// Effective stateful lease timers; `None` denotes an infinite (`u32::MAX`)
/// lifetime or inactive renewal (`renew_at`/`rebind_at`).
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

fn deadline_from_secs(now: Instant, secs: u32) -> Option<Instant> {
    (secs != u32::MAX).then(|| now.saturating_add(Duration::from_secs(u64::from(secs))))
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeaseRole {
    /// Active member of the current `IA_NA`: renewed at `T1`/`T2` and eligible to own config.
    Active,
    /// Retired by `Stateful -> Stateless` before any stateless DNS or new active lease bound:
    /// not renewed, reports `renew_at: None, rebind_at: None`, still eligible to own config.
    RetiringOwner,
    /// Superseded by stateless DNS or a newer active lease: kept on the interface for
    /// existing flows until expiry, never owns config unless re-granted as `Active`.
    Draining,
}

#[derive(Debug, Clone, Copy)]
struct IaLease {
    addr: Ipv6Address,
    acquired_at: Instant,
    preferred_until: Option<Instant>,
    expires_at: Option<Instant>,
    reply_gen: u32,
    wire_order: u16,
    assigned: bool,
    role: LeaseRole,
}

impl IaLease {
    fn is_preferred(&self, now: Instant) -> bool {
        self.preferred_until.is_none_or(|p| p > now)
    }

    fn is_active(&self) -> bool {
        self.role == LeaseRole::Active
    }

    /// Rank an `Assigned` lease for config ownership and RFC 6724 source preference:
    /// preferred beats deprecated, then newest `reply_gen`, longest `preferred_until`,
    /// current owner stability, longest `expires_at`, then earliest wire order.
    fn rank(&self, now: Instant, cur_owner: Option<Ipv6Address>) -> impl Ord + use<> {
        (
            self.is_preferred(now),
            self.reply_gen,
            (self.preferred_until.is_none(), self.preferred_until),
            Some(self.addr) == cur_owner,
            (self.expires_at.is_none(), self.expires_at),
            Reverse(self.wire_order),
        )
    }
}

/// Server metadata from a stateful `Reply` (`t1`/`t2` raw wire values kept so
/// zero-valued timers can recompute as tentative leases from the same Reply assign).
#[derive(Debug, Clone)]
struct IaReplyMeta {
    reply_gen: u32,
    server_id: Dhcpv6Duid,
    dns_servers: Vec<Ipv6Address>,
    t1: u32,
    t2: u32,
    received_at: Instant,
}

#[derive(Debug, Clone)]
struct IaMetadata {
    meta: IaReplyMeta,
    renew_at: Option<Instant>,
    rebind_at: Option<Instant>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigOwner {
    None,
    /// Stateless DNS owns config (outranks retiring leases until an active lease assigns).
    Stateless {
        stale_until: Option<Instant>,
        acquired_at: Instant,
    },
    /// A lease in `Socket::leases` owns config; `preferred` records preference and
    /// `times` records the effective timers last published to the caller.
    Lease {
        addr: Ipv6Address,
        preferred: bool,
        times: LeaseTimes,
    },
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
enum ExchangeState {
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
    Renewing {
        exchange: Exchange,
        rebinding: bool,
    },
    Declining {
        exchange: Exchange,
        server_id: Dhcpv6Duid,
        addrs: [Option<Ipv6Address>; MAX_IA_LEASES],
    },
}

impl ExchangeState {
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

/// RFC 9915 DHCPv6 client socket.
#[derive(Debug)]
pub struct Socket {
    mode: Mode,
    exchange: ExchangeState,
    xid: u32,
    reply_gen: u32,
    owner: ConfigOwner,
    ia: Option<IaMetadata>,
    pending_ia: Option<IaReplyMeta>,
    leases: [Option<IaLease>; MAX_IA_LEASES],
    pending_event: Option<Event>,
    pending_withdraw: [Option<Ipv6Address>; MAX_IA_LEASES],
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

fn ia_na_opt(iaid: u32, addrs: impl IntoIterator<Item = Ipv6Address>) -> Dhcpv6IaNa {
    let mut entries = [Dhcpv6IaAddr::EMPTY; DHCPV6_MAX_IAADDR_COUNT];
    let mut n = 0;
    for addr in addrs.into_iter().take(DHCPV6_MAX_IAADDR_COUNT) {
        entries[n] = Dhcpv6IaAddr {
            addr,
            ..Dhcpv6IaAddr::EMPTY
        };
        n += 1;
    }
    Dhcpv6IaNa::with_addrs(iaid, 0, 0, &entries[..n], Dhcpv6StatusCode::Success)
}

impl Socket {
    /// Create a DHCPv6 client socket in [`Mode::Auto`].
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self {
            mode: Mode::Auto,
            exchange: ExchangeState::Idle,
            xid: 0,
            reply_gen: 0,
            owner: ConfigOwner::None,
            ia: None,
            pending_ia: None,
            leases: [None; MAX_IA_LEASES],
            pending_event: None,
            pending_withdraw: [None; MAX_IA_LEASES],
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
    /// schedules withdrawal of any leased `/128` addresses and deconfigures DNS.
    pub fn set_mode(&mut self, mode: Mode) {
        if self.mode == mode {
            return;
        }
        self.mode = mode;
        if mode == Mode::Disabled {
            self.schedule_withdraw();
            self.exchange = ExchangeState::Idle;
        }
    }

    /// Clear active state and schedule withdrawal of any leased `/128` addresses.
    pub fn reset(&mut self) {
        self.schedule_withdraw();
        self.exchange = ExchangeState::Idle;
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

    /// Monotonic timestamp when the currently published configuration was
    /// granted or last updated by a server `Reply`, or `None` when unconfigured.
    pub fn acquired_at(&self) -> Option<Instant> {
        match self.owner {
            ConfigOwner::None => None,
            ConfigOwner::Stateless { acquired_at, .. } => Some(acquired_at),
            ConfigOwner::Lease { addr, .. } => self
                .leases
                .iter()
                .flatten()
                .find(|l| l.addr == addr)
                .map(|l| l.acquired_at),
        }
    }

    /// Current effective stateful lease timers for the lease owning the published
    /// configuration, or `None` when unconfigured or owned by stateless DNS.
    /// Leases whose renewal is inactive (retiring, stateless mode, or RA `M=0`)
    /// report `expires_at` with `renew_at` and `rebind_at` cleared.
    pub fn lease_times(&self) -> Option<LeaseTimes> {
        let ConfigOwner::Lease { times, .. } = self.owner else {
            return None;
        };
        if self.mode == Mode::Stateless {
            Some(LeaseTimes {
                renew_at: None,
                rebind_at: None,
                expires_at: times.expires_at,
            })
        } else {
            Some(times)
        }
    }

    fn effective_lease_times(&self, lease: &IaLease, target: Option<Mode>) -> LeaseTimes {
        let (renew_at, rebind_at) = if lease.is_active() && target == Some(Mode::Stateful) {
            self.ia
                .as_ref()
                .map_or((None, None), |ia| (ia.renew_at, ia.rebind_at))
        } else {
            (None, None)
        };
        LeaseTimes {
            renew_at,
            rebind_at,
            expires_at: lease.expires_at,
        }
    }

    fn owner_times_stale(&self, target: Option<Mode>) -> bool {
        let ConfigOwner::Lease { addr, times, .. } = self.owner else {
            return false;
        };
        self.leases
            .iter()
            .flatten()
            .find(|l| l.addr == addr)
            .is_some_and(|l| self.effective_lease_times(l, target) != times)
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

    fn demote_retiring(&mut self) {
        for lease in self.leases.iter_mut().flatten() {
            if lease.role == LeaseRole::RetiringOwner {
                lease.role = LeaseRole::Draining;
            }
        }
    }

    fn deconfigure(&mut self) {
        let was_configured = !matches!(self.owner, ConfigOwner::None);
        self.owner = ConfigOwner::None;
        self.demote_retiring();
        if was_configured {
            self.emit_event(Event::Deconfigured);
        }
    }

    fn owner_addr(&self) -> Option<Ipv6Address> {
        match self.owner {
            ConfigOwner::Lease { addr, .. } => Some(addr),
            _ => None,
        }
    }

    fn active_leases(&self) -> impl Iterator<Item = &IaLease> {
        self.leases.iter().flatten().filter(|l| l.is_active())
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

    fn unstarted_decline_addrs(&self) -> [Option<Ipv6Address>; MAX_IA_LEASES] {
        match &self.exchange {
            ExchangeState::Declining {
                exchange, addrs, ..
            } if exchange.started_at.is_none() => *addrs,
            _ => [None; MAX_IA_LEASES],
        }
    }

    fn schedule_withdraw(&mut self) {
        for lease in core::mem::take(&mut self.leases).into_iter().flatten() {
            self.queue_withdraw(lease.addr);
        }
        for addr in self.unstarted_decline_addrs().into_iter().flatten() {
            self.queue_withdraw(addr);
        }
        (self.ia, self.pending_ia) = (None, None);
        self.deconfigure();
    }

    fn compact_leases(&mut self) {
        let mut write = 0;
        for read in 0..MAX_IA_LEASES {
            if let Some(lease) = self.leases[read].take() {
                self.leases[write] = Some(lease);
                write += 1;
            }
        }
    }

    fn retain_leases(&mut self, cx: &mut Context, mut keep: impl FnMut(&IaLease) -> bool) -> bool {
        let mut removed = false;
        for slot in &mut self.leases {
            if let Some(lease) = *slot
                && !keep(&lease)
            {
                *slot = None;
                cx.remove_autoconf_ipv6_addr(AutoconfSource::Dhcpv6, lease.addr);
                removed = true;
            }
        }
        if removed {
            self.compact_leases();
        }
        removed
    }

    fn latest_active_expiry(&self) -> Option<Instant> {
        let mut latest: Option<Instant> = None;
        for l in self.active_leases() {
            let exp = l.expires_at?;
            latest = Some(latest.map_or(exp, |cur| cur.max(exp)));
        }
        latest
    }

    fn withdraw_all_leases(&mut self, cx: &mut Context) {
        self.retain_leases(cx, |_| false);
        (self.ia, self.pending_ia) = (None, None);
    }

    fn withdraw_unassigned_leases(&mut self, cx: &mut Context) -> bool {
        let removed = self.retain_leases(cx, |l| l.assigned);
        if removed {
            self.pending_ia = None;
        }
        removed
    }

    fn withdraw_unstarted_decline(&self, cx: &mut Context) {
        for addr in self.unstarted_decline_addrs().into_iter().flatten() {
            cx.remove_autoconf_ipv6_addr(AutoconfSource::Dhcpv6, addr);
        }
    }

    fn evict_for_incoming(&mut self, cx: &mut Context, now: Instant, incoming: &IaLease) -> bool {
        let cur_owner = self.owner_addr();
        let incoming_key = (incoming.is_preferred(now), incoming.reply_gen);
        let Some(idx) = self
            .leases
            .iter()
            .enumerate()
            .filter_map(|(i, slot)| {
                let l = (*slot)?;
                if l.addr == incoming.addr || (Some(l.addr) == cur_owner && l.assigned) {
                    return None;
                }
                let eligible = !l.is_active() || incoming_key > (l.is_preferred(now), l.reply_gen);
                eligible.then_some((i, l))
            })
            .min_by_key(|&(i, l)| {
                (
                    l.is_active(),
                    l.is_preferred(now),
                    l.expires_at.is_none(),
                    l.expires_at,
                    l.reply_gen,
                    i,
                )
            })
            .map(|(i, _)| i)
        else {
            return false;
        };
        if let Some(victim) = self.leases[idx].take() {
            self.compact_leases();
            cx.remove_autoconf_ipv6_addr(AutoconfSource::Dhcpv6, victim.addr);
            return true;
        }
        false
    }

    /// Derive per-IA `T1` / `T2` timers (RFC 9915 §14.2 & §21.4) across assigned active IA leases.
    fn compute_ia_timers(
        &self,
        reply_at: Instant,
        t1: u32,
        t2: u32,
    ) -> (Option<Instant>, Option<Instant>) {
        debug_assert!(t1 == 0 || t2 == 0 || t1 <= t2);
        let (mut min_pref, mut any_inf_pref) = (None::<Duration>, false);
        let (mut min_valid, mut max_valid, mut any_inf_valid) =
            (None::<Duration>, None::<Duration>, false);
        for l in self.active_leases().filter(|l| l.assigned) {
            match l.preferred_until {
                None => any_inf_pref = true,
                Some(p) if p > reply_at => {
                    min_pref = Some(min_pref.map_or(p - reply_at, |c| c.min(p - reply_at)));
                }
                Some(_) => {}
            }
            match l.expires_at {
                None => any_inf_valid = true,
                Some(e) if e > reply_at => {
                    let d = e - reply_at;
                    min_valid = Some(min_valid.map_or(d, |c| c.min(d)));
                    max_valid = Some(max_valid.map_or(d, |c| c.max(d)));
                }
                Some(_) => {}
            }
        }
        let base = min_pref.or_else(|| (!any_inf_pref).then_some(min_valid).flatten());
        let valid_cap = (!any_inf_valid).then_some(max_valid).flatten();
        let secs = |s: u32| Duration::from_secs(u64::from(s));
        let def_t1 = base.map(|d| Duration::from_micros(d.total_micros() / 2));
        let def_t2 =
            base.map(|d| Duration::from_micros(((u128::from(d.total_micros()) * 4) / 5) as u64));

        // Preserve explicit finite timers verbatim, keep 0xffff_ffff disabled,
        // and derive only zero-valued timers with T1 <= T2.
        let (d1, d2) = match (t1, t2) {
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
                    .unwrap_or_else(|| match valid_cap {
                        Some(v) if d1 < v => d1 + (v - d1) / 2,
                        Some(_) => d1,
                        None => Duration::from_millis(u64::from(t1) * 1600),
                    });
                (Some(d1), Some(d2))
            }
            (t1, t2) => (Some(secs(t1)), Some(secs(t2))),
        };
        (
            d1.map(|d| reply_at.saturating_add(d)),
            d2.map(|d| reply_at.saturating_add(d)),
        )
    }

    fn best_assigned_lease(&self, now: Instant, role: LeaseRole) -> Option<IaLease> {
        let cur_owner = self.owner_addr();
        self.leases
            .iter()
            .flatten()
            .copied()
            .filter(|l| l.assigned && l.role == role)
            .max_by_key(|l| l.rank(now, cur_owner))
    }

    fn sync_dad_claims(&self, cx: &mut Context, now: Instant, winner: Option<(Ipv6Address, bool)>) {
        // Keep the winning owner at its true preferred lifetime and clamp secondary
        // assigned DHCPv6 claims to deprecated so RFC 6724 selects the owner for fresh flows.
        for l in self.leases.iter().flatten().filter(|l| l.assigned) {
            let pref = match winner {
                Some((addr, true)) if l.addr != addr => Some(now),
                _ => l.preferred_until,
            };
            cx.add_autoconf_ipv6_cidr(AutoconfSource::Dhcpv6, Ipv6Cidr::new(l.addr, 128), pref);
        }
    }

    /// Reconcile pending IA promotion, configuration ownership, `Ipv6Dad` deprecation
    /// clamps, and `Configured`/`Deconfigured` events after any lease table change.
    fn reconcile_config(
        &mut self,
        cx: &mut Context,
        now: Instant,
        mut force_emit: bool,
        newly_assigned_gen: Option<u32>,
    ) {
        if let Some(pending) = &self.pending_ia {
            let reply_gen = pending.reply_gen;
            if self
                .active_leases()
                .any(|l| l.assigned && l.reply_gen == reply_gen)
            {
                let meta = self.pending_ia.take().unwrap();
                let (renew_at, rebind_at) =
                    self.compute_ia_timers(meta.received_at, meta.t1, meta.t2);
                self.ia = Some(IaMetadata {
                    meta,
                    renew_at,
                    rebind_at,
                });
                force_emit = true;
            } else if !self.active_leases().any(|l| l.reply_gen == reply_gen) {
                self.pending_ia = None;
            }
        } else if let Some(gen_id) = newly_assigned_gen
            && let Some(ia) = &self.ia
            && ia.meta.reply_gen == gen_id
            && self.active_leases().any(|l| l.assigned)
        {
            let (renew_at, rebind_at) =
                self.compute_ia_timers(ia.meta.received_at, ia.meta.t1, ia.meta.t2);
            let ia = self.ia.as_mut().unwrap();
            if (renew_at, rebind_at) != (ia.renew_at, ia.rebind_at) {
                (ia.renew_at, ia.rebind_at) = (renew_at, rebind_at);
                force_emit = true;
            }
        }

        if self.active_leases().next().is_none() {
            if let Some(ia) = &mut self.ia {
                (ia.renew_at, ia.rebind_at) = (None, None);
            }
            if !self
                .leases
                .iter()
                .flatten()
                .any(|l| l.role == LeaseRole::RetiringOwner)
            {
                self.ia = None;
            }
        }

        let winner = if let Some(active) = self.best_assigned_lease(now, LeaseRole::Active) {
            self.demote_retiring();
            Some(active)
        } else if matches!(self.owner, ConfigOwner::Stateless { .. }) {
            self.sync_dad_claims(cx, now, None);
            return;
        } else {
            self.best_assigned_lease(now, LeaseRole::RetiringOwner)
        };

        let Some(winner) = winner else {
            self.sync_dad_claims(cx, now, None);
            self.deconfigure();
            return;
        };

        let winner_preferred = winner.is_preferred(now);
        self.sync_dad_claims(cx, now, Some((winner.addr, winner_preferred)));

        let winner_times = self.effective_lease_times(&winner, self.target_mode(cx));
        let prev_lease_owner = match self.owner {
            ConfigOwner::Lease { addr, times, .. } => Some((addr, times)),
            _ => None,
        };
        self.owner = ConfigOwner::Lease {
            addr: winner.addr,
            preferred: winner_preferred,
            times: winner_times,
        };
        if prev_lease_owner != Some((winner.addr, winner_times)) || force_emit {
            let ia = self
                .ia
                .as_ref()
                .expect("assigned owner implies IA metadata");
            self.emit_event(Event::Configured(Config {
                address: Some(Ipv6Cidr::new(winner.addr, 128)),
                dns_servers: ia.meta.dns_servers.clone(),
                server_id: ia.meta.server_id,
            }));
        }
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
        self.exchange = match self.target_mode(cx) {
            Some(Mode::Stateful) => ExchangeState::soliciting(now),
            Some(Mode::Stateless) => {
                ExchangeState::InformationRequesting(Exchange::new(now, INF_TIMEOUT))
            }
            _ => ExchangeState::Idle,
        };
    }

    fn fallback_or_restart(&mut self, cx: &Context, now: Instant) {
        if let ExchangeState::Requesting {
            fallback: Some(next),
            ..
        } = &self.exchange
            && self.target_mode(cx) == Some(Mode::Stateful)
        {
            let next = *next;
            self.exchange = ExchangeState::requesting(now, next.server_id, next.addr, None);
            return;
        }
        self.restart(cx, now);
    }

    fn finish_decline(&mut self, cx: &mut Context, now: Instant) {
        self.exchange = ExchangeState::Idle;
        self.reconcile_config(cx, now, false, None);
        if self.active_leases().next().is_none() {
            self.restart(cx, now);
        }
    }

    fn start_decline(&mut self, cx: &Context, now: Instant) {
        let (mut addrs, mut n, mut dup_gen) = ([None; MAX_IA_LEASES], 0, None);
        for slot in &mut self.leases {
            if let Some(l) = *slot
                && l.is_active()
                && !l.assigned
                && cx.ipv6_dad_state(l.addr) == Ipv6DadState::Duplicate
            {
                addrs[n] = Some(l.addr);
                n += 1;
                dup_gen = Some(l.reply_gen);
                *slot = None;
            }
        }
        self.compact_leases();
        let server_id = self
            .pending_ia
            .as_ref()
            .filter(|p| Some(p.reply_gen) == dup_gen)
            .map(|p| p.server_id)
            .or_else(|| self.ia.as_ref().map(|ia| ia.meta.server_id))
            .expect("duplicate lease implies server_id");
        if let Some(pending) = &self.pending_ia
            && !self
                .active_leases()
                .any(|l| l.reply_gen == pending.reply_gen)
        {
            self.pending_ia = None;
        }
        self.exchange = ExchangeState::Declining {
            exchange: Exchange::new(now, DEC_TIMEOUT),
            server_id,
            addrs,
        };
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
        match target {
            None => {
                !matches!(self.exchange, ExchangeState::Idle)
                    || self.leases.iter().flatten().any(|l| !l.assigned)
                    || matches!(self.owner, ConfigOwner::Stateless { .. })
                    || self.owner_times_stale(None)
            }
            Some(Mode::Stateless) => {
                !matches!(
                    self.exchange,
                    ExchangeState::InformationRequesting(_) | ExchangeState::StatelessBound { .. }
                ) || self.active_leases().next().is_some()
                    || self.owner_times_stale(Some(Mode::Stateless))
            }
            Some(Mode::Stateful) => {
                matches!(
                    self.exchange,
                    ExchangeState::InformationRequesting(_) | ExchangeState::StatelessBound { .. }
                ) || (matches!(self.exchange, ExchangeState::Renewing { .. })
                    && !self.active_leases().any(|l| l.assigned))
                    || self.owner_times_stale(Some(Mode::Stateful))
            }
            Some(Mode::Disabled | Mode::Auto) => unreachable!(),
        }
    }

    fn needs_immediate_maintenance(&self, cx: &Context) -> bool {
        if self.pending_withdraw.iter().any(Option::is_some) {
            return true;
        }
        if Self::ethernet_mac(cx).is_none() {
            return false;
        }
        let dad_changed = self.leases.iter().flatten().any(|l| {
            let dad = cx.ipv6_dad_state(l.addr);
            if l.assigned {
                dad != Ipv6DadState::Assigned
            } else {
                matches!(dad, Ipv6DadState::Assigned | Ipv6DadState::Unconfigured)
            }
        });
        dad_changed || self.needs_mode_maintenance(self.target_mode(cx))
    }

    /// Earliest non-TX maintenance deadline: stale stateless DNS expiry, individual
    /// lease expiry, or owner deprecation that would promote another assigned lease.
    fn next_maintenance_at(&self) -> Option<Instant> {
        let mut due = match self.owner {
            ConfigOwner::Stateless { stale_until, .. } => stale_until,
            _ => None,
        };
        for l in self.leases.iter().flatten() {
            due = earlier_instant(due, l.expires_at);
        }
        if let ConfigOwner::Lease {
            addr,
            preferred: true,
            ..
        } = self.owner
            && let Some(owner) = self.leases.iter().flatten().find(|l| l.addr == addr)
            && let Some(p) = owner.preferred_until
        {
            let owner_rank_at_p = owner.rank(p, Some(addr));
            let shifts = self.leases.iter().flatten().any(|other| {
                other.assigned
                    && other.addr != addr
                    && other.role == owner.role
                    && other.expires_at.is_none_or(|e| e > p)
                    && other.rank(p, Some(addr)) > owner_rank_at_p
            });
            if shifts {
                due = earlier_instant(due, Some(p));
            }
        }
        due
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
            match (&self.exchange, target) {
                (ExchangeState::Idle, Some(Mode::Stateless)) => return PollAt::Now,
                (ExchangeState::Idle, Some(Mode::Stateful)) => {
                    let has_dup = self.active_leases().any(|l| {
                        !l.assigned && cx.ipv6_dad_state(l.addr) == Ipv6DadState::Duplicate
                    });
                    if self.active_leases().next().is_none() || has_dup {
                        return PollAt::Now;
                    }
                    (!self.active_leases().any(|l| !l.assigned))
                        .then(|| {
                            self.ia
                                .as_ref()
                                .and_then(|ia| earlier_instant(ia.renew_at, ia.rebind_at))
                        })
                        .flatten()
                }
                (ExchangeState::InformationRequesting(ex), Some(Mode::Stateless)) => {
                    Some(ex.retry_at)
                }
                (ExchangeState::StatelessBound { refresh_at }, Some(Mode::Stateless)) => {
                    *refresh_at
                }
                (
                    ExchangeState::Soliciting {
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
                    ExchangeState::Requesting { exchange: ex, .. }
                    | ExchangeState::Declining { exchange: ex, .. },
                    Some(Mode::Stateful),
                ) => Some(ex.retry_at),
                (
                    ExchangeState::Renewing {
                        exchange,
                        rebinding,
                    },
                    Some(Mode::Stateful),
                ) => {
                    if *rebinding {
                        Some(exchange.retry_at)
                    } else {
                        earlier_instant(
                            Some(exchange.retry_at),
                            self.ia.as_ref().and_then(|ia| ia.rebind_at),
                        )
                    }
                }
                _ => None,
            }
        } else {
            None
        };
        earlier_instant(self.next_maintenance_at(), tx_wake).map_or(PollAt::Ingress, PollAt::Time)
    }

    pub(crate) fn maintenance_poll_at(&self, cx: &Context) -> Option<Instant> {
        if self.needs_immediate_maintenance(cx) {
            return Some(Instant::ZERO.min(cx.now()));
        }
        Self::ethernet_mac(cx)?;
        self.next_maintenance_at()
    }

    /// Advance non-TX transitions (pending withdrawals, mode retirement/handover,
    /// DAD completion, deprecation promotion, and lease/DNS expiry) so TX backpressure
    /// never strands state.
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
        if matches!(
            self.owner,
            ConfigOwner::Stateless {
                stale_until: Some(u),
                ..
            } if u <= now
        ) {
            self.deconfigure();
            changed = true;
        }

        let mut leases_changed = false;
        let mut newly_assigned_gen = None;
        for slot in &mut self.leases {
            let Some(lease) = *slot else { continue };
            if lease.expires_at.is_some_and(|exp| exp <= now) {
                *slot = None;
                cx.remove_autoconf_ipv6_addr(AutoconfSource::Dhcpv6, lease.addr);
                leases_changed = true;
                continue;
            }
            match (lease.assigned, cx.ipv6_dad_state(lease.addr)) {
                (true, s) if s != Ipv6DadState::Assigned => {
                    *slot = None;
                    cx.remove_autoconf_ipv6_addr(AutoconfSource::Dhcpv6, lease.addr);
                    leases_changed = true;
                }
                (false, Ipv6DadState::Assigned) => {
                    let entry = slot.as_mut().unwrap();
                    entry.assigned = true;
                    if entry.is_active() {
                        newly_assigned_gen = Some(entry.reply_gen);
                    }
                    leases_changed = true;
                }
                (false, Ipv6DadState::Unconfigured) => {
                    *slot = None;
                    leases_changed = true;
                }
                _ => {}
            }
        }
        if let ConfigOwner::Lease {
            addr,
            preferred: true,
            ..
        } = self.owner
            && self
                .leases
                .iter()
                .flatten()
                .find(|l| l.addr == addr)
                .is_some_and(|l| !l.is_preferred(now))
        {
            leases_changed = true;
        }
        if leases_changed {
            self.compact_leases();
            self.reconcile_config(cx, now, false, newly_assigned_gen);
            changed = true;
        }

        match self.target_mode(cx) {
            None => {
                let mut mode_changed = false;
                self.withdraw_unstarted_decline(cx);
                if !matches!(self.exchange, ExchangeState::Idle) {
                    self.exchange = ExchangeState::Idle;
                    mode_changed = true;
                }
                let withdrew_unassigned = self.withdraw_unassigned_leases(cx);
                if withdrew_unassigned || self.owner_times_stale(None) {
                    self.reconcile_config(cx, now, false, None);
                    mode_changed = true;
                }
                if matches!(self.owner, ConfigOwner::Stateless { .. }) {
                    self.deconfigure();
                    mode_changed = true;
                }
                changed |= mode_changed;
            }
            Some(Mode::Stateless) if self.needs_mode_maintenance(Some(Mode::Stateless)) => {
                self.withdraw_unstarted_decline(cx);
                self.withdraw_unassigned_leases(cx);
                for lease in self.leases.iter_mut().flatten() {
                    if lease.role == LeaseRole::Active {
                        lease.role = LeaseRole::RetiringOwner;
                    }
                }
                if let Some(ia) = &mut self.ia {
                    (ia.renew_at, ia.rebind_at) = (None, None);
                }
                self.exchange =
                    ExchangeState::InformationRequesting(Exchange::new(now, INF_TIMEOUT));
                self.reconcile_config(cx, now, false, None);
                return true;
            }
            Some(Mode::Stateful) => {
                let mut mode_changed = false;
                match self.exchange {
                    ExchangeState::StatelessBound { refresh_at } => {
                        self.exchange = ExchangeState::soliciting(now);
                        if let ConfigOwner::Stateless { acquired_at, .. } = self.owner {
                            match refresh_at {
                                Some(at) if at <= now => self.deconfigure(),
                                Some(at) => {
                                    self.owner = ConfigOwner::Stateless {
                                        stale_until: Some(at),
                                        acquired_at,
                                    }
                                }
                                None => {}
                            }
                        }
                        mode_changed = true;
                    }
                    ExchangeState::InformationRequesting(_) => {
                        self.exchange = ExchangeState::soliciting(now);
                        if matches!(
                            self.owner,
                            ConfigOwner::Stateless {
                                stale_until: None,
                                ..
                            }
                        ) {
                            self.deconfigure();
                        }
                        mode_changed = true;
                    }
                    ExchangeState::Renewing { .. } if !self.active_leases().any(|l| l.assigned) => {
                        self.exchange = if self.active_leases().next().is_some() {
                            ExchangeState::Idle
                        } else {
                            ExchangeState::soliciting(now)
                        };
                        mode_changed = true;
                    }
                    _ => {}
                }
                if self.owner_times_stale(Some(Mode::Stateful)) {
                    self.reconcile_config(cx, now, false, None);
                    mode_changed = true;
                }
                changed |= mode_changed;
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

        let (ExchangeState::InformationRequesting(ex)
        | ExchangeState::Soliciting { exchange: ex, .. }
        | ExchangeState::Declining { exchange: ex, .. }
        | ExchangeState::Requesting { exchange: ex, .. }
        | ExchangeState::Renewing { exchange: ex, .. }) = &self.exchange
        else {
            return;
        };
        if ex.started_at.is_none() || repr.transaction_id != self.xid {
            return;
        }

        match (&self.exchange, repr.msg_type) {
            (ExchangeState::InformationRequesting(_), Dhcpv6MessageType::Reply)
                if target == Some(Mode::Stateless) =>
            {
                self.apply_max_rt_options(&repr);
                if top_status == Dhcpv6StatusCode::Success {
                    self.exchange = ExchangeState::StatelessBound {
                        refresh_at: compute_info_refresh_at(now, repr.info_refresh_time),
                    };
                    self.demote_retiring();
                    (self.ia, self.pending_ia) = (None, None);
                    self.owner = ConfigOwner::Stateless {
                        stale_until: None,
                        acquired_at: now,
                    };
                    self.emit_event(Event::Configured(Config {
                        address: None,
                        dns_servers: repr.dns_servers_slice().to_vec(),
                        server_id,
                    }));
                }
            }
            (ExchangeState::Soliciting { .. }, Dhcpv6MessageType::Advertise)
                if target == Some(Mode::Stateful) =>
            {
                let ExchangeState::Soliciting {
                    offers,
                    sol_max_rt,
                    inf_max_rt,
                    ..
                } = &mut self.exchange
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
            (ExchangeState::Declining { server_id: sid, .. }, Dhcpv6MessageType::Reply)
                if target == Some(Mode::Stateful) && server_id == *sid =>
            {
                self.apply_max_rt_options(&repr);
                self.finish_decline(cx, now);
            }
            (ExchangeState::Requesting { server_id: sid, .. }, Dhcpv6MessageType::Reply)
                if target == Some(Mode::Stateful) && server_id == *sid =>
            {
                self.handle_stateful_reply(cx, now, &repr, &pkt, server_id, iaid);
            }
            (ExchangeState::Renewing { rebinding, .. }, Dhcpv6MessageType::Reply)
                if target == Some(Mode::Stateful)
                    && (*rebinding
                        || self
                            .ia
                            .as_ref()
                            .is_some_and(|ia| ia.meta.server_id == server_id)) =>
            {
                self.handle_stateful_reply(cx, now, &repr, &pkt, server_id, iaid);
            }
            _ => {}
        }
    }

    fn withdraw_marked_tracked(
        &mut self,
        cx: &mut Context,
        tracked: &[Option<Ipv6Address>; MAX_IA_LEASES],
        updates: &[Dhcpv6CurrentAddrUpdate; MAX_IA_LEASES],
    ) -> bool {
        self.retain_leases(cx, |l| {
            !tracked
                .iter()
                .zip(updates)
                .any(|(&a, &u)| a == Some(l.addr) && u == Dhcpv6CurrentAddrUpdate::Withdrawn)
        })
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
        let is_requesting = matches!(self.exchange, ExchangeState::Requesting { .. });
        let keep_addr = match &self.exchange {
            ExchangeState::Requesting { offered_addr, .. } => Some(*offered_addr),
            _ => self.owner_addr(),
        };
        let tracked = core::array::from_fn(|i| self.leases[i].map(|l| l.addr));
        let Ok(ia_na) =
            pkt.scan_ia_na_tracked::<MAX_IA_LEASES, MAX_IA_LEASES>(iaid, &tracked, keep_addr)
        else {
            return;
        };

        let status_is =
            |code| top_status == code || ia_na.as_ref().is_some_and(|ia| ia.status == code);
        let (not_on_link, no_binding) = (
            status_is(Dhcpv6StatusCode::NotOnLink),
            status_is(Dhcpv6StatusCode::NoBinding),
        );

        if !is_requesting {
            // RFC 9915 §18.2.10.1: NoBinding during Renew/Rebind triggers Request.
            if no_binding || not_on_link {
                let req_addr = self
                    .owner_addr()
                    .or_else(|| self.active_leases().next().map(|l| l.addr));
                self.withdraw_all_leases(cx);
                self.deconfigure();
                match (no_binding, req_addr) {
                    (true, Some(addr)) => {
                        self.exchange = ExchangeState::requesting(now, server_id, addr, None)
                    }
                    _ => self.restart(cx, now),
                }
                return;
            }
            if top_status != Dhcpv6StatusCode::Success {
                return;
            }
        } else {
            if not_on_link {
                self.withdraw_all_leases(cx);
                self.reconcile_config(cx, now, false, None);
            } else if let Some(ia) = &ia_na
                && self.withdraw_marked_tracked(cx, &tracked, &ia.tracked)
            {
                self.reconcile_config(cx, now, false, None);
            }
            if top_status != Dhcpv6StatusCode::Success {
                self.fallback_or_restart(cx, now);
                return;
            }
        }

        let Some(ia_na) = ia_na else { return };
        if ia_na.status != Dhcpv6StatusCode::Success {
            if self.withdraw_marked_tracked(cx, &tracked, &ia_na.tracked) {
                self.reconcile_config(cx, now, false, None);
            }
            if is_requesting {
                self.fallback_or_restart(cx, now);
            } else if self.active_leases().next().is_none() {
                self.restart(cx, now);
            }
            return;
        }

        let has_usable = ia_na.new_addrs_len > 0
            || ia_na
                .tracked
                .iter()
                .any(|u| matches!(u, Dhcpv6CurrentAddrUpdate::Updated(_)));
        let has_withdrawn = ia_na.tracked.contains(&Dhcpv6CurrentAddrUpdate::Withdrawn);
        if !has_usable && !has_withdrawn {
            if is_requesting {
                self.fallback_or_restart(cx, now);
            }
            return;
        }

        self.reply_gen = self.reply_gen.wrapping_add(1);
        let reply_gen = self.reply_gen;
        let mut updated_retiring_owner = false;

        // 1. Apply withdrawals and lifetime updates to tracked leases first;
        //    omitted unexpired leases keep their existing lifetimes and generation.
        for (i, (&update, &wire_order)) in
            ia_na.tracked.iter().zip(&ia_na.tracked_order).enumerate()
        {
            let Some(lease) = &mut self.leases[i] else {
                continue;
            };
            let addr = lease.addr;
            let keep = match update {
                Dhcpv6CurrentAddrUpdate::Withdrawn => false,
                Dhcpv6CurrentAddrUpdate::Updated(ia_addr) => {
                    let pref = deadline_from_secs(now, ia_addr.preferred_lifetime);
                    let exp = deadline_from_secs(now, ia_addr.valid_lifetime);
                    let dad = cx.ipv6_dad_state(addr);
                    if exp.is_none_or(|e| e > now) && dad != Ipv6DadState::Unconfigured {
                        (lease.preferred_until, lease.expires_at) = (pref, exp);
                        (lease.reply_gen, lease.wire_order) = (reply_gen, wire_order);
                        lease.acquired_at = now;
                        lease.assigned = dad == Ipv6DadState::Assigned;
                        if !lease.is_active()
                            && (ia_addr.preferred_lifetime > 0 || ia_na.new_addrs_len == 0)
                        {
                            lease.role = LeaseRole::Active;
                        }
                        updated_retiring_owner |= lease.role == LeaseRole::RetiringOwner;
                        if !lease.assigned {
                            cx.add_autoconf_ipv6_cidr(
                                AutoconfSource::Dhcpv6,
                                Ipv6Cidr::new(addr, 128),
                                pref,
                            );
                        }
                        true
                    } else {
                        false
                    }
                }
                Dhcpv6CurrentAddrUpdate::Omitted => {
                    lease.expires_at.is_none_or(|e| e > now)
                        && cx.ipv6_dad_state(addr) != Ipv6DadState::Unconfigured
                }
            };
            if !keep {
                self.leases[i] = None;
                cx.remove_autoconf_ipv6_addr(AutoconfSource::Dhcpv6, addr);
            }
        }
        self.compact_leases();

        // 2. Admit all new usable addresses (up to MAX_IA_LEASES), evicting only
        //    lower-ranked non-owner leases when the lease table or Ipv6Dad is full.
        let new_count = usize::from(ia_na.new_addrs_len).min(MAX_IA_LEASES);
        for &(ia_addr, wire_order) in &ia_na.new_addrs[..new_count] {
            let pref = deadline_from_secs(now, ia_addr.preferred_lifetime);
            let mut new_lease = IaLease {
                addr: ia_addr.addr,
                acquired_at: now,
                preferred_until: pref,
                expires_at: deadline_from_secs(now, ia_addr.valid_lifetime),
                reply_gen,
                wire_order,
                assigned: false,
                role: LeaseRole::Active,
            };
            if self.leases.iter().all(Option::is_some)
                && !self.evict_for_incoming(cx, now, &new_lease)
            {
                continue;
            }
            let cidr = Ipv6Cidr::new(ia_addr.addr, 128);
            let mut added = cx
                .add_autoconf_ipv6_cidr(AutoconfSource::Dhcpv6, cidr, pref)
                .0;
            while !added
                && cx.ipv6_dad_state(ia_addr.addr) != Ipv6DadState::Duplicate
                && self.evict_for_incoming(cx, now, &new_lease)
            {
                added = cx
                    .add_autoconf_ipv6_cidr(AutoconfSource::Dhcpv6, cidr, pref)
                    .0;
            }
            let dad = cx.ipv6_dad_state(ia_addr.addr);
            if (!added && dad != Ipv6DadState::Duplicate) || dad == Ipv6DadState::Unconfigured {
                continue;
            }
            new_lease.assigned = dad == Ipv6DadState::Assigned;
            if let Some(slot) = self.leases.iter_mut().find(|s| s.is_none()) {
                *slot = Some(new_lease);
            }
        }

        // 3. Apply per-IA metadata immediately when an active lease from this Reply
        //    is Assigned (or a Renew/Rebind withdrawal leaves surviving assigned leases);
        //    otherwise defer until DAD completes.
        let reply_meta = IaReplyMeta {
            reply_gen,
            server_id,
            dns_servers: repr.dns_servers_slice().to_vec(),
            t1: ia_na.t1,
            t2: ia_na.t2,
            received_at: now,
        };
        let force_retiring =
            updated_retiring_owner && !matches!(self.owner, ConfigOwner::Stateless { .. });
        if force_retiring {
            self.ia = Some(IaMetadata {
                meta: reply_meta.clone(),
                renew_at: None,
                rebind_at: None,
            });
        }
        if self.active_leases().any(|l| l.reply_gen == reply_gen) {
            self.pending_ia = Some(reply_meta);
            self.exchange = ExchangeState::Idle;
            self.reconcile_config(cx, now, force_retiring, None);
        } else if !is_requesting && has_withdrawn && self.active_leases().any(|l| l.assigned) {
            let (renew_at, rebind_at) = self.compute_ia_timers(now, ia_na.t1, ia_na.t2);
            self.ia = Some(IaMetadata {
                meta: reply_meta,
                renew_at,
                rebind_at,
            });
            self.pending_ia = None;
            self.exchange = ExchangeState::Idle;
            self.reconcile_config(cx, now, true, None);
        } else {
            self.reconcile_config(cx, now, force_retiring, None);
            if is_requesting {
                if has_usable {
                    self.restart(cx, now);
                } else {
                    self.fallback_or_restart(cx, now);
                }
            } else if self.active_leases().next().is_none() {
                self.restart(cx, now);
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

        match (&self.exchange, target) {
            (ExchangeState::Idle, Some(Mode::Stateless)) => {
                self.exchange =
                    ExchangeState::InformationRequesting(Exchange::new(now, INF_TIMEOUT));
            }
            (
                ExchangeState::StatelessBound {
                    refresh_at: Some(at),
                },
                Some(Mode::Stateless),
            ) if now >= *at => {
                self.exchange =
                    ExchangeState::InformationRequesting(Exchange::new(now, INF_TIMEOUT));
            }
            (ExchangeState::Idle, Some(Mode::Stateful)) => {
                if self.active_leases().next().is_none() {
                    self.exchange = ExchangeState::soliciting(now);
                } else if self
                    .active_leases()
                    .any(|l| !l.assigned && cx.ipv6_dad_state(l.addr) == Ipv6DadState::Duplicate)
                {
                    self.start_decline(cx, now);
                } else if !self.active_leases().any(|l| !l.assigned)
                    && let Some(ia) = &self.ia
                {
                    if ia.rebind_at.is_some_and(|t2| now >= t2) {
                        self.exchange = ExchangeState::Renewing {
                            rebinding: true,
                            exchange: Exchange::new(now, REB_TIMEOUT),
                        };
                    } else if ia.renew_at.is_some_and(|t1| now >= t1) {
                        self.exchange = ExchangeState::Renewing {
                            rebinding: false,
                            exchange: Exchange::new(now, REN_TIMEOUT),
                        };
                    }
                }
            }
            (
                ExchangeState::Soliciting {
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
                self.exchange = ExchangeState::requesting(now, best.server_id, best.addr, fallback);
            }
            (
                ExchangeState::Renewing {
                    rebinding: false, ..
                },
                Some(Mode::Stateful),
            ) if self
                .ia
                .as_ref()
                .is_some_and(|ia| ia.rebind_at.is_some_and(|t2| now >= t2)) =>
            {
                self.exchange = ExchangeState::Renewing {
                    rebinding: true,
                    exchange: Exchange::new(now, REB_TIMEOUT),
                };
            }
            _ => {}
        }

        match &self.exchange {
            ExchangeState::Requesting { exchange, .. }
                if now >= exchange.retry_at && exchange.transmissions >= REQ_MAX_RC =>
            {
                self.fallback_or_restart(cx, now);
                return Ok(true);
            }
            ExchangeState::Declining { exchange, .. }
                if now >= exchange.retry_at && exchange.transmissions >= DEC_MAX_RC =>
            {
                self.finish_decline(cx, now);
                return Ok(true);
            }
            _ => {}
        }

        let duid = Dhcpv6Duid::ll_ethernet(mac);
        let iaid = u32::from_be_bytes(mac.as_bytes()[2..6].try_into().unwrap());
        let latest_exp = self.latest_active_expiry();
        let owner_addr = self.owner_addr();
        let mut withdraw_declined = [None; MAX_IA_LEASES];

        let (msg_type, server_id, ia_na, oro, ex, max_rt, cap) = match &mut self.exchange {
            ExchangeState::InformationRequesting(ex) => (
                Dhcpv6MessageType::InformationRequest,
                None,
                None,
                STATELESS_ORO,
                ex,
                self.inf_max_rt,
                None,
            ),
            ExchangeState::Soliciting { exchange: ex, .. } => (
                Dhcpv6MessageType::Solicit,
                None,
                Some(ia_na_opt(iaid, [])),
                STATEFUL_ORO,
                ex,
                self.sol_max_rt,
                None,
            ),
            ExchangeState::Requesting {
                exchange,
                server_id,
                offered_addr,
                ..
            } => (
                Dhcpv6MessageType::Request,
                Some(*server_id),
                Some(ia_na_opt(iaid, [*offered_addr])),
                STATEFUL_ORO,
                exchange,
                REQ_MAX_RT,
                None,
            ),
            ExchangeState::Declining {
                exchange,
                server_id,
                addrs,
            } => {
                if exchange.started_at.is_none() {
                    withdraw_declined = *addrs;
                }
                (
                    Dhcpv6MessageType::Decline,
                    Some(*server_id),
                    Some(ia_na_opt(iaid, addrs.iter().flatten().copied())),
                    &[][..],
                    exchange,
                    Duration::ZERO,
                    None,
                )
            }
            ExchangeState::Renewing {
                exchange,
                rebinding,
            } => {
                // RFC 9915 §18.2.4 & §18.2.5: include all assigned active IA_NA addresses
                // (owner first); Rebind omits Server Identifier and continues until last expiry.
                let active_owner = owner_addr.filter(|&a| {
                    self.leases
                        .iter()
                        .flatten()
                        .any(|l| l.addr == a && l.is_active() && l.assigned)
                });
                let ia_opt = ia_na_opt(
                    iaid,
                    active_owner.into_iter().chain(
                        self.leases
                            .iter()
                            .flatten()
                            .filter(|l| l.is_active() && l.assigned && Some(l.addr) != active_owner)
                            .map(|l| l.addr),
                    ),
                );
                if ia_opt.addrs_len == 0 {
                    return Ok(false);
                }
                let ia = self.ia.as_ref().expect("Renewing requires IA metadata");
                let (mt, sid, max_rt, cap) = if *rebinding {
                    (Dhcpv6MessageType::Rebind, None, REB_MAX_RT, latest_exp)
                } else {
                    (
                        Dhcpv6MessageType::Renew,
                        Some(ia.meta.server_id),
                        REN_MAX_RT,
                        earlier_instant(ia.rebind_at, latest_exp),
                    )
                };
                (mt, sid, Some(ia_opt), STATEFUL_ORO, exchange, max_rt, cap)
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
        emit(cx, (ip, udp, repr))?;

        self.xid = xid;
        ex.on_sent(
            cx.rand(),
            now,
            msg_type == Dhcpv6MessageType::Solicit,
            max_rt,
            cap,
        );
        for dup in withdraw_declined.into_iter().flatten() {
            cx.remove_autoconf_ipv6_addr(AutoconfSource::Dhcpv6, dup);
        }
        Ok(true)
    }
}
