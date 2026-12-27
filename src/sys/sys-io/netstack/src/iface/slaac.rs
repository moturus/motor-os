#![deny(missing_docs)]
use core::num::NonZeroU8;

use heapless::{LinearMap, Vec};

use crate::config::IFACE_MAX_PREFIX_COUNT;
use crate::time::{Duration, Instant};
use crate::wire::NdiscPrefixInfoFlags;
use crate::wire::{Ipv6Address, Ipv6Cidr, NdiscPrefixInformation, ipv6::AddressExt};

/// RA-learned routes are network-driven state -- any router on the segment
/// mints them -- so unlike the interface's operator-written route table this
/// one keeps a fixed bound; the surplus is dropped.
const SLAAC_MAX_ROUTE_COUNT: usize = 8;

const MAX_RTR_SOLICITATIONS: u8 = 3;
const INITIAL_RETRY_SOLICITATIONS: NonZeroU8 =
    NonZeroU8::new(MAX_RTR_SOLICITATIONS - 1).expect("MAX_RTR_SOLICITATIONS must exceed 1");
const RTR_SOLICITATION_INTERVAL: Duration = Duration::from_secs(4);
/// RFC 4861 § 4.6.2: `0xffff_ffff` seconds in a Prefix Information valid lifetime means infinity.
const INFINITE_PREFIX_LIFETIME: Duration = Duration::from_secs(u32::MAX as u64);
const IPV6_DEFAULT: Ipv6Cidr = Ipv6Cidr::new(Ipv6Address::UNSPECIFIED, 0);

/// Return the earlier of two optional deadlines, ignoring `None`.
pub(crate) fn earlier_instant(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

fn saturating_add(instant: Instant, duration: Duration) -> Instant {
    let delta = i64::try_from(duration.total_micros()).unwrap_or(i64::MAX);
    Instant::from_micros(instant.total_micros().saturating_add(delta))
}

/// Router solicitation state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SolicitationState {
    /// No solicitation sent yet; the first RS is due immediately.
    Initial,
    /// At least one RS has been sent; `remaining` (> 0) solicitations remain,
    /// with the next due at `next_at`.
    Retrying {
        remaining: NonZeroU8,
        next_at: Instant,
    },
    /// Solicitation complete (either a default-router RA arrived or all RSes were sent).
    Done,
}

/// A prefix of addresses received via router advertisements.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Route {
    /// IPv6 CIDR to route.
    pub cidr: Ipv6Cidr,
    /// Router, origin of the advertisement.
    pub via_router: Ipv6Address,
    /// Valid lifetime of the route.
    pub valid_until: Instant,
}

/// Info associated with a prefix.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(crate) struct PrefixInfo {
    /// Expiry instant, or `None` for an RFC 4861 § 4.6.2 infinite valid lifetime.
    valid_until: Option<Instant>,
}

impl PrefixInfo {
    /// Derive the prefix information from the neighbor discovery option.
    pub(crate) fn from_prefix(prefix: &NdiscPrefixInformation, now: Instant) -> Self {
        let valid_until = if prefix.valid_lifetime >= INFINITE_PREFIX_LIFETIME {
            None
        } else {
            Some(saturating_add(now, prefix.valid_lifetime))
        };
        Self { valid_until }
    }

    /// Get whether the prefix is still valid.
    pub(crate) fn is_valid(&self, now: Instant) -> bool {
        self.valid_until.is_none_or(|until| until > now)
    }
}

impl Route {
    /// Compare this route based on the prefix and the next hop router.
    pub fn same_route(&self, cidr: &Ipv6Cidr, via_router: &Ipv6Address) -> bool {
        self.cidr == *cidr && self.via_router == *via_router
    }

    /// Get whether the route is still valid.
    pub fn is_valid(&self, now: Instant) -> bool {
        self.valid_until > now
    }
}

/// SLAAC runtime state.
///
/// Tracks router solicitations and collects information from all received
/// router advertisements.
///
/// State must be synchronized with the IP addresses and routes in the `Interface`.
#[derive(Debug)]
pub struct Slaac {
    /// Set of prefixes received.
    prefix: LinearMap<Ipv6Cidr, PrefixInfo, IFACE_MAX_PREFIX_COUNT>,
    /// Set of routes received.
    routes: Vec<Route, SLAAC_MAX_ROUTE_COUNT>,
    /// Router solicitation progress, orthogonal to learned prefix/route maintenance.
    solicitation: SolicitationState,
    /// Signal for address and route updates.
    sync_required: bool,
}

impl Slaac {
    pub(super) fn new() -> Self {
        Self {
            prefix: LinearMap::new(),
            routes: Vec::new(),
            solicitation: SolicitationState::Initial,
            sync_required: false,
        }
    }

    /// Get whether router advertisement information is updated.
    ///
    /// This flags whether new prefixes or routes have been received, or current prefixes and
    /// routes have been explicitly invalidated.
    pub(crate) fn has_ra_update(&self) -> bool {
        self.sync_required
    }

    /// Get a reference to the map of prefixes stored.
    pub(crate) fn prefix(&self) -> &LinearMap<Ipv6Cidr, PrefixInfo, IFACE_MAX_PREFIX_COUNT> {
        &self.prefix
    }

    /// Get a reference to the set of routes stored.
    pub(crate) fn routes(&self) -> &Vec<Route, SLAAC_MAX_ROUTE_COUNT> {
        &self.routes
    }

    fn add_prefix(&mut self, cidr: &Ipv6Cidr, prefix: &NdiscPrefixInformation, now: Instant) {
        let prefix_info = PrefixInfo::from_prefix(prefix, now);
        if let Ok(old_info) = self.prefix.insert(*cidr, prefix_info)
            && old_info.is_none()
        {
            self.sync_required = true;
        }
    }

    fn expire_prefix(&mut self, cidr: &Ipv6Cidr, now: Instant) {
        if let Some(info) = self.prefix.get_mut(cidr) {
            info.valid_until = Some(now);
            self.sync_required = true;
        }
    }

    fn add_route(&mut self, cidr: &Ipv6Cidr, router: &Ipv6Address, valid_until: Instant) {
        if let Some(route) = self.routes.iter_mut().find(|r| r.same_route(cidr, router)) {
            route.valid_until = valid_until;
        } else if self
            .routes
            .push(Route {
                cidr: *cidr,
                via_router: *router,
                valid_until,
            })
            .is_ok()
        {
            self.sync_required = true;
        }
    }

    fn expire_route(&mut self, cidr: &Ipv6Cidr, via_router: &Ipv6Address, now: Instant) {
        for route in self.routes.iter_mut() {
            if route.same_route(cidr, via_router) {
                route.valid_until = now;
                self.sync_required = true;
            }
        }
    }

    fn process_prefix(&mut self, prefix: NdiscPrefixInformation, now: Instant) {
        // RFC 4862 § 5.5.3: EUI-64 autoconfiguration requires a /64 unicast prefix.
        if !prefix.flags.contains(NdiscPrefixInfoFlags::ADDRCONF) || prefix.prefix_len != 64 {
            return;
        }

        let masked = Ipv6Address::from_octets(prefix.prefix.mask(prefix.prefix_len));
        if masked.is_link_local() || masked.is_multicast() || masked.is_unspecified() {
            return;
        }

        let cidr = Ipv6Cidr::new(masked, prefix.prefix_len);

        if prefix.valid_lifetime > Duration::ZERO {
            self.add_prefix(&cidr, &prefix, now);
        } else {
            self.expire_prefix(&cidr, now);
        }
    }

    /// Process a router advertisement's information.
    pub(super) fn process_advertisement(
        &mut self,
        source: &Ipv6Address,
        router_lifetime: Duration,              // default route lifetime
        prefix: Option<NdiscPrefixInformation>, // prefix info
        now: Instant,
    ) {
        if let Some(prefix) = prefix
            && prefix.is_valid_prefix_info()
        {
            self.process_prefix(prefix, now);
        }

        if router_lifetime > Duration::ZERO {
            self.add_route(&IPV6_DEFAULT, source, saturating_add(now, router_lifetime));
            // RFC 4861 § 6.3.7: stop soliciting once a valid RA with non-zero
            // Router Lifetime arrives after at least one RS has been sent.
            if matches!(self.solicitation, SolicitationState::Retrying { .. }) {
                self.solicitation = SolicitationState::Done;
            }
        } else {
            self.expire_route(&IPV6_DEFAULT, source, now);
        }
    }

    fn prefix_expire_sync_required(&self, now: Instant) -> bool {
        self.prefix.values().any(|info| !info.is_valid(now))
    }

    fn route_expire_sync_required(&self, now: Instant) -> bool {
        self.routes.iter().any(|r| !r.is_valid(now))
    }

    /// Get whether route and prefix information must be synchronized with the interface.
    pub(crate) fn sync_required(&self, now: Instant) -> bool {
        self.has_ra_update()
            || self.prefix_expire_sync_required(now)
            || self.route_expire_sync_required(now)
    }

    /// Remove expired routes and prefixes.
    pub(crate) fn update_slaac_state(&mut self, now: Instant) {
        let removals: Vec<Ipv6Cidr, IFACE_MAX_PREFIX_COUNT> = self
            .prefix
            .iter()
            .filter_map(|(cidr, info)| {
                if info.is_valid(now) {
                    None
                } else {
                    Some(*cidr)
                }
            })
            .collect();
        for cidr in removals.iter() {
            self.prefix.remove(cidr);
        }
        self.routes.retain(|r| r.is_valid(now));
        self.sync_required = false;
    }

    /// Get whether a router solicitation must be emitted.
    pub(crate) fn rs_required(&self, now: Instant) -> bool {
        match self.solicitation {
            SolicitationState::Initial => true,
            SolicitationState::Retrying { next_at, .. } => next_at <= now,
            SolicitationState::Done => false,
        }
    }

    /// Update router solicitation tracking state.
    ///
    /// Must be called after sending a router solicitation on the interface.
    pub(crate) fn rs_sent(&mut self, now: Instant) {
        self.solicitation = match self.solicitation {
            SolicitationState::Initial => SolicitationState::Retrying {
                remaining: INITIAL_RETRY_SOLICITATIONS,
                next_at: saturating_add(now, RTR_SOLICITATION_INTERVAL),
            },
            SolicitationState::Retrying { remaining, next_at } if next_at <= now => {
                match NonZeroU8::new(remaining.get() - 1) {
                    Some(remaining) => SolicitationState::Retrying {
                        remaining,
                        next_at: saturating_add(now, RTR_SOLICITATION_INTERVAL),
                    },
                    None => SolicitationState::Done,
                }
            }
            state => state,
        };
    }

    /// Get the next time the SLAAC state must be polled for updates.
    pub(crate) fn poll_at(&self, now: Instant) -> Option<Instant> {
        if self.sync_required(now) {
            return Some(now);
        }

        let rs_at = match self.solicitation {
            SolicitationState::Initial => Some(now),
            SolicitationState::Retrying { next_at, .. } => Some(next_at),
            SolicitationState::Done => None,
        };

        let expiry_at = self
            .prefix
            .values()
            .filter_map(|info| info.valid_until)
            .chain(self.routes.iter().map(|r| r.valid_until))
            .min();

        earlier_instant(rs_at, expiry_at)
    }
}
