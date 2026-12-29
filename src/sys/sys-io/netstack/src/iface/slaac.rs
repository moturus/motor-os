#![deny(missing_docs)]
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::num::NonZeroU8;

use crate::config::IFACE_MAX_PREFIX_COUNT;
use crate::time::{Duration, Instant, earlier_instant};
use crate::wire::{
    Ipv6Address, Ipv6Cidr, NdiscPrefixInfoFlags, NdiscPrefixInformation, NdiscRouterFlags,
    ipv6::AddressExt,
};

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
/// RFC 4862 § 5.5.3(e): minimum valid-lifetime clamp when shortening an active SLAAC prefix.
const MIN_VALID_LIFETIME: Duration = Duration::from_secs(2 * 3600);
const IPV6_DEFAULT: Ipv6Cidr = Ipv6Cidr::new(Ipv6Address::UNSPECIFIED, 0);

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
pub(crate) struct PrefixInfo {
    /// Expiry instant, or `None` for an RFC 4861 § 4.6.2 infinite valid lifetime.
    valid_until: Option<Instant>,
    /// Deprecation instant, or `None` for an infinite preferred lifetime.
    preferred_until: Option<Instant>,
}

fn lifetime_deadline(lifetime: Duration, now: Instant) -> Option<Instant> {
    if lifetime >= INFINITE_PREFIX_LIFETIME {
        None
    } else {
        Some(now.saturating_add(lifetime))
    }
}

fn is_valid_prefix_addr(masked: Ipv6Address) -> bool {
    !masked.is_unicast_link_local()
        && !masked.is_multicast()
        && !masked.is_unspecified()
        && !masked.is_loopback()
}

impl PrefixInfo {
    /// Derive the prefix information from the neighbor discovery option.
    pub(crate) fn from_prefix(prefix: &NdiscPrefixInformation, now: Instant) -> Self {
        Self {
            valid_until: lifetime_deadline(prefix.valid_lifetime, now),
            preferred_until: lifetime_deadline(prefix.preferred_lifetime, now),
        }
    }

    /// Get whether the prefix is still valid.
    pub(crate) fn is_valid(&self, now: Instant) -> bool {
        self.valid_until.is_none_or(|until| until > now)
    }

    /// Deprecation instant, or `None` for an infinite preferred lifetime.
    pub(crate) fn preferred_until(&self) -> Option<Instant> {
        self.preferred_until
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
    /// Set of `A=1` SLAAC prefixes received, bounded by `IFACE_MAX_PREFIX_COUNT`.
    prefix: BTreeMap<Ipv6Cidr, PrefixInfo>,
    /// Set of `L=1` on-link prefixes received, bounded by `IFACE_MAX_PREFIX_COUNT`.
    on_link: BTreeMap<Ipv6Cidr, Option<Instant>>,
    /// Set of routes received, bounded by `SLAAC_MAX_ROUTE_COUNT`.
    routes: Vec<Route>,
    /// Latest Router Advertisement `M`/`O` flags.
    router_flags: NdiscRouterFlags,
    /// Router solicitation progress, orthogonal to learned prefix/route maintenance.
    solicitation: SolicitationState,
    /// Signal for address and route updates.
    sync_required: bool,
    /// Signal that RA `M`/`O` flags or `L=1` on-link prefixes changed since last sync.
    meta_changed: bool,
    /// Signal that `L=1` on-link prefixes changed since last sync.
    on_link_changed: bool,
}

impl Slaac {
    pub(super) fn new() -> Self {
        Self {
            prefix: BTreeMap::new(),
            on_link: BTreeMap::new(),
            routes: Vec::new(),
            router_flags: NdiscRouterFlags::empty(),
            solicitation: SolicitationState::Initial,
            sync_required: false,
            meta_changed: false,
            on_link_changed: false,
        }
    }

    /// Get whether router advertisement information is updated.
    ///
    /// This flags whether new prefixes or routes have been received, or current prefixes and
    /// routes have been explicitly invalidated.
    pub(crate) fn has_ra_update(&self) -> bool {
        self.sync_required
    }

    /// Get a reference to the map of `A=1` prefixes stored.
    pub(crate) fn prefix(&self) -> &BTreeMap<Ipv6Cidr, PrefixInfo> {
        &self.prefix
    }

    /// Get a reference to the set of routes stored.
    pub(crate) fn routes(&self) -> &[Route] {
        &self.routes
    }

    /// Get the latest RA `M`/`O` flags observed on the interface.
    pub(crate) fn router_flags(&self) -> NdiscRouterFlags {
        self.router_flags
    }

    /// Iterate currently valid `L=1` on-link prefixes.
    pub(crate) fn on_link_prefixes(&self, now: Instant) -> impl Iterator<Item = Ipv6Cidr> + '_ {
        self.on_link
            .iter()
            .filter(move |(_, until)| until.is_none_or(|t| t > now))
            .map(|(cidr, _)| *cidr)
    }

    /// Query whether `addr` falls inside a currently valid `L=1` on-link prefix.
    pub(crate) fn is_on_link(&self, addr: Ipv6Address, now: Instant) -> bool {
        self.on_link_prefixes(now)
            .any(|cidr| cidr.contains_addr(&addr))
    }

    /// Query whether `prefix` is currently an active `L=1` on-link prefix.
    pub(crate) fn has_on_link_prefix(&self, prefix: &Ipv6Cidr, now: Instant) -> bool {
        self.on_link
            .get(prefix)
            .is_some_and(|until| until.is_none_or(|t| t > now))
    }

    /// Get whether RA flags or on-link prefixes changed (or expired) since last sync.
    pub(crate) fn has_meta_change(&self, now: Instant) -> bool {
        self.meta_changed || self.on_link_expire_sync_required(now)
    }

    /// Get whether active `L=1` on-link prefixes changed (or expired) since last sync.
    pub(crate) fn has_on_link_change(&self, now: Instant) -> bool {
        self.on_link_changed || self.on_link_expire_sync_required(now)
    }

    fn add_route(&mut self, cidr: &Ipv6Cidr, router: &Ipv6Address, valid_until: Instant) {
        if let Some(route) = self.routes.iter_mut().find(|r| r.same_route(cidr, router)) {
            route.valid_until = valid_until;
        } else if self.routes.len() < SLAAC_MAX_ROUTE_COUNT {
            self.routes.push(Route {
                cidr: *cidr,
                via_router: *router,
                valid_until,
            });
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

    fn process_on_link(&mut self, prefix: NdiscPrefixInformation, now: Instant) {
        // RFC 4861 § 6.3.4: L=1 on-link prefix processing accepts 1..=128 unicast prefixes.
        if !prefix.flags.contains(NdiscPrefixInfoFlags::ON_LINK)
            || prefix.prefix_len == 0
            || prefix.prefix_len > 128
        {
            return;
        }
        let masked = Ipv6Address::from_octets(prefix.prefix.mask(prefix.prefix_len));
        if !is_valid_prefix_addr(masked) {
            return;
        }
        let cidr = Ipv6Cidr::new(masked, prefix.prefix_len);
        if prefix.valid_lifetime > Duration::ZERO {
            let valid_until = lifetime_deadline(prefix.valid_lifetime, now);
            if let Some(slot) = self.on_link.get_mut(&cidr) {
                let was_valid = slot.is_none_or(|t| t > now);
                *slot = valid_until;
                if !was_valid {
                    self.sync_required = true;
                    self.meta_changed = true;
                    self.on_link_changed = true;
                }
            } else if self.on_link.len() < IFACE_MAX_PREFIX_COUNT {
                self.on_link.insert(cidr, valid_until);
                self.sync_required = true;
                self.meta_changed = true;
                self.on_link_changed = true;
            }
        } else if let Some(slot) = self.on_link.get_mut(&cidr) {
            let was_valid = slot.is_none_or(|t| t > now);
            *slot = Some(now);
            if was_valid {
                self.sync_required = true;
                self.meta_changed = true;
                self.on_link_changed = true;
            }
        }
    }

    fn process_prefix(&mut self, prefix: NdiscPrefixInformation, now: Instant) {
        // RFC 4862 § 5.5.3(a)-(c): EUI-64 autoconfiguration requires A=1, /64, preferred <= valid.
        if !prefix.is_valid_prefix_info() || prefix.prefix_len != 64 {
            return;
        }

        let masked = Ipv6Address::from_octets(prefix.prefix.mask(prefix.prefix_len));
        if !is_valid_prefix_addr(masked) {
            return;
        }

        let cidr = Ipv6Cidr::new(masked, prefix.prefix_len);

        if let Some(slot) = self.prefix.get_mut(&cidr)
            && slot.is_valid(now)
        {
            // RFC 4862 § 5.5.3(e): reset preferred lifetime immediately, and apply the two-hour
            // rule when shortening the valid lifetime of an active SLAAC entry.
            let next_preferred = lifetime_deadline(prefix.preferred_lifetime, now);
            let adv_until = lifetime_deadline(prefix.valid_lifetime, now);
            let two_hours = now.saturating_add(MIN_VALID_LIFETIME);
            let next_valid = if prefix.valid_lifetime > MIN_VALID_LIFETIME
                || matches!((adv_until, slot.valid_until), (Some(adv), Some(cur)) if adv > cur)
            {
                adv_until
            } else if slot.valid_until.is_none_or(|cur| cur > two_hours) {
                Some(two_hours)
            } else {
                slot.valid_until
            };

            if slot.preferred_until != next_preferred || slot.valid_until != next_valid {
                slot.preferred_until = next_preferred;
                slot.valid_until = next_valid;
                self.sync_required = true;
            }
            return;
        }

        // RFC 4862 § 5.5.3(d): ignore zero valid lifetime for unconfigured/expired prefixes.
        if prefix.valid_lifetime == Duration::ZERO {
            return;
        }
        let prefix_info = PrefixInfo::from_prefix(&prefix, now);
        if let Some(slot) = self.prefix.get_mut(&cidr) {
            *slot = prefix_info;
            self.sync_required = true;
        } else if self.prefix.len() < IFACE_MAX_PREFIX_COUNT {
            self.prefix.insert(cidr, prefix_info);
            self.sync_required = true;
        }
    }

    /// Process a router advertisement's information.
    pub(super) fn process_advertisement(
        &mut self,
        source: &Ipv6Address,
        flags: NdiscRouterFlags,
        router_lifetime: Duration, // default route lifetime
        prefixes: &[Option<NdiscPrefixInformation>], // prefix info options
        now: Instant,
    ) {
        let next_flags = flags & (NdiscRouterFlags::MANAGED | NdiscRouterFlags::OTHER);
        if self.router_flags != next_flags {
            self.router_flags = next_flags;
            self.sync_required = true;
            self.meta_changed = true;
        }

        for prefix in prefixes.iter().flatten().copied() {
            self.process_on_link(prefix, now);
            self.process_prefix(prefix, now);
        }

        if router_lifetime > Duration::ZERO {
            self.add_route(&IPV6_DEFAULT, source, now.saturating_add(router_lifetime));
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

    fn on_link_expire_sync_required(&self, now: Instant) -> bool {
        self.on_link.values().any(|u| u.is_some_and(|t| t <= now))
    }

    fn route_expire_sync_required(&self, now: Instant) -> bool {
        self.routes.iter().any(|r| !r.is_valid(now))
    }

    /// Get whether route and prefix information must be synchronized with the interface.
    pub(crate) fn sync_required(&self, now: Instant) -> bool {
        self.has_ra_update()
            || self.prefix_expire_sync_required(now)
            || self.on_link_expire_sync_required(now)
            || self.route_expire_sync_required(now)
    }

    /// Remove expired routes and prefixes.
    pub(crate) fn update_slaac_state(&mut self, now: Instant) {
        self.prefix.retain(|_, info| info.is_valid(now));
        self.on_link.retain(|_, u| u.is_none_or(|t| t > now));
        self.routes.retain(|r| r.is_valid(now));
        self.sync_required = false;
        self.meta_changed = false;
        self.on_link_changed = false;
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
                next_at: now.saturating_add(RTR_SOLICITATION_INTERVAL),
            },
            SolicitationState::Retrying { remaining, next_at } if next_at <= now => {
                match NonZeroU8::new(remaining.get() - 1) {
                    Some(remaining) => SolicitationState::Retrying {
                        remaining,
                        next_at: now.saturating_add(RTR_SOLICITATION_INTERVAL),
                    },
                    None => SolicitationState::Done,
                }
            }
            state => state,
        };
    }

    /// Get the next non-TX SLAAC maintenance deadline (sync or prefix/route expiry).
    pub(crate) fn maintenance_poll_at(&self, now: Instant) -> Option<Instant> {
        if self.sync_required(now) {
            return Some(now);
        }

        self.prefix
            .values()
            .filter_map(|info| info.valid_until)
            .chain(self.on_link.values().filter_map(|&u| u))
            .chain(self.routes.iter().map(|r| r.valid_until))
            .min()
    }

    /// Get the next time the SLAAC state must be polled for updates.
    pub(crate) fn poll_at(&self, now: Instant) -> Option<Instant> {
        let rs_at = match self.solicitation {
            SolicitationState::Initial => Some(now),
            SolicitationState::Retrying { next_at, .. } => Some(next_at),
            SolicitationState::Done => None,
        };

        earlier_instant(rs_at, self.maintenance_poll_at(now))
    }
}
