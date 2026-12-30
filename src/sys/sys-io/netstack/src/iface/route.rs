use alloc::vec::Vec;

use crate::time::{Duration, Instant};
use crate::wire::{IpAddress, IpCidr};
#[cfg(feature = "proto-ipv4")]
use crate::wire::{Ipv4Address, Ipv4Cidr};
#[cfg(feature = "proto-ipv6")]
use crate::wire::{Ipv6Address, Ipv6Cidr};

/// A prefix routed through this interface, optionally via a router.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    pub cidr: IpCidr,
    /// `None` sends directly to the destination, for example on an IP device.
    pub via_router: Option<IpAddress>,
    /// `None` means "forever".
    pub preferred_until: Option<Instant>,
    /// `None` means "forever".
    pub expires_at: Option<Instant>,
}

#[cfg(feature = "proto-ipv4")]
const IPV4_DEFAULT: IpCidr = IpCidr::Ipv4(Ipv4Cidr::new(Ipv4Address::new(0, 0, 0, 0), 0));
#[cfg(feature = "proto-ipv6")]
const IPV6_DEFAULT: IpCidr =
    IpCidr::Ipv6(Ipv6Cidr::new(Ipv6Address::new(0, 0, 0, 0, 0, 0, 0, 0), 0));

const PMTU_CACHE_CAPACITY: usize = 64;
const PMTU_LIFETIME: Duration = Duration::from_secs(10 * 60);
#[cfg(feature = "proto-ipv4")]
const IPV4_MIN_PMTU: usize = 68;
#[cfg(feature = "proto-ipv4")]
const IPV4_PMTU_PLATEAUS: &[usize] = &[
    65_535, 32_000, 17_914, 8_166, 4_352, 2_002, 1_492, 1_006, 508, 296, 68,
];

#[derive(Debug)]
struct PmtuEntry {
    destination: IpAddress,
    mtu: usize,
    expires_at: Instant,
    updated_at: Instant,
}

#[derive(Debug)]
struct PmtuCache {
    entries: Vec<PmtuEntry>,
}

impl PmtuCache {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    fn expire(&mut self, timestamp: Instant) {
        self.entries.retain(|entry| timestamp < entry.expires_at);
    }

    #[inline]
    fn effective_mtu(
        &mut self,
        destination: IpAddress,
        interface_mtu: usize,
        timestamp: Instant,
    ) -> usize {
        if self.entries.is_empty() {
            return interface_mtu;
        }
        self.expire(timestamp);
        self.entries
            .iter()
            .find(|entry| entry.destination == destination)
            .map_or(interface_mtu, |entry| entry.mtu)
    }

    fn update(
        &mut self,
        destination: IpAddress,
        advertised_mtu: usize,
        quoted_packet_len: usize,
        interface_mtu: usize,
        timestamp: Instant,
    ) -> bool {
        self.expire(timestamp);

        let candidate = match destination {
            #[cfg(feature = "proto-ipv4")]
            IpAddress::Ipv4(_) if advertised_mtu == 0 => IPV4_PMTU_PLATEAUS
                .iter()
                .copied()
                .find(|mtu| *mtu < quoted_packet_len),
            #[cfg(feature = "proto-ipv4")]
            IpAddress::Ipv4(_) => Some(advertised_mtu.max(IPV4_MIN_PMTU)),
            #[cfg(feature = "proto-ipv6")]
            IpAddress::Ipv6(_) => Some(advertised_mtu.max(crate::wire::ipv6::MIN_MTU)),
        };
        let Some(candidate) = candidate else {
            return false;
        };

        let current = self
            .entries
            .iter()
            .find(|entry| entry.destination == destination)
            .map_or(interface_mtu, |entry| entry.mtu);
        if candidate >= current || candidate >= quoted_packet_len {
            return false;
        }

        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.destination == destination)
        {
            entry.mtu = candidate;
            entry.expires_at = timestamp + PMTU_LIFETIME;
            entry.updated_at = timestamp;
            return true;
        }

        if self.entries.len() == PMTU_CACHE_CAPACITY {
            let oldest = self
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, entry)| entry.updated_at)
                .map(|(index, _)| index)
                .unwrap();
            self.entries.swap_remove(oldest);
        }
        self.entries.push(PmtuEntry {
            destination,
            mtu: candidate,
            expires_at: timestamp + PMTU_LIFETIME,
            updated_at: timestamp,
        });
        true
    }

    fn clear(&mut self) {
        self.entries.clear();
    }
}

impl Route {
    /// Returns a route through this interface without a gateway or expiry.
    pub fn new_interface(cidr: IpCidr) -> Route {
        Route {
            cidr,
            via_router: None,
            preferred_until: None,
            expires_at: None,
        }
    }

    /// Returns a route to 0.0.0.0/0 via the `gateway`, with no expiry.
    #[cfg(feature = "proto-ipv4")]
    pub fn new_ipv4_gateway(gateway: Ipv4Address) -> Route {
        Route {
            cidr: IPV4_DEFAULT,
            via_router: Some(gateway.into()),
            preferred_until: None,
            expires_at: None,
        }
    }

    /// Returns a route to ::/0 via the `gateway`, with no expiry.
    #[cfg(feature = "proto-ipv6")]
    pub fn new_ipv6_gateway(gateway: Ipv6Address) -> Route {
        Route {
            cidr: IPV6_DEFAULT,
            via_router: Some(gateway.into()),
            preferred_until: None,
            expires_at: None,
        }
    }

    /// Returns `true` if the route is a default route for IPv6.
    #[cfg(feature = "proto-ipv6")]
    pub fn is_ipv6_gateway(&self) -> bool {
        self.cidr == IPV6_DEFAULT && self.via_router.is_some()
    }

    /// Returns `true` if the route is a default route for IPv4.
    #[cfg(feature = "proto-ipv4")]
    pub fn is_ipv4_gateway(&self) -> bool {
        self.cidr == IPV4_DEFAULT && self.via_router.is_some()
    }
}

/// A routing table. Grows to hold whatever its owner writes: entries come
/// from the operator's configuration (and, under SLAAC, from a merge that is
/// bounded on its own side), never straight off the network.
///
/// The entries are held most-specific-first -- reordered after every
/// mutation, on the cold path -- so the per-packet lookup takes the first
/// live match and stops instead of scoring the whole table.
#[derive(Debug)]
pub struct Routes {
    storage: Vec<Route>,
    pmtu: PmtuCache,
    #[cfg(feature = "proto-ipv6")]
    ipv6_eligible: bool,
    #[cfg(feature = "proto-ipv6")]
    ipv6_changed: bool,
}

impl Routes {
    /// Creates a new empty routing table.
    pub fn new() -> Self {
        Self {
            storage: Vec::new(),
            pmtu: PmtuCache::new(),
            #[cfg(feature = "proto-ipv6")]
            ipv6_eligible: true,
            #[cfg(feature = "proto-ipv6")]
            ipv6_changed: false,
        }
    }

    pub(crate) fn take_ipv6_changed(&mut self) -> bool {
        #[cfg(feature = "proto-ipv6")]
        {
            core::mem::take(&mut self.ipv6_changed)
        }
        #[cfg(not(feature = "proto-ipv6"))]
        {
            false
        }
    }

    #[cfg(feature = "proto-ipv6")]
    pub(crate) fn disable_ipv6(&mut self) {
        self.ipv6_eligible = false;
        self.pmtu.clear();
    }

    /// Update the routes of this node.
    pub fn update<F: FnOnce(&mut Vec<Route>)>(&mut self, f: F) {
        self.mutate(f);
    }

    /// Return the current routing table entries, ordered most-specific-first.
    pub fn entries(&self) -> &[Route] {
        &self.storage
    }

    fn mutate<R>(&mut self, f: impl FnOnce(&mut Vec<Route>) -> R) -> R {
        #[cfg(feature = "proto-ipv6")]
        let is_ipv6_route = |route: &Route| {
            matches!(route.cidr, IpCidr::Ipv6(_))
                || matches!(route.via_router, Some(IpAddress::Ipv6(_)))
        };
        #[cfg(feature = "proto-ipv6")]
        let prev_v6 = {
            let count = self.storage.iter().filter(|r| is_ipv6_route(r)).count();
            let mut buf = Vec::new();
            if count == 0 || buf.try_reserve_exact(count).is_ok() {
                buf.extend(self.storage.iter().filter(|r| is_ipv6_route(r)).copied());
                Some(buf)
            } else {
                None
            }
        };
        let result = f(&mut self.storage);
        #[cfg(feature = "proto-ipv6")]
        let invalid_ipv6 = !self.ipv6_eligible && self.storage.iter().any(is_ipv6_route);
        #[cfg(feature = "proto-ipv6")]
        if invalid_ipv6 {
            self.storage.retain(|route| !is_ipv6_route(route));
        }
        self.reorder();
        #[cfg(feature = "proto-ipv6")]
        match prev_v6 {
            Some(prev) => {
                if !prev.iter().copied().eq(self
                    .storage
                    .iter()
                    .filter(|r| is_ipv6_route(r))
                    .copied())
                {
                    self.ipv6_changed = true;
                }
            }
            None => self.ipv6_changed = true,
        }
        self.pmtu.clear();
        #[cfg(feature = "proto-ipv6")]
        if invalid_ipv6 {
            panic!("IPv6 routes require an interface MTU of at least 1280");
        }
        result
    }

    pub(crate) fn effective_pmtu(
        &mut self,
        destination: IpAddress,
        interface_mtu: usize,
        timestamp: Instant,
    ) -> usize {
        assert!(destination.is_unicast());
        self.pmtu
            .effective_mtu(destination, interface_mtu, timestamp)
    }

    pub(crate) fn update_pmtu(
        &mut self,
        destination: IpAddress,
        advertised_mtu: usize,
        quoted_packet_len: usize,
        interface_mtu: usize,
        timestamp: Instant,
    ) -> bool {
        assert!(destination.is_unicast());
        self.pmtu.update(
            destination,
            advertised_mtu,
            quoted_packet_len,
            interface_mtu,
            timestamp,
        )
    }

    /// Restore the most-specific-first order `lookup` walks. Stable, so
    /// routes of equal prefix length keep their insertion order.
    fn reorder(&mut self) {
        self.storage
            .sort_by_key(|route| core::cmp::Reverse(route.cidr.prefix_len()));
    }

    /// Add a default ipv4 gateway (ie. "ip route add 0.0.0.0/0 via `gateway`").
    ///
    /// Returns the previous default route, if any.
    #[cfg(feature = "proto-ipv4")]
    pub fn add_default_ipv4_route(&mut self, gateway: Ipv4Address) -> Option<Route> {
        self.mutate(|storage| {
            let old = storage
                .iter()
                .position(Route::is_ipv4_gateway)
                .map(|index| storage.remove(index));
            storage.push(Route::new_ipv4_gateway(gateway));
            old
        })
    }

    /// Add a default ipv6 gateway (ie. "ip -6 route add ::/0 via `gateway`").
    ///
    /// Returns the previous default route, if any.
    #[cfg(feature = "proto-ipv6")]
    pub fn add_default_ipv6_route(&mut self, gateway: Ipv6Address) -> Option<Route> {
        assert!(
            self.ipv6_eligible,
            "IPv6 routes require an interface MTU of at least 1280"
        );
        self.mutate(|storage| {
            let old = storage
                .iter()
                .position(Route::is_ipv6_gateway)
                .map(|index| storage.remove(index));
            storage.push(Route::new_ipv6_gateway(gateway));
            old
        })
    }

    /// Returns the ipv4 default route if there is one in the route table.
    #[cfg(feature = "proto-ipv4")]
    pub fn get_default_ipv4_route(&self) -> Option<Route> {
        self.storage.iter().find(|r| r.is_ipv4_gateway()).copied()
    }

    /// Returns the ipv6 default route if there is one in the route table.
    #[cfg(feature = "proto-ipv6")]
    pub fn get_default_ipv6_route(&self) -> Option<Route> {
        self.storage.iter().find(|r| r.is_ipv6_gateway()).copied()
    }

    /// Remove the default ipv4 gateway
    ///
    /// On success, returns the previous default route, if any.
    #[cfg(feature = "proto-ipv4")]
    pub fn remove_default_ipv4_route(&mut self) -> Option<Route> {
        self.mutate(|storage| {
            storage
                .iter()
                .position(Route::is_ipv4_gateway)
                .map(|index| storage.remove(index))
        })
    }

    /// Remove the default ipv6 gateway
    ///
    /// On success, returns the previous default route, if any.
    #[cfg(feature = "proto-ipv6")]
    pub fn remove_default_ipv6_route(&mut self) -> Option<Route> {
        self.mutate(|storage| {
            storage
                .iter()
                .position(Route::is_ipv6_gateway)
                .map(|index| storage.remove(index))
        })
    }

    /// Whether `addr` is the router of a route that has not expired. Every
    /// destination such a route serves depends on the neighbor entry for it.
    pub(crate) fn is_active_router(&self, addr: &IpAddress, timestamp: Instant) -> bool {
        self.storage.iter().any(|route| {
            if let Some(expires_at) = route.expires_at
                && timestamp > expires_at
            {
                return false;
            }
            route.via_router == Some(*addr)
        })
    }

    pub(crate) fn lookup_route(
        &self,
        addr: &IpAddress,
        timestamp: Instant,
        mut gateway_ok: impl FnMut(IpAddress) -> bool,
    ) -> Option<&Route> {
        assert!(addr.is_unicast());

        #[cfg(feature = "proto-ipv6")]
        if matches!(addr, IpAddress::Ipv6(_)) && !self.ipv6_eligible {
            return None;
        }

        // Most-specific-first, with interface routes ahead of gateways at an
        // equal prefix length and first-inserted winning ties within each kind.
        let mut best: Option<&Route> = None;
        for route in &self.storage {
            if let Some(found) = best
                && (route.cidr.prefix_len() < found.cidr.prefix_len() || found.via_router.is_none())
            {
                break;
            }
            if let Some(expires_at) = route.expires_at
                && timestamp > expires_at
            {
                continue;
            }
            if !route.cidr.contains_addr(addr) {
                continue;
            }
            if best.is_some() && route.via_router.is_some() {
                continue;
            }
            if let Some(gw) = route.via_router
                && (gw.version() != addr.version() || !gw.is_unicast() || !gateway_ok(gw))
            {
                continue;
            }
            best = Some(route);
        }
        best
    }

    pub(crate) fn lookup(&self, addr: &IpAddress, timestamp: Instant) -> Option<IpAddress> {
        self.lookup_route(addr, timestamp, |_| true)
            .map(|route| route.via_router.unwrap_or(*addr))
    }
}
