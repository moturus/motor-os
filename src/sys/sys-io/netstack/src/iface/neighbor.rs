// Heads up! Before working on this file you should read, at least,
// the parts of RFC 1122 that discuss ARP.

use std::collections::BTreeMap;

use crate::config::IFACE_NEIGHBOR_CACHE_COUNT;
use crate::time::{Duration, Instant};
use crate::wire::{HardwareAddress, IpAddress};

/// A cached neighbor.
///
/// A neighbor mapping translates from a protocol address to a hardware address,
/// and contains the timestamp past which the mapping should be discarded.
#[derive(Debug, Clone, Copy)]
pub struct Neighbor {
    hardware_addr: HardwareAddress,
    expires_at: Instant,
}

/// An answer to a neighbor cache lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answer {
    /// The neighbor address is in the cache and not expired.
    Found(HardwareAddress),
    /// The neighbor address is not in the cache, or has expired.
    NotFound,
    /// The neighbor address is not in the cache, or has expired, and a
    /// discovery request for *this* address was sent recently; holds the
    /// instant the per-destination silence expires.
    RateLimited(Instant),
}

impl Answer {
    /// Returns whether a valid address was found.
    pub(crate) fn found(&self) -> bool {
        match self {
            Answer::Found(_) => true,
            _ => false,
        }
    }
}

/// A neighbor cache backed by a map.
///
/// Keyed maps, deliberately still bounded by `IFACE_NEIGHBOR_CACHE_COUNT`:
/// the admission policy turns on fullness -- an unsolicited packet is refused
/// at capacity, a solicited reply evicts -- so the bound is part of the
/// policy, only the per-lookup linear scan is gone.
#[derive(Debug)]
pub struct Cache {
    storage: BTreeMap<IpAddress, Neighbor>,
    /// Destinations a discovery request went out for, each with the instant it
    /// may be asked about again. Keyed by destination so that an address that
    /// never answers holds back requests for itself alone; a single instant
    /// here used to hold back every address the interface had yet to resolve.
    silent: BTreeMap<IpAddress, Instant>,
}

impl Cache {
    /// Neighbor entry lifetime, in milliseconds.
    pub(crate) const ENTRY_LIFETIME: Duration = Duration::from_millis(60_000);

    /// Create a cache.
    pub fn new() -> Self {
        Self {
            storage: BTreeMap::new(),
            silent: BTreeMap::new(),
        }
    }

    pub fn reset_expiry_if_existing(
        &mut self,
        protocol_addr: IpAddress,
        source_hardware_addr: HardwareAddress,
        timestamp: Instant,
    ) {
        if let Some(Neighbor {
            expires_at,
            hardware_addr,
        }) = self.storage.get_mut(&protocol_addr)
            && source_hardware_addr == *hardware_addr
        {
            *expires_at = timestamp + Self::ENTRY_LIFETIME;
        }
    }

    /// Fill from a reply to a request of our own -- an ARP reply or a neighbor
    /// advertisement. Our own egress asked for the mapping, so it may displace
    /// a cached one, but never one `protected` claims: the entry a route's
    /// gateway resolves to is what every destination behind that route needs,
    /// and a peer answering with a stream of addresses would otherwise aim its
    /// evictions straight at it.
    pub(crate) fn fill_solicited(
        &mut self,
        protocol_addr: IpAddress,
        hardware_addr: HardwareAddress,
        timestamp: Instant,
        protected: impl Fn(&IpAddress) -> bool,
    ) {
        debug_assert!(protocol_addr.is_unicast());
        debug_assert!(hardware_addr.is_unicast());

        let expires_at = timestamp + Self::ENTRY_LIFETIME;
        let neighbor = Neighbor {
            expires_at,
            hardware_addr,
        };
        if let Some(old_neighbor) = self.storage.get_mut(&protocol_addr) {
            if old_neighbor.hardware_addr != hardware_addr {
                net_trace!(
                    "replaced {} => {} (was {})",
                    protocol_addr,
                    hardware_addr,
                    old_neighbor.hardware_addr
                );
            }
            *old_neighbor = neighbor;
            return;
        }
        if self.storage.len() >= IFACE_NEIGHBOR_CACHE_COUNT {
            // The cache is full, and we need to evict an entry: the one closest
            // to expiry that is not protected. Protecting every entry is
            // possible only with fewer cache slots than routes, and there the
            // entry closest to expiry goes anyway, since a cache that can evict
            // nothing can never learn anything again.
            let old_protocol_addr = *self
                .storage
                .iter()
                .filter(|&(addr, _)| !protected(addr))
                .min_by_key(|(_, neighbor)| neighbor.expires_at)
                .or_else(|| {
                    self.storage
                        .iter()
                        .min_by_key(|(_, neighbor)| neighbor.expires_at)
                })
                .expect("empty neighbor cache storage")
                .0;

            let _old_neighbor = self.storage.remove(&old_protocol_addr).unwrap();
            net_trace!(
                "filled {} => {} (evicted {} => {})",
                protocol_addr,
                hardware_addr,
                old_protocol_addr,
                _old_neighbor.hardware_addr
            );
        } else {
            net_trace!("filled {} => {} (was empty)", protocol_addr, hardware_addr);
        }
        self.storage.insert(protocol_addr, neighbor);
    }

    /// Fill from an unsolicited packet -- an ARP request or a neighbor
    /// solicitation, either of which any peer on the segment may emit at any
    /// time. Such a packet may refresh or replace a mapping that is already
    /// cached, and may take a free slot, but it may never displace another
    /// entry: with eviction available, a handful of forged requests would
    /// otherwise flush every legitimate mapping, the gateway included.
    ///
    /// Returns whether the mapping was admitted. A reply to a request of our
    /// own keeps [`Cache::fill_solicited`], whose eviction serves an address
    /// our own egress asked to resolve.
    #[must_use]
    pub(crate) fn fill_unsolicited(
        &mut self,
        protocol_addr: IpAddress,
        hardware_addr: HardwareAddress,
        timestamp: Instant,
    ) -> bool {
        debug_assert!(protocol_addr.is_unicast());
        debug_assert!(hardware_addr.is_unicast());

        let neighbor = Neighbor {
            expires_at: timestamp + Self::ENTRY_LIFETIME,
            hardware_addr,
        };

        // Admission fails only when the cache is full *and* this address is
        // not already in it, which is exactly the case that would need an
        // eviction.
        if self.storage.contains_key(&protocol_addr)
            || self.storage.len() < IFACE_NEIGHBOR_CACHE_COUNT
        {
            self.storage.insert(protocol_addr, neighbor);
            true
        } else {
            net_debug!(
                "refused {} => {}: neighbor cache full",
                protocol_addr,
                hardware_addr
            );
            false
        }
    }

    pub(crate) fn lookup(&self, protocol_addr: &IpAddress, timestamp: Instant) -> Answer {
        assert!(protocol_addr.is_unicast());

        if let Some(&Neighbor {
            expires_at,
            hardware_addr,
        }) = self.storage.get(protocol_addr)
            && timestamp < expires_at
        {
            return Answer::Found(hardware_addr);
        }

        if let Some(&silent_until) = self.silent.get(protocol_addr)
            && timestamp < silent_until
        {
            Answer::RateLimited(silent_until)
        } else {
            Answer::NotFound
        }
    }

    /// Silence discovery for `protocol_addr` until `delay` has passed. Called
    /// once a request for it has gone out, so that retries for a destination
    /// that does not answer cost one request per `delay` -- and cost it nothing
    /// for any other address, which is the whole point of keying this by
    /// destination.
    pub(crate) fn limit_rate(
        &mut self,
        protocol_addr: IpAddress,
        timestamp: Instant,
        delay: Duration,
    ) -> Instant {
        let silent_until = timestamp.saturating_add(delay);
        if !self.silent.contains_key(&protocol_addr)
            && self.silent.len() >= IFACE_NEIGHBOR_CACHE_COUNT
        {
            // More destinations under discovery at once than there are slots.
            // The one closest to speaking again yields its slot: an expired
            // silence when there is one, since a live silence always outlasts
            // it, and otherwise the silence with the least left to run.
            let earliest = *self
                .silent
                .iter()
                .min_by_key(|(_, silent_until)| **silent_until)
                .expect("empty neighbor silence map")
                .0;
            self.silent.remove(&earliest);
        }
        self.silent.insert(protocol_addr, silent_until);
        silent_until
    }

    /// Consume a live record that a discovery request went out for this
    /// address. A reply may use the record once; duplicates and replies that
    /// arrive after the discovery silence expires are unsolicited.
    pub(crate) fn take_probe(&mut self, protocol_addr: &IpAddress, timestamp: Instant) -> bool {
        self.silent
            .remove(protocol_addr)
            .is_some_and(|silent_until| timestamp < silent_until)
    }

    pub(crate) fn flush(&mut self) {
        self.storage.clear();
        // Whatever made us forget the mappings -- an address change, say --
        // makes the requests that earned these silences stale too.
        self.silent.clear();
    }
}
