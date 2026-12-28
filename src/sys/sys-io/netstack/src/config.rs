//! Fixed runtime capacity bounds for `moto-netstack`.

/// Floor on out-of-order TCP receive holes per socket.
pub const ASSEMBLER_MAX_SEGMENT_COUNT: usize = 32;

/// Per-interface IP fragmentation staging buffer size, in bytes.
pub const FRAGMENTATION_BUFFER_SIZE: usize = 65_536;

/// Maximum number of active SLAAC prefixes tracked per interface.
pub const IFACE_MAX_PREFIX_COUNT: usize = 4;

/// Maximum number of autoconfigured IPv6 addresses tracked by DAD per interface.
pub const IFACE_MAX_AUTOCONF_IPV6_ADDRS: usize = 8;

/// Maximum number of entries in the per-interface neighbor cache.
pub const IFACE_NEIGHBOR_CACHE_COUNT: usize = 64;

/// Maximum number of IPv6 Hop-by-Hop options parsed from a single header.
pub const IPV6_HBH_MAX_OPTIONS: usize = 4;

/// Maximum number of concurrent fragmented IP packets reassembled per interface.
pub const REASSEMBLY_BUFFER_COUNT: usize = 4;

/// Maximum reassembled IP datagram payload size, in bytes.
pub const REASSEMBLY_BUFFER_SIZE: usize = 65_536;

/// Capacity of the per-interface TCP RST outbox for synchronous aborts.
pub const TCP_RST_OUTBOX_CAPACITY: usize = 64;

/// Default capacity of the per-interface TCP `TIME-WAIT` table.
pub const DEFAULT_TIME_WAIT_CAPACITY: usize = 512;

/// Default global cap on half-open `SYN-RECEIVED` requests per interface.
pub const TCP_MAX_HALF_OPEN_GLOBAL: usize = 128;

/// Default per-listener cap on half-open `SYN-RECEIVED` requests.
pub const TCP_MAX_HALF_OPEN_PER_LISTENER: usize = 32;
