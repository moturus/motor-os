use ipnetwork::IpNetwork;
use moto_netstack::wire::{IpCidr, IpEndpoint, Ipv4Cidr, Ipv6Cidr, ipv6_source_rank};
use moto_sdk::async_fs::FileSystem;
use moto_sys::ErrorCode;
use serde::{Deserialize, Deserializer, de};
use std::{
    collections::BTreeMap,
    io::ErrorKind,
    net::{IpAddr, SocketAddr},
    num::NonZeroUsize,
};

use super::completed::{DEFAULT_MAX_GLOBAL, DEFAULT_MAX_PER_LISTENER};
use super::device::{
    DEFAULT_MAX_ICMP_ERROR_RATE, DEFAULT_MAX_RST_RATE, DEFAULT_MAX_SYN_COOKIE_RATE,
};
use std::num::NonZeroU32;

#[derive(Clone)]
pub(crate) struct MacAddress([u8; 6]);

impl MacAddress {
    pub fn raw(&self) -> [u8; 6] {
        self.0
    }
}

impl std::fmt::Debug for MacAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "\"{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\"",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

fn ox_char_to_byte(b: u8) -> Result<u8, String> {
    if b.is_ascii_digit() {
        return Ok(b - b'0');
    }
    if (b'a'..=b'f').contains(&b) {
        return Ok(b - b'a' + 10);
    }
    if (b'A'..=b'F').contains(&b) {
        return Ok(b - b'A' + 10);
    }

    Err("Failed to parse MAC.".to_owned())
}

impl std::str::FromStr for MacAddress {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let maybe_bytes: Vec<&str> = s.split(':').collect();
        if maybe_bytes.len() != 6 {
            return Err(format!("Failed to parse MAC: {s}."));
        }

        let mut mac = [0_u8; 6];
        for idx in 0..6 {
            let maybe_byte = maybe_bytes[idx].as_bytes();
            if maybe_byte.len() != 2 {
                return Err(format!("Failed to parse MAC: {s}."));
            }

            let b0 = ox_char_to_byte(maybe_byte[0])?;
            let b1 = ox_char_to_byte(maybe_byte[1])?;
            mac[idx] = (b0 << 4) + b1;
        }

        Ok(MacAddress(mac))
    }
}

impl<'de> Deserialize<'de> for MacAddress {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        std::str::FromStr::from_str(&s).map_err(de::Error::custom)
    }
}

#[derive(Clone, Deserialize, Debug, Eq, PartialEq)]
pub(crate) struct IpRoute {
    pub ip_network: IpNetwork,
    // Boot configs still require a gateway; None is for registered devices.
    #[serde(deserialize_with = "deserialize_gateway")]
    pub gateway: Option<IpAddr>,
}

fn deserialize_gateway<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<IpAddr>, D::Error> {
    IpAddr::deserialize(deserializer).map(Some)
}

#[derive(Clone, Deserialize, Debug)]
pub(crate) struct DeviceCfg {
    /// Pin this entry to one NIC. When absent, entries are assigned the
    /// remaining virtio-net devices in configuration-name order.
    pub mac: Option<MacAddress>,
    /// Acquire this device's IPv4 address, default route, and DNS servers.
    #[serde(default)]
    pub dhcp: bool,
    /// Acquire this device's IPv6 link-local, SLAAC, and DHCPv6 configuration.
    #[serde(default)]
    pub ipv6_autoconf: bool,
    #[serde(default)]
    pub cidrs: Vec<IpNetwork>,
    #[serde(default)]
    pub routes: Vec<IpRoute>,
    /// Resolver addresses for a statically configured device.
    #[serde(default)]
    pub dns_servers: Vec<IpAddr>,
    /// Autoconfigured IPv6 addresses whose preferred lifetime has elapsed.
    #[serde(skip)]
    pub deprecated_ipv6: Vec<std::net::Ipv6Addr>,
}

impl DeviceCfg {
    pub fn new(mac: &str) -> Self {
        use std::str::FromStr;
        Self {
            mac: Some(MacAddress::from_str(mac).unwrap()),
            dhcp: false,
            ipv6_autoconf: false,
            cidrs: vec![],
            routes: vec![],
            dns_servers: vec![],
            deprecated_ipv6: vec![],
        }
    }
}

#[derive(Deserialize, Debug)]
pub(crate) struct NetConfig {
    pub auto_icmp_echo_reply: bool,
    pub loopback: bool,

    /// Server-side TCP listener backlog caps, applied to both half-open
    /// `SYN-RECEIVED` `SynRequest`s in `ListenTable` (before SYN cookies engage)
    /// and `sys-io` `CompletedBacklog` sockets prior to an IPC `accept` claim
    /// (distinct from the client-side SDK/`rt.vdso` ready queue; both hold
    /// 16 KiB RX / 0 B TX floor rings until application `accept()` or first I/O).
    /// Defaults to 128 global / 32 per listener (quartered below 256 MiB RAM);
    /// zero is rejected.
    #[serde(default = "default_max_backlog_global")]
    pub max_backlog_global: NonZeroUsize,
    #[serde(default = "default_max_backlog_per_listener")]
    pub max_backlog_per_listener: NonZeroUsize,

    /// Egress rate limits, responses per second per external device, on the
    /// replies the netstack sends with no socket behind them; see
    /// [`super::device`]'s defaults for the rationale and figures. Zero is
    /// refused because it is ambiguous -- "unlimited" to one reader, "never
    /// respond" to the other -- and either intent is better written out: omit
    /// the key for the default, or set an absurdly large rate for unlimited.
    #[serde(default = "default_max_icmp_error_rate")]
    pub max_icmp_error_rate: NonZeroU32,
    #[serde(default = "default_max_rst_rate")]
    pub max_rst_rate: NonZeroU32,
    #[serde(default = "default_max_syn_cookie_rate")]
    pub max_syn_cookie_rate: NonZeroU32,

    pub devices: BTreeMap<String, DeviceCfg>,
}

impl NetConfig {
    pub(crate) fn validate(self) -> Result<Self, String> {
        for (name, device) in &self.devices {
            if device.dhcp {
                let static_ipv4 = device.cidrs.iter().any(IpNetwork::is_ipv4)
                    || device.routes.iter().any(|route| {
                        route.ip_network.is_ipv4()
                            || route.gateway.is_some_and(|gateway| gateway.is_ipv4())
                    });
                if static_ipv4 {
                    return Err(format!(
                        "devices.{name}: DHCP and static IPv4 configuration cannot be combined"
                    ));
                }
            }
            if device.ipv6_autoconf {
                let static_ipv6 = device.cidrs.iter().any(IpNetwork::is_ipv6)
                    || device.routes.iter().any(|route| {
                        route.ip_network.is_ipv6()
                            || route.gateway.is_some_and(|gateway| gateway.is_ipv6())
                    });
                if static_ipv6 {
                    return Err(format!(
                        "devices.{name}: ipv6_autoconf and static IPv6 configuration cannot be combined"
                    ));
                }
            }
            if (device.dhcp || device.ipv6_autoconf) && !device.dns_servers.is_empty() {
                return Err(format!(
                    "devices.{name}: dynamic network configuration and static DNS servers cannot be combined"
                ));
            }
        }
        Ok(self)
    }
}

/// A connection-count limit for this guest: guests below
/// [`crate::runtime::SMALL_GUEST_MIB`] of RAM get a quarter of `limit`.
pub(crate) fn ram_scaled(limit: NonZeroUsize) -> NonZeroUsize {
    if crate::runtime::guest_ram_mib() >= crate::runtime::SMALL_GUEST_MIB {
        return limit;
    }
    NonZeroUsize::new(limit.get() / 4).unwrap_or(NonZeroUsize::MIN)
}

fn default_max_backlog_global() -> NonZeroUsize {
    ram_scaled(DEFAULT_MAX_GLOBAL)
}

fn default_max_backlog_per_listener() -> NonZeroUsize {
    ram_scaled(DEFAULT_MAX_PER_LISTENER)
}

fn default_max_icmp_error_rate() -> NonZeroU32 {
    DEFAULT_MAX_ICMP_ERROR_RATE
}

fn default_max_rst_rate() -> NonZeroU32 {
    DEFAULT_MAX_RST_RATE
}

fn default_max_syn_cookie_rate() -> NonZeroU32 {
    DEFAULT_MAX_SYN_COOKIE_RATE
}

fn is_unicast_v4(addr: std::net::Ipv4Addr) -> bool {
    !addr.is_unspecified() && !addr.is_multicast() && !addr.is_broadcast()
}

fn is_unicast_v6(addr: std::net::Ipv6Addr) -> bool {
    !addr.is_unspecified() && !addr.is_multicast()
}

/// Whether `route` is installable on `device`: interface routes are always
/// usable; gateway routes require a matching-family unicast gateway reachable
/// through `device`'s own CIDRs (or IPv6 on-link interface routes).
pub(super) fn route_usable(device: &DeviceCfg, route: &IpRoute) -> bool {
    match (route.ip_network, route.gateway) {
        (_, None) => true,
        (IpNetwork::V4(_), Some(IpAddr::V4(gw))) => {
            is_unicast_v4(gw)
                && device.cidrs.iter().all(|cidr| match cidr {
                    IpNetwork::V4(net) => {
                        Ipv4Cidr::new(net.ip(), net.prefix()).broadcast() != Some(gw)
                    }
                    IpNetwork::V6(_) => true,
                })
                && device
                    .cidrs
                    .iter()
                    .any(|cidr| matches!(cidr, IpNetwork::V4(net) if net.contains(gw)))
        }
        (IpNetwork::V6(_), Some(IpAddr::V6(gw))) => {
            is_unicast_v6(gw) && ipv6_gateway_reachable(device, gw)
        }
        _ => false,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum RouteKind {
    Gateway,
    Interface,
    Connected,
}

/// Longest-prefix IPv4 route and source selection on a single device.
///
/// Connected CIDRs win ties over interface routes, which win ties over
/// gateway routes; insertion order breaks remaining ties. A gateway route is
/// eligible only when a CIDR in `cidrs` contains its gateway.
pub(super) fn select_ipv4_route_source(
    cidrs: impl IntoIterator<Item = Ipv4Cidr> + Clone,
    routes: impl IntoIterator<Item = (Ipv4Cidr, Option<std::net::Ipv4Addr>)>,
    dst: std::net::Ipv4Addr,
) -> Option<((u8, RouteKind), std::net::Ipv4Addr)> {
    let best_containing = |target: std::net::Ipv4Addr| {
        let mut best: Option<(u8, std::net::Ipv4Addr)> = None;
        for cidr in cidrs.clone() {
            if cidr.address() == target {
                return Some(target);
            }
            if cidr.contains_addr(&target) && best.is_none_or(|(p, _)| cidr.prefix_len() > p) {
                best = Some((cidr.prefix_len(), cidr.address()));
            }
        }
        best.map(|(_, ip)| ip)
    };
    let is_subnet_broadcast = |target: std::net::Ipv4Addr| {
        cidrs
            .clone()
            .into_iter()
            .any(|cidr| cidr.broadcast() == Some(target))
    };

    let mut best: Option<((u8, RouteKind), std::net::Ipv4Addr)> = None;
    let mut first_ip = None;
    for cidr in cidrs.clone() {
        if first_ip.is_none() {
            first_ip = Some(cidr.address());
        }
        if cidr.address() == dst {
            return Some(((32, RouteKind::Connected), dst));
        }
        if cidr.contains_addr(&dst) {
            let score = (cidr.prefix_len(), RouteKind::Connected);
            if best.is_none_or(|(b, _)| score > b) {
                best = Some((score, cidr.address()));
            }
        }
    }

    let first_ip = first_ip?;
    let connected_src = best.map(|(_, ip)| ip);

    for (cidr, gateway) in routes {
        if !cidr.contains_addr(&dst) {
            continue;
        }
        match gateway {
            Some(gw) if is_unicast_v4(gw) && !is_subnet_broadcast(gw) => {
                let score = (cidr.prefix_len(), RouteKind::Gateway);
                if best.is_none_or(|(b, _)| score > b)
                    && let Some(source) = best_containing(gw)
                {
                    best = Some((score, source));
                }
            }
            None => {
                let score = (cidr.prefix_len(), RouteKind::Interface);
                if best.is_none_or(|(b, _)| score > b) {
                    best = Some((score, connected_src.unwrap_or(first_ip)));
                }
            }
            _ => {}
        }
    }

    best
}

pub(super) fn select_ipv6_source_from(
    candidates: impl IntoIterator<Item = (std::net::Ipv6Addr, u8, bool)>,
    dst: std::net::Ipv6Addr,
) -> Option<std::net::Ipv6Addr> {
    if dst.is_unspecified() {
        return None;
    }
    let dst_is_link_local =
        dst.is_unicast_link_local() || (dst.is_multicast() && (dst.octets()[1] & 0x0f) <= 0x02);
    let mut best = None;

    for (src, prefix, deprecated) in candidates {
        if src.is_unspecified() || src.is_multicast() || (src.is_loopback() && !dst.is_loopback()) {
            continue;
        }
        // Keep link-local sources on link-local destinations and never leak
        // link-local sources to global/ULA/site-local destinations.
        if dst_is_link_local != src.is_unicast_link_local() {
            continue;
        }
        let rank = ipv6_source_rank(src, prefix, deprecated, dst);
        if best.is_none_or(|(best_rank, _)| rank > best_rank) {
            best = Some((rank, src));
        }
    }
    best.map(|(_, src)| src)
}

/// Select the best RFC 6724 §4–§5 candidate IPv6 source on `device` for `dst`.
fn select_ipv6_source(device: &DeviceCfg, dst: std::net::Ipv6Addr) -> Option<IpAddr> {
    let candidates = device.cidrs.iter().filter_map(|cidr| match cidr {
        IpNetwork::V6(net) => Some((
            net.ip(),
            net.prefix(),
            device.deprecated_ipv6.contains(&net.ip()),
        )),
        IpNetwork::V4(_) => None,
    });
    select_ipv6_source_from(candidates, dst).map(IpAddr::V6)
}

fn ipv6_gateway_reachable(device: &DeviceCfg, gateway: std::net::Ipv6Addr) -> bool {
    device
        .cidrs
        .iter()
        .any(|cidr| matches!(cidr, IpNetwork::V6(net) if net.contains(gateway)))
        || device.routes.iter().any(|route| {
            route.gateway.is_none()
                && matches!(route.ip_network, IpNetwork::V6(net) if net.contains(gateway))
        })
}

fn find_ipv6_route_score(device: &DeviceCfg, dst: std::net::Ipv6Addr) -> Option<(u8, RouteKind)> {
    let mut best: Option<(u8, RouteKind)> = None;

    for cidr in &device.cidrs {
        if let IpNetwork::V6(net) = cidr {
            if net.ip() == dst {
                return Some((128, RouteKind::Connected));
            }
            if net.contains(dst) {
                best = best.max(Some((net.prefix(), RouteKind::Connected)));
            }
        }
    }

    for route in &device.routes {
        let IpNetwork::V6(net) = route.ip_network else {
            continue;
        };
        if !net.contains(dst) {
            continue;
        }
        match route.gateway {
            Some(IpAddr::V6(gw)) if is_unicast_v6(gw) => {
                let score = (net.prefix(), RouteKind::Gateway);
                if best < Some(score) && ipv6_gateway_reachable(device, gw) {
                    best = Some(score);
                }
            }
            None => best = best.max(Some((net.prefix(), RouteKind::Interface))),
            _ => {}
        }
    }

    best
}

/// Select an active device and source address for `dst`.
///
/// Directly connected networks and configured routes compete by prefix length.
/// A configured gateway must itself be reachable through one of the device's
/// directly connected CIDRs or on-link interface routes. At equal lengths,
/// connected routes win, then registered interface routes, then gateways;
/// otherwise insertion order wins.
pub(crate) fn find_route<'a>(
    devices: impl Iterator<Item = (usize, &'a DeviceCfg)>,
    dst: IpAddr,
) -> Option<(usize, IpAddr)> {
    if dst.is_unspecified() {
        return None;
    }
    let mut best: Option<((u8, RouteKind), usize, IpAddr)> = None;

    match dst {
        IpAddr::V4(dst_v4) => {
            for (device_idx, device) in devices {
                let cidrs = device.cidrs.iter().filter_map(|cidr| match cidr {
                    IpNetwork::V4(net) => Some(Ipv4Cidr::new(net.ip(), net.prefix())),
                    IpNetwork::V6(_) => None,
                });
                let routes = device.routes.iter().filter_map(|route| {
                    let IpNetwork::V4(net) = route.ip_network else {
                        return None;
                    };
                    let gw = match route.gateway {
                        Some(IpAddr::V4(gw)) => Some(gw),
                        None => None,
                        Some(IpAddr::V6(_)) => return None,
                    };
                    Some((Ipv4Cidr::new(net.ip(), net.prefix()), gw))
                });
                if let Some((score, source)) = select_ipv4_route_source(cidrs, routes, dst_v4)
                    && best.is_none_or(|(best_score, _, _)| score > best_score)
                {
                    best = Some((score, device_idx, IpAddr::V4(source)));
                }
            }
        }
        IpAddr::V6(dst_v6) => {
            for (device_idx, device) in devices {
                if let Some(score) = find_ipv6_route_score(device, dst_v6)
                    && best.is_none_or(|(best_score, _, _)| score > best_score)
                    && let Some(source) = select_ipv6_source(device, dst_v6)
                {
                    best = Some((score, device_idx, source));
                }
            }
        }
    }

    best.map(|(_, device_idx, source)| (device_idx, source))
}

/// Load net config. Note that we cannot use std::fs::*, as it will block forever.
pub(super) async fn load(runtime: &super::super::fs::RootFs) -> std::io::Result<NetConfig> {
    const CFG_PATH: &str = "/system/cfg/sys-net.toml";

    let buf = runtime
        .read_root_file(CFG_PATH)
        .await
        .inspect_err(|err| log::error!("Error reading {CFG_PATH}: {err:?}."))?
        .ok_or_else(|| {
            log::error!("Loading net config: {CFG_PATH} not found.");
            std::io::Error::from(ErrorKind::NotFound)
        })?;

    let Ok(config_str) = str::from_utf8(&buf) else {
        log::error!("{}:{} error reading {}.", file!(), line!(), CFG_PATH);
        return Err(std::io::Error::from(ErrorKind::InvalidInput));
    };

    toml::from_str::<NetConfig>(config_str)
        .map_err(|err| err.to_string())
        .and_then(NetConfig::validate)
        .map_err(|err| {
            log::error!(
                "{}:{} error parsing {}: {}.",
                file!(),
                line!(),
                CFG_PATH,
                err
            );
            std::io::Error::from(ErrorKind::InvalidInput)
        })
}

pub(super) fn socket_addr_from_endpoint(endpoint: IpEndpoint) -> SocketAddr {
    let addr: IpAddr = endpoint.addr.into();
    SocketAddr::new(addr, endpoint.port)
}

pub(super) fn ip_network_to_cidr(ip_network: &IpNetwork) -> IpCidr {
    match ip_network {
        IpNetwork::V4(network) => IpCidr::Ipv4(Ipv4Cidr::new(network.ip(), network.prefix())),
        IpNetwork::V6(network) => IpCidr::Ipv6(Ipv6Cidr::new(network.ip(), network.prefix())),
    }
}

fn addr_to_octets(addr: std::net::IpAddr) -> [u8; 16] {
    match addr {
        IpAddr::V4(addr) => {
            // Map IPv4 to IPv6.
            let mut octets = [0_u8; 16];
            let octets_4 = addr.octets();
            octets[10] = 255;
            octets[11] = 255;
            octets[12] = octets_4[0];
            octets[13] = octets_4[1];
            octets[14] = octets_4[2];
            octets[15] = octets_4[3];
            octets
        }
        IpAddr::V6(addr) => addr.octets(),
    }
}
