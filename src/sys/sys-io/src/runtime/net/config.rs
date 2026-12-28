use ipnetwork::IpNetwork;
use moto_netstack::wire::{IpCidr, IpEndpoint, Ipv4Cidr, Ipv6Cidr};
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

    /// TCP listener backlog caps, applied uniformly to both half-open
    /// `SYN-RECEIVED` entries in `ListenTable` (before SYN cookies engage) and
    /// established unaccepted connections waiting for `accept()`. Absent keys
    /// keep the compiled-in defaults (128 global / 32 per listener, quartered
    /// below 256 MiB RAM); zero is rejected.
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

fn same_family(left: IpAddr, right: IpAddr) -> bool {
    matches!(
        (left, right),
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
    )
}

fn ipv6_scope(addr: std::net::Ipv6Addr) -> u8 {
    let octets = addr.octets();
    if addr.is_multicast() {
        octets[1] & 0x0f
    } else if addr.is_unicast_link_local() || addr.is_loopback() {
        0x02
    } else if octets[0] == 0xfe && (octets[1] & 0xc0) == 0xc0 {
        0x05
    } else {
        0x0e
    }
}

fn common_prefix_len_v6(src: std::net::Ipv6Addr, prefix_len: u8, dst: std::net::Ipv6Addr) -> u8 {
    let mut bits = 0u32;
    for (l, r) in src.octets().iter().zip(dst.octets().iter()) {
        if l == r {
            bits += 8;
        } else {
            bits += (l ^ r).leading_zeros();
            break;
        }
    }
    bits.min(u32::from(prefix_len)) as u8
}

/// Select the best RFC 6724 §4–§5 candidate IPv6 source on `device` for `dst`.
fn select_ipv6_source(device: &DeviceCfg, dst: std::net::Ipv6Addr) -> Option<IpAddr> {
    if dst.is_unspecified() {
        return None;
    }
    let dst_scope = ipv6_scope(dst);
    let dst_is_link_local =
        dst.is_unicast_link_local() || (dst.is_multicast() && (dst.octets()[1] & 0x0f) <= 0x02);
    let mut best = None;

    for cidr in &device.cidrs {
        let IpNetwork::V6(net) = cidr else {
            continue;
        };
        let src = net.ip();
        if src.is_unspecified() || src.is_multicast() || (src.is_loopback() && !dst.is_loopback()) {
            continue;
        }
        // Keep link-local sources on link-local destinations and never leak
        // link-local sources to global/ULA/site-local destinations.
        if dst_is_link_local != src.is_unicast_link_local() {
            continue;
        }
        let src_scope = ipv6_scope(src);
        let reaches_dst = src_scope >= dst_scope;
        let scope_rank = if reaches_dst {
            u8::MAX - src_scope
        } else {
            src_scope
        };
        let rank = (
            src == dst,
            reaches_dst,
            scope_rank,
            !device.deprecated_ipv6.contains(&src),
            common_prefix_len_v6(src, net.prefix(), dst),
        );
        if best.is_none_or(|(best_rank, _)| rank > best_rank) {
            best = Some((rank, src));
        }
    }
    best.map(|(_, src)| IpAddr::V6(src))
}

fn gateway_reachable(device: &DeviceCfg, gateway: IpAddr) -> bool {
    device
        .cidrs
        .iter()
        .any(|cidr| same_family(cidr.ip(), gateway) && cidr.contains(gateway))
        || device.routes.iter().any(|route| {
            route.gateway.is_none()
                && same_family(route.ip_network.ip(), gateway)
                && route.ip_network.contains(gateway)
        })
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
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum Kind {
        Gateway,
        Interface,
        Connected,
    }
    let mut best: Option<((u8, Kind), usize, IpAddr)> = None;

    let mut consider = |prefix: u8, kind: Kind, device_idx: usize, source: IpAddr| {
        if best.is_none_or(|(score, _, _)| (prefix, kind) > score) {
            best = Some(((prefix, kind), device_idx, source));
        }
    };

    for (device_idx, device) in devices {
        for cidr in &device.cidrs {
            if same_family(cidr.ip(), dst) && cidr.contains(dst) {
                let source = match dst {
                    IpAddr::V4(_) => Some(cidr.ip()),
                    IpAddr::V6(dst_v6) => select_ipv6_source(device, dst_v6),
                };
                if let Some(source) = source {
                    consider(cidr.prefix(), Kind::Connected, device_idx, source);
                }
            }
        }

        for route in &device.routes {
            if !same_family(route.ip_network.ip(), dst) || !route.ip_network.contains(dst) {
                continue;
            }
            let (source, kind) = match route.gateway {
                Some(gateway) if !gateway.is_unspecified() && same_family(gateway, dst) => {
                    let source = match dst {
                        IpAddr::V4(_) => device
                            .cidrs
                            .iter()
                            .filter(|cidr| same_family(cidr.ip(), dst) && cidr.contains(gateway))
                            .max_by_key(|cidr| cidr.prefix())
                            .map(IpNetwork::ip),
                        IpAddr::V6(dst_v6) => gateway_reachable(device, gateway)
                            .then(|| select_ipv6_source(device, dst_v6))
                            .flatten(),
                    };
                    (source, Kind::Gateway)
                }
                None => {
                    let source = match dst {
                        IpAddr::V4(_) => {
                            let mut sources = device
                                .cidrs
                                .iter()
                                .filter(|cidr| same_family(cidr.ip(), dst));
                            sources
                                .clone()
                                .filter(|cidr| cidr.contains(dst))
                                .max_by_key(|cidr| cidr.prefix())
                                .or_else(|| sources.next())
                                .map(IpNetwork::ip)
                        }
                        IpAddr::V6(dst_v6) => select_ipv6_source(device, dst_v6),
                    };
                    (source, Kind::Interface)
                }
                _ => continue,
            };

            if let Some(source) = source {
                consider(route.ip_network.prefix(), kind, device_idx, source);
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
