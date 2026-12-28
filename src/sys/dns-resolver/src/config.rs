use std::collections::BTreeMap;
use std::io::{self, Read};
use std::net::IpAddr;

use serde::Deserialize;

const CONFIG_PATH: &str = "/system/cfg/sys-net.toml";
const DHCP_PATH: &str = "/system/tmp/sys-io/dhcp.toml";
const MAX_CONFIG_BYTES: usize = 64 * 1024;
const MAX_NAMESERVERS: usize = 2;

// Read only the resolver's part of the network configuration. sys-io owns
// validation and installation of addresses, routes, and network limits.
#[derive(Deserialize)]
pub(super) struct Config {
    devices: BTreeMap<String, Device>,
}

#[derive(Deserialize)]
struct Device {
    #[serde(default)]
    dhcp: bool,
    #[serde(default)]
    ipv6_autoconf: bool,
    #[serde(default)]
    dns_servers: Vec<IpAddr>,
}

#[derive(Deserialize)]
struct Snapshot {
    active_devices: Vec<String>,
    devices: BTreeMap<String, DhcpDevice>,
}

#[derive(Deserialize)]
struct DhcpDevice {
    lease: Option<Lease>,
    ipv6_lease: Option<Ipv6Lease>,
}

#[derive(Deserialize)]
struct Lease {
    dns_servers: Vec<IpAddr>,
    expires_at_unix_ms: i64,
}

#[derive(Deserialize)]
struct Ipv6Lease {
    dns_servers: Vec<IpAddr>,
    expires_at_unix_ms: Option<i64>,
}

impl Config {
    fn parse(contents: &str) -> io::Result<Self> {
        let config: Self = toml::from_str(contents).map_err(io::Error::other)?;
        if config
            .devices
            .values()
            .any(|device| (device.dhcp || device.ipv6_autoconf) && !device.dns_servers.is_empty())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "dynamic network configuration and static DNS servers cannot be combined on one device",
            ));
        }
        Ok(config)
    }

    fn nameservers(&self, snapshot: &Snapshot, now: i64) -> Vec<IpAddr> {
        let mut servers = Vec::new();
        // Match sys-io's configuration-name order, then each device's list.
        for (name, device) in &self.devices {
            if !snapshot.active_devices.contains(name) {
                continue;
            }
            let dynamic = device.dhcp || device.ipv6_autoconf;
            let v4_candidates = if device.dhcp {
                snapshot
                    .devices
                    .get(name)
                    .and_then(|dev| dev.lease.as_ref())
                    .filter(|lease| lease.expires_at_unix_ms > now)
                    .map_or(&[][..], |lease| lease.dns_servers.as_slice())
            } else {
                &[]
            };
            let v6_candidates = if device.ipv6_autoconf {
                snapshot
                    .devices
                    .get(name)
                    .and_then(|dev| dev.ipv6_lease.as_ref())
                    .filter(|lease| lease.expires_at_unix_ms.is_none_or(|exp| exp > now))
                    .map_or(&[][..], |lease| lease.dns_servers.as_slice())
            } else {
                &[]
            };
            let static_candidates = if dynamic {
                &[][..]
            } else {
                device.dns_servers.as_slice()
            };
            for &server in v4_candidates
                .iter()
                .chain(v6_candidates)
                .chain(static_candidates)
            {
                // The compatibility listener must never forward to itself.
                if !server.is_unspecified()
                    && !server.to_canonical().is_loopback()
                    && !servers.contains(&server)
                {
                    servers.push(server);
                    if servers.len() == MAX_NAMESERVERS {
                        return servers;
                    }
                }
            }
        }
        servers
    }
}

fn read(path: &str, max_bytes: usize) -> io::Result<String> {
    let mut contents = String::new();
    std::fs::File::open(path)?
        .take((max_bytes + 1) as u64)
        .read_to_string(&mut contents)?;
    if contents.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "network configuration exceeds its size limit",
        ));
    }
    Ok(contents)
}

pub(super) fn nameservers() -> io::Result<Vec<IpAddr>> {
    let config = Config::parse(&read(CONFIG_PATH, MAX_CONFIG_BYTES)?)?;
    // Lease metadata can be larger than the input configuration that names NICs.
    let snapshot: Snapshot =
        toml::from_str(&read(DHCP_PATH, 1024 * 1024)?).map_err(io::Error::other)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_millis();
    Ok(config.nameservers(&snapshot, now.try_into().map_err(io::Error::other)?))
}

pub(super) fn self_test() {
    let snapshot: Snapshot =
        toml::from_str("active_devices = ['a', 'z', 'net0']\n[devices]").unwrap();
    let config = Config::parse(
        r#"
        loopback = true
        auto_icmp_echo_reply = true
        [devices.z]
        dns_servers = ["203.0.113.53"]
        [devices.a]
        cidrs = ["192.0.2.1/24"]
        routes = [{ ip_network = "0.0.0.0/0", gateway = "192.0.2.2" }]
        dns_servers = ["0.0.0.0", "::", "192.0.2.53", "192.0.2.53", "2001:db8::53"]
        "#,
    )
    .unwrap();
    assert_eq!(
        config.nameservers(&snapshot, 0),
        [
            "192.0.2.53".parse::<IpAddr>().unwrap(),
            "2001:db8::53".parse::<IpAddr>().unwrap(),
        ]
    );
    for contents in ["[devices]", "[devices.net0]", "[devices.net0]\ndhcp = true"] {
        assert!(Config::parse(contents)
            .unwrap()
            .nameservers(&snapshot, 0)
            .is_empty());
    }
    for contents in [
        "not toml",
        "dns_servers = ['192.0.2.53']",
        "[devices.net0]\ndns_servers = '192.0.2.53'",
        "[devices.net0]\ndns_servers = ['not an address']",
        "[devices.net0]\ndhcp = true\ndns_servers = ['192.0.2.53']",
    ] {
        assert!(Config::parse(contents).is_err(), "accepted {contents}");
    }
    let config =
        Config::parse("[devices.a]\ndhcp = true\n[devices.z]\ndns_servers = ['203.0.113.53']")
            .unwrap();
    let mut snapshot: Snapshot = toml::from_str(
        "active_devices = ['a', 'z']\n[devices.a.lease]\ndns_servers = ['192.0.2.53']\nexpires_at_unix_ms = 1000",
    ).unwrap();
    let static_server: IpAddr = "203.0.113.53".parse().unwrap();
    assert_eq!(
        config.nameservers(&snapshot, 999),
        ["192.0.2.53".parse().unwrap(), static_server]
    );
    assert_eq!(config.nameservers(&snapshot, 1000), [static_server]);
    snapshot
        .devices
        .get_mut("a")
        .unwrap()
        .lease
        .as_mut()
        .unwrap()
        .expires_at_unix_ms = 2000;
    assert_eq!(config.nameservers(&snapshot, 1000).len(), 2);
    snapshot.devices.get_mut("a").unwrap().lease = None;
    assert_eq!(config.nameservers(&snapshot, 1000), [static_server]);
    snapshot.active_devices.clear();
    assert!(config.nameservers(&snapshot, 0).is_empty());
    let self_forward =
        Config::parse("[devices.a]\ndns_servers = ['127.0.0.1', '::ffff:127.0.0.1', '::1']")
            .unwrap();
    snapshot.active_devices.push("a".into());
    assert!(self_forward.nameservers(&snapshot, 0).is_empty());

    // ipv6_autoconf validation, stateless/stateful ipv6_lease, and dual-stack independent expiry.
    assert!(
        Config::parse("[devices.net0]\nipv6_autoconf = true\ndns_servers = ['2001:db8::53']")
            .is_err()
    );
    let dual = Config::parse("[devices.a]\ndhcp = true\nipv6_autoconf = true").unwrap();
    let v4_dns: IpAddr = "192.0.2.53".parse().unwrap();
    let v6_dns: IpAddr = "2001:db8::53".parse().unwrap();
    let stateless_snap: Snapshot = toml::from_str(
        "active_devices = ['a']\n\
         [devices.a.lease]\ndns_servers = ['192.0.2.53']\nexpires_at_unix_ms = 1000\n\
         [devices.a.ipv6_lease]\ndns_servers = ['::1', '2001:db8::53']\n",
    )
    .unwrap();
    assert_eq!(dual.nameservers(&stateless_snap, 500), [v4_dns, v6_dns]);
    assert_eq!(dual.nameservers(&stateless_snap, 1500), [v6_dns]);

    let stateful_snap: Snapshot = toml::from_str(
        "active_devices = ['a']\n\
         [devices.a.lease]\ndns_servers = ['192.0.2.53']\nexpires_at_unix_ms = 2000\n\
         [devices.a.ipv6_lease]\ndns_servers = ['2001:db8::53']\nexpires_at_unix_ms = 1000\n",
    )
    .unwrap();
    assert_eq!(dual.nameservers(&stateful_snap, 500), [v4_dns, v6_dns]);
    assert_eq!(dual.nameservers(&stateful_snap, 1000), [v4_dns]);
    assert!(dual.nameservers(&stateful_snap, 2000).is_empty());
}

// QEMU's isolated user-network fixture acquires this lease over virtio-net.
// Verify the published ACK and the same upstream selection used by the service.
pub(super) fn dhcp_self_test() {
    let config = Config::parse(&read(CONFIG_PATH, MAX_CONFIG_BYTES).unwrap()).unwrap();
    assert!(config.devices["net0"].dhcp);
    let snapshot: toml::Value = toml::from_str(&read(DHCP_PATH, 1024 * 1024).unwrap()).unwrap();
    let lease = &snapshot["devices"]["net0"]["lease"];
    assert_eq!(lease["address"].as_str(), Some("192.168.4.2/24"));
    for field in ["router", "server_address", "server_identifier"] {
        assert_eq!(lease[field].as_str(), Some("192.168.4.1"));
    }
    let times = [
        "acquired_at_unix_ms",
        "renew_at_unix_ms",
        "rebind_at_unix_ms",
        "expires_at_unix_ms",
    ]
    .map(|field| lease[field].as_integer().unwrap());
    assert!(times.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(
        nameservers().unwrap(),
        ["192.168.4.3".parse::<IpAddr>().unwrap()]
    );
    println!("dns-resolver live DHCP test PASS");
}
