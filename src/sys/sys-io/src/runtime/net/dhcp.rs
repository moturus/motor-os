//! A snapshot of current boot-interface state, published outside the root FS.
use serde::Serialize;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

#[derive(Clone, Debug, Serialize)]
pub(crate) struct Lease {
    pub address: String,
    pub router: Option<Ipv4Addr>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub server_address: Ipv4Addr,
    pub server_identifier: Ipv4Addr,
    pub acquired_at_unix_ms: i64,
    pub renew_at_unix_ms: i64,
    pub rebind_at_unix_ms: i64,
    pub expires_at_unix_ms: i64,
}

#[derive(Serialize)]
struct Device<'a> {
    lease: Option<&'a Lease>,
}

#[derive(Serialize)]
struct Snapshot<'a> {
    active_devices: Vec<&'a str>,
    devices: BTreeMap<&'a str, Device<'a>>,
}

pub(crate) fn snapshot(devices: &super::devices::Devices) -> std::io::Result<String> {
    let snapshot = Snapshot {
        active_devices: devices.iter().map(|(_, device)| device.name()).collect(),
        devices: devices
            .iter()
            .filter(|(_, device)| device.config().dhcp)
            .map(|(_, device)| {
                (
                    device.name(),
                    Device {
                        lease: device.dhcp_details.as_ref(),
                    },
                )
            })
            .collect(),
    };
    toml::to_string(&snapshot).map_err(std::io::Error::other)
}
