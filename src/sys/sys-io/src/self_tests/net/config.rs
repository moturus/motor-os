//! Network config, completed backlog, DHCP snapshot, and stats self-tests.

use crate::runtime::net::{
    completed::{CompletedBacklog, DEFAULT_MAX_GLOBAL, DEFAULT_MAX_PER_LISTENER, PendingSocket},
    config::{DeviceCfg, IpRoute, NetConfig, find_route, ram_scaled},
    device::{
        DEFAULT_MAX_ICMP_ERROR_RATE, DEFAULT_MAX_RST_RATE, DEFAULT_MAX_SYN_COOKIE_RATE, NetDev,
        NetstackDevice,
    },
    devices::Devices,
    dhcp,
    orphan::{MAX_DEAD_CLIENT_ORPHANS, OrphanQueue},
    stats::{NetStats, RX_SIZE_BUCKETS, descriptors, rx_size_bucket},
};
use crate::self_tests::{SelfTest, st_assert, st_assert_eq};
use ipnetwork::IpNetwork;
use moto_sys::SysHandle;
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

pub(super) const TESTS: &[SelfTest] = &[
    ("net::completed::caps_globally", completed_caps_globally),
    (
        "net::completed::caps_each_listener",
        completed_caps_each_listener,
    ),
    (
        "net::completed::release_restores_capacity",
        completed_release_restores_capacity,
    ),
    (
        "net::orphan::single_pass_reap_and_dead_client_accounting",
        orphan_single_pass_reap_and_dead_client_accounting,
    ),
    (
        "net::config::parses_echo_reply_policy",
        parses_echo_reply_policy,
    ),
    (
        "net::config::distinguishes_valid_zero_devices_from_invalid_config",
        distinguishes_valid_zero_devices_from_invalid_config,
    ),
    (
        "net::config::device_mac_is_optional",
        device_mac_is_optional,
    ),
    (
        "net::config::dhcp_owns_ipv4_configuration",
        dhcp_owns_ipv4_configuration,
    ),
    (
        "net::config::ipv6_autoconf_validation",
        ipv6_autoconf_validation,
    ),
    (
        "net::config::ipv6_route_source_selection_rfc6724",
        ipv6_route_source_selection_rfc6724,
    ),
    (
        "net::config::route_selection_handles_connected_and_default_routes",
        route_selection_handles_connected_and_default_routes,
    ),
    (
        "net::config::route_selection_prefers_the_longest_prefix",
        route_selection_prefers_the_longest_prefix,
    ),
    (
        "net::config::route_selection_host_gateway_within_connected_subnet_and_ties",
        route_selection_host_gateway_within_connected_subnet_and_ties,
    ),
    (
        "net::config::route_selection_rejects_wrong_family_and_off_link_gateway",
        route_selection_rejects_wrong_family_and_off_link_gateway,
    ),
    (
        "net::config::route_selection_includes_loopback_cidr",
        route_selection_includes_loopback_cidr,
    ),
    (
        "net::config::interface_route_priorities_and_sources",
        interface_route_priorities_and_sources,
    ),
    (
        "net::config::boot_routes_still_require_gateways",
        boot_routes_still_require_gateways,
    ),
    (
        "net::config::defaults_the_backlog_caps",
        defaults_the_backlog_caps,
    ),
    (
        "net::config::parses_the_backlog_caps",
        parses_the_backlog_caps,
    ),
    (
        "net::config::defaults_the_egress_rate_limits",
        defaults_the_egress_rate_limits,
    ),
    (
        "net::config::parses_the_egress_rate_limits",
        parses_the_egress_rate_limits,
    ),
    ("net::dhcp::snapshot", dhcp_snapshot),
    ("net::stats::rx_size_buckets_are_exact", buckets_are_exact),
    (
        "net::stats::every_metric_is_described",
        every_metric_is_described,
    ),
    (
        "net::stats::ip_packet_counters_accumulate_and_wrap",
        ip_packet_counters_accumulate_and_wrap,
    ),
];

const MAX_GLOBAL: usize = DEFAULT_MAX_GLOBAL.get();
const MAX_PER_LISTENER: usize = DEFAULT_MAX_PER_LISTENER.get();
const MINIMAL: &str = "auto_icmp_echo_reply = true\nloopback = true\n";

fn completed_budget() -> (Rc<NetStats>, CompletedBacklog) {
    let stats = Rc::new(NetStats::default());
    let budget = CompletedBacklog::new(stats.clone(), DEFAULT_MAX_GLOBAL, DEFAULT_MAX_PER_LISTENER);
    (stats, budget)
}

fn dummy_pending_socket(id: u64) -> PendingSocket {
    (id, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 80))
}

fn completed_caps_globally() -> Result<(), String> {
    let (stats, budget) = completed_budget();
    let mut queues: Vec<VecDeque<PendingSocket>> = (0..(MAX_GLOBAL / MAX_PER_LISTENER))
        .map(|_| VecDeque::new())
        .collect();
    for (li, q) in queues.iter_mut().enumerate() {
        for si in 0..MAX_PER_LISTENER {
            st_assert!(budget.try_admit(q));
            q.push_back(dummy_pending_socket((li * MAX_PER_LISTENER + si) as u64));
        }
    }
    let mut extra = VecDeque::new();
    st_assert!(!budget.try_admit(&mut extra));
    st_assert_eq!(extra.capacity(), 0);
    st_assert_eq!(budget.remaining_global(), 0);
    st_assert_eq!(stats.tcp_accept_backlog.get(), MAX_GLOBAL as u64);
    st_assert_eq!(stats.tcp_accept_overflow.get(), 1);
    Ok(())
}

fn completed_caps_each_listener() -> Result<(), String> {
    let (stats, budget) = completed_budget();
    let mut q1 = VecDeque::new();
    let mut q2 = VecDeque::new();
    for i in 0..MAX_PER_LISTENER {
        st_assert!(budget.try_admit(&mut q1));
        q1.push_back(dummy_pending_socket(i as u64));
    }
    let full_cap = q1.capacity();
    st_assert_eq!(budget.remaining_for_listener(q1.len()), 0);
    st_assert!(!budget.try_admit(&mut q1));
    st_assert_eq!(q1.capacity(), full_cap);
    st_assert!(budget.try_admit(&mut q2));
    q2.push_back(dummy_pending_socket(99));
    st_assert_eq!(
        stats.tcp_accept_backlog.get(),
        (MAX_PER_LISTENER + 1) as u64
    );
    Ok(())
}

fn completed_release_restores_capacity() -> Result<(), String> {
    let (stats, budget) = completed_budget();
    let mut q1 = VecDeque::new();
    for i in 0..MAX_PER_LISTENER {
        st_assert!(budget.try_admit(&mut q1));
        q1.push_back(dummy_pending_socket(i as u64));
    }
    let _ = q1.pop_front();
    budget.release(1);
    st_assert_eq!(budget.remaining_for_listener(q1.len()), 1);
    st_assert!(budget.try_admit(&mut q1));
    q1.push_back(dummy_pending_socket(100));
    st_assert_eq!(stats.tcp_accept_backlog.get(), MAX_PER_LISTENER as u64);

    let drained = q1.len();
    q1.clear();
    budget.release(drained);
    st_assert_eq!(stats.tcp_accept_backlog.get(), 0);
    st_assert_eq!(budget.remaining_global(), MAX_GLOBAL);
    Ok(())
}

fn orphan_single_pass_reap_and_dead_client_accounting() -> Result<(), String> {
    let queue = OrphanQueue::new(NonZeroUsize::new(16).unwrap());
    let conn_a = SysHandle::from_u64(0xa1);
    let conn_b = SysHandle::from_u64(0xb2);
    let no_tx = |_, _| false;
    st_assert!(queue.is_empty());
    st_assert!(queue.can_admit(true, false, no_tx));

    // Enter MAX_DEAD_CLIENT_ORPHANS + 3 live-client orphans on conn_a across two
    // devices, interleaved with 2 live-client orphans on conn_b.
    let total_a = MAX_DEAD_CLIENT_ORPHANS + 3;
    for idx in 0..total_a {
        let id = (idx + 1) as u64;
        st_assert_eq!(
            queue.enter(id, idx % 2, conn_a, false, false, no_tx),
            Ok(None)
        );
    }
    st_assert_eq!(queue.enter(101, 0, conn_b, false, false, no_tx), Ok(None));
    st_assert_eq!(queue.enter(102, 1, conn_b, false, false, no_tx), Ok(None));
    st_assert!(!queue.is_empty());
    st_assert!(queue.can_admit(true, false, no_tx));

    // Disconnecting conn_a admits its oldest MAX_DEAD_CLIENT_ORPHANS entries in
    // place and evicts the remaining 3 in FIFO order in one pass.
    let mut evicted = Vec::new();
    queue.evict_dead_client_excess(conn_a, no_tx, |id| evicted.push(id));
    let expected_excess: Vec<u64> = ((MAX_DEAD_CLIENT_ORPHANS + 1)..=total_a)
        .map(|i| i as u64)
        .collect();
    st_assert_eq!(evicted, expected_excess);
    st_assert!(!queue.can_admit(true, false, no_tx));
    st_assert!(queue.can_admit(true, true, no_tx));

    // Re-running on conn_a is a no-op; disconnecting conn_b while full evicts all of conn_b.
    let mut repeat = Vec::new();
    queue.evict_dead_client_excess(conn_a, no_tx, |id| repeat.push(id));
    st_assert!(repeat.is_empty());
    let mut evicted_b = Vec::new();
    queue.evict_dead_client_excess(conn_b, no_tx, |id| evicted_b.push(id));
    st_assert_eq!(evicted_b, vec![101, 102]);
    st_assert!(!queue.can_admit(true, false, no_tx));

    // Zero-match reap invokes no eviction and keeps dead_client_count at cap.
    let mut finished = Vec::new();
    queue.reap_finished_for_device(0, |_| false, |id| finished.push(id));
    st_assert!(finished.is_empty());
    st_assert!(!queue.can_admit(true, false, no_tx));

    // Reaping multiple finished sockets on device 0 leaves device 1 untouched and
    // decrements dead_client_count by the exact reaped count (ids 1, 3, 5 -> 3 slots).
    queue.reap_finished_for_device(0, |id| id <= 6, |id| finished.push(id));
    st_assert_eq!(finished, vec![1, 3, 5]);
    st_assert!(queue.can_admit(true, false, no_tx));

    // Exactly 3 new dead-client slots are now available before hitting the cap again.
    for id in [201_u64, 202, 203] {
        st_assert!(queue.can_admit(true, false, no_tx));
        st_assert_eq!(queue.enter(id, 1, conn_b, true, false, no_tx), Ok(None));
    }
    st_assert!(!queue.can_admit(true, false, no_tx));
    st_assert_eq!(queue.enter(299, 1, conn_b, true, false, no_tx), Err(()));

    // Explicit remove and pop_for_pressure also decrement dead_client_count accurately.
    st_assert!(queue.remove(7));
    st_assert!(!queue.remove(7));
    st_assert!(queue.can_admit(true, false, no_tx));
    st_assert_eq!(queue.enter(204, 1, conn_b, true, false, no_tx), Ok(None));
    st_assert!(!queue.can_admit(true, false, no_tx));
    st_assert_eq!(queue.pop_for_pressure(no_tx), Some(2));
    st_assert!(queue.can_admit(true, false, no_tx));

    // Re-entrant `remove` inside `evict` succeeds without RefCell conflict and
    // confirms already-collected entries are no longer queued before eviction.
    let mut batch1 = Vec::new();
    let mut removed_6 = true;
    queue.reap_finished_for_device(
        1,
        |id| id <= 8,
        |id| {
            batch1.push(id);
            if id == 4 {
                removed_6 = queue.remove(6);
            }
        },
    );
    st_assert!(!removed_6);
    st_assert_eq!(batch1, vec![4, 6, 8]);

    let mut rest_dev1 = Vec::new();
    queue.reap_finished_for_device(1, |_| true, |id| rest_dev1.push(id));
    st_assert_eq!(rest_dev1, vec![201, 202, 203, 204]);
    st_assert!(queue.is_empty());

    // Priority at global cap and pressure: empty closes displace empty closes,
    // never unfinished writes; only pending-TX entries or pressure fall back to FIFO.
    let has_tx = |id: u64, _| id >= 1000;
    st_assert_eq!(queue.enter(1001, 0, conn_a, false, true, has_tx), Ok(None));
    st_assert_eq!(queue.enter(301, 0, conn_a, false, false, has_tx), Ok(None));
    for id in 1002_u64..=1015 {
        st_assert_eq!(queue.enter(id, 0, conn_a, false, true, has_tx), Ok(None));
    }
    st_assert!(queue.can_admit(false, false, has_tx));
    st_assert_eq!(
        queue.enter(1016, 0, conn_a, false, true, has_tx),
        Ok(Some(301))
    );
    // All 16 entries now have pending TX: empty closes (live or dead) cannot enter.
    st_assert!(!queue.can_admit(false, false, has_tx));
    st_assert!(!queue.can_admit(true, false, has_tx));
    st_assert_eq!(queue.enter(302, 0, conn_a, false, false, has_tx), Err(()));
    st_assert_eq!(queue.enter(303, 0, conn_b, true, false, has_tx), Err(()));
    st_assert!(queue.can_admit(false, true, has_tx));
    st_assert_eq!(
        queue.enter(1017, 0, conn_a, false, true, has_tx),
        Ok(Some(1001))
    );
    st_assert_eq!(queue.pop_for_pressure(has_tx), Some(1002));
    let mut drained = Vec::new();
    queue.reap_finished_for_device(0, |_| true, |id| drained.push(id));
    st_assert_eq!(drained, (1003_u64..=1017).collect::<Vec<_>>());
    st_assert!(queue.is_empty());

    // Live TX entry positioned *before* 8 empty dead-client entries (victim_pos > i)
    // displaces the oldest empty dead-client entry on disconnect.
    st_assert_eq!(queue.enter(2001, 0, conn_a, false, true, has_tx), Ok(None));
    for id in 401_u64..=(400 + MAX_DEAD_CLIENT_ORPHANS as u64) {
        st_assert_eq!(queue.enter(id, 0, conn_b, true, false, has_tx), Ok(None));
    }
    let mut displaced = Vec::new();
    queue.evict_dead_client_excess(conn_a, has_tx, |id| displaced.push(id));
    st_assert_eq!(displaced, vec![401]);

    // Filling the remaining 7 dead-client slots with TX entries displaces 402..=408;
    // a 9th TX dead-client entry is then rejected without mutating the queue.
    for (idx, id) in (2002_u64..=2008).enumerate() {
        st_assert_eq!(
            queue.enter(id, 0, conn_b, true, true, has_tx),
            Ok(Some(402 + idx as u64))
        );
    }
    st_assert!(!queue.can_admit(true, true, has_tx));
    st_assert_eq!(queue.enter(2009, 0, conn_b, true, true, has_tx), Err(()));
    let mut tx_only = Vec::new();
    queue.reap_finished_for_device(0, |_| true, |id| tx_only.push(id));
    st_assert_eq!(tx_only, (2001_u64..=2008).collect::<Vec<_>>());
    st_assert!(queue.is_empty());
    Ok(())
}

fn device_cfg(cidr: &str, routes: &[(&str, &str)]) -> DeviceCfg {
    let mut device = DeviceCfg::new("02:00:00:00:00:01");
    device.cidrs.push(cidr.parse().unwrap());
    for (network, gateway) in routes {
        device.routes.push(IpRoute {
            ip_network: network.parse().unwrap(),
            gateway: Some(gateway.parse().unwrap()),
        });
    }
    device
}

fn parse_cfg(config: &str) -> Result<NetConfig, String> {
    toml::from_str(&format!("{config}[devices]\n"))
        .map_err(|err| err.to_string())
        .and_then(NetConfig::validate)
}

fn parses_echo_reply_policy() -> Result<(), String> {
    let config: NetConfig =
        toml::from_str("auto_icmp_echo_reply = true\nloopback = true\n[devices]\n").unwrap();
    st_assert!(config.auto_icmp_echo_reply);
    st_assert!(config.loopback);
    st_assert!(config.devices.is_empty());
    Ok(())
}

fn distinguishes_valid_zero_devices_from_invalid_config() -> Result<(), String> {
    let config = parse_cfg("auto_icmp_echo_reply = true\nloopback = false\n")?;
    st_assert!(!config.loopback);
    st_assert!(config.devices.is_empty());

    st_assert!(parse_cfg("auto_icmp_echo_reply = true\nloopback = invalid\n").is_err());
    Ok(())
}

fn device_mac_is_optional() -> Result<(), String> {
    let without: NetConfig =
        toml::from_str("auto_icmp_echo_reply = false\nloopback = true\n[devices.net0]\n")
            .map_err(|err| err.to_string())?;
    st_assert!(without.devices["net0"].mac.is_none());
    st_assert!(!without.devices["net0"].dhcp);
    st_assert!(without.devices["net0"].cidrs.is_empty());
    st_assert!(without.devices["net0"].routes.is_empty());
    st_assert!(without.devices["net0"].dns_servers.is_empty());

    let with: NetConfig = toml::from_str(
        "auto_icmp_echo_reply = false\nloopback = true\n[devices.net0]\n\
         mac = \"02:00:00:00:00:01\"\n",
    )
    .map_err(|err| err.to_string())?;
    st_assert_eq!(
        with.devices["net0"].mac.as_ref().unwrap().raw(),
        [2, 0, 0, 0, 0, 1]
    );
    Ok(())
}

fn dhcp_owns_ipv4_configuration() -> Result<(), String> {
    let config: NetConfig = toml::from_str(
        "auto_icmp_echo_reply = false\nloopback = true\n[devices.net0]\n\
         dhcp = true\ncidrs = [\"2001:db8::2/64\"]\n",
    )
    .map_err(|err| err.to_string())?;
    st_assert!(config.validate()?.devices["net0"].dhcp);

    for static_config in [
        "cidrs = [\"192.0.2.2/24\"]\n",
        "routes = [{ ip_network = \"0.0.0.0/0\", gateway = \"192.0.2.1\" }]\n",
        "dns_servers = [\"192.0.2.53\"]\n",
    ] {
        let parsed: NetConfig = toml::from_str(&format!(
            "auto_icmp_echo_reply = false\nloopback = true\n[devices.net0]\n\
             dhcp = true\n{static_config}"
        ))
        .map_err(|err| err.to_string())?;
        st_assert!(parsed.validate().is_err());
    }
    Ok(())
}

fn ipv6_autoconf_validation() -> Result<(), String> {
    for valid in [
        "dhcp = true\nipv6_autoconf = true\n",
        "ipv6_autoconf = true\ncidrs = [\"192.0.2.2/24\"]\n\
         routes = [{ ip_network = \"0.0.0.0/0\", gateway = \"192.0.2.1\" }]\n",
        "dhcp = true\ncidrs = [\"2001:db8::2/64\"]\n\
         routes = [{ ip_network = \"::/0\", gateway = \"2001:db8::1\" }]\n",
    ] {
        let parsed: NetConfig = toml::from_str(&format!(
            "auto_icmp_echo_reply = false\nloopback = true\n[devices.net0]\n{valid}"
        ))
        .map_err(|err| err.to_string())?;
        parsed.validate()?;
    }

    for invalid in [
        "cidrs = [\"2001:db8::2/64\"]\n",
        "routes = [{ ip_network = \"::/0\", gateway = \"fe80::1\" }]\n",
        "routes = [{ ip_network = \"0.0.0.0/0\", gateway = \"fe80::1\" }]\n",
        "dns_servers = [\"2001:db8::53\"]\n",
    ] {
        let parsed: NetConfig = toml::from_str(&format!(
            "auto_icmp_echo_reply = false\nloopback = true\n[devices.net0]\n\
             ipv6_autoconf = true\n{invalid}"
        ))
        .map_err(|err| err.to_string())?;
        st_assert!(parsed.validate().is_err());
    }
    Ok(())
}

fn ipv6_route_source_selection_rfc6724() -> Result<(), String> {
    // Link-local-only device with RA default route must not leak fe80:: off-link.
    let mut ll_only = device_cfg("fe80::2/64", &[("::/0", "fe80::1")]);
    st_assert_eq!(
        find_route(
            [(0, &ll_only)].into_iter(),
            "2001:db8:9::1".parse().unwrap()
        ),
        None
    );
    st_assert_eq!(
        find_route([(0, &ll_only)].into_iter(), "fe80::1".parse().unwrap()),
        Some((0, "fe80::2".parse().unwrap()))
    );

    // Off-link global destination via fe80::1 picks global source, not fe80::2.
    ll_only.cidrs.push("2001:db8:1::a/64".parse().unwrap());
    st_assert_eq!(
        find_route(
            [(0, &ll_only)].into_iter(),
            "2001:db8:9::1".parse().unwrap()
        ),
        Some((0, "2001:db8:1::a".parse().unwrap()))
    );
    st_assert_eq!(
        find_route([(0, &ll_only)].into_iter(), "fe80::1".parse().unwrap()),
        Some((0, "fe80::2".parse().unwrap()))
    );

    // RFC 6724 Rule 3 avoids deprecated addresses even when sharing a longer prefix.
    ll_only.cidrs.push("2001:db8:2::b/64".parse().unwrap());
    ll_only
        .deprecated_ipv6
        .push("2001:db8:1::a".parse().unwrap());
    st_assert_eq!(
        find_route(
            [(0, &ll_only)].into_iter(),
            "2001:db8:1::99".parse().unwrap()
        ),
        Some((0, "2001:db8:2::b".parse().unwrap()))
    );
    st_assert_eq!(
        find_route(
            [(0, &ll_only)].into_iter(),
            "2001:db8:9::1".parse().unwrap()
        ),
        Some((0, "2001:db8:2::b".parse().unwrap()))
    );

    // L=1, A=0 on-link /64 route with DHCPv6 /128 lease selects /128, not fe80::2.
    let mut dhcpv6_dev = device_cfg("fe80::2/64", &[]);
    dhcpv6_dev.cidrs.push("2001:db8:2::42/128".parse().unwrap());
    dhcpv6_dev.routes.push(IpRoute {
        ip_network: "2001:db8:2::/64".parse().unwrap(),
        gateway: None,
    });
    st_assert_eq!(
        find_route(
            [(0, &dhcpv6_dev)].into_iter(),
            "2001:db8:2::1".parse().unwrap()
        ),
        Some((0, "2001:db8:2::42".parse().unwrap()))
    );

    // Sub-byte RFC 6724 Rule 8 tie-breaking (/65 and /127 common prefixes).
    let mut sub_byte = device_cfg(
        "2001:db8:1:2:4000::1/65",
        &[("::/0", "2001:db8:1:2:4000::fe")],
    );
    sub_byte
        .cidrs
        .push("2001:db8:1:2:8000::1/65".parse().unwrap());
    sub_byte
        .cidrs
        .push("2001:db8:1:2:c000::2/127".parse().unwrap());
    st_assert_eq!(
        find_route(
            [(0, &sub_byte)].into_iter(),
            "2001:db8:1:2:8000::99".parse().unwrap()
        ),
        Some((0, "2001:db8:1:2:8000::1".parse().unwrap()))
    );
    st_assert_eq!(
        find_route(
            [(0, &sub_byte)].into_iter(),
            "2001:db8:1:2:c000::3".parse().unwrap()
        ),
        Some((0, "2001:db8:1:2:c000::2".parse().unwrap()))
    );
    Ok(())
}

fn route_selection_handles_connected_and_default_routes() -> Result<(), String> {
    let net0 = device_cfg("192.168.4.2/24", &[("0.0.0.0/0", "192.168.4.1")]);
    let devices = [(0, &net0)];

    st_assert_eq!(
        find_route(devices.into_iter(), "192.168.4.99".parse().unwrap()),
        Some((0, "192.168.4.2".parse().unwrap()))
    );
    st_assert_eq!(
        find_route(devices.into_iter(), "1.1.1.1".parse().unwrap()),
        Some((0, "192.168.4.2".parse().unwrap()))
    );
    Ok(())
}

fn route_selection_prefers_the_longest_prefix() -> Result<(), String> {
    let net0 = device_cfg("192.168.4.2/24", &[("0.0.0.0/0", "192.168.4.1")]);
    let net1 = device_cfg("192.168.6.2/24", &[("203.0.113.0/24", "192.168.6.1")]);
    let devices = [(0, &net0), (1, &net1)];

    st_assert_eq!(
        find_route(devices.into_iter(), "203.0.113.7".parse().unwrap()),
        Some((1, "192.168.6.2".parse().unwrap()))
    );
    Ok(())
}

fn route_selection_host_gateway_within_connected_subnet_and_ties() -> Result<(), String> {
    // Single device with two IPv4 subnets: /32 gateway via second subnet wins over
    // connected /24; tying /24 gateway, own IP, and unreachable /32 stay on connected.
    let mut multi = device_cfg(
        "10.0.0.2/24",
        &[
            ("10.0.0.99/32", "192.168.1.1"),
            ("10.0.0.0/24", "192.168.1.1"),
            ("10.0.0.2/32", "192.168.1.1"),
            ("10.0.0.88/32", "172.16.0.1"),
        ],
    );
    multi.cidrs.push("192.168.1.2/24".parse().unwrap());
    st_assert_eq!(
        find_route([(0, &multi)].into_iter(), "10.0.0.99".parse().unwrap()),
        Some((0, "192.168.1.2".parse().unwrap()))
    );
    st_assert_eq!(
        find_route([(0, &multi)].into_iter(), "10.0.0.50".parse().unwrap()),
        Some((0, "10.0.0.2".parse().unwrap()))
    );
    st_assert_eq!(
        find_route([(0, &multi)].into_iter(), "10.0.0.2".parse().unwrap()),
        Some((0, "10.0.0.2".parse().unwrap()))
    );
    st_assert_eq!(
        find_route([(0, &multi)].into_iter(), "10.0.0.88".parse().unwrap()),
        Some((0, "10.0.0.2".parse().unwrap()))
    );

    // Across two devices (IPv4 and IPv6): host gateway wins over connected subnet,
    // while equal-prefix connected wins ties regardless of device order.
    let v4_conn = device_cfg("10.0.0.2/24", &[]);
    let v4_gw = device_cfg(
        "192.168.1.2/24",
        &[
            ("10.0.0.99/32", "192.168.1.1"),
            ("10.0.0.0/24", "192.168.1.1"),
        ],
    );
    for devices in [[(0, &v4_conn), (1, &v4_gw)], [(1, &v4_gw), (0, &v4_conn)]] {
        st_assert_eq!(
            find_route(devices.into_iter(), "10.0.0.99".parse().unwrap()),
            Some((1, "192.168.1.2".parse().unwrap()))
        );
        st_assert_eq!(
            find_route(devices.into_iter(), "10.0.0.50".parse().unwrap()),
            Some((0, "10.0.0.2".parse().unwrap()))
        );
    }

    let v6_conn = device_cfg("2001:db8::2/64", &[]);
    let mut v6_gw = device_cfg(
        "fe80::2/64",
        &[
            ("2001:db8::99/128", "fe80::1"),
            ("2001:db8::/64", "fe80::1"),
        ],
    );
    // Link-local-only device with /128 gateway for global dst cannot supply a source.
    for devices in [[(0, &v6_conn), (1, &v6_gw)], [(1, &v6_gw), (0, &v6_conn)]] {
        st_assert_eq!(
            find_route(devices.into_iter(), "2001:db8::99".parse().unwrap()),
            Some((0, "2001:db8::2".parse().unwrap()))
        );
    }
    v6_gw.cidrs.push("2001:db8:2::2/64".parse().unwrap());
    for devices in [[(0, &v6_conn), (1, &v6_gw)], [(1, &v6_gw), (0, &v6_conn)]] {
        st_assert_eq!(
            find_route(devices.into_iter(), "2001:db8::99".parse().unwrap()),
            Some((1, "2001:db8:2::2".parse().unwrap()))
        );
        st_assert_eq!(
            find_route(devices.into_iter(), "2001:db8::50".parse().unwrap()),
            Some((0, "2001:db8::2".parse().unwrap()))
        );
    }

    // NetDev::new filters unusable static routes (off-link, wrong-family, unspecified,
    // subnet-broadcast) out of iface.routes() while keeping valid gateway and interface routes.
    let mut mixed = device_cfg(
        "10.0.0.2/24",
        &[
            ("10.0.0.99/32", "10.0.0.1"),
            ("10.0.0.88/32", "172.16.0.1"),
            ("10.0.0.87/32", "0.0.0.0"),
            ("10.0.0.86/32", "10.0.0.255"),
            ("10.0.0.85/32", "fe80::1"),
            ("2001:db8::99/128", "fe80::1"),
            ("2001:db8::88/128", "2001:db8:9::1"),
        ],
    );
    mixed.cidrs.push("fe80::2/64".parse().unwrap());
    mixed.routes.push(IpRoute {
        ip_network: "198.51.100.0/24".parse().unwrap(),
        gateway: None,
    });
    let dev = NetDev::new(
        "route-filter",
        &mixed,
        &parse_cfg(MINIMAL)?,
        NetstackDevice::Loopback(moto_netstack::phy::Loopback::new(
            moto_netstack::phy::Medium::Ip,
        )),
        Arc::new(AtomicU64::new(1)),
    );
    st_assert_eq!(dev.iface.routes().entries().len(), 3);
    st_assert!(dev.iface.routes().entries().iter().any(|r| {
        r.cidr
            == moto_netstack::wire::IpCidr::new(
                moto_netstack::wire::IpAddress::v4(10, 0, 0, 99),
                32,
            )
            && r.via_router == Some(moto_netstack::wire::IpAddress::v4(10, 0, 0, 1))
    }));
    st_assert!(dev.iface.routes().entries().iter().any(|r| {
        r.cidr
            == moto_netstack::wire::IpCidr::new(
                moto_netstack::wire::IpAddress::v6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x99),
                128,
            )
            && r.via_router
                == Some(moto_netstack::wire::IpAddress::v6(
                    0xfe80, 0, 0, 0, 0, 0, 0, 1,
                ))
    }));
    st_assert!(dev.iface.routes().entries().iter().any(|r| {
        r.cidr
            == moto_netstack::wire::IpCidr::new(
                moto_netstack::wire::IpAddress::v4(198, 51, 100, 0),
                24,
            )
            && r.via_router.is_none()
    }));
    Ok(())
}

fn route_selection_rejects_wrong_family_and_off_link_gateway() -> Result<(), String> {
    let wrong_family = device_cfg("192.168.4.2/24", &[("::/0", "2001:db8::1")]);
    let off_link = device_cfg("192.168.4.2/24", &[("0.0.0.0/0", "10.0.0.1")]);

    st_assert_eq!(
        find_route(
            [(0, &wrong_family)].into_iter(),
            "2001:db8::7".parse().unwrap()
        ),
        None
    );
    st_assert_eq!(
        find_route([(0, &off_link)].into_iter(), "1.1.1.1".parse().unwrap()),
        None
    );
    Ok(())
}

fn route_selection_includes_loopback_cidr() -> Result<(), String> {
    let loopback = device_cfg("127.0.0.1/8", &[]);
    st_assert_eq!(
        find_route([(3, &loopback)].into_iter(), "127.0.0.2".parse().unwrap()),
        Some((3, "127.0.0.1".parse().unwrap()))
    );
    Ok(())
}

fn interface_route_priorities_and_sources() -> Result<(), String> {
    for (physical_cidr, gateway, tunnel_cidr, connected_cidr, remote, default) in [
        (
            "192.0.2.2/24",
            "192.0.2.1",
            "10.30.0.1/32",
            "10.20.0.1/24",
            "10.20.0.7",
            "0.0.0.0/0",
        ),
        (
            "2001:db8::2/64",
            "2001:db8::1",
            "fd00:30::1/128",
            "fd00:20::1/64",
            "fd00:20::7",
            "::/0",
        ),
    ] {
        let remote: IpAddr = remote.parse().unwrap();
        let mut physical = device_cfg(physical_cidr, &[(default, gateway)]);
        let mut tunnel = device_cfg(tunnel_cidr, &[]);
        tunnel.cidrs.push(if remote.is_ipv4() {
            "10.40.0.1/32".parse().unwrap()
        } else {
            "fd00:40::1/128".parse().unwrap()
        });
        tunnel.routes.push(IpRoute {
            ip_network: default.parse().unwrap(),
            gateway: None,
        });
        let tunnel_source = tunnel.cidrs[0].ip();
        for devices in [
            [(0, &physical), (1, &tunnel)],
            [(1, &tunnel), (0, &physical)],
        ] {
            st_assert_eq!(
                find_route(devices.into_iter(), remote),
                Some((1, tunnel_source))
            );
            st_assert_eq!(
                find_route(devices.into_iter(), gateway.parse().unwrap()),
                Some((0, physical.cidrs[0].ip()))
            );
        }

        let connected = device_cfg(connected_cidr, &[]);
        let prefix = connected.cidrs[0].network();
        let prefix = IpNetwork::new(prefix, connected.cidrs[0].prefix()).unwrap();
        physical.routes[0].ip_network = prefix;
        st_assert_eq!(
            find_route([(1, &tunnel), (0, &physical)].into_iter(), remote),
            Some((0, physical.cidrs[0].ip()))
        );
        tunnel.routes[0].ip_network = prefix;
        for devices in [
            [(0, &physical), (1, &tunnel)],
            [(1, &tunnel), (0, &physical)],
        ] {
            st_assert_eq!(
                find_route(devices.into_iter(), remote),
                Some((1, tunnel_source))
            );
            st_assert_eq!(
                find_route(devices.into_iter().chain([(2, &connected)]), remote),
                Some((2, connected.cidrs[0].ip()))
            );
        }

        let host_prefix = if remote.is_ipv4() { 32 } else { 128 };
        tunnel.routes[0].ip_network = IpNetwork::new(remote, host_prefix).unwrap();
        tunnel.cidrs.push(IpNetwork::new(tunnel_source, 0).unwrap());
        tunnel.cidrs.push(connected.cidrs[0]);
        st_assert_eq!(
            find_route([(1, &tunnel)].into_iter(), remote),
            Some((1, connected.cidrs[0].ip()))
        );
        tunnel.cidrs.clear();
        tunnel.cidrs.push(if remote.is_ipv4() {
            "2001:db8::2/64".parse().unwrap()
        } else {
            "192.0.2.2/24".parse().unwrap()
        });
        st_assert_eq!(find_route([(1, &tunnel)].into_iter(), remote), None);
    }
    Ok(())
}

fn boot_routes_still_require_gateways() -> Result<(), String> {
    st_assert!(toml::from_str::<IpRoute>("ip_network = '0.0.0.0/0'").is_err());
    let route: IpRoute = toml::from_str("ip_network = '0.0.0.0/0'\ngateway = '192.0.2.1'")
        .map_err(|err| err.to_string())?;
    st_assert_eq!(route.gateway, Some("192.0.2.1".parse().unwrap()));
    Ok(())
}

fn defaults_the_backlog_caps() -> Result<(), String> {
    let config = parse_cfg(MINIMAL)?;
    st_assert_eq!(config.max_backlog_global, ram_scaled(DEFAULT_MAX_GLOBAL));
    st_assert_eq!(
        config.max_backlog_per_listener,
        ram_scaled(DEFAULT_MAX_PER_LISTENER)
    );
    Ok(())
}

fn parses_the_backlog_caps() -> Result<(), String> {
    let config = parse_cfg(&format!(
        "{MINIMAL}max_backlog_global = 16\nmax_backlog_per_listener = 8\n"
    ))?;
    st_assert_eq!(config.max_backlog_global.get(), 16);
    st_assert_eq!(config.max_backlog_per_listener.get(), 8);

    st_assert!(parse_cfg(&format!("{MINIMAL}max_backlog_global = 0\n")).is_err());
    st_assert!(parse_cfg(&format!("{MINIMAL}max_backlog_per_listener = 0\n")).is_err());
    Ok(())
}

fn defaults_the_egress_rate_limits() -> Result<(), String> {
    let config = parse_cfg(MINIMAL)?;
    st_assert_eq!(config.max_icmp_error_rate, DEFAULT_MAX_ICMP_ERROR_RATE);
    st_assert_eq!(config.max_rst_rate, DEFAULT_MAX_RST_RATE);
    st_assert_eq!(config.max_syn_cookie_rate, DEFAULT_MAX_SYN_COOKIE_RATE);
    Ok(())
}

fn parses_the_egress_rate_limits() -> Result<(), String> {
    let config = parse_cfg(&format!(
        "{MINIMAL}max_icmp_error_rate = 75\nmax_rst_rate = 50\nmax_syn_cookie_rate = 4000\n"
    ))?;
    st_assert_eq!(config.max_icmp_error_rate.get(), 75);
    st_assert_eq!(config.max_rst_rate.get(), 50);
    st_assert_eq!(config.max_syn_cookie_rate.get(), 4000);

    st_assert!(parse_cfg(&format!("{MINIMAL}max_icmp_error_rate = 0\n")).is_err());
    st_assert!(parse_cfg(&format!("{MINIMAL}max_rst_rate = 0\n")).is_err());
    st_assert!(parse_cfg(&format!("{MINIMAL}max_syn_cookie_rate = 0\n")).is_err());
    Ok(())
}

fn dhcp_snapshot() -> Result<(), String> {
    let net_cfg: NetConfig =
        toml::from_str("auto_icmp_echo_reply = false\nloopback = true\n[devices]\n").unwrap();
    let mut cfg = DeviceCfg::new("02:00:00:00:00:01");
    cfg.dhcp = true;
    cfg.ipv6_autoconf = true;
    // TOML encoding must preserve arbitrary configuration names without
    // interpreting dots or quotes as extra tables or fields.
    let name = "net.\"0";
    let mut devices = Devices::default();
    let idx = devices.push(NetDev::new(
        name,
        &cfg,
        &net_cfg,
        NetstackDevice::Loopback(moto_netstack::phy::Loopback::new(
            moto_netstack::phy::Medium::Ip,
        )),
        Arc::new(AtomicU64::new(1)),
    ));
    let mut lease = dhcp::Lease {
        address: "192.0.2.10/24".into(),
        router: Some("192.0.2.1".parse().unwrap()),
        dns_servers: vec!["192.0.2.53".parse().unwrap()],
        server_address: "192.0.2.2".parse().unwrap(),
        server_identifier: "192.0.2.3".parse().unwrap(),
        acquired_at_unix_ms: 100,
        renew_at_unix_ms: 500,
        rebind_at_unix_ms: 875,
        expires_at_unix_ms: 1000,
    };
    let v6_stateful = dhcp::Ipv6Lease {
        address: Some("2001:db8:2::42/128".into()),
        dns_servers: vec!["2001:db8::53".parse().unwrap()],
        server_id: "00030001525400000001".into(),
        acquired_at_unix_ms: 100,
        renew_at_unix_ms: Some(500),
        rebind_at_unix_ms: Some(800),
        expires_at_unix_ms: Some(1000),
    };
    let v6_stateless = dhcp::Ipv6Lease {
        address: None,
        dns_servers: vec!["2001:db8::54".parse().unwrap()],
        server_id: "00030001525400000002".into(),
        acquired_at_unix_ms: 200,
        renew_at_unix_ms: None,
        rebind_at_unix_ms: None,
        expires_at_unix_ms: None,
    };
    for generation in 0..3 {
        if generation == 1 {
            lease.expires_at_unix_ms = 2000;
        }
        devices[idx].dhcp_details = (generation != 2).then(|| lease.clone());
        devices[idx].dhcpv6_details = match generation {
            0 => Some(v6_stateful.clone()),
            1 => Some(v6_stateless.clone()),
            _ => None,
        };
        let text = dhcp::snapshot(&devices).map_err(|error| error.to_string())?;
        let value: toml::Value = toml::from_str(&text).map_err(|error| error.to_string())?;
        st_assert_eq!(value["active_devices"][0].as_str(), Some(name));
        let device = &value["devices"][name];
        if generation == 2 {
            st_assert!(device.get("lease").is_none());
            st_assert!(device.get("ipv6_lease").is_none());
        } else {
            let state = &device["lease"];
            st_assert_eq!(state["address"].as_str(), Some("192.0.2.10/24"));
            st_assert_eq!(state["server_identifier"].as_str(), Some("192.0.2.3"));
            st_assert_eq!(state["dns_servers"][0].as_str(), Some("192.0.2.53"));
            st_assert_eq!(
                state["expires_at_unix_ms"].as_integer(),
                Some(lease.expires_at_unix_ms)
            );
            let v6 = &device["ipv6_lease"];
            if generation == 0 {
                st_assert_eq!(v6["address"].as_str(), Some("2001:db8:2::42/128"));
                st_assert_eq!(v6["dns_servers"][0].as_str(), Some("2001:db8::53"));
                st_assert_eq!(v6["expires_at_unix_ms"].as_integer(), Some(1000));
            } else {
                st_assert!(v6.get("address").is_none());
                st_assert!(v6.get("expires_at_unix_ms").is_none());
                st_assert_eq!(v6["dns_servers"][0].as_str(), Some("2001:db8::54"));
            }
        }
    }
    Ok(())
}

fn buckets_are_exact() -> Result<(), String> {
    for (idx, bound) in RX_SIZE_BUCKETS.iter().enumerate() {
        st_assert_eq!(rx_size_bucket(*bound), idx);
        st_assert_eq!(rx_size_bucket(bound + 1), idx + 1);
    }
    st_assert_eq!(rx_size_bucket(0), 0);
    st_assert_eq!(rx_size_bucket(usize::MAX), RX_SIZE_BUCKETS.len());
    st_assert!(RX_SIZE_BUCKETS.is_sorted());
    Ok(())
}

fn ip_packet_counters_accumulate_and_wrap() -> Result<(), String> {
    let stats = NetStats::default();
    stats.ipv4_fragments_rx.set(u64::MAX);
    stats.add_ip_packet_stats(moto_netstack::iface::IpPacketStats {
        ipv4_fragments_rx: 2,
        reassembly_range_limit_drops: 3,
        pmtu_updates_accepted: 5,
        ..Default::default()
    });

    st_assert_eq!(stats.ipv4_fragments_rx.get(), 1);
    st_assert_eq!(stats.reassembly_range_limit_drops.get(), 3);
    st_assert_eq!(stats.pmtu_updates_accepted.get(), 5);
    st_assert_eq!(stats.ipv6_fragments_rx.get(), 0);
    Ok(())
}

fn every_metric_is_described() -> Result<(), String> {
    let described: Vec<u32> = descriptors().iter().map(|desc| desc.metric).collect();
    let reported: Vec<u32> = NetStats::default()
        .entries(0)
        .iter()
        .map(|entry| entry.metric)
        .collect();

    let mut seen = described.clone();
    seen.sort_unstable();
    seen.dedup();
    st_assert_eq!(seen.len(), described.len());
    st_assert_eq!(described, reported);
    Ok(())
}
