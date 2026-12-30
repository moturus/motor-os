//! Network device, device-table, and packet-device self-tests.

use crate::runtime::net::{
    config::{DeviceCfg, IpRoute, NetConfig, find_route},
    device::{
        BIG_BUF_SIZE, BufCache, DEFAULT_IP_MTU, DEFAULT_MAX_ICMP_ERROR_RATE, DEFAULT_MAX_RST_RATE,
        DEFAULT_MAX_SYN_COOKIE_RATE, DEFAULT_NEIGHBOR_SOLICIT_RATE,
        DEFAULT_NEIGHBOR_SOLICIT_RESERVE, DhcpUpdate, EPHEMERAL_PORT_MAX, EPHEMERAL_PORT_MIN,
        MAX_IP_MTU, NetDev, NetstackDevice, REPLY_BYTE_LIMIT, RxMeta, RxQueue, SMALL_BUF_SIZE,
        TxKind, TxQueueState, VirtioTxToken, allocate_rx_refill, apply_dhcp_update,
        ephemeral_scan_start, find_ephemeral_port, frame_mtu, iface_config, sync_dhcpv6_details,
        sync_ipv6_autoconf, tsval,
    },
    devices::Devices,
    dhcp,
    packet_device::{PacketDevice, QUEUE_SIZE},
    stats::NetStats,
};
use crate::self_tests::{SelfTest, st_assert, st_assert_eq};
use futures::FutureExt;
use ipnetwork::IpNetwork;
use moto_netstack::phy::{Device, RxToken, TxToken};
use moto_sdk::iobuf::VirtioIoBuf;
use std::net::{IpAddr, Ipv4Addr};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

pub(super) const TESTS: &[SelfTest] = &[
    (
        "net::device::packet_interface_owns_its_configuration",
        packet_interface_owns_its_configuration,
    ),
    (
        "net::device::interfaces_do_not_share_a_seed",
        interfaces_do_not_share_a_seed,
    ),
    (
        "net::device::interfaces_do_not_share_an_isn_key",
        interfaces_do_not_share_an_isn_key,
    ),
    (
        "net::device::only_the_loopback_device_is_a_loopback_iface",
        only_the_loopback_device_is_a_loopback_iface,
    ),
    (
        "net::device::external_ephemeral_ports_are_random",
        external_ephemeral_ports_are_random,
    ),
    (
        "net::device::loopback_ephemeral_ports_are_lowest_free",
        loopback_ephemeral_ports_are_lowest_free,
    ),
    (
        "net::device::the_ephemeral_scan_wraps",
        the_ephemeral_scan_wraps,
    ),
    (
        "net::device::the_frame_mtu_survives_the_round_trip",
        the_frame_mtu_survives_the_round_trip,
    ),
    (
        "net::device::the_timestamp_clock_is_offset_and_advances",
        the_timestamp_clock_is_offset_and_advances,
    ),
    (
        "net::device::a_large_config_is_installed_whole",
        a_large_config_is_installed_whole,
    ),
    (
        "net::device::dhcp_lease_updates_are_reversible",
        dhcp_lease_updates_are_reversible,
    ),
    (
        "net::device::ipv6_autoconf_sync_and_dual_stack_dhcpv4_coexistence",
        ipv6_autoconf_sync_and_dual_stack_dhcpv4_coexistence,
    ),
    (
        "net::device::only_external_devices_rate_limit_egress",
        only_external_devices_rate_limit_egress,
    ),
    (
        "net::device::rx_ring_refills_after_transient_allocation_failure",
        rx_ring_refills_after_transient_allocation_failure,
    ),
    (
        "net::device::buf_cache_recycles_small_buffers_and_wakes_rx_refill",
        buf_cache_recycles_small_buffers_and_wakes_rx_refill,
    ),
    (
        "net::device::tx_token_refusal_cancels_reservation_and_cached_dma_emits",
        tx_token_refusal_cancels_reservation_and_cached_dma_emits,
    ),
    (
        "net::device::rx_queue_is_bounded_and_reopens",
        rx_queue_is_bounded_and_reopens,
    ),
    (
        "net::device::tx_queue_is_bounded_and_reopens",
        tx_queue_is_bounded_and_reopens,
    ),
    (
        "net::device::removal_cancels_icmp_probes",
        removal_cancels_icmp_probes,
    ),
    (
        "net::devices::removed_indices_stay_vacant_and_resources_retire",
        removed_indices_stay_vacant_and_resources_retire,
    ),
    (
        "net::packet_device::bounded_queues_own_storage_and_restore_capacity",
        bounded_queues_own_storage_and_restore_capacity,
    ),
];

fn net_cfg() -> NetConfig {
    toml::from_str("auto_icmp_echo_reply = false\nloopback = true\n[devices]\n").unwrap()
}

fn packet_interface_owns_its_configuration() -> Result<(), String> {
    let stats = Rc::new(NetStats::default());
    let packet = PacketDevice::new(1420, stats.clone()).map_err(|error| error.to_string())?;
    let cidrs: Vec<IpNetwork> = vec![
        "10.50.0.1/24".parse().unwrap(),
        "fd50::1/64".parse().unwrap(),
    ];
    let addresses = cidrs.iter().map(IpNetwork::ip).collect::<Vec<_>>();
    let cfg = DeviceCfg {
        mac: None,
        dhcp: false,
        ipv6_autoconf: false,
        routes: cidrs
            .iter()
            .map(|cidr| IpRoute {
                ip_network: IpNetwork::new(cidr.network(), cidr.prefix()).unwrap(),
                gateway: None,
            })
            .collect(),
        cidrs,
        dns_servers: Vec::new(),
        deprecated_ipv6: Vec::new(),
    };
    let mut device = NetDev::try_new(
        "wg_fixture".into(),
        cfg,
        (&net_cfg()).into(),
        NetstackDevice::Packet(packet),
        Arc::new(AtomicU64::new(1)),
    )
    .map_err(|error| error.to_string())?;
    st_assert!(device.is_packet() && device.is_external());
    st_assert_eq!(device.ip_mtu(), 1420);
    st_assert_eq!(device.ip_addesses(), addresses);
    st_assert!(device.dhcp_socket.is_none());
    let mut installed = (0, false);
    device.iface.routes_mut().update(|routes| {
        installed = (
            routes.len(),
            routes.iter().all(|route| route.via_router.is_none()),
        );
    });
    st_assert_eq!(installed, (2, true));
    st_assert!(stats.packet_buffer_bytes.get() >= 1420 * 128);
    drop(device);
    st_assert_eq!(stats.packet_buffer_bytes.get(), 0);
    Ok(())
}

fn removal_cancels_icmp_probes() -> Result<(), String> {
    let mut device = NetDev::new(
        "wg0",
        &DeviceCfg::new("02:00:00:00:00:01"),
        &net_cfg(),
        NetstackDevice::Loopback(moto_netstack::phy::Loopback::new(
            moto_netstack::phy::Medium::Ip,
        )),
        Arc::new(AtomicU64::new(1)),
    );
    let (first, mut first_removed) = device.get_icmp_identifier().unwrap();
    let (second, mut second_removed) = device.get_icmp_identifier().unwrap();
    st_assert!(first != second);
    st_assert!((&mut first_removed).now_or_never().is_none());
    st_assert!((&mut second_removed).now_or_never().is_none());
    device.stop_polling();
    st_assert!(first_removed.now_or_never().unwrap().is_err());
    st_assert!(second_removed.now_or_never().unwrap().is_err());
    device.free_icmp_identifier(first);
    device.free_icmp_identifier(second);
    st_assert!(device.icmp_identifiers_in_use.is_empty());
    Ok(())
}

fn rx_ring_refills_after_transient_allocation_failure() -> Result<(), String> {
    let mut deficit = 2;

    let first = allocate_rx_refill(&mut deficit, || Some(1_u8));
    st_assert_eq!(first, Some(1));
    st_assert_eq!(deficit, 1);

    let failed = allocate_rx_refill(&mut deficit, || None::<u8>);
    st_assert_eq!(failed, None);
    st_assert_eq!(deficit, 1);

    let second = allocate_rx_refill(&mut deficit, || Some(2_u8));
    st_assert_eq!(second, Some(2));
    st_assert_eq!(deficit, 0);

    let mut calls = 0;
    st_assert_eq!(
        allocate_rx_refill::<()>(&mut deficit, || {
            calls += 1;
            Some(())
        }),
        None
    );
    st_assert_eq!(calls, 0);
    Ok(())
}

fn buf_cache_recycles_small_buffers_and_wakes_rx_refill() -> Result<(), String> {
    let cache = BufCache::default();
    let small_a = VirtioIoBuf::new_for_dma(SMALL_BUF_SIZE)
        .ok_or_else(|| "could not allocate small DMA self-test buffer".to_owned())?;
    let small_b = VirtioIoBuf::new_for_dma(SMALL_BUF_SIZE)
        .ok_or_else(|| "could not allocate small DMA self-test buffer".to_owned())?;
    let big = VirtioIoBuf::new_for_dma(BIG_BUF_SIZE)
        .ok_or_else(|| "could not allocate big DMA self-test buffer".to_owned())?;
    let phys_a = small_a.phys_addr();
    let phys_b = small_b.phys_addr();
    let phys_big = big.phys_addr();

    let mut waiting = std::pin::pin!(cache.small_notified());
    st_assert!(waiting.as_mut().now_or_never().is_none());

    // Recycling a big TSO buffer must not spuriously wake RX small-buffer refill.
    cache.push_buf(big);
    st_assert!(waiting.as_mut().now_or_never().is_none());

    // Recycling a small buffer wakes the refill waiter immediately.
    cache.push_buf(small_a);
    st_assert!(waiting.as_mut().now_or_never().is_some());
    cache.push_buf(small_b);

    let mut deficit = 2;
    let mut recovered = Vec::new();
    while let Some(buf) = allocate_rx_refill(&mut deficit, || cache.pop_buf(SMALL_BUF_SIZE)) {
        recovered.push(buf.phys_addr());
    }
    st_assert_eq!(deficit, 0);
    st_assert_eq!(recovered, vec![phys_b, phys_a]);

    let popped_big = cache.pop_buf(BIG_BUF_SIZE).unwrap();
    st_assert_eq!(popped_big.phys_addr(), phys_big);
    Ok(())
}

fn tx_token_refusal_cancels_reservation_and_cached_dma_emits() -> Result<(), String> {
    use moto_netstack::phy::PacketMeta;
    use std::cell::RefCell;

    let tx_queue = Rc::new(RefCell::new(TxQueueState::new(4, false)));
    let tx_notify = Rc::new(moto_sdk::async_runtime::LocalNotify::new());
    let buf_cache = BufCache::default();
    let stats = Rc::new(NetStats::default());

    // 1. Egress refusal returns `None` without invoking closure, cancels egress
    // reservation, and leaves `tx_notify` idle.
    let (res, kind) = tx_queue.borrow_mut().reserve().unwrap();
    st_assert_eq!(tx_queue.borrow().egress_bytes, SMALL_BUF_SIZE);
    let mut token = VirtioTxToken::new(
        tx_queue.clone(),
        tx_notify.clone(),
        buf_cache.clone(),
        stats.clone(),
        res,
        kind,
    );
    let mut meta = PacketMeta::default();
    meta.tcp_reset = true;
    token.set_meta(meta);
    let mut called = false;
    let refused = token.consume(SMALL_BUF_SIZE + 1, |_| {
        called = true;
    });
    st_assert_eq!(refused, None);
    st_assert!(!called);
    st_assert_eq!(tx_queue.borrow().egress_bytes, 0);
    st_assert_eq!(tx_queue.borrow().reply_bytes, 0);
    st_assert!(tx_queue.borrow().work.is_empty());
    st_assert!(tx_notify.notified().now_or_never().is_none());
    st_assert_eq!(stats.device_tx_allocation_drops.get(), 1);
    st_assert_eq!(stats.tcp_abort_failed.get(), 0);

    // 2. Reply refusal returns `None` without invoking closure and cancels reply reservation.
    let (res, kind) = tx_queue.borrow_mut().reserve_reply().unwrap();
    st_assert_eq!(tx_queue.borrow().reply_bytes, SMALL_BUF_SIZE);
    let mut token = VirtioTxToken::new(
        tx_queue.clone(),
        tx_notify.clone(),
        buf_cache.clone(),
        stats.clone(),
        res,
        kind,
    );
    token.set_meta(meta);
    let refused = token.consume(SMALL_BUF_SIZE + 1, |_| {
        called = true;
    });
    st_assert_eq!(refused, None);
    st_assert!(!called);
    st_assert_eq!(tx_queue.borrow().egress_bytes, 0);
    st_assert_eq!(tx_queue.borrow().reply_bytes, 0);
    st_assert!(tx_queue.borrow().work.is_empty());
    st_assert!(tx_notify.notified().now_or_never().is_none());
    st_assert_eq!(stats.device_tx_allocation_drops.get(), 2);
    st_assert_eq!(stats.tcp_abort_failed.get(), 0);

    // 3. `consume` with a cached DMA buffer populates the packet, queues it, and wakes TX.
    let cached = VirtioIoBuf::new_for_dma(SMALL_BUF_SIZE)
        .ok_or_else(|| "could not allocate TX self-test DMA buffer".to_owned())?;
    let cached_phys = cached.phys_addr();
    buf_cache.push_buf(cached);
    let (res, kind) = tx_queue.borrow_mut().reserve().unwrap();
    let token = VirtioTxToken::new(
        tx_queue.clone(),
        tx_notify.clone(),
        buf_cache,
        stats.clone(),
        res,
        kind,
    );
    let emitted = token.consume(64, |slice| {
        slice.fill(0x5a);
        slice.len()
    });
    st_assert_eq!(emitted, Some(64));
    st_assert_eq!(stats.device_tx_allocation_drops.get(), 2);
    st_assert_eq!(tx_queue.borrow().work.len(), 1);
    st_assert_eq!(tx_queue.borrow().egress_bytes, SMALL_BUF_SIZE);
    st_assert!(tx_notify.notified().now_or_never().is_some());
    let (popped, _) = tx_queue.borrow_mut().pop_front();
    let (pkt, tso) = popped.unwrap();
    st_assert_eq!((pkt.phys_addr(), pkt.len(), tso), (cached_phys, 64, 0));
    let bytes: &[u8] = pkt.as_ref();
    st_assert!(bytes.iter().all(|&b| b == 0x5a));
    st_assert_eq!(tx_queue.borrow().egress_bytes, 0);
    Ok(())
}

fn rx_queue_is_bounded_and_reopens() -> Result<(), String> {
    let queue = RxQueue::new(2);
    let frame = |len| {
        let mut buf = VirtioIoBuf::new_for_dma(SMALL_BUF_SIZE)
            .ok_or_else(|| "could not allocate RX self-test buffer".to_owned())?;
        buf.set_len(len);
        Ok::<_, String>((buf, RxMeta::default()))
    };
    st_assert!(queue.pop_front().is_none());
    queue.push_back(frame(10)?);
    st_assert!(queue.wait_for_space().now_or_never().is_some());
    queue.push_back(frame(20)?);

    let mut waiting = std::pin::pin!(queue.wait_for_space());
    st_assert!(waiting.as_mut().now_or_never().is_none());
    st_assert_eq!(queue.pop_front().unwrap().0.len(), 10);
    st_assert!(waiting.as_mut().now_or_never().is_some());
    queue.push_back(frame(30)?);
    st_assert!(queue.wait_for_space().now_or_never().is_none());
    st_assert_eq!(queue.pop_front().unwrap().0.len(), 20);
    st_assert_eq!(queue.pop_front().unwrap().0.len(), 30);
    st_assert!(queue.pop_front().is_none());
    Ok(())
}

fn tx_queue_is_bounded_and_reopens() -> Result<(), String> {
    let max_replies = REPLY_BYTE_LIMIT / SMALL_BUF_SIZE;
    let tagged_buf = |size: usize, src: [u8; 4]| -> Result<VirtioIoBuf, String> {
        let mut buf = VirtioIoBuf::new_for_dma(size)
            .ok_or_else(|| "could not allocate TX self-test buffer".to_owned())?;
        buf.set_len(34);
        let bytes: &mut [u8] = buf.as_mut();
        bytes[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        bytes[14] = 0x45;
        bytes[16..18].copy_from_slice(&20u16.to_be_bytes());
        bytes[26..30].copy_from_slice(&src);
        Ok(buf)
    };

    for (tso, size) in [(false, SMALL_BUF_SIZE), (true, BIG_BUF_SIZE)] {
        let mut queue = TxQueueState::new(2 * size / SMALL_BUF_SIZE, tso);
        st_assert_eq!(queue.reserve(), Some((size, TxKind::Egress)));
        queue.cancel_reservation(size, TxKind::Egress);
        st_assert_eq!(queue.egress_bytes, 0);
        for _ in 0..2 {
            let (res, kind) = queue.reserve().ok_or("unexpected TX exhaustion")?;
            queue.push_packet(tagged_buf(size, [10, 0, 0, 1])?, 0, res, kind);
        }
        st_assert_eq!(queue.egress_bytes, queue.egress_limit);
        st_assert!(queue.reserve().is_none());
        st_assert!(queue.take_exhausted());
        st_assert!(!queue.take_exhausted());

        for _ in 0..max_replies {
            let (res, kind) = queue.reserve_reply().ok_or("missing reply headroom")?;
            queue.push_packet(tagged_buf(SMALL_BUF_SIZE, [10, 0, 0, 2])?, 0, res, kind);
        }
        st_assert_eq!(queue.reply_bytes, REPLY_BYTE_LIMIT);
        st_assert!(queue.reserve_reply().is_none());
        st_assert!(!queue.take_exhausted());

        let (packet, reopened) = queue.pop_front();
        st_assert!(packet.is_some() && reopened);
        let (packet, reopened) = queue.pop_front();
        st_assert!(packet.is_some() && !reopened);
        for _ in 0..max_replies {
            let (reply, reopened) = queue.pop_front();
            st_assert!(reply.is_some() && !reopened);
        }
        st_assert_eq!(queue.egress_bytes, 0);
        st_assert_eq!(queue.reply_bytes, 0);

        let mut spare = TxQueueState::new(2 * size / SMALL_BUF_SIZE, tso);
        for i in 0..max_replies {
            let (res, kind) = spare.reserve_reply().ok_or("missing dedicated reply")?;
            st_assert_eq!((res, kind), (SMALL_BUF_SIZE, TxKind::Reply));
            let src = if i == 0 { [10, 0, 0, 9] } else { [10, 0, 0, 3] };
            spare.push_packet(tagged_buf(SMALL_BUF_SIZE, src)?, 0, res, kind);
        }
        let (res, kind) = spare.reserve_reply().ok_or("missing spillover reply")?;
        st_assert_eq!((res, kind), (SMALL_BUF_SIZE, TxKind::Egress));
        spare.cancel_reservation(res, kind);
        st_assert_eq!(spare.egress_bytes, 0);
        let (res, kind) = spare.reserve_reply().ok_or("missing spillover reply")?;
        st_assert_eq!((res, kind), (SMALL_BUF_SIZE, TxKind::Egress));
        spare.push_packet(tagged_buf(SMALL_BUF_SIZE, [10, 0, 0, 3])?, 0, res, kind);
        st_assert!(spare.writable());
        st_assert!(!spare.take_exhausted());

        let (res, kind) = spare.reserve().ok_or("preserved egress slot missing")?;
        spare.push_packet(tagged_buf(size, [10, 0, 0, 3])?, 0, res, kind);
        st_assert!(!spare.writable());
        st_assert!(spare.reserve().is_none());
        st_assert!(spare.reserve_reply().is_none());

        spare.discard_source(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)));
        st_assert_eq!(spare.reply_bytes, REPLY_BYTE_LIMIT - SMALL_BUF_SIZE);
        st_assert!(!spare.writable());
        for _ in 0..(max_replies - 1) {
            let (pkt, reopened) = spare.pop_front();
            st_assert!(pkt.is_some() && !reopened);
        }
        let (spill, reopened) = spare.pop_front();
        st_assert!(spill.is_some() && reopened);
        spare.discard_source(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)));
        st_assert_eq!(spare.egress_bytes, 0);
        st_assert_eq!(spare.reply_bytes, 0);
    }
    Ok(())
}

fn only_external_devices_rate_limit_egress() -> Result<(), String> {
    let cfg = net_cfg();

    let external = iface_config(
        moto_netstack::wire::HardwareAddress::Ip,
        &(&cfg).into(),
        true,
        false,
    );
    st_assert_eq!(
        external.icmp_error_rate_limit,
        DEFAULT_MAX_ICMP_ERROR_RATE.get()
    );
    st_assert_eq!(external.tcp_rst_rate_limit, DEFAULT_MAX_RST_RATE.get());
    st_assert_eq!(
        external.tcp_cookie_rate_limit,
        DEFAULT_MAX_SYN_COOKIE_RATE.get()
    );
    st_assert_eq!(
        external.discovery_silent_time,
        moto_netstack::time::Duration::from_millis(50)
    );
    st_assert_eq!(
        external.neighbor_solicit_rate_limit,
        DEFAULT_NEIGHBOR_SOLICIT_RATE
    );
    st_assert_eq!(
        external.neighbor_solicit_reserve,
        DEFAULT_NEIGHBOR_SOLICIT_RESERVE
    );
    st_assert_eq!(
        external.tcp_max_half_open_global,
        cfg.max_backlog_global.get()
    );
    st_assert_eq!(
        external.tcp_max_half_open_per_listener,
        cfg.max_backlog_per_listener.get()
    );
    st_assert_eq!(
        external.tcp_max_backlog_global,
        cfg.max_backlog_global.get()
    );
    st_assert_eq!(
        external.tcp_max_backlog_per_listener,
        cfg.max_backlog_per_listener.get()
    );

    let loopback = iface_config(
        moto_netstack::wire::HardwareAddress::Ip,
        &(&cfg).into(),
        false,
        false,
    );
    st_assert!(!loopback.slaac);
    let eth_autoconf = iface_config(
        moto_netstack::wire::HardwareAddress::Ethernet(moto_netstack::wire::EthernetAddress([
            2, 0, 0, 0, 0, 1,
        ])),
        &(&cfg).into(),
        true,
        true,
    );
    st_assert!(eth_autoconf.slaac);
    let ip_autoconf = iface_config(
        moto_netstack::wire::HardwareAddress::Ip,
        &(&cfg).into(),
        true,
        true,
    );
    st_assert!(!ip_autoconf.slaac);
    st_assert_eq!(loopback.icmp_error_rate_limit, 0);
    st_assert_eq!(loopback.tcp_rst_rate_limit, 0);
    st_assert_eq!(loopback.tcp_cookie_rate_limit, 0);
    st_assert_eq!(loopback.neighbor_solicit_rate_limit, 0);
    st_assert_eq!(loopback.neighbor_solicit_reserve, 0);
    st_assert_eq!(
        loopback.tcp_max_half_open_global,
        cfg.max_backlog_global.get()
    );
    st_assert_eq!(
        loopback.tcp_max_half_open_per_listener,
        cfg.max_backlog_per_listener.get()
    );
    st_assert_eq!(
        loopback.tcp_max_backlog_global,
        cfg.max_backlog_global.get()
    );
    st_assert_eq!(
        loopback.tcp_max_backlog_per_listener,
        cfg.max_backlog_per_listener.get()
    );
    Ok(())
}

fn a_large_config_is_installed_whole() -> Result<(), String> {
    const ENTRIES: usize = 100;

    let mut cfg = DeviceCfg::new("02:00:00:00:00:7f");
    for n in 1..=ENTRIES {
        cfg.cidrs.push(
            format!("10.{n}.0.1/16")
                .parse()
                .map_err(|e| format!("{}:{}: {e:?}", file!(), line!()))?,
        );
        cfg.routes.push(IpRoute {
            ip_network: format!("10.{n}.0.0/16")
                .parse()
                .map_err(|e| format!("{}:{}: {e:?}", file!(), line!()))?,
            gateway: (n % 2 == 0).then_some(IpAddr::V4(Ipv4Addr::new(10, n as u8, 0, 254))),
        });
    }

    let mut dev = NetDev::new(
        "self-test",
        &cfg,
        &net_cfg(),
        NetstackDevice::Loopback(moto_netstack::phy::Loopback::new(
            moto_netstack::phy::Medium::Ip,
        )),
        Arc::new(AtomicU64::new(1)),
    );

    st_assert_eq!(dev.iface.ip_addrs().len(), ENTRIES);

    let mut routes = 0;
    let mut interface_routes = 0;
    dev.iface.routes_mut().update(|storage| {
        routes = storage.len();
        interface_routes = storage
            .iter()
            .filter(|route| route.via_router.is_none())
            .count();
    });
    st_assert_eq!(routes, ENTRIES);
    st_assert_eq!(interface_routes, ENTRIES / 2);
    Ok(())
}

fn dhcp_lease_updates_are_reversible() -> Result<(), String> {
    let mut cfg = DeviceCfg::new("02:00:00:00:00:7f");
    cfg.cidrs.push("2001:db8::2/64".parse().unwrap());
    cfg.routes.push(IpRoute {
        ip_network: "::/0".parse().unwrap(),
        gateway: Some("2001:db8::1".parse().unwrap()),
    });
    let mut dev = NetDev::new(
        "self-test",
        &cfg,
        &net_cfg(),
        NetstackDevice::Loopback(moto_netstack::phy::Loopback::new(
            moto_netstack::phy::Medium::Ip,
        )),
        Arc::new(AtomicU64::new(1)),
    );

    let configured = DhcpUpdate::Configured {
        address: "192.0.2.10/24".parse().unwrap(),
        router: Some("192.0.2.1".parse().unwrap()),
    };
    let changed = apply_dhcp_update(
        "self-test",
        &mut dev.config,
        &mut dev.iface,
        &mut dev.dhcp_lease,
        configured,
    );
    st_assert!(changed);
    st_assert!(dev.ip_addesses().contains(&"192.0.2.10".parse().unwrap()));
    st_assert_eq!(dev.config.cidrs.len(), 2);
    st_assert_eq!(dev.config.routes.len(), 2);

    let changed = apply_dhcp_update(
        "self-test",
        &mut dev.config,
        &mut dev.iface,
        &mut dev.dhcp_lease,
        DhcpUpdate::Deconfigured,
    );
    st_assert!(changed);
    st_assert_eq!(
        dev.ip_addesses(),
        vec!["2001:db8::2".parse::<IpAddr>().unwrap()]
    );
    st_assert_eq!(dev.config.cidrs, vec!["2001:db8::2/64".parse().unwrap()]);
    st_assert_eq!(dev.config.routes.len(), 1);
    Ok(())
}

fn ipv6_autoconf_sync_and_dual_stack_dhcpv4_coexistence() -> Result<(), String> {
    use moto_netstack::iface::{Interface, Ipv6DadState, SocketSet};
    use moto_netstack::phy::{ChecksumCapabilities, Loopback, Medium};
    use moto_netstack::time::{Duration, Instant};
    use moto_netstack::wire::{
        DHCPV6_CLIENT_PORT, DHCPV6_SERVER_PORT, Dhcpv6Duid, Dhcpv6IaAddr, Dhcpv6IaNa,
        Dhcpv6MessageType, Dhcpv6Packet, Dhcpv6Repr, Dhcpv6StatusCode, EthernetAddress,
        EthernetFrame, EthernetProtocol, HardwareAddress, IPV6_LINK_LOCAL_ALL_NODES, Icmpv6Packet,
        Icmpv6Repr, IpProtocol, Ipv6Address, Ipv6Cidr, Ipv6Packet, Ipv6Repr, NdiscPrefixInfoFlags,
        NdiscPrefixInformation, NdiscRepr, NdiscRouterFlags, UdpPacket, UdpRepr,
    };

    let mac = EthernetAddress([0x02, 0x02, 0x02, 0x02, 0x02, 0x02]);
    let hw = HardwareAddress::Ethernet(mac);
    let router_mac = EthernetAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0xfe]);
    let router_ll = Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let prefix_a = Ipv6Address::new(0x2001, 0xdb8, 3, 0, 0, 0, 0, 0);
    let slaac_ip = Ipv6Address::new(0x2001, 0xdb8, 3, 0, 0x0002, 0x02ff, 0xfe02, 0x0202);
    let inject_ra = |dev: &mut Loopback,
                     now: Instant,
                     router_lt_s: u64,
                     ra_flags: NdiscRouterFlags,
                     flags: NdiscPrefixInfoFlags,
                     pref_s: u64,
                     valid_s: u64| {
        let mut prefix_info = [None; moto_netstack::config::IFACE_MAX_PREFIX_COUNT];
        prefix_info[0] = Some(NdiscPrefixInformation {
            prefix_len: 64,
            flags,
            valid_lifetime: Duration::from_secs(valid_s),
            preferred_lifetime: Duration::from_secs(pref_s),
            prefix: prefix_a,
        });
        let icmp = Icmpv6Repr::Ndisc(NdiscRepr::RouterAdvert {
            hop_limit: 64,
            flags: ra_flags,
            router_lifetime: Duration::from_secs(router_lt_s),
            reachable_time: Duration::ZERO,
            retrans_time: Duration::ZERO,
            lladdr: None,
            mtu: None,
            prefix_info,
        });
        let ip = Ipv6Repr {
            src_addr: router_ll,
            dst_addr: IPV6_LINK_LOCAL_ALL_NODES,
            next_header: IpProtocol::Icmpv6,
            payload_len: icmp.buffer_len(),
            hop_limit: 255,
        };
        let frame_len = EthernetFrame::<&[u8]>::buffer_len(ip.buffer_len() + ip.payload_len);
        let tx = dev.transmit(now).unwrap();
        TxToken::consume(tx, frame_len, |buf| {
            let mut eth = EthernetFrame::new_unchecked(buf);
            eth.set_src_addr(router_mac);
            eth.set_dst_addr(EthernetAddress([0x33, 0x33, 0x00, 0x00, 0x00, 0x01]));
            eth.set_ethertype(EthernetProtocol::Ipv6);
            let mut ip_pkt = Ipv6Packet::new_unchecked(eth.payload_mut());
            ip.emit(&mut ip_pkt);
            let mut icmp_pkt = Icmpv6Packet::new_unchecked(ip_pkt.payload_mut());
            icmp.emit(
                &ip.src_addr,
                &ip.dst_addr,
                &mut icmp_pkt,
                &ChecksumCapabilities::default(),
            );
        })
        .unwrap();
    };

    let mut loopback = Loopback::new(Medium::Ethernet);
    let mut iface = Interface::new(
        iface_config(hw, &(&net_cfg()).into(), true, true),
        &mut loopback,
        Instant::from_secs(0),
    );
    let mut sockets = SocketSet::new();
    let mut cfg = DeviceCfg::new("02:02:02:02:02:02");
    cfg.dhcp = true;
    cfg.ipv6_autoconf = true;
    let mut dhcp_lease = None;

    let ll = Ipv6Cidr::from_eui64_link_local(hw).unwrap();
    let dhcp_v6: Ipv6Cidr = "2001:db8:2::42/128".parse().unwrap();
    st_assert!(iface.add_autoconf_ipv6_cidr(ll));
    iface.poll(Instant::from_secs(0), &mut loopback, &mut sockets);
    st_assert_eq!(iface.ipv6_dad_state(ll.address()), Ipv6DadState::Tentative);
    st_assert_eq!(
        sync_ipv6_autoconf("net0", &mut cfg, &mut iface),
        (false, false)
    );
    st_assert!(cfg.cidrs.is_empty());

    // After 1s synthetic DAD promotion (no real sleep), sync mirrors fe80::/64.
    iface.poll(Instant::from_secs(1), &mut loopback, &mut sockets);
    st_assert_eq!(iface.ipv6_dad_state(ll.address()), Ipv6DadState::Assigned);
    st_assert_eq!(
        sync_ipv6_autoconf("net0", &mut cfg, &mut iface),
        (true, true)
    );
    st_assert_eq!(
        sync_ipv6_autoconf("net0", &mut cfg, &mut iface),
        (false, false)
    );
    st_assert_eq!(
        &cfg.cidrs,
        &vec![IpNetwork::new(IpAddr::V6(ll.address()), 64).unwrap()]
    );

    // Queue a tentative DHCPv6 /128 and apply/revoke IPv4 DHCPv4 leases:
    // both tentative and assigned IPv6 DAD entries must survive intact, and
    // IPv4-only updates must not mark IPv6 autoconf dirty.
    st_assert!(iface.add_autoconf_ipv6_cidr(dhcp_v6));
    iface.poll(Instant::from_secs(1), &mut loopback, &mut sockets);
    st_assert_eq!(
        iface.ipv6_dad_state(dhcp_v6.address()),
        Ipv6DadState::Tentative
    );

    let v4_on = DhcpUpdate::Configured {
        address: "192.0.2.10/24".parse().unwrap(),
        router: Some("192.0.2.1".parse().unwrap()),
    };
    st_assert!(apply_dhcp_update(
        "net0",
        &mut cfg,
        &mut iface,
        &mut dhcp_lease,
        v4_on
    ));
    st_assert_eq!(
        sync_ipv6_autoconf("net0", &mut cfg, &mut iface),
        (false, false)
    );
    st_assert_eq!(iface.ipv6_dad_state(ll.address()), Ipv6DadState::Assigned);
    st_assert_eq!(
        iface.ipv6_dad_state(dhcp_v6.address()),
        Ipv6DadState::Tentative
    );

    iface.poll(Instant::from_secs(2), &mut loopback, &mut sockets);
    st_assert_eq!(
        iface.ipv6_dad_state(dhcp_v6.address()),
        Ipv6DadState::Assigned
    );
    st_assert_eq!(
        sync_ipv6_autoconf("net0", &mut cfg, &mut iface),
        (true, true)
    );
    st_assert!(cfg.cidrs.contains(&"192.0.2.10/24".parse().unwrap()));
    st_assert!(cfg.cidrs.contains(&"2001:db8:2::42/128".parse().unwrap()));

    st_assert!(apply_dhcp_update(
        "net0",
        &mut cfg,
        &mut iface,
        &mut dhcp_lease,
        DhcpUpdate::Deconfigured,
    ));
    st_assert_eq!(
        sync_ipv6_autoconf("net0", &mut cfg, &mut iface),
        (false, false)
    );
    st_assert!(!cfg.cidrs.contains(&"192.0.2.10/24".parse().unwrap()));
    st_assert!(cfg.cidrs.contains(&"2001:db8:2::42/128".parse().unwrap()));
    st_assert_eq!(
        iface.ipv6_dad_state(dhcp_v6.address()),
        Ipv6DadState::Assigned
    );

    // RA with 10s route + L=1/A=1 prefix (10s preferred): while SLAAC address is tentative,
    // routes mirror into DeviceCfg without returning `addresses_changed = true`.
    let both = NdiscPrefixInfoFlags::ON_LINK | NdiscPrefixInfoFlags::ADDRCONF;
    let peer_a = IpAddr::V6("2001:db8:3::99".parse().unwrap());
    inject_ra(
        &mut loopback,
        Instant::from_secs(3),
        10,
        NdiscRouterFlags::empty(),
        both,
        10,
        7_200,
    );
    iface.poll(Instant::from_secs(3), &mut loopback, &mut sockets);
    st_assert_eq!(iface.ipv6_dad_state(slaac_ip), Ipv6DadState::Tentative);
    st_assert_eq!(
        sync_ipv6_autoconf("net0", &mut cfg, &mut iface),
        (false, true)
    );
    st_assert_eq!(cfg.routes.len(), 2);

    // DAD completion promotes SLAAC /64 -> returns `(true, true)` for address rebuild.
    iface.poll(Instant::from_secs(4), &mut loopback, &mut sockets);
    st_assert_eq!(
        sync_ipv6_autoconf("net0", &mut cfg, &mut iface),
        (true, true)
    );
    st_assert!(
        cfg.cidrs
            .contains(&IpNetwork::new(IpAddr::V6(slaac_ip), 64).unwrap())
    );
    st_assert!(cfg.deprecated_ipv6.is_empty());
    st_assert_eq!(
        find_route([(0, &cfg)].into_iter(), peer_a),
        Some((0, IpAddr::V6(slaac_ip)))
    );

    // Coincident route expiry and address deprecation at t=13s updates both `routes`
    // and `deprecated_ipv6`, switching source selection to preferred `dhcp_v6`.
    iface.poll(Instant::from_secs(13), &mut loopback, &mut sockets);
    st_assert_eq!(
        sync_ipv6_autoconf("net0", &mut cfg, &mut iface),
        (false, true)
    );
    st_assert_eq!(cfg.routes.len(), 1);
    st_assert_eq!(cfg.deprecated_ipv6.clone(), vec![slaac_ip]);
    st_assert_eq!(
        find_route([(0, &cfg)].into_iter(), peer_a),
        Some((0, IpAddr::V6(dhcp_v6.address())))
    );

    // Prefix-length downgrade (/64 -> /128) + on-link withdrawal + un-deprecation
    // updates `cidrs`, `deprecated_ipv6`, and `routes` while returning `(false, true)`.
    inject_ra(
        &mut loopback,
        Instant::from_secs(14),
        600,
        NdiscRouterFlags::empty(),
        NdiscPrefixInfoFlags::ON_LINK,
        0,
        0,
    );
    inject_ra(
        &mut loopback,
        Instant::from_secs(14),
        600,
        NdiscRouterFlags::empty(),
        NdiscPrefixInfoFlags::ADDRCONF,
        100,
        7_200,
    );
    iface.poll(Instant::from_secs(14), &mut loopback, &mut sockets);
    st_assert_eq!(
        sync_ipv6_autoconf("net0", &mut cfg, &mut iface),
        (false, true)
    );
    st_assert!(
        cfg.cidrs
            .contains(&IpNetwork::new(IpAddr::V6(slaac_ip), 128).unwrap())
    );
    st_assert!(cfg.deprecated_ipv6.is_empty());
    st_assert_eq!(cfg.routes.len(), 1);
    st_assert_eq!(
        find_route([(0, &cfg)].into_iter(), peer_a),
        Some((0, IpAddr::V6(slaac_ip)))
    );

    // Unchanged RA refresh reports `(false, true)` so unreconciled listeners retry.
    inject_ra(
        &mut loopback,
        Instant::from_secs(15),
        600,
        NdiscRouterFlags::empty(),
        NdiscPrefixInfoFlags::ADDRCONF,
        100,
        7_200,
    );
    iface.poll(Instant::from_secs(15), &mut loopback, &mut sockets);
    st_assert_eq!(
        sync_ipv6_autoconf("net0", &mut cfg, &mut iface),
        (false, true)
    );

    // Withdrawing an assigned address returns `(true, true)` and purges it from `cidrs`.
    st_assert!(iface.remove_autoconf_ipv6_addr(dhcp_v6.address()));
    st_assert_eq!(
        sync_ipv6_autoconf("net0", &mut cfg, &mut iface),
        (true, true)
    );
    st_assert!(!cfg.cidrs.contains(&"2001:db8:2::42/128".parse().unwrap()));

    // DHCPv6 RA M-flag timer republishing in `dhcp.toml`: clearing M removes
    // renew/rebind deadlines while preserving address, DNS, expires, and exact
    // acquired_at_unix_ms; restoring M republishes them, renewal advances
    // acquired_at_unix_ms, and expiry clears the lease.
    while loopback.receive(Instant::from_secs(15)).is_some() {}
    let dhcpv6_id = sockets.alloc_id();
    let dhcpv6_h = sockets.add(dhcpv6_id, moto_netstack::socket::dhcpv6::Socket::new());
    let sid = Dhcpv6Duid::from_slice(&[0, 3, 0, 1, 0x52, 0x54, 0, 0, 0, 1]).unwrap();
    let cid = Dhcpv6Duid::ll_ethernet(mac);
    let iaid = u32::from_be_bytes(mac.as_bytes()[2..6].try_into().unwrap());
    let dns = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x53);
    let make_reply = |msg_type, xid, t1, t2, valid| {
        let mut r = Dhcpv6Repr::new(msg_type, xid);
        (r.client_id, r.server_id, r.preference) = (Some(cid), Some(sid), Some(255));
        r.set_ia_nas(&[Dhcpv6IaNa::with_addrs(
            iaid,
            t1,
            t2,
            &[Dhcpv6IaAddr {
                addr: dhcp_v6.address(),
                preferred_lifetime: valid,
                valid_lifetime: valid,
                status: Dhcpv6StatusCode::Success,
            }],
            Dhcpv6StatusCode::Success,
        )]);
        r.set_dns_servers(&[dns]);
        r
    };
    let drain_dhcpv6 = |dev: &mut Loopback, now: Instant| -> Vec<Dhcpv6Repr> {
        let mut out = Vec::new();
        while let Some((rx, _)) = dev.receive(now) {
            RxToken::consume(rx, |buf| {
                if let Ok(eth) = EthernetFrame::new_checked(buf)
                    && eth.ethertype() == EthernetProtocol::Ipv6
                    && let Ok(ip_pkt) = Ipv6Packet::new_checked(eth.payload())
                    && ip_pkt.next_header() == IpProtocol::Udp
                    && let Ok(udp_pkt) = UdpPacket::new_checked(ip_pkt.payload())
                    && let Ok(pkt) = Dhcpv6Packet::new_checked(udp_pkt.payload())
                    && let Ok(repr) = Dhcpv6Repr::parse(&pkt)
                {
                    out.push(repr);
                }
            });
        }
        out
    };
    let inject_dhcpv6 = |dev: &mut Loopback, now: Instant, repr: &Dhcpv6Repr| {
        let udp = UdpRepr {
            src_port: DHCPV6_SERVER_PORT,
            dst_port: DHCPV6_CLIENT_PORT,
        };
        let ip = Ipv6Repr {
            src_addr: router_ll,
            dst_addr: ll.address(),
            next_header: IpProtocol::Udp,
            payload_len: udp.header_len() + repr.buffer_len(),
            hop_limit: 64,
        };
        let len = EthernetFrame::<&[u8]>::buffer_len(ip.buffer_len() + ip.payload_len);
        TxToken::consume(dev.transmit(now).unwrap(), len, |buf| {
            let mut eth = EthernetFrame::new_unchecked(buf);
            eth.set_src_addr(router_mac);
            eth.set_dst_addr(mac);
            eth.set_ethertype(EthernetProtocol::Ipv6);
            let mut ip_pkt = Ipv6Packet::new_unchecked(eth.payload_mut());
            ip.emit(&mut ip_pkt);
            udp.emit(
                &mut UdpPacket::new_unchecked(ip_pkt.payload_mut()),
                &ip.src_addr.into(),
                &ip.dst_addr.into(),
                repr.buffer_len(),
                |payload| repr.emit(&mut Dhcpv6Packet::new_unchecked(payload)),
                &ChecksumCapabilities::default(),
            );
        })
        .unwrap();
    };
    let mut devices = Devices::default();
    let dev_idx = devices.push(NetDev::new(
        "net0",
        &cfg,
        &net_cfg(),
        NetstackDevice::Loopback(Loopback::new(Medium::Ip)),
        Arc::new(AtomicU64::new(1)),
    ));
    let mut dhcpv6_acquired_at = None;
    let sync_and_snapshot = |sockets: &mut SocketSet,
                             devices: &mut Devices,
                             cache: &mut Option<(Instant, i64)>,
                             now: Instant|
     -> Result<Option<toml::Value>, String> {
        st_assert!(sync_dhcpv6_details(
            "net0",
            sockets,
            dhcpv6_h,
            now,
            &mut devices[dev_idx].dhcpv6_details,
            cache,
        ));
        let text = dhcp::snapshot(devices).map_err(|e| e.to_string())?;
        let val: toml::Value = toml::from_str(&text).map_err(|e| e.to_string())?;
        Ok(val["devices"]["net0"].get("ipv6_lease").cloned())
    };

    let (t16, t17, t20, t21, t26, t86) = (
        Instant::from_secs(16),
        Instant::from_secs(17),
        Instant::from_secs(20),
        Instant::from_secs(21),
        Instant::from_secs(26),
        Instant::from_secs(86),
    );
    inject_ra(
        &mut loopback,
        t16,
        600,
        NdiscRouterFlags::MANAGED,
        NdiscPrefixInfoFlags::ADDRCONF,
        100,
        7_200,
    );
    iface.poll(t16, &mut loopback, &mut sockets);
    let sol = drain_dhcpv6(&mut loopback, t16);
    st_assert_eq!(sol[0].msg_type, Dhcpv6MessageType::Solicit);
    inject_dhcpv6(
        &mut loopback,
        t16,
        &make_reply(
            Dhcpv6MessageType::Advertise,
            sol[0].transaction_id,
            10,
            20,
            40,
        ),
    );
    iface.poll(t16, &mut loopback, &mut sockets);
    let req = drain_dhcpv6(&mut loopback, t16);
    st_assert_eq!(req[0].msg_type, Dhcpv6MessageType::Request);
    inject_dhcpv6(
        &mut loopback,
        t16,
        &make_reply(Dhcpv6MessageType::Reply, req[0].transaction_id, 10, 20, 40),
    );
    iface.poll(t16, &mut loopback, &mut sockets);
    let _ = drain_dhcpv6(&mut loopback, t16);

    iface.poll(t17, &mut loopback, &mut sockets);
    let _ = drain_dhcpv6(&mut loopback, t17);
    let v6 = sync_and_snapshot(&mut sockets, &mut devices, &mut dhcpv6_acquired_at, t17)?.unwrap();
    st_assert_eq!(v6["address"].as_str(), Some("2001:db8:2::42/128"));
    st_assert_eq!(v6["dns_servers"][0].as_str(), Some("2001:db8::53"));
    let acquired0 = v6["acquired_at_unix_ms"].as_integer().unwrap();
    st_assert_eq!(
        v6["expires_at_unix_ms"].as_integer().unwrap() - acquired0,
        40_000
    );
    st_assert!(v6.get("renew_at_unix_ms").is_some() && v6.get("rebind_at_unix_ms").is_some());

    // RA clears M before T1: drop renew/rebind, keep address, DNS, expires, and exact acquired_at.
    inject_ra(
        &mut loopback,
        t20,
        600,
        NdiscRouterFlags::empty(),
        NdiscPrefixInfoFlags::ADDRCONF,
        100,
        7_200,
    );
    iface.poll(t20, &mut loopback, &mut sockets);
    st_assert!(drain_dhcpv6(&mut loopback, t20).is_empty());
    let v6 = sync_and_snapshot(&mut sockets, &mut devices, &mut dhcpv6_acquired_at, t20)?.unwrap();
    st_assert_eq!(v6["address"].as_str(), Some("2001:db8:2::42/128"));
    st_assert_eq!(v6["dns_servers"][0].as_str(), Some("2001:db8::53"));
    st_assert_eq!(v6["acquired_at_unix_ms"].as_integer(), Some(acquired0));
    st_assert!(v6.get("renew_at_unix_ms").is_none() && v6.get("rebind_at_unix_ms").is_none());
    st_assert!(v6["expires_at_unix_ms"].as_integer().unwrap() > acquired0);

    // Restoring M before T1 republishes renew/rebind while preserving exact acquired_at.
    inject_ra(
        &mut loopback,
        t21,
        600,
        NdiscRouterFlags::MANAGED,
        NdiscPrefixInfoFlags::ADDRCONF,
        100,
        7_200,
    );
    iface.poll(t21, &mut loopback, &mut sockets);
    st_assert!(drain_dhcpv6(&mut loopback, t21).is_empty());
    let v6 = sync_and_snapshot(&mut sockets, &mut devices, &mut dhcpv6_acquired_at, t21)?.unwrap();
    st_assert_eq!(v6["acquired_at_unix_ms"].as_integer(), Some(acquired0));
    let ren1 = v6["renew_at_unix_ms"].as_integer().unwrap();
    let reb1 = v6["rebind_at_unix_ms"].as_integer().unwrap();
    st_assert_eq!(reb1 - ren1, 10_000);
    st_assert_eq!(
        v6["expires_at_unix_ms"].as_integer().unwrap() - reb1,
        20_000
    );

    // T1 renewal Reply advances acquired_at_unix_ms; expiry clears dhcpv6_details and cache.
    iface.poll(t26, &mut loopback, &mut sockets);
    let ren = drain_dhcpv6(&mut loopback, t26);
    st_assert_eq!(ren[0].msg_type, Dhcpv6MessageType::Renew);
    inject_dhcpv6(
        &mut loopback,
        t26,
        &make_reply(Dhcpv6MessageType::Reply, ren[0].transaction_id, 20, 40, 60),
    );
    iface.poll(t26, &mut loopback, &mut sockets);
    let v6 = sync_and_snapshot(&mut sockets, &mut devices, &mut dhcpv6_acquired_at, t26)?.unwrap();
    let acquired1 = v6["acquired_at_unix_ms"].as_integer().unwrap();
    st_assert!(acquired1 > acquired0);
    st_assert_eq!(
        v6["expires_at_unix_ms"].as_integer().unwrap() - acquired1,
        60_000
    );

    iface.poll(t86, &mut loopback, &mut sockets);
    st_assert!(
        sync_and_snapshot(&mut sockets, &mut devices, &mut dhcpv6_acquired_at, t86)?.is_none()
    );
    st_assert!(dhcpv6_acquired_at.is_none());
    Ok(())
}

fn the_frame_mtu_survives_the_round_trip() -> Result<(), String> {
    let ip_mtu_of = |frame: usize| {
        let mut caps = moto_netstack::phy::DeviceCapabilities::default();
        caps.medium = moto_netstack::phy::Medium::Ethernet;
        caps.max_transmission_unit = frame;
        caps.ip_mtu()
    };

    for reported in [None, Some(1500_u16), Some(576), Some(MAX_IP_MTU)] {
        st_assert_eq!(
            ip_mtu_of(frame_mtu(reported)),
            reported.unwrap_or(DEFAULT_IP_MTU) as usize
        );
    }

    st_assert_eq!(frame_mtu(None), 1514);
    st_assert_eq!(ip_mtu_of(frame_mtu(None)) - 20 - 20, 1460);
    st_assert_eq!(ip_mtu_of(frame_mtu(Some(9000))), MAX_IP_MTU as usize);
    st_assert!(frame_mtu(Some(9000)) <= SMALL_BUF_SIZE);
    st_assert_eq!(ip_mtu_of(frame_mtu(Some(68))), DEFAULT_IP_MTU as usize);
    st_assert_eq!(ip_mtu_of(frame_mtu(Some(0))), DEFAULT_IP_MTU as usize);
    Ok(())
}

fn the_timestamp_clock_is_offset_and_advances() -> Result<(), String> {
    tsval::init();
    let before0 = moto_rt::time::since_system_start().as_millis();
    tsval::tick();
    let ts0 = tsval::generator();
    let after0 = moto_rt::time::since_system_start().as_millis();

    while moto_rt::time::since_system_start().as_millis() <= after0 {
        std::thread::yield_now();
    }

    // Re-calling init() must keep the same offset while advancing with uptime.
    tsval::init();
    let before1 = moto_rt::time::since_system_start().as_millis();
    tsval::tick();
    let ts1 = tsval::generator();
    let after1 = moto_rt::time::since_system_start().as_millis();

    let delta = u128::from(ts1.wrapping_sub(ts0));
    let min_delta = before1.saturating_sub(after0);
    let max_delta = after1 - before0;
    st_assert!(delta >= min_delta && delta <= max_delta && delta > 0);
    Ok(())
}

const DEVICES: usize = 8;

fn interfaces_do_not_share_a_seed() -> Result<(), String> {
    let seeds: [u64; DEVICES] = core::array::from_fn(|_| {
        iface_config(
            moto_netstack::wire::HardwareAddress::Ip,
            &(&net_cfg()).into(),
            true,
            false,
        )
        .random_seed
    });

    all_distinct(seeds, "seed")?;
    all_distinct(seeds.map(|seed| seed >> 32), "seed's high half")
}

fn interfaces_do_not_share_an_isn_key() -> Result<(), String> {
    let keys: [[u8; 16]; DEVICES] = core::array::from_fn(|_| {
        iface_config(
            moto_netstack::wire::HardwareAddress::Ip,
            &(&net_cfg()).into(),
            true,
            false,
        )
        .tcp_isn_key
    });

    all_distinct(keys, "TCP ISN key")
}

fn only_the_loopback_device_is_a_loopback_iface() -> Result<(), String> {
    for external in [true, false] {
        let config = iface_config(
            moto_netstack::wire::HardwareAddress::Ip,
            &(&net_cfg()).into(),
            external,
            false,
        );
        if config.loopback == external {
            return Err(format!(
                "{}:{}: a device with external={external} was configured loopback={}",
                file!(),
                line!(),
                config.loopback
            ));
        }
    }
    Ok(())
}

const STARTS: usize = 16;

fn external_ephemeral_ports_are_random() -> Result<(), String> {
    let starts: [u16; STARTS] = core::array::from_fn(|_| ephemeral_scan_start(true));

    if let Some(port) = starts
        .iter()
        .find(|port| !(EPHEMERAL_PORT_MIN..=EPHEMERAL_PORT_MAX).contains(port))
    {
        return Err(format!(
            "{}:{}: start {port} is outside the ephemeral range",
            file!(),
            line!()
        ));
    }
    if starts.is_sorted() {
        return Err(format!(
            "{}:{}: {STARTS} scan starts came out in ascending order, so they are not \
             random: {starts:?}",
            file!(),
            line!()
        ));
    }
    Ok(())
}

fn loopback_ephemeral_ports_are_lowest_free() -> Result<(), String> {
    let mut taken = std::collections::HashSet::new();
    for expected in EPHEMERAL_PORT_MIN..(EPHEMERAL_PORT_MIN + 4) {
        let port = find_ephemeral_port(ephemeral_scan_start(false), |port| taken.contains(&port))
            .ok_or_else(|| format!("{}:{}: the range ran out", file!(), line!()))?;
        if port != expected {
            return Err(format!(
                "{}:{}: loopback allocated {port}, not the lowest free {expected}",
                file!(),
                line!()
            ));
        }
        taken.insert(port);
    }
    Ok(())
}

fn the_ephemeral_scan_wraps() -> Result<(), String> {
    let only = |wanted: u16| move |port: u16| port != wanted;

    for wanted in [EPHEMERAL_PORT_MAX, EPHEMERAL_PORT_MIN] {
        let found = find_ephemeral_port(EPHEMERAL_PORT_MAX, only(wanted));
        if found != Some(wanted) {
            return Err(format!(
                "{}:{}: a scan from {EPHEMERAL_PORT_MAX} for the only free port {wanted} \
                 found {found:?}",
                file!(),
                line!()
            ));
        }
    }
    if find_ephemeral_port(EPHEMERAL_PORT_MAX, |_| true).is_some() {
        return Err(format!(
            "{}:{}: a fully occupied range still yielded a port",
            file!(),
            line!()
        ));
    }
    Ok(())
}

fn all_distinct<T: PartialEq + core::fmt::Debug>(
    values: [T; DEVICES],
    what: &str,
) -> Result<(), String> {
    for (i, value) in values.iter().enumerate() {
        if let Some(j) = values[i + 1..].iter().position(|other| other == value) {
            return Err(format!(
                "{}:{}: draws {i} and {} share a {what}: {value:02x?}",
                file!(),
                line!(),
                i + 1 + j
            ));
        }
    }
    Ok(())
}

fn removed_indices_stay_vacant_and_resources_retire() -> Result<(), String> {
    let make_dev = |name: &str| {
        NetDev::new(
            name,
            &DeviceCfg::new("02:00:00:00:00:01"),
            &net_cfg(),
            NetstackDevice::Loopback(moto_netstack::phy::Loopback::new(
                moto_netstack::phy::Medium::Ip,
            )),
            Arc::new(AtomicU64::new(1)),
        )
    };

    let mut devices = Devices::default();
    let boot = devices.push(make_dev("loopback"));
    let other = devices.push(make_dev("wg1"));
    st_assert!(devices.external_net_device_pids().is_empty());
    devices[other].provider_pid = Some(29);
    for expected in 2..10 {
        let index = devices.push(make_dev("wg0"));
        devices[index].provider_pid = Some(17);
        st_assert_eq!(devices.external_net_device_pids(), vec![17, 29]);
        st_assert_eq!(index, expected);
        let life = Rc::downgrade(&devices[index].device_runtime_notify);
        let buffer = || moto_netstack::socket::icmp::PacketBuffer::new(vec![], vec![]);
        let handle = devices[index].sockets.add(
            1,
            moto_netstack::socket::icmp::Socket::new(buffer(), buffer()),
        );
        st_assert!(devices.retire(index));
        st_assert_eq!(devices.external_net_device_pids(), vec![17, 29]);
        st_assert!(!devices.retire(index));
        st_assert!(devices.get(index).is_none());
        st_assert!(devices.get_mut(index).is_none());
        st_assert_eq!(
            devices.iter().map(|(idx, _)| idx).collect::<Vec<_>>(),
            vec![boot, other]
        );
        devices.reap(index);
        st_assert!(life.upgrade().is_some());
        devices[index].sockets.remove(handle);
        devices.reap(index);
        st_assert!(life.upgrade().is_some());
        devices.finish_removal(index);
        st_assert_eq!(devices.external_net_device_pids(), vec![29]);
        st_assert!(life.upgrade().is_none());
        st_assert!(devices.retained_mut(index).is_none());
        st_assert_eq!(devices[boot].name(), "loopback");
        st_assert_eq!(devices[other].name(), "wg1");
    }
    st_assert!(devices.retire(other));
    devices.finish_removal(other);
    st_assert!(devices.external_net_device_pids().is_empty());
    st_assert_eq!(devices.iter().count(), 1);
    st_assert_eq!(devices.slot_count(), 10);
    Ok(())
}

fn bounded_queues_own_storage_and_restore_capacity() -> Result<(), String> {
    let stats = Rc::new(NetStats::default());
    let mut device = PacketDevice::new(1420, stats.clone()).map_err(|e| e.to_string())?;
    st_assert!(stats.packet_buffer_bytes.get() >= (1420 * 128) as u64);
    let now = moto_netstack::time::Instant::ZERO;
    let mut ipv4 = [0; 20];
    ipv4[0] = 0x45;
    ipv4[2..4].copy_from_slice(&20_u16.to_be_bytes());
    let mut reservations = Vec::new();
    for _ in 0..QUEUE_SIZE {
        reservations.push(device.transmit(now).unwrap());
    }
    st_assert!(device.transmit(now).is_none());
    st_assert!(!device.reply_slot_reserved());
    st_assert!(device.take_exhausted());
    st_assert!(!device.take_exhausted());
    device.submit(&ipv4);
    let (rx, tx) = device.receive(now).unwrap();
    st_assert!(tx.is_none());
    st_assert!(!device.take_exhausted());
    st_assert_eq!(RxToken::consume(rx, |bytes| bytes.to_vec()), ipv4);
    let _ = device.poll_ready.notified().now_or_never();
    let mut wake = Box::pin(device.poll_ready.notified());
    st_assert!(wake.as_mut().now_or_never().is_none());
    drop(reservations.pop());
    st_assert!(device.reply_slot_reserved());
    st_assert!(wake.now_or_never().is_some());
    device.submit(&ipv4);
    let (rx, tx) = device.receive(now).unwrap();
    st_assert!(tx.is_none());
    st_assert_eq!(RxToken::consume(rx, |bytes| bytes.to_vec()), ipv4);
    let _ = device.poll_ready.notified().now_or_never();
    let mut wake = Box::pin(device.poll_ready.notified());
    st_assert!(wake.as_mut().now_or_never().is_none());
    drop(reservations.pop());
    st_assert!(!device.reply_slot_reserved());
    st_assert!(wake.now_or_never().is_none());
    device.submit(&ipv4);
    let (rx, tx) = device.receive(now).unwrap();
    let surplus = tx.unwrap();
    st_assert_eq!(RxToken::consume(rx, |bytes| bytes.to_vec()), ipv4);
    drop(surplus);
    reservations.push(device.transmit(now).unwrap());
    device.submit(&ipv4);
    let (rx, tx) = device.receive(now).unwrap();
    let tx = tx.unwrap();
    st_assert_eq!(RxToken::consume(rx, |bytes| bytes.to_vec()), ipv4);
    TxToken::consume(tx, ipv4.len(), |bytes| bytes.copy_from_slice(&ipv4)).unwrap();
    st_assert!(device.tx_ready.notified().now_or_never().is_some());
    let queued = device.take_outbound().unwrap();
    st_assert_eq!(queued.bytes(), ipv4.as_slice());
    st_assert!(device.transmit(now).is_none());
    drop(queued);
    st_assert!(device.transmit(now).is_some());
    drop(reservations);
    for _ in 0..QUEUE_SIZE {
        device.submit(&ipv4);
    }
    device.submit(&ipv4);
    st_assert_eq!(stats.packet_rx_dropped.get(), 1);
    ipv4[0] = 0;
    for _ in 0..QUEUE_SIZE {
        let (rx, tx) = device.receive(now).unwrap();
        st_assert_eq!(RxToken::consume(rx, |bytes| bytes[0]), 0x45);
        drop(tx);
    }
    st_assert!(device.receive(now).is_none());
    for packet in [&ipv4[..], &[0; 19][..], &[0; 1421][..]] {
        device.submit(packet);
    }
    st_assert_eq!(stats.packet_malformed.get(), 3);
    let mut ipv6 = [0; 40];
    ipv6[0] = 0x60;
    device.submit(&ipv6);
    let (rx, tx) = device.receive(now).unwrap();
    st_assert_eq!(RxToken::consume(rx, |bytes| bytes.len()), 40);
    drop(tx);
    ipv6[5] = 1;
    device.submit(&ipv6);
    st_assert_eq!(stats.packet_malformed.get(), 4);
    // All TX slots are free again.
    let mut refill = Vec::new();
    for _ in 0..QUEUE_SIZE {
        refill.push(device.transmit(now).unwrap());
    }
    st_assert!(device.transmit(now).is_none());
    drop(refill);
    st_assert!(device.capabilities().checksum.ipv4.rx());
    st_assert!(device.capabilities().checksum.tcp.tx());
    st_assert_eq!(stats.packet_rx_high_water.get(), QUEUE_SIZE as u64);
    st_assert_eq!(stats.packet_tx_high_water.get(), QUEUE_SIZE as u64);
    drop(device);
    st_assert_eq!(stats.packet_buffer_bytes.get(), 0);
    Ok(())
}
