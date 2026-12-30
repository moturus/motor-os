#![cfg(feature = "socket-dhcpv6")]

mod common;

use common::{
    LOCAL_MAC, PEER_MAC, ROUTER_MAC, TestDevice, build_icmpv6, build_ipv6, eth_wrap, make_iface,
    millis, secs,
};
use moto_netstack::iface::{Interface, Ipv6DadState, PollResult, SocketSet};
use moto_netstack::phy::{ChecksumCapabilities, Medium};
use moto_netstack::socket::dhcpv6::{self, Config as Dhcpv6Config, Event as Dhcpv6Event, Mode};
use moto_netstack::time::{Duration, Instant};
use moto_netstack::wire::*;

const LOCAL_LL: Ipv6Address = Ipv6Address::new(0xfe80, 0, 0, 0, 0x0002, 0x02ff, 0xfe02, 0x0202);
const SERVER_LL: Ipv6Address = Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
const LEASE_A: Ipv6Address = Ipv6Address::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x10);
const LEASE_B: Ipv6Address = Ipv6Address::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x20);
const LEASE_C: Ipv6Address = Ipv6Address::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x30);
const LEASE_D: Ipv6Address = Ipv6Address::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x40);
const LEASE_E: Ipv6Address = Ipv6Address::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x50);
const DNS_1: Ipv6Address = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x53);
const DNS_2: Ipv6Address = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x54);
const GLOBAL_DST: Ipv6Address = Ipv6Address::new(0x2001, 0xdb8, 9, 0, 0, 0, 0, 1);
const STATIC_GLOBAL: Ipv6Address = Ipv6Address::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x99);
const ALL_DHCP_MAC: EthernetAddress = EthernetAddress([0x33, 0x33, 0x00, 0x01, 0x00, 0x02]);
const ALL_NODES_MAC: EthernetAddress = EthernetAddress([0x33, 0x33, 0x00, 0x00, 0x00, 0x01]);

fn client_duid() -> Dhcpv6Duid {
    Dhcpv6Duid::ll_ethernet(LOCAL_MAC)
}

fn server_duid(tag: u8) -> Dhcpv6Duid {
    Dhcpv6Duid::from_slice(&[0, 3, 0, 1, 0x52, 0x54, 0, 0, 0, tag]).unwrap()
}

fn client_iaid() -> u32 {
    u32::from_be_bytes(LOCAL_MAC.as_bytes()[2..6].try_into().unwrap())
}

fn make_eth_iface(dev: &mut TestDevice, with_ll: bool, slaac: bool) -> Interface {
    let addrs: Vec<IpCidr> = with_ll
        .then_some(IpCidr::Ipv6(Ipv6Cidr::new(LOCAL_LL, 64)))
        .into_iter()
        .collect();
    #[cfg(not(feature = "proto-ipv6-slaac"))]
    let _ = slaac;
    make_iface(
        dev,
        HardwareAddress::Ethernet(LOCAL_MAC),
        &addrs,
        secs(0),
        |_c| {
            #[cfg(feature = "proto-ipv6-slaac")]
            {
                _c.slaac = slaac;
            }
        },
    )
}

fn dhcpv6_rx(src: Ipv6Address, dst: Ipv6Address, repr: &Dhcpv6Repr, bad_csum: bool) -> Vec<u8> {
    let mut body = vec![0u8; repr.buffer_len()];
    repr.emit(&mut Dhcpv6Packet::new_unchecked(&mut body));
    let udp = UdpRepr {
        src_port: DHCPV6_SERVER_PORT,
        dst_port: DHCPV6_CLIENT_PORT,
    };
    let mut udp_buf = vec![0u8; udp.header_len() + body.len()];
    udp.emit(
        &mut UdpPacket::new_unchecked(&mut udp_buf),
        &src.into(),
        &dst.into(),
        body.len(),
        |b| b.copy_from_slice(&body),
        &ChecksumCapabilities::default(),
    );
    if bad_csum {
        udp_buf[6] ^= 0xff;
    }
    let dst_mac = if dst.is_multicast() {
        let [.., b12, b13, b14, b15] = dst.octets();
        EthernetAddress([0x33, 0x33, b12, b13, b14, b15])
    } else {
        LOCAL_MAC
    };
    eth_wrap(
        ROUTER_MAC,
        dst_mac,
        EthernetProtocol::Ipv6,
        &build_ipv6(src, dst, IpProtocol::Udp, 64, &udp_buf),
    )
}

fn parse_dhcpv6_tx(frames: &[Vec<u8>]) -> Vec<(EthernetRepr, Ipv6Repr, UdpRepr, Dhcpv6Repr)> {
    let csum = ChecksumCapabilities::default();
    frames
        .iter()
        .filter_map(|f| {
            let eth_pkt = EthernetFrame::new_checked(f.as_slice()).ok()?;
            let eth = EthernetRepr::parse(&eth_pkt).ok()?;
            if eth.ethertype != EthernetProtocol::Ipv6 {
                return None;
            }
            let ip_pkt = Ipv6Packet::new_checked(eth_pkt.payload()).ok()?;
            let ip = Ipv6Repr::parse(&ip_pkt).ok()?;
            if ip.next_header != IpProtocol::Udp {
                return None;
            }
            let udp_pkt = UdpPacket::new_checked(ip_pkt.payload()).ok()?;
            let udp =
                UdpRepr::parse(&udp_pkt, &ip.src_addr.into(), &ip.dst_addr.into(), &csum).ok()?;
            let dhcp =
                Dhcpv6Repr::parse(&Dhcpv6Packet::new_checked(udp_pkt.payload()).ok()?).ok()?;
            Some((eth, ip, udp, dhcp))
        })
        .collect()
}

fn has_dad_ns_for(frames: &[Vec<u8>], target: Ipv6Address) -> bool {
    let csum = ChecksumCapabilities::default();
    frames.iter().any(|f| {
        let Ok(eth) = EthernetFrame::new_checked(f.as_slice()) else {
            return false;
        };
        let Ok(ip_pkt) = Ipv6Packet::new_checked(eth.payload()) else {
            return false;
        };
        let Ok(ip) = Ipv6Repr::parse(&ip_pkt) else {
            return false;
        };
        ip.next_header == IpProtocol::Icmpv6
            && ip.src_addr.is_unspecified()
            && Icmpv6Packet::new_checked(ip_pkt.payload()).is_ok_and(|icmp| {
                matches!(
                    Icmpv6Repr::parse(&ip.src_addr, &ip.dst_addr, &icmp, &csum),
                    Ok(Icmpv6Repr::Ndisc(NdiscRepr::NeighborSolicit {
                        target_addr,
                        lladdr: None,
                    })) if target_addr == target
                )
            })
    })
}

fn server_msg(
    msg_type: Dhcpv6MessageType,
    xid: u32,
    sid: Dhcpv6Duid,
    ia_na: Option<Dhcpv6IaNa>,
    dns: &[Ipv6Address],
) -> Dhcpv6Repr {
    let mut r = Dhcpv6Repr::new(msg_type, xid);
    r.client_id = Some(client_duid());
    r.server_id = Some(sid);
    r.set_ia_nas(ia_na.as_slice());
    r.set_dns_servers(dns);
    r
}

fn ia_addr(addr: Ipv6Address, pref: u32, valid: u32) -> Dhcpv6IaAddr {
    Dhcpv6IaAddr {
        addr,
        preferred_lifetime: pref,
        valid_lifetime: valid,
        status: Dhcpv6StatusCode::Success,
    }
}

fn ia_na_lease(addr: Ipv6Address, t1: u32, t2: u32, pref: u32, valid: u32) -> Dhcpv6IaNa {
    Dhcpv6IaNa::with_addrs(
        client_iaid(),
        t1,
        t2,
        &[ia_addr(addr, pref, valid)],
        Dhcpv6StatusCode::Success,
    )
}

/// Complete Advertise -> Request -> Reply (starting DAD) given a captured Solicit xid.
fn finish_offer_to_dad(
    dev: &mut TestDevice,
    iface: &mut Interface,
    sockets: &mut SocketSet,
    t: Instant,
    sol_xid: u32,
    sid: Dhcpv6Duid,
    ia_na: Dhcpv6IaNa,
) {
    let addr = ia_na.addrs_slice()[0].addr;
    let mut adv = server_msg(
        Dhcpv6MessageType::Advertise,
        sol_xid,
        sid,
        Some(ia_na),
        &[DNS_1],
    );
    adv.preference = Some(255);
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &adv, false));
    iface.poll(t + Duration::from_millis(10), dev, sockets);
    let reqs = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(reqs.len(), 1);
    let req = reqs[0].3;
    assert_eq!(req.msg_type, Dhcpv6MessageType::Request);
    assert_eq!(req.server_id, Some(sid));
    assert_eq!(req.ia_nas_slice()[0].addrs_slice()[0].addr, addr);

    let rep = server_msg(
        Dhcpv6MessageType::Reply,
        req.transaction_id,
        sid,
        Some(ia_na),
        &[DNS_2],
    );
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
    iface.poll(t + Duration::from_millis(20), dev, sockets);
    assert!(has_dad_ns_for(&dev.drain_tx(), addr));
    assert_eq!(iface.ipv6_dad_state(addr), Ipv6DadState::Tentative);
    assert!(!iface.has_ip_addr(addr));
}

fn solicit_to_dad(
    dev: &mut TestDevice,
    iface: &mut Interface,
    sockets: &mut SocketSet,
    t0: Instant,
    sid: Dhcpv6Duid,
    ia_na: Dhcpv6IaNa,
) {
    iface.poll(t0, dev, sockets);
    let msgs = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(msgs.len(), 1);
    let (eth, ip, udp, sol) = msgs[0];
    assert_eq!((eth.src_addr, eth.dst_addr), (LOCAL_MAC, ALL_DHCP_MAC));
    assert_eq!(
        (ip.src_addr, ip.dst_addr, ip.hop_limit),
        (LOCAL_LL, IPV6_ALL_DHCP_RELAY_AGENTS_AND_SERVERS, 1)
    );
    assert_eq!(
        (udp.src_port, udp.dst_port),
        (DHCPV6_CLIENT_PORT, DHCPV6_SERVER_PORT)
    );
    assert_eq!(sol.msg_type, Dhcpv6MessageType::Solicit);
    assert_eq!(sol.client_id, Some(client_duid()));
    finish_offer_to_dad(dev, iface, sockets, t0, sol.transaction_id, sid, ia_na);
}

#[test]
fn waits_for_assigned_link_local_and_disabled_withdraws() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = make_eth_iface(&mut dev, false, false);
    assert!(iface.add_autoconf_ipv6_cidr(Ipv6Cidr::new(LOCAL_LL, 64)));

    let mut sockets = SocketSet::new();
    let mut sock = dhcpv6::Socket::new();
    sock.set_mode(Mode::Stateful);
    let h = sockets.add(1, sock);

    // At t=0 link-local is tentative: DAD NS goes out, zero DHCPv6 traffic.
    iface.poll(secs(0), &mut dev, &mut sockets);
    let tx0 = dev.drain_tx();
    assert!(has_dad_ns_for(&tx0, LOCAL_LL));
    assert!(parse_dhcpv6_tx(&tx0).is_empty());
    assert_eq!(iface.poll_at(secs(0), &sockets), Some(secs(1)));

    iface.poll(millis(999), &mut dev, &mut sockets);
    assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());

    // At 1_000 ms link-local passes DAD -> Solicit is emitted immediately.
    iface.poll(secs(1), &mut dev, &mut sockets);
    let msgs = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].3.msg_type, Dhcpv6MessageType::Solicit);
    assert_eq!(msgs[0].3.elapsed_time, Some(0));

    let sid = server_duid(1);
    // RFC 9915 §21.4: T1=T2=u32::MAX suppresses Renew/Rebind on a finite lease.
    finish_offer_to_dad(
        &mut dev,
        &mut iface,
        &mut sockets,
        secs(1),
        msgs[0].3.transaction_id,
        sid,
        ia_na_lease(LEASE_A, u32::MAX, u32::MAX, 30, 30),
    );
    assert_eq!(
        iface.poll(millis(2_020), &mut dev, &mut sockets),
        PollResult::SocketStateChanged
    );
    assert!(iface.has_ip_addr(LEASE_A));
    let times = sockets.get::<dhcpv6::Socket>(h).lease_times().unwrap();
    assert_eq!(
        (times.renew_at, times.rebind_at, times.expires_at),
        (None, None, Some(millis(31_020)))
    );
    assert!(matches!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(_))
    ));

    sockets
        .get_mut::<dhcpv6::Socket>(h)
        .set_mode(Mode::Disabled);
    assert_eq!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Deconfigured)
    );
    iface.poll(millis(2_030), &mut dev, &mut sockets);
    assert!(!iface.has_ip_addr(LEASE_A));
    assert_eq!(iface.ipv6_dad_state(LEASE_A), Ipv6DadState::Unconfigured);
}

#[cfg(feature = "proto-ipv6-slaac")]
#[test]
fn ra_auto_mode_stateless_to_stateful_and_deprecation() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = make_eth_iface(&mut dev, true, true);
    let mut sockets = SocketSet::new();
    let h = sockets.add(1, dhcpv6::Socket::new());

    let send_ra = |dev: &mut TestDevice, flags: NdiscRouterFlags| {
        let ra = Icmpv6Repr::Ndisc(NdiscRepr::RouterAdvert {
            hop_limit: 64,
            flags,
            router_lifetime: Duration::from_secs(600),
            reachable_time: Duration::ZERO,
            retrans_time: Duration::ZERO,
            lladdr: None,
            mtu: None,
            prefix_info: [None; moto_netstack::config::IFACE_MAX_PREFIX_COUNT],
        });
        dev.push_rx(eth_wrap(
            ROUTER_MAC,
            ALL_NODES_MAC,
            EthernetProtocol::Ipv6,
            &build_icmpv6(SERVER_LL, IPV6_LINK_LOCAL_ALL_NODES, 255, ra),
        ));
    };

    // M=0, O=0: silent.
    send_ra(&mut dev, NdiscRouterFlags::empty());
    iface.poll(secs(0), &mut dev, &mut sockets);
    assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());

    // M=1 enters Requesting; switching RA to M=0, O=1 aborts Requesting into
    // stateless Information-Request and ignores any delayed Request Reply.
    let sid = server_duid(2);
    send_ra(&mut dev, NdiscRouterFlags::MANAGED);
    iface.poll(millis(500), &mut dev, &mut sockets);
    let sol = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
    let mut adv = server_msg(
        Dhcpv6MessageType::Advertise,
        sol.transaction_id,
        sid,
        Some(ia_na_lease(LEASE_B, 10, 20, 30, 30)),
        &[DNS_1],
    );
    adv.preference = Some(255);
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &adv, false));
    iface.poll(millis(510), &mut dev, &mut sockets);
    let req = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
    assert_eq!(req.msg_type, Dhcpv6MessageType::Request);

    send_ra(&mut dev, NdiscRouterFlags::OTHER);
    let late_reply = server_msg(
        Dhcpv6MessageType::Reply,
        req.transaction_id,
        sid,
        Some(ia_na_lease(LEASE_B, 10, 20, 30, 30)),
        &[DNS_1],
    );
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &late_reply, false));
    iface.poll(secs(1), &mut dev, &mut sockets);
    assert_eq!(iface.ipv6_dad_state(LEASE_B), Ipv6DadState::Unconfigured);
    let infs = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(infs.len(), 1);
    assert_eq!(infs[0].3.msg_type, Dhcpv6MessageType::InformationRequest);

    let inf_reply = server_msg(
        Dhcpv6MessageType::Reply,
        infs[0].3.transaction_id,
        sid,
        None,
        &[DNS_1],
    );
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &inf_reply, false));
    iface.poll(millis(1_010), &mut dev, &mut sockets);
    assert_eq!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(Dhcpv6Config {
            address: None,
            dns_servers: vec![DNS_1],
            server_id: sid,
        }))
    );
    assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());

    // M=1 upgrade: stateful lease -> 1s DAD -> Configured.
    send_ra(
        &mut dev,
        NdiscRouterFlags::MANAGED | NdiscRouterFlags::OTHER,
    );
    solicit_to_dad(
        &mut dev,
        &mut iface,
        &mut sockets,
        secs(2),
        sid,
        ia_na_lease(LEASE_A, 15, 24, 10, 30),
    );
    assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);
    assert_eq!(
        iface.poll(millis(3_020), &mut dev, &mut sockets),
        PollResult::SocketStateChanged
    );
    assert!(
        iface
            .ip_addrs()
            .contains(&IpCidr::Ipv6(Ipv6Cidr::new(LEASE_A, 128)))
    );
    assert_eq!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(Dhcpv6Config {
            address: Some(Ipv6Cidr::new(LEASE_A, 128)),
            dns_servers: vec![DNS_2],
            server_id: sid,
        }))
    );
    let times = sockets.get::<dhcpv6::Socket>(h).lease_times().unwrap();
    assert_eq!(
        (times.renew_at, times.rebind_at, times.expires_at),
        (
            Some(millis(17_020)),
            Some(millis(26_020)),
            Some(millis(32_020))
        )
    );

    // RFC 6724 Rule 3 avoids LEASE_A once its 10s preferred_lifetime elapses.
    iface.update_ip_addrs(|a| a.push(IpCidr::Ipv6(Ipv6Cidr::new(STATIC_GLOBAL, 64))));
    iface.poll(secs(5), &mut dev, &mut sockets);
    assert!(!iface.is_ipv6_addr_deprecated(LEASE_A));
    iface.poll(secs(13), &mut dev, &mut sockets);
    assert!(iface.is_ipv6_addr_deprecated(LEASE_A));
    assert_eq!(iface.get_source_address_ipv6(&GLOBAL_DST), STATIC_GLOBAL);
}

#[test]
fn renew_rebind_nobinding_and_tx_exhausted_expiry() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = make_eth_iface(&mut dev, true, false);
    let mut sockets = SocketSet::new();
    let mut sock = dhcpv6::Socket::new();
    sock.set_mode(Mode::Stateful);
    let h = sockets.add(1, sock);

    let (sid_a, sid_b) = (server_duid(1), server_duid(2));
    solicit_to_dad(
        &mut dev,
        &mut iface,
        &mut sockets,
        secs(0),
        sid_a,
        ia_na_lease(LEASE_A, 10, 20, 30, 30),
    );
    iface.poll(millis(1_020), &mut dev, &mut sockets);
    assert!(matches!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(_))
    ));

    // T1 Renew includes SERVERID; same-address Reply renews without re-DAD.
    iface.poll(millis(10_020), &mut dev, &mut sockets);
    let renews = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(renews.len(), 1);
    assert_eq!(
        (renews[0].3.msg_type, renews[0].3.server_id),
        (Dhcpv6MessageType::Renew, Some(sid_a))
    );
    let renew_rep = server_msg(
        Dhcpv6MessageType::Reply,
        renews[0].3.transaction_id,
        sid_a,
        Some(ia_na_lease(LEASE_A, 10, 20, 30, 30)),
        &[DNS_1],
    );
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &renew_rep, false));
    iface.poll(millis(10_030), &mut dev, &mut sockets);
    assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());
    assert!(matches!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(_))
    ));

    // Unanswered Renew at T1 -> T2 Rebind omits SERVERID (RFC 9915 §18.2.5).
    iface.poll(millis(20_030), &mut dev, &mut sockets);
    assert_eq!(
        parse_dhcpv6_tx(&dev.drain_tx())[0].3.msg_type,
        Dhcpv6MessageType::Renew
    );
    iface.poll(millis(30_030), &mut dev, &mut sockets);
    let rebinds = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(rebinds.len(), 1);
    assert_eq!(
        (rebinds[0].3.msg_type, rebinds[0].3.server_id),
        (Dhcpv6MessageType::Rebind, None)
    );

    // NoBinding triggers Request recovery (RFC 9915 §18.2.10.1).
    let mut nobind = server_msg(
        Dhcpv6MessageType::Reply,
        rebinds[0].3.transaction_id,
        sid_b,
        Some(Dhcpv6IaNa::with_addrs(
            client_iaid(),
            0,
            0,
            &[],
            Dhcpv6StatusCode::NoBinding,
        )),
        &[],
    );
    let _ = iface.take_ipv6_autoconf_changes();
    nobind.status = Some(Dhcpv6StatusCode::NoBinding);
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &nobind, false));
    iface.poll(millis(30_040), &mut dev, &mut sockets);
    assert!(iface.take_ipv6_autoconf_changes().addrs);
    assert_eq!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Deconfigured)
    );
    let req = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
    assert_eq!(
        (req.msg_type, req.server_id),
        (Dhcpv6MessageType::Request, Some(sid_b))
    );

    let rep_b = server_msg(
        Dhcpv6MessageType::Reply,
        req.transaction_id,
        sid_b,
        Some(ia_na_lease(LEASE_A, 5, 8, 10, 10)),
        &[DNS_2],
    );
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep_b, false));
    iface.poll(millis(30_050), &mut dev, &mut sockets);
    assert!(!iface.take_ipv6_autoconf_changes().addrs);
    let _ = dev.drain_tx();
    iface.poll(millis(31_050), &mut dev, &mut sockets);
    assert!(iface.take_ipv6_autoconf_changes().addrs);
    assert!(matches!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(_))
    ));

    // Under complete TX exhaustion, maintenance_poll_at wakes for valid expiry
    // and withdraws LEASE_A + emits Deconfigured without needing TX tokens.
    let exp = millis(40_050);
    assert_eq!(
        iface.poll_maintenance_at(millis(31_050), &sockets),
        Some(exp)
    );
    dev.tx_capacity = Some(0);
    assert_eq!(
        iface.poll(exp, &mut dev, &mut sockets),
        PollResult::SocketStateChanged
    );
    assert!(iface.take_ipv6_autoconf_changes().addrs);
    assert!(!iface.has_ip_addr(LEASE_A));
    assert_eq!(iface.ipv6_dad_state(LEASE_A), Ipv6DadState::Unconfigured);
    assert_eq!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Deconfigured)
    );
}

#[test]
fn dad_conflict_sends_decline_under_tx_backpressure_and_resolicits() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = make_eth_iface(&mut dev, true, false);
    let mut sockets = SocketSet::new();
    let mut sock = dhcpv6::Socket::new();
    sock.set_mode(Mode::Stateful);
    let h = sockets.add(1, sock);

    let sid = server_duid(1);
    solicit_to_dad(
        &mut dev,
        &mut iface,
        &mut sockets,
        secs(0),
        sid,
        ia_na_lease(LEASE_A, 10, 20, 30, 30),
    );

    // Exhaust TX and inject peer defending NA for tentative LEASE_A.
    dev.tx_capacity = Some(0);
    let na = Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
        flags: NdiscNeighborFlags::OVERRIDE,
        target_addr: LEASE_A,
        lladdr: Some(PEER_MAC.into()),
    });
    dev.push_rx(eth_wrap(
        PEER_MAC,
        ALL_NODES_MAC,
        EthernetProtocol::Ipv6,
        &build_icmpv6(LEASE_A, IPV6_LINK_LOCAL_ALL_NODES, 255, na),
    ));
    iface.poll(millis(200), &mut dev, &mut sockets);
    assert_eq!(iface.ipv6_dad_state(LEASE_A), Ipv6DadState::Duplicate);
    assert!(!iface.has_ip_addr(LEASE_A));
    assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);
    assert!(dev.drain_tx().is_empty());

    // Once TX opens, Decline goes out first and duplicate slot clears; matching Reply triggers Solicit.
    dev.tx_capacity = None;
    iface.poll(millis(250), &mut dev, &mut sockets);
    let msgs = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].3.msg_type, Dhcpv6MessageType::Decline);
    assert_eq!(msgs[0].3.server_id, Some(sid));
    assert_eq!(msgs[0].3.ia_nas_slice()[0].addrs_slice()[0].addr, LEASE_A);
    assert_eq!(msgs[0].3.elapsed_time, Some(0));
    assert!(msgs[0].3.oro_slice().is_empty());
    assert_eq!(iface.ipv6_dad_state(LEASE_A), Ipv6DadState::Unconfigured);
    assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);

    let dec_rep = server_msg(
        Dhcpv6MessageType::Reply,
        msgs[0].3.transaction_id,
        sid,
        None,
        &[],
    );
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &dec_rep, false));
    iface.poll(millis(260), &mut dev, &mut sockets);
    let sols = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(sols.len(), 1);
    assert_eq!(sols[0].3.msg_type, Dhcpv6MessageType::Solicit);

    // Acquire clean LEASE_B after declining LEASE_A.
    finish_offer_to_dad(
        &mut dev,
        &mut iface,
        &mut sockets,
        millis(260),
        sols[0].3.transaction_id,
        sid,
        ia_na_lease(LEASE_B, 10, 20, 30, 30),
    );
    iface.poll(millis(1_280), &mut dev, &mut sockets);
    assert!(iface.has_ip_addr(LEASE_B) && !iface.has_ip_addr(LEASE_A));
    assert_eq!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(Dhcpv6Config {
            address: Some(Ipv6Cidr::new(LEASE_B, 128)),
            dns_servers: vec![DNS_2],
            server_id: sid,
        }))
    );
}

#[test]
fn rejects_spoofed_malformed_and_bad_checksum_replies() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = make_eth_iface(&mut dev, true, false);
    iface.update_ip_addrs(|a| a.push(IpCidr::Ipv6(Ipv6Cidr::new(STATIC_GLOBAL, 64))));
    let mut sockets = SocketSet::new();
    let mut sock = dhcpv6::Socket::new();
    sock.set_mode(Mode::Stateful);
    sockets.add(1, sock);

    iface.poll(secs(0), &mut dev, &mut sockets);
    let sol = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
    let sid = server_duid(1);
    let mut good_adv = server_msg(
        Dhcpv6MessageType::Advertise,
        sol.transaction_id,
        sid,
        Some(ia_na_lease(LEASE_A, 10, 20, 30, 30)),
        &[DNS_1],
    );
    good_adv.preference = Some(255);

    let mut bad_xid = good_adv;
    bad_xid.transaction_id ^= 1;
    let mut bad_cid = good_adv;
    bad_cid.client_id = Some(Dhcpv6Duid::ll_ethernet(PEER_MAC));
    let mut no_sid = good_adv;
    no_sid.server_id = None;

    for frame in [
        dhcpv6_rx(SERVER_LL, LOCAL_LL, &bad_xid, false),
        dhcpv6_rx(SERVER_LL, LOCAL_LL, &bad_cid, false),
        dhcpv6_rx(SERVER_LL, LOCAL_LL, &no_sid, false),
        dhcpv6_rx(SERVER_LL, IPV6_LINK_LOCAL_ALL_NODES, &good_adv, false),
        dhcpv6_rx(SERVER_LL, STATIC_GLOBAL, &good_adv, false),
        dhcpv6_rx(GLOBAL_DST, LOCAL_LL, &good_adv, false),
        dhcpv6_rx(SERVER_LL, LOCAL_LL, &good_adv, true),
    ] {
        dev.push_rx(frame);
    }

    iface.poll(millis(100), &mut dev, &mut sockets);
    assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());
    assert_eq!(iface.take_rx_csum_failed(), 1);

    // Valid Advertise still advances cleanly to Request.
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &good_adv, false));
    iface.poll(millis(120), &mut dev, &mut sockets);
    let reqs = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].3.msg_type, Dhcpv6MessageType::Request);
}

#[test]
fn preferred_lifetime_wakes_poll_and_advances_without_busy_loop() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = make_eth_iface(&mut dev, true, false);
    let mut sockets = SocketSet::new();
    let mut sock = dhcpv6::Socket::new();
    sock.set_mode(Mode::Stateful);
    let h = sockets.add(1, sock);

    // Reply arrives at t=20ms: pref=15s (15_020ms) < T1=40s (40_020ms) < T2=70s < valid=100s (100_020ms).
    solicit_to_dad(
        &mut dev,
        &mut iface,
        &mut sockets,
        secs(0),
        server_duid(1),
        ia_na_lease(LEASE_A, 40, 70, 15, 100),
    );
    iface.poll(millis(1_020), &mut dev, &mut sockets);
    assert!(matches!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(_))
    ));
    assert!(!iface.is_ipv6_addr_deprecated(LEASE_A));
    assert_eq!(iface.poll_at(millis(1_020), &sockets), Some(millis(15_020)));
    assert_eq!(
        iface.poll_maintenance_at(millis(1_020), &sockets),
        Some(millis(15_020))
    );

    // Polling at preferred_until marks LEASE_A deprecated and advances to T1 / expires_at.
    iface.poll(millis(15_020), &mut dev, &mut sockets);
    assert!(iface.is_ipv6_addr_deprecated(LEASE_A));
    assert_eq!(
        iface.poll_at(millis(15_020), &sockets),
        Some(millis(40_020))
    );
    assert_eq!(
        iface.poll_maintenance_at(millis(15_020), &sockets),
        Some(millis(100_020))
    );
}

#[cfg(feature = "proto-ipv6-slaac")]
#[test]
fn slaac_and_dhcpv6_same_address_independent_claims_and_lifetimes() {
    const SHARED_PREFIX: Ipv6Address = Ipv6Address::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0);
    const SHARED_ADDR: Ipv6Address =
        Ipv6Address::new(0x2001, 0xdb8, 1, 0, 0x0002, 0x02ff, 0xfe02, 0x0202);

    let has_v6 = |iface: &Interface, len: u8| {
        iface
            .ip_addrs()
            .contains(&IpCidr::Ipv6(Ipv6Cidr::new(SHARED_ADDR, len)))
    };
    let send_pio_ra = |dev: &mut TestDevice, pref_s: u64, valid_s: u64| {
        let mut prefix_info = [None; moto_netstack::config::IFACE_MAX_PREFIX_COUNT];
        prefix_info[0] = Some(NdiscPrefixInformation {
            prefix_len: 64,
            flags: NdiscPrefixInfoFlags::ON_LINK | NdiscPrefixInfoFlags::ADDRCONF,
            valid_lifetime: Duration::from_secs(valid_s),
            preferred_lifetime: Duration::from_secs(pref_s),
            prefix: SHARED_PREFIX,
        });
        let ra = Icmpv6Repr::Ndisc(NdiscRepr::RouterAdvert {
            hop_limit: 64,
            flags: NdiscRouterFlags::MANAGED,
            router_lifetime: Duration::from_secs(600),
            reachable_time: Duration::ZERO,
            retrans_time: Duration::ZERO,
            lladdr: None,
            mtu: None,
            prefix_info,
        });
        dev.push_rx(eth_wrap(
            ROUTER_MAC,
            ALL_NODES_MAC,
            EthernetProtocol::Ipv6,
            &build_icmpv6(SERVER_LL, IPV6_LINK_LOCAL_ALL_NODES, 255, ra),
        ));
    };

    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = make_eth_iface(&mut dev, true, true);
    let mut sockets = SocketSet::new();
    let mut sock = dhcpv6::Socket::new();
    sock.set_mode(Mode::Stateful);
    let h = sockets.add(1, sock);
    let sid = server_duid(1);

    // 1. DHCPv6 assigns SHARED_ADDR/128 (600s pref/valid); RA adds SHARED_ADDR/64 (3s pref, 5s valid).
    solicit_to_dad(
        &mut dev,
        &mut iface,
        &mut sockets,
        secs(0),
        sid,
        ia_na_lease(SHARED_ADDR, 300, 480, 600, 600),
    );
    iface.poll(millis(1_020), &mut dev, &mut sockets);
    assert!(has_v6(&iface, 128));
    assert!(matches!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(_))
    ));

    send_pio_ra(&mut dev, 3, 5);
    iface.poll(secs(2), &mut dev, &mut sockets);
    assert!(!has_dad_ns_for(&dev.drain_tx(), SHARED_ADDR));
    assert!(has_v6(&iface, 64) && !has_v6(&iface, 128));

    // SLAAC preferred_lifetime elapses at t=5s, but DHCPv6 keeps SHARED_ADDR preferred;
    // SLAAC valid_lifetime expires at t=7s -> narrows back to /128 while DHCPv6 stays Bound.
    iface.poll(secs(5), &mut dev, &mut sockets);
    assert!(!iface.is_ipv6_addr_deprecated(SHARED_ADDR));

    iface.poll(secs(7), &mut dev, &mut sockets);
    assert_eq!(iface.ipv6_dad_state(SHARED_ADDR), Ipv6DadState::Assigned);
    assert!(has_v6(&iface, 128) && !has_v6(&iface, 64));
    assert!(!iface.is_ipv6_addr_deprecated(SHARED_ADDR));
    assert!(sockets.get::<dhcpv6::Socket>(h).lease_times().is_some());
    assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);

    // 2. Inverse direction: SLAAC holds SHARED_ADDR/64 (20s pref -> 30s, 600s valid -> 610s);
    //    withdrawing DHCPv6 (Mode::Disabled) and later expiring a short DHCPv6 lease both keep /64.
    send_pio_ra(&mut dev, 20, 600);
    iface.poll(secs(10), &mut dev, &mut sockets);
    assert!(has_v6(&iface, 64) && !has_v6(&iface, 128));

    sockets
        .get_mut::<dhcpv6::Socket>(h)
        .set_mode(Mode::Disabled);
    assert_eq!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Deconfigured)
    );
    iface.poll(secs(12), &mut dev, &mut sockets);
    assert_eq!(iface.ipv6_dad_state(SHARED_ADDR), Ipv6DadState::Assigned);
    assert!(has_v6(&iface, 64) && !iface.is_ipv6_addr_deprecated(SHARED_ADDR));

    // Re-lease SHARED_ADDR/128 at t=15.02s (10s pref -> 25.02s, 25s valid -> 40.02s); binds without re-DAD.
    sockets
        .get_mut::<dhcpv6::Socket>(h)
        .set_mode(Mode::Stateful);
    iface.poll(secs(15), &mut dev, &mut sockets);
    let sol = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
    let short_ia = ia_na_lease(SHARED_ADDR, u32::MAX, u32::MAX, 10, 25);
    let mut adv = server_msg(
        Dhcpv6MessageType::Advertise,
        sol.transaction_id,
        sid,
        Some(short_ia),
        &[DNS_1],
    );
    adv.preference = Some(255);
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &adv, false));
    iface.poll(millis(15_010), &mut dev, &mut sockets);
    let req = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
    let rep = server_msg(
        Dhcpv6MessageType::Reply,
        req.transaction_id,
        sid,
        Some(short_ia),
        &[DNS_2],
    );
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
    iface.poll(millis(15_020), &mut dev, &mut sockets);
    assert!(!has_dad_ns_for(&dev.drain_tx(), SHARED_ADDR) && has_v6(&iface, 64));
    assert!(matches!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(_))
    ));

    // At t=26s DHCPv6 pref elapsed (25.02s), SLAAC still preferred until 30s -> not deprecated;
    // at t=30s both elapsed -> deprecated; at t=40.02s DHCPv6 expires -> /64 stays Assigned.
    iface.poll(secs(26), &mut dev, &mut sockets);
    assert!(!iface.is_ipv6_addr_deprecated(SHARED_ADDR));
    assert_eq!(iface.poll_at(secs(26), &sockets), Some(secs(30)));
    assert_eq!(
        iface.poll_maintenance_at(secs(26), &sockets),
        Some(secs(30))
    );

    iface.poll(secs(30), &mut dev, &mut sockets);
    assert!(iface.is_ipv6_addr_deprecated(SHARED_ADDR));
    assert_eq!(iface.poll_at(secs(30), &sockets), Some(millis(40_020)));

    iface.poll(millis(40_020), &mut dev, &mut sockets);
    dev.drain_tx();
    assert_eq!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Deconfigured)
    );
    assert_eq!(iface.ipv6_dad_state(SHARED_ADDR), Ipv6DadState::Assigned);
    assert!(has_v6(&iface, 64) && iface.is_ipv6_addr_deprecated(SHARED_ADDR));
}

#[test]
fn stateless_info_refresh_time_default_clamp_and_infinite() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = make_eth_iface(&mut dev, true, false);
    let mut sockets = SocketSet::new();
    let mut sock = dhcpv6::Socket::new();
    sock.set_mode(Mode::Stateless);
    let h = sockets.add(1, sock);
    let sid = server_duid(1);

    iface.poll(secs(0), &mut dev, &mut sockets);
    let inf0 = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
    assert_eq!(inf0.msg_type, Dhcpv6MessageType::InformationRequest);
    assert_eq!(
        inf0.oro_slice(),
        &[
            DHCPV6_OPT_DNS_SERVERS,
            DHCPV6_OPT_INF_MAX_RT,
            DHCPV6_OPT_INFO_REFRESH_TIME,
        ]
    );

    // Omitted option 32 defaults to IRT_DEFAULT (24h = 86_400s).
    let rep0 = server_msg(
        Dhcpv6MessageType::Reply,
        inf0.transaction_id,
        sid,
        None,
        &[DNS_1],
    );
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep0, false));
    iface.poll(millis(10), &mut dev, &mut sockets);
    assert_eq!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(Dhcpv6Config {
            address: None,
            dns_servers: vec![DNS_1],
            server_id: sid,
        }))
    );
    let t_24h = millis(10) + Duration::from_secs(u64::from(DHCPV6_IRT_DEFAULT));
    assert_eq!(iface.poll_at(millis(10), &sockets), Some(t_24h));

    // At 24h, client refreshes via Information-Request without emitting Deconfigured.
    iface.poll(t_24h, &mut dev, &mut sockets);
    assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);
    let inf1 = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(inf1.len(), 1);
    assert_eq!(inf1[0].3.msg_type, Dhcpv6MessageType::InformationRequest);

    // Values < IRT_MINIMUM (600s) clamp to 600s.
    let mut rep1 = server_msg(
        Dhcpv6MessageType::Reply,
        inf1[0].3.transaction_id,
        sid,
        None,
        &[DNS_2],
    );
    rep1.info_refresh_time = Some(120);
    let t_rep1 = t_24h + Duration::from_millis(10);
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep1, false));
    iface.poll(t_rep1, &mut dev, &mut sockets);
    assert_eq!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(Dhcpv6Config {
            address: None,
            dns_servers: vec![DNS_2],
            server_id: sid,
        }))
    );
    let t_min = t_rep1 + Duration::from_secs(u64::from(DHCPV6_IRT_MINIMUM));
    assert_eq!(iface.poll_at(t_rep1, &sockets), Some(t_min));

    iface.poll(t_min, &mut dev, &mut sockets);
    assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);
    let inf2 = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(inf2.len(), 1);

    // u32::MAX ("infinity") disables periodic refresh.
    let mut rep2 = server_msg(
        Dhcpv6MessageType::Reply,
        inf2[0].3.transaction_id,
        sid,
        None,
        &[DNS_1],
    );
    rep2.info_refresh_time = Some(u32::MAX);
    let t_rep2 = t_min + Duration::from_millis(10);
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep2, false));
    iface.poll(t_rep2, &mut dev, &mut sockets);
    assert!(matches!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(_))
    ));
    assert_eq!(iface.poll_at(t_rep2, &sockets), None);
}

#[test]
fn renew_preserves_lease_on_transient_errors_and_invalid_timers_until_explicit_withdrawal() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = make_eth_iface(&mut dev, true, false);
    let mut sockets = SocketSet::new();
    let mut sock = dhcpv6::Socket::new();
    sock.set_mode(Mode::Stateful);
    let h = sockets.add(1, sock);
    let (sid_a, sid_b) = (server_duid(1), server_duid(2));

    // Advertise with invalid IA_NA timers (T1=20 > T2=10) is discarded (RFC 9915 §21.4).
    iface.poll(secs(0), &mut dev, &mut sockets);
    let sol = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
    let mut bad_adv = server_msg(
        Dhcpv6MessageType::Advertise,
        sol.transaction_id,
        sid_a,
        Some(ia_na_lease(LEASE_A, 20, 10, 30, 30)),
        &[DNS_1],
    );
    bad_adv.preference = Some(255);
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &bad_adv, false));
    iface.poll(millis(10), &mut dev, &mut sockets);
    assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());

    // Valid offer binds LEASE_A at t=1_030ms (T1=10_030ms, T2=30_030ms, valid=50_030ms).
    finish_offer_to_dad(
        &mut dev,
        &mut iface,
        &mut sockets,
        millis(10),
        sol.transaction_id,
        sid_a,
        ia_na_lease(LEASE_A, 10, 30, 50, 50),
    );
    iface.poll(millis(1_030), &mut dev, &mut sockets);
    assert!(matches!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(_))
    ));
    let times_a = sockets.get::<dhcpv6::Socket>(h).lease_times().unwrap();

    // T1 Renew followed by transient errors / invalid IA_NA preserves LEASE_A and timers.
    iface.poll(millis(10_030), &mut dev, &mut sockets);
    let r1_xid = parse_dhcpv6_tx(&dev.drain_tx())[0].3.transaction_id;

    let ia_only = |status| Dhcpv6IaNa::with_addrs(client_iaid(), 0, 0, &[], status);
    let mut unspec = server_msg(Dhcpv6MessageType::Reply, r1_xid, sid_a, None, &[]);
    unspec.status = Some(Dhcpv6StatusCode::UnspecFail);
    for msg in [
        unspec,
        server_msg(
            Dhcpv6MessageType::Reply,
            r1_xid,
            sid_a,
            Some(ia_na_lease(LEASE_A, 20, 10, 50, 50)),
            &[DNS_1],
        ),
        server_msg(
            Dhcpv6MessageType::Reply,
            r1_xid,
            sid_a,
            Some(ia_only(Dhcpv6StatusCode::NoAddrsAvail)),
            &[],
        ),
        server_msg(
            Dhcpv6MessageType::Reply,
            r1_xid,
            sid_a,
            Some(ia_only(Dhcpv6StatusCode::Success)),
            &[],
        ),
    ] {
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &msg, false));
    }
    iface.poll(millis(10_050), &mut dev, &mut sockets);
    assert!(iface.has_ip_addr(LEASE_A));
    assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);
    assert_eq!(
        sockets.get::<dhcpv6::Socket>(h).lease_times(),
        Some(times_a)
    );
    assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());

    // Renew retries after jittered REN_TIMEOUT (10s ± 10%), transitions to Rebind at T2, and recovers.
    let ren_retry_at = iface.poll_at(millis(10_050), &sockets).unwrap();
    assert!((millis(19_030)..=millis(21_030)).contains(&ren_retry_at));
    iface.poll(ren_retry_at, &mut dev, &mut sockets);
    let r2 = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(r2.len(), 1);
    assert_eq!(
        (r2[0].3.msg_type, r2[0].3.transaction_id),
        (Dhcpv6MessageType::Renew, r1_xid)
    );

    iface.poll(millis(30_030), &mut dev, &mut sockets);
    let reb = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(reb.len(), 1);
    assert_eq!(
        (reb[0].3.msg_type, reb[0].3.server_id),
        (Dhcpv6MessageType::Rebind, None)
    );

    let ok_rep = server_msg(
        Dhcpv6MessageType::Reply,
        reb[0].3.transaction_id,
        sid_b,
        Some(ia_na_lease(LEASE_A, 10, 20, 30, 30)),
        &[DNS_2],
    );
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &ok_rep, false));
    iface.poll(millis(30_040), &mut dev, &mut sockets);
    assert!(iface.has_ip_addr(LEASE_A));
    assert!(matches!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(_))
    ));

    // Explicit valid_lifetime == 0 for LEASE_A withdraws immediately and restarts Solicit.
    iface.poll(millis(40_040), &mut dev, &mut sockets);
    let r3_xid = parse_dhcpv6_tx(&dev.drain_tx())[0].3.transaction_id;
    let zero_rep = server_msg(
        Dhcpv6MessageType::Reply,
        r3_xid,
        sid_b,
        Some(ia_na_lease(LEASE_A, 0, 0, 0, 0)),
        &[],
    );
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &zero_rep, false));
    iface.poll(millis(40_050), &mut dev, &mut sockets);
    assert!(!iface.has_ip_addr(LEASE_A));
    assert_eq!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Deconfigured)
    );
    let sol2 = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(sol2.len(), 1);
    assert_eq!(sol2[0].3.msg_type, Dhcpv6MessageType::Solicit);

    // Explicit NotOnLink on Renew also withdraws LEASE_A, emits Deconfigured, and restarts Solicit.
    finish_offer_to_dad(
        &mut dev,
        &mut iface,
        &mut sockets,
        millis(40_050),
        sol2[0].3.transaction_id,
        sid_a,
        ia_na_lease(LEASE_A, 10, 20, 30, 30),
    );
    iface.poll(millis(41_070), &mut dev, &mut sockets);
    let _ = sockets.get_mut::<dhcpv6::Socket>(h).poll();
    iface.poll(millis(50_070), &mut dev, &mut sockets);
    let r4_xid = parse_dhcpv6_tx(&dev.drain_tx())[0].3.transaction_id;
    let mut nol = server_msg(Dhcpv6MessageType::Reply, r4_xid, sid_a, None, &[]);
    nol.status = Some(Dhcpv6StatusCode::NotOnLink);
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &nol, false));
    iface.poll(millis(50_080), &mut dev, &mut sockets);
    assert!(!iface.has_ip_addr(LEASE_A));
    assert_eq!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Deconfigured)
    );
    assert_eq!(
        parse_dhcpv6_tx(&dev.drain_tx())[0].3.msg_type,
        Dhcpv6MessageType::Solicit
    );
}

#[test]
fn renew_replacement_address_dad_fallback_cutover_and_dual_withdraw() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = make_eth_iface(&mut dev, true, false);
    let mut sockets = SocketSet::new();
    let mut sock = dhcpv6::Socket::new();
    sock.set_mode(Mode::Stateful);
    let h = sockets.add(1, sock);
    let sid = server_duid(1);

    solicit_to_dad(
        &mut dev,
        &mut iface,
        &mut sockets,
        secs(0),
        sid,
        ia_na_lease(LEASE_A, 10, 25, 40, 40),
    );
    iface.poll(millis(1_020), &mut dev, &mut sockets);
    assert!(matches!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(_))
    ));
    let times_a = sockets.get::<dhcpv6::Socket>(h).lease_times().unwrap();

    // T1 Renew offers replacement LEASE_B != LEASE_A: LEASE_A stays assigned while LEASE_B runs DAD.
    iface.poll(millis(10_020), &mut dev, &mut sockets);
    let ren1 = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
    let rep_b1 = server_msg(
        Dhcpv6MessageType::Reply,
        ren1.transaction_id,
        sid,
        Some(ia_na_lease(LEASE_B, 10, 25, 40, 40)),
        &[DNS_1],
    );
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep_b1, false));
    iface.poll(millis(10_030), &mut dev, &mut sockets);
    assert!(has_dad_ns_for(&dev.drain_tx(), LEASE_B));
    assert_eq!(iface.ipv6_dad_state(LEASE_B), Ipv6DadState::Tentative);
    assert!(iface.has_ip_addr(LEASE_A) && !iface.has_ip_addr(LEASE_B));
    assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);
    assert_eq!(
        sockets.get::<dhcpv6::Socket>(h).lease_times(),
        Some(times_a)
    );

    // DAD conflict on LEASE_B sends Decline and, upon Reply, falls back to still-valid LEASE_A.
    let na = Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
        flags: NdiscNeighborFlags::OVERRIDE,
        target_addr: LEASE_B,
        lladdr: Some(PEER_MAC.into()),
    });
    dev.push_rx(eth_wrap(
        PEER_MAC,
        ALL_NODES_MAC,
        EthernetProtocol::Ipv6,
        &build_icmpv6(LEASE_B, IPV6_LINK_LOCAL_ALL_NODES, 255, na),
    ));
    iface.poll(millis(10_200), &mut dev, &mut sockets);
    let dec = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(dec.len(), 1);
    assert_eq!(dec[0].3.msg_type, Dhcpv6MessageType::Decline);
    assert_eq!(dec[0].3.ia_nas_slice()[0].addrs_slice()[0].addr, LEASE_B);
    assert_eq!(iface.ipv6_dad_state(LEASE_B), Ipv6DadState::Unconfigured);
    assert!(iface.has_ip_addr(LEASE_A));
    assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);
    assert_eq!(
        sockets.get::<dhcpv6::Socket>(h).lease_times(),
        Some(times_a)
    );

    let dec_rep = server_msg(
        Dhcpv6MessageType::Reply,
        dec[0].3.transaction_id,
        sid,
        None,
        &[],
    );
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &dec_rep, false));
    iface.poll(millis(10_205), &mut dev, &mut sockets);
    let ren2 = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(ren2.len(), 1);
    assert_eq!(ren2[0].3.msg_type, Dhcpv6MessageType::Renew);
    assert_eq!(ren2[0].3.ia_nas_slice()[0].addrs_slice()[0].addr, LEASE_A);

    // Conflict-free replacement LEASE_B (11s valid) passes 1s DAD -> binds LEASE_B while keeping
    // omitted unexpired LEASE_A (valid until 40_020ms) assigned and deprecated for existing flows.
    let rep_b2 = server_msg(
        Dhcpv6MessageType::Reply,
        ren2[0].3.transaction_id,
        sid,
        Some(ia_na_lease(LEASE_B, 10, 10, 10, 11)),
        &[DNS_1],
    );
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep_b2, false));
    iface.poll(millis(10_210), &mut dev, &mut sockets);
    assert!(has_dad_ns_for(&dev.drain_tx(), LEASE_B));
    iface.poll(millis(10_700), &mut dev, &mut sockets);
    assert!(iface.has_ip_addr(LEASE_A) && !iface.has_ip_addr(LEASE_B));
    assert!(!iface.is_ipv6_addr_deprecated(LEASE_A));
    assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);

    iface.poll(millis(11_210), &mut dev, &mut sockets);
    assert!(iface.has_ip_addr(LEASE_B) && !iface.is_ipv6_addr_deprecated(LEASE_B));
    assert!(iface.has_ip_addr(LEASE_A) && iface.is_ipv6_addr_deprecated(LEASE_A));
    assert_eq!(iface.get_source_address_ipv6(&GLOBAL_DST), LEASE_B);
    assert_eq!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(Dhcpv6Config {
            address: Some(Ipv6Cidr::new(LEASE_B, 128)),
            dns_servers: vec![DNS_1],
            server_id: sid,
        }))
    );

    // At 20_210ms LEASE_B deprecates (pref=10s) while omitted LEASE_A is still preferred until
    // 40_020ms: LEASE_A re-takes ownership and preferred source status, and Rebind carries both.
    // When LEASE_B expires at 21_210ms while LEASE_C (offered at 20_700ms) is mid-DAD, LEASE_B
    // withdraws individually with zero Deconfigured gap before LEASE_C finishes DAD at 21_700ms.
    iface.poll(millis(20_210), &mut dev, &mut sockets);
    assert!(iface.has_ip_addr(LEASE_A) && !iface.is_ipv6_addr_deprecated(LEASE_A));
    assert!(iface.has_ip_addr(LEASE_B) && iface.is_ipv6_addr_deprecated(LEASE_B));
    assert_eq!(iface.get_source_address_ipv6(&GLOBAL_DST), LEASE_A);
    assert_eq!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(Dhcpv6Config {
            address: Some(Ipv6Cidr::new(LEASE_A, 128)),
            dns_servers: vec![DNS_1],
            server_id: sid,
        }))
    );
    let ren3 = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
    assert_eq!(
        ren3.ia_nas_slice()[0]
            .addrs_slice()
            .iter()
            .map(|a| a.addr)
            .collect::<Vec<_>>(),
        vec![LEASE_A, LEASE_B]
    );
    let rep_c = server_msg(
        Dhcpv6MessageType::Reply,
        ren3.transaction_id,
        sid,
        Some(ia_na_lease(LEASE_C, 10, 25, 40, 40)),
        &[DNS_2],
    );
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep_c, false));
    iface.poll(millis(20_700), &mut dev, &mut sockets);
    let _ = dev.drain_tx();
    assert_eq!(
        iface.poll_maintenance_at(millis(20_700), &sockets),
        Some(millis(21_210))
    );

    iface.poll(millis(21_210), &mut dev, &mut sockets);
    assert!(!iface.has_ip_addr(LEASE_B) && !iface.has_ip_addr(LEASE_C));
    assert!(iface.has_ip_addr(LEASE_A) && !iface.is_ipv6_addr_deprecated(LEASE_A));
    assert_eq!(iface.ipv6_dad_state(LEASE_B), Ipv6DadState::Unconfigured);
    assert_eq!(iface.ipv6_dad_state(LEASE_C), Ipv6DadState::Tentative);
    assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);

    iface.poll(millis(21_700), &mut dev, &mut sockets);
    assert!(iface.has_ip_addr(LEASE_C) && iface.has_ip_addr(LEASE_A));
    assert!(matches!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(c)) if c.address == Some(Ipv6Cidr::new(LEASE_C, 128))
    ));

    // Disabling while a replacement candidate is tentative withdraws candidate, fallback, and retained.
    iface.poll(millis(30_700), &mut dev, &mut sockets);
    let ren4 = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
    let rep_b3 = server_msg(
        Dhcpv6MessageType::Reply,
        ren4.transaction_id,
        sid,
        Some(ia_na_lease(LEASE_B, 10, 25, 40, 40)),
        &[DNS_1],
    );
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep_b3, false));
    iface.poll(millis(30_710), &mut dev, &mut sockets);
    let _ = dev.drain_tx();
    assert_eq!(iface.ipv6_dad_state(LEASE_B), Ipv6DadState::Tentative);
    assert!(iface.has_ip_addr(LEASE_C) && iface.has_ip_addr(LEASE_A));

    sockets
        .get_mut::<dhcpv6::Socket>(h)
        .set_mode(Mode::Disabled);
    assert_eq!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Deconfigured)
    );
    iface.poll(millis(30_720), &mut dev, &mut sockets);
    assert!(
        !iface.has_ip_addr(LEASE_A) && !iface.has_ip_addr(LEASE_B) && !iface.has_ip_addr(LEASE_C)
    );
    assert_eq!(iface.ipv6_dad_state(LEASE_A), Ipv6DadState::Unconfigured);
    assert_eq!(iface.ipv6_dad_state(LEASE_B), Ipv6DadState::Unconfigured);
    assert_eq!(iface.ipv6_dad_state(LEASE_C), Ipv6DadState::Unconfigured);
}

#[test]
fn mixed_infinite_t1_t2_timers_on_finite_lease() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = make_eth_iface(&mut dev, true, false);
    let mut sockets = SocketSet::new();
    let mut sock = dhcpv6::Socket::new();
    sock.set_mode(Mode::Stateful);
    let h = sockets.add(1, sock);
    let sid = server_duid(1);

    // 1. Finite T1 (10s) with T2 = u32::MAX ("infinity") on a 40s finite lease:
    //    Reply arrives at t=20ms -> renew_at = 10_020ms, rebind_at = None, expires_at = 40_020ms.
    solicit_to_dad(
        &mut dev,
        &mut iface,
        &mut sockets,
        secs(0),
        sid,
        ia_na_lease(LEASE_A, 10, u32::MAX, 40, 40),
    );
    iface.poll(millis(1_020), &mut dev, &mut sockets);
    assert!(matches!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(_))
    ));
    let times = sockets.get::<dhcpv6::Socket>(h).lease_times().unwrap();
    assert_eq!(
        (times.renew_at, times.rebind_at, times.expires_at),
        (Some(millis(10_020)), None, Some(millis(40_020)))
    );

    iface.poll(millis(10_020), &mut dev, &mut sockets);
    let ren1 = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(ren1.len(), 1);
    assert_eq!(
        (ren1[0].3.msg_type, ren1[0].3.server_id),
        (Dhcpv6MessageType::Renew, Some(sid))
    );

    // Past 0.8 * 40s (32_020ms), unanswered Renew retries Renew rather than entering Rebind.
    iface.poll(millis(33_000), &mut dev, &mut sockets);
    let ren2 = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(ren2.len(), 1);
    assert_eq!(
        (ren2[0].3.msg_type, ren2[0].3.server_id),
        (Dhcpv6MessageType::Renew, Some(sid))
    );

    // 2. (T1 = 0, T2 = u32::MAX, valid = 40): default T1 (20s) with Rebind disabled.
    let rep_def_t1 = server_msg(
        Dhcpv6MessageType::Reply,
        ren2[0].3.transaction_id,
        sid,
        Some(ia_na_lease(LEASE_A, 0, u32::MAX, 40, 40)),
        &[DNS_1],
    );
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep_def_t1, false));
    iface.poll(millis(33_010), &mut dev, &mut sockets);
    let _ = sockets.get_mut::<dhcpv6::Socket>(h).poll();
    let times = sockets.get::<dhcpv6::Socket>(h).lease_times().unwrap();
    assert_eq!(
        (times.renew_at, times.rebind_at, times.expires_at),
        (Some(millis(53_010)), None, Some(millis(73_010)))
    );

    iface.poll(millis(53_010), &mut dev, &mut sockets);
    let ren3 = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(ren3.len(), 1);
    assert_eq!(ren3[0].3.msg_type, Dhcpv6MessageType::Renew);

    // 3. (T1 = u32::MAX, T2 = 0, valid = 40): both Renew and Rebind disabled until expiry.
    let rep_no_renew = server_msg(
        Dhcpv6MessageType::Reply,
        ren3[0].3.transaction_id,
        sid,
        Some(ia_na_lease(LEASE_A, u32::MAX, 0, 40, 40)),
        &[DNS_1],
    );
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep_no_renew, false));
    iface.poll(millis(53_020), &mut dev, &mut sockets);
    let _ = sockets.get_mut::<dhcpv6::Socket>(h).poll();
    let times = sockets.get::<dhcpv6::Socket>(h).lease_times().unwrap();
    assert_eq!(
        (times.renew_at, times.rebind_at, times.expires_at),
        (None, None, Some(millis(93_020)))
    );
    assert_eq!(
        iface.poll_at(millis(53_020), &sockets),
        Some(millis(93_020))
    );
    iface.poll(millis(90_000), &mut dev, &mut sockets);
    assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());
}

#[test]
fn renew_explicit_withdrawal_with_replacement_never_restores_withdrawn_lease() {
    let foreign_ip = Ipv6Address::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0xee);
    let foreign_ia = Dhcpv6IaNa::with_addrs(
        client_iaid() ^ 0x55aa_55aa,
        10,
        20,
        &[ia_addr(foreign_ip, 300, 600)],
        Dhcpv6StatusCode::Success,
    );

    for addrs in [
        [ia_addr(LEASE_A, 0, 0), ia_addr(LEASE_B, 300, 600)],
        [ia_addr(LEASE_B, 300, 600), ia_addr(LEASE_A, 0, 0)],
    ] {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = make_eth_iface(&mut dev, true, false);
        let mut sockets = SocketSet::new();
        let mut sock = dhcpv6::Socket::new();
        sock.set_mode(Mode::Stateful);
        let h = sockets.add(1, sock);
        let sid = server_duid(1);

        solicit_to_dad(
            &mut dev,
            &mut iface,
            &mut sockets,
            secs(0),
            sid,
            ia_na_lease(LEASE_A, 10, 25, 40, 40),
        );
        iface.poll(millis(1_020), &mut dev, &mut sockets);
        assert!(matches!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Configured(_))
        ));

        // T1 Renew Reply precedes our IA_NA with a valid-timer foreign IA_NA, withdraws
        // LEASE_A (valid = 0), and offers LEASE_B (valid = 600).
        iface.poll(millis(10_020), &mut dev, &mut sockets);
        let ren = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(ren.len(), 1);
        assert_eq!(ren[0].3.msg_type, Dhcpv6MessageType::Renew);

        let mut rep = server_msg(
            Dhcpv6MessageType::Reply,
            ren[0].3.transaction_id,
            sid,
            None,
            &[DNS_1],
        );
        rep.set_ia_nas(&[
            foreign_ia,
            Dhcpv6IaNa::with_addrs(client_iaid(), 150, 240, &addrs, Dhcpv6StatusCode::Success),
        ]);
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
        iface.poll(millis(10_030), &mut dev, &mut sockets);

        // LEASE_A is removed immediately while LEASE_B enters DAD without fallback.
        assert!(has_dad_ns_for(&dev.drain_tx(), LEASE_B));
        assert!(!iface.has_ip_addr(LEASE_A) && !iface.has_ip_addr(LEASE_B));
        assert_eq!(iface.ipv6_dad_state(LEASE_A), Ipv6DadState::Unconfigured);
        assert_eq!(iface.ipv6_dad_state(LEASE_B), Ipv6DadState::Tentative);
        assert_eq!(sockets.get::<dhcpv6::Socket>(h).lease_times(), None);
        assert_eq!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Deconfigured)
        );

        // LEASE_B fails DAD: client sends Decline for LEASE_B and, on Reply, restarts Solicit;
        // withdrawn LEASE_A is never restored and no Renew/Rebind for LEASE_A is sent.
        let na = Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
            flags: NdiscNeighborFlags::OVERRIDE,
            target_addr: LEASE_B,
            lladdr: Some(PEER_MAC.into()),
        });
        dev.push_rx(eth_wrap(
            PEER_MAC,
            ALL_NODES_MAC,
            EthernetProtocol::Ipv6,
            &build_icmpv6(LEASE_B, IPV6_LINK_LOCAL_ALL_NODES, 255, na),
        ));
        iface.poll(millis(10_200), &mut dev, &mut sockets);
        let dec = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(dec.len(), 1);
        assert_eq!(dec[0].3.msg_type, Dhcpv6MessageType::Decline);
        assert_eq!(dec[0].3.ia_nas_slice()[0].addrs_slice()[0].addr, LEASE_B);
        assert!(!iface.has_ip_addr(LEASE_A) && !iface.has_ip_addr(LEASE_B));
        assert_eq!(iface.ipv6_dad_state(LEASE_A), Ipv6DadState::Unconfigured);
        assert_eq!(iface.ipv6_dad_state(LEASE_B), Ipv6DadState::Unconfigured);
        assert_eq!(sockets.get::<dhcpv6::Socket>(h).lease_times(), None);
        assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);

        let dec_rep = server_msg(
            Dhcpv6MessageType::Reply,
            dec[0].3.transaction_id,
            sid,
            None,
            &[],
        );
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &dec_rep, false));
        iface.poll(millis(10_210), &mut dev, &mut sockets);
        let sols = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(sols.len(), 1);
        assert_eq!(sols[0].3.msg_type, Dhcpv6MessageType::Solicit);
        assert!(!iface.has_ip_addr(LEASE_A) && !iface.has_ip_addr(LEASE_B));
        assert_eq!(sockets.get::<dhcpv6::Socket>(h).lease_times(), None);
        assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);

        iface.poll(millis(30_000), &mut dev, &mut sockets);
        for (_, _, _, dhcp) in parse_dhcpv6_tx(&dev.drain_tx()) {
            assert_eq!(dhcp.msg_type, Dhcpv6MessageType::Solicit);
        }
    }
}

#[test]
fn renew_graceful_renumbering_deprecates_fallback_and_cuts_over() {
    let sid = server_duid(1);

    // 1. Order (B, A) where replacement B fails DAD: deprecated A (valid=60) remains usable as
    //    fallback and survives until t_reply + 60s before expiring cleanly.
    {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = make_eth_iface(&mut dev, true, false);
        let mut sockets = SocketSet::new();
        let mut sock = dhcpv6::Socket::new();
        sock.set_mode(Mode::Stateful);
        let h = sockets.add(1, sock);

        solicit_to_dad(
            &mut dev,
            &mut iface,
            &mut sockets,
            secs(0),
            sid,
            ia_na_lease(LEASE_A, 10, 25, 40, 40),
        );
        iface.poll(millis(1_020), &mut dev, &mut sockets);
        let _ = sockets.get_mut::<dhcpv6::Socket>(h).poll();

        iface.poll(millis(10_020), &mut dev, &mut sockets);
        let ren = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
        let rep = server_msg(
            Dhcpv6MessageType::Reply,
            ren.transaction_id,
            sid,
            Some(Dhcpv6IaNa::with_addrs(
                client_iaid(),
                150,
                240,
                &[ia_addr(LEASE_B, 300, 600), ia_addr(LEASE_A, 0, 60)],
                Dhcpv6StatusCode::Success,
            )),
            &[DNS_2],
        );
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
        iface.poll(millis(10_030), &mut dev, &mut sockets);

        assert!(has_dad_ns_for(&dev.drain_tx(), LEASE_B));
        assert!(iface.has_ip_addr(LEASE_A) && iface.is_ipv6_addr_deprecated(LEASE_A));
        assert_eq!(iface.ipv6_dad_state(LEASE_B), Ipv6DadState::Tentative);
        assert_eq!(
            sockets
                .get::<dhcpv6::Socket>(h)
                .lease_times()
                .unwrap()
                .expires_at,
            Some(millis(70_030))
        );
        assert_eq!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Configured(Dhcpv6Config {
                address: Some(Ipv6Cidr::new(LEASE_A, 128)),
                dns_servers: vec![DNS_2],
                server_id: sid,
            }))
        );

        let na = Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
            flags: NdiscNeighborFlags::OVERRIDE,
            target_addr: LEASE_B,
            lladdr: Some(PEER_MAC.into()),
        });
        dev.push_rx(eth_wrap(
            PEER_MAC,
            ALL_NODES_MAC,
            EthernetProtocol::Ipv6,
            &build_icmpv6(LEASE_B, IPV6_LINK_LOCAL_ALL_NODES, 255, na),
        ));
        iface.poll(millis(10_200), &mut dev, &mut sockets);
        let msgs = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].3.msg_type, Dhcpv6MessageType::Decline);
        assert!(iface.has_ip_addr(LEASE_A) && iface.is_ipv6_addr_deprecated(LEASE_A));
        assert_eq!(iface.ipv6_dad_state(LEASE_B), Ipv6DadState::Unconfigured);

        // Past original 41_020ms expiry, updated 60s LEASE_A is still alive until 70_030ms.
        iface.poll(millis(50_000), &mut dev, &mut sockets);
        let _ = dev.drain_tx();
        assert!(iface.has_ip_addr(LEASE_A) && iface.is_ipv6_addr_deprecated(LEASE_A));

        iface.poll(millis(70_030), &mut dev, &mut sockets);
        assert!(!iface.has_ip_addr(LEASE_A));
        assert_eq!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Deconfigured)
        );
    }

    // 2. Order (A, B) where replacement B passes DAD: A is deprecated immediately during DAD,
    //    remains assigned (deprecated) across cutover while new flows prefer B, and expires at +60s.
    {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = make_eth_iface(&mut dev, true, false);
        let mut sockets = SocketSet::new();
        let mut sock = dhcpv6::Socket::new();
        sock.set_mode(Mode::Stateful);
        let h = sockets.add(1, sock);

        solicit_to_dad(
            &mut dev,
            &mut iface,
            &mut sockets,
            secs(0),
            sid,
            ia_na_lease(LEASE_A, 10, 25, 40, 40),
        );
        iface.poll(millis(1_020), &mut dev, &mut sockets);
        let _ = sockets.get_mut::<dhcpv6::Socket>(h).poll();

        iface.poll(millis(10_020), &mut dev, &mut sockets);
        let ren = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
        let rep = server_msg(
            Dhcpv6MessageType::Reply,
            ren.transaction_id,
            sid,
            Some(Dhcpv6IaNa::with_addrs(
                client_iaid(),
                150,
                240,
                &[ia_addr(LEASE_A, 0, 60), ia_addr(LEASE_B, 300, 600)],
                Dhcpv6StatusCode::Success,
            )),
            &[DNS_1],
        );
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
        iface.poll(millis(10_030), &mut dev, &mut sockets);

        assert!(has_dad_ns_for(&dev.drain_tx(), LEASE_B));
        assert!(iface.has_ip_addr(LEASE_A) && iface.is_ipv6_addr_deprecated(LEASE_A));
        assert!(!iface.has_ip_addr(LEASE_B));
        let _ = sockets.get_mut::<dhcpv6::Socket>(h).poll();

        iface.poll(millis(11_030), &mut dev, &mut sockets);
        assert!(iface.has_ip_addr(LEASE_B) && !iface.is_ipv6_addr_deprecated(LEASE_B));
        assert!(iface.has_ip_addr(LEASE_A) && iface.is_ipv6_addr_deprecated(LEASE_A));
        assert_eq!(iface.get_source_address_ipv6(&GLOBAL_DST), LEASE_B);
        assert_eq!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Configured(Dhcpv6Config {
                address: Some(Ipv6Cidr::new(LEASE_B, 128)),
                dns_servers: vec![DNS_1],
                server_id: sid,
            }))
        );
        assert_eq!(
            iface.poll_maintenance_at(millis(11_030), &sockets),
            Some(millis(70_030))
        );

        iface.poll(millis(70_029), &mut dev, &mut sockets);
        assert!(iface.has_ip_addr(LEASE_A) && iface.has_ip_addr(LEASE_B));

        iface.poll(millis(70_030), &mut dev, &mut sockets);
        assert!(!iface.has_ip_addr(LEASE_A) && iface.has_ip_addr(LEASE_B));
        assert_eq!(iface.ipv6_dad_state(LEASE_A), Ipv6DadState::Unconfigured);
        assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);
    }
}

#[test]
fn explicit_boundary_and_post_expiry_timers_honor_expiry_without_spurious_rebind() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = make_eth_iface(&mut dev, true, false);
    let mut sockets = SocketSet::new();
    let mut sock = dhcpv6::Socket::new();
    sock.set_mode(Mode::Stateful);
    let h = sockets.add(1, sock);
    let sid = server_duid(1);

    // 1. 40s lease with T1 = 10, T2 = 40 (Reply at 20ms): Renew starts at 10_020ms,
    //    never enters Rebind at 32_020ms, and expires at 40_020ms without emitting Rebind.
    solicit_to_dad(
        &mut dev,
        &mut iface,
        &mut sockets,
        secs(0),
        sid,
        ia_na_lease(LEASE_A, 10, 40, 40, 40),
    );
    iface.poll(millis(1_020), &mut dev, &mut sockets);
    assert!(matches!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(_))
    ));
    let times = sockets.get::<dhcpv6::Socket>(h).lease_times().unwrap();
    assert_eq!(
        (times.renew_at, times.rebind_at, times.expires_at),
        (
            Some(millis(10_020)),
            Some(millis(40_020)),
            Some(millis(40_020)),
        )
    );
    assert_eq!(iface.poll_at(millis(1_020), &sockets), Some(millis(10_020)));

    iface.poll(millis(10_019), &mut dev, &mut sockets);
    assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());

    iface.poll(millis(10_020), &mut dev, &mut sockets);
    let ren1 = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(ren1.len(), 1);
    assert_eq!(
        (ren1[0].3.msg_type, ren1[0].3.server_id),
        (Dhcpv6MessageType::Renew, Some(sid))
    );
    let t_ren2 = iface.poll_at(millis(10_020), &sockets).unwrap();
    assert!((millis(19_020)..=millis(21_020)).contains(&t_ren2));

    iface.poll(t_ren2, &mut dev, &mut sockets);
    let ren2 = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(ren2.len(), 1);
    assert_eq!(
        (
            ren2[0].3.msg_type,
            ren2[0].3.server_id,
            ren2[0].3.transaction_id
        ),
        (
            Dhcpv6MessageType::Renew,
            Some(sid),
            ren1[0].3.transaction_id
        )
    );
    let t_ren3 = iface.poll_at(t_ren2, &sockets).unwrap();
    assert!(t_ren3 > millis(32_020) && t_ren3 <= millis(40_020));

    iface.poll(millis(32_020), &mut dev, &mut sockets);
    assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());

    if t_ren3 < millis(40_020) {
        iface.poll(t_ren3, &mut dev, &mut sockets);
        let ren3 = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(ren3.len(), 1);
        assert_eq!(ren3[0].3.msg_type, Dhcpv6MessageType::Renew);
        assert_eq!(iface.poll_at(t_ren3, &sockets), Some(millis(40_020)));
    }

    iface.poll(millis(40_020), &mut dev, &mut sockets);
    assert!(!iface.has_ip_addr(LEASE_A));
    assert_eq!(iface.ipv6_dad_state(LEASE_A), Ipv6DadState::Unconfigured);
    assert_eq!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Deconfigured)
    );
    let mut next_sol = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(next_sol.len(), 1);
    assert_eq!(next_sol[0].3.msg_type, Dhcpv6MessageType::Solicit);
    let mut t_sol = millis(40_020);

    // 2. 40s leases with (T1 = 40, T2 = u32::MAX) and (T1 = 50, T2 = 60): preserve explicit
    //    timers, schedule exact expiry, emit zero Renew/Rebind packets, and expire cleanly.
    for (t1, t2, exp_t1_s, exp_t2_s) in [
        (40, u32::MAX, Some(40u64), None),
        (50, 60, Some(50), Some(60)),
    ] {
        finish_offer_to_dad(
            &mut dev,
            &mut iface,
            &mut sockets,
            t_sol,
            next_sol[0].3.transaction_id,
            sid,
            ia_na_lease(LEASE_A, t1, t2, 40, 40),
        );
        let t_reply = t_sol + Duration::from_millis(20);
        let t_bound = t_reply + Duration::from_secs(1);
        let t_exp = t_reply + Duration::from_secs(40);
        iface.poll(t_bound, &mut dev, &mut sockets);
        assert!(matches!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Configured(_))
        ));
        let times = sockets.get::<dhcpv6::Socket>(h).lease_times().unwrap();
        assert_eq!(
            (times.renew_at, times.rebind_at, times.expires_at),
            (
                exp_t1_s.map(|s| t_reply + Duration::from_secs(s)),
                exp_t2_s.map(|s| t_reply + Duration::from_secs(s)),
                Some(t_exp),
            )
        );
        assert_eq!(iface.poll_at(t_bound, &sockets), Some(t_exp));

        for probe in [
            t_reply + Duration::from_secs(20),
            t_reply + Duration::from_secs(32),
            t_exp - Duration::from_millis(1),
        ] {
            iface.poll(probe, &mut dev, &mut sockets);
            assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());
            assert!(iface.has_ip_addr(LEASE_A));
        }

        iface.poll(t_exp, &mut dev, &mut sockets);
        assert!(!iface.has_ip_addr(LEASE_A));
        assert_eq!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Deconfigured)
        );
        next_sol = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(next_sol.len(), 1);
        assert_eq!(next_sol[0].3.msg_type, Dhcpv6MessageType::Solicit);
        t_sol = t_exp;
    }
}

#[test]
fn zero_valued_timers_derive_individually_preserving_order() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = make_eth_iface(&mut dev, true, false);
    let mut sockets = SocketSet::new();
    let mut sock = dhcpv6::Socket::new();
    sock.set_mode(Mode::Stateful);
    let h = sockets.add(1, sock);
    let sid = server_duid(1);

    // 1. (0, 10) on 40s lease (t2 <= def_t1 = 20s): T1 derives to t2 / 2 = 5s < T2 = 10s.
    solicit_to_dad(
        &mut dev,
        &mut iface,
        &mut sockets,
        secs(0),
        sid,
        ia_na_lease(LEASE_A, 0, 10, 40, 40),
    );
    iface.poll(millis(1_020), &mut dev, &mut sockets);
    let _ = sockets.get_mut::<dhcpv6::Socket>(h).poll();
    assert_eq!(
        sockets.get::<dhcpv6::Socket>(h).lease_times(),
        Some(dhcpv6::LeaseTimes {
            renew_at: Some(millis(5_020)),
            rebind_at: Some(millis(10_020)),
            expires_at: Some(millis(40_020)),
        })
    );

    iface.poll(millis(5_020), &mut dev, &mut sockets);
    assert_eq!(
        parse_dhcpv6_tx(&dev.drain_tx())[0].3.msg_type,
        Dhcpv6MessageType::Renew
    );
    iface.poll(millis(10_020), &mut dev, &mut sockets);
    let mut last_tx = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(last_tx[0].3.msg_type, Dhcpv6MessageType::Rebind);

    let apply_reply = |dev: &mut TestDevice,
                       iface: &mut Interface,
                       sockets: &mut SocketSet,
                       t: Instant,
                       xid: u32,
                       ia: Dhcpv6IaNa| {
        let rep = server_msg(Dhcpv6MessageType::Reply, xid, sid, Some(ia), &[DNS_1]);
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
        iface.poll(t, dev, sockets);
        assert!(matches!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Configured(_))
        ));
        sockets.get::<dhcpv6::Socket>(h).lease_times().unwrap()
    };

    // 2. (0, 100) with infinite base_s; (0, 40) at valid boundary; (32, 0) with t1 == def_t2 < valid_s.
    assert_eq!(
        apply_reply(
            &mut dev,
            &mut iface,
            &mut sockets,
            millis(10_030),
            last_tx[0].3.transaction_id,
            ia_na_lease(LEASE_A, 0, 100, u32::MAX, u32::MAX),
        ),
        dhcpv6::LeaseTimes {
            renew_at: Some(millis(60_030)),
            rebind_at: Some(millis(110_030)),
            expires_at: None,
        }
    );
    iface.poll(millis(60_030), &mut dev, &mut sockets);
    last_tx = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(last_tx[0].3.msg_type, Dhcpv6MessageType::Renew);

    assert_eq!(
        apply_reply(
            &mut dev,
            &mut iface,
            &mut sockets,
            millis(60_040),
            last_tx[0].3.transaction_id,
            ia_na_lease(LEASE_A, 0, 40, 40, 40),
        ),
        dhcpv6::LeaseTimes {
            renew_at: Some(millis(80_040)),
            rebind_at: Some(millis(100_040)),
            expires_at: Some(millis(100_040)),
        }
    );
    iface.poll(millis(80_040), &mut dev, &mut sockets);
    last_tx = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(last_tx[0].3.msg_type, Dhcpv6MessageType::Renew);

    assert_eq!(
        apply_reply(
            &mut dev,
            &mut iface,
            &mut sockets,
            millis(80_050),
            last_tx[0].3.transaction_id,
            ia_na_lease(LEASE_A, 32, 0, 40, 40),
        ),
        dhcpv6::LeaseTimes {
            renew_at: Some(millis(112_050)),
            rebind_at: Some(millis(116_050)),
            expires_at: Some(millis(120_050)),
        }
    );
    iface.poll(millis(112_050), &mut dev, &mut sockets);
    assert_eq!(
        parse_dhcpv6_tx(&dev.drain_tx())[0].3.msg_type,
        Dhcpv6MessageType::Renew
    );
    iface.poll(millis(116_050), &mut dev, &mut sockets);
    last_tx = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(last_tx[0].3.msg_type, Dhcpv6MessageType::Rebind);

    // 3. (t1, 0) with infinite valid_s (both infinite and finite pref_s where t1 >= def_t2).
    assert_eq!(
        apply_reply(
            &mut dev,
            &mut iface,
            &mut sockets,
            millis(116_060),
            last_tx[0].3.transaction_id,
            ia_na_lease(LEASE_A, 25, 0, u32::MAX, u32::MAX),
        ),
        dhcpv6::LeaseTimes {
            renew_at: Some(millis(141_060)),
            rebind_at: Some(millis(156_060)),
            expires_at: None,
        }
    );
    iface.poll(millis(141_060), &mut dev, &mut sockets);
    last_tx = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(last_tx[0].3.msg_type, Dhcpv6MessageType::Renew);

    assert_eq!(
        apply_reply(
            &mut dev,
            &mut iface,
            &mut sockets,
            millis(141_070),
            last_tx[0].3.transaction_id,
            ia_na_lease(LEASE_A, 20, 0, 20, u32::MAX),
        ),
        dhcpv6::LeaseTimes {
            renew_at: Some(millis(161_070)),
            rebind_at: Some(millis(173_070)),
            expires_at: None,
        }
    );
    iface.poll(millis(161_070), &mut dev, &mut sockets);
    last_tx = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(last_tx[0].3.msg_type, Dhcpv6MessageType::Renew);

    // 4. (50, 0) on 40s lease (t1 >= valid_s -> T2 = T1 = 50s, expiry wins at +40s),
    //    then (u32::MAX, 0) -> (None, None).
    assert_eq!(
        apply_reply(
            &mut dev,
            &mut iface,
            &mut sockets,
            millis(161_080),
            last_tx[0].3.transaction_id,
            ia_na_lease(LEASE_A, 50, 0, 40, 40),
        ),
        dhcpv6::LeaseTimes {
            renew_at: Some(millis(211_080)),
            rebind_at: Some(millis(211_080)),
            expires_at: Some(millis(201_080)),
        }
    );
    assert_eq!(
        iface.poll_at(millis(161_080), &sockets),
        Some(millis(201_080))
    );
    iface.poll(millis(201_080), &mut dev, &mut sockets);
    assert!(!iface.has_ip_addr(LEASE_A));
    assert_eq!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Deconfigured)
    );
    let sol = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(sol[0].3.msg_type, Dhcpv6MessageType::Solicit);

    finish_offer_to_dad(
        &mut dev,
        &mut iface,
        &mut sockets,
        millis(201_080),
        sol[0].3.transaction_id,
        sid,
        ia_na_lease(LEASE_A, u32::MAX, 0, 40, 40),
    );
    iface.poll(millis(202_100), &mut dev, &mut sockets);
    assert_eq!(
        sockets.get::<dhcpv6::Socket>(h).lease_times(),
        Some(dhcpv6::LeaseTimes {
            renew_at: None,
            rebind_at: None,
            expires_at: Some(millis(241_100)),
        })
    );
    assert_eq!(
        iface.poll_at(millis(202_100), &sockets),
        Some(millis(241_100))
    );
}

#[cfg(feature = "proto-ipv6-slaac")]
fn push_ra(dev: &mut TestDevice, flags: NdiscRouterFlags, lifetime_s: u64) {
    let ra = Icmpv6Repr::Ndisc(NdiscRepr::RouterAdvert {
        hop_limit: 64,
        flags,
        router_lifetime: Duration::from_secs(lifetime_s),
        reachable_time: Duration::ZERO,
        retrans_time: Duration::ZERO,
        lladdr: None,
        mtu: None,
        prefix_info: [None; moto_netstack::config::IFACE_MAX_PREFIX_COUNT],
    });
    dev.push_rx(eth_wrap(
        ROUTER_MAC,
        ALL_NODES_MAC,
        EthernetProtocol::Ipv6,
        &build_icmpv6(SERVER_LL, IPV6_LINK_LOCAL_ALL_NODES, 255, ra),
    ));
}

#[cfg(feature = "proto-ipv6-slaac")]
#[test]
fn stateless_to_off_deconfigures_immediately_even_under_tx_exhaustion() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = make_eth_iface(&mut dev, true, true);
    let mut sockets = SocketSet::new();
    let h = sockets.add(1, dhcpv6::Socket::new());
    let sid = server_duid(1);

    // Let initial RS go out so the first RA completes router solicitation.
    iface.poll(secs(0), &mut dev, &mut sockets);
    let _ = dev.drain_tx();

    // 1. StatelessBound -> Off under complete TX exhaustion.
    push_ra(&mut dev, NdiscRouterFlags::OTHER, 700);
    iface.poll(millis(100), &mut dev, &mut sockets);
    let inf = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
    assert_eq!(inf.msg_type, Dhcpv6MessageType::InformationRequest);

    let mut rep = server_msg(
        Dhcpv6MessageType::Reply,
        inf.transaction_id,
        sid,
        None,
        &[DNS_1],
    );
    rep.info_refresh_time = Some(600);
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
    iface.poll(millis(110), &mut dev, &mut sockets);
    assert!(matches!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(_))
    ));
    assert_eq!(iface.poll_at(millis(110), &sockets), Some(millis(600_110)));

    // Queue an unsent DAD probe under tx_capacity = 0 so poll_egress bails out
    // before socket_egress and exercises poll_socket_maintenance -> maintain().
    dev.tx_capacity = Some(0);
    assert!(iface.add_autoconf_ipv6_cidr(Ipv6Cidr::new(STATIC_GLOBAL, 64)));
    push_ra(&mut dev, NdiscRouterFlags::empty(), 0);
    assert_eq!(
        iface.poll(secs(5), &mut dev, &mut sockets),
        PollResult::SocketStateChanged
    );
    assert_eq!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Deconfigured)
    );
    assert!(iface.remove_autoconf_ipv6_addr(STATIC_GLOBAL));
    assert_eq!(iface.poll_at(secs(5), &sockets), None);
    assert_eq!(iface.poll_maintenance_at(secs(5), &sockets), None);

    dev.tx_capacity = None;
    iface.poll(millis(600_110), &mut dev, &mut sockets);
    assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());
    assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);

    // 2. InformationRequesting (mid-refresh) -> Off under TX exhaustion also deconfigures.
    push_ra(&mut dev, NdiscRouterFlags::OTHER, 1_200);
    iface.poll(secs(610), &mut dev, &mut sockets);
    let inf2 = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
    let mut rep2 = server_msg(
        Dhcpv6MessageType::Reply,
        inf2.transaction_id,
        sid,
        None,
        &[DNS_2],
    );
    rep2.info_refresh_time = Some(600);
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep2, false));
    iface.poll(millis(610_010), &mut dev, &mut sockets);
    let _ = sockets.get_mut::<dhcpv6::Socket>(h).poll();

    iface.poll(millis(1_210_010), &mut dev, &mut sockets);
    assert_eq!(
        parse_dhcpv6_tx(&dev.drain_tx())[0].3.msg_type,
        Dhcpv6MessageType::InformationRequest
    );
    dev.tx_capacity = Some(0);
    push_ra(&mut dev, NdiscRouterFlags::empty(), 0);
    assert_eq!(
        iface.poll(millis(1_210_500), &mut dev, &mut sockets),
        PollResult::SocketStateChanged
    );
    assert_eq!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Deconfigured)
    );
    assert_eq!(iface.poll_at(millis(1_210_500), &sockets), None);
    assert_eq!(iface.poll_maintenance_at(millis(1_210_500), &sockets), None);
}

#[cfg(feature = "proto-ipv6-slaac")]
#[test]
fn stateless_to_stateful_unanswered_deconfigures_at_old_refresh_deadline() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = make_eth_iface(&mut dev, true, true);
    let mut sockets = SocketSet::new();
    let h = sockets.add(1, dhcpv6::Socket::new());
    let sid = server_duid(1);

    iface.poll(secs(0), &mut dev, &mut sockets);
    let _ = dev.drain_tx();
    push_ra(&mut dev, NdiscRouterFlags::OTHER, 1_800);
    iface.poll(millis(100), &mut dev, &mut sockets);
    let inf = parse_dhcpv6_tx(&dev.drain_tx())[0].3;

    let mut rep = server_msg(
        Dhcpv6MessageType::Reply,
        inf.transaction_id,
        sid,
        None,
        &[DNS_1],
    );
    rep.info_refresh_time = Some(600);
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
    iface.poll(millis(110), &mut dev, &mut sockets);
    assert!(matches!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(_))
    ));
    let refresh_deadline = millis(600_110);

    // M=1, O=0 starts Solicit without immediate Deconfigured, tracking refresh_deadline.
    push_ra(&mut dev, NdiscRouterFlags::MANAGED, 1_800);
    iface.poll(secs(5), &mut dev, &mut sockets);
    let sols = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(sols.len(), 1);
    assert_eq!(sols[0].3.msg_type, Dhcpv6MessageType::Solicit);
    assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);
    assert_eq!(
        iface.poll_maintenance_at(secs(5), &sockets),
        Some(refresh_deadline)
    );

    iface.poll(millis(600_109), &mut dev, &mut sockets);
    let _ = dev.drain_tx();
    assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);

    // Once refresh_deadline elapses with no stateful lease, stale DNS is withdrawn even without TX.
    dev.tx_capacity = Some(0);
    assert_eq!(
        iface.poll(refresh_deadline, &mut dev, &mut sockets),
        PollResult::SocketStateChanged
    );
    assert_eq!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Deconfigured)
    );
}

#[cfg(feature = "proto-ipv6-slaac")]
#[test]
fn stateful_to_stateless_stops_renewal_publishes_dns_and_retains_valid_addr() {
    let sid = server_duid(1);

    for via_ra in [true, false] {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = make_eth_iface(&mut dev, true, via_ra);
        let mut sockets = SocketSet::new();
        let mut sock = dhcpv6::Socket::new();
        if !via_ra {
            sock.set_mode(Mode::Stateful);
        }
        let h = sockets.add(1, sock);
        if via_ra {
            iface.poll(secs(0), &mut dev, &mut sockets);
            let _ = dev.drain_tx();
            push_ra(&mut dev, NdiscRouterFlags::MANAGED, 1_800);
        }

        solicit_to_dad(
            &mut dev,
            &mut iface,
            &mut sockets,
            millis(100),
            sid,
            ia_na_lease(LEASE_A, 10, 20, 30, 40),
        );
        iface.poll(millis(1_120), &mut dev, &mut sockets);
        assert!(iface.has_ip_addr(LEASE_A));
        assert_eq!(
            sockets.get::<dhcpv6::Socket>(h).acquired_at(),
            Some(millis(120))
        );
        assert!(matches!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Configured(_))
        ));

        // Start T1 Renew at 10_120ms, then switch to Stateless at 12_000ms.
        iface.poll(millis(10_120), &mut dev, &mut sockets);
        assert_eq!(
            parse_dhcpv6_tx(&dev.drain_tx())[0].3.msg_type,
            Dhcpv6MessageType::Renew
        );

        let retiring_a = dhcpv6::LeaseTimes {
            renew_at: None,
            rebind_at: None,
            expires_at: Some(millis(40_120)),
        };
        if via_ra {
            push_ra(&mut dev, NdiscRouterFlags::OTHER, 1_800);
        } else {
            sockets
                .get_mut::<dhcpv6::Socket>(h)
                .set_mode(Mode::Stateless);
            assert_eq!(
                sockets.get::<dhcpv6::Socket>(h).lease_times(),
                Some(retiring_a)
            );
        }
        iface.poll(millis(12_000), &mut dev, &mut sockets);
        let tx = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(tx.len(), 1);
        assert_eq!(tx[0].3.msg_type, Dhcpv6MessageType::InformationRequest);
        assert!(iface.has_ip_addr(LEASE_A));
        assert_eq!(
            sockets.get::<dhcpv6::Socket>(h).lease_times(),
            Some(retiring_a)
        );
        assert_eq!(
            sockets.get::<dhcpv6::Socket>(h).acquired_at(),
            Some(millis(120))
        );
        assert_eq!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Configured(Dhcpv6Config {
                address: Some(Ipv6Cidr::new(LEASE_A, 128)),
                dns_servers: vec![DNS_2],
                server_id: sid,
            }))
        );

        let mut inf_rep = server_msg(
            Dhcpv6MessageType::Reply,
            tx[0].3.transaction_id,
            sid,
            None,
            &[DNS_1],
        );
        inf_rep.info_refresh_time = Some(600);
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &inf_rep, false));
        iface.poll(millis(12_010), &mut dev, &mut sockets);
        assert_eq!(sockets.get::<dhcpv6::Socket>(h).lease_times(), None);
        assert_eq!(
            sockets.get::<dhcpv6::Socket>(h).acquired_at(),
            Some(millis(12_010))
        );
        assert_eq!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Configured(Dhcpv6Config {
                address: None,
                dns_servers: vec![DNS_1],
                server_id: sid,
            }))
        );
        assert!(iface.has_ip_addr(LEASE_A));

        // No Renew/Rebind at old T2 (20_120ms); LEASE_A deprecates at 30_120ms and expires at 40_120ms
        // without touching published stateless DNS.
        iface.poll(millis(20_120), &mut dev, &mut sockets);
        assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());
        assert!(iface.has_ip_addr(LEASE_A));

        iface.poll(millis(30_120), &mut dev, &mut sockets);
        assert!(iface.has_ip_addr(LEASE_A) && iface.is_ipv6_addr_deprecated(LEASE_A));

        iface.poll(millis(40_120), &mut dev, &mut sockets);
        assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());
        assert!(!iface.has_ip_addr(LEASE_A));
        assert_eq!(iface.ipv6_dad_state(LEASE_A), Ipv6DadState::Unconfigured);
        assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);

        // Stateless DNS continues refreshing on schedule at 612_010ms.
        iface.poll(millis(612_010), &mut dev, &mut sockets);
        let ref_tx = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(ref_tx.len(), 1);
        assert_eq!(ref_tx[0].3.msg_type, Dhcpv6MessageType::InformationRequest);
        let ref_rep = server_msg(
            Dhcpv6MessageType::Reply,
            ref_tx[0].3.transaction_id,
            sid,
            None,
            &[DNS_2],
        );
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &ref_rep, false));
        iface.poll(millis(612_020), &mut dev, &mut sockets);
        assert_eq!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Configured(Dhcpv6Config {
                address: None,
                dns_servers: vec![DNS_2],
                server_id: sid,
            }))
        );
    }

    // Switching VerifyingDad -> Stateless withdraws tentative LEASE_B while retaining
    // fallback LEASE_A, and reset() withdraws retained LEASE_A immediately.
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = make_eth_iface(&mut dev, true, false);
    let mut sockets = SocketSet::new();
    let mut sock = dhcpv6::Socket::new();
    sock.set_mode(Mode::Stateful);
    let h = sockets.add(1, sock);

    solicit_to_dad(
        &mut dev,
        &mut iface,
        &mut sockets,
        secs(0),
        sid,
        ia_na_lease(LEASE_A, 10, 20, 30, 40),
    );
    iface.poll(millis(1_020), &mut dev, &mut sockets);
    let _ = sockets.get_mut::<dhcpv6::Socket>(h).poll();

    iface.poll(millis(10_020), &mut dev, &mut sockets);
    let ren = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
    let rep_b = server_msg(
        Dhcpv6MessageType::Reply,
        ren.transaction_id,
        sid,
        Some(ia_na_lease(LEASE_B, 10, 20, 30, 40)),
        &[DNS_1],
    );
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep_b, false));
    iface.poll(millis(10_030), &mut dev, &mut sockets);
    let _ = dev.drain_tx();
    assert_eq!(iface.ipv6_dad_state(LEASE_B), Ipv6DadState::Tentative);
    assert!(iface.has_ip_addr(LEASE_A));

    sockets
        .get_mut::<dhcpv6::Socket>(h)
        .set_mode(Mode::Stateless);
    iface.poll(millis(10_200), &mut dev, &mut sockets);
    let _ = dev.drain_tx();
    assert_eq!(iface.ipv6_dad_state(LEASE_B), Ipv6DadState::Unconfigured);
    assert!(iface.has_ip_addr(LEASE_A));

    sockets.get_mut::<dhcpv6::Socket>(h).reset();
    assert_eq!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Deconfigured)
    );
    iface.poll(millis(10_210), &mut dev, &mut sockets);
    assert!(!iface.has_ip_addr(LEASE_A));
    assert_eq!(iface.ipv6_dad_state(LEASE_A), Ipv6DadState::Unconfigured);
}

#[cfg(feature = "proto-ipv6-slaac")]
#[test]
fn stateful_to_off_cancels_renewals_keeps_lease_and_resumes_on_m1() {
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = make_eth_iface(&mut dev, true, true);
    let mut sockets = SocketSet::new();
    let h = sockets.add(1, dhcpv6::Socket::new());
    let sid = server_duid(1);

    iface.poll(secs(0), &mut dev, &mut sockets);
    let _ = dev.drain_tx();
    push_ra(&mut dev, NdiscRouterFlags::MANAGED, 600);
    solicit_to_dad(
        &mut dev,
        &mut iface,
        &mut sockets,
        millis(100),
        sid,
        ia_na_lease(LEASE_A, 10, 20, 30, 40),
    );
    iface.poll(millis(1_120), &mut dev, &mut sockets);
    assert_eq!(
        sockets.get::<dhcpv6::Socket>(h).acquired_at(),
        Some(millis(120))
    );
    assert!(matches!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(_))
    ));

    // Start T1 Renew at 10_120ms, then clear RA flags (M=0, O=0) at 12_000ms.
    iface.poll(millis(10_120), &mut dev, &mut sockets);
    let ren = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
    assert_eq!(ren.msg_type, Dhcpv6MessageType::Renew);

    push_ra(&mut dev, NdiscRouterFlags::empty(), 0);
    iface.poll(millis(12_000), &mut dev, &mut sockets);
    assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());
    assert!(iface.has_ip_addr(LEASE_A));
    assert_eq!(
        sockets.get::<dhcpv6::Socket>(h).lease_times(),
        Some(dhcpv6::LeaseTimes {
            renew_at: None,
            rebind_at: None,
            expires_at: Some(millis(40_120)),
        })
    );
    assert_eq!(
        sockets.get::<dhcpv6::Socket>(h).acquired_at(),
        Some(millis(120))
    );
    assert_eq!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(Dhcpv6Config {
            address: Some(Ipv6Cidr::new(LEASE_A, 128)),
            dns_servers: vec![DNS_2],
            server_id: sid,
        }))
    );
    assert_eq!(
        iface.poll_at(millis(12_000), &sockets),
        Some(millis(30_120))
    );

    // Delayed Reply to cancelled Renew is ignored; T2 (20_120ms) emits no Renew/Rebind.
    let late_rep = server_msg(
        Dhcpv6MessageType::Reply,
        ren.transaction_id,
        sid,
        Some(ia_na_lease(LEASE_A, 100, 200, 300, 300)),
        &[DNS_1],
    );
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &late_rep, false));
    iface.poll(millis(12_500), &mut dev, &mut sockets);
    assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);
    assert_eq!(
        sockets.get::<dhcpv6::Socket>(h).lease_times(),
        Some(dhcpv6::LeaseTimes {
            renew_at: None,
            rebind_at: None,
            expires_at: Some(millis(40_120)),
        })
    );

    iface.poll(millis(20_120), &mut dev, &mut sockets);
    assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());
    assert!(iface.has_ip_addr(LEASE_A));

    // M=1 returning before expiry (at 25_000ms >= T2) republishes restored timers and
    // immediately resumes renewal via Rebind while preserving acquired_at().
    push_ra(&mut dev, NdiscRouterFlags::MANAGED, 600);
    iface.poll(millis(25_000), &mut dev, &mut sockets);
    let reb = parse_dhcpv6_tx(&dev.drain_tx());
    assert_eq!(reb.len(), 1);
    assert_eq!(reb[0].3.msg_type, Dhcpv6MessageType::Rebind);
    assert_eq!(
        sockets.get::<dhcpv6::Socket>(h).lease_times(),
        Some(dhcpv6::LeaseTimes {
            renew_at: Some(millis(10_120)),
            rebind_at: Some(millis(20_120)),
            expires_at: Some(millis(40_120)),
        })
    );
    assert_eq!(
        sockets.get::<dhcpv6::Socket>(h).acquired_at(),
        Some(millis(120))
    );
    assert_eq!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(Dhcpv6Config {
            address: Some(Ipv6Cidr::new(LEASE_A, 128)),
            dns_servers: vec![DNS_2],
            server_id: sid,
        }))
    );

    let ext_rep = server_msg(
        Dhcpv6MessageType::Reply,
        reb[0].3.transaction_id,
        sid,
        Some(ia_na_lease(LEASE_A, 10, 20, 30, 30)),
        &[DNS_1],
    );
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &ext_rep, false));
    iface.poll(millis(25_010), &mut dev, &mut sockets);
    assert_eq!(
        sockets.get::<dhcpv6::Socket>(h).acquired_at(),
        Some(millis(25_010))
    );
    assert!(matches!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(_))
    ));

    // Clearing M=0, O=0 before new T1 (35_010ms) republishes cleared timers, suppresses
    // T1/T2, and expires cleanly at 55_010ms.
    push_ra(&mut dev, NdiscRouterFlags::empty(), 0);
    iface.poll(millis(26_000), &mut dev, &mut sockets);
    assert_eq!(
        sockets.get::<dhcpv6::Socket>(h).lease_times(),
        Some(dhcpv6::LeaseTimes {
            renew_at: None,
            rebind_at: None,
            expires_at: Some(millis(55_010)),
        })
    );
    assert_eq!(
        sockets.get::<dhcpv6::Socket>(h).acquired_at(),
        Some(millis(25_010))
    );
    assert_eq!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(Dhcpv6Config {
            address: Some(Ipv6Cidr::new(LEASE_A, 128)),
            dns_servers: vec![DNS_1],
            server_id: sid,
        }))
    );
    assert_eq!(
        iface.poll_at(millis(26_000), &sockets),
        Some(millis(55_010))
    );
    for probe in [millis(35_010), millis(45_010), millis(55_009)] {
        iface.poll(probe, &mut dev, &mut sockets);
        assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());
        assert!(iface.has_ip_addr(LEASE_A));
        assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);
    }

    iface.poll(millis(55_010), &mut dev, &mut sockets);
    assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());
    assert!(!iface.has_ip_addr(LEASE_A));
    assert_eq!(iface.ipv6_dad_state(LEASE_A), Ipv6DadState::Unconfigured);
    assert_eq!(sockets.get::<dhcpv6::Socket>(h).acquired_at(), None);
    assert_eq!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Deconfigured)
    );
    assert_eq!(iface.poll_at(millis(55_010), &sockets), None);
    assert_eq!(iface.poll_maintenance_at(millis(55_010), &sockets), None);
}

#[test]
fn retransmission_jitter_defaults_and_max_rt_option_validation() {
    let sid = server_duid(1);

    // 1. Initial RT jitter across seeds: Solicit strictly in (1.0s, 1.1s], Info-Request in [0.9s, 1.1s].
    let (mut sol_min, mut sol_max) = (u64::MAX, 0u64);
    let (mut inf_below_1s, mut inf_above_1s) = (false, false);
    for seed in 0..24u64 {
        for (mode, is_sol) in [(Mode::Stateful, true), (Mode::Stateless, false)] {
            let mut dev = TestDevice::new(Medium::Ethernet);
            let mut iface = make_iface(
                &mut dev,
                HardwareAddress::Ethernet(LOCAL_MAC),
                &[IpCidr::Ipv6(Ipv6Cidr::new(LOCAL_LL, 64))],
                secs(0),
                |c| {
                    c.random_seed = seed;
                    #[cfg(feature = "proto-ipv6-slaac")]
                    {
                        c.slaac = false;
                    }
                },
            );
            let mut sockets = SocketSet::new();
            let mut sock = dhcpv6::Socket::new();
            sock.set_mode(mode);
            sockets.add(1, sock);

            iface.poll(secs(0), &mut dev, &mut sockets);
            assert_eq!(parse_dhcpv6_tx(&dev.drain_tx()).len(), 1);
            let rt_us = (iface.poll_at(secs(0), &sockets).unwrap() - secs(0)).total_micros();
            if is_sol {
                assert!(
                    (1_000_001..=1_100_000).contains(&rt_us),
                    "Solicit initial RT {rt_us}us outside (1.0s, 1.1s]"
                );
                sol_min = sol_min.min(rt_us);
                sol_max = sol_max.max(rt_us);
            } else {
                assert!(
                    (900_000..=1_100_000).contains(&rt_us),
                    "Info-Request initial RT {rt_us}us outside [0.9s, 1.1s]"
                );
                inf_below_1s |= rt_us < 1_000_000;
                inf_above_1s |= rt_us > 1_000_000;
            }
        }
    }
    assert!(sol_min < sol_max, "Solicit initial RT lacked jitter");
    assert!(
        inf_below_1s && inf_above_1s,
        "Info-Request initial RT did not span below and above 1.0s"
    );

    // Helper: step `steps` unanswered transmissions on a fresh (`known_xid = None`) or in-flight
    // (`known_xid = Some(id)`) exchange, checking [1.9, 2.1] * prev growth and [0.9, 1.1] * mrt_s cap.
    let step_exchange = |dev: &mut TestDevice,
                         iface: &mut Interface,
                         sockets: &mut SocketSet,
                         mut now: Instant,
                         expected_type: Dhcpv6MessageType,
                         known_xid: Option<u32>,
                         mrt_s: u64,
                         steps: usize|
     -> (Instant, u32, u64) {
        let mrt_us = u128::from(mrt_s) * 1_000_000;
        let (cap_lo, cap_hi) = ((mrt_us * 9 / 10) as u64, (mrt_us * 11 / 10) as u64);
        let mut xid = known_xid;
        let mut prev_us: Option<u64> = None;
        let mut max_seen_us = 0u64;

        for i in 0..steps {
            iface.poll(now, dev, sockets);
            let tx = parse_dhcpv6_tx(&dev.drain_tx());
            assert_eq!(tx.len(), 1, "step {i} at {now}");
            assert_eq!(tx[0].3.msg_type, expected_type);
            match xid {
                None => {
                    assert_eq!(tx[0].3.elapsed_time, Some(0));
                    xid = Some(tx[0].3.transaction_id);
                }
                Some(id) => {
                    assert_eq!(tx[0].3.transaction_id, id);
                    assert!(tx[0].3.elapsed_time.unwrap() > 0);
                }
            }
            let next = iface.poll_at(now, sockets).unwrap();
            let rt_us = (next - now).total_micros();
            max_seen_us = max_seen_us.max(rt_us);
            if let Some(prev) = prev_us {
                let (p, r) = (u128::from(prev), u128::from(rt_us));
                let doubled_ok = 19 * p <= 10 * r && 10 * r <= 21 * p;
                let capped_ok = (cap_lo..=cap_hi).contains(&rt_us);
                if 21 * p <= 10 * mrt_us {
                    assert!(
                        doubled_ok,
                        "step {i}: rt {rt_us}us outside [1.9, 2.1] * {prev}us"
                    );
                } else if 19 * p > 10 * mrt_us {
                    assert!(
                        capped_ok,
                        "step {i}: rt {rt_us}us outside [{cap_lo}, {cap_hi}]"
                    );
                } else {
                    assert!(
                        doubled_ok || capped_ok,
                        "step {i}: boundary rt {rt_us}us invalid"
                    );
                }
            }
            prev_us = Some(rt_us);
            now = next;
        }
        assert!((cap_lo..=cap_hi).contains(&prev_us.unwrap()));
        (now, xid.unwrap(), max_seen_us)
    };

    // 2. Default SOL_MAX_RT = 3,600s and SOL_MAX_RT option validation (60..=86_400).
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = make_eth_iface(&mut dev, true, false);
    let mut sockets = SocketSet::new();
    let mut sock = dhcpv6::Socket::new();
    sock.set_mode(Mode::Stateful);
    let h = sockets.add(1, sock);

    let (mut t, sol_xid, max_def_sol) = step_exchange(
        &mut dev,
        &mut iface,
        &mut sockets,
        secs(0),
        Dhcpv6MessageType::Solicit,
        None,
        3_600,
        15,
    );
    assert!(max_def_sol >= 3_240_000_000);

    // Advertise (NoAddrsAvail) with SOL_MAX_RT = 60 lowers cap; out-of-range 0, 59, 86_401, u32::MAX are ignored.
    let send_no_addrs_adv = |dev: &mut TestDevice,
                             iface: &mut Interface,
                             sockets: &mut SocketSet,
                             at: Instant,
                             xid: u32,
                             opt: u32| {
        let mut adv = server_msg(Dhcpv6MessageType::Advertise, xid, sid, None, &[]);
        adv.status = Some(Dhcpv6StatusCode::NoAddrsAvail);
        adv.preference = Some(255);
        adv.sol_max_rt = Some(opt);
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &adv, false));
        iface.poll(at, dev, sockets);
        assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());
    };

    send_no_addrs_adv(
        &mut dev,
        &mut iface,
        &mut sockets,
        t - Duration::from_secs(1),
        sol_xid,
        60,
    );
    for bad in [0, 59, 86_401, u32::MAX] {
        send_no_addrs_adv(
            &mut dev,
            &mut iface,
            &mut sockets,
            t - Duration::from_millis(500),
            sol_xid,
            bad,
        );
    }
    (t, _, _) = step_exchange(
        &mut dev,
        &mut iface,
        &mut sockets,
        t,
        Dhcpv6MessageType::Solicit,
        Some(sol_xid),
        60,
        3,
    );

    // SOL_MAX_RT = 7,200 (> 3,600) is accepted verbatim without clamping to 3,600.
    send_no_addrs_adv(
        &mut dev,
        &mut iface,
        &mut sockets,
        t - Duration::from_secs(1),
        sol_xid,
        7_200,
    );
    let max_7200;
    (t, _, max_7200) = step_exchange(
        &mut dev,
        &mut iface,
        &mut sockets,
        t,
        Dhcpv6MessageType::Solicit,
        Some(sol_xid),
        7_200,
        10,
    );
    assert!(max_7200 >= 6_480_000_000);

    // Stateful Request Reply with SOL_MAX_RT = 86,400 applies 86,400; invalid 59 & 86,401 on Renew Reply are ignored.
    let adv_ok = server_msg(
        Dhcpv6MessageType::Advertise,
        sol_xid,
        sid,
        Some(ia_na_lease(LEASE_A, 10, 20, 30, 30)),
        &[DNS_1],
    );
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &adv_ok, false));
    iface.poll(t, &mut dev, &mut sockets);
    let req = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
    assert_eq!(req.msg_type, Dhcpv6MessageType::Request);

    let mut rep_86400 = server_msg(
        Dhcpv6MessageType::Reply,
        req.transaction_id,
        sid,
        Some(ia_na_lease(LEASE_A, 10, 20, 30, 30)),
        &[DNS_1],
    );
    rep_86400.sol_max_rt = Some(86_400);
    let t_rep = t + Duration::from_millis(10);
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep_86400, false));
    iface.poll(t_rep, &mut dev, &mut sockets);
    let _ = dev.drain_tx();
    iface.poll(t_rep + Duration::from_secs(1), &mut dev, &mut sockets);
    let _ = sockets.get_mut::<dhcpv6::Socket>(h).poll();

    let t_ren = t_rep + Duration::from_secs(10);
    iface.poll(t_ren, &mut dev, &mut sockets);
    let ren_xid = parse_dhcpv6_tx(&dev.drain_tx())[0].3.transaction_id;
    for (idx, bad) in [59u32, 86_401].into_iter().enumerate() {
        let mut bad_rep = server_msg(Dhcpv6MessageType::Reply, ren_xid, sid, None, &[]);
        bad_rep.status = Some(Dhcpv6StatusCode::UnspecFail);
        bad_rep.sol_max_rt = Some(bad);
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &bad_rep, false));
        iface.poll(
            t_ren + Duration::from_millis(10 * (idx as u64 + 1)),
            &mut dev,
            &mut sockets,
        );
    }
    let t_exp = t_rep + Duration::from_secs(30);
    let (_, _, max_86400) = step_exchange(
        &mut dev,
        &mut iface,
        &mut sockets,
        t_exp,
        Dhcpv6MessageType::Solicit,
        None,
        86_400,
        19,
    );
    assert!(max_86400 >= 77_760_000_000);

    // 3. Default INF_MAX_RT = 3,600s and INF_MAX_RT option validation (60, 7_200, 86_400 vs 0, 59, 86_401, u32::MAX).
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = make_eth_iface(&mut dev, true, false);
    let mut sockets = SocketSet::new();
    let mut sock = dhcpv6::Socket::new();
    sock.set_mode(Mode::Stateless);
    sockets.add(1, sock);

    let (mut t_inf, mut inf_xid, max_def_inf) = step_exchange(
        &mut dev,
        &mut iface,
        &mut sockets,
        secs(0),
        Dhcpv6MessageType::InformationRequest,
        None,
        3_600,
        15,
    );
    assert!(max_def_inf >= 3_240_000_000);

    for (valid_mrt, bad_opts, steps) in [
        (60u32, &[0u32, 59, 86_401, u32::MAX][..], 8usize),
        (7_200, &[59, 86_401][..], 16),
        (86_400, &[0, u32::MAX][..], 19),
    ] {
        let mut rep = server_msg(Dhcpv6MessageType::Reply, inf_xid, sid, None, &[DNS_1]);
        rep.info_refresh_time = Some(600);
        rep.inf_max_rt = Some(valid_mrt);
        let t_rx = t_inf - Duration::from_secs(1);
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
        iface.poll(t_rx, &mut dev, &mut sockets);
        t_inf = t_rx + Duration::from_secs(600);

        iface.poll(t_inf, &mut dev, &mut sockets);
        inf_xid = parse_dhcpv6_tx(&dev.drain_tx())[0].3.transaction_id;
        for (i, &bad) in bad_opts.iter().enumerate() {
            let mut fail_rep = server_msg(Dhcpv6MessageType::Reply, inf_xid, sid, None, &[]);
            fail_rep.status = Some(Dhcpv6StatusCode::UnspecFail);
            fail_rep.inf_max_rt = Some(bad);
            dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &fail_rep, false));
            iface.poll(
                t_inf + Duration::from_millis(5 * (i as u64 + 1)),
                &mut dev,
                &mut sockets,
            );
        }
        let next_due = iface
            .poll_at(t_inf + Duration::from_millis(50), &sockets)
            .unwrap();
        let max_seen;
        (t_inf, inf_xid, max_seen) = step_exchange(
            &mut dev,
            &mut iface,
            &mut sockets,
            next_due,
            Dhcpv6MessageType::InformationRequest,
            Some(inf_xid),
            u64::from(valid_mrt),
            steps,
        );
        assert!(max_seen >= u64::from(valid_mrt) * 900_000);
    }
}

#[test]
fn decline_exchange_reply_status_codes_and_unanswered_mrc_backoff() {
    let (sid, wrong_sid) = (server_duid(1), server_duid(9));
    let push_dad_conflict = |dev: &mut TestDevice, target_addr: Ipv6Address| {
        let na = Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
            flags: NdiscNeighborFlags::OVERRIDE,
            target_addr,
            lladdr: Some(PEER_MAC.into()),
        });
        dev.push_rx(eth_wrap(
            PEER_MAC,
            ALL_NODES_MAC,
            EthernetProtocol::Ipv6,
            &build_icmpv6(target_addr, IPV6_LINK_LOCAL_ALL_NODES, 255, na),
        ));
    };

    // 1. Spoofed Reply ignored; matching Reply with nonzero status completes Decline immediately
    //    (both without fallback -> Solicit, and with fallback -> Renew).
    {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = make_eth_iface(&mut dev, true, false);
        let mut sockets = SocketSet::new();
        let mut sock = dhcpv6::Socket::new();
        sock.set_mode(Mode::Stateful);
        let h = sockets.add(1, sock);

        solicit_to_dad(
            &mut dev,
            &mut iface,
            &mut sockets,
            secs(0),
            sid,
            ia_na_lease(LEASE_A, 10, 20, 30, 30),
        );
        push_dad_conflict(&mut dev, LEASE_A);
        iface.poll(millis(100), &mut dev, &mut sockets);
        let dec = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(dec.len(), 1);
        assert_eq!(dec[0].3.msg_type, Dhcpv6MessageType::Decline);

        // Wrong xid or wrong server_id does not terminate Declining.
        let bad_xid = server_msg(
            Dhcpv6MessageType::Reply,
            dec[0].3.transaction_id ^ 1,
            sid,
            None,
            &[],
        );
        let bad_sid = server_msg(
            Dhcpv6MessageType::Reply,
            dec[0].3.transaction_id,
            wrong_sid,
            None,
            &[],
        );
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &bad_xid, false));
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &bad_sid, false));
        iface.poll(millis(120), &mut dev, &mut sockets);
        assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());

        // Nonzero status (UnspecFail) from matching sid + xid completes Decline -> Solicit.
        let mut err_rep = server_msg(
            Dhcpv6MessageType::Reply,
            dec[0].3.transaction_id,
            sid,
            None,
            &[],
        );
        err_rep.status = Some(Dhcpv6StatusCode::UnspecFail);
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &err_rep, false));
        iface.poll(millis(130), &mut dev, &mut sockets);
        let sols = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(sols.len(), 1);
        assert_eq!(sols[0].3.msg_type, Dhcpv6MessageType::Solicit);

        // Bind LEASE_A, conflict on replacement LEASE_B, complete Decline with NoBinding -> Renew LEASE_A.
        finish_offer_to_dad(
            &mut dev,
            &mut iface,
            &mut sockets,
            millis(130),
            sols[0].3.transaction_id,
            sid,
            ia_na_lease(LEASE_A, 10, 25, 40, 40),
        );
        iface.poll(millis(1_150), &mut dev, &mut sockets);
        let _ = sockets.get_mut::<dhcpv6::Socket>(h).poll();

        iface.poll(millis(10_150), &mut dev, &mut sockets);
        let ren = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
        let rep_b = server_msg(
            Dhcpv6MessageType::Reply,
            ren.transaction_id,
            sid,
            Some(ia_na_lease(LEASE_B, 10, 25, 40, 40)),
            &[DNS_2],
        );
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep_b, false));
        iface.poll(millis(10_160), &mut dev, &mut sockets);
        let _ = dev.drain_tx();

        push_dad_conflict(&mut dev, LEASE_B);
        iface.poll(millis(10_200), &mut dev, &mut sockets);
        let dec_b = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(dec_b.len(), 1);
        assert_eq!(dec_b[0].3.msg_type, Dhcpv6MessageType::Decline);

        let mut nobind_rep = server_msg(
            Dhcpv6MessageType::Reply,
            dec_b[0].3.transaction_id,
            sid,
            None,
            &[],
        );
        nobind_rep.status = Some(Dhcpv6StatusCode::NoBinding);
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &nobind_rep, false));
        iface.poll(millis(10_210), &mut dev, &mut sockets);
        let ren2 = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(ren2.len(), 1);
        assert_eq!(ren2[0].3.msg_type, Dhcpv6MessageType::Renew);
        assert_eq!(ren2[0].3.ia_nas_slice()[0].addrs_slice()[0].addr, LEASE_A);
        assert!(iface.has_ip_addr(LEASE_A));
    }

    // 2. Unanswered Decline without fallback: sends DEC_MAX_RC = 4 times with jittered backoff,
    //    then resolicits only after the 4th retransmission timeout elapses.
    {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = make_eth_iface(&mut dev, true, false);
        let mut sockets = SocketSet::new();
        let mut sock = dhcpv6::Socket::new();
        sock.set_mode(Mode::Stateful);
        sockets.add(1, sock);

        solicit_to_dad(
            &mut dev,
            &mut iface,
            &mut sockets,
            secs(0),
            sid,
            ia_na_lease(LEASE_A, 10, 20, 30, 30),
        );
        let mut t = millis(100);
        push_dad_conflict(&mut dev, LEASE_A);
        iface.poll(t, &mut dev, &mut sockets);
        let first = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].3.msg_type, Dhcpv6MessageType::Decline);
        assert_eq!(first[0].3.elapsed_time, Some(0));
        let dec_xid = first[0].3.transaction_id;

        let mut next = iface.poll_at(t, &sockets).unwrap();
        let mut prev_us = (next - t).total_micros();
        assert!((900_000..=1_100_000).contains(&prev_us));

        for attempt in 2..=4 {
            iface.poll(next - Duration::from_micros(1), &mut dev, &mut sockets);
            assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());

            t = next;
            iface.poll(t, &mut dev, &mut sockets);
            let tx = parse_dhcpv6_tx(&dev.drain_tx());
            assert_eq!(tx.len(), 1, "Decline #{attempt}");
            assert_eq!(tx[0].3.msg_type, Dhcpv6MessageType::Decline);
            assert_eq!(tx[0].3.transaction_id, dec_xid);
            assert_eq!(tx[0].3.server_id, Some(sid));
            assert_eq!(tx[0].3.ia_nas_slice()[0].addrs_slice()[0].addr, LEASE_A);
            assert!(tx[0].3.elapsed_time.unwrap() > 0);

            next = iface.poll_at(t, &sockets).unwrap();
            let rt_us = (next - t).total_micros();
            assert!(
                19 * u128::from(prev_us) <= 10 * u128::from(rt_us)
                    && 10 * u128::from(rt_us) <= 21 * u128::from(prev_us),
                "Decline #{attempt} rt {rt_us}us outside [1.9, 2.1] * {prev_us}us"
            );
            prev_us = rt_us;
        }

        // Before 4th timeout elapses: silent. At 4th timeout: Solicit starts without a 5th Decline.
        iface.poll(next - Duration::from_micros(1), &mut dev, &mut sockets);
        assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());

        iface.poll(next, &mut dev, &mut sockets);
        let after = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].3.msg_type, Dhcpv6MessageType::Solicit);
    }

    // 3. Unanswered Decline with fallback lease:
    //    (a) surviving fallback stays bound across all 4 Declines and resumes Renew after 4th timeout;
    //    (b) short fallback expiring mid-Declining withdraws + emits Deconfigured on time, finishes
    //        all 4 Declines, and restarts Solicit at 4th timeout.
    for (fallback_valid_s, survives) in [(60u32, true), (4, false)] {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = make_eth_iface(&mut dev, true, false);
        let mut sockets = SocketSet::new();
        let mut sock = dhcpv6::Socket::new();
        sock.set_mode(Mode::Stateful);
        let h = sockets.add(1, sock);

        solicit_to_dad(
            &mut dev,
            &mut iface,
            &mut sockets,
            secs(0),
            sid,
            ia_na_lease(LEASE_A, 10, 25, 40, 40),
        );
        iface.poll(millis(1_020), &mut dev, &mut sockets);
        let _ = sockets.get_mut::<dhcpv6::Socket>(h).poll();

        iface.poll(millis(10_020), &mut dev, &mut sockets);
        let ren = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
        let rep = server_msg(
            Dhcpv6MessageType::Reply,
            ren.transaction_id,
            sid,
            Some(Dhcpv6IaNa::with_addrs(
                client_iaid(),
                10,
                35,
                &[
                    ia_addr(LEASE_B, 300, 600),
                    ia_addr(LEASE_A, 0, fallback_valid_s),
                ],
                Dhcpv6StatusCode::Success,
            )),
            &[DNS_1],
        );
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
        iface.poll(millis(10_030), &mut dev, &mut sockets);
        let _ = dev.drain_tx();
        let _ = sockets.get_mut::<dhcpv6::Socket>(h).poll();
        let fb_exp = millis(10_030) + Duration::from_secs(u64::from(fallback_valid_s));

        push_dad_conflict(&mut dev, LEASE_B);
        let mut now = millis(10_100);
        let mut declines = 0usize;
        let mut saw_mid_deconf = false;
        let final_msg = 'outer: loop {
            iface.poll(now, &mut dev, &mut sockets);
            for (_, _, _, msg) in parse_dhcpv6_tx(&dev.drain_tx()) {
                assert_eq!(msg.msg_type, Dhcpv6MessageType::Decline);
                declines += 1;
            }
            if !survives && now >= fb_exp && !saw_mid_deconf {
                assert!(!iface.has_ip_addr(LEASE_A));
                assert_eq!(sockets.get::<dhcpv6::Socket>(h).lease_times(), None);
                assert_eq!(
                    sockets.get_mut::<dhcpv6::Socket>(h).poll(),
                    Some(Dhcpv6Event::Deconfigured)
                );
                saw_mid_deconf = true;
            }
            if declines == 4 {
                loop {
                    now = iface.poll_at(now, &sockets).unwrap();
                    iface.poll(now, &mut dev, &mut sockets);
                    if !survives && now >= fb_exp && !saw_mid_deconf {
                        assert!(!iface.has_ip_addr(LEASE_A));
                        assert_eq!(
                            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
                            Some(Dhcpv6Event::Deconfigured)
                        );
                        saw_mid_deconf = true;
                    }
                    let tx = parse_dhcpv6_tx(&dev.drain_tx());
                    if !tx.is_empty() {
                        assert_eq!(tx.len(), 1);
                        break 'outer tx[0].3;
                    }
                }
            }
            if survives {
                assert!(iface.has_ip_addr(LEASE_A));
                assert!(sockets.get::<dhcpv6::Socket>(h).lease_times().is_some());
                assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);
            }
            now = iface.poll_at(now, &sockets).unwrap();
        };
        if survives {
            assert_eq!(final_msg.msg_type, Dhcpv6MessageType::Renew);
            assert_eq!(final_msg.ia_nas_slice()[0].addrs_slice()[0].addr, LEASE_A);
            assert!(iface.has_ip_addr(LEASE_A));
        } else {
            assert!(saw_mid_deconf);
            assert_eq!(final_msg.msg_type, Dhcpv6MessageType::Solicit);
            assert!(!iface.has_ip_addr(LEASE_A));
        }
    }

    // 4. Mode transitions while Declining (including under TX backpressure before Decline #1):
    //    Stateless retains active fallback and starts Info-Request; Disabled withdraws both slots.
    for to_stateless in [true, false] {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = make_eth_iface(&mut dev, true, false);
        let mut sockets = SocketSet::new();
        let mut sock = dhcpv6::Socket::new();
        sock.set_mode(Mode::Stateful);
        let h = sockets.add(1, sock);

        solicit_to_dad(
            &mut dev,
            &mut iface,
            &mut sockets,
            secs(0),
            sid,
            ia_na_lease(LEASE_A, 10, 25, 40, 40),
        );
        iface.poll(millis(1_020), &mut dev, &mut sockets);
        let _ = sockets.get_mut::<dhcpv6::Socket>(h).poll();

        iface.poll(millis(10_020), &mut dev, &mut sockets);
        let ren = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
        let rep = server_msg(
            Dhcpv6MessageType::Reply,
            ren.transaction_id,
            sid,
            Some(ia_na_lease(LEASE_B, 10, 25, 40, 40)),
            &[DNS_1],
        );
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
        iface.poll(millis(10_030), &mut dev, &mut sockets);
        let _ = dev.drain_tx();

        if !to_stateless {
            dev.tx_capacity = Some(0);
        }
        push_dad_conflict(&mut dev, LEASE_B);
        iface.poll(millis(10_100), &mut dev, &mut sockets);
        let _ = dev.drain_tx();

        if to_stateless {
            sockets
                .get_mut::<dhcpv6::Socket>(h)
                .set_mode(Mode::Stateless);
            iface.poll(millis(10_150), &mut dev, &mut sockets);
            let tx = parse_dhcpv6_tx(&dev.drain_tx());
            assert_eq!(tx.len(), 1);
            assert_eq!(tx[0].3.msg_type, Dhcpv6MessageType::InformationRequest);
            assert!(iface.has_ip_addr(LEASE_A));
            assert_eq!(iface.ipv6_dad_state(LEASE_B), Ipv6DadState::Unconfigured);
        } else {
            assert_eq!(iface.ipv6_dad_state(LEASE_B), Ipv6DadState::Duplicate);
            sockets
                .get_mut::<dhcpv6::Socket>(h)
                .set_mode(Mode::Disabled);
            assert_eq!(
                sockets.get_mut::<dhcpv6::Socket>(h).poll(),
                Some(Dhcpv6Event::Deconfigured)
            );
            iface.poll(millis(10_150), &mut dev, &mut sockets);
            assert!(!iface.has_ip_addr(LEASE_A));
            assert_eq!(iface.ipv6_dad_state(LEASE_A), Ipv6DadState::Unconfigured);
            assert_eq!(iface.ipv6_dad_state(LEASE_B), Ipv6DadState::Unconfigured);
        }
    }
}

#[test]
fn stateful_stateless_stateful_request_reply_withdraws_or_retains_prior_lease() {
    let sid = server_duid(1);
    let request_after_stateless = |dev: &mut TestDevice,
                                   iface: &mut Interface,
                                   sockets: &mut SocketSet,
                                   h: moto_netstack::iface::SocketHandle,
                                   with_stateless_dns: bool,
                                   offered: Ipv6Address|
     -> u32 {
        solicit_to_dad(
            dev,
            iface,
            sockets,
            secs(0),
            sid,
            ia_na_lease(LEASE_A, 30, 50, 120, 120),
        );
        iface.poll(millis(1_020), dev, sockets);
        assert!(iface.has_ip_addr(LEASE_A));
        assert!(matches!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Configured(_))
        ));

        sockets
            .get_mut::<dhcpv6::Socket>(h)
            .set_mode(Mode::Stateless);
        iface.poll(secs(2), dev, sockets);
        let inf = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(inf.len(), 1);
        assert_eq!(inf[0].3.msg_type, Dhcpv6MessageType::InformationRequest);
        assert_eq!(
            sockets.get::<dhcpv6::Socket>(h).acquired_at(),
            Some(millis(20))
        );
        assert!(matches!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Configured(Dhcpv6Config {
                address: Some(c),
                ..
            })) if c.address() == LEASE_A
        ));
        if with_stateless_dns {
            let mut rep = server_msg(
                Dhcpv6MessageType::Reply,
                inf[0].3.transaction_id,
                sid,
                None,
                &[DNS_1],
            );
            rep.info_refresh_time = Some(600);
            dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
            iface.poll(millis(2_010), dev, sockets);
            assert_eq!(
                sockets.get_mut::<dhcpv6::Socket>(h).poll(),
                Some(Dhcpv6Event::Configured(Dhcpv6Config {
                    address: None,
                    dns_servers: vec![DNS_1],
                    server_id: sid,
                }))
            );
        }
        assert!(iface.has_ip_addr(LEASE_A));

        sockets
            .get_mut::<dhcpv6::Socket>(h)
            .set_mode(Mode::Stateful);
        iface.poll(secs(3), dev, sockets);
        let sol = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(sol.len(), 1);
        assert_eq!(sol[0].3.msg_type, Dhcpv6MessageType::Solicit);

        let mut adv = server_msg(
            Dhcpv6MessageType::Advertise,
            sol[0].3.transaction_id,
            sid,
            Some(ia_na_lease(offered, 30, 50, 120, 120)),
            &[DNS_2],
        );
        adv.preference = Some(255);
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &adv, false));
        iface.poll(millis(3_010), dev, sockets);
        let req = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(req.len(), 1);
        assert_eq!(req[0].3.msg_type, Dhcpv6MessageType::Request);
        req[0].3.transaction_id
    };

    // 1a. Stateless DNS active + Request Reply explicitly withdrawing retained LEASE_A
    //     while offering LEASE_B: LEASE_A is removed immediately during LEASE_B's DAD,
    //     stateless DNS stays intact, and LEASE_B failing DAD never resurrects LEASE_A.
    {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = make_eth_iface(&mut dev, true, false);
        let mut sockets = SocketSet::new();
        let mut sock = dhcpv6::Socket::new();
        sock.set_mode(Mode::Stateful);
        let h = sockets.add(1, sock);
        let req_xid = request_after_stateless(&mut dev, &mut iface, &mut sockets, h, true, LEASE_B);

        let rep = server_msg(
            Dhcpv6MessageType::Reply,
            req_xid,
            sid,
            Some(Dhcpv6IaNa::with_addrs(
                client_iaid(),
                30,
                50,
                &[ia_addr(LEASE_A, 0, 0), ia_addr(LEASE_B, 120, 120)],
                Dhcpv6StatusCode::Success,
            )),
            &[DNS_2],
        );
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
        iface.poll(millis(3_020), &mut dev, &mut sockets);
        assert!(has_dad_ns_for(&dev.drain_tx(), LEASE_B));
        assert!(!iface.has_ip_addr(LEASE_A) && !iface.has_ip_addr(LEASE_B));
        assert_eq!(iface.ipv6_dad_state(LEASE_A), Ipv6DadState::Unconfigured);
        assert_eq!(iface.ipv6_dad_state(LEASE_B), Ipv6DadState::Tentative);
        assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);

        let na = Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
            flags: NdiscNeighborFlags::OVERRIDE,
            target_addr: LEASE_B,
            lladdr: Some(PEER_MAC.into()),
        });
        dev.push_rx(eth_wrap(
            PEER_MAC,
            ALL_NODES_MAC,
            EthernetProtocol::Ipv6,
            &build_icmpv6(LEASE_B, IPV6_LINK_LOCAL_ALL_NODES, 255, na),
        ));
        iface.poll(millis(3_100), &mut dev, &mut sockets);
        let dec = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(dec[0].3.msg_type, Dhcpv6MessageType::Decline);
        assert_eq!(iface.ipv6_dad_state(LEASE_A), Ipv6DadState::Unconfigured);

        let dec_rep = server_msg(
            Dhcpv6MessageType::Reply,
            dec[0].3.transaction_id,
            sid,
            None,
            &[],
        );
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &dec_rep, false));
        iface.poll(millis(3_110), &mut dev, &mut sockets);
        assert_eq!(
            parse_dhcpv6_tx(&dev.drain_tx())[0].3.msg_type,
            Dhcpv6MessageType::Solicit
        );
        assert!(!iface.has_ip_addr(LEASE_A));
    }

    // 1b. No stateless DNS acquired (retained LEASE_A still owns config), reversed
    //     [LEASE_B, LEASE_A(0,0)]: LEASE_A withdraws + emits Deconfigured immediately,
    //     then LEASE_B completes DAD and binds.
    {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = make_eth_iface(&mut dev, true, false);
        let mut sockets = SocketSet::new();
        let mut sock = dhcpv6::Socket::new();
        sock.set_mode(Mode::Stateful);
        let h = sockets.add(1, sock);
        let req_xid =
            request_after_stateless(&mut dev, &mut iface, &mut sockets, h, false, LEASE_B);

        let rep = server_msg(
            Dhcpv6MessageType::Reply,
            req_xid,
            sid,
            Some(Dhcpv6IaNa::with_addrs(
                client_iaid(),
                30,
                50,
                &[ia_addr(LEASE_B, 120, 120), ia_addr(LEASE_A, 0, 0)],
                Dhcpv6StatusCode::Success,
            )),
            &[DNS_2],
        );
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
        iface.poll(millis(3_020), &mut dev, &mut sockets);
        let _ = dev.drain_tx();
        assert_eq!(iface.ipv6_dad_state(LEASE_A), Ipv6DadState::Unconfigured);
        assert_eq!(iface.ipv6_dad_state(LEASE_B), Ipv6DadState::Tentative);
        assert_eq!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Deconfigured)
        );

        iface.poll(millis(4_020), &mut dev, &mut sockets);
        assert!(iface.has_ip_addr(LEASE_B) && !iface.has_ip_addr(LEASE_A));
        assert!(matches!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Configured(Dhcpv6Config {
                address: Some(c),
                ..
            })) if c.address() == LEASE_B
        ));
    }

    // 2. Explicit withdrawal without replacement (valid_lifetime == 0 alone, and NotOnLink)
    //    withdraws retained LEASE_A, deconfigures, and restarts Solicit immediately.
    for not_on_link in [false, true] {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = make_eth_iface(&mut dev, true, false);
        let mut sockets = SocketSet::new();
        let mut sock = dhcpv6::Socket::new();
        sock.set_mode(Mode::Stateful);
        let h = sockets.add(1, sock);
        let req_xid =
            request_after_stateless(&mut dev, &mut iface, &mut sockets, h, false, LEASE_B);

        let mut rep = server_msg(
            Dhcpv6MessageType::Reply,
            req_xid,
            sid,
            (!not_on_link).then(|| ia_na_lease(LEASE_A, 0, 0, 0, 0)),
            &[],
        );
        if not_on_link {
            rep.status = Some(Dhcpv6StatusCode::NotOnLink);
        }
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
        iface.poll(millis(3_020), &mut dev, &mut sockets);
        assert!(!iface.has_ip_addr(LEASE_A));
        assert_eq!(iface.ipv6_dad_state(LEASE_A), Ipv6DadState::Unconfigured);
        assert_eq!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Deconfigured)
        );
        assert_eq!(
            parse_dhcpv6_tx(&dev.drain_tx())[0].3.msg_type,
            Dhcpv6MessageType::Solicit
        );
    }

    // 3. Omitting LEASE_A while offering LEASE_B preserves LEASE_A during LEASE_B's DAD,
    //    deprecates LEASE_A when LEASE_B binds while keeping it until expiry (120_020ms);
    //    re-granting retained LEASE_A binds without DAD.
    for offered in [LEASE_B, LEASE_A] {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = make_eth_iface(&mut dev, true, false);
        let mut sockets = SocketSet::new();
        let mut sock = dhcpv6::Socket::new();
        sock.set_mode(Mode::Stateful);
        let h = sockets.add(1, sock);
        let req_xid =
            request_after_stateless(&mut dev, &mut iface, &mut sockets, h, false, offered);

        let rep = server_msg(
            Dhcpv6MessageType::Reply,
            req_xid,
            sid,
            Some(ia_na_lease(offered, 30, 50, 120, 120)),
            &[DNS_2],
        );
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
        iface.poll(millis(3_020), &mut dev, &mut sockets);
        let tx = dev.drain_tx();
        if offered == LEASE_B {
            assert!(has_dad_ns_for(&tx, LEASE_B));
            assert!(iface.has_ip_addr(LEASE_A) && !iface.has_ip_addr(LEASE_B));
            assert!(!iface.is_ipv6_addr_deprecated(LEASE_A));
            assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);
            iface.poll(millis(4_020), &mut dev, &mut sockets);
            assert!(iface.has_ip_addr(LEASE_B) && !iface.is_ipv6_addr_deprecated(LEASE_B));
            assert!(iface.has_ip_addr(LEASE_A) && iface.is_ipv6_addr_deprecated(LEASE_A));
            assert_eq!(iface.get_source_address_ipv6(&GLOBAL_DST), LEASE_B);
        } else {
            assert!(!has_dad_ns_for(&tx, LEASE_A));
            assert!(iface.has_ip_addr(LEASE_A) && !iface.is_ipv6_addr_deprecated(LEASE_A));
        }
        assert!(matches!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Configured(Dhcpv6Config {
                address: Some(c),
                ..
            })) if c.address() == offered
        ));
        if offered == LEASE_B {
            iface.poll(millis(120_020), &mut dev, &mut sockets);
            assert!(!iface.has_ip_addr(LEASE_A) && iface.has_ip_addr(LEASE_B));
            assert_eq!(iface.ipv6_dad_state(LEASE_A), Ipv6DadState::Unconfigured);
            assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);
        }
    }
}

#[test]
fn solicit_server_selection_collects_across_first_rt_and_fast_paths_pref_255() {
    let (sid_1, sid_2, sid_3, sid_4) = (
        server_duid(1),
        server_duid(2),
        server_duid(3),
        server_duid(4),
    );
    let make_offer = |xid: u32, sid: Dhcpv6Duid, addr: Ipv6Address, pref: Option<u8>| {
        let mut adv = server_msg(
            Dhcpv6MessageType::Advertise,
            xid,
            sid,
            Some(ia_na_lease(addr, 30, 50, 120, 120)),
            &[DNS_1],
        );
        adv.preference = pref;
        adv
    };
    let raw_adv_with_extra_opt = |base: &Dhcpv6Repr, code: u16, val: &[u8]| -> Vec<u8> {
        let mut body = vec![0u8; base.buffer_len() + 4 + val.len()];
        base.emit(&mut Dhcpv6Packet::new_unchecked(
            &mut body[..base.buffer_len()],
        ));
        let off = base.buffer_len();
        body[off..off + 2].copy_from_slice(&code.to_be_bytes());
        body[off + 2..off + 4].copy_from_slice(&(val.len() as u16).to_be_bytes());
        body[off + 4..].copy_from_slice(val);
        let udp = UdpRepr {
            src_port: DHCPV6_SERVER_PORT,
            dst_port: DHCPV6_CLIENT_PORT,
        };
        let mut udp_buf = vec![0u8; udp.header_len() + body.len()];
        udp.emit(
            &mut UdpPacket::new_unchecked(&mut udp_buf),
            &SERVER_LL.into(),
            &LOCAL_LL.into(),
            body.len(),
            |b| b.copy_from_slice(&body),
            &ChecksumCapabilities::default(),
        );
        eth_wrap(
            ROUTER_MAC,
            LOCAL_MAC,
            EthernetProtocol::Ipv6,
            &build_ipv6(SERVER_LL, LOCAL_LL, IpProtocol::Udp, 64, &udp_buf),
        )
    };

    // 1. Same-poll offers: lower-preference offer first, preference-255 offer second ->
    //    preference 255 wins and emits Request immediately in that poll (first 255 wins ties).
    {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = make_eth_iface(&mut dev, true, false);
        let mut sockets = SocketSet::new();
        let mut sock = dhcpv6::Socket::new();
        sock.set_mode(Mode::Stateful);
        sockets.add(1, sock);

        iface.poll(secs(0), &mut dev, &mut sockets);
        let sol = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
        assert_eq!(sol.msg_type, Dhcpv6MessageType::Solicit);

        for adv in [
            make_offer(sol.transaction_id, sid_1, LEASE_A, Some(100)),
            make_offer(sol.transaction_id, sid_2, LEASE_B, Some(255)),
            make_offer(sol.transaction_id, sid_3, STATIC_GLOBAL, Some(255)),
        ] {
            dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &adv, false));
        }
        iface.poll(millis(10), &mut dev, &mut sockets);
        let tx = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(tx.len(), 1);
        assert_eq!(tx[0].3.msg_type, Dhcpv6MessageType::Request);
        assert_eq!(tx[0].3.server_id, Some(sid_2));
        assert_eq!(tx[0].3.ia_nas_slice()[0].addrs_slice()[0].addr, LEASE_B);
    }

    // 2. Non-255 offers across the first RT: malformed OPT_PREFERENCE and unacceptable
    //    pref-255 Advertises are rejected; highest preference wins when the first RT elapses.
    {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = make_eth_iface(&mut dev, true, false);
        let mut sockets = SocketSet::new();
        let mut sock = dhcpv6::Socket::new();
        sock.set_mode(Mode::Stateful);
        sockets.add(1, sock);

        iface.poll(secs(0), &mut dev, &mut sockets);
        let sol = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
        let first_rt = iface.poll_at(secs(0), &sockets).unwrap();
        assert!(first_rt > secs(1) && first_rt <= millis(1_100));

        let base_no_pref = make_offer(sol.transaction_id, sid_4, GLOBAL_DST, None);
        let base_255 = make_offer(sol.transaction_id, sid_4, GLOBAL_DST, Some(255));
        dev.push_rx(raw_adv_with_extra_opt(
            &base_no_pref,
            DHCPV6_OPT_PREFERENCE,
            &[],
        ));
        dev.push_rx(raw_adv_with_extra_opt(
            &base_no_pref,
            DHCPV6_OPT_PREFERENCE,
            &[255, 255],
        ));
        dev.push_rx(raw_adv_with_extra_opt(
            &base_255,
            DHCPV6_OPT_PREFERENCE,
            &[255],
        ));

        let mut top_no_addrs = server_msg(
            Dhcpv6MessageType::Advertise,
            sol.transaction_id,
            sid_4,
            None,
            &[],
        );
        top_no_addrs.status = Some(Dhcpv6StatusCode::NoAddrsAvail);
        top_no_addrs.preference = Some(255);
        let mut ia_no_addrs = server_msg(
            Dhcpv6MessageType::Advertise,
            sol.transaction_id,
            sid_4,
            Some(Dhcpv6IaNa::with_addrs(
                client_iaid(),
                0,
                0,
                &[],
                Dhcpv6StatusCode::NoAddrsAvail,
            )),
            &[],
        );
        ia_no_addrs.preference = Some(255);
        let mut zero_valid = server_msg(
            Dhcpv6MessageType::Advertise,
            sol.transaction_id,
            sid_4,
            Some(ia_na_lease(GLOBAL_DST, 0, 0, 0, 0)),
            &[],
        );
        zero_valid.preference = Some(255);
        for bad in [top_no_addrs, ia_no_addrs, zero_valid] {
            dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &bad, false));
        }
        iface.poll(millis(50), &mut dev, &mut sockets);
        assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());
        assert_eq!(iface.take_rx_csum_failed(), 0);
        assert_eq!(iface.poll_at(millis(50), &sockets), Some(first_rt));

        // pref None (0) -> pref 200 -> tied pref 200 -> lower pref 150.
        for (at, adv) in [
            (
                millis(100),
                make_offer(sol.transaction_id, sid_1, LEASE_A, None),
            ),
            (
                millis(300),
                make_offer(sol.transaction_id, sid_2, LEASE_B, Some(200)),
            ),
            (
                millis(600),
                make_offer(sol.transaction_id, sid_3, STATIC_GLOBAL, Some(200)),
            ),
            (
                millis(800),
                make_offer(sol.transaction_id, sid_4, GLOBAL_DST, Some(150)),
            ),
        ] {
            dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &adv, false));
            iface.poll(at, &mut dev, &mut sockets);
            assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());
            assert_eq!(iface.poll_at(at, &sockets), Some(first_rt));
        }

        let before_rt = first_rt - Duration::from_micros(1);
        iface.poll(before_rt, &mut dev, &mut sockets);
        assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());

        iface.poll(first_rt, &mut dev, &mut sockets);
        let tx = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(tx.len(), 1);
        assert_eq!(tx[0].3.msg_type, Dhcpv6MessageType::Request);
        assert_eq!(tx[0].3.server_id, Some(sid_2));
        assert_eq!(tx[0].3.ia_nas_slice()[0].addrs_slice()[0].addr, LEASE_B);
    }

    // 3. No offer during first RT -> Solicit retransmits, then the first valid Advertise
    //    (even preference 0) immediately transitions to Requesting without waiting out RT_2.
    {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = make_eth_iface(&mut dev, true, false);
        let mut sockets = SocketSet::new();
        let mut sock = dhcpv6::Socket::new();
        sock.set_mode(Mode::Stateful);
        sockets.add(1, sock);

        iface.poll(secs(0), &mut dev, &mut sockets);
        let sol1 = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
        let first_rt = iface.poll_at(secs(0), &sockets).unwrap();

        iface.poll(first_rt, &mut dev, &mut sockets);
        let sol2 = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(sol2.len(), 1);
        assert_eq!(sol2[0].3.msg_type, Dhcpv6MessageType::Solicit);
        assert_eq!(sol2[0].3.transaction_id, sol1.transaction_id);
        assert!(sol2[0].3.elapsed_time.unwrap() >= 100);
        let second_rt = iface.poll_at(first_rt, &sockets).unwrap();
        assert!(second_rt > first_rt + Duration::from_millis(1_800));

        let t_adv = first_rt + Duration::from_millis(10);
        let adv = make_offer(sol1.transaction_id, sid_1, LEASE_A, None);
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &adv, false));
        iface.poll(t_adv, &mut dev, &mut sockets);
        let tx = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(tx.len(), 1);
        assert_eq!(tx[0].3.msg_type, Dhcpv6MessageType::Request);
        assert_eq!(tx[0].3.server_id, Some(sid_1));
        assert_eq!(tx[0].3.ia_nas_slice()[0].addrs_slice()[0].addr, LEASE_A);
    }
}

#[test]
fn request_fallback_across_silence_errors_and_offer_updates() {
    let (sid_1, sid_2, sid_3) = (server_duid(1), server_duid(2), server_duid(3));
    let start_solicit = || {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = make_eth_iface(&mut dev, true, false);
        let mut sockets = SocketSet::new();
        let mut sock = dhcpv6::Socket::new();
        sock.set_mode(Mode::Stateful);
        let h = sockets.add(1, sock);
        iface.poll(secs(0), &mut dev, &mut sockets);
        let sol_xid = parse_dhcpv6_tx(&dev.drain_tx())[0].3.transaction_id;
        let first_rt = iface.poll_at(secs(0), &sockets).unwrap();
        (dev, iface, sockets, h, sol_xid, first_rt)
    };
    let offer = |xid, sid, addr, pref, pref_lt, valid_lt| {
        let mut adv = server_msg(
            Dhcpv6MessageType::Advertise,
            xid,
            sid,
            Some(ia_na_lease(addr, 30, 50, pref_lt, valid_lt)),
            &[DNS_1],
        );
        adv.preference = Some(pref);
        adv
    };
    let expect_req = |dev: &mut TestDevice, sid: Dhcpv6Duid, addr: Ipv6Address| -> u32 {
        let tx = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(tx.len(), 1);
        assert_eq!(
            (tx[0].3.msg_type, tx[0].3.server_id, tx[0].3.elapsed_time),
            (Dhcpv6MessageType::Request, Some(sid), Some(0))
        );
        assert_eq!(tx[0].3.ia_nas_slice()[0].addrs_slice()[0].addr, addr);
        tx[0].3.transaction_id
    };
    let exhaust = |dev: &mut TestDevice,
                   iface: &mut Interface,
                   sockets: &mut SocketSet,
                   mut t: Instant,
                   sid: Dhcpv6Duid,
                   addr: Ipv6Address,
                   xid: u32|
     -> Instant {
        let rt1 = iface.poll_at(t, sockets).unwrap() - t;
        assert!((Duration::from_millis(900)..=Duration::from_millis(1_100)).contains(&rt1));
        let mut prev_elapsed = 0u16;
        for attempt in 2..=10 {
            t = iface.poll_at(t, sockets).unwrap();
            iface.poll(t, dev, sockets);
            let tx = parse_dhcpv6_tx(&dev.drain_tx());
            assert_eq!(tx.len(), 1, "Request #{attempt}");
            let r = tx[0].3;
            assert_eq!(
                (r.msg_type, r.transaction_id, r.server_id),
                (Dhcpv6MessageType::Request, xid, Some(sid))
            );
            assert_eq!(r.ia_nas_slice()[0].addrs_slice()[0].addr, addr);
            let elapsed = r.elapsed_time.unwrap();
            assert!(elapsed > prev_elapsed);
            prev_elapsed = elapsed;
            assert!(iface.poll_at(t, sockets).unwrap() - t <= Duration::from_secs(33));
        }
        let fail_at = iface.poll_at(t, sockets).unwrap();
        iface.poll(fail_at - Duration::from_micros(1), dev, sockets);
        assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());
        fail_at
    };

    // 1. Silent preferred server falls back after REQ_MAX_RC in either arrival order;
    //    same-server duplicates do not clobber fallback, late primary Reply is ignored,
    //    and exhausting both servers restarts Solicit.
    for high_first_with_dups in [false, true] {
        let (mut dev, mut iface, mut sockets, h, sol_xid, first_rt) = start_solicit();
        let offers: &[(Instant, Dhcpv6Duid, Ipv6Address, u8)] = if high_first_with_dups {
            &[
                (millis(100), sid_2, LEASE_B, 200),
                (millis(200), sid_2, LEASE_B, 200),
                (millis(300), sid_1, LEASE_A, 100),
                (millis(400), sid_2, LEASE_B, 200),
            ]
        } else {
            &[
                (millis(100), sid_1, LEASE_A, 100),
                (millis(300), sid_2, LEASE_B, 200),
            ]
        };
        for &(at, sid, addr, pref) in offers {
            let adv = offer(sol_xid, sid, addr, pref, 120, 120);
            dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &adv, false));
            iface.poll(at, &mut dev, &mut sockets);
            assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());
        }

        iface.poll(first_rt, &mut dev, &mut sockets);
        let primary_xid = expect_req(&mut dev, sid_2, LEASE_B);
        let switch_at = exhaust(
            &mut dev,
            &mut iface,
            &mut sockets,
            first_rt,
            sid_2,
            LEASE_B,
            primary_xid,
        );

        iface.poll(switch_at, &mut dev, &mut sockets);
        let fb_xid = expect_req(&mut dev, sid_1, LEASE_A);
        assert_ne!(fb_xid, primary_xid);

        if !high_first_with_dups {
            let stale = server_msg(
                Dhcpv6MessageType::Reply,
                primary_xid,
                sid_2,
                Some(ia_na_lease(LEASE_B, 30, 50, 120, 120)),
                &[DNS_1],
            );
            dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &stale, false));
            iface.poll(
                switch_at + Duration::from_millis(10),
                &mut dev,
                &mut sockets,
            );
            assert_eq!(iface.ipv6_dad_state(LEASE_B), Ipv6DadState::Unconfigured);
            assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());

            let rep = server_msg(
                Dhcpv6MessageType::Reply,
                fb_xid,
                sid_1,
                Some(ia_na_lease(LEASE_A, 30, 50, 120, 120)),
                &[DNS_2],
            );
            dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
            iface.poll(
                switch_at + Duration::from_millis(20),
                &mut dev,
                &mut sockets,
            );
            assert!(has_dad_ns_for(&dev.drain_tx(), LEASE_A));
            iface.poll(
                switch_at + Duration::from_millis(1_020),
                &mut dev,
                &mut sockets,
            );
            assert!(iface.has_ip_addr(LEASE_A));
            assert_eq!(
                sockets.get_mut::<dhcpv6::Socket>(h).poll(),
                Some(Dhcpv6Event::Configured(Dhcpv6Config {
                    address: Some(Ipv6Cidr::new(LEASE_A, 128)),
                    dns_servers: vec![DNS_2],
                    server_id: sid_1,
                }))
            );
        } else {
            let restart_at = exhaust(
                &mut dev,
                &mut iface,
                &mut sockets,
                switch_at,
                sid_1,
                LEASE_A,
                fb_xid,
            );
            iface.poll(restart_at, &mut dev, &mut sockets);
            let sols = parse_dhcpv6_tx(&dev.drain_tx());
            assert_eq!(sols.len(), 1);
            assert_eq!(
                (sols[0].3.msg_type, sols[0].3.elapsed_time),
                (Dhcpv6MessageType::Solicit, Some(0))
            );
            assert_ne!(sols[0].3.transaction_id, fb_xid);
        }
    }

    // 2. Earlier eligible offer survives a pref-255 fast-path as fallback;
    //    IA_NA NoAddrsAvail immediately switches to the fallback and binds.
    {
        let (mut dev, mut iface, mut sockets, h, sol_xid, _) = start_solicit();
        dev.push_rx(dhcpv6_rx(
            SERVER_LL,
            LOCAL_LL,
            &offer(sol_xid, sid_1, LEASE_A, 100, 120, 120),
            false,
        ));
        iface.poll(millis(100), &mut dev, &mut sockets);
        assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());

        dev.push_rx(dhcpv6_rx(
            SERVER_LL,
            LOCAL_LL,
            &offer(sol_xid, sid_2, LEASE_B, 255, 120, 120),
            false,
        ));
        iface.poll(millis(200), &mut dev, &mut sockets);
        let req1_xid = expect_req(&mut dev, sid_2, LEASE_B);

        let no_addrs = server_msg(
            Dhcpv6MessageType::Reply,
            req1_xid,
            sid_2,
            Some(Dhcpv6IaNa::with_addrs(
                client_iaid(),
                0,
                0,
                &[],
                Dhcpv6StatusCode::NoAddrsAvail,
            )),
            &[],
        );
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &no_addrs, false));
        iface.poll(millis(220), &mut dev, &mut sockets);
        let req2_xid = expect_req(&mut dev, sid_1, LEASE_A);
        assert_ne!(req2_xid, req1_xid);

        let ok = server_msg(
            Dhcpv6MessageType::Reply,
            req2_xid,
            sid_1,
            Some(ia_na_lease(LEASE_A, 30, 50, 120, 120)),
            &[DNS_2],
        );
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &ok, false));
        iface.poll(millis(230), &mut dev, &mut sockets);
        assert!(has_dad_ns_for(&dev.drain_tx(), LEASE_A));
        iface.poll(millis(1_230), &mut dev, &mut sockets);
        assert!(iface.has_ip_addr(LEASE_A));
        assert_eq!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Configured(Dhcpv6Config {
                address: Some(Ipv6Cidr::new(LEASE_A, 128)),
                dns_servers: vec![DNS_2],
                server_id: sid_1,
            }))
        );
    }

    // 3. Lifetime tie-breaking, same-server fallback update/upgrade & best downgrade,
    //    empty-IA_NA fallback, and top-level error on fallback restarting Solicit.
    {
        let (mut dev, mut iface, mut sockets, _, sol_xid, first_rt) = start_solicit();
        for (at, sid, addr, pref, pref_lt) in [
            (millis(100), sid_1, LEASE_A, 100, 0),
            (millis(200), sid_2, LEASE_B, 100, 60),
            (millis(300), sid_1, LEASE_C, 100, 30),
            (millis(400), sid_3, LEASE_D, 100, 20),
            (millis(500), sid_1, LEASE_C, 150, 30),
            (millis(600), sid_1, LEASE_C, 50, 30),
        ] {
            let adv = offer(sol_xid, sid, addr, pref, pref_lt, 120);
            dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &adv, false));
            iface.poll(at, &mut dev, &mut sockets);
            assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());
        }

        iface.poll(first_rt, &mut dev, &mut sockets);
        let req1_xid = expect_req(&mut dev, sid_2, LEASE_B);

        let empty_ia = server_msg(
            Dhcpv6MessageType::Reply,
            req1_xid,
            sid_2,
            Some(Dhcpv6IaNa::with_addrs(
                client_iaid(),
                0,
                0,
                &[],
                Dhcpv6StatusCode::Success,
            )),
            &[],
        );
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &empty_ia, false));
        let t_fb = first_rt + Duration::from_millis(20);
        iface.poll(t_fb, &mut dev, &mut sockets);
        let req2_xid = expect_req(&mut dev, sid_1, LEASE_C);

        let mut nol = server_msg(Dhcpv6MessageType::Reply, req2_xid, sid_1, None, &[]);
        nol.status = Some(Dhcpv6StatusCode::NotOnLink);
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &nol, false));
        iface.poll(t_fb + Duration::from_millis(20), &mut dev, &mut sockets);
        let sols = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(sols.len(), 1);
        assert_eq!(sols[0].3.msg_type, Dhcpv6MessageType::Solicit);
    }
}

#[test]
fn advertise_max_rt_consensus_and_reply_override() {
    struct Env {
        dev: TestDevice,
        iface: Interface,
        sockets: SocketSet,
        h: moto_netstack::iface::SocketHandle,
    }
    impl Env {
        fn new(mode: Mode) -> Self {
            let mut dev = TestDevice::new(Medium::Ethernet);
            let iface = make_eth_iface(&mut dev, true, false);
            let mut sockets = SocketSet::new();
            let mut sock = dhcpv6::Socket::new();
            sock.set_mode(mode);
            let h = sockets.add(1, sock);
            Self {
                dev,
                iface,
                sockets,
                h,
            }
        }

        fn start_solicit(&mut self, at: Instant) -> (u32, Instant) {
            self.iface.poll(at, &mut self.dev, &mut self.sockets);
            let xid = parse_dhcpv6_tx(&self.dev.drain_tx())[0].3.transaction_id;
            let first_rt = self.iface.poll_at(at, &self.sockets).unwrap();
            (xid, first_rt)
        }

        fn no_addrs_adv(
            &mut self,
            at: Instant,
            xid: u32,
            sid: Dhcpv6Duid,
            sol_opt: Option<u32>,
            inf_opt: Option<u32>,
        ) {
            let mut adv = server_msg(Dhcpv6MessageType::Advertise, xid, sid, None, &[]);
            adv.status = Some(Dhcpv6StatusCode::NoAddrsAvail);
            adv.sol_max_rt = sol_opt;
            adv.inf_max_rt = inf_opt;
            self.dev
                .push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &adv, false));
            self.iface.poll(at, &mut self.dev, &mut self.sockets);
            assert!(parse_dhcpv6_tx(&self.dev.drain_tx()).is_empty());
        }

        fn step_until_cap(
            &mut self,
            mut now: Instant,
            expected: Dhcpv6MessageType,
            mut xid: Option<u32>,
            cap_s: u64,
            steps: usize,
        ) -> (Instant, u32, Vec<u64>) {
            let mut intervals = Vec::with_capacity(steps);
            for _ in 0..steps {
                self.iface.poll(now, &mut self.dev, &mut self.sockets);
                let tx = parse_dhcpv6_tx(&self.dev.drain_tx());
                assert_eq!(tx.len(), 1);
                assert_eq!(tx[0].3.msg_type, expected);
                match xid {
                    None => xid = Some(tx[0].3.transaction_id),
                    Some(id) => assert_eq!(tx[0].3.transaction_id, id),
                }
                let next = self.iface.poll_at(now, &self.sockets).unwrap();
                intervals.push((next - now).total_micros());
                now = next;
            }
            let last = *intervals.last().unwrap();
            let (lo, hi) = (cap_s * 900_000, cap_s * 1_100_000);
            assert!(
                (lo..=hi).contains(&last),
                "last RT {last}us outside [{lo}, {hi}] for {cap_s}s cap"
            );
            (now, xid.unwrap(), intervals)
        }
    }

    let (sid_1, sid_2, sid_3) = (server_duid(1), server_duid(2), server_duid(3));

    // 1. Reversing disagreeing SOL_MAX_RT Advertises (60s vs 120s, followed by a 3rd server)
    //    locks SOL_MAX_RT to the 3,600s default in both orders with identical retransmission
    //    intervals, while agreeing INF_MAX_RT (90s) is preserved independently.
    let mut sol_runs = Vec::new();
    for pair in [[(sid_1, 60u32), (sid_2, 120)], [(sid_2, 120), (sid_1, 60)]] {
        let mut e = Env::new(Mode::Stateful);
        let (sol_xid, first_rt) = e.start_solicit(secs(0));
        for (i, (sid, sol_v)) in pair
            .into_iter()
            .chain([(sid_3, 60), (sid_3, 180)])
            .enumerate()
        {
            e.no_addrs_adv(
                millis(100 * (i as i64 + 1)),
                sol_xid,
                sid,
                Some(sol_v),
                Some(90),
            );
        }
        let (t, _, iv) = e.step_until_cap(
            first_rt,
            Dhcpv6MessageType::Solicit,
            Some(sol_xid),
            3_600,
            15,
        );
        sol_runs.push(iv);

        e.sockets
            .get_mut::<dhcpv6::Socket>(e.h)
            .set_mode(Mode::Stateless);
        let _ = e.step_until_cap(t, Dhcpv6MessageType::InformationRequest, None, 90, 10);
    }
    assert_eq!(sol_runs[0], sol_runs[1]);

    // 2. Reversing disagreeing INF_MAX_RT Advertises (60s vs 120s + 3rd server) resets even a
    //    previously learned non-default INF_MAX_RT (180s) to the 3,600s default in both orders,
    //    while agreeing SOL_MAX_RT (75s) applies independently.
    let mut inf_runs = Vec::new();
    for pair in [[(sid_1, 60u32), (sid_2, 120)], [(sid_2, 120), (sid_1, 60)]] {
        let mut e = Env::new(Mode::Stateless);
        e.iface.poll(secs(0), &mut e.dev, &mut e.sockets);
        let inf_xid = parse_dhcpv6_tx(&e.dev.drain_tx())[0].3.transaction_id;
        let mut rep = server_msg(Dhcpv6MessageType::Reply, inf_xid, sid_1, None, &[DNS_1]);
        (rep.sol_max_rt, rep.inf_max_rt) = (Some(180), Some(180));
        e.dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
        e.iface.poll(millis(10), &mut e.dev, &mut e.sockets);

        e.sockets
            .get_mut::<dhcpv6::Socket>(e.h)
            .set_mode(Mode::Stateful);
        let (sol_xid, first_rt) = e.start_solicit(secs(1));
        for (i, (sid, inf_v)) in pair.into_iter().chain([(sid_3, 60)]).enumerate() {
            e.no_addrs_adv(
                millis(1_100 + 100 * i as i64),
                sol_xid,
                sid,
                Some(75),
                Some(inf_v),
            );
        }
        let (t, _, _) =
            e.step_until_cap(first_rt, Dhcpv6MessageType::Solicit, Some(sol_xid), 75, 10);
        e.sockets
            .get_mut::<dhcpv6::Socket>(e.h)
            .set_mode(Mode::Stateless);
        let (_, _, iv) =
            e.step_until_cap(t, Dhcpv6MessageType::InformationRequest, None, 3_600, 15);
        inf_runs.push(iv);
    }
    assert_eq!(inf_runs[0], inf_runs[1]);

    // 3. Omission and out-of-range options do not cause false disagreement; a sole server
    //    repeating then updating its value succeeds, whereas diverging after a second server
    //    agreed falls back to the 3,600s default.
    {
        let mut e = Env::new(Mode::Stateful);
        let (sol_xid, first_rt) = e.start_solicit(secs(0));
        for (ms, sid, opt) in [
            (100, sid_1, Some(60)),
            (200, sid_2, None),
            (300, sid_3, Some(59)),
            (400, sid_3, Some(86_401)),
        ] {
            e.no_addrs_adv(millis(ms), sol_xid, sid, opt, None);
        }
        let (t, _, _) =
            e.step_until_cap(first_rt, Dhcpv6MessageType::Solicit, Some(sol_xid), 60, 9);

        // Same sole server repeating 60 then updating to 90 still updates cleanly.
        e.no_addrs_adv(t - Duration::from_secs(2), sol_xid, sid_1, Some(60), None);
        e.no_addrs_adv(t - Duration::from_secs(1), sol_xid, sid_1, Some(90), None);
        let (t, _, _) = e.step_until_cap(t, Dhcpv6MessageType::Solicit, Some(sol_xid), 90, 4);

        // Second server agrees on 90, then first server diverges to 150 -> default 3,600s.
        e.no_addrs_adv(t - Duration::from_secs(2), sol_xid, sid_2, Some(90), None);
        let (t, _, _) = e.step_until_cap(t, Dhcpv6MessageType::Solicit, Some(sol_xid), 90, 2);
        e.no_addrs_adv(t - Duration::from_secs(1), sol_xid, sid_1, Some(150), None);
        let _ = e.step_until_cap(t, Dhcpv6MessageType::Solicit, Some(sol_xid), 3_600, 10);
    }

    // 4. Eligible offers with conflicting MAX_RT leave defaults unless the selected server's
    //    Reply overrides them, and a later Solicit exchange starts with fresh consensus.
    for with_reply_override in [false, true] {
        let mut e = Env::new(Mode::Stateful);
        let (sol_xid, first_rt) = e.start_solicit(secs(0));
        for (at, sid, addr, pref, mrt) in [
            (millis(100), sid_1, LEASE_A, 100u8, 60u32),
            (millis(200), sid_2, LEASE_B, 200, 120),
        ] {
            let mut adv = server_msg(
                Dhcpv6MessageType::Advertise,
                sol_xid,
                sid,
                Some(ia_na_lease(addr, 10, 20, 30, 30)),
                &[DNS_1],
            );
            (adv.preference, adv.sol_max_rt, adv.inf_max_rt) = (Some(pref), Some(mrt), Some(mrt));
            e.dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &adv, false));
            e.iface.poll(at, &mut e.dev, &mut e.sockets);
        }

        e.iface.poll(first_rt, &mut e.dev, &mut e.sockets);
        let req = parse_dhcpv6_tx(&e.dev.drain_tx())[0].3;
        assert_eq!(
            (req.msg_type, req.server_id),
            (Dhcpv6MessageType::Request, Some(sid_2))
        );

        let mut rep = server_msg(
            Dhcpv6MessageType::Reply,
            req.transaction_id,
            sid_2,
            Some(ia_na_lease(LEASE_B, 10, 20, 30, 30)),
            &[DNS_2],
        );
        if with_reply_override {
            (rep.sol_max_rt, rep.inf_max_rt) = (Some(90), Some(150));
        }
        let t_rep = first_rt + Duration::from_millis(10);
        e.dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
        e.iface.poll(t_rep, &mut e.dev, &mut e.sockets);
        let _ = e.dev.drain_tx();
        e.iface
            .poll(t_rep + Duration::from_secs(1), &mut e.dev, &mut e.sockets);
        assert!(matches!(
            e.sockets.get_mut::<dhcpv6::Socket>(e.h).poll(),
            Some(Dhcpv6Event::Configured(_))
        ));

        let (expected_sol, steps) = if with_reply_override {
            (90, 10)
        } else {
            (3_600, 15)
        };
        let (t, new_xid, _) = e.step_until_cap(
            t_rep + Duration::from_secs(30),
            Dhcpv6MessageType::Solicit,
            None,
            expected_sol,
            steps,
        );
        if with_reply_override {
            e.no_addrs_adv(t - Duration::from_secs(1), new_xid, sid_1, Some(75), None);
            let (t, _, _) = e.step_until_cap(t, Dhcpv6MessageType::Solicit, Some(new_xid), 75, 4);
            e.sockets
                .get_mut::<dhcpv6::Socket>(e.h)
                .set_mode(Mode::Stateless);
            let _ = e.step_until_cap(t, Dhcpv6MessageType::InformationRequest, None, 150, 11);
        }
    }
}

#[cfg(feature = "socket-tcp")]
#[test]
fn overlap_preserves_established_tcp_and_prefers_new_lease() {
    use common::{build_tcp_ip, parse_tcp_ip};
    use moto_netstack::socket::tcp;

    let sid = server_duid(1);
    let parse_eth_tcp = |frames: &[Vec<u8>]| {
        frames
            .iter()
            .filter_map(|f| {
                let eth = EthernetFrame::new_checked(f.as_slice()).ok()?;
                (eth.ethertype() == EthernetProtocol::Ipv6).then_some(())?;
                let ip = Ipv6Packet::new_checked(eth.payload()).ok()?;
                (ip.next_header() == IpProtocol::Tcp).then_some(())?;
                let (IpRepr::Ipv6(v6), tcp) = parse_tcp_ip(eth.payload()) else {
                    return None;
                };
                Some((
                    v6.src_addr,
                    v6.dst_addr,
                    tcp.seq_number,
                    tcp.payload.to_vec(),
                ))
            })
            .collect::<Vec<_>>()
    };
    let peer_tcp = |control, seq_number, ack, payload: &[u8]| {
        let seg = TcpRepr {
            src_port: 80,
            dst_port: 40_000,
            control,
            seq_number,
            ack_number: Some(ack),
            window_len: 4096,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None; 3],
            timestamp: None,
            payload,
        };
        eth_wrap(
            ROUTER_MAC,
            LOCAL_MAC,
            EthernetProtocol::Ipv6,
            &build_tcp_ip(GLOBAL_DST.into(), LEASE_A.into(), seg),
        )
    };

    // Cover (1) explicit pref=0, valid=60, (2) nonzero grace pref=30, valid=60 with T1=150>60,
    // and (3) omitted unexpired LEASE_A alongside preferred LEASE_B(pref=300, valid=600).
    for (old_lifetimes, dep_during_dad, exp_a) in [
        (Some((0u32, 60u32)), true, millis(70_030)),
        (Some((30, 60)), false, millis(70_030)),
        (None, false, millis(40_020)),
    ] {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = make_eth_iface(&mut dev, true, false);
        let _ = iface.routes_mut().add_default_ipv6_route(SERVER_LL);
        let mut sockets = SocketSet::new();
        let mut dhcp_sock = dhcpv6::Socket::new();
        dhcp_sock.set_mode(Mode::Stateful);
        let dh = sockets.add(1, dhcp_sock);

        solicit_to_dad(
            &mut dev,
            &mut iface,
            &mut sockets,
            secs(0),
            sid,
            ia_na_lease(LEASE_A, 10, 25, 40, 40),
        );
        iface.poll(millis(1_020), &mut dev, &mut sockets);
        let _ = sockets.get_mut::<dhcpv6::Socket>(dh).poll();

        // Populate router neighbor entry and establish TCP on LEASE_A -> GLOBAL_DST:80.
        let na = Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
            flags: NdiscNeighborFlags::ROUTER | NdiscNeighborFlags::OVERRIDE,
            target_addr: SERVER_LL,
            lladdr: Some(ROUTER_MAC.into()),
        });
        dev.push_rx(eth_wrap(
            ROUTER_MAC,
            LOCAL_MAC,
            EthernetProtocol::Ipv6,
            &build_icmpv6(SERVER_LL, LOCAL_LL, 255, na),
        ));
        let th = sockets.add(
            2,
            tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0; 512]),
                tcp::SocketBuffer::new(vec![0; 512]),
            ),
        );
        sockets
            .tcp_connect(
                th,
                iface.context(),
                (GLOBAL_DST, 80),
                IpEndpoint::new(LEASE_A.into(), 40_000),
            )
            .unwrap();
        iface.poll(millis(1_100), &mut dev, &mut sockets);
        let syns = parse_eth_tcp(&dev.drain_tx());
        let (client_seq, peer_seq) = (syns[0].2, TcpSeqNumber(5_000));
        dev.push_rx(peer_tcp(TcpControl::Syn, peer_seq, client_seq + 1, &[]));
        iface.poll(millis(1_120), &mut dev, &mut sockets);
        let _ = dev.drain_tx();
        assert_eq!(
            sockets.get::<tcp::Socket>(th).state(),
            tcp::State::Established
        );

        iface.poll(millis(10_020), &mut dev, &mut sockets);
        let ren = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
        let ia = match old_lifetimes {
            Some((p, v)) => Dhcpv6IaNa::with_addrs(
                client_iaid(),
                150,
                240,
                &[ia_addr(LEASE_A, p, v), ia_addr(LEASE_B, 300, 600)],
                Dhcpv6StatusCode::Success,
            ),
            None => ia_na_lease(LEASE_B, 150, 240, 300, 600),
        };
        let rep = server_msg(
            Dhcpv6MessageType::Reply,
            ren.transaction_id,
            sid,
            Some(ia),
            &[DNS_2],
        );
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
        iface.poll(millis(10_030), &mut dev, &mut sockets);
        assert!(has_dad_ns_for(&dev.drain_tx(), LEASE_B));
        assert_eq!(iface.is_ipv6_addr_deprecated(LEASE_A), dep_during_dad);
        let _ = sockets.get_mut::<dhcpv6::Socket>(dh).poll();
        let _ = iface.take_ipv6_autoconf_changes();

        // Cutover at 11_030ms: LEASE_B wins new-flow selection while LEASE_A stays alive & deprecated.
        iface.poll(millis(11_030), &mut dev, &mut sockets);
        let changes = iface.take_ipv6_autoconf_changes();
        assert!(changes.addrs && changes.deprecated);
        assert!(iface.has_ip_addr(LEASE_B) && !iface.is_ipv6_addr_deprecated(LEASE_B));
        assert!(iface.has_ip_addr(LEASE_A) && iface.is_ipv6_addr_deprecated(LEASE_A));
        assert_eq!(iface.get_source_address_ipv6(&GLOBAL_DST), LEASE_B);
        assert_eq!(
            sockets
                .get::<dhcpv6::Socket>(dh)
                .lease_times()
                .unwrap()
                .renew_at,
            Some(millis(160_030))
        );
        assert!(matches!(
            sockets.get_mut::<dhcpv6::Socket>(dh).poll(),
            Some(Dhcpv6Event::Configured(c)) if c.address == Some(Ipv6Cidr::new(LEASE_B, 128))
        ));

        // Existing TCP stream on LEASE_A sends 3 bytes after cutover and receives peer reply.
        assert_eq!(sockets.get_mut::<tcp::Socket>(th).send_slice(b"abc"), Ok(3));
        iface.poll(millis(11_100), &mut dev, &mut sockets);
        let data_tx = parse_eth_tcp(&dev.drain_tx());
        assert_eq!(data_tx.len(), 1);
        assert_eq!(
            (data_tx[0].0, data_tx[0].1, data_tx[0].3.as_slice()),
            (LEASE_A, GLOBAL_DST, b"abc".as_slice())
        );

        dev.push_rx(peer_tcp(
            TcpControl::None,
            peer_seq + 1,
            client_seq + 4,
            b"ok",
        ));
        iface.poll(millis(11_120), &mut dev, &mut sockets);
        let _ = dev.drain_tx();
        let mut recv = [0u8; 8];
        assert_eq!(
            sockets.get_mut::<tcp::Socket>(th).recv_slice(&mut recv),
            Ok(2)
        );
        assert_eq!(&recv[..2], b"ok");
        assert_eq!(
            sockets.get::<tcp::Socket>(th).state(),
            tcp::State::Established
        );

        // At LEASE_A's valid expiry (even under TX exhaustion), LEASE_A is removed while LEASE_B
        // stays bound; subsequent writes on LEASE_A abort cleanly without emitting a stale source.
        assert_eq!(
            iface.poll_maintenance_at(millis(11_120), &sockets),
            Some(exp_a)
        );
        dev.tx_capacity = Some(0);
        assert_eq!(
            iface.poll(exp_a, &mut dev, &mut sockets),
            PollResult::SocketStateChanged
        );
        assert!(!iface.has_ip_addr(LEASE_A) && iface.has_ip_addr(LEASE_B));
        assert_eq!(sockets.get_mut::<dhcpv6::Socket>(dh).poll(), None);

        dev.tx_capacity = None;
        assert_eq!(sockets.get_mut::<tcp::Socket>(th).send_slice(b"z"), Ok(1));
        iface.poll(exp_a + Duration::from_millis(10), &mut dev, &mut sockets);
        assert!(parse_eth_tcp(&dev.drain_tx()).is_empty());
        assert_eq!(sockets.get::<tcp::Socket>(th).state(), tcp::State::Closed);
    }
}

#[test]
fn overlapping_leases_renew_update_withdraw_repromote_and_bounds() {
    let sid = server_duid(1);
    let mut dev = TestDevice::new(Medium::Ethernet);
    let iface = make_eth_iface(&mut dev, true, false);
    let mut sockets = SocketSet::new();
    let mut sock = dhcpv6::Socket::new();
    sock.set_mode(Mode::Stateful);
    let h = sockets.add(1, sock);
    let ia_with = |t1, t2, addrs: &[Dhcpv6IaAddr]| {
        Some(Dhcpv6IaNa::with_addrs(
            client_iaid(),
            t1,
            t2,
            addrs,
            Dhcpv6StatusCode::Success,
        ))
    };
    let mut env = (dev, iface, sockets);
    let renew = |e: &mut (TestDevice, Interface, SocketSet),
                 t: i64,
                 expected: &[Ipv6Address],
                 rep_ia: Option<Dhcpv6IaNa>,
                 status: Option<Dhcpv6StatusCode>| {
        e.1.poll(millis(t), &mut e.0, &mut e.2);
        let ren = parse_dhcpv6_tx(&e.0.drain_tx())[0].3;
        let sent: Vec<_> = ren.ia_nas_slice()[0]
            .addrs_slice()
            .iter()
            .map(|a| a.addr)
            .collect();
        assert_eq!(sent, expected);
        let mut rep = server_msg(
            Dhcpv6MessageType::Reply,
            ren.transaction_id,
            sid,
            rep_ia,
            &[DNS_1],
        );
        rep.status = status;
        e.0.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
        e.1.poll(millis(t + 10), &mut e.0, &mut e.2);
        e.0.drain_tx()
    };

    // 1. Bind LEASE_A, overlap cutover to LEASE_B with LEASE_A deprecated (valid=60 -> 70_030ms).
    solicit_to_dad(
        &mut env.0,
        &mut env.1,
        &mut env.2,
        secs(0),
        sid,
        ia_na_lease(LEASE_A, 10, 25, 40, 40),
    );
    env.1.poll(millis(1_020), &mut env.0, &mut env.2);
    let _ = env.2.get_mut::<dhcpv6::Socket>(h).poll();

    let tx = renew(
        &mut env,
        10_020,
        &[LEASE_A],
        ia_with(
            10,
            25,
            &[ia_addr(LEASE_A, 0, 60), ia_addr(LEASE_B, 300, 600)],
        ),
        None,
    );
    assert!(has_dad_ns_for(&tx, LEASE_B));
    env.1.poll(millis(11_030), &mut env.0, &mut env.2);
    let _ = env.2.get_mut::<dhcpv6::Socket>(h).poll();

    // 2. Renew carries [LEASE_B, LEASE_A]; refreshing retained LEASE_A with equal nonzero pref=120
    //    (wire-first) keeps LEASE_B primary via keep_addr tie-break, extends LEASE_A to 140_040ms,
    //    and keeps LEASE_A deprecated ahead of preferred LEASE_B; valid=0 then withdraws LEASE_A.
    renew(
        &mut env,
        20_030,
        &[LEASE_B, LEASE_A],
        ia_with(
            60,
            90,
            &[ia_addr(LEASE_A, 120, 120), ia_addr(LEASE_B, 120, 600)],
        ),
        None,
    );
    assert!(env.1.has_ip_addr(LEASE_A) && env.1.is_ipv6_addr_deprecated(LEASE_A));
    assert!(env.1.has_ip_addr(LEASE_B) && !env.1.is_ipv6_addr_deprecated(LEASE_B));
    assert_eq!(env.1.get_source_address_ipv6(&GLOBAL_DST), LEASE_B);
    assert_eq!(
        env.1.poll_maintenance_at(millis(20_040), &env.2),
        Some(millis(140_040))
    );

    renew(
        &mut env,
        80_040,
        &[LEASE_B, LEASE_A],
        ia_with(
            10,
            25,
            &[ia_addr(LEASE_B, 300, 600), ia_addr(LEASE_A, 0, 0)],
        ),
        None,
    );
    assert!(!env.1.has_ip_addr(LEASE_A) && env.1.has_ip_addr(LEASE_B));

    // 3. Cut over LEASE_B -> LEASE_C (LEASE_B retained), then re-promote LEASE_B without re-DAD.
    renew(
        &mut env,
        90_050,
        &[LEASE_B],
        Some(ia_na_lease(LEASE_C, 10, 25, 300, 600)),
        None,
    );
    env.1.poll(millis(91_060), &mut env.0, &mut env.2);
    let _ = env.2.get_mut::<dhcpv6::Socket>(h).poll();

    let tx = renew(
        &mut env,
        100_060,
        &[LEASE_C, LEASE_B],
        ia_with(
            10,
            25,
            &[ia_addr(LEASE_C, 0, 50), ia_addr(LEASE_B, 300, 600)],
        ),
        None,
    );
    assert!(!has_dad_ns_for(&tx, LEASE_B));
    assert!(env.1.has_ip_addr(LEASE_B) && !env.1.is_ipv6_addr_deprecated(LEASE_B));
    assert!(env.1.has_ip_addr(LEASE_C) && env.1.is_ipv6_addr_deprecated(LEASE_C));
    assert_eq!(env.1.get_source_address_ipv6(&GLOBAL_DST), LEASE_B);

    // 4. Cut over LEASE_B -> LEASE_D, fill remaining 5 Ipv6Dad slots to the 8-slot cap, then renew
    //    to LEASE_E: evicts soonest-expiring LEASE_C to admit LEASE_E without starving others.
    renew(
        &mut env,
        110_070,
        &[LEASE_B, LEASE_C],
        Some(ia_na_lease(LEASE_D, 10, 25, 300, 600)),
        None,
    );
    env.1.poll(millis(111_080), &mut env.0, &mut env.2);
    let _ = env.2.get_mut::<dhcpv6::Socket>(h).poll();

    let others: [Ipv6Address; 5] =
        core::array::from_fn(|i| Ipv6Address::new(0x2001, 0xdb8, 0xaa, 0, 0, 0, 0, (i + 1) as u16));
    for addr in others {
        assert!(env.1.add_autoconf_ipv6_cidr(Ipv6Cidr::new(addr, 64)));
    }
    env.1.poll(millis(111_100), &mut env.0, &mut env.2);
    let _ = env.0.drain_tx();
    env.1.poll(millis(112_100), &mut env.0, &mut env.2);

    let tx = renew(
        &mut env,
        120_080,
        &[LEASE_D, LEASE_B, LEASE_C],
        Some(ia_na_lease(LEASE_E, 10, 25, 300, 600)),
        None,
    );
    assert!(has_dad_ns_for(&tx, LEASE_E));
    assert!(
        !env.1.has_ip_addr(LEASE_C) && env.1.has_ip_addr(LEASE_B) && env.1.has_ip_addr(LEASE_D)
    );
    env.1.poll(millis(121_090), &mut env.0, &mut env.2);
    let _ = env.2.get_mut::<dhcpv6::Socket>(h).poll();
    assert!(env.1.has_ip_addr(LEASE_E) && !env.1.is_ipv6_addr_deprecated(LEASE_E));
    assert!(env.1.has_ip_addr(LEASE_D) && env.1.is_ipv6_addr_deprecated(LEASE_D));
    assert!(env.1.has_ip_addr(LEASE_B) && env.1.is_ipv6_addr_deprecated(LEASE_B));
    assert_eq!(env.1.get_source_address_ipv6(&GLOBAL_DST), LEASE_E);

    // 5. NotOnLink withdraws primary LEASE_E and all retained DHCPv6 leases, preserving others.
    renew(
        &mut env,
        130_090,
        &[LEASE_E, LEASE_B, LEASE_D],
        None,
        Some(Dhcpv6StatusCode::NotOnLink),
    );
    assert!(
        !env.1.has_ip_addr(LEASE_E) && !env.1.has_ip_addr(LEASE_D) && !env.1.has_ip_addr(LEASE_B)
    );
    assert_eq!(
        env.2.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Deconfigured)
    );
    for addr in others {
        assert!(env.1.has_ip_addr(addr));
    }
}

#[cfg(feature = "proto-ipv6-slaac")]
#[test]
fn retained_config_owner_update_republishes_and_preserves_stateless_dns() {
    let (sid_1, sid_2) = (server_duid(1), server_duid(2));
    let dns_3 = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x55);
    let retiring = |exp| {
        Some(dhcpv6::LeaseTimes {
            renew_at: None,
            rebind_at: None,
            expires_at: Some(exp),
        })
    };
    let setup = |with_stateless_dns: bool| {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = make_eth_iface(&mut dev, true, true);
        let mut sockets = SocketSet::new();
        let h = sockets.add(1, dhcpv6::Socket::new());

        iface.poll(secs(0), &mut dev, &mut sockets);
        let _ = dev.drain_tx();
        push_ra(&mut dev, NdiscRouterFlags::MANAGED, 1_800);
        solicit_to_dad(
            &mut dev,
            &mut iface,
            &mut sockets,
            millis(100),
            sid_1,
            ia_na_lease(LEASE_A, 30, 50, 120, 120),
        );
        iface.poll(millis(1_120), &mut dev, &mut sockets);
        assert!(iface.has_ip_addr(LEASE_A));
        let _ = sockets.get_mut::<dhcpv6::Socket>(h).poll();

        push_ra(&mut dev, NdiscRouterFlags::OTHER, 1_800);
        iface.poll(secs(2), &mut dev, &mut sockets);
        let inf = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
        assert_eq!(inf.msg_type, Dhcpv6MessageType::InformationRequest);
        if with_stateless_dns {
            let mut rep = server_msg(
                Dhcpv6MessageType::Reply,
                inf.transaction_id,
                sid_1,
                None,
                &[DNS_2],
            );
            rep.info_refresh_time = Some(600);
            dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
            iface.poll(millis(2_010), &mut dev, &mut sockets);
            assert_eq!(sockets.get::<dhcpv6::Socket>(h).lease_times(), None);
            assert_eq!(
                sockets.get_mut::<dhcpv6::Socket>(h).poll(),
                Some(Dhcpv6Event::Configured(Dhcpv6Config {
                    address: None,
                    dns_servers: vec![DNS_2],
                    server_id: sid_1,
                }))
            );
        } else {
            assert_eq!(
                sockets.get::<dhcpv6::Socket>(h).lease_times(),
                retiring(millis(120_120))
            );
            assert_eq!(
                sockets.get::<dhcpv6::Socket>(h).acquired_at(),
                Some(millis(120))
            );
            assert_eq!(
                sockets.get_mut::<dhcpv6::Socket>(h).poll(),
                Some(Dhcpv6Event::Configured(Dhcpv6Config {
                    address: Some(Ipv6Cidr::new(LEASE_A, 128)),
                    dns_servers: vec![DNS_2],
                    server_id: sid_1,
                }))
            );
        }

        push_ra(&mut dev, NdiscRouterFlags::MANAGED, 1_800);
        iface.poll(secs(3), &mut dev, &mut sockets);
        let sol = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
        let mut adv = server_msg(
            Dhcpv6MessageType::Advertise,
            sol.transaction_id,
            sid_2,
            Some(ia_na_lease(LEASE_B, 30, 50, 300, 600)),
            &[dns_3],
        );
        adv.preference = Some(255);
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &adv, false));
        iface.poll(millis(3_010), &mut dev, &mut sockets);
        let req = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
        assert_eq!(req.msg_type, Dhcpv6MessageType::Request);
        (dev, iface, sockets, h, req.transaction_id)
    };
    let reply_extend_a_offer_b = |xid| {
        server_msg(
            Dhcpv6MessageType::Reply,
            xid,
            sid_2,
            Some(Dhcpv6IaNa::with_addrs(
                client_iaid(),
                150,
                240,
                &[ia_addr(LEASE_A, 0, 300), ia_addr(LEASE_B, 300, 600)],
                Dhcpv6StatusCode::Success,
            )),
            &[dns_3],
        )
    };
    let fail_dad_b = |dev: &mut TestDevice, iface: &mut Interface, sockets: &mut SocketSet| {
        let na = Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
            flags: NdiscNeighborFlags::OVERRIDE,
            target_addr: LEASE_B,
            lladdr: Some(PEER_MAC.into()),
        });
        dev.push_rx(eth_wrap(
            PEER_MAC,
            ALL_NODES_MAC,
            EthernetProtocol::Ipv6,
            &build_icmpv6(LEASE_B, IPV6_LINK_LOCAL_ALL_NODES, 255, na),
        ));
        iface.poll(millis(3_100), dev, sockets);
        let dec = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
        assert_eq!(dec.msg_type, Dhcpv6MessageType::Decline);
        let dec_rep = server_msg(
            Dhcpv6MessageType::Reply,
            dec.transaction_id,
            sid_2,
            None,
            &[],
        );
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &dec_rep, false));
        iface.poll(millis(3_110), dev, sockets);
        assert_eq!(
            parse_dhcpv6_tx(&dev.drain_tx())[0].3.msg_type,
            Dhcpv6MessageType::Solicit
        );
    };

    // 1. No stateless reply arrived: LEASE_A still owns config. Extending LEASE_A to 303_020ms
    //    while offering LEASE_B republishes the new DNS and expiry immediately and keeps
    //    lease_times() visible past the old 120s deadline even after LEASE_B fails DAD.
    {
        let (mut dev, mut iface, mut sockets, h, req_xid) = setup(false);
        let rep = reply_extend_a_offer_b(req_xid);
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
        iface.poll(millis(3_020), &mut dev, &mut sockets);
        assert!(has_dad_ns_for(&dev.drain_tx(), LEASE_B));
        assert!(iface.has_ip_addr(LEASE_A) && iface.is_ipv6_addr_deprecated(LEASE_A));
        assert_eq!(iface.ipv6_dad_state(LEASE_B), Ipv6DadState::Tentative);
        assert_eq!(
            sockets.get::<dhcpv6::Socket>(h).lease_times(),
            retiring(millis(303_020))
        );
        assert_eq!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Configured(Dhcpv6Config {
                address: Some(Ipv6Cidr::new(LEASE_A, 128)),
                dns_servers: vec![dns_3],
                server_id: sid_2,
            }))
        );

        fail_dad_b(&mut dev, &mut iface, &mut sockets);
        for probe in [millis(122_000), millis(302_000)] {
            iface.poll(probe, &mut dev, &mut sockets);
            let _ = dev.drain_tx();
            assert!(iface.has_ip_addr(LEASE_A));
            assert_eq!(
                sockets.get::<dhcpv6::Socket>(h).lease_times(),
                retiring(millis(303_020))
            );
            assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);
        }

        dev.tx_capacity = Some(0);
        assert_eq!(
            iface.poll(millis(303_020), &mut dev, &mut sockets),
            PollResult::SocketStateChanged
        );
        assert!(!iface.has_ip_addr(LEASE_A));
        assert_eq!(sockets.get::<dhcpv6::Socket>(h).lease_times(), None);
        assert_eq!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Deconfigured)
        );
    }

    // 2. Newer stateless DNS arrived before switching back to M=1: extending retained LEASE_A
    //    while LEASE_B fails DAD preserves stateless DNS and keeps lease_times() None.
    {
        let (mut dev, mut iface, mut sockets, h, req_xid) = setup(true);
        let rep = reply_extend_a_offer_b(req_xid);
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
        iface.poll(millis(3_020), &mut dev, &mut sockets);
        assert!(has_dad_ns_for(&dev.drain_tx(), LEASE_B));
        assert_eq!(sockets.get::<dhcpv6::Socket>(h).lease_times(), None);
        assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);

        fail_dad_b(&mut dev, &mut iface, &mut sockets);
        iface.poll(millis(302_000), &mut dev, &mut sockets);
        let _ = dev.drain_tx();
        assert!(iface.has_ip_addr(LEASE_A));
        assert_eq!(sockets.get::<dhcpv6::Socket>(h).lease_times(), None);
        assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);

        iface.poll(millis(303_020), &mut dev, &mut sockets);
        let _ = dev.drain_tx();
        assert!(!iface.has_ip_addr(LEASE_A));
        assert_eq!(sockets.get::<dhcpv6::Socket>(h).lease_times(), None);
        assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);
        assert_eq!(
            iface.poll_maintenance_at(millis(303_020), &sockets),
            Some(millis(602_010))
        );

        dev.tx_capacity = Some(0);
        assert_eq!(
            iface.poll(millis(602_010), &mut dev, &mut sockets),
            PollResult::SocketStateChanged
        );
        assert_eq!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Deconfigured)
        );
    }

    // 3. Same-poll race: Reply extending config-owning LEASE_A followed by RA(O=1) in one poll
    //    still exposes LEASE_A's updated expiry alongside the pending Configured event.
    {
        let (mut dev, mut iface, mut sockets, h, req_xid) = setup(false);
        let rep = reply_extend_a_offer_b(req_xid);
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
        push_ra(&mut dev, NdiscRouterFlags::OTHER, 1_800);
        iface.poll(millis(3_020), &mut dev, &mut sockets);
        let tx = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(tx.len(), 1);
        assert_eq!(tx[0].3.msg_type, Dhcpv6MessageType::InformationRequest);
        assert!(iface.has_ip_addr(LEASE_A));
        assert_eq!(iface.ipv6_dad_state(LEASE_B), Ipv6DadState::Unconfigured);
        assert_eq!(
            sockets.get::<dhcpv6::Socket>(h).lease_times(),
            retiring(millis(303_020))
        );
        assert_eq!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Configured(Dhcpv6Config {
                address: Some(Ipv6Cidr::new(LEASE_A, 128)),
                dns_servers: vec![dns_3],
                server_id: sid_2,
            }))
        );
    }

    // 4. Clearing RA flags (M=0, O=0) while LEASE_A is the retained config owner (both from
    //    VerifyingDad and from Soliciting) drops tentative LEASE_B without prematurely
    //    deconfiguring LEASE_A, preserves owns_config if M=1 returns, and deconfigures at expiry;
    //    when stateless DNS owns config instead, M=0, O=0 still deconfigures immediately.
    for with_stateless_dns in [false, true] {
        let (mut dev, mut iface, mut sockets, h, req_xid) = setup(with_stateless_dns);
        let rep = reply_extend_a_offer_b(req_xid);
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
        iface.poll(millis(3_020), &mut dev, &mut sockets);
        let _ = dev.drain_tx();
        let _ = sockets.get_mut::<dhcpv6::Socket>(h).poll();

        // VerifyingDad -> M=0, O=0 (Idle).
        push_ra(&mut dev, NdiscRouterFlags::empty(), 0);
        iface.poll(millis(3_100), &mut dev, &mut sockets);
        assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());
        assert!(iface.has_ip_addr(LEASE_A));
        assert_eq!(iface.ipv6_dad_state(LEASE_B), Ipv6DadState::Unconfigured);
        if with_stateless_dns {
            assert_eq!(sockets.get::<dhcpv6::Socket>(h).lease_times(), None);
            assert_eq!(
                sockets.get_mut::<dhcpv6::Socket>(h).poll(),
                Some(Dhcpv6Event::Deconfigured)
            );
            continue;
        }
        assert_eq!(
            sockets.get::<dhcpv6::Socket>(h).lease_times(),
            retiring(millis(303_020))
        );
        assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);
        assert_eq!(
            iface.poll_at(millis(3_100), &sockets),
            Some(millis(303_020))
        );
        assert_eq!(
            iface.poll_maintenance_at(millis(3_100), &sockets),
            Some(millis(303_020))
        );

        // M=1 returning resumes Solicit with owns_config intact; M=0, O=0 from Soliciting
        // returns to Idle and still keeps LEASE_A configured until its 303_020ms expiry.
        push_ra(&mut dev, NdiscRouterFlags::MANAGED, 1_800);
        iface.poll(millis(4_000), &mut dev, &mut sockets);
        assert_eq!(
            parse_dhcpv6_tx(&dev.drain_tx())[0].3.msg_type,
            Dhcpv6MessageType::Solicit
        );
        push_ra(&mut dev, NdiscRouterFlags::empty(), 0);
        iface.poll(millis(4_100), &mut dev, &mut sockets);
        assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());
        assert_eq!(
            sockets.get::<dhcpv6::Socket>(h).lease_times(),
            retiring(millis(303_020))
        );
        assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);

        dev.tx_capacity = Some(0);
        assert_eq!(
            iface.poll(millis(303_020), &mut dev, &mut sockets),
            PollResult::SocketStateChanged
        );
        assert!(!iface.has_ip_addr(LEASE_A));
        assert_eq!(sockets.get::<dhcpv6::Socket>(h).lease_times(), None);
        assert_eq!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Deconfigured)
        );
        assert_eq!(iface.poll_at(millis(303_020), &sockets), None);
        assert_eq!(iface.poll_maintenance_at(millis(303_020), &sockets), None);
    }
}

#[test]
fn multiple_new_addresses_dad_renew_preference_and_single_decline() {
    let sid = server_duid(1);
    let request_multi_reply = |dev: &mut TestDevice,
                               iface: &mut Interface,
                               sockets: &mut SocketSet,
                               ia_na: Dhcpv6IaNa|
     -> Vec<Vec<u8>> {
        iface.poll(secs(0), dev, sockets);
        let sol = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
        let mut adv = server_msg(
            Dhcpv6MessageType::Advertise,
            sol.transaction_id,
            sid,
            Some(ia_na_lease(LEASE_A, 0, 0, 100, 600)),
            &[DNS_1],
        );
        adv.preference = Some(255);
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &adv, false));
        iface.poll(millis(10), dev, sockets);
        let req = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
        assert_eq!(req.msg_type, Dhcpv6MessageType::Request);
        let rep = server_msg(
            Dhcpv6MessageType::Reply,
            req.transaction_id,
            sid,
            Some(ia_na),
            &[DNS_2],
        );
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
        iface.poll(millis(20), dev, sockets);
        dev.drain_tx()
    };

    // 1. Reply granting two new valid addresses with T1=T2=0: both undergo DAD, both bind,
    //    source preference selects higher-preferred LEASE_B while keeping LEASE_A deprecated,
    //    per-IA T1/T2 derive from shortest positive preferred (100s -> 50s/80s), and both
    //    appear in Renew and Rebind.
    {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = make_eth_iface(&mut dev, true, false);
        let mut sockets = SocketSet::new();
        let mut sock = dhcpv6::Socket::new();
        sock.set_mode(Mode::Stateful);
        let h = sockets.add(1, sock);

        let ia = Dhcpv6IaNa::with_addrs(
            client_iaid(),
            0,
            0,
            &[ia_addr(LEASE_A, 100, 600), ia_addr(LEASE_B, 300, 600)],
            Dhcpv6StatusCode::Success,
        );
        let tx = request_multi_reply(&mut dev, &mut iface, &mut sockets, ia);
        assert!(has_dad_ns_for(&tx, LEASE_A) && has_dad_ns_for(&tx, LEASE_B));
        assert_eq!(iface.ipv6_dad_state(LEASE_A), Ipv6DadState::Tentative);
        assert_eq!(iface.ipv6_dad_state(LEASE_B), Ipv6DadState::Tentative);
        assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);

        iface.poll(millis(1_020), &mut dev, &mut sockets);
        assert!(iface.has_ip_addr(LEASE_B) && !iface.is_ipv6_addr_deprecated(LEASE_B));
        assert!(iface.has_ip_addr(LEASE_A) && iface.is_ipv6_addr_deprecated(LEASE_A));
        assert_eq!(iface.get_source_address_ipv6(&GLOBAL_DST), LEASE_B);
        assert_eq!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Configured(Dhcpv6Config {
                address: Some(Ipv6Cidr::new(LEASE_B, 128)),
                dns_servers: vec![DNS_2],
                server_id: sid,
            }))
        );
        assert_eq!(
            sockets.get::<dhcpv6::Socket>(h).lease_times(),
            Some(dhcpv6::LeaseTimes {
                renew_at: Some(millis(50_020)),
                rebind_at: Some(millis(80_020)),
                expires_at: Some(millis(600_020)),
            })
        );

        iface.poll(millis(50_020), &mut dev, &mut sockets);
        let ren = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(ren.len(), 1);
        assert_eq!(
            (ren[0].3.msg_type, ren[0].3.server_id),
            (Dhcpv6MessageType::Renew, Some(sid))
        );
        assert_eq!(
            ren[0].3.ia_nas_slice()[0]
                .addrs_slice()
                .iter()
                .map(|a| a.addr)
                .collect::<Vec<_>>(),
            vec![LEASE_B, LEASE_A]
        );

        iface.poll(millis(80_020), &mut dev, &mut sockets);
        let reb = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(reb.len(), 1);
        assert_eq!(
            (reb[0].3.msg_type, reb[0].3.server_id),
            (Dhcpv6MessageType::Rebind, None)
        );
        assert_eq!(
            reb[0].3.ia_nas_slice()[0]
                .addrs_slice()
                .iter()
                .map(|a| a.addr)
                .collect::<Vec<_>>(),
            vec![LEASE_B, LEASE_A]
        );
    }

    // 2. If higher-preferred LEASE_B fails DAD while LEASE_A is tentative, only LEASE_B is
    //    declined; LEASE_A binds as preferred without restarting Solicit.
    {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = make_eth_iface(&mut dev, true, false);
        let mut sockets = SocketSet::new();
        let mut sock = dhcpv6::Socket::new();
        sock.set_mode(Mode::Stateful);
        let h = sockets.add(1, sock);

        let ia = Dhcpv6IaNa::with_addrs(
            client_iaid(),
            0,
            0,
            &[ia_addr(LEASE_B, 300, 600), ia_addr(LEASE_A, 100, 600)],
            Dhcpv6StatusCode::Success,
        );
        let _ = request_multi_reply(&mut dev, &mut iface, &mut sockets, ia);

        let na = Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
            flags: NdiscNeighborFlags::OVERRIDE,
            target_addr: LEASE_B,
            lladdr: Some(PEER_MAC.into()),
        });
        dev.push_rx(eth_wrap(
            PEER_MAC,
            ALL_NODES_MAC,
            EthernetProtocol::Ipv6,
            &build_icmpv6(LEASE_B, IPV6_LINK_LOCAL_ALL_NODES, 255, na),
        ));
        iface.poll(millis(200), &mut dev, &mut sockets);
        let dec = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(dec.len(), 1);
        assert_eq!(dec[0].3.msg_type, Dhcpv6MessageType::Decline);
        assert_eq!(
            dec[0].3.ia_nas_slice()[0]
                .addrs_slice()
                .iter()
                .map(|a| a.addr)
                .collect::<Vec<_>>(),
            vec![LEASE_B]
        );
        assert_eq!(iface.ipv6_dad_state(LEASE_B), Ipv6DadState::Unconfigured);
        assert_eq!(iface.ipv6_dad_state(LEASE_A), Ipv6DadState::Tentative);

        let dec_rep = server_msg(
            Dhcpv6MessageType::Reply,
            dec[0].3.transaction_id,
            sid,
            None,
            &[],
        );
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &dec_rep, false));
        iface.poll(millis(210), &mut dev, &mut sockets);
        assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());

        iface.poll(millis(1_020), &mut dev, &mut sockets);
        assert!(iface.has_ip_addr(LEASE_A) && !iface.is_ipv6_addr_deprecated(LEASE_A));
        assert!(!iface.has_ip_addr(LEASE_B));
        assert_eq!(iface.get_source_address_ipv6(&GLOBAL_DST), LEASE_A);
        assert_eq!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Configured(Dhcpv6Config {
                address: Some(Ipv6Cidr::new(LEASE_A, 128)),
                dns_servers: vec![DNS_2],
                server_id: sid,
            }))
        );
        assert_eq!(
            sockets.get::<dhcpv6::Socket>(h).lease_times(),
            Some(dhcpv6::LeaseTimes {
                renew_at: Some(millis(50_020)),
                rebind_at: Some(millis(80_020)),
                expires_at: Some(millis(600_020)),
            })
        );
    }

    // 3. More than MAX_IA_LEASES (3) new addresses admit the top 3 by preference, and a
    //    same-IA_NA withdrawal of an untracked address excludes it without blocking others.
    {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = make_eth_iface(&mut dev, true, false);
        let mut sockets = SocketSet::new();
        let mut sock = dhcpv6::Socket::new();
        sock.set_mode(Mode::Stateful);
        let h = sockets.add(1, sock);

        let ia = Dhcpv6IaNa::with_addrs(
            client_iaid(),
            100,
            200,
            &[
                ia_addr(LEASE_A, 50, 600),
                ia_addr(LEASE_B, 200, 600),
                ia_addr(LEASE_C, 100, 600),
                ia_addr(LEASE_D, 300, 600),
            ],
            Dhcpv6StatusCode::Success,
        );
        let tx = request_multi_reply(&mut dev, &mut iface, &mut sockets, ia);
        assert!(
            has_dad_ns_for(&tx, LEASE_D)
                && has_dad_ns_for(&tx, LEASE_B)
                && has_dad_ns_for(&tx, LEASE_C)
        );
        assert_eq!(iface.ipv6_dad_state(LEASE_A), Ipv6DadState::Unconfigured);

        iface.poll(millis(1_020), &mut dev, &mut sockets);
        assert!(iface.has_ip_addr(LEASE_D) && !iface.is_ipv6_addr_deprecated(LEASE_D));
        assert!(iface.has_ip_addr(LEASE_B) && iface.is_ipv6_addr_deprecated(LEASE_B));
        assert!(iface.has_ip_addr(LEASE_C) && iface.is_ipv6_addr_deprecated(LEASE_C));
        assert!(!iface.has_ip_addr(LEASE_A));
        assert_eq!(iface.get_source_address_ipv6(&GLOBAL_DST), LEASE_D);
        assert_eq!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Configured(Dhcpv6Config {
                address: Some(Ipv6Cidr::new(LEASE_D, 128)),
                dns_servers: vec![DNS_2],
                server_id: sid,
            }))
        );
    }
    {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = make_eth_iface(&mut dev, true, false);
        let mut sockets = SocketSet::new();
        let mut sock = dhcpv6::Socket::new();
        sock.set_mode(Mode::Stateful);
        sockets.add(1, sock);

        let ia = Dhcpv6IaNa::with_addrs(
            client_iaid(),
            100,
            200,
            &[
                ia_addr(LEASE_A, 400, 600),
                ia_addr(LEASE_B, 300, 600),
                ia_addr(LEASE_C, 200, 600),
                ia_addr(LEASE_A, 0, 0),
            ],
            Dhcpv6StatusCode::Success,
        );
        let tx = request_multi_reply(&mut dev, &mut iface, &mut sockets, ia);
        assert!(!has_dad_ns_for(&tx, LEASE_A));
        assert!(has_dad_ns_for(&tx, LEASE_B) && has_dad_ns_for(&tx, LEASE_C));
        assert_eq!(iface.ipv6_dad_state(LEASE_A), Ipv6DadState::Unconfigured);
    }

    // 4. When both tentative addresses conflict in the same poll, a single Decline carries
    //    both addresses and Solicit restarts only after Decline completes.
    {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = make_eth_iface(&mut dev, true, false);
        let mut sockets = SocketSet::new();
        let mut sock = dhcpv6::Socket::new();
        sock.set_mode(Mode::Stateful);
        sockets.add(1, sock);

        let ia = Dhcpv6IaNa::with_addrs(
            client_iaid(),
            0,
            0,
            &[ia_addr(LEASE_B, 300, 600), ia_addr(LEASE_A, 100, 600)],
            Dhcpv6StatusCode::Success,
        );
        let _ = request_multi_reply(&mut dev, &mut iface, &mut sockets, ia);

        for target_addr in [LEASE_B, LEASE_A] {
            let na = Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
                flags: NdiscNeighborFlags::OVERRIDE,
                target_addr,
                lladdr: Some(PEER_MAC.into()),
            });
            dev.push_rx(eth_wrap(
                PEER_MAC,
                ALL_NODES_MAC,
                EthernetProtocol::Ipv6,
                &build_icmpv6(target_addr, IPV6_LINK_LOCAL_ALL_NODES, 255, na),
            ));
        }
        iface.poll(millis(200), &mut dev, &mut sockets);
        let dec = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(dec.len(), 1);
        assert_eq!(dec[0].3.msg_type, Dhcpv6MessageType::Decline);
        assert_eq!(
            dec[0].3.ia_nas_slice()[0]
                .addrs_slice()
                .iter()
                .map(|a| a.addr)
                .collect::<Vec<_>>(),
            vec![LEASE_B, LEASE_A]
        );
        assert_eq!(iface.ipv6_dad_state(LEASE_B), Ipv6DadState::Unconfigured);
        assert_eq!(iface.ipv6_dad_state(LEASE_A), Ipv6DadState::Unconfigured);

        let dec_rep = server_msg(
            Dhcpv6MessageType::Reply,
            dec[0].3.transaction_id,
            sid,
            None,
            &[],
        );
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &dec_rep, false));
        iface.poll(millis(210), &mut dev, &mut sockets);
        let sols = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(sols.len(), 1);
        assert_eq!(sols[0].3.msg_type, Dhcpv6MessageType::Solicit);
    }
}

#[test]
fn primary_expiry_during_rebind_switches_owner_and_continues_rebind() {
    let (sid_1, sid_2) = (server_duid(1), server_duid(2));

    for reply_before_last_expiry in [false, true] {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = make_eth_iface(&mut dev, true, false);
        let mut sockets = SocketSet::new();
        let mut sock = dhcpv6::Socket::new();
        sock.set_mode(Mode::Stateful);
        let h = sockets.add(1, sock);

        solicit_to_dad(
            &mut dev,
            &mut iface,
            &mut sockets,
            secs(0),
            sid_1,
            ia_na_lease(LEASE_A, 10, 20, 30, 40),
        );
        iface.poll(millis(1_020), &mut dev, &mut sockets);
        let _ = sockets.get_mut::<dhcpv6::Socket>(h).poll();

        // Renewal reply at 10_030ms grants two leases: LEASE_B (40s valid -> 50_030ms) and
        // LEASE_A (pref=0, 520s valid -> 530_030ms, leaving 480s after LEASE_B expires).
        iface.poll(millis(10_020), &mut dev, &mut sockets);
        let ren1 = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
        let rep = server_msg(
            Dhcpv6MessageType::Reply,
            ren1.transaction_id,
            sid_1,
            Some(Dhcpv6IaNa::with_addrs(
                client_iaid(),
                10,
                20,
                &[ia_addr(LEASE_B, 40, 40), ia_addr(LEASE_A, 0, 520)],
                Dhcpv6StatusCode::Success,
            )),
            &[DNS_2],
        );
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
        iface.poll(millis(10_030), &mut dev, &mut sockets);
        let _ = dev.drain_tx();
        let _ = sockets.get_mut::<dhcpv6::Socket>(h).poll();

        iface.poll(millis(11_030), &mut dev, &mut sockets);
        assert!(iface.has_ip_addr(LEASE_B) && iface.has_ip_addr(LEASE_A));
        assert_eq!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Configured(Dhcpv6Config {
                address: Some(Ipv6Cidr::new(LEASE_B, 128)),
                dns_servers: vec![DNS_2],
                server_id: sid_1,
            }))
        );

        // Unanswered Renew at T1 (20_030ms) -> Rebind at T2 (30_030ms) carrying [LEASE_B, LEASE_A].
        iface.poll(millis(20_030), &mut dev, &mut sockets);
        assert_eq!(
            parse_dhcpv6_tx(&dev.drain_tx())[0].3.msg_type,
            Dhcpv6MessageType::Renew
        );
        iface.poll(millis(30_030), &mut dev, &mut sockets);
        let reb0 = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(reb0.len(), 1);
        assert_eq!(
            (reb0[0].3.msg_type, reb0[0].3.server_id),
            (Dhcpv6MessageType::Rebind, None)
        );
        let rebind_xid = reb0[0].3.transaction_id;
        assert_eq!(
            reb0[0].3.ia_nas_slice()[0]
                .addrs_slice()
                .iter()
                .map(|a| a.addr)
                .collect::<Vec<_>>(),
            vec![LEASE_B, LEASE_A]
        );

        // Advance to LEASE_B expiry (50_030ms): LEASE_B withdraws individually, LEASE_A takes
        // config ownership (preserving DNS_2, zero Deconfigured), and Rebind continues!
        let mut now = millis(30_030);
        loop {
            let next = iface.poll_at(now, &sockets).unwrap();
            if next >= millis(50_030) {
                break;
            }
            now = next;
            iface.poll(now, &mut dev, &mut sockets);
            for (_, _, _, m) in parse_dhcpv6_tx(&dev.drain_tx()) {
                assert_eq!(
                    (m.msg_type, m.transaction_id),
                    (Dhcpv6MessageType::Rebind, rebind_xid)
                );
            }
        }

        iface.poll(millis(50_030), &mut dev, &mut sockets);
        assert!(!iface.has_ip_addr(LEASE_B) && iface.has_ip_addr(LEASE_A));
        assert_eq!(iface.ipv6_dad_state(LEASE_B), Ipv6DadState::Unconfigured);
        assert_eq!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Configured(Dhcpv6Config {
                address: Some(Ipv6Cidr::new(LEASE_A, 128)),
                dns_servers: vec![DNS_2],
                server_id: sid_1,
            }))
        );
        assert_eq!(
            sockets.get::<dhcpv6::Socket>(h).lease_times(),
            Some(dhcpv6::LeaseTimes {
                renew_at: Some(millis(20_030)),
                rebind_at: Some(millis(30_030)),
                expires_at: Some(millis(530_030)),
            })
        );
        for (_, _, _, m) in parse_dhcpv6_tx(&dev.drain_tx()) {
            assert_eq!(m.msg_type, Dhcpv6MessageType::Rebind);
            assert_eq!(m.transaction_id, rebind_xid);
            assert_eq!(m.server_id, None);
            assert_eq!(
                m.ia_nas_slice()[0]
                    .addrs_slice()
                    .iter()
                    .map(|a| a.addr)
                    .collect::<Vec<_>>(),
                vec![LEASE_A]
            );
        }

        // Next Rebind retry carries only surviving LEASE_A (never Solicit).
        now = iface.poll_at(millis(50_030), &sockets).unwrap();
        assert!(now < millis(530_030));
        iface.poll(now, &mut dev, &mut sockets);
        let reb_after = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(reb_after.len(), 1);
        assert_eq!(
            (
                reb_after[0].3.msg_type,
                reb_after[0].3.transaction_id,
                reb_after[0].3.server_id
            ),
            (Dhcpv6MessageType::Rebind, rebind_xid, None)
        );
        assert_eq!(
            reb_after[0].3.ia_nas_slice()[0]
                .addrs_slice()
                .iter()
                .map(|a| a.addr)
                .collect::<Vec<_>>(),
            vec![LEASE_A]
        );
        assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);

        if reply_before_last_expiry {
            let reb_rep = server_msg(
                Dhcpv6MessageType::Reply,
                rebind_xid,
                sid_2,
                Some(ia_na_lease(LEASE_A, 60, 90, 300, 600)),
                &[DNS_1],
            );
            dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &reb_rep, false));
            iface.poll(now + Duration::from_millis(10), &mut dev, &mut sockets);
            assert!(iface.has_ip_addr(LEASE_A) && !iface.is_ipv6_addr_deprecated(LEASE_A));
            assert_eq!(
                sockets.get_mut::<dhcpv6::Socket>(h).poll(),
                Some(Dhcpv6Event::Configured(Dhcpv6Config {
                    address: Some(Ipv6Cidr::new(LEASE_A, 128)),
                    dns_servers: vec![DNS_1],
                    server_id: sid_2,
                }))
            );
        } else {
            // Unanswered Rebind keeps retrying until LEASE_A expires at 530_030ms.
            let mut saw_later_rebind = false;
            loop {
                let next = iface.poll_at(now, &sockets).unwrap();
                if next >= millis(530_030) {
                    assert_eq!(next, millis(530_030));
                    break;
                }
                now = next;
                iface.poll(now, &mut dev, &mut sockets);
                let tx = parse_dhcpv6_tx(&dev.drain_tx());
                assert_eq!(tx.len(), 1);
                assert_eq!(
                    (tx[0].3.msg_type, tx[0].3.transaction_id, tx[0].3.server_id),
                    (Dhcpv6MessageType::Rebind, rebind_xid, None)
                );
                assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);
                saw_later_rebind = true;
            }
            assert!(saw_later_rebind);

            iface.poll(millis(530_030), &mut dev, &mut sockets);
            assert!(!iface.has_ip_addr(LEASE_A));
            assert_eq!(
                sockets.get_mut::<dhcpv6::Socket>(h).poll(),
                Some(Dhcpv6Event::Deconfigured)
            );
            let sols = parse_dhcpv6_tx(&dev.drain_tx());
            assert_eq!(sols.len(), 1);
            assert_eq!(sols[0].3.msg_type, Dhcpv6MessageType::Solicit);
        }
    }
}

#[test]
fn partial_renewal_deprecated_update_preserves_preferred_owner() {
    let sid = server_duid(1);
    let mut dev = TestDevice::new(Medium::Ethernet);
    let mut iface = make_eth_iface(&mut dev, true, false);
    let mut sockets = SocketSet::new();
    let mut sock = dhcpv6::Socket::new();
    sock.set_mode(Mode::Stateful);
    let h = sockets.add(1, sock);

    // Acquire LEASE_A (pref=300, valid=600) and LEASE_B (pref=100, valid=200) in one Reply.
    iface.poll(secs(0), &mut dev, &mut sockets);
    let sol = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
    let mut adv = server_msg(
        Dhcpv6MessageType::Advertise,
        sol.transaction_id,
        sid,
        Some(ia_na_lease(LEASE_A, 10, 25, 300, 600)),
        &[DNS_1],
    );
    adv.preference = Some(255);
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &adv, false));
    iface.poll(millis(10), &mut dev, &mut sockets);
    let req = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
    let rep0 = server_msg(
        Dhcpv6MessageType::Reply,
        req.transaction_id,
        sid,
        Some(Dhcpv6IaNa::with_addrs(
            client_iaid(),
            10,
            25,
            &[ia_addr(LEASE_A, 300, 600), ia_addr(LEASE_B, 100, 200)],
            Dhcpv6StatusCode::Success,
        )),
        &[DNS_1],
    );
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep0, false));
    iface.poll(millis(20), &mut dev, &mut sockets);
    let _ = dev.drain_tx();
    iface.poll(millis(1_020), &mut dev, &mut sockets);
    assert_eq!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(Dhcpv6Config {
            address: Some(Ipv6Cidr::new(LEASE_A, 128)),
            dns_servers: vec![DNS_1],
            server_id: sid,
        }))
    );

    // Partial renewal at 10_020ms updates ONLY deprecated LEASE_B(pref=0, valid=500) with new
    // T1=60, T2=90, DNS_2 while omitting unexpired preferred LEASE_A: LEASE_A remains config owner
    // and preferred RFC 6724 source, while IA T1/T2/DNS and LEASE_B's extended validity apply.
    iface.poll(millis(10_020), &mut dev, &mut sockets);
    let ren1 = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
    assert_eq!(ren1.msg_type, Dhcpv6MessageType::Renew);
    let partial = server_msg(
        Dhcpv6MessageType::Reply,
        ren1.transaction_id,
        sid,
        Some(ia_na_lease(LEASE_B, 60, 90, 0, 500)),
        &[DNS_2],
    );
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &partial, false));
    iface.poll(millis(10_030), &mut dev, &mut sockets);
    assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());
    assert!(iface.has_ip_addr(LEASE_A) && !iface.is_ipv6_addr_deprecated(LEASE_A));
    assert!(iface.has_ip_addr(LEASE_B) && iface.is_ipv6_addr_deprecated(LEASE_B));
    assert_eq!(iface.get_source_address_ipv6(&GLOBAL_DST), LEASE_A);
    assert_eq!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(Dhcpv6Config {
            address: Some(Ipv6Cidr::new(LEASE_A, 128)),
            dns_servers: vec![DNS_2],
            server_id: sid,
        }))
    );
    assert_eq!(
        sockets.get::<dhcpv6::Socket>(h).lease_times(),
        Some(dhcpv6::LeaseTimes {
            renew_at: Some(millis(70_030)),
            rebind_at: Some(millis(100_030)),
            expires_at: Some(millis(600_020)),
        })
    );

    // Partial renewal with T1=0, T2=0 derives from omitted LEASE_A's remaining preferred lifetime
    // (300_020 - 70_040 = 229_980ms -> 0.5x = 114_990ms, 0.8x = 183_984ms), still keeping LEASE_A
    // owner and extending LEASE_B to 570_040ms.
    iface.poll(millis(70_030), &mut dev, &mut sockets);
    let ren2 = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
    assert_eq!(ren2.msg_type, Dhcpv6MessageType::Renew);
    let partial_zero = server_msg(
        Dhcpv6MessageType::Reply,
        ren2.transaction_id,
        sid,
        Some(ia_na_lease(LEASE_B, 0, 0, 0, 500)),
        &[DNS_2],
    );
    dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &partial_zero, false));
    iface.poll(millis(70_040), &mut dev, &mut sockets);
    assert_eq!(iface.get_source_address_ipv6(&GLOBAL_DST), LEASE_A);
    assert_eq!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(Dhcpv6Config {
            address: Some(Ipv6Cidr::new(LEASE_A, 128)),
            dns_servers: vec![DNS_2],
            server_id: sid,
        }))
    );
    assert_eq!(
        sockets.get::<dhcpv6::Socket>(h).lease_times(),
        Some(dhcpv6::LeaseTimes {
            renew_at: Some(millis(70_040 + 114_990)),
            rebind_at: Some(millis(70_040 + 183_984)),
            expires_at: Some(millis(600_020)),
        })
    );

    // LEASE_B survives past its original 200_020ms expiry; when LEASE_A deprecates at 300_020ms,
    // newer-generation LEASE_B takes ownership cleanly.
    iface.poll(millis(250_000), &mut dev, &mut sockets);
    let _ = dev.drain_tx();
    assert!(iface.has_ip_addr(LEASE_A) && !iface.is_ipv6_addr_deprecated(LEASE_A));
    assert!(iface.has_ip_addr(LEASE_B) && iface.is_ipv6_addr_deprecated(LEASE_B));

    iface.poll(millis(300_020), &mut dev, &mut sockets);
    let _ = dev.drain_tx();
    assert!(iface.has_ip_addr(LEASE_A) && iface.is_ipv6_addr_deprecated(LEASE_A));
    assert!(iface.has_ip_addr(LEASE_B) && iface.is_ipv6_addr_deprecated(LEASE_B));
    assert_eq!(
        sockets.get_mut::<dhcpv6::Socket>(h).poll(),
        Some(Dhcpv6Event::Configured(Dhcpv6Config {
            address: Some(Ipv6Cidr::new(LEASE_B, 128)),
            dns_servers: vec![DNS_2],
            server_id: sid,
        }))
    );
}

#[test]
fn mixed_assigned_tentative_derived_timers_and_partial_withdrawal_renew() {
    let sid = server_duid(1);

    // 1. Mixed Assigned + Tentative Renew Reply with T1=T2=0 derives initial timers only from
    //    Assigned LEASE_A(0, 60) -> 30s/48s so LEASE_A renews if tentative LEASE_B fails DAD,
    //    and recomputes to 150s/240s if LEASE_B completes DAD (or 50s/80s if lower-pref LEASE_C
    //    completes DAD while LEASE_A stays owner).
    for conflict_b in [true, false] {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = make_eth_iface(&mut dev, true, false);
        let mut sockets = SocketSet::new();
        let mut sock = dhcpv6::Socket::new();
        sock.set_mode(Mode::Stateful);
        let h = sockets.add(1, sock);

        solicit_to_dad(
            &mut dev,
            &mut iface,
            &mut sockets,
            secs(0),
            sid,
            ia_na_lease(LEASE_A, 10, 20, 40, 40),
        );
        iface.poll(millis(1_020), &mut dev, &mut sockets);
        let _ = sockets.get_mut::<dhcpv6::Socket>(h).poll();

        iface.poll(millis(10_020), &mut dev, &mut sockets);
        let ren = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
        let rep = server_msg(
            Dhcpv6MessageType::Reply,
            ren.transaction_id,
            sid,
            Some(Dhcpv6IaNa::with_addrs(
                client_iaid(),
                0,
                0,
                &[ia_addr(LEASE_A, 0, 60), ia_addr(LEASE_B, 300, 600)],
                Dhcpv6StatusCode::Success,
            )),
            &[DNS_2],
        );
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
        iface.poll(millis(10_030), &mut dev, &mut sockets);
        assert!(has_dad_ns_for(&dev.drain_tx(), LEASE_B));
        assert_eq!(
            sockets.get::<dhcpv6::Socket>(h).lease_times(),
            Some(dhcpv6::LeaseTimes {
                renew_at: Some(millis(40_030)),
                rebind_at: Some(millis(58_030)),
                expires_at: Some(millis(70_030)),
            })
        );
        let _ = sockets.get_mut::<dhcpv6::Socket>(h).poll();

        if conflict_b {
            let na = Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
                flags: NdiscNeighborFlags::OVERRIDE,
                target_addr: LEASE_B,
                lladdr: Some(PEER_MAC.into()),
            });
            dev.push_rx(eth_wrap(
                PEER_MAC,
                ALL_NODES_MAC,
                EthernetProtocol::Ipv6,
                &build_icmpv6(LEASE_B, IPV6_LINK_LOCAL_ALL_NODES, 255, na),
            ));
            iface.poll(millis(10_200), &mut dev, &mut sockets);
            let dec = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
            assert_eq!(dec.msg_type, Dhcpv6MessageType::Decline);
            let dec_rep = server_msg(Dhcpv6MessageType::Reply, dec.transaction_id, sid, None, &[]);
            dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &dec_rep, false));
            iface.poll(millis(10_210), &mut dev, &mut sockets);
            assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());

            // LEASE_A renews on time at 40_030ms (well before its 70_030ms expiry).
            iface.poll(millis(40_030), &mut dev, &mut sockets);
            let ren2 = parse_dhcpv6_tx(&dev.drain_tx());
            assert_eq!(ren2.len(), 1);
            assert_eq!(ren2[0].3.msg_type, Dhcpv6MessageType::Renew);
            assert_eq!(ren2[0].3.ia_nas_slice()[0].addrs_slice()[0].addr, LEASE_A);
        } else {
            iface.poll(millis(11_030), &mut dev, &mut sockets);
            assert_eq!(
                sockets.get::<dhcpv6::Socket>(h).lease_times(),
                Some(dhcpv6::LeaseTimes {
                    renew_at: Some(millis(160_030)),
                    rebind_at: Some(millis(250_030)),
                    expires_at: Some(millis(610_030)),
                })
            );
            assert!(matches!(
                sockets.get_mut::<dhcpv6::Socket>(h).poll(),
                Some(Dhcpv6Event::Configured(c)) if c.address == Some(Ipv6Cidr::new(LEASE_B, 128))
            ));

            // Next Renew updates LEASE_B(300, 600) + adds lower-pref tentative LEASE_C(100, 600)
            // with T1=T2=0: timers start at 150s/240s, then shorten to 50s/80s + emit Configured
            // when LEASE_C finishes DAD even though LEASE_B remains owner.
            iface.poll(millis(160_030), &mut dev, &mut sockets);
            let ren2 = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
            let rep2 = server_msg(
                Dhcpv6MessageType::Reply,
                ren2.transaction_id,
                sid,
                Some(Dhcpv6IaNa::with_addrs(
                    client_iaid(),
                    0,
                    0,
                    &[ia_addr(LEASE_B, 300, 600), ia_addr(LEASE_C, 100, 600)],
                    Dhcpv6StatusCode::Success,
                )),
                &[DNS_2],
            );
            dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep2, false));
            iface.poll(millis(160_040), &mut dev, &mut sockets);
            assert!(has_dad_ns_for(&dev.drain_tx(), LEASE_C));
            assert_eq!(
                sockets.get::<dhcpv6::Socket>(h).lease_times(),
                Some(dhcpv6::LeaseTimes {
                    renew_at: Some(millis(310_040)),
                    rebind_at: Some(millis(400_040)),
                    expires_at: Some(millis(760_040)),
                })
            );
            let _ = sockets.get_mut::<dhcpv6::Socket>(h).poll();

            iface.poll(millis(161_040), &mut dev, &mut sockets);
            assert_eq!(
                sockets.get::<dhcpv6::Socket>(h).lease_times(),
                Some(dhcpv6::LeaseTimes {
                    renew_at: Some(millis(210_040)),
                    rebind_at: Some(millis(240_040)),
                    expires_at: Some(millis(760_040)),
                })
            );
            assert_eq!(
                sockets.get_mut::<dhcpv6::Socket>(h).poll(),
                Some(Dhcpv6Event::Configured(Dhcpv6Config {
                    address: Some(Ipv6Cidr::new(LEASE_B, 128)),
                    dns_servers: vec![DNS_2],
                    server_id: sid,
                }))
            );
        }
    }

    // 2. Renew Reply withdrawing LEASE_B(0, 0) while omitting surviving assigned LEASE_A exits
    //    Renewing, restores LEASE_A as preferred owner, and applies the Reply's T1/T2/DNS.
    {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = make_eth_iface(&mut dev, true, false);
        let mut sockets = SocketSet::new();
        let mut sock = dhcpv6::Socket::new();
        sock.set_mode(Mode::Stateful);
        let h = sockets.add(1, sock);

        iface.poll(secs(0), &mut dev, &mut sockets);
        let sol = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
        let mut adv = server_msg(
            Dhcpv6MessageType::Advertise,
            sol.transaction_id,
            sid,
            Some(ia_na_lease(LEASE_B, 10, 20, 300, 600)),
            &[DNS_1],
        );
        adv.preference = Some(255);
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &adv, false));
        iface.poll(millis(10), &mut dev, &mut sockets);
        let req = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
        let rep0 = server_msg(
            Dhcpv6MessageType::Reply,
            req.transaction_id,
            sid,
            Some(Dhcpv6IaNa::with_addrs(
                client_iaid(),
                10,
                20,
                &[ia_addr(LEASE_A, 100, 600), ia_addr(LEASE_B, 300, 600)],
                Dhcpv6StatusCode::Success,
            )),
            &[DNS_1],
        );
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep0, false));
        iface.poll(millis(20), &mut dev, &mut sockets);
        let _ = dev.drain_tx();
        iface.poll(millis(1_020), &mut dev, &mut sockets);
        let _ = sockets.get_mut::<dhcpv6::Socket>(h).poll();
        assert_eq!(iface.get_source_address_ipv6(&GLOBAL_DST), LEASE_B);

        iface.poll(millis(10_020), &mut dev, &mut sockets);
        let ren1 = parse_dhcpv6_tx(&dev.drain_tx())[0].3;
        let withdraw_b = server_msg(
            Dhcpv6MessageType::Reply,
            ren1.transaction_id,
            sid,
            Some(ia_na_lease(LEASE_B, 60, 90, 0, 0)),
            &[DNS_2],
        );
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &withdraw_b, false));
        iface.poll(millis(10_030), &mut dev, &mut sockets);
        assert!(!iface.has_ip_addr(LEASE_B));
        assert!(iface.has_ip_addr(LEASE_A) && !iface.is_ipv6_addr_deprecated(LEASE_A));
        assert_eq!(iface.get_source_address_ipv6(&GLOBAL_DST), LEASE_A);
        assert_eq!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Configured(Dhcpv6Config {
                address: Some(Ipv6Cidr::new(LEASE_A, 128)),
                dns_servers: vec![DNS_2],
                server_id: sid,
            }))
        );
        assert_eq!(
            sockets.get::<dhcpv6::Socket>(h).lease_times(),
            Some(dhcpv6::LeaseTimes {
                renew_at: Some(millis(70_030)),
                rebind_at: Some(millis(100_030)),
                expires_at: Some(millis(600_020)),
            })
        );

        // Renewing stopped: silent through old Renew retry window (25s), fresh Renew at 70_030ms.
        iface.poll(millis(25_000), &mut dev, &mut sockets);
        assert!(parse_dhcpv6_tx(&dev.drain_tx()).is_empty());

        iface.poll(millis(70_030), &mut dev, &mut sockets);
        let ren2 = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(ren2.len(), 1);
        assert_eq!(ren2[0].3.msg_type, Dhcpv6MessageType::Renew);
        assert_ne!(ren2[0].3.transaction_id, ren1.transaction_id);
        assert_eq!(
            ren2[0].3.ia_nas_slice()[0]
                .addrs_slice()
                .iter()
                .map(|a| a.addr)
                .collect::<Vec<_>>(),
            vec![LEASE_A]
        );
    }
}

#[cfg(feature = "proto-ipv6-slaac")]
#[test]
fn ra_timer_republish_preserves_acquired_at_and_suppresses_noops() {
    let sid = server_duid(1);

    // 1. Clearing M=0, O=0 before T1 (while Idle, even under TX exhaustion) immediately
    //    republishes cleared renew/rebind timers without disturbing acquired_at(); restoring
    //    M=1 before T1 republishes restored timers with the same acquired_at(), and an actual
    //    T1 renewal Reply advances acquired_at().
    {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = make_eth_iface(&mut dev, true, true);
        let mut sockets = SocketSet::new();
        let h = sockets.add(1, dhcpv6::Socket::new());

        iface.poll(secs(0), &mut dev, &mut sockets);
        let _ = dev.drain_tx();
        push_ra(&mut dev, NdiscRouterFlags::MANAGED, 600);
        solicit_to_dad(
            &mut dev,
            &mut iface,
            &mut sockets,
            millis(100),
            sid,
            ia_na_lease(LEASE_A, 10, 20, 30, 40),
        );
        iface.poll(millis(1_120), &mut dev, &mut sockets);
        assert_eq!(
            sockets.get::<dhcpv6::Socket>(h).acquired_at(),
            Some(millis(120))
        );
        assert!(matches!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Configured(_))
        ));

        dev.tx_capacity = Some(0);
        push_ra(&mut dev, NdiscRouterFlags::empty(), 0);
        assert_eq!(
            iface.poll(secs(5), &mut dev, &mut sockets),
            PollResult::SocketStateChanged
        );
        assert!(iface.has_ip_addr(LEASE_A));
        assert_eq!(
            sockets.get::<dhcpv6::Socket>(h).lease_times(),
            Some(dhcpv6::LeaseTimes {
                renew_at: None,
                rebind_at: None,
                expires_at: Some(millis(40_120)),
            })
        );
        assert_eq!(
            sockets.get::<dhcpv6::Socket>(h).acquired_at(),
            Some(millis(120))
        );
        assert_eq!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Configured(Dhcpv6Config {
                address: Some(Ipv6Cidr::new(LEASE_A, 128)),
                dns_servers: vec![DNS_2],
                server_id: sid,
            }))
        );

        // Restoring M=1 before T1 (still under TX exhaustion) republishes original timers
        // without transmitting early, keeping acquired_at() untouched.
        push_ra(&mut dev, NdiscRouterFlags::MANAGED, 600);
        assert_eq!(
            iface.poll(secs(6), &mut dev, &mut sockets),
            PollResult::SocketStateChanged
        );
        assert_eq!(
            sockets.get::<dhcpv6::Socket>(h).lease_times(),
            Some(dhcpv6::LeaseTimes {
                renew_at: Some(millis(10_120)),
                rebind_at: Some(millis(20_120)),
                expires_at: Some(millis(40_120)),
            })
        );
        assert_eq!(
            sockets.get::<dhcpv6::Socket>(h).acquired_at(),
            Some(millis(120))
        );
        assert_eq!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Configured(Dhcpv6Config {
                address: Some(Ipv6Cidr::new(LEASE_A, 128)),
                dns_servers: vec![DNS_2],
                server_id: sid,
            }))
        );
        assert_eq!(iface.poll_at(secs(6), &sockets), Some(millis(10_120)));

        // At T1 (10_120ms), Renew fires and its Reply advances acquired_at().
        dev.tx_capacity = None;
        iface.poll(millis(10_120), &mut dev, &mut sockets);
        let ren = parse_dhcpv6_tx(&dev.drain_tx());
        assert_eq!(ren.len(), 1);
        assert_eq!(ren[0].3.msg_type, Dhcpv6MessageType::Renew);
        let rep = server_msg(
            Dhcpv6MessageType::Reply,
            ren[0].3.transaction_id,
            sid,
            Some(ia_na_lease(LEASE_A, 20, 40, 60, 60)),
            &[DNS_1],
        );
        dev.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
        iface.poll(millis(10_130), &mut dev, &mut sockets);
        assert_eq!(
            sockets.get::<dhcpv6::Socket>(h).acquired_at(),
            Some(millis(10_130))
        );
        assert_eq!(
            sockets.get_mut::<dhcpv6::Socket>(h).poll(),
            Some(Dhcpv6Event::Configured(Dhcpv6Config {
                address: Some(Ipv6Cidr::new(LEASE_A, 128)),
                dns_servers: vec![DNS_1],
                server_id: sid,
            }))
        );
    }

    // 2. When T1/T2 are already disabled (u32::MAX), toggling RA M/O emits no spurious event.
    {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = make_eth_iface(&mut dev, true, true);
        let mut sockets = SocketSet::new();
        let h = sockets.add(1, dhcpv6::Socket::new());

        iface.poll(secs(0), &mut dev, &mut sockets);
        let _ = dev.drain_tx();
        push_ra(&mut dev, NdiscRouterFlags::MANAGED, 600);
        solicit_to_dad(
            &mut dev,
            &mut iface,
            &mut sockets,
            millis(100),
            sid,
            ia_na_lease(LEASE_A, u32::MAX, u32::MAX, 30, 40),
        );
        iface.poll(millis(1_120), &mut dev, &mut sockets);
        let _ = sockets.get_mut::<dhcpv6::Socket>(h).poll();

        for (at, flags) in [
            (secs(2), NdiscRouterFlags::empty()),
            (secs(3), NdiscRouterFlags::MANAGED),
            (secs(4), NdiscRouterFlags::OTHER),
        ] {
            push_ra(&mut dev, flags, 600);
            iface.poll(at, &mut dev, &mut sockets);
            let _ = dev.drain_tx();
            assert_eq!(
                sockets.get::<dhcpv6::Socket>(h).lease_times(),
                Some(dhcpv6::LeaseTimes {
                    renew_at: None,
                    rebind_at: None,
                    expires_at: Some(millis(40_120)),
                })
            );
            assert_eq!(
                sockets.get::<dhcpv6::Socket>(h).acquired_at(),
                Some(millis(120))
            );
            assert_eq!(sockets.get_mut::<dhcpv6::Socket>(h).poll(), None);
        }
    }
}

#[cfg(feature = "socket-udp")]
#[test]
fn udp_expiry_ordering_same_poll_rebind_and_direct_poll_egress() {
    use moto_netstack::socket::udp::{self, PacketBuffer, PacketMetadata, UdpMetadata};

    fn ipv6_hdr(f: &[u8]) -> Option<(Ipv6Repr, &[u8])> {
        let e = EthernetFrame::new_checked(f).ok()?;
        let p = (EthernetRepr::parse(&e).ok()?.ethertype == EthernetProtocol::Ipv6)
            .then(|| Ipv6Packet::new_checked(e.payload()).ok())??;
        Some((Ipv6Repr::parse(&p).ok()?, p.payload()))
    }
    let udp_tx = |frames: &[Vec<u8>]| -> Vec<(Ipv6Address, u16, Vec<u8>)> {
        let csum = ChecksumCapabilities::default();
        frames
            .iter()
            .filter_map(|f| {
                let (ip, body) = ipv6_hdr(f)?;
                let up = (ip.next_header == IpProtocol::Udp)
                    .then(|| UdpPacket::new_checked(body).ok())??;
                let u =
                    UdpRepr::parse(&up, &ip.src_addr.into(), &ip.dst_addr.into(), &csum).ok()?;
                (u.src_port != DHCPV6_CLIENT_PORT || u.dst_port != DHCPV6_SERVER_PORT)
                    .then(|| (ip.src_addr, u.dst_port, up.payload().to_vec()))
            })
            .collect()
    };
    let add_udp = |s: &mut SocketSet, id: u64, bind: IpListenEndpoint| {
        let rx = PacketBuffer::new(vec![], vec![]);
        let tx = PacketBuffer::new(vec![PacketMetadata::EMPTY; 4], vec![0; 4096]);
        let h = s.add(id, udp::Socket::new(rx, tx));
        s.udp_bind(h, bind).unwrap();
        h
    };
    let send = |s: &mut SocketSet, h, data: &[u8], port: u16, local: Option<IpAddress>| {
        let meta = UdpMetadata {
            endpoint: (GLOBAL_DST, port).into(),
            local_address: local,
            meta: Default::default(),
        };
        s.get_mut::<udp::Socket>(h).send_slice(data, meta).unwrap();
    };
    let push_na = |d: &mut TestDevice| {
        let na = Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
            flags: NdiscNeighborFlags::ROUTER | NdiscNeighborFlags::OVERRIDE,
            target_addr: SERVER_LL,
            lladdr: Some(ROUTER_MAC.into()),
        });
        let ip = build_icmpv6(SERVER_LL, LOCAL_LL, 255, na);
        d.push_rx(eth_wrap(ROUTER_MAC, LOCAL_MAC, EthernetProtocol::Ipv6, &ip));
    };
    let routed_lease = |dh_id: u64, rebind: bool| {
        let mut d = TestDevice::new(Medium::Ethernet);
        let mut i = make_eth_iface(&mut d, true, false);
        let _ = i.routes_mut().add_default_ipv6_route(SERVER_LL);
        let mut s = SocketSet::new();
        let mut sock = dhcpv6::Socket::new();
        sock.set_mode(Mode::Stateful);
        let dh = s.add(dh_id, sock);
        let (t1, t2) = if rebind {
            (10, 20)
        } else {
            (u32::MAX, u32::MAX)
        };
        let ia = ia_na_lease(LEASE_A, t1, t2, 30, 30);
        solicit_to_dad(&mut d, &mut i, &mut s, secs(0), server_duid(1), ia);
        push_na(&mut d);
        i.poll(millis(1_020), &mut d, &mut s);
        assert!(i.has_ip_addr(LEASE_A));
        let _ = s.get_mut::<dhcpv6::Socket>(dh).poll();
        let xid = rebind.then(|| {
            i.poll(millis(10_020), &mut d, &mut s);
            assert_eq!(
                parse_dhcpv6_tx(&d.drain_tx())[0].3.msg_type,
                Dhcpv6MessageType::Renew
            );
            i.poll(millis(20_020), &mut d, &mut s);
            let m = parse_dhcpv6_tx(&d.drain_tx())[0].3;
            assert_eq!(m.msg_type, Dhcpv6MessageType::Rebind);
            m.transaction_id
        });
        (d, i, s, dh, xid)
    };
    let exp = millis(30_020);
    let bind_a = IpListenEndpoint::from(IpEndpoint::new(LEASE_A.into(), 5000));

    // 1. Both handle orders (UDP before/after DHCPv6) and timer states (Rebinding/Idle):
    //    resuming TX at T_exp withdraws LEASE_A before concrete or wildcard UDP egress.
    for (udp_first, rebind) in [(true, true), (false, false)] {
        let (uc_id, uw_id, dh_id) = if udp_first { (1, 2, 3) } else { (2, 3, 1) };
        let (mut d, mut i, mut s, dh, _) = routed_lease(dh_id, rebind);
        let uc = add_udp(&mut s, uc_id, bind_a);
        let uw = add_udp(&mut s, uw_id, 5001.into());

        send(&mut s, uc, b"live", 6000, None);
        i.poll(millis(25_000), &mut d, &mut s);
        assert_eq!(
            udp_tx(&d.drain_tx()),
            vec![(LEASE_A, 6000, b"live".to_vec())]
        );

        d.tx_capacity = Some(0);
        send(&mut s, uc, b"concrete", 6000, None);
        send(&mut s, uw, b"wild-auto", 6001, None);
        send(&mut s, uw, b"wild-src", 6002, Some(LEASE_A.into()));
        i.poll(millis(30_010), &mut d, &mut s);
        assert!(d.drain_tx().is_empty());

        d.tx_capacity = None;
        assert_eq!(i.poll(exp, &mut d, &mut s), PollResult::SocketStateChanged);
        let frames = d.drain_tx();
        assert!(udp_tx(&frames).is_empty() && i.take_udp_tx_unreachable_drops() == 3);
        assert!(!i.has_ip_addr(LEASE_A) && i.ipv6_dad_state(LEASE_A) == Ipv6DadState::Unconfigured);
        assert_eq!(
            s.get_mut::<dhcpv6::Socket>(dh).poll(),
            Some(Dhcpv6Event::Deconfigured)
        );
        let msgs = parse_dhcpv6_tx(&frames);
        assert!(msgs.len() == 1 && msgs[0].3.msg_type == Dhcpv6MessageType::Solicit);

        s.remove(dh);
        assert_eq!(
            i.poll(exp + Duration::from_secs(1), &mut d, &mut s),
            PollResult::None
        );
    }

    // 2. Inbound Rebind Reply at exact T_exp runs in ingress before egress expiry.
    {
        let (mut d, mut i, mut s, dh, xid) = routed_lease(2, true);
        let uh = add_udp(&mut s, 1, bind_a);
        d.tx_capacity = Some(0);
        send(&mut s, uh, b"renewed", 6000, None);
        i.poll(millis(30_010), &mut d, &mut s);
        assert!(d.drain_tx().is_empty());

        let ia = Some(ia_na_lease(LEASE_A, 20, 40, 60, 60));
        let rep = server_msg(
            Dhcpv6MessageType::Reply,
            xid.unwrap(),
            server_duid(1),
            ia,
            &[DNS_1],
        );
        d.push_rx(dhcpv6_rx(SERVER_LL, LOCAL_LL, &rep, false));
        d.tx_capacity = None;
        assert_eq!(i.poll(exp, &mut d, &mut s), PollResult::SocketStateChanged);
        assert!(i.has_ip_addr(LEASE_A) && i.take_udp_tx_unreachable_drops() == 0);
        assert_eq!(
            udp_tx(&d.drain_tx()),
            vec![(LEASE_A, 6000, b"renewed".to_vec())]
        );
        let ev = s.get_mut::<dhcpv6::Socket>(dh).poll();
        assert!(
            matches!(ev, Some(Dhcpv6Event::Configured(c)) if c.address == Some(Ipv6Cidr::new(LEASE_A, 128)))
        );
    }

    // 3. Direct poll_egress resets staged IPv6 fragments and drops queued UDP at DHCPv6 & SLAAC expiry.
    #[cfg(feature = "proto-ipv6-fragmentation")]
    {
        let has_frag = |frames: &[Vec<u8>], src: Ipv6Address| {
            frames.iter().any(|f| {
                ipv6_hdr(f).is_some_and(|(ip, _)| {
                    ip.src_addr == src && ip.next_header == IpProtocol::Ipv6Frag
                })
            })
        };
        let check_direct = |d: &mut TestDevice,
                            i: &mut Interface,
                            s: &mut SocketSet,
                            src: Ipv6Address,
                            pre: Instant,
                            at: Instant| {
            let uh = add_udp(s, 1, IpEndpoint::new(src.into(), 5000).into());
            send(s, uh, &vec![0xab; 3200], 6000, None);
            send(s, uh, b"queued", 6001, None);
            d.tx_capacity = Some(1);
            i.poll(pre, d, s);
            let first = d.drain_tx();
            assert!(first.len() == 1 && has_frag(&first, src));

            d.tx_capacity = None;
            assert_eq!(i.poll_egress(at, d, s), PollResult::SocketStateChanged);
            let frames = d.drain_tx();
            assert!(!has_frag(&frames, src) && udp_tx(&frames).is_empty() && !i.has_ip_addr(src));
            assert_eq!(i.take_udp_tx_unreachable_drops(), 2);
            frames
        };

        let (mut d, mut i, mut s, dh, _) = routed_lease(2, false);
        let frames = check_direct(&mut d, &mut i, &mut s, LEASE_A, millis(30_010), exp);
        assert_eq!(
            s.get_mut::<dhcpv6::Socket>(dh).poll(),
            Some(Dhcpv6Event::Deconfigured)
        );
        let msgs = parse_dhcpv6_tx(&frames);
        assert!(msgs.len() == 1 && msgs[0].3.msg_type == Dhcpv6MessageType::Solicit);

        #[cfg(feature = "proto-ipv6-slaac")]
        {
            const SLAAC_PFX: Ipv6Address = Ipv6Address::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 0);
            const SLAAC_ADDR: Ipv6Address =
                Ipv6Address::new(0x2001, 0xdb8, 2, 0, 0x0002, 0x02ff, 0xfe02, 0x0202);
            let mut d = TestDevice::new(Medium::Ethernet);
            let mut i = make_eth_iface(&mut d, true, true);
            let mut s = SocketSet::new();
            i.poll(secs(0), &mut d, &mut s);
            let _ = d.drain_tx();

            let mut prefix_info = [None; moto_netstack::config::IFACE_MAX_PREFIX_COUNT];
            prefix_info[0] = Some(NdiscPrefixInformation {
                prefix_len: 64,
                flags: NdiscPrefixInfoFlags::ON_LINK | NdiscPrefixInfoFlags::ADDRCONF,
                valid_lifetime: Duration::from_secs(30),
                preferred_lifetime: Duration::from_secs(30),
                prefix: SLAAC_PFX,
            });
            let ra = Icmpv6Repr::Ndisc(NdiscRepr::RouterAdvert {
                hop_limit: 64,
                flags: NdiscRouterFlags::empty(),
                router_lifetime: Duration::from_secs(600),
                reachable_time: Duration::ZERO,
                retrans_time: Duration::ZERO,
                lladdr: None,
                mtu: None,
                prefix_info,
            });
            let ip = build_icmpv6(SERVER_LL, IPV6_LINK_LOCAL_ALL_NODES, 255, ra);
            d.push_rx(eth_wrap(
                ROUTER_MAC,
                ALL_NODES_MAC,
                EthernetProtocol::Ipv6,
                &ip,
            ));
            push_na(&mut d);
            i.poll(secs(0), &mut d, &mut s);
            assert!(has_dad_ns_for(&d.drain_tx(), SLAAC_ADDR));
            i.poll(secs(1), &mut d, &mut s);
            assert!(i.has_ip_addr(SLAAC_ADDR));
            check_direct(&mut d, &mut i, &mut s, SLAAC_ADDR, millis(29_990), secs(30));
        }
    }
}
