//! ICMP, packet-device registration, and UDP device-boundary policy self-tests.

use super::{add_device, channel, runtime};
use crate::runtime::channel_budget::ClientSender;
use crate::runtime::net::{
    ClientConnection, NetRuntime, UdpAcks,
    config::{DeviceCfg, IpRoute, NetConfig},
    device::{NetDev, NetstackDevice, SMALL_BUF_SIZE, TxQueueState},
    icmp::{echo, is_matching_reply, make_payload},
    socket::MotoSocket,
    tcp_listener,
};
use crate::self_tests::{SelfTest, st_assert, st_assert_eq};
use moto_netstack::phy::ChecksumCapabilities;
use moto_netstack::wire::{
    Icmpv4Packet, Icmpv4Repr, Icmpv6Packet, Icmpv6Repr, IpAddress, IpCidr, IpProtocol, Ipv4Packet,
    Ipv4Repr, Ipv6Cidr, Ipv6Packet, Ipv6Repr, UdpPacket, UdpRepr,
};
use moto_sdk::iobuf::VirtioIoBuf;
use moto_sdk::ipc::io_channel::{self, Msg};
use moto_sdk::sys_io::api_ip_device::{Cidr, Registration};
use moto_sdk::sys_io::api_net;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

pub(super) const TESTS: &[SelfTest] = &[
    ("net::icmp::packet_echo_policy", packet_echo_policy),
    (
        "net::icmp::packet_probe_validation",
        packet_probe_validation,
    ),
    (
        "net::registration::quota_routes_and_vacant_slots",
        quota_routes_and_vacant_slots,
    ),
    (
        "net::registration::rollback_preserves_unavailable_listener",
        rollback_preserves_unavailable_listener,
    ),
    (
        "net::udp::address_loss_discards_nic_queue",
        address_loss_discards_nic_queue,
    ),
    (
        "net::udp::device_boundary_and_transport_bypass",
        device_boundary_and_transport_bypass,
    ),
    (
        "net::udp::address_loss_discards_transport_output",
        address_loss_discards_transport_output,
    ),
    (
        "net::udp::retired_address_drops_concrete_local_and_queued_udp",
        retired_address_drops_concrete_local_and_queued_udp,
    ),
    (
        "net::udp::wildcard_representative_addr_demux_and_per_destination_source",
        wildcard_representative_addr_demux_and_per_destination_source,
    ),
];

fn icmp_registration() -> Registration {
    Registration {
        name: "ping".into(),
        mtu: 1420,
        addresses: vec![
            Cidr {
                address: "10.53.0.1".parse().unwrap(),
                prefix_len: 24,
            },
            Cidr {
                address: "fd53::1".parse().unwrap(),
                prefix_len: 64,
            },
        ],
        routes: Vec::new(),
    }
}

fn icmp_packet(
    source: IpAddr,
    destination: IpAddr,
    reply: bool,
    ident: u16,
    seq_no: u16,
    data: &[u8],
) -> Vec<u8> {
    let checksum = ChecksumCapabilities::default();
    let header = if source.is_ipv4() { 20 } else { 40 };
    let mut bytes = vec![0; header + 8 + data.len()];
    match (source, destination) {
        (IpAddr::V4(src_addr), IpAddr::V4(dst_addr)) => {
            let mut ip = Ipv4Packet::new_unchecked(&mut bytes[..]);
            Ipv4Repr {
                src_addr,
                dst_addr,
                next_header: IpProtocol::Icmp,
                payload_len: 8 + data.len(),
                hop_limit: 64,
            }
            .emit(&mut ip, &checksum);
            let repr = if reply {
                Icmpv4Repr::EchoReply {
                    ident,
                    seq_no,
                    data,
                }
            } else {
                Icmpv4Repr::EchoRequest {
                    ident,
                    seq_no,
                    data,
                }
            };
            repr.emit(
                &mut Icmpv4Packet::new_unchecked(ip.payload_mut()),
                &checksum,
            );
        }
        (IpAddr::V6(src_addr), IpAddr::V6(dst_addr)) => {
            let mut ip = Ipv6Packet::new_unchecked(&mut bytes[..]);
            Ipv6Repr {
                src_addr,
                dst_addr,
                next_header: IpProtocol::Icmpv6,
                payload_len: 8 + data.len(),
                hop_limit: 64,
            }
            .emit(&mut ip);
            let repr = if reply {
                Icmpv6Repr::EchoReply {
                    ident,
                    seq_no,
                    data,
                }
            } else {
                Icmpv6Repr::EchoRequest {
                    ident,
                    seq_no,
                    data,
                }
            };
            repr.emit(
                &src_addr,
                &dst_addr,
                &mut Icmpv6Packet::new_unchecked(ip.payload_mut()),
                &checksum,
            );
        }
        _ => unreachable!(),
    }
    bytes
}

fn poll_device(runtime: &NetRuntime, index: usize) {
    runtime.sync_tcp_accept_budgets(index);
    runtime.inner.borrow_mut().devices[index].poll(&runtime.stats);
}

fn packet_echo_policy() -> Result<(), String> {
    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        for enabled in [false, true] {
            let mut runtime = runtime()?;
            let config: NetConfig = toml::from_str(&format!(
                "auto_icmp_echo_reply = {enabled}\nloopback = false\n[devices]\n"
            ))
            .unwrap();
            runtime.interface_policy = (&config).into();
            let (index, device) = runtime
                .register_packet_device(icmp_registration())
                .await
                .unwrap();
            for (local, remote) in [("10.53.0.1", "10.53.0.2"), ("fd53::1", "fd53::2")] {
                let local = local.parse().unwrap();
                let remote = remote.parse().unwrap();
                let data = [1, 2, 3, 4];
                device.submit(&icmp_packet(remote, local, false, 7, 9, &data));
                poll_device(&runtime, index);
                let response = device.take_outbound();
                st_assert_eq!(response.is_some(), enabled);
                if let Some(response) = response {
                    let header = if local.is_ipv4() { 20 } else { 40 };
                    st_assert!(is_matching_reply(
                        &response.bytes()[header..],
                        local,
                        local,
                        remote,
                        7,
                        9,
                        &data
                    ));
                }
            }
            drop(device);
            runtime.remove_device(index).await;
            st_assert_eq!(runtime.stats.packet_buffer_bytes.get(), 0);
        }
        Ok(())
    })
}

fn packet_probe_validation() -> Result<(), String> {
    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let runtime = runtime()?;
        let (index, device) = runtime
            .register_packet_device(icmp_registration())
            .await
            .unwrap();
        let listener = io_channel::listen("sys_io_icmp_packet_test");
        let client = io_channel::ClientConnection::connect("sys_io_icmp_packet_test").unwrap();
        let (sender, _receiver) = listener.await.unwrap();
        for (local, remote, other) in [
            ("10.53.0.1", "10.53.0.2", "10.53.0.3"),
            ("fd53::1", "fd53::2", "fd53::3"),
        ] {
            let local: IpAddr = local.parse().unwrap();
            let remote = remote.parse().unwrap();
            let other = other.parse().unwrap();
            let header = if local.is_ipv4() { 20 } else { 40 };
            let size = 1420 - header - 8;
            let mut request =
                api_net::icmp_echo_request(remote, 9, size as u16, Duration::from_secs(1)).unwrap();
            request.id = 19;
            let probe = echo(&runtime, request, &sender);
            futures::pin_mut!(probe);
            st_assert!(futures::poll!(&mut probe).is_pending());
            poll_device(&runtime, index);
            let sent = device.take_outbound().unwrap();
            st_assert_eq!(sent.bytes().len(), 1420);
            let identifier =
                u16::from_be_bytes(sent.bytes()[header + 4..header + 6].try_into().unwrap());
            let data = make_payload(request.id, 9, size);
            let expected = icmp_packet(local, remote, false, identifier, 9, &data);
            st_assert_eq!(&sent.bytes()[header..], &expected[header..]);
            let addresses = if local.is_ipv4() { 12..20 } else { 8..40 };
            st_assert_eq!(&sent.bytes()[addresses.clone()], &expected[addresses]);
            drop(sent);

            for invalid in 0..6 {
                let mut payload = data.clone();
                if invalid == 3 {
                    payload[0] ^= 1;
                }
                let mut reply = icmp_packet(
                    if invalid == 0 { other } else { remote },
                    local,
                    invalid != 5,
                    identifier.wrapping_add(u16::from(invalid == 1)),
                    9 + u16::from(invalid == 2),
                    &payload,
                );
                if invalid == 4 {
                    reply[header + 2] ^= 1;
                }
                device.submit(&reply);
                poll_device(&runtime, index);
                st_assert!(futures::poll!(&mut probe).is_pending());
            }
            device.submit(&icmp_packet(remote, local, true, identifier, 9, &data));
            poll_device(&runtime, index);
            probe.await.unwrap();
            let response = api_net::decode_icmp_echo_response(&client.recv().unwrap()).unwrap();
            st_assert_eq!(response.source, remote);
            st_assert!(
                runtime.inner.borrow().devices[index]
                    .sockets
                    .iter()
                    .next()
                    .is_none()
            );

            let mut too_large =
                api_net::icmp_echo_request(remote, 9, (size + 1) as u16, Duration::from_secs(1))
                    .unwrap();
            too_large.id = 20;
            st_assert_eq!(
                echo(&runtime, too_large, &sender).await.unwrap_err().kind(),
                ErrorKind::InvalidInput
            );
            st_assert!(
                runtime.inner.borrow().devices[index]
                    .sockets
                    .iter()
                    .next()
                    .is_none()
            );

            let mut silent =
                api_net::icmp_echo_request(remote, 10, 1, Duration::from_millis(10)).unwrap();
            silent.id = 21;
            echo(&runtime, silent, &sender).await.unwrap();
            st_assert_eq!(client.recv().unwrap().status, moto_rt::E_TIMED_OUT);
            st_assert!(
                runtime.inner.borrow().devices[index]
                    .sockets
                    .iter()
                    .next()
                    .is_none()
            );
            while device.take_outbound().is_some() {}
        }
        drop(device);
        runtime.remove_device(index).await;
        st_assert_eq!(runtime.stats.packet_buffer_bytes.get(), 0);
        Ok(())
    })
}

fn reg_config(n: u8) -> Registration {
    Registration {
        name: format!("wg{n}"),
        mtu: 1420,
        addresses: vec![Cidr {
            address: Ipv4Addr::new(10, 50, n, 1).into(),
            prefix_len: 32,
        }],
        routes: vec![Cidr {
            address: Ipv4Addr::new(10, 60, n, 0).into(),
            prefix_len: 24,
        }],
    }
}

fn quota_routes_and_vacant_slots() -> Result<(), String> {
    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let runtime = runtime()?;
        let boot = add_device(&runtime, "boot", "127.0.0.1/8");
        let first = runtime
            .register_packet_device(reg_config(0))
            .await
            .map_err(|e| e.to_string())?
            .0;
        for bad in [
            reg_config(0),
            Registration {
                name: "other".into(),
                ..reg_config(0)
            },
            Registration {
                routes: reg_config(0).routes,
                ..reg_config(1)
            },
        ] {
            st_assert!(runtime.register_packet_device(bad).await.is_err());
            st_assert_eq!(runtime.inner.borrow().devices.slot_count(), 2);
        }
        let mut indices = vec![first];
        for n in 1..4 {
            indices.push(
                runtime
                    .register_packet_device(reg_config(n))
                    .await
                    .unwrap()
                    .0,
            );
        }
        st_assert_eq!(runtime.inner.borrow().devices.packet_count(), 4);
        st_assert!(runtime.register_packet_device(reg_config(4)).await.is_err());
        st_assert_eq!(runtime.inner.borrow().devices.slot_count(), 5);
        runtime.remove_device(indices[1]).await;
        st_assert!(runtime.inner.borrow().devices.get(indices[1]).is_none());
        let replacement = runtime
            .register_packet_device(reg_config(1))
            .await
            .unwrap()
            .0;
        st_assert_eq!(replacement, 5);
        st_assert!(runtime.inner.borrow().devices.get(boot).is_some());
        st_assert_eq!(
            runtime.find_route(&"10.60.0.8".parse().unwrap()).unwrap().0,
            first
        );
        for index in [first, indices[2], indices[3], replacement] {
            runtime.remove_device(index).await;
        }
        st_assert_eq!(runtime.inner.borrow().devices.packet_count(), 0);
        st_assert_eq!(runtime.stats.num_devices.get(), 1);
        let mut broad = reg_config(0);
        broad.routes[0] = Cidr {
            address: "0.0.0.0".parse().unwrap(),
            prefix_len: 0,
        };
        let broad = runtime.register_packet_device(broad).await.unwrap().0;
        let narrow = runtime
            .register_packet_device(reg_config(1))
            .await
            .unwrap()
            .0;
        st_assert_eq!(
            runtime.find_route(&"10.60.1.8".parse().unwrap()).unwrap().0,
            narrow
        );
        st_assert_eq!(
            runtime.find_route(&"192.0.2.1".parse().unwrap()).unwrap().0,
            broad
        );
        runtime.remove_device(narrow).await;
        runtime.remove_device(broad).await;
        runtime.remove_device(boot).await;
        st_assert_eq!(runtime.stats.num_devices.get(), 0);
        Ok(())
    })
}

fn rollback_preserves_unavailable_listener() -> Result<(), String> {
    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let runtime = runtime()?;
        let old = add_device(&runtime, "old", "10.50.0.1/32");
        let listener = io_channel::listen("sys_io_registration_rollback_test");
        let client =
            io_channel::ClientConnection::connect("sys_io_registration_rollback_test").unwrap();
        let (sender, _receiver) = listener.await.unwrap();
        let sender = runtime.channel_budget.admit_net(sender).ok().unwrap();
        let handle = sender.remote_handle();
        runtime
            .inner
            .borrow_mut()
            .clients
            .insert(handle, ClientConnection::new(sender.clone(), u64::MAX));
        runtime.stats.active_clients.set(1);
        tcp_listener::TcpListener::bind(
            &runtime,
            api_net::bind_tcp_listener_request(&"10.50.0.1:1234".parse().unwrap(), Some(1)),
            &sender,
        )
        .await
        .unwrap();
        let listener_id = client.recv().unwrap().handle;
        let mut accept = api_net::accept_tcp_listener_request(listener_id, 0xffff);
        accept.id = 99;
        tcp_listener::TcpListener::accept(&runtime, accept, &sender)
            .await
            .unwrap();
        runtime.remove_device_inner(old, false).await;
        st_assert!(
            runtime
                .inner
                .borrow()
                .tcp_listeners
                .contains_key(&listener_id)
        );
        runtime
            .inner
            .borrow_mut()
            .clients
            .get_mut(&handle)
            .unwrap()
            .shutting_down = true;
        st_assert!(runtime.register_packet_device(reg_config(0)).await.is_err());
        runtime
            .inner
            .borrow_mut()
            .clients
            .get_mut(&handle)
            .unwrap()
            .shutting_down = false;
        st_assert_eq!(runtime.inner.borrow().devices.slot_count(), 2);
        st_assert_eq!(runtime.inner.borrow().devices.packet_count(), 0);
        st_assert!(runtime.inner.borrow().devices.get(1).is_none());
        st_assert!(runtime.inner.borrow().ip_addresses.is_empty());
        st_assert!(
            runtime
                .inner
                .borrow()
                .tcp_listeners
                .contains_key(&listener_id)
        );
        st_assert_eq!(client.recv().err(), Some(moto_rt::Error::NotReady));
        st_assert_eq!(runtime.stats.tcp_sockets.get(), 0);
        st_assert_eq!(runtime.stats.tcp_listening_sockets.get(), 0);
        runtime.on_connection_done(handle).await;
        let failed_accept = client.recv().unwrap();
        st_assert_eq!(failed_accept.id, 99);
        st_assert_eq!(failed_accept.status, moto_rt::E_NOT_CONNECTED);
        st_assert!(runtime.inner.borrow().tcp_listeners.is_empty());
        Ok(())
    })
}

fn address_loss_discards_nic_queue() -> Result<(), String> {
    let mut queue = TxQueueState::new(4, false);
    for (version, source) in [(4, 1), (6, 1), (4, 2), (6, 2)] {
        let mut frame = VirtioIoBuf::new_from_size_align(SMALL_BUF_SIZE).unwrap();
        frame.set_len(14 + if version == 4 { 28 } else { 48 });
        let bytes: &mut [u8] = frame.as_mut();
        bytes.fill(0);
        if version == 4 {
            bytes[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
            bytes[14] = 0x45;
            bytes[16..18].copy_from_slice(&28u16.to_be_bytes());
            bytes[26..30].copy_from_slice(&[10, 80, 0, source]);
        } else {
            bytes[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
            bytes[14] = 0x60;
            bytes[18..20].copy_from_slice(&8u16.to_be_bytes());
            bytes[22..24].copy_from_slice(&0xfd80u16.to_be_bytes());
            bytes[37] = source;
        }
        let (size, kind) = queue.reserve().ok_or("TX queue full")?;
        queue.push_packet(frame, 0, size, kind);
    }
    queue.discard_source("10.80.0.1".parse().unwrap());
    queue.discard_source("fd80::1".parse().unwrap());
    st_assert_eq!(queue.work.len(), 2);
    st_assert_eq!(
        queue.egress_bytes,
        queue
            .work
            .iter()
            .map(|(frame, _, _)| frame.capacity())
            .sum::<usize>()
    );
    queue.discard_source("10.80.0.2".parse().unwrap());
    queue.discard_source("fd80::2".parse().unwrap());
    st_assert!(queue.work.is_empty());
    st_assert_eq!(queue.egress_bytes, 0);
    let (size, kind) = queue.reserve().ok_or("TX queue did not reopen")?;
    queue.cancel_reservation(size, kind);
    Ok(())
}

async fn udp_bind_with_flags(
    runtime: &NetRuntime,
    sender: &ClientSender,
    receiver: &mut io_channel::Receiver,
    address: &str,
    flags: u32,
) -> Msg {
    let mut request = api_net::bind_udp_socket_request(&address.parse().unwrap(), 0);
    request.flags = flags;
    MotoSocket::udp_bind(runtime, request, sender)
        .await
        .unwrap();
    receiver.recv().await.unwrap()
}

async fn udp_send_and_ack(
    runtime: &NetRuntime,
    sender: &ClientSender,
    client: &io_channel::Sender,
    receiver: &mut io_channel::Receiver,
    handle: u64,
    remote: &str,
) -> Result<(), String> {
    let page = client.alloc_page(u64::MAX).await.unwrap();
    page.bytes_mut()[..6].copy_from_slice(b"queued");
    let request = api_net::udp_socket_tx_rx_msg(handle, page, 0, 6, &remote.parse().unwrap());
    st_assert_eq!(MotoSocket::udp_tx(runtime, request, sender), Some(handle));
    let mut acks = UdpAcks::default();
    acks.send(sender, handle).await;
    st_assert_eq!(
        receiver.recv().await.unwrap().command,
        api_net::NetCmd::UdpSocketTxRxAck as u16
    );
    Ok(())
}

fn udp_queued(runtime: &NetRuntime, index: usize, handle: u64) -> usize {
    runtime.inner.borrow().devices[index]
        .sockets
        .get::<moto_netstack::socket::udp::Socket>(handle.into())
        .send_queue()
}

fn device_boundary_and_transport_bypass() -> Result<(), String> {
    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        for (local, virtual_ip, other_virtual, other_local, remote, default, wildcard) in [
            (
                "10.80.0.1/24",
                "10.90.0.1",
                "10.91.0.1",
                "10.81.0.1/24",
                "192.0.2.1",
                "0.0.0.0",
                "0.0.0.0:0",
            ),
            (
                "fd80::1/64",
                "fd90::1",
                "fd91::1",
                "fd81::1/64",
                "2001:db8::1",
                "::",
                "[::]:0",
            ),
        ] {
            let runtime = runtime()?;
            let cfg = |name: &str, address: &str, routes| Registration {
                name: name.into(),
                mtu: 1420,
                addresses: vec![Cidr {
                    address: address.parse().unwrap(),
                    prefix_len: if address.contains(':') { 128 } else { 32 },
                }],
                routes,
            };
            let broad = runtime
                .register_packet_device(cfg(
                    "wg0",
                    virtual_ip,
                    vec![Cidr {
                        address: default.parse().unwrap(),
                        prefix_len: 0,
                    }],
                ))
                .await
                .unwrap()
                .0;
            let narrow = runtime
                .register_packet_device(cfg("wg1", other_virtual, vec![]))
                .await
                .unwrap()
                .0;
            let physical = add_device(&runtime, "nic0", local);
            let second = add_device(&runtime, "nic1", other_local);
            runtime.inner.borrow_mut().devices[physical].external = true;
            let (sender, client, mut receiver, _server_receiver) = channel(&runtime).await;
            let ordinary = udp_bind_with_flags(&runtime, &sender, &mut receiver, wildcard, 0).await;
            let bound = api_net::get_socket_addr(&ordinary.payload);
            st_assert_eq!(
                bound.ip(),
                local.split('/').next().unwrap().parse::<IpAddr>().unwrap()
            );
            st_assert_eq!(
                runtime.find_route(&remote.parse().unwrap()).unwrap().0,
                broad
            );
            for (from, to, allowed) in [
                (physical, virtual_ip, false),
                (broad, other_virtual, false),
                (broad, remote, true),
                (broad, &bound.ip().to_string(), false),
                (physical, other_local.split('/').next().unwrap(), true),
                (second, &bound.ip().to_string(), true),
                (narrow, virtual_ip, false),
            ] {
                st_assert_eq!(
                    runtime
                        .inner
                        .borrow()
                        .udp_route_allowed(from, &to.parse().unwrap()),
                    allowed
                );
            }
            let destination = SocketAddr::new(remote.parse().unwrap(), 1234).to_string();
            udp_send_and_ack(
                &runtime,
                &sender,
                &client,
                &mut receiver,
                ordinary.handle,
                &destination,
            )
            .await?;
            st_assert_eq!(runtime.stats.udp_tx_boundary_drops.get(), 1);
            st_assert_eq!(udp_queued(&runtime, physical, ordinary.handle), 0);
            let transport_addr = SocketAddr::new(bound.ip(), 0).to_string();
            let transport = udp_bind_with_flags(
                &runtime,
                &sender,
                &mut receiver,
                &transport_addr,
                api_net::UDP_BIND_PHYSICAL_TRANSPORT,
            )
            .await;
            udp_send_and_ack(
                &runtime,
                &sender,
                &client,
                &mut receiver,
                transport.handle,
                &destination,
            )
            .await?;
            st_assert_eq!(udp_queued(&runtime, physical, transport.handle), 6);
            st_assert_eq!(runtime.stats.udp_tx_boundary_drops.get(), 1);
            let tunnel = SocketAddr::new(virtual_ip.parse().unwrap(), 1234).to_string();
            udp_send_and_ack(
                &runtime,
                &sender,
                &client,
                &mut receiver,
                transport.handle,
                &tunnel,
            )
            .await?;
            st_assert_eq!(udp_queued(&runtime, physical, transport.handle), 12);
            for address in [
                wildcard.to_owned(),
                SocketAddr::new(virtual_ip.parse().unwrap(), 0).to_string(),
            ] {
                let mut request = api_net::bind_udp_socket_request(&address.parse().unwrap(), 0);
                request.flags = api_net::UDP_BIND_PHYSICAL_TRANSPORT;
                st_assert!(
                    MotoSocket::udp_bind(&runtime, request, &sender)
                        .await
                        .is_err()
                );
            }
            runtime.on_connection_done(sender.remote_handle()).await;
            for index in [broad, narrow, physical, second] {
                runtime.remove_device(index).await;
            }
        }
        Ok(())
    })
}

fn address_loss_discards_transport_output() -> Result<(), String> {
    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        for (address, remote) in [
            ("10.80.0.1/24", "10.80.0.2:1234"),
            ("fd80::1/64", "[fd80::2]:1234"),
        ] {
            let runtime = runtime()?;
            let index = add_device(&runtime, "nic0", address);
            runtime.inner.borrow_mut().devices[index].external = true;
            let ip: IpAddr = address.split('/').next().unwrap().parse().unwrap();
            let local = SocketAddr::new(ip, 0).to_string();
            let (sender, client, mut receiver, _server_receiver) = channel(&runtime).await;
            let transport = udp_bind_with_flags(
                &runtime,
                &sender,
                &mut receiver,
                &local,
                api_net::UDP_BIND_PHYSICAL_TRANSPORT,
            )
            .await;
            let ordinary = udp_bind_with_flags(&runtime, &sender, &mut receiver, &local, 0).await;
            udp_send_and_ack(
                &runtime,
                &sender,
                &client,
                &mut receiver,
                transport.handle,
                remote,
            )
            .await?;
            st_assert_eq!(udp_queued(&runtime, index, transport.handle), 6);
            runtime.inner.borrow_mut().devices[index]
                .iface
                .update_ip_addrs(|addresses| addresses.clear());
            runtime.rebuild_ip_addresses();
            st_assert!(
                !runtime
                    .inner
                    .borrow()
                    .sockets
                    .contains_key(&transport.handle)
            );
            st_assert!(
                runtime
                    .inner
                    .borrow()
                    .sockets
                    .contains_key(&ordinary.handle)
            );
            st_assert_eq!(runtime.stats.udp_sockets.get(), 1);
            let notice = receiver.recv().await.unwrap();
            st_assert_eq!(
                notice.command,
                api_net::NetCmd::EvtUdpSocketInvalidated as u16
            );
            st_assert_eq!(notice.handle, transport.handle);
            let request =
                api_net::udp_socket_tx_rx_empty_msg(transport.handle, &remote.parse().unwrap());
            st_assert!(MotoSocket::udp_tx(&runtime, request, &sender).is_none());
            st_assert_eq!(runtime.stats.udp_tx_dropped.get(), 1);
            runtime.on_connection_done(sender.remote_handle()).await;
            runtime.remove_device(index).await;
        }
        Ok(())
    })
}

fn push_unpolled_device(
    runtime: &NetRuntime,
    name: &str,
    cidrs: &[&str],
    routes: Vec<IpRoute>,
    external: bool,
) -> usize {
    let net_cfg: NetConfig =
        toml::from_str("auto_icmp_echo_reply = false\nloopback = true\n[devices]\n").unwrap();
    let mut dev_cfg = DeviceCfg::new("02:00:00:00:00:01");
    for cidr in cidrs {
        dev_cfg.cidrs.push(cidr.parse().unwrap());
    }
    dev_cfg.routes = routes;
    let id_counter = runtime.inner.borrow().id_counter.clone();
    let mut dev = NetDev::new(
        name,
        &dev_cfg,
        &net_cfg,
        NetstackDevice::Loopback(moto_netstack::phy::Loopback::new(
            moto_netstack::phy::Medium::Ip,
        )),
        id_counter,
    );
    dev.external = external;
    let idx = runtime.inner.borrow_mut().devices.push(dev);
    runtime
        .stats
        .num_devices
        .set(runtime.stats.num_devices.get() + 1);
    idx
}

fn retired_address_drops_concrete_local_and_queued_udp() -> Result<(), String> {
    use futures::FutureExt;

    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let rt = runtime()?;
        let lo = push_unpolled_device(&rt, "lo", &["127.0.0.1/8", "::1/128"], vec![], false);
        let nic = push_unpolled_device(&rt, "nic0", &["10.80.0.1/24", "fd80::1/64"], vec![], true);
        rt.rebuild_ip_addresses();
        let (tx, cli, mut rx, _srv_rx) = channel(&rt).await;

        let mut h = [0u64; 8];
        let binds = [
            "127.0.0.1:6100",
            "[::1]:6100",
            "0.0.0.0:6101",
            "[::]:6101",
            "10.80.0.1:5200",
            "[fd80::1]:5200",
            "0.0.0.0:5201",
            "[::]:5201",
        ];
        for (i, addr) in binds.into_iter().enumerate() {
            h[i] = udp_bind_with_flags(&rt, &tx, &mut rx, addr, 0).await.handle;
        }
        let [lo4, lo6, n4, n6, c4, c6, w4, w6] = h;

        // Pre-retirement: concrete binds deliver to loopback; wild+concrete queue wire TX.
        for (src, dst, rx_h, expect) in [
            (c4, "127.0.0.1:6100", lo4, "10.80.0.1:5200"),
            (c6, "[::1]:6100", lo6, "[fd80::1]:5200"),
        ] {
            udp_send_and_ack(&rt, &tx, &cli, &mut rx, src, dst).await?;
            let m = rx.recv().await.unwrap();
            st_assert_eq!(m.command, api_net::NetCmd::UdpSocketTxRx as u16);
            st_assert_eq!(m.handle, rx_h);
            st_assert_eq!(
                api_net::get_socket_addr(&m.payload),
                expect.parse().unwrap()
            );
            let page = cli.get_remote_page(m.payload.shared_pages()[11]).unwrap();
            st_assert_eq!(&page.bytes()[..m.payload.args_16()[10] as usize], b"queued");
        }
        for (src, dst) in [
            (w4, "10.80.0.99:7000"),
            (c4, "10.80.0.99:7000"),
            (w6, "[fd80::99]:7000"),
            (c6, "[fd80::99]:7000"),
        ] {
            udp_send_and_ack(&rt, &tx, &cli, &mut rx, src, dst).await?;
            st_assert_eq!(udp_queued(&rt, nic, src), 6);
        }

        // Replace IPv4 + IPv6 before polling (TX stall), then queue fresh wildcard sends.
        let new_nets: Vec<ipnetwork::IpNetwork> = ["10.80.0.2/24", "fd80::2/64"]
            .into_iter()
            .map(|s| s.parse().unwrap())
            .collect();
        {
            let mut inner = rt.inner.borrow_mut();
            let dev = &mut inner.devices[nic];
            dev.config.cidrs = new_nets.clone();
            let cidrs = new_nets
                .iter()
                .map(|n| IpCidr::new(n.ip().into(), n.prefix()))
                .collect();
            dev.iface.update_ip_addrs(|a| *a = cidrs);
        }
        rt.rebuild_ip_addresses();
        for (src, dst) in [(w4, "10.80.0.99:7000"), (w6, "[fd80::99]:7000")] {
            udp_send_and_ack(&rt, &tx, &cli, &mut rx, src, dst).await?;
        }
        let mut wire = TestIpWire::default();
        {
            let mut inner = rt.inner.borrow_mut();
            let dev = &mut inner.devices[nic];
            dev.iface.poll(
                moto_netstack::time::Instant::ZERO,
                &mut wire,
                &mut dev.sockets,
            );
            st_assert_eq!(dev.iface.take_udp_tx_unreachable_drops(), 4);
        }
        let emitted: Vec<IpAddr> = wire
            .tx
            .iter()
            .map(|p| match p[0] >> 4 {
                4 => IpAddr::V4(Ipv4Packet::new_checked(p).unwrap().src_addr()),
                6 => IpAddr::V6(Ipv6Packet::new_checked(p).unwrap().src_addr()),
                v => panic!("unexpected IP version {v}"),
            })
            .collect();
        st_assert_eq!(emitted, new_nets.iter().map(|n| n.ip()).collect::<Vec<_>>());

        // Post-retirement: concrete binds fail local delivery (loopback, new/old IP) & wire sends.
        let drops0 = rt.stats.udp_tx_unreachable_drops.get();
        let blocked = [
            (
                c4,
                [
                    "127.0.0.1:6100",
                    "10.80.0.2:6101",
                    "10.80.0.1:6101",
                    "10.80.0.99:7000",
                ],
            ),
            (
                c6,
                [
                    "[::1]:6100",
                    "[fd80::2]:6101",
                    "[fd80::1]:6101",
                    "[fd80::99]:7000",
                ],
            ),
        ];
        for (src, dsts) in blocked {
            for dst in dsts {
                udp_send_and_ack(&rt, &tx, &cli, &mut rx, src, dst).await?;
            }
            st_assert_eq!(udp_queued(&rt, nic, src), 0);
        }
        st_assert_eq!(rt.stats.udp_tx_unreachable_drops.get(), drops0 + 8);
        moto_sdk::async_runtime::yield_now().await;
        st_assert!(rx.recv().now_or_never().is_none());
        {
            let mut inner = rt.inner.borrow_mut();
            for (d, sock) in [(lo, lo4), (lo, lo6), (nic, n4), (nic, n6)] {
                let udp = inner.devices[d]
                    .sockets
                    .get_mut::<moto_netstack::socket::udp::Socket>(sock.into());
                st_assert!(udp.recv().is_err());
            }
        }

        rt.on_connection_done(tx.remote_handle()).await;
        rt.remove_device(nic).await;
        rt.remove_device(lo).await;
        Ok(())
    })
}

#[derive(Default)]
struct TestIpWire {
    rx: std::collections::VecDeque<Vec<u8>>,
    tx: Vec<Vec<u8>>,
}

struct WireRx(Vec<u8>);
impl moto_netstack::phy::RxToken for WireRx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

struct WireTx<'a>(&'a mut Vec<Vec<u8>>);
impl moto_netstack::phy::TxToken for WireTx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> Option<R> {
        let mut buf = vec![0; len];
        let res = f(&mut buf);
        self.0.push(buf);
        Some(res)
    }
}

impl moto_netstack::phy::Device for TestIpWire {
    type RxToken<'a> = WireRx;
    type TxToken<'a> = WireTx<'a>;

    fn receive(
        &mut self,
        _: moto_netstack::time::Instant,
    ) -> Option<(Self::RxToken<'_>, Option<Self::TxToken<'_>>)> {
        Some((WireRx(self.rx.pop_front()?), Some(WireTx(&mut self.tx))))
    }

    fn transmit(&mut self, _: moto_netstack::time::Instant) -> Option<Self::TxToken<'_>> {
        Some(WireTx(&mut self.tx))
    }

    fn capabilities(&self) -> moto_netstack::phy::DeviceCapabilities {
        let mut caps = moto_netstack::phy::DeviceCapabilities::default();
        caps.medium = moto_netstack::phy::Medium::Ip;
        caps.max_transmission_unit = 1500;
        caps
    }
}

fn udp_ipv6_packet(
    src: Ipv6Addr,
    src_port: u16,
    dst: Ipv6Addr,
    dst_port: u16,
    data: &[u8],
) -> Vec<u8> {
    let checksum = ChecksumCapabilities::default();
    let udp = UdpRepr { src_port, dst_port };
    let mut bytes = vec![0; 40 + udp.header_len() + data.len()];
    let mut ip = Ipv6Packet::new_unchecked(&mut bytes[..]);
    Ipv6Repr {
        src_addr: src,
        dst_addr: dst,
        next_header: IpProtocol::Udp,
        payload_len: udp.header_len() + data.len(),
        hop_limit: 64,
    }
    .emit(&mut ip);
    let src_ip = IpAddress::Ipv6(src);
    let dst_ip = IpAddress::Ipv6(dst);
    udp.emit(
        &mut UdpPacket::new_unchecked(ip.payload_mut()),
        &src_ip,
        &dst_ip,
        data.len(),
        |buf| buf.copy_from_slice(data),
        &checksum,
    );
    bytes
}

fn wildcard_representative_addr_demux_and_per_destination_source() -> Result<(), String> {
    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let runtime = runtime()?;
        let ll: Ipv6Addr = "fe80::2".parse().unwrap();
        let router_ll: Ipv6Addr = "fe80::1".parse().unwrap();
        let dep_global: Ipv6Addr = "2001:db8:1::a".parse().unwrap();
        let pref_global: Ipv6Addr = "2001:db8:2::b".parse().unwrap();
        let late_global: Ipv6Addr = "2001:db8:3::c".parse().unwrap();
        let offlink_global: Ipv6Addr = "2001:db8:99::1".parse().unwrap();

        // Install IPv4 + fe80::2/64 first (matching autoconf link-local ordering).
        let index = push_unpolled_device(
            &runtime,
            "nic0",
            &["10.80.0.2/24", "fe80::2/64"],
            vec![
                IpRoute {
                    ip_network: "0.0.0.0/0".parse().unwrap(),
                    gateway: Some("10.80.0.1".parse().unwrap()),
                },
                IpRoute {
                    ip_network: "::/0".parse().unwrap(),
                    gateway: Some(IpAddr::V6(router_ll)),
                },
            ],
            true,
        );
        runtime.rebuild_ip_addresses();

        let poll_wire = |wire: &mut TestIpWire| {
            let mut inner = runtime.inner.borrow_mut();
            let dev = &mut inner.devices[index];
            dev.iface
                .poll(moto_netstack::time::Instant::ZERO, wire, &mut dev.sockets);
        };

        let (sender, client, mut receiver, _server_receiver) = channel(&runtime).await;
        let mut wire = TestIpWire::default();

        // 1. Wildcard `[::]:5300` bound while only `fe80::2` exists refuses off-link
        //    global leaks, sends link-local with `fe80::2`, then automatically picks
        //    `pref_global` once SLAAC/DHCPv6 addresses arrive after bind.
        let early_v6 = udp_bind_with_flags(&runtime, &sender, &mut receiver, "[::]:5300", 0).await;
        st_assert_eq!(
            api_net::get_socket_addr(&early_v6.payload),
            SocketAddr::new(IpAddr::V6(ll), 5300)
        );
        for (peer, expected_ip) in [
            (None, ll),
            (Some("[fe80::99]:9000".parse().unwrap()), ll),
            (
                Some("[2001:db8:99::1]:9000".parse().unwrap()),
                Ipv6Addr::UNSPECIFIED,
            ),
        ] {
            let mut req = api_net::udp_get_local_addr_request(early_v6.handle, peer.as_ref());
            req.id = 1;
            MotoSocket::udp_getsockopt(&runtime, req, &sender)
                .await
                .unwrap();
            let resp = receiver.recv().await.unwrap();
            st_assert_eq!(resp.command, api_net::NetCmd::UdpSocketGetOption as u16);
            st_assert_eq!(resp.flags, 0);
            st_assert_eq!(
                api_net::get_socket_addr(&resp.payload),
                SocketAddr::new(IpAddr::V6(expected_ip), 5300)
            );
        }
        udp_send_and_ack(
            &runtime,
            &sender,
            &client,
            &mut receiver,
            early_v6.handle,
            "[2001:db8:99::1]:9000",
        )
        .await?;
        st_assert_eq!(udp_queued(&runtime, index, early_v6.handle), 0);
        st_assert_eq!(runtime.stats.udp_tx_unreachable_drops.get(), 1);

        udp_send_and_ack(
            &runtime,
            &sender,
            &client,
            &mut receiver,
            early_v6.handle,
            "[fe80::99]:9000",
        )
        .await?;
        poll_wire(&mut wire);
        st_assert_eq!(wire.tx.len(), 1);
        let pkt = Ipv6Packet::new_checked(wire.tx.pop().unwrap()).unwrap();
        st_assert_eq!(pkt.src_addr(), ll);

        {
            let mut inner = runtime.inner.borrow_mut();
            let dev = &mut inner.devices[index];
            dev.config.deprecated_ipv6.push(dep_global);
            dev.iface.update_ip_addrs(|addrs| {
                addrs.push(IpCidr::Ipv6(Ipv6Cidr::new(dep_global, 64)));
                addrs.push(IpCidr::Ipv6(Ipv6Cidr::new(pref_global, 64)));
            });
        }
        runtime.rebuild_ip_addresses();

        for (peer, expected_ip) in [
            (None, pref_global),
            (Some("[fe80::99]:9000".parse().unwrap()), ll),
            (Some("[2001:db8:99::1]:9000".parse().unwrap()), pref_global),
        ] {
            let mut req = api_net::udp_get_local_addr_request(early_v6.handle, peer.as_ref());
            req.id = 1;
            MotoSocket::udp_getsockopt(&runtime, req, &sender)
                .await
                .unwrap();
            let resp = receiver.recv().await.unwrap();
            st_assert_eq!(resp.command, api_net::NetCmd::UdpSocketGetOption as u16);
            st_assert_eq!(resp.flags, 0);
            st_assert_eq!(
                api_net::get_socket_addr(&resp.payload),
                SocketAddr::new(IpAddr::V6(expected_ip), 5300)
            );
        }

        udp_send_and_ack(
            &runtime,
            &sender,
            &client,
            &mut receiver,
            early_v6.handle,
            "[2001:db8:99::1]:9000",
        )
        .await?;
        poll_wire(&mut wire);
        st_assert_eq!(wire.tx.len(), 1);
        let pkt = Ipv6Packet::new_checked(wire.tx.pop().unwrap()).unwrap();
        st_assert_eq!(
            (pkt.src_addr(), pkt.dst_addr()),
            (pref_global, offlink_global)
        );

        let mut drop_early = Msg::new();
        drop_early.command = api_net::NetCmd::UdpSocketDrop as u16;
        drop_early.handle = early_v6.handle;
        MotoSocket::udp_socket_drop(&runtime, drop_early, &sender).unwrap();

        // 2. With fe80::2 first, dep_global second, and pref_global third:
        //    `[::]:5301` reports pref_global as representative `local_addr()`,
        //    coexists with `0.0.0.0:5301`, conflicts with IPv6 binds on port 5301,
        //    and receives datagrams addressed to fe80::2, pref_global, AND late_global.
        let wild_v6 = udp_bind_with_flags(&runtime, &sender, &mut receiver, "[::]:5301", 0).await;
        st_assert_eq!(
            api_net::get_socket_addr(&wild_v6.payload),
            SocketAddr::new(IpAddr::V6(pref_global), 5301)
        );
        let wild_v4 =
            udp_bind_with_flags(&runtime, &sender, &mut receiver, "0.0.0.0:5301", 0).await;
        st_assert_eq!(
            api_net::get_socket_addr(&wild_v4.payload),
            "10.80.0.2:5301".parse().unwrap()
        );
        for (conflict_addr, flags) in [
            ("[::]:5301", 0),
            ("[fe80::2]:5301", 0),
            ("[2001:db8:2::b]:5301", 0),
            ("[2001:db8:2::b]:5301", api_net::UDP_BIND_PHYSICAL_TRANSPORT),
        ] {
            let mut req = api_net::bind_udp_socket_request(&conflict_addr.parse().unwrap(), 0);
            req.flags = flags;
            st_assert_eq!(
                MotoSocket::udp_bind(&runtime, req, &sender)
                    .await
                    .unwrap_err()
                    .kind(),
                ErrorKind::AddrInUse
            );
        }

        runtime.inner.borrow_mut().devices[index]
            .iface
            .update_ip_addrs(|addrs| addrs.push(IpCidr::Ipv6(Ipv6Cidr::new(late_global, 64))));
        runtime.rebuild_ip_addresses();

        for (src, dst, body) in [
            (router_ll, ll, &b"rx-ll"[..]),
            (offlink_global, pref_global, &b"rx-pref"[..]),
            (offlink_global, late_global, &b"rx-late"[..]),
        ] {
            wire.rx
                .push_back(udp_ipv6_packet(src, 7000, dst, 5301, body));
            poll_wire(&mut wire);
            let rx = receiver.recv().await.unwrap();
            st_assert_eq!(rx.command, api_net::NetCmd::UdpSocketTxRx as u16);
            st_assert_eq!(rx.handle, wild_v6.handle);
            st_assert_eq!(
                api_net::get_socket_addr(&rx.payload),
                SocketAddr::new(IpAddr::V6(src), 7000)
            );
            let len = rx.payload.args_16()[10] as usize;
            let page = client
                .get_remote_page(rx.payload.shared_pages()[11])
                .unwrap();
            st_assert_eq!(&page.bytes()[..len], body);
        }

        for (remote, expected_src) in [
            ("[fe80::99]:9001", ll),
            ("[2001:db8:99::1]:9002", pref_global),
            ("[2001:db8:3::99]:9002", late_global),
        ] {
            let peer: SocketAddr = remote.parse().unwrap();
            let mut req = api_net::udp_get_local_addr_request(wild_v6.handle, Some(&peer));
            req.id = 1;
            MotoSocket::udp_getsockopt(&runtime, req, &sender)
                .await
                .unwrap();
            let resp = receiver.recv().await.unwrap();
            st_assert_eq!(resp.command, api_net::NetCmd::UdpSocketGetOption as u16);
            st_assert_eq!(resp.flags, 0);
            st_assert_eq!(
                api_net::get_socket_addr(&resp.payload),
                SocketAddr::new(IpAddr::V6(expected_src), 5301)
            );

            udp_send_and_ack(
                &runtime,
                &sender,
                &client,
                &mut receiver,
                wild_v6.handle,
                remote,
            )
            .await?;
            poll_wire(&mut wire);
            st_assert_eq!(wire.tx.len(), 1);
            let pkt = Ipv6Packet::new_checked(wire.tx.pop().unwrap()).unwrap();
            st_assert_eq!(pkt.src_addr(), expected_src);
        }

        // 3. Explicit concrete IPv6 binds and physical transports coexist across
        //    distinct local IPs on port 5302, block `[::]:5302`, and stay pinned.
        let explicit_ll =
            udp_bind_with_flags(&runtime, &sender, &mut receiver, "[fe80::2]:5302", 0).await;
        let explicit_dep =
            udp_bind_with_flags(&runtime, &sender, &mut receiver, "[2001:db8:1::a]:5302", 0).await;
        let transport = udp_bind_with_flags(
            &runtime,
            &sender,
            &mut receiver,
            "[2001:db8:2::b]:5302",
            api_net::UDP_BIND_PHYSICAL_TRANSPORT,
        )
        .await;
        st_assert_eq!(
            MotoSocket::udp_bind(
                &runtime,
                api_net::bind_udp_socket_request(&"[::]:5302".parse().unwrap(), 0),
                &sender,
            )
            .await
            .unwrap_err()
            .kind(),
            ErrorKind::AddrInUse
        );
        for (handle, remote, pinned_src) in [
            (explicit_ll.handle, "[fe80::99]:9003", ll),
            (explicit_dep.handle, "[2001:db8:99::1]:9004", dep_global),
            (transport.handle, "[2001:db8:99::1]:9005", pref_global),
        ] {
            udp_send_and_ack(&runtime, &sender, &client, &mut receiver, handle, remote).await?;
            poll_wire(&mut wire);
            st_assert_eq!(wire.tx.len(), 1);
            let pkt = Ipv6Packet::new_checked(wire.tx.pop().unwrap()).unwrap();
            st_assert_eq!(pkt.src_addr(), pinned_src);
        }
        // Wildcard IPv4 applies the same longest-prefix rule as `find_route`:
        // a /32 gateway via a second subnet beats connected /24, while a tying
        // /24 gateway loses to connected /24.
        {
            let mut inner = runtime.inner.borrow_mut();
            let dev = &mut inner.devices[index];
            let second_net: ipnetwork::IpNetwork = "192.168.1.2/24".parse().unwrap();
            let host_route = IpRoute {
                ip_network: "10.80.0.99/32".parse().unwrap(),
                gateway: Some("192.168.1.1".parse().unwrap()),
            };
            let tie_route = IpRoute {
                ip_network: "10.80.0.0/24".parse().unwrap(),
                gateway: Some("192.168.1.1".parse().unwrap()),
            };
            dev.config.cidrs.push(second_net);
            dev.config.routes.push(host_route);
            dev.config.routes.push(tie_route);
            dev.iface.update_ip_addrs(|addrs| {
                addrs.push(IpCidr::Ipv4(moto_netstack::wire::Ipv4Cidr::new(
                    Ipv4Addr::new(192, 168, 1, 2),
                    24,
                )));
            });
            dev.iface.routes_mut().update(|routes| {
                routes.push(moto_netstack::iface::Route {
                    cidr: IpCidr::Ipv4(moto_netstack::wire::Ipv4Cidr::new(
                        Ipv4Addr::new(10, 80, 0, 99),
                        32,
                    )),
                    via_router: Some(IpAddress::v4(192, 168, 1, 1)),
                    preferred_until: None,
                    expires_at: None,
                });
                routes.push(moto_netstack::iface::Route {
                    cidr: IpCidr::Ipv4(moto_netstack::wire::Ipv4Cidr::new(
                        Ipv4Addr::new(10, 80, 0, 0),
                        24,
                    )),
                    via_router: Some(IpAddress::v4(192, 168, 1, 1)),
                    preferred_until: None,
                    expires_at: None,
                });
            });
        }
        runtime.rebuild_ip_addresses();
        for (remote, expected_src) in [
            ("10.80.0.99:9006", Ipv4Addr::new(192, 168, 1, 2)),
            ("10.80.0.50:9007", Ipv4Addr::new(10, 80, 0, 2)),
            ("10.80.0.2:9008", Ipv4Addr::new(10, 80, 0, 2)),
        ] {
            let peer: SocketAddr = remote.parse().unwrap();
            st_assert_eq!(
                runtime.find_route(&peer.ip()),
                Some((index, IpAddr::V4(expected_src)))
            );
            let mut req = api_net::udp_get_local_addr_request(wild_v4.handle, Some(&peer));
            req.id = 1;
            MotoSocket::udp_getsockopt(&runtime, req, &sender)
                .await
                .unwrap();
            let resp = receiver.recv().await.unwrap();
            st_assert_eq!(resp.command, api_net::NetCmd::UdpSocketGetOption as u16);
            st_assert_eq!(
                api_net::get_socket_addr(&resp.payload),
                SocketAddr::new(IpAddr::V4(expected_src), 5301)
            );
            if peer.ip() != IpAddr::V4(Ipv4Addr::new(10, 80, 0, 2)) {
                udp_send_and_ack(
                    &runtime,
                    &sender,
                    &client,
                    &mut receiver,
                    wild_v4.handle,
                    remote,
                )
                .await?;
                poll_wire(&mut wire);
                st_assert_eq!(wire.tx.len(), 1);
                let pkt =
                    moto_netstack::wire::Ipv4Packet::new_checked(wire.tx.pop().unwrap()).unwrap();
                st_assert_eq!(pkt.src_addr(), expected_src);
            }
        }

        // Withdrawing every IPv6 address on the bound device invalidates the
        // concrete physical transport and never reports a dead bind-time IP for
        // `wild_v6`.
        runtime.inner.borrow_mut().devices[index]
            .iface
            .update_ip_addrs(|addrs| addrs.retain(|c| matches!(c, IpCidr::Ipv4(_))));
        runtime.rebuild_ip_addresses();
        let notice = receiver.recv().await.unwrap();
        st_assert_eq!(
            notice.command,
            api_net::NetCmd::EvtUdpSocketInvalidated as u16
        );
        st_assert_eq!(notice.handle, transport.handle);
        for peer in [None, Some("[2001:db8:99::1]:9002".parse().unwrap())] {
            let mut req = api_net::udp_get_local_addr_request(wild_v6.handle, peer.as_ref());
            req.id = 1;
            MotoSocket::udp_getsockopt(&runtime, req, &sender)
                .await
                .unwrap();
            let resp = receiver.recv().await.unwrap();
            st_assert_eq!(resp.command, api_net::NetCmd::UdpSocketGetOption as u16);
            st_assert_eq!(resp.flags, 0);
            st_assert_eq!(
                api_net::get_socket_addr(&resp.payload),
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 5301)
            );
        }

        runtime.on_connection_done(sender.remote_handle()).await;
        runtime.remove_device(index).await;
        Ok(())
    })
}
