#![cfg(target_os = "motor")]

use core::net::{IpAddr, SocketAddr};
use core::time::Duration;

use moto_rt::Error;
use moto_sdk::async_runtime::LocalRuntime;
use moto_sdk::ipc::io_channel::{self, IoPage, Msg, PAGE_SIZE, Payload, Sender};
use moto_sdk::sys_io::{api_fs, api_net, api_vsock};

const LEN: u32 = (2 * PAGE_SIZE + 1) as u32;

async fn check_list(
    from: &Sender,
    to: &Sender,
    encode: impl Fn(Vec<IoPage>) -> Msg,
    consume: impl Fn(Msg, &Sender),
) {
    let held = to.alloc_page(1).await.unwrap();
    for position in 0..3 {
        for duplicate in [false, true] {
            let mut msg = encode(from.alloc_pages(3, 7).await.unwrap());
            let ids = msg.payload.shared_pages_mut();
            // Return the displaced donation, then substitute either a
            // local slot or a second reference to one of the donations.
            drop(to.get_remote_page(ids[position]).unwrap());
            ids[position] = if duplicate {
                ids[(position + 1) % 3]
            } else {
                ids[0] ^ (1 << 15)
            };
            consume(msg, to);
            for mask in [1, 2, 4] {
                assert!(from.may_alloc_page(mask));
            }
            assert!(!to.may_alloc_page(1));
        }
    }
    drop(held);
}

#[test]
fn rejected_page_lists_release_each_donation_once() {
    LocalRuntime::new().block_on(async {
        let listener = io_channel::listen("sdk_page_lists");
        let (client, _rx) = io_channel::connect("sdk_page_lists").unwrap();
        let (server, _requests) = listener.await.unwrap();

        let write = |pages| api_fs::write_multi_msg_encode(1, 0, LEN, pages);
        check_list(&client, &server, write, |msg, to| {
            assert_eq!(
                api_fs::write_multi_msg_decode(msg, to).err(),
                Some(Error::InvalidArgument)
            );
        })
        .await;
        check_list(&client, &server, write, |msg, to| {
            api_fs::release_donated_pages(&msg, to)
        })
        .await;
        check_list(
            &server,
            &client,
            |pages| api_fs::read_multi_resp_encode(1, LEN, pages),
            |msg, to| {
                assert_eq!(
                    api_fs::read_multi_resp_decode(msg, to).err(),
                    Some(Error::InvalidArgument)
                );
            },
        )
        .await;

        let pages = server.alloc_pages(2, 3).await.unwrap();
        let invalid = api_fs::read_multi_resp_encode(1, LEN, pages);
        assert_eq!(
            api_fs::read_multi_resp_decode(invalid, &client).err(),
            Some(Error::InvalidData)
        );
        assert!(server.may_alloc_page(1) && server.may_alloc_page(2));

        let ids = |pages: Vec<IoPage>| pages.into_iter().map(IoPage::into_u16).collect::<Vec<_>>();
        let tcp = |pages| api_net::tcp_stream_tx_multi_msg(1, &ids(pages), LEN, 0);
        check_list(&client, &server, tcp, |msg, to| {
            assert_eq!(
                api_net::tcp_stream_tx_multi_decode(&msg, to).err(),
                Some(Error::InvalidArgument)
            );
        })
        .await;

        let vsock = |pages| api_vsock::stream_tx_multi_msg(1, &ids(pages), LEN, 0);
        check_list(&client, &server, vsock, |msg, to| {
            assert_eq!(
                api_vsock::stream_tx_multi_decode(&msg, to).err(),
                Some(Error::InvalidArgument)
            );
        })
        .await;
        check_list(&client, &server, vsock, |msg, to| {
            api_vsock::release_donated_pages(&msg, to)
        })
        .await;
    });
}

#[test]
fn accepted_local_addr_round_trips_without_clobbering_remote_addr() {
    let fresh = Msg::new();
    assert_eq!(api_net::get_accepted_local_addr(&fresh), None);
    let req = api_net::accept_tcp_listener_request(0xdead_beef, api_net::io_subchannel_mask(2));
    assert_eq!(api_net::get_accepted_local_addr(&req), None);

    let locals: [SocketAddr; 5] = [
        "127.0.0.1:1".parse().unwrap(),
        "192.0.2.42:65535".parse().unwrap(),
        "[::1]:8080".parse().unwrap(),
        "[fe80::1234:56ff:fe78:9abc]:443".parse().unwrap(),
        "[2001:db8:1234:5678:9abc:def0:1357:2468]:3342"
            .parse()
            .unwrap(),
    ];
    let remotes: [SocketAddr; 3] = [
        "203.0.113.7:54321".parse().unwrap(),
        "[fe80::abcd:ef01:2345:6789]:60000".parse().unwrap(),
        "[2001:db8:feed:face:cafe:beef:1111:2222]:12345"
            .parse()
            .unwrap(),
    ];

    for local in locals {
        for remote in remotes {
            for remote_first in [true, false] {
                let mut msg = api_net::accept_tcp_listener_request(
                    0x1111_2222_3333_4444,
                    api_net::io_subchannel_mask(1),
                );
                msg.id = 0x5566_7788_99aa_bbcc;
                msg.handle = 0xfeed_cafe_dead_beef;
                msg.status = moto_rt::E_OK;

                if remote_first {
                    api_net::put_socket_addr(&mut msg.payload, &remote);
                    api_net::put_accepted_local_addr(&mut msg, &local);
                } else {
                    api_net::put_accepted_local_addr(&mut msg, &local);
                    api_net::put_socket_addr(&mut msg.payload, &remote);
                }

                assert_eq!(api_net::get_accepted_local_addr(&msg), Some(local));
                assert_eq!(api_net::get_socket_addr(&msg.payload), remote);
                assert_eq!(msg.id, 0x5566_7788_99aa_bbcc);
                assert_eq!(msg.handle, 0xfeed_cafe_dead_beef);
                assert_eq!(msg.command, api_net::NetCmd::TcpListenerAccept as u16);
                assert_eq!(msg.status, moto_rt::E_OK);
            }
        }
    }
}

#[test]
fn test_get_put_ip_addr() {
    let mut payload = Payload::new_zeroed();

    for addr_in in ["0.0.0.0", "::", "192.0.2.7", "2001:db8::7", "198.51.100.9"] {
        let addr_in: IpAddr = addr_in.parse().unwrap();
        api_net::put_ip_addr(&mut payload, &addr_in);
        assert_eq!(addr_in, api_net::get_ip_addr(&payload));
    }
}

#[test]
fn test_get_put_socket_addr() {
    let mut payload = Payload::new_zeroed();

    for addr_in in [
        "[ff:ff:ff::ff:ff:ff]:1234",
        "0.0.0.0:0",
        "[::]:0",
        "192.0.2.7:65535",
    ] {
        let addr_in: SocketAddr = addr_in.parse().unwrap();
        api_net::put_socket_addr(&mut payload, &addr_in);
        assert_eq!(addr_in, api_net::get_socket_addr(&payload));
    }
}

#[test]
fn test_icmp_echo_codec() {
    let destination: IpAddr = "2001:db8::7".parse().unwrap();
    let mut msg =
        api_net::icmp_echo_request(destination, 42, 56, Duration::from_millis(1500)).unwrap();
    msg.id = 9;

    assert_eq!(
        api_net::decode_icmp_echo_request(&msg).unwrap(),
        api_net::IcmpEchoRequest {
            destination,
            sequence: 42,
            data_len: 56,
            timeout_ms: 1500,
        }
    );

    let source: IpAddr = "2001:db8::8".parse().unwrap();
    let msg = api_net::encode_icmp_echo_response(msg, source, Duration::from_nanos(123_456));
    assert_eq!(
        api_net::decode_icmp_echo_response(&msg).unwrap(),
        api_net::IcmpEchoResponse {
            source,
            rtt_ns: 123_456,
        }
    );
}

#[test]
fn test_icmp_echo_rejects_bad_bounds() {
    assert!(matches!(
        api_net::icmp_echo_request("192.0.2.1".parse().unwrap(), 0, 0, Duration::ZERO),
        Err(Error::InvalidArgument)
    ));
    assert!(matches!(
        api_net::icmp_echo_request("0.0.0.0".parse().unwrap(), 0, 0, Duration::from_secs(1)),
        Err(Error::InvalidArgument)
    ));
    assert!(matches!(
        api_net::icmp_echo_request(
            "192.0.2.1".parse().unwrap(),
            0,
            0,
            Duration::from_millis(api_net::ICMP_ECHO_MAX_TIMEOUT_MS as u64)
                + Duration::from_nanos(1),
        ),
        Err(Error::InvalidArgument)
    ));
}

#[test]
fn test_icmp_echo_error_response() {
    let mut msg =
        api_net::icmp_echo_request("192.0.2.1".parse().unwrap(), 1, 8, Duration::from_secs(1))
            .unwrap();
    msg.id = 1;
    msg.status = moto_rt::E_TIMED_OUT;

    assert!(matches!(
        api_net::decode_icmp_echo_response(&msg),
        Err(Error::TimedOut)
    ));
}

#[test]
fn test_bind_udp_socket_for_remote_request() {
    let remote_addr: SocketAddr = "[2001:db8::1]:53".parse().unwrap();
    let msg = api_net::bind_udp_socket_for_remote_request(&remote_addr, 3);

    assert_eq!(msg.command, api_net::NetCmd::UdpSocketBindForRemote as u16);
    assert_eq!(api_net::get_socket_addr(&msg.payload), remote_addr);
    assert_eq!(msg.payload.args_8()[23], 3);
    assert!(api_net::NetCmd::UdpSocketBindForRemote.is_udp());
}

#[test]
fn test_tcp_stream_connect_timeout_codec() {
    use moto_rt::time::Instant;

    assert_eq!(api_net::tcp_stream_connect_timeout(&Msg::new()), None);

    let addrs: [SocketAddr; 2] = [
        "192.0.2.7:443".parse().unwrap(),
        "[2001:db8:feed:face::7]:8443".parse().unwrap(),
    ];
    let ticks: [u64; 9] = [
        1,
        (1_u64 << 27) - 1,
        1_u64 << 27,
        (1_u64 << 27) + 1,
        0x0123_4567_89ab_cdef,
        (u64::from(u32::MAX) << 27) | ((1_u64 << 27) - 1),
        (1_u64 << 63) | 1,
        u64::MAX - 1,
        Instant::infinite_future().as_u64(),
    ];

    for (subchannel, addr) in addrs.iter().enumerate() {
        let subchannel = subchannel as u8;
        let no_deadline = api_net::tcp_stream_connect_request(addr, subchannel);
        assert_eq!(
            no_deadline.command,
            api_net::NetCmd::TcpStreamConnect as u16
        );
        assert_eq!(no_deadline.handle, 0);
        assert_eq!(no_deadline.flags, 0);
        assert_eq!(api_net::get_socket_addr(&no_deadline.payload), *addr);
        assert_eq!(no_deadline.payload.args_8()[23], subchannel);
        assert_eq!(api_net::tcp_stream_connect_timeout(&no_deadline), None);

        let nan_deadline =
            api_net::tcp_stream_connect_timeout_request(addr, subchannel, Instant::nan());
        assert_eq!(api_net::tcp_stream_connect_timeout(&nan_deadline), None);

        for raw in ticks {
            let deadline = Instant::from_u64(raw);
            let mut msg = api_net::tcp_stream_connect_timeout_request(addr, subchannel, deadline);
            assert_eq!(msg.command, api_net::NetCmd::TcpStreamConnect as u16);
            assert_eq!(msg.handle, 0);
            assert_eq!(msg.flags, 0);
            assert_eq!(api_net::get_socket_addr(&msg.payload), *addr);
            assert_eq!(msg.payload.args_8()[23], subchannel);
            assert_eq!(api_net::tcp_stream_connect_timeout(&msg), Some(deadline));

            // Setting buffer-size codes, request id, or response socket handle must
            // not disturb the encoded deadline.
            msg.id = 0x1122_3344_5566_7788;
            msg.handle = 0xdead_beef_cafe_babe;
            msg.payload.args_8_mut()[api_net::TCP_BUF_SIZE_POS_RX] =
                api_net::tcp_buf_size_to_code(64 * 1024);
            msg.payload.args_8_mut()[api_net::TCP_BUF_SIZE_POS_TX] =
                api_net::tcp_buf_size_to_code(128 * 1024);
            assert_eq!(api_net::tcp_stream_connect_timeout(&msg), Some(deadline));
            assert_eq!(api_net::get_socket_addr(&msg.payload), *addr);
            assert_eq!(msg.payload.args_8()[23], subchannel);
        }
    }
}
