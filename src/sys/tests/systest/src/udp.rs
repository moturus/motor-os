#![allow(clippy::slow_vector_initialization)]

use std::sync::Arc;

use moto_sdk::io::net::udp::UdpSocket as NativeUdpSocket;
use moto_sdk::ipc::io_channel;

fn test_udp_basic() {
    let a1 = std::net::SocketAddr::parse_ascii(b"127.0.0.1:1234").unwrap();
    let a2 = std::net::SocketAddr::parse_ascii(b"127.0.0.1:5678").unwrap();
    let s1 = std::net::UdpSocket::bind(a1).unwrap();
    let s2 = std::net::UdpSocket::bind(a2).unwrap();

    assert_eq!(a1, s1.local_addr().unwrap());
    assert_eq!(a2, s2.local_addr().unwrap());

    let buf1 = [7; 10];
    assert_eq!(buf1.len(), s1.send_to(&buf1, a2).unwrap());

    let mut buf2 = [0; 100];

    let (amt, src) = s2.peek_from(&mut buf2).unwrap();
    assert_eq!(amt, buf1.len());
    assert_eq!(src, a1);
    assert_eq!(&buf1, &buf2[0..amt]);

    let (amt, src) = s2.recv_from(&mut buf2).unwrap();

    assert_eq!(amt, buf1.len());
    assert_eq!(src, a1);
    assert_eq!(&buf1, &buf2[0..amt]);

    println!("-- test_udp_basic() PASS");
}

fn test_udp_wildcard_bind_selects_address() {
    let v4 = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let v4_addr = v4.local_addr().unwrap();
    assert!(v4_addr.is_ipv4());
    assert!(!v4_addr.ip().is_unspecified());
    assert!(!v4_addr.ip().is_loopback());
    assert_ne!(v4_addr.port(), 0);

    let v4_fixed = std::net::UdpSocket::bind("0.0.0.0:3341").unwrap();
    let v4_fixed_addr = v4_fixed.local_addr().unwrap();
    assert_eq!(v4_fixed_addr.ip(), v4_addr.ip());
    assert_eq!(v4_fixed_addr.port(), 3341);

    let v6 = std::net::UdpSocket::bind("[::]:0").unwrap();
    let v6_addr = v6.local_addr().unwrap();
    assert!(v6_addr.is_ipv6());
    assert!(!v6_addr.ip().is_unspecified());
    assert!(!v6_addr.ip().is_loopback());
    assert_ne!(v6_addr.port(), 0);
    let v6_unspec = std::net::SocketAddr::new(
        std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        v6_addr.port(),
    );

    // Connecting to an unselectable peer (port 0) resolves `local_addr()` to
    // `[::]:port` via `sys-io` rather than returning the cached `v6_addr`.
    v6.connect("[2001:db8::1]:0").unwrap();
    assert_eq!(v6.local_addr().unwrap(), v6_unspec);

    // Reconnecting to a valid IPv6 peer restores the selected source and
    // matches the delivered `recv_from` source endpoint.
    let v6_peer = std::net::UdpSocket::bind(std::net::SocketAddr::new(v6_addr.ip(), 0)).unwrap();
    let v6_peer_addr = v6_peer.local_addr().unwrap();
    v6.connect(v6_peer_addr).unwrap();
    assert_eq!(v6.local_addr().unwrap(), v6_addr);
    assert_eq!(v6.send(b"ping6").unwrap(), 5);
    let mut buf = [0u8; 8];
    let (n, from6) = v6_peer.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"ping6");
    assert_eq!(from6, v6_addr);

    // Connected IPv4 wildcard `local_addr()` matches the delivered source.
    let v4_peer = std::net::UdpSocket::bind(std::net::SocketAddr::new(v4_addr.ip(), 0)).unwrap();
    let v4_peer_addr = v4_peer.local_addr().unwrap();
    v4.connect(v4_peer_addr).unwrap();
    let v4_connected = v4.local_addr().unwrap();
    assert_eq!(v4.send(b"ping").unwrap(), 4);
    let (n, from) = v4_peer.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"ping");
    assert_eq!(from, v4_connected);

    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        if crate::has_interactive() {
            v6.connect("[fd42:e::2]:9000").unwrap();
            assert_eq!(v6.local_addr().unwrap(), v6_addr);
            let device =
                moto_sdk::io::ip_device::IpDevice::register(&crate::ip_device_live::config(14))
                    .await
                    .unwrap();
            assert_eq!(v6.local_addr().unwrap(), v6_unspec);
            device.unregister().await.unwrap();
            assert_eq!(v6.local_addr().unwrap(), v6_addr);
        }

        let (client, driver_task) = crate::net_harness::host_channel().await;
        {
            let wild = NativeUdpSocket::bind_reserved(
                client.try_reserve().unwrap(),
                &"[::]:0".parse().unwrap(),
                None,
            )
            .await
            .unwrap();
            assert!(wild.is_wildcard_bind());
            let port = wild.local_addr().port();
            wild.connect(&"[2001:db8::1]:0".parse().unwrap());
            assert_eq!(
                wild.resolve_local_addr_async().await.unwrap(),
                std::net::SocketAddr::new(
                    std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                    port,
                )
            );
            wild.connect(&"[2001:db8::1]:53".parse().unwrap());
            assert_eq!(
                wild.resolve_local_addr_async().await.unwrap(),
                std::net::SocketAddr::new(v6_addr.ip(), port)
            );
            wild.close();
            assert_eq!(
                wild.resolve_local_addr_async().await,
                Err(moto_rt::E_NOT_CONNECTED)
            );
        }
        crate::net_harness::drain_host_channel(client, driver_task).await;
    });

    println!("-- test_udp_wildcard_bind_selects_address() PASS");
}

pub fn test_udp_local_delivery() {
    use std::net::{SocketAddr, UdpSocket};
    use std::time::Duration;

    for wildcard in ["0.0.0.0:0", "[::]:0"] {
        let first = UdpSocket::bind(wildcard).unwrap();
        let address = first.local_addr().unwrap();
        assert!(!address.ip().is_loopback());
        assert!(!address.ip().is_unspecified());
        let second = UdpSocket::bind(SocketAddr::new(address.ip(), 0)).unwrap();
        for socket in [&first, &second] {
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
        }

        // Exercise both binding forms, both directions, and the sender itself.
        // The largest datagram also crosses the socket IPC fragment boundary.
        let mut received = vec![0; moto_rt::net::MAX_UDP_PAYLOAD];
        for size in [1, 0, 1420, 4096, moto_rt::net::MAX_UDP_PAYLOAD] {
            let payload: Vec<u8> = (0..size)
                .map(|i| (i.wrapping_mul(37) & 255) as u8)
                .collect();
            for (sender, receiver) in [(&first, &second), (&second, &first), (&first, &first)] {
                let source = sender.local_addr().unwrap();
                let destination = receiver.local_addr().unwrap();
                assert_eq!(sender.send_to(&payload, destination).unwrap(), size);
                let (len, from) = receiver.recv_from(&mut received).unwrap_or_else(|err| {
                    panic!("local UDP {source} -> {destination} ({size} bytes): {err}")
                });
                assert_eq!(from, source);
                assert_eq!(len, size);
                assert_eq!(&received[..len], payload);
            }
        }

        second.connect(address).unwrap();
        let third = UdpSocket::bind(SocketAddr::new(address.ip(), 0)).unwrap();
        let destination = second.local_addr().unwrap();
        third.send_to(b"unconnected peer", destination).unwrap();
        first.send_to(b"connected peer", destination).unwrap();
        let len = second.recv(&mut received).unwrap();
        assert_eq!(&received[..len], b"connected peer");
        println!("-- local UDP delivery on {} PASS", address.ip());
    }
}

fn test_native_udp_ttl() {
    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let (client, driver_task) = crate::net_harness::host_channel().await;
        {
            let socket = NativeUdpSocket::bind_reserved(
                client.try_reserve().unwrap(),
                &"127.0.0.1:0".parse().unwrap(),
                None,
            )
            .await
            .unwrap();
            assert_eq!(socket.ttl_async().await.unwrap(), 64);
            socket.set_ttl_async(37).await.unwrap();
            assert_eq!(socket.ttl_async().await.unwrap(), 37);
            assert_eq!(
                socket.set_ttl_async(0).await,
                Err(moto_rt::E_INVALID_ARGUMENT)
            );
            assert_eq!(
                socket.set_ttl_async(u8::MAX as u32 + 1).await,
                Err(moto_rt::E_INVALID_ARGUMENT)
            );
        }
        crate::net_harness::drain_host_channel(client, driver_task).await;
    });
    println!("-- test_native_udp_ttl() PASS");
}

fn test_native_udp_size_limit() {
    moto_sdk::async_runtime::LocalRuntime::new().block_on(async {
        let (client, driver_task) = crate::net_harness::host_channel().await;
        {
            let socket = NativeUdpSocket::bind_reserved(
                client.try_reserve().unwrap(),
                &"127.0.0.1:0".parse().unwrap(),
                None,
            )
            .await
            .unwrap();
            let destination = "127.0.0.1:9".parse().unwrap();
            let oversized = vec![0; moto_rt::net::MAX_UDP_PAYLOAD + 1];
            assert_eq!(
                socket.try_send_to(&oversized, &destination),
                Err(moto_rt::E_INVALID_ARGUMENT)
            );
            assert_eq!(
                socket.send_to_future(&oversized, &destination).await,
                Err(moto_rt::E_INVALID_ARGUMENT)
            );
        }
        crate::net_harness::drain_host_channel(client, driver_task).await;
    });
    println!("-- test_native_udp_size_limit() PASS");
}

/// The UDP TTL option through the POSIX ABI, which reaches the same remote
/// RPCs as [`test_native_udp_ttl`] but through the blocking bridge.
fn test_posix_udp_ttl() {
    use std::os::fd::AsRawFd;

    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let fd = socket.as_raw_fd();

    assert_eq!(moto_rt::net::ttl(fd).unwrap(), 64);
    moto_rt::net::set_ttl(fd, 37).unwrap();
    assert_eq!(moto_rt::net::ttl(fd).unwrap(), 37);
    assert_eq!(
        moto_rt::net::set_ttl(fd, u8::MAX as u32 + 1),
        Err(moto_rt::Error::InvalidArgument)
    );
    assert_eq!(moto_rt::net::ttl(fd).unwrap(), 37);

    println!("-- test_posix_udp_ttl() PASS");
}

fn test_unsupported_udp_options_return_errors() {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::os::fd::AsRawFd;

    fn assert_unsupported<T: core::fmt::Debug>(result: std::io::Result<T>) {
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::Unsupported);
    }

    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    assert_unsupported(socket.set_broadcast(true));
    assert_unsupported(socket.broadcast());
    assert_unsupported(socket.set_multicast_loop_v4(true));
    assert_unsupported(socket.multicast_loop_v4());
    assert_unsupported(socket.set_multicast_ttl_v4(2));
    assert_unsupported(socket.multicast_ttl_v4());
    assert_unsupported(socket.set_multicast_loop_v6(true));
    assert_unsupported(socket.multicast_loop_v6());

    let multicast_v4 = "239.1.2.3".parse().unwrap();
    assert_unsupported(socket.join_multicast_v4(&multicast_v4, &Ipv4Addr::UNSPECIFIED));
    assert_unsupported(socket.leave_multicast_v4(&multicast_v4, &Ipv4Addr::UNSPECIFIED));
    let multicast_v6: Ipv6Addr = "ff02::1".parse().unwrap();
    assert_unsupported(socket.join_multicast_v6(&multicast_v6, 0));
    assert_unsupported(socket.leave_multicast_v6(&multicast_v6, 0));

    let fd = socket.as_raw_fd();
    assert_eq!(
        moto_rt::net::set_only_v6(fd, true),
        Err(moto_rt::Error::NotImplemented)
    );
    assert_eq!(
        moto_rt::net::only_v6(fd),
        Err(moto_rt::Error::NotImplemented)
    );

    println!("-- test_unsupported_udp_options_return_errors() PASS");
}

/// Exercise source fragmentation and reassembly through the real tap device.
pub fn test_tap_udp_fragmentation(destination: &str) {
    // Above every supported Ethernet IP MTU, but small enough to keep failures
    // easy to diagnose and independent of the maximum-datagram boundary tests.
    const PAYLOAD_LEN: usize = 4096;

    let destination: std::net::SocketAddr = destination.parse().unwrap();
    let local = match destination {
        std::net::SocketAddr::V4(_) => "192.168.4.2:0",
        std::net::SocketAddr::V6(_) => "[2001:db8::2]:0",
    };
    let socket = std::net::UdpSocket::bind(local).unwrap();
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();

    let payload: Vec<u8> = (0..PAYLOAD_LEN)
        .map(|offset| (offset.wrapping_mul(37).wrapping_add(11) & 0xff) as u8)
        .collect();
    assert_eq!(
        socket.send_to(&payload, destination).unwrap(),
        payload.len()
    );

    let mut echoed = vec![0_u8; PAYLOAD_LEN + 1];
    let (len, source) = socket.recv_from(&mut echoed).unwrap();
    assert_eq!(source, destination);
    assert_eq!(len, payload.len());
    assert_eq!(&echoed[..len], payload);
    println!("-- tap UDP fragmentation via {destination} PASS");
}

fn test_udp_large_packets() {
    let a1 = std::net::SocketAddr::parse_ascii(b"127.0.0.1:1234").unwrap();
    let a2 = std::net::SocketAddr::parse_ascii(b"127.0.0.1:5678").unwrap();
    let s1 = std::net::UdpSocket::bind(a1).unwrap();
    let s2 = std::net::UdpSocket::bind(a2).unwrap();

    let oversized = vec![0; moto_rt::net::MAX_UDP_PAYLOAD + 1];
    assert_eq!(
        s1.send_to(&oversized, a2).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );

    let mut buf1 = vec![];
    buf1.resize(moto_rt::net::MAX_UDP_PAYLOAD, 0);

    let mut buf2 = vec![];
    buf2.resize(moto_rt::net::MAX_UDP_PAYLOAD, 0);

    #[cfg(debug_assertions)]
    const NUM_PACKETS: i32 = 10;
    #[cfg(not(debug_assertions))]
    const NUM_PACKETS: i32 = 100;

    let started = std::time::Instant::now();
    for idx in 0..NUM_PACKETS {
        buf1[4097] = (idx % 255) as u8;
        assert_eq!(buf1.len(), s1.send_to(&buf1, a2).unwrap());
        let (amt, src) = s2.recv_from(&mut buf2).unwrap();

        assert_eq!(amt, buf1.len());
        assert_eq!(src, a1);
        assert_eq!(buf2[4097], (idx % 255) as u8);
    }
    let elapsed = started.elapsed();

    println!(
        "-- test_udp_large_packets() PASS: {} usec/roundtrip",
        elapsed.as_micros() / (NUM_PACKETS as u128)
    );
}

fn test_udp_double_bind() {
    use std::os::fd::AsRawFd;

    let addr = std::net::SocketAddr::parse_ascii(b"127.0.0.1:1234").unwrap();
    let sock = std::net::UdpSocket::bind(addr).unwrap();
    assert!(std::net::UdpSocket::bind(addr).is_err()); // Can't bind again to the same address.
    let alias = moto_rt::fs::duplicate(sock.as_raw_fd()).unwrap();
    drop(sock);
    assert!(std::net::UdpSocket::bind(addr).is_err());
    moto_rt::fs::close(alias).unwrap();
    // Closing the socket releases its address before drop() returns, so the
    // rebind needs no wait; see udp_rebind_after_close_test.
    let _ = std::net::UdpSocket::bind(addr).unwrap();
    println!("-- test_udp_double_bind() PASS");
}

fn test_udp_duplicate_during_close() {
    use std::net::UdpSocket;
    use std::os::fd::AsRawFd;
    use std::sync::Barrier;

    for _ in 0..32 {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let fd = socket.as_raw_fd();
        let start = Barrier::new(2);
        let duplicate = std::thread::scope(|scope| {
            let dup = scope.spawn(|| {
                start.wait();
                moto_rt::fs::duplicate(fd)
            });
            start.wait();
            drop(socket);
            dup.join().unwrap()
        });
        match duplicate {
            Ok(alias) => {
                assert!(
                    UdpSocket::bind(addr).is_err(),
                    "a live duplicate lost its port"
                );
                moto_rt::fs::close(alias).unwrap();
            }
            Err(moto_rt::Error::BadHandle) => {}
            Err(err) => panic!("UDP duplicate failed: {err:?}"),
        }
        UdpSocket::bind(addr).unwrap();
    }
}

fn test_udp_connect() {
    let a1 = std::net::SocketAddr::parse_ascii(b"127.0.0.1:10000").unwrap();
    let a2 = std::net::SocketAddr::parse_ascii(b"127.0.0.1:10001").unwrap();
    let a3 = std::net::SocketAddr::parse_ascii(b"127.0.0.1:10002").unwrap();
    let s1 = std::net::UdpSocket::bind(a1).unwrap();
    let s2 = std::net::UdpSocket::bind(a2).unwrap();
    let s3 = std::net::UdpSocket::bind(a3).unwrap();

    s1.connect(a2).unwrap();
    assert_eq!(s1.local_addr().unwrap(), a1);
    assert_eq!(s1.peer_addr().unwrap(), a2);
    assert_eq!(
        s2.peer_addr().err().unwrap().kind(),
        std::io::ErrorKind::NotConnected
    );

    s2.connect(a1).unwrap();
    assert_eq!(s2.local_addr().unwrap(), a2);
    assert_eq!(s2.peer_addr().unwrap(), a1);

    let buf1 = [7; 10];
    // s3 -> s2 packet is dropped, but s1 -> s2 is received.
    assert_eq!(buf1.len(), s3.send_to(&buf1, a2).unwrap());
    assert_eq!(buf1.len(), s1.send(&buf1).unwrap());

    let mut buf2 = [0; 100];

    // s1 -> s2 send works.
    let (amt, src) = s2.peek_from(&mut buf2).unwrap();
    assert_eq!(amt, buf1.len());
    assert_eq!(src, a1);
    assert_eq!(&buf1, &buf2[0..amt]);

    let amt = s2.peek(&mut buf2).unwrap();
    assert_eq!(amt, buf1.len());
    assert_eq!(&buf1, &buf2[0..amt]);

    let amt = s2.recv(&mut buf2).unwrap();

    assert_eq!(amt, buf1.len());
    assert_eq!(&buf1, &buf2[0..amt]);

    println!("-- test_udp_connect() PASS");
}

fn test_udp_timeouts() {
    let a1 = std::net::SocketAddr::parse_ascii(b"127.0.0.1:1234").unwrap();
    let s1 = std::net::UdpSocket::bind(a1).unwrap();

    // No timeouts by default.
    assert!(s1.write_timeout().unwrap().is_none());
    assert!(s1.read_timeout().unwrap().is_none());

    // Set timeouts.
    let timo = std::time::Duration::from_millis(1);
    s1.set_write_timeout(Some(timo)).unwrap();
    s1.set_read_timeout(Some(timo)).unwrap();

    assert_eq!(timo, s1.write_timeout().unwrap().unwrap());
    assert_eq!(timo, s1.read_timeout().unwrap().unwrap());

    #[allow(unused)]
    let mut buf = &mut [0; 64];
    assert_eq!(
        s1.peek_from(buf).err().unwrap().kind(),
        std::io::ErrorKind::TimedOut
    );
    assert_eq!(
        s1.recv_from(buf).err().unwrap().kind(),
        std::io::ErrorKind::TimedOut
    );

    // Clear timeouts.
    s1.set_write_timeout(None).unwrap();
    s1.set_read_timeout(None).unwrap();

    assert!(s1.write_timeout().unwrap().is_none());
    assert!(s1.read_timeout().unwrap().is_none());

    // Disallow zero timeouts: see
    // https://doc.rust-lang.org/std/net/struct.UdpSocket.html#method.set_write_timeout
    let zero = std::time::Duration::new(0, 0);
    assert_eq!(
        s1.set_write_timeout(Some(zero)).err().unwrap().kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert_eq!(
        s1.set_read_timeout(Some(zero)).err().unwrap().kind(),
        std::io::ErrorKind::InvalidInput
    );

    println!("-- test_udp_timeouts() PASS");
}

// `O_NONBLOCK` and `SO_*TIMEO` belong to the open file description, so two
// FDs from one `try_clone` share them. That is why they live on the vdso's
// `RtUdpSocket` -- the object the FD table shares between dups -- rather than
// on the native socket or per descriptor, and nothing else in the suite pins
// it. Each flag is both *read back* through the other FD and *acted on*
// through it, because the getter and the blocking path are separate readers
// and only the second one is the behavior.
fn test_udp_dup_shares_posix_flags() {
    let addr = std::net::SocketAddr::parse_ascii(b"127.0.0.1:1237").unwrap();
    let s1 = std::net::UdpSocket::bind(addr).unwrap();
    let s2 = s1.try_clone().unwrap();
    let buf = &mut [0_u8; 64];

    assert!(s2.read_timeout().unwrap().is_none());

    let timo = std::time::Duration::from_millis(1);
    s1.set_read_timeout(Some(timo)).unwrap();
    assert_eq!(timo, s2.read_timeout().unwrap().unwrap());
    assert_eq!(
        s2.recv_from(buf).err().unwrap().kind(),
        std::io::ErrorKind::TimedOut,
        "a timeout set on one FD did not bound a receive on its dup"
    );

    s2.set_read_timeout(None).unwrap();
    assert!(s1.read_timeout().unwrap().is_none());

    // A deadline stays set here only so that an unshared `O_NONBLOCK` fails
    // the assertion below instead of hanging: the blocking path consults the
    // flag first, so a shared one returns WouldBlock at once and an unshared
    // one gets as far as parking and comes back TimedOut.
    s1.set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    s1.set_nonblocking(true).unwrap();
    assert_eq!(
        s2.recv_from(buf).err().unwrap().kind(),
        std::io::ErrorKind::WouldBlock,
        "O_NONBLOCK set on one FD did not reach its dup"
    );

    println!("-- test_udp_dup_shares_posix_flags() PASS");
}

/// A UDP socket released through `close()` must free its address before the
/// call returns: an immediate rebind of the same address must succeed.
///
/// The failure this guards is a lost race, so the loop runs long enough to lose
/// it. The background sender is what makes it losable: every channel IO-thread
/// pass briefly upgrades the weak reference the channel keeps to each live UDP
/// socket, and a pass that overlaps the close leaves the IO thread holding the
/// last reference -- so the close message is posted after `close()` returned,
/// behind the rebind.
pub fn udp_rebind_after_close_test() {
    use std::sync::atomic::{AtomicBool, Ordering};

    const ITERS: u32 = 2000;

    let addr = std::net::SocketAddr::parse_ascii(b"127.0.0.1:1234").unwrap();
    let peer = std::net::UdpSocket::bind("127.0.0.1:1235").unwrap();
    let peer_addr = peer.local_addr().unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let noise_stop = stop.clone();
    let noise = std::thread::spawn(move || {
        let sock = std::net::UdpSocket::bind("127.0.0.1:1236").unwrap();
        while !noise_stop.load(Ordering::Relaxed) {
            let _ = sock.send_to(&[0_u8; 16], peer_addr);
        }
    });

    for idx in 0..ITERS {
        let sock = match std::net::UdpSocket::bind(addr) {
            Ok(sock) => sock,
            Err(err) => {
                stop.store(true, Ordering::Relaxed);
                noise.join().unwrap();
                panic!("iteration {idx}: bind({addr}) after close: {err:?}");
            }
        };
        // The socket must have sent: a TX makes the IO thread run a pass, and
        // only a pass can leave it holding the last reference at close time.
        sock.send_to(&[idx as u8], peer_addr).unwrap();
        drop(sock);
    }

    stop.store(true, Ordering::Relaxed);
    noise.join().unwrap();
    println!("-- udp_rebind_after_close_test() PASS");
}

/// Closing a UDP socket releases everything sys-io holds for it. Each socket's
/// RX task waits on the socket's receive waker, and removing the socket used to
/// drop that waker unwoken: the task, and the socket allocation it pointed to,
/// stayed parked for the rest of the boot.
fn udp_close_releases_sys_io_memory() {
    const SOCKETS: usize = 4000;
    // Parked tasks took ~1 KiB per socket; allocator slabs move by ~160 pages.
    const MAX_GROWTH_PAGES: u64 = 512;

    let sockets_before = crate::tcp::read_sys_io_metric("net.udp_sockets");
    let churn = || {
        for _ in 0..SOCKETS {
            drop(std::net::UdpSocket::bind("127.0.0.1:0").unwrap());
        }
        crate::tcp::wait_for_sys_io_metric("net.udp_sockets", |value| value == sockets_before);
        crate::kernel_metric("pages_user", moto_sys::stats::PID_SYS_IO)
    };

    // The first round grows sys-io's allocator to this workload.
    let before = churn();
    let grown = churn().saturating_sub(before);
    assert!(
        grown < MAX_GROWTH_PAGES,
        "{SOCKETS} closed UDP sockets grew sys-io by {grown} pages"
    );
    println!("-- udp_close_releases_sys_io_memory() PASS ({grown} pages)");
}

/// A close must not overtake the datagrams its socket already handed to the
/// channel.
///
/// The close travels on the driver's teardown queue, which outranks ordinary
/// staged work, so without the record's staging fence it would reach sys-io
/// first: sys-io would drop the socket and then discard the datagram as
/// addressed to a handle it no longer has, counting it in `net.udp.tx_dropped`.
/// That counter is the only client-visible trace of the reordering, because
/// sys-io drops a UDP socket's unsent bytes either way (its own teardown does
/// not flush them).
///
/// Every iteration sends before closing, so the gauge must not move at all.
fn udp_close_does_not_overtake_tx_test() {
    const ITERS: u8 = 200;

    let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let receiver_addr = receiver.local_addr().unwrap();
    let sockets_before = crate::tcp::read_sys_io_metric("net.udp_sockets");
    let dropped_before = crate::tcp::read_sys_io_metric("net.udp.tx_dropped");

    for idx in 0..ITERS {
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert_eq!(sender.send_to(&[idx], receiver_addr).unwrap(), 1);
        // The close is queued here, behind the datagram above.
        drop(sender);
    }

    // Every sender is gone from sys-io, so it has processed all the closes and
    // whatever they overtook.
    crate::tcp::wait_for_sys_io_metric("net.udp_sockets", |value| value == sockets_before);
    assert_eq!(
        crate::tcp::read_sys_io_metric("net.udp.tx_dropped"),
        dropped_before,
        "sys-io discarded a datagram staged before its socket's close"
    );

    println!("-- udp_close_does_not_overtake_tx_test() PASS");
}

fn recv_raw(connection: &io_channel::ClientConnection) -> io_channel::Msg {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        match connection.recv() {
            Ok(msg) => return msg,
            Err(moto_rt::Error::NotReady) => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "timed out waiting for raw sys-io response"
                );
                std::thread::yield_now();
            }
            Err(err) => panic!("raw sys-io receive failed: {err:?}"),
        }
    }
}

fn send_fragment(
    connection: &io_channel::ClientConnection,
    socket_id: u64,
    fragment_id: u16,
    size: u16,
    destination: std::net::SocketAddr,
) {
    let msg = if size == 0 {
        let mut msg =
            moto_sdk::sys_io::api_net::udp_socket_tx_rx_empty_msg(socket_id, &destination);
        msg.payload.args_16_mut()[9] = fragment_id;
        msg
    } else {
        let page = connection.alloc_page(u64::MAX).unwrap();
        moto_sdk::sys_io::api_net::udp_socket_tx_rx_msg(
            socket_id,
            page,
            fragment_id,
            size,
            &destination,
        )
    };
    connection.send(msg).unwrap();
}

fn send_valid_fragment(
    connection: &io_channel::ClientConnection,
    socket_id: u64,
    fragment_id: u16,
    destination: std::net::SocketAddr,
) {
    send_fragment(
        connection,
        socket_id,
        fragment_id,
        io_channel::PAGE_SIZE as u16,
        destination,
    );
    let ack = recv_raw(connection);
    assert_eq!(
        ack.command,
        moto_sdk::sys_io::api_net::NetCmd::UdpSocketTxRxAck as u16
    );
}

pub(crate) fn run_malformed_fragment_child(kind: &str) {
    use moto_sdk::sys_io::api_net;
    use std::io::Write;

    let connection = io_channel::ClientConnection::connect("sys-io").unwrap();
    let bind_addr = "127.0.0.1:0".parse().unwrap();
    connection
        .send(moto_sdk::sys_io::api_net::bind_udp_socket_request(
            &bind_addr, 0,
        ))
        .unwrap();
    let response = recv_raw(&connection);
    response.status().unwrap();
    let socket_id = response.handle;
    let destination = "127.0.0.1:9".parse().unwrap();
    let other_destination = "127.0.0.1:10".parse().unwrap();
    let full = io_channel::PAGE_SIZE as u16;

    // Keep a real RX page live so the test distinguishes admission failure
    // from a later attempt to release an unused slot.
    let rx = if kind == "server_page" {
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let local = api_net::get_socket_addr(&response.payload);
        assert_eq!(sender.send_to(b"packet", local).unwrap(), 6);
        let msg = recv_raw(&connection);
        assert_eq!(msg.command, api_net::NetCmd::UdpSocketTxRx as u16);
        assert_eq!(msg.handle, socket_id);
        let page = connection
            .get_remote_page(msg.payload.shared_pages()[11])
            .unwrap();
        assert_eq!(&page.bytes()[..6], b"packet");
        Some((msg, page))
    } else {
        None
    };
    match kind {
        "empty" | "terminal" | "short" | "server_page" => {}
        "skip" | "address" => send_valid_fragment(&connection, socket_id, 1, destination),
        "too_many" | "too_long" => {
            for fragment_id in 1..16 {
                send_valid_fragment(&connection, socket_id, fragment_id, destination);
            }
        }
        _ => panic!("unknown malformed UDP fragment kind: {kind}"),
    }

    println!("malformed_udp_fragment: armed");
    std::io::stdout().flush().unwrap();
    match kind {
        "empty" => send_fragment(&connection, socket_id, 1, 0, destination),
        "terminal" => send_fragment(&connection, socket_id, u16::MAX, 1, destination),
        "short" => send_fragment(&connection, socket_id, 1, full - 1, destination),
        "skip" => send_fragment(&connection, socket_id, 3, full, destination),
        "address" => send_fragment(&connection, socket_id, u16::MAX, 1, other_destination),
        "too_many" => send_fragment(&connection, socket_id, 16, full, destination),
        "too_long" => {
            let tail = moto_rt::net::MAX_UDP_PAYLOAD - 15 * io_channel::PAGE_SIZE + 1;
            send_fragment(&connection, socket_id, u16::MAX, tail as u16, destination);
        }
        "server_page" => {
            let mut msg = rx.as_ref().unwrap().0;
            api_net::put_socket_addr(&mut msg.payload, &destination);
            connection.send(msg).unwrap();
        }
        _ => unreachable!(),
    }

    std::thread::sleep(std::time::Duration::from_secs(2));
    std::process::exit(0);
}

fn malformed_udp_fragments_only_kill_the_client() {
    for kind in [
        "empty",
        "terminal",
        "short",
        "skip",
        "address",
        "too_many",
        "too_long",
        "server_page",
    ] {
        let mut child = crate::subcommand::spawn();
        child.malformed_udp_fragment(kind);
        assert_eq!(
            child.wait().unwrap().code(),
            Some(-1),
            "UDP fragment {kind}"
        );
    }

    let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sender
        .send_to(b"alive", receiver.local_addr().unwrap())
        .unwrap();
    let mut bytes = [0; 5];
    assert_eq!(receiver.recv(&mut bytes).unwrap(), 5);
    assert_eq!(&bytes, b"alive");

    println!("-- malformed_udp_fragments_only_kill_the_client() PASS");
}

pub fn run_all_tests() {
    // First: its socket-count baseline must not include another test's
    // sockets that are still closing.
    udp_close_releases_sys_io_memory();
    test_udp_basic();
    test_udp_wildcard_bind_selects_address();
    test_udp_local_delivery();
    test_native_udp_ttl();
    test_native_udp_size_limit();
    test_posix_udp_ttl();
    test_unsupported_udp_options_return_errors();
    test_udp_large_packets();
    test_udp_double_bind();
    test_udp_duplicate_during_close();
    test_udp_connect();
    test_udp_timeouts();
    test_udp_dup_shares_posix_flags();
    udp_rebind_after_close_test();
    udp_close_does_not_overtake_tx_test();
    malformed_udp_fragments_only_kill_the_client();
    println!("UDP tests PASS");
}
