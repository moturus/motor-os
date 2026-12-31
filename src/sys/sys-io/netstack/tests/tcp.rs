#![cfg(all(feature = "medium-ip", feature = "socket-tcp", feature = "proto-ipv4"))]

mod common;

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use common::{TestDevice, build_tcp_ip, make_iface, millis, parse_tcp_ip, secs};
use moto_netstack::config::TCP_RST_OUTBOX_CAPACITY;
use moto_netstack::iface::{
    Interface, PollResult, SocketHandle, SocketSet, SynRequestInfo, TcpListenConfig, TimeWaitInfo,
};
use moto_netstack::phy::{Medium, PacketMeta};
use moto_netstack::socket::tcp;
use moto_netstack::time::{Duration, Instant};
use moto_netstack::wire::*;

const LOCAL_V4: Ipv4Address = Ipv4Address::new(192, 0, 2, 1);
const PEER_V4: Ipv4Address = Ipv4Address::new(192, 0, 2, 2);

#[cfg(feature = "async")]
struct CountWaker(std::sync::atomic::AtomicUsize);

#[cfg(feature = "async")]
impl std::task::Wake for CountWaker {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(feature = "async")]
impl CountWaker {
    fn pair() -> (Arc<Self>, std::task::Waker) {
        let hits = Arc::new(Self(std::sync::atomic::AtomicUsize::new(0)));
        let waker = std::task::Waker::from(hits.clone());
        (hits, waker)
    }

    fn count(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

fn tcp_sock(rx: usize, tx: usize) -> tcp::Socket {
    tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; rx]),
        tcp::SocketBuffer::new(vec![0; tx]),
    )
}

fn ip_pair(
    a_addr: IpCidr,
    b_addr: IpCidr,
) -> (
    Interface,
    SocketSet,
    TestDevice,
    Interface,
    SocketSet,
    TestDevice,
) {
    let mut da = TestDevice::new(Medium::Ip);
    let mut db = TestDevice::new(Medium::Ip);
    let ia = make_iface(&mut da, HardwareAddress::Ip, &[a_addr], secs(0), |cfg| {
        cfg.random_seed = 1;
        cfg.tcp_isn_key = [1; 16];
        cfg.tcp_cookie_key = [2; 16];
    });
    let ib = make_iface(&mut db, HardwareAddress::Ip, &[b_addr], secs(0), |cfg| {
        cfg.random_seed = 2;
        cfg.tcp_isn_key = [3; 16];
        cfg.tcp_cookie_key = [4; 16];
    });
    (ia, SocketSet::new(), da, ib, SocketSet::new(), db)
}

fn exchange_once(
    now: Instant,
    ia: &mut Interface,
    sa: &mut SocketSet,
    da: &mut TestDevice,
    ib: &mut Interface,
    sb: &mut SocketSet,
    db: &mut TestDevice,
) -> usize {
    ia.poll(now, da, sa);
    let a_to_b = da.drain_tx();
    let mut moved = a_to_b.len();
    for f in a_to_b {
        db.push_rx(f);
    }
    ib.poll(now, db, sb);
    let b_to_a = db.drain_tx();
    moved += b_to_a.len();
    for f in b_to_a {
        da.push_rx(f);
    }
    moved
}

fn settle(
    now: Instant,
    ia: &mut Interface,
    sa: &mut SocketSet,
    da: &mut TestDevice,
    ib: &mut Interface,
    sb: &mut SocketSet,
    db: &mut TestDevice,
) {
    for _ in 0..32 {
        if exchange_once(now, ia, sa, da, ib, sb, db) == 0 {
            break;
        }
    }
}

fn accept_one(
    now: Instant,
    ia: &mut Interface,
    sa: &mut SocketSet,
    da: &mut TestDevice,
    ib: &mut Interface,
    sb: &mut SocketSet,
    db: &mut TestDevice,
) -> SocketHandle {
    settle(now, ia, sa, da, ib, sb, db);
    ib.pop_tcp_accepted()
        .expect("expected ListenTable accepted connection")
        .handle
}

#[test]
fn three_way_handshake_data_transfer_and_graceful_close_v4_and_v6() {
    let mut pairs: Vec<(IpCidr, IpCidr)> = vec![(
        IpCidr::new(LOCAL_V4.into(), 24),
        IpCidr::new(PEER_V4.into(), 24),
    )];
    #[cfg(feature = "proto-ipv6")]
    pairs.push((
        IpCidr::new(IpAddress::v6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 64),
        IpCidr::new(IpAddress::v6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2), 64),
    ));

    for (a_cidr, b_cidr) in pairs {
        let (mut ia, mut sa, mut da, mut ib, mut sb, mut db) = ip_pair(a_cidr, b_cidr);
        let client = sa.add(1, tcp_sock(4096, 4096));

        ib.tcp_listen(1, 8080, TcpListenConfig::new(4096, 4096))
            .unwrap();
        sa.tcp_connect(client, ia.context(), (b_cidr.address(), 8080), 40000)
            .unwrap();
        let server = accept_one(
            secs(0),
            &mut ia,
            &mut sa,
            &mut da,
            &mut ib,
            &mut sb,
            &mut db,
        );
        assert_eq!(
            sa.get::<tcp::Socket>(client).state(),
            tcp::State::Established
        );
        assert_eq!(
            sb.get::<tcp::Socket>(server).state(),
            tcp::State::Established
        );

        // Bidirectional payload transfer.
        sa.get_mut::<tcp::Socket>(client)
            .send_slice(b"hello server")
            .unwrap();
        sb.get_mut::<tcp::Socket>(server)
            .send_slice(b"hello client")
            .unwrap();
        settle(
            millis(10),
            &mut ia,
            &mut sa,
            &mut da,
            &mut ib,
            &mut sb,
            &mut db,
        );

        let mut buf = [0u8; 32];
        let n = sb
            .get_mut::<tcp::Socket>(server)
            .recv_slice(&mut buf)
            .unwrap();
        assert_eq!(&buf[..n], b"hello server");
        let n = sa
            .get_mut::<tcp::Socket>(client)
            .recv_slice(&mut buf)
            .unwrap();
        assert_eq!(&buf[..n], b"hello client");

        // Flush delayed ACKs; once the flight is acknowledged, idle Established
        // sockets must have no spurious TLP PTO timer armed.
        settle(
            millis(20),
            &mut ia,
            &mut sa,
            &mut da,
            &mut ib,
            &mut sb,
            &mut db,
        );
        assert_eq!(ia.poll_at(millis(20), &sa), None);
        assert_eq!(ib.poll_at(millis(20), &sb), None);

        // Active close -> FinWait2 / CloseWait -> passive close -> TimeWait / Closed.
        sa.tcp_close(client);
        settle(
            millis(20),
            &mut ia,
            &mut sa,
            &mut da,
            &mut ib,
            &mut sb,
            &mut db,
        );
        assert_eq!(sa.get::<tcp::Socket>(client).state(), tcp::State::FinWait2);
        assert_eq!(sb.get::<tcp::Socket>(server).state(), tcp::State::CloseWait);
        assert_eq!(ia.poll_at(millis(20), &sa), None);

        sb.tcp_close(server);
        settle(
            millis(30),
            &mut ia,
            &mut sa,
            &mut da,
            &mut ib,
            &mut sb,
            &mut db,
        );
        assert_eq!(sa.get::<tcp::Socket>(client).state(), tcp::State::TimeWait);
        assert_eq!(sb.get::<tcp::Socket>(server).state(), tcp::State::Closed);
        assert!(!sb.get::<tcp::Socket>(server).closed_with_error());
        let tw_local = IpEndpoint::new(a_cidr.address(), 40000);
        let tw_remote = IpEndpoint::new(b_cidr.address(), 8080);
        assert!(ia.has_time_wait_tuple(tw_local, tw_remote));

        // TIME-WAIT table entry expires on its poll_at deadline (10 s).
        let tw_done = ia.poll_at(millis(30), &sa).unwrap();
        assert_eq!(tw_done, millis(10_030));
        ia.poll(tw_done, &mut da, &mut sa);
        assert!(!ia.has_time_wait_tuple(tw_local, tw_remote));
        assert_eq!(ia.poll_at(tw_done, &sa), None);
    }
}

#[test]
fn unmatched_syn_reset_rate_limit_and_broadcast_rejection() {
    let mut dev = TestDevice::new(Medium::Ip);
    let mut iface = make_iface(
        &mut dev,
        HardwareAddress::Ip,
        &[IpCidr::new(LOCAL_V4.into(), 24)],
        secs(0),
        |cfg| cfg.tcp_rst_rate_limit = 1,
    );
    let mut sockets = SocketSet::new();
    iface
        .tcp_listen(1, 80, TcpListenConfig::new(1024, 1024))
        .unwrap();

    let syn = |dst: Ipv4Address, dst_port: u16, src_port: u16| {
        build_tcp_ip(
            PEER_V4.into(),
            dst.into(),
            TcpRepr {
                src_port,
                dst_port,
                control: TcpControl::Syn,
                seq_number: TcpSeqNumber(100),
                ack_number: None,
                window_len: 4096,
                window_scale: None,
                max_seg_size: Some(1460),
                sack_permitted: false,
                sack_ranges: [None, None, None],
                timestamp: None,
                payload: &[],
            },
        )
    };

    // Broadcast SYN must never be accepted by a wildcard listener.
    dev.push_rx(syn(Ipv4Address::new(192, 0, 2, 255), 80, 40000));
    iface.poll(secs(0), &mut dev, &mut sockets);
    assert_eq!(iface.tcp_half_open_len(), 0);
    assert!(dev.drain_tx().is_empty());

    // Two unmatched SYNs to closed port: first gets RST, second is rate-limited.
    dev.push_rx(syn(LOCAL_V4, 9999, 40001));
    dev.push_rx(syn(LOCAL_V4, 9999, 40002));
    iface.poll(secs(0), &mut dev, &mut sockets);
    let tx = dev.drain_tx();
    assert_eq!(tx.len(), 1);
    let (_, rst) = parse_tcp_ip(&tx[0]);
    assert_eq!(rst.control, TcpControl::Rst);
    assert_eq!(rst.ack_number, Some(TcpSeqNumber(101)));
    assert_eq!(iface.take_tcp_syn_rst_unmatched(), 2);
    assert_eq!(iface.take_tcp_rst_suppressed(), 1);
}

#[test]
fn syn_cookies_mint_restore_rate_limit_and_reject_forged() {
    static CLOCK: AtomicU32 = AtomicU32::new(1000);
    CLOCK.store(1000, Ordering::Relaxed);

    let mut dev = TestDevice::new(Medium::Ip);
    let mut iface = make_iface(
        &mut dev,
        HardwareAddress::Ip,
        &[IpCidr::new(LOCAL_V4.into(), 24)],
        secs(0),
        |cfg| {
            cfg.tcp_cookie_key = [0x5a; 16];
            cfg.tcp_cookie_rate_limit = 2;
            cfg.tcp_max_half_open_per_listener = 0;
        },
    );
    iface.set_tsval_generator(Some(|| CLOCK.load(Ordering::Relaxed)));
    let mut sockets = SocketSet::new();
    let endpoint = IpEndpoint::new(LOCAL_V4.into(), 8080);
    iface
        .tcp_listen(7, endpoint, TcpListenConfig::new(16_384, 16_384))
        .unwrap();

    let make_syn = |src_port: u16| {
        build_tcp_ip(
            PEER_V4.into(),
            LOCAL_V4.into(),
            TcpRepr {
                src_port,
                dst_port: 8080,
                control: TcpControl::Syn,
                seq_number: TcpSeqNumber(500),
                ack_number: None,
                window_len: 8192,
                window_scale: Some(3),
                max_seg_size: Some(1460),
                sack_permitted: true,
                sack_ranges: [None, None, None],
                timestamp: Some(TcpTimestampRepr::new(7777, 0)),
                payload: &[],
            },
        )
    };

    // 3 SYNs with cookie rate limit 2/s -> 2 cookie SYN|ACKs emitted, 1 suppressed.
    for port in [40001, 40002, 40003] {
        dev.push_rx(make_syn(port));
    }
    iface.poll(secs(0), &mut dev, &mut sockets);
    let tx = dev.drain_tx();
    assert_eq!(tx.len(), 2);
    assert_eq!(iface.take_tcp_syn_cookies_sent(), 2);
    assert_eq!(iface.take_tcp_syn_cookies_suppressed(), 1);

    let (_, synack) = parse_tcp_ip(&tx[0]);
    assert_eq!(synack.control, TcpControl::Syn);
    let cookie_isn = synack.seq_number;
    let cookie_tsval = synack.timestamp.unwrap().tsval;

    // Forged ACK (flipped cookie bit) is rejected and reset.
    dev.push_rx(build_tcp_ip(
        PEER_V4.into(),
        LOCAL_V4.into(),
        TcpRepr {
            src_port: 40001,
            dst_port: 8080,
            control: TcpControl::None,
            seq_number: TcpSeqNumber(501),
            ack_number: Some(TcpSeqNumber((cookie_isn + 1).0 ^ 0x10)),
            window_len: 8192,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: Some(TcpTimestampRepr::new(7780, cookie_tsval)),
            payload: &[],
        },
    ));
    iface.poll(secs(1), &mut dev, &mut sockets);
    assert_eq!(iface.take_tcp_syn_cookies_rejected(), 1);
    assert!(!iface.has_tcp_accepted());
    let tx = dev.drain_tx();
    let (_, rst) = parse_tcp_ip(&tx[0]);
    assert_eq!(rst.control, TcpControl::Rst);

    // Valid completing ACK promotes directly into SocketSet and delivers payload.
    dev.push_rx(build_tcp_ip(
        PEER_V4.into(),
        LOCAL_V4.into(),
        TcpRepr {
            src_port: 40001,
            dst_port: 8080,
            control: TcpControl::Psh,
            seq_number: TcpSeqNumber(501),
            ack_number: Some(cookie_isn + 1),
            window_len: 8192,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: Some(TcpTimestampRepr::new(7785, cookie_tsval)),
            payload: b"after-cookie",
        },
    ));
    iface.poll(secs(2), &mut dev, &mut sockets);
    assert_eq!(iface.take_tcp_syn_cookies_accepted(), 1);
    let accepted = iface.pop_tcp_accepted().expect("expected cookie promotion");
    assert_eq!(accepted.listener_id, 7);
    assert_eq!(accepted.local, endpoint);
    assert_eq!(accepted.remote, IpEndpoint::new(PEER_V4.into(), 40001));
    let restored = accepted.handle;
    assert_eq!(
        sockets.get::<tcp::Socket>(restored).state(),
        tcp::State::Established
    );
    let mut buf = [0u8; 32];
    let n = sockets
        .get_mut::<tcp::Socket>(restored)
        .recv_slice(&mut buf)
        .unwrap();
    assert_eq!(&buf[..n], b"after-cookie");
}

#[test]
fn timestamps_with_tsval_zero_window_scaling_and_zero_window_probe() {
    let (mut ia, mut sa, mut da, mut ib, mut sb, mut db) = ip_pair(
        IpCidr::new(LOCAL_V4.into(), 24),
        IpCidr::new(PEER_V4.into(), 24),
    );
    // TSval == 0 must be honored as a valid timestamp on both active and ListenTable paths.
    let mut c_sock = tcp_sock(256, 1024);
    c_sock.set_tsval_generator(Some(|| 0));
    ib.set_tsval_generator(Some(|| 0));
    let client = sa.add(1, c_sock);

    ib.tcp_listen(1, 8080, TcpListenConfig::new(256, 1024))
        .unwrap();
    sa.tcp_connect(client, ia.context(), (PEER_V4, 8080), 40000)
        .unwrap();
    let server = accept_one(
        secs(0),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    assert!(sa.get::<tcp::Socket>(client).timestamp_enabled());
    assert!(sb.get::<tcp::Socket>(server).timestamp_enabled());

    // Fill server's 256-byte RX buffer + queue 256 more bytes -> server advertises zero window.
    let total: Vec<u8> = (0..512).map(|i| (i & 0xff) as u8).collect();
    assert_eq!(
        sa.get_mut::<tcp::Socket>(client)
            .send_slice(&total)
            .unwrap(),
        512
    );
    settle(
        millis(10),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    // Advance past server's 10ms delayed ACK so the zero-window ACK reaches client.
    settle(
        millis(30),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    assert_eq!(sb.get::<tcp::Socket>(server).recv_queue(), 256);
    assert_eq!(sa.get::<tcp::Socket>(client).send_queue(), 256);

    // Client must schedule a zero-window probe timer via poll_at.
    let zwp_at = ia.poll_at(millis(30), &sa).unwrap();
    assert!(zwp_at > millis(30));
    exchange_once(zwp_at, &mut ia, &mut sa, &mut da, &mut ib, &mut sb, &mut db);

    // Drain server RX buffer -> window reopens and the remaining 256 bytes arrive.
    let mut received = vec![0u8; 256];
    assert_eq!(
        sb.get_mut::<tcp::Socket>(server)
            .recv_slice(&mut received)
            .unwrap(),
        256
    );
    settle(
        zwp_at + Duration::from_millis(50),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    let mut tail = vec![0u8; 256];
    let n = sb
        .get_mut::<tcp::Socket>(server)
        .recv_slice(&mut tail)
        .unwrap();
    received.extend_from_slice(&tail[..n]);
    assert_eq!(received, total);
}

struct LinkParams {
    delay: Duration,
    jitter_ms: u64,
    loss_per_mille: u64,
}

/// Deterministic black-box two-Interface TCP transfer over a delayed/lossy/reordering link.
fn run_black_box_transfer(
    seed: u64,
    params: LinkParams,
    total_bytes: usize,
    deadline: Duration,
) -> usize {
    let (mut ia, mut sa, mut da, mut ib, mut sb, mut db) = ip_pair(
        IpCidr::new(LOCAL_V4.into(), 24),
        IpCidr::new(PEER_V4.into(), 24),
    );
    let mut sender_sock = tcp_sock(65536, 65536);
    sender_sock.set_nagle_enabled(false);
    let sender = sa.add(1, sender_sock);

    let mut recv_cfg = TcpListenConfig::new(65536, 65536);
    recv_cfg.nagle = false;
    ib.tcp_listen(1, 9000, recv_cfg).unwrap();
    sa.tcp_connect(sender, ia.context(), (PEER_V4, 9000), 40000)
        .unwrap();
    let mut receiver: Option<SocketHandle> = None;

    // Deterministic splitmix64 PRNG (no external crate randomness needed).
    let mut rng = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut next_u64 = || {
        rng = rng.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = rng;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };

    // BinaryHeap ordered by earliest delivery time, then monotonic seq id.
    type InFlight = (Instant, u64, bool, Vec<u8>);
    let mut wire: BinaryHeap<Reverse<InFlight>> = BinaryHeap::new();
    let mut wire_seq = 0u64;
    let mut wire_payload = 0usize;
    let mut sent = 0usize;
    let mut recv_offset = 0usize;
    let mut now = Instant::ZERO;
    let mut handshake_done = false;
    let mut scratch = [0u8; 4096];

    let pattern = |i: usize| -> u8 { ((i.wrapping_mul(31)) ^ (i >> 8)) as u8 };

    while recv_offset < total_bytes {
        assert!(
            now <= Instant::ZERO + deadline,
            "seed {seed}: transfer stalled at {recv_offset}/{total_bytes} bytes by {now}"
        );

        // Deliver all frames due at `now`.
        while let Some(Reverse((at, _, _, _))) = wire.peek() {
            if *at > now {
                break;
            }
            let Reverse((_, _, to_b, frame)) = wire.pop().unwrap();
            if to_b {
                db.push_rx(frame);
            } else {
                da.push_rx(frame);
            }
        }

        // Feed sender & drain receiver.
        if sa.get::<tcp::Socket>(sender).state() == tcp::State::Established
            && receiver.is_some_and(|r| sb.get::<tcp::Socket>(r).state() == tcp::State::Established)
        {
            handshake_done = true;
            while sent < total_bytes && sa.get::<tcp::Socket>(sender).can_send() {
                let chunk_len = (total_bytes - sent).min(scratch.len());
                for (i, b) in scratch[..chunk_len].iter_mut().enumerate() {
                    *b = pattern(sent + i);
                }
                let n = sa
                    .get_mut::<tcp::Socket>(sender)
                    .send_slice(&scratch[..chunk_len])
                    .unwrap();
                if n == 0 {
                    break;
                }
                sent += n;
            }
        }

        ia.poll(now, &mut da, &mut sa);
        ib.poll(now, &mut db, &mut sb);
        if receiver.is_none()
            && let Some(accepted) = ib.pop_tcp_accepted()
        {
            assert!(
                sb.get_mut::<tcp::Socket>(accepted.handle)
                    .admit_accepted_rings()
            );
            receiver = Some(accepted.handle);
        }

        if let Some(receiver) = receiver {
            while sb.get::<tcp::Socket>(receiver).can_recv() {
                let n = sb
                    .get_mut::<tcp::Socket>(receiver)
                    .recv_slice(&mut scratch)
                    .unwrap();
                if n == 0 {
                    break;
                }
                for (i, &b) in scratch[..n].iter().enumerate() {
                    assert_eq!(
                        b,
                        pattern(recv_offset + i),
                        "byte mismatch at {}",
                        recv_offset + i
                    );
                }
                recv_offset += n;
            }
        }

        // Enqueue newly transmitted packets onto the simulated link.
        for (to_b, frames) in [(true, da.drain_tx()), (false, db.drain_tx())] {
            for frame in frames {
                let (_, tcp_repr) = parse_tcp_ip(&frame);
                if to_b {
                    wire_payload += tcp_repr.payload.len();
                }
                // Apply loss/jitter only to post-handshake segments so the test measures recovery.
                if handshake_done
                    && params.loss_per_mille > 0
                    && next_u64() % 1000 < params.loss_per_mille
                {
                    continue;
                }
                let jitter = if handshake_done && params.jitter_ms > 0 {
                    Duration::from_millis(next_u64() % (params.jitter_ms + 1))
                } else {
                    Duration::ZERO
                };
                wire_seq += 1;
                wire.push(Reverse((
                    now + params.delay + jitter,
                    wire_seq,
                    to_b,
                    frame,
                )));
            }
        }

        if recv_offset >= total_bytes {
            break;
        }
        if sent < total_bytes
            && sa.get::<tcp::Socket>(sender).state() == tcp::State::Established
            && receiver.is_some_and(|r| sb.get::<tcp::Socket>(r).state() == tcp::State::Established)
            && sa.get::<tcp::Socket>(sender).can_send()
        {
            continue;
        }

        let next_wire = wire.peek().map(|Reverse((at, _, _, _))| *at);
        let next_a = ia.poll_at(now, &sa);
        let next_b = ib.poll_at(now, &sb);
        let next = [next_wire, next_a, next_b]
            .into_iter()
            .flatten()
            .min()
            .expect("transfer deadlocked with no pending wire frames or timers");
        now = next.max(now + Duration::from_micros(1));
    }
    wire_payload
}

#[test]
fn loss_reordering_and_rack_tlp_recovery_over_black_box_link() {
    // Clean link: zero retransmissions.
    let wire = run_black_box_transfer(
        7,
        LinkParams {
            delay: Duration::from_millis(20),
            jitter_ms: 0,
            loss_per_mille: 0,
        },
        64 * 1024,
        Duration::from_secs(60),
    );
    assert_eq!(wire, 64 * 1024);

    // 2% loss across seeds completes with bounded overhead.
    for seed in [1, 2, 3] {
        let wire = run_black_box_transfer(
            seed,
            LinkParams {
                delay: Duration::from_millis(20),
                jitter_ms: 0,
                loss_per_mille: 20,
            },
            64 * 1024,
            Duration::from_secs(120),
        );
        assert!(wire < 64 * 1024 * 2, "seed {seed}: wire {wire}");
    }

    // Heavy loss + reordering completes quickly without RTO inflation.
    for (seed, loss) in [(40, 50), (20, 100)] {
        let wire = run_black_box_transfer(
            seed,
            LinkParams {
                delay: Duration::from_millis(20),
                jitter_ms: 15,
                loss_per_mille: loss,
            },
            64 * 1024,
            Duration::from_secs(15),
        );
        assert!(wire < 64 * 1024 * 3, "seed {seed}: wire {wire}");
    }

    // Pure reordering stays quiet.
    let wire = run_black_box_transfer(
        6,
        LinkParams {
            delay: Duration::from_millis(20),
            jitter_ms: 8,
            loss_per_mille: 0,
        },
        64 * 1024,
        Duration::from_secs(60),
    );
    assert!(wire <= 64 * 1024 + 16 * 1460, "reordering overhead: {wire}");
}

#[test]
fn out_of_order_sack_dsack_and_l4_csum_vouched() {
    let (mut ia, mut sa, mut da, mut ib, mut sb, mut db) = ip_pair(
        IpCidr::new(LOCAL_V4.into(), 24),
        IpCidr::new(PEER_V4.into(), 24),
    );
    let mut c = tcp_sock(4096, 4096);
    c.set_nagle_enabled(false);
    let client = sa.add(1, c);

    ib.tcp_listen(1, 8080, TcpListenConfig::new(4096, 4096))
        .unwrap();
    sa.tcp_connect(client, ia.context(), (PEER_V4, 8080), 40000)
        .unwrap();
    let server = accept_one(
        secs(0),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );

    // Emit two separate segments from client.
    let mut segs = Vec::new();
    for chunk in [&b"aaaaaaaaaa"[..], &b"bbbbbbbbbb"[..]] {
        sa.get_mut::<tcp::Socket>(client).send_slice(chunk).unwrap();
        ia.poll(millis(10), &mut da, &mut sa);
        segs.extend(da.drain_tx());
    }
    assert_eq!(segs.len(), 2);

    // Deliver segment #2 out-of-order -> server emits SACK for [seg2].
    db.push_rx(segs[1].clone());
    ib.poll(millis(20), &mut db, &mut sb);
    let tx = db.drain_tx();
    assert_eq!(tx.len(), 1);
    let (_, ack1) = parse_tcp_ip(&tx[0]);
    assert!(ack1.sack_ranges[0].is_some());

    // Deliver segment #1 -> gap filled, both chunks readable.
    db.push_rx(segs[0].clone());
    ib.poll(millis(21), &mut db, &mut sb);
    db.drain_tx();
    let mut buf = [0u8; 32];
    let n = sb
        .get_mut::<tcp::Socket>(server)
        .recv_slice(&mut buf)
        .unwrap();
    assert_eq!(&buf[..n], b"aaaaaaaaaabbbbbbbbbb");

    // Duplicate segment #1 -> server emits D-SACK block covering seg #1.
    db.push_rx(segs[0].clone());
    ib.poll(millis(22), &mut db, &mut sb);
    let tx = db.drain_tx();
    assert_eq!(tx.len(), 1);
    let (_, dsack) = parse_tcp_ip(&tx[0]);
    let (_, orig) = parse_tcp_ip(&segs[0]);
    assert_eq!(
        dsack.sack_ranges[0],
        Some((orig.seq_number.0 as u32, (orig.seq_number + 10).0 as u32))
    );

    // Corrupt TCP checksum on new segment rejected unless device vouched for it.
    sa.get_mut::<tcp::Socket>(client)
        .send_slice(b"csum")
        .unwrap();
    ia.poll(millis(30), &mut da, &mut sa);
    let mut seg3 = da.drain_tx().pop().unwrap();
    seg3[36] ^= 0xff; // corrupt TCP checksum
    db.push_rx(seg3.clone());
    ib.poll(millis(31), &mut db, &mut sb);
    assert_eq!(ib.take_rx_csum_failed(), 1);
    assert_eq!(sb.get::<tcp::Socket>(server).recv_queue(), 0);

    db.push_rx_meta(seg3, PacketMeta::default().with_l4_csum_vouched(true));
    ib.poll(millis(32), &mut db, &mut sb);
    assert_eq!(ib.take_rx_csum_failed(), 0);
    let n = sb
        .get_mut::<tcp::Socket>(server)
        .recv_slice(&mut buf)
        .unwrap();
    assert_eq!(&buf[..n], b"csum");
}

#[test]
fn tx_backpressure_reply_holdback_and_crossed_fins() {
    let mut da = TestDevice::new(Medium::Ip);
    let mut db = TestDevice::new(Medium::Ip);
    let mut ia = make_iface(
        &mut da,
        HardwareAddress::Ip,
        &[IpCidr::new(LOCAL_V4.into(), 24)],
        secs(0),
        |cfg| {
            cfg.random_seed = 1;
            cfg.tcp_isn_key = [1; 16];
            cfg.tcp_cookie_key = [2; 16];
            cfg.tcp_max_half_open_per_listener = 0;
        },
    );
    let mut ib = make_iface(
        &mut db,
        HardwareAddress::Ip,
        &[IpCidr::new(PEER_V4.into(), 24)],
        secs(0),
        |cfg| {
            cfg.random_seed = 2;
            cfg.tcp_isn_key = [3; 16];
            cfg.tcp_cookie_key = [4; 16];
        },
    );
    let mut sa = SocketSet::new();
    let mut sb = SocketSet::new();
    let client = sa.add(1, tcp_sock(4096, 4096));
    ib.tcp_listen(1, 8080, TcpListenConfig::new(4096, 4096))
        .unwrap();
    sa.tcp_connect(client, ia.context(), (PEER_V4, 8080), 40000)
        .unwrap();
    let server = accept_one(
        secs(0),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );

    // 1. RX progresses even when TX capacity is 0; refused egress arms reply holdback.
    da.tx_capacity = Some(0);
    sb.get_mut::<tcp::Socket>(server)
        .send_slice(b"world")
        .unwrap();
    ib.poll(millis(10), &mut db, &mut sb);
    for f in db.drain_tx() {
        da.push_rx(f);
    }
    sa.get_mut::<tcp::Socket>(client)
        .send_slice(b"hello")
        .unwrap();
    ia.poll(millis(10), &mut da, &mut sa);
    assert!(da.tx_queue.is_empty());
    assert_eq!(sa.get::<tcp::Socket>(client).recv_queue(), 5);

    // Reopening 1 slot lets the refused sender transmit before a fresh incoming SYN cookie.
    da.tx_capacity = Some(1);
    ia.tcp_listen(2, (LOCAL_V4, 9090), TcpListenConfig::new(4096, 4096))
        .unwrap();
    da.push_rx(build_tcp_ip(
        PEER_V4.into(),
        LOCAL_V4.into(),
        TcpRepr {
            src_port: 55555,
            dst_port: 9090,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(1),
            ack_number: None,
            window_len: 4096,
            window_scale: None,
            max_seg_size: Some(1460),
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        },
    ));
    ia.poll(millis(20), &mut da, &mut sa);
    // The 1 slot went to the refused socket (not the fresh cookie SYN).
    assert_eq!(ia.take_tcp_syn_cookies_sent(), 0);
    let tx = da.drain_tx();
    assert_eq!(tx.len(), 1);
    let (_, sent) = parse_tcp_ip(&tx[0]);
    assert_eq!(sent.dst_port, 8080);

    // 2. Crossed FINs with dropped initial ACKs recover and both sides close cleanly.
    da.tx_capacity = None;
    let mut buf = [0u8; 16];
    let _ = sa.get_mut::<tcp::Socket>(client).recv_slice(&mut buf);
    settle(
        millis(30),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );

    sa.tcp_close(client);
    sb.tcp_close(server);
    ia.poll(millis(40), &mut da, &mut sa);
    ib.poll(millis(40), &mut db, &mut sb);
    let fin_a = da.drain_tx();
    let fin_b = db.drain_tx();
    for f in fin_a {
        db.push_rx(f);
    }
    for f in fin_b {
        da.push_rx(f);
    }
    ia.poll(millis(41), &mut da, &mut sa);
    ib.poll(millis(41), &mut db, &mut sb);
    // Drop both ACKs on the floor and advance via poll_at until both reach TIME-WAIT and expire.
    da.drain_tx();
    db.drain_tx();
    let mut t = millis(41);
    for _ in 0..32 {
        let next = [ia.poll_at(t, &sa), ib.poll_at(t, &sb)]
            .into_iter()
            .flatten()
            .min();
        let Some(at) = next else { break };
        t = at.max(t + Duration::from_millis(1));
        settle(t, &mut ia, &mut sa, &mut da, &mut ib, &mut sb, &mut db);
    }
    assert_eq!(sa.get::<tcp::Socket>(client).state(), tcp::State::TimeWait);
    assert_eq!(sb.get::<tcp::Socket>(server).state(), tcp::State::TimeWait);
    assert_eq!(ia.time_wait_entries().count(), 0);
    assert_eq!(ib.time_wait_entries().count(), 0);
}

#[test]
fn abort_rst_orphan_shutdown_keepalive_timeout_and_socket_set_reuse() {
    let (mut ia, mut sa, mut da, mut ib, mut sb, mut db) = ip_pair(
        IpCidr::new(LOCAL_V4.into(), 24),
        IpCidr::new(PEER_V4.into(), 24),
    );
    let client = sa.add(1, tcp_sock(1024, 1024));
    ib.tcp_listen(1, 8080, TcpListenConfig::new(1024, 1024))
        .unwrap();
    sa.tcp_connect(client, ia.context(), (PEER_V4, 8080), 40000)
        .unwrap();
    let server = accept_one(
        secs(0),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );

    // Dynamic capacity growth works on an active socket.
    sa.get_mut::<tcp::Socket>(client).grow_rx_capacity(4096);
    sa.get_mut::<tcp::Socket>(client).grow_tx_capacity(4096);
    assert_eq!(
        sa.get::<tcp::Socket>(client).effective_recv_capacity(),
        4096
    );
    assert_eq!(
        sa.get::<tcp::Socket>(client).effective_send_capacity(),
        4096
    );

    // tcp_abort marks emitted RST with PacketMeta::tcp_reset == true and sets peer reset_received.
    sa.tcp_abort(client);
    ia.poll(millis(10), &mut da, &mut sa);
    let captured = da.drain_tx_captured();
    assert_eq!(captured.len(), 1);
    assert!(captured[0].meta.tcp_reset);
    let (_, rst) = parse_tcp_ip(&captured[0].bytes);
    assert_eq!(rst.control, TcpControl::Rst);

    db.push_rx(captured[0].bytes.clone());
    ib.poll(millis(11), &mut db, &mut sb);
    assert_eq!(sb.get::<tcp::Socket>(server).state(), tcp::State::Closed);
    assert!(sb.get::<tcp::Socket>(server).reset_received());

    // Orphaned socket resets when new peer data arrives; keep_alive + timeout aborts dead peer.
    let c2 = sa.add(2, tcp_sock(1024, 1024));
    ib.tcp_listen(2, 8081, TcpListenConfig::new(1024, 1024))
        .unwrap();
    sa.tcp_connect(c2, ia.context(), (PEER_V4, 8081), 40001)
        .unwrap();
    let s2 = accept_one(
        secs(1),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );

    sb.get_mut::<tcp::Socket>(s2).set_orphaned();
    sa.get_mut::<tcp::Socket>(c2).send_slice(b"boom").unwrap();
    settle(
        secs(2),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    assert_eq!(sb.get::<tcp::Socket>(s2).state(), tcp::State::Closed);
    assert!(sa.get::<tcp::Socket>(c2).reset_received());

    // Keep-alive + timeout fires via poll_at when peer goes silent.
    let c3 = sa.add(3, tcp_sock(1024, 1024));
    ib.tcp_listen(3, 8082, TcpListenConfig::new(1024, 1024))
        .unwrap();
    sa.tcp_connect(c3, ia.context(), (PEER_V4, 8082), 40002)
        .unwrap();
    let _s3 = accept_one(
        secs(3),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );

    sa.get_mut::<tcp::Socket>(c3)
        .set_keep_alive(Some(Duration::from_secs(5)));
    sa.get_mut::<tcp::Socket>(c3)
        .set_timeout(Some(Duration::from_secs(10)));
    settle(
        millis(3050),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    let ka_at = ia.poll_at(millis(3050), &sa).unwrap();
    assert!(ka_at >= secs(8), "expected keep-alive near 8s, got {ka_at}");
    // Drop peer replies so keepalive probes go unanswered until timeout fires.
    let mut t = ka_at;
    for _ in 0..8 {
        ia.poll(t, &mut da, &mut sa);
        da.drain_tx();
        if sa.get::<tcp::Socket>(c3).state() == tcp::State::Closed {
            break;
        }
        t = ia.poll_at(t, &sa).unwrap();
    }
    assert_eq!(sa.get::<tcp::Socket>(c3).state(), tcp::State::Closed);

    // SocketSet removal preserves surviving handles and allows fresh additions.
    let _: SocketHandle = c3;
    let _ = sa.remove(client);
    assert_eq!(sa.get::<tcp::Socket>(c3).state(), tcp::State::Closed);
}

#[test]
fn syn_sent_timeout_close_and_abort_do_not_emit_rst() {
    let mut dev = TestDevice::new(Medium::Ip);
    let mut iface = make_iface(
        &mut dev,
        HardwareAddress::Ip,
        &[IpCidr::new(LOCAL_V4.into(), 24)],
        secs(0),
        |_| {},
    );
    let mut sockets = SocketSet::new();

    // 1. Exhausting SYN retries closes without emitting an RST or retaining tuple.
    let s1 = sockets.add(1, tcp_sock(1024, 1024));
    sockets
        .tcp_connect(s1, iface.context(), (PEER_V4, 8080), 40000)
        .unwrap();
    let mut now = secs(0);
    let mut syn_count = 0usize;
    let mut last_poll = PollResult::None;
    for _ in 0..16 {
        last_poll = iface.poll(now, &mut dev, &mut sockets);
        for frame in dev.drain_tx() {
            let (_, seg) = parse_tcp_ip(&frame);
            assert_eq!(seg.control, TcpControl::Syn, "unexpected non-SYN: {seg:?}");
            syn_count += 1;
        }
        if sockets.get::<tcp::Socket>(s1).state() == tcp::State::Closed {
            break;
        }
        now = iface
            .poll_at(now, &sockets)
            .expect("SYN retransmit timer must be scheduled");
    }
    assert_eq!(syn_count, 7); // 1 initial SYN + 6 retransmissions
    assert_eq!(last_poll, PollResult::SocketStateChanged);
    assert_eq!(sockets.get::<tcp::Socket>(s1).state(), tcp::State::Closed);
    assert!(sockets.get::<tcp::Socket>(s1).connect_timed_out());
    assert_eq!(sockets.get::<tcp::Socket>(s1).local_endpoint(), None);
    assert_eq!(sockets.get::<tcp::Socket>(s1).remote_endpoint(), None);
    assert_eq!(iface.poll_at(now, &sockets), None);

    // 2. Explicit socket timeout in SYN-SENT closes silently without RST.
    let s2 = sockets.add(2, tcp_sock(1024, 1024));
    sockets
        .tcp_connect(s2, iface.context(), (PEER_V4, 8081), 40001)
        .unwrap();
    sockets
        .get_mut::<tcp::Socket>(s2)
        .set_timeout(Some(Duration::from_millis(500)));
    iface.poll(secs(100), &mut dev, &mut sockets);
    assert_eq!(dev.drain_tx().len(), 1); // initial SYN
    let timeout_at = iface.poll_at(secs(100), &sockets).unwrap();
    assert_eq!(timeout_at, millis(100_500));
    assert_eq!(
        iface.poll(timeout_at, &mut dev, &mut sockets),
        PollResult::SocketStateChanged
    );
    assert!(dev.drain_tx().is_empty());
    assert_eq!(sockets.get::<tcp::Socket>(s2).state(), tcp::State::Closed);
    assert!(sockets.get::<tcp::Socket>(s2).connect_timed_out());
    assert_eq!(sockets.get::<tcp::Socket>(s2).remote_endpoint(), None);
    assert_eq!(iface.poll_at(timeout_at, &sockets), None);

    // 2b. Simultaneous-open timeout in SYN-RECEIVED also records connect_timed_out().
    let s2b = sockets.add(20, tcp_sock(1024, 1024));
    sockets
        .tcp_connect(s2b, iface.context(), (PEER_V4, 8089), 40009)
        .unwrap();
    sockets
        .get_mut::<tcp::Socket>(s2b)
        .set_timeout(Some(Duration::from_millis(500)));
    iface.poll(secs(120), &mut dev, &mut sockets);
    assert_eq!(dev.drain_tx().len(), 1);
    dev.push_rx(build_tcp_ip(
        PEER_V4.into(),
        LOCAL_V4.into(),
        TcpRepr {
            src_port: 8089,
            dst_port: 40009,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(500),
            ack_number: None,
            window_len: 1024,
            window_scale: None,
            max_seg_size: Some(1460),
            sack_permitted: false,
            sack_ranges: [None; 3],
            timestamp: None,
            payload: &[],
        },
    ));
    iface.poll(millis(120_010), &mut dev, &mut sockets);
    assert_eq!(
        sockets.get::<tcp::Socket>(s2b).state(),
        tcp::State::SynReceived
    );
    let _ = dev.drain_tx();
    let syn_rcvd_timeout_at = iface.poll_at(millis(120_010), &sockets).unwrap();
    assert_eq!(
        iface.poll(syn_rcvd_timeout_at, &mut dev, &mut sockets),
        PollResult::SocketStateChanged
    );
    assert_eq!(sockets.get::<tcp::Socket>(s2b).state(), tcp::State::Closed);
    assert!(sockets.get::<tcp::Socket>(s2b).connect_timed_out());
    let tx = dev.drain_tx();
    assert_eq!(tx.len(), 1);
    assert_eq!(parse_tcp_ip(&tx[0]).1.control, TcpControl::Rst);

    // 3. On Ethernet with an unresolved neighbor, SYN-SENT timeout must not
    //    keep neighbor discovery alive or emit an RST.
    #[cfg(feature = "medium-ethernet")]
    {
        let mut eth_dev = TestDevice::new(Medium::Ethernet);
        let mut eth_iface = make_iface(
            &mut eth_dev,
            HardwareAddress::Ethernet(EthernetAddress([0x02, 0, 0, 0, 0, 1])),
            &[IpCidr::new(LOCAL_V4.into(), 24)],
            secs(0),
            |_| {},
        );
        let mut eth_socks = SocketSet::new();
        let es = eth_socks.add(1, tcp_sock(1024, 1024));
        eth_socks
            .tcp_connect(es, eth_iface.context(), (PEER_V4, 8082), 40002)
            .unwrap();
        eth_socks
            .get_mut::<tcp::Socket>(es)
            .set_timeout(Some(Duration::from_secs(1)));
        eth_iface.poll(secs(0), &mut eth_dev, &mut eth_socks);
        assert_eq!(eth_dev.drain_tx().len(), 1); // initial ARP request
        let retry_at = eth_iface.poll_at(secs(0), &eth_socks).unwrap();
        assert_eq!(
            eth_iface.poll(retry_at, &mut eth_dev, &mut eth_socks),
            PollResult::SocketStateChanged
        );
        assert!(eth_dev.drain_tx().is_empty());
        assert_eq!(eth_socks.get::<tcp::Socket>(es).state(), tcp::State::Closed);
        assert!(eth_socks.get::<tcp::Socket>(es).connect_timed_out());
        assert_eq!(eth_iface.poll_at(retry_at, &eth_socks), None);
    }

    // 4. tcp_close and tcp_abort in SYN-SENT, plus tcp_abort in LISTEN / TIME-WAIT,
    //    must not emit an RST (RFC 9293 §3.10.3 / §3.10.4).
    let s3 = sockets.add(3, tcp_sock(1024, 1024));
    sockets
        .tcp_connect(s3, iface.context(), (PEER_V4, 8083), 40003)
        .unwrap();
    iface.poll(secs(200), &mut dev, &mut sockets);
    assert_eq!(dev.drain_tx().len(), 1); // initial SYN
    sockets.tcp_close(s3);
    iface.poll(secs(200), &mut dev, &mut sockets);
    assert!(dev.drain_tx().is_empty());
    assert_eq!(sockets.get::<tcp::Socket>(s3).remote_endpoint(), None);

    let s4 = sockets.add(4, tcp_sock(1024, 1024));
    sockets
        .tcp_connect(s4, iface.context(), (PEER_V4, 8084), 40004)
        .unwrap();
    iface.poll(secs(201), &mut dev, &mut sockets);
    assert_eq!(dev.drain_tx().len(), 1); // initial SYN
    sockets.tcp_abort(s4);
    iface.poll(secs(201), &mut dev, &mut sockets);
    assert!(dev.drain_tx().is_empty());
    assert_eq!(sockets.get::<tcp::Socket>(s4).remote_endpoint(), None);
    assert_eq!(iface.poll_at(secs(201), &sockets), None);

    // TIME-WAIT abort and timeout must not emit an RST.
    let (mut ia, mut sa, mut da, mut ib, mut sb, mut db) = ip_pair(
        IpCidr::new(LOCAL_V4.into(), 24),
        IpCidr::new(PEER_V4.into(), 24),
    );
    let c = sa.add(1, tcp_sock(1024, 1024));
    ib.tcp_listen(1, 8086, TcpListenConfig::new(1024, 1024))
        .unwrap();
    sa.tcp_connect(c, ia.context(), (PEER_V4, 8086), 40006)
        .unwrap();
    let s = accept_one(
        secs(0),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    sa.tcp_close(c);
    settle(
        millis(10),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    sb.tcp_close(s);
    settle(
        millis(20),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    assert_eq!(sa.get::<tcp::Socket>(c).state(), tcp::State::TimeWait);
    sa.tcp_abort(c);
    ia.poll(millis(20), &mut da, &mut sa);
    assert!(da.drain_tx().is_empty());
    assert_eq!(sa.get::<tcp::Socket>(c).state(), tcp::State::Closed);
    assert!(ia.remove_time_wait_by_id(u64::from(c)));
    assert_eq!(ia.poll_at(millis(20), &sa), None);
}

#[test]
fn rst_outbox_sync_abort_tuple_reuse_states_and_dispatch_failures() {
    let (mut ia, mut sa, mut da, mut ib, mut sb, mut db) = ip_pair(
        IpCidr::new(LOCAL_V4.into(), 24),
        IpCidr::new(PEER_V4.into(), 24),
    );
    let c = sa.add(1, tcp_sock(1024, 1024));
    sa.get_mut::<tcp::Socket>(c).set_hop_limit(Some(42));
    ib.tcp_listen(1, 8080, TcpListenConfig::new(1024, 1024))
        .unwrap();
    sa.tcp_connect(c, ia.context(), (PEER_V4, 8080), 40000)
        .unwrap();
    let s = accept_one(
        secs(0),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );

    // Synchronous abort queues the RST and removes the socket before poll(),
    // freeing the 4-tuple for immediate reuse.
    assert!(ia.tcp_abort_and_remove(&mut sa, c));
    assert_eq!(sa.iter().count(), 0);
    assert_eq!(ia.poll_at(secs(1), &sa), Some(Instant::from_millis(0)));

    let c_reuse = sa.add(2, tcp_sock(1024, 1024));
    sa.tcp_connect(c_reuse, ia.context(), (PEER_V4, 8080), 40000)
        .unwrap();

    // RstOutbox drains first (ahead of c_reuse's SYN), with tcp_reset meta,
    // zero window, no timestamp, and preserved hop limit.
    assert_eq!(
        ia.poll(secs(1), &mut da, &mut sa),
        PollResult::SocketStateChanged
    );
    let tx = da.drain_tx_captured();
    assert_eq!(tx.len(), 2);
    assert!(tx[0].meta.tcp_reset);
    let (ip0, rst) = parse_tcp_ip(&tx[0].bytes);
    assert_eq!(rst.control, TcpControl::Rst);
    assert_eq!(rst.window_len, 0);
    assert_eq!(rst.timestamp, None);
    assert_eq!(ip0.hop_limit(), 42);
    let (_, syn) = parse_tcp_ip(&tx[1].bytes);
    assert_eq!(syn.control, TcpControl::Syn);
    assert_eq!(ia.take_tcp_abort_failed(), 0);

    // Delivering the RST tears down the peer cleanly.
    db.push_rx(tx[0].bytes.clone());
    ib.poll(secs(1), &mut db, &mut sb);
    assert_eq!(sb.get::<tcp::Socket>(s).state(), tcp::State::Closed);
    assert!(sb.get::<tcp::Socket>(s).reset_received());

    // Unsynchronized & Closed states emit no RST and remove synchronously.
    assert!(!ia.tcp_abort_and_remove(&mut sa, c_reuse)); // SynSent
    assert!(!ib.tcp_abort_and_remove(&mut sb, s)); // Closed (no pending RST)

    // Closed with an unsent in-poll abort still queues the owed RST.
    let c2 = sa.add(4, tcp_sock(1024, 1024));
    ib.tcp_listen(2, 8081, TcpListenConfig::new(1024, 1024))
        .unwrap();
    sa.tcp_connect(c2, ia.context(), (PEER_V4, 8081), 40001)
        .unwrap();
    let _s2 = accept_one(
        secs(2),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    sa.tcp_abort(c2);
    assert!(ia.tcp_abort_and_remove(&mut sa, c2));
    ia.poll(secs(2), &mut da, &mut sa);
    let tx = da.drain_tx_captured();
    assert_eq!(tx.len(), 1);
    assert!(tx[0].meta.tcp_reset);
    assert_eq!(parse_tcp_ip(&tx[0].bytes).1.control, TcpControl::Rst);

    // TIME-WAIT emits no RST on tcp_abort_and_remove.
    let c3 = sa.add(5, tcp_sock(1024, 1024));
    ib.tcp_listen(3, 8082, TcpListenConfig::new(1024, 1024))
        .unwrap();
    sa.tcp_connect(c3, ia.context(), (PEER_V4, 8082), 40002)
        .unwrap();
    let s3 = accept_one(
        secs(3),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    sa.tcp_close(c3);
    settle(
        millis(3010),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    sb.tcp_close(s3);
    settle(
        millis(3020),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    assert_eq!(sa.get::<tcp::Socket>(c3).state(), tcp::State::TimeWait);
    assert!(!ia.tcp_abort_and_remove(&mut sa, c3));
    ia.poll(millis(3020), &mut da, &mut sa);
    assert!(da.drain_tx().is_empty());
    assert!(ia.remove_time_wait_by_id(u64::from(c3)));
    assert_eq!(ia.poll_at(millis(3020), &sa), None);

    // Revoking the source address before poll drops silently without counting failure.
    let c4 = sa.add(6, tcp_sock(1024, 1024));
    ib.tcp_listen(4, 8083, TcpListenConfig::new(1024, 1024))
        .unwrap();
    sa.tcp_connect(c4, ia.context(), (PEER_V4, 8083), 40003)
        .unwrap();
    let _s4 = accept_one(
        secs(4),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    assert!(ia.tcp_abort_and_remove(&mut sa, c4));
    ia.update_ip_addrs(|addrs| addrs.clear());
    ia.poll(secs(4), &mut da, &mut sa);
    assert!(da.drain_tx().is_empty());
    assert_eq!(ia.take_tcp_abort_failed(), 0);
    assert_eq!(ia.poll_at(secs(4), &sa), None);

    // On Ethernet, NeighborPending (uncached on-link peer) and NoRoute (off-link
    // peer with no route) both pop the entry, count tcp_abort_failed, and clear
    // poll_at so neither spins.
    #[cfg(feature = "medium-ethernet")]
    {
        use common::{LOCAL_MAC, PEER_MAC, eth_wrap};

        let mut edev = TestDevice::new(Medium::Ethernet);
        let mut eiface = make_iface(
            &mut edev,
            HardwareAddress::Ethernet(LOCAL_MAC),
            &[IpCidr::new(LOCAL_V4.into(), 24)],
            secs(0),
            |_| {},
        );
        eiface
            .tcp_listen(1, 8080, TcpListenConfig::new(1024, 1024))
            .unwrap();
        let mut esocks = SocketSet::new();

        for (case_idx, (port, remote_ip)) in [
            (45000u16, PEER_V4),
            (45001u16, Ipv4Address::new(198, 51, 100, 2)),
        ]
        .into_iter()
        .enumerate()
        {
            if case_idx == 1 {
                let _ = eiface.routes_mut().add_default_ipv4_route(PEER_V4);
            }
            // Seed PEER_V4's neighbor entry via an ARP reply so 3WHS completes.
            let arp_repr = ArpRepr::EthernetIpv4 {
                operation: ArpOperation::Reply,
                source_hardware_addr: PEER_MAC,
                source_protocol_addr: PEER_V4,
                target_hardware_addr: LOCAL_MAC,
                target_protocol_addr: LOCAL_V4,
            };
            let mut arp_buf = vec![0u8; arp_repr.buffer_len()];
            arp_repr.emit(&mut ArpPacket::new_unchecked(&mut arp_buf));
            edev.push_rx(eth_wrap(
                PEER_MAC,
                LOCAL_MAC,
                EthernetProtocol::Arp,
                &arp_buf,
            ));
            let syn_ip = build_tcp_ip(
                remote_ip.into(),
                LOCAL_V4.into(),
                TcpRepr {
                    src_port: port,
                    dst_port: 8080,
                    control: TcpControl::Syn,
                    seq_number: TcpSeqNumber(200),
                    ack_number: None,
                    window_len: 4096,
                    window_scale: None,
                    max_seg_size: Some(1460),
                    sack_permitted: false,
                    sack_ranges: [None, None, None],
                    timestamp: None,
                    payload: &[],
                },
            );
            edev.push_rx(eth_wrap(
                PEER_MAC,
                LOCAL_MAC,
                EthernetProtocol::Ipv4,
                &syn_ip,
            ));
            eiface.poll(secs(case_idx as i64), &mut edev, &mut esocks);
            let tx = edev.drain_tx();
            assert_eq!(tx.len(), 1);
            let eth = EthernetFrame::new_checked(&tx[0]).unwrap();
            let (_, synack) = parse_tcp_ip(eth.payload());
            let ack_ip = build_tcp_ip(
                remote_ip.into(),
                LOCAL_V4.into(),
                TcpRepr {
                    src_port: port,
                    dst_port: 8080,
                    control: TcpControl::None,
                    seq_number: TcpSeqNumber(201),
                    ack_number: Some(synack.seq_number + 1),
                    window_len: 4096,
                    window_scale: None,
                    max_seg_size: None,
                    sack_permitted: false,
                    sack_ranges: [None, None, None],
                    timestamp: None,
                    payload: &[],
                },
            );
            edev.push_rx(eth_wrap(
                PEER_MAC,
                LOCAL_MAC,
                EthernetProtocol::Ipv4,
                &ack_ip,
            ));
            eiface.poll(secs(case_idx as i64), &mut edev, &mut esocks);
            edev.drain_tx();
            let h = eiface.pop_tcp_accepted().unwrap().handle;

            // Case 0: flush neighbor cache -> NeighborPending on abort RST.
            // Case 1: clear routes -> NoRoute on abort RST.
            if case_idx == 0 {
                eiface.update_ip_addrs(|_| {});
            } else {
                eiface.routes_mut().update(|r| r.clear());
            }
            assert!(eiface.tcp_abort_and_remove(&mut esocks, h));
            eiface.poll(secs(case_idx as i64), &mut edev, &mut esocks);
            assert_eq!(eiface.take_tcp_abort_failed(), 1);
            assert_eq!(eiface.poll_at(secs(case_idx as i64), &esocks), None);
            edev.drain_tx();
        }
    }
}

#[test]
fn rst_outbox_capacity_overflow_tx_backpressure_and_reservation() {
    let mut dev = TestDevice::new(Medium::Ip);
    let mut iface = make_iface(
        &mut dev,
        HardwareAddress::Ip,
        &[IpCidr::new(LOCAL_V4.into(), 24)],
        secs(0),
        |cfg| {
            cfg.tcp_cookie_key = [0x33; 16];
            cfg.tcp_cookie_rate_limit = 200;
            cfg.tcp_max_half_open_global = 0;
        },
    );
    let mut sockets = SocketSet::new();
    iface
        .tcp_listen(1, (LOCAL_V4, 8080), TcpListenConfig::new(512, 512))
        .unwrap();

    // Establish TCP_RST_OUTBOX_CAPACITY + 2 connections via ListenTable cookies.
    let total = TCP_RST_OUTBOX_CAPACITY + 2;
    for i in 0..total {
        let port = 41_000 + i as u16;
        dev.push_rx(build_tcp_ip(
            PEER_V4.into(),
            LOCAL_V4.into(),
            TcpRepr {
                src_port: port,
                dst_port: 8080,
                control: TcpControl::Syn,
                seq_number: TcpSeqNumber(2000 + i as i32),
                ack_number: None,
                window_len: 4096,
                window_scale: None,
                max_seg_size: Some(1460),
                sack_permitted: false,
                sack_ranges: [None, None, None],
                timestamp: None,
                payload: &[],
            },
        ));
    }
    iface.poll(secs(0), &mut dev, &mut sockets);
    let synacks = dev.drain_tx();
    assert_eq!(synacks.len(), total);
    let _ = iface.take_tcp_syn_cookies_sent();
    let mut handles = Vec::with_capacity(total);
    for chunk in synacks.chunks(32) {
        for frame in chunk {
            let (_, sa) = parse_tcp_ip(frame);
            dev.push_rx(build_tcp_ip(
                PEER_V4.into(),
                LOCAL_V4.into(),
                TcpRepr {
                    src_port: sa.dst_port,
                    dst_port: 8080,
                    control: TcpControl::None,
                    seq_number: sa.ack_number.unwrap(),
                    ack_number: Some(sa.seq_number + 1),
                    window_len: 4096,
                    window_scale: None,
                    max_seg_size: None,
                    sack_permitted: false,
                    sack_ranges: [None, None, None],
                    timestamp: None,
                    payload: &[],
                },
            ));
        }
        iface.poll(secs(0), &mut dev, &mut sockets);
        dev.drain_tx();
        while let Some(acc) = iface.pop_tcp_accepted() {
            handles.push(acc.handle);
        }
    }
    assert_eq!(handles.len(), total);

    // Abort all 66 while TX is exhausted: first 64 enqueue, surplus 2 drop & count.
    dev.tx_capacity = Some(0);
    for (i, h) in handles.into_iter().enumerate() {
        let queued = iface.tcp_abort_and_remove(&mut sockets, h);
        assert_eq!(queued, i < TCP_RST_OUTBOX_CAPACITY);
    }
    assert_eq!(sockets.iter().count(), 0);
    assert_eq!(iface.take_tcp_abort_failed(), 2);

    // Polling while TX capacity is 0 retains all 64 resets and keeps poll_at == 0.
    assert_eq!(
        iface.poll(secs(1), &mut dev, &mut sockets),
        PollResult::None
    );
    assert!(dev.drain_tx().is_empty());
    assert_eq!(
        iface.poll_at(secs(1), &sockets),
        Some(Instant::from_millis(0))
    );

    // Reopening 1 TX slot prioritizes the queued RST over a fresh SYN cookie
    // (proving reservation_needed() protects RstOutbox).
    iface
        .tcp_listen(2, (LOCAL_V4, 9090), TcpListenConfig::new(4096, 4096))
        .unwrap();
    dev.tx_capacity = Some(1);
    dev.push_rx(build_tcp_ip(
        PEER_V4.into(),
        LOCAL_V4.into(),
        TcpRepr {
            src_port: 55555,
            dst_port: 9090,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(1),
            ack_number: None,
            window_len: 4096,
            window_scale: None,
            max_seg_size: Some(1460),
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        },
    ));
    assert_eq!(
        iface.poll(secs(2), &mut dev, &mut sockets),
        PollResult::SocketStateChanged
    );
    assert_eq!(iface.take_tcp_syn_cookies_sent(), 0);
    let first = dev.drain_tx_captured();
    assert_eq!(first.len(), 1);
    assert!(first[0].meta.tcp_reset);
    assert_eq!(parse_tcp_ip(&first[0].bytes).1.dst_port, 41_000);
    assert_eq!(
        iface.poll_at(secs(2), &sockets),
        Some(Instant::from_millis(0))
    );

    // Opening TX drains the remaining 63 resets in FIFO order and clears poll_at.
    dev.tx_capacity = None;
    assert_eq!(
        iface.poll(secs(3), &mut dev, &mut sockets),
        PollResult::SocketStateChanged
    );
    let rest = dev.drain_tx_captured();
    assert_eq!(rest.len(), TCP_RST_OUTBOX_CAPACITY - 1);
    for (idx, frame) in rest.iter().enumerate() {
        assert!(frame.meta.tcp_reset);
        let (_, seg) = parse_tcp_ip(&frame.bytes);
        assert_eq!(seg.control, TcpControl::Rst);
        assert_eq!(seg.dst_port, 41_001 + idx as u16);
    }
    assert_eq!(iface.take_tcp_abort_failed(), 0);
    assert_eq!(iface.poll_at(secs(3), &sockets), None);

    // Removing a socket (via tcp_abort_and_remove or SocketSet::remove) wakes
    // both recv and send wakers synchronously so parked tasks observe removal.
    #[cfg(feature = "async")]
    {
        let (rx_hits, rx_waker) = CountWaker::pair();
        let (tx_hits, tx_waker) = CountWaker::pair();

        let h1 = sockets.add(1000, tcp_sock(512, 512));
        sockets
            .tcp_connect(h1, iface.context(), (PEER_V4, 8090), 49_090)
            .unwrap();
        sockets
            .get_mut::<tcp::Socket>(h1)
            .register_recv_waker(&rx_waker);
        sockets
            .get_mut::<tcp::Socket>(h1)
            .register_send_waker(&tx_waker);
        assert!(!iface.tcp_abort_and_remove(&mut sockets, h1));
        assert_eq!(rx_hits.count(), 1);
        assert_eq!(tx_hits.count(), 1);

        let h2 = sockets.add(1001, tcp_sock(512, 512));
        sockets
            .get_mut::<tcp::Socket>(h2)
            .register_recv_waker(&rx_waker);
        sockets
            .get_mut::<tcp::Socket>(h2)
            .register_send_waker(&tx_waker);
        let _ = sockets.remove(h2);
        assert_eq!(rx_hits.count(), 2);
        assert_eq!(tx_hits.count(), 2);
    }
}

#[test]
fn maintenance_deadlines_advance_time_wait_syn_sent_and_fragments_under_tx_exhaustion() {
    let (mut ia, mut sa, mut da, mut ib, mut sb, mut db) = ip_pair(
        IpCidr::new(LOCAL_V4.into(), 24),
        IpCidr::new(PEER_V4.into(), 24),
    );

    // c1 stays Established with pending TX data (PollAt::Now).
    let c1 = sa.add(1, tcp_sock(1024, 1024));
    ib.tcp_listen(1, 8080, TcpListenConfig::new(1024, 1024))
        .unwrap();
    sa.tcp_connect(c1, ia.context(), (PEER_V4, 8080), 40001)
        .unwrap();
    let _s1 = accept_one(
        secs(0),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );

    // c2 enters TIME-WAIT at t = 20ms (expires at t = 10_020ms).
    let c2 = sa.add(2, tcp_sock(1024, 1024));
    ib.tcp_listen(2, 8081, TcpListenConfig::new(1024, 1024))
        .unwrap();
    sa.tcp_connect(c2, ia.context(), (PEER_V4, 8081), 40002)
        .unwrap();
    let s2 = accept_one(
        secs(0),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );

    // c_rst connects so we can abort it into RstOutbox right before TX exhaustion.
    let c_rst = sa.add(4, tcp_sock(512, 512));
    ib.tcp_listen(4, 8084, TcpListenConfig::new(512, 512))
        .unwrap();
    sa.tcp_connect(c_rst, ia.context(), (PEER_V4, 8084), 40004)
        .unwrap();
    let _s_rst = accept_one(
        secs(0),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );

    sa.tcp_close(c2);
    settle(
        millis(10),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    sb.tcp_close(s2);
    settle(
        millis(20),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    assert_eq!(sa.get::<tcp::Socket>(c2).state(), tcp::State::TimeWait);

    // Queue an incomplete IPv4 fragment at t = 20ms (expires at t = 60_020ms).
    #[cfg(feature = "proto-ipv4-fragmentation")]
    {
        let mut frag = vec![0u8; IPV4_HEADER_LEN + 16];
        let mut pkt = Ipv4Packet::new_unchecked(&mut frag);
        pkt.set_version(4);
        pkt.set_header_len(IPV4_HEADER_LEN as u8);
        pkt.set_total_len((IPV4_HEADER_LEN + 16) as u16);
        pkt.set_ident(0x1234);
        pkt.set_more_frags(true);
        pkt.set_frag_offset(0);
        pkt.set_hop_limit(64);
        pkt.set_next_header(IpProtocol::Udp);
        pkt.set_src_addr(PEER_V4);
        pkt.set_dst_addr(LOCAL_V4);
        pkt.fill_checksum();
        da.push_rx(frag);
    }

    // Queue an RstOutbox entry and TX data on c1, then exhaust TX capacity
    // *before* initiating c3's active open (so c3 never reaches dispatch()).
    assert!(ia.tcp_abort_and_remove(&mut sa, c_rst));
    sa.get_mut::<tcp::Socket>(c1)
        .send_slice(b"blocked")
        .unwrap();
    da.tx_capacity = Some(0);

    // c3 connects while TX is already exhausted, with explicit 500ms timeout
    // (anchored at t = 20ms -> expires at t = 520ms).
    let c3 = sa.add(3, tcp_sock(1024, 1024));
    sa.tcp_connect(c3, ia.context(), (PEER_V4, 9999), 40003)
        .unwrap();
    sa.get_mut::<tcp::Socket>(c3)
        .set_timeout(Some(Duration::from_millis(500)));

    ia.poll(millis(20), &mut da, &mut sa);
    assert!(da.drain_tx().is_empty());

    // poll_at is Now (0) due to TX-blocked RstOutbox and c1, while
    // poll_maintenance_at skips TX-blocked work and returns c3's 520ms timeout.
    assert_eq!(ia.poll_at(millis(20), &sa), Some(Instant::from_millis(0)));
    assert_eq!(ia.poll_maintenance_at(millis(20), &sa), Some(millis(520)));
    assert_eq!(
        ia.poll_maintenance_delay(millis(20), &sa),
        Some(Duration::from_millis(500))
    );

    // At 520ms under tx_capacity == 0, SYN-SENT times out and maintenance moves to TIME-WAIT.
    assert_eq!(
        ia.poll(millis(520), &mut da, &mut sa),
        PollResult::SocketStateChanged
    );
    assert_eq!(sa.get::<tcp::Socket>(c3).state(), tcp::State::Closed);
    assert!(sa.get::<tcp::Socket>(c3).connect_timed_out());
    assert_eq!(
        ia.poll_maintenance_at(millis(520), &sa),
        Some(millis(10_020))
    );

    // At 10_020ms under tx_capacity == 0, TIME-WAIT table entry expires.
    let tw_local = IpEndpoint::new(LOCAL_V4.into(), 40002);
    let tw_remote = IpEndpoint::new(PEER_V4.into(), 8081);
    assert!(ia.has_time_wait_tuple(tw_local, tw_remote));
    ia.poll(millis(10_020), &mut da, &mut sa);
    assert!(!ia.has_time_wait_tuple(tw_local, tw_remote));

    #[cfg(feature = "proto-ipv4-fragmentation")]
    {
        assert_eq!(
            ia.poll_maintenance_at(millis(10_020), &sa),
            Some(millis(60_020))
        );
        ia.poll(millis(60_020), &mut da, &mut sa);
        assert_eq!(ia.take_ip_packet_stats().reassembly_expiry_drops, 1);
    }

    // With all expiry timers satisfied, poll_maintenance_at is None even while
    // RstOutbox and c1 remain TX-blocked at PollAt::Now.
    assert_eq!(ia.poll_maintenance_at(millis(60_020), &sa), None);
    assert_eq!(ia.poll_maintenance_delay(millis(60_020), &sa), None);
    assert_eq!(
        ia.poll_at(millis(60_020), &sa),
        Some(Instant::from_millis(0))
    );
}

#[test]
fn time_wait_table_wire_ownership_unread_rx_paws_and_rfc5961() {
    static TW_CLOCK: AtomicU32 = AtomicU32::new(5000);
    TW_CLOCK.store(5000, Ordering::Relaxed);

    let (mut ia, mut sa, mut da, mut ib, mut sb, mut db) = ip_pair(
        IpCidr::new(LOCAL_V4.into(), 24),
        IpCidr::new(PEER_V4.into(), 24),
    );
    let mut c_sock = tcp_sock(4096, 4096);
    c_sock.set_tsval_generator(Some(|| TW_CLOCK.load(Ordering::Relaxed)));
    ib.set_tsval_generator(Some(|| TW_CLOCK.load(Ordering::Relaxed) + 100));
    let client = sa.add(77, c_sock);

    ib.tcp_listen(1, 8080, TcpListenConfig::new(4096, 4096))
        .unwrap();
    sa.tcp_connect(client, ia.context(), (PEER_V4, 8080), 42000)
        .unwrap();
    let server = accept_one(
        secs(0),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );

    // Client shuts down write -> FinWait2; server holds CloseWait.
    sa.tcp_close(client);
    settle(
        secs(1),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    assert_eq!(sa.get::<tcp::Socket>(client).state(), tcp::State::FinWait2);

    // Server sends final payload + FIN in a single segment.
    TW_CLOCK.store(5200, Ordering::Relaxed);
    sb.get_mut::<tcp::Socket>(server)
        .send_slice(b"final-rx-bytes")
        .unwrap();
    sb.tcp_close(server);
    ib.poll(secs(2), &mut db, &mut sb);
    let fin_frames = db.drain_tx();
    assert_eq!(fin_frames.len(), 1);
    let (_, fin_seg) = parse_tcp_ip(&fin_frames[0]);
    assert_eq!(fin_seg.control, TcpControl::Fin);
    assert_eq!(fin_seg.payload, b"final-rx-bytes");

    // Client processes data+FIN -> enters TimeWait, immediately ACKs server,
    // detaches off the wire, and preserves unread rx_buffer bytes for the app.
    da.push_rx(fin_frames[0].clone());
    ia.poll(secs(2), &mut da, &mut sa);
    let acks = da.drain_tx();
    assert_eq!(acks.len(), 1);
    let (_, ack_seg) = parse_tcp_ip(&acks[0]);
    assert_eq!(ack_seg.control, TcpControl::None);
    assert_eq!(
        ack_seg.ack_number,
        Some(fin_seg.seq_number + fin_seg.segment_len())
    );
    db.push_rx(acks[0].clone());
    ib.poll(secs(2), &mut db, &mut sb);
    assert_eq!(sb.get::<tcp::Socket>(server).state(), tcp::State::Closed);

    // Attached client socket stays readable off the wire until drained.
    let local = IpEndpoint::new(LOCAL_V4.into(), 42000);
    let remote = IpEndpoint::new(PEER_V4.into(), 8080);
    assert_eq!(sa.get::<tcp::Socket>(client).state(), tcp::State::TimeWait);
    assert_eq!(sa.get::<tcp::Socket>(client).local_endpoint(), None);
    assert_eq!(sa.get::<tcp::Socket>(client).remote_endpoint(), None);
    let mut buf = [0u8; 32];
    let n = sa
        .get_mut::<tcp::Socket>(client)
        .recv_slice(&mut buf)
        .unwrap();
    assert_eq!(&buf[..n], b"final-rx-bytes");
    assert!(!sa.get::<tcp::Socket>(client).can_recv());
    assert!(!sa.get::<tcp::Socket>(client).may_recv());

    // Dropping the socket leaves TimeWaitTable owning the 4-tuple and id.
    let _ = sa.remove(client);
    assert!(ia.has_time_wait_tuple(local, remote));
    assert_eq!(
        ia.time_wait_entries().collect::<Vec<_>>(),
        vec![TimeWaitInfo {
            id: 77,
            local,
            remote
        }]
    );

    // Active open on the same 4-tuple is refused while in TIME-WAIT.
    let dup = sa.add(78, tcp_sock(1024, 1024));
    assert_eq!(
        sa.tcp_connect(dup, ia.context(), remote, local),
        Err(tcp::ConnectError::Unaddressable)
    );
    let _ = sa.remove(dup);

    // Duplicate FIN at t = 7s draws an immediate ACK with timestamps, and does
    // NOT extend the fixed 10 s expiry deadline (stays at t = 12s).
    da.push_rx(fin_frames[0].clone());
    ia.poll(secs(7), &mut da, &mut sa);
    let dup_acks = da.drain_tx();
    assert_eq!(dup_acks.len(), 1);
    let (_, dup_ack) = parse_tcp_ip(&dup_acks[0]);
    assert_eq!(dup_ack.control, TcpControl::None);
    assert_eq!(dup_ack.seq_number, ack_seg.seq_number);
    assert_eq!(dup_ack.ack_number, ack_seg.ack_number);
    assert_eq!(dup_ack.window_len, 0);
    assert_eq!(dup_ack.timestamp.unwrap().tsecr, 5300);
    assert_eq!(ia.poll_at(secs(7), &sa), Some(secs(12)));

    // Off-path spoofed old-sequence FIN must NOT bypass CHALLENGE_ACK_INTERVAL
    // or poison ts_recent (tsecr remains 5300, second packet within 1s dropped).
    let bogus_fin = build_tcp_ip(
        PEER_V4.into(),
        LOCAL_V4.into(),
        TcpRepr {
            src_port: 8080,
            dst_port: 42000,
            control: TcpControl::Fin,
            seq_number: ack_seg.ack_number.unwrap() - 100,
            ack_number: Some(ack_seg.seq_number),
            window_len: 4096,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: Some(TcpTimestampRepr::new(99_999, 5000)),
            payload: &[],
        },
    );
    da.push_rx(bogus_fin.clone());
    da.push_rx(bogus_fin);
    ia.poll(secs(7), &mut da, &mut sa);
    let bogus_tx = da.drain_tx();
    assert_eq!(bogus_tx.len(), 1);
    assert_eq!(parse_tcp_ip(&bogus_tx[0]).1.timestamp.unwrap().tsecr, 5300);

    // PAWS: stale TSval triggers a rate-limited challenge ACK; second within 1s suppressed.
    let stale_pkt = build_tcp_ip(
        PEER_V4.into(),
        LOCAL_V4.into(),
        TcpRepr {
            src_port: 8080,
            dst_port: 42000,
            control: TcpControl::None,
            seq_number: ack_seg.ack_number.unwrap(),
            ack_number: Some(ack_seg.seq_number),
            window_len: 4096,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: Some(TcpTimestampRepr::new(4000, 5000)),
            payload: b"old",
        },
    );
    da.push_rx(stale_pkt.clone());
    da.push_rx(stale_pkt);
    ia.poll(secs(8), &mut da, &mut sa);
    let paws_tx = da.drain_tx();
    assert_eq!(paws_tx.len(), 1);
    assert_eq!(parse_tcp_ip(&paws_tx[0]).1.timestamp.unwrap().tsecr, 5300);

    // RFC 5961 SYN matching a TIME-WAIT tuple draws a challenge ACK and does not reach a listener.
    ia.tcp_listen(79, 42000, TcpListenConfig::new(1024, 1024))
        .unwrap();
    da.push_rx(build_tcp_ip(
        PEER_V4.into(),
        LOCAL_V4.into(),
        TcpRepr {
            src_port: 8080,
            dst_port: 42000,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(999_999),
            ack_number: None,
            window_len: 4096,
            window_scale: None,
            max_seg_size: Some(1460),
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        },
    ));
    ia.poll(secs(9), &mut da, &mut sa);
    assert_eq!(ia.tcp_half_open_len(), 0);
    let syn_tx = da.drain_tx();
    assert_eq!(syn_tx.len(), 1);
    assert_eq!(parse_tcp_ip(&syn_tx[0]).1.control, TcpControl::None);
    assert!(ia.tcp_unlisten(79));

    // RFC 5961 RST: out-of-window drops silently; in-window gets challenge ACK; exact RCV.NXT retires.
    let rcv_nxt = ack_seg.ack_number.unwrap();
    let make_rst = |seq: TcpSeqNumber| {
        build_tcp_ip(
            PEER_V4.into(),
            LOCAL_V4.into(),
            TcpRepr {
                src_port: 8080,
                dst_port: 42000,
                control: TcpControl::Rst,
                seq_number: seq,
                ack_number: None,
                window_len: 0,
                window_scale: None,
                max_seg_size: None,
                sack_permitted: false,
                sack_ranges: [None, None, None],
                timestamp: None,
                payload: &[],
            },
        )
    };
    // Out-of-window RST: silent drop, entry stays.
    da.push_rx(make_rst(rcv_nxt - 10));
    ia.poll(secs(10), &mut da, &mut sa);
    assert!(da.drain_tx().is_empty());
    assert!(ia.has_time_wait_tuple(local, remote));

    // In-window non-exact RST: challenge ACK, entry stays.
    da.push_rx(make_rst(rcv_nxt + 1));
    ia.poll(secs(10), &mut da, &mut sa);
    assert_eq!(da.drain_tx().len(), 1);
    assert!(ia.has_time_wait_tuple(local, remote));

    // Exact RCV.NXT RST: retires TIME-WAIT entry silently.
    da.push_rx(make_rst(rcv_nxt));
    ia.poll(secs(11), &mut da, &mut sa);
    assert!(da.drain_tx().is_empty());
    assert!(!ia.has_time_wait_tuple(local, remote));
    assert_eq!(ia.poll_at(secs(11), &sa), None);
}

#[test]
fn time_wait_table_fifo_eviction_and_remove_by_id() {
    let mut da = TestDevice::new(Medium::Ip);
    let mut db = TestDevice::new(Medium::Ip);
    let mut ia = make_iface(
        &mut da,
        HardwareAddress::Ip,
        &[IpCidr::new(LOCAL_V4.into(), 24)],
        secs(0),
        |cfg| {
            cfg.tcp_isn_key = [1; 16];
            cfg.time_wait_capacity = 3;
        },
    );
    let mut ib = make_iface(
        &mut db,
        HardwareAddress::Ip,
        &[IpCidr::new(PEER_V4.into(), 24)],
        secs(0),
        |cfg| cfg.tcp_isn_key = [2; 16],
    );
    let mut sa = SocketSet::new();
    let mut sb = SocketSet::new();

    ib.tcp_listen(1, 8080, TcpListenConfig::new(1024, 1024))
        .unwrap();
    for i in 1u64..=4 {
        let port = 43_000 + i as u16;
        let c = sa.add(i, tcp_sock(1024, 1024));
        sa.tcp_connect(c, ia.context(), (PEER_V4, 8080), port)
            .unwrap();
        let s = accept_one(
            secs(i as i64),
            &mut ia,
            &mut sa,
            &mut da,
            &mut ib,
            &mut sb,
            &mut db,
        );
        sa.tcp_close(c);
        settle(
            secs(i as i64),
            &mut ia,
            &mut sa,
            &mut da,
            &mut ib,
            &mut sb,
            &mut db,
        );
        sb.tcp_close(s);
        settle(
            secs(i as i64),
            &mut ia,
            &mut sa,
            &mut da,
            &mut ib,
            &mut sb,
            &mut db,
        );
        assert_eq!(sa.get::<tcp::Socket>(c).state(), tcp::State::TimeWait);
        let _ = sa.remove(c);
        let _ = sb.remove(s);
    }

    // Capacity 3 evicted id 1 FIFO, retaining [2, 3, 4].
    let ids: Vec<u64> = ia.time_wait_entries().map(|e| e.id).collect();
    assert_eq!(ids, vec![2, 3, 4]);
    assert!(!ia.has_time_wait_local_port(43_001));
    assert!(ia.has_time_wait_local_port(43_002));
    assert!(ia.has_time_wait_local_port(43_003));
    assert!(ia.has_time_wait_local_port(43_004));
    assert_eq!(ia.poll_at(secs(4), &sa), Some(secs(12)));

    // Explicit remove_time_wait_by_id(2) evicts silently, frees tuple + port, advances poll_at.
    assert!(ia.remove_time_wait_by_id(2));
    assert!(!ia.remove_time_wait_by_id(2));
    assert!(!ia.has_time_wait_local_port(43_002));
    assert!(da.drain_tx().is_empty());
    assert_eq!(ia.poll_at(secs(4), &sa), Some(secs(13)));
    let reuse = sa.add(99, tcp_sock(1024, 1024));
    assert!(
        sa.tcp_connect(reuse, ia.context(), (PEER_V4, 8080), 43_002)
            .is_ok()
    );
    let _ = sa.remove(reuse);

    // Remaining entries [3, 4] expire on schedule even under TX exhaustion.
    da.tx_capacity = Some(0);
    assert_eq!(ia.poll_maintenance_at(secs(4), &sa), Some(secs(13)));
    assert_eq!(
        ia.time_wait_entries_at(secs(12))
            .map(|e| e.id)
            .collect::<Vec<_>>(),
        vec![3, 4]
    );
    assert_eq!(
        ia.time_wait_entries_at(secs(13))
            .map(|e| e.id)
            .collect::<Vec<_>>(),
        vec![4]
    );
    assert_eq!(ia.time_wait_entries_at(secs(14)).count(), 0);
    ia.poll(secs(13), &mut da, &mut sa);
    assert_eq!(
        ia.time_wait_entries().map(|e| e.id).collect::<Vec<_>>(),
        vec![4]
    );
    assert!(!ia.has_time_wait_local_port(43_003));
    assert!(ia.has_time_wait_local_port(43_004));
    assert_eq!(ia.poll_maintenance_at(secs(13), &sa), Some(secs(14)));
    ia.poll(secs(14), &mut da, &mut sa);
    assert_eq!(ia.time_wait_entries().count(), 0);
    assert!(!ia.has_time_wait_local_port(43_004));
    assert_eq!(ia.poll_at(secs(14), &sa), None);
    assert_eq!(ia.poll_maintenance_at(secs(14), &sa), None);

    // FIN arriving while TX is exhausted enters TIME-WAIT with a deferred ACK
    // that drains as soon as TX reopens without blocking poll_maintenance_at.
    da.tx_capacity = None;
    let c = sa.add(5, tcp_sock(1024, 1024));
    sa.tcp_connect(c, ia.context(), (PEER_V4, 8080), 43_005)
        .unwrap();
    let s = accept_one(
        secs(15),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    sa.tcp_close(c);
    settle(
        secs(15),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    sb.tcp_close(s);
    ib.poll(secs(15), &mut db, &mut sb);
    let peer_fin = db.drain_tx();
    assert_eq!(peer_fin.len(), 1);
    da.tx_capacity = Some(0);
    for frame in peer_fin {
        da.push_rx(frame);
    }
    ia.poll(secs(15), &mut da, &mut sa);
    assert_eq!(sa.get::<tcp::Socket>(c).state(), tcp::State::TimeWait);
    assert!(da.drain_tx().is_empty());
    assert_eq!(ia.poll_at(secs(15), &sa), Some(Instant::from_millis(0)));
    assert_eq!(ia.poll_maintenance_at(secs(15), &sa), Some(secs(25)));
    da.tx_capacity = None;
    ia.poll(secs(15), &mut da, &mut sa);
    let acks = da.drain_tx();
    assert_eq!(acks.len(), 1);
    for frame in acks {
        db.push_rx(frame);
    }
    ib.poll(secs(15), &mut db, &mut sb);
    assert_eq!(sb.get::<tcp::Socket>(s).state(), tcp::State::Closed);
    assert_eq!(ia.poll_at(secs(15), &sa), Some(secs(25)));
    let _ = sa.remove(c);
    let _ = sb.remove(s);

    // Two TIME-WAIT entries sharing local port 43_005 keep the port reserved until both leave.
    let c2 = sa.add(6, tcp_sock(1024, 1024));
    ib.tcp_listen(2, 8081, TcpListenConfig::new(1024, 1024))
        .unwrap();
    sa.tcp_connect(c2, ia.context(), (PEER_V4, 8081), 43_005)
        .unwrap();
    let s2 = accept_one(
        secs(16),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    sa.tcp_close(c2);
    settle(
        secs(16),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    sb.tcp_close(s2);
    settle(
        secs(16),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    assert!(ia.has_time_wait_local_port(43_005));
    assert!(ia.remove_time_wait_by_id(5));
    assert!(ia.has_time_wait_local_port(43_005));
    assert!(ia.remove_time_wait_by_id(6));
    assert!(!ia.has_time_wait_local_port(43_005));
}

#[test]
fn close_orphaned_appends_tail_shrinks_rings_and_enters_time_wait() {
    let (mut ia, mut sa, mut da, mut ib, mut sb, mut db) = ip_pair(
        IpCidr::new(LOCAL_V4.into(), 24),
        IpCidr::new(PEER_V4.into(), 24),
    );
    let client = sa.add(10, tcp_sock(65_536, 1024));
    ib.tcp_listen(1, 8080, TcpListenConfig::new(65_536, 4096))
        .unwrap();
    sa.tcp_connect(client, ia.context(), (PEER_V4, 8080), 44_000)
        .unwrap();
    let server = accept_one(
        secs(0),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );

    // Fill the 1024-byte TX ring completely, then close_orphaned with a 2048-byte tail.
    let head = vec![b'A'; 1024];
    let tail: Vec<u8> = (0..2048).map(|i| (i % 251) as u8).collect();
    assert_eq!(
        sa.get_mut::<tcp::Socket>(client).send_slice(&head),
        Ok(1024)
    );
    assert!(!sa.get::<tcp::Socket>(client).can_send());
    assert!(ia.tcp_close_orphaned(&mut sa, client, &tail, secs(30)));

    assert_eq!(sa.get::<tcp::Socket>(client).state(), tcp::State::FinWait1);
    assert_eq!(sa.get::<tcp::Socket>(client).recv_capacity(), 16 * 1024);
    assert_eq!(sa.get::<tcp::Socket>(client).send_capacity(), 3072);

    // Settle all 3072 bytes + FIN to server.
    settle(
        secs(1),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    let mut got = vec![0u8; 4096];
    let n = sb
        .get_mut::<tcp::Socket>(server)
        .recv_slice(&mut got)
        .unwrap();
    assert_eq!(n, 3072);
    assert_eq!(&got[..1024], &head[..]);
    assert_eq!(&got[1024..3072], &tail[..]);
    assert_eq!(sb.get::<tcp::Socket>(server).state(), tcp::State::CloseWait);

    // Once ACKed, orphan TX ring shrinks all the way to 0 bytes while RX holds 16 KiB for FIN.
    assert_eq!(sa.get::<tcp::Socket>(client).state(), tcp::State::FinWait2);
    assert_eq!(sa.get::<tcp::Socket>(client).send_capacity(), 0);
    assert_eq!(sa.get::<tcp::Socket>(client).recv_capacity(), 16 * 1024);

    // Peer closes -> client enters TimeWait (0 B rings) and TimeWaitTable owns wire state.
    sb.tcp_close(server);
    settle(
        secs(2),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    assert_eq!(sa.get::<tcp::Socket>(client).state(), tcp::State::TimeWait);
    assert_eq!(sa.get::<tcp::Socket>(client).recv_capacity(), 0);
    assert_eq!(sa.get::<tcp::Socket>(client).send_capacity(), 0);
    assert_eq!(sb.get::<tcp::Socket>(server).state(), tcp::State::Closed);
    assert!(ia.has_time_wait_tuple(
        IpEndpoint::new(LOCAL_V4.into(), 44_000),
        IpEndpoint::new(PEER_V4.into(), 8080),
    ));
}

#[test]
fn try_tcp_close_orphaned_slices_wrapped_growth_in_place_fit_and_demux_sync() {
    let (mut ia, mut sa, mut da, mut ib, mut sb, mut db) = ip_pair(
        IpCidr::new(LOCAL_V4.into(), 24),
        IpCidr::new(PEER_V4.into(), 24),
    );
    macro_rules! step {
        ($t:expr) => {
            settle($t, &mut ia, &mut sa, &mut da, &mut ib, &mut sb, &mut db)
        };
    }
    macro_rules! accept {
        ($t:expr) => {
            accept_one($t, &mut ia, &mut sa, &mut da, &mut ib, &mut sb, &mut db)
        };
    }
    ib.tcp_listen(1, 8080, TcpListenConfig::new(65_536, 4096))
        .unwrap();

    // Closing an unsynchronized SynSent socket via try_tcp_close_orphaned_slices
    // resets it and updates DemuxIndex so the 4-tuple is immediately reusable.
    let syn_only = sa.add(9, tcp_sock(4096, 1024));
    sa.tcp_connect(syn_only, ia.context(), (PEER_V4, 8080), 44_010)
        .unwrap();
    assert!(ia.try_tcp_close_orphaned_slices(&mut sa, syn_only, [&b"ignored"[..]], secs(5)));
    assert_eq!(sa.get::<tcp::Socket>(syn_only).state(), tcp::State::Closed);

    let client = sa.add(10, tcp_sock(65_536, 1024));
    sa.tcp_connect(client, ia.context(), (PEER_V4, 8080), 44_010)
        .unwrap();
    let server = accept!(secs(0));

    // Send 700 B (triggering server's 10ms delayed ACK), queue 324 B behind it so
    // `tx_buffer` stays non-empty across the 700 B ACK (`read_at = 700, len = 324`),
    // then wrap 276 B into `0..276` (`read_at = 700, len = 600`) before orphan growth.
    let warmup = vec![b'W'; 700];
    let wrapped_head: Vec<u8> = (0..600).map(|i| (i % 199) as u8).collect();
    assert_eq!(
        sa.get_mut::<tcp::Socket>(client).send_slice(&warmup),
        Ok(700)
    );
    step!(millis(100));
    assert_eq!(
        sa.get_mut::<tcp::Socket>(client)
            .send_slice(&wrapped_head[..324]),
        Ok(324)
    );
    ib.poll(millis(120), &mut db, &mut sb);
    for pkt in db.drain_tx() {
        da.push_rx(pkt);
    }
    let _ = ia.poll_ingress_single(millis(120), &mut da, &mut sa);
    assert_eq!(sa.get::<tcp::Socket>(client).send_queue(), 324);
    assert_eq!(
        sa.get_mut::<tcp::Socket>(client)
            .send_slice(&wrapped_head[324..]),
        Ok(276)
    );

    let mut got = vec![0u8; 8192];
    assert_eq!(
        sb.get_mut::<tcp::Socket>(server)
            .recv_slice(&mut got)
            .unwrap(),
        700
    );
    assert_eq!(&got[..700], &warmup[..]);

    let s1: Vec<u8> = (0..500).map(|i| ((i + 17) % 211) as u8).collect();
    let s2: Vec<u8> = (0..800).map(|i| ((i + 53) % 223) as u8).collect();
    let s3: Vec<u8> = (0..300).map(|i| ((i + 97) % 239) as u8).collect();
    assert!(ia.try_tcp_close_orphaned_slices(
        &mut sa,
        client,
        [&b""[..], &s1, b"", &s2, &s3, b""],
        secs(30),
    ));
    assert_eq!(sa.get::<tcp::Socket>(client).state(), tcp::State::FinWait1);
    assert_eq!(sa.get::<tcp::Socket>(client).send_capacity(), 2200);

    step!(secs(1));
    step!(millis(1020));
    let n = sb
        .get_mut::<tcp::Socket>(server)
        .recv_slice(&mut got)
        .unwrap();
    assert_eq!(n, 2200);
    assert_eq!(&got[..600], &wrapped_head[..]);
    assert_eq!(&got[600..1100], &s1[..]);
    assert_eq!(&got[1100..1900], &s2[..]);
    assert_eq!(&got[1900..2200], &s3[..]);
    assert_eq!(sb.get::<tcp::Socket>(server).state(), tcp::State::CloseWait);
    assert_eq!(sa.get::<tcp::Socket>(client).state(), tcp::State::FinWait2);
    assert_eq!(sa.get::<tcp::Socket>(client).send_capacity(), 0);
    sb.tcp_close(server);
    step!(millis(1100));
    assert_eq!(sa.get::<tcp::Socket>(client).state(), tcp::State::TimeWait);

    // Half-closed live client (`c2`) + server in CloseWait (`tx_cap = 4096`):
    // send 3000 B (2920 B ACKed immediately, 80 B pending delayed ACK at `2920..3000`),
    // enqueue 500 B at `3000..3500`, then append 700 B + 500 B wrapping across `4096`
    // in place (`1200 <= window 3516`) with zero ring reallocation.
    let c2 = sa.add(11, tcp_sock(65_536, 4096));
    sa.tcp_connect(c2, ia.context(), (PEER_V4, 8080), 44_011)
        .unwrap();
    let s2_handle = accept!(secs(2));
    assert!(sb.get_mut::<tcp::Socket>(s2_handle).admit_accepted_rings());
    sa.tcp_close(c2);
    step!(millis(2100));
    assert_eq!(
        sb.get::<tcp::Socket>(s2_handle).state(),
        tcp::State::CloseWait
    );

    let prefix = vec![b'X'; 3000];
    let p0 = vec![b'0'; 500];
    let p1 = vec![b'1'; 700];
    let p2 = vec![b'2'; 500];
    assert_eq!(
        sb.get_mut::<tcp::Socket>(s2_handle).send_slice(&prefix),
        Ok(3000)
    );
    step!(millis(2200));
    assert!(sb.get::<tcp::Socket>(s2_handle).send_queue() > 0);
    assert_eq!(
        sb.get_mut::<tcp::Socket>(s2_handle).send_slice(&p0),
        Ok(500)
    );
    assert!(ib.try_tcp_close_orphaned_slices(
        &mut sb,
        s2_handle,
        [&p1[..], b"", &p2[..]],
        secs(30),
    ));
    assert_eq!(
        sb.get::<tcp::Socket>(s2_handle).state(),
        tcp::State::LastAck
    );
    assert_eq!(sb.get::<tcp::Socket>(s2_handle).send_capacity(), 4096);

    step!(secs(3));
    step!(millis(3020));
    let n2 = sa.get_mut::<tcp::Socket>(c2).recv_slice(&mut got).unwrap();
    assert_eq!(n2, 4700);
    assert_eq!(&got[..3000], &prefix[..]);
    assert_eq!(&got[3000..3500], &p0[..]);
    assert_eq!(&got[3500..4200], &p1[..]);
    assert_eq!(&got[4200..4700], &p2[..]);
    assert_eq!(sa.get::<tcp::Socket>(c2).state(), tcp::State::TimeWait);
    assert_eq!(sb.get::<tcp::Socket>(s2_handle).state(), tcp::State::Closed);
}

#[test]
fn close_orphaned_zero_tx_established_and_close_wait_emit_fin_and_shrink_rings() {
    let (mut ia, mut sa, mut da, mut ib, mut sb, mut db) = ip_pair(
        IpCidr::new(LOCAL_V4.into(), 24),
        IpCidr::new(PEER_V4.into(), 24),
    );
    macro_rules! step {
        ($t:expr) => {
            settle($t, &mut ia, &mut sa, &mut da, &mut ib, &mut sb, &mut db)
        };
    }
    macro_rules! accept {
        ($t:expr) => {
            accept_one($t, &mut ia, &mut sa, &mut da, &mut ib, &mut sb, &mut db)
        };
    }
    ib.tcp_listen(1, 8080, TcpListenConfig::new(128 * 1024, 128 * 1024))
        .unwrap();

    // 1. Passive unadmitted Established socket (0 TX bytes) closes via FIN at
    // (16 KiB, 0 B) floor rings; dropping the first FIN proves pure-FIN TLP/RTO
    // retransmission at send_capacity() == 0, and subsequent peer data triggers RST.
    let c1 = sa.add(1, tcp_sock(65_536, 4096));
    sa.tcp_connect(c1, ia.context(), (PEER_V4, 8080), 44_201)
        .unwrap();
    let s1 = accept!(secs(0));
    assert!(sb.get::<tcp::Socket>(s1).is_passive_unadmitted());
    assert!(ib.try_tcp_close_orphaned_slices(&mut sb, s1, core::iter::empty::<&[u8]>(), secs(30)));
    assert_eq!(sb.get::<tcp::Socket>(s1).state(), tcp::State::FinWait1);
    assert!(!sb.get::<tcp::Socket>(s1).is_passive_unadmitted());
    assert_eq!(sb.get::<tcp::Socket>(s1).recv_capacity(), 16 * 1024);
    assert_eq!(sb.get::<tcp::Socket>(s1).send_capacity(), 0);

    ib.poll(millis(100), &mut db, &mut sb);
    let dropped_fin = db.drain_tx();
    assert_eq!(dropped_fin.len(), 1);
    assert_eq!(parse_tcp_ip(&dropped_fin[0]).1.control, TcpControl::Fin);
    assert_eq!(sb.get::<tcp::Socket>(s1).state(), tcp::State::FinWait1);
    assert_eq!(sa.get::<tcp::Socket>(c1).state(), tcp::State::Established);

    // Advance past TLP/RTO so the 0-byte TX ring retransmits the pure FIN.
    step!(secs(2));
    assert_eq!(sb.get::<tcp::Socket>(s1).state(), tcp::State::FinWait2);
    assert_eq!(sa.get::<tcp::Socket>(c1).state(), tcp::State::CloseWait);
    assert!(!sa.get::<tcp::Socket>(c1).reset_received());

    sa.get_mut::<tcp::Socket>(c1).send_slice(b"late").unwrap();
    step!(secs(3));
    assert_eq!(sa.get::<tcp::Socket>(c1).state(), tcp::State::Closed);
    assert!(sa.get::<tcp::Socket>(c1).reset_received());
    assert_eq!(sb.get::<tcp::Socket>(s1).state(), tcp::State::Closed);

    // 2. Active socket in CloseWait with 0 TX bytes enters LastAck, shrinks both
    // rings to 0 B, emits FIN, and moves peer cleanly into TimeWait.
    let c2 = sa.add(2, tcp_sock(65_536, 4096));
    sa.tcp_connect(c2, ia.context(), (PEER_V4, 8080), 44_202)
        .unwrap();
    let s2 = accept!(secs(4));
    assert!(ib.try_tcp_close_orphaned_slices(&mut sb, s2, core::iter::empty::<&[u8]>(), secs(30)));
    step!(millis(4100));
    assert_eq!(sa.get::<tcp::Socket>(c2).state(), tcp::State::CloseWait);

    assert!(ia.try_tcp_close_orphaned_slices(&mut sa, c2, core::iter::empty::<&[u8]>(), secs(30)));
    assert_eq!(sa.get::<tcp::Socket>(c2).state(), tcp::State::LastAck);
    assert_eq!(sa.get::<tcp::Socket>(c2).recv_capacity(), 0);
    assert_eq!(sa.get::<tcp::Socket>(c2).send_capacity(), 0);

    step!(millis(4200));
    assert_eq!(sa.get::<tcp::Socket>(c2).state(), tcp::State::Closed);
    assert_eq!(sb.get::<tcp::Socket>(s2).state(), tcp::State::TimeWait);
    assert!(!sb.get::<tcp::Socket>(s2).reset_received());
}

#[test]
fn orphan_deadline_auto_aborts_into_rst_outbox_open_and_tx_exhausted() {
    let (mut ia, mut sa, mut da, mut ib, mut sb, mut db) = ip_pair(
        IpCidr::new(LOCAL_V4.into(), 24),
        IpCidr::new(PEER_V4.into(), 24),
    );

    // Case 1: TX open, stalled peer (never closes) -> orphan_deadline fires and
    // auto-aborts into RstOutbox in the same poll(), releasing both rings to 0 B.
    let c1 = sa.add(1, tcp_sock(65_536, 1024));
    ib.tcp_listen(1, 8080, TcpListenConfig::new(1024, 1024))
        .unwrap();
    sa.tcp_connect(c1, ia.context(), (PEER_V4, 8080), 45_001)
        .unwrap();
    let s1 = accept_one(
        secs(0),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    sa.get_mut::<tcp::Socket>(c1).send_slice(b"hi").unwrap();
    assert!(ia.tcp_close_orphaned(&mut sa, c1, b"", secs(5)));
    settle(
        secs(1),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    settle(
        millis(1020),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    assert_eq!(sa.get::<tcp::Socket>(c1).state(), tcp::State::FinWait2);
    assert_eq!(ia.poll_at(millis(1020), &sa), Some(secs(5)));
    assert_eq!(ia.poll_maintenance_at(millis(1020), &sa), Some(secs(5)));

    assert_eq!(
        ia.poll(secs(5), &mut da, &mut sa),
        PollResult::SocketStateChanged
    );
    assert_eq!(sa.get::<tcp::Socket>(c1).state(), tcp::State::Closed);
    assert_eq!(sa.get::<tcp::Socket>(c1).recv_capacity(), 0);
    assert_eq!(sa.get::<tcp::Socket>(c1).send_capacity(), 0);
    let captured = da.drain_tx_captured();
    assert_eq!(captured.len(), 1);
    assert!(captured[0].meta.tcp_reset);
    assert_eq!(parse_tcp_ip(&captured[0].bytes).1.control, TcpControl::Rst);
    db.push_rx(captured[0].bytes.clone());
    ib.poll(secs(5), &mut db, &mut sb);
    assert_eq!(sb.get::<tcp::Socket>(s1).state(), tcp::State::Closed);
    assert!(sb.get::<tcp::Socket>(s1).reset_received());
    let _ = sa.remove(c1);
    let _ = sb.remove(s1);

    // Case 2: TX exhausted (tx_capacity == Some(0)) -> orphan_deadline still fires
    // via poll_maintenance_at, resets socket + queues RST in RstOutbox, drains on reopen.
    let c2 = sa.add(2, tcp_sock(65_536, 1024));
    ib.tcp_listen(2, 8081, TcpListenConfig::new(1024, 1024))
        .unwrap();
    sa.tcp_connect(c2, ia.context(), (PEER_V4, 8081), 45_002)
        .unwrap();
    let s2 = accept_one(
        secs(6),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    sa.get_mut::<tcp::Socket>(c2)
        .send_slice(b"blocked")
        .unwrap();
    da.tx_capacity = Some(0);
    assert!(ia.tcp_close_orphaned(&mut sa, c2, b"tail", secs(10)));
    ia.poll(secs(6), &mut da, &mut sa);
    assert!(da.drain_tx().is_empty());
    assert_eq!(ia.poll_at(secs(6), &sa), Some(Instant::from_millis(0)));
    assert_eq!(ia.poll_maintenance_at(secs(6), &sa), Some(secs(10)));

    assert_eq!(
        ia.poll(secs(10), &mut da, &mut sa),
        PollResult::SocketStateChanged
    );
    assert_eq!(sa.get::<tcp::Socket>(c2).state(), tcp::State::Closed);
    assert_eq!(sa.get::<tcp::Socket>(c2).recv_capacity(), 0);
    assert_eq!(sa.get::<tcp::Socket>(c2).send_capacity(), 0);
    assert!(da.drain_tx().is_empty());
    assert_eq!(ia.poll_at(secs(10), &sa), Some(Instant::from_millis(0)));
    assert_eq!(ia.poll_maintenance_at(secs(10), &sa), None);

    da.tx_capacity = None;
    ia.poll(secs(10), &mut da, &mut sa);
    let captured = da.drain_tx_captured();
    assert_eq!(captured.len(), 1);
    assert!(captured[0].meta.tcp_reset);
    db.push_rx(captured[0].bytes.clone());
    ib.poll(secs(10), &mut db, &mut sb);
    assert_eq!(sb.get::<tcp::Socket>(s2).state(), tcp::State::Closed);
    assert!(sb.get::<tcp::Socket>(s2).reset_received());
    let _ = sa.remove(c2);
    let _ = sb.remove(s2);

    // Case 3: Orphan receiving new peer payload before FIN immediately emits RST.
    let c3 = sa.add(3, tcp_sock(65_536, 1024));
    ib.tcp_listen(3, 8082, TcpListenConfig::new(1024, 1024))
        .unwrap();
    sa.tcp_connect(c3, ia.context(), (PEER_V4, 8082), 45_003)
        .unwrap();
    let s3 = accept_one(
        secs(11),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    assert!(ia.tcp_close_orphaned(&mut sa, c3, b"x", secs(30)));
    settle(
        secs(12),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    settle(
        millis(12_020),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    assert_eq!(sa.get::<tcp::Socket>(c3).state(), tcp::State::FinWait2);
    sb.get_mut::<tcp::Socket>(s3).send_slice(b"unread").unwrap();
    settle(
        secs(13),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    assert_eq!(sa.get::<tcp::Socket>(c3).state(), tcp::State::Closed);
    assert_eq!(sb.get::<tcp::Socket>(s3).state(), tcp::State::Closed);
    assert!(sb.get::<tcp::Socket>(s3).reset_received());
}

#[test]
fn listen_table_handshake_exact_vs_wildcard_piggyback_and_unlisten() {
    // 1. Exact endpoint outranks wildcard on the same port; duplicates & port 0 rejected.
    let (mut ia, mut sa, mut da, mut ib, _sb, mut db) = ip_pair(
        IpCidr::new(LOCAL_V4.into(), 24),
        IpCidr::new(PEER_V4.into(), 24),
    );
    let cfg = TcpListenConfig::new(8192, 8192);
    assert_eq!(
        ib.tcp_listen(1, 0, cfg),
        Err(tcp::ListenError::Unaddressable)
    );
    ib.tcp_listen(10, 8080, cfg).unwrap();
    ib.tcp_listen(20, (PEER_V4, 8080), cfg).unwrap();
    assert_eq!(
        ib.tcp_listen(30, (PEER_V4, 8080), cfg),
        Err(tcp::ListenError::InvalidState)
    );
    assert!(ib.has_listen_local_port(8080));

    // Shared ID counter + manual add bump prevents handle collisions.
    let shared_ids = Arc::new(AtomicU64::new(1));
    let mut sb = SocketSet::with_id_counter(shared_ids.clone());
    let dummy = sb.add(100, tcp_sock(512, 512));
    assert_eq!(u64::from(dummy), 100);
    assert!(sb.alloc_id() >= 101);

    // 2. Normal 3WHS promotes under exact listener 20 with same id as SynRequest.
    let c = sa.add(1, tcp_sock(8192, 8192));
    sa.tcp_connect(c, ia.context(), (PEER_V4, 8080), 46_000)
        .unwrap();
    ia.poll(secs(0), &mut da, &mut sa);
    for f in da.drain_tx() {
        db.push_rx(f);
    }
    ib.poll(secs(0), &mut db, &mut sb);
    assert_eq!(ib.tcp_half_open_len(), 1);
    assert_eq!(ib.take_tcp_half_open_total(), 1);
    let reqs: Vec<SynRequestInfo> = ib.tcp_syn_requests().collect();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].listener_id, 20);
    let syn_req_id = reqs[0].id;
    assert!(syn_req_id > 100);

    // Deliver SYN|ACK -> client sends ACK -> server promotes under syn_req_id.
    for f in db.drain_tx() {
        da.push_rx(f);
    }
    ia.poll(millis(20), &mut da, &mut sa);
    for f in da.drain_tx() {
        db.push_rx(f);
    }
    ib.poll(millis(40), &mut db, &mut sb);
    assert_eq!(ib.tcp_half_open_len(), 0);
    assert!(ib.has_tcp_accepted());
    let accepted = ib.pop_tcp_accepted().unwrap();
    assert_eq!(accepted.listener_id, 20);
    assert_eq!(u64::from(accepted.handle), syn_req_id);
    assert_eq!(
        sb.get::<tcp::Socket>(accepted.handle).state(),
        tcp::State::Established
    );
    assert!(ib.pop_tcp_accepted().is_none());

    // Bidirectional data transfer on the promoted socket works cleanly.
    sa.get_mut::<tcp::Socket>(c).send_slice(b"ping").unwrap();
    settle(
        millis(60),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    let mut buf = [0u8; 32];
    let n = sb
        .get_mut::<tcp::Socket>(accepted.handle)
        .recv_slice(&mut buf)
        .unwrap();
    assert_eq!(&buf[..n], b"ping");
    sb.get_mut::<tcp::Socket>(accepted.handle)
        .send_slice(b"pong")
        .unwrap();
    settle(
        millis(80),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    let n = sa.get_mut::<tcp::Socket>(c).recv_slice(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"pong");
    settle(
        millis(100),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );

    // 3. Completing ACK carrying piggybacked data + trailing FIN segment in the
    // same ingress batch delivers all data and transitions Established -> CloseWait.
    let syn_pkt = build_tcp_ip(
        LOCAL_V4.into(),
        PEER_V4.into(),
        TcpRepr {
            src_port: 46_001,
            dst_port: 8080,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(10_000),
            ack_number: None,
            window_len: 8192,
            window_scale: None,
            max_seg_size: Some(1460),
            sack_permitted: true,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        },
    );
    db.push_rx(syn_pkt);
    ib.poll(secs(1), &mut db, &mut sb);
    let synack = db.drain_tx();
    assert_eq!(synack.len(), 1);
    let (_, sa_repr) = parse_tcp_ip(&synack[0]);
    assert_eq!(sa_repr.control, TcpControl::Syn);
    let server_isn = sa_repr.seq_number;

    // Push completing ACK with payload AND trailing data+FIN in one batch.
    db.push_rx(build_tcp_ip(
        LOCAL_V4.into(),
        PEER_V4.into(),
        TcpRepr {
            src_port: 46_001,
            dst_port: 8080,
            control: TcpControl::None,
            seq_number: TcpSeqNumber(10_001),
            ack_number: Some(server_isn + 1),
            window_len: 8192,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: b"hello-",
        },
    ));
    db.push_rx(build_tcp_ip(
        LOCAL_V4.into(),
        PEER_V4.into(),
        TcpRepr {
            src_port: 46_001,
            dst_port: 8080,
            control: TcpControl::Fin,
            seq_number: TcpSeqNumber(10_007),
            ack_number: Some(server_isn + 1),
            window_len: 8192,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: b"world",
        },
    ));
    ib.poll(millis(1020), &mut db, &mut sb);
    let acc2 = ib.pop_tcp_accepted().unwrap();
    assert_eq!(
        sb.get::<tcp::Socket>(acc2.handle).state(),
        tcp::State::CloseWait
    );
    let n = sb
        .get_mut::<tcp::Socket>(acc2.handle)
        .recv_slice(&mut buf)
        .unwrap();
    assert_eq!(&buf[..n], b"hello-world");
    // Flush acc2's delayed ACK before testing bare FIN silence on port 8080.
    ib.poll(millis(1040), &mut db, &mut sb);
    assert_eq!(db.drain_tx().len(), 1);

    // 4. Bare FIN probe on listening port is swallowed silently; unmatched ACK gets RST.
    db.push_rx(build_tcp_ip(
        LOCAL_V4.into(),
        PEER_V4.into(),
        TcpRepr {
            src_port: 46_002,
            dst_port: 8080,
            control: TcpControl::Fin,
            seq_number: TcpSeqNumber(1),
            ack_number: None,
            window_len: 8192,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        },
    ));
    ib.poll(secs(2), &mut db, &mut sb);
    assert!(db.drain_tx().is_empty());

    db.push_rx(build_tcp_ip(
        LOCAL_V4.into(),
        PEER_V4.into(),
        TcpRepr {
            src_port: 46_003,
            dst_port: 8080,
            control: TcpControl::None,
            seq_number: TcpSeqNumber(55),
            ack_number: Some(TcpSeqNumber(99)),
            window_len: 8192,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        },
    ));
    ib.poll(secs(2), &mut db, &mut sb);
    let rsts = db.drain_tx();
    assert_eq!(rsts.len(), 1);
    assert_eq!(parse_tcp_ip(&rsts[0]).1.control, TcpControl::Rst);

    // 5. Unregistering endpoint purges pending SynRequests for that endpoint only.
    db.push_rx(build_tcp_ip(
        LOCAL_V4.into(),
        PEER_V4.into(),
        TcpRepr {
            src_port: 46_004,
            dst_port: 8080,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(20_000),
            ack_number: None,
            window_len: 8192,
            window_scale: None,
            max_seg_size: Some(1460),
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        },
    ));
    ib.poll(secs(3), &mut db, &mut sb);
    assert_eq!(ib.tcp_half_open_len(), 1);
    assert!(ib.tcp_unlisten_endpoint((PEER_V4, 8080)));
    assert_eq!(ib.tcp_half_open_len(), 0);
    // Wildcard listener 10 still owns port 8080 until unregistered.
    assert!(ib.has_listen_local_port(8080));
    assert!(ib.tcp_unlisten(10));
    assert!(!ib.has_listen_local_port(8080));
}

#[test]
fn listen_table_syn_request_retransmit_expiry_and_rfc5961() {
    static LT_CLOCK: AtomicU32 = AtomicU32::new(1000);
    LT_CLOCK.store(1000, Ordering::Relaxed);

    let mut dev = TestDevice::new(Medium::Ip);
    let mut iface = make_iface(
        &mut dev,
        HardwareAddress::Ip,
        &[IpCidr::new(LOCAL_V4.into(), 24)],
        secs(0),
        |cfg| {
            cfg.tcp_isn_key = [3; 16];
            cfg.tcp_rst_rate_limit = 1;
        },
    );
    iface.set_tsval_generator(Some(|| LT_CLOCK.load(Ordering::Relaxed)));
    let mut sockets = SocketSet::new();
    iface
        .tcp_listen(1, 8080, TcpListenConfig::new(131_072, 131_072))
        .unwrap();

    // 1. Initial SYN while TX is exhausted queues pending_initial SYN|ACK:
    // poll_at is Now (0), poll_maintenance_at is 15s expiry.
    let syn = build_tcp_ip(
        PEER_V4.into(),
        LOCAL_V4.into(),
        TcpRepr {
            src_port: 47_000,
            dst_port: 8080,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(5000),
            ack_number: None,
            window_len: 4096,
            window_scale: Some(2),
            max_seg_size: Some(1460),
            sack_permitted: true,
            sack_ranges: [None, None, None],
            timestamp: Some(TcpTimestampRepr::new(0, 0)),
            payload: &[],
        },
    );
    dev.tx_capacity = Some(0);
    dev.push_rx(syn.clone());
    iface.poll(secs(0), &mut dev, &mut sockets);
    assert_eq!(iface.tcp_half_open_len(), 1);
    assert_eq!(iface.take_tcp_half_open_total(), 1);
    assert!(dev.drain_tx().is_empty());
    assert_eq!(
        iface.poll_at(secs(0), &sockets),
        Some(Instant::from_millis(0))
    );
    assert_eq!(iface.poll_maintenance_at(secs(0), &sockets), Some(secs(15)));

    // Active open colliding with a live SynRequest tuple is refused.
    let collide = sockets.add(99, tcp_sock(1024, 1024));
    assert_eq!(
        sockets.tcp_connect(
            collide,
            iface.context(),
            (PEER_V4, 47_000),
            (LOCAL_V4, 8080)
        ),
        Err(tcp::ConnectError::Unaddressable)
    );
    let _ = sockets.remove(collide);

    // Reopen TX with a duplicate SYN arriving in the same poll(): clears
    // pending_initial so exactly 1 SYN|ACK is emitted (no double-send), and
    // back-to-back duplicate SYNs within 1s are rate-limited to 1 reply.
    dev.tx_capacity = None;
    dev.push_rx(syn.clone());
    dev.push_rx(syn);
    iface.poll(secs(0), &mut dev, &mut sockets);
    assert_eq!(iface.take_tcp_half_open_total(), 0);
    let tx0 = dev.drain_tx();
    assert_eq!(tx0.len(), 1);
    let (_, synack) = parse_tcp_ip(&tx0[0]);
    assert_eq!(synack.control, TcpControl::Syn);
    assert_eq!(synack.ack_number, Some(TcpSeqNumber(5001)));
    assert_eq!(synack.timestamp.unwrap().tsecr, 0);
    assert_eq!(iface.poll_at(secs(0), &sockets), Some(secs(1)));

    // Retransmit fires at 1s (backoff 1<<2 = 4s -> secs(5)), then expires at 15s under TX stall.
    iface.poll(secs(1), &mut dev, &mut sockets);
    assert_eq!(dev.drain_tx().len(), 1);
    assert_eq!(iface.poll_at(secs(1), &sockets), Some(secs(5)));

    dev.tx_capacity = Some(0);
    assert_eq!(iface.poll_maintenance_at(secs(1), &sockets), Some(secs(15)));
    iface.poll(secs(15), &mut dev, &mut sockets);
    assert_eq!(iface.tcp_half_open_len(), 0);
    assert_eq!(iface.poll_at(secs(15), &sockets), None);
    assert_eq!(iface.poll_maintenance_at(secs(15), &sockets), None);
    dev.tx_capacity = None;

    // 2. RFC 5961 + PAWS + scaled challenge-ACK window on SynRequest:
    dev.push_rx(build_tcp_ip(
        PEER_V4.into(),
        LOCAL_V4.into(),
        TcpRepr {
            src_port: 47_001,
            dst_port: 8080,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(8000),
            ack_number: None,
            window_len: 4096,
            window_scale: Some(2),
            max_seg_size: Some(1460),
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: Some(TcpTimestampRepr::new(500, 0)),
            payload: &[],
        },
    ));
    iface.poll(secs(20), &mut dev, &mut sockets);
    let sa2_tx = dev.drain_tx();
    let (_, sa2) = parse_tcp_ip(&sa2_tx[0]);
    let iss = sa2.seq_number;
    assert_eq!(sa2.window_scale, Some(2));

    // Wrong ACK -> RST routed through tcp_rst_limiter; second within 1s suppressed.
    let wrong_ack = build_tcp_ip(
        PEER_V4.into(),
        LOCAL_V4.into(),
        TcpRepr {
            src_port: 47_001,
            dst_port: 8080,
            control: TcpControl::None,
            seq_number: TcpSeqNumber(8001),
            ack_number: Some(iss + 99),
            window_len: 4096,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: Some(TcpTimestampRepr::new(505, 1000)),
            payload: &[],
        },
    );
    dev.push_rx(wrong_ack.clone());
    dev.push_rx(wrong_ack);
    iface.poll(secs(20), &mut dev, &mut sockets);
    let wrong_ack_tx = dev.drain_tx();
    assert_eq!(wrong_ack_tx.len(), 1);
    assert_eq!(parse_tcp_ip(&wrong_ack_tx[0]).1.control, TcpControl::Rst);
    assert_eq!(iface.take_tcp_rst_suppressed(), 1);
    assert_eq!(iface.tcp_half_open_len(), 1);

    // Stale PAWS TSval -> rate-limited challenge ACK carrying scaled window (65535 >> 2 = 16383).
    let stale = build_tcp_ip(
        PEER_V4.into(),
        LOCAL_V4.into(),
        TcpRepr {
            src_port: 47_001,
            dst_port: 8080,
            control: TcpControl::None,
            seq_number: TcpSeqNumber(8001),
            ack_number: Some(iss + 1),
            window_len: 4096,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: Some(TcpTimestampRepr::new(400, 1000)),
            payload: &[],
        },
    );
    dev.push_rx(stale.clone());
    dev.push_rx(stale);
    iface.poll(secs(20), &mut dev, &mut sockets);
    let paws_tx = dev.drain_tx();
    assert_eq!(paws_tx.len(), 1);
    let (_, paws_ack) = parse_tcp_ip(&paws_tx[0]);
    assert_eq!(paws_ack.control, TcpControl::None);
    assert_eq!(paws_ack.window_len, 16_384 >> 2);
    assert_eq!(iface.tcp_half_open_len(), 1);
    assert!(!iface.has_tcp_accepted());

    // Out-of-window RST -> silent drop; in-window non-exact RST -> challenge ACK; exact RCV.NXT RST -> deletes.
    let make_rst = |seq: TcpSeqNumber| {
        build_tcp_ip(
            PEER_V4.into(),
            LOCAL_V4.into(),
            TcpRepr {
                src_port: 47_001,
                dst_port: 8080,
                control: TcpControl::Rst,
                seq_number: seq,
                ack_number: None,
                window_len: 0,
                window_scale: None,
                max_seg_size: None,
                sack_permitted: false,
                sack_ranges: [None, None, None],
                timestamp: None,
                payload: &[],
            },
        )
    };
    dev.push_rx(make_rst(TcpSeqNumber(7990)));
    iface.poll(millis(20_500), &mut dev, &mut sockets);
    assert!(dev.drain_tx().is_empty());
    assert_eq!(iface.tcp_half_open_len(), 1);

    // Advance past 1s SYN|ACK retry at secs(21) so the in-window RST below is isolated.
    iface.poll(secs(21), &mut dev, &mut sockets);
    assert_eq!(dev.drain_tx().len(), 1);

    dev.push_rx(make_rst(TcpSeqNumber(8005)));
    iface.poll(millis(21_500), &mut dev, &mut sockets);
    let chall_tx = dev.drain_tx();
    assert_eq!(chall_tx.len(), 1);
    assert_eq!(parse_tcp_ip(&chall_tx[0]).1.control, TcpControl::None);
    assert_eq!(iface.tcp_half_open_len(), 1);

    dev.push_rx(make_rst(TcpSeqNumber(8001)));
    iface.poll(millis(21_600), &mut dev, &mut sockets);
    assert!(dev.drain_tx().is_empty());
    assert_eq!(iface.tcp_half_open_len(), 0);
}

#[test]
fn listen_table_syn_cookie_overflow_client_isn_binding_and_monotonic_tsval() {
    // Low 6 bits of ts_now = 5, while wscale=5 + sack=true encodes low6 = (5<<2)|2 = 22 > 5,
    // exercising downward rounding so cookie_tsval <= ts_now in mod-2^32 order.
    static COOKIE_CLOCK: AtomicU32 = AtomicU32::new((100 << 6) + 5);
    COOKIE_CLOCK.store((100 << 6) + 5, Ordering::Relaxed);

    let mut dev = TestDevice::new(Medium::Ip);
    let mut iface = make_iface(
        &mut dev,
        HardwareAddress::Ip,
        &[IpCidr::new(LOCAL_V4.into(), 24)],
        secs(0),
        |cfg| {
            cfg.tcp_cookie_key = [0x42; 16];
            cfg.tcp_max_half_open_per_listener = 2;
            cfg.tcp_max_half_open_global = 3;
            cfg.tcp_cookie_rate_limit = 4;
        },
    );
    iface.set_tsval_generator(Some(|| COOKIE_CLOCK.load(Ordering::Relaxed)));
    let mut sockets = SocketSet::new();
    let cfg = TcpListenConfig::new(131_072, 131_072);
    iface.tcp_listen(7, (LOCAL_V4, 8080), cfg).unwrap();

    // Fill the per-listener cap (2 half-open SynRequests).
    for i in 0u16..2 {
        dev.push_rx(build_tcp_ip(
            PEER_V4.into(),
            LOCAL_V4.into(),
            TcpRepr {
                src_port: 48_000 + i,
                dst_port: 8080,
                control: TcpControl::Syn,
                seq_number: TcpSeqNumber(1000 + i as i32),
                ack_number: None,
                window_len: 4096,
                window_scale: Some(5),
                max_seg_size: Some(1460),
                sack_permitted: true,
                sack_ranges: [None, None, None],
                timestamp: Some(TcpTimestampRepr::new(9000, 0)),
                payload: &[],
            },
        ));
    }
    iface.poll(secs(1), &mut dev, &mut sockets);
    assert_eq!(iface.tcp_half_open_len(), 2);
    assert_eq!(iface.take_tcp_syn_cookies_sent(), 0);
    let _ = dev.drain_tx();

    // 3rd SYN overflows into SYN cookies.
    let ts_mint = COOKIE_CLOCK.load(Ordering::Relaxed);
    dev.push_rx(build_tcp_ip(
        PEER_V4.into(),
        LOCAL_V4.into(),
        TcpRepr {
            src_port: 48_002,
            dst_port: 8080,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(55_000),
            ack_number: None,
            window_len: 4096,
            window_scale: Some(5),
            max_seg_size: Some(1460),
            sack_permitted: true,
            sack_ranges: [None, None, None],
            timestamp: Some(TcpTimestampRepr::new(9100, 0)),
            payload: &[],
        },
    ));
    iface.poll(secs(1), &mut dev, &mut sockets);
    assert_eq!(iface.tcp_half_open_len(), 2);
    assert_eq!(iface.take_tcp_syn_cookies_sent(), 1);
    let tx = dev.drain_tx();
    assert_eq!(tx.len(), 1);
    let (_, cookie_sa) = parse_tcp_ip(&tx[0]);
    assert_eq!(cookie_sa.control, TcpControl::Syn);
    let cookie_isn = cookie_sa.seq_number;
    let cookie_tsval = cookie_sa.timestamp.unwrap().tsval;
    // Monotonic TSval: packed TSval must never be ahead of ts_mint.
    assert!(
        (ts_mint.wrapping_sub(cookie_tsval) as i32) >= 0,
        "packed TSval {cookie_tsval} stepped ahead of ts_mint {ts_mint}"
    );
    assert!(ts_mint.wrapping_sub(cookie_tsval) <= 63);

    // Client-ISN binding: shifted seq_number with the same cookie_isn + 1 MUST fail.
    dev.push_rx(build_tcp_ip(
        PEER_V4.into(),
        LOCAL_V4.into(),
        TcpRepr {
            src_port: 48_002,
            dst_port: 8080,
            control: TcpControl::None,
            seq_number: TcpSeqNumber(55_002),
            ack_number: Some(cookie_isn + 1),
            window_len: 4096,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: Some(TcpTimestampRepr::new(9105, cookie_tsval)),
            payload: &[],
        },
    ));
    iface.poll(secs(1), &mut dev, &mut sockets);
    assert_eq!(iface.take_tcp_syn_cookies_rejected(), 1);
    assert!(!iface.has_tcp_accepted());
    assert_eq!(parse_tcp_ip(&dev.drain_tx()[0]).1.control, TcpControl::Rst);

    // Future tsecr (ts_mint + 2) MUST be rejected.
    dev.push_rx(build_tcp_ip(
        PEER_V4.into(),
        LOCAL_V4.into(),
        TcpRepr {
            src_port: 48_002,
            dst_port: 8080,
            control: TcpControl::None,
            seq_number: TcpSeqNumber(55_001),
            ack_number: Some(cookie_isn + 1),
            window_len: 4096,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: Some(TcpTimestampRepr::new(9105, ts_mint + 2)),
            payload: &[],
        },
    ));
    iface.poll(secs(1), &mut dev, &mut sockets);
    assert_eq!(iface.take_tcp_syn_cookies_rejected(), 1);
    assert!(!iface.has_tcp_accepted());
    let _ = dev.drain_tx();

    // Valid completing ACK (with piggybacked payload!) at exact ts_mint promotes directly.
    dev.push_rx(build_tcp_ip(
        PEER_V4.into(),
        LOCAL_V4.into(),
        TcpRepr {
            src_port: 48_002,
            dst_port: 8080,
            control: TcpControl::None,
            seq_number: TcpSeqNumber(55_001),
            ack_number: Some(cookie_isn + 1),
            window_len: 4096,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: Some(TcpTimestampRepr::new(9110, cookie_tsval)),
            payload: b"cookie-data",
        },
    ));
    iface.poll(secs(1), &mut dev, &mut sockets);
    assert_eq!(iface.take_tcp_syn_cookies_accepted(), 1);
    // Restored 128 KiB ring immediately advertises scaled window update with monotonic TSval.
    for frame in dev.drain_tx() {
        let (_, seg) = parse_tcp_ip(&frame);
        let ts = seg.timestamp.unwrap().tsval;
        assert!((ts.wrapping_sub(cookie_tsval) as i32) >= 0);
    }
    let acc = iface.pop_tcp_accepted().unwrap();
    assert_eq!(acc.listener_id, 7);
    let sock = sockets.get_mut::<tcp::Socket>(acc.handle);
    assert_eq!(sock.state(), tcp::State::Established);
    let mut buf = [0u8; 32];
    let n = sock.recv_slice(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"cookie-data");

    // Subsequent segment emitted by restored socket has TSval >= cookie_tsval (monotonic).
    sock.send_slice(b"reply").unwrap();
    iface.poll(secs(1), &mut dev, &mut sockets);
    let tx_after = dev.drain_tx();
    assert_eq!(tx_after.len(), 1);
    let (_, seg_after) = parse_tcp_ip(&tx_after[0]);
    assert_eq!(seg_after.payload, b"reply");
    let ts_after = seg_after.timestamp.unwrap().tsval;
    assert!(
        (ts_after.wrapping_sub(cookie_tsval) as i32) >= 0,
        "subsequent TSval {ts_after} stepped behind cookie TSval {cookie_tsval}"
    );
}

#[test]
fn passive_batch_floors_rings_until_admission_and_bounds_promotions() {
    static BATCH_CLOCK: AtomicU32 = AtomicU32::new(10_000);
    BATCH_CLOCK.store(10_000, Ordering::Relaxed);

    let mut dev = TestDevice::new(Medium::Ip);
    let mut iface = make_iface(
        &mut dev,
        HardwareAddress::Ip,
        &[IpCidr::new(LOCAL_V4.into(), 24)],
        secs(0),
        |cfg| {
            cfg.tcp_isn_key = [0x11; 16];
            cfg.tcp_cookie_key = [0x22; 16];
            cfg.tcp_max_half_open_global = 1;
            cfg.tcp_max_half_open_per_listener = 1;
        },
    );
    iface.set_tsval_generator(Some(|| BATCH_CLOCK.load(Ordering::Relaxed)));
    let mut sockets = SocketSet::new();
    iface
        .tcp_listen(1, (LOCAL_V4, 8080), TcpListenConfig::new(131_072, 131_072))
        .unwrap();

    let seg = |src_port, control, seq, ack, wscale, ts: Option<(u32, u32)>, payload| {
        build_tcp_ip(
            PEER_V4.into(),
            LOCAL_V4.into(),
            TcpRepr {
                src_port,
                dst_port: 8080,
                control,
                seq_number: seq,
                ack_number: ack,
                window_len: 16_384,
                window_scale: wscale,
                max_seg_size: (control == TcpControl::Syn).then_some(1460),
                sack_permitted: control == TcpControl::Syn,
                sack_ranges: [None, None, None],
                timestamp: ts.map(|(v, e)| TcpTimestampRepr::new(v, e)),
                payload,
            },
        )
    };

    // 33 SYNs in one batch: 1 tracked SynRequest + 32 stateless SYN cookies.
    for i in 0u16..33 {
        let seq = TcpSeqNumber(10_000 + i as i32 * 100);
        let ts = Some((5000 + u32::from(i), 0));
        dev.push_rx(seg(
            50_000 + i,
            TcpControl::Syn,
            seq,
            None,
            Some(7),
            ts,
            &[],
        ));
    }
    iface.poll(secs(0), &mut dev, &mut sockets);
    assert_eq!(iface.tcp_half_open_len(), 1);
    assert_eq!(iface.take_tcp_syn_cookies_sent(), 32);
    assert_eq!(sockets.iter().count(), 0);
    let synacks = dev.drain_tx();
    assert_eq!(synacks.len(), 33);

    // Every SYN|ACK advertises the 16 KiB floor window with the 128 KiB scale (shift 2).
    for (i, frame) in synacks.iter().enumerate() {
        let (_, sa) = parse_tcp_ip(frame);
        assert_eq!(
            (sa.control, sa.dst_port, sa.window_len, sa.window_scale),
            (TcpControl::Syn, 50_000 + i as u16, 16_384, Some(2))
        );
        let tsecr = sa.timestamp.unwrap().tsval;
        let (c_seq, s_ack) = (sa.ack_number.unwrap(), Some(sa.seq_number + 1));
        let payload: &[u8] = if i < 2 { b"ack-payload-" } else { b"" };
        dev.push_rx(seg(
            sa.dst_port,
            TcpControl::None,
            c_seq,
            s_ack,
            None,
            Some((6000 + i as u32, tsecr)),
            payload,
        ));
        if i < 2 {
            dev.push_rx(seg(
                sa.dst_port,
                TcpControl::Psh,
                c_seq + payload.len(),
                s_ack,
                None,
                Some((6100 + i as u32, tsecr)),
                b"trailing-seg",
            ));
        }
    }

    BATCH_CLOCK.store(10_010, Ordering::Relaxed);
    iface.poll(millis(10), &mut dev, &mut sockets);
    assert_eq!(iface.tcp_half_open_len(), 0);
    assert_eq!(iface.take_tcp_syn_cookies_accepted(), 31);
    assert_eq!(iface.take_tcp_accept_overflow(), 1);
    assert_eq!(iface.take_tcp_passive_alloc_failed(), 0);
    assert_eq!(iface.take_tcp_cookie_restores_dropped(), 0);
    assert_eq!(sockets.iter().count(), 32);
    assert!(dev.drain_tx().iter().any(|frame| {
        let (_, s) = parse_tcp_ip(frame);
        s.dst_port == 50_032 && s.control == TcpControl::Rst
    }));

    // All 32 unpopped sockets hold 16 KiB RX + 0 B TX = 512 KiB aggregate (not 8 MiB).
    let caps = |s: &tcp::Socket| (s.recv_capacity(), s.send_capacity());
    let eff_caps = |s: &tcp::Socket| (s.effective_recv_capacity(), s.effective_send_capacity());
    let total_alloc: usize = sockets
        .iter()
        .map(|(_, s)| {
            let moto_netstack::socket::Socket::Tcp(sock) = s else {
                panic!("expected TCP socket");
            };
            assert_eq!(caps(sock), (16_384, 0));
            assert_eq!(eff_caps(sock), (131_072, 131_072));
            sock.recv_capacity() + sock.send_capacity()
        })
        .sum();
    assert_eq!(total_alloc, 32 * 16_384);

    let accepted: Vec<_> = core::iter::from_fn(|| iface.pop_tcp_accepted()).collect();
    assert_eq!(accepted.len(), 32);

    for acc in &accepted[..2] {
        let sock = sockets.get_mut::<tcp::Socket>(acc.handle);
        assert!(sock.admit_accepted_rings());
        assert_eq!(caps(sock), (16_384, 131_072));
        let mut buf = [0u8; 64];
        let n = sock.recv_slice(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"ack-payload-trailing-seg");
        assert_eq!(sock.recv_capacity(), 131_072);
    }
    let sock2 = sockets.get_mut::<tcp::Socket>(accepted[2].handle);
    assert_eq!(sock2.send_capacity(), 0);
    #[cfg(feature = "async")]
    let (tx_hits, tx_waker) = {
        let (hits, waker) = CountWaker::pair();
        sock2.register_send_waker(&waker);
        assert_eq!(hits.count(), 0);
        (hits, waker)
    };
    assert!(sock2.admit_accepted_rings());
    assert_eq!(caps(sock2), (131_072, 131_072));
    #[cfg(feature = "async")]
    {
        assert_eq!(tx_hits.count(), 1);
        sock2.register_send_waker(&tx_waker);
        assert!(sock2.admit_accepted_rings());
        assert_eq!(tx_hits.count(), 1);
        sock2.grow_tx_capacity(262_144);
        assert_eq!(tx_hits.count(), 2);
    }

    let sock3 = sockets.get_mut::<tcp::Socket>(accepted[3].handle);
    assert!(sock3.can_send());
    assert_eq!(sock3.send_slice(b"direct-tx"), Ok(9));
    assert_eq!(sock3.send_capacity(), 131_072);

    BATCH_CLOCK.store(10_030, Ordering::Relaxed);
    iface.poll(millis(30), &mut dev, &mut sockets);
    let post_admit_tx = dev.drain_tx();
    for port in [50_000u16, 50_001, 50_002, 50_003] {
        assert!(post_admit_tx.iter().any(|frame| {
            let (_, s) = parse_tcp_ip(frame);
            s.dst_port == port && s.window_len == (131_072 >> 2) as u16
        }));
    }
    assert_eq!(
        caps(sockets.get::<tcp::Socket>(accepted[3].handle)),
        (131_072, 131_072)
    );
    for acc in &accepted[4..] {
        assert_eq!(caps(sockets.get::<tcp::Socket>(acc.handle)), (16_384, 0));
    }

    // Dynamic budget 0 under TX exhaustion removes SynRequest and queues RST in RstOutbox.
    dev.push_rx(seg(
        50_099,
        TcpControl::Syn,
        TcpSeqNumber(90_000),
        None,
        Some(2),
        None,
        &[],
    ));
    iface.poll(secs(1), &mut dev, &mut sockets);
    assert_eq!(iface.tcp_half_open_len(), 1);
    let sa99_seq = parse_tcp_ip(&dev.drain_tx()[0]).1.seq_number;

    iface.set_tcp_accept_budget_global(0);
    dev.tx_capacity = Some(0);
    let ack99 = Some(sa99_seq + 1);
    dev.push_rx(seg(
        50_099,
        TcpControl::None,
        TcpSeqNumber(90_001),
        ack99,
        None,
        None,
        &[],
    ));
    iface.poll(millis(1010), &mut dev, &mut sockets);
    assert_eq!(iface.tcp_half_open_len(), 0);
    assert_eq!(iface.take_tcp_accept_overflow(), 1);
    assert_eq!(sockets.iter().count(), 32);
    assert!(dev.drain_tx().is_empty());
    assert_eq!(
        iface.poll_at(millis(1010), &sockets),
        Some(Instant::from_millis(0))
    );

    dev.tx_capacity = None;
    iface.poll(millis(1010), &mut dev, &mut sockets);
    let rst_tx = dev.drain_tx_captured();
    assert_eq!(rst_tx.len(), 1);
    assert!(rst_tx[0].meta.tcp_reset);
    let (_, rst99) = parse_tcp_ip(&rst_tx[0].bytes);
    assert_eq!((rst99.dst_port, rst99.control), (50_099, TcpControl::Rst));

    // OOM during passive admission returns false with 0 B TX and allows floor recovery.
    let sock4 = sockets.get_mut::<tcp::Socket>(accepted[4].handle);
    assert!(sock4.is_passive_unadmitted());
    sock4.grow_tx_capacity(usize::MAX);
    assert!(sock4.is_passive_unadmitted());
    assert_eq!(caps(sock4), (16_384, 0));
    assert!(!sock4.admit_accepted_rings());
    assert!(!sock4.is_passive_unadmitted());
    assert_eq!(caps(sock4), (131_072, 0));
    sock4.grow_tx_capacity(16_384);
    assert_eq!(caps(sock4), (131_072, 16_384));

    // Local write-close before passive admission grows RX without allocating TX.
    assert!(
        sockets
            .get::<tcp::Socket>(accepted[5].handle)
            .is_passive_unadmitted()
    );
    sockets.tcp_close(accepted[5].handle);
    let sock5 = sockets.get_mut::<tcp::Socket>(accepted[5].handle);
    assert!(sock5.is_passive_unadmitted());
    assert!(sock5.admit_accepted_rings());
    assert!(!sock5.is_passive_unadmitted());
    assert_eq!(caps(sock5), (131_072, 0));
    assert_eq!(eff_caps(sock5), (131_072, 131_072));
    for acc in &accepted[6..] {
        let sock = sockets.get::<tcp::Socket>(acc.handle);
        assert!(sock.is_passive_unadmitted());
        assert_eq!(caps(sock), (16_384, 0));
    }
}

#[test]
fn listen_table_cached_deadlines_across_staggered_lifecycle() {
    let mut dev = TestDevice::new(Medium::Ip);
    let mut iface = make_iface(
        &mut dev,
        HardwareAddress::Ip,
        &[IpCidr::new(LOCAL_V4.into(), 24)],
        secs(0),
        |cfg| cfg.tcp_isn_key = [9; 16],
    );
    let mut sockets = SocketSet::new();
    let cfg = TcpListenConfig::new(16_384, 16_384);
    iface.tcp_listen(1, (LOCAL_V4, 8081), cfg).unwrap();
    iface.tcp_listen(2, (LOCAL_V4, 8082), cfg).unwrap();
    iface.tcp_listen(3, 8083, cfg).unwrap();
    assert_eq!(iface.poll_at(secs(0), &sockets), None);
    assert_eq!(iface.poll_maintenance_at(secs(0), &sockets), None);

    let seg = |src_port, dst_port, control, seq, ack| {
        build_tcp_ip(
            PEER_V4.into(),
            LOCAL_V4.into(),
            TcpRepr {
                src_port,
                dst_port,
                control,
                seq_number: seq,
                ack_number: ack,
                window_len: 8192,
                window_scale: None,
                max_seg_size: (control == TcpControl::Syn).then_some(1460),
                sack_permitted: false,
                sack_ranges: [None, None, None],
                timestamp: None,
                payload: &[],
            },
        )
    };

    // Staggered insertions: #1 at 100ms (8081), #2 at 300ms (8082).
    dev.push_rx(seg(41_001, 8081, TcpControl::Syn, TcpSeqNumber(1000), None));
    iface.poll(millis(100), &mut dev, &mut sockets);
    let iss1 = parse_tcp_ip(&dev.drain_tx()[0]).1.seq_number;
    assert_eq!(iface.poll_at(millis(100), &sockets), Some(millis(1100)));
    assert_eq!(
        iface.poll_maintenance_at(millis(100), &sockets),
        Some(millis(15_100))
    );

    dev.push_rx(seg(41_002, 8082, TcpControl::Syn, TcpSeqNumber(2000), None));
    iface.poll(millis(300), &mut dev, &mut sockets);
    assert_eq!(dev.drain_tx().len(), 1);
    assert_eq!(iface.poll_at(millis(300), &sockets), Some(millis(1100)));
    assert_eq!(
        iface.poll_maintenance_at(millis(300), &sockets),
        Some(millis(15_100))
    );

    // #3 at 500ms under TX exhaustion preempts next_retransmit_at (Now) while keeping #1's expiry.
    dev.tx_capacity = Some(0);
    dev.push_rx(seg(41_003, 8083, TcpControl::Syn, TcpSeqNumber(3000), None));
    iface.poll(millis(500), &mut dev, &mut sockets);
    assert_eq!(
        iface.poll_at(millis(500), &sockets),
        Some(Instant::from_millis(0))
    );
    assert_eq!(
        iface.poll_maintenance_at(millis(500), &sockets),
        Some(millis(15_100))
    );
    dev.tx_capacity = None;
    iface.poll(millis(500), &mut dev, &mut sockets);
    assert_eq!(dev.drain_tx().len(), 1);
    assert_eq!(iface.poll_at(millis(500), &sockets), Some(millis(1100)));

    // #4 inserted at 700ms, aborted via exact RST at 750ms (non-earliest removal), re-inserted at 800ms.
    dev.push_rx(seg(41_004, 8083, TcpControl::Syn, TcpSeqNumber(4000), None));
    iface.poll(millis(700), &mut dev, &mut sockets);
    assert_eq!(dev.drain_tx().len(), 1);
    dev.push_rx(seg(41_004, 8083, TcpControl::Rst, TcpSeqNumber(4001), None));
    iface.poll(millis(750), &mut dev, &mut sockets);
    assert_eq!(iface.tcp_half_open_len(), 3);
    assert_eq!(iface.poll_at(millis(750), &sockets), Some(millis(1100)));
    dev.push_rx(seg(41_004, 8083, TcpControl::Syn, TcpSeqNumber(4500), None));
    iface.poll(millis(800), &mut dev, &mut sockets);
    assert_eq!(dev.drain_tx().len(), 1);
    assert_eq!(iface.tcp_half_open_len(), 4);

    // Promote earliest (#1) at 850ms -> deadlines advance to #2 (1300ms / 15_300ms).
    dev.push_rx(seg(
        41_001,
        8081,
        TcpControl::None,
        TcpSeqNumber(1001),
        Some(iss1 + 1),
    ));
    iface.poll(millis(850), &mut dev, &mut sockets);
    let promoted = iface.pop_tcp_accepted().unwrap().handle;
    let _ = sockets.remove(promoted);
    assert_eq!(iface.tcp_half_open_len(), 3);
    assert_eq!(iface.poll_at(millis(850), &sockets), Some(millis(1300)));
    assert_eq!(
        iface.poll_maintenance_at(millis(850), &sockets),
        Some(millis(15_300))
    );

    // Unlisten endpoint 8082 removes next earliest (#2) -> deadlines advance to #3 (1500ms / 15_500ms).
    assert!(iface.tcp_unlisten_endpoint((LOCAL_V4, 8082)));
    assert_eq!(iface.tcp_half_open_len(), 2);
    assert_eq!(iface.poll_at(millis(850), &sockets), Some(millis(1500)));
    assert_eq!(
        iface.poll_maintenance_at(millis(850), &sockets),
        Some(millis(15_500))
    );

    // Advance #3 and #4 retransmissions: #4 owns next_retransmit_at (1800ms) while #3 owns next_expires_at (15_500ms).
    for (at, next_wake) in [
        (millis(1500), millis(1800)),
        (millis(1800), millis(3500)),
        (millis(3500), millis(3800)),
        (millis(3800), millis(7500)),
        (millis(7500), millis(7800)),
        (millis(7800), millis(15_500)),
    ] {
        iface.poll(at, &mut dev, &mut sockets);
        assert_eq!(dev.drain_tx().len(), 1);
        assert_eq!(iface.poll_at(at, &sockets), Some(next_wake));
        assert_eq!(
            iface.poll_maintenance_at(at, &sockets),
            Some(millis(15_500))
        );
    }

    // Staggered expiry: #3 expires at 15_500ms leaving #4 (15_800ms), then #4 expires to empty.
    iface.poll(millis(15_500), &mut dev, &mut sockets);
    assert!(dev.drain_tx().is_empty());
    assert_eq!(iface.tcp_half_open_len(), 1);
    assert_eq!(
        iface.poll_at(millis(15_500), &sockets),
        Some(millis(15_800))
    );
    assert_eq!(
        iface.poll_maintenance_at(millis(15_500), &sockets),
        Some(millis(15_800))
    );

    iface.poll(millis(15_800), &mut dev, &mut sockets);
    assert_eq!(iface.tcp_half_open_len(), 0);
    assert_eq!(iface.poll_at(millis(15_800), &sockets), None);
    assert_eq!(iface.poll_maintenance_at(millis(15_800), &sockets), None);

    // Unregistering listener purges active requests and clears cached deadlines.
    dev.push_rx(seg(41_005, 8081, TcpControl::Syn, TcpSeqNumber(5000), None));
    iface.poll(secs(16), &mut dev, &mut sockets);
    assert_eq!(dev.drain_tx().len(), 1);
    assert_eq!(iface.poll_at(secs(16), &sockets), Some(secs(17)));
    assert!(iface.tcp_unlisten(1));
    assert_eq!(iface.tcp_half_open_len(), 0);
    assert_eq!(iface.poll_at(secs(16), &sockets), None);
    assert_eq!(iface.poll_maintenance_at(secs(16), &sockets), None);
}

#[test]
fn passive_close_last_ack_cumulative_data_and_fin_orphan_and_attached() {
    let (mut ia, mut sa, mut da, mut ib, mut sb, mut db) = ip_pair(
        IpCidr::new(LOCAL_V4.into(), 24),
        IpCidr::new(PEER_V4.into(), 24),
    );
    ib.tcp_listen(1, 8080, TcpListenConfig::new(4096, 4096))
        .unwrap();

    // 1. Orphaned passive close: peer half-closes -> local drains RX and calls
    // tcp_close_orphaned with reply tail -> cumulative ACK of tail + FIN in LAST-ACK.
    let c1 = sa.add(1, tcp_sock(4096, 4096));
    sa.tcp_connect(c1, ia.context(), (PEER_V4, 8080), 47_001)
        .unwrap();
    let s1 = accept_one(
        secs(0),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    sa.get_mut::<tcp::Socket>(c1).send_slice(b"GET /").unwrap();
    sa.tcp_close(c1);
    for t in [millis(10), millis(20)] {
        settle(t, &mut ia, &mut sa, &mut da, &mut ib, &mut sb, &mut db);
    }
    assert_eq!(sa.get::<tcp::Socket>(c1).state(), tcp::State::FinWait2);
    assert_eq!(sb.get::<tcp::Socket>(s1).state(), tcp::State::CloseWait);

    let mut buf = [0u8; 32];
    let n = sb.get_mut::<tcp::Socket>(s1).recv_slice(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"GET /");
    assert!(ib.tcp_close_orphaned(&mut sb, s1, b"200 OK", secs(30)));
    assert_eq!(sb.get::<tcp::Socket>(s1).state(), tcp::State::LastAck);
    assert_eq!(sb.get::<tcp::Socket>(s1).send_queue(), 6);

    settle(
        millis(30),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    assert_eq!(sb.get::<tcp::Socket>(s1).state(), tcp::State::Closed);
    assert!(!sb.get::<tcp::Socket>(s1).reset_received());
    assert_eq!(sb.get::<tcp::Socket>(s1).recv_capacity(), 0);
    assert_eq!(sb.get::<tcp::Socket>(s1).send_capacity(), 0);
    assert_eq!(ib.poll_at(millis(30), &sb), None);
    assert_eq!(ib.poll_maintenance_at(millis(30), &sb), None);

    assert_eq!(sa.get::<tcp::Socket>(c1).state(), tcp::State::TimeWait);
    let n = sa.get_mut::<tcp::Socket>(c1).recv_slice(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"200 OK");
    assert_eq!(
        sa.get_mut::<tcp::Socket>(c1).recv_slice(&mut buf),
        Err(tcp::RecvError::Finished)
    );
    let _ = sa.remove(c1);
    let _ = sb.remove(s1);

    // 2. Attached passive close with keep_alive enabled and unread RX bytes:
    // cumulative ACK of reply + FIN enters Closed with no timers and preserves RX to EOF.
    let c2 = sa.add(2, tcp_sock(4096, 4096));
    sa.tcp_connect(c2, ia.context(), (PEER_V4, 8080), 47_002)
        .unwrap();
    let s2 = accept_one(
        millis(40),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    assert!(sb.get_mut::<tcp::Socket>(s2).admit_accepted_rings());
    sb.get_mut::<tcp::Socket>(s2)
        .set_keep_alive(Some(Duration::from_secs(5)));

    sa.get_mut::<tcp::Socket>(c2)
        .send_slice(b"unread request")
        .unwrap();
    sa.tcp_close(c2);
    for t in [millis(50), millis(60)] {
        settle(t, &mut ia, &mut sa, &mut da, &mut ib, &mut sb, &mut db);
    }
    assert_eq!(sb.get::<tcp::Socket>(s2).state(), tcp::State::CloseWait);
    assert_eq!(sb.get::<tcp::Socket>(s2).recv_queue(), 14);

    sb.get_mut::<tcp::Socket>(s2).send_slice(b"reply").unwrap();
    sb.tcp_close(s2);
    assert_eq!(sb.get::<tcp::Socket>(s2).state(), tcp::State::LastAck);
    settle(
        millis(70),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    assert_eq!(sb.get::<tcp::Socket>(s2).state(), tcp::State::Closed);
    assert!(!sb.get::<tcp::Socket>(s2).reset_received());
    assert_eq!(ib.poll_at(millis(70), &sb), None);
    assert_eq!(ib.poll_maintenance_at(millis(70), &sb), None);

    let n = sb.get_mut::<tcp::Socket>(s2).recv_slice(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"unread request");
    assert_eq!(
        sb.get_mut::<tcp::Socket>(s2).recv_slice(&mut buf),
        Err(tcp::RecvError::Finished)
    );
}

#[test]
fn close_orphaned_tail_probes_zero_window_after_idle_without_spurious_timeout() {
    let (mut ia, mut sa, mut da, mut ib, mut sb, mut db) = ip_pair(
        IpCidr::new(LOCAL_V4.into(), 24),
        IpCidr::new(PEER_V4.into(), 24),
    );
    ib.tcp_listen(1, 8080, TcpListenConfig::new(256, 1024))
        .unwrap();

    let mut client_sock = tcp_sock(1024, 1024);
    client_sock.set_timeout(Some(Duration::from_secs(5)));
    let client = sa.add(1, client_sock);
    sa.tcp_connect(client, ia.context(), (PEER_V4, 8080), 47_010)
        .unwrap();
    let server = accept_one(
        secs(0),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );

    // Fill peer's 256-byte receive window and wait for all 256 bytes to be ACKed (win == 0).
    assert_eq!(
        sa.get_mut::<tcp::Socket>(client).send_slice(&[b'x'; 256]),
        Ok(256)
    );
    for t in [millis(10), millis(30)] {
        settle(t, &mut ia, &mut sa, &mut da, &mut ib, &mut sb, &mut db);
    }
    assert_eq!(sb.get::<tcp::Socket>(server).recv_queue(), 256);
    assert_eq!(sa.get::<tcp::Socket>(client).send_queue(), 0);

    // After a 10s idle pause (> 5s socket timeout), close_orphaned with a 4-byte tail.
    assert!(ia.tcp_close_orphaned(&mut sa, client, b"tail", secs(40)));
    assert_eq!(
        ia.poll_at(secs(10), &sa),
        Some(Instant::ZERO),
        "idle timestamp reset + initial zero-window probe must wake immediately"
    );

    // Polling at t=10s must anchor timeout without aborting and schedule the next ZWP << 40s.
    settle(
        secs(10),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    assert_eq!(sa.get::<tcp::Socket>(client).state(), tcp::State::FinWait1);
    let next_probe = ia.poll_at(secs(10), &sa).unwrap();
    assert!(
        next_probe > secs(10) && next_probe < secs(12),
        "expected ZWP wake well before 40s orphan deadline, got {next_probe:?}"
    );

    // Drain server RX buffer and drop its window-update ACK on the wire.
    let mut drained = [0u8; 256];
    assert_eq!(
        sb.get_mut::<tcp::Socket>(server).recv_slice(&mut drained),
        Ok(256)
    );
    ib.poll(millis(10_010), &mut db, &mut sb);
    assert!(!db.drain_tx().is_empty());
    assert_eq!(ia.poll_at(millis(10_010), &sa), Some(next_probe));

    // Scheduled ZWP recovers from the lost window update and delivers tail + FIN.
    for dt in [0, 20, 40] {
        settle(
            next_probe + Duration::from_millis(dt),
            &mut ia,
            &mut sa,
            &mut da,
            &mut ib,
            &mut sb,
            &mut db,
        );
    }
    assert_eq!(sa.get::<tcp::Socket>(client).state(), tcp::State::FinWait2);
    assert_eq!(sa.get::<tcp::Socket>(client).send_capacity(), 0);
    assert_eq!(sb.get::<tcp::Socket>(server).state(), tcp::State::CloseWait);
    let mut got = [0u8; 16];
    let n = sb
        .get_mut::<tcp::Socket>(server)
        .recv_slice(&mut got)
        .unwrap();
    assert_eq!(&got[..n], b"tail");
    assert_eq!(
        sb.get_mut::<tcp::Socket>(server).recv_slice(&mut got),
        Err(tcp::RecvError::Finished)
    );
}

#[test]
fn last_ack_zero_window_reopen_delivers_tail_before_orphan_deadline() {
    let (mut ia, mut sa, mut da, mut ib, mut sb, mut db) = ip_pair(
        IpCidr::new(LOCAL_V4.into(), 24),
        IpCidr::new(PEER_V4.into(), 24),
    );
    ib.tcp_listen(1, 8080, TcpListenConfig::new(4096, 4096))
        .unwrap();

    let client = sa.add(1, tcp_sock(2048, 4096));
    sa.tcp_connect(client, ia.context(), (PEER_V4, 8080), 47_020)
        .unwrap();
    let server = accept_one(
        secs(0),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    assert!(sb.get_mut::<tcp::Socket>(server).admit_accepted_rings());

    // Fill client's 2048-byte RX window while client sends its request and FIN.
    assert_eq!(
        sb.get_mut::<tcp::Socket>(server)
            .send_slice(&[b'p'; 2048])
            .unwrap(),
        2048
    );
    sa.get_mut::<tcp::Socket>(client)
        .send_slice(b"req")
        .unwrap();
    sa.tcp_close(client);
    for t in [millis(10), millis(20), millis(30), millis(40)] {
        settle(t, &mut ia, &mut sa, &mut da, &mut ib, &mut sb, &mut db);
    }
    assert_eq!(sa.get::<tcp::Socket>(client).state(), tcp::State::FinWait2);
    assert_eq!(sa.get::<tcp::Socket>(client).recv_queue(), 2048);
    assert_eq!(sb.get::<tcp::Socket>(server).state(), tcp::State::CloseWait);
    assert_eq!(sb.get::<tcp::Socket>(server).send_queue(), 0);
    let mut req = [0u8; 8];
    assert_eq!(
        sb.get_mut::<tcp::Socket>(server).recv_slice(&mut req),
        Ok(3)
    );

    // Detach into LastAck at t=1000ms with a 1 KiB tail and a 1s deadline (t=2000ms).
    let tail = [b'R'; 1024];
    assert!(ib.tcp_close_orphaned(&mut sb, server, &tail, millis(2000)));
    assert_eq!(sb.get::<tcp::Socket>(server).state(), tcp::State::LastAck);

    // Run initial ZWP at t=1000ms and backed-off ZWP at t=1400ms against win=0;
    // the next ZWP (t=2200ms) lands past the 2000ms orphan deadline.
    for t in [millis(1000), millis(1400)] {
        settle(t, &mut ia, &mut sa, &mut da, &mut ib, &mut sb, &mut db);
    }
    assert_eq!(sb.get::<tcp::Socket>(server).state(), tcp::State::LastAck);
    assert_eq!(ib.poll_at(millis(1410), &sb), Some(millis(2000)));

    // 90 ms before the 1s orphan deadline, client drains its buffer and emits
    // a pure window-update ACK (SEG.ACK == SND.UNA, win == 2048).
    let mut sink = [0u8; 2048];
    assert_eq!(
        sa.get_mut::<tcp::Socket>(client).recv_slice(&mut sink),
        Ok(2048)
    );
    ia.poll(millis(1910), &mut da, &mut sa);
    let win_updates = da.drain_tx();
    assert_eq!(win_updates.len(), 1);
    let (_, wu_tcp) = parse_tcp_ip(&win_updates[0]);
    assert_eq!(wu_tcp.control, TcpControl::None);
    assert!(wu_tcp.payload.is_empty());
    assert_eq!(wu_tcp.window_len, 2048);

    // Server must NOT emit a challenge ACK and must transmit the full 1 KiB tail + FIN
    // immediately on this poll.
    db.push_rx(win_updates.into_iter().next().unwrap());
    ib.poll(millis(1910), &mut db, &mut sb);
    let server_tx = db.drain_tx();
    assert_eq!(server_tx.len(), 1);
    let (_, tail_tcp) = parse_tcp_ip(&server_tx[0]);
    assert_eq!(tail_tcp.control, TcpControl::Fin);
    assert_eq!(tail_tcp.payload, &tail[..]);

    // Deliver tail + FIN and complete close cleanly before the 2000ms deadline.
    da.push_rx(server_tx.into_iter().next().unwrap());
    settle(
        millis(1920),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    assert_eq!(sb.get::<tcp::Socket>(server).state(), tcp::State::Closed);
    assert!(!sb.get::<tcp::Socket>(server).reset_received());
    assert_eq!(ib.poll_at(millis(1920), &sb), None);
    assert_eq!(ib.poll_maintenance_at(millis(1920), &sb), None);

    assert_eq!(sa.get::<tcp::Socket>(client).state(), tcp::State::TimeWait);
    let mut got = [0u8; 1024];
    assert_eq!(
        sa.get_mut::<tcp::Socket>(client).recv_slice(&mut got),
        Ok(1024)
    );
    assert_eq!(got, tail);
    assert_eq!(
        sa.get_mut::<tcp::Socket>(client).recv_slice(&mut req),
        Err(tcp::RecvError::Finished)
    );
}

#[test]
fn snd_wl1_wl2_rejects_reordered_stale_window_and_preserves_dupacks() {
    let (mut ia, mut sa, mut da, _, _, _) = ip_pair(
        IpCidr::new(LOCAL_V4.into(), 24),
        IpCidr::new(PEER_V4.into(), 24),
    );
    ia.tcp_listen(1, 8080, TcpListenConfig::new(4096, 4096))
        .unwrap();

    let mk_seg = |dst_port, control, seq, ack, win, payload: &'static [u8]| {
        build_tcp_ip(
            PEER_V4.into(),
            LOCAL_V4.into(),
            TcpRepr {
                src_port: 50_000,
                dst_port,
                control,
                seq_number: seq,
                ack_number: ack,
                window_len: win,
                window_scale: None,
                max_seg_size: (control == TcpControl::Syn).then_some(200),
                sack_permitted: false,
                sack_ranges: [None; 3],
                timestamp: None,
                payload,
            },
        )
    };
    let mk_ack =
        |port, seq, ack, win, data| mk_seg(port, TcpControl::None, seq, Some(ack), win, data);

    // Negative i32 ISN (> 2^31) catches any uninitialized zero SND.WL1.
    let peer_isn = TcpSeqNumber(-10_000);
    da.push_rx(mk_seg(8080, TcpControl::Syn, peer_isn, None, 400, &[]));
    ia.poll(secs(0), &mut da, &mut sa);
    let server_isn = parse_tcp_ip(&da.drain_tx()[0]).1.seq_number;

    da.push_rx(mk_ack(8080, peer_isn + 1, server_isn + 1, 400, &[]));
    ia.poll(millis(5), &mut da, &mut sa);
    let _ = da.drain_tx();
    let server = ia.pop_tcp_accepted().unwrap().handle;
    assert!(sa.get_mut::<tcp::Socket>(server).admit_accepted_rings());
    sa.get_mut::<tcp::Socket>(server).set_nagle_enabled(false);

    // Out-of-order newer segment opens window to 600 (SND.WL1 = peer_isn + 11).
    da.push_rx(mk_ack(8080, peer_isn + 11, server_isn + 1, 600, b"world"));
    ia.poll(millis(10), &mut da, &mut sa);
    let _ = da.drain_tx();

    // Reordered older segment (SEG.SEQ < SND.WL1, SEG.ACK == SND.WL2) carrying win=0
    // fills the RX gap without overwriting the reopened 600-byte window.
    da.push_rx(mk_ack(8080, peer_isn + 1, server_isn + 1, 0, b"hello_____"));
    ia.poll(millis(12), &mut da, &mut sa);
    let _ = da.drain_tx();
    let mut rx = [0u8; 16];
    assert_eq!(
        sa.get_mut::<tcp::Socket>(server).recv_slice(&mut rx),
        Ok(15)
    );
    assert_eq!(&rx[..15], b"hello_____world");

    assert_eq!(
        sa.get_mut::<tcp::Socket>(server).send_slice(&[b'A'; 600]),
        Ok(600)
    );
    ia.poll(millis(15), &mut da, &mut sa);
    assert_eq!(da.drain_tx().len(), 3);

    // Newer SEG.SEQ (peer_isn + 16 > SND.WL1) updates window to 0.
    da.push_rx(mk_ack(8080, peer_isn + 16, server_isn + 201, 0, &[]));
    ia.poll(millis(20), &mut da, &mut sa);
    assert!(da.drain_tx().is_empty());
    assert_eq!(
        sa.get_mut::<tcp::Socket>(server).send_slice(&[b'B'; 600]),
        Ok(600)
    );
    ia.poll(millis(22), &mut da, &mut sa);
    assert!(da.drain_tx().is_empty());

    // Newer SEG.ACK (server_isn + 401 > SND.WL2) at same SEG.SEQ updates window to 800,
    // releasing the remaining 600 queued bytes (800B = 4 x 200B segments in flight).
    da.push_rx(mk_ack(8080, peer_isn + 16, server_isn + 401, 800, &[]));
    ia.poll(millis(25), &mut da, &mut sa);
    assert_eq!(da.drain_tx().len(), 3);

    // Two dup-ACKs, an intervening pure window update, then a third dup-ACK:
    // the window update must neither trigger early retransmit nor reset dup-ACKs.
    for (t, win) in [(30, 800), (32, 800), (34, 1000)] {
        da.push_rx(mk_ack(8080, peer_isn + 16, server_isn + 401, win, &[]));
        ia.poll(millis(t), &mut da, &mut sa);
        assert!(da.drain_tx().is_empty());
    }
    da.push_rx(mk_ack(8080, peer_isn + 16, server_isn + 401, 1000, &[]));
    ia.poll(millis(36), &mut da, &mut sa);
    let retrans = da.drain_tx();
    assert_eq!(retrans.len(), 1);
    let (_, r_tcp) = parse_tcp_ip(&retrans[0]);
    assert_eq!(r_tcp.seq_number, server_isn + 401);
    assert_eq!(r_tcp.payload.len(), 200);

    // Simultaneous open (SynSent -> SynReceived -> Established) also seeds WL1/WL2.
    let mut sim_sock = tcp_sock(4096, 4096);
    sim_sock.set_nagle_enabled(false);
    let sim = sa.add(2, sim_sock);
    sa.tcp_connect(sim, ia.context(), (PEER_V4, 50_000), 49_100)
        .unwrap();
    ia.poll(millis(40), &mut da, &mut sa);
    let sim_isn = parse_tcp_ip(&da.drain_tx()[0]).1.seq_number;
    let sim_peer = TcpSeqNumber(-20_000);
    da.push_rx(mk_seg(49_100, TcpControl::Syn, sim_peer, None, 200, &[]));
    ia.poll(millis(42), &mut da, &mut sa);
    let _ = da.drain_tx();
    assert_eq!(sa.get::<tcp::Socket>(sim).state(), tcp::State::SynReceived);
    da.push_rx(mk_ack(49_100, sim_peer + 1, sim_isn + 1, 600, &[]));
    da.push_rx(mk_ack(49_100, sim_peer + 6, sim_isn + 1, 600, b"b"));
    da.push_rx(mk_ack(49_100, sim_peer + 1, sim_isn + 1, 0, b"aaaaa"));
    ia.poll(millis(45), &mut da, &mut sa);
    let _ = da.drain_tx();
    assert_eq!(sa.get::<tcp::Socket>(sim).state(), tcp::State::Established);
    assert_eq!(
        sa.get_mut::<tcp::Socket>(sim).send_slice(&[b'Z'; 600]),
        Ok(600)
    );
    ia.poll(millis(46), &mut da, &mut sa);
    assert_eq!(da.drain_tx().len(), 3);
}

#[test]
fn established_timeout_advances_under_tx_exhaustion_and_defers_rst() {
    let (mut ia, mut sa, mut da, mut ib, mut sb, mut db) = ip_pair(
        IpCidr::new(LOCAL_V4.into(), 24),
        IpCidr::new(PEER_V4.into(), 24),
    );
    ib.tcp_listen(1, 8080, TcpListenConfig::new(4096, 4096))
        .unwrap();

    // Earlier queued work (timeout == None) that exhausts TX before c1/c2 dispatch.
    let blocker = sa.add(1, tcp_sock(1024, 1024));
    sa.tcp_connect(blocker, ia.context(), (PEER_V4, 8080), 48_000)
        .unwrap();
    let s_blocker = accept_one(
        secs(0),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );

    // 1. Already-anchored remote_last_ts under TX exhaustion -> deferred RST via dispatch().
    let c1 = sa.add(2, tcp_sock(1024, 1024));
    sa.tcp_connect(c1, ia.context(), (PEER_V4, 8080), 48_001)
        .unwrap();
    let s1 = accept_one(
        secs(0),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    assert!(sb.get_mut::<tcp::Socket>(s1).admit_accepted_rings());
    sb.get_mut::<tcp::Socket>(s1).send_slice(b"unread").unwrap();
    for t in [secs(1), millis(1020)] {
        settle(t, &mut ia, &mut sa, &mut da, &mut ib, &mut sb, &mut db);
    }

    // Large timeout saturates at i64::MAX without overflow or spurious expiry.
    sa.get_mut::<tcp::Socket>(c1)
        .set_timeout(Some(Duration::MAX));
    assert_eq!(
        ia.poll_maintenance_at(secs(1), &sa),
        Some(Instant::from_micros(i64::MAX))
    );
    sa.get_mut::<tcp::Socket>(c1)
        .set_timeout(Some(Duration::from_secs(5)));

    // Enqueue TX work on blocker (remote_last_ts == None, timeout == None) and exhaust TX.
    sa.get_mut::<tcp::Socket>(blocker)
        .send_slice(b"blocked")
        .unwrap();
    da.tx_capacity = Some(0);
    assert_eq!(ia.poll_maintenance_at(secs(1), &sa), Some(secs(6)));
    assert_eq!(ia.poll(secs(2), &mut da, &mut sa), PollResult::None);
    assert_eq!(sa.get::<tcp::Socket>(c1).state(), tcp::State::Established);
    assert!(da.drain_tx().is_empty());
    assert_eq!(ia.poll_maintenance_at(secs(2), &sa), Some(secs(6)));

    // At t = 6s (1s + 5s), timeout fires via maintain(), detaches demux, and clears maintenance.
    assert_eq!(
        ia.poll(secs(6), &mut da, &mut sa),
        PollResult::SocketStateChanged
    );
    assert_eq!(sa.get::<tcp::Socket>(c1).state(), tcp::State::Closed);
    assert!(!sa.get::<tcp::Socket>(c1).is_open());
    assert!(!sa.get::<tcp::Socket>(c1).connect_timed_out());
    assert!(!sa.get::<tcp::Socket>(c1).reset_received());
    assert!(sa.get::<tcp::Socket>(c1).closed_with_error());
    assert!(da.drain_tx().is_empty());
    assert_eq!(ia.poll_maintenance_at(secs(6), &sa), None);
    assert_eq!(ia.poll(secs(11), &mut da, &mut sa), PollResult::None);
    assert_eq!(ia.poll_maintenance_at(secs(11), &sa), None);

    let mut rx = [0u8; 16];
    assert_eq!(sa.get_mut::<tcp::Socket>(c1).recv_slice(&mut rx), Ok(6));
    assert_eq!(&rx[..6], b"unread");

    // Upon TX recovery, c1 emits its deferred RST once and poll_at clears to None.
    let _ = sa.remove(blocker);
    let _ = sb.remove(s_blocker);
    da.tx_capacity = None;
    assert_eq!(ia.poll_at(secs(11), &sa), Some(Instant::ZERO));
    ia.poll(secs(11), &mut da, &mut sa);
    let captured = da.drain_tx_captured();
    assert_eq!(captured.len(), 1);
    assert!(captured[0].meta.tcp_reset);
    assert_eq!(parse_tcp_ip(&captured[0].bytes).1.control, TcpControl::Rst);
    assert_eq!(ia.poll_at(secs(11), &sa), None);
    assert!(!ia.tcp_abort_and_remove(&mut sa, c1));

    db.push_rx(captured[0].bytes.clone());
    ib.poll(secs(11), &mut db, &mut sb);
    assert_eq!(sb.get::<tcp::Socket>(s1).state(), tcp::State::Closed);
    assert!(sb.get::<tcp::Socket>(s1).reset_received());
    let _ = sb.remove(s1);

    // 2. Post-enqueue remote_last_ts == None anchored under TX exhaustion + abort into RstOutbox.
    let blocker2 = sa.add(3, tcp_sock(1024, 1024));
    sa.tcp_connect(blocker2, ia.context(), (PEER_V4, 8080), 48_002)
        .unwrap();
    let s_blocker2 = accept_one(
        secs(20),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );

    let mut c2_sock = tcp_sock(1024, 1024);
    c2_sock.set_timeout(Some(Duration::from_secs(5)));
    let c2 = sa.add(4, c2_sock);
    sa.tcp_connect(c2, ia.context(), (PEER_V4, 8080), 48_003)
        .unwrap();
    let s2 = accept_one(
        secs(20),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );

    // After a 10s idle pause, enqueue TX data on c2 while TX is exhausted by RstOutbox.
    assert!(ia.tcp_abort_and_remove(&mut sa, blocker2));
    da.tx_capacity = Some(0);
    sa.get_mut::<tcp::Socket>(c2)
        .send_slice(b"after-idle")
        .unwrap();
    assert_eq!(ia.poll_maintenance_at(secs(30), &sa), Some(Instant::ZERO));

    // Poll at t = 30s anchors remote_last_ts = Some(30s) without reporting a state change.
    assert_eq!(ia.poll(secs(30), &mut da, &mut sa), PollResult::None);
    assert_eq!(sa.get::<tcp::Socket>(c2).state(), tcp::State::Established);
    assert_eq!(ia.poll_maintenance_at(secs(30), &sa), Some(secs(35)));

    // At t = 35s, c2 times out under TX exhaustion; removing before TX recovery moves RST to RstOutbox.
    assert_eq!(
        ia.poll(secs(35), &mut da, &mut sa),
        PollResult::SocketStateChanged
    );
    assert_eq!(sa.get::<tcp::Socket>(c2).state(), tcp::State::Closed);
    assert!(!sa.get::<tcp::Socket>(c2).reset_received());
    assert!(sa.get::<tcp::Socket>(c2).closed_with_error());
    assert!(da.drain_tx().is_empty());
    assert_eq!(ia.poll_maintenance_at(secs(35), &sa), None);
    assert!(ia.tcp_abort_and_remove(&mut sa, c2));

    da.tx_capacity = None;
    ia.poll(secs(35), &mut da, &mut sa);
    let captured = da.drain_tx_captured();
    assert_eq!(captured.len(), 2);
    assert!(captured.iter().all(|p| p.meta.tcp_reset));
    assert_eq!(ia.poll_at(secs(35), &sa), None);
    assert_eq!(ia.poll_maintenance_at(secs(35), &sa), None);

    for pkt in captured {
        db.push_rx(pkt.bytes);
    }
    ib.poll(secs(35), &mut db, &mut sb);
    assert_eq!(
        sb.get::<tcp::Socket>(s_blocker2).state(),
        tcp::State::Closed
    );
    assert_eq!(sb.get::<tcp::Socket>(s2).state(), tcp::State::Closed);
    assert!(sb.get::<tcp::Socket>(s2).reset_received());
    assert!(sb.get::<tcp::Socket>(s2).closed_with_error());
}

#[test]
fn local_address_loss_preserves_rx_aborts_active_tx_and_keeps_idle_flows() {
    const OTHER_LOCAL_V4: Ipv4Address = Ipv4Address::new(192, 0, 2, 11);

    // 1. Active TX flow (normal polling and genuine TX-exhaustion maintenance):
    //    100 unread RX bytes stay readable, 10 queued TX bytes are dropped,
    //    zero packets/RSTs leave the missing source, and closed_with_error() latches.
    for exhausted in [false, true] {
        let (mut ia, mut sa, mut da, mut ib, mut sb, mut db) = ip_pair(
            IpCidr::new(LOCAL_V4.into(), 24),
            IpCidr::new(PEER_V4.into(), 24),
        );
        ia.update_ip_addrs(|addrs| addrs.push(IpCidr::new(OTHER_LOCAL_V4.into(), 24)));
        ib.tcp_listen(1, 8080, TcpListenConfig::new(4096, 4096))
            .unwrap();

        let blocker = if exhausted {
            let h = sa.add(1, tcp_sock(1024, 1024));
            sa.tcp_connect(h, ia.context(), (PEER_V4, 8080), (OTHER_LOCAL_V4, 49_100))
                .unwrap();
            let _ = accept_one(
                secs(0),
                &mut ia,
                &mut sa,
                &mut da,
                &mut ib,
                &mut sb,
                &mut db,
            );
            Some(h)
        } else {
            None
        };

        let client = sa.add(2, tcp_sock(4096, 4096));
        sa.tcp_connect(client, ia.context(), (PEER_V4, 8080), (LOCAL_V4, 49_101))
            .unwrap();
        let server = accept_one(
            secs(0),
            &mut ia,
            &mut sa,
            &mut da,
            &mut ib,
            &mut sb,
            &mut db,
        );
        assert!(sb.get_mut::<tcp::Socket>(server).admit_accepted_rings());

        let rx_payload: Vec<u8> = (0..100u8).collect();
        assert_eq!(
            sb.get_mut::<tcp::Socket>(server).send_slice(&rx_payload),
            Ok(100)
        );
        for t in [millis(10), millis(30)] {
            settle(t, &mut ia, &mut sa, &mut da, &mut ib, &mut sb, &mut db);
        }
        assert_eq!(sa.get::<tcp::Socket>(client).recv_queue(), 100);

        assert_eq!(
            sa.get_mut::<tcp::Socket>(client).send_slice(&[0x5a; 10]),
            Ok(10)
        );
        assert_eq!(sa.get::<tcp::Socket>(client).send_queue(), 10);

        if let Some(blocker) = blocker {
            // Queue an RstOutbox reset on OTHER_LOCAL_V4 so poll_egress stops on
            // tx_capacity == 0 and drives client via poll_socket_maintenance.
            assert!(ia.tcp_abort_and_remove(&mut sa, blocker));
            da.tx_capacity = Some(0);
        }

        ia.update_ip_addrs(|addrs| addrs.retain(|c| c.address() != IpAddress::Ipv4(LOCAL_V4)));
        assert_eq!(ia.poll_at(millis(40), &sa), Some(Instant::ZERO));
        if exhausted {
            assert_eq!(ia.poll_maintenance_at(millis(40), &sa), Some(Instant::ZERO));
        }

        assert_eq!(
            ia.poll(millis(40), &mut da, &mut sa),
            PollResult::SocketStateChanged
        );
        assert!(da.drain_tx().is_empty());

        let sock = sa.get::<tcp::Socket>(client);
        assert_eq!(sock.state(), tcp::State::Closed);
        assert!(!sock.is_open());
        assert_eq!(sock.recv_queue(), 100);
        assert_eq!(sock.send_queue(), 0);
        assert!(!sock.reset_received());
        assert!(sock.closed_with_error());
        assert_eq!(ia.poll_maintenance_at(millis(40), &sa), None);

        let mut out = [0u8; 128];
        assert_eq!(
            sa.get_mut::<tcp::Socket>(client).recv_slice(&mut out),
            Ok(100)
        );
        assert_eq!(&out[..100], &rx_payload[..]);
        assert_eq!(
            sa.get_mut::<tcp::Socket>(client).recv_slice(&mut out),
            Err(tcp::RecvError::InvalidState)
        );

        // Even after TX recovers, client emits zero packets; only blocker's RST goes out.
        da.tx_capacity = None;
        ia.poll(millis(50), &mut da, &mut sa);
        let emitted = da.drain_tx();
        assert_eq!(emitted.len(), usize::from(exhausted));
        for pkt in &emitted {
            let (ip, tcp) = parse_tcp_ip(pkt);
            assert_eq!(ip.src_addr(), IpAddress::Ipv4(OTHER_LOCAL_V4));
            assert_eq!(tcp.control, TcpControl::Rst);
        }
        assert_eq!(ia.poll_at(millis(50), &sa), None);

        // Socket reuse via connect() wipes the latched error state.
        ia.update_ip_addrs(|addrs| addrs.push(IpCidr::new(LOCAL_V4.into(), 24)));
        sa.tcp_connect(client, ia.context(), (PEER_V4, 8080), (LOCAL_V4, 49_102))
            .unwrap();
        assert!(!sa.get::<tcp::Socket>(client).closed_with_error());
    }

    // 2. Idle Established flow with unread RX bytes, pending delayed ACK, and
    //    significant window update survives transient address loss without
    //    emitting packets or spinning poll_at, then resumes once restored.
    let (mut ia, mut sa, mut da, mut ib, mut sb, mut db) = ip_pair(
        IpCidr::new(LOCAL_V4.into(), 24),
        IpCidr::new(PEER_V4.into(), 24),
    );
    ia.update_ip_addrs(|addrs| addrs.push(IpCidr::new(OTHER_LOCAL_V4.into(), 24)));
    ib.tcp_listen(1, 8080, TcpListenConfig::new(4096, 4096))
        .unwrap();

    let blocker = sa.add(1, tcp_sock(1024, 1024));
    sa.tcp_connect(
        blocker,
        ia.context(),
        (PEER_V4, 8080),
        (OTHER_LOCAL_V4, 49_200),
    )
    .unwrap();
    let _ = accept_one(
        secs(0),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );

    // Small 256-byte RX buffer so partial reads trigger window_to_update().
    let idle = sa.add(2, tcp_sock(256, 1024));
    sa.tcp_connect(idle, ia.context(), (PEER_V4, 8080), (LOCAL_V4, 49_201))
        .unwrap();
    let server = accept_one(
        secs(0),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    assert!(sb.get_mut::<tcp::Socket>(server).admit_accepted_rings());

    // Deliver 150 RX bytes to idle without letting its delayed ACK fire yet.
    let payload: Vec<u8> = (0..150u8).map(|i| i.wrapping_mul(3)).collect();
    assert_eq!(
        sb.get_mut::<tcp::Socket>(server).send_slice(&payload),
        Ok(150)
    );
    ib.poll(millis(10), &mut db, &mut sb);
    for pkt in db.drain_tx() {
        da.push_rx(pkt);
    }
    ia.poll(millis(10), &mut da, &mut sa);
    assert!(da.drain_tx().is_empty());
    assert_eq!(sa.get::<tcp::Socket>(idle).recv_queue(), 150);
    assert_eq!(ia.poll_at(millis(10), &sa), Some(millis(20)));

    // Withdraw LOCAL_V4 while delayed ACK is pending, then read 140 bytes to
    // also trigger window_to_update() while LOCAL_V4 is absent.
    ia.update_ip_addrs(|addrs| addrs.retain(|c| c.address() != IpAddress::Ipv4(LOCAL_V4)));
    assert_eq!(ia.poll_at(millis(12), &sa), None);
    assert_eq!(ia.poll_maintenance_at(millis(12), &sa), None);

    let mut rx_buf = [0u8; 140];
    assert_eq!(
        sa.get_mut::<tcp::Socket>(idle).recv_slice(&mut rx_buf),
        Ok(140)
    );
    assert_eq!(&rx_buf[..], &payload[..140]);
    assert_eq!(ia.poll_at(millis(15), &sa), None);

    // Poll past the delayed-ACK deadline normally and under TX exhaustion:
    // idle stays Established, emits nothing, and poll_at stays None.
    assert_eq!(ia.poll(millis(25), &mut da, &mut sa), PollResult::None);
    assert!(da.drain_tx().is_empty());
    assert_eq!(ia.poll_at(millis(25), &sa), None);

    assert!(ia.tcp_abort_and_remove(&mut sa, blocker));
    da.tx_capacity = Some(0);
    assert_eq!(ia.poll(millis(30), &mut da, &mut sa), PollResult::None);
    assert_eq!(sa.get::<tcp::Socket>(idle).state(), tcp::State::Established);
    assert!(!sa.get::<tcp::Socket>(idle).closed_with_error());
    assert_eq!(sa.get::<tcp::Socket>(idle).recv_queue(), 10);

    da.tx_capacity = None;
    ia.poll(millis(31), &mut da, &mut sa);
    let rst_only = da.drain_tx();
    assert_eq!(rst_only.len(), 1);
    assert_eq!(
        parse_tcp_ip(&rst_only[0]).0.src_addr(),
        IpAddress::Ipv4(OTHER_LOCAL_V4)
    );
    assert_eq!(ia.poll_at(millis(31), &sa), None);

    // Restore LOCAL_V4: poll_at immediately wakes to flush the deferred ACK +
    // window update, remaining unread bytes drain, and bidirectional I/O resumes.
    ia.update_ip_addrs(|addrs| addrs.push(IpCidr::new(LOCAL_V4.into(), 24)));
    assert_eq!(ia.poll_at(millis(40), &sa), Some(Instant::ZERO));
    settle(
        millis(40),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );

    let mut tail = [0u8; 10];
    assert_eq!(
        sa.get_mut::<tcp::Socket>(idle).recv_slice(&mut tail),
        Ok(10)
    );
    assert_eq!(&tail[..], &payload[140..]);

    sa.get_mut::<tcp::Socket>(idle)
        .send_slice(b"resumed-c2s")
        .unwrap();
    sb.get_mut::<tcp::Socket>(server)
        .send_slice(b"resumed-s2c")
        .unwrap();
    settle(
        millis(50),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );

    let mut check = [0u8; 32];
    let n = sb
        .get_mut::<tcp::Socket>(server)
        .recv_slice(&mut check)
        .unwrap();
    assert_eq!(&check[..n], b"resumed-c2s");
    let n = sa
        .get_mut::<tcp::Socket>(idle)
        .recv_slice(&mut check)
        .unwrap();
    assert_eq!(&check[..n], b"resumed-s2c");

    // 3. In-flight unacknowledged data survives before TLP/RTO when the source
    //    disappears, then aborts without wire output once the timer expires.
    sb.get_mut::<tcp::Socket>(server)
        .send_slice(b"keep-me")
        .unwrap();
    settle(
        millis(60),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    sa.get_mut::<tcp::Socket>(idle)
        .send_slice(b"in-flight")
        .unwrap();
    ia.poll(millis(70), &mut da, &mut sa);
    assert_eq!(da.drain_tx().len(), 1);

    ia.update_ip_addrs(|addrs| addrs.retain(|c| c.address() != IpAddress::Ipv4(LOCAL_V4)));
    let due = ia.poll_at(millis(71), &sa).expect("expected TLP/RTO wake");
    assert!(due > millis(71));
    assert_eq!(ia.poll(millis(71), &mut da, &mut sa), PollResult::None);
    assert_eq!(sa.get::<tcp::Socket>(idle).state(), tcp::State::Established);

    assert_eq!(
        ia.poll(due, &mut da, &mut sa),
        PollResult::SocketStateChanged
    );
    assert!(da.drain_tx().is_empty());
    let sock = sa.get::<tcp::Socket>(idle);
    assert_eq!(sock.state(), tcp::State::Closed);
    assert!(sock.closed_with_error());
    assert!(!sock.reset_received());
    assert_eq!(sock.send_queue(), 0);
    assert_eq!(sock.recv_queue(), 7);
    assert_eq!(
        sa.get_mut::<tcp::Socket>(idle).recv_slice(&mut check),
        Ok(7)
    );
    assert_eq!(&check[..7], b"keep-me");
}

#[test]
fn per_listener_waiting_accepts_isolate_from_shared_backlog() {
    let mut dev = TestDevice::new(Medium::Ip);
    let mut iface = make_iface(
        &mut dev,
        HardwareAddress::Ip,
        &[IpCidr::new(LOCAL_V4.into(), 24)],
        secs(0),
        |cfg| {
            cfg.tcp_isn_key = [7; 16];
            cfg.tcp_cookie_key = [8; 16];
            cfg.tcp_max_half_open_per_listener = 4;
            cfg.tcp_max_backlog_global = 1;
            cfg.tcp_max_backlog_per_listener = 1;
        },
    );
    let mut sockets = SocketSet::new();
    let listen_cfg = TcpListenConfig::new(16_384, 16_384);
    iface.tcp_listen(1, 8001, listen_cfg).unwrap();
    iface.tcp_listen(2, 8002, listen_cfg).unwrap();
    iface.tcp_listen(3, 8003, listen_cfg).unwrap();

    let seg = |src_port, dst_port, control, seq, ack| {
        build_tcp_ip(
            PEER_V4.into(),
            LOCAL_V4.into(),
            TcpRepr {
                src_port,
                dst_port,
                control,
                seq_number: seq,
                ack_number: ack,
                window_len: 16_384,
                window_scale: None,
                max_seg_size: (control == TcpControl::Syn).then_some(1460),
                sack_permitted: false,
                sack_ranges: [None, None, None],
                timestamp: None,
                payload: &[],
            },
        )
    };

    // 1. 1 free global shared slot, listener A (id=1) has 1 local waiting accept,
    //    listeners B (id=2) and C (id=3) have 0 waiting accepts. Completing B, C, A
    //    in one poll promotes B (shared), resets C (cannot steal A's waiter), and
    //    promotes A (local waiter).
    iface.set_tcp_accept_budget_global(1);
    iface.set_tcp_listener_accept_budgets(1, 1, 1);
    iface.set_tcp_listener_accept_budgets(2, 0, 1);
    iface.set_tcp_listener_accept_budgets(3, 0, 1);

    for (src_port, dst_port) in [(50_001, 8002), (50_002, 8003), (50_003, 8001)] {
        dev.push_rx(seg(
            src_port,
            dst_port,
            TcpControl::Syn,
            TcpSeqNumber(10_000 + i32::from(src_port)),
            None,
        ));
    }
    iface.poll(secs(0), &mut dev, &mut sockets);
    assert_eq!(iface.tcp_half_open_len(), 3);
    let synacks = dev.drain_tx();
    assert_eq!(synacks.len(), 3);
    for frame in &synacks {
        let (_, sa) = parse_tcp_ip(frame);
        dev.push_rx(seg(
            sa.dst_port,
            sa.src_port,
            TcpControl::None,
            sa.ack_number.unwrap(),
            Some(sa.seq_number + 1),
        ));
    }

    iface.poll(millis(10), &mut dev, &mut sockets);
    assert_eq!(iface.tcp_half_open_len(), 0);
    assert_eq!(iface.take_tcp_accept_overflow(), 1);
    let replies = dev.drain_tx();
    assert_eq!(replies.len(), 1);
    let (_, rst_c) = parse_tcp_ip(&replies[0]);
    assert_eq!((rst_c.dst_port, rst_c.control), (50_002, TcpControl::Rst));

    let acc_b = iface.pop_tcp_accepted().expect("B must promote");
    let acc_a = iface.pop_tcp_accepted().expect("A must promote");
    assert_eq!((acc_b.listener_id, acc_b.remote.port), (2, 50_001));
    assert_eq!((acc_a.listener_id, acc_a.remote.port), (1, 50_003));
    assert_eq!(iface.pop_tcp_accepted(), None);

    // 2. Multi-waiter + shared promotions on A, pop ordering (consuming waiting
    //    accepts before shared_accepted), and dynamic budget updates while queued.
    iface.set_tcp_accept_budget_global(1);
    iface.set_tcp_listener_accept_budgets(1, 2, 1);
    iface.set_tcp_listener_accept_budgets(2, 0, 1);

    for src_port in [50_010, 50_011, 50_012, 50_013] {
        dev.push_rx(seg(
            src_port,
            8001,
            TcpControl::Syn,
            TcpSeqNumber(20_000 + i32::from(src_port)),
            None,
        ));
    }
    for src_port in [50_020, 50_021, 50_022] {
        dev.push_rx(seg(
            src_port,
            8002,
            TcpControl::Syn,
            TcpSeqNumber(20_000 + i32::from(src_port)),
            None,
        ));
    }
    iface.poll(millis(20), &mut dev, &mut sockets);
    let batch_frames = dev.drain_tx();
    assert_eq!(batch_frames.len(), 7);
    let ack_for = |port: u16| {
        let sa = batch_frames
            .iter()
            .map(|f| parse_tcp_ip(f).1)
            .find(|s| s.dst_port == port)
            .unwrap();
        seg(
            sa.dst_port,
            sa.src_port,
            TcpControl::None,
            sa.ack_number.unwrap(),
            Some(sa.seq_number + 1),
        )
    };

    for port in [50_010, 50_011, 50_012, 50_013, 50_020] {
        dev.push_rx(ack_for(port));
    }
    iface.poll(millis(30), &mut dev, &mut sockets);
    assert_eq!(iface.take_tcp_accept_overflow(), 2);
    let rsts: Vec<u16> = dev
        .drain_tx()
        .into_iter()
        .map(|f| {
            let (_, s) = parse_tcp_ip(&f);
            assert_eq!(s.control, TcpControl::Rst);
            s.dst_port
        })
        .collect();
    assert_eq!(rsts, vec![50_013, 50_020]);

    // Popping A's first 2 promotions consumes A's 2 waiting_accepts first, so
    // A's 3rd unpopped promotion keeps occupying the 1 shared slot.
    assert_eq!(iface.pop_tcp_accepted().unwrap().remote.port, 50_010);
    dev.push_rx(ack_for(50_021));
    iface.poll(millis(35), &mut dev, &mut sockets);
    assert_eq!(iface.take_tcp_accept_overflow(), 1);
    let _ = dev.drain_tx();

    assert_eq!(iface.pop_tcp_accepted().unwrap().remote.port, 50_011);

    // Granting A a new waiting_accept covers A's remaining queued socket locally,
    // freeing the shared slot immediately so B's 50_022 can promote.
    iface.set_tcp_listener_accept_budgets(1, 1, 1);
    dev.push_rx(ack_for(50_022));
    iface.poll(millis(40), &mut dev, &mut sockets);
    assert_eq!(iface.take_tcp_accept_overflow(), 0);

    // Single-arg set_tcp_listener_accept_budget resets waiting_accepts to 0 while
    // keeping shared_accepted coherent across the final pops.
    iface.set_tcp_listener_accept_budget(1, 1);
    assert_eq!(iface.pop_tcp_accepted().unwrap().remote.port, 50_012);
    assert_eq!(iface.pop_tcp_accepted().unwrap().remote.port, 50_022);
    assert_eq!(iface.pop_tcp_accepted(), None);

    // 3. SYN-cookie promotion succeeds via local waiting_accepts even when
    //    accept_budget_global == 0 and accept_budget == 0, and tcp_unlisten
    //    with queued_accepted > 0 transfers the unpopped entry cleanly.
    iface.tcp_listen(4, 8004, listen_cfg).unwrap();
    for src_port in [50_030, 50_031, 50_032, 50_033, 50_034] {
        dev.push_rx(seg(
            src_port,
            8004,
            TcpControl::Syn,
            TcpSeqNumber(30_000 + i32::from(src_port)),
            None,
        ));
    }
    iface.poll(millis(50), &mut dev, &mut sockets);
    assert_eq!(iface.take_tcp_syn_cookies_sent(), 1);
    let d_frames = dev.drain_tx();
    let d_synacks: Vec<_> = d_frames.iter().map(|f| parse_tcp_ip(f).1).collect();
    let cookie_sa = d_synacks.iter().find(|s| s.dst_port == 50_034).unwrap();
    let req_sa = d_synacks.iter().find(|s| s.dst_port == 50_030).unwrap();

    iface.set_tcp_accept_budget_global(0);
    iface.set_tcp_listener_accept_budgets(4, 1, 0);
    for sa in [cookie_sa, req_sa] {
        dev.push_rx(seg(
            sa.dst_port,
            sa.src_port,
            TcpControl::None,
            sa.ack_number.unwrap(),
            Some(sa.seq_number + 1),
        ));
    }
    iface.poll(millis(60), &mut dev, &mut sockets);
    assert_eq!(iface.take_tcp_syn_cookies_accepted(), 1);
    assert_eq!(iface.take_tcp_accept_overflow(), 1);
    let _ = dev.drain_tx();

    assert!(iface.tcp_unlisten(4));
    let acc_d = iface.pop_tcp_accepted().expect("cookie promotion queued");
    assert_eq!((acc_d.listener_id, acc_d.remote.port), (4, 50_034));
    assert_eq!(iface.pop_tcp_accepted(), None);
}

#[test]
fn listen_table_batch_retransmit_mid_exhaustion_and_snapshot_filter() {
    let mut dev = TestDevice::new(Medium::Ip);
    let mut iface = make_iface(
        &mut dev,
        HardwareAddress::Ip,
        &[IpCidr::new(LOCAL_V4.into(), 24)],
        secs(0),
        |cfg| {
            cfg.tcp_isn_key = [11; 16];
            cfg.tcp_cookie_key = [12; 16];
            cfg.tcp_max_half_open_global = 128;
            cfg.tcp_max_half_open_per_listener = 64;
        },
    );
    let mut sockets = SocketSet::new();
    let listen_cfg = TcpListenConfig::new(16_384, 16_384);
    iface.tcp_listen(1, 8080, listen_cfg).unwrap();
    iface.tcp_listen(2, 8081, listen_cfg).unwrap();

    let syn = |src_port: u16, dst_port: u16| {
        build_tcp_ip(
            PEER_V4.into(),
            LOCAL_V4.into(),
            TcpRepr {
                src_port,
                dst_port,
                control: TcpControl::Syn,
                seq_number: TcpSeqNumber(100_000 + i32::from(src_port)),
                ack_number: None,
                window_len: 16_384,
                window_scale: None,
                max_seg_size: Some(1460),
                sack_permitted: true,
                sack_ranges: [None, None, None],
                timestamp: None,
                payload: &[],
            },
        )
    };

    for port in 40_000..40_064 {
        dev.push_rx(syn(port, 8080));
    }
    iface.poll(secs(0), &mut dev, &mut sockets);
    assert_eq!(iface.tcp_half_open_len(), 64);
    assert_eq!(dev.drain_tx().len(), 64);
    assert_eq!(iface.poll_at(secs(0), &sockets), Some(secs(1)));
    assert_eq!(iface.poll_maintenance_at(secs(0), &sockets), Some(secs(15)));

    // Mid-batch TX exhaustion at t = 1s: 20 emitted, 44 unsent keep due deadline.
    dev.tx_capacity = Some(20);
    assert_eq!(
        iface.poll(secs(1), &mut dev, &mut sockets),
        PollResult::SocketStateChanged
    );
    let first_batch = dev.drain_tx();
    assert_eq!(first_batch.len(), 20);
    assert_eq!(iface.poll_at(secs(1), &sockets), Some(Instant::ZERO));
    assert_eq!(iface.poll_maintenance_at(secs(1), &sockets), Some(secs(15)));

    // Full TX exhaustion before sending the first remaining due entry returns None.
    dev.tx_capacity = Some(0);
    assert_eq!(
        iface.poll(secs(1), &mut dev, &mut sockets),
        PollResult::None
    );
    assert!(dev.drain_tx().is_empty());
    assert_eq!(iface.poll_at(secs(1), &sockets), Some(Instant::ZERO));

    // Reopening TX emits the remaining 44 SYN-ACKs and advances backoff to secs(3).
    dev.tx_capacity = None;
    assert_eq!(
        iface.poll(secs(1), &mut dev, &mut sockets),
        PollResult::SocketStateChanged
    );
    let second_batch = dev.drain_tx();
    assert_eq!(second_batch.len(), 44);
    assert_eq!(iface.poll_at(secs(1), &sockets), Some(secs(3)));
    assert_eq!(iface.poll_maintenance_at(secs(1), &sockets), Some(secs(15)));

    let mut seen_ports: Vec<u16> = first_batch
        .iter()
        .chain(second_batch.iter())
        .map(|frame| {
            let (_, tcp_repr) = parse_tcp_ip(frame);
            assert_eq!(tcp_repr.control, TcpControl::Syn);
            assert!(tcp_repr.ack_number.is_some());
            tcp_repr.dst_port
        })
        .collect();
    seen_ports.sort_unstable();
    assert_eq!(seen_ports, (40_000..40_064).collect::<Vec<u16>>());

    // Add a later SynRequest at secs(2) (expires at secs(17)) and verify
    // tcp_syn_requests_at filters expired entries before poll() reaps them.
    dev.push_rx(syn(40_100, 8081));
    iface.poll(secs(2), &mut dev, &mut sockets);
    assert_eq!(dev.drain_tx().len(), 1);
    assert_eq!(iface.tcp_half_open_len(), 65);

    assert_eq!(
        iface
            .tcp_syn_requests_at(secs(15) - Duration::from_micros(1))
            .count(),
        65
    );
    let live_at_15: Vec<SynRequestInfo> = iface.tcp_syn_requests_at(secs(15)).collect();
    assert_eq!(live_at_15.len(), 1);
    assert_eq!(
        (live_at_15[0].listener_id, live_at_15[0].remote.port),
        (2, 40_100)
    );
    assert_eq!(iface.tcp_syn_requests_at(secs(17)).count(), 0);
    assert_eq!(iface.tcp_half_open_len(), 65);

    iface.poll(secs(17), &mut dev, &mut sockets);
    assert_eq!(iface.tcp_half_open_len(), 0);
    assert_eq!(iface.poll_at(secs(17), &sockets), None);
}

#[test]
fn rx_shutdown_half_close_accounts_for_payload_and_fin_and_preserves_unread_close() {
    let (mut ia, mut sa, mut da, mut ib, mut sb, mut db) = ip_pair(
        IpCidr::new(LOCAL_V4.into(), 24),
        IpCidr::new(PEER_V4.into(), 24),
    );
    ib.tcp_listen(1, 8080, TcpListenConfig::new(4096, 4096))
        .unwrap();

    // 1. After set_rx_shutdown() in Established, a combined payload + FIN
    //    segment (both 1-byte and 8-byte replies) stores the unread bytes
    //    before entering CloseWait, ACKs data + FIN so the peer leaves
    //    FIN-WAIT-1, and preserves unread-close RST semantics via recv_queue().
    let mut buf = [0u8; 32];
    for (idx, reply) in [&b"x"[..], &b"12345678"[..]].into_iter().enumerate() {
        let t0 = (idx as i64) * 1000;
        let client = sa.add(10 + idx as u64, tcp_sock(4096, 4096));
        sa.tcp_connect(client, ia.context(), (PEER_V4, 8080), 41_000 + idx as u16)
            .unwrap();
        let t = millis(t0);
        let server = accept_one(t, &mut ia, &mut sa, &mut da, &mut ib, &mut sb, &mut db);
        assert!(sb.get_mut::<tcp::Socket>(server).admit_accepted_rings());

        sa.get_mut::<tcp::Socket>(client).set_rx_shutdown();
        assert_eq!(sa.get::<tcp::Socket>(client).recv_capacity(), 4096);

        sb.get_mut::<tcp::Socket>(server).send_slice(reply).unwrap();
        sb.tcp_close(server);
        ib.poll(millis(t0 + 10), &mut db, &mut sb);
        let frames = db.drain_tx();
        assert_eq!(frames.len(), 1);
        let (_, seg) = parse_tcp_ip(&frames[0]);
        assert_eq!((seg.payload, seg.control), (reply, TcpControl::Fin));
        da.push_rx(frames.into_iter().next().unwrap());

        ia.poll(millis(t0 + 10), &mut da, &mut sa);
        let c_sock = sa.get::<tcp::Socket>(client);
        assert_eq!(c_sock.state(), tcp::State::CloseWait);
        assert_eq!(c_sock.recv_queue(), reply.len());
        assert_eq!(c_sock.recv_capacity(), 4096);

        // Flush delayed ACK: peer must advance FinWait1 -> FinWait2 with no RTO left.
        let t = millis(t0 + 25);
        settle(t, &mut ia, &mut sa, &mut da, &mut ib, &mut sb, &mut db);
        assert_eq!(sb.get::<tcp::Socket>(server).state(), tcp::State::FinWait2);
        assert_eq!(ib.poll_at(t, &sb), None);

        // Send half stays open in CloseWait; closing with unread recv_queue() resets.
        assert_eq!(sa.get_mut::<tcp::Socket>(client).send_slice(b"tail"), Ok(4));
        let t = millis(t0 + 40);
        settle(t, &mut ia, &mut sa, &mut da, &mut ib, &mut sb, &mut db);
        assert_eq!(
            sb.get_mut::<tcp::Socket>(server).recv_slice(&mut buf),
            Ok(4)
        );
        assert_eq!(&buf[..4], b"tail");

        assert_eq!(sa.get::<tcp::Socket>(client).recv_queue(), reply.len());
        assert!(ia.tcp_abort_and_remove(&mut sa, client));
        let t = millis(t0 + 50);
        settle(t, &mut ia, &mut sa, &mut da, &mut ib, &mut sb, &mut db);
        assert_eq!(sb.get::<tcp::Socket>(server).state(), tcp::State::Closed);
        assert!(sb.get::<tcp::Socket>(server).reset_received());
    }

    // 2. Bare FIN after set_rx_shutdown() with zero unread bytes reclaims the
    //    RX ring to 0 bytes immediately and allows a clean LastAck -> Closed close.
    let c2 = sa.add(20, tcp_sock(65_536, 4096));
    sa.tcp_connect(c2, ia.context(), (PEER_V4, 8080), 41_010)
        .unwrap();
    let s2 = accept_one(
        secs(20),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    sa.get_mut::<tcp::Socket>(c2).set_rx_shutdown();
    sb.tcp_close(s2);
    let t = millis(20_010);
    settle(t, &mut ia, &mut sa, &mut da, &mut ib, &mut sb, &mut db);
    assert_eq!(sa.get::<tcp::Socket>(c2).state(), tcp::State::CloseWait);
    assert_eq!(sa.get::<tcp::Socket>(c2).recv_queue(), 0);
    assert_eq!(sa.get::<tcp::Socket>(c2).recv_capacity(), 0);
    assert_eq!(sb.get::<tcp::Socket>(s2).state(), tcp::State::FinWait2);

    assert!(ia.tcp_close_orphaned(&mut sa, c2, b"ok", secs(50)));
    let t = millis(20_020);
    settle(t, &mut ia, &mut sa, &mut da, &mut ib, &mut sb, &mut db);
    assert_eq!(sa.get::<tcp::Socket>(c2).state(), tcp::State::Closed);
    assert_eq!(sb.get::<tcp::Socket>(s2).state(), tcp::State::TimeWait);
    assert!(!sb.get::<tcp::Socket>(s2).reset_received());
    assert_eq!(sb.get_mut::<tcp::Socket>(s2).recv_slice(&mut buf), Ok(2));
    assert_eq!(&buf[..2], b"ok");

    // 3. Out-of-order data + mid-stream FIN rejection + coalesced gap-fill FIN
    //    after set_rx_shutdown(), followed by ring release when drained.
    let mut dev = TestDevice::new(Medium::Ip);
    let mut iface = make_iface(
        &mut dev,
        HardwareAddress::Ip,
        &[IpCidr::new(LOCAL_V4.into(), 24)],
        secs(0),
        |_| {},
    );
    let mut sockets = SocketSet::new();
    let ooo = sockets.add(1, tcp_sock(4096, 4096));
    sockets
        .tcp_connect(ooo, iface.context(), (PEER_V4, 8080), 41_020)
        .unwrap();
    iface.poll(secs(0), &mut dev, &mut sockets);
    let syn_tx = dev.drain_tx();
    let ack = parse_tcp_ip(&syn_tx[0]).1.seq_number + 1;

    let peer_seg = |control, seq: i32, payload: &'static [u8]| {
        build_tcp_ip(
            PEER_V4.into(),
            LOCAL_V4.into(),
            TcpRepr {
                src_port: 8080,
                dst_port: 41_020,
                control,
                seq_number: TcpSeqNumber(seq),
                ack_number: Some(ack),
                window_len: 4096,
                window_scale: None,
                max_seg_size: (control == TcpControl::Syn).then_some(1460),
                sack_permitted: control == TcpControl::Syn,
                sack_ranges: [None, None, None],
                timestamp: None,
                payload,
            },
        )
    };
    dev.push_rx(peer_seg(TcpControl::Syn, 5000, &[]));
    iface.poll(millis(1), &mut dev, &mut sockets);
    assert_eq!(dev.drain_tx().len(), 1);
    sockets.get_mut::<tcp::Socket>(ooo).set_rx_shutdown();

    // Out-of-order [5005..5009] with FIN: payload SACKed, FIN deferred.
    dev.push_rx(peer_seg(TcpControl::Fin, 5005, b"5678"));
    iface.poll(millis(2), &mut dev, &mut sockets);
    let tx = dev.drain_tx();
    let (_, ack1) = parse_tcp_ip(&tx[0]);
    assert_eq!(ack1.ack_number, Some(TcpSeqNumber(5001)));
    assert_eq!(ack1.sack_ranges[0], Some((5005, 5009)));
    assert_eq!(
        sockets.get::<tcp::Socket>(ooo).state(),
        tcp::State::Established
    );

    // Mid-stream FINs on [5001..5003] and [5003..5005] before already-held [5005..5009]:
    // bytes coalesce to 5009, but FIN is refused because segment_end < RCV.NXT (5009).
    dev.push_rx(peer_seg(TcpControl::Fin, 5001, b"12"));
    iface.poll(millis(3), &mut dev, &mut sockets);
    let _ = dev.drain_tx();
    assert_eq!(
        sockets.get::<tcp::Socket>(ooo).state(),
        tcp::State::Established
    );

    dev.push_rx(peer_seg(TcpControl::Fin, 5003, b"34"));
    iface.poll(millis(4), &mut dev, &mut sockets);
    let tx = dev.drain_tx();
    assert_eq!(parse_tcp_ip(&tx[0]).1.ack_number, Some(TcpSeqNumber(5009)));
    assert_eq!(
        sockets.get::<tcp::Socket>(ooo).state(),
        tcp::State::Established
    );
    assert_eq!(sockets.get::<tcp::Socket>(ooo).recv_queue(), 8);

    // Out-of-order [5013..5017], then coalesced [5009..5017] + FIN -> CloseWait + ACK 5018.
    dev.push_rx(peer_seg(TcpControl::None, 5013, b"efgh"));
    iface.poll(millis(5), &mut dev, &mut sockets);
    let _ = dev.drain_tx();

    dev.push_rx(peer_seg(TcpControl::Fin, 5009, b"abcdefgh"));
    iface.poll(millis(6), &mut dev, &mut sockets);
    let tx = dev.drain_tx();
    assert_eq!(parse_tcp_ip(&tx[0]).1.ack_number, Some(TcpSeqNumber(5018)));
    assert_eq!(
        sockets.get::<tcp::Socket>(ooo).state(),
        tcp::State::CloseWait
    );
    assert_eq!(sockets.get::<tcp::Socket>(ooo).recv_queue(), 16);

    assert_eq!(
        sockets.get_mut::<tcp::Socket>(ooo).recv_slice(&mut buf),
        Ok(16)
    );
    assert_eq!(&buf[..16], b"12345678abcdefgh");
    assert_eq!(sockets.get::<tcp::Socket>(ooo).recv_capacity(), 0);
    assert_eq!(
        sockets.get_mut::<tcp::Socket>(ooo).recv_slice(&mut buf),
        Err(tcp::RecvError::Finished)
    );

    // 4. Active FinWait1 receiving simultaneous ACK-of-FIN + 8-byte payload + FIN
    //    queues payload, enters TimeWait, and ACKs data + FIN immediately;
    //    SHUT_RD + SHUT_WR in FinWait2 resets on late payload + FIN.
    let c3 = sa.add(30, tcp_sock(4096, 4096));
    sa.tcp_connect(c3, ia.context(), (PEER_V4, 8080), 41_030)
        .unwrap();
    let s3 = accept_one(
        secs(30),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    assert!(sb.get_mut::<tcp::Socket>(s3).admit_accepted_rings());

    sa.tcp_close(c3);
    ia.poll(millis(30_010), &mut da, &mut sa);
    assert_eq!(sa.get::<tcp::Socket>(c3).state(), tcp::State::FinWait1);
    for pkt in da.drain_tx() {
        db.push_rx(pkt);
    }
    sb.get_mut::<tcp::Socket>(s3)
        .send_slice(b"88888888")
        .unwrap();
    sb.tcp_close(s3);
    ib.poll(millis(30_010), &mut db, &mut sb);
    let reply_frames = db.drain_tx();
    assert_eq!(reply_frames.len(), 1);
    let (_, rseg) = parse_tcp_ip(&reply_frames[0]);
    assert_eq!(
        (rseg.payload, rseg.control),
        (&b"88888888"[..], TcpControl::Fin)
    );
    da.push_rx(reply_frames.into_iter().next().unwrap());

    let t = millis(30_011);
    settle(t, &mut ia, &mut sa, &mut da, &mut ib, &mut sb, &mut db);
    assert_eq!(sa.get::<tcp::Socket>(c3).state(), tcp::State::TimeWait);
    assert_eq!(sb.get::<tcp::Socket>(s3).state(), tcp::State::TimeWait);
    assert_eq!(sa.get_mut::<tcp::Socket>(c3).recv_slice(&mut buf), Ok(8));
    assert_eq!(&buf[..8], b"88888888");
    assert_eq!(
        sa.get_mut::<tcp::Socket>(c3).recv_slice(&mut buf),
        Err(tcp::RecvError::Finished)
    );

    let c4 = sa.add(31, tcp_sock(65_536, 4096));
    sa.tcp_connect(c4, ia.context(), (PEER_V4, 8080), 41_031)
        .unwrap();
    let s4 = accept_one(
        secs(40),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    assert!(sb.get_mut::<tcp::Socket>(s4).admit_accepted_rings());
    sa.get_mut::<tcp::Socket>(c4).set_rx_shutdown();
    sa.tcp_close(c4);
    let t = millis(40_010);
    settle(t, &mut ia, &mut sa, &mut da, &mut ib, &mut sb, &mut db);
    assert_eq!(sa.get::<tcp::Socket>(c4).state(), tcp::State::FinWait2);
    assert_eq!(sa.get::<tcp::Socket>(c4).recv_capacity(), 16 * 1024);

    sb.get_mut::<tcp::Socket>(s4).send_slice(b"late").unwrap();
    sb.tcp_close(s4);
    let t = millis(40_020);
    settle(t, &mut ia, &mut sa, &mut da, &mut ib, &mut sb, &mut db);
    assert_eq!(sa.get::<tcp::Socket>(c4).state(), tcp::State::Closed);
    assert!(sa.get::<tcp::Socket>(c4).closed_with_error());
    assert_eq!(sa.get::<tcp::Socket>(c4).recv_capacity(), 0);
    assert_eq!(sb.get::<tcp::Socket>(s4).state(), tcp::State::Closed);
    assert!(sb.get::<tcp::Socket>(s4).reset_received());
}

#[test]
fn rx_shutdown_wakes_recv_waker() {
    let (mut ia, mut sa, mut da, mut ib, mut sb, mut db) = ip_pair(
        IpCidr::new(LOCAL_V4.into(), 24),
        IpCidr::new(PEER_V4.into(), 24),
    );
    ib.tcp_listen(1, 8080, TcpListenConfig::new(4096, 4096))
        .unwrap();

    let (rx_hits, rx_waker) = CountWaker::pair();
    let client = sa.add(1, tcp_sock(4096, 4096));
    sa.tcp_connect(client, ia.context(), (PEER_V4, 8080), 41_100)
        .unwrap();
    let _server = accept_one(
        secs(0),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );

    sa.get_mut::<tcp::Socket>(client)
        .register_recv_waker(&rx_waker);
    assert_eq!(rx_hits.count(), 0);
    sa.get_mut::<tcp::Socket>(client).set_rx_shutdown();
    assert_eq!(rx_hits.count(), 1);

    sa.tcp_close(client);
    settle(
        millis(10),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    assert_eq!(sa.get::<tcp::Socket>(client).state(), tcp::State::FinWait2);
    sa.get_mut::<tcp::Socket>(client)
        .register_recv_waker(&rx_waker);
    let before = rx_hits.count();
    sa.get_mut::<tcp::Socket>(client).set_rx_shutdown();
    assert_eq!(rx_hits.count(), before + 1);
}

#[test]
fn time_wait_final_ack_survives_tx_buffer_oom_on_entry_and_duplicate_fin() {
    let (mut ia, mut sa, mut da, mut ib, mut sb, mut db) = ip_pair(
        IpCidr::new(LOCAL_V4.into(), 24),
        IpCidr::new(PEER_V4.into(), 24),
    );
    ib.tcp_listen(1, 8080, TcpListenConfig::new(4096, 4096))
        .unwrap();

    // 1. Bare FIN transitioning FinWait2 -> TimeWait while TxToken::consume fails
    //    (tx_buffer_oom) keeps pending_ack armed until submission succeeds.
    let c1 = sa.add(1, tcp_sock(4096, 4096));
    sa.tcp_connect(c1, ia.context(), (PEER_V4, 8080), 43_000)
        .unwrap();
    let t = secs(0);
    let s1 = accept_one(t, &mut ia, &mut sa, &mut da, &mut ib, &mut sb, &mut db);

    sa.tcp_close(c1);
    let t = millis(10);
    settle(t, &mut ia, &mut sa, &mut da, &mut ib, &mut sb, &mut db);
    assert_eq!(sa.get::<tcp::Socket>(c1).state(), tcp::State::FinWait2);
    assert_eq!(sb.get::<tcp::Socket>(s1).state(), tcp::State::CloseWait);

    sb.tcp_close(s1);
    ib.poll(millis(20), &mut db, &mut sb);
    let fin1 = db.drain_tx();
    assert_eq!(fin1.len(), 1);
    assert_eq!(parse_tcp_ip(&fin1[0]).1.control, TcpControl::Fin);

    da.tx_buffer_oom = true;
    da.push_rx(fin1[0].clone());
    ia.poll(millis(20), &mut da, &mut sa);
    assert_eq!(sa.get::<tcp::Socket>(c1).state(), tcp::State::TimeWait);
    assert!(da.drain_tx().is_empty());
    assert_eq!(ia.poll_at(millis(20), &sa), Some(Instant::ZERO));

    // A duplicate FIN arriving while tx_buffer_oom is still active must not clear pending_ack.
    da.push_rx(fin1[0].clone());
    ia.poll(millis(21), &mut da, &mut sa);
    assert!(da.drain_tx().is_empty());
    assert_eq!(ia.poll_at(millis(21), &sa), Some(Instant::ZERO));

    // Once TX allocation recovers, poll() emits the deferred final ACK without
    // waiting for peer FIN retransmission, retiring s1 from LastAck -> Closed.
    da.tx_buffer_oom = false;
    ia.poll(millis(22), &mut da, &mut sa);
    let acks = da.drain_tx();
    assert_eq!(acks.len(), 1);
    assert_eq!(ia.poll_at(millis(22), &sa), Some(millis(10_020)));
    db.push_rx(acks.into_iter().next().unwrap());
    ib.poll(millis(22), &mut db, &mut sb);
    assert_eq!(sb.get::<tcp::Socket>(s1).state(), tcp::State::Closed);

    // Duplicate FIN on an already-committed TIME-WAIT entry under tx_buffer_oom
    // also defers and flushes on recovery; RFC 5961 challenge ACKs do not.
    da.tx_buffer_oom = true;
    da.push_rx(fin1[0].clone());
    ia.poll(millis(30), &mut da, &mut sa);
    assert!(da.drain_tx().is_empty());
    assert_eq!(ia.poll_at(millis(30), &sa), Some(Instant::ZERO));

    da.tx_buffer_oom = false;
    ia.poll(millis(31), &mut da, &mut sa);
    assert_eq!(da.drain_tx().len(), 1);
    assert_eq!(ia.poll_at(millis(31), &sa), Some(millis(10_020)));

    da.tx_buffer_oom = true;
    da.push_rx(build_tcp_ip(
        PEER_V4.into(),
        LOCAL_V4.into(),
        TcpRepr {
            src_port: 8080,
            dst_port: 43_000,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(777_777),
            ack_number: None,
            window_len: 4096,
            window_scale: None,
            max_seg_size: Some(1460),
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        },
    ));
    ia.poll(secs(2), &mut da, &mut sa);
    assert!(da.drain_tx().is_empty());
    assert_eq!(ia.poll_at(secs(2), &sa), Some(millis(10_020)));
    da.tx_buffer_oom = false;

    // 2. Gap-filling payload + FIN entering TimeWait (Socket::process returns
    //    Some(immediate_ack_reply)) under tx_buffer_oom also preserves pending_ack.
    let c2 = sa.add(2, tcp_sock(4096, 4096));
    sa.tcp_connect(c2, ia.context(), (PEER_V4, 8080), 43_001)
        .unwrap();
    let t = secs(20);
    let s2 = accept_one(t, &mut ia, &mut sa, &mut da, &mut ib, &mut sb, &mut db);
    assert!(sb.get_mut::<tcp::Socket>(s2).admit_accepted_rings());
    sb.get_mut::<tcp::Socket>(s2).set_nagle_enabled(false);

    sa.tcp_close(c2);
    let t = millis(20_010);
    settle(t, &mut ia, &mut sa, &mut da, &mut ib, &mut sb, &mut db);
    assert_eq!(sa.get::<tcp::Socket>(c2).state(), tcp::State::FinWait2);

    // Emit [0..4] and [4..8]+FIN separately; drop [0..4] and c2's SACK so s2's
    // RTO coalesces [0..8]+FIN against c2's non-empty out-of-order assembler.
    sb.get_mut::<tcp::Socket>(s2).send_slice(b"1234").unwrap();
    ib.poll(millis(20_020), &mut db, &mut sb);
    assert_eq!(db.drain_tx().len(), 1);

    sb.get_mut::<tcp::Socket>(s2).send_slice(b"5678").unwrap();
    sb.tcp_close(s2);
    ib.poll(millis(20_021), &mut db, &mut sb);
    let ooo_fin = db.drain_tx();
    assert_eq!(ooo_fin.len(), 1);
    da.push_rx(ooo_fin.into_iter().next().unwrap());
    ia.poll(millis(20_021), &mut da, &mut sa);
    assert_eq!(sa.get::<tcp::Socket>(c2).state(), tcp::State::FinWait2);
    assert_eq!(da.drain_tx().len(), 1); // drop SACK ACK

    let rto_at = ib.poll_at(millis(20_021), &sb).unwrap();
    ib.poll(rto_at, &mut db, &mut sb);
    let coalesced = db.drain_tx();
    assert_eq!(coalesced.len(), 1);
    let (_, seg) = parse_tcp_ip(&coalesced[0]);
    assert_eq!(
        (seg.payload, seg.control),
        (&b"12345678"[..], TcpControl::Fin)
    );

    da.tx_buffer_oom = true;
    da.push_rx(coalesced.into_iter().next().unwrap());
    ia.poll(rto_at, &mut da, &mut sa);
    assert_eq!(sa.get::<tcp::Socket>(c2).state(), tcp::State::TimeWait);
    assert!(da.drain_tx().is_empty());
    assert_eq!(ia.poll_at(rto_at, &sa), Some(Instant::ZERO));

    da.tx_buffer_oom = false;
    let t_recover = rto_at + Duration::from_millis(1);
    ia.poll(t_recover, &mut da, &mut sa);
    let acks2 = da.drain_tx();
    assert_eq!(acks2.len(), 1);
    assert_eq!(
        ia.poll_at(t_recover, &sa),
        Some(rto_at + Duration::from_secs(10))
    );
    db.push_rx(acks2.into_iter().next().unwrap());
    ib.poll(t_recover, &mut db, &mut sb);
    assert_eq!(sb.get::<tcp::Socket>(s2).state(), tcp::State::Closed);

    let mut buf = [0u8; 16];
    assert_eq!(sa.get_mut::<tcp::Socket>(c2).recv_slice(&mut buf), Ok(8));
    assert_eq!(&buf[..8], b"12345678");
    assert_eq!(
        sa.get_mut::<tcp::Socket>(c2).recv_slice(&mut buf),
        Err(tcp::RecvError::Finished)
    );
}

#[test]
fn batched_tied_handshake_deadlines_and_time_wait_pending_ack_cursor() {
    // 1. ListenTable: completing a burst of tied-deadline handshakes in one poll
    //    (and mid-batch via poll_ingress_single) updates cached deadlines coherently.
    let mut dev = TestDevice::new(Medium::Ip);
    let mut iface = make_iface(
        &mut dev,
        HardwareAddress::Ip,
        &[IpCidr::new(LOCAL_V4.into(), 24)],
        secs(0),
        |cfg| cfg.tcp_isn_key = [11; 16],
    );
    let mut sockets = SocketSet::new();
    iface
        .tcp_listen(1, (LOCAL_V4, 8080), TcpListenConfig::new(16_384, 16_384))
        .unwrap();

    let seg = |src_port, control, seq, ack| {
        build_tcp_ip(
            PEER_V4.into(),
            LOCAL_V4.into(),
            TcpRepr {
                src_port,
                dst_port: 8080,
                control,
                seq_number: seq,
                ack_number: ack,
                window_len: 8192,
                window_scale: None,
                max_seg_size: (control == TcpControl::Syn).then_some(1460),
                sack_permitted: false,
                sack_ranges: [None, None, None],
                timestamp: None,
                payload: &[],
            },
        )
    };

    // 4 tied SYNs at 100ms, 2 tied SYNs at 400ms.
    for i in 0..4u16 {
        dev.push_rx(seg(
            42_000 + i,
            TcpControl::Syn,
            TcpSeqNumber(1000 * i32::from(i + 1)),
            None,
        ));
    }
    iface.poll(millis(100), &mut dev, &mut sockets);
    let early_synacks = dev.drain_tx();
    assert_eq!(early_synacks.len(), 4);
    let early_iss: Vec<TcpSeqNumber> = early_synacks
        .iter()
        .map(|f| parse_tcp_ip(f).1.seq_number)
        .collect();

    for i in 4..6u16 {
        dev.push_rx(seg(
            42_000 + i,
            TcpControl::Syn,
            TcpSeqNumber(1000 * i32::from(i + 1)),
            None,
        ));
    }
    iface.poll(millis(400), &mut dev, &mut sockets);
    let late_synacks = dev.drain_tx();
    assert_eq!(late_synacks.len(), 2);
    let late_iss: Vec<TcpSeqNumber> = late_synacks
        .iter()
        .map(|f| parse_tcp_ip(f).1.seq_number)
        .collect();
    assert_eq!(iface.poll_at(millis(400), &sockets), Some(millis(1_100)));

    // Complete 3 of 4 tied 100ms handshakes in one poll: 4th keeps 1_100ms / 15_100ms.
    for (i, &iss) in early_iss.iter().take(3).enumerate() {
        dev.push_rx(seg(
            42_000 + i as u16,
            TcpControl::None,
            TcpSeqNumber(1000 * (i as i32 + 1) + 1),
            Some(iss + 1),
        ));
    }
    iface.poll(millis(500), &mut dev, &mut sockets);
    while let Some(acc) = iface.pop_tcp_accepted() {
        let _ = sockets.remove(acc.handle);
    }
    assert_eq!(iface.tcp_half_open_len(), 3);
    assert_eq!(iface.poll_at(millis(500), &sockets), Some(millis(1_100)));
    assert_eq!(
        iface.poll_maintenance_at(millis(500), &sockets),
        Some(millis(15_100))
    );

    // Complete 4th 100ms handshake via a single `poll_ingress_single` (before draining
    // RX to `None`) and query `poll_maintenance_at` + `poll_at` directly.
    dev.push_rx(seg(
        42_003,
        TcpControl::None,
        TcpSeqNumber(4_001),
        Some(early_iss[3] + 1),
    ));
    assert_eq!(
        iface.poll_ingress_single(millis(550), &mut dev, &mut sockets),
        moto_netstack::iface::PollIngressSingleResult::SocketStateChanged
    );
    let acc4 = iface.pop_tcp_accepted().unwrap();
    let _ = sockets.remove(acc4.handle);
    assert_eq!(
        iface.poll_maintenance_at(millis(550), &sockets),
        Some(millis(15_400))
    );
    assert_eq!(iface.poll_at(millis(550), &sockets), Some(millis(1_400)));

    // Complete remaining 2 tied 400ms handshakes in one poll -> empty deadlines.
    for (i, &iss) in late_iss.iter().enumerate() {
        dev.push_rx(seg(
            42_004 + i as u16,
            TcpControl::None,
            TcpSeqNumber(1000 * (i as i32 + 5) + 1),
            Some(iss + 1),
        ));
    }
    iface.poll(millis(600), &mut dev, &mut sockets);
    while let Some(acc) = iface.pop_tcp_accepted() {
        let _ = sockets.remove(acc.handle);
    }
    assert_eq!(iface.tcp_half_open_len(), 0);
    assert_eq!(iface.poll_at(millis(600), &sockets), None);
    assert_eq!(iface.poll_maintenance_at(millis(600), &sockets), None);

    // 2. TimeWaitTable pending-ACK cursor: consecutive deferred drain behind older
    //    entries, wraparound to an older duplicate-FIN entry, and pending-head eviction.
    let mut da = TestDevice::new(Medium::Ip);
    let mut db = TestDevice::new(Medium::Ip);
    let mut ia = make_iface(
        &mut da,
        HardwareAddress::Ip,
        &[IpCidr::new(LOCAL_V4.into(), 24)],
        secs(0),
        |cfg| {
            cfg.time_wait_capacity = 4;
            cfg.tcp_isn_key = [12; 16];
        },
    );
    let mut ib = make_iface(
        &mut db,
        HardwareAddress::Ip,
        &[IpCidr::new(PEER_V4.into(), 24)],
        secs(0),
        |cfg| cfg.tcp_isn_key = [13; 16],
    );
    let (mut sa, mut sb) = (SocketSet::new(), SocketSet::new());
    ib.tcp_listen(1, 8080, TcpListenConfig::new(4096, 4096))
        .unwrap();

    let mut fins = Vec::new();
    for i in 0..5u16 {
        let port = 45_000 + i;
        let c = sa.add(u64::from(i + 1), tcp_sock(4096, 4096));
        sa.tcp_connect(c, ia.context(), (PEER_V4, 8080), port)
            .unwrap();
        let s = accept_one(
            secs(0),
            &mut ia,
            &mut sa,
            &mut da,
            &mut ib,
            &mut sb,
            &mut db,
        );
        sa.tcp_close(c);
        settle(
            secs(0),
            &mut ia,
            &mut sa,
            &mut da,
            &mut ib,
            &mut sb,
            &mut db,
        );
        sb.tcp_close(s);
        ib.poll(secs(0), &mut db, &mut sb);
        let fin = db.drain_tx().into_iter().next().unwrap();
        let _ = sb.remove(s);
        fins.push((c, port, fin));
    }

    // [0, 1] enter TimeWait with immediate ACK; [2, 3] enter under tx_capacity = 0.
    for &(c, _, ref fin) in &fins[..2] {
        da.push_rx(fin.clone());
        ia.poll(secs(0), &mut da, &mut sa);
        assert_eq!(da.drain_tx().len(), 1);
        let _ = sa.remove(c);
    }
    da.tx_capacity = Some(0);
    for &(c, _, ref fin) in &fins[2..4] {
        da.push_rx(fin.clone());
        ia.poll(millis(10), &mut da, &mut sa);
        let _ = sa.remove(c);
    }
    assert!(da.drain_tx().is_empty());
    assert_eq!(ia.poll_at(millis(10), &sa), Some(Instant::ZERO));

    // Partial drain (1 packet) emits [2] (45_002) and leaves cursor at [3] (45_003).
    da.tx_capacity = Some(1);
    ia.poll(millis(11), &mut da, &mut sa);
    let tx1 = da.drain_tx();
    assert_eq!(tx1.len(), 1);
    assert_eq!(parse_tcp_ip(&tx1[0]).1.src_port, 45_002);
    assert_eq!(ia.poll_at(millis(11), &sa), Some(Instant::ZERO));

    // Duplicate FIN on older [0] (45_000, ahead of cursor [3]) under tx_capacity = 0,
    // then full drain emits [3] followed by wrapped-around [0].
    da.tx_capacity = Some(0);
    da.push_rx(fins[0].2.clone());
    ia.poll(millis(12), &mut da, &mut sa);
    assert!(da.drain_tx().is_empty());

    da.tx_capacity = None;
    ia.poll(millis(13), &mut da, &mut sa);
    let tx2: Vec<u16> = da
        .drain_tx()
        .iter()
        .map(|f| parse_tcp_ip(f).1.src_port)
        .collect();
    assert_eq!(tx2, vec![45_003, 45_000]);
    assert_eq!(ia.poll_at(millis(13), &sa), Some(secs(10)));

    // Re-arm head [0] (45_000) and [1] (45_001) under tx_capacity = 0, then insert 5th
    // entry [4] (45_004) evicting pending head [0]: cursor advances cleanly to [1].
    da.tx_capacity = Some(0);
    da.push_rx(fins[0].2.clone());
    da.push_rx(fins[1].2.clone());
    da.push_rx(fins[4].2.clone());
    ia.poll(millis(20), &mut da, &mut sa);
    let _ = sa.remove(fins[4].0);
    assert!(da.drain_tx().is_empty());

    da.tx_capacity = None;
    ia.poll(millis(21), &mut da, &mut sa);
    let tx3: Vec<u16> = da
        .drain_tx()
        .iter()
        .map(|f| parse_tcp_ip(f).1.src_port)
        .collect();
    assert_eq!(tx3, vec![45_001, 45_004]);
    assert_eq!(ia.poll_at(millis(21), &sa), Some(secs(10)));
}

#[test]
fn single_segment_egress_parks_in_one_pass_while_burst_stays_ready() {
    let (mut ia, mut sa, mut da, mut ib, mut sb, mut db) = ip_pair(
        IpCidr::new(LOCAL_V4.into(), 24),
        IpCidr::new(PEER_V4.into(), 24),
    );
    ib.tcp_listen(1, (PEER_V4, 8080), TcpListenConfig::new(65_536, 65_536))
        .unwrap();
    let client = sa.add(10, tcp_sock(65_536, 65_536));
    sa.tcp_connect(client, ia.context(), (PEER_V4, 8080), (LOCAL_V4, 40_000))
        .unwrap();
    let server = accept_one(
        secs(0),
        &mut ia,
        &mut sa,
        &mut da,
        &mut ib,
        &mut sb,
        &mut db,
    );
    assert!(sb.get_mut::<tcp::Socket>(server).admit_accepted_rings());
    sa.get_mut::<tcp::Socket>(client).set_nagle_enabled(false);
    sb.get_mut::<tcp::Socket>(server).set_nagle_enabled(false);

    // Single 64-byte write parks `poll_index` to the retransmit deadline on the
    // first `poll_egress` pass rather than leaving `PollAt::Now` cached.
    let now = millis(20);
    assert_eq!(
        sa.get_mut::<tcp::Socket>(client).send_slice(&[0x5a; 64]),
        Ok(64)
    );
    assert_eq!(
        ia.poll_egress(now, &mut da, &mut sa),
        PollResult::SocketStateChanged
    );
    assert_eq!(da.tx_queue.len(), 1);
    assert!(ia.poll_at(now, &sa).is_some_and(|at| at > now));
    assert_eq!(ia.poll_egress(now, &mut da, &mut sa), PollResult::None);

    // Deliver request, echo 64 bytes back, and verify server parks in one pass too.
    for pkt in da.drain_tx() {
        db.push_rx(pkt);
    }
    ib.poll(now, &mut db, &mut sb);
    let mut rx = [0u8; 64];
    assert_eq!(
        sb.get_mut::<tcp::Socket>(server).recv_slice(&mut rx),
        Ok(64)
    );
    assert_eq!(sb.get_mut::<tcp::Socket>(server).send_slice(&rx), Ok(64));
    assert_eq!(
        ib.poll_egress(now, &mut db, &mut sb),
        PollResult::SocketStateChanged
    );
    assert!(ib.poll_at(now, &sb).is_some_and(|at| at > now));
    for pkt in db.drain_tx() {
        da.push_rx(pkt);
    }
    ia.poll(now, &mut da, &mut sa);
    assert_eq!(
        sa.get_mut::<tcp::Socket>(client).recv_slice(&mut rx),
        Ok(64)
    );

    // Multi-segment burst keeps `PollAt::Now` cached across intermediate
    // passes and parks cleanly once the final segment goes out.
    let burst = vec![0xa5u8; 3 * 1460];
    assert_eq!(
        sa.get_mut::<tcp::Socket>(client).send_slice(&burst),
        Ok(burst.len())
    );
    assert_eq!(
        ia.poll_egress(now, &mut da, &mut sa),
        PollResult::SocketStateChanged
    );
    assert_eq!(da.tx_queue.len(), 1);
    assert_eq!(ia.poll_at(now, &sa), Some(Instant::ZERO));
    assert_eq!(
        ia.poll(now, &mut da, &mut sa),
        PollResult::SocketStateChanged
    );
    assert_eq!(da.tx_queue.len(), 3);
    assert!(ia.poll_at(now, &sa).is_some_and(|at| at > now));
}

#[cfg(feature = "medium-ethernet")]
#[test]
fn time_wait_final_ack_parks_during_neighbor_resolution_without_blocking_egress() {
    use common::{LOCAL_MAC, PEER_MAC, ROUTER_MAC, eth_wrap};

    type Node = (Interface, SocketSet, TestDevice);
    const WARM_V4: Ipv4Address = Ipv4Address::new(192, 0, 2, 3);
    const WARM_MAC: EthernetAddress = EthernetAddress([0x52, 0x54, 0, 0, 0, 3]);
    const GW_V4: Ipv4Address = Ipv4Address::new(192, 0, 2, 254);
    const OFFLINK_V4: Ipv4Address = Ipv4Address::new(203, 0, 113, 5);

    let mk = |mac, cidr, listen: bool, rate_limit: u32| -> Node {
        let mut dev = TestDevice::new(Medium::Ethernet);
        let mut iface = make_iface(
            &mut dev,
            HardwareAddress::Ethernet(mac),
            &[cidr],
            secs(0),
            |c| {
                c.discovery_silent_time = Duration::from_secs(1);
                c.neighbor_solicit_rate_limit = rate_limit;
            },
        );
        if listen {
            iface
                .tcp_listen(1, 8080, TcpListenConfig::new(4096, 4096))
                .unwrap();
        }
        (iface, SocketSet::new(), dev)
    };
    let relay = |t, src: &mut Node, dst: &mut Node| {
        for f in src.2.drain_tx() {
            dst.2.push_rx(f);
        }
        dst.0.poll(t, &mut dst.2, &mut dst.1);
    };
    let arp_reply = |src_mac, src_ip| {
        let repr = ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Reply,
            source_hardware_addr: src_mac,
            source_protocol_addr: src_ip,
            target_hardware_addr: LOCAL_MAC,
            target_protocol_addr: LOCAL_V4,
        };
        let mut buf = vec![0u8; repr.buffer_len()];
        repr.emit(&mut ArpPacket::new_unchecked(&mut buf));
        eth_wrap(src_mac, LOCAL_MAC, EthernetProtocol::Arp, &buf)
    };
    let tcp_eth = |src_mac, src_ip: Ipv4Address, dst_port, ctl, seq, ack| {
        let ip = build_tcp_ip(
            src_ip.into(),
            LOCAL_V4.into(),
            TcpRepr {
                src_port: 8080,
                dst_port,
                control: ctl,
                seq_number: seq,
                ack_number: ack,
                window_len: 4096,
                window_scale: None,
                max_seg_size: None,
                sack_permitted: false,
                sack_ranges: [None; 3],
                timestamp: None,
                payload: &[],
            },
        );
        eth_wrap(src_mac, LOCAL_MAC, EthernetProtocol::Ipv4, &ip)
    };
    let half_close_fin = |t, id, port, peer: IpAddress, a: &mut Node, b: &mut Node| {
        let c = a.1.add(id, tcp_sock(4096, 4096));
        a.1.tcp_connect(c, a.0.context(), (peer, 8080), port)
            .unwrap();
        let s = accept_one(
            t, &mut a.0, &mut a.1, &mut a.2, &mut b.0, &mut b.1, &mut b.2,
        );
        a.1.tcp_close(c);
        settle(
            t + Duration::from_millis(10),
            &mut a.0,
            &mut a.1,
            &mut a.2,
            &mut b.0,
            &mut b.1,
            &mut b.2,
        );
        b.1.tcp_close(s);
        b.0.poll(t + Duration::from_millis(20), &mut b.2, &mut b.1);
        assert_eq!(b.1.get::<tcp::Socket>(s).state(), tcp::State::LastAck);
        (c, s, b.2.drain_tx().into_iter().next().unwrap())
    };
    let eth_type = |f: &[u8]| EthernetFrame::new_checked(f).unwrap().ethertype();

    // 1. IPv4: unrelated address flush, non-blocking warm egress, parked ingress-error
    //    preservation, 3-probe cap, re-arm on FIN RTO, and split ingress/egress wake.
    let v4 = |ip: Ipv4Address| IpCidr::new(ip.into(), 24);
    let (mut a, mut b, mut c) = (
        mk(LOCAL_MAC, v4(LOCAL_V4), false, 0),
        mk(PEER_MAC, v4(PEER_V4), true, 0),
        mk(WARM_MAC, v4(WARM_V4), true, 0),
    );
    let (c1, s1, fin1) = half_close_fin(secs(0), 1, 46_000, PEER_V4.into(), &mut a, &mut b);
    a.0.update_ip_addrs(|addrs| addrs.push(v4(Ipv4Address::new(198, 51, 100, 1))));
    let c2 = a.1.add(2, tcp_sock(4096, 4096));
    a.1.tcp_connect(c2, a.0.context(), (WARM_V4, 8080), 46_001)
        .unwrap();
    let s2 = accept_one(
        millis(15),
        &mut a.0,
        &mut a.1,
        &mut a.2,
        &mut c.0,
        &mut c.1,
        &mut c.2,
    );
    a.1.get_mut::<tcp::Socket>(c2).set_nagle_enabled(false);
    c.1.get_mut::<tcp::Socket>(s2).set_ack_delay(None);

    a.2.push_rx(fin1.clone());
    a.0.poll(millis(20), &mut a.2, &mut a.1);
    assert_eq!(a.1.get::<tcp::Socket>(c1).state(), tcp::State::TimeWait);
    assert_eq!(eth_type(&a.2.drain_tx()[0]), EthernetProtocol::Arp);
    assert_eq!(a.0.poll_at(millis(20), &a.1), Some(millis(1_020)));
    assert_eq!(
        a.0.poll_maintenance_at(millis(20), &a.1),
        Some(millis(10_020))
    );

    // Warm socket c2 transmits unblocked; unrelated ARP & duplicate FIN preserve parked state.
    assert_eq!(a.1.get_mut::<tcp::Socket>(c2).send_slice(b"ok"), Ok(2));
    settle(
        millis(25),
        &mut a.0,
        &mut a.1,
        &mut a.2,
        &mut c.0,
        &mut c.1,
        &mut c.2,
    );
    assert_eq!(
        c.1.get_mut::<tcp::Socket>(s2).recv_slice(&mut [0u8; 4]),
        Ok(2)
    );
    a.2.push_rx(arp_reply(
        EthernetAddress([0x52, 0x54, 0, 0, 0, 4]),
        Ipv4Address::new(192, 0, 2, 4),
    ));
    a.0.poll(millis(30), &mut a.2, &mut a.1);
    for (cap, oom, at) in [
        (Some(0), false, millis(400)),
        (None, true, millis(450)),
        (None, false, millis(500)),
    ] {
        a.2.tx_capacity = cap;
        a.2.tx_buffer_oom = oom;
        a.2.push_rx(fin1.clone());
        a.0.poll(at, &mut a.2, &mut a.1);
        assert!(a.2.drain_tx().is_empty());
        assert_eq!(a.0.poll_at(at, &a.1), Some(millis(1_020)));
    }

    // 3-probe cap: probes #2 and #3 go out; 3_020ms retires pending ACK back to 10s expiry.
    for (at, next_at) in [
        (millis(1_020), millis(2_020)),
        (millis(2_020), millis(3_020)),
    ] {
        assert_eq!(a.0.poll_at(at, &a.1), Some(Instant::ZERO));
        a.0.poll(at, &mut a.2, &mut a.1);
        assert_eq!(a.2.drain_tx().len(), 1);
        assert_eq!(a.0.poll_at(at, &a.1), Some(next_at));
    }
    a.0.poll(millis(3_020), &mut a.2, &mut a.1);
    assert!(a.2.drain_tx().is_empty());
    assert_eq!(a.0.poll_at(millis(3_020), &a.1), Some(millis(10_020)));

    // Retransmitted FIN re-arms fresh discovery; split ingress/egress closes B immediately.
    a.2.push_rx(fin1);
    a.0.poll(secs(4), &mut a.2, &mut a.1);
    relay(millis(25), &mut a, &mut b);
    a.2.push_rx(b.2.drain_tx().into_iter().next().unwrap());
    a.0.poll_ingress_single(millis(4_005), &mut a.2, &mut a.1);
    assert_eq!(a.0.poll_at(millis(4_005), &a.1), Some(Instant::ZERO));
    assert_eq!(
        a.0.poll_egress(millis(4_005), &mut a.2, &mut a.1),
        PollResult::SocketStateChanged
    );
    relay(millis(30), &mut a, &mut b);
    assert_eq!(b.1.get::<tcp::Socket>(s1).state(), tcp::State::Closed);

    // 2. IPv6 NDP cold-cache final ACK after unrelated address flush.
    #[cfg(feature = "proto-ipv6")]
    {
        let (a6_ip, b6_ip) = (
            IpAddress::v6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            IpAddress::v6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
        );
        let (mut a6, mut b6) = (
            mk(LOCAL_MAC, IpCidr::new(a6_ip, 64), false, 0),
            mk(PEER_MAC, IpCidr::new(b6_ip, 64), true, 0),
        );
        let (_c6, s6, fin6) = half_close_fin(secs(0), 1, 46_100, b6_ip, &mut a6, &mut b6);
        a6.0.update_ip_addrs(|addrs| {
            addrs.push(IpCidr::new(
                IpAddress::v6(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1),
                64,
            ))
        });
        a6.2.push_rx(fin6);
        a6.0.poll(millis(20), &mut a6.2, &mut a6.1);
        assert_eq!(a6.0.poll_at(millis(20), &a6.1), Some(millis(1_020)));
        relay(millis(25), &mut a6, &mut b6);
        relay(millis(30), &mut b6, &mut a6);
        relay(millis(35), &mut a6, &mut b6);
        assert_eq!(b6.1.get::<tcp::Socket>(s6).state(), tcp::State::Closed);
    }

    // 3. Off-link peer routed via gateway wakes when the gateway's ARP completes.
    let mut g = mk(LOCAL_MAC, v4(LOCAL_V4), false, 0);
    let _ = g.0.routes_mut().add_default_ipv4_route(GW_V4);
    g.2.push_rx(arp_reply(ROUTER_MAC, GW_V4));
    g.0.poll(secs(0), &mut g.2, &mut g.1);
    let cg = g.1.add(1, tcp_sock(4096, 4096));
    g.1.tcp_connect(cg, g.0.context(), (OFFLINK_V4, 8080), 46_200)
        .unwrap();
    g.0.poll(secs(0), &mut g.2, &mut g.1);
    let syn_seq = parse_tcp_ip(
        EthernetFrame::new_checked(&g.2.drain_tx()[0])
            .unwrap()
            .payload(),
    )
    .1
    .seq_number;
    g.2.push_rx(tcp_eth(
        ROUTER_MAC,
        OFFLINK_V4,
        46_200,
        TcpControl::Syn,
        TcpSeqNumber(500),
        Some(syn_seq + 1),
    ));
    g.0.poll(millis(5), &mut g.2, &mut g.1);
    g.2.drain_tx();
    g.1.tcp_close(cg);
    g.0.poll(millis(10), &mut g.2, &mut g.1);
    g.2.drain_tx();
    g.0.update_ip_addrs(|_| {});
    g.2.push_rx(tcp_eth(
        ROUTER_MAC,
        OFFLINK_V4,
        46_200,
        TcpControl::Fin,
        TcpSeqNumber(501),
        Some(syn_seq + 2),
    ));
    g.0.poll(millis(20), &mut g.2, &mut g.1);
    assert_eq!(eth_type(&g.2.drain_tx()[0]), EthernetProtocol::Arp);
    g.2.push_rx(arp_reply(ROUTER_MAC, GW_V4));
    g.0.poll(millis(25), &mut g.2, &mut g.1);
    assert_eq!(
        EthernetFrame::new_checked(&g.2.drain_tx()[0])
            .unwrap()
            .dst_addr(),
        ROUTER_MAC
    );

    // 4. Mixed ready queue + Deferred rate-limit recovery, plus Ready/Parked cleanup.
    let (mut m, mut p1, mut p2) = (
        mk(LOCAL_MAC, v4(LOCAL_V4), false, 1),
        mk(PEER_MAC, v4(PEER_V4), true, 0),
        mk(WARM_MAC, v4(WARM_V4), true, 0),
    );
    let (_mc1, ms1, mfin1) = half_close_fin(secs(0), 1, 47_000, PEER_V4.into(), &mut m, &mut p1);
    m.0.update_ip_addrs(|_| {});
    let (_mc2, ms2, mfin2) = half_close_fin(secs(1), 2, 47_001, WARM_V4.into(), &mut m, &mut p2);
    let probe = m.1.add(3, tcp_sock(512, 512));
    m.1.tcp_connect(
        probe,
        m.0.context(),
        (Ipv4Address::new(192, 0, 2, 99), 80),
        47_002,
    )
    .unwrap();
    m.0.poll(secs(2), &mut m.2, &mut m.1);
    assert_eq!(m.2.drain_tx().len(), 1);
    let _ = m.1.remove(probe);

    m.2.tx_capacity = Some(0);
    m.2.push_rx(mfin1);
    m.2.push_rx(mfin2);
    m.0.poll(millis(2_010), &mut m.2, &mut m.1);
    m.2.tx_capacity = None;
    m.0.poll(millis(2_015), &mut m.2, &mut m.1);
    assert_eq!(m.0.take_neighbor_solicit_suppressed(), 1);
    assert_eq!(m.0.poll_at(millis(2_015), &m.1), Some(millis(3_015)));
    relay(secs(2), &mut m, &mut p2);
    assert_eq!(p2.1.get::<tcp::Socket>(ms2).state(), tcp::State::Closed);

    m.0.poll(millis(3_015), &mut m.2, &mut m.1);
    relay(millis(25), &mut m, &mut p1);
    relay(millis(3_020), &mut p1, &mut m);
    relay(millis(30), &mut m, &mut p1);
    assert_eq!(p1.1.get::<tcp::Socket>(ms1).state(), tcp::State::Closed);

    for mode in 0..5u8 {
        let (mut x, mut y) = (
            mk(LOCAL_MAC, v4(LOCAL_V4), false, 0),
            mk(PEER_MAC, v4(PEER_V4), true, 0),
        );
        let (cx, _sy, fin) = half_close_fin(
            secs(0),
            10 + u64::from(mode),
            47_200 + u16::from(mode),
            PEER_V4.into(),
            &mut x,
            &mut y,
        );
        let fin_seq = parse_tcp_ip(EthernetFrame::new_checked(&fin).unwrap().payload())
            .1
            .seq_number;
        if mode == 0 {
            x.2.tx_capacity = Some(0);
            x.2.push_rx(fin);
            x.0.poll(millis(20), &mut x.2, &mut x.1);
            assert_eq!(x.0.poll_at(millis(20), &x.1), Some(Instant::ZERO));
            x.0.update_ip_addrs(|addrs| addrs.clear());
            assert_eq!(x.0.poll_at(millis(20), &x.1), Some(millis(10_020)));
            continue;
        }
        x.0.update_ip_addrs(|_| {});
        x.2.push_rx(fin);
        x.0.poll(millis(20), &mut x.2, &mut x.1);
        assert_eq!(x.2.drain_tx().len(), 1);
        match mode {
            1 => {
                x.0.update_ip_addrs(|addrs| addrs.clear());
                assert_eq!(x.0.poll_at(millis(30), &x.1), Some(millis(10_020)));
            }
            2 => {
                assert!(x.0.remove_time_wait_by_id(u64::from(cx)));
                assert_eq!(x.0.poll_at(millis(30), &x.1), None);
            }
            3 => {
                x.2.push_rx(tcp_eth(
                    PEER_MAC,
                    PEER_V4,
                    47_203,
                    TcpControl::Rst,
                    fin_seq + 1,
                    None,
                ));
                x.0.poll(millis(30), &mut x.2, &mut x.1);
                assert_eq!(x.0.poll_at(millis(30), &x.1), None);
            }
            4 => {
                x.0.poll_egress(millis(10_020), &mut x.2, &mut x.1);
                assert!(x.2.drain_tx().is_empty());
                assert_eq!(x.0.poll_at(millis(10_020), &x.1), None);
            }
            _ => unreachable!(),
        }
    }

    // 5. Batched neighbor reconcile: shared-deadline parked ACKs across two peers,
    //    a later unresolved peer, mid-batch OOM duplicate FIN, and local-IP removal
    //    clearing Parked + Ready (advancing ready_cursor to a surviving Ready ACK).
    {
        use moto_netstack::iface::PollIngressSingleResult;

        const PEER3_V4: Ipv4Address = Ipv4Address::new(192, 0, 2, 4);
        const PEER3_MAC: EthernetAddress = EthernetAddress([0x52, 0x54, 0, 0, 0, 4]);
        const ALT_LOCAL_V4: Ipv4Address = Ipv4Address::new(198, 51, 100, 1);
        const ALT_PEER_V4: Ipv4Address = Ipv4Address::new(198, 51, 100, 2);
        const ALT_MAC: EthernetAddress = EthernetAddress([0x52, 0x54, 0, 0, 0, 5]);

        let (mut ba, mut p1, mut p2, mut p3, mut pe) = (
            mk(LOCAL_MAC, v4(LOCAL_V4), false, 0),
            mk(PEER_MAC, v4(PEER_V4), true, 0),
            mk(WARM_MAC, v4(WARM_V4), true, 0),
            mk(PEER3_MAC, v4(PEER3_V4), true, 0),
            mk(ALT_MAC, v4(ALT_PEER_V4), true, 0),
        );
        ba.0.update_ip_addrs(|addrs| addrs.push(v4(ALT_LOCAL_V4)));

        let (_, sb1, fin_b1) = half_close_fin(secs(0), 1, 48_000, PEER_V4.into(), &mut ba, &mut p1);
        let (_, sb2, fin_b2) = half_close_fin(secs(0), 2, 48_001, PEER_V4.into(), &mut ba, &mut p1);
        let (_, sc1, fin_c1) = half_close_fin(secs(0), 3, 48_002, WARM_V4.into(), &mut ba, &mut p2);
        let (_, _sd, fin_d) = half_close_fin(secs(0), 4, 48_003, PEER3_V4.into(), &mut ba, &mut p3);
        let (_, _se1, fin_e_parked) =
            half_close_fin(secs(0), 5, 48_004, ALT_PEER_V4.into(), &mut ba, &mut pe);
        let (_, _se2, fin_e_ready) =
            half_close_fin(secs(0), 6, 48_005, ALT_PEER_V4.into(), &mut ba, &mut pe);
        let (_, sb3, fin_b_ready) =
            half_close_fin(secs(0), 7, 48_006, PEER_V4.into(), &mut ba, &mut p1);

        // Park 3 ACKs at 1_100ms across p1 & p2, plus 2 later ACKs at 1_300ms (p3 & ALT_LOCAL_V4).
        ba.0.update_ip_addrs(|_| {});
        for fin in [&fin_b1, &fin_b2, &fin_c1] {
            ba.2.push_rx(fin.clone());
        }
        ba.0.poll(millis(100), &mut ba.2, &mut ba.1);
        assert_eq!(ba.2.drain_tx().len(), 2);
        ba.2.push_rx(fin_d);
        ba.2.push_rx(fin_e_parked);
        ba.0.poll(millis(300), &mut ba.2, &mut ba.1);
        assert_eq!(ba.2.drain_tx().len(), 2);
        assert_eq!(ba.0.poll_at(millis(300), &ba.1), Some(millis(1_100)));

        // Defer Ready ACKs on ALT_LOCAL_V4 (at ready_cursor) then LOCAL_V4; removing ALT_LOCAL_V4
        // clears both Parked and Ready on ALT_LOCAL_V4 while advancing ready_cursor to fin_b_ready.
        ba.2.tx_capacity = Some(0);
        ba.2.push_rx(fin_e_ready);
        ba.2.push_rx(fin_b_ready);
        ba.0.poll(millis(350), &mut ba.2, &mut ba.1);
        ba.2.tx_capacity = None;
        ba.0.update_ip_addrs(|addrs| addrs.retain(|x| x.address() == LOCAL_V4.into()));
        assert_eq!(ba.0.poll_at(millis(350), &ba.1), Some(Instant::ZERO));

        // Egress attempts only surviving fin_b_ready (parks at 1_350ms; earliest stays 1_100ms).
        assert_eq!(
            ba.0.poll_egress(millis(350), &mut ba.2, &mut ba.1),
            PollResult::None
        );
        assert_eq!(ba.2.drain_tx().len(), 1);
        assert_eq!(ba.0.poll_at(millis(350), &ba.1), Some(millis(1_100)));

        // Multi-frame ARP batch for p1 & p2 + mid-batch OOM duplicate FIN wakes all 4 ACKs at once.
        ba.2.tx_buffer_oom = true;
        ba.2.push_rx(arp_reply(PEER_MAC, PEER_V4));
        ba.2.push_rx(arp_reply(WARM_MAC, WARM_V4));
        ba.2.push_rx(fin_b1);
        while ba.0.poll_ingress_single(millis(400), &mut ba.2, &mut ba.1)
            != PollIngressSingleResult::None
        {}
        ba.2.tx_buffer_oom = false;
        assert!(ba.2.drain_tx().is_empty());

        assert_eq!(ba.0.poll_at(millis(400), &ba.1), Some(Instant::ZERO));
        assert_eq!(
            ba.0.poll_egress(millis(400), &mut ba.2, &mut ba.1),
            PollResult::SocketStateChanged
        );
        let emitted = ba.2.drain_tx();
        assert_eq!(emitted.len(), 4);
        for frame in emitted {
            let dst = EthernetFrame::new_checked(&frame).unwrap().dst_addr();
            if dst == PEER_MAC {
                p1.2.push_rx(frame);
            } else {
                assert_eq!(dst, WARM_MAC);
                p2.2.push_rx(frame);
            }
        }
        p1.0.poll(millis(405), &mut p1.2, &mut p1.1);
        p2.0.poll(millis(405), &mut p2.2, &mut p2.1);
        for s in [sb1, sb2, sb3] {
            assert_eq!(p1.1.get::<tcp::Socket>(s).state(), tcp::State::Closed);
        }
        assert_eq!(p2.1.get::<tcp::Socket>(sc1).state(), tcp::State::Closed);
        assert_eq!(ba.0.poll_at(millis(400), &ba.1), Some(millis(1_300)));
    }
}

#[test]
fn listen_table_skips_empty_failed_connections_and_preserves_half_close_and_data() {
    let mut dev = TestDevice::new(Medium::Ip);
    let mut iface = make_iface(
        &mut dev,
        HardwareAddress::Ip,
        &[IpCidr::new(LOCAL_V4.into(), 24)],
        secs(0),
        |cfg| {
            cfg.tcp_isn_key = [41; 16];
            cfg.tcp_cookie_key = [42; 16];
            cfg.tcp_max_half_open_global = 16;
            cfg.tcp_max_half_open_per_listener = 16;
            cfg.tcp_max_backlog_global = 1;
            cfg.tcp_max_backlog_per_listener = 1;
        },
    );
    let mut sockets = SocketSet::new();
    let mut listen_cfg = TcpListenConfig::new(64 * 1024, 64 * 1024);
    listen_cfg.timeout = Some(Duration::from_secs(5));
    iface.tcp_listen(1, (LOCAL_V4, 8080), listen_cfg).unwrap();

    let seg = |src_port, control, seq, ack, payload: &'static [u8]| {
        build_tcp_ip(
            PEER_V4.into(),
            LOCAL_V4.into(),
            TcpRepr {
                src_port,
                dst_port: 8080,
                control,
                seq_number: seq,
                ack_number: ack,
                window_len: 16_384,
                window_scale: None,
                max_seg_size: (control == TcpControl::Syn).then_some(1460),
                sack_permitted: false,
                sack_ranges: [None, None, None],
                timestamp: None,
                payload,
            },
        )
    };
    let syn_and_get_synack = |iface: &mut Interface,
                              dev: &mut TestDevice,
                              sockets: &mut SocketSet,
                              t: Instant,
                              src_port: u16,
                              isn: i32| {
        dev.push_rx(seg(src_port, TcpControl::Syn, TcpSeqNumber(isn), None, &[]));
        iface.poll(t, dev, sockets);
        let frames = dev.drain_tx();
        assert_eq!(frames.len(), 1);
        let (_, sa) = parse_tcp_ip(&frames[0]);
        assert_eq!((sa.dst_port, sa.control), (src_port, TcpControl::Syn));
        (sa.ack_number.unwrap(), sa.seq_number + 1)
    };

    // 1. Same-poll 3WHS ACK + empty RST releases both the 16 KiB socket and
    //    the single shared backlog slot so a second client in the same batch promotes.
    let (p1, s1) = syn_and_get_synack(&mut iface, &mut dev, &mut sockets, millis(0), 51_001, 1000);
    let (p2, s2) = syn_and_get_synack(&mut iface, &mut dev, &mut sockets, millis(1), 51_002, 2000);
    dev.push_rx(seg(51_001, TcpControl::None, p1, Some(s1), &[]));
    dev.push_rx(seg(51_001, TcpControl::Rst, p1, None, &[]));
    dev.push_rx(seg(51_002, TcpControl::None, p2, Some(s2), &[]));
    iface.poll(millis(10), &mut dev, &mut sockets);
    assert_eq!(iface.take_tcp_accept_overflow(), 0);
    assert_eq!(sockets.iter().count(), 1);
    let acc2 = iface
        .pop_tcp_accepted()
        .expect("second client must promote");
    assert_eq!(acc2.remote.port, 51_002);
    assert_eq!(iface.pop_tcp_accepted(), None);
    let _ = sockets.remove(acc2.handle);

    // 2. Empty RST on an unpopped connection does not consume waiting_accepts.
    iface.set_tcp_accept_budget_global(0);
    iface.set_tcp_listener_accept_budgets(1, 1, 0);
    let (p3, s3) = syn_and_get_synack(&mut iface, &mut dev, &mut sockets, millis(20), 51_003, 3000);
    let (p4, s4) = syn_and_get_synack(&mut iface, &mut dev, &mut sockets, millis(21), 51_004, 4000);
    dev.push_rx(seg(51_003, TcpControl::None, p3, Some(s3), &[]));
    dev.push_rx(seg(51_003, TcpControl::Rst, p3, None, &[]));
    dev.push_rx(seg(51_004, TcpControl::None, p4, Some(s4), &[]));
    iface.poll(millis(30), &mut dev, &mut sockets);
    assert_eq!(iface.take_tcp_accept_overflow(), 0);
    assert_eq!(sockets.iter().count(), 1);
    let acc4 = iface
        .pop_tcp_accepted()
        .expect("waiting accept preserved for next client");
    assert_eq!(acc4.remote.port, 51_004);
    assert_eq!(iface.pop_tcp_accepted(), None);
    let _ = sockets.remove(acc4.handle);

    // 3a. Unpopped timeout behind a ready blocker under TX exhaustion is skipped by
    //     socket_egress and retired via poll_socket_maintenance, freeing its backlog
    //     slot and queueing its RST into RstOutbox.
    let add_udp = |sockets: &mut SocketSet, local_port: u16| {
        let id = sockets.alloc_id();
        let h = sockets.add(
            id,
            moto_netstack::socket::udp::Socket::new(
                moto_netstack::socket::udp::PacketBuffer::new(
                    vec![moto_netstack::socket::udp::PacketMetadata::EMPTY; 4],
                    vec![0; 64],
                ),
                moto_netstack::socket::udp::PacketBuffer::new(
                    vec![moto_netstack::socket::udp::PacketMetadata::EMPTY; 4],
                    vec![0; 64],
                ),
            ),
        );
        sockets.udp_bind(h, (LOCAL_V4, local_port)).unwrap();
        h
    };
    let queue_udp = |sockets: &mut SocketSet, h, count: usize| {
        let s = sockets.get_mut::<moto_netstack::socket::udp::Socket>(h);
        for _ in 0..count {
            s.send_slice(&[0xab], (PEER_V4, 9999)).unwrap();
        }
    };
    let udp_src_port = |frame: &[u8]| {
        let ip = Ipv4Packet::new_checked(frame).unwrap();
        moto_netstack::wire::UdpPacket::new_checked(ip.payload())
            .unwrap()
            .src_port()
    };

    iface.set_tcp_accept_budget_global(1);
    iface.set_tcp_listener_accept_budgets(1, 0, 1);
    let (p5, s5) = syn_and_get_synack(&mut iface, &mut dev, &mut sockets, millis(40), 51_005, 5000);
    dev.push_rx(seg(51_005, TcpControl::None, p5, Some(s5), &[]));
    iface.poll(millis(50), &mut dev, &mut sockets);
    assert!(iface.has_tcp_accepted());
    let blocker = add_udp(&mut sockets, 60_000);
    queue_udp(&mut sockets, blocker, 1);
    assert_eq!(sockets.iter().count(), 2);
    dev.tx_capacity = Some(0);
    iface.poll(millis(5_050), &mut dev, &mut sockets);
    assert!(!iface.has_tcp_accepted());
    assert_eq!(iface.pop_tcp_accepted(), None);
    assert_eq!(sockets.iter().count(), 1);
    assert_eq!(
        sockets
            .get::<moto_netstack::socket::udp::Socket>(blocker)
            .send_queue(),
        1
    );
    let _ = sockets.remove(blocker);
    assert_eq!(iface.poll_at(millis(5_050), &sockets), Some(Instant::ZERO));
    dev.tx_capacity = None;
    iface.poll(millis(5_055), &mut dev, &mut sockets);
    let rst_frames = dev.drain_tx();
    assert_eq!(rst_frames.len(), 1);
    let (_, rst) = parse_tcp_ip(&rst_frames[0]);
    assert_eq!((rst.dst_port, rst.control), (51_005, TcpControl::Rst));

    // 3b. Retiring an empty failed accepted socket mid-pass on socket_egress TX
    //     exhaustion advances egress_cursor past it instead of rewinding to first_served.
    let u1 = add_udp(&mut sockets, 60_001);
    let u2 = add_udp(&mut sockets, 60_002);
    let (p9, s9) = syn_and_get_synack(
        &mut iface,
        &mut dev,
        &mut sockets,
        millis(5_056),
        51_009,
        9000,
    );
    dev.push_rx(seg(51_009, TcpControl::None, p9, Some(s9), &[]));
    iface.poll(millis(5_057), &mut dev, &mut sockets);
    let acc9 = sockets
        .iter()
        .find_map(|(h, s)| matches!(s, moto_netstack::socket::Socket::Tcp(_)).then_some(h))
        .unwrap();
    let u3 = add_udp(&mut sockets, 60_003);
    assert!(
        u64::from(u1) < u64::from(u2)
            && u64::from(u2) < u64::from(acc9)
            && u64::from(acc9) < u64::from(u3)
    );
    queue_udp(&mut sockets, u1, 2);
    queue_udp(&mut sockets, u2, 2);
    queue_udp(&mut sockets, u3, 2);
    sockets.tcp_abort(acc9);

    dev.tx_capacity = Some(2);
    iface.poll(millis(5_058), &mut dev, &mut sockets);
    let batch1 = dev.drain_tx();
    assert_eq!(batch1.len(), 2);
    assert_eq!(udp_src_port(&batch1[0]), 60_001);
    assert_eq!(udp_src_port(&batch1[1]), 60_002);
    assert!(!iface.has_tcp_accepted());
    assert_eq!(sockets.iter().count(), 3);

    dev.tx_capacity = Some(2);
    iface.poll(millis(5_059), &mut dev, &mut sockets);
    let batch2 = dev.drain_tx();
    assert_eq!(batch2.len(), 2);
    let (_, rst9) = parse_tcp_ip(&batch2[0]);
    assert_eq!((rst9.dst_port, rst9.control), (51_009, TcpControl::Rst));
    assert_eq!(udp_src_port(&batch2[1]), 60_003);
    for h in [u1, u2, u3] {
        let _ = sockets.remove(h);
    }
    dev.tx_capacity = None;

    // Explicit tcp_abort_and_remove on an unpopped socket clears ListenTable::accepted too.
    let (p6, s6) = syn_and_get_synack(
        &mut iface,
        &mut dev,
        &mut sockets,
        millis(5_060),
        51_006,
        6000,
    );
    dev.push_rx(seg(51_006, TcpControl::None, p6, Some(s6), &[]));
    iface.poll(millis(5_070), &mut dev, &mut sockets);
    let unpopped = sockets.iter().next().unwrap().0;
    assert!(iface.tcp_abort_and_remove(&mut sockets, unpopped));
    assert!(!iface.has_tcp_accepted());
    assert_eq!(iface.pop_tcp_accepted(), None);
    iface.poll(millis(5_075), &mut dev, &mut sockets);
    let _ = dev.drain_tx();

    // 4. Half-closed connection (3WHS ACK + empty FIN -> CloseWait) is preserved.
    let (p7, s7) = syn_and_get_synack(
        &mut iface,
        &mut dev,
        &mut sockets,
        millis(5_080),
        51_007,
        7000,
    );
    dev.push_rx(seg(51_007, TcpControl::Fin, p7, Some(s7), &[]));
    iface.poll(millis(5_090), &mut dev, &mut sockets);
    let _ = dev.drain_tx();
    let acc7 = iface
        .pop_tcp_accepted()
        .expect("half-closed CloseWait connection must be preserved");
    assert_eq!(acc7.remote.port, 51_007);
    {
        let sock = sockets.get_mut::<tcp::Socket>(acc7.handle);
        assert_eq!(sock.state(), tcp::State::CloseWait);
        assert!(sock.is_open());
        assert!(!sock.closed_with_error());
        assert!(sock.may_send());
        let mut buf = [0u8; 8];
        assert_eq!(sock.recv_slice(&mut buf), Err(tcp::RecvError::Finished));
    }
    let _ = sockets.remove(acc7.handle);

    // 5. Failed connection with buffered RX data (ACK + payload + RST) is preserved.
    let (p8, s8) = syn_and_get_synack(
        &mut iface,
        &mut dev,
        &mut sockets,
        millis(5_100),
        51_008,
        8000,
    );
    dev.push_rx(seg(51_008, TcpControl::None, p8, Some(s8), b"hello"));
    dev.push_rx(seg(51_008, TcpControl::Rst, p8 + 5, None, &[]));
    iface.poll(millis(5_110), &mut dev, &mut sockets);
    let _ = dev.drain_tx();
    let acc8 = iface
        .pop_tcp_accepted()
        .expect("data-bearing reset connection must be preserved");
    assert_eq!(acc8.remote.port, 51_008);
    {
        let sock = sockets.get_mut::<tcp::Socket>(acc8.handle);
        assert_eq!(sock.state(), tcp::State::Closed);
        assert!(sock.closed_with_error());
        assert!(sock.can_recv());
        let mut buf = [0u8; 16];
        assert_eq!(sock.recv_slice(&mut buf), Ok(5));
        assert_eq!(&buf[..5], b"hello");
        assert!(!sock.can_recv());
    }
    let _ = sockets.remove(acc8.handle);
}
