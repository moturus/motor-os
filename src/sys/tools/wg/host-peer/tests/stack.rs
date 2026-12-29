use boringtun::x25519::{PublicKey, StaticSecret};
use moto_netstack::iface::{Config, Interface, Route, SocketHandle, SocketSet};
use moto_netstack::socket::{tcp, udp};
use moto_netstack::time::Instant;
use moto_netstack::wire::{HardwareAddress, IpAddress, IpCidr};
use wg_peer::link::Link;
use wg_peer::peer::{Action, BUFFER_SIZE, Peer};
use wg_peer::stack::{BENCH_PORT, Stack, TCP_ECHO_PORT, UDP_ECHO_PORT};

const TCP_BUFFER: usize = 131_072;

trait Endpoint {
    fn poll(&mut self, now: Instant);
    fn receive(&mut self, packet: &[u8]) -> bool;
    fn take_packet(&mut self) -> Option<Vec<u8>>;
}

impl Endpoint for Stack {
    fn poll(&mut self, now: Instant) {
        Stack::poll(self, now);
    }

    fn receive(&mut self, packet: &[u8]) -> bool {
        Stack::receive(self, packet)
    }

    fn take_packet(&mut self) -> Option<Vec<u8>> {
        Stack::take_packet(self)
    }
}

struct Client {
    interface: Interface,
    sockets: SocketSet,
    link: Link,
    next_id: u64,
    next_port: u16,
}

impl Client {
    fn new(address: IpCidr) -> Self {
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = 0x1234_5678_9abc_def0;
        let mut link = Link::default();
        let mut interface = Interface::new(config, &mut link, Instant::ZERO);
        interface.update_ip_addrs(|list| list.push(address));
        let default_route: IpCidr = match address {
            IpCidr::Ipv4(_) => "0.0.0.0/0",
            IpCidr::Ipv6(_) => "::/0",
        }
        .parse()
        .unwrap();
        interface
            .routes_mut()
            .update(|routes| routes.push(Route::new_interface(default_route)));
        Self {
            interface,
            sockets: SocketSet::new(),
            link,
            next_id: 2000,
            next_port: 45100,
        }
    }

    fn connect(&mut self, remote: IpAddress, port: u16, tick: i64) -> SocketHandle {
        self.connect_with_buffers(remote, port, tick, TCP_BUFFER, TCP_BUFFER)
    }

    fn connect_with_buffers(
        &mut self,
        remote: IpAddress,
        port: u16,
        tick: i64,
        rx_buffer: usize,
        tx_buffer: usize,
    ) -> SocketHandle {
        let socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; rx_buffer]),
            tcp::SocketBuffer::new(vec![0; tx_buffer]),
        );
        let id = self.next_id;
        self.next_id += 1;
        let local_port = self.next_port;
        self.next_port += 1;
        let handle = self.sockets.add(id, socket);
        self.interface.poll(
            Instant::from_millis(tick),
            &mut self.link,
            &mut self.sockets,
        );
        self.sockets
            .tcp_connect(handle, self.interface.context(), (remote, port), local_port)
            .unwrap();
        handle
    }

    fn send(&mut self, handle: SocketHandle, bytes: &[u8]) {
        let socket = self.sockets.get_mut::<tcp::Socket>(handle);
        assert_eq!(socket.send_slice(bytes).unwrap(), bytes.len());
    }

    fn received(&mut self, handle: SocketHandle, size: usize) -> Vec<u8> {
        let mut data = vec![0; size];
        let socket = self.sockets.get_mut::<tcp::Socket>(handle);
        assert_eq!(socket.recv_slice(&mut data).unwrap(), size);
        data
    }
}

impl Endpoint for Client {
    fn poll(&mut self, now: Instant) {
        self.interface.poll(now, &mut self.link, &mut self.sockets);
    }

    fn receive(&mut self, packet: &[u8]) -> bool {
        self.link.receive_packet(packet)
    }

    fn take_packet(&mut self) -> Option<Vec<u8>> {
        self.link.take_packet()
    }
}

fn addrs(ipv6: bool) -> (IpCidr, IpCidr) {
    if ipv6 {
        (
            "fd20::2/128".parse().unwrap(),
            "fd20::1/128".parse().unwrap(),
        )
    } else {
        (
            "10.20.0.2/32".parse().unwrap(),
            "10.20.0.1/32".parse().unwrap(),
        )
    }
}

fn client_server(ipv6: bool) -> (Client, Stack, IpAddress) {
    let (client, server) = addrs(ipv6);
    (
        Client::new(client),
        Stack::new(&[server], Instant::ZERO).unwrap(),
        server.address(),
    )
}

fn stack_pair(ipv6: bool) -> (Stack, Stack, IpAddress) {
    let (client, server) = addrs(ipv6);
    (
        Stack::new(&[client], Instant::ZERO).unwrap(),
        Stack::new(&[server], Instant::ZERO).unwrap(),
        server.address(),
    )
}

fn pump<'a>(a: &'a mut dyn Endpoint, b: &'a mut dyn Endpoint, tick: &mut i64) {
    TestTransport::new(false).pump(a, b, tick);
}

fn pump_steps<'a>(
    a: &'a mut dyn Endpoint,
    b: &'a mut dyn Endpoint,
    tick: &mut i64,
    steps: usize,
    step_ms: i64,
) {
    TestTransport::new(false).pump_steps(a, b, tick, steps, step_ms);
}

struct TestTransport(Option<[Peer; 2]>);

impl TestTransport {
    fn new(encrypted: bool) -> Self {
        let public = |key| *PublicKey::from(&StaticSecret::from(key)).as_bytes();
        Self(encrypted.then(|| {
            std::array::from_fn(|index| {
                Peer::new(
                    [index as u8 + 1; 32],
                    public([2 - index as u8; 32]),
                    None,
                    Some(Self::address(1 - index)),
                )
            })
        }))
    }

    fn address(index: usize) -> std::net::SocketAddr {
        ([127, 0, 0, 1], 5000 + index as u16).into()
    }

    fn transfer(&mut self, endpoints: &mut [&mut dyn Endpoint; 2], from: usize) {
        let Some(peers) = &mut self.0 else {
            while let Some(packet) = endpoints[from].take_packet() {
                assert!(endpoints[1 - from].receive(&packet));
            }
            return;
        };
        let mut buffer = [0; BUFFER_SIZE];
        let mut wire = std::collections::VecDeque::new();
        while let Some(packet) = endpoints[from].take_packet() {
            if let Action::Network(_, bytes) = peers[from].send(&packet, &mut buffer) {
                wire.push_back((1 - from, bytes.to_vec()));
            }
        }
        let mut operations = 0;
        while let Some((to, packet)) = wire.pop_front() {
            operations += 1;
            assert!(operations < 1024, "encrypted fixture did not quiesce");
            match peers[to].receive(Self::address(1 - to), &packet, &mut buffer) {
                Action::Network(_, bytes) => wire.push_back((1 - to, bytes.to_vec())),
                Action::Inner(bytes) => assert!(endpoints[to].receive(bytes)),
                Action::None => {}
            }
            while let Action::Network(_, bytes) = peers[to].flush(&mut buffer) {
                wire.push_back((1 - to, bytes.to_vec()));
                assert!(wire.len() <= 256);
            }
        }
        assert!(peers.iter().all(|peer| peer.rejected == 0));
    }

    fn pump<'a>(&mut self, a: &'a mut dyn Endpoint, b: &'a mut dyn Endpoint, tick: &mut i64) {
        self.pump_steps(a, b, tick, 1000, 1);
    }

    fn pump_steps<'a>(
        &mut self,
        a: &'a mut dyn Endpoint,
        b: &'a mut dyn Endpoint,
        tick: &mut i64,
        steps: usize,
        step_ms: i64,
    ) {
        // Deterministic virtual time; no kernel sockets or external network.
        let mut endpoints = [a, b];
        for _ in 0..steps {
            let now = Instant::from_millis(*tick);
            *tick += step_ms;
            for from in 0..2 {
                endpoints[from].poll(now);
                self.transfer(&mut endpoints, from);
            }
        }
    }
}

#[test]
fn tcp_and_udp_echo_in_both_families() {
    for ipv6 in [false, true] {
        let (mut client, mut server, remote) = client_server(ipv6);
        let mut tick = 0;
        let tcp = client.connect(remote, TCP_ECHO_PORT, tick);
        pump(&mut client, &mut server, &mut tick);
        let payload: Vec<u8> = (0..65_537).map(|index| index as u8).collect();
        client.send(tcp, &payload);
        pump(&mut client, &mut server, &mut tick);
        assert_eq!(client.received(tcp, payload.len()), payload);
        let buffer = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 4096]);
        let udp = client
            .sockets
            .add(1001, udp::Socket::new(buffer(), buffer()));
        client.sockets.udp_bind(udp, 45001).unwrap();
        client
            .sockets
            .get_mut::<udp::Socket>(udp)
            .send_slice(&payload[..1372], (remote, UDP_ECHO_PORT))
            .unwrap();
        pump(&mut client, &mut server, &mut tick);
        let (bytes, peer) = client.sockets.get_mut::<udp::Socket>(udp).recv().unwrap();
        assert_eq!(bytes, &payload[..1372]);
        assert_eq!(peer.endpoint, (remote, UDP_ECHO_PORT).into());
        client.sockets.tcp_close(tcp);
        pump(&mut client, &mut server, &mut tick);
        assert!(!client.sockets.get::<tcp::Socket>(tcp).is_active());
    }
}

#[test]
fn rnetbench_handshake_and_flow_over_inner_tcp() {
    for ipv6 in [false, true] {
        for encrypted in [false, true] {
            let (mut client, mut server, remote) = client_server(ipv6);
            let mut tick = 0;
            let mut transport = TestTransport::new(encrypted);
            let tcp = client.connect(remote, BENCH_PORT, tick);
            transport.pump(&mut client, &mut server, &mut tick);
            client.send(tcp, b"rnetbench_magic_client");
            transport.pump(&mut client, &mut server, &mut tick);
            let greeting = b"rnetbench_magic_server";
            assert_eq!(client.received(tcp, greeting.len()), greeting);
            let header: Vec<u8> = [4_u64, 4096, 65_537]
                .into_iter()
                .flat_map(u64::to_le_bytes)
                .collect();
            client.send(tcp, &header);
            transport.pump(&mut client, &mut server, &mut tick);
            let data = client.received(tcp, 65_537);
            for (offset, byte) in data.into_iter().enumerate() {
                assert_eq!(byte, offset as u8);
            }
            assert_eq!(client.sockets.get::<tcp::Socket>(tcp).recv_queue(), 0);
            assert_eq!(
                client.sockets.get::<tcp::Socket>(tcp).state(),
                tcp::State::Established
            );
            client.sockets.tcp_close(tcp);
            transport.pump(&mut client, &mut server, &mut tick);
            assert!(!client.sockets.get::<tcp::Socket>(tcp).is_active());
        }
    }
}

#[test]
fn peer_initiated_ping_reply_and_timeout() {
    for ipv6 in [false, true] {
        let (mut client, mut server, remote) = stack_pair(ipv6);
        let mut tick = 0;
        client.start_ping(remote, 1, Instant::ZERO).unwrap();
        assert!(client.start_ping(remote, 2, Instant::ZERO).is_err());
        pump(&mut client, &mut server, &mut tick);
        assert_eq!(client.poll_ping(Instant::from_millis(tick)), Some(true));
        assert_eq!(client.poll_ping(Instant::from_millis(tick)), None);
        client
            .start_ping(remote, 2, Instant::from_millis(tick))
            .unwrap();
        client.poll(Instant::from_millis(tick));
        assert_eq!(client.poll_ping(Instant::from_millis(tick + 2999)), None);
        assert_eq!(
            client.poll_ping(Instant::from_millis(tick + 3000)),
            Some(false)
        );
        assert_eq!(client.poll_ping(Instant::from_millis(tick + 3000)), None);
    }
}

#[test]
fn per_port_live_service_limit_and_close_recovery() {
    for ipv6 in [false, true] {
        let (mut client, mut server, remote) = client_server(ipv6);
        let mut tick = 0;

        let echo: Vec<SocketHandle> = (0..16)
            .map(|_| client.connect(remote, TCP_ECHO_PORT, tick))
            .collect();
        pump_steps(&mut client, &mut server, &mut tick, 50, 1);
        for (index, &handle) in echo.iter().enumerate() {
            assert_eq!(
                client.sockets.get::<tcp::Socket>(handle).state(),
                tcp::State::Established
            );
            client.send(handle, &[index as u8]);
        }
        pump_steps(&mut client, &mut server, &mut tick, 50, 1);
        for (index, &handle) in echo.iter().enumerate() {
            assert_eq!(client.received(handle, 1), vec![index as u8]);
        }

        // A 17th concurrent echo handshake is refused while all 16 stay open.
        let extra_echo = client.connect(remote, TCP_ECHO_PORT, tick);
        pump_steps(&mut client, &mut server, &mut tick, 50, 1);
        assert!(!client.sockets.get::<tcp::Socket>(extra_echo).is_active());

        // Full echo capacity does not starve BENCH_PORT's independent 16-slot budget.
        let bench: Vec<SocketHandle> = (0..16)
            .map(|_| client.connect(remote, BENCH_PORT, tick))
            .collect();
        pump_steps(&mut client, &mut server, &mut tick, 50, 1);
        for &handle in &bench {
            assert_eq!(
                client.sockets.get::<tcp::Socket>(handle).state(),
                tcp::State::Established
            );
            client.send(handle, b"rnetbench_magic_client");
        }
        pump_steps(&mut client, &mut server, &mut tick, 50, 1);
        for &handle in &bench {
            assert_eq!(
                client.received(handle, b"rnetbench_magic_server".len()),
                b"rnetbench_magic_server"
            );
        }
        let extra_bench = client.connect(remote, BENCH_PORT, tick);
        pump_steps(&mut client, &mut server, &mut tick, 50, 1);
        assert!(!client.sockets.get::<tcp::Socket>(extra_bench).is_active());

        // Closing one session on each port frees exactly one slot per port.
        client.sockets.tcp_close(echo[0]);
        client.sockets.tcp_close(bench[0]);
        pump_steps(&mut client, &mut server, &mut tick, 50, 1);
        assert!(!client.sockets.get::<tcp::Socket>(echo[0]).is_active());
        assert!(!client.sockets.get::<tcp::Socket>(bench[0]).is_active());

        let reopened_echo = client.connect(remote, TCP_ECHO_PORT, tick);
        let reopened_bench = client.connect(remote, BENCH_PORT, tick);
        pump_steps(&mut client, &mut server, &mut tick, 50, 1);
        assert_eq!(
            client.sockets.get::<tcp::Socket>(reopened_echo).state(),
            tcp::State::Established
        );
        assert_eq!(
            client.sockets.get::<tcp::Socket>(reopened_bench).state(),
            tcp::State::Established
        );
        client.send(reopened_echo, b"ok");
        pump_steps(&mut client, &mut server, &mut tick, 50, 1);
        assert_eq!(client.received(reopened_echo, 2), b"ok");

        let overflow_again = client.connect(remote, TCP_ECHO_PORT, tick);
        pump_steps(&mut client, &mut server, &mut tick, 50, 1);
        assert!(
            !client
                .sockets
                .get::<tcp::Socket>(overflow_again)
                .is_active()
        );
    }
}

#[test]
fn interrupted_unread_echo_sessions_retire_on_reset_and_timeout() {
    for ipv6 in [false, true] {
        let (mut client, mut server, remote) = client_server(ipv6);
        let stalled_cidr: IpCidr = if ipv6 { "fd20::3/128" } else { "10.20.0.3/32" }
            .parse()
            .unwrap();
        let mut stalled_client = Client::new(stalled_cidr);
        let mut tick = 0;

        // 20 aborted echo sessions with unread RX bytes must retire immediately
        // instead of wedging the 16-slot echo service cap.
        for index in 0..20 {
            let handle = client.connect(remote, TCP_ECHO_PORT, tick);
            if index % 2 == 0 {
                pump_steps(&mut client, &mut server, &mut tick, 10, 1);
            } else {
                // Hold completing ACK in `client.link` so `[ACK, payload, RST]`
                // arrive at `server` in one ingress batch before `adopt_accepted`.
                let now = Instant::from_millis(tick);
                tick += 1;
                client.poll(now);
                while let Some(pkt) = client.take_packet() {
                    assert!(server.receive(&pkt));
                }
                server.poll(now);
                while let Some(pkt) = server.take_packet() {
                    assert!(client.receive(&pkt));
                }
                client.poll(now);
            }
            let now = Instant::from_millis(tick);
            tick += 1;
            client.send(handle, b"12345");
            client.poll(now);
            client
                .interface
                .tcp_abort_and_remove(&mut client.sockets, handle);
            client.poll(now);
            pump_steps(&mut client, &mut server, &mut tick, 10, 1);
        }

        // Stall one echo session with a zero peer window, a full 128 KiB server
        // TX ring, and 5 unread bytes left in the server's RX ring.
        let stalled =
            stalled_client.connect_with_buffers(remote, TCP_ECHO_PORT, tick, 4096, 2 * TCP_BUFFER);
        pump_steps(&mut stalled_client, &mut server, &mut tick, 20, 1);
        let burst = vec![0x5a; 4096 + TCP_BUFFER + 5];
        stalled_client.send(stalled, &burst);
        pump(&mut stalled_client, &mut server, &mut tick);
        assert_eq!(
            stalled_client
                .sockets
                .get::<tcp::Socket>(stalled)
                .recv_queue(),
            4096
        );
        assert_eq!(
            stalled_client
                .sockets
                .get::<tcp::Socket>(stalled)
                .send_queue(),
            0
        );
        let stalled_at = tick;
        assert!(stalled_at < 5_000);

        // Stop delivering packets to/from `stalled_client`. Before the 30s
        // timeout expires (t = 20s), 15 healthy echo sessions fill the remaining
        // 15 slots and a 16th is refused.
        let steps = ((20_000 - tick) / 100) as usize;
        pump_steps(&mut client, &mut server, &mut tick, steps, 100);
        let healthy: Vec<SocketHandle> = (0..15)
            .map(|_| client.connect(remote, TCP_ECHO_PORT, tick))
            .collect();
        pump_steps(&mut client, &mut server, &mut tick, 50, 1);
        for &handle in &healthy {
            assert_eq!(
                client.sockets.get::<tcp::Socket>(handle).state(),
                tcp::State::Established
            );
        }
        let blocked = client.connect(remote, TCP_ECHO_PORT, tick);
        pump_steps(&mut client, &mut server, &mut tick, 50, 1);
        assert!(!client.sockets.get::<tcp::Socket>(blocked).is_active());

        // Keep the 15 healthy sessions active past t = 60s while the stalled
        // session with 5 unread RX bytes crosses its 30-second timeout.
        for checkpoint in [40_000_i64, 55_000, 60_000] {
            let steps = ((checkpoint - tick) / 100) as usize;
            pump_steps(&mut client, &mut server, &mut tick, steps, 100);
            for &handle in &healthy {
                client.send(handle, b"k");
            }
            pump_steps(&mut client, &mut server, &mut tick, 20, 1);
            for &handle in &healthy {
                assert_eq!(client.received(handle, 1), b"k");
            }
        }
        assert!(tick >= 60_000);

        // By t = 60s the timed-out unread-RX session has been retired, freeing
        // its live service slot while the 16-service cap still holds.
        let recovered = client.connect(remote, TCP_ECHO_PORT, tick);
        pump_steps(&mut client, &mut server, &mut tick, 50, 1);
        assert_eq!(
            client.sockets.get::<tcp::Socket>(recovered).state(),
            tcp::State::Established
        );
        client.send(recovered, b"recovered");
        pump_steps(&mut client, &mut server, &mut tick, 50, 1);
        assert_eq!(client.received(recovered, 9), b"recovered");

        let still_capped = client.connect(remote, TCP_ECHO_PORT, tick);
        pump_steps(&mut client, &mut server, &mut tick, 50, 1);
        assert!(!client.sockets.get::<tcp::Socket>(still_capped).is_active());
    }
}
