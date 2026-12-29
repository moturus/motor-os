//! The same inner TCP/IP services run behind either host-peer transport.
use crate::{bench, link::Link};
use moto_netstack::iface::{Config, Interface, Route, SocketHandle, SocketSet, TcpListenConfig};
use moto_netstack::socket::{tcp, udp};
use moto_netstack::time::{Duration, Instant};
use moto_netstack::wire::{HardwareAddress, IpAddress, IpCidr};

pub const TCP_ECHO_PORT: u16 = 7000;
pub const UDP_ECHO_PORT: u16 = 7001;
pub const BENCH_PORT: u16 = 40000;
const TCP_BUFFER: usize = 131_072;
const ECHO_LISTENER_ID: u64 = 1;
const BENCH_LISTENER_ID: u64 = 2;
const MAX_SERVICES_PER_PORT: usize = 16;

struct Service {
    handle: SocketHandle,
    port: u16,
    bench: bench::Session,
    started: Instant,
}

pub struct Stack {
    interface: Interface,
    sockets: SocketSet,
    link: Link,
    services: Vec<Service>,
    udp: SocketHandle,
    scratch: Vec<u8>,
    probe: crate::probe::Probe,
}

impl Stack {
    pub fn new(addresses: &[IpCidr], now: Instant) -> Result<Self, getrandom::Error> {
        assert!(!addresses.is_empty());
        let mut config = Config::new(HardwareAddress::Ip);
        let mut seed = [0; 8];
        getrandom::getrandom(&mut seed)?;
        config.random_seed = u64::from_ne_bytes(seed);
        getrandom::getrandom(&mut config.ipv4_fragment_id_key)?;
        getrandom::getrandom(&mut config.tcp_isn_key)?;
        getrandom::getrandom(&mut config.tcp_cookie_key)?;
        config.auto_icmp_echo_reply = true;
        config.tcp_max_backlog_per_listener = MAX_SERVICES_PER_PORT;
        config.tcp_max_backlog_global = 2 * MAX_SERVICES_PER_PORT;
        let mut link = Link::default();
        let mut interface = Interface::new(config, &mut link, now);
        interface.update_ip_addrs(|list| list.extend_from_slice(addresses));
        interface.routes_mut().update(|routes| {
            for prefix in ["0.0.0.0/0", "::/0"] {
                let prefix: IpCidr = prefix.parse().unwrap();
                if addresses
                    .iter()
                    .any(|a| a.address().version() == prefix.address().version())
                {
                    routes.push(Route::new_interface(prefix));
                }
            }
        });
        let mut tcp_cfg = TcpListenConfig::new(TCP_BUFFER, TCP_BUFFER);
        tcp_cfg.nagle = false;
        tcp_cfg.timeout = Some(Duration::from_secs(30));
        interface
            .tcp_listen(ECHO_LISTENER_ID, TCP_ECHO_PORT, tcp_cfg)
            .unwrap();
        interface
            .tcp_listen(BENCH_LISTENER_ID, BENCH_PORT, tcp_cfg)
            .unwrap();

        let mut sockets = SocketSet::new();
        let buffer =
            || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0; 65_536]);
        let udp = sockets.add(1, udp::Socket::new(buffer(), buffer()));
        sockets.udp_bind(udp, UDP_ECHO_PORT).unwrap();
        let probe = crate::probe::Probe::new(&mut sockets, 2);
        Ok(Self {
            interface,
            sockets,
            link,
            services: Vec::new(),
            udp,
            scratch: vec![0; 65_536],
            probe,
        })
    }

    pub fn receive(&mut self, packet: &[u8]) -> bool {
        self.link.receive_packet(packet)
    }

    pub fn take_packet(&mut self) -> Option<Vec<u8>> {
        self.link.take_packet()
    }

    fn service_counts(&self) -> (usize, usize) {
        let mut echo = 0;
        let mut bench = 0;
        for service in &self.services {
            if service.port == BENCH_PORT {
                bench += 1;
            } else {
                debug_assert_eq!(service.port, TCP_ECHO_PORT);
                echo += 1;
            }
        }
        (echo, bench)
    }

    fn sync_accept_budgets(&mut self) {
        let (echo, bench) = self.service_counts();
        let echo_rem = MAX_SERVICES_PER_PORT.saturating_sub(echo);
        let bench_rem = MAX_SERVICES_PER_PORT.saturating_sub(bench);
        self.interface
            .set_tcp_listener_accept_budget(ECHO_LISTENER_ID, echo_rem);
        self.interface
            .set_tcp_listener_accept_budget(BENCH_LISTENER_ID, bench_rem);
        self.interface
            .set_tcp_accept_budget_global(echo_rem + bench_rem);
    }

    fn adopt_accepted(&mut self, now: Instant) {
        if !self.interface.has_tcp_accepted() {
            return;
        }
        let (mut echo, mut bench) = self.service_counts();
        while let Some(accepted) = self.interface.pop_tcp_accepted() {
            let count = match accepted.listener_id {
                ECHO_LISTENER_ID => &mut echo,
                BENCH_LISTENER_ID => &mut bench,
                _ => unreachable!(),
            };
            let admitted = *count < MAX_SERVICES_PER_PORT && {
                let socket = self.sockets.get_mut::<tcp::Socket>(accepted.handle);
                socket.is_open() && socket.admit_accepted_rings() && socket.send_capacity() > 0
            };
            if !admitted {
                self.interface
                    .tcp_abort_and_remove(&mut self.sockets, accepted.handle);
                continue;
            }
            *count += 1;
            self.services.push(Service {
                handle: accepted.handle,
                port: accepted.local.port,
                bench: bench::Session::default(),
                started: now,
            });
        }
    }

    pub fn poll(&mut self, now: Instant) {
        self.sync_accept_budgets();
        self.interface.poll(now, &mut self.link, &mut self.sockets);
        self.adopt_accepted(now);
        self.service_udp();
        let mut idx = 0;
        while idx < self.services.len() {
            let service = &mut self.services[idx];
            let socket = self.sockets.get_mut::<tcp::Socket>(service.handle);
            if !socket.is_open() {
                let removed = self.services.swap_remove(idx);
                self.interface
                    .tcp_abort_and_remove(&mut self.sockets, removed.handle);
                continue;
            }
            for _ in 0..32 {
                let mut progress = false;
                if service.port == BENCH_PORT {
                    if socket.can_recv() {
                        progress |= socket
                            .recv(|bytes| {
                                let count = service.bench.receive(bytes);
                                (count, count != 0)
                            })
                            .unwrap();
                    }
                    if socket.can_send() {
                        let output = service.bench.output(65_536);
                        if !output.is_empty() {
                            let count = socket.send_slice(output).unwrap();
                            service.bench.sent(count);
                            progress |= count != 0;
                        }
                    }
                } else if socket.can_recv() && socket.can_send() {
                    let capacity =
                        (socket.send_capacity() - socket.send_queue()).min(self.scratch.len());
                    let count = socket.recv_slice(&mut self.scratch[..capacity]).unwrap();
                    assert_eq!(socket.send_slice(&self.scratch[..count]).unwrap(), count);
                    progress = count != 0;
                }
                if !progress {
                    break;
                }
            }
            let abort = if service.port == BENCH_PORT {
                service.bench.failed()
                    || (service.bench.handshaking()
                        && now >= service.started
                        && now - service.started >= Duration::from_secs(5))
            } else {
                !socket.may_send() && socket.can_recv()
            };
            if abort {
                let removed = self.services.swap_remove(idx);
                self.interface
                    .tcp_abort_and_remove(&mut self.sockets, removed.handle);
                continue;
            }
            if socket.state() == tcp::State::CloseWait && !socket.can_recv() {
                self.sockets.tcp_close(service.handle);
            }
            idx += 1;
        }
        self.sync_accept_budgets();
        self.interface.poll(now, &mut self.link, &mut self.sockets);
        debug_assert!(!self.interface.has_tcp_accepted());
    }

    fn service_udp(&mut self) {
        let socket = self.sockets.get_mut::<udp::Socket>(self.udp);
        for _ in 0..32 {
            if !socket.can_recv() || !socket.can_send() {
                break;
            }
            let (len, endpoint) = socket.recv_slice(&mut self.scratch).unwrap();
            // Preserve the destination address as the source of the reply.
            // Dropping on a full datagram buffer is normal UDP backpressure.
            match socket.send_slice(&self.scratch[..len], endpoint) {
                Ok(()) | Err(udp::SendError::BufferFull) => {}
                Err(error) => panic!("invalid UDP echo endpoint: {error}"),
            }
        }
    }

    pub fn poll_delay(&mut self, now: Instant) -> Duration {
        self.interface
            .poll_delay(now, &self.sockets)
            .unwrap_or(Duration::from_millis(250))
            .min(Duration::from_millis(250))
    }

    pub fn start_ping(
        &mut self,
        remote: IpAddress,
        sequence: u16,
        now: Instant,
    ) -> Result<(), &'static str> {
        let local = self
            .interface
            .ip_addrs()
            .iter()
            .map(IpCidr::address)
            .find(|local| local.version() == remote.version())
            .ok_or("no local address for probe")?;
        self.probe
            .start(&mut self.sockets, local, remote, sequence, now)
    }

    pub fn poll_ping(&mut self, now: Instant) -> Option<bool> {
        self.probe.poll(&mut self.sockets, now)
    }
}
