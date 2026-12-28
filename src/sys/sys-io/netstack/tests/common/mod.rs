#![allow(dead_code)]

use std::collections::VecDeque;

use moto_netstack::iface::{Config, Interface};
use moto_netstack::phy::{
    ChecksumCapabilities, Device, DeviceCapabilities, Medium, PacketMeta, RxToken, TxToken,
};
use moto_netstack::time::Instant;
#[cfg(feature = "medium-ethernet")]
use moto_netstack::wire::{EthernetAddress, EthernetFrame, EthernetProtocol, EthernetRepr};
use moto_netstack::wire::{HardwareAddress, IpAddress, IpCidr, IpProtocol, IpRepr};
#[cfg(feature = "proto-ipv4")]
use moto_netstack::wire::{Icmpv4Packet, Icmpv4Repr, Ipv4Address, Ipv4Packet, Ipv4Repr};
#[cfg(feature = "proto-ipv6")]
use moto_netstack::wire::{Icmpv6Packet, Icmpv6Repr, Ipv6Address, Ipv6Packet, Ipv6Repr};
#[cfg(feature = "socket-tcp")]
use moto_netstack::wire::{TcpPacket, TcpRepr};
#[cfg(feature = "socket-udp")]
use moto_netstack::wire::{UdpPacket, UdpRepr};

#[cfg(feature = "medium-ethernet")]
pub const LOCAL_MAC: EthernetAddress = EthernetAddress([0x02, 0x02, 0x02, 0x02, 0x02, 0x02]);
#[cfg(feature = "medium-ethernet")]
pub const PEER_MAC: EthernetAddress = EthernetAddress([0x52, 0x54, 0x00, 0x00, 0x00, 0x02]);
#[cfg(feature = "medium-ethernet")]
pub const ROUTER_MAC: EthernetAddress = EthernetAddress([0x52, 0x54, 0x00, 0x00, 0x00, 0x01]);

pub fn secs(s: i64) -> Instant {
    Instant::from_secs(s)
}

pub fn millis(ms: i64) -> Instant {
    Instant::from_millis(ms)
}

pub struct CapturedFrame {
    pub bytes: Vec<u8>,
    pub meta: PacketMeta,
}

pub struct TestDevice {
    pub caps: DeviceCapabilities,
    pub rx_queue: VecDeque<CapturedFrame>,
    pub tx_queue: VecDeque<CapturedFrame>,
    pub tx_capacity: Option<usize>,
    pub reply_holdback: bool,
    pub tx_buffer_oom: bool,
}

impl TestDevice {
    pub fn new(medium: Medium) -> Self {
        let mut caps = DeviceCapabilities::default();
        caps.medium = medium;
        caps.max_transmission_unit = match medium {
            #[cfg(feature = "medium-ethernet")]
            Medium::Ethernet => 1514,
            #[cfg(feature = "medium-ip")]
            Medium::Ip => 1500,
        };
        Self {
            caps,
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
            tx_capacity: None,
            reply_holdback: false,
            tx_buffer_oom: false,
        }
    }

    pub fn with_mtu(mut self, mtu: usize) -> Self {
        self.caps.max_transmission_unit = mtu;
        self
    }

    pub fn with_max_tso_size(mut self, max_tso_size: usize) -> Self {
        self.caps.max_tso_size = max_tso_size;
        self
    }

    pub fn push_rx(&mut self, bytes: Vec<u8>) {
        self.rx_queue.push_back(CapturedFrame {
            bytes,
            meta: PacketMeta::default(),
        });
    }

    pub fn push_rx_meta(&mut self, bytes: Vec<u8>, meta: PacketMeta) {
        self.rx_queue.push_back(CapturedFrame { bytes, meta });
    }

    pub fn drain_tx(&mut self) -> Vec<Vec<u8>> {
        self.tx_queue.drain(..).map(|f| f.bytes).collect()
    }

    pub fn drain_tx_captured(&mut self) -> Vec<CapturedFrame> {
        self.tx_queue.drain(..).collect()
    }

    fn has_tx_capacity(&self) -> bool {
        self.tx_capacity.is_none_or(|cap| self.tx_queue.len() < cap)
    }

    fn tx_free(&self) -> Option<usize> {
        self.tx_capacity
            .map(|cap| cap.saturating_sub(self.tx_queue.len()))
    }
}

pub struct TestRxToken(CapturedFrame);

impl RxToken for TestRxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0.bytes)
    }

    fn meta(&self) -> PacketMeta {
        self.0.meta
    }
}

pub struct TestTxToken<'a> {
    queue: &'a mut VecDeque<CapturedFrame>,
    meta: PacketMeta,
    tx_buffer_oom: bool,
}

impl TxToken for TestTxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut bytes = vec![0u8; len];
        let res = f(&mut bytes);
        if !self.tx_buffer_oom {
            self.queue.push_back(CapturedFrame {
                bytes,
                meta: self.meta,
            });
        }
        res
    }

    fn try_consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> Option<R> {
        if self.tx_buffer_oom {
            None
        } else {
            Some(self.consume(len, f))
        }
    }

    fn set_meta(&mut self, meta: PacketMeta) {
        self.meta = meta;
    }
}

impl Device for TestDevice {
    type RxToken<'a> = TestRxToken;
    type TxToken<'a> = TestTxToken<'a>;

    fn receive(&mut self, _: Instant) -> Option<(Self::RxToken<'_>, Option<Self::TxToken<'_>>)> {
        let frame = self.rx_queue.pop_front()?;
        let allow_reply = match self.tx_free() {
            None => true,
            Some(0) => false,
            Some(1) => !self.reply_holdback,
            Some(_) => true,
        };
        let tx = allow_reply.then_some(TestTxToken {
            queue: &mut self.tx_queue,
            meta: PacketMeta::default(),
            tx_buffer_oom: self.tx_buffer_oom,
        });
        Some((TestRxToken(frame), tx))
    }

    fn transmit(&mut self, _: Instant) -> Option<Self::TxToken<'_>> {
        if self.has_tx_capacity() {
            Some(TestTxToken {
                queue: &mut self.tx_queue,
                meta: PacketMeta::default(),
                tx_buffer_oom: self.tx_buffer_oom,
            })
        } else {
            self.reply_holdback = true;
            None
        }
    }

    fn reply_slot_reserved(&self) -> bool {
        self.reply_holdback && self.tx_free() == Some(1)
    }

    fn clear_egress_reservation(&mut self) {
        self.reply_holdback = false;
    }

    fn capabilities(&self) -> DeviceCapabilities {
        self.caps.clone()
    }
}

pub fn make_iface(
    dev: &mut TestDevice,
    hw: HardwareAddress,
    addrs: &[IpCidr],
    now: Instant,
    configure: impl FnOnce(&mut Config),
) -> Interface {
    let mut cfg = Config::new(hw);
    configure(&mut cfg);
    let mut iface = Interface::new(cfg, dev, now);
    if !addrs.is_empty() {
        iface.update_ip_addrs(|a| a.extend_from_slice(addrs));
    }
    iface
}

#[cfg(feature = "medium-ethernet")]
pub fn eth_wrap(
    src_mac: EthernetAddress,
    dst_mac: EthernetAddress,
    ethertype: EthernetProtocol,
    payload: &[u8],
) -> Vec<u8> {
    let repr = EthernetRepr {
        src_addr: src_mac,
        dst_addr: dst_mac,
        ethertype,
    };
    let mut buf = vec![0u8; repr.buffer_len() + payload.len()];
    repr.emit(&mut EthernetFrame::new_unchecked(&mut buf));
    buf[repr.buffer_len()..].copy_from_slice(payload);
    buf
}

#[cfg(feature = "proto-ipv4")]
pub fn build_ipv4(
    src: Ipv4Address,
    dst: Ipv4Address,
    proto: IpProtocol,
    payload: &[u8],
) -> Vec<u8> {
    let repr = Ipv4Repr {
        src_addr: src,
        dst_addr: dst,
        next_header: proto,
        payload_len: payload.len(),
        hop_limit: 64,
    };
    let mut buf = vec![0u8; repr.buffer_len() + payload.len()];
    repr.emit(
        &mut Ipv4Packet::new_unchecked(&mut buf[..repr.buffer_len()]),
        &ChecksumCapabilities::default(),
    );
    buf[repr.buffer_len()..].copy_from_slice(payload);
    buf
}

#[cfg(feature = "proto-ipv6")]
pub fn build_ipv6(
    src: Ipv6Address,
    dst: Ipv6Address,
    proto: IpProtocol,
    hop_limit: u8,
    payload: &[u8],
) -> Vec<u8> {
    let repr = Ipv6Repr {
        src_addr: src,
        dst_addr: dst,
        next_header: proto,
        payload_len: payload.len(),
        hop_limit,
    };
    let mut buf = vec![0u8; repr.buffer_len() + payload.len()];
    repr.emit(&mut Ipv6Packet::new_unchecked(
        &mut buf[..repr.buffer_len()],
    ));
    buf[repr.buffer_len()..].copy_from_slice(payload);
    buf
}

#[cfg(feature = "proto-ipv4")]
pub fn build_icmpv4(src: Ipv4Address, dst: Ipv4Address, icmp: Icmpv4Repr<'_>) -> Vec<u8> {
    let mut payload = vec![0u8; icmp.buffer_len()];
    icmp.emit(
        &mut Icmpv4Packet::new_unchecked(&mut payload),
        &ChecksumCapabilities::default(),
    );
    build_ipv4(src, dst, IpProtocol::Icmp, &payload)
}

#[cfg(feature = "proto-ipv6")]
pub fn build_icmpv6(
    src: Ipv6Address,
    dst: Ipv6Address,
    hop_limit: u8,
    icmp: Icmpv6Repr<'_>,
) -> Vec<u8> {
    let mut payload = vec![0u8; icmp.buffer_len()];
    icmp.emit(
        &src,
        &dst,
        &mut Icmpv6Packet::new_unchecked(&mut payload),
        &ChecksumCapabilities::default(),
    );
    build_ipv6(src, dst, IpProtocol::Icmpv6, hop_limit, &payload)
}

#[cfg(feature = "socket-udp")]
pub fn build_udp_ip(
    src: IpAddress,
    dst: IpAddress,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp = UdpRepr { src_port, dst_port };
    let mut udp_buf = vec![0u8; udp.header_len() + payload.len()];
    udp.emit(
        &mut UdpPacket::new_unchecked(&mut udp_buf),
        &src,
        &dst,
        payload.len(),
        |buf| buf.copy_from_slice(payload),
        &ChecksumCapabilities::default(),
    );
    match (src, dst) {
        #[cfg(feature = "proto-ipv4")]
        (IpAddress::Ipv4(s), IpAddress::Ipv4(d)) => build_ipv4(s, d, IpProtocol::Udp, &udp_buf),
        #[cfg(feature = "proto-ipv6")]
        (IpAddress::Ipv6(s), IpAddress::Ipv6(d)) => build_ipv6(s, d, IpProtocol::Udp, 64, &udp_buf),
        #[allow(unreachable_patterns)]
        _ => panic!("mismatched IP versions"),
    }
}

#[cfg(feature = "socket-tcp")]
pub fn build_tcp_ip(src: IpAddress, dst: IpAddress, repr: TcpRepr<'_>) -> Vec<u8> {
    let mut tcp_buf = vec![0u8; repr.buffer_len()];
    repr.emit(
        &mut TcpPacket::new_unchecked(&mut tcp_buf),
        &src,
        &dst,
        &ChecksumCapabilities::default(),
    );
    match (src, dst) {
        #[cfg(feature = "proto-ipv4")]
        (IpAddress::Ipv4(s), IpAddress::Ipv4(d)) => build_ipv4(s, d, IpProtocol::Tcp, &tcp_buf),
        #[cfg(feature = "proto-ipv6")]
        (IpAddress::Ipv6(s), IpAddress::Ipv6(d)) => build_ipv6(s, d, IpProtocol::Tcp, 64, &tcp_buf),
        #[allow(unreachable_patterns)]
        _ => panic!("mismatched IP versions"),
    }
}

pub fn parse_ip_packet(bytes: &[u8]) -> (IpRepr, &[u8]) {
    match bytes[0] >> 4 {
        #[cfg(feature = "proto-ipv4")]
        4 => {
            let pkt = Ipv4Packet::new_checked(bytes).unwrap();
            let repr = Ipv4Repr::parse(&pkt, &ChecksumCapabilities::default()).unwrap();
            let hdr = pkt.header_len() as usize;
            let total = pkt.total_len() as usize;
            (IpRepr::Ipv4(repr), &bytes[hdr..total])
        }
        #[cfg(feature = "proto-ipv6")]
        6 => {
            let pkt = Ipv6Packet::new_checked(bytes).unwrap();
            let repr = Ipv6Repr::parse(&pkt).unwrap();
            let hdr = repr.buffer_len();
            let total = hdr + repr.payload_len;
            (IpRepr::Ipv6(repr), &bytes[hdr..total])
        }
        v => panic!("unexpected IP version {v}"),
    }
}

#[cfg(feature = "socket-tcp")]
pub fn parse_tcp_ip(bytes: &[u8]) -> (IpRepr, TcpRepr<'_>) {
    let (ip, payload) = parse_ip_packet(bytes);
    assert_eq!(ip.next_header(), IpProtocol::Tcp);
    let tcp_pkt = TcpPacket::new_checked(payload).unwrap();
    let tcp = TcpRepr::parse(
        &tcp_pkt,
        &ip.src_addr(),
        &ip.dst_addr(),
        &ChecksumCapabilities::default(),
    )
    .unwrap();
    (ip, tcp)
}
