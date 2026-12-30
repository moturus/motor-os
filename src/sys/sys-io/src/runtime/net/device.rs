//! This is mostly plumbing moto-netstack into our async runtime.
use std::{
    cell::RefCell,
    collections::VecDeque,
    io::ErrorKind,
    mem::ManuallyDrop,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::{NonZeroU32, NonZeroUsize},
    rc::Rc,
    sync::{Arc, atomic::AtomicU64},
};

use super::config;
use super::stats::NetStats;
use ipnetwork::IpNetwork;
use virtio_async::virtio_net::NetDevice;
pub(crate) use virtio_async::virtio_net::RxMeta;

use moto_sdk::iobuf::VirtioIoBuf;

// Received frames travel with the per-frame metadata their virtio-net header
// carried; today that is the L4 checksum verdict the netstack honors.
pub(crate) struct RxQueue {
    work: RefCell<VecDeque<(VirtioIoBuf, RxMeta)>>,
    limit: usize,
    space: moto_sdk::async_runtime::LocalNotify,
}

impl RxQueue {
    pub(crate) fn new(limit: usize) -> Self {
        assert!(limit > 0);
        Self {
            work: RefCell::new(VecDeque::new()),
            limit,
            space: Default::default(),
        }
    }

    // Only rx_task produces frames. Once it observes space, no other task
    // can take that slot while it waits for the next device completion.
    pub(crate) async fn wait_for_space(&self) {
        while self.work.borrow().len() == self.limit {
            self.space.notified().await;
        }
    }

    pub(crate) fn push_back(&self, frame: (VirtioIoBuf, RxMeta)) {
        let mut work = self.work.borrow_mut();
        debug_assert!(work.len() < self.limit);
        work.push_back(frame);
    }

    pub(crate) fn pop_front(&self) -> Option<(VirtioIoBuf, RxMeta)> {
        let mut work = self.work.borrow_mut();
        let frame = work.pop_front()?;
        if work.len() + 1 == self.limit {
            self.space.notify_one();
        }
        Some(frame)
    }
}

/// Dedicated byte budget for immediate ingress replies (ARP, NDISC, ICMP echo,
/// SYN cookies, ACKs) so TSO saturation of `egress_limit` cannot starve L2/L3
/// control replies and reply floods cannot consume egress capacity.
pub(crate) const REPLY_BYTE_LIMIT: usize = 8 * SMALL_BUF_SIZE;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TxKind {
    Egress,
    Reply,
}

// Egress packets travel with their TSO segment size (0 = a regular
// MTU-bounded packet; nonzero = a TCP super-segment the device splits).
type TxWork = (VirtioIoBuf, u16, TxKind);

pub(crate) struct TxQueueState {
    pub(crate) work: VecDeque<TxWork>,
    pub(crate) egress_bytes: usize,
    pub(crate) reply_bytes: usize,
    pub(crate) egress_limit: usize,
    // The largest buffer an egress transmit token can consume on this device.
    reservation: usize,
    exhausted: bool,
}

impl TxQueueState {
    pub(crate) fn new(slots: usize, tso: bool) -> Self {
        let reservation = if tso { BIG_BUF_SIZE } else { SMALL_BUF_SIZE };
        Self {
            work: VecDeque::new(),
            egress_bytes: 0,
            reply_bytes: 0,
            egress_limit: (slots * SMALL_BUF_SIZE).max(reservation),
            reservation,
            exhausted: false,
        }
    }

    pub(crate) fn writable(&self) -> bool {
        self.egress_bytes <= self.egress_limit - self.reservation
    }

    pub(crate) fn reserve(&mut self) -> Option<(usize, TxKind)> {
        if !self.writable() {
            self.exhausted = true;
            return None;
        }
        self.egress_bytes += self.reservation;
        Some((self.reservation, TxKind::Egress))
    }

    // Ingress never emits TSO. Replies draw from dedicated headroom first and
    // spill into surplus egress capacity while preserving one full egress slot.
    pub(crate) fn reserve_reply(&mut self) -> Option<(usize, TxKind)> {
        if self.reply_bytes <= REPLY_BYTE_LIMIT - SMALL_BUF_SIZE {
            self.reply_bytes += SMALL_BUF_SIZE;
            Some((SMALL_BUF_SIZE, TxKind::Reply))
        } else if self.egress_bytes + SMALL_BUF_SIZE <= self.egress_limit - self.reservation {
            self.egress_bytes += SMALL_BUF_SIZE;
            Some((SMALL_BUF_SIZE, TxKind::Egress))
        } else {
            None
        }
    }

    pub(crate) fn cancel_reservation(&mut self, reservation: usize, kind: TxKind) {
        match kind {
            TxKind::Egress => self.egress_bytes -= reservation,
            TxKind::Reply => self.reply_bytes -= reservation,
        }
    }

    pub(crate) fn push_packet(
        &mut self,
        packet: VirtioIoBuf,
        tso_seg_size: u16,
        reservation: usize,
        kind: TxKind,
    ) {
        assert!(packet.capacity() <= reservation);
        let unused = reservation - packet.capacity();
        match kind {
            TxKind::Egress => self.egress_bytes -= unused,
            TxKind::Reply => self.reply_bytes -= unused,
        }
        self.work.push_back((packet, tso_seg_size, kind));
    }

    /// Pop work and report whether doing so reopened packet admission.
    pub(crate) fn pop_front(&mut self) -> (Option<(VirtioIoBuf, u16)>, bool) {
        let was_full = !self.writable();
        let work = self.work.pop_front().map(|(packet, tso_seg_size, kind)| {
            match kind {
                TxKind::Egress => self.egress_bytes -= packet.capacity(),
                TxKind::Reply => self.reply_bytes -= packet.capacity(),
            }
            (packet, tso_seg_size)
        });
        (work, was_full && self.writable())
    }

    pub(crate) fn take_exhausted(&mut self) -> bool {
        std::mem::take(&mut self.exhausted)
    }

    pub(crate) fn discard_source(&mut self, address: IpAddr) {
        use moto_netstack::wire::{EthernetFrame, EthernetProtocol, Ipv4Packet, Ipv6Packet};
        self.work.retain(|(packet, _, kind)| {
            let bytes: &[u8] = packet.as_ref();
            let source =
                EthernetFrame::new_checked(bytes)
                    .ok()
                    .and_then(|frame| match frame.ethertype() {
                        EthernetProtocol::Ipv4 => Ipv4Packet::new_checked(frame.payload())
                            .ok()
                            .map(|packet| IpAddr::from(packet.src_addr())),
                        EthernetProtocol::Ipv6 => Ipv6Packet::new_checked(frame.payload())
                            .ok()
                            .map(|packet| IpAddr::from(packet.src_addr())),
                        _ => None,
                    });
            if source == Some(address) {
                match kind {
                    TxKind::Egress => self.egress_bytes -= packet.capacity(),
                    TxKind::Reply => self.reply_bytes -= packet.capacity(),
                }
                false
            } else {
                true
            }
        });
    }
}

type TxQueue = Rc<RefCell<TxQueueState>>;

/// Max TCP payload of one TSO super-segment we ask moto-netstack to emit.
/// Bounded by BIG_BUF_SIZE minus headers; 60K leaves comfortable room
/// (the IPv4 total-length field caps a packet at 65535 anyway).
const TSO_MAX_PAYLOAD: usize = 60 * 1024;

pub(crate) const SMALL_BUF_SIZE: usize = 2048; // RX buffers + MTU-sized TX packets.
pub(crate) const BIG_BUF_SIZE: usize = 65536; // TSO TX super-segments.

const RX_REFILL_RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_millis(50);

#[derive(Default, Clone)]
pub(crate) struct BufCache {
    small: Rc<RefCell<Vec<VirtioIoBuf>>>,
    big: Rc<RefCell<Vec<VirtioIoBuf>>>,
    small_recycle_notify: Rc<moto_sdk::async_runtime::LocalNotify>,
}

impl BufCache {
    /// `None` when `len` exceeds the largest pooled buffer, or when the
    /// allocation fails. Both are for the caller to recover from: a device
    /// buffer is not worth aborting every connection on the machine for.
    pub(crate) fn pop_buf(&self, len: usize) -> Option<VirtioIoBuf> {
        let (pool, size) = if len <= SMALL_BUF_SIZE {
            (&self.small, SMALL_BUF_SIZE)
        } else if len <= BIG_BUF_SIZE {
            (&self.big, BIG_BUF_SIZE)
        } else {
            return None;
        };
        pool.borrow_mut()
            .pop()
            .map(|mut buf| {
                buf.set_len(size);
                buf
            })
            .or_else(|| VirtioIoBuf::new_for_dma(size))
    }

    pub(crate) fn push_buf(&self, buf: VirtioIoBuf) {
        if buf.capacity() <= SMALL_BUF_SIZE {
            self.small.borrow_mut().push(buf);
            self.small_recycle_notify.notify_one();
        } else {
            self.big.borrow_mut().push(buf);
        }
    }

    pub(crate) fn small_notified(&self) -> moto_sdk::async_runtime::NotifiedFuture<'_> {
        self.small_recycle_notify.notified()
    }
}

/// Allocate one missing RX-ring buffer, retaining the deficit on failure.
pub(crate) fn allocate_rx_refill<T>(
    deficit: &mut usize,
    allocate: impl FnOnce() -> Option<T>,
) -> Option<T> {
    if *deficit == 0 {
        return None;
    }
    let buffer = allocate()?;
    *deficit -= 1;
    Some(buffer)
}

pub(crate) struct VirtioDevice {
    inner: Rc<NetDevice>,
    rx_queue: Rc<RxQueue>,
    tx_queue: TxQueue,

    // The device will notify rx_notify when it updates rx_queue.
    rx_notify: Rc<moto_sdk::async_runtime::LocalNotify>,
    // The device will listen on tx_notify for tx_queue updates.
    tx_notify: Rc<moto_sdk::async_runtime::LocalNotify>,
    /// Largest Ethernet frame this device carries, headers included, which is
    /// what moto-netstack means by `max_transmission_unit`. See [`frame_mtu`].
    frame_mtu: usize,
    csum_offload: bool,
    tso: bool,

    buf_cache: BufCache,
    stats: Rc<NetStats>,
}

/// The IP MTU to assume when the device reports none. Ethernet's default, and
/// what a tap gets unless it was configured otherwise.
pub(crate) const DEFAULT_IP_MTU: u16 = 1500;

/// The largest IP MTU the receive path can actually take delivery of.
///
/// `rx_task` posts [`SMALL_BUF_SIZE`] buffers, and without
/// `VIRTIO_NET_F_MRG_RXBUF` -- which is not negotiated -- the device cannot
/// continue one frame into a second buffer. A larger MTU would advertise an MSS
/// we are unable to receive, so believe the device only this far.
pub(crate) const MAX_IP_MTU: u16 =
    (SMALL_BUF_SIZE - moto_netstack::wire::ETHERNET_HEADER_LEN) as u16;

/// The smallest IP MTU worth believing.
///
/// moto-netstack derives the advertised MSS as
/// `ip_mtu() - ip_header_len - TCP_HEADER_LEN` on `usize`, which underflows
/// below 40 (IPv4) or 60 (IPv6); sys-io is `panic = "abort"`, so a device
/// reporting nonsense would take the whole network stack down with it. 576 is
/// IPv4's minimum reassembly buffer and no usable link is smaller, so anything
/// under it is a broken device rather than a small link.
const MIN_IP_MTU: u16 = 576;

const _: () = assert!(
    moto_netstack::config::FRAGMENTATION_BUFFER_SIZE == 65_536,
    "sys-io source fragmentation requires a 65536-byte staging buffer"
);
const _: () = assert!(
    moto_netstack::config::REASSEMBLY_BUFFER_SIZE == 65_536,
    "sys-io reassembly requires a 65536-byte per-datagram bound"
);
const _: () = assert!(
    moto_netstack::config::REASSEMBLY_BUFFER_COUNT == 4,
    "sys-io reassembly requires four bounded per-interface slots"
);

/// The `max_transmission_unit` moto-netstack wants -- a whole Ethernet frame --
/// from the IP MTU virtio reports, or from nothing when it reports nothing.
///
/// The two are 14 bytes apart and conflating them lands in the advertised MSS,
/// which is `ip_mtu()` less the IP and TCP headers. Advertising too little only
/// wastes payload; advertising too much invites a peer to send segments the
/// link cannot carry, and there is no path-MTU discovery here to recover. The
/// old fallback was 1536 used as a frame size, which is the second kind: MSS
/// 1482 on a 1500-byte link.
///
/// The device's own number is not trusted any further than the receive path can
/// honor it; see [`MAX_IP_MTU`] and [`MIN_IP_MTU`].
pub(crate) fn frame_mtu(device_ip_mtu: Option<u16>) -> usize {
    let ip_mtu = match device_ip_mtu {
        None => DEFAULT_IP_MTU,
        Some(mtu) if mtu < MIN_IP_MTU => {
            log::warn!("virtio-net: device reports MTU {mtu}; using {DEFAULT_IP_MTU}.");
            DEFAULT_IP_MTU
        }
        Some(mtu) if mtu > MAX_IP_MTU => {
            log::warn!("virtio-net: device reports MTU {mtu}; capped at {MAX_IP_MTU}.");
            MAX_IP_MTU
        }
        Some(mtu) => mtu,
    };
    ip_mtu as usize + moto_netstack::wire::ETHERNET_HEADER_LEN
}

impl VirtioDevice {
    pub(crate) fn new(inner: Rc<NetDevice>, stats: Rc<NetStats>) -> Self {
        let frame_mtu = frame_mtu(inner.mtu());
        let csum_offload = inner.csum_offload();
        let tso = inner.tso() && csum_offload;
        // Match the software queue to one hardware ring of ordinary frames.
        // TSO buffers are charged by their 64 KiB allocation, so they consume
        // 32 times as much of this bound as an MTU-sized frame.
        let rx_queue_limit = (inner.rxq_sz() as usize).max(1);
        let tx_queue = TxQueueState::new(inner.txq_sz() as usize, tso);
        let this = Self {
            inner,
            rx_queue: Rc::new(RxQueue::new(rx_queue_limit)),
            tx_queue: Rc::new(RefCell::new(tx_queue)),
            rx_notify: Default::default(),
            tx_notify: Default::default(),
            frame_mtu,
            csum_offload,
            tso,
            buf_cache: Default::default(),
            stats: stats.clone(),
        };

        let _ = moto_sdk::async_runtime::LocalRuntime::spawn(Self::rx_task(
            this.inner.clone(),
            this.rx_queue.clone(),
            this.rx_notify.clone(),
            this.buf_cache.clone(),
            stats.clone(),
        ));
        let _ = moto_sdk::async_runtime::LocalRuntime::spawn(Self::tx_task(
            this.inner.clone(),
            this.tx_queue.clone(),
            this.tx_notify.clone(),
            this.rx_notify.clone(),
            this.buf_cache.clone(),
            stats,
        ));

        this
    }

    fn tx_token(&self, (reservation, kind): (usize, TxKind)) -> VirtioTxToken {
        VirtioTxToken::new(
            self.tx_queue.clone(),
            self.tx_notify.clone(),
            self.buf_cache.clone(),
            self.stats.clone(),
            reservation,
            kind,
        )
    }

    fn mac(&self) -> &[u8; 6] {
        self.inner.mac()
    }

    async fn rx_task(
        net_dev: Rc<NetDevice>,
        rx_queue: Rc<RxQueue>,
        rx_notify: Rc<moto_sdk::async_runtime::LocalNotify>,
        buf_cache: BufCache,
        stats: Rc<NetStats>,
    ) {
        use futures::FutureExt;

        let rxq_sz = net_dev.rxq_sz() as usize;
        if rxq_sz == 0 {
            return;
        }
        let mut completions = VecDeque::with_capacity(rxq_sz);
        let mut rx_deficit = rxq_sz;

        #[cfg(debug_assertions)]
        {
            log::debug!(
                "\n\nNET: RX: current task: {}",
                moto_sdk::async_runtime::current_task_id()
            );
            moto_sdk::async_runtime::debug_current_task(true);
        }

        loop {
            while let Some(refill) =
                allocate_rx_refill(&mut rx_deficit, || buf_cache.pop_buf(SMALL_BUF_SIZE))
            {
                completions.push_back(net_dev.clone().post_read(refill).await);
            }
            debug_assert_eq!(completions.len() + rx_deficit, rxq_sz);

            if completions.is_empty() {
                // Every RX buffer failed to allocate; wait for a recycled small
                // buffer or bounded retry timer instead of exiting permanently.
                let mut recycled = buf_cache.small_notified().fuse();
                let mut retry = moto_sdk::async_runtime::sleep(RX_REFILL_RETRY_INTERVAL).fuse();
                futures::select_biased! {
                    _ = recycled => {}
                    _ = retry => {}
                }
                continue;
            }

            rx_queue.wait_for_space().await;

            // Fast path when the ring is full: no timer or select overhead.
            // Degraded partial-ring path also wakes on recycled small buffers or
            // the retry timer so missing descriptors repost on an idle link.
            let (packet, result) = if rx_deficit == 0 {
                log::trace!("NET: RX: waiting for completion");
                completions.pop_front().unwrap().await
            } else {
                let resolved = {
                    let mut next = completions.front_mut().unwrap().fuse();
                    let mut recycled = buf_cache.small_notified().fuse();
                    let mut retry = moto_sdk::async_runtime::sleep(RX_REFILL_RETRY_INTERVAL).fuse();
                    futures::select_biased! {
                        res = next => Some(res),
                        _ = recycled => None,
                        _ = retry => None,
                    }
                };
                match resolved {
                    Some(res) => {
                        completions.pop_front();
                        res
                    }
                    None => continue,
                }
            };

            // A failed or rejected completion carries no data and its buffer
            // keeps the length we posted it with, so re-post that buffer
            // itself. The driver logs why it rejected the frame; the counter
            // is what makes a misbehaving device visible from outside.
            let next_buf = match result {
                Err(err) => {
                    log::error!("NET: RX: completion failed: {err:?}.");
                    stats
                        .device_rx_dropped
                        .set(stats.device_rx_dropped.get() + 1);
                    packet
                }
                Ok(meta) => {
                    log::trace!("NET: RX {} bytes.", packet.len());
                    stats
                        .device_rx_packets
                        .set(stats.device_rx_packets.get() + 1);
                    stats
                        .device_rx_bytes
                        .set(stats.device_rx_bytes.get() + packet.len() as u64);
                    let bucket = &stats.rx_size[super::stats::rx_size_bucket(packet.len())];
                    bucket.set(bucket.get() + 1);
                    rx_queue.push_back((packet, meta));
                    rx_notify.notify_one();

                    let Some(buf) = buf_cache.pop_buf(SMALL_BUF_SIZE) else {
                        // One fewer buffer in flight; avoid allocating log
                        // formatting under OOM and let the top of loop refill.
                        rx_deficit += 1;
                        debug_assert!(rx_deficit <= rxq_sz);
                        continue;
                    };
                    buf
                }
            };

            log::trace!("NET: RX: posting read.");
            completions.push_back(net_dev.clone().post_read(next_buf).await);
        }
    }

    async fn tx_task(
        net_dev: Rc<NetDevice>,
        tx_queue: TxQueue,
        tx_notify: Rc<moto_sdk::async_runtime::LocalNotify>,
        capacity_notify: Rc<moto_sdk::async_runtime::LocalNotify>,
        buf_cache: BufCache,
        stats: Rc<NetStats>,
    ) {
        // (completion, descriptors it holds); descriptors are released
        // only when the completion resolves AND is dropped here.
        let mut completions: VecDeque<(_, usize)> = VecDeque::new();
        // txq_sz() halves the queue size assuming 2-slot chains; the real
        // descriptor count is what matters now that TSO chains span up to
        // MAX_TX_DESCS slots.
        let txq_descs = (net_dev.txq_sz() as usize) * 2;
        let mut inflight_descs = 0_usize;

        loop {
            // Guarantee descriptor headroom BEFORE post_write: post_write
            // waits for descriptors internally, and if this task blocked
            // there while every descriptor was owned by the resolved-but-
            // undropped completions in our deque, nothing would ever free
            // them — a self-deadlock (hit by the first TSO chain: the
            // deque held 128 two-descriptor chains = the entire table).
            while txq_descs - inflight_descs < virtio_async::virtio_net::MAX_TX_DESCS {
                let (completion, descs) = completions.pop_front().unwrap();
                let (buf, _) = completion.await;
                buf_cache.push_buf(buf);
                inflight_descs -= descs;
            }
            let (maybe_tx_vec, capacity_reopened) = tx_queue.borrow_mut().pop_front();
            if capacity_reopened {
                capacity_notify.notify_one();
            }

            match maybe_tx_vec {
                Some((packet, tso_seg_size)) => {
                    log::trace!("NET TX {} bytes", packet.len());
                    stats
                        .device_tx_packets
                        .set(stats.device_tx_packets.get() + 1);
                    stats
                        .device_tx_bytes
                        .set(stats.device_tx_bytes.get() + packet.len() as u64);
                    let (completion, descs) =
                        net_dev.clone().post_write(packet, tso_seg_size).await;
                    inflight_descs += descs;
                    completions.push_back((completion, descs));
                }
                None => tx_notify.notified().await,
            }
        }
    }
}

pub struct VirtioRxToken {
    buf: ManuallyDrop<VirtioIoBuf>,
    buf_cache: BufCache,
    // The device vouched for this frame's L4 checksum, so the netstack must
    // not verify it (see RxMeta::l4_csum_vouched).
    l4_csum_vouched: bool,
}

impl Drop for VirtioRxToken {
    fn drop(&mut self) {
        // SAFETY: safe as self.buf will never be accessed again.
        let buf = unsafe { ManuallyDrop::take(&mut self.buf) };
        self.buf_cache.push_buf(buf);
    }
}

impl moto_netstack::phy::RxToken for VirtioRxToken {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        log::trace!("RxToken: consume {}", self.buf.len());
        f(self.buf.as_ref())
    }

    fn meta(&self) -> moto_netstack::phy::PacketMeta {
        moto_netstack::phy::PacketMeta::default().with_l4_csum_vouched(self.l4_csum_vouched)
    }
}

pub struct VirtioTxToken {
    tx_queue: TxQueue,
    tx_notify: Rc<moto_sdk::async_runtime::LocalNotify>,
    buf_cache: BufCache,
    stats: Rc<NetStats>,
    // From PacketMeta::tso_seg_size via set_meta (the iface calls it just
    // before consume): nonzero marks a TCP super-segment.
    tso_seg_size: u16,
    reservation: usize,
    kind: TxKind,
}

impl VirtioTxToken {
    pub(crate) fn new(
        tx_queue: TxQueue,
        tx_notify: Rc<moto_sdk::async_runtime::LocalNotify>,
        buf_cache: BufCache,
        stats: Rc<NetStats>,
        reservation: usize,
        kind: TxKind,
    ) -> Self {
        Self {
            tx_queue,
            tx_notify,
            buf_cache,
            stats,
            tso_seg_size: 0,
            reservation,
            kind,
        }
    }
}

impl Drop for VirtioTxToken {
    fn drop(&mut self) {
        if self.reservation != 0 {
            self.tx_queue
                .borrow_mut()
                .cancel_reservation(self.reservation, self.kind);
        }
    }
}

impl moto_netstack::phy::TxToken for VirtioTxToken {
    fn set_meta(&mut self, meta: moto_netstack::phy::PacketMeta) {
        self.tso_seg_size = meta.tso_seg_size;
    }

    fn consume<R, F>(mut self, len: usize, f: F) -> Option<R>
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let packet = (len <= self.reservation)
            .then(|| self.buf_cache.pop_buf(len))
            .flatten();
        let Some(mut packet) = packet else {
            self.stats
                .device_tx_allocation_drops
                .set(self.stats.device_tx_allocation_drops.get() + 1);
            return None;
        };
        packet.set_len(len);
        let result = f(packet.as_mut());
        self.tx_queue.borrow_mut().push_packet(
            packet,
            self.tso_seg_size,
            self.reservation,
            self.kind,
        );
        self.reservation = 0;
        self.tx_notify.notify_one();
        log::trace!("TxToken: consume {len}.");
        Some(result)
    }
}

impl moto_netstack::phy::Device for VirtioDevice {
    type RxToken<'a>
        = VirtioRxToken
    where
        Self: 'a;

    type TxToken<'a>
        = VirtioTxToken
    where
        Self: 'a;

    fn receive(
        &mut self,
        _timestamp: moto_netstack::time::Instant,
    ) -> Option<(Self::RxToken<'_>, Option<Self::TxToken<'_>>)> {
        log::trace!("VirtioDevice::receive()");
        let (buf, meta) = self.rx_queue.pop_front()?;
        log::trace!("VirtioDevice::receive(): have {} bytes.", buf.len());
        let tx_token = self
            .tx_queue
            .borrow_mut()
            .reserve_reply()
            .map(|size| self.tx_token(size));
        Some((
            VirtioRxToken {
                buf: ManuallyDrop::new(buf),
                buf_cache: self.buf_cache.clone(),
                l4_csum_vouched: meta.l4_csum_vouched,
            },
            tx_token,
        ))
    }

    fn transmit(&mut self, _timestamp: moto_netstack::time::Instant) -> Option<Self::TxToken<'_>> {
        log::trace!("VirtioDevice::transmit()");
        let size = self.tx_queue.borrow_mut().reserve()?;
        Some(self.tx_token(size))
    }

    fn capabilities(&self) -> moto_netstack::phy::DeviceCapabilities {
        use moto_netstack::phy::Checksum;
        let mut caps = moto_netstack::phy::DeviceCapabilities::default();
        caps.medium = moto_netstack::phy::Medium::Ethernet;
        caps.max_transmission_unit = self.frame_mtu;
        // Checksum policy. RX verification is on for every frame here, and is
        // waived per frame instead: the device says whether it vouched for a
        // frame's L4 checksum (VIRTIO_NET_F_GUEST_CSUM lets it deliver frames
        // whose checksum field holds only a pseudo-header sum, or that it
        // verified itself), and that verdict rides PacketMeta from
        // VirtioRxToken::meta() to moto-netstack's TCP and UDP ingress. So the
        // GUEST_CSUM saving is kept exactly where the host actually vouched,
        // while a frame nobody vouched for — which is what QEMU delivers for
        // traffic the host did not validate — is verified rather than trusted.
        //
        // TX is unchanged: with csum_offload (VIRTIO_NET_F_CSUM) moto-netstack
        // skips computing TCP checksums (zeroes the field) and the driver's
        // post_write seeds the pseudo-header sum and sets NEEDS_CSUM instead,
        // saving a full write-side pass over TX payload. UDP TX stays in
        // software: a fragmented UDP datagram carries its L4 header only in
        // the first fragment, which NEEDS_CSUM can't describe. IPv4 *header*
        // checksums (20-ish bytes) are always computed and verified — near-free
        // and not covered by the L4 offload contract.
        caps.checksum.tcp = if self.csum_offload {
            Checksum::Rx
        } else {
            Checksum::Both
        };
        caps.checksum.udp = Checksum::Both;
        // TCP segmentation offload (VIRTIO_NET_F_HOST_TSO4+6): moto-netstack may
        // emit TCP super-segments up to this payload size; post_write marks
        // them with gso_type/gso_size and the host segments them (or, for
        // host-local delivery, consumes them whole). Requires csum_offload
        // — a TSO packet is by definition NEEDS_CSUM.
        if self.tso {
            caps.max_tso_size = TSO_MAX_PAYLOAD;
        }
        caps
    }
}

pub(crate) enum NetstackDevice {
    VirtIo(VirtioDevice),
    Loopback(moto_netstack::phy::Loopback),
    Packet(super::packet_device::PacketDevice),
}

impl NetstackDevice {
    /// Whether this device can carry traffic from off this machine.
    ///
    /// The two things that turn on this answer -- randomized ephemeral ports
    /// and the loopback-address ingress drop -- are one decision seen from
    /// either end: ports are randomized where an off-path attacker can exist,
    /// and loopback addresses are refused everywhere one can. The match is
    /// exhaustive so a third kind of device cannot be added without answering
    /// for it.
    fn is_external(&self) -> bool {
        match self {
            NetstackDevice::VirtIo(_) => true,
            NetstackDevice::Loopback(_) => false,
            NetstackDevice::Packet(_) => true,
        }
    }
}

/// RFC 7323's TCP timestamp clock.
///
/// The netstack asks for one through a bare `fn() -> u32`, so the clock has to
/// live somewhere global. It is read once per emitted segment, which is the
/// reason it is a cached value advanced by [`tick`] at the top of each poll
/// rather than a clock read on the emit path: a poll is also exactly the
/// granularity that matters, since every segment a poll emits leaves together.
pub(crate) mod tsval {
    use core::sync::atomic::{AtomicU32, Ordering};

    /// The current value, as [`generator`] hands it out.
    static NOW: AtomicU32 = AtomicU32::new(0);

    /// Added to every reading, drawn once at startup.
    ///
    /// Without it the timestamps a machine puts on the wire are its uptime, in
    /// milliseconds, told to everyone it talks to -- which dates its last
    /// reboot, and so its patch level, and lets two connections be recognized
    /// as coming from one host behind a NAT. RFC 7323 section 7.1 asks for an
    /// offset for exactly this. Note what it does *not* buy: one offset for the
    /// whole machine still leaves connections linkable to each other, which
    /// wants a per-connection offset and a netstack that can hold one.
    static OFFSET: AtomicU32 = AtomicU32::new(0);

    /// Draws the offset, before any socket exists. Idempotent, because each
    /// interface constructs itself and there is one clock between them.
    pub(crate) fn init() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            OFFSET.store(u32::from_ne_bytes(super::random_bytes()), Ordering::Relaxed);
        });
        tick();
    }

    /// Advances the clock. Called at the top of every poll.
    ///
    /// The tick is a millisecond: the fast end of RFC 7323 section 5.4's 1 ms
    /// to 1 s range, and what Linux uses. Fast enough that the value always
    /// advances within one wrap of the sequence space -- which at this link's
    /// rates goes by in seconds, and is the whole reason PAWS has anything to
    /// do -- and slow enough that the 32-bit field itself takes 49 days to come
    /// around, far longer than a segment can outlive the connection it belongs
    /// to. The truncation to `u32` *is* that wrap, and the comparison in the
    /// netstack is modular to match.
    pub(crate) fn tick() {
        // Monotonic, unlike the wall clock the netstack's own timers run on. A
        // clock that stepped backwards here would take our timestamps with it,
        // and the peer's PAWS would then refuse everything we sent until its
        // own view caught up.
        let millis = moto_rt::time::since_system_start().as_millis() as u32;
        NOW.store(
            OFFSET.load(Ordering::Relaxed).wrapping_add(millis),
            Ordering::Relaxed,
        );
    }

    /// What the netstack installs on each TCP socket.
    pub(crate) fn generator() -> u32 {
        NOW.load(Ordering::Relaxed)
    }
}

/// Bytes from the CPU's hardware RNG, for one interface at initialization.
///
/// The netstack's seed used to be the boot wall clock, which an off-path peer
/// that knows roughly when the machine booted can search offline. RDRAND costs
/// a handful of draws per device at initialization and nothing per packet or
/// per connection.
fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0_u8; N];
    moto_rt::fill_random_bytes(&mut bytes);
    bytes
}

/// How many automatic ICMP error replies one external device may send per
/// second. Legitimate errors are rare, while each triggering packet may carry
/// a forged source address and turn the reply into reflected traffic.
/// `max_icmp_error_rate` in `/system/cfg/sys-net.toml` overrides it.
pub(crate) const DEFAULT_MAX_ICMP_ERROR_RATE: NonZeroU32 = NonZeroU32::new(200).unwrap();

/// How many no-listener resets one external device may send per second:
/// FreeBSD has shipped this figure for its closed-port response limit for
/// decades. Legitimate traffic rarely draws these at all -- a real client
/// connects to ports that answer -- so the budget is only ever spent by scans
/// and floods, and a suppressed reset costs its peer one retransmission
/// round. `max_rst_rate` in `/system/cfg/sys-net.toml` overrides it.
pub(crate) const DEFAULT_MAX_RST_RATE: NonZeroU32 = NonZeroU32::new(200).unwrap();

/// The cookie SYN|ACK bound, higher because these answer the opposite
/// population: connection requests at a listener that is merely flooded, so
/// every suppression may delay a legitimate client. 1000/s is Linux's
/// long-standing challenge-ACK figure -- its closest bound on protocol
/// responses -- and an order above any connection rate this rig's serving
/// workloads have shown. `max_syn_cookie_rate` overrides it.
pub(crate) const DEFAULT_MAX_SYN_COOKIE_RATE: NonZeroU32 = NonZeroU32::new(1000).unwrap();

/// Aggregate ARP and NDP requests emitted per second by one external device.
/// The one-second bucket absorbs ordinary discovery bursts, while the reserve
/// keeps spoofable passive replies from starving local and established work.
pub(crate) const DEFAULT_NEIGHBOR_SOLICIT_RATE: u32 = 20;
pub(crate) const DEFAULT_NEIGHBOR_SOLICIT_RESERVE: u32 = 4;

/// The netstack configuration every interface is constructed from, so that the
/// draws above have exactly one call site and a self-test can take
/// configurations the way two devices would.
#[derive(Clone, Copy)]
pub(crate) struct InterfacePolicy {
    auto_icmp_echo_reply: bool,
    max_backlog_global: NonZeroUsize,
    max_backlog_per_listener: NonZeroUsize,
    max_icmp_error_rate: NonZeroU32,
    max_rst_rate: NonZeroU32,
    max_syn_cookie_rate: NonZeroU32,
}

impl From<&config::NetConfig> for InterfacePolicy {
    fn from(config: &config::NetConfig) -> Self {
        Self {
            auto_icmp_echo_reply: config.auto_icmp_echo_reply,
            max_backlog_global: config.max_backlog_global,
            max_backlog_per_listener: config.max_backlog_per_listener,
            max_icmp_error_rate: config.max_icmp_error_rate,
            max_rst_rate: config.max_rst_rate,
            max_syn_cookie_rate: config.max_syn_cookie_rate,
        }
    }
}

pub(crate) fn iface_config(
    hardware_addr: moto_netstack::wire::HardwareAddress,
    net_cfg: &InterfacePolicy,
    external: bool,
    ipv6_autoconf: bool,
) -> moto_netstack::iface::Config {
    let auto_icmp_echo_reply = net_cfg.auto_icmp_echo_reply;
    let mut config = moto_netstack::iface::Config::new(hardware_addr);
    // The seed drives IPv4 identifiers and DNS transaction ids from a small
    // linear generator, so a peer that sees a few of them can recover it; it is
    // not a secret and the netstack does not treat it as one. The ISN key is,
    // and is drawn separately for exactly that reason: deriving it from the
    // seed would leave RFC 6528's hash keyed by a recoverable value.
    config.random_seed = u64::from_ne_bytes(random_bytes());
    config.tcp_isn_key = random_bytes();
    config.tcp_cookie_key = random_bytes();
    config.time_wait_capacity = config::ram_scaled(super::orphan::DEFAULT_MAX_TIME_WAIT).get();
    config.tcp_max_half_open_global = net_cfg.max_backlog_global.get();
    config.tcp_max_half_open_per_listener = net_cfg.max_backlog_per_listener.get();
    config.tcp_max_backlog_global = net_cfg.max_backlog_global.get();
    config.tcp_max_backlog_per_listener = net_cfg.max_backlog_per_listener.get();
    config.loopback = !external;
    config.auto_icmp_echo_reply = auto_icmp_echo_reply;
    config.slaac = external
        && ipv6_autoconf
        && matches!(
            hardware_addr,
            moto_netstack::wire::HardwareAddress::Ethernet(_)
        );
    // Keep lost-request latency low without sys-io's old 5 ms request rate;
    // the cache applies this quiet interval independently per destination.
    config.discovery_silent_time = moto_netstack::time::Duration::from_millis(50);
    // The egress limits on socketless replies -- no-listener resets and
    // cookie SYN|ACKs -- exist because those replies go wherever a spoofable
    // source address says. On loopback the only peer is this machine, already
    // trusted with far more, and limiting resets there would turn a burst of
    // connects to a closed local port from prompt `ECONNREFUSED` into
    // retransmit stalls: same trust argument as the ephemeral-port
    // randomization exemption above, so loopback keeps the netstack's
    // unlimited default.
    if external {
        config.icmp_error_rate_limit = net_cfg.max_icmp_error_rate.get();
        config.tcp_rst_rate_limit = net_cfg.max_rst_rate.get();
        config.tcp_cookie_rate_limit = net_cfg.max_syn_cookie_rate.get();
        config.neighbor_solicit_rate_limit = DEFAULT_NEIGHBOR_SOLICIT_RATE;
        config.neighbor_solicit_reserve = DEFAULT_NEIGHBOR_SOLICIT_RESERVE;
    }
    config
}

/// The ephemeral port range, per IANA and RFC 6056 section 3.2.
pub(crate) const EPHEMERAL_PORT_MIN: u16 = 49152;
pub(crate) const EPHEMERAL_PORT_MAX: u16 = 65535;
const EPHEMERAL_PORT_COUNT: u16 = EPHEMERAL_PORT_MAX - EPHEMERAL_PORT_MIN + 1;

/// Where an ephemeral allocation starts looking.
///
/// RFC 6056: on a device carrying external traffic this is a uniform point in
/// the range, so an off-path attacker cannot name the 4-tuple of the next
/// connection and forge segments into it -- which, with the ISNs of patch 18
/// already unguessable, is the last piece of that tuple left to guess. On
/// loopback it stays the bottom of the range: local ports are already
/// enumerable through the socket-stats service, so randomizing them buys
/// nothing against the only attacker there is, and lowest-free keeps the
/// deterministic self-connect that covers RFC 9293 simultaneous open.
///
/// One hardware draw per allocation, not a PRNG seeded once: the state of a
/// small generator is recoverable from a few of its outputs, which is exactly
/// the weakness patch 18 removed from sequence numbers.
pub(crate) fn ephemeral_scan_start(external: bool) -> u16 {
    if !external {
        return EPHEMERAL_PORT_MIN;
    }

    // The range is a power of two, so the fold is exactly uniform.
    EPHEMERAL_PORT_MIN + u16::from_ne_bytes(random_bytes()) % EPHEMERAL_PORT_COUNT
}

/// The first port from `start` upwards, wrapping at the top of the range, that
/// `taken` does not claim. Scanning the whole range keeps the guarantee the
/// lowest-free search had: a port is refused only when all of them are in use.
///
/// `start` must be in the ephemeral range; [`ephemeral_scan_start`] is where
/// both callers get one.
///
// TODO: do better than a linear search. Inherited from the lowest-free
// allocator this replaced, and still true of it: a machine holding most of the
// range costs one lookup per occupied port per allocation.
pub(crate) fn find_ephemeral_port(start: u16, taken: impl Fn(u16) -> bool) -> Option<u16> {
    let offset = start - EPHEMERAL_PORT_MIN;
    (0..EPHEMERAL_PORT_COUNT)
        .map(|step| EPHEMERAL_PORT_MIN + (offset + step) % EPHEMERAL_PORT_COUNT)
        .find(|port| !taken(*port))
}

pub(crate) struct NetDev {
    name: String,
    pub(crate) config: config::DeviceCfg,
    /// Authenticated external provider, retained until device retirement ends.
    pub(crate) provider_pid: Option<u64>,

    device: NetstackDevice,
    pub(crate) iface: moto_netstack::iface::Interface,
    pub(crate) sockets: moto_netstack::iface::SocketSet,
    pub(crate) pending_tasks: usize,
    pub(crate) dhcp_socket: Option<moto_netstack::iface::SocketHandle>,
    pub(crate) dhcp_lease: Option<DhcpLease>,
    pub(crate) dhcp_details: Option<super::dhcp::Lease>,
    pub(crate) dhcpv6_socket: Option<moto_netstack::iface::SocketHandle>,
    pub(crate) dhcpv6_details: Option<super::dhcp::Ipv6Lease>,
    dhcpv6_acquired_at: Option<(moto_netstack::time::Instant, i64)>,

    /// [`NetstackDevice::is_external`], taken once at construction because both
    /// the netstack configuration and every ephemeral allocation need it.
    pub(crate) external: bool,

    udp_addresses_in_use: std::collections::HashMap<u16, Vec<IpAddr>>,

    tcp_ports_in_use: std::collections::HashSet<u16>,
    pub(crate) icmp_identifiers_in_use:
        std::collections::HashMap<u16, Option<moto_sdk::async_runtime::oneshot::Sender<()>>>,

    // This is the notify that drives the netstack device runtime in net.rs.
    pub(crate) device_runtime_notify: Rc<moto_sdk::async_runtime::LocalNotify>,
}

#[derive(Clone, Eq, PartialEq)]
pub(crate) struct DhcpLease {
    address: IpNetwork,
    route: Option<config::IpRoute>,
}

pub(crate) struct PollResult {
    pub activity: moto_netstack::iface::PollResult,
    pub addresses_changed: bool,
    pub addresses_renewed: bool,
    pub dhcp_changed: bool,
    pub tx_exhausted: bool,
    pub tx_alloc_oom: bool,
    pub passive_oom: bool,
}

pub(crate) enum DhcpUpdate {
    Deconfigured,
    Configured {
        address: IpNetwork,
        router: Option<Ipv4Addr>,
    },
}

pub(crate) fn apply_dhcp_update(
    name: &str,
    config: &mut config::DeviceCfg,
    iface: &mut moto_netstack::iface::Interface,
    current: &mut Option<DhcpLease>,
    update: DhcpUpdate,
) -> bool {
    let old_lease = current.take();
    if let Some(old) = &old_lease {
        config.cidrs.retain(|cidr| cidr != &old.address);
        if let Some(route) = &old.route {
            config.routes.retain(|candidate| candidate != route);
        }
    }

    let new_lease = match update {
        DhcpUpdate::Deconfigured => None,
        DhcpUpdate::Configured { address, router } => {
            config.cidrs.push(address);
            let route = router.and_then(|gateway| {
                let candidate = config::IpRoute {
                    ip_network: "0.0.0.0/0".parse().unwrap(),
                    gateway: Some(IpAddr::V4(gateway)),
                };
                if config::route_usable(config, &candidate) {
                    Some(candidate)
                } else {
                    log::warn!("{name}: DHCP router {gateway} is outside {address}; ignoring it.");
                    None
                }
            });
            if let Some(route) = &route {
                config.routes.push(route.clone());
            }
            Some(DhcpLease { address, route })
        }
    };

    let addresses_changed = old_lease != new_lease;
    *current = new_lease;
    if addresses_changed {
        iface.update_ip_addrs(|addrs| {
            addrs.retain(|cidr| !matches!(cidr, moto_netstack::wire::IpCidr::Ipv4(_)));
            addrs.extend(
                config
                    .cidrs
                    .iter()
                    .filter(|cidr| cidr.is_ipv4())
                    .map(config::ip_network_to_cidr),
            );
        });
        iface.routes_mut().update(|routes| {
            routes.retain(|route| !matches!(route.cidr, moto_netstack::wire::IpCidr::Ipv4(_)));
            routes.extend(
                config
                    .routes
                    .iter()
                    .filter(|route| {
                        route.ip_network.is_ipv4() && config::route_usable(config, route)
                    })
                    .map(|route| moto_netstack::iface::Route {
                        cidr: config::ip_network_to_cidr(&route.ip_network),
                        via_router: route.gateway.map(Into::into),
                        preferred_until: None,
                        expires_at: None,
                    }),
            );
        });

        match current {
            Some(lease) => log::info!("{name}: DHCP configured {:?}.", lease.address),
            None => log::warn!("{name}: DHCP lease lost; IPv4 deconfigured."),
        }
    }

    addresses_changed
}

/// Mirror post-DAD IPv6 addresses, deprecation state, and RA/on-link routes
/// from `iface` into `config` without disturbing IPv4 state. Returns
/// `(addresses_changed, slaac_synced)`, where `addresses_changed` reports
/// active IPv6 address additions or withdrawals and `slaac_synced` is set on
/// any autoconf state change or unchanged SLAAC RA refresh.
pub(crate) fn sync_ipv6_autoconf(
    name: &str,
    config: &mut config::DeviceCfg,
    iface: &mut moto_netstack::iface::Interface,
) -> (bool, bool) {
    if !config.ipv6_autoconf {
        return (false, false);
    }
    let slaac_synced = iface.take_slaac_synced();
    let changes = iface.take_ipv6_autoconf_changes();
    if changes == moto_netstack::iface::Ipv6AutoconfChanges::default() {
        return (false, slaac_synced);
    }

    if changes.cidrs || changes.addrs {
        let live_cidrs = iface.ip_addrs().iter().filter_map(|cidr| match cidr {
            moto_netstack::wire::IpCidr::Ipv6(c) => {
                IpNetwork::new(IpAddr::V6(c.address()), c.prefix_len()).ok()
            }
            moto_netstack::wire::IpCidr::Ipv4(_) => None,
        });
        if !config
            .cidrs
            .iter()
            .filter(|c| c.is_ipv6())
            .copied()
            .eq(live_cidrs.clone())
        {
            config.cidrs.retain(|c| !c.is_ipv6());
            config.cidrs.extend(live_cidrs);
            log::info!(
                "{name}: IPv6 autoconf addresses updated: {:?}.",
                config
                    .cidrs
                    .iter()
                    .filter(|c| c.is_ipv6())
                    .collect::<Vec<_>>()
            );
        }
    }
    if changes.deprecated || changes.addrs {
        let live_deprecated = iface.ip_addrs().iter().filter_map(|cidr| match cidr {
            moto_netstack::wire::IpCidr::Ipv6(c) if iface.is_ipv6_addr_deprecated(c.address()) => {
                Some(c.address())
            }
            _ => None,
        });
        config.deprecated_ipv6.clear();
        config.deprecated_ipv6.extend(live_deprecated);
    }
    if changes.routes {
        let live_routes = iface
            .slaac_on_link_prefixes()
            .filter_map(|p| {
                IpNetwork::new(IpAddr::V6(p.address()), p.prefix_len())
                    .ok()
                    .map(|ip_network| config::IpRoute {
                        ip_network,
                        gateway: None,
                    })
            })
            .chain(iface.routes().entries().iter().filter_map(|entry| {
                let moto_netstack::wire::IpCidr::Ipv6(c) = entry.cidr else {
                    return None;
                };
                let via_router = entry.via_router?;
                IpNetwork::new(IpAddr::V6(c.address()), c.prefix_len())
                    .ok()
                    .map(|ip_network| config::IpRoute {
                        ip_network,
                        gateway: Some(via_router.into()),
                    })
            }));
        config.routes.retain(|r| !r.ip_network.is_ipv6());
        config.routes.extend(live_routes);
    }

    (changes.addrs, true)
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Monotonic clock for `moto-netstack`, immune to wall-clock jumps.
pub(super) fn netstack_now() -> moto_netstack::time::Instant {
    let since_boot =
        moto_rt::time::Instant::now().duration_since(moto_rt::time::Instant::from_u64(0));
    let micros = since_boot.as_micros().min(i64::MAX as u128) as i64;
    moto_netstack::time::Instant::from_micros(micros)
}

fn unix_now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis().min(i64::MAX as u128) as i64)
}

/// Drain any pending DHCPv6 configuration event into `details`, preserving the
/// cached wall-clock acquisition time across timer-only republishes.
pub(crate) fn sync_dhcpv6_details(
    name: &str,
    sockets: &mut moto_netstack::iface::SocketSet,
    handle: moto_netstack::iface::SocketHandle,
    now: moto_netstack::time::Instant,
    details: &mut Option<super::dhcp::Ipv6Lease>,
    acquired_at_cache: &mut Option<(moto_netstack::time::Instant, i64)>,
) -> bool {
    // Read-only check keeps SocketSet's poll_index clean on steady-state polls.
    if !sockets
        .get::<moto_netstack::socket::dhcpv6::Socket>(handle)
        .has_event()
    {
        return false;
    }
    let socket = sockets.get_mut::<moto_netstack::socket::dhcpv6::Socket>(handle);
    let times = socket.lease_times();
    let acquired_at = socket.acquired_at();
    let Some(event) = socket.poll() else {
        return false;
    };
    match event {
        moto_netstack::socket::dhcpv6::Event::Deconfigured => {
            *details = None;
            *acquired_at_cache = None;
            log::warn!("{name}: DHCPv6 configuration lost.");
        }
        moto_netstack::socket::dhcpv6::Event::Configured(lease) => {
            let now_unix_ms = unix_now_ms();
            let to_unix_ms = |instant: moto_netstack::time::Instant| {
                let delta_ms = instant.total_micros().saturating_sub(now.total_micros()) / 1000;
                now_unix_ms.saturating_add(delta_ms)
            };
            let acquired_at_unix_ms = match acquired_at {
                Some(mono) => match *acquired_at_cache {
                    Some((prev_mono, prev_unix)) if prev_mono == mono => prev_unix,
                    _ => {
                        let unix = to_unix_ms(mono);
                        *acquired_at_cache = Some((mono, unix));
                        unix
                    }
                },
                None => {
                    *acquired_at_cache = None;
                    now_unix_ms
                }
            };
            let (renew_at_unix_ms, rebind_at_unix_ms, expires_at_unix_ms) = match times {
                Some(t) => (
                    t.renew_at.map(to_unix_ms),
                    t.rebind_at.map(to_unix_ms),
                    t.expires_at.map(to_unix_ms),
                ),
                None => (None, None, None),
            };
            *details = Some(super::dhcp::Ipv6Lease {
                address: lease.address.map(|c| c.to_string()),
                dns_servers: lease.dns_servers.clone(),
                server_id: hex_encode(lease.server_id.as_bytes()),
                acquired_at_unix_ms,
                renew_at_unix_ms,
                rebind_at_unix_ms,
                expires_at_unix_ms,
            });
            log::info!(
                "{name}: DHCPv6 configured address={:?} dns={:?}.",
                lease.address,
                lease.dns_servers
            );
        }
    }
    true
}

impl NetDev {
    pub(crate) fn new(
        name: &str,
        dev_cfg: &config::DeviceCfg,
        net_cfg: &config::NetConfig,
        device: NetstackDevice,
        id_counter: Arc<AtomicU64>,
    ) -> Self {
        Self::try_new(
            name.to_owned(),
            dev_cfg.clone(),
            net_cfg.into(),
            device,
            id_counter,
        )
        .expect("cannot allocate configured network interface")
    }

    pub(crate) fn try_new(
        name: String,
        dev_cfg: config::DeviceCfg,
        policy: InterfacePolicy,
        mut device: NetstackDevice,
        id_counter: Arc<AtomicU64>,
    ) -> std::io::Result<Self> {
        let hardware_addr = match &device {
            NetstackDevice::VirtIo(dev) => moto_netstack::wire::HardwareAddress::Ethernet(
                moto_netstack::wire::EthernetAddress::from_bytes(dev.mac()),
            ),
            NetstackDevice::Loopback(_) | NetstackDevice::Packet(_) => {
                moto_netstack::wire::HardwareAddress::Ip
            }
        };
        let external = device.is_external();
        let ipv6_autoconf_eth = external
            && dev_cfg.ipv6_autoconf
            && matches!(
                hardware_addr,
                moto_netstack::wire::HardwareAddress::Ethernet(_)
            );
        // Before any socket, since a socket's first SYN already carries a
        // timestamp and an unoffset one would be this machine's uptime.
        tsval::init();
        let config = iface_config(hardware_addr, &policy, external, dev_cfg.ipv6_autoconf);
        log::debug!("Initializing net device {name} with\nmac {hardware_addr:?}");

        let now = netstack_now();
        let (mut iface, notify) = match &mut device {
            NetstackDevice::VirtIo(dev) => (
                moto_netstack::iface::Interface::try_new(config, dev, now)
                    .ok_or(std::io::ErrorKind::OutOfMemory)?,
                // Netstack interfaces have a single poll() that does both RX and TX.
                // RX is driven by VirtioNET device; TX is driven by user sockets.
                //
                // A better stack would have these separate.
                dev.rx_notify.clone(),
            ),
            NetstackDevice::Loopback(dev) => (
                moto_netstack::iface::Interface::try_new(config, dev, now)
                    .ok_or(std::io::ErrorKind::OutOfMemory)?,
                // The loopback device has a self-contained runtime notify.
                Rc::new(moto_sdk::async_runtime::LocalNotify::default()),
            ),
            NetstackDevice::Packet(dev) => (
                moto_netstack::iface::Interface::try_new(config, dev, now)
                    .ok_or(std::io::ErrorKind::OutOfMemory)?,
                dev.poll_ready.clone(),
            ),
        };
        // The clock behind the cookie SYN|ACK's timestamp: the same one every
        // socket gets, so the stateless segment is indistinguishable.
        iface.set_tsval_generator(Some(tsval::generator));

        // Registration can refuse allocation without publishing a partial
        // table. Boot configuration still installs every entry or fails.
        let mut addresses = Vec::new();
        addresses
            .try_reserve_exact(dev_cfg.cidrs.len())
            .map_err(|_| std::io::ErrorKind::OutOfMemory)?;
        addresses.extend(dev_cfg.cidrs.iter().map(config::ip_network_to_cidr));
        iface.update_ip_addrs(|storage| *storage = addresses);
        let usable_count = dev_cfg
            .routes
            .iter()
            .filter(|route| config::route_usable(&dev_cfg, route))
            .count();
        let mut routes = Vec::new();
        routes
            .try_reserve_exact(usable_count)
            .map_err(|_| std::io::ErrorKind::OutOfMemory)?;
        routes.extend(
            dev_cfg
                .routes
                .iter()
                .filter(|route| {
                    let ok = config::route_usable(&dev_cfg, route);
                    if !ok {
                        log::warn!(
                            "{name}: ignoring route {} via {:?} with unreachable or invalid gateway.",
                            route.ip_network,
                            route.gateway
                        );
                    }
                    ok
                })
                .map(|route| moto_netstack::iface::Route {
                    cidr: config::ip_network_to_cidr(&route.ip_network),
                    via_router: route.gateway.map(Into::into),
                    preferred_until: None,
                    expires_at: None,
                }),
        );
        iface.routes_mut().update(|storage| *storage = routes);
        let _ = iface.take_ipv6_autoconf_changes();
        let _ = iface.take_slaac_synced();
        if ipv6_autoconf_eth {
            let ll_cidr = moto_netstack::wire::Ipv6Cidr::from_eui64_link_local(hardware_addr)
                .expect("Ethernet EUI-64 link-local address");
            let _ = iface.add_autoconf_ipv6_cidr(ll_cidr);
        }

        log::debug!("New NET device {name}.");

        let mut sockets = moto_netstack::iface::SocketSet::with_id_counter(id_counter);
        let dhcp_socket = (external && dev_cfg.dhcp).then(|| {
            let id = sockets.alloc_id();
            sockets.add(id, moto_netstack::socket::dhcpv4::Socket::new())
        });
        let dhcpv6_socket = ipv6_autoconf_eth.then(|| {
            let id = sockets.alloc_id();
            sockets.add(id, moto_netstack::socket::dhcpv6::Socket::new())
        });

        Ok(Self {
            name,
            config: dev_cfg,
            provider_pid: None,
            device,
            iface,
            sockets,
            dhcp_socket,
            dhcp_lease: None,
            dhcp_details: None,
            dhcpv6_socket,
            dhcpv6_details: None,
            dhcpv6_acquired_at: None,
            external,
            udp_addresses_in_use: std::collections::HashMap::new(),
            tcp_ports_in_use: std::collections::HashSet::new(),
            icmp_identifiers_in_use: std::collections::HashMap::new(),
            device_runtime_notify: notify,
            pending_tasks: 0,
        })
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn is_packet(&self) -> bool {
        matches!(self.device, NetstackDevice::Packet(_))
    }

    pub(super) fn config(&self) -> &config::DeviceCfg {
        &self.config
    }

    pub(crate) fn stop_polling(&mut self) {
        // Keep identifiers reserved until their socket guards detach, but
        // cancel the probes now, including ones waiting for their timeout.
        for cancel in self.icmp_identifiers_in_use.values_mut() {
            cancel.take();
        }
        self.device_runtime_notify.notify_one();
    }

    /// Synchronously abort and remove `handle`, queuing any owed RST into the
    /// interface's outbox and waking the device poll loop when one is queued.
    /// When `evict_time_wait` is true (explicit `SO_LINGER(0)` / device
    /// teardown), also evict any `TimeWaitTable` entry owned by `handle`.
    pub(super) fn tcp_abort_and_remove(
        &mut self,
        handle: moto_netstack::iface::SocketHandle,
        evict_time_wait: bool,
    ) {
        if evict_time_wait
            && self
                .sockets
                .get::<moto_netstack::socket::tcp::Socket>(handle)
                .state()
                == moto_netstack::socket::tcp::State::TimeWait
        {
            self.iface.remove_time_wait_by_id(u64::from(handle));
        }
        if self.iface.tcp_abort_and_remove(&mut self.sockets, handle) {
            self.device_runtime_notify.notify_one();
        }
    }

    /// Try to detach `handle` into a netstack-owned closing orphan bounded by
    /// `linger`, appending `tail` slices in order onto its transmit ring.
    /// Returns `false`, leaving `handle` un-aborted in `self.sockets`, on OOM
    /// or length overflow.
    #[must_use]
    pub(super) fn try_tcp_close_orphaned_slices<'a, I>(
        &mut self,
        handle: moto_netstack::iface::SocketHandle,
        tail: I,
        linger: std::time::Duration,
    ) -> bool
    where
        I: IntoIterator<Item = &'a [u8]>,
        I::IntoIter: Clone,
    {
        let now = netstack_now();
        let delta_us = linger.as_micros().min(i64::MAX as u128) as i64;
        let deadline =
            moto_netstack::time::Instant::from_micros(now.total_micros().saturating_add(delta_us));
        let ok =
            self.iface
                .try_tcp_close_orphaned_slices(&mut self.sockets, handle, tail, deadline);
        if ok {
            self.device_runtime_notify.notify_one();
        }
        ok
    }

    // Have to have this as a method here because it borrows self twice: for the socket and for the iface.
    pub(super) fn tcp_connect(
        &mut self,
        handle: moto_netstack::iface::SocketHandle,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
    ) -> Result<(), ()> {
        self.sockets
            .tcp_connect(handle, self.iface.context(), remote_addr, local_addr)
            .map_err(|_err| {
                log::warn!("Connect {local_addr:?} => {remote_addr:?} failed: {_err:?}");
            })?;

        self.device_runtime_notify.notify_one();
        Ok(())
    }

    pub(crate) fn poll(&mut self, stats: &NetStats) -> PollResult {
        let NetDev {
            name,
            config,
            device,
            iface,
            sockets,
            dhcp_socket,
            dhcp_lease,
            dhcp_details,
            dhcpv6_socket,
            dhcpv6_details,
            dhcpv6_acquired_at,
            udp_addresses_in_use,
            tcp_ports_in_use,
            icmp_identifiers_in_use,
            device_runtime_notify: notify,
            pending_tasks: _,
            external: _,
            provider_pid: _,
        } = self;
        // Every segment this poll emits reads the timestamp clock, so it is
        // advanced once here rather than per segment.
        tsval::tick();

        let now = netstack_now();
        let packet_device = matches!(device, NetstackDevice::Packet(_));
        let (result, tx_exhausted, tx_alloc_oom) = match device {
            NetstackDevice::Loopback(loopback) => {
                (iface.poll(now, loopback, sockets), false, false)
            }
            NetstackDevice::VirtIo(virtio_device) => {
                let drops_before = virtio_device.stats.device_tx_allocation_drops.get();
                let result = iface.poll(now, virtio_device, sockets);
                let tx_exhausted = virtio_device.tx_queue.borrow_mut().take_exhausted();
                let tx_alloc_oom =
                    virtio_device.stats.device_tx_allocation_drops.get() > drops_before;
                (result, tx_exhausted, tx_alloc_oom)
            }
            NetstackDevice::Packet(packet) => {
                let result = iface.poll(now, packet, sockets);
                (result, packet.take_exhausted(), false)
            }
        };

        let dhcp_update = dhcp_socket.and_then(|handle| {
            // Read-only check keeps SocketSet's poll_index clean on steady-state polls.
            if !sockets
                .get::<moto_netstack::socket::dhcpv4::Socket>(handle)
                .has_event()
            {
                return None;
            }
            let socket = sockets.get_mut::<moto_netstack::socket::dhcpv4::Socket>(handle);
            let times = socket.lease_times();
            socket.poll().map(|event| match event {
                moto_netstack::socket::dhcpv4::Event::Deconfigured => {
                    *dhcp_details = None;
                    DhcpUpdate::Deconfigured
                }
                moto_netstack::socket::dhcpv4::Event::Configured(lease) => {
                    let (renew, rebind, expires) = times.unwrap();
                    let acquired_at_unix_ms = unix_now_ms();
                    let to_unix_ms = |deadline: moto_netstack::time::Instant| {
                        let delta_ms =
                            deadline.total_micros().saturating_sub(now.total_micros()) / 1000;
                        acquired_at_unix_ms.saturating_add(delta_ms)
                    };
                    *dhcp_details = Some(super::dhcp::Lease {
                        address: lease.address.to_string(),
                        router: lease.router.map(Into::into),
                        dns_servers: lease.dns_servers.iter().copied().map(Into::into).collect(),
                        server_address: lease.server.address.into(),
                        server_identifier: lease.server.identifier.into(),
                        acquired_at_unix_ms,
                        renew_at_unix_ms: to_unix_ms(renew),
                        rebind_at_unix_ms: to_unix_ms(rebind),
                        expires_at_unix_ms: to_unix_ms(expires),
                    });
                    DhcpUpdate::Configured {
                        address: IpNetwork::new(
                            IpAddr::V4(lease.address.address().into()),
                            lease.address.prefix_len(),
                        )
                        .unwrap(),
                        router: lease.router.map(Into::into),
                    }
                }
            })
        });
        let dhcpv6_changed = dhcpv6_socket.is_some_and(|handle| {
            sync_dhcpv6_details(
                name,
                sockets,
                handle,
                now,
                dhcpv6_details,
                dhcpv6_acquired_at,
            )
        });
        let dhcp_changed = dhcp_update.is_some() || dhcpv6_changed;
        let v4_addresses_changed = dhcp_update
            .is_some_and(|update| apply_dhcp_update(name, config, iface, dhcp_lease, update));
        let (v6_addresses_changed, v6_autoconf_touched) = sync_ipv6_autoconf(name, config, iface);
        let addresses_changed = v4_addresses_changed || v6_addresses_changed;
        let addresses_renewed = dhcp_changed || v6_autoconf_touched;

        // One poll drains the whole receive queue, so a batch of dropped
        // frames costs one counter update here rather than one per frame.
        stats.add_ip_packet_stats(iface.take_ip_packet_stats());

        let csum_failed = iface.take_rx_csum_failed();
        if csum_failed != 0 {
            if !packet_device {
                log::warn!("{name}: dropped {csum_failed} frames with a bad TCP/UDP checksum.");
            }
            stats
                .rx_csum_failed
                .set(stats.rx_csum_failed.get() + csum_failed);
        }

        let loopback_dropped = iface.take_rx_loopback_dropped();
        if loopback_dropped != 0 {
            if !packet_device {
                log::warn!(
                    "{name}: dropped {loopback_dropped} frames carrying a loopback address: \
                     only loopback may."
                );
            }
            stats
                .rx_loopback_dropped
                .set(stats.rx_loopback_dropped.get() + loopback_dropped);
        }

        let neighbors_refused = iface.take_neighbor_admission_refused();
        if neighbors_refused != 0 {
            log::warn!(
                "{name}: refused {neighbors_refused} neighbor mappings: the cache is full and \
                 an unsolicited packet may not displace an entry."
            );
            stats
                .neighbor_admission_refused
                .set(stats.neighbor_admission_refused.get() + neighbors_refused);
        }

        let solicitations_suppressed = iface.take_neighbor_solicit_suppressed();
        if solicitations_suppressed != 0 {
            stats
                .neighbor_solicitation_suppressed
                .set(stats.neighbor_solicitation_suppressed.get() + solicitations_suppressed);
        }

        let udp_unreachable = iface.take_udp_tx_unreachable_drops();
        if udp_unreachable != 0 {
            stats
                .udp_tx_unreachable_drops
                .set(stats.udp_tx_unreachable_drops.get() + udp_unreachable);
        }

        let half_open = iface.take_tcp_half_open_total();
        if half_open != 0 {
            stats
                .tcp_half_open_total
                .set(stats.tcp_half_open_total.get() + half_open);
        }

        let syn_rst = iface.take_tcp_syn_rst_unmatched();
        if syn_rst != 0 {
            stats
                .tcp_syn_rst_unmatched
                .set(stats.tcp_syn_rst_unmatched.get() + syn_rst);
        }

        // Suppressions are the limits working as configured under a flood, so
        // they count without logging -- a warn per poll would let the flood
        // write the log.
        let icmp_suppressed = iface.take_icmp_error_suppressed();
        if icmp_suppressed != 0 {
            stats
                .icmp_errors_suppressed
                .set(stats.icmp_errors_suppressed.get() + icmp_suppressed);
        }
        let rst_suppressed = iface.take_tcp_rst_suppressed();
        if rst_suppressed != 0 {
            stats
                .tcp_rst_suppressed
                .set(stats.tcp_rst_suppressed.get() + rst_suppressed);
        }
        let cookies_suppressed = iface.take_tcp_syn_cookies_suppressed();
        if cookies_suppressed != 0 {
            stats
                .tcp_syn_cookies_suppressed
                .set(stats.tcp_syn_cookies_suppressed.get() + cookies_suppressed);
        }

        let cookies_sent = iface.take_tcp_syn_cookies_sent();
        if cookies_sent != 0 {
            stats
                .tcp_syn_cookies_sent
                .set(stats.tcp_syn_cookies_sent.get() + cookies_sent);
        }
        let cookies_accepted = iface.take_tcp_syn_cookies_accepted();
        if cookies_accepted != 0 {
            stats
                .tcp_syn_cookies_accepted
                .set(stats.tcp_syn_cookies_accepted.get() + cookies_accepted);
        }
        let cookies_rejected = iface.take_tcp_syn_cookies_rejected();
        if cookies_rejected != 0 {
            stats
                .tcp_syn_cookies_rejected
                .set(stats.tcp_syn_cookies_rejected.get() + cookies_rejected);
        }
        let restores_dropped = iface.take_tcp_cookie_restores_dropped();
        if restores_dropped != 0 {
            log::warn!(
                "{name}: dropped {restores_dropped} verified cookie restorations due to \
                 allocation failure."
            );
            stats
                .tcp_cookie_restores_dropped
                .set(stats.tcp_cookie_restores_dropped.get() + restores_dropped);
        }
        let accept_overflow = iface.take_tcp_accept_overflow();
        if accept_overflow != 0 {
            stats
                .tcp_accept_overflow
                .set(stats.tcp_accept_overflow.get() + accept_overflow);
        }
        let passive_oom = iface.take_tcp_passive_alloc_failed() > 0;
        let abort_failed = iface.take_tcp_abort_failed();
        if abort_failed != 0 {
            stats
                .tcp_abort_failed
                .set(stats.tcp_abort_failed.get() + abort_failed);
        }

        PollResult {
            activity: result,
            addresses_changed,
            addresses_renewed,
            dhcp_changed,
            tx_exhausted,
            tx_alloc_oom,
            passive_oom,
        }
    }

    pub(super) fn poll_delay(&mut self) -> Option<std::time::Duration> {
        self.iface
            .poll_delay(netstack_now(), &self.sockets)
            .map(Into::into)
    }

    pub(super) fn poll_maintenance_delay(&self) -> Option<std::time::Duration> {
        self.iface
            .poll_maintenance_delay(netstack_now(), &self.sockets)
            .map(Into::into)
    }

    pub(crate) fn ip_addesses(&self) -> Vec<IpAddr> {
        let cidrs = self.iface.ip_addrs();
        let mut addresses = Vec::with_capacity(cidrs.len());
        for cidr in cidrs {
            addresses.push(cidr.address().into());
        }

        addresses
    }

    pub(crate) fn is_external(&self) -> bool {
        self.external
    }

    pub(super) fn discard_queued_source(&mut self, address: IpAddr) {
        if let NetstackDevice::VirtIo(device) = &mut self.device {
            device.tx_queue.borrow_mut().discard_source(address);
        }
        self.device_runtime_notify.notify_one();
    }

    /// Pick the highest-ranked assigned IP of the requested family (`ipv4`) on
    /// this device, along with its `(is_external, family_rank)` score.
    pub(super) fn representative_udp_ip(&self, ipv4: bool) -> Option<((bool, u8), IpAddr)> {
        let mut best: Option<(u8, IpAddr)> = None;
        for cidr in self.iface.ip_addrs() {
            let (rank, ip) = match (*cidr, ipv4) {
                (moto_netstack::wire::IpCidr::Ipv4(c), true) => {
                    let v4 = c.address();
                    if v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast() {
                        continue;
                    }
                    let rank = (u8::from(!v4.is_loopback()) << 1) | u8::from(!v4.is_link_local());
                    (rank, IpAddr::V4(v4))
                }
                (moto_netstack::wire::IpCidr::Ipv6(c), false) => {
                    let v6 = c.address();
                    if v6.is_unspecified() || v6.is_multicast() {
                        continue;
                    }
                    let deprecated = self.iface.is_ipv6_addr_deprecated(v6)
                        || self.config.deprecated_ipv6.contains(&v6);
                    let rank = (u8::from(!v6.is_loopback()) << 2)
                        | (u8::from(!v6.is_unicast_link_local()) << 1)
                        | u8::from(!deprecated);
                    (rank, IpAddr::V6(v6))
                }
                _ => continue,
            };
            if best.is_none_or(|(best_rank, _)| rank > best_rank) {
                best = Some((rank, ip));
            }
        }
        best.map(|(rank, ip)| ((self.external, rank), ip))
    }

    /// Select a per-destination source IP on this device for a wildcard UDP send.
    pub(super) fn select_udp_source(&self, dst: IpAddr, local_delivery: bool) -> Option<IpAddr> {
        if dst.is_unspecified() || (!local_delivery && self.external && dst.is_loopback()) {
            return None;
        }
        match dst {
            IpAddr::V6(dst_v6) => {
                let candidates = || {
                    self.iface.ip_addrs().iter().filter_map(|cidr| match cidr {
                        moto_netstack::wire::IpCidr::Ipv6(c) => {
                            let addr = c.address();
                            let deprecated = self.iface.is_ipv6_addr_deprecated(addr)
                                || self.config.deprecated_ipv6.contains(&addr);
                            Some((addr, c.prefix_len(), deprecated))
                        }
                        moto_netstack::wire::IpCidr::Ipv4(_) => None,
                    })
                };
                config::select_ipv6_source_from(candidates(), dst_v6)
                    .or_else(|| {
                        if local_delivery && dst_v6.is_loopback() {
                            config::select_ipv6_source_from(
                                candidates(),
                                std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
                            )
                        } else {
                            None
                        }
                    })
                    .map(IpAddr::V6)
            }
            IpAddr::V4(dst_v4) => {
                let allow_loopback = local_delivery || !self.external;
                let v4_cidrs = self
                    .iface
                    .ip_addrs()
                    .iter()
                    .filter_map(move |cidr| match cidr {
                        moto_netstack::wire::IpCidr::Ipv4(c) => {
                            let src = c.address();
                            let ok = !src.is_unspecified()
                                && !src.is_multicast()
                                && !src.is_broadcast()
                                && (!src.is_loopback() || allow_loopback);
                            ok.then_some(*c)
                        }
                        moto_netstack::wire::IpCidr::Ipv6(_) => None,
                    });
                let v4_routes = self.iface.routes().entries().iter().filter_map(|route| {
                    if route.expires_at.is_some_and(|exp| netstack_now() > exp) {
                        return None;
                    }
                    let moto_netstack::wire::IpCidr::Ipv4(cidr) = route.cidr else {
                        return None;
                    };
                    let gw = match route.via_router {
                        Some(moto_netstack::wire::IpAddress::Ipv4(gw)) => Some(gw),
                        None => None,
                        Some(moto_netstack::wire::IpAddress::Ipv6(_)) => return None,
                    };
                    Some((cidr, gw))
                });
                if let Some((_, src)) =
                    config::select_ipv4_route_source(v4_cidrs.clone(), v4_routes, dst_v4)
                {
                    return Some(IpAddr::V4(src));
                }
                let mut fallback: Option<((bool, bool), Ipv4Addr)> = None;
                for c in v4_cidrs {
                    let src = c.address();
                    let rank = (!src.is_loopback(), !src.is_link_local());
                    if fallback.is_none_or(|(best_rank, _)| rank > best_rank) {
                        fallback = Some((rank, src));
                    }
                }
                fallback.map(|(_, ip)| IpAddr::V4(ip))
            }
        }
    }

    fn has_udp_addr_conflict(&self, addr: SocketAddr) -> bool {
        let b = addr.ip();
        self.udp_addresses_in_use
            .get(&addr.port())
            .is_some_and(|ips| {
                ips.iter().any(|&a| {
                    a.is_ipv4() == b.is_ipv4()
                        && (a.is_unspecified() || b.is_unspecified() || a == b)
                })
            })
    }

    pub(super) fn get_ephemeral_udp_port(&self, local_ip_addr: &IpAddr) -> Option<u16> {
        find_ephemeral_port(ephemeral_scan_start(self.external), |port| {
            self.has_udp_addr_conflict(SocketAddr::new(*local_ip_addr, port))
        })
    }

    pub(super) fn add_udp_addr_in_use(&mut self, addr: SocketAddr) -> std::io::Result<()> {
        if self.has_udp_addr_conflict(addr) {
            return Err(std::io::Error::from(ErrorKind::AddrInUse));
        }
        if let Some(ips) = self.udp_addresses_in_use.get_mut(&addr.port()) {
            ips.try_reserve(1).map_err(|_| ErrorKind::OutOfMemory)?;
            ips.push(addr.ip());
        } else {
            self.udp_addresses_in_use
                .try_reserve(1)
                .map_err(|_| ErrorKind::OutOfMemory)?;
            let mut ips = Vec::new();
            ips.try_reserve_exact(1)
                .map_err(|_| ErrorKind::OutOfMemory)?;
            ips.push(addr.ip());
            self.udp_addresses_in_use.insert(addr.port(), ips);
        }
        Ok(())
    }

    pub(super) fn remove_udp_addr_in_use(&mut self, addr: &SocketAddr) {
        let mut emptied = false;
        let removed = self
            .udp_addresses_in_use
            .get_mut(&addr.port())
            .is_some_and(|ips| {
                let Some(pos) = ips.iter().position(|&ip| ip == addr.ip()) else {
                    return false;
                };
                ips.swap_remove(pos);
                emptied = ips.is_empty();
                true
            });
        if emptied {
            self.udp_addresses_in_use.remove(&addr.port());
        }
        if removed {
            log::debug!("{}: removed udp addr in use {addr:?}", self.name);
        } else {
            log::error!("{}: udp addr {addr:?} was not in use.", self.name);
        }
    }

    pub(super) fn get_ephemeral_tcp_port(
        &mut self,
        local_ip_addr: &IpAddr,
        remote_addr: Option<SocketAddr>,
        is_reserved: impl Fn(u16) -> bool,
    ) -> Option<u16> {
        let port = find_ephemeral_port(ephemeral_scan_start(self.external), |port| {
            self.tcp_ports_in_use.contains(&port)
                || self.iface.has_time_wait_local_port(port)
                || self.iface.has_listen_local_port(port)
                || remote_addr.is_some_and(|remote| {
                    let local = SocketAddr::new(*local_ip_addr, port);
                    self.iface.has_time_wait_tuple(local.into(), remote.into())
                        || self.iface.has_time_wait_tuple(remote.into(), local.into())
                        || self
                            .iface
                            .has_syn_request_tuple(local.into(), remote.into())
                        || self
                            .iface
                            .has_syn_request_tuple(remote.into(), local.into())
                })
                || is_reserved(port)
        })?;
        self.tcp_ports_in_use.insert(port);
        Some(port)
    }

    pub(super) fn free_ephemeral_tcp_port(&mut self, port: u16) {
        self.tcp_ports_in_use.remove(&port);
    }

    pub(crate) fn ip_mtu(&self) -> usize {
        use moto_netstack::phy::Device;

        match &self.device {
            NetstackDevice::VirtIo(device) => device.capabilities().ip_mtu(),
            NetstackDevice::Loopback(device) => device.capabilities().ip_mtu(),
            NetstackDevice::Packet(device) => device.capabilities().ip_mtu(),
        }
    }

    pub(crate) fn get_icmp_identifier(
        &mut self,
    ) -> Option<(u16, moto_sdk::async_runtime::oneshot::Receiver<()>)> {
        let identifier = (1..=u16::MAX)
            .find(|identifier| !self.icmp_identifiers_in_use.contains_key(identifier))?;
        let (cancel, removed) = moto_sdk::async_runtime::oneshot();
        self.icmp_identifiers_in_use
            .insert(identifier, Some(cancel));
        Some((identifier, removed))
    }

    pub(crate) fn free_icmp_identifier(&mut self, identifier: u16) {
        if self.icmp_identifiers_in_use.remove(&identifier).is_none() {
            log::error!(
                "{}: ICMP identifier {identifier} was not in use.",
                self.name
            );
        }
    }
}
