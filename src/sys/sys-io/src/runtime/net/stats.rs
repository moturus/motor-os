//! Statistics for Net runtime, including devices and sockets.
//!
//! sys-io's stats provider (`crate::stats_server`) runs on its own thread, but
//! the net stats live in this single-threaded async runtime (plain `Cell`s) and
//! can't be read from there directly. Instead the stats-server thread *polls*
//! them: it sends a request over a cross-thread channel that
//! [`stats_responder_task`] (running in the net runtime) answers with a freshly
//! built snapshot. Best effort, never precise.
//!
//! This module also hosts the `sys-io-stats-service` sync-RPC service (see
//! [`moto_sdk::sys_io::stats`]) that lists live TCP sockets and external device
//! providers. It reuses the same request path into the net runtime; provider
//! discovery reports query failures rather than returning an empty list.

use moto_sdk::ipc::sync::{ChannelSize, LocalServer, RequestHeader, ResponseHeader};
use moto_sdk::stats::{MetricDescWire, MetricEntry};
use moto_sdk::sys_io::stats::{
    CMD_LIST_EXTERNAL_NET_DEVICE_PIDS, CMD_TCP_STATS, GetTcpSocketStatsRequest,
    GetTcpSocketStatsResponse, ListExternalNetDevicePidsResponse, MAX_TCP_SOCKET_STATS,
    TcpSocketStatsV1, URL_IO_STATS,
};
use moto_sys::SysHandle;
use std::{cell::Cell, rc::Rc, sync::OnceLock};

/// Net metric ids. They are private to sys-io: collectors learn their names
/// dynamically via `CMD_DESCRIBE` (moto-stats hardcodes no metric ids).
mod ids {
    pub const NET_NUM_DEVICES: u32 = 0;
    pub const NET_ACTIVE_CLIENTS: u32 = 1;
    pub const NET_TOTAL_CLIENTS: u32 = 2;
    pub const NET_TCP_SOCKETS: u32 = 3;
    pub const NET_TOTAL_TCP_SOCKETS: u32 = 4;
    pub const NET_TCP_LISTENING_SOCKETS: u32 = 5;
    pub const NET_UDP_SOCKETS: u32 = 6;
    pub const NET_TOTAL_UDP_SOCKETS: u32 = 7;

    // Data-path performance counters (see [`super::NetStats`]), added to
    // diagnose TCP throughput/latency (rnetbench). All always live.
    pub const NET_DEVICE_RX_PACKETS: u32 = 8;
    pub const NET_DEVICE_RX_BYTES: u32 = 9;
    pub const NET_DEVICE_TX_PACKETS: u32 = 10;
    pub const NET_DEVICE_TX_BYTES: u32 = 11;
    pub const NET_TCP_RX_MSGS: u32 = 12;
    pub const NET_TCP_RX_BYTES: u32 = 13;
    pub const NET_TCP_TX_MSGS: u32 = 14;
    pub const NET_TCP_TX_BYTES: u32 = 15;
    pub const NET_TCP_RX_ACKS: u32 = 16;
    pub const NET_TCP_RX_ALLOC_WAITS: u32 = 17;
    pub const NET_POLL_RUNS: u32 = 18;
    pub const NET_UDP_TX_DROPPED: u32 = 19;
    pub const NET_DEVICE_RX_DROPPED: u32 = 20;
    pub const NET_RX_CSUM_FAILED: u32 = 21;
    pub const NET_TCP_HALF_OPEN: u32 = 22;
    pub const NET_TCP_HALF_OPEN_TOTAL: u32 = 23;
    pub const NET_TCP_SYN_RST_UNMATCHED: u32 = 24;
    pub const NET_NEIGHBOR_ADMISSION_REFUSED: u32 = 27;
    pub const NET_RX_LOOPBACK_DROPPED: u32 = 28;

    /// The received-frame size histogram takes this id and the ones above it,
    /// one per bucket, so the next metric added starts after the whole range.
    /// See [`super::RX_SIZE_BUCKETS`].
    pub const NET_DEVICE_RX_SIZE_BASE: u32 = 29;

    // SYN cookies (engaged by ListenTable when half-open caps are reached).
    pub const NET_TCP_COOKIES_SENT: u32 = 41;
    pub const NET_TCP_COOKIES_ACCEPTED: u32 = 42;
    pub const NET_TCP_COOKIES_REJECTED: u32 = 43;
    pub const NET_TCP_COOKIE_RESTORES_DROPPED: u32 = 44;

    // The io_channel accept pool (see `net_listener`).
    pub const NET_LISTENERS_ARMED: u32 = 45;
    pub const NET_CLIENTS_REFUSED: u32 = 46;

    // Egress rate limits on automatically generated replies.
    pub const NET_TCP_RST_SUPPRESSED: u32 = 47;
    pub const NET_TCP_COOKIES_SUPPRESSED: u32 = 48;

    // Established sockets waiting for accept(), and connections refused at
    // that queue's hard limits.
    pub const NET_TCP_ACCEPT_BACKLOG: u32 = 49;
    pub const NET_TCP_ACCEPT_OVERFLOW: u32 = 50;

    // IP fragmentation, reassembly, and path-MTU discovery.
    pub const NET_IPV4_FRAGMENTS_RX: u32 = 51;
    pub const NET_IPV6_FRAGMENTS_RX: u32 = 52;
    pub const NET_IPV4_FRAGMENTS_TX: u32 = 53;
    pub const NET_IPV6_FRAGMENTS_TX: u32 = 54;
    pub const NET_REASSEMBLIES_COMPLETED: u32 = 55;
    pub const NET_REASSEMBLY_MALFORMED_DROPS: u32 = 56;
    pub const NET_REASSEMBLY_NO_SLOT_DROPS: u32 = 57;
    pub const NET_REASSEMBLY_ALLOCATION_DROPS: u32 = 58;
    pub const NET_REASSEMBLY_EXPIRY_DROPS: u32 = 59;
    pub const NET_REASSEMBLY_DUPLICATES: u32 = 60;
    pub const NET_REASSEMBLY_RANGE_LIMIT_DROPS: u32 = 61;
    pub const NET_EGRESS_FRAGMENT_STAGE_BUSY_DROPS: u32 = 62;
    pub const NET_PMTU_UPDATES_ACCEPTED: u32 = 63;
    pub const NET_ICMP_PMTU_MESSAGES_REJECTED: u32 = 64;

    pub const NET_CHANNELS: u32 = 65;
    pub const NET_ICMP_ERRORS_SUPPRESSED: u32 = 66;
    pub const NET_UDP_TX_ADMISSION_DROPS: u32 = 67;
    pub const NET_UDP_TX_BUFFER_FULL_DROPS: u32 = 68;
    pub const NET_DEVICE_TX_ALLOCATION_DROPS: u32 = 69;
    pub const NET_TCP_ABORT_FAILED: u32 = 70;
    pub const NET_UDP_TX_UNREACHABLE_DROPS: u32 = 71;
    pub const NET_NEIGHBOR_SOLICITATION_SUPPRESSED: u32 = 72;
    pub const NET_DEVICE_SLOTS: u32 = 73;
    pub const NET_DEVICE_SLOT_BYTES: u32 = 74;
    pub const NET_PACKET_DEVICES: u32 = 75;
    pub const NET_PACKET_BUFFER_BYTES: u32 = 76;
    pub const NET_PACKET_MALFORMED: u32 = 77;
    pub const NET_PACKET_RX_DROPPED: u32 = 78;
    pub const NET_PACKET_RX_HIGH_WATER: u32 = 79;
    pub const NET_PACKET_TX_HIGH_WATER: u32 = 80;
    pub const NET_UDP_TX_BOUNDARY_DROPS: u32 = 81;
}

/// Upper bounds, in bytes, of the received-frame size histogram. A frame larger
/// than the last bound falls in a bucket of its own, so there is one more bucket
/// than there are bounds here.
///
/// 64 separates bare ACKs from data. 1514 is a full Ethernet frame, so the top
/// bucket cannot fill until the driver acks guest segmentation offload and the
/// device starts delivering coalesced super-segments -- the receive-coalescing
/// decision in `docs/plans/networking-remaining-steps.md`.
pub(crate) const RX_SIZE_BUCKETS: [usize; 4] = [64, 512, 1024, 1514];

/// Which [`NetStats::rx_size`] bucket a frame of `len` bytes belongs in.
pub(crate) fn rx_size_bucket(len: usize) -> usize {
    RX_SIZE_BUCKETS
        .iter()
        .position(|bound| len <= *bound)
        .unwrap_or(RX_SIZE_BUCKETS.len())
}

/// The metric name of histogram bucket `idx`.
fn rx_size_metric_name(idx: usize) -> String {
    match RX_SIZE_BUCKETS.get(idx) {
        Some(bound) => format!("net.device.rx_size.le_{bound}"),
        None => format!(
            "net.device.rx_size.gt_{}",
            RX_SIZE_BUCKETS[RX_SIZE_BUCKETS.len() - 1]
        ),
    }
}

/// Net runtime statistics: socket-count gauges plus data-path performance
/// counters. Everything that touches them runs on the single-threaded net
/// runtime, so plain `Cell`s are race-free and cost a few ns to bump.
/// Created once in [`super::init`] and shared via `Rc` (`NetRuntime::stats`);
/// mirrors `runtime::fs::stats::FsStats`.
#[derive(Default)]
pub(crate) struct NetStats {
    pub num_devices: Cell<u64>,
    // Device tables are sampled when answering metrics. Queue bytes stay
    // charged until their last token/adapter reference has been released.
    pub device_slots: Cell<u64>,
    pub device_slot_bytes: Cell<u64>,
    pub packet_devices: Cell<u64>,
    pub packet_buffer_bytes: Cell<u64>,
    pub packet_malformed: Cell<u64>,
    pub packet_rx_dropped: Cell<u64>,
    /// Largest per-direction occupancy seen on any packet device.
    pub packet_rx_high_water: Cell<u64>,
    pub packet_tx_high_water: Cell<u64>,
    pub active_clients: Cell<u64>,
    pub total_clients: Cell<u64>,
    pub tcp_sockets: Cell<u64>,
    pub total_tcp_sockets: Cell<u64>,
    pub tcp_listening_sockets: Cell<u64>,
    pub udp_sockets: Cell<u64>,
    pub total_udp_sockets: Cell<u64>,

    // Data-path performance counters, added to diagnose TCP
    // throughput/latency (rnetbench). All always live.
    /// Ethernet frames received from virtio devices (excludes loopback).
    pub device_rx_packets: Cell<u64>,
    /// Bytes in those frames, headers included.
    pub device_rx_bytes: Cell<u64>,
    /// Ethernet frames submitted to virtio devices (excludes loopback).
    pub device_tx_packets: Cell<u64>,
    /// Bytes in those frames, headers included.
    pub device_tx_bytes: Cell<u64>,
    /// Frames dropped after admission because no DMA-capable TX buffer could
    /// be allocated. TCP may recover by retransmitting; UDP does not.
    pub device_tx_allocation_drops: Cell<u64>,
    /// Active TCP resets that could not be queued. Socket teardown still
    /// proceeds; resets are best-effort and are never retransmitted.
    pub tcp_abort_failed: Cell<u64>,
    /// TcpStreamRx messages (io_pages) sent to clients.
    pub tcp_rx_msgs: Cell<u64>,
    /// Payload bytes in those messages. Page fill ratio =
    /// tcp_rx_bytes / (tcp_rx_msgs * 4096).
    pub tcp_rx_bytes: Cell<u64>,
    /// TcpStreamTx messages received from clients (one message carries
    /// up to 8 io_pages).
    pub tcp_tx_msgs: Cell<u64>,
    /// Payload bytes in those messages. Same fill caveat as tcp_rx_bytes.
    pub tcp_tx_bytes: Cell<u64>,
    /// TcpStreamRxAck messages received. One per stream: the client's
    /// I-am-ready signal that starts the RX pump (the vestigial
    /// every-8th-Rx-msg acks were deleted 2026-07-11).
    pub tcp_rx_acks: Cell<u64>,
    /// Times the TCP RX pump found the subchannel out of io_pages and
    /// had to wait for the client to consume + free one.
    pub tcp_rx_alloc_waits: Cell<u64>,
    /// moto-netstack `iface.poll()` calls (all devices, loopback included).
    pub poll_runs: Cell<u64>,
    /// UDP datagrams discarded because the socket they name is not ours to
    /// send on any more: dropped, or owned by another client. A client that
    /// keeps its close behind the datagrams it staged never lands here, so a
    /// rising count means datagrams are being lost to that reordering.
    pub udp_tx_dropped: Cell<u64>,
    /// Complete UDP datagrams discarded at the per-socket TX admission limits.
    pub udp_tx_admission_drops: Cell<u64>,
    /// Complete UDP datagrams whose route would change the packet device.
    pub udp_tx_boundary_drops: Cell<u64>,
    /// Complete UDP datagrams discarded because the netstack TX ring was full.
    pub udp_tx_buffer_full_drops: Cell<u64>,
    /// UDP datagrams discarded because no owned source address, route, or
    /// next-hop neighbor was available. Dropping the head lets later datagrams
    /// proceed.
    pub udp_tx_unreachable_drops: Cell<u64>,
    /// Receive completions the virtio driver rejected before the netstack saw
    /// them: a used length that cannot hold the virtio-net header or overruns
    /// the buffer we posted, or a header the negotiated feature set cannot
    /// produce (a GSO frame, or one spanning several buffers). Nothing on the
    /// network can cause one; a rising count means the device is misbehaving.
    pub device_rx_dropped: Cell<u64>,
    /// Received TCP segments and UDP datagrams the netstack dropped because
    /// their checksum did not verify. Frames the device vouched for are never
    /// verified, so they cannot land here; a nonzero count means either real
    /// corruption on the wire or a device that vouched for less than it should
    /// have.
    pub rx_csum_failed: Cell<u64>,
    /// Active half-open `SYN-RECEIVED` requests tracked in `ListenTable`
    /// across all devices.
    pub tcp_half_open: Cell<u64>,
    /// Passive `ListenTable` `SYN-RECEIVED` admissions. SYN retransmissions
    /// and stateless cookie handshakes do not create another half-open entry.
    pub tcp_half_open_total: Cell<u64>,
    /// Connection requests the netstack reset because nothing was listening for
    /// them. Only bare SYNs count.
    pub tcp_syn_rst_unmatched: Cell<u64>,
    /// SYN cookies minted: connection requests answered statelessly because
    /// a listener reached its half-open cap. A rising count is a SYN flood
    /// being ridden out.
    pub tcp_syn_cookies_sent: Cell<u64>,
    /// Cookie handshakes completed: connections a verified cookie ACK proved
    /// and promoted into the accept path.
    pub tcp_syn_cookies_accepted: Cell<u64>,
    /// Unmatched ACKs at cookie-verifying endpoints that failed validation
    /// and were reset -- forged or expired cookies, or a bad timestamp echo.
    pub tcp_syn_cookies_rejected: Cell<u64>,
    /// Verified cookie restorations lost to queue overflow or allocation
    /// failure; each cost the peer a retransmission.
    pub tcp_cookie_restores_dropped: Cell<u64>,
    /// Automatic ICMP errors `max_icmp_error_rate` suppressed. A rising count
    /// is a packet flood or scan being prevented from turning this interface
    /// into a reflector; loopback is exempt.
    pub icmp_errors_suppressed: Cell<u64>,
    /// No-listener resets `max_rst_rate`'s bucket suppressed: the offending
    /// segment was dropped unanswered. A rising count is a scan or reflection
    /// attempt being ridden out; loopback is exempt, so nothing local lands
    /// here.
    pub tcp_rst_suppressed: Cell<u64>,
    /// Cookie SYN|ACKs `max_syn_cookie_rate`'s bucket suppressed: the request
    /// was dropped for the peer to retransmit, as if cookies were not
    /// engaged. Nonzero means a flood beyond both the half-open cap and the
    /// cookie rate.
    pub tcp_syn_cookies_suppressed: Cell<u64>,
    /// Established sockets waiting for their listener's next accept.
    pub tcp_accept_backlog: Cell<u64>,
    /// Completed connections reset because that backlog was full.
    pub tcp_accept_overflow: Cell<u64>,
    /// io_channel listeners armed and parked for a client, or requested and
    /// about to be. Zero is the state where a connect would answer
    /// `NotReady`; the accept path's floor refuses its client rather than
    /// serve from it.
    pub net_listeners_armed: Cell<u64>,
    /// Clients answered with an explicit `E_OUT_OF_MEMORY` refusal -- the
    /// armed-listener floor -- instead of being served.
    pub clients_refused: Cell<u64>,
    /// Neighbor mappings the netstack refused because an unsolicited packet --
    /// an ARP request or a neighbor solicitation, either of which any peer on
    /// the segment can send -- offered one while the cache was full. Such a
    /// packet may never displace a cached neighbor, so a rising count means
    /// either more neighbors than the cache holds or someone trying to flush
    /// it.
    pub neighbor_admission_refused: Cell<u64>,
    /// ARP and NDP requests held back by the aggregate interface limit. A
    /// rising count means neighbor churn or spoofed sources are exhausting the
    /// untrusted share; protected socket work may still use the reserve.
    pub neighbor_solicitation_suppressed: Cell<u64>,
    /// Frames the netstack dropped because an IPv4 or IPv6 loopback address
    /// arrived on a device that is not loopback. Nothing legitimate produces
    /// one: such a frame is either a peer claiming to be a local process -- the
    /// trust every program that checks for a loopback peer relies on -- or a
    /// badly misrouted one.
    pub rx_loopback_dropped: Cell<u64>,
    /// Received frame lengths, bucketed by [`RX_SIZE_BUCKETS`]. This is what
    /// `device_rx_bytes / device_rx_packets` averages away: the same 509 B/pkt
    /// mean comes both from all-512-byte data frames and from a mix of bare
    /// ACKs with MTU-framed data, and only the second leaves room to coalesce.
    pub rx_size: [Cell<u64>; RX_SIZE_BUCKETS.len() + 1],

    // IP fragmentation, reassembly, and path-MTU discovery. These accumulate
    // the drain-on-read per-interface counters in moto-netstack.
    pub ipv4_fragments_rx: Cell<u64>,
    pub ipv6_fragments_rx: Cell<u64>,
    pub ipv4_fragments_tx: Cell<u64>,
    pub ipv6_fragments_tx: Cell<u64>,
    pub reassemblies_completed: Cell<u64>,
    pub reassembly_malformed_drops: Cell<u64>,
    pub reassembly_no_slot_drops: Cell<u64>,
    pub reassembly_allocation_drops: Cell<u64>,
    pub reassembly_expiry_drops: Cell<u64>,
    pub reassembly_duplicates: Cell<u64>,
    pub reassembly_range_limit_drops: Cell<u64>,
    pub egress_fragment_stage_busy_drops: Cell<u64>,
    pub pmtu_updates_accepted: Cell<u64>,
    pub icmp_pmtu_messages_rejected: Cell<u64>,
}

impl NetStats {
    pub(crate) fn add_ip_packet_stats(&self, sample: moto_netstack::iface::IpPacketStats) {
        macro_rules! accumulate {
            ($field:ident) => {
                if sample.$field != 0 {
                    self.$field
                        .set(self.$field.get().wrapping_add(sample.$field));
                }
            };
        }

        accumulate!(ipv4_fragments_rx);
        accumulate!(ipv6_fragments_rx);
        accumulate!(ipv4_fragments_tx);
        accumulate!(ipv6_fragments_tx);
        accumulate!(reassemblies_completed);
        accumulate!(reassembly_malformed_drops);
        accumulate!(reassembly_no_slot_drops);
        accumulate!(reassembly_allocation_drops);
        accumulate!(reassembly_expiry_drops);
        accumulate!(reassembly_duplicates);
        accumulate!(reassembly_range_limit_drops);
        accumulate!(egress_fragment_stage_busy_drops);
        accumulate!(pmtu_updates_accepted);
        accumulate!(icmp_pmtu_messages_rejected);
    }

    /// Build a snapshot of the metrics in moto-stats wire form. Mirrors
    /// [`descriptors`].
    pub(crate) fn entries(&self, channels: u64) -> Vec<MetricEntry> {
        let mut entries = vec![
            MetricEntry::global(ids::NET_NUM_DEVICES, self.num_devices.get()),
            MetricEntry::global(ids::NET_ACTIVE_CLIENTS, self.active_clients.get()),
            MetricEntry::global(ids::NET_TOTAL_CLIENTS, self.total_clients.get()),
            MetricEntry::global(ids::NET_TCP_SOCKETS, self.tcp_sockets.get()),
            MetricEntry::global(ids::NET_TOTAL_TCP_SOCKETS, self.total_tcp_sockets.get()),
            MetricEntry::global(
                ids::NET_TCP_LISTENING_SOCKETS,
                self.tcp_listening_sockets.get(),
            ),
            MetricEntry::global(ids::NET_UDP_SOCKETS, self.udp_sockets.get()),
            MetricEntry::global(ids::NET_TOTAL_UDP_SOCKETS, self.total_udp_sockets.get()),
            MetricEntry::global(ids::NET_DEVICE_RX_PACKETS, self.device_rx_packets.get()),
            MetricEntry::global(ids::NET_DEVICE_RX_BYTES, self.device_rx_bytes.get()),
            MetricEntry::global(ids::NET_DEVICE_TX_PACKETS, self.device_tx_packets.get()),
            MetricEntry::global(ids::NET_DEVICE_TX_BYTES, self.device_tx_bytes.get()),
            MetricEntry::global(
                ids::NET_DEVICE_TX_ALLOCATION_DROPS,
                self.device_tx_allocation_drops.get(),
            ),
            MetricEntry::global(ids::NET_TCP_ABORT_FAILED, self.tcp_abort_failed.get()),
            MetricEntry::global(ids::NET_TCP_RX_MSGS, self.tcp_rx_msgs.get()),
            MetricEntry::global(ids::NET_TCP_RX_BYTES, self.tcp_rx_bytes.get()),
            MetricEntry::global(ids::NET_TCP_TX_MSGS, self.tcp_tx_msgs.get()),
            MetricEntry::global(ids::NET_TCP_TX_BYTES, self.tcp_tx_bytes.get()),
            MetricEntry::global(ids::NET_TCP_RX_ACKS, self.tcp_rx_acks.get()),
            MetricEntry::global(ids::NET_TCP_RX_ALLOC_WAITS, self.tcp_rx_alloc_waits.get()),
            MetricEntry::global(ids::NET_POLL_RUNS, self.poll_runs.get()),
            MetricEntry::global(ids::NET_UDP_TX_DROPPED, self.udp_tx_dropped.get()),
            MetricEntry::global(
                ids::NET_UDP_TX_BOUNDARY_DROPS,
                self.udp_tx_boundary_drops.get(),
            ),
            MetricEntry::global(
                ids::NET_UDP_TX_ADMISSION_DROPS,
                self.udp_tx_admission_drops.get(),
            ),
            MetricEntry::global(
                ids::NET_UDP_TX_BUFFER_FULL_DROPS,
                self.udp_tx_buffer_full_drops.get(),
            ),
            MetricEntry::global(
                ids::NET_UDP_TX_UNREACHABLE_DROPS,
                self.udp_tx_unreachable_drops.get(),
            ),
            MetricEntry::global(ids::NET_DEVICE_RX_DROPPED, self.device_rx_dropped.get()),
            MetricEntry::global(ids::NET_RX_CSUM_FAILED, self.rx_csum_failed.get()),
            MetricEntry::global(ids::NET_TCP_HALF_OPEN, self.tcp_half_open.get()),
            MetricEntry::global(ids::NET_TCP_HALF_OPEN_TOTAL, self.tcp_half_open_total.get()),
            MetricEntry::global(
                ids::NET_TCP_SYN_RST_UNMATCHED,
                self.tcp_syn_rst_unmatched.get(),
            ),
            MetricEntry::global(
                ids::NET_NEIGHBOR_ADMISSION_REFUSED,
                self.neighbor_admission_refused.get(),
            ),
            MetricEntry::global(
                ids::NET_NEIGHBOR_SOLICITATION_SUPPRESSED,
                self.neighbor_solicitation_suppressed.get(),
            ),
            MetricEntry::global(ids::NET_RX_LOOPBACK_DROPPED, self.rx_loopback_dropped.get()),
        ];

        entries.extend(self.rx_size.iter().enumerate().map(|(idx, count)| {
            MetricEntry::global(ids::NET_DEVICE_RX_SIZE_BASE + idx as u32, count.get())
        }));

        entries.extend([
            MetricEntry::global(ids::NET_TCP_COOKIES_SENT, self.tcp_syn_cookies_sent.get()),
            MetricEntry::global(
                ids::NET_TCP_COOKIES_ACCEPTED,
                self.tcp_syn_cookies_accepted.get(),
            ),
            MetricEntry::global(
                ids::NET_TCP_COOKIES_REJECTED,
                self.tcp_syn_cookies_rejected.get(),
            ),
            MetricEntry::global(
                ids::NET_TCP_COOKIE_RESTORES_DROPPED,
                self.tcp_cookie_restores_dropped.get(),
            ),
            MetricEntry::global(ids::NET_LISTENERS_ARMED, self.net_listeners_armed.get()),
            MetricEntry::global(ids::NET_CLIENTS_REFUSED, self.clients_refused.get()),
            MetricEntry::global(ids::NET_CHANNELS, channels),
            MetricEntry::global(
                ids::NET_ICMP_ERRORS_SUPPRESSED,
                self.icmp_errors_suppressed.get(),
            ),
            MetricEntry::global(ids::NET_TCP_RST_SUPPRESSED, self.tcp_rst_suppressed.get()),
            MetricEntry::global(
                ids::NET_TCP_COOKIES_SUPPRESSED,
                self.tcp_syn_cookies_suppressed.get(),
            ),
            MetricEntry::global(ids::NET_TCP_ACCEPT_BACKLOG, self.tcp_accept_backlog.get()),
            MetricEntry::global(ids::NET_TCP_ACCEPT_OVERFLOW, self.tcp_accept_overflow.get()),
        ]);

        entries.extend([
            MetricEntry::global(ids::NET_IPV4_FRAGMENTS_RX, self.ipv4_fragments_rx.get()),
            MetricEntry::global(ids::NET_IPV6_FRAGMENTS_RX, self.ipv6_fragments_rx.get()),
            MetricEntry::global(ids::NET_IPV4_FRAGMENTS_TX, self.ipv4_fragments_tx.get()),
            MetricEntry::global(ids::NET_IPV6_FRAGMENTS_TX, self.ipv6_fragments_tx.get()),
            MetricEntry::global(
                ids::NET_REASSEMBLIES_COMPLETED,
                self.reassemblies_completed.get(),
            ),
            MetricEntry::global(
                ids::NET_REASSEMBLY_MALFORMED_DROPS,
                self.reassembly_malformed_drops.get(),
            ),
            MetricEntry::global(
                ids::NET_REASSEMBLY_NO_SLOT_DROPS,
                self.reassembly_no_slot_drops.get(),
            ),
            MetricEntry::global(
                ids::NET_REASSEMBLY_ALLOCATION_DROPS,
                self.reassembly_allocation_drops.get(),
            ),
            MetricEntry::global(
                ids::NET_REASSEMBLY_EXPIRY_DROPS,
                self.reassembly_expiry_drops.get(),
            ),
            MetricEntry::global(
                ids::NET_REASSEMBLY_DUPLICATES,
                self.reassembly_duplicates.get(),
            ),
            MetricEntry::global(
                ids::NET_REASSEMBLY_RANGE_LIMIT_DROPS,
                self.reassembly_range_limit_drops.get(),
            ),
            MetricEntry::global(
                ids::NET_EGRESS_FRAGMENT_STAGE_BUSY_DROPS,
                self.egress_fragment_stage_busy_drops.get(),
            ),
            MetricEntry::global(
                ids::NET_PMTU_UPDATES_ACCEPTED,
                self.pmtu_updates_accepted.get(),
            ),
            MetricEntry::global(
                ids::NET_ICMP_PMTU_MESSAGES_REJECTED,
                self.icmp_pmtu_messages_rejected.get(),
            ),
        ]);

        entries.extend([
            MetricEntry::global(ids::NET_DEVICE_SLOTS, self.device_slots.get()),
            MetricEntry::global(ids::NET_DEVICE_SLOT_BYTES, self.device_slot_bytes.get()),
            MetricEntry::global(ids::NET_PACKET_DEVICES, self.packet_devices.get()),
            MetricEntry::global(ids::NET_PACKET_BUFFER_BYTES, self.packet_buffer_bytes.get()),
            MetricEntry::global(ids::NET_PACKET_MALFORMED, self.packet_malformed.get()),
            MetricEntry::global(ids::NET_PACKET_RX_DROPPED, self.packet_rx_dropped.get()),
            MetricEntry::global(
                ids::NET_PACKET_RX_HIGH_WATER,
                self.packet_rx_high_water.get(),
            ),
            MetricEntry::global(
                ids::NET_PACKET_TX_HIGH_WATER,
                self.packet_tx_high_water.get(),
            ),
        ]);
        entries
    }
}

/// The metric descriptors this provider exposes (the response to `CMD_DESCRIBE`).
/// Mirrors [`NetStats::entries`]; lets collectors learn metric names at runtime.
/// Static metadata, so the stats-server thread builds it directly.
pub(crate) fn descriptors() -> Vec<MetricDescWire> {
    let mut descriptors = vec![
        MetricDescWire::new(ids::NET_NUM_DEVICES, "net.num_devices"),
        MetricDescWire::new(ids::NET_ACTIVE_CLIENTS, "net.active_clients"),
        MetricDescWire::new(ids::NET_TOTAL_CLIENTS, "net.total_clients"),
        MetricDescWire::new(ids::NET_TCP_SOCKETS, "net.tcp_sockets"),
        MetricDescWire::new(ids::NET_TOTAL_TCP_SOCKETS, "net.total_tcp_sockets"),
        MetricDescWire::new(ids::NET_TCP_LISTENING_SOCKETS, "net.tcp_listening_sockets"),
        MetricDescWire::new(ids::NET_UDP_SOCKETS, "net.udp_sockets"),
        MetricDescWire::new(ids::NET_TOTAL_UDP_SOCKETS, "net.total_udp_sockets"),
        MetricDescWire::new(ids::NET_DEVICE_RX_PACKETS, "net.device.rx_packets"),
        MetricDescWire::new(ids::NET_DEVICE_RX_BYTES, "net.device.rx_bytes"),
        MetricDescWire::new(ids::NET_DEVICE_TX_PACKETS, "net.device.tx_packets"),
        MetricDescWire::new(ids::NET_DEVICE_TX_BYTES, "net.device.tx_bytes"),
        MetricDescWire::new(
            ids::NET_DEVICE_TX_ALLOCATION_DROPS,
            "net.device.tx_allocation_drops",
        ),
        MetricDescWire::new(ids::NET_TCP_ABORT_FAILED, "net.tcp.abort_failed"),
        MetricDescWire::new(ids::NET_TCP_RX_MSGS, "net.tcp.rx_msgs"),
        MetricDescWire::new(ids::NET_TCP_RX_BYTES, "net.tcp.rx_bytes"),
        MetricDescWire::new(ids::NET_TCP_TX_MSGS, "net.tcp.tx_msgs"),
        MetricDescWire::new(ids::NET_TCP_TX_BYTES, "net.tcp.tx_bytes"),
        MetricDescWire::new(ids::NET_TCP_RX_ACKS, "net.tcp.rx_acks"),
        MetricDescWire::new(ids::NET_TCP_RX_ALLOC_WAITS, "net.tcp.rx_alloc_waits"),
        MetricDescWire::new(ids::NET_POLL_RUNS, "net.poll_runs"),
        MetricDescWire::new(ids::NET_UDP_TX_DROPPED, "net.udp.tx_dropped"),
        MetricDescWire::new(ids::NET_UDP_TX_BOUNDARY_DROPS, "net.udp.tx_boundary_drops"),
        MetricDescWire::new(
            ids::NET_UDP_TX_ADMISSION_DROPS,
            "net.udp.tx_admission_drops",
        ),
        MetricDescWire::new(
            ids::NET_UDP_TX_BUFFER_FULL_DROPS,
            "net.udp.tx_buffer_full_drops",
        ),
        MetricDescWire::new(
            ids::NET_UDP_TX_UNREACHABLE_DROPS,
            "net.udp.tx_unreachable_drops",
        ),
        MetricDescWire::new(ids::NET_DEVICE_RX_DROPPED, "net.device.rx_dropped"),
        MetricDescWire::new(ids::NET_RX_CSUM_FAILED, "net.rx.csum_failed"),
        MetricDescWire::new(ids::NET_TCP_HALF_OPEN, "net.tcp.half_open"),
        MetricDescWire::new(ids::NET_TCP_HALF_OPEN_TOTAL, "net.tcp.half_open_total"),
        MetricDescWire::new(ids::NET_TCP_SYN_RST_UNMATCHED, "net.tcp.syn_rst_unmatched"),
        MetricDescWire::new(
            ids::NET_NEIGHBOR_ADMISSION_REFUSED,
            "net.neighbor.admission_refused",
        ),
        MetricDescWire::new(
            ids::NET_NEIGHBOR_SOLICITATION_SUPPRESSED,
            "net.neighbor.solicit_suppressed",
        ),
        MetricDescWire::new(ids::NET_RX_LOOPBACK_DROPPED, "net.rx.loopback_dropped"),
    ];

    descriptors.extend((0..=RX_SIZE_BUCKETS.len()).map(|idx| {
        MetricDescWire::new(
            ids::NET_DEVICE_RX_SIZE_BASE + idx as u32,
            &rx_size_metric_name(idx),
        )
    }));

    descriptors.extend([
        MetricDescWire::new(ids::NET_TCP_COOKIES_SENT, "net.tcp.cookies_sent"),
        MetricDescWire::new(ids::NET_TCP_COOKIES_ACCEPTED, "net.tcp.cookies_accepted"),
        MetricDescWire::new(ids::NET_TCP_COOKIES_REJECTED, "net.tcp.cookies_rejected"),
        MetricDescWire::new(
            ids::NET_TCP_COOKIE_RESTORES_DROPPED,
            "net.tcp.cookie_restores_dropped",
        ),
        MetricDescWire::new(ids::NET_LISTENERS_ARMED, "net.listeners_armed"),
        MetricDescWire::new(ids::NET_CLIENTS_REFUSED, "net.clients_refused"),
        MetricDescWire::new(ids::NET_CHANNELS, "net.channels"),
        MetricDescWire::new(
            ids::NET_ICMP_ERRORS_SUPPRESSED,
            "net.icmp.errors_suppressed",
        ),
        MetricDescWire::new(ids::NET_TCP_RST_SUPPRESSED, "net.tcp.rst_suppressed"),
        MetricDescWire::new(
            ids::NET_TCP_COOKIES_SUPPRESSED,
            "net.tcp.cookies_suppressed",
        ),
        MetricDescWire::new(ids::NET_TCP_ACCEPT_BACKLOG, "net.tcp.accept_backlog"),
        MetricDescWire::new(ids::NET_TCP_ACCEPT_OVERFLOW, "net.tcp.accept_overflow"),
    ]);

    descriptors.extend([
        MetricDescWire::new(ids::NET_IPV4_FRAGMENTS_RX, "net.ipv4.fragments_rx"),
        MetricDescWire::new(ids::NET_IPV6_FRAGMENTS_RX, "net.ipv6.fragments_rx"),
        MetricDescWire::new(ids::NET_IPV4_FRAGMENTS_TX, "net.ipv4.fragments_tx"),
        MetricDescWire::new(ids::NET_IPV6_FRAGMENTS_TX, "net.ipv6.fragments_tx"),
        MetricDescWire::new(ids::NET_REASSEMBLIES_COMPLETED, "net.reassembly.completed"),
        MetricDescWire::new(
            ids::NET_REASSEMBLY_MALFORMED_DROPS,
            "net.reassembly.malformed_drops",
        ),
        MetricDescWire::new(
            ids::NET_REASSEMBLY_NO_SLOT_DROPS,
            "net.reassembly.no_slot_drops",
        ),
        MetricDescWire::new(
            ids::NET_REASSEMBLY_ALLOCATION_DROPS,
            "net.reassembly.allocation_drops",
        ),
        MetricDescWire::new(
            ids::NET_REASSEMBLY_EXPIRY_DROPS,
            "net.reassembly.expiry_drops",
        ),
        MetricDescWire::new(ids::NET_REASSEMBLY_DUPLICATES, "net.reassembly.duplicates"),
        MetricDescWire::new(
            ids::NET_REASSEMBLY_RANGE_LIMIT_DROPS,
            "net.reassembly.range_limit_drops",
        ),
        MetricDescWire::new(
            ids::NET_EGRESS_FRAGMENT_STAGE_BUSY_DROPS,
            "net.fragment.stage_busy_drops",
        ),
        MetricDescWire::new(ids::NET_PMTU_UPDATES_ACCEPTED, "net.pmtu.updates_accepted"),
        MetricDescWire::new(
            ids::NET_ICMP_PMTU_MESSAGES_REJECTED,
            "net.pmtu.icmp_messages_rejected",
        ),
    ]);

    descriptors.extend([
        MetricDescWire::new(ids::NET_DEVICE_SLOTS, "net.device_slots"),
        MetricDescWire::new(ids::NET_DEVICE_SLOT_BYTES, "net.device_slot_bytes"),
        MetricDescWire::new(ids::NET_PACKET_DEVICES, "net.ip_device.devices"),
        MetricDescWire::new(ids::NET_PACKET_BUFFER_BYTES, "net.ip_device.buffer_bytes"),
        MetricDescWire::new(ids::NET_PACKET_MALFORMED, "net.ip_device.malformed"),
        MetricDescWire::new(ids::NET_PACKET_RX_DROPPED, "net.ip_device.rx_dropped"),
        MetricDescWire::new(ids::NET_PACKET_RX_HIGH_WATER, "net.ip_device.rx_high_water"),
        MetricDescWire::new(ids::NET_PACKET_TX_HIGH_WATER, "net.ip_device.tx_high_water"),
    ]);
    descriptors
}

/// A request from a polling thread for a fresh snapshot, carrying the one-shot
/// channel to respond on. Answered by [`stats_responder_task`] in the net runtime.
enum StatsRequest {
    /// A metrics snapshot for the moto-stats provider (`crate::stats_server`).
    Metrics(moto_sdk::async_runtime::oneshot::Sender<Vec<MetricEntry>>),
    /// A page of TCP socket stats (ids >= `start_id`, ordered) for the
    /// `sys-io-stats-service`.
    TcpSockets {
        start_id: u64,
        respond_to: moto_sdk::async_runtime::oneshot::Sender<Vec<TcpSocketStatsV1>>,
    },
    ExternalNetDevicePids(moto_sdk::async_runtime::oneshot::Sender<Vec<u64>>),
}

/// Sender half of the request channel. Set once, when the net runtime spawns its
/// responder task; read by the polling threads in [`query_metrics`] and
/// [`query_tcp_socket_stats`].
static STATS_REQUESTS: OnceLock<moto_sdk::async_runtime::channel::Sender<StatsRequest>> =
    OnceLock::new();

/// Capacity of the request channel. Each polling thread keeps only one query
/// outstanding at a time, so this only needs slack for races.
const STATS_REQUEST_CAPACITY: usize = 4;

/// Spawn the task that answers snapshot requests from the polling threads. Call
/// once, from the net runtime.
pub(super) fn spawn_stats_responder(runtime: super::NetRuntime) {
    let (tx, rx) = moto_sdk::async_runtime::channel(STATS_REQUEST_CAPACITY);
    if STATS_REQUESTS.set(tx).is_err() {
        log::error!("sys-io: net stats responder already started");
        return;
    }

    let _ = moto_sdk::async_runtime::LocalRuntime::spawn(stats_responder_task(runtime, rx));
}

/// Listen for stats requests and answer each with a fresh snapshot built from the
/// (single-threaded) net runtime. Runs in the net runtime.
async fn stats_responder_task(
    runtime: super::NetRuntime,
    mut requests: moto_sdk::async_runtime::channel::Receiver<StatsRequest>,
) {
    while let Some(req) = requests.recv().await {
        // The receiver is gone if the polling thread stopped waiting; ignore.
        match req {
            StatsRequest::Metrics(respond_to) => {
                {
                    let inner = runtime.inner.borrow();
                    runtime
                        .stats
                        .device_slots
                        .set(inner.devices.slot_count() as u64);
                    runtime
                        .stats
                        .device_slot_bytes
                        .set(inner.devices.slot_bytes() as u64);
                    runtime
                        .stats
                        .packet_devices
                        .set(inner.devices.packet_count() as u64);
                }
                runtime.refresh_tcp_half_open();
                let _ =
                    respond_to.send(runtime.stats.entries(runtime.channel_budget.net_channels()));
            }
            StatsRequest::TcpSockets {
                start_id,
                respond_to,
            } => {
                let _ = respond_to.send(collect_tcp_socket_stats(&runtime, start_id));
            }
            StatsRequest::ExternalNetDevicePids(respond_to) => {
                let _ = respond_to.send(runtime.inner.borrow().devices.external_net_device_pids());
            }
        }
    }
}

/// Poll a fresh snapshot of the net metrics out of the net runtime. Called from
/// the stats-server thread; returns empty if the net runtime isn't up yet.
pub(crate) fn query_metrics() -> Vec<MetricEntry> {
    let Some(requests) = STATS_REQUESTS.get() else {
        return Vec::new();
    };

    // This thread has no async runtime, so spin up a throwaway one to drive the
    // cross-thread request/response round-trip to completion.
    moto_sdk::async_runtime::LocalRuntime::new().block_on(async move {
        let (respond_to, response) = moto_sdk::async_runtime::oneshot();
        if requests
            .send(StatsRequest::Metrics(respond_to))
            .await
            .is_err()
        {
            return Vec::new();
        }
        response.await.unwrap_or_default()
    })
}

/// Poll a page of TCP socket stats (ids >= `start_id`, ordered by id) out of the
/// net runtime. Called from the socket-stats-service thread; returns empty if the
/// net runtime isn't up yet.
fn query_tcp_socket_stats(start_id: u64) -> Vec<TcpSocketStatsV1> {
    let Some(requests) = STATS_REQUESTS.get() else {
        return Vec::new();
    };

    moto_sdk::async_runtime::LocalRuntime::new().block_on(async move {
        let (respond_to, response) = moto_sdk::async_runtime::oneshot();
        if requests
            .send(StatsRequest::TcpSockets {
                start_id,
                respond_to,
            })
            .await
            .is_err()
        {
            return Vec::new();
        }
        response.await.unwrap_or_default()
    })
}

fn query_external_net_device_pids() -> Result<Vec<u64>, moto_rt::ErrorCode> {
    let requests = STATS_REQUESTS.get().ok_or(moto_rt::E_NOT_READY)?;
    moto_sdk::async_runtime::LocalRuntime::new().block_on(async move {
        let (respond_to, response) = moto_sdk::async_runtime::oneshot();
        requests
            .send(StatsRequest::ExternalNetDevicePids(respond_to))
            .await
            .map_err(|_| moto_rt::E_NOT_READY)?;
        response.await.map_err(|_| moto_rt::E_NOT_READY)
    })
}

/// Build a page of TCP socket stats: sockets with id >= `start_id`, ordered by
/// id, capped at [`MAX_TCP_SOCKET_STATS`]. Runs in the net runtime.
pub(crate) fn collect_tcp_socket_stats(
    runtime: &super::NetRuntime,
    start_id: u64,
) -> Vec<TcpSocketStatsV1> {
    use super::socket::MotoSocket;
    use moto_sdk::sys_io::api_net::TcpState;
    use moto_sdk::sys_io::stats::TcpProtocolState;

    // Snapshot handles, listeners, and live TIME-WAIT entries first, then drop
    // the borrow: building stats and resolving PIDs re-borrow runtime.inner.
    let now = super::device::netstack_now();
    let (sockets, listeners, time_wait_entries, live_time_wait_ids) = {
        let inner = runtime.inner.borrow();
        let mut time_wait_entries = Vec::new();
        let mut live_time_wait_ids = std::collections::HashSet::new();
        for (device_idx, device) in inner.devices.iter() {
            for entry in device.iface.time_wait_entries_at(now) {
                if entry.id >= start_id {
                    live_time_wait_ids.insert(entry.id);
                    time_wait_entries.push((device_idx, entry));
                }
            }
        }
        (
            inner.sockets.values().cloned().collect::<Vec<_>>(),
            inner.tcp_listeners.values().cloned().collect::<Vec<_>>(),
            time_wait_entries,
            live_time_wait_ids,
        )
    };

    let mut stats: Vec<TcpSocketStatsV1> = sockets
        .iter()
        .filter(|socket| socket.borrow().is_tcp())
        .map(MotoSocket::collect_tcp_stats)
        .filter(|stat| stat.id >= start_id)
        .map(|mut stat| {
            if stat.protocol_state == TcpProtocolState::TimeWait
                && !live_time_wait_ids.contains(&stat.id)
            {
                stat.protocol_state = TcpProtocolState::Closed;
            }
            stat
        })
        .collect();
    let attached_ids: std::collections::HashSet<u64> = stats.iter().map(|s| s.id).collect();

    // Active TcpListener bound endpoints + listener_id -> owner PID lookup for SynRequests.
    let mut listener_pids = std::collections::HashMap::with_capacity(listeners.len());
    for listener in &listeners {
        let (listener_id, client_handle, endpoints) = listener.borrow().stats_snapshot();
        let pid = runtime.connection_pid(client_handle);
        listener_pids.insert(listener_id, pid);
        for (stats_id, device_idx, endpoint) in endpoints {
            if stats_id < start_id {
                continue;
            }
            let (local_addr, local_port) = super::socket::tcp::addr_to_octets(&endpoint);
            stats.push(TcpSocketStatsV1 {
                id: stats_id,
                device_id: device_idx as u64,
                pid,
                local_addr,
                local_port,
                remote_addr: [0u8; 16],
                remote_port: 0,
                tcp_state: TcpState::Listening,
                protocol_state: TcpProtocolState::Listen,
            });
        }
    }

    // Active half-open SynRequests and retired TIME-WAIT entries owned by active
    // interfaces, deduplicated against attached sockets by id.
    {
        let inner = runtime.inner.borrow();
        for (device_idx, device) in inner.devices.iter() {
            for req in device.iface.tcp_syn_requests_at(now) {
                if req.id < start_id || attached_ids.contains(&req.id) {
                    continue;
                }
                let local = super::config::socket_addr_from_endpoint(req.local);
                let remote = super::config::socket_addr_from_endpoint(req.remote);
                let (local_addr, local_port) = super::socket::tcp::addr_to_octets(&local);
                let (remote_addr, remote_port) = super::socket::tcp::addr_to_octets(&remote);
                stats.push(TcpSocketStatsV1 {
                    id: req.id,
                    device_id: device_idx as u64,
                    pid: listener_pids.get(&req.listener_id).copied().unwrap_or(0),
                    local_addr,
                    local_port,
                    remote_addr,
                    remote_port,
                    tcp_state: TcpState::PendingAccept,
                    protocol_state: TcpProtocolState::SynReceived,
                });
            }
        }
    }
    for (device_idx, entry) in time_wait_entries {
        if attached_ids.contains(&entry.id) {
            continue;
        }
        let local = super::config::socket_addr_from_endpoint(entry.local);
        let remote = super::config::socket_addr_from_endpoint(entry.remote);
        let (local_addr, local_port) = super::socket::tcp::addr_to_octets(&local);
        let (remote_addr, remote_port) = super::socket::tcp::addr_to_octets(&remote);
        stats.push(TcpSocketStatsV1 {
            id: entry.id,
            device_id: device_idx as u64,
            pid: 0,
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            tcp_state: TcpState::Closed,
            protocol_state: TcpProtocolState::TimeWait,
        });
    }

    // Ordered by id so clients can page through via start_id.
    stats.sort_by_key(|stat| stat.id);
    stats.truncate(MAX_TCP_SOCKET_STATS);
    stats
}

/// Spawn the `sys-io-stats-service` thread, which serves the TCP socket listing
/// (see [`moto_sdk::sys_io::stats`]). Safe to call before the net runtime is up: it
/// simply returns no sockets until the responder task is running.
pub(crate) fn start_socket_stats_service() {
    let _ = std::thread::Builder::new()
        .name("sys-io:ss".to_owned())
        .spawn(socket_stats_thread);
}

fn socket_stats_thread() {
    let mut server = match LocalServer::new(URL_IO_STATS, ChannelSize::Small, 4, 2) {
        Ok(s) => s,
        Err(err) => {
            log::error!("sys-io: failed to start socket stats server: {err:?}");
            return;
        }
    };

    log::debug!("sys-io socket stats server started");

    loop {
        match server.wait(SysHandle::NONE, &[]) {
            Ok(wakers) => {
                for waker in wakers {
                    process_socket_stats(&mut server, waker);
                }
            }
            // Dropped connections are already cleaned up by wait(); nothing to do.
            Err(_dropped) => {}
        }
    }
}

fn process_socket_stats(server: &mut LocalServer, waker: SysHandle) {
    let Some(conn) = server.get_connection(waker) else {
        return;
    };
    if !conn.connected() || !conn.have_req() {
        return;
    }

    let (cmd, version, flags) = {
        let req = conn.req::<RequestHeader>();
        (req.cmd, req.ver, req.flags)
    };

    match cmd {
        CMD_TCP_STATS => {
            let start_id = conn.req::<GetTcpSocketStatsRequest>().start_id;
            let stats = query_tcp_socket_stats(start_id);
            let raw = conn.raw_channel();
            let resp = unsafe { raw.get_mut::<GetTcpSocketStatsResponse<MAX_TCP_SOCKET_STATS>>() };
            debug_assert!(stats.len() <= MAX_TCP_SOCKET_STATS);
            resp.num_results = stats.len() as u64;
            resp.socket_stats[..stats.len()].copy_from_slice(&stats);
            resp.header.result = moto_rt::E_OK;
        }
        #[cfg(debug_assertions)]
        moto_sdk::sys_io::stats::CMD_TEST_LIVE_FILESYSTEMS => {
            use moto_sys::caps::{CAP_FS_WRITE, CAP_SYS};
            let result = (|| {
                if version != 0 || flags != 0 {
                    return Err(moto_rt::E_INVALID_ARGUMENT);
                }
                let caps = moto_sys::SysObj::get_capabilities(conn.handle())?;
                let required = CAP_SYS | CAP_FS_WRITE;
                if caps & required != required {
                    return Err(moto_rt::E_NOT_ALLOWED);
                }
                crate::runtime::fs::stats::test_live_filesystems().map_err(|err| {
                    log::error!("live filesystem self-tests failed: {err}");
                    moto_rt::E_INTERNAL_ERROR
                })
            })();
            conn.resp::<RequestHeader>().flags = 0;
            let resp = conn.resp::<ResponseHeader>();
            resp.ver = 0;
            resp.result = result.err().unwrap_or(moto_rt::E_OK);
        }
        CMD_LIST_EXTERNAL_NET_DEVICE_PIDS => {
            let result = (|| {
                if version != 0 || flags != 0 {
                    return Err(moto_rt::E_INVALID_ARGUMENT);
                }
                let caps = moto_sys::SysObj::get_capabilities(conn.handle())?;
                if caps & moto_sys::caps::CAP_NET == 0 {
                    return Err(moto_rt::E_NOT_ALLOWED);
                }
                query_external_net_device_pids()
            })();
            // Request flags occupy the response header's reserved bytes.
            conn.resp::<RequestHeader>().flags = 0;
            let resp = conn.resp::<ListExternalNetDevicePidsResponse>();
            resp.header.ver = 0;
            resp.num_results = 0;
            resp.pids.fill(0);
            resp.header.result = match result {
                Ok(pids) => {
                    resp.pids[..pids.len()].copy_from_slice(&pids);
                    resp.num_results = pids.len() as u64;
                    moto_rt::E_OK
                }
                Err(error) => error,
            };
        }
        _ => {
            let raw = conn.raw_channel();
            unsafe {
                raw.get_mut::<ResponseHeader>().result = moto_rt::E_INVALID_ARGUMENT;
            }
        }
    }

    let _ = conn.finish_rpc();
}
