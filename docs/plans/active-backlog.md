# Motor OS Core Crates Review & Active Backlog (2026-12-30)

## Remote networking

External/remote audit of `moto-netstack`, `sys-io`, `virtio-async`, and `rt.vdso` for Motor OS VMs
serving public TCP traffic (such as `httpd-axum`), excluding `vsock` and `WireGuard` (refreshed
2026-12-30):
- **Memory safety / RCE baseline**: `moto-netstack` enforces `#![deny(unsafe_code)]` crate-wide
  with bounds-checked wire parsers; no remote RCE or memory-corruption vectors were found. However,
  because `sys-io` compiles with `panic = "abort"` and Motor OS fail-stops when `sys-io` exits, any
  remotely reachable panic or infallible-allocation OOM in `sys-io` halts the entire VM.
- **Triage**: **RN-7**–**RN-23** track open protocol-integrity, source-selection, and external
  hardening items in `moto-netstack` and `sys-io` (none currently allow unauthenticated remote VM
  crashes or `httpd-axum` deadlocks). See Section 1.2 (**IO-***) and Section 1.3 (**RT-***) for
  `sys-io` runtime and client-side networking bugs.
- **HTTP server baseline**: `src/bin/httpd-axum` caps active connections (`--max-active-connections
  128`, ~52 MiB active socket RAM) and enforces a 10 s first-header / HTTP/2 keepalive deadline. By
  contrast, legacy `src/bin/httpd` (`src/bin/httpd/src/main.rs:541-568`) spawns an unbounded OS
  thread per `accept()` with no connection cap or socket read/write timeouts (allowing ~3,500 idle
  slowloris connections to exhaust `ChannelBudget` `896 * 4` and ~1.4 GiB RAM) and should not be
  exposed directly to untrusted traffic without admission limits and deadlines.
- **Audited non-issues**:
  - **IO-33** cannot trigger on VirtIO-net because `tx_task` (`device.rs:518-570`, pre-draining at
    `:542-547`) drains completions until `>= MAX_TX_DESCS` (`18`) descriptors are free before
    calling `post_write`, and `rx_task` (`device.rs:404-516`) never cancels `post_read`.
  - **IO-11** (`TcpState::tx_queue`, now `[FIXED]`) is bounded to `MAX_PENDING_TX_PAGES` (`16`
    `IoPage`s / `64 KiB`) per stream in `sys-io` for both `moto-sdk`/`rt.vdso` servers and raw IPC
    clients.

### Protocol Integrity, Source Selection & External Hardening

#### RN-7. [MEDIUM] 68-Byte IPv4 PMTU Floor, Unchecked MSS Subtractions, & UDP->TCP PMTU Bleed
- **Locations**: `src/sys/sys-io/netstack/src/iface/route.rs:31-118`;
  `src/sys/sys-io/netstack/src/iface/interface/pmtu.rs:8-20, 51-85, 132-205`;
  `src/sys/sys-io/netstack/src/iface/interface/syn_cookies.rs:134`;
  `src/sys/sys-io/netstack/src/socket/tcp.rs:1110-1121, 3914, 4386-4393, 4477`.
- **Mechanism**: `Socket::dispatch` uses `saturating_sub`, preventing underflow panics there, but
  `IPV4_MIN_PMTU = 68` allows a connected TCP peer (or a shared-IP UDP peer within 60 s of an
  outbound UDP packet) to send a validated ICMPv4 `FragRequired (mtu = 68)` clamping TCP flows to
  that IP to **16-byte payloads** (52 B IPv4+TCP+TS headers + 16 B payload) for 10 minutes. Four
  unchecked `-` sites also remain: `effective_mss_for_pmtu` (`tcp.rs:1120`), option-unaware
  `seq_to_transmit` (`tcp.rs:3914`), `SynSent` (`tcp.rs:4477`), and `cookie_syn_ack`
  (`syn_cookies.rs:134`).
- **Fix**: Raise the usable IPv4 PMTU floor (e.g., to `552` bytes matching Linux `ip_rt_min_pmtu`),
  use saturating option-aware payload helpers across all MTU->MSS sites, and prevent UDP-validated
  PMTU reductions below `576`/`1280` from clamping established TCP flows.

#### RN-8. [MEDIUM] 4-Slot Fragment Reassembly Starvation and Unseeded IPv4/IPv6 Fragment ID Keys
- **Locations**: `src/sys/sys-io/netstack/src/config.rs:22`;
  `src/sys/sys-io/netstack/src/iface/fragmentation.rs:140-166, 363-404`;
  `src/sys/sys-io/netstack/src/iface/interface/mod.rs:410, 525, 639, 2794-2796, 3438`;
  `src/sys/sys-io/netstack/src/iface/interface/ipv6.rs:408`;
  `src/sys/sys-io/src/runtime/net/device.rs:314-317, 911-958`.
- **Mechanism**: All IPv4 and IPv6 peers share `REASSEMBLY_BUFFER_COUNT = 4` slots (`60 s` timeout)
  with no eviction when full — including 0-RAM poisoned tombstones retained for 60 s after
  discarding an invalid fragment — allowing 4 tiny fragments every 60 s (`0.067 pkt/s`) to block
  all fragment reassembly VM-wide. Additionally, `sys-io`'s `iface_config()` omits
  `config.ipv4_fragment_id_key` (leaving `[0; 16]` on all VMs) and IPv6 fragment IDs use an unkeyed
  64-bit `sPCG32`, making outbound fragment IDs predictable off-path.
- **Fix**: Evict the oldest poisoned tombstone (or oldest incomplete slot) when all 4 reassembly
  slots are occupied, seed `config.ipv4_fragment_id_key` from `moto_rt::fill_random_bytes` in
  `sys-io`, and generate IPv6 fragment IDs via a keyed per-destination hash.

#### RN-9. [MEDIUM] Off-Loopback IPv4-Mapped IPv6 Source Spoofing (`::ffff:127.0.0.1`)
- **Locations**: `src/sys/sys-io/netstack/src/iface/interface/ipv6.rs:544-595, 771-785`;
  `src/sys/sys-io/netstack/src/wire/ipv6.rs:125-127`.
- **Mechanism**: External IPv6 ingress checks `ipv6_repr.src_addr.is_loopback()` (`::1` only) and
  `x_is_unicast()`, accepting external VirtIO-net packets with `src_addr = ::ffff:127.0.0.1` (as
  well as mapped unspecified, broadcast, and multicast IPv4 ranges). While external packets cannot
  reach `127.0.0.1`/`[::1]`-only sockets, UDP datagrams or on-link TCP connections to `[::]:port`
  can spoof `[::ffff:127.0.0.1]` as the peer address.
- **Fix**: Reject IPv4-mapped IPv6 loopback, unspecified, broadcast, and multicast addresses on
  off-loopback IPv6 ingress and egress, and add mapped-loopback ingress/egress test coverage.

#### RN-10. [MEDIUM] IPv6 Hop-by-Hop Option Parsing Truncates Validation After 4 Options
- **Locations**: `src/sys/sys-io/netstack/src/config.rs:19`;
  `src/sys/sys-io/netstack/src/wire/ipv6hbh.rs:68-90`;
  `src/sys/sys-io/netstack/src/iface/interface/ipv6.rs:963-1017`.
- **Mechanism**: `Ipv6HopByHopRepr::parse` allocates an `alloc::vec::Vec`, infallibly pushing up to
  `config::IPV6_HBH_MAX_OPTIONS = 4` options and breaking out of its loop at `ipv6hbh.rs:84`. This
  silently skips validation of all trailing options in the header and delivers packets carrying
  unknown options whose high action bits (`10` or `11`) require mandatory packet discard under
  RFC 8200 §4.2 (e.g., placed after four 1-byte `Pad1` options).
- **Fix**: Validate all options directly over `Ipv6OptionsIterator` across the full Hop-by-Hop
  header byte slice for RFC 8200 §4.2 action-bit compliance without heap allocation or 4-option
  truncation.

#### RN-11. [LOW] Derive Initial RTT Sample From Validated Timestamp on SYN-Cookie Promotion
- **Locations**: `src/sys/sys-io/netstack/src/iface/interface/listen.rs:1049-1068, 1186-1190`;
  `src/sys/sys-io/netstack/src/iface/interface/syn_cookies.rs:56-86, 265-282`.
- **Mechanism**: `syn_cookies::check_cookie_ack` / `validate_tsecr` verifies `TSecr` age against
  `ts_now` when timestamps are negotiated, but discards the elapsed delta, and
  `ListenTable::try_promote_cookie` passes `initial_rtt_us: None` (unlike tracked `SynRequest`
  promotions at `listen.rs:1186-1190`), leaving cookie-restored connections on conservative fallback
  RTO until post-handshake data is ACKed.
- **Fix**: Return the validated `ts_now.wrapping_sub(tsecr)` RTT sample (accounting for cookie
  `TSval` rounding) from `syn_cookies::check_cookie_ack` and seed `initial_rtt_us` in
  `ListenTable::try_promote_cookie`.

#### RN-12. [MEDIUM] Process In-Window TCP Payload & `FIN` Despite Old `SEG.ACK < SND.UNA`
- **Locations**: `src/sys/sys-io/netstack/src/socket/tcp.rs:2892-2907`.
- **Mechanism**: `Socket::process` returns `None` immediately when `ack_number < ack_min`
  (`self.local_seq_no`), discarding valid in-window payload or `FIN` carried by reordered segments
  with `SEG.ACK < SND.UNA` (contrary to RFC 9293 §3.10.7.4 step 5, where old ACKs in synchronized
  states are ignored while segment text/controls still run).
- **Fix**: In synchronized states, ignore stale `SEG.ACK < SND.UNA` for cumulative ACK advancement
  while continuing to process in-window payload and `FIN`.

#### RN-13. [LOW] Separate Mandatory Keepalive/Dup-ACK Replies From RFC 5961 Challenge-ACK Limiting
- **Locations**: `src/sys/sys-io/netstack/src/socket/tcp.rs:727, 847, 1292, 2717-2731,
  3031-3037, 3104-3110`; `src/sys/sys-io/netstack/src/iface/interface/time_wait.rs:668`;
  `src/sys/sys-io/netstack/src/iface/interface/listen.rs:1160`.
- **Mechanism**: `Socket::process` routes only out-of-window segments with `segment_len() > 0 &&
  control != Syn` to `immediate_ack_reply`, sending 0-byte out-of-window probes (such as peer TCP
  keepalives `SEQ = RCV.NXT - 1, LEN = 0`) through the 1/s `challenge_ack_timer` shared with blind
  spoofed `SYN`s, `RST`s, PAWS failures, and ghost `ACK`s (and similarly on
  `TimeWaitTable`/`ListenTable` `challenge_ack_at`).
- **Fix**: Separate RFC 5961 challenge-ACK rate limiting (spoofed in-window `SYN`/`RST` and
  invalid-ACK challenges) from ordinary duplicate-ACK / keepalive responses.

#### RN-14. [MEDIUM] Distinguish `SYN` ACK From `FIN` ACK When Closing in `SynReceived`
- **Locations**: `src/sys/sys-io/netstack/src/socket/tcp.rs:1477-1496` (`:1484`), `2788-2798,
  3172-3183, 3310, 3319`.
- **Mechanism**: Calling `Socket::close()` (reachable via simultaneous open `SynSent ->
  SynReceived` followed by `SHUT_WR`) transitions `State::SynReceived => State::FinWait1`. In
  `FinWait1`, `Socket::process` sets `(sent_syn, sent_fin) = (false, true)` while `local_seq_no` is
  still `ISS`, misinterpreting the peer's `ISS + 1` ACK of our `SYN` as `ack_of_fin = true` and
  advancing to `FinWait2` without ever transmitting a `FIN`.
- **Fix**: Track whether `SYN` has been ACKed (or defer queuing/advancing `FIN` sequence space
  until `ISS + 1` is acknowledged) before transitioning out of `SynReceived`/`FinWait1`.

#### RN-15. [MEDIUM] Karn's Rule on RACK/TLP Retransmits & Single-Segment PTO Allowance
- **Locations**: `src/sys/sys-io/netstack/src/socket/tcp.rs:330-353, 2363-2420, 4023-4027,
  4043-4083, 4150, 4175-4181`.
- **Mechanism**: `rtte.on_retransmit(rto_expired)` is invoked only on RTO / `Timer::FastRetransmit`
  (`:4150`), not when TLP (`:4043-4083`) or RACK (`:2363-2396, 4023-4027, 4175-4181`) retransmits
  the sampled sequence range, polluting RTT estimates with ambiguous ACKs. Additionally,
  `Socket::tlp_arm` (`:2402-2420`) computes `pto = (2 * srtt).max(Duration::from_millis(10))`
  (`:2417`, clamped to `rto`) without adding RFC 8985 §7.2's delayed-ACK allowance when
  `flight_size == 1`, causing spurious tail-loss probes against delayed-ACK peers.
- **Fix**: Call `rtte.on_retransmit()` whenever RACK or TLP retransmits over the active RTT sample,
  and include the RFC 8985 §7.2 delayed-ACK allowance in single-segment flight PTO calculation.

#### RN-16. [LOW] Gate `TS.Recent` Updates on `Last.ACK.sent` (`remote_last_ack`) Per RFC 7323 §4.3
- **Locations**: `src/sys/sys-io/netstack/src/socket/tcp.rs:3592-3599`.
- **Mechanism**: `Socket::process` updates `last_remote_tsval` (`TS.Recent`) using
  `segment_start <= window_start` (`RCV.NXT`) instead of `Last.ACK.sent` (`self.remote_last_ack`).
  Because `RCV.NXT` advances before a delayed ACK is sent, a delayed ACK can echo the second
  segment's timestamp rather than the first, causing peers relying on `TSecr` to slightly
  underestimate RTT.
- **Fix**: Compare `segment_start` against `self.remote_last_ack` (falling back to `window_start`
  before the first ACK is sent) when updating `last_remote_tsval`.

#### RN-17. [LOW] Emit Negotiated TCP Timestamps on Challenge ACKs Regardless of `RST` Options
- **Locations**: `src/sys/sys-io/netstack/src/socket/tcp.rs:2601-2628` (`:2614-2617`).
- **Mechanism**: `Socket::ack_reply` populates `timestamp` via `repr.timestamp.and_then(...)`,
  omitting the negotiated TCP Timestamp option on RFC 5961 §3.2 challenge ACKs whenever the
  triggering in-window `RST` lacked timestamps (risking strict RFC 7323 §3.2 peers discarding the
  challenge ACK).
- **Fix**: Populate `timestamp` on `Socket::ack_reply` whenever `self.timestamps_enabled` is true
  using `self.tsval_generator` and `self.last_remote_tsval.unwrap_or(0)`.

#### RN-18. [MEDIUM] Deliver Validated ICMP Error Quotes to Originating TCP & Connected UDP Sockets
- **Locations**: `src/sys/sys-io/netstack/src/iface/interface/ipv4.rs:521-583` (`:562-582`);
  `src/sys/sys-io/netstack/src/iface/interface/ipv6.rs:1162-1185`.
- **Mechanism**: `process_icmpv4` and `process_icmpv6` handle only `FragRequired` / `PktTooBig` for
  PMTU updates and drop all other ICMP destination/port/host/network-unreachable, time-exceeded,
  and parameter-problem quotes (`_ => None`), forcing `SYN-SENT` TCP connects to wait for timeout
  rather than failing fast on unreachable errors and never delivering asynchronous ICMP errors to
  connected UDP sockets.
- **Fix**: Validate quoted inner 4-tuples (and TCP sequence numbers in `SYN-SENT` per RFC 5927) and
  deliver actionable soft/hard ICMP errors to matching `tcp::Socket` and connected `udp::Socket`
  instances.

#### RN-19. [LOW] Defend Assigned IPv4 Addresses Against RFC 5227 `0.0.0.0` ARP Probes
- **Locations**: `src/sys/sys-io/netstack/src/iface/interface/ipv4.rs:436-519`.
- **Mechanism**: `process_arp` drops ARP requests with `source_protocol_addr == 0.0.0.0` at
  `!source_protocol_addr.x_is_unicast()` (`:464`) and
  `!self.in_same_network(&arp.source_protocol_addr)` (`:469`), failing to defend assigned IPv4
  addresses against RFC 5227 §2.1.1 duplicate-address ARP probes (unlike IPv6 DAD, which defends
  static and post-DAD addresses).
- **Fix**: When `arp.operation == ArpOperation::Request`,
  `arp.source_protocol_addr.is_unspecified()`, `arp.source_hardware_addr.is_unicast()`, and
  `self.has_ip_addr(arp.target_protocol_addr)`, reply with a defending ARP Reply (broadcast per
  RFC 5227 §2.4) without inserting `0.0.0.0` into `NeighborCache`.

#### RN-20. [LOW] Document ARP/NDP Unsolicited Cache-Refresh Rules & Gateway Static-Neighbor Policy
- **Locations**: `src/sys/sys-io/netstack/src/iface/interface/ipv4.rs:483-502`;
  `src/sys/sys-io/netstack/src/iface/interface/ipv6.rs:1268-1340`;
  `src/sys/sys-io/netstack/src/iface/neighbor.rs:164-201`; `docs/networking.md:309-312`;
  `img_files/motor-toolchain/user/lib/www/networking.html:656-660`.
- **Mechanism**: While `process_ndisc` honors `OVERRIDE` on `NeighborAdvert` and verifies
  `self.has_ip_addr(target_addr)` before `fill_neighbor_unsolicited` on `NeighborSolicit`,
  `NeighborCache::fill_unsolicited` still overwrites an already-cached neighbor's MAC immediately
  on an NS targeted at the VM (and on in-subnet ARP frames) rather than using RFC 4861 §7.2.3
  `STALE` probing, and static gateway neighbor pinning remains undecided.
- **Fix**: Decide whether `fill_unsolicited` on NS should avoid overwriting an unexpired correlated
  MAC (or whether deployments need static `sys-net.toml` neighbor entries for gateways), and
  document the exact ARP/NDP refresh rules in `docs/networking.md` and `networking.html`.

#### RN-21. [LOW] Define Scope for IP Multicast, Raw Sockets, and Additional IPv6 Extension Headers
- **Locations**: `src/sys/lib/rt.vdso/src/net/rt_net.rs:451-467`;
  `src/sys/sys-io/netstack/src/iface/interface/ipv6.rs:812-819, 987-1091`;
  `docs/networking.md:220, 234-238`.
- **Mechanism**: IGMP/MLD and `socket/raw` were removed during the netstack slimming (`rt_net`
  multicast options return `E_NOT_IMPLEMENTED`), and `process_ipv6` parses only `HopByHop` and
  `Ipv6Frag` extension headers (emitting `ParamProblem::UnrecognizedNxtHdr` on `Ipv6Opts`
  Destination Options or `Ipv6Route` Type-0/0-segments-left headers).
- **Fix**: Decide and document whether multicast, capability-gated raw sockets, or bounded
  Destination-Options parsing are needed for target Motor OS workloads or remain explicitly out of
  scope.

#### RN-22. [MEDIUM] RFC 6724 Policy-Table Labels (ULA vs. GUA) & Multi-NIC IPv6 Source Selection
- **Locations**: `src/sys/sys-io/netstack/src/wire/ipv6.rs:33-65, 159-185`;
  `src/sys/sys-io/src/runtime/net/config.rs:354-438, 483-492`.
- **Mechanism**: `SourceRank` implements RFC 6724 Rules 1, 2, 3, and 8, but classifies both Unique
  Local Addresses (`fc00::/7`) and public Global Unicast Addresses (`2000::/3`) as global scope
  (`0x0e`) without Rule 6 policy-table labels (`::1`, `::/0`, `fc00::/7`, `::ffff:0:0/96`, etc.).
  On an interface holding both a ULA (e.g., `fd00::1/64`) and a GUA (`2001:db8::1/128`), ULA ties
  GUA on scope and wins Rule 8 (`common_prefix_len`) for any public IPv6 destination starting with
  `>= 0x80` (or on 0-bit prefix ties when configured first), selecting an unroutable ULA source for
  public traffic. Multi-NIC route/source lookup also lacks Rule 5 outgoing-interface tie-breaking
  across candidate sources when routes tie.
- **Fix**: Add RFC 6724 §2.1 default policy-table label matching (Rule 6, separating ULA
  `fc00::/7` from GUA) to `SourceRank` in `moto-netstack` and `sys-io`, and include
  outgoing-interface source preference (Rule 5) across tied multi-NIC routes.

#### RN-23. [MEDIUM] Legacy `get_source_address_ipv6` Emits `::1` or `fe80::` on External NICs
- **Locations**: `src/sys/sys-io/netstack/src/iface/interface/ipv6.rs:541-573, 578-612, 1406`;
  `src/sys/sys-io/netstack/src/iface/interface/mod.rs:3155`;
  `src/sys/sys-io/netstack/src/socket/icmp.rs:649`.
- **Mechanism**: Unlike `select_source_address_ipv6` (`ipv6.rs:578-612`, used by TCP and UDP),
  legacy `get_source_address_ipv6` (`:541-573`) lacks link-local scope matching and falls back to
  `Ipv6Address::LOCALHOST` (`::1`) when no IPv6 address is assigned. It is still called by
  `icmpv6_reply` (on multicast destinations such as `ff02::1` triggering
  `ParamProblem::UnrecognizedOption`), NDISC `NeighborSolicit` egress (`mod.rs:3155`), and
  `icmp::Socket::dispatch` (`socket/icmp.rs:649`), causing an IPv4-only or pre-DAD Ethernet NIC to
  transmit wire frames with `src_addr = ::1` (or `src_addr = fe80::...` toward global peers).
- **Fix**: Migrate `icmpv6_reply`, `NeighborSolicit` dispatch, and `icmp::Socket::dispatch` to
  `select_source_address_ipv6`, suppressing egress when `None` is returned, and delete
  `get_source_address_ipv6`.

---

## Scope & Methodology

This review covers Motor OS's core subsystems under `src/sys/`:
- **Kernel**: `src/sys/kernel` (`arch/x64`, `sched`, `mm`, `uspace`, `xray`, `util`, `init`) and
  `src/sys/lib/moto-sys`.
- **I/O Subsystem & Storage**: `src/sys/sys-io` (filesystem runtime, ELF spawn/demand pager,
  TCP/UDP/ICMP runtime, vsock, `moto-netstack`), `src/sys/lib/motor-fs`, `src/sys/lib/memfs`, and
  `src/sys/lib/virtio-async`.
- **Userspace Runtime, SDK & Core Services**: `src/sys/lib/rt.vdso`, `src/sys/lib/moto-sdk`,
  `src/sys/lib/moto-rt`, `src/sys/lib/frusa`, `src/sys/lib/moto-dns`, `src/sys/lib/timeq`,
  `src/sys/sys-init`, `src/sys/sys-tty`, `src/sys/strobe`, and `src/sys/dns-resolver`.

**Filtering criteria**:
- **Included**: Material security vulnerabilities, memory-safety/UB bugs, privilege escalations,
  unprivileged VM-halt/panic/hang vectors, protocol/data-corruption bugs, significant
  performance/boot-latency bottlenecks, and high-leverage architectural/code simplifications aligned
  with Motor OS's priorities (*security first, correctness second, simple/clean code third*).
- **Excluded**: Minor style issues and items tracked separately in `docs/plans/sched-followup.md`
  and `docs/plans/boot-time.md`. Open items from the former `docs/plans/future-work.md` have been
  merged into the sections below.
- **Governance note (`AGENTS.md`)**: Fixes that touch `src/sys/lib/moto-rt` or introduce static
  variables under `src/sys/` require explicit vetting before implementation. Every item below is
  **one logical issue** scoped for a focused 100–300 LOC patch with tests wired into
  `src/tests/core-test.sh` / `src/tests/full-test.sh`.

---

## Executive Summary — Top Priorities

1. **`sys-io` Privilege, Admission & Resource-Exhaustion Bugs**: `rmux` service-name squatting
   (**K-23**). (**IO-12**, **IO-13**, **IO-14**, **IO-17**, **IO-30** `[FIXED]`.)
2. **Networking Correctness, Timeout, & Port-Lifecycle Bugs**: TCP port-reservation split allowing
   listener/ephemeral collisions with active connections (**IO-43**), `AcceptPump` 1,023-RPC storm
   & late-poll hang on device removal (**RT-47**), and `NetPool` slot-free wakeup gap (**RT-25**).
   (**IO-11**, **IO-19**, **IO-36**, **IO-37**, **RT-12** `[FIXED]`.)
3. **Userspace Runtime & IPC Soundness / DoS Vectors**: Unchecked arithmetic & POD/aliasing UB
   across `ipc::sync`, `io_channel`, and `TcpSocketStatsV1` (**RT-22**, **RT-23**, **RT-24**,
   **RT-28**), `u32` arg/env encoding overflow (**RT-8**), `oneshot` send/drop race (**RT-40**),
   and Motor OS `std::net` empty/multi-address connect handling (**RT-45**). (**RT-4**, **RT-5**,
   **RT-9**, **RT-13** `[FIXED]`.)
4. **High-Leverage Simplifications & Boot/I/O Performance**: Deleting boot-time
   `BlockCache::pinned_blocks` reads (**P-1** / **S-19**) and redundant spawn/stat RPCs (**P-4**,
   **P-33**, **S-18**), deduplicating `io_channel` (**S-6**), `Send + Sync` `FsClient` (**S-7**),
   `sys-io` shadow net tables (**S-24**), and slimming 8.1k LoC of debug-boot `sys-io` net
   self-tests (**S-33**). (**S-11**, **S-12** `[FIXED]`.)

---

## 1. Major Bugs & Security Vulnerabilities

### 1.1 Kernel (`src/sys/kernel` & `src/sys/lib/moto-sys`)

#### K-22. [LOW] Service Ownership Conflicts in `shared::create`
- **Locations**: `src/sys/kernel/src/uspace/shared.rs:198-237` (conflict return at `:219-227`);
  `src/sys/kernel/src/uspace/sys_obj.rs:159-161`;
  `src/sys/tests/systest/src/ipc_service.rs:34, 94, 275-307, 421, 430`; `docs/caps.md:309-310`.
- **Mechanism**: `shared::create()` checks malformed range arguments via `check_shared_range()`
  (`E_INVALID_ARGUMENT`), then under `LISTENERS.lock()` rejects a name already held by a different
  live `Process` with the same `E_INVALID_ARGUMENT` (`shared.rs:226`), conflating ownership
  collision with invalid arguments. Other kernel ownership conflicts already return
  `E_ALREADY_IN_USE` (e.g., `UserAddressSpaceBase::claim_for_process`, `pager::init`), while
  `systest/src/ipc_service.rs` and `docs/caps.md` currently assert/document `E_INVALID_ARGUMENT`.
- **Fix**: Decide whether live-owner conflicts in `shared::create()` should return
  `moto_rt::E_ALREADY_IN_USE`. If approved, update `shared.rs:226`, audit callers
  (`LocalServer::add_listener` in `moto-sdk/src/ipc/sync.rs` and `rmux/src/sys/ipc.rs`), update
  `systest/src/ipc_service.rs`, add a `shared::self_test` distinguishing malformed range
  (`E_INVALID_ARGUMENT`) from ownership conflict (`E_ALREADY_IN_USE`), and sync `docs/caps.md` and
  `img_files/motor-toolchain/user/lib/www/`.

#### K-23. [MEDIUM-HIGH] `rmux` Service-Name Ownership Binding
- **Locations**: `src/sys/kernel/src/uspace/shared.rs:205-237`;
  `src/bin/rmux/src/sys/ipc.rs:84-109, 179-214, 249-292, 413-444`;
  `src/bin/rmux/details.md:571-630`; `docs/caps.md:317-325, 412-430`.
- **Mechanism**: `shared::create()` keys `LISTENERS` (`BTreeMap<Arc<String>, Service>`) solely by
  `url` and reserves only `"sys-io"` (`owner.pid() != SYS_IO_PID`, `shared.rs:206`). `rmux` derives
  predictable names `rmux/<caps_hex>` or `rmux/<caps_hex>/<TMPDIR>` (`ipc.rs:88-109`). Although
  `rmux::sys::ipc::open()` authenticates `SysObj::get_capabilities(conn.handle()) == profile`
  (`ipc.rs:205-212`), any unprivileged `None`-role process (even `MOTOR_OS_CAPS=0`) can pre-register
  `"rmux/<caps_hex>/..."` before the legitimate `Interactive` server starts, denying startup and
  client connections until the squatter exits.
- **Fix**: Requires a kernel design decision before coding. Prefer a generic capability-binding
  mechanism rather than app-specific reserved names: e.g., an optional capability-mask binding in
  `shared:` URLs (keying `LISTENERS` by `(url, Option<u64>)` where `shared::create` verifies the
  creator's capability mask matches the bound mask and `shared::get` matches the same key),
  isolating per-mask namespaces so lower-privilege processes cannot squat higher-privilege service
  names. Gate with `shared::self_test` and `rmux` permission tests.

#### K-24. [LOW] Optional Change to the Victimless OOM Abort Policy
- **Locations**: `src/sys/kernel/src/uspace/oom.rs:342-363`;
  `src/sys/kernel/src/mm/phys_blocks/policy.rs:146-159, 195-242`;
  `src/sys/kernel/src/mm/allocation.rs:133-204`; `src/sys/kernel/src/uspace/oom/wait.rs:76-97`;
  `src/tests/cross-test.sh:2849-2883` (`cross_oom_abort`); `docs/oom-handling.md:107-112, 166-172`.
- **Mechanism**: When `oom::run()` finds no eligible victim or exiting process and `free < 512`
  even after `mm::kheap::reclaim()`, `StateSnapshot::latch()` refuses `free < 512` and `oom::run()`
  prints `report()` and panics. Latching below 512 pages is non-trivial because: (1)
  `StateSnapshot::charge()` (`policy.rs:226`) re-enters `KILLING` from `LATCHED` on any charge
  leaving `free_after < 512`, which would cause an infinite victimless-killing loop; (2) below the
  128-page `System` floor, `RetryKind::PagerFill` for `AllocationClass::System` returns `Retry` when
  `!snapshot.killing()` (`allocation.rs:159`) and `RetryKind::Fault` has no error return; and (3)
  kernel-heap exhaustion remains fatal.
- **Fix**: Retain the current abort policy unless degraded System-only operation below 512 free
  pages is explicitly required. Before changing the policy or `cross_oom_abort`, write a design doc
  in `docs/plans/` specifying latched-below-512 transition/rearm rules without `KILLING` thrash,
  terminal `System` fault/`PagerFill`/`Kernel` behavior below 128 pages, syscall error returns, and
  updated `policy_tests.rs`, `oom::test`, `cross_oom_abort`, and [OOM handling](../oom-handling.md).

#### K-25. [MEDIUM] Memory and Process Accounting
- **Locations**: `src/sys/kernel/src/xray/stats.rs:172-173, 285-380, 480-496, 801-865, 978-1007`;
  `src/sys/kernel/src/mm/virt_intrusive.rs:414, 459, 634, 844, 989`;
  `src/sys/kernel/src/uspace/oom.rs:365-379`; `src/sys/lib/moto-sys/src/stats.rs:25-56`.
- **Mechanism**: (1) `MemStats` tracks only live `pages_used` and `pages_resident` with no
  per-process high-water mark, so transient resident peaks between polls are lost (and `oom::report`
  logs tracked virtual `total()`, not resident/peak). (2) `VmemSegment::{construct, map_frame,
  fix_pagefault, share_range_with, release_pages}` unconditionally add/subtract full frame sizes
  to `pages_resident` and `SYSTEM_STATS.mem_stats_user.pages_resident` regardless of `Frame`
  refcount, double-counting shared IPC pages, `rt.vdso`, and kernel-static mappings. (3)
  `SysRay::list_processes_v1/v2` is poll-only and keyed by wrapping 31-bit `user_pid` rather than
  `KProcessStats`'s monotonic `kernel_pid`, missing short-lived descendants between polls with no
  start/exit event stream or drop counter.
- **Fix**: Split into focused patches: (1) add `pages_resident_high_water: AtomicU64` (updated via
  `fetch_max` in `add_resident`) and publish `MetricType::MemoryResidentPeak` via the dynamic
  `SysRay` metric catalog plus resident counts in `oom::report()`; (2) define private vs. shared
  resident attribution (e.g., refcount `1 <-> 2` tracking so shared mappings do not inflate system
  totals); and (3) write a design doc in `docs/plans/` before implementing an opt-in bounded
  start/exit audit stream with monotonic `kernel_pid`, sequence/drop counters, and zero cost when
  disabled.

---

### 1.2 `sys-io`, Netstack, Storage & VirtIO (`sys-io`, `motor-fs`, `virtio-async`, `moto-sdk`)

#### IO-11. [FIXED] [HIGH] Unbounded `TcpState::tx_queue` Accumulation Against Zero-Window Peers
- **Locations**: `src/sys/sys-io/src/runtime/net/stream_io.rs`;
  `src/sys/sys-io/src/runtime/net/socket/tcp.rs`; `src/sys/sys-io/src/runtime/net/vsock.rs`;
  `src/sys/tests/systest/src/tcp.rs`.
- **Mechanism**: While `moto-sdk` bounds each subchannel to 16 `IoPage`s (`64 KiB`), `sys-io`
  imposed no depth cap on `TcpState::tx_queue` (unlike vsock's `MAX_PENDING_TX_PAGES = 16`),
  allowing a raw IPC client writing against a zero-window peer to push unlimited `StreamTxPage`
  entries into `sys-io`'s heap.
- **Fix**: Shared `stream_io::MAX_PENDING_TX_PAGES = CHANNEL_PAGE_COUNT / IO_SUBCHANNELS` (`16`)
  across TCP and vsock, rejected any `TcpStreamTx` batch where
  `state.tx_queue.len() + batch.page_count() > MAX_PENDING_TX_PAGES` with `E_INVALID_ARGUMENT`
  (dropping all donated `IoPage`s cleanly without partial fast-path consumption or stats updates),
  and fallibly reserved `tx_queue` capacity via `try_reserve_exact` on first spill before touching
  `netstack_socket` (preserving zero heap allocation on fast-path writes, reclaiming caches and
  detached orphans on OOM, and resetting the stream via `abort_tcp_socket_on_oom` if OOM is
  unrecoverable so fire-and-forget writes never drop bytes silently mid-stream). Covered by
  `systest::tcp::test_tcp_tx_queue_is_bounded` alongside `test_write_backpressure_integrity`.

#### IO-12. [FIXED] [HIGH] Unbounded Granted File Locks & Missing Access Check in `on_cmd_file_lock`
- **Locations**: `src/sys/sys-io/src/runtime/fs/lock_manager.rs`;
  `src/sys/sys-io/src/runtime/fs.rs`;
  `src/sys/sys-io/src/self_tests/fs/{components.rs, mod.rs}`;
  `src/sys/tests/systest/src/{file_locking.rs, fs_permissions.rs}`.
- **Mechanism**: `LockManager::acquire` caps queued waiters (`64`) but puts no cap on `Granted`
  locks per connection (an `open_id = 0..N` loop on `ROOT_ID` grows `sys-io` heap without bound),
  and `on_cmd_file_lock` validates neither target entry existence nor caller read/access
  permissions.
- **Fix**: Bounded active locks (`held + queued <= MAX_LOCKS_PER_CONNECTION = 256`, with
  `queued <= 64`) per connection in `LockManager`, avoided inserting empty `FileLocks` /
  `ConnectionLocks` entries before admission checks, tracked `held` across `acquire`, `grant`
  promotion, `release`, and `disconnect` (ignoring unheld releases and dropping idle connection
  entries), and validated target entry existence (`fs.metadata`) and caller read access
  (`Need::Read`) in `on_cmd_file_lock` before lock acquisition while keeping `UNLOCK` purely
  in-memory and preserving locks on readable files and `read_only = true` mounts. Covered by
  `sys-io` self-tests (`fs::lock_manager::per_connection_limits_and_cleanup`,
  `fs::mount_requests`) and `systest` (`fs_permissions::run_none_child`,
  `file_locking::raw_lock_bounds_and_validation_test`).

#### IO-13. [FIXED] [CRITICAL] `CMD_SPAWN` Maps Eager `PT_LOAD` Under `System` Before Cap Checks
- **Locations**: `src/sys/lib/moto-sys/src/caps.rs`; `src/sys/kernel/src/uspace/process.rs`;
  `src/sys/sys-io/src/runtime/fs.rs`; `src/sys/sys-io/src/runtime/fs/spawn.rs`;
  `src/sys/sys-io/src/runtime/fs/spawn/{elf.rs, pager.rs}`.
- **Mechanism**: `CMD_SPAWN` mapped eager `PT_LOAD` `memsz` segments via `SysMem::map2` (growing
  `sys-io`'s `System`-class alias metadata and page tables and allocating full zero BSS tails)
  *before* checking `req.capabilities`, `req.detached`, or `req.debug_name`, allowing an
  unprivileged caller to exhaust RAM with a crafted ELF header.
- **Fix**: Unified spawn capability validation in `moto_sys::caps::can_spawn` (enforced upfront in
  `sys-io`'s `on_cmd_spawn` alongside non-empty `debug_name` and `address_space:` URL length <= 256,
  and authoritatively in kernel `Process::new_child`), validated `PT_LOAD` user regions in
  `spawn/elf.rs`, deferred pure-zero BSS tails of eager `normal_memory` `PT_LOAD` segments to
  demand-zero `pager_reserve` + `pager_zero_from` (with bounded `pager_fill` for BSS relocations),
  bounded multi-phdr eager file amplification, custom-region BSS tails, and concurrent `build()`s
  (`MAX_CONCURRENT_SPAWNS = 8`). Covered by `moto-sys/tests/caps.rs` and `systest::cold_spawn`
  (`test_upfront_spawn_admission`, `test_small_elf_large_bss`).

#### IO-14. [FIXED] [HIGH] Unbounded Synchronous `DT_RELASZ` Scan in `CMD_SPAWN` Freezes `sys-io`
- **Locations**: `src/sys/sys-io/src/runtime/fs/spawn/elf.rs`;
  `src/sys/sys-io/src/runtime/fs/spawn.rs`; `src/sys/sys-io/src/runtime/fs/spawn/pager.rs`;
  `src/sys/sys-io/src/self_tests/fs/mod.rs`; `src/sys/tests/systest/src/cold_spawn.rs`.
- **Mechanism**: `scan_relocations` loops synchronously without `yield_to_io()` or a `DT_RELASZ`
  cap, allowing a crafted sparse ELF in `MemFs` (e.g. `/none/tmp` with a 1 TiB hole decoding to
  `R_X86_64_NONE`) to monopolize `sys-io`'s single-threaded runtime indefinitely; large synchronous
  `read_range` eager loads likewise never yielded across 256 KiB batches.
- **Fix**: Bounded `DT_RELASZ <= MAX_RELA_BYTES` (`64 MiB`) in `elf::parse_dynamic`, added
  periodic `yield_to_io().await` in `spawn::scan_relocations` (every 4 chunks / ~256 KiB, zero
  yields on smaller tables) and `spawn::read_range` (between 256 KiB batches, zero yields on
  single-batch reads), and tightened `pager::relocate` to reuse its chunk buffer and return early
  once a segment's non-decreasing relocation stream passes the faulted window. Covered by `sys-io`
  self-test `fs::spawn_cooperative_yield` and `systest::cold_spawn::test_sparse_rela_bounds`.

#### IO-16. [MEDIUM] Infallible Large Loopback Buffer Allocations in `icmp::echo`
- **Locations**: `src/sys/sys-io/src/runtime/net/icmp.rs:34-39, 126-203`.
- **Mechanism**: `icmp::echo` sizes buffers to `icmp_len = request.data_len as usize + 8` (avoiding
  unconditional 256 KiB allocations on small pings), but on loopback (`ip_mtu = 65_535`) a max-size
  ping (`data_len = 65_507`) still performs infallible `vec!` allocations (`262,060 + 65,515 +
  65,507` bytes) on `sys-io`'s abort-on-OOM heap.
- **Fix**: Use fallible allocation in `icmp::echo` and tighten `rx_payload` sizing.

#### IO-17. [FIXED] [HIGH] Infallible `BlockHolder::new` & Unbounded `BlockCache::free_blocks`
- **Locations**: `src/sys/lib/moto-sdk/src/async_fs/block_cache.rs`;
  `src/sys/lib/motor-fs/src/{fs.rs, txn.rs, txn_log.rs, layout.rs, bplus_tree.rs}`;
  `src/sys/sys-io/src/runtime/fs.rs`; `src/sys/sys-io/src/runtime/fs/{config.rs, memory.rs}`;
  `src/sys/lib/moto-sdk/tests/block_cache.rs`; `src/sys/lib/motor-fs/tests/oom_rollback.rs`;
  `src/sys/sys-io/src/self_tests/fs/{components.rs, live.rs}`.
- **Mechanism**: `BlockHolder::new()` called `IoBuf::new_from_size_align(4096).unwrap()` (aborting
  `sys-io` on OOM), while `SupportingCaches::free_blocks` grew without cap and was not wired to
  `FreeCaches::reclaim()`.
- **Fix**: Replaced infallible `BlockHolder::new()` with fallible `BlockHolder::try_new() -> Result`
  (and fallible `MotorFs::format` `IoBuf` allocation), propagated `Result` through `BlockCache`,
  `CachedBlock::{block_mut, clear}`, `CheckpointedBlock::block_mut`, `BlockCache::get_empty_block`,
  best-effort `prefetch_range`, and all `motor-fs` transaction paths (preserving `dirty_blocks`
  accounting and `Txn::drop` rollback on mid-transaction OOM, and avoiding allocations in
  `consume_dirty`/`discard_dirty`). Capped `SupportingCaches::free_blocks` at
  `min(cache_size, 64)` (`<= 256 KiB` per mount) with fallible `try_reserve(1)`, exposed a weak
  `block_cache::FreeBlockCache` reclaim handle (`cached_free_bytes`, `release_free_blocks`,
  `is_alive`), and wired every `MotorFs` mount (root + boot sub-mounts) into `sys-io`'s
  `FreeCaches::reclaim()` with dead-weak pruning. Covered by `moto-sdk/tests/block_cache.rs`,
  `motor-fs/tests/oom_rollback.rs`, and `sys-io` self-tests `fs::memfs_memory` / live root reclaim.

#### IO-19. [FIXED] [HIGH] Vsock `SHUTDOWN_RECEIVE` Buffers RX & `RST` Misses Queued Controls
- **Locations**: `src/sys/sys-io/src/runtime/vsock/{connection.rs, control.rs, rx_buffer.rs}`;
  `src/sys/sys-io/src/runtime/vsock.rs`; `src/sys/sys-io/src/runtime/net/vsock.rs`;
  `src/sys/tests/virtio-task-tests/src/lib.rs`; `docs/vsock.md`.
- **Mechanism**: `request_shutdown(SHUTDOWN_RECEIVE)` failed to clear `self.receive` and
  `Connection::receive` kept buffering incoming bytes after `vsock_client_rx_task` exited (violating
  `docs/vsock.md:79`), causing `take_orderly_reset_if_ready()` to stay `false` forever and pinning
  one of 64 global vsock slots for the 8 s forced-reset timeout on drop; when that `RST` was queued,
  `queue_vsock_reset` set `pending_reset` without upgrading queued `PendingControl::Stream` entries
  to `RST`.
- **Fix**: Cleared `self.receive` in `Connection::request_shutdown(SHUTDOWN_RECEIVE)` without
  advancing `fwd_cnt` or reopening `rx_allowance()`, added `StreamBuffer::record_discarded_packet`
  so post-`SHUTDOWN_RECEIVE` `ReadWrite` packets still validate protocol/credit limits and apply
  peer TX credit updates while discarding payload, returned `ReadOutcome::Eof` on
  `local_receive_shutdown()`, and checked `take_orderly_reset_if_ready()` in `vsock_shutdown` and
  `start_vsock_cleanup` (plus waking `rx_notify` on `SHUTDOWN_RECEIVE` and skipping credit updates
  after receive shutdown). Extracted bounded coalescing `ControlQueue` into
  `runtime/vsock/control.rs`, upgraded/queued `Operation::Reset` directly in `queue_vsock_reset`
  (syncing `reset_queued` and guarding `accepts_protocol_effects()`), dropped obsolete non-`RST`
  stream controls on incoming peer `RST`, and prevented `vsock_submit_one` from transmitting
  non-`RST` controls for terminal streams. Covered by `virtio-task-tests`
  (`test_vsock_stream_buffer`, `test_vsock_shutdown_state`, `test_vsock_output_state`,
  `test_vsock_control_queue`).

#### IO-20. [MEDIUM-HIGH] Missing `subchannel_mask` Validation in `TcpListener::accept`
- **Locations**: `src/sys/sys-io/src/runtime/net/tcp_listener.rs:522-542, 841-926`.
- **Mechanism**: Unlike vsock, `TcpListener::accept` does not validate client-supplied
  `subchannel_mask` (`0` deadlocks RX; `u64::MAX` claims all 64 channel pages).
- **Fix**: Validate `subchannel_mask == io_channel::subchannel_mask(idx)` in `TcpListener::accept`
  (unified in **S-2**).

#### IO-21. [MEDIUM] Net Stats Responder Not Spawned on Vsock-Only VMs
- **Locations**: `src/sys/sys-io/src/runtime/net.rs:1466-1468`.
- **Mechanism**: `net::init` skips `spawn_stats_responder` whenever `device_idx == 0`, breaking `ss`
  and socket stats queries on vsock-only VMs without VirtIO-net NICs.
- **Fix**: Spawn the net stats responder unconditionally in `net::init`.

#### IO-22. [MEDIUM-HIGH] `validate_filename` Allows `""`, `"."`, NUL and Rejects Valid `"..foo"`
- **Locations**: `src/sys/lib/moto-sdk/src/async_fs/checks.rs:31-38`.
- **Mechanism**: `validate_filename` rejects any component starting with `".."` (falsely rejecting
  valid names like `"..foo"`) while accepting empty `""`, single-dot `"."`, and embedded `\0` bytes
  (which truncate paths in C/`mlibc` NUL-terminated `readdir` callers).
- **Fix**: Reject `""`, `"."`, `".."`, `'/'`, and `'\0'` while allowing ordinary filenames beginning
  with `".."` followed by other characters.

#### IO-23. [MEDIUM] Define When the `sys-io` Statistics Provider Is Ready
- **Locations**: `src/sys/sys-io/src/main.rs:88-92`; `src/sys/sys-io/src/stats_server.rs:19-60`;
  `src/sys/strobe/src/stats.rs:108-120`; `src/sys/lib/moto-sdk/src/stats/userspace.rs:116-138`;
  `src/sys/tests/systest/src/fs.rs:907-910, 1025-1028, 1219-1231`;
  `src/sys/tools/sysbox/src/commands/stats.rs:44-53, 120-126`.
- **Mechanism**: After spawning `sys-init`, `sys-io/src/main.rs:89-90` sleeps 500 ms before calling
  `stats_server::start()`, which binds `"sys-io-stats"` and polls `strobe` up to 40 × 100 ms to
  register. Meanwhile `strobe`'s `Registry::run()` delays `server.wait(...)` behind a 20 ms
  `moto_sdk::log::init` loop (`strobe/src/stats.rs:108-115`), and `Collector::providers()`
  (`userspace.rs:116-132`) silently swallows `list_registry()` errors, returning a valid snapshot
  containing only `[kernel]`. Callers cannot distinguish registry failure from not-yet-registered
  `sys-io`, forcing `systest/src/fs.rs` into `.unwrap()` races or a 30 s polling loop while `sys-io`
  filesystem startup cannot block on `strobe` (which `sys-init` loads from `sys-io`).
- **Fix**: Remove the 500 ms boot sleep in `sys-io/src/main.rs:89` and start `stats_server::start()`
  immediately after `runtime::spawn_async()`; stop blocking `strobe`'s stats `server.wait(...)` on
  logging init; and add an explicit fallible readiness/error contract in `Collector` (e.g.,
  `try_providers() -> Result<Vec<ProviderInfo>, ErrorCode>` plus a documented readiness contract or
  direct `"sys-io-stats"` fallback for callers requiring `sys-io` metrics).

#### IO-24. [MEDIUM-HIGH] Prevent `ss` From Panicking During Boot
- **Locations**: `src/sys/sys-io/src/main.rs:88-92`;
  `src/sys/sys-io/src/runtime/mod.rs:129-131, 193-199`;
  `src/sys/sys-io/src/runtime/net/stats.rs:764-783, 928-945`;
  `src/sys/tools/sysbox/src/commands/ss.rs:13-22`.
- **Mechanism**: Although `runtime::spawn_async()` already waits until `net::init` initializes
  `STATS_REQUESTS` (`runtime/mod.rs:129-131`), `sys-io/src/main.rs:89-91` sleeps 500 ms after
  spawning `sys-init` before calling `start_socket_stats_service()` (`"sys-io-stats-service"`). A
  fast Instant VM can accept SSH commands before that 500 ms sleep finishes, causing `sysbox ss` to
  panic on `IoStatsService::connect().unwrap()` (`ss.rs:13`) with `NotFound` (`10`) (line 19 also
  `.unwrap()`s `get_tcp_socket_stats`).
- **Fix**: Bind `LocalServer::new(URL_IO_STATS, ...)` synchronously right after
  `runtime::spawn_async()` returns and before spawning `sys-init` (passing the bound server to the
  `sys-io:ss` thread so the endpoint is live before SSH can start), replace both `.unwrap()` calls
  in `sysbox/src/commands/ss.rs` with clean stderr diagnostics and exit status `1`, and test `ss` as
  the first SSH command after boot in `cross-test.sh`.

#### IO-26. [MEDIUM] Filesystem Error Codes (`DirectoryNotEmpty`, `IsADirectory`)
- **Locations**: `src/sys/lib/moto-rt/src/error.rs:7-38, 65-91`;
  `src/sys/sys-io/src/util.rs:21-22`; `src/sys/lib/rt.vdso/src/rt_fs.rs:371-373`;
  backends already producing exact `ErrorKind`s at `src/sys/lib/motor-fs/src/{fs.rs:847,
  layout.rs:1010, txn.rs:307, 358, 446}` and `src/sys/lib/memfs/src/lib.rs:108, 116, 451`.
- **Mechanism**: Both `motor-fs` and `memfs` already return `ErrorKind::IsADirectory` and
  `ErrorKind::DirectoryNotEmpty`, but `moto_rt::Error` lacks variants for both, so
  `sys-io/src/util.rs:21-22` maps `IsADirectory => InvalidArgument` and
  `DirectoryNotEmpty => FileTooLarge`, and `rt_fs.rs:372` returns `InvalidArgument` on opening a
  non-file. This obscures file-over-directory rename failures and forces `sysbox` tools into
  `metadata(path).is_dir()` workarounds (**S-27**).
- **Fix**: *(Requires vetting per `AGENTS.md` Notes 3 & 4 for `moto-rt` and external Rust
  stdlib/`mlibc` changes.)* Append `IsADirectory` and `DirectoryNotEmpty` (and `E_*` constants)
  before `Error::Max` in `moto-rt/src/error.rs`, map them in `sys-io/src/util.rs`, `rt_fs.rs:372`,
  external Rust stdlib's `sys/io/error/motor.rs`, and `mlibc` (`EISDIR`/`ENOTEMPTY`), and add unit
  and `systest` coverage for non-empty `rmdir`, opening a directory as a file, and file-over-dir
  rename.

#### IO-27. [MEDIUM] Stale Entry IDs in `CMD_STAT`
- **Locations**: `src/sys/sys-io/src/runtime/fs.rs:869-890`;
  `src/sys/lib/motor-fs/src/fs.rs:253-260, 566-581, 750-782`;
  `src/sys/lib/motor-fs/src/layout.rs:670-685, 710-748`; `src/sys/lib/memfs/src/lib.rs:181-187`.
- **Mechanism**: `DirEntryBlock::validate_entry(entry_id)` (`layout.rs:710-748`) is shared between
  untrusted/cached caller IDs (such as `parent_id` in `CMD_STAT`) and internal on-disk parent/child
  links. A stale cached caller `EntryId` pointing to a freed block returns `InvalidInput`, while one
  reallocated to a newer generation or repurposed as a data/tree block logs
  `log::error!("Stale dir entry: ...")` and returns `InvalidData` — indistinguishable from on-disk
  corruption. `memfs::MemFs::entry` (`memfs/src/lib.rs:181-187`) similarly returns `InvalidInput`
  for deleted IDs.
- **Fix**: Split `motor-fs` validation into `validate_caller_entry(entry_id)` (returning
  `ErrorKind::NotFound` without `log::error!` for freed, older-generation, or repurposed blocks) for
  all external RPC IDs, and `validate_on_disk_entry(entry_id)` (retaining `log::error!` +
  `InvalidData`) for internal on-disk links. Return `NotFound` for absent valid-format IDs in
  `memfs::MemFs::entry`, and add deterministic tests for freed, reallocated, and repurposed parent
  IDs in `CMD_STAT`.

#### IO-28. [MEDIUM-HIGH] Open-Time Access Checks
- **Locations**: `src/sys/lib/rt.vdso/src/rt_fs.rs:322-406, 658-661`;
  `src/sys/sys-io/src/runtime/fs.rs:668-717`;
  `src/sys/lib/motor-fs/src/fs.rs:566-581, 832-844, 912-923`;
  `src/sys/lib/memfs/src/lib.rs:212-222`.
- **Mechanism**: `rt.vdso::file_open_inner` (`rt_fs.rs:336-346`) checks only the process's local
  `CAP_FS_WRITE` bit and calls `CMD_STAT_PATH`, which checks `Need::Execute` on ancestor directories
  but never checks `Need::Read`/`Need::Write` on the target file or read-only mount status. A
  non-truncating `O_WRITE`/`O_APPEND` open (or `O_READ` on a `---` file) therefore succeeds and
  returns a live fd, deferring permission denial until the first `read()`/`write()` (while
  `rt_fs.rs:658-661` works around this manually in `copy`).
- **Fix**: Add server-side access verification in `sys-io` at open time (e.g., `CMD_CHECK_ACCESS` or
  access-mode flags on path open/stat) checking `Need::Read` for `O_READ` and `Need::Write` +
  writable mount for `O_WRITE | O_APPEND | O_TRUNCATE` against the authenticated role's
  `RolePermissions`. Retain existing per-operation `require_access` checks on
  `read`/`write`/`resize` so post-open `chmod` revocations still take effect immediately, and add
  `systest`/`sys-io` tests.

#### IO-29. [MEDIUM-HIGH] Directory Enumeration Under Mutation (`readdir` Cursor)
- **Locations**: `src/sys/lib/rt.vdso/src/rt_fs.rs:1209-1219, 1528-1595`;
  `src/sys/sys-io/src/runtime/fs.rs:1492-1538`; `src/sys/lib/motor-fs/src/fs.rs:703-786`;
  `src/sys/lib/memfs/src/lib.rs:265-282`.
- **Mechanism**: `rt.vdso`'s `ReadDir` stores a prefetched `ReadDirCursor::Next(EntryId)` from
  `CMD_GET_NEXT_ENTRY` and issues 3 separate RPCs per entry (`get_next_entry`, `metadata`, `name`).
  If a concurrent mutator (such as Lorry's pipelined native executor) deletes the prefetched next
  entry before the following `readdir()` call (or removes the entry between those 3 RPCs),
  `validate_entry`/`self.entry` fails, `readdir()` errors out, and the cursor remains at
  `ReadDirCursor::Done` (`rt_fs.rs:1546`), losing the remainder of the directory listing.
- **Fix**: Add a value-cursor directory-read RPC (e.g., `CMD_READDIR_NEXT` or batched `CMD_READDIR`)
  taking `(dir_id, (last_hash, last_name))` and returning `(entry_id, name, metadata, next_cursor)`
  under one filesystem read lock. In `motor-fs`, seek the directory B+-tree to `last_hash` and
  select the lexicographically smallest collision-chain name `> last_name` before advancing to
  `next_child(last_hash)` (guaranteeing progress across hash collisions, deletions, and slot reuse);
  in `memfs`, use `BTreeMap::range((Excluded(last_name), Unbounded))`. Add unit and `systest` tests
  for concurrent next-entry deletion, slot reuse, and hash collisions.

#### IO-30. [FIXED] [HIGH] `None`-Role Writes in System Trees
- **Locations**: `src/sys/sys-io/src/runtime/fs.rs`; `src/sys/sys-io/src/runtime/fs/mounts.rs`;
  `src/sys/sys-io/src/runtime/fs/config.rs`; `src/sys/lib/motor-fs/src/fs.rs`;
  `src/sys/lib/rt.vdso/src/rt_fs.rs`; `docs/fs-permissions.md`;
  `img_files/motor-toolchain/user/lib/www/filesystem.html`.
- **Mechanism**: `/system` and `/user` (and their `memfs` sub-mounts `/system/tmp` and `/user/tmp`)
  were previously protected from `Role::None` writes only by initial image modes, allowing runtime
  `chmod` or cross-tree renames to grant `Role::None` write access inside `/system` or `/user`.
- **Fix**: Implemented runtime `/system` and `/user` tree enforcement in `sys-io` matching
  `imager`. `Mount` caches `protected_tree` on component boundaries at mount time (O(1) for
  sub-mounts), `MotorFs::get_parent` returns canonical `ROOT_ID` (`0`) for top-level entries
  matching `MemFs`, `Resolved::resolve` / `check_local` reject the raw `motor_fs::ROOT_DIR_ID`
  on-disk root alias, and `Resolved::in_protected_tree` / `target_in_protected_tree` walk
  cycle-checked cached parent links on mount 0 while holding the filesystem lock (zero cost on
  ordinary `System`/`Interactive` operations and reads). Every mutating handler unconditionally
  rejects `Role::None` under `/system` and `/user` (including sub-mounts and pre-existing
  permissive modes), while `create_with_permissions`, `set_all_permissions`, explicit and inherited
  `sys-fs.toml` memfs root modes, and mount-0 cross-tree `move_entry` reject entries/subtrees
  granting `Role::None` write (or importing unprotected sub-mounts). `rt.vdso::copy` strips
  `Role::None` write when copying into `/system` or `/user`. Covered by `motor-fs` unit tests,
  `sys-io` self-tests (`fs::protected_trees`, `fs::mount_config`, and live `MotorFs` root checks in
  `test_live_filesystems`), and live Motor OS `systest` (`fs_permissions::run_all_tests`), with
  existing tests that intentionally grant `Role::None` write moved under `/none/tmp`.

#### IO-31. [MEDIUM] Global Filesystem Flush Authority
- **Locations**: `src/sys/lib/moto-sdk/src/sys_io/api_fs.rs:46-66`;
  `src/sys/sys-io/src/runtime/fs.rs:647-657, 696, 719-722, 1459-1472`;
  `src/sys/sys-io/src/runtime/fs/mounts.rs:321-348`;
  `src/sys/lib/rt.vdso/src/rt_fs.rs:1092-1103`; `src/sys/lib/rt.vdso/src/stdio.rs:994, 1064`;
  `src/sys/sys-io/src/self_tests/fs/mod.rs:378-420`.
- **Mechanism**: **Partially enforced**: `sys-io` already rejects `CMD_FLUSH` with `E_NOT_ALLOWED`
  when `CAP_FS_WRITE == 0` because `CMD_FLUSH` is excluded from `is_read_command` (`fs.rs:650`).
  Open design questions remain: (1) any `CAP_FS_WRITE` client (even via a read-only fd, since
  `rt_fs.rs:1094-1097` only short-circuits when `!self.writable && CAP_FS_WRITE == 0`) triggers
  `mounts::flush()`, taking exclusive write locks across all writable mounts and stalling other
  clients; (2) unknown commands bypass the `!can_write` gate (`fs.rs:650`) and return `InvalidData`
  at `:719-722`; and (3) inherited file-backed stdio relays execute in the parent using the parent's
  `CAP_FS_WRITE`/role, letting a confined child drive writes through its relay parent.
- **Fix**: Confirm and document the policy for (a) keeping `CMD_FLUSH` gated on `CAP_FS_WRITE` vs.
  narrowing to per-mount/per-entry flush on writable handles, (b) making `File::flush` a no-op on
  read-only handles (`!self.writable`) even when `CAP_FS_WRITE` is set, (c) unknown-command
  rejection (`InvalidData` vs. `NotAllowed`), and (d) parent-relay authority for inherited
  file-backed stdio in confinement docs.

#### IO-32. [LOW] Deferred PCI BAR-Boundary Hardening (2026-09-15)
- **Locations**: `src/sys/lib/virtio-async/src/pci.rs:308-373` (`PciBar::init`);
  `src/sys/lib/virtio-async/src/virtio_device.rs:93-95, 278, 294, 305, 398-405`;
  `docs/vsock.md:304-308`.
- **Mechanism**: `virtio_device.rs` checks only `bar < 6` before `PciBar::init(device_id, idx)`.
  `PciBar::init` does not check `idx < 5` before probing `offset + 4` on a 64-bit BAR (`idx == 5`
  would write `!0` to the CardBus CIS Pointer at `0x28`), does not reject probing the upper half of
  a preceding 64-bit BAR, does not reject reserved memory BAR encodings (`2`/`6`) or zero-sized BARs
  (`1 + !0u64` overflow), and panics on `assert!(is_mmio)` / `mmio_map(...).unwrap()`. Malformed VMM
  PCI metadata is explicitly outside the current threat model (`docs/vsock.md:304-308`), and extra
  PCI config accesses cost ~14 µs KVM VM exits each at boot (`pci.rs:459`).
- **Fix**: Keep deferred while the VMM PCI configuration space remains trusted. If the mapper's
  trust boundary is extended, make `PciBar::init` fallible (`Result`), decode and cache the 6-slot
  BAR layout once per `PciDevice` (skipping upper halves of 64-bit pairs and validating type/bounds
  without overflow), and measure the boot-time PCI VM-exit delta.

#### IO-33. [MEDIUM-HIGH] VirtIO Descriptor Allocation Waiters
- **Locations**: `src/sys/lib/virtio-async/src/virtio_queue.rs:163-212, 662-692`;
  callers at `src/sys/lib/virtio-async/src/virtio_net.rs:480, 560` (variable `1 + num_runs` TX
  chains) and `src/sys/lib/virtio-async/src/virtio_blk.rs:322`.
- **Mechanism**: `VqAlloc::poll` (`virtio_queue.rs:209`) pushes `cx.local_waker().clone()` onto
  `virtq.alloc_waiters` on every `Poll::Pending` (duplicating entries on repolls) and implements no
  `Drop` (leaking cancelled waiters). `free_descriptor_chain` (`:686-691`) pops and wakes at most 2
  head entries regardless of requested descriptor count; if those 2 entries are stale/cancelled or
  need more descriptors than are free (e.g., a multi-segment `virtio_net` TX chain), smaller fitting
  waiters queued behind them are never woken and stall permanently.
- **Fix**: Replace `VecDeque<LocalWaker>` with an indexed waiter list storing `(num_to_alloc: u16,
  waker: LocalWaker)` and a slot ID on `VqAlloc`: register once on first `Pending`, update waker in
  place on repoll, and remove on `Ready` or `Drop`. Track `free_descriptors: u16` in `Virtqueue` and
  wake fitting waiters (`num_to_alloc <= remaining_free`) in `free_descriptor_chain`. Add unit tests
  in `virtio_queue/tests.rs` for repoll deduplication, cancellation removal, and small-waiter
  progress behind an unfitting larger waiter.

#### IO-34. [LOW] DHCPv6 Request Reply Pre-Compaction Can Withdraw a Renewed Address
- **Locations**: `src/sys/sys-io/netstack/src/socket/dhcpv6.rs:671-701, 1430-1752` (`tracked`
  snapshot at `:1537-1542`, early `withdraw_marked_tracked` at `:1570-1582`, slot-indexed update
  loop at `:1615-1666`); `src/sys/sys-io/src/runtime/net/device.rs:1264-1268`.
- **Mechanism**: In `handle_stateful_reply`, when `is_requesting` is true and a `Reply`
  (`top_status == Success`, `ia_na.status == Success`) simultaneously withdraws slot 0 (`A`) and
  renews slot 1 (`B`), `withdraw_marked_tracked` at `:1574` removes `A` and compacts `self.leases`
  (`B` shifts into `self.leases[0]`) *before* `:1615-1664` applies `ia_na.tracked` by pre-compaction
  index `i`. Index `0` (`Withdrawn`) then deletes `B`, emptying all leases, emitting
  `Event::Deconfigured` (clearing DHCPv6 DNS), and restarting discovery.
- **Fix**: Consolidate the duplicated `!is_requesting` / `is_requesting` reply branches in
  `handle_stateful_reply`: run early withdrawal only on failure-return paths, and for a successful
  reply apply all withdrawals/updates against stable pre-compaction `self.leases[i]` slots before
  calling `compact_leases()` and `reconcile_config()` once.

#### IO-35. [LOW] DHCPv6 Configuration Ownership Marks Non-Owner Active Leases Deprecated
- **Locations**: `src/sys/sys-io/netstack/src/socket/dhcpv6.rs:819-838` (`best_assigned_lease`,
  `sync_dad_claims`); `src/sys/sys-io/netstack/src/wire/ipv6.rs:36-64`;
  `src/sys/sys-io/src/runtime/net/device.rs:1182-1190`;
  `src/sys/sys-io/src/runtime/net/config.rs:354-393`.
- **Mechanism**: When a DHCPv6 server grants multiple valid non-deprecated `IA_NA` addresses (e.g.,
  a ULA with preferred lifetime 240 s and a GUA with preferred lifetime 120 s),
  `best_assigned_lease` picks the longer-preferred grant as `ConfigOwner` and `sync_dad_claims`
  (`:832-837`) passes `pref = Some(now)` for every other active grant, marking them deprecated.
  Because RFC 6724 Rule 3 (`!deprecated`) outranks Rule 8 (`common_prefix_len`) (and Rule 6 once
  **RN-22** lands), the `ConfigOwner` overrides source selection for all destinations.
- **Fix**: Preserve `l.preferred_until` in `sync_dad_claims` for every current non-superseded grant
  (`LeaseRole::Active`, or `RetiringOwner` while no `Active` lease is assigned), clamping only
  superseded `Draining` / retired leases to `Some(now)`.

#### IO-36. [FIXED] [HIGH] Late TCP Failure Lost After Half-Close When Both I/O Tasks Exit
- **Locations**: `src/sys/sys-io/src/runtime/net/socket/tcp.rs:230-250, 825-865, 1025-1045,
  1155-1285, 1995-2025`; `src/sys/sys-io/netstack/src/socket/tcp.rs:1505-1515`;
  `docs/networking.md:276-283`.
- **Mechanism**: After peer `FIN` (`CloseWait`), `tcp_read_loop` emitted `WriteOnly` and exited.
  Once local writes drained into netstack's `tx_buffer` and the client called `shutdown(Write)`
  (`CloseWait -> LastAck`), `tcp_write_task` saw `!tcp.may_send()`, emitted `ReadOnly`, and also
  exited while bytes + `FIN` were still unacknowledged in `LastAck` (and symmetrically in
  `FinWait1`/`FinWait2`/`Closing` after `SHUT_WR` + peer `FIN` or `SHUT_RD`, where `SHUT_RD` also
  omitted waking `rx_waker`). Any subsequent peer `RST`, timeout, or local IP withdrawal aborted the
  socket with no task watching `netstack_socket`, silently dropping `SO_ERROR` and `POLL_ERROR`.
- **Landed fix**: Woke `rx_waker` inside `moto_netstack::socket::tcp::Socket::set_rx_shutdown` (and
  `rx_ready` on `TCP_OPTION_SHUT_RD`), tracked live per-socket I/O tasks and prior reset
  notification on `TcpState`, and had whichever task finishes second stay in `watch_tcp_close`
  (cancelled immediately on `lingering` / detach via `tx_queue_notify` and `cancel_rx`) until
  `!netstack_socket.is_open()`, emitting `EvtTcpStreamStateChanged(Closed,
  TCP_STATE_CHANGE_CAUSE_RESET)` when `closed_with_error()` latches.
- **Regression tests**: `rx_shutdown_wakes_recv_waker` in `moto-netstack`,
  `net::tcp_late_error_watched_after_dual_half_close` in `sys-io` self-tests (pre- and
  post-`TcpStreamRxAck` `SHUT_RD` wake, `LastAck` timeout expiry, `Closing -> TimeWait` orderly
  final `ACK`, `Closing` local IP withdrawal without wire `RST`, and immediate orphan-detach
  cancellation for both `tcp_write_task`/`tx_queue_notify` and `tcp_read_task`/`cancel_rx`), late
  `Closed+RESET` after dual shutdown in `moto-sdk/tests/net_channel.rs`, and
  `test_late_reset_after_half_close_reports_so_error_and_poll_error` in `systest`.

#### IO-37. [FIXED] [HIGH] Truncated `>> 27` IPC Connect Deadlines Expire Short Timeouts Immediately
- **Locations**: `src/sys/lib/moto-sdk/src/sys_io/api_net.rs:241-266`;
  `src/sys/lib/moto-sdk/src/io/net/tcp.rs:926-935`;
  `src/sys/sys-io/src/runtime/net/socket/tcp.rs:766-775, 1621-1645`;
  `src/sys/sys-io/netstack/src/socket/tcp.rs:3833-3839`;
  `src/sys/lib/moto-sdk/README.md:11-22`.
- **Mechanism**: `tcp_stream_connect_timeout_request` encoded absolute `moto_rt::time::Instant` raw
  TSC ticks into 32-bit `msg.flags` via `timeout.as_u64() >> 27`, truncating the deadline downward
  by up to `2^27 - 1` ticks (`67.1 ms` at 2 GHz, `134.2 ms` at 1 GHz). Short connect timeouts (e.g.,
  `20 ms`) frequently arrived in `sys-io` with `deadline <= now`, clamping the timeout to `10 µs`
  and failing the connect (or misclassifying an immediate peer `RST` as `E_TIMED_OUT`).
- **Landed fix**: Carried the full untruncated 64-bit monotonic `Instant::as_u64()` in
  `msg.wake_handle` (`0` = `Instant::nan()` meaning no caller deadline); used `checked_add_duration`
  in `TcpStream::connect_setup` so overflowing durations fall back to the default connect lifetime;
  rejected already-expired deadlines (`deadline <= now`) upfront in `MotoSocket::tcp_connect` with
  `ErrorKind::TimedOut` (`E_TIMED_OUT`) before allocating a port or rings and rounded positive
  remaining durations up to whole microseconds capped at `DEFAULT_CONNECT_TIMEOUT`; widened
  `moto-netstack`'s `connect_timed_out` latch to `SynSent | SynReceived` so
  `MotoSocket::on_connect_failed` classifies timeouts solely via `connect_timed_out()` without
  clobbering a pre-deadline peer `RST`; and updated `moto-sdk` wire protocol documentation
  (`README.md`, `docs/crates.md`, `www/rust.html`).
- **Regression tests**: `test_tcp_stream_connect_timeout_codec` in `moto-sdk/tests/sys_io.rs`,
  `SYN-RECEIVED` simultaneous-open timeout check in `moto-netstack/tests/tcp.rs`,
  `net::tcp_connect_deadline_precision` in `sys-io` self-tests, `test_short_connect_timeout` in
  `systest/src/tcp.rs`, and `test_short_connect_timeout_waits_full_duration` in
  `systest/src/ip_device_live.rs`.

#### IO-38. [MEDIUM] DHCPv4 Rebind Ack Retains Stale Primary Server Address and Identifier
- **Locations**: `src/sys/sys-io/netstack/src/socket/dhcpv4.rs:301-310, 355-370, 612-619`;
  `src/sys/sys-io/src/runtime/net/device.rs:1635-1641`.
- **Mechanism**: When a backup DHCPv4 server acknowledges a broadcast `Rebind`
  (`ClientState::Renewing` with `state.rebinding == true`), `dhcpv4::Socket::process` (`:355-362`)
  passes the old `state.config.server` into `Self::parse_ack` instead of adopting
  `ServerInfo { address: src_ip, identifier: server_identifier }`. `dhcp.toml` keeps reporting the
  dead primary server and the next `T1` unicast renewal (`:615`) is sent to the dead primary,
  forcing a full `T2` timeout on every renewal cycle.
- **Fix**: On accepted `Rebind` `Ack`s (preserving separate `address: src_ip` and
  `identifier: server_identifier` fields, while requiring matching `server_identifier` on unicast
  `Renew`), update `config.server` to the responding server.

#### IO-39. [LOW] DHCPv4 `Repr::{buffer_len, emit}` Omit T1 and T2 Options
- **Locations**: `src/sys/sys-io/netstack/src/wire/dhcpv4.rs:651-699, 773-778, 861-943`.
- **Mechanism**: `wire::dhcpv4::Repr::parse` decodes options 58 (`OPT_RENEWAL_TIME_VALUE`,
  `renew_duration`) and 59 (`OPT_REBINDING_TIME_VALUE`, `rebind_duration`), but `Repr::buffer_len`
  omits their 6-byte lengths and `Repr::emit` never serializes them, silently dropping `T1`/`T2` on
  `Repr` round-trips.
- **Fix**: Account for `renew_duration` and `rebind_duration` (`+ 6` bytes each) in
  `Repr::buffer_len` and serialize `OPT_RENEWAL_TIME_VALUE` and `OPT_REBINDING_TIME_VALUE` in
  `Repr::emit`.

#### IO-40. [LOW] ICMPv6 Echo Reply Validation Fails Across Source Renumbering
- **Locations**: `src/sys/sys-io/src/runtime/net/icmp.rs:104-114, 129-131, 187-224`;
  `src/sys/sys-io/netstack/src/socket/icmp.rs:584-598, 648-674`.
- **Mechanism**: `runtime/net/icmp.rs` computes the request checksum against `find_route`'s
  `local_addr` at enqueue time, whereas `icmp::Socket::dispatch`
  (`netstack/src/socket/icmp.rs:649`) selects a fresh IPv6 source at poll time and re-emits the
  packet. If DAD completion, deprecation, or withdrawal changes the selected source before
  `dispatch`, `process_v6` stores the reply checksummed against the new wire address while
  `runtime/net/icmp.rs:212-221` validates it against stale `local_addr`, failing checksum
  verification until timeout.
- **Fix**: Carry the bound/actual local IP address in `icmp::Socket` TX/RX metadata (matching
  `UdpMetadata::local_address`, verifying local source ownership at `dispatch` per **RN-23**), and
  validate ICMPv6 replies against the actual local destination address received.

#### IO-41. [MEDIUM] Duplicate Low-Memory Sweeps on `TcpStreamClose` Reset Pending-TX Orphans
- **Locations**: `src/sys/sys-io/src/runtime/net.rs:256-264, 277-295, 798-803`;
  `src/sys/sys-io/src/runtime/net/socket/tcp.rs:1314-1362`;
  `src/sys/sys-io/src/runtime/net/orphan.rs:264-277`; `docs/networking.md:195-200`;
  `img_files/motor-toolchain/user/lib/www/networking.html`.
- **Mechanism**: `serve_net_client` (`net.rs:801`) and `close_tcp_socket_sync`
  (`socket/tcp.rs:1320`) each invoke `reclaim_if_pressured()` before classifying the closing socket.
  Under persistent `moto_sys::low_memory()`, those two sweeps evict up to
  `2 * LOW_MEMORY_ORPHAN_BATCH = 32` orphans, and `OrphanQueue::pop_for_pressure`'s `.unwrap_or(0)`
  fallback resets older pending-TX orphans even when the incoming close is an immediate
  `Abort`/`DropTimeWait` (which only frees memory) or an empty zero-TX close — contradicting
  `docs/networking.md:195-200`'s statement that empty closes never evict pending-TX orphans.
- **Fix**: Remove the duplicate pressure sweep, classify `Decision` before sweeping (`Abort` and
  `DropTimeWait` need no eviction), avoid resetting pending-TX orphans on behalf of incoming empty
  closes, and clarify queue-admission vs. low-memory eviction semantics in `docs/networking.md` and
  `networking.html`.

#### IO-42. [LOW] Reject Unknown `sys-net.toml` Keys & Collapse Duplicate `iface::Config` Backlogs
- **Locations**: `src/sys/sys-io/src/runtime/net/config.rs:102-170`;
  `src/sys/sys-io/src/runtime/net/device.rs:928-931`;
  `src/sys/sys-io/netstack/src/iface/interface/mod.rs:458-476, 538-544`; `docs/networking.md:8`.
- **Mechanism**: Neither `NetConfig` nor `DeviceCfg` sets `#[serde(deny_unknown_fields)]`, so stale
  keys such as pre-rewrite `max_half_open_global` / `max_half_open_per_listener` (or typos in
  operator `sys-net.toml` files) are silently ignored instead of preventing `sys-io` startup as
  `docs/networking.md:8` documents. Separately, `moto_netstack::iface::Config` still carries four
  separate `tcp_max_{half_open,backlog}_{global,per_listener}` fields copied from the two
  `max_backlog_*` limits.
- **Fix**: Add `#[serde(deny_unknown_fields)]` to `sys-net.toml` config structs with self-test
  coverage for unknown/legacy keys, and evaluate collapsing `iface::Config`'s four backlog fields to
  match `sys-io`'s two-limit model.

#### IO-43. [MEDIUM-HIGH] TCP Port-Reservation Split Allows Listener/Ephemeral Collisions
- **Locations**: `src/sys/sys-io/src/runtime/net.rs:196-209, 1228-1254`;
  `src/sys/sys-io/src/runtime/net/tcp_listener.rs:483-529, 686-740`;
  `src/sys/sys-io/src/runtime/net/socket/tcp.rs:280-303, 647, 672`;
  `src/sys/sys-io/src/runtime/net/device.rs:1027-1029, 1975-2050`;
  `src/sys/sys-io/netstack/src/iface/interface/listen.rs:277-300`.
- **Mechanism**: TCP port tracking is split across `NetDev::tcp_ports_in_use` (ephemeral ports
  only), `ListenTable`, and linear `MotoSocket::occupies_tcp_tuple` scans (**P-29**): (1) accepted
  streams on an explicit-port listener (`49152..=65535`) have `ephemeral_port: None`; if that
  listener is dropped while accepted streams stay live, `NetRuntimeInner::get_ephemeral_tcp_port`
  (`net.rs:196-209`) passes `|_| false` and assigns the active stream's port to a new `bind("ip:0")`
  listener; and (2) explicit `TcpListener::bind("ip:P")` checks only `ListenTable`, permitting a
  listener bind on the exact local port of an active outbound or accepted TCP connection.
- **Fix**: Unify explicit and ephemeral port reservation within each transport against live
  `DemuxIndex` tuples, `ListenTable`, and `TimeWaitTable` (preserving wildcard binds, live TCP
  4-tuples, and loopback simultaneous open, and eliminating **P-29**'s linear scan; pairs with
  **S-24**).

#### IO-44. [MEDIUM] Report Oversized IPv6 Egress Errors & Preflight PMTU in `icmp::echo`
- **Locations**: `src/sys/sys-io/netstack/src/iface/interface/mod.rs:3421-3427`;
  `src/sys/sys-io/src/runtime/net/icmp.rs:138-148`.
- **Mechanism**: When an outbound non-UDP IPv6 packet exceeds `path_mtu` (or exceeds the fragmenter
  buffer), `dispatch_ip_with_neighbor_reserve` (`mod.rs:3421-3427`) returns `Ok(())` and silently
  discards the packet. Meanwhile `icmp::echo` (`icmp.rs:138-148`) validates `icmp_len` only against
  static `device.ip_mtu()` rather than `device.iface.ip_mtu_for(dst)`, causing oversized IPv6 pings
  to a reduced-PMTU destination to hang silently until `timeout_ms`.
- **Fix**: Return a distinct `DispatchError` when an oversized non-UDP IPv6 packet cannot be
  fragmented/transmitted, and preflight `icmp::echo` payload length against
  `device.iface.ip_mtu_for(...)`.

#### IO-45. [LOW] Track VirtIO-Net Link-Status (`VIRTIO_NET_F_STATUS`) Carrier Changes
- **Locations**: `src/sys/lib/virtio-async/src/virtio_net.rs:30-31, 359-367`;
  `src/sys/sys-io/src/runtime/net/device.rs`; `docs/networking.md:266-267`.
- **Mechanism**: `VIRTIO_NET_F_STATUS` negotiation and configuration-change IRQ handling are
  commented out in `virtio_net.rs`, so guest interfaces do not observe virtual link-down/link-up
  carrier transitions (e.g., to fail fast or refresh DHCPv4/SLAAC/DHCPv6 on reconnect).
- **Fix**: Negotiate `VIRTIO_NET_F_STATUS` when offered, surface carrier state transitions from
  `virtio-async` to `sys-io`, define DHCP/autoconf revalidation behavior on carrier restore, and
  update `docs/networking.md` + `networking.html`.

#### IO-46. [MEDIUM] Per-Process Network Channel, Socket, Listener, and Ring-Memory Quotas
- **Locations**: `src/sys/sys-io/src/runtime/channel_budget.rs:6-61`;
  `src/sys/sys-io/src/runtime/net.rs:554-724`; `docs/networking.md:258-262`.
- **Mechanism**: `ChannelBudget` enforces only a system-wide limit (`MAX_CHANNELS_PER_KIND = 896`,
  ~3,584 subchannels across all processes), with no per-process quota on channels, sockets,
  listeners, or committed TCP ring memory, allowing one `CAP_NET` process to exhaust all network
  channels, kernel wait-handle slots, and socket RAM.
- **Fix**: Design and enforce per-process admission limits (keyed by authenticated peer PID / role)
  across network channels, listeners, sockets, and committed ring memory, sized against idle,
  half-open, and established socket + wait-handle costs.

#### IO-47. [LOW] Privileged Service-Port Reservation Policy Among `CAP_NET` Roles
- **Locations**: `src/sys/sys-io/src/runtime/net/tcp_listener.rs:483-529`;
  `src/sys/sys-io/src/runtime/net/socket/udp.rs:437-510`; `docs/networking.md:261-262`.
- **Mechanism**: Any process holding `CAP_NET` (regardless of whether it runs under `System`,
  `Interactive`, or `None`) can bind any TCP or UDP port `1..=65535`, including well-known service
  ports (`< 1024` or configured daemon ports).
- **Fix**: Decide whether binding privileged/service ports requires `System` role or an explicit
  capability/configuration policy on multi-tenant Motor OS deployments, and enforce/document the
  chosen rule.

#### IO-48. [MEDIUM] Preserve Distinct Refused, Reset, Unreachable, and Broken-Pipe Net Errors
- **Locations**: `src/sys/sys-io/src/util.rs:8-18`;
  `src/sys/sys-io/src/runtime/net/socket/tcp.rs:733`; `src/sys/lib/moto-rt/src/error.rs:7-38`;
  `docs/networking.md:280-282`.
- **Mechanism**: `io_err_to_rt` and `on_connect_failed` collapse `ConnectionRefused`,
  `ConnectionReset`, `ConnectionAborted`, `HostUnreachable`, `NetworkUnreachable`, and `BrokenPipe`
  into `moto_rt::Error::NotConnected`, losing diagnostic distinction for `std::net` and POSIX
  callers.
- **Fix**: *(Requires vetting per `AGENTS.md` Notes 3 & 4 for `moto-rt` and external Rust
  stdlib/`mlibc`, coordinating with **IO-26** and **RT-33**.)* Add the distinct network/pipe
  `moto_rt::Error` variants and preserve them end-to-end from `moto-netstack`/`sys-io` through
  `rt.vdso`, Rust `std`, and `mlibc`.

#### IO-49. [LOW] Surface or Account Unroutable UDP Sends on `SendError::Unaddressable`
- **Locations**: `src/sys/sys-io/src/runtime/net/socket/udp.rs:688-718`;
  `src/sys/sys-io/netstack/src/iface/interface/mod.rs:2555-2567`.
- **Mechanism**: Although `udp_tx` releases the client's send credit (`need_udp_tx_ack`,
  `udp.rs:717`) on `BoundaryBlocked`, `NoSource`, `InvalidPeer`, and `SendError::Unaddressable`
  (`:688-693`), fire-and-forget `UdpSocketTxRx` silently drops unroutable datagrams without
  surfacing an error or incrementing a dedicated unroutable-drop metric (`TODO` at `:691`).
- **Fix**: Decide how asynchronous `UdpSocketTxRx` should report unroutable sends (e.g., recording
  socket `SO_ERROR` / counter or synchronous preflight on connected/bound routes) and add drop
  accounting + tests.

#### IO-50. [LOW] `sys-io` UDP Handlers Omit `IpSocketPublication::Published` Guard
- **Locations**: `src/sys/sys-io/src/runtime/net/socket/udp.rs:522-527, 557-595, 720-778,
  780-816, 818-866`; compare `src/sys/sys-io/src/runtime/net/socket/tcp.rs:1690-1728`
  (`lookup_client_tcp_socket` at `:1719-1725`) and
  `src/sys/sys-io/src/runtime/net/socket.rs:405-446` (`publish_ip_socket` /
  `defer_publish_ip_socket`).
- **Mechanism**: When a client's reply ring is full during `UdpSocketBind`,
  `defer_publish_ip_socket` parks in `IpSocketPublication::Sending` before delivering the bind
  reply and spawning `udp_rx`. Unlike `lookup_client_tcp_socket`, `udp_tx`, `udp_getsockopt`,
  `udp_setsockopt`, and `udp_socket_drop` do not verify `IpSocketPublication::Published`, allowing
  a raw-IPC client guessing the sequential `socket_id` to drop the unpublished socket while
  `defer_publish_ip_socket` still replies `E_OK` with the destroyed `socket_id`.
- **Fix**: Factor a `lookup_client_udp_socket` helper requiring
  `matches!(socket_ref.base.ip_backend().publication, IpSocketPublication::Published)` across all
  UDP socket handlers.

#### IO-51. [MEDIUM] Simultaneous-Open `SYN` Shifts TCP Connect Deadline
- **Locations**: `src/sys/sys-io/netstack/src/socket/tcp.rs:3269-3299, 3354, 3793-3795,
  3814-3841`; `src/sys/sys-io/netstack/tests/tcp.rs:1173-1216` (`:1207`).
- **Mechanism**: When an active open in `State::SynSent` receives a peer `SYN` (simultaneous open,
  transitioning `SynSent -> SynReceived` at `tcp.rs:3269-3299`), `Socket::process` unconditionally
  updates `self.remote_last_ts = Some(cx.now())` (`:3354`). Because `anchored_timeout_at()`
  (`:3793-3795`) computes `self.remote_last_ts + self.timeout`, the connect deadline drifts forward
  by the arrival delay (e.g., from `500 ms` to `510 ms` on a `SYN` at `10 ms`, follow-up to
  **IO-37**). The simultaneous-open test in `netstack/tests/tcp.rs:1173-1216` passes `poll_at()`
  (`:1207`) straight into `poll()` without asserting the exact original deadline.
- **Fix**: Preserve the original connect deadline anchor across `SynSent -> SynReceived` (do not
  refresh `remote_last_ts` on simultaneous-open `SYN` before `Established`, or track the connect
  deadline separately), and assert `syn_rcvd_timeout_at == millis(120_500)` directly in
  `netstack/tests/tcp.rs:1207`.

#### IO-52. [MEDIUM] Cross-Tree Rename Into `/system` or `/user` Requires Directory Traversal
- **Locations**: `src/sys/sys-io/src/runtime/fs.rs:472-525` (`:489, 510`), `1840-1848`;
  `src/sys/lib/motor-fs/src/fs.rs:718-745, 749-761`; `src/sys/lib/memfs/src/lib.rs:277-296`;
  `docs/fs-permissions.md:98-101`.
- **Mechanism**: When `move_entry` (`fs.rs:1840-1848`) moves a directory from outside `/system` or
  `/user` into a protected tree (follow-up to **IO-30**), `deny_protected_tree_import` (`:472-525`)
  walks the moved subtree via `fs.get_first_entry(Role::System, local)` (`:510`) and
  `fs.get_next_entry(Role::System, local)` (`:489`). Both `MotorFs` and `MemFs` enforce
  `Need::Execute` on directory listing even for `Role::System`, whereas backend `move_entry`
  requires only `Need::Write` on the old and new parent directories per
  `docs/fs-permissions.md:98-101`. Cross-tree moves of non-executable directories (e.g., an empty
  `r--r--r--` directory) into `/system` or `/user` are therefore wrongly denied with
  `PermissionDenied`.
- **Fix**: Walk moved subtrees in `deny_protected_tree_import` through unchecked internal
  child-enumeration helpers on `FS` (analogous to `lookup_unchecked` at `fs.rs:1778`) so the
  protected-tree scan imposes no traversal (`Need::Execute`) requirement, and add a regression test
  moving an empty `r--r--r--` directory into `/user` against `docs/fs-permissions.md`.

#### IO-53. [MEDIUM] Vsock Final-Read IPC Delivery Failure Drops Orderly `RST`
- **Locations**: `src/sys/sys-io/src/runtime/net/vsock.rs:2051-2085` (`:2065-2081`), `2141-2166`;
  `src/sys/sys-io/src/runtime/vsock/connection.rs:192-210`.
- **Mechanism**: In `vsock_client_rx_task` (`vsock.rs:2051-2085`), draining the final buffered RX
  bytes calls one-shot `take_orderly_reset_if_ready()` (`:2065`, transitioning `self.phase` to
  `ConnectionPhase::Terminal(OrderlyClosed)` in `connection.rs:199`) *before*
  `sender.send(message).await` (`:2073`). If final IPC delivery fails, `:2075-2078` calls
  `disconnect_vsock_client(&socket)` and returns before reaching `queue_vsock_reset(socket_id)`
  (`:2080`). Inside `start_vsock_cleanup` (`:2149-2156`), both `take_orderly_reset_if_ready()` and
  `begin_cleanup()` return `false` because the connection is already `Terminal`, silently dropping
  the orderly `RST` (pre-existing gap adjacent to **IO-19**).
- **Fix**: Queue `self.queue_vsock_reset(socket_id)` whenever `orderly_reset` is `true` on both
  `sender.send(message).await` outcomes (before returning on `!sent`), and add a deterministic
  regression test covering failed final IPC delivery.

#### IO-54. [MEDIUM] Page Rounding Can Keep Executables Smaller Than 1 MiB Locked
- **Locations**: `src/sys/sys-io/src/runtime/fs/spawn.rs:540-542, 576-583, 649-669`;
  `src/sys/sys-io/src/runtime/fs/spawn/elf.rs:63-75`;
  `src/sys/sys-io/src/runtime/fs/spawn/pager.rs:102-105`; `docs/fs-permissions.md:484-486`.
- **Mechanism**: The loader initially selects eager loading only when the file size and the sum
  of page-rounded file-backed segment sizes are each below 1 MiB. A 1,046,056-byte executable with
  256 file-backed pages used demand paging in a Motor OS VM and could not rename itself. The
  pager held the executable lock despite the documented size guarantee.
- **Fix**: Allow normal segment rounding within the existing per-image allocation budget. Test
  renaming a near-threshold executable after spawning a stopped child, before the child exits.

#### IO-55. [MEDIUM] TCP Socket Setup Extends the Caller's Connect Deadline
- **Locations**: `src/sys/sys-io/src/runtime/net/socket/tcp.rs:1624-1665`;
  `src/sys/sys-io/netstack/src/socket/tcp.rs:3793-3795, 3814-3824`.
- **Mechanism**: `sys-io` converts the caller's deadline to a duration before port selection and
  buffer allocation. The stack starts that duration on its first poll, adding setup time to the
  requested timeout. This can happen before any peer response, independently of **IO-51**.
- **Fix**: Keep the early expiry check and carry the absolute deadline through the first poll.
  Advance a simulated clock during setup and check both expiry before dispatch and the remaining
  time when setup finishes early.

#### IO-56. [MEDIUM] Moving a Directory Leaves Nested Mounts With Stale Protection Rules
- **Locations**: `src/sys/sys-io/src/runtime/fs.rs:1840-1848`;
  `src/sys/sys-io/src/runtime/fs/mounts.rs:94-106, 125, 279-285`;
  `src/sys/lib/rt.vdso/src/rt_fs.rs:620-621, 648-655, 670`.
- **Mechanism**: A nested mount follows its directory ID when an ancestor moves from `/user` to
  `/none/dev`, but retains its original `protected_tree` flag. The copy operation uses the new
  path. In a Motor OS VM a copy into the moved memfs replaced the destination bytes and then
  failed to apply the source mode, leaving the old mode in place.
- **Fix**: Reject moves of mount ancestors across the protection boundary in either direction
  or update all affected mounts atomically. Test both directions with nested memfs and verify
  the resulting path, contents and mode after a mode-preserving copy.

---

### 1.3 Userspace Runtime, SDK & Core Services (`rt.vdso`, `moto-sdk`, `moto-rt` & System Daemons)

#### RT-4. [FIXED] [HIGH] Unchecked Offset/Size Wraparound in `moto_sdk::ipc::sync::RawChannel`
- **Locations**: `src/sys/lib/moto-sdk/src/ipc/sync.rs`;
  `src/sys/lib/moto-sdk/tests/{ipc_sync_model.rs, ipc_pipe_and_channel.rs}`.
- **Mechanism**: `RawChannel::{get_at, get_at_mut, get_bytes, get_bytes_mut, put_bytes}` computed
  `start_addr + size_of::<T>() * size` with unchecked arithmetic, wrapping around `usize::MAX` in
  release builds to bypass shared-memory channel bounds checks (and omitting null, alignment, ZST
  length, `isize::MAX` slice-size, wrapping-channel, and `put_bytes` overlap checks).
- **Fix**: Unified all `RawChannel` range validation through `RawChannel::validate_range` using
  `checked_mul` / `checked_add`, rejecting null channel bases/pointers, channels with
  `self.size > isize::MAX` or wrapping `self.addr + self.size`, misaligned pointers (including
  zero-length slices), element counts exceeding `isize::MAX`, and out-of-bounds or wrapping ranges
  with `Err(moto_rt::E_INVALID_ARGUMENT)`; delegated `get_bytes`/`get_bytes_mut` to
  `get_at`/`get_at_mut`, checked `get`/`get_mut` via `validate_range`, and rejected overlapping
  `src`/`dst` ranges in `put_bytes` before `copy_nonoverlapping` to uphold `src`'s `noalias`
  contract. Covered by `moto-sdk/tests/ipc_sync_model.rs`
  (`raw_channel_validates_bounds_alignment_zst_and_overflow`,
  `raw_channel_rejects_null_and_wrapping_channel_base`) and
  `moto-sdk/tests/ipc_pipe_and_channel.rs` (`sync_raw_channel_validates_bounds_and_overflow`).

#### RT-5. [FIXED] [HIGH] Untrusted `StdioPipe` Counters Panic Parent Services (`sys-tty`, `russhd`)
- **Locations**: `src/sys/lib/moto-sdk/src/ipc/stdio_pipe.rs`;
  `src/sys/lib/rt.vdso/src/stdio.rs`;
  `src/sys/lib/moto-sdk/tests/{ipc_stdio_pipe_model.rs, ipc_pipe_and_channel.rs}`;
  `src/sys/tests/systest/src/stdio.rs`.
- **Mechanism**: `PipeBuffer::{assert_invariants, write, peek, unwrite, can_write}` and `Counters`
  trusted peer-writable `reader_counter`, `writer_counter`, `version`, and `CtrlCHeader` counts on
  the shared page; a malicious child setting `writer_counter < reader_counter`,
  `writer_counter - reader_counter > work_buf_len`, `reader_counter = usize::MAX`, or saturated
  Ctrl+C counters panicked `sys-tty` (shutting down the VM via `sys-init`), `russhd`, or `rmux`.
- **Fix**: Removed `assert_invariants()` and `&'static mut [u8]` ring aliasing in `PipeBuffer`
  (copying via raw ring pointers), added private `local_counter`/`peer_counter` shadow tracking
  with fallible `snapshot_counters()` / `update_local_counter()` validation and wrapping CAS
  updates across `read`, `peek`, `write`, `flush`, `unwrite`, `take_unread`, and
  `peer_bytes_read`, latching `moto_rt::E_INVALID_DATA` permanently on corruption (including bad
  initial `version`/counters and `CtrlCHeader` saturation); converted `Counters::{can_read,
  can_write, peer_bytes_written}` to Acquire-ordered wrapping loads (with bounded retry on torn
  `peer_bytes_written`), preserved `E_INVALID_DATA` in `rt.vdso` `ChildStdio::read` after remote
  close, and made `CtrlCRelay::{new, service}` / `raise_child_ctrl_c` panic-free. Covered by
  `moto-sdk/tests/ipc_stdio_pipe_model.rs`, `moto-sdk/tests/ipc_pipe_and_channel.rs`
  (`stdio_pipe_rejects_corrupt_counters_and_handles_wraparound`), and
  `src/sys/tests/systest/src/stdio.rs` (`test_stdio_pipe_take_unread`,
  `test_corrupt_child_stdio_counters`).

#### RT-6. [MEDIUM-HIGH] Blocking `StdioPipe` Write in `DiagnosticGuard` Deadlocks Panic Reporting
- **Locations**: `src/sys/lib/rt.vdso/src/util/logging.rs:83-90, 263-301`.
- **Mechanism**: `_panic` (`DiagnosticGuard::write`) writes panic output through blocking
  `StdioPipe::write`, deadlocking the panicking thread before process exit whenever `stderr` is full
  or its lock is already held on the panicking stack.
- **Fix**: Use non-blocking best-effort `stderr` writes in `DiagnosticGuard` during panic reporting.

#### RT-7. [MEDIUM-HIGH] Blocking `child_stdin` Writes in `sys-tty` Freeze Kernel-Log Draining
- **Locations**: `src/sys/sys-tty/src/main.rs:188-232`.
- **Mechanism**: `sys-tty`'s `stdin_thread` performs blocking `child_stdin.write_all` on the sole
  thread draining `kernel_log_buf`, freezing kernel serial-log output whenever the console child
  stops reading `stdin`.
- **Fix**: Decouple `kernel_log_buf` draining from blocking `child_stdin` backpressure in `sys-tty`.

#### RT-8. [HIGH] `u32` Length Overflow in `encode_args`, `encode_env` & `create_remote_args`
- **Locations**: `src/sys/lib/moto-rt/src/process.rs:376-472`;
  `src/sys/lib/rt.vdso/src/rt_process.rs:273-334`.
- **Mechanism**: `encode_args`, `encode_env`, and `create_remote_args` accumulate `needed_len` in an
  unchecked `u32` before allocating `needed_len as usize` and copying full `usize` slices,
  overflowing heap/shared-page buffers if total args/env reach `4 GiB`.
- **Fix**: Compute arg/env buffer lengths with checked `usize` arithmetic and reject payloads
  exceeding an explicit `ARG_MAX` bound (*vet any `moto-rt` change per `AGENTS.md` Note 4*).

#### RT-9. [FIXED] [HIGH] 100% CPU Spin in `rt::io_runtime` After Polled `ChildFd` Process Exits
- **Locations**: `src/sys/lib/rt.vdso/src/{runtime.rs, proc_fd.rs}`;
  `src/sys/tests/systest/src/{poll.rs, lib.rs}`.
- **Mechanism**: Once a polled `ChildFd` process exits, kernel `SysObject::done()` is permanently
  `true`, so `wait_handle.as_future().await` returns `Ok(())` immediately forever;
  `unmanaged_readiness_task` only terminates on `Err` or `Weak` drop, pegging `rt::io_runtime` at
  100% CPU until the `ChildFd` is closed (and spinning between kernel exit and `CompletionGroup`
  stdio-relay completion).
- **Fix**: Added `UnmanagedEventSourceHolder::is_wait_handle_done(wait_handle)` (implemented on
  `ChildFd` via `SysRay::process_status(wait_handle) == Ok(Some(_))`, plus `wait_handle.is_none()`
  and dropped-owner short-circuits in `EventSourceUnmanaged`). `unmanaged_readiness_task` checks
  `is_wait_handle_done` before `check_interests_all()` and releases `task_handle` and exits once
  done, while `CompletionGroup::complete_one` still delivers final readiness once stdio relays
  finish; `EventSourceUnmanaged::add_interests` skips spawning a task when the handle is already
  done while still reporting readiness to late registrations and `poll::set`. Covered by
  `systest::poll::{test_child_fd_exit_does_not_spin,
  test_child_fd_completion_group_exit_and_no_spin}`.

#### RT-11. [MEDIUM-HIGH] `YieldToIo` Wakes Outer Task Header Instead of `cx.waker()`
- **Locations**: `src/sys/lib/moto-sdk/src/async_runtime/local_runtime.rs:640-650, 1355-1376`.
- **Mechanism**: `YieldToIo::poll` wakes the outer task header instead of `cx.waker()` (hanging
  inside `select!` / `FuturesUnordered` sub-wakers) and trips `debug_assert!` when two `join!`
  branches call `yield_to_io()` in the same outer poll.
- **Fix**: Clone/queue `cx.waker()` in `YieldToIo::poll` without assuming at most one
  `yield_to_io()` call per outer task poll.

#### RT-12. [FIXED] [HIGH] Missing `on_last_close` on `RtTcpListener` and `RtTcpStream`
- **Locations**: `src/sys/lib/rt.vdso/src/io_runtime.rs`;
  `src/sys/lib/rt.vdso/src/net/{socket.rs, rt_udp.rs, rt_tcp.rs, rt_net.rs, accept_pump.rs}`;
  `src/sys/lib/moto-sdk/src/io/net/{tcp.rs, stream.rs, channel.rs, vsock.rs}`;
  `src/sys/sys-io/src/runtime/net/tcp_listener.rs`;
  `src/sys/lib/moto-sdk/tests/net_channel.rs`; `src/sys/tests/systest/src/tcp.rs`.
- **Mechanism**: Unlike `RtUdpSocket`, `RtTcpListener` and `RtTcpStream` omitted
  `descriptor_count()`/`on_last_close()`, so closing the last FD failed to synchronously release
  ports (`EADDRINUSE` on immediate re-bind), stop `AcceptPump`, or wake concurrent blocked FD
  threads while background `Arc` upgrades remained alive.
- **Fix**: Unified `descriptors: AtomicU32` inside `SocketDesc` for `RtUdpSocket`,
  `RtTcpStream`, and `RtTcpListener`; added idempotent `TcpListener::{close, close_async,
  is_closed}` backed by dedicated `NetChannel::start_teardown_rpc` (`RpcWaiter::Teardown`,
  holding the slot reservation until `sys-io` acknowledges `TcpListenerDrop` with `msg.id != 0`),
  `accept_requests`-serialized close vs. `post_accept_reservation`, waiter wakeup, unclaimed-accept
  abort, and `io_runtime::is_current_thread()` reentrancy guard; added `TcpStream::close()`
  (merging `StreamCore`'s reservation and write-admission lock so `close()` wakes blocked
  readers/writers, drains `recv_queue` with `consumed_rx_bytes` preserved, handles late in-flight
  connect replies via orphan close, and preserves `SO_LINGER` / unread-RX `RST` semantics).
  Implemented `descriptor_count()` and `on_last_close()` on `RtTcpListener` (stopping `AcceptPump`
  and calling `close_async()`) and `RtTcpStream` (calling `close()`), and weakened
  `ListenerEvents::pump` to `Weak<AcceptPump>`. Covered by `moto-sdk/tests/net_channel.rs`
  (`tcp_listener_and_stream_close_are_idempotent_while_arc_held`,
  `tcp_listener_cancelled_close_async_keeps_slot_until_reply`) and `systest::tcp`
  (`test_tcp_listener_close_wakes_accept_and_rebinds`, `test_tcp_stream_close_wakes_blocked_io`,
  `test_tcp_dup_last_close_semantics`).

#### RT-13. [FIXED] [HIGH] Cancelled `FsClient` `ResponseFuture` Leaks Channel `IoPage`s
- **Locations**: `src/sys/lib/moto-sdk/src/io/fs.rs`, `src/sys/lib/moto-sdk/src/sys_io/api_fs.rs`,
  `src/sys/lib/moto-sdk/src/ipc/io_channel.rs`.
- **Mechanism**: `ResponseFuture` had no `Drop` impl, and `FsClient::read` / `write` pipelined
  batches without cancellation guards, so dropping an in-flight FS RPC leaked `responses` entries
  and server-attached `IoPage`s (or delegated `CMD_SPAWN` child handles) until all 64 server pages
  exhausted and deadlocked. Request-side client `IoPage`s were also converted via `IoPage::into_u16`
  before `enqueue`, leaking on pre-publication cancellation, and unexpected/duplicate wire replies
  hit `todo!()` / `panic!()`.
- **Fix (landed)**: Derived `api_fs::ResponseKind` (`Plain`, `SinglePage`, `MultiRead`,
  `SpawnHandle`) directly from `&Msg` and shared request-page layout traversal between
  `api_fs::release_donated_pages` and `api_fs::release_local_pages` (zero hot-path page-waiter
  clones). Registered every `FsClient` request in `responses` before publication behind an RAII
  `InFlightRequest` guard and pre-`async` `UnpublishedMsg` guard (disarmed only after
  `Sender::enqueue` publishes the message). Cancelled or late-arriving `Ok` replies immediately
  release server pages and kill/close stopped child handles (gating `SysObj::put` on
  `SysCpu::kill().is_ok()`, ignoring error replies), and `Drop for FsClient` drains already-queued
  replies to clean up late cancelled resources. In direct mode (`!response_pump`), opportunistically
  drained `io_receiver` on cancellation and while waiting for `client_queue` space or client pages
  (with direct-waiter handoff to avoid lost wakeups). Unified receive demux across `ResponseFuture`,
  `recv_any`, and `run_response_pump` to latch `Error::InvalidData` (and wake waiters via
  `LocalNotify`) on unknown or duplicate `msg.id` instead of panicking. Covered by live `sys-io-fs`
  tests in `src/sys/lib/moto-sdk/tests/fs_client.rs` across direct and pumped modes (>128 page and
  queue-pressure cancellations, cancelled `spawn` cleanup on flush and `FsClient::drop`, cancelled
  error replies, and direct-mode concurrent waiter handoff).

#### RT-14. [MEDIUM-HIGH] `AsyncFsClient::get()` `Relaxed` Load UB & Permanent Init-Error Latching
- **Locations**: `src/sys/lib/rt.vdso/src/rt_fs.rs:179-201`.
- **Mechanism**: `AsyncFsClient::get()` loads `ASYNC_CLIENT` with `Ordering::Relaxed` (missing
  `Acquire` ordering for the published allocation) and permanently latches `CLIENT_ERROR` after a
  single transient startup/OOM failure.
- **Fix**: Load `ASYNC_CLIENT` with `Ordering::Acquire` and allow retry on transient initialization
  failure (superseded if `AsyncFsClient` is deleted in **S-7**).

#### RT-15. [MEDIUM] `create_child_stdio` Leaks Allocated Parent Descriptors on Partial Failure
- **Locations**: `src/sys/lib/rt.vdso/src/stdio.rs:1485-1635`.
- **Mechanism**: If creating stdout or stderr fails after stdin's `ChildStdio` descriptor has
  already been installed in the parent FD table, `create_child_stdio` returns `Err` without closing
  the earlier descriptors.
- **Fix**: Wrap newly allocated parent stdio FDs in an RAII rollback guard until all three streams
  succeed.

#### RT-16. [MEDIUM-HIGH] Unauthenticated `strobe` Stats `CMD_REGISTER` & Unpruned Dead-PID Entries
- **Locations**: `src/sys/strobe/src/stats.rs:46-77`.
- **Mechanism**: `strobe`'s stats `CMD_REGISTER` handler performs no capability/role check, trusts
  client-supplied `provider_id` if `get_pid` fails, and never prunes dead provider PIDs.
- **Fix**: Gate `CMD_REGISTER` on peer role/capability using kernel-verified peer PIDs and prune
  dead provider registrations automatically.

#### RT-17. [MEDIUM-HIGH] Unbounded `Collector::paged_client` RPCs and `stats::encode_fixed` Panic
- **Locations**: `src/sys/lib/moto-sdk/src/stats/userspace.rs:275-312`;
  `src/sys/lib/moto-sdk/src/stats/mod.rs:79-88`.
- **Mechanism**: `Collector::paged_client` calls `do_rpc(None)` with no timeout and trusts unclamped
  `num_entries` / `total_entries` from stats providers (risking infinite loops or OOM), while
  `stats::encode_fixed` panics (`assert!`) instead of truncating oversized strings.
- **Fix**: Enforce per-RPC timeouts and entry/progress bounds in `Collector::paged_client`, and
  truncate on UTF-8 char boundaries in `stats::encode_fixed`.

#### RT-18. [MEDIUM] Non-Char-Boundary UTF-8 Truncation in `LogRequest::prepare` Drops Loggers
- **Locations**: `src/sys/lib/moto-sdk/src/log.rs:230-258` (`:253-257`).
- **Mechanism**: `LogRequest::prepare` slices `> 4064`-byte log messages at a fixed byte index
  without `floor_char_boundary`, sending invalid UTF-8 when splitting a multi-byte character and
  causing `strobe` to disconnect the logging service permanently.
- **Fix**: Truncate oversized log payloads at `payload.floor_char_boundary(MAX_PAYLOAD)`.

#### RT-19. [MEDIUM] Empty/Comment Command String Panics `sys-init`
- **Locations**: `src/sys/sys-init/src/main.rs:164-170`.
- **Mechanism**: `shell_words::split` returns `Ok(vec![])` on whitespace or comment-only command
  strings, panicking on `&words[0]`.
- **Fix**: Reject empty `words` slices with a configuration error instead of indexing `words[0]`.

#### RT-20. [MEDIUM] `dns-resolver` Single-Pass `parse_response` Drops Out-of-Order `CNAME` Targets
- **Locations**: `src/sys/dns-resolver/src/dns.rs:242-298`.
- **Mechanism**: Single-pass `parse_response` drops `A`/`AAAA` Answer RRs that appear before the
  `CNAME` RR introducing their owner name in the same DNS packet.
- **Fix**: Resolve the `CNAME` chain (`<= 16` hops) to a fixed point of accepted owner names before
  collecting `A`/`AAAA` records.

#### RT-25. [MEDIUM-HIGH] Wake Callers When a `NetPool` Channel Slot Becomes Free
- **Locations**: `src/sys/lib/rt.vdso/src/net/pool.rs:77-176, 195-268`;
  `src/sys/lib/moto-sdk/src/io/net/channel.rs:935, 1194-1219, 1325, 1862-1884`;
  `src/sys/lib/moto-sdk/src/sys_io/api_net.rs:141`.
- **Mechanism**: When all existing `NetChannel`s (`IO_SUBCHANNELS = 4` each) are full,
  `NetPool::reserve` parks callers in `PoolInner::waiters` and starts a new channel connect when
  `waiters.len() > provisions_in_flight * IO_SUBCHANNELS` (preventing permanent deadlock, since each
  waiter is covered by an in-flight connect). When an existing channel's socket finishes closing,
  the `ControlTxEntry::Driver` / `PendingSend` reservation drops after its queued writes and close
  enter the `io_channel` ring (`channel.rs:935, 1194-1219`) and `client_release_reservation()`
  decrements `client_state`, but never notifies `NetPool`. Parked waiters therefore sleep until a
  new channel connects — or fail in `fail_waiters` under `sys-io` admission/listener caps — even
  while newly freed slots are stolen by newer `reserve()` callers (see also **P-11**; note
  **RT-22**–**RT-24** are in Section 4).
- **Fix**: Register a release hook on published `NetChannel`s invoked from
  `client_release_reservation()` only on `N -> N-1` transitions where `N > 1` (preserving the
  `1 -> 0` `CLIENT_CLOSED`/`begin_exit()` final-channel shutdown ordering). In `NetPool`, pop live
  waiters (skipping cancelled receivers as in `run_channel`) and satisfy them via
  `try_reserve(&client)`. Add a deterministic test verifying a parked waiter wakes and acquires a
  freed slot while new channel connect is blocked.

#### RT-26. [MEDIUM-HIGH] Bound Idle Unauthenticated Connections in `strobe` and `dns-resolver`
- **Locations**: `src/sys/strobe/src/logging.rs:251-345` (`max_connections = 11` at `:332`);
  `src/sys/dns-resolver/src/main.rs:18-20, 109-173` (`4 * 8 = 32` slots);
  `src/sys/lib/moto-sdk/src/ipc/sync.rs:640-735` (`LocalServer::wait`).
- **Mechanism**: `LocalServer::wait` (`sync.rs:724-728`) promotes every connecting peer into
  `active_conns` before any request arrives, while `CAP_LOG` (`logging.rs:274`) and `CAP_NET`
  (`dns-resolver/src/main.rs:119-121`) are checked only when `conn.have_req()` is true. An
  unprivileged client can open `11` silent connections to `"sys-log"` or `32` to `dns-resolver`
  and permanently exhaust all slots. Additionally, `dns-resolver` does not disconnect forbidden
  peers after sending `E_NOT_ALLOWED`, and `strobe`'s `closing` set (`logging.rs:259, 300, 314`)
  holds a slot indefinitely if the forbidden peer never closes or wakes again.
- **Fix**: Track per-handle auth state (`Unauthenticated { connected_at }` /
  `Closing { replied_at }` vs. `Authenticated`), extend `LocalServer::wait` with an optional
  deadline so idle unauthenticated and post-`NotAllowed` closing connections are evicted cleanly
  without disrupting authenticated long polls, and optionally add a per-peer-PID cap on
  unauthenticated slots. Make `dns-resolver` transition `E_NOT_ALLOWED` peers to `Closing`, and add
  native tests verifying idle unauthenticated floods cannot starve legitimate clients while
  forbidden requests still receive `NotAllowed`.

#### RT-27. [MEDIUM-HIGH] Fallible Allocations on Socket Bind
- **Locations**: `src/sys/lib/rt.vdso/src/net/rt_net.rs:19-23, 155-221`;
  `src/sys/lib/rt.vdso/src/net/{rt_tcp.rs:271-276, 312-322, rt_udp.rs:23-29,
  accept_pump.rs:115-123}`; `src/sys/lib/rt.vdso/src/{io_runtime.rs:33-47, posix.rs:302-309}`;
  `src/sys/lib/moto-sdk/src/io/net/{channel.rs:1611, 1631, tcp.rs:359-368, udp.rs:286,
  vsock.rs:85}`; `src/sys/lib/moto-sdk/src/async_runtime/oneshot.rs:39-53`.
- **Mechanism**: While `NetPool::reserve`, `NetChannel::client_try_reserve`, and `NetChannel`'s
  fixed subchannel tables avoid heap growth, the bind path still performs infallible allocations:
  `channel.rs:1611, 1631` call infallible `oneshot()` (`oneshot.rs:39-53`); post-RPC constructors
  allocate socket `Arc`s infallibly in `TcpListener::bind_inner` (`tcp.rs:359-368`),
  `UdpSocket::on_bind_response` (`udp.rs:286`), and `VsockListener::bind_reserved` (`vsock.rs:85`);
  and `rt.vdso` allocates `Arc<EventSourceManaged>`, `Arc<ListenerEvents>`, `Arc<AcceptPump>`,
  `Arc<RtTcpListener>`, `Arc<RtUdpSocket>`, `io_runtime::spawn` closures, and POSIX FD table slots
  infallibly (`rt_net.rs:19-23, 155-221`, `rt_udp.rs:23-29`, `rt_tcp.rs:271-276, 312-322`,
  `accept_pump.rs:115-123`, `io_runtime.rs:33-47`, `posix.rs:302-309`) — aborting the process on
  OOM instead of returning `E_OUT_OF_MEMORY`.
- **Fix**: Add `try_oneshot()` (`Arc::try_new`) in `oneshot.rs`, switch socket/listener
  constructors and `rt_net::bind` wrappers to `Arc::try_new`, fallible `io_runtime::try_spawn`, and
  fallible `posix::push_file` before committing `PendingBind::into_result()` so OOM rolls back the
  `sys-io` handle cleanly. Add an OOM pressure test verifying `bind()` returns `E_OUT_OF_MEMORY`
  without leaking slots.

#### RT-28. [MEDIUM-HIGH] Sequence-Number Mismatch Handling in `ClientConnection::do_rpc`
- **Locations**: `src/sys/lib/moto-sdk/src/ipc/sync.rs:283-322` (`assert_eq!` at `:290-291, 307`;
  compare server-side error handling at `:499-515, 549-560`).
- **Mechanism**: `ClientConnection` shares its single-page buffer read-write with the server. In
  `do_rpc()`, lines `290-291` assert `seq == self.seq` and `seq & 1 == 0` after `fetch_add(1)` on
  the shared `RequestHeader::seq`, and line `307` asserts `self.seq == seq` on any reply `seq` not
  equal to `self.seq + 1`. A buggy, delayed, or malicious server modifying `seq` on the shared page
  panics the client, whereas `LocalServerConnection` (`have_req`, `finish_rpc_deferred`) already
  handles peer `seq` corruption as a protocol error (see also **RT-4**, **RT-23**).
- **Fix**: Use `compare_exchange(self.seq, self.seq + 1, SeqCst, SeqCst)` before waking the server
  (verifying `self.seq & 1 == 0`) and treat any pre-send or post-wait `seq` mismatch (anything other
  than `self.seq` or `self.seq + 1`) by calling `self.disconnect()` and returning
  `Err(moto_rt::E_INVALID_DATA)`. Add a deterministic IPC test with a faulty server corrupting
  `seq` before and during `do_rpc`.

#### RT-29. [MEDIUM] Bounded TLS Destructor Rounds in `rt.vdso`
- **Locations**: `src/sys/lib/rt.vdso/src/rt_tls.rs:14-16, 168-243` (unbounded loop at `:227-232`).
- **Mechanism**: `on_thread_exiting()` runs an unbounded `while run_dtor_round(map_cell) {}` inside
  an outer unbounded `loop` that repeats whenever `run_last_dtor()` (`LAST_KEY_SLOT = 0`, libc
  teardown) ran. Any TLS destructor that unconditionally re-populates its key via `tls::set` hangs
  thread teardown forever and leaks the thread block/`Cache4K`. Bounding rounds naively must avoid
  skipping Rust std's cleanup guard (which defers itself by one round to run after ordinary TLS
  destructors, `rt_tls.rs:217-225`) or skipping libc's `LAST_KEY_SLOT`.
- **Fix**: Bound ordinary destructor rounds to a fixed limit (e.g., `PTHREAD_DESTRUCTOR_ITERATIONS`
  = 4–8, verified against external Rust stdlib's `DEFER -> RUN` cleanup guard state machine so the
  cleanup guard still runs after ordinary destructors settle) and bound `run_last_dtor()` so libc
  teardown always executes even if an ordinary destructor loops. Add a `systest` case with a
  self-repopulating TLS destructor verifying bounded exit while normal `thread_local!` `Drop` runs.

#### RT-30. [MEDIUM] Network Channel Memory Ordering Audit
- **Locations**: `src/sys/lib/moto-sdk/src/io/net/channel.rs:192-251, 365-437, 721-722, 923-927`
  (`SeqCst` fences at `:722` and `:926`);
  `src/sys/lib/moto-sdk/src/ipc/io_channel.rs:536-629, 994-1104`.
- **Mechanism**: `dispatch_incoming` (`channel.rs:722`) and `tx_send_batch` (`:926`) execute full
  `fence(Ordering::SeqCst)` (`mfence` on x86_64) on every received and transmitted message, even
  though `io_channel` ring slots already publish via `slot.stamp.store(..., Release)` /
  `load(Acquire)` (`io_channel.rs:1032, 1066`). Although `PendingStreamTx`/`mpmc` were replaced by
  `SubchannelSlot` and `ControlTxRing`, it remains unverified whether an `Acquire`/`Release` gap
  persists in `IoPage`/`SubchannelSlot`/`ControlTxRing` publication or whether those `SeqCst` fences
  are leftover from the deleted legacy I/O thread. Separately, `io_channel.rs:536-629` uses genuine
  Dekker store-load `SeqCst` fences for wait/page-wait bits.
- **Fix**: Audit each TX (`IoPage` write -> `SubchannelSlot`/`ControlTxRing` -> `io_channel::send`),
  RX (`io_channel::recv` -> `dispatch_incoming` -> socket queue/oneshot), and page bitmap
  (`alloc_page`/`free_page` + Dekker wait bits) ordering edge individually; fix any missing
  `Acquire`/`Release` pair, remove proven-redundant `SeqCst` fences one at a time while keeping
  `io_channel`'s Dekker wait-bit fences intact, and validate with stress/soak tests and benchmarks.

#### RT-31. [MEDIUM] Final Kernel Log Drain on Orderly `sys-tty` Exit
- **Locations**: `src/sys/sys-tty/src/main.rs:181-268` (early break at `:216-218`);
  `src/sys/sys-tty/src/forwarder.rs:213-229`; `src/sys/sys-tty/src/kernel_log.rs:28-80`.
- **Mechanism**: When `sys-tty`'s child exits, `stdin_thread` checks `exit1.load(Relaxed)` at the
  top of its loop (`main.rs:216-218`) and breaks immediately without draining remaining frames from
  `kernel_log_buf` (nor handling a final `DrainStatus::Busy` frame). `Forwarder::start` drops its
  worker `JoinHandle` (`forwarder.rs:221-227`) and provides no shutdown/drain/ack method, so
  `main()` exits immediately and discards up to 1 MiB of records buffered in `FileQueue` or
  in-flight to `strobe`, with no defined reporting rule when the sink fails or on panic paths (see
  also **RT-7**).
- **Fix**: On orderly exit in `stdin_thread`, perform a bounded final drain of `kernel_log_buf` up
  to the exit-time ring snapshot (retrying `DrainStatus::Busy` a bounded number of times). Store
  `Forwarder`'s worker `JoinHandle`, add `Forwarder::finish()` to drain `FileQueue` through `strobe`
  up to a flush/ack boundary (emitting a fallback summary to `output` if `strobe` is disabled or
  rejects records), and join it before `output.drain()`. Document the panic-path guarantee
  (allocation-free best-effort serial only) and add unit tests in `sys-tty`.

#### RT-32. [MEDIUM-HIGH] Buffered File-Relay Failure Reporting
- **Locations**: `src/sys/lib/rt.vdso/src/stdio.rs:926-928, 956-1035, 1286-1305, 1460-1474,
  1581-1585`; `src/sys/lib/rt.vdso/src/stdio_relay.rs:101-190`;
  `src/sys/lib/rt.vdso/src/rt_process.rs:101-140`.
- **Mechanism**: Inherited file-backed child stdout/stderr uses a 64 KiB `StdioPipe` ring relayed
  asynchronously by `relay_file_output` in the parent (`stdio.rs:956-1035`). A child writing
  `<= 64 KiB` can finish `write()` and exit `0` before the parent writes those bytes to `sys-io`. If
  `sys-io` refuses the write (`E_STORAGE_FULL`, `E_NOT_ALLOWED`, I/O error), `FileRelayTask::spawn`
  merely logs `log::warn!` and calls `group.complete_one()` (`stdio.rs:1460-1474`).
  `CompletionGroup` tracks no error state, so `child.wait()` returns `Ok(ExitStatus(0))` while the
  target file is silently empty or truncated (see also **S-9**).
- **Fix**: Decide the failure-reporting contract before implementing: (1) optionally preflight
  write permission in `prepare_inherited_stdio` (catches permission refusal at spawn, though not
  `E_STORAGE_FULL` or mid-run I/O errors); and (2) record the first relay `ErrorCode` in
  `CompletionGroup` and decide whether `rt_process::wait`/`status` returns that error (altering
  `Child::wait()` semantics on exit `0`) or exposes a separate relay-error check. Add deterministic
  tests for short (`< 64 KiB`) child writes hitting permission refusal and `E_STORAGE_FULL`.

#### RT-33. [MEDIUM-HIGH] Broken Pipe Classification (`moto-rt` & Rust Stdlib)
- **Locations**: `src/sys/lib/moto-rt/src/error.rs:8-37, 63-91`;
  `src/sys/lib/moto-sdk/src/ipc/stdio_pipe.rs:153-168, 738-808`;
  `src/sys/lib/rt.vdso/src/stdio.rs:1788-1823`; external Rust stdlib
  (`library/std/src/sys/io/error/motor.rs:48-55`, `library/std/src/sys/stdio/motor.rs:96-98`,
  `library/std/src/io/stdio.rs:207-228`); external downstream suites (`gix`
  `closed_stdout_reports_broken_pipe`, WASI `p2_cli_stdout_epipe`).
- **Mechanism**: Two bugs break pipe-reader-loss reporting: (1) `moto_rt::Error` has no
  `BrokenPipe` variant, so `StdioPipe` and `ChildStdio::write` report orderly `reader_closing()` as
  `E_NOT_CONNECTED` (`ErrorKind::NotConnected`); and (2) dropping a directly captured reader
  (`ChildStdio` with `is_reader == true`) never calls `close_reader()` because
  `descriptor_count()` returns `None` (`stdio.rs:1816-1818`), causing the writer's `SysCpu::wake`
  to surface raw `E_BAD_HANDLE`. External Rust stdlib's `stdio/motor.rs:96-98` classifies
  `E_BAD_HANDLE` as `is_ebadf`, causing `std::io::Stdout::handle_ebadf` to silently turn broken-pipe
  writes into `Ok(())`.
- **Fix**: *(Requires vetting per `AGENTS.md` Notes 3 & 4 for `moto-rt` and external Rust stdlib.)*
  Add `Error::BrokenPipe` / `E_BROKEN_PIPE` to `moto-rt/src/error.rs`; in `StdioPipe` writer paths
  and `ChildStdio::write`, map both `reader_closing()` and peer-handle loss (`E_BAD_HANDLE` on the
  remote pipe handle) to `E_BROKEN_PIPE` (also calling `close_reader()` on `ChildStdio` reader
  close) while keeping `E_BAD_HANDLE` exclusively for invalid/locally closed fds and
  `E_NOT_CONNECTED` for unconnected sockets. Map `BrokenPipe` in external Rust stdlib, add `systest`
  coverage, and re-enable `gix`'s `closed_stdout_reports_broken_pipe` and WASI's
  `p2_cli_stdout_epipe`.

#### RT-34. [MEDIUM] Terminal Input (`fd 3`) Ownership Across Child Spawns
- **Locations**: `src/sys/lib/rt.vdso/src/stdio.rs:48-71, 621-656, 1509-1554`;
  `src/sys/lib/rt.vdso/src/rt_process.rs:485-489` (`STDIO_NO_TERMINAL_ENV_KEY`);
  manual opt-outs at `src/bin/lorry/src/motor_child.rs:202`, `src/bin/rush/src/exec.rs:702-705`;
  `fd 3` consumers at `src/sys/tools/sysbox/src/commands/less.rs:67`,
  `src/bin/russhd/src/client/prompt.rs:75, 127`; `docs/tui.md:55-115`; `docs/helix.md:88`.
- **Mechanism**: `terminal_relay_source` (`stdio.rs:48-71`) checks only `!detached && !no_terminal`,
  parent terminal ownership, and `!child_stdin_is_terminal`, ignoring `stdout` and `stderr`. Any
  helper spawned with all three streams captured (`MakePipe`/`Null`/`File`) still receives a
  synthesized `fd 3` backed by a `relay_in` task that claims the parent's `SelfStdio` terminal
  reader (`stdio.relayed = true`, `stdio.rs:621-656`), starving the parent's own terminal reads for
  the helper's entire lifetime unless `MOTURUS_STDIO_NO_TERMINAL=true` is set.
- **Fix**: Decide between (a) automatically gating `fd 3` synthesis on
  `child_stdout_is_terminal || child_stderr_is_terminal` — which preserves `cmd | less`,
  `prog < file`, and `pw=$(askpass)` (where `stderr` stays terminal) while preventing 3-way captured
  helpers from stealing terminal input — or (b) keeping explicit `MOTURUS_STDIO_NO_TERMINAL=true`
  opt-outs in every terminal owner. Update `docs/tui.md` (and synced HTML) and
  `src/sys/tests/systest/src/stdio_terminal.rs` to match.

#### RT-35. [LOW] Link-Local IPv6 Interface Scope Lost in `dns-resolver` and `api_net` Addresses
- **Locations**: `src/sys/dns-resolver/src/config.rs:69-119`;
  `src/sys/dns-resolver/src/dns.rs:69-125`; `src/sys/lib/moto-sdk/src/sys_io/api_net.rs:437-447`;
  `src/sys/sys-io/src/runtime/net/config.rs:483-492`.
- **Mechanism**: `dns-resolver`'s `Config::nameservers` strips the owning device and deduplicates
  servers as bare `IpAddr`, `dns.rs` constructs `SocketAddr` with `scope_id = 0`, and
  `api_net::{put_socket_addr, get_socket_addr}` serializes only 16 IPv6 address bytes + 2 port bytes
  (discarding `SocketAddrV6::scope_id` even though `moto-rt/src/netc.rs:81-103` preserves
  `sin6_scope_id`). On a multi-NIC VM where DHCPv6 (or static config) advertises `fe80::53` on the
  second interface, `sys-io`'s unscoped `find_route` sends DNS queries out the first `fe80::/64`
  interface.
- **Fix**: *(Migrate `dns-resolver` inline `self_test`s in a preparatory patch first — **S-34**.)*
  Carry `SocketAddrV6::scope_id` across `api_net` (keeping `moto-sdk/README.md` in sync) and honor
  nonzero `scope_id` for link-local IPv6 routing/binding in `sys-io`, then preserve
  `(IpAddr, scope_id)` for link-local nameservers through `dns-resolver` deduplication, UDP queries,
  and TCP fallback.

#### RT-36. [MEDIUM] `moto-sdk` Nonblocking TCP `writable()` Resolves Prematurely During Connect
- **Locations**: `src/sys/lib/moto-sdk/src/io/net/tcp.rs:970-991, 1042-1059`;
  `src/sys/lib/moto-sdk/src/io/net/stream.rs:400-406, 598-603, 956-987`; compare
  `src/sys/lib/rt.vdso/src/net/rt_tcp.rs:171-181`.
- **Mechanism**: `TcpStream::connect_nonblocking_*` sets `FLAG_CONNECTING`, causing
  `StreamCore::can_write_now()` (`stream.rs:598-603`) to return `false`. `StreamWritable::poll`
  (`:959-964`, check at `:962`) tests `if !core.can_write_now() || core.have_write_buffer_space()`
  and returns `Poll::Ready(())` immediately while still connecting, so native `moto-sdk` callers
  wake immediately and hit `try_write -> Err(E_NOT_CONNECTED)`. In addition,
  `StreamCore::finish_tcp_connect_ok` (`:400-406`) clears `FLAG_CONNECTING` without calling
  `self.channel().wake_tx_wakers()`.
- **Fix**: Keep `StreamWritable::poll` pending (registered on `channel().add_tx_waker(...)` with a
  post-registration recheck) while `FLAG_CONNECTING` is set and the channel has not failed, and call
  `self.channel().wake_tx_wakers()` in `finish_tcp_connect_ok`.

#### RT-37. [MEDIUM] Late `RtUdpSocket` Poll Registration Misses Invalidation and `SO_ERROR`
- **Locations**: `src/sys/lib/moto-sdk/src/io/net/udp.rs:85-120, 540-544`;
  `src/sys/lib/rt.vdso/src/net/rt_udp.rs:83, 88-99, 139-151`.
- **Mechanism**: On `EvtUdpSocketInvalidated` or channel failure, `UdpSocket::close_inner(true)`
  clears `rx_queue`/`tx_queue` and signals current waiters once, storing only `closed: AtomicBool`
  with no latched error. A subsequent `RtUdpSocket::poll_add` / `poll_set` calls
  `maybe_raise_events` (`rt_udp.rs:88-98`), which checks only queue occupancy; a read-only poll
  therefore receives `0` events and blocks indefinitely while `getsockopt(SO_ERROR)` (`:83`) reports
  `E_OK`.
- **Fix**: Distinguish remote invalidation / channel failure from local `close()` on
  `moto_sdk::io::net::udp::UdpSocket` with a latched error code, surface `take_error()` via
  `RtUdpSocket::getsockopt(SO_ERROR)`, and replay terminal readiness/error events in
  `RtUdpSocket::maybe_raise_events` on late poll registration.

#### RT-38. [MEDIUM] Per-Page Lock in `StreamCore::stage_write` Interleaves Multi-Page Writes
- **Locations**: `src/sys/lib/moto-sdk/src/io/net/stream.rs:724-759`;
  `src/sys/lib/moto-sdk/src/io/net/vsock.rs:217-220`;
  `src/sys/lib/moto-sdk/src/io/net/tcp.rs:1104-1113`.
- **Mechanism**: `StreamCore::stage_write` acquires `self.write_admission.lock()` inside the
  `while written < total` per-page loop (`stream.rs:729-757`), paying `N` lock/unlock pairs for an
  `N`-page write and allowing concurrent callers sharing `&VsockStream`, `&TcpStream`, or `dup`'d
  stream FDs to interleave multi-page `try_write` calls page-by-page (changing pre-rewrite
  serialized `try_write` behavior).
- **Fix**: Hoist `let _admission = self.write_admission.lock();` outside the `while written < total`
  loop in `StreamCore::stage_write` so each `try_write` stages atomically under one lock hold.

#### RT-39. [MEDIUM] Eagerly Prune Cancelled `TcpListener::accept` Waiters on Idle Listeners
- **Locations**: `src/sys/lib/moto-sdk/src/io/net/tcp.rs:193-214, 394-415`.
- **Mechanism**: `TcpListener::accept` pushes a `oneshot::Sender` onto `AcceptDispatch::waiters`
  with no drop guard on cancellation, so repeatedly cancelling `accept()` futures (e.g., inside
  `tokio::select!` timeouts) on an idle listener accumulates dead waiter entries in
  `AcceptDispatch::waiters` until an incoming connection or channel failure drains them.
- **Fix**: Use an indexed waiter slot with a cancellation `Drop` guard (or compact dead waiters on
  cancellation) so dropped `TcpListener::accept` futures remove their entry from
  `AcceptDispatch::waiters` immediately.

#### RT-40. [MEDIUM-HIGH] Atomic Delivery vs. Receiver-Drop Agreement in `async_runtime::oneshot`
- **Locations**: `src/sys/lib/moto-sdk/src/async_runtime/oneshot.rs:56-71, 160-170`.
- **Mechanism**: `Sender::send` checks `state.load(Acquire) == CHANNEL_CLOSED` (`:57`), writes
  `data` (`:65`), and unconditionally stores `state.store(CHANNEL_FULL, Release)` (`:68`) returning
  `Ok(())`. If `Receiver::drop` executes `compare_exchange(CHANNEL_EMPTY, CHANNEL_CLOSED)`
  (`:163-168`) between `:57` and `:68`, `Sender::send` overwrites `CHANNEL_CLOSED` with
  `CHANNEL_FULL` and falsely returns `Ok(())` even though no receiver remains to observe `value`
  — causing callers that rely on `Err(returned)` for redelivery/rollback (such as
  `TcpListener::dispatch_accept` for error notifications or `NetPool` waiter handoff) to drop the
  event silently.
- **Fix**: Write `data` while `state == CHANNEL_EMPTY`, then transition via
  `compare_exchange(CHANNEL_EMPTY, CHANNEL_FULL, AcqRel, Acquire)`; if `Receiver::drop` already
  transitioned `state` to `CHANNEL_CLOSED`, reclaim `data` via `assume_init()` and return
  `Err(value)`.

#### RT-41. [MEDIUM] Queue Nonblocking TCP Connect Requests When Ordinary Staging Fills
- **Locations**: `src/sys/lib/moto-sdk/src/io/net/tcp.rs:970-991`;
  `src/sys/lib/moto-sdk/src/io/net/channel.rs:35, 591-600, 1490-1496, 1718-1741`.
- **Mechanism**: `TcpStream::connect_nonblocking_inner` calls `NetChannel::post_rpc`, which routes
  through `stage_msg` (`push_ordinary`, capped at `ORDINARY_TX_CAP = 64`). When ordinary TX staging
  is full, a nonblocking connect fails synchronously with `Err(E_NOT_READY)` (`EAGAIN` on `connect`)
  instead of queuing the open request and returning an in-progress connecting stream (even though
  `ControlTxRing` reserves `MAX_OPEN_RPCS = 16` extra slots up to `CONTROL_TX_CAP = 84`).
- **Fix**: Allow nonblocking `TcpStreamConnect` (which holds one of the 4 subchannel reservations)
  to stage into reserved per-slot/open-RPC control capacity so nonblocking `connect` starts cleanly
  without spurious `NotReady` failures.

#### RT-42. [LOW] Count Client UDP RX Drops & Align UDP TX Queue Limits With Subchannel Budget
- **Locations**: `src/sys/lib/moto-sdk/src/io/net/udp.rs:542-544`;
  `src/sys/lib/moto-sdk/src/io_internal/udp_queues.rs:15, 41-42, 288-303`.
- **Mechanism**: `UdpSocket::process_incoming_msg` discards the drop indicator returned by
  `UdpDefragmentingQueue::push_back` when client RX buffering hits `UDP_QUEUE_MAX_BYTES`
  (`256 KiB`), leaving client-side UDP RX overflow invisible, while `UdpFragmentingQueue::new_tx`
  permits `256 KiB` of queued user heap fragments per socket — 4× the socket's 16-page (`64 KiB`)
  subchannel page budget.
- **Fix**: Count client-side UDP RX queue-overflow drops (exposing them for diagnostics/tests) and
  bound per-socket UDP TX staging relative to the subchannel's `IoPage` budget.

#### RT-43. [LOW] Expose Bound Local Address During In-Progress Nonblocking TCP Connect
- **Locations**: `src/sys/lib/moto-sdk/src/io/net/tcp.rs:946, 1050, 1185-1187`;
  `src/sys/lib/rt.vdso/src/net/rt_net.rs:348-369` (`:352-356`);
  `src/sys/sys-io/src/runtime/net/socket/tcp.rs:753-785` (`:780`), `1479-1575`.
- **Mechanism**: `TcpStream::socket_addr` returns `None` (`getsockname` -> `E_INVALID_ARGUMENT`)
  while a nonblocking TCP connect is in progress because `sys-io` only reports `local_addr` in
  `on_socket_connected` after the 3-way handshake completes, even though `MotoSocket::tcp_connect`
  allocates the local address and ephemeral port synchronously when sending `SYN`.
- **Fix**: Either allocate/acknowledge the bound `(local_ip, local_port)` on connect initiation (or
  resolve it lazily on `socket_addr()` query, matching `7656513dd` for UDP) so `local_addr()` /
  `getsockname()` succeeds while `SYN-SENT`.

#### RT-44. [LOW] Expose Configurable TCP Keepalive Socket Options
- **Locations**: `src/sys/sys-io/src/runtime/net/socket/tcp.rs:761-763`;
  `src/sys/sys-io/src/runtime/net/tcp_listener.rs:170-171`; `src/sys/lib/rt.vdso/src/net/rt_tcp.rs`;
  `docs/networking.md:225`.
- **Mechanism**: `sys-io` hardcodes TCP keepalive to a 20 s interval and 300 s idle/timeout on all
  streams and accepted sockets, with no `SO_KEEPALIVE` / `TCP_KEEPIDLE` / `TCP_KEEPINTVL` /
  `TCP_KEEPCNT` configuration through `api_net`, `rt.vdso`, or `mlibc`/Rust `std`.
- **Fix**: Expose configurable keepalive enable/interval/timeout socket options across `api_net`,
  `moto-sdk`, and `rt.vdso` (vetting any `moto-rt` / external `std` / `mlibc` touch per `AGENTS.md`
  Notes 3 & 4) and update `docs/networking.md` + `networking.html`.

#### RT-45. [MEDIUM-HIGH] Handle Empty & Multi-Address `ToSocketAddrs` in Motor OS `std::net`
- **Locations**: External Motor OS Rust stdlib fork
  (`library/std/src/sys/net/connection/motor.rs:30, 185, 245, 389`); `docs/networking.md:282-283`.
- **Mechanism**: In the external Motor OS Rust `std` port, `TcpStream::connect`,
  `TcpListener::bind`, `UdpSocket::bind`, and `UdpSocket::connect` call
  `addr.to_socket_addrs()?.next().unwrap()`, panicking if a custom `ToSocketAddrs` implementation
  yields an empty iterator and failing on the first unreachable address (e.g., broken IPv6 path on
  dual-stack hosts) instead of iterating through remaining resolved `SocketAddr`s like `each_addr`
  in upstream Rust `std`.
- **Fix**: *(Requires vetting and explicit external-repo coordination per `AGENTS.md` Note 3.)*
  Replace `.next().unwrap()` in `library/std/src/sys/net/connection/motor.rs` with `each_addr`
  iteration returning `ErrorKind::InvalidInput` on empty address iterators and trying subsequent
  resolved addresses on failure, add `systest` coverage with empty and multi-address
  `ToSocketAddrs`, and update `docs/networking.md` + `networking.html`.

#### RT-46. [LOW] Define and Document Socket Inheritance Policy Across Child `stdio` Spawns
- **Locations**: `src/sys/lib/rt.vdso/src/stdio.rs:1244-1261, 1286-1334`; `docs/networking.md`;
  `img_files/motor-toolchain/user/lib/www/networking.html`.
- **Mechanism**: `prepare_stdio_value` and `prepare_inherited_stdio` reject
  `PosixKind::{TcpStream, TcpListener, UdpSocket}` descriptors as child stdin/stdout/stderr with
  `E_NOT_IMPLEMENTED`, while `docs/networking.md` does not state whether socket-backed child stdio
  is intentionally unsupported or planned via parent relays.
- **Fix**: Decide whether child stdio socket inheritance should remain explicitly unsupported
  (inetd-style patterns out of scope) or be bridged via `rt.vdso` parent relays, and document the
  contract in `docs/networking.md` and `networking.html`.

#### RT-47. [MEDIUM-HIGH] `AcceptPump` 1,023-RPC Storm & Late-Poll Hang on Device Removal
- **Locations**: `src/sys/lib/moto-sdk/src/io/net/tcp.rs:176-187, 248-278`;
  `src/sys/lib/rt.vdso/src/net/rt_tcp.rs:284-291, 385, 399-403, 422-436`;
  `src/sys/lib/rt.vdso/src/net/accept_pump.rs:158-174`;
  `src/sys/sys-io/src/runtime/net/tcp_listener.rs:332-364, 384-388, 839-849`.
- **Mechanism**: When an `IpDevice` (e.g., WireGuard) is removed while a nonblocking `RtTcpListener`
  (`backlog = 1024`) is bound to that device's IP, `sys-io` deletes `listener_id` and fails the
  standing `TcpListenerAccept` RPC with `E_NOT_CONNECTED`. `TcpListener::on_accept_response`
  (`moto-sdk/src/io/net/tcp.rs:178-186`) pushes `Err(E_NOT_CONNECTED)` to `dispatch.ready` and
  raises `READABLE | ERROR` without latching `self.error`, causing `ListenerEvents` to poke
  `AcceptPump`, which sees `requests == 0 && ready < 1024` and immediately loops through **1,023
  back-to-back failing `TcpListenerAccept` RPCs** (`E_INVALID_DATA`) against `sys-io`. Separately,
  after `on_channel_failed()` clears `dispatch.ready`, late `RtTcpListener::poll_add` / `poll_set`
  (`rt_tcp.rs:422-436`, calling `maybe_raise_events` at `:399-403`) raises no events and hangs
  forever while `getsockopt(SO_ERROR)` (`:385`) hardcodes `E_OK`.
- **Fix**: Latch terminal listener errors (`E_NOT_CONNECTED` / `E_INVALID_DATA` / `E_NOT_FOUND`) in
  `TcpListener::on_accept_response`, stop `AcceptPump::run` once a terminal error is latched, wire
  `RtTcpListener::getsockopt(SO_ERROR)` to `take_error()`, and replay terminal readiness/error
  events on late `RtTcpListener` poll registrations.

#### RT-48. [LOW] `RtTcpListener::setsockopt(SO_NONBLOCKING)` Overwrites `listen(max_backlog)`
- **Locations**: `src/sys/lib/rt.vdso/src/net/rt_tcp.rs:336-356`;
  `src/sys/lib/rt.vdso/src/net/accept_pump.rs:132-135`.
- **Mechanism**: `RtTcpListener::setsockopt(SO_NONBLOCKING)` unconditionally calls
  `self.pump.set_backlog(DEFAULT_ACCEPT_BACKLOG)` (`1024`) on every `false -> true` transition,
  clobbering any explicit `max_backlog` previously configured via `listen(fd, max_backlog)` and
  leaving `AcceptPump` running at `1024` if toggled back to blocking.
- **Fix**: Only initialize `DEFAULT_ACCEPT_BACKLOG` when `AcceptPump::backlog` has not yet been set
  by `listen()` (e.g., `compare_exchange(0, DEFAULT_ACCEPT_BACKLOG)`), and pause/gate prefetching
  cleanly when nonblocking mode is cleared if desired.

#### RT-49. [MEDIUM] Repeated `TcpListener::close_async` Returns Before Port Release
- **Locations**: `src/sys/lib/moto-sdk/src/io/net/tcp.rs:246-281` (`:251`), `303-313` (`:304-310`).
- **Mechanism**: `TcpListener::close_local_state` (`tcp.rs:246-281`) flips `self.closed` via
  `swap(true)` (`:251`) and returns `Some(reservation)` only once (follow-up to **RT-12**). If a
  first `close_async()` future starts `start_teardown_rpc(reservation, req)` (`:310`) and is
  cancelled while `TcpListenerDrop` is still in flight — or if a second caller invokes
  `close_async()` concurrently — the second `close_async()` sees `None` at `:304` and returns
  immediately before `sys-io` acknowledges port release, allowing immediate re-bind to race with
  `EADDRINUSE`.
- **Fix**: Share the outstanding teardown completion across `close_async()` callers (e.g., record
  a shared close-done signal/waiter list resolved when `TcpListenerDrop` finishes or the channel
  fails) so repeated and concurrent `close_async()` calls wait for port release, and add a
  regression test in `moto-sdk/tests/net_channel.rs` cancelling and re-awaiting `close_async()`.

#### RT-50. [MEDIUM] Contended `StdioPipe` `peer_bytes_written` Can Report Zero Progress
- **Locations**: `src/sys/lib/moto-sdk/src/ipc/stdio_pipe.rs:571-588`;
  `src/sys/lib/moto-sdk/tests/ipc_stdio_pipe_model.rs:305-328` (`:326`).
- **Mechanism**: `Counters::peer_bytes_written` (`stdio_pipe.rs:571-588`, added in **RT-5**)
  returns `0` after 5 consecutive drain/refill races (`attempt == 4` at `:578-580`), conflating
  transient contention on a healthy active pipe with zero progress or corrupt counters (`:582-584`)
  and contradicting the monotonic progress invariant asserted in
  `moto-sdk/tests/ipc_stdio_pipe_model.rs:326`.
- **Fix**: Distinguish live advancing contention from corrupt counters in
  `Counters::peer_bytes_written` (rather than returning `0` after 5 torn samples on an active pipe)
  and add deterministic contention coverage.

---

### 1.4 Shell, SSH, Sysbox & Userland Tools

#### U-1. [MEDIUM-HIGH] SSH Session Child and Descendant Lifetime
- **Locations**: `src/bin/russhd/src/main.rs:270-278, 514-534, 640-650, 672-682, 851-862`;
  `src/bin/russhd/src/local_session.rs:9-20, 312-479`; kernel descendant cleanup reference at
  `src/sys/kernel/src/uspace/process.rs:1022-1037` (`job_fn_parent_dropped`).
- **Mechanism**: `local_session::spawn` moves the spawned `Child` into a detached `tokio::spawn`
  wait task (`local_session.rs:447-474`) and returns only `StdinTx`. On `channel_close` or TCP
  disconnect, `release_channel()` / `ConnectionHandler::drop` drops `self.stdin_tx` and clears
  `self.active_channel`, closing only the child's stdin pipe. A compute-only command (or any process
  ignoring stdin EOF) and its descendants continue indefinitely, and a single SSH connection can
  open/close session channels repeatedly to spawn unbounded orphaned children. On Motor OS, killing
  and reaping a non-System parent automatically terminates non-detached descendants via
  `job_fn_parent_dropped` while letting explicitly detached daemons (`rmux`, `wg-tool`) survive.
- **Fix**: Return a session handle (or cancellation token) alongside `StdinTx` owned by
  `ConnectionHandler`, signaled on `release_channel()` / `Drop` (distinct from `channel_eof`, which
  closes stdin only). Define separate policies for PTY (`pty.is_some()`, killing/reaping `child`
  after optional short EOF grace; on Unix using `setsid`/pgid `SIGHUP`/`SIGKILL`) and non-PTY `exec`
  sessions (bounded grace or immediate termination on `channel_close`/disconnect so closed channels
  cannot accumulate unbounded background children), and add deterministic `russhd` tests.

#### U-2. [LOW] Rush `unset MOTOR_OS_CAPS` In-Process Recovery
- **Locations**: `src/bin/rush/src/exec.rs:505-555, 592-597, 1365-1382, 1724-1729, 1864-1866`;
  `src/bin/rush/src/jobs.rs:90-94`; `src/bin/rush/src/sys/motor.rs:53`;
  `src/bin/rush/tests/motor_caps.rs:255`; `docs/caps.md:332-343`.
- **Mechanism**: `refuse_inproc_caps` (`exec.rs:542-555`) checks `has_explicit_env("MOTOR_OS_CAPS",
  assigns)`, which returns `true` for both command-prefix assignments and exported `MOTOR_OS_CAPS`.
  Because `launches_child` returns `false` for builtins, after `export MOTOR_OS_CAPS=0x44` every
  in-process builtin — including `unset MOTOR_OS_CAPS` and `exit` — fails with status `126`,
  leaving no in-process way to undo the export (whereas child shells launched with
  `MOTOR_OS_CAPS=... sh` already have `rt.vdso` consume the env var at spawn and cannot widen
  their immutable mask).
- **Fix**: Decide whether to retain the strict fail-closed contract in [Capabilities](../caps.md) or
  allow bare `unset MOTOR_OS_CAPS` (and optionally `exit`) only when `MOTOR_OS_CAPS` is exported and
  **not** supplied as a command-prefix assignment (no prefix, no redirections), continuing to refuse
  `MOTOR_OS_CAPS=... unset ...` and all other masked in-process builtins/compounds. Update
  `docs/caps.md`, synced HTML, and `rush/tests/motor_caps.rs:255` together.

#### U-3. [MEDIUM-HIGH] Private Staging for `sed -i`
- **Locations**: External `moturus/sed` fork (unpacked binary at
  `build/assembly/images/sed/user/bin/dev/sed`); in-repo OS primitives at
  `src/sys/lib/moto-rt/src/fs.rs:51-64, 172-182` (no mode on `open`),
  `src/sys/lib/moto-sdk/src/sys_io/api_fs.rs:30, 350-366`,
  `src/sys/lib/moto-sdk/src/io/fs.rs:370-385`, `src/sys/sys-io/src/runtime/fs.rs:695-696, 963`
  (`CMD_CREATE_WITH_PERMISSIONS`); tests/docs at
  `src/sys/tests/toolchain/tests/utilities.rs:44-84`, `docs/fs-permissions.md:387-390`.
- **Mechanism**: Files created via standard `std::fs` / `tempfile` on Motor OS receive default role
  permissions (`r--` for lower roles). If `moturus/sed` creates its `-i` staging file (or `.bak`
  file) via `std::fs` in a directory traversable by a lower role (`/none/tmp`, custom `TMPDIR`, or
  `/system/tmp`), a lower-role process can read private (`rwxrw----` / `rw-------`) file contents
  during editing even if `sed` narrows permissions afterward (TOCTOU window). `utilities.rs:44-84`
  currently verifies only final permission preservation, not staging/backup privacy.
- **Fix**: In external `moturus/sed` *(flag external-repo change per `AGENTS.md`)*, either (1)
  create staging and `.bak` files atomically with creator-private permissions (bounded by the
  original file's permissions) via `FsClient::create_entry_with_permissions` (or a vetted
  `moto-rt::fs` open-with-mode primitive), or (2) use bounded memory staging with a defined
  write-back failure recovery policy (no target truncation before transform completes, fallback to
  private staging above the memory bound). Add a `utilities.rs` test checking staging/`.bak`
  privacy.

#### U-4. [LOW] QuickJS REPL Multiline Paste Queuing
- **Locations**: External upstream QuickJS-NG `v0.18.0` (`repl.js` -> `gen/repl.c`) patched by
  `patches/quickjs-0.18.0-motor.patch` in external `moturus/motor-os-toolchain`; in-repo build/docs
  and tests at `src/build-scripts/external-test-inputs.sh:64-67, 84-121`,
  `docs/quickjs.md:33-34, 83-85, 94-110`, `img_files/motor-toolchain/user/lib/www/quickjs.html`,
  `src/sys/tests/toolchain/tests/quickjs.rs:116-135`.
- **Mechanism**: Upstream QuickJS-NG's `repl.js` drains all bytes from a single stdin read inside
  one `handle_byte` loop; when a newline triggers evaluation, trailing lines already in the same
  read buffer are appended to the active line instead of waiting for the next prompt (identical to
  Linux; `docs/quickjs.md:33-34` documents script files and `qjs -e` as workarounds, and
  `quickjs.rs:116-135` tests only single-line REPL input).
- **Fix**: In external `motor-os-toolchain`'s `patches/quickjs-0.18.0-motor.patch`, queue unread
  bytes in `repl.js` once a complete line enters evaluation and resume draining on the next prompt,
  regenerate `gen/repl.c` with host `qjsc`, add a single-write multiline-paste test in
  `toolchain/tests/quickjs.rs`, and update `docs/quickjs.md` + `quickjs.html`.

#### U-5. [MEDIUM] Gears Session Locking
- **Locations**: External standalone `moturus/gears` repository (not bundled in Motor OS); in-repo
  references at `docs/tui.md:301, 337`, `img_files/motor-toolchain/user/lib/www/{devtools.html:484,
  index.html:334, rust.html:460}`; in-repo Motor OS lock primitive at
  `src/sys/lib/moto-rt/src/fs.rs:73-77, 192-202` and `src/sys/sys-io/src/runtime/fs.rs:715, 764-846`
  (`on_cmd_file_lock`).
- **Mechanism**: Cannot inspect `moturus/gears` directly inside this workspace. A create-then-write
  `.jsonl.lock` PID file has an inherent race window between creating the file and publishing the
  owner PID, plus unlink races across owners. Motor OS's `sys-io` already provides advisory
  exclusive file locks (`File::try_lock`/`lock` via `moto_rt::fs::file_lock`) bound to the open
  file description and automatically released on process exit/crash (matching `gix`'s permanent
  `.git/gix-operation-lock`, `docs/gix.md:534`).
- **Fix**: Inspect the external `moturus/gears` checkout first. If it still uses a PID file, switch
  to opening a stable-path lock file (`create(true)`), holding an exclusive advisory file lock
  (`File::try_lock`/`lock`) for the session lifetime without unlinking it (writing diagnostic owner
  info only while holding the lock), and cover lock contention and crash recovery in `gears` tests.

#### U-6. [MEDIUM] Sysbox Broken-Pipe Handling (`sort`, `uniq`, `cut`, `tr`, `echo`)
- **Locations**: Missing `BrokenPipe` handling at
  `src/sys/tools/sysbox/src/commands/{sort.rs:250-256, uniq.rs:93-98, 171, cut.rs:12-15, 227-230,
  242-245, 284-286, tr.rs:140-147, echo.rs:133-139}`; existing `BrokenPipe`-quiet handlers at
  `head.rs:464-474` (shared by `tail.rs:12-16, 64, 104`) and `diff.rs:95-101`.
- **Mechanism**: While `head`, `tail`, and `diff` suppress stderr diagnostics on
  `ErrorKind::BrokenPipe`, `sort`, `uniq`, `cut`, `tr`, and `echo` print ordinary write-error
  messages when a downstream pipeline reader exits early (and `cut` also prints `Try 'cut --help'`).
  On Motor OS, pipe reader closure will produce `ErrorKind::BrokenPipe` once **RT-33** lands.
- **Fix**: Extract a shared write-error helper in `src/sys/tools/sysbox/src/commands/` (e.g.,
  `exit_write_error(cmd, err, is_stdout, exit_code)`) that exits quietly on stdout `BrokenPipe`
  while continuing to report errors on explicit output files (`sort -o`, `uniq IN OUT`), migrate
  `head`, `tail`, `diff`, `sort`, `uniq`, `cut`, `tr`, and `echo` to it, and add closed-stdout pipe
  tests in `sysbox/tests/` (gating Motor OS assertions on **RT-33**).

#### U-7. [LOW] `xargs` EOF Quoting and `-I` Scope
- **Locations**: `src/sys/tools/sysbox/src/commands/xargs_tokens.rs:83-92`;
  `src/sys/tools/sysbox/src/commands/xargs.rs:234-258` (line `235`);
  `src/sys/tools/sysbox/tests/utilities/xargs.rs:261-269`; `docs/tools.md:274-287`.
- **Mechanism**: (1) In `xargs_tokens.rs:83-92`, EOF checks `quote.filter(|_| !value.is_empty())`
  (accepting an unterminated empty quote `'`/`"` at EOF without trailing `\n`) and
  `if active && (!value.is_empty() || delimiter.is_some())` (dropping an empty quoted argument
  `''`/`""` at EOF without trailing `\n`, unlike `''\n`). Empirically, GNU findutils 4.9.0 has this
  exact EOF quirk. (2) `-I` command-name scope at `xargs.rs:235` (`let literal = index == 0 ||
  (default && index == 1);`) **already matches** POSIX `xargs` and GNU findutils 4.9.0 (neither
  substitutes `-I` into `argv[0]`).
- **Fix**: Decide whether to prefer strict consistency with newline-terminated input over GNU
  findutils's EOF quirk: if strict, drop `.filter(|_| !value.is_empty())` at `xargs_tokens.rs:83`
  and emit `if active` at `:90` (with unit tests in `utilities/xargs.rs` for `''`, `""`, `'`, `"`,
  and `a ''` at EOF). Keep `xargs.rs:235` unchanged (do not substitute `-I` in `argv[0]`) and add a
  test verifying `xargs -I{} {} arg` keeps `{}` literal as the command name.

#### U-8. [LOW] Sysbox `sort -hf`, `tr` Class-Length, and `cut` Newline Buffering
- **Locations**: `src/sys/tools/sysbox/src/commands/sort_numeric.rs:64-83`,
  `sort_keys.rs:14-16`, `tests/commands/sysbox_sort.rs:157-158`, `docs/tools.md:239-250`;
  `src/sys/tools/sysbox/src/commands/tr.rs:74-83`, `tr_sets.rs:2-5, 73-74`;
  `src/sys/tools/sysbox/src/commands/cut.rs:212-233`, `tests/utilities/cut.rs:65-75`.
- **Mechanism**: (1) `sort -hf` folds `suffix.to_ascii_uppercase()` (`sort_numeric.rs:71-79`),
  which **already matches** GNU coreutils 9.4 (`LC_ALL=C sort -hf` yields `999, 1K, 1m, 2M`); only
  `docs/tools.md` omits `-hf`. (2) `tr_sets::Array` stores `classes: Vec<(usize, String)>` without
  expanded class length, so `tr.rs:75` hardcodes `offset + 26 == second.bytes.len()`, misclassifying
  non-26-byte classes such as `[:digit:]` (10 bytes) followed by 16 literal bytes. (3)
  `cut.rs:212-233` calls `input.read_to_end(&mut bytes)` whenever `self.fields && delimiter ==
  b'\n'`, buffering entire files or infinite streams in RAM.
- **Fix**: Split into small patches: (1) document `-hf` suffix folding in `docs/tools.md`; (2)
  store `(offset, len, name)` in `tr_sets::Array::classes` and replace `offset + 26` in `tr.rs:75`
  with `span.offset + span.len` + regression test; (3) stream `read_until(b'\n', &mut line)` field
  by field in `cut.rs:212-233` (O(single line) memory) with tests covering `-d $'\n'`, `-s`,
  `--complement`, undelimited single-line input, and trailing newlines.

#### U-9. [MEDIUM] `gix` Large Git Object Streaming and Delta Memory Bounds
- **Locations**: External `moturus/gix` (`src/build-scripts/external-sources.sh:24`) and
  `moturus/gitoxide` (`gix-pack 0.73.0` on branch `gix-moturus-cli`, pinned in
  `src/bin/lorry/Cargo.lock:852-870`); in-repo docs/tests at `docs/gix.md:575-599, 609-640`,
  `src/tests/cross-test.sh:4138-4570`.
- **Mechanism**: `gix` buffers full Git objects and delta resolution chains in memory during pack
  indexing, checkout, staging, diffing, and push pack generation. While checkouts and outgoing push
  packs enforce 128 MiB caps (`docs/gix.md:577-599`), incoming pack indexing and deep/large delta
  chains can exhaust RAM on memory-constrained Motor OS VMs (e.g., 256 MiB guests).
- **Fix**: In external `moturus/gix` and `moturus/gitoxide` *(flag external-repo changes per
  `AGENTS.md`)*, enforce explicit object/delta memory ceilings so oversized packs fail cleanly
  rather than triggering OOM, and decide between streaming large delta bases via temporary files in
  `gix-pack` vs. a simpler documented hard object-size cap. Keep `moturus/gix` and
  `src/bin/lorry/Cargo.lock` aligned, run the fork's `gix-pack` tests, and update `docs/gix.md` +
  `img_files/motor-toolchain/user/lib/www/gix.html`.

#### U-10. [LOW] `gix rebase REV`
- **Locations**: External `moturus/gix` (`src/build-scripts/external-sources.sh:24`); in-repo docs
  at `docs/gix.md:83, 90, 394, 552`, `img_files/motor-toolchain/user/lib/www/gix.html`.
- **Mechanism**: `gix` already implements the rebase engine, conflict markers, `gix recover`
  journal, and `gix rebase --continue|--skip|--abort` (`docs/gix.md:392-445`), but only starts a
  rebase from `gix pull --rebase`, offering no standalone `gix rebase <REV>` command for local
  branches.
- **Fix**: In external `moturus/gix`, expose `gix rebase <REV>` reusing the existing plain rebase
  state machine, patch-id skipping, conflict pause, and recovery journal (rejecting dirty worktrees
  or in-progress merge/rebase), add native `gix` tests (run via `src/tests/full-native-test.sh`),
  and update `docs/gix.md` + `gix.html`.

#### U-11. [LOW] `gix push` Refspecs, Defaults, Deletion, and `--set-upstream`
- **Locations**: External `moturus/gix` (`src/build-scripts/external-sources.sh:24`); in-repo
  docs/tests at `docs/gix.md:85, 447-481`, `img_files/motor-toolchain/user/lib/www/gix.html`,
  `src/tests/cross-test.sh:4504-4556` (`verify_https_push`).
- **Mechanism**: `gix push` currently requires an explicit remote and exactly one full
  `SOURCE:DESTINATION` refspec; bare `gix push`, default remote/branch resolution, shorthand branch
  refspecs, multiple refspecs, ref deletion (`:dst`/`--delete`), and `-u`/`--set-upstream` are
  unimplemented.
- **Fix**: In external `moturus/gix`, implement incrementally: (1) default remote/branch resolution
  (`branch.<name>.{remote,merge}` or `origin` + simple semantics) and shorthand refspecs; (2)
  multiple refspecs + ref deletion (`:dst`/`--delete`, preserving `--force-with-lease`); and (3)
  `-u`/`--set-upstream` via the existing config-preserving writer. Extend `gix` tests and
  `cross-test.sh:4504-4556`, and update `docs/gix.md` + `gix.html`.

---

## 2. Material Performance & Boot-Latency Issues

### 2.1 Boot-Time, Process-Spawn & Core Services

#### P-1. [MEDIUM-HIGH] 64 Serialized 4 KiB VirtIO Reads at Boot for `BlockCache::pinned_blocks`
- **Locations**: `src/sys/lib/moto-sdk/src/async_fs/block_cache.rs:634-648`.
- **Bottleneck**: Before `sys-io` starts `sys-init`, every `MotorFs` mount issues 64 sequential
  single-block VirtIO reads (64 queue kicks/VM exits/IRQs) and pins 256 KiB of RAM in
  `pinned_blocks`, even though clean boots inspect only 1 block (`txn_log_start`) and
  `pinned_blocks` is never read again after `open()`.
- **Fix**: Delete `pinned_blocks` (**S-19**), reading `txn_log_start` once and batch-reading replay
  blocks only when the journal is dirty.

#### P-2. [MEDIUM] 8× Full 64-Page `FsClient` Setups at Boot in `strobe::io_thread`
- **Locations**: `src/sys/strobe/src/io_thread.rs:46-105`.
- **Bottleneck**: `strobe` constructs and tears down two `LocalRuntime` + 64-page `io_channel`
  instances per initial log file (8× at boot).
- **Fix**: Keep one persistent `(LocalRuntime, FsClient)` across `strobe::io_thread`'s lifetime.

#### P-3. [LOW] Unused `Stdio::piped()` Shared-Memory Allocations per Daemon in `sys-init`
- **Locations**: `src/sys/sys-init/src/main.rs:174-183`.
- **Bottleneck**: `sys-init::spawn_service` allocates 3 shared-memory `Stdio::piped()` pairs per
  service and immediately drops `_child`, wasting boot allocations and leaving daemons with broken
  `E_BAD_HANDLE` pipes.
- **Fix**: Spawn headless background services with `Stdio::null()`.

#### P-4. [MEDIUM-HIGH] 6–7 Sequential FS RPCs per `Command::spawn` in `rt.vdso`
- **Locations**: `src/sys/lib/rt.vdso/src/rt_process.rs:433, 586-610`;
  `src/sys/sys-io/src/runtime/fs/spawn.rs`.
- **Bottleneck**: Every `Command::spawn` executes `stat` -> (`$PATH` `stat`) -> `open` -> `metadata`
  -> 4-byte `read` (magic check) -> duplicate `metadata` -> `CMD_SPAWN` across IPC.
- **Fix**: Pass the resolved path (or `entry_id` from a single `stat`) directly to `CMD_SPAWN`,
  returning a distinct shebang response for `#!` scripts so native ELF spawns take 1–2 RPCs
  (paired with **S-18** for `rt.vdso` template caching).

#### P-5. [MEDIUM] Per-Lookup `moto_dns::Client` IPC Connection Setup/Teardown in `rt.vdso`
- **Locations**: `src/sys/lib/rt.vdso/src/net/rt_net.rs:102`.
- **Bottleneck**: `rt_net::dns_lookup` connects and tears down a fresh `moto_dns::Client` IPC
  channel on every `ToSocketAddrs` / `getaddrinfo` lookup.
- **Fix**: Reuse a persistent process-wide `moto_dns::Client` connection (reconnecting on channel
  disconnect).

#### P-6. [MEDIUM] `dns-resolver` Per-Query Disk Re-Read & TOML Re-Parse of Config/`hosts`
- **Locations**: `src/sys/dns-resolver/src/{bridge.rs:18-33, 56-71, config.rs:123-155}`.
- **Bottleneck**: Every incoming DNS query re-reads and re-parses `hosts`, `sys-net.toml`, and
  `dhcp.toml` from disk.
- **Fix**: Cache parsed resolver configuration and `hosts` entries in memory, refreshing `dhcp.toml`
  only on mtime or TTL expiry.

#### P-7. [MEDIUM] Sequential `A` Then `AAAA` Upstream UDP Queries in `dns-resolver`
- **Locations**: `src/sys/dns-resolver/src/dns.rs:69`.
- **Bottleneck**: `dns-resolver` awaits upstream `A` and `AAAA` UDP queries sequentially, doubling
  WAN DNS lookup latency.
- **Fix**: Send and await `A` and `AAAA` queries concurrently on a single UDP socket.

#### P-30. [MEDIUM] Boot Timestamps From `kloader` Entry
- **Locations**: `src/boot/x64.kloader/src/main.rs:36-49`;
  `src/boot/x64.kloader/src/loader.rs:27-33, 89-95`; `src/sys/kernel/src/init.rs:173-179, 409-415`;
  `src/sys/kernel/src/arch/x64/time.rs:252-255`; `src/sys/kernel/src/xray/logger.rs:42, 81`;
  `src/sys/kernel/src/mm/virt.rs:945`; `src/sys/sys-tty/src/main.rs:114`;
  `src/sys/lib/moto-rt/src/time.rs:138`; `docs/plans/boot-time.md:8-12`.
- **Mechanism**: `x64.kloader` already captures `rdtsc()` at `bsp_start` entry and passes it to the
  kernel in `KernelBootupInfo.start_tsc`, but the kernel ignores it and hardcodes
  `time::system_start_time()` to `Instant::from_u64(0)` (`time.rs:252-255`). Because the VMM
  initializes the guest TSC at vCPU creation — potentially seconds before any guest instruction
  runs while syncing a freshly copied qcow2 image — all boot timestamps (`kernel up`, `most
  services up`, kernel log prefixes, `since_system_start()`) include pre-guest VMM time.
- **Fix**: Store `boot_info.start_tsc` in `arch::x64::time` before `populate_kernel_static_page`
  (`mm/virt.rs:945`), verify CPU accounting in `xray/stats.rs` and `sysbox` `top`/`uptime` against a
  non-zero `system_start_time()` (guarding `now >= start_tsc`), expose `start_tsc` consistently for
  boot logs and `KernelStaticPage.system_start_time_tsc`, and add a kernel self-test verifying
  `system_start_time()` matches `boot_info.start_tsc`.

#### P-31. [MEDIUM] Debug Installation Overlay Mode Walk and File-Logging Append Cost
- **Locations**: External `motor-os-toolchain` (`lib/toolchain-native-install.sh:62-80`); in-repo
  file-logging pipeline at `src/sys/sys-tty/src/main.rs:190-231`,
  `src/sys/sys-tty/src/forwarder.rs:258-279`, `src/sys/strobe/src/logging.rs:199-243`,
  `src/sys/strobe/src/io_thread.rs:167-169, 334-368, 476-480`,
  `src/sys/kernel/src/xray/logger.rs:36-65`.
- **Mechanism**: (1) External `toolchain-native-install.sh` runs `find "$destination" -type d |
  xargs chmod` and `find "$destination" -type f` *inside* `for overlay`, walking and `chmod`ing
  merged trees such as `/user/lib/rust` (populated by both `rustc` and `rust-analyzer` overlays)
  multiple times. (2) In `KernelLogMode::Strobe`, `strobe::io_thread::process_raw_log_record` calls
  `self.submit(record.data, true)` (`flush = true`, `io_thread.rs:361`), forcing `File::write` +
  `File::flush()` (`CMD_FLUSH` global filesystem flush in `sys-io`) on every raw kernel log batch
  — unlike ordinary log entries, which flush only on `WARN`/`ERROR` (`io_thread.rs:167-169`) —
  with no counter or test budget detecting chatty per-operation kernel logging.
- **Fix**: (1) In external `motor-os-toolchain` *(flag external-repo change)*, move the
  `find`/`chmod` pass outside `for overlay` so modes are applied once per unique merged destination
  tree. (2) In `strobe::io_thread`, coalesce/defer `flush()` for routine info/debug raw kernel
  log batches (flushing immediately on `WARN`/`ERROR` or timer), and expose/assert a kernel-log
  record/batch counter in tests to catch per-operation kernel-logging regressions.

#### P-49. [MEDIUM] Evaluate `dns-resolver` Concurrency Beyond Four Synchronous Workers
- **Locations**: `src/sys/dns-resolver/src/main.rs:17-19, 134-169`;
  `src/sys/dns-resolver/src/dns.rs:10-11, 29-39`.
- **Bottleneck**: `dns-resolver` runs `WORKER_COUNT = 4` synchronous worker threads, each blocking
  across sequential `A` and `AAAA` upstream UDP/TCP queries with 1 s timeouts and retries (**P-7**),
  so 4 slow or unresponsive external lookups stall all IPC DNS resolution system-wide for seconds.
- **Fix**: Pair with **P-6** and **P-7**: benchmark concurrent DNS load and either move upstream
  queries onto an async multiplex loop (bounded in-flight upstream sockets) or size worker/timeout
  budgets so slow upstream queries cannot starve local/`hosts` or cached lookups.

### 2.2 Userspace Allocator, vDSO, Async Runtime & Stdio

#### P-8. [MEDIUM] Userspace Double-Zeroing of Every `> 4 KiB` `GlobalAlloc::alloc_zeroed`
- **Locations**: `src/sys/lib/rt.vdso/src/rt_alloc.rs:19-27, 117-122`;
  `src/sys/lib/frusa/src/lib.rs`.
- **Bottleneck**: Neither `BackEndAllocator`, `Frusa4K`, nor `CachedAlloc` overrides
  `GlobalAlloc::alloc_zeroed`, causing Rust's default implementation to `memset` pages just zeroed
  by the kernel in `PageTable::map_page`.
- **Fix**: Implement `alloc_zeroed` on `BackEndAllocator` (fresh `SysMem::alloc` pages are
  kernel-zeroed) and forward `> 4 KiB` `alloc_zeroed` requests directly in `Frusa4K` and
  `CachedAlloc`.

#### P-9. [MEDIUM-HIGH] 4 Heap Allocations and `BTreeMap` Churn per `LocalRuntime::spawn`
- **Locations**: `src/sys/lib/moto-sdk/src/async_runtime/local_runtime.rs:891-916`.
- **Bottleneck**: Every `LocalRuntime::spawn` performs 4 heap allocations (`oneshot`, `Box::pin(f)`,
  `Box::pin(wrapper)`, `Arc<MotoWaker>`) plus `BTreeMap` insert, per-poll lookup, and remove.
- **Fix**: Unify `Task` and `MotoWaker` into a single intrusive `Arc<Task>` node (and add
  `spawn_detached` skipping `oneshot`).

#### P-11. [MEDIUM] `NetPool` Eager `1 -> 0` 65-Page `io_channel` Teardown
- **Locations**: `src/sys/lib/rt.vdso/src/net/pool.rs:120-268`;
  `src/sys/lib/moto-sdk/src/io/net/channel.rs:1194-1219`.
- **Bottleneck**: Closing the last active socket immediately tears down the 65-page (`260 KiB`)
  `io_channel`, forcing processes like `dns-resolver` (which opens and closes one `UdpSocket` per
  query) to pay full shared-memory channel setup/teardown on every query.
- **Fix**: Retain one warm `NetChannel` per process.

#### P-12. [LOW] Double `Vec` Allocation on Every `readv` / `writev` Across `moto-rt` & `rt.vdso`
- **Locations**: `src/sys/lib/moto-rt/src/fs.rs:254-307`;
  `src/sys/lib/rt.vdso/src/posix.rs:146-196`.
- **Bottleneck**: Vectored I/O allocates temporary `Vec`s on both sides of the vDSO vtable boundary
  instead of passing ABI-compatible `(ptr, len)` `IoSlice` descriptors directly.
- **Fix**: Pass `(iov_ptr, iov_cnt)` directly across the vDSO entry point without intermediate `Vec`
  conversions (*vet `moto-rt` ABI touch per `AGENTS.md` Note 4*).

#### P-13. [MEDIUM] Unconditional `SysCpu::sched_yield()` on Every `StdioImpl::write` and `flush`
- **Locations**: `src/sys/lib/rt.vdso/src/stdio.rs:215, 226, 674, 866`.
- **Bottleneck**: Every write/flush to `stdout` or `stderr` — including `Stdio::null()` and
  non-blocking descriptors — issues a `SysCpu::sched_yield()` syscall after `StdioPipe` already
  woke the peer via `SysCpu::wake`, throttling pipe, TUI, and SSH output throughput.
- **Fix**: Remove redundant `SysCpu::sched_yield()` calls from `StdioImpl::write`, `flush`, and
  stdio relay loops.

#### P-32. [MEDIUM-HIGH] Larger Heap Allocation Classes (`frusa` > 4 KiB & `mlibc` `frigg` > 32 KiB)
- **Locations**: `src/sys/lib/rt.vdso/src/rt_alloc.rs:20-70, 121-190` (`Frusa4K` at `:70`);
  `src/sys/lib/frusa/src/lib.rs:46-198, 442-448, 886-955` (`Frusa2M` exists but caps
  `align <= PAGE_4K` at `:444`); external `mlibc` repo (`motor-os-rustc` branch, `frigg`
  allocator); documented in `docs/quickjs.md:83-85, 118-120`.
- **Mechanism**: `rt.vdso` uses `Frusa4K`, forwarding every `> 4 KiB` (or `align > 4 KiB`)
  allocation directly to `SysMem::alloc`/`SysMem::free` (virtual map, fault zeroing, page-table
  teardown, TLB shootdown). Adopting `Frusa2M` faces three gaps: (1) `sz_from_layout` rejects
  `align > 4 KiB`, (2) C `free`/`realloc` need layout recovery from a pointer alone, and (3)
  `reclaim_resident` only runs when `io_runtime` is active and takes slab write-locks. In external
  `mlibc`, `frigg` similarly maps/unmaps allocations `> 32 KiB` per call, causing QuickJS's
  Unicode regex tests to take ~3.5 min on 4 vCPUs vs. 35 s on Linux (`docs/quickjs.md:118-120`).
- **Fix**: Benchmark larger `frusa` slab classes (e.g., up to 64–256 KiB or `Frusa2M`) supporting
  natural power-of-two alignment up to class size (`align <= sz`), add pointer-to-layout lookup if
  serving C callers, and keep reclaim off the allocation path while bounding resident retention. In
  external `mlibc` *(flag external-repo change per `AGENTS.md`)*, compare large-block caching,
  in-place `realloc` growth, and eager page population against QuickJS Test262 Unicode workloads.

#### P-33. [MEDIUM-HIGH] Filesystem Client Per-Request Task/Slot and Path-`stat` Overhead
- **Locations**: `src/sys/lib/rt.vdso/src/rt_fs.rs:224-237, 417-445, 545-550`;
  `src/sys/lib/moto-sdk/src/io/fs.rs:274-338, 689-696`;
  `src/sys/sys-io/src/runtime/fs.rs:899-910, 1333-1350`;
  `src/sys/lib/moto-sdk/src/sys_io/api_fs.rs:33, 305, 648`.
- **Mechanism**: (1) Every synchronous FS call goes through `AsyncFsClient::blocking_run` ->
  `async_run`, allocating a `oneshot()` (`Arc`) + boxed closure + `Box::pin`, and on
  `rt::io_runtime` `main_runtime_task` calls `LocalRuntime::spawn(...)` (4 more heap allocations +
  `BTreeMap` churn per **P-9**). (2) `rt_fs::stat(path)` (`rt_fs.rs:545-550`) issues
  `CMD_STAT_PATH` followed by a second `CMD_METADATA` RPC, paying two IPC round-trips, two
  mount/FS read-lock acquisitions, and two role-permission checks per `stat(2)` /
  `std::fs::metadata(path)` call.
- **Fix**: Replace per-request `LocalRuntime::spawn` + `oneshot` in `AsyncFsClient` with a bounded
  pool of resident workers or reusable typed request slots (or eliminate `AsyncFsClient` via
  **S-7**) while keeping `run_response_pump` runnable. Add a combined path-stat+metadata command in
  `api_fs.rs` and `sys-io/src/runtime/fs.rs` returning `(entry_id, Metadata)` under one role check
  and filesystem read lock (also benefiting **P-4**), and verify with a `stat` benchmark.

#### P-34. [LOW] Rush Non-Socket `stdin` Peek Overhead
- **Locations**: `src/bin/rush/src/sys/motor.rs:114-120`; `src/bin/rush/src/sys/mod.rs:67-105`;
  `src/bin/rush/src/sys/unix.rs:60-76`; `src/sys/lib/rt.vdso/src/net/rt_net.rs:329-351`;
  `src/sys/lib/rt.vdso/src/stdio.rs:189-201, 394-415`;
  `src/sys/lib/moto-sdk/src/ipc/stdio_pipe.rs:660-683`.
- **Mechanism**: `rush` cannot buffer past `\n` on `stdin` without stealing input from a subsequent
  command (`read line; cat`). Unlike `unix.rs` (1-byte `read`), `motor.rs:114-120` calls
  `moto_rt::net::peek(FD_STDIN, 256-byte buf)` to locate `\n`, then `fs::read` of that exact prefix.
  Queued pipe lines avoid 1-byte `StdioPipe::read` + `SysCpu::wake` overhead per byte, but when the
  pipe is empty `SelfStdio::peek` (`stdio.rs:403`) adds an extra `SysObj::handle_status` syscall
  before `read` blocks, and non-socket `peek` exists on the ABI primarily for this caller.
- **Fix**: Benchmark `rush` pipe, terminal, and regular-file `read` workloads on Motor OS comparing
  current `peek + read` against 1-byte `read` (accounting for per-read `SysCpu::wake` in
  `StdioPipe`) and seekable-file chunked `read + seek`. Only propose removing non-socket `peek` from
  `rt.vdso` if measurements confirm acceptable cost while preserving pipe and terminal input
  boundaries.

#### P-53. [LOW] Combine Deferred Peer Wake With Non-Blocking `SysCpu::wait` in `LocalRuntime`
- **Locations**: `src/sys/lib/moto-sdk/src/async_runtime/local_runtime.rs:670-705`.
- **Bottleneck**: Every 64 task polls under sustained TCP/vsock load, `poll_io_nonblocking` takes
  `self.wake_on_sleep` and issues a standalone `SysCpu::wake(handle)` syscall (`:676-678`)
  immediately before calling `self.wait(Some(Instant::nan()), SysHandle::NONE)` (`:685`), issuing
  two syscalls when `LocalRuntimeInner::wait` already delivers `wake_target` inside `SysCpu::wait`.
- **Fix**: Pass `self.wake_on_sleep.take().unwrap_or(SysHandle::NONE)` directly as `wake_target` to
  `self.wait(Some(Instant::nan()), wake_target)`.

### 2.3 Kernel SMP, Memory Management & Syscall Hot Paths

#### P-14. [MEDIUM-HIGH] Burst-Wake Idle-CPU Convoy and Duplicate IPI Storm
- **Locations**: `src/sys/kernel/src/sched/scheduler.rs`; `src/sys/kernel/src/sched/idle.rs`.
- **Bottleneck**: Because an idle CPU's bit in the idle bitmap stays set until the target vCPU exits
  `hlt` (~25 µs), burst wakes (e.g., `futex_wake_all`) repeatedly pick the *same* lowest-numbered
  idle CPU and send `N` duplicate wakeup IPIs while other idle CPUs stay asleep.
- **Fix**: Atomically claim or rotate target bits in the idle bitmap on wakeup dispatch so
  concurrent burst wakes fan out across distinct idle CPUs without duplicate IPIs.

#### P-15. [MEDIUM] Global `KERNEL_STATS` `Arc` Refcount Bouncing on Every IRQ, Tick, and Wait
- **Locations**: `src/sys/kernel/src/xray/stats.rs:1135` (24 hot kernel call sites).
- **Bottleneck**: Calling `kernel_stats()` clones the global `Arc<KProcessStats>` (2 atomic RMWs per
  call, 4–6 global cacheline bounces per timer IRQ) when
  `kernel_stats_ref() -> &'static KProcessStats` already exists.
- **Fix**: Replace `kernel_stats()` calls with `kernel_stats_ref()`.

#### P-16. [MEDIUM] Per-Process `PerCpuStats` 84-Metric Allocation Bloat for Kernel-Only Counters
- **Locations**: `src/sys/kernel/src/xray/stats.rs:390-460`.
- **Bottleneck**: Every process allocates all 84 kernel metrics per CPU (`11.2 KiB`/process on 16
  CPUs), even though ~89% of counters are kernel-only and permanently zero on user processes.
- **Fix**: Split the ~12 per-process counters from global kernel-only counters and make the metric
  catalog `static`.

#### P-17. [MEDIUM] Silent Single-Page Truncation of Process CPU Stats in `fill_percpu_stats_page`
- **Locations**: `src/sys/kernel/src/xray/stats.rs:1165-1215`.
- **Bottleneck**: `fill_percpu_stats_page` stops without indication once a single 4 KiB page fills
  (truncating after ~14 processes on 16 CPUs or ~6 processes on 32 CPUs).
- **Fix**: Add cursor-based pagination to `get_percpu_stats_v1` so userspace collectors read all
  active processes cleanly.

#### P-18. [MEDIUM-HIGH] Spinlock-Held Eager Page Zeroing & Missing `total_small_pages()` Check
- **Locations**: `src/sys/kernel/src/mm/virt.rs:490-585`;
  `src/sys/kernel/src/mm/virt_intrusive.rs:477-545`.
- **Bottleneck**: Eager allocations zero backing frames while holding `used_segments.lock()` and
  lack a preflight check against `phys::total_small_pages()` (allowing impossible requests to
  trigger OOM kills before failing).
- **Fix**: Preflight eager page counts against `total_small_pages()` and allocate/zero frames
  outside `used_segments.lock()`.

#### P-19. [MEDIUM] Unbatched Per-Page TLB Shootdowns in `share_range_with`
- **Locations**: `src/sys/kernel/src/mm/virt_intrusive.rs:885-924`.
- **Bottleneck**: `share_range_with` calls `remap_page` in a per-page loop, issuing one cross-CPU
  TLB shootdown IPI per 4 KiB page across 64-page `io_channel` setups.
- **Fix**: Batch PTE updates in `share_range_with` and issue a single range TLB invalidation after
  updating the range.

#### P-20. [LOW] Full-CR3 TLB Flushes on Small 2 MiB Huge-Page Unmaps
- **Locations**: `src/sys/kernel/src/arch/x64/paging.rs:692-712, 1006`.
- **Bottleneck**: Unmapping even a single 2 MiB huge page passes `num_pages` in 4 KiB units
  (`512 > 33`), triggering a full CR3 flush instead of one `invlpg`.
- **Fix**: Count invalidated TLB leaf entries rather than 4 KiB sub-pages when choosing between
  `invlpg` and full CR3 reload.

#### P-21. [LOW] `Slab4096` Linear Bitmap Scan From Index 0 on Every Allocation
- **Locations**: `src/sys/kernel/src/mm/slab.rs:180`.
- **Bottleneck**: `Slab4096::alloc` linearly scans full bitmap words from index 0 on every slab
  allocation.
- **Fix**: Track a `next_word: AtomicU8` hint in `Slab4096` updated on allocation and free.

#### P-22. [MEDIUM] Per-Handle `wait_objects` Spinlock Thrashing in `SysCpu::wait`
- **Locations**: `src/sys/kernel/src/uspace/sys_cpu.rs:80-110, 159`.
- **Bottleneck**: `SysCpu::wait` acquires and releases `wait_objects.lock()` `H + W` times per
  syscall (`H` waited handles + `W` woken handles).
- **Fix**: Batch handle resolution and wake acknowledgments under two lock holds per `SysCpu::wait`.

#### P-23. [LOW] Heap Allocation Churn in `SysObj` URL Parsing
- **Locations**: `src/sys/kernel/src/uspace/sys_obj.rs`.
- **Bottleneck**: `SysObj` URL parsing performs 5–6 small kernel-heap allocations (`String`/`Vec`)
  on every IPC `get`/`create`/`listen` call.
- **Fix**: Parse and validate `SysObj` URL slices in-place using a bounded stack buffer.

#### P-35. [MEDIUM] Coalesce Cross-CPU Broadcasts at Process Exit
- **Locations**: `src/sys/kernel/src/mm/user.rs:145-177` (`UserAddressSpace::release_user_memory`);
  `src/sys/kernel/src/mm/virt.rs:394-401, 1013-1015`;
  `src/sys/kernel/src/mm/virt_intrusive.rs:1166-1187`;
  `src/sys/kernel/src/arch/x64/paging.rs:589-598, 994-1007`;
  `src/sys/kernel/src/arch/x64/tlb.rs:10-18, 45-188`.
- **Mechanism**: Every process exit issues two back-to-back all-CPU broadcast TLB shootdowns in
  `release_user_memory()`: first `tlb::evict_user_page_table(page_table.phys_addr())`
  (`user.rs:156`, using sentinel `num_pages == EVICT_PAGE_TABLE`), and immediately afterward
  `KERNEL_ADDRESS_SPACE.free_cached_stacks(...)` (`user.rs:162-167`), which unmaps the process's
  cached kernel stack(s) (`GLOBAL` PTEs) and calls `tlb::invalidate(kernel_pt, ...)` — doubling
  cross-CPU IPI rendezvous latency even for single-threaded processes.
- **Fix**: Add `evict_page_table: AtomicU64` (`0` = none) to `TlbShootdownMessage` (`tlb.rs:10-18`)
  so `shoot_from_irq()` can evict a dying user CR3 and invalidate a kernel vaddr range in one
  broadcast. In `release_user_memory()`, clear cached kernel stack PTEs first, send one combined
  broadcast carrying both `user_pt` eviction and the kernel stack range, then free retired kernel PT
  pages + stack frames and tear down `inner`. Add a kernel self-test verifying combined eviction and
  kernel-range flush (synergizes with **P-38**).

#### P-36. [MEDIUM] Descending Dense Unmap Order in `unmap_page`
- **Locations**: `src/sys/kernel/src/arch/x64/paging.rs:150-157` (`HwPageTable::is_empty`),
  `434-505` (`unmap_page`), `994-1007` (`PageTable::unmap_pages`);
  `src/sys/kernel/src/mm/virt_intrusive.rs:392-398, 1174-1179` (`VmemSegment::mapped_pages`);
  `src/sys/kernel/src/mm/virt.rs:480-488` (`VmemRegion::clear`).
- **Mechanism**: After clearing each PTE, `PageTableImpl::unmap_page` calls
  `HwPageTable::is_empty()` which scans `entries[0..512]` from index `0`. Because
  `VmemSegment::mapped_pages` iterates ascending (`self.pages.iter()`) and `VmemRegion::clear` pops
  segments ascending (`pop_first()`), unmapping a full 512-entry L1 table reads every
  already-cleared slot on each page (~256.5 reads per page, `131,328` u64 reads per 2 MiB table,
  and similarly for L2/L3). In descending order, `entries[0]` stays live until the final entry,
  exiting on the first read for 511/512 pages (`>125×` fewer PTE loads).
- **Fix**: Measure a large small-page `SysMem::unmap` and large process exit first, then switch
  `VmemSegment::mapped_pages()` (`virt_intrusive.rs:395`) to `self.pages.iter().rev()` and pop
  segments descending in `VmemRegion::clear()` (`virt.rs:483`) (`PageTable::unmap_pages` already
  computes `[min, max)` order-independently). Add a `paging.rs` boot self-test verifying descending
  unmap and L1/L2/L3 table retirement.

#### P-37. [MEDIUM] Skip Per-Thread User-Stack TLB Shootdowns at Process Exit
- **Locations**: `src/sys/kernel/src/uspace/process.rs:867-1026` (`Process::on_thread_exited`),
  `2462-2481` (`Thread::cleanup`); `src/sys/kernel/src/mm/user.rs:463-489` (`drop_stacks`);
  `src/sys/kernel/src/arch/x64/paging.rs:589-598` (`flush_pages`).
- **Mechanism**: In `Process::on_thread_exited()`, `exited_thread.cleanup()` runs at line `954`
  *before* `release_user_memory()` marks the page table dead at line `982`. `drop_stacks()` unmaps
  `self.user_stack` via `free_user_stack()`, issuing a targeted user-PT TLB shootdown even when
  `threads.is_empty()` or `ProcessStatus::Exiting(_)` guarantees the process is exiting and
  `release_user_memory()` is about to evict all CPUs and clear `normal_memory` with zero shootdowns.
- **Fix**: Under the status lock in `Process::on_thread_exited()`, compute
  `process_exiting = self_mut.threads.is_empty() || !status_lock.is_alive()` and pass it to
  `exited_thread.cleanup(process_exiting)` / `drop_stacks(..., !process_exiting)`. Skip
  `unmap_user_stack()` when `process_exiting` is true (still dropping `user_tcb_page` and caching
  `kernel_stack_segment`) so `release_user_memory()` frees remaining stacks on the dead page table
  without shootdowns while live-process thread exits still unmap immediately. Add kernel tests for
  both cases and `MemStats` balance.

#### P-38. [MEDIUM] System-Wide Kernel Stack Pool / Reuse
- **Locations**: `src/sys/kernel/src/mm/cache.rs:1-203` (`SegmentCache`);
  `src/sys/kernel/src/mm/user.rs:50-54, 73, 158-165, 424-489`;
  `src/sys/kernel/src/uspace/process.rs:1265-1269`;
  `src/sys/kernel/src/mm/virt.rs:978-986, 1013-1015`.
- **Mechanism**: Kernel stacks are cached only per `UserAddressSpace` in `SegmentCache` (rounding
  `6 -> 8` pages in release, `10 -> 16` in debug; see **S-14**). Every process creation therefore
  allocates physical frames and maps `GLOBAL` kernel PTEs for a new stack, and every process exit
  unmaps it with an all-CPU broadcast TLB shootdown in `release_user_memory()`.
- **Fix**: Land **S-14** first (exact-size `KernelStackCache`), then move the cache into a bounded
  system-wide pool field on `KernelAddressSpace` (avoiding a new `static` per `AGENTS.md`). Define
  explicitly: (1) accounting/OOM gating (charge checked-out stacks to the owning process, idle
  pooled stacks to `KernelAddressSpace`, and enforce recipient `AllocationClass` floors before
  lending from the pool); (2) pool cap (e.g., `max(16, 2 * num_cpus)`); and (3) pressure reclaim
  wired into `uspace/oom.rs:344, 355` and `SysMem::OP_RECLAIM` with one batched `free_cached_stacks`
  broadcast. Add kernel self-tests for reuse, cap, OOM reclaim, and `MemStats` balance.

#### P-39. [LOW] Lock-Free `PageTable::phys_addr` and Atomic `is_dead`
- **Locations**: `src/sys/kernel/src/arch/x64/paging.rs:782-867` (`phys_addr` at `:810-812`,
  `mark_dead` at `:857-862`, `is_dead` at `:864-866`); callers at
  `src/sys/kernel/src/mm/virt.rs:830` and `src/sys/kernel/src/mm/user.rs:100, 143, 152`.
- **Mechanism**: `PageTable::phys_addr()` acquires `SpinLock<PageTableImpl>` to read an immutable
  L4 root physical address, and `PageTable::is_dead()` acquires the same spinlock on every
  `UserAddressSpace::check_allocation()` preflight (`SysMem::OP_MAP`, `spawn_thread`, pager ops,
  `shared::get`), unnecessarily contending with concurrent page faults or PTE updates (and
  `mark_dead()` takes the lock twice in debug builds).
- **Fix**: Pair with **S-15** (inlining `SpinLock<PageTableImpl>` inside `PageTable`): store
  immutable `phys_addr: u64` and `dead: AtomicBool` directly on `PageTable` outside the lock
  (`Release` store in `mark_dead()` after `evict_user_page_table()`, `Acquire` loads in `is_dead()`
  and `flush_pages()`). Measure contention if implemented standalone and cover with a `paging.rs`
  self-test.

#### P-40. [MEDIUM] Reclaim Empty `PageAllocatorInner` Descriptor Slabs
- **Locations**: `src/sys/kernel/src/mm/virt_intrusive.rs:107-237` (`PageAllocatorInner` /
  `PageAllocator`), `400-423` (`VmemSegment::release_pages`), `1058-1276` (`SegmentMap` duplicates
  the same non-reclaiming slab pattern; see **S-16**).
- **Mechanism**: Each 4 KiB direct-mapped `PageSlab` stores 55 usable 72-byte `Page` descriptors.
  `PageAllocatorInner::free_page()` pushes freed descriptors onto a single flat `SinglyLinkedList`
  across all slabs with no per-slab occupancy counter, so completely empty slabs are never released
  until address-space teardown — permanently pinning ~1.8% (`1/55`) of peak touched RAM in
  long-lived processes doing touch/unmap cycles. Because `PageAllocator::inner` is already locked
  and slabs use the direct physical map, reclaiming 0-used slabs under that lock is safe against
  concurrent faults/unmaps and requires no TLB shootdown.
- **Fix**: Combine with **S-16** (one generic direct-map intrusive node slab for `PageAllocator` and
  `SegmentMap`): store per-slab `used_count`, per-slab `free_list`, and partial-slab links in the
  4 KiB-aligned slab header (recoverable in O(1) via `ptr & !(PAGE_SIZE_SMALL - 1)`), keeping at
  most 1 spare empty slab for hysteresis and unlinking/dropping extra empty `SlabArc<Frame>`s
  immediately. Add a kernel self-test verifying slab and physical-page return after touch/unmap
  and concurrent fault/unmap cycles.

#### P-41. [MEDIUM] Shared CoW Zero Page and Immutable Executable Page Sharing
- **Locations**: CoW zero page: `src/sys/kernel/src/mm/virt_intrusive.rs:766-852`
  (`VmemSegment::fix_pagefault`), `src/sys/kernel/src/mm/virt.rs:232` (unused
  `VaddrMapStatus::ZeroPageMapped`). Executable fills & double copy:
  `src/sys/sys-io/src/runtime/fs/spawn/pager.rs:163-191, 297-312`,
  `src/sys/kernel/src/uspace/pager.rs:230-280`, `src/sys/kernel/src/mm/user.rs:647-668`,
  `src/sys/kernel/src/mm/virt_intrusive.rs:703-730`,
  `src/sys/sys-io/src/runtime/fs/spawn.rs:210-245` (compare shared `rt.vdso` via `share_into_fixed`
  at `spawn/vdso.rs:146-168` and `mm/virt.rs:1505-1534`).
- **Mechanism**: (1) `fix_pagefault` rejects all present-page faults (`(error_code & 1) != 0`) and
  allocates a private zeroed `Frame` even on read-only faults in `F_LAZY` segments (such as sparse
  Wasm `memory64` reservations). (2) Although `sys-io` holds `ExecLocks` preventing mutation of
  mapped executables (`spawn.rs:35-63`), `fill_file_page` copies every faulted `.text`/`.rodata`
  page from `BlockCache -> zeroed PageBuf -> new private Frame`, giving each process private text
  copies and performing a full-page double copy (compounded by **P-24**). Eager `< 1 MiB` binaries
  also pay wasted kernel zeroing over `filesz` and private text copies.
- **Fix**: Split into two design-first tracks in `docs/plans/`: (1) **CoW zero page**: measure
  sparse-read workloads; if warranted, map a single immutable zeroed `Frame` read-only on `LAZY`
  read faults, promote via `remap_page` on present write faults (`error_code == 7`), handle CoW in
  `pin_user_page(WRITABLE)`, and exclude the shared frame from `MemStats`/freeing. (2) **Immutable
  executable sharing**: pair `ExecLocks` with a bounded `sys-io` immutable page cache keyed by
  `(EntryId, page_offset)` and a frame-sharing pager fill op (reusing `share_range_with` semantics)
  wired into `FreeCaches::reclaim()`.

#### P-42. [LOW] Idle CPU Selection and Halt-Poll Window Evaluation
- **Locations**: `src/sys/kernel/src/sched/scheduler.rs:345-397, 473, 755-760, 785-861`;
  `src/sys/kernel/src/sched/idle.rs:8-40`.
- **Mechanism**: `post_runnable()` scans `IdleCpus` starting from `last_cpu` for cache/TLB affinity
  without distinguishing a `polling` idle CPU (~1 µs IPI-elided wake) from a `hlt` CPU (~25 µs
  VM-exit wake). Meanwhile `Scheduler::halt_poll()` uses fixed constants (`HALT_POLL = 200 µs` for
  3 misses, then `HALT_POLL_IDLE = 10 µs`), burning up to 600 µs of host CPU after every sporadic
  timer wake and never dropping to `0 µs` when truly idle.
- **Fix**: Land **P-14** first so burst-wake IPIs do not skew measurements. Then benchmark
  `systest wakebench`, RPC ping-pong, multi-threaded compute, and 60 s idle host CPU utilization
  comparing `last_cpu`-first vs. `polling_mask`-first placement and fixed vs. activity-based (or
  `HALT_POLL_IDLE = 0`) halt-poll windows using existing `SchedPollHit`/`SchedIpiElided`/placement
  metrics; change policy only on a verified net win.

#### P-43. [MEDIUM] Persistent Kernel Wait Sets and Ready Queue
- **Locations**: `src/sys/kernel/src/uspace/sys_cpu.rs:14-225` (`INLINE_WAIT_HANDLES = 16`,
  `process_wait_handles`, `process_wake_handles`);
  `src/sys/kernel/src/uspace/process.rs:1423-1427, 1825-1869, 1956-1985`;
  `src/sys/kernel/src/uspace/sysobject.rs:24-27, 224-272`;
  `src/sys/kernel/src/uspace/process/handles.rs:64-111`.
- **Mechanism**: `SysCpu::OP_WAIT` is stateless: every reactor wait copies all `N` handles from
  userspace, acquires `HandleTable::objects` lock `N` times (**P-22**), acquires `N`
  `SysObject::waiting_threads` locks to register and `N` more to unregister on wake, scans all `N`
  handles in `process_wake_handles()`, and copies `N` results back. Meanwhile 1–3 handle sync RPCs
  depend on the existing fast inline path (`INLINE_WAIT_HANDLES`, `WaitingThreads::One`,
  `WaitFastPath`, `F_SWAP_TARGET`).
- **Fix**: Land **P-22** first for immediate lock batching. Then write a design spec in
  `docs/plans/` for a persistent kernel `WaitSet` `SysObject` (`create`/`add`/`remove`/`wait`) with
  an O(ready) deduplicated ready queue, clean `SysObj::put` / `on_sibling_dropped` auto-removal,
  explicit `SysObj::dup` handle-keyed semantics, lock-ordered `wake_count` checks preventing missed
  wakes, `HandlePermit`/`Retry::check_kheap` bounds, and zero regression to the inline `OP_WAIT`
  RPC fast path. Gate with kernel self-tests and `systest` concurrency tests.

#### P-54. [LOW] Skip Atomic `load_prev` Load and Store on Intra-Period Scheduler Updates
- **Locations**: `src/sys/kernel/src/sched/scheduler.rs:647-699` (`:661, 673-678, 697`).
- **Bottleneck**: `LoadTracker::update` (`scheduler.rs:647-699`, introduced in **S-11**) loads
  `load_prev_out` (`:661`) and executes an atomic `Release` store back to `load_prev_out` (`:697`)
  unconditionally on every idle/running transition, even on the common intra-period path where
  `period_end > now.as_u64()` (`:673-678`) leaves `load_prev` unchanged within one `LOAD_PERIOD`.
- **Fix**: Fast-path `period_end > now.as_u64()` before loading `load_prev_out`, updating only
  local `self.curr` and `self.tick` and skipping both atomic operations on intra-period updates.

### 2.4 `sys-io` Demand Pager, Storage & Networking Hot Paths

#### P-24. [MEDIUM-HIGH] Per-Fault `SysMem::map`/`unmap` TLB Shootdowns in Demand Pager
- **Locations**: `src/sys/sys-io/src/runtime/fs/spawn/pager.rs:163-191, 299`;
  `src/sys/sys-io/src/runtime/fs/spawn.rs:147`.
- **Bottleneck**: Every multi-page demand fault (`8..128 KiB`) allocates and frees a temporary
  `PageBuf` via `SysMem::map` + double-zero + `SysMem::unmap` (cross-CPU TLB shootdown across
  `sys-io` threads), while 1-page faults issue a redundant 1-block `fs.prefetch` before
  `read_exact_at`.
- **Fix**: Reuse a small bounded pool of `128 KiB` `PageBuf`s in `Pager` and skip `prefetch` when
  `first_key == last_key`.

#### P-25. [MEDIUM] `#[async_trait]` Heap Boxing on Concrete `FS` Enum in `sys-io`
- **Locations**: `src/sys/sys-io/src/runtime/fs.rs:122-356`;
  `src/sys/lib/motor-fs/src/fs.rs:569, 959`.
- **Bottleneck**: `dyn FileSystem` is unused in `sys-io`, yet `#[async_trait]` heap-boxes every
  `MemFs` operation and double-boxes every `MotorFs` 4 KiB chunk (with `MotorFs::copy_file_range`'s
  `[u8; 4096]` future exceeding 4 KiB and triggering `SysMem::map`/`unmap` TLB shootdowns per
  chunk).
- **Fix**: Use native `async fn` / concrete `FS` dispatch without `Box<dyn Future>` boxing (paired
  with **S-20**).

#### P-26. [MEDIUM] Redundant `Entry` Block Fetches in `MotorFs`
- **Locations**: `src/sys/lib/motor-fs/src/fs.rs:571-595`.
- **Bottleneck**: `MotorFs` metadata/write paths fetch and validate the same `Entry` block up to 4
  times per RPC.
- **Fix**: Pass already-fetched `CachedBlock`s into `check_access`/`lookup_child`.

#### P-27. [LOW] Per-Batch Detached 500 ms Flush-Timer Task Spawns in `MotorFs` `TxnLogger`
- **Locations**: `src/sys/lib/motor-fs/src/txn_log.rs:195-215, 417`.
- **Bottleneck**: `TxnLogger` spawns a fresh detached 500 ms timer task on every transaction batch
  even when the batch flushes immediately before the timer expires.
- **Fix**: Drive batch flush deadlines from a single reusable timer inside `committer_task`.

#### P-28. [MEDIUM] Vsock 3× RX Wakeup Amplification and Per-Page `CreditUpdate` Traffic
- **Locations**: `src/sys/sys-io/src/runtime/net/vsock.rs:1208, 1422, 1429-1430, 2109-2110,
  2125-2162`.
- **Bottleneck**: Vsock triggers 3 `state_notify.notify_one()` wakeups per incoming RX frame and
  emits a `CreditUpdate` VirtIO frame on every single 4 KiB page consumed.
- **Fix**: Coalesce vsock RX notifications into one wakeup per frame and watermark `CreditUpdate`
  emissions (e.g., at 25% of `buf_alloc`).

#### P-29. [MEDIUM] O(N) `MotoSocket::occupies_tcp_tuple` Scan on Ephemeral TCP Port Probes
- **Locations**: `src/sys/sys-io/src/runtime/net.rs:1228-1254`;
  `src/sys/sys-io/src/runtime/net/socket/tcp.rs:280-303`.
- **Bottleneck**: `NetRuntime::get_ephemeral_tcp_port` linearly scans all `MotoSocket` entries via
  `MotoSocket::occupies_tcp_tuple` on every ephemeral TCP port probe.
- **Fix**: Unify TCP port reservation against `DemuxIndex`, `ListenTable`, and `TimeWaitTable`
  (paired with **IO-43** and **S-24**) so ephemeral port conflict checks are O(1) without scanning
  all sockets.

#### P-44. [MEDIUM] Dynamic Block Cache Capacity Scaling (`RAM/16`)
- **Locations**: `src/sys/sys-io/src/runtime/fs.rs:46-57` (`block_cache_blocks`);
  `src/sys/sys-io/src/runtime/mod.rs:25-39`;
  `src/sys/lib/moto-sdk/src/async_fs/block_cache.rs:317-379` (`SupportingCaches::free_blocks`);
  `src/sys/sys-io/src/runtime/fs/memory.rs:9-46` (`FreeCaches::reclaim_if_pressured`);
  `src/sys/tests/systest/src/fs.rs:971-983` (`block_cache_capacity_test`).
- **Mechanism**: `block_cache_blocks()` sizes the root `MotorFs` cache to
  `((ram_mib >> 10) + 1) * 16` MiB on guests `>= 1639` MiB — 144 MiB on an 8 GiB guest, enough for
  `rustc` or LLVM alone but not both together. While **IO-17** capped and wired
  `SupportingCaches::free_blocks` into `FreeCaches::reclaim()`, `BlockCache` still has no
  pressure-driven clean-LRU eviction, so raising the static cap to `RAM/16` (512 MiB on 8 GiB)
  without a shrink path would permanently pin up to 512 MiB of clean LRU blocks in `sys-io` after
  demand falls.
- **Fix**: Benchmark `rustc`/LLVM build workloads on 4–8 GiB guests at 144 MiB vs. `RAM/16` to
  measure executable re-read savings. If justified, add pressure-driven clean-LRU eviction in
  `BlockCache` wired into `sys-io`'s `low_memory()` / `FreeCaches::reclaim_if_pressured` before
  raising the cap, and update `block_cache_capacity_test` and docs (`architecture.html`,
  `filesystem.html`).

#### P-45. [MEDIUM-HIGH] Multi-Block `on_cmd_write_multi` Transactions & Journaling Overhead
- **Locations**: `src/sys/sys-io/src/runtime/fs.rs:1097-1138` (`on_cmd_write_multi`);
  `src/sys/lib/motor-fs/src/fs.rs:912-923`; `src/sys/lib/motor-fs/src/txn.rs:348-433`
  (`Txn::do_write_txn`); `src/sys/lib/motor-fs/src/layout.rs:34-35` (`MAX_BLOCKS_IN_TXN = 32`,
  `MAX_BLOCKS_IN_TXN_LOG = 64`); `src/sys/lib/motor-fs/src/txn_log.rs:64-85, 374-415`.
- **Mechanism**: `on_cmd_write_multi` batches up to 8 pages (32 KiB) under one `FsRuntime` write
  lock, but calls `fs_guard.write()` once per 4 KiB chunk — executing a separate
  `Txn::do_write_txn` (entry validation, B+-tree walk, size/mtime update, `lookup_cursors`
  invalidation, and commit) for every block. Moreover, `motor-fs` journals full data+metadata into
  a fixed 64-block journal (`txn_log_start = total_blocks - MAX_BLOCKS_IN_TXN_LOG`), forcing a
  full journal rotation and double-write checkpoint every ~60 dirty data blocks while enlarging
  the journal would change the on-disk format.
- **Fix**: (1) Add a format-compatible bounded multi-block write transaction (`write_multi` capped
  within `MAX_BLOCKS_IN_TXN`) that amortizes entry validation, B+-tree leaf traversal, size/mtime
  updates, and cursor invalidation per batch while preserving exact partial-write counts on
  mid-batch `StorageFull`. (2) Evaluate format-compatible metadata-only journaling for **newly
  allocated** data blocks: write and flush new data blocks to their final locations *before*
  committing metadata (bitmap, B+-tree leaf, entry size) into the existing 64-block journal,
  halving sequential write amplification without exposing stale blocks on crash.

#### P-46. [MEDIUM] VirtIO Block I/O Request & Completion Overhead
- **Locations**: `src/sys/sys-io/src/runtime/fs/block_io.rs:80-156, 207-254`;
  `src/sys/sys-io/src/runtime/fs/devices.rs:109` (`channel(64)`);
  `src/sys/sys-io/src/runtime/fs/virtio_partition.rs:84-184`;
  `src/sys/lib/virtio-async/src/virtio_blk.rs:146-190`;
  `src/sys/lib/virtio-async/src/virtio_queue.rs:1012-1046` (`VqCompletion::do_poll`);
  `src/sys/lib/moto-sdk/src/async_runtime/channel.rs:198, 327-350` (`BUSY_LOOP_ITERS = 12`).
- **Mechanism**: Each single-chunk block request heap-allocates `vec![phys_addr]` in
  `VirtioPartition`, `Rc<RefCell<Response>>` + a `FuturesUnordered` future in `block_io`, and
  `Vec<UserData>` in `virtio_blk::try_request`. `VqCompletion::do_poll` waits for `reclaim_task`
  without opportunistically draining ready used-ring entries at poll entry, and `block_io::run`'s
  `inbox.recv()` spins `12` iterations on empty polls (`channel.rs:327-350`) despite running on
  `sys-io`'s single-threaded `LocalRuntime` where no other thread can enqueue during the spin.
- **Fix**: Benchmark each change separately against sequential throughput (`fs-bench`), threaded
  tail latency, and `rnetbench` networking under disk load: (1) inline single-chunk response
  (`oneshot::Sender` + small stack page/UserData storage) avoiding `Rc<RefCell<Response>>` and
  `Vec` allocations; (2) opportunistic `reclaim_used_and_rearm()` at poll entry when
  `has_new_used()`; (3) non-spinning local receive for `block_io`'s `inbox`; and (4) `inbox` depth
  tuning relative to VirtIO queue size and concurrent networking.

#### P-48. [MEDIUM] Quadratic Listener Rescan in `reap_failed_pending_sockets` on Device Poll
- **Locations**: `src/sys/sys-io/src/runtime/net.rs:464-478`;
  `src/sys/sys-io/src/runtime/net/tcp_listener.rs:569-612`.
- **Bottleneck**: Whenever `runtime.completed` is non-empty anywhere in `sys-io`, every poll of any
  device calls `reap_failed_pending_sockets(&this, device_idx)`, scanning all `tcp_listeners` (even
  listeners not bound on `device_idx`) and restarting the outer listener scan from scratch +
  recomputing `sync_accept_budgets()` after every single failed-empty socket removal.
- **Fix**: Filter to listeners bound on `device_idx`, sweep `pending_sockets` in one `retain` pass
  collecting dead `socket_id`s, release `CompletedBacklog` entries in batch, drop sockets outside
  the borrow, and call `sync_accept_budgets()` once per affected listener.

#### P-50. [LOW] Profile Default TCP Ring Sizes, RX Autotuning, & ABI `TcpState` Projection
- **Locations**: `src/sys/sys-io/src/runtime/net/socket/tcp.rs:79-108, 133`;
  `src/sys/sys-io/netstack/src/socket/tcp.rs:1300-1311, 2072-2085`;
  `src/sys/lib/moto-sdk/src/sys_io/api_net.rs:182-192`.
- **Bottleneck**: Default TCP ring sizes (`128/64/32 KiB` RAM-scaled) and two-step passive-accept
  ring growth (`16 KiB` floor -> `128 KiB` on admission, costing extra cold-allocator work when
  pages are not reused) use fixed capacities with no RX autotuning, and `sys-io` projects 11
  protocol states onto 7 `api_net::TcpState` ABI values.
- **Fix**: Measure memory footprint, Motor OS allocator ring reuse on passive opens, and
  `rnetbench` throughput on target VM workloads before changing `PASSIVE_RING_FLOOR`, raising
  default TCP buffers, adding RX autotuning, or altering `api_net::TcpState`.

#### P-51. [LOW] Measure Small-Packet RX Batching, Read Wakeups, & VirtIO RX Coalescing
- **Locations**: `src/sys/sys-io/src/runtime/net/device.rs:43, 250`;
  `src/sys/lib/virtio-async/src/virtio_net.rs:34-43`.
- **Bottleneck**: Small host-to-guest TCP writes pay per-batch polling and read-side IPC wakeups,
  while guest VirtIO receive offloads (`VIRTIO_NET_F_GUEST_TSO4/6`, `MRG_RXBUF`) remain disabled
  alongside 2 KiB small RX buffers.
- **Fix**: Measure bounded RX batching and wakeups-per-packet on small writes, separate Cloud
  Hypervisor tap packet-rate limits from guest processing, and evaluate guest receive coalescing
  only together with appropriately sized RX buffers.

#### P-52. [LOW] Profile Copies, `get_remote_pages` Vecs, Ring-Wrap TSO, Checksums, & Netstack Logs
- **Locations**: `src/sys/lib/moto-sdk/src/ipc/io_channel.rs:1617-1638`;
  `src/sys/sys-io/netstack/src/socket/tcp.rs:3862`;
  `src/sys/sys-io/netstack/src/storage/ring_buffer.rs:230-241`;
  `src/sys/sys-io/netstack/src/wire/ip.rs:724-752`;
  `src/sys/lib/virtio-async/src/virtio_net.rs:158-179`;
  `src/sys/sys-io/netstack/src/phy/mod.rs` (`DeviceCapabilities`); `src/sys/sys-io/Cargo.toml:23`.
- **Bottleneck**: Candidate micro-bottlenecks across the data path include 3 copies per stream
  direction, `Vec<IoPage>` heap allocation per multi-page TX in `Sender::get_remote_pages`,
  single-slice TSO truncation at `RingBuffer` wraparound, 16-bit `u16` checksum accumulation loops,
  per-packet `DeviceCapabilities::clone()`, and `moto-netstack/log` trace formatting compiled into
  `sys-io`.
- **Fix**: Profile on Motor OS guests with `rnetbench` before changing any of these paths, landing
  only simplifications or optimizations with measured net wins.

---

## 3. High-Leverage Architectural & Code Simplifications

Each item below is a single cohesive simplification scoped for an incremental 100–300 LOC patch.

#### S-2. [LOW] Evaluate Merging Remaining Per-Socket TCP/Vsock I/O Tasks
- **Current complexity**: Shared IPC framing (`StreamIo`), bounded `TcpState::tx_queue`
  (**IO-11**, `[FIXED]`), synchronous `tcp_tx` fast-path writes, shared client `StreamCore`, and
  removal of `tcp_linger_task`/`tcp_listen_task` are in place. Only per-open-socket
  `tcp_read_task`/`tcp_write_task` and `vsock_client_rx_task` remain separate tasks.
- **Simplification**: Evaluate whether merging per-open-socket `tcp_read_task`/`tcp_write_task` and
  `vsock_client_rx_task` simplifies lifecycle state (**IO-36** is now `[FIXED]`).

#### S-3. [LOW] Shared `io_channel` Listener Supervisor With OOM Backoff (~200 LOC Removed)
- **Locations**: `src/sys/sys-io/src/runtime/fs.rs:491-536, 554-565`;
  `src/sys/sys-io/src/runtime/net.rs:46-48, 436-438, 554-724, 747-755`.
- **Current complexity**: `fs.rs` and `net.rs` maintain separate `io_channel::listen` pool
  supervisors and pre-fill 64-element `mpsc` channels with `()` tickets per connection.
- **Simplification**: Extract one shared `io_channel` listener supervisor and a lightweight
  counter+`LocalNotify` semaphore for `FS_URL` and `NET_URL`.

#### S-4. [LOW] Delete Unused `src/sys/lib/timeq` Crate (~135 LOC Removed)
- **Current complexity**: `src/sys/lib/timeq` (135 LOC) has zero callers across the workspace.
- **Simplification**: Remove the unused `timeq` crate from `src/sys/lib/` and workspace manifests.

#### S-5. [LOW] Prune Dead `Select` Scaffolding From `moto_sdk::mpmc` (~350 LOC Removed)
- **Current complexity**: `moto-sdk/src/mpmc` retains ~350 LOC of unused multi-channel `Select`
  scaffolding with no callers.
- **Simplification**: Remove the dead `Select` modules and helpers from `moto_sdk::mpmc`.

#### S-6. [MEDIUM] Remove Duplicate `io_channel::{ClientConnection, ServerConnection}` (~500 LOC)
- **Current complexity**: `moto-sdk/src/ipc/io_channel.rs` (2,131 LOC) maintains two parallel
  ring/page implementations: legacy `ClientConnection`/`ServerConnection` (`NetChannel` is now the
  sole production `ClientConnection` caller, as `icmp.rs` already uses `Sender`, while
  `listen_with_ready` at `io_channel.rs:2099-2131` still constructs `ServerConnection` and manually
  clears its `raw_channel` and `wait_handle` fields at `:2120-2121` to transfer ownership into
  `(Sender, Receiver)`) alongside `Arc<IoChannelImpl>` `(Sender, Receiver)`.
- **Simplification**: Expose non-blocking `try_send`/`try_recv`/`try_alloc_page` on
  `(Sender, Receiver)`, migrate `NetChannel`, and delete `ClientConnection`/`ServerConnection`.

#### S-7. [MEDIUM] Make `FsClient` `Send + Sync` & Delete `rt_fs::AsyncFsClient` Proxy (~300 LOC)
- **Current complexity**: `FsClient` uses `!Send` `RefCell`, forcing `rt.vdso/src/rt_fs.rs` to
  maintain the `AsyncFsClient` task-hopping proxy with `unsafe` cross-thread raw-pointer buffer
  passing (**RT-14**).
- **Simplification**: Split `FsClient` into `Send + Sync` `(Arc<FsClient>, FsDriver)` (matching
  `(NetClient, NetDriver)`), letting caller threads enqueue FS requests directly and deleting
  `AsyncFsClient`.

#### S-9. [MEDIUM] Unify `stdio_relay.rs` Thread Relays With `rt::io_runtime` Tasks (~150 LOC)
- **Current complexity**: `rt.vdso` maintains two separate stdio relay implementations: dedicated OS
  threads in `stdio_relay.rs` and async tasks in `stdio.rs`.
- **Simplification**: Consolidate stdio relay forwarding onto `rt::io_runtime` async tasks and
  delete `stdio_relay.rs`.

#### S-11. [FIXED] [HIGH] Remove `StaticPerCpu::get_per_cpu() -> &'static mut T` UB
- **Current complexity**: `StaticPerCpu::get_per_cpu()` and `StaticPerCpu::get()` handed out
  `&'static mut T` / `Option<&mut T>` from `&self` and were called reentrantly from IRQ handlers on
  `Scheduler` and `X2APIC`, creating concurrent aliasing `&mut` references (and `get()` used
  `Ordering::Relaxed`).
- **Fix (landed)**: Converted `StaticPerCpu<T>` (`src/sys/kernel/src/util/percpu.rs`) to return
  shared `&'static T` references only, encoded `T: Sync` via `PhantomData<&'static T>`, replaced
  the `transmute` in `init()` with a `const fn` atomic array initializer, upgraded `get()` /
  `is_null()` to `Ordering::Acquire` with atomic `compare_exchange` in `set_per_cpu()` and
  release-safe null checks in `get_per_cpu()` / `get_for_cpu()`, removed unused `set_for_cpu()`,
  and fixed `for_each_cpu()` to skip unset slots across `0..num_cpus()`. Moved `Scheduler`'s
  per-loop load counters (`load_tick`, `load_curr`) into a stack-local `LoadTracker` owned by
  `sched_loop(&self, ...)`. Deleted `static X2APIC` and `pub fn x2apic()` in `arch/x64/irq.rs` in
  favor of a local `X2APIC` at init and direct MSR writes (`IA32_TSC_DEADLINE`, inline
  `mfence; lfence` + `IA32_X2APIC_ICR`), wrapped `IDT` in `PerCpuIdt(UnsafeCell<...>)`
  initialized in place via `Box::new_uninit()` before publication and updated via raw volatile
  slot accesses under `cli` in `assert_unmapped_faults`, simplified `GDT` to
  `StaticPerCpu<GlobalDescriptorTable>`, and synchronized heap-initialized `TraceBuffer` behind a
  per-CPU `SpinLock` with non-`nomem` `cli`/`sti` and bounded `try_lock()` in `dump()` to prevent
  aliasing UB, cross-CPU races, and crash/watchdog deadlocks. Covered by the boot-time kernel
  self-test in `src/sys/kernel/src/self_tests/mod.rs`.

#### S-12. [FIXED] [HIGH] Eliminate Kernel `{Process, Thread}::get_mut` `&mut`-From-`&` UB
- **Current complexity**: `Process::get_mut`, `Process::spawn_thread`, and `Thread::get_mut`
  (`src/sys/kernel/src/uspace/process.rs`) manufactured `&mut` references from `&self` while
  concurrent threads held `&Process` / `&Thread`, and `Thread` stored raw `Cell` fields
  (`user_tcb_page`, `kill_target`) behind `unsafe impl Sync`.
- **Fix (landed)**: Deleted `Process::get_mut`, `Thread::get_mut`, and `spawn_thread`'s raw-pointer
  `&mut Process` cast; moved mutable lifecycle state into `SpinLock<ProcessInner>` and
  `SpinLock<ThreadInner>` (absorbing `user_tcb_page` and `kill_target`, removing the redundant
  `unsafe impl Send/Sync for Process`, returning `join_handle` from `Thread::new`, and cloning
  `main_thread` under `Process::inner` in `Process::start`). Added `ProcessStatus::ExitingKilled`
  plus `on_last_thread_exited()` / `complete_exit()` so `Process::on_thread_exited()` transitions
  out of `Running | PausedDebuggee` immediately when `threads.is_empty()` without a nested
  `main_thread.status()` lock while preserving `Killed` vs `Exited(code)`, and removed the now
  redundant `threads_empty` parameter from `oom::classify()`. (`ThreadControlBlock` and
  `DebugSession` were already sound from earlier commits.) Covered by `process_status()` and
  post-`sys-io` lifecycle assertions in `src/sys/kernel/src/self_tests/process.rs` plus `oom::test`.

#### S-13. [LOW] Replace Dual-Map `sched/timers.rs` With One `BTreeMap` (~100 LOC)
- **Current complexity**: `src/sys/kernel/src/sched/timers.rs` maintains two synchronized maps
  (`BTreeMap<Instant, BTreeSet<u64>>` + `BTreeMap<u64, Timer>`) plus unused `Ord` implementations.
- **Simplification**: Store `(Instant, timer_id) -> Job` in one `BTreeMap<(Instant, u64), Job>`
  (passing `(Instant, u64)` handles directly to `cancel_timer`).

#### S-14. [MEDIUM] Replace 30-Lock `SegmentCache` With Exact-Size `KernelStackCache` (~120 LOC)
- **Current complexity**: `SegmentCache` embeds 30 power-of-two `SpinLock<Vec<...>>` buckets inside
  every `UserAddressSpace` (~700 bytes), 29 of which are permanently unused, forcing kernel stacks
  (`6` pages release / `10` pages debug) to round up to `8` / `16` pages.
- **Simplification**: Replace `SegmentCache` with a ~40-line exact-size `KernelStackCache`,
  shrinking `UserAddressSpace` and saving 2 physical frames per thread in release (6 in debug).

#### S-15. [MEDIUM] Unify `paging.rs` Walkers & Inline `SpinLock<PageTableImpl>` (~160 LOC)
- **Current complexity**: `paging.rs` duplicates 4-level page-table walks across `user_phys_addr`,
  `virt_to_phys`, `is_readable`, `leaf_kind`, and `copy_from_user`, and heap-boxes `PageTable` via
  `UnsafeRef<SpinLock<PageTableImpl>>`.
- **Simplification**: Implement `read_from_user_into` via `pin_user_page` (deleting
  `PageTable::copy_from_user` and `user_phys_addr`), unify the remaining page-table walks into one
  helper, and inline `SpinLock<PageTableImpl>` directly inside `PageTable`.

#### S-16. [LOW] Share One Direct-Map Intrusive Node Slab in `mm/virt_intrusive.rs` (~70 LOC)
- **Current complexity**: `mm/virt_intrusive.rs` duplicates two identical direct-map intrusive node
  slabs (`PageAllocatorInner` and `SegmentMap`).
- **Simplification**: Extract one shared 45-line generic direct-map intrusive node slab in
  `virt_intrusive.rs`.

#### S-17. [LOW] Delete Dead `PageSize*` Types in `kernel::mm` (~50 LOC Removed)
- **Current complexity**: `src/sys/kernel/src/mm/mod.rs:83-150` retains unused `PageSize*`
  trait/struct definitions with zero callers.
- **Simplification**: Remove the dead `PageSize*` types from `mm/mod.rs`.

#### S-18. [MEDIUM] Unify `sys-io` ELF Parsers & Pre-Relocate `rt.vdso` Once at Boot (~300 LOC)
- **Current complexity**: `sys-io` links `third_party/elfloader` solely to re-parse and re-relocate
  `rt.vdso` (`rt_vdso.rs`, `spawn/vdso.rs`) on every child spawn alongside its own `spawn/elf.rs`
  parser (**P-4**).
- **Simplification**: Parse `rt.vdso` once at boot using `spawn/elf.rs`, cache a pre-relocated
  writable segment template for child spawns, and remove the `third_party/elfloader` dependency from
  `sys-io`.

#### S-19. [MEDIUM] Delete Unused `BlockCache::pinned_blocks` (~70 LOC Removed)
- **Current complexity**: `moto-sdk/src/async_fs/block_cache.rs` maintains `pinned_blocks` state
  populated by 64 serialized VirtIO reads at mount (**P-1**) that is never accessed after
  initialization.
- **Simplification**: Remove `pinned_blocks` from `BlockCache` and read journal blocks directly
  during `TxnLogger` replay only when needed.

#### S-20. [MEDIUM] Unify `copy_file_range` & Share `async_fs::checks` Policy Helpers (~180 LOC)
- **Current complexity**: `MotorFs` and `MemFs` each implement `copy_file_range` (with
  `MotorFs::copy_file_range` holding a 4 KiB array across `.await`, **P-25**, and diverging on
  partial-write error semantics) and duplicate chmod/create/move validation checks.
- **Simplification**: Implement `copy_file_range` once at the `sys-io` `FS` layer using reusable
  page buffers and share pure validation helpers in `moto_sdk::async_fs::checks`.

#### S-21. [LOW] Replace `stats_server.rs` Throwaway `LocalRuntime`s With One Channel (~80 LOC)
- **Current complexity**: `sys-io/src/stats_server.rs` constructs two throwaway
  `LocalRuntime::new()` instances on every stats scrape.
- **Simplification**: Query `sys-io:runtime` over one persistent cross-thread stats channel
  initialized at startup.

#### S-22. [LOW] Delete Dead Helpers in `sys-io/src/util.rs` (~110 LOC Removed)
- **Current complexity**: `sys-io/src/util.rs:52-160` (109 LOC) has no callers.
- **Simplification**: Remove the unused helpers from `sys-io/src/util.rs`.

#### S-23. [LOW] Remove Unused `crc` Crate & Dead `city_hash.rs` Variants in `motor-fs` (~500 LOC)
- **Current complexity**: The `crc` dependency in `motor-fs/Cargo.toml` and ~500 LOC of unused hash
  variants in `motor-fs/src/city_hash.rs` have no callers.
- **Simplification**: Remove `crc` from `motor-fs/Cargo.toml` and prune unused functions from
  `motor-fs/src/city_hash.rs`.

#### S-24. [MEDIUM] Remove Shadow CIDR, Route & Port Tables Duplicating `moto-netstack` (~300 LOC)
- **Locations**: `src/sys/sys-io/src/runtime/net.rs:163, 1056-1142`;
  `src/sys/sys-io/src/runtime/net/config.rs:102-122` (`:113-121`);
  `src/sys/sys-io/src/runtime/net/device.rs:1027-1029`.
- **Current complexity**: `sys-io` maintains parallel shadow tables —
  `NetRuntimeInner::ip_addresses: HashMap<IpAddr, usize>`,
  `DeviceCfg::{cidrs, routes, deprecated_ipv6}`, and
  `NetDev::{udp_addresses_in_use, tcp_ports_in_use}` — mirroring state already owned and indexed
  by `moto-netstack`'s `Interface` (`ip_addrs`, `routes`, `DemuxIndex`, `ListenTable`,
  `TimeWaitTable`).
- **Simplification**: Query `moto-netstack`'s `Interface` and `SocketSet`/`DemuxIndex` directly as
  the single source of truth for local address ownership, route selection, and port binding (paired
  with **IO-43** and **P-29**).

#### S-25. [LOW] Evaluate `LocalServer` `retired` Endpoint Retention
- **Locations**: `src/sys/lib/moto-sdk/src/ipc/sync.rs:386-393, 572-735`
  (`LocalServerConnection::retire`, `LocalServer::{retired, release_retired, wait, drop}`);
  `src/sys/lib/moto-sdk/tests/ipc_sync_model.rs:194-262`;
  `src/sys/kernel/src/uspace/shared.rs:130-163, 212-275` (`Service::endpoints`).
- **Mechanism**: The kernel retains a named service in `LISTENERS` only while
  `service.endpoints > 0` (`shared.rs:146-148`). When `LocalServer::wait` drains disconnected
  `active_conns` or `E_BAD_HANDLE` endpoints before refilling listeners (or when refill hits
  `E_OUT_OF_MEMORY`), dropping the last endpoint would drop `service.endpoints` to `0` and release
  the service name for hijacking or spurious `E_NOT_FOUND`. `LocalServer` therefore keeps one bare
  handle in `self.retired` (~25 LOC, unmapping its shared page first) until any listener or active
  connection exists, protecting all 10+ `LocalServer` services.
- **Fix**: Keep `retired` unless kernel service-name ownership is decoupled from endpoint lifetime
  via an explicit service-registration handle (see also **K-22**, **K-23**). If decoupled in the
  kernel, delete `retired` across `moto-sdk` in one cleanup patch; otherwise close as an accepted
  invariant.

#### S-26. [MEDIUM] Evaluate Single Bidirectional `io_channel` for `rmux`
- **Locations**: `src/bin/rmux/src/sys/ipc.rs:58-76, 179-243, 358-687`;
  `src/bin/rmux/src/bin/rmux-probe.rs:167-350`.
- **Mechanism**: Because `moto_sdk::ipc::sync` handles one request at a time, `rmux` opens two
  `ChannelSize::Small` connections per client (`output` long-poll + `input` RPC), pairs them by
  `ClientId` token + peer PID, spawns a per-client `forward` OS thread waiting on `Outboxes`
  (`Mutex`+`Condvar` with `FAREWELL` timeout), and uses an unnamed `SysObj::create_ipc_pair`
  (`ring`/`doorbell`) to wake `LocalServer::wait` — accounting for most of `ipc.rs`'s 687 LOC and
  capping the 64-endpoint pool at 32 clients.
- **Fix**: Evaluate migrating `rmux` to one bidirectional `io_channel` per client while weighing
  `io_channel`'s 64-page (256 KiB) ring footprint vs. 2 × 4 KiB pages today on small guests and the
  async-runtime vs. thread-based server trade-off. Any prototype must preserve immediate
  connect-time `SysObj::get_capabilities` checks, bounded backpressure and `FAREWELL` drain, hangup
  vs. refusal distinction, and `rmux-probe` coverage for states the normal client cannot emit.

#### S-27. [LOW] Share Sysbox Error Formatting, Directory Mapping, and Option Parsing
- **Locations**: `src/sys/tools/sysbox/src/commands/wc.rs:353-360` (`pub(super) fn strerror`,
  imported by 9 other commands); duplicated `metadata(path).is_dir()` fallback across
  `src/sys/tools/sysbox/src/commands/{cut.rs:272-276, diff.rs:484, head.rs:435-441, sort.rs:200-202,
  uniq.rs:116-121, 143-146, wc.rs:107-110, 189-199}`; shared `head`/`tail` parser living in
  `src/sys/tools/sysbox/src/commands/head.rs:37-113, 144-273, 380-480` (with fn pointers and
  `command.name == "tail"` branches at `:192, 224`) and imported by `tail.rs:12-15, 40-50`.
- **Mechanism**: Shared cross-command utilities (`strerror`) live inside `wc.rs`, six commands
  duplicate the same Motor OS `IsADirectory` fallback (workaround for **IO-26**), and `tail.rs`
  reaches into `head.rs` via command-specific function pointers and string comparisons.
- **Fix**: Extract a small shared helper module in `src/sys/tools/sysbox/src/commands/` for
  `strerror`, a single `open_file_or_is_dir` helper (removable once **IO-26** lands), and a shared
  `head`/`tail` option parser parameterized by an enum (`Mode::Head | Mode::Tail`) instead of
  function pointers and name checks, gated by existing `sysbox` tests.

#### S-28. [LOW] Define GNU `diff` Compatibility Contract and Simplify Confusing-Line Selection
- **Locations**: `src/sys/tools/sysbox/src/commands/diff/analyze.rs:1-572`
  (`discard_confusing_lines` / `discards` / `cancel_long_subruns` / `cancel_at_run_end` at
  `:69-199`, Myers search at `:217-455`, `shift_boundaries` at `:461-552`);
  `src/sys/tools/sysbox/src/commands/diff.rs:580-765`;
  `src/sys/tools/sysbox/tests/commands/sysbox_diff.rs:1-558`.
- **Mechanism**: `diff/analyze.rs` ports ~130 LOC of GNU `diff`'s multi-pass
  `discard_confusing_lines` heuristic (`PROVISIONAL`/`DISCARD`, square-root thresholds, subrun
  cancellation) solely to match GNU tie-breaking on ambiguous edit scripts, without a written
  compatibility contract stating whether byte-for-byte GNU tie-breaking is required.
- **Fix**: Document `sysbox diff`'s compatibility contract (flags, exit codes `0`/`1`/`2`, hunk
  readability, bounded search, and whether exact GNU tie-breaking is required). If exact GNU
  tie-breaking is not required, simplify `discard_confusing_lines` to dropping only zero-match
  lines while preserving `too_expensive` bounded search, `shift_boundaries`, and exit-status tests.

#### S-29. [LOW] Deduplicate Sysbox Test `stderr` Filtering
- **Locations**: Duplicated broad `<digits>:<digits>: ` filter at
  `src/sys/tools/sysbox/tests/commands/sysbox_{diff.rs:76-94, head.rs:77-95, tail.rs:79-97}`;
  narrower debug Motor OS `rt.vdso` filter at `src/sys/tools/sysbox/tests/utilities.rs:43-80`;
  shared command harness at `src/sys/tools/sysbox/tests/commands/main.rs:1-64`.
- **Mechanism**: Three command test files copy-paste an overly broad `messages()` filter (active on
  all builds, not even gated on debug Motor OS) that strips any `stderr` line matching
  `<num>:<num>: `, risking hiding real command diagnostics, while `tests/utilities.rs` uses a
  narrower `runtime_debug` rule matching only `rt.vdso` `DEBUG` records on debug Motor OS builds
  (caused by **T-2**).
- **Fix**: If **T-2** stops routine `rt.vdso` `DEBUG` records from polluting command `stderr`,
  delete all four filters outright. Otherwise, move `utilities.rs`'s narrow `runtime_debug` filter
  into a shared test support module and remove the three copy-pasted broad `messages()` functions.

#### S-30. [LOW] Share Stylesheet and Navigation Markup Across Installed HTML Manuals
- **Locations**: `img_files/motor-toolchain/user/lib/www/*.html` (35 of 36 pages repeat ~365 lines
  of inline `<style>` CSS and `<header class="top">`, e.g., `architecture.html:10-391`);
  `img_files/motor-toolchain/user/lib/www/sidebar.{html,js}` (`sidebar.js:1-26`);
  `img_files/motor-toolchain/user/bin/dev/www:7`;
  `src/build-scripts/toolchain-{overlays.sh:19, archive.sh:42-45}`.
- **Mechanism**: Every HTML manual page duplicates ~365 lines of CSS (~12.8k duplicated lines total)
  and top-bar `<header>` markup, making updates error-prone. Meanwhile `sidebar.js` calls
  `fetch('sidebar.html')`, which works over `httpd-axum` (`http://`) but fails under `file://` in
  offline browsers (falling back to a single `Documentation` link).
- **Fix**: Extract the shared CSS into one `style.css` linked via
  `<link rel="stylesheet" href="style.css">` (works both over `httpd-axum` and offline `file://`),
  and share `<header>` + sidebar navigation either via a single `nav.js` script that injects DOM
  directly without `fetch()` (offline-safe under `file://`) or a lightweight build-time check
  script, keeping `docs/` Markdown in sync per `AGENTS.md` Note 6.

#### S-31. [LOW] Reuse `find_route` Source in UDP Egress & Stream `NetDev::ip_addresses`
- **Locations**: `src/sys/sys-io/src/runtime/net/socket/udp.rs:49-82`;
  `src/sys/sys-io/src/runtime/net.rs:184-190, 1064, 1432`;
  `src/sys/sys-io/src/runtime/net/device.rs:1827-1835, 1884-1958`.
- **Current complexity**: `resolve_udp_peer_source` (`udp.rs:49-82`) calls
  `inner.udp_route_allowed` (`net.rs:184-190`), which runs `find_route` and discards the selected
  source IP only for `dev.select_udp_source` (`device.rs:1884-1958`) to recompute source selection;
  meanwhile `NetDev::ip_addesses` (`device.rs:1827-1835`, misspelled) allocates a `Vec<IpAddr>` on
  every call just for callers (`net.rs:1064, 1432`) to iterate and drop it.
- **Simplification**: Reuse `find_route`'s `(device_idx, src_ip)` in `resolve_udp_peer_source` when
  the target device and live address state match (preserving local-delivery and route-expiry
  checks), and change `NetDev::ip_addresses` to return `impl Iterator<Item = IpAddr> + '_`.

#### S-32. [LOW] Delete Write-Only `CLIENT_EVER` Bit From `NetChannel`
- **Locations**: `src/sys/lib/moto-sdk/src/io/net/channel.rs:40, 45, 1176`.
- **Current complexity**: `channel.rs:40, 45, 1176` defines `const CLIENT_EVER: u32 = 1 << 16;` and
  ORs it into `client_state` in `client_try_reserve`, but never reads it anywhere.
- **Simplification**: Delete `CLIENT_EVER` and its comment from `moto-sdk/src/io/net/channel.rs`.

#### S-33. [MEDIUM] Slim Boot-Time `sys-io` Net Self-Tests & Prune Redundant `netstack/tests`
- **Locations**: `src/sys/sys-io/src/self_tests/net/{mod.rs, device.rs, protocols.rs, config.rs}`;
  `src/sys/sys-io/netstack/tests/{dhcpv6.rs, tcp.rs}`.
- **Current complexity**: `src/sys/sys-io/src/self_tests/net/` grew during the rewrite from ~3.8k
  LoC to **8,069 LoC** (`mod.rs` 4,144, `device.rs` 1,492, `protocols.rs` 1,421, `config.rs`
  1,012), executing multi-device protocol integration tests synchronously on every debug VM boot,
  while `src/sys/sys-io/netstack/tests/` totals **19,703 LoC** (including 6,459 LoC in `dhcpv6.rs`
  and 6,690 LoC in `tcp.rs`).
- **Simplification**: Move user-visible IPC/protocol integration scenarios out of boot-time
  `sys-io/src/self_tests/net/` into `systest` or host/native `netstack/tests/` so debug boot
  `self_tests` stay fast and strictly focused on `sys-io`-internal invariants, and prune redundant
  permutations in `netstack/tests/`.

#### S-34. [LOW] Migrate Inline Runtime Tests Out of `dns-resolver` and `wg` Crates
- **Locations**: `src/sys/dns-resolver/src/{main.rs, server.rs, dns.rs, config.rs, bridge.rs,
  order.rs}`; `src/sys/tools/wg/src/motor_files.rs:193`.
- **Current complexity**: `src/sys/dns-resolver/src/` still embeds `self_test()` functions inside
  runtime modules, and `src/sys/tools/wg` retains inline `#[cfg(test)] mod tests`, sidecar
  `*_tests.rs` files under `src/`, and a `fail_write_for_test` production hook
  (`motor_files.rs:193`).
- **Simplification**: Relocate `dns-resolver` and `wg` tests into `<crate>/tests/` and remove
  `fail_write_for_test` to match the repository-wide `AGENTS.md` test separation bar.

#### S-35. [LOW] Fix Stale `on_channel_error` Comment and Retired Plan References in Comments
- **Locations**: `src/sys/sys-io/src/runtime/mod.rs:58-72`;
  `src/sys/lib/rt.vdso/src/rt_alloc.rs:107`; `src/sys/sys-io/src/runtime/net/socket/tcp.rs:128`;
  `src/sys/sys-io/src/runtime/net/stats.rs:125`; `src/tests/full-native-test.sh:208`;
  `src/tests/cross-test.sh:2480`; `src/sys/lib/frusa/src/tests.rs:872`.
- **Current complexity**: `on_channel_error` (`runtime/mod.rs:58-72`) documents that a server-page
  double free panics `sys-io`, whereas the code unconditionally terminates the remote peer
  (`SysCpu::kill_remote`) for all `FreeingUnusedPage` errors; additionally, comments across the
  six runtime/test files listed above still cite retired plan documents (the deleted networking
  follow-up plan or `docs/plans/future-work.md`).
- **Simplification**: Update `on_channel_error`'s doc comment to match its kill-peer behavior and
  point stale plan comments to `docs/plans/active-backlog.md` (or make the comments self-contained).

#### S-36. [LOW] Restore Private `handles` and `utcb` Module Visibility in `uspace::process`
- **Locations**: `src/sys/kernel/src/uspace/process.rs:3-4`;
  `src/sys/kernel/src/self_tests/process.rs:17-18, 37-244`.
- **Current complexity**: `uspace/process.rs:3-4` exposes `pub(crate) mod handles;` and
  `pub(crate) mod utcb;` crate-wide solely for moved tests in `src/self_tests/process.rs`
  (follow-up to **S-12**), widening production visibility for tests contrary to `AGENTS.md`.
- **Simplification**: Restore private `mod handles;` and `mod utcb;` visibility in
  `uspace/process.rs` and exercise handle-table and UTCB invariants through existing `Process` /
  `Thread` / `sys_obj` interfaces (pruning tests coupled solely to private internals).

#### S-37. [LOW] Remove Unused `StaticPerCpu` `GDT` Table in `arch::x64::gdt`
- **Locations**: `src/sys/kernel/src/arch/x64/gdt.rs:11, 49-50, 77-96` (`:82-90`).
- **Current complexity**: `gdt_init()` allocates and populates
  `static GDT: StaticRef<StaticPerCpu<GlobalDescriptorTable>>` (`gdt.rs:49-50, 82-90`, retained
  across **S-11**), but `GDT` is never read anywhere after `gdt.load()`.
- **Simplification**: Delete `static GDT` and its `StaticPerCpu` allocation in `arch/x64/gdt.rs`,
  and load the leaked `GlobalDescriptorTable` directly in `gdt_init()`.

#### S-38. [LOW] Deduplicate Process Kill Transition via `Process::die`
- **Locations**: `src/sys/kernel/src/uspace/process.rs:753-775`.
- **Current complexity**: `Process::kill` (`process.rs:753-761`) locks `target.inner`, transitions
  alive status to `ProcessStatus::Exiting(u64::MAX)`, and posts
  `ThreadKilledReason::ProcessKilled` inline, duplicating `Process::die()` right below it
  (`:766-775`).
- **Simplification**: Replace the inline kill block in `Process::kill` with `target.die()`.

#### S-39. [LOW] Document `moto-sdk 0.3.1` Fallible `BlockCache` API Changes
- **Locations**: `src/sys/lib/moto-sdk/README.md:11-24`; `docs/crates.md:109-123`;
  `img_files/motor-toolchain/user/lib/www/rust.html:538-558`;
  `src/sys/lib/moto-sdk/src/async_fs/block_cache.rs:88, 204, 220, 300, 306, 1084`.
- **Current complexity**: The `moto-sdk 0.3.1` release notes omit the fallible
  `async_fs::block_cache` API changes landed in **IO-17**: replacing `BlockHolder::new` with
  `BlockHolder::try_new` (plus `CheckpointedBlock::try_new_unshared`) and returning `Result` from
  `CheckpointedBlock::block_mut`, `CachedBlock::block_mut`, `CachedBlock::clear`, and
  `BlockCache::get_empty_block`.
- **Simplification**: Add migration notes for the fallible `BlockCache` / `BlockHolder` API changes
  to `src/sys/lib/moto-sdk/README.md` and keep `docs/crates.md` and
  `img_files/motor-toolchain/user/lib/www/rust.html` in sync per `AGENTS.md` Note 6.

---

## 4. GitHub Issue 52

These items stem from https://github.com/moturus/motor-os/issues/52.

#### RT-22. [MEDIUM] `IoPage::bytes_mut(&self)` & Duplicate `get_remote_page` `&mut [u8]` Aliasing
- **Locations**: `src/sys/lib/moto-sdk/src/ipc/io_channel.rs:367-384, 902-904, 1123-1129,
  1380-1386, 1430-1433, 1612-1614, 1888-1890`.
- **Mechanism**:
  1. `IoPage::bytes_mut(&self) -> &mut [u8]` delegates to `RawChannel::page_bytes`
     (`#[allow(clippy::mut_from_ref)]`), allowing safe Rust to obtain multiple overlapping
     `&mut [u8]` (or `&[u8]` + `&mut [u8]`) slices to the same 4 KiB channel page simultaneously
     (`noalias` UB).
  2. Even with `IoPage::bytes_mut(&mut self)`, safe
     `{ClientConnection, ServerConnection, Sender, Receiver}::get_remote_page(&self, index)` does
     not track locally live recovered peer pages, allowing safe code to call `get_remote_page(idx)`
     twice and hold two distinct `mut IoPage` instances aliasing the same peer page before either
     drops.
- **Fix**: Change `IoPage::bytes_mut` to take `&mut self`, and reject duplicate concurrent
  `get_remote_page` recoveries of the same peer page (or restrict remote pages to non-`&mut`
  access) so safe code cannot construct two live mutable handles to one page.

#### RT-23. [MEDIUM-HIGH] Unsound Typed Reinterpretation & Unmapped Access in `ipc::sync` & `stats`
- **Locations**: `src/sys/lib/moto-sdk/src/ipc/sync.rs:29-44, 322-340, 401-430, 451-464, 533-551`;
  `src/sys/lib/moto-sdk/src/stats/mod.rs:134-153`; `src/sys/lib/moto-sdk/src/sys_io/stats.rs:14-56`;
  `src/sys/sys-io/src/runtime/net/stats.rs:972-981`.
- **Mechanism**:
  1. **Arbitrary-type & over-aligned reinterpretation**: `ClientConnection::{req, resp}` and
     `LocalServerConnection::{req, resp}` accept any `T: Sized`, checking only
     `size_of::<T>() <= channel_size` (neither bit-pattern validity nor
     `align_of::<T>() <= PAGE_SIZE_SMALL`), allowing safe Rust to reinterpret channel bytes as
     `&T`/`&mut T` for types with bit invariants (`&'static u8`, `bool`, `NonZero*`, `enum`s) or
     alignment `> 4096`. `moto_sdk::stats::{encode_pods, decode_pods}` has the same soundness flaw
     with `T: Copy` (and divides by zero on ZSTs).
  2. **Unconnected server page fault**: `LocalServerConnection::new` (`pub fn`) reserves unmapped
     virtual address space (`flags = 0`) until a client connects, yet safe `data()`, `data_mut()`,
     `req()`, and `resp()` never check `self.connected()`, faulting (`#PF`) when called before
     connection.
  3. **Cross-process UB in `sys-io`**: `TcpSocketStatsV1` embeds Rust `enum`s `TcpState` (`0..=7`)
     and `TcpProtocolState` (`0..=10`), and `sys-io`'s unprivileged `CMD_TCP_STATS` handler forms
     `&mut GetTcpSocketStatsResponse<MAX_TCP_SOCKET_STATS>` directly over the client-writable shared
     page before overwriting only `0..stats.len()` — allowing an unprivileged client pre-filling
     its page with `0xFF` to trigger invalid-discriminant UB in `sys-io`.
- **Fix**: Bound `ipc::sync` typed accessors and `stats::{encode_pods, decode_pods}` by an `unsafe`
  POD/wire-type contract enforcing any-bit-pattern validity, no uninitialized padding writes, and
  `align_of::<T>() <= PAGE_SIZE_SMALL` (e.g. `bytemuck::Pod` once `RequestHeader`/`ResponseHeader`
  store `seq` as raw `u64` accessed via `AtomicU64::from_ptr`, or a dedicated `unsafe` wire trait);
  replace `enum` fields on `TcpSocketStatsV1` with raw integer wire fields + explicit padding
  (matching `moto-dns`); and check `self.connected()` before exposing `LocalServerConnection`
  buffers.

#### RT-24. [MEDIUM] `GetTcpSocketStatsResponse::socket_stats` Overflow & Slice Provenance UB
- **Locations**: `src/sys/lib/moto-sdk/src/sys_io/stats.rs:205-258`.
- **Mechanism**:
  1. **Unchecked arithmetic overflow**: `GetTcpSocketStatsResponse::socket_stats` computes
     `(self.num_results as usize) * size_of::<TcpSocketStatsV1>()` and `start_addr + len` without
     checked arithmetic; with overflow checks disabled, large `num_results` wraps past the page-end
     check and passes an oversized count to `slice::from_raw_parts` (and with overflow checks
     enabled, panics instead of returning `Err`; see also **RT-4** for `ipc::sync::RawChannel`).
  2. **Provenance UB for `2 <= num_results <= 56`**: `IoStatsService::get_tcp_socket_stats` calls
     `self.conn.resp::<GetTcpSocketStatsResponse<1>>().socket_stats()`, forming
     `&GetTcpSocketStatsResponse<1>` (`[TcpSocketStatsV1; 1]`, 72-byte field provenance) and calling
     `slice::from_raw_parts(..., num_results)` to read up to 56 entries past the borrowed `[T; 1]`
     object (Stacked/Tree Borrows UB whenever `>= 2` TCP sockets exist).
- **Fix**: Remove `<const N: usize>` and `unsafe { slice::from_raw_parts(...) }` from
  `GetTcpSocketStatsResponse`, using a fixed `[TcpSocketStatsV1; MAX_TCP_SOCKET_STATS]` array,
  validating `self.num_results <= MAX_TCP_SOCKET_STATS as u64`, and returning
  `&self.socket_stats[..self.num_results as usize]` in safe Rust (matching
  `ListExternalNetDevicePidsResponse::pids`).

---

## 5. Test Gates, Coverage & Open Investigations

### 5.1 `full-test.sh --all-debug` Blockers

#### T-1. [MEDIUM-HIGH] System OOM Fixture Recovery-Round and Child-Wait Assertions
- **Locations**: `src/sys/tests/systest/src/oom.rs:470-480, 614-631, 698-745`;
  `src/sys/kernel/src/mm/phys_blocks/policy.rs:95-103`;
  `src/sys/kernel/src/mm/allocation.rs:164, 183`.
- **Mechanism**: **Partially mitigated** (commit `a222931a` relaxed `runs == runs + 1` to
  `(1..=4).contains(&run_delta)`), leaving two open defects: (1) kernel OOM recovery exits
  `Killing` as soon as `free >= 768` while the large victim (`8192` pages) is still freeing memory
  asynchronously, so the resumed `System` child's 576-page allocation (or a 512-page block charge
  under RAM FS) can dip free pages back below 512 and trigger extra zero-kill runs while
  `pending_victim` finishes — making `(1..=4)` an empirical guess rather than a proven invariant;
  and (2) the parent samples `in_map(debug, child_tid)` in a `sched_yield()` loop (`oom.rs:614-631`)
  to detect `OomWait` before running `system_probes` and asserting `parked && completed`
  (`:719, 743`), which flakes if victims exit and wake the child before the parent samples it.
- **Fix**: Assert the exact victim-selection invariant (`kills == kills_before + 5`, all 4 small
  victims + the large victim exited, `free_before_go + small_resident_pages < 768`,
  `run_delta >= 1`) or decide whether kernel recovery should wait for `pending_victim` teardown so
  `run_delta == 1`. Replace parent polling of `in_map` with deterministic synchronization (e.g.,
  pausing a victim or using a deterministic kernel self-test / victimless-park fixture for
  `OomWait` wake isolation).

#### T-2. [MEDIUM-HIGH] `rt.vdso` `DEBUG` Records in Exact Command-Output Comparisons
- **Locations**: `src/sys/lib/rt.vdso/src/util/logging.rs:13-43, 83-90` (`LevelFilter::Debug` under
  `debug_assertions` written to `stderr_pipe()`); routine emitters at
  `src/sys/lib/rt.vdso/src/{rt_fs.rs:286, 1680, 1705, 1890, rt_process.rs:506, 588}`; affected
  Rush tests at `src/bin/rush/tests/{phase0.rs:69, phase3.rs:439, 481, 513, 523, phase5.rs:434,
  phase6.rs:256-288, 511-512, 843, 874-878, shared_input.rs:70}`; affected `rmux` pane tests at
  `src/bin/rmux/tests/motor/terminal.rs:88-100`; ad-hoc workarounds at
  `src/sys/tools/sysbox/tests/utilities.rs:45-80`,
  `src/sys/tests/wasm-smoke-suite/src/output.rs:8-60`, `src/tests/cross-test.sh:2500-2503`.
- **Mechanism**: In debug builds, `rt.vdso` enables `LevelFilter::Debug` and writes records directly
  to `stderr_pipe()`. Routine first-FS (`AsyncFsClient created.`) and `spawn` debug records pollute
  command `stderr`, breaking exact `stderr` comparisons in Rush tests and shifting cursor rows /
  corrupting paint checks (`c.bytes == b"x"`) in `rmux` pane tests.
- **Fix**: Fix at the source rather than adding more test filters: default `rt.vdso`'s `MotoLogger`
  to `LevelFilter::Info`/`Warn` even in debug builds (or demote routine lifecycle logs to
  `log::trace!`), with opt-in debug output via an environment variable (e.g., `MOTO_RT_LOG=debug`)
  or kernel log routing. Then run the remaining native suites in both capability profiles and delete
  the ad-hoc test filters (**S-29** and `wasm-smoke-suite/src/output.rs`).

#### T-3. [MEDIUM-HIGH] Wasm Role Matrix and Editor Deadlines on Debug Images
- **Locations**: Wasm matrix: `src/sys/tests/wasmtime-smoke/src/native/http/service.rs:71-73`
  (120 s `roles-result` wait), `src/sys/tests/wasmtime-smoke/src/native/roles.rs:26-27, 41-135`
  (4 roles × 13 commands + 2 HTTP servers), `src/sys/tests/wasm-smoke-suite/src/lib.rs:17`,
  `src/tests/cross-test.sh:4128-4134` (already passes `MOTOR_TEST_IMAGE_PROFILE=$BUILD`). Editor:
  `src/sys/tests/toolchain/tests/editor.rs:111, 131, 206` (`Editor::text` 20 s, `Editor::log` 60 s,
  `Editor::close` 20 s) called from `src/sys/tests/toolchain/tests/helix.rs:316-331`.
- **Mechanism**: Both `service.rs:71` (120 s for all 60 Wasm sub-workflows) and `editor.rs:111, 206`
  (20 s for post-save UI diagnostic rendering / editor close) hardcode release-calibrated deadlines
  even when running on unoptimized debug images, where the 4-role Wasm matrix takes ~180–210 s and
  `rust-analyzer` + Helix UI refresh can exceed 20 s.
- **Fix**: Profile debug overhead first (checking whether `javy build` / `wasmtime compile` are
  redundantly repeated across all 4 roles or if a real debug slowdown exists). Per `AGENTS.md` Note
  1, do not mask hangs with blind global timeout bumps: keep strict release deadlines (`120 s` /
  `20 s`) as performance bounds, and either eliminate redundant debug work in the 4-role matrix or
  set explicit, profile-measured debug budgets keyed on `MOTOR_TEST_IMAGE_PROFILE=debug`.

### 5.2 Test Coverage & Small-Guest Gates

#### T-4. [MEDIUM] Native Filesystem, Netstack, and Allocator Unit-Test Coverage
- **Locations**: `motor-fs`: `src/sys/lib/motor-fs/Cargo.toml:23-29`,
  `src/sys/lib/motor-fs/src/{lib.rs:42, tests.rs:1-80}` (6,096 LOC using `tokio` +
  `AsyncFileBlockDevice`), `src/sys/lib/motor-fs/tests/committer.rs:1-80` (already dual-platform via
  `LocalRuntime` + in-memory `Device`), `src/tests/full-native-test.sh:183-189`. `netstack`:
  `src/tests/full-native-test.sh:203-211`. `frusa`: `src/sys/lib/frusa/src/tests.rs:870-895`
  (`stress_test` ignored on Motor OS release).
- **Mechanism**: (1) `motor-fs/src/tests.rs` depends on `tokio` and host `AsyncFileBlockDevice`, so
  native Motor OS runs only `--test committer`. (2) `netstack` unit tests are skipped on native
  Motor OS release due to ~3.5 min Lorry release build cost. (3) `frusa::tests::stress_test` runs 8
  threads × 1M steps with allocations up to 8 MiB, triggering millions of raw
  `SysMem::alloc`/`free` TLB shootdowns because `Frusa4K` caches only `<= 4 KiB` (**P-32**).
- **Fix**: (1) Port `motor-fs/src/tests.rs`'s fixture to `LocalRuntime` + a disposable
  Motor OS-capable in-memory/file block device (matching `tests/committer.rs`) and enable full
  `motor-fs` unit tests in `full-native-test.sh`. (2) Split `frusa::tests::stress_test` into a
  slab-focused `<= 4 KiB` concurrent stress test (run on Motor OS release) plus a bounded
  large-allocation test (re-evaluating after **P-32**). (3) Track native release build cost for
  `netstack` and update stale `docs/plans/future-work.md` comments in `full-native-test.sh:208` and
  `frusa/src/tests.rs:872` (**S-35**).

#### T-5. [LOW] Wasm Suite on Below-256-MiB Guests
- **Locations**: `src/tests/cross-test.sh:3334, 4083-4084` (`MOTO_MEMORY_MIB=256` in `cross_wasm`);
  `src/sys/sys-io/src/runtime/mod.rs:25-38` (`guest_ram_mib()` adds 10 MiB,
  `SMALL_GUEST_MIB = 256`); below-256-MiB branches at `src/sys/sys-io/src/runtime/{fs.rs:48,
  net/config.rs:209-216, net/socket/tcp.rs:133}`; `src/sys/tests/javy-smoke/src/inputs.rs:27-34`
  (96 MiB linear memory).
- **Mechanism**: Because `guest_ram_mib()` computes `(available >> 20) + 10`, `MOTO_MEMORY_MIB=256`
  evaluates `ram_mib >= 256` and never exercises `sys-io`'s `< 256 MiB` policies (smaller block
  cache, quartered TCP limits, 64 KiB TCP rings), while debug `javy build` exceeds 224 MiB RAM.
- **Fix**: Decide whether release `cross_wasm` should run at `MOTO_MEMORY_MIB=224` (keeping `256`
  for debug images) or whether `sys-io`'s `< 256 MiB` net/fs limits should be covered in a dedicated
  small-guest gate alongside the existing 128 MiB block-cache check (`cross-test.sh:3334`).

#### T-6. [LOW] 96 MiB `systest` Suite Scope
- **Locations**: `src/sys/tests/systest/src/spawn_wait_kill.rs:414-434` (`CHILDREN = 32`, asserts
  all exit `success()`); callers at `src/sys/tests/systest/src/lib.rs:2314, 2616`.
- **Mechanism**: `test_first_calls_at_once` spawns 32 concurrent `systest` children to saturate
  `sys-io`/`dns-resolver` listener pools and requires every child to exit `0`. On a 96 MiB guest,
  32 simultaneous `systest` working sets exceed RAM, causing the kernel OOM killer to terminate
  children and fail the assertion.
- **Fix**: Decide whether 96 MiB must run the full `systest` suite (vs. documenting `>= 128 MiB` for
  full `systest` and a minimal subset at 96 MiB), or scale `CHILDREN` based on
  `MemoryStats::get().available` while keeping `CHILDREN` well above listener pool depth (e.g.,
  12–16 on `< 128 MiB` guests) so listener-refill saturation stays covered without triggering OOM.

#### T-7. [MEDIUM] One-vCPU Poll Contention Coverage
- **Locations**: `src/sys/tests/systest/src/poll.rs:658-790, 799-840`
  (`test_add_races_source_close`, `test_registration_races_source_close` tight `hammer` threads);
  `src/sys/lib/rt.vdso/src/runtime.rs:857-958` (`registry.pollees`);
  `src/sys/lib/moto-rt/src/mutex.rs:64-104` (non-fair barging futex mutex).
- **Mechanism**: Both tests run an unthrottled `hammer` thread calling `poll::add`/`del` in a tight
  loop on `registry.pollees` (`moto_rt::mutex::Mutex`). Because `moto_rt::mutex::Mutex` releases
  with `UNLOCKED` + `futex_wake` without ownership handoff, on 1 vCPU the `hammer` thread keeps
  running for its remaining scheduler tick and barges back into the mutex before the woken waiter
  runs, forcing repeated re-parks and inflating 1-vCPU test runtime.
- **Fix**: Preserve 1-vCPU contention coverage rather than weakening the test. Evaluate at the root
  cause whether `moto_rt::mutex::Mutex` (vetted per `AGENTS.md` Note 4) or kernel futex wake
  scheduling should provide bounded fairness/handoff under 1-vCPU contention, and ensure `hammer`
  stops cleanly between rounds without spinning away whole ticks after the race window closes.

#### T-8. [MEDIUM-HIGH] WireGuard Under Sustained UDP Load (`systest wireguard-load`)
- **Locations**: `src/tests/cross-test.sh:2477-2480` (disabled `systest wireguard-load`);
  `src/sys/tests/systest/src/wireguard_load.rs:1-77` (2 s 1372-byte UDP flood + FS R/W + single
  1 s ICMP echo); `src/sys/sys-io/src/runtime/net/icmp.rs:1-256`;
  `src/sys/lib/virtio-async/src/virtio_queue.rs`.
- **Mechanism**: `wireguard-load` remains disabled in `cross-test.sh:2477`. Under a 2 s UDP flood +
  FS I/O, any VirtIO RX replenishment/TX kick stall or host-tap tail drop while `sys-io` is off-CPU
  drops the single unretried ICMP echo reply.
- **Fix**: Run `systest wireguard-load` with instrumentation capturing VirtIO RX/TX ring indices,
  `avail_event`, host tap drops, `sys-io` off-CPU intervals, and ICMP counters to verify whether any
  RX-progress stall remains. Re-enable `systest wireguard-load` in `cross-test.sh:2477` only after
  fixing any remaining RX stall (per `AGENTS.md` Note 1, do not mask stalls with ICMP retries or
  longer timeouts).

#### T-9. [MEDIUM] `sys-io` Listener Registration OOM Backoff and Recovery Coverage
- **Locations**: `src/sys/sys-io/src/runtime/fs.rs:491-536` (`spawn_fs_listeners`),
  `src/sys/sys-io/src/runtime/net.rs:554-597` (`spawn_new_listener`),
  `src/sys/lib/moto-sdk/src/ipc/io_channel.rs:2091-2131` (`listen`, `listen_with_ready`),
  `src/tests/core-test.sh` / `src/tests/cross-test.sh` (System OOM checks).
- **Mechanism**: `fs.rs` runs 8 permanent iterative listener tasks that sleep 100 ms on
  `ServerConnection::create` errors (`E_OUT_OF_MEMORY`) and gate startup on
  `io_channel::listen_with_ready`, without test-only dependency-injection hooks (`AGENTS.md` Note
  7). Because slot 0 succeeds synchronously on normal boots and exhausting kernel memory or
  `sys-io`'s handle table inside live `sys-io` boot self-tests is unsafe, the
  `ServerConnection::create` OOM backoff, startup retry wait, and post-OOM listener replenishment
  paths lack direct automated test coverage.
- **Fix**: Exercise `sys-io` FS and NET listener replenishment under real memory exhaustion in an
  isolated small-guest / OOM integration test (alongside the System OOM checks or **S-3**),
  verifying that `sys-io` does not spin during listener registration OOM and recovers full accept
  capacity once memory pressure clears, without adding test-only abstraction layers to `sys-io`.

#### T-10. [MEDIUM] Guest Coverage: SYN Cookies, Multi-Listener Backlog, & Queued-Accept Exit
- **Locations**: `src/sys/tests/systest/src/tcp.rs:3195-3266`;
  `src/sys/sys-io/src/self_tests/net/mod.rs:2539-2691`; `src/tests/cross-test.sh`.
- **Mechanism**: SYN-cookie overflow/promotion is tested only in host `moto-netstack/tests/tcp.rs`,
  `systest` exercises `max_backlog_per_listener` on a single listener rather than
  `max_backlog_global` across multiple listeners over real cross-process IPC, and queued-accept
  revocation when a client process exits mid-accept lacks a multi-process `systest` regression test.
- **Fix**: Add guest `systest` / `cross-test.sh` cases covering end-to-end SYN-cookie restoration
  through `sys-io` + `rt.vdso`, multi-listener `max_backlog_global` saturation across processes, and
  child process termination with a `TcpListenerAccept` request queued (including under reply-ring
  backpressure).

#### T-11. [LOW] Malformed `sys-net.toml` Boot, Undersized TX Queue, `rdrand`, & Checksum Tests
- **Locations**: `src/tests/cross-test.sh:3107, 3216-3266`;
  `src/sys/lib/virtio-async/src/virtio_net.rs:97-105, 125-204, 273-280`;
  `src/sys/lib/rt.vdso/src/main.rs:269-300` (`fill_random_bytes` 10-attempt `RDRAND` retry loop;
  single-step `rdrand()` in `src/sys/lib/moto-sys/src/lib.rs:84-94`).
- **Mechanism**: `cross-test.sh` `reject_guest` boots malformed `sys-fs.toml` images but never a
  malformed `sys-net.toml` image; `virtio_net.rs` checks `tx_queue_size < MAX_TX_DESCS` (`18`) only
  via compile-time `const` assertions rather than testing `NetDevice::init` rejection, and lacks
  dedicated unit tests for `maybe_set_needs_csum` Ethernet/IPv4/IPv6 pseudo-header seeding and
  fragment fallbacks; and `rdrand` retry handling has no unit test when modified.
- **Fix**: Add a malformed-`sys-net.toml` fail-stop boot check alongside `reject_guest` in
  `cross-test.sh` and unit tests in `virtio-async/tests/` covering undersized TX queue rejection and
  `maybe_set_needs_csum` packet variants.

#### T-12. [LOW] UDP TX Drop, Fragmented RX Limit, & Non-Self-Sourced IPv6 NA Tests
- **Locations**: `src/sys/sys-io/src/runtime/net/socket/udp.rs:633-638, 711-714`;
  `src/sys/lib/moto-sdk/src/io_internal/udp_queues.rs:288-303`;
  `src/sys/sys-io/netstack/src/iface/interface/ipv6.rs:1245-1290`.
- **Mechanism**: Existing tests assert only `udp_tx_buffer_full_drops == 0` on happy paths without
  exercising `udp::SendError::BufferFull` or `tx_queue` overflow accounting; no `moto-sdk` test hits
  `UDP_QUEUE_MAX_BYTES` (`256 KiB`) mid-fragmented UDP datagram delivery; and all IPv6 Neighbor
  Advertisement tests use outer `ip_repr.src_addr == target_addr` rather than valid RFC 4861 §7.1.2
  router/proxy advertisements where `src_addr != target_addr`.
- **Fix**: Add targeted tests in `moto-netstack/tests/`, `moto-sdk/tests/`, and `systest` covering
  non-zero `udp_tx_buffer_full_drops`, fragmented UDP RX limit enforcement, and
  `src_addr != target_addr` Neighbor Advertisements.

#### T-13. [MEDIUM] Deterministic Offline Negative and Partial-Family-Failure DNS Test Fixture
- **Locations**: `src/sys/dns-resolver/src/main.rs:412-430, 463-474`;
  `src/sys/dns-resolver/src/bridge.rs:146-171`; `src/sys/dns-resolver/src/dns.rs:492-531`.
- **Mechanism**: `dns-resolver`'s `ipc_self_test` queries live external DNS for
  `"motor-os-resolver-does-not-exist.invalid"` with a 30 s retry loop, and local
  `transport_self_test` exercises only positive UDP/TC->TCP responses — leaving
  `NXDOMAIN`/`NODATA` across both families and `merge_failures` (one family returning
  `SERVFAIL`/timeout while the other returns `NXDOMAIN` or a valid record) without a deterministic
  local fixture.
- **Fix**: Replace the live `.invalid` lookup with a deterministic local loopback mock-DNS fixture
  covering name-wide `NXDOMAIN`/`NODATA` and single-family `SERVFAIL`/timeout combinations without
  external network access.

#### T-14. [MEDIUM] Confirm Worker Park Before Closing & Rebinding in `systest::tcp`
- **Locations**: `src/sys/tests/systest/src/tcp.rs:3733-3820` (`:3744-3779`), `3822-3964`
  (`:3832-3887, 3889-3946`); `src/sys/tests/systest/src/lib.rs:173-181` (`parked_in_wait`).
- **Mechanism**: Both `test_tcp_listener_close_wakes_accept_and_rebinds` (`tcp.rs:3744-3779`) and
  `test_tcp_stream_close_wakes_blocked_io` (`:3832-3887` for `read()`, `:3889-3946` for `write()`,
  added in **RT-12**) use sleep-based polling/retry loops (`5 * (attempt + 1) ms` / `5 ms`) instead
  of confirming the worker is parked. In `test_tcp_listener_close_wakes_accept_and_rebinds`, a late
  `acceptor` worker can enter `moto_rt::net::accept(fd)` after `drop(listener)` and
  `TcpListener::bind(addr)` (`:3757-3761`) reuses the closed numeric `fd`, hanging forever in
  `accept` on `rebound`.
- **Fix**: Confirm worker parking via `systest`'s existing `crate::parked_in_wait`
  (`SysRay::dbg_get_thread_data_v1`, adding zero production test hooks per `AGENTS.md`) before
  closing the descriptor across `accept()`, `read()`, and `write()`, and avoid reusing the closed
  numeric `fd` while an unconfirmed worker could still enter `accept()`, removing the sleep/retry
  loops.

#### T-15. [MEDIUM] Isolate `active_threads` Baseline From Prior Joined Worker in `systest::threads`
- **Locations**: `src/sys/tests/systest/src/threads.rs:20-51` (`:22`), `416-428` (`:417-418`);
  `src/sys/kernel/src/uspace/process.rs:843, 2411, 2425`.
- **Mechanism**: `run_all_tests` (`threads.rs:417-418`) runs `test_active_threads_counter()`
  immediately after `test_thread()` joins its worker. Because kernel `Thread::on_thread_exited`
  wakes `join_object` (`process.rs:2411`) before calling `owner.on_thread_exited` (`:2425`, which
  decrements `active_threads` at `:843`), `baseline` at `threads.rs:22` can include the
  still-exiting worker from `test_thread()`, causing the `+ 1` or return-to-`baseline` assertions
  to fail once that worker finishes exiting.
- **Fix**: Run `test_active_threads_counter` in an isolated child process with no prior threads so
  the baseline is deterministically `1`.

#### T-16. [LOW] Move `tcp_connect_deadline_precision` Timing Check to Simulated Clock
- **Locations**: `src/sys/sys-io/src/self_tests/net/mod.rs:4435-4562` (`:4499-4547`);
  `src/sys/sys-io/netstack/tests/tcp.rs`.
- **Mechanism**: `tcp_connect_deadline_precision` (`self_tests/net/mod.rs:4499-4547`, added in
  **IO-37**) spends up to `20 ms` sleeping on a real wall clock during every debug VM boot
  (`:4545-4547`) and asserts `short_timeout >= 5 ms` (`:4517-4519`), assuming `< 15 ms` of
  scheduling jitter between computing `deadline` and inspecting the socket.
- **Fix**: Move the simulated-clock deadline-window and post-deadline `RST` timing assertions into
  `moto-netstack` (`src/sys/sys-io/netstack/tests/tcp.rs`) without adding clock-injection hooks to
  `sys-io` production code per `AGENTS.md`, keeping `sys-io` boot self-tests free of wall-clock
  sleeps and scheduling-jitter flakiness (pairing with **S-33**).

### 5.3 Open Failure Investigations (Unconfirmed Root Cause)

#### INV-1. [MEDIUM] Occasional Loopback Resets in Debug `systest`
- **Locations**: Tests: `src/sys/tests/systest/src/poll.rs:103-163`,
  `src/sys/tests/systest/src/net_driver.rs`. Reset paths:
  `src/sys/sys-io/src/runtime/net/socket/tcp.rs:1295-1433`,
  `src/sys/sys-io/src/runtime/net/orphan.rs`, `src/sys/sys-io/src/runtime/net.rs`,
  `src/sys/sys-io/netstack/src/socket/tcp.rs:3117-3142`,
  `src/sys/lib/moto-sdk/src/io/net/channel.rs`,
  `src/sys/lib/rt.vdso/src/net/rt_tcp.rs` (**RT-12**, fixed).
- **Mechanism**: Six distinct branches in `MotoSocket::close_tcp_socket_sync`
  (`socket/tcp.rs:1295-1433`) and netstack (`netstack/src/socket/tcp.rs:3117-3142`) can emit RST on
  loopback close: `linger_ms == Some(0)`, unread RX (including prefetched SDK bytes),
  `dead_client && is_passive_unadmitted()`, `OrphanQueue` cap/OOM eviction (reachable under eager
  `1 -> 0` channel teardown / **P-11** and duplicate sweeps / **IO-41**), `DEFAULT_LINGER_MS` 30 s
  expiry, and `RxClosure` post-close payload RST. **P-11** and **IO-41** remain open intersections
  (**IO-36** and **RT-12** are `[FIXED]`).
- **Fix**: Add a `ResetReason` enum + diagnostic log/counters across `close_tcp_socket_sync`,
  `reclaim_tcp_socket`, `OrphanQueue` eviction/expiry, and netstack `RxClosure` RSTs recording
  `(socket_id, reason, recv_queue, send_queue, tx_queue_len, dead_client_orphans, protocol_state)`.
  On recurrence, fix the identified branch (alongside **P-11**/**IO-41**) with a deterministic
  regression test.

#### INV-2. [HIGH] Native Lorry Self-Build Stall
- **Locations**: Lorry: `src/bin/lorry/src/{executor.rs:447-520, 1147, process.rs:117-170,
  motor_child.rs:200-245}`; harness: `src/tests/cross-test.sh:336-358`; open shared-stall vectors:
  **IO-14** (`elf.rs:175-260`, fixed), **IO-17** (`block_cache.rs:55-59`, fixed), **RT-9**
  (`runtime.rs`, fixed), **RT-25** (`pool.rs:77-176`); diagnostic limit:
  `src/sys/kernel/src/uspace/sys_ray_dbg.rs:140-165` (`has_ancestor` at `:152`).
- **Mechanism**: A blocked `rustc` or pipe EOF issue in `process.rs:135-168` alone cannot freeze a
  separate SSH status query. A shared stall implies a `sys-io`/VirtIO single-thread stall
  (**IO-14** is fixed), a `russhd` runtime stall (**RT-25**; **RT-9** is fixed), or an undetected
  kernel/OOM wait stall. Note that `sys_ray_dbg.rs:152` blocks `mdbg print-stacks 2` (`sys-io`)
  from shells descended from `sys-io`.
- **Fix**: Fix remaining open whole-runtime stall bugs (**RT-25**) first (**IO-14**, **IO-17**,
  and **RT-9** are fixed). On recurrence, capture from the serial console: `ps`, `top`, `free`,
  `ss`, `stats`, and `mdbg print-stacks` for `lorry`, its worker, `rustc`, and `russhd`, plus
  `sys-io` (PID 2) stacks via VMM/GDB; add opt-in tracing in `lorry` (`executor.rs`, `process.rs`)
  for unit ID, child PID, pipe EOF timestamps, and `child.wait()`.

#### INV-3. [MEDIUM-HIGH] `strobe` Logging Rotation RPC Stall
- **Locations**: `src/sys/strobe/src/logging.rs:163-199, 251-345` (`sync_channel(64)` at `:328`,
  `max_connections = 11` at `:332`); `src/sys/strobe/src/io_thread.rs:46-105, 158-165, 324-419`
  (**P-2**); `src/sys/lib/moto-sdk/src/ipc/sync.rs:289-321, 647-725` (`do_rpc(None)`);
  `src/sys/tests/systest/src/logging.rs:251-295`; `src/sys/sys-io/src/runtime/fs.rs:1459`;
  `src/sys/lib/motor-fs/src/txn_log.rs:546-573`.
- **Mechanism**: Single-threaded `LogServer` blocks in `sender.send(...)` (`logging.rs:197`) once
  `io_thread`'s 64-entry `sync_channel` fills (saturated by `systest::logging::rotation`'s ~1,039
  back-to-back `do_rpc(None)` calls). If `io_thread` stalls during rotation — in `file.flush()` or
  in `available_bytes`/`reclaim_previous_logs`/`create_log_file` (each opening a fresh 64-page
  `FsClient` + `LocalRuntime`, **P-2**) — `LogServer` blocks and clients hang indefinitely while
  kernel serial logging and other services continue. **P-2** and **RT-26** remain open vectors.
- **Fix**: Add lightweight phase instrumentation in `strobe` (last `LogServer` `(handle, cmd, seq)`,
  `sender.send` vs. `ipc_server.wait`, queue depth, and `io_thread`'s active rotation/flush phase)
  logged via `moto_rt::moto_log!` on stall thresholds; on recurrence capture `mdbg print-stacks` of
  `strobe` and `systest` plus `stats`/`free`; and fix **P-2**.

#### INV-4. [MEDIUM] Host SSH Full-Duplex Channel-Send Failure
- **Locations**: `src/bin/russhd/tests/client_protocol.rs:766-835, 1071-1120`;
  `src/bin/russhd/src/client/session.rs:16-38, 437-473, 548-585`;
  `src/bin/russhd/src/client/transport.rs:252-286, 326-346`;
  `src/bin/russhd/src/main.rs:637-675`; `src/bin/russhd/src/local_session.rs:155-245`.
- **Mechanism**: Two concrete defects in the `russhd` client intersect the full-duplex test where a
  child drains large stdout and exits with stdin unread: (1) if `forward_stdin`'s
  `writer.data_bytes(...)` hits `russh::Error::SendError` before `Handler::channel_close` sets
  `channels.closed = true`, the guard `if session.is_channel_closed()` (`session.rs:463`) is `false`
  and `run_channel` fails with `Err(SendError)`; and (2) when `run_forwarding` returns `Err`,
  `run_ssh` (`session.rs:20-33`) calls `peer.abort()` *before* `peer.close().await` (causing
  `transport.rs:278-283` to swallow `Disconnect`/`Aborted`) and returns `result?` *before*
  `close?`, discarding the underlying transport error.
- **Fix**: In `session.rs:16-38`, do not discard `peer.close().await` or mask it with a premature
  `peer.abort()` when `result` is `Err`; surface both the channel error and connection-close error.
  Re-examine `session.rs:463` so `SendError` from `forward_stdin` distinguishes normal remote
  channel closure (after draining stdout) from transport death, with deterministic unit tests.

#### INV-5. [MEDIUM] VirtIO RX Monitor Intervention State Capture
- **Locations**: `src/sys/lib/virtio-async/src/virtio_queue.rs:163-212` (**IO-33**), `409-483`
  (`spawn_monitoring_task` `#[cfg(debug_assertions)]` at `:409-473` and `reclaim_task` at
  `:475-483`), `enable_irq`, `reclaim_used_and_rearm`.
- **Mechanism**: `spawn_monitoring_task` (`virtio_queue.rs:409-473`) logs only `(device_kind,
  queue_num, waiter counts, driver_used_idx, device_used_idx, cw_idx)`, omitting `used_event`,
  `next_available_idx`, `avail_event`, `kick_window`, ring flags, `event_idx_negotiated`,
  `reclaim_task`'s IRQ wake count, and per-slot `in_use_by_device`/`in_use_by_completion` flags
  (and it runs `reclaim_used_and_rearm()` *before* dumping `completion_waiters`). **IO-33** remains
  an open descriptor-waiter stall vector.
- **Fix**: Increment an `irq_wake_count: u64` counter in `reclaim_task` (`virtio_queue.rs:480-481`),
  and snapshot/log all ring indices (`driver_used_idx`, `device_used_idx`, `avail_idx`,
  `used_event`, `avail_event`, `kick_window`, flags, `event_idx_negotiated`), `irq_wake_count`,
  waiter counts, and waiting-slot ownership flags *before* calling `reclaim_used_and_rearm()`. Fix
  **IO-33** directly; never rely on the debug monitor for liveness.

#### INV-6. [HIGH] Network Loss After SSH Disconnect
- **Locations**: `sys-io` teardown/stall vectors: `src/sys/sys-io/src/runtime/net.rs`,
  `src/sys/sys-io/src/runtime/net/socket/tcp.rs` (**IO-11**, fixed). `russhd`/`rt.vdso` vectors:
  `src/bin/russhd/src/main.rs:265-277, 667-675`,
  `src/sys/lib/rt.vdso/src/runtime.rs` (**RT-9**, fixed),
  `src/sys/lib/rt.vdso/src/net/{rt_tcp.rs, pool.rs}` (**RT-12** fixed, **RT-25**). Stack capture
  limit: `src/sys/kernel/src/uspace/sys_ray_dbg.rs:140-165`.
- **Mechanism**: Symptom matches either a system-wide `sys-io`/VirtIO-net stall (teardown deadlock
  in `on_connection_done`; **IO-11** is fixed) or a `russhd`-local hang on child exit/disconnect
  (**RT-25** unnotified `NetPool` waiter; **RT-9** and **RT-12** are fixed).
- **Fix**: Fix the remaining implicated open bug (**RT-25**; **RT-9** and **RT-12** are fixed). On
  recurrence from the serial console, run `top`, `ss` (tests `sys-io:runtime` liveness), `stats`
  (`net.poll_runs`, RX/TX packet counts, `net_listeners_armed`, `clients_refused`, `tcp_sockets`),
  `ping` (loopback + gateway), `mdbg print-stacks` on `russhd` and busy user PIDs, and capture
  `sys-io` (PID 2) stacks via VMM/GDB (since `mdbg` rejects ancestor PID 2 at
  `sys_ray_dbg.rs:152`).

#### INV-7. [HIGH] Unresolved `sys-io` Abort During Listener Exhaustion (2026-09-10)
- **Locations**: Panic/abort config & hook: `src/sys/Cargo.toml:54, 57` (`panic = "abort"`),
  `src/sys/sys-io/src/main.rs:49-64`, `src/sys/kernel/src/uspace/process.rs:1017-1019, 2483-2492`.
  Remaining open infallible abort/panic sites under OOM (**IO-17** is fixed):
  `SocketSet::add`/`DemuxIndex::resync`
  (`src/sys/sys-io/netstack/src/iface/socket_set.rs:43-89, 329-352`), `LocalRuntime::spawn`
  (**P-9**), `MotoSocket::new_*` (`src/sys/sys-io/src/runtime/net/socket.rs:472-567`, `Rc::new` at
  `:491, 521, 554`), and `TcpListener::{resolve_bind_addresses, bind}`
  (`src/sys/sys-io/src/runtime/net/tcp_listener.rs:466-498, 760-784`).
- **Mechanism**: Although TCP `RingBuffer::grow_to`/`release_to`, `TcpListener::accept`, and
  `BlockCache` (**IO-17**) degrade gracefully on OOM, under extreme memory pressure
  `SocketSet::add`/`DemuxIndex::resync`, `LocalRuntime::spawn` (**P-9**), `MotoSocket::new_*`, and
  `TcpListener::{resolve_bind_addresses, bind}` can still abort `sys-io` (halting the VM). Moreover,
  Rust's alloc-error handler bypasses `std::panic::set_hook` (`main.rs:49`), and even when the panic
  hook runs under OOM, `log::error!("{info}")` (`main.rs:60`) allocates before `log_backtrace(-1)`
  (`:61`), risking a silent double-abort with no backtrace.
- **Fix**: Fix the remaining infallible OOM sites (**P-9**, `SocketSet`, `MotoSocket`,
  `TcpListener`). In `sys-io/src/main.rs:49-64`, call `moto_rt::error::log_backtrace(-1)` and log a
  stack-formatted (allocation-free) panic location + `MemoryStats` via `SysRay::log` *before* any
  heap-allocating `log::error!`. On recurrence, retain the full kernel serial log (symbolicating
  `KILLED: sys-io: backtrace:` from `process.rs:2483`) alongside `MemoryStats` and `NetStats`
  (`tcp_sockets`, `tcp_listening_sockets`, `tcp_half_open`, `tcp_accept_backlog`,
  `tcp_cookies_sent`, `device_tx_allocation_drops`).
