# Motor OS Core Crates Review (2026-12-09)

## Remote networking

External/remote audit of `moto-netstack`, `sys-io`, `virtio-async`, and `rt.vdso` for Motor OS VMs
serving public TCP traffic (such as `httpd-axum`), excluding `vsock` and `WireGuard` (2026-12-25):
- **Memory safety / RCE baseline**: `moto-netstack` enforces `#![deny(unsafe_code)]` crate-wide
  with bounds-checked wire parsers; no remote RCE or memory-corruption vectors were found. However,
  because `sys-io` compiles with `panic = "abort"` and Motor OS fail-stops when `sys-io` exits, any
  remotely reachable panic or infallible-allocation OOM in `sys-io` halts the entire VM.
- **Triage**: **RN-1**–**RN-5** are immediate-attention remote VM-halt, `httpd-axum` deadlock, or
  permanent NIC-death vectors. **RN-6**–**RN-10** are secondary protocol-integrity and
  degradation-hardening items (cannot crash the VM or freeze `httpd-axum`).
- **HTTP server baseline**: `src/bin/httpd-axum` caps active connections (`--max-active-connections
  128`, ~52 MiB active socket RAM) and enforces a 10 s first-header / HTTP/2 keepalive deadline. By
  contrast, legacy `src/bin/httpd` (`src/bin/httpd/src/main.rs:541-568`) spawns an unbounded OS
  thread per `accept()` with no connection cap or socket read/write timeouts (allowing ~3,500 idle
  slowloris connections to exhaust `ChannelBudget` `896 * 4` and ~1.4 GiB RAM) and should not be
  exposed directly to untrusted traffic without admission limits and deadlines.
- **Audited non-issues & minor protocol notes**:
  - The unhandled-error `todo!()` formerly listed in `docs/plans/networking-remaining-steps.md` is
    already fixed in `src/sys/sys-io/src/util.rs:42-44` (`_ => moto_rt::Error::Unknown`).
  - **IO-33** cannot trigger on VirtIO-net because `tx_task` (`device.rs:512-517`) pre-drains
    completions until `>= MAX_TX_DESCS` (`18`) descriptors are free before calling `post_write`,
    and `rx_task` never cancels `post_read`.
  - **IO-11** (`TcpState::tx_queue`) is per-subchannel-bounded to 16 `IoPage`s (`64 KiB`) per
    stream for `rt.vdso` servers like `httpd-axum`.
  - `challenge_ack_timer` (`1/s`, `netstack/src/socket/tcp.rs:753, 2356`) is **per-socket** rather
    than global, so blind floods cannot starve unrelated connections; note, however, that
    `tcp.rs:2762` routes only out-of-window segments with `segment_len() > 0` to
    `immediate_ack_reply`, leaving 0-byte TCP keep-alive probes (`SEQ = RCV.NXT - 1, LEN = 0`)
    sharing the 1/s per-socket budget with blind spoofed `SYN`s on a known 4-tuple (tracked in
    `docs/plans/networking-remaining-steps.md`).
  - On-link IPv6 NDP `process_ndisc` (`netstack/src/iface/interface/ipv6.rs:814`) calls
    `fill_unsolicited(ip_repr.src_addr, slla)` on incoming `NeighborSolicit` frames *before*
    checking whether `target_addr` belongs to the VM (filling free slots of the 64-entry
    `NeighborCache` from unrelated multicast NS frames and immediately overwriting cached MACs on
    NS, contrary to RFC 4861 §7.2.3; tracked in `docs/plans/networking-remaining-steps.md`).

### Immediate Attention (Remote VM Halt, Service Freeze, or NIC Death)

#### RN-1. [CRITICAL] Uncleared `SYN-RECEIVED` State on `RST` -> `LISTEN` Panics `sys-io` & Poisons Listener Options
- **Locations**: `src/sys/sys-io/netstack/src/socket/tcp.rs:2589, 2631-2637, 2866-2899, 3284-3288`;
  `src/sys/sys-io/netstack/src/socket/tcp/scoreboard.rs:182, 195, 207, 290-337`;
  `src/sys/sys-io/netstack/src/wire/tcp.rs:81-89`;
  `src/sys/sys-io/src/runtime/net/socket/tcp.rs:895-918`; tracked briefly in
  `docs/plans/networking-remaining-steps.md:8-10, 17-18`.
- **Mechanism**: When an exact-sequence `RST` hits a passive `SynReceived` socket,
  `netstack/src/socket/tcp.rs:2631-2637` sets `self.tuple = None; self.set_state(State::Listen);`
  without clearing `tx_scoreboard`, `tsval_generator`, `remote_win_shift`, `remote_mss`,
  `congestion_controller`, `last_remote_tsval`, `timer`, or `rtte`. Because `Interface::poll()`
  drains an entire VirtIO RX batch synchronously before `sys-io`'s `tcp_listen_task` runs:
  1. **Remote VM halt in ~130 packets (debug & release, zero memory pressure)**: Sending `SYN_1`
     followed by `[RST_k, SYN_{k+1}]` pairs in single RX batches re-claims the same pooled socket
     across random RFC 6528 ISNs while accumulating `[ISN_k, ISN_k + 1)` entries in
     `tx_scoreboard`. Once `SCOREBOARD_RUNS` (`64`) fills across `> 2^31` sequence space,
     `degrade_merge()` (`scoreboard.rs:307-335`) creates an inverted `TxRun`, causing
     `r.end - r.start` to panic in `wire::TcpSeqNumber::sub` (`wire/tcp.rs:86`), aborting `sys-io`
     and halting the VM.
  2. **2-packet listener & PAWS poisoning**: A single same-batch `[SYN(no_ts, no_wscale, mss=48),
     RST]` permanently strips RFC 7323 Timestamps/PAWS and Window Scaling on that pooled socket; or
     poisons `last_remote_tsval`, which — because `window_start` at `tcp.rs:2589` is `0` prior to
     `remote_seq_no` init so `TS.Recent` at `:3285` only updates for 50% of peer ISNs — causes PAWS
     to drop 3WHS `ACK`s for ~25% of subsequent visitors.
- **Fix**: Reset all per-peer handshake and transmission state (`tx_scoreboard.clear()`, `rack`,
  `rtte`, `timer`, `ack_delay_timer`, `remote_mss`, `congestion_controller`, `remote_win_scale`,
  `remote_has_sack`, `remote_win_len`, `remote_last_win`, `remote_last_ack`, `remote_last_ts`,
  `last_remote_tsval = 0`, and `remote_win_shift` from `win_shift_override.unwrap_or_else(||
  win_shift_for_capacity(rx_buffer.capacity()))`) when `SynReceived` returns to `Listen`. Note
  implementation detail: `tcp.rs:2896` currently overwrites `self.tsval_generator = None` in place
  on a timestamp-less `SYN` (losing the configured generator fn pointer), so keep a separate
  per-connection `timestamps_enabled: bool` (or `listen_tsval_generator`) so `SynReceived ->
  Listen` restores timestamps cleanly. Explicitly seed `last_remote_tsval` from `repr.timestamp` on
  passive `SYN` and active `SYN|ACK`, and add deterministic unit tests for 128 wrapped `[RST, SYN]`
  cycles and option/PAWS preservation across all `2^32` ISN/TSval quadrants.

#### RN-2. [CRITICAL] Synchronous `shutdown(Write)` Hang Against Zero-Window Peers Freezes `httpd-axum` (**IO-25**)
- **Locations**: `src/sys/sys-io/src/runtime/net/socket/tcp.rs:1525-1595, 2524-2576`;
  `src/sys/lib/rt.vdso/src/net/rt_tcp.rs:113-128`;
  `src/sys/lib/moto-sdk/src/io/net/tcp.rs:1706-1749`;
  `src/bin/httpd-axum/src/connections.rs:96-99`;
  `src/bin/rnetbench/src/main.rs:393-407` (see also **IO-25**).
- **Mechanism**: `Tokio`'s `TcpStream::poll_shutdown` invokes `std::net::TcpStream::shutdown(Write)`
  synchronously on the Tokio worker OS thread -> `rt.vdso` `setsockopt(SO_SHUTDOWN)` ->
  `block_on_sync(shutdown_async)` -> `sys-io` `TCP_OPTION_SHUT_WR`, which awaits `waiter.await`
  with no deadline until `tcp_write_task` drains all `state.tx_queue` pages into the 128 KiB
  `netstack` send ring. (In `httpd-axum`, `Admitted::poll_shutdown` at `connections.rs:97` also
  releases its 128-connection semaphore permit *before* calling `poll_shutdown`.) An external
  client opening just `N` connections (`N` = Tokio worker threads = VM vCPU count, e.g., 1–4),
  requesting any static file `> 128 KiB` (up to 192 KiB queues without blocking `write`), and
  advertising `TCP window = 0` (replying to zero-window probes so the 300 s idle timeout never
  fires) parks every Tokio worker thread in `httpd-axum` indefinitely once Hyper calls
  `poll_shutdown`.
- **Fix**: Acknowledge `TCP_OPTION_SHUT_WR` immediately once `state.tx_closed = true` is recorded
  in FIFO order behind queued TX messages (calling `sockets.tcp_close` immediately if `tx_queue` is
  empty, otherwise letting `tcp_write_task` drain `tx_queue` and queue `FIN` asynchronously), drop
  the unused `shutdown_waiters` vector from `TcpState`, wake blocked `TcpStream::write_async`
  callers on `tx_closed`, add a deterministic zero-window `sys-io` self-test, and re-enable
  `rnetbench::timed_write_interrupts_blocking_io` (resolving **IO-25**).

#### RN-3. [CRITICAL] Unbounded Live-Server `FIN-WAIT` / `TIME-WAIT` Linger Accumulation Exhausts Guest RAM
- **Locations**: `src/sys/sys-io/src/runtime/net/socket/tcp.rs:103, 1715-2040`
  (`close_tcp_socket_inner`, `DEFAULT_LINGER_SECS = 60`, `MAX_ORPHAN_LINGERS = 8`);
  `src/sys/sys-io/netstack/src/socket/tcp.rs:2156-2188` (`release_orphan_rings`),
  `2772-2774` (`TimeWait` timer reset); related to **P-47**, **INV-7**, and
  `docs/plans/networking-remaining-steps.md:44-48`.
- **Mechanism**: `MAX_ORPHAN_LINGERS = 8` (`socket/tcp.rs:2006`) only runs when an entire
  `io_channel` disconnects (`reclaim_tcp_socket`). When a live server (`httpd-axum`) closes a
  stream after writing `>= 1` response byte, `TcpStreamClose` frees the server's `NetChannel`
  subchannel immediately while `sys-io` lingers the detached `FinWait1` socket for 60 s with **no
  global cap** and both 128 KiB rings unshrunk (~262 KiB/socket, because `release_orphan_rings`
  requires `FinWait2 | TimeWait` and `tx_buffer.is_empty()`). An external client sending `GET /`
  with `TCP window = 0` at 20 req/s (~305 MiB in 60 s) exhausts a 256 MiB VM (70 req/s on 1 GiB),
  aborting `sys-io` via OOM (**RN-4** / **INV-7**) and halting the VM. Separately, out-of-window
  segments in `State::TimeWait` reset the 10 s `CLOSE_DELAY` timer up to `sys-io`'s 60 s
  `protocol_deadline` (`netstack/src/socket/tcp.rs:2773`).
- **Fix**: (1) Shrink `rx_buffer` to `ORPHAN_RING_FLOOR` immediately on `set_rx_shutdown()` when
  `rx_buffer` and `assembler` are empty (even while `state == State::FinWait1` and `tx_buffer` is
  still draining, immediately halving `FinWait1` ring memory); (2) stop remote out-of-window
  packets from extending `TimeWait` beyond a fixed lifetime from `TimeWait` entry; and (3) track
  detached closing sockets in two FIFO lists on `NetRuntime` (`detached_time_wait` and
  `detached_fin_wait`) with RAM-scaled caps (e.g., `512` `TIME-WAIT` and `256` detached
  `FIN-WAIT-*`/`CLOSING`/`LAST-ACK` on `>= 256 MiB` RAM; quartered to `128` and `64` below `256
  MiB`), evicting oldest `TIME-WAIT` entries first and then signaling `linger_cancel` (`RST` +
  `drop_tcp_socket_inner`) on oldest `detached_fin_wait` when full or under low memory.

#### RN-4. [HIGH] Infallible Heap Allocation in `VirtioTxToken::consume` OOM Fallback Aborts `sys-io` (**IO-15**)
- **Locations**: `src/sys/sys-io/src/runtime/net/device.rs:647-686` (see also **IO-15**, **INV-7**).
- **Mechanism**: When `BufCache::pop_buf(len)` returns `None` because `VirtioIoBuf::new_for_dma`
  failed under memory pressure, `VirtioTxToken::consume` allocates `let mut scratch = vec![0u8;
  len];` (`device.rs:683`, up to ~60 KiB for TSO super-segments or 54–1514 B for TCP/ARP/NDP
  replies) on the infallible global heap — aborting `sys-io` (`panic = "abort"`) and halting the VM
  on the exact OOM condition it attempts to recover from.
- **Fix**: Satisfy `moto_netstack::phy::TxToken::consume`'s generic `FnOnce(&mut [u8]) -> R` drop
  path using a single pre-allocated 64 KiB (`BIG_BUF_SIZE`) per-device scratch buffer allocated
  once during `VirtioDevice` initialization so TX packet drops under OOM perform zero runtime heap
  allocations (resolving **IO-15**).

#### RN-5. [HIGH] VirtIO-Net `rx_task` Exits Permanently on Empty Ring Before Running Deficit Refill
- **Locations**: `src/sys/sys-io/src/runtime/net/device.rs:239-256, 408-498`; tracked in
  `docs/plans/networking-remaining-steps.md:38-40`.
- **Mechanism**: Under transient memory/buffer exhaustion (`buf_cache.small` empty and
  `VirtioIoBuf::new_for_dma` returning `None`), a 128-frame ingress burst drains all 128 posted RX
  completions in `rx_task` without yielding (`rx_deficit` reaches `128`, `completions` hits `0`)
  before `rx_queue.wait_for_space().await` yields to `iface.poll()` to recycle those 128 buffers
  back into `buf_cache.small`. When `rx_task` resumes at `device.rs:430`, it checks
  `let Some(completion) = completions.pop_front() else { return; }` *before* reaching
  `allocate_rx_refill` at `:490` — permanently exiting `rx_task` and killing all NIC RX until VM
  reboot even after free buffers sit in `buf_cache.small`.
- **Fix**: Add a `LocalNotify` (`buf_returned`) signaled in `BufCache::push_buf` (`device.rs:239`)
  when a `SMALL_BUF_SIZE` buffer is recycled, attempt `allocate_rx_refill` at the top of `rx_task`
  before `completions.pop_front()`, and whenever `completions.is_empty()` still holds (at startup
  or under sustained OOM), `select!` on `buf_cache.buf_returned` and a short (~50 ms) retry timer
  instead of exiting `rx_task` (preserving the ordinary zero-delay startup path when initial buffer
  allocation succeeds).

### Secondary Protocol Integrity & External Degradation Hardening

#### RN-6. [HIGH] TCP SYN Cookies Omit Client `sseq` and Regress Post-Restore `TSval` (**IO-18**)
- **Locations**: `src/sys/sys-io/netstack/src/iface/interface/syn_cookies.rs:82-147, 198-276`;
  `src/sys/sys-io/netstack/src/iface/interface/tcp.rs:148-168`;
  `src/sys/sys-io/netstack/src/socket/tcp.rs:1415-1478`;
  `src/sys/sys-io/src/runtime/net.rs:344-357` (see also **IO-18** and
  `docs/plans/networking-remaining-steps.md:7-9`).
- **Mechanism**: Once `> 32` half-open SYNs on a listener engage SYN cookies: (1) `SynCookies::mint`
  does not bind the client's `SYN` `seq_number`, so packet reordering silently deletes the first
  MSS of an HTTP request, piggybacked 3WHS ACK payload is discarded, and same-batch `[ACK,
  PSH|ACK]` drops the request segment forcing a client TLP/RTO stall (because `net.rs:344-357`
  drains `tcp_cookie_restores` only *after* `iface.poll()` finishes the entire VirtIO RX batch,
  causing trailing segments in the batch to hit the duplicate-restore filter at
  `iface/interface/tcp.rs:155-159`); and (2) `pack_tsval` overwrites the low 6 bits of `ts_now` up
  to +62 ms ahead of `tsval::generator()`, causing strict RFC 7323 PAWS peers on `< 62 ms` RTT
  links to drop post-restore segments for up to 62 ms.
- **Fix**: Bind `sseq` into the 32-bit cookie (`cookie = H1 + sseq + (slot << 24) + (H2_mss &
  0x00ff_ffff)`, verifying `repr.seq_number == sseq + 1` on completion), deliver payload on the
  completing ACK and prevent same-batch trailing `PSH|ACK` drops, and carry the `SYN|ACK`'s `<= 62
  ms` positive `TSval` offset into the restored socket so outbound timestamps never step backward
  (resolving **IO-18**).

#### RN-7. [MEDIUM] 68-Byte IPv4 PMTU Floor, Unchecked Option-Unaware MSS Subtractions, & UDP->TCP PMTU Bleed
- **Locations**: `src/sys/sys-io/netstack/src/iface/route.rs:34-55, 93`;
  `src/sys/sys-io/netstack/src/iface/interface/pmtu.rs:8-15, 53-59, 144-193`;
  `src/sys/sys-io/netstack/src/socket/tcp.rs:1252-1260, 3489, 4043-4050`; tracked in
  `docs/plans/networking-remaining-steps.md:11-12, 28-30`.
- **Mechanism**: `Socket::dispatch` already uses `saturating_sub`, preventing underflow panics, but
  `IPV4_MIN_PMTU = 68` allows a connected TCP peer (or a shared-IP UDP peer within 60 s of an
  outbound UDP packet) to send a validated ICMPv4 `FragRequired (mtu = 68)` clamping TCP flows to
  that IP to **16-byte payloads** (52 B IPv4+TCP+TS headers + 16 B payload) for 10 minutes, while
  `seq_to_transmit` (`tcp.rs:3489`, omitting option length) and `effective_mss_for_pmtu` (`:1252`)
  still use unchecked subtractions.
- **Fix**: Raise the usable IPv4 PMTU floor (e.g., to `552` bytes matching Linux `ip_rt_min_pmtu`),
  use saturating option-aware payload helpers across all MTU->MSS sites, and prevent UDP-validated
  PMTU reductions below `576`/`1280` from clamping established TCP flows.

#### RN-8. [MEDIUM] 4-Slot Fragment Reassembly Starvation and Unseeded IPv4/IPv6 Fragment ID Keys
- **Locations**: `src/sys/sys-io/netstack/src/iface/fragmentation.rs:144-161, 368, 384-403`;
  `src/sys/sys-io/netstack/src/iface/interface/mod.rs:423-424, 467, 2572-2573`;
  `src/sys/sys-io/src/runtime/net/device.rs:883-921`; tracked in
  `docs/plans/networking-remaining-steps.md:25-27`.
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
- **Locations**: `src/sys/sys-io/netstack/src/iface/interface/ipv6.rs:412-445`;
  `src/sys/sys-io/netstack/src/wire/ipv6.rs:155-157`; tracked in
  `docs/plans/networking-remaining-steps.md:32-33`.
- **Mechanism**: External IPv6 ingress checks `ipv6_repr.src_addr.is_loopback()` (`::1` only) and
  `x_is_unicast()`, accepting external VirtIO-net packets with `src_addr = ::ffff:127.0.0.1` (as
  well as mapped unspecified, broadcast, and multicast IPv4 ranges). While external packets cannot
  reach `127.0.0.1`/`[::1]`-only sockets, UDP datagrams or on-link TCP connections to `[::]:port`
  can spoof `[::ffff:127.0.0.1]` as the peer address.
- **Fix**: Reject IPv4-mapped IPv6 loopback, unspecified, broadcast, and multicast addresses on
  off-loopback IPv6 ingress and egress.

#### RN-10. [MEDIUM] IPv6 Hop-by-Hop Option Parsing Truncates Validation After 4 Options
- **Locations**: `src/sys/sys-io/netstack/src/wire/ipv6hbh.rs:64-92`;
  `src/sys/sys-io/netstack/src/iface/interface/ipv6.rs:570-605`; related to
  `docs/plans/networking-remaining-steps.md:79-80`.
- **Mechanism**: `Ipv6HopByHopRepr::parse` breaks out of its loop and returns `Ok(...)` as soon as
  `heapless::Vec<_, 4>` (`IPV6_HBH_MAX_OPTIONS = 4`) fills (`ipv6hbh.rs:85`), silently skipping
  validation of all trailing options in the header and delivering packets carrying unknown options
  whose high action bits (`10` or `11`) require mandatory packet discard under RFC 8200 §4.2 (e.g.,
  placed after four 1-byte `Pad1` options).
- **Fix**: Scan and validate all options across the full Hop-by-Hop header byte slice for RFC 8200
  §4.2 action-bit compliance without truncating at 4 options.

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
- **Excluded**: Minor style issues and items tracked separately in `docs/plans/sched-followup.md`,
  `docs/plans/networking-remaining-steps.md`, and `docs/plans/boot-time.md`. Open items from the
  former `docs/plans/future-work.md` have been merged into the sections below (with **IO-7**,
  **IO-8**, and **IO-9** identifying the root causes of its VirtIO/WireGuard stall investigations).
- **Governance note (`AGENTS.md`)**: Fixes that touch `src/sys/lib/moto-rt` or introduce static
  variables under `src/sys/` require explicit vetting before implementation. Every not-yet-fixed
  item below is **one logical issue** scoped for a focused 100–300 LOC patch with tests wired into
  `src/tests/core-test.sh` / `src/tests/full-test.sh`.

---

## Executive Summary — Top Priorities

1. **Unprivileged (`MOTOR_OS_CAPS=0`) Ring-0 Memory Corruption, Hardware Protection Bypass, Crypto
   Leakage, and VM-Halt Vectors**:
   - Userspace can unmap its own live `UserStack` via `SysMem::unmap`, causing Ring 0 to write
     `current_cpu` into a freed/reallocated physical page (**K-1**, fixed).
   - `syscall_handler_asm` overwrites popped user `r11` (`RFLAGS`) with stale `tcb.rflags`, latching
     `RFLAGS.DF = 1` across future syscalls and silently corrupting userspace `memcpy`/`memset`
     (**K-2**, fixed).
   - Ring-3 `wrgsbase` tricks `slow_swapgs()` into swapping Ring-0 `GS_BASE` to a user-controlled
     address on nested kernel exceptions/NMIs, and Ring-3 `RFLAGS.AC = 1` survives preemption into
     Ring 0, disabling `CR4.SMAP` (**K-3**, fixed).
   - Cross-process `SysCpu::wait` (`pause`/`resume`) and `switch_to` leave live `XMM`/`YMM`/`x87`
     registers unscrubbed, leaking `russhd` crypto state to unprivileged processes (**K-4**, fixed).
   - Unchecked `SysCpu::spawn` arguments (`thread_fn`, `stack_size`) and Ring-3 `#SS`, `#NP`, `#DE`,
     `#DB`, `#OF`, `#BR` exceptions halt or infinite-loop the entire guest VM (**K-5**, fixed).
   - `SysRay::OP_DBG` allows `Interactive` users to attach to `CAP_SYS`/`CAP_IO_MANAGER` services,
     trigger unbounded kernel-heap panics, and create OOM-immune `Arc`-leaked paused processes
     (**K-6**, fixed).
2. **`sys-io` & `motor-fs` Crash, UB, and Disk-Bricking Bugs**:
   - Server-side IPC decoders across `api_fs`, TCP, UDP, and vsock call `sender.get_page` instead of
     `sender.get_remote_page`, letting any `MOTOR_OS_CAPS=0` client alias/free `sys-io`'s own in-use
     server pages (**IO-1**, fixed).
   - `motor-fs` B+-tree underflow on previously truncated trees aborts `sys-io` and permanently
     bricks the root disk image once such a file sits on `freelist_head` (**IO-2**, fixed).
   - Unchecked `u64` `offset + len` wraparound in `motor-fs` (**IO-3**, fixed), 16-slot
     `Txn::txn_cache` overflow on clean reads (**IO-4**, fixed), non-idempotent journal replay
     (**IO-5**, fixed), and silent post-I/O-error transaction commits (**IO-6**, fixed) abort
     `sys-io` or scramble/lose blocks.
   - TCP SYN cookies fail to bind the client's SYN sequence number, silently deleting the prefix of
     a TCP stream under initial packet reordering/loss (**IO-18**).
3. **Root Cause of VirtIO/WireGuard Stalls**:
   - `LocalRuntime` starves `SysCpu::wait` (and therefore `Virtqueue::reclaim_task`) under sustained
     UDP/WireGuard load because UDP paths omit `yield_to_io()` (**IO-7**, fixed), compounded by
     TX-gated `receive()` (**IO-8**, fixed) and a `u16` wraparound lost-kick bug in `virtio-async`
     (**IO-9**, fixed).
4. **High-Leverage Simplifications (~5,400+ LOC removable across single-issue patches)**:
   - Replacing pre-spawned TCP listener socket pools with table-driven passive open (**S-1**),
     collapsing per-socket multi-task webs (**S-2**) and sharing listener supervision (**S-3**),
     deduplicating `io_channel` (**S-6**) + `Send + Sync` `FsClient` (**S-7**) + `rt.vdso` I/O
     runtimes/relays/wakers (**S-8**, **S-9**, **S-10**), removing kernel `StaticPerCpu` and
     `Process`/`Thread` `get_mut` UB (**S-11**, **S-12**) and streamlining `timers` (**S-13**),
     `SegmentCache` (**S-14**), `paging` (**S-15**), and `virt_intrusive` (**S-16**), and
     consolidating `sys-io`'s three ELF loaders (**S-18**) + dead `BlockCache::pinned_blocks`
     (**S-19**).

---

## 1. Major Bugs & Security Vulnerabilities

### 1.1 Kernel (`src/sys/kernel` & `src/sys/lib/moto-sys`)

#### K-1. [FIXED] [CRITICAL] Userspace Can Unmap Live `UserStack`s -> Ring-0 UAF & Frame Corruption

Added an internal `MappingOptions::USER_STACK` policy bit rejected by user-facing
`UserAddressSpace::unmap` (using an internal unmap helper in `do_drop_user_stack`), and pinned the
UTCB page in `Thread` with an owning `SlabArc<Frame>` until `Thread::cleanup`.

#### K-2. [FIXED] [CRITICAL] `syscall_handler_asm` Clobbers User `RFLAGS` With Stale `tcb.rflags`

Removed the stale `mov r11, [rbx + 40]` reload before `sysretq` so `r11` comes from the syscall
stack frame, and passed `&mut SyscallResult` from assembly to load return registers after
`syscall_handler_rust` returns.

#### K-3. [FIXED] [CRITICAL] Ring-0 `GS_BASE` Hijack, `RFLAGS.AC` SMAP Bypass & `IA32_FMASK` Gaps

Fixed `slow_swapgs()` to branch on `uspace` (`cs & 3 == 3`) and compare `GS_BASE` against the CPU's
kernel GS block on kernel entries, zeroed and per-thread saved/restored user `GS_BASE`, cleared
`RFLAGS.AC` on interrupt/exception entry, and masked `TF | IF | DF | IOPL | NT | AC` (`0x47700`) in
`IA32_FMASK`.

#### K-4. [FIXED] [CRITICAL] Cross-Process `XMM`/`YMM`/`x87` Disclosure Across `SysCpu::wait` & IPC

Cross-address-space `resume()` and `switch_to()` now reset x87/SSE/AVX registers via `XRSTOR` from
a zero `XSTATE_BV` image before restoring `MXCSR` and the x87 control word, skipping the reset for
same-process switches.

#### K-5. [FIXED] [CRITICAL] Unprivileged Userspace Guest VM Halt & Infinite-Fault-Loop Vectors

Validated `is_user(thread_entry_point)` (`< VMEM_USER_END`) and `1 <= stack_size <= (1 << 30)` in
`Process::spawn_thread`, checked overflow in `stats_user_add`, implemented `Thread::kill`, killed
user threads on Ring-3 `#SS`/`#NP`/`#DE`/`#DB`/`#OF`/`#BR`, removed bogus `EOI` from
`kill_current_thread`, and assigned an IST stack to NMI/MCE.

#### K-6. [FIXED] [CRITICAL] `SysRay::OP_DBG` Escalation, Heap Panic, `Arc` Leak & Detach Panics

Gated `sys_dbg_attach` on capability dominance (protecting `CAP_SYS`/`CAP_IO_MANAGER`), capped
`sys_dbg_get_mem` to a 1024-byte stack buffer, switched `DebugSession` to `Weak<Process>` with
auto-detach/resume on handle release (**S-12**) and last-resort OOM eligibility, and deferred first
userspace entry for threads starting under `PausedDebuggee`.

#### K-7. [FIXED] [CRITICAL] KHEAP OOM Bypass & Recursive `KProcessStats` Drop Stack Overflow

Added an RAII `HandlePermit` capping per-process handles at 65,536, enforced `Retry::check_kheap`
with recipient-class refill, wired `mm::kheap::reclaim()` into OOM recovery and teardown, and made
`KProcessStats::drop` unwind parent chains iteratively via `Arc::into_inner`.

#### K-8. [FIXED] [HIGH] Missing Syscall Cap Checks, `F_KILL_PID` Escalation & PID-Wrap Aliasing

Enforced monotonic `kernel_pid()` ancestry checks and role/`CAP_SYS`/`CAP_IO_MANAGER` protections
across `SysCpu::OP_KILL`, fixed concurrent handle-drop races in `Process::kill`, gated
`OP_SYS_PANIC_NOTIFY`, `SysMem::OP_RECLAIM`, and `SysMem::OP_QUERY` (plus `is_user` + own address
space), and fixed `!pte_l3`/`!pte_l2` presence checks in `paging.rs`.

#### K-9. [FIXED] [HIGH] SMP Lost-Wakeup / Permanent Idle Halt in `Scheduler::sched_loop`

Published per-CPU idle state in a shared 64-bit bitmap with `SeqCst` ordering paired against
`GLOBAL_QUEUE_LENGTH` increments in `post_runnable`, and re-checked `wake`, `queue_length`, and
`GLOBAL_QUEUE_LENGTH` before halting.

#### K-10. [FIXED] [HIGH] Torn `KernelStaticPage` Clock Updates & Time Conversion Overflows

Moved shared `#[repr(C)] TscScale` with exact saturating `u128` conversions into `moto-sys`,
initialized static `KernelStaticPage` fields during `KernelAddressSpace::new()`, and published
wall-clock refreshes atomically under an odd/even `version` seqlock (`read_clock`).

#### K-11. [FIXED] [HIGH] Kernel Log Routing, Panic Self-Deadlocks & Unbounded `get_backtrace`

Unified per-CPU log reentrancy on `LOGGER.in_log` using `SpinLock::try_lock()`, poked a scheduler
after `log_to_uspace`'s `wake_irq`, switched `panic()`/`log_backtrace()` to lock-free
`write_serial!`, terminated kernel frame chains with `xor ebp, ebp` within bounded stack ranges,
and read user backtrace frames via checked `read_from_user_into`.

#### K-12. [FIXED] [HIGH] `F_CUSTOM_USER` Missing `total_usage` Accounting & Boundary Off-by-One

Unified custom/normal region lookup via `UserAddressSpaceBase::region_for`, validated sizes and
exclusive end bounds with checked arithmetic, and charged `stats_user_add` (with rollback) and
`retry.check_space` on `F_CUSTOM_USER` allocations.

#### K-13. [FIXED] [MEDIUM-HIGH] APs Retain Stale Low-Memory TLB Entries After `init_paging_bsp`

Added `INIT_STATUS_PAGING` so APs reload `CR3` via `flush_kpt()` after `init_paging_bsp()` clears
`table_l4[0]` and before `phys::release_low_memory()`, and unified the BSP/AP stack pivot into
`enter_cpu_main`.

#### K-14. [FIXED] [HIGH] `HandlePermit::add_at` Skips `HANDLES_CLOSED`, Stranding IPC Endpoints

Moved per-process handle state into `process::handles::HandleTable` so both `HandlePermit::add` and
`add_endpoint` check `HANDLES_CLOSED` under the table lock, close late arrivals outside the lock,
and count wakes from endpoint creation across `shared::{create, get}` and `create_ipc_pair`.

#### K-15. [FIXED] [HIGH] `Thread::oom_wait` Overloads `InWait`, Colliding With User & Object Wakes

Separated `OomWait` (wakeable only by `oom_resume` or kill) from `InWait`, serialized early resume
delivery and thread/direct-switch wake claiming under the thread status lock, preserved pending
user/object wakes across OOM parks, and scoped timeouts to their own `InWait`.

#### K-16. [FIXED] [MEDIUM-HIGH] Killed Threads Leak Armed Timers & `SysObject` Wait Registrations

`Thread::on_thread_exited` now cancels armed timers, unregisters `SysObject` waits, and drops the
wait list before waking joiners or releasing handles; `new_timeout` publishes `timer_cpu` before
`timer_id`, object wake paths ignore terminal threads, and `Thread::cleanup` frees wait/handle
buffers.

#### K-17. [FIXED] [HIGH] Kernel Aliasing & Data-Race UB Reading Userspace-Mutable UTCB Memory

Replaced kernel borrows of user UTCB memory with `UtcbPtr` (`offset_of!` volatile accesses and
relaxed atomic stores to `current_cpu`), guarded debugger reads with the thread status lock, and
copied/validated thread names into kernel-owned `ThreadDataV1` buffers.

#### K-18. [FIXED] [CRITICAL] `SysObj::OP_GET` Post-Publication Peer-Wake Rollback Panics Ring 0

Rejected `F_WAKE_PEER` on capabilities, IRQs, and the serial console in `OP_GET`, woke listeners in
`HandlePermit::add_connected_endpoint` before publishing client handles (dropping on failure without
consuming an ID), and resolved/woke `main_thread` before publishing its reserved handle.

#### K-19. [FIXED] [MEDIUM] Unsound `Arc::get_mut_unchecked` Usage in IPC Pair Construction

Added `SysObject::new_cyclic` and `Shared::new_sharer` to initialize `Shared::sharer` from the
cyclic `Weak<SysObject>` before sharing, eliminating both unsafe writes and the kernel's
`#![feature(get_mut_unchecked)]` gate.

#### K-20. [FIXED] [HIGH] Safe `UserAddressSpace::process_static_page_mut(&self)` Aliasing UB in Ring 0

Replaced `process_static_page_mut(&self) -> &'static mut ProcessStaticPage` with one-time exclusive
`init_process_static_page` (coupled with `claim_for_process`/`release_claim`) and a lifetime-bound
`process_static_page(&self) -> &ProcessStaticPage` checked unconditionally against release, and
marked `release_user_memory` `unsafe` with `mm::user` and `uspace::process` boot self-tests.

#### K-21. [FIXED] [CRITICAL] Userspace Can Map Read-Only/vDSO Frames `WRITABLE` via `shared:` IPC

Restricted user `shared:` IPC to `normal_memory`, rejected `WRITABLE | EXECUTABLE` user PTEs,
tracked installed `MappingOptions` on `VmemSegment` so `share_range_with` requires `WRITABLE`
sources and never upgrades read-only destinations, and flipped `alloc_shared` to allocate the
writable alias before sharing into the target.

#### K-22. [LOW] Service Ownership Conflicts in `shared::create`
- **Locations**: `src/sys/kernel/src/uspace/shared.rs:198-237` (conflict return at `:217-223`);
  `src/sys/kernel/src/uspace/sys_obj.rs:159-161`;
  `src/sys/tests/systest/src/ipc_service.rs:34, 94, 275-307, 421, 430`; `docs/caps.md:309-310`.
- **Mechanism**: `shared::create()` checks malformed range arguments via `check_shared_range()`
  (`E_INVALID_ARGUMENT`), then under `LISTENERS.lock()` rejects a name already held by a different
  live `Process` with the same `E_INVALID_ARGUMENT` (`shared.rs:223`), conflating ownership
  collision with invalid arguments. Other kernel ownership conflicts already return
  `E_ALREADY_IN_USE` (e.g., `UserAddressSpaceBase::claim_for_process`, `pager::init`), while
  `systest/src/ipc_service.rs` and `docs/caps.md` currently assert/document `E_INVALID_ARGUMENT`.
- **Fix**: Decide whether live-owner conflicts in `shared::create()` should return
  `moto_rt::E_ALREADY_IN_USE`. If approved, update `shared.rs:223`, audit callers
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
  creator's capability mask matches the bound mask and `shared::get` matches the same key), isolating
  per-mask namespaces so lower-privilege processes cannot squat higher-privilege service names. Gate
  with `shared::self_test` and `rmux` permission tests.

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
  `src/sys/kernel/src/mm/virt_intrusive.rs:372, 661, 987`;
  `src/sys/kernel/src/uspace/oom.rs:365-379`; `src/sys/lib/moto-sys/src/stats.rs:25-56`.
- **Mechanism**: (1) `MemStats` tracks only live `pages_used` and `pages_resident` with no
  per-process high-water mark, so transient resident peaks between polls are lost (and `oom::report`
  logs tracked virtual `total()`, not resident/peak). (2) `VmemSegment::{map_frame,
  share_range_with, release_pages}` unconditionally add/subtract full frame sizes to `pages_resident`
  and `SYSTEM_STATS.mem_stats_user.pages_resident` regardless of `Frame` refcount, double-counting
  shared IPC pages, `rt.vdso`, and kernel-static mappings. (3) `SysRay::list_processes_v1/v2` is
  poll-only and keyed by wrapping 31-bit `user_pid` rather than `KProcessStats`'s monotonic
  `kernel_pid`, missing short-lived descendants between polls with no start/exit event stream or
  drop counter.
- **Fix**: Split into focused patches: (1) add `pages_resident_high_water: AtomicU64` (updated via
  `fetch_max` in `add_resident`) and publish `MetricType::MemoryResidentPeak` via the dynamic
  `SysRay` metric catalog plus resident counts in `oom::report()`; (2) define private vs. shared
  resident attribution (e.g., refcount `1 <-> 2` tracking so shared mappings do not inflate system
  totals); and (3) write a design doc in `docs/plans/` before implementing an opt-in bounded
  start/exit audit stream with monotonic `kernel_pid`, sequence/drop counters, and zero cost when
  disabled.

---

### 1.2 `sys-io`, Netstack, Storage & VirtIO (`sys-io`, `motor-fs`, `virtio-async`, `moto-sdk`)

#### IO-1. [FIXED] [CRITICAL] Shared-Page Pool Confusion (`get_page`) -> `&mut [u8]` UB in `sys-io`

Switched FS, TCP, UDP, and vsock decoders to `get_remote_page`, required a connected channel for
raw server access, released all distinct donated pages even on decode error or refusal, and added
`send_with_owned_page` for unpublished pages (see
[SDK migration](../crates.md#unpublished-sdk-channel-changes)).

#### IO-2. [FIXED] [CRITICAL] `motor-fs` B+-Tree Underflow on Truncated Trees Bricks Disk Images

Fixed B+-tree underflow/truncation to unlink empty non-root nodes through their parent, restrict
sole-child assimilation to the root, update routing keys on slot-0 shifts, tag all new tree nodes
with `BlockType::TreeNode`, account for all freed nodes on shrink, cap files at 8 PiB, and enforce
Motor FS v2 consistency (rejecting v1 superblocks).

#### IO-3. [FIXED] [CRITICAL] Unchecked `offset + len` Wrap & Missing `MAX_FILE_SIZE` in `motor-fs`

Added checked `offset + len` arithmetic across `MotorFs` `read`, `write`, and `copy_file_range`
(saturating in `prefetch`), and enforced an 8 PiB (`1 << 53`) `MAX_FILE_SIZE` cap returning
`FileTooLarge` on oversize writes/resizes and invalid data on oversized on-disk entries.

#### IO-4. [FIXED] [HIGH] `motor-fs` 16-Slot `Txn::txn_cache` Overflow Panic on Clean B+-Tree Reads

Raised the per-transaction cache limit to 32 blocks (`MAX_BLOCKS_IN_TXN`) and checked capacity in
`Txn::get_block` and `get_empty_block_mut` before fetching or clearing so oversized transactions
fail cleanly and roll back.

#### IO-5. [FIXED] [CRITICAL] Non-Idempotent Journal Replay & Unvalidated Metadata in `TxnLogger`

Switched `TxnBatch` to deterministic `BTreeMap` ordering, validated superblock and replay headers
before spawning `committer_task` or writing, made replay write/flush main-area runs before block 0
without mutating the journal, identified batches explicitly across flushes/timers/rotations, and
made `BlockCache` latch write/flush errors and drop cold `get_empty_block` misses on rollback.

#### IO-6. [FIXED] [HIGH] `motor-fs` accepted transactions after the committer failed

Latched the first checkpoint, device, or shutdown error in `BlockCache` and checked it on
transaction admission and queue-wait resumption, discarded failed batches in the committer while
still answering flushes, and disconnected Motor MPSC channels on receiver drop before running
queued destructors.

#### IO-7. [FIXED] [CRITICAL] VirtIO IRQ & Timer Starvation in `LocalRuntime` Under UDP/WG Load

Bounded `LocalRuntime` task polls to 64 before servicing I/O with `Instant::nan()` (`F_DONTBLOCK`)
when handles are armed, reused/rearmed handle waits across IPC and VirtIO with counted
`WaitingToSend` registrations and immediate drop removal (**RT-10**), and handled UDP TX/drops
inline in `serve_net_client` yielding every 32 messages with bounded FIFO reply flushing.

#### IO-8. [FIXED] [HIGH] TX-Gated `receive()` in `VirtioDevice`/`PacketDevice` Stalls RX Delivery

Decoupled `Device::receive` from TX availability via optional reply tokens, bounded VirtIO RX
buffering with dedicated 16 KiB reply headroom and surplus spillover, prioritized RX on shared-pool
devices with one-slot egress holdback, and updated TCP to commit replies only on dispatch while
keeping standalone ACK/SACKs ahead of probes and Nagle-withheld data.

#### IO-9. [FIXED] [HIGH] VirtIO `EVENT_IDX` Wraparound Suppresses Kick After 65,536 Available Ring Entries

Replaced `Virtqueue::last_kick_idx` with a `KickWindow` counter capped at `queue_size` and reset
only after ringing the doorbell. The non-`EVENT_IDX` path checks the `VIRTQ_USED_F_NO_NOTIFY` bit.
Self-tests exercise 65,536 counter increments at queue sizes 1 and 32,768. Queue tests advance
idle ring indices near wraparound and cover re-arming between immediate submissions, deferred
batches, and changes to `VIRTQ_USED_F_NO_NOTIFY`.

#### IO-10. [FIXED] [CRITICAL] Unthrottled Recursive `fs.rs::spawn_new_listener` OOM Spin-Bomb

Eight permanent listener tasks replace recursive `fs.rs::spawn_new_listener`. Startup waits for
the first successful FS registration. Each task reclaims caches under memory pressure, registers
its replacement before handing a client to `serve_fs_client`, and re-arms immediately on early
peer disconnect. Registration errors such as `E_OUT_OF_MEMORY` delay that slot by 100 ms.
Dedicated listener-OOM backoff and recovery test coverage is tracked under **T-9**.

#### IO-11. [HIGH] Unbounded `TcpState::tx_queue` Client-Page Accumulation Against Zero-Window Peers
- **Locations**: `src/sys/sys-io/src/runtime/net/socket/tcp.rs:300, 2234-2302`.
- **Mechanism**: Unlike vsock (`MAX_PENDING_TX_PAGES = 16`), `TcpState::tx_queue` has no depth cap,
  allowing a client writing against a zero-window peer to push unlimited `PendingTxPage` entries
  into `sys-io`'s heap.
- **Fix**: Bound `TcpState::tx_queue` depth per stream (applying backpressure before draining more
  client TX messages, unified in **S-2**).

#### IO-12. [HIGH] Unbounded Granted File Locks & Missing Access Check in `on_cmd_file_lock`
- **Locations**: `src/sys/sys-io/src/runtime/fs/lock_manager.rs:73-121`;
  `src/sys/sys-io/src/runtime/fs.rs:781-863`.
- **Mechanism**: `LockManager::acquire` caps queued waiters (`64`) but puts no cap on `Granted`
  locks per connection (an `open_id = 0..N` loop on `ROOT_ID` grows `sys-io` heap without bound),
  and `on_cmd_file_lock` validates neither target entry existence nor caller read/access
  permissions.
- **Fix**: Enforce a per-connection granted-lock limit and verify entry existence + caller access
  permissions in `on_cmd_file_lock`.

#### IO-13. [CRITICAL] `CMD_SPAWN` Maps Eager `PT_LOAD` Under `System` Class Before Cap Checks
- **Locations**: `src/sys/sys-io/src/runtime/fs/spawn.rs:210-246, 324-370`.
- **Mechanism**: `CMD_SPAWN` maps eager `PT_LOAD` `memsz` segments via `SysMem::map2` under
  `sys-io`'s `System` allocation class *before* checking `req.capabilities` or charging the target
  child process's memory class, allowing an unprivileged caller to exhaust `System` RAM with a
  crafted ELF header.
- **Fix**: Validate spawn capabilities and admission upfront and avoid charging large eager child
  BSS tails to `sys-io`'s `System` memory class.

#### IO-14. [HIGH] Unbounded Synchronous `DT_RELASZ` Relocation Scan in `CMD_SPAWN` Freezes `sys-io`
- **Locations**: `src/sys/sys-io/src/runtime/fs/spawn/elf.rs:175-260`.
- **Mechanism**: `scan_relocations` loops synchronously without `yield_to_io()` or an entry cap over
  untrusted `DT_RELASZ`, allowing a malformed sparse ELF in `/none/tmp` to stall `sys-io`'s runtime
  thread indefinitely.
- **Fix**: Bound `DT_RELASZ` against valid ELF segment bounds/limits and yield periodically during
  large relocation scans.

#### IO-15. [HIGH] Infallible Allocation in `VirtioTxToken::consume` OOM Fallback Aborts `sys-io`
- **Locations**: `src/sys/sys-io/src/runtime/net/device.rs:505-522`.
- **Mechanism**: Because `panic = "abort"` in `sys-io`, `VirtioTxToken::consume`'s fallback when
  `VirtioIoBuf` allocation fails allocates `vec![0u8; len]` (up to 65,549 bytes) on the infallible
  global heap — aborting `sys-io` on the exact OOM condition it is trying to handle.
- **Fix**: Drop the outgoing packet cleanly without heap allocation when `VirtioIoBuf` allocation
  fails.

#### IO-16. [MEDIUM-HIGH] Unconditional 256 KiB Infallible Allocation per Loopback `icmp::echo`
- **Locations**: `src/sys/sys-io/src/runtime/net/icmp.rs:157-184`.
- **Mechanism**: Loopback `icmp::echo` allocates `vec![0u8; 262060]` on the infallible `sys-io` heap
  for every loopback ping regardless of actual payload size.
- **Fix**: Size loopback ICMP packet buffers to validated `ICMP_HEADER_LEN + payload_len` (within
  MTU/IPv4 bounds) using fallible allocation.

#### IO-17. [HIGH] Infallible `BlockHolder::new` & Unbounded/Unreclaimed `BlockCache::free_blocks`
- **Locations**: `src/sys/lib/moto-sdk/src/async_fs/block_cache.rs:52, 304`.
- **Mechanism**: `BlockHolder::new()` calls `IoBuf::new_from_size_align(4096).unwrap()` (aborting
  `sys-io` on OOM), while `SupportingCaches::free_blocks` grows without cap and is not wired to
  `FreeCaches::reclaim()`.
- **Fix**: Make `BlockHolder` allocation fallible, bound `SupportingCaches::free_blocks`, and
  release cached free buffers on `reclaim()`.

#### IO-18. [HIGH] TCP SYN Cookies Omit Client `sseq`, Deleting Stream Prefix on Packet Reordering
- **Locations**: `src/sys/sys-io/netstack/src/iface/interface/syn_cookies.rs:82-120, 198-237`;
  `src/sys/sys-io/netstack/src/iface/interface/tcp.rs:148-168`.
- **Mechanism**: `syn_cookies::mint` does not bind the client's SYN `seq_number`, and
  `check_cookie_ack` sets `rcv_nxt = repr.seq_number` from whichever post-handshake packet carrying
  `ack == cookie + 1` arrives first (also discarding any payload on that packet and dropping
  pipelined `PSH|ACK` segments in the same `poll()` batch). If initial data segment #1 is lost or
  reordered behind segment #2, segment #2 restores the socket at `rcv_nxt = ISN_C + 1461`, and
  retransmitted segment #1 is ACKed and discarded as pre-window duplicate data — **silently
  deleting the first MSS of the TCP stream**.
- **Fix**: Bind `sseq` in the SYN cookie (`cookie = H1 + sseq + (t << 24) + (H2_mss & 0xffffff)`,
  verifying `repr.seq_number == sseq + 1` on completion) and deliver any payload on the completing
  ACK into the restored socket's RX buffer.

#### IO-19. [HIGH] Vsock `SHUTDOWN_RECEIVE` Buffers RX Data & `RST` Misses Queued Control Frames
- **Locations**: `src/sys/sys-io/src/runtime/vsock/connection.rs:150-195, 257-269`;
  `src/sys/sys-io/src/runtime/vsock.rs:1609`.
- **Mechanism**: `request_shutdown(SHUTDOWN_RECEIVE)` fails to clear `self.receive` and
  `Connection::receive` keeps buffering incoming bytes after `vsock_client_rx_task` exits (violating
  `docs/vsock.md:78`), causing `take_orderly_reset_if_ready()` to stay `false` forever and pinning
  one of 64 global vsock slots for the 8 s forced-reset timeout on drop; when that `RST` is queued,
  `queue_vsock_reset` sets `pending_reset` without upgrading queued `PendingControl::Stream` entries
  to `RST`.
- **Fix**: Clear `self.receive` and discard incoming stream data after `SHUTDOWN_RECEIVE`, and
  upgrade queued control entries to `RST` in `queue_vsock_reset`.

#### IO-20. [MEDIUM-HIGH] Missing `subchannel_mask` Validation in `TcpListener::accept`
- **Locations**: `src/sys/sys-io/src/runtime/net/tcp_listener.rs:564, 729`.
- **Mechanism**: Unlike vsock, `TcpListener::accept` does not validate client-supplied
  `subchannel_mask` (`0` deadlocks RX; `u64::MAX` claims all 64 channel pages).
- **Fix**: Validate `subchannel_mask == io_channel::subchannel_mask(idx)` in `TcpListener::accept`
  (unified in **S-2**).

#### IO-21. [MEDIUM] Net Stats Responder Not Spawned on Vsock-Only VMs
- **Locations**: `src/sys/sys-io/src/runtime/net.rs:1184`.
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
  `src/sys/sys-io/src/runtime/net/stats.rs:733-741, 843-857`;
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

#### IO-25. [MEDIUM-HIGH] Blocked TCP Write Deadline (`shutdown(Write)`)
- **Locations**: `src/sys/sys-io/src/runtime/net/socket/tcp.rs:1525-1556, 2524-2558`;
  `src/sys/lib/moto-sdk/src/io/net/tcp.rs:1706-1749`;
  `src/bin/rnetbench/src/main.rs:157-182, 242-298, 393-407`.
- **Mechanism**: In `rnetbench`, `IoDeadline` spawns a watchdog calling `stream.shutdown(Both)` and
  joins it on drop (`timed_write_interrupts_blocking_io` is currently `#[ignore]` on Motor). In
  `sys-io`, `MotoSocket::tcp_setsockopt` (`socket/tcp.rs:2535-2558`) handles `TCP_OPTION_SHUT_WR` by
  pushing a oneshot into `state.shutdown_waiters` and awaiting `waiter.await` before returning
  `E_OK`. `tcp_tx_task` (`:1539-1541`) completes `shutdown_waiters` only after draining all
  `state.tx_queue` pages into the netstack send ring and calling `sockets.tcp_close(handle)`. A
  non-reading peer with a full send window therefore stalls `shutdown(Write)` indefinitely.
- **Fix**: Acknowledge `TCP_OPTION_SHUT_WR` immediately once `state.tx_closed = true` is recorded in
  FIFO order behind queued TX messages (calling `tcp_close` immediately if `tx_queue` is empty,
  otherwise letting `tcp_tx_task` drain `tx_queue` and queue FIN asynchronously, matching POSIX
  `shutdown(SHUT_WR)`). Ensure blocked `TcpStream::write_async` callers wake and return an error on
  `tx_closed`, add a deterministic `sys-io` self-test with a full send buffer, and re-enable
  `rnetbench::timed_write_interrupts_blocking_io` on Motor.

#### IO-26. [MEDIUM] Filesystem Error Codes (`DirectoryNotEmpty`, `IsADirectory`)
- **Locations**: `src/sys/lib/moto-rt/src/error.rs:7-38, 65-91`;
  `src/sys/sys-io/src/util.rs:21-22`; `src/sys/lib/rt.vdso/src/rt_fs.rs:369-371`;
  backends already producing exact `ErrorKind`s at `src/sys/lib/motor-fs/src/{fs.rs:847,
  layout.rs:1010, txn.rs:307, 358, 446}` and `src/sys/lib/memfs/src/lib.rs:108, 116, 451`.
- **Mechanism**: Both `motor-fs` and `memfs` already return `ErrorKind::IsADirectory` and
  `ErrorKind::DirectoryNotEmpty`, but `moto_rt::Error` lacks variants for both, so
  `sys-io/src/util.rs:21-22` maps `IsADirectory => InvalidArgument` and
  `DirectoryNotEmpty => FileTooLarge`, and `rt_fs.rs:370` returns `InvalidArgument` on opening a
  non-file. This obscures file-over-directory rename failures and forces `sysbox` tools into
  `metadata(path).is_dir()` workarounds (**S-27**).
- **Fix**: *(Requires vetting per `AGENTS.md` Notes 3 & 4 for `moto-rt` and external Rust
  stdlib/`mlibc` changes.)* Append `IsADirectory` and `DirectoryNotEmpty` (and `E_*` constants)
  before `Error::Max` in `moto-rt/src/error.rs`, map them in `sys-io/src/util.rs`, `rt_fs.rs:370`,
  external Rust stdlib's `sys/io/error/motor.rs`, and `mlibc` (`EISDIR`/`ENOTEMPTY`), and add unit
  and `systest` coverage for non-empty `rmdir`, opening a directory as a file, and file-over-dir
  rename.

#### IO-27. [MEDIUM] Stale Entry IDs in `CMD_STAT`
- **Locations**: `src/sys/sys-io/src/runtime/fs.rs:885-907`;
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
  `src/sys/sys-io/src/runtime/fs.rs:685-734`;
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
  `RolePermissions`. Retain existing per-operation `require_access` checks on `read`/`write`/`resize`
  so post-open `chmod` revocations still take effect immediately, and add `systest`/`sys-io` tests.

#### IO-29. [MEDIUM-HIGH] Directory Enumeration Under Mutation (`readdir` Cursor)
- **Locations**: `src/sys/lib/rt.vdso/src/rt_fs.rs:1209-1219, 1528-1595`;
  `src/sys/sys-io/src/runtime/fs.rs:1491-1555`; `src/sys/lib/motor-fs/src/fs.rs:703-786`;
  `src/sys/lib/memfs/src/lib.rs:265-282`.
- **Mechanism**: `rt.vdso`'s `ReadDir` stores a prefetched `ReadDirCursor::Next(EntryId)` from
  `CMD_GET_NEXT_ENTRY` and issues 3 separate RPCs per entry (`get_next_entry`, `metadata`, `name`).
  If a concurrent mutator (such as Lorry's pipelined native executor) deletes the prefetched next
  entry before the following `readdir()` call (or removes the entry between those 3 RPCs),
  `validate_entry`/`self.entry` fails, `readdir()` errors out, and the cursor remains at
  `ReadDirCursor::Done` (`rt_fs.rs:1541`), losing the remainder of the directory listing.
- **Fix**: Add a value-cursor directory-read RPC (e.g., `CMD_READDIR_NEXT` or batched `CMD_READDIR`)
  taking `(dir_id, (last_hash, last_name))` and returning `(entry_id, name, metadata, next_cursor)`
  under one filesystem read lock. In `motor-fs`, seek the directory B+-tree to `last_hash` and select
  the lexicographically smallest collision-chain name `> last_name` before advancing to
  `next_child(last_hash)` (guaranteeing progress across hash collisions, deletions, and slot reuse);
  in `memfs`, use `BTreeMap::range((Excluded(last_name), Unbounded))`. Add unit and `systest` tests
  for concurrent next-entry deletion, slot reuse, and hash collisions.

#### IO-30. [HIGH] `None`-Role Writes in System Trees
- **Locations**: `src/sys/sys-io/src/runtime/fs.rs:924-1489`;
  `src/sys/sys-io/src/runtime/fs/mounts.rs:53-118, 281-318`;
  `img_files/motor-os-base/system/cfg/sys-fs.toml:1-14`;
  `src/sys/lib/motor-fs/src/fs.rs:788-798`; `src/sys/lib/memfs/src/lib.rs:56, 284-287`.
- **Mechanism**: `/system` and `/user` (and their `memfs` sub-mounts `/system/tmp` and `/user/tmp`)
  are currently protected from `Role::None` writes only by initial image modes. Neither `sys-io` nor
  the filesystems enforce a tree-level boundary, so a later `chmod` (`CMD_SET_PERMISSIONS` /
  `CMD_SET_ALL_PERMISSIONS`) by `System` (or `Interactive` under `/user`) can grant `Role::None`
  write access inside `/system` or `/user`.
- **Fix**: Decide policy first: whether `sys-io` should unconditionally forbid `Role::None` writes
  under `/system` and `/user` regardless of entry modes, and whether `System`/`Interactive` may
  grant `Role::None` write bits there. For implementation, tag sub-mounts in `MountTable` with their
  owning tree at mount time (O(1) for `/system/tmp`, `/user/tmp`, `/none/tmp`), resolve `/system`
  and `/user` root IDs on mount 0 at boot, and benchmark `get_parent` ancestor walks (only on
  `Role::None` mutations / `chmod` granting `None` write — 2–6 cached parent reads with zero cost on
  `System`/`Interactive` and no rename re-tagging complexity) vs. maintaining tree membership across
  renames. Add `sys-io` self-tests covering `chmod`, sub-mounts, and renames.

#### IO-31. [MEDIUM] Global Filesystem Flush Authority
- **Locations**: `src/sys/lib/moto-sdk/src/sys_io/api_fs.rs:46-66`;
  `src/sys/sys-io/src/runtime/fs.rs:560-566, 664-674, 736-739, 1476-1489`;
  `src/sys/sys-io/src/runtime/fs/mounts.rs:321-348`;
  `src/sys/lib/rt.vdso/src/rt_fs.rs:1084-1095`; `src/sys/lib/rt.vdso/src/stdio.rs:994, 1064`;
  `src/sys/sys-io/src/runtime/fs/self_test.rs:883-945`.
- **Mechanism**: **Partially enforced**: `sys-io` already rejects `CMD_FLUSH` with `E_NOT_ALLOWED`
  when `CAP_FS_WRITE == 0` because `CMD_FLUSH` is excluded from `is_read_command` (`fs.rs:667`).
  Open design questions remain: (1) any `CAP_FS_WRITE` client (even via a read-only fd, since
  `rt_fs.rs:1086` only short-circuits when `!self.writable && CAP_FS_WRITE == 0`) triggers
  `mounts::flush()`, taking exclusive write locks across all writable mounts and stalling other
  clients; (2) unknown commands bypass the `!can_write` gate (`fs.rs:667`) and return `InvalidData`
  at `:736-739`; and (3) inherited file-backed stdio relays execute in the parent using the parent's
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
- **Locations**: `src/sys/lib/virtio-async/src/virtio_queue.rs:161-204, 246, 629-635`;
  callers at `src/sys/lib/virtio-async/src/virtio_net.rs:480, 560` (variable `1 + num_runs` TX
  chains) and `src/sys/lib/virtio-async/src/virtio_blk.rs:322`.
- **Mechanism**: `VqAlloc::poll` (`virtio_queue.rs:199`) pushes `cx.local_waker().clone()` onto
  `virtq.alloc_waiters` on every `Poll::Pending` (duplicating entries on repolls) and implements no
  `Drop` (leaking cancelled waiters). `free_descriptor_chain` (`:629-635`) pops and wakes at most 2
  head entries regardless of requested descriptor count; if those 2 entries are stale/cancelled or
  need more descriptors than are free (e.g., a multi-segment `virtio_net` TX chain), smaller fitting
  waiters queued behind them are never woken and stall permanently.
- **Fix**: Replace `VecDeque<LocalWaker>` with an indexed waiter list storing `(num_to_alloc: u16,
  waker: LocalWaker)` and a slot ID on `VqAlloc`: register once on first `Pending`, update waker in
  place on repoll, and remove on `Ready` or `Drop`. Track `free_descriptors: u16` in `Virtqueue` and
  wake fitting waiters (`num_to_alloc <= remaining_free`) in `free_descriptor_chain`. Add unit tests
  in `virtio_queue/tests.rs` for repoll deduplication, cancellation removal, and small-waiter
  progress behind an unfitting larger waiter.

---

### 1.3 Userspace Runtime, SDK & Core Services (`rt.vdso`, `moto-sdk`, `moto-rt` & System Daemons)

#### RT-1. [FIXED] [CRITICAL] Process allocator ignored alignment above 4 KiB

Updated `rt.vdso`'s process allocator to reserve aligned subranges (recording the original mapping
base for free), made FRUSA use page-aligned batches and forward over-aligned requests, and added
`VirtioIoBuf::new_for_dma` to cap network DMA pool alignment at one page.

#### RT-2. [FIXED] [HIGH] Zero-sized requests at the vDSO allocator boundary

`rt.vdso` now rejects zero-sized allocation and resize requests before calling `GlobalAlloc`,
preserving the old allocation on refused resizes (`moto-dns` already rejected empty successes).

#### RT-3. [FIXED] [CRITICAL] Reentrant `&'static mut ThreadBlock` Aliasing UB in TLS Map Edits

Wrapped the TLS map in `RefCell` alongside `Cache4K` with disjoint raw-pointer field access and
scoped `with_thread_cache` borrows, falling back to the shared allocator on OOM and clearing
`utcb.tls` and releasing map borrows before running TLS destructors on exit.

#### RT-3.1. [FIXED] [HIGH] Safe `UserThreadControlBlock::{get, get_mut}` Alias Live UTCB Mutations

Replaced `UserThreadControlBlock::{get, get_mut, get_thread_name}` with `raw_ptr()` and by-value
accessors (excluding live UTCB access on host builds), and updated `set_current_thread_name` to
validate length upfront and use volatile writes ordered by release fences (matching **K-17**).

#### RT-4. [HIGH] Unchecked Offset/Size Arithmetic Wraparound in `moto_sdk::ipc::sync::RawChannel`
- **Locations**: `src/sys/lib/moto-sdk/src/ipc/sync.rs:81-146`.
- **Mechanism**: `RawChannel::{get_at, get_at_mut, get_bytes, get_bytes_mut, put_bytes}` compute
  `start_addr + size_of::<T>() * size` with unchecked arithmetic, wrapping around `usize::MAX` in
  release builds to bypass shared-memory channel bounds checks.
- **Fix**: Validate all offset and byte-length calculations in `RawChannel` with `checked_mul` /
  `checked_add` against channel buffer size before forming raw pointers or slices.

#### RT-5. [HIGH] Untrusted `StdioPipe` Counters Can Panic Parent Services (`sys-tty`, `russhd`)
- **Locations**: `src/sys/lib/moto-sdk/src/ipc/stdio_pipe.rs:167-236, 723-752`.
- **Mechanism**: `PipeBuffer::{assert_invariants, write, peek}` trust peer-writable `reader_counter`
  and `writer_counter` on the shared page; a malicious child setting
  `writer_counter < reader_counter` or `writer_counter - reader_counter > work_buf_len` panics
  `sys-tty` (shutting down the VM via `sys-init`), `russhd`, or `rmux`.
- **Fix**: Validate `writer_counter.wrapping_sub(reader_counter) <= work_buf_len` fallibly in
  `PipeBuffer`, returning a broken-pipe/corrupt-channel error instead of panicking.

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

#### RT-9. [HIGH] 100% CPU Spin in `rt::io_runtime` After Polled `ChildFd` Process Exits
- **Locations**: `src/sys/lib/rt.vdso/src/runtime.rs:397-417`.
- **Mechanism**: Once a polled `ChildFd` process exits, kernel `SysObject::done()` is permanently
  `true`, so `wait_handle.as_future().await` returns `Ok(())` immediately forever;
  `unmanaged_readiness_task` only terminates on `Err` or `Weak` drop, pegging `rt::io_runtime` at
  100% CPU until the `ChildFd` is closed.
- **Fix**: Exit `unmanaged_readiness_task` (after latching readable/exit readiness) once the
  underlying child process has exited.

#### RT-10. [FIXED] [HIGH] `SysHandleFuture::drop` Leaks Armed Waits and Steals Process Wakeups

Indexed armed waits in an ordered `(handle, seq)` map on the owning runtime (held via weak ref) so
dropping a `SysHandleFuture` immediately removes its registration and releases its waker outside
runtime borrows, keeping one kernel wait entry per handle.

#### RT-11. [MEDIUM-HIGH] `YieldToIo` Wakes Outer Task Header Instead of `cx.waker()`
- **Locations**: `src/sys/lib/moto-sdk/src/async_runtime/local_runtime.rs:1149-1169, 1325-1336`.
- **Mechanism**: `YieldToIo::poll` wakes the outer task header instead of `cx.waker()` (hanging
  inside `select!` / `FuturesUnordered` sub-wakers) and trips `debug_assert!` when two `join!`
  branches call `yield_to_io()` in the same outer poll.
- **Fix**: Clone/queue `cx.waker()` in `YieldToIo::poll` without assuming at most one
  `yield_to_io()` call per outer task poll.

#### RT-12. [HIGH] Missing `descriptor_count` / `on_last_close` on `RtTcpListener` and `RtTcpStream`
- **Locations**: `src/sys/lib/rt.vdso/src/net/rt_tcp.rs:307-368, 606-647`.
- **Mechanism**: Unlike `RtUdpSocket`, `RtTcpListener` and `RtTcpStream` omit
  `descriptor_count()`/`on_last_close()`, so closing the last FD fails to synchronously release
  ports (`EADDRINUSE` on immediate re-bind), stop `AcceptPump`, or wake concurrent blocked FD
  threads while background `Arc` upgrades remain alive.
- **Fix**: Implement `descriptor_count()` and `on_last_close()` on `RtTcpListener` and `RtTcpStream`
  to close the underlying socket/listener and wake blocked waiters immediately when the last user FD
  closes.

#### RT-13. [HIGH] Cancelled `FsClient` `ResponseFuture` Leaks Channel `IoPage`s Until Deadlock
- **Locations**: `src/sys/lib/moto-sdk/src/io/fs.rs:53-133`.
- **Mechanism**: `ResponseFuture` has no `Drop` impl, so dropping/cancelling an in-flight FS RPC
  leaks its `responses` map entry and any server-attached `IoPage` permanently until all 64 channel
  pages are exhausted (and hits `todo!()` at `io/fs.rs:120` on unexpected wire completions).
- **Fix**: Track cancelled request IDs on `ResponseFuture::drop` so `FsDriver` drains and frees late
  response `IoPage`s, and return errors instead of panicking on unexpected wire responses.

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
- **Locations**: `src/sys/lib/moto-sdk/src/log.rs:271-276`.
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

#### RT-21. [FIXED] [MEDIUM-HIGH] Safe `RtVdsoVtable::get()` & Off-Motor Fixed Vaddrs (GitHub #51)

Marked `RtVdsoVtable::get`, `moto_rt::init`, and `moto_rt::internal_helper` `unsafe`, made
`to_result!` safe/checked, enforced once-only `rt.vdso` init and sealed/shared
`RT_VDSO_VTABLE_VADDR` read-only, and rejected non-Motor targets at compile time in `moto-rt` and
`moto-sys` (cross-process `shared:` amplification fixed separately in **K-21**).

#### RT-25. [MEDIUM-HIGH] Wake Callers When a `NetPool` Channel Slot Becomes Free
- **Locations**: `src/sys/lib/rt.vdso/src/net/pool.rs:98-156, 208-277`;
  `src/sys/lib/moto-sdk/src/io/net/channel.rs:1176-1239, 1624-1648, 2415-2422`;
  `src/sys/lib/moto-sdk/src/sys_io/api_net.rs:143`.
- **Mechanism**: When all existing `NetChannel`s (`IO_SUBCHANNELS = 4` each) are full,
  `NetPool::reserve` parks callers in `PoolInner::waiters` and starts a new channel connect when
  `waiters.len() > provisions_in_flight * IO_SUBCHANNELS` (preventing permanent deadlock, since each
  waiter is covered by an in-flight connect). When an existing channel's socket finishes closing,
  `DriverRecord._reservation` drops after its queued writes and close enter the `io_channel` ring
  (`channel.rs:1233-1237`) and `client_release_reservation()` decrements `client_state`, but never
  notifies `NetPool`. Parked waiters therefore sleep until a new channel connects — or fail in
  `fail_waiters` under `sys-io` admission/listener caps — even while newly freed slots are stolen by
  newer `reserve()` callers (see also **P-11**, **S-8**; note **RT-22**–**RT-24** are in Section
  4).
- **Fix**: Register a release hook on published `NetChannel`s invoked from
  `client_release_reservation()` only on `N -> N-1` transitions where `N > 1` (preserving the
  `1 -> 0` `CLIENT_CLOSED`/`begin_exit()` final-channel shutdown ordering). In `NetPool`, pop live
  waiters (skipping cancelled receivers as in `run_channel:247-267`) and satisfy them via
  `try_reserve(&client)`. Add a deterministic test verifying a parked waiter wakes and acquires a
  freed slot while new channel connect is blocked.

#### RT-26. [MEDIUM-HIGH] Bound Idle Unauthenticated Connections in `strobe` and `dns-resolver`
- **Locations**: `src/sys/strobe/src/logging.rs:245-343` (`max_connections = 11` at `:334`);
  `src/sys/dns-resolver/src/main.rs:19-20, 102-160` (`4 * 8 = 32` slots);
  `src/sys/lib/moto-sdk/src/ipc/sync.rs:640-735` (`LocalServer::wait`).
- **Mechanism**: `LocalServer::wait` (`sync.rs:724-728`) promotes every connecting peer into
  `active_conns` before any request arrives, while `CAP_LOG` (`logging.rs:268`) and `CAP_NET`
  (`dns-resolver/src/main.rs:112`) are checked only when `conn.have_req()` is true. An unprivileged
  client can open `11` silent connections to `"sys-log"` or `32` to `dns-resolver` and permanently
  exhaust all slots. Additionally, `dns-resolver` does not disconnect forbidden peers after sending
  `E_NOT_ALLOWED`, and `strobe`'s `closing` set (`logging.rs:289-294`) holds a slot indefinitely if
  the forbidden peer never closes or wakes again.
- **Fix**: Track per-handle auth state (`Unauthenticated { connected_at }` /
  `Closing { replied_at }` vs. `Authenticated`), extend `LocalServer::wait` with an optional
  deadline so idle unauthenticated and post-`NotAllowed` closing connections are evicted cleanly
  without disrupting authenticated long polls, and optionally add a per-peer-PID cap on
  unauthenticated slots. Make `dns-resolver` transition `E_NOT_ALLOWED` peers to `Closing`, and add
  native tests verifying idle unauthenticated floods cannot starve legitimate clients while
  forbidden requests still receive `NotAllowed`.

#### RT-27. [MEDIUM-HIGH] Fallible Allocations on Socket Bind
- **Locations**: `src/sys/lib/rt.vdso/src/net/rt_net.rs:37-41, 182-246`;
  `src/sys/lib/rt.vdso/src/net/{rt_tcp.rs:394-404, 456-468, rt_udp.rs:39-48,
  accept_pump.rs:115-123}`;
  `src/sys/lib/moto-sdk/src/io/net/{channel.rs:2002-2085, tcp.rs:384-396, udp.rs:274-289,
  vsock.rs:84-88}`; `src/sys/lib/moto-sdk/src/async_runtime/oneshot.rs:39-52`.
- **Mechanism**: While `NetPool::reserve` and `NetChannel::client_try_reserve` propagate
  `OutOfMemory`, the bind path still performs infallible allocations: `rt_net::bind` allocates
  `Arc<EventSourceManaged>`, `Arc<ListenerEvents>`, `Arc<AcceptPump>`, `Arc<RtTcpListener>` /
  `Arc<RtUdpSocket>`, and `io_runtime::spawn` closures via `Arc::new`/`Box::new`; `rpc_bind` and
  `rpc_bind_udp` call infallible `oneshot()` and `BTreeMap::insert`; and post-RPC constructors
  allocate socket `Arc`s and insert into `tcp_listeners`/`udp_sockets` infallibly — aborting the
  process on OOM instead of returning `E_OUT_OF_MEMORY`.
- **Fix**: Add `try_oneshot()` (`Arc::try_new`) in `oneshot.rs`; replace `BTreeMap` for
  `rpc_map`/`tcp_listeners`/`udp_sockets` (at most `IO_SUBCHANNELS = 4` sockets, matching the
  existing `TODO` at `channel.rs:734-735`) with fixed-capacity or fallibly-reserved storage; and in
  `rt_net::bind`, use `Arc::try_new`, fallible `io_runtime::try_spawn`, and fallible
  `posix::push_file` before committing `PendingBind::into_result()` so OOM rolls back the `sys-io`
  handle cleanly. Add an OOM pressure test verifying `bind()` returns `E_OUT_OF_MEMORY` without
  leaking slots.

#### RT-28. [MEDIUM-HIGH] Sequence-Number Mismatch Handling in `ClientConnection::do_rpc`
- **Locations**: `src/sys/lib/moto-sdk/src/ipc/sync.rs:251-285` (`assert_eq!` at `:259-260, 272`;
  compare server-side error handling at `:501-517, 541-552`).
- **Mechanism**: `ClientConnection` shares its single-page buffer read-write with the server. In
  `do_rpc()`, lines `259-260` assert `seq == self.seq` and `seq & 1 == 0` after `fetch_add(1)` on
  the shared `RequestHeader::seq`, and line `272` asserts `self.seq == seq` on any reply `seq` not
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
  destructors, `rt_tls.rs:217-225`) or skipping libc's `LAST_KEY_SLOT` (see also **RT-3**).
- **Fix**: Bound ordinary destructor rounds to a fixed limit (e.g., `PTHREAD_DESTRUCTOR_ITERATIONS`
  = 4–8, verified against external Rust stdlib's `DEFER -> RUN` cleanup guard state machine so the
  cleanup guard still runs after ordinary destructors settle) and bound `run_last_dtor()` so libc
  teardown always executes even if an ordinary destructor loops. Add a `systest` case with a
  self-repopulating TLS destructor verifying bounded exit while normal `thread_local!` `Drop` runs.

#### RT-30. [MEDIUM] Network Channel Memory Ordering Audit
- **Locations**: `src/sys/lib/moto-sdk/src/io/net/channel.rs:253-263, 873-874, 1176-1215`
  (`SeqCst` fences at `:873` and `:1209`);
  `src/sys/lib/moto-sdk/src/ipc/io_channel.rs:536-629, 994-1104`.
- **Mechanism**: `dispatch_incoming` and `tx_send_batch` execute full `fence(Ordering::SeqCst)`
  (`mfence` on x86_64) on every received and transmitted message, even though `io_channel` ring
  slots already publish via `slot.stamp.store(..., Release)` / `load(Acquire)` (`io_channel.rs:1032,
  1066`). The comment at `channel.rs:253-263` notes prior failures when those fences were removed,
  leaving unclear whether an `Acquire`/`Release` gap remains in `IoPage`/`PendingStreamTx`/`mpmc`
  publication or whether the fences are leftover from the deleted legacy I/O thread. Separately,
  `io_channel.rs:536-629` uses genuine Dekker store-load `SeqCst` fences for wait/page-wait bits.
- **Fix**: Audit each TX (`IoPage` write -> `PendingStreamTx`/`send_queue` -> `io_channel::send`),
  RX (`io_channel::recv` -> `dispatch_incoming` -> socket queue/oneshot), and page bitmap
  (`alloc_page`/`free_page` + Dekker wait bits) ordering edge individually; fix any missing
  `Acquire`/`Release` pair, remove proven-redundant `SeqCst` fences one at a time while keeping
  `io_channel`'s Dekker wait-bit fences intact, and validate with stress/soak tests and benchmarks.

#### RT-31. [MEDIUM] Final Kernel Log Drain on Orderly `sys-tty` Exit
- **Locations**: `src/sys/sys-tty/src/main.rs:181-268` (early break at `:219-221`);
  `src/sys/sys-tty/src/forwarder.rs:193-283`; `src/sys/sys-tty/src/kernel_log.rs:28-80`.
- **Mechanism**: When `sys-tty`'s child exits, `stdin_thread` checks `exit1.load(Relaxed)` at the
  top of its loop (`main.rs:219-221`) and breaks immediately without draining remaining frames from
  `kernel_log_buf` (nor handling a final `DrainStatus::Busy` frame). `Forwarder::start` drops its
  worker `JoinHandle` (`forwarder.rs:205-210`) and provides no shutdown/drain/ack method, so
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
  `descriptor_count()` returns `None` (`stdio.rs:1810-1812`), causing the writer's `SysCpu::wake` to
  surface raw `E_BAD_HANDLE`. External Rust stdlib's `stdio/motor.rs:96-98` classifies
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
  in-process builtin — including `unset MOTOR_OS_CAPS` and `exit` — fails with status `126`, leaving
  no in-process way to undo the export (whereas child shells launched with `MOTOR_OS_CAPS=... sh`
  already have `rt.vdso` consume the env var at spawn and cannot widen their immutable mask).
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
  private staging above the memory bound). Add a `utilities.rs` test checking staging/`.bak` privacy.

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
  `src/sys/lib/moto-rt/src/fs.rs:73-77, 192-202` and `src/sys/sys-io/src/runtime/fs.rs:732, 781-835`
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
- **Locations**: Missing `BrokenPipe` handling at `src/sys/tools/sysbox/src/commands/{sort.rs:250-256,
  uniq.rs:93-98, 171, cut.rs:12-15, 227-230, 242-245, 284-286, tr.rs:140-147, echo.rs:133-139}`;
  existing `BrokenPipe`-quiet handlers at `head.rs:464-474` (shared by `tail.rs:12-16, 64, 104`) and
  `diff.rs:95-101`.
- **Mechanism**: While `head`, `tail`, and `diff` suppress stderr diagnostics on
  `ErrorKind::BrokenPipe`, `sort`, `uniq`, `cut`, `tr`, and `echo` print ordinary write-error
  messages when a downstream pipeline reader exits early (and `cut` also prints `Try 'cut --help'`).
  On Motor OS, pipe reader closure will produce `ErrorKind::BrokenPipe` once **RT-33** lands.
- **Fix**: Extract a shared write-error helper in `src/sys/tools/sysbox/src/commands/` (e.g.,
  `exit_write_error(cmd, err, is_stdout, exit_code)`) that exits quietly on stdout `BrokenPipe`
  while continuing to report errors on explicit output files (`sort -o`, `uniq IN OUT`), migrate
  `head`, `tail`, `diff`, `sort`, `uniq`, `cut`, `tr`, and `echo` to it, and add closed-stdout pipe
  tests in `sysbox/tests/` (gating Motor assertions on **RT-33**).

#### U-7. [LOW] `xargs` EOF Quoting and `-I` Scope
- **Locations**: `src/sys/tools/sysbox/src/commands/xargs_tokens.rs:80-91`;
  `src/sys/tools/sysbox/src/commands/xargs.rs:219-243` (line `220`);
  `src/sys/tools/sysbox/tests/utilities/xargs.rs:261-269`; `docs/tools.md:274-287`.
- **Mechanism**: (1) In `xargs_tokens.rs:80-91`, EOF checks `quote.filter(|_| !value.is_empty())`
  (accepting an unterminated empty quote `'`/`"` at EOF without trailing `\n`) and
  `if active && (!value.is_empty() || delimiter.is_some())` (dropping an empty quoted argument
  `''`/`""` at EOF without trailing `\n`, unlike `''\n`). Empirically, GNU findutils 4.9.0 has this
  exact EOF quirk. (2) `-I` command-name scope at `xargs.rs:220` (`let literal = index == 0 ||
  (default && index == 1);`) **already matches** POSIX `xargs` and GNU findutils 4.9.0 (neither
  substitutes `-I` into `argv[0]`).
- **Fix**: Decide whether to prefer strict consistency with newline-terminated input over GNU
  findutils's EOF quirk: if strict, drop `.filter(|_| !value.is_empty())` at `xargs_tokens.rs:80`
  and emit `if active` at `:88` (with unit tests in `utilities/xargs.rs` for `''`, `""`, `'`, `"`,
  and `a ''` at EOF). Keep `xargs.rs:220` unchanged (do not substitute `-I` in `argv[0]`) and add a
  test verifying `xargs -I{} {} arg` keeps `{}` literal as the command name.

#### U-8. [LOW] Sysbox `sort -hf`, `tr` Class-Length, and `cut` Newline Buffering
- **Locations**: `src/sys/tools/sysbox/src/commands/sort_numeric.rs:64-83`,
  `sort_keys.rs:14-16`, `tests/commands/sysbox_sort.rs:157-158`, `docs/tools.md:239-250`;
  `src/sys/tools/sysbox/src/commands/tr.rs:74-83`, `tr_sets.rs:2-5, 73-74`;
  `src/sys/tools/sysbox/src/commands/cut.rs:212-233`, `tests/utilities/cut.rs:65-75`.
- **Mechanism**: (1) `sort -hf` folds `suffix.to_ascii_uppercase()` (`sort_numeric.rs:71-79`),
  which **already matches** GNU coreutils 9.4 (`LC_ALL=C sort -hf` yields `999, 1K, 1m, 2M`); only
  `docs/tools.md` omits `-hf`. (2) `tr_sets::Array` stores `classes: Vec<(usize, String)>` without
  expanded class length, so `tr.rs:77` hardcodes `offset + 26 == second.bytes.len()`, misclassifying
  non-26-byte classes such as `[:digit:]` (10 bytes) followed by 16 literal bytes. (3)
  `cut.rs:212-233` calls `input.read_to_end(&mut bytes)` whenever `self.fields && delimiter ==
  b'\n'`, buffering entire files or infinite streams in RAM.
- **Fix**: Split into small patches: (1) document `-hf` suffix folding in `docs/tools.md`; (2)
  store `(offset, len, name)` in `tr_sets::Array::classes` and replace `offset + 26` in `tr.rs:77`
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
- **Locations**: External `moturus/gix` (`src/build-scripts/external-sources.sh:24`); in-repo docs at
  `docs/gix.md:83, 90, 394, 552`, `img_files/motor-toolchain/user/lib/www/gix.html`.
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

#### P-1. 64 Serialized 4 KiB VirtIO Reads at Boot for Unused `BlockCache::pinned_blocks`
- **Locations**: `src/sys/lib/moto-sdk/src/async_fs/block_cache.rs:579-594`.
- **Bottleneck**: Before `sys-io` starts `sys-init`, every `MotorFs` mount issues 64 sequential
  single-block VirtIO reads (64 queue kicks/VM exits/IRQs) and pins 256 KiB of RAM in
  `pinned_blocks`, even though clean boots inspect only 1 block (`txn_log_start`) and
  `pinned_blocks` is never read again after `open()`.
- **Fix**: Delete `pinned_blocks` (**S-19**), reading `txn_log_start` once and batch-reading replay
  blocks only when the journal is dirty.

#### P-2. 8× Full 64-Page `FsClient` Setups at Boot in `strobe::io_thread`
- **Locations**: `src/sys/strobe/src/io_thread.rs:46-105`.
- **Bottleneck**: `strobe` constructs and tears down two `LocalRuntime` + 64-page `io_channel`
  instances per initial log file (8× at boot).
- **Fix**: Keep one persistent `(LocalRuntime, FsClient)` across `strobe::io_thread`'s lifetime.

#### P-3. Unused `Stdio::piped()` Shared-Memory Allocations per Daemon in `sys-init`
- **Locations**: `src/sys/sys-init/src/main.rs:174-183`.
- **Bottleneck**: `sys-init::spawn_service` allocates 3 shared-memory `Stdio::piped()` pairs per
  service and immediately drops `_child`, wasting boot allocations and leaving daemons with broken
  `E_BAD_HANDLE` pipes.
- **Fix**: Spawn headless background services with `Stdio::null()`.

#### P-4. 6–7 Sequential FS RPCs per `Command::spawn` in `rt.vdso`
- **Locations**: `src/sys/lib/rt.vdso/src/rt_process.rs:433, 586-610`;
  `src/sys/sys-io/src/runtime/fs/spawn.rs`.
- **Bottleneck**: Every `Command::spawn` executes `stat` -> (`$PATH` `stat`) -> `open` -> `metadata`
  -> 4-byte `read` (magic check) -> duplicate `metadata` -> `CMD_SPAWN` across IPC.
- **Fix**: Pass the resolved path (or `entry_id` from a single `stat`) directly to `CMD_SPAWN`,
  returning a distinct shebang response for `#!` scripts so native ELF spawns take 1–2 RPCs
  (paired with **S-18** for `rt.vdso` template caching).

#### P-5. Per-Lookup `moto_dns::Client` IPC Connection Setup/Teardown in `rt.vdso`
- **Locations**: `src/sys/lib/rt.vdso/src/net/rt_net.rs:139`.
- **Bottleneck**: `rt_net::dns_lookup` connects and tears down a fresh `moto_dns::Client` IPC
  channel on every `ToSocketAddrs` / `getaddrinfo` lookup.
- **Fix**: Reuse a persistent process-wide `moto_dns::Client` connection (reconnecting on channel
  disconnect).

#### P-6. `dns-resolver` Per-Query Disk Re-Read and TOML Re-Parse of Config and `hosts` Files
- **Locations**: `src/sys/dns-resolver/src/{bridge.rs:34, config.rs:108}`.
- **Bottleneck**: Every incoming DNS query re-reads and re-parses `hosts`, `sys-net.toml`, and
  `dhcp.toml` from disk.
- **Fix**: Cache parsed resolver configuration and `hosts` entries in memory, refreshing `dhcp.toml`
  only on mtime or TTL expiry.

#### P-7. Sequential `A` Then `AAAA` Upstream UDP Queries in `dns-resolver`
- **Locations**: `src/sys/dns-resolver/src/dns.rs:69`.
- **Bottleneck**: `dns-resolver` awaits upstream `A` and `AAAA` UDP queries sequentially, doubling
  WAN DNS lookup latency.
- **Fix**: Send and await `A` and `AAAA` queries concurrently on a single UDP socket.

#### P-30. [MEDIUM] Boot Timestamps From `kloader` Entry
- **Locations**: `src/boot/x64.kloader/src/main.rs:149-166`;
  `src/boot/x64.kloader/src/loader.rs:27-33, 89-95`; `src/sys/kernel/src/init.rs:173-179, 409-415`;
  `src/sys/kernel/src/arch/x64/time.rs:252-255`; `src/sys/kernel/src/xray/logger.rs:42, 81`;
  `src/sys/kernel/src/mm/virt.rs:945`; `src/sys/sys-tty/src/main.rs:114`;
  `src/sys/lib/moto-rt/src/time.rs:138`; `docs/plans/boot-time.md:8-12`.
- **Mechanism**: `x64.kloader` already captures `rdtsc()` at `bsp_start` entry and passes it to the
  kernel in `KernelBootupInfo.start_tsc`, but the kernel ignores it and hardcodes
  `time::system_start_time()` to `Instant::from_u64(0)` (`time.rs:252-255`). Because the VMM
  initializes the guest TSC at vCPU creation — potentially seconds before any guest instruction runs
  while syncing a freshly copied qcow2 image — all boot timestamps (`kernel up`, `most services up`,
  kernel log prefixes, `since_system_start()`) include pre-guest VMM time.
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
- **Mechanism**: (1) External `toolchain-native-install.sh` runs `find "$destination" -type d | xargs
  chmod` and `find "$destination" -type f` *inside* `for overlay`, walking and `chmod`ing merged
  trees such as `/user/lib/rust` (populated by both `rustc` and `rust-analyzer` overlays) multiple
  times. (2) In `KernelLogMode::Strobe`, `strobe::io_thread::process_raw_log_record` calls
  `self.submit(record.data, true)` (`flush = true`, `io_thread.rs:361`), forcing `File::write` +
  `File::flush()` (`CMD_FLUSH` global filesystem flush in `sys-io`) on every raw kernel log batch —
  unlike ordinary log entries, which flush only on `WARN`/`ERROR` (`io_thread.rs:167-169`) — with
  no counter or test budget detecting chatty per-operation kernel logging.
- **Fix**: (1) In external `motor-os-toolchain` *(flag external-repo change)*, move the `find`/`chmod`
  pass outside `for overlay` so modes are applied once per unique merged destination tree. (2) In
  `strobe::io_thread`, coalesce/defer `flush()` for routine info/debug raw kernel log batches
  (flushing immediately on `WARN`/`ERROR` or timer), and expose/assert a kernel-log record/batch
  counter in tests to catch per-operation kernel-logging regressions.

### 2.2 Userspace Allocator, vDSO, Async Runtime & Stdio

#### P-8. Userspace Double-Zeroing of Every `> 4 KiB` `GlobalAlloc::alloc_zeroed`
- **Locations**: `src/sys/lib/rt.vdso/src/rt_alloc.rs:19-27, 117-122`;
  `src/sys/lib/frusa/src/lib.rs`.
- **Bottleneck**: Neither `BackEndAllocator`, `Frusa4K`, nor `CachedAlloc` overrides
  `GlobalAlloc::alloc_zeroed`, causing Rust's default implementation to `memset` pages just zeroed
  by the kernel in `PageTable::map_page`.
- **Fix**: Implement `alloc_zeroed` on `BackEndAllocator` (fresh `SysMem::alloc` pages are
  kernel-zeroed) and forward `> 4 KiB` `alloc_zeroed` requests directly in `Frusa4K` and
  `CachedAlloc`.

#### P-9. 4 Heap Allocations and `BTreeMap` Churn per `LocalRuntime::spawn`
- **Locations**: `src/sys/lib/moto-sdk/src/async_runtime/local_runtime.rs:884-908`.
- **Bottleneck**: Every `LocalRuntime::spawn` performs 4 heap allocations (`oneshot`, `Box::pin(f)`,
  `Box::pin(wrapper)`, `Arc<MotoWaker>`) plus `BTreeMap` insert, per-poll lookup, and remove.
- **Fix**: Unify `Task` and `MotoWaker` into a single intrusive `Arc<Task>` node (and add
  `spawn_detached` skipping `oneshot`).

#### P-10. [FIXED] Per-Interrupt `SysHandleFuture` Allocation in `Virtqueue::reclaim_task`

`Virtqueue::reclaim_task` now creates one `SysHandleFuture` before its loop and calls `rearm()`
after each completed wait (with **IO-7** / **RT-10**).

#### P-11. `NetPool` Eager `1 -> 0` 65-Page `io_channel` & OS-Thread Teardown
- **Locations**: `src/sys/lib/rt.vdso/src/net/pool.rs:133-288`;
  `src/sys/lib/moto-sdk/src/io/net/channel.rs:1624-1648`.
- **Bottleneck**: Closing the last active socket immediately destroys the 65-page (`260 KiB`)
  `io_channel` and kills its worker OS thread, forcing processes like `dns-resolver` (which opens
  and closes one `UdpSocket` per query) to pay full thread + 65-page shared-memory setup/teardown on
  every query.
- **Fix**: Retain one warm `NetChannel` per process (and multiplex `NetDriver`s onto
  `rt::io_runtime`, **S-8**).

#### P-12. Double `Vec` Heap Allocation on Every `readv` / `writev` Across `moto-rt` and `rt.vdso`
- **Locations**: `src/sys/lib/moto-rt/src/fs.rs:254-307`;
  `src/sys/lib/rt.vdso/src/posix.rs:146-196`.
- **Bottleneck**: Vectored I/O allocates temporary `Vec`s on both sides of the vDSO vtable boundary
  instead of passing ABI-compatible `(ptr, len)` `IoSlice` descriptors directly.
- **Fix**: Pass `(iov_ptr, iov_cnt)` directly across the vDSO entry point without intermediate `Vec`
  conversions (*vet `moto-rt` ABI touch per `AGENTS.md` Note 4*).

#### P-13. Unconditional `SysCpu::sched_yield()` on Every `StdioImpl::write` and `flush`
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
  `src/sys/sys-io/src/runtime/fs.rs:916-927, 1350-1367`;
  `src/sys/lib/moto-sdk/src/sys_io/api_fs.rs:33, 305, 648`.
- **Mechanism**: (1) Every synchronous FS call goes through `AsyncFsClient::blocking_run` ->
  `async_run`, allocating a `oneshot()` (`Arc`) + boxed closure + `Box::pin`, and on `rt::io_runtime`
  `main_runtime_task` calls `LocalRuntime::spawn(...)` (4 more heap allocations + `BTreeMap` churn
  per **P-9**). (2) `rt_fs::stat(path)` (`rt_fs.rs:545-550`) issues `CMD_STAT_PATH` followed by a
  second `CMD_METADATA` RPC, paying two IPC round-trips, two mount/FS read-lock acquisitions, and
  two role-permission checks per `stat(2)` / `std::fs::metadata(path)` call.
- **Fix**: Replace per-request `LocalRuntime::spawn` + `oneshot` in `AsyncFsClient` with a bounded
  pool of resident workers or reusable typed request slots (or eliminate `AsyncFsClient` via
  **S-7**) while keeping `run_response_pump` runnable. Add a combined path-stat+metadata command in
  `api_fs.rs` and `sys-io/src/runtime/fs.rs` returning `(entry_id, Metadata)` under one role check
  and filesystem read lock (also benefiting **P-4**), and verify with a `stat` benchmark.

#### P-34. [LOW] Rush Non-Socket `stdin` Peek Overhead
- **Locations**: `src/bin/rush/src/sys/motor.rs:114-120`; `src/bin/rush/src/sys/mod.rs:67-105`;
  `src/bin/rush/src/sys/unix.rs:60-76`; `src/sys/lib/rt.vdso/src/net/rt_net.rs:367-389`;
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

### 2.3 Kernel SMP, Memory Management & Syscall Hot Paths

#### P-14. Burst-Wake Idle-CPU Convoy and Duplicate IPI Storm
- **Locations**: `src/sys/kernel/src/sched/scheduler.rs`; `src/sys/kernel/src/sched/idle.rs`.
- **Bottleneck**: Because an idle CPU's bit in the idle bitmap stays set until the target vCPU exits
  `hlt` (~25 µs), burst wakes (e.g., `futex_wake_all`) repeatedly pick the *same* lowest-numbered
  idle CPU and send `N` duplicate wakeup IPIs while other idle CPUs stay asleep.
- **Fix**: Atomically claim or rotate target bits in the idle bitmap on wakeup dispatch so
  concurrent burst wakes fan out across distinct idle CPUs without duplicate IPIs.

#### P-15. Global `KERNEL_STATS` `Arc` Refcount Bouncing on Every IRQ, Tick, and Wait
- **Locations**: `src/sys/kernel/src/xray/stats.rs:1098` (24 hot kernel call sites).
- **Bottleneck**: Calling `kernel_stats()` clones the global `Arc<KProcessStats>` (2 atomic RMWs per
  call, 4–6 global cacheline bounces per timer IRQ) when
  `kernel_stats_ref() -> &'static KProcessStats` already exists.
- **Fix**: Replace `kernel_stats()` calls with `kernel_stats_ref()`.

#### P-16. Per-Process `PerCpuStats` 84-Metric Allocation Bloat for Kernel-Only Counters
- **Locations**: `src/sys/kernel/src/xray/stats.rs:390-460`.
- **Bottleneck**: Every process allocates all 84 kernel metrics per CPU (`11.2 KiB`/process on 16
  CPUs), even though ~89% of counters are kernel-only and permanently zero on user processes.
- **Fix**: Split the ~12 per-process counters from global kernel-only counters and make the metric
  catalog `static`.

#### P-17. Silent Single-Page Truncation of Process CPU Stats in `fill_percpu_stats_page`
- **Locations**: `src/sys/kernel/src/xray/stats.rs:1147-1175`.
- **Bottleneck**: `fill_percpu_stats_page` stops without indication once a single 4 KiB page fills
  (truncating after ~14 processes on 16 CPUs or ~6 processes on 32 CPUs).
- **Fix**: Add cursor-based pagination to `get_percpu_stats_v1` so userspace collectors read all
  active processes cleanly.

#### P-18. Spinlock-Held Eager Page Zeroing and Missing `total_small_pages()` Preflight
- **Locations**: `src/sys/kernel/src/mm/virt.rs:421-506`;
  `src/sys/kernel/src/mm/virt_intrusive.rs:477-545`.
- **Bottleneck**: Eager allocations zero backing frames while holding `used_segments.lock()` and
  lack a preflight check against `phys::total_small_pages()` (allowing impossible requests to
  trigger OOM kills before failing).
- **Fix**: Preflight eager page counts against `total_small_pages()` and allocate/zero frames
  outside `used_segments.lock()`.

#### P-19. Unbatched Per-Page TLB Shootdowns in `share_range_with`
- **Locations**: `src/sys/kernel/src/mm/virt_intrusive.rs:885-924`.
- **Bottleneck**: `share_range_with` calls `remap_page` in a per-page loop, issuing one cross-CPU
  TLB shootdown IPI per 4 KiB page across 64-page `io_channel` setups.
- **Fix**: Batch PTE updates in `share_range_with` and issue a single range TLB invalidation after
  updating the range.

#### P-20. Full-CR3 TLB Flushes on Small 2 MiB Huge-Page Unmaps
- **Locations**: `src/sys/kernel/src/arch/x64/paging.rs:692-712, 1006`.
- **Bottleneck**: Unmapping even a single 2 MiB huge page passes `num_pages` in 4 KiB units
  (`512 > 33`), triggering a full CR3 flush instead of one `invlpg`.
- **Fix**: Count invalidated TLB leaf entries rather than 4 KiB sub-pages when choosing between
  `invlpg` and full CR3 reload.

#### P-21. `Slab4096` Linear Bitmap Scan From Index 0 on Every Allocation
- **Locations**: `src/sys/kernel/src/mm/slab.rs:180`.
- **Bottleneck**: `Slab4096::alloc` linearly scans full bitmap words from index 0 on every slab
  allocation.
- **Fix**: Track a `next_word: AtomicU8` hint in `Slab4096` updated on allocation and free.

#### P-22. Per-Handle `wait_objects` Spinlock Thrashing in `SysCpu::wait`
- **Locations**: `src/sys/kernel/src/uspace/sys_cpu.rs:80-110, 159`.
- **Bottleneck**: `SysCpu::wait` acquires and releases `wait_objects.lock()` `H + W` times per
  syscall (`H` waited handles + `W` woken handles).
- **Fix**: Batch handle resolution and wake acknowledgments under two lock holds per `SysCpu::wait`.

#### P-23. Heap Allocation Churn in `SysObj` URL Parsing
- **Locations**: `src/sys/kernel/src/uspace/sys_obj.rs`.
- **Bottleneck**: `SysObj` URL parsing performs 5–6 small kernel-heap allocations (`String`/`Vec`)
  on every IPC `get`/`create`/`listen` call.
- **Fix**: Parse and validate `SysObj` URL slices in-place using a bounded stack buffer.

#### P-35. [MEDIUM] Coalesce Cross-CPU Broadcasts at Process Exit
- **Locations**: `src/sys/kernel/src/mm/user.rs:141-165` (`UserAddressSpace::release_user_memory`);
  `src/sys/kernel/src/mm/virt.rs:394-401, 1013-1015`;
  `src/sys/kernel/src/mm/virt_intrusive.rs:1166-1187`;
  `src/sys/kernel/src/arch/x64/paging.rs:589-598, 975-989`;
  `src/sys/kernel/src/arch/x64/tlb.rs:10-18, 45-188`.
- **Mechanism**: Every process exit issues two back-to-back all-CPU broadcast TLB shootdowns in
  `release_user_memory()`: first `tlb::evict_user_page_table(page_table.phys_addr())`
  (`user.rs:152`, using sentinel `num_pages == EVICT_PAGE_TABLE`), and immediately afterward
  `KERNEL_ADDRESS_SPACE.free_cached_stacks(...)` (`user.rs:158-163`), which unmaps the process's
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
  `434-505` (`unmap_page`), `975-989` (`PageTable::unmap_pages`);
  `src/sys/kernel/src/mm/virt_intrusive.rs:348-353, 1174-1179` (`VmemSegment::mapped_pages`);
  `src/sys/kernel/src/mm/virt.rs:413-421` (`VmemRegion::clear`).
- **Mechanism**: After clearing each PTE, `PageTableImpl::unmap_page` calls `HwPageTable::is_empty()`
  which scans `entries[0..512]` from index `0`. Because `VmemSegment::mapped_pages` iterates
  ascending (`self.pages.iter()`) and `VmemRegion::clear` pops segments ascending (`pop_first()`),
  unmapping a full 512-entry L1 table reads every already-cleared slot on each page (~256.5 reads
  per page, `131,328` u64 reads per 2 MiB table, and similarly for L2/L3). In descending order,
  `entries[0]` stays live until the final entry, exiting on the first read for 511/512 pages (`>125×`
  fewer PTE loads).
- **Fix**: Measure a large small-page `SysMem::unmap` and large process exit first, then switch
  `VmemSegment::mapped_pages()` (`virt_intrusive.rs:348`) to `self.pages.iter().rev()` and pop
  segments descending in `VmemRegion::clear()` (`virt.rs:416`) (`PageTable::unmap_pages` already
  computes `[min, max)` order-independently). Add a `paging.rs` boot self-test verifying descending
  unmap and L1/L2/L3 table retirement.

#### P-37. [MEDIUM] Skip Per-Thread User-Stack TLB Shootdowns at Process Exit
- **Locations**: `src/sys/kernel/src/uspace/process.rs:862-978` (`Process::on_thread_exited`),
  `2462-2481` (`Thread::cleanup`); `src/sys/kernel/src/mm/user.rs:463-489` (`drop_stacks`);
  `src/sys/kernel/src/arch/x64/paging.rs:589-598` (`flush_pages`).
- **Mechanism**: In `Process::on_thread_exited()`, `exited_thread.cleanup()` runs at line `958`
  *before* `release_user_memory()` marks the page table dead at line `977`. `drop_stacks()` unmaps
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
  `src/sys/kernel/src/uspace/process.rs:1265-1269`; `src/sys/kernel/src/mm/virt.rs:978-986, 1013-1015`.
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
  `mark_dead` at `:857-862`, `is_dead` at `:864-866`); callers at `src/sys/kernel/src/mm/virt.rs:830`
  and `src/sys/kernel/src/mm/user.rs:100, 143, 152`.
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
  `PageAllocator`), `356-375` (`VmemSegment::release_pages`), `1058-1276` (`SegmentMap` duplicates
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
  (`VmemSegment::fix_pagefault`), `src/sys/kernel/src/mm/virt.rs:223` (unused
  `VaddrMapStatus::ZeroPageMapped`). Executable fills & double copy:
  `src/sys/sys-io/src/runtime/fs/spawn/pager.rs:163-191, 297-312`,
  `src/sys/kernel/src/uspace/pager.rs:230-280`, `src/sys/kernel/src/mm/user.rs:647-668`,
  `src/sys/kernel/src/mm/virt_intrusive.rs:703-730`, `src/sys/sys-io/src/runtime/fs/spawn.rs:210-245`
  (compare shared `rt.vdso` via `share_into_fixed` at `spawn/vdso.rs:146-168` and `mm/virt.rs:1505-1534`).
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
  VM-exit wake). Meanwhile `Scheduler::halt_poll()` uses fixed constants (`HALT_POLL = 200 µs` for 3
  misses, then `HALT_POLL_IDLE = 10 µs`), burning up to 600 µs of host CPU after every sporadic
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

### 2.4 `sys-io` Demand Pager, Storage & Networking Hot Paths

#### P-24. Per-Fault `SysMem::map` / `unmap` TLB Shootdowns for `PageBuf` in `sys-io`'s Demand Pager
- **Locations**: `src/sys/sys-io/src/runtime/fs/spawn/pager.rs:163-191, 299`;
  `src/sys/sys-io/src/runtime/fs/spawn.rs:147`.
- **Bottleneck**: Every multi-page demand fault (`8..128 KiB`) allocates and frees a temporary
  `PageBuf` via `SysMem::map` + double-zero + `SysMem::unmap` (cross-CPU TLB shootdown across
  `sys-io` threads), while 1-page faults issue a redundant 1-block `fs.prefetch` before
  `read_exact_at`.
- **Fix**: Reuse a small bounded pool of `128 KiB` `PageBuf`s in `Pager` and skip `prefetch` when
  `first_key == last_key`.

#### P-25. `#[async_trait]` Heap Boxing on Concrete `FS` Enum in `sys-io`
- **Locations**: `src/sys/sys-io/src/runtime/fs.rs:137-371`;
  `src/sys/lib/motor-fs/src/fs.rs:569, 959`.
- **Bottleneck**: `dyn FileSystem` is unused in `sys-io`, yet `#[async_trait]` heap-boxes every
  `MemFs` operation and double-boxes every `MotorFs` 4 KiB chunk (with `MotorFs::copy_file_range`'s
  `[u8; 4096]` future exceeding 4 KiB and triggering `SysMem::map`/`unmap` TLB shootdowns per
  chunk).
- **Fix**: Use native `async fn` / concrete `FS` dispatch without `Box<dyn Future>` boxing (paired
  with **S-20**).

#### P-26. Redundant `Entry` Block Fetches and `get_empty_block` Double-Buffer CoW in `MotorFs`
- **Locations**: `src/sys/lib/motor-fs/src/fs.rs:571-595`;
  `src/sys/lib/moto-sdk/src/async_fs/block_cache.rs:902-907`.
- **Bottleneck**: `MotorFs` metadata/write paths fetch and validate the same `Entry` block up to 4
  times per RPC, while `BlockCache::get_empty_block` zeroes a clean block only for the caller to
  immediately CoW-allocate and zero a second dirty block.
- **Fix**: Pass already-fetched `CachedBlock`s into `check_access`/`lookup_child`. (**Partially
  fixed** by **IO-5**: `BlockCache::get_empty_block` now clears the dirty buffer directly, skipping
  clean-buffer allocation/zeroing on a miss and skipping the before-image copy on a hit.)

#### P-27. Per-Batch Detached 500 ms Flush-Timer Task Spawns in `MotorFs` `TxnLogger`
- **Locations**: `src/sys/lib/motor-fs/src/txn_log.rs:172`.
- **Bottleneck**: `TxnLogger` spawns a fresh detached 500 ms timer task on every transaction batch
  even when the batch flushes immediately before the timer expires.
- **Fix**: Drive batch flush deadlines from a single reusable timer inside `committer_task`.

#### P-28. Vsock 3× RX Wakeup Amplification and Per-Page `CreditUpdate` Traffic
- **Locations**: `src/sys/sys-io/src/runtime/vsock.rs:1237, 1451, 2138`.
- **Bottleneck**: Vsock triggers 3 `state_notify.notify_one()` wakeups per incoming RX frame and
  emits a `CreditUpdate` VirtIO frame on every single 4 KiB page consumed.
- **Fix**: Coalesce vsock RX notifications into one wakeup per frame and watermark `CreditUpdate`
  emissions (e.g., at 25% of `buf_alloc`).

#### P-29. O(N) TCP Socket Scans on Unmatched SYNs and Ephemeral Port Probes
- **Locations**: `src/sys/sys-io/netstack/src/iface/interface/tcp.rs:131, 194`;
  `src/sys/sys-io/src/runtime/net.rs:942`.
- **Bottleneck**: Because `DemuxIndex` does not index listening/bound local TCP ports by port,
  `netstack` linearly scans all sockets before unmatched-SYN `RST` rate limiting and `net.rs`
  linearly scans all sockets on every ephemeral TCP port probe.
- **Fix**: Index bound/listening local TCP ports in `DemuxIndex` (paired with **S-1** and **S-24**)
  so listener lookup and ephemeral port conflict checks are O(1) while unmatched-SYN rate limiting
  runs without scanning sockets.

#### P-44. [MEDIUM] Dynamic Block Cache Capacity Scaling (`RAM/16`)
- **Locations**: `src/sys/sys-io/src/runtime/fs.rs:59-70` (`block_cache_blocks`);
  `src/sys/sys-io/src/runtime/mod.rs:25-39`;
  `src/sys/lib/moto-sdk/src/async_fs/block_cache.rs:317-379` (`SupportingCaches::free_blocks`);
  `src/sys/sys-io/src/runtime/fs/memory.rs:9-46` (`FreeCaches::reclaim_if_pressured`);
  `src/sys/tests/systest/src/fs.rs:971-983` (`block_cache_capacity_test`).
- **Mechanism**: `block_cache_blocks()` sizes the root `MotorFs` cache to
  `((ram_mib >> 10) + 1) * 16` MiB on guests `>= 1639` MiB — 144 MiB on an 8 GiB guest, enough for
  `rustc` or LLVM alone but not both together. Because `BlockCache` recycles evicted buffers into
  `SupportingCaches::free_blocks` without releasing them back to the OS (and
  `FreeCaches::reclaim_if_pressured` only reclaims `memfs`, not `BlockCache`; see also **IO-17**),
  raising the static cap to `RAM/16` (512 MiB on 8 GiB) without a shrink path would permanently pin
  up to 512 MiB in `sys-io` after demand falls.
- **Fix**: Benchmark `rustc`/LLVM build workloads on 4–8 GiB guests at 144 MiB vs. `RAM/16` to
  measure executable re-read savings. If justified, add pressure-driven clean-LRU eviction and
  `free_blocks` release in `BlockCache` wired into `sys-io`'s `low_memory()` /
  `FreeCaches::reclaim_if_pressured` before raising the cap, and update `block_cache_capacity_test`
  and docs (`architecture.html`, `filesystem.html`).

#### P-45. [MEDIUM-HIGH] Multi-Block `on_cmd_write_multi` Transactions & Journaling Overhead
- **Locations**: `src/sys/sys-io/src/runtime/fs.rs:1110-1155` (`on_cmd_write_multi`);
  `src/sys/lib/motor-fs/src/fs.rs:912-923`; `src/sys/lib/motor-fs/src/txn.rs:348-433`
  (`Txn::do_write_txn`); `src/sys/lib/motor-fs/src/layout.rs:34-35` (`MAX_BLOCKS_IN_TXN = 32`,
  `MAX_BLOCKS_IN_TXN_LOG = 64`); `src/sys/lib/motor-fs/src/txn_log.rs:64-85, 374-415`.
- **Mechanism**: `on_cmd_write_multi` batches up to 8 pages (32 KiB) under one `FsRuntime` write
  lock, but calls `fs_guard.write()` once per 4 KiB chunk — executing a separate `Txn::do_write_txn`
  (entry validation, B+-tree walk, size/mtime update, `lookup_cursors` invalidation, and commit)
  for every block. Moreover, `motor-fs` journals full data+metadata into a fixed 64-block journal
  (`txn_log_start = total_blocks - MAX_BLOCKS_IN_TXN_LOG`), forcing a full journal rotation and
  double-write checkpoint every ~60 dirty data blocks while enlarging the journal would change the
  on-disk format.
- **Fix**: (1) Add a format-compatible bounded multi-block write transaction (`write_multi` capped
  within `MAX_BLOCKS_IN_TXN`) that amortizes entry validation, B+-tree leaf traversal, size/mtime
  updates, and cursor invalidation per batch while preserving exact partial-write counts on
  mid-batch `StorageFull`. (2) Evaluate format-compatible metadata-only journaling for **newly
  allocated** data blocks: write and flush new data blocks to their final locations *before*
  committing metadata (bitmap, B+-tree leaf, entry size) into the existing 64-block journal,
  halving sequential write amplification without exposing stale blocks on crash.

#### P-46. [MEDIUM] VirtIO Block I/O Request & Completion Overhead
- **Locations**: `src/sys/sys-io/src/runtime/fs/block_io.rs:80-156, 207-254`;
  `src/sys/sys-io/src/runtime/fs/devices.rs:102` (`channel(64)`);
  `src/sys/sys-io/src/runtime/fs/virtio_partition.rs:84-184`;
  `src/sys/lib/virtio-async/src/virtio_blk.rs:146-190`;
  `src/sys/lib/virtio-async/src/virtio_queue.rs:956-988` (`VqCompletion::do_poll`);
  `src/sys/lib/moto-sdk/src/async_runtime/channel.rs:321-355` (`BUSY_LOOP_ITERS = 12`).
- **Mechanism**: Each single-chunk block request heap-allocates `vec![phys_addr]` in
  `VirtioPartition`, `Rc<RefCell<Response>>` + a `FuturesUnordered` future in `block_io`, and
  `Vec<UserData>` in `virtio_blk::try_request`. `VqCompletion::do_poll` waits for `reclaim_task`
  without opportunistically draining ready used-ring entries at poll entry, and `block_io::run`'s
  `inbox.recv()` spins `12` iterations on empty polls (`channel.rs:328-343`) despite running on
  `sys-io`'s single-threaded `LocalRuntime` where no other thread can enqueue during the spin.
- **Fix**: Benchmark each change separately against sequential throughput (`fs-bench`), threaded
  tail latency, and `rnetbench` networking under disk load: (1) inline single-chunk response
  (`oneshot::Sender` + small stack page/UserData storage) avoiding `Rc<RefCell<Response>>` and
  `Vec` allocations; (2) opportunistic `reclaim_used_and_rearm()` at poll entry when
  `has_new_used()`; (3) non-spinning local receive for `block_io`'s `inbox`; and (4) `inbox` depth
  tuning relative to VirtIO queue size and concurrent networking.

#### P-47. [LOW] Lightweight TCP `TIME-WAIT` Footprint
- **Locations**: `src/sys/sys-io/src/runtime/net/socket/tcp.rs:104, 1909-2056` (`tcp_linger_task`,
  `tcp_linger_inner`); `src/sys/sys-io/netstack/src/socket/tcp.rs:406, 465, 2156-2177`
  (`CLOSE_DELAY = 10_000 ms`, `TIME_WAIT_RING_FLOOR = 1`, `release_orphan_rings`);
  `docs/plans/networking-remaining-steps.md:116-120`.
- **Mechanism**: **Partially mitigated**: on `TIME-WAIT` entry, `sys-io` already drops the client
  IPC channel (`release_client_sender()`, `socket/tcp.rs:2016`), shrinks RX/TX rings to 1 byte
  (`release_orphan_rings()`), and decrements `orphan_linger` (`:2023-2040`). However, for the full
  10 s `CLOSE_DELAY`, each `TIME-WAIT` connection still retains a full `moto_netstack::tcp::Socket`
  in `SocketSet`, a `MotoSocket` (`TcpState`) in `runtime.inner.sockets`, and a live
  `tcp_linger_task` + 60 s fallback timer.
- **Fix**: Keep low priority unless high short-lived connection-churn benchmarks show `SocketSet`
  scan or memory pressure. When needed, add a compact `TimeWaitTable` in `moto-netstack` storing
  only `(4-tuple, rcv_nxt, snd_nxt, ts_recent, expiry)` swept on one timer so `sys-io` can drop the
  `MotoSocket`, `SocketSet` entry, and `tcp_linger_task` immediately upon entering `TimeWait`.
  Small TCP writes and receive batching remain tracked in the [networking
  plan](networking-remaining-steps.md).

---

## 3. High-Leverage Architectural & Code Simplifications

Each item below is a single cohesive simplification scoped for an incremental 100–300 LOC patch.

#### S-1. Table-Driven TCP Passive Open in `moto-netstack` (~1,500 LOC & ~1 MiB/Listener Removed)
- **Current complexity**: `moto-netstack` requires a full pre-allocated `tcp::Socket` (16 KiB RX/TX
  buffers) in `State::Listen` for every concurrent handshake
  (`sys-io/src/runtime/net/{tcp_listener.rs, tcp_listener/backlog.rs, tcp_listener/half_open.rs,
  socket/tcp.rs}`, ~2,500 LOC). Each listener pre-spawns up to 64 full sockets + async tasks,
  manually evicts half-open sockets, and switches to SYN cookies when all 64 slots fill.
- **Simplification**: Add a lightweight passive-open listener entry + bounded mini-request table
  (with seamless SYN-cookie overflow incorporating **IO-18**) directly in `moto-netstack`'s
  `Interface`, instantiating a `tcp::Socket` only upon valid 3WHS completion and deleting
  `half_open.rs` and `backlog.rs`.

#### S-2. Single Per-Stream Event Loop & Shared `StreamChannelIo` for TCP/Vsock (~700 LOC Removed)
- **Current complexity**: Active TCP connections spawn 5 cooperative tasks and Vsock connections
  spawn 4 tasks on the same single-threaded `LocalRuntime`, coordinating via `Rc<RefCell<...>>`,
  `state_notify`, and `output_lock` while duplicating `io_channel` stream framing, subchannel page
  allocation, and TX queuing across `socket/tcp.rs` and `vsock.rs`.
- **Simplification**: Drive each TCP or Vsock stream from one per-stream `select!` loop backed by a
  shared `StreamChannelIo` helper enforcing `get_remote_page`, `subchannel_mask` validation, and
  bounded TX queues (**IO-1**, **IO-11**, **IO-20**).

#### S-3. Shared `io_channel` Listener Supervisor With OOM Backoff (~200 LOC Removed)
- **Current complexity**: `fs.rs` and `net.rs` maintain separate `io_channel::listen` pool
  supervisors (**IO-10**, fixed in `fs.rs`) and pre-fill 64-element `mpsc` channels with `()`
  tickets per connection.
- **Simplification**: Extract one shared `io_channel` listener supervisor and a lightweight
  counter+`LocalNotify` semaphore for `FS_URL` and `NET_URL`.

#### S-4. Delete Unused `src/sys/lib/timeq` Crate (~135 LOC Removed)
- **Current complexity**: `src/sys/lib/timeq` (135 LOC) has zero callers across the workspace.
- **Simplification**: Remove the unused `timeq` crate from `src/sys/lib/` and workspace manifests.

#### S-5. Prune Dead `Select` Scaffolding From `moto_sdk::mpmc` (~350 LOC Removed)
- **Current complexity**: `moto-sdk/src/mpmc` retains ~350 LOC of unused multi-channel `Select`
  scaffolding with no callers.
- **Simplification**: Remove the dead `Select` modules and helpers from `moto_sdk::mpmc`.

#### S-6. Remove Duplicate `io_channel::{ClientConnection, ServerConnection}` (~500 LOC Removed)
- **Current complexity**: `moto-sdk/src/ipc/io_channel.rs` (2,089 LOC) maintains two parallel
  ring/page implementations: legacy `ClientConnection`/`ServerConnection` (used only by `NetChannel`
  and `icmp.rs`, with `listen()` constructing and `ManuallyDrop`-dismantling `ServerConnection`)
  alongside `Arc<IoChannelImpl>` `(Sender, Receiver)`.
- **Simplification**: Expose non-blocking `try_send`/`try_recv`/`try_alloc_page` on
  `(Sender, Receiver)`, migrate `NetChannel` and `icmp.rs`, and delete
  `ClientConnection`/`ServerConnection`.

#### S-7. Make `FsClient` `Send + Sync` and Delete `rt_fs::AsyncFsClient` Proxy (~300 LOC Removed)
- **Current complexity**: `FsClient` uses `!Send` `RefCell`, forcing `rt.vdso/src/rt_fs.rs` to
  maintain the `AsyncFsClient` task-hopping proxy with `unsafe` cross-thread raw-pointer buffer
  passing (**RT-14**).
- **Simplification**: Split `FsClient` into `Send + Sync` `(Arc<FsClient>, FsDriver)` (matching
  `(NetClient, NetDriver)`), letting caller threads enqueue FS requests directly and deleting
  `AsyncFsClient`.

#### S-8. Multiplex `rt.vdso` `NetPool` / `NetDriver` Onto `rt::io_runtime` (~200 LOC Removed)
- **Current complexity**: `rt.vdso` runs a separate thread-per-4-sockets `LocalRuntime` pool in
  `net/pool.rs` alongside `rt::io_runtime`, driving `NetPool`'s eager `1 -> 0` OS-thread teardown
  (**P-11**).
- **Simplification**: Run `NetDriver` tasks on `rt::io_runtime` and remove `net/pool.rs`'s dedicated
  worker-thread pool.

#### S-9. Unify `stdio_relay.rs` Thread Relays With `rt::io_runtime` Tasks (~150 LOC Removed)
- **Current complexity**: `rt.vdso` maintains two separate stdio relay implementations: dedicated OS
  threads in `stdio_relay.rs` and async tasks in `stdio.rs`.
- **Simplification**: Consolidate stdio relay forwarding onto `rt::io_runtime` async tasks and
  delete `stdio_relay.rs`.

#### S-10. Consolidate `net/blocking.rs` & Custom Wakers Onto `sync_bridge` (~150 LOC Removed)
- **Current complexity**: `rt.vdso/src/net/blocking.rs` duplicates
  `moto_sdk::async_runtime::sync_bridge`'s futex blocking poll bridge while `rt.vdso` defines 6
  separate custom `RawWaker` implementations.
- **Simplification**: Merge `net/blocking.rs` into `sync_bridge` and standardize custom wakers on
  `WaitSet` + `AtomicNotify`.

#### S-11. Remove `StaticPerCpu::get_per_cpu() -> &'static mut T` UB (~60 LOC Net Cleanup)
- **Current complexity**: `StaticPerCpu::get_per_cpu()` hands out `&'static mut T` from `&self` and
  is called reentrantly from IRQ handlers on `Scheduler` and `X2APIC`, creating concurrent aliasing
  `&mut` references.
- **Simplification**: Make `StaticPerCpu` return `&'static T` only, moving `Scheduler`'s two local
  load counters onto `sched_loop`'s stack and using `&self` / direct MSR accesses on `X2APIC`.

#### S-12. Eliminate Kernel `{Process, Thread}::get_mut` `&mut`-From-`&` UB (~150 LOC Net Cleanup)
- **Current complexity**: `Process::get_mut` and `Thread::get_mut` (`uspace/process.rs`) manufacture
  `&mut` references from `&self` via `UnsafeCell` casts across concurrent thread/process operations.
- **Simplification**: Wrap mutable `Process` and `Thread` lifecycle state in
  `SpinLock<ProcessInner>` / `SpinLock<ThreadInner>` + `UnsafeCell<ThreadControlBlock>`, transition
  `ProcessStatus` to `Exiting(code)` as soon as `threads.is_empty()`, and tie `DebugSession`
  (`Weak<Process>`) detach/resume to `Process::release_object`.

#### S-13. Replace Dual-Map `sched/timers.rs` With One `BTreeMap<(Instant, u64), Job>` (~100 LOC)
- **Current complexity**: `src/sys/kernel/src/sched/timers.rs` maintains two synchronized maps
  (`BTreeMap<Instant, BTreeSet<u64>>` + `BTreeMap<u64, Timer>`) plus unused `Ord` implementations.
- **Simplification**: Store `(Instant, timer_id) -> Job` in one `BTreeMap<(Instant, u64), Job>`
  (passing `(Instant, u64)` handles directly to `cancel_timer`).

#### S-14. Replace 30-Lock `SegmentCache` With Exact-Size `KernelStackCache` (~120 LOC Removed)
- **Current complexity**: `SegmentCache` embeds 30 power-of-two `SpinLock<Vec<...>>` buckets inside
  every `UserAddressSpace` (~700 bytes), 29 of which are permanently unused, forcing kernel stacks
  (`6` pages release / `10` pages debug) to round up to `8` / `16` pages.
- **Simplification**: Replace `SegmentCache` with a ~40-line exact-size `KernelStackCache`,
  shrinking `UserAddressSpace` and saving 2 physical frames per thread in release (6 in debug).

#### S-15. Unify `paging.rs` Walkers and Inline `SpinLock<PageTableImpl>` (~160 LOC Removed)
- **Current complexity**: `paging.rs` duplicates 4-level page-table walks across `user_phys_addr`,
  `virt_to_phys`, `is_readable`, `leaf_kind`, and `copy_from_user`, and heap-boxes `PageTable` via
  `UnsafeRef<SpinLock<PageTableImpl>>`.
- **Simplification**: Implement `read_from_user_into` via `pin_user_page` (deleting
  `PageTable::copy_from_user` and `user_phys_addr`), unify the remaining page-table walks into one
  helper, and inline `SpinLock<PageTableImpl>` directly inside `PageTable`.

#### S-16. Share One Direct-Map Intrusive Node Slab in `mm/virt_intrusive.rs` (~70 LOC Removed)
- **Current complexity**: `mm/virt_intrusive.rs` duplicates two identical direct-map intrusive node
  slabs (`PageAllocatorInner` and `SegmentMap`).
- **Simplification**: Extract one shared 45-line generic direct-map intrusive node slab in
  `virt_intrusive.rs`.

#### S-17. Delete Dead `PageSize*` Types in `kernel::mm` (~50 LOC Removed)
- **Current complexity**: `src/sys/kernel/src/mm/mod.rs:83-150` retains unused `PageSize*`
  trait/struct definitions with zero callers.
- **Simplification**: Remove the dead `PageSize*` types from `mm/mod.rs`.

#### S-18. Unify `sys-io` ELF Parsers & Pre-Relocate `rt.vdso` Once at Boot (~300 LOC Removed)
- **Current complexity**: `sys-io` links `third_party/elfloader` solely to re-parse and re-relocate
  `rt.vdso` (`rt_vdso.rs`, `spawn/vdso.rs`) on every child spawn alongside its own `spawn/elf.rs`
  parser (**P-4**).
- **Simplification**: Parse `rt.vdso` once at boot using `spawn/elf.rs`, cache a pre-relocated
  writable segment template for child spawns, and remove the `third_party/elfloader` dependency from
  `sys-io`.

#### S-19. Delete Unused `BlockCache::pinned_blocks` (~70 LOC Removed)
- **Current complexity**: `moto-sdk/src/async_fs/block_cache.rs` maintains `pinned_blocks` state
  populated by 64 serialized VirtIO reads at mount (**P-1**) that is never accessed after
  initialization.
- **Simplification**: Remove `pinned_blocks` from `BlockCache` and read journal blocks directly
  during `TxnLogger` replay only when needed.

#### S-20. Unify `copy_file_range` & Share `async_fs::checks` Policy Helpers (~180 LOC Removed)
- **Current complexity**: `MotorFs` and `MemFs` each implement `copy_file_range` (with
  `MotorFs::copy_file_range` holding a 4 KiB array across `.await`, **P-25**, and diverging on
  partial-write error semantics) and duplicate chmod/create/move validation checks.
- **Simplification**: Implement `copy_file_range` once at the `sys-io` `FS` layer using reusable
  page buffers and share pure validation helpers in `moto_sdk::async_fs::checks`.

#### S-21. Replace `stats_server.rs` Throwaway `LocalRuntime`s With One Channel (~80 LOC Removed)
- **Current complexity**: `sys-io/src/stats_server.rs` constructs two throwaway
  `LocalRuntime::new()` instances on every stats scrape.
- **Simplification**: Query `sys-io:runtime` over one persistent cross-thread stats channel
  initialized at startup.

#### S-22. Delete Dead Helpers in `sys-io/src/util.rs` (~110 LOC Removed)
- **Current complexity**: `sys-io/src/util.rs:52-160` (109 LOC) has no callers.
- **Simplification**: Remove the unused helpers from `sys-io/src/util.rs`.

#### S-23. Remove Unused `crc` Crate & Dead `city_hash.rs` Variants in `motor-fs` (~500 LOC)
- **Current complexity**: The `crc` dependency in `motor-fs/Cargo.toml` and ~500 LOC of unused hash
  variants in `motor-fs/src/city_hash.rs` have no callers.
- **Simplification**: Remove `crc` from `motor-fs/Cargo.toml` and prune unused functions from
  `motor-fs/src/city_hash.rs`.

#### S-24. Remove Shadow CIDR, Route & Port Tables Duplicating `moto-netstack` (~300 LOC Removed)
- **Current complexity**: `sys-io/src/runtime/net.rs` and `net/device.rs` maintain parallel
  `ip_addresses: HashMap<IpCidr, usize>`, `ipv4_routes`, `ipv6_routes`, `assigned_tcp_ports`, and
  `assigned_udp_ports` structures mirroring state already owned and indexed by `moto-netstack`'s
  `Interface` (`ip_addrs`, `routes`, `DemuxIndex`).
- **Simplification**: Query `moto-netstack`'s `Interface` and `SocketSet`/`DemuxIndex` directly as
  the single source of truth for local address ownership, route selection, and port binding.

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
  async-runtime vs. thread-based server trade-off. Any prototype must preserve immediate connect-time
  `SysObj::get_capabilities` checks, bounded backpressure and `FAREWELL` drain, hangup vs. refusal
  distinction, and `rmux-probe` coverage for states the normal client cannot emit.

#### S-27. [LOW] Share Sysbox Error Formatting, Directory Mapping, and Option Parsing
- **Locations**: `src/sys/tools/sysbox/src/commands/wc.rs:353-360` (`pub(super) fn strerror`,
  imported by 9 other commands); duplicated `metadata(path).is_dir()` fallback across
  `src/sys/tools/sysbox/src/commands/{cut.rs:272-276, diff.rs:484, head.rs:435-441, sort.rs:200-202,
  uniq.rs:116-121, 143-146, wc.rs:107-110, 189-199}`; shared `head`/`tail` parser living in
  `src/sys/tools/sysbox/src/commands/head.rs:37-113, 144-273, 380-480` (with fn pointers and
  `command.name == "tail"` branches at `:192, 224`) and imported by `tail.rs:12-15, 40-50`.
- **Mechanism**: Shared cross-command utilities (`strerror`) live inside `wc.rs`, six commands
  duplicate the same Motor `IsADirectory` fallback (workaround for **IO-26**), and `tail.rs`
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
  narrower debug-Motor `rt.vdso` filter at `src/sys/tools/sysbox/tests/utilities.rs:43-80`;
  shared command harness at `src/sys/tools/sysbox/tests/commands/main.rs:1-64`.
- **Mechanism**: Three command test files copy-paste an overly broad `messages()` filter (active on
  all builds, not even gated on debug Motor) that strips any `stderr` line matching
  `<num>:<num>: `, risking hiding real command diagnostics, while `tests/utilities.rs` uses a
  narrower `runtime_debug` rule matching only `rt.vdso` `DEBUG` records on debug Motor builds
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

---

## 4. GitHub Issue 52

These items stem from https://github.com/moturus/motor-os/issues/52.

#### RT-22. [MEDIUM] `IoPage::bytes_mut(&self)` & Duplicate `get_remote_page` `&mut [u8]` Aliasing
- **Locations**: `src/sys/lib/moto-sdk/src/ipc/io_channel.rs:367-384, 898-904, 1111-1117, 1420-1426,
  1609-1611, 1896-1898`; `src/sys/sys-io/src/runtime/net/socket/tcp.rs:2751-2753`.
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
- **Fix**: Change `IoPage::bytes_mut` (and `TcpRxBuf::bytes_mut`) to take `&mut self`, and reject
  duplicate concurrent `get_remote_page` recoveries of the same peer page (or restrict remote pages
  to non-`&mut` access) so safe code cannot construct two live mutable handles to one page.

#### RT-23. [MEDIUM-HIGH] Unsound Typed Reinterpretation & Unmapped Access in `ipc::sync` & `stats`
- **Locations**: `src/sys/lib/moto-sdk/src/ipc/sync.rs:29-44, 322-340, 401-430, 451-464, 533-551`;
  `src/sys/lib/moto-sdk/src/stats/mod.rs:134-153`; `src/sys/lib/moto-sdk/src/sys_io/stats.rs:16-48`;
  `src/sys/sys-io/src/runtime/net/stats.rs:890-898`.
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
  victims + the large victim exited, `free_before_go + small_resident_pages < 768`, `run_delta >= 1`)
  or decide whether kernel recovery should wait for `pending_victim` teardown so `run_delta == 1`.
  Replace parent polling of `in_map` with deterministic synchronization (e.g., pausing a victim or
  using a deterministic kernel self-test / victimless-park fixture for `OomWait` wake isolation).

#### T-2. [MEDIUM-HIGH] `rt.vdso` `DEBUG` Records in Exact Command-Output Comparisons
- **Locations**: `src/sys/lib/rt.vdso/src/util/logging.rs:13-43, 83-90` (`LevelFilter::Debug` under
  `debug_assertions` written to `stderr_pipe()`); routine emitters at
  `src/sys/lib/rt.vdso/src/{rt_fs.rs:286, 1680, 1705, 1890, rt_process.rs:506, 588}`; affected
  Rush tests at `src/bin/rush/tests/{phase0.rs:69, phase3.rs:439, 481, 513, 523, phase5.rs:434,
  phase6.rs:256-288, 511-512, 843, 874-878, shared_input.rs:70}`; affected `rmux` pane tests at
  `src/bin/rmux/tests/motor/terminal.rs:88-100`; ad-hoc workarounds at
  `src/sys/tools/sysbox/tests/utilities.rs:45-80`, `src/sys/tests/wasm-smoke-suite/src/output.rs:8-60`,
  `src/tests/cross-test.sh:2500-2503`.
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
  (`stress_test` ignored on Motor release).
- **Mechanism**: (1) `motor-fs/src/tests.rs` depends on `tokio` and host `AsyncFileBlockDevice`, so
  native Motor runs only `--test committer`. (2) `netstack` unit tests are skipped on native Motor
  release due to ~3.5 min Lorry release build cost. (3) `frusa::tests::stress_test` runs 8 threads ×
  1M steps with allocations up to 8 MiB, triggering millions of raw `SysMem::alloc`/`free` TLB
  shootdowns because `Frusa4K` caches only `<= 4 KiB` (**P-32**).
- **Fix**: (1) Port `motor-fs/src/tests.rs`'s fixture to `LocalRuntime` + a disposable Motor-capable
  in-memory/file block device (matching `tests/committer.rs`) and enable full `motor-fs` unit tests
  in `full-native-test.sh`. (2) Split `frusa::tests::stress_test` into a slab-focused `<= 4 KiB`
  concurrent stress test (run on Motor release) plus a bounded large-allocation test (re-evaluating
  after **P-32**). (3) Track native release build cost for `netstack` and update stale
  `docs/plans/future-work.md` comments in `full-native-test.sh:210` and `frusa/src/tests.rs:872`.

#### T-5. [LOW] Wasm Suite on Below-256-MiB Guests
- **Locations**: `src/tests/cross-test.sh:3334, 4083-4084` (`MOTO_MEMORY_MIB=256` in `cross_wasm`);
  `src/sys/sys-io/src/runtime/mod.rs:25-38` (`guest_ram_mib()` adds 10 MiB, `SMALL_GUEST_MIB = 256`);
  below-256-MiB branches at `src/sys/sys-io/src/runtime/{fs.rs:63, net/config.rs:199-203,
  net/socket/tcp.rs:135}`; `src/sys/tests/javy-smoke/src/inputs.rs:27-34` (96 MiB linear memory).
- **Mechanism**: Because `guest_ram_mib()` computes `(available >> 20) + 10`, `MOTO_MEMORY_MIB=256`
  evaluates `ram_mib >= 256` and never exercises `sys-io`'s `< 256 MiB` policies (smaller block
  cache, quartered TCP limits, 64 KiB TCP rings), while debug `javy build` exceeds 224 MiB RAM.
- **Fix**: Decide whether release `cross_wasm` should run at `MOTO_MEMORY_MIB=224` (keeping `256`
  for debug images) or whether `sys-io`'s `< 256 MiB` net/fs limits should be covered in a dedicated
  small-guest gate alongside the existing 128 MiB block-cache check (`cross-test.sh:3334`).

#### T-6. [LOW] 96 MiB `systest` Suite Scope
- **Locations**: `src/sys/tests/systest/src/spawn_wait_kill.rs:414-434` (`CHILDREN = 32`, asserts
  all exit `success()`); callers at `src/sys/tests/systest/src/lib.rs:2330, 2632`.
- **Mechanism**: `test_first_calls_at_once` spawns 32 concurrent `systest` children to saturate
  `sys-io`/`dns-resolver` listener pools and requires every child to exit `0`. On a 96 MiB guest,
  32 simultaneous `systest` working sets exceed RAM, causing the kernel OOM killer to terminate
  children and fail the assertion.
- **Fix**: Decide whether 96 MiB must run the full `systest` suite (vs. documenting `>= 128 MiB` for
  full `systest` and a minimal subset at 96 MiB), or scale `CHILDREN` based on
  `MemoryStats::get().available` while keeping `CHILDREN` well above listener pool depth (e.g.,
  12–16 on `< 128 MiB` guests) so listener-refill saturation stays covered without triggering OOM.

#### T-7. [MEDIUM] One-vCPU Poll Contention Coverage
- **Locations**: `src/sys/tests/systest/src/poll.rs:658-790, 799-840` (`test_add_races_source_close`,
  `test_registration_races_source_close` tight `hammer` threads);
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
  1 s ICMP echo); `src/sys/sys-io/src/runtime/net/icmp.rs:1-259`;
  `src/sys/lib/virtio-async/src/virtio_queue.rs` (**IO-9**, fixed).
- **Mechanism**: **IO-7** (bounded `LocalRuntime` polls + inline UDP TX yielding), **IO-8**
  (TX-independent RX + reply headroom), and **IO-9** (`Virtqueue` `u16` wraparound lost kick) are
  now fixed, while `wireguard-load` remains disabled in `cross-test.sh:2477`. Under a 2 s UDP flood
  + FS I/O, any RX replenishment/TX kick stall or host-tap tail drop while `sys-io` is off-CPU drops
  the single unretried ICMP echo reply.
- **Fix**: Run `systest wireguard-load` with instrumentation capturing VirtIO RX/TX ring indices,
  `avail_event`, host tap drops, `sys-io` off-CPU intervals, and ICMP counters to verify whether any
  RX-progress stall remains. Re-enable `systest wireguard-load` in `cross-test.sh:2477` only after
  fixing any remaining RX stall (per `AGENTS.md` Note 1, do not mask stalls with ICMP retries or
  longer timeouts).

#### T-9. [MEDIUM] `sys-io` Listener Registration OOM Backoff and Recovery Coverage
- **Locations**: `src/sys/sys-io/src/runtime/fs.rs:508-553` (`spawn_fs_listeners`, **IO-10**),
  `src/sys/sys-io/src/runtime/net.rs:472-514` (`spawn_new_listener`),
  `src/sys/lib/moto-sdk/src/ipc/io_channel.rs:2101-2142` (`listen`, `listen_with_ready`),
  `src/tests/core-test.sh` / `src/tests/cross-test.sh` (System OOM checks).
- **Mechanism**: **IO-10** replaced recursive `fs.rs` listener spawning with 8 permanent iterative
  tasks that sleep 100 ms on `ServerConnection::create` errors (`E_OUT_OF_MEMORY`) and gate startup
  on `io_channel::listen_with_ready`, without adding test-only dependency-injection hooks to
  `fs.rs` (`AGENTS.md` Note 7). Because slot 0 succeeds synchronously on normal boots and exhausting
  kernel memory or `sys-io`'s handle table inside live `sys-io` boot self-tests is unsafe, the
  `ServerConnection::create` OOM backoff, startup retry wait, and post-OOM listener replenishment
  paths lack direct automated test coverage.
- **Fix**: Exercise `sys-io` FS and NET listener replenishment under real memory exhaustion in an
  isolated small-guest / OOM integration test (alongside the System OOM checks or **S-3**),
  verifying that `sys-io` does not spin during listener registration OOM and recovers full accept
  capacity once memory pressure clears, without adding test-only abstraction layers to `sys-io`.

### 5.3 Open Failure Investigations (Unconfirmed Root Cause)

#### INV-1. [MEDIUM] Occasional Loopback Resets in Debug `systest`
- **Locations**: Tests: `src/sys/tests/systest/src/poll.rs:103-163`,
  `src/sys/tests/systest/src/net_driver.rs:1330-1435`. Reset paths:
  `src/sys/sys-io/src/runtime/net/socket/tcp.rs:103-112, 1640-1700, 1740-1792, 1876-1915,
  2061-2116, 2220-2302`; `src/sys/sys-io/src/runtime/net.rs:694-738, 761-860`;
  `src/sys/sys-io/netstack/src/socket/tcp.rs:1529-1531, 2156-2160, 2803-2825`;
  `src/sys/lib/moto-sdk/src/io/net/channel.rs:1440-1515, 1648-1696`;
  `src/sys/lib/rt.vdso/src/net/rt_tcp.rs:344-347` (**RT-12**).
- **Mechanism**: Six distinct branches can emit RST on loopback close: `linger_secs == Some(0)`
  (`tcp.rs:1755`), unread peer data `recv_queue() > 0` (`:1763`), `stat_tx_bytes == 0` (`:1774`,
  racing with `on_connection_done` channel teardown), `orphan_lingers >= MAX_ORPHAN_LINGERS` (`8`,
  `:2092`, reachable under eager `1 -> 0` channel teardown in `net_driver.rs:1395-1397` / **P-11**),
  `DEFAULT_LINGER_SECS` timeout (`:1895-1907`), and netstack post-FIN `rx_shutdown` RST. **IO-7**,
  **IO-8**, **K-9**, and **RT-10** (fixed) reduced debug starvation; **RT-12**, **P-11**, and
  **IO-18** remain open intersections.
- **Fix**: Add a `ResetReason` enum + diagnostic log/counters across `close_tcp_socket_inner`,
  `reclaim_tcp_socket`, `tcp_linger_task`, and netstack `rx_shutdown` recording `(socket_id, reason,
  stat_tx_bytes, recv_queue, send_queue, tx_queue_len, orphan_lingers, protocol_state)`. On
  recurrence, fix the identified branch (alongside **RT-12**/**P-11**) with a deterministic
  regression test.

#### INV-2. [HIGH] Native Lorry Self-Build Stall
- **Locations**: Lorry: `src/bin/lorry/src/{executor.rs:447-520, 1147, process.rs:117-170,
  motor_child.rs:200-245}`; harness: `src/tests/cross-test.sh:336-358`; open shared-stall vectors:
  **IO-14** (`elf.rs:175-260`), **RT-9** (`runtime.rs:397-417`), **RT-25** (`pool.rs:112-160`);
  diagnostic limit: `src/sys/kernel/src/uspace/sys_ray_dbg.rs:140-165` (`has_ancestor` at `:152`).
- **Mechanism**: A blocked `rustc` or pipe EOF issue in `process.rs:135-168` alone cannot freeze a
  separate SSH status query. A shared stall implies a kernel/OOM stall (historically **K-9**,
  **K-14**, **K-15** — fixed), a `sys-io`/VirtIO single-thread stall (historically **IO-5**,
  **IO-6**, **IO-7**, **IO-8**, **IO-9**, **IO-10**, **RT-10** — fixed; **IO-14**, **IO-17** —
  still open), or a `russhd` runtime stall (**RT-9**, **RT-25** — open). Note that
  `sys_ray_dbg.rs:152` blocks `mdbg print-stacks 2` (`sys-io`) from shells descended from `sys-io`.
- **Fix**: Fix open whole-runtime stall bugs (**RT-9**, **RT-25**) first. On
  recurrence, capture from the serial console: `ps`, `top`, `free`, `ss`, `stats`, and
  `mdbg print-stacks` for `lorry`, its worker, `rustc`, and `russhd`, plus `sys-io` (PID 2) stacks
  via VMM/GDB; add opt-in tracing in `lorry` (`executor.rs`, `process.rs`) for unit ID, child PID,
  pipe EOF timestamps, and `child.wait()`.

#### INV-3. [MEDIUM-HIGH] `strobe` Logging Rotation RPC Stall
- **Locations**: `src/sys/strobe/src/logging.rs:163-199, 251-331` (`sync_channel(64)` at `:327`,
  `max_connections = 11` at `:331`); `src/sys/strobe/src/io_thread.rs:46-105, 158-165, 324-419`
  (**P-2**); `src/sys/lib/moto-sdk/src/ipc/sync.rs:289-321, 647-725` (`do_rpc(None)`);
  `src/sys/tests/systest/src/logging.rs:271-318`; `src/sys/sys-io/src/runtime/fs.rs:1471`;
  `src/sys/lib/motor-fs/src/txn_log.rs:546-573`.
- **Mechanism**: Single-threaded `LogServer` blocks in `sender.send(...)` (`logging.rs:195`) once
  `io_thread`'s 64-entry `sync_channel` fills (saturated by `systest::logging::rotation`'s ~1,039
  back-to-back `do_rpc(None)` calls). If `io_thread` stalls during rotation — in `file.flush()` or
  in `available_bytes`/`reclaim_previous_logs`/`create_log_file` (each opening a fresh 64-page
  `FsClient` + `LocalRuntime`, **P-2**) — `LogServer` blocks and clients hang indefinitely while
  kernel serial logging and other services continue. **IO-5**, **IO-6**, **IO-7**, **IO-9**,
  **IO-10**, **K-9**, and **RT-10** (fixed) eliminated major flush/wake hangs; **P-2** and
  **RT-26** remain open vectors.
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
- **Locations**: `src/sys/lib/virtio-async/src/virtio_queue.rs:181-205` (**IO-33**), `365-444`
  (`spawn_monitoring_task` `#[cfg(debug_assertions)]` and `reclaim_task`), `enable_irq`,
  `reclaim_used_and_rearm`.
- **Mechanism**: `spawn_monitoring_task` (`virtio_queue.rs:409-413`) logs only `(device_kind,
  queue_num, waiter counts, driver_used_idx, device_used_idx, cw_idx)`, omitting `used_event`,
  `next_available_idx`, `avail_event`, `kick_window`, ring flags, `event_idx_negotiated`,
  `reclaim_task`'s IRQ wake count, and per-slot `in_use_by_device`/`in_use_by_completion` flags
  (and it runs `reclaim_used_and_rearm()` *before* dumping `completion_waiters`). **IO-7**,
  **IO-8**, **IO-9**, **P-10**, **K-9**, and **RT-10** are now fixed; **IO-33** remains open.
- **Fix**: Increment an `irq_wake_count: u64` counter in `reclaim_task` (`virtio_queue.rs:441`),
  and snapshot/log all ring indices (`driver_used_idx`, `device_used_idx`, `avail_idx`,
  `used_event`, `avail_event`, `kick_window`, flags, `event_idx_negotiated`), `irq_wake_count`,
  waiter counts, and waiting-slot ownership flags *before* calling `reclaim_used_and_rearm()`. Fix
  **IO-33** directly; never rely on the debug monitor for liveness.

#### INV-6. [HIGH] Network Loss After SSH Disconnect
- **Locations**: `sys-io` teardown/stall vectors: `src/sys/sys-io/src/runtime/net.rs:761-860`,
  `src/sys/sys-io/src/runtime/net/socket/tcp.rs:300, 1640-1700, 1740-1870, 2061-2116, 2234-2302`
  (**IO-11**), `src/sys/sys-io/src/runtime/net/device.rs:626` (**IO-15**). `russhd`/`rt.vdso`
  vectors: `src/bin/russhd/src/main.rs:265-277, 667-675`,
  `src/sys/lib/rt.vdso/src/runtime.rs:397-417` (**RT-9**),
  `src/sys/lib/rt.vdso/src/net/{rt_tcp.rs:307-368, 606-647, pool.rs:112-160}` (**RT-12**,
  **RT-25**). Stack capture limit: `src/sys/kernel/src/uspace/sys_ray_dbg.rs:140-165`.
- **Mechanism**: Symptom matches either a system-wide `sys-io`/VirtIO-net stall (**IO-11** ->
  **IO-15**, or teardown deadlock in `on_connection_done`; historically also **IO-7**, **IO-8**,
  **IO-9**, **IO-10**, **K-9**, **K-14**, **RT-10**, now fixed) or a `russhd`-local hang on child
  exit/disconnect (**RT-9** 100% CPU spin on exited `ChildFd`, **RT-25** unnotified `NetPool`
  waiter, or **RT-12** delayed socket close).
- **Fix**: Fix the implicated open bugs (**RT-9**, **RT-12**, **RT-25**). On
  recurrence from the serial console, run `top`, `ss` (tests `sys-io:runtime` liveness), `stats`
  (`net.poll_runs`, RX/TX packet counts, `net_listeners_armed`, `clients_refused`, `tcp_sockets`),
  `ping` (loopback + gateway), `mdbg print-stacks` on `russhd` and busy user PIDs, and capture
  `sys-io` (PID 2) stacks via VMM/GDB (since `mdbg` rejects ancestor PID 2 at `sys_ray_dbg.rs:152`).

#### INV-7. [HIGH] Unresolved `sys-io` Abort During Listener Exhaustion (2026-09-10)
- **Locations**: Panic/abort config & hook: `src/sys/Cargo.toml:54, 57` (`panic = "abort"`),
  `src/sys/sys-io/src/main.rs:49-65`, `src/sys/kernel/src/uspace/process.rs:1017-1019, 2483-2492`.
  Already-fallible TCP ring growth: `src/sys/sys-io/netstack/src/storage/ring_buffer.rs:84-108`,
  `src/sys/sys-io/src/runtime/net/socket/tcp.rs:537-543`. Open infallible abort/panic sites under
  listener exhaustion/OOM: **IO-15** (`src/sys/sys-io/src/runtime/net/device.rs:626`), **IO-17**
  (`block_cache.rs:52`), `tcp_listener.rs:64-71, 348, 377-379, 639, 656-665`, `socket/tcp.rs:571-574,
  676, 699-718` (`SocketSet::add` + `LocalRuntime::spawn` **P-9**), `net/socket.rs:460-470`,
  `net/half_open.rs:84-96`, `net/completed.rs:59-68`.
- **Mechanism**: TCP `RingBuffer::grow_to` and `create_tcp_socket` already use `try_reserve_exact`
  and degrade gracefully on OOM, so TCP ring growth is not the abort site. Under listener pressure,
  however, **IO-15** (`vec![0u8; len]` on TX OOM), **IO-17**, `SocketSet::add`,
  `LocalRuntime::spawn`, and listener `.unwrap()`/`assert!()` sites abort `sys-io` (halting the VM).
  Moreover, Rust's alloc-error handler bypasses `std::panic::set_hook` (`main.rs:49`), and even
  when the panic hook runs under OOM, `log::error!("{info}")` (`main.rs:62`) allocates before
  `log_backtrace(-1)` (`:63`), risking a silent double-abort with no backtrace.
- **Fix**: Fix **IO-15** and **IO-17** and advance **S-1** (table-driven passive open). In
  `sys-io/src/main.rs:49-65`, call `moto_rt::error::log_backtrace(-1)` and log a stack-formatted
  (allocation-free) panic location + `MemoryStats` via `SysRay::log` *before* any heap-allocating
  `log::error!`. On recurrence, retain the full kernel serial log (symbolicating `KILLED: sys-io:
  backtrace:` from `process.rs:2483`) alongside `MemoryStats` and `NetStats` (`tcp_sockets`,
  `tcp_listening_sockets`, `tcp_half_open`, `tcp_accept_backlog`, `tcp_cookies_sent`,
  `device_tx_allocation_drops`).
