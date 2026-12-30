# Netstack Simplification & Rewrite Plan

Plan to simplify, shrink, and harden the Motor OS networking stack across `moto-netstack`
(`src/sys/sys-io/netstack`), `sys-io` (`src/sys/sys-io/src/runtime/net*`), `moto-sdk`
(`src/sys/lib/moto-sdk/src/{io/net, ipc/io_channel.rs}`), and `rt.vdso`
(`src/sys/lib/rt.vdso/src/net`).

## 1. Goals & Principles

1. **Much smaller, simpler, faster, and more robust end state**:
   - Cut existing runtime networking code across the four crates by ~50%+ overall (and cut TCP
     listener/shutdown/lingering glue by ~5x–8x) by eliminating unused upstream protocols,
     protocol-lifecycle async tasks, redundant TX queues, over-modeled 4-slot IPC routing, and
     thread-per-4-sockets pooling — then enable full IPv6 autoconfiguration (SLAAC + DHCPv6)
     cleanly on the simplified foundation.
2. **Zero runtime regressions at completion; pragmatic intermediate steps**:
   - **Intermediate steps may have temporary behavioral, OOM-protection, or test gaps** whenever
     accepting a temporary gap avoids writing throwaway transitional glue across crate boundaries.
     Temporarily dropped runtime protections or behaviors are tracked in a short checklist and
     re-established cleanly on the simplified architecture before completion.
   - **Nothing ships until everything is done**: steps are ordered to keep the work simple and
     clean, not by production urgency.
   - **No obligation to preserve existing unit tests**: only runtime/behavioral parity matters at
     the end. Much of the current bloat stems from over-eager white-box and synthetic-race testing;
     redundant, implementation-coupled, and hook-driven tests should be deleted rather than ported.
3. **Minimal architectural provisions for testing**:
   - Production code must not carry generics, lifetimes, Cargo features, spin-wait hooks, widened
     visibility, or special IPC paths for tests (no `HalfOpenBudget<T>`, no `ManagedSlice<'a, _>`,
     no `test-support` atomic spin hooks, no `socket-tcp-pause-synack`, no test-only `TcpStreamClose`
     RPC reply path, and no split `#[cfg(test)]` vs `OUT_DIR` capacity configs).
4. **Strict separation & right-sizing of tests (`<crate>/tests/` and `<crate>/src/self_tests/`)**:
   - Zero inline `#[cfg(test)]` or `mod self_test` blocks inside runtime files, and zero test files
     intermixed under runtime `src/` trees.
   - Regular Cargo tests live strictly in **`<crate>/tests/`** (`netstack/tests/`,
     `moto-sdk/tests/`, and `rt.vdso/tests/` if needed), exercising public APIs against the exact
     production library configuration.
   - In `kernel` and `sys-io` (and dependencies, if needed for Motor-only in-process checks),
     self-tests live strictly in **`<crate>/src/self_tests/`** (`src/sys/sys-io/src/self_tests/`),
     kept lean so debug boot stays fast.

---

## 2. Current Baseline & Root Causes of Bloat

| Layer / Crate | Total LoC | Runtime LoC | Test LoC | Main Sources of Bloat |
|---|---:|---:|---:|---|
| `moto-netstack` (`netstack/src`) | 77,326 | ~44,500 | ~32,800 | ~14.5k LoC dead protocols/drivers (`6LoWPAN`, `802.15.4`, `RPL`, `IPsec`, `IGMP`/`MLD`, `raw`, `dns`, Linux `tuntap`/`bpf`/`raw_socket`, `pcap`/`fault_injector`/`tracer`); `managed` `'a` lifetimes; `build.rs` + 130 `*-count-N` features; 11.8k LoC of white-box tests inline in `socket/tcp.rs` + 10.9k LoC in `interface/tests/`. |
| `sys-io` net (`runtime/net*`) | 18,178 | ~14,400 | ~3,780 | Protocol-lifecycle tasks (`listen` x2 per pool socket, `linger`, async `RST` drop); pre-allocated full-socket listener pools (`backlog.rs`, `half_open.rs`, `tcp_listener.rs`); full-socket `TIME-WAIT`; ~3.8k LoC of scattered boot self-tests. |
| `moto-sdk` net (`io/net` + `io_channel.rs`) | 8,730 | ~8,050 | ~680 | 2,410-LoC `channel.rs` for a 4-subchannel ring (`BTreeMap`s, `TxQueue` stream markers kept for dropped sockets, `DriverCredits`, ~350 LoC `test-support` spin hooks); duplicated `tcp.rs` / `vsock.rs` stream state. |
| `rt.vdso` net (`src/net`) | 2,121 | 2,121 | 0 | Dedicated OS thread + `LocalRuntime` spawned per 4 sockets in `pool.rs`; separate `blocking.rs` wrapper layer; repeated POSIX wrapper boilerplate. |
| **Total** | **106,355** | **~69,070** | **~37,260** | |

Five structural causes account for almost all complexity:
1. **Upstream `smoltcp` embedded baggage** in `moto-netstack` (unused protocols, `'a` borrowed-slice
   lifetimes, `build.rs` feature codegen).
2. **Protocol lifecycle implemented as `sys-io` async tasks** instead of compact `moto-netstack`
   tables (pre-allocated listening socket pools, async `RST` completion, task-driven `FIN-WAIT` and
   `TIME-WAIT`).
3. **Four TX queues** between user `write()` and the TCP send ring (`PendingStreamTx` ->
   `NetChannel::tx_queue` -> `sys-io` `TcpState::tx_queue` -> `Socket::tx_buffer`).
4. **Over-modeled 4-subchannel `NetChannel`** (`BTreeMap`s + `DriverCredits` + `test-support` hooks
   for `IO_SUBCHANNELS == 4`).
5. **Over-eager white-box testing** (~37k LoC in-crate plus 4.8k LoC in `systest/src/tcp.rs`)
   locking internal helper structures, synthetic race hooks, and raw-IPC quirks in place.

---

## 3. Target End-State Architecture

### 3.1 `moto-netstack` (`src/sys/sys-io/netstack`)

- **Motor-only protocols & owned `Vec` storage**:
  - Keep `Medium::{Ethernet, Ip}`, IPv4 (+ frag, ARP, DHCPv4), IPv6 (+ frag, NDP, SLAAC),
    ICMPv4/v6, UDP, and TCP (Cubic, RACK-TLP, SACK, timestamps, window scaling, SYN cookies), and
    add a compact RFC 9915 DHCPv6 client (`wire/dhcpv6.rs` + `socket/dhcpv6.rs`) and RFC 4862
    duplicate address detection (DAD) in Phase 5.
  - Delete all unused IoT/host protocols, Linux PHY adapters, middleware PHYs, `managed`, `defmt`,
    `heapless`, `libc`, and `build.rs` (use plain `pub const` values in `src/config.rs`).
  - `RingBuffer<T>`, `PacketBuffer<H>`, `SocketSet`, and all socket types own `Vec` storage with no
    `'a` lifetime parameter and OOM-safe `grow_to` / `release_to`.
- **Interface-owned TCP lifecycle tables**:
  1. **`RstOutbox`**: Fixed-capacity ring (`64` entries) on `Interface` drained first by `poll()`.
     Aborting a socket queues any owed `(Tuple, seq, ack)` `RST` and removes the socket from
     `SocketSet` **synchronously**. Resets are best-effort: one that does not fit is dropped.
  2. **`TimeWaitTable`**: Self-contained per-`Interface` RAM-scaled fixed-capacity ring (`512` /
     `128` entries, ~64 B each) with fixed 10 s lifetime from entry, O(1) FIFO eviction,
     duplicate-`FIN` ACK / PAWS / RFC 5961 challenge-ACK handling, 4-tuple port reservation, and
     retiring socket `id` retention for `ss` inspection. Entering `TIME-WAIT` inserts into
     `TimeWaitTable`, which takes over all wire handling. A detached `tcp::Socket` is dropped
     immediately. One still attached to a client stays, off the wire, until the client closes it,
     so that the client can read what is left in `rx_buffer`: after `shutdown(Write)`, the peer's
     last data and its `FIN` can arrive in one segment.
  3. **`ListenTable` + hardened SYN cookies**: Listener endpoints and a bounded per-`Interface`
     mini-request table (`SynRequest`, ~64 B) live inside `Interface`, falling back to SYN cookies
     (cryptographically bound to the client's initial sequence number and preserving monotonic
     `TSval`) when half-open slots fill. Full `tcp::Socket`s are allocated **only upon valid 3WHS
     completion** (including completing-ACK payload and same-batch trailing segment delivery).
  4. **Orphan close-tail & deadline**: `tcp::Socket::close_orphaned(tail: &[u8], deadline: Instant)`
     fallibly appends remaining staged TX bytes (or aborts via `RstOutbox` on OOM), transitions out
     of `Established` into `FinWait1` / `LastAck`, shrinks `rx_buffer` to 16 KiB (+ SACK reneging)
     and empty send-closed `tx_buffer` to 0 B, resets on subsequent peer data, and auto-aborts into
     `RstOutbox` if `deadline` expires during `poll()`.

  Use monotonic time for `moto_netstack::time::Instant` (converting lease lifetimes to Unix
  timestamps only when publishing `dhcp.toml`) and include `RstOutbox`, `TimeWaitTable`,
  `ListenTable`, and orphan-close deadlines in `Interface::poll_at` so idle or TX-stalled
  interfaces make timely progress and wall-clock jumps never strand timers.

### 3.2 `sys-io` (`src/sys/sys-io/src/runtime/net*`)

- **Eliminate all protocol-lifecycle tasks; keep lightweight I/O tasks only for open client sockets**:
  - **Passive open, listener limits, & `ss` accuracy**: `TcpListener` registers endpoints in
    `ListenTable` and drains completed sockets from `device.poll()`. Delete `backlog.rs`,
    `half_open.rs`, `tcp_listen_task`, and `replenish_pool` (retiring pool-only metrics
    `net.tcp.backlog_extra` and `net.tcp.syn_backlog_dropped`). Collapse the four listener config
    limits in `/system/cfg/sys-net.toml` into **two configurable limits** (`max_backlog_global`
    defaulting to `128` total and `max_backlog_per_listener` defaulting to `32` per listener,
    quartered below 256 MiB of RAM), independently bounding per-interface `ListenTable` half-open
    `SynRequest` slots (before SYN-cookie fallback) and `sys-io` `CompletedBacklog` (unaccepted
    established connections, per listener and globally across `sys-io`).
    Update `collect_tcp_socket_stats` (`CMD_TCP_STATS` / `sysbox ss`) to report `TcpListener`
    (`Listen`), `SynRequest` (`SynReceived`), active/orphan `MotoSocket`s, and `TimeWaitEntry`
    (`TimeWait`) accurately.
  - **Close & orphan reaping**: `TcpStreamClose` is strictly fire-and-forget inline in
    `serve_net_client` (no close RPC replies; `SO_LINGER(0)` aborts synchronously via `RstOutbox`,
    positive/default `SO_LINGER` sets the orphan `FIN-WAIT` deadline). Detach from `client.sockets`
    and drop `client_sender` immediately; track pre-`TIME-WAIT` detached sockets in one pre-allocated
    `OrphanQueue` (`VecDeque<u64>`, RAM-scaled `256` / `64` total, preserving the
    `MAX_ORPHAN_LINGERS = 8` sub-cap for sockets orphaned by disconnected client channels), reaped
    synchronously after `device.poll()` and evicted on cap overflow or `low_memory()`. Delete
    `tcp_linger_task`, `DrainThenFinish`, `LingerBudget`, and `NetDev::poll_completion`.
  - **Open-socket client I/O**: Keep lightweight per-open-socket async I/O tasks (`tcp_read_task`,
    `tcp_write_task`, `udp_rx`, Vsock stream tasks) while a socket is attached to a client so a
    stalled reader (exhausted subchannel `IoPage`s or full client ring) or zero-window remote peer
    parks only that socket's task without manual wait-bit arming or head-of-line blocking. Cancel
    I/O tasks immediately on `close()` / client disconnect (zero handoff to any linger task), add a
    direct synchronous `send_slice` fast path in `tcp_tx` when `tx_queue.is_empty() && can_send()`,
    and share `StreamIo` page validation/framing between TCP and Vsock.
- **IPv6 autoconfiguration (`ipv6_autoconf = true` in `sys-net.toml`)**:
  - Per-device `ipv6_autoconf = true` provisions the interface's EUI-64 `fe80::/64` link-local
    address on Ethernet NICs, learns default routers, on-link (`L=1`) prefixes, and `A=1` SLAAC
    prefixes from verified Router Advertisements, and runs an RFC 9915 DHCPv6 client (stateful
    `IA_NA` `/128` non-temporary address lease + DNS option 23 when RA `M=1`; stateless
    `Information-Request` for DNS option 23 when RA `M=0, O=1`).
  - Every autoconfigured address (link-local, SLAAC, DHCPv6) passes DAD before it is used. Static
    addresses are not probed, so they add no boot delay. Route lookup selects a usable
    destination-scoped IPv6 source address independently of link-local RA next-hop gateways
    (avoiding tentative and deprecated addresses).
  - Dynamic IPv6 address/route updates (including lifetime expiry and withdrawal) sync `DeviceCfg`,
    `ip_addresses`, and wildcard TCP listeners and publish IPv6 lease/DNS state with independent
    lifetimes alongside DHCPv4 in `/system/tmp/sys-io/dhcp.toml` for `dns-resolver` (rejecting
    static IPv6 `cidrs`/`routes` on an `ipv6_autoconf = true` device and static `dns_servers` when
    either `dhcp` or `ipv6_autoconf` is enabled).
- **VirtIO-net OOM & empty-ring hardening**:
  - Pre-allocate one 64 KiB TX scratch buffer per `VirtioDevice` at init so dropping an egress frame
    when the DMA buffer pool is exhausted never performs a heap allocation (eliminating both
    `vec![0u8; len]` and allocating log formatting in `VirtioTxToken::consume`, which otherwise
    abort `sys-io` under OOM).
  - Notify `VirtioDevice::rx_task` when buffers return to `BufCache` (plus a bounded retry timer) so
    transient RX buffer exhaustion refills the VirtIO RX ring instead of exiting `rx_task`
    permanently.
- **Preserve `IpDeviceRegister`** (`packet_device.rs` / `registration.rs`) for WireGuard and
  `dns-resolver`.

### 3.3 `moto-sdk` & `rt.vdso`

- **Keep `io_channel::{ClientConnection, ServerConnection}`**: Preserve lock-free `Sync`
  `ClientConnection` (used by `NetChannel`, synchronous `IcmpEchoClient` / `sysbox ping`, and raw
  IPC checks) and `ServerConnection` (used by `listen_with_ready`), avoiding unnecessary churn in
  `io_channel.rs`.
- **Fixed 4-slot `NetChannel`**: Replace `PendingStreamTx`, `TxQueue` stream markers,
  `DriverCredits`, and socket/RPC `BTreeMap`s in `channel.rs` with `[SubchannelSlot; 4]` (each
  holding its `WeakSocket`, inline 16-page TX ring, `pending_shut_wr`, and `closed: bool`) plus a
  small pre-allocated control-RPC ring (also bounding non-allocating close cleanup when a canceled
  open receives a late reply after its slot was reused). Delete `test-support` and all
  `*_TEST_*` / `*_for_test` hooks.
- **Shared `StreamCore`**: Share RX queue, `WaitSet`, readiness edges, half-close/reset flags, and
  async I/O futures across `TcpStream` and `VsockStream` in `moto-sdk/src/io/net/stream.rs`.
- **Shared `rt::io_runtime` & blocking wrappers**: Lift `LocalRuntime::set_wake_on_sleep`'s
  single-handle assumption so one `LocalRuntime` can drive multiple `NetDriver`s, make
  `rt::io_runtime::spawn` re-entrant when called from an existing `io_runtime` task (such as
  `AcceptPump::run` calling `NET_POOL.reserve()`), run `NetDriver` tasks on `rt::io_runtime`
  instead of spawning an OS thread per 4 sockets in `rt.vdso/src/net/pool.rs`, and consolidate
  `rt.vdso/src/net/blocking.rs` with shared POSIX descriptor helpers.

---

## 4. Incremental Execution Plan

Execution uses the **committed multi-patch series workflow**:
- Each milestone below splits into small (~150–300 LoC) single-issue runtime patches (mechanical
  dead-code/test deletions and pure test relocations may have larger diffs).
- Every intermediate commit must build warning-free (`cargo fmt`, `clippy`) and pass at least `1x`
  `src/tests/core-test.sh`; obsolete `systest` assertions and `full-test.sh` feature checks are
  updated/pruned **in lockstep** with the patch that retires the old internal behavior, while
  temporary edge-case or OOM-protection gaps are tracked against Section 5 and closed before
  completion.
- Each completed phase/series is gated with `3+3` (`3 debug + 3 release`) runs of
  `src/tests/core-test.sh` (plus `src/tests/full-test.sh` and `rnetbench` at final completion).

### Phase 1: Prune & Relocate Tests

*(Tests come first so that later phases change only runtime code and the tests worth keeping.)*

1. **P1.1 — Prune and move `moto-netstack` tests to `src/sys/sys-io/netstack/tests/`**:
   Remove all `#[cfg(test)]` modules, test files, and test-only constants from `netstack/src/`
   (shrinking `socket/tcp.rs` from ~16.3k LoC to ~4.4k LoC). Fix the pre-existing disabled
   `slaac.rs` / `Interface::poll_at` timer bugs (`Option::min` deadline masking and unanswered-RS
   discovery busy-loop) in a separate commit, and keep only high-value black-box wire and
   public-API integration tests in `netstack/tests/` (including SLAAC `poll`/`poll_at` tests run on
   the Linux host by `core-test.sh`; ~4k–6k LoC target vs ~32.8k LoC today), deleting redundant
   private-field-poking permutations. Update `src/tests/full-native-test.sh`.
2. **P1.2 — Prune and move `sys-io` self-tests to `src/sys/sys-io/src/self_tests/`**:
   Delete the networking self-tests of components that Phase 3 replaces. Move the remaining
   networking and non-networking self-tests (`src/tests/*`, `runtime/fs/**`, `channel_budget`) into
   `src/sys/sys-io/src/self_tests/` (deleting `src/self_test.rs`, `src/tests/`, and all `runtime/**`
   test modules while preserving the `sys-io self-test: <N> run, 0 failed` debug-boot summary).
3. **P1.3 — Strip `test-support` hooks & prune `moto-sdk`, `systest`, and `wg` tests**:
   Delete the `test-support` feature and all `*_DROP_TEST_*` / `RPC_CANCEL_TEST_*` / `*_for_test`
   hooks across `moto-sdk` (updating `host_net_contract` in `src/tests/full-test.sh` and preserving
   `io_channel::{ClientConnection, ServerConnection}`). Drop the `systest` cases that depend on
   them, and rework `wg`'s `native-tests` feature and `motor_tests.rs`, which use them too. Move
   surviving `moto-sdk` unit tests into `src/sys/lib/moto-sdk/tests/`, and prune redundant / raw-IPC
   cases in `src/sys/tests/systest/src/tcp.rs`, keeping concise end-to-end coverage of real
   user-visible behaviors.

### Phase 2: Slim `moto-netstack`

1. **P2.1 — Delete unused protocols, host PHYs, and dependencies**:
   Remove `6LoWPAN`, `802.15.4`, `RPL`, `IPsec`, `IGMP`/`MLD`/`multicast`, `socket/{raw,dns}`,
   `wire/dns`, `phy/sys/*`, `phy/{raw_socket,tuntap_interface,pcap_writer,fault_injector,tracer}`,
   and `libc` / `defmt` / `heapless` (~14.5k runtime LoC deleted; retain `slaac.rs` on
   `alloc`/array storage with `config.slaac = false` in `sys-io` until Phase 5).
2. **P2.2 — Replace `build.rs` feature matrix with `src/config.rs`**:
   Delete `build.rs`, the ~130 `*-count-N` features, and `socket-tcp-pause-synack`; keep one set of
   constants in `src/config.rs`; update `sys-io/Cargo.toml`, `wg/host-peer/Cargo.toml`, and
   `src/tests/full-native-test.sh`.
3. **P2.3 — Drop `'a` buffer lifetimes & `managed`**:
   Remove `managed` and `'a` lifetime parameters across `RingBuffer`, `PacketBuffer`, `SocketSet`,
   sockets, `sys-io` wrappers, and `wg/host-peer` so all netstack buffers own `Vec` storage directly.

### Phase 3: Move TCP Wire Lifecycle Into `moto-netstack` & Delete Lifecycle Tasks

*(Transitional OOM/linger glue for replaced components is deleted immediately during these steps
rather than ported first; multi-crate milestones split netstack state additions from `sys-io`
migrations to stay within ~150–300 LoC per patch.)*

1. **P3.1 — `RstOutbox` & synchronous TCP abort**:
   Add `RstOutbox` to `Interface`, make `MotoSocket::drop_tcp_socket` synchronous, and delete
   `NetDev::poll_completion`.
2. **P3.2 — Monotonic netstack time & `TimeWaitTable` in `moto-netstack`**:
   Switch `moto_netstack::time::Instant` to monotonic time (keeping Unix timestamps in `dhcp.toml`),
   move `TIME-WAIT` protocol handling and per-interface FIFO bounds (`512` / `128`, fixed 10 s
   lifetime) into `Interface::time_wait`, and wire table/orphan deadlines into `Interface::poll_at`
   (including while TX is backpressured). On `TIME-WAIT` entry, drop a detached `MotoSocket` +
   `tcp::Socket` immediately; keep one still attached to a client, off the wire, until the client
   closes it, so that unread data is not lost. Report each `TIME-WAIT` connection once in
   `collect_tcp_socket_stats` (`ss`).
3. **P3.3 — Netstack-owned orphan `FIN-WAIT` & synchronous `OrphanQueue`**:
   Add `tcp::Socket::close_orphaned` in `moto-netstack`, then make `TcpStreamClose`
   fire-and-forget inline in `sys-io` (updating any raw-IPC `systest` close callers left after
   P1.3) and replace `tcp_linger_task`, `DrainThenFinish`, and `LingerBudget` with synchronous
   `OrphanQueue` (`256` / `64` cap, `MAX_ORPHAN_LINGERS = 8` disconnected-channel sub-cap,
   `low_memory()` + OOM eviction).
4. **P3.4 — `ListenTable` + hardened SYN cookies**:
   Add passive-open listening and half-open state (`ListenTable` + client-ISN-bound,
   monotonic-`TSval` SYN cookies) in `moto-netstack`, then migrate `sys-io` `TcpListener` and
   `wg/host-peer`, delete `backlog.rs`, `half_open.rs`, `tcp_listen_task`, and `replenish_pool`,
   unify listener limits on the two `128` global / `32` per-listener settings (`max_backlog_global` /
   `max_backlog_per_listener`), and report `Listen` + `SynReceived` entries in `ss`.
5. **P3.5 — VirtIO-net OOM TX scratch & `rx_task` empty-ring hardening**:
   Land the pre-allocated 64 KiB VirtIO TX drop scratch buffer (**RN-4**) and `BufCache` recycle
   notification + bounded retry timer in `VirtioDevice::rx_task` (**RN-5**).
6. **P3.6 — Shared TCP/Vsock `StreamIo` & synchronous `tcp_tx` fast path**:
   Factor shared `StreamIo` page validation/framing across TCP and Vsock and add a direct
   synchronous `send_slice` fast path in `tcp_tx` (keeping per-open-socket async I/O tasks for
   backpressure isolation and cancelling them immediately on close).

### Phase 4: Simplify `moto-sdk` & `rt.vdso` Networking

1. **P4.1 — Shared `StreamCore` & fixed `[SubchannelSlot; 4]` `NetChannel`**:
   Factor `StreamCore` across `tcp.rs` and `vsock.rs`, then replace `PendingStreamTx`, `TxQueue`
   stream markers, `DriverCredits`, and per-socket `BTreeMap`s in `channel.rs` with
   `[SubchannelSlot; 4]`.
2. **P4.2 — Multiplex `rt.vdso` `NetPool` onto `rt::io_runtime` & unify blocking wrappers**:
   Support multiple `NetDriver`s on one `LocalRuntime` (`set_wake_on_sleep`), make
   `rt::io_runtime::spawn` re-entrant on the runtime thread, and run `NetDriver` tasks on
   `rt::io_runtime` instead of spawning per-channel OS threads; then consolidate
   `rt.vdso/src/net/blocking.rs` with shared POSIX descriptor helpers.

### Phase 5: Enable IPv6 Autoconfiguration (SLAAC + DHCPv6), Sync Docs, & Final Gates

1. **P5.1 — RFC 4862 duplicate address detection in `moto-netstack`**:
   Keep an autoconfigured address tentative until its Neighbor Solicitation probe goes unanswered,
   and never use a duplicate. Answer other hosts' probes for any IPv6 address the interface owns,
   static ones included. Cover both with host tests in `netstack/tests/`.
2. **P5.2 — RFC 9915 DHCPv6 wire & client state machine in `moto-netstack`**:
   Add compact `wire/dhcpv6.rs` and `socket/dhcpv6.rs` supporting stateful `IA_NA` non-temporary
   address lifecycle (`Solicit`/`Advertise`/`Request`/`Renew`/`Rebind`/`Reply`, `T1`/`T2`/valid
   lifetimes, DNS option 23, and `Decline` when DAD finds a duplicate), stateless
   `Information-Request` for DNS option 23, plus RA `M`/`O` flag exposure alongside `Slaac`,
   covered by host tests in `netstack/tests/`.
3. **P5.3 — Wire `ipv6_autoconf = true` (SLAAC + DHCPv6) in `sys-io` & `dns-resolver`**:
   Add `ipv6_autoconf: bool` to `DeviceCfg` in `sys-io` and `dns-resolver`: auto-install EUI-64
   `fe80::/64` link-local on Ethernet NICs, fix destination-scoped IPv6 source selection across
   link-local RA gateways, sync RA default router + `L=1` on-link / `A=1` SLAAC prefixes + `/128`
   DHCPv6 `IA_NA` addresses (including expiry withdrawal) into `DeviceCfg` / `ip_addresses` /
   wildcard TCP listeners, and publish independent IPv4 and IPv6 lease/DNS entries to
   `/system/tmp/sys-io/dhcp.toml`. Add shared host/VM SLAAC, stateful DHCPv6, DAD, off-link IPv6
   routing, and dual-stack DNS withdrawal checks to `src/tests/cross-test.sh` (invoked by both
   `core-test.sh` and `full-test.sh`), with the host's `dnsmasq` sending the RAs and serving DHCPv6
   (add `dnsmasq-base` to the packages `src/build-scripts/build-base.sh` installs).
4. **P5.4 — Close temporary gaps, sync docs, & run full gates**:
   Verify every item in Section 5; sync `docs/networking.md`,
   `img_files/motor-toolchain/user/lib/www/networking.html`, `docs/dns.md`,
   `img_files/motor-toolchain/user/lib/www/dns.html`, `docs/vsock.md`,
   `img_files/motor-os-base/system/cfg/sys-net.toml`, `docs/helix.md`,
   `docs/plans/active-backlog.md`, and `docs/plans/networking-remaining-steps.md`; and pass
   `3 debug + 3 release` runs of `src/tests/core-test.sh`, `src/tests/full-test.sh` (debug +
   release; includes the `wg` and `host-peer` tests), and `rnetbench` throughput/latency checks.

---

## 5. End-State Runtime Parity Checklist (Must Hold at Completion)

Temporary gaps are allowed during Phases 1–4; all items below must hold by the end of Phase 5:

- **Protocol & socket semantics**:
  - IPv4 + IPv6 TCP, UDP, ICMP echo, DHCPv4 lease setup/withdrawal, IPv6 autoconfiguration
    (`ipv6_autoconf = true`: EUI-64 `fe80::/64` link-local, RA default router + `L=1` on-link /
    `A=1` SLAAC prefixes, RFC 9915 DHCPv6 stateful `/128` `IA_NA` + DNS option 23 on `M=1` and
    stateless DNS option 23 on `M=0, O=1` published with independent v4/v6 lifetimes via
    `dhcp.toml` to `dns-resolver`, DAD on every autoconfigured address, destination-scoped off-link
    IPv6 source selection across link-local RA gateways, and address/router expiry withdrawal),
    wildcard listener expansion/detachment, WireGuard `IpDeviceRegister` packet devices, and
    VirtIO-vsock streams.
  - `std::net` / `mio` / `tokio` readiness edges (`READABLE`, `WRITABLE`, `READ_CLOSED`,
    `WRITE_CLOSED`, `ERROR`), `ECONNRESET` vs clean EOF after `SHUT_RD`, `SHUT_WR` FIFO ordering
    behind accepted writes (including against zero-window peers and 100%-full send rings), delivery
    of all received data to a client whose connection has already entered `TIME-WAIT`,
    `SO_LINGER(0)` reset, positive/default `SO_LINGER` detached `FIN-WAIT` timeout, unread-RX reset
    on `close()`, graceful `FIN` on zero-TX-byte `close()` (with `RST` on subsequent peer payload),
    and `SO_RCVTIMEO`/`SO_SNDTIMEO`/`SO_RCVBUF`/`SO_SNDBUF`/`TCP_NODELAY`/`IP_TTL`.
  - Accurate `CMD_TCP_STATS` (`sysbox ss`) reporting across `Listen`, `SynReceived`, active/closing
    `MotoSocket` states, and `TimeWait`.
- **Resource & OOM resilience**:
  - Full per-connection state reset (`TS.Recent`, timers, congestion/SACK state) on aborted
    half-open handshakes + valid `TSval == 0` timestamp handling.
  - Table-driven passive open with zero pre-allocated idle socket pools, two configurable listener
    limits (`128` global, `32` per listener; quartered below 256 MiB RAM) independently bounding
    per-interface half-open `SynRequest` slots and `sys-io` `CompletedBacklog`, and SYN-cookie
    fallback bound to client initial sequence numbers with monotonic `TSval` and completing-ACK
    payload delivery.
  - Bounded per-interface `TimeWaitTable` (`512`/`128`, fixed 10 s expiry) and `OrphanQueue`
    (`256`/`64` total, `MAX_ORPHAN_LINGERS = 8` for disconnected client channels), immediate
    `client_sender` + RX ring release + SACK reneging on close, drop-first fallible
    `RingBuffer::release_to`, and `low_memory()` / ring-OOM eviction without aborting `sys-io`.
  - Non-allocating `NetChannel` drop and late-canceled-open cleanup preserving
    `write -> shut_wr -> close -> slot reuse` ordering, and multi-`NetDriver` execution on a single
    `LocalRuntime`.
  - Monotonic `moto_netstack::time::Instant` + `Interface::poll_at` deadlines so no expired socket
    or table entry lingers after a system clock jump or on an idle/TX-stalled interface.
  - VirtIO-net pre-allocated TX drop scratch buffer (zero heap allocation on DMA pool exhaustion,
    including logging) and `rx_task` empty-ring refill recovery.
- **WireGuard (`src/sys/tools/wg`)**:
  - `wg`, `wg-tool`, `wg-self-test`, and the Linux `host-peer` (which builds against `moto-netstack`
    directly) all build and work, and their unit, native, and cross-system tests pass.
- **Footprint & performance targets**:
  - Runtime networking code reduced from ~69k LoC to ~32k LoC (~53% cut); in-tree networking unit /
    self-test code reduced from ~37k LoC to ~6k–8k LoC (~80% cut), strictly confined to
    `<crate>/tests/` and `src/sys/sys-io/src/self_tests/`.
  - No regression in VM boot latency or `rnetbench` throughput / request-response latency.
