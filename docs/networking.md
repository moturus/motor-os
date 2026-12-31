# Networking configuration and operation

Networking lives in `sys-io` on `moto-netstack`, the Motor OS networking stack.
It supports static IPv4 and IPv6, DHCPv4, IPv6 autoconfiguration (SLAAC,
DHCPv6, and DAD), TCP and UDP, native DNS, WireGuard, native virtio-vsock, and
fail-stop diagnostics.

Motor OS reads `/system/cfg/sys-net.toml` when `sys-io` starts. A malformed
file prevents `sys-io` from starting. A valid file that matches no NIC logs the
unmatched entries and leaves only loopback if `loopback = true`. If neither an
IP device (NIC or loopback) nor a virtio-vsock device is available, the NET
service stays disabled; with an attached virtio-vsock device, the NET service
still starts for vsock without starting IP or DNS tasks. `sys-net.toml` is an
image input, so use DHCPv4 and/or `ipv6_autoconf` for one reusable cloud image
or provision a distinct file into each static-address image.

## Interface configuration

Top-level `loopback` and `auto_icmp_echo_reply` are required booleans, alongside
the `[devices]` table. `loopback` enables the built-in `127.0.0.1/8` and
`::1/128` interface. `auto_icmp_echo_reply` controls automatic echo replies; it
does not bypass the rules that suppress multicast, broadcast, or
foreign-destination replies.

Each `[devices.NAME]` table consumes one virtio-net device. With `mac`, the
entry selects that exact hardware address. Without `mac`, entries consume the
remaining devices in deterministic table-name order. Unmatched entries and
unconfigured NICs are logged.

A static device excerpt looks like this (top-level `loopback` and
`auto_icmp_echo_reply` are still required in the file):

```toml
[devices.net0]
cidrs = ["192.0.2.10/24", "2001:db8::10/64"]
dns_servers = ["192.0.2.53", "2001:db8::53"]

[[devices.net0.routes]]
ip_network = "0.0.0.0/0"
gateway = "192.0.2.1"

[[devices.net0.routes]]
ip_network = "::/0"
gateway = "2001:db8::1"
```

`dns_servers` supplies resolver addresses for a static device. Each route's
gateway must be reachable through a CIDR on the same device. Route selection
uses the longest matching prefix and prefers a connected route over an equally
specific gateway route.

For a reusable dual-stack dynamic image:

```toml
[devices.net0]
dhcp = true
ipv6_autoconf = true
```

Either boolean may be used alone or together. `dhcp = true` owns the device's
IPv4 address, default route, and advertised IPv4 DNS servers; static IPv4
`cidrs` and `routes` on the same device are rejected. `ipv6_autoconf = true`
owns the device's IPv6 addresses, routes, and advertised IPv6 DNS servers;
static IPv6 `cidrs` and `routes` on the same device are rejected. Static
`dns_servers` (IPv4 or IPv6) cannot be combined with either `dhcp = true` or
`ipv6_autoconf = true`.

On an Ethernet NIC with `ipv6_autoconf = true`, `sys-io` derives an EUI-64
`fe80::/64` link-local address, processes Router Advertisements for default
routes and `L=1` on-link / `A=1` SLAAC prefixes, and drives an RFC 9915 DHCPv6
client following the RA `M`/`O` flags (`M=1` runs stateful `/128` `IA_NA` plus
DNS option 23; `M=0, O=1` runs stateless `Information-Request` for DNS option
23). Stateless DNS refreshes on its RFC 9915 information-refresh timer while
`O=1` and is withdrawn when RA clears both `M` and `O`. On `M=1` to `M=0, O=0`,
unexpired active stateful `IA_NA` leases pause renewal and remain valid until
expiry (resuming `Renew`/`Rebind` if RA restores `M=1` before expiry); on `M=1`
to `M=0, O=1`, active `IA_NA` leases retire from renewal while staying valid
until expiry (starting a fresh `Solicit` if `M=1` returns). Stateful `IA_NA`
admits a bounded set of addresses per reply (up to three tracked leases,
retaining valid previous leases as deprecated across cutover until expiry or
server withdrawal): all admitted leases undergo DAD, assigned active leases
appear in `Renew`/`Rebind` and expire individually while `Rebind` continues
until the last valid active lease expires, and among active leases, preferred
ones outrank deprecated ones as configuration owner and RFC 6724 source.
`Solicit` retains a fallback `Advertise` offer across `Request` failures and
resets conflicting `SOL_MAX_RT`/`INF_MAX_RT` options to the RFC default. Every
autoconfigured IPv6 address undergoes RFC 4862 Duplicate Address Detection
(DAD) while tentative, never enters use if a duplicate is detected (sending
DHCPv6 `Decline` for a duplicate lease), and withdraws automatically when its
address or router lifetime expires; SLAAC prefix updates apply RFC 4862
§5.5.3(e)'s two-hour valid-lifetime rule on already-assigned addresses
independently of preferred lifetime, on-link prefixes, and default routers.
Static IPv6 addresses install immediately with zero DAD delay while still
answering peer DAD probes. IPv6 source selection applies destination-scoped
RFC 6724 rules across link-local RA gateways and avoids tentative and
deprecated addresses.

On acquisition, renewal, replacement, or lease loss, `sys-io` updates the
device's addresses and routes and atomically replaces
`/system/tmp/sys-io/dhcp.toml`. This System-writable, Interactive-readable file
(`rw-r-----`) publishes active interface names alongside independent
`[devices.NAME.lease]` (DHCPv4) and `[devices.NAME.ipv6_lease]` (DHCPv6) tables
with independent lifetimes. For example:

```toml
active_devices = ["loopback", "net0"]
[devices.net0.lease]
address = "192.0.2.10/24"
router = "192.0.2.1" # omitted when no router was advertised
dns_servers = ["192.0.2.53"]
server_address = "192.0.2.1"
server_identifier = "192.0.2.1"
acquired_at_unix_ms = 1794000000000
renew_at_unix_ms = 1794001800000
rebind_at_unix_ms = 1794003150000
expires_at_unix_ms = 1794003600000

[devices.net0.ipv6_lease]
address = "2001:db8::10/128" # omitted for stateless DNS-only replies
dns_servers = ["2001:db8::53"]
server_id = "0001000132c4bf0a020000000001"
acquired_at_unix_ms = 1794000001000
renew_at_unix_ms = 1794001801000
rebind_at_unix_ms = 1794003151000
expires_at_unix_ms = 1794003601000
```

Before acquisition and after loss, the corresponding `lease` or `ipv6_lease`
table is absent (stateless DHCPv6 replies omit `address` and renewal/expiry
timestamps; non-renewing stateful leases omit `renew_at_unix_ms` and
`rebind_at_unix_ms` while keeping `expires_at_unix_ms`). Renewal,
retained-lease updates, and RA `M`/`O`-flag transitions that pause, retire, or
resume stateful renewal republish deadlines immediately even when the address
and DNS list are unchanged; `acquired_at_unix_ms` records when the published
lease was granted or last renewed by a server reply and stays unchanged across
omitted-lease updates, retained-lease handoffs, and RA timer-only republishes.
The [DNS service](dns.md) reads this snapshot with `sys-net.toml`, filters IPv4
and IPv6 leases independently by expiry, and deduplicates servers in
device-name order. It serves native IPC and loopback port 53; `sys-io` does
not create `resolv.conf`.

Wildcard TCP listeners begin accepting on an address when a lease or
post-DAD autoconfigured address installs it, report the accepted connection's
concrete local endpoint, and stop accepting new connections when the address
disappears. Idle established TCP connections are not torn down eagerly solely
because a lease or prefix expired; when an active flow must send from a
withdrawn local address (or a timer expires while it is missing), output from
the missing source is suppressed, already-received bytes remain readable, and
the stream surfaces a terminal `ConnectionReset` error rather than clean EOF.

## WireGuard

See [WireGuard usage and design](wireguard.md) for key generation, a complete
configuration example, file permissions, starting and stopping tunnels, routing
behavior, and diagnostics. Each `wg` process registers one IP device with
`sys-io`; applications use the normal TCP, UDP, and ICMP APIs.

## Virtio-vsock

See [Native virtio-vsock API](vsock.md) for the native `moto_sdk::io::net::vsock`
stream API. It supports one modern PCI virtio-vsock device talking to the host
(CID 2), activates lazily on first use, requires `CAP_VSOCK` and `CAP_NET`, and
works even when IP networking is disabled.

## Admission and response limits

Two configurable limits, `max_backlog_global` and `max_backlog_per_listener`
(defaults `128` and `32`, quartered below 256 MiB of RAM; zero rejected),
independently bound two server-side stages of passive open:

- per-interface `ListenTable` half-open `SYN-RECEIVED` request slots, before
  stateless client-ISN-bound, monotonic-`TSval` SYN cookies engage (full TCP
  sockets are allocated only once the three-way handshake completes, initially
  with `16 KiB` RX / `0 B` TX floor rings);
- `sys-io` `CompletedBacklog`, holding established connections not yet matched
  to a client `accept` request (pre-posted waiting accepts credit only their own
  listener before charging shared backlog).

Before matching a client `accept` request, passive connections that fail
abnormally (such as peer reset or timeout) with zero buffered receive bytes are
discarded and release their backlog charge without waking or consuming a
pending `accept`, while half-closes and connections with buffered receive bytes
are preserved.
Passive sockets matched into a client process's pre-fetched listener ready queue
leave `CompletedBacklog`, retain their `16 KiB` RX / `0 B` TX floor rings, and
grow to the configured TCP buffer sizes upon application `accept()` or first
I/O.

Detached closing TCP sockets are likewise bounded: each interface holds a
compact `TimeWaitTable` (default `512` entries, or `128` below 256 MiB of RAM,
with a fixed 10 s monotonic expiry, freeing full TCP sockets immediately upon
`TIME-WAIT` entry), and `sys-io` holds a global `OrphanQueue` for pre-`TIME-WAIT`
detached connections (`256` entries, or `64` below 256 MiB of RAM, with an
8-socket sub-cap for disconnected client channels). Reaching `TimeWaitTable`'s
cap silently drops its oldest entry. `OrphanQueue` admission and eviction (at
the 8-socket disconnected-channel sub-cap, at the global `256`/`64` cap, and
under low-memory pressure) retain connections with unfinished writes ahead of
empty or ACKed graceful closes: empty closes never evict pending-TX orphans,
and eviction drops the oldest empty or ACKed close first, aborting evicted or
unadmitted pre-`TIME-WAIT` orphans synchronously with RST. Lower the backlog
caps on a small VM, or raise them for a server facing large connection bursts
or many slow, distant clients.

`max_icmp_error_rate`, `max_rst_rate`, and `max_syn_cookie_rate` (defaults 200,
200, and 1000 per second, with a one-second burst) are per-external-device
limits on replies whose destination comes from a possibly forged packet source:
automatic ICMP errors, resets for closed ports, and stateless SYN|ACKs once SYN
cookies engage. A suppressed reply is dropped; loopback is exempt. Zero is
rejected; omit a key to use its compiled default.

## Supported features

- **IPv4:** Static addresses, DHCPv4, ARP, fragmentation and reassembly, path
  MTU discovery, and longest-prefix routing.
- **IPv6:** Static addresses and routes, `ipv6_autoconf` (EUI-64 link-local,
  Router Advertisement default router and on-link/SLAAC prefixes, stateful and
  stateless RFC 9915 DHCPv6, RFC 4862 DAD, and destination-scoped RFC 6724
  source selection), neighbor discovery, fragmentation, and a bounded 64-entry
  neighbor cache. Not yet supported: general IPv6 extension-header support
  beyond hop-by-hop and fragmentation.
- **TCP:** CUBIC congestion control (10-segment initial window), SACK, RACK-TLP
  loss recovery (RFC 8985), RFC 7323 timestamps and window scaling, SYN cookies
  under flood, keepalive, zero-window probing, TIME-WAIT retention,
  per-connection linger on close, and family-correct wildcard listeners.
  `SO_KEEPALIVE` is always on and not yet configurable.
- **UDP:** Unicast, connected and unconnected, IPv4 and IPv6, with bounded
  receive queues; wildcard bindings (`0.0.0.0` / `[::]`) receive across all
  addresses of their family on the bound interface, perform per-destination
  route and RFC 6724 source selection on send, and report the connected peer's
  selected source (or the interface's current representative address when
  unconnected) when `local_addr()` is queried. Queued datagrams whose source
  address has expired or been withdrawn are dropped at dispatch and local
  delivery (due IPv6 address withdrawals apply before ready socket egress, and
  withdrawn sources are purged from queued VirtIO TX frames). Multicast and
  broadcast are not supported yet.
- **ICMP:** Echo request and reply (`ping`), with configurable automatic
  replies; incoming errors are validated before affecting a flow. Raw sockets
  are not supported.
- **Names:** The [DNS resolver service](dns.md), `/system/cfg/libc/hosts`,
  static settings in `sys-net.toml`, and live DHCPv4/DHCPv6 state from `sys-io`.
- **VPN:** [WireGuard](wireguard.md) IPv4/IPv6 tunnels with peer configuration,
  detached daemons, status, and diagnostics. Inter-interface forwarding, live
  reload, and a persistent kill switch are not supported.
- **Vsock:** [Native virtio-vsock](vsock.md) stream sockets to host CID 2
  through `moto_sdk::io::net::vsock`. Datagram, seqpacket, guest-to-guest
  routing, and `std::net`/libc sockets are not provided.

Exposed socket options include `TCP_NODELAY`, TTL, `SO_LINGER`, receive and send
buffer sizes, `IPV6_V6ONLY`, and directional shutdown. TCP buffers default to
128 KiB per direction (64 KiB below 256 MiB of RAM, 32 KiB below 128 MiB) and
can be set between 16 KiB and 8 MiB.

## Capacity and performance

- Host-to-guest TCP throughput is about 10 Gbps under Cloud Hypervisor and
  somewhat less under QEMU. The transmit path uses checksum and TSO offload;
  receive coalescing and jumbo frames are deliberately not used yet.
- `sys-io` serves at most 896 network channels, each with four sub-channels
  (roughly 3,500 concurrent sockets per machine). In each client process,
  `rt.vdso` multiplexes all pooled channel drivers onto its single shared I/O
  runtime thread. There is no per-process quota yet: one process can hold every
  channel, and any role with `CAP_NET` can bind any port.
- Network services retain their socket/channel limits and ordinary backpressure.
  Low memory does not refuse network requests or clients (see
  [OOM handling](oom-handling.md)).
- The MTU comes from the device (`VIRTIO_NET_F_MTU`) or defaults to 1500. Link
  status changes are not yet tracked.

## Application interface

Networking requires `CAP_NET`. A process without it can still connect to
`sys-io`, but `sys-io` drops the connection before serving any request, so
network calls fail with `NotConnected`; native vsock also requires `CAP_VSOCK`
(see [capabilities](caps.md)).

`std::net` works (`TcpListener`, `TcpStream`, `UdpSocket`, name resolution,
nonblocking mode, timeouts, and shutdown). The Motor OS ports of `mio` and Tokio
sit on an edge-triggered readiness interface in the runtime, so Tokio and crates
built on it (`hyper`, `axum`, `russh`) work. Reset connections surface
`ConnectionReset` on I/O, record `SO_ERROR`, and signal a poll error edge once
even while unread receive bytes remain queued; a few conditions (refused,
unreachable, broken pipe) still surface as `NotConnected`. A connect through
`std` currently tries only the first resolved address.

The client runtime reserves storage for socket close requests and pending TCP
transmissions before admitting a socket. Closing it uses that storage without
allocating or waiting for send-queue space, including after a canceled operation
receives a late reply. Insufficient cleanup storage refuses a new reservation
with `OutOfMemory`.

## Failure and diagnostics

`sys-io` owns live filesystem and networking state that cannot currently be
reconstructed safely in a replacement process. Motor OS therefore uses a
fail-stop policy: if `sys-io` exits or is killed, the kernel logs its status
and halts the VM instead of attempting an unsafe partial restart.

Configure the hypervisor to retain the VM's serial console. Kernel, `sys-io`,
`sys-init`, and headless service logs are emitted there, and it remains the only
diagnostic channel when networking or `sys-io` itself has failed. For QEMU,
`src/vm_scripts/run-qemu.sh` (copied into `vm_images/<profile>/run-qemu.sh`)
uses `-nographic`, so redirect its stdout and stderr to a retained log. Cloud
deployments should enable their provider's serial-console capture before first
boot. Inside the VM, `ss` lists TCP sockets and `stats` reads `net.*` counters
(packets, drops, half-open and backlog counts, SYN cookie and suppression
counters, and reassembly outcomes).

## Deliberately accepted behavior

- ARP and NDP spoofing on the local link is accepted as Linux parity: an
  unsolicited request or advertisement can rewrite a cached neighbor entry.
  Static neighbor entries for gateways are a possible future option.
- Deployments with mutually untrusted local processes, or on an untested
  hypervisor, need a separate review of the per-process quota and platform items
  tracked in [plans/networking-remaining-steps.md](plans/networking-remaining-steps.md).
