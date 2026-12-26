# Networking configuration and operation

Networking lives in `sys-io` on `moto-netstack`, the Motor OS networking stack.
It supports static IPv4 and IPv6, DHCPv4, TCP and UDP, native DNS, WireGuard,
native virtio-vsock, and fail-stop diagnostics.

Motor OS reads `/system/cfg/sys-net.toml` when `sys-io` starts. A malformed
file prevents `sys-io` from starting. A valid file that matches no NIC logs the
unmatched entries and leaves only loopback if `loopback = true`. If neither an
IP device (NIC or loopback) nor a virtio-vsock device is available, the NET
service stays disabled; with an attached virtio-vsock device, the NET service
still starts for vsock without starting IP or DNS tasks. `sys-net.toml` is an
image input, so use DHCP for one reusable cloud image or provision a distinct
file into each static-address image.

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

For a reusable DHCPv4 image:

```toml
[devices.net0]
dhcp = true
```

DHCP owns the device's IPv4 address, default route, and advertised DNS servers.
Static IPv4 CIDRs, IPv4 routes, or any static `dns_servers` (IPv4 or IPv6) on
the same device are rejected; only static IPv6 `cidrs` and `routes` may coexist
with DHCPv4. On renewal, replacement, or lease loss, `sys-io` updates the
address and route and atomically replaces `/system/tmp/sys-io/dhcp.toml`. This
System-writable, Interactive-readable file (`rw-r-----`) contains active
interface names and complete supported lease details. For example:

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
```

Before acquisition and after loss, `[devices.net0]` has no `lease` table.
Renewal republishes deadlines even when the address and DNS list are unchanged.
The [DNS service](dns.md) reads this snapshot with `sys-net.toml`, excludes
expired leases, and deduplicates servers in device-name order. It serves native
IPC and loopback port 53; `sys-io` does not create `resolv.conf`.

Wildcard TCP listeners begin accepting on an address when a lease installs it
and stop accepting new connections when the address disappears. Established and
already-progressing TCP connections are not aborted solely because a lease was
lost. Applications must still handle the ordinary I/O failure that follows when
the old address is no longer usable.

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

`max_half_open_global` and `max_half_open_per_listener` bound sockets in
SYN-RECEIVED. `max_backlog_global` and `max_backlog_per_listener` bound the
demand-grown pools of listening sockets behind listeners. All four values must
be nonzero; each socket reserves receive and transmit rings, so large values
have a direct memory cost. They default to 128 globally and 32 per listener, as
does the limit on connections waiting to be accepted; below 256 MiB of RAM each
is a quarter of that. Detached closing TCP sockets are likewise bounded globally
to 256 pre-TIME-WAIT and 512 TIME-WAIT sockets (quartered below 256 MiB of RAM):
reaching either cap evicts its oldest entry (dropping TIME-WAIT silently and
aborting pre-TIME-WAIT with RST), and low memory evicts oldest TIME-WAIT entries
before aborting oldest pre-TIME-WAIT entries. A listening pool starts at the size the program asked for
(4 by default) and doubles when a burst empties it; while a listener's pool is
drained, incoming SYNs are dropped so the peer retransmits once the pool is
replenished and deepened (only a closed port with no listener replies with RST).
Lower these limits on a small VM, or raise them for a server facing large
connection bursts or many slow, distant clients.

`max_icmp_error_rate`, `max_rst_rate`, and `max_syn_cookie_rate` (defaults 200,
200, and 1000 per second, with a one-second burst) are per-external-device
limits on replies whose destination comes from a possibly forged packet source:
automatic ICMP errors, resets for closed ports, and stateless SYN|ACKs once SYN
cookies engage. A suppressed reply is dropped; loopback is exempt. Zero is
rejected; omit a key to use its compiled default.

## Supported features

- **IPv4:** Static addresses, DHCPv4, ARP, fragmentation and reassembly, path
  MTU discovery, and longest-prefix routing.
- **IPv6:** Static addresses and routes, neighbor discovery, fragmentation, a
  bounded 64-entry neighbor cache, and a reduced source-address selection
  policy. Not yet supported: DHCPv6, SLAAC, router advertisements, and general
  extension-header support.
- **TCP:** CUBIC congestion control (10-segment initial window), SACK, RACK-TLP
  loss recovery (RFC 8985), RFC 7323 timestamps and window scaling, SYN cookies
  under flood, keepalive, zero-window probing, TIME-WAIT retention,
  per-connection linger on close, and family-correct wildcard listeners.
  `SO_KEEPALIVE` is always on and not yet configurable.
- **UDP:** Unicast, connected and unconnected, IPv4 and IPv6, with bounded
  receive queues. Multicast and broadcast are not supported yet.
- **ICMP:** Echo request and reply (`ping`), with configurable automatic
  replies; incoming errors are validated before affecting a flow. Raw sockets
  are not supported.
- **Names:** The [DNS resolver service](dns.md), `/system/cfg/libc/hosts`,
  static settings in `sys-net.toml`, and live DHCP state from `sys-io`.
- **VPN:** [WireGuard](wireguard.md) IPv4/IPv6 tunnels with peer configuration,
  detached daemons, status, and diagnostics. Inter-interface forwarding, live
  reload, and a persistent kill switch are not supported.
- **Vsock:** [Native virtio-vsock](vsock.md) stream sockets to host CID 2
  through `moto_sdk::io::net::vsock`. Datagram, seqpacket, guest-to-guest
  routing, and `std::net`/libc sockets are not provided.

Exposed socket options include `TCP_NODELAY`, TTL, `SO_LINGER`, receive and send
buffer sizes, `IPV6_V6ONLY`, and directional shutdown. TCP buffers default to
128 KiB per direction (64 KiB below 256 MiB of RAM, 32 KiB below 128 MiB) and
can be set between 16 KiB and 8 MiB. A graceful close of a connection that never
sent a byte sends RST rather than FIN; this is an accepted non-POSIX exception.

## Capacity and performance

- Host-to-guest TCP throughput is about 10 Gbps under Cloud Hypervisor and
  somewhat less under QEMU. The transmit path uses checksum and TSO offload;
  receive coalescing and jumbo frames are deliberately not used yet.
- `sys-io` serves at most 896 network channels, each with four sub-channels
  (roughly 3,500 concurrent sockets per machine). In each client process, the
  runtime drives each pooled channel with one 64 KiB-stack thread. There is no
  per-process quota yet: one process can hold every channel, and any role with
  `CAP_NET` can bind any port.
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
built on it (`hyper`, `axum`, `russh`) work. Reset connections surface real
error kinds; a few conditions (refused, unreachable, broken pipe) still surface
as `NotConnected`. A connect through `std` currently tries only the first
resolved address.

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
  tracked in [plans/networking-remaining-steps.md](plans/networking-remaining-steps.md)
  (31 robustness, completeness, and test items).
