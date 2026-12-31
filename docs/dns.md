# Motor OS DNS resolver service

`dns-resolver` is a standalone name-resolution service serving bounded
synchronous IPC and DNS on `127.0.0.1:53` (UDP and TCP). Its backend is native
Rust and depends only on Motor OS networking and filesystem APIs. It runs in
the Interactive role with capability mask `328` (`0x148` = `CAP_LOG |
CAP_INTERACTIVE | CAP_NET`), without `CAP_FS_WRITE`.

## Request path

```text
Rust application
  -> rt.vdso lookup_host
  -> moto-dns bounded synchronous IPC
  -> dns-resolver service
  -> connected UDP, with TCP fallback
  -> sys-io
```

Numeric addresses and `localhost` are handled in `rt.vdso` without contacting
the service and require no capability. Other names use a fresh
`moto_dns::Client` per lookup, so a dead resolver connection is never cached
and a restarted service is discoverable by the next call.

The service keeps four fixed IPC workers (up to 32 concurrent connections) and
the versioned, pointer-free request/response contract in `moto-dns`
(`MAX_NAME_LEN = 253` bytes, up to `MAX_ADDRESSES = 16` addresses per answer).
When all listeners are busy, `rt.vdso` uses `Client::connect_with_backoff` to
retry, sleeping for a total of 10 to 15 seconds before the final attempt returns
`NotConnected`. `ping` uses this path for its initial hostname lookup; its
fallback to the alternate address family calls `Client::connect` once and
reports `ServiceUnavailable` immediately if all listeners are busy.

The service answers only callers that hold `CAP_NET`, checked against the
kernel-reported capabilities on the connection; callers without `CAP_NET`
receive `PermissionDenied` (`E_NOT_ALLOWED`).

The optional IPv4-only loopback listener on `127.0.0.1:53` has two UDP and two
TCP workers. Listener startup failures are logged and IPC startup continues.
Workers already started remain running if a later spawn fails. A UDP receive or
TCP accept error is logged and stops only the affected worker while IPC
continues. Unmodified `mlibc` uses this listener as its default nameserver when
`/system/cfg/libc/resolv.conf` is absent; Motor OS images do not ship
`resolv.conf`.

## Configuration

The service checks numeric addresses and `/system/cfg/libc/hosts` first. For
other names it reads `/system/cfg/sys-net.toml` and the current
`/system/tmp/sys-io/dhcp.toml` snapshot on each lookup. Static devices supply
`dns_servers`; devices with `dhcp = true` read unexpired IPv4 servers from
`[devices.NAME.lease]`, and devices with `ipv6_autoconf = true` read unexpired
IPv6 servers from `[devices.NAME.ipv6_lease]` (stateless DHCPv6 replies carry
no expiry timestamp in the snapshot; `sys-io` refreshes them on the RFC 9915
information-refresh timer, preserves them across incomplete stateful attempts,
and withdraws them when Router Advertisements clear `M` and `O` or a
replacement reply omits DNS). Both flags may be enabled
together on one device, with IPv4 and IPv6 lease lifetimes filtered
independently; static `dns_servers` cannot be combined with either flag.
Absent interfaces and lost or expired leases supply no servers. At most the
first two unique nameservers are used in device-name order, preserving each
device's server order (IPv4 lease servers before IPv6 lease servers on a
dual-stack device). Unspecified addresses (`0.0.0.0`, `::`) and loopback
addresses (`127.0.0.1`, `::1`, and IPv4-mapped `::ffff:127.0.0.1`) are excluded
so the loopback listener cannot forward to itself.

`sys-io` atomically replaces `/system/tmp/sys-io/dhcp.toml` at boot and on
DHCPv4 or DHCPv6 acquisition, renewal, retained-lease or RA `M`/`O`-flag timer
update (including unchanged addresses, leaving `acquired_at_unix_ms` at the
published lease's grant or last server renewal across timer-only republishes
and retained-lease handoffs), and loss. It contains `active_devices` and
optional `[devices.NAME.lease]` and `[devices.NAME.ipv6_lease]` tables with
address/prefix, router (DHCPv4), DNS servers, server identifiers, and
acquisition, renewal, rebinding, and expiry timestamps in Unix milliseconds
(non-renewing DHCPv6 leases omit renewal and rebinding timestamps while
retaining expiry). An unleased dynamic device omits the corresponding table.
See [networking.md](networking.md).

The snapshot's mode is `rw-r-----`: System writes, Interactive reads, and None
has no access. `/system/tmp` and `/system/tmp/sys-io` permit Interactive
traversal. Because `dns-resolver` runs with `CAP_INTERACTIVE`, `CAP_NET`, and
`CAP_LOG` (mask `328` / `0x148`) without `CAP_FS_WRITE`, and does not write
under `/system/cfg/libc`, read-only roots work with writable `/system/tmp` and
`/system/logs` mounts.

## Transport and validation

Each native address lookup's UDP attempt:

- creates a fresh socket, giving it a freshly randomized ephemeral source port;
- connects it to the selected nameserver, so packets from other sources are
  discarded by the socket;
- generates a fresh random 16-bit transaction ID;
- sends one recursive A or AAAA question;
- applies a one-second receive deadline;
- validates the transaction ID, response bit, opcode, one echoed question,
  canonical question name, type, class, response code, record bounds, and DNS
  compression pointers;
- accepts address records only for the question name or a preceding validated
  CNAME target;
- deduplicates returned addresses.

UDP delivery is intentionally unreliable, so the backend performs one bounded
retransmission. Each attempt uses a new socket and transaction ID. NXDOMAIN is
terminal and is not retried. A response with the truncated bit set is repeated
over a connected DNS-over-TCP stream using the same query and strict parser.

There is no cache. Correct caching requires retaining and applying each DNS
record's TTL and negative-cache policy; an arbitrary service-wide TTL would
trade a small speedup for stale answers.

The loopback frontend binds only IPv4 (`127.0.0.1:53`) and accepts one IN-class
question per request, up to 4096 bytes. It answers local A/AAAA queries from
the same hosts/numeric lookup and forwards other queries, including PTR,
preserving upstream records and TTLs. UDP replies are at most 512 bytes; larger
answers return the question with TC set for TCP fallback. TCP serves one query
per connection with a one-second request-read deadline. Malformed requests
receive `FORMERR`, unavailable upstreams receive `SERVFAIL`, and zone transfers
are unsupported.

## Result contract

The resolver statuses are: success, not found, temporary failure, timeout, out
of memory, unsupported family, system failure, resolver failure, invalid
request, and busy. `rt.vdso` maps these to stable Motor OS error codes
(surfaced through `std::io::Error`). Combined lookups collect IPv4 before IPv6
and then apply the destination-ordering policy: usable addresses rank first,
while global IPv6 addresses rank last when the VM currently has no global IPv6
source (re-evaluated dynamically as autoconfigured addresses appear or expire)
so a VM without IPv6 connectivity does not stall on them.

## Testing

`dns-resolver --self-test` covers numeric and hosts-file lookups, malformed
requests, result ordering, IPC restart behavior, live external resolution
(`google.com`), and a deterministic loopback DNS fixture. The fixture drops the
first UDP query, returns a truncated response to the retransmission, and
completes the lookup over TCP.

`dns-resolver --self-test-local` covers the hermetic subset, both loopback
transports, IPC, and snapshot permissions. `src/tests/cross-test.sh` (invoked
transitively by `src/tests/full-test.sh` and `src/tests/core-test.sh`) runs
`--self-test`, runs `--self-test-local` on a read-only root containing
`/system/cfg/libc` during its block-mount phase, uses an isolated QEMU DHCPv4
fixture with `--test-dhcp` and `--self-test-local` to verify lease acquisition,
resolver selection, and that the root image stays byte-for-byte unchanged, and
runs an isolated host-`dnsmasq` IPv6 autoconfiguration check covering SLAAC,
stateful DHCPv6, DAD, off-link IPv6 routing, and independent IPv4/IPv6 DNS
withdrawal.
