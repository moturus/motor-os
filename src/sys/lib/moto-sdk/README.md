# Motor OS userspace SDK

The userspace SDK for [Motor OS](https://github.com/moturus/motor-os) services
and applications: IPC, async I/O, networking, filesystems, logging and metrics.

Applications depend on `moto-sdk = "0.3"`. On Motor OS, the default `std`
feature provides `moto_sdk::rt` and `moto_sdk::sys` re-exports of the runtime
and system crates used by the SDK. A subset of the filesystem and buffer
APIs is also available on Unix for host tools and tests.

Version 0.3.1 requires `moto-sys 0.5.0`, `moto-rt 0.17.11`, and the matching
`sys-io` service: it updates the `sys-io` TCP/UDP IPC wire protocol (consumed
RX byte count on `TcpStreamClose` for unread-close `RST` handling, full 64-bit
monotonic connect deadlines on `TcpStreamConnect`, millisecond
`TCP_OPTION_LINGER` precision with `0` reserved for abortive close, concrete
accepted local endpoints on `TcpListenerAccept`, optional RPC acknowledgement
on `TcpListenerDrop` when `msg.id != 0`, and `UDP_OPTION_LOCAL_ADDR`
wildcard/connected endpoint resolution), so direct `moto-sdk` networking
clients must upgrade to `0.3.1` (image-matched `std::net` and `rt.vdso`
programs use it automatically). It adds `TcpListener::{close, close_async,
is_closed}`, `TcpStream::{close, pending_error}`,
`UdpSocket::is_wildcard_bind`, and `UdpSocket::resolve_local_addr_async`, makes
`FsClient` futures cancellation-safe, returns immediately on zero-length TCP
reads, and removes the internal `test-support` feature.

Version 0.3.0 requires `moto-sys 0.5` and `moto-rt 0.17.10`. It replaces channel
endpoint `get_page` with `get_remote_page` for received pages (use
`send_with_owned_page` to send a locally allocated page, or `Sender::try_send`
for non-blocking sends without an owned page; async `Sender::send` ring-space
waits are reference-counted across concurrent tasks and cancellations), removes
`StdioPipe::read_timeout`, `StdioPipe::write_timeout`, and
`IoStatsService::run_self_tests`, and replaces `CachedBlock::discard_dirty`
with `BlockCache::discard_dirty`. `CachedBlock::clear` zeros a block without
first copying its old contents. `BlockCache::check_write_error` reports the
first checkpoint, write or flush failure even if the caller cancelled the
flush.

Version 0.2 requires `moto-sys 0.4` and the matching current Motor OS kernel
and sys-io service. It includes the new free-page API, IP-device support and
TCP protocol-state statistics. Code using the old system admission APIs
must migrate to the free-page API.
