# Motor OS userspace SDK

The userspace SDK for [Motor OS](https://github.com/moturus/motor-os) services
and applications: IPC, async I/O, networking, filesystems, logging and metrics.

On Motor OS, the default `std` feature provides `moto_sdk::rt` and
`moto_sdk::sys` re-exports of the runtime and system crates used by the SDK.
A subset of the filesystem and buffer APIs is also available on Unix for
host tools and tests.

## Migrating to 0.4.0 (pending publication)

The SDK requires `moto-rt 0.17.11` and still supports `moto-sys 0.5.0`.
Maintainers must publish the runtime first. Once the SDK is on crates.io,
change the dependency from `moto-sdk = "0.3"` to `moto-sdk = "0.4"` and
refresh the lockfile.

- In `async_fs::block_cache`, replace `BlockHolder::new()` with
  `BlockHolder::try_new()?`. Handle the new `Result` from
  `CheckpointedBlock::block_mut`, `CachedBlock::block_mut`, `CachedBlock::clear`
  and `BlockCache::get_empty_block`. Use `CheckpointedBlock::try_new_unshared`
  to allocate a private snapshot before modifying a clean or dirty block.
- Upgrade direct SDK networking and file-lock clients together with the matching
  `sys-io` service. Programs using `std::net` get the matching `rt.vdso` in the
  image. The protocol adds `FILE_LOCK_CANCEL` by request ID, consumed RX bytes on
  `TcpStreamClose` for unread-close `RST` handling, full 64-bit monotonic deadlines
  on `TcpStreamConnect`, millisecond `TCP_OPTION_LINGER` precision with `0` reserved
  for abortive close, concrete local endpoints on `TcpListenerAccept`, optional
  acknowledgement on `TcpListenerDrop` when `msg.id != 0`, and
  `UDP_OPTION_LOCAL_ADDR` wildcard/connected endpoint resolution.
- The SDK adds `TcpListener::{close, close_async, is_closed}`,
  `TcpStream::{close, pending_error}`, `UdpSocket::is_wildcard_bind` and
  `UdpSocket::resolve_local_addr_async`. It handles cancelled `FsClient` requests,
  returns immediately on zero-length TCP reads and removes the internal
  `test-support` feature.

## Earlier releases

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
