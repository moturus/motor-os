# Motor OS userspace SDK

The userspace SDK for [Motor OS](https://github.com/moturus/motor-os) services
and applications: IPC, async I/O, networking, filesystems, logging and metrics.

Registry applications use the published `moto-sdk = "0.2"`. The in-tree
SDK is 0.3.0, currently unpublished. It replaces channel endpoint
`get_page` with `get_remote_page` for received pages (use
`send_with_owned_page` to send a locally allocated page), and replaces
`CachedBlock::discard_dirty` with `BlockCache::discard_dirty`.
`CachedBlock::clear` zeros a block without first copying its old contents.
`BlockCache::check_write_error` reports the first device write or flush failure
even if the caller cancelled the flush.

On Motor OS, the default `std`
feature provides `moto_sdk::rt` and `moto_sdk::sys` re-exports of the runtime
and system crates used by the SDK. A subset of the filesystem and buffer
APIs is also available on Unix for host tools and tests.

Version 0.2 requires `moto-sys 0.4` and the matching current Motor OS kernel
and sys-io service. It includes the new free-page API, IP-device support and
TCP protocol-state statistics. Code using the old system admission APIs
must migrate to the free-page API.
