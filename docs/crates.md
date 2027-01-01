# Motor OS crates

Motor OS publishes three Rust libraries on crates.io:

- `moto-rt`: the runtime ABI. Rust's standard library for Motor OS depends on
  it.
- `moto-sys`: system calls and the shared kernel pages.
- `moto-sdk`: userspace services: IPC, the async runtime, the sys-io clients
  and wire formats, the filesystem traits, logging, and metrics.

`moto-rt-cabi`, the C ABI shim under the C library, lives in the mlibc fork at
`sysdeps/motor/moto-rt-cabi`. The toolchain builds it from the pinned mlibc
revision, using its lockfile and the published `moto-rt` and `moto-sys` crates.
The shim itself is not published to crates.io.

The other libraries in `src/sys/lib` are internal and not published:
`motor-fs`, `memfs`, `virtio-async`, `timeq`, `frusa`, `moto-dns` and
`rt.vdso`.

## Dependency rules

- Crates in `src/sys` (including workspace test crates under `src/sys/tests/`:
  `systest`, `mio-test`, `tokio-tests`, and `virtio-task-tests`) use each other
  by path. When a published crate has a path dependency, it also names a
  version, for example `moto-rt = { version = "0.17.11", path = "../moto-rt" }`.
  The published package then takes that crate from crates.io.
- Other crates take Motor OS crates from crates.io only. That covers `src/bin`,
  standalone test crates under `src/sys/tests/` (`toolchain`, `wasmtime-smoke`,
  `wasm-smoke-suite`), external forks, and the toolchain (`src/tests/` contains
  only shell runners). They use no path, Git source, or `[patch]` for Motor OS
  crates: a path copy next to a crates.io copy links `moto-rt` twice, and the
  two copies' types do not match.
- A program that needs SDK services depends on `moto-sdk` and uses its
  `moto_sdk::rt` and `moto_sdk::sys` re-exports. A program that needs only
  `moto-rt` or `moto-sys` depends on them directly, as `curl`, `httpd-axum`,
  `gix`, and `rush` do. Keep the SDK out of the toolchain.
- Two in-tree crates are exceptions that use path dependencies without mixing
  crates.io copies:
  - `src/imager` takes `moto-sdk` and `motor-fs` by path because it is in-tree
    build tooling and `motor-fs` is not published.
  - `src/bin/packager` takes `moto-sdk` by path and patches `moto-rt` and
    `moto-sys` to `../../sys/lib/` in `[patch.crates-io]`, keeping its entire
    Motor OS dependency graph on in-tree copies.

## SDK module map

The SDK combines eleven former crates. Paths below are relative to `moto_sdk`.

| Former crate       | SDK module or type                                                 |
| ------------------ | ------------------------------------------------------------------ |
| `fittings`         | `iobuf::IoBuf`                                                     |
| `moto-mpmc`        | `mpmc`                                                             |
| `moto-async`       | `async_runtime`                                                    |
| `moto-ipc`         | `ipc::{io_channel, sync, stdio_pipe}`                              |
| `moto-tooling`     | `tooling::mode2048`; DMA `IoBuf` becomes `iobuf::VirtioIoBuf`      |
| `async-fs`         | `async_fs` (block device and filesystem traits, block cache)       |
| `moto-sys-io`      | `sys_io::{api_fs, api_ip_device, api_net, api_vsock, icmp, stats}` |
| `moto-io-internal` | `io_internal` (hidden from generated API documentation)            |
| `moto-io`          | `io::{fs, ip_device, net, ConnectBackoff}`                         |
| `moto-stats`       | `stats`                                                            |
| `moto-log`         | `log`                                                              |

## The SDK's features and targets

- `std`, on by default. On Motor OS it adds the `moto_sdk::rt` and
  `moto_sdk::sys` re-exports, the `log` module and other std-only parts.
  rt.vdso builds the SDK with `default-features = false`, on core and alloc.
- On Unix, `iobuf::IoBuf` and `tooling::mode2048` are available with or without
  `std`; `async_fs` additionally requires `std`. The imager, motor-fs, memfs
  and russhd use these on the Linux host. Everything else is Motor OS-only.

## Versions and publishing

- Versions follow Cargo's semver rules. One version covers the whole SDK.
- Registry consumers see an SDK change only after it is published.
  Publish, then raise their requirement where needed and re-resolve their
  lockfiles. That includes javy-smoke and wasmtime-smoke, which are built
  with `--locked`.
- Publish moto-rt or moto-sys first when the SDK needs a newer one, and raise
  the SDK's floor for it.
- The gates build the published SDK through the programs that use it: russhd
  and Lorry take moto-sdk, and with it moto-sys and moto-rt, from crates.io.
- Publish from `src/sys` after the gates pass, and from a pushed commit: the
  package records its commit, and crates.io links to it. Use
  `cargo publish --locked --target x86_64-unknown-motor -p <crate>`, so that
  Cargo first builds the package for Motor OS against crates.io.
- Crates the SDK replaced, such as moto-ipc 0.2.4, stay on crates.io. New code
  does not use them.

### Migrating to moto-sdk 0.4.0 (pending publication)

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

### Other crate changes

- `moto-rt 0.17.11` rounds positive sub-millisecond `Duration` values in
  `moto_rt::net::set_linger` up to `1 ms` instead of truncating them to
  abortive `0`.
- `moto-rt 0.17.10` keeps its documented Motor OS runtime API unchanged, marks
  the hidden VDSO hooks (`RtVdsoVtable::get`, `init`, and `internal_helper`)
  `unsafe`, removes `unsafe` from `to_result!`, and rejects non-Motor targets
  at compile time (`compile_error!`).
- `moto-sys 0.5.0` requires `moto-rt 0.17.10`, rejects non-Motor targets at
  compile time (`compile_error!`), adds `SysRay::query_cmdline()`,
  and adds `stats::ProcessInfoV2` (`ProcessInfoV1` plus the capability mask)
  with `SysRay::list_processes_v2()`, which calls version 2 of the process list
  query. `ProcessInfoV1` keeps its 56-byte layout and version 1 of the query
  still returns it, so programs built against 0.3.2 and 0.4.0 run unchanged.
  It removes `UserThreadControlBlock::get`, `get_mut`, and `get_thread_name`;
  use `this_thread_handle`, `this_thread_tid`, and `current_cpu` for individual
  values, or `thread_name()` on a `SysRay::dbg_get_thread_data_v1` snapshot.
- `moto-sdk 0.3.0` requires `moto-sys 0.5.0`, removes `get_page` from channel
  endpoints, and removes `StdioPipe::read_timeout`, `StdioPipe::write_timeout`,
  and `IoStatsService::run_self_tests`. Use `get_remote_page` once per page
  received from the peer. For one unpublished local page, use
  `send_with_owned_page` on `Sender`, `ClientConnection`, or `ServerConnection`.
  Failure or cancellation before publication releases the page, including a
  synchronous `NotReady`. Once published, the peer owns the page even if its
  wake fails. Allocate a fresh page before trying again. For messages without
  an owned local page, `Sender::try_send` attempts non-blocking publication and
  returns `NotReady` when the ring is full without registering a waiter; async
  `Sender::send` ring-space waits are reference-counted across concurrent tasks
  and cancellations. The wire format is
  unchanged. In `async_fs::block_cache`, `BlockCache::discard_dirty` replaces
  `CachedBlock::discard_dirty` so aborted cold overwrites are evicted from
  cache. `CachedBlock::clear` zeros a block without first copying its old
  contents. `BlockCache::check_write_error` reports the first checkpoint,
  write or flush failure even if the caller cancelled the flush. Devices
  without flush support still wait for write completions.

### moto-sys 0.4.0 and moto-sdk 0.2.0

Both versions follow
[Cargo's semver rules](https://doc.rust-lang.org/cargo/reference/semver.html)
(removing public APIs requires a new compatibility range, including through the
SDK's `sys` re-export):

- `moto-sys 0.4.0` (published from commit `70da7181`) exposes `free_pages()`
  and `low_memory()` for the current kernel shared-page layout, and removes
  `memory_pressure()`, the old admission reservation fields,
  `stats::AdmissionStats`, and `SysMem::query_admission_stats()` with its query
  flag.
- `moto-sdk 0.2.0` (published from commit `f8f22e77`) requires `moto-sys 0.4.0`,
  re-exports those APIs on Motor OS with `std`, and includes IP-device support
  and TCP protocol-state stats for `sys-io`. The runtime remains
  `moto-rt 0.17.9`.

Existing `0.1` and `0.2` consumers keep their requirement until they migrate.
(The validation record for the forwarding work that accompanied 0.2.0 lives in
git history before `c020a16a`, which removed `docs/plans/russhd-forwarding.md`.)
