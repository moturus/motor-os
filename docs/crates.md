# Motor OS crates

Motor OS publishes three crates from [src/sys/lib](../src/sys/lib). The in-tree versions
below are pending publication.

| Crate      | crates.io | In tree | Purpose                                            |
| ---------- | --------- | ------- | -------------------------------------------------- |
| `moto-rt`  | 0.17.10   | 0.17.11 | Runtime ABI used by Rust's standard library        |
| `moto-sys` | 0.5.0     | 0.5.1   | System calls, capabilities and shared kernel pages |
| `moto-sdk` | 0.3.0     | 0.4.0   | IPC, async runtime, I/O, logging and metrics       |

On Motor OS, programs that need SDK services can use `moto_sdk::rt` and `moto_sdk::sys`
with the default `std` feature. Programs that only need the runtime or system calls can
depend on those crates directly. Keep each crate on one source within a Cargo build.
Cargo treats path and registry copies as distinct crates even at the same version.

The [SDK module list](../src/sys/lib/moto-sdk/src/lib.rs) shows which APIs are available
on each target. `rt.vdso` and `moto-dns` disable the default features. On Unix the SDK
provides `iobuf::IoBuf` and `tooling::mode2048`, plus `async_fs` with `std`.

## In-tree path dependencies

Use paths within the `src/sys` workspace and for the imager and packager. The manifests
for `moto-sys` and `moto-sdk` also specify versions for publication on crates.io.

| Consumer directories under `src`                         | Direct path dependencies            |
| -------------------------------------------------------- | ----------------------------------- |
| `sys/lib/moto-sys`                                       | `moto-rt 0.17.11`                   |
| `sys/lib/moto-sdk`                                       | `moto-rt 0.17.11`, `moto-sys 0.5.1` |
| `sys/lib/rt.vdso`, `sys/lib/virtio-async`                | `moto-rt`, `moto-sys`, `moto-sdk`   |
| `sys/dns-resolver`, `sys/strobe`, `sys/sys-io`           | `moto-rt`, `moto-sys`, `moto-sdk`   |
| `sys/sys-tty`, `sys/tools/sysbox`, `sys/tests/systest`   | `moto-rt`, `moto-sys`, `moto-sdk`   |
| `sys/kernel`, `sys/tools/mdbg`                           | `moto-rt`, `moto-sys`               |
| `sys/lib/moto-dns`, `sys/lib/motor-fs`                   | `moto-rt`, `moto-sdk`               |
| `sys/tests/virtio-task-tests`                            | `moto-rt`, `moto-sdk`               |
| `sys/lib/memfs`, `sys/sys-init`, `sys/tests/tokio-tests` | `moto-sys`, `moto-sdk`              |
| `sys/tests/mio-test`                                     | `moto-rt`                           |
| `sys/tools/wg`, `imager`, `bin/packager`                 | `moto-sdk`                          |

Three lockfiles cover these consumers.

- `src/sys/Cargo.lock` covers the workspace, including `virtio-task-tests` via `systest`.
  The `[patch.crates-io]` section in `src/sys/Cargo.toml` redirects `moto-rt` and
  `moto-sys` to local paths. This gives `crossterm`, `mio`, `parking_lot_core` and
  `tokio` the local runtime.
  `src/sys/tests/crossterm-smoke` uses it indirectly through `crossterm`.
- `src/imager/Cargo.lock` covers the Linux imager and its local `motor-fs` dependency.
  Both use the Unix subset of the SDK. The lockfile includes the Motor OS dependencies
  even though the Linux build skips them.
- `src/bin/packager/Cargo.lock` covers both `packager` and `installer`. The manifest
  patches `moto-rt` and `moto-sys` to local paths, so `motor-os-tar` and `gix-fs` use
  the same runtime as the SDK.

## In-tree crates.io dependencies

Use crates.io for other applications and standalone tests. Their lockfiles select the
published versions above. On Motor OS, `moto-sdk` depends on both `moto-sys` and
`moto-rt`, and `moto-sys` depends on `moto-rt` by default.

| Consumer directories under `src`                       | Direct crates.io requirements    |
| ------------------------------------------------------ | -------------------------------- |
| `bin/curl`, `bin/httpd-axum`                           | `moto-rt 0.17.6`                 |
| `bin/rush`                                             | `moto-rt 0.17.6`, `moto-sys 0.5` |
| `bin/lorry`, `bin/rmux`, `bin/rnetbench`, `bin/russhd` | `moto-sdk 0.3`                   |
| `sys/tests/toolchain`, `sys/tests/wasm-smoke-suite`    | `moto-sdk 0.3`                   |
| `sys/tests/wasmtime-smoke`                             | `moto-sdk 0.3`                   |

Two more consumers have only indirect dependencies. `src/bin/red` gets `moto-rt` through
`crossterm`. `src/sys/tests/javy-smoke` gets `moto-sdk` through `wasm-smoke-suite`.
`wasmtime-smoke` also uses that suite. Each standalone test has its own lockfile.

Some direct consumers also get the runtime through other dependencies. These include
`crossterm` in rmux and rush, `mio` and `tokio` in httpd-axum and russhd, and
`gix-fs` and `gix-index` in Lorry.

## Out-of-tree consumers

### Linux and native toolchains

Both [1.101.0 archives](toolchain.md) ship the Motor OS target's Rust standard library
and mlibc's C ABI shim. Rust's `library/Cargo.lock` selects the runtime for `std`.
Rust's root `Cargo.lock` selects it separately for `rustc_driver_impl` through `ctrlc`
when building native compiler tools. The shim has its own `Cargo.lock` in mlibc.

The table covers the `moturus` branches in the [toolchain recipe][recipe] and their
dependencies as of 2027-01-01. The compiler, shim and native program lockfiles select
`moto-rt 0.17.10` and, where needed, `moto-sys 0.5.0` from crates.io. The external
toolchain projects have no SDK dependency. The native archive also includes Lorry,
packager, mdbg and the Linux imager from this repository, which follow the in-tree
rules above.

| Repository     | Direct consumers                              | `moto-rt` | `moto-sys` |
| -------------- | --------------------------------------------- | --------- | ---------- |
| `rust`         | `std` (`rustc-dep-of-std` feature)            | 0.17      | -          |
| `rust-ctrlc`   | `ctrlc`                                       | 0.17      | -          |
| `mlibc`        | `sysdeps/motor/moto-rt-cabi` (`libc` feature) | 0.17.9    | 0.5        |
| `ripgrep`      | `ignore`                                      | 0.17      | -          |
| `motor-os-tar` | `motor-os-tar` (`tar` and `zstd`)             | 0.17.9    | -          |
| `gix`          | `motor-gix`                                   | 0.17.6    | -          |
| `gitoxide`     | `gix-fs`, `gix-index`, `gix-worktree-state`   | 0.17.6    | -          |
| `jj`           | `jj-cli`                                      | -         | 0.5        |
| `jj`           | `jj-local-util`, `is_executable`, `tempfile`  | 0.17.6    | -          |
| `javy`         | `javy-motor-engine` (Javy and Wasmi)          | 0.17      | 0.5        |
| `javy`         | `motor-javy-cxx-tls`                          | 0.17      | -          |
| `wasmtime`     | `wasmtime-cli`                                | 0.17      | 0.5        |
| `wasmtime`     | `wasmtime`, `motor-compiler-policy-tests`     | -         | 0.5        |
| `wasmtime`     | `wasmtime-wasi`                               | 0.17      | -          |
| `crossterm`    | `crossterm`                                   | 0.17      | -          |
| `mio`          | `mio`                                         | 0.17      | -          |
| `parking_lot`  | `parking_lot_core`                            | 0.17      | -          |
| `tokio`        | `tokio`                                       | 0.17      | -          |

- Helix (`hx`) gets the runtime through `crossterm`, `mio`, `parking_lot_core` and
  `tokio`. The jj lockfile also includes these four, `ctrlc`, `motor-gix` and the
  gitoxide crates. Its `is_executable` and `tempfile` are vendored in the jj fork.
- Wasmtime uses forks of `mio` and `tokio` that patch `moto-rt` to a local path when
  built standalone. Wasmtime's workspace resolves both to the registry runtime.
  Its `motor-tests` workspace locks `motor-compiler-policy-tests` separately.
- `rlc`, `sed` and the jobserver fork have no Cargo dependency on these crates.
  The Linux build of `motor-zstd` skips the Motor OS dependency of `motor-os-tar`.

### Gears

[Gears at 7c56fd5][gears] is a standalone application. It requires `moto-rt 0.17.6`,
`moto-sys 0.3.0` and `moto-sdk 0.2.0` from crates.io. Its lockfile selects
`moto-rt 0.17.9` (also used by `ctrlc` and `crossterm`). It locks two versions of
`moto-sys`, 0.3.0 directly and 0.4.0 through `moto-sdk 0.2.0`.

[recipe]: https://github.com/moturus/motor-os-toolchain/blob/6f59a8f/versions.sh
[gears]: https://github.com/moturus/gears/tree/7c56fd56379869e68c1c46083cbd7eac2bc10557

## Versions and publishing

Publish in dependency order from a pushed commit. From `src/sys`, run
`cargo publish --locked --target x86_64-unknown-motor -p <crate>` for each crate.

1. `moto-rt 0.17.11` rounds positive sub-millisecond socket linger times up to 1 ms.
2. [`moto-sys 0.5.1`](../src/sys/lib/moto-sys/README.md) requires that runtime and adds
   `caps::can_spawn`, the capability check shared by the kernel and `sys-io`.
3. [`moto-sdk 0.4.0`](../src/sys/lib/moto-sdk/README.md) requires both new versions.
   See the SDK migration notes for fallible block cache operations and the matching
   `sys-io` protocols for networking and file locks.

Once published, change SDK consumers from `"0.3"` to `"0.4"` and refresh each affected
lockfile, including the smoke tests. Toolchain and application lockfiles in other
repositories need separate updates.
