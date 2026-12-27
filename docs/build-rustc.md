# Rust toolchains for Motor OS

The Linux-host Motor OS toolchain and the native Motor OS rustc are built from one
Rust revision by [motor-os-toolchain](https://github.com/moturus/motor-os-toolchain).
This document describes their identity, layout, and link model.

## One Rust source revision

The toolchain repository's `versions.sh` names the Motor OS Rust branch, and the
build takes its head, whose gitlinks select Cargo and Motor OS LLVM. `rustc -vV`
and `cargo -Vv` report the commits they were built from; do not infer them from
a branch name or copy a historical revision from documentation.

The fork uses Rust's `dev` channel. Its compiler description is the toolchain's
name, `x86_64-unknown-motor-1.101.0`, and its Cargo reports `1.101.0-dev` plus
the exact Cargo commit. Rust's downloaded Stage 0 compiler is only a bootstrap
input selected by that Rust revision's `src/stage0`; repository commands never
select Stage 0 or an independent nightly/stable Cargo.

## Linux-host toolchain

The Linux-host toolchain is installed from its archive into a directory that
rustup links under both `x86_64-unknown-motor-1.101.0` and
`x86_64-unknown-motor` (the name in `rust-toolchain.toml`; see
[toolchain.md](toolchain.md)). It contains:

- Linux-host rustc and rustdoc;
- Cargo from the Rust revision's Cargo gitlink;
- host and `x86_64-unknown-motor` standard libraries;
- Clippy and `cargo-clippy`;
- Linux-host rust-analyzer and its matching proc-macro server;
- rustfmt and `cargo-fmt`;
- `rust-src` for `-Zbuild-std` builds (boot stages, kernel, and VDSO) and host
  rust-analyzer standard-library navigation.

It also carries Clang, LLD, the LLVM tools, and the C/C++ cross sysroot. The
toolchain build validates component paths, full `rustc -vV` and `cargo -Vv`
identities, the reported sysroot, and both target compile probes before it
packages the toolchain.

The root `rust-toolchain.toml` selects the toolchain by name. Consequently,
repository work uses bare commands:

```sh
rustc -vV
cargo -Vv
cargo fmt --manifest-path src/sys/Cargo.toml --all --check
make clippy
```

Do not use the removed `+dev-x86_64-unknown-motor` selector or borrow Cargo,
rustfmt, or Clippy from an ambient channel.

## Using host rust-analyzer

The installed rust-analyzer runs on Linux and analyzes both Linux-host and
ordinary Motor OS userspace projects. It is distinct from the native server
packaged in the toolchain archive. From the repository, obtain the exact name and
server path with:

```sh
rustup show active-toolchain
rustup which rust-analyzer
```

Configure the editor's language-server command as `rustup run
<exact-active-name> rust-analyzer`, with the Cargo project as its working
directory. This prevents an editor-bundled server or an ambient Rust channel
from replacing the server selected by `rust-toolchain.toml`.

For a trusted Motor OS userspace Cargo project, pass these rust-analyzer LSP
initialization options:

```json
{
  "cargo": {
    "target": "x86_64-unknown-motor",
    "targetDir": true,
    "sysroot": "discover",
    "buildScripts": { "enable": true }
  },
  "check": {
    "targets": ["x86_64-unknown-motor"]
  },
  "procMacro": { "enable": true }
}
```

For a Linux-host project, leave `cargo.target` and `check.targets` unset.
Use a separate rust-analyzer process, normally a separate editor workspace or
window, for each target context. The pinned server does not apply a per-root
`cargo.target` from `rust-analyzer.toml` while loading multiple Cargo graphs,
so one process cannot accurately combine Motor OS and Linux projects. Opening
the repository root as one homogeneous workspace is also unsupported: the
kernel and loader use custom JSON targets outside this integration's scope.

Enabling build scripts and procedural macros executes project code on the
Linux host. Keep them enabled only for this trusted checkout or another
trusted project; disable both options when inspecting untrusted code.

The matching Linux proc-macro server is discovered under the selected
prefix's `libexec`; no `procMacro.server` override is needed. Keep the server,
proc-macro server, and `rust-src` from the same immutable toolchain.

The host also accepts an inline Project JSON object in `linkedProjects`.
Supply absolute normalized `sysroot`, `sysroot_src`, and crate `root_module`
paths, plus each crate's edition, target, cfgs, environment, source roots,
and dependency indices/names. A Motor OS object still needs
`cargo.target = "x86_64-unknown-motor"` in initialization options so sysroot
loading selects the same platform. This seam is tested without build scripts
or procedural macros; the native server uses Lorry metadata instead.

Custom JSON targets remain unsupported because the pinned analyzer's rustc
cfg and target-data queries cannot pass their required unstable flags. A
project can appear loaded with an empty cfg set. Substituting the userspace
Motor OS target or hard-coding `cargo.cfgs` does not correctly describe kernel
or loader code.

The offline host gate covers Motor OS Cargo, Linux Cargo, and inline Motor OS
Project JSON, with wrong-target sentinels, std navigation, and a 60-second
deadline per case. The Motor OS Cargo case also checks local proc-macro
expansion. Run the Cargo harness in `src/sys/tests/rust-analyzer` after host
LSP changes; it runs through the corresponding full-test profile.
The harness sets `CARGO_NET_OFFLINE=true` for Cargo children and retains
bounded protocol and stderr evidence.

## Native Motor OS rust-analyzer

The toolchain archive installs `/user/lib/rust/bin/rust-analyzer` and matching
sources below `/user/lib/rust/lib/rustlib/src/rust/library` on the standard
image. The native server uses `/user/bin/dev/lorry`, not
Cargo; it does not replace the Linux-host component above.

Launch the binary directly over stdio, with an absolute project working
directory and this environment:

```text
CARGO=/user/bin/dev/lorry
PATH=/user/bin:/user/bin/dev
RUSTFMT=/user/lib/rust/bin/rustfmt
```

An editor that owns a session terminal must additionally pass
`MOTURUS_STDIO_NO_TERMINAL=true` when spawning its background server so the
editor retains keyboard and Ctrl+C ownership. This launch instruction is
consumed by Motor OS before rust-analyzer starts.

Analysis cancellation requires Rust unwinding. The selected toolchain supplies
the pure Rust unwinder in the standard Motor OS sysroot, and the analyzer builds
directly against the installed std; see
[the current runtime contract](toolchain.md#6-rust-runtime-and-native-formatting).

For an admitted, trusted Lorry package, use:

```json
{
  "cargo": {
    "target": "x86_64-unknown-motor",
    "targetDir": true,
    "sysroot": "/user/lib/rust",
    "buildScripts": { "enable": true, "useRustcWrapper": false }
  },
  "check": { "targets": ["x86_64-unknown-motor"] },
  "procMacro": { "enable": false },
  "files": { "watcher": "client" }
}
```

Setting `cargo.sysroot` directly to `"/user/lib/rust"` (as Helix's shipped
configuration does) avoids an extra `rustc` launch per workspace load;
`"discover"` also works. Helix additionally sets
`cargo.buildScripts.overrideCommand` using `lorry check --compile-time-deps`
(see [helix.md](helix.md#native-rust-integration)). The client must report
document saves and relevant filesystem changes. Multiple packages use absolute
manifest paths in `linkedProjects`; they share the Motor OS target context.
Native procedural-macro expansion in the analyzer is disabled; Lorry's existing
compiler-side proc-macro support is separate. Build scripts and checks run with
the invoking user's existing authority. Opening a project is not a sandbox
boundary, and `lorry vendor` remains an explicit developer action.

Before dependency preparation, the analyzer can use Lorry's read-only
`metadata --no-deps` fallback for packages and explicit workspaces. This
enables definitions within a crate and its modules, including in a fresh
Motor OS checkout. Full metadata failures remain visible; dependency
navigation, resolved features, generated sources, and compiler checks still
require a supported, prepared Lorry package.

Lorry's [inspect and check commands](../src/bin/lorry/README.md#inspect-and-check)
define the Cargo-compatible boundary, including `metadata`, JSON `check`
output, named targets, and `tree`. The analyzer also uses the supported
`locate-project` and read-only `rustc --print` queries. Resolved metadata
describes the whole workspace, even through a member manifest; input
manifests remain immutable. Client notifications of manifest or lock changes trigger metadata
reloads, and build-script input changes trigger a new build-script pass. Run/test/debug
runnables remain upstream Cargo command templates outside native acceptance.

### Native server build

The server is built from the selected Rust tree's standalone analyzer
workspace without `in-rust-tree`, against installed Motor OS std. Its recipe
in the toolchain build uses `opt-level=s` and
`motor-clang` with `-C link-self-contained=no -C default-linker-libraries=yes`.
mlibc startup executes the inventory registrations in `.init_array`.
Using the bootstrap `motor-rust-cc` wrapper with those default-library flags
would duplicate the startup object.

Motor OS fork changes disable implicit analyzer user-configuration lookup
(`dirs` is compiled only off Motor OS), stitch the matching `rust-src` directly
without a sysroot Cargo query, and stream child stdout/stderr through two
reader threads with a bounded chunk queue. Project metadata still uses
Lorry. File URI support and constructor registration use the URL and
inventory patches in the toolchain repository's `patches/`, applied to
checksum-verified crates.io archives; the analyzer builds locked and
offline.

The staged analyzer retains its `.comment` compiler identity. Packaged
`rust-src` comes from the selected installed prefix, with executable bits
cleared only on the staged copy. Native procedural expansion cannot use
Lorry's static proc-macro helper protocol: the analyzer expects a
compiler-private server and dynamic libraries. No such server is packaged,
though rustc may run an admitted static helper during a Lorry check.

### Native acceptance

Native acceptance runs through `src/tests/full-native-test.sh`, reached by
`src/tests/full-test.sh` on a standard image with the toolchain installed.
The full gate defaults to 8 GiB for debug tests and 4 GiB for release tests.
Override guest memory with `--memory` or `MOTO_MEMORY_MIB`.
Lorry's analyzer harness exercises project loading, build-script
results, semantic requests, saved diagnostics and clearing, multiple roots,
and shutdown. String hover exercises MIR evaluation and is sensitive to the
[allocator's](frusa.md) performance; it is included in the native gate.

The resource and size checks retain these limits for the two-project native
fixture on four vCPUs and 8 GiB of RAM:

| Measurement                                             | Upper limit |
| ------------------------------------------------------- | ----------: |
| Complete native case                                    |  90 seconds |
| Analyzer sampled virtual memory                         |       2 GiB |
| Descendant Lorry check sampled virtual memory / threads | 64 MiB / 16 |
| Whole-VM sampled physical memory                        |       3 GiB |
| Stripped analyzer                                       |      32 MiB |
| `rust-src` regular-file bytes                           |      80 MiB |
| Fresh image growth attributable to the analyzer overlay |     128 MiB |

These are fixture regression limits, not production capacity guarantees.
The sampler targets 100 ms intervals and records observed gaps and missing
measurements. Virtual memory is not RSS, sampled maxima are not exact peaks,
and sampled descendants are not an exhaustive execution audit. Phase timings
remain measurements. A limit failure requires diagnosis rather than retries,
worker caps, or automatic threshold increases.

### Native Helix

Install the toolchain archive on the standard image and boot with
`MOTO_MEMORY_MIB=8192 vm_images/release/run-chv.sh`. In Motor OS, `hx` uses the
installed native server configuration automatically. Create a project:

```sh
cd /none/dev
lorry new hello
cd hello
hx src/main.rs
```

Wait for initial source loading and indexing before semantic navigation.
Native rustfmt provides `:format` and format-on-save. The
[Helix guide](helix.md) covers commands, project configuration, port
limitations, save recovery, and regression coverage.

## Native Motor OS rustc

After LLVM, mlibc, compiler-rt, and libc++ are built into the cross sysroot,
a second `x.py` invocation of the toolchain build builds rustc for
`x86_64-unknown-motor` from the same Rust and LLVM trees, together with
rustfmt and Clippy.

The toolchain archive installs these native Rust files:

```text
/user/lib/rust/bin/rustc
/user/lib/rust/bin/rustfmt
/user/lib/rust/bin/clippy-driver
/user/lib/rust/bin/rust-analyzer
/user/lib/rust/lib/rustlib/x86_64-unknown-motor/lib/*.rlib
/user/lib/rust/lib/rustlib/src/rust/library/
/user/bin/dev/rustc          PATH launcher
/user/bin/dev/rustfmt        PATH launcher
/user/bin/dev/clippy-driver  PATH launcher
/user/bin/dev/rust-analyzer  PATH launcher
/user/bin/dev/cc             native linker driver supplied by the C toolchain
```

Use the launcher for formatting from the native shell; it supplies rustfmt's
writable temporary directory:

```sh
/user/bin/dev/rustfmt --version
/user/bin/dev/rustfmt src/main.rs
/user/bin/dev/rustfmt --check src/main.rs
```

rustfmt discovers `rustfmt.toml` from the source path and its ancestors. A
syntax error produces a diagnostic and does not replace the source file.

The native Clippy driver is built by the same bootstrap invocation as rustc.
The toolchain build validates its compiler identity and native ELF
properties. `lorry clippy` checks that `clippy-driver --rustc -vV` matches the
selected rustc, and binds cached member units to the driver's contents.
Run `lorry clippy` in an admitted package to get human diagnostics, or add
`--message-format=json` for Cargo-compatible messages.

Inside a Motor OS VM with the native toolchain installed:

```sh
/user/bin/dev/rustc --version
/user/bin/dev/rustc /none/dev/hello-world/hello.rs -o /user/tmp/hello
/user/tmp/hello
```

Pure Rust links remain independent of mlibc. The target passes
`-nostartfiles -nodefaultlibs`; Rust std's weak `motor_start` supplies the
entry point. A Rust program that intentionally links C opts into the C runtime:

```sh
/user/bin/dev/rustc \
  -C link-self-contained=no \
  -C default-linker-libraries=yes \
  foo.rs -o foo
```

Rust code that uses C++ also passes `-C link-arg=-lc++`. In that link mode,
mlibc's strong entry point and runtime win over Rust std's weak fallbacks.

### Panic strategy and unwinding

The selected Motor OS target defaults ordinary Rust applications to
`panic=unwind`. A program can catch a panic and continue:

```rust
let result = std::panic::catch_unwind(|| panic!("example"));
assert!(result.is_err());
```

Use an explicit Cargo profile for binaries that must terminate immediately or
minimize their runtime footprint:

```toml
[profile.dev]
panic = "abort"

[profile.release]
panic = "abort"
```

For a direct native rustc invocation, pass `-C panic=abort` to opt out:

```sh
/user/bin/dev/rustc -C panic=abort app.rs -o app
```

Motor OS system binaries declare abort profiles explicitly; the kernel, boot
code, VDSO, and the `moto-rt` C ABI shim remain abort-only. Rust std registers
the unwind metadata finder during `std::rt::init` (and via an early
`.init_array` constructor in mlibc-linked binaries); see the
[toolchain runtime contract](toolchain.md#6-rust-runtime-and-native-formatting)
for the single unwind provider, static-library caveat, and required ELF layout.

## Compiler dependency identities

The Rust fork keeps Motor OS-only patches in the main compiler workspace while
allowing independently vendored workspaces to resolve their own crates.io
packages (exact pinned commits live in the fork's lockfiles):

- `stacker` uses `moturus/stacker` for Motor OS's allocation-based stack guard.
- `libloading` (`moturus/rust_libloading`) and `libc` (`moturus/libc`) use
  `+motor.1` version suffixes in the main Rust workspace so Cargo's vendored
  workspace and Rust's library workspace independently keep their crates.io
  `libloading` and `libc` packages without redirection.
- `rustfmt` needs no patched dependency: behind `cfg(target_os = "motor")`, the
  fork resolves `/user` and `/user/cfg` directly and compiles `dirs` only off
  Motor OS.
- `rustc_llvm` pins `cc` to `=1.4.3`.
- Rust std accepts `moto-rt = "0.17"`. Both Rust lockfiles select the
  published `moto-rt 0.17.10` from crates.io.

These selections are lockfile inputs and normal builds do not refresh them.

## Building and validation

The toolchain repository builds these compilers; its README describes builds
of local Rust and LLVM changes. Run the full repository tests after moving to
another toolchain:

```sh
src/tests/full-test.sh
src/tests/full-test.sh --release
```

Both forks use the branch `motor-os-toolchain-1.101.0`. The Rust fork
starts at the upstream `1.101.0` tag. The LLVM fork starts at the LLVM
23.1.8 revision selected by that tag. A release pins the patched LLVM
commit in `src/llvm-project`. For a local rebase, use the
[working tree overrides](toolchain.md) until that commit exists.
