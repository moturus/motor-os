# Motor OS

**A fast, capability-based microkernel OS written from scratch in Rust — built exclusively for KVM
virtual machines.**

Motor OS targets cloud and edge VM workloads (web serving, serverless, sandboxes) without the
bare-metal legacy, C ABI, or `root` attack surface of a general-purpose OS. It runs on x86-64 under
**QEMU**, **Cloud Hypervisor**, and **Firecracker**, boots in **tens of milliseconds**, and
**self-hosts** with native Rust, Clang/LLVM, Helix, and WebAssembly.

> Full documentation and live site (served from Motor OS VMs):
> **[motor-os.org](https://motor-os.org)**

![Motor OS running rmux with Helix, rust-analyzer, Gears, and Jujutsu](docs/native-gears.png)

*Self-hosting inside a Motor OS VM with `rmux`: Helix with live `rust-analyzer` (left), the
[Gears](https://github.com/moturus/gears) coding agent running natively on Motor OS (top right),
and Jujutsu (`jj`) history (bottom right).*

## At a glance

| Area             | Summary                                                                     |
| ---------------- | --------------------------------------------------------------------------- |
| **Kernel**       | ~18k LoC `no_std` Rust, **4 syscalls**, preemptive userspace, 64 vCPUs, OOM |
| **Boot**         | ~15 ms Firecracker, ~35 ms Cloud Hypervisor (PVH), ~110 ms QEMU (MBR)       |
| **Security**     | Immutable `u64` capabilities, 3 roles, no `root`, no `fork`, static ELF     |
| **Storage**      | Userspace VirtIO (`sys-io`), journaling Motor FS, locks, multiple mounts    |
| **Networking**   | `moto-netstack` (IPv4/IPv6, ~10 Gbps), WireGuard, vsock, DNS, TLS, SSH/SFTP |
| **Runtimes**     | Rust (Tier-3; Tokio, `mio`, `axum`, `rustls`), C/C++ (Clang + `mlibc`)      |
| **Wasm & JS**    | Wasmtime (WASI p2/p3), Javy, Wasmi, QuickJS-NG, Lua                         |
| **Userland**     | `rush`, `rmux`, `red`, `kibim`, `httpd-axum`, `rg`, `tar`/`zstd`, `curl`    |
| **Self-hosting** | `rustc`, `rust-analyzer`, `rustfmt`, Clang, `lorry`, Helix, `gix`, `jj`     |

## Why Motor OS?

Running Linux inside a Linux-hosted VM duplicates block caches, page walks, and bare-metal
abstractions while inheriting decades of POSIX complexity. Motor OS strips the guest down to what a
VM actually needs:

* **VirtIO-only microkernel.** The kernel manages memory, threads, capabilities, and IPC, and never
  blocks. Drivers, Motor FS, and the TCP/IP stack live in one userspace process (`sys-io`); if it
  dies, the VM halts cleanly with a log instead of limping on.
* **Rust all the way down.** A per-process `rt.vdso` + `moto-rt` exposes a versioned Rust system
  interface—no C ABI at the OS boundary and no dynamic linking.
* **Capabilities, not `root`.** No users, no `fork`, no signals, no PTYs. Processes carry an
  immutable capability mask (`CAP_NET`, `CAP_FS_WRITE`, `CAP_VSOCK`, …) and a role (`System`,
  `Interactive`, `None`) that govern filesystem access and can only be narrowed for children.
* **Declarative & auditable.** Images are assembled declaratively with `imager` and updated via
  signed packages (`packager` / `installer`). Native Rust builds use **Lorry**—Cargo-compatible
  (`Cargo.toml`/`Cargo.lock`, byte-identical binaries), but strictly offline with explicit approval
  for every dependency, build script, and proc-macro.

## Try it & explore

Boot a prebuilt Motor OS VM on x86-64 Linux in under a minute, or build from source:

* **[Quick start: download & run in QEMU](docs/quick-start.md)** — shortest path to a running VM
  (with optional in-VM toolchain installation)
* **[Build from source](docs/build.md)** — download the Linux cross toolchain and build images
* **[Full build & test guide](docs/build-motor-os.md)** — from-source toolchain, build layout,
  Wasm tools, test suites
* **[Toolchain](docs/toolchain.md)** · **[VM scripts & tools](docs/tools.md)** ·
  **[Recipes](docs/recipes/index.md)**
* **Deep dives:** [capabilities](docs/caps.md) · [filesystem permissions](docs/fs-permissions.md)
  · [networking](docs/networking.md) · [WireGuard](docs/wireguard.md) · [vsock](docs/vsock.md) ·
  [WebAssembly](docs/wasm.md) · [packaging](docs/packaging.md) · [imager](docs/imager.md)

## Status & license

Motor OS is **beta quality** (started 2021; hardened in 2026 through months of systematic
AI-assisted review, especially networking, which is considered production-ready within its supported
feature set). Exercised daily by the full test suite, soak runs, and
[motor-os.org](https://motor-os.org). No independent security audit yet.

Dual-licensed under [MIT](LICENSE-MIT) and [Apache-2.0](LICENSE-APACHE).
