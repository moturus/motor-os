# Testing Motor OS

Four runners in `src/tests/` cover the repository:

- `full-test.sh` is the main gate. It builds the images, fetches the sources
  that tests of the native toolchain's programs need into `external-sources/`
  and builds their inputs, runs host checks and native tests on Linux, installs
  the toolchain into a disposable copy of the standard image, runs the
  host/guest cross checks, then runs the native tests inside Motor OS as
  Interactive (`0x3ec`) and None (`0x3a4`).
- `core-test.sh` is a fast gate for core OS changes (`src/sys`, plus
  `src/bin/packager --no-default-features --lib` and the System-console
  `wg-self-test system` check) and times each step. It uses no external
  sources.
- `full-native-test.sh` runs the native tests on the machine it runs on:
  `cargo test` and `lorry test` on Linux, `lorry test` on Motor OS. On Motor
  OS, `systest`, `mio-test`, and `tokio-tests` run with `lorry run` instead:
  they are test programs, not test harnesses.
- `cross-test.sh` runs the host/guest checks against an image that already has
  the toolchain installed.

Two other scripts live in `src/tests/`: `jj-workflow.sh` is a sourced helper
used by `full-test.sh` to verify the native `jj` workflow, and `stress-soak.sh`
is a separate repository soak script that is not part of the gate.

## `full-test.sh`

```sh
src/tests/full-test.sh [--release | --all-debug] [--full] \
  [--vmm chv|qemu|fc] [--cpus N] [--memory MIB]
```

| Option                | Default             | Effect                                          |
| --------------------- | ------------------- | ----------------------------------------------- |
| (none)                |                     | Release image; native tests run in debug        |
| `--release`           | off                 | Native tests in release; adds QuickJS Test262   |
| `--all-debug`         | off                 | Manual only; debug image and debug tests/checks |
| `--full`              | off                 | Adds the optional native Helix build            |
| `--vmm chv\|qemu\|fc` | `chv`               | VMM for the gate's VMs (see VMM skips below)    |
| `--cpus N`            | `$MOTO_SMP`, else 4 | vCPUs per VM                                    |
| `--memory MIB`        | `$MOTO_MEMORY_MIB`  | MiB per VM (default 8192 debug / 4096 release)  |

`--vmm`, `--cpus`, and `--memory` accept either `--option value` or
`--option=value`. A repeated option is an error. `--all-debug` cannot be
combined with `--release`.

- Default (no profile flag) builds and boots the release image and runs native
  tests in debug (`cargo test`, `lorry test`). `--release` runs native tests in
  release (`cargo test --release`, `lorry test --release`) and adds the
  QuickJS Test262 run, which is release-only.
- Without `--release`, the gate also builds the debug base image and boots it
  once: a debug kernel and a debug `sys-io` run their self-tests at boot (see
  `--all-debug` below), and the gate fails unless `sys-io` logged its passing
  summary.
- Under `--vmm qemu`, `cross-test.sh` skips System-console checks
  (`cross_system_console`), victimless System OOM abort (`cross_oom_abort`),
  System read-only root and bare-root checks (`cross_block_mounts`), and the
  System Wasm role matrix (`cross_wasm`).
- Under `--vmm fc`, `full-test.sh` skips building `toolchain-archive`,
  toolchain installation, `full_package_checks`, native guest tests, and the
  cross checks that need development tools (`test_guest_identity` Lorry/Cargo
  comparison, `check_installed_tools`, `cross_gix`, and `cross_wasm`). Both
  `full-test.sh` and `cross-test.sh` still build `raw.img` for every VMM so
  `cross_boot_options` can exercise Firecracker when installed.
- Every skip is named in the output. Boot-option checks run on every available
  VMM regardless of `--vmm`.

Both standard modes use the release image because guest file operations,
including toolchain installation, take about ten times longer on a debug image.
The debug test profile defaults to 8 GiB (8192 MiB) so Lorry can compile its
binary and test harness together inside the guest; `--release` defaults to
4 GiB (4096 MiB).

```sh
src/tests/full-test.sh
src/tests/full-test.sh --release
```

The toolchain archive is always a release build, whatever the options. Before
building, the gate checks the installed `rustc`, Clang, and LLD build
identities against those recorded in the native release's Lorry executable, and
compares the Motor target's Rust libraries and C startup object (`crt1.o`) byte
for byte. The reference archive comes from `$MOTORH` (the checkout's parent
directory by default) and is named after the version reported by the selected
compiler. On a mismatch, install the Linux-host toolchain from the same release
build. For toolchains `>= x86_64-unknown-motor-1.99.1-6`, `full-test.sh` also
runs `${MOTOR_TOOLCHAIN_SOURCE:-$ROOT_DIR/../motor-os-toolchain}/test-linux-portability.sh`
against the installed sysroot before building, which requires a
`motor-os-toolchain` checkout alongside the repository or pointed to by
`MOTOR_TOOLCHAIN_SOURCE`.

### `--all-debug`

`--all-debug` is the gate as it was before the image became release-only: it
exercises debug builds of the kernel, `sys-io`, `rt.vdso`, and the image's
tools, including their `debug_assertions` and integer overflow checks. Use it
by hand when a change needs those checks. Automated and CI runs must not use
it.

A debug `sys-io` runs its isolated unit tests at every boot
(`src/sys/sys-io/src/self_test.rs`). It logs
`sys-io self-test: N run, 0 failed` to the kernel log, and stops the VM if a
test fails. The tests take about 0.1 s on `sys-io`'s main thread, which
otherwise only waits, so the services start meanwhile. Some tests drive error
paths, so the kernel log of a debug boot has warnings and errors between the
start line and that summary. The panic that stops the VM names the failed
tests.

The same run includes the tests that need page translations
(`src/sys/sys-io/src/tests/`), the virtio queue fixtures among them:
`SysMem::virt_to_phys` needs `CAP_SYS` or `CAP_IO_MANAGER`, which plain
`systest` does not have. One of them, the physical placement budget, holds
only on a quiet system and runs first, before `sys-io` starts its runtime
(about 15 ms). It logs the block count it found, which reaches the serial
console only: the kernel log file opens later. `full-test.sh` and
`core-test.sh` otherwise boot the release image, so each builds the debug
base image and boots it once for these tests, unless it is run with
`--release`.

On a disposable writable debug image, the System console runs
`systest live-filesystem-tests`. It checks queued executable mutations and
overlapping pager fills, including mapping retirement, on both `motor-fs` at
`/` and `memfs` at `/none/tmp`. The request requires System and `CAP_FS_WRITE`.
The read-only boot fixture separately uses a 16 KiB `/none/tmp`, smaller than
the pager test file.

It is slower. With 4 vCPUs and 4 GiB, the toolchain installation check takes
about 13 minutes on the debug image and the upload of the native test inputs
about 7; on the release image they take 67 and 33 seconds. One pass of the
native tests in the guest takes 3 hours 47 minutes there, with 8 vCPUs. It has
also not passed yet: see "`full-test.sh --all-debug` has not passed" in
[plans/future-work.md](plans/future-work.md).

## `core-test.sh`

```sh
src/tests/core-test.sh [--release]
```

It uses the release image and Cloud Hypervisor, like the default
`full-test.sh`. `--release` runs the native tests in release. The gate:

- runs the host toolchain identity check (`full_check_toolchain`) before
  building;
- runs `cargo test` on Linux for the `src/sys` crates plus
  `src/bin/packager --no-default-features --lib` (no Lorry on Linux);
- boots the base image, and installs the toolchain into a copy of the standard
  image (no installer checks);
- without `--release`, also builds the debug base image and boots it once, as
  `full-test.sh` does;
- runs the fresh-boot checks, then the whole `systest` sequence, then
  `mio-test` and `tokio-tests`, all as Interactive (`mio-test` and
  `tokio-tests` are built on the host in the native-test profile);
- runs `lorry test` inside Motor OS for the `src/sys` crates plus
  `src/bin/packager --no-default-features --lib`, as Interactive only (the
  netstack tests run there in a debug run only: their release build takes 3.5
  minutes in the guest, and Linux runs them in both profiles);
- runs the System console checks (including `wg-self-test system`) and System
  OOM abort checks.

It leaves out the rest of `src/bin`, the toolchain and wasm tests, the
host/guest WireGuard tunnel integration suite, the other cross checks, and the
remaining host checks. `full-test.sh` still runs everything. At the end it
prints the time of each step and of each crate.

## `full-native-test.sh`

```sh
src/tests/full-native-test.sh [--release] [--full | --core] [--list]
```

| Option      | Effect                                                                      |
| ----------- | --------------------------------------------------------------------------- |
| `--release` | Runs the tests with `--release`                                             |
| `--full`    | Adds the optional native Helix build                                        |
| `--core`    | Runs only the crates `core-test.sh` needs, and only `cargo test` on Linux   |
| `--list`    | Prints the crates and arguments it would test, without running anything     |

`full-test.sh` runs it on Linux and inside Motor OS with the profile selected
above. When invoking it directly on a debug image, set
`MOTOR_TEST_IMAGE_PROFILE=debug` so the exact Wasm stderr checks recognize the
debug runtime's file-client and process-spawn records.

## `cross-test.sh`

```sh
src/tests/cross-test.sh [--release] --image IMAGE \
  [--vmm chv|qemu|fc] [--cpus N] [--memory MIB]
src/tests/cross-test.sh --benchmark physical|plain|wireguard \
  [--vmm chv|qemu|fc] [--cpus N] [--memory MIB] [--image IMAGE]
```

| Option                | Default             | Effect                                         |
| --------------------- | ------------------- | ---------------------------------------------- |
| `--release`           | off                 | Builds and uses release artifacts (not debug)  |
| `--image IMAGE`       |                     | Standard image with toolchain (see below)      |
| `--vmm chv\|qemu\|fc` | `chv`               | VMM for the VMs                                |
| `--cpus N`            | `$MOTO_SMP`, else 4 | vCPUs per VM                                   |
| `--memory MIB`        | `$MOTO_MEMORY_MIB`  | Memory per VM in MiB (default 1024)            |
| `--benchmark KIND`    |                     | `physical`, `plain`, or `wireguard` benchmark  |

`--image` is required except with `--vmm fc` or `--benchmark`. `--benchmark`
runs the selected network benchmark instead of the cross checks and implies
`--release`.

`cross-test.sh` also runs `cross_boot_options` on every available VMM (`qemu`,
`chv`, `fc`), checking the standard image's console capabilities and
`--no-network` boot options. Guest tests verify `SysRay::OP_QUERY_CMDLINE`
bytes and System-only access control, debug boots run the kernel command-line
reader self-tests, `sys-init`'s parser has host unit tests, and `full-test.sh`
host checks verify launcher argument construction and QEMU's refusal of
`--system-tty`. See [tools.md](tools.md#vsock-test-prerequisites) for vsock
backend prerequisites and test order.
