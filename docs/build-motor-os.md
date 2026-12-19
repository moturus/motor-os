# Building Motor OS

Motor OS is cross-compiled on Linux. `src/build-motor-os.sh` is the single
supported entry point for building all release images with the Motor OS
toolchain that `rust-toolchain.toml` selects, and has been tested on Ubuntu
24.04 and 26.04. The scripts it and the Makefile use are in
`src/build-scripts/`.

The toolchain itself is built and released as two archives by
[motor-os-toolchain](https://github.com/moturus/motor-os-toolchain);
[toolchain.md](toolchain.md) describes how this repository installs, selects,
and changes it. `rust-toolchain.toml` names the toolchain by its target alone,
`x86_64-unknown-motor`, with no version: rustup resolves it to the Motor
toolchain that was installed last. A release is named by its version, such as
`x86_64-unknown-motor-1.100.1-2`: upstream Rust 1.100.1 with the Motor OS
patches. Its compilers use Rust's `dev` channel, so rustc and Cargo report
`1.100.1-dev`, followed by the release name.

To boot a prebuilt VM image directly, see [quick-start.md](quick-start.md); for
a short build guide using a prebuilt toolchain from GitHub, see
[build.md](build.md).

## Installing a prebuilt toolchain and building

This checkout needs the version 2 Motor FS imager in toolchain 1.100.1-2.
If the tag is unavailable, build the archives in `../motor-os-toolchain`
with `./build-toolchain.sh --motor-os ../motor-os --provision --install`.

On Ubuntu 24.04 or 26.04, download both archives and their `.sha256` checksum
files from a matching release on
[motor-os-toolchain releases](https://github.com/moturus/motor-os-toolchain/releases)
into the development root (for example, `motor-dev`), then enter that directory.
GNU tar needs `zstd` on the host to extract `.tar.zst` archives.

Downloaded archives, and those of a local toolchain build without `--install`,
are installed by hand. Install rustup before the host toolchain if it is not
installed yet:

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs |
  sh -s -- -y --default-toolchain none
. "$HOME/.cargo/env"
```

If rustup was installed by `build-toolchain.sh --provision`, load it into your
current shell with `. "$HOME/.cargo/env"`; otherwise ensure it is on `PATH`.
From `motor-dev`, download (or place) both archives and their `.sha256` files
(see [build.md](build.md) for the `curl` download loop), verify them, install
the host toolchain, clone Motor OS, and build:

```sh
TAG=1.100.1-2
BASE="https://github.com/moturus/motor-os-toolchain/releases/download/$TAG"
HOST="motor-toolchain-x86_64-unknown-motor-$TAG-x86_64-linux"
NATIVE="motor-toolchain-x86_64-unknown-motor-$TAG"

for f in "$HOST.tar.zst" "$HOST.tar.zst.sha256" "$NATIVE.tar.zst" "$NATIVE.tar.zst.sha256"; do
  curl -fLO "$BASE/$f"
done
sha256sum -c "$HOST.tar.zst.sha256" "$NATIVE.tar.zst.sha256"

tar -xaf "$HOST.tar.zst"
"$HOST/install.sh"
rm -rf "$HOST"

git clone https://github.com/moturus/motor-os.git
cd motor-os
src/build-motor-os.sh
```

`install.sh` installs the Linux-host toolchain and links it into rustup
([toolchain.md](toolchain.md)). The native archive of the same version,
`motor-toolchain-x86_64-unknown-motor-1.100.1-2.tar.zst`, stays in the
development root, `MOTORH`, which defaults to the parent of the Motor OS
checkout. `src/build-motor-os.sh` asks the installed compiler for its version
and takes the archive of that name.

The archives suffice when the files Motor OS supplies match. Repackaging
changed files and running the full test suite require a `motor-os-toolchain`
checkout beside Motor OS. `MOTOR_TOOLCHAIN_SOURCE` can name another checkout.

Set `MOTORH` before running the script only when the native archive lives
elsewhere:

```sh
export MOTORH=/absolute/path/to/motor-dev
src/build-motor-os.sh
```

The build reads only the native archive from `MOTORH` and writes nothing there.
Everything it builds stays in the checkout, in directories Git ignores: the
build trees and the assembly in `build/`, and the images in `vm_images/`. It
fetches no sources; the full test gate fetches the ones its tests need.

`src/build-motor-os.sh` installs missing host packages and rustup, configures
TAP/KVM prerequisites and the VM host, unpacks the native toolchain, and
creates the base and standard release images plus the native toolchain archive
with this checkout's payloads (`lorry`, `packager`, `mdbg`, the Linux `imager`,
documentation, and configuration defaults). Package installation and VM
networking setup use `sudo`, and every `sudo` command runs in this first step
before anything is built, so the long build that follows never asks for a
password and can be left unattended; external dependencies come from the
network. Set `MOTOR_SKIP_HOST_NETWORK_SETUP=1` only after independently
verifying that the required VM networking is already configured.

## Building the toolchain from source

Instead of downloading a release, you can build and install the toolchain from
source. Its build clones its own Motor OS checkout. On Ubuntu 24.04 or 26.04,
create the development root and clone the toolchain repository inside it:

```sh
sudo apt-get update
sudo apt-get install git zstd
mkdir motor-dev
cd motor-dev
git clone https://github.com/moturus/motor-os-toolchain.git
cd motor-os-toolchain
./build-toolchain.sh --provision --install
cd ..
```

`--provision` installs missing build packages with `sudo` and installs rustup,
without a toolchain. `--install` installs the Linux-host toolchain when the
build is done, which makes it the toolchain that the Motor OS checkout builds
with; without it, the build only writes the archives.

The build fetches the sources selected by the toolchain repository's
`versions.sh` and builds both the Linux-host cross toolchain and the native
Motor OS toolchain. It writes these files into its parent directory,
`motor-dev`, where the commands above leave you:

```text
motor-toolchain-x86_64-unknown-motor-1.100.1-2-x86_64-linux.tar.zst
motor-toolchain-x86_64-unknown-motor-1.100.1-2-x86_64-linux.tar.zst.sha256
motor-toolchain-x86_64-unknown-motor-1.100.1-2.tar.zst
motor-toolchain-x86_64-unknown-motor-1.100.1-2.tar.zst.sha256
```

Each toolchain build starts from scratch, replaces archives of the same name,
and removes its `build/` directory after success. Allow about 30 GB of disk
space during the build (about 50 minutes on 24 cores). `--motor-os PATH` copies
the working tree of an existing Motor OS checkout, including its uncommitted
changes, instead of cloning it; the checkout is only read. See the toolchain
repository's
[build instructions](https://github.com/moturus/motor-os-toolchain#building)
for details.

With a toolchain built using `--install`, the host toolchain is installed
already; clone and build Motor OS from `motor-dev`:

```sh
git clone https://github.com/moturus/motor-os.git
cd motor-os
src/build-motor-os.sh
```

## What comes from the native toolchain

This repository builds what it holds the sources of. Everything else that the
images and the toolchain archive carry comes from the native toolchain archive,
which the toolchain build builds from repositories of their own:

- for the standard image: mlibc's configuration, ripgrep, and tar with zstd;
- the development programs: gix, Jujutsu (`jj`), Helix, rlc, uutils sed, Lua,
  QuickJS-NG, Javy/Wasmi, and Wasmtime.

The build unpacks the archive into the assembly with GNU tar and takes them
from there unchanged. When the toolchain checkout is present, the build checks
that the archive carries each program before replacing the assembly. GNU tar on
Linux and `tar` on Motor OS read each other's archives, and the toolchain
build and the repackaging here write them with GNU tar in the form Motor OS's
`tar` writes.

## External sources of the tests

The tests of those programs run in this repository's full gate, and some need
sources. `src/tests/full-test.sh` fetches them into `external-sources/`,
which Git ignores, through `src/build-scripts/external-test-inputs.sh`. The
Motor OS build, `make`, and `src/tests/core-test.sh` never create or use that
directory, and `make clean` removes it.

- gix, and tar with zstd, follow the branches the toolchain repository names
  in its `versions.sh`, in `external-sources/gix` and
  `external-sources/motor-os-tar`. Their own test suites run on Linux and
  natively on Motor OS, and the gix cross tests build their HTTPS server and
  wire-format helper from the gix sources.
- Wasmtime's fixtures are compiled by a host build of the fork, at the
  revision the native toolchain records in
  `/user/lib/wasmtime/sources.txt`. A clean `external-sources/wasmtime` is
  moved to that revision, and commits that are not on the fork's branch are
  never left behind. This repository declares no Wasmtime or Javy revision.
- QuickJS-NG's Test262 runner is compiled natively against the release and
  the Motor patch that the toolchain repository names in its `versions.sh`
  and `patches/`. The tag is cloned into `external-sources/quickjs-<version>`
  and checked against its commit; the patch goes on a copy. See
  [QuickJS](quickjs.md).
- Helix follows its branch in `external-sources/helix` for the optional
  native build test, with `--full`.
- javy-smoke's inputs need no fork: upstream's Linux Javy, its default
  plugin, and the wasi-sdk for the test plugins are releases, downloaded and
  checked against their digests.

Everything the checkouts depend on is pinned by their lockfiles, which Cargo
fetches; no fork refers to another checkout, and this tree's `src/sys/lib` is
not an input of the external sources. A checkout with edited files, or with
commits that are not in its repository, is left alone and stops the gate.

The gate exports the selected toolchain name as `RUSTUP_TOOLCHAIN`, so external
sources that carry their own selectors use the same Motor OS toolchain. After
fetching, the script checks the lockfiles before compiling. The inventory in
`src/build-scripts/external-sources.sh` covers gix, motor-os-tar, Helix with
`--full`, Wasmtime with its independent `motor-tests` workspace, and the
Motor OS smoke workspaces.

The check uses `cargo update --workspace --locked`: Cargo retains existing
dependency selections wherever valid, prints required changes, and refuses to
modify a stale lockfile. It may fetch registry metadata.
All workspace failures are reported together in `build/external-lockfiles.log`,
along with the selected source commits and working-tree status. A stale
lockfile must be updated and reviewed in its owning repository; validation
never repairs it automatically.

Before offline compilation, the Wasmtime test inputs fetch the fork's complete
locked dependency graph. Target-filtered fetches can miss host dependencies
reached through Motor OS-only dependency edges, even when Motor OS and Linux
are fetched separately. Fetching without a target filter also makes cold-cache
builds independent of packages left over from earlier builds.
Wasmtime's independent `motor-tests` workspace is fetched separately using
its own lockfile before offline compilation.

To validate the checkouts that the last gate left, without fetching or
compiling:

```sh
src/build-scripts/check-external-sources.sh
```

This command uses the same inventory and the Motor OS Cargo, with `--offline`.
Missing checkouts or cached dependency metadata fail validation with their
original diagnostics; they are not reported as version drift.

## Build order and outputs

The workflow performs these stages:

1. Provision host packages, rustup, and VM prerequisites. No global rustup
   default is selected or changed.
2. Export the name in `rust-toolchain.toml` as `RUSTUP_TOOLCHAIN`. It must be
   installed in rustup. Ask its compiler for the version, and check that the
   native archive of that version is in `$MOTORH`.
3. Unpack the native toolchain's overlays into the assembly with GNU tar. The
   archive must carry every program this repository takes from it.
4. Build the base and standard images and run `make toolchain-archive BUILD=release`.
   This target compares the binaries, launchers, and configuration defaults this
   checkout supplies (`lorry`, `packager`, `mdbg`, the Linux `imager`, and
   `img_files/motor-toolchain` excluding HTML docs under `user/lib/www/`). It
   reuses a matching archive or calls the toolchain checkout's packaging helper
   (`lib/toolchain-package.sh`) to update those files. HTML documentation edits
   reuse the release archive's docs without triggering repackaging; full
   toolchain builds package the updated site.

The toolchain release builder does not run this script. It holds the build
recipes for the other development programs and reads only sources for those
checkout-supplied payloads from this repository. `build-toolchain.sh --motor-os
PATH` copies the working tree of the supplied checkout and writes nothing into
it.

The checkout directories that the build and full gate write are ignored by Git:

```text
build/assembly/  the unpacked native toolchain:
    images/      the native toolchain's overlays: libc, rg, and tar for the
                 standard image; llvm, rustc, rust-analyzer, motor, jj, helix,
                 rlc, sed, lua, quickjs, javy, and wasmtime
    build/       build trees of the test inputs (the full gate)
    tests/       the Javy and Wasmtime test inputs (the full gate)
build/obj/       the Motor OS build trees (build/obj/<profile>/<component>)
build/bin/       stripped Motor OS binaries (build/bin/<profile>/)
vm_images/       the images and host tools
external-sources/
                 only after src/tests/full-test.sh: sources that the tests of
                 the toolchain's programs need (gix, motor-os-tar, wasmtime,
                 quickjs-<version>, the wasi-sdk, and helix with --full)
```

The final release images are written beneath `vm_images/release`, together with
a statically linked [imager](imager.md) in `vm_images/release/tools/` for
editing them on any x86-64 Linux host:

```text
vm_images/release/motor-os-base.img
vm_images/release/motor-os.qcow2
```

The standard image takes `libc`, `rg`, and `tar` (with `zstd`) from the
assembly, while LLVM/Clang, native Rust, `rust-analyzer` with matching
`rust-src`, and the development tools live in the separately installed native
toolchain archive. Published images contain no tests or staged source
workspace; there is no `/devtools` tree or developer image. The full test gate
installs the archive into a disposable standard image, then uploads the current
working tree to `/none/dev/motor-os`, including uncommitted and new files. Host
preparation fetches locked dependency objects and Git sources; guest admission,
builds, and tests are offline. No placeholder packages replace the workspace's
locked dependencies.

The native rust-analyzer lives at `/user/lib/rust/bin/rust-analyzer` and its
sources at `/user/lib/rust/lib/rustlib/src/rust/library`. The image contains
no Cargo shim and does not launch the server at boot. See the
[native server guide](build-rustc.md#native-motor-os-rust-analyzer) for the
explicit Lorry environment, trusted-project configuration, and current
acceptance status.

With a built assembly, rebuild the toolchain archive with this checkout's
payloads, and the tests' external sources and inputs, with:

```sh
make toolchain-archive BUILD=release -j"$(nproc)"
src/build-scripts/external-test-inputs.sh
```

The second command is what `src/tests/full-test.sh` runs before its tests.

## WebAssembly tools and installed-tool checks

The native toolchain archive installs `/user/bin/dev/javy`,
`/user/bin/dev/wasmi`, full `/user/bin/dev/wasmtime`, and runtime-only
`/user/bin/dev/wasmtime-rt`, with Javy's default plugin at
`/user/lib/javy/plugins/default.wasm` and build provenance in
`/user/lib/javy/sources.txt` and `/user/lib/wasmtime/sources.txt`. See
[WebAssembly on Motor OS](wasm.md) for usage and installed files.

On Motor OS, compile into a writable directory and execute with explicit masks:

```sh
MOTOR_OS_CAPS=0x200 /user/bin/dev/javy build hello.js -o /none/tmp/hello.wasm
MOTOR_OS_CAPS=0 /user/bin/dev/wasmi /none/tmp/hello.wasm
MOTOR_OS_CAPS=0 /user/bin/dev/wasmtime run /none/tmp/hello.wasm
```

Their test inputs are built on the host, staged outside the images in
`build/assembly/tests/{javy,wasmtime}`, and uploaded into disposable VMs by the
tests. Wasmtime fixtures compile from the fork revision recorded in the
installed `sources.txt`. On each run, `full-test.sh` reads the Rust version
from the selected Motor toolchain, installs that upstream release with the
`wasm32-wasip1` and `wasm32-wasip2` targets (setting it as the host user's
rustup default) for Wasmtime guests and custom Javy plugins (whose QuickJS code
uses the digest-verified `wasi-sdk`), and runs the installed-tool tests
offline:

```sh
src/tests/full-test.sh --release
```

The native Rust harnesses (`src/sys/tests/javy-smoke` and
`src/sys/tests/wasmtime-smoke`) cover Javy static/dynamic compilation,
TypeScript, default/custom plugins, Wasmi execution, memory limits and refused
page faults, fuel and permission refusals, Wasmtime native/Pulley execution,
lifecycle/limits/artifact refusals, WASI p2 sockets/filesystem, and p2/p3 HTTP
hello/echo (fragmented headers, bounded concurrency, p3 defaults, instance
turnover, Ctrl-C, and shutdown during active responses). Wasmtime's suite also
runs engine checks natively; engine regressions remain in the owning forks.
`cross-test.sh` runs a 256 MiB standard-image check, Linux byte-identity checks
(including upstream Brotli compressed source), and `svc:256:` p2/p3 server
checks (None role, `sys-init` parent, serving, and shutdown). For a focused
check on Motor OS with prepared inputs, run `lorry test --test installed` in
either smoke crate. See [testing.md](testing.md) for runner options.

## Inspecting the toolchain

The root `rust-toolchain.toml` selects the toolchain. Bare commands from the
repository therefore run its Cargo and compiler, which report the release:

```sh
rustc -vV
cargo -Vv
```

## Re-running and failures

If the build is interrupted or fails, run the same command again. Every run of
`src/build-motor-os.sh` unpacks the native toolchain's overlays and builds the
images again; Cargo and make rebuild only what changed.

After installing a toolchain, run `src/build-motor-os.sh`. Make keeps Cargo
intermediates under `build/obj/<profile>/<component>/.build/` by installation.
Replacing the host toolchain starts a fresh cache even when its version stays
the same. Executables and their debug symbols keep their usual paths.

To reclaim the old caches along with all other build outputs, run `make clean`.
It removes `build/` (including the assembly), VM images, Cargo and Lorry
outputs, and `external-sources/`, which the full gate fetches again. Follow
the validation gates for a new version or a replacement `-dev` build in the
[toolchain update procedure](toolchain.md#7-changing-the-toolchain).

## Running Motor OS

To boot the standard release image:

```sh
cd vm_images/release
./run-qemu.sh
```

While the VM is running, connect with
`src/vm_scripts/ssh-into-motor-os-vm.sh`, or directly:

```sh
ssh -p 2222 -o IdentitiesOnly=yes -i src/vm_scripts/test.key motor@192.168.4.2
```

The build also creates the `moto-tap` host interface and installs the IPv4
forwarding and nftables masquerade rules that let VMs reach the Internet. These
settings do not survive a host reboot; restore them afterwards with
`vm_images/release/create-tap.sh` (it uses `sudo`), or by re-running
`src/build-motor-os.sh`.

`create-tap.sh` assigns the tap to the invoking user even when run through
`sudo`, and stops at the first setup error. On kernels with the fix for
CVE-2026-99281, an unprivileged VMM needs a tap with an owner or group set.
A configured owner must match the VMM's effective UID, and a configured group
must be its effective group or one of its supplementary groups.
If the tap is missing or its permissions deny access, QEMU stops with
`could not configure /dev/net/tun (moto-tap): Operation not permitted` and
Cloud Hypervisor with `Unable to configure tap interface`.
`src/build-motor-os.sh` creates a missing tap and replaces one whose ownership
prevents the current user from attaching.

## Building and testing the repository

After the build, the root selector drives ordinary commands without a
`+nightly`, `+stable`, or legacy `+dev-*` selector (do not add one):

```sh
make -j"$(nproc)"                  # base and standard debug images
make -j"$(nproc)" BUILD=release    # release images into vm_images/release/
make -j"$(nproc)" raw.img BUILD=release  # optional 256 MiB raw standard image
make clippy
cargo fmt --manifest-path src/sys/Cargo.toml --all --check
src/tests/full-test.sh
src/tests/full-test.sh --release
```

Every component has a Make target named after its binary (`kernel`, `vdso`,
`sys-io`, `sys-init`, `sys-tty`, `strobe`, `dns-resolver`, `sysbox`, `rush`,
`russhd`, `ssh`, `red`, `rmux`, `kibim`, `httpd`, `httpd-axum`, `lorry`,
`packager`, `installer`, `curl`, `wg`, `mdbg`, `systest`, and so on); image
targets are `base.img`, `main.img`, `images` (both), and `raw.img`. Stripped
binaries go to `build/bin/<profile>/`, and unstripped Cargo outputs (needed by
`addr2line`) stay in `build/obj/<profile>/<component>/`.

Both `full-test.sh` runs build and boot the release image. `--release` selects
the release profile for native tests. [testing.md](testing.md) describes every
option of the test runners, including the manual-only `--all-debug`.

`full-test.sh` defaults to Cloud Hypervisor with 8 GiB RAM for debug tests and
4 GiB for `--release`, and runs boot-option checks on every available VMM.
`--vmm qemu` skips System-console checks; `--vmm fc` skips toolchain
installation, native guest tests, and cross checks that need development tools.
Each skip is named. Cloud Hypervisor runs require QEMU for the DHCP check on a
read-only root. `--full` adds the optional native Helix build.

`src/tests/core-test.sh [--release]` is the faster gate for core OS changes
(three debug and three release runs in `AGENTS.md`). It covers `src/sys`,
`src/bin/packager --no-default-features --lib`, and System console checks
(including `wg-self-test system`), printing how long each step took.

`src/tests/full-native-test.sh` runs Cargo and Lorry harnesses on Linux — with
WireGuard, `src/bin/packager`, and `--core` runs using Cargo only on Linux — or
Lorry harnesses on Motor OS. `src/tests/cross-test.sh --image IMAGE` runs the
host/guest checks with a standard image that already has the toolchain
installed (and `--benchmark physical|plain|wireguard` runs networking
benchmarks). The full gate prepares that image automatically. `stress-soak.sh`
remains a separate repository script; it is not included in the gate or
published images.

The SSH tests drive Motor OS with the host's OpenSSH client, and
`ssh-copy-id -t` needs version 9.4 or newer. No test runs the host's `sshd`.

## Related documentation

- [quick-start.md](quick-start.md) — boot a prebuilt standard image in QEMU
- [build.md](build.md) — short build guide with a prebuilt toolchain
- [toolchain.md](toolchain.md) — installing, selecting, and changing the toolchain
- [build-llvm.md](build-llvm.md) and [build-rustc.md](build-rustc.md) — C/C++
  and Rust toolchains on Linux and on Motor OS
- [crates.md](crates.md) — published Motor OS crates and how programs depend on
  them
- [testing.md](testing.md) — test runner options and suites
- [imager.md](imager.md) — building and editing VM images
- [wasm.md](wasm.md) — WebAssembly on Motor OS
