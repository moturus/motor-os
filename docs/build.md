# Building Motor OS

Motor OS is cross-compiled on Linux. The supported build entry point has been
tested on Ubuntu 24.04 and 26.04. It needs a Motor OS toolchain, such as
`x86_64-unknown-motor-1.99.1-6`, as two archives from
[motor-os-toolchain](https://github.com/moturus/motor-os-toolchain): its
release, or a build of that repository. `rust-toolchain.toml` names no
version: it selects the Motor toolchain that was installed last.

First build and install the toolchain. Its build clones its own Motor OS
checkout. On Ubuntu 24.04 or 26.04, create the development root and clone the
toolchain repository inside it:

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
motor-toolchain-x86_64-unknown-motor-1.99.1-6-x86_64-linux.tar.zst
motor-toolchain-x86_64-unknown-motor-1.99.1-6-x86_64-linux.tar.zst.sha256
motor-toolchain-x86_64-unknown-motor-1.99.1-6.tar.zst
motor-toolchain-x86_64-unknown-motor-1.99.1-6.tar.zst.sha256
```

Each toolchain build starts from scratch, replaces archives of the same name,
and removes its `build/` directory after success. `--motor-os PATH` copies the
working tree of an existing Motor OS checkout, including its uncommitted
changes, instead of cloning it; the checkout is only read.
See its [build instructions](https://github.com/moturus/motor-os-toolchain#building)
for details.

With the toolchain installed, clone and build Motor OS from `motor-dev`:

```sh
git clone https://github.com/moturus/motor-os.git
cd motor-os
src/build-motor-os.sh
```

Alternatively, download both archives and their checksum files from a matching
toolchain release into `motor-dev`, then enter that directory. GNU tar needs
`zstd` on the host to extract the `.tar.zst` archive.
The archives suffice when the files Motor OS supplies match. Repackaging
changed files and running the full test suite require a `motor-os-toolchain`
checkout beside Motor OS. `MOTOR_TOOLCHAIN_SOURCE` can name another location.

Downloaded archives, and those of a build without `--install`, are installed
by hand. Install rustup before the host toolchain. If it is not installed yet:

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs |
  sh -s -- -y --default-toolchain none
. "$HOME/.cargo/env"
```

If rustup was installed by `--provision`, load it into your current shell with
`. "$HOME/.cargo/env"`; otherwise ensure it is on `PATH`. From `motor-dev`,
verify both archives, install the host toolchain, and build Motor OS:

```sh
sha256sum -c motor-toolchain-x86_64-unknown-motor-1.99.1-6-x86_64-linux.tar.zst.sha256
sha256sum -c motor-toolchain-x86_64-unknown-motor-1.99.1-6.tar.zst.sha256
git clone https://github.com/moturus/motor-os.git
tar -xaf motor-toolchain-x86_64-unknown-motor-1.99.1-6-x86_64-linux.tar.zst &&
  motor-toolchain-x86_64-unknown-motor-1.99.1-6-x86_64-linux/install.sh &&
  rm -rf motor-toolchain-x86_64-unknown-motor-1.99.1-6-x86_64-linux &&
  cd motor-os &&
  src/build-motor-os.sh
```

`install.sh` installs the Linux-host toolchain and links it into rustup; the
native archive, `motor-toolchain-x86_64-unknown-motor-1.99.1-6.tar.zst`, stays
in the development root ([toolchain.md](toolchain.md)). `src/build-motor-os.sh`
installs missing host packages and rustup, configures the VM host, unpacks the
native toolchain, and creates the base and standard release images and the
native toolchain archive with this checkout's Lorry, mdbg, imager, and
documentation. Everything else comes with the toolchain: ripgrep, tar, and
zstd in the standard image, and the other development programs.
Package installation and VM networking setup use `sudo`, and both run at the
very start, so the rest of the build can be left unattended; the external
sources and dependencies come from the network. If the build is interrupted or
fails, run the same command again.

Ordinary repository commands use the selected toolchain without a
`+nightly`, `+stable`, or legacy `+dev-*` selector:

```sh
cargo -Vv
make -j"$(nproc)"
cargo fmt --manifest-path src/sys/Cargo.toml --all --check
```

The build reads the native archive from the parent of the Motor OS checkout
(the development root) and writes nothing there. Everything it builds stays in
the checkout, in directories Git ignores. It fetches no sources; the full test
gate fetches the ones its tests need:

```text
build/assembly/  the unpacked native toolchain: the image overlays of the
                 standard image's programs, the compilers, and the
                 development programs; the full gate adds its test inputs
build/obj/       the Motor OS build trees
vm_images/       the images
external-sources/
                 only after src/tests/full-test.sh: sources that the tests of
                 the toolchain's programs need (gix, motor-os-tar, wasmtime,
                 quickjs-<version>, the wasi-sdk, and helix with --full)
```

If the native archive lives elsewhere, set its directory explicitly:

```sh
export MOTORH=/absolute/path/to/motor-dev
src/build-motor-os.sh
```

The gate exports the selected name as `RUSTUP_TOOLCHAIN`, so external
sources that carry their own selectors use the same Motor OS toolchain.
It checks the external workspaces' lockfiles before compiling; failures
are collected in `build/external-lockfiles.log`. Update a stale lockfile in
its owning repository; the gate does not repair it. See the
[external-source guide](build-motor-os.md#external-sources-of-the-tests).

Every run of `src/build-motor-os.sh` unpacks the native toolchain and builds
the images again, which Cargo keeps incremental. After installing a different or rebuilt toolchain,
run `make clean` first. It removes build artifacts, including the assembly,
the images, and `external-sources/`. There
are no toolchain or assembly content keys to isolate old objects. Follow the
[toolchain update procedure](toolchain.md#7-changing-the-toolchain), including
its validation gates, for either a new version or a replacement `-dev` build.

With a built assembly, rebuild the toolchain archive with this checkout's
payloads, and the tests' external sources and inputs, with:

```sh
make toolchain-archive BUILD=release -j"$(nproc)"
src/build-scripts/external-test-inputs.sh
```

The second command is what `src/tests/full-test.sh` runs before its tests.

Javy, Wasmi, and Wasmtime themselves come from the toolchain release, which
builds them. The archive installs `/user/bin/dev/javy`, `/user/bin/dev/wasmi`, the full
`/user/bin/dev/wasmtime` and runtime-only `/user/bin/dev/wasmtime-rt`, with Javy's
default plugin at
`/user/lib/javy/plugins/default.wasm` and build provenance under
`/user/lib/javy` and `/user/lib/wasmtime`. See
[WebAssembly on Motor OS](wasm.md) for the installed files.

Published images contain no tests or staged source workspace. The full test
gate installs the archive into a disposable standard image, then uploads the
current working tree to `/none/dev/motor-os`, including uncommitted and new
files. Host preparation fetches locked dependency objects and Git sources;
guest admission, builds and tests are offline. No placeholder packages replace
the workspace's locked dependencies.

On Motor OS, compile into a writable directory and execute with explicit masks:

```sh
MOTOR_OS_CAPS=0x200 /user/bin/dev/javy build hello.js -o /none/tmp/hello.wasm
MOTOR_OS_CAPS=0 /user/bin/dev/wasmi /none/tmp/hello.wasm
MOTOR_OS_CAPS=0 /user/bin/dev/wasmtime run /none/tmp/hello.wasm
```

Javy and Wasmtime follow published `moturus` branches and record the built
revisions and the toolchain in
`/user/lib/javy/sources.txt` and `/user/lib/wasmtime/sources.txt`. Their test
inputs are built here, staged outside the images, in the assembly's
`tests/javy` and `tests/wasmtime`, and uploaded by the tests. The Wasmtime
fixtures are compiled from the fork revision that the installed Wasmtime
records. On each run, the full gate reads the Rust version from the selected
Motor toolchain. It installs that upstream release with the `wasm32-wasip1`
and `wasm32-wasip2` targets for the Wasmtime guest programs and two custom
Javy plugins, and sets it as the host user's rustup default. The plugins'
QuickJS code uses the pinned wasi-sdk. The gate verifies build-time downloads
by digest and runs the installed-tool tests offline.

```sh
src/tests/full-test.sh --release
```

The native Rust harnesses cover Javy static and
dynamic compilation, TypeScript, default and custom plugins, Wasmi execution,
memory limits and a deliberately refused page fault, errors, fuel and
permission refusals, and Wasmtime native compilation, raw execution/serving,
native loading in both CLIs, explicit Pulley, lifecycle, limits, artifact
refusals, TypeScript, WASI p2 sockets/filesystem, and p2/p3 HTTP hello/echo.
HTTP checks include fragmented headers, bounded concurrency, p3 defaults and
instance turnover, foreground Ctrl-C and shutdown during an active response.
`cross-test.sh` retains a 256 MiB standard-image run and the comparison with
Linux output. It uploads inputs only to disposable image copies.
Engine regressions remain in the owning forks; Wasmtime's suite also runs its
existing engine checks natively in the VM. Upstream Brotli is used; the
Linux identity checks require equal output bytes, including compressed source,
with the same inputs and plugin.

For a focused change, run `lorry test --test installed` in
`src/sys/tests/javy-smoke` or `src/sys/tests/wasmtime-smoke` on Motor with
the prepared inputs. The cross runner also adds p2/p3 servers configured
with `svc:256:` to a disposable image copy. The client
checks their None role and sys-init parent, serves requests, and shuts them
down. These service checks also run at 256 MiB.

For the build stages, their outputs, and the tests' external sources, see
[Building Motor OS](build-motor-os.md); for how the
toolchain is installed, selected, and changed, see [toolchain.md](toolchain.md).
The C/C++ and Rust toolchains on Linux and on Motor OS are described in
[build-llvm.md](build-llvm.md) and [build-rustc.md](build-rustc.md). Which
Motor OS crates are published, and how programs depend on them, is in
[Motor OS crates](crates.md).

## Run Motor OS

The release images are written beneath `vm_images/release`, together with a
statically linked [imager](imager.md) in `vm_images/release/tools/` for editing
them on any x86-64 Linux host. To boot the standard image:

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

Run the full integration tests from the repository root:

```sh
src/tests/full-test.sh
src/tests/full-test.sh --release
```

Both runs build and boot the release image. `--release` selects the release
profile for native tests. [testing.md](testing.md) describes every option of
the test runners, including the manual-only `--all-debug`.

`full-test.sh` defaults to Cloud Hypervisor and runs boot-option checks on every
available VMM. `--vmm qemu` skips System-console checks; `--vmm fc` skips
toolchain installation, native guest tests, and cross checks that need
development tools. Each skip is named. Cloud Hypervisor runs require QEMU for
the DHCP check on a read-only root. `--full` adds the optional native Helix build.

`src/tests/core-test.sh [--release]` is a faster gate for core OS changes. It
runs the `src/sys` part of the full gate and prints how long each step took.

`src/tests/full-native-test.sh` runs Cargo and Lorry harnesses on Linux, with
WireGuard using Cargo only, or Lorry harnesses on Motor.
`src/tests/cross-test.sh --image IMAGE` runs the
host/guest checks with a standard image that already has the toolchain installed.
The full gate prepares that image automatically. `stress-soak.sh` remains a
separate repository script; it is not included in the gate or published images.

The SSH tests drive Motor OS with the host's OpenSSH client, and
`ssh-copy-id -t` needs version 9.4 or newer. No test runs the host's `sshd`.
