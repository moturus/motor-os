# Building Motor OS

`src/build-motor-os.sh` is the single supported entry point for building all
release images with the Motor OS toolchain that `rust-toolchain.toml` selects. The scripts it and the Makefile use are in
`src/build-scripts/`. The toolchain itself is built and released by
[motor-os-toolchain](https://github.com/moturus/motor-os-toolchain);
[toolchain.md](toolchain.md) describes how this repository installs and uses
it. `rust-toolchain.toml` names the toolchain by its target alone,
`x86_64-unknown-motor`, which rustup resolves to the Motor toolchain installed
last. A release is named by its version, such as
`x86_64-unknown-motor-1.99.1-5`: upstream Rust 1.99.1 with the Motor OS
patches. Its compilers use Rust's `dev` channel, so rustc and Cargo report
`1.99.1-dev`, followed by the release name.

## Quick start

On Ubuntu 24.04 or 26.04, install rustup before the host toolchain. If it is
not installed yet:

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs |
  sh -s -- -y --default-toolchain none
. "$HOME/.cargo/env"
```

If rustup is already installed, ensure it is on `PATH`. With the two
toolchain archives downloaded into the development root, or built there
without `--install`:

```sh
mkdir motor-dev
cd motor-dev
git clone https://github.com/moturus/motor-os.git
tar -xaf motor-toolchain-x86_64-unknown-motor-1.99.1-5-x86_64-linux.tar.zst &&
  motor-toolchain-x86_64-unknown-motor-1.99.1-5-x86_64-linux/install.sh &&
  rm -rf motor-toolchain-x86_64-unknown-motor-1.99.1-5-x86_64-linux &&
  cd motor-os &&
  src/build-motor-os.sh
```

A toolchain built with `build-toolchain.sh --install` is installed already:
only the `git clone` and `src/build-motor-os.sh` lines remain.

The native archive of the same version,
`motor-toolchain-x86_64-unknown-motor-1.99.1-5.tar.zst`, stays in the
development root, `MOTORH`, which defaults to the parent of the Motor OS
checkout. The script asks the installed compiler for its version and takes
the archive of that name. If the files Motor OS supplies have changed and the
native archive needs repackaging, the build requires the `motor-os-toolchain`
checkout beside Motor OS. `MOTOR_TOOLCHAIN_SOURCE` can name another checkout.
Set `MOTORH` before running the script only when the
archives live elsewhere:

```sh
export MOTORH=/absolute/path/to/motor-dev
src/build-motor-os.sh
```

The script reads only the native archive from there and writes nothing
there. Everything it builds stays in the checkout: the build trees and the
assembly in `build/`, and the images in `vm_images/`. It fetches no sources.

The script installs missing host packages and rustup, so initial provisioning
uses `sudo` and the network. It also configures TAP/KVM prerequisites. Every
`sudo` command runs in this first step, before anything is built; the long
build that follows never asks for a password. Set
`MOTOR_SKIP_HOST_NETWORK_SETUP=1` only after independently verifying that the
required VM networking is already configured.

## What comes from the native toolchain

This repository builds what it holds the sources of. Everything else that the
images and the toolchain archive carry comes from the native toolchain
archive, which the toolchain build builds from repositories of their own:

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

After fetching, the script checks the lockfiles. The inventory in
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
locked dependency graph. Target-filtered fetches can miss host dependencies reached
through Motor OS-only dependency edges, even when Motor OS and Linux are fetched
separately. Fetching without a target filter also makes cold-cache builds
independent of packages left over from earlier builds.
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
   This target compares the files Motor OS supplies, including Lorry, packager,
   mdbg, the Linux imager, documentation and defaults. It reuses a matching
   archive or calls the toolchain checkout's packager to update those files.

The toolchain release builder does not run this script. It holds the build
recipes for the development programs and takes only sources from this
repository: Lorry, mdbg, the imager, the documentation site, and the
configuration defaults. `build-toolchain.sh --motor-os PATH` copies the working
tree of the supplied checkout and writes nothing into it.

The assembly holds what the images and the tests take from outside the tree:

```text
build/assembly/
    images/      the native toolchain's overlays: libc, rg, and tar for the
                 standard image; llvm, rustc, rust-analyzer, motor, helix,
                 rlc, sed, lua, quickjs, javy, and wasmtime
    build/       build trees of the test inputs (the full gate)
    tests/       the Javy and Wasmtime test inputs (the full gate)
```

Motor OS components build in `build/obj/<profile>/<component>`.

The final images are:

```text
vm_images/release/motor-os-base.img
vm_images/release/motor-os.qcow2
```

The standard image includes the libc configuration, ripgrep, tar, and zstd,
all from the native toolchain archive.
The separately installed toolchain archive includes LLVM/Clang, the native Rust
toolchain, rust-analyzer with matching `rust-src`, headers, and libraries.
Both images contain no tests. The full gate uploads test inputs and sources to
disposable copies; there is no `/devtools` tree or developer image.

The native rust-analyzer lives at `/user/lib/rust/bin/rust-analyzer` and its
sources at `/user/lib/rust/lib/rustlib/src/rust/library`. The image contains
no Cargo shim and does not launch the server at boot. See the
[native server guide](build-rustc.md#native-motor-os-rust-analyzer) for the
explicit Lorry environment, trusted-project configuration, and current
acceptance status.

## Inspecting the toolchain

The root `rust-toolchain.toml` selects the toolchain. Bare commands from the
repository therefore run its Cargo and compiler, which report the release:

```sh
rustc -vV
cargo -Vv
```

## Re-running and failures

Re-run the same command after a failure. Every run unpacks the native
toolchain's overlays again; Cargo and make rebuild only what changed.

After installing a different toolchain, or a rebuild of the same one, remove
all build artifacts first:

```sh
make clean
src/build-motor-os.sh
```

`make clean` removes `build/`, VM images, Cargo and Lorry outputs, and
`external-sources/`, which the full gate fetches again. It preserves local
edits to tracked files and files outside those paths.

## Building and testing the repository

After the build, the root selector drives ordinary commands:

```sh
make -j"$(nproc)"
make -j"$(nproc)" BUILD=release
cargo fmt --manifest-path src/sys/Cargo.toml --all --check
src/tests/full-test.sh
src/tests/full-test.sh --release
```

Do not add explicit `+nightly`, `+stable`, or legacy `+dev-*` selectors. See
[toolchain.md](toolchain.md), section 7, for moving to another toolchain.
