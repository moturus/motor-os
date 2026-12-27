# Building Motor OS

Motor OS is cross-compiled on x86-64 Linux (tested on Ubuntu 24.04 and 26.04)
using a prebuilt toolchain from
[motor-os-toolchain releases](https://github.com/moturus/motor-os-toolchain/releases).
For full details—building the toolchain from source, build stages, directories,
`make` targets, WebAssembly tools, and testing—see
[build-motor-os.md](build-motor-os.md). To boot a prebuilt Motor OS image
without building from source, see [quick-start.md](quick-start.md).

## 1. Prerequisites

You need an x86-64 Linux host with KVM (`/dev/kvm`), `sudo`, and network access.
Install `git`, `curl`, `zstd`, and `rustup` (if not already installed):

```sh
sudo apt-get update
sudo apt-get install git curl zstd
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs |
  sh -s -- -y --default-toolchain none
. "$HOME/.cargo/env"
```

## 2. Download the toolchain and build Motor OS

Toolchain 1.101.0 includes the version 2 Motor FS imager this checkout needs.
If the tag is unavailable, [build both archives locally](toolchain.md)
from the matching Motor OS checkout.

Create a development root directory, download the latest toolchain release (both
archives and their checksums; replace `TAG` with the latest tag on the
[releases](https://github.com/moturus/motor-os-toolchain/releases) page if
newer), install the Linux-host toolchain, clone Motor OS, and build:

```sh
mkdir motor-dev
cd motor-dev

TAG=1.101.0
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

Keep `$NATIVE.tar.zst` in `motor-dev`; `src/build-motor-os.sh` unpacks it
automatically. `src/build-motor-os.sh` uses `sudo` at the start to install
missing host build packages and configure VM networking, then builds the release
images in `vm_images/release/`.

### Motor OS payloads changed

The build also prepares a native toolchain archive in `build/toolchain/release/`.
The files listed above this error differ from the downloaded release. This can
happen on a clean checkout when a tool or one of its dependencies has changed.
Completed VM images remain usable.

To finish the archive, get the packaging helper and rerun the archive target
from the Motor OS repository root.

```sh
git clone https://github.com/moturus/motor-os-toolchain.git ../motor-os-toolchain
make toolchain-archive BUILD=release -j"$(nproc)"
```

If you already have a `motor-os-toolchain` checkout, set `MOTOR_TOOLCHAIN_SOURCE`
to its absolute path and run just the `make` command.

## 3. Run Motor OS

```sh
cd vm_images/release
./run-qemu.sh
```

In another terminal, connect over SSH from the repository root:

```sh
ssh -p 2222 -o IdentitiesOnly=yes -i src/vm_scripts/test.key motor@192.168.4.2
```

See [build-motor-os.md](build-motor-os.md) for details, explanations, and tests,
and [toolchain.md](toolchain.md) for managing installed toolchains.
