# Quick Start

You can boot a prebuilt Motor OS VM on x86-64 Linux (Ubuntu) by following the
instructions below. To build Motor OS from source instead, see
[build.md](build.md).

## 1. Host setup (Ubuntu)

Install QEMU, `curl`, and `zstd`, and verify `/dev/kvm` access:

```sh
sudo apt-get update &&
  sudo apt-get install -y qemu-system-x86 curl zstd &&
  if [ ! -e /dev/kvm ]; then
    echo "error: /dev/kvm not found; enable KVM virtualization on this host" >&2
    false
  elif [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ]; then
    sudo usermod -aG kvm "$(id -un)" &&
      echo "Added $(id -un) to the kvm group; run 'newgrp kvm' (or log out and back in) before starting the VM."
  fi
```

## 2. Download and run the standard Motor OS image

Copy and run on the Linux host to download the latest standard image from
[Motor OS releases](https://github.com/moturus/motor-os/releases), unpack it,
and boot it in QEMU with user-mode networking:

```sh
curl -fLO https://github.com/moturus/motor-os/releases/latest/download/motor-os.qcow2.zst &&
  zstd -d --rm motor-os.qcow2.zst &&
  qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 4G \
    -drive file=motor-os.qcow2,if=none,id=drive0,format=qcow2 \
    -device virtio-blk-pci,drive=drive0,id=virtblk0,num-queues=1,disable-legacy=on \
    -netdev user,id=nic0,net=192.168.4.0/24,host=192.168.4.1,dhcpstart=192.168.4.2,hostfwd=tcp:127.0.0.1:10023-192.168.4.2:2222 \
    -device virtio-net-pci,disable-legacy=on,mac=a4:a1:c2:00:00:01,netdev=nic0 \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    -no-reboot -nographic -echr 0x14
```

The script above boots Motor OS in QEMU from a standalone image using BIOS+MBR,
and it takes about 150 ms to boot. Sub-50 ms boots are achieved when using
Firecracker or Cloud Hypervisor via PVH boot — see
[Running Motor OS](https://motor-os.org/running.html).

Motor OS boots to a `rush` prompt on the serial console; run `exit` or press
`Ctrl+T` `X` to terminate the VM. To connect over SSH from another terminal,
run:

```sh
ssh -p 10023 motor@127.0.0.1
```

Password: `vroomvroom`.

## 3. Download and install the Motor OS toolchain inside the VM

To run native development tools inside the VM (`rustc`, `rust-analyzer`,
`rustfmt`, Clang/LLVM, `lorry`, Helix `hx`, `gix`, `jj`, `packager`, `mdbg`,
QuickJS-NG, Lua, and WebAssembly runtimes), copy and run at the VM's `rush`
prompt to install the native archive from
[motor-os-toolchain releases](https://github.com/moturus/motor-os-toolchain/releases):

```sh
mkdir /user/toolchain &&
  cd /user/toolchain &&
  curl -L https://github.com/moturus/motor-os-toolchain/releases/latest/download/motor-toolchain-x86_64-unknown-motor.tar.zst > toolchain.tar.zst &&
  tar -xf toolchain.tar.zst &&
  motor-toolchain-*/install.sh &&
  cd /user &&
  rm -r /user/toolchain &&
  . /user/cfg/profile
```

Once installed, test the compiler with
`rustc -O /none/dev/hello-world/hello.rs -o /user/tmp/hello && /user/tmp/hello`.
See [tools.md](tools.md), [toolchain.md](toolchain.md), and
[Hello Motor OS, natively](recipes/hello-motor-os-native.md) for next steps.
