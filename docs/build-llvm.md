# LLVM, mlibc, and the Motor OS C/C++ toolchain

LLVM/Clang, mlibc, and the C++ runtime are part of the Motor OS toolchain, which
[motor-os-toolchain](https://github.com/moturus/motor-os-toolchain) builds
and packages; its README describes the build. This document describes what
the toolchain provides for C and C++ on Linux and on Motor OS.

## Sources

The current toolchain, `x86_64-unknown-motor-1.100.1-2`, is Rust 1.100.1 on LLVM
23.1.5:

- Motor OS LLVM (branch `motor-os-toolchain-1.100.1`), at the commit that the Motor OS Rust
  branch's `src/llvm-project` gitlink names, so the host compilers and rustc's
  LLVM come from the same commit;
- Motor OS mlibc (branch `motor-os-rustc`), including its C-ABI shim and
  lockfile.

The toolchain repository's `versions.sh` names the Rust and mlibc branches,
and the build takes their heads.

Executable-permission support is a cross-repository compatibility boundary
across the Motor OS fd wrapper, mlibc, and LLVM. Do not mix an older shim,
libc, or linker binary into a toolchain: newly linked outputs may remain
writable, or Cargo's copied build scripts may become non-executable. Motor OS
mlibc also leaves main-executable relocation to Motor OS's loader (avoiding
redundant startup passes that would fault in lazily relocated pages), maps
Motor OS's `CrossesDevices` error to `EXDEV`, and hosts the `moto-rt-cabi`
shim crate and its lockfile.

## What the toolchain contains

The toolchain build produces, in dependency order:

1. Standalone Linux-host Clang, LLD, and LLVM utilities for the Motor OS target.
2. `libmoto_rt_cabi.a`, the Rust C-ABI shim over Motor OS's RT.VDSO, including
   the emulated-TLS runtime, from `sysdeps/motor/moto-rt-cabi` in mlibc.
3. compiler-rt builtins, with the shim remaining the sole emulated-TLS owner.
4. mlibc headers, `crt1.o`, `libc.a`, and empty compatibility archives (`libm`,
   `libpthread`, `libdl`, `librt`, `libresolv`, `libutil`, `libssp`) so `-lm`
   and similar flags in existing build systems link cleanly.
5. libunwind, libc++abi, and libc++, with exceptions enabled.
6. Native Motor OS LLVM/Clang/LLD as one multicall `llvm` executable.

On Linux, the host toolchain carries Clang, LLD, and the LLVM tools in
`lib/rustlib/x86_64-unknown-linux-gnu/bin`, and the cross sysroot in
`lib/rustlib/x86_64-unknown-motor/sysroot`:

```text
sysroot/bin/              motor-clang, motor-clang++, motor-rust-cc
sysroot/user/lib/llvm/    headers and libraries
```

`motor-clang` and `motor-clang++` compile and link C and C++ for Motor OS. The
Motor OS build uses `motor-clang` for `wg`, `lorry`, `packager`, `installer`,
and `curl`; `motor-os-toolchain` uses them for Lua, Helix's C++ grammars, `gix`,
and other native-archive programs.

## Installed toolchain layout

The standard image ships `/system/cfg/libc/` for mlibc's runtime configuration.
Installing the native toolchain archive onto the standard image adds:

```text
/user/lib/llvm/bin/llvm       native LLVM/Clang/LLD multicall binary
/user/lib/llvm/include/       C and C++ headers
/user/lib/llvm/lib/           mlibc, compiler-rt, C++, and compatibility archives
/user/lib/llvm/cfg/           clang target configuration
/user/bin/dev/cc              C compiler/linker launcher
/user/bin/dev/c++             C++ launcher
/user/bin/dev/ar              archiver launcher
```

Examples inside a Motor OS VM with the native toolchain installed:

```sh
cc /none/dev/hello-world/hello.c -o /user/tmp/hello
/user/tmp/hello

c++ /none/dev/hello-world/hello.cpp -o /user/tmp/hello-cxx
/user/tmp/hello-cxx

/user/lib/llvm/bin/llvm clang --version
```

Clang's Motor OS toolchain owns the C/C++ startup and runtime link recipe. Plain
C and C++ programs receive `crt1.o`, mlibc, compiler-rt, and the appropriate C++
libraries. `-nostdlib`, `-nostartfiles`, and `-nodefaultlibs` remain meaningful
so rustc can produce a pure-Rust binary without pulling in mlibc.

A newer native toolchain installs over an existing one with the `install.sh` of
its archive; see
[toolchain.md](toolchain.md#5-installing-the-native-toolchain-on-motor-os).
