# The Motor OS C library and C/C++ runtime

Motor OS ships a complete, fully static C and C++ runtime for
`x86_64-unknown-motor`, built around a port of
[mlibc](https://github.com/managarm/mlibc). It is built, versioned, and
validated by the unified toolchain workflow: [build-llvm.md](build-llvm.md)
describes the build graph and installed layout, and
[toolchain.md](toolchain.md) describes versioning and pinning. This document
describes the runtime itself: its architecture, supported surface, known
limitations, and installed paths. (Historical bring-up walkthroughs formerly in
`docs/porting-libc/` were removed after completion and remain in git history.)

## Architecture

From the application down:

| Layer                                | Provides                                         |
| ------------------------------------ | ------------------------------------------------ |
| libc++ / libc++abi / libunwind       | full C++ standard library, RTTI, exceptions      |
| mlibc (`sysdeps/motor`)              | `libc.a`, `crt1.o`, POSIX and ANSI C surface     |
| compiler-rt builtins                 | compiler intrinsics, with `emutls.c.o` removed   |
| `moto-rt-cabi` (`libmoto_rt_cabi.a`) | the C-ABI shim over the RT.VDSO                  |
| RT.VDSO / `moto-rt`                  | the same process runtime Rust std uses           |

The shim lives in the mlibc fork at `sysdeps/motor/moto-rt-cabi` and is the
single bridge between C-world and the Motor OS runtime. It owns emulated TLS —
`__emutls_get_address` implemented directly over the VDSO TLS API — and
`__cxa_thread_atexit`, which Clang emits calls to under emulated TLS as well.
compiler-rt's stock `emutls.c` is removed from the builtins so the shim is the
sole emulated-TLS owner; the kernel reserves the `libc_tcb` UTCB field for it.
Because C and Rust share one runtime substrate, a C socket, file, or thread is
the same kernel/VDSO object a Rust one is.

Properties that follow, and that every consumer can rely on:

- **Everything is static.** Binaries are static PIEs; there is no dynamic
  linking and no `dlopen`. Empty compatibility archives (`libm`, `libpthread`,
  `libdl`, `librt`, `libresolv`, `libutil`, `libssp`) allow `-lm` and similar
  flags in existing build systems to link while all code lives in `libc.a`. The
  loader applies only relative relocations and rejects `PT_TLS`, which is why
  all TLS is emulated (`-femulated-tls` is a Motor OS Clang target default) and
  binaries carry no `.tdata`/`.tbss`.
- **Platform macros.** Clang defines `__motor__` and `__ELF__`, with no
  `__linux__` or `__unix__`, so portable code takes its generic POSIX branch.
- **ELF constructors run.** mlibc's `crt1.o` startup executes `.init_array`.
  This is the C-linked entry path; the pure-Rust `motor_start` path does not
  walk constructors. A Rust program that needs them (for example `inventory`
  static registration in `rust-analyzer`, or mlibc linking in `lorry` and
  `packager`) links via `motor-clang` (or native `/user/bin/dev/cc`) with
  `-C link-self-contained=no -C default-linker-libraries=yes` (not
  `motor-rust-cc`, which is only for Rust bootstrap and would duplicate
  `crt1.o`; see [build-rustc.md](build-rustc.md)).
- **Clang owns the link recipe.** Plain `cc`/`c++` invocations receive
  `crt1.o`, mlibc, compiler-rt, and the C++ libraries automatically (mlibc is
  written in C++, so even C programs link libc++abi and libunwind);
  `-nostdlib`, `-nostartfiles`, and `-nodefaultlibs` remain meaningful so rustc
  can produce a pure-Rust binary without pulling in mlibc.

## Supported surface

Exercised by the toolchain build checks, the native Lua build, and the
installed-tool harness (`src/sys/tests/toolchain`):

- **ANSI C and memory**: formatted I/O both directions (including correct
  `%.17g` round-trips), buffered file stdio, `malloc` and friends,
  `aligned_alloc`, `posix_memalign`, anonymous `mmap`, `setjmp`/`longjmp`,
  `abort` with `SIGABRT` semantics (status 134), `atexit`.
- **Filesystem**: the `stat` family, `dirent`, `getcwd`/`chdir` and relative
  paths, `openat`, `mkdir`/`mkdirat`, `ftruncate`/`fsync`,
  `access`/`faccessat`, temp files, `isatty`. `lseek` on a pipe or other stream
  fails with `ESPIPE`, so stdio treats child pipes as streams. A file that
  `open` creates with execute and write bits in its mode becomes executable,
  and `fchmod` can make a writable file executable. File permissions follow the
  three-role model ([fs-permissions.md](fs-permissions.md)); writes also
  require `CAP_FS_WRITE` ([caps.md](caps.md)).
- **Processes**: `posix_spawn` and `posix_spawnp`, with file actions for
  `chdir` (`posix_spawn_file_actions_addchdir_np`), and for `dup2` and `open`
  on descriptors 0 to 2. `waitpid` for one child or any child, with `WNOHANG`.
  `kill` with signal 0, `SIGTERM`, or `SIGKILL` to another process, under Motor
  OS permission checks. `popen`/`pclose` and `system()`. All of this runs
  without `fork()`, which does not exist. Children are tracked in one
  process-wide table, and each is reaped once. Descriptors above 2 cannot be
  passed to a child.
- **Sorting**: `qsort` and `qsort_r` are an iterative heapsort, with constant
  stack use and O(n log n) comparisons on any input.
- **Executable path**: `moto_rt_exepath()` in `<moto_rt.h>` returns the
  absolute path of the running program. Call `moto_rt_exepath_init()` before
  the first `chdir` if `argv[0]` may be relative.
- **Threads and TLS**: pthreads (create/join/detach, mutex/cond/rwlock under
  contention, `pthread_once`, keys with destructors), `_Thread_local` via
  emulated TLS, `__cxa_thread_atexit`.
- **Sockets**: TCP and UDP (connected, peek, timeouts), `getaddrinfo` (numeric,
  hosts-file, and native DNS on `127.0.0.1:53`), nonblocking mode and `fcntl`.
- **poll/select** over sockets and files, including the blocking-listener
  arming path.
- **Signals-lite**: `signal`/`sigaction`/`sigprocmask`/`raise`/`kill(self)`.
  `kill` to another process only probes or terminates it, as above.
  Dispositions are recorded and handlers dispatch synchronously on `raise`;
  Motor OS has no kernel signals, so **nothing is ever delivered
  asynchronously**. (Terminal Ctrl+C is a separate mechanism — see
  [tui.md](tui.md).)
- **C++**: iostreams, containers, `to_chars`/`from_chars`, RTTI, statics
  guards, `std::thread`, `thread_local` destructors, `<random>`,
  `<filesystem>`, aligned `new` — with real exceptions via libunwind and
  libc++abi.
- **Native toolchain**: the native toolchain archive installs the
  clang/clang++/lld multicall behind the `/user/bin/dev/{cc,c++,ar}` launchers
  to compile and link C and C++ on Motor OS itself. Lua 5.4.8 builds from
  unmodified sources as the standing end-to-end proof.

## Known limitations

- No `fork()`, no `dlopen()`/dynamic linking, no file-backed `mmap` (anonymous
  mappings work), no symbolic or hard links, no Unix users/groups, and no
  termios/`ioctl` — all are deliberate platform decisions, not gaps.
- Signals are synchronous-only, as above.
- `__cxa_thread_atexit` destructors run at *thread* exit. `main` returning can
  end the process via `proc_exit` without draining the main thread's destructor
  list; the caveat is recorded at the implementation, mlibc's
  `sysdeps/motor/moto-rt-cabi/src/cxa.rs`.
- Executable-permission support is a cross-repository compatibility boundary
  between the fd wrapper, mlibc, and LLVM revisions; never mix components of
  different toolchains ([build-llvm.md](build-llvm.md), "Sources").

## Installed layout and configuration

Motor OS keeps the toolchain and libc out of the classic Unix `/usr` + `/etc`
trees and uses the ownership-based `/user`, `/none`, and `/system` trees:

| What                           | Where                             |
| ------------------------------ | --------------------------------- |
| clang/LLVM headers + libraries | `/user/lib/llvm/{include,lib}`    |
| clang resource directory       | `/user/lib/llvm/lib/clang/<N>`    |
| clang `<triple>.cfg`           | `/user/lib/llvm/cfg`              |
| C/C++ and archiver launchers   | `/user/bin/dev/{cc,c++,ar}`       |
| mlibc runtime configuration    | `/system/cfg/libc`                |

The standard image carries `/system/cfg/libc`; the LLVM tree and launchers are
installed onto the standard image from the native toolchain archive
([build-llvm.md](build-llvm.md)).

Three of these locations are compiled in, which matters when relocating
anything:

1. the Clang driver's Motor OS toolchain paths (`Motor.cpp`, a single
   `/user/lib/llvm` prefix) — baked into both the host cross Clang and the
   native multicall;
2. the native driver's config-file directory
   (`-DCLANG_CONFIG_FILE_SYSTEM_DIR=/user/lib/llvm/cfg`, a cmake cache entry);
   and
3. mlibc's `MLIBC_SYSCONFDIR`, injected as `"/system/cfg/libc"` through the
   Motor OS meson cross-file. Every functional config reader in mlibc —
   `resolv.conf`, `hosts`, `protocols`, `passwd`/`group`, `shells`,
   `localtime`, `shadow` — and the `_PATH_*` macros route through it, so libc
   configuration lives under `/system/cfg/libc`. Images include `hosts` but no
   longer generate `resolv.conf`: mlibc's missing-file default sends DNS
   queries to the native resolver at `127.0.0.1:53`. Deliberately *not*
   implemented as a path rewrite inside the sysdep `open()`, which would
   silently capture a program's own `/etc` accesses.

## Versioning

mlibc is part of the Motor OS toolchain: the toolchain repository's
`versions.sh` names its branch as `MOTOR_MLIBC_BRANCH`, so a libc change is a
new toolchain release rather than a change to an existing one. That branch also
carries the shim, its C header, and its `Cargo.lock`, which selects published
`moto-rt` and `moto-sys` crates. Building the shim requires no Motor OS source
checkout. A compile-time assertion checks the header's `MOTO_RT_VERSION`
against the selected `moto-rt::RT_VERSION`. The procedures are in the toolchain
repository's README and in [toolchain.md](toolchain.md).
