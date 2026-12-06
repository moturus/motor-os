# QuickJS on Motor OS

The native toolchain archive includes QuickJS-NG 0.18.0, built natively for Motor OS. It runs
scripts, has a REPL, and compiles scripts into native programs. The JavaScript engine is upstream
code. The Motor patch covers the platform layer in `quickjs-libc.c`, a helper in `cutils.h`, and
EOF handling in the REPL. `os.platform` reports `motor`.

QuickJS also runs inside WebAssembly: [Javy](wasm.md) compiles JavaScript into a WebAssembly module
that contains it. This guide covers the native engine.

## Installed files

| Path                             | Contents                                                  |
| -------------------------------- | --------------------------------------------------------- |
| `/user/bin/dev/qjs`              | Interpreter, REPL, and standalone executable builder.     |
| `/user/bin/dev/qjsc`             | Compiler: JavaScript to C source or bytecode.             |
| `/user/lib/quickjs/include/`     | `quickjs.h` and `quickjs-libc.h`.                         |
| `/user/lib/quickjs/lib/libqjs.a` | Engine with `qjs:std`, `qjs:os`, and `qjs:bjson` modules. |
| `/user/lib/quickjs/LICENSE`      | QuickJS-NG's license.                                     |
| `/user/lib/www/quickjs.html`     | This guide (toolchain HTML documentation).                |

`libqjs.a` holds only QuickJS's C objects. The normal C toolchain supplies mlibc and its runtime
shim, so a program links only `libqjs.a` explicitly.

## Use

Run a script, evaluate an expression, or start the REPL:

```sh
qjs hello.js
qjs -e 'console.log(1 + 2)'
qjs
```

Without arguments, `qjs` starts the REPL. For more than a few lines of input, use a script file or
`qjs -e` (see [Not available](#not-available) below).

Compile a script to a native program through C with `qjsc -e` and the C compiler:

```sh
qjsc -e -o hello.c hello.js
cc -I/user/lib/quickjs/include hello.c /user/lib/quickjs/lib/libqjs.a -o hello
./hello
```

Add `-m` to compile an ES module. `qjs` can also append bytecode to a copy of itself, with no C
compiler involved:

```sh
qjs --compile hello.js --out hello
./hello
```

To embed the engine in your own C program, include `quickjs.h` and link `libqjs.a` the same way.

## How Motor OS differs

Processes use mlibc's native spawn, because Motor OS has no `fork`.

- `os.exec` supports `cwd`, `env`, `file`, `usePath`, `block: false`, and `stdin`, `stdout`, and
  `stderr` set to a regular file or to the parent's own stdio. Other descriptors cannot be passed
  to a child. `uid`, `gid`, and `groups` are rejected, since Motor OS has roles instead of Unix
  IDs.
- `os.waitpid` waits for one child or for any child (`-1`), with `WNOHANG`. Each child is reaped
  once, across all Workers. A blocking `os.exec` throws if another Worker reaps its child first.
- `os.kill` supports signal 0, `SIGTERM`, and `SIGKILL`, with Motor's permission checks. `SIGTERM`
  always terminates. Other signals to another process return `-ENOSYS`. There are no process
  groups.
- `std.popen` runs `/user/bin/rush -c` and returns a normal stream.
- `std.urlGet` runs `/user/bin/curl` with long options. HTTP is tested over loopback. HTTPS uses
  curl's normal certificate checks, but has not been tested end to end.
- Workers use pthreads. They wait through the runtime's poll and wake calls instead of pipes.
- `os.exePath()` returns an absolute path, also after a `chdir`.
- On EOF the REPL removes its stdin handler and saves history, as it does on Ctrl-D. A script's
  `os.setReadHandler` stays registered until the script removes it, including across an EOF read
  and a seek.

### Not available

- `os.pipe` returns `null`. `os.dup` and `os.dup2` return `-ENOSYS`.
- `os.symlink` and `os.readlink` fail, because Motor OS has no links. `os.lstat` works.
- Native `.so` modules cannot be loaded: everything is statically linked.
- `os.ttySetRaw` and `os.ttyGetWinSize` are missing. The REPL assumes 80 columns.
- `os.cputime` reports zero, and `os.utimes` is not implemented.
- The REPL takes one line at a time. Several lines pasted at once are run together and fail, as
  they do on Linux. Use a script file or `qjs -e` for bulk input.

Large regular expressions over wide Unicode ranges are much slower than on Linux. The cause is
mlibc's handling of allocations above 32 KiB; see [future work](plans/future-work.md).

## Build

The toolchain build, in [motor-os-toolchain](https://github.com/moturus/motor-os-toolchain), builds
QuickJS with the new Motor Clang and mlibc; this repository takes it from the native archive. There
is no fork. Instead, the toolchain repository names upstream tag `v0.18.0` and its commit in
`versions.sh` and holds the Motor patch, `patches/quickjs-0.18.0-motor.patch`. Its build:

1. clones the tag and checks that it is that commit;
2. builds a host `qjsc` from the unpatched source, applies the patch with `git apply --check` and
   `git apply`, and regenerates `gen/repl.c` from the patched `repl.js`;
3. compiles the Motor binaries with `-O2` and stages the `quickjs` overlay of the native archive.

This repository prepares the same source for the Test262 run below: the full gate's
`src/build-scripts/external-test-inputs.sh` clones the tag into `external-sources/quickjs-0.18.0`,
checks its commit and that it is clean, and applies the toolchain repository's patch to a copy in
`build/assembly/build/quickjs/src`.

To change the patch, apply it to a checkout of the tag, edit, and write the result back with
`git diff` into the toolchain repository. To move to a new QuickJS release, rebase the patch onto
the new tag and update `MOTOR_QUICKJS_VERSION` and `MOTOR_QUICKJS_REVISION` in its `versions.sh`.
Build a toolchain with it, then update the expected Test262 result below.

## Tests

- The Cargo harness in `src/sys/tests/toolchain` covers the language and modules, `qjsc` and
  standalone builds, processes, Workers, `popen`, HTTP over loopback, and the mlibc calls the port
  relies on. It is the only test of that platform layer.
- Its release Test262 case builds QuickJS's `run-test262` natively on a disposable standard image
  with the toolchain installed, then runs the full upstream configuration. It expects
  `Result: 40/82220 errors, 4802 excluded, 5736 skipped`, the same as Linux. Its value is in
  catching compiler and libc regressions.

The Test262 corpus is the `test262` submodule that the QuickJS tag pins.
`src/build-scripts/native-test-inputs.sh` fetches it before the VM boots into
`external-sources/test262-<revision>`. The VM run uses no Internet. The suite takes about 3.5
minutes on 4 vCPUs, against 35 seconds on the Linux host. Almost all of the difference is the
allocator issue above. Both cases run through `src/tests/full-native-test.sh` and the full gate in
each Motor role (Interactive and None); all sources and inputs are uploaded at test time.

## Related changes

- mlibc (`motor-os-rustc`, introduced in toolchain `x86_64-unknown-motor-1.99.1-2` and carried by
  current releases): spawn with file actions, wait for any child, `kill`, `popen` without `fork`,
  `ESPIPE` from `lseek` on streams, heapsort in `qsort`, execute bits in `open` and `fchmod`, and
  the executable-path call. See [libc](libc.md).
- The kernel marks a process as exited before it wakes its waiters, so `kill(pid, 0)` right after a
  reap reports `ESRCH`.
