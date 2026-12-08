# WebAssembly on Motor OS

The native toolchain archive includes Javy 9.1.0, Wasmi 1.1.0, and full and runtime-only
Wasmtime 50.0.0. Javy also uses v50 Wizer through its Wasmi backend. Javy compiles JavaScript into
a WebAssembly module containing the [QuickJS](quickjs.md) runtime. Wasmi interprets that module
using the Motor OS port's WASI Preview 1 support. Wasmtime compiles and executes native code in the
same process; its runtime-only build loads compatible precompiled artifacts without linking a
compiler.

## Installed files

| Path                                           | Contents                                        |
| ---------------------------------------------- | ----------------------------------------------- |
| `/user/bin/dev/javy`                           | JavaScript-to-WebAssembly compiler.             |
| `/user/bin/dev/wasmi`                          | WebAssembly interpreter and command runner.     |
| `/user/lib/javy/plugins/default.wasm`          | Default QuickJS plugin (also embedded in Javy). |
| `/user/lib/javy/sources.txt`, `SHA256SUMS`     | Javy provenance, revisions, and file checksums. |
| `/user/bin/dev/wasmtime`                       | Native `run`/`serve`/`compile` with Cranelift.  |
| `/user/bin/dev/wasmtime-rt`                    | Runtime-only: precompiled execution with WASI.  |
| `/user/lib/wasmtime/sources.txt`, `SHA256SUMS` | Wasmtime build provenance and checksums.        |
| `/user/lib/www/wasm.html`                      | This guide (toolchain HTML documentation).      |

The toolchain build builds the four tools, and the native toolchain archive carries them, along
with the HTML documentation, for installation onto the standard image.
`/user/lib/javy/plugins/default.wasm` is installed for explicit plugin selection and dynamic
modules in addition to being embedded in Javy. The toolchain builder compiles
this plugin from the Javy checkout's locked sources. The Linux reference tests
use the plugin from the native archive.

## Running Wasmtime

All four tools and their compile, run, plugin, and serve workflows run as None, Interactive, or
System, with the caller's ordinary capabilities. None-role masks `MOTOR_OS_CAPS=0`, `0x100`,
`0x200`, and `0x300` remain sufficient for read-only, network, filesystem-write, and combined
access respectively. Raw `run` needs no filesystem-write capability. `compile` needs `CAP_FS_WRITE`
(`0x200`) to write its output. Loading a compiled artifact needs `--allow-precompiled`; only load
trusted artifacts from a matching build and configuration. Native Motor artifacts are specific to
Motor, and are not interchangeable with Linux artifacts. Explicit `--target pulley64` selects
Pulley in either CLI.

Wasmtime and Wasmi use sparse lazy mappings for linear memory: only the pages a guest touches use
RAM. Wasmtime reserves the declared maximum up to the addressable range: 4 GiB for memory32 and the
kernel's 1 TiB allocation limit for memory64. Growth within that reservation does not move or copy
memory. Wasmi retains its 4 GiB per-memory capacity. Under physical memory pressure, Motor OS parks
valid faults and selects eligible processes for OOM killing, newest None-role processes first, then
Interactive processes. The runtime or another eligible process may be killed; allocation floors and
recovery are described in [OOM handling](oom-handling.md). `-W max-memory-size` and
`-W max-memories` bound a Wasmtime guest as upstream. Store limits use upstream defaults and
explicit `-W max-instances`, `-W max-tables`, and `-W max-table-elements` overrides, with no
Motor-only caps. `-W timeout=DURATION` interrupts a guest compiled with epoch interruption.

Both Wasmtime CLIs run asynchronous calls, such as each `serve` request, on fiber stacks that are
lazy guarded mappings: a stack uses RAM only for the pages it touches, and, as on Linux, their
number is not limited. `serve` behaves as upstream: up to 1,000 concurrent requests and connections
by default (`--max-concurrent-requests`, `--max-concurrent-connections`), no default request
deadline, no header-read or idle timeout, and exit on any accept error. A request deadline needs
`-W timeout` and an artifact compiled with epoch interruption: a server with a timeout refuses
artifacts compiled without epochs, and a server without one refuses artifacts compiled with them.

Outgoing HTTP and guest sockets use independent WASI grants. `run -S http` enables HTTP imports;
`serve` enables them automatically, including outgoing requests. `-S inherit-network`, `tcp`,
`udp`, and `allow-ip-name-lookup` control guest socket access. Turning those socket options off
leaves outgoing HTTP available when HTTP is enabled. Both paths require the process's `CAP_NET`
(`MOTOR_OS_CAPS=0x100`, optionally combined with filesystem write access).

WASI p3 remains experimental and is enabled by the build's `component-model-async` feature, as
upstream. `-S p3=n` disables its imports.

## Differences from Wasmtime on Linux

The tools are built from Motor OS branches of their upstream repositories: `moturus/wasmtime`
branch `motor-50.0.0`, `moturus/javy` branch `motor-9.1.0`, and `moturus/wasmi` branch
`motor-1.1.0`. The toolchain build follows those branches and records the built revisions in the
two `sources.txt` files; the main tree builds the Wasmtime test fixtures from the recorded
revision. Each fork's `MOTOR.md` describes its port. The ports keep upstream behavior and defaults
wherever Motor's APIs allow: store limits, p3 enablement, HTTP concurrency and deadlines, the TCP
write budget, and artifact versioning are all upstream's. What differs is forced by the platform:

- Native code lives in executable mappings the runtime owns. The kernel maps fresh pages twice into
  the calling process, once read-execute and once read-write; Wasmtime copies the compiled code
  through the writable alias, unmaps it, and keeps the executable alias until the module is
  dropped. No mapping is ever writable and executable at once, and there is no in-place protection
  change, so Wasmtime's code-editing hook (`unpublish`) reports an error; the installed CLIs do not
  use it. Freshly compiled and deserialized code take the same path.
- Bounds checks and traps are explicit checks compiled into the native code, since Motor OS has no
  Unix signal handlers. Module data is copied into linear memory at instantiation, with dense data
  segments coalesced at compile time, instead of mapping a copy-on-write image of the module.
- Linear memories and fiber stacks are the lazy mappings described above. A reservation never
  moves, so growth stays within the declared maximum or the address limit.
- WASI directory handles name paths below a preopen rather than open directory objects: a renamed
  directory is not followed, and a replacement under the same name is reached. Open files keep
  their native object. There are no symlinks, hard links, or settable timestamps, and a guest
  writing to a standard output whose reader has gone does not see `EPIPE`.
- Sockets use sys-io directly. TCP keepalive is always on, with fixed 20 s probes and 15 retries:
  disabling it is reported as unsupported, and timing changes are accepted but read back as the
  fixed values. A TCP socket cannot bind a wildcard address to an ephemeral port or connect after
  an explicit bind, a wildcard UDP bind selects one local address, UDP has no buffer-size options,
  sending to a closed UDP receiver reports no error, and an accepted socket may report a larger
  buffer than its listener requested because sys-io rings only grow.
- Outgoing TLS trusts the system bundle `/system/cfg/ssl/ca-certificates.crt` instead of roots
  compiled into the binary. Clocks and randomness use Motor APIs.

## Run the example

In a standard VM with the toolchain installed:

```sh
mkdir -p /none/dev/wasm
cd /none/dev/wasm
cat > hello.js <<'JS'
console.log('Hello from WebAssembly on Motor OS!');
const squares = [1, 2, 3, 4].map(n => n * n);
console.log(JSON.stringify({squares, total: squares.reduce((a, b) => a + b, 0)}));
JS
/user/bin/dev/javy build hello.js -o "$TMPDIR/hello.wasm"
/user/bin/dev/wasmi "$TMPDIR/hello.wasm"
```

The same Wasm can run directly with Wasmtime, or be compiled once and loaded by either Wasmtime
CLI:

```sh
/user/bin/dev/wasmtime run "$TMPDIR/hello.wasm"
/user/bin/dev/wasmtime compile "$TMPDIR/hello.wasm" -o "$TMPDIR/hello.cwasm"
/user/bin/dev/wasmtime-rt run --allow-precompiled "$TMPDIR/hello.cwasm"
```

`wasmtime serve handler.wasm` likewise compiles a WASI HTTP component and serves it directly. There
is no packaging step or separate runtime executable to generate.

Expected output:

```text
Hello from WebAssembly on Motor OS!
{"squares":[1,4,9,16],"total":30}
```

These commands inherit the shell's role and use its writable `TMPDIR`: `/user/tmp` for Interactive,
`/system/tmp` for System, and `/none/tmp` for None. To explicitly select None from a more
privileged shell, use `MOTOR_OS_CAPS=0x200` for Javy and `wasmtime compile`, `MOTOR_OS_CAPS=0` for
the runners, and replace the output paths with `/none/tmp/hello.wasm` and `/none/tmp/hello.cwasm`.
The default plugin is embedded, and the example runs offline. Edit `hello.js` and repeat the
commands to try changes.

See [Building Motor OS](build-motor-os.md#webassembly-tools-and-installed-tool-checks) for image
construction and the focused installed-tool checks, and [capabilities](caps.md) for the masks.

## Tests

The test inputs (the TypeScript workload, the Linux identity digests, two custom Javy plugins, and
the precompiled Wasmtime fixtures) are not installed in the toolchain archive;
`src/tests/cross-test.sh` uploads them to `/none/dev/wasm-tests` on disposable VMs during tests.
The low-RAM qualification keeps these fixtures and retained outputs on disk; the tools' None-role
`TMPDIR` still uses memfs at `/none/tmp`.

`src/tests/full-native-test.sh` runs the installed-tool Cargo harnesses on Motor.
`src/tests/cross-test.sh` compares host and guest output bytes, qualifies the installed release
tools at 256 MiB on a disposable standard-image copy, and checks Wasmtime service masks and the
process-role matrix. QEMU skips the System-role cases; Firecracker skips installed development
tools. Both runners are included in `src/tests/full-test.sh`.
