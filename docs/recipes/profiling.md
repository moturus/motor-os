# Profiling Motor OS applications

While most standard profilers do not work with Motor OS yet, you can instrument a Motor OS binary
with the `tracing` crate and turn its trace into a flame graph on the host—enough to diagnose,
for example, the causes of high CPU contention.

## Instrument the code

* Add `tracing` to the crates you want to instrument:
  `tracing = { version = "0.1", default-features = false, features = ["attributes"] }`.
* Add `use tracing::instrument;` to the modules you want to instrument and put
  `#[instrument(skip_all)]` on the functions you want to see
  ([docs](https://docs.rs/tracing/latest/tracing/attr.instrument.html)).
* Wrap code blocks inside functions with
  `tracing::trace_span!("name").in_scope(|| { /* ... */ });`
  ([docs](https://docs.rs/tracing/latest/tracing/struct.Span.html#method.in_scope)).
* Add the following to your binary's `Cargo.toml`:

```toml
tracing = "0.1"
tracing-subscriber = "0.3"
tracing-flame = "0.2"
```

* In the binary, wrap the region you want to profile. Write the trace somewhere an Interactive
  program can create files, such as `/user/tmp` (`/` has default mode `rwxr-xr-x`, so Interactive
  and None cannot write directly to `/`):

```rust
use tracing_flame::FlameLayer;
use tracing_subscriber::prelude::*;

const FNAME: &str = "/user/tmp/profile.folded";
let (flame_layer, guard) = FlameLayer::with_file(FNAME).unwrap();
tracing_subscriber::registry().with(flame_layer).init();

tracing::info_span!("profiling_root").in_scope(|| {
    /* place the code you want to profile here */
});
core::mem::drop(guard); // writes the trace to the file
```

## Collect and visualize

* Run your binary in Motor OS.
* From the Motor OS checkout on your Linux host, copy the trace out:

```sh
scp -P 2222 -o IdentitiesOnly=yes -i vm_images/release/test.key \
  motor@192.168.4.2:/user/tmp/profile.folded .
```

* Install Inferno and generate the flame graph:

```sh
cargo install inferno
cat profile.folded | inferno-flamegraph > profile.svg
```

`profile.svg` is your binary's CPU profile flame graph. `profile.folded` is a plain text file;
you may need to edit it by hand or adjust Inferno's options to make the graph more readable.

## Built-in microbenchmarks

`systest` carries built-in measurement and stress tools next to its test suite. Default `make`
(`base.img main.img`) does not build `systest`, and `systest` does not ship in either image.
Build and upload it from the Motor OS checkout first:

```sh
make BUILD=release systest
scp -P 2222 -o IdentitiesOnly=yes -i vm_images/release/test.key \
  build/bin/release/systest motor@192.168.4.2:/user/tmp/systest
```

A bare `systest` runs the test suite only; each tool has its own subcommand and prints to stdout.

### wake-bench

```sh
/user/tmp/systest wake-bench
```

Measures a cross-thread wake/wait hop: ns per roundtrip and per hop for the kernel's three wake
shapes (`wake()` then `wait()`, `wait(wake_target)`, `wait(swap_target)`), with the two threads
unaffined, on the same CPU `(1,1)`, and on different CPUs `(1,2)`. Both `same cpu (1,1)` and
`diff cpu (1,2)` require at least three guest CPUs (`ncpus >= 3`); with fewer than three CPUs,
only `unaffined` runs.

It is the first number to check on a new host or hypervisor: a synchronous file operation costs
several such hops, and on KVM a cross-CPU hop is about 1 us with the kernel's idle polling and
about 25 us without it (an IPI exit plus a halted vCPU wake-up).

### fs-bench

```sh
TMPDIR=/none/dev /user/tmp/systest fs-bench [prefix]
```

Measures file I/O per phase: cache-hot sequential reads of 4 KB, 16 KB, 64 KB, and 1 MB
(`hot_seq_4k` .. `hot_seq_1m`), hot random 4 KB reads (`hot_rand_4k`), writes with 1 MB, 64 KB,
and 4 KB chunks (`write_1m`, `write_64k`, `write_4k`), cold reads that go to the device
(`cold_seq_4k`, `cold_seq_1m`, `cold_fs_read`, `cold_rand_4k`), `open_close`, and `stat`.

Each phase prints `us/op` and `MB/s` alongside the counters that explain them: wait/wake syscalls
and page maps/unmaps of `sys-io` and the benchmark process, kernel IRQs and wake-up/TLB IPIs,
block cache hits/misses/dedup/readahead and device reads/writes, and CPU time per CPU. A prefix
runs only matching phases (for example `TMPDIR=/none/dev /user/tmp/systest fs-bench hot_seq`),
except `write_1m` and `write_64k` always run because the cold phases read the files they leave.

`fs-bench` creates its files under `TMPDIR`. Do not use `/user/tmp` or `/none/tmp` when
benchmarking disk-backed `motor-fs`: every role's `tmp` directory is mounted as RAM-backed
`memfs` (`sys-fs.toml`), so cold reads never hit the block device and `sys-io`'s block-cache and
device counters stay zero. Point `TMPDIR` at a writable `motor-fs` directory such as `/none/dev`.
Wait a few seconds after boot so `sys-io`'s statistics provider has registered.

### alloc-bench

```sh
/user/tmp/systest alloc-bench
```

Profiles the process allocator (`frusa` in `rt.vdso`; see [frusa.md](../frusa.md)) across
retained 64-byte populations (16,384 and 65,536 live objects, freed in insertion or random
order), immediate fixed-size alloc/free (64 B on 1 and all CPUs; 4 KiB on all CPUs), immediate
random-size alloc/free up to 4 KiB (1, 2, and all CPUs), a 64-byte FIFO queue (depth 64), rings
of 4,096 live random-size objects (1 and all CPUs), and a cross-thread producer/consumer pair.

### close-race

```sh
/user/tmp/systest close-race [iters]
/user/tmp/systest close-race-child [iters]
```

Reproduce loopback TCP close ordering: a server accepts, reads `ping`, writes `pong`, and drops
the stream; the client must read `pong`, never `ConnectionReset`. `close-race` keeps everything
in one process on one listener (default 2000 iterations; pass a smaller count for a quick check).
`close-race-child` binds a fresh listener per iteration and spawns a child process for the client
(default 200 iterations; needs `CAP_SPAWN`, which a shell child holds). Both print `ok`,
`ConnectionReset`, and `other` counts (`close-race` also prints `timeouts`).

### Reading counters directly

For your own experiments, `stats get` reads the same kernel and `sys-io` counters. Metric IDs
must be numeric (look them up with `stats list`, not by metric name):

```sh
stats list
stats get 1::1       # kernel-scope counters (sched.poll_hit, sched.ipi_elided, IRQs)
stats get 1::2       # per-process kernel counters for sys-io (sys_cpu_waits, sys_cpu_wakes)
stats get 1:56:1     # single bare value (metric 56 = sched.poll_hit at scope 1)
stats get 2          # all sys-io filesystem and network counters
```

Read counters before and after a run and take the difference.

## Other benchmarks

### rnetbench

`rnetbench` (`src/bin/rnetbench`) measures TCP between the VM and the host. Default `make` does
not build it and images do not ship it. Build and upload it from the Motor OS checkout:

```sh
make BUILD=release rnetbench
scp -P 2222 -o IdentitiesOnly=yes -i vm_images/release/test.key \
  build/bin/release/rnetbench motor@192.168.4.2:/none/tmp/rnetbench
```

Start the server in the VM (port 40000 by default; `-p` changes it):

```sh
/none/tmp/rnetbench --server
```

Run the client on the host from `src/bin/rnetbench`:

```sh
cargo run --release -- --client 192.168.4.2:40000
```

The client runs three phases of `-t` seconds each (default 5): a round-robin exchange of 64-byte
messages (iterations per second and usec per round trip), then client-to-server and
server-to-client throughput in MiB/s, over `-P` parallel streams (default 1) with `-b` bytes of
application buffer (default 1024 with random write sizes, stressing per-write costs; 65536
measures the pipe). `--flow-bytes N --flow-count M` (default 200) replaces the three phases with
fresh server-to-client connections carrying `N` bytes each and prints transfer-time percentiles,
measuring what a connection's opening round trips cost. Read the round-trip line first: it gauges
host interference, and throughput numbers are comparable only between runs whose round-trip
latency agrees.

### crossbench

`crossbench` (`src/sys/tests/crossbench`) is a file benchmark that also builds for Linux, so a
guest run can be compared with the host filesystem. Build and upload the Motor OS binary from the
checkout:

```sh
make BUILD=release crossbench
scp -P 2222 -o IdentitiesOnly=yes -i vm_images/release/test.key \
  build/bin/release/crossbench motor@192.168.4.2:/user/tmp/crossbench
```

Run it in the VM against a file on disk-backed `motor-fs` such as `/none/dev/cb.dat` (not
`/user/tmp`, which is RAM-backed `memfs` and invalidates comparisons with a disk-backed host
filesystem):

```sh
/user/tmp/crossbench -f /none/dev/cb.dat -i 500
```

`crossbench` runs three phases in order: it creates a 20 MB file (sequential write throughput),
performs `-i` aligned random 4 KB reads (default 100, printing latency mean, standard deviation,
min, max, percentiles in usec, and throughput), and finally reads the 20 MB file sequentially
(sequential read throughput). On Linux, `crossbench` opens the file with `O_DIRECT`; on Motor OS,
`open_direct` calls `std::fs::File::open` without bypassing `sys-io`'s block cache, so keep that
difference in mind when comparing guest and host results.

On the host, run `cargo build --release` in `src/sys/tests/crossbench`, then run the same command
line against a file on the host.

### Numbers printed by the systest suite

The `systest` suite itself prints several timings while checking them against sanity bounds:
`test_syscall` (ns per no-op syscall), `test_ipc` (ns per synchronous IPC round trip),
`bench_thread_swap` (ns per handoff through `wait(swap_target)`), `bench_page_faults` (ns per
first-touch page fault), `test_liveness` (scheduling latency p50/p99/max in ms with busy
background threads), `io_channel::test_ping_pong` (ns per `io_channel` round trip), and
`test_udp_large_packets` (usec per UDP round trip).

Run the suite the way `full-test.sh` and `core-test.sh` do for Interactive (`rt.vdso` already
sets `TMPDIR=/user/tmp`, and `0x3ec` adds `CAP_SPAWN_DETACHED` on top of `FULL_RUN_CAPS=0x3cc` so
detached-spawn tests also run) and grep the numbers out:

```sh
MOTOR_OS_CAPS=0x3ec /user/tmp/systest
```

(`MOTOR_OS_CAPS=0x3cc` runs the suite without the detached-spawn tests, as `stress-soak.sh`
does.)

### Reproducers and stress probes

Additional `systest` subcommands drive specific workloads and past bug shapes (see their doc
comments in `src/sys/tests/systest/src`):

* `systest test-tcp-shutdown-repro` — runs 96 concurrent TCP backpressure/shutdown exchanges and
  reports how many lost data.
* `systest stdio-poll-stress <poll_stress|read_stress|child_stress> <rounds>` — runs a long soak
  of stdin/stdout polling races for `<rounds>` iterations.
* `systest udp-rebind-soak <rounds>` — repeats the UDP close/rebind race test for `<rounds>`
  rounds.
* `systest futex-stress [seconds] [phase]` — multi-threaded synchronization stress across eight
  phases (`mutex`, `condvar`, `pingpong`, `timeouts`, `wake-all`, `park`, `rwlock`, `barrier`;
  default 30 seconds) with a 30-second stall watchdog that prints every raw-futex waiter.
* `systest wireguard-measure <pid> <endpoint>` — runs `rnetbench` (placed next to `systest`)
  against `<endpoint>` with 64-byte and 64 KiB buffers and reports CPU, wait, and wake deltas for
  `<pid>` plus `sys-io`'s `net.ip_device.*` counters.

## Observing a running system

`top`, `ps`, `pstat`, `free`, and `uptime` show CPU and memory per process; `time CMD` times a
command; `ss` lists the TCP sockets `sys-io` knows. `stats list`, `stats providers`, and
`stats get [-h] <provider_id>[:<metric_id>][:<scope_id>]` read any metric from any provider:
`<metric_id>` is a numeric ID from `stats list` (omit it to read every metric at that scope).
Provider `1` is the kernel (scope `0` is the system-wide aggregate, scope `1` is kernel-level
counters, and a PID selects a process, so `stats get 1::1` reads kernel counters and
`stats get 1::2` reads the kernel's view of `sys-io`—its syscalls, waits, wakes, and page maps)
and provider `2` is `sys-io` (`stats get 2` reads `sys-io`'s own filesystem and network
counters).

For a hung or slow process, `/user/bin/dev/mdbg print-stacks PID` prints every thread's stack as
addresses (`mdbg` comes from the native toolchain archive and is not present in the base or
standard image until installed). `addr2line` against the unstripped binary under `build/obj`
turns those addresses into symbols (see [docs/tools.md](../tools.md)).
