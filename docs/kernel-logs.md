# Kernel logs and the serial console

Authoritative reference for kernel-log delivery through `sys-tty` and
`strobe`, for engineers maintaining the kernel console, `sys-tty`, or
`strobe`.

## Summary

Kernel log records -- the kernel's own records and every `SysRay::log` from
userspace -- reach `sys-tty` through a 64 KiB framed overwrite ring.
`sys-tty` also relays the console program's stdout and stderr, so a single
writer arbitrates all three streams before they reach the UART.

Logging is best-effort: where a guarantee would require disproportionate
complexity, simplicity wins. The design has two parts:

1. **Console arbitration in `sys-tty`.** One writer thread owns the UART
   transmit path. Application output is written in whole pipe-read chunks,
   and a chunk from one stream is never written inside an escape sequence
   begun by the other stream. Kernel log records prefer quiet gaps in
   application output, and the writer never splits one of its own chunks or
   records. Avoiding mid-repaint insertion is best-effort because stdio
   pipes carry neither `write()` nor repaint boundaries. Keyboard input is
   never delayed by output (RX and TX use separate locks). An incomplete
   ANSI sequence gets a 100 ms grace period when a log record or the other
   stream is waiting; at the deadline `sys-tty` cancels the sequence and
   writes what is waiting, intentionally disrupting the active TUI.
2. **File mode (`kernel-log:strobe`, the shipped default).** `sys-tty`
   forwards every kernel record byte-for-byte to `strobe`, which writes
   `/system/logs/kernel.log`. Only structurally classified WARN and ERROR
   records are also sent to the serial console; INFO, DEBUG, and
   unclassified/free-text records stay file-only. `strobe` rotates each
   tag's file at 4 MiB into `.prev` (and on reconnect); when the filesystem
   holding `/system/logs` has fewer than 50 MiB free, it deletes the oldest
   `.prev` file of any tag. Interactive sessions read the retained copy with
   `cat /system/logs/kernel.log` over SSH.

The UART performs two established wire translations (`SerialPort::send` in
`src/sys/sys-tty/src/serial.rs`): `\n` becomes `\n\r`, and backspace
(`0x08`) or DEL (`0x7f`) becomes backspace, space, backspace. Pipe EOF
removes the reader instead of busy-looping. Kernel panics switch back to raw
serial (`sys_panic_notify` in `src/sys/kernel/src/uspace/serial_console.rs`)
and bypass `sys-tty`, as do nested-logging fallbacks and raw serial writes
(such as `WDIAG` lines).

## Requirements

1. Bytes in one pipe read reach the wire contiguously, and a chunk from one
   stream is not written inside an escape or control sequence that the other
   stream began. Because stdout and stderr are byte-stream pipes, reads may
   split or combine application `write()` calls and expose no total write
   order; a pipe read is the only observable unit `sys-tty` can keep whole
   without a new terminal protocol.
2. A framed kernel log record is offered to each selected sink as one unit;
   bounded queues drop complete records rather than fragments. The in-memory
   ring overwrites on wrap. If `sys-tty` is lapped or a bounded output queue
   drops records, it detects the sequence gap or queue loss and emits one
   warning marker when possible.
3. The console writer gives an incomplete application escape or control
   string up to 100 ms to reach a scanner safe point once a console log
   record or a chunk from the other stream is waiting. At the deadline it
   emits `CAN` (`0x18`), `\r\n`, and the waiting output. Console logs may
   disrupt a TUI: all records use the console in console mode, while file
   mode limits this to WARN and ERROR records. Between complete sequences, a
   quiet window makes insertion between repaints likely without guaranteeing
   it.
4. Keyboard input is never delayed by output.
5. Logging remains best-effort. Losses `sys-tty` detects are marked when
   possible, but a successful UART write or `strobe` RPC is not a durability
   guarantee, and queued records are never re-routed. An out-of-memory write
   or flush failure in `strobe` is transient: `strobe` keeps a bounded
   backlog per connection, retries on its next drain, and counts overflow.
   Other write/flush errors lose the record on ordinary tags and switch
   `kernel.log` off. A failed file creation or rotation step is retried once
   a second: forever for `kernel.log`, ten times for other files before
   switching them off.
6. In file mode, every kernel record `sys-tty` receives is offered
   byte-for-byte to `/system/logs/kernel.log`, readable by Interactive
   sessions. Classification never filters or rewrites the file copy. Only
   structurally classified WARN and ERROR records also reach the console;
   unclassified and free-text records stay file-only. Pre-registration boot
   records remain serial-only.
7. The timing scanner consumes, removes, and rewrites no application byte;
   `sys-tty` remains the byte pump [tui.md](tui.md) describes, with the two
   UART translations above plus the explicit `CAN` and `\r\n` from
   requirement 3. In a console-bound log copy only, every ASCII `ESC` byte
   and every UTF-8 encoding of a C1 control is replaced by a safe
   diagnostic; the file copy is unchanged.

## Architecture

### Console arbitration

`sys-tty` runs an input/ring thread, one **writer** thread owning both
output pipes, in file mode one **forwarder** thread, and the main thread
waiting on the child.

- The **writer** is the only `sys-tty` thread that writes the UART. It reads
  both pipes nonblocking using native readiness polling and a registered
  wake source for messages. Console log records have a bounded handoff of
  their own; a full handoff drops complete records and never blocks the ring
  drain. `sys-tty`'s own few status lines queue unbounded. Each queued chunk
  or record is emitted whole.
- For each **screen batch**, the writer reads stdout, then stderr, into a
  4 KiB buffer (covering the entire 2 KiB console pipe ring; the pipe
  self-test verifies one read empties a full pipe). It emits stderr before
  the saved stdout chunk and finishes the batch before collecting another.
  Because the shell's foreground wait completes after publishing its child's
  stderr, sampling stderr *after* reading the next stdout prompt captures
  that command's remaining error text. Stderr gets precedence when both have
  bytes available, subject to framing rules. Two consequences are accepted:
  stdout written just before stderr appears after it when one batch samples
  both (likely on a busy UART), and framing outranks precedence (if a child
  leaves stdout inside a sequence, the shell's next prompt continues that
  sequence ahead of waiting stderr unless the 100 ms grace period expires).
- The pipes and one bounded batch provide **back-pressure** at the UART's
  roughly 14 KiB/s rate. An unfinished sequence requests further reads only
  from its owner, leaving the other stream's pending chunk in place; a saved
  stdout chunk does not wait forever for a continuously refilled stderr
  pipe. On child exit and on startup failures, `sys-tty` drains pipe tails
  and pending UART writes before reporting status and exiting.
- The **input/ring thread** never writes the UART. On every wake it drains a
  validated ring snapshot (see "Framed kernel ring") and hands records to
  the writer and, in file mode, the forwarder; then it reads the receive
  register under its own lock (`SERIAL1_INPUT`, separate from transmit lock
  `SERIAL1_OUTPUT`) and writes received bytes to the child's stdin. Slow
  UART output delays neither keyboard reads nor ring copies. A child that
  stops reading stdin can still apply input back-pressure to later
  input-thread work.

The writer starts before `sys-tty` prints anything. After registering the
kernel ring and launching the optional forwarder, `sys-tty` prints
`"  ... most services up at {:03}ms. Starting {}.\n\n"` (`main` in
`src/sys/sys-tty/src/main.rs`) immediately before spawning the console child,
so its timestamp reflects the actual initialization milestone.

The writer's policy uses constants in `src/sys/sys-tty/src/output.rs`:

- A screen chunk is written immediately unless the scanner is inside a
  sequence begun by the *other* stream (the writer tracks which stream owns
  the active non-ground sequence). Then it waits up to the **ANSI grace
  period** while chunks from the owning stream keep flowing.
- In console mode every log record is console-eligible; in file mode only
  structurally classified WARN and ERROR records are. An eligible record is
  written immediately if the screen has been quiet for the **quiet window**
  (30 ms); otherwise it is held.
- Held records flush when the screen goes quiet for 30 ms, or when the
  **hold bound** is reached (500 ms of holding, or 16 KiB held), whichever
  comes first.
- If the scanner is at ground, a ready flush or waiting chunk proceeds
  immediately. Otherwise the writer starts a 100 ms **ANSI grace period**.
  If application output reaches ground within 100 ms, the flush proceeds
  there. At the deadline the writer emits `CAN` (`0x18`), returns the
  scanner to ground, emits `\r\n`, and writes what was waiting, deliberately
  aborting the incomplete control function.
- At an ordinary safe-point flush, if the last screen byte was not a line
  end, the writer prefixes the log with `\r\n`. Neither sink appends a line
  end to a record that lacks one; subsequent output follows directly.
- Held log data is capped at 256 KiB. Beyond that, the oldest complete
  records are dropped and counted, and one marker
  (`[kernel log: N records dropped: console backlog]`) precedes the next
  flush.

The **scanner** is a minimal incremental ECMA-48 framing state machine over
the combined bytes reaching the terminal. It tracks ESC sequences with
intermediates (such as `ESC ( B`), CSI parameters and intermediates, OSC,
DCS, SOS, APC, and PM strings with BEL/ST terminators, and incomplete
multi-byte UTF-8 characters. It only reports whether insertion is
syntactically safe; it consumes and alters no application byte
(`src/bin/rmux/src/ansi.rs` lives in a binary crate and interprets actions,
so `sys-tty` keeps a smaller framing-only module). A forced `CAN` is fed
through the same state machine to return to ground before `\r\n`.

Before a log record goes to the console, `sys-tty` builds a console-only,
byte-oriented sanitized copy:

- every ASCII `ESC` byte (`0x1b`) becomes
  `[UNSAFE ASCII ESCAPE SEQUENCE DETECTED]`;
- every valid two-byte UTF-8 encoding of a C1 control, U+0080 through U+009F
  (`0xc2 0x80` through `0xc2 0x9f`), becomes
  `[UNSAFE C1 CONTROL CHARACTER DETECTED]`.

This neutralizes both 7-bit `ESC` forms and UTF-8 C1 forms (such as U+009B
CSI) while keeping surrounding text visible. Ring payloads are UTF-8, so raw
single-byte C1 bytes are not valid input. The scanner consumes the sanitized
copy normally; the file forwarder receives the original bytes unchanged.

### Framed kernel ring

The 64 KiB ring overwrites on wrap. Its control block (`KernelLogControl` in
`moto-sys`) holds two aligned, kernel-owned `AtomicU64` words: `generation`
and `end` (the cumulative byte count published by the kernel). `sys-tty`
only reads them; there is no userspace cursor for the kernel to trust.
Registration uses `SysObj::get` on `SysHandle::KERNEL` with URL
`serial_console:{buf_addr}:{ctl_addr}` and validates that the control block
is aligned and in mapped memory suitable for atomic access. The framing
layout and helpers live in `moto-sys`.

Each record has a fixed 8-byte header -- 16-bit magic/version (`"K1"`),
16-bit payload length, and wrapping 32-bit record sequence -- followed
immediately by the UTF-8 payload, with no padding or trailer. Maximum
payload is 65,528 bytes (64 KiB minus the header). One kernel logger call or
one `SysRay::log` call (capped at 256 bytes) is one record even without a
newline.

Under the kernel log lock, the kernel assigns the next sequence, stores the
odd `generation` with relaxed ordering, and executes a release fence before
touching ring bytes (a release store alone would not order subsequent writes
after it). It writes the header and payload with a two-piece copy across the
ring wrap boundary, stores the new `end` relaxed, stores the next even
`generation` with release ordering to publish bytes and `end`, and wakes
`sys-tty`. `generation` and `end` are written as `AtomicU64` stores through
the direct map, not `UserAddressSpace::copy_to_user`
(`src/sys/kernel/src/mm/user.rs`), whose runtime-length memcpy could tear an
8-byte word. The kernel never waits for `sys-tty` and may overwrite unread
records; the generation pair acts as a minimal seqlock.

An oversize payload or failed copy falls back to raw serial without
publishing to the ring; the kernel restores an even generation so a later
sequence gap makes the loss visible if another framed record follows.

The **ring drain** tracks its last published boundary and last delivered
sequence. Both ordinary and lapped reads use the same stable-snapshot
protocol: load `generation` with acquire ordering (returning if odd), then
load `end` relaxed. If the wrapping distance from the previous boundary fits
in the ring, copy it into a reusable linear 64 KiB staging buffer (in two
pieces if wrapped); if it exceeds the ring capacity, note a lap and copy
nothing. Then run `atomic::fence(Acquire)` and reload `generation` relaxed.
The sampled `end` and any copied bytes are accepted only if both generations
are equal and even.

On an odd first sample or mismatch, `sys-tty` discards the attempt, leaves
its boundary unchanged, services serial input, and resamples before sleeping
without spinning. On a stable lap, it discards the overwritten window and
resumes at `end` (a known record boundary) rather than adding trailers or a
backward walk. A stable ordinary copy is split into records; bad magic or a
length running past the copy indicates a layout bug, so `sys-tty` warns
once, discards the snapshot, and resumes at `end`.

On the next valid record, wrapping sequence arithmetic counts records
skipped by a lap, bad snapshot, oversize record, or failed copy, and
`sys-tty` emits one synthetic WARN record
`[kernel log: N records lost: ring overwrite]` before it (to the file in file
mode and to the console under the WARN policy). No path inserts separators
or converts UTF-8 after framing.

### File mode: forwarding to strobe

`sys-tty` does not write `/system/logs` directly, for three reasons:

- only System may create or rename entries there
  ([fs-permissions.md](fs-permissions.md)), whereas the shipped
  `sys-init.cfg` runs `sys-tty` as Interactive (`tty:/system/services/sys-tty`);
  only `tty:system:` or the `system-tty` kernel command-line option promotes
  it to System, and the console shell derives its role from `sys-tty`;
- System `strobe` alone creates and rotates log files
  ([tools.md](tools.md), [process-roles.md](process-roles.md), asserted by
  `logging::basic` in `src/sys/tests/systest/src/logging.rs`);
- `strobe` already creates files with the required permissions
  (`create_log_file` in `src/sys/strobe/src/io_thread.rs`).

In file mode `sys-tty` connects to `strobe` over `sys-log` with the reserved
tag `kernel`, using raw request types rather than installing a global `log`
logger. Connecting requires `CAP_LOG`; claiming canonical tag `kernel` or
submitting `CMD_LOG_RAW` also requires `CAP_IO_MANAGER`, verified against
the connection-bound peer at registration and on every raw request
(`process_connect_request` and `process_raw_log_request` in
`src/sys/strobe/src/logging.rs`). This prevents other `CAP_LOG` processes
from forging `/system/logs/kernel.log`. Only the forwarder thread touches
the `strobe` connection.

- **Records.** The Small IPC channel carries roughly 4 KiB of payload. A
  batch concatenates complete kernel records, splitting only at record
  boundaries without writing ring headers. `CMD_LOG_RAW` writes payload
  bytes verbatim and is accepted only on the `kernel` connection; ordinary
  `LogRequest` validation is unchanged.
- **Success semantics.** A successful RPC means `strobe` enqueued the bytes
  in its bounded in-process I/O queue, not that storage flushed them.
  `strobe` keeps a 64 KiB ordered backlog per connection and drains it after
  each record, on a 100 ms deadline whenever any connection has pending work
  or an unopened file (one shared deadline so a busy tag cannot starve a
  quiet one), and once more at disconnect. Anything still unwritten at
  disconnect is discarded and counted in a kernel-log line; `"stopped log"`
  is written only when nothing was lost. An out-of-memory drain error leaves
  unwritten bytes at the front (preventing duplicate writes), repeats a
  refused flush on its own, keeps the file open, and counts backlog
  overflows into `[kernel log: N messages dropped due to memory pressure]`
  (a WARN record for ordinary tags). Empty raw requests are no-ops.
  ERROR/WARN, raw records, and lifecycle headers request a flush (preserved
  while held); INFO, DEBUG, and TRACE do not. Any other write/flush error
  loses the record on ordinary tags (keeping the file open) or switches
  `kernel.log` off (discarding pending records with one diagnostic). Failed
  rotation steps keep their phase and retry at least 1 s later (reporting
  the first failure once): forever for `kernel.log`, ten times for other
  tags before switching them off.
- **File.** `/system/logs/kernel.log` uses standard strobe permissions
  (`rw-r-----`, readable by Interactive). `strobe`'s `"started log"` header
  carries UTC; `sys-tty`'s first raw request records
  `[kernel log: file forwarding started at {millis}ms since boot]\n`,
  captured at the same milestone as
  `"  ... most services up at {:03}ms. Starting {}."` so native tests can
  read boot latency without scraping the serial console. All kernel payloads
  follow byte-for-byte with original line endings and control bytes.
- **Rotation.** `strobe` rotates every tag at 4 MiB into `.prev` (replacing
  any older `.prev`) in addition to reconnect rotation, bounding each tag to
  roughly 8 MiB across current and previous files (`rotate_step` in
  `src/sys/strobe/src/io_thread.rs`). Rotation runs three persisted steps --
  rename, create with log permissions over a fresh `sys-io` connection, and
  open -- without rollback and without writing new records while rotating.
  First open runs the same steps to move any prior file aside. Without a
  size cap, a chatty debug build quickly fills the 256 MiB raw image
  partition (`src/imager/motor-os.yaml` sets `data_partition_size_mb: 32768`
  for `motor-os.qcow2` and `raw_data_partition_size_mb: 256` for raw
  `motor-os.img`); before per-packet DEBUG logging moved to TRACE, network
  load wrote `kernel.log` at roughly 200 KiB/s per thousand TCP segments/s.
- **Disk-space rule.** Before creating a log file (at connect or rotation),
  `strobe` reads `FsClient::mounts()` (`log_available_bytes` and
  `reclaim_previous_logs` in `src/sys/strobe/src/io_thread.rs`) and checks
  `cap - used` on the deepest mount containing `/system/logs` (root by
  default, or a writable `/system/logs` mount under a read-only root). Below
  50 MiB free, it deletes `.prev` files in `/system/logs`, oldest first by
  `modified` time, until 50 MiB are free or none remain. Live `.log` files
  are never deleted; if mount stats are unavailable, the check is skipped.
  On the 64 MiB `motor-os-base.img`, fewer than 50 MiB remain free once
  populated, so the rule evicts `.prev` files and retains only the current
  4 MiB file per tag.
- **Boot records.** Records emitted before ring registration stay on raw
  serial (there is no boot replay ring). The
  `"  ... most services up at {:03}ms. Starting {}."` status is `sys-tty`
  stdout emitted through the writer after ring registration and is also
  serial-only.

### Failure rules

- **Startup order and connect failure.** `sys-init` starts `sys-tty` first,
  then `strobe` (waiting up to 5 s for `strobe` to accept connections), then
  spawns configured services on a background thread (`main` in
  `src/sys/sys-init/src/main.rs`). Because `sys-tty` starts before `strobe`,
  the forwarder retries connecting to `sys-log` every 1 ms for up to 5 s
  (`CONNECT_DEADLINE` in `src/sys/sys-tty/src/forwarder.rs`), queueing
  records meanwhile. If `strobe` is absent or connect still fails after 5 s,
  the forwarder disables file mode, drops queued records (counted), prints
  one notice through the writer, and switches to effective console mode
  without retrying for that process lifetime.
- **Strobe stops answering.** `do_rpc(None)` is synchronous with no timeout,
  so a stalled `strobe` blocks only the forwarder thread. Its record queue
  caps at 1 MiB, dropping oldest records (counted); nothing is re-routed to
  the console, which still receives only WARN and ERROR records. If the RPC
  later completes, the file receives
  `[kernel log: N records dropped: file backlog]` before subsequent records.
- **Strobe rejects a request or disconnects.** On `E_OUT_OF_MEMORY` (or if
  batch-buffer allocation fails in `FileQueue::take_batch`), the forwarder
  keeps file mode enabled: it calls `rejected_batch` to drop the rejected
  batch and currently queued records, folds them into the drop counter for
  the next `[kernel log: N records dropped: file backlog]` marker, and
  continues forwarding. On disconnect or any other error, it disables file
  mode, drops its queue (counted), prints one notice through the writer, and
  falls back to console mode with no automatic reconnect.
- **Write failure after `strobe` accepts a batch.** Out-of-memory errors
  retain unwritten bytes for the next drain and count overflow. Any other
  write or flush failure switches `kernel.log` off permanently for that
  connection and discards pending records with one diagnostic.
- **Kernel panic.** The kernel switches back to raw serial.
- **`sys-tty` exit.** Teardown does not block indefinitely on a stalled
  forwarder; remaining file copies are best-effort.

### Console routing

In file mode, every received record goes to the file path and only
structurally classified WARN and ERROR records also go to the console
through arbitration; INFO, DEBUG, and unclassified/free-text records stay
file-only. In console mode, or after file mode is disabled, every record
goes to the console.

Classification inspects only the start of each framed record (never
searching inside the message) for two exact prefixes:

- Kernel (`Logger::log` in `src/sys/kernel/src/xray/logger.rs`):
  `{secs}:{millis} {cpu}: {LEVEL} {target}:{line} - {msg}`, with level
  padded to 6 characters (`ERROR  `, `WARN   `).
- Runtime (`MotoLogger::log` in `src/sys/lib/rt.vdso/src/util/logging.rs`
  and `src/sys/sys-io/src/logger.rs`):
  `{secs}:{millis}: {LEVEL} {file}:{line}: {msg}`, with unpadded level
  (`ERROR `, `WARN `).

Anything without one of those prefixes is unclassified. Synthetic loss and
file-failure notices from `sys-tty` are explicitly WARN and reach both
sinks. Framing prevents a newline-free record from merging with the next
record's prefix.

### Configuration

`sys-tty.cfg` (`img_files/motor-os-base/system/cfg/sys-tty.cfg`, shared by
both shipped images) is line-oriented like `sys-init.cfg`:

```text
# Retain kernel logs in /system/logs/kernel.log.
kernel-log:strobe
/user/bin/rush -l -i
```

Lines are trimmed; empty lines and whole-line `#` comments are ignored.
`kernel-log:` is the only option and must appear before the command;
duplicate options, unknown keys, and invalid values are errors. Exactly one
command line is required, with optional leading `NAME=value` environment
assignments followed by program and arguments. A legacy file with only the
command line defaults to `kernel-log:console`. Both `kernel-log:console` and
legacy config parsing are covered by `sys-tty --self-test`
(`src/sys/sys-tty/src/config.rs`); no separate `kernel-log:console` overlay
exists in `img_files/`.

### Debug builds: the write-back loop

In file mode `kernel.log` is written through `sys-io`. Three
successful-write diagnostics on that path would otherwise feed back into the
next flush and grow `kernel.log` forever:

- `std::fs::File::flush` is not a no-op on Motor OS: `File::flush` in
  `src/sys/lib/rt.vdso/src/rt_fs.rs` issues an FS flush RPC, where
  `motor-fs`'s `TxnLog` (`src/sys/lib/motor-fs/src/txn_log.rs`) records
  `Motor FS: flushing the Block Device.`;
- an unflushed write commits on timeout, recording
  `committing batch {txn_id} on timeout` in `txn_log.rs`;
- `moto-sdk`'s `BlockCache` (`src/sys/lib/moto-sdk/src/async_fs/block_cache.rs`)
  records `BD: flushed.` after a block-device flush.

All three are trace-level. Other sources on the write path were audited:
`sys-io`'s FS server (`src/sys/sys-io/src/runtime/fs.rs`) logs only on stat
misses and client refusals; `rt.vdso` logs only on open (costing a few lines
per rotation); netstack's per-packet lines do not write disk; `sys-tty` and
`strobe` run with null stdio (`main` in `src/sys/sys-init/src/main.rs`) and
emit only a handful of lines per boot. Because no automated test checks that
an idle VM's `kernel.log` stops growing, any new debug log on the write path
must be checked by hand.

### Debug builds: per-packet and per-operation lines

In file mode each kernel record wakes `sys-tty`, crosses IPC to `strobe`,
and appends to `kernel.log` through `sys-io`'s filesystem service. A DEBUG
line on a per-packet, per-task-poll, or per-file path therefore adds disk
work to the service every client waits on. `sys-io` previously logged ~30
such lines per TCP segment and two per file created, making a 25 MiB,
2,439-file tar stream over SSH take 70 to 488 seconds on a debug image;
moving them to TRACE cut it to 12 seconds.

Accordingly, per-operation diagnostics remain trace-level in `sys-io`
(`runtime/net/device.rs`, `runtime/net/socket/tcp.rs`, `runtime/net.rs`,
`runtime/fs.rs`), `motor-fs` (create/move/delete), `moto-sdk`
(`async_runtime/local_runtime.rs`, `io/net/channel.rs`, `io/net/tcp.rs`),
and `rt.vdso` (`rt_fs.rs`, whose per-open lines go to stderr and thus across
SSH). Once-per-connection, per-mount, and error diagnostics stay at DEBUG.
To inspect a debug build's volume, count `/system/logs/kernel.log` by source
location.

### Boundaries

- [tui.md](tui.md): `sys-tty` removes or rewrites no application byte beyond
  the two UART translations and takes no part in terminal sizing. The
  scanner affects timing only; `CAN` and `\r\n` are inserted output, not a
  rewrite.
- Kernel log text formats, per-record wakes, the 256-byte `SysRay::log` cap,
  panic raw serial, and nested-log fallback stay as documented above.
- Roles and permissions: `sys-tty` runs Interactive by default, `strobe`
  remains the sole writer of `/system/logs`, `CAP_LOG` keeps its ordinary
  meaning, and `CAP_IO_MANAGER` guards the reserved `kernel` stream.
- `russhd` has its own independent terminal relay.

## Testing

Tests run natively on Motor OS via `systest`, `sys-tty`, and `strobe`
self-tests. `sys-tty` remains a single binary crate (`src/sys/sys-tty/src/main.rs`)
with three internal test flags checked before reading configuration or
registering the UART: `--self-test` (exercising the production scanner,
config parser, forwarder queue, sanitizer, writer, and ring-drain modules in
memory), `--pipe-self-test`, and its helper `--output-test-child`.
`systest`'s `sys_tty.rs` invokes both `--self-test` and `--pipe-self-test`.
The ring framing helpers live in `moto-sys`, which `systest` links directly.

Framed ring (`systest` `kernel_log.rs` and `sys-tty --self-test`):

- `moto-sys` helper tests cover the 8-byte header, empty and newline-free
  payloads, exact 65,528-byte maximum and oversize rejection, wrapped
  records decoded from a linear copy, control-block alignment, odd/even
  generations, wrong magic/length, wrapping sequence arithmetic, and
  complete-record decoding;
- deterministic snapshot tests simulate a producer before, during, and after
  a two-piece copy across ordinary and lapped paths, verifying whole-record
  snapshots and exact sequence-gap loss counts;
- `sys-tty`'s drain self-test decodes multiple records, emits the exact
  overwrite marker on a gap, and rejects an odd/in-progress generation.

Console arbitration:

- `sys-tty --self-test` covers ESC intermediates, CSI, OSC, DCS, SOS, APC,
  PM, split BEL/ST, malformed sequences, split UTF-8, stdout/stderr
  ownership, 30 ms quiet window, 500 ms / 16 KiB hold bounds, 100 ms `CAN`
  deadline, bounded queue markers, interleaved stdout/stderr/log chunks, and
  all `ESC` / 32 UTF-8 C1 sanitizer cases (verifying console sanitization
  and byte-for-byte file preservation);
- `sys-tty --pipe-self-test` covers stderr arriving during a stdout read,
  bounded batches with both streams busy, owner continuations (including a
  prompt passing waiting stderr), one-read full-pipe drain, unread EOF
  tails, UART completion, and pre-poll wakes;
- `cross-test.sh`'s System-console phase (`cross_system_console`, run on
  Cloud Hypervisor and Firecracker with `--system-tty` and skipped on QEMU)
  tests short stderr bursts and one larger than 16 KiB against a unique
  next-prompt marker with a blocking stdin handshake. Because the standard
  image logs to `strobe`, only whole WARN and ERROR records may appear
  between chunks on lines of their own. The host checker also validates
  fixed transcripts for early prompts, missing lines, unexpected prefixes,
  and log records in each position.

File mode (with shipped `kernel-log:strobe`):

- `systest` (`kernel_log.rs`) emits ERROR, WARN, INFO, DEBUG, unclassified,
  newline-free, and multi-line records and verifies them byte-for-byte in
  `kernel.log{,.prev}` as an Interactive process;
- `sys-tty --self-test` verifies WARN/ERROR route to both sinks while
  INFO/DEBUG/unclassified go only to the file sink, that unsafe WARN records
  reach the file unchanged while console output sanitizes `ESC` and C1, and
  covers forwarder backlog drops, OOM batch rejection, recovery markers, the
  disabled/no-retry state, and config parser cases;
- `systest` (`logging.rs`) verifies an ordinary `CAP_LOG` client cannot
  claim `kernel` or send `CMD_LOG_RAW`, and floods both `kernel.log` and an
  ordinary tag past 4 MiB to verify `.prev` creation and size bounds;
- `/system/services/strobe --self-test` (`src/sys/strobe/src/io_thread_tests.rs`,
  invoked by `cross-test.sh`) covers empty raw records, short writes and
  memory-pressure refusals without replay, flush levels, draining backlogs
  before disconnect, permanent write failure switching `kernel.log` off
  while ordinary tags keep running, and failed rotation retry timing (1 s
  interval, 10 retries for ordinary tags, unlimited for `kernel.log`, drain
  deadline armed while unopened). Although the OOM killer and
  `systest system-oom-tests` are implemented, no live strobe-backlog squeeze
  test currently runs against them, and mid-rotation OOM remains covered by
  inspection;
- disk-space eviction is exercised by `logging::read_only_root_rotation`
  (`src/sys/tests/systest/src/logging.rs`) during the read-only root
  block-mounts phase of `cross-test.sh`, using the 16 MiB writable
  `/system/logs` mount to confirm `.prev` deletion follows that mount's
  free space even when root has ample free blocks.

Boot latency is checked natively in release builds by
`systest kernel-log-boot` (`kernel_log::boot_latency` in
`src/sys/tests/systest/src/kernel_log.rs`, run on a fresh boot by
`cross-test.sh` and `core-test.sh`), which reads the boot preamble timestamp
from `kernel.log` and asserts at most 3,000 ms. Debug builds skip this check
because DEBUG-record volume rotates the preamble out of both files before
`systest` runs.

`src/tests/full-native-test.sh` runs `systest` on Motor OS (executing
`sys_tty`, `kernel_log`, and `logging`). Per `AGENTS.md`, the core OS patch
gate is `src/tests/core-test.sh` (three debug and three release runs),
alongside `src/tests/full-test.sh`.
