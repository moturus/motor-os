# Process capabilities

Each Motor OS process has an immutable `u64` capability mask, assigned when the
process is created. Set bits authorize operations in the kernel and userspace
services. The definitions and default child policy live in
[`moto_sys::caps`](../src/sys/lib/moto-sys/src/caps.rs).

A process cannot change its own capabilities. It can request a capability mask
for a new child, subject to the kernel's grant rules. Environment variables used
to request a child mask do not confer authority on the caller.

## Running untrusted commands

To run a command—or switch to a **None**-role shell—from an Interactive (or
System) session, prefix it with `untrusted` (`/user/bin/untrusted`):

```sh
untrusted rush           # start a None-role shell (light-green prompt)
untrusted <command> ...  # run a single command in the None role
```

`untrusted` runs the command with `MOTOR_OS_CAPS=0x324`
(`CAP_SPAWN | CAP_SPAWN_DETACHED | CAP_NET | CAP_FS_WRITE`): no `CAP_SYS` or
`CAP_INTERACTIVE`, so the process can write only under `/none` and cannot read
private `/user` or `/system` files. For tighter sandboxes (for example, no
network or no filesystem writes), set `MOTOR_OS_CAPS` explicitly, such as
`MOTOR_OS_CAPS=0 <command>`.

## Defined capabilities

Combine capabilities with bitwise OR (`|`).

| Capability           | Bit | Mask    | Authority                                               |
| -------------------- | --- | ------- | ------------------------------------------------------- |
| `CAP_SYS`            | 0   | `0x01`  | System role, handle/PID kill protection, broad spawn grants. |
| `CAP_IO_MANAGER`     | 1   | `0x02`  | MMIO, serial console (COM1), strobe `kernel` log tag, PID-kill protection. |
| `CAP_SPAWN`          | 2   | `0x04`  | Spawn child processes (`CMD_SPAWN` and kernel checks).  |
| `CAP_LOG`            | 3   | `0x08`  | Submit records to kernel log and strobe's log channel.  |
| `CAP_SHUTDOWN`       | 4   | `0x10`  | Shut down the system.                                   |
| `CAP_SPAWN_DETACHED` | 5   | `0x20`  | Spawn detached children that outlive the spawner.       |
| `CAP_INTERACTIVE`    | 6   | `0x40`  | User authority (Interactive role unless `CAP_SYS`).     |
| `CAP_VSOCK`          | 7   | `0x80`  | Create/listen on native virtio-vsock (needs `CAP_NET`). |
| `CAP_NET`            | 8   | `0x100` | Use sys-io's network API (TCP/UDP/ICMP/loopback/vsock). |
| `CAP_FS_WRITE`       | 9   | `0x200` | Modify the filesystem and use file locks via sys-io.    |

`CAP_SYS` does not imply that the other bits are set. Operations that check a
particular bit still require it: for example, a System process needs `CAP_SPAWN`
to spawn a child and `CAP_SHUTDOWN` to shut down. Its broader authority over
other bits applies to granting capabilities at spawn, with the `CAP_VSOCK`,
`CAP_NET`, and `CAP_FS_WRITE` exceptions described below. It does not substitute
for `CAP_NET` or `CAP_FS_WRITE` at sys-io either.

`CAP_IO_MANAGER` is held by both `sys-io` (for device MMIO) and `sys-tty` (for
accessing the serial console and submitting raw kernel log records to strobe
under the reserved `kernel` tag).

For `CAP_SPAWN`, standard `std::process::Command::spawn` delegates executable
loading and address-space creation to `sys-io` (`CMD_SPAWN`), which checks
`CAP_SPAWN` on the client's FS connection; the kernel also checks the
requester's `CAP_SPAWN` in `Process::new_child` and checks the caller's
`CAP_SPAWN` on direct `SysObj::create("address_space:...")` calls.

`CAP_LOG` does not grant direct filesystem access to `/system/logs`. That access
is governed by filesystem permissions. Logging through the kernel or strobe and
ordinary stdout/stderr output are separate mechanisms; panic messages and
backtraces go to stderr and need no capability. See
[kernel logs](kernel-logs.md) and the [native vsock API](vsock.md) for details
of those services.

## Network and filesystem-write access

Sys-io authorizes the actual connected peer, using the capability word the
kernel reports for the connection; nothing a client sends can widen it. If
sys-io cannot obtain that word, it drops the connection rather than treating the
peer as unprivileged.

Without `CAP_NET`, sys-io drops a network connection when it accepts it, before
serving any request. This covers TCP, UDP, ICMP, loopback, and vsock, including
discovery. Admission is sys-io's policy, not the kernel's, so the IPC connect
itself can succeed and the denial shows up as a disconnected channel rather than
`NotAllowed`: native network RPCs fail with `NotConnected`, and a raw
`io_channel` client sees its channel close, even if it never sends a request.
`CAP_VSOCK` alone therefore grants nothing; vsock needs both bits.

The DNS resolver independently checks its IPC peer for `CAP_NET`, returning
`NotAllowed` (`PermissionDenied` through `std`) when it is absent. A caller
cannot borrow the resolver's network authority. Numeric address parsing and the
runtime's local `localhost` mapping do not require this capability.

Without `CAP_FS_WRITE`, a process still connects to the filesystem and can use
read commands allowed by its role (`stat`, read, metadata, directory listing),
along with `CMD_GET_MOUNTS` and `CMD_SPAWN` (the latter gated by `CAP_SPAWN`).
Every other known request fails with `NotAllowed` (`PermissionDenied` in `std`),
and the connection stays usable. That includes creating, writing, resizing,
copying into, deleting, moving, and changing permissions of entries, flushing
the filesystem, and all file-lock operations, including unlock. Denying lock
operations is a provisional policy, fixed for now. The runtime also refuses
opens with write, append, create, or truncate intent, even of an existing file;
this only reports the error early, and sys-io enforces the rule for clients that
bypass the runtime. `CAP_FS_WRITE` does not override filesystem permissions: a
modification needs both the capability and the role's permission. Without
`CAP_FS_WRITE`, `Write::flush` on a read-only `File` is a no-op; flushing a
writable file is denied. Processes with `CAP_FS_WRITE` retain the native global
filesystem flush, including through read-only file handles.

These checks follow the process that talks to sys-io. A file handed to a child
as a standard stream with `Stdio::from(file)` is used through the child's own
connection, so a child without `CAP_FS_WRITE` cannot write to it. Rush does the
same with a redirect target used by a single external command: with
`MOTOR_OS_CAPS=0x44 prog > out`, the shell creates or truncates `out`, but
`prog`'s writes to it are denied. Rust's standard streams propagate these errors
as `PermissionDenied`; `println!` and `eprintln!` panic when writing fails. For
a closed standard stream, reads still return EOF and writes are discarded
successfully. A child that inherits a file-backed standard stream writes through
its parent's relay, with the parent's authority. Pipes carry no filesystem
authority at all.

## Process roles and filesystem permissions

`ProcessRole::from_caps(mask)` derives the filesystem-facing role from two bits,
in this order:

| Condition                           | Role          | Encoded value |
| ----------------------------------- | ------------- | ------------- |
| `CAP_SYS` is set                    | `System`      | 2             |
| Otherwise, `CAP_INTERACTIVE` is set | `Interactive` | 1             |
| Neither bit is set                  | `None`        | 0             |

Both bits may be present; `CAP_SYS` takes precedence without changing the mask.
A None-role process can still hold individual capabilities such as `CAP_LOG` or
`CAP_SPAWN`. Conversely, the Interactive role alone does not grant logging,
spawning, or shutdown authority.

Sys-io obtains a filesystem client's capabilities from the kernel through the
client's IPC connection and uses the derived role for permission checks. The
role selects the corresponding filesystem permission set; it is not supplied by
the client. See [process roles](process-roles.md) for the design and
[filesystem permissions](fs-permissions.md) for the image policy.

Roles also govern `kill PID` (`SysCpu::kill_pid`) and `free reclaim`
(`SysMem::reclaim`). No process may kill itself, an ancestor, a higher-role
process, a `CAP_IO_MANAGER` holder, or a boot/system service
(`AllocationClass::System`, including `sys-io`, `sys-init`, and the services
`sys-init` starts); `None`-role callers may kill only their own strict
descendants, and are denied `reclaim`. Handle-based termination
(`Child::kill`, Ctrl+C, and `sys-io` peer kills) additionally protects
`CAP_SYS` processes from callers without `CAP_SYS`.

`SysMem::virt_to_phys` answers only a caller with `CAP_SYS` or
`CAP_IO_MANAGER`, and only for its own user addresses: physical addresses are
for device drivers.

## Child capability grants

The kernel validates the requested child mask in
[`Process::new_child`](../src/sys/kernel/src/uspace/process.rs).

- A parent without `CAP_SYS` may grant only capabilities it already holds. It
  may never grant `CAP_SYS` or `CAP_IO_MANAGER`.
- A None-role parent may not grant `CAP_LOG`, even if it holds that bit. An
  Interactive parent can explicitly pass on `CAP_LOG` when it holds it.
- A System parent may grant capabilities it does not itself hold, except
  `CAP_VSOCK`, `CAP_NET`, and `CAP_FS_WRITE`. Every parent must hold each of
  these to grant it, so a process can only narrow them for its descendants.
- Spawning a detached child additionally requires the **parent** to hold
  `CAP_SPAWN_DETACHED`, including when the parent is System.

An unauthorized request fails with `E_NOT_ALLOWED`; the kernel does not silently
remove the forbidden bits. Below System, a child cannot receive a higher role
than its parent.

### Default mask

When no explicit mask is provided, the
[`rt.vdso` spawn path](../src/sys/lib/rt.vdso/src/rt_process.rs) uses
`default_child_capabilities(parent_caps)`:

| Parent role   | Default child mask                                                         |
| ------------- | -------------------------------------------------------------------------- |
| `System`      | `CAP_SPAWN`, `CAP_LOG`, and held `PARENT_OWNED_CAPS` (None role).          |
| `Interactive` | `CAP_INTERACTIVE`, plus held `CAP_SPAWN` and `PARENT_OWNED_CAPS`.          |
| `None`        | Only held `CAP_SPAWN` and `PARENT_OWNED_CAPS`.                             |

Here `PARENT_OWNED_CAPS` is `CAP_VSOCK | CAP_NET | CAP_FS_WRITE`. Defaults from
non-System parents are always restricted to bits the parent holds. Computing a
default mask does not bypass the parent's own spawn authorization.

`CAP_SYS`, `CAP_IO_MANAGER`, `CAP_SHUTDOWN`, and `CAP_SPAWN_DETACHED` never
propagate by default. `CAP_LOG` is included by default only for children of
System parents. A System parent's default child has the None role, even if the
parent also holds `CAP_INTERACTIVE`.

These are runtime defaults. Launchers can select explicit masks: `sys-init` does
so for configured services (see [Masks in the shipped
image](#masks-in-the-shipped-image)), and `rush` applies its own session rules
(see [Capabilities in rush](#capabilities-in-rush)).

### Explicit mask with `std::process::Command`

Set `MOTOR_OS_CAPS_ENV_KEY` (`"MOTOR_OS_CAPS"`) in the child's command
environment to replace the entire default mask. The value is hexadecimal, with
an optional lowercase `0x` prefix. For example, `"44"` and `"0x44"` both mean
`CAP_SPAWN | CAP_INTERACTIVE`; `"0"` requests no capabilities. Invalid
hexadecimal or a value that does not fit in `u64` fails with
`E_INVALID_ARGUMENT`.

This helper launches a None-role child that can spawn further children, assuming
the caller is authorized to spawn and grant `CAP_SPAWN`:

```rust
use moto_sys::caps::{CAP_SPAWN, MOTOR_OS_CAPS_ENV_KEY};
use std::process::{Child, Command};

fn spawn_worker(program: &str) -> std::io::Result<Child> {
    Command::new(program)
        .env(MOTOR_OS_CAPS_ENV_KEY, format!("{CAP_SPAWN:#x}"))
        .spawn()
}
```

An explicit mask is a replacement, not an addition: omitting `CAP_INTERACTIVE`
drops Interactive authority; omitting `CAP_VSOCK`, `CAP_NET`, or `CAP_FS_WRITE`
denies that access even if the parent holds it. The worker above therefore can
read files but neither write them nor use the network. The runtime consumes
`MOTOR_OS_CAPS`, so the child does not receive this environment variable. The
child's later spawns use their own defaults or explicit masks.

## Detached children

To request a detached child, set `MOTOR_OS_DETACHED_ENV_KEY`
(`"MOTOR_OS_DETACHED"`) to exactly `"true"` or `"TRUE"` in its command
environment. Other values do not request detachment. The runtime consumes the
variable regardless of its value; the child does not receive it.

The kernel owns a detached child, allowing it to survive the spawner's exit and
reaping. Ordinary non-System children are killed when their parent is reaped.
Detachment is separate from the child's capability mask:

- The spawner must hold `CAP_SPAWN_DETACHED` to request detachment.
- The child does not need that bit merely to be detached.
- Giving a child `CAP_SPAWN_DETACHED` permits it to detach its own children; it
  does not detach that child automatically.

For example, a caller with `CAP_SPAWN | CAP_SPAWN_DETACHED` can launch a
detached worker with no capabilities:

```rust
use moto_sys::caps::{MOTOR_OS_CAPS_ENV_KEY, MOTOR_OS_DETACHED_ENV_KEY};
use std::process::{Child, Command, Stdio};

fn spawn_detached_worker(program: &str) -> std::io::Result<Child> {
    Command::new(program)
        .env(MOTOR_OS_CAPS_ENV_KEY, "0x0")
        .env(MOTOR_OS_DETACHED_ENV_KEY, "true")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
}
```

The null standard streams avoid depending on the launching process for IO. Grant
detach authority explicitly only when the child must be able to create further
detached processes; it is absent from every default mask.

## Querying capabilities

A process can read its own mask without a syscall from the read-only
[`ProcessStaticPage`](../src/sys/lib/moto-sys/src/shared_mem.rs):

```rust
let caps = moto_sys::ProcessStaticPage::get().capabilities;
let role = moto_sys::caps::ProcessRole::from_caps(caps);
let can_spawn = caps & moto_sys::caps::CAP_SPAWN != 0;
```

For a connected peer, use
[`SysObj::get_capabilities(handle)`](../src/sys/lib/moto-sys/src/sys_obj.rs).
This syscall returns the mask of the process owning the peer endpoint of the
shared object. Servers should authorize the actual connected peer using this
kernel-supplied value, as `sys-io`, `strobe`, and `dns-resolver` do.

Process statistics expose the derived role as `process_role` (which `ps`
displays; `top` does not show roles), and `ProcessInfoV2` (version 2 of the
process list query) also carries the full capability mask. From the shell,
`caps PID` prints a process's mask in hex and by name, and `caps` alone prints
the shell's own:

```
$ caps
PID 10: capabilities: 0x3ec = CAP_SPAWN | CAP_LOG | CAP_SPAWN_DETACHED | CAP_INTERACTIVE | CAP_VSOCK | CAP_NET | CAP_FS_WRITE
$ MOTOR_OS_CAPS=0x204 caps
PID 13: capabilities: 0x204 = CAP_SPAWN | CAP_FS_WRITE
```

Without a PID, `caps` (`sysbox caps`) reports its parent process. Rush runs the
`/user/bin/caps` wrapper script in-process (in the shell's own process), so the
parent is the shell; with a mask, Rush starts a restricted shell for the script,
so that shell is the parent. Statistics are for observation: a PID can be reused
between a listing and its use, so use the connection-bound capability query for
peer authorization.

## Named IPC services

A server registers a service name by creating a `shared:url=...` listener,
usually through `moto_sdk::ipc::sync::LocalServer`. The kernel gives each name
one owner process:

- The first process to register a name owns it. Its later listeners for the name
  share it.
- The owner keeps the name while it has any listening or connected endpoint for
  it. The name is released when the owner closes its last endpoint or exits.
- While the owner is alive, another process cannot register the name. Its
  attempt fails with `E_INVALID_ARGUMENT`.
- After the owner exits, another process can take the name over, even if handles
  to the old endpoints are still open.

A running `LocalServer` never gives up its name, so another process cannot take
it over, even by using up memory. When the kernel refuses a new listener, the
server keeps serving its open connections and retries every 100 ms.

The kernel reserves only the `sys-io` name, for `sys-io`. Any other name belongs
to whichever process registers it first. A name alone therefore does not prove
who the server is. Check both ends through the connection:

- A server checks each client with `SysObj::get_capabilities(handle)` before
  serving it.
- A client that sends sensitive data checks its server the same way, using
  `ClientConnection::handle()`. `SysObj::get_pid(handle)` gives the server's
  PID.
- Never trust a mask or PID that the peer sends as data.

`rmux` applies all of these rules; see [Capabilities in
rmux](#capabilities-in-rmux).

## Capabilities in rush

An Interactive shell's external commands stay Interactive by the default rule. A
System console shell explicitly preserves `CAP_SYS` (along with held
`CAP_SPAWN`, `CAP_LOG`, and `PARENT_OWNED_CAPS`) for ordinary external commands,
because the global default never propagates System.

Programs listed by name under `spawn-detached` in `/user/cfg/rush.toml` (the
shipped image lists `["rmux", "wg-tool"]`) also receive `CAP_SPAWN_DETACHED`
when the shell holds it, while preserving the shell's derived role and held
`CAP_SPAWN`, `CAP_LOG`, and `PARENT_OWNED_CAPS`, so trusted daemons can outlive
the login session.

Rush's default prompt shows the shell's role: red for System, amber for
Interactive, and light green for None. The color comes from the shell's own
mask, so `MOTOR_OS_CAPS=0x204 sh` in an SSH session starts a shell with a green
prompt. Setting `PS1` replaces the colored default.

An explicit `MOTOR_OS_CAPS` for a Rush process launch, as a command assignment
or an exported variable, suppresses both of Rush's automatic grants and reaches
the runtime unchanged. A command assignment wins over an exported value. For
example, `MOTOR_OS_CAPS=0x2ec rmux` runs `rmux` without `CAP_NET` and without
Rush's detach grant being applied on top. Assignments before `command` and `exec`
reach the program they run in the same way.

Foreground Rush-compatible scripts with an explicit mask also run in a new Rush
process. Their builtins use the requested capabilities, and unsetting
`MOTOR_OS_CAPS` cannot restore omitted network or filesystem-write authority to
their descendants. Scripts without an explicit mask retain Rush's usual
in-process execution and the shell's capabilities.

A mask requires a real child process. Rush refuses masked functions, `eval`, `.`
(source), other builtins, compound commands, and redirection-only commands with
status 126, before executing their bodies or opening their redirections.
`command` and `exec` can forward a mask to an external program; they cannot make
an in-process builtin honor it. Rush checks for the variable's presence without
parsing or intersecting masks, including empty, zero, and malformed values.

| Invocation                         | Behavior                                                |
| ---------------------------------- | ------------------------------------------------------- |
| `MOTOR_OS_CAPS=0x44 sh`            | Start a shell with the requested capabilities.          |
| `MOTOR_OS_CAPS=0x44 ./script.sh`   | Run the executable script in a restricted child shell.  |
| `MOTOR_OS_CAPS=0x44 eval '...'`    | Refuse with status 126.                                 |
| `MOTOR_OS_CAPS=0x44 . ./script.sh` | Refuse with status 126.                                 |
| `MOTOR_OS_CAPS=0x44 function_name` | Refuse with status 126.                                 |

The same rule applies to exported masks. All builtins, including `exit`,
`return`, `break`, `continue`, `wait`, `unset`, and `trap`, are refused while a
mask is exported; `if`, loops, and other compounds are refused too. A refusal
returns 126 and follows ordinary shell error handling: without `set -e`,
execution can continue past a refused `exit`, and a refused `wait` does not
wait. In-process commands in `EXIT` traps are subject to the same rule. Prefer a
command assignment. Rush's emulated subshells do not isolate general
exported-variable changes; use a separate shell process when an export must not
affect the caller. An assignment before `exec` is temporary even when Rush
emulates that invocation inside a background job or substitution. Bare variable
assignments without redirections remain ordinary shell setup.

Refusal occurs when Rush reaches the offending invocation; it does not scan an
entire script in advance. Command-line expansions and the redirections of
permitted child launches still run with the calling shell's authority. To
restrict a whole shell body, put it inside `MOTOR_OS_CAPS=0x44 sh -c '...'`. The
runtime consumes the mask when creating the child, so the refusal rule no longer
blocks functions, sourcing, and builtins inside the restricted shell, though
their operations still require the appropriate capabilities.

Rush currently stages pipelines and command substitutions through temporary
files in `$TMPDIR`, requiring `CAP_FS_WRITE`. If staging fails, the pipeline or
substitution returns status 2; it does not fall back to the shell's stdin/stdout
or report an empty success. For example,
`MOTOR_OS_CAPS=0x44 sh -c 'x=$(printf hi)'` fails with status 2.

## Capabilities in rmux

An `rmux` server often has more capabilities than a program that might try to
talk to it. On Motor OS the `rmux` client and server therefore meet over a
[named IPC service](#named-ipc-services), not TCP, so each side can ask the
kernel for the other's mask:

- **The server's mask and name.** The server is spawned with the default mask of
  the process that starts it. Its service name is `rmux/<mask>/<TMPDIR>` when
  `TMPDIR` is set and non-empty (with `%`, `;`, `&`, `:`, and `=`
  percent-escaped), or `rmux/<mask>` when `TMPDIR` is unset or empty. Because
  `rt.vdso` sets `TMPDIR` by default on spawned processes (`/system/tmp`,
  `/user/tmp`, or `/none/tmp`), ordinary sessions use the `/<TMPDIR>` form.
- **Finding a server.** A client computes the mask its own server would get,
  `default_child_capabilities(own mask)`, and looks up that name. Before sending
  anything, it verifies via `SysObj::get_capabilities(conn.handle())` that the
  server holding the name has *exactly* that mask, so a less privileged impostor
  cannot collect keystrokes. If a process with another mask holds the name, the
  client reports that process's PID and gives up.
- **Refusing clients.** The server serves a client only if the client holds
  every bit the server holds, or would grant it to its own children by default.
  A client that fails the check is refused before any request is processed, so
  it cannot list, create, attach to, type into, or kill a session.
- **Roles.** `CAP_SYS` and `CAP_INTERACTIVE` are part of the mask, so a
  None-role process never reaches an Interactive server, even if it holds every
  other bit.
- **Narrower servers.** A client with a different mask finds or starts its own
  server with its own sessions. A restricted program gets an equally restricted
  `rmux`, never a way into a more privileged one. The match is exact: a client
  never uses a narrower server, whose new panes would silently lose
  capabilities.
- **Panes.** A pane's program gets the server's default child mask, which for an
  Interactive server is the server's own mask.
- **Starting a server** needs `CAP_SPAWN` and `CAP_SPAWN_DETACHED`, because the
  server is detached so it outlives the session. A client without them fails
  with a message naming the missing capability. Rush grants the detach bit to
  `rmux` through its `spawn-detached` list; an explicit `MOTOR_OS_CAPS` must
  include `0x20` itself.

How common launchers map to servers:

| Launched as                        | Client  | Server and pane mask                         |
| ---------------------------------- | ------- | -------------------------------------------- |
| `rmux` from an SSH shell           | `0x3ec` | `0x3c4` (Interactive)                        |
| `rmux attach` inside that pane     | `0x3c4` | `0x3c4` (same server)                        |
| `MOTOR_OS_CAPS=0x2ec rmux`         | `0x2ec` | `0x2c4` (separate server, no `CAP_NET`)      |
| `MOTOR_OS_CAPS=0x3a4 rmux`         | `0x3a4` | `0x384` (separate None-role server)          |
| `MOTOR_OS_CAPS=0x44 rmux`          | `0x44`  | none (can join `0x44`, cannot start one)     |

One gap is accepted for now: for a System user the name changes inside a pane. A
System client with every bit set gets a `0x38c` server (None role with
`CAP_LOG`), whose panes run as `0x384` (a None parent cannot grant `CAP_LOG`),
so an `rmux attach` typed in such a pane looks for a different server. The
design is in [`src/bin/rmux/details.md`](../src/bin/rmux/details.md), section
4.2.1.

## Masks in the shipped image

`/system/cfg/sys-init.cfg` starts each service with an explicit mask so services
get only what they need:

- `russhd` runs with decimal `1020` (`0x3fc`, Interactive, with `CAP_NET` and
  `CAP_FS_WRITE`); each authenticated SSH shell gets `0x3ec` (dropping
  `CAP_SHUTDOWN`).
- `dns-resolver` runs with decimal `328` (`0x148` = `CAP_LOG | CAP_INTERACTIVE |
  CAP_NET`): Interactive so it can read `/system/tmp/sys-io/dhcp.toml`, with
  network access and no `CAP_FS_WRITE`.
- `strobe` is launched by `sys-init` as System with `0x209` (`CAP_SYS | CAP_LOG
  | CAP_FS_WRITE`): it writes and rotates `/system/logs` and has no `CAP_NET`.
- `sys-tty` starts as Interactive by default (`0x3ee`, holding `CAP_IO_MANAGER`
  for the serial console and strobe's `kernel` tag) and launches the console
  shell without `CAP_IO_MANAGER` (`0x3ec`). The `system-tty` kernel boot option
  (or `tty:system:` in `sys-init.cfg`) switches the console to System.

These launch chains pass `CAP_NET` and `CAP_FS_WRITE` on only where they hold
them. See [process roles](process-roles.md) for the full grant topology.
