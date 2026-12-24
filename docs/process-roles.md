# Process Roles — System / Interactive / None

Status: **implemented**. Companion to
[`src/sys/lib/motor-fs/PERMISSIONS_DESIGN.md`](../src/sys/lib/motor-fs/PERMISSIONS_DESIGN.md),
which defines the FS-side consumer of the three roles and deliberately leaves
their *origin* unspecified ("a trusted input supplied from above the FS").
Audience: an engineer maintaining or extending this feature.

This document describes how the kernel, `moto-sys`, `rt.vdso`, and `sys-io`
represent and consume three process privilege roles, how a role is assigned at
spawn, and how it is queried by the process itself and by a connected server. It
also describes exec-time `x`-permission enforcement left to consumers above
`motor-fs` by `PERMISSIONS_DESIGN.md`. Section 1 records the motivation, and §2
records the pre-implementation baseline. Code references name source files and
symbols rather than line numbers so they remain stable as code evolves.

---

## 1. Problem

Motor OS filesystem permissions are per-role: `moto_sdk::async_fs::Role { None =
0, Interactive = 1, System = 2 }`
(`src/sys/lib/moto-sdk/src/async_fs/filesystem.rs`), with one permission byte
per role persisted in every entry's `Metadata`. Before this design, the OS
itself distinguished only two classes of process: "system" (`CAP_SYS` set) and
everything else. The consequences were:

- `sys-io` passed `Role::System` unconditionally at **every role-taking** FS
  call site (`src/sys/sys-io/src/runtime/fs.rs`, `src/sys/sys-io/src/util.rs`,
  and network config loading), so the Interactive and None permission bytes were
  stored and cascaded but never consulted.
- `sysbox ps` could only render a binary `*` marker from the
  `ProcessInfoV1.system_process` byte. This design replaced that byte with a
  three-valued `process_role` byte (§4.2).
- There was no kernel notion of "logged-in user authority" vs "least privilege";
  the interactive session was an informal capability bundle (`CAP_SPAWN |
  CAP_LOG | CAP_SPAWN_DETACHED`) re-spelled ad hoc by `sys-tty`, `russhd`, and
  `rush`.
- File `x` was persisted and reported but never enforced. `rt.vdso`'s ELF/script
  loader opened and read a program without checking `FileAttr.perm & PERM_EXEC`.

Required properties of the design:

1. **Unforgeable** — a process cannot claim a role; only its parent (bounded by
   the kernel) assigns it, and only the kernel reports it.
2. **Monotone under spawn** — below System, a child's role can never exceed its
   parent's.
3. **Cheap to query** — by the process itself (no syscall) and by a server about
   a connected peer (one syscall on the connection handle).
4. **Connection-bound** — `sys-io` obtains the role from the kernel-owned peer
   of the actual FS connection, never from a client-supplied field or PID scan.
5. **Session provenance** — an ordinary System service must not create an
   Interactive child merely by using the default spawn path. Interactive is an
   explicit session grant, not the generic downgrade target for System.
6. **Complete FS semantics** — role-aware `r`/`w`/directory-`x` enforcement in
   `sys-io` is paired with file-`x` enforcement in `rt.vdso` and `sys-io`'s
   delegated `CMD_SPAWN` path (still cooperative against raw `address_space:`
   callers with `CAP_SPAWN` — §5.3).
7. **No compatibility machinery** — new code ships only as part of a complete
   new image (kernel, userspace, and FS image built and deployed together); new
   code never runs against old images. The design therefore needs no migration
   logic for legacy single-bit process stats.

---

## 2. Pre-implementation state (baseline the design built on)

- Privilege was a single immutable `u64` capability word per process:
  `Process::capabilities` (`src/sys/kernel/src/uspace/process.rs`), set once at
  creation, mirrored into the read-only, user-mapped `ProcessStaticPage {
  version, pid, capabilities, active_threads }`
  (`src/sys/lib/moto-sys/src/shared_mem.rs`), and copied per-thread at thread
  start. Nothing ever stored to it afterward: **caps are immutable for a
  process's lifetime.**
- Defined bits (`src/sys/lib/moto-sys/src/caps.rs`) were: `CAP_SYS = 1<<0`,
  `CAP_IO_MANAGER = 1<<1`, `CAP_SPAWN = 1<<2`, `CAP_LOG = 1<<3`,
  `CAP_SHUTDOWN = 1<<4`, `CAP_SPAWN_DETACHED = 1<<5`. Bits 6..63 were free
  (later extensions added `CAP_INTERACTIVE`, `CAP_VSOCK`, `CAP_NET`, and
  `CAP_FS_WRITE`).
- Before this design, `rt.vdso`'s spawn path
  (`src/sys/lib/rt.vdso/src/rt_process.rs`) built a URL
  `process:entry_point=..;capabilities=<caps>;detached=..` and called
  `SysObj::create` directly. The default grant was `CAP_SPAWN | CAP_LOG`; a
  `MOTOR_OS_CAPS` env var (hex) replaced the default outright and was stripped
  from the child's env. **There was no inheritance** — an unadorned spawn always
  yielded `CAP_SPAWN | CAP_LOG` regardless of the parent. Consequently a
  non-System parent that had `CAP_SPAWN` but not `CAP_LOG` asked for a
  non-subset default and its unadorned spawn was rejected by the kernel.
- Kernel escalation gate (`Process::new_child` in
  `src/sys/kernel/src/uspace/process.rs`): originally a `CAP_SYS` parent could
  grant anything; a non-`CAP_SYS` parent could grant only a **subset of its own
  caps** and never `CAP_SYS`/`CAP_IO_MANAGER`.
- `ProcessInfoV1.system_process` was a derived view of `CAP_SYS`, computed in
  one place (`KProcessStats` in `src/sys/kernel/src/xray/stats.rs`).
- Self-query: `ProcessStaticPage::get().capabilities` (zero syscalls). A URL
  query also returned self caps, but `SysObj::get(h, 0, "capabilities")` was
  **unimplemented for non-`SELF` handles**
  (`src/sys/kernel/src/uspace/sys_obj.rs`). `OP_QUERY_HANDLE/F_QUERY_PID`
  already resolved the process owning the sibling endpoint of a shared object;
  this was the peer-query precedent.
- Initial grant topology: the kernel gave `sys-io` all-ones caps; `sys-io` did
  the same for `sys-init`, and `sys-init` did the same for `sys-tty`. The
  console shell got `CAP_SPAWN|CAP_LOG|CAP_SPAWN_DETACHED`
  (`src/sys/sys-tty/src/main.rs`). Both shipped `sys-init.cfg` files used
  decimal masks and gave `russhd` `60`, while the main image gave `dns-resolver`
  `8` and `sys-init` gave `strobe` `CAP_LOG`. Ordinary commands got the vdso
  default. This design made `sys-tty`, `russhd`, and their shells Interactive
  (§7).
- `sys-init::spawn_service` set `MOTOR_OS_CAPS` only when the parsed mask was
  nonzero. Thus an explicit `svc:0:...` received the vdso default
  (`CAP_SPAWN|CAP_LOG`) rather than zero caps, despite the logged/configured
  value. No shipped service used zero at the time, but this was a policy bug in
  the role-assignment path.
- Explicit replacement masks existed beyond those entry points. In particular,
  `rush`'s trusted detached-spawn path constructed
  `CAP_SPAWN|CAP_LOG|CAP_SPAWN_DETACHED`, and test invocations used literal
  masks. Every such mask needed an explicit role choice; the vdso default could
  not repair an explicit mask.

---

## 3. Design: the role is *derived* from the capability word

**One new capability bit; no new kernel state.** The role is a pure function of
the existing caps word.

```rust
// src/sys/lib/moto-sys/src/caps.rs

/// The process acts with the authority of the logged-in user.
///
/// `CAP_SYS` takes precedence when deriving a process role; it does not
/// imply this bit.
pub const CAP_INTERACTIVE: u64 = 1 << 6;

/// Filesystem-facing process privilege role.
///
/// The discriminants match `async_fs::Role` and the process-stats encoding.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProcessRole {
    None = 0,
    Interactive = 1,
    System = 2,
}

impl ProcessRole {
    /// Derives the role from the immutable process capability word.
    pub const fn from_caps(caps: u64) -> Self {
        if caps & CAP_SYS != 0 {
            Self::System
        } else if caps & CAP_INTERACTIVE != 0 {
            Self::Interactive
        } else {
            Self::None
        }
    }
}
```

Role semantics (`CAP_SYS` takes precedence over `CAP_INTERACTIVE`):

| Role          | Bit               | Meaning            | Typical holders                     |
| ------------- | ----------------- | ------------------ | ----------------------------------- |
| `System`      | `CAP_SYS`         | OS; kill-protected | `sys-io`, `sys-init`, `strobe`      |
| `Interactive` | `CAP_INTERACTIVE` | Logged-in user     | `sys-tty`, `russhd`, `dns-resolver` |
| `None`        | neither bit       | Least privilege    | Other services, sandboxed children  |

Interactive also covers console and SSH shells, the commands they run, and
detached user daemons. System's spawn grant authority is still bounded by
`PARENT_OWNED_CAPS` and `CAP_SPAWN_DETACHED` (§4.1).

### Why derived rather than stored

A separate "privilege level" field would be a second axis of truth alongside
caps: new kernel state, a new spawn-URL parameter, a new inheritance rule, new
query plumbing, and a consistency invariant between the two axes (`privilege ==
System` ⇔ `CAP_SYS`?). Deriving from the caps word gets all of that for free:

- **Immutability** — caps are already immutable per process.
- **Monotonicity** — for non-`CAP_SYS` parents the kernel enforces
  `child_caps ⊆ parent_caps`, and `from_caps` is monotone under `⊆`: a subset
  can only produce an equal-or-lower role. An Interactive parent can mint
  Interactive or None children; a None parent only None children. A `CAP_SYS`
  parent can explicitly mint any role, subject to the `PARENT_OWNED_CAPS` and
  `CAP_SPAWN_DETACHED` spawn rules (§4.1).
- **Self-query** — `ProcessStaticPage.capabilities` already exposes it with zero
  syscalls: `ProcessRole::from_caps(ProcessStaticPage::get().capabilities)`.
- **Spawn ABI** — the `capabilities=` URL parameter already carries it.
- **Sandboxing falls out** — a shell that spawns an untrusted binary with an
  explicit `MOTOR_OS_CAPS` that omits `CAP_INTERACTIVE` demotes it to None; no
  new mechanism.

`CAP_SYS && !CAP_INTERACTIVE` and `CAP_SYS && CAP_INTERACTIVE` are both legal;
both derive to System and creation does not normalize the word. This matters
because the all-ones grants (`sys-io`, `sys-init`) contain every bit. Default
spawn inheritance therefore compares the *derived role*, not merely whether the
raw `CAP_INTERACTIVE` bit happens to be set (§5.1).

### Naming

`Interactive` is chosen to match the already-implemented, on-disk-documented
`async_fs::Role::Interactive` — one concept, one name. ("User" was the
alternative; a rename of the FS enum was rejected as churn against an
implemented design.)

### Two enums, same discriminants — deliberately

`moto-sdk`'s `async_fs` must keep building on the host (the imager links
`motor-fs` and `moto-sdk` natively), where `moto-sdk` has no `moto-sys`. So
`moto_sys::caps::ProcessRole` and `async_fs::Role` remain distinct types with
identical discriminants. `sys-io` converts with an exhaustive three-arm match
(`fs_role` in `src/sys/sys-io/src/runtime/fs.rs`) rather than an integer cast,
and a `const` assert pins the intentional wire/disk mapping:

```rust
const _: () = {
    assert!(ProcessRole::None as u8 == async_fs::Role::None as u8);
    assert!(ProcessRole::Interactive as u8 == async_fs::Role::Interactive as u8);
    assert!(ProcessRole::System as u8 == async_fs::Role::System as u8);
};
```

---

## 4. Kernel implementation

### 4.1 Spawn gate

`Process::new_child` (`src/sys/kernel/src/uspace/process.rs`) validates every
process creation against the effective parent (`requester` for delegated
`CMD_SPAWN` builds from `sys-io`, or the calling `builder` for direct spawns):

- **Spawn authorization**: direct `SysObj::create("address_space:...")` checks
  `CAP_SPAWN` in `sys_handle_create` (`src/sys/kernel/src/uspace/sys_obj.rs`).
  For delegated spawns, only `sys-io` (`SYS_IO_PID`) may supply a `requester=`
  connection handle; the kernel resolves the peer via `shared::peer_owner` and
  checks that the requester is alive and holds `CAP_SPAWN`.
- **Parent-owned capabilities**: every parent — **System included** — must hold
  each bit of `PARENT_OWNED_CAPS` (`CAP_VSOCK | CAP_NET | CAP_FS_WRITE`) that
  it grants to a child. A process can only narrow these capabilities for its
  descendants.
- **Non-System subset rule**: a parent without `CAP_SYS` may grant only a subset
  of its own capabilities, may never grant `CAP_SYS` or `CAP_IO_MANAGER`, and
  (when its derived role is `None`) may not grant `CAP_LOG` even if it holds
  that bit. This subset rule makes `ProcessRole` monotone below `CAP_SYS`.
- **Detached spawns**: requesting `detached=1` requires the effective parent —
  **System included** — to hold `CAP_SPAWN_DETACHED`.
- **System role minting**: aside from `PARENT_OWNED_CAPS` and
  `CAP_SPAWN_DETACHED`, a `CAP_SYS` parent may grant capabilities it does not
  hold and may explicitly mint any role (`System`, `Interactive`, or `None`).
  The safer *default* for a System parent is implemented in `rt.vdso` (§5.1),
  not by weakening this kernel authority.

Any violation fails with `E_NOT_ALLOWED`; the kernel never silently strips
forbidden bits.

### 4.2 Stats role encoding

`ProcessInfoV1` (`src/sys/lib/moto-sys/src/stats.rs`) uses `process_role: u8` in
the former `system_process: u8` slot, keeping the exact 56-byte layout (pinned
by a `size_of::<ProcessInfoV1>() == 56` const assertion) so existing consumers
and `OP_QUERY_PROCESS` version 1 stay ABI-compatible:

```rust
pub struct ProcessInfoV1 {
    pub pid: u64,
    pub parent_pid: u64,
    pub debug_name_bytes: [u8; MAX_DEBUG_NAME_BYTES],
    pub debug_name_len: u8,
    pub active: u8,       // 0 => zombie; 1 => active.
    pub process_role: u8, // ProcessRole as u8; see no-owner behavior below.
}
```

Version 2 of the process list query (`OP_QUERY_PROCESS` v2 in
`sys_query_process_list`, `src/sys/kernel/src/uspace/sys_ray.rs`) returns
`ProcessInfoV2` (64 bytes, pinned by const assertion), which appends
`_pad: [u8; 5]` and `capabilities: u64` so tools such as `sysbox caps` can
observe full capability masks while `ProcessInfoV1` remains unchanged for
existing consumers.

The byte values of `process_role` are the `ProcessRole` discriminants (`None =
0`, `Interactive = 1`, `System = 2`). The field remains a raw `u8`; consumers
decode it through `impl TryFrom<u8> for ProcessRole`
(`src/sys/lib/moto-sys/src/caps.rs`) so invalid bytes are never materialized as
a Rust enum.

Fill site — `KProcessStats::into_v2` in `src/sys/kernel/src/xray/stats.rs`
(`into_v1` delegates to `into_v2` and copies the V1 fields):

```rust
dest.process_role = moto_sys::caps::ProcessRole::None as u8;
dest.capabilities = 0;
if let Some(proc) = self.owner.upgrade() {
    dest.capabilities = proc.capabilities();
    dest.process_role = moto_sys::caps::ProcessRole::from_caps(dest.capabilities) as u8;
};
```

`KProcessStats` holds only a weak process owner. Therefore zombies, the
`(total)` aggregate (`PID_SYSTEM`), and the kernel pseudo-process (`PID_KERNEL`)
have no live owner and report `process_role == None` and `capabilities == 0`;
these fields are observational only and must never authorize access. Live peer
authorization uses §4.3 instead.

### 4.3 Peer capability query

Servers need the caps of the process at the other end of an IPC connection. The
implementation extends the handle-query mechanism used for peer PID lookup. It
has two touchpoints and one rule:

- Kernel: in `sys_query_handle` (`OP_QUERY_HANDLE` in
  `src/sys/kernel/src/uspace/sys_obj.rs`, where `F_QUERY_PID` lives),
  `F_QUERY_CAPS` resolves the peer owner of a shared object the caller owns
  (`shared::peer_owner`, same as `get_pid`) and returns `proc.capabilities()` in
  result slot 0. It does not extend the old `SysObj::get(..., "capabilities")`
  URL: that encodes an integer as a `SysHandle`, whereas `OP_QUERY_HANDLE` is
  already the typed precedent.
- `moto-sys`: `SysObj::get_capabilities(handle: SysHandle) -> Result<u64,
  ErrorCode>` sits next to `SysObj::get_pid`
  (`src/sys/lib/moto-sys/src/sys_obj.rs`). Both return information about the
  owner of the *peer/sibling endpoint*, not the owner of the caller's local
  handle.

Authorization is identical to `get_pid`: the caller must already own the local
handle and it must resolve to a live shared-object peer; there is no PID-based
ambient query. Capability bits are authority labels, not credentials or secret
material, and the result is limited to a process already connected to the
caller. A torn-down sibling normally returns `E_BAD_HANDLE`; a handle that is
live but has no resolvable shared peer returns an error (`E_NOT_FOUND`) as well.
Per the `check_same_process` precedent
(`src/sys/sys-io/src/runtime/net/tcp_listener.rs`), callers must **fail closed**
on error and never assume a role.

Why not PID → `ProcessInfoV1::list`? It works (`sys-io` uses PID listing for
logging) but is an O(processes) scan per lookup, returns only the collapsed role
in V1, is subject to PID reuse, and silently reports `None` for a just-died
process instead of an error. The direct query is one syscall, exact, and fails
loudly.

---

## 5. rt.vdso implementation

### 5.1 Default spawn caps inherit only an Interactive parent

An unadorned command spawned by an Interactive shell must act as the user, but a
System parent stays an explicit policy/grant point and must not accidentally
create a logged-in session. `default_child_capabilities`, used when
`MOTOR_OS_CAPS` is absent, implements that rule:

```rust
pub const fn default_child_capabilities(parent_caps: u64) -> u64 {
    let role = ProcessRole::from_caps(parent_caps);
    let mut child_caps = CAP_SPAWN;
    match role {
        ProcessRole::System => child_caps |= CAP_LOG,
        ProcessRole::Interactive => child_caps |= CAP_INTERACTIVE,
        ProcessRole::None => {}
    }
    child_caps |= parent_caps & PARENT_OWNED_CAPS;
    if !matches!(role, ProcessRole::System) {
        child_caps &= parent_caps;
    }
    child_caps
}
```

`PARENT_OWNED_CAPS` is `CAP_VSOCK | CAP_NET | CAP_FS_WRITE`: these follow by
default whenever the parent holds them, whatever its role, and the kernel lets
no parent, System included, grant one it lacks (see [caps](caps.md)).

Semantics:

- Interactive parent → Interactive child (shell → command, command → helper),
  without `CAP_LOG`. An Interactive holder passes `CAP_LOG` only through an
  explicit replacement mask, and only because the kernel subset rule proves that
  it already holds the bit.
- System parent → None child by default; either Interactive or System requires
  an explicit `MOTOR_OS_CAPS` grant. This matters for `sys-init` services with a
  zero mask and for all-ones System processes, whose raw word contains
  `CAP_INTERACTIVE` even though their derived role is System. A System console
  `rush` is an explicit session boundary and supplies that grant for ordinary
  external commands (§7); this does not change the global default. The default
  None child does receive `CAP_SPAWN` and `CAP_LOG`, and System may also grant
  them explicitly regardless of its own raw capability word (though spawning
  still requires the System parent to hold `CAP_SPAWN`).
- None parent → None child without `CAP_LOG`, including when the parent itself
  holds `CAP_LOG`. The kernel also rejects an explicit `CAP_LOG` grant by a
  None-role parent. Such a process may use logging authority but is never a
  grantor.

`MOTOR_OS_CAPS` keeps its replace-wholesale semantics. The two transitions that
are not produced by the default rule are therefore straightforward:

- **System → Interactive:** the System parent supplies an explicit replacement
  mask that includes `CAP_INTERACTIVE` and omits `CAP_SYS`. A System parent is
  exempt from the subset restriction outside `PARENT_OWNED_CAPS` and
  `CAP_SPAWN_DETACHED`, so this is allowed. The concrete entry points are
  `sys-init` → `sys-tty` and `sys-init` → `russhd` (§7).
- **Interactive → None:** the Interactive parent supplies an explicit
  replacement mask that omits both `CAP_SYS` and `CAP_INTERACTIVE`. The
  remaining bits must be a subset of the parent's caps; `0` and an explicit
  `CAP_SPAWN | CAP_LOG` subset are valid examples. This is a deliberate
  demotion/sandboxing operation. An unadorned child instead stays Interactive.

Role None does not mean "has no capabilities"; it means that neither role bit is
set. Conversely, an explicit mask that is intended only to add
`CAP_SPAWN_DETACHED` must preserve `CAP_INTERACTIVE` explicitly (§7). The
default-capability calculation reads the vdso's own `ProcessStaticPage`; the
page is mapped in every process, so there is no ordering concern.

A present-but-unparsable `MOTOR_OS_CAPS` value fails the spawn with
`E_INVALID_ARGUMENT` instead of falling back to the default. An explicit mask is
a policy statement, so the demotion path must not fail open.

`CAP_LOG` admits its holder to both the kernel log syscall and strobe's
`sys-log` record channel. Strobe checks the connection-bound peer capability
word before accepting a tag. The bit does not grant access to `/system/logs`;
lower-role holders submit records through `moto_sdk::log` while System-role
strobe alone creates and rotates the files. The `kernel` tag and its
byte-preserving raw operation additionally require `CAP_IO_MANAGER`. Interactive
`sys-tty` holds both bits and submits the kernel ring through this reserved
connection without gaining write access to `/system/logs`.

### 5.2 Client-side permission reporting uses the caller's own role

`src/sys/lib/rt.vdso/src/rt_fs.rs` reports permissions to `std` using the
process's own role (`current_fs_role`):

```rust
let role = current_fs_role();
file_attr.perm = access_to_perm(metadata.access(role)?);
```

so `std::fs` permission views agree with enforcement. (`rt.vdso` links
`moto-sys` directly; no ABI change is involved.)

### 5.3 Enforce file execute permission in the loader and delegated spawn

`motor-fs` cannot enforce file `x` on its own because reading bytes does not
distinguish execution from ordinary file reads; its design assigns that check to
exec-time consumers above `motor-fs`. Today both `rt.vdso` and `sys-io`
participate via delegated spawning (`CMD_SPAWN`):

- In `src/sys/lib/rt.vdso/src/rt_process.rs`, `spawn_impl` opens the requested
  file and calls `executable_file_size` (`attr.perm & PERM_EXEC != 0`, failing
  with `E_NOT_ALLOWED` otherwise) before inspecting ELF or `#!` script magic.
- For `#!` scripts, `run_script` opens the shebang interpreter, checks
  `executable_file_size` on the interpreter as well, and calls `run_elf`. Both
  the script and its interpreter must be executable.
- `run_elf` sends a `SpawnRequest` (`CMD_SPAWN`) with the executable's
  `entry_id`, requested capabilities, detach flag, and debug name to `sys-io`.
- Server-side, `sys-io` checks `CAP_SPAWN` on the FS connection
  (`src/sys/sys-io/src/runtime/fs.rs::on_msg`), then
  `src/sys/sys-io/src/runtime/fs/spawn.rs::build` re-authorizes the file as the
  requester's role (`executable_size` requires a regular file with `Rwx` or `Rx`
  access), acquires a `ConstructionLock` (blocking conflicting mutations while
  building and while demand-paged mappings stay live), creates the child address
  space, loads or sets up demand paging for the ELF, maps `rt.vdso`, and creates
  the stopped child with `requester=<conn_handle>`. The kernel checks the
  requester's `CAP_SPAWN` and grant rules in `Process::new_child` (§4.1).
- Back in the parent, `rt.vdso` maps `ProcessData`, writes args and environment
  (including role-based `TMPDIR` via `set_child_temp_dir`), sets up stdio, and
  wakes the main thread.

This uses the existing `FileAttr.perm` and `E_NOT_ALLOWED` surfaces without
adding a `moto-rt` API or vtable field.

Scope, stated plainly: while `CMD_SPAWN` enforces ELF file `x` server-side in
`sys-io`, script `#!` checking still happens in `rt.vdso`, and a raw caller
holding `CAP_SPAWN` can still bypass `CMD_SPAWN` by reading any file its role
can read (the lattice gives `x ⇒ r`, not the converse) and assembling a child
address space directly via `SysObj::create("address_space:...")`. File `x` is
enforced policy for the standard runtime, delegated spawn, and every
well-behaved program; the hard security boundaries against a malicious spawner
remain server-side `r`/`w`/directory-`x`, `CAP_SPAWN`/`CAP_FS_WRITE`/`CAP_NET`,
and the unforgeable role (§1, property 1). This matches `PERMISSIONS_DESIGN.md`,
which calls file `x` "metadata for an exec-time consumer above the FS".

### 5.4 Process diagnostics use stderr first

`rt.vdso`'s `log` facade and the vtable operation historically named
`log_to_kernel` both use the process diagnostic sink. The sink clones stderr's
underlying `StdioPipe` and writes to it directly, bypassing the POSIX descriptor
table and `SelfStdio` claim. A negative `log_backtrace` descriptor selects the
same sink. This keeps loader warnings, panic text, backtraces, and debug records
visible to an ordinary Interactive command after its default loses `CAP_LOG`. It
does not add another level filter: a debug record admitted by the debug
`rt.vdso` logger reaches stderr.

The route is guarded per thread. Same-thread reentry skips stderr; concurrent
threads serialize rather than losing a record. A missing pipe, a hard write
failure, or a short write falls back to `SysRay::log` only for a `CAP_LOG`
holder. Without that bit the record is dropped. The helper never logs a pipe
failure, so neither failure path can recurse through itself.

---

## 6. moto-rt ABI unchanged

The role is enforced server-side (kernel, `sys-io`) and assigned via the
existing env-var spawn mechanism, so `std` needs no new API, no new error code
(`E_NOT_ALLOWED` exists), and no vtable slot. The diagnostic change reuses the
existing vtable operations; only the `log_backtrace` documentation changes.
There is therefore **no `RT_VERSION` bump and no toolchain-lag staging**. A
program that wants its own role reads `ProcessStaticPage` via `moto-sys`. If a
`moto_rt::process::role()` getter is ever wanted, it is a compatible
append-at-end vtable addition. For coordinated crate releases, see
[Versions and publishing](crates.md#versions-and-publishing).

---

## 7. Role grant policy

The bit's meaning comes from where it is granted. The default spawn rule covers
ordinary descendants of an Interactive process, but every explicit
`MOTOR_OS_CAPS` replacement mask makes its role choice deliberately:

1. **sys-init → sys-tty** (`src/sys/sys-init/src/main.rs` and
   `src/sys/sys-init/src/lib.rs`): accepts legacy `tty:COMMAND` as Interactive
   and `tty:ROLE:COMMAND` for `system`, `interactive`, or `none`. If the exact
   whitespace-delimited token `system-tty` appears on the kernel command line,
   `tty_role_for_cmdline` overrides the configured role to `System` (this is how
   tests boot a System console on the standard image without a separate image
   variant). Its explicit replacement mask is the fixed `CAP_IO_MANAGER |
   CAP_SPAWN | CAP_LOG | CAP_SPAWN_DETACHED` operational set, `sys-init`'s own
   `PARENT_OWNED_CAPS` (`CAP_VSOCK | CAP_NET | CAP_FS_WRITE`), and the selected
   role bit. The config cannot omit an operational bit or provide a numeric
   mask.
2. **sys-tty → console rush** (`src/sys/sys-tty/src/main.rs`): derives its own
   role and passes the matching role bit with `CAP_SPAWN | CAP_LOG |
   CAP_SPAWN_DETACHED` and its own `PARENT_OWNED_CAPS`. It does not pass
   `CAP_IO_MANAGER`; the console manager and shell have the same role but
   distinct operational authority.
3. **russhd → ssh session shell** (`src/bin/russhd/src/local_session.rs`):
   includes `CAP_INTERACTIVE` in the intersection mask (`{CAP_SPAWN, CAP_LOG,
   CAP_SPAWN_DETACHED, CAP_VSOCK, CAP_NET, CAP_FS_WRITE, CAP_INTERACTIVE}` ∩ own
   caps). Because `russhd` is not `CAP_SYS`, the subset rule means **russhd
   itself must hold each bit** to pass it on. This explicit trust-boundary grant
   is why the shell holds `CAP_LOG` (`0x3ec`); its unadorned commands do not
   inherit that bit.
4. **Shipped sys-init configs**: `img_files/motor-os/system/cfg/sys-init.cfg`
   and `img_files/motor-os-base/system/cfg/sys-init.cfg` grant `russhd` decimal
   mask `1020` (`0x3fc`, Interactive with `CAP_NET` and `CAP_FS_WRITE`): it
   serves SSH and writes files for SFTP. On the standard image, `dns-resolver`
   (`svc:328`, `0x148` = `CAP_LOG | CAP_INTERACTIVE | CAP_NET`) runs as
   Interactive to read `/system/tmp/sys-io/dhcp.toml` and has no filesystem
   write capability (on `motor-os-base`, `dns-resolver` is commented out).
   `sys-init` launches `strobe` separately with `CAP_SYS | CAP_LOG |
   CAP_FS_WRITE` (`0x209`) and no network access; this makes `strobe` the only
   process that writes and rotates `/system/logs` while leaving its public
   stats-registry channel available to lower roles.
5. **sys-init zero-mask semantics** (`src/sys/sys-init/src/main.rs`,
   `spawn_service` and `process_service_line`): because the `svc:<caps>:<cmd>`
   grammar requires a decimal mask, `sys-init` always sets `MOTOR_OS_CAPS` for a
   parsed service, including `0`, and rejects a missing or malformed mask rather
   than silently selecting the vdso default. This corrects the
   pre-implementation mismatch noted in §2.
6. **rush command policy** (`src/bin/rush/src/sys/motor.rs`,
   `src/bin/rush/src/exec.rs`): a System `rush` explicitly grants `CAP_SYS |
   CAP_SPAWN | CAP_LOG | CAP_VSOCK | CAP_NET | CAP_FS_WRITE` from its own mask
   to ordinary external commands (`ordinary_child_cap_grant`), because the global
   spawn default intentionally does not propagate System. Rush-compatible
   shebang scripts run in-process and retain the shell's role unless an explicit
   `MOTOR_OS_CAPS` requires a new child `rush` process; Rush refuses masked
   function calls (along with `eval`, `.`, other builtins, compound commands,
   and redirection-only commands) with status 126 via `refuse_inproc_caps`
   before executing their body (see [Capabilities in
   rush](caps.md#capabilities-in-rush)). **Rush trusted detached spawn**
   (`detach_cap_grant`, applied to programs in `spawn-detached` in
   `/user/cfg/rush.toml`, which ships `["rmux", "wg-tool"]`) sets
   `MOTOR_OS_CAPS`, so it does *not* receive the vdso default; it preserves
   `CAP_SYS` or `CAP_INTERACTIVE` according to the shell's derived role while
   adding `CAP_SPAWN_DETACHED`, preventing trusted daemons from being silently
   demoted. An explicit `MOTOR_OS_CAPS`, from a command assignment or the
   exported environment, suppresses both grants and passes through unchanged; a
   command assignment wins over an exported value.
7. **Tests and scripts with literal masks**: `src/tests/full-test.sh` runs
   `full-native-test.sh` under `0x3ec` (Interactive with `CAP_LOG` and
   `CAP_SPAWN_DETACHED`) and `0x3a4` (None with `CAP_SPAWN_DETACHED`, without
   `CAP_LOG`). `src/tests/core-test.sh` uses `0x3ec`. `src/tests/cross-test.sh`
   uses `0x3cc` (`CAP_SPAWN | CAP_LOG | CAP_INTERACTIVE | PARENT_OWNED_CAPS`)
   for vsock `systest` subcommands and `0x3ec` for `kernel-log-boot`, while
   `src/tests/stress-soak.sh` uses `0x3cc` for `systest` runs and `0x3ec` for
   `rmux-motor`. Explicit test masks preserve the caller's Interactive bit when
   testing inheritance, or omit it with a comment when deliberate demotion is
   part of the test.
8. **Unadorned spawns outside Rush's System-session boundary**: §5.1 carries
   Interactive only from an Interactive parent. The kernel's all-ones `sys-io`
   grant and `sys-io`'s all-ones `sys-init` grant remain System because
   `CAP_SYS` wins. The chain deliberately selects a role at `sys-init` →
   `sys-tty` through item 1's explicit replacement mask.

Detached user daemons (spawned via `MOTOR_OS_DETACHED` + `CAP_SPAWN_DETACHED`)
keep the shell's Interactive or System role after the session ends only when
their explicit replacement mask includes the corresponding bit. That is
intended: they continue acting with the session's authority.

### 7.1 Decision: russhd is Interactive for now

The minimal grant above makes the entire long-lived, network-facing `russhd`
process Interactive, including pre-authentication code and its in-process SFTP
implementation. This is not equivalent to granting only an authenticated shell
child, and it conflicts with the general preference that network-facing services
run as None. It is nevertheless the only small change compatible with the
current architecture: a non-System parent cannot pass a capability it does not
hold, and SFTP performs filesystem operations inside `russhd`.

Current policy grants `russhd` `CAP_INTERACTIVE` and accepts that its
authentication boundary protects Interactive FS authority. Unauthenticated
requests must not reach FS operations. This is an explicit interim policy
choice, not an accidental consequence of shell inheritance.

A future hardening change may keep the network/auth front-end at None and move
each authenticated shell/SFTP session into an Interactive worker. That would
also need a narrowly designed trusted launcher or kernel grant mechanism and a
way to hand the authenticated session to the worker. A `CAP_GRANT_INTERACTIVE`
bit by itself is not meaningful isolation: compromised `russhd` code holding
that bit and `CAP_SPAWN` could simply launch an arbitrary Interactive helper.

---

## 8. sys-io role attribution per FS connection

This is the consumer that motivated the design; the FS-side permission details
belong to `PERMISSIONS_DESIGN.md` and [filesystem permissions](fs-permissions.md):

- **Connection-constant authority**: each accepted FS `io_channel` has one peer
  process, and caps are immutable per process ⇒ **role, write, and spawn
  authority per connection are constants**. `serve_fs_client`
  (`src/sys/sys-io/src/runtime/fs.rs`) computes `(role, can_write, can_spawn)`
  once via `SysObj::get_capabilities(sender.remote_handle())` before admitting
  the channel to the channel budget and before dispatching any request.
- **Per-message capture**: those three `Copy` values are locals owned by
  `serve_fs_client`, captured into each `request_task` and passed through `on_msg`
  to gate `CAP_FS_WRITE` (via `api_fs::is_read_command`), `CAP_SPAWN` (on
  `CMD_SPAWN`), and per-role FS handlers (`on_cmd_*`). No global map, lookup, or
  disconnect eviction is needed; the existing lock manager uses the
  handle-derived `ConnectionId` for lock ownership.
- **Fail closed at accept**: if `SysObj::get_capabilities` errors, `sys-io`
  drops the connection before dispatching any message and never defaults a role
  (matching `check_same_process`).
- **Internal `Role::System` sites**: `sys-io`'s internal FS operations
  (`src/sys/sys-io/src/util.rs`, `runtime/fs/config.rs`, `runtime/fs/mounts.rs`,
  `runtime/fs/runtime_config.rs`, plus `RootFs::read_root_file` used by
  `runtime/net/config.rs`) and the host-side imager legitimately remain
  `Role::System`.
- **Single-role and multi-role chmod**:
  - `CMD_SET_PERMISSIONS` (`on_cmd_set_permissions`, backing
    `std::fs::set_permissions`) carries `(entry_id, access)` with **target =
    caller role**. `motor-fs` permits narrowing or either exact transition
    `Rw` → `Rx` and `Rx` → `Rwx`, cascades removed permissions to lower roles,
    and rejects other direct self-widens (`Rw` → `Rwx`, `Rx` → `Rw`, and any
    self-widen from `R` or `None`, so the `std` readonly round-trip `Rw` → `R` →
    `Rw` fails on its second step and must recover via read/create/write/delete/
    rename). Widening does not restore permissions removed from lower roles, and
    every change obeys the immediately higher role's ceiling (System has none).
    `Rx` is therefore not a permanent seal, including for System or directories.
  - `CMD_SET_ALL_PERMISSIONS` (`on_cmd_set_all_permissions`) carries all three
    role bytes and validates caller authority, monotonicity, and ceiling in
    `motor-fs`. It is used by `sysbox chmod`
    (`src/sys/tools/sysbox/src/commands/chmod.rs`), `rt.vdso`'s `std::fs::copy`
    (`src/sys/lib/rt.vdso/src/rt_fs.rs`), and `russhd` SFTP
    (`src/bin/russhd/src/sftp_session.rs`).
  - Both commands require `CAP_FS_WRITE`, the caller's `w` on the entry's
    current parent directory (even for narrowing or an unchanged mode; only
    System may chmod `/`), and no active executable lock (`refuse_if_executing`).
    Entry-ID changes need parent `w`, while pathname lookup needs `x` too.
- **Creation defaults and exact-mode creation**: ordinary create requests use
  creator-relative defaults (files: `Rw` creator, `Rwx` higher, `R` lower;
  directories: `Rwx` creator and higher, `Rx` lower).
  `CMD_CREATE_WITH_PERMISSIONS` carries a complete mode validated atomically
  before linking.
- **`std::fs::copy` and SFTP uploads**:
  - On Motor OS, `std::fs::copy` (`rt_fs::copy`) preserves the source permission
    visible to the caller and all lower roles (intersected with the finalized
    caller byte for monotonicity; a legacy caller `Rwx` source finalizes as
    `Rx`), leaving higher-role bytes at their creator-relative defaults. The
    destination is staged via `set_all_permissions` as `Rw` before truncation,
    so a parent denying caller `w` refuses the copy before modifying the
    destination; `sysbox cp` relies on this for files and leaves copied
    directories at their creator-relative default.
  - An existing writable file under a protected parent (one without caller `w`)
    can still be edited in place by writing to it. An SFTP upload replaces its
    contents and keeps its installed mode, except in two cases that are refused
    under a protected parent (`src/bin/russhd/src/sftp_session.rs`): an upload
    whose mode would strip read access from a lower role that can currently read
    the file, and `put -p` / `scp -p` requesting mode installation. A separate
    SFTP chmod request still requires parent `w`. See
    [filesystem permissions](fs-permissions.md) for the complete runtime rules.

---

## 9. Observability

`sysbox ps` (`src/sys/tools/sysbox/src/commands/ps.rs`) renders a role marker
from `ProcessInfoV1.process_role`: `*` System, `+` Interactive, blank None, and
`?` for unknown raw values; `--help` documents the symbols. The `(total)` and
kernel pseudo-rows have no process owner and therefore display a blank role
marker.

`sysbox caps` (`src/sys/tools/sysbox/src/commands/caps.rs`) queries
`ProcessInfoV2` to print a process's full capability mask in hex and by name.
Among other in-tree consumers, `systest` inspects both
`ProcessInfoV1.process_role` and `ProcessInfoV2`, while `top`, `mdbg`, `lorry`,
`sys-io`, and `wasm-smoke-suite` read `ProcessInfoV1` without inspecting
`process_role`.

---

## 10. Regression coverage

Coverage across `systest` (alongside `test_caps`) and unit tests spans:

1. **Derivation**: `ProcessRole::from_caps` for all four bit combinations of
   `{CAP_SYS, CAP_INTERACTIVE}` (System wins when both set), and safe raw-`u8`
   decoding of `0..=2` with rejection of other values (`TryFrom<u8>`).
2. **Default inheritance**: an Interactive `systest` spawning with no
   `MOTOR_OS_CAPS` yields an Interactive child without `CAP_LOG` (child asserts
   via `ProcessStaticPage`); an explicit mask can preserve its held `CAP_LOG`,
   while one without `CAP_INTERACTIVE` yields a None child (demotion). A
   present-but-unparsable `MOTOR_OS_CAPS` fails the spawn with
   `E_INVALID_ARGUMENT` (§5.1) rather than falling back to the default. Unit
   tests exercise `default_child_capabilities` with System/all-ones parents and
   assert the default child is None, not Interactive.
3. **Default subset correctness**: a `CAP_SPAWN`-only parent can spawn an
   unadorned None child. A `CAP_LOG`-holding None parent creates an unadorned
   child without that bit and is denied when it requests the bit explicitly. A
   None child requesting `CAP_INTERACTIVE` explicitly gets `E_NOT_ALLOWED`; the
   `CAP_SYS` escalation test and `PARENT_OWNED_CAPS` tests confirm no parent can
   grant unheld `CAP_VSOCK`, `CAP_NET`, or `CAP_FS_WRITE`.
4. **Explicit-mask audit**: a trusted detached child launched through `rush`
   remains Interactive and detached; a mask intentionally omitting the bit
   produces None. Test masks stay in sync with the constants, and `sys-init`
   unit tests verify `svc:0` gives the service zero caps rather than the vdso
   default and `system-tty` overrides the console role only on an exact token.
5. **Peer query**: tests use a real child process connected over a
   shared/`io_channel` endpoint, not merely two threads in one process. They
   assert the exact peer word, failure for a non-shared/unowned handle, and an
   error after peer teardown, checking fail-closed behavior rather than
   depending on one error code for every invalid-handle shape.
6. **Reporting**: `ProcessInfoV1.process_role` and `ProcessInfoV2.capabilities`
   match actual caps for each live role (`strobe` reports System; `sys-tty`,
   console `rush`, `russhd`, and authenticated SSH shells report Interactive),
   zombie/aggregate/kernel entries report None/0, and const assertions pin
   `size_of::<ProcessInfoV1>() == 56` and `size_of::<ProcessInfoV2>() == 64`.
7. **FS attribution**: create an entry while Interactive, narrow it with public
   chmod, and verify the Interactive and cascaded None bytes change while the
   System byte remains `Rwx`. Verify `Rw` → `Rx` → `Rwx` succeeds under an `Rwx`
   ceiling, `Rx` → `Rwx` fails under an `Rx` ceiling, and widening does not
   restore lower-role permissions. Verify the readonly round-trip (`Rw` → `R` →
   `Rw`) fails on its second step and the read/create/write → delete → rename
   recovery idiom succeeds (§8). Spawn a None child and exercise read, write,
   resize, create/delete, move (both parents), and directory traversal/listing
   denial according to `PERMISSIONS_DESIGN.md`, and verify a newly accepted
   connection cannot send a request when the peer capability query fails.
8. **Execute**: an ELF with the caller's `x` bit removed fails to spawn with
   `E_NOT_ALLOWED`; an executable script whose copied shebang interpreter lacks
   `x` also fails. Executable ELF/script controls continue to run. Both checks
   fail before any child process is created.
9. **russhd policy**: covers unauthenticated denial, authenticated shell
   inheritance, in-process SFTP behavior (including protected-parent uploads),
   and detached `rmux`/`rush` descendants under the Interactive-`russhd` policy.
10. **Diagnostics**: an Interactive child without `CAP_LOG` captures ordinary
    `rt.vdso` records, debug-build records, panic text, and a complete backtrace
    on piped stderr, while direct `SysRay::log` is denied. Tests exercise the
    route while stderr's normal state is claimed; a dead reader, a short write,
    and same-thread reentry drop without `CAP_LOG` and use the kernel fallback
    with it.
11. **Logging service**: claims a slot from the fixed eight-tag `systest` pool
    and derives valid protocol-test tags from it. Verifies System `strobe`
    accepts `CAP_LOG`-bearing Interactive and None clients, rejects unauthorized
    and malformed peers without losing service, and reports System through
    process stats. Verifies `/system/logs` is `rwxr-x---`, current and rotated
    logs are `rw-r-----`, Interactive can read but cannot write or delete them,
    and None cannot read them. Matches records with a PID and nonce rather than
    deleting old files or relying on timestamps.

---

## 11. Alternatives rejected

- **Keeping `system_process` beside a new role byte**: redundant state derived
  from the same capability word. Renaming the existing byte to `process_role`
  and assigning it the exact `ProcessRole` values is smaller and leaves the
  56-byte `ProcessInfoV1` layout unchanged.
- **A stored per-process privilege field** (`privilege=N` in the spawn URL, a
  field in `Process` / `ProcessStaticPage`): second source of truth beside caps;
  needs its own inheritance rule, immutability argument, query plumbing, and a
  consistency invariant with `CAP_SYS`. All of it already exists on the caps
  axis.
- **A 2-bit numeric level packed into the caps word**: the kernel's subset check
  does not preserve numeric order (`0b01 ⊄ 0b10`) and `0b11` needs a separate
  validity/normalization rule. Independent capability markers plus highest-wins
  derivation preserve the existing `CAP_SYS` meaning and make
  `ProcessRole::from_caps` monotone under set inclusion without an encoded level
  field.
- **Deriving Interactive from ancestry** (walk `parent_pid` up to a `sys-tty` /
  `russhd` session leader): O(depth) racy stats scans per decision; detached
  processes are reparented and break the chain; no way to deliberately demote a
  child to None.
- **Exposing the role through `moto-rt`**: no consumer in `std`, and any
  `moto-rt` surface change pays the published-crate/toolchain-lag tax (§6).
- **System → Interactive as the default downgrade**: rejected. It makes any
  unannotated child of `sys-init` or another privileged service look like a
  logged-in session, and System processes with all-ones masks contain
  `CAP_INTERACTIVE`. Session provenance must be explicit.
- **A global `sys-io` role cache**: rejected. `serve_fs_client` already owns one
  accepted connection for its full lifetime; carrying local `Copy` values is
  simpler and cannot suffer stale-handle reuse.
- **A target-role byte in the existing single-role chmod request**: kept
  `CMD_SET_PERMISSIONS` targeting the caller role for `std::fs::set_permissions`
  and later added multi-role updates as a separate `CMD_SET_ALL_PERMISSIONS`
  operation once concrete consumers (`sysbox chmod`, `rt_fs::copy`, `russhd`
  SFTP) needed it (§8).
- **`F_QUERY_ROLE` instead of `F_QUERY_CAPS`**: viable least-disclosure
  alternative. It centralizes derivation in the kernel and exposes only the
  needed value, but adds a role-specific syscall while the capability word is
  already the immutable source of truth and peer-capability lookup is generally
  useful. Prefer `F_QUERY_CAPS` unless capabilities are later classified as
  sensitive metadata.
- **Giving `russhd` only a `CAP_GRANT_INTERACTIVE` bit**: insufficient isolation
  by itself. A compromised spawner could launch a helper to exercise the same
  authority; meaningful isolation also requires post-authentication worker
  separation (§7.1).
- **`CAP_USER` naming**: interchangeable with Interactive; Interactive matches
  the implemented `async_fs::Role` and `PERMISSIONS_DESIGN.md` vocabulary.
