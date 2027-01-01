# Filesystem permissions in Motor OS images

Motor OS images are built with a declarative Motor OS filesystem permission policy.
The base and standard images apply the same mode to every shared entry. The native
toolchain installer applies matching permissions to its development tools.

This document describes permissions on newly built images. It does not define a
migration for existing images and does not impose an OS-wide W^X rule on files
created after boot.

## Mounts

`/system/tmp`, `/user/tmp`, and `/none/tmp` are volatile memfs mounts, created empty
at each boot by `/system/cfg/sys-fs.toml`. sys-io then publishes its DHCP snapshot
under `/system/tmp`. Each mount root inherits its directory's image mode; only System
may change a mounted root's mode. Tests that need Motor FS storage, or data that
survives a reboot, use `/user/test-tmp` or a disk-backed path instead.

Memfs charges live data and metadata against each mount's configured capacity. With
the default configuration, the cap is guest RAM rounded down to 16 MiB, minus
16 MiB, with an 8 MiB minimum. Allocating requests return `StorageFull` below 4 MiB
of actual free physical memory, after reclaiming unused cached blocks and checking
again. Reads, stat, list, sparse resize, and delete remain allowed. A large explicit
capacity does not reserve RAM, and sparse logical length and holes do not consume
data storage.

Copies between mounts work normally. Renaming across mounts returns `CrossesDevices`
(`EXDEV` in libc); moving or deleting a mount root, or replacing one by rename,
returns `PermissionDenied`. `remove_dir_all("/none/tmp")` can empty the mount before
failing to remove its root, so prefer a private subtree for temporary work.

The native `FsClient::mounts()` API lists all mounts, configured paths, capacities,
and sampled usage for every role. `findmnt` and `df` show each mount's source
(`virtio1p2` for a partition, `virtio1` for a whole device, or `-` for memfs), state
(`rw`, `ro`, or `quarantined`), and sampled usage. sys-io's `fs.capacity_bytes` and
`fs.available_bytes` metrics cover only the root filesystem; memfs usage appears in
the mount listing and the `fs.memfs.*` totals.

Additional Motor FS filesystems can be mounted at boot by adding entries to
`/system/cfg/sys-fs.toml`:

```toml
[[mount]]
path = "/user/data" # an existing directory
type = "motor-fs"
device = 1
partition = 2      # MBR slot 1–4; omit for a whole-device Motor FS image
# read_only = true
# cache_mb = 8     # optional LRU cache size in MiB
```

Device numbers follow the PCI scan order shown in sys-io's boot log; failed devices
keep their numbers. Partitions retain their MBR slot numbers. Omitting `partition`
requires a bare Motor FS image and does not search for an MBR. `imager mkfs` creates
such an image, and `imager mkdir` and `imager put` add a mount target and
configuration offline ([imager.md](imager.md#create-a-data-filesystem)). For a
step-by-step walkthrough, see [Mounting a data filesystem](fs-mount.md). Mounts are
applied in file order, so a later target can sit inside an earlier mount. Motor FS
preserves the mounted filesystem's stored permissions.

Root keeps its usual cache budget; additional Motor FS mounts share another budget of
the same size equally, in whole 4 KiB blocks. A positive integer `cache_mb` overrides
only that mount's share and may exceed this default budget. Every cache must be at
least 1 MiB. sys-io reports a failed mount entry on the serial console and continues
with the next entry. Any other error in the file, including TOML that does not parse,
stops the boot, and so does a read-only root left without its writable `/system/logs`
mount.

Motor FS mounts may set `read_only = true` in `/system/cfg/sys-fs.toml`. Every
modifying request, including permission changes and either side of a rename, then
returns `NotAllowed` (`PermissionDenied` in std) for every role, including System.
Reads, listing, locks, copies out, and execution remain available.

`[root] read_only = true` requires a writable mount at exactly `/system/logs`; strobe
reclaims old logs against that mount's capacity. The default image keeps root
writable. On a read-only root, writes such as SSH key generation and editor
configuration fail unless their destinations have writable mounts. Opening a mount
can recover a journal on writable backing before enforcing the mount flag; VMM
read-only backing requires a clean journal and an explicitly read-only configuration
and never receives recovery writes.

Networking also requires writable `/system/tmp` for the atomic `sys-io/dhcp.toml`
snapshot, which the standard memfs mount supplies. DNS reads `sys-net.toml` and the
snapshot; it does not create `resolv.conf` or write under `/system/cfg/libc`, so that
directory may live on a read-only root.

## Permission model

A Motor OS filesystem mode contains three permission triplets in **System,
Interactive, None** order. For example, `rw-r-----` grants System read/write,
Interactive read, and None no access. The legal triplets are `rwx`, `rw-`, `r-x`,
`r--`, and `---`. Permissions are monotonic:

```text
None ⊆ Interactive ⊆ System
```

Directory `x` controls listing, traversal, and lookup. Directory `w` controls
creation, deletion, rename, and permission changes of children. A non-writable file
can therefore still be replaced when its parent directory is writable, unless an
[executable lock](#executable-files-in-use) applies.

On a file, `x` is enforced cooperatively by the program loader, which refuses to run a
file the caller's role cannot execute (a process with `CAP_SPAWN` could still build a
child by hand from a readable file). The boundaries enforced by sys-io against a
hostile process are read, write, directory traversal, and the unforgeable role.

Modifying requests also require `CAP_FS_WRITE` (see [caps.md](caps.md)). Without it,
a process can stat, read, and list what its role allows, and every modifying request,
including file locks, fails with `PermissionDenied`. The capability never overrides
entry modes: a change needs both.

The modes below are the image's initial permissions; runtime changes follow the
authority rules in [Runtime behavior and remaining limits](#runtime-behavior-and-remaining-limits).

W^X applies when constructing an image: a shipped executable ELF grants no role write
access. Directory `x` is traversal authority and does not make directory bytes
executable. Scripts are source text interpreted by an executable and may
intentionally be writable and executable in Interactive-owned locations.

The initial image policy follows these principles:

- System owns boot services and immutable OS configuration. Image-built executable
  ELFs are read/execute-only. User commands live in `/user/bin`; images no longer
  contain `/system/bin` compatibility shells.
- Interactive may read and run installed programs, but cannot replace content in
  `/system`.
- `/user` is Interactive-owned. Interactive may install programs, edit configuration,
  and replace the toolchain under `/user/lib`.
- Scripts are writable by Interactive in its trees. Compiled programs there remain
  non-writable on image creation, but Interactive may replace them.
- None may read and execute public installed content and write anywhere under its own
  `/none`. It can traverse `/user/cfg` and read explicitly shared configuration.
  Private files and subdirectories, `/user/tmp`, `/system/tmp`, and `/system/logs`
  remain closed to None.
- Host owner/group/other read and write bits do not map to Motor OS roles. Host
  execute bits select which files require script or ELF classification; the image
  policy supplies all three complete Motor OS permission triplets.

## Image and toolchain policy

The following tree table and exact-entry table are exhaustive for
`src/imager/motor-os-permissions.yaml`. A destination uses the longest matching tree
rule, with an exact-entry rule taking precedence. Smaller images omit destinations
that they do not use; development tools are installed separately from the native
toolchain archive.

"Regular" means a file without a host execute bit, including an ELF object or an
executable-type ELF stored as non-executable on the host. "Script" means a
host-executable file beginning with `#!`. "ELF" means a host-executable ELF whose
type is `ET_EXEC` or `ET_DYN`.

| Destination tree              | Directories | Regular files | Scripts     | ELF binaries |
| ----------------------------- | ----------- | ------------- | ----------- | ------------ |
| `/` (default)                 | `rwxr-xr-x` | `rw-r--r--`   | `rwxr-xr-x` | `r-xr-xr-x`  |
| `/system/logs`                | `rwxr-x---` | `rw-r-----`   | `r-xr-----` | `r-xr-----`  |
| `/system/tmp`                 | `rwx------` | `rw-------`   | `rwx------` | `r-x------`  |
| `/user`                       | `rwxrwxr-x` | `rw-rw-r--`   | `rwxrwxr-x` | `r-xr-xr-x`  |
| `/user/bin`                   | `rwxrwxr-x` | `rw-rw-r--`   | `rwxrwxr-x` | `r-xr-xr-x`  |
| `/user/cfg` (descendants)     | `rwxrwx---` | `rw-rw----`   | `rwxrwx---` | `r-xr-x---`  |
| `/user/cfg/lorry.toml`        | `rwxrwxr-x` | `rwxrw-r--`   | `rwxrwxr-x` | `r-xr-xr-x`  |
| `/user/cfg/rmux.toml`         | `rwxrwxr-x` | `rwxrw-r--`   | `rwxrwxr-x` | `r-xr-xr-x`  |
| `/user/cfg/helix`             | `rwxrwxr-x` | `rwxrw-r--`   | `rwxrwxr-x` | `r-xr-xr-x`  |
| `/user/cfg/cargo`             | `rwxrwxr-x` | `rw-rw----`   | `rwxrwx---` | `r-xr-x---`  |
| `/user/cfg/cargo/config.toml` | `rwxrwxr-x` | `rwxrw-r--`   | `rwxrwxr-x` | `r-xr-xr-x`  |
| `/user/tmp`                   | `rwxrwx---` | `rw-rw----`   | `rwxrwx---` | `r-xr-x---`  |
| `/none`                       | `rwxrwxrwx` | `rw-rw-rw-`   | `rwxrwxrwx` | `r-xr-xr-x`  |
| `/user/dev/lorry`             | `rwxrwxr-x` | `rw-rw-r--`   | `rwxrwxr-x` | `r-xr-xr-x`  |

Tree purposes and effects before runtime permission changes:

- `/` (default) covers System-owned installed content with public read/execute
  access. Interactive cannot create a new root-level tree or replace `/system`.
- `/system/logs` is writable only by System. Interactive can traverse and read
  regular logs but cannot alter them; None cannot traverse the directory. An image
  containing a script or ELF under `/system/logs` is rejected even though its
  fail-closed profiles are schema-valid. Interactive `sys-tty` submits raw kernel
  records to System `strobe` over IPC; `strobe` alone owns `kernel.log` and
  `kernel.log.prev`.
- `/system/tmp`, `/user/tmp`, and `/none/tmp` are role scratch directories. Each role
  can create and replace entries in its own temporary directory and in those of lower
  roles; None can use only `/none/tmp`. An exact-entry rule gives `/system/tmp` mode
  `rwxr-x---`, permitting Interactive traversal without exposing System scratch
  files. sys-io creates `/system/tmp/sys-io` with `rwxr-x---` and its atomic
  `dhcp.toml` snapshot with `rw-r-----`; None cannot traverse either directory.
- `/user` and `/user/bin` are Interactive-owned, readable by None by default, with
  editable user scripts and W^X image-built programs. Interactive can create and
  replace entries throughout `/user`, except where a longer tree rule restricts
  access. A native toolchain archive's `install.sh` relies on this to replace
  `/user/lib/llvm` and `/user/lib/rust` ([toolchain.md](toolchain.md)).
- `/user/cfg` descendants are private to System and Interactive by default. File- and
  subtree-specific rules share `lorry.toml`, `rmux.toml`, `helix`, and
  `cargo/config.toml` with None at `rwxrw-r--`. The `/user/cfg/cargo` tree grants
  None directory traversal (`rwxrwxr-x`) to reach `config.toml` while keeping sibling
  files such as credentials private (`rw-rw----`).
- `/none` is the None role's home: `cfg` for configuration, `tmp` for scratch, and
  `dev` for source trees and the None-role Lorry repository and cache.
- `/user/dev/lorry` holds Interactive's Lorry repository and cache, readable by None.

Several installed trees deliberately use the default rule:

- `/system/services` remains public read/execute. Interactive tests execute
  `/system/services/dns-resolver --self-test` and spawn None-role test children; the
  spawning role must be able to read the program file.
- Most of `/system/cfg`, including the implicit `/system/cfg/ssl` directory, is
  System-writable and publicly readable. None-role services have not yet been audited
  for configuration reads.
- Once the native toolchain is installed, development commands live in `/user/bin/dev`
  and their supporting data in `/user/lib`; Clang reads `/user/lib/llvm/cfg`. Shipped
  images contain neither `/user/bin/dev` nor tests. `/user/dev/lorry` and
  `/none/dev/lorry` hold the Interactive and None repositories and caches of the
  installed Lorry tool; Lorry refuses to run as System.
- Development source trees uploaded to `/none/dev` are consumed in place; project
  build output belongs under `/none/dev` and scratch output in the role's temporary
  directory. The full gate prepares verified Git sources on the host and uploads them
  for offline native builds.

### Exact entries

Eight exact-entry rules override their matching tree profiles:

| Entry                                 | Mode        | Reason                                     |
| ------------------------------------- | ----------- | ------------------------------------------ |
| `/system/tmp`                         | `rwxr-x---` | Interactive traversal for DHCP snapshot    |
| `/user/cfg`                           | `rwxrwxr-x` | None traversal to shared configs           |
| `/user/cfg/profile`                   | `rwxrw-r--` | Login-shell `PATH`, readable by None       |
| `/user/cfg/rush.toml`                 | `rwxrw-r--` | Shell config, readable by None             |
| `/user/cfg/sshd.toml`                 | `rwxrw----` | Interactive SSH config/key; closed to None |
| `/system/cfg/ssl/ssl-key.pem`         | `rw-r-----` | Interactive web-server key; closed to None |
| `/user/cfg/russhd/users.toml`         | `rwxrw----` | SSH users/hashes; russhd denies None read  |
| `/user/cfg/ssh/authorized_keys.motor` | `rwxrw----` | Shipped login public keys; closed to None  |

The last two credential files carry `rwxrw----`, the mode SFTP gives a new file, so
shipped and installed credentials match. All eight paths are supplied by
`img_files/motor-os-base`, which is included in every image. `/system/cfg/ssl` and
`/user/cfg/russhd` are implicit directories created while walking static content;
exact rules and directory rules apply equally to implicit and explicitly listed
paths.

`/user/cfg/profile` sets `PATH`. Login shells (the console shell and each SSH
session) read it when they start, so a change reaches the next session without a
reboot. Optional `lorry.toml`, `rmux.toml`, and `cargo/config.toml` use tree rules
rather than exact rules so images without those files still validate cleanly.

## Policy configuration

The authoritative policy is `src/imager/motor-os-permissions.yaml`. Every image
configuration requires the same relative reference:

```yaml
permission_policy: "motor-os-permissions.yaml"
```

The imager resolves the reference relative to the image configuration file, not its
current working directory. An image configuration without the field does not parse,
preventing a fallback to permissive legacy modes.

The policy has a non-glob schema:

```yaml
default:
  directory: "rwxr-xr-x"
  file: "rw-r--r--"
  script: "rwxr-xr-x"
  elf: "r-xr-xr-x"

trees:
  - path: "/user/bin"
    directory: "rwxrwxr-x"
    file: "rw-rw-r--"
    script: "rwxrwxr-x"
    elf: "r-xr-xr-x"

entries:
  - path: "/user/cfg/sshd.toml"
    mode: "rwxrw----"
```

Policy paths are normalized absolute image paths. Tree matching uses complete path
components, so `/user` does not match `/username`; the longest matching tree wins,
and an exact entry wins over a tree. A content overlay may replace a source file but
cannot replace the destination's permission. Strict parsing rejects unknown fields so
misspelled security rules fail closed and both image configurations stay on one
auditable schema.

The imager rejects:

- unknown policy fields, invalid or non-monotonic modes, non-normalized paths, and
  duplicate tree or exact paths;
- regular-file modes that grant execute to any role but System;
- directory profiles that do not grant System `rwx`, because the builder must create
  children in every directory it constructs;
- script profiles that do not grant System execute;
- ELF profiles that do not grant System execute or that grant write to any role;
- any script or ELF under `/system/logs`;
- any entry under `/system` or `/user` that grants None write access, including
  explicit `imager mkdir`, `put`, and `chmod` modes;
- an exact entry that is absent from an image using the policy, or whose mode is
  invalid for the actual directory or file class; and
- a host-executable source that is neither a shebang script nor an executable ELF.

A tree rule may match nothing because subset images omit optional subtrees. Exact
rules must match because they protect named, security-sensitive entries and a
misspelled exact path must fail closed.

## Imager enforcement

The imager builds a final destination manifest after all static and source overlays
have selected their winning source. It classifies each source and resolves each file
mode from the final destination. It then constructs the conceptual image directory
set, including `/`, configured empty directories, and every implicit parent, and
validates the complete policy before creating the scratch filesystem.

Source classification uses the host execute bits only as a gate:

1. A source with no host execute bit is Regular without examining its header.
2. An executable source beginning with `#!` is a Script.
3. An executable source with a valid ELF magic, class, byte order, version, and
   `ET_EXEC` or `ET_DYN` `e_type` is an ELF.
4. Any other executable source is rejected.

Host read/write bits and host owner/group/other classes never influence the Motor OS
mode. Keeping host execute as the gate prevents arbitrary non-executable data from
becoming executable by content alone, while rejecting unknown executable formats
instead of guessing. ELF inspection is intentionally minimal and dependency-free,
examining only the common ELF header.

The Motor OS filesystem root and every explicit or implicit directory are created
with their resolved policy modes. Files whose final mode lets System write are
created with that final mode. Any file whose final mode denies System write is
created temporarily as `rw-------`, populated, and atomically changed through the
image-administration API to its final mode before the image is flushed. Consequently,
a shipped ELF is never writable and executable at the same time during image
construction. The transition happens only in the offline, unpublished scratch
filesystem; runtime changes follow the rules below.

The builder retains the host checks for named required executables. These catch
missing or non-executable generated inputs independently of policy classification.

## Verification and test artifact locations

Imager unit tests cover policy parsing and validation, rule precedence, source
classification, content overlays, the root mode, and file finalization by building
and reopening a small Motor OS filesystem image.

Guest acceptance tests (`src/tests/cross-test.sh`) verify key layout and permission
boundaries without walking every file in the image:

- `/` contains only `none`, `system`, and `user`, and `/system/bin` is absent;
- representative shipped entries keep their policy modes (`/user/bin` `rwxrwxr-x`,
  `/user/bin/rush` `r-xr-xr-x`, `/user/bin/sh` `rwxrwxr-x`, `/none/dev` `rwxrwxrwx`,
  `/user/cfg` `rwxrwxr-x`, `/user/cfg/profile` and `/user/cfg/rush.toml` `rwxrw-r--`,
  and `/user/cfg/sshd.toml` `rwxrw----`);
- None can read shared configuration and create/remove directories under `/none`,
  cannot read private credentials (`sshd.toml`, `russhd/users.toml`,
  `ssh/authorized_keys.motor`), and cannot write under `/system`, `/user`,
  `/user/bin`, or `/user/cfg`;
- Interactive can create directories and files under `/user/bin` and `/user/cfg` and
  replace installed ELFs and scripts through a temporary name; denial checks assert
  both command failure and unchanged filesystem state.

When the native toolchain is installed, `src/tests/full-test.sh` and
`src/tests/cross-test.sh` verify `install.sh` installation and reinstallation
(removing stale toolchain libraries while preserving local configs and
`/user/cfg/sshd.toml`), replacing a shipped ELF (`/user/bin/curl`) through a
temporary name, and checking runtime-installed modes: executables in `/user/bin/dev`
and `/user/lib` use `rwxrwxr-x`, data uses `rwxrw-r--`, directories use `rwxrwxr-x`,
and `/none/dev/hello-world` sources use `rwxrw-rw-`. None can read or execute
installed tools and shared configs (`lorry.toml`, `helix/languages.toml`,
`cargo/config.toml`) but cannot write them.

`src/tests/cross-test.sh` owns its guest scratch directories and uploads
cross-compiled test binaries to `/none/tmp` (so None-role test children can reach
them without making `/` writable or using None-closed `/user/tmp`). Native Cargo
tests create their own temporary data and test role-dependent access inside each
case. The full gate extracts the working tree and Git sources as None under
`/none/dev/motor-os`, preserving executable source flags; Interactive extracts
dependency objects under `/user/dev/lorry`. Published images contain neither tests
nor `/devtools`.

## Runtime behavior and remaining limits

- **Per-role `TMPDIR`.** Each role has its own temporary directory: `/system/tmp`,
  `/user/tmp`, and `/none/tmp`. When `rt.vdso` starts a process, a child without
  `TMPDIR` gets its role's directory. A `TMPDIR` the parent set is kept, even for a
  lower-role child; however, because std hands `rt.vdso` the merged environment, a
  value equal to the parent's own counts as inherited, and a lower-role child gets
  its own directory instead.
- **Initial modes and transitions.** Runtime-created regular files start `rw-` for
  their creator, `rwx` for higher roles, and `r--` for lower roles. Directories start
  `rwx` for the creator and higher roles and `r-x` for lower roles. Producers
  finalize executables with `rw-` → `r-x` after all writes succeed. A process may
  also change its own role from `r-x` → `rwx`, restoring write access. These two
  transitions and ordinary narrowing are allowed for every role on files and
  directories whose current parent grants that role `w`. Direct `rw-` → `rwx` remains
  denied; editable executables can use `rw-` → `r-x` → `rwx`.
- **Protected `/system` and `/user` trees.** `sys-io` enforces the same `/system` and
  `/user` boundary at runtime as the imager enforces offline: `Role::None` mutations
  under `/system` or `/user` (including sub-mounts) are unconditionally denied with
  `NotAllowed` (`PermissionDenied` in std) regardless of stored modes, while reads,
  listing, locks, execution, and copies out remain available when entry modes permit.
  For every role, `create_entry_with_permissions`, `set_all_permissions`,
  `sys-fs.toml` memfs `mode`, and cross-tree renames into `/system` or `/user` reject
  entries granting `Role::None` write access.
- **Parent authority for permission changes.** Every runtime permission change
  requires `CAP_FS_WRITE` and the calling role's `w` on the entry's immediate parent,
  including narrowing, changes to lower roles, and unchanged-mode requests. Entry-ID
  operations need parent `w` but not `x`; pathname lookup still needs `x`. Only
  System may change `/` or a mounted root. A file's own `w` still permits editing its
  contents when its parent denies permission changes: a file that Interactive may
  write in a directory whose `w` it has dropped can be edited but not chmodded.
- **Higher-role ceiling.** Every change must stay within the immediately higher
  role's permissions; System has no higher role. Narrowing cascades to lower roles,
  while widening does not automatically restore their removed permissions. Thus `r-x`
  is not a permanent seal: System can make a shipped ELF writable, and a lower role
  can make an `r-x` directory writable if its ceiling is `rwx` and its parent grants
  that role `w`. For example, None cannot chmod `/none` itself (its parent `/` is
  `rwxr-xr-x`), but can chmod entries inside `/none` (other than mounted roots) when
  their own modes allow the change.
- **Irreversible read-only modes.** A role at `r--` or `---` cannot widen its own
  permissions. The `std::fs::Permissions::set_readonly(true)` transition to `r--`
  remains irreversible for that role; replacing the file requires a writable parent.
  Exact-permissions creation is available for entries that must be linked with their
  final mode.
- **Existing directories and `create_dir_all`.** Calling `create_dir_all` on an
  existing directory first asks the filesystem to create it, which checks write
  access on its parent before detecting the existing child. Tools whose target
  directory may be writable beneath a non-writable parent (such as `rmux`, `lorry`,
  and `systest` with custom `$TMPDIR` or staging paths) check whether the directory
  exists before calling `create_dir_all`.
- **SFTP creation.** Under `/user` and `/system`, `russhd` masks None write access
  from file and directory creation hints. In an Interactive session, `mkdir` with
  `0777` creates a `rwxrwxr-x` directory and a new upload with `0666` closes with
  mode `rwxrw-r--`. Explicit requests for None write fail with `PermissionDenied`.
- **SFTP uploads.** Uploading onto an existing file replaces its contents in place
  and keeps its installed mode: `OPEN`'s mode is a creation hint. The exception is an
  upload whose mode excludes a lower role that can currently read the file: those
  roles lose access before the contents change, and under a protected parent such an
  upload is refused.
- **SFTP mode finalization.** `put -p` and `scp -p` install their mode at close.
  A mode forbidden by the parent or the protected tree fails before creation or
  truncation. `SETSTAT` and `FSETSTAT` check the mode immediately and remove lower-role
  access before further writes. To grant None write on a moved upload, use `SETSTAT`
  at its current path. `FSETSTAT` can defer a new grant only while the original path
  still names the open file. Close may remove the uploader's write access or grant
  lower roles access. New uploads start private. If another process seals the parent
  before close, the final chmod fails and the file stays private until an authorized
  role restores the parent's write access.
- **`std::fs::copy` and `cp`.** Copying transfers contents plus mode: the destination
  takes the source's permissions (stripping `Role::None` write when copying into
  `/system` or `/user`), so copying needs the caller's `w` on the
  destination's parent even when the destination file itself is writable and already
  has that mode. Where the parent denies it, or the finished mode exceeds a higher
  role's byte (such as copying an executable onto a file that System holds at `rw-`),
  the copy is refused before truncation. Replacing such a file's contents in place
  takes an ordinary write, not a copy.
- **Runtime logs.** Logs are created atomically as `rw-r-----` by System-role
  `strobe` via the exact-permissions API. Rotation renames the current file to
  `.prev`, preserving its mode. Authorized lower-role processes use `moto_sdk::log`;
  `CAP_LOG` admits a peer to `strobe` but does not grant direct filesystem access.
- **Unrestricted `/system/cfg`.** The remaining `/system/cfg` content, including
  `sys-init.cfg` and `sys-net.toml`, remains readable by None. Narrowing those reads
  requires an audit of None-role services.
- **Model boundaries and `chmod`.** The model has no users, ownership, groups, ACLs,
  sticky directories, symlinks, or numeric Unix modes. `chmod [-r] MODE PATH...`
  accepts a nine-character mode or symbolic change such as `n+w` (see
  [tools.md](tools.md)). Recursive and symbolic changes are applied one entry at a
  time, not atomically.
- **Replacement and sealing.** Non-writable files can be replaced where their parent
  directory is writable, unless an executable lock applies. A permanent System seal
  requires `r--` or `---`, which also removes execute or directory traversal
  permission.

### Executable files in use

Motor OS locks an executable while loading it and while any process uses it for
demand paging. Writes, truncation, deletion, renaming, replacement by renaming
another file onto it, permission changes (`chmod`), and `copy_file_range` into it
fail with `E_NOT_ALLOWED`. This applies even when file and directory permissions
would otherwise allow the operation.

The lock lasts until the last process using those mappings exits or is killed. It no
longer blocks file operations once that exit is visible. A daemon can therefore keep
its executable locked for its whole lifetime.

Files smaller than 1 MiB are loaded completely during spawn. They keep no executable
lock after the child is created. The same is true of any larger image that the loader
loads completely.
