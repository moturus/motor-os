# Tools and commands in Motor OS

## VM running helpers

After [building Motor OS](./build.md), `vm_images/debug` or `vm_images/release`
contains the disk images, PVH boot artifacts (`kloader`, `initrd`), host
`tools/imager`, and VM launch scripts.

### Disk images

- `motor-os-base.img` (raw, 64 MiB): minimal bootable system (`sys-init`,
  `sys-tty`, `strobe`, `russhd`, `rush`, `sysbox` including `ping` and `ss`,
  `red`, and `rmux`). Configures static IPv4/IPv6 networking and SSH, with no
  DNS resolver.
- `motor-os.qcow2` (qcow2, 32 GiB): the standard image. Adds `dns-resolver`,
  WireGuard (`wg`, `wg-tool`), `curl`, the SSH client suite (`ssh`, `scp`,
  `sftp`, `ssh-keygen`, `ssh-copy-id`), `httpd`, `httpd-axum`, `kibim`,
  `installer`, `rg`, `tar`, `zstd`, `tree`, `timeout`, and C library
  configuration.
- `motor-os.img` (raw, 256 MiB): the standard image in raw format for
  Firecracker, built explicitly with `make raw.img` (or
  `make raw.img BUILD=release`); ordinary `make` does not build it.

Neither image ships test suites or native compilers. Install the native
toolchain archive onto the standard image to add `/user/bin/dev` and
`/user/lib/{llvm,rust,...}` ([toolchain.md](toolchain.md)).

### Host scripts and environment variables

| Script                    | Role                                                                |
| ------------------------- | ------------------------------------------------------------------- |
| `create-tap.sh`           | Creates `moto-tap` (`192.168.4.1/24`, `2001:db8::1/64`) + NAT       |
| `run-qemu.sh`             | Boots under QEMU (`-nographic`, default 4 vCPUs, 1024 MiB)          |
| `run-qemu-echr.sh`        | Like `run-qemu.sh`, moving QEMU escape from `Ctrl+A` to `Ctrl+T`    |
| `run-chv.sh`              | Boots under Cloud Hypervisor (`cloud-hypervisor-static` on `PATH`)  |
| `run-fc.sh`               | Boots a raw image under Firecracker (`firecracker`, 2 vCPUs/64 MiB) |
| `ssh-into-motor-os-vm.sh` | Opens SSH to `motor@192.168.4.2:2222` using bundled `test.key`      |

Run `create-tap.sh` after a host reboot to restore the tap, IPv4 forwarding,
and the nftables masquerade rule that lets VMs reach the Internet. The helper
uses `sudo` and stops at the first setup error. Both `./create-tap.sh` and
`sudo ./create-tap.sh` assign the tap to the invoking user.

`src/build-motor-os.sh` performs the same setup via
`src/build-scripts/build-base.sh`. Plain `make` skips host networking setup.
On kernels with the fix for CVE-2026-99281, an unprivileged VMM needs a tap
with an owner or group and must match each one that is set. QEMU reports
`Operation not permitted` if the kernel denies access. The build script
replaces a tap whose ownership prevents the current user from attaching.

`run-qemu.sh`, `run-qemu-echr.sh`, `run-chv.sh`, and `run-fc.sh` share one
host-wide lock (`MOTO_QEMU_LOCK`, default `/tmp/motor-os-qemu.$(id -u).lock`)
so concurrent VMs do not clash on `moto-tap`. `ssh-into-motor-os-vm.sh` passes
extra arguments to `ssh` (for example,
`./ssh-into-motor-os-vm.sh ls /user/bin`).

| Variable               | Effect                                                             |
| ---------------------- | ------------------------------------------------------------------ |
| `MOTO_IMAGE`           | Image next to launcher (`motor-os.qcow2`; `motor-os-base.img` FC)  |
| `MOTO_SMP`             | Default vCPU count (4 for QEMU/CHV, 2 for Firecracker)             |
| `MOTO_MEMORY_MIB`      | Default RAM in MiB (1024 for QEMU/CHV, 64 for Firecracker)         |
| `MOTO_QEMU_USER_NET=1` | QEMU user-mode networking (no `sudo`, SSH on `localhost:10023`)    |
| `MOTO_HUGEPAGES=0`     | Disables host hugetlbfs/THP guest RAM backing                      |
| `MOTO_SHARED_MEM=1`    | QEMU shared memfd guest RAM (for vhost-user devices such as vsock) |
| `MOTO_CHV_RUNTIME_DIR` | Cloud Hypervisor API socket and log directory (default `/tmp`)     |
| `MOTO_FC_RUNTIME_DIR`  | Firecracker config, API socket, and log directory (default `/tmp`) |
| `MOTO_FC_VSOCK_UDS`    | Optional Firecracker vsock UDS path (guest CID 3)                  |

QEMU and Cloud Hypervisor accept both qcow2 and raw images; Firecracker
requires raw images and raw extra disks.

### Launcher options

Put launcher options before `--` or any VMM-specific arguments. `run-qemu.sh`,
`run-chv.sh`, and `run-fc.sh` accept `--cpus N`, `--memory SIZE` (positive
integer with `M` or `G` suffix, overriding `MOTO_SMP` and `MOTO_MEMORY_MIB`),
`--no-network`, `--root-read-only`, and repeatable `--extra-disk FILE` /
`--extra-disk-ro FILE` (a plain file name next to the launcher).
`run-qemu-echr.sh` forwards the same options (and likewise refuses
`--system-tty`). Extra disks are used only through Motor FS mounts in
`/system/cfg/sys-fs.toml` ([fs-mount.md](fs-mount.md),
[fs-permissions.md](fs-permissions.md)); `--root-read-only` needs a read-only
root configured in the image.

`--system-tty` on `run-chv.sh` and `run-fc.sh` selects a System serial console
for that boot, overriding the console role in `sys-init.cfg`. The launcher
appends the bare `system-tty` kernel option and preserves existing boot
arguments. Other service roles and the console's remaining capabilities stay
the same; without it, the configured console role applies. `run-qemu.sh` and
`run-qemu-echr.sh` refuse `--system-tty` because disk boot has no kernel
command line.

`--no-network` omits the VirtIO network device. The serial console remains
available, and guest loopback follows `/system/cfg/sys-net.toml`. For example:

```sh
./run-chv.sh --system-tty --no-network
MOTO_IMAGE=motor-os.img ./run-fc.sh --system-tty
./run-qemu-echr.sh --no-network
```

The kernel retains the original command-line bytes and exposes them through
`SysRay::OP_QUERY_CMDLINE` only to System processes. `SysRay::query_cmdline`
copies into a caller buffer and returns `(written, total)`, excluding the
terminating NUL. `sys-init` queries the kernel directly and accepts
`system-tty` only as a complete ASCII-whitespace-separated token. Empty or
absent command lines select no options; `system-tty=1` and `no-system-tty` do
not select a System console. Command lines must terminate within 4096 bytes of
mapped boot RAM, including the NUL; an invalid address or missing terminator
fails boot. See [testing.md](testing.md#cross-testsh) for boot-option test
coverage.

For host-side image creation, data filesystems, guest files, permission
changes, resizing, and SSH/TLS credential replacement, see the
[imager command reference](imager.md).

## Vsock test prerequisites

The vsock guest tests use local Unix-domain host peers, not host `AF_VSOCK` or
`/dev/vhost-vsock`. QEMU requires the pinned `vhost-device-vsock` 0.3.0
backend. It is a test dependency, so the toolchain build does not install it.
The vsock harnesses do, once, when the host has none, which is the same as
running this from the checkout with network access:

```sh
cargo install --locked --version 0.3.0 vhost-device-vsock
```

The lookup in `src/tests/cross-test.sh` takes an explicit `VHOST_DEVICE_VSOCK`
path first, then `PATH`, where `cargo install` puts the backend beside `cargo`
itself. It checks the version and never skips coverage. An explicit path is
only checked, never replaced; a failed install or a mismatched explicit backend
fails the test and prints the command.

QEMU uses opt-in shared guest RAM (`MOTO_SHARED_MEM=1`), preserving the
runner's hugepage policy and any `MOTO_HUGEPAGES` override.

`src/tests/cross-test.sh` runs the IP-disabled discovery cases
(`cross_vsock_discovery`) first, then the outgoing stream tests
(`cross_vsock_outgoing`) on the selected VMM (Cloud Hypervisor by default).
The full standard suite calls this phase. Both `full-test.sh` and
`cross-test.sh` build `raw.img` for every VMM (so boot-option checks can test
Firecracker when installed); selecting `--vmm fc` runs against `motor-os.img`
and skips toolchain-archive build and installation, package checks, native
guest tests, and tool-dependent cross checks ([testing.md](testing.md)). All
phases share the VM lock and run sequentially; each owns and reaps its VMM and
any backend/peer processes. See [vsock.md](vsock.md) for the VirtIO-vsock
design and API.

## Tools available inside the Motor OS VM

Motor OS boots into `rush` (`src/bin/rush`), a POSIX-style shell tested against
`dash` with emacs line editing, UTF-8, tab completion, persistent history,
reverse search, pipelines, functions, aliases, and role-colored prompts.

- `/user/bin` holds standard-image commands (`ls /user/bin`): `sysbox` applets
  (`caps`, `cat`, `chmod`, `cp`, `cut`, `date`, `df`, `diff`, `echo`, `find`,
  `findmnt`, `free`, `head`, `kill`, `less`, `loop`, `ls`, `mkdir`, `mv`,
  `nproc`, `ping`, `printenv`, `ps`, `pstat`, `rm`, `rmdir`, `sleep`, `sort`,
  `ss`, `stats`, `tail`, `time`, `timeout`, `top`, `tr`, `uname`, `uniq`,
  `uptime`, `wc`, `which`, `xargs`), `untrusted`, `rush`, `rmux`, `red`,
  `kibim`, `curl`, `rg`, `tar`, `zstd`, `tree`, `installer`, `httpd`,
  `httpd-axum`, the SSH client suite (`ssh`, `scp`, `sftp`, `ssh-keygen`,
  `ssh-copy-id`), and WireGuard (`wg`, `wg-tool`).
- `/user/bin/dev` is added when installing the native toolchain archive onto
  the standard image (extending `PATH`): `rustc`, `rust-analyzer`, `rustfmt`,
  `clippy-driver`, Clang/LLVM (`cc`, `c++`, `ar`), `lorry`, `packager`, `mdbg`,
  `hx` (Helix), `gix`, `jj`, `rlc`, `lua`, `qjs`/`qjsc`, `sed`, `javy`,
  `wasmi`, `wasmtime`, and `wasmtime-rt`, plus `/user/lib/www/` and
  `/user/lib/imager/imager`.

### Dedicated guides

| Topic                     | Document                                                         |
| ------------------------- | ---------------------------------------------------------------- |
| Capabilities and roles    | [caps](caps.md), [process-roles](process-roles.md)               |
| Filesystem and mounts     | [fs-permissions](fs-permissions.md), [fs-mount](fs-mount.md)     |
| Images and host `imager`  | [imager](imager.md)                                              |
| Networking, DNS, vsock    | [networking](networking.md), [dns](dns.md), [vsock](vsock.md)    |
| WireGuard VPN             | [wireguard](wireguard.md)                                        |
| SSH client and forwarding | [ssh-client](ssh-client.md), [ssh-forwarding](ssh-forwarding.md) |
| Packages                  | [packaging](packaging.md)                                        |
| Git and Jujutsu           | [gix](gix.md), [jujutsu](jujutsu.md)                             |
| Helix and `rust-analyzer` | [helix](helix.md)                                                |
| QuickJS-NG and Wasm       | [quickjs](quickjs.md), [wasm](wasm.md)                           |
| C/C++ and toolchains      | [libc](libc.md), [toolchain](toolchain.md)                       |
| Test runners and suites   | [testing](testing.md)                                            |

### Selected `sysbox` applets

`free`, `kill`, `ping`, `printenv`, `ps`, `ss`, `stats`, and `top` inspect or
control the running system; `kill` is an external `sysbox` applet at
`/user/bin/kill`, not a `rush` builtin. Key `sysbox` applets with detailed
flags and contracts:

| Applet  | Summary                                                       |
| ------- | ------------------------------------------------------------- |
| `caps`  | Print a process's capability mask in hex and by name          |
| `kill`  | Terminate a process by PID under role and ancestry rules      |
| `chmod` | Set System/Interactive/None filesystem permissions            |
| `mkdir` | Create directories (`-p` / `--parents`)                       |
| `sort`  | Sort newline-delimited byte strings with keys and `-n`/`-h`   |
| `uniq`  | Filter or count consecutive equal byte lines                  |
| `cut`   | Select byte positions or delimited fields                     |
| `tr`    | Translate, delete, or squeeze byte sets                       |
| `echo`  | External `echo` with `-n`/`-e`/`-E` and byte escapes          |
| `xargs` | Run commands over batched UTF-8 arguments (128 KiB max batch) |
| `ping`  | ICMP echo for IPv4, IPv6, `localhost`, and DNS names          |
| `head`  | Print leading lines or bytes (`-n`, `-c`, `-z`, GNU suffixes) |
| `tail`  | Print trailing lines/bytes and follow files (`-f`)            |
| `diff`  | Compare files or directories line by line (GNU-compatible)    |

#### Permissions and directories

- `caps [PID]` prints a process's [capability mask](caps.md) in hex and by
  name; without a PID it prints the shell's own mask.
- `kill PID` terminates a process directly by PID (Motor OS has no POSIX
  signals). It refuses killing oneself, an ancestor, a higher-role process, a
  `CAP_IO_MANAGER` holder, or a boot service started by `sys-init`, and
  restricts `None`-role callers to strict descendants.
- `chmod [-r] MODE PATH...` sets [filesystem permissions](fs-permissions.md).
  `MODE` is nine characters in System/Interactive/None order, such as
  `rwxr-xr--`, or a change such as `n+w`: one or more of the roles `s`, `i`,
  and `n`, then `+`, `-`, or `=`, then zero or more of `r`, `w`, and `x`.
  Removing `r` also removes `w` and `x`, and a permission removed from a role
  is also removed from the roles below it. A change that would leave `w` or `x`
  without `r`, or give a role more than the role above it, fails instead of
  granting anything else. `-r` also changes everything inside each directory,
  including mounted filesystems. A directory change that removes permissions is
  made after the directory's contents, any other one before them, so a caller
  can narrow or restore its own `w` on a whole tree. An entry that cannot be
  changed is reported, the others are still changed, and the exit status is 1.
- `mkdir [-p | --parents] [--] DIRECTORY...` creates directories. With `-p`, it
  creates missing parents and accepts directories that already exist; files
  blocking a directory are errors. Other creation flags are refused.

#### Text, streams, and files

- `sort [-nhrufsc] [-k KEY] [-t BYTE] [-o FILE] [--] [FILE]...` sorts
  newline-delimited byte strings, reading standard input for no file or `-`.
  Flags reverse order, remove equal keys, fold ASCII case, keep equal keys
  stable, check order, or select an output file. Numeric mode (`-n`) compares
  decimal prefixes exactly; human-size mode (`-h`) compares suffix ranks and
  then mantissas. Neither rounds through floating point. Input is read before
  opening output. Keys use `FIELD[.BYTE][,FIELD[.BYTE]]`, with repeated `-k`
  for tie breakers; `-t` selects a single-byte separator (including `\0`),
  otherwise fields start with their leading spaces/tabs. A local `b/n/h/f/r`
  key modifier overrides global ordering flags for that key; `b` skips leading
  blanks at its position. For example, `sort -t: -k2,2n -k1,1r` sorts field 2
  numerically, then field 1 in reverse byte order.
- `uniq [-cdui] [--] [INPUT [OUTPUT]]` groups consecutive equal byte lines,
  retaining the first line's spelling. `-c` counts, `-d` keeps repeated groups,
  `-u` keeps single lines, and `-i` folds ASCII case; `-` selects standard I/O.
  It streams input; use `sort` first to group nonadjacent duplicates.
- `cut (-b LIST | -c LIST | -f LIST) [-d BYTE] [-s] [--complement] [--]`
  `[FILE]...` selects bytes or fields. Byte selection uses the C locale (`-c`
  also counts bytes). Lists contain one-based positions, `N-M`, `-M`, or `N-`;
  overlapping selections appear once in input order. No files or `-` reads
  standard input; `--complement` selects other positions. `-f LIST` selects
  fields, with TAB by default or a single-byte `-d` delimiter (empty `-d` means
  NUL). `-s` suppresses undelimited lines; otherwise they pass through.
  Selected fields retain their input order and delimiter.
- `tr [-dsc] [--] SET1 [SET2]` streams bytes, translating, deleting (`-d`), or
  squeezing (`-s`); `-c` complements `SET1`. Two sets translate or combine
  deletion/squeezing. Short destinations repeat their last byte; aligned
  `[:lower:]/[:upper:]` pairs convert ASCII case. Sets support byte ranges,
  backslash/octal escapes, and C-locale POSIX classes, including `[:space:]`.
  Repetition/equivalence constructs are refused.
- `echo [-neE] [ARG]...` prints arguments separated by spaces. `-n` omits the
  trailing newline; `-e` enables byte escapes and `-E` disables them. Escapes
  include octal/hex bytes and `\c` to stop output. `POSIXLY_CORRECT` enables
  escapes and restricts option parsing. Rush retains its built-in `echo`; use
  `sysbox echo` or `/user/bin/echo` to select this implementation.
- `xargs [-0r] [-d BYTE] [-n COUNT] [-I MARKER] [-t] [--] [COMMAND [ARG]...]`
  reads UTF-8 arguments and runs the command directly. Default input recognizes
  quotes and backslashes; `-0` reads literal NUL-separated arguments. `-d` uses
  a single-byte or escaped delimiter without quoting; `-n` limits arguments per
  invocation. `-r` skips empty input. Batches are bounded to 128 KiB and
  children receive EOF on stdin. With no command it runs `sysbox echo`. `-I`
  replaces all marker occurrences in each initial argument using one input
  record per invocation (newline records by default, literal with `-0`/`-d`);
  leading blanks are skipped only in newline-record mode. `-t` traces a quoted
  display of the direct invocation. Replacement size is checked before
  allocation. `-n` and `-I` are mutually exclusive; last wins with a
  diagnostic, apart from `-n1` after `-I`. Child failure statuses are 123
  (ordinary failure), 124 (exit 255), 125 (signal where reported), 126 (cannot
  execute), and 127 (not found).
- `ping [-c COUNT] [-i SECONDS] [-W SECONDS] [-s BYTES] DESTINATION` supports
  numeric IPv4 and IPv6 addresses, `localhost`, and DNS names (DNS names
  require the standard image's `dns-resolver`).
- `head [-n [-]NUM | -c [-]NUM] [-q | -v] [-z] [FILE]...` prints the first 10
  lines of each file, or the first `NUM` lines or bytes; a leading `-` on `NUM`
  prints all but the last `NUM` instead. `NUM` takes the GNU multiplier
  suffixes (`b`, `K`, `kB`, `KiB`, `M`, ...), and the obsolete `head -NUM` form
  works.
- `tail [-f] [-n [+]NUM | -c [+]NUM] [-q | -v] [-z] [FILE]...` prints the last
  10 lines of each file, or the last `NUM` lines or bytes. A leading `+` on
  `NUM` starts at line or byte `NUM` instead. It takes the same `NUM` suffixes
  as `head` and the obsolete `tail -NUM` and `tail +NUM` forms. With `-f` or
  `--follow`, it checks each open regular file once a second and prints
  appended bytes. It follows the original file across a rename and reads from
  the start if it sees the file shrink below its read position.
- `diff [-u | -U NUM | -c | -C NUM] [-q] [-s] [-r] [-N] [-i] [-b] [-w] [-a]`
  `[-d] [--label LABEL]... FILE1 FILE2` compares files, or directories, line by
  line. The output formats, messages, and exit status (0 same, 1 different, 2
  trouble) follow GNU `diff`, and so do the hunks: it finds the same edit
  script GNU `diff` does. Side-by-side and ed output, `-B`, `-I`, and `-x` are
  not supported.

### Logs, tests, and stack traces

- `/system/logs` contains current and rotated service logs. Interactive
  sessions can list and read them, System-role `strobe` alone creates and
  rotates them, and None-role processes cannot traverse the directory. The
  unfiltered kernel stream is `/system/logs/kernel.log`; its previous 4 MiB
  generation is `kernel.log.prev`. Strobe applies the same size bound to every
  tag and removes the oldest `.prev` files when free space falls below 50 MiB.
  Runtime diagnostics go to the process's stderr first, including debug records
  when debug logging is configured; for these diagnostics, the kernel log is a
  capability-gated fallback when that write fails.
- There is no Cargo on Motor OS. `src/tests/full-native-test.sh` runs native
  crate tests with `lorry test` in an uploaded source checkout, and runs
  `systest`, `mio-test`, and `tokio-tests` as test programs with `lorry run`
  (only `systest --test command_debug` uses `lorry test`); see
  [testing.md](testing.md).
- `/user/bin/dev/mdbg print-stacks $PID` (installed by the native toolchain;
  find `$PID` with `ps`) extracts stack traces for all threads in the target
  process. `mdbg` cannot attach to kernel/system processes (PID `< 2`), itself,
  ancestors of the caller (such as `sys-io`, `sys-init`, `sys-tty`, or `russhd`
  from an SSH session), or—without `CAP_SYS`—processes holding `CAP_SYS`,
  `CAP_IO_MANAGER`, or capabilities (other than `CAP_LOG`) that `mdbg` does not
  hold; `None`-role callers cannot attach at all. Stack traces are raw
  addresses; symbolize them on the host with `addr2line` against the unstripped
  binary, for example:
  `build/obj/[debug|release]/dns-resolver/x86_64-unknown-motor/[debug|release]/dns-resolver`.
  Frames inside the VDSO are marked (`-- rt.vdso`) and symbolize with
  `addr2line` against
  `build/obj/[debug|release]/vdso/x86_64-unknown-motor/[debug|release]/rt`.

## Motor OS packages

The standard image includes `installer`. The native toolchain adds `packager`
for building packages from local files, directories, and Git repositories.
Signing is optional. See
[Building and installing Motor OS packages](packaging.md).

## Git on Motor OS

The toolchain archive installs `/user/bin/dev/gix` for Git repositories:
HTTPS/SSH clone and fetch, local inspection and authoring, branch switching,
merging, rebasing, and single-ref HTTPS/SSH push. See
[gix on Motor OS](gix.md) for commands, configuration, recovery, and limits,
and [jujutsu.md](jujutsu.md) for `/user/bin/dev/jj`.

For more details, see [https://motor-os.org](https://motor-os.org).
