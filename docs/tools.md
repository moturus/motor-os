# Tools/commands available in Motor OS

## VM running helpers

After successfully [building Motor OS image](./build.md),
`$MOTORH/motor-os/vm_images/[debug|release]` directory will contain several data files
and several useful scripts:

- `motor-os-base.img` contains the minimal bootable system and user shell tools;
- `motor-os.qcow2` is the standard production image, adding networking, DNS, and
  regular user programs;
- `create-tap.sh` creates the local `moto-tap` interface the VMs use for
  networking and the NAT rules that let them reach the Internet; the build runs
  the same steps, so it is needed only after a host reboot;
- `run-qemu.sh` and `run-chv.sh` run the image selected by `MOTO_IMAGE`; it
  defaults to `motor-os.qcow2`. QEMU and Cloud Hypervisor also accept the raw
  images. `run-fc.sh` requires a raw image and defaults to the base image.
  `make raw.img` (or `make raw.img BUILD=release`) explicitly builds
  `motor-os.img`, the standard image in raw format; ordinary `make` does not.
  The three launchers also take `--cpus N`, `--memory SIZE`,
  `--root-read-only`, and repeatable `--extra-disk FILE` /
  `--extra-disk-ro FILE` (a plain file name next to the launcher). Extra disks
  are used only through Motor FS mounts in `/system/cfg/sys-fs.toml`
  ([fs-permissions.md](fs-permissions.md)); a read-only root disk needs a
  read-only root configured in the image.

`--system-tty` on `run-chv.sh` and `run-fc.sh` selects a System serial
console for that boot, overriding the console role in `sys-init.cfg`.
The launcher appends the bare `system-tty` kernel option and preserves
existing boot arguments. Other service roles and the console's remaining
capabilities stay the same. Without the option, the configured console role
applies. `run-qemu.sh` and `run-qemu-echr.sh` refuse it because disk boot has
no kernel command line.

All three launchers accept `--no-network` to omit the network device;
`run-qemu-echr.sh` forwards it too. The serial console remains available,
and guest loopback follows the image's networking configuration. Put these
launcher options before `--` or any VMM-specific arguments. For example:

```sh
./run-chv.sh --system-tty --no-network
MOTO_IMAGE=motor-os.img ./run-fc.sh --system-tty
./run-qemu-echr.sh --no-network
```

The kernel retains the original command-line bytes and exposes them through
`SysRay::OP_QUERY_CMDLINE` only to System processes. `SysRay::query_cmdline`
copies into a caller buffer and returns `(written, total)`, excluding the
terminating NUL. sys-init queries the kernel directly and accepts `system-tty`
only as a complete ASCII-whitespace-separated token. Empty or absent command
lines select no options; `system-tty=1` and `no-system-tty` do not select a
System console. Command lines must terminate within 4096 bytes of mapped boot
RAM, including the NUL; an invalid address or missing terminator fails boot.

`src/tests/cross-test.sh` checks the
standard image's console capabilities and boots without a network device.
boot options on every available VMM. Guest tests check the query's
bytes and access control. Kernel command-line reader self-tests run inside
debug Motor OS boots; sys-init's parser has host unit tests, and
the host checks in `full-test.sh` verify argument construction and QEMU's refusal.

For host-side image creation, data filesystems, guest files, permission
changes, resizing, and SSH/TLS credential replacement, see the [imager command reference](imager.md).

## Vsock test prerequisites

The vsock guest tests use local Unix-domain host peers, not host `AF_VSOCK`
or `/dev/vhost-vsock`. QEMU requires the pinned `vhost-device-vsock` 0.3.0
backend. It is a test dependency, so the toolchain build does not install
it. The vsock harnesses do, once, when the host has none, which is the same
as running this from the checkout with network access:

```sh
cargo install --locked --version 0.3.0 vhost-device-vsock
```

The lookup in `src/tests/cross-test.sh` takes an explicit
`VHOST_DEVICE_VSOCK` path first, then `PATH`, where `cargo install` puts the
backend beside `cargo` itself. It checks the version and never skips
coverage. An explicit path is only checked, never replaced; a failed install
or a mismatched explicit backend fails the test and prints the command.

QEMU uses opt-in shared guest RAM (`MOTO_SHARED_MEM=1`), preserving
the runner's hugepage policy and any `MOTO_HUGEPAGES` override.

`src/tests/cross-test.sh` runs outgoing stream
tests on the selected VMM (Cloud Hypervisor by default), then the IP-disabled
discovery cases on the same VMM. The full standard suite calls this phase.
The selected Firecracker phase requests `raw.img` and skips development tools.
All phases share the VM lock and run
sequentially; each owns and reaps its VMM and any backend/peer processes.

## Tools available inside the Motor OS VM

This is how `top` looks like:

![top](top.png)

Motor OS boots into a unix-like shell [rush](https://github.com/moturus/rush).
The shell is somewhat barebones now (contributions are welcome!).

- `ls /user/bin` shows the standard commands; installing the toolchain archive
  adds development tools in `/user/bin/dev` and extends `PATH`;
- `free`, `kill`, `ping`, `printenv`, `ps`, `ss`, and `top` are worth mentioning;
- `caps [PID]` prints a process's [capability mask](caps.md) in hex and by
  name; without a PID it prints the shell's own mask;
- `chmod [-r] MODE PATH...` sets [filesystem permissions](fs-permissions.md).
  MODE is nine characters in System/Interactive/None order, such as
  `rwxr-xr--`, or a change such as `n+w`: one or more of the roles `s`, `i`
  and `n`, then `+`, `-` or `=`, then zero or more of `r`, `w` and `x`.
  Removing `r` also removes `w` and `x`, and a permission removed from a role
  is also removed from the roles below it. A change that would leave `w` or
  `x` without `r`, or give a role more than the role above it, fails instead
  of granting anything else. `-r` also changes everything inside each
  directory, including mounted filesystems. A directory change that removes
  permissions is made after the directory's contents, any other one before
  them, so a caller can narrow or restore its own `w` on a whole tree. An
  entry that cannot be changed is reported, the others are still changed,
  and the exit status is 1;
- `mkdir [-p | --parents] [--] DIRECTORY...` creates directories. With `-p`,
  it creates missing parents and accepts directories that already exist;
  files blocking a directory are errors. Other creation flags are refused;
- `sort [-nhrufsc] [-k KEY] [-t BYTE] [-o FILE] [--] [FILE]...` sorts newline-delimited byte
  strings, reading standard input for no file or `-`. Flags reverse order,
  remove equal keys, fold ASCII case, keep equal keys stable, check order,
  or select an output file. Numeric mode (`-n`) compares decimal prefixes
  exactly; human-size mode (`-h`) compares suffix ranks and then mantissas.
  Neither rounds through floating point. Input is read before opening output.
  Keys use `FIELD[.BYTE][,FIELD[.BYTE]]`, with repeated `-k` for tie breakers;
  `-t` selects a single-byte separator (including `\0`), otherwise fields
  start with their leading spaces/tabs. A local `b/n/h/f/r` key modifier
  overrides global ordering flags for that key; `b` skips leading blanks at
  its position. For example, `sort -t: -k2,2n -k1,1r` sorts field 2 numerically,
  then field 1 in reverse byte order;
- `uniq [-cdui] [--] [INPUT [OUTPUT]]` groups consecutive equal byte lines,
  retaining the first line's spelling. `-c` counts, `-d` keeps repeated groups,
  `-u` keeps single lines and `-i` folds ASCII case; `-` selects standard I/O.
  It streams input; use `sort` first to group nonadjacent duplicates;
- `cut (-b LIST | -c LIST | -f LIST) [-d BYTE] [-s] [--complement] [--] [FILE]...`
  selects bytes or fields. Byte selection uses the C locale (`-c` also counts bytes). Lists contain one-based positions,
  `N-M`, `-M` or `N-`; overlapping selections appear once in input order.
  No files or `-` reads standard input; `--complement` selects other positions.
  `-f LIST` selects fields, with TAB by default or a single-byte `-d` delimiter
  (empty `-d` means NUL). `-s` suppresses undelimited lines; otherwise they pass
  through. Selected fields retain their input order and delimiter;
- `tr [-dsc] [--] SET1 [SET2]` streams bytes, translating, deleting (`-d`)
  or squeezing (`-s`); `-c` complements SET1. Two sets translate or combine
  deletion/squeezing. Short destinations repeat their last byte; aligned
  `[:lower:]/[:upper:]` pairs convert ASCII case. Sets support byte ranges,
  backslash/octal escapes and C-locale POSIX classes, including `[:space:]`.
  Repetition/equivalence constructs are refused;
- `echo [-neE] [ARG]...` prints arguments separated by spaces. `-n` omits
  the trailing newline; `-e` enables byte escapes and `-E` disables them.
  Escapes include octal/hex bytes and `\c` to stop output. `POSIXLY_CORRECT`
  enables escapes and restricts option parsing. Rush retains its built-in echo;
  use `sysbox echo` or `/user/bin/echo` to select this implementation;
- `xargs [-0r] [-d BYTE] [-n COUNT] [-I MARKER] [-t] [--] [COMMAND [ARG]...]` reads UTF-8 arguments and runs the
  command directly. Default input recognizes quotes and backslashes; `-0`
  reads literal NUL-separated arguments. `-d` uses a single-byte or escaped
  delimiter without quoting; `-n` limits arguments per invocation. `-r` skips empty input. Batches are
  bounded to 128 KiB and children receive EOF on stdin. With no command it runs sysbox `echo`.
  `-I` replaces all marker occurrences in each initial argument using one
  input record per invocation (newline records by default, literal with
  `-0/-d`); leading blanks are skipped only in newline-record mode. `-t`
  traces a quoted display of the direct invocation. Replacement size is
  checked before allocation. `-n` and `-I` are mutually exclusive; last wins
  with a diagnostic, apart from `-n1` after `-I`.
  Child failure statuses are 123 (ordinary failure), 124 (exit 255),
  125 (signal where reported), 126 (cannot execute) and 127 (not found);
- `ping [-c COUNT] [-i SECONDS] [-W SECONDS] [-s BYTES] DESTINATION` supports
  numeric IPv4 and IPv6 addresses, `localhost`, and DNS names;
- `head [-n [-]NUM | -c [-]NUM] [-q | -v] [-z] [FILE]...` prints the first 10
  lines of each file, or the first NUM lines or bytes; a leading `-` on NUM
  prints all but the last NUM instead. NUM takes the GNU multiplier suffixes
  (`b`, `K`, `kB`, `KiB`, `M`, ...), and the obsolete `head -NUM` form works;
- `tail [-f] [-n [+]NUM | -c [+]NUM] [-q | -v] [-z] [FILE]...` prints the last 10
  lines of each file, or the last NUM lines or bytes. A leading `+` on NUM
  starts at line or byte NUM instead. It takes the same NUM suffixes as `head`
  and the obsolete `tail -NUM` and `tail +NUM` forms. With `-f` or `--follow`,
  it checks each open regular file once a second and prints appended bytes.
  It follows the original file across a rename and reads from the start if
  it sees the file shrink below its read position.
- `diff [-u | -U NUM | -c | -C NUM] [-q] [-s] [-r] [-N] [-i] [-b] [-w] [-a] [-d]
  [--label LABEL]... FILE1 FILE2` compares files, or directories, line by line.
  The output formats, messages and exit status (0 same, 1 different, 2
  trouble) follow GNU `diff`, and so do the hunks: it finds the same edit
  script GNU `diff` does. Side-by-side and ed output, `-B`, `-I` and `-x`
  are not supported;
- Native Cargo harnesses for systest, mio, and Tokio run through
  `src/tests/full-native-test.sh` in an uploaded source checkout;
- `/system/logs` contains current and rotated service logs. Interactive
  sessions can list and read them, System-role strobe alone creates and rotates
  them, and None-role processes cannot traverse the directory. The unfiltered
  kernel stream is `/system/logs/kernel.log`; its previous 4 MiB generation is
  `kernel.log.prev`. Strobe applies the same size bound to every tag and removes
  the oldest `.prev` files when free space falls below 50 MiB. Runtime
  diagnostics go to the process's stderr first, including debug records when
  debug logging is configured; for these diagnostics, the kernel log is a
  capability-gated fallback when that write fails;
- `/user/bin/dev/mdbg print-stacks $PID`, where `$PID` can be deduced by running `ps`, will
  (attempt) to extract stack traces for all threads in the process; the stack traces
  are addresses, so `addr2line` will need to be used with the binary
  (e.g. `$MOTORH/motor-os/build/obj/debug/sys-io/x86_64-unknown-motor/debug/sys-io`);
  - stack traces reaching into the VDSO object will be marked as so, and can be symbolized
  using `addr2line` applied to `$MOTORH/motor-os/build/obj/debug/vdso/x86_64-unknown-motor/debug/rt`.

![ps -H](ps.png)

## Motor OS packages

The standard image includes `installer`. The native toolchain adds `packager`
for building packages from local files, directories, and Git repositories.
Signing is optional. [Building and installing Motor OS packages](packaging.md)

## Git on Motor OS

The toolchain archive installs `/user/bin/dev/gix` for Git repositories:
HTTPS/SSH clone and fetch, local inspection and authoring, branch switching,
merging, and single-ref HTTPS/SSH push. See [gix on Motor OS](gix.md) for
commands, configuration, recovery and limits.

For more details, see [https://motor-os.org](https://motor-os.org).
