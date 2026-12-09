# Helix on Motor OS

The toolchain archive includes the Motor OS port of Helix 25.07.1, native
rust-analyzer, and native rustfmt. Helix runs on the console, over SSH, and
inside an rmux pane. Install the archive on the standard image to use it.

## Using the editor

After installing the toolchain, boot with
`MOTO_MEMORY_MIB=8192 vm_images/release/run-chv.sh`. Create a small project in
Motor OS; it needs no downloads:

```sh
cd /none/dev
lorry new hello
cd hello
cat > src/greeting.rs <<'RS'
/// A constant to explore with hover, completion, and go-to-definition.
pub const ANSWER: u32 = 42;
RS
cat > src/main.rs <<'RS'
#![feature(motor_ext)]
mod greeting;
fn main() {
    let answer: u32 = greeting::ANSWER;
    println!("Hello from Motor OS! The answer is {answer}.");
    println!("Runtime version: {}", std::os::motor::rt_version());
}
RS
hx src/main.rs
```

Starting `hx` without arguments and opening the file with `:o src/main.rs` also
works. Wait for initial source loading and indexing to finish (the LSP spinner
stops) before semantic navigation. The first compiler check can finish before
the project and standard-library sources have loaded.

| Command                  | Action                                 |
| ------------------------ | -------------------------------------- |
| `Space k` on `ANSWER`    | Show hover documentation               |
| `g d` on `ANSWER`        | Open the definition in `greeting.rs`   |
| `Ctrl-o`                 | Return from navigation                 |
| `Ctrl-x` in insert mode  | Request completion                     |
| `Space d`                | Open document diagnostics              |
| `:format`                | Format the buffer without saving       |
| `:w`                     | Format, save, and run compiler check   |
| `:log-open`              | Open the editor log                    |
| `:lsp-restart`           | Restart the language server            |

Changing the example's `answer` binding from `u32` to `bool` and saving
produces a compiler diagnostic; restoring `u32` and saving clears it.
Navigation on `rt_version` opens the installed Motor OS standard library.

Same-crate definitions and module navigation also work in a fresh checkout with
explicit workspace members, including `src/sys/tools/sysbox` in Motor OS. Lorry
provides source metadata without dependency preparation or a lockfile.
rust-analyzer uses it as an offline fallback and logs the full metadata error.

Dependency navigation and resolved features need a current lock and sources
prepared explicitly with `lorry fetch`. Metadata describes the whole workspace
even through a member manifest and does not require admission. Generated
sources and compiler checks additionally require a covering review with
`lorry vendor --locked`. Virtual roots support workspace checks and member
selection. Compilation never downloads missing sources. Build scripts and
checks run with the invoking user's authority; opening a project is not a
sandbox boundary.

## Native Rust integration

The packaged configuration
([`languages.toml`](../img_files/motor-toolchain/user/cfg/helix/languages.toml),
from `img_files/motor-toolchain/user/cfg/helix/languages.toml`) is installed at
`/user/cfg/helix/languages.toml`. The `/user/bin/dev/hx` launcher sets
`XDG_CONFIG_HOME=/user/cfg` and `XDG_CACHE_HOME=$TMPDIR/.cache` unless they are
already set. The runtime gives Interactive `/user/tmp` and None `/none/tmp`, so
each role can write its own cache and log. Both may read the shared Helix
configuration. Normal Helix project overrides in `.helix/languages.toml` still
apply. A custom `XDG_CONFIG_HOME` needs the native settings copied into its own
`helix/languages.toml`.

Helix starts `/user/lib/rust/bin/rust-analyzer` directly over stdio. Its
environment selects `/user/bin/dev/lorry` through `CARGO` and
`/user/lib/rust/bin/rustfmt` through `RUSTFMT`, and includes `/user/bin/dev` in
`PATH`. Motor OS gives it the role's `TMPDIR`. These belong in the server's own
environment: `cargo.extraEnv` only affects its children and cannot select the
metadata/check executable.

`MOTURUS_STDIO_NO_TERMINAL=true` in the server's launch environment is required
to keep its terminal-input relay from taking Helix's keyboard stream. Motor OS
consumes this instruction before the server starts; see
[foreground forwarding](tui.md#foreground-forwarding).

The server targets `x86_64-unknown-motor`, uses the installed sysroot at
`/user/lib/rust` (discovery would launch `rustc` on every workspace load), and
uses Lorry's Cargo-compatible metadata and check commands. Build scripts are
enabled without a rustc wrapper; procedural-macro expansion in the analyzer is
disabled. The client reports file changes. Lorry's compiler-side
procedural-macro support is separate. General server configuration is
documented in [build-rustc.md](build-rustc.md#native-motor-os-rust-analyzer).

The build-script pass uses a complete `check --workspace --all-targets
--keep-going --compile-time-deps` override for Motor OS, writing beneath
`target/rust-analyzer/lorry`. It runs member scripts and builds executable
procedural macros and their dependencies while skipping ordinary application
compilation. Ordinary projects keep workspace-wide checks on save.

rust-analyzer runs an override literally; it does not append configured
features, default-feature settings, target, or target directory. Projects that
change these settings must supply a complete override too. For example:

```toml
[language-server.rust-analyzer.config]
cargo.features = ["app/selected"]
cargo.noDefaultFeatures = true
cargo.targetDir = "target/editor"
cargo.buildScripts.overrideCommand = [
  "/user/bin/dev/lorry", "check", "--workspace", "--message-format=json",
  "--all-targets", "--keep-going", "--compile-time-deps",
  "--target", "x86_64-unknown-motor", "--target-dir", "target/editor",
  "--features", "app/selected", "--no-default-features",
]
```

Replace `app/selected` with the project's feature request and review that same
scope with `lorry vendor --locked --features app/selected --no-default-features`.
The normal metadata and save-check commands use the configured settings.

The Motor OS checkout's `.helix/languages.toml` sets `check.workspace = false`
because `src/sys` has member-specific compiler requirements. This exception
belongs to that checkout. Saving a file outside its members, including files
under `src/third_party`, starts no member check. The editable member
`moto-netstack` has a build script. Without Cargo's cache, Lorry runs it only
with a rule in your own configuration under the checkout's `src/sys` workspace
table — for example
`[workspaces."/none/dev/motor-os/src/sys".policy.rules.moto-netstack]` with
`action = "allow"`, `source = "path"`, `name = "moto-netstack"`, and
`allow-build-script = true`. Commands started at `src/sys` do not read
member-local Cargo configuration; the `tokio_unstable` settings in `motor-fs`
and `tokio-tests` therefore do not apply to those root-started editor checks.
Run their real builds from their normal directories.

To use Clippy for save diagnostics, set rust-analyzer's `check.command` to
`"clippy"` in the project's `.helix/languages.toml`. Lorry uses the native
Clippy driver supplied by the toolchain archive and reports Cargo-compatible
diagnostics. The shipped configuration continues to use `"check"`.

The pinned integration can log a Lorry version-string warning and an
unsupported `workspace/diagnostic/refresh` response from Helix. Push
diagnostics and their clearing are covered by the native acceptance tests.

Rust formatting runs through the LSP formatting feature, including
format-on-save. `hx --health rust` checks server discovery, but its external
formatter entry remains `None`: no Helix external formatter is configured. A
parser error yields no formatting edits; saving can still write the unformatted
source. Repair the source and format or save again.

rustfmt searches the source directory and its ancestors for `rustfmt.toml` or
`.rustfmt.toml`, then `/user`, then `/user/cfg/rustfmt`. It ignores `HOME` and
`XDG_CONFIG_HOME` on Motor OS. This formatter lookup is separate from Helix's
own configuration lookup above.

## Port behavior

Helix is a static PIE at `/user/lib/helix/hx`; the toolchain archive's
`/user/bin/dev/hx` launcher forwards quoted arguments, including paths with
spaces, and selects the configuration and cache directories above. Running the
binary directly falls back to `$HOME/.config/helix` and `$HOME/.cache/helix`.
Its runtime is `/user/lib/helix/runtime`.

Eleven tree-sitter grammars are linked into the binary: Rust, TOML, Markdown,
Markdown inline, HTML, C, C++, JSON, YAML, Bash, and Lua. Their generated
sources, headers, licenses, and exact `REVISION` markers live in
`vendor/grammars` in the Helix fork. `helix-static-grammars` checks those
revisions and resolves parsers through tree-house's static `LanguageFn`
constructor. Unknown grammars report a missing parser. Adding or updating a
grammar requires a fork update and rebuild; builds and tests never download
grammars.

Motor OS uses keyboard input and true color without Unix terminfo or signal
hooks. Ctrl+C reaches the editor as an input event. Normal exit and startup
failure restore terminal modes and the alternate screen. Mouse input is
disabled by default. Suspend/job control, external URL launching, system
clipboard access, OSC 52, and dynamic grammar loading are unavailable; ordinary
internal registers work. Motor OS builds exclude Helix's Git backend and its
dependencies even when the default `git` feature is enabled.

Local-file URI conversion is centralized in the fork's
`helix-core/src/uri/file_url.rs`. It handles absolute UTF-8 paths, percent
encoding, directory URLs, `localhost`, and normalization for document and LSP
operations. It rejects relative paths, remote hosts, non-file schemes, and
invalid UTF-8.

### Saves and recovery

Saving an existing file preserves its inode and hardlinks. Before truncation,
Helix creates an exclusive backup in the same directory, copies the original
bytes, and syncs them. It syncs a successful write before removing the backup.
A failed write restores and syncs the original data; if restoration or cleanup
fails, the error identifies the retained backup path. Fork tests cover write,
restoration, and cleanup failures, collisions, and hardlinks.

## Build and regression coverage

Helix comes with the native toolchain archive. The toolchain repository's
`versions.sh` names the Helix fork and the branch to follow; no commit is
declared. Dependency patches and grammar revisions live in that fork. The
toolchain build fetches the branch head, explicitly fetches locked Cargo
dependencies, then builds with the new Motor OS compiler using `--locked` and
`--offline`. The archive contains only the binary, queries, themes, and tutor;
raw and stripped binaries undergo ELF checks. This repository does not build
Helix; `src/tests/full-test.sh --full` fetches its source into
`external-sources/helix` for the native build test.

The Motor OS `parking_lot` fork parks idle Tokio workers with `moto_rt::Futex`
rather than spinning, avoiding editor and file-picker latency.
[`rt_idle.rs`](../src/sys/tests/tokio-tests/src/rt_idle.rs) guards idle CPU
consumption. The framed child-pipe regression in
[`process.rs`](../src/sys/tests/tokio-tests/src/process.rs) guards writable
readiness after partial writes, which previously stalled LSP initialization.

Salsa cancellation uses `resume_unwind`. The standard Motor OS sysroot supplies
real unwinding; an abort-only analyzer exits on ordinary cancellation. The
[toolchain runtime contract](toolchain.md#6-rust-runtime-and-native-formatting)
and the [unwind crate tests](../src/sys/tests/unwind) cover this requirement.

The native [installed-tool harness](../src/sys/tests/toolchain) covers parser
health, editing, saves, terminal restoration, resize, `rmux`, native semantic
requests, formatting, and clean server shutdown. The LSP cases include empty
editor startup, opening a file afterward, an unprepared virtual workspace with
same-file and module definitions, edits during loading, paths with spaces,
Motor OS std navigation, and formatter-error recovery. The
[readiness helper's Rust tests](../src/sys/tests/rust-analyzer/src/helix.rs)
guard waiting for source scans and indexing before semantic assertions. These
tests run through `src/tests/full-native-test.sh` in both Motor roles, reached
by `src/tests/full-test.sh`.
