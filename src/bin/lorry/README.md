# Lorry

Lorry is Motor OS's small, strict Rust package builder. It creates, vendors,
inspects, builds, checks, lints, runs, and tests a deliberately limited
Cargo-compatible package model on Linux and Motor OS. Unsupported Cargo
behavior is rejected explicitly.

Lorry never invokes Cargo during normal operation. Builds are offline. By
default they read crates.io sources from Cargo's local cache and build like
Cargo, without Lorry's admission or policy grants. When that cache is off,
absent, or incomplete, builds use only verified sources in configured Lorry
repositories, with admission.

This README is the short user guide. `spec.md` defines the supported behavior,
`design.md` explains the implementation, and `future-work.md` lists potential
future work: differences from Cargo that could change, the remaining work to
build the repository natively, and performance gaps.

## Operational and validation boundaries

Normal Lorry operation consumes a package's `Cargo.toml` and `Cargo.lock`, the
supported parts of Lorry and Cargo configuration, a rustc toolchain, and
configured Lorry repositories. `lorry fetch` and `lorry vendor` use the configured
curl executable for sparse-registry and Git smart-HTTP traffic. By default,
build, check, clippy, run, test, metadata, and tree read an already populated
local Cargo cache instead (see [Cargo's cache](#cargos-cache)).
None of these operations invokes Cargo. Tests use Cargo only as a
compatibility oracle.

The standard Motor OS image ships `curl` and the system CA bundle; installing
the native toolchain archive adds Lorry, the native compilers, and default
configurations for Interactive and None. Published images carry no staged
source workspaces or preseeded dependencies. For each project, run
`lorry fetch` for source navigation, or `lorry vendor` (or
`lorry vendor --accept-all`) with network access once; build, run, test, and
review then consume the verified local state offline.

## Package requirements

Lorry finds the nearest `Cargo.toml` in the working directory or its parents.
Use `-p NAME` to select a workspace member. Manifest-reading commands
accept `--manifest-path`; it establishes the workspace independently
of the member selected by `-p`.

A supported package has:

- one or more selected members for build, check, Clippy, and test;
- at most one library and 1,024 targets of each other kind;
- optional `tests/*.rs` and `tests/*/main.rs` integration tests;
- a current Cargo.lock in Cargo format 1 through 4, including for
  dependency-free packages; locked commands preserve its exact bytes; and
- only supported crates.io, Git, and local-path dependency declarations.

The supported dependency model includes renamed and optional dependencies,
default and forwarded features, target-conditioned dependencies, build
scripts, procedural macros, and root crates.io patches. Alternative
registries are unsupported.

Build, check, Clippy, run, and test share one workspace graph. With Lorry
repositories, they run selected members' build scripts under named path
grants. Scripts get private
output directories and package-specific `caller-env` allowlists. Editable
members can read the workspace but not write it. Test adds development
dependencies, including legal dev cycles. Build, run, check, Clippy, test,
metadata, tree, and vendor accept Cargo's feature options. The
[package and manifest model](spec.md#package-and-manifest-model) lists the
exact target and selector rules.

## Create a package

```sh
lorry new hello
cd hello
lorry run
```

`lorry new` creates an edition-2024 binary package and its dependency-free
Cargo.lock, so it is immediately buildable without Cargo. Inside a workspace
it omits that unused member lockfile and explains how to add the new member.
It leaves the workspace manifest and lockfile unchanged.

## Build, run, and test

```text
lorry build [--release|-r] [--target TRIPLE] [--strict-validation]
            [--lib|--bins|--tests|--examples|--benches|--all-targets]
            [--bin NAME] [--test NAME] [--example NAME] [--bench NAME]
            [--keep-going]
lorry run   [--release|-r] [--target TRIPLE] [--bin NAME|--example NAME]
            [--strict-validation] [-- ARGS...]
lorry test  [NAME] [--release|-r] [--target TRIPLE] [--strict-validation]
            [--lib|--bins|--tests|--examples|--benches|--all-targets]
            [--bin NAME] [--test NAME] [--example NAME] [--bench NAME]
            [--no-run] [--no-fail-fast] [--bundle] [-- ARGS...]
```

Package commands accept Cargo names, package IDs, versions, and member-name
patterns. A member invocation defaults to itself; workspace-root invocations
use Cargo's default members. Repeated `-p`, `--workspace`, and `--exclude`
select members for build, check, Clippy, and test. Run selects one
executable across the default members or its selected package. Members share
the root lockfile, resolver, profiles, patches, and target ownership.
Membership, inheritance, and member globs follow Cargo. External members are
unsupported.

The dev and release profiles accept `panic = "unwind"` or `panic = "abort"`,
`debug`, `opt-level`, `lto`, `strip`, `codegen-units`, `debug-assertions`,
`overflow-checks`, and `incremental`. Tests use the test profile inherited
from dev, or release with `--release`. Build/check/Clippy/run/test also accept
`--profile NAME` for Cargo-style named profile inheritance. A panic strategy
applies to ordinary target crates; tests, build scripts, and procedural macros
continue to unwind. See `spec.md` for supported profile environment overrides.

Examples:

```sh
lorry build --release
lorry run -- one "two words"
lorry test
lorry test --test cli -- --nocapture
lorry test --bundle --no-run
```

Binary discovery follows Cargo's ordinary `src/main.rs`, `src/bin/*.rs`, and
`src/bin/*/main.rs` layouts and merges explicit `[[bin]]` targets. Set
`package.autobins = false` to disable discovery. `build` compiles every binary
unless target selectors narrow the selection. Named build/check/test selectors
can be repeated and accept Cargo target patterns. `run` selects `--bin`, then
a unique `package.default-run`, then a sole binary across the selected members;
otherwise it reports the ambiguity.

`run` returns the program's status. Ordinary tests build separate library,
binary, and integration-test harnesses, then run them in order and stop at the
first failure. Positional `NAME` filters test names in each harness;
`--test NAME` selects matching integration-test targets across the selected
packages. `--no-run` prints the built harness paths. `--no-fail-fast` runs every
target after runtime failures, reports failures, and returns 101. Default
testing propagates the first failing harness's exit code. A compilation failure
prevents all test execution; an empty enabled-test selection succeeds.
Default tests also compile enabled examples and run examples and benchmarks
marked `test = true`.

Normal builds report dependency verification and preparation, then each
dependency unit, build script, and root target when that work starts. `--quiet`
suppresses this progress, while `--verbose` also prints commands,
configuration, and timings.

Ordinary builds trust previously published per-user dependency and
project-local artifact state, matching Cargo's local-cache model. An unchanged
`build`, `run`, or plain `check` reuses its completed profile without starting
build scripts or compilers. The profile's record covers the selection, the
admission state, the lockfile, every member manifest, configuration, policy,
and the toolchain. Lorry checks source sizes and modification times against
it, so an unchanged build does not rebuild admission.
`--strict-validation` instead rehashes repository and Cargo-cache sources,
mutable path sources, tools, cache entries, root inputs, and artifacts before
reuse. Structural checks, policy, admission identity, and resource limits are
never disabled.

`--bundle` packages each member's selected harnesses and required package binary
into a self-extracting executable. A host-only procedural-macro bundle uses the
compiler host even during a cross-target invocation. A cross-compiled bundle
cannot mix a host macro harness with target harnesses. Select `--lib` or
`--test NAME` separately, or omit `--bundle`. Bundle arguments are sent to
every harness and all harness failures are aggregated.

Build output is owned by Lorry and stored below the chosen target directory's
`lorry/` subtree. `--target-dir` takes precedence over `CARGO_TARGET_DIR`,
then Cargo's `build.target-dir`, then the workspace's `target` directory.
`build`, `check`, `run`, and `test` accept `-j N` or `--jobs N`.
Positive counts set the worker limit; negative counts subtract from available
CPUs, with at least one worker. `default` uses the available CPU count.
An explicit option overrides `LORRY_JOBS`, then Cargo's `CARGO_BUILD_JOBS` and
`build.jobs`. Build scripts receive the effective
count as `NUM_JOBS`, and changing it invalidates completed-profile reuse.
Debug root crates and mutable path dependencies use persistent rustc state
below `target/lorry/.incremental/<target-triple>/`; release and immutable
registry units do not use incremental compilation.

Compiled crates.io and Git dependencies, including host procedural-macro
dynamic libraries, are reused from the
per-user cache at `$HOME/.cache/lorry` on Linux. Motor reads
`/none/dev/lorry/cache` first, then `/user/dev/lorry/cache`, and writes
compiled dependencies only to the None cache. Mutable path-dependency units remain in
`target/lorry/.cache`; root artifacts, tests, and incremental state are always
project-local. The cache is a performance aid, not a source integrity
authority: ordinary builds trust complete entries atomically published by
Lorry, while `--strict-validation` rehashes their payloads.

The first missing immutable dependency prints `Rebuilding global dependency
cache`; a build after project-local `lorry clean` does not print it when those
dependencies remain cached. On Linux, user or system `lorry.toml` may override
the default with an absolute path:

```toml
[cache]
directory = "/data/lorry-cache"
```

Lorry creates the configured directory when a build first needs it. Project
`lorry.toml` files cannot redirect the global cache.

```text
lorry clean [-p NAME ... | --workspace] [--release|-r] [--target TRIPLE]
lorry cache clean
```

Project `clean` removes selected state below `target/lorry`. Repeated package
selectors and `--workspace` remove only those packages' owned artifacts;
an unselected clean removes the shared Lorry artifact tree. It needs no lockfile
or compilable targets and leaves immutable global dependencies cached.
`lorry cache clean` may run outside a package. On Linux it removes the configured
global cache. On Motor, None removes `/none/dev/lorry/cache`; Interactive
removes both that build cache and `/user/dev/lorry/cache`. Motor rejects
`cache.directory` overrides. An already absent cache is success.

## Tools and agents

For tools and agents, `--lorry-messages` emits Lorry's own errors as one JSON
object per line on stderr. Each `lorry-error` object carries `kind`, `text`,
`file` and `line` when known, `help`, and `exit_code`. Usage errors exit 1,
failures 101, and interrupted operations 130. Pair the option with `-q` to
suppress human progress. Cargo events selected with `--message-format=json`
stay on stdout; programs and test harnesses keep their ordinary output.
For an unattended build, use `lorry -q build --locked --offline
--message-format=json --lorry-messages`. The compile commands never prompt or
download; dependency acquisition and review are explicit `vendor` operations.
The separate streams let an agent read Cargo events on stdout and Lorry
errors on stderr. Successful commands need not emit an own-message event.

Build, check, clippy, run, and test accept `json`, `json-diagnostic-rendered-ansi`, and
their comma-separated combination. Each stream ends with one `build-finished`
event. On run and test it describes compilation, before the child starts;
the child's exit status remains the command's result. Use `test --no-run` to
avoid harness output. As under Cargo, procedural macros can still print text
on stdout during JSON compilation. Fresh units and completed build profiles
replay their warnings and report artifacts with `fresh: true`. Diagnostic
spans and rendered locations refer to actual source files, including the
persistent source views used for immutable dependencies.

Programs and ordinary harnesses receive the same package variables and
runtime library search paths as under Cargo.

## Inspect and check

```text
lorry metadata [--format-version 1] [--manifest-path PATH] [--no-deps]
               [--filter-platform TRIPLE] [--locked|--offline|--frozen]
lorry tree [--manifest-path PATH] [--target TRIPLE]
lorry locate-project [--workspace] [--manifest-path PATH]
                     [--message-format json|plain]
lorry check [-p NAME|PACKAGE_ID] [--manifest-path PATH] [--release]
            [--target-dir DIRECTORY] [--target TRIPLE]
            [--workspace] [-q|--quiet] [--keep-going]
            [--all-targets|--lib|--bins|--tests|--examples|--benches] [--example NAME|--bench NAME]
            [--bin NAME] [--test NAME]
            [--message-format json|json-diagnostic-rendered-ansi]
            [--compile-time-deps]
lorry clippy [CHECK OPTIONS] [--no-deps] [-- LINT OPTIONS...]
```

`build`, `check`, `clippy`, `run`, `test`, `clean`, `metadata`, and `tree` accept
`--locked`, `--offline`, and `--frozen`; those commands already run offline
and preserve Cargo.lock. Acquisition and admission remain part of `vendor`.

`metadata` emits the Cargo metadata version-1 schema. Omitting
`--format-version` selects version 1 and warns, as Cargo does; `-q` suppresses
that warning. `--no-deps` describes
source targets and declared dependencies without requiring Cargo.lock,
compiler discovery, or dependency preparation. In a workspace it describes
all members, including when invoked with a member manifest. Metadata rejects
package selectors, as Cargo does. Path dependencies below the workspace root
are members too.

Workspace membership, `workspace.package` and `workspace.lints` inheritance,
workspace dependencies, and member globs follow Cargo. The
[package and manifest model](spec.md#package-and-manifest-model) lists the
supported fields and limits.

Cargo configuration follows the invocation directory and its parents;
selecting a package or supplying `--manifest-path` does not move that search.
Cargo alias tables are accepted, but aliases are not executed. Tables that
cannot change a build, such as `term`, `net`, and `http`, are ignored with a
note; the spec lists the rest. Project
`lorry.toml` belongs at the workspace root. A member-local file is rejected
with the location to which its settings should move.

Cargo `[env]` settings reach build scripts, rustc, `run`, and test harnesses.
Strings supply defaults; `{ value = "...", force = true }` overrides an existing
caller value, including an empty one. With `relative = true`, the value becomes
an absolute path relative to the parent of the defining `.cargo` directory,
preserving the value's spelling (including `.` and repeated slashes).
Configuration layers merge before caller values are applied. Effective values
participate in build and compiler-query caches. Lorry still supplies its own
package metadata, dependency metadata, and sandbox temporary directories.

On Motor, Lorry's default Cargo home is `/user/cfg/cargo` for both roles.
The image supplies these ordinary defaults in its `config.toml` so native
builds using `cc` (including ring and Helix's grammars) select Motor's target
and C++ library:

```toml
[env]
CFLAGS_x86_64_unknown_motor = "--target=x86_64-unknown-motor"
CXXFLAGS_x86_64_unknown_motor = "--target=x86_64-unknown-motor"
CXXSTDLIB_x86_64_unknown_motor = "c++"
```

Caller values and workspace Cargo configuration can override these defaults.
An explicit `CARGO_HOME` selects that directory's configuration instead.
On Linux, the default Cargo home remains `$HOME/.cargo`.

Only your `$CARGO_HOME/config.toml` and environment variables are your own
Cargo settings; any other `.cargo/config.toml` belongs to the repository. When
such a file sets a linker, a runner, rustflags beyond a short harmless list,
an `[env]` value, or a target directory outside the workspace, Lorry needs
your approval of that exact file: `lorry vendor` shows the settings and asks,
and builds stop with a hint until you approve. `vendor --accept-all` approves
them all.

Approving `[env]` shares its effective values with every child process,
including dependency build scripts. A non-forced entry forwards your existing
value when present, even if the file's default is empty.

`locate-project` emits `{"root":"/absolute/path/Cargo.toml"}`, or the path
alone with `--message-format plain`. The manifest is discovered in the
working directory or its parents, or supplied with `--manifest-path`.
`--workspace` returns the containing workspace root; otherwise a selected
member locates itself.

Without `--no-deps`, metadata verifies and resolves the whole workspace against
the complete lock, then publishes stable content-addressed source views needed
by consumers such as rust-analyzer. It accepts Cargo feature flags and filters
reachability separately from feature lists. Admission and execution grants are
unnecessary. Missing sources require explicit fetch; a stale lock requires
vendor. Every metadata form preserves the lock and admission state.

`tree` accepts member and feature selectors and prints the selected target's
resolved normal and build dependency graph
in Cargo's deterministic text form. It includes path and Git identities,
marks procedural macros, groups build dependencies, and uses `(*)` when an
already displayed non-leaf subtree repeats. It emits no color and requires
verified sources without execution admission.

`check` uses the ordinary development dependency plan, then compiles selected
root targets to metadata without linking them. `--all-targets` includes the
library, binaries, examples, benchmarks, integration tests, and test-mode
library and binaries; `--keep-going` continues independent root targets after
an error. An explicit target directory owns a separate
`DIRECTORY/lorry/check` profile. The two JSON
message formats produce newline-delimited Cargo-compatible messages on stdout
and keep progress on stderr; the ANSI form changes only rendered diagnostics.

`check --compile-time-deps` prepares generated sources and executable procedural
macros for tools such as rust-analyzer. It runs the planned build scripts,
including members' own scripts, and compiles the dependencies needed by those
scripts and macros. Ordinary compiler units are skipped. The pass uses the same
package, feature, target, and target-directory settings and requires execution
admission. Clippy rejects this check-only option. See [the Helix guide](../../../docs/helix.md)
for complete editor invocations and project overrides.

`--bin NAME` or `--test NAME` selects a named binary or integration test plus
its library dependencies. Combining a named selector with `--all-targets`
still checks all supported targets. For rust-analyzer's save checks, `-p`
also accepts the exact Cargo package ID emitted by `metadata`, with an explicit
`--manifest-path` selecting that same package. Mismatched IDs and unknown target
names are rejected before compiler discovery.

`clippy` uses the check planner with the selected rustc's sibling
`clippy-driver`. The driver must embed that exact compiler. Member libraries,
targets, and dependency build scripts are linted; packages outside the
workspace use rustc. `--no-deps` limits linting to the selected package's
primary targets. Trailing arguments, such as `-- -D clippy::needless_return`,
go to Clippy. Manifest Rust and Clippy lint levels and priorities apply.
`clippy --fix` is not supported.

Clippy outputs and incremental state are separate from check's. Fresh units
replay warnings. Configuration discovery follows the driver, including
`.clippy.toml` or `clippy.toml` above the package and `CLIPPY_CONF_DIR`.
Editing a configuration or creating a nearer one invalidates the affected
units. On Motor, the installed toolchain supplies the matching driver through
`/user/bin/dev/clippy-driver`.

## Cargo's cache

By default, build, check, Clippy, run, test, metadata, and tree read crates.io
sources from Cargo's cache under `CARGO_HOME/registry`. The default home is
`~/.cargo` on Linux and `/user/cfg/cargo` on Motor.
This works like Cargo. There is no admission, and packages, build scripts,
and procedural macros need no allow rules or grants. Deny rules and configured limits
still apply; Lorry's default package limit does not. Git sources still come
from Lorry repositories, which `lorry fetch` fills.

Lorry never fetches or repairs Cargo's cache. Its first use verifies each
archive against its extracted source and Cargo.lock, and records the evidence
below `target/lorry/.cargo-evidence`. Strict validation repeats that check.
Source paths are Cargo's, with no remapping.

If there is no Cargo cache, or it lacks a package the command needs, Lorry
uses its own repositories with admission instead, as described below. With
`-v`, Lorry names the missing package. Motor OS images have no Cargo cache, so
they always work this way.

Turn the mode off with `--no-use-cargo-registry`, or in Lorry configuration:

```toml
use-cargo-registry = false
```

An explicit `--use-cargo-registry` requires Cargo's cache: a missing package
is an error instead of a fallback. System configuration can lock the setting
through `system-constraints`.

## Vendor dependencies

Ordinary commands never use the network. Lorry repositories hold verified
sources for builds that do not use Cargo's cache. Populate them, and create or
repair Cargo.lock, with:

```sh
lorry vendor
```

Vendoring resolves every member together, including optional, development,
and platform dependencies. It accepts Cargo lock formats 1 through 4 and
preserves an unchanged lock byte-for-byte. Repair retains its existing format;
a fresh lock follows Cargo's member Rust-version thresholds. Resolver 3 prefers
versions compatible with members' declared Rust versions.

On Motor OS, `lorry vendor` downloads crate sources for `x86_64-unknown-motor`
by default. On Linux it covers the host, `x86_64-unknown-linux-musl`, and
`x86_64-unknown-motor`. The `[vendor]` settings `targets` and `include-host`
control this selection.

`vendor --locked` verifies an existing complete lock without changing its bytes
or moving Git references. `vendor --locked --offline` additionally requires
all resolution inputs and scoped sources to be present. Missing or stale inputs
fail before replacing existing approval.

Normal vendoring reports graph resolution and source verification phases, plus
each Git source, sparse-index entry, and crate archive when its acquisition
starts. `--quiet` suppresses this progress. `--verbose` also warns about
index entries that Lorry skips or reads despite malformed fields, as Cargo
does silently.

Curl diagnostics spill from memory to a private temporary file and are limited
to 2 MiB by default. `LORRY_CURL_STDERR_SPILL_LIMIT_BYTES` may raise that limit
for unusually verbose environments; its value is an integer byte count of at
least 2097152.

The plain-text review lists each locked registry/Git package once with its
member users, checksum or exact Git source, dependencies, verified evidence,
and feature contexts. Source and capability changes are summarized. Packages
outside the scoped closure are labeled explicitly. One interactive approval
is required whenever the complete candidate differs from committed admission,
even if its immutable objects already exist.
`--accept-all` approves every policy-compliant dependency and capability
change, but it cannot bypass integrity checks, policy denials, or redirect
trust.

Lorry remembers your decisions for each workspace in your own configuration
(`/user/cfg/lorry-workspaces/` on Motor OS, `/none/cfg/lorry-workspaces/` as
None, `~/.config/lorry/workspaces/` on Linux); a cloned repository cannot write them. After `vendor --accept-all`,
the workspace's build scripts and procedural macros run as they do with Cargo,
later reviews there are
approved without asking. Without it, an interactive review also lists build
scripts and procedural macros that no rule grants; one "yes" approves exactly those. Builds use a
committed `.lorry/` record only after you approve its review, so a fresh clone
needs one `lorry vendor`. Delete the workspace's file to forget the decisions.

Commit Cargo.lock and the generated `.lorry/` dependency state with the
project. Do not edit files below `.lorry/`; Lorry writes them deterministically.

`vendor --lorry-messages` emits `lorry-vendor-change` on stderr, including
package/source and capability additions/removals, the prior commitment and
whether its review was reconstructed, and the complete canonical candidate.
Human and machine modes use the same confirmation rules. `--accept-all`
permits automation; an unapproved nonterminal review fails without waiting.

## Fetch locked sources

```sh
lorry fetch --locked
lorry fetch --locked --target x86_64-unknown-motor
```

Fetch acquires the complete lock by default, or the requested target's closure
with host build-time dependencies. It preserves the lock and approval bytes,
uses exact locked Git commits, and requires no execution grants. It never runs
package code. Explicit source denials and resource limits still apply.
`--offline` verifies existing inputs; `--frozen` combines locked and offline.
Targeted fetch retains complete resolution inputs, but full metadata can still
need sources outside that target closure.

The ordinary complete-graph limit is 64 outside packages; builds from Cargo's
cache have no default limit. The installed toolchain's policy
uses 384; `--max-packages N` overrides it for one command subject to system
constraints. A scoped review does not reduce complete resolution or its cap.
Dependency depth has no default cap, matching Cargo. An explicit
`policy.limits.max-depth` imposes an optional bound on resolution and review.

## Compact dependency review

Builds from Lorry repositories, and vendor, use compact generated state at
the workspace root's `.lorry/dependencies-v2.toml`. The compact file contains
a SHA-256 commitment, normalized member/feature scope, explicitly reviewed
`(host, target)` contexts, and exceptional execution capabilities such as
build-script or procedural-macro grants. The hash commits to a
canonical review document that Lorry reconstructs from Cargo.toml,
Cargo.lock, and verified repository objects. That document is not checked in.
[Portable dependency admission state](spec.md#portable-dependency-admission-state)
defines both formats.

Compilation using registry/Git dependencies from Lorry repositories requires
a reviewed host/target pair. It verifies the commitment, then checks the requested graph's
package/feature coverage, including on cache hits. Reviewed Motor contexts
require a Motor-capable rustc even for host-only builds. Explicit policy
denials always override committed admission. The commitment is not a
signature. It does not protect against an untrusted committer.

The first vendor review covers the whole workspace with default features and
all supported target kinds. Later member or feature selectors replace that
scope as a whole. Plain vendor repeats the stored scope; operational flags
do not reset it. `vendor --locked --workspace` restores the whole-workspace
default scope. Unused local feature declarations do not invalidate approval.
Old per-member records and root records in the retired review formats 3 and 4 are
rejected. Workspace-root `lorry vendor --locked` writes one root review and
removes the member records that its scope replaces.

The offline, non-mutating `lorry review` command reconstructs the committed
document, verifies its hash, and writes exact canonical TOML to stdout. It
covers the scope recorded by `vendor` and rejects package or feature selectors:

```sh
lorry review > dependency-review.toml
```

CI can retain this file as a review artifact, and retained reports can be
compared with ordinary tools such as `diff`. The command fails before writing
stdout if state, resolution, evidence, or the commitment is stale.

## Upgrade a dependency

Cargo.toml remains the only dependency file intended for human editing.
`.lorry/dependencies-v2.toml` is an admission record, not another version
requirement.

Upgrade a direct dependency by editing its requirement and vendoring:

```sh
# Edit libc's requirement in Cargo.toml.
lorry vendor
```

Lorry independently resolves and updates Cargo.lock, acquires and verifies new
sources, shows the previous admission commitment and complete candidate for
review, and updates `.lorry` state after interactive approval. Compatible
unrelated locked packages are preserved. Offline graph commands remain
read-only and reject the edited manifest until vendoring completes.

The explicit upgrade form selects only a transitive locked crates.io package
when its dependency requirements permit the requested version. If Cargo.lock
contains more than one version of that package, disambiguate it as
`NAME@OLD_VERSION`:

```sh
lorry vendor upgrade transitive-name@1.2.3 --to 1.2.4
```

If another tool has already changed Cargo.lock, ordinary `lorry vendor`
reproduces, verifies, reviews, and reconciles that graph; it does not treat the
other tool's output as approval. Until vendoring succeeds, build/run/test fail
with a diagnostic like:

```text
error: dependency admission state is stale

Cargo.lock selects libc 0.2.187, but Lorry approved libc 0.2.186.
Review and adopt the change with:
  lorry vendor
```

Restore Cargo.toml and Cargo.lock to the old version if the change was not
intentional.

## Toolchains and targets

A leading rustup-style selector chooses an installed compiler on Linux:

```sh
lorry +x86_64-unknown-motor-1.99.1-6 build
lorry +x86_64-unknown-motor-1.100.1 \
  build --target x86_64-unknown-motor
```

Without a selector, `RUSTC` takes precedence over `rustc` from `PATH` on
Linux. Motor OS normally uses `/user/bin/dev/rustc`. Only installed
target triples are supported; custom JSON targets are rejected.

Lorry infers Cargo 1.99 or 1.100 behavior from the selected Rust compiler,
including Motor's `-dev` builds. To keep a particular family's unit hashes
and compiler search paths, set `cargo-compat-version = "1.99"` or
`cargo-compat-version = "1.100"` in the workspace root's `lorry.toml`.
This overrides the user setting with either compiler. A compiler with an
unrecognized release needs an explicit setting. A manifest's `rust-version`
is a minimum compiler version and does not select Cargo behavior.

Motor preserves role configuration during upgrades. With Rust 1.100, Lorry
reports and skips a preserved role-level 1.99 setting unless the workspace
selects 1.99. Use a workspace setting to keep 1.99 deliberately. New role
files leave the choice to the compiler. Linux user settings still apply to
all unpinned workspaces.

Switching family or compiler invalidates build results. An unchanged
dependency review keeps its approval. If the review changes, run
`lorry vendor --locked` to review it again.

Cross-target run and test require a configured target runner. Lorry executes
the runner as an argument vector and never through a shell.

`RUSTFLAGS` and `CARGO_ENCODED_RUSTFLAGS` use Cargo-compatible precedence.
Rust compiler wrappers are unsupported.

## Configuration and repositories

Normal package authors do not need a project `lorry.toml`. Installation
configuration supplies repository locations, compiler policy, network tools,
test extraction roots, the global cache location.
Lorry creates the current user's configuration file and any missing parent
directories the first time it needs configuration. On Linux the file is
`$HOME/.config/lorry/lorry.toml` and the default dependency repository is
`$HOME/.local/share/lorry/vendor`. On Motor OS, Interactive uses
`/user/cfg/lorry.toml` and `/user/dev/lorry/vendor`. None uses
`/none/cfg/lorry.toml` and `/none/dev/lorry/vendor`. Lorry creates the
writable repository on its first write. Lorry refuses to run as
System. Builds always run in a None child and write the None cache. Both
roles read both repositories and caches. `run` and `test` execute the built
programs in the parent with the caller's capabilities. Workspaces must be
under `/none`, with sources readable and the workspace writable by None.

A project's own `lorry.toml` cannot grant anything, because a cloned
repository controls it. It may set only `cargo-compat-version`, the `vendor`
table, and the `keep-artifacts` and `keep-sources` retention flags. Grants
for one workspace go in your configuration, under that workspace's table:

```toml
[workspaces."/none/helix".policy.rules.allow-helix-loader]
action = "allow"
name = "helix-loader"
source = "path"
allow-build-script = true
```

Lorry checks every `[workspaces]` table but applies only the one naming the
current workspace root. Such a table may also set `repositories.local`.

Repository lookup order is local, none, then user. Setting
`prefer-user-vendored-sources = true` swaps the last two, with fallback. On
Motor both roles read this preference from `/user/cfg/lorry.toml`; other
settings and approvals come from the caller's configuration. Vendoring writes
the local repository when configured, otherwise the caller's role repository
on Motor or `user` on Linux. Motor caches are always read None first, then user.
Repository objects are immutable,
content-addressed, and fully verified before publication. Ordinary builds
trust their bounded metadata and recorded digests; `--strict-validation`
rehashes retained archive and source contents before use.

The top-level `use-cargo-registry` setting chooses whether builds read
Cargo's cache; see [Cargo's cache](#cargos-cache).

## Git dependencies and patches

`lorry vendor` supports direct Git dependencies and root
`[patch.crates-io]` Git entries on Linux and Motor OS. Lorry uses its embedded
gix client with the configured curl executable; it never invokes a `git`
executable. Git transport is anonymous canonical HTTPS with credential,
proxy, hook, filter, and ambient Git configuration disabled.

A direct Git dependency must already have an exact 40-hex commit in
Cargo.lock. Its branch, tag, `rev`, or default-HEAD selector remains update
intent, while the locked commit is the immutable identity. Lorry supports
renaming, version requirements, features, optional and target-conditioned
direct dependencies, and multiple packages selected from one repository.

A root Git patch may select a branch, tag, revision, or default HEAD. Its
package must already have a matching exact Git source in Cargo.lock. The
patch remains a first-class Git source throughout resolution, review, and
lock rendering. Lorry never modifies an input workspace or member Cargo.toml.
Explicit path patches keep their declared paths.

Both forms use a shallow fetch, record their provenance, and store the
verified snapshot below:

```text
.lorry/vendor/git/<cargo-source-sha256>/source
```

Internal file and directory links are copied into the snapshot. Lorry fetches
direct HTTPS submodules at the commit recorded in the parent tree. A
package-owned submodule follows its locked package's include or exclude rules.
Repositories with submodules add a digest of the locked package selection to
the snapshot directory name. Offline commands verify the snapshot and its
provenance before use.

Every networked `lorry vendor` checks mutable Git-patch selectors: default
HEAD, branches, tags, and named `rev` references. Full or abbreviated
hexadecimal commit `rev` values remain pinned. If a selector moves, or a
locked Git object needs first materialization, Lorry verifies every candidate
and presents one combined dependency and capability review; moved tags carry
an explicit retargeting warning. Interactive approval defaults to no and is
requested exactly once. Non-interactive changed runs fail unless
`--accept-all` approves the complete policy-compliant candidate.

## Package build-script security

Cargo package `build.rs` programs are part of Lorry's supported package model;
they are unrelated to OS image-build scripts. On Linux, dependency build
scripts run without network access, with read-only
sources and toolchains, a cleared environment, and writes limited to their
private output and temporary directories. Programs in readable sandbox paths
may execute. Build scripts receive the caller's `PATH` and compiler variables
(`CC`, `CXX`, `AR`, `RANLIB`, `CFLAGS`, `CXXFLAGS`, `ARFLAGS`, `CXXSTDLIB`),
including `HOST_`, `TARGET_`, and target-suffixed forms. These values enter
the build cache keys. Other caller variables still require `caller-env`.
Registry and Git scripts may also read and watch the exact workspace
`Cargo.lock`. Directory watches and lock symlinks escaping the workspace are
rejected.

Motor runs compilation, build scripts, and procedural macros in a None child
with only the caller's spawn and filesystem-write capabilities. It has no
network or detach authority. It cannot write `/system` or `/user`, or read
private configuration, `/user/tmp`, `/system/tmp`, or `/system/logs`. Public
files, including shared configuration, remain readable. It may write every
None-writable tree, including other workspaces, caches, source repositories,
and other scripts' output directories, and run any executable None can run.
A script can also modify None's approvals under `/none/cfg`; these limits
are accepted. Filesystem restrictions rely on installed permissions.
Fetch and vendor keep the caller's role, remove detach authority,
and remove network authority with `--offline`. The parent handles approval.

Build scripts may print Cargo's directives. As under Cargo, metadata reaches
the build scripts of dependent packages as `DEP_<LINKS>_<KEY>`. Unlike Cargo,
a link search path must lie inside the script's `OUT_DIR`, so a crate that
finds a system library through pkg-config fails.

## Procedural macros

A dependency crate may declare `[lib] proc-macro = true`. Lorry compiles that
crate and its dependency closure for the compiler host, keeps resolver-2/3
host features separate from target features, and passes the resulting host
artifact to rustc. Linux rustc uses its ordinary dynamic-library artifact.
Motor rustc uses a static PIE executable and exchanges the existing private
proc-macro bridge messages with it over framed stdin/stdout. Build, check,
Clippy, and test also support selecting macro members. Selected macro features
activate both Cargo contexts, and selected check metadata remains separate from
the executable macro needed by consumers.

Procedural macros execute dependency code inside rustc. Outside builds from
Cargo's cache, they therefore require an explicit matching policy rule:

```toml
[policy.rules.example-derive]
action = "allow"
name = "example-derive"
source = "crates.io"
allow-proc-macro = true
```

Vendoring records the exact grant in compact admission state. Proc macros
inherit the rustc process authority; the Motor executable transport is process
separation, not a sandbox. A Linux-to-Motor build still uses a Linux dynamic
library because procedural macros always run on the compiler host.

## Global options and status codes

```text
-q, --quiet
-v, --verbose  # commands, configuration, and elapsed phase timings
    --color auto|always|never
    --use-cargo-registry     # require Cargo's cache
    --no-use-cargo-registry  # use only Lorry repositories and admission
```

For `build`, `run`, and `test`, verbose timing records use a monotonic clock.
The timestamp is elapsed time since command dispatch; the parenthesized value
is the duration of the preceding phase.

Global options precede the command; `-q`, `-v`, and `--color` may also follow
it. Long value options accept `--name value` and `--name=value`.

Build progress uses Cargo's package labels and profile summary, with amber
status words. Registry packages omit source paths; path and Git dependencies
show their Cargo source. Preparation and cache details require `--verbose`.

Command-line usage errors return 1. Build, vendoring, policy, and operational
failures return 101, including a failed write to stdout or stderr. Help and
version return 0. Run and test return the executed program or harness status;
POSIX interruption returns 130 where the platform supports it.
