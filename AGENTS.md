# Motor OS development guidelines.

These apply both to human and to AI contributors.

Motor OS is a new operating system for VMs focused on simplicity, speed/efficiency, and security.
It is Rust-first. All work must only use standard Rust and native Motor OS APIs (in src/sys/lib)
unless instructed otherwise.

Prefer:
* secure code first
* correctness
* simple/clean code

General guidelines:

* Split your work in small (100-300 loc) patches, including tests.
* Changes to code in Motor OS main repo are, in general, permitted, although it is preferred
  that project-specific work avoid touching src/sys code. For example, when working on src/bin/rmux,
  changes to src/sys/kernel are suspicious and should be extremely well argued for.
* Same applies to changes to crates outside of the main Motor OS repo (e.g. to forked code
  in russh, ripgrep, mlibc, toolchains, etc).
* If your (intend to) change any code outside the main Motor OS repo (e.g. ../russh, ../toolchan-src, etc.),
  be very specific and vocal about it, mention it very explicitly in your conversations and in
  design docs.
* Only rarely, when it is hard to make a smaller change, make a larger patch.
* Document your code with comments, but use them sparingly: the ratio of comments to code should be about 1:5 on average.
* Stop if any non-obvious decision is required and ask for guidance.
* Stop if any preexisting bug is found and diagnose it. If the bug is test only and the fix
  is small and obvious, fix the test, commit, and continue. Otherwise stop and explain what happened.
* Make sure your tests are included in src/tests/full-test.sh either directly or transitively.
* Kernel tests must run inside Motor OS, not as Linux host tests. Do not reshape
  kernel code or add abstractions solely to accommodate host test harnesses.
* If you are working on a core OS component (basically, anything under src/sys),
  make sure src/tests/core-test.sh passes consistently as both debug and release
  builds/runs at least three times each before committing a patch. If this step fails, please make
  a reasonable effort to root cause the failure, don't just stop.
* If you work on a non-core OS component (e.g. src/bin/red, src/bin/lorry, etc.) please gate your
  work with tests specific to your component, unless instructed otherwise.
* `src/tests/full-test.sh` includes host checks, native crate tests on Linux,
  toolchain installation on a disposable standard image, cross-system checks,
  and native Motor tests as Interactive and None. There is no developer image
  or separate developer-image gate. `--full` adds the optional native Helix build.
* Keep native tests in the owning Cargo crate. `src/tests/` contains the three
  runners and the repository-only `stress-soak.sh`; no tests ship in images.
* Complexity is frowned upon, and is tolerated only when really needed.
* Boot time latency is very important. Avoid adding any extra boot time work. If unavoidable, please stop for review.
* On larger tasks, first create a plan in an *.md file in docs/plans/, ask for review, then proceed
  in incremental steps. Do not change any code during the planning step.
* Quite often the workflow implies no commits, only local changes. If unclear, ask for clarification.
* Make sure your code does not introduce any new compiler or clippy warnings. Warnings in crates/packages
  outside of core Motor OS repo are tolerated (this file is in the root of the core Motor OS repo).
* Format your changes with `cargo fmt` from the repository-selected toolchain.
* Be careful not to introduce performance regressions.
* If you want to add a static variable to a crate in src/sys/, first ask the user: statics are
  frowned upon.
* Python is frowned upon - use shell scripts for tests.
* Regular tests must not go out to the Internet, as this introduces flakiness to our tests and
  potentially destabilize (DDOS) the external resource. Only rare integration tests for internet-facing
  services like DNS lookup or ping should include reaching out to the internet, and only after
  an express discussion and approval.
  Please note that existing dns/ping tests that are part of src/tests/*.sh are accepted. If they
  flake, assume this is because of the external networking issue and retry once. If the retry
  fails, stop and discuss.
* Explicit user instructions may override anything stated above.

## Markdown rules (documentation)

  - **Tables:** Keep table columns vertically aligned across every row (matching `+` and `|` column                                                        
  positions), whether using ASCII grid tables inside ```` ```text ```` fenced blocks or GFM pipe                                                         
  tables.                                                                                                                                                
  - **Line width and naming:** Wrap Markdown lines at ≤ 100 columns. Always write **"Motor OS"**                                                           
  (never bare "Motor"). Keep documentation concise and omit easily derived boilerplate. 

Patch quality & design bar:

* One logical issue per patch. If a plan or review item bundles several distinct bugs,
  split them and implement/stage one patch at a time.
* Treat "Fix:" notes in review or plan docs as hints, not specs. Re-derive invariants
  from first principles: arbitrary caller locks or IRQs held at entry, early-boot vs.
  post-init state, assembly/ABI boundaries, and type-level invariants.
* Prefer structural simplicity over smallest line diff: unify duplicated logic,
  encode invariants in types, and reuse existing primitives rather than adding
  parallel flags or ad-hoc guards (without unrelated scope creep).
* Every fix should include a direct, deterministic unit or kernel self-test for the
  exact boundary or failure mode, not just end-to-end boot coverage.
* Do not add redundant tests; if a test you added now overlaps with a pre-existing test,
  figure out how to simplify things.
* Try to make things simpler and faster. Simpler quite often results in faster.
* Before running multi-pass validation (`3+3 core-test.sh`), review `git diff` with
  a fresh adversarial pass (e.g. via a review subagent) to simplify and catch gaps.

Notes:

(1) Do not add retries, longer timeouts, ignored failures, or other workarounds
    that can conceal a defect or make a failing test appear reliable.
    Diagnose and fix the underlying issue instead. A bounded retry is permitted
    only when the operation is explicitly designed to tolerate a documented
    transient external failure, and only with prior user approval.

(2) Failure diagnosis is pre-authorized: inspect logs and state, add temporary
    targeted instrumentation, and rerun existing tests—including hermetic
    tests—to investigate a specific hypothesis without requesting permission.
    Each diagnostic rerun must seek new evidence, not merely a passing
    result. Preserve and report the original failure; a later pass alone does not resolve it.
    Do not add automatic retries, extend timeouts, weaken
    assertions, or ignore failures. Remove temporary diagnostics before final validation and
    commits. Diagnose preexisting bugs before stopping to
    discuss fixes outside the authorized scope.
    Explicit restrictions on new tests or reproducers still apply.

(3) Rust stdlib's Motor OS port only depends on moto-rt. It should have very little Motor OS-specific
    logic, and mostly should just call moto-rt functions. Any changes to Rust stdlib should be discussed
    and vetted.

(4) moto-rt has a bit of no-std functionality, but mostly calls into rt.vdso. Any changes to moto-rt
    should be discussed and vetted.

(5) Although Motor OS is not unix, it has a posixy shell in src/bin/rush; also it has
    functional libc port, llvm/clang, and rustc. If in doubt about what capabilities Motor OS has or what
    capabilities are expected to happen in the near future, stop and ask, don't assume a feature
    is not available.

(6) Markdown documentation resides in docs/; html documentation resides in
    img_files/motor-toolchain/user/lib/www/. Keep them in sync unless instructed otherwise.

(7) Do not over-engineer solutions. Be especially suspicious of reservations/leases/permits/arming
    and similar constructs when dealing with resource limits under concurrent access:
    often using simple atomic counters (or mutex-protected resources) is enough and
    results in much smaller and simpler code. Also do not over-engineer and/or add abstraction
    layers purely for testing purposes, unless absolutely necessary, in which case discuss
    the solution with the user.

General commands:

* build (debug): `make -j$(nproc)`
* build (release): `make -j$(nproc) BUILD=release`
* the full test (debug): `src/tests/full-test.sh`
* the full test (release): `src/tests/full-test.sh --release`
* native tests on the current OS: `src/tests/full-native-test.sh [--release]`
* cross-system tests on an installed standard-image copy:
  `src/tests/cross-test.sh [--release] --image /path/to/motor-os.qcow2`
