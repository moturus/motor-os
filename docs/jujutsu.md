# Jujutsu on Motor OS

The native Motor OS toolchain installs Jujutsu at `/user/bin/dev/jj` and puts `jj` on `PATH` for
new login shells. See
[Toolchain installation](toolchain.md#5-installing-the-native-toolchain-on-motor-os).

## Getting started

From a writable directory, create a Git-backed repository and inspect a change to the working copy:

```sh
jj git init hello
cd hello
echo hello > hello.txt
jj status
jj diff
```

Use `jj git clone`, `jj git fetch`, and `jj git push` to work with remote Git repositories over
HTTPS or SSH.

## Configuration and roles

- Run `jj config path --user` and `jj config path --repo` to see which configuration files `jj`
  uses.
- As None, toolchain `x86_64-unknown-motor-1.99.1-6` automatically puts user configuration at
  `/none/cfg/jj/config.toml` and per-repository settings under `/none/cfg/jj/repos/*/config.toml`.
  (Only the `1.99.1-5` binary needed `XDG_CONFIG_HOME=/none/cfg` when running as None.)
- Set your author identity in configuration, or pass `JJ_USER` and `JJ_EMAIL` in the environment.
- Create and clone repositories in a writable directory (for example under `/none` when running as
  None).

## Local workflows and terminal output

- Both colocated (`--colocate`) and non-colocated (`--no-colocate`) Git-backed repositories are
  supported, along with linked workspaces (`jj workspace add` and `jj workspace forget`), `jj run`,
  `jj undo`, `jj util gc`, and local shallow clones (`jj git clone --depth 1`).
- Overlapping `jj` commands wait on the workspace and Git import/export locks.
- In a colocated repository shared with `gix`, `jj` refuses to mutate the workspace while
  `.git/gix-operation` is present; finish or recover the `gix` operation first (see
  [gix recovery](gix.md#when-something-goes-wrong)).
- On a terminal, `jj` prints short colored graphs directly and pages long output (such as `jj -h`
  or long `jj log`) through `less -FR` with ANSI colors preserved. Redirected output and
  `--color=never` emit plain text.

## Remotes

- For HTTPS servers that use a private certificate authority, set `GIT_SSL_CAINFO=/path/to/ca.pem`.
- For SSH remotes, place your key in `/user/cfg/ssh/id_ed25519` and trust the server key in
  `/user/cfg/ssh/known_hosts` with the SSH tools.
- `jj git push` checks expected remote targets per bookmark: a stale lease fails for that bookmark
  while independent bookmarks in the same push can still succeed. If the server drops its
  receive-pack report, `jj` reports an unknown push outcome without recording unconfirmed tracking
  refs.

## Tests

`src/tests/jj-workflow.sh` (invoked by `src/tests/full-test.sh`) tests the installed
`/user/bin/dev/jj` binary across help and log paging/color, colocated and non-colocated local
workflows, overlapping locks, unfinished `gix` operation refusal, None-role configuration and
cloning, and local HTTPS and SSH remote pushes.
