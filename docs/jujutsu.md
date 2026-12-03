# Jujutsu on Motor OS

The native Motor OS toolchain installs Jujutsu at `/user/bin/dev/jj` and puts
`jj` on `PATH` for new login shells. [Toolchain installation](toolchain.md#5-installing-the-native-toolchain-on-motor-os)

From a writable directory, create a Git-backed repository and inspect a change
to the working copy.

```sh
jj git init hello
cd hello
echo hello > hello.txt
jj status
jj diff
```

Use `jj git clone`, `jj git fetch`, and `jj git push` to work with remote
Git repositories over HTTPS or SSH.
