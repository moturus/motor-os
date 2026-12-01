# Motor OS package format v1

## Packager

`packager RECIPE.toml --signing-key KEY --output NAME.tar.zst` runs on Linux
and Motor OS. Each `[[files]]` entry selects one regular file from either a
local path or a Git tree. The optional `install` hook accepts either source.

```toml
version = "1"
install = { local = "hooks/install" }

[[files]]
source = { local = "build/hello" }
destination = "/user/bin/hello"
mode = "rwxr-xr-x"

[[files]]
source = { git = "https://github.com/moturus/motor-os.git", rev = "main", path = "LICENSE-MIT" }
destination = "/user/lib/hello/LICENSE"
mode = "rwxrw-r--"
```

Resolve relative local paths against the recipe directory. Resolve each Git
revision once per repository and read the blob at the given path in that
commit. A full commit ID pins the inputs across builds.

## Archive and signature

Both layers are zstd-compressed tar archives. The outer archive has exactly
two regular members. For the recipe above the layout is

```text
NAME.tar.zst
├── payload.tar.zst
│   ├── package.toml
│   ├── user/bin/hello
│   ├── user/lib/hello/LICENSE
│   └── install
└── payload.sig
```

Generate `package.toml` as the first inner member. Retain `version = "1"`
(format version) and each `[[files]]` entry's `destination` and `mode`.
Omit source fields. Emit top-level `install = true` exactly when the hook is present.
Reserve both root names `package.toml` and `install`. Each installed file's
tar name is its canonical absolute destination with the leading slash removed.

The manifest sets the exact nine-character Motor FS mode in System,
Interactive, None order. Valid triplets are `rwx`, `rw-`, `r-x`, `r--` and
`---`, with None ⊆ Interactive ⊆ System. [Motor FS permissions](../fs-permissions.md#permission-model)

Use the existing `motor-os-tar` streaming APIs and RustCrypto's `ml-dsa`.
`payload.sig` is the raw 3,309-byte ML-DSA-65 signature of the exact
`payload.tar.zst` bytes (pure ML-DSA, empty context). Read the signing key
as PKCS#8 DER and publish the completed package by rename. [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)

## Installer

1. The image's `installer NAME.tar.zst` accepts System or Interactive.
   Exclusively create a fresh directory under `/system/tmp` (`rwx------`) or
   `/user/tmp` (`rwxrwx---`), respectively. Create all staging entries with
   None denied from the outset. System staging also denies Interactive.
2. Stream the two named outer members into staging, rejecting extras,
   duplicates and non-regular entries. Verify the staged payload with the
   image's trusted ML-DSA-65 public key at `/system/cfg/packaging.pub`
   (SubjectPublicKeyInfo DER). Only then decompress that same private copy.
3. Before changing destinations, repeat the packager's checks on version
   `"1"`, modes and canonical paths. Require an exact match between the
   manifest and regular members. Reject duplicates, file/directory conflicts,
   and empty, `.` or `..` path components. Reject modes the caller cannot set.
   Interactive must retain `rwx` for System on new files.
4. Create missing directories with their parent's mode. Stage each file
   privately on its destination mount, set its declared mode, then rename it
   into place. On a copy failure, skip the hook and report the paths installed.
5. After all copies succeed, give the optional `install` private execute
   access and spawn it by its absolute staging path, with staging as its
   working directory. It has no destination. It may be a Motor ELF binary or
   a script naming an absolute shebang interpreter. Explicitly grant the
   caller's role within the installer's capabilities. For System, use an
   installer, interpreters and command paths only System can modify or replace.
   Wait for the hook and report a launch error or nonzero exit as failure.
   Keep published files and clean up staging on either outcome.

## Implementation and tests

Implement the shared format and packager, then verified file placement,
then hook execution. Run the owning crate's tests through `src/tests/full-test.sh`.
Install packages built on both hosts using a local Git fixture. Check exact
modes, None's staging denial, both installer roles and both hook types.
Wrong keys, altered payloads and malformed manifests must fail before any
destination change or hook execution.
