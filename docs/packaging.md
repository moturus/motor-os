# Building and installing Motor OS packages

The standard Motor OS image includes `/user/bin/installer`. The native
toolchain adds `/user/bin/dev/packager`. Both the image and the toolchain
build without a release signing key. The test suites use disposable keys.

## Build an unsigned package

On Motor OS, use `packager` from the native toolchain. To build the same
command on Linux, run these commands from the Motor OS repository root.

```sh
cargo build --locked --manifest-path src/bin/packager/Cargo.toml --bin packager
export PATH="$PWD/src/bin/packager/target/debug:$PATH"
```

A package spec maps source files or directories to absolute Motor OS paths.
For example, save this as `spec.toml` next to a directory named `assets`.

```toml
version = "1"

[[files]]
source = { local = "assets" }
destination = "/user/share/example"
mode = "rwxrw-r--"
```

Run `packager` from the directory containing the spec. A file named
`assets/help/index.txt` will be installed as `/user/share/example/help/index.txt`.

```sh
packager spec.toml --output example.tar.zst
```

Copy the archive to the target VM and run the installer as Interactive or System.

```sh
installer example.tar.zst
```

For an unsigned package, the installer asks `example.tar.zst is unsigned.
Install it? [y/N]`. Type `y` or `yes` and press Enter to proceed. Pressing
Enter alone, declining, or closing the input ends the installation before any
destination changes. This works with or without a configured public key.

## Local and Git sources

Each `[[files]]` entry selects one file or an entire tree. For a file,
`destination` is the final filename. For a tree, each regular file keeps its
relative path beneath `destination` and receives the entry's mode. Relative
local paths resolve from the spec's directory. Empty directories are omitted.
Symlinks, Git submodules, conflicting destinations, and local inputs that
include the signing key or output archive are rejected.

To include a whole committed Git tree, add an entry like this one to the spec.

```toml
[[files]]
source = { git = "../manual", tag = "v1.0" }
destination = "/user/share/manual"
mode = "rwxrw-r--"
```

`git` accepts a local repository path, an `https://` URL, or an `ssh://` URL
(not SCP-style `user@host:path`). Use `commit` with a full commit ID or `tag`
with a tag name to pin the revision. Otherwise the packager uses the tip of
`branch`, or the repository's `HEAD` if the branch is omitted. It resolves each
revision once per repository per build. Add `path = "docs/guide"` to the source
to select a file or subtree within that commit. Working-tree edits are excluded.

Modes have nine characters in System, Interactive, None order. Each triplet is
one of `rwx`, `rw-`, `r-x`, `r--`, or `---`. None may receive at most
Interactive's permissions, and Interactive at most System's. When running as
Interactive, the installer requires `rwx` for System on every file. A package
may install into directories writable by None and may grant None write access to
installed files (see [Motor FS permissions](fs-permissions.md#permission-model)).

## Optional signing keys

To start signing packages, generate one ML-DSA-65 keypair on the signing host
with OpenSSL 3.5 or later. These Linux shell commands create a private directory
and stop if it already exists. Keep the private key on the signer. The packager
reads seed-only PKCS#8 DER, and the installer reads the public key as
SubjectPublicKeyInfo DER (see
[OpenSSL ML-DSA key formats](https://docs.openssl.org/3.5/man7/EVP_PKEY-ML-DSA/)).

```sh
keydir="$HOME/.local/share/motor/packaging"
(
  set -eu
  umask 077
  mkdir -p "$(dirname "$keydir")"
  mkdir -m 700 "$keydir"
  openssl genpkey -algorithm ML-DSA-65 -provparam ml-dsa.output_formats=seed-only \
    -outform DER -out "$keydir/packaging.pk8"
  openssl pkey -inform DER -in "$keydir/packaging.pk8" \
    -pubout -outform DER -out "$keydir/packaging.pub"
)
```

To trust this signer in future images, copy the public key into the image
inputs and rebuild from the repository root.

```sh
install -m 0644 "$keydir/packaging.pub" img_files/motor-os-base/system/cfg/packaging.pub
make -j"$(nproc)" BUILD=release images
```

To provision an existing image, stop its VM and use the host imager.

```sh
vm_images/release/tools/imager put --mode rw-r--r-- vm_images/release/motor-os.qcow2 \
  "$keydir/packaging.pub" /system/cfg/packaging.pub
```

Sign during the build, sign an existing archive, or remove its signature.

```sh
packager spec.toml --signing-key "$keydir/packaging.pk8" --output signed.tar.zst
packager sign example.tar.zst --signing-key "$keydir/packaging.pk8" --output signed.tar.zst
packager unsign signed.tar.zst --output unsigned.tar.zst
```

`sign` also replaces an existing signature. Both `sign` and `unsign` accept
the input path as the output and preserve the exact compressed payload bytes.
The installer accepts a signed package only if its signature verifies with
`/system/cfg/packaging.pub`. A missing or wrong public key, a malformed
signature, or an altered signed payload ends installation without a prompt.

## Installation and hooks

The installer validates the entire archive before publishing files. Its
private staging directory is under `/system/tmp` for System and `/user/tmp`
for Interactive. Missing destination directories inherit their parent's mode.
Each file is published by rename on its destination filesystem after its mode
has been set. If a copy fails, the installer reports the paths already
installed and skips the hook.

To run a hook after all files are installed, add `install = { local = "hooks/install" }`
at the top of the spec, before any `[[files]]` entry. It may also select one
regular file from Git. The hook runs with the installer's role in the private
staging directory. It can adjust individual file modes. Use a Motor ELF
executable or a script with an absolute ELF interpreter such as
`#!/user/bin/rush`. Use interpreter and command paths that None cannot
modify. A launch error or nonzero exit fails the installation and leaves
published files in place.

## Package format v1

The outer zstd-compressed tar has one regular member, `payload.tar.zst`, and an
optional `payload.sig`. The signature is the raw 3,309-byte pure ML-DSA-65
signature over the exact compressed payload, with an empty context (see
[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)).

The first member inside `payload.tar.zst` is `package.toml`. It records
`version = "1"`, one `[[files]]` entry with the final `destination` and
`mode` per regular file, and `install = true` when a hook is present.
Sources appear only in the spec. Each file's tar name is its absolute
destination with the leading slash removed. The names `package.toml` and
`install` are reserved at the archive root.
