# Packager

`packager` bundles programs, configuration files, and other assets into a zstd-compressed
tar archive for Motor OS. A TOML spec lists the sources, installation paths, and file
permissions. Build the package once on Linux or Motor OS, then copy it to any VM where
you want to install it. On each VM, `installer` validates the archive and installs the files.

The standard Motor OS image includes `/user/bin/installer`. The native toolchain adds
`/user/bin/dev/packager`. To build `packager` on Linux, first
[install the host toolchain](../../../docs/toolchain.md#2-installing-a-toolchain),
then run these commands from the Motor OS repository root.

```sh
cargo build --locked --manifest-path src/bin/packager/Cargo.toml --bin packager
export PATH="$PWD/src/bin/packager/target/debug:$PATH"
```

## Build and install a small package

Start in an empty directory and package a greeting.

```sh
mkdir greetings
echo 'Hello from a Motor OS package!' > greetings/hello.txt
cat > spec.toml <<'EOF'
version = "1"

[[files]]
source = { local = "greetings" }
destination = "/user/share/greetings"
mode = "rwxrw-r--"
EOF

packager spec.toml --output hello.tar.zst
```

If you built the package on Linux, copy `hello.tar.zst` to your VM. On Motor OS, run
the installer as Interactive or System from the directory containing the archive.

```sh
installer hello.tar.zst
```

The example is unsigned. Type `y` or `yes` and press Enter to install it. Pressing
Enter alone cancels the installation. Only accept packages you trust, since they can
replace files and run code with your role.

Read back the greeting to check the installation.

```sh
cat /user/share/greetings/hello.txt
```

## Choose files and permissions

Add a `[[files]]` entry for each file or directory. Relative source paths start at the
directory containing the spec. Destinations must be absolute. For a single file, include
the final filename in `destination`. For a directory, every regular file keeps its
relative path under `destination` and gets the same mode. Empty directories are omitted.
Keep the output archive and signing key outside source trees.

Read `rwxrw-r--` in groups of three. System gets read, write, and execute access,
Interactive gets read and write access, and None gets read access. Each role can have
at most the permissions of the preceding role. When you install as Interactive, every
file must grant System `rwx`.

To package committed files from Git, replace the `source` line and adjust the repository,
tag, and path to match your project.

```toml
source = { git = "../my-app", tag = "v1.0", path = "greetings" }
```

The `git` field also accepts `https://` and `ssh://` URLs. Select a full commit ID
with `commit`, a tag with `tag`, or a branch with `branch`. The default is `HEAD`.

## Signing and install hooks

To sign during a build, pass `--signing-key packaging.pk8` with the path to your
ML-DSA-65 private key. For existing archives, `packager sign` and `packager unsign`
add or remove a signature without changing the compressed payload. The installer
rejects signed packages unless it can verify them with `/system/cfg/packaging.pub`.
See the [signing guide](../../../docs/packaging.md#optional-signing-keys) for key
generation and command examples.

To run a script after all files are installed, add `install = { local = "install.sh" }`
before the first `[[files]]` entry. Start the script with `#!/user/bin/rush`. A failed
hook leaves installed files in place. The [packaging guide](../../../docs/packaging.md)
covers hook requirements and the archive format.
