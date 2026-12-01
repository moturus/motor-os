#!/usr/bin/env bash
# The Motor toolchain a checkout builds with. rust-toolchain.toml selects it by
# its target alone, x86_64-unknown-motor, which rustup resolves to the Motor
# toolchain installed last; the compiler reports the release it was built as,
# such as x86_64-unknown-motor-1.99.1-4. The native archive of the same
# version is motor-toolchain-<version>.tar.zst.

# The name in rust-toolchain.toml.
motor_toolchain_name() {
	local root="$1" name
	name="$(sed -n 's/^channel = "\(.*\)"/\1/p' "$root/rust-toolchain.toml")"
	[[ "$name" =~ ^[A-Za-z0-9._-]+$ ]] || {
		echo "$root/rust-toolchain.toml does not name one toolchain as channel = \"...\"" >&2
		return 1
	}
	printf '%s\n' "$name"
}

motor_toolchain_version() {
	local root="$1" reported version
	reported="$(cd "$root" && rustc --version)" || return
	version="${reported##*(}"
	version="${version%)}"
	[[ "$version" =~ ^x86_64-unknown-motor-[0-9][0-9A-Za-z.-]*$ ]] || {
		echo "the selected compiler is not a Motor toolchain: $reported" >&2
		return 1
	}
	printf '%s\n' "$version"
}

# Select the toolchain for every tool the caller runs, including the ones that
# external sources with a selector of their own start, and set TOOLCHAIN and
# TOOLCHAIN_VERSION. RELEASES is where the toolchain's archives are kept.
motor_select_toolchain() {
	local root="$1" releases="$2"
	TOOLCHAIN="$(motor_toolchain_name "$root")" || return
	command -v rustup > /dev/null || {
		echo 'The build needs rustup. Load it with . "$HOME/.cargo/env" or install rustup as described in docs/toolchain.md.' >&2
		return 1
	}
	export RUSTUP_TOOLCHAIN="$TOOLCHAIN"
	if ! rustup which rustc > /dev/null; then
		cat >&2 <<EOF
rustup has no toolchain named '$TOOLCHAIN', which $root/rust-toolchain.toml selects.
If provisioning just installed rustup, load it in your shell with . "\$HOME/.cargo/env".
Install a Motor toolchain release: from the directory containing its Linux-host archive (usually $releases), run
  tar -xaf motor-toolchain-<version>-x86_64-linux.tar.zst && ./motor-toolchain-<version>-x86_64-linux/install.sh
Releases before 1.99.1-4 are linked under their version only; give one this name with
  rustup toolchain link $TOOLCHAIN ~/.local/share/motor/toolchains/<version>
EOF
		return 1
	fi
	TOOLCHAIN_VERSION="$(motor_toolchain_version "$root")"
}
