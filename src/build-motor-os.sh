#!/usr/bin/env bash
#
# build-motor-os.sh — build the base and standard images and the native
# toolchain archive with this checkout's payloads.
#
# The toolchain is built separately (github.com/moturus/motor-os-toolchain)
# and comes as two archives named by its version, x86_64-unknown-motor-<Rust
# version>:
#   motor-toolchain-<version>-x86_64-linux.tar.zst, the Linux-host toolchain,
#     installed by the install.sh inside it, which links it into rustup;
#   $MOTORH/motor-toolchain-<version>.tar.zst, the native toolchain, whose
#     image overlays this script unpacks.
# rust-toolchain.toml selects the installed toolchain by its target, and the
# compiler reports its version.
#
# The native toolchain carries everything that the images and the archive take
# from outside this repository: mlibc's configuration, ripgrep, tar, and zstd
# for the standard image, and the development programs gix, Helix, rlc, sed,
# Lua, QuickJS, Javy with Wasmi, and Wasmtime. The toolchain build builds them;
# this script builds none of them and fetches no sources. The assembly,
# build/assembly/images, is the unpacked native toolchain.

set -euo pipefail

log()  { printf '\033[1;34m[build-motor-os]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[build-motor-os]\033[0m WARNING: %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[build-motor-os]\033[0m ERROR: %s\n' "$*" >&2; exit 1; }
trap 'die "failed at line $LINENO"' ERR

usage() {
	cat << 'EOF'
Usage: src/build-motor-os.sh

Build both images with the Motor toolchain that rust-toolchain.toml selects.
It must be installed in rustup, and the native archive of its version must be
$MOTORH/motor-toolchain-<version>.tar.zst:
  - all standard-image Motor OS binaries;
  - base and standard images under vm_images/release;
  - the native toolchain archive with this checkout's Lorry, mdbg, imager,
    and documentation under build/toolchain/release.
Everything else comes from the native archive unchanged: ripgrep, tar, and
zstd in the standard image, and gix, Helix, rlc, sed, Lua, QuickJS,
Javy/Wasmi, and Wasmtime in the toolchain archive.

Environment:
  MOTORH  The directory with the native toolchain archive. Defaults to the
          parent of the Motor OS checkout.
  MOTOR_TOOLCHAIN_SOURCE
          The motor-os-toolchain checkout, by default beside Motor OS.
          When present, its helper checks the unpacked native toolchain.
          Updating changed files in the native archive requires this checkout.
  MOTOR_SKIP_HOST_NETWORK_SETUP=1
          Skip build-base.sh's privileged tap/NAT setup after independently
          verifying that host VM networking is already configured.

Every run unpacks the native toolchain and builds the images again. Builds
with the same installation reuse Cargo intermediates. Installing or replacing
the host toolchain starts a fresh cache. The script builds in build/ and
vm_images/ and fetches no sources. It uses sudo only at the start,
for missing Ubuntu packages and host VM setup, and does not start a VM.
EOF
}

parse_options() {
	while [ "$#" -gt 0 ]; do
		case "$1" in
			-h|--help) usage; return 2 ;;
			*) usage >&2; die "unknown argument: $1" ;;
		esac
	done
}

# --- paths ------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
MOTOR="$(cd "$SCRIPT_DIR/.." && pwd)"
[ -e "$MOTOR/.git" ] ||
	die "run this script from its Motor OS checkout; .git is missing at $MOTOR"
. "$SCRIPT_DIR/build-scripts/toolchain-version.sh"

MOTORH="$(readlink -f "${MOTORH:-$MOTOR/..}")"
export MOTORH
export MOTOR_OS_DIR="$MOTOR"
# The toolchain repository lists what a native archive must carry.
TOOLCHAIN_SOURCE="$(readlink -m "${MOTOR_TOOLCHAIN_SOURCE:-$MOTOR/../motor-os-toolchain}")"
TOOLCHAIN="$(motor_toolchain_name "$MOTOR")"
ASSEMBLY_ROOT="$MOTOR/build/assembly"
ASSEMBLY_IMAGE_ROOT="$ASSEMBLY_ROOT/images"

# --- rebuild the OS and images ----------------------------------------------
build_images() {
	log "rebuilding Motor OS and all images (make images BUILD=release)"
	( cd "$MOTOR" && MOTOR_TOOLCHAIN_SOURCE="$TOOLCHAIN_SOURCE" \
		make images toolchain-archive BUILD=release -j"$(nproc)" )
}

# --- the native toolchain ------------------------------------------------------
# GNU tar unpacks its overlays into the assembly: the compilers, the
# development programs, and what the standard image takes. Every run unpacks
# them again, so a replaced archive takes effect and a bad one fails early.
# The files get the time of the unpacking, as Motor OS's tar gives them.
unpack_native_toolchain() {
	local top="motor-toolchain-$TOOLCHAIN_VERSION" unpacked="$ASSEMBLY_ROOT/native-toolchain"
	local images="$unpacked/$top/images" helper="$TOOLCHAIN_SOURCE/lib/toolchain-package.sh"
	log "unpacking the native toolchain from $NATIVE_ARCHIVE"
	command -v zstd > /dev/null ||
		die "GNU tar needs the zstd program to unpack the native toolchain"
	rm -rf "$unpacked"
	mkdir -p "$unpacked"
	tar -x --touch -f "$NATIVE_ARCHIVE" -C "$unpacked"
	[ -d "$images" ] && [ ! -L "$unpacked/$top" ] && [ ! -L "$images" ] ||
		die "expected a directory at $top/images in $NATIVE_ARCHIVE"
	if [ -d "$TOOLCHAIN_SOURCE" ]; then
		[ -f "$helper" ] || die "missing toolchain validation helper: $helper"
		( . "$helper" && toolchain_validate_images "$images" ) ||
			die "the native toolchain lacks a program this checkout takes from it: $NATIVE_ARCHIVE"
	else
		log "skipping the native toolchain program check (no checkout at $TOOLCHAIN_SOURCE)"
	fi
	rm -rf "$ASSEMBLY_IMAGE_ROOT"
	mv "$images" "$ASSEMBLY_IMAGE_ROOT"
	rm -rf "$unpacked"
}

main() {
	local parse_status=0
	parse_options "$@" || parse_status=$?
	[ "$parse_status" -eq 0 ] || {
		[ "$parse_status" -eq 2 ] && return 0
		return "$parse_status"
	}
	local caller_has_rustup=true
	log "complete Motor OS build starting"
	log "Motor OS checkout: $MOTOR"

	local test_ssh_key="$MOTOR/src/vm_scripts/test.key"
	[ -f "$test_ssh_key" ] && [ ! -L "$test_ssh_key" ] ||
		die "Motor test SSH key is absent or linked: $test_ssh_key"
	chmod 400 "$test_ssh_key"

	log "provisioning host packages, rustup, and VM prerequisites"
	local base="$SCRIPT_DIR/build-scripts/build-base.sh"
	[ -x "$base" ] || die "required build stage is not executable: $base"
	# The caller's shell keeps its PATH; note whether it can already see rustup.
	command -v rustup >/dev/null 2>&1 || caller_has_rustup=false
	MOTOR_BUILD_ORCHESTRATOR=1 "$base"
	[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"

	motor_select_toolchain "$MOTOR" "$MOTORH" || die "no Motor toolchain to build with"
	NATIVE_ARCHIVE="$MOTORH/motor-toolchain-$TOOLCHAIN_VERSION.tar.zst"
	log "toolchain: $TOOLCHAIN_VERSION"
	[ -f "$NATIVE_ARCHIVE" ] ||
		die "the native toolchain archive is missing: $NATIVE_ARCHIVE
The build looks for the version of the installed host toolchain. If you have a newer
toolchain archive, make sure to install the matching host toolchain (see docs/toolchain.md)."
	unpack_native_toolchain

	log "building Motor OS and all images with $TOOLCHAIN_VERSION"
	build_images

	local required_outputs=(
		"$MOTOR/vm_images/release/motor-os.qcow2"
		"$MOTOR/vm_images/release/motor-os-base.img"
		"$MOTOR/build/toolchain/release/motor-toolchain-$TOOLCHAIN_VERSION.tar.zst"
	)
	local output
	for output in "${required_outputs[@]}"; do
		[ -f "$output" ] || die "final build output is missing: $output"
	done
	log "base and standard release images and native toolchain archive ready"
	[ "$caller_has_rustup" = true ] ||
		warn "this shell's PATH lacks rustup: open a new shell or run '. \"\$HOME/.cargo/env\"' before make or the tests"
	return 0
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
	main "$@"
fi
