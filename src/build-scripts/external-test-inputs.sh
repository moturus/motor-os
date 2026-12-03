#!/usr/bin/env bash
#
# external-test-inputs.sh — fetch the sources that tests of the native
# toolchain's programs need into external-sources/, and build their inputs.
#
# Only src/tests/full-test.sh runs this. The Motor OS build and the core gate
# take every program from the native toolchain archive and never create
# external-sources/, which make clean removes.
#
#   gix, tar and zstd   their own test suites, and the helpers of the gix
#                       cross tests
#   Wasmtime            the fixtures of wasmtime-smoke, at the revision that
#                       the native toolchain records
#   QuickJS-NG          the source of the Test262 runner
#   Helix               with --full, the source of the native build test
#   wasi-sdk            the C compiler of javy-smoke's test plugins
#
# The toolchain repository names the branches and the QuickJS-NG release that
# the native archive is built from, and holds the QuickJS patch. The assembly
# must hold the unpacked native toolchain: src/build-motor-os.sh puts it there.

set -euo pipefail

log()  { printf '\033[1;34m[external-test-inputs]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[external-test-inputs]\033[0m ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
	printf '%s\n' \
		'Usage: src/build-scripts/external-test-inputs.sh [--full]' \
		'' \
		'Fetch the test sources into external-sources/ and build the Javy, Wasmtime,' \
		'and QuickJS test inputs into build/assembly/. --full also fetches Helix, for' \
		'the optional native build test. src/tests/full-test.sh runs this script.' \
		'This sets the host rustup default to the upstream Rust version of the selected Motor toolchain.'
}

# --- paths ------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
MOTOR="$(cd "$SCRIPT_DIR/../.." && pwd)"
[ -e "$MOTOR/.git" ] ||
	die "run this script from its Motor OS checkout; .git is missing at $MOTOR"
. "$SCRIPT_DIR/toolchain-version.sh"
. "$SCRIPT_DIR/external-sources.sh"
. "$SCRIPT_DIR/javy-test-inputs.sh"
. "$SCRIPT_DIR/wasmtime-test-inputs.sh"

MOTORH="$(readlink -f "${MOTORH:-$MOTOR/..}")"
EXTERNAL_SOURCES="$MOTOR/external-sources"
TOOLCHAIN="$(motor_toolchain_name "$MOTOR")"
TARGET=x86_64-unknown-motor

# What must match the native archive comes from the recipe it is built from.
TOOLCHAIN_SOURCE="$(readlink -f "${MOTOR_TOOLCHAIN_SOURCE:-$MOTOR/../motor-os-toolchain}")"
toolchain_recipe() {
	( . "$TOOLCHAIN_SOURCE/versions.sh" && printf '%s\n' "${!1}" ) 2>/dev/null ||
		die "$TOOLCHAIN_SOURCE/versions.sh does not define $1: a current motor-os-toolchain checkout is required (MOTOR_TOOLCHAIN_SOURCE names another one)"
}
GIX_URL="$(toolchain_recipe MOTOR_GIX_REPOSITORY)"
GIX_BRANCH="$(toolchain_recipe MOTOR_GIX_BRANCH)"
TAR_URL="$(toolchain_recipe MOTOR_TAR_REPOSITORY)"
TAR_BRANCH="$(toolchain_recipe MOTOR_TAR_BRANCH)"
HELIX_URL="$(toolchain_recipe MOTOR_HELIX_REPOSITORY)"
HELIX_BRANCH="$(toolchain_recipe MOTOR_HELIX_BRANCH)"
QUICKJS_VER="$(toolchain_recipe MOTOR_QUICKJS_VERSION)"
QUICKJS_REV="$(toolchain_recipe MOTOR_QUICKJS_REVISION)"
QUICKJS_URL="$(toolchain_recipe MOTOR_QUICKJS_REPOSITORY)"
QUICKJS_PATCH="$TOOLCHAIN_SOURCE/patches/quickjs-$QUICKJS_VER-motor.patch"

# The QuickJS C code of javy-smoke's test plugins needs wasi-sdk: the release
# rquickjs-sys would otherwise download unchecked.
WASI_SDK_VERSION=24.0
WASI_SDK_SHA=c6c38aab56e5de88adf6c1ebc9c3ae8da72f88ec2b656fb024eda8d4167a0bc5

ASSEMBLY_ROOT="$MOTOR/build/assembly"
ASSEMBLY_IMAGE_ROOT="$ASSEMBLY_ROOT/images"
ASSEMBLY_BUILD_ROOT="$ASSEMBLY_ROOT/build"
JAVY_TESTS="$ASSEMBLY_ROOT/tests/javy"
WASMTIME_TESTS="$ASSEMBLY_ROOT/tests/wasmtime"
QUICKJS_BUILD="$ASSEMBLY_BUILD_ROOT/quickjs"

# --- QuickJS-NG, an upstream tag ----------------------------------------------
# Upstream publishes no source archive, so the tag is cloned and checked
# against its commit.
fetch_quickjs() {
	local checkout="$EXTERNAL_SOURCES/quickjs-$QUICKJS_VER"
	if [ ! -e "$checkout" ]; then
		log "fetching QuickJS-NG $QUICKJS_VER"
		mkdir -p "$EXTERNAL_SOURCES"
		rm -rf "$checkout.part"
		git -c advice.detachedHead=false clone --quiet --depth 1 --branch "v$QUICKJS_VER" \
			"$QUICKJS_URL" "$checkout.part"
		mv "$checkout.part" "$checkout"
	fi
	# It sits inside the Motor OS checkout, so it needs a .git of its own.
	[ -e "$checkout/.git" ] && [ "$(git -C "$checkout" rev-parse HEAD)" = "$QUICKJS_REV" ] ||
		die "QuickJS checkout is not v$QUICKJS_VER ($QUICKJS_REV): $checkout"
	[ -z "$(git -C "$checkout" status --porcelain)" ] ||
		die "QuickJS checkout is dirty: $checkout"
}

# The toolchain build makes qjs and libqjs.a from the tag with its Motor patch.
# The native Test262 run compiles upstream's runner against those sources, so
# they are prepared the same way: the checkout stays pristine, and the patch
# goes on a copy. The tag pins the Test262 revision as a submodule.
prepare_quickjs_test_source() {
	local source="$QUICKJS_BUILD/src" checkout="$EXTERNAL_SOURCES/quickjs-$QUICKJS_VER" revision
	log "preparing the QuickJS-NG $QUICKJS_VER source of the Test262 runner"
	fetch_quickjs
	[ -f "$QUICKJS_PATCH" ] || die "the QuickJS patch is missing: $QUICKJS_PATCH"
	rm -rf "$QUICKJS_BUILD"
	mkdir -p "$source"
	git -C "$checkout" archive HEAD | tar -x -C "$source"
	# Inside the Motor OS worktree, git would resolve the patch against it and
	# skip its paths without failing; the ceiling keeps it from finding one.
	( cd "$source" && export GIT_CEILING_DIRECTORIES="$QUICKJS_BUILD" &&
		git apply --check "$QUICKJS_PATCH" && git apply "$QUICKJS_PATCH" )
	revision="$(git -C "$checkout" ls-tree HEAD test262 | awk '$2 == "commit" { print $3 }')"
	[ -n "$revision" ] || die "QuickJS-NG $QUICKJS_VER pins no Test262 revision"
	printf '%s\n' "$revision" > "$QUICKJS_BUILD/test262-revision"
}

ensure_wasm_guest_toolchain() {
	# The Motor release name embeds the upstream Rust version before any build suffixes.
	[[ "$TOOLCHAIN_VERSION" =~ ^"$TARGET"-([0-9]+\.[0-9]+\.[0-9]+)(-|$) ]] ||
		die "cannot determine the upstream Rust version from $TOOLCHAIN_VERSION"
	WASM_GUEST_TOOLCHAIN="${BASH_REMATCH[1]}"
	log "setting up Rust $WASM_GUEST_TOOLCHAIN as the rustup default with wasm32-wasip1 and wasm32-wasip2"
	rustup toolchain install "$WASM_GUEST_TOOLCHAIN" --profile minimal --no-self-update \
		--target wasm32-wasip1 --target wasm32-wasip2 || return
	rustup default "$WASM_GUEST_TOOLCHAIN"
}

ensure_wasi_sdk() {
	local name="wasi-sdk-$WASI_SDK_VERSION-x86_64-linux"
	WASI_SDK="$EXTERNAL_SOURCES/$name"
	[ ! -d "$WASI_SDK" ] || return 0
	log "fetching wasi-sdk $WASI_SDK_VERSION for javy-smoke's test plugins"
	mkdir -p "$EXTERNAL_SOURCES"
	local archive="$EXTERNAL_SOURCES/$name.tar.gz.part"
	curl --fail --location -o "$archive" \
		"https://github.com/WebAssembly/wasi-sdk/releases/download/wasi-sdk-${WASI_SDK_VERSION%.*}/$name.tar.gz"
	printf '%s  %s\n' "$WASI_SDK_SHA" "$archive" | sha256sum -c -
	rm -rf "$WASI_SDK.part"
	mkdir "$WASI_SDK.part"
	tar -xzf "$archive" -C "$WASI_SDK.part" --strip-components=1
	rm "$archive"
	mv "$WASI_SDK.part" "$WASI_SDK"
}

# Test inputs stay out of the images; the gate uploads them.
build_test_inputs() {
	ensure_wasm_guest_toolchain
	ensure_wasi_sdk
	build_javy_tests
	build_wasmtime_tests
	prepare_quickjs_test_source
}

main() {
	local selection=all
	case "$#:${1:-}" in
		0:) ;;
		1:--full) selection=full ;;
		1:-h|1:--help) usage; return 0 ;;
		*) usage >&2; die "unknown arguments: $*" ;;
	esac
	motor_select_toolchain "$MOTOR" "$MOTORH" || die "no Motor toolchain to build with"
	local toolchain_sysroot
	toolchain_sysroot="$(rustc --print sysroot)"
	SYSROOT="$toolchain_sysroot/lib/rustlib/$TARGET/sysroot"
	select_external_sources "$selection"
	prepare_external_sources
	check_external_lockfiles ||
		die "external source preflight failed; see $MOTOR/build/external-lockfiles.log"
	build_test_inputs
	log "external sources and test inputs are ready"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
	main "$@"
fi
