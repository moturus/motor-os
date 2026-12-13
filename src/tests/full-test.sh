#!/bin/bash
# Build checks, native Linux tests, and a disposable standard-image gate.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$ROOT_DIR/src/tests/cross-test.sh"
source "$ROOT_DIR/src/tests/jj-workflow.sh"
source "$ROOT_DIR/src/build-scripts/toolchain-version.sh"

full_options() {
  # The gate builds and boots the release image. --release selects the release
  # profile for native tests. --all-debug (manual runs only, never automation)
  # builds and boots the debug image and runs every check in debug.
  BUILD=release
  TEST_BUILD=debug
  VMM=chv
  CPUS="${MOTO_SMP-4}"
  FULL=0
  CORE=0 # Set by src/tests/core-test.sh.
  local option value
  local -A seen=()
  while [ "$#" -gt 0 ]; do
    option="${1%%=*}"
    [ -z "${seen[$option]:-}" ] || { echo "duplicate option: $option" >&2; return 2; }
    seen[$option]=1
    case "$option" in
      --release) [ "$1" = --release ] || return 2; TEST_BUILD=release; shift ;;
      --all-debug) [ "$1" = --all-debug ] || return 2; BUILD=debug; shift ;;
      --full) [ "$1" = --full ] || return 2; FULL=1; shift ;;
      --vmm|--cpus|--memory)
        if [[ "$1" == *=* ]]; then value="${1#*=}"; shift
        else
          [ "$#" -ge 2 ] || { echo "$option requires a value" >&2; return 2; }
          value="$2"; shift 2
        fi
        case "$option" in --vmm) VMM="$value" ;; --cpus) CPUS="$value" ;; --memory) MEMORY_MIB="$value" ;; esac ;;
      *) echo "usage: $0 [--release | --all-debug] [--full] [--vmm chv|qemu|fc] [--cpus N] [--memory MIB]" >&2; return 2 ;;
    esac
  done
  if [ "$BUILD:$TEST_BUILD" = debug:release ]; then
    echo "--all-debug and --release are mutually exclusive" >&2; return 2
  fi
  if [ -z "${seen[--memory]:-}" ]; then
    case "$TEST_BUILD" in
      debug) MEMORY_MIB="${MOTO_MEMORY_MIB-8192}" ;;
      release) MEMORY_MIB="${MOTO_MEMORY_MIB-4096}" ;;
    esac
  fi
  case "$VMM" in chv|qemu|fc) ;; *) echo "unsupported VMM: $VMM" >&2; return 2 ;; esac
  for value in "$CPUS" "$MEMORY_MIB"; do
    case "$value" in ''|*[!0-9]*|0*) echo 'CPU and memory values must be positive integers' >&2; return 2 ;; esac
  done
  export MOTO_SMP="$CPUS" MOTO_MEMORY_MIB="$MEMORY_MIB"
  PROFILE_ARGS=()
  [ "$BUILD" != release ] || PROFILE_ARGS=(--release)
  NATIVE_ARGS=()
  [ "$TEST_BUILD" != release ] || NATIVE_ARGS=(--release)
  [ "$FULL" != 1 ] || NATIVE_ARGS+=(--full)
}

full_check_toolchain() (
  local version="$1" package="motor-toolchain-$1"
  local archive="${MOTORH:-$ROOT_DIR/..}/$package.tar.zst"
  local rustlib=lib/rustlib/x86_64-unknown-motor crt=user/lib/llvm/lib/crt1.o
  local sysroot rustc_version clang_version lld_version expected work images
  local rustup_compiler compiler checked_sysroot=
  fail() { echo "full-test: $*" >&2; exit 1; }

  [ -f "$archive" ] || fail "missing native toolchain archive: $archive"
  rustup_compiler="$(rustup which rustc)" || fail "cannot locate the installed $version toolchain"
  mismatch() {
    fail "toolchain at $sysroot differs from $archive. Install the matching $package-x86_64-linux.tar.zst (see docs/toolchain.md)."
  }
  # The native archive carries the same Motor Rust libraries and C startup
  # object as the host cross sysroot. Read the original release before repackaging.
  work="$(mktemp -d)" || return 1
  trap 'rm -r -- "$work"' EXIT
  images="$work/$package/images"
  tar -xf "$archive" -C "$work" "$package/images/rustc/user/lib/rust/$rustlib/lib" \
    "$package/images/llvm/$crt" "$package/images/motor/user/bin/dev/lorry" ||
    fail "cannot read the toolchain reference files from $archive"

  # Lorry in the release records the full rustc, Clang and LLD producer
  # strings, including the LLVM repository even for builds of the same commit.
  expected="$(LC_ALL=C readelf -p .comment "$images/motor/user/bin/dev/lorry" |
    sed -n 's/^ *\[[^]]*\]  //p')" || fail "cannot read compiler identities from $archive"
  [ -n "$expected" ] || fail "release Lorry has no compiler identities in $archive"
  check_stamp() {
    if ! grep -Fxq -- "$1" <<< "$expected"; then
      printf 'Installed: %s\nArchive compiler identities:\n%s\n' "$1" "$expected" >&2
      mismatch
    fi
  }

  # Make uses rustc on PATH, the native tests ask rustup, and Cargo honors RUSTC.
  local compilers=(rustc "$rustup_compiler")
  [ -z "${RUSTC:-}" ] || compilers+=("$RUSTC")
  for compiler in "${compilers[@]}"; do
    sysroot="$("$compiler" --print sysroot)" || fail "cannot locate the sysroot for $compiler"
    rustc_version="$("$compiler" --version)" || mismatch
    [[ "$rustc_version" == *" ($version)" ]] || { echo "$rustc_version" >&2; mismatch; }
    check_stamp "rustc version ${rustc_version#rustc }"
    [[ "$sysroot" -ef "$checked_sysroot" ]] && continue
    checked_sysroot="$sysroot"
    clang_version="$("$sysroot/$rustlib/sysroot/bin/motor-clang" --version)" || mismatch
    lld_version="$("$sysroot/lib/rustlib/x86_64-unknown-linux-gnu/bin/ld.lld" --version)" || mismatch
    check_stamp "${clang_version%%$'\n'*}"
    check_stamp "Linker: ${lld_version% (compatible with GNU linkers)}"
    cmp "$images/llvm/$crt" "$sysroot/$rustlib/sysroot/$crt" || mismatch
    diff -qr "$images/rustc/user/lib/rust/$rustlib/lib" "$sysroot/$rustlib/lib" || mismatch
  done
  echo "full-test: installed toolchain matches $version"
)

full_prepare() {
  local targets=(images raw.img systest crossterm-smoke wg-self-test rnetbench)
  local crate
  make -C "$ROOT_DIR" -j"$(nproc)" BUILD="$BUILD" "${targets[@]}"
  # full_debug_boot boots the debug base image.
  [ "$TEST_BUILD" != debug ] || make -C "$ROOT_DIR" -j"$(nproc)" BUILD=debug base.img
  # Native development tools are distributed as release builds. Test harnesses
  # still use the gate's selected debug or release profile on both machines.
  if [ "$VMM" != fc ]; then
    make -C "$ROOT_DIR" -j"$(nproc)" BUILD=release toolchain-archive
  fi
  # The tests of the native toolchain's programs need sources and inputs from
  # outside the tree. Only this gate fetches them, into external-sources/.
  local external=()
  [ "$FULL" != 1 ] || external=(--full)
  "$ROOT_DIR/src/build-scripts/external-test-inputs.sh" "${external[@]}"
  "$ROOT_DIR/src/build-scripts/native-test-inputs.sh" "${NATIVE_ARGS[@]}"
  for crate in src/imager src/sys/tools/wg/host-peer; do
    cargo fetch --locked --manifest-path "$ROOT_DIR/$crate/Cargo.toml"
  done
  host_sdk_package --prepare "${PROFILE_ARGS[@]}"
}

host_path_locks() {
  local crate manifest metadata source= resolved
  for crate in curl lorry; do
    # --locked rejects a local package/version change before building anything.
    cargo metadata --manifest-path "$ROOT_DIR/src/bin/$crate/Cargo.toml" \
      --format-version 1 --locked --offline > /dev/null
  done
  for crate in gix lorry; do
    manifest="$ROOT_DIR/src/bin/$crate/Cargo.toml"
    [ "$crate" != gix ] || manifest="$ROOT_DIR/external-sources/gix/Cargo.toml"
    metadata="$(cargo metadata --manifest-path "$manifest" --format-version 1 --locked --offline)"
    resolved="$(jq -er '[.packages[].source // empty | select(startswith("git+https://github.com/moturus/gitoxide.git?"))] | unique | if length == 1 then .[0] else error("multiple gitoxide sources") end' <<< "$metadata")"
    [[ "$resolved" =~ ^git\+https://github.com/moturus/gitoxide.git\?branch=gix-moturus-cli#[0-9a-f]{40}$ ]] ||
      cross_fail "$crate does not pin the shared gitoxide branch"
    [ -z "$source" ] || [ "$source" = "$resolved" ] || cross_fail 'gix and Lorry resolve different gitoxide commits'
    source="$resolved"
  done
}

host_resolution_oracles() (
  local inputs
  inputs="$(mktemp -d "$ROOT_DIR/build/resolution-oracles.XXXXXX")"
  trap 'rm -r "$inputs"' EXIT
  cd "$ROOT_DIR/src/bin/lorry"
  LORRY_RESOLUTION_ORACLE_EXPORT="$inputs" cargo test --release --locked --offline \
    --bin lorry frozen_
  for directory in "$inputs"/*; do
    (cd "$directory/root" && cargo generate-lockfile --offline)
    cmp "$directory/expected.lock" "$directory/root/Cargo.lock"
  done
)

# Boots the debug base image: only a debug sys-io runs its self-tests, at
# every boot, and a failed one stops the VM. Their summary is an INFO line. It
# is in the kernel log file, or on the console if sys-io logged it before
# sys-tty took the kernel log over; SSH can be ready before it is there.
full_debug_boot() {
  local log deadline summary='sys-io self-test: [1-9][0-9]* run, 0 failed$'
  BUILD=debug copy_test_image "$ROOT_DIR/vm_images/debug/motor-os-base.img" debug-base
  boot_test_image debug-base
  wait_vm_ssh
  log="$RUN_DIR/debug-base.kernel.log"
  deadline=$((SECONDS + 30))
  # A debug guest's commands log to stderr.
  until vm_ssh 'cat /system/logs/kernel.log' > "$log" 2>/dev/null &&
    grep -aEo "$summary" "$log" || tr -d '\r' < "$CONSOLE_LOG" | grep -aEo "$summary"; do
    vm_alive && [ "$SECONDS" -lt "$deadline" ] ||
      cross_fail "no passing sys-io self-test summary; see $CONSOLE_LOG and $log"
    sleep 1
  done
  shutdown_test_image
}

full_install_toolchain() {
  local package="motor-toolchain-$1" archive
  archive="$ROOT_DIR/build/toolchain/release/$package.tar.zst"
  [ -f "$archive" ] || cross_fail "missing toolchain archive: $archive"
  copy_test_image "$CROSS_IMAGE" installed
  FULL_IMAGE="$VM_DIR/$MOTO_IMAGE"
  boot_test_image install
  wait_vm_ssh
  check_guest_image_layout
  vm_ssh 'mkdir -p /none/dev/toolchain-install'
  printf 'put "%s" "/none/dev/toolchain-install/%s.tar.zst"\n' "$archive" "$package" | vm_sftp
  # Preserve archive permissions relative to the Interactive installer.
  vm_ssh "tar -xf /none/dev/toolchain-install/$package.tar.zst -C /none/dev/toolchain-install"
  if [ "$CORE" = 1 ]; then
    # The core gate needs a working toolchain, not the installer checks.
    vm_ssh "/none/dev/toolchain-install/$package/install.sh"
    vm_ssh '/user/bin/rm -r /none/dev/toolchain-install'
  else
    full_check_installation "$package"
  fi
  shutdown_test_image
}

full_upload_native_inputs() {
  local inputs="$ROOT_DIR/build/native-test-inputs" directory path
  echo 'full-test: uploading native working-tree snapshot'
  vm_ssh 'MOTOR_OS_CAPS=0x204 mkdir -p /none/dev/motor-os'
  vm_ssh 'MOTOR_OS_CAPS=0x204 tar -xf - -C /none/dev/motor-os' < "$inputs/working-tree.tar"
  if [ "$CORE" = 0 ]; then
    vm_ssh 'MOTOR_OS_CAPS=0x204 tar -xf - -C /none/dev/motor-os' < "$inputs/external-sources.tar"
  fi
  # Git exports include executable source files. Extract as None so their
  # provenance hashes are identical to the verified sources on the host.
  while IFS= read -r manifest; do
    directory="${manifest%/Cargo.toml}"
    path="$directory/.lorry/vendor/git"
    if [ -d "$inputs/source/$path" ]; then
      echo "full-test: uploading Git dependencies for $directory"
      tar -C "$inputs/source" -cf - "$path" |
        vm_ssh 'MOTOR_OS_CAPS=0x204 tar -xf - -C /none/dev/motor-os'
    fi
  done < "$inputs/workspaces"
  echo 'full-test: uploading shared native dependencies'
  vm_ssh 'mkdir -p /user/dev/lorry'
  tar -C "$inputs" -cf - vendor | vm_ssh 'tar -xf - -C /user/dev/lorry'
  printf 'put "%s" "/none/dev/vendor-executables"\n' "$inputs/vendor-executables" | vm_sftp
  vm_ssh 'while IFS= read -r path; do chmod rwxr-xr-x "/user/dev/lorry/vendor/$path" || exit; done < /none/dev/vendor-executables'
  vm_ssh 'rm /none/dev/vendor-executables'
  guest_mode /user/dev/lorry drwxrwxr-x
  vm_ssh 'MOTOR_OS_CAPS=0x204 cat /user/dev/lorry/vendor/repository.toml' >/dev/null
  if vm_ssh "MOTOR_OS_CAPS=0x204 /user/bin/rush -c 'echo denied >>/user/dev/lorry/vendor/repository.toml'" >/dev/null 2>&1; then
    cross_fail 'None can modify the Interactive dependency repository'
  fi
  if [ "$TEST_BUILD" = release ] && [ "$CORE" = 0 ]; then
    vm_ssh 'MOTOR_OS_CAPS=0x204 mkdir /none/dev/quickjs-test262'
    vm_ssh 'MOTOR_OS_CAPS=0x204 tar -xf - -C /none/dev/quickjs-test262' < "$inputs/quickjs-source.tar"
    vm_ssh 'MOTOR_OS_CAPS=0x204 tar -xf - -C /none/dev/quickjs-test262' < "$inputs/quickjs-test262.tar.zst"
  fi
}

full_package_inputs() (
  set -euo pipefail
  local crate="$ROOT_DIR/src/bin/packager" work="$RUN_DIR/packages"
  local imager="$ROOT_DIR/vm_images/$BUILD/tools/imager"
  local packager="$crate/target/debug/packager"
  mkdir -p "$work/tree/nested" "$work/repo/nested"
  (cd "$crate" && cargo build --locked --offline --target-dir "$crate/target" --bin packager --example test_keys)
  cp "$crate/tests/fixtures/"{install.sh,guest.sh,package.toml} "$work/"
  cd "$work"
  "$crate/target/debug/examples/test_keys" test.key
  "$crate/target/debug/examples/test_keys" wrong.key
  printf 'local\n' > tree/nested/data
  git init -q --template= -b main repo
  git -C repo config user.name 'Package Test'
  git -C repo config user.email 'test@localhost'
  printf 'tagged\n' > repo/nested/data
  git -C repo add nested/data
  git -C repo -c commit.gpgsign=false commit -qm initial
  git -C repo -c tag.gpgsign=false tag -am pinned v1
  printf 'tip\n' > repo/nested/data
  git -C repo -c commit.gpgsign=false commit -qam tip
  printf "\n[[files]]\nsource = {git = 'repo', commit = '%s', path = 'nested/data'}\ndestination = '/user/tmp/pkg-test/commit-file'\nmode = 'rwxrw-r--'\n" \
    "$(git -C repo rev-parse HEAD)" >> package.toml
  printf 'working copy\n' > repo/nested/data
  git -C repo gc --quiet
  "$packager" package.toml --signing-key wrong.key --output wrong.pkg
  "$packager" sign wrong.pkg --signing-key test.key --output host.pkg
  printf '#!/none/tmp/pkg-test/interpreter\n' > unsafe.sh
  sed 's/"install.sh"/"unsafe.sh"/' package.toml > unsafe.toml
  "$packager" unsafe.toml --signing-key test.key --output unsafe.pkg
  rustc --edition=2024 --target x86_64-unknown-motor -C strip=symbols \
    "$crate/tests/fixtures/hook.rs" -o system-hook
  cat > system.toml <<'EOF'
version = "1"
install = {local = "system-hook"}
[[files]]
source = {local = "tree/nested/data"}
destination = "/system/tmp/pkg-system-data"
mode = "r--------"
EOF
  "$packager" system.toml --signing-key test.key --output system.pkg
  mkdir -p malformed/none/tmp/pkg-test
  printf "version = '1'\n[[files]]\ndestination = '/none/tmp/pkg-test/early'\nmode = 'rwxrw-r--'\n[[files]]\ndestination = '/missing'\nmode = 'rwxrw-r--'\n" > malformed/package.toml
  touch malformed/none/tmp/pkg-test/early
  tar --zstd -cf payload.tar.zst -C malformed package.toml none/tmp/pkg-test/early
  tar --zstd -cf malformed.pkg payload.tar.zst
  "$imager" put "$VM_DIR/$MOTO_IMAGE" test.pub /system/cfg/packaging.pub
)

full_package_guest() {
  local work="$RUN_DIR/packages" guest=/user/tmp/pkg-test
  vm_ssh "mkdir $guest && MOTOR_OS_CAPS=0x204 mkdir /none/tmp/pkg-test"
  tar -C "$work" -cf - repo tree package.toml install.sh guest.sh test.key host.pkg wrong.pkg system.pkg malformed.pkg unsafe.pkg |
    vm_ssh "tar -xf - -C $guest"
  vm_ssh "/user/bin/rush $guest/guest.sh"
  guest_mode /none/tmp/pkg-test/local/nested/data '-rwxrw-rw-'
  guest_mode "$guest/git/nested/data" '-rwxrw-r--'
  if [ "$VMM" = chv ]; then
    console_status "MOTOR_OS_CAPS=0x205 /user/bin/installer $guest/system.pkg" PACKAGE_SYSTEM_STATUS
    [ "$(vm_ssh 'cat /none/tmp/pkg-test/system-hook')" = System ] || cross_fail 'System ELF hook did not run'
  fi
}

full_package_checks() {
  local console=()
  [ "$VMM" != chv ] || console=(--system-tty)
  copy_test_image "$FULL_IMAGE" package-install
  full_package_inputs
  boot_test_image package-install "${console[@]}"
  wait_vm_ssh
  full_package_guest
  shutdown_test_image
}

full_native_guest() {
  # The native tests check the standard image's Interactive console role.
  copy_test_image "$FULL_IMAGE" native
  boot_test_image native
  wait_vm_ssh
  check_guest_image_layout
  toolchain_test_jj /user/bin/dev/jj "$RUN_DIR/gix/host-artifacts.json" \
    "$ROOT_DIR/external-sources/gix/tests/https-test-ca.pem"
  full_upload_native_inputs
  cross_upload_wasm_inputs
  local caps
  for caps in 0x3ec 0x3a4; do
    echo "full-test: native Motor tests, capabilities=$caps"
    vm_ssh "MOTOR_OS_CAPS=$caps NATIVE_TEST_CAPS=$caps MOTOR_TEST_IMAGE_PROFILE=$BUILD /user/bin/rush /none/dev/motor-os/src/tests/full-native-test.sh ${NATIVE_ARGS[*]}"
  done
  shutdown_test_image
}

full_host_checks() {
  (cd "$ROOT_DIR/src/imager" && cargo test --locked --offline "${PROFILE_ARGS[@]}")
  (cd "$ROOT_DIR/src/imager" && cargo test --locked --offline "${PROFILE_ARGS[@]}" resize -- --ignored)
  # The independent upstream WireGuard peer is a Linux-only cross-test tool.
  (cd "$ROOT_DIR/src/sys/tools/wg/host-peer" && cargo test --locked --offline "${PROFILE_ARGS[@]}")
  host_build_base_networking
  host_make_driver
  host_kloader_image "${PROFILE_ARGS[@]}"
  host_external_sources
  host_toolchain_unpack
  host_toolchain_archive
  host_full_toolchain
  host_toolchain_bootstrap
  host_net_contract
  host_vm_image_format
  host_vm_console_filter
  host_vm_vsock_backend
  host_full_options
  host_path_locks
  host_resolution_oracles
  host_sdk_package "${PROFILE_ARGS[@]}"
  host_tool_sizes
  host_unwind_elf
}

full_main() {
  full_options "$@"
  cd "$ROOT_DIR"
  # rust-toolchain.toml selects the toolchain by its target; the compiler
  # reports the release, which names the native archive.
  local version
  version="$(motor_toolchain_version "$ROOT_DIR")" ||
    cross_fail 'rust-toolchain.toml does not select an installed Motor toolchain'
  full_check_toolchain "$version" || return 1
  # Static Linux-host tools start with 1.99.1-6. The installed prefix is
  # enough for this gate even if the user discarded the Linux archive.
  if printf '%s\n' x86_64-unknown-motor-1.99.1-6 "${version%-dev}" | LC_ALL=C sort -VC; then
    "${MOTOR_TOOLCHAIN_SOURCE:-$ROOT_DIR/../motor-os-toolchain}/test-linux-portability.sh" \
      "$(rustc --print sysroot)" || return 1
  fi
  full_prepare
  full_host_checks
  "$ROOT_DIR/src/tests/full-native-test.sh" "${NATIVE_ARGS[@]}"
  cross_options "${PROFILE_ARGS[@]}" --vmm "$VMM" --cpus "$CPUS" --memory "$MEMORY_MIB"
  cross_setup
  [ "$TEST_BUILD" != debug ] || full_debug_boot
  if [ "$VMM" = fc ]; then
    FULL_IMAGE="$CROSS_IMAGE"
    echo 'SKIP Firecracker: toolchain archive installation'
  else
    full_install_toolchain "$version"
  fi
  CROSS_IMAGE="$FULL_IMAGE"
  cross_run
  if [ "$VMM" = fc ]; then
    echo 'SKIP Firecracker: native Motor crate and installed-tool tests'
  else
    full_package_checks
    full_native_guest
  fi
  echo "full-test: PASS ($BUILD image, $TEST_BUILD tests, $VMM)"
}

host_build_base_networking() (

set -euo pipefail

. "$ROOT_DIR/src/build-scripts/build-base.sh"

fail_test() {
  echo "test-build-base-networking: $*" >&2
  exit 1
}

# Use the same identity for the build functions and the standalone /bin/sh helper.
mock_bin="$(mktemp -d)"
trap 'rm -r -- "$mock_bin"' EXIT
cat > "$mock_bin/id" <<'EOF'
#!/bin/sh
case "$1" in
  -u) echo "$TAP_TEST_UID" ;;
  -G) echo '1000 2042' ;;
  *) exit 2 ;;
esac
EOF
cat > "$mock_bin/sudo" <<'EOF'
#!/bin/sh
printf '%s\n' "$*"
if [ "$*" = "${TAP_TEST_FAIL:-}" ]; then
  echo "could not run $*" >&2
  exit 17
fi
EOF
chmod +x "$mock_bin/id" "$mock_bin/sudo"
unset SUDO_UID TAP_TEST_FAIL
export PATH="$mock_bin:$PATH" TAP_TEST_UID=1000
uid="$TAP_TEST_UID"

# Earlier setups created a fully configured tap with neither a user nor a group.
tap=1
tap_owner=-1
tap_group=-1
up=1
ipv4=1
ipv6=1
sudo_calls=()

cat() {
  if [ "$#" -eq 1 ] && [ "$1" = /proc/sys/net/ipv4/ip_forward ]; then
    printf '1\n'
  elif [ "$#" -eq 1 ] && [ "$1" = /sys/class/net/moto-tap/owner ]; then
    [ "$tap" -eq 1 ] && printf '%s\n' "$tap_owner"
  elif [ "$#" -eq 1 ] && [ "$1" = /sys/class/net/moto-tap/group ]; then
    [ "$tap" -eq 1 ] && printf '%s\n' "$tap_group"
  else
    command cat "$@"
  fi
}

ip() {
  case "$*" in
    '-o link show dev moto-tap')
      [ "$tap" -eq 1 ] || return 1
      if [ "$up" -eq 1 ]; then
        printf '4: moto-tap: <BROADCAST,MULTICAST,UP> mtu 1500\n'
      else
        printf '4: moto-tap: <BROADCAST,MULTICAST> mtu 1500\n'
      fi
      ;;
    'link show moto-tap')
      [ "$tap" -eq 1 ]
      ;;
    '-o -4 addr show dev moto-tap')
      if [ "$ipv4" -eq 1 ]; then
        printf '4: moto-tap inet 192.168.4.1/24 scope global moto-tap\n'
      fi
      ;;
    '-o -6 addr show dev moto-tap')
      if [ "$ipv6" -eq 1 ]; then
        printf '4: moto-tap inet6 2001:db8::1/64 scope global\n'
      fi
      ;;
    *)
      fail_test "unexpected ip command: $*"
      ;;
  esac
}

sudo() {
  sudo_calls+=("$*")
  case "$*" in
    'ip tuntap del mode tap moto-tap')
      tap=0 up=0 ipv4=0 ipv6=0
      ;;
    "ip tuntap add mode tap user $uid moto-tap")
      tap=1 tap_owner="$uid" tap_group=-1
      ;;
    'ip addr add 192.168.4.1/24 dev moto-tap')
      ipv4=1
      ;;
    'ip -6 addr add 2001:db8::1/64 dev moto-tap')
      ipv6=1
      ;;
    'ip link set moto-tap up')
      up=1
      ;;
    'sysctl -w net.ipv4.ip_forward=1')
      ;;
    'nft list table ip nat')
      ;;
    'nft list chain ip nat postrouting')
      printf 'ip saddr 192.168.4.0/24 masquerade\n'
      ;;
    *)
      fail_test "unexpected sudo command: $*"
      ;;
  esac
}

log() { :; }
skip() { :; }

if host_networking_ready; then
  fail_test "a tap with neither owner nor group was accepted"
fi

setup_host_networking
[ "$tap_owner" = "$uid" ] || fail_test "setup did not give the tap to this user"
host_networking_ready || fail_test "the replaced tap was not accepted"

ipv6=0
sudo_calls=()
if host_networking_ready; then
  fail_test "networking without the required IPv6 address was accepted"
fi

setup_host_networking
[ "$ipv6" -eq 1 ] || fail_test "setup did not add the IPv6 address"
host_networking_ready || fail_test "repaired networking was not accepted"

ipv6_adds=0
for call in "${sudo_calls[@]}"; do
  case "$call" in
    'ip tuntap '*) fail_test "a tap that this user owns was replaced" ;;
    'ip -6 addr add 2001:db8::1/64 dev moto-tap') ipv6_adds=$((ipv6_adds + 1)) ;;
  esac
done
[ "$ipv6_adds" -eq 1 ] || fail_test "IPv6 address was added $ipv6_adds times"

sudo_calls=()
setup_host_networking
[ "${#sudo_calls[@]}" -eq 0 ] || fail_test "ready networking was reconfigured"

tap_group=42
if host_networking_ready; then
  fail_test "a matching owner bypassed the tap's group restriction"
fi
tap_group=2042
host_networking_ready || fail_test "a tap matching both owner and group was rejected"
tap_owner=1001
if host_networking_ready; then
  fail_test "a matching group bypassed the tap's owner restriction"
fi
tap_owner=-1
host_networking_ready || fail_test "a tap shared through a supplementary group was rejected"
ipv6=0
setup_host_networking
[ "$tap_owner" = -1 ] || fail_test "repair replaced a tap shared with this user's group"
host_networking_ready || fail_test "setup did not repair the group-owned tap"

create_tap="$ROOT_DIR/src/vm_scripts/create-tap.sh"
tap_add="ip tuntap add mode tap user $uid moto-tap"
create_calls="$(SUDO_UID=1001 "$create_tap")"
[ "${create_calls%%$'\n'*}" = "$tap_add" ] ||
  fail_test "create-tap.sh did not give the tap to this user"
create_calls="$(TAP_TEST_UID=0 SUDO_UID="$uid" "$create_tap")"
[ "${create_calls%%$'\n'*}" = "$tap_add" ] ||
  fail_test "sudo create-tap.sh did not give the tap to the invoking user"
create_calls="$(TAP_TEST_UID=0 "$create_tap")"
[ "${create_calls%%$'\n'*}" = "ip tuntap add mode tap user 0 moto-tap" ] ||
  fail_test "direct root invocation did not give the tap to root"

for failed in "$tap_add" 'nft add table ip nat'; do
  status=0
  create_calls="$(TAP_TEST_FAIL="$failed" "$create_tap" 2>"$mock_bin/stderr")" || status=$?
  [ "$status" -eq 17 ] || fail_test "create-tap.sh returned $status when '$failed' failed"
  grep -Fxq "could not run $failed" "$mock_bin/stderr" || fail_test "missing error from '$failed'"
  [ "${create_calls##*$'\n'}" = "$failed" ] || fail_test "create-tap.sh continued after '$failed' failed"
done

echo "test-build-base-networking PASS"

)

host_make_driver() (
# A failed top-level make must end with a loud summary naming what failed.
set -euo pipefail
temporary="$(mktemp -d)"
trap 'rm -rf "$temporary"' EXIT
fail() { echo "test-make-driver: $*" >&2; exit 1; }

failing="$temporary/failing-build"
printf '%s\n' '#!/bin/bash' 'echo "the build says no" >&2' 'exit 3' > "$failing"
chmod +x "$failing"
export MOTOR_MAKE_LOG="$temporary/make.log"
run_make() {
  local status=0
  make -C "$ROOT_DIR" "$@" > "$temporary/out" 2> "$temporary/err" || status=$?
  echo "$status"
}
outputs=("BIN_DIR=$temporary/output" "OBJ_DIR=$temporary/objects")

# The failing recipe is named, its output is quoted, and the verdict is last.
status="$(run_make strobe "DO_BUILD=$failing" "${outputs[@]}")"
[ "$status" -ne 0 ] || fail 'a failing recipe left make successful'
grep -q 'strobe\] Error 3' "$temporary/err" || fail 'failed recipe not named'
grep -q 'the build says no' "$temporary/err" || fail 'recipe output not quoted'
grep -q "^Full log: $MOTOR_MAKE_LOG\$" "$temporary/err" || fail 'log path missing'
grep -q 'the build says no' "$MOTOR_MAKE_LOG" || fail 'log lacks the recipe output'
[ "$(tail -n 2 "$temporary/err" | head -n 1)" = \
  "BUILD FAILED: make BUILD=debug strobe (exit status 2)" ] ||
  fail "verdict is not the driver's last line: $(tail -n 2 "$temporary/err" | head -n 1)"
tail -n 1 "$temporary/err" | grep -q '^make: \*\*\* \[.*strobe\] Error' ||
  fail 'make did not report the top-level goal after the verdict'
! grep -q $'\033' "$temporary/err" || fail 'color escapes without a terminal'

status="$(FORCE_COLOR=1 run_make strobe "DO_BUILD=$failing" "${outputs[@]}")"
[ "$status" -ne 0 ] || fail 'colored run left make successful'
grep -q $'\033\\[1;31mBUILD FAILED\033\\[0m: make' "$temporary/err" || fail 'forced color missing'

# A passing build prints no verdict, and a dry run neither captures nor logs.
mkdir -p "$temporary/objects/strobe/x86_64-unknown-motor/debug"
cp /bin/true "$temporary/objects/strobe/x86_64-unknown-motor/debug/strobe"
status="$(run_make strobe DO_BUILD=true "${outputs[@]}")"
[ "$status" -eq 0 ] || fail 'a passing recipe failed'
! grep -q 'BUILD FAILED' "$temporary/err" "$temporary/out" || fail 'verdict printed on success'
rm -f "$MOTOR_MAKE_LOG"
status="$(run_make -n strobe mbr.bin "DO_BUILD=$failing" "${outputs[@]}")"
[ "$status" -eq 0 ] || fail 'dry run failed'
grep -qF -- "$failing" "$temporary/out" || fail 'dry run hides the first goal'
grep -q 'x64.mbr' "$temporary/out" || fail 'dry run hides the second goal'
[ ! -e "$MOTOR_MAKE_LOG" ] || fail 'dry run wrote a log'

# The installer replaces rustc at the same path, even for the same version.
# Check the Cargo environment that Make actually passes to a build recipe.
mkdir -p "$temporary/sysroot/bin"
touch "$temporary/sysroot/bin/rustc"
cat > "$temporary/probe" <<'EOF'
#!/bin/sh
set -eu
case "$MAKEFLAGS" in *--jobserver-*) ;; *) exit 1 ;; esac
rustc --print cfg > /dev/null
printf '%s\n' "${CARGO_BUILD_BUILD_DIR:?}" > "$CARGO_TARGET_DIR/cache-dir"
EOF
chmod +x "$temporary/probe"
cache_dir() {
  [ "$(run_make -j2 strobe "DO_BUILD=$temporary/probe" "TOOLCHAIN_SYSROOT=$temporary/sysroot" "${outputs[@]}")" -eq 0 ] ||
    fail 'parallel Cargo environment probe failed'
  if grep -q 'failed to connect to jobserver' "$temporary/err"; then
    fail 'rustc could not use the Make jobserver'
  fi
  cat "$temporary/objects/strobe/cache-dir"
}
first=$(cache_dir)
second=$(cache_dir)
[ "$first" = "$second" ] || fail 'the same installation lost its Cargo cache'
touch "$temporary/sysroot/bin/replacement"
mv "$temporary/sysroot/bin/replacement" "$temporary/sysroot/bin/rustc"
replacement=$(cache_dir)
[ "$first" != "$replacement" ] || fail 'replacing rustc reused the old Cargo cache'

echo 'test-make-driver PASS'

)

host_kloader_image() (
set -euo pipefail

BUILD=debug
if [ "${1:-}" = --release ]; then
  BUILD=release
elif [ "$#" -ne 0 ]; then
  echo "usage: $0 [--release]" >&2
  exit 2
fi
BIN_DIR="$ROOT_DIR/build/bin/$BUILD"
TEST_DIR="$(mktemp -d)"
trap 'rm -r "$TEST_DIR"' EXIT

# The staged ELF must be stripped, including when Cargo retains debug info.
sections="$(readelf -SW "$BIN_DIR/kloader")"
if printf '%s\n' "$sections" | awk '
  /[[:space:]]\.(debug_[^[:space:]]*|symtab|strtab)[[:space:]]/ { found = 1 }
  END { exit !found }
'; then
  echo "test-kloader-image: staged ELF still contains debug information or symbols" >&2
  exit 1
fi

# Stripping must preserve the embedded kernel byte for byte.
objcopy -O binary --only-section=.kernel_image \
  "$BIN_DIR/kloader" "$TEST_DIR/kernel"
cmp "$BIN_DIR/kernel" "$TEST_DIR/kernel"

echo "test-kloader-image ($BUILD) PASS"

)

host_external_sources() (

# Offline checks of src/build-scripts/external-test-inputs.sh, which fetches
# the sources of the tests of the native toolchain's programs and builds their
# inputs: the branch-following and revision-pinned checkouts, what is fetched,
# and how the inputs are built.

set -euo pipefail
. "$ROOT_DIR/src/build-scripts/external-test-inputs.sh"
fail() { echo "test-external-sources: $*" >&2; exit 1; }
temporary="$(mktemp -d)"
trap 'rm -rf "$temporary"' EXIT

# The toolchain repository names the branches the native archive is built from.
[ "$GIX_URL $GIX_BRANCH" = "$(toolchain_recipe MOTOR_GIX_REPOSITORY) $(toolchain_recipe MOTOR_GIX_BRANCH)" ] &&
	[ "$TAR_URL $TAR_BRANCH" = "$(toolchain_recipe MOTOR_TAR_REPOSITORY) $(toolchain_recipe MOTOR_TAR_BRANCH)" ] &&
	[ "$HELIX_BRANCH" = "$(toolchain_recipe MOTOR_HELIX_BRANCH)" ] ||
	fail "the test sources do not follow the toolchain repository's branches"

remote="$temporary/remote"
seed="$temporary/seed"
mkdir -p "$remote" "$seed"
git -C "$remote" init -q --bare
git -C "$seed" init -q
git -C "$seed" config user.email test@example.com
git -C "$seed" config user.name Test
printf fixture > "$seed/source"
git -C "$seed" add source
git -C "$seed" commit -qm fixture
git -C "$seed" branch -M helix-test
git -C "$seed" remote add origin "$remote"
git -C "$seed" push -q origin helix-test

# An external source follows one branch of its fork: no commit is declared anywhere.
EXTERNAL_SOURCES="$temporary/external-sources"
HELIX="$EXTERNAL_SOURCES/helix"
mkdir -p "$EXTERNAL_SOURCES"
log() { :; }
update_external_source helix "$HELIX" "$remote" helix-test >/dev/null 2>&1
[ "$(git -C "$HELIX" rev-parse HEAD)" = "$(git -C "$seed" rev-parse HEAD)" ] ||
	fail "the checkout did not select the branch head"
printf update > "$seed/source"
git -C "$seed" commit -qam update
git -C "$seed" push -q origin helix-test
update_external_source helix "$HELIX" "$remote" helix-test >/dev/null 2>&1
[ "$(git -C "$HELIX" rev-parse HEAD)" = "$(git -C "$seed" rev-parse HEAD)" ] ||
	fail "the checkout did not follow its branch"
[ -z "$(git -C "$HELIX" status --porcelain)" ] || fail "the checkout is dirty"
printf local > "$HELIX/source"
if (update_external_source helix "$HELIX" "$remote" helix-test) >/dev/null 2>&1; then
	fail "a dirty external source checkout was updated"
fi
git -C "$HELIX" checkout -q -- source
# Files that the tests leave beside the sources do not block an update.
printf output > "$HELIX/test-output"
update_external_source helix "$HELIX" "$remote" helix-test >/dev/null 2>&1 ||
	fail "an untracked file blocked the update of a checkout"
rm "$HELIX/test-output"
# The checkouts sit inside the Motor OS checkout: a directory there that is
# not a checkout of its own must not be taken for that one.
outer="$temporary/outer"
git init -q -b helix-test "$outer"
printf '/external-sources/\n' > "$outer/.gitignore"
git -C "$outer" add .gitignore
git -C "$outer" -c user.email=test@example.com -c user.name=Test commit -qm outer
mkdir -p "$outer/external-sources/helix"
if (update_external_source helix "$outer/external-sources/helix" "$remote" helix-test) >/dev/null 2>&1 ||
	[ -e "$outer/.git/FETCH_HEAD" ]; then
	fail "a directory inside another checkout was taken for an external source checkout"
fi

# A pinned external source is built at its declared revision: an older one detaches the
# checkout, a newer one fast-forwards the branch, a revision the branch does not
# reach yet is fetched by its hash, and commits that are not on the remote
# branch are never left behind.
git -C "$remote" config uploadpack.allowReachableSHA1InWant true
first="$(git -C "$seed" rev-parse HEAD~1)"
second="$(git -C "$seed" rev-parse HEAD)"
update_external_source helix "$HELIX" "$remote" helix-test "$first" >/dev/null 2>&1
[ "$(git -C "$HELIX" rev-parse HEAD)" = "$first" ] ||
	fail "the checkout did not select the declared revision"
[ -z "$(git -C "$HELIX" branch --show-current)" ] ||
	fail "an older declared revision did not detach the checkout"
update_external_source helix "$HELIX" "$remote" helix-test "$second" >/dev/null 2>&1
[ "$(git -C "$HELIX" rev-parse HEAD)" = "$second" ] ||
	fail "the checkout did not move to the newer declared revision"
git -C "$HELIX" checkout -q helix-test
git -C "$HELIX" reset -q --hard "$first"
update_external_source helix "$HELIX" "$remote" helix-test "$second" >/dev/null 2>&1
[ "$(git -C "$HELIX" branch --show-current)" = helix-test ] &&
	[ "$(git -C "$HELIX" rev-parse HEAD)" = "$second" ] ||
	fail "a newer declared revision did not fast-forward the branch"
printf third > "$seed/source"
git -C "$seed" commit -qam third
third="$(git -C "$seed" rev-parse HEAD)"
if (update_external_source helix "$HELIX" "$remote" helix-test "$third") >/dev/null 2>&1; then
	fail "an unpublished declared revision was accepted"
fi
git -C "$seed" checkout -q -b helix-other
printf fourth > "$seed/source"
git -C "$seed" commit -qam fourth
fourth="$(git -C "$seed" rev-parse HEAD)"
git -C "$seed" push -q origin helix-test helix-other
update_external_source helix "$HELIX" "$remote" helix-test "$fourth" >/dev/null 2>&1
[ "$(git -C "$HELIX" rev-parse HEAD)" = "$fourth" ] ||
	fail "a declared revision on another branch was not fetched"
update_external_source helix "$HELIX" "$remote" helix-test "$third" >/dev/null 2>&1
[ "$(git -C "$HELIX" rev-parse HEAD)" = "$third" ] || fail "the checkout did not return to the branch head"
git -C "$HELIX" checkout -q -B helix-test "$third"
printf local > "$HELIX/source"
git -C "$HELIX" -c user.email=test@example.com -c user.name=Test commit -qam local
local_head="$(git -C "$HELIX" rev-parse HEAD)"
if (update_external_source helix "$HELIX" "$remote" helix-test "$third") >/dev/null 2>&1; then
	fail "a checkout with local commits was moved to the declared revision"
fi
[ "$(git -C "$HELIX" rev-parse HEAD)" = "$local_head" ] || fail "local commits were left behind"
update_external_source helix "$HELIX" "$remote" helix-test "$local_head" >/dev/null 2>&1 ||
	fail "a pinned local commit was refused"
git -C "$HELIX" reset -q --hard "$third"
case "$(declare -f prepare_external_sources)" in
	*"IFS='|' read -r name branch url revision"*'"$url" "$branch" "$revision"'*) ;;
	*) fail "external sources are not prepared at their declared revisions" ;;
esac
# The Wasmtime fixtures follow the native toolchain: its overlay names the
# fork, branch, and revision, and this checkout declares none.
ASSEMBLY_ROOT="$temporary/assembly"
ASSEMBLY_BUILD_ROOT="$ASSEMBLY_ROOT/build"
ASSEMBLY_IMAGE_ROOT="$ASSEMBLY_ROOT/images"
if (wasmtime_release_source) > /dev/null 2>&1; then
	fail "Wasmtime was selected without an unpacked native toolchain"
fi
mkdir -p "$ASSEMBLY_IMAGE_ROOT/wasmtime/user/lib/wasmtime"
printf 'rustc=fixture\nwasmtime=%s motor-test %s\n  "git+fixture"\n' "$remote" "$first" \
	> "$ASSEMBLY_IMAGE_ROOT/wasmtime/user/lib/wasmtime/sources.txt"
[ "$(wasmtime_release_source)" = "wasmtime|motor-test|$remote|$first" ] ||
	fail "the Wasmtime source is not the revision the native toolchain records"
GIX_URL="$remote" GIX_BRANCH=gix-test TAR_URL="$remote" TAR_BRANCH=tar-test
HELIX_URL="$remote" HELIX_BRANCH=helix-test
git -C "$seed" push -q origin "$third:refs/heads/tar-test"
tar_checkout="$EXTERNAL_SOURCES/motor-os-tar"
update_external_source motor-os-tar "$tar_checkout" "$remote" tar-test "$first" >/dev/null 2>&1
[ -z "$(git -C "$tar_checkout" branch --show-current)" ] || fail "tar fixture did not detach"
update_external_source motor-os-tar "$tar_checkout" "$remote" tar-test >/dev/null 2>&1
[ "$(git -C "$tar_checkout" branch --show-current)" = tar-test ] &&
	[ "$(git -C "$tar_checkout" rev-parse HEAD)" = "$third" ] || fail "tar did not resume its branch"
select_external_sources all
[ "${EXTERNAL_REPOS[*]}" = "gix|gix-test|$remote| motor-os-tar|tar-test|$remote| wasmtime|motor-test|$remote|$first" ] ||
	fail "the test sources are not gix, tar, and the native toolchain's Wasmtime"
select_external_sources full
[[ " ${EXTERNAL_REPOS[*]} " = *" helix|helix-test|$remote| "* ]] ||
	fail "the full gate does not add Helix"

# The toolchain build builds every program that the images and the archive take
# from outside this repository; this checkout has no recipe for any of them.
for recipe in build_lua build_quickjs build_helix build_rlc build_sed build_javy \
	build_wasmtime build_ripgrep build_tar build_external_sources; do
	! declare -F "$recipe" > /dev/null || fail "this checkout builds an external program: $recipe"
done
# The Test262 runner is compiled against QuickJS-NG as the toolchain build
# makes it: the release and patch that the toolchain repository names, on a
# fresh copy of the checked tag.
[ "$QUICKJS_PATCH" = "$TOOLCHAIN_SOURCE/patches/quickjs-$QUICKJS_VER-motor.patch" ] &&
	[ -f "$QUICKJS_PATCH" ] || fail "QuickJS patch is missing: $QUICKJS_PATCH"
[[ "$QUICKJS_REV" =~ ^[0-9a-f]{40}$ ]] || fail "the toolchain repository names no QuickJS commit"
case "$(declare -f fetch_quickjs)" in
	*'"$QUICKJS_REV"'*'status --porcelain'*) ;;
	*) fail "QuickJS checkout is not checked against its pinned commit and cleanliness" ;;
esac
case "$(declare -f prepare_quickjs_test_source)" in
	*'fetch_quickjs'*'git apply --check "$QUICKJS_PATCH"'*'git apply "$QUICKJS_PATCH"'*'test262-revision'*) ;;
	*) fail "the Test262 runner source is not the checked tag with its checked patch" ;;
esac
# The sources are fetched and their lockfiles checked before any input is built.
case "$(declare -f main)" in
	*'select_external_sources'*'prepare_external_sources'*'check_external_lockfiles'*'build_test_inputs'*) ;;
	*) fail "the test inputs are not built after the sources are prepared and checked" ;;
esac

# The Javy and Wasmtime test inputs are built with the selected toolchain.
javy_root="$temporary/javy"
javy_log="$javy_root/toolchains.log"
mkdir -p "$javy_root/external-sources/wasmtime"
(
	ASSEMBLY_IMAGE_ROOT="$javy_root/images"
	data="$ASSEMBLY_IMAGE_ROOT/javy/user/lib/javy"
	mkdir -p "$data/plugins"
	printf 'packaged plugin\n' > "$data/plugins/default.wasm"
	(cd "$ASSEMBLY_IMAGE_ROOT/javy" && sha256sum user/lib/javy/plugins/default.wasm > user/lib/javy/SHA256SUMS)
	[ "$(javy_default_plugin)" = "$data/plugins/default.wasm" ] || fail 'selected a different Javy plugin'
	printf 'changed' >> "$data/plugins/default.wasm"
	if javy_default_plugin 2>/dev/null; then fail 'accepted a changed Javy plugin'; fi
)
for selection in first-probe second-probe; do
	(
		export RUSTUP_TOOLCHAIN="$selection" JAVY_TOOLCHAIN_LOG="$javy_log"
		EXTERNAL_SOURCES="$javy_root/external-sources"
		SYSROOT="$javy_root/sysroot"
		ASSEMBLY_BUILD_ROOT="$javy_root/build"
		JAVY_TESTS="$javy_root/tests/javy" WASMTIME_TESTS="$javy_root/tests/wasmtime"
		JAVY_TYPESCRIPT_SHA=typescript
		javy_download() { : > "$3"; }
		cargo() {
			printf 'cargo %s %s %s\n' "$RUSTUP_TOOLCHAIN" "${PWD##*/}" "$*" >> "$JAVY_TOOLCHAIN_LOG"
			if [ "$1" = run ]; then
				mkdir -p "${@: -1}"
				printf 'generated workload\n' > "${@: -1}/typescript-workload.js"
			fi
		}
		gzip() { :; }
		tar() { :; }
		sha256sum() { cat > /dev/null; }
		build_wasmtime_fixtures() { printf 'fixtures %s\n' "$RUSTUP_TOOLCHAIN" >> "$JAVY_TOOLCHAIN_LOG"; }
		javy_linux_reference() { :; }
		build_javy_test_plugins() { :; }
		build_javy_tests
		build_wasmtime_tests
	) < /dev/null > /dev/null 2>&1 || fail "the Javy or Wasmtime test inputs failed with selection $selection"
done
expected=""
javy_manifest="$MOTOR/src/sys/tests/javy-smoke/Cargo.toml"
for selection in first-probe second-probe; do
	expected+="cargo $selection ${PWD##*/} fetch --locked --manifest-path $javy_manifest"$'\n'
	expected+="cargo $selection ${PWD##*/} run --locked --offline --manifest-path $javy_manifest --bin prepare-inputs -- $javy_root/build/javy-inputs/source"$'\n'
	expected+="cargo $selection wasmtime fetch --locked"$'\n'
	expected+="cargo $selection wasmtime fetch --locked --manifest-path motor-tests/Cargo.toml"$'\n'
	expected+="fixtures $selection"$'\n'
done
[ "$(cat "$javy_log")"$'\n' = "$expected" ] ||
	fail "the Javy and Wasmtime test inputs did not fetch and build with the selected toolchain"
# The WASI targets and the rustup default follow the Rust version of each Motor release.
(
	rustup() { printf '%s\n' "$*"; }
	for release in 1.99.1-5 1.100.0 1.100.0-2-dev; do
		TOOLCHAIN_VERSION="$TARGET-$release"
		upstream="${release%%-*}"
		ensure_wasm_guest_toolchain > "$temporary/guest-rustup"
		[ "$WASM_GUEST_TOOLCHAIN" = "$upstream" ] || fail "wrong wasm guest compiler for $release"
		diff -u - "$temporary/guest-rustup" <<EOF || fail "wrong rustup setup for $release"
toolchain install $upstream --profile minimal --no-self-update --target wasm32-wasip1 --target wasm32-wasip2
default $upstream
EOF
	done
	rustup() {
		[ "$1" = toolchain ] || fail "set the default after a failed install"
		return 1
	}
	if ensure_wasm_guest_toolchain; then
		fail "accepted a failed wasm toolchain installation"
	fi
)
# The Motor toolchain builds the host CLI. The matching upstream compiler builds the guests.
case "$(declare -f build_wasmtime_fixtures)" in
	*'--bin wasmtime --no-default-features'*'--features compile,cranelift,'*'RUSTUP_TOOLCHAIN="$WASM_GUEST_TOOLCHAIN"'*\
*'--target wasm32-wasip2 -p test-programs --features motor'*) ;;
	*) fail "the Wasmtime fixtures are not built with the expected toolchains" ;;
esac
case "$(declare -f build_test_inputs)" in
	*'ensure_wasm_guest_toolchain'*'ensure_wasi_sdk'*'build_javy_tests'*'build_wasmtime_tests'*) ;;
	*) fail "the guest toolchain and wasi-sdk are not provided before the Javy and Wasmtime test inputs" ;;
esac
# javy-smoke's test plugins are guests too, and their QuickJS C code is built
# with the pinned wasi-sdk, checked before it is unpacked.
case "$(declare -f build_javy_test_plugins)" in
	*'RUSTUP_TOOLCHAIN="$WASM_GUEST_TOOLCHAIN" WASI_SDK'*'--target wasm32-wasip1'*\
*'--target wasm32-wasip2'*) ;;
	*) fail "the Javy test plugins are not built with the guest toolchain and wasi-sdk" ;;
esac
case "$(declare -f ensure_wasi_sdk)" in
	*'"$WASI_SDK_SHA"'*'sha256sum -c'*'tar -xzf'*) ;;
	*) fail "wasi-sdk is not checked before it is unpacked" ;;
esac

host_wasmtime_fetch
echo "test-external-sources PASS"

)

host_toolchain_unpack() (
  local work package
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
  MOTORH="$work"
  MOTOR_TOOLCHAIN_SOURCE="$work/checkouts/motor-os-toolchain"
  source "$ROOT_DIR/src/build-motor-os.sh"
  TOOLCHAIN_VERSION=fixture
  package="motor-toolchain-$TOOLCHAIN_VERSION"
  NATIVE_ARCHIVE="$work/$package.tar.zst"
  ASSEMBLY_ROOT="$work/assembly"
  ASSEMBLY_IMAGE_ROOT="$ASSEMBLY_ROOT/images"
  mkdir -p "$work/$package/images"
  printf 'fixture\n' > "$work/$package/images/program"
  tar -caf "$NATIVE_ARCHIVE" -C "$work" "$package"

  unpack_native_toolchain
  cmp "$work/$package/images/program" "$ASSEMBLY_IMAGE_ROOT/program"

  mkdir -p "$MOTOR_TOOLCHAIN_SOURCE/lib"
  echo 'toolchain_validate_images() { [ -x "$1/program" ]; }' > "$MOTOR_TOOLCHAIN_SOURCE/lib/toolchain-package.sh"
  if (unpack_native_toolchain) > "$work/log" 2>&1; then
    echo 'accepted a native archive rejected by the toolchain checkout' >&2
    exit 1
  fi
  grep -Fq 'the native toolchain lacks a program' "$work/log"
  chmod +x "$work/$package/images/program"
  tar -caf "$NATIVE_ARCHIVE" -C "$work" "$package"
  unpack_native_toolchain
  [ -x "$ASSEMBLY_IMAGE_ROOT/program" ]
  echo 'test-toolchain-unpack PASS'
)

host_toolchain_archive() (
# Offline contracts for collecting this checkout's payloads and repackaging a release with them.
set -euo pipefail
ROOT="$ROOT_DIR"
# The small fixture trees omit packager's sources. Older toolchains build the
# archive encoder from the real checkout's cached Cargo dependency.
export MOTOR_OS_DIR="$ROOT"
source "$ROOT/src/build-scripts/toolchain-overlays.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
fail() { echo "test-toolchain-archive: $*" >&2; exit 1; }
defaults="$WORK/repo/img_files/motor-toolchain"
mkdir -p "$defaults/user/bin/dev" "$defaults/user/lib/www" \
    "$defaults/user/cfg/cargo" "$defaults/none/cfg" "$WORK/bin"
for command in lorry packager mdbg imager; do
    printf '%s\n' "$command" > "$WORK/bin/$command"
done
printf 'launcher\n' > "$defaults/user/bin/dev/www"
printf 'documentation\n' > "$defaults/user/lib/www/index.html"
printf 'Cargo defaults\n' > "$defaults/user/cfg/cargo/config.toml"
printf 'user PATH\n' > "$defaults/user/cfg/profile"
printf 'SSH PATH\n' > "$defaults/user/cfg/sshd.toml"
printf 'None defaults\n' > "$defaults/none/cfg/lorry.toml"
# The release supplies gix; this checkout's Lorry replaces the release's.
release="$WORK/release"
mkdir -p "$release/motor/user/bin/dev"
printf 'release gix\n' > "$release/motor/user/bin/dev/gix"
printf 'release Lorry\n' > "$release/motor/user/bin/dev/lorry"
chmod 755 "$release/motor/user/bin/dev/gix"
toolchain_collect_overlays "$WORK/repo" "$WORK/bin" "$release" \
    "$WORK/bin/imager" "$WORK/current"
cmp "$release/motor/user/bin/dev/gix" "$WORK/current/motor/user/bin/dev/gix" ||
    fail 'the release gix was not kept'
cmp "$WORK/bin/lorry" "$WORK/current/motor/user/bin/dev/lorry" ||
    fail 'the checkout Lorry did not replace the release one'
rm "$release/motor/user/bin/dev/gix"
if (toolchain_collect_overlays "$WORK/repo" "$WORK/bin" "$release" \
    "$WORK/bin/imager" "$WORK/rejected") 2> "$WORK/error"; then
    fail 'collected a motor overlay without the release gix'
fi
grep -q 'the release lacks gix' "$WORK/error" || fail 'wrong missing-program diagnostic'
for path in user/bin/dev/lorry user/bin/dev/packager user/bin/dev/gix user/bin/dev/mdbg user/bin/dev/www \
    user/lib/www/index.html user/lib/imager/imager user/cfg/cargo/config.toml \
    none/cfg/lorry.toml; do
    [ -f "$WORK/current/motor/$path" ] || fail "missing $path"
done
for path in user/bin/dev/ar user/cfg/profile user/cfg/sshd.toml; do
    [ ! -e "$WORK/current/motor/$path" ] || fail "unexpected replacement of $path"
done
# Exercise the shared packager with real tar archives, including its standalone
# entry point. The fixture tools are inert files: no compiler or network is used.
toolchain_source="${MOTOR_TOOLCHAIN_SOURCE:-$ROOT/../motor-os-toolchain}"
package_script="$toolchain_source/lib/toolchain-package.sh"
images="$WORK/current"
mkdir -p "$images/libc/system/cfg/libc" "$WORK/host/bin" "$WORK/host/lib"
for overlay in helix rlc sed lua quickjs javy wasmtime; do
    mkdir -p "$images/$overlay/user/lib/$overlay"
    printf '%s\n' "$overlay" > "$images/$overlay/user/lib/$overlay/payload"
done
for path in llvm/user/lib/llvm/bin/llvm rustc/user/lib/rust/bin/rustc \
    rustc/user/lib/rust/bin/rustfmt rustc/user/lib/rust/bin/clippy-driver \
    rust-analyzer/user/lib/rust/bin/rust-analyzer helix/user/lib/helix/hx \
    rg/user/bin/rg tar/user/bin/tar tar/user/bin/zstd jj/user/bin/dev/jj \
    rlc/user/bin/dev/rlc sed/user/bin/dev/sed lua/user/bin/dev/lua quickjs/user/bin/dev/qjs \
    quickjs/user/bin/dev/qjsc javy/user/bin/dev/javy javy/user/bin/dev/wasmi \
    wasmtime/user/bin/dev/wasmtime wasmtime/user/bin/dev/wasmtime-rt; do
    mkdir -p "$images/${path%/*}"
    printf '#!/user/bin/rush\nexit 0\n' > "$images/$path"
    chmod 755 "$images/$path"
done
printf '#!/bin/sh\necho "host compiler"\n' > "$WORK/expected-rustc"
install -m 755 "$WORK/expected-rustc" "$WORK/host/bin/rustc"
manifests="$WORK/host/lib/rustlib"
mkdir -p "$manifests"
cp "$(rustc --print sysroot)"/lib/rustlib/{uninstall.sh,rust-installer-version} "$manifests/"
printf 'rustc\n' > "$manifests/components"
printf 'file:%s/bin/rustc\n' "$WORK/host" > "$manifests/manifest-rustc"
printf 'installed in %s\n' "$WORK/host" > "$manifests/install.log"
host_encoder="$(rustc --print sysroot)/libexec/motor-zstd"
if [ -x "$host_encoder" ]; then
    install -D -m 755 "$host_encoder" "$WORK/host/libexec/motor-zstd"
fi
# LLVM's Android linker names are unrelated to the retired Motor layout.
printf '/system/bin/linker64\0' >> "$images/llvm/user/lib/llvm/bin/llvm"
name=x86_64-unknown-motor-1.99.1-5
package="motor-toolchain-$name"
cp -a "$images" "$WORK/expected-images"
# A different system zstd must have no influence on either archive's bytes.
mkdir "$WORK/system-tools"
printf '#!/bin/sh\necho "used the system zstd for compression" >&2\nexit 1\n' > "$WORK/system-tools/zstd"
chmod 755 "$WORK/system-tools/zstd"
PATH="$WORK/system-tools:$PATH" bash "$package_script" "$WORK/output" "$name" "$images" "$WORK/host"
(cd "$WORK/output" && sha256sum -c "$package.tar.zst.sha256" "$package-x86_64-linux.tar.zst.sha256")
# Motor OS's tar writes the same: no times or owners, and modes reduced to
# executable or not.
TZ=UTC0 tar -tvf "$WORK/output/$package.tar.zst" > "$WORK/listing"
if grep -v -E '^(drwxr-xr-x|-rwxr-xr-x|-rw-r--r--) 0/0 +[0-9]+ 1970-01-01 00:00 ' "$WORK/listing" | grep -q .; then
    fail 'the archive records times, owners, or modes that Motor tar would not write'
fi
mkdir "$WORK/extracted"
tar -xaf "$WORK/output/$package.tar.zst" -C "$WORK/extracted"
tar -xaf "$WORK/output/$package-x86_64-linux.tar.zst" -C "$WORK/extracted"
diff -r "$WORK/expected-images" "$WORK/extracted/$package/images"
cmp "$WORK/expected-rustc" "$WORK/extracted/$package-x86_64-linux/toolchain/bin/rustc" ||
    fail 'host payload changed'
cp -a "$WORK/extracted/$package-x86_64-linux/toolchain" "$WORK/relocated Linux prefix"
manifests="$WORK/relocated Linux prefix/lib/rustlib"
grep -Fxq 'file:bin/rustc' "$manifests/manifest-rustc" && [ ! -e "$manifests/install.log" ] ||
    fail 'Linux archive retained bootstrap install paths'
(cd "$WORK" && 'relocated Linux prefix/lib/rustlib/uninstall.sh') > "$WORK/uninstall.log" 2>&1
[ ! -e "$WORK/relocated Linux prefix/bin/rustc" ] && [ -x "$WORK/extracted/$package-x86_64-linux/toolchain/bin/rustc" ] ||
    fail 'uninstaller did not operate on the relocated prefix'
grep -qx '#!/user/bin/rush' "$WORK/extracted/$package/install.sh" || fail 'wrong installer shell'
if grep -Eq '/devtools|/system/bin' "$WORK/extracted/$package/install.sh"; then
    fail 'installer contains an obsolete path'
fi
[ ! -e "$images" ] && [ ! -e "$WORK/host" ] || fail 'packaging did not consume its input trees'

# A freshly provisioned shell can still have its old PATH. Exercise the
# packaged installer with real rustup and a disposable toolchain registry.
(
    export CARGO_HOME="$WORK/cargo home" RUSTUP_HOME="$WORK/rustup home"
    installer="$WORK/extracted/$package-x86_64-linux/install.sh"
    mkdir -p "$CARGO_HOME/bin" "$WORK/install-bin"
    for tool in dirname mkdir cp; do
        ln -s "$(command -v "$tool")" "$WORK/install-bin/$tool"
    done
    if PATH="$WORK/install-bin" "$installer" --prefix "$WORK/installed" > "$WORK/error" 2>&1; then
        fail 'host installer succeeded without rustup'
    fi
    grep -Fq "$CARGO_HOME/bin/rustup" "$WORK/error" && grep -Fq 'https://rustup.rs' "$WORK/error" ||
        fail 'missing rustup diagnostic did not explain where to find or install it'
    [ ! -e "$WORK/installed" ] || fail 'installer copied the payload before finding rustup'
    ln -s "$(command -v rustup)" "$CARGO_HOME/bin/rustup"
    PATH="$WORK/install-bin" "$installer" --prefix "$WORK/installed"
    [ "$(rustup run "$name" rustc)" = 'host compiler' ] || fail 'rustup did not run the installed host compiler'
    [ "$(rustup run x86_64-unknown-motor rustc)" = 'host compiler' ] ||
        fail 'rustup did not link the installed compiler under the target name'
)

# build-toolchain.sh --install installs from the archive it has just written,
# with the installer inside it, into the default directory.
(
    export HOME="$WORK/home" RUSTUP_HOME="$WORK/rustup of the build"
    source "$package_script"
    toolchain_require_rustup || fail 'the builder did not find rustup'
    toolchain_install_linux_archive "$WORK/output" "$name" "$WORK/install scratch"
    cmp "$WORK/expected-rustc" "$HOME/.local/share/motor/toolchains/$name/bin/rustc" ||
        fail 'the builder did not install the host toolchain from its archive'
    [ "$(rustup run x86_64-unknown-motor rustc)" = 'host compiler' ] ||
        fail 'the builder did not link the installed toolchain into rustup'
    [ ! -e "$WORK/install scratch" ] || fail 'the builder left its unpacked archive behind'
    if (CARGO_HOME="$WORK/no cargo" PATH="$WORK/install-bin" toolchain_require_rustup) 2> /dev/null; then
        fail 'the builder found a rustup that is not there'
    fi
)

# A failed validation leaves the previous archive intact.
before="$(sha256sum "$WORK/output/$package.tar.zst")"
cp -a "$WORK/extracted/$package/images" "$images"
# A non-executable metadata file can carry an absolute path after a NUL.
source "$package_script"
cmp "$ROOT/src/build-scripts/toolchain-check-paths.sh" "$toolchain_source/lib/toolchain-check-paths.sh"
printf '/usr/lib/ssl\0/user/lib/rust\n' > "$images/rustc/paths.rmeta"
toolchain_check_host_paths "$images/rustc/paths.rmeta" "$WORK"
printf '\0%s/private.rs\0' "$WORK" >> "$images/rustc/paths.rmeta"
if TMPDIR="$WORK" bash "$package_script" "$WORK/output" "$name" "$images" > "$WORK/error" 2>&1; then
    fail 'packager accepted a private path in Rust metadata'
fi
grep -Fq 'paths.rmeta' "$WORK/error" || fail 'missing name of the file with a private path'
[ "$(sha256sum "$WORK/output/$package.tar.zst")" = "$before" ] || fail 'published an archive with a build-host path'
printf '\0/home/another-builder/.cargo/git/checkouts/crate/src/lib.rs\0' > "$images/rustc/paths.rmeta"
if toolchain_check_host_paths "$images/rustc/paths.rmeta" 2> "$WORK/error"; then
    fail "accepted a Cargo cache path inherited from another build account"
fi
printf '\0/home/runner/work/project/src/example.c\0' > "$images/rustc/paths.rmeta"
if toolchain_check_host_paths "$images/rustc/paths.rmeta" 2> "$WORK/error"; then
    fail 'accepted an upstream CI checkout path'
fi
private_root="$WORK/check.out+[a]"
printf '\0%s\0' "$private_root" > "$images/rustc/paths.rmeta"
if toolchain_check_host_paths "$images/rustc/paths.rmeta" "$private_root" 2> "$WORK/error"; then
    fail 'accepted a NUL-terminated checkout directory'
fi
printf '\0%s\0' "$private_root-other" > "$images/rustc/paths.rmeta"
TMPDIR=/tmp/ toolchain_check_host_paths "$images/rustc/paths.rmeta" "$private_root"
rm "$images/rustc/paths.rmeta"
chmod 644 "$images/rlc/user/bin/dev/rlc"
if bash "$package_script" "$WORK/output" "$name" "$images" > "$WORK/error" 2>&1; then
    fail 'packager accepted a non-executable rlc'
fi
grep -Fq 'missing executable: rlc/user/bin/dev/rlc' "$WORK/error" || fail 'wrong rlc diagnostic'
chmod 755 "$images/rlc/user/bin/dev/rlc"
mv "$images/jj" "$WORK/omitted-jj"
if bash "$package_script" "$WORK/output" "$name" "$images" > "$WORK/error" 2>&1; then
    fail 'packager accepted a release without jj'
fi
grep -Fq 'missing overlay: jj' "$WORK/error" || fail 'wrong missing-jj diagnostic'
(source "$package_script" && toolchain_validate_images "$images" x86_64-unknown-motor-1.99.1-4) ||
    fail 'a published release predating jj could not be repackaged'
mv "$WORK/omitted-jj" "$images/jj"
ln -s payload "$images/quickjs/user/lib/quickjs/link"
if bash "$package_script" "$WORK/output" "$name" "$images" > "$WORK/error" 2>&1; then
    fail 'packager accepted a symlink'
fi
grep -q 'unsupported archive member' "$WORK/error" || fail 'wrong symlink diagnostic'
[ "$(sha256sum "$WORK/output/$package.tar.zst")" = "$before" ] || fail 'failed packaging changed the archive'
rm "$images/quickjs/user/lib/quickjs/link"
printf '/system/bin/sh\0' >> "$images/llvm/user/lib/llvm/bin/llvm"
if bash "$package_script" "$WORK/output" "$name" "$images" > "$WORK/error" 2>&1; then
    fail 'packager accepted an obsolete compiled shell path'
fi
grep -q 'obsolete compiled path' "$WORK/error" || fail 'wrong compiled-path diagnostic'
cp -a "$WORK/extracted/$package/images/llvm/user/lib/llvm/bin/llvm" "$images/llvm/user/lib/llvm/bin/llvm"
mkdir "$images/llvm/devtools"
if bash "$package_script" "$WORK/output" "$name" "$images" > "$WORK/error" 2>&1; then
    fail 'packager accepted the obsolete layout'
fi
grep -q 'obsolete image layout' "$WORK/error" || fail 'wrong legacy-layout diagnostic'

check_toolchain_repackaging "$WORK" "$name" "$toolchain_source"
check_toolchain_program_inputs "$WORK" "$toolchain_source"
echo 'test-toolchain-archive PASS'
)

check_toolchain_program_inputs() (
    local work=$1 builder=$2 producer="$1/release sources" repo="$1/local-sources"
    local release="$work/recorded" absent="$work/no-checkout" profile=release
    local crate program shared=src/sys/lib/shared
    local asset=$shared/src/value.txt
    export RUSTUP_TOOLCHAIN CARGO_NET_OFFLINE=true
    RUSTUP_TOOLCHAIN=$(motor_toolchain_name "$ROOT_DIR")
    local name pkg
    name=$(motor_toolchain_version "$ROOT_DIR")
    pkg=motor-toolchain-$name
    mkdir -p "$producer/$shared/src" "$producer/src/build-scripts"
    cp "$ROOT_DIR"/{Makefile,rust-toolchain.toml} "$producer/"
    cp "$ROOT_DIR/src/build-scripts/"{make-driver,toolchain-archive,toolchain-check-paths,toolchain-motor-inputs,toolchain-overlays,toolchain-version}.sh "$producer/src/build-scripts/"
    cp -a "$work/repo/img_files" "$producer/"
    printf '[workspace]\nmembers=["tools/mdbg","lib/shared"]\nresolver="2"\n' > "$producer/src/sys/Cargo.toml"
    printf '[package]\nname="shared"\nversion="0.1.0"\nedition="2021"\n' > "$producer/$shared/Cargo.toml"
    echo 'pub struct Marker; pub const VALUE: &str = include_str!("value.txt");' > "$producer/$shared/src/lib.rs"
    echo original > "$producer/$asset"
    # Small, offline Cargo builds exercise the real writers and dep-info format.
    # TypeId exposes the local dependency's crate identity in stripped binaries.
    # Lorry and mdbg deliberately embed the checkout length to exercise archive reuse.
    for crate in src/bin/lorry src/bin/packager src/sys/tools/mdbg src/imager; do
        program=${crate##*/}
        mkdir -p "$producer/$crate/src"
        printf '[package]\nname="%s"\nversion="0.1.0"\nedition="2021"\n' "$program" > "$producer/$crate/Cargo.toml"
        if [[ $program == packager || $program == imager ]]; then
            printf '[dependencies]\nshared={path="%s"}\n' "$(realpath --relative-to="$producer/$crate" "$producer/$shared")" >> "$producer/$crate/Cargo.toml"
            echo 'fn main() { println!("{:?} {}", std::any::TypeId::of::<shared::Marker>(), shared::VALUE); }' > "$producer/$crate/src/main.rs"
        else
            echo 'const N: usize = env!("CARGO_MANIFEST_DIR").len(); fn main() { println!("{}", N); }' > "$producer/$crate/src/main.rs"
        fi
    done
    for crate in src/bin/lorry src/bin/packager src/sys src/imager; do
        cargo generate-lockfile -q --offline --manifest-path "$producer/$crate/Cargo.toml"
    done
    cp -a "$producer" "$repo"
    (
        source "$builder/build-toolchain.sh"
        WORK="$work/record-builder"
        MOTOR_SOURCE=$producer PROGRAM_BUILD="$WORK/objects" TOOLCHAIN_IMAGES="$WORK/images"
        TOOLCHAIN_PREFIX=$(rustc --print sysroot)
        HOST_LLVM_TOOLS="$TOOLCHAIN_PREFIX/lib/rustlib/x86_64-unknown-linux-gnu/bin"
        SYSROOT="$TOOLCHAIN_PREFIX/lib/rustlib/$TARGET/sysroot"
        mkdir -p "$WORK"
        cp -a "$work/expected-images" "$TOOLCHAIN_IMAGES"
        toolchain_build_motor_programs
        toolchain_package "$release" "$name" "$TOOLCHAIN_IMAGES" "" "$WORK/motor-inputs-v1"
    )
    local log="$work/record-test.log" out="$repo/build/toolchain/release/$pkg.tar.zst"
    build_recorded() {
        MOTORH="$release" MOTOR_TOOLCHAIN_SOURCE="${1:-$absent}" \
            make -s --no-print-directory -C "$repo" BUILD="$profile" toolchain-archive > "$log" 2>&1 ||
            { cat "$log" >&2; return 1; }
    }
    needs_checkout() {
        if build_recorded 2>/dev/null; then fail "accepted changed $1 without the checkout"; fi
        grep -Fq 'Repackaging requires' "$log" && grep -Fq "released-motor/$1" "$log" ||
            { cat "$log" >&2; fail "wrong diagnostic for $1"; }
    }
    build_recorded
    tar -xOf "$release/$pkg.tar.zst" "$pkg/images/motor/user/bin/dev/packager" | cmp - "$repo/build/bin/release/packager" ||
        fail 'packager changed across checkout paths'
    tar -xOf "$release/$pkg.tar.zst" "$pkg/images/motor/user/lib/imager/imager" | cmp - "$repo/build/bin/release/imager" ||
        fail 'imager changed across checkout paths'
    local record
    for program in packager imager; do
        record=$(grep "^$program " "$work/record-builder/motor-inputs-v1") &&
            grep -Fxq "$record" "$repo/build/bin/release/motor-inputs-v1" ||
            fail "missing or different $program input record across checkout paths"
    done
    cmp "$release/$pkg.tar.zst" "$out"
    touch -d @7 "$out"
    build_recorded
    [ "$(stat -c %Y "$out")" = 7 ] || fail 'rewrote the unchanged archive'
    echo changed > "$repo/$asset"
    needs_checkout user/bin/dev/packager
    grep -Fq 'released-motor/user/lib/imager/imager' "$log" || fail 'missed a shared imager input'
    cp "$producer/$asset" "$repo/$asset"
    echo changed >> "$repo/img_files/motor-toolchain/user/lib/www/index.html"
    build_recorded
    [ "$(stat -c %Y "$out")" = 7 ] || fail 'changing HTML docs replaced the archive'
    cp "$producer/img_files/motor-toolchain/user/lib/www/index.html" "$repo/img_files/motor-toolchain/user/lib/www/"
    echo changed >> "$repo/img_files/motor-toolchain/user/cfg/cargo/config.toml"
    needs_checkout user/cfg/cargo/config.toml
    cp "$producer/img_files/motor-toolchain/user/cfg/cargo/config.toml" "$repo/img_files/motor-toolchain/user/cfg/cargo/"
    build_recorded
    [ "$(stat -c %Y "$out")" = 7 ] || fail 'restoring inputs replaced the archive'
    profile=debug
    needs_checkout user/lib/imager/imager
    profile=release

    # Replacing a binary under the same release name invalidates its input proof.
    mkdir "$work/stale-record"
    tar -xf "$out" -C "$work/stale-record"
    printf 'different bytes' >> "$work/stale-record/$pkg/images/motor/user/bin/dev/lorry"
    tar -caf "$work/stale-record/$pkg.tar.zst" -C "$work/stale-record" "$pkg"
    (release="$work/stale-record"; needs_checkout user/bin/dev/lorry)
    echo 'const N: usize = env!("CARGO_MANIFEST_DIR").len(); fn main() { println!("updated Lorry {}", N); }' > "$repo/src/bin/lorry/src/main.rs"
    needs_checkout user/bin/dev/lorry
    build_recorded "$builder"
    tar -xOf "$out" "$pkg/motor-inputs-v1" > "$work/repacked-record"
    grep '^lorry ' "$repo/build/bin/release/motor-inputs-v1" | grep -Fxqf - "$work/repacked-record" ||
        fail 'updated archive lost the new Lorry record'
    tar -xOf "$out" "$pkg/images/motor/user/bin/dev/lorry" > "$work/updated-lorry"
    cmp "$work/updated-lorry" "$repo/build/bin/release/lorry"
    # Keep the previous archive and rebuild from scratch at a different path.
    touch -d @8 "$out"
    mv "$repo/build/obj" "$work/old-objects"
    mv "$repo" "$work/relocated-sources"
    repo="$work/relocated-sources"
    out="$repo/build/toolchain/release/$pkg.tar.zst"
    build_recorded
    if cmp -s "$work/updated-lorry" "$repo/build/bin/release/lorry"; then
        fail 'the relocated fixture did not exercise path-dependent binaries'
    fi
    [ "$(stat -c %Y "$out")" = 8 ] || fail 'rewrote the updated archive after relocation'
    # A freshly repackaged archive must also work as the only input.
    mv "${out%/*}" "$work/repacked-release"
    release="$work/repacked-release"
    build_recorded
    cmp "$release/$pkg.tar.zst" "$out"
)

check_toolchain_repackaging() (
# The selected compiler names the release. Matching files can be reused even
# when the packager checkout is absent.
local WORK="$1" name="$2" toolchain_source="$3"
local package="motor-toolchain-$name" repo="$WORK/repo"
local defaults="$repo/img_files/motor-toolchain" original="$WORK/output/$package.tar.zst"
local before
before="$(sha256sum "$original")"
fail() { echo "test-toolchain-repackaging: $*" >&2; exit 1; }
mkdir -p "$repo/src/build-scripts" "$repo/build/bin" "$WORK/compiler"
cp "$ROOT_DIR/src/build-scripts/"toolchain-{archive,check-paths,overlays,version}.sh "$repo/src/build-scripts/"
cp -a "$WORK/bin" "$repo/build/bin/release"
printf '#!/bin/sh\nif [ "$1" = --version ]; then echo "rustc 1.0 (abc123 2026-01-01) (%s)"; else exec "%s" "$@"; fi\n' \
    "$name" "$(rustc --print sysroot)/bin/rustc" > "$WORK/compiler/rustc"
chmod 755 "$WORK/compiler/rustc"
repackage() {
    PATH="$WORK/compiler:$PATH" MOTORH="${1:-$WORK/output}" \
        MOTOR_TOOLCHAIN_SOURCE="${2:-$toolchain_source}" \
        bash "$repo/src/build-scripts/toolchain-archive.sh" release
}
absent="$WORK/no toolchain checkout"
repacked="$(repackage "$WORK/output" "$absent")"
[ "$repacked" = "$repo/build/toolchain/release/$package.tar.zst" ] || fail 'missing local archive'
cmp "$original" "$repacked" || fail 'unchanged payloads did not reuse the release'
touch -d @1 "$repacked"
repackage > /dev/null
[ "$(stat -c %Y "$repacked")" = 1 ] || fail 'rewrote the unchanged release'
printf 'new host imager\n' >> "$repo/build/bin/release/imager"
printf 'new Lorry\n' >> "$repo/build/bin/release/lorry"
if repackage "$WORK/output" "$absent" > "$WORK/error" 2>&1; then
    fail 'updated changed payloads without the toolchain checkout'
fi
grep -Fq 'Repackaging requires' "$WORK/error" || fail 'missing checkout diagnostic'
cmp "$original" "$repacked" || fail 'a failed update replaced the last archive'
repacked="$(repackage)"
[ "$repacked" = "$repo/build/toolchain/release/$package.tar.zst" ] || fail 'repackaged archive is outside build/'
tar -xOf "$repacked" "$package/images/motor/user/bin/dev/lorry" > "$WORK/lorry"
cmp "$repo/build/bin/release/lorry" "$WORK/lorry" || fail 'repackaged archive has stale guest bytes'
tar -xOf "$repacked" "$package/images/motor/user/lib/imager/imager" > "$WORK/imager"
cmp "$repo/build/bin/release/imager" "$WORK/imager" || fail 'repackaged archive has a stale host imager'
for path in motor/user/bin/dev/gix jj/user/bin/dev/jj; do
    tar -xOf "$repacked" "$package/images/$path" |
        cmp - "$WORK/extracted/$package/images/$path" ||
        fail "repackaging replaced the release ${path##*/}"
done
tar -xOf "$repacked" "$package/images/rlc/user/bin/dev/rlc" |
    cmp - "$WORK/extracted/$package/images/rlc/user/bin/dev/rlc" ||
    fail 'repackaging changed a program of the release'
[ "$(sha256sum "$original")" = "$before" ] || fail 'repackaging changed the original release'
touch -d @2 "$repacked"
repackage "$WORK/output" "$absent" > /dev/null
[ "$(stat -c %Y "$repacked")" = 2 ] || fail 'rewrote the current local archive'
(cd "${repacked%/*}" && sha256sum -c "$package.tar.zst.sha256")

# This checkout builds none of the other programs: a release without one is refused.
mkdir "$WORK/older"
tar --exclude="$package/images/rlc" -caf "$WORK/older/$package.tar.zst" -C "$WORK/extracted" "$package"
if repackage "$WORK/older" > "$WORK/error" 2>&1; then
    fail 'repackaged a release that lacks rlc'
fi
grep -Fq 'missing overlay: rlc' "$WORK/error" || fail 'wrong incomplete-release diagnostic'
if repackage "$WORK/older" "$absent" > "$WORK/error" 2>&1; then
    fail 'reused a local archive from a different release with the same name'
fi
grep -Fq 'Repackaging requires' "$WORK/error" || fail 'missed changed release files'
cp "$WORK/bin/"{imager,lorry} "$repo/build/bin/release/"
repackage "$WORK/output" "$absent" > /dev/null
cmp "$original" "$repacked" || fail 'reverting local payloads did not restore the release'
printf 'updated docs\n' >> "$defaults/user/lib/www/index.html"
repackage "$WORK/output" "$absent" > /dev/null
cmp "$original" "$repacked" || fail 'changing HTML docs did not reuse the release'
chmod +x "$defaults/user/cfg/cargo/config.toml"
if repackage "$WORK/output" "$absent" > "$WORK/error" 2>&1; then
    fail 'missed a change to an archived executable bit'
fi
grep -Fq 'Repackaging requires' "$WORK/error" || fail 'missed changed executable bits'
grep -Fq 'config.toml' "$WORK/error" || fail 'failed to identify the changed file'
chmod -x "$defaults/user/cfg/cargo/config.toml"
# Older local archives can have the same files with different compression.
zstd -dc < "$original" | zstd -q -1 --no-check -c > "$WORK/previous.tar.zst"
mv "$WORK/previous.tar.zst" "$repacked"
touch -d @3 "$repacked"
repackage "$WORK/output" "$absent" > /dev/null
[ "$(stat -c %Y "$repacked")" = 3 ] || fail 'rewrote an equivalent local archive'
)

host_toolchain_bootstrap() (
# Offline checks of how the release builder takes Motor OS sources, and of this
# checkout's diagnostic for a missing host toolchain.
set -euo pipefail
ROOT="$ROOT_DIR"
toolchain_source="${MOTOR_TOOLCHAIN_SOURCE:-$ROOT/../motor-os-toolchain}"
source "$toolchain_source/build-toolchain.sh"
temporary="$(mktemp -d)"
trap 'rm -rf "$temporary"' EXIT
fail() { echo "test-toolchain-bootstrap: $*" >&2; exit 1; }
log() { :; }
WORK="$temporary/build"
MOTOR_SOURCE="$WORK/motor-os"
seed="$temporary/local Motor OS"
mkdir -p "$seed/src/bin/lorry" "$WORK"
# Debug information and __FILE__ from a dependency header must be portable.
(
    clang="$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/clang"
    for dir in one 'second build'; do
        WORK="$temporary/$dir"
        CARGO_HOME="$WORK/cache"
        mkdir -p "$CARGO_HOME"
        printf 'static const char header[] = __FILE__;\n' > "$CARGO_HOME/dep.h"
        printf '#include <dep.h>\nconst char *names[] = {header, __FILE__};\n' > "$WORK/probe.c"
        toolchain_write_clang_driver "$WORK/clang" "$clang"
        (cd "$WORK" && ./clang -g -I "$CARGO_HOME" -c "$WORK/probe.c" -o probe.o)
        toolchain_check_host_paths "$WORK/probe.o" "$temporary"
    done
    cmp "$temporary/one/probe.o" "$temporary/second build/probe.o"
)
git init -q -b main "$seed"
printf 'target\n' > "$seed/.gitignore"
printf '[package]\nname = "lorry"\n' > "$seed/src/bin/lorry/Cargo.toml"
git -C "$seed" add .gitignore src
git -C "$seed" -c user.name=Test -c user.email=test@example.com commit -qm fixture
MOTOR_OS_REPOSITORY="$seed"
MOTOR_OS_BRANCH=main
parse_options
fetch_motor_source
[ "$(git -C "$MOTOR_SOURCE" rev-parse HEAD)" = "$(git -C "$seed" rev-parse HEAD)" ] ||
    fail 'default build did not clone the selected branch'
if (parse_options --motor-os "$MOTOR_SOURCE") > "$temporary/error" 2>&1; then
    fail 'accepted a local checkout that the build would delete'
fi
grep -q 'outside the disposable build directory' "$temporary/error" || fail 'wrong checkout diagnostic'
if (parse_options --motor-os) > "$temporary/error" 2>&1; then
    fail 'accepted --motor-os without a path'
fi

# A build installs its result only when asked to, and one that could not
# says so before it fetches anything.
[ "$INSTALL" = false ] || fail 'a build installs its result without --install'
mkdir "$temporary/tools"
for tool in tar grep zstd; do
    ln -s "$(type -P "$tool")" "$temporary/tools/$tool"
done
if (
    fetch_sources() { echo 'fetched the sources'; }
    export CARGO_HOME="$temporary/no cargo" PATH="$temporary/tools"
    main --install
) > "$temporary/error" 2>&1; then
    fail 'started a build that could not install its result'
fi
grep -q -- '--install needs rustup' "$temporary/error" && ! grep -q 'fetched the sources' "$temporary/error" ||
    fail 'a build without rustup did not refuse --install before fetching'

# A local checkout is copied with its uncommitted work and without ignored
# build outputs. The builder only reads it.
printf 'edited\n' >> "$seed/src/bin/lorry/Cargo.toml"
printf 'new source\n' > "$seed/src/untracked"
mkdir "$seed/target"
printf 'build output\n' > "$seed/target/artifact"
checkout_files() { (cd "$seed" && find . -type f -not -path './.git/*' -exec sha256sum {} + | sort); }
before="$(checkout_files)"
rm -rf "$MOTOR_SOURCE"
parse_options --motor-os "$seed" --dev
toolchain_fetch_branch() { fail 'local checkout unexpectedly fetched sources'; }
fetch_motor_source
[ "$MOTOR_CHECKOUT" = "$seed" ] && [ "$DEV" = true ] || fail 'local checkout option was lost'
cmp "$seed/src/bin/lorry/Cargo.toml" "$MOTOR_SOURCE/src/bin/lorry/Cargo.toml" &&
    cmp "$seed/src/untracked" "$MOTOR_SOURCE/src/untracked" || fail 'uncommitted work was not copied'
[ ! -e "$MOTOR_SOURCE/target" ] && [ ! -e "$MOTOR_SOURCE/.git" ] ||
    fail 'copied build outputs or Git metadata'
[ "$(checkout_files)" = "$before" ] || fail 'the local checkout was changed'

# Javy's source manifest needs the snapshot's commit and its edited files.
printf '#!/bin/sh\nexit 0\n' > "$seed/motor-build.sh"
chmod 755 "$seed/motor-build.sh"
parse_options --javy "$seed"
PROGRAM_SOURCES="$WORK/programs"
mkdir -p "$PROGRAM_SOURCES"
toolchain_fetch_javy
cmp "$seed/motor-build.sh" "$PROGRAM_SOURCES/javy/motor-build.sh"
cmp "$seed/src/untracked" "$PROGRAM_SOURCES/javy/src/untracked"
[ "$(git -C "$seed" rev-parse HEAD)" = "$(git -C "$PROGRAM_SOURCES/javy" rev-parse HEAD)" ]
[ ! -e "$PROGRAM_SOURCES/javy/target" ]

# The release builder holds the recipes of the development programs itself.
if grep -rnE 'build-motor-os|build-scripts|make -C' "$toolchain_source/build-toolchain.sh" \
    "$toolchain_source/lib"; then
    fail "the release builder refers to this repository's build scripts"
fi

# rust-toolchain.toml selects the compiler this checkout builds with; a missing
# one is reported with how to install or link it.
(
    source "$ROOT/src/build-motor-os.sh"
    if (
        export RUSTUP_HOME="$temporary/empty-rustup"
        motor_select_toolchain "$MOTOR" "$MOTORH"
    ) > "$temporary/error" 2>&1; then
        fail 'accepted an uninstalled host toolchain'
    fi
    grep -Fq "'$TOOLCHAIN'" "$temporary/error" && grep -Fq 'x86_64-linux/install.sh' "$temporary/error" &&
        grep -Fq "rustup toolchain link $TOOLCHAIN" "$temporary/error" ||
        fail 'missing host toolchain diagnostic did not say how to install or link one'
    if (main --toolchain-overlays "$temporary" "$temporary/overlays") > "$temporary/error" 2>&1; then
        fail 'accepted the retired toolchain overlay mode'
    fi
    # The build takes every external program from the native toolchain: it
    # fetches no sources and has no recipe for one.
    for recipe in update_external_source select_external_sources build_ripgrep build_tar build_test_inputs; do
        ! declare -F "$recipe" > /dev/null || fail "the build script still has $recipe"
    done
)
# Builds and the core gate never use external-sources/; only the full gate
# fetches into it, and make clean removes it.
if grep -n 'external-sources' "$ROOT/Makefile" "$ROOT/src/build-motor-os.sh" "$ROOT/src/tests/core-test.sh" \
    "$ROOT/src/build-scripts/"{build-base,make-driver,toolchain-archive,toolchain-overlays,toolchain-version}.sh; then
    fail 'a build script or the core gate refers to external-sources/'
fi
grep -q 'rm -rf external-sources' "$ROOT/src/build-scripts/clean.sh" ||
    fail 'make clean does not remove external-sources/'
echo 'test-toolchain-bootstrap PASS'

)

host_net_contract() (
set -euo pipefail


# Networking remains async-first; blocking policy belongs to the VDSO.
if matches=$(grep -RnE --include='*.rs' \
    'SysCpu::spawn|block_on_sync|SyncWaiter|thread::sleep|sched_yield' \
    "$ROOT_DIR/src/sys/lib/moto-sdk/src/io/net" | \
    grep -vE '^[^:]+:[0-9]+:[[:space:]]*//'); then
  echo "moto-sdk networking contains blocking operations:" >&2
  echo "$matches" >&2
  exit 1
fi

feature_graph() {
  cargo tree --manifest-path "$1" --target "$2" --locked --offline -p "$3" \
    -e normal,build --prefix none --format '{p} features=[{f}]'
}

no_test_support() {
  local graph matches
  graph=$(feature_graph "$@")
  if matches=$(printf '%s\n' "$graph" | \
      grep -E 'features=\[([^]]*,)?test-support(,|\])'); then
    echo "$3 enables test-support in production:" >&2
    echo "$matches" >&2
    exit 1
  fi
}

# Each production package builds independently, just as in the Makefile.
# Including systest here would unify its test features into the services.
MOTOR=x86_64-unknown-motor
for package in rt sys-io sys-init sys-tty strobe dns-resolver sysbox wg; do
  no_test_support "$ROOT_DIR/src/sys/Cargo.toml" "$MOTOR" "$package"
done
# Programs outside src/sys take the same SDK.
HOST="$(rustc -vV | sed -n 's/^host: //p')"
no_test_support "$ROOT_DIR/src/bin/russhd/Cargo.toml" "$MOTOR" russhd
no_test_support "$ROOT_DIR/src/bin/rmux/Cargo.toml" "$MOTOR" rmux
no_test_support "$ROOT_DIR/src/imager/Cargo.toml" "$HOST" imager

# rt.vdso builds with core and alloc only, so nothing may turn on the SDK's std.
if feature_graph "$ROOT_DIR/src/sys/Cargo.toml" "$MOTOR" rt | \
    grep -E '^moto-sdk .*features=\[([^]]*,)?std(,|\])' >&2; then
  echo "rt.vdso enables moto-sdk's std" >&2
  exit 1
fi
# The SDK's Unix slice takes no Motor OS crates.
if feature_graph "$ROOT_DIR/src/imager/Cargo.toml" "$HOST" imager | \
    grep -E '^moto-(rt|sys) ' >&2; then
  echo "the imager's SDK pulls in Motor OS crates on $HOST" >&2
  exit 1
fi

graph=$(feature_graph "$ROOT_DIR/src/sys/Cargo.toml" "$MOTOR" systest)
printf '%s\n' "$graph" | \
  grep -E '^moto-sdk .*features=\[([^]]*,)?test-support(,|\])' >/dev/null
echo "network async and production feature contracts PASS"

)

host_wasmtime_fetch() (
# Exercise the producer's fetch with an empty cache and a file-only registry.
set -euo pipefail
. "$ROOT_DIR/src/build-scripts/external-test-inputs.sh"
temporary="$(mktemp -d)"
trap 'rm -rf "$temporary"' EXIT
fail() { echo "test-wasmtime-fetch: $*" >&2; exit 1; }
export RUSTUP_TOOLCHAIN="$TOOLCHAIN"
export CARGO_HOME="$temporary/cargo-home"
export CARGO_TARGET_DIR="$temporary/target"
EXTERNAL_SOURCES="$temporary/external-sources"
SYSROOT="$temporary/sysroot"
ASSEMBLY_ROOT="$temporary/assembly"
ASSEMBLY_BUILD_ROOT="$temporary/build"
WASMTIME_TESTS="$temporary/tests"
registry="$temporary/registry"
runtime="$EXTERNAL_SOURCES/wasmtime"
mkdir -p "$registry/fe/tc" "$temporary/downloads" "$CARGO_HOME" \
	"$runtime/src" "$runtime/motor-tests/src" "$EXTERNAL_SOURCES/bridge/src"
for version in 1.0.0 2.0.0; do
	mkdir -p "$temporary/fetch-leaf-$version/src"
	cat > "$temporary/fetch-leaf-$version/Cargo.toml" <<EOF
[package]
name = "fetch-leaf"
version = "$version"
edition = "2024"
EOF
	: > "$temporary/fetch-leaf-$version/src/lib.rs"
	tar -czf "$temporary/downloads/fetch-leaf-$version.crate" -C "$temporary" "fetch-leaf-$version"
	checksum="$(sha256sum "$temporary/downloads/fetch-leaf-$version.crate" | cut -d' ' -f1)"
	printf '{"name":"fetch-leaf","vers":"%s","deps":[],"cksum":"%s","features":{},"yanked":false}\n' \
		"$version" "$checksum" >> "$registry/fe/tc/fetch-leaf"
done
printf '{"dl":"file://%s/downloads/{crate}-{version}.crate"}\n' "$temporary" > "$registry/config.json"
git -C "$registry" init -q
git -C "$registry" add .
git -C "$registry" -c user.name=Test -c user.email=test@example.com commit -qm fixture
cat > "$CARGO_HOME/config.toml" <<EOF
[source.crates-io]
replace-with = "fixture"
[source.fixture]
registry = "file://$registry"
EOF
cat > "$runtime/Cargo.toml" <<'EOF'
[package]
name = "fetch-runtime"
version = "1.0.0"
edition = "2024"
[workspace]
[target.'cfg(target_os = "motor")'.dependencies]
fetch-bridge = { path = "../bridge" }
EOF
cat > "$EXTERNAL_SOURCES/bridge/Cargo.toml" <<'EOF'
[package]
name = "fetch-bridge"
version = "1.0.0"
edition = "2024"
[workspace]
[target.'cfg(not(target_os = "motor"))'.dependencies]
fetch-leaf = "=1.0.0"
EOF
: > "$runtime/src/lib.rs"
: > "$EXTERNAL_SOURCES/bridge/src/lib.rs"
# An independent lockfile can select a version absent from the main workspace.
cat > "$runtime/motor-tests/Cargo.toml" <<'EOF'
[package]
name = "fetch-policy-tests"
version = "1.0.0"
edition = "2024"
[workspace]
[dependencies]
fetch-leaf = "=2.0.0"
EOF
: > "$runtime/motor-tests/src/lib.rs"
cat > "$EXTERNAL_SOURCES/wasmtime/motor-build.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[ "$CARGO_NET_OFFLINE" = true ]
manifest=Cargo.toml
[ "$1" != tests ] || manifest=motor-tests/Cargo.toml
cargo build --locked --manifest-path "$manifest" --target x86_64-unknown-motor --lib
EOF
chmod +x "$EXTERNAL_SOURCES/wasmtime/motor-build.sh"
(
	cd "$runtime"
	cargo generate-lockfile
	cp Cargo.lock "$temporary/original.lock"
	cargo generate-lockfile --manifest-path motor-tests/Cargo.toml
	cp motor-tests/Cargo.lock "$temporary/original-tests.lock"
)
# The registry leaf is still uncached. Separate target walks miss this host
# dependency below the Motor-only bridge; the producer must fetch it first.
# Run the real producer fetch and offline builds: the host compiler builds the
# root workspace and the policy tests their own.
sha256sum() { :; }
log() { :; }
build_wasmtime_fixtures() {
	(cd "$runtime" && CARGO_NET_OFFLINE=true ./motor-build.sh all &&
		CARGO_NET_OFFLINE=true ./motor-build.sh tests)
}
build_wasmtime_tests
cmp "$runtime/Cargo.lock" "$temporary/original.lock" || fail "the producer changed the lockfile"
cmp "$runtime/motor-tests/Cargo.lock" "$temporary/original-tests.lock" ||
	fail "the producer changed the test lockfile"
echo "test-wasmtime-fetch PASS"

)

host_vm_image_format() (
unset MOTO_IMAGE MOTO_SMP MOTO_MEMORY_MIB

set -euo pipefail

SCRIPT_DIR="$ROOT_DIR/src/tests"
VM_DIR="$ROOT_DIR/src/vm_scripts"
TEST_ROOT="$(mktemp -d /tmp/motor-image-format-test-XXXXXX)"
FAKE_BIN="$TEST_ROOT/bin"
ARG_LOG="$TEST_ROOT/args"
ERROR_LOG="$TEST_ROOT/error"

cleanup() {
  rm -rf "$TEST_ROOT"
}
trap cleanup EXIT

fail() {
  echo "test-vm-image-format: $*" >&2
  exit 1
}

assert_arg() {
  local expected="$1"
  grep -Fxq -- "$expected" "$ARG_LOG" ||
    fail "missing VMM argument '$expected'"
}

assert_no_arg() {
  local unexpected="$1"
  if grep -Fxq -- "$unexpected" "$ARG_LOG"; then
    fail "unexpected VMM argument '$unexpected'"
  fi
}

mkdir -p "$FAKE_BIN"
cat > "$FAKE_BIN/fake-vmm" <<'EOF'
#!/bin/sh
: "${MOTOR_VM_ARG_LOG:?}"
if [ -n "${MOTOR_VM_EXPECT_LOCK:-}" ]; then
  exec 7> "$MOTOR_VM_EXPECT_LOCK"
  if flock -n 7; then
    echo "fake-vmm: runner lock was not held across exec" >&2
    exit 1
  fi
fi
printf '%s\n' "$@" > "$MOTOR_VM_ARG_LOG"
EOF
chmod +x "$FAKE_BIN/fake-vmm"
ln -s fake-vmm "$FAKE_BIN/qemu-system-x86_64"
ln -s fake-vmm "$FAKE_BIN/cloud-hypervisor-static"
ln -s fake-vmm "$FAKE_BIN/firecracker"

 # The raw standard image is opt-in. Exercise the inner make graph directly so
# this remains independent of the top-level logging wrapper.
make -n -C "$ROOT_DIR" MAKELEVEL=1 > "$TEST_ROOT/make-default"
for target in all images; do
  make -n -C "$ROOT_DIR" MAKELEVEL=1 "$target" > "$TEST_ROOT/make-$target"
done
for graph in default all images; do
  if grep -Fq -- '--raw-output' "$TEST_ROOT/make-$graph"; then
    fail "$graph make graph unexpectedly builds the raw standard image"
  fi
done
make -n -C "$ROOT_DIR" MAKELEVEL=1 raw.img > "$TEST_ROOT/make-raw"
grep -Fq -- 'motor-os.yaml --raw-output motor-os.img' "$TEST_ROOT/make-raw" ||
  fail "raw.img make graph does not request the raw standard image"

run_qemu() {
  PATH="$FAKE_BIN:$PATH" MOTOR_VM_ARG_LOG="$ARG_LOG" \
    MOTO_QEMU_LOCK="$TEST_ROOT/qemu.lock" "$VM_DIR/run-qemu.sh" "$@" \
    >/dev/null 2>&1
}

run_chv() {
  PATH="$FAKE_BIN:$PATH" MOTOR_VM_ARG_LOG="$ARG_LOG" \
    MOTO_QEMU_LOCK="$TEST_ROOT/qemu.lock" \
    MOTOR_VM_EXPECT_LOCK="$TEST_ROOT/qemu.lock" \
    MOTO_CHV_RUNTIME_DIR="$TEST_ROOT/chv" "$VM_DIR/run-chv.sh" "$@" \
    >/dev/null 2>&1
}

run_fc() {
  PATH="$FAKE_BIN:$PATH" MOTOR_VM_ARG_LOG="$ARG_LOG" \
    MOTO_QEMU_LOCK="${MOTO_QEMU_LOCK:-$TEST_ROOT/qemu.lock}" \
    MOTOR_VM_EXPECT_LOCK="${MOTO_QEMU_LOCK:-$TEST_ROOT/qemu.lock}" \
    MOTO_FC_RUNTIME_DIR="$TEST_ROOT/fc" "$VM_DIR/run-fc.sh" "$@"
}

MOTO_SHARED_MEM='' run_qemu
assert_arg "file=$VM_DIR/motor-os.qcow2,if=none,id=drive0,format=qcow2"
assert_no_arg "memory-backend-memfd,id=mem0,size=1024M,share=on"
assert_no_arg "memory-backend=mem0"

MOTO_MEMORY_MIB=1024 MOTO_HUGEPAGES=0 MOTO_SHARED_MEM=1 run_qemu
assert_arg "-object"
assert_arg "memory-backend-memfd,id=mem0,size=1024M,share=on"
assert_arg "-machine"
assert_arg "memory-backend=mem0"
assert_no_arg "-mem-path"

MOTO_IMAGE=motor-os-base.img run_qemu
assert_arg "file=$VM_DIR/motor-os-base.img,if=none,id=drive0,format=raw"

if MOTO_IMAGE=motor-os.bad run_qemu 2> "$ERROR_LOG"; then
  fail "QEMU accepted an unsupported image suffix"
fi

run_chv
assert_arg "path=$VM_DIR/motor-os.qcow2,image_type=qcow2"

MOTO_IMAGE=motor-os-base.img run_chv
assert_arg "path=$VM_DIR/motor-os-base.img,image_type=raw"


MOTO_FC_VSOCK_UDS='' run_fc >/dev/null 2>&1
grep -Fq '"path_on_host": "'"$VM_DIR"'/motor-os-base.img"' \
  "$TEST_ROOT/fc/fc-config.json" || fail "Firecracker did not select the raw base image"
if grep -Fq '"vsock"' "$TEST_ROOT/fc/fc-config.json"; then
  fail "Firecracker enabled vsock without MOTO_FC_VSOCK_UDS"
fi

MOTO_IMAGE=motor-os.img MOTO_FC_VSOCK_UDS='' run_fc >/dev/null 2>&1
grep -Fq '"path_on_host": "'"$VM_DIR"'/motor-os.img"' \
  "$TEST_ROOT/fc/fc-config.json" || fail "Firecracker did not select the raw standard image"

MOTO_FC_VSOCK_UDS="$TEST_ROOT/fc/vsock" run_fc >/dev/null 2>&1
grep -Fq '"guest_cid": 3' "$TEST_ROOT/fc/fc-config.json" ||
  fail "Firecracker vsock config lacks guest CID 3"
grep -Fq '"uds_path": "'"$TEST_ROOT"'/fc/vsock"' \
  "$TEST_ROOT/fc/fc-config.json" || fail "Firecracker vsock config lacks its UDS path"

rm -f "$ARG_LOG"
if MOTO_FC_VSOCK_UDS=relative/path run_fc 2> "$ERROR_LOG"; then
  fail "Firecracker accepted a relative vsock UDS path"
fi
grep -Fq "MOTO_FC_VSOCK_UDS must be an absolute path" "$ERROR_LOG" ||
  fail "Firecracker did not explain its invalid vsock UDS path"
[ ! -e "$ARG_LOG" ] || fail "Firecracker launched with an invalid vsock UDS path"

rm -f "$ARG_LOG"
if MOTO_FC_VSOCK_UDS="$TEST_ROOT/fc/vsock bad" run_fc 2> "$ERROR_LOG"; then
  fail "Firecracker accepted an unsafe vsock UDS path"
fi
grep -Fq "invalid MOTO_FC_VSOCK_UDS" "$ERROR_LOG" ||
  fail "Firecracker did not explain its unsafe vsock UDS path"
[ ! -e "$ARG_LOG" ] || fail "Firecracker launched with an unsafe vsock UDS path"

exec 8> "$TEST_ROOT/common-vm.lock"
flock -n 8
rm -f "$ARG_LOG"
if MOTO_QEMU_LOCK="$TEST_ROOT/common-vm.lock" run_fc 2> "$ERROR_LOG"; then
  fail "Firecracker ignored the common Motor OS VM lock"
fi
grep -Fq "another Motor OS VM owns $TEST_ROOT/common-vm.lock" "$ERROR_LOG" ||
  fail "Firecracker did not explain the common VM lock conflict"
[ ! -e "$ARG_LOG" ] || fail "Firecracker launched while the common VM lock was held"
exec 8>&-

if MOTO_IMAGE=motor-os.qcow2 run_fc > /dev/null 2> "$ERROR_LOG"; then
  fail "Firecracker accepted a qcow2 image"
fi
grep -Fq "Firecracker requires a raw image" "$ERROR_LOG" ||
  fail "Firecracker did not explain its raw-image requirement"


# Exercise all public launchers with fake VMMs, isolated from host resources.
(
  export PATH="$FAKE_BIN:$PATH" MOTOR_VM_ARG_LOG="$ARG_LOG"
  export MOTO_QEMU_LOCK="$TEST_ROOT/options.lock" MOTO_HUGEPAGES=0
  export MOTO_CHV_RUNTIME_DIR="$TEST_ROOT/chv" MOTO_FC_RUNTIME_DIR="$TEST_ROOT/fc"
  unset MOTO_IMAGE MOTO_CPU_AFFINITY MOTO_SHARED_MEM MOTO_FC_VSOCK_UDS

  run_options() {
    "$VM_DIR/run-$runner.sh" "$@" > /dev/null 2> "$ERROR_LOG"
  }

  assert_resources() {
    local cpus="$1" memory="$2"
    case "$runner" in
      fc)
        grep -Fxq "    \"vcpu_count\": $cpus," "$TEST_ROOT/fc/fc-config.json" ||
          fail "wrong Firecracker CPU count"
        grep -Fxq "    \"mem_size_mib\": $memory" "$TEST_ROOT/fc/fc-config.json" ||
          fail "wrong Firecracker memory size"
        ;;
      chv) assert_arg "boot=$cpus"; assert_arg "size=${memory}M" ;;
      *) assert_arg "-smp"; assert_arg "$cpus"; assert_arg "${memory}M" ;;
    esac
  }

  for runner in qemu qemu-echr chv fc; do
    unset MOTO_SMP MOTO_MEMORY_MIB
    run_options
    case "$runner" in
      fc) assert_resources 2 64 ;;
      *) assert_resources 4 1024 ;;
    esac
    export MOTO_SMP=6 MOTO_MEMORY_MIB=768
    run_options
    assert_resources 6 768
    run_options --cpus 3 --memory 512M
    assert_resources 3 512
    run_options --memory=2G --cpus=5 -- 'argument with spaces' --cpus=passthrough
    assert_resources 5 2048
    assert_arg 'argument with spaces'
    assert_arg --cpus=passthrough
    assert_no_arg --cpus=5
    assert_no_arg --memory=2G
    if [ "$runner" = qemu-echr ]; then
      assert_arg -echr
      assert_arg 0x14
    fi

    for option in --cpus --memory; do
      for value in '' 0 -1 1.5 01 invalid; do
        rm -f "$ARG_LOG"
        if run_options "$option=$value"; then
          fail "$runner accepted $option=$value"
        fi
        [ ! -e "$ARG_LOG" ] || fail "$runner launched with invalid options"
      done
      if run_options "$option"; then
        fail "$runner accepted a missing $option value"
      fi
    done
    for value in 512 0M 01G 1m 1g 1MB 1.5G 9000000000G 99999999999999999999M; do
      if run_options --memory "$value"; then
        fail "$runner accepted --memory $value"
      fi
    done
    rm -f "$ARG_LOG"
    run_options --help
    [ ! -e "$ARG_LOG" ] || fail "$runner launched for --help"
  done

  runner=chv
  run_options --cpus 3 --memory 1G
  assert_arg boot=3
  assert_arg size=1024M
  run_options -- --cpus boot=7 --memory size=3G
  assert_arg boot=7
  assert_arg size=3G

  runner=qemu
  MOTO_SHARED_MEM=1 run_options --memory 2G -monitor 'unix:monitor path,server'
  assert_arg 'memory-backend-memfd,id=mem0,size=2048M,share=on'
  assert_arg -monitor
  assert_arg 'unix:monitor path,server'

  for runner in qemu qemu-echr chv fc; do
    run_options
    case "$runner" in
      chv) assert_arg --net; assert_no_arg --cmdline ;;
      fc)
        grep -Fq '"host_dev_name": "moto-tap"' "$TEST_ROOT/fc/fc-config.json" ||
          fail 'Firecracker lost its default network device'
        default_boot_args="$(sed -n 's/.*"boot_args": "\(.*\)"/\1/p' "$TEST_ROOT/fc/fc-config.json")"
        ;;
      *) assert_arg -netdev ;;
    esac
    run_options --no-network
    assert_no_arg --no-network
    case "$runner" in
      chv) assert_no_arg --net ;;
      fc)
        if grep -Fq '"iface_id"' "$TEST_ROOT/fc/fc-config.json"; then
          fail 'Firecracker still has a network device'
        fi
        ;;
      *)
        assert_no_arg -netdev
        assert_no_arg virtio-net-pci,disable-legacy=on,mac=a4:a1:c2:00:00:01,netdev=nic0
        assert_arg -nic
        assert_arg none
        ;;
    esac
    case "$runner" in
      qemu*)
        rm -f "$ARG_LOG"
        if run_options --system-tty; then fail "$runner accepted --system-tty"; fi
        grep -Fq 'disk boot has no kernel command line' "$ERROR_LOG" ||
          fail "$runner did not explain --system-tty refusal"
        [ ! -e "$ARG_LOG" ] || fail "$runner launched with --system-tty"
        ;;
      *)
        run_options --system-tty --no-network
        assert_no_arg --system-tty
        assert_no_arg --no-network
        if [ "$runner" = chv ]; then
          assert_arg --cmdline
          assert_arg system-tty
          assert_no_arg --net
          for cmdline in '' 'console=ttyS0 test="two words" system-tty=0'; do
            run_options --system-tty -- --cmdline "$cmdline" --serial null
            assert_arg "${cmdline:+$cmdline }system-tty"
            assert_arg --serial
            assert_arg null
            run_options --system-tty -- "--cmdline=$cmdline"
            assert_arg "${cmdline:+$cmdline }system-tty"
          done
          run_options -- --cmdline 'no-system-tty system-tty-extra'
          assert_arg 'no-system-tty system-tty-extra'
          assert_no_arg system-tty
          if run_options --system-tty -- --cmdline; then fail 'missing command line accepted'; fi
        else
          grep -Fq "\"boot_args\": \"$default_boot_args system-tty\"" "$TEST_ROOT/fc/fc-config.json" ||
            fail 'Firecracker did not preserve its boot arguments with system-tty'
          if grep -Fq '"iface_id"' "$TEST_ROOT/fc/fc-config.json"; then
            fail 'Firecracker system-tty boot still has a network device'
          fi
        fi
        ;;
    esac
  done
)

for runner in qemu chv fc; do
  "run_$runner" --root-read-only --extra-disk first.img --extra-disk-ro second.raw >/dev/null 2>&1
  case "$runner" in
    qemu)
      assert_arg "file=$VM_DIR/motor-os.qcow2,if=none,id=drive0,format=qcow2,readonly=on"
      assert_arg "file=$VM_DIR/first.img,if=none,id=drive1,format=raw,readonly=off"
      assert_arg "file=$VM_DIR/second.raw,if=none,id=drive2,format=raw,readonly=on"
      ;;
    chv)
      assert_arg "path=$VM_DIR/motor-os.qcow2,image_type=qcow2,readonly=on"
      assert_arg "path=$VM_DIR/first.img,image_type=raw,readonly=off"
      assert_arg "path=$VM_DIR/second.raw,image_type=raw,readonly=on"
      ;;
    fc)
      grep -Fq '"is_read_only": true' "$TEST_ROOT/fc/fc-config.json" || fail 'root read-only flag missing'
      grep -Fq '"drive_id":"disk1","path_on_host":"'"$VM_DIR"'/first.img","is_root_device":false,"is_read_only":false' \
        "$TEST_ROOT/fc/fc-config.json" || fail 'first extra disk missing'
      grep -Fq '"drive_id":"disk2","path_on_host":"'"$VM_DIR"'/second.raw","is_root_device":false,"is_read_only":true' \
        "$TEST_ROOT/fc/fc-config.json" || fail 'read-only extra disk missing'
      ;;
  esac
  for bad in '' '../outside.img' 'data space.img' 'data,bad.img' 'data:bad.img' 'data.bad'; do
    rm -f "$ARG_LOG"
    if "run_$runner" --extra-disk "$bad" > "$ERROR_LOG" 2>&1; then
      fail "$runner accepted invalid extra disk '$bad'"
    fi
    [ ! -e "$ARG_LOG" ] || fail "$runner launched with an invalid extra disk"
  done
  if "run_$runner" --extra-disk > "$ERROR_LOG" 2>&1; then fail "$runner accepted a missing extra disk"; fi
done
run_qemu --extra-disk data.qcow2
assert_arg "file=$VM_DIR/data.qcow2,if=none,id=drive1,format=qcow2,readonly=off"
run_chv --extra-disk data.qcow2
assert_arg "path=$VM_DIR/data.qcow2,image_type=qcow2,readonly=off"
if run_fc --extra-disk data.qcow2 > "$ERROR_LOG" 2>&1; then fail 'Firecracker accepted qcow2 extra disk'; fi
PATH="$FAKE_BIN:$PATH" MOTOR_VM_ARG_LOG="$ARG_LOG" MOTO_QEMU_LOCK="$TEST_ROOT/qemu.lock" \
  "$VM_DIR/run-qemu-echr.sh" --root-read-only --extra-disk first.img >/dev/null 2>&1
assert_arg "file=$VM_DIR/first.img,if=none,id=drive1,format=raw,readonly=off"
assert_arg -echr

echo "test-vm-image-format: PASS"

)

host_vm_console_filter() (

set -euo pipefail

WD="$ROOT_DIR/src/tests"

input=$'before\033[6nafter\033[18tmode\033[?2048$penable\033[?2048hdisable\033[?2048lend\0337\033[9999;9999H\0338'
expected=$'beforeaftermodeenabledisableend\0337\033[9999;9999H\0338'
actual="$(printf '%s' "$input" | filter_vm_console)"

if [ "$actual" != "$expected" ]; then
  echo "test-vm-console-filter: unexpected filtered output" >&2
  printf 'expected: %q\nactual:   %q\n' "$expected" "$actual" >&2
  exit 1
fi

echo "test-vm-console-filter PASS"

)

host_vm_vsock_backend() (
# Hermetic checks of the vsock backend lookup and its one-time install: fake
# backends and a stub cargo stand in for the network install.

set -euo pipefail

WD="$ROOT_DIR/src/tests"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/test-vm-vsock-backend.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

fail() {
  echo "test-vm-vsock-backend: $*" >&2
  [ ! -s "$TMP/stderr" ] || cat "$TMP/stderr" >&2
  exit 1
}

# Create DIR/vhost-device-vsock, a fake backend that reports VERSION. The stub
# cargo calls this under a PATH that holds nothing else, hence `command -p`.
fake_backend() {
  command -p mkdir -p "$1"
  printf '#!/bin/sh\necho "vhost-device-vsock %s"\n' "$2" > "$1/vhost-device-vsock"
  command -p chmod +x "$1/vhost-device-vsock"
}
fake_backend "$TMP/pinned" "$VSOCK_BACKEND_VERSION"
fake_backend "$TMP/explicit" "$VSOCK_BACKEND_VERSION"
fake_backend "$TMP/stale" 0.2.0
mkdir "$TMP/empty"

# Look up with only SEARCH_PATH and EXPLICIT visible, so that a backend really
# installed on this host cannot affect the result. Prints the selected backend.
lookup() (
  PATH="$1"
  VHOST_DEVICE_VSOCK="$2"
  resolve_vsock_backend 2> "$TMP/stderr" && printf '%s\n' "$VHOST_DEVICE_VSOCK"
)

# A rejected lookup must name the remedy.
expect_hint() {
  grep -Fq -- "${VSOCK_BACKEND_INSTALL[*]}" "$TMP/stderr" ||
    fail "$1: the diagnostic does not give the install command"
}

[ "$(lookup "$TMP/pinned" "")" = "$TMP/pinned/vhost-device-vsock" ] ||
  fail "the pinned backend on PATH was not selected"
[ "$(lookup "$TMP/pinned" "$TMP/explicit/vhost-device-vsock")" = "$TMP/explicit/vhost-device-vsock" ] ||
  fail "an explicit VHOST_DEVICE_VSOCK did not take precedence over PATH"

if lookup "$TMP/empty" "" >/dev/null; then
  fail "a missing backend was accepted"
fi
grep -Fq 'is not installed' "$TMP/stderr" || fail "a missing backend was not reported as such"
expect_hint "missing backend"

if lookup "$TMP/stale" "" >/dev/null; then
  fail "a backend of another version was accepted"
fi
grep -Fq "expected vhost-device-vsock $VSOCK_BACKEND_VERSION, got 'vhost-device-vsock 0.2.0'" \
  "$TMP/stderr" || fail "a version mismatch was not reported as such"
expect_hint "version mismatch"

# A broken explicit choice is an error; it must not silently fall back to PATH.
if lookup "$TMP/pinned" "$TMP/empty/vhost-device-vsock" >/dev/null; then
  fail "a broken explicit VHOST_DEVICE_VSOCK fell back to PATH"
fi
expect_hint "broken explicit backend"

# The harness entry point installs the pinned backend once, from the checkout.
install_produces_backend=1
cargo() {
  printf '%s | %s\n' "$PWD" "$*" >> "$TMP/cargo.log"
  [ "$*" = "install --locked --version $VSOCK_BACKEND_VERSION vhost-device-vsock" ] ||
    fail "unexpected cargo command: $*"
  [ "$install_produces_backend" -eq 0 ] || fake_backend "$TMP/bin" "$VSOCK_BACKEND_VERSION"
}
# Run with BIN as the only PATH entry, holding the INITIAL backend version or none.
ensure() (
  rm -rf "$TMP/bin" "$TMP/cargo.log"
  mkdir -p "$TMP/bin"
  : > "$TMP/cargo.log"
  [ "$1" = none ] || fake_backend "$TMP/bin" "$1"
  cd "$TMP"
  PATH="$TMP/bin"
  VHOST_DEVICE_VSOCK="${2:-}"
  ensure_vsock_backend 2> "$TMP/stderr"
)
install="$VSOCK_BACKEND_CHECKOUT | install --locked --version $VSOCK_BACKEND_VERSION vhost-device-vsock"
expect_cargo_log() {
  [ "$(< "$TMP/cargo.log")" = "$1" ] || fail "$2: unexpected cargo calls: $(< "$TMP/cargo.log")"
}
ensure "$VSOCK_BACKEND_VERSION" || fail "an installed backend was rejected"
expect_cargo_log "" "installed backend"
ensure none || fail "a missing backend was not installed"
expect_cargo_log "$install" "missing backend"
ensure 0.2.0 || fail "a backend of another version was not replaced"
expect_cargo_log "$install" "stale backend"
if ensure none "$TMP/empty/vhost-device-vsock"; then
  fail "a broken explicit VHOST_DEVICE_VSOCK was accepted"
fi
expect_cargo_log "" "explicit backend"
install_produces_backend=0
if ensure none; then fail "an install that produced no usable backend was accepted"; fi
expect_cargo_log "$install" "fruitless install"

echo "test-vm-vsock-backend PASS"

)

host_sdk_package() (
# Test moto-sdk as crates.io would ship it.
# Packaging leaves the src/sys workspace behind: path dependencies become
# registry ones, and the workspace's [patch] no longer applies. This check
# packages moto-sdk, extracts the .crate under build/ and builds it on its own,
# against crates.io only: on Unix, where its tests run, and on Motor OS with
# std, with std and test-support, and with only core and alloc (as rt.vdso
# builds it). The Motor test binaries, the re-export check among them, only
# compile here; they run natively under full-native-test.sh.
#
# moto-sdk/tests/package.lock pins the build. Each direct dependency is locked at
# the lowest version the manifest allows, so the declared floors are what is
# tested. After moto-sdk's dependencies change, --update-lock writes a new
# lock; it needs the network.
#
# Testing is offline. full_prepare fetches and builds its inputs first.

set -euo pipefail

LOCK="$ROOT_DIR/src/sys/lib/moto-sdk/tests/package.lock"
OUT="$ROOT_DIR/build/sdk-package"
MOTOR=x86_64-unknown-motor

mode=test
profile_args=()
for arg in "$@"; do
  case "$arg" in
    --release) profile_args=(--release) ;;
    --prepare) mode=prepare ;;
    --update-lock) mode=update-lock ;;
    *) echo "usage: $0 [--release] [--prepare | --update-lock]" >&2; exit 2 ;;
  esac
done

fail() {
  echo "test-sdk-package: $*" >&2
  exit 1
}

network_args=(--offline)
[ "$mode" = test ] || network_args=()
verbosity_args=(--quiet)
if [ "$mode" = prepare ]; then
  verbosity_args=()
fi

progress() {
  if [ "$mode" = prepare ]; then
    echo "test-sdk-package: $*"
  fi
}

# The .crate a publish would upload.
progress "packaging moto-sdk"
rm -rf "$OUT/crate" "$OUT"/.staging.*
mkdir -p "$OUT"
(cd "$ROOT_DIR/src/sys" && CARGO_TARGET_DIR="$OUT/crate" cargo package "${verbosity_args[@]}" \
  --locked "${network_args[@]}" --no-verify --allow-dirty -p moto-sdk)
staging="$(mktemp -d "$OUT/.staging.XXXXXX")"
tar -xzf "$OUT"/crate/package/moto-sdk-*.crate -C "$staging" --strip-components=1 \
  --touch

if [ "$mode" = update-lock ]; then
  (cd "$staging" && cargo generate-lockfile --quiet -Zdirect-minimal-versions)
  cp "$staging/Cargo.lock" "$LOCK"
  rm -rf "$staging"
  echo "wrote $LOCK"
  exit 0
fi

# Cargo decides freshness by file dates, but stamps every packaged file with
# one fixed date. So the files are dated at extraction instead, and each
# distinct content keeps its directory: unchanged sources keep their dates,
# and changed ones postdate every earlier build.
cp "$LOCK" "$staging/Cargo.lock"
key="$(cd "$staging" && find . -type f ! -name .cargo_vcs_info.json -print0 |
  sort -z | xargs -0 sha256sum | sha256sum | cut -c1-16)"
SOURCE="$OUT/source-$key"
if [ -d "$SOURCE" ]; then
  rm -rf "$staging"
else
  mv "$staging" "$SOURCE"
fi
find "$OUT" -mindepth 1 -maxdepth 1 -name 'source-*' ! -name "source-$key" \
  -exec rm -rf {} +
cd "$SOURCE"

if [ "$mode" != test ]; then
  progress "fetching package-test dependencies"
  cargo fetch "${verbosity_args[@]}" --locked
fi

# Every dependency comes from crates.io: no path, Git or patched source.
packages="$(grep -c '^\[\[package\]\]$' Cargo.lock)"
registry="$(grep -c '^source = "registry+https://github.com/rust-lang/crates.io-index"$' Cargo.lock)"
[ "$registry" -eq $((packages - 1)) ] ||
  fail "$LOCK takes a dependency from outside crates.io"

# Each direct dependency is locked at the lowest version the manifest allows.
direct="$(cargo tree --locked --offline --target all -e normal,build,dev \
  --depth 1 --prefix none --format '{p}')" ||
  fail "$LOCK does not match moto-sdk's manifest; run $0 --update-lock"
checked=0
while read -r name requirement; do
  case "$requirement" in
    "" | *[!0-9.]*) fail "$name: cannot check requirement '$requirement'" ;;
    *.*.*) floor="$requirement" ;;
    *.*) floor="$requirement.0" ;;
    *) floor="$requirement.0.0" ;;
  esac
  printf '%s\n' "$direct" | grep -qxE "$name v${floor//./\\.}( \(proc-macro\))?" ||
    fail "$name is not locked at $floor, the lowest version allowed; run $0 --update-lock"
  checked=$((checked + 1))
done < <(awk '/^\[/ {
    dep = ""
    if (match($0, /dependencies\.[^]]+\]$/)) dep = substr($0, RSTART + 13, RLENGTH - 14)
  }
  dep != "" && /^version = / { v = $3; gsub(/"/, "", v); print dep, v; dep = "" }' Cargo.toml)
[ "$checked" -gt 0 ] || fail "found no dependency requirements in the packaged manifest"

test_args=()
[ "$mode" = test ] || test_args=(--no-run)
export CARGO_TARGET_DIR="$OUT/target"
progress "building host tests"
cargo test "${verbosity_args[@]}" --locked "${network_args[@]}" "${profile_args[@]}" "${test_args[@]}"
progress "building Motor OS tests"
cargo test "${verbosity_args[@]}" --locked "${network_args[@]}" "${profile_args[@]}" --target "$MOTOR" --no-run
progress "building Motor OS library with test-support"
cargo build "${verbosity_args[@]}" --locked "${network_args[@]}" "${profile_args[@]}" --target "$MOTOR" \
  --features test-support
progress "building Motor OS library without default features"
cargo build "${verbosity_args[@]}" --locked "${network_args[@]}" "${profile_args[@]}" --target "$MOTOR" \
  --no-default-features -Zbuild-std=core,alloc
if [ "$mode" = test ]; then
  echo "moto-sdk package PASS"
fi

)

host_tool_sizes() (
  [ "$BUILD" = release ] || return 0
  local assembly="$ROOT_DIR/build/assembly/images" imager="$ROOT_DIR/vm_images/release/tools/imager"
  local evidence variant overlay bytes_without bytes_with bytes
  check_size() {
    local label="$1" observed="$2" limit="$3"
    [[ "$observed" =~ ^[0-9]+$ ]] && [ "$observed" -le "$limit" ] || {
      echo "$label: observed=$observed bytes, approved maximum=$limit" >&2
      return 1
    }
  }
  for limit in 22020096 33554432 83886080 134217728; do
    check_size boundary "$((limit - 1))" "$limit"
    check_size boundary "$limit" "$limit"
    for bad in '' -1 not-a-number "$((limit + 1))"; do
      if check_size boundary "$bad" "$limit" 2>/dev/null; then
        cross_fail "size check accepted $bad with limit $limit"
      fi
    done
  done
  check_size rustfmt-binary "$(stat -c %s "$assembly/rustc/user/lib/rust/bin/rustfmt")" 22020096
  check_size analyzer-binary "$(stat -c %s "$assembly/rust-analyzer/user/lib/rust/bin/rust-analyzer")" 33554432
  bytes="$(find "$assembly/rust-analyzer/user/lib/rust/lib/rustlib/src/rust/library" -type f -printf '%s\n' |
    awk '{bytes += $1} END {printf "%.0f", bytes}')"
  check_size rust-src "$bytes" 83886080
  evidence="$(mktemp -d "$ROOT_DIR/build/tool-size.XXXXXX")"
  trap 'status=$?; if [ "$status" = 0 ]; then rm -r "$evidence"; else echo "Tool size evidence: $evidence" >&2; fi' EXIT
  # The input disks differ only by the measured tool. Hard links preserve all
  # other payload bytes without another compiler-tree copy.
  cp -al "$assembly" "$evidence/without-formatter"
  rm "$evidence/without-formatter/rustc/user/bin/dev/rustfmt" \
    "$evidence/without-formatter/rustc/user/lib/rust/bin/rustfmt"
  for variant in rustc analyzer without-formatter; do
    awk -v variant="$variant" -v destination="$evidence/$variant.qcow2" \
      -v policy="$ROOT_DIR/src/imager/motor-os-permissions.yaml" '
      /^permission_policy:/ {print "permission_policy: \"" policy "\""; next}
      /^img_name:/ {print "img_name: \"" destination "\""; next}
      /^assembly_dirs:/ {
        print; print "  - \"rustc\""
        if (variant == "analyzer") print "  - \"rust-analyzer\""
        next
      }
      {print}
    ' "$ROOT_DIR/src/imager/motor-os.yaml" > "$evidence/$variant.yaml"
    overlay="$assembly"
    [ "$variant" != without-formatter ] || overlay="$evidence/without-formatter"
    flock "$ROOT_DIR/build/imager.lock" env MOTOR_ASSEMBLY_IMAGE_ROOT="$overlay" \
      "$imager" "$ROOT_DIR" release "$evidence/$variant.yaml" > "$evidence/$variant.log" 2>&1
  done
  bytes_without="$(stat -c %s "$evidence/rustc.qcow2")"
  bytes_with="$(stat -c %s "$evidence/analyzer.qcow2")"
  check_size analyzer-qcow2-growth "$((bytes_with - bytes_without))" 134217728
  bytes_with="$bytes_without"
  bytes_without="$(stat -c %s "$evidence/without-formatter.qcow2")"
  check_size rustfmt-qcow2-growth "$((bytes_with - bytes_without))" 22020096
  echo 'tool size contracts: PASS'
)

host_full_toolchain() (
  local work channel=x86_64-unknown-motor-1.0-test
  unset RUSTC
  work="$(mktemp -d)"
  trap 'rm -r -- "$work"' EXIT
  local ROOT_DIR="$work/checkout" MOTORH="$work/releases" installed="$work/custom prefix"
  local package="motor-toolchain-$channel" rustlib=lib/rustlib/x86_64-unknown-motor
  local images="$work/$package/images" crt=user/lib/llvm/lib/crt1.o
  local clang="$installed/$rustlib/sysroot/bin/motor-clang"
  local lld="$installed/lib/rustlib/x86_64-unknown-linux-gnu/bin/ld.lld"
  local rust_version="1.0 (abc123) ($channel)" llvm_version='23.1.1 (release abc123)'
  mkdir -p "$ROOT_DIR" "$MOTORH" "${clang%/*}" "${lld%/*}" "$installed/$rustlib/lib" \
    "$installed/$rustlib/sysroot/${crt%/*}" "$images/llvm/${crt%/*}" \
    "$images/rustc/user/lib/rust/$rustlib/lib" "$images/motor/user/bin/dev"
  rustc() {
    case "$*" in
      '--print sysroot') echo "$installed" ;;
      --version) echo "rustc $rust_version" ;;
      *) cross_fail "unexpected rustc arguments: $*" ;;
    esac
  }
  local fixture_rustup_compiler=rustc
  rustup() { [ "$*" = 'which rustc' ] && echo "$fixture_rustup_compiler"; }
  version_script() {
    printf '#!/bin/sh\necho "%s"\n' "$2" > "$1"
    chmod +x "$1"
  }
  version_script "$clang" "clang version $llvm_version"
  version_script "$lld" "LLD $llvm_version (compatible with GNU linkers)"
  as -o "$images/motor/user/bin/dev/lorry" - <<EOF
.ident "rustc version $rust_version"
.ident "clang version $llvm_version"
.ident "Linker: LLD $llvm_version"
EOF
  echo startup > "$images/llvm/$crt"
  echo library > "$images/rustc/user/lib/rust/$rustlib/lib/libstd.rlib"
  cp "$images/llvm/$crt" "$installed/$rustlib/sysroot/$crt"
  cp "$images/rustc/user/lib/rust/$rustlib/lib/libstd.rlib" "$installed/$rustlib/lib/"
  tar --zstd -cf "$MOTORH/$package.tar.zst" -C "$work" "$package"

  full_prepare() { touch "$work/prepared"; exit 0; }
  (full_main --release)
  [ -e "$work/prepared" ] || cross_fail 'matching toolchain did not reach build preparation'
  rm "$work/prepared"
  rejected() {
    if (full_main --release) > "$work/log" 2>&1; then cross_fail 'accepted a mismatched toolchain'; fi
    [ ! -e "$work/prepared" ] && grep -Fq -- "$1" "$work/log" ||
      { cat "$work/log" >&2; cross_fail "missing toolchain diagnostic: $1"; }
  }
  other_rustc() { rust_version="1.0 (other) ($channel)" rustc "$@"; }
  fixture_rustup_compiler=other_rustc rejected "rustc version 1.0 (other) ($channel)"
  RUSTC=other_rustc rejected "rustc version 1.0 (other) ($channel)"
  # Same release and commits, different embedded LLVM repository.
  version_script "$clang" 'clang version 23.1.1 (local abc123)'
  rejected 'clang version 23.1.1 (local abc123)'
  version_script "$clang" "clang version $llvm_version"
  version_script "$lld" 'LLD 23.1.1 (local abc123) (compatible with GNU linkers)'
  rejected 'Linker: LLD 23.1.1 (local abc123)'
  version_script "$lld" "LLD $llvm_version (compatible with GNU linkers)"
  echo stale > "$installed/$rustlib/sysroot/$crt"
  rejected crt1.o
  cp "$images/llvm/$crt" "$installed/$rustlib/sysroot/$crt"
  echo stale > "$installed/$rustlib/lib/libstd.rlib"
  rejected libstd.rlib
  MOTORH="$work/missing" rejected 'missing native toolchain archive'
  echo 'full-test toolchain check: PASS'
)

host_full_options() (
  unset MOTO_SMP MOTO_MEMORY_MIB
  local value
  invalid() {
    local status=0
    (full_options "$@") > /dev/null 2>&1 || status=$?
    [ "$status" = 2 ] || cross_fail "accepted invalid full-test options: $*"
  }
  for value in '' 0 01 -1 abc; do
    invalid --cpus "$value"
    invalid --memory="$value"
    (export MOTO_SMP="$value"; invalid)
    (export MOTO_MEMORY_MIB="$value"; invalid)
  done
  for option in --cpus --memory --vmm; do invalid "$option"; done
  invalid --cpus 1 --cpus=2
  invalid --memory 256 --memory=512
  invalid --vmm qemu --vmm chv
  invalid --vmm unknown
  invalid --release=bogus
  invalid --all-debug=bogus
  invalid --release --all-debug
  invalid --all-debug --release
  (
    full_options
    [ "$MEMORY_MIB:$BUILD:$TEST_BUILD:${NATIVE_ARGS[*]}" = '8192:release:debug:' ]
  )
  (
    full_options --release
    [ "$CPUS:$MEMORY_MIB:$BUILD:$TEST_BUILD:${NATIVE_ARGS[*]}:$VMM" = '4:4096:release:release:--release:chv' ]
  )
  (
    full_options --all-debug
    [ "$MEMORY_MIB:$BUILD:$TEST_BUILD:${PROFILE_ARGS[*]}:${NATIVE_ARGS[*]}" = '8192:debug:debug::' ]
  )
  MOTO_SMP=2 MOTO_MEMORY_MIB=512 full_options --full --vmm qemu
  [ "$CPUS:$MEMORY_MIB:$FULL:$VMM" = '2:512:1:qemu' ]
  MOTO_SMP=bad MOTO_MEMORY_MIB=bad full_options --cpus=1 --memory 128 --release
  [ "$CPUS:$MEMORY_MIB" = '1:128' ]
  echo 'full-test options: PASS'
)

full_check_installation() {
  local guest=/none/dev/toolchain-install
  local package="$guest/$1" VM_RUNTIME_DIR="$RUN_DIR/install-checks"
  local curl_version
  mkdir "$VM_RUNTIME_DIR"
  # An additional library exercises discovery, permissions, and stale-file
  # removal independently of the known compiler and tool library names.
  vm_ssh "/user/bin/mkdir -p $package/images/motor/user/lib/install-probe /user/lib/install-keep"
  vm_ssh "echo payload > $package/images/motor/user/lib/install-probe/data"
  vm_ssh "/user/bin/chmod rwxrw---- $package/images/motor/user/lib/install-probe/data"

  # The installer extends PATH in /user/cfg/profile only: the SSH configuration,
  # which holds the host key, stays byte for byte. Never print it on failure.
  vm_ssh '/user/bin/cat /user/cfg/sshd.toml' > "$VM_RUNTIME_DIR/sshd-before.toml"
  [ "$(vm_ssh /user/bin/printenv PATH)" = 'PATH=/user/bin' ] || cross_fail 'wrong SSH PATH before installation'
  check_ssh_config() {
    vm_ssh '/user/bin/cat /user/cfg/sshd.toml' > "$VM_RUNTIME_DIR/sshd-after.toml"
    cmp -s "$VM_RUNTIME_DIR/sshd-before.toml" "$VM_RUNTIME_DIR/sshd-after.toml" ||
      cross_fail 'installation changed the SSH configuration'
    [ "$(vm_ssh '/user/bin/cat /user/cfg/profile' | grep -cx '# Motor toolchain PATH')" = 1 ] ||
      cross_fail 'installation did not extend the profile PATH exactly once'
    # Each SSH session starts a login shell, so no reboot is needed.
    [ "$(vm_ssh /user/bin/printenv PATH)" = 'PATH=/user/bin:/user/bin/dev' ] ||
      cross_fail 'a new SSH session did not get the development PATH'
    if vm_ssh 'MOTOR_OS_CAPS=0x204 /user/bin/cat /user/cfg/sshd.toml' > /dev/null 2>&1; then
      cross_fail 'None can read the SSH configuration'
    fi
  }
  vm_ssh "$package/install.sh"
  check_ssh_config
  guest_mode /user/bin/dev/jj -rwxrwxr-x
  guest_mode /user/lib/install-probe/data -rwxrw-r--
  for source in hello.c hello.cpp hello.rs; do
    guest_mode "/none/dev/hello-world/$source" -rwxrw-rw-
  done
  # Reinstallation removes stale libraries and preserves local configuration.
  vm_ssh 'echo stale > /user/lib/llvm/stale-install && echo stale > /user/lib/rust/stale-install && echo stale > /user/lib/install-probe/stale-install'
  vm_ssh "/user/bin/rush -c 'echo \"# installer-preservation-probe\" >> /user/cfg/cargo/config.toml'"
  vm_ssh '/user/bin/chmod rwxr-xr-x /user/cfg/cargo && /user/bin/chmod rwxr-x--- /user/cfg/helix'
  vm_ssh "$package/install.sh"
  check_ssh_config
  guest_mode /user/cfg/cargo drwxr-xr-x
  guest_mode /user/cfg/helix drwxr-x---
  # Restore shared settings for the following None-role compiler/editor checks.
  vm_ssh '/user/bin/chmod rwxrwxr-x /user/cfg/cargo /user/cfg/helix'
  if ! vm_ssh '[ ! -e /user/lib/llvm/stale-install ] && [ ! -e /user/lib/rust/stale-install ] && [ ! -e /user/lib/install-probe/stale-install ]'; then
    cross_fail "install.sh left stale files in the toolchain directories"
  fi
  vm_ssh '[ -d /user/lib/install-keep ]' || cross_fail 'installation removed an unrelated library'
  vm_ssh '/user/bin/cat /user/cfg/cargo/config.toml' | grep -qx '# installer-preservation-probe' ||
    cross_fail "reinstallation replaced user configuration"

  # Replace an actual shipped command, including the immutable image-built case.
  printf 'put "%s" "%s/curl"\n' "$ROOT_DIR/build/bin/$BUILD/curl" "$guest" |
    vm_sftp > /dev/null
  vm_ssh "/user/bin/cp $guest/curl /user/bin/.curl-new &&
    /user/bin/chmod rwxrwxr-x /user/bin/.curl-new &&
    /user/bin/mv /user/bin/.curl-new /user/bin/curl"
  curl_version="$(vm_ssh /user/bin/curl --version)"
  case "$curl_version" in 'curl '*) ;; *) cross_fail 'replacement curl did not run' ;; esac
  vm_ssh "/user/bin/rm -r $guest"
}

host_unwind_elf() (
  local sysroot motor llvm mode profile target binary
  sysroot="$(cd "$ROOT_DIR" && rustc --print sysroot)"
  motor="$sysroot/lib/rustlib/x86_64-unknown-motor/sysroot"
  llvm="$sysroot/lib/rustlib/x86_64-unknown-linux-gnu/bin"
  local c_environment=("MOTOR_TEST_CXX=$motor/bin/motor-clang++"
    "MOTOR_TEST_AR=$llvm/llvm-ar" "MOTOR_TEST_CXX_LIB=$motor/user/lib/llvm/lib"
    "CARGO_TARGET_X86_64_UNKNOWN_MOTOR_LINKER=$motor/bin/motor-clang"
    'CARGO_TARGET_X86_64_UNKNOWN_MOTOR_RUSTFLAGS=-C link-self-contained=no -C default-linker-libraries=yes')
  cd "$ROOT_DIR/src/sys/tests/unwind"
  for mode in pure cxx; do
    target="$ROOT_DIR/build/unwind-$mode"
    for profile in release release-lto release-abort; do
      if [ "$mode" = pure ]; then
        cargo test --no-run --locked --offline --target x86_64-unknown-motor --profile "$profile" --target-dir "$target"
      else
        env "${c_environment[@]}" cargo test --no-run --locked --offline --features cxx \
          --target x86_64-unknown-motor --profile "$profile" --target-dir "$target"
      fi
      binary="$target/x86_64-unknown-motor/$profile/motor-unwind-test"
      if [ "$mode:$profile" = pure:release-abort ]; then
        "$ROOT_DIR/src/build-scripts/validate-native-elf.sh" "$binary"
      else
        "$ROOT_DIR/src/build-scripts/validate-native-elf.sh" "$binary" "$binary"
      fi
    done
  done
)

if [ "${BASH_SOURCE[0]}" = "$0" ]; then full_main "$@"; fi
