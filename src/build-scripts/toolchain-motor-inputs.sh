#!/usr/bin/env bash
# Both independent builders implement this v1 record. Its three columns are
# the program name, the digest of its build inputs, and the executable digest.
set -euo pipefail
export LC_ALL=C
root=$(realpath "$1")
objects=$(realpath "$2")
profile=$3
output=$(realpath -m "$4")
shift 4
case "$profile" in debug|release) ;; *) exit 2 ;; esac

digest() { sha256sum | cut -d ' ' -f 1; }

program_record() (
    local binary=$1 program=${1##*/} target=x86_64-unknown-motor crate workspace
    case "$program" in
        lorry|packager) crate=src/bin/$program; workspace=$crate ;;
        mdbg) crate=src/sys/tools/mdbg; workspace=src/sys ;;
        imager) crate=src/imager; workspace=$crate; target= ;;
        *) echo "unknown Motor toolchain program: $program" >&2; return 1 ;;
    esac
    local depfile="$objects/$program/${target:+$target/}$profile/$program.d"
    [[ -f $depfile ]] || return 0
    local -a rules paths
    mapfile -t rules < "$depfile"
    # Cargo writes one Make rule with the transitive local sources, including
    # include_bytes!/include_str! assets. Locked registry/git sources are in Cargo.lock.
    [[ ${#rules[@]} == 1 && ${rules[0]} == *': '* ]] || return 0
    local deps=${rules[0]#*: } escape=$'\037'
    [[ -n $deps && $deps != *"$escape"* && $deps != *$'\t'* ]] || return 0
    deps=${deps//\\ /"$escape"}
    IFS=' ' read -ra paths <<< "$deps"
    local -A files=(["$crate/Cargo.toml"]=1 ["$workspace/Cargo.lock"]=1) visited=()
    local path dir manifest config
    for path in "${paths[@]}"; do
        path=${path//"$escape"/ }
        # An external path dependency or generated input with no portable name
        # gets the ordinary byte comparison.
        [[ $path == "$root/"* && $path != "$objects/"* && -f $path ]] || return 0
        path=${path#"$root/"}
        files["$path"]=1
        dir=${path%/*}
        while [[ $dir != "$path" && ! ${visited[$dir]+yes} ]]; do
            visited["$dir"]=1
            manifest=$dir/Cargo.toml
            if [[ -f $manifest ]]; then
                files["$manifest"]=1
                [[ ! -f $dir/build.rs ]] || files["$dir/build.rs"]=1
            fi
            path=$dir
            dir=${dir%/*}
        done
    done
    # Cargo reads project configuration up from the crate, including the
    # checkout root. Its position matters for relative paths in the config.
    dir=$crate
    while :; do
        for config in "$dir/.cargo/config" "$dir/.cargo/config.toml"; do
            [[ ! -f $config ]] || files["${config#./}"]=1
        done
        [[ $dir == . ]] && break
        dir=$(dirname "$dir")
    done
    local inputs binary_sum cargo_home=${CARGO_HOME:-$HOME/.cargo}
    inputs=$({
        printf '%s\0' motor-inputs-v1 "$program" "${target:-host-crt-static}" "$profile" "$compiler"
        # Also account for configuration inherited from outside the checkout.
        dir=$(dirname "$root")
        while :; do
            for config in "$dir/.cargo/config" "$dir/.cargo/config.toml"; do
                if [[ -f $config && ${config%/*} != "$cargo_home" ]]; then digest < "$config"; fi
            done
            [[ $dir == / ]] && break
            dir=$(dirname "$dir")
        done
        for config in "$cargo_home"/{config,config.toml}; do
            if [[ -f $config ]]; then digest < "$config"; fi
        done
        printf '%s\0' "${!files[@]}" | sort -z | xargs -0 sha256sum --zero --
    } | digest)
    binary_sum=$(digest < "$binary")
    printf '%s %s %s\n' "$program" "$inputs" "$binary_sum"
)

cd "$root"
tmp=$(mktemp "$output.XXXXXX")
trap 'rm -f "$tmp"' EXIT
# Custom recipes and tool overrides still get the exact executable comparison.
while read -r var; do
    case "$var" in
        RUSTFLAGS|RUSTC|RUSTC_*|CARGO_ENCODED_RUSTFLAGS|CARGO_BUILD_RUST*|CARGO_BUILD_TARGET|\
        CARGO_PROFILE_*|CARGO_TARGET_*_LINKER|CARGO_TARGET_*_RUSTFLAGS|CARGO_SOURCE_*|CARGO_PATCH_*|\
        CC|CC_*|CXX|CXX_*|AR|AR_*|CFLAGS|CFLAGS_*|CPPFLAGS|CXXFLAGS|LDFLAGS|\
        DO_BUILD|BUILD_IMAGER|PACKAGER_FLAGS|CARGO_RELEASE|MOTOR_PROGRAM_STRIP|PACKAGE_STRIP|\
        MOTOR_SYSROOT|TOOLCHAIN_SYSROOT|IMAGER_INSTALL_STRIP)
            mv -f "$tmp" "$output"
            exit 0 ;;
    esac
done < <(compgen -e)
compiler=$(rustc -vV && cargo -V)
for binary in "$@"; do program_record "$binary"; done > "$tmp"
mv -f "$tmp" "$output"
