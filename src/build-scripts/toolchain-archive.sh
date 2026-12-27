#!/usr/bin/env bash
# Reuse the native archive when it already contains this checkout's payloads.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd -P)"
profile="${1:-}"
case "$profile:$#" in
    debug:1|release:1) ;;
    *) echo "usage: $0 debug|release" >&2; exit 2 ;;
esac
source "$ROOT/src/build-scripts/toolchain-overlays.sh"
source "$ROOT/src/build-scripts/toolchain-check-paths.sh"
source "$ROOT/src/build-scripts/toolchain-version.sh"
toolchain_root="${MOTOR_TOOLCHAIN_SOURCE:-$ROOT/../motor-os-toolchain}"
name="$(motor_toolchain_version "$ROOT")"
package="motor-toolchain-$name"
archive="$package.tar.zst"
release="$(realpath "${MOTORH:-$ROOT/..}")/$archive"
[ -f "$release" ] || { echo "toolchain: release archive missing: $release" >&2; exit 1; }
output="$ROOT/build/toolchain/$profile"
mkdir -p "$output"
exec {archive_lock}<"$output"
flock "$archive_lock"
work="$(mktemp -d "$output/.repackage.XXXXXX")"
trap 'rm -rf "$work"' EXIT
mkdir "$work/release"
# Compare and publish the same bytes even if the release is replaced during the build.
input="$work/$archive"
cp --reflink=auto "$release" "$input"
tar -x -f "$input" -C "$work/release"
original="$work/release/$package"
[ -d "$original/images" ] && [ ! -L "$original" ] && [ ! -L "$original/images" ] ||
    { echo "toolchain: expected a directory at $package/images in $release" >&2; exit 1; }
if [ -d "$toolchain_root" ]; then
    source "$toolchain_root/lib/toolchain-package.sh"
    toolchain_require_gnu_tar
    toolchain_validate_images "$original/images"
fi
toolchain_collect_overlays "$ROOT" "$ROOT/build/bin/$profile" \
    "$original/images" "$ROOT/build/bin/$profile/imager" "$work/current"
# HTML documentation edits do not require repackaging or rebuilding the
# toolchain archive; keep the release's docs when present.
if [ -d "$original/images/motor/user/lib/www" ] &&
    [ ! -L "$original/images/motor/user/lib/www" ]; then
    rm -rf "$work/current/motor/user/lib/www"
    cp -a "$original/images/motor/user/lib/www" "$work/current/motor/user/lib/"
fi

digest() { sha256sum | cut -d ' ' -f 1; }

# Compare the paths, contents and executable bits that the native archive stores.
tree_digest() {
    local root="$1"
    shift
    tar --format=gnu --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --mode='u=rwX,go=rX' \
        -C "$root" -cf - "$@" | digest
}

# Replace a staged executable only when both records bind the same build inputs
# to the actual bytes on their respective sides. Emit a record for the result.
reuse_programs() {
    local images=$1 record=$2 reference=$3 reference_record=$4
    local program source_sum binary_sum extra path staged shipped shipped_sum
    [ -f "$record" ] && [ ! -L "$record" ] || return 0
    while read -r program source_sum binary_sum extra; do
        case "$program" in
            lorry|packager|mdbg) path="motor/user/bin/dev/$program" ;;
            imager) path=motor/user/lib/imager/imager ;;
            *) continue ;;
        esac
        [[ -z $extra && $source_sum =~ ^[0-9a-f]{64}$ && $binary_sum =~ ^[0-9a-f]{64}$ ]] || continue
        staged="$images/$path"
        [ -f "$staged" ] && [ -x "$staged" ] && [ "$(realpath "$staged")" = "$staged" ] || continue
        [ "$(digest < "$staged")" = "$binary_sum" ] || continue
        shipped="$reference/$path"
        if [ -f "$reference_record" ] && [ ! -L "$reference_record" ] &&
            [ -f "$shipped" ] && [ -x "$shipped" ] && [ "$(realpath "$shipped")" = "$shipped" ]; then
            shipped_sum="$(digest < "$shipped")"
            if [ "$binary_sum" != "$shipped_sum" ] &&
                grep -Fxq -- "$program $source_sum $shipped_sum" "$reference_record"; then
                install -m 755 "$shipped" "$staged"
                binary_sum=$shipped_sum
            fi
        fi
        printf '%s %s %s\n' "$program" "$source_sum" "$binary_sum"
    done < "$record"
}

release_sum="$(digest < "$input")"
next_record="$work/motor-inputs-v1"
reuse_programs "$work/current" "$ROOT/build/bin/$profile/motor-inputs-v1" \
    "$original/images" "$original/motor-inputs-v1" > "$next_record"

update_archive() {
    local overlay expected previous package_record=
    local -a compare=()
    if [ "$current" != "$published" ]; then
        for overlay in "${MOTOR_TOOLCHAIN_OVERLAYS[@]}"; do
            mv "$original/images/$overlay" "$work/released-$overlay"
            mv "$work/current/$overlay" "$original/images/$overlay"
        done
        rm -f "$original/motor-inputs-v1"
        if [ -s "$next_record" ]; then
            package_record="$original/motor-inputs-v1"
            install -m 644 "$next_record" "$package_record"
        fi
    fi
    toolchain_check_host_paths "$original" "$ROOT" "$toolchain_root"
    if [ "$current" = "$published" ] && [ "$output_sum" = "$release_sum" ]; then return 0; fi
    # Older outputs have no input record. Compare the whole package so a stale
    # installer or release-supplied program also triggers an update.
    if [ -n "$output_sum" ] && [ "$output_sum" != "$release_sum" ]; then
        mkdir "$work/previous"
        if tar -xf "$output/$archive" -C "$work/previous" &&
            toolchain_check_host_paths "$work/previous" "$ROOT" "$toolchain_root"; then
            if [ "$current" != "$published" ]; then
                # Only use an earlier build's input proofs for the same release.
                # A replacement under the same name must stand on its own.
                if [[ $saved_inputs == "$release_sum "* && $saved_inputs == *" $output_sum" ]]; then
                    local prior="$work/previous/$package"
                    reuse_programs "$prior/images" "$prior/motor-inputs-v1" \
                        "$original/images" "$next_record" > /dev/null
                fi
                compare=(--exclude="./$package/motor-inputs-v1")
            fi
            expected="$(tree_digest "$work/release" "${compare[@]}" .)"
            previous="$(tree_digest "$work/previous" "${compare[@]}" .)"
            [ "$expected" != "$previous" ] || return 0
        fi
    fi
    if [ "$current" = "$published" ]; then
        mv -f "$input" "$output/$archive"
        return
    fi
    if [ ! -d "$toolchain_root" ]; then
        for overlay in "${MOTOR_TOOLCHAIN_OVERLAYS[@]}"; do
            (cd "$work" && git -c core.fileMode=true diff --no-index --no-renames --name-status \
                -- "released-$overlay" "release/$package/images/$overlay") >&2 ||
                [ "$?" -eq 1 ]
        done
        printf '\n%s\n%s\n\n' \
            "toolchain: Motor OS payloads changed. Repackaging requires $toolchain_root (or set MOTOR_TOOLCHAIN_SOURCE)." \
            'See https://github.com/moturus/motor-os/blob/main/docs/build.md#motor-os-payloads-changed for more details.' >&2
        return 1
    fi
    mkdir "$work/updated"
    MOTOR_OS_DIR="${MOTOR_OS_DIR:-$ROOT}" toolchain_package "$work/updated" "$name" "$original/images" "" "$package_record"
    mv -f "$work/updated/$archive" "$output/$archive"
}

current="$(tree_digest "$work/current" "${MOTOR_TOOLCHAIN_OVERLAYS[@]}")"
published="$(tree_digest "$original/images" "${MOTOR_TOOLCHAIN_OVERLAYS[@]}")"
# Recheck the output when the release, payloads or path checker changes.
inputs="$release_sum $current $(digest < "$ROOT/src/build-scripts/toolchain-check-paths.sh")"
if [ "$current" != "$published" ] && [ -s "$next_record" ]; then
    inputs+=" $(digest < "$next_record")"
fi
record="$output/.$archive.inputs"
saved_inputs=
[ ! -f "$record" ] || saved_inputs="$(<"$record")"
output_sum=
if [ -f "$output/$archive" ]; then
    output_sum="$(digest < "$output/$archive")"
fi
if [ -z "$output_sum" ] || [ "$saved_inputs" != "$inputs $output_sum" ]; then
    update_archive
    output_sum="$(digest < "$output/$archive")"
    printf '%s\n' "$inputs $output_sum" > "$work/inputs"
    mv -f "$work/inputs" "$record"
fi
printf '%s  %s\n' "$output_sum" "$archive" > "$work/$archive.sha256"
cmp -s "$work/$archive.sha256" "$output/$archive.sha256" ||
    mv -f "$work/$archive.sha256" "$output/$archive.sha256"
printf '%s\n' "$output/$archive"
