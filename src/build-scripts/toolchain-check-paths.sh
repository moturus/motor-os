#!/usr/bin/env bash
# Check bytes, including NUL-containing ELF, ar and Rust metadata files.
toolchain_check_host_paths() {
    local tree=$1 path resolved links files home=${HOME:-} status=0
    shift
    # Imported artifacts can carry a different account's Cargo cache or CI checkout.
    local -a roots=() patterns=(-e '/(home/[^/[:cntrl:]]+|root)/\.cargo/(git/checkouts|registry/src)/'
        -e '/home/runner/work/')
    for path in "$@" "$home" "${CARGO_HOME:-${home:+$home/.cargo}}" "${RUSTUP_HOME:-${home:+$home/.rustup}}" "${TMPDIR:-}"; do
        [[ -n $path ]] || continue
        resolved=$(realpath -m -- "$path") || return
        # Rust's shipped docs contain literal examples under /tmp and /root.
        case "$resolved" in /|/tmp|/var/tmp|/usr|/home|/root) continue ;; esac
        roots+=("$resolved")
        [[ $path != /* || ${path%/} == "$resolved" ]] || roots+=("${path%/}")
    done
    for path in "${roots[@]}"; do
        # Match the directory alone (e.g. a NUL-terminated DW_AT_comp_dir)
        # and its children. Treat metacharacters in real directory names literally.
        path=$(printf '%s\n' "$path" | sed 's/[][(){}.^$*+?|\\]/\\&/g') || return
        patterns+=(-e "$path([^[:alnum:]_.-]|$)")
    done
    files=$(LC_ALL=C grep -ralE "${patterns[@]}" -- "$tree") || status=$?
    case "$status" in
        0) printf 'toolchain: build-host path in archive input\n%s\n' "$files" >&2; return 1 ;;
        1) ;;
        *) return "$status" ;;
    esac
    # grep skips symlinks. A tar header contains the target string itself.
    links=$(find "$tree" -type l -printf '%l\n') || return
    if [[ -n $links ]] && LC_ALL=C grep -qE "${patterns[@]}" <<< "$links"; then
        printf 'toolchain: build-host path in an archive symlink under %s\n' "$tree" >&2
        return 1
    fi
}
