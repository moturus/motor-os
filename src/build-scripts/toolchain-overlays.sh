#!/usr/bin/env bash
# The native archive's payloads that this checkout builds, all in the motor
# overlay: Lorry, packager, mdbg, the Linux imager, the launchers, the documentation
# site, and configuration defaults. The release supplies every other overlay
# and the programs named below.
MOTOR_TOOLCHAIN_OVERLAYS=(motor)
# Programs in the motor overlay that the toolchain build takes from
# repositories of their own.
MOTOR_TOOLCHAIN_RELEASE_PROGRAMS=(gix)

# RELEASE holds the overlays of the release that is repackaged.
toolchain_collect_overlays() (
    set -euo pipefail
    local root="$1" binaries="$2" release="$3" imager="$4" output="$5" command
    local motor="$output/motor" defaults="$root/img_files/motor-toolchain"
    rm -rf "$motor"
    mkdir -p "$motor/user/bin" "$motor/user/lib/imager" "$motor/none"
    cp -a "$defaults/user/bin/dev" "$motor/user/bin/"
    cp -a "$defaults/user/lib/www" "$motor/user/lib/"
    cp -a "$defaults/user/cfg" "$motor/user/"
    # The image owns these; the installer extends the profile's PATH instead.
    rm -f "$motor/user/cfg/profile" "$motor/user/cfg/sshd.toml"
    cp -a "$defaults/none/cfg" "$motor/none/"
    for command in lorry packager mdbg; do
        install -m 755 "$binaries/$command" "$motor/user/bin/dev/$command"
    done
    for command in "${MOTOR_TOOLCHAIN_RELEASE_PROGRAMS[@]}"; do
        [ -x "$release/motor/user/bin/dev/$command" ] || {
            echo "toolchain: the release lacks $command: $release" >&2; exit 1;
        }
        install -m 755 "$release/motor/user/bin/dev/$command" "$motor/user/bin/dev/$command"
    done
    install -m 755 "$imager" "$motor/user/lib/imager/imager"
)
