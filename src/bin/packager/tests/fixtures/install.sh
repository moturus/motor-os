#!/user/bin/rush
set -eu
stage="$(pwd)"
case "$stage" in /user/tmp/.packager-*) ;; *) echo "unexpected hook directory: $stage" >&2; exit 1 ;; esac
[ -f "$stage/payload.tar.zst" ]
cd /none/tmp/pkg-test
[ "$(MOTOR_OS_CAPS=0x204 /user/bin/sysbox cat local/nested/data)" = local ]
if MOTOR_OS_CAPS=0x204 /user/bin/sysbox ls "$stage"; then
    echo 'None could read the staged payload' >&2
    exit 1
fi
echo interactive > /user/tmp/pkg-test/script-hook
