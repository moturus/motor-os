#!/user/bin/rush
set -eu
case "$(pwd)" in /user/tmp/.packager-*) ;; *) exit 1 ;; esac
if MOTOR_OS_CAPS=0x204 /user/bin/cat "$(pwd)/payload.tar.zst" >/dev/null 2> /user/tmp/pkg-test/denied; then
    exit 1
fi
/user/bin/rg -i 'permission|notallowed|not allowed' /user/tmp/pkg-test/denied > /dev/null
echo interactive > /user/tmp/pkg-test/script-hook
