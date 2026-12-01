#!/user/bin/rush
set -eu
cd /user/tmp/pkg-test
installer=/user/bin/installer
packager=/user/bin/dev/packager
: > empty

if MOTOR_OS_CAPS=0x204 "$installer" host.pkg; then exit 1; fi
if "$installer" wrong.pkg >log 2>&1; then exit 1; fi
/user/bin/rg 'signature verification failed' log
if /user/bin/rg 'unsigned' log; then exit 1; fi
if [ -f /none/tmp/pkg-test/local/nested/data ] || [ -f script-hook ]; then exit 1; fi
if echo yes | "$installer" malformed.pkg >log 2>&1; then exit 1; fi
/user/bin/rg 'missing declared payload member' log
[ ! -f /none/tmp/pkg-test/early ]
echo unsafe > /none/tmp/pkg-test/interpreter
if "$installer" unsafe.pkg >log 2>&1; then exit 1; fi
/user/bin/rg 'None can modify' log
[ ! -f /none/tmp/pkg-test/local/nested/data ]

"$installer" host.pkg <empty
[ "$(cat script-hook)" = interactive ]
[ "$(cat git/nested/data)" = tagged ]
[ "$(cat commit-file)" = tip ]
[ "$(cat /none/tmp/pkg-test/local/nested/data)" = local ]
MOTOR_OS_CAPS=0x204 /user/bin/rush -c 'echo shared > /none/tmp/pkg-test/local/nested/data'

"$packager" package.toml --output native.pkg
"$packager" sign native.pkg --signing-key test.key --output native.pkg
"$installer" native.pkg <empty
[ "$(cat /none/tmp/pkg-test/local/nested/data)" = local ]
"$packager" unsign native.pkg --output native.pkg
rm script-hook
if "$installer" native.pkg <empty >log 2>&1; then exit 1; fi
if echo n | "$installer" native.pkg >log 2>&1; then exit 1; fi
[ ! -f script-hook ]
echo yes | "$installer" native.pkg >log 2>&1
/user/bin/rg 'is unsigned' log
[ "$(cat script-hook)" = interactive ]
