#!/usr/bin/env bash
# Validate the lockfiles of the tests' external sources offline, at the
# checkouts that src/tests/full-test.sh last left in external-sources/.

set -euo pipefail
ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
if [ "$#" -ne 0 ]; then
	printf 'usage: %s\nValidates the existing external sources offline; does not fetch or build.\n' "$0" >&2
	exit 2
fi
. "$ROOT_DIR/src/build-scripts/external-test-inputs.sh"
export RUSTUP_TOOLCHAIN="$TOOLCHAIN"
selection=all
[ ! -e "$EXTERNAL_SOURCES/helix" ] || selection=full
select_external_sources "$selection"
if check_external_lockfiles --offline; then
	exit 0
else
	exit 1
fi
