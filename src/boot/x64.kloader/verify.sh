#!/bin/bash
# Run on the same no_std library that the bare-metal binary uses.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
verifier="${VERUS:-verus}"
version=0.2026.12.20.7c69201
if ! "$verifier" --version | grep -Eq "^[[:space:]]*Version: ${version//./\\.}$"; then
    echo "Expected Verus $version. Set VERUS to its executable path." >&2
    exit 1
fi
exec "$verifier" --crate-type lib --no-cheating src/lib.rs
