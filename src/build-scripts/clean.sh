#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../.."

# Git protects tracked files, including lockfiles and Lorry admission records.
artifacts=(
	build target vm_images
	':(glob)src/**/target/**' ':(glob)src/**/.lorry/**'
	':(glob)src/**/Cargo.lock'
	src/sys/lib/rt.vdso/rt.vdso{,.tmp}
)

git clean -fdx -- "${artifacts[@]}"

# The tests' sources: src/tests/full-test.sh fetches them again. They are Git
# checkouts of their own, which git clean leaves alone.
if [[ -L external-sources ]]; then
	rm external-sources
else
	rm -rf external-sources
fi
