#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../.."

# Untracked top-level output directories. Remove them directly rather than via
# `git clean -fdx`, which skips nested Git repositories (such as retained test
# runs in build/ and fetched checkouts in external-sources/).
rm -rf -- build target vm_images external-sources

# Git protects tracked files under src/, including lockfiles and Lorry
# admission records.
artifacts=(
	':(glob)src/**/target/**' ':(glob)src/**/.lorry/**'
	':(glob)src/**/Cargo.lock'
	src/sys/lib/rt.vdso/rt.vdso{,.tmp}
)

git clean -fdx -- "${artifacts[@]}"
