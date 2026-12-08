#!/usr/bin/env bash
# The external sources of the tests: their inventory, their checkouts in
# external-sources/, and their lockfile validation. Sourced by
# external-test-inputs.sh. What the checkouts depend on is pinned by their
# lockfiles; external-sources/ keeps no checkout of it.

# The fixtures are compiled for the Wasmtime in the native toolchain, whose
# overlay records the fork, branch, and revision it was built from.
wasmtime_release_source() {
	local record="$ASSEMBLY_IMAGE_ROOT/wasmtime/user/lib/wasmtime/sources.txt" source
	[ -f "$record" ] ||
		die "the native toolchain is not unpacked: run src/build-motor-os.sh first ($record)"
	source="$(sed -n 's#^wasmtime=\([^ |]*\) \([^ |]*\) \([0-9a-f]\{40\}\)$#wasmtime|\2|\1|\3#p' "$record")"
	[[ "$source" == wasmtime\|?*\|?*\|?* ]] ||
		die "the native toolchain does not record its Wasmtime revision: $record"
	printf '%s\n' "$source"
}

# Each source is "name|branch|url|revision": an empty revision follows the
# branch head. gix and motor-os-tar supply their own test suites, Wasmtime the
# test fixtures, and Helix, with "full", the optional native build test.
select_external_sources() {
	local selection="$1" wasmtime
	EXTERNAL_REPOS=("gix|$GIX_BRANCH|$GIX_URL|" "motor-os-tar|$TAR_BRANCH|$TAR_URL|")
	EXTERNAL_WORKSPACES=("$EXTERNAL_SOURCES/gix" "$EXTERNAL_SOURCES/motor-os-tar")
	if [ "$selection" = full ]; then
		EXTERNAL_REPOS+=("helix|$HELIX_BRANCH|$HELIX_URL|")
		EXTERNAL_WORKSPACES+=("$EXTERNAL_SOURCES/helix")
	fi
	wasmtime="$(wasmtime_release_source)" || return 1
	EXTERNAL_REPOS+=("$wasmtime")
	EXTERNAL_WORKSPACES+=("$EXTERNAL_SOURCES/wasmtime"
		"$EXTERNAL_SOURCES/wasmtime/motor-tests"
		"$MOTOR/src/sys/tests/javy-smoke"
		"$MOTOR/src/sys/tests/wasmtime-smoke")
}

# One branch of a repository, at its head or at a revision. A checkout with
# edited files or with commits that are not in the repository is left alone;
# files that the tests leave beside the sources do not count.
update_external_source() {
	local name="$1" checkout="$2" url="$3" branch="$4" revision="${5:-}" head remote current_branch
	if [ ! -e "$checkout" ]; then
		log "cloning $name ($branch)"
		mkdir -p "$(dirname "$checkout")"
		git clone --branch "$branch" --single-branch "$url" "$checkout"
		[ -n "$revision" ] || return 0
	fi
	# It sits inside the Motor OS checkout, so it needs a .git of its own.
	[ -e "$checkout/.git" ] && git -C "$checkout" rev-parse --is-inside-work-tree >/dev/null 2>&1 ||
		die "$checkout exists but is not a Git checkout"
	current_branch="$(git -C "$checkout" branch --show-current)"
	[ -n "$revision" ] || [ -z "$current_branch" ] || [ "$current_branch" = "$branch" ] ||
		die "$name checkout must be on branch $branch: $checkout"
	[ -z "$(git -C "$checkout" status --porcelain --untracked-files=no)" ] ||
		die "$name checkout is dirty — preserve its changes and re-run: $checkout"

	git -C "$checkout" fetch "$url" "$branch"
	head="$(git -C "$checkout" rev-parse HEAD)"
	remote="$(git -C "$checkout" rev-parse FETCH_HEAD)"
	if [ -z "$revision" ]; then
		git -C "$checkout" merge-base --is-ancestor "$head" "$remote" ||
			die "$name checkout has local or diverged commits — update it manually: $checkout"
		if [ -z "$current_branch" ]; then
			# A previous release may have checked out an older revision of this branch.
			git -C "$checkout" merge-base --is-ancestor "refs/heads/$branch" "$remote" ||
				die "$name cannot resume $branch without leaving local work: $checkout"
			git -C "$checkout" switch "$branch" || return 1
			head="$(git -C "$checkout" rev-parse HEAD)"
		fi
		[ "$head" != "$remote" ] || return 0
		log "updating $name ($branch)"
		git -C "$checkout" merge --ff-only "$remote"
		return
	fi
	[ "$head" != "$revision" ] || return 0
	# The declared revision may be ahead of the branch, or on another branch.
	git -C "$checkout" cat-file -e "$revision^{commit}" 2>/dev/null ||
		git -C "$checkout" fetch "$url" "$revision" ||
		die "$name revision $revision is not in $url"
	# Commits that are on no branch of the repository are local work: never
	# leave them.
	local pushed=false tip
	git -C "$checkout" fetch "$url" $(git ls-remote --heads "$url" | cut -f2)
	for tip in $(cut -f1 "$(git -C "$checkout" rev-parse --absolute-git-dir)/FETCH_HEAD"); do
		if git -C "$checkout" merge-base --is-ancestor "$head" "$tip"; then
			pushed=true
			break
		fi
	done
	[ "$pushed" = true ] ||
		die "$name checkout has commits that are not in $url — push them or check out $revision: $checkout"
	if [ "$(git -C "$checkout" branch --show-current)" = "$branch" ] &&
		git -C "$checkout" merge-base --is-ancestor "$head" "$revision"; then
		log "updating $name ($branch) to $revision"
		git -C "$checkout" merge --ff-only "$revision"
		return
	fi
	log "checking out $name at $revision (git checkout $branch resumes work on the branch)"
	git -C "$checkout" checkout --detach "$revision"
}

prepare_external_sources() {
	local spec name branch url revision
	for spec in "${EXTERNAL_REPOS[@]}"; do
		IFS='|' read -r name branch url revision <<< "$spec"
		update_external_source "$name" "$EXTERNAL_SOURCES/$name" "$url" "$branch" "$revision"
	done
}

report_external_lockfiles() {
	local spec repo checkout workspace root output
	local failed=()
	output="$(cargo --version)" || return 1
	printf 'Lockfile validation of the external sources: %s\n' "$output"
	printf 'Rust toolchain: %s\n' "$RUSTUP_TOOLCHAIN"
	for spec in motor-os "${EXTERNAL_REPOS[@]}"; do
		repo=${spec%%|*}
		checkout="$EXTERNAL_SOURCES/$repo"
		[ "$repo" != motor-os ] || checkout="$MOTOR"
		if output="$(git -C "$checkout" rev-parse HEAD 2>&1)"; then
			printf 'Source: %s %s\n' "$repo" "$output"
			git -C "$checkout" status --short || return 1
		else
			printf 'Source unavailable: %s\n%s\n' "$repo" "$output"
			failed+=("$repo (source unavailable)")
		fi
	done
	for root in "${EXTERNAL_WORKSPACES[@]}"; do
		workspace="${root#"$MOTOR/"}"
		printf '\nChecking %s\n  Manifest: %s/Cargo.toml\n  Lockfile: %s/Cargo.lock\n' \
			"$workspace" "$root" "$root"
		if [ ! -f "$root/Cargo.toml" ] || [ ! -f "$root/Cargo.lock" ]; then
			printf 'ERROR: required manifest or checked-in lockfile is missing.\n'
			failed+=("$workspace (missing files)")
			continue
		fi
		# Unlike fetch, update prints the required changes before --locked rejects
		# them. --workspace retains dependency selections wherever still valid.
		if output="$(cd "$root" && cargo update --workspace --locked "$@" 2>&1)"; then
			printf 'OK: lockfile matches the selected sources.\n'
		else
			printf '%s\n' "$output"
			if [[ "$output" == *'cannot update the lock file'* ]]; then
				failed+=("$workspace (stale lockfile)")
			else
				failed+=("$workspace (validation could not complete)")
			fi
		fi
	done
	if [ "${#failed[@]}" -ne 0 ]; then
		printf '\nLockfile validation of the external sources failed:\n'
		printf '  %s\n' "${failed[@]}"
		printf '%s\n' 'Review and update stale lockfiles in their owning repositories.' \
			'For incomplete validation, resolve the source/cache errors reported above.' \
			'No lockfiles were modified; the test inputs have not been built.'
		return 1
	fi
	printf '\nAll selected lockfiles of the external sources are consistent.\n'
}

check_external_lockfiles() {
	mkdir -p "$MOTOR/build" || return 1
	report_external_lockfiles "$@" 2>&1 | tee "$MOTOR/build/external-lockfiles.log"
}
