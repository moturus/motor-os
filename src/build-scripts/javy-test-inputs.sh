#!/usr/bin/env bash
# The inputs of javy-smoke, and helpers that the Wasmtime test inputs share.
# Sourced by build-motor-os.sh after toolchain selection. Javy and Wasmi
# themselves come from the native toolchain.

# Digests of Javy's default plugin and the TypeScript workload; the Wasmtime
# fixtures are compiled from the same inputs.
JAVY_PLUGIN_SHA=180230f9346dc4b7d7139791280c9f4da09b2292eef751a3d35ae80154d88350
JAVY_TYPESCRIPT_SHA=4969f6546b830e751b6797be028accd242fd24e6e506661c51ddcd16b2646d68
# Upstream Javy 9.1.0 for Linux. With the same plugin and flags its output
# equals Motor Javy's byte for byte, which javy-smoke checks.
JAVY_LINUX_GZ_SHA=a68b122d48eb3dfc1b801d4e14c39271fde3638243d3272d206e376ac9189e39
JAVY_LINUX_SHA=f6f12dc42ffcaa1c19244b1a332893d636d0d56d26e02089d94dc296b22fa719

javy_download() {
	local url="$1" digest="$2" output="$3"
	if [ ! -f "$output" ]; then
		curl --fail --location "$url" -o "$output.part"
		printf '%s  %s\n' "$digest" "$output.part" | sha256sum -c -
		mv "$output.part" "$output"
	fi
	printf '%s  %s\n' "$digest" "$output" | sha256sum -c -
}

# Wasmtime's host compiler and fat-LTO links are memory-hungry: allow 1.5 GiB
# per job and bound by CPUs. The fork's own default is two jobs.
wasm_build_jobs() {
	local cpus memory
	cpus="$(nproc)"
	memory="$(awk '/^MemAvailable:/ { print int($2 / 1572864) }' /proc/meminfo)"
	[ "${memory:-0}" -ge 2 ] || memory=2
	[ "$memory" -le "$cpus" ] && echo "$memory" || echo "$cpus"
}

# Digests of what Linux Javy builds from javy-smoke's identity inputs, which
# that suite compiles on Motor with the same flags.
javy_linux_reference() {
	local inputs="$1" tests="$2" out="$ASSEMBLY_BUILD_ROOT/javy-linux-reference" mode
	javy_download https://github.com/bytecodealliance/javy/releases/download/v9.1.0/javy-x86_64-linux-v9.1.0.gz \
		"$JAVY_LINUX_GZ_SHA" "$inputs/javy-linux.gz"
	gzip -dc "$inputs/javy-linux.gz" > "$inputs/javy-linux"
	printf '%s  %s\n' "$JAVY_LINUX_SHA" "$inputs/javy-linux" | sha256sum -c -
	chmod 755 "$inputs/javy-linux"
	rm -rf "$out"
	mkdir -p "$out"
	for mode in compressed uncompressed omitted; do
		"$inputs/javy-linux" build "$inputs/source/hello.js" \
			-C plugin="$inputs/plugin.wasm" -C deterministic -C source=$mode -o "$out/hello-$mode.wasm"
	done
	"$inputs/javy-linux" build "$tests/typescript-workload.js" -C plugin="$inputs/plugin.wasm" \
		-C deterministic -C source=compressed -o "$out/typescript-compressed.wasm"
	(cd "$out" && sha256sum hello-*.wasm typescript-compressed.wasm) > "$tests/linux-reference.txt"
}

# javy-smoke's custom plugins, raw: the suite initializes them on Motor.
build_javy_test_plugins() {
	local tests="$1" build="$ASSEMBLY_BUILD_ROOT/javy-plugins"
	[ -d "${WASI_SDK:-}" ] || die "the Javy test plugins need wasi-sdk"
	(
		cd "$ASSEMBLY_BUILD_ROOT/javy-inputs/source/plugins"
		export RUSTUP_TOOLCHAIN="$WASM_GUEST_TOOLCHAIN" WASI_SDK
		cargo fetch --locked
		CARGO_NET_OFFLINE=true CARGO_TARGET_DIR="$build" cargo build --locked --release \
			-p javy-smoke-plugin-p1 --target wasm32-wasip1
		CARGO_NET_OFFLINE=true CARGO_TARGET_DIR="$build" cargo build --locked --release \
			-p javy-smoke-plugin-p2 --target wasm32-wasip2
	)
	install -m 644 "$build/wasm32-wasip1/release/javy_smoke_plugin_p1.wasm" "$tests/plugin-p1.wasm"
	install -m 644 "$build/wasm32-wasip2/release/javy_smoke_plugin_p2.wasm" "$tests/plugin-p2.wasm"
}

# Test inputs stay out of the images; the gates upload them.
build_javy_tests() {
	local inputs="$ASSEMBLY_BUILD_ROOT/javy-inputs"
	local manifest="$MOTOR/src/sys/tests/javy-smoke/Cargo.toml"
	log "building the Javy test inputs"
	mkdir -p "$inputs"
	# Lockfile validation can pass with only the registry index cached.
	cargo fetch --locked --manifest-path "$manifest"
	cargo run --locked --offline --manifest-path "$manifest" \
		--bin prepare-inputs -- "$inputs/source"
	javy_download https://github.com/bytecodealliance/javy/releases/download/v9.1.0/plugin.wasm.gz \
		dc237a6fb9c7e58423456a12fc3c4e7a97d9d1eeb91b89ca73db76b78ae95e83 "$inputs/plugin.wasm.gz"
	[ -f "$inputs/plugin.wasm" ] || gzip -dc "$inputs/plugin.wasm.gz" > "$inputs/plugin.wasm"
	printf '%s  %s\n' "$JAVY_PLUGIN_SHA" "$inputs/plugin.wasm" | sha256sum -c -
	javy_download https://registry.npmjs.org/typescript/-/typescript-5.9.3.tgz \
		10e108c9cf7d5f2879053dff18515fb405abf2ccef63eaaf017d9c571687a1d3 "$inputs/typescript.tgz"
	rm -rf "$JAVY_TESTS"
	mkdir -p "$JAVY_TESTS"
	local ts="$JAVY_TESTS/typescript-workload.js"
	tar -xOf "$inputs/typescript.tgz" package/lib/typescript.js > "$ts"
	cat "$inputs/source/typescript-workload.js" >> "$ts"
	printf '%s  %s\n' "$JAVY_TYPESCRIPT_SHA" "$ts" | sha256sum -c -
	tar -xOf "$inputs/typescript.tgz" package/LICENSE.txt > "$JAVY_TESTS/typescript-LICENSE.txt"
	tar -xOf "$inputs/typescript.tgz" package/ThirdPartyNoticeText.txt \
		> "$JAVY_TESTS/typescript-NOTICES.txt"
	javy_linux_reference "$inputs" "$JAVY_TESTS"
	build_javy_test_plugins "$JAVY_TESTS"
	(cd "$JAVY_TESTS" && sha256sum typescript-workload.js typescript-LICENSE.txt \
		typescript-NOTICES.txt linux-reference.txt plugin-p1.wasm plugin-p2.wasm > SHA256SUMS)
}
