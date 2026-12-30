# Motor OS.

BUILD ?= debug

ROOT_DIR := $(CURDIR)
# Cleaning does not require a Rust toolchain.
ifneq ($(sort $(MAKECMDGOALS)),clean)
# rustup installed by the build script reaches PATH only in a new shell.
ifeq ($(shell command -v rustc 2>/dev/null),)
$(error rustc is not on PATH; open a new shell or run: . "$$HOME/.cargo/env")
endif
TOOLCHAIN_SYSROOT := $(shell MAKEFLAGS= MFLAGS= CARGO_MAKEFLAGS= rustc --print sysroot 2>/dev/null)
endif
OBJ_ROOT := $(ROOT_DIR)/build/obj
# The cross sysroot: motor-clang, motor-clang++, and the C/C++ headers and libraries.
MOTOR_SYSROOT := $(TOOLCHAIN_SYSROOT)/lib/rustlib/x86_64-unknown-motor/sysroot
HOST_LLVM_BIN := $(TOOLCHAIN_SYSROOT)/lib/rustlib/x86_64-unknown-linux-gnu/bin
MOTOR_PROGRAM_STRIP = "$(HOST_LLVM_BIN)/llvm-strip" --keep-section=.comment

ifeq ($(BUILD), release)
	CARGO_RELEASE := --release
	BIN_DIR := $(CURDIR)/build/bin/release
	OBJ_DIR := $(OBJ_ROOT)/release
	SUB_DIR := x86_64-unknown-motor/release
	IMG_CMD := release
	IMAGER_INSTALL_STRIP := -s --strip-program="$(HOST_LLVM_BIN)/llvm-strip"
else
	CARGO_RELEASE :=
	BIN_DIR := $(CURDIR)/build/bin/debug
	OBJ_DIR := $(OBJ_ROOT)/debug
	SUB_DIR := x86_64-unknown-motor/debug
	IMG_CMD := debug
	IMAGER_INSTALL_STRIP :=
endif

IMAGER_LOCK := $(ROOT_DIR)/build/imager.lock
IMAGER_TARGET_DIR := $(OBJ_DIR)/imager
MUSL_TARGET := x86_64-unknown-linux-musl
ifneq ($(shell test -f "$(TOOLCHAIN_SYSROOT)/lib/rustlib/$(MUSL_TARGET)/lib/self-contained/libc.a" && echo yes),)
IMAGER_TARGET := $(MUSL_TARGET)
endif
IMAGER_BIN := $(IMAGER_TARGET_DIR)/$(if $(IMAGER_TARGET),$(IMAGER_TARGET)/)$(IMG_CMD)/imager
ASSEMBLY_IMAGE_ROOT := $(ROOT_DIR)/build/assembly/images
DO_BUILD = cargo build --target x86_64-unknown-motor $(CARGO_RELEASE)
ARCHIVE_CARGO_FLAGS = --config 'profile.dev.trim-paths="all"' --config 'profile.release.trim-paths="all"'
# Cargo hashes absolute paths for local dependencies outside a standalone crate.
# Open this checkout on fd 8 so concurrent Linux builds see the same manifest path.
# rustc still sees the physical working directory when it writes debug information.
ARCHIVE_MANIFEST = --manifest-path "/proc/self/fd/8/$(1)/Cargo.toml" \
	--config 'build.dep-info-basedir="/proc/self/fd/8"' -Zprofile-rustflags \
	--config 'profile.$(if $(CARGO_RELEASE),release,dev).rustflags=["-Zremap-cwd-prefix=."]' 8<"$(ROOT_DIR)"
# Match the builder's opt-in for Cargo 1.100. Cargo 1.101 warns about -Ztrim-paths.
ARCHIVE_HOST_CC = CARGO_UNSTABLE_TRIM_PATHS=true \
	CC="$(HOST_LLVM_BIN)/clang" CXX="$(if $(wildcard $(HOST_LLVM_BIN)/clang++),$(HOST_LLVM_BIN)/clang++,clang++)" \
	CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="$(HOST_LLVM_BIN)/clang" \
	CC_x86_64_unknown_motor="$(MOTOR_SYSROOT)/bin/motor-clang" CXX_x86_64_unknown_motor="$(MOTOR_SYSROOT)/bin/motor-clang++"

DO_CLIPPY = cargo clippy --target x86_64-unknown-motor $(CARGO_RELEASE)

# Top-level build goals run in one logged sub-make with failure diagnostics.
# A standalone clean skips the driver so it can remove the whole log directory.
ifeq ($(MAKELEVEL),0)
MAKE_GOALS := $(or $(MAKECMDGOALS),all)
MAKE_DRIVER := $(if $(filter-out clean,$(MAKE_GOALS)),$(ROOT_DIR)/src/build-scripts/make-driver.sh)
.PHONY: $(MAKE_GOALS)
$(firstword $(MAKE_GOALS)):
	@$(MAKE_DRIVER) $(MAKE) --no-print-directory BUILD=$(BUILD) $(MAKE_GOALS)
ifneq ($(words $(MAKE_GOALS)),1)
$(filter-out $(firstword $(MAKE_GOALS)),$(MAKE_GOALS)): $(firstword $(MAKE_GOALS))
	@:
endif
else

ifneq ($(sort $(MAKECMDGOALS)),clean)
# install.sh replaces the whole sysroot, even when rustc -vV stays the same.
# Keep each installation's Cargo intermediates apart and publish final binaries
# at their usual paths. The device, inode and nanosecond ctime identify this install.
TOOLCHAIN_INSTALL := $(shell stat -Lc '%d-%i-%.9Z' "$(TOOLCHAIN_SYSROOT)/bin/rustc")
ifeq ($(TOOLCHAIN_INSTALL),)
$(error cannot identify the installed compiler at $(TOOLCHAIN_SYSROOT)/bin/rustc)
endif
endif
cargo_dirs = CARGO_TARGET_DIR="$(1)" CARGO_BUILD_BUILD_DIR="$(1)/.build/$(TOOLCHAIN_INSTALL)"

# GNU Make passes its jobserver descriptors to recipes marked with '+'.
# In print, question and touch modes '+' would execute the recipe.
make_short_flags := $(filter-out -%,$(firstword $(MAKEFLAGS)))
ifeq ($(findstring n,$(make_short_flags))$(findstring q,$(make_short_flags))$(findstring t,$(make_short_flags)),)
cargo_job := +
endif

all: base.img main.img
images: base.img main.img
boot: mbr.bin boot.bin kloader
core: kernel vdso
sys-base: strobe sys-io sys-init sys-tty
sys: sys-base dns-resolver
user-base: sysbox rush red rmux russhd
user: user-base kibim httpd httpd-axum ssh wg curl installer $(BIN_DIR)/tree

.PHONY: all images boot core sys-base sys user-base user
.PHONY: base.img main.img raw.img
.PHONY: mbr.bin boot.bin kloader kernel vdso
.PHONY: strobe sys-io sys-init sys-tty dns-resolver
.PHONY: sysbox systest mio-test tokio-tests crossterm-smoke
.PHONY: rush kibim red rmux russhd ssh httpd httpd-axum
.PHONY: lorry packager installer curl wg wg-self-test
.PHONY: mdbg rnetbench crossbench
.PHONY: clean clippy
.PHONY: toolchain-payloads toolchain-archive

mbr.bin:
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/boot/x64.mbr && \
		MOTO_BIN="$(BIN_DIR)" $(call cargo_dirs,$(OBJ_DIR)/mbr) \
		./build.sh

boot.bin:
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/boot/x64.boot && \
		MOTO_BIN="$(BIN_DIR)" $(call cargo_dirs,$(OBJ_DIR)/boot) \
		./build.sh

kloader: kernel
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/boot/x64.kloader && \
	MOTO_BIN="$(BIN_DIR)" $(call cargo_dirs,$(OBJ_DIR)/kloader) \
	./build.sh $(CARGO_RELEASE)

kernel:
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/sys/kernel && \
		MOTO_BIN="$(BIN_DIR)" $(call cargo_dirs,$(OBJ_DIR)/kernel) \
		./build.sh $(CARGO_RELEASE)

vdso:
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/sys/lib/rt.vdso && \
		MOTO_BIN="$(BIN_DIR)" $(call cargo_dirs,$(OBJ_DIR)/vdso) \
		./build.sh $(CARGO_RELEASE)

sys-io: vdso
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/sys/sys-io && $(call cargo_dirs,$(OBJ_DIR)/sys-io) $(DO_BUILD)
	strip -o "$(BIN_DIR)/sys-io" "$(OBJ_DIR)/sys-io/$(SUB_DIR)/sys-io"

sys-init:
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/sys/sys-init && $(call cargo_dirs,$(OBJ_DIR)/sys-init) $(DO_BUILD)
	strip -o "$(BIN_DIR)/sys-init" "$(OBJ_DIR)/sys-init/$(SUB_DIR)/sys-init"

strobe:
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/sys/strobe && $(call cargo_dirs,$(OBJ_DIR)/strobe) $(DO_BUILD)
	strip -o "$(BIN_DIR)/strobe" "$(OBJ_DIR)/strobe/$(SUB_DIR)/strobe"

sys-tty:
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/sys/sys-tty && $(call cargo_dirs,$(OBJ_DIR)/sys-tty) $(DO_BUILD)
	strip -o "$(BIN_DIR)/sys-tty" "$(OBJ_DIR)/sys-tty/$(SUB_DIR)/sys-tty"

dns-resolver:
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/sys/dns-resolver && $(call cargo_dirs,$(OBJ_DIR)/dns-resolver) $(DO_BUILD)
	strip -o "$(BIN_DIR)/dns-resolver" \
		"$(OBJ_DIR)/dns-resolver/$(SUB_DIR)/dns-resolver"

sysbox:
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/sys/tools/sysbox && $(call cargo_dirs,$(OBJ_DIR)/sysbox) $(DO_BUILD)
	strip -o "$(BIN_DIR)/sysbox" "$(OBJ_DIR)/sysbox/$(SUB_DIR)/sysbox"

mdbg:
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/sys/tools/mdbg && CARGO_TARGET_X86_64_UNKNOWN_MOTOR_LINKER="$(MOTOR_SYSROOT)/bin/motor-clang" \
		$(ARCHIVE_HOST_CC) $(call cargo_dirs,$(OBJ_DIR)/mdbg) $(DO_BUILD) $(ARCHIVE_CARGO_FLAGS)
	$(MOTOR_PROGRAM_STRIP) -o "$(BIN_DIR)/mdbg" "$(OBJ_DIR)/mdbg/$(SUB_DIR)/mdbg"

systest:
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/sys/tests/systest && $(call cargo_dirs,$(OBJ_DIR)/systest) $(DO_BUILD)
	strip -o "$(BIN_DIR)/systest" "$(OBJ_DIR)/systest/$(SUB_DIR)/systest"

crossbench:
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/sys/tests/crossbench && $(call cargo_dirs,$(OBJ_DIR)/crossbench) $(DO_BUILD)
	strip -o "$(BIN_DIR)/crossbench" "$(OBJ_DIR)/crossbench/$(SUB_DIR)/crossbench"

mio-test:
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/sys/tests/mio-test && $(call cargo_dirs,$(OBJ_DIR)/mio-test) $(DO_BUILD)
	strip -o "$(BIN_DIR)/mio-test" "$(OBJ_DIR)/mio-test/$(SUB_DIR)/mio-test"

crossterm-smoke:
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/sys/tests/crossterm-smoke && $(call cargo_dirs,$(OBJ_DIR)/crossterm-smoke) $(DO_BUILD)
	strip -o "$(BIN_DIR)/crossterm-smoke" "$(OBJ_DIR)/crossterm-smoke/$(SUB_DIR)/crossterm-smoke"

tokio-tests:
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/sys/tests/tokio-tests && $(call cargo_dirs,$(OBJ_DIR)/tokio-tests) $(DO_BUILD)
	strip -o "$(BIN_DIR)/tokio-tests" "$(OBJ_DIR)/tokio-tests/$(SUB_DIR)/tokio-tests"

rush:
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/bin/rush && $(call cargo_dirs,$(OBJ_DIR)/rush) $(DO_BUILD)
	strip -o "$(BIN_DIR)/rush" "$(OBJ_DIR)/rush/$(SUB_DIR)/rush"

$(BIN_DIR)/tree: src/bin/tree
	install -D -m 755 "$<" "$@"

wg:
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/sys/tools/wg && CC_x86_64_unknown_motor="$(MOTOR_SYSROOT)/bin/motor-clang" \
		AR_x86_64_unknown_motor=ar $(call cargo_dirs,$(OBJ_DIR)/wg) $(DO_BUILD)
	strip -o "$(BIN_DIR)/wg" "$(OBJ_DIR)/wg/$(SUB_DIR)/wg"
	strip -o "$(BIN_DIR)/wg-tool" "$(OBJ_DIR)/wg/$(SUB_DIR)/wg-tool"

wg-self-test:
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/sys/tools/wg && CC_x86_64_unknown_motor="$(MOTOR_SYSROOT)/bin/motor-clang" \
		AR_x86_64_unknown_motor=ar $(call cargo_dirs,$(OBJ_DIR)/wg) $(DO_BUILD) \
		--features native-tests --bin wg-self-test
	strip -o "$(BIN_DIR)/wg-self-test" "$(OBJ_DIR)/wg/$(SUB_DIR)/wg-self-test"

russhd:
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/bin/russhd && $(call cargo_dirs,$(OBJ_DIR)/russhd) $(DO_BUILD) --bin russhd
	strip -o "$(BIN_DIR)/russhd" "$(OBJ_DIR)/russhd/$(SUB_DIR)/russhd"

ssh: russhd
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/bin/russhd && $(call cargo_dirs,$(OBJ_DIR)/russhd) $(DO_BUILD) --bin ssh
	strip -o "$(BIN_DIR)/ssh" "$(OBJ_DIR)/russhd/$(SUB_DIR)/ssh"

httpd:
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/bin/httpd && $(call cargo_dirs,$(OBJ_DIR)/httpd) $(DO_BUILD)
	strip -o "$(BIN_DIR)/httpd" "$(OBJ_DIR)/httpd/$(SUB_DIR)/httpd"

httpd-axum:
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/bin/httpd-axum && $(call cargo_dirs,$(OBJ_DIR)/httpd-axum) $(DO_BUILD) --locked
	strip -o "$(BIN_DIR)/httpd-axum" "$(OBJ_DIR)/httpd-axum/$(SUB_DIR)/httpd-axum"

kibim:
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/bin/kibim && $(call cargo_dirs,$(OBJ_DIR)/kibim) $(DO_BUILD)
	strip -o "$(BIN_DIR)/kibim" "$(OBJ_DIR)/kibim/$(SUB_DIR)/kibim"

red:
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/bin/red && $(call cargo_dirs,$(OBJ_DIR)/red) $(DO_BUILD)
	strip -o "$(BIN_DIR)/red" "$(OBJ_DIR)/red/$(SUB_DIR)/red"

rmux:
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/bin/rmux && $(call cargo_dirs,$(OBJ_DIR)/rmux) $(DO_BUILD)
	strip -o "$(BIN_DIR)/rmux" "$(OBJ_DIR)/rmux/$(SUB_DIR)/rmux"
# A test-only client (src/tests/full-test.sh); the images do not list it.
	strip -o "$(BIN_DIR)/rmux-probe" "$(OBJ_DIR)/rmux/$(SUB_DIR)/rmux-probe"

rnetbench:
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/bin/rnetbench && $(call cargo_dirs,$(OBJ_DIR)/rnetbench) $(DO_BUILD)
	strip -o "$(BIN_DIR)/rnetbench" "$(OBJ_DIR)/rnetbench/$(SUB_DIR)/rnetbench"

lorry:
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/bin/lorry && \
		CARGO_TARGET_X86_64_UNKNOWN_MOTOR_LINKER="$(MOTOR_SYSROOT)/bin/motor-clang" \
		$(ARCHIVE_HOST_CC) $(call cargo_dirs,$(OBJ_DIR)/lorry) $(DO_BUILD) $(ARCHIVE_CARGO_FLAGS)
	$(MOTOR_PROGRAM_STRIP) -o "$(BIN_DIR)/lorry" "$(OBJ_DIR)/lorry/$(SUB_DIR)/lorry"

installer: PACKAGER_FLAGS = --no-default-features
installer: PACKAGE_STRIP = strip
packager: PACKAGE_STRIP = $(MOTOR_PROGRAM_STRIP)
packager: PACKAGER_FLAGS += $(ARCHIVE_CARGO_FLAGS) $(call ARCHIVE_MANIFEST,src/bin/packager)
packager installer:
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/bin/packager && \
		CARGO_TARGET_X86_64_UNKNOWN_MOTOR_LINKER="$(MOTOR_SYSROOT)/bin/motor-clang" \
		$(ARCHIVE_HOST_CC) $(call cargo_dirs,$(OBJ_DIR)/packager) $(DO_BUILD) --locked $(PACKAGER_FLAGS) --bin $@
	$(PACKAGE_STRIP) -o "$(BIN_DIR)/$@" "$(OBJ_DIR)/packager/$(SUB_DIR)/$@"

curl:
	mkdir -p $(BIN_DIR)
	$(cargo_job)cd src/bin/curl && MOTO_BIN="$(BIN_DIR)" \
		$(call cargo_dirs,$(OBJ_DIR)/curl) \
		./build-motor.sh $(CARGO_RELEASE)

# The images share imager scratch files and vm_images/$(IMG_CMD). Compilation
# remains parallel, but the short imaging steps take a common host lock. Each
# recipe removes only its own image; test.key is read-only, hence cp -f.
define INSTALL_VM_SCRIPTS
	flock "$(IMAGER_LOCK)" sh -c 'cp -f "$(ROOT_DIR)/src/vm_scripts/"* \
		"$(ROOT_DIR)/vm_images/$(IMG_CMD)/" && \
		chmod 400 "$(ROOT_DIR)/vm_images/$(IMG_CMD)/test.key" && \
		install -D -m 755 $(IMAGER_INSTALL_STRIP) "$(IMAGER_BIN)" "$(ROOT_DIR)/vm_images/$(IMG_CMD)/tools/imager"'
endef

# Earlier installations of this release carry only the GNU host standard library.
ifeq ($(IMAGER_TARGET),)
BUILD_IMAGER = $(ARCHIVE_HOST_CC) $(call cargo_dirs,$(IMAGER_TARGET_DIR)) cargo rustc --locked $(CARGO_RELEASE) $(ARCHIVE_CARGO_FLAGS) \
	$(call ARCHIVE_MANIFEST,src/imager) \
	--bin imager -- -C target-feature=+crt-static -A linker-messages
else
BUILD_IMAGER = $(ARCHIVE_HOST_CC) CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="$(HOST_LLVM_BIN)/ld.lld" \
	$(call cargo_dirs,$(IMAGER_TARGET_DIR)) cargo build --locked $(CARGO_RELEASE) --target $(IMAGER_TARGET) \
	$(ARCHIVE_CARGO_FLAGS) $(call ARCHIVE_MANIFEST,src/imager) --bin imager
endif

# The native archive takes every other program from the release. Rebuild this
# checkout's payloads without rebuilding either compiler or booting a VM.
toolchain-payloads: lorry mdbg packager
	mkdir -p "$(BIN_DIR)"
	$(cargo_job)cd src/imager && ( flock 9 && $(BUILD_IMAGER) && \
		install -m 755 $(IMAGER_INSTALL_STRIP) "$(IMAGER_BIN)" "$(BIN_DIR)/imager" ) 9>"$(IMAGER_LOCK)"
	MOTOR_IMAGER_TARGET="$(IMAGER_TARGET)" bash "$(ROOT_DIR)/src/build-scripts/toolchain-motor-inputs.sh" \
		"$(ROOT_DIR)" "$(OBJ_DIR)" "$(IMG_CMD)" \
		"$(BIN_DIR)/motor-inputs-v1" $(addprefix "$(BIN_DIR)"/,lorry packager mdbg imager)

toolchain-archive: toolchain-payloads
	$(cargo_job)bash "$(ROOT_DIR)/src/build-scripts/toolchain-archive.sh" "$(IMG_CMD)"

# The standard image adds production networking and user programs to base, and
# takes ripgrep, tar, and zstd from the native toolchain in the assembly.
main.img: boot core sys user
	$(cargo_job)mkdir -p "$(ROOT_DIR)/vm_images/$(IMG_CMD)" && \
	rm -f "$(ROOT_DIR)/vm_images/$(IMG_CMD)/motor-os.qcow2" && \
	cd src/imager && ( flock 9 && $(BUILD_IMAGER) && \
		MOTOR_ASSEMBLY_IMAGE_ROOT="$(ASSEMBLY_IMAGE_ROOT)" \
		"$(IMAGER_BIN)" "$(ROOT_DIR)" $(IMG_CMD) motor-os.yaml ) 9>"$(IMAGER_LOCK)"
	$(INSTALL_VM_SCRIPTS)
	@echo "built the standard Motor OS image: $(ROOT_DIR)/vm_images/$(IMG_CMD)/motor-os.qcow2"

# The standard image in the raw format required by Firecracker. This remains
# explicit: default and aggregate image targets do not depend on it.
raw.img: boot core sys user
	$(cargo_job)mkdir -p "$(ROOT_DIR)/vm_images/$(IMG_CMD)" && \
	rm -f "$(ROOT_DIR)/vm_images/$(IMG_CMD)/motor-os.img" && \
	cd src/imager && ( flock 9 && $(BUILD_IMAGER) && \
		MOTOR_ASSEMBLY_IMAGE_ROOT="$(ASSEMBLY_IMAGE_ROOT)" \
		"$(IMAGER_BIN)" "$(ROOT_DIR)" $(IMG_CMD) motor-os.yaml --raw-output motor-os.img ) 9>"$(IMAGER_LOCK)"
	$(INSTALL_VM_SCRIPTS)
	@echo "built the raw standard Motor OS image: $(ROOT_DIR)/vm_images/$(IMG_CMD)/motor-os.img"

# The minimal base image; it takes nothing from the assembly.
base.img: boot core sys-base user-base
	mkdir -p "$(ROOT_DIR)/vm_images/$(IMG_CMD)"
	rm -f "$(ROOT_DIR)/vm_images/$(IMG_CMD)/motor-os-base.img"
	$(cargo_job)cd src/imager && ( flock 9 && $(BUILD_IMAGER) && \
		"$(IMAGER_BIN)" "$(ROOT_DIR)" $(IMG_CMD) motor-os-base.yaml ) 9>"$(IMAGER_LOCK)"
	$(INSTALL_VM_SCRIPTS)
	@echo "built the Motor OS base image in $(ROOT_DIR)/vm_images/$(IMG_CMD)"

clippy: private export CARGO_BUILD_BUILD_DIR = $(OBJ_DIR)/clippy/.build/$(TOOLCHAIN_INSTALL)/{workspace-path-hash}
clippy: vdso
	$(cargo_job)cd src/sys/sys-io && $(DO_CLIPPY)
	$(cargo_job)cd src/sys/sys-init && $(DO_CLIPPY)
	$(cargo_job)cd src/sys/strobe && $(DO_CLIPPY)
	$(cargo_job)cd src/sys/sys-tty && $(DO_CLIPPY)
	$(cargo_job)cd src/sys/dns-resolver && $(DO_CLIPPY)
	$(cargo_job)cd src/sys/tools/sysbox && $(DO_CLIPPY)
	$(cargo_job)cd src/sys/tools/mdbg && $(DO_CLIPPY)
	$(cargo_job)cd src/sys/tools/wg && CC_x86_64_unknown_motor="$(MOTOR_SYSROOT)/bin/motor-clang" \
		AR_x86_64_unknown_motor=ar $(DO_CLIPPY)
	$(cargo_job)cd src/sys/tests/systest && $(DO_CLIPPY)
	$(cargo_job)cd src/sys/tests/crossbench && $(DO_CLIPPY)
	$(cargo_job)cd src/sys/tests/mio-test && $(DO_CLIPPY)
	$(cargo_job)cd src/sys/tests/crossterm-smoke && $(DO_CLIPPY)
	$(cargo_job)cd src/sys/tests/tokio-tests && $(DO_CLIPPY)
	$(cargo_job)cd src/bin/rush && $(DO_CLIPPY)
	$(cargo_job)cd src/bin/russhd && $(DO_CLIPPY)
	$(cargo_job)cd src/bin/httpd && $(DO_CLIPPY)
	$(cargo_job)cd src/bin/httpd-axum && $(DO_CLIPPY) --locked
	$(cargo_job)cd src/bin/kibim && $(DO_CLIPPY)
	$(cargo_job)cd src/bin/red && $(DO_CLIPPY)
	$(cargo_job)cd src/bin/rmux && $(DO_CLIPPY)
	$(cargo_job)cd src/bin/rnetbench && $(DO_CLIPPY)
	$(cargo_job)cd src/bin/lorry && $(DO_CLIPPY)
	$(cargo_job)cd src/bin/packager && $(DO_CLIPPY)
	$(cargo_job)cd src/qcow2 && $(DO_CLIPPY)
	$(cargo_job)cd src/imager && $(call cargo_dirs,$(IMAGER_TARGET_DIR)) cargo clippy $(CARGO_RELEASE)

clean:
	@bash src/build-scripts/clean.sh

endif
