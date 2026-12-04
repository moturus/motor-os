# Motor OS.

BUILD ?= debug

ROOT_DIR := $(CURDIR)
# Cleaning does not require a Rust toolchain.
ifneq ($(sort $(MAKECMDGOALS)),clean)
# rustup installed by the build script reaches PATH only in a new shell.
ifeq ($(shell command -v rustc 2>/dev/null),)
$(error rustc is not on PATH; open a new shell or run: . "$$HOME/.cargo/env")
endif
TOOLCHAIN_SYSROOT := $(shell rustc --print sysroot 2>/dev/null)
endif
OBJ_ROOT := $(ROOT_DIR)/build/obj
# The cross sysroot: motor-clang, motor-clang++, and the C/C++ headers and libraries.
MOTOR_SYSROOT := $(TOOLCHAIN_SYSROOT)/lib/rustlib/x86_64-unknown-motor/sysroot
MOTOR_PROGRAM_STRIP = "$(TOOLCHAIN_SYSROOT)/lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-strip" --keep-section=.comment

ifeq ($(BUILD), release)
	CARGO_RELEASE := --release
	BIN_DIR := $(CURDIR)/build/bin/release
	OBJ_DIR := $(OBJ_ROOT)/release
	SUB_DIR := x86_64-unknown-motor/release
	IMG_CMD := release
	IMAGER_INSTALL_STRIP := -s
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
IMAGER_BIN := $(IMAGER_TARGET_DIR)/$(IMG_CMD)/imager
ASSEMBLY_IMAGE_ROOT := $(ROOT_DIR)/build/assembly/images
DO_BUILD = cargo build --target x86_64-unknown-motor $(CARGO_RELEASE)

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
	cd src/boot/x64.mbr && \
		MOTO_BIN="$(BIN_DIR)" CARGO_TARGET_DIR="$(OBJ_DIR)/mbr" \
		./build.sh

boot.bin:
	mkdir -p $(BIN_DIR)
	cd src/boot/x64.boot && \
		MOTO_BIN="$(BIN_DIR)" CARGO_TARGET_DIR="$(OBJ_DIR)/boot" \
		./build.sh

kloader: kernel
	mkdir -p $(BIN_DIR)
	cd src/boot/x64.kloader && \
	MOTO_BIN="$(BIN_DIR)" CARGO_TARGET_DIR="$(OBJ_DIR)/kloader" \
	./build.sh $(CARGO_RELEASE)

kernel:
	mkdir -p $(BIN_DIR)
	cd src/sys/kernel && \
		MOTO_BIN="$(BIN_DIR)" CARGO_TARGET_DIR="$(OBJ_DIR)/kernel" \
		./build.sh $(CARGO_RELEASE)

vdso:
	mkdir -p $(BIN_DIR)
	cd src/sys/lib/rt.vdso && \
		MOTO_BIN="$(BIN_DIR)" CARGO_TARGET_DIR="$(OBJ_DIR)/vdso" \
		./build.sh $(CARGO_RELEASE)

sys-io: vdso
	mkdir -p $(BIN_DIR)
	cd src/sys/sys-io && CARGO_TARGET_DIR="$(OBJ_DIR)/sys-io" $(DO_BUILD)
	strip -o "$(BIN_DIR)/sys-io" "$(OBJ_DIR)/sys-io/$(SUB_DIR)/sys-io"

sys-init:
	mkdir -p $(BIN_DIR)
	cd src/sys/sys-init && CARGO_TARGET_DIR="$(OBJ_DIR)/sys-init" $(DO_BUILD)
	strip -o "$(BIN_DIR)/sys-init" "$(OBJ_DIR)/sys-init/$(SUB_DIR)/sys-init"

strobe:
	mkdir -p $(BIN_DIR)
	cd src/sys/strobe && CARGO_TARGET_DIR="$(OBJ_DIR)/strobe" $(DO_BUILD)
	strip -o "$(BIN_DIR)/strobe" "$(OBJ_DIR)/strobe/$(SUB_DIR)/strobe"

sys-tty:
	mkdir -p $(BIN_DIR)
	cd src/sys/sys-tty && CARGO_TARGET_DIR="$(OBJ_DIR)/sys-tty" $(DO_BUILD)
	strip -o "$(BIN_DIR)/sys-tty" "$(OBJ_DIR)/sys-tty/$(SUB_DIR)/sys-tty"

dns-resolver:
	mkdir -p $(BIN_DIR)
	cd src/sys/dns-resolver && CARGO_TARGET_DIR="$(OBJ_DIR)/dns-resolver" $(DO_BUILD)
	strip -o "$(BIN_DIR)/dns-resolver" \
		"$(OBJ_DIR)/dns-resolver/$(SUB_DIR)/dns-resolver"

sysbox:
	mkdir -p $(BIN_DIR)
	cd src/sys/tools/sysbox && CARGO_TARGET_DIR="$(OBJ_DIR)/sysbox" $(DO_BUILD)
	strip -o "$(BIN_DIR)/sysbox" "$(OBJ_DIR)/sysbox/$(SUB_DIR)/sysbox"

mdbg:
	mkdir -p $(BIN_DIR)
	cd src/sys/tools/mdbg && CARGO_TARGET_DIR="$(OBJ_DIR)/mdbg" $(DO_BUILD)
	$(MOTOR_PROGRAM_STRIP) -o "$(BIN_DIR)/mdbg" "$(OBJ_DIR)/mdbg/$(SUB_DIR)/mdbg"

systest:
	mkdir -p $(BIN_DIR)
	cd src/sys/tests/systest && CARGO_TARGET_DIR="$(OBJ_DIR)/systest" $(DO_BUILD)
	strip -o "$(BIN_DIR)/systest" "$(OBJ_DIR)/systest/$(SUB_DIR)/systest"

crossbench:
	mkdir -p $(BIN_DIR)
	cd src/sys/tests/crossbench && CARGO_TARGET_DIR="$(OBJ_DIR)/crossbench" $(DO_BUILD)
	strip -o "$(BIN_DIR)/crossbench" "$(OBJ_DIR)/crossbench/$(SUB_DIR)/crossbench"

mio-test:
	mkdir -p $(BIN_DIR)
	cd src/sys/tests/mio-test && CARGO_TARGET_DIR="$(OBJ_DIR)/mio-test" $(DO_BUILD)
	strip -o "$(BIN_DIR)/mio-test" "$(OBJ_DIR)/mio-test/$(SUB_DIR)/mio-test"

crossterm-smoke:
	mkdir -p $(BIN_DIR)
	cd src/sys/tests/crossterm-smoke && CARGO_TARGET_DIR="$(OBJ_DIR)/crossterm-smoke" $(DO_BUILD)
	strip -o "$(BIN_DIR)/crossterm-smoke" "$(OBJ_DIR)/crossterm-smoke/$(SUB_DIR)/crossterm-smoke"

tokio-tests:
	mkdir -p $(BIN_DIR)
	cd src/sys/tests/tokio-tests && CARGO_TARGET_DIR="$(OBJ_DIR)/tokio-tests" $(DO_BUILD)
	strip -o "$(BIN_DIR)/tokio-tests" "$(OBJ_DIR)/tokio-tests/$(SUB_DIR)/tokio-tests"

rush:
	mkdir -p $(BIN_DIR)
	cd src/bin/rush && CARGO_TARGET_DIR="$(OBJ_DIR)/rush" $(DO_BUILD)
	strip -o "$(BIN_DIR)/rush" "$(OBJ_DIR)/rush/$(SUB_DIR)/rush"

$(BIN_DIR)/tree: src/bin/tree
	install -D -m 755 "$<" "$@"

wg:
	mkdir -p $(BIN_DIR)
	cd src/sys/tools/wg && CC_x86_64_unknown_motor="$(MOTOR_SYSROOT)/bin/motor-clang" \
		AR_x86_64_unknown_motor=ar CARGO_TARGET_DIR="$(OBJ_DIR)/wg" $(DO_BUILD)
	strip -o "$(BIN_DIR)/wg" "$(OBJ_DIR)/wg/$(SUB_DIR)/wg"
	strip -o "$(BIN_DIR)/wg-tool" "$(OBJ_DIR)/wg/$(SUB_DIR)/wg-tool"

wg-self-test:
	mkdir -p $(BIN_DIR)
	cd src/sys/tools/wg && CC_x86_64_unknown_motor="$(MOTOR_SYSROOT)/bin/motor-clang" \
		AR_x86_64_unknown_motor=ar CARGO_TARGET_DIR="$(OBJ_DIR)/wg" $(DO_BUILD) \
		--features native-tests --bin wg-self-test
	strip -o "$(BIN_DIR)/wg-self-test" "$(OBJ_DIR)/wg/$(SUB_DIR)/wg-self-test"

russhd:
	mkdir -p $(BIN_DIR)
	cd src/bin/russhd && CARGO_TARGET_DIR="$(OBJ_DIR)/russhd" $(DO_BUILD) --bin russhd
	strip -o "$(BIN_DIR)/russhd" "$(OBJ_DIR)/russhd/$(SUB_DIR)/russhd"

ssh: russhd
	mkdir -p $(BIN_DIR)
	cd src/bin/russhd && CARGO_TARGET_DIR="$(OBJ_DIR)/russhd" $(DO_BUILD) --bin ssh
	strip -o "$(BIN_DIR)/ssh" "$(OBJ_DIR)/russhd/$(SUB_DIR)/ssh"

httpd:
	mkdir -p $(BIN_DIR)
	cd src/bin/httpd && CARGO_TARGET_DIR="$(OBJ_DIR)/httpd" $(DO_BUILD)
	strip -o "$(BIN_DIR)/httpd" "$(OBJ_DIR)/httpd/$(SUB_DIR)/httpd"

httpd-axum:
	mkdir -p $(BIN_DIR)
	cd src/bin/httpd-axum && CARGO_TARGET_DIR="$(OBJ_DIR)/httpd-axum" $(DO_BUILD) --locked
	strip -o "$(BIN_DIR)/httpd-axum" "$(OBJ_DIR)/httpd-axum/$(SUB_DIR)/httpd-axum"

kibim:
	mkdir -p $(BIN_DIR)
	cd src/bin/kibim && CARGO_TARGET_DIR="$(OBJ_DIR)/kibim" $(DO_BUILD)
	strip -o "$(BIN_DIR)/kibim" "$(OBJ_DIR)/kibim/$(SUB_DIR)/kibim"

red:
	mkdir -p $(BIN_DIR)
	cd src/bin/red && CARGO_TARGET_DIR="$(OBJ_DIR)/red" $(DO_BUILD)
	strip -o "$(BIN_DIR)/red" "$(OBJ_DIR)/red/$(SUB_DIR)/red"

rmux:
	mkdir -p $(BIN_DIR)
	cd src/bin/rmux && CARGO_TARGET_DIR="$(OBJ_DIR)/rmux" $(DO_BUILD)
	strip -o "$(BIN_DIR)/rmux" "$(OBJ_DIR)/rmux/$(SUB_DIR)/rmux"
# A test-only client (src/tests/full-test.sh); the images do not list it.
	strip -o "$(BIN_DIR)/rmux-probe" "$(OBJ_DIR)/rmux/$(SUB_DIR)/rmux-probe"

rnetbench:
	mkdir -p $(BIN_DIR)
	cd src/bin/rnetbench && CARGO_TARGET_DIR="$(OBJ_DIR)/rnetbench" $(DO_BUILD)
	strip -o "$(BIN_DIR)/rnetbench" "$(OBJ_DIR)/rnetbench/$(SUB_DIR)/rnetbench"

lorry:
	mkdir -p $(BIN_DIR)
	cd src/bin/lorry && \
		CARGO_TARGET_X86_64_UNKNOWN_MOTOR_LINKER="$(MOTOR_SYSROOT)/bin/motor-clang" \
		CARGO_TARGET_DIR="$(OBJ_DIR)/lorry" $(DO_BUILD)
	$(MOTOR_PROGRAM_STRIP) -o "$(BIN_DIR)/lorry" "$(OBJ_DIR)/lorry/$(SUB_DIR)/lorry"

installer: PACKAGER_FLAGS = --no-default-features
installer: PACKAGE_STRIP = strip
packager: PACKAGE_STRIP = $(MOTOR_PROGRAM_STRIP)
packager installer:
	mkdir -p $(BIN_DIR)
	cd src/bin/packager && \
		CARGO_TARGET_X86_64_UNKNOWN_MOTOR_LINKER="$(MOTOR_SYSROOT)/bin/motor-clang" \
		CARGO_TARGET_DIR="$(OBJ_DIR)/packager" $(DO_BUILD) --locked $(PACKAGER_FLAGS) --bin $@
	$(PACKAGE_STRIP) -o "$(BIN_DIR)/$@" "$(OBJ_DIR)/packager/$(SUB_DIR)/$@"

# ring's Git checkout generates packaged assembly on the Linux host. Curl is
# therefore cross-built by Cargo and is not part of the native Lorry surface.
curl:
	mkdir -p $(BIN_DIR)
	cd src/bin/curl && MOTO_BIN="$(BIN_DIR)" \
		CARGO_TARGET_DIR="$(OBJ_DIR)/curl" \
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

# A statically linked imager, so that the copy in vm_images/$(IMG_CMD)/tools/
# (stripped in release) runs on other Linux hosts. Only the final link gets
# crt-static; proc macros cannot. Static glibc warns about NSS functions in std
# that imager never uses.
BUILD_IMAGER = CARGO_TARGET_DIR="$(IMAGER_TARGET_DIR)" cargo rustc $(CARGO_RELEASE) \
	--bin imager -- -C target-feature=+crt-static -A linker-messages

# The native archive takes every other program from the release. Rebuild this
# checkout's payloads without rebuilding either compiler or booting a VM.
toolchain-payloads: lorry mdbg packager
	mkdir -p "$(BIN_DIR)"
	cd src/imager && ( flock 9 && $(BUILD_IMAGER) && \
		install -m 755 $(IMAGER_INSTALL_STRIP) "$(IMAGER_BIN)" "$(BIN_DIR)/imager" ) 9>"$(IMAGER_LOCK)"
	bash "$(ROOT_DIR)/src/build-scripts/toolchain-motor-inputs.sh" "$(ROOT_DIR)" "$(OBJ_DIR)" "$(IMG_CMD)" \
		"$(BIN_DIR)/motor-inputs-v1" $(addprefix "$(BIN_DIR)"/,lorry packager mdbg imager)

toolchain-archive: toolchain-payloads
	bash "$(ROOT_DIR)/src/build-scripts/toolchain-archive.sh" "$(IMG_CMD)"

# The standard image adds production networking and user programs to base, and
# takes ripgrep, tar, and zstd from the native toolchain in the assembly.
main.img: boot core sys user
	mkdir -p "$(ROOT_DIR)/vm_images/$(IMG_CMD)" && \
	rm -f "$(ROOT_DIR)/vm_images/$(IMG_CMD)/motor-os.qcow2" && \
	cd src/imager && ( flock 9 && $(BUILD_IMAGER) && \
		MOTOR_ASSEMBLY_IMAGE_ROOT="$(ASSEMBLY_IMAGE_ROOT)" \
		"$(IMAGER_BIN)" "$(ROOT_DIR)" $(IMG_CMD) motor-os.yaml ) 9>"$(IMAGER_LOCK)"
	$(INSTALL_VM_SCRIPTS)
	@echo "built the standard Motor OS image: $(ROOT_DIR)/vm_images/$(IMG_CMD)/motor-os.qcow2"

# The standard image in the raw format required by Firecracker. This remains
# explicit: default and aggregate image targets do not depend on it.
raw.img: boot core sys user
	mkdir -p "$(ROOT_DIR)/vm_images/$(IMG_CMD)" && \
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
	cd src/imager && ( flock 9 && $(BUILD_IMAGER) && \
		"$(IMAGER_BIN)" "$(ROOT_DIR)" $(IMG_CMD) motor-os-base.yaml ) 9>"$(IMAGER_LOCK)"
	$(INSTALL_VM_SCRIPTS)
	@echo "built the Motor OS base image in $(ROOT_DIR)/vm_images/$(IMG_CMD)"

clippy: vdso
	cd src/sys/sys-io && $(DO_CLIPPY)
	cd src/sys/sys-init && $(DO_CLIPPY)
	cd src/sys/strobe && $(DO_CLIPPY)
	cd src/sys/sys-tty && $(DO_CLIPPY)
	cd src/sys/dns-resolver && $(DO_CLIPPY)
	cd src/sys/tools/sysbox && $(DO_CLIPPY)
	cd src/sys/tools/mdbg && $(DO_CLIPPY)
	cd src/sys/tools/wg && CC_x86_64_unknown_motor="$(MOTOR_SYSROOT)/bin/motor-clang" \
		AR_x86_64_unknown_motor=ar $(DO_CLIPPY)
	cd src/sys/tests/systest && $(DO_CLIPPY)
	cd src/sys/tests/crossbench && $(DO_CLIPPY)
	cd src/sys/tests/mio-test && $(DO_CLIPPY)
	cd src/sys/tests/crossterm-smoke && $(DO_CLIPPY)
	cd src/sys/tests/tokio-tests && $(DO_CLIPPY)
	cd src/bin/rush && $(DO_CLIPPY)
	cd src/bin/russhd && $(DO_CLIPPY)
	cd src/bin/httpd && $(DO_CLIPPY)
	cd src/bin/httpd-axum && $(DO_CLIPPY) --locked
	cd src/bin/kibim && $(DO_CLIPPY)
	cd src/bin/red && $(DO_CLIPPY)
	cd src/bin/rmux && $(DO_CLIPPY)
	cd src/bin/rnetbench && $(DO_CLIPPY)
	cd src/bin/lorry && $(DO_CLIPPY)
	cd src/bin/packager && $(DO_CLIPPY)
	cd src/imager && CARGO_TARGET_DIR="$(IMAGER_TARGET_DIR)" cargo clippy $(CARGO_RELEASE)

clean:
	@bash src/build-scripts/clean.sh

endif
