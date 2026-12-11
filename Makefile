# Builds the interposer, the instrumented corpus and the test helper, then
# drives the Python tooling from a repo-local virtualenv.
CC := clang
UNAME := $(shell uname -s)
BUILD := build
# ASAN=0 builds without AddressSanitizer, for health measurements only.
ASAN := 1
# CROSS=<gnu triplet> cross-compiles for Linux on another architecture, without
# ASan, e.g. `make cross CROSS=arm-linux-gnueabihf`. Needs that triplet's gcc
# cross toolchain for headers, libraries and the linker.
CROSS :=
VENV := .venv
PY := $(VENV)/bin/python
SERVICES := httpcfgd nvramd sensord upgraded eepromd

ifeq ($(CROSS),arm-linux-gnueabihf)
  CROSS_ARCH_FLAGS := -march=armv7-a -mfpu=vfpv3-d16 -mfloat-abi=hard
endif
ifneq ($(CROSS),)
  UNAME := Linux
  ASAN := 0
  CC := clang --target=$(CROSS) $(CROSS_ARCH_FLAGS)
  # covrt.c defines every coverage callback; there is no clang runtime for the target.
  COV_LINK := -fno-sanitize-link-runtime
endif

ifeq ($(UNAME),Darwin)
  DYLIB_EXT := dylib
  SHARED = -dynamiclib -install_name @rpath/$(notdir $@)
  SHIM_LINK := -L$(BUILD)/lib -lfwnvram -Wl,-rpath,@loader_path
  TARGET_RPATH := -Wl,-rpath,@executable_path/../lib
else
  DYLIB_EXT := so
  SHARED = -shared -fPIC
  SHIM_LINK := -ldl
  TARGET_RPATH := -Wl,-rpath,'$$ORIGIN/../lib'
endif

BASE_CFLAGS := -std=c11 -D_DEFAULT_SOURCE -D_DARWIN_C_SOURCE -g -O1 -Wall -Wextra -Icorpus/include -Ishim
# -fno-builtin keeps strcmp/memcpy as real calls so the shim and ASan can see them.
TARGET_CFLAGS := $(BASE_CFLAGS) -fno-builtin -U_FORTIFY_SOURCE -fno-omit-frame-pointer
ifeq ($(ASAN),1)
  TARGET_CFLAGS += -fsanitize=address
endif
COV_CFLAGS := -fsanitize-coverage=trace-pc-guard,trace-cmp $(COV_LINK)

NVRAM_LIB := $(BUILD)/lib/libfwnvram.$(DYLIB_EXT)
SHIM_LIB := $(BUILD)/lib/libstubshim.$(DYLIB_EXT)
TARGETS := $(SERVICES:%=$(BUILD)/bin/%)
CMPLOG_TARGETS := $(SERVICES:%=$(BUILD)/cmplog/%)
SUPPORT_OBJS := $(BUILD)/obj/covrt.o $(BUILD)/obj/fw_util.o

.PHONY: all binaries test eval eval-quick emulated firmware clean
all: binaries $(VENV)/.stamp
binaries: $(SHIM_LIB) $(TARGETS) $(CMPLOG_TARGETS) $(BUILD)/bin/shimprobe

$(VENV)/.stamp: requirements.txt
	python3 -m venv $(VENV)
	$(PY) -m pip install --quiet --disable-pip-version-check -r requirements.txt
	touch $@

$(NVRAM_LIB): corpus/libfwnvram.c corpus/include/fw.h
	@mkdir -p $(@D)
	$(CC) $(BASE_CFLAGS) $(SHARED) $< -o $@

$(SHIM_LIB): shim/stubshim.c corpus/include/fw.h $(NVRAM_LIB)
	@mkdir -p $(@D)
	$(CC) $(BASE_CFLAGS) $(SHARED) $< -o $@ $(SHIM_LINK)

$(BUILD)/obj/covrt.o: shim/covrt.c shim/covrt.h
	@mkdir -p $(@D)
	$(CC) $(TARGET_CFLAGS) -c $< -o $@

$(BUILD)/obj/fw_util.o: corpus/fw_util.c corpus/include/fw.h
	@mkdir -p $(@D)
	$(CC) $(TARGET_CFLAGS) -c $< -o $@

$(BUILD)/bin/%: corpus/%.c corpus/include/fw.h $(SUPPORT_OBJS) $(NVRAM_LIB)
	@mkdir -p $(@D)
	$(CC) $(TARGET_CFLAGS) $(COV_CFLAGS) $< $(SUPPORT_OBJS) -o $@ -L$(BUILD)/lib -lfwnvram $(TARGET_RPATH)

# Comparison-feedback builds, unoptimised so comparisons reach trace-cmp as written.
$(BUILD)/cmplog/%: corpus/%.c corpus/include/fw.h $(SUPPORT_OBJS) $(NVRAM_LIB)
	@mkdir -p $(@D)
	$(CC) $(TARGET_CFLAGS) -O0 $(COV_CFLAGS) $< $(SUPPORT_OBJS) -o $@ -L$(BUILD)/lib -lfwnvram $(TARGET_RPATH)

$(BUILD)/bin/shimprobe: tests/shimprobe.c corpus/include/fw.h $(SUPPORT_OBJS) $(NVRAM_LIB)
	@mkdir -p $(@D)
	$(CC) $(TARGET_CFLAGS) $(COV_CFLAGS) $< $(SUPPORT_OBJS) -o $@ -L$(BUILD)/lib -lfwnvram $(TARGET_RPATH)

test: all
	$(PY) -m pytest -q -o faulthandler_timeout=300 tests

eval: all
	$(PY) -m stubloop.evaluate

# Reduced budget for CI; writes to build/ and leaves results/ and the README alone.
eval-quick: all
	$(PY) -m stubloop.evaluate --execs 300 --trials 1 --out $(BUILD)/eval-quick

# Linux only: the loop on native and on qemu-user-emulated ARM builds, both without
# ASan. Needs the arm-linux-gnueabihf gcc cross toolchain and qemu-user.
emulated: all
	$(MAKE) binaries BUILD=$(BUILD)/plain ASAN=0
	$(MAKE) binaries BUILD=$(BUILD)/armhf CROSS=arm-linux-gnueabihf
	$(PY) -m stubloop.emulated --native $(BUILD)/plain --emulated $(BUILD)/armhf \
		--sysroot /usr/arm-linux-gnueabihf --out $(BUILD)/emulated

# Linux only: extract an OpenWrt image and run the loop on two of its services
# under qemu-user in a bubblewrap container. The interposer is built against musl
# headers with the arm-linux-gnueabihf gcc, since the image's C library is musl.
MUSL_VERSION := 1.2.5
MUSL_SHA256 := a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4
MUSL_DIR := $(BUILD)/musl
FW_CC := arm-linux-gnueabihf-gcc
QEMU_ARM := $(firstword $(wildcard /usr/bin/qemu-arm-static /usr/bin/qemu-arm))

$(MUSL_DIR)/include/stdio.h:
	@mkdir -p $(MUSL_DIR)/src
	curl -fsSL -o $(MUSL_DIR)/musl.tar.gz https://musl.libc.org/releases/musl-$(MUSL_VERSION).tar.gz
	echo "$(MUSL_SHA256)  $(MUSL_DIR)/musl.tar.gz" | sha256sum -c -
	tar xzf $(MUSL_DIR)/musl.tar.gz -C $(MUSL_DIR)/src
	$(MAKE) -C $(MUSL_DIR)/src/musl-$(MUSL_VERSION) ARCH=arm prefix=$(abspath $(MUSL_DIR)) install-headers

$(BUILD)/firmware/libstubshim.so: shim/stubshim.c corpus/include/fw.h $(MUSL_DIR)/include/stdio.h
	@mkdir -p $(@D)
	$(FW_CC) -nostdinc -isystem $(MUSL_DIR)/include -std=c11 -g -O1 -Wall -Wextra -Icorpus/include \
		-fPIC -shared -nostdlib -fno-stack-protector -U_FORTIFY_SOURCE $< -o $@ -lgcc

firmware: all $(BUILD)/firmware/libstubshim.so
	$(PY) -m stubloop.firmware --dir $(BUILD)/firmware --shim $(BUILD)/firmware/libstubshim.so \
		--qemu $(QEMU_ARM) --out $(BUILD)/firmware/results

clean:
	rm -rf $(BUILD) results/work
