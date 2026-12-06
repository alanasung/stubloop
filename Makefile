# Builds the interposer, the instrumented corpus and the test helper, then
# drives the Python tooling from a repo-local virtualenv.
CC := clang
UNAME := $(shell uname -s)
BUILD := build
VENV := .venv
PY := $(VENV)/bin/python
SERVICES := httpcfgd nvramd sensord upgraded eepromd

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
TARGET_CFLAGS := $(BASE_CFLAGS) -fno-builtin -U_FORTIFY_SOURCE -fno-omit-frame-pointer -fsanitize=address
COV_CFLAGS := -fsanitize-coverage=trace-pc-guard,trace-cmp

NVRAM_LIB := $(BUILD)/lib/libfwnvram.$(DYLIB_EXT)
SHIM_LIB := $(BUILD)/lib/libstubshim.$(DYLIB_EXT)
TARGETS := $(SERVICES:%=$(BUILD)/bin/%)
CMPLOG_TARGETS := $(SERVICES:%=$(BUILD)/cmplog/%)
SUPPORT_OBJS := $(BUILD)/obj/covrt.o $(BUILD)/obj/fw_util.o

.PHONY: all test eval eval-quick clean
all: $(SHIM_LIB) $(TARGETS) $(CMPLOG_TARGETS) $(BUILD)/bin/shimprobe $(VENV)/.stamp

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
	$(PY) -m pytest -q tests

eval: all
	$(PY) -m stubloop.evaluate

# Reduced budget for CI; writes to build/ and leaves results/ and the README alone.
eval-quick: all
	$(PY) -m stubloop.evaluate --execs 300 --trials 1 --out $(BUILD)/eval-quick

clean:
	rm -rf $(BUILD) results/work
