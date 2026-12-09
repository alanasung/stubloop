# stubloop

A small closed-loop rehosting tool for user-space embedded services, built around a
quantitative rehosting-health score. The main corpus is five synthetic C daemons written for this
project, run natively and as 32-bit ARM builds under qemu-user. Two stock services from a public
OpenWrt release image are also rehosted under qemu-user, for health measurement only. **Fuzzing
results describe the synthetic corpus only and do not imply performance on real firmware.**

## Problem

Embedded daemons often exit at start-up when they run off their original board: `/dev` nodes,
ioctls, NVRAM keys and config files are missing. Writing stubs by hand is slow, and "it stopped
crashing" is a weak signal of whether a rehosted service is usable for security analysis.

## Approach

1. **Interposer** (`shim/stubshim.c`). A preloaded library hooks `open`, `fopen`, `stat`, `access`,
   `read`, `ioctl`, `nvram_get`, `strcmp`, `strncmp` and the socket calls. Paths under `/dev`,
   `/proc`, `/sys`, `/etc/fw` and `/var/fw` resolve only inside a per-run sandbox, each failed
   hardware operation is traced, and binds are forced to an ephemeral loopback port.
2. **Closed loop** (`stubloop/loop.py`, `synth.py`). Run the service, read the trace, synthesize
   stubs, re-run, and roll back changes that do not help. Unknown values are served as sentinels;
   when the program compares a sentinel with the value it wants, that comparison reveals the
   answer (magic numbers, board names, config keys, a CRC). Integer comparisons come from
   compile-time `trace-cmp` instrumentation (`shim/covrt.c`) in an unoptimised build of each
   target (`build/cmplog/`); health and fuzzing use the regular `-O1` build. Further rules:
   - Operands that are a sentinel plus a bounded offset (range checks compiled to `n - 17 > -17`)
     or a promoted sentinel (a 16-bit field zero-extended to 32 bits) are decoded too.
   - A sentinel line handed to `sscanf` reveals the format string. The loop writes a line that
     the format parses, with each string field set to a short sentinel so that a later `strcmp`
     reveals its wanted value. This is how `/proc/mtd` is synthesized.
   - Once a service serves, every integer field that the program checked against a constant is
     grown by doubling and then bisection. A value is kept only if health holds and every
     previously covered edge is still covered; a rejection is re-run once before it counts. This
     picks the largest accepted slot or channel count rather than the first legal one.
3. **Health score** (0-100, `stubloop/health.py`):

   | Component | Points | Earned when |
   |---|---:|---|
   | Started | 20 | still running at the end of the observation window |
   | Serving | 20 | reached its listen socket or device main loop |
   | Handled | 20 | answered a benign service-specific probe correctly |
   | Hardware clean | 10 | share of distinct hardware operations that succeeded |
   | Coverage | 30 | share of instrumented edges reached by a benign workload |

4. **Fuzzing evaluation** (`stubloop/fuzz.py`). A coverage-guided mutational fuzzer with an
   fork server feeds ASan-instrumented targets through a local socketpair or a stubbed device, so
   no network traffic leaves the process. It compares three configurations with equal execution budgets: no stubs, stubs synthesized by
   the loop, and a hand-written stub set (`stubloop/manual.py`). The corpus has 13 planted
   memory-safety bugs. Crash inputs are reproducers only.
5. **Foreign-architecture runs** (`stubloop/emulated.py`). The same sources are cross-compiled for
   32-bit ARM (`armv7-a`, hard float, glibc) and run under `qemu-arm` with `-L` pointing at the ARM
   libraries. The interposer is cross-compiled too and handed to the guest's dynamic linker with
   `qemu-arm -E LD_PRELOAD=...`. A native build without ASan is the comparison.
6. **A real root filesystem** (`stubloop/squashfs.py`, `stubloop/firmware.py`). An OpenWrt release
   image is downloaded from a pinned URL and checked against its SHA-256. The SquashFS 4.0 root
   filesystem is located by its superblock, carved out and extracted by a reader in this repo
   (gzip, LZMA and xz; unsafe names rejected, no device nodes created). Each service then runs
   from the extracted tree through `qemu-arm` inside a bubblewrap container (user namespace, root
   mounted read-only, uid 0 inside). The image's C library is musl, so the interposer is rebuilt
   against musl headers; for these runs `/tmp` and `/var` are virtual too, so each run gets its own
   runtime tree. The services are only started and sent one benign request; they are not fuzzed.

## How to run

Requires `clang` with AddressSanitizer and `python3`, on macOS (Apple silicon, Xcode command-line
tools) or Linux. Dependencies install into `.venv` inside the repo.

```sh
make test        # build everything and run the test suite
make eval        # full evaluation; rewrites results/ and the tables below
make eval-quick  # 1 trial of 300 executions per cell, written to build/eval-quick/
```

Linux only (these run in CI on `ubuntu-latest`):

```sh
make emulated    # loop on native and qemu-user ARM builds; needs gcc-arm-linux-gnueabihf, qemu-user
make firmware    # download, extract and rehost the OpenWrt services; also needs bubblewrap and
                 # unprivileged user namespaces (sysctl kernel.apparmor_restrict_unprivileged_userns=0)
```

`make firmware` downloads about 9 MB (the image and the musl source) into `build/`; nothing is
committed.

Outputs: `results/results.json`, `results/health_per_iteration.png`, `results/fuzz_comparison.png`,
synthesized plans in `results/plans/`, and crash reproducers in `results/crashes/`.

## Results

<!-- results:begin -->
Rehosting health (target 80/100):

| Service | Un-rehosted | Auto | Iterations | Target met | Manual stubs |
|---|---:|---:|---:|---|---:|
| httpcfgd | 1.1 | 79.0 | 20 | no | 78.4 |
| nvramd | 1.2 | 82.5 | 7 | yes | 82.5 |
| sensord | 3.0 | 76.0 | 24 | no | 76.0 |
| upgraded | 2.3 | 82.7 | 25 | yes | 82.7 |
| eepromd | 2.3 | 86.2 | 7 | yes | 86.2 |

Fuzzing (3 trials of 1200 executions per cell). Each cell: planted bugs found in any trial / median edges covered.

| Service (planted bugs) | Un-rehosted | Auto | Manual stubs |
|---|---:|---:|---:|
| httpcfgd (3) | 0 / 2 of 57 | 3 / 28 of 57 | 3 / 25 of 57 |
| nvramd (3) | 0 / 2 of 48 | 2 / 32 of 48 | 2 / 28 of 48 |
| sensord (3) | 0 / 2 of 20 | 2 / 11 of 20 | 2 / 10 of 20 |
| upgraded (2) | 0 / 2 of 26 | 1 / 17 of 26 | 1 / 17 of 26 |
| eepromd (2) | 0 / 2 of 26 | 1 / 17 of 26 | 0 / 18 of 26 |
| **Total bugs** | 0 of 13 | 9 of 13 | 8 of 13 |

Bug ids found by auto: [101, 102, 103, 201, 202, 301, 302, 401, 502]; by manual stubs: [101, 102, 103, 201, 202, 301, 302, 401]; by neither within this budget: [203, 303, 402, 501].
Bug ids the known reproducer triggers under each configuration (reachability, independent of the fuzzer): un-rehosted []; auto [101, 102, 103, 201, 202, 203, 301, 302, 303, 401, 402, 501, 502]; manual stubs [101, 102, 103, 201, 202, 203, 301, 302, 303, 401, 402, 501].
Saved crash inputs that re-triggered the same bug on replay: 17 of 17. Crashes not attributed to a planted bug: 0. Total evaluation time: 852 s.
<!-- results:end -->

![Health score per iteration](results/health_per_iteration.png)

![Fuzzing comparison](results/fuzz_comparison.png)

Reading these results:

- Compared with the first round (same machine, compiler, budget and seeds): health rose on `nvramd`
  (80.6 to 82.5) and `upgraded` (78.1 to 82.7), so the target is now met on three of five services
  instead of two. `httpcfgd` (79.0), `sensord` (76.0) and `eepromd` (86.2) did not change. The
  manual stub sets also meet the target on three of five; auto now equals manual on four
  services and is slightly above it on `httpcfgd` (79.0 against 78.4).
- The two misses are coverage-bound, not stub-bound: both services earn the full 70 points for the
  other components under auto and manual stubs alike. `sensord`'s benign workload is one static
  device frame repeated, which exercises one of three frame types.
- What changed most is reachability. In the first round auto settled on 1 NVRAM slot, firmware
  version 1 and no `/proc/mtd`, so bugs 203, 303 and 402 could not fire. Now the known reproducer
  for every one of the 13 planted bugs triggers under the auto plan, and 12 under the manual plan.
  Two of these are accidents of the sentinel rather than learned values: bug 303 needs
  `fw_version >= 2`, and that field is still the sentinel `0x87868584` because the loop never
  serves a frame that makes `sensord` compare it; bug 502 is reachable because the register-count
  byte is still the sentinel `0x83` (131 registers, where the manual image declares 8).
- Fuzzing did not improve: auto still finds 9 of 13 and manual 8 of 13, with the same bug ids as in
  the first round. Bugs 203, 303, 402 and 501 are reachable under both configurations but were not
  found in 3 x 1200 executions. Each needs a specific value that byte mutation of the seeds rarely
  produces: `IDX 16` exactly (203), a type-3 frame with more than 16 non-zero name bytes (303), a
  section whose offset is at most 4096 but whose end is past it (402), and a `WRITE` payload of
  more than 32 hex digits (501). Auto's extra bug, 502, is still the sentinel accident above, so
  9 against 8 is not evidence that auto is better.
- Auto's summed median edge coverage rose from 91 to 105 of 177 (manual: 98), mostly on `nvramd`
  (26 to 32 of 48) and `upgraded` (10 to 17 of 26).
- The loop is slower: each iteration now runs the service twice (once for comparison feedback, once
  for health), and boundary searches add iterations, for example 25 on `upgraded` instead of 8.
  The second-round evaluation took 1220 s instead of 780 s, on a machine that was also running
  other work.
- The tables above were re-run after the health probe was changed to read each reply to the end
  (see the emulation results below). Every number in them is unchanged; only the total time
  differs (852 s, on an otherwise idle machine).

### Native versus ARM under qemu-user

GitHub Actions run 48141650901, job `emulated-arm` (Ubuntu 26.04 x86_64, Ubuntu clang 21.1.8,
qemu-arm 10.2.1), both builds without ASan, 3 trials each. These come from different builds than
the macOS ASan table above, so small differences between the two tables are expected.

| Service | Health, native | Health, ARM under qemu | Iterations, both | Median loop time native / qemu (s) |
|---|---:|---:|---:|---|
| httpcfgd | 78.57 (all 3) | 78.57 (all 3) | 20 | 1.6 / 2.5 |
| nvramd | 83.04 | 83.04 | 7 | 0.4 / 0.7 |
| sensord | 76.0 | 76.0 | 24 | 8.5 / 11.3 |
| upgraded | 83.2 | 83.2 | 25 | 3.3 / 4.4 |
| eepromd | 86.8 | 86.8 | 7 | 0.4 / 0.7 |

- Health and iteration counts were identical in all six runs of each service, and in this run the
  learned plans were too. In the previous run (48125474416) `sensord`'s plans differed between
  trials in the fill pattern of `/dev/sensor0`, on both platforms, with the same health.
- Emulation made each loop 1.3 to 1.8 times slower.
- Emulation exposed a fault in the measurement. Before the probe was fixed, `nvramd` scored 59.13
  under qemu in 3 of 3 trials against 83.04 natively (run 48120192275): the probe closed after the
  first reply, and the slower emulated daemon was killed by SIGPIPE writing later replies. The probe
  now reads until the service closes. A single earlier trial had scored 83.04, so one trial would
  have hidden this.

### Services from an OpenWrt image

Run 48141650901, job `firmware-arm`. Image: OpenWrt 25.12.6, ipq40xx, GL.iNet GL-B1300 sysupgrade
file (8,127,013 bytes). The SquashFS starts at byte 3,452,360 and is 4,550,988 bytes (xz, 256 KiB
blocks, 1,216 inodes); extraction gave 868 files (14,968,011 bytes), 128 directories and 219 symbolic
links, and skipped one device node (`/dev/console`). Release binaries carry no coverage
instrumentation, so the coverage term is 0 and the highest attainable score is 70.

| Service | Runtime mounts | Un-rehosted | Auto | Iterations | Serving | Answered probe | Stubs |
|---|---|---:|---:|---:|---|---|---:|
| dropbear | with / without | 60.0 | 70.0 | 2 | yes | yes | 9 |
| uhttpd | with / without | 60.0 | 60.0 | 1 | yes | yes | 0 |

- Both services served and answered the benign probe (`dropbear`'s SSH banner, `uhttpd`'s `200` for
  `/`) before the loop changed anything. The loop added `/var/run` and eight `/proc` files that
  `dropbear` reads, which is all of its gain (hardware-clean 0 to 10). `uhttpd` touched no virtual
  path, so it earns no hardware-clean points.
- "Runtime mounts" are the host's null and random devices, a fresh `/proc` and a tmpfs on `/tmp`.
  They made no difference for these two services: `dropbear` uses `getrandom`, and the interposer
  already gives each run its own `/tmp` and `/var`.
- These two were chosen because they are simple. Services that need `ubus`, `procd` or
  configuration generated by init scripts were not tried; they are where this approach is expected
  to struggle.

## What was verified where

| Item | Where | Status |
|---|---|---|
| Build, `make test`, `make eval` | macOS 15 (Darwin 24.6, arm64), Apple clang 14.0.3, development machine | Run; the tables above come from this |
| Build and `make test` (95 tests) | GitHub Actions `macos-latest` (Darwin 25.6, arm64, Apple clang 21.0) | Passing in CI |
| Build and `make test` (95 tests), Linux `LD_PRELOAD` path | GitHub Actions `ubuntu-latest` (x86_64, Ubuntu clang 21.1) | Passing in CI |
| Reduced evaluation (`make eval-quick`, 1 trial of 300 executions) | GitHub Actions `ubuntu-latest` | Runs to completion; results uploaded as a CI artifact, not used in the tables above |
| Loop on ARM builds under qemu-user, 3 trials, against native | GitHub Actions `ubuntu-latest` (`emulated-arm`) | Run; tables above |
| SquashFS reader against `mksquashfs` (gzip, xz) | GitHub Actions `ubuntu-latest` (`firmware-arm`) | Passing in CI; skipped on macOS |
| OpenWrt extraction and rehosting under qemu-user | GitHub Actions `ubuntu-latest` (`firmware-arm`) | Run; table above |
| Docker container workflow | none | Not provided |

Two portability problems only showed up in CI, and both are fixed:

- On Linux, clang links the ASan runtime into the executable, and its `strcmp` interceptor does not
  call the next definition, so the preloaded shim never saw string comparisons. ASan's optional
  `__sanitizer_weak_hook_strcmp`/`strncmp` callbacks are now defined in `shim/covrt.c`, which is
  linked into the target; a definition in the preloaded shim is not picked up.
- Clang 21 compiles the EEPROM checksum test `~crc != stored` into `(crc ^ stored) != -1`, which
  hides the operand from `trace-cmp`, so `eepromd` never got past its checksum. Comparison feedback
  now comes from an `-O0` build of each target.

## Relation to full-system rehosting

Full-system rehosting, as in PANDA (a QEMU-based whole-system emulator with record/replay and
analysis plugins) and the tools built on it, boots the image's own kernel in an emulated machine and
models the peripherals the kernel expects. stubloop works one level up:

| | Full-system emulation | stubloop |
|---|---|---|
| What runs | The image's kernel, init system and all services | One user-space service per run |
| CPU | Emulated machine | Host CPU, or qemu-user translating one process |
| System calls | Handled by the emulated guest kernel | Passed to the host kernel (natively or by qemu-user) |
| Where the environment is faked | Device models below the kernel | Library calls interposed in the process |
| Observation | Every instruction and memory access, without source | Hooked library calls; compare and edge feedback only for targets built from source |
| What it cannot see | Little, at a much higher cost per run | Kernel drivers, MMIO, interrupts, static binaries, raw syscalls, other processes |

The interposition approach is cheap to iterate (a run is under a second here) and needs no kernel or
board model, but anything below the C library is out of reach, and a service that depends on other
services (an IPC bus, a configuration daemon) has to have them stubbed or started by hand.

## Limitations

- The corpus is small, synthetic and written by the author of the tool. The synthesis rules were
  developed against these same five services, with no held-out set. The second-round rules were
  motivated by specific misses on these services, even though each is written as a general rule.
- Three trials of 1200 executions per configuration is a small budget (about 20 executions per
  second under ASan on macOS). Differences of one bug are within noise, and no significance test
  was run.
- Integer comparison feedback needs recompiling the target with sanitizer coverage, and now an
  extra unoptimised build. Stripped vendor binaries would only get the library-call hooks.
- Decoding handles a sentinel, a sentinel plus an offset of up to 64, and zero- or sign-extended
  sentinels. Other encodings, such as the XOR that clang 21 makes of the CRC check at `-O1`, are
  not recovered; the unoptimised build avoids that one case.
- The boundary search prefers the largest value that keeps health and coverage. That suits
  capacity fields; it is a design choice, not something the program states. Fields covered by a
  checksum cannot be searched, and fields with no upper check are searched up to 65536.
- Lines synthesized from a `scanf` format get the placeholder `1` for every number; only string
  fields are refined. Scan sets with ranges are treated as literal characters.
- Interposition sees only calls that cross a dynamic-library boundary. Static binaries, inline
  syscalls, `openat`, MMIO through `mmap`, kernel modules and interrupts are out of scope.
- Device stubs are static byte templates. Stateful protocols and multi-step handshakes are not
  modelled, which also limits the coverage a device-driven service can show.
- The health weights and the target of 80 are design choices, not validated against an external
  measure of rehosting quality.
- Planted-bug attribution uses source markers that real targets do not have.
- Emulation is user-mode only: system calls reach the host kernel, so `/proc`, `/sys` and device
  drivers are the host's unless the interposer virtualises them. One ISA (32-bit ARM, little-endian)
  was tested; big-endian MIPS, the other common router class, was not, because Ubuntu 26.04 has no
  MIPS cross toolchain. Planted bugs were not checked under emulation (those builds have no ASan).
- The OpenWrt part covers two simple services from one image, health only. The SquashFS reader
  handles version 4.0 with gzip, LZMA or xz; not LZO, LZ4, zstd, extended attributes, or other
  filesystems (JFFS2, UBIFS, CPIO). Init scripts and UCI configuration are not replayed, and a
  service that starts other programs would need `binfmt_misc` for qemu to follow it.
