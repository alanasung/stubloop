# stubloop

A small closed-loop rehosting tool for user-space embedded services, built around a
quantitative rehosting-health score. The corpus is five synthetic C daemons written for this
project. **Results describe that corpus only and do not imply performance on real firmware.**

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
   compile-time `trace-cmp` instrumentation (`shim/covrt.c`).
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

## How to run

Requires macOS on Apple silicon with Xcode command-line tools and `python3`. Dependencies install
into `.venv` inside the repo.

```sh
make test   # build everything and run the test suite (under a minute after the first build)
make eval   # full evaluation, about 13 minutes; rewrites results/ and the tables below
```

Outputs: `results/results.json`, `results/health_per_iteration.png`, `results/fuzz_comparison.png`,
synthesized plans in `results/plans/`, and crash reproducers in `results/crashes/`.

## Results

<!-- results:begin -->
Rehosting health (target 80/100):

| Service | Un-rehosted | Auto | Iterations | Target met | Manual stubs |
|---|---:|---:|---:|---|---:|
| httpcfgd | 1.1 | 79.0 | 20 | no | 78.4 |
| nvramd | 1.2 | 80.6 | 5 | yes | 82.5 |
| sensord | 3.0 | 76.0 | 19 | no | 76.0 |
| upgraded | 2.3 | 78.1 | 8 | no | 82.7 |
| eepromd | 2.3 | 86.2 | 7 | yes | 86.2 |

Fuzzing (3 trials of 1200 executions per cell). Each cell: planted bugs found in any trial / median edges covered.

| Service (planted bugs) | Un-rehosted | Auto | Manual stubs |
|---|---:|---:|---:|
| httpcfgd (3) | 0 / 2 of 57 | 3 / 28 of 57 | 3 / 25 of 57 |
| nvramd (3) | 0 / 2 of 48 | 2 / 26 of 48 | 2 / 28 of 48 |
| sensord (3) | 0 / 2 of 20 | 2 / 10 of 20 | 2 / 10 of 20 |
| upgraded (2) | 0 / 2 of 26 | 1 / 10 of 26 | 1 / 17 of 26 |
| eepromd (2) | 0 / 2 of 26 | 1 / 17 of 26 | 0 / 18 of 26 |
| **Total bugs** | 0 of 13 | 9 of 13 | 8 of 13 |

Bug ids found by auto: [101, 102, 103, 201, 202, 301, 302, 401, 502]; by manual stubs: [101, 102, 103, 201, 202, 301, 302, 401]; by neither within this budget: [203, 303, 402, 501].
Saved crash inputs that re-triggered the same bug on replay: 17 of 17. Crashes not attributed to a planted bug: 0. Total evaluation time: 780 s.
<!-- results:end -->

![Health score per iteration](results/health_per_iteration.png)

![Fuzzing comparison](results/fuzz_comparison.png)

Reading these results:

- The loop brought all five services to a serving state that answers its probe, but met the
  health target on only two of five. The shortfall is the coverage component.
- Auto finding one more bug than the manual stubs is not evidence that it is better. Bug 502 is
  reachable under auto because a leftover sentinel byte declares more EEPROM registers than exist;
  the manual image declares the valid count. Manual stubs reached more edges in total.
- Auto cannot reach bugs 203, 303 and 402 as configured: it settles on a slot count of 1 and a
  firmware version of 1, and it cannot synthesize the `/proc/mtd` line format. Manual stubs can
  reach them, and bug 501 is reachable by both, but none of the four was found in this budget.

## What was verified where

| Item | Status |
|---|---|
| Build, tests and evaluation on macOS 15 (Darwin 24.6, arm64, Apple clang 14) | Run; numbers above come from this |
| Linux `LD_PRELOAD` code path in the shim, Makefile and runner | **Written but never compiled or run** |
| Docker container workflow | Not provided: Docker is not installed on the development machine |

## Limitations

- The corpus is small, synthetic and written by the author of the tool. The synthesis rules were
  developed against these same five services, with no held-out set.
- Three trials of 1200 executions per configuration is a small budget (about 20 executions per
  second under ASan on macOS). Differences of one bug are within noise, and no significance test
  was run.
- Integer comparison feedback needs recompiling the target with sanitizer coverage. Stripped
  vendor binaries would only get the library-call hooks.
- Interposition sees only calls that cross a dynamic-library boundary. Static binaries, inline
  syscalls, `openat`, MMIO through `mmap`, kernel modules and interrupts are out of scope.
- Device stubs are static byte templates. Stateful protocols and multi-step handshakes are not
  modelled, which also limits the coverage a device-driven service can show.
- The health weights and the target of 80 are design choices, not validated against an external
  measure of rehosting quality.
- Planted-bug attribution uses source markers that real targets do not have.
