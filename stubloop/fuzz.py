"""A small coverage-guided mutational fuzzer for the rehosted services."""
from __future__ import annotations

import mmap
import os
import random
import select
import signal
import struct
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

from .corpus import Service
from .plan import Plan
from .runner import ASAN_EXIT_CODE, BIN_DIR, COV_HEADER, COV_MAP_SIZE, Sandbox

MAX_INPUT = 4096
EXEC_TIMEOUT_S = 2.0
MUTANTS_PER_PICK = 8
INTERESTING_8 = (0, 1, 0x7F, 0x80, 0xFF)
INTERESTING_16 = (0, 0x80, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFF)
INTERESTING_32 = (0, 0x7FFFFFFF, 0x80000000, 0xFFFFFFF0, 0xFFFFFFFF)


@dataclass(frozen=True)
class ExecResult:
    crashed: bool
    timed_out: bool
    bug_site: int
    edges: int  # bitmask with one bit per byte of the coverage map


class Executor:
    """Runs inputs against a service configured by `plan`.

    A service that reaches its input point becomes a fork server, so later
    executions skip process start-up. One that exits before that point, as an
    un-rehosted service does, is simply started afresh for every input.
    """

    def __init__(self, service: Service, plan: Plan, workdir: Path):
        self.sandbox = Sandbox(workdir, plan)
        self.argv = [str(BIN_DIR / service.name)]
        self.env = self.sandbox.env(traced=False)
        self.env["STUBLOOP_INPUT"] = str(self.sandbox.input_path)
        if service.fuzz_device:
            self.env["STUBLOOP_FUZZ_DEVICE"] = service.fuzz_device
        self._handle = self.sandbox.cov_path.open("r+b")
        self._map = mmap.mmap(self._handle.fileno(), COV_MAP_SIZE)
        self._server: subprocess.Popen | None = None
        self._ctl_w = self._status_r = -1
        self._startup_edges = 0

    def _guards(self) -> int:
        return COV_HEADER.unpack(self._map[:COV_HEADER.size])[1]

    def _edges(self) -> int:
        guards = self._guards()
        return int.from_bytes(self._map[COV_HEADER.size:COV_HEADER.size + guards], "little")

    def _reset_map(self) -> None:
        guards = self._guards()
        self._map[8:12] = bytes(4)  # bug_site
        self._map[COV_HEADER.size:COV_HEADER.size + guards] = bytes(guards)

    def _read_status(self, size: int) -> bytes | None:
        ready, _, _ = select.select([self._status_r], [], [], EXEC_TIMEOUT_S)
        if not ready:
            return None
        data = os.read(self._status_r, size)
        return data if len(data) == size else None

    def _stop_server(self) -> None:
        if self._server is not None:
            self._server.kill()
            self._server.wait()
            os.close(self._ctl_w)
            os.close(self._status_r)
            self._server = None

    def _start(self) -> ExecResult | None:
        """Start the target; returns a result only if it exited without serving."""
        ctl_r, ctl_w = os.pipe()
        status_r, status_w = os.pipe()
        env = dict(self.env, STUBLOOP_FORKSRV_CTL=str(ctl_r), STUBLOOP_FORKSRV_STATUS=str(status_w))
        proc = subprocess.Popen(self.argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, pass_fds=(ctl_r, status_w))
        os.close(ctl_r)
        os.close(status_w)
        self._ctl_w, self._status_r = ctl_w, status_r
        hello = self._read_status(4)
        if hello == b"HELO":
            self._server = proc
            self._startup_edges = self._edges()
            return None
        # The status pipe closes slightly before the process can be reaped.
        timed_out = False
        try:
            code = proc.wait(timeout=EXEC_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            proc.kill()
            code = proc.wait()
            timed_out = True
        os.close(ctl_w)
        os.close(status_r)
        crashed = not timed_out and (code == ASAN_EXIT_CODE or code < 0)
        bug_site = COV_HEADER.unpack(self._map[:COV_HEADER.size])[2] if crashed else 0
        return ExecResult(crashed, timed_out, bug_site, self._edges())

    def run(self, data: bytes) -> ExecResult:
        self.sandbox.input_path.write_bytes(data)
        if self._server is None:
            self._reset_map()
            exited = self._start()
            if exited is not None:
                return exited
        self._reset_map()
        os.write(self._ctl_w, struct.pack("<I", 1))
        pid_raw = self._read_status(4)
        if pid_raw is None:
            self._stop_server()
            return ExecResult(False, True, 0, self._startup_edges)
        status_raw = self._read_status(4)
        timed_out = status_raw is None
        if timed_out:
            # Killing the server also reaps the hung child's parent; restart on the next input.
            os.kill(struct.unpack("<i", pid_raw)[0], signal.SIGKILL)
            self._stop_server()
            return ExecResult(False, True, 0, self._startup_edges | self._edges())
        code = os.waitstatus_to_exitcode(struct.unpack("<i", status_raw)[0])
        crashed = code == ASAN_EXIT_CODE or code < 0
        bug_site = COV_HEADER.unpack(self._map[:COV_HEADER.size])[2] if crashed else 0
        return ExecResult(crashed, False, bug_site, self._startup_edges | self._edges())

    def close(self) -> None:
        self._stop_server()
        self._map.close()
        self._handle.close()


def mutate(data: bytes, rng: random.Random, corpus: list[bytes]) -> bytes:
    """Apply a short random stack of byte-level mutations."""
    buf = bytearray(data or b"\0")
    for _ in range(rng.randint(1, 6)):
        pos = rng.randrange(len(buf))
        choice = rng.randrange(9)
        if choice == 0:
            buf[pos] ^= 1 << rng.randrange(8)
        elif choice == 1:
            buf[pos] = rng.choice(INTERESTING_8)
        elif choice == 2:
            buf[pos] = rng.randrange(256)
        elif choice == 3:
            buf[pos] = (buf[pos] + rng.randint(-8, 8)) & 0xFF
        elif choice == 4 and pos + 2 <= len(buf):
            buf[pos:pos + 2] = struct.pack(rng.choice("<>") + "H", rng.choice(INTERESTING_16))
        elif choice == 5 and pos + 4 <= len(buf):
            buf[pos:pos + 4] = struct.pack(rng.choice("<>") + "I", rng.choice(INTERESTING_32))
        elif choice == 6:
            end = min(len(buf), pos + rng.randint(1, 64))
            buf[pos:pos] = bytes(buf[pos:end]) * rng.randint(1, 8)
        elif choice == 7 and len(buf) > 1:
            del buf[pos:pos + rng.randint(1, max(1, len(buf) // 4))]
        elif choice == 8:
            other = rng.choice(corpus)
            buf[pos:] = other[rng.randrange(len(other) or 1):]
            buf = buf or bytearray(b"\0")
    return bytes(buf[:MAX_INPUT])


@dataclass
class CampaignResult:
    service: str
    config: str
    seed: int
    execs: int = 0
    edges: int = 0
    total_edges: int = 0
    corpus_size: int = 0
    crashes: int = 0
    unattributed_crashes: int = 0
    timeouts: int = 0
    seconds: float = 0.0
    first_found: dict[int, int] = field(default_factory=dict)  # bug id -> exec number
    reproducers: dict[int, bytes] = field(default_factory=dict)

    def to_json(self) -> dict:
        return {"seed": self.seed, "execs": self.execs, "edges": self.edges,
                "total_edges": self.total_edges, "corpus_size": self.corpus_size,
                "crashes": self.crashes, "unattributed_crashes": self.unattributed_crashes,
                "timeouts": self.timeouts, "seconds": round(self.seconds, 2),
                "bugs_found": sorted(self.first_found),
                "first_found_exec": {str(k): v for k, v in sorted(self.first_found.items())}}


def run_campaign(service: Service, plan: Plan, config: str, workdir: Path,
                 execs: int, seed: int) -> CampaignResult:
    """Fuzz for a fixed number of executions, so configurations get equal effort."""
    rng = random.Random(f"{service.name}:{config}:{seed}")
    executor = Executor(service, plan, workdir)
    result = CampaignResult(service.name, config, seed)
    seen = 0
    queue: list[bytes] = []
    started = time.monotonic()

    def execute(data: bytes) -> None:
        nonlocal seen
        outcome = executor.run(data)
        result.execs += 1
        result.timeouts += outcome.timed_out
        if outcome.crashed:
            result.crashes += 1
            if outcome.bug_site in service.bugs:
                result.first_found.setdefault(outcome.bug_site, result.execs)
                known = result.reproducers.get(outcome.bug_site)
                if known is None or len(data) < len(known):
                    result.reproducers[outcome.bug_site] = data
            else:
                result.unattributed_crashes += 1
        if outcome.edges & ~seen:
            seen |= outcome.edges
            if not outcome.crashed:
                queue.append(data)

    for item in service.seeds:
        execute(item)
    queue = queue or list(service.seeds)
    while result.execs < execs:
        # Half the picks favour the newest finds, which tend to sit deepest.
        recent = queue[-max(1, len(queue) // 4):]
        parent = rng.choice(recent if rng.random() < 0.5 else queue)
        for _ in range(MUTANTS_PER_PICK):
            if result.execs >= execs:
                break
            execute(mutate(parent, rng, queue))

    result.seconds = time.monotonic() - started
    result.edges = seen.bit_count()
    result.total_edges = executor._guards()
    result.corpus_size = len(queue)
    executor.close()
    return result
