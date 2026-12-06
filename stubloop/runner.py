"""Launching targets under the shim and observing a single run."""
from __future__ import annotations

import functools
import mmap
import os
import platform
import shutil
import socket
import struct
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from .corpus import Service
from .health import Observation
from .plan import Plan
from .trace import Event, read_trace

REPO = Path(__file__).resolve().parents[1]
BIN_DIR = REPO / "build" / "bin"
# Unoptimised builds for comparison feedback: optimisation can fold a comparison
# into arithmetic that hides the operand, as in `~crc != stored`.
CMPLOG_DIR = REPO / "build" / "cmplog"
LIB_DIR = REPO / "build" / "lib"
COV_MAP_SIZE = 1 << 16
COV_HEADER = struct.Struct("<IIiI")
ASAN_EXIT_CODE = 99
OBSERVE_WINDOW_S = 2.5
MIN_DEVICE_READS = 3


@functools.lru_cache(maxsize=1)
def asan_runtime() -> str:
    name = "libclang_rt.asan_osx_dynamic.dylib"
    return subprocess.run(["clang", f"-print-file-name={name}"], check=True,
                          capture_output=True, text=True).stdout.strip()


def base_env() -> dict[str, str]:
    env = {"PATH": os.environ.get("PATH", ""),
           "ASAN_OPTIONS": f"exitcode={ASAN_EXIT_CODE}:detect_leaks=0:symbolize=0:abort_on_error=0"}
    if platform.system() == "Darwin":
        # ASan must come first: only then does the shim's strcmp hook wrap ASan's
        # interceptor instead of being bypassed by it.
        env["DYLD_INSERT_LIBRARIES"] = f"{asan_runtime()}:{LIB_DIR / 'libstubshim.dylib'}"
    else:
        env["LD_PRELOAD"] = str(LIB_DIR / "libstubshim.so")
        env["ASAN_OPTIONS"] += ":verify_asan_link_order=0"
    return env


class Sandbox:
    """A private root, plan file and coverage map for one configuration of a target."""

    def __init__(self, workdir: Path, plan: Plan):
        self.workdir = workdir
        if workdir.exists():
            shutil.rmtree(workdir)
        self.root = workdir / "root"
        self.root.mkdir(parents=True)
        plan.materialize(self.root)
        self.plan_path = workdir / "plan.tsv"
        self.plan_path.write_text(plan.render())
        self.trace_path = workdir / "trace.log"
        self.cov_path = workdir / "cov.map"
        self.cov_path.write_bytes(bytes(COV_MAP_SIZE))
        self.input_path = workdir / "input.bin"

    def env(self, traced: bool) -> dict[str, str]:
        env = base_env()
        env.update(STUBLOOP_ROOT=str(self.root), STUBLOOP_PLAN=str(self.plan_path),
                   STUBLOOP_COV=str(self.cov_path))
        if traced:
            env["STUBLOOP_TRACE"] = str(self.trace_path)
        return env


def _read_map(cov_path: Path) -> tuple[bytes, int, int]:
    with cov_path.open("rb") as handle:
        mem = mmap.mmap(handle.fileno(), COV_MAP_SIZE, prot=mmap.PROT_READ)
        _, guards, bug_site, _ = COV_HEADER.unpack(mem[: COV_HEADER.size])
        hits = mem[COV_HEADER.size: COV_HEADER.size + guards]
        mem.close()
    return hits, guards, bug_site


def read_coverage(cov_path: Path) -> tuple[int, int, int]:
    """Return (edges hit, total edges, active planted-bug id) from a coverage map."""
    hits, guards, bug_site = _read_map(cov_path)
    return sum(hits), guards, bug_site


def covered_edges(cov_path: Path) -> frozenset[int]:
    """Indices of the edges hit in a coverage map."""
    hits, _, _ = _read_map(cov_path)
    return frozenset(i for i, hit in enumerate(hits) if hit)


@dataclass
class RunResult:
    observation: Observation
    events: list[Event]
    exit_code: int | None
    edge_set: frozenset[int] = frozenset()


def _listen_port(events: list[Event]) -> int | None:
    for event in events:
        if event.kind == "listen":
            return int(event.fields[1], 16)
    return None


def _tcp_probe(port: int, request: bytes, expect: bytes) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1.0) as conn:
            conn.settimeout(1.0)
            conn.sendall(request)
            return expect in conn.recv(4096)
    except OSError:
        return False


def hardware_counts(events: list[Event]) -> tuple[int, int]:
    """Count distinct hardware operations attempted and those still failing at last sight."""
    outcome: dict[tuple[str, ...], bool] = {}
    for event in events:
        if event.kind in ("fs_hit", "fs_miss"):
            outcome[("fs", event.fields[1])] = event.kind == "fs_hit"
        elif event.kind in ("ioctl_hit", "ioctl_miss"):
            outcome[("ioctl", event.fields[0])] = event.kind == "ioctl_hit"
        elif event.kind in ("nvram_hit", "nvram_miss"):
            outcome[("nvram", event.fields[0])] = event.kind == "nvram_hit"
    return len(outcome), sum(1 for ok in outcome.values() if not ok)


def _run(binary: Path, service: Service, sandbox: Sandbox) -> tuple[bool, bool, int, list[Event]]:
    """Start the service, probe it once it is ready, and return (survived, request_ok, exit code, events)."""
    proc = subprocess.Popen([str(binary)], env=sandbox.env(traced=True),
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    status_path = sandbox.root / service.status_path.lstrip("/") if service.status_path else None
    deadline = time.monotonic() + OBSERVE_WINDOW_S
    port = None
    ready = False
    while time.monotonic() < deadline and proc.poll() is None and not ready:
        time.sleep(0.02)
        if status_path:
            ready = status_path.exists() and status_path.stat().st_size > 0
        else:
            port = _listen_port(read_trace(sandbox.trace_path))
            ready = port is not None

    request_ok = False
    if ready and proc.poll() is None:
        if status_path:
            time.sleep(0.1)
            request_ok = service.expect in status_path.read_bytes()
        else:
            request_ok = _tcp_probe(port, service.probe, service.expect)
            for seed in service.seeds:  # benign workload, so coverage reflects more than one request
                _tcp_probe(port, seed, b"")
        time.sleep(0.05)

    survived = proc.poll() is None
    if survived:
        proc.kill()
    exit_code = proc.wait()
    return survived, request_ok, exit_code, read_trace(sandbox.trace_path)


def observe(service: Service, plan: Plan, workdir: Path, feedback: bool = False) -> RunResult:
    """Run the service once under `plan`, probe it, and summarise what happened.

    With `feedback`, the same run is first made with the unoptimised comparison
    build, whose events are returned for synthesis; health always comes from the
    regular build that is also fuzzed.
    """
    feedback_events = None
    if feedback:
        *_, feedback_events = _run(CMPLOG_DIR / service.name, service, Sandbox(workdir / "cmplog", plan))
    sandbox = Sandbox(workdir / "run", plan)
    survived, request_ok, exit_code, events = _run(BIN_DIR / service.name, service, sandbox)
    if service.status_path:
        device_reads = sum(1 for e in events if e.kind == "serve" and e.fields[0].startswith("read:"))
        serving = device_reads >= MIN_DEVICE_READS
    else:
        serving = _listen_port(events) is not None
    attempted, failed = hardware_counts(events)
    edges, total, _ = read_coverage(sandbox.cov_path)
    observation = Observation(survived=survived, serving=serving, request_ok=request_ok,
                              hw_attempted=attempted, hw_failed=failed,
                              edges=edges, total_edges=total)
    return RunResult(observation, events if feedback_events is None else feedback_events,
                     None if survived else exit_code, covered_edges(sandbox.cov_path))
