"""The rehosting loop on a native build and on a foreign-architecture build under qemu-user.

Both builds are compiled from the same sources without ASan, so the only
differences are the instruction set, the C library build and the emulator.
"""
from __future__ import annotations

import argparse
import json
import platform
import shutil
import subprocess
import time
from pathlib import Path

from .corpus import SERVICES
from .health import DEFAULT_TARGET, score
from .loop import rehost
from .plan import Plan
from .runner import Platform, observe

QEMU_NAMES = ("qemu-arm-static", "qemu-arm")


def find_qemu(names: tuple[str, ...] = QEMU_NAMES) -> str:
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    raise SystemExit(f"none of {', '.join(names)} found on PATH")


def tool_version(command: list[str]) -> str:
    out = subprocess.run(command, capture_output=True, text=True).stdout
    return out.splitlines()[0] if out else "unknown"


def measure(platform_: Platform, out: Path) -> dict:
    section = {}
    for name, service in SERVICES.items():
        work = out / "work" / platform_.name / name
        baseline = observe(service, Plan(), work / "baseline", platform=platform_)
        started = time.monotonic()
        result = rehost(service, work, DEFAULT_TARGET, platform=platform_)
        seconds = time.monotonic() - started
        section[name] = {
            "unrehosted": score(baseline.observation).to_json(),
            "auto": result.best.to_json(),
            "reached_target": result.reached_target,
            "iterations": len(result.iterations),
            # Iterations after the first one that reached the final score are spent confirming it.
            "first_best_iteration": next(i.index for i in result.iterations
                                         if i.health.score >= result.best.score),
            "seconds": round(seconds, 2),
            "plan": result.plan.to_json(),
        }
        print(f"{platform_.name} {name}: {result.best.score:.1f} in {len(result.iterations)} "
              f"iterations, {seconds:.1f} s", flush=True)
    return section


def render(results: dict) -> str:
    native, emulated = results["native"], results["emulated"]
    lines = ["| Service | Native: un-rehosted / auto | Iterations | Seconds "
             "| ARM under qemu: un-rehosted / auto | Iterations | Seconds | Same plan |",
             "|---|---:|---:|---:|---:|---:|---:|---|"]
    for name in SERVICES:
        n, e = native[name], emulated[name]
        lines.append(
            f"| {name} | {n['unrehosted']['score']:.1f} / {n['auto']['score']:.1f} | {n['iterations']} "
            f"| {n['seconds']:.1f} | {e['unrehosted']['score']:.1f} / {e['auto']['score']:.1f} "
            f"| {e['iterations']} | {e['seconds']:.1f} | {'yes' if n['plan'] == e['plan'] else 'no'} |")
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path, required=True, help="native build without ASan")
    parser.add_argument("--emulated", type=Path, required=True, help="cross build for ARM")
    parser.add_argument("--sysroot", required=True, help="guest library root passed to qemu -L")
    parser.add_argument("--qemu", default=None, help="qemu-user binary (default: search PATH)")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    qemu = args.qemu or find_qemu()
    platforms = {
        "native": Platform("native", args.native.resolve(), asan=False),
        "emulated": Platform("armhf-qemu", args.emulated.resolve(), asan=False,
                             emulator=(qemu, "-L", args.sysroot)),
    }
    if args.out.exists():
        shutil.rmtree(args.out)
    args.out.mkdir(parents=True)
    results = {"meta": {"host": f"{platform.system()} {platform.machine()}",
                        "qemu": tool_version([qemu, "--version"]),
                        "clang": tool_version(["clang", "--version"])}}
    for key, platform_ in platforms.items():
        results[key] = measure(platform_, args.out)
    (args.out / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    table = render(results)
    (args.out / "table.md").write_text(table)
    print(table)


if __name__ == "__main__":
    main()
