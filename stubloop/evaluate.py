"""End-to-end evaluation: rehost each service, fuzz three configurations, report."""
from __future__ import annotations

import argparse
import json
import multiprocessing
import os
import platform
import shutil
import statistics
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

from .corpus import SERVICES, TOTAL_BUGS
from .fuzz import CampaignResult, Executor, run_campaign
from .health import DEFAULT_TARGET, score
from .loop import rehost
from .manual import MANUAL_PLANS
from .plan import Plan
from .report import plot_fuzzing, plot_health, render_tables, update_readme
from .runner import REPO, observe

RESULTS = REPO / "results"
CONFIGS = ("unrehosted", "auto", "manual")


def _campaign(job: tuple) -> CampaignResult:
    name, config, plan, trial, execs, work = job
    workdir = work / "fuzz" / f"{name}-{config}-{trial}"
    return run_campaign(SERVICES[name], plan, config, workdir, execs, trial)


def rehost_all(target: float, out: Path) -> tuple[dict, dict]:
    work = out / "work"
    section, plans = {}, {}
    for name, service in SERVICES.items():
        baseline = observe(service, Plan(), work / "rehost" / name / "baseline")
        started = time.monotonic()
        auto = rehost(service, work / "rehost" / name, target)
        seconds = time.monotonic() - started
        manual_plan = MANUAL_PLANS[name]()
        manual = observe(service, manual_plan, work / "rehost" / name / "manual")
        plans[name] = {"unrehosted": Plan(), "auto": auto.plan, "manual": manual_plan}
        section[name] = {
            "unrehosted": {"health": score(baseline.observation).to_json()},
            "auto": {"health": auto.best.to_json(), "reached_target": auto.reached_target,
                     "iterations": len(auto.iterations), "seconds": round(seconds, 2),
                     "stubs": auto.plan.stub_count(),
                     "history": [i.to_json() for i in auto.iterations]},
            "manual": {"health": score(manual.observation).to_json(), "stubs": manual_plan.stub_count()},
        }
        (out / "plans").mkdir(parents=True, exist_ok=True)
        (out / "plans" / f"{name}.auto.json").write_text(auto.plan.dumps() + "\n")
        print(f"rehost {name}: {auto.best.score:.1f} in {len(auto.iterations)} iterations", flush=True)
    return section, plans


def replay_reproducers(campaigns: list[CampaignResult], plans: dict, out: Path) -> dict:
    """Save the smallest crashing input per bug and confirm it reproduces from a fresh start."""
    smallest: dict[tuple[str, str, int], bytes] = {}
    for campaign in campaigns:
        for bug, data in campaign.reproducers.items():
            key = (campaign.service, campaign.config, bug)
            if key not in smallest or len(data) < len(smallest[key]):
                smallest[key] = data
    outcome: dict[str, bool] = {}
    for (name, config, bug), data in sorted(smallest.items()):
        workdir = out / "work" / "replay" / f"{name}-{config}-{bug}"
        executor = Executor(SERVICES[name], plans[name][config], workdir)
        result = executor.run(data)
        executor.close()
        crash_dir = out / "crashes" / name
        crash_dir.mkdir(parents=True, exist_ok=True)
        (crash_dir / f"{config}-bug{bug}.bin").write_bytes(data)
        outcome[f"{name}/{config}/{bug}"] = result.crashed and result.bug_site == bug
    return outcome


def reachability(plans: dict, out: Path) -> dict:
    """Planted bugs that the known reproducer triggers under each configuration.

    This separates "the stubs make the bug reachable" from "the fuzzer found it
    within the budget".
    """
    reached: dict[str, list[int]] = {config: [] for config in CONFIGS}
    for name, service in SERVICES.items():
        for config in CONFIGS:
            for bug, data in sorted(service.reproducers.items()):
                workdir = out / "work" / "reach" / f"{name}-{config}-{bug}"
                executor = Executor(service, plans[name][config], workdir)
                result = executor.run(data)
                executor.close()
                if result.crashed and result.bug_site == bug:
                    reached[config].append(bug)
    return reached


def aggregate(campaigns: list[CampaignResult]) -> tuple[dict, dict]:
    fuzzing: dict = {}
    for name, service in SERVICES.items():
        fuzzing[name] = {"planted_bugs": len(service.bugs), "bug_ids": sorted(service.bugs)}
        for config in CONFIGS:
            runs = sorted((c for c in campaigns if c.service == name and c.config == config),
                          key=lambda c: c.seed)
            found = sorted({bug for c in runs for bug in c.first_found})
            fuzzing[name][config] = {
                "median_edges": statistics.median(c.edges for c in runs),
                "min_edges": min(c.edges for c in runs),
                "max_edges": max(c.edges for c in runs),
                "total_edges": runs[0].total_edges,
                "bugs_found_any_trial": found,
                "mean_bugs_per_trial": round(statistics.mean(len(c.first_found) for c in runs), 2),
                "unattributed_crashes": sum(c.unattributed_crashes for c in runs),
                "timeouts": sum(c.timeouts for c in runs),
                "trials": [c.to_json() for c in runs],
            }
    totals: dict = {"planted_bugs": TOTAL_BUGS,
                    "unattributed_crashes": sum(c.unattributed_crashes for c in campaigns)}
    for config in CONFIGS:
        totals[config] = {
            "bugs_found_any_trial": sum(len(fuzzing[n][config]["bugs_found_any_trial"]) for n in SERVICES),
            "median_edges_sum": sum(fuzzing[n][config]["median_edges"] for n in SERVICES),
            "total_edges_sum": sum(fuzzing[n][config]["total_edges"] for n in SERVICES),
        }
    return fuzzing, totals


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execs", type=int, default=1200, help="executions per fuzzing campaign")
    parser.add_argument("--trials", type=int, default=3, help="independent campaigns per configuration")
    parser.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) - 2))
    parser.add_argument("--target", type=float, default=DEFAULT_TARGET, help="health target")
    parser.add_argument("--out", type=Path, default=RESULTS,
                        help="output directory; the README tables are only rewritten for the default")
    args = parser.parse_args()
    out = args.out.resolve()

    started = time.monotonic()
    shutil.rmtree(out / "crashes", ignore_errors=True)  # only this run's reproducers may remain
    rehosting, plans = rehost_all(args.target, out)
    jobs = [(name, config, plans[name][config], trial, args.execs, out / "work")
            for name in SERVICES for config in CONFIGS for trial in range(args.trials)]
    with multiprocessing.get_context("spawn").Pool(args.jobs) as pool:
        campaigns = []
        for campaign in pool.imap_unordered(_campaign, jobs):
            campaigns.append(campaign)
            print(f"fuzz {campaign.service}/{campaign.config}/{campaign.seed}: "
                  f"{campaign.edges} edges, bugs {sorted(campaign.first_found)}", flush=True)
    replays = replay_reproducers(campaigns, plans, out)
    reached = reachability(plans, out)
    fuzzing, totals = aggregate(campaigns)

    compiler = subprocess.run(["clang", "--version"], capture_output=True, text=True).stdout.splitlines()[0]
    results = {
        "meta": {
            "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "os": f"{platform.system()} {platform.release()} {platform.machine()}",
            "compiler": compiler, "python": platform.python_version(),
            "corpus": "synthetic, self-written; results do not imply performance on real firmware",
            "health_target": args.target, "trials": args.trials, "execs_per_campaign": args.execs,
            "jobs": args.jobs, "eval_seconds": round(time.monotonic() - started, 1),
        },
        "rehosting": rehosting, "fuzzing": fuzzing, "totals": totals,
        "reproducer_replay": {"replayed": len(replays), "confirmed": sum(replays.values()), "cases": replays},
        "reachable_by_reproducer": reached,
    }
    (out / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    plot_health(results, out / "health_per_iteration.png")
    plot_fuzzing(results, out / "fuzz_comparison.png")
    readme = REPO / "README.md"
    if readme.exists() and out == RESULTS:
        update_readme(readme, render_tables(results))
    print(render_tables(results))
    print(f"eval finished in {results['meta']['eval_seconds']} s")


if __name__ == "__main__":
    main()
