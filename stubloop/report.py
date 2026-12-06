"""Figures and README tables generated from results.json."""
from __future__ import annotations

import re
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

INK = "#0b0b0b"
MUTED = "#52514e"
GRID = "#e4e3df"
SURFACE = "#fcfcfb"
CONFIG_COLORS = {"unrehosted": "#2a78d6", "auto": "#eb6834", "manual": "#1baf7a"}
CONFIG_LABELS = {"unrehosted": "Un-rehosted", "auto": "Auto (stubloop)", "manual": "Manual stubs"}
BEGIN_MARK = "<!-- results:begin -->"
END_MARK = "<!-- results:end -->"


def _style(ax) -> None:
    ax.set_facecolor(SURFACE)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color(GRID)
    ax.tick_params(colors=MUTED, length=0, labelsize=8)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def plot_health(results: dict, path: Path) -> None:
    services = list(results["rehosting"])
    fig, axes = plt.subplots(1, len(services), figsize=(11, 2.9), sharey=True, facecolor=SURFACE)
    target = results["meta"]["health_target"]
    for ax, name in zip(axes, services):
        history = results["rehosting"][name]["auto"]["history"]
        xs = [h["iteration"] for h in history]
        ys = [h["score"] for h in history]
        _style(ax)
        kept = [(x, y) for x, y, h in zip(xs, ys, history) if h["accepted"]]
        dropped = [(x, y) for x, y, h in zip(xs, ys, history) if not h["accepted"]]
        ax.plot(*zip(*kept), color=CONFIG_COLORS["unrehosted"], linewidth=2, zorder=2)
        ax.scatter(*zip(*kept), s=22, color=CONFIG_COLORS["unrehosted"], edgecolor=SURFACE,
                   linewidth=1, zorder=3, label="Kept")
        if dropped:
            ax.scatter(*zip(*dropped), s=22, facecolor=SURFACE, edgecolor=CONFIG_COLORS["unrehosted"],
                       linewidth=1.2, zorder=3, label="Rolled back")
        ax.axhline(target, color=MUTED, linewidth=1, linestyle=(0, (4, 3)), zorder=1)
        best = results["rehosting"][name]["auto"]["health"]["score"]
        ax.set_title(f"{name}  best {best:.1f}", fontsize=9, color=INK, loc="left")
        ax.set_xlabel("Iteration", fontsize=8, color=MUTED)
        ax.set_ylim(0, 100)
    axes[0].set_ylabel("Health score", fontsize=8, color=MUTED)
    axes[0].text(0, target + 2, f"target {target:g}", fontsize=7, color=MUTED)
    handles, labels = axes[next(i for i, n in enumerate(services)
                                if any(not h["accepted"] for h in results["rehosting"][n]["auto"]["history"]))
                           ].get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower right", ncol=2, frameon=False, fontsize=8, labelcolor=MUTED)
    fig.tight_layout(rect=(0, 0.06, 1, 1))
    fig.savefig(path, dpi=160, facecolor=SURFACE)
    plt.close(fig)


def plot_fuzzing(results: dict, path: Path) -> None:
    services = list(results["fuzzing"])
    configs = list(CONFIG_COLORS)
    fig, axes = plt.subplots(1, 2, figsize=(11, 3.2), facecolor=SURFACE)
    width = 0.26
    for index, config in enumerate(configs):
        positions = [i + (index - 1) * width for i in range(len(services))]
        bugs = [len(results["fuzzing"][s][config]["bugs_found_any_trial"]) for s in services]
        edges = [100 * results["fuzzing"][s][config]["median_edges"] / results["fuzzing"][s][config]["total_edges"]
                 for s in services]
        for ax, values in zip(axes, (bugs, edges)):
            ax.bar(positions, values, width * 0.88, color=CONFIG_COLORS[config], label=CONFIG_LABELS[config])
    for ax, title in zip(axes, ("Planted bugs found in any trial", "Median edge coverage (% of instrumented edges)")):
        _style(ax)
        ax.set_xticks(range(len(services)), services)
        ax.set_title(title, fontsize=9, color=INK, loc="left")
    axes[0].yaxis.get_major_locator().set_params(integer=True)
    axes[1].set_ylim(0, 100)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", ncol=3, frameon=False, fontsize=8, labelcolor=MUTED)
    fig.tight_layout(rect=(0, 0.08, 1, 1))
    fig.savefig(path, dpi=160, facecolor=SURFACE)
    plt.close(fig)


def render_tables(results: dict) -> str:
    meta = results["meta"]
    lines = [f"Rehosting health (target {meta['health_target']:g}/100):", "",
             "| Service | Un-rehosted | Auto | Iterations | Target met | Manual stubs |",
             "|---|---:|---:|---:|---|---:|"]
    for name, row in results["rehosting"].items():
        lines.append(f"| {name} | {row['unrehosted']['health']['score']:.1f} | {row['auto']['health']['score']:.1f} "
                     f"| {row['auto']['iterations']} | {'yes' if row['auto']['reached_target'] else 'no'} "
                     f"| {row['manual']['health']['score']:.1f} |")
    lines += ["", f"Fuzzing ({meta['trials']} trials of {meta['execs_per_campaign']} executions per cell). "
              "Each cell: planted bugs found in any trial / median edges covered.", "",
              "| Service (planted bugs) | Un-rehosted | Auto | Manual stubs |", "|---|---:|---:|---:|"]
    for name, row in results["fuzzing"].items():
        cells = [f"{len(row[c]['bugs_found_any_trial'])} / {row[c]['median_edges']:g} of {row[c]['total_edges']}"
                 for c in CONFIG_COLORS]
        lines.append(f"| {name} ({row['planted_bugs']}) | " + " | ".join(cells) + " |")
    totals = results["totals"]
    cells = [f"{totals[c]['bugs_found_any_trial']} of {totals['planted_bugs']}" for c in CONFIG_COLORS]
    lines.append("| **Total bugs** | " + " | ".join(cells) + " |")
    found = {c: sorted(b for row in results["fuzzing"].values() for b in row[c]["bugs_found_any_trial"])
             for c in CONFIG_COLORS}
    planted = sorted(b for row in results["fuzzing"].values() for b in row["bug_ids"])
    missed = [b for b in planted if b not in found["auto"] and b not in found["manual"]]
    replay = results["reproducer_replay"]
    reached = results["reachable_by_reproducer"]
    lines += ["", f"Bug ids found by auto: {found['auto']}; by manual stubs: {found['manual']}; "
              f"by neither within this budget: {missed}.",
              f"Bug ids the known reproducer triggers under each configuration (reachability, "
              f"independent of the fuzzer): un-rehosted {reached['unrehosted']}; auto {reached['auto']}; "
              f"manual stubs {reached['manual']}.",
              f"Saved crash inputs that re-triggered the same bug on replay: "
              f"{replay['confirmed']} of {replay['replayed']}. "
              f"Crashes not attributed to a planted bug: {totals['unattributed_crashes']}. "
              f"Total evaluation time: {meta['eval_seconds']:.0f} s."]
    return "\n".join(lines)


def update_readme(readme: Path, tables: str) -> None:
    text = readme.read_text()
    block = f"{BEGIN_MARK}\n{tables}\n{END_MARK}"
    pattern = re.escape(BEGIN_MARK) + r".*?" + re.escape(END_MARK)
    readme.write_text(re.sub(pattern, lambda _: block, text, flags=re.S))
