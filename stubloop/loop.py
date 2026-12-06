"""The closed rehosting loop: observe, synthesise, re-run, keep what helps."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .corpus import Service
from .health import DEFAULT_TARGET, Health, score
from .plan import Plan
from .runner import observe
from .synth import BoundarySearch, Change, alternatives, boundary_searches, reactive_changes

MAX_ITERATIONS = 40
# Coverage jitters slightly between runs of a timing-dependent daemon.
REGRESSION_TOLERANCE = 1.0


@dataclass
class Iteration:
    index: int
    health: Health
    accepted: bool
    applied: list[str]

    def to_json(self) -> dict:
        return {"iteration": self.index, "accepted": self.accepted,
                "applied": self.applied, **self.health.to_json()}


@dataclass
class RehostResult:
    service: str
    plan: Plan
    best: Health
    reached_target: bool
    iterations: list[Iteration] = field(default_factory=list)


def rehost(service: Service, workdir: Path, target: float = DEFAULT_TARGET,
           max_iterations: int = MAX_ITERATIONS) -> RehostResult:
    accepted_plan = best_plan = Plan()
    trial_plan = accepted_plan
    current: Health | None = None
    current_edges = 0
    current_edge_set: frozenset[int] = frozenset()
    best: Health | None = None
    tried: set[str] = set()
    pending: list[Change] = []
    is_exploratory = False
    one_at_a_time = False
    searched: set[tuple[str, int]] = set()
    search: BoundarySearch | None = None
    search_value: int | None = None
    confirming = False
    # Reactive changes that were rejected but that the program keeps demanding.
    held: dict[str, Change] = {}
    demanded: set[str] = set()
    iterations: list[Iteration] = []

    for index in range(max_iterations):
        run = observe(service, trial_plan, workdir / "observe", feedback=True)
        health = score(run.observation)

        reactive = reactive_changes(run.events)
        fresh = [c for c in reactive if c.key not in tried]
        # Passing one check often exposes the next unmet demand, which lowers the
        # hardware-clean component even though the service got further.
        deeper = bool(fresh) or run.observation.edges > current_edges
        if current is None:
            accepted = True
        elif search_value is not None:
            # A larger capacity should add behaviour, not replace it: the candidate must
            # keep the service as healthy and reach every edge it reached before. New
            # demands from a broken value do not count as progress.
            accepted = (health.score >= current.score - REGRESSION_TOLERANCE
                        and run.edge_set >= current_edge_set)
            if not accepted and not confirming:
                # One noisy run must not end a search: a rejection is re-run once.
                iterations.append(Iteration(index, health, False, [c.description for c in pending]))
                confirming = True
                continue
            confirming = False
            search.record(search_value, accepted)
        elif is_exploratory:
            accepted = deeper or health.score > current.score + REGRESSION_TOLERANCE
        else:
            accepted = deeper or health.score >= current.score - REGRESSION_TOLERANCE
        iterations.append(Iteration(index, health, accepted, [c.description for c in pending]))

        if accepted:
            accepted_plan, current, current_edges = trial_plan, health, run.observation.edges
            current_edge_set = run.edge_set
            demanded = {c.key for c in reactive}
            for change in pending:
                held.pop(change.key, None)
            # Ties go to the later plan, which keeps boundary-search results.
            if best is None or health.score >= best.score or search_value is not None:
                best, best_plan = health, trial_plan
        else:
            if search_value is None and not is_exploratory:
                held.update((c.key, c) for c in pending)
                # A rejected batch may hide one good change, so retry singly from here on.
                one_at_a_time = True
            fresh = []

        if one_at_a_time:
            fresh = fresh[:1]
        search_value = None
        is_exploratory = False
        keys = [c.key for c in fresh]
        if not fresh and current.started and current.serving:
            # Nothing reactive left on a serving service: search the ranges of checked fields.
            search, search_value = _next_search(accepted_plan, search, searched)
            if search_value is not None:
                fresh = [search.change(search_value)]
                keys = [fresh[0].key]
        if not fresh:
            still_held = [c for k, c in held.items() if k in demanded]
            if current.score >= target and not still_held:
                break
            is_exploratory = True
            fresh, keys = _exploratory_step(accepted_plan, tried, still_held)
        if not fresh:
            break

        trial_plan = accepted_plan.clone()
        for change in fresh:
            change.apply(trial_plan)
        tried.update(keys)
        pending = fresh

    return RehostResult(service.name, best_plan, best, best.score >= target, iterations)


def _exploratory_step(plan: Plan, tried: set[str],
                      held: list[Change]) -> tuple[list[Change], list[str]]:
    """The next lower-confidence guess, first together with the held reactive changes.

    A change the program asked for can fail only because something else in the
    environment is still wrong (a partition table that is now parsed, on a flash
    whose guessed size is too small), so each guess is also tried with it.
    """
    for change in alternatives(plan):
        combined = f"held+{change.key}"
        if held and combined not in tried:
            return [change, *held], [combined]
        if change.key not in tried:
            return [change], [change.key]
    return [], []


def _next_search(plan: Plan, search: BoundarySearch | None,
                 searched: set[tuple[str, int]]) -> tuple[BoundarySearch | None, int | None]:
    """Continue the active boundary search, or start one on a field not yet searched."""
    while True:
        if search is not None:
            value = search.next_value()
            if value is not None:
                return search, value
        candidates = [s for s in boundary_searches(plan) if (s.source, s.offset) not in searched]
        if not candidates:
            return None, None
        search = candidates[0]
        searched.add((search.source, search.offset))
