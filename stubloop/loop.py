"""The closed rehosting loop: observe, synthesise, re-run, keep what helps."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .corpus import Service
from .health import DEFAULT_TARGET, Health, score
from .plan import Plan
from .runner import observe
from .synth import Change, alternatives, reactive_changes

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
    best: Health | None = None
    tried: set[str] = set()
    pending: list[Change] = []
    is_exploratory = False
    one_at_a_time = False
    iterations: list[Iteration] = []

    for index in range(max_iterations):
        run = observe(service, trial_plan, workdir / "observe")
        health = score(run.observation)

        fresh = [c for c in reactive_changes(run.events) if c.key not in tried]
        # Passing one check often exposes the next unmet demand, which lowers the
        # hardware-clean component even though the service got further.
        deeper = bool(fresh) or run.observation.edges > current_edges
        if current is None:
            accepted = True
        elif is_exploratory:
            accepted = deeper or health.score > current.score + REGRESSION_TOLERANCE
        else:
            accepted = deeper or health.score >= current.score - REGRESSION_TOLERANCE
        iterations.append(Iteration(index, health, accepted, [c.description for c in pending]))

        if accepted:
            accepted_plan, current, current_edges = trial_plan, health, run.observation.edges
            if best is None or health.score > best.score:
                best, best_plan = health, trial_plan
        else:
            # A rejected batch may hide one good change, so retry singly from here on.
            one_at_a_time = True
            fresh = []

        if accepted and health.score >= target and not fresh:
            break

        if one_at_a_time:
            fresh = fresh[:1]
        is_exploratory = not fresh
        if is_exploratory:
            fresh = [c for c in alternatives(accepted_plan) if c.key not in tried][:1]
        if not fresh:
            break

        trial_plan = accepted_plan.clone()
        for change in fresh:
            change.apply(trial_plan)
            tried.add(change.key)
        pending = fresh

    return RehostResult(service.name, best_plan, best, best.score >= target, iterations)
