"""The rehosting health metric."""
from __future__ import annotations

from dataclasses import asdict, dataclass

WEIGHT_STARTED = 20.0
WEIGHT_SERVING = 20.0
WEIGHT_HANDLED = 20.0
WEIGHT_HW_CLEAN = 10.0
WEIGHT_COVERAGE = 30.0
DEFAULT_TARGET = 80.0


@dataclass(frozen=True)
class Observation:
    """What one observed run of a service established."""

    survived: bool  # still running at the end of the window, no crash or fatal exit
    serving: bool  # reached its listen socket or device main loop
    request_ok: bool  # answered the service-specific benign probe correctly
    hw_attempted: int  # distinct hardware-dependent operations attempted
    hw_failed: int  # distinct operations that failed
    edges: int
    total_edges: int


@dataclass(frozen=True)
class Health:
    started: float
    serving: float
    handled: float
    hw_clean: float
    coverage: float

    @property
    def score(self) -> float:
        return self.started + self.serving + self.handled + self.hw_clean + self.coverage

    def to_json(self) -> dict:
        return {"score": round(self.score, 2), **{k: round(v, 2) for k, v in asdict(self).items()}}


def score(obs: Observation) -> Health:
    # A run with no hardware activity proves nothing about hardware health, so it earns nothing.
    clean = 1.0 - obs.hw_failed / obs.hw_attempted if obs.hw_attempted else 0.0
    coverage = obs.edges / obs.total_edges if obs.total_edges else 0.0
    return Health(
        started=WEIGHT_STARTED if obs.survived else 0.0,
        serving=WEIGHT_SERVING if obs.serving else 0.0,
        handled=WEIGHT_HANDLED if obs.request_ok else 0.0,
        hw_clean=WEIGHT_HW_CLEAN * clean,
        coverage=WEIGHT_COVERAGE * coverage,
    )
