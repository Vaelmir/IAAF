"""Charter: goal, target, direction, thresholds, scope, constraints, disclosures."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List


DISCLOSURES_D2A = [
    "D2-A provides artifact integrity verification only.",
    "D2-A does NOT provide execution isolation.",
    "D2-A does NOT provide confidentiality of held-out data.",
    "D2-A does NOT provide trusted certification; results are provisional.",
    "D2-A does NOT guarantee enforceable owner interrupt (cooperative, best-effort).",
    "Blind held-out validation is NOT guaranteed under D2-A.",
]


@dataclass
class Charter:
    goal: str
    target: str
    direction: str  # "higher" or "lower"
    delta_min: float
    epsilon0: float = 1e-9
    rounds: int = 50
    eval_timeout_s: int = 60
    preferred_min_s: int = 10
    preferred_max_s: int = 45
    scope_globs: List[str] = field(default_factory=lambda: ["target.*"])
    d2_mode: str = "D2-A"
    disclosures: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.direction not in ("higher", "lower"):
            raise ValueError("direction must be 'higher' or 'lower'")
        if self.delta_min <= 0:
            raise ValueError("delta_min must be > 0")
        if self.epsilon0 < 0:
            raise ValueError("epsilon0 must be >= 0")
        if not self.disclosures:
            self.disclosures = list(DISCLOSURES_D2A)

    @property
    def sign(self) -> int:
        """+1 when higher is better, -1 when lower is better."""
        return 1 if self.direction == "higher" else -1