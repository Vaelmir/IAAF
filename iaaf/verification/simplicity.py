"""Simplicity evaluation: measurable thresholds + mandatory human-review fallback.

Rejects tiny gains achieved through disproportionately complex changes.
The agent cannot invent its own thresholds.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class SimplicityVerdict:
    decision: str  # "keep" | "discard" | "human_review"
    reason: str


class SimplicityPolicy:
    def __init__(self, max_added_lines: int = 25, max_added_branches: int = 5,
                 min_meaningful: float = 0.0) -> None:
        self.max_added_lines = max_added_lines
        self.max_added_branches = max_added_branches
        self.min_meaningful = min_meaningful

    def evaluate(self, added_lines: int, added_branches: int,
                 readability_ok: bool, gain: float) -> SimplicityVerdict:
        complex_change = (added_lines > self.max_added_lines or
                          added_branches > self.max_added_branches or
                          not readability_ok)
        tiny_gain = gain < self.min_meaningful
        if complex_change and tiny_gain:
            return SimplicityVerdict("discard",
                                     "disproportionate complexity for tiny gain")
        if complex_change and not readability_ok:
            return SimplicityVerdict("human_review", "readability ambiguous")
        return SimplicityVerdict("keep", "within thresholds")