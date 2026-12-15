"""Hypothesis record: one falsifiable hypothesis per round."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Hypothesis:
    round_id: str
    statement: str
    predicted_direction: str  # "higher" or "lower"
    predicted_delta: float
    falsifier: str = ""  # condition under which this hypothesis is refuted

    def to_dict(self) -> dict:
        return {
            "round_id": self.round_id,
            "statement": self.statement,
            "predicted_direction": self.predicted_direction,
            "predicted_delta": self.predicted_delta,
            "falsifier": self.falsifier,
        }