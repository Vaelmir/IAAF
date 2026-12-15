"""ICM integration boundary: context + assumptions + evidence levels."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List

EVIDENCE_LEVELS = ("VERIFIED", "INFERRED", "UNKNOWN", "BLOCKED", "CONTRADICTED")


@dataclass
class ICMContext:
    goal: str
    assumptions: List[str] = field(default_factory=list)
    evidence: List[dict] = field(default_factory=list)  # {level, claim, source}
    decision: str = ""
    authority_ref: str = ""

    def add_evidence(self, level: str, claim: str, source: str) -> None:
        if level not in EVIDENCE_LEVELS:
            raise ValueError(f"evidence level must be one of {EVIDENCE_LEVELS}")
        self.evidence.append({"level": level, "claim": claim, "source": source})

    def to_dict(self) -> dict:
        return {
            "goal": self.goal,
            "assumptions": list(self.assumptions),
            "evidence": list(self.evidence),
            "decision": self.decision,
            "authority_ref": self.authority_ref,
        }