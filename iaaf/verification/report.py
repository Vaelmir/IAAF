"""Provisional verification report (D2-A). No certification claim."""

from __future__ import annotations

from dataclasses import dataclass, field

DISCLAIMER = (
    "PROVISIONAL (D2-A). Artifact integrity verification only. "
    "No execution isolation, no confidentiality, no trusted certification, "
    "no enforceable owner interrupt, no blind held-out guarantee."
)


@dataclass
class ProvisionalReport:
    round_id: str
    bundle_sha256: str
    integrity_ok: bool
    metrics: dict = field(default_factory=dict)
    decision: str = "provisional"
    disclaimer: str = DISCLAIMER

    def to_dict(self) -> dict:
        return {
            "round_id": self.round_id,
            "bundle_sha256": self.bundle_sha256,
            "integrity_ok": self.integrity_ok,
            "metrics": dict(self.metrics),
            "decision": self.decision,
            "disclaimer": self.disclaimer,
            "d2_mode": "D2-A",
        }