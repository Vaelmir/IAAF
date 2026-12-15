"""Research & Promotion Engine data models.

Implements the human-in-the-loop approval gate from the proof-carrying
autonomy roadmap (Phase 5):

- Promotion decision (approve/reject/pending) bound to a verified capsule,
  requiring owner token.
- Budget enforcement with owner override capability.
- Enforceable interrupt (D2-B): stop request + owner-token-cleared stop.

The promotion engine is the final trust boundary: no change is merged into
the trunk unless a verified capsule has been reviewed and approved by the
owner/operator holding the owner token.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


class PromotionDecision:
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


ALL_PROMOTION_DECISIONS = (PromotionDecision.PENDING,
                           PromotionDecision.APPROVED,
                           PromotionDecision.REJECTED)


@dataclass
class PromotionRecord:
    """A promotion decision for a verified capsule.

    Bound to a capsule_id/experiment_id. Records whether the owner/operator
    approved or rejected promoting the experiment's changes to trunk, with
    the owner token used, reason, and timestamp.
    """

    schema: str = "iaaf.promotion.v1"
    promotion_id: str = ""
    capsule_id: str = ""
    experiment_id: str = ""
    decision: str = PromotionDecision.PENDING
    owner_token: str = ""  # hash of the token used (not the raw token)
    reason: str = ""
    created_at: str = ""
    created_by: str = ""
    reviewed_at: str | None = None
    reviewed_by: str | None = ""

    def to_dict(self) -> dict:
        return {
            "schema": self.schema,
            "promotion_id": self.promotion_id,
            "capsule_id": self.capsule_id,
            "experiment_id": self.experiment_id,
            "decision": self.decision,
            "owner_token": self.owner_token,
            "reason": self.reason,
            "created_at": self.created_at,
            "created_by": self.created_by,
            "reviewed_at": self.reviewed_at,
            "reviewed_by": self.reviewed_by,
        }


@dataclass
class BudgetSnapshot:
    """Snapshot of budget state at a point in time."""

    rounds_used: int = 0
    rounds_cap: int = 50
    rounds_remaining: int = 50
    eval_runtime_total_s: float = 0.0
    elapsed_total_s: float = 0.0
    wallclock_cap_s: int | None = None
    exhausted: bool = False
    tokens_estimate: int = 0
    cost_estimate: float = 0.0

    def to_dict(self) -> dict:
        return {
            "rounds_used": self.rounds_used,
            "rounds_cap": self.rounds_cap,
            "rounds_remaining": self.rounds_remaining,
            "eval_runtime_total_s": self.eval_runtime_total_s,
            "elapsed_total_s": self.elapsed_total_s,
            "wallclock_cap_s": self.wallclock_cap_s,
            "exhausted": self.exhausted,
            "tokens_estimate": self.tokens_estimate,
            "cost_estimate": self.cost_estimate,
        }


@dataclass
class InterruptState:
    """Enforceable interrupt state (D2-B)."""

    stop_requested: bool = False
    stop_file: str = ""
    owner_token_required: bool = True
    cleared_by: str | None = None
    cleared_at: str | None = None

    def to_dict(self) -> dict:
        return {
            "stop_requested": self.stop_requested,
            "stop_file": self.stop_file,
            "owner_token_required": self.owner_token_required,
            "cleared_by": self.cleared_by,
            "cleared_at": self.cleared_at,
        }
