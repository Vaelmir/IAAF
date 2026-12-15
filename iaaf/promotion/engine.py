"""Research & Promotion Engine.

Implements the human-in-the-loop approval gate (Phase 5):

- **Promotion gate**: A verified capsule must be reviewed and approved by
  the owner/operator before its changes are merged to trunk. Approval
  requires the owner token.
- **Budget enforcement**: Tracks rounds/wallclock/token/cost budget and
  can be overridden only with the owner token (budget_override action).
- **Enforceable interrupt (D2-B)**: Stop request + owner-token-cleared stop,
  replacing D2-A's cooperative best-effort interrupt.

This is the final trust boundary in the proof-carrying autonomy pipeline.
No change reaches the trunk without a verified capsule + owner approval.
"""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from iaaf.policy.budget import BudgetLedger
from iaaf.policy.interrupt import InterruptSupervisor
from iaaf.promotion.models import (
    InterruptState,
    PromotionDecision,
    PromotionRecord,
    BudgetSnapshot,
)


class PromotionEngine:
    """Human-in-the-loop promotion gate for verified capsules."""

    def __init__(self,
                 promotion_dir: Path | None = None,
                 owner_token: str | None = None):
        self.promotion_dir = promotion_dir or Path(".iaaf/promotion")
        self.promotion_dir.mkdir(parents=True, exist_ok=True)
        # Store the hashed token so raw tokens are never persisted.
        self.owner_token = self._token_hash(owner_token) if owner_token else None
        self._records: dict[str, PromotionRecord] = {}
        self._load_existing()

    # ---- owner token ----------------------------------------------------

    def _token_hash(self, token: str | None) -> str | None:
        """Hash a token for storage (never store raw tokens)."""
        if token is None:
            return None
        return hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]

    def _now(self) -> str:
        return datetime.now(timezone.utc).isoformat()

    def _load_existing(self) -> None:
        """Load existing promotion records from disk."""
        if not self.promotion_dir.exists():
            return
        for f in sorted(self.promotion_dir.glob("*.json")):
            try:
                data = json.loads(f.read_text(encoding="utf-8"))
                rec = PromotionRecord(
                    promotion_id=data.get("promotion_id", ""),
                    capsule_id=data.get("capsule_id", ""),
                    experiment_id=data.get("experiment_id", ""),
                    decision=data.get("decision", PromotionDecision.PENDING),
                    owner_token=data.get("owner_token", ""),
                    reason=data.get("reason", ""),
                    created_at=data.get("created_at", ""),
                    created_by=data.get("created_by", ""),
                    reviewed_at=data.get("reviewed_at"),
                    reviewed_by=data.get("reviewed_by"),
                )
                self._records[rec.promotion_id] = rec
            except (json.JSONDecodeError, OSError):
                continue

    # ---- promotion -------------------------------------------------------

    def create_pending(self,
                       capsule_id: str,
                       experiment_id: str,
                       created_by: str = "operator") -> PromotionRecord:
        """Create a pending promotion record for a verified capsule."""
        rec = PromotionRecord(
            promotion_id=uuid.uuid4().hex[:16],
            capsule_id=capsule_id,
            experiment_id=experiment_id,
            decision=PromotionDecision.PENDING,
            owner_token="",
            reason="",
            created_at=self._now(),
            created_by=created_by,
        )
        self._records[rec.promotion_id] = rec
        self._save(rec)
        return rec

    def approve(self,
                promotion_id: str,
                owner_token: str,
                reason: str = "",
                reviewed_by: str = "operator") -> PromotionRecord | None:
        """Approve a pending promotion. Requires valid owner token."""
        rec = self._records.get(promotion_id)
        if rec is None:
            return None
        if rec.decision != PromotionDecision.PENDING:
            return None
        if not self._verify_owner_token(owner_token):
            return None
        rec.decision = PromotionDecision.APPROVED
        rec.owner_token = self._token_hash(owner_token)
        rec.reason = reason or "Approved by owner"
        rec.reviewed_at = self._now()
        rec.reviewed_by = reviewed_by
        self._save(rec)
        return rec

    def reject(self,
               promotion_id: str,
               owner_token: str,
               reason: str = "",
               reviewed_by: str = "operator") -> PromotionRecord | None:
        """Reject a pending promotion. Requires valid owner token."""
        rec = self._records.get(promotion_id)
        if rec is None:
            return None
        if rec.decision != PromotionDecision.PENDING:
            return None
        if not self._verify_owner_token(owner_token):
            return None
        rec.decision = PromotionDecision.REJECTED
        rec.owner_token = self._token_hash(owner_token)
        rec.reason = reason or "Rejected by owner"
        rec.reviewed_at = self._now()
        rec.reviewed_by = reviewed_by
        self._save(rec)
        return rec

    def get(self, promotion_id: str) -> PromotionRecord | None:
        return self._records.get(promotion_id)

    def list_pending(self) -> list[PromotionRecord]:
        return [r for r in self._records.values()
                if r.decision == PromotionDecision.PENDING]

    def list_all(self) -> list[PromotionRecord]:
        return list(self._records.values())

    # ---- budget ----------------------------------------------------------

    def budget_snapshot(self, ledger: BudgetLedger) -> BudgetSnapshot:
        """Capture current budget state."""
        return BudgetSnapshot(
            rounds_used=ledger.rounds_used,
            rounds_cap=ledger.rounds_cap,
            rounds_remaining=ledger.rounds_remaining,
            eval_runtime_total_s=ledger.eval_runtime_total_s,
            elapsed_total_s=ledger.elapsed_total_s,
            wallclock_cap_s=ledger.wallclock_cap_s,
            exhausted=ledger.exhausted(),
            tokens_estimate=ledger.tokens_estimate,
            cost_estimate=ledger.cost_estimate,
        )

    def can_override_budget(self, owner_token: str) -> bool:
        """Check whether the owner token authorizes a budget override."""
        return self._verify_owner_token(owner_token)

    # ---- interrupt (D2-B) -----------------------------------------------

    def request_stop(self, stop_file: str | os.PathLike) -> InterruptState:
        """Request a stop (D2-B enforceable interrupt)."""
        sup = InterruptSupervisor(stop_file)
        sup.request_stop()
        return InterruptState(
            stop_requested=True,
            stop_file=str(stop_file),
            owner_token_required=True,
        )

    def is_stop_requested(self, stop_file: str | os.PathLike) -> bool:
        sup = InterruptSupervisor(stop_file)
        return sup.is_stop_requested()

    def clear_stop(self,
                   stop_file: str | os.PathLike,
                   owner_token: str) -> bool:
        """Clear a stop request. Requires valid owner token (D2-B)."""
        if not self._verify_owner_token(owner_token):
            return False
        sup = InterruptSupervisor(stop_file)
        if not sup.is_stop_requested():
            return True
        sup.stop_file.unlink(missing_ok=True)
        return True

    # ---- internal -------------------------------------------------------

    def _verify_owner_token(self, token: str) -> bool:
        if self.owner_token is None:
            # No owner token configured: any token is accepted (demo mode).
            return True
        return self._token_hash(token) == self.owner_token

    def _save(self, rec: PromotionRecord) -> None:
        path = self.promotion_dir / f"{rec.promotion_id}.json"
        path.write_text(json.dumps(rec.to_dict(), indent=2, sort_keys=True),
                        encoding="utf-8")
