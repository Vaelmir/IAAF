"""Research & Promotion Engine package.

Human-in-the-loop approval gate for verified capsules: promotion decisions,
budget enforcement with owner override, and enforceable interrupt (D2-B).
"""

from __future__ import annotations

from iaaf.promotion.engine import PromotionEngine
from iaaf.promotion.models import (
    BudgetSnapshot,
    InterruptState,
    PromotionDecision,
    PromotionRecord,
)

__all__ = [
    "PromotionEngine",
    "PromotionRecord",
    "PromotionDecision",
    "BudgetSnapshot",
    "InterruptState",
]
