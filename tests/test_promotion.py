"""Tests for the Research & Promotion Engine (Phase 5)."""

from __future__ import annotations

import json
import unittest
from pathlib import Path
import tempfile

from iaaf.promotion.engine import PromotionEngine
from iaaf.promotion.models import (
    PromotionDecision,
    PromotionRecord,
    BudgetSnapshot,
    InterruptState,
)


class TestPromotionModels(unittest.TestCase):
    """Promotion record serialization."""

    def test_promotion_record_to_dict(self):
        rec = PromotionRecord(
            promotion_id="promo-001",
            capsule_id="cap-001",
            experiment_id="exp-001",
            decision=PromotionDecision.APPROVED,
            owner_token="abc123",
            reason="Looks good",
            created_at="2026-12-07T09:30:00.000Z",
            created_by="operator",
            reviewed_at="2026-12-07T09:35:00.000Z",
            reviewed_by="alice",
        )
        d = rec.to_dict()
        self.assertEqual(d["schema"], "iaaf.promotion.v1")
        self.assertEqual(d["promotion_id"], "promo-001")
        self.assertEqual(d["decision"], "approved")
        self.assertEqual(d["reviewed_by"], "alice")


class TestBudgetSnapshot(unittest.TestCase):
    """Budget snapshot serialization."""

    def test_to_dict(self):
        snap = BudgetSnapshot(
            rounds_used=5, rounds_cap=50, rounds_remaining=45,
            eval_runtime_total_s=120.5, elapsed_total_s=300.0,
            wallclock_cap_s=600, exhausted=False,
            tokens_estimate=1000, cost_estimate=0.05,
        )
        d = snap.to_dict()
        self.assertEqual(d["rounds_used"], 5)
        self.assertEqual(d["rounds_remaining"], 45)
        self.assertFalse(d["exhausted"])


class TestInterruptState(unittest.TestCase):
    """Interrupt state serialization."""

    def test_to_dict(self):
        st = InterruptState(
            stop_requested=True,
            stop_file=".iaaf/STOP",
            owner_token_required=True,
            cleared_by="alice",
            cleared_at="2026-12-07T09:40:00.000Z",
        )
        d = st.to_dict()
        self.assertTrue(d["stop_requested"])
        self.assertTrue(d["owner_token_required"])
        self.assertEqual(d["cleared_by"], "alice")


class TestPromotionEngine(unittest.TestCase):
    """Promotion engine end-to-end."""

    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp())

    def test_create_pending(self):
        engine = PromotionEngine(
            promotion_dir=self.tmpdir / "promo",
            owner_token="secret-token",
        )
        rec = engine.create_pending(
            capsule_id="cap-001",
            experiment_id="exp-001",
            created_by="operator",
        )
        self.assertEqual(rec.decision, PromotionDecision.PENDING)
        self.assertEqual(rec.capsule_id, "cap-001")
        self.assertEqual(rec.experiment_id, "exp-001")
        self.assertEqual(rec.owner_token, "")

    def test_approve_with_valid_token(self):
        engine = PromotionEngine(
            promotion_dir=self.tmpdir / "promo",
            owner_token="secret-token",
        )
        rec = engine.create_pending("cap-001", "exp-001", "operator")
        updated = engine.approve(rec.promotion_id, "secret-token",
                                 reason="Good result", reviewed_by="alice")
        self.assertIsNotNone(updated)
        self.assertEqual(updated.decision, PromotionDecision.APPROVED)
        self.assertEqual(updated.reviewed_by, "alice")
        self.assertIsNotNone(updated.reviewed_at)

    def test_approve_with_invalid_token_fails(self):
        engine = PromotionEngine(
            promotion_dir=self.tmpdir / "promo",
            owner_token="secret-token",
        )
        rec = engine.create_pending("cap-001", "exp-001", "operator")
        updated = engine.approve(rec.promotion_id, "wrong-token",
                                 reason="x", reviewed_by="alice")
        self.assertIsNone(updated)
        # Still pending
        rec2 = engine.get(rec.promotion_id)
        self.assertEqual(rec2.decision, PromotionDecision.PENDING)

    def test_reject_with_valid_token(self):
        engine = PromotionEngine(
            promotion_dir=self.tmpdir / "promo",
            owner_token="secret-token",
        )
        rec = engine.create_pending("cap-001", "exp-001", "operator")
        updated = engine.reject(rec.promotion_id, "secret-token",
                                reason="Bad result", reviewed_by="bob")
        self.assertIsNotNone(updated)
        self.assertEqual(updated.decision, PromotionDecision.REJECTED)

    def test_cannot_approve_twice(self):
        engine = PromotionEngine(
            promotion_dir=self.tmpdir / "promo",
            owner_token="secret-token",
        )
        rec = engine.create_pending("cap-001", "exp-001", "operator")
        engine.approve(rec.promotion_id, "secret-token", reason="good", reviewed_by="alice")
        updated = engine.approve(rec.promotion_id, "secret-token", reason="again", reviewed_by="alice")
        self.assertIsNone(updated)

    def test_list_pending(self):
        engine = PromotionEngine(
            promotion_dir=self.tmpdir / "promo",
            owner_token="secret-token",
        )
        engine.create_pending("cap-001", "exp-001", "operator")
        engine.create_pending("cap-002", "exp-002", "operator")
        pending = engine.list_pending()
        self.assertEqual(len(pending), 2)
        engine.approve(pending[0].promotion_id, "secret-token")
        pending = engine.list_pending()
        self.assertEqual(len(pending), 1)

    def test_persistence_across_engine_instances(self):
        promo_dir = self.tmpdir / "promo"
        engine1 = PromotionEngine(promotion_dir=promo_dir, owner_token="tok")
        rec = engine1.create_pending("cap-001", "exp-001", "operator")
        engine2 = PromotionEngine(promotion_dir=promo_dir, owner_token="tok")
        rec2 = engine2.get(rec.promotion_id)
        self.assertIsNotNone(rec2)
        self.assertEqual(rec2.capsule_id, "cap-001")

    def test_no_owner_token_accepts_any(self):
        engine = PromotionEngine(
            promotion_dir=self.tmpdir / "promo",
            owner_token=None,
        )
        rec = engine.create_pending("cap-001", "exp-001", "operator")
        updated = engine.approve(rec.promotion_id, "any-token")
        self.assertIsNotNone(updated)
        self.assertEqual(updated.decision, PromotionDecision.APPROVED)

    def test_cannot_clear_stop_without_owner_token(self):
        engine = PromotionEngine(
            promotion_dir=self.tmpdir / "promo",
            owner_token="secret-token",
        )
        stop_file = self.tmpdir / "STOP"
        engine.request_stop(stop_file)
        self.assertTrue(engine.is_stop_requested(stop_file))
        # Wrong token should fail
        result = engine.clear_stop(stop_file, "wrong-token")
        self.assertFalse(result)
        self.assertTrue(engine.is_stop_requested(stop_file))
        # Correct token should clear
        result = engine.clear_stop(stop_file, "secret-token")
        self.assertTrue(result)
        self.assertFalse(engine.is_stop_requested(stop_file))

    def test_budget_snapshot(self):
        from iaaf.policy.budget import BudgetLedger
        ledger = BudgetLedger(rounds_cap=50, wallclock_cap_s=600)
        ledger.record_round(eval_runtime_s=10.0, elapsed_s=30.0,
                            retries=0, tokens=100, cost=0.01)
        engine = PromotionEngine(
            promotion_dir=self.tmpdir / "promo", owner_token="tok")
        snap = engine.budget_snapshot(ledger)
        self.assertEqual(snap.rounds_used, 1)
        self.assertEqual(snap.rounds_remaining, 49)
        self.assertEqual(snap.eval_runtime_total_s, 10.0)
        self.assertFalse(snap.exhausted)


if __name__ == "__main__":
    unittest.main()
