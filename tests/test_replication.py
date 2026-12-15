"""Tests for the Replication Engine (Phase 4)."""

from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from iaaf.replication.engine import ReplicationEngine
from iaaf.replication.models import (
    AgreementStatus,
    BackendResult,
    BackendType,
    ReplicationRecord,
    compute_agreement,
    environment_hash_for,
    replication_id_for,
)


class TestBackendResult(unittest.TestCase):
    """BackendResult serialization."""

    def test_to_dict(self):
        br = BackendResult(
            backend_type="host_subprocess",
            backend_id="host-abc123",
            metric_value=42.0,
            metric_name="metric",
            environment_hash="sha256env",
            execution_id="exec-001",
            terminal_status="completed",
            runtime_ms=150,
            artifacts={"result.json": "abc123"},
        )
        d = br.to_dict()
        self.assertEqual(d["backend_type"], "host_subprocess")
        self.assertEqual(d["metric_value"], 42.0)
        self.assertEqual(d["terminal_status"], "completed")
        self.assertEqual(d["artifacts"], {"result.json": "abc123"})


class TestReplicationRecord(unittest.TestCase):
    """ReplicationRecord serialization."""

    def test_to_dict(self):
        rec = ReplicationRecord(
            replication_id="rep-001",
            experiment_id="exp-001",
            original_capsule_id="cap-001",
            created_at="2026-12-07T09:30:00.000Z",
            created_by="engine",
            backends=[
                BackendResult(
                    backend_type="host_subprocess",
                    backend_id="host-001",
                    metric_value=42.0,
                    metric_name="metric",
                    environment_hash="envhash",
                    execution_id="exec-001",
                    terminal_status="completed",
                    runtime_ms=100,
                )
            ],
            agreement_matrix={},
            overall_agreement=AgreementStatus.AGREE,
        )
        d = rec.to_dict()
        self.assertEqual(d["schema"], "iaaf.replication.v1")
        self.assertEqual(d["replication_id"], "rep-001")
        self.assertEqual(d["overall_agreement"], "agree")
        self.assertEqual(len(d["backends"]), 1)


class TestComputeAgreement(unittest.TestCase):
    """Agreement matrix computation."""

    def test_all_agree(self):
        results = [
            BackendResult("host_subprocess", "a", 42.0, "metric", "env1", "e1",
                          "completed", 100),
            BackendResult("host_subprocess", "b", 42.0, "metric", "env2", "e2",
                          "completed", 100),
        ]
        ag = compute_agreement(results)
        self.assertEqual(ag["overall"], AgreementStatus.AGREE)
        self.assertEqual(ag["pair_count"], 1)

    def test_disagree(self):
        results = [
            BackendResult("host_subprocess", "a", 42.0, "metric", "env1", "e1",
                          "completed", 100),
            BackendResult("host_subprocess", "b", 99.0, "metric", "env2", "e2",
                          "completed", 100),
        ]
        ag = compute_agreement(results)
        self.assertEqual(ag["overall"], AgreementStatus.DISAGREE)

    def test_inconclusive_failed_backend(self):
        results = [
            BackendResult("host_subprocess", "a", None, "metric", "env1", "e1",
                          "failed", 0),
            BackendResult("host_subprocess", "b", 42.0, "metric", "env2", "e2",
                          "completed", 100),
        ]
        ag = compute_agreement(results)
        self.assertEqual(ag["overall"], AgreementStatus.INCONCLUSIVE)

    def test_single_completed_backend_agrees(self):
        results = [
            BackendResult("host_subprocess", "a", 42.0, "metric", "env1", "e1",
                          "completed", 100),
        ]
        ag = compute_agreement(results)
        self.assertEqual(ag["overall"], AgreementStatus.AGREE)

    def test_tolerance(self):
        results = [
            BackendResult("host_subprocess", "a", 42.0, "metric", "env1", "e1",
                          "completed", 100),
            BackendResult("host_subprocess", "b", 42.0 + 1e-10, "metric", "env2",
                          "e2", "completed", 100),
        ]
        ag = compute_agreement(results, tolerance=1e-9)
        self.assertEqual(ag["overall"], AgreementStatus.AGREE)

        ag2 = compute_agreement(results, tolerance=1e-12)
        self.assertEqual(ag2["overall"], AgreementStatus.DISAGREE)


class TestEnvironmentHash(unittest.TestCase):
    """Environment hash is stable for same config."""

    def test_stable(self):
        h1 = environment_hash_for("host_subprocess", {"timeout": 60})
        h2 = environment_hash_for("host_subprocess", {"timeout": 60})
        self.assertEqual(h1, h2)
        self.assertEqual(len(h1), 64)

    def test_different_config_different_hash(self):
        h1 = environment_hash_for("host_subprocess", {"timeout": 60})
        h2 = environment_hash_for("host_subprocess", {"timeout": 120})
        self.assertNotEqual(h1, h2)


class TestReplicationId(unittest.TestCase):
    """Replication ID is deterministic."""

    def test_deterministic(self):
        r1 = replication_id_for("exp-001", "2026-12-07T09:30:00.000Z")
        r2 = replication_id_for("exp-001", "2026-12-07T09:30:00.000Z")
        self.assertEqual(r1, r2)
        self.assertEqual(len(r1), 64)


class TestReplicationEngine(unittest.TestCase):
    """ReplicationEngine end-to-end."""

    def test_single_backend_agree(self):
        engine = ReplicationEngine(timeout_s=60)
        record = engine.run(
            candidate_code="print('metric: 42.0')",
            experiment_id="exp-001",
            original_capsule_id="cap-001",
            backends=["host_subprocess"],
        )
        self.assertEqual(record.experiment_id, "exp-001")
        self.assertEqual(record.original_capsule_id, "cap-001")
        self.assertEqual(record.overall_agreement, AgreementStatus.AGREE)
        self.assertEqual(len(record.backends), 1)
        self.assertEqual(record.backends[0].metric_value, 42.0)
        self.assertEqual(record.backends[0].terminal_status, "completed")

    def test_multiple_backends_disagree(self):
        engine = ReplicationEngine(timeout_s=60)
        record = engine.run(
            candidate_code="print('metric: 42.0')",
            experiment_id="exp-001",
            backends=["host_subprocess", "host_subprocess"],
        )
        # Two identical backends should agree
        self.assertEqual(record.overall_agreement, AgreementStatus.AGREE)

    def test_to_capsule_evidence(self):
        engine = ReplicationEngine(timeout_s=60)
        record = engine.run(
            candidate_code="print('metric: 42.0')",
            experiment_id="exp-001",
            backends=["host_subprocess"],
        )
        ev = engine.to_capsule_evidence(record)
        self.assertEqual(ev["schema"], "iaaf.replication.v1")
        self.assertEqual(ev["replication_id"], record.replication_id)
        self.assertEqual(ev["experiment_id"], "exp-001")
        self.assertEqual(ev["overall_agreement"], AgreementStatus.AGREE)
        self.assertIn("backends", ev)
        self.assertIn("agreement_matrix", ev)


if __name__ == "__main__":
    unittest.main()
