"""Tests for the Independent Execution Witness module (Phase 2)."""

from __future__ import annotations

import base64
import hashlib
import json
import unittest

from iaaf.witness.attestation import (
    build_identity,
    hash_chain_link,
    make_observation,
    sign_attestation,
    verify_attestation,
    witness_id_for,
)
from iaaf.witness.collector import ObservationCollector, SandboxObserver
from iaaf.witness.models import (
    Observation,
    ObservationSource,
    ObservationType,
    WitnessAttestation,
    WitnessIdentity,
    WitnessType,
    SOURCE_RANK,
)


class TestObservationSourceRank(unittest.TestCase):
    """Observation source hierarchy is ranked weakest -> strongest."""

    def test_source_rank_ordering(self):
        self.assertLess(SOURCE_RANK[ObservationSource.GUEST_TELEMETRY],
                        SOURCE_RANK[ObservationSource.HOST_OBSERVED])
        self.assertLess(SOURCE_RANK[ObservationSource.HOST_OBSERVED],
                        SOURCE_RANK[ObservationSource.WITNESS_OBSERVED])
        self.assertLess(SOURCE_RANK[ObservationSource.WITNESS_OBSERVED],
                        SOURCE_RANK[ObservationSource.EXTERNAL_ATTESTATION])


class TestObservation(unittest.TestCase):
    """Observation creation, serialization, and hash chaining."""

    def test_make_observation(self):
        obs = make_observation(
            observation_type=ObservationType.FILE_ACCESS,
            actor="guest",
            source=ObservationSource.WITNESS_OBSERVED,
            timestamp_utc="2026-12-07T09:15:00.000Z",
            path="/C:/IAAF_iaaf/exchange/r1/input/target.py",
            operation="read",
            result="allowed",
            details={"size": 123},
        )
        self.assertEqual(obs.observation_type, "file_access")
        self.assertEqual(obs.actor, "guest")
        self.assertEqual(obs.source, "witness_observed")
        self.assertIsNotNone(obs.observation_id)
        self.assertEqual(len(obs.observation_id), 32)
        d = obs.to_dict()
        self.assertEqual(d["observation_type"], "file_access")
        self.assertEqual(d["path"], "/C:/IAAF_iaaf/exchange/r1/input/target.py")

    def test_observation_payload(self):
        obs = Observation(
            observation_id="abc",
            observation_type="process",
            actor="guest",
            timestamp_utc="2026-12-07T09:15:00.000Z",
            source="witness_observed",
        )
        p1 = obs.payload()
        p2 = obs.payload()
        self.assertEqual(p1, p2)  # deterministic
        self.assertIsInstance(p1, bytes)


class TestHashChain(unittest.TestCase):
    """Hash chain links observations for tamper evidence."""

    def test_chain_links_are_deterministic(self):
        obs1 = make_observation("process", "guest", "witness_observed",
                                "2026-12-07T09:15:00.000Z")
        obs2 = make_observation("process", "guest", "witness_observed",
                                "2026-12-07T09:15:01.000Z")
        link1 = hash_chain_link(obs1)
        link2 = hash_chain_link(obs2)
        self.assertIsNotNone(link1)
        self.assertEqual(len(link1), 64)  # SHA-256 hex
        self.assertEqual(hashlib.sha256(obs1.payload()).hexdigest(), link1)

    def test_no_previous_returns_none(self):
        self.assertIsNone(hash_chain_link(None))


class TestCollector(unittest.TestCase):
    """ObservationCollector accumulates and hash-chains observations."""

    def test_add_and_tamper_evidence(self):
        c = ObservationCollector()
        c.add("process", "guest", "witness_observed", "t1",
              operation="process_start", result="allowed")
        c.add("file_access", "guest", "witness_observed", "t2",
              path="/x", operation="read", result="allowed")
        obs = c.observations()
        self.assertEqual(len(obs), 2)
        # Second observation is chained to the first
        self.assertEqual(obs[1].hash_chain_link,
                         hashlib.sha256(obs[0].payload()).hexdigest())
        # Tamper evidence is the head hash
        self.assertEqual(c.tamper_evidence(),
                         hashlib.sha256(obs[1].payload()).hexdigest())

    def test_clear_resets(self):
        c = ObservationCollector()
        c.add("process", "guest", "witness_observed", "t1")
        self.assertEqual(len(c.observations()), 1)
        c.clear()
        self.assertEqual(len(c.observations()), 0)
        self.assertEqual(c.tamper_evidence(), "")

    def test_build_attestation(self):
        c = ObservationCollector()
        c.add("process", "guest", "witness_observed", "t1")
        att = c.build_attestation(
            experiment_id="exp-001",
            witness_id="wid-001",
            trust_domain="iaaf-default",
            isolated_from_experimenter=True,
            observation_completeness=1.0,
        )
        self.assertEqual(att.experiment_id, "exp-001")
        self.assertEqual(att.witness_id, "wid-001")
        self.assertTrue(att.isolated_from_experimenter)
        self.assertEqual(len(att.observations), 1)
        self.assertEqual(att.tamper_evidence,
                         hashlib.sha256(att.observations[0].payload()).hexdigest())


class TestSandboxObserver(unittest.TestCase):
    """SandboxObserver converts sandbox events into observations."""

    def test_observe_process_start_exit(self):
        c = ObservationCollector()
        o = SandboxObserver(c, round_id="r1", witness_id="wid-001",
                            trust_domain="iaaf-default",
                            isolated_from_experimenter=True)
        o.observe_process_start(actor="guest",
                                details={"round_id": "r1"})
        o.observe_process_exit(actor="guest", returncode=0)
        obs = c.observations()
        self.assertEqual(len(obs), 2)
        self.assertEqual(obs[0].observation_type, "process")
        self.assertEqual(obs[0].operation, "process_start")
        self.assertEqual(obs[1].operation, "process_exit")
        self.assertEqual(obs[1].result, "allowed")

    def test_observe_file_access_denied(self):
        c = ObservationCollector()
        o = SandboxObserver(c, round_id="r1", witness_id="wid-001",
                            trust_domain="iaaf-default")
        o.observe_file_access(path="/C:/protected/heldout.csv",
                              operation="read", result="denied",
                              actor="guest")
        obs = c.observations()
        self.assertEqual(len(obs), 1)
        self.assertEqual(obs[0].observation_type, "file_access")
        self.assertEqual(obs[0].path, "/C:/protected/heldout.csv")
        self.assertEqual(obs[0].result, "denied")

    def test_observe_network_denied(self):
        c = ObservationCollector()
        o = SandboxObserver(c, round_id="r1", witness_id="wid-001",
                            trust_domain="iaaf-default")
        o.observe_network(operation="connect", result="denied",
                          host="example.com", port=80, protocol="tcp")
        obs = c.observations()
        self.assertEqual(len(obs), 1)
        self.assertEqual(obs[0].observation_type, "network")
        self.assertEqual(obs[0].details["host"], "example.com")
        self.assertEqual(obs[0].details["port"], 80)

    def test_observe_artifact(self):
        c = ObservationCollector()
        o = SandboxObserver(c, round_id="r1", witness_id="wid-001",
                            trust_domain="iaaf-default")
        data = b'{"metric": 42.0}'
        sha = hashlib.sha256(data).hexdigest()
        o.observe_artifact(name="result.json", sha256=sha,
                           size_bytes=len(data))
        obs = c.observations()
        self.assertEqual(len(obs), 1)
        self.assertEqual(obs[0].observation_type, "artifact")
        self.assertEqual(obs[0].details["sha256"], sha)
        self.assertEqual(obs[0].details["size_bytes"], len(data))


class TestWitnessIdentity(unittest.TestCase):
    """Witness identity registration and witness_id computation."""

    def test_build_identity_computes_witness_id(self):
        identity = build_identity(
            witness_type=WitnessType.HOST_OS,
            trust_domain="iaaf-default",
            public_key_b64="zQbu1vN3GImLhFRSXKTTx4BuTrGzf9mM+gkdXn4B2/k=",
            capabilities=["process_lifecycle", "file_access"],
            limitations=["cannot observe guest memory"],
        )
        self.assertEqual(len(identity.witness_id), 64)
        # witness_id = SHA-256(public_key_bytes + trust_domain)
        pk = base64.b64decode("zQbu1vN3GImLhFRSXKTTx4BuTrGzf9mM+gkdXn4B2/k=")
        expected = hashlib.sha256(pk + b"iaaf-default").hexdigest()
        self.assertEqual(identity.witness_id, expected)

    def test_witness_id_for_matches(self):
        identity = build_identity(
            witness_type="hypervisor",
            trust_domain="corp-hypervisor",
            public_key_b64="zQbu1vN3GImLhFRSXKTTx4BuTrGzf9mM+gkdXn4B2/k=",
        )
        self.assertEqual(witness_id_for(identity), identity.witness_id)

    def test_identity_to_dict(self):
        identity = build_identity(
            witness_type="host_os",
            trust_domain="iaaf-default",
            public_key_b64="zQbu1vN3GImLhFRSXKTTx4BuTrGzf9mM+gkdXn4B2/k=",
        )
        d = identity.to_dict()
        self.assertEqual(d["schema"], "iaaf.witness.v1")
        self.assertEqual(d["witness_type"], "host_os")
        self.assertIn("witness_id", d)


class TestAttestationSigning(unittest.TestCase):
    """Ed25519 signing and verification of witness attestations."""

    SEED_HEX = "0cf3ddc56ebc61d8a2376322fbe89142a87caa3205204ca9960fbd31ef13f8cb"
    PUBLIC_B64 = "zQbu1vN3GImLhFRSXKTTx4BuTrGzf9mM+gkdXn4B2/k="

    def _make_attestation(self):
        return WitnessAttestation(
            experiment_id="exp-001",
            witness_id="wid-001",
            observations=[],
            observation_completeness=1.0,
            tamper_evidence="",
            isolated_from_experimenter=True,
            trust_domain="iaaf-default",
            issued_at="2026-12-07T09:16:00.000Z",
        )

    def test_sign_and_verify(self):
        att = self._make_attestation()
        private_seed = bytes.fromhex(self.SEED_HEX)
        sign_attestation(att, private_seed, "witness-key-001")
        self.assertTrue(att.signature)
        self.assertEqual(att.key_id, "witness-key-001")
        public_key = base64.b64decode(self.PUBLIC_B64)
        self.assertTrue(verify_attestation(att, public_key))

    def test_verify_roundtrip_through_json(self):
        att = self._make_attestation()
        private_seed = bytes.fromhex(self.SEED_HEX)
        sign_attestation(att, private_seed, "witness-key-001")
        d = att.to_dict()
        att2 = WitnessAttestation(
            schema=d["schema"],
            experiment_id=d["experiment_id"],
            witness_id=d["witness_id"],
            observations=d["observations"],
            observation_completeness=d["observation_completeness"],
            tamper_evidence=d["tamper_evidence"],
            isolated_from_experimenter=d["isolated_from_experimenter"],
            trust_domain=d["trust_domain"],
            issued_at=d["issued_at"],
            signature=d["signature"],
            key_id=d["key_id"],
        )
        public_key = base64.b64decode(self.PUBLIC_B64)
        self.assertTrue(verify_attestation(att2, public_key))

    def test_wrong_key_fails(self):
        att = self._make_attestation()
        sign_attestation(att, bytes.fromhex(self.SEED_HEX), "witness-key-001")
        wrong_key = base64.b64decode("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        self.assertFalse(verify_attestation(att, wrong_key))

    def test_tampered_attestation_fails(self):
        att = self._make_attestation()
        sign_attestation(att, bytes.fromhex(self.SEED_HEX), "witness-key-001")
        # Tamper with the attestation after signing
        att.isolated_from_experimenter = False
        public_key = base64.b64decode(self.PUBLIC_B64)
        self.assertFalse(verify_attestation(att, public_key))

    def test_empty_signature_fails(self):
        att = self._make_attestation()
        public_key = base64.b64decode(self.PUBLIC_B64)
        self.assertFalse(verify_attestation(att, public_key))


if __name__ == "__main__":
    unittest.main()
