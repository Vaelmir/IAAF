"""Tests for Evidence Capsule creation, verification, and tamper detection."""

import base64
import hashlib
import io
import json
import os
import shutil
import tempfile
import unittest
import zipfile
from pathlib import Path

from iaaf import capsule as capsule_mod


def _demo_seed() -> bytes:
    return hashlib.sha256(b"iaaf-demo-seed-v0.1.0-alpha").digest()


def _make_trust_policy(key_id: str = "demo-key-001", trusted: bool = True,
                       roles: list[str] | None = None) -> dict:
    seed = _demo_seed()
    pk = capsule_mod.ed25519.publickey(seed)
    return {
        "schema": capsule_mod.TRUST_POLICY_SCHEMA,
        "keys": {
            key_id: {
                "key_id": key_id,
                "public_key_b64": base64.b64encode(pk).decode("ascii"),
                "roles": roles or ["capsule-signer", "evaluator"],
                "trusted": trusted,
            }
        },
    }


def _write_trust_policy(tmpdir: str, policy: dict) -> str:
    p = Path(tmpdir) / "trust.json"
    p.write_text(json.dumps(policy, indent=2), encoding="utf-8")
    return str(p)


def _make_capsule_dict(experiment_id: str = "exp-001", key_id: str = "demo-key-001") -> capsule_mod.Capsule:
    return capsule_mod.Capsule(
        schema=capsule_mod.SCHEMA_VERSION,
        capsule_id=capsule_mod._new_id(),
        experiment_id=experiment_id,
        sealed_at="2026-12-07T10:00:00.000Z",
        sealed_by="test",
        charter={"schema": "iaaf.charter.v1", "experiment_id": experiment_id},
        grant={"schema": "iaaf.grant.v1", "experiment_id": experiment_id},
        claims=[],
        evidence_references=[],
        evidence_objects={},
        assurance_verdicts=[],
        replication_records=[],
        signature="",
        key_id=key_id,
        disclaimer="test",
    )


def _sign_capsule(capsule: capsule_mod.Capsule, seed: bytes, key_id: str) -> str:
    signing_dict = {k: v for k, v in capsule.to_dict().items() if k != "signature"}
    sig = capsule_mod._sign(capsule_mod.ed25519.publickey(seed), seed,
                            capsule_mod._canonical_json(signing_dict))
    capsule.signature = sig
    return sig


def _archive_to_bytes(capsule: capsule_mod.Capsule,
                      signature_files: dict[str, str]) -> bytes:
    return capsule_mod.create_capsule_archive(
        capsule, evidence_files={}, artifact_files={},
        signature_files=signature_files)


class TestCapsuleCreateVerify(unittest.TestCase):
    """Happy-path creation and verification."""

    def test_valid_create_and_verify(self):
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            cap_path = Path(tmpdir) / "test.iaaf"
            cap_path.write_bytes(archive)

            # Extract and verify
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            self.assertEqual(extracted.capsule_id, capsule.capsule_id)
            self.assertEqual(extracted.key_id, "demo-key-001")

            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertTrue(report["signature_valid"])
            self.assertTrue(report["signer_trusted"])
            # No artifact manifest → evidence_valid False → overall BLOCKED
            self.assertEqual(report["overall_status"], "BLOCKED")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_cli_generated_demo_experiment_passes_timestamp_validation(self):
        """End-to-end CLI demo capsule must not be BLOCKED for timestamps."""
        from iaaf import cli as cli_mod
        archive_path = Path(tempfile.mkdtemp()) / "cli-e2e.iaaf"
        self.assertEqual(cli_mod.main([
            "capsule", "create", "demo/example-experiment",
            "-o", str(archive_path), "--key-id", "demo-key-001",
        ]), 0)
        import io
        from contextlib import redirect_stdout
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli_mod.main([
                "capsule", "verify", str(archive_path),
                "-p", "demo/trust-policy.json",
            ])
        text = out.getvalue()
        self.assertEqual(rc, 0)
        self.assertNotIn("timestamp", text.lower())
        self.assertIn("Overall Status: UNKNOWN", text)
        self.assertIn("artifact_integrity                  VERIFIED", text)


class TestTamperDetection(unittest.TestCase):
    """Various tampering scenarios must be detected."""

    def test_tampered_artifact_hash(self):
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            # Add an artifact manifest with a hash
            manifest = {
                "schema": "iaaf.artifact.v1",
                "experiment_id": "exp-001",
                "artifacts": {"result.json": {
                    "sha256": "deadbeef" * 8,  # wrong hash
                    "size_bytes": 10,
                    "role": "experiment_artifact",
                }},
                "declared_outputs": ["result.json"],
                "missing_declared_outputs": [],
                "unexpected_outputs": [],
                "sealed_at": "2026-12-07T10:00:00.000Z",
            }
            manifest_id = capsule_mod._sha256_bytes(
                capsule_mod._canonical_json(manifest))
            capsule.evidence_objects[manifest_id] = manifest
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule,
                                        {"demo-key-001": capsule.signature})

            # Add a tampered artifact file
            bio = io.BytesIO(archive)
            with zipfile.ZipFile(bio, "r") as zf:
                names = zf.namelist()
                capsule_dict = json.loads(zf.read("capsule.json").decode())
                # Rebuild archive with tampered artifact
                new_entries = []
                for n in names:
                    if n == "artifacts/result.json":
                        new_entries.append((n, b"tampered-content"))
                    else:
                        new_entries.append((n, zf.read(n)))

            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
                for name, data in new_entries:
                    zi = zipfile.ZipInfo(filename=name, date_time=(1980, 1, 1, 0, 0, 0))
                    zi.compress_type = zipfile.ZIP_DEFLATED
                    zf.writestr(zi, data)
            tampered = buffer.getvalue()

            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(tampered)
            trust_policy = capsule_mod.load_trust_policy(
                _write_trust_policy(tmpdir, _make_trust_policy()))
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertFalse(report["artifacts_valid"])
            self.assertNotEqual(report["overall_status"], "VERIFIED")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_untrusted_signer(self):
        """A capsule signed by a key not in the trust policy must fail."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict(key_id="unknown-key")
            _sign_capsule(capsule, _demo_seed(), "unknown-key")
            archive = _archive_to_bytes(capsule, {"unknown-key": capsule.signature})

            # Trust policy has demo-key-001 but not unknown-key
            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertFalse(report["signer_trusted"])
            self.assertNotEqual(report["overall_status"], "VERIFIED")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_invalid_signature(self):
        """A capsule with a wrong signature must fail verification."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.signature = "00" * 64  # bogus signature
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertFalse(report["signature_valid"])
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_cross_experiment_substitution(self):
        """Evidence from experiment A must not validate for experiment B.

        Re-signs the altered capsule with a valid key and retains evidence
        bound to experiment A. The verifier must reject the
        experiment/evidence identity mismatch even when the signature is
        valid.
        """
        tmpdir = tempfile.mkdtemp()
        try:
            capsule_a = _make_capsule_dict(experiment_id="exp-A")
            # Add an artifact manifest bound to experiment A
            manifest = {
                "schema": "iaaf.artifact.v1",
                "experiment_id": "exp-A",
                "artifacts": {"result.json": {
                    "sha256": "deadbeef" * 8,
                    "size_bytes": 10,
                    "role": "experiment_artifact",
                }},
                "declared_outputs": ["result.json"],
                "missing_declared_outputs": [],
                "unexpected_outputs": [],
                "sealed_at": "2026-12-07T10:00:00.000Z",
            }
            manifest_id = capsule_mod._sha256_bytes(
                capsule_mod._canonical_json(manifest))
            capsule_a.evidence_objects[manifest_id] = manifest
            _sign_capsule(capsule_a, _demo_seed(), "demo-key-001")
            archive_a = _archive_to_bytes(capsule_a,
                                          {"demo-key-001": capsule_a.signature})

            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive_a)
            # Change experiment_id to exp-B but keep evidence bound to exp-A
            extracted.experiment_id = "exp-B"
            # Re-sign the altered capsule with the valid key
            _sign_capsule(extracted, _demo_seed(), "demo-key-001")
            archive_b = _archive_to_bytes(extracted,
                                          {"demo-key-001": extracted.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted2, ev2, art2, sigs2 = capsule_mod.extract_capsule_archive(archive_b)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted2, ev2, art2, trust_policy)
            # Signature must be valid (re-signed with valid key)
            self.assertTrue(report["signature_valid"])
            self.assertTrue(report["signer_trusted"])
            # Evidence binding must fail
            self.assertEqual(report["overall_status"], "BLOCKED")
            self.assertFalse(report["evidence_valid"])
            self.assertEqual(extracted2.experiment_id, "exp-B")
            # Evidence binding error must be recorded
            self.assertTrue(
                any("experiment_id" in e.lower() for e in report.get("errors", [])),
                f"Expected experiment_id mismatch error, got: {report.get('errors')}")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_cross_experiment_missing_manifest_experiment_id(self):
        """Artifact manifest missing experiment_id must be rejected."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            # Add manifest without experiment_id
            manifest = {
                "schema": "iaaf.artifact.v1",
                "artifacts": {},
                "declared_outputs": [],
                "missing_declared_outputs": [],
                "unexpected_outputs": [],
                "sealed_at": "2026-12-07T10:00:00.000Z",
            }
            manifest_id = capsule_mod._sha256_bytes(
                capsule_mod._canonical_json(manifest))
            capsule.evidence_objects[manifest_id] = manifest
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule,
                                        {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertNotEqual(report["overall_status"], "VERIFIED")
            self.assertTrue(
                any("experiment_id" in e.lower() for e in report.get("errors", [])),
                f"Expected missing experiment_id error, got: {report.get('errors')}")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_cross_experiment_missing_evidence_experiment_id(self):
        """Referenced evidence missing experiment_id must be rejected."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            # Add evidence object without experiment_id
            evidence_obj = {
                "schema": "iaaf.execution.v1",
                "runtime": "3.11.9",
                "files": {},
            }
            evidence_id = capsule_mod._sha256_bytes(
                capsule_mod._canonical_json(evidence_obj))
            capsule.evidence_objects[evidence_id] = evidence_obj
            # Reference it but with empty experiment_id in the reference
            capsule.evidence_references.append(capsule_mod.EvidenceReference(
                claim_id="claim-1",
                evidence_id=evidence_id,
                evidence_type="execution_identity",
                supports=True,
                sufficiency="sufficient",
                recorded_at="2026-12-07T10:00:00.000Z",
            ))
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule,
                                        {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertNotEqual(report["overall_status"], "VERIFIED")
            self.assertTrue(
                any("experiment_id" in e.lower() for e in report.get("errors", [])),
                f"Expected missing evidence experiment_id error, got: {report.get('errors')}")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_cross_experiment_multiple_manifests(self):
        """Multiple artifact manifests must be rejected."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            # Add two artifact manifests with different sealed_at times
            # so they have different SHA-256 keys
            for i in range(2):
                manifest = {
                    "schema": "iaaf.artifact.v1",
                    "experiment_id": capsule.experiment_id,
                    "artifacts": {},
                    "declared_outputs": [],
                    "missing_declared_outputs": [],
                    "unexpected_outputs": [],
                    "sealed_at": f"2026-12-07T10:00:0{i}.000Z",
                }
                manifest_id = capsule_mod._sha256_bytes(
                    capsule_mod._canonical_json(manifest))
                capsule.evidence_objects[manifest_id] = manifest
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule,
                                        {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertNotEqual(report["overall_status"], "VERIFIED")
            self.assertTrue(
                any("multiple artifact manifests" in e.lower()
                    for e in report.get("errors", [])),
                f"Expected multiple manifests error, got: {report.get('errors')}")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_cross_experiment_mismatched_evidence_experiment_id(self):
        """Evidence with mismatched experiment_id must be rejected."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict(experiment_id="exp-A")
            # Add evidence object bound to exp-B
            evidence_obj = {
                "schema": "iaaf.execution.v1",
                "experiment_id": "exp-B",
                "runtime": "3.11.9",
                "files": {},
            }
            evidence_id = capsule_mod._sha256_bytes(
                capsule_mod._canonical_json(evidence_obj))
            capsule.evidence_objects[evidence_id] = evidence_obj
            # Reference the evidence object with mismatched experiment_id
            capsule.evidence_references.append(capsule_mod.EvidenceReference(
                claim_id="claim-1",
                evidence_id=evidence_id,
                evidence_type="execution_identity",
                supports=True,
                sufficiency="sufficient",
                recorded_at="2026-12-07T10:00:00.000Z",
            ))
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule,
                                        {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            # Mismatched experiment_id must be rejected
            self.assertNotEqual(report["overall_status"], "VERIFIED")
            # Evidence binding must fail
            self.assertFalse(report["evidence_valid"])
            # Either a not-found error or a mismatch error should be present
            errors = report.get("errors", [])
            self.assertTrue(
                any("experiment_id" in e.lower() or "not found" in e.lower()
                    for e in errors),
                f"Expected experiment_id or not-found error, got: {errors}")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_cross_experiment_references_missing_evidence(self):
        """Evidence reference to nonexistent evidence must be rejected."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.evidence_references.append(capsule_mod.EvidenceReference(
                claim_id="claim-1",
                evidence_id="nonexistent-evidence-id",
                evidence_type="execution_identity",
                supports=True,
                sufficiency="sufficient",
                recorded_at="2026-12-07T10:00:00.000Z",
            ))
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule,
                                        {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertNotEqual(report["overall_status"], "VERIFIED")
            self.assertTrue(
                any("not found" in e.lower() for e in report.get("errors", [])),
                f"Expected missing evidence error, got: {report.get('errors')}")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_cross_experiment_charter_experiment_id_mismatch(self):
        """Charter experiment_id mismatching capsule must be rejected."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict(experiment_id="exp-A")
            capsule.charter["experiment_id"] = "exp-B"
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule,
                                        {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertNotEqual(report["overall_status"], "VERIFIED")
            self.assertFalse(report["evidence_valid"])
            self.assertTrue(
                any("charter experiment_id" in e.lower()
                    for e in report.get("errors", [])),
                f"Expected charter experiment_id error, got: {report.get('errors')}")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_cross_experiment_grant_experiment_id_mismatch(self):
        """Grant experiment_id mismatching capsule must be rejected."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict(experiment_id="exp-A")
            capsule.grant["experiment_id"] = "exp-B"
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule,
                                        {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertNotEqual(report["overall_status"], "VERIFIED")
            self.assertFalse(report["evidence_valid"])
            self.assertTrue(
                any("grant experiment_id" in e.lower()
                    for e in report.get("errors", [])),
                f"Expected grant experiment_id error, got: {report.get('errors')}")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_cross_experiment_claim_experiment_id_mismatch(self):
        """Claim experiment_id mismatching capsule must be rejected."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict(experiment_id="exp-A")
            if capsule.claims:
                capsule.claims[0].experiment_id = "exp-B"
            else:
                capsule.claims.append(capsule_mod.Claim(
                    claim_id="claim-1",
                    experiment_id="exp-B",
                    proposition="test proposition",
                    scope="test scope",
                    required_evidence_types=[],
                    required_assurance_levels={},
                    verification_procedure="test",
                    falsification_conditions=[],
                    known_limitations=[],
                    created_at="2026-12-07T10:00:00.000Z",
                    created_by="test",
                ))
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule,
                                        {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertNotEqual(report["overall_status"], "VERIFIED")
            self.assertFalse(report["evidence_valid"])
            self.assertTrue(
                any("claim experiment_id" in e.lower()
                    for e in report.get("errors", [])),
                f"Expected claim experiment_id error, got: {report.get('errors')}")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_timestamp_charter_created_at_invalid(self):
        """Invalid charter created_at must be rejected."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.charter["created_at"] = "not-a-timestamp"
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule,
                                        {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertEqual(report["overall_status"], "BLOCKED")
            self.assertTrue(
                any("charter.created_at" in e.lower()
                    for e in report.get("errors", [])),
                f"Expected charter.created_at error, got: {report.get('errors')}")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_timestamp_claim_created_at_invalid(self):
        """Invalid claim created_at must be rejected."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            if capsule.claims:
                capsule.claims[0].created_at = "not-a-timestamp"
            else:
                capsule.claims.append(capsule_mod.Claim(
                    claim_id="claim-1",
                    experiment_id=capsule.experiment_id,
                    proposition="test proposition",
                    scope="test scope",
                    required_evidence_types=[],
                    required_assurance_levels={},
                    verification_procedure="test",
                    falsification_conditions=[],
                    known_limitations=[],
                    created_at="not-a-timestamp",
                    created_by="test",
                ))
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule,
                                        {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertEqual(report["overall_status"], "BLOCKED")
            self.assertTrue(
                any("claim." in e.lower() and "created_at" in e.lower()
                    for e in report.get("errors", [])),
                f"Expected claim.created_at error, got: {report.get('errors')}")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_timestamp_evidence_reference_recorded_at_invalid(self):
        """Invalid evidence_reference recorded_at must be rejected."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.evidence_references.append(capsule_mod.EvidenceReference(
                claim_id="claim-1",
                evidence_id="ev-1",
                evidence_type="execution_identity",
                supports=True,
                sufficiency="sufficient",
                recorded_at="not-a-timestamp",
            ))
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule,
                                        {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertEqual(report["overall_status"], "BLOCKED")
            self.assertTrue(
                any("evidence_reference." in e.lower()
                    and "recorded_at" in e.lower()
                    for e in report.get("errors", [])),
                f"Expected evidence_reference.recorded_at error, got: {report.get('errors')}")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_timestamp_assurance_verdict_determined_at_invalid(self):
        """Invalid assurance_verdict determined_at must be rejected."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.assurance_verdicts.append(capsule_mod.AssuranceVerdict(
                claim_id="claim-1",
                dimension="artifact_integrity",
                status="VERIFIED",
                evidence_references=[],
                verification_procedure="test",
                limitations=[],
                trusted_keys=["demo-key-001"],
                determined_at="not-a-timestamp",
                determined_by="test",
            ))
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule,
                                        {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertEqual(report["overall_status"], "BLOCKED")
            self.assertTrue(
                any("assurance_verdict." in e.lower()
                    and "determined_at" in e.lower()
                    for e in report.get("errors", [])),
                f"Expected assurance_verdict.determined_at error, got: {report.get('errors')}")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_timestamp_grant_issued_at_invalid(self):
        """Invalid grant issued_at must be rejected."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.grant["issued_at"] = "not-a-timestamp"
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule,
                                        {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertEqual(report["overall_status"], "BLOCKED")
            self.assertTrue(
                any("grant.issued_at" in e.lower()
                    for e in report.get("errors", [])),
                f"Expected grant.issued_at error, got: {report.get('errors')}")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_timestamp_artifact_manifest_sealed_at_invalid(self):
        """Invalid artifact_manifest sealed_at must be rejected."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            manifest = {
                "schema": "iaaf.artifact.v1",
                "experiment_id": capsule.experiment_id,
                "artifacts": {},
                "declared_outputs": [],
                "missing_declared_outputs": [],
                "unexpected_outputs": [],
                "sealed_at": "not-a-timestamp",
            }
            manifest_id = capsule_mod._sha256_bytes(
                capsule_mod._canonical_json(manifest))
            capsule.evidence_objects[manifest_id] = manifest
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule,
                                        {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertEqual(report["overall_status"], "BLOCKED")
            self.assertTrue(
                any("artifact_manifest.sealed_at" in e.lower()
                    for e in report.get("errors", [])),
                f"Expected artifact_manifest.sealed_at error, got: {report.get('errors')}")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_timestamp_space_separator_rejected(self):
        """Timestamp with space separator instead of T must be rejected."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.sealed_at = "2026-12-07 10:00:00.000Z"
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule,
                                        {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertEqual(report["overall_status"], "BLOCKED")
            self.assertTrue(
                any("capsule.sealed_at" in e.lower()
                    for e in report.get("errors", [])),
                f"Expected capsule.sealed_at error, got: {report.get('errors')}")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_timestamp_null_rejected(self):
        """Null timestamp must be rejected."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.sealed_at = None
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                capsule, {}, {}, trust_policy)
            self.assertEqual(report["overall_status"], "BLOCKED")
            self.assertTrue(
                any("sealed_at" in e.lower()
                    for e in report.get("errors", [])),
                f"Expected sealed_at error, got: {report.get('errors')}")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_forged_assurance_verdicts_rejected(self):
        """A capsule-supplied VERIFIED verdict must not be promoted by the verifier.

        Creates a capsule with forged VERIFIED verdicts for every critical
        dimension, signs it with the publicly known demo key, and verifies
        that the final result cannot become VERIFIED.
        """
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            # Add forged VERIFIED verdicts for all critical dimensions
            forged_verdicts = [
                capsule_mod.AssuranceVerdict(
                    claim_id="forged-claim",
                    dimension=dim,
                    status="VERIFIED",
                    evidence_references=[],
                    verification_procedure="forged",
                    limitations=[],
                    trusted_keys=["demo-key-001"],
                    determined_at="2026-12-07T10:00:00.000Z",
                    determined_by="attacker",
                )
                for dim in ("artifact_integrity", "execution_identity",
                            "evaluator_independence", "measurement_validity")
            ]
            capsule.assurance_verdicts = forged_verdicts
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)

            # Embedded VERIFIED verdicts must not be promoted by the verifier.
            # Without independent evidence, critical dimensions must be UNKNOWN.
            self.assertEqual(report["dimensions"]["execution_identity"]["status"], "UNKNOWN")
            self.assertEqual(report["dimensions"]["evaluator_independence"]["status"], "UNKNOWN")
            self.assertEqual(report["dimensions"]["measurement_validity"]["status"], "UNKNOWN")
            self.assertNotEqual(report["overall_status"], "VERIFIED")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_unknown_protocol_version(self):
        """A capsule with unknown schema version must fail verification."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.schema = "iaaf.capsule.v99"
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, _, _, _ = capsule_mod.extract_capsule_archive(archive)
            self.assertEqual(extracted.schema, "iaaf.capsule.v99")

            # Verification must explicitly reject unsupported schema versions
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, {}, {}, trust_policy)
            self.assertEqual(report["overall_status"], "BLOCKED")
            self.assertIn("unsupported", report.get("errors", [])[0].lower()
                          if report.get("errors") else "")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)


class TestPathTraversal(unittest.TestCase):
    """Archive members must not allow path traversal."""

    def test_path_traversal_rejected(self):
        """An archive with .. in a member name must be rejected."""
        bad_data = b"PK\x03\x04"  # minimal zip local file header signature
        # Build a zip with a traversal path
        import io
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as zf:
            zi = zipfile.ZipInfo(filename="../evil.txt", date_time=(1980, 1, 1, 0, 0, 0))
            zf.writestr(zi, b"bad")
        traversal_archive = buffer.getvalue()

        with self.assertRaises(ValueError):
            capsule_mod.extract_capsule_archive(traversal_archive)

    def test_absolute_path_rejected(self):
        import io
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as zf:
            zi = zipfile.ZipInfo(filename="/etc/passwd", date_time=(1980, 1, 1, 0, 0, 0))
            zf.writestr(zi, b"bad")
        abs_archive = buffer.getvalue()

        with self.assertRaises(ValueError):
            capsule_mod.extract_capsule_archive(abs_archive)


class TestTrustPolicy(unittest.TestCase):
    """Trust policy loading and key lookup."""

    def test_trusted_key_found(self):
        policy = capsule_mod.TrustPolicy.from_dict(
            _make_trust_policy("key-1", trusted=True))
        pk = policy.public_key_for("key-1")
        self.assertIsNotNone(pk)
        self.assertTrue(policy.is_trusted("key-1"))
        self.assertEqual(policy.roles_for("key-1"), ["capsule-signer", "evaluator"])

    def test_untrusted_key_not_found(self):
        policy = capsule_mod.TrustPolicy.from_dict(
            _make_trust_policy("key-1", trusted=False))
        self.assertIsNone(policy.public_key_for("key-1"))
        self.assertFalse(policy.is_trusted("key-1"))

    def test_missing_key(self):
        policy = capsule_mod.TrustPolicy.from_dict(
            _make_trust_policy("key-1"))
        self.assertIsNone(policy.public_key_for("key-2"))
        self.assertFalse(policy.is_trusted("key-2"))


class TestCanonicalJSON(unittest.TestCase):
    """Canonical JSON must be deterministic."""

    def test_deterministic(self):
        obj = {"b": 2, "a": 1, "c": {"d": 4, "b": 3}}
        data1 = capsule_mod._canonical_json(obj)
        data2 = capsule_mod._canonical_json(obj)
        self.assertEqual(data1, data2)
        self.assertIn(b'"a":1', data1)
        self.assertIn(b'"b":2', data1)

    def test_sha256(self):
        h1 = capsule_mod._sha256_bytes(b"hello")
        h2 = capsule_mod._sha256_bytes(b"hello")
        h3 = capsule_mod._sha256_bytes(b"world")
        self.assertEqual(h1, h2)
        self.assertNotEqual(h1, h3)
        self.assertEqual(len(h1), 64)  # SHA-256 hex


class TestArchiveSecurity(unittest.TestCase):
    """Archive security: duplicate entries, symlinks, oversized members."""

    def test_duplicate_zip_entries(self):
        """A zip with duplicate member names must be rejected on extraction."""
        import io
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as zf:
            zi = zipfile.ZipInfo(filename="capsule.json", date_time=(1980, 1, 1, 0, 0, 0))
            zf.writestr(zi, b"first")
            zi2 = zipfile.ZipInfo(filename="capsule.json", date_time=(1980, 1, 1, 0, 0, 0))
            zf.writestr(zi2, b"second")
        dup_archive = buffer.getvalue()

        with self.assertRaises(ValueError):
            capsule_mod.extract_capsule_archive(dup_archive)

    def test_symlink_rejected(self):
        """A zip containing a symlink member must be rejected."""
        import io
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as zf:
            # create_system=3 (Unix) with symlink mode bit set
            zi = zipfile.ZipInfo(filename="evil.sym", date_time=(1980, 1, 1, 0, 0, 0))
            zi.create_system = 3
            zi.external_attr = 0o120000 << 16  # symlink
            zf.writestr(zi, b"target")
        symlink_archive = buffer.getvalue()

        with self.assertRaises(ValueError):
            capsule_mod.extract_capsule_archive(symlink_archive)

    def test_windows_drive_qualified_path_rejected(self):
        """A zip member with a Windows drive-qualified path must be rejected."""
        import io
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as zf:
            zi = zipfile.ZipInfo(filename="C:\\Windows\\evil.txt", date_time=(1980, 1, 1, 0, 0, 0))
            zf.writestr(zi, b"bad")
        archive = buffer.getvalue()
        with self.assertRaises(ValueError):
            capsule_mod.extract_capsule_archive(archive)

    def test_backslash_traversal_rejected(self):
        """A zip member with backslash path traversal must be rejected."""
        import io
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as zf:
            zi = zipfile.ZipInfo(filename="..\\..\\evil.txt", date_time=(1980, 1, 1, 0, 0, 0))
            zf.writestr(zi, b"bad")
        archive = buffer.getvalue()
        with self.assertRaises(ValueError):
            capsule_mod.extract_capsule_archive(archive)

    def test_excessive_member_count_rejected(self):
        """A zip with too many members must be rejected."""
        import io
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as zf:
            for i in range(1001):
                zi = zipfile.ZipInfo(filename=f"file_{i}.txt", date_time=(1980, 1, 1, 0, 0, 0))
                zf.writestr(zi, b"x")
        archive = buffer.getvalue()
        with self.assertRaises(ValueError):
            capsule_mod.extract_capsule_archive(archive)

    def test_excessive_total_size_rejected(self):
        """A zip with excessive total uncompressed size must be rejected."""
        import io
        MAX_TOTAL_BYTES = 200 * 1024 * 1024  # 200 MB
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as zf:
            # Create a member close to but under the per-member limit
            chunk = b"x" * (10 * 1024 * 1024)  # 10 MB
            for _ in range(21):  # 21 * 10 MB = 210 MB > 200 MB
                zi = zipfile.ZipInfo(filename=f"file_{_}.bin", date_time=(1980, 1, 1, 0, 0, 0))
                zf.writestr(zi, chunk)
        archive = buffer.getvalue()
        with self.assertRaises(ValueError):
            capsule_mod.extract_capsule_archive(archive)

    def test_excessive_compression_ratio_rejected(self):
        """A zip with excessive compression ratio must be rejected."""
        import io
        buffer = io.BytesIO()
        # Use ZIP_DEFLATED with highly compressible data to create a
        # compression ratio > 100
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("compressible.txt", b"A" * 1000000,
                        compress_type=zipfile.ZIP_DEFLATED)
        archive = buffer.getvalue()
        with zipfile.ZipFile(io.BytesIO(archive)) as zf:
            info = zf.getinfo("compressible.txt")
            ratio = info.file_size / max(info.compress_size, 1)
            self.assertGreater(ratio, 100,
                               f"Expected compression ratio >100, got {ratio}")
        # Extraction must reject the archive
        with self.assertRaises(ValueError):
            capsule_mod.extract_capsule_archive(archive)


class TestOversizedEntries(unittest.TestCase):
    """Oversized archive members must be rejected."""

    def test_oversized_member(self):
        """A member exceeding the size limit must be rejected."""
        MAX_MEMBER_BYTES = 50 * 1024 * 1024  # 50 MB
        import io
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as zf:
            zi = zipfile.ZipInfo(filename="capsule.json", date_time=(1980, 1, 1, 0, 0, 0))
            zf.writestr(zi, b"{}")
            zi = zipfile.ZipInfo(filename="artifacts/big.bin", date_time=(1980, 1, 1, 0, 0, 0))
            zf.writestr(zi, b"x" * (MAX_MEMBER_BYTES + 1))
        oversized_archive = buffer.getvalue()

        with self.assertRaises(ValueError):
            capsule_mod.extract_capsule_archive(oversized_archive)


class TestMissingEvidence(unittest.TestCase):
    """Missing evidence must cause verification issues."""

    def test_missing_artifact_manifest(self):
        """A capsule with no artifact manifest should not be VERIFIED."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            # No artifact manifest means artifacts can't be validated
            self.assertNotEqual(report["overall_status"], "VERIFIED")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)


class TestMalformedTimestamps(unittest.TestCase):
    """Malformed timestamps in capsule metadata must cause rejection."""

    def test_malformed_sealed_at_timestamp(self):
        """A capsule with a malformed sealed_at timestamp must fail verification."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.sealed_at = "not-a-timestamp"
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            # Malformed timestamp must cause rejection → BLOCKED
            self.assertEqual(report["overall_status"], "BLOCKED")
            self.assertIn("timestamp", report.get("errors", [""])[0].lower()
                          if report.get("errors") else "")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_impossible_month_timestamp(self):
        """A capsule with an impossible month (month 99) must fail verification."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.sealed_at = "2026-99-01T10:00:00.000Z"
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertEqual(report["overall_status"], "BLOCKED")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_impossible_day_timestamp(self):
        """A capsule with an impossible day (Feb 30) must fail verification."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.sealed_at = "2026-02-30T10:00:00.000Z"
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertEqual(report["overall_status"], "BLOCKED")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_impossible_hour_timestamp(self):
        """A capsule with an impossible hour (hour 99) must fail verification."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.sealed_at = "2026-12-07T99:00:00.000Z"
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertEqual(report["overall_status"], "BLOCKED")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_valid_utc_timestamp_passes(self):
        """A valid UTC timestamp must pass verification."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.sealed_at = "2026-12-07T10:00:00.000Z"
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertNotIn("timestamp", str(report.get("errors", [])).lower())
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_valid_offset_timestamp_passes(self):
        """A valid explicit-offset timestamp must pass verification."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.sealed_at = "2026-12-07T10:00:00.000+05:30"
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertNotIn("timestamp", str(report.get("errors", [])).lower())
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_timestamp_date_only_rejected(self):
        """A date-only value rejected without exception."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.sealed_at = "2026-12-07"
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})
            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(extracted, ev, art, trust_policy)
            self.assertEqual(report["overall_status"], "BLOCKED")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_feb_29_non_leap_year_rejected(self):
        """February 29 in a non-leap year must fail verification."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.sealed_at = "2025-02-29T10:00:00.000Z"
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})
            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(extracted, ev, art, trust_policy)
            self.assertEqual(report["overall_status"], "BLOCKED")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_feb_29_leap_year_passes(self):
        """February 29 in a leap year must pass verification."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.sealed_at = "2024-02-29T10:00:00.000Z"
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})
            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(extracted, ev, art, trust_policy)
            self.assertNotIn("timestamp", str(report.get("errors", [])).lower())
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_offset_hour_99_rejected(self):
        """Timezone offset hour 99 must fail verification."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.sealed_at = "2026-12-07T10:00:00.000+99:00"
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})
            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(extracted, ev, art, trust_policy)
            self.assertEqual(report["overall_status"], "BLOCKED")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_offset_minute_99_rejected(self):
        """Timezone offset minute 99 must fail verification."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.sealed_at = "2026-12-07T10:00:00.000+05:99"
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})
            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(extracted, ev, art, trust_policy)
            self.assertEqual(report["overall_status"], "BLOCKED")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_max_fractional_precision_passes(self):
        """Maximum fractional precision (6 digits) must pass verification."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.sealed_at = "2026-12-07T10:00:00.123456Z"
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})
            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(extracted, ev, art, trust_policy)
            self.assertNotIn("timestamp", str(report.get("errors", [])).lower())
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_min_fractional_precision_passes(self):
        """Minimum fractional precision (1 digit) must pass verification."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.sealed_at = "2026-12-07T10:00:00.1Z"
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})
            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(extracted, ev, art, trust_policy)
            self.assertNotIn("timestamp", str(report.get("errors", [])).lower())
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_timezone_boundary_plus_23_59_passes(self):
        """Timezone boundary +23:59 must pass verification."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.sealed_at = "2026-12-07T10:00:00.000+23:59"
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})
            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(extracted, ev, art, trust_policy)
            self.assertNotIn("timestamp", str(report.get("errors", [])).lower())
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_timezone_boundary_minus_12_00_passes(self):
        """Timezone boundary -12:00 must pass verification."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.sealed_at = "2026-12-07T10:00:00.000-12:00"
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})
            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(extracted, ev, art, trust_policy)
            self.assertNotIn("timestamp", str(report.get("errors", [])).lower())
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)


class TestWrongSignerRoles(unittest.TestCase):
    """Wrong signer roles must be detected and rejected."""

    def test_evaluator_only_key_rejected_as_capsule_signer(self):
        """A key trusted only as 'evaluator' must not sign a capsule."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict(key_id="demo-key-001")
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            # Trust policy where demo-key-001 has only "evaluator" role
            policy = _make_trust_policy("demo-key-001", trusted=True, roles=["evaluator"])
            policy_path = _write_trust_policy(tmpdir, policy)

            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            # Signer lacks capsule-signer role → must be rejected
            self.assertFalse(report["signer_trusted"])
            self.assertNotEqual(report["overall_status"], "VERIFIED")
            # Either role error or timestamp error should appear
            errors = report.get("errors", [])
            self.assertTrue(
                any("capsule-signer" in e.lower() or "timestamp" in e.lower()
                    for e in errors),
                f"Expected capsule-signer or timestamp error, got: {errors}")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_unknown_signer_rejected(self):
        """A signing key not in the trust policy must be rejected."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict(key_id="unknown-key")
            _sign_capsule(capsule, _demo_seed(), "unknown-key")
            archive = _archive_to_bytes(capsule, {"unknown-key": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertFalse(report["signer_trusted"])
            self.assertNotEqual(report["overall_status"], "VERIFIED")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_untrusted_signer_rejected(self):
        """A key present but not trusted must be rejected."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict(key_id="demo-key-001")
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            policy = _make_trust_policy("demo-key-001", trusted=False, roles=["capsule-signer"])
            policy_path = _write_trust_policy(tmpdir, policy)

            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertFalse(report["signer_trusted"])
            self.assertNotEqual(report["overall_status"], "VERIFIED")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_correctly_authorized_signer_passes(self):
        """A key with capsule-signer role and trusted status must pass."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict(key_id="demo-key-001")
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertTrue(report["signer_trusted"])
            self.assertIn("capsule-signer", report["signer_roles"])
            self.assertTrue(report["signature_valid"])
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_capsule_signer_cannot_inherit_evaluator_authority(self):
        """A capsule-signer key does not automatically gain evaluator authority."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict(key_id="demo-key-001")
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            # Evaluator independence remains UNKNOWN regardless of signer role
            self.assertEqual(report["dimensions"]["evaluator_independence"]["status"], "UNKNOWN")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)


class TestHardenedCapsuleParsing(unittest.TestCase):
    """Top-level capsule scalar validation must reject invalid types."""

    def test_list_valued_key_id_rejected(self):
        """A list-valued key_id must be rejected by from_dict."""
        capsule = _make_capsule_dict()
        d = capsule.to_dict()
        d["key_id"] = ["demo-key-001"]
        result = capsule_mod.Capsule.from_dict(d)
        self.assertIsNone(result)

    def test_int_valued_key_id_rejected(self):
        """An integer key_id must be rejected by from_dict."""
        capsule = _make_capsule_dict()
        d = capsule.to_dict()
        d["key_id"] = 12345
        result = capsule_mod.Capsule.from_dict(d)
        self.assertIsNone(result)

    def test_empty_key_id_rejected(self):
        """An empty key_id must be rejected by from_dict."""
        capsule = _make_capsule_dict()
        d = capsule.to_dict()
        d["key_id"] = ""
        result = capsule_mod.Capsule.from_dict(d)
        self.assertIsNone(result)

    def test_null_sealed_at_rejected(self):
        """A null sealed_at must be rejected by from_dict."""
        capsule = _make_capsule_dict()
        d = capsule.to_dict()
        d["sealed_at"] = None
        result = capsule_mod.Capsule.from_dict(d)
        self.assertIsNone(result)

    def test_non_string_schema_rejected(self):
        """A non-string schema must be rejected by from_dict."""
        capsule = _make_capsule_dict()
        d = capsule.to_dict()
        d["schema"] = 12345
        result = capsule_mod.Capsule.from_dict(d)
        self.assertIsNone(result)

    def test_unhashable_key_id_public_key_for(self):
        """TrustPolicy.public_key_for must not crash on unhashable key_id."""
        policy = capsule_mod.TrustPolicy.from_dict(_make_trust_policy())
        # A list is unhashable; .get() on a dict with a list key raises TypeError
        result = policy.public_key_for(["demo-key-001"])
        self.assertIsNone(result)

    def test_empty_string_key_id_public_key_for(self):
        """TrustPolicy.public_key_for must return None for empty key_id."""
        policy = capsule_mod.TrustPolicy.from_dict(_make_trust_policy())
        result = policy.public_key_for("")
        self.assertIsNone(result)


class TestMalformedTrustPolicies(unittest.TestCase):
    """Malformed trust policies must be rejected."""

    def test_missing_public_key(self):
        """A trust key without public_key_b64 must raise ValueError."""
        bad_policy = {
            "schema": capsule_mod.TRUST_POLICY_SCHEMA,
            "keys": {
                "bad-key": {
                    "key_id": "bad-key",
                    "roles": ["capsule-signer"],
                    "trusted": True,
                }
            },
        }
        with self.assertRaises(ValueError):
            capsule_mod.TrustPolicy.from_dict(bad_policy)

    def test_missing_key_id_in_value(self):
        """A trust key value without key_id still loads (key_id comes from dict key)."""
        bad_policy = {
            "schema": capsule_mod.TRUST_POLICY_SCHEMA,
            "keys": {
                "some-key": {
                    "public_key_b64": "zQbu1vN3GImLhFRSXKTTx4BuTrGzf9mM+gkdXn4B2/k=",
                    "roles": ["capsule-signer"],
                    "trusted": True,
                }
            },
        }
        # key_id comes from the dict key, not the value
        policy = capsule_mod.TrustPolicy.from_dict(bad_policy)
        self.assertIn("some-key", policy.keys)


class TestOverallStatus(unittest.TestCase):
    """Overall status must reflect the weakest dimension."""

    def test_overall_blocked_on_bad_signature(self):
        """A capsule with invalid signature must be BLOCKED."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.signature = "00" * 64  # bogus signature
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertEqual(report["overall_status"], "BLOCKED")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_overall_unknown_without_witness(self):
        """Without an independent witness, overall must not be VERIFIED."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            # Add artifact manifest so artifacts are valid
            manifest = {
                "schema": "iaaf.artifact.v1",
                "experiment_id": "exp-001",
                "artifacts": {},
                "declared_outputs": [],
                "missing_declared_outputs": [],
                "unexpected_outputs": [],
                "sealed_at": "2026-12-07T10:00:00.000Z",
            }
            manifest_id = capsule_mod._sha256_bytes(
                capsule_mod._canonical_json(manifest))
            capsule.evidence_objects[manifest_id] = manifest
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            # With no independent witness, execution_identity, evaluator_independence,
            # measurement_validity are all UNKNOWN → overall is UNKNOWN
            self.assertNotEqual(report["overall_status"], "VERIFIED")
            self.assertEqual(report["dimensions"]["execution_identity"]["status"], "UNKNOWN")
            self.assertEqual(report["dimensions"]["evaluator_independence"]["status"], "UNKNOWN")
            self.assertEqual(report["dimensions"]["measurement_validity"]["status"], "UNKNOWN")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)


class TestDemoKeyAuthority(unittest.TestCase):
    """The publicly known demo key cannot establish independent authority."""

    def test_demo_key_cannot_establish_evaluator_authority(self):
        """A publicly known signing key cannot prove evaluator independence."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)

            # Signature is valid under the trust policy, but evaluator independence
            # must still be UNKNOWN — a publicly known key cannot establish
            # independent evaluator authority.
            self.assertTrue(report["signature_valid"])
            self.assertTrue(report["signer_trusted"])
            self.assertEqual(report["dimensions"]["evaluator_independence"]["status"], "UNKNOWN")
            self.assertNotEqual(report["overall_status"], "VERIFIED")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)


class TestEvidenceSchema(unittest.TestCase):
    """Every evidence object must be a validated dictionary before use."""

    def test_evidence_object_not_dict(self):
        """A non-dict evidence object must be rejected."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            # Evidence object that is a list, not a dict
            capsule.evidence_objects["bad-id"] = ["unexpected", "list"]
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertNotEqual(report["overall_status"], "VERIFIED")
            self.assertFalse(report["evidence_valid"])
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_evidence_object_missing_schema(self):
        """An evidence object without a schema must be rejected."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.evidence_objects["bad-id"] = {"experiment_id": capsule.experiment_id}
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertNotEqual(report["overall_status"], "VERIFIED")
            self.assertFalse(report["evidence_valid"])
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_evidence_type_schema_mismatch(self):
        """Evidence reference type must match the referenced object's schema."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            source_obj = {
                "schema": "iaaf.source.v1",
                "experiment_id": capsule.experiment_id,
                "base_commit": "sha256:demo",
                "experiment_commit": "sha256:demo",
                "diff_hash": "sha256:demo",
                "modified_files": [],
                "protected_files_untouched": True,
                "target_content_hash": "sha256:placeholder",
                "evaluator_content_hash": "sha256:placeholder",
                "recorded_at": "2026-12-07T10:00:00.000Z",
            }
            evidence_id = capsule_mod._sha256_bytes(
                capsule_mod._canonical_json(source_obj))
            capsule.evidence_objects[evidence_id] = source_obj
            capsule.evidence_references.append(capsule_mod.EvidenceReference(
                claim_id="claim-001",
                evidence_id=evidence_id,
                evidence_type="execution_identity",  # WRONG: should be source_provenance
                supports=True,
                sufficiency="sufficient",
                recorded_at="2026-12-07T10:00:00.000Z",
            ))
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertNotEqual(report["overall_status"], "VERIFIED")
            self.assertFalse(report["evidence_valid"])
            self.assertIn("type", str(report.get("errors", [])).lower())
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_evidence_unknown_type_rejected(self):
        """Evidence reference with unknown type must be rejected."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            source_obj = {
                "schema": "iaaf.source.v1",
                "experiment_id": capsule.experiment_id,
                "base_commit": "sha256:demo",
                "experiment_commit": "sha256:demo",
                "diff_hash": "sha256:demo",
                "modified_files": [],
                "protected_files_untouched": True,
                "target_content_hash": "sha256:placeholder",
                "evaluator_content_hash": "sha256:placeholder",
                "recorded_at": "2026-12-07T10:00:00.000Z",
            }
            evidence_id = capsule_mod._sha256_bytes(
                capsule_mod._canonical_json(source_obj))
            capsule.evidence_objects[evidence_id] = source_obj
            capsule.evidence_references.append(capsule_mod.EvidenceReference(
                claim_id="claim-001",
                evidence_id=evidence_id,
                evidence_type="nonexistent_type",  # unknown type
                supports=True,
                sufficiency="sufficient",
                recorded_at="2026-12-07T10:00:00.000Z",
            ))
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertNotEqual(report["overall_status"], "VERIFIED")
            self.assertFalse(report["evidence_valid"])
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)


class TestArtifactManifestSchema(unittest.TestCase):
    """Artifact manifest entries must be properly structured."""

    def test_manifest_null_artifacts(self):
        """A null artifacts dict must be rejected."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            manifest = {
                "schema": "iaaf.artifact.v1",
                "experiment_id": capsule.experiment_id,
                "artifacts": None,
                "declared_outputs": [],
                "missing_declared_outputs": [],
                "unexpected_outputs": [],
                "sealed_at": "2026-12-07T10:00:00.000Z",
            }
            manifest_id = capsule_mod._sha256_bytes(
                capsule_mod._canonical_json(manifest))
            capsule.evidence_objects[manifest_id] = manifest
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertNotEqual(report["overall_status"], "VERIFIED")
            self.assertFalse(report["evidence_valid"])
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_manifest_bad_entry(self):
        """A non-dict artifact entry must be rejected."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            manifest = {
                "schema": "iaaf.artifact.v1",
                "experiment_id": capsule.experiment_id,
                "artifacts": {"result.json": "not-a-dict"},
                "declared_outputs": [],
                "missing_declared_outputs": [],
                "unexpected_outputs": [],
                "sealed_at": "2026-12-07T10:00:00.000Z",
            }
            manifest_id = capsule_mod._sha256_bytes(
                capsule_mod._canonical_json(manifest))
            capsule.evidence_objects[manifest_id] = manifest
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertNotEqual(report["overall_status"], "VERIFIED")
            self.assertFalse(report["evidence_valid"])
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_manifest_bad_hash(self):
        """An artifact entry with a bad SHA-256 must be rejected."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            manifest = {
                "schema": "iaaf.artifact.v1",
                "experiment_id": capsule.experiment_id,
                "artifacts": {"result.json": {
                    "sha256": "not-a-hash",
                    "size_bytes": 10,
                    "role": "experiment_artifact",
                }},
                "declared_outputs": [],
                "missing_declared_outputs": [],
                "unexpected_outputs": [],
                "sealed_at": "2026-12-07T10:00:00.000Z",
            }
            manifest_id = capsule_mod._sha256_bytes(
                capsule_mod._canonical_json(manifest))
            capsule.evidence_objects[manifest_id] = manifest
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertNotEqual(report["overall_status"], "VERIFIED")
            self.assertFalse(report["evidence_valid"])
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)


class TestEvidenceReferenceStrictBool(unittest.TestCase):
    """supports must be a real boolean, not coerced from strings."""

    def test_supports_string_rejected(self):
        """A string "false" must not be treated as boolean False."""
        tmpdir = tempfile.mkdtemp()
        try:
            ref = capsule_mod.EvidenceReference.from_dict({
                "claim_id": "claim-1",
                "evidence_id": "ev-1",
                "evidence_type": "execution_identity",
                "supports": "false",  # string, not bool
                "sufficiency": "sufficient",
                "recorded_at": "2026-12-07T10:00:00.000Z",
            })
            self.assertIsNone(ref)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_supports_string_true_rejected(self):
        """A string "true" must not be treated as boolean True."""
        tmpdir = tempfile.mkdtemp()
        try:
            ref = capsule_mod.EvidenceReference.from_dict({
                "claim_id": "claim-1",
                "evidence_id": "ev-1",
                "evidence_type": "execution_identity",
                "supports": "true",  # string, not bool
                "sufficiency": "sufficient",
                "recorded_at": "2026-12-07T10:00:00.000Z",
            })
            self.assertIsNone(ref)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_supports_int_rejected(self):
        """An integer 1 must not be treated as boolean True."""
        tmpdir = tempfile.mkdtemp()
        try:
            ref = capsule_mod.EvidenceReference.from_dict({
                "claim_id": "claim-1",
                "evidence_id": "ev-1",
                "evidence_type": "execution_identity",
                "supports": 1,  # int, not bool
                "sufficiency": "sufficient",
                "recorded_at": "2026-12-07T10:00:00.000Z",
            })
            self.assertIsNone(ref)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)


class TestCanonicalTimestamp(unittest.TestCase):
    """Strict RFC3339 timestamp parsing."""

    def test_valid_utc_timestamp(self):
        """A valid UTC timestamp must pass verification."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.sealed_at = "2026-12-07T10:00:00.000Z"
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertNotIn("timestamp", str(report.get("errors", [])).lower())
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_valid_offset_timestamp(self):
        """A valid explicit-offset timestamp must pass verification."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.sealed_at = "2026-12-07T10:00:00.000+05:30"
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertNotIn("timestamp", str(report.get("errors", [])).lower())
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_comma_fractional_rejected(self):
        """A comma fractional separator must be rejected (not RFC3339)."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.sealed_at = "2026-12-07T10:00:00,000Z"
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertEqual(report["overall_status"], "BLOCKED")
            self.assertTrue(
                any("timestamp" in e.lower() for e in report.get("errors", [])),
                f"Expected timestamp error, got: {report.get('errors')}")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_missing_seconds_rejected(self):
        """A timestamp without seconds must be rejected."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.sealed_at = "2026-12-07T10:00Z"
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertEqual(report["overall_status"], "BLOCKED")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_space_separator_rejected(self):
        """A space separator instead of T must be rejected."""
        tmpdir = tempfile.mkdtemp()
        try:
            capsule = _make_capsule_dict()
            capsule.sealed_at = "2026-12-07 10:00:00Z"
            _sign_capsule(capsule, _demo_seed(), "demo-key-001")
            archive = _archive_to_bytes(capsule, {"demo-key-001": capsule.signature})

            policy_path = _write_trust_policy(tmpdir, _make_trust_policy())
            extracted, ev, art, sigs = capsule_mod.extract_capsule_archive(archive)
            trust_policy = capsule_mod.load_trust_policy(policy_path)
            report = capsule_mod.verify_capsule_integrity(
                extracted, ev, art, trust_policy)
            self.assertEqual(report["overall_status"], "BLOCKED")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

