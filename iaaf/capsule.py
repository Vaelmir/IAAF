"""Evidence Capsule: portable, content-addressed, signed, offline-verifiable package.

Capsule archive (.iaaf) is a deterministic zip containing:

  capsule.json          Main manifest (schema, experiment_id, claims, evidence, verdicts)
  evidence/             Evidence objects (execution_identity, source_provenance, ...)
  artifacts/            Experiment artifacts
  signatures/           Ed25519 signature envelopes, one per signer key_id

Trust policy (separate JSON file) maps key_id -> {public_key, roles, trusted}.

Verification is fail-closed: missing signatures, untrusted keys, tampered
artifacts, or invalid hashes all result in verification failure.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import uuid
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from iaaf.anchor import ed25519

SCHEMA_VERSION = "iaaf.capsule.v1"
TRUST_POLICY_SCHEMA = "iaaf.trust_policy.v1"
CAPSULE_EXTENSION = ".iaaf"

ASSURANCE_STATUSES = ("VERIFIED", "INFERRED", "UNKNOWN", "BLOCKED", "CONTRADICTED")

DIMENSIONS = (
    "authorization_validity",
    "source_provenance",
    "execution_identity",
    "execution_isolation",
    "confidentiality",
    "artifact_integrity",
    "evaluator_independence",
    "measurement_validity",
    "statistical_confidence",
    "reproducibility",
    "witness_trustworthiness",
)


def _now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical_json(obj: Any) -> bytes:
    """Canonical JSON: sorted keys, compact separators, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _new_id() -> str:
    return uuid.uuid4().hex


_EVIDENCE_SCHEMA_BY_TYPE = {
    "execution_identity": "iaaf.execution.v1",
    "source_provenance": "iaaf.source.v1",
    "evaluator_attestation": "iaaf.evaluator.v1",
    "artifact_manifest": "iaaf.artifact.v1",
    "witness_attestation": "iaaf.witness_attestation.v1",
}
_EVIDENCE_SCHEMAS = set(_EVIDENCE_SCHEMA_BY_TYPE.values())
_EVIDENCE_FIELDS = {
    "iaaf.artifact.v1": ("experiment_id", "artifacts", "declared_outputs", "missing_declared_outputs", "unexpected_outputs", "sealed_at"),
    "iaaf.execution.v1": ("experiment_id", "evaluator_id", "runtime", "cwd", "files", "env_allowlist", "external", "sandbox_backend", "sandbox_config_hash", "issued_at"),
    "iaaf.source.v1": ("experiment_id", "base_commit", "experiment_commit", "diff_hash", "modified_files", "protected_files_untouched", "target_content_hash", "evaluator_content_hash", "recorded_at"),
    "iaaf.evaluator.v1": ("experiment_id", "evaluator_id", "metric_name", "metric_value", "metric_domain", "domain_valid", "finite", "non_saturated", "seeds", "seed_results", "gain_directional", "statistical_floor", "accepted", "nonce", "timestamp_utc", "signature", "key_id"),
    "iaaf.witness_attestation.v1": ("experiment_id", "witness_id", "observations", "observation_completeness", "tamper_evidence", "isolated_from_experimenter", "trust_domain", "issued_at", "signature", "key_id"),
}
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_TIMESTAMP_RE = re.compile(
    r"^"
    r"(?P<year>\d{4})-(?P<month>\d{2})-(?P<day>\d{2})T"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})"
    r"(?:\.(?P<fraction>\d{1,6}))?"
    r"(?P<zone>Z|[+-](?P<offset_hour>\d{2}):(?P<offset_minute>\d{2}))"
    r"$"
)


def _is_leap_year(year: int) -> bool:
    """Return True if year is a leap year in the Gregorian calendar."""
    return (year % 4 == 0 and year % 100 != 0) or (year % 400 == 0)


def _is_str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _validate_artifact_manifest(manifest: Any) -> bool:
    """Validate an artifact manifest evidence object structurally."""
    if not isinstance(manifest, dict):
        return False
    if manifest.get("schema") != "iaaf.artifact.v1":
        return False
    required = ("experiment_id", "artifacts", "declared_outputs",
                "missing_declared_outputs", "unexpected_outputs", "sealed_at")
    if any(field not in manifest for field in required):
        return False
    if not (isinstance(manifest["experiment_id"], str) and manifest["experiment_id"]):
        return False
    if not isinstance(manifest["artifacts"], dict):
        return False
    for name, entry in manifest["artifacts"].items():
        if not isinstance(name, str) or not name:
            return False
        if not isinstance(entry, dict):
            return False
        sha = entry.get("sha256")
        size = entry.get("size_bytes")
        role = entry.get("role")
        if not isinstance(sha, str) or not _SHA256_RE.fullmatch(sha):
            return False
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            return False
        mime = entry.get("mime_type")
        if not (isinstance(mime, str) and (mime or mime == "")) and mime is not None:
            return False
        if role not in ("experiment_artifact", "diagnostic_sidecar",
                        "protocol_control", "completion_record"):
            return False
    for field in ("declared_outputs", "missing_declared_outputs", "unexpected_outputs"):
        if not _is_str_list(manifest.get(field)):
            return False
    return True


def _valid_evidence_object(evidence_id: Any, evidence_obj: Any) -> bool:
    """Validate one evidence object before any verifier dictionary access."""
    if not isinstance(evidence_id, str) or not evidence_id:
        return False
    if not isinstance(evidence_obj, dict):
        return False
    required_fields = _EVIDENCE_FIELDS.get(evidence_obj.get("schema"))
    if required_fields is None:
        return False
    if any(field not in evidence_obj for field in required_fields):
        return False
    if evidence_obj.get("schema") == "iaaf.artifact.v1":
        return _validate_artifact_manifest(evidence_obj)
    return True


def _public_key_b64(public_key_bytes: bytes) -> str:
    return base64.b64encode(public_key_bytes).decode("ascii")


def _public_key_from_b64(b64: str) -> bytes:
    return base64.b64decode(b64)


def _sign(public_key_bytes: bytes, private_seed: bytes, msg: bytes) -> str:
    """Return hex signature. Caller holds the private seed."""
    sig = ed25519.sign(private_seed, msg)
    return sig.hex()


def _verify(public_key_bytes: bytes, sig_hex: str, msg: bytes) -> bool:
    try:
        sig = bytes.fromhex(sig_hex)
    except (ValueError, TypeError):
        return False
    return ed25519.verify(public_key_bytes, sig, msg)


@dataclass
class TrustKey:
    key_id: str
    public_key: bytes
    roles: list[str]
    trusted: bool

    def to_dict(self) -> dict:
        return {
            "key_id": self.key_id,
            "public_key_b64": _public_key_b64(self.public_key),
            "roles": self.roles,
            "trusted": self.trusted,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "TrustKey":
        # Accept either "public_key_b64" (trust policy format) or "public_key"
        pk_b64 = d.get("public_key_b64") or d.get("public_key")
        if pk_b64 is None:
            raise ValueError("trust key missing public_key/public_key_b64")
        # key_id may come from the dict key, so fall back if missing in value
        key_id = d.get("key_id", "")
        return cls(
            key_id=key_id,
            public_key=_public_key_from_b64(pk_b64),
            roles=list(d.get("roles", [])),
            trusted=bool(d.get("trusted", False)),
        )


@dataclass
class TrustPolicy:
    schema: str
    keys: dict[str, TrustKey] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "schema": self.schema,
            "keys": {kid: k.to_dict() for kid, k in self.keys.items()},
        }

    @classmethod
    def from_dict(cls, d: dict) -> "TrustPolicy":
        return cls(
            schema=d.get("schema", TRUST_POLICY_SCHEMA),
            keys={kid: TrustKey.from_dict(kd)
                  for kid, kd in d.get("keys", {}).items()},
        )

    def public_key_for(self, key_id: str) -> bytes | None:
        if not isinstance(key_id, str) or not key_id:
            return None
        k = self.keys.get(key_id)
        if k is None or not k.trusted:
            return None
        return k.public_key

    def roles_for(self, key_id: str) -> list[str]:
        k = self.keys.get(key_id)
        if k is None:
            return []
        return list(k.roles)

    def is_trusted(self, key_id: str) -> bool:
        k = self.keys.get(key_id)
        return k is not None and k.trusted


def generate_demo_seed() -> bytes:
    """Generate a deterministic demo seed (NOT for production use)."""
    return hashlib.sha256(b"iaaf-demo-seed-v0.1.0-alpha").digest()


def load_trust_policy(path: str | Path) -> TrustPolicy:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"trust policy not found: {p}")
    with open(p, "r", encoding="utf-8") as f:
        d = json.load(f)
    return TrustPolicy.from_dict(d)


def write_trust_policy(path: str | Path, policy: TrustPolicy) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(json.dumps(policy.to_dict(), indent=2, sort_keys=True))
        f.write("\n")


def build_trust_policy(entries: list[dict]) -> TrustPolicy:
    """Build a trust policy from a list of {key_id, public_key_b64, roles, trusted}."""
    keys = {}
    for e in entries:
        k = TrustKey(
            key_id=e["key_id"],
            public_key=_public_key_from_b64(e["public_key_b64"]),
            roles=list(e.get("roles", [])),
            trusted=bool(e.get("trusted", False)),
        )
        keys[k.key_id] = k
    return TrustPolicy(schema=TRUST_POLICY_SCHEMA, keys=keys)


@dataclass
class Claim:
    claim_id: str
    experiment_id: str
    proposition: str
    scope: str
    required_evidence_types: list[str]
    required_assurance_levels: dict[str, str]
    verification_procedure: str
    falsification_conditions: list[str]
    known_limitations: list[str]
    created_at: str
    created_by: str

    def to_dict(self) -> dict:
        return {
            "schema": "iaaf.claim.v1",
            "claim_id": self.claim_id,
            "experiment_id": self.experiment_id,
            "proposition": self.proposition,
            "scope": self.scope,
            "required_evidence_types": self.required_evidence_types,
            "required_assurance_levels": self.required_assurance_levels,
            "verification_procedure": self.verification_procedure,
            "falsification_conditions": self.falsification_conditions,
            "known_limitations": self.known_limitations,
            "created_at": self.created_at,
            "created_by": self.created_by,
        }

    @classmethod
    def from_dict(cls, d: dict):
        """Build a Claim from a dict. Returns None on malformed input."""
        try:
            if not isinstance(d, dict):
                return None
            for _field in ("claim_id", "experiment_id", "proposition", "scope",
                           "required_evidence_types", "required_assurance_levels",
                           "verification_procedure", "falsification_conditions",
                           "known_limitations", "created_at", "created_by"):
                if _field not in d:
                    return None
            # Validate scalar string fields are non-empty strings
            for _field in ("claim_id", "experiment_id", "proposition", "scope",
                           "verification_procedure", "created_at", "created_by"):
                if not isinstance(d.get(_field), str) or not d.get(_field):
                    return None
            if not (isinstance(d.get("required_evidence_types"), list)
                    and isinstance(d.get("required_assurance_levels"), dict)
                    and isinstance(d.get("falsification_conditions"), list)
                    and isinstance(d.get("known_limitations"), list)):
                return None
            return cls(
                claim_id=d.get("claim_id"),
                experiment_id=d.get("experiment_id"),
                proposition=d.get("proposition"),
                scope=d.get("scope"),
                required_evidence_types=list(d.get("required_evidence_types")),
                required_assurance_levels=dict(d.get("required_assurance_levels")),
                verification_procedure=d.get("verification_procedure"),
                falsification_conditions=list(d.get("falsification_conditions")),
                known_limitations=list(d.get("known_limitations")),
                created_at=d.get("created_at"),
                created_by=d.get("created_by"),
            )
        except Exception:
            return None


@dataclass
class AssuranceVerdict:
    claim_id: str
    dimension: str
    status: str
    evidence_references: list[str]
    verification_procedure: str
    limitations: list[str]
    trusted_keys: list[str]
    determined_at: str
    determined_by: str

    def to_dict(self) -> dict:
        return {
            "schema": "iaaf.assurance.v1",
            "claim_id": self.claim_id,
            "dimension": self.dimension,
            "status": self.status,
            "evidence_references": self.evidence_references,
            "verification_procedure": self.verification_procedure,
            "limitations": self.limitations,
            "trusted_keys": self.trusted_keys,
            "determined_at": self.determined_at,
            "determined_by": self.determined_by,
        }

    @classmethod
    def from_dict(cls, d: dict):
        """Build an AssuranceVerdict from a dict. Returns None on malformed input."""
        try:
            if not isinstance(d, dict):
                return None
            if not all(_f in d for _f in ("claim_id", "dimension", "status",
                                           "evidence_references",
                                           "verification_procedure",
                                           "limitations", "trusted_keys",
                                           "determined_at", "determined_by")):
                return None
            # Validate scalar string fields are non-empty strings
            for _field in ("claim_id", "dimension", "status",
                           "verification_procedure", "determined_at", "determined_by"):
                if not isinstance(d.get(_field), str) or not d.get(_field):
                    return None
            if not (isinstance(d.get("evidence_references"), list)
                    and isinstance(d.get("limitations"), list)
                    and isinstance(d.get("trusted_keys"), list)):
                return None
            return cls(
                claim_id=d.get("claim_id"), dimension=d.get("dimension"),
                status=d.get("status"),
                evidence_references=list(d.get("evidence_references")),
                verification_procedure=d.get("verification_procedure"),
                limitations=list(d.get("limitations")),
                trusted_keys=list(d.get("trusted_keys")),
                determined_at=d.get("determined_at"),
                determined_by=d.get("determined_by"),
            )
        except Exception:
            return None


@dataclass
class EvidenceReference:
    claim_id: str
    evidence_id: str
    evidence_type: str
    supports: bool
    sufficiency: str
    recorded_at: str

    def to_dict(self) -> dict:
        return {
            "schema": "iaaf.evidence.v1",
            "claim_id": self.claim_id,
            "evidence_id": self.evidence_id,
            "evidence_type": self.evidence_type,
            "supports": self.supports,
            "sufficiency": self.sufficiency,
            "recorded_at": self.recorded_at,
        }

    @classmethod
    def from_dict(cls, d: dict):
        """Build an EvidenceReference from a dict. Returns None on malformed input."""
        try:
            if not isinstance(d, dict):
                return None
            if not all(_f in d for _f in ("claim_id", "evidence_id", "evidence_type",
                                          "supports", "sufficiency", "recorded_at")):
                return None
            claim_id = d.get("claim_id")
            evidence_id = d.get("evidence_id")
            evidence_type = d.get("evidence_type")
            supports = d.get("supports")
            sufficiency = d.get("sufficiency")
            recorded_at = d.get("recorded_at")
            if not isinstance(claim_id, str) or not claim_id:
                return None
            if not isinstance(evidence_id, str) or not evidence_id:
                return None
            if not isinstance(evidence_type, str) or not evidence_type:
                return None
            if not isinstance(supports, bool):
                return None
            if sufficiency not in ("sufficient", "partial", "insufficient"):
                return None
            if not isinstance(recorded_at, str) or not recorded_at:
                return None
            return cls(
                claim_id=claim_id,
                evidence_id=evidence_id,
                evidence_type=evidence_type,
                supports=supports,
                sufficiency=sufficiency,
                recorded_at=recorded_at,
            )
        except Exception:
            return None


@dataclass
class ArtifactEntry:
    name: str
    sha256: str
    size_bytes: int
    role: str  # experiment_artifact | diagnostic_sidecar | protocol_control | completion_record

    def to_dict(self) -> dict:
        return {
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "mime_type": None,
            "role": self.role,
        }


@dataclass
class ArtifactManifest:
    experiment_id: str
    artifacts: dict[str, ArtifactEntry]
    declared_outputs: list[str]
    missing_declared_outputs: list[str]
    unexpected_outputs: list[str]
    sealed_at: str

    def to_dict(self) -> dict:
        return {
            "schema": "iaaf.artifact.v1",
            "experiment_id": self.experiment_id,
            "artifacts": {k: v.to_dict() for k, v in self.artifacts.items()},
            "declared_outputs": self.declared_outputs,
            "missing_declared_outputs": self.missing_declared_outputs,
            "unexpected_outputs": self.unexpected_outputs,
            "sealed_at": self.sealed_at,
        }


@dataclass
class Capsule:
    schema: str
    capsule_id: str
    experiment_id: str
    sealed_at: str
    sealed_by: str
    charter: dict
    grant: dict
    claims: list[Claim]
    evidence_references: list[EvidenceReference]
    evidence_objects: dict[str, dict]
    assurance_verdicts: list[AssuranceVerdict]
    replication_records: list[dict]
    signature: str
    key_id: str
    disclaimer: str

    def to_dict(self) -> dict:
        return {
            "schema": self.schema,
            "capsule_id": self.capsule_id,
            "experiment_id": self.experiment_id,
            "sealed_at": self.sealed_at,
            "sealed_by": self.sealed_by,
            "charter": self.charter,
            "grant": self.grant,
            "claims": [c.to_dict() for c in self.claims],
            "evidence_references": [e.to_dict() for e in self.evidence_references],
            "evidence_objects": self.evidence_objects,
            "assurance_verdicts": [v.to_dict() for v in self.assurance_verdicts],
            "replication_records": self.replication_records,
            "signature": self.signature,
            "key_id": self.key_id,
            "disclaimer": self.disclaimer,
        }

    @classmethod
    def from_dict(cls, d: dict):
        """Build a Capsule from a dict. Returns None on malformed input."""
        try:
            if not isinstance(d, dict):
                return None
            for _field in ("schema", "capsule_id", "experiment_id", "sealed_at",
                           "sealed_by", "charter", "grant", "signature", "key_id"):
                if _field not in d:
                    return None
            # Validate scalar fields are non-empty strings
            for _field in ("schema", "capsule_id", "experiment_id", "sealed_at",
                           "sealed_by", "signature", "key_id"):
                if not isinstance(d.get(_field), str) or not d.get(_field):
                    return None
            if not (isinstance(d.get("charter"), dict)
                    and isinstance(d.get("grant"), dict)
                    and isinstance(d.get("claims"), list)
                    and isinstance(d.get("evidence_references"), list)
                    and isinstance(d.get("evidence_objects"), dict)
                    and isinstance(d.get("assurance_verdicts"), list)
                    and isinstance(d.get("replication_records"), list)):
                return None
            claims = [Claim.from_dict(c) for c in d.get("claims", [])]
            evidence_references = [EvidenceReference.from_dict(e)
                                   for e in d.get("evidence_references", [])]
            if any(c is None for c in claims) or any(e is None for e in evidence_references):
                return None
            verdicts = []
            for v in d.get("assurance_verdicts", []):
                verdict = AssuranceVerdict.from_dict(v)
                if verdict is None:
                    return None
                verdicts.append(verdict)
            return cls(
                schema=d.get("schema"),
                capsule_id=d.get("capsule_id"),
                experiment_id=d.get("experiment_id"),
                sealed_at=d.get("sealed_at"),
                sealed_by=d.get("sealed_by"),
                charter=d.get("charter"),
                grant=d.get("grant"),
                claims=claims,
                evidence_references=evidence_references,
                evidence_objects=d.get("evidence_objects"),
                assurance_verdicts=verdicts,
                replication_records=d.get("replication_records"),
                signature=d.get("signature"),
                key_id=d.get("key_id"),
                disclaimer=d.get("disclaimer", ""),
            )
        except Exception:
            return None


def _archive_name_for(path: Path) -> str:
    """Return the archive-internal path with forward slashes."""
    return str(path).replace("\\", "/")


def _is_safe_archive_name(name: str) -> bool:
    """Reject path traversal, absolute paths, drive-qualified paths, UNC paths,
    symlinks, and other unsafe archive member names."""
    if not name:
        return False
    # Reject absolute paths
    if name.startswith("/") or name.startswith("\\"):
        return False
    # Reject Windows drive-qualified paths (e.g. C:\foo)
    if len(name) >= 2 and name[1] == ":":
        return False
    # Reject UNC paths (e.g. \\server\share)
    if name.startswith("\\\\"):
        return False
    # Reject tilde-prefixed paths
    if name.startswith("~"):
        return False
    # Reject path traversal (use forward-slash normalization)
    parts = name.replace("\\", "/").split("/")
    if ".." in parts:
        return False
    return True


def _deterministic_zipinfo(name: str, data: bytes) -> zipfile.ZipInfo:
    """Create a ZipInfo with deterministic metadata (fixed date, no extra fields)."""
    zi = zipfile.ZipInfo(filename=name, date_time=(1980, 1, 1, 0, 0, 0))
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.external_attr = 0o644 << 16
    zi.create_system = 0
    return zi


def create_capsule_archive(capsule: Capsule, evidence_files: dict[str, bytes],
                           artifact_files: dict[str, bytes],
                           signature_files: dict[str, bytes]) -> bytes:
    """Build a deterministic zip archive for the capsule.

    Args:
        capsule: The Capsule object (will be signed/serialized).
        evidence_files: map of archive-relative path -> bytes for evidence/.
        artifact_files: map of archive-relative path -> bytes for artifacts/.
        signature_files: map of key_id -> signature hex for signatures/.

    Returns:
        The complete zip archive as bytes.
    """
    entries: list[tuple[str, bytes]] = []

    # capsule.json (sorted for determinism)
    capsule_bytes = _canonical_json(capsule.to_dict())
    entries.append(("capsule.json", capsule_bytes))

    # evidence/
    for name in sorted(evidence_files):
        safe = _archive_name_for(Path("evidence") / name)
        if not _is_safe_archive_name(safe):
            raise ValueError(f"unsafe archive name: {safe}")
        entries.append((safe, evidence_files[name]))

    # artifacts/
    for name in sorted(artifact_files):
        safe = _archive_name_for(Path("artifacts") / name)
        if not _is_safe_archive_name(safe):
            raise ValueError(f"unsafe archive name: {safe}")
        entries.append((safe, artifact_files[name]))

    # signatures/
    for key_id in sorted(signature_files):
        safe = _archive_name_for(Path("signatures") / f"{key_id}.sig")
        if not _is_safe_archive_name(safe):
            raise ValueError(f"unsafe archive name: {safe}")
        entries.append((safe, signature_files[key_id].encode("ascii")))

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries:
            zi = _deterministic_zipinfo(name, data)
            zf.writestr(zi, data)
    return buffer.getvalue()


def extract_capsule_archive(data: bytes) -> tuple[Capsule, dict[str, bytes], dict[str, bytes], dict[str, str]]:
    """Extract a capsule archive into its components.

    Returns:
        (capsule, evidence_files, artifact_files, signature_hex_by_key_id)
    """
    import io
    bio = io.BytesIO(data)
    with zipfile.ZipFile(bio, "r") as zf:
        names = zf.namelist()

        # Reject excessive member count
        MAX_MEMBER_COUNT = 1000
        if len(names) > MAX_MEMBER_COUNT:
            raise ValueError(
                f"too many archive members: {len(names)} (max {MAX_MEMBER_COUNT})")

        # Validate all names
        for n in names:
            if not _is_safe_archive_name(n):
                raise ValueError(f"unsafe archive member: {n}")
            # Reject symlinks and special attributes
            zi = zf.getinfo(n)
            if zi.create_system == 3 and zi.external_attr & 0o170000 == 0o120000:
                raise ValueError(f"symlink rejected: {n}")

        # Reject duplicate member names
        if len(names) != len(set(names)):
            dupes = [n for n in names if names.count(n) > 1]
            raise ValueError(f"duplicate archive members: {sorted(set(dupes))}")

        # Reject excessive per-member size
        MAX_MEMBER_BYTES = 50 * 1024 * 1024  # 50 MB per member
        MAX_TOTAL_BYTES = 200 * 1024 * 1024  # 200 MB total uncompressed
        MAX_COMPRESSION_RATIO = 100  # reject zip bombs
        total_uncompressed = 0
        for n in names:
            zi = zf.getinfo(n)
            if zi.file_size > MAX_MEMBER_BYTES:
                raise ValueError(f"oversized archive member: {n} ({zi.file_size} bytes)")
            total_uncompressed += zi.file_size
            # Compression ratio check: compressed size vs uncompressed size
            if zi.compress_size > 0 and zi.file_size / zi.compress_size > MAX_COMPRESSION_RATIO:
                raise ValueError(f"excessive compression ratio for member: {n}")
        if total_uncompressed > MAX_TOTAL_BYTES:
            raise ValueError(
                f"total uncompressed size exceeds limit: {total_uncompressed} bytes "
                f"(max {MAX_TOTAL_BYTES})")

        # Read capsule.json
        if "capsule.json" not in names:
            raise ValueError("missing capsule.json")
        capsule_dict = json.loads(zf.read("capsule.json").decode("utf-8"))
        capsule = Capsule.from_dict(capsule_dict)
        if capsule is None:
            raise ValueError("invalid capsule.json: malformed capsule structure")

        # Read evidence/
        evidence_files = {}
        for n in names:
            if n.startswith("evidence/") and not n.endswith("/"):
                evidence_files[n[len("evidence/"):]] = zf.read(n)

        # Read artifacts/
        artifact_files = {}
        for n in names:
            if n.startswith("artifacts/") and not n.endswith("/"):
                artifact_files[n[len("artifacts/"):]] = zf.read(n)

        # Read signatures/
        signature_hex_by_key_id = {}
        for n in names:
            if n.startswith("signatures/") and n.endswith(".sig") and not n.endswith("/"):
                key_id = n[len("signatures/"):-len(".sig")]
                sig_hex = zf.read(n).decode("ascii").strip()
                signature_hex_by_key_id[key_id] = sig_hex

    return capsule, evidence_files, artifact_files, signature_hex_by_key_id


def verify_capsule_integrity(capsule: Capsule, evidence_files: dict[str, bytes],
                             artifact_files: dict[str, bytes],
                             trust_policy: TrustPolicy) -> dict[str, Any]:
    """Verify capsule integrity against evidence files and trust policy.

    Returns a verification report dict with per-dimension statuses.
    """
    report: dict[str, Any] = {
        "capsule_id": capsule.capsule_id,
        "experiment_id": capsule.experiment_id,
        "schema": capsule.schema,
        "signature_valid": False,
        "signer_trusted": False,
        "signer_key_id": capsule.key_id,
        "signer_roles": [],
        "artifacts_valid": False,
        "evidence_valid": True,
        "dimensions": {},
        "overall_status": "UNKNOWN",
        "errors": [],
        "disclaimer": capsule.disclaimer,
    }

    # Reject unsupported schema versions explicitly
    if capsule.schema != "iaaf.capsule.v1":
        report["errors"].append(
            f"unsupported capsule schema version: {capsule.schema}")
        report["overall_status"] = "BLOCKED"
        return report

    # Validate timestamps across all protocol objects.
    # Required timestamps: missing → BLOCKED.
    # Optional timestamps: missing → accepted; present but invalid → BLOCKED.
    # Canonical format: ISO-8601 RFC3339-compatible, must use 'T' separator,
    # must include timezone offset.
    from datetime import datetime

    # Extract charter, grant, and manifest before timestamp validation
    charter = capsule.charter
    grant = capsule.grant

    # Find artifact manifest evidence object
    manifest_count = 0
    manifest = None
    for ev_obj in capsule.evidence_objects.values():
        if isinstance(ev_obj, dict) and ev_obj.get("schema") == "iaaf.artifact.v1":
            manifest_count += 1
            manifest = ev_obj
            break

    def _validate_timestamp(ts_value, ts_name: str, required: bool = False) -> bool:
        """Validate a single timestamp value against strict RFC3339 grammar.

        Args:
            ts_value: The timestamp value (may be None for optional fields).
            ts_name: Field name used in error messages.
            required: If True, missing/None values are errors. If False,
                missing/None values are accepted (optional fields).

        Returns True if valid (or missing for optional fields).
        Sets report errors and overall_status=BLOCKED on invalid values.
        Never raises uncaught exceptions.
        """
        # Missing value: BLOCKED only if required, otherwise accepted
        if ts_value is None:
            if required:
                report["errors"].append(
                    f"missing required timestamp in {ts_name}")
                report["overall_status"] = "BLOCKED"
                return False
            return True
        # Must be a non-empty string
        if not isinstance(ts_value, str) or not ts_value:
            report["errors"].append(
                f"missing or invalid timestamp in {ts_name}: {ts_value!r}")
            report["overall_status"] = "BLOCKED"
            return False
        m = _TIMESTAMP_RE.fullmatch(ts_value)
        if not m:
            report["errors"].append(
                f"malformed timestamp in {ts_name}: {ts_value!r}")
            report["overall_status"] = "BLOCKED"
            return False
        # Validate calendar ranges beyond regex
        year = int(m.group("year"))
        month = int(m.group("month"))
        day = int(m.group("day"))
        hour = int(m.group("hour"))
        minute = int(m.group("minute"))
        second = int(m.group("second"))
        if not (1 <= month <= 12):
            report["errors"].append(
                f"malformed timestamp in {ts_name}: {ts_value!r}")
            report["overall_status"] = "BLOCKED"
            return False
        # Month-specific day limits, including leap years
        _days_in_month = (31, 29 if _is_leap_year(year) else 28, 31, 30,
                          31, 30, 31, 31, 30, 31, 30, 31)
        if not (1 <= day <= _days_in_month[month - 1]):
            report["errors"].append(
                f"malformed timestamp in {ts_name}: {ts_value!r}")
            report["overall_status"] = "BLOCKED"
            return False
        if not (0 <= hour <= 23):
            report["errors"].append(
                f"malformed timestamp in {ts_name}: {ts_value!r}")
            report["overall_status"] = "BLOCKED"
            return False
        if not (0 <= minute <= 59):
            report["errors"].append(
                f"malformed timestamp in {ts_name}: {ts_value!r}")
            report["overall_status"] = "BLOCKED"
            return False
        # Seconds 0-59 (60 reserved for leap seconds, not accepted here)
        if not (0 <= second <= 59):
            report["errors"].append(
                f"malformed timestamp in {ts_name}: {ts_value!r}")
            report["overall_status"] = "BLOCKED"
            return False
        # Validate timezone offset ranges
        if m.group("zone") != "Z":
            offset_hour = int(m.group("offset_hour"))
            offset_minute = int(m.group("offset_minute"))
            if not (0 <= offset_hour <= 23):
                report["errors"].append(
                    f"malformed timestamp in {ts_name}: {ts_value!r}")
                report["overall_status"] = "BLOCKED"
                return False
            if not (0 <= offset_minute <= 59):
                report["errors"].append(
                    f"malformed timestamp in {ts_name}: {ts_value!r}")
                report["overall_status"] = "BLOCKED"
                return False
        return True

    def _ts_of(obj, field: str):
        """Safely get a field from a dict or object, returning None on failure."""
        try:
            if isinstance(obj, dict):
                return obj.get(field)
            return getattr(obj, field, None)
        except Exception:
            return None

    def _obj_id(obj, id_field: str, prefix: str) -> str:
        """Safely format an object identity label for error messages."""
        try:
            val = _ts_of(obj, id_field) if isinstance(obj, dict) else getattr(obj, id_field, None)
            return str(val) if val else "unknown"
        except Exception:
            return "unknown"

    # Required timestamps: missing or invalid → BLOCKED
    _validate_timestamp(capsule.sealed_at, "capsule.sealed_at", required=True)

    # Optional timestamps: missing → accepted; present but invalid → BLOCKED.
    # Charter timestamps (present-only validation)
    if isinstance(charter, dict):
        for _f in ("sealed_at", "issued_at", "created_at"):
            _validate_timestamp(charter.get(_f), f"charter.{_f}", required=False)
    # Grant timestamps: expires_at=None is explicitly allowed (optional)
    if isinstance(grant, dict):
        for _f in ("issued_at", "created_at", "expires_at"):
            _validate_timestamp(grant.get(_f), f"grant.{_f}", required=False)

    # Claim timestamps
    for claim in capsule.claims:
        _validate_timestamp(
            _ts_of(claim, "created_at"),
            f"claim.{_obj_id(claim, 'claim_id', 'claim')}.created_at",
            required=False)

    # Evidence reference timestamps
    for ref in capsule.evidence_references:
        _validate_timestamp(
            _ts_of(ref, "recorded_at"),
            f"evidence_reference.{_obj_id(ref, 'evidence_id', 'ref')}.recorded_at",
            required=False)

    # Assurance verdict timestamps
    for verdict in capsule.assurance_verdicts:
        _validate_timestamp(
            _ts_of(verdict, "determined_at"),
            f"assurance_verdict.{_obj_id(verdict, 'claim_id', 'v')}.determined_at",
            required=False)

    # Artifact manifest timestamps
    if isinstance(manifest, dict):
        _validate_timestamp(
            manifest.get("sealed_at"), "artifact_manifest.sealed_at", required=False)

    # 4a. Capsule experiment identity must be a nonempty string.
    if not isinstance(capsule.experiment_id, str) or not capsule.experiment_id:
        report["errors"].append(
            f"capsule missing experiment_id")
        report["evidence_valid"] = False
        report["artifacts_valid"] = False

    # 1. Verify signature
    public_key = trust_policy.public_key_for(capsule.key_id)
    if public_key is None:
        report["errors"].append(
            f"signer key {capsule.key_id} not found or not trusted in policy")
        report["signer_trusted"] = False
        report["signer_roles"] = []
    else:
        report["signer_trusted"] = True
        report["signer_roles"] = trust_policy.roles_for(capsule.key_id)
        # Enforce signer role: the capsule signer MUST have the
        # "capsule-signer" role. A key trusted only as an evaluator
        # must not be accepted as a capsule signer.
        if "capsule-signer" not in report["signer_roles"]:
            report["errors"].append(
                f"signer key {capsule.key_id} lacks required role 'capsule-signer'; "
                f"has {report['signer_roles']}")
            report["signer_trusted"] = False
        # Verify over capsule dict WITHOUT the signature field
        signing_dict = {k: v for k, v in capsule.to_dict().items() if k != "signature"}
        if _verify(public_key, capsule.signature,
                   _canonical_json(signing_dict)):
            report["signature_valid"] = True
        else:
            report["errors"].append("capsule signature verification failed")

    # 2. Verify artifacts against manifest
    manifest_count = 0
    manifest = None
    for ev_obj in capsule.evidence_objects.values():
        if isinstance(ev_obj, dict) and ev_obj.get("schema") == "iaaf.artifact.v1":
            manifest_count += 1
            manifest = ev_obj
    if manifest:
        expected_artifacts = manifest.get("artifacts", {})
        if not isinstance(expected_artifacts, dict):
            report["errors"].append(
                "artifact manifest artifacts field is not a dictionary")
            report["evidence_valid"] = False
            report["artifacts_valid"] = False
        else:
            all_valid = True
            for name, entry in expected_artifacts.items():
                if name not in artifact_files:
                    report["errors"].append(f"missing artifact: {name}")
                    all_valid = False
                    continue
                actual_hash = _sha256_bytes(artifact_files[name])
                if actual_hash != entry.get("sha256"):
                    report["errors"].append(
                        f"hash mismatch for artifact {name}: expected {entry.get('sha256')}, got {actual_hash}")
                    all_valid = False
                # Check size
                actual_size = len(artifact_files[name])
                if actual_size != entry.get("size_bytes"):
                    report["errors"].append(
                        f"size mismatch for artifact {name}: expected {entry.get('size_bytes')}, got {actual_size}")
                    all_valid = False
            report["artifacts_valid"] = all_valid
    else:
        # No artifact manifest: we cannot verify artifact integrity
        # without something to compare against. Fail closed.
        report["artifacts_valid"] = False
        report["errors"].append("no artifact manifest found in capsule")

    # 3. Verify evidence objects (content hashes match evidence_ids)
    all_evidence_valid = True
    for evidence_id, evidence_obj in capsule.evidence_objects.items():
        if not _valid_evidence_object(evidence_id, evidence_obj):
            report["errors"].append(
                f"evidence {evidence_id} malformed")
            report["evidence_valid"] = False
            all_evidence_valid = False
            continue
        evidence_bytes = _canonical_json(evidence_obj)
        actual_id = _sha256_bytes(evidence_bytes)
        if actual_id != evidence_id:
            report["errors"].append(
                f"evidence hash mismatch: expected {evidence_id}, got {actual_id}")
            all_evidence_valid = False
            report["evidence_valid"] = False
        # Validate timestamps within evidence objects
        if isinstance(evidence_obj, dict):
            schema = evidence_obj.get("schema")
            if schema == "iaaf.execution.v1":
                _validate_timestamp(
                    evidence_obj.get("issued_at"),
                    f"evidence {evidence_id} (execution_identity).issued_at",
                    required=True)
            elif schema == "iaaf.source.v1":
                _validate_timestamp(
                    evidence_obj.get("recorded_at"),
                    f"evidence {evidence_id} (source_provenance).recorded_at",
                    required=True)
            elif schema == "iaaf.evaluator.v1":
                _validate_timestamp(
                    evidence_obj.get("timestamp_utc"),
                    f"evidence {evidence_id} (evaluator_attestation).timestamp_utc",
                    required=True)
            elif schema == "iaaf.artifact.v1":
                _validate_timestamp(
                    evidence_obj.get("sealed_at"),
                    f"evidence {evidence_id} (artifact_manifest).sealed_at",
                    required=True)
    if not all_evidence_valid:
        report["evidence_valid"] = False
    # 4. Cross-experiment evidence binding checks
    # The artifact manifest's experiment_id must match the capsule's.
    # Reject missing, null, empty, or mismatched experiment IDs.
    manifest_count = 0
    manifest = None
    for ev_obj in capsule.evidence_objects.values():
        if isinstance(ev_obj, dict) and ev_obj.get("schema") == "iaaf.artifact.v1":
            manifest_count += 1
            manifest = ev_obj
    if manifest_count > 1:
        report["errors"].append(
            f"multiple artifact manifests found ({manifest_count}); "
            f"expected exactly one")
        report["evidence_valid"] = False
        report["artifacts_valid"] = False
    elif manifest:
        manifest_exp = manifest.get("experiment_id")
        if not isinstance(manifest_exp, str) or not manifest_exp:
            report["errors"].append(
                "artifact manifest missing experiment_id")
            report["evidence_valid"] = False
            report["artifacts_valid"] = False
        elif manifest_exp != capsule.experiment_id:
            report["errors"].append(
                f"artifact manifest experiment_id {manifest_exp} does not match "
                f"capsule experiment_id {capsule.experiment_id}")
            report["evidence_valid"] = False

    # Every evidence reference must resolve to an existing evidence object
    # and belong to the same experiment. Missing experiment IDs are rejected.
    for ref in capsule.evidence_references:
        ref_evidence = capsule.evidence_objects.get(ref.evidence_id)
        if ref_evidence is None:
            report["errors"].append(
                f"evidence reference {ref.evidence_id} not found in capsule")
            report["evidence_valid"] = False
            continue
        if not isinstance(ref_evidence, dict):
            report["errors"].append(
                f"evidence {ref.evidence_id} is not an object")
            report["evidence_valid"] = False
            continue
        ref_exp = ref_evidence.get("experiment_id")
        if not isinstance(ref_exp, str) or not ref_exp:
            report["errors"].append(
                f"evidence {ref.evidence_id} missing experiment_id")
            report["evidence_valid"] = False
        elif ref_exp != capsule.experiment_id:
            report["errors"].append(
                f"evidence {ref.evidence_id} experiment_id {ref_exp} does not match "
                f"capsule experiment_id {capsule.experiment_id}")
            report["evidence_valid"] = False
        # Evidence type must match the referenced object's schema
        ref_type = ref.evidence_type
        ref_schema = ref_evidence.get("schema")
        expected_schema = _EVIDENCE_SCHEMA_BY_TYPE.get(ref_type)
        if expected_schema is None:
            report["errors"].append(
                f"evidence {ref.evidence_id} has unknown type: {ref_type}")
            report["evidence_valid"] = False
        elif ref_schema is not None and ref_schema != expected_schema:
            report["errors"].append(
                f"evidence {ref.evidence_id} type {ref_type} does not match "
                f"schema {ref_evidence.get('schema')}")
            report["evidence_valid"] = False

    # Unexpected artifact files (present on disk but not declared in manifest)
    if manifest:
        expected_artifacts = manifest.get("artifacts", {})
        if not isinstance(expected_artifacts, dict):
            report["errors"].append(
                "artifact manifest artifacts field is not a dictionary")
            report["evidence_valid"] = False
        else:
            declared = set(expected_artifacts.keys())
            unexpected = set(artifact_files.keys()) - declared
            for name in sorted(unexpected):
                report["errors"].append(f"unexpected artifact file: {name}")
                report["artifacts_valid"] = False

    # 4b. Charter experiment identity must match capsule experiment_id.
    charter = capsule.charter
    if not isinstance(charter, dict):
        report["errors"].append("charter missing or not an object")
        report["evidence_valid"] = False
    else:
        charter_exp = charter.get("experiment_id")
        if not isinstance(charter_exp, str) or not charter_exp:
            report["errors"].append("charter missing experiment_id")
            report["evidence_valid"] = False
        elif charter_exp != capsule.experiment_id:
            report["errors"].append(
                f"charter experiment_id {charter_exp} does not match "
                f"capsule experiment_id {capsule.experiment_id}")
            report["evidence_valid"] = False

    # 4c. Grant experiment identity must match capsule experiment_id.
    grant = capsule.grant
    if not isinstance(grant, dict):
        report["errors"].append("grant missing or not an object")
        report["evidence_valid"] = False
    else:
        grant_exp = grant.get("experiment_id")
        if not isinstance(grant_exp, str) or not grant_exp:
            report["errors"].append("grant missing experiment_id")
            report["evidence_valid"] = False
        elif grant_exp != capsule.experiment_id:
            report["errors"].append(
                f"grant experiment_id {grant_exp} does not match "
                f"capsule experiment_id {capsule.experiment_id}")
            report["evidence_valid"] = False

    # 4d. Every claim's experiment_id must match capsule experiment_id.
    for claim in capsule.claims:
        claim_exp = claim.get("experiment_id") if isinstance(claim, dict) else getattr(claim, "experiment_id", None)
        if not isinstance(claim_exp, str) or not claim_exp:
            report["errors"].append(f"claim missing experiment_id")
            report["evidence_valid"] = False
        elif claim_exp != capsule.experiment_id:
            report["errors"].append(
                f"claim experiment_id {claim_exp} does not match "
                f"capsule experiment_id {capsule.experiment_id}")
            report["evidence_valid"] = False

    # Missing required evidence cannot become VERIFIED
    if not report["evidence_valid"]:
        report["artifacts_valid"] = False

    # 5. Compute per-dimension assurance statuses
    dimensions = {}
    for dim in DIMENSIONS:
        dim_status = _compute_dimension_status(
            dim, capsule, report, trust_policy)
        dimensions[dim] = dim_status
    report["dimensions"] = dimensions

    # 5. Overall status: never stronger than weakest required dimension
    # For v0.1: overall is VERIFIED only if signature, artifacts, evidence,
    # and all critical dimensions are VERIFIED. If any critical dimension is
    # UNKNOWN, overall is UNKNOWN (we verified what we could, but cannot
    # claim the experiment itself is verified). BLOCKED is reserved for
    # active verification failure (bad signature, untrusted signer).
    critical = ("artifact_integrity", "execution_identity",
                "evaluator_independence", "measurement_validity")
    overall = "VERIFIED"
    for dim in critical:
        st = dimensions.get(dim, {}).get("status", "UNKNOWN")
        if st == "CONTRADICTED":
            overall = "CONTRADICTED"
            break
        if st == "UNKNOWN":
            overall = "UNKNOWN"
            break
        if st == "INFERRED":
            overall = "INFERRED"
            break
    # Active verification failures override everything
    if not report["signature_valid"] or not report["signer_trusted"]:
        overall = "BLOCKED"
    if not report["artifacts_valid"] or not report["evidence_valid"]:
        if overall == "VERIFIED":
            overall = "CONTRADICTED"
        elif overall in ("INFERRED", "UNKNOWN"):
            overall = "BLOCKED"
    # Explicit errors (unsupported schema, malformed timestamp, etc.) are
    # active verification failures -> BLOCKED
    if report["errors"]:
        overall = "BLOCKED"
    report["overall_status"] = overall

    return report


def _compute_dimension_status(dim: str, capsule: Capsule,
                              report: dict[str, Any],
                              trust_policy: TrustPolicy) -> dict[str, Any]:
    """Compute assurance status for a single dimension."""
    result = {"status": "UNKNOWN", "evidence": [], "limitations": []}

    # NOTE: assurance_verdicts embedded in the capsule are treated as
    # assertions by the capsule author, NOT as independently verified facts.
    # The verifier must not promote a capsule-supplied VERIFIED verdict into
    # its own conclusion without independently verifying the supporting
    # evidence and authority. Embedded verdicts are recorded for transparency
    # but do not influence the dimension status computed below.

    # Derive status from independently verified evidence only.
    # Find artifact manifest by schema
    artifact_manifest = None
    for ev_obj in capsule.evidence_objects.values():
        if isinstance(ev_obj, dict) and ev_obj.get("schema") == "iaaf.artifact.v1":
            artifact_manifest = ev_obj
            break

    if dim == "artifact_integrity":
        if report["artifacts_valid"]:
            result["status"] = "VERIFIED"
        else:
            result["status"] = "CONTRADICTED"
        result["limitations"].append("Verifies artifact hashes only, not execution correctness")
    elif dim == "execution_identity":
        # Self-reported execution identity cannot be VERIFIED without
        # an independent witness. Evidence object presence only confirms
        # the capsule contains a claim about identity, not that it is true.
        result["status"] = "UNKNOWN"
        result["limitations"].append(
            "No independent execution witness in v0.1; identity claim not independently observed")
    elif dim == "evaluator_independence":
        # A self-signed evaluator attestation does not prove independence.
        result["status"] = "UNKNOWN"
        result["limitations"].append(
            "No independent evaluator witness in v0.1; evaluator integrity not independently established")
    elif dim == "signature_validity":
        if report["signature_valid"] and report["signer_trusted"]:
            result["status"] = "VERIFIED"
        else:
            result["status"] = "BLOCKED"
    elif dim == "execution_isolation":
        # No independent witness in v0.1
        result["status"] = "UNKNOWN"
        result["limitations"].append(
            "No independent execution witness in v0.1; isolation not independently observed")
    elif dim == "confidentiality":
        result["status"] = "UNKNOWN"
        result["limitations"].append("Confidentiality not claimed in v0.1")
    elif dim == "measurement_validity":
        # Self-reported metric values cannot be VERIFIED without
        # an independent evaluator witness.
        result["status"] = "UNKNOWN"
        result["limitations"].append(
            "No independent evaluator witness in v0.1; measurement not independently observed")
    elif dim == "reproducibility":
        if capsule.replication_records:
            result["status"] = "VERIFIED"
        else:
            result["status"] = "UNKNOWN"
        result["limitations"].append("No cross-backend replication in v0.1")
    elif dim == "witness_trustworthiness":
        result["status"] = "UNKNOWN"
        result["limitations"].append("No independent witness in v0.1")
    elif dim == "authorization_validity":
        # Self-issued grant cannot prove authorization validity independently.
        result["status"] = "UNKNOWN"
        result["limitations"].append(
            "No independent authorization witness in v0.1; grant self-reported")
    elif dim == "source_provenance":
        # Self-reported source provenance cannot be VERIFIED independently.
        result["status"] = "UNKNOWN"
        result["limitations"].append(
            "No independent source witness in v0.1; provenance self-reported")
    elif dim == "statistical_confidence":
        # Self-reported statistics cannot be VERIFIED independently.
        result["status"] = "UNKNOWN"
        result["limitations"].append(
            "No independent statistics witness in v0.1; confidence not independently established")

    return result


def format_assurance_report(report: dict[str, Any]) -> str:
    """Human-readable assurance report."""
    lines = [
        f"IAAF Evidence Capsule Assurance Report",
        f"=" * 50,
        f"Capsule ID:  {report['capsule_id']}",
        f"Experiment:  {report['experiment_id']}",
        f"Schema:      {report['schema']}",
        f"",
        f"Signature:   {'VALID' if report['signature_valid'] else 'INVALID'}",
        f"Signer:      {report['signer_key_id']} (trusted: {report['signer_trusted']})",
        f"Roles:       {', '.join(report['signer_roles']) or '(none)'}",
        f"Artifacts:   {'VALID' if report['artifacts_valid'] else 'INVALID'}",
        f"Evidence:    {'VALID' if report['evidence_valid'] else 'INVALID'}",
        f"",
        f"Overall Status: {report['overall_status']}",
        f"",
        f"Per-Dimension Assurance:",
        f"-" * 40,
    ]
    for dim in DIMENSIONS:
        d = report["dimensions"].get(dim, {"status": "UNKNOWN", "limitations": []})
        status = d["status"]
        lim = d["limitations"]
        lim_str = f"  ({'; '.join(lim)})" if lim else ""
        lines.append(f"  {dim:35s} {status}{lim_str}")
    lines.append("")
    lines.append(f"Disclaimer: {report['disclaimer']}")
    if report["errors"]:
        lines.append("")
        lines.append("Errors:")
        for e in report["errors"]:
            lines.append(f"  - {e}")
    return "\n".join(lines)
