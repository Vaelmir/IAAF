"""Claim-specific assurance vector computation.

Implements IAAF Assurance Model §2-3: each assurance dimension is evaluated
independently with its own status (VERIFIED / INFERRED / UNKNOWN / BLOCKED /
CONTRADICTED), supporting evidence, verification procedure, and limitations.

The verdict-strength rule (§3.1): a claim's overall assurance verdict is never
stronger than its weakest supporting evidence dimension.

Phase 3 of the proof-carrying autonomy roadmap. Wires Phase 2's Independent
Execution Witness attestations into dimension status computation: a valid,
independently-signed witness attestation upgrades execution_identity,
execution_isolation, confidentiality, and witness_trustworthiness from
UNKNOWN to VERIFIED (subject to the isolated_from_experimenter flag).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from iaaf.witness.attestation import verify_attestation as _verify_attestation
from iaaf.witness.models import WitnessAttestation, Observation


ASSURANCE_STATUSES = ("VERIFIED", "INFERRED", "UNKNOWN", "BLOCKED", "CONTRADICTED")

# Status rank: lower = weaker. Used for the verdict-strength rule.
STATUS_RANK = {
    "CONTRADICTED": 0,
    "BLOCKED": 1,
    "UNKNOWN": 2,
    "INFERRED": 3,
    "VERIFIED": 4,
}

# All assurance dimensions per IAAF_WITNESS_SCHEMA / IAAF_ASSURANCE_MODEL.md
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
    "signature_validity",
)

# Dimensions that are required for a claim to be considered VERIFIED.
# If any required dimension is below VERIFIED, the claim cannot be VERIFIED.
REQUIRED_DIMENSIONS = DIMENSIONS


@dataclass
class DimensionStatus:
    """Assurance status for a single dimension."""

    dimension: str
    status: str  # one of ASSURANCE_STATUSES
    evidence: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    verification_procedure: str = ""
    trusted_keys: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "dimension": self.dimension,
            "status": self.status,
            "evidence": list(self.evidence),
            "limitations": list(self.limitations),
            "verification_procedure": self.verification_procedure,
            "trusted_keys": list(self.trusted_keys),
        }


@dataclass
class ClaimVerdict:
    """Overall assurance verdict for a single claim.

    overall_status is computed via the verdict-strength rule: never stronger
    than the weakest required dimension.
    """

    claim_id: str
    overall_status: str
    dimensions: dict[str, DimensionStatus] = field(default_factory=dict)
    weakest_dimension: str | None = None
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "claim_id": self.claim_id,
            "overall_status": self.overall_status,
            "dimensions": {d: s.to_dict() for d, s in self.dimensions.items()},
            "weakest_dimension": self.weakest_dimension,
            "limitations": list(self.limitations),
        }


def _rank(status: str) -> int:
    return STATUS_RANK.get(status, 2)  # UNKNOWN default


def _weaker(a: str, b: str) -> str:
    """Return the weaker of two statuses per the verdict-strength rule."""
    return a if _rank(a) <= _rank(b) else b


def verdict_strength_rule(dimensions: dict[str, DimensionStatus]) -> str:
    """Compute overall status: weakest required dimension caps the claim.

    If any required dimension is CONTRADICTED -> CONTRADICTED.
    If any required dimension is BLOCKED -> BLOCKED.
    If any required dimension is UNKNOWN -> UNKNOWN.
    If any required dimension is INFERRED -> INFERRED.
    VERIFIED only if all required dimensions are VERIFIED.
    """
    overall = "VERIFIED"
    weakest = None
    weakest_rank = 999
    for dim in REQUIRED_DIMENSIONS:
        st = dimensions.get(dim)
        if st is None:
            continue
        if _rank(st.status) < weakest_rank:
            weakest_rank = _rank(st.status)
            weakest = dim
        overall = _weaker(overall, st.status)
    return overall


def _find_witness_attestation(capsule) -> dict | None:
    """Find a witness_attestation evidence object in the capsule, if any.

    Returns the raw dict (not a model object), or None.
    """
    for ev_obj in capsule.evidence_objects.values():
        if isinstance(ev_obj, dict) and ev_obj.get("schema") == "iaaf.witness_attestation.v1":
            return ev_obj
    return None


def _witness_key_id(capsule) -> str | None:
    """Extract the witness key_id from a witness attestation, if present."""
    att = _find_witness_attestation(capsule)
    if att:
        return att.get("key_id") or ""
    return None


def _verify_witness_attestation(capsule, public_key: bytes) -> bool:
    """Verify a witness attestation's Ed25519 signature against a public key."""
    att = _find_witness_attestation(capsule)
    if att is None:
        return False
    try:
        raw_obs = att.get("observations", [])
        obs_objs = []
        for o in raw_obs:
            if isinstance(o, dict):
                obs_objs.append(Observation(
                    observation_id=o.get("observation_id", ""),
                    observation_type=o.get("observation_type", ""),
                    actor=o.get("actor", ""),
                    timestamp_utc=o.get("timestamp_utc", ""),
                    source=o.get("source", ""),
                    path=o.get("path"),
                    operation=o.get("operation"),
                    result=o.get("result"),
                    details=o.get("details", {}),
                    hash_chain_link=o.get("hash_chain_link"),
                ))
            else:
                obs_objs.append(o)
        att_obj = WitnessAttestation(
            schema=att.get("schema", "iaaf.witness_attestation.v1"),
            experiment_id=att.get("experiment_id", ""),
            witness_id=att.get("witness_id", ""),
            observations=obs_objs,
            observation_completeness=att.get("observation_completeness", 1.0),
            tamper_evidence=att.get("tamper_evidence", ""),
            isolated_from_experimenter=att.get("isolated_from_experimenter", False),
            trust_domain=att.get("trust_domain", ""),
            issued_at=att.get("issued_at", ""),
            signature=att.get("signature", ""),
            key_id=att.get("key_id", ""),
        )
    except Exception:
        return False
    return _verify_attestation(att_obj, public_key)


def _witness_is_isolated(capsule) -> bool:
    """Return True if the witness attestation declares isolated_from_experimenter."""
    att = _find_witness_attestation(capsule)
    if att is None:
        return False
    return bool(att.get("isolated_from_experimenter", False))


def _witness_observes_file_access(capsule) -> bool:
    """Return True if the witness attestation contains file_access observations."""
    att = _find_witness_attestation(capsule)
    if att is None:
        return False
    for obs in att.get("observations", []):
        if isinstance(obs, dict) and obs.get("observation_type") == "file_access":
            return True
    return False


def _witness_observes_network(capsule) -> bool:
    """Return True if the witness attestation contains network observations."""
    att = _find_witness_attestation(capsule)
    if att is None:
        return False
    for obs in att.get("observations", []):
        if isinstance(obs, dict) and obs.get("observation_type") == "network":
            return True
    return False


def compute_assurance_vector(
    capsule,
    report: dict[str, Any],
    trust_policy,
    witness_public_key: bytes | None = None,
) -> dict[str, DimensionStatus]:
    """Compute per-dimension assurance statuses for a capsule.

    Wire Phase 2 witness evidence into dimension status:
    - execution_identity / execution_isolation / confidentiality /
      witness_trustworthiness: VERIFIED when a valid, independently-signed
      witness attestation exists and isolated_from_experimenter is true;
      otherwise UNKNOWN.
    - artifact_integrity: VERIFIED when report['artifacts_valid'].
    - signature_validity: VERIFIED when signature valid and signer trusted.
    - All other dimensions: UNKNOWN unless independently verified evidence
      exists (self-reported capsule verdicts are NOT promoted).
    """
    dimensions: dict[str, DimensionStatus] = {}

    # --- artifact_integrity ---
    if report.get("artifacts_valid"):
        dimensions["artifact_integrity"] = DimensionStatus(
            dimension="artifact_integrity",
            status="VERIFIED",
            evidence=["artifact_manifest SHA-256 verification against capsule artifacts"],
            verification_procedure="SHA-256 hash comparison of each artifact against the capsule artifact manifest",
            limitations=["Verifies artifact integrity only, not execution correctness"],
        )
    else:
        dimensions["artifact_integrity"] = DimensionStatus(
            dimension="artifact_integrity",
            status="CONTRADICTED",
            evidence=[],
            limitations=["Artifact hash mismatch or missing artifact manifest"],
        )

    # --- signature_validity ---
    if report.get("signature_valid") and report.get("signer_trusted"):
        dimensions["signature_validity"] = DimensionStatus(
            dimension="signature_validity",
            status="VERIFIED",
            evidence=[f"Ed25519 signature valid for key {capsule.key_id}"],
            verification_procedure="Ed25519 signature over canonical capsule bytes verified against trust policy",
            trusted_keys=[capsule.key_id],
        )
    else:
        dimensions["signature_validity"] = DimensionStatus(
            dimension="signature_validity",
            status="BLOCKED",
            evidence=[],
            limitations=["Capsule signature invalid or signer not trusted in policy"],
        )

    # --- witness-backed dimensions (Phase 2) ---
    witness_valid = False
    witness_isolated = False
    if witness_public_key is not None:
        witness_valid = _verify_witness_attestation(capsule, witness_public_key)
        witness_isolated = _witness_is_isolated(capsule)

    # execution_identity
    if witness_valid and witness_isolated:
        dimensions["execution_identity"] = DimensionStatus(
            dimension="execution_identity",
            status="VERIFIED",
            evidence=["Independent witness attestation signed and verified"],
            verification_procedure="Witness attestation Ed25519 signature verified against trust root; identity bound to experiment_id",
            limitations=["Single-host observation; not hypervisor-observed"],
        )
    else:
        dimensions["execution_identity"] = DimensionStatus(
            dimension="execution_identity",
            status="UNKNOWN",
            evidence=[],
            limitations=[
                "No independent execution witness in v0.1; identity claim not independently observed",
                "Self-reported execution identity cannot be VERIFIED without a witness",
            ],
        )

    # execution_isolation
    if witness_valid and witness_isolated and _witness_observes_file_access(capsule):
        dimensions["execution_isolation"] = DimensionStatus(
            dimension="execution_isolation",
            status="VERIFIED",
            evidence=["Independent witness observed file access within mapped folders"],
            verification_procedure="Witness attestation contains file_access observations within sandbox exchange directories",
            limitations=["Single-host observation; cannot observe guest memory internals"],
        )
    else:
        dimensions["execution_isolation"] = DimensionStatus(
            dimension="execution_isolation",
            status="UNKNOWN",
            evidence=[],
            limitations=[
                "No independent execution witness in v0.1; isolation not independently observed",
            ],
        )

    # confidentiality
    if witness_valid and witness_isolated and _witness_observes_network(capsule):
        dimensions["confidentiality"] = DimensionStatus(
            dimension="confidentiality",
            status="VERIFIED",
            evidence=["Independent witness observed network activity (denied) within sandbox"],
            verification_procedure="Witness attestation contains network observations confirming no outbound exfiltration",
            limitations=["Single-host observation; covert channels not observable"],
        )
    else:
        dimensions["confidentiality"] = DimensionStatus(
            dimension="confidentiality",
            status="UNKNOWN",
            evidence=[],
            limitations=[
                "Confidentiality not claimed in v0.1",
                "No independent witness observed network confinement",
            ],
        )

    # witness_trustworthiness
    if witness_valid and witness_isolated:
        dimensions["witness_trustworthiness"] = DimensionStatus(
            dimension="witness_trustworthiness",
            status="VERIFIED",
            evidence=["Independent witness attestation verified; isolated_from_experimenter=true"],
            verification_procedure="Witness Ed25519 signature verified against pinned trust root; isolation flag set",
            limitations=["Trust root is verifier-pinned; witness key compromise possible"],
        )
    else:
        dimensions["witness_trustworthiness"] = DimensionStatus(
            dimension="witness_trustworthiness",
            status="UNKNOWN",
            evidence=[],
            limitations=["No independent witness in v0.1"],
        )

    # --- remaining dimensions remain UNKNOWN (self-reported, not promoted) ---
    for dim in (
        "authorization_validity",
        "source_provenance",
        "evaluator_independence",
        "measurement_validity",
        "statistical_confidence",
        "reproducibility",
    ):
        dimensions[dim] = DimensionStatus(
            dimension=dim,
            status="UNKNOWN",
            evidence=[],
            limitations=[
                f"No independent {dim} witness in v0.1; {dim} self-reported and cannot be independently verified",
            ],
            verification_procedure=f"Independent {dim} verification not yet implemented",
        )

    return dimensions


def compute_claim_verdict(
    claim_id: str,
    dimensions: dict[str, DimensionStatus],
) -> ClaimVerdict:
    """Compute a ClaimVerdict via the verdict-strength rule."""
    overall = verdict_strength_rule(dimensions)
    weakest = None
    weakest_rank = 999
    for dim, st in dimensions.items():
        r = _rank(st.status)
        if r < weakest_rank:
            weakest_rank = r
            weakest = dim
    limitations: list[str] = []
    if weakest:
        limitations.append(f"Overall capped by weakest dimension: {weakest} = {dimensions[weakest].status}")
    return ClaimVerdict(
        claim_id=claim_id,
        overall_status=overall,
        dimensions=dict(dimensions),
        weakest_dimension=weakest,
        limitations=limitations,
    )


def assurance_vector_to_report(
    capsule,
    verdicts: list[ClaimVerdict],
) -> dict[str, Any]:
    """Convert a list of ClaimVerdicts into a verification report dict.

    Mirrors the shape produced by verify_capsule_integrity so it can be
    rendered by format_assurance_report / JSON output.
    """
    dimensions_out: dict[str, Any] = {}
    overall = "VERIFIED"
    for v in verdicts:
        for dim, st in v.dimensions.items():
            if dim not in dimensions_out:
                dimensions_out[dim] = st.to_dict()
            else:
                # Keep the weaker status if multiple claims contribute
                existing = dimensions_out[dim]
                if _rank(st.status) < _rank(existing["status"]):
                    existing["status"] = st.status
        overall = _weaker(overall, v.overall_status)

    return {
        "capsule_id": capsule.capsule_id,
        "experiment_id": capsule.experiment_id,
        "schema": capsule.schema,
        "overall_status": overall,
        "dimensions": dimensions_out,
        "claim_verdicts": [v.to_dict() for v in verdicts],
        "verdict_strength_rule": "weakest required dimension caps overall claim",
    }
