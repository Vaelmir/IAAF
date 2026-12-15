"""Data models for the Independent Execution Witness.

Implements the IAAF Witness Schema (IAAF_WITNESS_SCHEMA.json):
- iaaf.witness.v1 - witness identity registration
- iaaf.witness_attestation.v1 - signed observation record

Observation source hierarchy (ranked by provenance strength):
    guest_telemetry < host_observed < witness_observed < external_attestation

This ranking is a genuine differentiation candidate: no prior art found with
a ranked observation provenance hierarchy.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


class WitnessType:
    HOST_OS = "host_os"
    HYPERVISOR = "hypervisor"
    NETWORK_PROXY = "network_proxy"
    EXTERNAL_ATTESTATION_SERVICE = "external_attestation_service"


ALL_WITNESS_TYPES = (
    WitnessType.HOST_OS,
    WitnessType.HYPERVISOR,
    WitnessType.NETWORK_PROXY,
    WitnessType.EXTERNAL_ATTESTATION_SERVICE,
)


class ObservationType:
    FILE_ACCESS = "file_access"
    NETWORK = "network"
    PROCESS = "process"
    RESOURCE = "resource"
    ARTIFACT = "artifact"
    CLIPBOARD = "clipboard"


ALL_OBSERVATION_TYPES = (
    ObservationType.FILE_ACCESS,
    ObservationType.NETWORK,
    ObservationType.PROCESS,
    ObservationType.RESOURCE,
    ObservationType.ARTIFACT,
    ObservationType.CLIPBOARD,
)


class ObservationSource:
    GUEST_TELEMETRY = "guest_telemetry"
    HOST_OBSERVED = "host_observed"
    WITNESS_OBSERVED = "witness_observed"
    EXTERNAL_ATTESTATION = "external_attestation"


# Ranked by provenance strength (weakest -> strongest).
SOURCE_RANK = {
    ObservationSource.GUEST_TELEMETRY: 0,
    ObservationSource.HOST_OBSERVED: 1,
    ObservationSource.WITNESS_OBSERVED: 2,
    ObservationSource.EXTERNAL_ATTESTATION: 3,
}


ALL_OBSERVATION_SOURCES = (
    ObservationSource.GUEST_TELEMETRY,
    ObservationSource.HOST_OBSERVED,
    ObservationSource.WITNESS_OBSERVED,
    ObservationSource.EXTERNAL_ATTESTATION,
)


@dataclass
class Observation:
    """A single observed event during experiment execution.

    observation_type: file_access | network | process | resource | artifact | clipboard
    actor: guest | host | witness | evaluator
    path: affected path (may be None for non-file observations)
    operation: the operation performed (may be None)
    result: allowed | denied | error (may be None)
    details: additional structured context
    timestamp_utc: ISO-8601 UTC timestamp
    source: provenance strength (guest_telemetry < host_observed < ...)
    hash_chain_link: SHA-256 of previous observation (for tamper-evident chaining)
    """

    observation_id: str
    observation_type: str
    actor: str
    timestamp_utc: str
    source: str
    path: str | None = None
    operation: str | None = None
    result: str | None = None
    details: dict[str, Any] = field(default_factory=dict)
    hash_chain_link: str | None = None

    def to_dict(self) -> dict:
        return {
            "observation_id": self.observation_id,
            "observation_type": self.observation_type,
            "actor": self.actor,
            "timestamp_utc": self.timestamp_utc,
            "source": self.source,
            "path": self.path,
            "operation": self.operation,
            "result": self.result,
            "details": self.details,
            "hash_chain_link": self.hash_chain_link,
        }

    def payload(self) -> bytes:
        """Canonical bytes for this observation (for hash chaining)."""
        import json

        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass
class WitnessIdentity:
    """Witness identity registration (iaaf.witness.v1).

    Registered once per witness deployment. The witness_id is the
    SHA-256 of the witness public key + trust domain.
    """

    schema: str = "iaaf.witness.v1"
    witness_id: str = ""
    witness_type: str = WitnessType.HOST_OS
    trust_domain: str = ""
    public_key: str = ""  # base64 or hex Ed25519 public key
    trust_roots: list[str] = field(default_factory=list)
    capabilities: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    registered_at: str = ""

    def to_dict(self) -> dict:
        return {
            "schema": self.schema,
            "witness_id": self.witness_id,
            "witness_type": self.witness_type,
            "trust_domain": self.trust_domain,
            "public_key": self.public_key,
            "trust_roots": list(self.trust_roots),
            "capabilities": list(self.capabilities),
            "limitations": list(self.limitations),
            "registered_at": self.registered_at,
        }


@dataclass
class WitnessAttestation:
    """Signed witness observation record (iaaf.witness_attestation.v1).

    Produced by the witness after observing an experiment. Bound to a specific
    experiment_id and includes the observation source hierarchy, completeness
    estimate, tamper-evidence hash chain, and the isolated_from_experimenter
    flag.
    """

    schema: str = "iaaf.witness_attestation.v1"
    experiment_id: str = ""
    witness_id: str = ""
    observations: list[Observation] = field(default_factory=list)
    observation_completeness: float = 1.0
    tamper_evidence: str = ""  # hash chain or sealed log reference
    isolated_from_experimenter: bool = False
    trust_domain: str = ""
    issued_at: str = ""
    signature: str = ""
    key_id: str = ""

    def to_dict(self) -> dict:
        return {
            "schema": self.schema,
            "experiment_id": self.experiment_id,
            "witness_id": self.witness_id,
            "observations": [o.to_dict() for o in self.observations],
            "observation_completeness": self.observation_completeness,
            "tamper_evidence": self.tamper_evidence,
            "isolated_from_experimenter": self.isolated_from_experimenter,
            "trust_domain": self.trust_domain,
            "issued_at": self.issued_at,
            "signature": self.signature,
            "key_id": self.key_id,
        }

    def payload(self) -> bytes:
        """Canonical bytes for signing (excludes the signature field)."""
        import json

        d = {
            "schema": self.schema,
            "experiment_id": self.experiment_id,
            "witness_id": self.witness_id,
            "observations": [o.to_dict() for o in self.observations],
            "observation_completeness": self.observation_completeness,
            "tamper_evidence": self.tamper_evidence,
            "isolated_from_experimenter": self.isolated_from_experimenter,
            "trust_domain": self.trust_domain,
            "issued_at": self.issued_at,
            "key_id": self.key_id,
        }
        return json.dumps(d, sort_keys=True, separators=(",", ":")).encode("utf-8")
