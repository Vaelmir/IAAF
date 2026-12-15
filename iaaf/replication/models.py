"""Replication Engine data models.

Implements the IAAF Replication Record (iaaf.replication.v1) — cross-backend
replay of a candidate experiment with explicit agreement/disagreement
recording. Each replication creates new linked evidence; it never overwrites
the original record.

This is Phase 4 of the proof-carrying autonomy roadmap. No prior art found
with explicit cross-backend replication creating new linked evidence
(pi-rsi tracks agreement on same machine only).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


class BackendType:
    HOST_SUBPROCESS = "host_subprocess"
    WINDOWS_SANDBOX = "windows_sandbox"
    DOCKER_CONTAINER = "docker_container"


ALL_BACKEND_TYPES = (
    BackendType.HOST_SUBPROCESS,
    BackendType.WINDOWS_SANDBOX,
    BackendType.DOCKER_CONTAINER,
)


class AgreementStatus:
    AGREE = "agree"
    DISAGREE = "disagree"
    INCONCLUSIVE = "inconclusive"


ALL_AGREEMENT_STATUSES = (
    AgreementStatus.AGREE,
    AgreementStatus.DISAGREE,
    AgreementStatus.INCONCLUSIVE,
)


@dataclass
class BackendResult:
    """Result of executing a candidate on a single backend."""

    backend_type: str
    backend_id: str  # stable identity for this backend instance
    metric_value: float | None
    metric_name: str
    environment_hash: str  # SHA-256 of backend environment/config
    execution_id: str
    terminal_status: str  # "completed" | "failed" | "interrupted"
    runtime_ms: int
    artifacts: dict[str, str] = field(default_factory=dict)  # name -> sha256
    error: str | None = None

    def to_dict(self) -> dict:
        return {
            "backend_type": self.backend_type,
            "backend_id": self.backend_id,
            "metric_value": self.metric_value,
            "metric_name": self.metric_name,
            "environment_hash": self.environment_hash,
            "execution_id": self.execution_id,
            "terminal_status": self.terminal_status,
            "runtime_ms": self.runtime_ms,
            "artifacts": dict(self.artifacts),
            "error": self.error,
        }


@dataclass
class ReplicationRecord:
    """Replication Record (iaaf.replication.v1).

    Bound to an original experiment_id. Contains results from one or more
    backends, an agreement matrix comparing them, and a replication_id that
    links this new evidence to the original claim without overwriting it.
    """

    schema: str = "iaaf.replication.v1"
    replication_id: str = ""
    experiment_id: str = ""
    original_capsule_id: str | None = None
    created_at: str = ""
    created_by: str = ""
    backends: list[BackendResult] = field(default_factory=list)
    agreement_matrix: dict[str, Any] = field(default_factory=dict)
    overall_agreement: str = AgreementStatus.INCONCLUSIVE
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "schema": self.schema,
            "replication_id": self.replication_id,
            "experiment_id": self.experiment_id,
            "original_capsule_id": self.original_capsule_id,
            "created_at": self.created_at,
            "created_by": self.created_by,
            "backends": [b.to_dict() for b in self.backends],
            "agreement_matrix": dict(self.agreement_matrix),
            "overall_agreement": self.overall_agreement,
            "notes": list(self.notes),
        }


def compute_agreement(backend_results: list[BackendResult],
                      tolerance: float = 1e-9) -> dict[str, Any]:
    """Compare backend results and produce an agreement matrix.

    For each pair of backends, compares metric values within tolerance.
    Records agreement/disagreement/inconclusive (if either backend failed).
    """
    matrix: dict[str, Any] = {}
    statuses: list[str] = []

    completed = [b for b in backend_results
                 if b.terminal_status == "completed" and b.metric_value is not None]

    for i in range(len(backend_results)):
        for j in range(i + 1, len(backend_results)):
            a = backend_results[i]
            b = backend_results[j]
            pair_key = f"{a.backend_id} vs {b.backend_id}"

            if a.terminal_status != "completed" or b.terminal_status != "completed":
                status = AgreementStatus.INCONCLUSIVE
                matrix[pair_key] = {
                    "status": status,
                    "reason": "one or both backends did not complete",
                    "a_metric": a.metric_value,
                    "b_metric": b.metric_value,
                }
            elif a.metric_value is None or b.metric_value is None:
                status = AgreementStatus.INCONCLUSIVE
                matrix[pair_key] = {
                    "status": status,
                    "reason": "missing metric value",
                    "a_metric": a.metric_value,
                    "b_metric": b.metric_value,
                }
            elif abs(a.metric_value - b.metric_value) <= tolerance:
                status = AgreementStatus.AGREE
                matrix[pair_key] = {
                    "status": status,
                    "delta": a.metric_value - b.metric_value,
                    "a_metric": a.metric_value,
                    "b_metric": b.metric_value,
                }
            else:
                status = AgreementStatus.DISAGREE
                matrix[pair_key] = {
                    "status": status,
                    "delta": a.metric_value - b.metric_value,
                    "a_metric": a.metric_value,
                    "b_metric": b.metric_value,
                }
            statuses.append(status)

    # Overall agreement: AGREE only if all pairs AGREE; DISAGREE if any pair
    # DISAGREE; INCONCLUSIVE otherwise. With a single completed backend,
    # treat self-agreement as AGREE.
    if not statuses:
        if len(completed) == 1:
            overall = AgreementStatus.AGREE
        else:
            overall = AgreementStatus.INCONCLUSIVE
    elif all(s == AgreementStatus.AGREE for s in statuses):
        overall = AgreementStatus.AGREE
    elif any(s == AgreementStatus.DISAGREE for s in statuses):
        overall = AgreementStatus.DISAGREE
    else:
        overall = AgreementStatus.INCONCLUSIVE

    return {"matrix": matrix, "overall": overall, "pair_count": len(statuses)}


def environment_hash_for(backend_type: str, config: dict[str, Any]) -> str:
    """Compute a stable environment hash for a backend configuration."""
    import hashlib
    import json
    payload = json.dumps({"backend_type": backend_type, "config": config},
                         sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def replication_id_for(experiment_id: str, created_at: str) -> str:
    """Compute a stable replication_id: SHA-256(experiment_id + created_at)."""
    import hashlib
    return hashlib.sha256(
        f"{experiment_id}{created_at}".encode("utf-8")).hexdigest()
