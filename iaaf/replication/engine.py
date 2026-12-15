"""Replication Engine: cross-backend replay of candidate experiments.

Replays a candidate across multiple execution backends (host subprocess,
Windows Sandbox, Docker container) and records an agreement matrix.
Each replication creates new linked evidence; it never overwrites the
original record.

Phase 4 of the proof-carrying autonomy roadmap. No prior art found with
explicit cross-backend replication creating new linked evidence
(pi-rsi tracks agreement on same machine only).
"""

from __future__ import annotations

import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from iaaf.replication.models import (
    BackendResult,
    BackendType,
    ReplicationRecord,
    AgreementStatus,
    compute_agreement,
    environment_hash_for,
    replication_id_for,
)


class ReplicationEngine:
    """Orchestrates cross-backend replication of a candidate experiment.

    Runs the same candidate code on multiple backends, collects metrics and
    environment hashes, and produces a ReplicationRecord with an agreement
    matrix.
    """

    def __init__(self,
                 workdir_root: Path | None = None,
                 timeout_s: int = 300,
                 tolerance: float = 1e-9):
        self.workdir_root = workdir_root or Path(
            __file__).resolve().parents[2] / "replication_work"
        self.workdir_root.mkdir(parents=True, exist_ok=True)
        self.timeout_s = timeout_s
        self.tolerance = tolerance

    def run(self,
            candidate_code: str,
            experiment_id: str,
            original_capsule_id: str | None = None,
            backends: list[str] | None = None,
            created_by: str = "replication-engine") -> ReplicationRecord:
        """Run the candidate on multiple backends and produce a replication record.

        Args:
            candidate_code: Python source to execute (must print "metric: <value>").
            experiment_id: Original experiment identity this replication is bound to.
            original_capsule_id: Optional source capsule ID.
            backends: List of backend types to use. Defaults to host_subprocess only
                (Windows Sandbox and Docker require platform support).
            created_by: Identity of the entity creating this replication.

        Returns:
            ReplicationRecord with backend results and agreement matrix.
        """
        if backends is None:
            backends = [BackendType.HOST_SUBPROCESS]

        created_at = datetime.now(timezone.utc).isoformat()
        replication_id = replication_id_for(experiment_id, created_at)

        results: list[BackendResult] = []

        for backend_type in backends:
            result = self._run_on_backend(
                backend_type=backend_type,
                candidate_code=candidate_code,
                experiment_id=experiment_id,
                replication_id=replication_id,
            )
            results.append(result)

        agreement = compute_agreement(results, tolerance=self.tolerance)

        record = ReplicationRecord(
            replication_id=replication_id,
            experiment_id=experiment_id,
            original_capsule_id=original_capsule_id,
            created_at=created_at,
            created_by=created_by,
            backends=results,
            agreement_matrix=agreement["matrix"],
            overall_agreement=agreement["overall"],
        )
        if agreement["overall"] == AgreementStatus.DISAGREE:
            record.notes.append(
                "Backend disagreement detected: results not reproducible across backends")
        elif agreement["overall"] == AgreementStatus.INCONCLUSIVE:
            record.notes.append(
                "Inconclusive replication: one or more backends did not complete")
        else:
            record.notes.append(
                "Cross-backend agreement confirmed within tolerance")

        return record

    # ---- backend runners -------------------------------------------------

    def _run_on_backend(self,
                        backend_type: str,
                        candidate_code: str,
                        experiment_id: str,
                        replication_id: str) -> BackendResult:
        """Run candidate on a single backend."""
        if backend_type == BackendType.HOST_SUBPROCESS:
            return self._run_host_subprocess(
                candidate_code, experiment_id, replication_id)
        if backend_type == BackendType.WINDOWS_SANDBOX:
            return self._run_windows_sandbox(
                candidate_code, experiment_id, replication_id)
        if backend_type == BackendType.DOCKER_CONTAINER:
            return self._run_docker_container(
                candidate_code, experiment_id, replication_id)
        return BackendResult(
            backend_type=backend_type,
            backend_id=backend_type,
            metric_value=None,
            metric_name="metric",
            environment_hash="",
            execution_id="",
            terminal_status="interrupted",
            runtime_ms=0,
            error=f"unsupported backend type: {backend_type}",
        )

    def _run_host_subprocess(self,
                             candidate_code: str,
                             experiment_id: str,
                             replication_id: str) -> BackendResult:
        """Run candidate in a host subprocess (unisolated, for comparison)."""
        import time as _t
        import hashlib

        exec_id = uuid.uuid4().hex
        start = _t.monotonic()
        backend_id = f"host-{exec_id[:8]}"

        # Write candidate to a temp file
        import tempfile
        with tempfile.NamedTemporaryFile(
                mode="w", suffix=".py", delete=False, encoding="utf-8") as f:
            f.write(candidate_code)
            candidate_path = f.name

        env_hash_src = f"{sys.executable}|{sys.version}|{candidate_code}"
        environment_hash = hashlib.sha256(env_hash_src.encode()).hexdigest()

        try:
            proc = subprocess.run(
                [sys.executable, candidate_path],
                capture_output=True, text=True, timeout=self.timeout_s,
            )
            runtime_ms = int((_t.monotonic() - start) * 1000)
            metric_value = self._parse_metric(proc.stdout)
            terminal = "completed" if proc.returncode == 0 else "failed"
            return BackendResult(
                backend_type=BackendType.HOST_SUBPROCESS,
                backend_id=backend_id,
                metric_value=metric_value,
                metric_name="metric",
                environment_hash=environment_hash,
                execution_id=exec_id,
                terminal_status=terminal,
                runtime_ms=runtime_ms,
                error=proc.stderr if proc.returncode != 0 else None,
            )
        except subprocess.TimeoutExpired:
            runtime_ms = int((_t.monotonic() - start) * 1000)
            return BackendResult(
                backend_type=BackendType.HOST_SUBPROCESS,
                backend_id=backend_id,
                metric_value=None,
                metric_name="metric",
                environment_hash=environment_hash,
                execution_id=exec_id,
                terminal_status="interrupted",
                runtime_ms=runtime_ms,
                error="timeout",
            )
        finally:
            try:
                Path(candidate_path).unlink(missing_ok=True)
            except OSError:
                pass

    def _run_windows_sandbox(self,
                             candidate_code: str,
                             experiment_id: str,
                             replication_id: str) -> BackendResult:
        """Run candidate in Windows Sandbox via VmLauncher.

        Requires Windows Sandbox to be available on this host. If not
        available, returns an inconclusive result.
        """
        try:
            from iaaf.vm.launcher import VmLauncher, run_in_sandbox
        except ImportError:
            return BackendResult(
                backend_type=BackendType.WINDOWS_SANDBOX,
                backend_id="sandbox-unavailable",
                metric_value=None,
                metric_name="metric",
                environment_hash="",
                execution_id="",
                terminal_status="interrupted",
                runtime_ms=0,
                error="Windows Sandbox module not importable",
            )

        import hashlib
        exec_id = uuid.uuid4().hex
        env_cfg = {"backend": "windows_sandbox", "timeout_s": self.timeout_s}
        environment_hash = environment_hash_for(
            BackendType.WINDOWS_SANDBOX, env_cfg)

        try:
            result = run_in_sandbox(
                candidate_code=candidate_code,
                round_id=replication_id,
                expected_outputs={"result.json"},
                timeout_s=self.timeout_s,
            )
            metric_value = None
            if result.artifacts:
                for name, data in result.artifacts.items():
                    if name.endswith(".json"):
                        try:
                            import json
                            parsed = json.loads(data.decode("utf-8"))
                            if isinstance(parsed, dict) and "metric" in parsed:
                                metric_value = float(parsed["metric"])
                        except Exception:
                            pass
            if metric_value is None and result.stdout:
                metric_value = self._parse_metric(result.stdout)

            return BackendResult(
                backend_type=BackendType.WINDOWS_SANDBOX,
                backend_id=f"sandbox-{exec_id[:8]}",
                metric_value=metric_value,
                metric_name="metric",
                environment_hash=environment_hash,
                execution_id=result.execution_id or exec_id,
                terminal_status="completed" if result.success else "failed",
                runtime_ms=int(result.metrics.get("elapsed_ms", 0)
                               if isinstance(result.metrics, dict) else 0),
                artifacts={k: hashlib.sha256(v).hexdigest()
                           for k, v in result.artifacts.items()},
                error=result.error,
            )
        except Exception as e:  # pragma: no cover - sandbox not available in CI
            return BackendResult(
                backend_type=BackendType.WINDOWS_SANDBOX,
                backend_id="sandbox-error",
                metric_value=None,
                metric_name="metric",
                environment_hash=environment_hash,
                execution_id="",
                terminal_status="failed",
                runtime_ms=0,
                error=str(e),
            )

    def _run_docker_container(self,
                              candidate_code: str,
                              experiment_id: str,
                              replication_id: str) -> BackendResult:
        """Run candidate in a Docker container.

        Requires Docker to be available. If not, returns inconclusive.
        """
        import shutil
        if shutil.which("docker") is None:
            return BackendResult(
                backend_type=BackendType.DOCKER_CONTAINER,
                backend_id="docker-unavailable",
                metric_value=None,
                metric_name="metric",
                environment_hash="",
                execution_id="",
                terminal_status="interrupted",
                runtime_ms=0,
                error="docker not available on this host",
            )

        import hashlib
        import tempfile
        exec_id = uuid.uuid4().hex
        env_cfg = {"backend": "docker", "timeout_s": self.timeout_s}
        environment_hash = environment_hash_for(
            BackendType.DOCKER_CONTAINER, env_cfg)

        try:
            with tempfile.TemporaryDirectory() as td:
                candidate_path = Path(td) / "candidate.py"
                candidate_path.write_text(candidate_code, encoding="utf-8")
                result = subprocess.run(
                    ["docker", "run", "--rm",
                     "-v", f"{candidate_path}:/candidate.py:ro",
                     "python:3.11-slim",
                     "python", "/candidate.py"],
                    capture_output=True, text=True, timeout=self.timeout_s,
                )
            metric_value = self._parse_metric(result.stdout)
            terminal = "completed" if result.returncode == 0 else "failed"
            return BackendResult(
                backend_type=BackendType.DOCKER_CONTAINER,
                backend_id=f"docker-{exec_id[:8]}",
                metric_value=metric_value,
                metric_name="metric",
                environment_hash=environment_hash,
                execution_id=exec_id,
                terminal_status=terminal,
                runtime_ms=0,
                error=result.stderr if result.returncode != 0 else None,
            )
        except subprocess.TimeoutExpired:
            return BackendResult(
                backend_type=BackendType.DOCKER_CONTAINER,
                backend_id=f"docker-{exec_id[:8]}",
                metric_value=None,
                metric_name="metric",
                environment_hash=environment_hash,
                execution_id=exec_id,
                terminal_status="interrupted",
                runtime_ms=0,
                error="timeout",
            )
        except Exception as e:  # pragma: no cover
            return BackendResult(
                backend_type=BackendType.DOCKER_CONTAINER,
                backend_id="docker-error",
                metric_value=None,
                metric_name="metric",
                environment_hash=environment_hash,
                execution_id="",
                terminal_status="failed",
                runtime_ms=0,
                error=str(e),
            )

    # ---- helpers --------------------------------------------------------

    @staticmethod
    def _parse_metric(stdout: str) -> float | None:
        """Parse a "metric: <value>" line from stdout."""
        import re
        m = re.search(r"metric:\s*(-?\d+(?:\.\d+)?)", stdout)
        if m:
            try:
                return float(m.group(1))
            except ValueError:
                return None
        return None

    def to_capsule_evidence(self,
                            record: ReplicationRecord) -> dict[str, Any]:
        """Convert a ReplicationRecord into a capsule evidence object dict.

        Suitable for inclusion in capsule.evidence_objects under the
        iaaf.replication.v1 schema.
        """
        return {
            "schema": "iaaf.replication.v1",
            "replication_id": record.replication_id,
            "experiment_id": record.experiment_id,
            "original_capsule_id": record.original_capsule_id,
            "created_at": record.created_at,
            "created_by": record.created_by,
            "backends": [b.to_dict() for b in record.backends],
            "agreement_matrix": dict(record.agreement_matrix),
            "overall_agreement": record.overall_agreement,
            "notes": list(record.notes),
        }
