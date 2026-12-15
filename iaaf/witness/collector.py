"""Observation collection for the Independent Execution Witness.

Accumulates observations with hash-chaining for tamper evidence, and produces
a WitnessAttestation bound to a specific experiment.

The collector is source-agnostic: observations can be fed from the host side
(sandbox exchange directories, completion records), from a separate witness
process, or from an external attestation service. The source field on each
observation records its provenance strength (guest_telemetry < host_observed
< witness_observed < external_attestation).
"""

from __future__ import annotations

from typing import Optional

from iaaf.witness.attestation import hash_chain_link, make_observation
from iaaf.witness.models import Observation, WitnessAttestation


class ObservationCollector:
    """Accumulates observations with hash-chained tamper evidence.

    Each observation is linked to the previous one via hash_chain_link, forming
    a tamper-evident chain. Any modification to an earlier observation breaks
    the chain for all subsequent observations.
    """

    def __init__(self) -> None:
        self._observations: list[Observation] = []
        self._prev_hash: Optional[str] = None

    def add(
        self,
        observation_type: str,
        actor: str,
        source: str,
        timestamp_utc: str,
        path: str | None = None,
        operation: str | None = None,
        result: str | None = None,
        details: dict | None = None,
        observation_id: str | None = None,
    ) -> Observation:
        """Add a new observation, linking it to the previous via hash chain."""
        obs = make_observation(
            observation_type=observation_type,
            actor=actor,
            source=source,
            timestamp_utc=timestamp_utc,
            observation_id=observation_id,
            path=path,
            operation=operation,
            result=result,
            details=details,
            hash_chain_link=self._prev_hash,
        )
        self._prev_hash = hash_chain_link(obs)
        self._observations.append(obs)
        return obs

    def observations(self) -> list[Observation]:
        """Return a copy of all accumulated observations."""
        return list(self._observations)

    def tamper_evidence(self) -> str:
        """Return the head hash of the observation chain (or empty string)."""
        return self._prev_hash or ""

    def clear(self) -> None:
        """Reset the collector for a new experiment."""
        self._observations = []
        self._prev_hash = None

    def build_attestation(
        self,
        experiment_id: str,
        witness_id: str,
        trust_domain: str,
        isolated_from_experimenter: bool,
        observation_completeness: float = 1.0,
        issued_at: str | None = None,
    ) -> WitnessAttestation:
        """Build a WitnessAttestation from accumulated observations."""
        from datetime import datetime, timezone

        ts = issued_at or datetime.now(timezone.utc).isoformat()
        return WitnessAttestation(
            experiment_id=experiment_id,
            witness_id=witness_id,
            observations=list(self._observations),
            observation_completeness=observation_completeness,
            tamper_evidence=self._prev_hash or "",
            isolated_from_experimenter=isolated_from_experimenter,
            trust_domain=trust_domain,
            issued_at=ts,
        )


class SandboxObserver:
    """Observes a sandboxed experiment execution from the host side.

    Converts sandbox exchange artifacts, completion records, and lifecycle
    events into structured Observations. This runs on the host and observes
    the sandbox from outside the guest's control boundary.

    Note: A truly independent witness would run on a separate machine or
    trust domain. This host-side observer is the first concrete
    implementation; the `isolated_from_experimenter` flag records whether the
    observing host is outside the experimenter's control boundary.
    """

    def __init__(
        self,
        collector: ObservationCollector,
        round_id: str,
        witness_id: str,
        trust_domain: str,
        isolated_from_experimenter: bool = False,
    ) -> None:
        self.collector = collector
        self.round_id = round_id
        self.witness_id = witness_id
        self.trust_domain = trust_domain
        self.isolated_from_experimenter = isolated_from_experimenter
        self._last_ts: str | None = None

    def _ts(self, value: str | None = None) -> str:
        from datetime import datetime, timezone

        if value:
            self._last_ts = value
            return value
        if self._last_ts is None:
            self._last_ts = datetime.now(timezone.utc).isoformat()
        return self._last_ts

    def observe_process_start(
        self,
        actor: str = "guest",
        details: dict | None = None,
        source: str = "witness_observed",
        timestamp_utc: str | None = None,
    ) -> Observation:
        return self.collector.add(
            observation_type="process",
            actor=actor,
            source=source,
            timestamp_utc=self._ts(timestamp_utc),
            operation="process_start",
            result="allowed",
            details=details or {},
        )

    def observe_process_exit(
        self,
        actor: str = "guest",
        returncode: int | None = None,
        source: str = "witness_observed",
        timestamp_utc: str | None = None,
    ) -> Observation:
        details: dict = {}
        if returncode is not None:
            details["returncode"] = returncode
        return self.collector.add(
            observation_type="process",
            actor=actor,
            source=source,
            timestamp_utc=self._ts(timestamp_utc),
            operation="process_exit",
            result="allowed" if returncode == 0 else "error",
            details=details,
        )

    def observe_file_access(
        self,
        path: str,
        operation: str,
        result: str,
        actor: str = "guest",
        source: str = "witness_observed",
        timestamp_utc: str | None = None,
        details: dict | None = None,
    ) -> Observation:
        return self.collector.add(
            observation_type="file_access",
            actor=actor,
            source=source,
            timestamp_utc=self._ts(timestamp_utc),
            path=path,
            operation=operation,
            result=result,
            details=details,
        )

    def observe_network(
        self,
        operation: str,
        result: str,
        host: str | None = None,
        port: int | None = None,
        protocol: str | None = None,
        actor: str = "guest",
        source: str = "witness_observed",
        timestamp_utc: str | None = None,
    ) -> Observation:
        details: dict = {}
        if host is not None:
            details["host"] = host
        if port is not None:
            details["port"] = port
        if protocol is not None:
            details["protocol"] = protocol
        return self.collector.add(
            observation_type="network",
            actor=actor,
            source=source,
            timestamp_utc=self._ts(timestamp_utc),
            operation=operation,
            result=result,
            details=details,
        )

    def observe_resource(
        self,
        resource: str,
        value: str | int | float,
        result: str = "allowed",
        actor: str = "guest",
        source: str = "witness_observed",
        timestamp_utc: str | None = None,
    ) -> Observation:
        return self.collector.add(
            observation_type="resource",
            actor=actor,
            source=source,
            timestamp_utc=self._ts(timestamp_utc),
            path=resource,
            operation="resource_use",
            result=result,
            details={"value": value},
        )

    def observe_artifact(
        self,
        name: str,
        sha256: str,
        size_bytes: int,
        actor: str = "guest",
        source: str = "witness_observed",
        timestamp_utc: str | None = None,
    ) -> Observation:
        return self.collector.add(
            observation_type="artifact",
            actor=actor,
            source=source,
            timestamp_utc=self._ts(timestamp_utc),
            path=name,
            operation="artifact_produced",
            result="allowed",
            details={"sha256": sha256, "size_bytes": size_bytes},
        )

    def observe_completion(
        self,
        completion: dict,
        source: str = "witness_observed",
        timestamp_utc: str | None = None,
    ) -> Observation:
        """Record the sandbox completion record as a process observation."""
        return self.collector.add(
            observation_type="process",
            actor="guest",
            source=source,
            timestamp_utc=self._ts(timestamp_utc or completion.get("timestamp_utc")),
            operation="completion_record",
            result="allowed" if completion.get("terminal_status") == "completed" else "error",
            details={
                "round_id": completion.get("round_id"),
                "entry_point": completion.get("entry_point"),
                "execution_id": completion.get("execution_id"),
                "terminal_status": completion.get("terminal_status"),
                "output_manifest": completion.get("output_manifest"),
                "output_hashes": completion.get("output_hashes"),
            },
        )

    def from_launcher_result(
        self,
        result,
        completion: dict | None = None,
    ) -> None:
        """Record observations from a VmLauncherResult and completion record.

        Captures: process start/exit, artifact production with hashes, and the
        completion record itself.
        """
        ts = completion.get("timestamp_utc") if completion else None

        # Process lifecycle
        self.observe_process_start(
            actor="guest",
            source="witness_observed",
            timestamp_utc=ts,
            details={"round_id": self.round_id},
        )

        # Artifacts produced
        for name, data in (result.artifacts or {}).items():
            from iaaf.anchor import ed25519 as _ed

            import hashlib
            sha = hashlib.sha256(data).hexdigest()
            self.observe_artifact(
                name=name,
                sha256=sha,
                size_bytes=len(data),
                actor="guest",
                source="witness_observed",
                timestamp_utc=ts,
            )

        # Completion record
        if completion:
            self.observe_completion(completion, source="witness_observed", timestamp_utc=ts)

        # Process exit
        self.observe_process_exit(
            actor="guest",
            returncode=0 if result.success else -1,
            source="witness_observed",
            timestamp_utc=ts,
        )
