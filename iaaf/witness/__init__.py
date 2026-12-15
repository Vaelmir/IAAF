"""Independent Execution Witness module.

The witness observes an experiment from outside the experimenter's control
boundary, records process lifecycle / file access / network / resource /
artifact observations, and signs a WitnessAttestation that is included in the
Evidence Capsule.

This is Phase 2 of the proof-carrying autonomy roadmap. No prior art fully
implements an independent witness for experiment execution (svayatta covers
tool-call authorization; jinngimk covers evidence validation; neither covers
experiment execution witnessing).
"""

from __future__ import annotations

from iaaf.witness.models import (
    Observation,
    ObservationSource,
    ObservationType,
    WitnessAttestation,
    WitnessIdentity,
    WitnessType,
)
from iaaf.witness.attestation import sign_attestation, verify_attestation, build_identity, build_identity
from iaaf.witness.collector import ObservationCollector, SandboxObserver

__all__ = [
    "Observation",
    "ObservationSource",
    "ObservationType",
    "WitnessAttestation",
    "WitnessIdentity",
    "WitnessType",
    "sign_attestation",
    "verify_attestation",
    "ObservationCollector",
    "SandboxObserver",
]
