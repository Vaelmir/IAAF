"""Artifact integrity verification (D2-A).

Detects changes to the identified evaluator bundle against an externally
trusted digest. Does NOT prove the evaluator executed without interference,
that its runtime was unmodified, that output was unmanipulated, or that the
result was faithfully recorded.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class IntegrityResult:
    ok: bool
    expected: str
    actual: str
    scope: str = "artifact_integrity_only"


class ArtifactIntegrity:
    scope = "artifact_integrity_only"

    def verify(self, actual_bundle_sha256: str, trusted_expected: str) -> IntegrityResult:
        return IntegrityResult(
            ok=(actual_bundle_sha256 == trusted_expected),
            expected=trusted_expected, actual=actual_bundle_sha256,
        )