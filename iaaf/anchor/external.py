"""Placeholder for a genuinely external anchor.

A real ExternalAnchor MUST be controlled independently of the experiment
process (separate credentials/permissions and an append-only store the agent
cannot rewrite). Until such a service is configured, every operation fails
closed -- local hash chaining is never treated as external protection.
"""

from __future__ import annotations

from typing import Sequence

from iaaf.anchor.base import Anchor, AnchorCheckpoint, AnchorUnavailable


class ExternalAnchor(Anchor):
    is_mock = False

    def __init__(self, endpoint: str | None = None) -> None:
        self.endpoint = endpoint

    def identity(self) -> str:
        raise AnchorUnavailable("no external anchor configured")

    def latest(self) -> AnchorCheckpoint:
        raise AnchorUnavailable("no external anchor configured")

    def submit(self, events: Sequence) -> AnchorCheckpoint:
        raise AnchorUnavailable("no external anchor configured")

    def verify(self, checkpoint: AnchorCheckpoint) -> bool:
        raise AnchorUnavailable("no external anchor configured")