"""Anchor contract: provider-independent interface and checkpoint model."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import List, Sequence


class AnchorError(RuntimeError):
    """Raised when trusted historical continuity cannot be established."""


class AnchorUnavailable(RuntimeError):
    """Raised when the anchor cannot be reached; callers must fail closed."""


@dataclass
class AnchorCheckpoint:
    anchor_id: str
    seq: int
    ts: str
    event_count: int
    first_event_id: str
    last_event_id: str
    events_hash: str
    prev_hash: str
    hash: str
    is_mock: bool

    def to_dict(self) -> dict:
        return {
            "anchor_id": self.anchor_id, "seq": self.seq, "ts": self.ts,
            "event_count": self.event_count, "first_event_id": self.first_event_id,
            "last_event_id": self.last_event_id, "events_hash": self.events_hash,
            "prev_hash": self.prev_hash, "hash": self.hash, "is_mock": self.is_mock,
        }


def compute_hash(anchor_id: str, seq: int, ts: str, events_hash: str,
                 prev_hash: str) -> str:
    h = hashlib.sha256()
    h.update(anchor_id.encode())
    h.update(str(seq).encode())
    h.update(ts.encode())
    h.update(events_hash.encode())
    h.update(prev_hash.encode())
    return h.hexdigest()


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Anchor:
    """Provider-independent anchor interface.

    A real implementation MUST be controlled independently of the experiment
    process (separate permissions/store). Local hash chaining is NOT external
    tamper protection.
    """

    is_mock: bool = True

    def identity(self) -> str:
        raise NotImplementedError

    def latest(self) -> AnchorCheckpoint:
        raise NotImplementedError

    def submit(self, events: Sequence["object"]) -> AnchorCheckpoint:
        raise NotImplementedError

    def verify(self, checkpoint: AnchorCheckpoint) -> bool:
        raise NotImplementedError