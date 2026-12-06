"""Event hashing and continuity verification (provider-independent)."""

from __future__ import annotations

import hashlib
from typing import List, Sequence

from iaaf.anchor.base import AnchorCheckpoint, AnchorError, compute_hash


def event_hash(ev) -> str:
    return hashlib.sha256(ev.to_json().encode()).hexdigest()


def events_hash(events: Sequence) -> str:
    h = hashlib.sha256()
    for ev in events:
        h.update(event_hash(ev).encode())
    return h.hexdigest()


def verify_events(checkpoint: AnchorCheckpoint, events: Sequence) -> bool:
    """Recompute the events hash and compare to the anchored value.

    Detects modified, deleted, or reordered events (order is part of the hash).
    """
    return events_hash(events) == checkpoint.events_hash


def verify_checkpoint(checkpoint: AnchorCheckpoint) -> bool:
    """Recompute the checkpoint's own chain hash."""
    recomputed = compute_hash(checkpoint.anchor_id, checkpoint.seq, checkpoint.ts,
                              checkpoint.events_hash, checkpoint.prev_hash)
    return recomputed == checkpoint.hash


def assert_continuity(checkpoint: AnchorCheckpoint, prev: AnchorCheckpoint | None) -> None:
    """Fail closed on broken continuity or conflicting sequence."""
    if not verify_checkpoint(checkpoint):
        raise AnchorError("checkpoint hash mismatch (tampered)")
    if prev is None:
        if checkpoint.seq != 1 or checkpoint.prev_hash != "GENESIS":
            raise AnchorError("first checkpoint must be seq 1 / GENESIS")
        return
    if checkpoint.seq != prev.seq + 1:
        raise AnchorError(f"sequence gap: {prev.seq} -> {checkpoint.seq}")
    if checkpoint.prev_hash != prev.hash:
        raise AnchorError("prev_hash does not link to previous checkpoint")