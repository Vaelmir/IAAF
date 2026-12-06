"""Local MOCK anchor for tests. is_mock=True.

This is NOT external tamper protection. It stores checkpoints in a separate
directory with append-only, hash-linked records so the anchor architecture can
be developed and tested without an independently controlled external service.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import List, Sequence

from iaaf.anchor.base import (
    Anchor, AnchorCheckpoint, AnchorError, AnchorUnavailable,
    compute_hash, now,
)
from iaaf.anchor.verifier import events_hash, verify_checkpoint


class LocalMockAnchor(Anchor):
    is_mock = True

    def __init__(self, anchor_dir: str | os.PathLike, anchor_id: str = "mock-anchor") -> None:
        self.dir = Path(anchor_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.path = self.dir / "checkpoints.jsonl"
        self.anchor_id = anchor_id

    def identity(self) -> str:
        return self.anchor_id

    def _read_all(self) -> List[AnchorCheckpoint]:
        if not self.path.exists():
            return []
        raw = self.path.read_text(encoding="utf-8")
        lines = raw.splitlines()
        out: List[AnchorCheckpoint] = []
        for i, line in enumerate(lines):
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
                out.append(AnchorCheckpoint(**obj))
            except (json.JSONDecodeError, TypeError):
                if i == len(lines) - 1:
                    # Interrupted/partial final checkpoint -> fail closed.
                    raise AnchorUnavailable("interrupted checkpoint tail")
                raise AnchorError("corrupt checkpoint record")
        return out

    def latest(self) -> AnchorCheckpoint:
        all_cp = self._read_all()
        if not all_cp:
            raise AnchorUnavailable("no checkpoints")
        return all_cp[-1]

    def submit(self, events: Sequence) -> AnchorCheckpoint:
        all_cp = self._read_all()
        seq = (all_cp[-1].seq + 1) if all_cp else 1
        prev_hash = all_cp[-1].hash if all_cp else "GENESIS"
        ev_hash = events_hash(events)
        first_id = events[0].event_id if events else ""
        last_id = events[-1].event_id if events else ""
        ts = now()
        cp = AnchorCheckpoint(
            anchor_id=self.anchor_id, seq=seq, ts=ts,
            event_count=len(events), first_event_id=first_id, last_event_id=last_id,
            events_hash=ev_hash, prev_hash=prev_hash,
            hash=compute_hash(self.anchor_id, seq, ts, ev_hash, prev_hash),
            is_mock=True,
        )
        line = json.dumps(cp.to_dict(), sort_keys=True) + "\n"
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
        return cp

    def verify(self, checkpoint: AnchorCheckpoint) -> bool:
        return verify_checkpoint(checkpoint)