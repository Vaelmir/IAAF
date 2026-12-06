"""Multi-event JSONL audit: durable append, unique IDs, crash-safe recovery.

Event types: round_started, evaluation_started, round_completed, round_interrupted.
Terminal types: round_completed, round_interrupted.
"""

from __future__ import annotations

import json
import os
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import List

TERMINAL = {"round_completed", "round_interrupted"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Event:
    event_id: str
    round_id: str
    ts: str
    type: str
    data: dict = field(default_factory=dict)

    def to_json(self) -> str:
        return json.dumps({
            "event_id": self.event_id,
            "round_id": self.round_id,
            "ts": self.ts,
            "type": self.type,
            "data": self.data,
        }, sort_keys=True)

    @staticmethod
    def new(round_id: str, type_: str, data: dict | None = None) -> "Event":
        return Event(uuid.uuid4().hex, round_id, _now(), type_, data or {})


class EventWriter:
    """Durable append-only writer. Flushes + fsyncs every event."""

    def __init__(self, path: str | os.PathLike) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def append(self, event: Event) -> None:
        line = event.to_json() + "\n"
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())

    def emit(self, round_id: str, type_: str, data: dict | None = None) -> Event:
        ev = Event.new(round_id, type_, data)
        self.append(ev)
        return ev


@dataclass
class RecoveryResult:
    events: List[Event]
    truncated: bool
    synthesized: List[Event]


def recover(path: str | os.PathLike) -> RecoveryResult:
    """Read JSONL, detect partial trailing record, synthesize missing terminals.

    Idempotent: rounds that already have a terminal event are not duplicated.
    """
    p = Path(path)
    events: List[Event] = []
    truncated = False
    if not p.exists():
        return RecoveryResult([], False, [])

    raw = p.read_text(encoding="utf-8")
    lines = raw.splitlines()
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
            events.append(Event(obj["event_id"], obj["round_id"], obj["ts"],
                                obj["type"], obj.get("data", {})))
        except (json.JSONDecodeError, KeyError):
            # A malformed/incomplete final record => truncated tail.
            if i == len(lines) - 1:
                truncated = True
            else:
                raise

    by_round: dict[str, List[Event]] = {}
    for ev in events:
        by_round.setdefault(ev.round_id, []).append(ev)

    synthesized: List[Event] = []
    for rid, evs in by_round.items():
        types = {e.type for e in evs}
        if not (types & TERMINAL):
            synth = Event.new(rid, "round_interrupted",
                              {"reason": "started-without-terminal"})
            synthesized.append(synth)

    return RecoveryResult(events, truncated, synthesized)