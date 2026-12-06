"""Audit views derived from events.jsonl (results.tsv / summary)."""

from __future__ import annotations

from typing import List

from .events import Event, recover


def results_tsv(path: str) -> str:
    res = recover(path)
    rows = ["commit\tmetric\tsec\tstatus\tdescription"]
    for ev in res.events:
        if ev.type == "round_completed":
            d = ev.data
            rows.append("\t".join(str(d.get(k, "")) for k in
                                  ("commit", "metric", "sec", "status", "description")))
    return "\n".join(rows)


def summary(path: str) -> dict:
    res = recover(path)
    counts: dict[str, int] = {}
    for ev in res.events:
        counts[ev.type] = counts.get(ev.type, 0) + 1
    return {"counts": counts, "truncated": res.truncated,
            "synthesized": len(res.synthesized)}