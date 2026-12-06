"""Handoff generation: 15-line best-commit / dead-ends / next-ideas view."""

from __future__ import annotations

from typing import List


def build_handoff(best_commit: str, dead_ends: List[str], next_ideas: List[str],
                  rounds: int) -> str:
    lines = [
        f"# HANDOFF (rounds={rounds})",
        f"best_commit: {best_commit}",
        "## dead_ends",
    ]
    lines += [f"- {d}" for d in dead_ends] or ["- (none)"]
    lines.append("## next_ideas")
    lines += [f"- {n}" for n in next_ideas] or ["- (none)"]
    return "\n".join(lines[:15])