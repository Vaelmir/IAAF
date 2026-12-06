"""Scope validation: only target.* may change (final-state + optional monitoring).

Note: a final-diff check cannot detect an edit that was reverted. Strong
enforcement needs runtime file-access monitoring or filesystem isolation.
"""

from __future__ import annotations

import fnmatch
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass
class ScopeResult:
    ok: bool
    violations: list


class ScopeValidator:
    def __init__(self, allowed_globs: list[str] | None = None) -> None:
        self.allowed = allowed_globs or ["target.*"]

    def _allowed(self, name: str) -> bool:
        return any(fnmatch.fnmatch(name, g) for g in self.allowed)

    def check_diff(self, repo: str | Path, base_ref: str, exp_ref: str) -> ScopeResult:
        res = subprocess.run(
            ["git", "-C", str(repo), "diff", "--name-only", base_ref, exp_ref],
            capture_output=True, text=True,
        )
        violations = [ln for ln in res.stdout.splitlines() if ln.strip()
                      and not self._allowed(ln.strip())]
        return ScopeResult(ok=not violations, violations=violations)