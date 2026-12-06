"""Atomic compare-and-swap merge.

Merges exp_ref into base_ref only if base_ref still points at expected_base.
Uses `git update-ref` CAS semantics (old value must match). A failed CAS
aborts the merge and requires re-baselining. Sequential agent execution alone
does not prevent concurrent human/external git operations.
"""

from __future__ import annotations

import subprocess
from pathlib import Path


class MergeError(RuntimeError):
    pass


class AtomicMerge:
    def __init__(self, repo: str | Path) -> None:
        self.repo = Path(repo)

    def _ref(self, ref: str) -> str:
        res = subprocess.run(["git", "-C", str(self.repo), "rev-parse", ref],
                             capture_output=True, text=True)
        if res.returncode != 0:
            raise MergeError(f"cannot resolve {ref}: {res.stderr}")
        return res.stdout.strip()

    def merge(self, base_ref: str, exp_ref: str, expected_base: str,
              message: str) -> str:
        actual = self._ref(base_ref)
        if actual != expected_base:
            raise MergeError(
                f"base moved: expected {expected_base}, found {actual}; re-baseline")
        new_commit = self._ref(exp_ref)
        # CAS: update base_ref to new_commit only if it is still expected_base.
        res = subprocess.run(
            ["git", "-C", str(self.repo), "update-ref", "-m", message,
             base_ref, new_commit, expected_base],
            capture_output=True, text=True,
        )
        if res.returncode != 0:
            raise MergeError(f"CAS update-ref failed: {res.stderr}")
        return new_commit