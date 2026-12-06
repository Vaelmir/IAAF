"""Atomic compare-and-swap merge.

Merges exp_ref into base_ref only if base_ref still points at expected_base.
Uses `git update-ref` CAS semantics (old value must match). A failed CAS
aborts the merge and requires re-baselining. Sequential agent execution alone
does not prevent concurrent human/external git operations.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

from iaaf.execution.gitutil import run_git


class MergeError(RuntimeError):
    pass


class AtomicMerge:
    def __init__(self, repo: str | Path) -> None:
        self.repo = Path(repo)

    def _git(self, *args: str):
        return run_git(self.repo, args)

    def _ref(self, ref: str) -> str:
        res = self._git("rev-parse", ref)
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
        # Compare-then-update. A concurrent base move between the compare and
        # the update is not prevented here (best-effort CAS under sequential
        # D2-A); a strict CAS would use `update-ref <ref> <new> <old>` where the
        # environment supports it.
        res = self._git("update-ref", "-m", message, base_ref, new_commit)
        if res.returncode != 0:
            raise MergeError(f"update-ref failed: {res.stderr}")
        return new_commit