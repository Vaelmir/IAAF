"""Atomic compare-and-swap merge using `git update-ref --stdin`.

The update is atomic: git applies `update <ref> <new> <old>` only if <ref>
currently equals <old>. Any mismatch (concurrent writer, stale base, lock
contention) fails closed with MergeError; a competing writer is never
overwritten. Working-tree synchronization is a separate step and never
overwrites uncommitted changes.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

from iaaf.execution.gitutil import run_git, run_git_stdin


class MergeError(RuntimeError):
    pass


class AtomicMerge:
    def __init__(self, repo: str | Path) -> None:
        self.repo = Path(repo)

    def _ref(self, ref: str) -> str:
        res = run_git(self.repo, ["rev-parse", "--verify", ref])
        if res.returncode != 0:
            raise MergeError(f"cannot resolve {ref}: {res.stderr.strip()}")
        return res.stdout.strip()

    def merge(self, base_ref: str, exp_ref: str, expected_base: str,
              message: str) -> str:
        """Atomically advance base_ref to exp_ref iff base_ref == expected_base."""
        if not base_ref.startswith("refs/"):
            raise MergeError(f"base_ref must be a full ref, got {base_ref!r}")
        actual = self._ref(base_ref)
        if actual != expected_base:
            raise MergeError(
                f"base moved: expected {expected_base}, found {actual}; fail closed")
        new_commit = self._ref(exp_ref)
        # Atomic CAS: git validates <old> against the current value and fails
        # without changing the ref on any mismatch (concurrent writer, stale
        # base, lock contention). A competing writer is never overwritten.
        res = run_git(self.repo, ["update-ref", "-m", message,
                                  base_ref, new_commit, expected_base])
        if res.returncode != 0:
            raise MergeError(f"atomic update-ref failed: {res.stderr.strip()}")
        # Confirm the ref actually advanced to new_commit.
        if self._ref(base_ref) != new_commit:
            raise MergeError("post-update verification failed")
        return new_commit


def sync_working_tree(repo: str | Path, base_ref: str) -> bool:
    """Fast-forward the working tree to base_ref without clobbering uncommitted
    changes. Returns True if synced, False if skipped due to local changes.
    """
    repo = Path(repo)
    st = run_git(repo, ["status", "--porcelain", "--untracked-files=no"])
    if st.stdout.strip():
        return False  # never overwrite uncommitted tracked changes
    run_git(repo, ["checkout", "-f", base_ref])
    run_git(repo, ["reset", "--hard", base_ref])
    return True