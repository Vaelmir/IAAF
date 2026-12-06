"""Experiment identification and isolated git worktree management."""

from __future__ import annotations

import subprocess
import uuid
from dataclasses import dataclass
from pathlib import Path


@dataclass
class ExperimentId:
    tag: str
    uid: str

    @classmethod
    def create(cls, tag: str) -> "ExperimentId":
        return cls(tag=tag, uid=uuid.uuid4().hex[:8])

    @property
    def branch(self) -> str:
        return f"exp/{self.tag}-{self.uid}"

    def __str__(self) -> str:
        return self.branch


class WorktreeManager:
    def __init__(self, repo: str | Path) -> None:
        self.repo = Path(repo)

    def _git(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(["git", "-C", str(self.repo), *args],
                              capture_output=True, text=True)

    def create(self, exp: ExperimentId, base_ref: str, path: str | Path) -> Path:
        p = Path(path)
        res = self._git("worktree", "add", "-b", exp.branch, str(p), base_ref)
        if res.returncode != 0:
            raise RuntimeError(f"worktree add failed: {res.stderr}")
        return p

    def remove(self, path: str | Path) -> None:
        self._git("worktree", "remove", "--force", str(path))

    def delete_branch(self, exp: ExperimentId) -> None:
        self._git("branch", "-D", exp.branch)