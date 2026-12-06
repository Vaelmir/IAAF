"""Git subprocess helper.

Captures stdout/stderr via temp files (not pipes) so a grandchild that
inherits handles cannot block EOF. stdin is DEVNULL and prompts are disabled.
"""

from __future__ import annotations

import os
import subprocess
import tempfile
from dataclasses import dataclass


@dataclass
class GitResult:
    returncode: int
    stdout: str
    stderr: str


def run_git(repo, args, cwd=None, timeout: int = 120) -> GitResult:
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_PAGER="cat",
               PAGER="cat", GIT_OPTIONAL_LOCKS="0")
    out = tempfile.TemporaryFile(mode="w+", encoding="utf-8")
    err = tempfile.TemporaryFile(mode="w+", encoding="utf-8")
    try:
        proc = subprocess.Popen(
            ["git", "-C", str(cwd or repo), *args],
            stdout=out, stderr=err, stdin=subprocess.DEVNULL, env=env,
        )
        try:
            rc = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise
        out.seek(0)
        err.seek(0)
        return GitResult(rc, out.read(), err.read())
    finally:
        out.close()
        err.close()