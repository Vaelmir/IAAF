"""Runtime: process-tree timeout/kill and durable recovery helpers."""

from __future__ import annotations

import os
import signal
import subprocess
import time
from dataclasses import dataclass


@dataclass
class ProcResult:
    returncode: int
    timed_out: bool
    stdout: str
    stderr: str
    elapsed_s: float


def run_with_timeout(cmd, timeout_s: int, cwd=None,
                     kill_tree: bool = True) -> ProcResult:
    """Run a command with a hard timeout. On timeout, terminate the process tree.

    Windows: uses taskkill /F /T to kill the whole tree.
    POSIX: uses os.killpg on the child's process group.
    """
    start = time.monotonic()
    popen_kwargs = {}
    if os.name == "nt":
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        popen_kwargs["start_new_session"] = True

    proc = subprocess.Popen(
        cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, **popen_kwargs,
    )
    timed_out = False
    try:
        out, err = proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        timed_out = True
        if kill_tree:
            _kill_tree(proc)
        try:
            out, err = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            out, err = "", ""
    elapsed = time.monotonic() - start
    return ProcResult(proc.returncode, timed_out, out or "", err or "", elapsed)


def _kill_tree(proc: subprocess.Popen) -> None:
    if os.name == "nt":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                       capture_output=True)
    else:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except ProcessLookupError:
            pass
    if proc.poll() is None:
        proc.kill()