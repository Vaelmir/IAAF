"""Runtime: process-tree timeout/kill and durable recovery helpers."""

from __future__ import annotations

import os
import signal
import subprocess
import tempfile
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

    stdout/stderr are captured via temp files (not pipes) so a grandchild that
    inherits handles cannot block EOF. stdin is DEVNULL.

    Windows: uses taskkill /F /T to kill the whole tree.
    POSIX: uses os.killpg on the child's process group.
    """
    start = time.monotonic()
    popen_kwargs = {}
    if os.name == "nt":
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        popen_kwargs["start_new_session"] = True

    out = tempfile.TemporaryFile(mode="w+", encoding="utf-8")
    err = tempfile.TemporaryFile(mode="w+", encoding="utf-8")
    timed_out = False
    try:
        proc = subprocess.Popen(
            cmd, cwd=cwd, stdout=out, stderr=err,
            stdin=subprocess.DEVNULL, text=True, **popen_kwargs,
        )
        try:
            proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            timed_out = True
            if kill_tree:
                _kill_tree(proc)
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
        out.seek(0)
        err.seek(0)
        stdout = out.read()
        stderr = err.read()
    finally:
        out.close()
        err.close()
    elapsed = time.monotonic() - start
    return ProcResult(proc.returncode, timed_out, stdout or "", stderr or "", elapsed)


def run_with_input(cmd, input_text: str, timeout_s: int, cwd=None,
                   kill_tree: bool = True) -> ProcResult:
    """Run a command feeding stdin from a temp file; capture stdout/stderr via
    temp files. On timeout, terminate the process tree."""
    start = time.monotonic()
    popen_kwargs = {}
    if os.name == "nt":
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        popen_kwargs["start_new_session"] = True
    out = tempfile.TemporaryFile(mode="w+", encoding="utf-8")
    err = tempfile.TemporaryFile(mode="w+", encoding="utf-8")
    infile = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8",
                                         delete=False, suffix=".in")
    timed_out = False
    try:
        infile.write(input_text)
        infile.close()
        with open(infile.name, "rb") as fh:
            proc = subprocess.Popen(cmd, cwd=cwd, stdin=fh, stdout=out, stderr=err,
                                    text=True, **popen_kwargs)
            try:
                proc.wait(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                timed_out = True
                if kill_tree:
                    _kill_tree(proc)
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    pass
        out.seek(0)
        err.seek(0)
        stdout = out.read()
        stderr = err.read()
    finally:
        out.close()
        err.close()
        try:
            os.unlink(infile.name)
        except OSError:
            pass
    elapsed = time.monotonic() - start
    return ProcResult(proc.returncode, timed_out, stdout or "", stderr or "", elapsed)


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