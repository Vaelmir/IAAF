"""Real Anthropic Claude Code provider adapter (non-mock).

Interface verified against `claude` 2.1.337:
  - `claude -p` reads the prompt from stdin and prints the response to stdout.
  - `--model <id>` selects the model.
  - `--resume <session-id>` continues a session (session continuity).

Security: prompt is fed via stdin (no shell string), stdout/stderr captured via
temp files, hard timeout with process-tree termination, output size capped,
credentials are never read or logged. Mock vs real is always labeled.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass

from iaaf.execution.capabilities import ModelAdapter, ModelResult, ProviderCapabilities
from iaaf.providers.base import ProviderUnavailable
from iaaf.runtime import run_with_input

MAX_OUTPUT_BYTES = 1_000_000


@dataclass
class ClaudeSpec:
    name: str = "claude"
    model: str = ""            # empty -> provider default
    timeout_s: int = 120
    max_output_bytes: int = MAX_OUTPUT_BYTES


class ClaudeAdapter(ModelAdapter):
    name = "claude"
    is_mock = False

    def __init__(self, spec: ClaudeSpec | None = None) -> None:
        self.spec = spec or ClaudeSpec()
        self.name = self.spec.name
        self._available = self._probe()

    def _probe(self) -> bool:
        try:
            res = subprocess.run(["claude", "--version"], capture_output=True,
                                 text=True, stdin=subprocess.DEVNULL, timeout=20)
            return res.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False

    def available(self) -> bool:
        return self._available

    def capabilities(self) -> ProviderCapabilities:
        # Only claim what is verified. Cache/effort are not asserted.
        return ProviderCapabilities(
            prompt_cache=False, effort_lock=False, session_resume=True,
            max_context=200_000, cache_window_s=0, stable_prefix=False,
        )

    def _argv(self, session: dict | None) -> list[str]:
        argv = ["claude", "-p"]
        if self.spec.model:
            argv += ["--model", self.spec.model]
        if session and session.get("session_id"):
            argv += ["--resume", str(session["session_id"])]
        return argv

    def run(self, prompt: str, budget: dict, session: dict | None = None) -> ModelResult:
        if not self._available:
            raise ProviderUnavailable("provider 'claude' is not installed")
        res = run_with_input(self._argv(session), prompt, self.spec.timeout_s)
        if res.timed_out:
            raise ProviderUnavailable("provider 'claude' timed out")
        combined = (res.stdout or "")
        if res.returncode != 0:
            # Do not leak credentials; surface a short sanitized reason.
            reason = (res.stderr or res.stdout or "").strip().splitlines()
            first = reason[0] if reason else "unknown error"
            if "not logged in" in first.lower() or "login" in first.lower():
                raise ProviderUnavailable("provider 'claude' is not authenticated")
            raise ProviderUnavailable(f"provider 'claude' failed: {first[:120]}")
        out = combined[: self.spec.max_output_bytes]
        return ModelResult(output=out,
                           usage={"tokens": 0, "cost": 0.0,
                                  "model": self.spec.model or "default"})