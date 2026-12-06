"""Real fcc-codex provider adapter (non-mock).

`fcc-codex exec -m <model> <prompt>` prints the model's reply to stdout
(metadata/session go to stderr). The NVIDIA NIM proxy token lives in
`~/.fcc/.env` and is never read or logged here.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass

from iaaf.execution.capabilities import ModelAdapter, ModelResult, ProviderCapabilities
from iaaf.providers.base import ProviderUnavailable
from iaaf.runtime import run_with_timeout

DEFAULT_MODEL = "nvidia_nim/moonshotai/kimi-k3.1-pro"


@dataclass
class FccCodexSpec:
    name: str = "fcc-codex"
    model: str = DEFAULT_MODEL
    timeout_s: int = 300


class FccCodexAdapter(ModelAdapter):
    is_mock = False

    def __init__(self, spec: FccCodexSpec | None = None) -> None:
        self.spec = spec or FccCodexSpec()
        self.name = self.spec.name
        self.model = self.spec.model
        self._available = self._probe()

    def _probe(self) -> bool:
        try:
            res = subprocess.run(["fcc-codex", "--version"], capture_output=True,
                                 text=True, stdin=subprocess.DEVNULL, timeout=30)
            return res.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False

    def available(self) -> bool:
        return self._available

    def capabilities(self) -> ProviderCapabilities:
        return ProviderCapabilities(
            prompt_cache=False, effort_lock=False, session_resume=True,
            max_context=256_000, cache_window_s=0, stable_prefix=False,
        )

    def run(self, prompt: str, budget: dict, session: dict | None = None) -> ModelResult:
        if not self._available:
            raise ProviderUnavailable("provider 'fcc-codex' is not installed")
        res = run_with_timeout(
            ["fcc-codex", "exec", "-m", self.spec.model, prompt],
            self.spec.timeout_s,
        )
        if res.timed_out:
            raise ProviderUnavailable("provider 'fcc-codex' timed out")
        if res.returncode != 0:
            first = (res.stderr or res.stdout or "").strip().splitlines()
            raise ProviderUnavailable(
                f"provider 'fcc-codex' failed: {(first[0] if first else 'unknown')[:120]}")
        return ModelResult(output=res.stdout,
                           usage={"tokens": 0, "cost": 0.0, "model": self.model})