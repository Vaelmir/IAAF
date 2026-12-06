"""Verified command-backed provider adapter.

A real provider is described entirely by configuration: the argv to run, an
optional probe argv that must exit 0 for the provider to be considered
available, and capability flags. The prompt is passed to the command as a
temporary file path (the final argument); the command's stdout is the output.

No model-specific command or pricing is hardcoded here.
"""

from __future__ import annotations

import os
import subprocess
import tempfile
from dataclasses import dataclass, field

from iaaf.execution.capabilities import ModelAdapter, ModelResult, ProviderCapabilities
from iaaf.runtime import run_with_input


@dataclass
class CommandSpec:
    name: str
    argv: list[str]
    probe: list[str] | None = None
    capabilities: ProviderCapabilities = field(default_factory=ProviderCapabilities)
    is_mock: bool = False


def probe(spec: CommandSpec, timeout_s: int = 20) -> bool:
    if not spec.probe:
        return True
    try:
        res = subprocess.run(spec.probe, capture_output=True, text=True,
                             stdin=subprocess.DEVNULL, timeout=timeout_s)
        return res.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


class CommandAdapter(ModelAdapter):
    def __init__(self, spec: CommandSpec, timeout_s: int = 120) -> None:
        self.spec = spec
        self.name = spec.name
        self.is_mock = spec.is_mock
        self._timeout = timeout_s
        self._available = probe(spec)

    def capabilities(self) -> ProviderCapabilities:
        return self.spec.capabilities

    def available(self) -> bool:
        return self._available

    def run(self, prompt: str, budget: dict, session: dict | None = None) -> ModelResult:
        if not self._available:
            from iaaf.providers.base import ProviderUnavailable
            raise ProviderUnavailable(f"provider '{self.name}' probe failed")
        infile = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8",
                                             delete=False, suffix=".txt")
        try:
            infile.write(prompt)
            infile.close()
            res = run_with_input([*self.spec.argv, infile.name], "",
                                 self._timeout)
        finally:
            try:
                os.unlink(infile.name)
            except OSError:
                pass
        if res.timed_out:
            from iaaf.providers.base import ProviderUnavailable
            raise ProviderUnavailable(f"provider '{self.name}' timed out")
        return ModelResult(output=res.stdout,
                           usage={"tokens": 0, "cost": 0.0})