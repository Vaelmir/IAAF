"""Deterministic MOCK provider for tests.

MOCK EXECUTION ONLY. Mock experiments must never be reported as real
model-driven improvements.
"""

from __future__ import annotations

import re

from iaaf.execution.capabilities import ModelAdapter, ModelResult, ProviderCapabilities


class MockProvider(ModelAdapter):
    name = "mock"
    is_mock = True

    def capabilities(self) -> ProviderCapabilities:
        return ProviderCapabilities(
            prompt_cache=False, effort_lock=False, session_resume=False,
            max_context=0, cache_window_s=0, stable_prefix=False,
        )

    def run(self, prompt: str, budget: dict, session: dict | None = None) -> ModelResult:
        # Deterministically increment the first integer found in the target text.
        m = re.search(r"-?\d+", prompt)
        if not m:
            return ModelResult(output=prompt, usage={"tokens": 0, "cost": 0.0, "mock": True})
        n = int(m.group()) + 1
        output = prompt[:m.start()] + str(n) + prompt[m.end():]
        return ModelResult(output=output, usage={"tokens": 0, "cost": 0.0, "mock": True})