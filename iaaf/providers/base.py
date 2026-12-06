"""Provider registry. Fails closed when a real provider is unavailable."""

from __future__ import annotations

from iaaf.execution.capabilities import ModelAdapter
from iaaf.providers.mock import MockProvider


class ProviderUnavailable(RuntimeError):
    pass


def get_provider(name: str, registry: dict | None = None) -> ModelAdapter:
    if registry and name in registry:
        adapter = registry[name]
        if getattr(adapter, "available", lambda: True)():
            return adapter
        raise ProviderUnavailable(f"provider '{name}' probe failed")
    if name == "mock":
        return MockProvider()
    # No real provider adapters are implemented/available -> fail closed.
    raise ProviderUnavailable(
        f"provider '{name}' is not available; only 'mock' and configured command providers are supported")