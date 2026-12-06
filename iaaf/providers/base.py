"""Provider registry. Fails closed when a real provider is unavailable."""

from __future__ import annotations

from iaaf.execution.capabilities import ModelAdapter
from iaaf.providers.mock import MockProvider


class ProviderUnavailable(RuntimeError):
    pass


def get_provider(name: str) -> ModelAdapter:
    if name == "mock":
        return MockProvider()
    # No real provider adapters are implemented yet -> fail closed.
    raise ProviderUnavailable(
        f"provider '{name}' is not available; only 'mock' is implemented")