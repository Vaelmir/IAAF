"""Provider adapters. Real adapters are added only after interface verification."""

from iaaf.providers.mock import MockProvider
from iaaf.providers.command import CommandAdapter, CommandSpec
from iaaf.providers.claude import ClaudeAdapter, ClaudeSpec
from iaaf.providers.fcc import FccCodexAdapter, FccCodexSpec
from iaaf.providers.discovery import discover, build_adapters, ProviderInfo
from iaaf.providers.base import ProviderUnavailable, get_provider

__all__ = [
    "MockProvider", "CommandAdapter", "CommandSpec",
    "ClaudeAdapter", "ClaudeSpec", "FccCodexAdapter", "FccCodexSpec",
    "discover", "build_adapters", "ProviderInfo",
    "ProviderUnavailable", "get_provider",
]