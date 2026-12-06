"""Model discovery from a registry of adapters."""

from __future__ import annotations

from typing import Dict, List

from .capabilities import ModelAdapter


def discover_adapters(registry: List[ModelAdapter] | None = None) -> Dict[str, ModelAdapter]:
    reg = registry or []
    return {a.name: a for a in reg}