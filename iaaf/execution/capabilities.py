"""Provider capability interface (vendor-independent)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field


@dataclass
class ProviderCapabilities:
    prompt_cache: bool = False
    effort_lock: bool = False
    session_resume: bool = False
    max_context: int = 0
    cache_window_s: int = 0
    stable_prefix: bool = False


@dataclass
class ModelResult:
    output: str
    usage: dict = field(default_factory=dict)  # e.g. {"tokens": n, "cost": x}


class ModelAdapter(ABC):
    """Vendor-independent adapter. Vendor command/pricing live in config, not code."""

    name: str = "base"

    @abstractmethod
    def capabilities(self) -> ProviderCapabilities:
        ...

    @abstractmethod
    def run(self, prompt: str, budget: dict, session: dict | None = None) -> ModelResult:
        ...