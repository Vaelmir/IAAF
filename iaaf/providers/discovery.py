"""Provider discovery from configuration.

Detects which configured providers are actually available (probe exits 0) and
builds adapters. Nothing is assumed: a provider whose command or probe is
missing is reported unavailable and fails closed on use.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List

from iaaf.execution.capabilities import ProviderCapabilities
from iaaf.providers.command import CommandAdapter, CommandSpec, probe


@dataclass
class ProviderInfo:
    name: str
    available: bool
    is_mock: bool


def _spec_from(cfg: dict) -> CommandSpec:
    caps = cfg.get("capabilities", {})
    return CommandSpec(
        name=cfg["name"],
        argv=list(cfg["argv"]),
        probe=cfg.get("probe"),
        capabilities=ProviderCapabilities(**caps) if caps else ProviderCapabilities(),
        is_mock=bool(cfg.get("mock", False)),
    )


def discover(configs: List[dict] | None = None) -> List[ProviderInfo]:
    out: List[ProviderInfo] = []
    for cfg in configs or []:
        spec = _spec_from(cfg)
        out.append(ProviderInfo(spec.name, probe(spec), spec.is_mock))
    return out


def build_adapters(configs: List[dict] | None = None) -> dict:
    adapters = {}
    for cfg in configs or []:
        spec = _spec_from(cfg)
        adapters[spec.name] = CommandAdapter(spec)
    return adapters