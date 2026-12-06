"""Execution Plane: capabilities, discovery, worktrees, scope, CAS merge."""

from iaaf.execution.capabilities import ProviderCapabilities, ModelAdapter, ModelResult
from iaaf.execution.discovery import discover_adapters
from iaaf.execution.worktree import WorktreeManager, ExperimentId
from iaaf.execution.scope import ScopeValidator
from iaaf.execution.merge import AtomicMerge, MergeError

__all__ = [
    "ProviderCapabilities", "ModelAdapter", "ModelResult",
    "discover_adapters", "WorktreeManager", "ExperimentId",
    "ScopeValidator", "AtomicMerge", "MergeError",
]