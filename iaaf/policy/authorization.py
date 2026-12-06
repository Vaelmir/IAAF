"""Authorization policy: auto-allowed vs owner-only actions."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Set

AUTO_ALLOWED = {
    "edit_target",
    "run_evaluator",
    "worktree_commit",
    "worktree_rollback",
    "append_jsonl",
}

OWNER_REQUIRED = {
    "deps_or_manifest_change",
    "out_of_scope_edit",
    "heldout_access",
    "irreversible_or_external",
    "delivery",
    "budget_override",
    "stop_clear",
}


@dataclass
class AuthorizationPolicy:
    owner_token: str | None = None
    auto: Set[str] = field(default_factory=lambda: set(AUTO_ALLOWED))
    owner: Set[str] = field(default_factory=lambda: set(OWNER_REQUIRED))

    def authorize(self, action: str, token: str | None = None) -> bool:
        if action in self.auto:
            return True
        if action in self.owner:
            return self.owner_token is not None and token == self.owner_token
        return False