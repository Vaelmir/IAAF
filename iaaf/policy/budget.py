"""Budget Ledger: hard limits vs provider estimates, tracked separately."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class BudgetLedger:
    rounds_cap: int = 50
    eval_timeout_s: int = 60
    preferred_min_s: int = 10
    preferred_max_s: int = 45
    wallclock_cap_s: int | None = None

    # hard accounting
    rounds_used: int = 0
    eval_runtime_total_s: float = 0.0
    retries: int = 0
    elapsed_total_s: float = 0.0

    # provider estimates (best-effort, not hard limits)
    tokens_estimate: int = 0
    cost_estimate: float = 0.0

    def record_round(self, eval_runtime_s: float, elapsed_s: float,
                     retries: int = 0, tokens: int = 0, cost: float = 0.0) -> None:
        self.rounds_used += 1
        self.eval_runtime_total_s += eval_runtime_s
        self.elapsed_total_s += elapsed_s
        self.retries += retries
        self.tokens_estimate += tokens
        self.cost_estimate += cost

    @property
    def rounds_remaining(self) -> int:
        return max(0, self.rounds_cap - self.rounds_used)

    def exhausted(self) -> bool:
        if self.rounds_used >= self.rounds_cap:
            return True
        if self.wallclock_cap_s is not None and self.elapsed_total_s >= self.wallclock_cap_s:
            return True
        return False

    def hard_limit_reached(self) -> bool:
        return self.exhausted()