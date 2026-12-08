"""Per-run cost/token budget. Cost comes from Claude Code's result message (total_cost_usd)."""

from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path

from .data_types import Usage


class BudgetExceeded(RuntimeError):
    pass


DOWNGRADE_THRESHOLD = 0.8


def default_budget_usd() -> float:
    try:
        return float(os.getenv("TAC_RUN_BUDGET_USD", "5"))
    except ValueError:
        return 5.0


class Budget:
    def __init__(self, limit_usd: float, spent: Usage | None = None) -> None:
        self.limit_usd = limit_usd
        self.spent = spent or Usage()

    @property
    def fraction_used(self) -> float:
        if self.limit_usd <= 0:
            return 0.0
        return self.spent.cost_usd / self.limit_usd

    @property
    def under_pressure(self) -> bool:
        return self.fraction_used >= DOWNGRADE_THRESHOLD

    @property
    def exhausted(self) -> bool:
        return self.limit_usd > 0 and self.spent.cost_usd >= self.limit_usd

    def check(self) -> None:
        if self.exhausted:
            raise BudgetExceeded(
                f"run budget exhausted: ${self.spent.cost_usd:.4f} of ${self.limit_usd:.2f}"
            )

    def record(self, usage: Usage) -> None:
        self.spent = self.spent.add(usage)


# ----------------------------------------------------------------------------- ledger
# Spend is recorded append-only, one line per agent call, under a file lock. Budget checks
# and the state file both read from here, so a stale ADWState save can never erase spend.
def _ledger(adw_id: str) -> Path:
    from .utils import run_dir

    return run_dir(adw_id) / "usage.jsonl"


# Spend this process recorded. The ledger sits where an agent's shell can rewrite it, so spent()
# never reports less than this process itself saw.
_process_spend: dict[str, Usage] = {}


def run_budget_usd(state_budget: float) -> float:
    """The persisted budget, capped by the operator's TAC_RUN_BUDGET_USD: a rewritten state file can
    lower a run's budget, never raise it (0 means unlimited, so it counts as the largest value)."""
    operator = default_budget_usd()
    if operator <= 0:
        return state_budget
    return operator if state_budget <= 0 else min(state_budget, operator)


def record_usage(adw_id: str, usage: Usage, command: str = "") -> None:
    _process_spend[adw_id] = _process_spend.get(adw_id, Usage()).add(usage)
    path = _ledger(adw_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        fh.write(json.dumps({"command": command, **usage.model_dump()}) + "\n")
        fcntl.flock(fh, fcntl.LOCK_UN)


def spent(adw_id: str) -> Usage:
    """Total spend: the ledger, but never less than this process recorded. A negative or unreadable
    row is tampering and exhausts the budget."""
    path = _ledger(adw_id)
    total = Usage()
    for line in path.read_text().splitlines() if path.exists() else []:
        if line.strip():
            try:
                row = json.loads(line)
                row.pop("command", None)
                usage = Usage.model_validate(row)
            except (ValueError, AttributeError):
                usage = Usage(cost_usd=float("inf"))
            if usage.cost_usd < 0 or min(usage.input_tokens, usage.output_tokens) < 0:
                usage = Usage(cost_usd=float("inf"))
            total = total.add(usage)
    seen = _process_spend.get(adw_id)
    return seen if seen and seen.cost_usd > total.cost_usd else total
