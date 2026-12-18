"""The budget ledger.

Append-only, hash-chained JSON lines. A debit is written and fsynced BEFORE
the request it pays for is released, so a crash can lose a request but never
a charge. If the file cannot be read or its chain does not verify, the ledger
refuses to open (fail closed). One writer only.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


class LedgerError(RuntimeError):
    """The ledger is unreadable or its hash chain is broken."""


def _digest(prev: str, body: dict[str, Any]) -> str:
    payload = prev + json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class Ledger:
    def __init__(self, budget_milli: int, period: str, path: Path | None = None) -> None:
        if budget_milli < 0:
            raise ValueError("budget must be >= 0")
        self.budget_milli = budget_milli
        self.period = period
        self.path = path
        self.spent_milli = 0
        self._head = GENESIS
        self._seq = 0
        if path is not None and path.exists():
            self._load(path)

    def _load(self, path: Path) -> None:
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            raise LedgerError(f"cannot read ledger: {exc}") from exc
        for n, line in enumerate(lines, 1):
            try:
                rec = json.loads(line)
                body = rec["body"]
                ok = rec["prev"] == self._head and rec["hash"] == _digest(self._head, body)
            except (ValueError, KeyError, TypeError) as exc:
                raise LedgerError(f"ledger line {n} is malformed") from exc
            if not ok or body.get("seq") != self._seq:
                raise LedgerError(f"ledger chain breaks at line {n}")
            self._head = rec["hash"]
            self._seq += 1
            if body.get("period") == self.period:
                self.spent_milli += int(body["cost_milli"])

    @property
    def remaining_milli(self) -> int:
        return self.budget_milli - self.spent_milli

    def can_afford(self, cost_milli: int) -> bool:
        return 0 <= cost_milli <= self.remaining_milli

    def debit(self, cost_milli: int, record: dict[str, Any]) -> None:
        """Record a charge durably. Raises if it would exceed the budget."""
        if not self.can_afford(cost_milli):
            raise LedgerError("debit exceeds remaining budget")
        body = {"seq": self._seq, "period": self.period, "cost_milli": cost_milli, **record}
        digest = _digest(self._head, body)
        if self.path is not None:
            line = json.dumps({"prev": self._head, "hash": digest, "body": body}, sort_keys=True)
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
                fh.flush()
                os.fsync(fh.fileno())
        self._head = digest
        self._seq += 1
        self.spent_milli += cost_milli

    def copy_in_memory(self) -> "Ledger":
        """An unpersisted copy with the same balance, for the bound checker."""
        other = Ledger(self.budget_milli, self.period)
        other.spent_milli = self.spent_milli
        other._head = self._head
        other._seq = self._seq
        return other
