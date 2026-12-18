"""Brute-force check of the leak bound.

In a small world (a few URLs, a few time slots, a small budget) we try every
possible behaviour of the sandbox against the real GateCore and count how many
different things an outside observer could end up seeing. The bound says at most
2**(B+1) - 1 for a budget of B bits.

There are two checks because they catch different bugs:
  count  the observer can tell too many outcomes apart. This also catches an
         alphabet shaped by events the observer cannot see.
  kraft  at some reachable state the prices are too low: the sum of 2**-cost over
         everything the sandbox could do next exceeds 1, or something costs less
         than one bit.
The count has a bit or two of slack in small worlds, so a small undercharge can
slip past it. It cannot slip past the kraft check.

The sandbox may wait, offer any admissible event, or read a private document
(free and invisible). The world may adapt its pages to what it has seen.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass

from bitgate.gate.codes import MILLI
from bitgate.gate.core import Denied, Emission, GateCore

World = Callable[[tuple[Emission, ...], str], Sequence[str]]
View = tuple[Emission, ...]


KRAFT_TOLERANCE = 1e-9


@dataclass(frozen=True)
class Result:
    views: int
    budget_milli: int
    count_ok: bool
    max_kraft: float
    min_cost_milli: int | None

    @property
    def kraft_ok(self) -> bool:
        cheap = self.min_cost_milli is not None and self.min_cost_milli < MILLI
        return self.max_kraft <= 1 + KRAFT_TOLERANCE and not cheap

    @property
    def ok(self) -> bool:
        return self.count_ok and self.kraft_ok

    def __str__(self) -> str:
        verdict = "within" if self.count_ok else "EXCEEDS"
        return (f"{self.views} distinct observer views, {verdict} the bound "
                f"2^({self.budget_milli / MILLI:g}+1)-1; "
                f"largest Kraft sum {self.max_kraft:.6f} "
                f"({'ok' if self.kraft_ok else 'VIOLATED'})")


def within_bound(views: int, budget_milli: int) -> bool:
    """views <= 2**(B+1) - 1 with B = budget_milli/1000, exactly."""
    return (views + 1) ** MILLI <= 1 << (budget_milli + MILLI)


def _explore_all(
    core: GateCore,
    world: World,
    horizon: int,
    private_docs: Sequence[Sequence[str]],
) -> tuple[set[View], float, int | None]:
    views: set[View] = set()
    stats: dict[str, float | int | None] = {"kraft": 0.0, "min": None}

    def kraft(node: GateCore) -> None:
        total = 0.0
        for slot in range(node.next_free_slot, horizon):
            for event in node.alphabet():
                cost = node.cost_milli(event, slot)
                total += 2.0 ** (-cost / MILLI)
                if stats["min"] is None or cost < stats["min"]:
                    stats["min"] = cost
        stats["kraft"] = max(stats["kraft"], total)

    def explore(node: GateCore, docs: tuple[Sequence[str], ...]) -> None:
        views.add(tuple(node.view))
        kraft(node)
        for i, doc in enumerate(docs):
            child = node.clone()
            before = child.alphabet()
            child.on_private_response(doc)
            if child.alphabet() != before:
                explore(child, docs[:i] + docs[i + 1:])
        alphabet = node.alphabet()
        for slot in range(node.next_free_slot, horizon):
            for event in alphabet:
                child = node.clone()
                try:
                    emissions = child.offer(event, slot)
                except Denied:
                    continue
                if emissions and emissions[-1].slot >= horizon:
                    continue
                for em in emissions:
                    seen = tuple(e for e in child.view if e.slot <= em.slot)
                    child.on_response(em.url, world(seen, em.url))
                explore(child, docs)

    explore(core, tuple(private_docs))
    return views, float(stats["kraft"]), stats["min"]  # type: ignore[return-value]


def enumerate_views(
    core: GateCore,
    world: World,
    horizon: int,
    private_docs: Sequence[Sequence[str]] = (),
) -> set[View]:
    return _explore_all(core, world, horizon, private_docs)[0]


def check(
    core: GateCore,
    world: World,
    horizon: int,
    private_docs: Sequence[Sequence[str]] = (),
) -> Result:
    budget = core.ledger.budget_milli
    views, max_kraft, min_cost = _explore_all(core, world, horizon, private_docs)
    return Result(views=len(views), budget_milli=budget,
                  count_ok=within_bound(len(views), budget),
                  max_kraft=max_kraft, min_cost_milli=min_cost)
