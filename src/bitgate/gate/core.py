"""The gate's decision core: a pure state machine.

The proxy addon wraps this class; the bound checker enumerates over this same
class. Nothing here does I/O except the ledger's durable debit.

Slots are indices on the gate's own clock grid. At most one request is emitted
per slot. An event offered at `slot` after the previous emission finished at
`next_free_slot` has gap = slot - next_free_slot, and is charged a codeword for
(gap, choice among the current alphabet). An expand is one codeword followed by
a burst whose content and timing are then fully determined.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from .codes import event_cost_milli
from .ledger import Ledger
from .urlset import Event, UrlSet


@dataclass(frozen=True)
class Emission:
    """One request the outside world sees: which URL, in which slot."""

    slot: int
    url: str


class Denied(Exception):
    """The event is refused. Nothing is emitted and nothing is charged."""


class Exhausted(Denied):
    """The event is admissible but the budget cannot pay for it."""


class GateCore:
    def __init__(self, urls: UrlSet, ledger: Ledger) -> None:
        self.urls = urls
        self.ledger = ledger
        self.next_free_slot = 0
        self.view: list[Emission] = []

    def alphabet(self) -> tuple[Event, ...]:
        return self.urls.alphabet()

    def _charge(self, event: Event, alphabet: tuple[Event, ...], gap: int) -> int:
        return event_cost_milli(len(alphabet), gap)

    def cost_milli(self, event: Event, slot: int) -> int:
        alphabet = self.alphabet()
        if event not in alphabet:
            raise Denied("not in the admissible set")
        if slot < self.next_free_slot:
            raise Denied("slot is not free")
        return self._charge(event, alphabet, slot - self.next_free_slot)

    def offer(self, event: Event, slot: int) -> tuple[Emission, ...]:
        """Charge and commit an event; return the requests to release."""
        cost = self.cost_milli(event, slot)
        if not self.ledger.can_afford(cost):
            raise Exhausted(f"needs {cost} millibits, {self.ledger.remaining_milli} left")
        self.ledger.debit(
            cost,
            {"kind": event.kind, "target": event.target, "slot": slot,
             "alphabet": len(self.alphabet())},
        )
        urls = self.urls.apply(event)
        emissions = tuple(Emission(slot + i, u) for i, u in enumerate(urls))
        self.next_free_slot = slot + len(urls)
        self.view.extend(emissions)
        return emissions

    def on_response(self, url: str, links: Iterable[str]) -> None:
        """Links in a response the gate fetched from a non-tenant host."""
        self.urls.admit_from_response(url, links)

    def on_private_response(self, links: Iterable[str]) -> None:
        """Links seen in tenant-private traffic are never admitted (A3)."""
        return None

    def clone(self) -> "GateCore":
        other = self.__class__.__new__(self.__class__)
        other.urls = self.urls.copy()
        other.ledger = self.ledger.copy_in_memory()
        other.next_free_slot = self.next_free_slot
        other.view = list(self.view)
        return other
