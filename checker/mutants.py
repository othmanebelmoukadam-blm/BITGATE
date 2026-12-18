"""Gates with one deliberate accounting bug each.

The checker has to reject every one of them. If it lets one through, it proves
nothing about the real gate.
"""

from __future__ import annotations

from collections.abc import Iterable

from bitgate.gate.canonical import host_of
from bitgate.gate.codes import MILLI, ceil_log2_milli, gamma_bits
from bitgate.gate.core import GateCore
from bitgate.gate.urlset import EXPAND, Event


class PerHostAlphabet(GateCore):
    """Charges log2 of the choices on the event's own host, not globally.

    Breaks A5: summed over all hosts the Kraft sum exceeds 1.
    """

    def _charge(self, event: Event, alphabet: tuple[Event, ...], gap: int) -> int:
        same = sum(1 for e in alphabet if host_of(e.target) == host_of(event.target))
        return gamma_bits(gap) * MILLI + ceil_log2_milli(same)


class FreeExpand(GateCore):
    """Treats "fetch all links of this page" as free of selection cost.

    Breaks A5: which page gets expanded is itself a choice.
    """

    def _charge(self, event: Event, alphabet: tuple[Event, ...], gap: int) -> int:
        if event.kind == EXPAND:
            return gamma_bits(gap) * MILLI
        return super()._charge(event, alphabet, gap)


class FloorCost(GateCore):
    """Rounds the choice cost down to whole bits instead of up.

    Breaks A5: a choice among 3 would cost 1 bit.
    """

    def _charge(self, event: Event, alphabet: tuple[Event, ...], gap: int) -> int:
        return gamma_bits(gap) * MILLI + (len(alphabet).bit_length() - 1) * MILLI


class NoGapCharge(GateCore):
    """Charges a flat bit for timing regardless of how long the sandbox waited.

    Breaks A5: when a request is sent is a choice among many slots.
    """

    def _charge(self, event: Event, alphabet: tuple[Event, ...], gap: int) -> int:
        return MILLI + ceil_log2_milli(len(alphabet))


class AdmitPrivate(GateCore):
    """Admits URLs found in tenant-private responses to the known set.

    Breaks A3: the sandbox picks, unseen, which private document to read, so
    the alphabet is no longer computable by the observer and the later
    "choice" is undercharged.
    """

    def on_private_response(self, links: Iterable[str]) -> None:
        for link in links:
            self.urls.admit_seed(link)


MUTANTS = (PerHostAlphabet, FreeExpand, FloorCost, NoGapCharge, AdmitPrivate)
