"""The admissible alphabet.

The alphabet is the set of events the sandbox may choose at a slot. It must be
a deterministic function of what the outside observer has already seen plus
public parameters (assumption A3 of the guarantee, see the README), otherwise a "choice among
one" could carry hidden information. So URLs enter the known set from exactly
two places: seeds supplied by the user, and links in responses that the gate
itself fetched from non-tenant hosts. Nothing the sandbox says, and nothing
read from tenant-private services, can add a URL.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import NamedTuple

from .canonical import NotCanonical, canonical

FETCH = "fetch"
EXPAND = "expand"


class Event(NamedTuple):
    """fetch(url): emit one request. expand(page): emit all its unfetched links."""

    kind: str
    target: str


class UrlSet:
    def __init__(
        self,
        seeds: Iterable[str] = (),
        *,
        expand_cap: int = 32,
        allow_ports: frozenset[int] = frozenset(),
    ) -> None:
        self.expand_cap = expand_cap
        self.allow_ports = allow_ports
        self._known: dict[str, None] = {}
        self._fetched: set[str] = set()
        self._pages: dict[str, tuple[str, ...]] = {}
        self._expanded: set[str] = set()
        for seed in seeds:
            self.admit_seed(seed)

    def canon(self, url: str) -> str:
        return canonical(url, allow_ports=self.allow_ports)

    def admit_seed(self, url: str) -> str:
        """Admit a URL the user supplied. Seeds are public parameters."""
        c = self.canon(url)
        self._known.setdefault(c)
        return c

    def admit_from_response(self, page_url: str, links: Iterable[str]) -> None:
        """Admit links found in a response the gate fetched from a non-tenant host."""
        page = self.canon(page_url)
        if page not in self._fetched:
            raise ValueError("response for a URL the gate did not fetch")
        if page in self._pages:
            return
        clean: dict[str, None] = {}
        for link in links:
            try:
                clean.setdefault(self.canon(link))
            except NotCanonical:
                continue
        self._pages[page] = tuple(clean)
        for c in clean:
            self._known.setdefault(c)

    def is_known(self, canonical_url: str) -> bool:
        return canonical_url in self._known

    def is_fetched(self, canonical_url: str) -> bool:
        return canonical_url in self._fetched

    def pending(self, page: str) -> tuple[str, ...]:
        return tuple(u for u in self._pages.get(page, ()) if u not in self._fetched)

    def alphabet(self) -> tuple[Event, ...]:
        """All events choosable now, in a fixed order."""
        events = [Event(FETCH, u) for u in self._known if u not in self._fetched]
        events += [
            Event(EXPAND, p)
            for p in self._pages
            if p not in self._expanded and 2 <= len(self.pending(p)) <= self.expand_cap
        ]
        return tuple(sorted(events))

    def apply(self, event: Event) -> tuple[str, ...]:
        """Commit an event and return the URLs to emit, in canonical order."""
        if event not in self.alphabet():
            raise KeyError("event is not admissible")
        if event.kind == FETCH:
            self._fetched.add(event.target)
            return (event.target,)
        urls = self.pending(event.target)
        self._fetched.update(urls)
        self._expanded.add(event.target)
        return urls

    def copy(self) -> "UrlSet":
        other = UrlSet(expand_cap=self.expand_cap, allow_ports=self.allow_ports)
        other._known = dict(self._known)
        other._fetched = set(self._fetched)
        other._pages = dict(self._pages)
        other._expanded = set(self._expanded)
        return other
