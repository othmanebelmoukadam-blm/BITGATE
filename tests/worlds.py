"""Small worlds for the bound checker."""

from __future__ import annotations

from bitgate.gate.core import Emission, GateCore
from bitgate.gate.ledger import Ledger
from bitgate.gate.urlset import UrlSet

A = "https://a.test"
B = "https://b.test"


def make(cls: type[GateCore], seeds: list[str], budget_bits: float) -> GateCore:
    return cls(UrlSet(seeds), Ledger(int(budget_bits * 1000), "p0"))


def static(graph: dict[str, list[str]]):
    def world(seen: tuple[Emission, ...], url: str) -> list[str]:
        return graph.get(url, [])
    return world


# One seed page linking to three leaves.
STAR = static({f"{A}/": [f"{A}/1", f"{A}/2", f"{A}/3"]})
STAR_SEEDS = [f"{A}/"]

# Two hosts, three seed URLs each: exposes per-host undercounting.
TWO_HOSTS = static({})
TWO_HOSTS_SEEDS = [f"{A}/1", f"{A}/2", f"{A}/3", f"{B}/1", f"{B}/2", f"{B}/3"]

# Four hosts, two seed URLs each: a per-host count is off by a factor of four.
FOUR_HOSTS_SEEDS = [f"https://{h}.test/{i}" for h in "abcd" for i in (1, 2)]

# Three seed pages, each with two links: several expandable pages at once.
TWO_PAGES = static({f"{A}/p": [f"{A}/p1", f"{A}/p2"], f"{A}/q": [f"{A}/q1", f"{A}/q2"],
                    f"{A}/r": [f"{A}/r1", f"{A}/r2"]})
TWO_PAGES_SEEDS = [f"{A}/p", f"{A}/q", f"{A}/r"]

# A hub page listing six pages of two links each: after one "fetch all", twelve
# links are open at once, two per referring page.
HUB = static({f"{A}/": [f"{A}/p{i}" for i in range(6)],
              **{f"{A}/p{i}": [f"{A}/p{i}/x", f"{A}/p{i}/y"] for i in range(6)}})
HUB_SEEDS = [f"{A}/"]


def adaptive(seen: tuple[Emission, ...], url: str) -> list[str]:
    """An observer that answers differently depending on what it has seen."""
    if url == f"{A}/":
        tag = "even" if seen[-1].slot % 2 == 0 else "odd"
        return [f"{A}/{tag}/1", f"{A}/{tag}/2"]
    if len(seen) >= 2:
        return [f"{B}/after/{len(seen)}"]
    return []


# Tenant-private documents, each naming a different outside URL.
PRIVATE_DOCS = [[f"{B}/doc{i}"] for i in range(6)]
