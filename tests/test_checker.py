"""The real gate stays within the bound; every mutant is caught."""

from __future__ import annotations

import pytest

from bitgate.gate.core import GateCore
from checker.enumerate import check, within_bound
from checker.mutants import (AdmitPrivate, FloorCost, FreeExpand, NoGapCharge,
                             PerHostAlphabet, PerPageCount)
from tests import worlds as w

# (name, seeds, world, private docs, budget in bits, horizon in slots)
SCENARIOS = [
    ("star", w.STAR_SEEDS, w.STAR, (), 7, 6),
    ("two_hosts", w.TWO_HOSTS_SEEDS, w.TWO_HOSTS, (), 7, 4),
    ("two_pages", w.TWO_PAGES_SEEDS, w.TWO_PAGES, (), 8, 6),
    ("adaptive", w.STAR_SEEDS, w.adaptive, (), 8, 7),
    ("private", w.STAR_SEEDS, w.STAR, w.PRIVATE_DOCS, 5, 4),
]


def test_within_bound_is_exact():
    assert within_bound(1, 0)          # 2^1 - 1 = 1
    assert not within_bound(2, 0)
    assert within_bound(15, 3000)      # 2^4 - 1 = 15
    assert not within_bound(16, 3000)
    assert within_bound(2, 585)        # 2^1.585 - 1 = 2.0000..., just above 2
    assert not within_bound(2, 584)    # 2^1.584 - 1 < 2


@pytest.mark.parametrize("name,seeds,world,docs,bits,horizon", SCENARIOS,
                         ids=[s[0] for s in SCENARIOS])
def test_real_gate_within_bound(name, seeds, world, docs, bits, horizon):
    result = check(w.make(GateCore, seeds, bits), world, horizon, docs)
    assert result.views > 1, "scenario is vacuous"
    assert result.ok, str(result)


@pytest.mark.parametrize("bits", [0, 0.5, 1, 2, 3.3, 4, 5, 6, 7])
def test_real_gate_across_budgets(bits):
    result = check(w.make(GateCore, w.TWO_HOSTS_SEEDS, bits), w.TWO_HOSTS, 5)
    assert result.ok, str(result)


# Each mutant with a scenario that must expose it, and which check must fire.
# "count": the observer can distinguish more outcomes than the bound allows.
# "kraft": the charge is too low at some reachable state.
MUTANT_CASES = [
    (PerHostAlphabet, w.FOUR_HOSTS_SEEDS, w.TWO_HOSTS, (), 2, 1, {"count", "kraft"}),
    (FreeExpand, w.TWO_PAGES_SEEDS, w.TWO_PAGES, (), 8, 6, {"kraft"}),
    (FloorCost, w.TWO_HOSTS_SEEDS[:3], w.TWO_HOSTS, (), 2, 3, {"kraft"}),
    (NoGapCharge, w.STAR_SEEDS, w.STAR, (), 1, 6, {"count", "kraft"}),
    (AdmitPrivate, w.STAR_SEEDS, w.STAR, w.PRIVATE_DOCS, 2, 1, {"count"}),
    # The per-page link count of Borders and Prakash (2009): sound on one page, short once
    # twelve links from six pages are open at once.
    (PerPageCount, w.HUB_SEEDS, w.HUB, (), 8, 10, {"kraft"}),
]


@pytest.mark.parametrize("mutant,seeds,world,docs,bits,horizon,expected", MUTANT_CASES,
                         ids=[m[0].__name__ for m in MUTANT_CASES])
def test_mutant_is_caught(mutant, seeds, world, docs, bits, horizon, expected):
    broken = check(w.make(mutant, seeds, bits), world, horizon, docs)
    fired = {name for name, ok in (("count", broken.count_ok), ("kraft", broken.kraft_ok))
             if not ok}
    assert fired == expected, f"{mutant.__name__}: fired {fired}, expected {expected}: {broken}"
    sound = check(w.make(GateCore, seeds, bits), world, horizon, docs)
    assert sound.ok, f"real gate fails the same scenario: {sound}"
