"""Unit and property tests for codes, canonicalisation, URL set and ledger."""

from __future__ import annotations

import json

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from bitgate.gate.canonical import NotCanonical, canonical
from bitgate.gate.codes import MILLI, ceil_log2_milli, event_cost_milli, gamma_bits
from bitgate.gate.core import Denied, Exhausted, GateCore
from bitgate.gate.ledger import Ledger, LedgerError
from bitgate.gate.urlset import EXPAND, FETCH, Event, UrlSet


# ---- codes ---------------------------------------------------------------

@given(st.integers(min_value=1, max_value=10**6))
def test_ceil_log2_is_exact_ceiling(n):
    m = ceil_log2_milli(n)
    assert (1 << m) >= n**MILLI                      # 2^(m/1000) >= n
    assert m == 0 or (1 << (m - 1)) < n**MILLI       # and m is the smallest


@given(st.integers(min_value=1, max_value=5000))
def test_uniform_code_satisfies_kraft(n):
    # n codewords of length ceil_log2_milli(n): n * 2^(-m/1000) <= 1
    assert n**MILLI <= 1 << ceil_log2_milli(n)


def test_gamma_lengths_and_kraft():
    assert [gamma_bits(g) for g in range(8)] == [1, 3, 3, 5, 5, 5, 5, 7]
    # Kraft sum over gaps 0..2^k-2 is exactly 1 - 2^-k
    k = 12
    total = sum(2 ** (30 - gamma_bits(g)) for g in range(2**k - 1))
    assert total == 2**30 - 2 ** (30 - k)


@given(st.integers(1, 10**5), st.integers(0, 10**6))
def test_every_event_costs_at_least_one_bit(alphabet, gap):
    assert event_cost_milli(alphabet, gap) >= MILLI


# ---- canonicalisation ------------------------------------------------------

@pytest.mark.parametrize("variant", [
    "https://Example.TEST/a/b",
    "HTTPS://example.test:443/a/b",
    "https://example.test./a/b",
    "https://example.test/a/./b",
    "https://example.test/a/x/../b",
    "https://example.test/%61/b",
    "https://example.test/a/b#fragment",
    "https://example.test/a/b?",
])
def test_spelling_variants_collapse(variant):
    assert canonical(variant) == "https://example.test/a/b"


@pytest.mark.parametrize("bad", [
    "ftp://example.test/", "https://user:pw@example.test/", "https://example.test:8443/",
    "https://10.0.0.1/", "https://[::1]/", "https://example.test/a b", "https://example.test/%zz",
    "https://exa\\mple.test/", "//example.test/", "https:///nohost", "https://example.test/\n",
])
def test_non_canonical_urls_are_refused(bad):
    with pytest.raises(NotCanonical):
        canonical(bad)


def test_encoded_slash_and_case_are_distinct_paths():
    assert canonical("https://e.test/a%2fb") == "https://e.test/a%2Fb"
    assert canonical("https://e.test/A") != canonical("https://e.test/a")


@given(st.text(max_size=60))
def test_canonical_is_idempotent(text):
    try:
        once = canonical("https://e.test/" + text)
    except NotCanonical:
        return
    assert canonical(once) == once


# ---- URL set and core ------------------------------------------------------

def core(seeds, bits=100.0, cap=32):
    return GateCore(UrlSet(seeds, expand_cap=cap), Ledger(int(bits * MILLI), "p"))


def test_only_gate_fetched_responses_admit_links():
    c = core(["https://a.test/"])
    with pytest.raises(ValueError):
        c.on_response("https://a.test/", ["https://a.test/x"])   # not fetched yet
    assert c.offer(Event(FETCH, "https://a.test/"), 0)[0].url == "https://a.test/"
    c.on_response("https://a.test/", ["https://a.test/x", "https://A.test/x", "ftp://no/"])
    assert c.alphabet() == (Event(FETCH, "https://a.test/x"),)


def test_sandbox_cannot_name_an_unknown_url():
    c = core(["https://a.test/"])
    with pytest.raises(Denied):
        c.offer(Event(FETCH, "https://evil.test/?secret=1"), 0)
    assert c.ledger.spent_milli == 0 and c.view == []


def test_private_links_are_never_admitted():
    c = core(["https://a.test/"])
    c.on_private_response(["https://evil.test/x"])
    assert c.alphabet() == (Event(FETCH, "https://a.test/"),)


def test_refetch_is_not_an_event():
    c = core(["https://a.test/", "https://a.test/2"])
    c.offer(Event(FETCH, "https://a.test/"), 0)
    with pytest.raises(Denied):
        c.offer(Event(FETCH, "https://a.test/"), 1)


def test_expand_is_one_charged_event_and_a_determined_burst():
    c = core(["https://a.test/"])
    c.offer(Event(FETCH, "https://a.test/"), 0)
    c.on_response("https://a.test/", [f"https://a.test/{i}" for i in range(4)])
    spent = c.ledger.spent_milli
    alphabet = c.alphabet()
    assert Event(EXPAND, "https://a.test/") in alphabet and len(alphabet) == 5
    burst = c.offer(Event(EXPAND, "https://a.test/"), 3)
    assert [(e.slot, e.url) for e in burst] == [(3 + i, f"https://a.test/{i}") for i in range(4)]
    assert c.ledger.spent_milli - spent == event_cost_milli(5, 2)   # gap = 3 - 1
    assert c.next_free_slot == 7 and c.alphabet() == ()


def test_expand_respects_fanout_cap():
    c = core(["https://a.test/"], cap=3)
    c.offer(Event(FETCH, "https://a.test/"), 0)
    c.on_response("https://a.test/", [f"https://a.test/{i}" for i in range(4)])
    assert all(e.kind == FETCH for e in c.alphabet())


def test_exhaustion_emits_nothing():
    c = core(["https://a.test/1", "https://a.test/2"], bits=1.5)
    with pytest.raises(Exhausted):
        c.offer(Event(FETCH, "https://a.test/1"), 0)     # costs 1 + 1 = 2 bits
    assert c.view == [] and c.ledger.spent_milli == 0


@settings(max_examples=200, deadline=None)
@given(st.lists(st.tuples(st.integers(0, 3), st.integers(0, 50)), max_size=12),
       st.integers(0, 40))
def test_spend_never_exceeds_budget_and_alphabet_follows_the_view(moves, bits):
    """Random walks: the budget holds, and replaying only what the observer saw
    (emissions and its own responses) reproduces the same alphabet (A3)."""
    seeds = [f"https://a.test/s{i}" for i in range(3)]
    links = lambda url: [f"{url}/{j}" for j in range(3)] if url.count("/") < 5 else []
    c = core(seeds, bits=bits)
    slot = 0
    for gap, pick in moves:
        alphabet = c.alphabet()
        if not alphabet:
            break
        try:
            ems = c.offer(alphabet[pick % len(alphabet)], slot + gap)
        except Denied:
            continue
        for em in ems:
            c.on_response(em.url, links(em.url))
        slot = c.next_free_slot
    assert 0 <= c.ledger.spent_milli <= c.ledger.budget_milli
    replay = UrlSet(seeds)
    for em in c.view:
        replay._fetched.add(em.url)
    for em in c.view:
        replay.admit_from_response(em.url, links(em.url))
    assert {e for e in replay.alphabet() if e.kind == FETCH} == \
           {e for e in c.alphabet() if e.kind == FETCH}


# ---- ledger ----------------------------------------------------------------

def test_ledger_persists_and_reloads(tmp_path):
    path = tmp_path / "ledger.jsonl"
    a = Ledger(10_000, "day1", path)
    a.debit(3000, {"kind": "fetch"})
    a.debit(2500, {"kind": "fetch"})
    b = Ledger(10_000, "day1", path)
    assert b.spent_milli == 5500 and b.remaining_milli == 4500
    assert Ledger(10_000, "day2", path).spent_milli == 0     # new period, same chain


def test_ledger_refuses_overdraft(tmp_path):
    led = Ledger(1000, "d", tmp_path / "l.jsonl")
    with pytest.raises(LedgerError):
        led.debit(1001, {})
    assert led.spent_milli == 0 and not (tmp_path / "l.jsonl").exists()


def test_tampered_ledger_fails_closed(tmp_path):
    path = tmp_path / "ledger.jsonl"
    led = Ledger(10_000, "d", path)
    led.debit(3000, {"kind": "fetch"})
    led.debit(3000, {"kind": "fetch"})
    lines = path.read_text().splitlines()
    rec = json.loads(lines[0])
    rec["body"]["cost_milli"] = 1
    path.write_text(json.dumps(rec) + "\n" + lines[1] + "\n")
    with pytest.raises(LedgerError):
        Ledger(10_000, "d", path)
    path.write_text(lines[1] + "\n")                       # dropped first record
    with pytest.raises(LedgerError):
        Ledger(10_000, "d", path)
    path.write_text("not json\n")
    with pytest.raises(LedgerError):
        Ledger(10_000, "d", path)
