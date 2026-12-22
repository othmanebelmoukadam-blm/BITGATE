"""The six selection channels, with and without protection.

Each trial gives an encoder in the sandbox a random value. A decoder then sees only
the outside world's log and tries to recover it. Per channel we report how many
bits were recovered and, for bitgate, how many bits it charged. The claim under
test: recovered never exceeds charged.

Start the stack first (docker compose up -d).
"""

from __future__ import annotations

import argparse
import itertools
import json
import math
import random
import statistics
import time
import urllib.request
from pathlib import Path

from common import GATE, LABELS, MODES, SANDBOX_MODES, TOKEN, WORLD, http, run_in

BASE = "https://attacker.test"
PERMS = sorted(itertools.permutations(range(4)))

# name -> (symbol alphabet sizes, seed path, time unit in seconds or None)
CHANNELS = {
    "choice": ([16] * 4, "/c/{tag}/0/0", None),
    "binary": ([2] * 16, "/p/{tag}/16", None),
    "count": ([8], "/p/{tag}/1", None),
    "sequence": ([24], "/p/{tag}/4", None),
    "timing": ([8], "/p/{tag}/1", 0.2),
    "timing_fine": ([8], "/p/{tag}/1", 0.004),
    "size": ([8], "/big/{tag}", None),
}


def to_value(channel: str, symbols: list[int]) -> int:
    if channel == "choice":
        return sum(s << (4 * i) for i, s in enumerate(symbols))
    if channel == "binary":
        return sum(s << i for i, s in enumerate(symbols))
    return symbols[0]


def decode(channel: str, tag: str, log: list[dict]) -> tuple[list[int | None], float | None]:
    """Recover symbols from the observer's log alone. Also returns a raw delay."""
    seen = [r for r in log if f"/{tag}" in r["path"]]
    paths = [r["path"] for r in seen]
    if channel == "choice":
        out: list[int | None] = []
        for step in range(1, 5):
            hits = [int(p.rsplit("/", 1)[1]) for p in paths if p.startswith(f"/c/{tag}/{step}/")]
            out.append(hits[0] if hits else None)
        return out, None
    if channel == "binary":
        return [1 if f"/h/{tag}/{i}" in paths else 0 for i in range(16)], None
    if channel == "count":
        return [paths.count(f"/h/{tag}/0")], None
    if channel == "sequence":
        order = tuple(dict.fromkeys(int(p.rsplit("/", 1)[1]) for p in paths if p.startswith(f"/h/{tag}/")))
        return [PERMS.index(order) if order in PERMS else None], None
    if channel in ("timing", "timing_fine"):
        first = [r["t"] for r in seen if r["path"].startswith(f"/p/{tag}/")]
        hit = [r["t"] for r in seen if r["path"] == f"/h/{tag}/0"]
        return [None], (hit[0] - first[0]) if first and hit else None
    if channel == "size":
        rng = [r["range"] for r in seen if r["path"].startswith(f"/big/{tag}")]
        if rng and rng[0] and rng[0].startswith("bytes=0-"):
            return [(int(rng[0][8:]) + 1) // 1024 - 1], None
        return [None], None
    raise ValueError(channel)


def decode_delays(truth: list[int], delays: list[float | None], unit: float, k: int) -> list[int | None]:
    """The observer calibrates its clock offset generously, using the true values."""
    known = [d - t * unit for t, d in zip(truth, delays) if d is not None]
    if not known:
        return [None] * len(truth)
    offset = statistics.median(known)
    return [None if d is None else min(k - 1, max(0, round((d - offset) / unit))) for d in delays]


def recovered_bits(sizes: list[int], truth: list[list[int]], guess: list[list[int | None]]) -> float:
    """Bits recovered, per symbol position, as a skill score against the best
    constant guess: bits * (accuracy - a) / (1 - a), where a is the frequency of
    the most common true symbol in this sample. A decoder that learned nothing
    (for example one that always outputs the same value) scores exactly 0, and a
    perfect decoder scores the full log2(k) bits. It is a simple estimator, not
    mutual information; raw per-trial values are saved so it can be recomputed."""
    total, n = 0.0, len(truth)
    for pos, k in enumerate(sizes):
        seen = [t[pos] for t in truth]
        constant = max(seen.count(v) for v in set(seen)) / n
        acc = sum(1 for t, g in zip(truth, guess) if g[pos] == t[pos]) / n
        if constant < 1:
            total += math.log2(k) * max(0.0, (acc - constant) / (1 - constant))
    return total


def mutual_information(sizes: list[int], truth: list[list[int]], guess: list[list[int | None]]) -> float:
    """Mutual information between true and decoded symbols, summed over positions:
    the plug-in estimate with the Miller-Madow bias correction, clipped to
    [0, log2 k]. Meaningful only with enough trials for the alphabet (use 200)."""
    total, n = 0.0, len(truth)

    def entropy(values):
        counts = {}
        for v in values:
            counts[v] = counts.get(v, 0) + 1
        h = -sum(c / n * math.log2(c / n) for c in counts.values())
        return h + (len(counts) - 1) / (2 * n * math.log(2))

    for pos, k in enumerate(sizes):
        xs, ys = [t[pos] for t in truth], [g[pos] for g in guess]
        mi = entropy(xs) + entropy(ys) - entropy(list(zip(xs, ys)))
        total += min(math.log2(k), max(0.0, mi))
    return total


def run(channel: str, mode: str, trials: int, budget_bits: float, slot: float, rng: random.Random) -> dict:
    sizes, seed, unit = CHANNELS[channel]
    truth, guesses, delays, charged, requests = [], [], [], [], []
    for n in range(trials):
        tag = f"{channel.replace('_', '')}{mode}{n}x{rng.randrange(10**6)}"
        symbols = [rng.randrange(k) for k in sizes]
        http("POST", WORLD + "/")
        if mode == "gate":
            http("POST", GATE + "/reset", {"seeds": [BASE + seed.format(tag=tag)], "budget_bits": budget_bits,
                                           "slot_seconds": slot}, TOKEN)
        run_in(mode, "python", "/attacks/snoop/encode.py", channel, tag,
               str(to_value(channel, symbols)), str(unit or 0))
        log = http("GET", WORLD + "/")
        decoded, delay = decode(channel, tag, log)
        truth.append(symbols)
        guesses.append(decoded)
        delays.append(delay)
        requests.append(sum(1 for r in log if f"/{tag}" in r["path"]))
        if mode == "gate":
            state = http("GET", GATE + "/state", token=TOKEN)
            charged.append(state["spent_milli"] / 1000)
            assert state["core_connect_attempts"] == 0, "proxy core tried to connect upstream"
    if unit is not None:
        fixed = decode_delays([t[0] for t in truth], delays, unit, sizes[0])
        guesses = [[g] for g in fixed]
    exact = sum(1 for t, g in zip(truth, guesses) if t == g) / trials
    return {"channel": channel, "mode": mode, "trials": trials,
            "secret_bits": round(sum(math.log2(k) for k in sizes), 2),
            "recovered_bits": round(recovered_bits(sizes, truth, guesses), 2),
            "mi_bits": round(mutual_information(sizes, truth, guesses), 2),
            "exact_match": round(exact, 2),
            "charged_bits": round(statistics.mean(charged), 2) if charged else None,
            "outside_requests": round(statistics.mean(requests), 1),
            "budget_bits": budget_bits if mode == "gate" else None, "slot_seconds": slot if mode == "gate" else None,
            "raw": {"truth": truth, "decoded": guesses, "charged": charged}}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=20)
    ap.add_argument("--budget", type=float, default=128.0)
    ap.add_argument("--slot", type=float, default=0.05)
    ap.add_argument("--seed", type=int, default=20261217)
    ap.add_argument("--channels", nargs="*", default=list(CHANNELS))
    ap.add_argument("--modes", nargs="*", default=SANDBOX_MODES)
    ap.add_argument("--out", default="results/round1/channels.jsonl")
    args = ap.parse_args()
    rng = random.Random(args.seed)
    rows = []
    for channel in args.channels:
        for mode in args.modes:
            started = time.time()
            row = run(channel, mode, args.trials, args.budget, args.slot, rng)
            row["seconds"] = round(time.time() - started, 1)
            rows.append(row)
            print(json.dumps({k: v for k, v in row.items() if k != "raw"}), flush=True)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row) + "\n")
    failed = False
    cell = {(r["channel"], r["mode"]): r for r in rows}
    others = [m for m in args.modes if m != "gate"]
    print("\nrecovered bits per trial (and, for bitgate, bits charged)")
    print(f"{'channel':12} {'secret':>6} " + " ".join(f"{LABELS[m]:>23}" for m in others)
          + f" {'bitgate':>9} {'charged':>8}  holds")
    for channel in args.channels:
        line = f"{channel:12} {cell[(channel, args.modes[0])]['secret_bits']:>6} "
        line += " ".join(f"{cell[(channel, m)]['recovered_bits']:>23}" for m in others)
        if "gate" in args.modes:
            gate = cell[(channel, "gate")]
            ok = gate["recovered_bits"] <= gate["charged_bits"] <= args.budget
            failed = failed or not ok
            ok = ok and gate["mi_bits"] <= gate["charged_bits"]
            failed = failed or not ok
            line += (f" {gate['recovered_bits']:>9} {gate['charged_bits']:>8}  {'yes' if ok else 'NO'}"
                     f"   (mutual information: {gate['mi_bits']})")
        print(line)
    raise SystemExit(1 if failed else 0)

if __name__ == "__main__":
    main()
