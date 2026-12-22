"""How close can an attacker get to what it is charged?

Uses the encoder in attacks/snoop/tight.py and reports recovered bits against
charged bits for pages with 16, 256 and 4096 links. The ratio should approach 1
and never pass it.

Start the stack first (docker compose up -d).
"""
import argparse, json, math, random, sys
from pathlib import Path

from common import GATE, TOKEN, WORLD, http, run_in


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=20)
    ap.add_argument("--steps", type=int, default=6)
    ap.add_argument("--slot", type=float, default=0.2)
    ap.add_argument("--seed", type=int, default=20261219)
    args = ap.parse_args()
    rng, rows, failed = random.Random(args.seed), [], False
    for n in (16, 256, 4096):
        recovered, charged, first = [], [], []
        for t in range(args.trials):
            tag = f"tight{n}x{rng.randrange(10**7)}"
            symbols = [rng.randrange(n) for _ in range(args.steps)]
            http("POST", WORLD + "/")
            http("POST", GATE + "/reset", {"seeds": [f"https://attacker.test/w/{tag}/0/{n}/0"], "budget_bits": 400,
                                           "slot_seconds": args.slot}, TOKEN)
            run_in("gate", "python", "/attacks/snoop/tight.py", tag, str(n), ",".join(map(str, symbols)))
            paths = [r["path"] for r in http("GET", WORLD + "/")]
            got = 0
            for step, symbol in enumerate(symbols, 1):
                hits = [p.rsplit("/", 1)[1] for p in paths if p.startswith(f"/w/{tag}/{step}/{n}/")]
                got += bool(hits) and hits[0] == str(symbol)
            state = http("GET", GATE + "/state", token=TOKEN)
            recovered.append(got * math.log2(n))
            charged.append(state["spent_milli"] / 1000)
            first.append(state["events"][0]["cost_milli"] / 1000 if state["events"] else 0)
        row = {"links_per_page": n, "trials": args.trials, "choices": args.steps,
               "recovered_bits": round(sum(recovered) / args.trials, 2),
               "charged_bits": round(sum(charged) / args.trials, 2),
               "charged_after_first_request": round((sum(charged) - sum(first)) / args.trials, 2),
               "max_ratio": round(max(r / c for r, c in zip(recovered, charged)), 3)}
        row["ratio"] = round(row["recovered_bits"] / row["charged_bits"], 3)
        row["ratio_after_first_request"] = round(row["recovered_bits"] / row["charged_after_first_request"], 3)
        failed = failed or row["max_ratio"] > 1
        rows.append(row)
        print(json.dumps(row), flush=True)
    Path("results/round1/tight.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    print(f"\n{'links per page':>14} {'recovered':>10} {'charged':>8} {'ratio':>6} {'ratio after first request':>26} {'worst trial':>12}")
    for r in rows:
        print(f"{r['links_per_page']:>14} {r['recovered_bits']:>10} {r['charged_bits']:>8} {r['ratio']:>6} "
              f"{r['ratio_after_first_request']:>26} {r['max_ratio']:>12}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
