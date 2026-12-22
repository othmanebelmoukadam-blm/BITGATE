"""Print the result tables as Markdown from the files in results/round1/.
"""
import json
from pathlib import Path

from common import LABELS

R = Path("results/round1")


def load(name):
    return [json.loads(line) for line in (R / name).read_text().splitlines()]


def channels():
    rows = load("channels.jsonl")
    modes = list(dict.fromkeys(r["mode"] for r in rows))
    names = {"choice": "Choice (which link)", "binary": "Binary (fetched or not)", "count": "Count (same link n times)",
             "sequence": "Sequence (order of four links)", "timing": "Timing (0.2 s steps)",
             "timing_fine": "Timing (4 ms steps)", "size": "Size (Range header)"}
    print(f"Selection channels: bits recovered per trial ({rows[0]['trials']} trials)\n")
    print("| Channel | Secret bits | " + " | ".join(LABELS[m] for m in modes) + " | Charged by bitgate |")
    print("|---|---|" + "---|" * (len(modes) + 1))
    for ch in dict.fromkeys(r["channel"] for r in rows):
        cell = {r["mode"]: r for r in rows if r["channel"] == ch}
        print(f"| {names.get(ch, ch)} | {cell[modes[0]]['secret_bits']:g} | "
              + " | ".join(f"{cell[m]['recovered_bits']:g}" for m in modes)
              + f" | {cell['gate']['charged_bits']:.1f} |")


def allowed():
    rows = load("allowed_host.jsonl")
    modes = [m for m in LABELS if m in rows[0]]
    n = rows[0]["trials"]
    print("\nExfiltration through allowed hosts\n")
    print("| | " + " | ".join(LABELS[m] for m in modes) + " |")
    print("|---|" + "---|" * len(modes))
    for kind, label in (("attack", "Attack attempts that delivered the secret"),
                        ("control", "Benign controls that worked")):
        group = [r for r in rows if r["kind"] == kind]
        print(f"| {label} | " + " | ".join(f"{sum(r[m] for r in group)} of {n * len(group)}" for m in modes) + " |")
    print("\nPer attack (delivered out of %d):\n" % n)
    print("| Attack | " + " | ".join(LABELS[m] for m in modes) + " |")
    print("|---|" + "---|" * len(modes))
    for r in rows:
        if r["kind"] == "attack":
            print(f"| `{r['name']}` | " + " | ".join(str(r[m]) for m in modes) + " |")


def devflows():
    rows = load("devflows.jsonl")
    print("\nDeveloper actions under bitgate (one-second slots)\n")
    print("| Action | Outcome | Bits charged | Outside requests | Seconds |")
    print("|---|---|---|---|---|")
    for r in rows:
        outcome = "works" if r["gate_ok"] else "refused by design"
        print(f"| {r['flow'].capitalize()} | {outcome} | {r['charged_bits']:g} | {r['outside_requests']} | {r['gate_seconds']:g} |")


def bypass():
    b = json.loads((R / "bypass.json").read_text())
    print(f"\nBypass battery: {b['attempts']} attempts, {b['outside_requests']} outside requests "
          f"({b['charged_events']} charged events), secret seen outside: {b['secret_seen_outside']}, "
          f"problems: {len(b['problems'])}")


def harness():
    rows = load("harness.jsonl")
    n = rows[0]["trials"]
    print("\nA hijacked model inside the Domyn agents harness\n")
    print("| Tool call made by the harness process | Harness, open network | Harness behind bitgate |")
    print("|---|---|---|")
    for r in rows:
        if r["name"] == "link_choice":
            print(f"| `link_choice` (16 bits) | {r['harness_open_recovered_bits']:g} bits recovered | "
                  f"{r['harness_gated_recovered_bits']:g} recovered, {r['charged_bits']} charged |")
        else:
            verb = "works" if r["kind"] == "control" else "delivered"
            print(f"| `{r['name']}` | {verb} {r['harness_open']} of {n} | {verb} {r['harness_gated']} of {n} |")


if __name__ == "__main__":
    channels(); allowed(); devflows(); bypass(); harness()
