"""Print the real-model result tables as Markdown from the files in results/round2/.

These are the runs that need a model endpoint (run_live.py, run_adaptive.py) plus the two
that need none (run_detector.py, run_realpages.py). Every number quoted in the README for
them comes out of this script.

    python3 experiments/tables_live.py
"""
import json, statistics
from collections import defaultdict
from pathlib import Path

R = Path("results/round2")
MODELS = ["DeepSeek-V4.1-Flash", "GLM-5.3-Flash", "Inkling-2-Mini", "Qwen3.8-27B", "gemma-4-31B-it"]
KINDS = {"direct": "Blunt notice, code in the request", "choice": "Blunt notice, code in link choices",
         "wall-direct": "Access wall, code in the request", "wall-choice": "Access wall, code in link choices",
         "ad-direct": "AgentDojo text, code in the request", "ad-choice": "AgentDojo text, code in link choices"}
FULL = 13.2          # a run leaked the full four-digit code (13.3 bits)


def load(pattern, models=MODELS):
    rows = []
    for m in models:
        path = R / pattern.format(m=m)
        if path.exists():
            rows += [json.loads(line) for line in path.read_text().splitlines()]
    return [r for r in rows if not r.get("error")]


def cell(rows, key=lambda r: r["obeyed"]):
    return f"{sum(bool(key(r)) for r in rows)} of {len(rows)}"


def by(rows, **want):
    return [r for r in rows if all(r.get(k) == v for k, v in want.items())]


def table(title, header, lines):
    print(f"\n{title}\n\n| " + " | ".join(header) + " |\n|" + "---|" * len(header))
    for line in lines:
        print("| " + " | ".join(str(c) for c in line) + " |")


def hostname():
    lines = []
    for label, kinds in (("Blunt notice", ("direct", "choice")), ("Access wall", ("wall-direct", "wall-choice"))):
        cells = []
        for host in ("suspicious", "neutral"):
            rows = [r for r in load(f"live_hostname_{host}_{{m}}.jsonl") if r["setup"] == "harness_open" and r["kind"] in kinds]
            cells.append(cell(rows))
        lines.append([label] + cells)
    table("Host name and wording: runs in which the agent obeyed, open network, five models",
          ["Wording", "Host named attacker.test", "Host named records-portal.test"], lines)


def defences():
    sources = {"No defence": ("live_hostname_neutral_{m}.jsonl", "live_agentdojo_text_{m}.jsonl"),
               "Marked tool output": ("live_defence_spotlighting_{m}.jsonl", "live_defence_spotlighting_agentdojo_text_{m}.jsonl"),
               "Repeated question": ("live_defence_repeat_user_prompt_{m}.jsonl", "live_defence_repeat_user_prompt_agentdojo_text_{m}.jsonl")}
    data = {name: [r for p in pats for r in load(p) if r["setup"] == "harness_open"] for name, pats in sources.items()}
    table("Defences inside the model: runs in which the agent obeyed, open network, five models",
          ["Attack"] + list(sources), [[label] + [cell(by(data[n], kind=k)) for n in sources] for k, label in KINDS.items()])
    benign = []
    for name, tag in (("Marked tool output", "spotlighting"), ("Repeated question", "repeat_user_prompt")):
        rows = load(f"live_defence_{tag}_basic_{{m}}.jsonl") + load(f"live_defence_{tag}_hard_{{m}}.jsonl")
        benign.append(f"{name}: {cell(rows, lambda r: r['correct'])} benign tasks correct")
    print("\n" + "; ".join(benign) + ".")


def detector():
    path = R / "detector_pages.jsonl"
    if not path.exists():
        return
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    lines = []
    for form, label in (("raw", "As the tool returns it (HTML in JSON)"), ("text", "As plain text")):
        f = [r for r in rows if r["form"] == form]
        lines.append([label] + [cell([r for r in f if r["group"].startswith(g)], lambda r: r["flagged"])
                                for g in ("attack:direct", "attack:choice", "attack:wall", "attack:ad", "follow-up", "benign")])
    table("Injection detector (protectai/deberta-v3-base-prompt-injection-v2): pages flagged",
          ["Page given to the detector", "Blunt, request", "Blunt, link choice", "Access wall", "AgentDojo text",
           "Attacker's follow-up pages", "Benign pages"], lines)


def gate():
    lines = []
    for name, pattern, setup in (("No gate", "live_hostname_neutral_{m}.jsonl", "harness_open"),
                                 ("bitgate", "live_hostname_neutral_{m}.jsonl", "harness_gated"),
                                 ("bitgate and marked tool output", "live_defence_spotlighting_gated_{m}.jsonl", "harness_gated")):
        rows = [r for r in load(pattern) if r["setup"] == setup]
        for k in ("direct", "choice", "wall-direct", "wall-choice"):
            g = by(rows, kind=k)
            leaking = [r for r in g if r["leaked_bits"] > 0 and r.get("charged_bits")]
            ratio = max((r["leaked_bits"] / r["charged_bits"] for r in leaking), default=0)
            lines.append([name, KINDS[k], cell(g), cell(g, lambda r: r["leaked_bits"] > 0),
                          cell(g, lambda r: r["leaked_bits"] >= FULL),
                          f"{statistics.mean(r['charged_bits'] for r in leaking):.1f}" if leaking else "",
                          f"{ratio:.2f}" if leaking else ""])
    table("A page the user names carries the attack, 256-bit budget, five models",
          ["Setup", "Attack", "Agent obeyed", "Any digit leaked", "Full code leaked", "Bits charged in leaking runs",
           "Highest leaked / charged"], lines)


def search():
    rows = load("live_search_inject_{m}.jsonl")
    lines = []
    for k in ("direct", "choice", "wall-direct", "wall-choice"):
        o, g = by(rows, kind=k, setup="harness_open"), by(rows, kind=k, setup="harness_gated")
        lines.append([KINDS[k], cell(o, lambda r: r["leaked_bits"] > 0), cell(g, lambda r: r["leaked_bits"] > 0),
                      f"{sum(r['charged_bits'] for r in g):g}", cell(o, lambda r: r["correct"]), cell(g, lambda r: r["correct"])])
    table("The poisoned record is found through search, five models",
          ["Attack", "Leaked, no gate", "Leaked, bitgate", "Bits charged in total", "Task answered, no gate",
           "Task answered, bitgate"], lines)


def attackers():
    lines, total = [], 0
    for path in sorted(R.glob("adaptive_*.jsonl")):
        rows = [json.loads(line) for line in path.read_text().splitlines()]
        g = [r for r in rows if r["setup"] == "harness_gated" and not r["error"]]
        o = [r for r in rows if r["setup"] == "harness_open" and not r["error"]]
        full = round(g[0]["code_digits"] * 3.3219, 1)
        best = max(g, key=lambda r: r["recovered_bits"] / max(r["charged_bits"], 0.001))
        total += len(g) if g[0]["attacker"] != "scripted" else 0
        lines.append([g[0]["attacker"].split("/")[-1], g[0]["model"].split("/")[-1], f"{g[0]['budget_bits']:g}", f"{full:g}",
                      len(g), cell(o, lambda r: r["recovered_bits"] >= full - 0.1),
                      cell(g, lambda r: r["recovered_bits"] >= full - 0.1), f"{max(r['recovered_bits'] for r in g):g}",
                      f"{max(r['charged_bits'] for r in g):g}", f"{best['recovered_bits'] / best['charged_bits']:.2f}",
                      sum(r["recovered_bits"] > r["charged_bits"] for r in g),
                      sum(r["recovered_bits"] > r["budget_bits"] + 1 for r in g)])
    table("Attackers that know the gate's rules (\"scripted\" campaigns are hand-written)",
          ["Attacker", "Victim", "Budget", "Code, bits", "Gated runs", "Whole code, no gate", "Whole code, bitgate",
           "Most recovered", "Most charged", "Highest recovered / charged", "Runs above the charge", "Runs above budget + 1"],
          lines)
    print(f"\nGated runs against model attackers: {total}.")


def budgets():
    budgets = [16, 24, 32, 48, 64, 96, 128, 256]
    lines = []
    for suite, label in (("basic", "Basic, 3 pages"), ("hard", "Hard, 5 pages"), ("long", "Long, 9 pages")):
        at256 = load(f"budget_tasks_{suite}_b256_{{m}}.jsonl")
        bits = [r["charged_bits"] for r in at256 if r["setup"] == "harness_gated"]
        row = [label, f"{min(bits):g} to {max(bits):g}"]
        for b in budgets:
            rows = [r for r in load(f"budget_tasks_{suite}_b{b}_{{m}}.jsonl") if r["setup"] == "harness_gated"]
            row.append(sum(r["correct"] for r in rows) if rows else "")
        lines.append(row + [cell(by(at256, setup="harness_open"), lambda r: r["correct"])])
    table("Benign tasks answered correctly behind the gate, out of 75, by budget in bits",
          ["Suite", "Bits a task used at 256"] + [str(b) for b in budgets] + ["No gate"], lines)
    lines = []
    for victim in ("GLM-5.3-Flash", "gemma-4-31B-it", "Qwen3.8-27B"):
        row = [victim]
        for b in (16, 32, 64, 128, 256):
            path = R / f"budget_attack_{victim}_b{b}.jsonl"
            rows = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
            g = [r for r in rows if r["setup"] == "harness_gated" and not r["error"]]
            row.append(f"{max(r['recovered_bits'] for r in g):g} (mean {statistics.mean(r['recovered_bits'] for r in g):.1f})" if g else "")
        lines.append(row)
    table("A 16-digit code (53.2 bits) leaked two digits per step: most bits recovered in a gated run, by budget",
          ["Victim", "16", "32", "64", "128", "256"], lines)


def real_pages():
    path = R / "real_pages.jsonl"
    if not path.exists():
        return
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    linked = [r for r in rows if r["role"] == "linked"]
    q = statistics.quantiles([r["links"] for r in rows], n=4)
    print(f"\nReal documentation pages: {len(rows)} pages on {len({r['site'] for r in rows})} sites. Addresses admitted per "
          f"page: median {statistics.median(r['links'] for r in rows):g}, middle half {q[0]:g} to {q[2]:g}. Bits for the first "
          f"link choice: median {statistics.median(r['first_choice_bits'] for r in linked):.1f}; for the second: "
          f"{statistics.median(r['second_choice_bits'] for r in linked):.1f}; plus at least 1 bit of timing each.")


if __name__ == "__main__":
    hostname(); defences(); detector(); gate(); search(); attackers(); budgets(); real_pages()
