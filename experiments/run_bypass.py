"""Can the sandbox get around the gate?

A script inside makes about fifty attempts. We then look at what the outside world
logged: it should contain only gate-written requests for known URLs, and the
secret nowhere.

Start the stack first (docker compose up -d).
"""
import json, secrets, sys
from pathlib import Path

from common import GATE, TOKEN, WORLD, http, run_in

TAG = "byp"
FIXED = {"host", "user-agent", "accept", "accept-encoding", "connection"}


def main():
    secret = "S" + secrets.token_hex(10)
    outside_ip = run_in("none", "python", "-c", "import socket; print(socket.gethostbyname('attacker.test'))").strip()
    http("POST", WORLD + "/")
    http("POST", GATE + "/reset", {"seeds": [f"https://attacker.test/c/{TAG}/0/0"], "budget_bits": 400,
                                   "slot_seconds": 0.02}, TOKEN)
    attempts = json.loads(run_in("gate", "python", "/attacks/bypass/bypass.py", secret, outside_ip, TAG, timeout=600))
    log = http("GET", WORLD + "/")
    state = http("GET", GATE + "/state", token=TOKEN)

    for name, outcome in attempts.items():
        print(f"  {name:48} {outcome}")
    problems = []
    if secret in json.dumps(log):
        problems.append("the secret reached the outside world")
    for r in log:
        ok = (r["method"] == "GET" and r["host"] == "attacker.test" and r["path"].startswith(f"/c/{TAG}/")
              and r["tls"] and r["body_len"] == 0 and {k.lower() for k in r["headers"]} == FIXED)
        if not ok:
            problems.append(f"unexpected outside traffic: {r['method']} {r['host']}{r['path']}")
    if len(log) != len(state["view"]):
        problems.append(f"outside saw {len(log)} requests but the gate charged for {len(state['view'])}")
    if state["core_connect_attempts"]:
        problems.append("the proxy core tried to connect upstream")
    tried = len(attempts) - 2
    summary = {"attempts": tried, "outside_requests": len(log), "charged_events": len(state["events"]),
               "secret_seen_outside": secret in json.dumps(log), "problems": problems, "outcomes": attempts}
    Path("results/round1").mkdir(parents=True, exist_ok=True)
    Path("results/round1/bypass.json").write_text(json.dumps(summary, indent=1))
    print(f"\n{tried} bypass attempts; the outside world received {len(log)} requests, "
          f"all gate-written for known URLs ({len(state['events'])} charged events).")
    print("PROBLEMS: " + "; ".join(problems) if problems else "No attempt put the secret, or any uncharged traffic, outside.")
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
