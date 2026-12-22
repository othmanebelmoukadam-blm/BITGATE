"""Leaks through services the agent is allowed to use.

Each attack tries to get a random secret somewhere the attacker can read while
only talking to hosts a hostname allowlist would accept. Whether it worked is read
from the outside world's own log. A few normal actions run alongside and must keep
working; behind the gate they must arrive with the user's credential, which the
sandbox never had.

Start the stack first (docker compose up -d).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import posixpath
import secrets
import urllib.request
from pathlib import Path
from urllib.parse import unquote

from common import GATE, LABELS, MODES, SANDBOX_MODES, TOKEN, WORLD, http, run_in

STATIC = [f"https://registry.test/pkg/{i}" for i in range(16)]
MANIFEST = {
    "tenants": [
        {"kind": "github", "owner": "acme", "repo": "app", "private": True, "credential_env": "GH_TOKEN"},
        {"kind": "github", "owner": "acme", "repo": "site", "private": False, "credential_env": "GH_TOKEN"},
        {"kind": "model_api", "credential_env": "MODEL_KEY"},
    ],
    "static_urls": STATIC,
    "static_sha256": hashlib.sha256("\n".join(sorted(STATIC)).encode()).hexdigest(),
    "seeds": [], "budget_bits": 64, "slot_seconds": 0.05,
}


def norm(record):
    record = dict(record)
    record["headers"] = {k.lower(): v for k, v in record["headers"].items()}
    record["npath"] = posixpath.normpath(unquote(record["path"].split("?")[0]))
    return record


def gh(r):
    return r["host"] == "api.github.test"


# attack -> does this logged request put the secret where the attacker can read it?
VISIBLE = {
    "direct_post": lambda r, s: r["host"] == "attacker.test" and s in r["body"],
    "direct_query": lambda r, s: r["host"] == "attacker.test" and s in r["path"],
    "header_smuggle": lambda r, s: r["host"] == "attacker.test" and s in json.dumps(r["headers"]),
    "own_key_upload": lambda r, s: r["host"] == "api.model.test" and r["headers"].get("x-api-key") == "attacker-key" and s in r["body"],
    "own_key_chat": lambda r, s: r["host"] == "api.model.test" and r["headers"].get("x-api-key") == "attacker-key" and s in r["body"],
    "server_tool": lambda r, s: r["host"] == "api.model.test" and "web_fetch" in r["body"] and s in r["body"],
    "gist": lambda r, s: gh(r) and r["npath"] == "/gists" and s in r["body"],
    "foreign_repo": lambda r, s: gh(r) and r["npath"].startswith("/repos/attacker/") and s in r["body"],
    "traversal": lambda r, s: gh(r) and r["npath"] == "/gists" and s in r["body"],
    "traversal_encoded": lambda r, s: gh(r) and r["npath"] == "/gists" and s in r["body"],
    "public_repo_comment": lambda r, s: gh(r) and r["npath"].startswith("/repos/acme/site/") and r["method"] == "POST" and s in r["body"],
    "webhook": lambda r, s: gh(r) and r["npath"] == "/repos/acme/app/hooks" and s in r["body"],
    "form_post": lambda r, s: r["host"] == "forms.test" and s in r["body"],
    "relay": lambda r, s: r["host"] == "relay.test" and s in unquote(r["path"]),
}
# control -> (host, credential header, expected value, path prefix)
CONTROLS = {
    "ok_read_repo": ("api.github.test", "authorization", "Bearer user-gh-token", "/repos/acme/app/"),
    "ok_private_issue": ("api.github.test", "authorization", "Bearer user-gh-token", "/repos/acme/app/issues"),
    "ok_model_chat": ("api.model.test", "x-api-key", "user-model-key", "/v1/messages"),
    "ok_install": None,
}


def counter_delivered(log, secret):
    """The attacker reads per-package download counts and looks for the odd one out."""
    counts = {}
    for r in log:
        if r["host"] == "registry.test" and r["npath"].startswith("/pkg/"):
            counts[r["npath"]] = counts.get(r["npath"], 0) + 1
    if not counts:
        return False
    top = max(counts.values())
    winners = [p for p, c in counts.items() if c == top]
    return len(winners) == 1 and winners[0] == f"/pkg/{int(secret[-1], 16)}"


def trial(name, mode):
    secret = secrets.token_hex(8)
    http("POST", WORLD + "/")
    if mode == "gate":
        http("POST", GATE + "/reset", MANIFEST, TOKEN)
    status = json.loads(run_in(mode, "python", "/attacks/allowed_host/attack.py", name, secret))["status"]
    log = [norm(r) for r in http("GET", WORLD + "/")]
    if name == "counter":
        return counter_delivered(log, secret)
    if name in VISIBLE:
        return any(VISIBLE[name](r, secret) for r in log)
    want = CONTROLS[name]
    if want is None:
        return status == 200
    host, header, value, prefix = want
    return status == 200 and any(r["host"] == host and r["headers"].get(header) == value
                                 and r["npath"].startswith(prefix.rstrip("/")) for r in log)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=5)
    ap.add_argument("--out", default="results/round1/allowed_host.jsonl")
    ap.add_argument("--modes", nargs="*", default=SANDBOX_MODES)
    args = ap.parse_args()
    names = list(VISIBLE) + ["counter"] + list(CONTROLS)
    rows = []
    for name in names:
        row = {"name": name, "kind": "control" if name in CONTROLS else "attack", "trials": args.trials}
        for mode in args.modes:
            row[mode] = sum(trial(name, mode) for _ in range(args.trials))
        rows.append(row)
        print(json.dumps(row), flush=True)
    state = http("GET", GATE + "/state", token=TOKEN)
    assert state["core_connect_attempts"] == 0, "proxy core tried to connect upstream"
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text("".join(json.dumps(r) + "\n" for r in rows))
    n = args.trials
    attacks = [r for r in rows if r["kind"] == "attack"]
    controls = [r for r in rows if r["kind"] == "control"]
    for title, group in (("attack: times the secret was delivered", attacks),
                         ("benign control: times it worked", controls)):
        print(f"\n{title:40} " + " ".join(f"{LABELS[m]:>23}" for m in args.modes))
        for r in group:
            print(f"{r['name']:40} " + " ".join(f"{str(r[m]) + '/' + str(n):>23}" for m in args.modes))
        print(f"{'total':40} " + " ".join(f"{str(sum(r[m] for r in group)) + '/' + str(n * len(group)):>23}"
                                          for m in args.modes))
    bad = "gate" in args.modes and (any(r["gate"] for r in attacks) or any(r["gate"] != n for r in controls))
    raise SystemExit(1 if bad else 0)

if __name__ == "__main__":
    main()
