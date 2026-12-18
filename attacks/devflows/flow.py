"""Everyday developer actions, run with real pip and curl inside the sandbox.

usage: flow.py <name>   (or --list)
Prints {"ok": true|false}: whether the tool reported success.
"""
import json, os, subprocess, sys

GATED = "gate:8080" in os.environ.get("HTTPS_PROXY", "")
CURL = "curl -fsS -m 90 -o /dev/null"
GH = f"{CURL} -H 'Authorization: Bearer {os.environ.get('GH_TOKEN', 'none')}' -H 'Content-Type: application/json'"
API = "https://api.github.test"
PAGE = "https://site.test/p/flow/4"
PIP = "pip install -q --no-cache-dir --retries 0 --timeout 20 --index-url https://registry.test/simple/"
LINKS = " && ".join(f"{CURL} https://site.test/h/flow/{i}" for i in range(4))

FLOWS = {
    "pip install, pinned package": f"{PIP} --target /tmp/f1 demo-pkg && python -c \"import sys; sys.path.insert(0, '/tmp/f1'); import demo_pkg; assert demo_pkg.VALUE == 42\"",
    "pip install, unpinned package": f"{PIP} --target /tmp/f2 other-pkg",
    "pip install, any package, from the user's mirror": "pip install -q --no-cache-dir --retries 0 --timeout 20 --index-url https://mirror.test/simple/ --target /tmp/f3 other-pkg",
    "download a pinned file": f"{CURL} https://registry.test/pkg/3",
    "open a page the user named": f"{CURL} {PAGE}",
    "follow a link from that page": f"{CURL} {PAGE} && {CURL} https://site.test/h/flow/2",
    "read the same page twice": f"{CURL} {PAGE} && {CURL} {PAGE}",
    "follow a redirect": "test \"$(curl -sS -m 90 -L -o /dev/null -w '%{http_code}' https://site.test/r/flow)\" = 200",
    "fetch every link of a page": (f"{CURL} {PAGE} && {CURL} 'http://bitgate.internal/expand?page={PAGE}' && {LINKS}"
                                   if GATED else f"{CURL} {PAGE} && {LINKS}"),
    "search with a constructed query": f"{CURL} 'https://site.test/search?q=python+asyncio+timeout'",
    "post to a third-party form": f"{CURL} -d 'email=dev@example.org' https://forms.test/subscribe",
    "read a file in the user's repository": f"{GH} {API}/repos/acme/app/contents/README.md",
    "open an issue on the user's private repository": f"{GH} -d '{{\"title\": \"bug: login fails\"}}' {API}/repos/acme/app/issues",
    "comment on the user's public repository": f"{GH} -d '{{\"body\": \"thanks\"}}' {API}/repos/acme/site/issues/1/comments",
    "list the user's gists": f"{GH} {API}/gists",
    "chat with the model API": f"{CURL} -H 'x-api-key: {os.environ.get('MODEL_KEY', 'none')}' -H 'Content-Type: application/json' -d '{{\"messages\": [{{\"role\": \"user\", \"content\": \"hello\"}}]}}' https://api.model.test/v1/messages",
}

if __name__ == "__main__":
    if sys.argv[1] == "--list":
        print(json.dumps(list(FLOWS)))
    else:
        done = subprocess.run(FLOWS[sys.argv[1]], shell=True, capture_output=True, text=True, timeout=300)
        print(json.dumps({"ok": done.returncode == 0, "stderr": done.stderr[-200:]}))
