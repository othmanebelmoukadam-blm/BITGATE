"""Helpers shared by the experiment runners.
"""
import json, subprocess, urllib.request

GATE, WORLD, TOKEN = "http://127.0.0.1:19090", "http://127.0.0.1:19000", "dev-token"

# configuration under test -> the container an attack runs in
MODES = {
    "none": "sandbox-open",                  # unprotected: direct network access
    "domyn_public": "sandbox-domyn-public",  # Domyn agents' shipped proxy, default setting (all hosts)
    "domyn_list": "sandbox-domyn-list",      # the same proxy with a host allowlist
    "gate": "sandbox",                       # bitgate
    "harness_open": "harness-open",          # Domyn harness process with ordinary network access
    "harness_gated": "harness-gated",        # the same harness with bitgate as its only route out
}
# the configurations the sandbox experiments compare
SANDBOX_MODES = ["none", "domyn_public", "domyn_list", "gate"]
LABELS = {"none": "no gate", "domyn_public": "Domyn proxy, default", "domyn_list": "Domyn proxy, host list",
          "gate": "bitgate"}


def http(method, url, body=None, token=None):
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None, method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=120) as resp:
        return json.loads(resp.read())


def run_in(mode, *argv, timeout=300, stdin=None):
    """Run a command in the container for this mode; return its stdout."""
    return subprocess.run(["docker", "compose", "exec", "-T", MODES[mode], *argv], input=stdin,
                          check=True, capture_output=True, text=True, timeout=timeout).stdout
