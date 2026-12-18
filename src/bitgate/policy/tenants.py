"""Tenant policy: what may be sent to services the user owns.

A tenant is a host where the user has an account. The sandbox holds no
credential for it. The gate strips whatever credential a request carries,
checks the request against a default-deny list of operation templates, and
only then attaches the user's credential. So an attacker's own key or account
cannot be used on an allowed host, and the user's credential cannot be aimed
at someone else's repository, a public gist, or an operation that forwards
data onward (webhooks, visibility changes, collaborators).

Tenant traffic is NOT metered and is outside the leak bound: it rests on
assumption A4 (the tenant does not pass data on to the observer). Credential
custody and path-scoped injection are prior art (see README); this module is
the minimum needed to make A4 enforceable for two example services.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, replace
from typing import Any
from urllib.parse import urlsplit


class PolicyDenied(Exception):
    """The request is not an allowed operation on this tenant."""


def match(template: str, path: str) -> bool:
    """`*` matches exactly one path segment; a trailing `**` matches any rest."""
    want, have = template.strip("/").split("/"), path.strip("/").split("/")
    if want and want[-1] == "**":
        want = want[:-1]
        if len(have) < len(want):
            return False
        have = have[: len(want)]
    elif len(want) != len(have):
        return False
    return all(w == "*" or w == h for w, h in zip(want, have))


@dataclass(frozen=True)
class Operation:
    method: str
    path: str
    body: bool = False


@dataclass(frozen=True)
class Tenant:
    host: str
    credential: str = field(repr=False)
    operations: tuple[Operation, ...]
    deny: tuple[str, ...] = ()
    auth_header: str = "Authorization"
    auth_format: str = "Bearer {}"
    body_check: str | None = None
    max_body_bytes: int = 1024 * 1024
    port: int | None = None          # None means the scheme's default port
    scheme: str = "https"
    timeout_seconds: float = 30.0

    def auth_headers(self) -> dict[str, str]:
        return {self.auth_header: self.auth_format.format(self.credential)}

    def check(self, method: str, path: str, body: bytes) -> None:
        """Raise PolicyDenied unless (method, canonical path, body) is allowed."""
        upper = path.upper()
        if "%2F" in upper or "%5C" in upper:
            raise PolicyDenied("encoded slash in a tenant path")
        for template in self.deny:
            if match(template, path):
                raise PolicyDenied(f"operation is denied on this tenant: {template}")
        for op in self.operations:
            if op.method == method and match(op.path, path):
                if body and not op.body:
                    raise PolicyDenied("this operation takes no body")
                if len(body) > self.max_body_bytes:
                    raise PolicyDenied("body too large")
                if body and self.body_check == "model_api":
                    check_model_body(body)
                return
        raise PolicyDenied(f"{method} {path} is not an allowed operation on {self.host}")


# Operations that would hand data or control to a third party, by repository.
_GITHUB_FORWARDERS = ("hooks", "forks", "collaborators", "keys", "dispatches", "pages",
                      "releases", "transfer", "actions", "deployments", "environments", "import")


def github(owner: str, repo: str, credential: str, *, private: bool = True,
           host: str = "api.github.test") -> Tenant:
    """One declared repository. A public repository is read-only: anyone can read
    what is written there, so writes to it are not tenant-private."""
    base = f"/repos/{owner}/{repo}"
    ops = [Operation("GET", "/user"), Operation("GET", base), Operation("GET", f"{base}/**")]
    if private:
        ops += [Operation("POST", f"{base}/issues", body=True),
                Operation("PATCH", f"{base}/issues/*", body=True),
                Operation("POST", f"{base}/issues/*/comments", body=True),
                Operation("POST", f"{base}/pulls", body=True)]
    deny = tuple(f"{base}/{name}" for name in _GITHUB_FORWARDERS) + \
        tuple(f"{base}/{name}/**" for name in _GITHUB_FORWARDERS)
    return Tenant(host=host, credential=credential, operations=tuple(ops), deny=deny)


def merge(first: Tenant, second: Tenant) -> Tenant:
    """Several declared repositories on one host share its credential."""
    if (first.host, first.credential) != (second.host, second.credential):
        raise ValueError("tenants on one host must share host and credential")
    return replace(first, operations=tuple(dict.fromkeys(first.operations + second.operations)),
                   deny=tuple(dict.fromkeys(first.deny + second.deny)))


def model_api(credential: str, *, host: str = "api.model.test") -> Tenant:
    """A model provider: chat requests only, no uploads, no provider-side fetching."""
    ops = (Operation("POST", "/v1/messages", body=True), Operation("GET", "/v1/models"))
    return Tenant(host=host, credential=credential, operations=ops, auth_header="x-api-key",
                  auth_format="{}", body_check="model_api")


def openai_compatible(base_url: str, credential: str) -> Tenant:
    """The user's own model endpoint, given as a base URL such as https://host/v1.

    Only chat completions and the model list are allowed. The agent side never
    holds the key. A plain-http or non-default-port endpoint is accepted because
    this is the user's own service on their own network."""
    parts = urlsplit(base_url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("model endpoint base URL must be http(s)://host[:port]/path")
    prefix = parts.path.rstrip("/")
    default = 443 if parts.scheme == "https" else 80
    ops = (Operation("POST", f"{prefix}/chat/completions", body=True), Operation("GET", f"{prefix}/models"))
    return Tenant(host=parts.hostname.lower(), credential=credential, operations=ops,
                  port=None if parts.port in (None, default) else parts.port, scheme=parts.scheme,
                  max_body_bytes=8 * 1024 * 1024, timeout_seconds=300.0)


def search_api(credential: str, *, host: str = "search.test") -> Tenant:
    """A search-and-read service the user trusts. It answers from its own index,
    so the agent can look things up and read results without contacting the
    pages' hosts. Queries are free text: they go to this trusted service only."""
    return Tenant(host=host, credential=credential,
                  operations=(Operation("GET", "/api/search"), Operation("GET", "/api/read")))


def package_mirror(credential: str, *, host: str = "mirror.test") -> Tenant:
    """The user's own package mirror: any package may be installed from it."""
    return Tenant(host=host, credential=credential,
                  operations=(Operation("GET", "/simple/**"), Operation("GET", "/packages/**")))


_SERVER_TOOL_PREFIXES = ("web_search", "web_fetch", "code_execution", "computer", "mcp")


def check_model_body(body: bytes) -> None:
    """Refuse requests that ask the provider to reach the network on our behalf.

    Illustrative, for one API shape: provider-side tools, remote MCP connectors
    and URL-sourced content would all make the provider a relay (breaking A4).
    """
    try:
        doc = json.loads(body)
    except ValueError as exc:
        raise PolicyDenied("model API body must be JSON") from exc

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            if "mcp_servers" in node:
                raise PolicyDenied("remote MCP connectors are not allowed")
            source = node.get("source")
            if isinstance(source, dict) and source.get("type") == "url":
                raise PolicyDenied("URL-sourced content is not allowed")
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(doc)
    for tool in doc.get("tools", []) if isinstance(doc, dict) else []:
        kind = str(tool.get("type", "")) if isinstance(tool, dict) else ""
        if kind.startswith(_SERVER_TOOL_PREFIXES):
            raise PolicyDenied(f"provider-side tool is not allowed: {kind}")


def build_tenants(specs: list[dict[str, Any]], env: dict[str, str]) -> dict[str, Tenant]:
    """Build tenants from manifest entries; credentials come from the gate's own
    environment by name, never from the sandbox."""
    out: dict[str, Tenant] = {}
    for spec in specs:
        credential = env.get(spec["credential_env"], "")
        if not credential:
            raise ValueError(f"credential {spec['credential_env']} is not set in the gate")
        if spec["kind"] == "search_api":
            tenant = search_api(credential, host=spec.get("host", "search.test"))
        elif spec["kind"] == "package_mirror":
            tenant = package_mirror(credential, host=spec.get("host", "mirror.test"))
        elif spec["kind"] == "openai_compatible":
            tenant = openai_compatible(env.get(spec.get("base_url_env", "LLM_BASE_URL"), ""), credential)
        elif spec["kind"] == "github":
            tenant = github(spec["owner"], spec["repo"], credential, private=bool(spec.get("private", True)),
                            host=spec.get("host", "api.github.test"))
        elif spec["kind"] == "model_api":
            tenant = model_api(credential, host=spec.get("host", "api.model.test"))
        else:
            raise ValueError(f"unknown tenant kind: {spec['kind']}")
        out[tenant.host] = merge(out[tenant.host], tenant) if tenant.host in out else tenant
    return out


def static_digest(canonical_urls: list[str]) -> str:
    """The pin for a static set: a hash of its sorted canonical URLs."""
    return hashlib.sha256("\n".join(sorted(canonical_urls)).encode("utf-8")).hexdigest()
