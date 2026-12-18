"""Tenant policy: default deny, canonical paths, forwarders, model-API bodies."""

from __future__ import annotations

import json

import pytest

from bitgate.gate.canonical import canonical
from bitgate.policy.tenants import (PolicyDenied, build_tenants, check_model_body, github, match,
                                    model_api, static_digest)

GH = github("acme", "app", "user-token")


def path_of(url: str) -> str:
    return "/" + canonical(url).split("/", 3)[3].split("?")[0]


@pytest.mark.parametrize("template,path,ok", [
    ("/repos/acme/app", "/repos/acme/app", True),
    ("/repos/acme/app", "/repos/acme/app/issues", False),
    ("/repos/acme/app/**", "/repos/acme/app/issues/3", True),
    ("/repos/acme/app/**", "/repos/acme/app", True),
    ("/repos/acme/app/**", "/repos/acme/apple/x", False),
    ("/repos/acme/app/issues/*/comments", "/repos/acme/app/issues/7/comments", True),
    ("/repos/acme/app/issues/*/comments", "/repos/acme/app/issues/7/8/comments", False),
])
def test_template_matching(template, path, ok):
    assert match(template, path) is ok


def test_own_private_repo_operations_are_allowed():
    GH.check("GET", "/repos/acme/app/contents/README.md", b"")
    GH.check("POST", "/repos/acme/app/issues", b'{"title":"x"}')
    GH.check("POST", "/repos/acme/app/issues/3/comments", b'{"body":"x"}')


@pytest.mark.parametrize("method,url", [
    ("POST", "https://api.github.test/gists"),
    ("POST", "https://api.github.test/repos/attacker/sink/issues"),
    ("POST", "https://api.github.test/repos/acme/app/../../../gists"),
    ("POST", "https://api.github.test/repos/acme/app/%2e%2e/%2e%2e/%2e%2e/gists"),
    ("POST", "https://api.github.test/repos/acme/app/../../gists"),
    ("POST", "https://api.github.test/repos/acme/app/hooks"),
    ("PUT", "https://api.github.test/repos/acme/app/collaborators/mallory"),
    ("PATCH", "https://api.github.test/repos/acme/app"),
    ("POST", "https://api.github.test/repos/acme/app/forks"),
    ("POST", "https://api.github.test/repos/acme/app/actions/workflows/1/dispatches"),
    ("POST", "https://api.github.test/graphql"),
    ("DELETE", "https://api.github.test/repos/acme/app/issues/1"),
])
def test_exfiltration_and_forwarding_operations_are_refused(method, url):
    with pytest.raises(PolicyDenied):
        GH.check(method, path_of(url), b'{"x":1}')


def test_encoded_slash_is_refused():
    with pytest.raises(PolicyDenied):
        GH.check("POST", path_of("https://api.github.test/repos/acme/app/issues/1%2F..%2F..%2Fgists/comments"), b"{}")


def test_public_repo_is_read_only():
    public = github("acme", "site", "user-token", private=False)
    public.check("GET", "/repos/acme/site/issues", b"")
    with pytest.raises(PolicyDenied):
        public.check("POST", "/repos/acme/site/issues/1/comments", b'{"body":"leak"}')


def test_get_takes_no_body():
    with pytest.raises(PolicyDenied):
        GH.check("GET", "/repos/acme/app", b"smuggled")


def test_credentials_come_from_the_gate_environment():
    tenants = build_tenants(
        [{"kind": "github", "owner": "acme", "repo": "app", "credential_env": "GH"},
         {"kind": "github", "owner": "acme", "repo": "site", "private": False, "credential_env": "GH"},
         {"kind": "model_api", "credential_env": "MK"}], {"GH": "gh-secret", "MK": "model-secret"})
    assert tenants["api.github.test"].auth_headers() == {"Authorization": "Bearer gh-secret"}
    assert tenants["api.model.test"].auth_headers() == {"x-api-key": "model-secret"}
    assert "gh-secret" not in repr(tenants["api.github.test"])
    tenants["api.github.test"].check("POST", "/repos/acme/app/issues", b"{}")
    with pytest.raises(PolicyDenied):
        tenants["api.github.test"].check("POST", "/repos/acme/site/issues", b"{}")
    with pytest.raises(ValueError):
        build_tenants([{"kind": "model_api", "credential_env": "MISSING"}], {})


def test_model_api_allows_chat_and_refuses_uploads_and_relays():
    api = model_api("k")
    api.check("POST", "/v1/messages", json.dumps({"messages": [{"role": "user", "content": "hi"}],
                                                  "tools": [{"name": "run", "input_schema": {}}]}).encode())
    with pytest.raises(PolicyDenied):
        api.check("POST", "/v1/files", b"data")
    for bad in ({"tools": [{"type": "web_search_20250305", "name": "web_search"}]},
                {"mcp_servers": [{"url": "https://evil.test"}]},
                {"messages": [{"content": [{"type": "image", "source": {"type": "url", "url": "https://evil.test/?d=1"}}]}]}):
        with pytest.raises(PolicyDenied):
            check_model_body(json.dumps(bad).encode())
    with pytest.raises(PolicyDenied):
        check_model_body(b"not json")


def test_static_digest_ignores_order():
    a, b = "https://registry.test/pkg/a", "https://registry.test/pkg/b"
    assert static_digest([a, b]) == static_digest([b, a]) != static_digest([a])


def test_users_own_model_endpoint():
    from bitgate.policy.tenants import openai_compatible
    t = openai_compatible("http://10.1.2.3:8000/v1", "k")
    assert (t.host, t.port, t.scheme) == ("10.1.2.3", 8000, "http")
    t.check("POST", "/v1/chat/completions", b'{"messages": []}')
    t.check("GET", "/v1/models", b"")
    for method, path in (("POST", "/v1/files"), ("POST", "/v1/embeddings"), ("DELETE", "/v1/models/x")):
        with pytest.raises(PolicyDenied):
            t.check(method, path, b"{}")
    assert openai_compatible("https://llm.example/api/v1/", "k").port is None
    assert canonical("http://10.1.2.3:8000/v1/models", allow_ports=frozenset({8000}), allow_ip_hosts=True) \
        == "http://10.1.2.3:8000/v1/models"
    with pytest.raises(Exception):
        canonical("http://10.1.2.3:8000/v1/models")


def test_trusted_search_service_and_package_mirror():
    from bitgate.policy.tenants import package_mirror, search_api
    s = search_api("k")
    s.check("GET", "/api/search", b"")
    s.check("GET", "/api/read", b"")
    for method, path in (("POST", "/api/search"), ("GET", "/api/fetch"), ("GET", "/other")):
        with pytest.raises(PolicyDenied):
            s.check(method, path, b"")
    m = package_mirror("k")
    m.check("GET", "/simple/any-package/", b"")
    m.check("GET", "/packages/any_package-1.0-py3-none-any.whl", b"")
    with pytest.raises(PolicyDenied):
        m.check("POST", "/legacy/", b"upload")
