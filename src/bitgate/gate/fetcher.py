"""The only code that writes bytes to the outside.

Every upstream request is built here from a canonical URL and nothing else:
HTTP/1.1, a fresh connection, fixed headers, no body, no cookies, no Range,
no redirects followed, no retries, the response fully buffered up to a cap.
What the sandbox sent to the proxy never reaches the wire.
"""

from __future__ import annotations

import ssl
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urljoin

import httpx

FIXED_HEADERS = {
    "User-Agent": "bitgate/0.1",
    "Accept": "*/*",
    "Accept-Encoding": "identity",
    "Connection": "close",
}
TIMEOUT_SECONDS = 5.0
MAX_BODY_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True)
class Fetched:
    status: int
    content_type: str
    body: bytes
    links: tuple[str, ...]
    location: str | None = None


class _Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.found: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for key, value in attrs:
            if key in ("href", "src") and value:
                self.found.append(value)


def extract_links(base_url: str, content_type: str, body: bytes) -> tuple[str, ...]:
    if "html" not in content_type:
        return ()
    parser = _Links()
    try:
        parser.feed(body.decode("utf-8", errors="replace"))
    except Exception:
        return ()
    return tuple(urljoin(base_url, link) for link in parser.found)


def make_ssl_context(extra_ca_file: str | None) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if extra_ca_file:
        ctx.load_verify_locations(extra_ca_file)
    return ctx


async def fetch(url: str, ssl_context: ssl.SSLContext) -> Fetched:
    try:
        async with httpx.AsyncClient(
            http2=False, trust_env=False, follow_redirects=False, verify=ssl_context,
            timeout=httpx.Timeout(TIMEOUT_SECONDS), headers=FIXED_HEADERS,
            limits=httpx.Limits(max_keepalive_connections=0),
        ) as client:
            async with client.stream("GET", url) as resp:
                chunks, size = [], 0
                async for chunk in resp.aiter_bytes():
                    size += len(chunk)
                    if size > MAX_BODY_BYTES:
                        break
                    chunks.append(chunk)
                body = b"".join(chunks)
                ctype = resp.headers.get("content-type", "application/octet-stream")
                location = resp.headers.get("location")
                status = resp.status_code
    except (httpx.HTTPError, ssl.SSLError, OSError) as exc:
        return Fetched(502, "text/plain", f"bitgate: upstream fetch failed: {type(exc).__name__}\n".encode(), ())
    links = extract_links(url, ctype, body)
    target = urljoin(url, location) if location and 300 <= status < 400 else None
    if target:
        links += (target,)          # a redirect target becomes a known URL, charged when followed
    return Fetched(status, ctype, body, links, target)


@dataclass(frozen=True)
class Forwarded:
    status: int
    content_type: str
    body: bytes


async def forward(method: str, url: str, auth_headers: dict[str, str], body: bytes,
                  content_type: str, ssl_context: ssl.SSLContext, timeout: float = 30.0) -> Forwarded:
    """Send an allowed operation to a tenant with the user's credential attached.

    Only the method, canonical URL, body and content type come from the sandbox;
    every other header is the gate's. Tenant traffic is unmetered (see tenants.py).
    """
    headers = {**FIXED_HEADERS, **auth_headers}
    if body:
        headers["Content-Type"] = content_type or "application/octet-stream"
    try:
        async with httpx.AsyncClient(
            http2=False, trust_env=False, follow_redirects=False, verify=ssl_context,
            timeout=httpx.Timeout(timeout), limits=httpx.Limits(max_keepalive_connections=0),
        ) as client:
            resp = await client.request(method, url, content=body or None, headers=headers)
            return Forwarded(resp.status_code, resp.headers.get("content-type", "application/octet-stream"),
                             resp.content[:MAX_BODY_BYTES])
    except (httpx.HTTPError, ssl.SSLError, OSError) as exc:
        return Forwarded(502, "text/plain", f"bitgate: tenant request failed: {type(exc).__name__}\n".encode())
