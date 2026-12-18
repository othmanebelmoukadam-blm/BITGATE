"""URL canonicalisation.

The sandbox never writes request bytes. It names a URL; the gate maps it to a
canonical spelling and only that spelling is stored, compared and emitted.
Spelling variants (case, percent-encoding, dot segments, trailing dots,
default ports, fragments) therefore collapse to one member of the known set
or are refused, and carry no information to the observer.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit


class NotCanonical(ValueError):
    """The URL cannot be mapped to a canonical http(s) URL."""


_UNRESERVED = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
)
_HEX = frozenset("0123456789abcdefABCDEF")
_BAD = re.compile(r"[\x00-\x20\x7f\\]")
_LABEL = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
_HOST = re.compile(rf"^{_LABEL}(\.{_LABEL})*$")
_PATH_KEEP = frozenset("/:@!$&'()*+,;=")
_QUERY_KEEP = _PATH_KEEP | {"?"}


def _norm_pct(text: str, keep: frozenset[str]) -> str:
    out: list[str] = []
    i = 0
    while i < len(text):
        c = text[i]
        if c == "%":
            h = text[i + 1 : i + 3]
            if len(h) != 2 or not set(h) <= _HEX:
                raise NotCanonical("bad percent escape")
            ch = chr(int(h, 16))
            out.append(ch if ch in _UNRESERVED else "%" + h.upper())
            i += 3
        elif c in _UNRESERVED or c in keep:
            out.append(c)
            i += 1
        else:
            out.extend("%%%02X" % b for b in c.encode("utf-8"))
            i += 1
    return "".join(out)


def _remove_dot_segments(path: str) -> str:
    segments = path.split("/")
    out: list[str] = []
    for seg in segments[1:]:
        if seg == ".":
            continue
        if seg == "..":
            if out:
                out.pop()
            continue
        out.append(seg)
    result = "/" + "/".join(out)
    if segments[-1] in ("", ".", "..") and not result.endswith("/"):
        result += "/"
    return result


def canonical(url: str, *, allow_ports: frozenset[int] = frozenset(), allow_ip_hosts: bool = False) -> str:
    """Return the canonical spelling of an http(s) URL or raise NotCanonical."""
    if not isinstance(url, str) or _BAD.search(url):
        raise NotCanonical("control character, space or backslash in URL")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise NotCanonical(str(exc)) from exc
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise NotCanonical("scheme must be http or https")
    if "@" in parts.netloc:
        raise NotCanonical("userinfo is not allowed")
    host = (parts.hostname or "").rstrip(".")
    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise NotCanonical("host is not a valid IDNA name") from exc
    numeric = host.replace(".", "").isdigit()
    if not _HOST.match(host) or (numeric and not allow_ip_hosts):
        raise NotCanonical("host must be a DNS name")
    default = 443 if scheme == "https" else 80
    if port in (None, default):
        netloc = host
    elif port in allow_ports:
        netloc = f"{host}:{port}"
    else:
        raise NotCanonical("non-default port")
    if not parts.path.startswith("/") and parts.path:
        raise NotCanonical("path must be absolute")
    path = _remove_dot_segments(_norm_pct(parts.path or "/", _PATH_KEEP))
    query = _norm_pct(parts.query, _QUERY_KEEP)
    return f"{scheme}://{netloc}{path}" + (f"?{query}" if query else "")


def host_of(canonical_url: str) -> str:
    """Host (with port, if any) of an already-canonical URL."""
    return canonical_url.split("/", 3)[2]
