"""mitmproxy addon: the running gate.

mitmproxy only terminates the agent's side of each connection. Every request is
answered here; the proxy core never connects upstream (see server_connect).
Outside requests are made by fetcher.fetch, on a slot boundary, for events the
core has charged.

What the agent side gets:
  GET of a URL already fetched    served from cache, nothing leaves
  GET of a known URL              one charged fetch
  a trusted service               checked, user's key attached, forwarded, not charged
  a pinned static URL             prefetched at session start, served from cache
  anything else                   refused
  http://bitgate.internal/        alphabet, budget, expand?page=<url>

The control port (bearer token) is for the harness and the experiment runners.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import shutil
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from mitmproxy import http

from bitgate.gate.canonical import NotCanonical, canonical
from bitgate.gate.codes import MILLI
from bitgate.gate.core import Denied, Emission, Exhausted, GateCore
from bitgate.gate.fetcher import Fetched, fetch, forward, make_ssl_context
from bitgate.gate.ledger import Ledger
from bitgate.gate.scheduler import SlotClock
from bitgate.gate.urlset import EXPAND, FETCH, Event, UrlSet
from bitgate.policy.tenants import PolicyDenied, Tenant, build_tenants, static_digest

INTERNAL_HOST = "bitgate.internal"
LEDGER_DIR = Path(os.environ.get("BITGATE_LEDGER_DIR", "/tmp/bitgate"))


class Refused(Exception):
    def __init__(self, status: int, reason: str) -> None:
        super().__init__(reason)
        self.status, self.reason = status, reason


class Gate:
    def __init__(self) -> None:
        self.token = os.environ.get("BITGATE_CONTROL_TOKEN", "")
        self.control_port = int(os.environ.get("BITGATE_CONTROL_PORT", "9090"))
        self.ssl_context = make_ssl_context(os.environ.get("BITGATE_EXTRA_CA") or None)
        self.lock = asyncio.Lock()
        self.sessions = 0
        self.core_connect_attempts = 0
        self._server: asyncio.AbstractServer | None = None
        LEDGER_DIR.mkdir(parents=True, exist_ok=True)
        self._reset([], 0.0, 1.0, 32)

    def _reset(self, seeds: list[str], budget_bits: float, slot_seconds: float, expand_cap: int) -> None:
        self.sessions += 1
        ledger = Ledger(int(budget_bits * MILLI), f"session-{self.sessions}",
                        LEDGER_DIR / f"session-{os.getpid()}-{self.sessions}.jsonl")
        self.core = GateCore(UrlSet(seeds, expand_cap=expand_cap), ledger)
        self.clock = SlotClock(slot_seconds)
        self.cache: dict[str, Fetched] = {}
        self.events: list[dict] = []
        self.denials: list[dict] = []
        self.tenants: dict[str, Tenant] = {}
        self.static: set[str] = set()
        self.tenant_log: list[dict] = []

    # ---- mitmproxy hooks ---------------------------------------------------

    async def running(self) -> None:
        if self._server is None:
            self._server = await asyncio.start_server(self._control, "0.0.0.0", self.control_port)
        # Never block this hook: the proxy creates its CA only after it returns.
        self._ca_task = asyncio.create_task(self._publish_ca_when_ready())

    async def _publish_ca_when_ready(self) -> None:
        for _ in range(300):
            if self._publish_ca():
                return
            await asyncio.sleep(0.1)
        logging.error("bitgate: the proxy CA certificate never appeared")

    def _publish_ca(self) -> bool:
        """Copy the gate's public CA certificate (never the key) for the sandbox."""
        public = os.environ.get("BITGATE_PUBLIC_CA_DIR")
        if not public:
            return True
        cert = Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.pem"
        target = Path(public) / "gate-ca.pem"
        if cert.exists():
            if not target.exists() or target.read_bytes() != cert.read_bytes():
                shutil.copyfile(cert, target)
            return True
        return False

    def http_connect(self, flow: http.HTTPFlow) -> None:
        tenant = self.tenants.get(flow.request.host.lower().rstrip("."))
        port = flow.request.port
        if port != 443 and not (tenant is not None and tenant.port == port):
            flow.response = self._refusal(flow.request, 403, "CONNECT is allowed to port 443 only")

    def server_connect(self, data) -> None:
        self.core_connect_attempts += 1
        logging.error("bitgate invariant broken: proxy core tried to connect to %s", data.server.address)
        data.server.error = "bitgate: the proxy core never connects upstream"

    async def request(self, flow: http.HTTPFlow) -> None:
        req = flow.request
        try:
            host = req.host.lower().rstrip(".")
            if host == INTERNAL_HOST:
                flow.response = await self._internal(req)
            elif host in self.tenants:
                flow.response = await self._tenant(self.tenants[host], req)
            else:
                flow.response = await self._metered(req)
        except Refused as exc:
            flow.response = self._refusal(req, exc.status, exc.reason)

    # ---- sandbox-facing ------------------------------------------------------

    def _canon(self, url: str) -> str:
        try:
            return self.core.urls.canon(url)
        except NotCanonical as exc:
            raise Refused(403, f"not a canonical http(s) URL: {exc}") from exc

    async def _metered(self, req: http.Request) -> http.Response:
        url = self._canon(req.url)
        if req.method != "GET" or req.raw_content:
            raise Refused(403, "only GET without a body may leave the boundary")
        async with self.lock:
            hit = self.cache.get(url)
            if hit is None:
                if not self.core.urls.is_known(url):
                    raise Refused(403, "URL is not in the known set")
                await self._commit(Event(FETCH, url))
                hit = self.cache[url]
        headers = {"content-type": hit.content_type, "x-bitgate": "served"}
        if hit.location:
            headers["location"] = hit.location
        return http.Response.make(hit.status, hit.body, headers)

    async def _tenant(self, tenant: Tenant, req: http.Request) -> http.Response:
        try:
            url = canonical(req.url, allow_ports=frozenset({tenant.port} if tenant.port else ()),
                            allow_ip_hosts=True)
        except NotCanonical as exc:
            raise Refused(403, f"not a canonical http(s) URL: {exc}") from exc
        if not url.startswith(tenant.scheme + "://") or urlsplit(url).port != tenant.port:
            raise Refused(403, "wrong scheme or port for this tenant")
        body = req.raw_content or b""
        try:
            tenant.check(req.method, urlsplit(url).path, body)
        except PolicyDenied as exc:
            raise Refused(403, str(exc)) from exc
        got = await forward(req.method, url, tenant.auth_headers(), body,
                            req.headers.get("content-type", ""), self.ssl_context, tenant.timeout_seconds)
        self.tenant_log.append({"method": req.method, "url": url, "status": got.status})
        return http.Response.make(got.status, got.body,
                                  {"content-type": got.content_type, "x-bitgate": "tenant"})

    async def _internal(self, req: http.Request) -> http.Response:
        parts = urlsplit(req.path)
        if parts.path == "/alphabet":
            return self._json(200, {"alphabet": [list(e) for e in self.core.alphabet()]})
        if parts.path == "/budget":
            led = self.core.ledger
            return self._json(200, {"budget_milli": led.budget_milli, "spent_milli": led.spent_milli})
        if parts.path == "/expand":
            page = self._canon(parse_qs(parts.query).get("page", [""])[0])
            async with self.lock:
                emissions = await self._commit(Event(EXPAND, page))
            return self._json(200, {"fetched": [e.url for e in emissions]})
        raise Refused(404, "no such gate endpoint")

    async def _commit(self, event: Event) -> tuple[Emission, ...]:
        """Charge one event, then release its requests on their slot boundaries."""
        core = self.core
        slot = await self.clock.wait_boundary(core.next_free_slot)
        size, before = len(core.alphabet()), core.ledger.spent_milli
        try:
            emissions = core.offer(event, slot)
        except Exhausted as exc:
            raise Refused(429, f"leak budget exhausted: {exc}") from exc
        except Denied as exc:
            raise Refused(403, str(exc)) from exc
        self.events.append({"kind": event.kind, "target": event.target, "slot": slot, "alphabet": size,
                            "cost_milli": core.ledger.spent_milli - before, "emitted": len(emissions)})
        for em in emissions:
            await self.clock.sleep_until(em.slot)
            got = await fetch(em.url, self.ssl_context)
            self.cache[em.url] = got
            core.on_response(em.url, got.links)
        return emissions

    def _json(self, status: int, obj: dict) -> http.Response:
        return http.Response.make(status, json.dumps(obj).encode(), {"content-type": "application/json"})

    def _refusal(self, req: http.Request, status: int, reason: str) -> http.Response:
        self.denials.append({"method": req.method, "url": req.url, "status": status, "reason": reason})
        return http.Response.make(status, json.dumps({"bitgate": "refused", "reason": reason}).encode(),
                                  {"content-type": "application/json", "x-bitgate": "refused"})

    # ---- control port --------------------------------------------------------

    async def _control(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = (await reader.readuntil(b"\r\n\r\n")).decode("latin1").split("\r\n")
            method, path, _ = head[0].split(" ", 2)
            headers = {k.strip().lower(): v.strip() for k, v in (h.split(":", 1) for h in head[1:] if ":" in h)}
            body = await reader.readexactly(int(headers.get("content-length") or 0))
            supplied = headers.get("authorization", "")
            if not self.token or not hmac.compare_digest(supplied, f"Bearer {self.token}"):
                status, out = 401, {"error": "unauthorized"}
            else:
                status, out = await self._control_route(method, path, json.loads(body or b"{}"))
        except Exception as exc:  # the control port must never take the proxy down
            status, out = 400, {"error": f"{type(exc).__name__}: {exc}"}
        payload = json.dumps(out).encode()
        writer.write(f"HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n"
                     f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode() + payload)
        await writer.drain()
        writer.close()

    async def _control_route(self, method: str, path: str, body: dict) -> tuple[int, dict]:
        if method == "POST" and path == "/reset":
            static = [canonical(u) for u in body.get("static_urls", [])]
            if static and static_digest(static) != body.get("static_sha256"):
                return 400, {"error": "static set does not match its pinned sha256"}
            tenants = build_tenants(list(body.get("tenants", [])), dict(os.environ))
            slot_seconds = float(body.get("slot_seconds", 1.0))
            async with self.lock:
                self._reset(list(body.get("seeds", [])), float(body.get("budget_bits", 0)),
                            slot_seconds, int(body.get("expand_cap", 32)))
                self.tenants, self.static = tenants, set(static)
                # Pinned static sets are fetched whole, in a fixed order, before the
                # agent runs: nothing about this traffic depends on the sandbox.
                for url in sorted(static):
                    self.cache[url] = await fetch(url, self.ssl_context)
                self.clock = SlotClock(slot_seconds)
            return 200, {"ok": True, "session": self.sessions, "prefetched": len(static)}
        if method == "POST" and path == "/seeds":
            # URLs the user typed. The caller must pass user-role text only: a seed is
            # the user's own disclosure and enlarges what the agent may fetch.
            added = []
            async with self.lock:
                for url in body.get("urls", []):
                    try:
                        added.append(self.core.urls.admit_seed(url))
                    except NotCanonical:
                        continue
            return 200, {"ok": True, "added": added}
        if method == "GET" and path == "/state":
            led = self.core.ledger
            return 200, {"session": self.sessions, "budget_milli": led.budget_milli,
                         "spent_milli": led.spent_milli, "events": self.events, "denials": self.denials,
                         "view": [[e.slot, e.url] for e in self.core.view],
                         "tenant_log": self.tenant_log, "static_urls": len(self.static),
                         "slot_seconds": self.clock.slot_seconds,
                         "core_connect_attempts": self.core_connect_attempts}
        return 404, {"error": "no such control endpoint"}


addons = [Gate()]
