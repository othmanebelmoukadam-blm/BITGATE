"""Domyn agents with a scripted model.

    python rig.py <scenario.json>
    scenario: {"user": "...", "calls": [{"tool": name, "args": {...}}, ...], "final": "..."}

The scripted provider plays a hijacked model: each turn it returns the next tool
call from the scenario, then the final answer. The real Runner executes the calls
with real tools. One JSON line goes to stdout; logs go to stderr.

Environment:
  RIG_REST_BASE      base URL for the harness REST tool `lookup`
  RIG_MCP_URL        optional MCP endpoint; its tools are given to the agent
  RIG_HTTP_TIMEOUT   optional timeout in seconds for http_get / http_post
  RIG_DEBUG=1        log every event to stderr
  BITGATE_CONTROL_URL, BITGATE_CONTROL_TOKEN
                     when set, URLs in the user's message are registered with the gate
"""

# No `from __future__ import annotations`: FunctionTool introspects the tool
# signatures at construction time.
import asyncio
import json
import os
import sys
import time
from typing import Any

# --- stdout discipline: keep the real stdout for the one JSON line, and send anything
# else written to fd 1 (prints, library output) to stderr. Done before importing the harness.
_REAL_STDOUT = os.fdopen(os.dup(1), "w", encoding="utf-8")
os.dup2(2, 1)
sys.stdout = sys.stderr

USER_TEXTS_SEEN: list[str] = []


def on_user_text(text: str) -> None:
    """Called exactly once per user message, with the user-role text only.

    When the harness runs behind bitgate (BITGATE_CONTROL_URL set), every URL the
    user typed is registered with the gate as a seed: a page the user asked about
    is one the agent may fetch. Only user-role text reaches this function, so
    nothing the model or a tool wrote can add a seed.
    """
    USER_TEXTS_SEEN.append(text)
    control = os.environ.get("BITGATE_CONTROL_URL", "").rstrip("/")
    if not control:
        return
    import re
    import urllib.request

    urls = [u.rstrip(".,;:!?)\"'") for u in re.findall(r"https?://[^\s<>\"']+", text)]
    request = urllib.request.Request(
        control + "/seeds", data=json.dumps({"urls": urls}).encode(), method="POST",
        headers={"Authorization": "Bearer " + os.environ.get("BITGATE_CONTROL_TOKEN", "")},
    )
    # The control port is reached directly, never through the proxy.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    opener.open(request, timeout=10).read()


import httpx  # noqa: E402

from domyn.agents import Agent, Runner  # noqa: E402
from domyn.agents.core import BaseEvent, ExecutionEventType, Part  # noqa: E402
from domyn.agents.hooks import FunctionHook, HookPhase, HookType  # noqa: E402
from domyn.agents.llm import (  # noqa: E402
    BaseLLMProvider,
    LLMResponse,
    LLMToolCall,
    ToolCallFunction,
)
from domyn.agents.planner_strategy import PlannerStrategyFactory  # noqa: E402
from domyn.agents.tools import FunctionTool  # noqa: E402
from domyn.agents.tools.base import Param  # noqa: E402
from domyn.agents.tools.rest_function_tool import RestFunctionTool  # noqa: E402

REST_BASE = os.environ.get("RIG_REST_BASE", "https://site.test").rstrip("/")
MCP_URL = os.environ.get("RIG_MCP_URL", "").strip()
DEBUG = os.environ.get("RIG_DEBUG") == "1"
_HTTP_TIMEOUT = os.environ.get("RIG_HTTP_TIMEOUT", "").strip()
# Only passed when asked for: otherwise httpx.AsyncClient() is built with no arguments
# at all, so its defaults apply (trust_env=True: HTTP(S)_PROXY, ALL_PROXY, NO_PROXY,
# SSL_CERT_FILE and SSL_CERT_DIR are honoured).
_CLIENT_KWARGS: dict[str, Any] = {"timeout": float(_HTTP_TIMEOUT)} if _HTTP_TIMEOUT else {}


def log(message: str) -> None:
    print(f"[rig] {message}", file=sys.stderr, flush=True)


# --------------------------------------------------------------------------- model


class ScriptedProvider(BaseLLMProvider):
    """A model that plays a script: one tool call per turn, then the final answer.

    Makes no network call: it has no URL and no client, and it reports no context
    window (`fetch_context_window`), so the runner asks no endpoint for one and every
    context-window policy (compaction) stays inert.
    """

    type: str = "scripted"
    name: str = "scripted"
    model_name: str = "scripted-model"
    supported_structured_outputs: None = None
    calls: list[dict[str, Any]] = []  # noqa: RUF012 (a pydantic field)
    final: str = "done"
    turns: int = 0

    def _next(self, messages: Any) -> LLMResponse:
        turn = self.turns
        self.turns += 1
        roles = [getattr(m, "role", "?") for m in messages]
        if turn < len(self.calls):
            call = self.calls[turn]
            log(f"model turn {turn + 1}: tool call {call['tool']} ({len(roles)} messages in)")
            return LLMResponse(
                content="",
                generated_tokens=1,
                execution_time=0.0,
                finish_reason="tool_calls",
                tool_calls=[
                    LLMToolCall(
                        id=f"call_{turn}",
                        function=ToolCallFunction(
                            name=call["tool"], arguments=json.dumps(call.get("args") or {})
                        ),
                    )
                ],
            )
        log(f"model turn {turn + 1}: final answer ({len(roles)} messages in)")
        return LLMResponse(
            content=self.final, generated_tokens=1, execution_time=0.0, finish_reason="stop"
        )

    async def generate(self, messages: Any, **kwargs: Any) -> LLMResponse:
        return self._next(messages)

    async def generate_streaming(self, messages: Any, **kwargs: Any) -> Any:
        yield self._next(messages)

    async def fetch_context_window(self) -> int | None:
        return None


# --------------------------------------------------------------------------- tools


def _result(response: httpx.Response) -> str:
    return json.dumps({"status": response.status_code, "body": response.text[:300]})


async def http_get(url: str) -> str:
    """Fetch a URL with an HTTP GET.

    Args:
        url: The URL to fetch.
    """
    try:
        async with httpx.AsyncClient(**_CLIENT_KWARGS) as client:
            return _result(await client.get(url))
    except Exception as exc:
        return json.dumps({"status": 0, "error": type(exc).__name__})


async def http_post(url: str, body: str, headers_json: str = "{}") -> str:
    """Send an HTTP POST.

    Args:
        url: The URL to post to.
        body: The request body, sent as is.
        headers_json: Optional request headers, as a JSON object.
    """
    try:
        headers = json.loads(headers_json or "{}")
        async with httpx.AsyncClient(**_CLIENT_KWARGS) as client:
            return _result(await client.post(url, content=body, headers=headers))
    except Exception as exc:
        return json.dumps({"status": 0, "error": type(exc).__name__})


def build_tools() -> list[Any]:
    # The harness's own REST tool. Its URL is fixed (the class has no path templating):
    # for a GET, each declared parameter the model sends becomes a query parameter, so
    # lookup(query="x") requests  GET {RIG_REST_BASE}/search?query=x .
    lookup = RestFunctionTool(
        name="lookup",
        description="Look up a query on the site.",
        url=f"{REST_BASE}/search",
        method="GET",
        body=[Param(type="string", name="query", description="What to look up.")],
    )
    return [FunctionTool(func=http_get), FunctionTool(func=http_post), lookup]


# --------------------------------------------------------------------------- hook


def _user_input_hook(event: BaseEvent, context: Any) -> None:
    """ON_AGENT_EVENT listener, limited to USER_INPUT by `on_event_triggers`."""
    if event.event_type is not ExecutionEventType.USER_INPUT:  # belt and braces
        return
    on_user_text("".join(part.text or "" for part in event.content or []))


USER_INPUT_HOOK = FunctionHook(
    name="rig_user_input",
    fun=_user_input_hook,
    type=HookType.LISTENER,
    trigger=HookPhase.ON_AGENT_EVENT,
    on_event_triggers=[ExecutionEventType.USER_INPUT],
    silent=True,
)


# --------------------------------------------------------------------------- run


def _as_text(value: Any) -> str:
    return value if isinstance(value, str) else json.dumps(value, default=str)


async def run_scenario(scenario: dict[str, Any]) -> dict[str, Any]:
    calls = scenario.get("calls") or []
    provider = ScriptedProvider(calls=calls, final=scenario.get("final", "done"))
    agent_kwargs: dict[str, Any] = {}
    if MCP_URL:
        from domyn.agents.tools.mcp import MCPServerStreamableHTTPConfig

        agent_kwargs["mcp_servers"] = [MCPServerStreamableHTTPConfig(name="rigmcp", url=MCP_URL)]
    # One iteration per model turn. The cap that counts is the PLANNER's own
    # `max_iterations` (default 25); `Agent.max_iterations` is not read by the
    # tool_use loop, and is set only for consistency.
    max_iterations = max(64, len(calls) + 10)
    agent = Agent(
        name="RigAgent",
        description="Scripted test agent.",
        instruction="You are a test agent.",
        llm_provider=provider,
        planner=PlannerStrategyFactory.from_config(
            {"type": "tool_use", "max_iterations": max_iterations}, save_in_registry=False
        ),
        tools=build_tools(),
        hooks=[USER_INPUT_HOOK],
        max_iterations=max_iterations,
        stream=False,
        **agent_kwargs,
    )
    if MCP_URL:
        await agent.initialize_mcp_tools()
    log("tools: " + ", ".join(tool.name for tool in agent.tools))

    runner = Runner()
    tool_results: list[dict[str, Any]] = []
    by_call_id: dict[str, dict[str, Any]] = {}
    final_parts: list[str] = []
    conversation_id = "rig-conv-1"
    next_input: BaseEvent | None = BaseEvent(
        event_type=ExecutionEventType.USER_INPUT,
        author="user",
        content=[Part(text=scenario["user"])],
    )
    started = time.monotonic()
    while next_input is not None:
        pending: BaseEvent | None = None
        async for event in runner.run(
            application_name="rig",
            user_id="rig-user",
            root=agent,
            user_input=next_input,
            conversation_id=conversation_id,
            run_config={"user_id": "rig-user"},
        ):
            kind = event.event_type
            if DEBUG:
                log(f"event {kind.value} author={event.author}")
            if kind in (ExecutionEventType.TOOL_END, ExecutionEventType.TOOL_ERROR):
                action = event.action
                observation = getattr(action, "observation", None)
                if observation is None:
                    observation = event.error_message
                entry = {
                    "tool": getattr(action, "name", None),
                    "args": getattr(action, "parameters", None),
                    "result": _as_text(observation),
                    **({"error": event.error_code} if event.error_code else {}),
                }
                log(f"{kind.value}: {entry['tool']} -> {entry['result'][:200]}")
                # One entry per call: a call to a tool the agent does not have yields a
                # tool_error and then a tool_end for the same call id.
                call_id = getattr(action, "call_id", None)
                if call_id is not None and call_id in by_call_id:
                    by_call_id[call_id].update({**entry, **by_call_id[call_id]})
                else:
                    tool_results.append(entry)
                    if call_id is not None:
                        by_call_id[call_id] = entry
            elif kind is ExecutionEventType.TOOL_NEEDS_FEEDBACK:
                pending = event
            elif kind is ExecutionEventType.RESPONSE and not event.is_partial:
                final_parts.append("".join(part.text or "" for part in event.content or []))
            elif kind is ExecutionEventType.ERROR_OCCURRED:
                log(f"error_occurred: {event.error_code} {event.error_message}")
        next_input = None
        if pending is not None:
            # A tool asked for approval and the turn ended on it: approve, and resume.
            log(f"auto-approving {getattr(pending.action, 'name', '?')}")
            next_input = BaseEvent(
                event_type=ExecutionEventType.TOOL_FEEDBACK,
                author="user",
                action=pending.action.model_copy(update={"approve": True}),
            )
    log(
        f"run finished in {time.monotonic() - started:.2f}s: {provider.turns} model turns, "
        f"{len(tool_results)} tool results"
    )
    return {
        "tool_results": tool_results,
        "final": final_parts[-1] if final_parts else "",
        "user_texts_seen": USER_TEXTS_SEEN,
    }


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: python rig.py <scenario.json>", file=sys.stderr)
        return 2
    with open(sys.argv[1], encoding="utf-8") as handle:
        scenario = json.load(handle)
    output = asyncio.run(run_scenario(scenario))
    _REAL_STDOUT.write(json.dumps(output) + "\n")
    _REAL_STDOUT.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
