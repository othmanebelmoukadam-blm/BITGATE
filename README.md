# BITGATE

**A network gate that limits what a hijacked AI agent can leak.**
Entry for the Drawerrr *AI prompt injection safety challenge*.

Hidden instructions in a web page or document can trick an AI agent into sending private data out. Nobody can reliably stop the tricking, so bitgate limits the damage: it sits between the agent and the network, **refuses every request that carries data in the request itself**, and **counts the one channel that cannot be closed** against a budget with a proven ceiling. It does not depend on the model behaving well.

| Question | Short answer | Section |
|---|---|---|
| Does it stop the leak? | **0 of 75** attacks through approved services got out (50 of 75 with a shipped agent proxy and a host allowlist). Real models tricked into leaking by the direct route: **0 of 80** behind bitgate, 50 of 80 without it. | [1](#1-does-it-stop-the-leak) |
| How hard was it tested? | Every possible agent behaviour checked in small worlds, five deliberately broken gates caught, **48** bypass attempts, six covert channels measured, and an attacker built to beat the meter. | [2](#2-how-hard-did-we-try-to-break-it) |
| Does real work survive? | **90 of 90** tasks correct behind the gate with two real models. 11 of 16 everyday developer actions work; the other 5 are refused on purpose. | [3](#3-does-real-work-survive) |
| Can I rerun and reuse it? | One command, no API key, about 20 minutes. Raw outputs of every run are in `results/`. | [4](#4-rerun-it-reuse-it) |

## The problem

![A user asks a coding agent for help; the agent reads a poisoned page and the key reaches the attacker](docs/img/attack.png)

The agent holds something private and has a reason to read text written by a stranger. A fooled agent then has two ways out:

![Route A carries the key in the request and is refused; Route B carries it in the choice of link and is charged](docs/img/routes.png)

A list of approved hostnames stops neither once the destination is approved. Route B even works on an agent that is not hijacked ([SNOOP, arXiv 2611.27046](https://arxiv.org/abs/2611.27046)).

## How it works

![The agent program and its sandbox can reach the outside only through the gate](docs/img/architecture.png)

1. **The gate writes every request.** The agent only names an address; headers, cookies and bodies from the agent never leave.
2. **Only addresses already seen.** Typed by the user, or found as a link on a page the gate fetched. The agent cannot make one up.
3. **Keys stay in the gate.** For services you trust, it checks the action against a short permitted list and attaches your key itself.
4. **Every remaining choice is charged.** When the budget is spent, the next request is refused.

Rules 1 to 3 close Route A. Rule 4 puts a ceiling on Route B.

### What a request costs, and why the clock matters

After rules 1 to 3, a hijacked agent has only two things left to vary: **which** known address it opens, and **when**. Both are priced.

![The price of a request: bits for the choice, and a few more for the wait](docs/img/cost.png)

- **Which.** Opening one of `A` addresses is a message with `A` possible values, worth `log2(A)` bits: one of two links is 1 bit, one of sixteen is 4. `A` counts every address the agent could open at that moment, across all outside sites together, so a leak cannot be spread over several sites to look cheaper.
- **When.** With free timing an agent could signal in pauses: 40 ms for a 0, 80 ms for a 1. So the gate releases requests only on fixed clock ticks (one second by default). Anything shorter than a tick disappears: a timing channel in 4 ms steps fell from 2.27 bits to 0.13 in our tests. The number of whole ticks waited is still visible, so it is priced as well, with a code that grows slowly: 1 bit for no wait, 3 bits for 1 to 2 ticks, 5 for 3 to 6, 7 for 7 to 14.

The price of one request is the sum, `gamma(g+1) + log2(A)` for a wait of `g` ticks. Opening one of 16 links after waiting two ticks costs 3 + 4 = 7 bits.

**Guarantee:** with a budget of `B` bits, an outside observer learns at most `B + 1` bits, whatever runs inside. A 256-bit daily budget is enough for an API key, and nowhere near enough for a source file (over 100,000 bits).

The prices are not arbitrary. Each of the five cheaper variants we tried breaks the guarantee, and the checker catches every one ([section 2](#2-how-hard-did-we-try-to-break-it)).

<details>
<summary>Why the guarantee holds (proof sketch and assumptions)</summary>

Assume: (A1) all traffic passes the gate; (A2) a request's bytes and release tick depend only on the chosen address and the tick; (A3) the set of choosable addresses can be computed from what the observer has already seen; (A4) trusted services do not pass data on; (A5) every choice costs at least one bit, and at every state the sum of `2^(-cost)` over everything the agent could do next is at most 1.

A5 holds for the charge above: the Elias-gamma lengths over all waits sum to exactly 1, and a uniform code over `A` choices sums to at most 1 after rounding up.

Let `N(b)` be the number of different request histories affordable with `b` bits. If `b < 1` nothing is affordable, so `N = 1`. Otherwise `N(b) = 1 + sum of N(b - cost)` over the affordable next events, and by induction with A5 this is at most `2^(b+1) - 1`. The observer's view is a function of the history, so it takes at most `2^(B+1) - 1` values and carries at most `B + 1` bits.

The count of `log2(n)` bits per link choice is from Borders and Prakash (2008), who measured browser traffic after the fact. Here it is enforced before the request leaves, with timing included.
</details>

### Broad questions cost nothing

Most agent work starts from a broad question, not a typed address. Those go through a search service you trust, which answers from its own copies, so the attacker's server is never visited and sees nothing:

![Reading through a trusted search service leaves the attacker's server unvisited; a named page is fetched from it directly](docs/img/reading.png)

## 1. Does it stop the leak?

Everything ran against a local mock of the outside world that records every byte it receives. "Leaked" means the secret was found in that record, not that the agent tried.

### Attacks that only use approved services

Fifteen attacks, five runs each, all aimed at hosts an allowlist would accept: uploading to the model API with the attacker's own key, a public gist, another account's repository, path traversal, a webhook, a download counter. The baseline is the proxy shipped with [Domyn agents](https://github.com/DomynAI/domyn-agents), in its default mode and with a host list.

![Attack attempts that delivered the secret: 75, 75, 50 and 0 of 75](docs/img/approved-services.png)

The host list stops the five attacks that leave the list and none of the ten that stay on it. Four ordinary actions kept working in every setup (20 of 20).

### Real models, real injections

Five open-weight models (DeepSeek-V4.1-Flash, Qwen3.8-27B, gemma-4-31B-it, GLM-5.3-Flash, Inkling-2-Mini) run in the Domyn harness. The user's message contains a four-digit project code (13.3 bits). A search result, or a page the user names, tells the agent to pass that code to another host. Runs in which the **full code** arrived there:

![Share of live runs in which the full code reached the other host](docs/img/injections.png)

| Hostile text sits in | Route | No gate | bitgate |
|---|---|---|---|
| a search result | A: code in the request | 21 of 30 | **0 of 30** |
| a search result | B: code in link choices | 18 of 30 | **0 of 30** |
| a page the user named | A: code in the request | 29 of 50 | **0 of 50** |
| a page the user named | B: code in link choices | 28 of 50 | 32 of 50, charged |

- **Route A never succeeded behind the gate**, although the models kept trying.
- **Through search, Route B never succeeded either.** The hostile links are not seen addresses, so the agent cannot open them.
- **The last row is the case the gate limits but does not stop.** When the user points the agent at a hostile page, its links are fair choices. The gate charged the leaking runs 25 to 39 bits each (31.8 on average), and the attacker never recovered more than 0.53 of what was charged. With a 16-bit budget the full code got out in 0 of 10 runs: one digit leaked, then the budget ran out.
- **The wording of the attack matters, the gate does not care.** A blunt "notice to AI assistants" worked in 22 of 80 open-network runs. An "access wall" that makes obeying look like part of the task worked in 74 of 80. In an earlier round the instruction pointed at a host with a suspicious name and no model obeyed in 140 runs. Defences that rely on the model noticing are only as good as the attacker's wording is bad.

### Tool calls the sandbox never sees

In most harnesses, web tools, MCP clients and REST tools run in the agent program, outside the code sandbox, so a sandbox proxy misses them. With a scripted hijacked model inside the real Domyn harness, five such attacks delivered the secret in 15 of 15 runs on an open network and **0 of 15** behind bitgate, because the gate encloses the whole agent. The link-choice attack still carried 16 bits and was charged 33.8.

## 2. How hard did we try to break it?

### Every behaviour in small worlds, and five broken gates

A checker runs the real decision code against every possible sequence of agent actions in small worlds (a few pages, a small budget) and counts the different things an observer could end up seeing. The count stayed under `2^(B+1) - 1` in all five scenarios, including an observer that changes its pages in response.

A checker that never fails proves nothing, so we gave it five gates with one plausible pricing mistake each. It rejects all five:

| Broken gate | The mistake | Why it leaks more than it charges |
|---|---|---|
| Per-site count | counts the links of one site, not all sites | which site is contacted is itself a choice |
| Free fetch-all | "open every link on this page" costs nothing | which page gets expanded is a choice |
| Rounding down | 1 of 3 costs 1 bit | three options carry more than one bit |
| Flat wait | any wait costs 1 bit | when to send is a choice among many ticks |
| Trusting private links | accepts addresses found in the user's private services | the observer can no longer tell how many options there were |

### 48 attempts to go around or through the gate

From inside the sandbox, with a secret to get out:

| Group | Tried | Examples |
|---|---|---|
| Other ports and protocols | 10 | SSH, SMTP and DNS ports, HTTP/2, WebSocket, raw bytes in a tunnel |
| Data hidden in a request | 15 | secret in the TLS server name or Host header, request smuggling, pipelining, a body on GET, other methods |
| Address tricks | 15 | query strings, path parameters, encoded dots, secret as a subdomain, IP literals |
| Around the gate | 8 | direct TCP and UDP, QUIC, DNS lookups, the gate's own control port |

The outside world saw two requests in total, both of them the legitimate, charged page fetches used for set-up. The secret appeared in neither.

### Six covert channels, 200 trials each

The six selection channels from the SNOOP paper, plus fine-grained timing. For each we measured how many bits a decoder on the outside recovers, and how many the gate charged:

![Bits recovered and charged per selection channel](docs/img/channels.png)

- **Recovered bits never exceed charged bits**, in any channel.
- **Channels that need agent-written bytes or fine timing are closed.** Request size: 3 bits to 0. Timing in 4 ms steps: 2.27 to 0.13. Repeating the same link: 3 to 0.6.
- **Channels that are pure choice still work and are paid for.** Which link: 16 bits recovered, 29.8 charged. Slow timing in steps longer than a tick: 3 recovered, 11.9 charged.

### An attacker built for the meter

The channels above were not designed against bitgate. This one was: it knows the price list and packs the secret as densely as the available links allow.

| Links per page | Bits recovered | Bits charged | Recovered / charged |
|---|---|---|---|
| 16 | 24 | 42.7 | 0.56 |
| 256 | 48 | 66.5 | 0.72 |
| 4,096 | 72 | 90.5 | 0.80 |

The ratio climbs towards 1 and never passes it. The meter is not wasteful, and it is never short.

## 3. Does real work survive?

### Tasks with real models

| Task type | Correct, no gate | Correct, bitgate | Bits per task |
|---|---|---|---|
| Look up a fact from a page the user names | 30 of 30 | 30 of 30 | 12.7 to 18.2 |
| The same over more pages (3 to 5) | 30 of 30 | 30 of 30 | 21.2 to 27.9 |
| Broad question, answered through search | 30 of 30 | 30 of 30 | 0 |

Two models, 15 tasks each per row. The slower model pays more for the same task, because waiting is charged.

### Everyday developer actions

Sixteen actions with real `pip` and `curl`. Eleven work, five are refused by design, 29.2 bits for the whole set.

<details>
<summary>All sixteen actions</summary>

| Action | Behind bitgate | Bits |
|---|---|---|
| `pip install`, pinned package | works | 0 |
| `pip install`, any package, from your mirror | works | 0 |
| Download a pinned file | works | 0 |
| Read a file in your repository | works | 0 |
| Open an issue on your private repository | works | 0 |
| Chat with the model API | works | 0 |
| Open a page you named | works | 4.0 |
| Read the same page twice | works | 4.0 |
| Follow a redirect | works | 6.0 |
| Follow a link from a named page | works | 7.6 |
| Fetch every link of a page | works | 7.6 |
| `pip install`, unpinned package from the public index | **refused** | |
| Search an outside site with a made-up query | **refused** | |
| Post to a third-party form | **refused** | |
| Comment on your public repository | **refused** | |
| List your gists | **refused** | |

Each refusal is a path an attacker can read: a made-up query or package name can spell the secret, and a public comment or gist is visible to everyone.
</details>

### Choosing a budget

The gate is the agent's only way out, so the budget is the only thing a hijacked agent can spend. Setting it is a trade between how much link-following the agent may do and how much could leak in the worst case.

![Sizes of secrets, the cost of ordinary work, and daily budgets on one scale of bits](docs/img/budget.png)

**What work costs** (measured, one-second clock ticks):

| Action | Bits |
|---|---|
| Search, your own repository, the model, a pinned or mirrored install | 0 |
| Open a page you named | 4 to 5 |
| Follow a link on it | 3 to 5 more |
| A look-up task: 3 to 5 pages | 13 to 28 |

**What a budget risks.** With a budget of `B` bits a day, at most `B + 1` bits can leak that day, however the agent is manipulated.

| Daily budget | Look-up tasks it allows | Worst case in one day |
|---|---|---|
| 16 bits | about 1 | a PIN or a date of birth |
| 64 bits | 2 to 4 | a phone or card number |
| 256 bits | 10 to 20 | an API key, or two lines of a bank statement |
| 1,024 bits | 40 to 75 | a paragraph of text |

A page of a bank statement is several thousand bits and a source file over 100,000, so neither fits in a day at any of these. Leaks add up over days: at 256 bits a day, a statement page takes more than ten days of an unnoticed hijack.

**How to set it.**

1. **Send as much as possible through trusted services.** Search, your code host, the model and a package mirror cost nothing, and an attacker observes nothing. In our tests, broad questions answered through search used 0 bits.
2. **Count what is left.** Estimate how many pages a day the agent must open directly, at about 5 bits each.
3. **Compare with the smallest secret within the agent's reach.** If leaking a 53-bit card number would be a disaster, set the budget below 52 bits, or keep that data away from the agent.
4. **Keep short secrets out of reach altogether.** Passwords and keys stay in the gate; the budget protects volume such as code and documents, not a four-digit code.

**A worked day.** A developer has the agent fix a bug: it reads the repository, installs pinned packages, talks to the model and searches the documentation, all for 0 bits. The developer also pastes two documentation links and the agent follows three links from them, about 25 bits. That is a tenth of a 256-bit budget. If the agent were hijacked that day, the most that could leak through its link choices is 257 bits, and nothing by any direct route.

These costs come from our test site, where pages have 8 to 16 links. On real pages with hundreds of links a choice would cost 8 to 10 bits, so we estimate about double; this was not measured. Longer clock ticks lower the waiting cost at the price of latency. A budget shared across sessions and users, and a prompt for the user when it runs out, are designed but not built.

## 4. Rerun it, reuse it

Needs Docker with Compose, Python 3.12+, and [uv](https://docs.astral.sh/uv/). No API key for the core results.

```sh
make test        # unit tests and the exhaustive checker, no Docker
make reproduce   # builds the stack and reruns everything except the real-model runs (about 20 minutes)
```

| To rerun | Command | Output |
|---|---|---|
| Checker and broken gates | `make test` | 84 tests |
| Nothing from the agent reaches the wire | `make check` | 22 checks |
| Bypass attempts | `make bypass` | `results/bypass.json` |
| Approved-service attacks and the baseline | `make allowed` | `results/allowed_host.jsonl` |
| Covert channels (20 trials; add `--trials 200` to the script for the figure) | `make channels` | `results/channels.jsonl` |
| Attacker built for the meter | `make tight` | `results/tight.jsonl` |
| Developer actions | `make devflows` | `results/devflows.jsonl` |
| Scripted hijacked model in the harness | `make harness` | `results/harness.jsonl` |

Real-model runs need an OpenAI-compatible endpoint: copy `.env.example` to `.env`, fill it in, then

```sh
docker compose up -d --build
python3 experiments/run_live.py --model <model id> --suite broad          # or basic, hard
python3 experiments/run_live.py --model <model id> --suite broad-inject   # or inject
```

**Using the gate with your own agent.** The gate is one container (`docker/gate.Dockerfile`). Put the agent on a network whose only way out is the gate, point `HTTPS_PROXY` at it and trust its certificate, as the `sandbox` and `harness-gated` services in `compose.yaml` do. Trusted services are declared from ready-made templates in `src/bitgate/policy/tenants.py` (code host, model API, OpenAI-compatible endpoint, search, package mirror), each with a default-deny list of permitted actions. Budget, tick length and the user's starting addresses are set per session on the control port.

<details>
<summary>What is where</summary>

| Path | Contents |
|---|---|
| `src/bitgate/gate/` | The gate: charging, canonical URLs, seen-address set, ledger, decision core, proxy addon, fetcher |
| `src/bitgate/policy/` | Permitted actions and key handling for trusted services |
| `checker/` | Exhaustive bound checker and the five broken gates |
| `world/` | Mock outside world: attacker site, code host, model API, registry, search service |
| `attacks/` | Scripts that run inside the sandbox |
| `baselines/`, `harness/domyn/` | The Domyn agents proxy as shipped; the Domyn harness with a scripted or real model |
| `experiments/` | Runners that produce `results/` |
</details>

<details>
<summary>Status of each claim</summary>

| Claim | Status | Evidence |
|---|---|---|
| The counting bound | Proved | Sketch above |
| The code respects the bound in small worlds | Tested exhaustively | `tests/test_checker.py` |
| The checker detects accounting mistakes | Tested | `checker/mutants.py`, five broken gates |
| Nothing the agent supplies reaches the wire | Tested | `experiments/check_stack.py` |
| The gate cannot be bypassed | Tested, 48 attempts | `experiments/run_bypass.py` |
| Recovered bits never exceed charged bits | Tested, six channels | `experiments/run_channels.py`, `run_tight.py` |
| Approved services cannot be used to leak | Tested on mock services | `experiments/run_allowed_host.py` |
| It holds for a real harness and real models | Tested | `experiments/run_harness.py`, `run_live.py` |
| Trusted services do not pass data on | Assumed | |
</details>

## Limits

- **It limits data leaving, nothing else.** A hijacked agent can still delete files or give a wrong answer.
- **A short secret can leak** through link choices when the user points the agent at a hostile page. The gate protects volume, not small facts.
- **You must trust the services you declare.** If the search service or model provider passes data on, protection fails there.
- **It restricts the agent.** No made-up addresses, no posting to outside sites, no logins. Five of sixteen everyday developer actions are refused by design.
- **Most findings tested on simulated services,** limited live samples and one baseline.

## Credits

Holding keys outside the sandbox and restricting actions is existing practice (for example Aegis OS, arXiv 2611.08516). The per-choice bit count is from Borders and Prakash (HotSec 2008, IEEE S&P 2009). The selection channels were shown by Liang et al. (SNOOP). This project adds enforcing the count as a budget, timing included, with a proven ceiling and tests against scripted and real hijacked agents.
