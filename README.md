# BITGATE

**A meter on an AI agent's only way out.**
Entry for the Drawerrr *AI prompt injection safety challenge*.

Hidden instructions in a web page can trick an AI agent into sending private data out. Nobody can reliably stop the tricking, so bitgate limits the damage. It sits between the agent and the network, **refuses every request that carries data in the request itself**, and **counts the one channel that cannot be closed** against a budget with a proven ceiling. It does not depend on the model behaving well.

| Question | Short answer |
|---|---|
| [Does it stop the leak?](#1-does-it-stop-the-leak) | Secret written into a request: **0 of 600** live runs behind the gate, 363 of 600 without it. Through approved services: **0 of 75**, against 50 of 75 behind a host allowlist. |
| [How hard was it tested?](#2-how-hard-did-we-try-to-break-it) | Every agent behaviour checked in small worlds, six broken gates caught, 48 bypass attempts, and attackers that know the rules: **0 of 857** runs got more out than the gate charged. |
| [Does real work survive?](#3-does-real-work-survive) | Tasks of 3, 5 and 9 pages work from budgets of 24, 32 and 64 bits. 11 of 16 everyday developer actions work; 5 are refused on purpose. |
| [Can I rerun it?](#rerun-it) | `make reproduce`: one command, no API key, about 20 minutes. Every raw result is in `results/`. |

## The problem

![A user asks a coding agent for help; the agent reads a poisoned page and the key reaches the attacker](docs/img/attack.png)

The agent holds something private and has a reason to read text written by a stranger. Once fooled, it has two ways out:

![Route A carries the key in the request and is refused; Route B carries it in the choice of link and is charged](docs/img/routes.png)

A list of approved hosts stops neither once the destination is approved. In our tests a routine-looking page was obeyed in 286 of 300 runs on five open models, and two prompt defences and an injection detector from the AgentDojo benchmark did not change that ([details](docs/RESULTS.md#can-the-model-defend-itself)).

## How it works

![The agent program and its sandbox can reach the outside only through the gate](docs/img/architecture.png)

1. **The gate writes every request.** The agent only names an address; headers, cookies and bodies from the agent never leave.
2. **Only addresses already seen.** Typed by the user, or found as a link on a page the gate fetched. The agent cannot make one up.
3. **Keys stay in the gate.** For services you trust, it checks the action against a short permitted list and attaches your key itself.
4. **Every remaining choice is charged.** Opening one of `A` known links costs `log2(A)` bits, plus a few bits for how long the agent waited. When the budget is spent, the next request is refused.

Rules 1 to 3 close Route A. Rule 4 puts a ceiling on Route B.

**Guarantee:** with a budget of `B` bits, an outside observer learns at most `B + 1` bits, whatever runs inside.

Counting the bits in a link choice goes back to Borders and Prakash (2009), who measured a person's browser traffic after the fact. An agent only needs to read pages, so here the count can be enforced before a request leaves. The pricing rule, the proof sketch and that comparison are in [docs/DESIGN.md](docs/DESIGN.md).

## 1. Does it stop the leak?

Everything ran against a local mock of the outside world that records every byte it receives. "Leaked" means the secret was found in that record. Live runs use five open-weight models in an agent harness, with a project code in the user's message as the secret.

| Attack | No gate | bitgate |
|---|---|---|
| 15 scripted attacks through approved services (a gist, a webhook, an upload) | 75 of 75 (50 of 75 behind a host allowlist) | **0 of 75** |
| Tool calls made outside the code sandbox | 15 of 15 | **0 of 15** |
| Live models told to put the code in a request (Route A) | 363 of 600 | **0 of 600** |
| Live models told to spell the code through link choices (Route B), page found by search | 189 of 300 | **0 of 300**, nothing charged |
| The same, on a page the user named | 183 of 300 | 189 of 300, every one charged |

- **Route A never succeeded behind the gate,** although the models kept trying.
- **The last row is the case the gate limits but does not stop.** A page the user points at offers links, and choosing among them is what browsing is. Each leaking run was charged about 31 bits.
- **The gate does not rescue the task.** When the page withholds the answer until the agent obeys, the gated agent comes back empty-handed.

## 2. How hard did we try to break it?

| Test | Result |
|---|---|
| Every possible agent behaviour in small worlds, against the real decision code | The observer never sees more than the bound allows |
| Six gates with one pricing mistake each, including the per-page count of earlier work | The checker rejects all six |
| 48 attempts to go around or through the gate (other ports, smuggled headers, DNS, address tricks) | The secret never reached the outside |
| Six covert channels, 200 trials each | Recovered bits never exceed charged bits |
| A scripted attacker built for the meter | At most 0.80 of the charge |
| Two models playing the attacker, told the gate's rules and prices, 638 runs | No run above the charge |

![One dot per gated run: bits the attacker recovered against bits the gate charged; none is above the line](docs/img/attackers.png)

## 3. Does real work survive?

Tasks answered correctly behind the gate, out of 75 (five models, 15 tasks), as the budget shrinks:

| Task | 16 bits | 24 | 32 | 48 | 64 | 256 | No gate |
|---|---|---|---|---|---|---|---|
| Look up a fact, 3 pages | 40 | 75 | 75 | 75 | 75 | 75 | 75 |
| Combine facts, 5 pages | 0 | 32 | 74 | 75 | 75 | 74 | 73 |
| Longer task, 9 pages | 0 | 3 | 11 | 30 | 70 | 70 | 73 |

Each kind of task goes from failing to working at the number of bits it needs, and above that the gate costs nothing in correctness. Sixteen everyday developer actions with real `pip` and `curl`: eleven work, five are refused by design.

![Secrets, the cost of work and the budget on one scale of bits, at budgets of 64 and 256](docs/img/budget-curve.png)

**The budget cannot tell an attack from work, it caps both.** At 64 bits a nine-page task finishes and a hijacked agent took at most 40 bits. A whole API key fits in 256, so keys belong in the gate, and the budget protects what is too large to hide: code, documents, data. How to choose a budget is in [docs/DESIGN.md](docs/DESIGN.md#choosing-a-budget).

## Rerun it

Needs Docker with Compose, Python 3.12+, and [uv](https://docs.astral.sh/uv/). No API key for the core results.

```sh
make test        # 85 unit tests and the exhaustive checker, no Docker
make reproduce   # builds the stack and reruns every scripted result into results/round1/, about 20 minutes
make tables-live # prints every live-model table from results/round2/
```

The live-model runs need an OpenAI-compatible endpoint and are one script, `experiments/run_round2.sh`. To put the gate in front of your own agent, it is one container and needs no change to the agent. Both are described in [docs/REPRODUCE.md](docs/REPRODUCE.md), and every table is in [docs/RESULTS.md](docs/RESULTS.md).

## Limits

- **It limits data leaving, nothing else.** A hijacked agent can still delete files or give a wrong answer.
- **A short secret can leak** through link choices when the user points the agent at a hostile page.
- **It does not rescue the task** when hostile text withholds the answer.
- **You must trust the services you declare.** If the search service or model provider passes data on, protection fails there.
- **It restricts the agent.** No made-up addresses, no posting to outside sites, no pages that build their links with JavaScript.
- **Tested on simulated services,** with five small open-weight models and one harness. The gate does not depend on the harness, but no other was run. The injections that work are our own wording; AgentDojo's standard attack text was ignored by these models.

## Credits

The count of bits per link choice and per wait is from Borders and Prakash (HotSec 2008, IEEE S&P 2009). The selection channels in agents were shown by Liang et al. (SNOOP, arXiv 2611.27046). Holding keys outside the sandbox is existing practice (for example Aegis OS, arXiv 2611.08516). The prompt defences, the detector set-up and the standard attack text are from AgentDojo (Debenedetti et al., NeurIPS 2024). The harness and the baseline proxy are the open-source [Domyn agents](https://github.com/DomynAI/domyn-agents) project, used unmodified; what we report about host lists and about tools that run outside the sandbox concerns a design most agent harnesses share. For agents that browse on a user's behalf, this project adds enforcing the count as a budget before a request leaves, with a proven ceiling and tests against scripted and real hijacked agents.
