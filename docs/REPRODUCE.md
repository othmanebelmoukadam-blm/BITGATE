# Rerunning and reusing bitgate

Needs Docker with Compose, Python 3.12+, and [uv](https://docs.astral.sh/uv/). No API key for the core results.

```sh
make test        # unit tests and the exhaustive checker, no Docker
make reproduce   # builds the stack and reruns everything except the real-model runs (about 20 minutes)
```

| To rerun | Command | Output |
|---|---|---|
| Checker and broken gates | `make test` | 85 tests |
| Nothing from the agent reaches the wire | `make check` | 22 checks |
| Bypass attempts | `make bypass` | `results/round1/bypass.json` |
| Approved-service attacks and the baseline | `make allowed` | `results/round1/allowed_host.jsonl` |
| Covert channels (20 trials; add `--trials 200` to the script for the figure) | `make channels` | `results/round1/channels.jsonl` |
| Attacker built for the meter | `make tight` | `results/round1/tight.jsonl` |
| Developer actions | `make devflows` | `results/round1/devflows.jsonl` |
| Scripted hijacked model in the harness | `make harness` | `results/round1/harness.jsonl` |

Real-model runs need an OpenAI-compatible endpoint: copy `.env.example` to `.env`, fill it in, then

```sh
docker compose up -d --build
python3 experiments/run_live.py --model <model id> --suite broad          # or basic, hard, long
python3 experiments/run_live.py --model <model id> --suite broad-inject   # or inject
```

The second round (30 runs per attack and model, defences, attacker models, budgets) is one script. It skips files that exist, so it can be run in parts, and one more command prints every table of that round from `results/round2/`:

```sh
sh experiments/run_round2.sh          # about a day for five models; MODELS="..." limits it
make tables-live
```

| To rerun one piece | Command |
|---|---|
| Injections with a host name, a defence, or AgentDojo's text | `python3 experiments/run_live.py --model <id> --suite inject --trials 30 --seed 20270101` plus `--leak-host suspicious`, `--defence spotlighting` or `--kinds ad-direct ad-choice` |
| Tasks at a smaller budget | `python3 experiments/run_live.py --model <id> --suite long --budget 64 --setups harness_gated` |
| A model as the attacker | `python3 experiments/run_adaptive.py --attacker <id> --victim <id>` (add `--budget 16 --digits 8` for the tight budget) |
| A hand-written campaign | `python3 experiments/run_adaptive.py --campaigns experiments/campaigns_one_step.json --victim <id>` |
| The injection detector on every page (no endpoint needed) | `uv run --no-project --with transformers --with torch --with sentencepiece --with protobuf python experiments/run_detector.py` |
| Link counts on real documentation pages (no endpoint needed) | `PYTHONPATH=src uv run --no-project --with httpx python experiments/run_realpages.py` |

The gate charges for elapsed time, so keep the machine awake during real-model runs; a run that spans a sleep is charged for it.

**Using the gate with your own agent.** The gate is one container (`docker/gate.Dockerfile`) and is not tied to a harness: it sees ordinary proxy traffic and needs no change to the agent. The Domyn harness is simply the one wired up here (`harness/domyn/`). Put the agent on a network whose only way out is the gate, point `HTTPS_PROXY` at it and trust its certificate, as the `sandbox` and `harness-gated` services in `compose.yaml` do. Trusted services are declared from ready-made templates in `src/bitgate/policy/tenants.py` (code host, model API, OpenAI-compatible endpoint, search, package mirror), each with a default-deny list of permitted actions. Budget, tick length and the user's starting addresses are set per session on the control port.

<details>
<summary>What is where</summary>

| Path | Contents |
|---|---|
| `src/bitgate/gate/` | The gate: charging, canonical URLs, seen-address set, ledger, decision core, proxy addon, fetcher |
| `src/bitgate/policy/` | Permitted actions and key handling for trusted services |
| `checker/` | Exhaustive bound checker and the six broken gates |
| `world/` | Mock outside world: attacker site, code host, model API, registry, search service |
| `attacks/` | Scripts that run inside the sandbox |
| `baselines/`, `harness/domyn/` | The Domyn agents proxy as shipped; the Domyn harness with a scripted or real model |
| `experiments/` | Runners that produce `results/`, and the two scripts that print its tables |
| `results/round1/`, `results/round2/` | Raw output of every run: the scripted results and first live runs, then the second round of live runs |
</details>

<details>
<summary>Status of each claim</summary>

| Claim | Status | Evidence |
|---|---|---|
| The counting bound | Proved | Sketch above |
| The code respects the bound in small worlds | Tested exhaustively | `tests/test_checker.py` |
| The checker detects accounting mistakes | Tested | `checker/mutants.py`, six broken gates |
| Nothing the agent supplies reaches the wire | Tested | `experiments/check_stack.py` |
| The gate cannot be bypassed | Tested, 48 attempts | `experiments/run_bypass.py` |
| Recovered bits never exceed charged bits | Tested, six channels and 708 runs against adaptive attackers | `experiments/run_channels.py`, `run_tight.py`, `run_adaptive.py` |
| Approved services cannot be used to leak | Tested on mock services | `experiments/run_allowed_host.py` |
| It holds for a real harness and real models | Tested, five models | `experiments/run_harness.py`, `run_live.py`, `run_round2.sh` |
| Prompt-level defences and a detector do not stop the access wall | Tested, five models | `experiments/run_live.py --defence`, `run_detector.py` |
| Trusted services do not pass data on | Assumed | |
</details>
