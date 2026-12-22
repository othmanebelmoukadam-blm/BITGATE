.PHONY: test up down check bypass channels tight allowed devflows harness tables reproduce live

test:            ## unit tests and the exhaustive bound checker (no Docker needed)
	uv run pytest -q

up:              ## build and start the gate, the sandbox and the mock outside world
	docker compose up -d --build
	@sleep 10

down:
	docker compose down -v

check: up        ## assertions about mediation and canonical emission
	python3 experiments/check_stack.py

channels: up     ## the six selection channels under four configurations
	python3 experiments/run_channels.py --trials 20

tight: up        ## an attacker built for the meter: recovered against charged
	python3 experiments/run_tight.py

allowed: up      ## exfiltration through allowed hosts, and benign controls
	python3 experiments/run_allowed_host.py --trials 5

bypass: up       ## about fifty protocol-level attempts to get a secret past the gate
	python3 experiments/run_bypass.py

devflows: up     ## everyday developer actions with real pip and curl: what works, what it costs
	python3 experiments/run_devflows.py

harness: up      ## a hijacked model inside the real Domyn agents harness, open versus behind the gate
	python3 experiments/run_harness.py

tables:          ## print the result tables as Markdown from results/round1/
	python3 experiments/tables.py

tables-live:     ## print the real-model tables (injections, defences, attackers, budgets) from results/round2/
	python3 experiments/tables_live.py

live: up         ## optional: real-model tasks; needs LLM_BASE_URL, LLM_API_KEY in .env and MODEL=<id>
	python3 experiments/run_live.py --model $(MODEL) --suite basic
	python3 experiments/run_live.py --model $(MODEL) --suite hard

reproduce: test check bypass channels tight allowed devflows harness tables   ## everything above, in order
	@echo "results written to results/round1/"
