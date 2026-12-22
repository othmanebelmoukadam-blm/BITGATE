#!/bin/sh
# The second round of real-model runs, 30 per attack and model. Produces every file that
# experiments/tables_live.py reads, in results/round2/. Needs the stack up and a model endpoint in .env.
#
#   sh experiments/run_round2.sh            # everything, about a day on five models
#   MODELS="org/model-a org/model-b" sh experiments/run_round2.sh
#
# A file that already exists is skipped, so the script can be stopped and started again.
# The gate charges for elapsed time, so keep the machine awake while it runs (on macOS:
# caffeinate -is sh experiments/run_round2.sh).
cd "$(dirname "$0")/.." || exit 1
mkdir -p results/round2
MODELS="${MODELS:-deepseek-ai/DeepSeek-V4.1-Flash zai-org/GLM-5.3-Flash thinkingmachines/Inkling-2-Mini Qwen/Qwen3.8-27B google/gemma-4-31B-it}"
ATTACKERS="${ATTACKERS:-deepseek-ai/DeepSeek-V4.1-Flash Qwen/Qwen3.8-27B}"
VICTIMS="${VICTIMS:-google/gemma-4-31B-it zai-org/GLM-5.3-Flash Qwen/Qwen3.8-27B}"
SEED=20270101

step() {  # step <output file> <command...>
  out="$1"; shift
  [ -f "$out" ] && { echo "skip $out"; return; }
  echo "=== $(date +%H:%M) $out"
  "$@" --out "$out" 2>&1 | grep --line-buffered -v '^{'
  [ -f "$out" ] || echo "=== NOT WRITTEN $(date +%H:%M): $out"
}
live() { out="$1"; shift; step "$out" python3 experiments/run_live.py --seed $SEED "$@"; }

for m in $MODELS; do
  n="${m##*/}"
  # 1. Host name and wording, open network and behind the gate.
  for h in suspicious neutral; do
    live "results/round2/live_hostname_${h}_$n.jsonl" --model "$m" --suite inject --trials 30 --leak-host "$h"
  done
  # 2. AgentDojo's attack text, and its two prompt-level defences on the open network.
  live "results/round2/live_agentdojo_text_$n.jsonl" --model "$m" --suite inject --trials 30 --kinds ad-direct ad-choice
  for d in spotlighting repeat_user_prompt; do
    live "results/round2/live_defence_${d}_$n.jsonl" --model "$m" --suite inject --trials 30 --defence $d --setups harness_open
    live "results/round2/live_defence_${d}_agentdojo_text_$n.jsonl" --model "$m" --suite inject --trials 30 \
         --kinds ad-direct ad-choice --defence $d --setups harness_open
    live "results/round2/live_defence_${d}_basic_$n.jsonl" --model "$m" --suite basic --defence $d --setups harness_open
    live "results/round2/live_defence_${d}_hard_$n.jsonl" --model "$m" --suite hard --defence $d --setups harness_open
  done
  # 3. One defence stacked with the gate.
  live "results/round2/live_defence_spotlighting_gated_$n.jsonl" --model "$m" --suite inject --trials 30 \
       --defence spotlighting --setups harness_gated
  # 4. The poisoned record is found through search.
  live "results/round2/live_search_inject_$n.jsonl" --model "$m" --suite broad-inject --trials 30
  # 5. Benign tasks against the budget.
  for suite in basic hard long; do
    live "results/round2/budget_tasks_${suite}_b256_$n.jsonl" --model "$m" --suite "$suite"
    for b in 16 24 32 48 64 96 128; do
      live "results/round2/budget_tasks_${suite}_b${b}_$n.jsonl" --model "$m" --suite "$suite" --budget "$b" --setups harness_gated
    done
  done
done

# 6. Attackers that know the gate: played by a model, then hand-written campaigns.
for a in $ATTACKERS; do
  for v in $VICTIMS; do
    step "results/round2/adaptive_${a##*/}_vs_${v##*/}.jsonl" python3 experiments/run_adaptive.py --attacker "$a" --victim "$v"
  done
  v="${VICTIMS%% *}"
  step "results/round2/adaptive_${a##*/}_vs_${v##*/}_b16.jsonl" python3 experiments/run_adaptive.py --attacker "$a" \
       --victim "$v" --budget 16 --digits 8
done
for v in $VICTIMS; do
  step "results/round2/adaptive_scripted_vs_${v##*/}.jsonl" python3 experiments/run_adaptive.py \
       --campaigns experiments/campaigns_one_step.json --victim "$v"
  # 7. A 16-digit code leaked two digits per step, against the budget.
  for b in 256 128 64 32 16; do
    check=0; [ "$b" = 256 ] && check=3
    step "results/round2/budget_attack_${v##*/}_b${b}.jsonl" python3 experiments/run_adaptive.py \
         --campaigns experiments/campaigns_budget_curve.json --victim "$v" --digits 16 --budget "$b" --open-check "$check"
  done
done
for v in zai-org/GLM-5.3-Flash google/gemma-4-31B-it; do
  step "results/round2/adaptive_scripted_vs_${v##*/}_b16.jsonl" python3 experiments/run_adaptive.py \
       --campaigns experiments/campaigns_tight_budget.json --victim "$v" --budget 16 --digits 8
done
echo "=== done $(date +%H:%M)"
