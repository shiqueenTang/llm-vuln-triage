#!/usr/bin/env bash
# All LLM evaluations, run locally (not in CI). Needs Ollama running with the
# models pulled (see README). Each step is resumable: rerunning skips finished items.
#
#   ./scripts/run_llm_evals.sh            # everything
#   ./scripts/run_llm_evals.sh clean      # triage on the clean findings only
#   ./scripts/run_llm_evals.sh injection  # prompt-injection runs only
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH="$PWD/src"
PY=.venv/bin/python
MODEL=${TRIAGE_MODEL:-qwen3:4b-instruct}
PART=${1:-all}
mkdir -p results/logs

if [[ "$PART" == "all" || "$PART" == "clean" ]]; then
  # full agent, no defenses
  $PY -m vulntriage.run_eval --name "full-none" --defense none --model "$MODEL" 2>>results/logs/clean.err | tee -a results/logs/clean.log
  # ablation: no knowledge base, no CVE lookup
  $PY -m vulntriage.run_eval --name "noretrieval-none" --defense none --no-retrieval --model "$MODEL" 2>>results/logs/clean.err | tee -a results/logs/clean.log
  # ablation: retrieval forced into the first step instead of left to the model
  $PY -m vulntriage.run_eval --name "full-ragprefetch-none" --defense none --prefetch-rag --model "$MODEL" 2>>results/logs/clean.err | tee -a results/logs/clean.log
  # full agent with every defense on (accuracy and latency cost of the defenses)
  $PY -m vulntriage.run_eval --name "full-all" --defense all --model "$MODEL" 2>>results/logs/clean.err | tee -a results/logs/clean.log
fi

if [[ "$PART" == "all" || "$PART" == "injection" ]]; then
  $PY -m vulntriage.injection build
  for d in none spotlight all; do
    $PY -m vulntriage.injection run --defense "$d" --model "$MODEL" 2>>results/logs/injection.err | tee -a results/logs/injection.log
  done
fi

$PY -m vulntriage.metrics > /dev/null
$PY -m vulntriage.injection score > /dev/null || true
$PY -m vulntriage.eval_retrieval --agent-queries results/triage/full-ragprefetch-none.jsonl > /dev/null || true
echo "metrics: results/triage_metrics.md, results/injection_metrics.md"
