PY := .venv/bin/python
ISO := $(PY) -I scripts/isolated.py
MODEL ?= qwen3:4b-instruct
# src/ on the path even if the editable install's .pth file is skipped
export PYTHONPATH := $(CURDIR)/src

.PHONY: setup models scan data kb retrieval-eval embed-compare baselines evals injection metrics demo test all clean

## one-time setup: venv, Python packages
setup:
	/opt/homebrew/bin/python3.13 -m venv .venv || python3 -m venv .venv
	$(PY) -m pip install --upgrade pip
	$(PY) -m pip install -e ".[dev,scan]"

## pull the local models (Ollama must be running: `ollama serve`)
models:
	ollama pull nomic-embed-text
	ollama pull $(MODEL)

## static scans of the sample app -> results/semgrep.json, results/pip-audit.json, results/findings.json
scan:
	./scripts/run_scanners.sh

## download CWE, KEV, OSV, EPSS -> data/raw/, then write dated snapshots -> data/snapshots/
data:
	./scripts/fetch_data.sh
	$(ISO) vulntriage.snapshots

## build the knowledge base: documents, embeddings, SQLite (FTS5 + sqlite-vec)
kb:
	$(ISO) vulntriage.kb
	$(PY) -m vulntriage.store

## retrieval evaluation (needs Ollama for query embeddings)
retrieval-eval:
	$(PY) -m vulntriage.eval_retrieval

## optional: the same retrieval eval with two other embedding models (one extra index each)
embed-compare:
	for m in all-minilm mxbai-embed-large; do \
	  ollama pull $$m && \
	  $(PY) -m vulntriage.store --model $$m --db data/kb/kb-$$m.sqlite && \
	  $(PY) -m vulntriage.eval_retrieval --db data/kb/kb-$$m.sqlite --out results/retrieval_eval_$$m.json || exit 1; \
	done

## triage metrics for the baselines and every finished run
metrics:
	$(PY) -m vulntriage.metrics
	-$(PY) -m vulntriage.injection score

## all LLM evaluations (about 1.5 to 2 hours on an M2 with 16 GB)
evals:
	TRIAGE_MODEL=$(MODEL) ./scripts/run_llm_evals.sh all

## only the prompt-injection runs
injection:
	TRIAGE_MODEL=$(MODEL) ./scripts/run_llm_evals.sh injection

## triage three findings and print the verdicts
demo:
	$(PY) -m vulntriage.agent "SG:stockroom/db.py:38" "SG:stockroom/db.py:25" "DEP:pyyaml:PYSEC-2020-96" --model $(MODEL)

test:
	$(PY) -m pytest -q

## everything from scratch
all: setup models scan data kb retrieval-eval evals metrics

clean:
	rm -rf build data/kb
