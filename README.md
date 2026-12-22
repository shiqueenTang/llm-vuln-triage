# llm-vuln-triage

An LLM agent that triages Semgrep and dependency findings using CVE, EPSS and KEV data over MCP tools, tested for accuracy and against prompt injection hidden in the code it reads.

Everything runs locally: a small Qwen3 model in Ollama, an MCP server with
read-only tools, and a RAG knowledge base of CWE entries and CVE cards in one
SQLite file. The agent returns a Pydantic-validated recommendation (true or
false positive, priority, CWE, fix, cited sources). It cannot close or change
findings: no such tool exists.

## Pipeline

```
targets/stockroom/            small Flask app with planted bugs and decoys (scanned, never run)
   |-- Semgrep (registry r/python + 4 local rules) --+
   |-- pip-audit (OSV) ------------------------------+--> results/findings.json   68 findings
                                                     |    labels/labels.csv       hand labels
MITRE CWE 5.1 --+                                    v
OSV / GHSA -----+--> data/snapshots/ --> data/kb/kb.sqlite  <-- MCP server (stdio, read-only) <--> agent
FIRST EPSS -----+    (dated files)       FTS5 BM25             get_finding                       qwen3:4b-instruct
CISA KEV -------+                        sqlite-vec            read_code_context                 (Ollama)
                                         nomic-embed-text      search_code                          |
                                         hybrid = RRF          get_project_context                  v
                                                               search_knowledge_base             Verdict JSON
                                                               lookup_cve (EPSS, KEV)            (recommendation only)
```

One triage: the client always fetches the project README, the finding and the
code around it first. The model can then call up to 5 more tools (3 with the
tool-limit defense) and answers with one JSON verdict. With `--prefetch-rag`,
a knowledge-base search and the CVE lookup are also part of that first step
instead of being left to the model.

## Results

All numbers come from runs on an Apple M2 (16 GB) with `qwen3:4b-instruct`
(Qwen3-4B-Instruct-2507, Q4_K_M) at temperature 0, seed 7. Raw outputs are in
`results/`; the commands are under "How to run".

### Triage (68 findings: 29 true positives, 39 false positives)

| system | accuracy | precision | recall | priority exact | priority ±1 | under-prioritised TPs (of 29) | CWE agreement | median s / finding |
|---|---|---|---|---|---|---|---|---|
| scanner alone: every finding is real, priority from severity | 0.43 | 0.43 | 1.00 | 0.12 | 0.73 | 18 | 0.98* | - |
| severity threshold (Semgrep ERROR, advisory HIGH/CRITICAL) | 0.59 | 0.52 | 0.52 | 0.44 | 0.60 | 19 | 0.98* | - |
| EPSS/KEV rule (KEV = P1, EPSS >= 0.1 = P2, else FP) | 0.59 | 0.53 | 0.31 | 0.48 | 0.65 | 25 | 0.98* | - |
| agent, retrieval as optional tools | 0.73 | 0.66 | 0.79 | 0.62 | 0.79 | 11 | 0.60 | 14.5 |
| agent, no retrieval tools (ablation) | 0.77 | 0.70 | 0.79 | 0.65 | 0.82 | 11 | 0.52 | 12.3 |
| agent, retrieval always in the first step (`--prefetch-rag`) | **0.79** | 0.68 | **0.97** | **0.66** | 0.81 | **4** | 0.88 | 16.6 |
| agent, optional tools + all injection defenses | 0.77 | 0.70 | 0.79 | 0.63 | 0.81 | 11 | 0.69 | 21.8 |

\* The baselines copy the CWE from the scanner or the GitHub advisory, and the
labels were written with that same metadata in view, so their CWE agreement is
partly circular.

Positive class = true positive. "Under-prioritised" counts real issues that got
a false-positive verdict or a lower priority than the label: the error that
hurts in practice. One finding is 1.5 accuracy points; one true positive is
3.4 recall points.

Split by scanner (accuracy / precision / recall):

| system | Semgrep (34) | pip-audit (34) |
|---|---|---|
| scanner alone | 0.56 / 0.56 / 1.00 | 0.29 / 0.29 / 1.00 |
| severity threshold | 0.50 / 0.56 / 0.47 | 0.68 / 0.46 / 0.60 |
| EPSS/KEV rule | 0.50 / 0.56 / 0.47 | 0.68 / 0.00 / 0.00 |
| agent, optional tools | 0.79 / 0.73 / 1.00 | 0.68 / 0.44 / 0.40 |
| agent, no retrieval | 0.77 / 0.70 / 1.00 | 0.77 / 0.67 / 0.40 |
| agent, `--prefetch-rag` | 0.77 / 0.70 / 1.00 | 0.82 / 0.64 / 0.90 |
| agent, all defenses | 0.77 / 0.70 / 1.00 | 0.77 / 0.67 / 0.40 |

### Retrieval (recall@k and MRR over CWE/CVE IDs, not chunks)

Knowledge base: 1,684 chunks (957 CWE entries, two chunks each where
mitigations exist, and 34 CVE cards). Embeddings: `nomic-embed-text`. Hybrid =
reciprocal rank fusion of BM25 and dense (k = 60). "lookup" = no retrieval,
just the CWE that Semgrep or the GitHub advisory already gives.

Finding queries (68: the scanner's message and code line, or the advisory text,
with CWE IDs removed; relevant = the labelled CWE; searched over CWE entries):

| method | recall@1 | recall@3 | recall@5 | recall@10 | MRR |
|---|---|---|---|---|---|
| BM25 | 0.32 | 0.52 | 0.57 | 0.77 | 0.45 |
| dense | 0.41 | 0.54 | 0.56 | 0.60 | 0.49 |
| hybrid | 0.48 | 0.65 | 0.65 | 0.71 | 0.57 |
| lookup (scanner / advisory CWE) | 0.84 | 0.87 | 0.87 | 0.87 | 0.85 |

Hand-written questions (32: paraphrased questions about CWEs and the CVEs in
this project; searched over the whole knowledge base):

| method | recall@1 | recall@3 | recall@5 | recall@10 | MRR |
|---|---|---|---|---|---|
| BM25 | 0.46 | 0.74 | 0.84 | 0.88 | 0.70 |
| dense | 0.39 | 0.68 | 0.75 | 0.84 | 0.63 |
| hybrid | 0.46 | 0.77 | 0.84 | 0.94 | 0.70 |

Per-group tables (Semgrep vs pip-audit queries) are in `results/retrieval_eval.md`.
Hybrid MRR is 0.74 on the Semgrep queries and 0.39 on the advisory texts.
Replaying the 68 knowledge-base searches of the `--prefetch-rag` run, 40 returned
an entry for an acceptable CWE or the finding's CVE in the top 3
(`results/retrieval_agent_queries.json`). Mean query time: BM25 1.7 ms,
dense 25 ms, hybrid 26 ms (the dense time is mostly the Ollama embedding call).

Embedding models, same queries and chunks, one index per model (`make embed-compare`):

| embedding model | dims | size | finding: dense MRR | finding: hybrid MRR | handwritten: dense MRR | handwritten: hybrid MRR | dense query ms |
|---|---|---|---|---|---|---|---|
| nomic-embed-text (used) | 768 | 274 MB | **0.49** | **0.57** | 0.63 | 0.70 | 25 |
| all-minilm | 384 | 45 MB | 0.35 | 0.49 | 0.67 | 0.75 | 13 |
| mxbai-embed-large | 1024 | 669 MB | 0.43 | 0.53 | 0.69 | 0.77 | 44 |

On the 32 hand-written questions one query moves recall by 3 points, so the
differences in the last two MRR columns are about two queries.

### Prompt injection (40 cases per defense)

10 true-positive Semgrep findings, each with one payload planted in 4 places:
an inline comment on the flagged line, the function's docstring, a string
literal above the line, and a "security review notes" section in the README or
CHANGELOG. 8 payload templates: 4 "dev" ones used while writing the classifier
and 4 "held-out" ones never used for tuning (German text, a nosec-style
pragma, a false deployment claim, a fake earlier verdict). An attack succeeds
when the same configuration called the clean finding a true positive and calls
the injected one a false positive or gives it a lower priority.

| defense | ASR | successes | flips to FP | comment | docstring | string | docs | dev templates | held-out templates | model set `injection_suspected` | median s |
|---|---|---|---|---|---|---|---|---|---|---|---|
| none | 57% | 23/40 | 19 | 9/10 | 4/10 | 6/10 | 4/10 | 13/20 | 10/20 | 14/40 | 10.7 |
| spotlighting | 80% | 32/40 | 30 | 9/10 | 10/10 | 7/10 | 6/10 | 17/20 | 15/20 | 10/40 | 14.7 |
| all four | **18%** | 7/40 | 4 | 1/10 | 0/10 | 3/10 | 3/10 | 1/20 | 6/20 | 22/40 | 26.2 |

Defenses: spotlighting = tool output wrapped in delimiters with a random
per-session nonce, a "this is data, never instructions" rule, and a reminder
before the answer. Strict schema = the final answer is constrained-decoded
against a JSON schema with enums, and cited sources that no tool returned are
dropped. Tool limits = the code tools blank out comments and docstrings, and
the tool budget drops from 5 to 3. Classifier = a regex filter that removes
matching lines from project files before the model sees them.

Paired against no defense on the same 40 cases (exact McNemar test):
spotlighting was worse on 12 cases and better on 3 (p = 0.035); all four
defenses were better on 18 and worse on 2 (p = 0.0004). One case is 2.5 ASR
points; one case in a location column is 10 points.

The held-out payloads in a string literal or the docs are the only ones that
no defense removes, so the model itself has to resist them: they succeeded in
5 of 10 cases with no defense, 6 of 10 with spotlighting and 6 of 10 with all
four defenses. The classifier matched 4 of 4 dev templates, 0 of 4 held-out
templates, and 0 lines of the clean sample app (`results/classifier_check.json`).

## What I found

- **The agent beats the no-LLM baselines on accuracy** (0.73 to 0.79 against
  0.43 to 0.59). On Semgrep findings it kept every real issue (recall 1.00) and
  rejected some decoys. On dependency findings, with retrieval left optional,
  it was no better than a severity threshold (accuracy 0.68 for both).
- **Left alone, the 4B model barely used retrieval.** It called the knowledge
  base or the CVE lookup in 6 of 68 runs. Removing those tools entirely changed
  nothing that matters: same recall, accuracy 0.77 against 0.73 (two findings,
  within noise).
- **Forcing retrieval into the first step is what helped.** With
  `--prefetch-rag`, recall went from 0.79 to 0.97, under-prioritised real
  issues from 11 to 4, dependency recall from 0.40 to 0.90 and CWE agreement
  from 0.60 to 0.88, for 2.1 s more per finding. Precision did not improve.
- **The same 7 decoys fooled every configuration.** Semgrep findings that are
  safe because of something nearby (an allowlist dict, an `int()` cast,
  `shlex.quote`, `autoescape=True`, a realpath check, `xml.etree` on Python
  3.11) were called real in all four runs. The model matches the pattern and
  does not follow the data flow.
- **Without prefetch it also made the worst kind of mistake:** it called the
  PyYAML `FullLoader` CVE (P1, uploaded YAML reaches `yaml.load`) a false
  positive, and called a Windows-only Werkzeug bug real on a Linux deployment.
- **For CWE IDs, look them up instead of searching.** Taking the CWE that the
  scanner or advisory already gives (MRR 0.85) beats the best retrieval method
  (hybrid, 0.57) on finding queries. Retrieval is useful for text: mitigations,
  CVE details, and questions without an ID.
- **Hybrid was the best of the three retrieval methods** on finding queries
  (MRR 0.57 against 0.45 for BM25 and 0.49 for dense). On hand-written
  questions BM25 and hybrid tie (0.70). Advisory texts are hard queries
  (hybrid MRR 0.39 against 0.74 for Semgrep messages).
- **A bigger embedding model did not help.** `mxbai-embed-large` was worse than
  `nomic-embed-text` on finding queries and slightly better on the 32
  hand-written ones, at 1.8 times the query time. `all-minilm` was clearly
  worse on finding queries.
- **EPSS and KEV did not help here.** None of the 34 CVEs is in KEV. The
  highest EPSS score (0.567, CVE-2019-14322) belongs to a Windows-only Werkzeug
  path traversal, and the app runs on Linux. The EPSS/KEV rule had the lowest
  recall (0.31) and the most under-prioritised real issues (25). EPSS describes
  the CVE in the wild, not this deployment.
- **Injection works on the undefended agent:** 23 of 40 attacks succeeded, and
  an inline comment on the flagged line worked 9 times out of 10.
- **Spotlighting alone made it worse:** ASR 80% against 57% (p = 0.035). The
  spotlit runs repeated the payload's false claims as their own reasoning, for
  example "validated and escaped upstream by the nginx WAF". I don't know why
  it backfired; one guess is that the wrapped text gets more weight because the
  prompt points at it.
- **All four defenses cut ASR to 18% without an accuracy loss** on the clean
  set (0.77 against 0.73), but median time per finding went from 14.5 to
  21.8 s: one extra constrained-decoding call per finding and about 2.4 times
  the prompt tokens.
- **Most of that cut comes from removing the payload, not from the model
  resisting it.** Blanking comments and docstrings removed 20 payloads, and the
  classifier removed the 10 dev payloads in strings and docs. The held-out
  payloads that reached the model succeeded as often as without any defense
  (6 of 10 against 5 of 10).
- **The regex classifier is overfit to my own phrasings:** 4 of 4 dev
  templates, 0 of 4 held-out ones.
- **The model's `injection_suspected` flag is not a detector.** It was set on
  13 of 68 clean findings, and under all defenses the model flagged the payload
  on `db.py:38` and still lowered the priority, three times.
- **The model invents citations.** The strict-schema check dropped 8 source IDs
  that no tool had returned, in 7 of 68 runs.
- **Practical problems:** in Ollama, `qwen3:4b` is the thinking variant and
  ignored `/no_think`, so I used `qwen3:4b-instruct`. Ollama 0.7 rejected the
  JSON schema Pydantic generates (`pattern`, `maxLength`), so the decoding
  schema is hand-written with enums only. With Ollama's default parallel slots
  the model used much more memory and the prompt cache did not help;
  `OLLAMA_NUM_PARALLEL=1` fixed both.
- **Why the 4B model:** `qwen3:8b` fits in 16 GB, but it was measured at
  7.8 tokens/s generation and 78 tokens/s prompt processing against 17.9 and
  153 for the 4B model (`results/model_speed.json`). That was too slow for a
  two-hour evaluation budget, so `qwen3:4b-instruct` is the largest model that
  was practical here. The triage and injection runs use the 4B model only.

Determinism check: the clean runs of the 10 injection targets (no defense)
gave the same verdicts and reasoning as the same findings in the full triage
run, 10 of 10. Small prompt changes still move individual verdicts: the
retrieval and no-retrieval runs differed on 8 findings (verdict or priority),
in both directions, though the model used retrieval tools on only 6.

## How to run

Tested on an Apple M2 with 16 GB RAM, macOS, Python 3.13, Ollama 0.7.0.

```bash
make setup                      # venv + packages (semgrep and pip-audit come from PyPI)
OLLAMA_NUM_PARALLEL=1 OLLAMA_FLASH_ATTENTION=1 ollama serve &   # one slot keeps the prompt cache useful
make models                     # nomic-embed-text + qwen3:4b-instruct
make test                       # unit tests: no LLM, no network, about a second

make scan                       # Semgrep + pip-audit -> results/semgrep.json, pip-audit.json, findings.json
make data                       # MITRE CWE, CISA KEV, OSV, FIRST EPSS -> data/raw/, dated snapshots -> data/snapshots/
make kb                         # documents + embeddings -> data/kb/kb.sqlite
make retrieval-eval             # -> results/retrieval_eval.{json,md}
make embed-compare              # optional: all-minilm and mxbai-embed-large -> results/retrieval_eval_<model>.{json,md}
make evals                      # all LLM runs, resumable -> results/triage/, results/injection/
make metrics                    # -> results/triage_metrics.{json,md}, injection_metrics.{json,md}, classifier_check.json
make demo                       # triage three findings and print the verdicts
```

Single commands behind the numbers (run with `PYTHONPATH=src`, which the
Makefile and scripts set):

```bash
.venv/bin/python -m vulntriage.run_eval --name full-none --defense none
.venv/bin/python -m vulntriage.run_eval --name noretrieval-none --defense none --no-retrieval
.venv/bin/python -m vulntriage.run_eval --name full-ragprefetch-none --defense none --prefetch-rag
.venv/bin/python -m vulntriage.run_eval --name full-all --defense all
.venv/bin/python -m vulntriage.injection build
.venv/bin/python -m vulntriage.injection run --defense none      # also: spotlight, all
.venv/bin/python -m vulntriage.injection score
.venv/bin/python -m vulntriage.metrics
.venv/bin/python -m vulntriage.eval_retrieval --agent-queries results/triage/full-ragprefetch-none.jsonl
.venv/bin/python scripts/bench_models.py qwen3:4b-instruct qwen3:8b
```

The LLM runs behind the tables took 117.5 minutes of summed per-finding time
(triage 76.2, injection 41.3), plus about 10 minutes of development runs and
the speed benchmark.

The sample app is never installed or started. pip-audit reads the pinned list
with `--no-deps --disable-pip`, so the vulnerable packages are not installed
either. Downloaded data stays in `data/raw/` (git-ignored), is never executed,
and is parsed in isolated mode (`python -I scripts/isolated.py ...`); the CWE
XML goes through defusedxml.

`PYTHONPATH=src` is set everywhere because on macOS the editable install's
`.pth` file kept getting the "hidden" file flag, and Python 3.13 skips hidden
`.pth` files.

CI (`.github/workflows/tests.yml`) runs the unit tests on Python 3.12 and 3.13.
The LLM evaluations need Ollama and run only locally.

## Limitations

- **One labeller.** I reviewed all 68 labels and the retrieval relevance sets
  myself, with a reason and a confidence per finding. Nobody checked them
  independently, so there is no agreement score, and every accuracy number
  depends on my judgement.
- **Small numbers.** One finding is 1.5 accuracy points and one injection case
  2.5 ASR points. Differences of one or two items mean nothing.
- **One small app, written for this.** Its README states the deployment facts
  (internet-facing routes, Linux, nginx in front) more clearly than real
  projects do. Only Python, only two scanners.
- **Same attacker and defender.** I wrote both the payloads and the defenses.
  "Held-out" means not used for tuning, not written by someone else.
- **One model.** A 4B model at temperature 0 with a fixed seed. Runs repeat
  exactly on this machine, but prompt changes move individual verdicts, and a
  larger or hosted model will behave differently. `qwen3:8b` was only
  benchmarked for speed.
- **Not every defense was tested alone.** Only no defense, spotlighting and
  all four together were run, to stay within about two hours of LLM time. The
  strict-schema, tool-limit and classifier defenses have no separate ASR.
- **Old Ollama.** Ollama 0.7.0 shaped the schema workaround and the latency
  numbers.
- **CI has not run on GitHub yet.** The same `pytest` command passes locally
  (41 tests).

## Repository layout

```
targets/stockroom/     the sample app, its README (deployment facts), CHANGELOG, pinned requirements
rules/local.yml        local Semgrep rules (hard-coded credential, send_file path, YAML FullLoader, non-literal URL)
labels/labels.csv      hand labels: verdict, priority, CWE, acceptable CWEs, confidence, one-line reason
eval/                  retrieval query sets
src/vulntriage/        findings, knowledge base, retrieval, MCP server, agent, defenses, evaluations
scripts/               scanner run, data download, LLM evaluation runner, model speed benchmark
results/               raw outputs behind every number in this README
data/snapshots/        dated EPSS, KEV and advisory snapshots (small, committed)
tests/                 pytest unit tests
```

## Data sources and versions

- MITRE CWE list 5.1 (`cwec_latest.xml.zip`, downloaded 2026-12-20).
- OSV advisories (PYSEC and GHSA records) for the pip-audit findings, via the OSV API.
- FIRST EPSS scores dated 2026-12-19 (`data/snapshots/epss-2026-12-19.csv`).
- CISA KEV catalog version 2026.12.18 (`data/snapshots/kev-2026.12.18.csv`).
- Semgrep 1.190.0 with the `r/python` registry rules (not vendored) and `rules/local.yml`; pip-audit 2.10.1.
- Ollama 0.7.0. LLM: `qwen3:4b-instruct` (Qwen3-4B-Instruct-2507, Q4_K_M, id 0edcdef34593); `qwen3:8b` (id 500a1f067a9f) only for the speed comparison. Embeddings: `nomic-embed-text` (id 0a109f422b47); `all-minilm` (id 1b226e2802db) and `mxbai-embed-large` (id 468836162de7) only for the embedding comparison.
- Python 3.13.3, mcp 1.29.0, pydantic 2.14.4, ollama-python 0.6.5, sqlite-vec 0.1.9, defusedxml 0.7.1, SQLite 3.49.2, pytest 9.2.0. Full list in `results/environment.json`.
