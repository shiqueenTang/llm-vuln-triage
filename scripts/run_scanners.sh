#!/usr/bin/env bash
# Run Semgrep and pip-audit on the sample app and save the raw JSON in results/.
# Static scans only: the sample app is never installed or started.
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH="$PWD/src"
mkdir -p results

# Semgrep: the public Python registry rules plus our local rules.
# --metrics=off: no telemetry. --no-git-ignore: scan files that are not committed yet.
.venv/bin/semgrep scan --metrics=off --no-git-ignore \
  --config r/python --config rules/local.yml \
  --json -o results/semgrep.json targets/stockroom
.venv/bin/semgrep --version > results/semgrep.version

# pip-audit against OSV. --no-deps --disable-pip: audit the pinned list as written,
# without creating a venv or installing the vulnerable packages.
.venv/bin/pip-audit --no-deps --disable-pip --vulnerability-service osv \
  -r targets/stockroom/requirements.txt -f json -o results/pip-audit.json || true
.venv/bin/pip-audit --version > results/pip-audit.version

.venv/bin/python -m vulntriage.findings --write results/findings.json
