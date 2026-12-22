"""Repository paths. Everything is relative to the repo root."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = Path(__file__).resolve().parents[1]  # put on PYTHONPATH for the MCP server subprocess
TARGET_DIR = ROOT / "targets" / "stockroom"
RESULTS = ROOT / "results"
DATA = ROOT / "data"
RAW = DATA / "raw"
SNAPSHOTS = DATA / "snapshots"
KB_DIR = DATA / "kb"
KB_DB = KB_DIR / "kb.sqlite"
LABELS = ROOT / "labels" / "labels.csv"
FINDINGS = RESULTS / "findings.json"
EVAL_DIR = ROOT / "eval"
