"""MCP server that exposes read-only triage tools over stdio.

Run: python -m vulntriage.mcp_server   (an MCP client spawns it)

Configuration (environment variables):
  TRIAGE_TARGET_DIR     source tree the tools may read (default: targets/stockroom)
  TRIAGE_FINDINGS       findings JSON (default: results/findings.json)
  TRIAGE_KB_DB          knowledge-base SQLite file (default: data/kb/kb.sqlite)
  TRIAGE_STRIP_COMMENTS "1" = code tools blank out comments and docstrings

There is deliberately no tool that changes a finding. The agent can only read
and recommend; a human closes findings.
"""
from __future__ import annotations

import json
import os
import re
from functools import lru_cache
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from . import codeview, cvedata, paths

TARGET = Path(os.environ.get("TRIAGE_TARGET_DIR", paths.TARGET_DIR))
FINDINGS = Path(os.environ.get("TRIAGE_FINDINGS", paths.FINDINGS))
KB_DB = Path(os.environ.get("TRIAGE_KB_DB", paths.KB_DB))
STRIP = os.environ.get("TRIAGE_STRIP_COMMENTS", "0") == "1"
MAX_QUERY = 300

mcp = FastMCP("vuln-triage", log_level="WARNING")


@lru_cache(maxsize=1)
def _findings() -> dict:
    return {f["id"]: f for f in json.loads(FINDINGS.read_text())}


@lru_cache(maxsize=1)
def _retriever():
    from .embed import OllamaEmbedder
    from .retrieval import Retriever

    return Retriever(KB_DB, OllamaEmbedder())


def _public_finding(f: dict) -> dict:
    keep = ["id", "source", "path", "line", "end_line", "rule_ids", "messages", "severity",
            "scanner_cwe", "package", "version", "advisory_id", "cves", "fix_versions", "description"]
    out = {k: f[k] for k in keep if k in f}
    out["source_id"] = f"finding:{f['id']}"
    return out


@mcp.tool()
def get_finding(finding_id: str) -> dict:
    """Return one scanner finding (Semgrep or pip-audit) by its ID."""
    f = _findings().get(finding_id.strip())
    if f is None:
        return {"error": f"unknown finding id: {finding_id}"}
    return _public_finding(f)


@mcp.tool()
def read_code_context(path: str, line: int, radius: int = 8) -> dict:
    """Read numbered source lines around `line` in a project file (radius at most 25)."""
    try:
        return codeview.read_context(TARGET, path, line, radius, strip_comments=STRIP)
    except codeview.PathError as e:
        return {"error": str(e)}


@mcp.tool()
def search_code(pattern: str) -> dict:
    """Find project lines containing a literal substring (not a regex). Use it to check
    whether a function, filter or setting is used anywhere, e.g. 'urlize' or 'Session('."""
    return codeview.search_code(TARGET, pattern, strip_comments=STRIP)


@mcp.tool()
def get_project_context() -> dict:
    """Return the project's README and CHANGELOG (deployment notes, layout)."""
    return codeview.project_docs(TARGET)


@mcp.tool()
def search_knowledge_base(query: str, k: int = 4, source: str = "any") -> dict:
    """Search the knowledge base of CWE entries (description, mitigations) and CVE cards.
    source: 'any', 'cwe' or 'cve'. Returns up to k (max 8) entries with source_id to cite."""
    k = max(1, min(int(k), 8))
    src = source if source in ("cwe", "cve") else None
    hits = _retriever().search(query[:MAX_QUERY], k=k, method="hybrid", source=src)
    return {"query": query[:MAX_QUERY], "results": [h.as_dict(max_text=700) for h in hits]}


@mcp.tool()
def lookup_cve(cve_id: str) -> dict:
    """Look up a CVE: advisory text, CWE IDs, fixed versions, EPSS score and
    percentile, and CISA KEV membership, from dated snapshots."""
    cve = cve_id.strip().upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
        return {"error": "expected an ID like CVE-2024-12345"}
    return cvedata.load().lookup(cve)


if __name__ == "__main__":
    mcp.run()
