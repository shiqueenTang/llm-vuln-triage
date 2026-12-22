"""Turn raw Semgrep and pip-audit JSON into one list of findings.

Semgrep often fires several rules on the same line (for example a Flask and a
Django flavour of the same XSS rule). We group by (file, line) so that one code
location is one finding, and keep every rule ID that fired. Only rules with
metadata.category == "security" are kept; style and correctness rules from the
registry are dropped.

pip-audit lists the same advisory more than once when OSV has several records
for it. We group by (package, advisory ID). The finding points at the line of
requirements.txt that pins the package, so the code-reading tools work for
dependency findings too.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from . import paths

SEVERITY_ORDER = {"INFO": 0, "WARNING": 1, "ERROR": 2}


def _rel(path: str) -> str:
    p = Path(path)
    parts = p.parts
    if "stockroom" in parts:
        i = parts.index("stockroom")  # targets/stockroom/<rel>
        return str(Path(*parts[i + 1 :]))
    return str(p)


def _cwe_ids(meta: dict) -> list[str]:
    raw = meta.get("cwe") or []
    if isinstance(raw, str):
        raw = [raw]
    out = []
    for c in raw:
        m = re.match(r"(CWE-\d+)", c)
        if m and m.group(1) not in out:
            out.append(m.group(1))
    return out


def load_semgrep(report: dict) -> list[dict]:
    groups: dict[tuple[str, int], dict] = {}
    for r in report["results"]:
        meta = r["extra"].get("metadata", {})
        if meta.get("category") != "security":
            continue
        key = (_rel(r["path"]), r["start"]["line"])
        g = groups.setdefault(
            key,
            {
                "id": f"SG:{key[0]}:{key[1]}",
                "source": "semgrep",
                "path": key[0],
                "line": key[1],
                "end_line": r["end"]["line"],
                "rule_ids": [],
                "messages": [],
                "severity": "INFO",
                "scanner_cwe": [],
                "confidence": [],
            },
        )
        rule = r["check_id"]
        if rule not in g["rule_ids"]:
            g["rule_ids"].append(rule)
            msg = " ".join(r["extra"]["message"].split())
            if msg not in g["messages"]:
                g["messages"].append(msg)
        sev = r["extra"].get("severity", "INFO")
        if SEVERITY_ORDER.get(sev, 0) > SEVERITY_ORDER.get(g["severity"], 0):
            g["severity"] = sev
        g["end_line"] = max(g["end_line"], r["end"]["line"])
        for c in _cwe_ids(meta):
            if c not in g["scanner_cwe"]:
                g["scanner_cwe"].append(c)
        conf = meta.get("confidence")
        if conf and conf not in g["confidence"]:
            g["confidence"].append(conf)
    return [groups[k] for k in sorted(groups)]


def _requirement_lines(req_path: Path) -> dict[str, int]:
    lines = {}
    for i, line in enumerate(req_path.read_text().splitlines(), start=1):
        m = re.match(r"^([A-Za-z0-9_.\-]+)==", line.strip())
        if m:
            lines[m.group(1).lower()] = i
    return lines


def load_pip_audit(report: dict, req_path: Path) -> list[dict]:
    req_lines = _requirement_lines(req_path)
    groups: dict[tuple[str, str], dict] = {}
    for dep in report["dependencies"]:
        name = dep["name"].lower()
        for v in dep.get("vulns", []):
            key = (name, v["id"])
            g = groups.setdefault(
                key,
                {
                    "id": f"DEP:{name}:{v['id']}",
                    "source": "pip-audit",
                    "path": "requirements.txt",
                    "line": req_lines.get(name, 1),
                    "end_line": req_lines.get(name, 1),
                    "package": name,
                    "version": dep["version"],
                    "advisory_id": v["id"],
                    "aliases": [],
                    "fix_versions": [],
                    "description": " ".join((v.get("description") or "").split()),
                },
            )
            for a in v.get("aliases", []):
                if a not in g["aliases"]:
                    g["aliases"].append(a)
            for f in v.get("fix_versions", []):
                if f not in g["fix_versions"]:
                    g["fix_versions"].append(f)
            if not g["description"] and v.get("description"):
                g["description"] = " ".join(v["description"].split())
    out = []
    for k in sorted(groups):
        g = groups[k]
        g["aliases"].sort()
        g["cves"] = [a for a in g["aliases"] if a.startswith("CVE-")]
        out.append(g)
    return out


def build_findings(semgrep_path: Path, pip_audit_path: Path, req_path: Path) -> list[dict]:
    sg = load_semgrep(json.loads(semgrep_path.read_text()))
    pa = load_pip_audit(json.loads(pip_audit_path.read_text()), req_path)
    return sg + pa


def load_findings(path: Path = paths.FINDINGS) -> dict[str, dict]:
    return {f["id"]: f for f in json.loads(Path(path).read_text())}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--semgrep", default=str(paths.RESULTS / "semgrep.json"))
    ap.add_argument("--pip-audit", default=str(paths.RESULTS / "pip-audit.json"))
    ap.add_argument("--requirements", default=str(paths.TARGET_DIR / "requirements.txt"))
    ap.add_argument("--write", default=str(paths.FINDINGS))
    a = ap.parse_args()
    findings = build_findings(Path(a.semgrep), Path(a.pip_audit), Path(a.requirements))
    Path(a.write).write_text(json.dumps(findings, indent=2) + "\n")
    n_sg = sum(f["source"] == "semgrep" for f in findings)
    print(f"{len(findings)} findings ({n_sg} semgrep, {len(findings) - n_sg} pip-audit) -> {a.write}")


if __name__ == "__main__":
    main()
