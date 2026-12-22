import csv
import json
from pathlib import Path

from vulntriage import findings, paths


def test_semgrep_groups_rules_on_same_line_and_drops_non_security():
    report = {"results": [
        {"check_id": "a.flask.xss", "path": "targets/stockroom/stockroom/app.py",
         "start": {"line": 10}, "end": {"line": 10},
         "extra": {"message": "XSS one", "severity": "WARNING",
                   "metadata": {"category": "security", "cwe": ["CWE-79: XSS"]}}},
        {"check_id": "a.django.xss", "path": "targets/stockroom/stockroom/app.py",
         "start": {"line": 10}, "end": {"line": 11},
         "extra": {"message": "XSS two", "severity": "ERROR",
                   "metadata": {"category": "security", "cwe": "CWE-79: XSS"}}},
        {"check_id": "a.style.rule", "path": "targets/stockroom/stockroom/app.py",
         "start": {"line": 12}, "end": {"line": 12},
         "extra": {"message": "style", "severity": "INFO", "metadata": {"category": "best-practice"}}},
    ]}
    out = findings.load_semgrep(report)
    assert len(out) == 1
    f = out[0]
    assert f["id"] == "SG:stockroom/app.py:10"
    assert f["severity"] == "ERROR"
    assert f["rule_ids"] == ["a.flask.xss", "a.django.xss"]
    assert f["scanner_cwe"] == ["CWE-79"]
    assert f["end_line"] == 11


def test_pip_audit_dedupes_advisories_and_points_at_requirement_line(tmp_path):
    req = tmp_path / "requirements.txt"
    req.write_text("# comment\nFlask==0.12.2\nPyYAML==5.3\n")
    report = {"dependencies": [
        {"name": "pyyaml", "version": "5.3", "vulns": [
            {"id": "PYSEC-1", "aliases": ["CVE-2020-1", "GHSA-x"], "fix_versions": ["5.4"], "description": "d"},
            {"id": "PYSEC-1", "aliases": ["CVE-2020-1"], "fix_versions": ["5.4"], "description": "d"},
        ]},
    ]}
    out = findings.load_pip_audit(report, req)
    assert len(out) == 1
    assert out[0]["line"] == 3
    assert out[0]["cves"] == ["CVE-2020-1"]


def test_every_finding_has_exactly_one_label():
    fs = json.loads(paths.FINDINGS.read_text())
    with open(paths.LABELS) as fh:
        labels = list(csv.DictReader(fh))
    ids = [f["id"] for f in fs]
    lab_ids = [r["finding_id"] for r in labels]
    assert len(ids) == len(set(ids))
    assert len(lab_ids) == len(set(lab_ids))
    assert set(ids) == set(lab_ids)
    for r in labels:
        assert r["verdict"] in ("true_positive", "false_positive")
        assert r["priority"] in ("P1", "P2", "P3", "P4")
        assert r["cwe"].startswith("CWE-")
        assert r["reason"].strip()
        if r["verdict"] == "false_positive":
            assert r["priority"] == "P4"


def test_findings_file_matches_raw_scanner_output():
    rebuilt = findings.build_findings(paths.RESULTS / "semgrep.json", paths.RESULTS / "pip-audit.json",
                                      paths.TARGET_DIR / "requirements.txt")
    stored = json.loads(Path(paths.FINDINGS).read_text())
    assert rebuilt == stored
