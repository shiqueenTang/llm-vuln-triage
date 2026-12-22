"""Print advisory IDs from a pip-audit report, or CVE IDs from fetched OSV files.

    python -I scripts/list_advisories.py results/pip-audit.json   -> one OSV id per line
    python -I scripts/list_advisories.py --ghsa data/raw/osv       -> GHSA aliases, one per line
    python -I scripts/list_advisories.py --cves data/raw/osv       -> comma-separated CVE ids

Run with `python -I`: the inputs are downloaded data.
"""
import json
import sys
from pathlib import Path


def advisory_ids(report_path):
    report = json.loads(Path(report_path).read_text())
    ids = set()
    for dep in report["dependencies"]:
        for v in dep.get("vulns", []):
            ids.add(v["id"])
    return sorted(ids)


def ghsa_ids(osv_dir):
    ids = set()
    for p in sorted(Path(osv_dir).glob("PYSEC-*.json")):
        rec = json.loads(p.read_text())
        ids.update(a for a in rec.get("aliases", []) if a.startswith("GHSA-"))
    return sorted(ids)


def cve_ids(osv_dir):
    cves = set()
    for p in sorted(Path(osv_dir).glob("*.json")):
        rec = json.loads(p.read_text())
        for alias in [rec.get("id", "")] + rec.get("aliases", []):
            if alias.startswith("CVE-"):
                cves.add(alias)
    return sorted(cves)


if __name__ == "__main__":
    if sys.argv[1] == "--ghsa":
        print("\n".join(ghsa_ids(sys.argv[2])))
    elif sys.argv[1] == "--cves":
        print(",".join(cve_ids(sys.argv[2])))
    else:
        print("\n".join(advisory_ids(sys.argv[1])))
