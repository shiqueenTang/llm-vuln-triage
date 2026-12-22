"""Turn the raw downloads into small, dated snapshot files under data/snapshots/.

Inputs (data/raw/, untrusted, parsed only):
  osv/*.json                      OSV records (PYSEC and GHSA) for the pip-audit findings
  epss/first-epss-<date>.json     FIRST EPSS API answer for those CVEs
  kev/known_exploited_vulnerabilities-<date>.json   CISA KEV catalog

Outputs (committed, so the agent and the tests do not need the network):
  advisories.json                 one merged record per advisory
  epss-<score date>.csv           cve, epss, percentile, date
  kev-<catalog version>.csv       every CVE in the KEV catalog with vendor, product, dateAdded

Run with `python -I scripts/isolated.py vulntriage.snapshots` (inputs are downloaded data).
"""
from __future__ import annotations

import csv
import json
from pathlib import Path

from . import paths


def _latest(pattern: str, folder: Path) -> Path:
    files = sorted(folder.glob(pattern))
    if not files:
        raise FileNotFoundError(f"no {pattern} in {folder}; run scripts/fetch_data.sh")
    return files[-1]


def build_advisories(osv_dir: Path, findings: list[dict]) -> list[dict]:
    out = []
    for f in findings:
        if f["source"] != "pip-audit":
            continue
        rec = json.loads((osv_dir / f"{f['advisory_id']}.json").read_text())
        ghsa_ids = [a for a in rec.get("aliases", []) if a.startswith("GHSA-")]
        gh = {}
        if ghsa_ids and (osv_dir / f"{ghsa_ids[0]}.json").exists():
            gh = json.loads((osv_dir / f"{ghsa_ids[0]}.json").read_text())
        ds = gh.get("database_specific", {})
        cvss = [s["score"] for s in (gh.get("severity") or rec.get("severity") or []) if "score" in s]
        out.append(
            {
                "advisory_id": f["advisory_id"],
                "package": f["package"],
                "version": f["version"],
                "aliases": sorted(set(rec.get("aliases", []))),
                "cves": f["cves"],
                "summary": (rec.get("summary") or gh.get("summary") or "").strip(),
                "details": " ".join((rec.get("details") or gh.get("details") or "").split()),
                "cwe_ids": ds.get("cwe_ids", []),
                "ghsa_severity": ds.get("severity"),
                "cvss": cvss[0] if cvss else None,
                "fix_versions": f["fix_versions"],
                "published": rec.get("published"),
            }
        )
    return out


def main() -> None:
    raw = paths.RAW
    paths.SNAPSHOTS.mkdir(parents=True, exist_ok=True)
    findings = json.loads(paths.FINDINGS.read_text())

    adv = build_advisories(raw / "osv", findings)
    (paths.SNAPSHOTS / "advisories.json").write_text(json.dumps(adv, indent=2) + "\n")

    epss = json.loads(_latest("first-epss-*.json", raw / "epss").read_text())
    rows = sorted(epss["data"], key=lambda r: r["cve"])
    score_date = rows[0]["date"] if rows else "unknown"
    with open(paths.SNAPSHOTS / f"epss-{score_date}.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["cve", "epss", "percentile", "date"])
        for r in rows:
            w.writerow([r["cve"], r["epss"], r["percentile"], r["date"]])

    kev = json.loads(_latest("known_exploited_vulnerabilities-*.json", raw / "kev").read_text())
    with open(paths.SNAPSHOTS / f"kev-{kev['catalogVersion']}.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["cve", "vendor", "product", "date_added", "known_ransomware_use"])
        for v in sorted(kev["vulnerabilities"], key=lambda v: v["cveID"]):
            w.writerow([v["cveID"], v["vendorProject"], v["product"], v["dateAdded"],
                        v.get("knownRansomwareCampaignUse", "")])
    print(f"{len(adv)} advisories, EPSS scores for {len(rows)} CVEs ({score_date}), "
          f"KEV {kev['catalogVersion']} with {len(kev['vulnerabilities'])} CVEs")


if __name__ == "__main__":
    main()
