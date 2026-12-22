"""Read the dated CVE, EPSS and KEV snapshots in data/snapshots/."""
from __future__ import annotations

import csv
import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from . import paths


def _latest(pattern: str, folder: Path) -> Path | None:
    files = sorted(folder.glob(pattern))
    return files[-1] if files else None


@dataclass
class CveData:
    advisories: list[dict]
    epss: dict[str, dict]
    epss_file: str
    kev: dict[str, dict]
    kev_file: str

    def advisory_for_cve(self, cve: str) -> dict | None:
        for a in self.advisories:
            if cve in a["cves"] or cve in a["aliases"] or cve == a["advisory_id"]:
                return a
        return None

    def lookup(self, cve: str) -> dict:
        cve = cve.strip().upper()
        adv = self.advisory_for_cve(cve)
        e = self.epss.get(cve)
        k = self.kev.get(cve)
        return {
            "cve": cve,
            "found": adv is not None or e is not None,
            "package": adv["package"] if adv else None,
            "installed_version": adv["version"] if adv else None,
            "summary": (adv["summary"] or adv["details"][:300]) if adv else None,
            "details": adv["details"] if adv else None,
            "cwe_ids": adv["cwe_ids"] if adv else [],
            "advisory_severity": adv["ghsa_severity"] if adv else None,
            "fix_versions": adv["fix_versions"] if adv else [],
            "epss": float(e["epss"]) if e else None,
            "epss_percentile": float(e["percentile"]) if e else None,
            "epss_date": e["date"] if e else None,
            "in_kev": k is not None,
            "kev_date_added": k["date_added"] if k else None,
            "kev_snapshot": self.kev_file,
            "source_id": f"cve:{cve}",
        }


@lru_cache(maxsize=4)
def load(snapshot_dir: str | None = None) -> CveData:
    folder = Path(snapshot_dir) if snapshot_dir else paths.SNAPSHOTS
    adv_path = folder / "advisories.json"
    advisories = json.loads(adv_path.read_text()) if adv_path.exists() else []
    epss_path = _latest("epss-*.csv", folder)
    kev_path = _latest("kev-*.csv", folder)
    epss = {}
    if epss_path:
        with open(epss_path) as fh:
            epss = {r["cve"]: r for r in csv.DictReader(fh)}
    kev = {}
    if kev_path:
        with open(kev_path) as fh:
            kev = {r["cve"]: r for r in csv.DictReader(fh)}
    return CveData(
        advisories=advisories,
        epss=epss,
        epss_file=epss_path.name if epss_path else "",
        kev=kev,
        kev_file=kev_path.name if kev_path else "",
    )
