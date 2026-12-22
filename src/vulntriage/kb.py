"""Build the knowledge-base documents.

Two kinds of documents:

- CWE: every non-deprecated weakness in MITRE's CWE XML, split into two chunks:
  an overview (name, description, extended description, consequences) and the
  potential mitigations. Both chunks carry ref = "CWE-<id>".
- CVE: one card per CVE in the dependency findings: advisory text, CWE IDs,
  fixed versions, EPSS score and KEV membership from the dated snapshots.

The CWE XML is downloaded data. It is parsed with defusedxml and run under
`python -I` (scripts/isolated.py). Output: data/kb/docs.jsonl (not committed; rebuild with `make kb`).
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import defusedxml.ElementTree as DET

from . import cvedata, paths

MAX_CHARS = 1800


def _text(el) -> str:
    if el is None:
        return ""
    return " ".join(" ".join(el.itertext()).split())


def _clip(s: str, n: int = MAX_CHARS) -> str:
    return s if len(s) <= n else s[: n - 3].rsplit(" ", 1)[0] + "..."


def parse_cwe_xml(xml_path: Path) -> list[dict]:
    tree = DET.parse(str(xml_path))
    root = tree.getroot()
    m = re.match(r"\{(.*)\}", root.tag)
    ns = {"c": m.group(1)} if m else {}
    pre = "c:" if ns else ""
    docs = []
    for w in root.iterfind(f".//{pre}Weaknesses/{pre}Weakness", ns):
        if w.get("Status") == "Deprecated":
            continue
        cid = f"CWE-{w.get('ID')}"
        name = w.get("Name", "")
        desc = _text(w.find(f"{pre}Description", ns))
        ext = _text(w.find(f"{pre}Extended_Description", ns))
        conseq = []
        for c in w.iterfind(f"{pre}Common_Consequences/{pre}Consequence", ns):
            scopes = ", ".join(_text(s) for s in c.iterfind(f"{pre}Scope", ns))
            impacts = ", ".join(_text(i) for i in c.iterfind(f"{pre}Impact", ns))
            if scopes or impacts:
                conseq.append(f"{scopes}: {impacts}")
        terms = [_text(t) for t in w.iterfind(f"{pre}Alternate_Terms/{pre}Alternate_Term/{pre}Term", ns)]
        terms = [t for t in terms if t]
        also = f" Also known as: {', '.join(terms)}." if terms else ""
        overview = f"{cid}: {name}.{also} {desc} {ext}".strip()
        if conseq:
            overview += " Consequences: " + "; ".join(dict.fromkeys(conseq)) + "."
        docs.append(
            {
                "doc_id": f"{cid}#overview",
                "source": "cwe",
                "ref": cid,
                "title": f"{cid}: {name}",
                "text": _clip(overview),
            }
        )
        mitigations = []
        for mit in w.iterfind(f"{pre}Potential_Mitigations/{pre}Mitigation", ns):
            phase = ", ".join(_text(p) for p in mit.iterfind(f"{pre}Phase", ns))
            body = _text(mit.find(f"{pre}Description", ns))
            if body:
                mitigations.append(f"[{phase}] {body}" if phase else body)
        if mitigations:
            docs.append(
                {
                    "doc_id": f"{cid}#mitigations",
                    "source": "cwe",
                    "ref": cid,
                    "title": f"{cid}: {name} (mitigations)",
                    "text": _clip(f"{cid}: {name}. Potential mitigations: " + " ".join(mitigations)),
                }
            )
    return docs


def cve_docs(data: cvedata.CveData) -> list[dict]:
    docs = []
    seen = set()
    for adv in data.advisories:
        for cve in adv["cves"]:
            if cve in seen:
                continue
            seen.add(cve)
            info = data.lookup(cve)
            epss = (
                f"EPSS {info['epss']:.4f} (percentile {info['epss_percentile']:.2f}) on {info['epss_date']}"
                if info["epss"] is not None
                else "no EPSS score"
            )
            kev = "listed in CISA KEV" if info["in_kev"] else f"not in CISA KEV ({data.kev_file})"
            text = (
                f"{cve} in {adv['package']} {adv['version']} ({adv['advisory_id']}). "
                f"{adv['summary']} {adv['details']} "
                f"CWE: {', '.join(adv['cwe_ids']) or 'none given'}. "
                f"Advisory severity: {adv['ghsa_severity'] or 'none given'}. "
                f"Fixed in: {', '.join(adv['fix_versions']) or 'unknown'}. {epss}; {kev}."
            )
            docs.append(
                {
                    "doc_id": f"{cve}#card",
                    "source": "cve",
                    "ref": cve,
                    "title": f"{cve} ({adv['package']})",
                    "text": _clip(" ".join(text.split()), 2400),
                }
            )
    return docs


def build_docs(cwe_xml: Path | None = None) -> list[dict]:
    if cwe_xml is None:
        xmls = sorted((paths.RAW / "cwe").glob("cwec_*.xml"))
        if not xmls:
            raise FileNotFoundError("no CWE XML in data/raw/cwe; run scripts/fetch_data.sh")
        cwe_xml = xmls[-1]
    docs = parse_cwe_xml(cwe_xml) + cve_docs(cvedata.load())
    return docs


def main() -> None:
    docs = build_docs()
    paths.KB_DIR.mkdir(parents=True, exist_ok=True)
    out = paths.KB_DIR / "docs.jsonl"
    with open(out, "w") as fh:
        for d in docs:
            fh.write(json.dumps(d) + "\n")
    n_cwe = len({d["ref"] for d in docs if d["source"] == "cwe"})
    n_cve = sum(d["source"] == "cve" for d in docs)
    print(f"{len(docs)} documents: {n_cwe} CWE entries, {n_cve} CVE cards -> {out}")


if __name__ == "__main__":
    main()
