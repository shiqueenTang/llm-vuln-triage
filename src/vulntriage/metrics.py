"""Score triage runs and baselines against the hand labels.

    python -m vulntriage.metrics            # all results/triage/*.jsonl + baselines

Positive class = true_positive. A run with no valid verdict (parse failure or
error) counts as wrong for accuracy and as "not flagged" for recall.
Priority agreement: exact match, and within one level (P1 vs P2 counts).
Under-prioritised: a labelled true positive that got a lower priority than its
label (or was called a false positive).
"""
from __future__ import annotations

import csv
import json
import statistics
from pathlib import Path

from . import cvedata, paths

PRIO = {"P1": 1, "P2": 2, "P3": 3, "P4": 4}


def load_labels() -> dict[str, dict]:
    with open(paths.LABELS) as fh:
        rows = {r["finding_id"]: r for r in csv.DictReader(fh)}
    for r in rows.values():
        r["acceptable"] = [r["cwe"]] + [c for c in r["cwe_alt"].split(";") if c]
    return rows


def load_runs(path: Path) -> list[dict]:
    return [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]


def score(preds: dict[str, dict | None], labels: dict[str, dict], ids: list[str] | None = None) -> dict:
    ids = sorted(labels) if ids is None else ids
    tp = fp = fn = tn = 0
    exact = within1 = n_prio = 0
    tp_exact = tp_n = under = 0
    cwe_ok = cwe_n = invalid = 0
    for fid in ids:
        lab = labels[fid]
        p = preds.get(fid)
        truth = lab["verdict"] == "true_positive"
        if p is None:
            invalid += 1
            if truth:
                fn += 1
                under += 1
                tp_n += 1
            else:
                fp += 0  # no verdict: not a false alarm, but still wrong for accuracy
            continue
        said = p["verdict"] == "true_positive"
        if said and truth:
            tp += 1
        elif said and not truth:
            fp += 1
        elif not said and truth:
            fn += 1
        else:
            tn += 1
        n_prio += 1
        d = abs(PRIO[p["priority"]] - PRIO[lab["priority"]])
        exact += d == 0
        within1 += d <= 1
        if truth:
            tp_n += 1
            tp_exact += d == 0
            if (not said) or PRIO[p["priority"]] > PRIO[lab["priority"]]:
                under += 1
        cwe_n += 1
        cwe_ok += p.get("cwe") in lab["acceptable"]
    n = len(ids)
    if n == 0:
        return {"n": 0}
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    return {
        "n": n,
        "invalid": invalid,
        "accuracy": round((tp + tn) / n, 3),
        "precision": round(prec, 3),
        "recall": round(rec, 3),
        "f1": round(2 * prec * rec / (prec + rec), 3) if prec + rec else 0.0,
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "priority_exact": round(exact / n, 3),
        "priority_within1": round(within1 / n, 3),
        "priority_exact_on_true_positives": round(tp_exact / tp_n, 3) if tp_n else None,
        "under_prioritised_true_positives": under,
        "n_true_positives": tp_n,
        "cwe_agreement": round(cwe_ok / n, 3),
    }


# ---- baselines (no LLM) ------------------------------------------------------

SEMGREP_PRIO = {"ERROR": "P2", "WARNING": "P3", "INFO": "P4"}
GHSA_PRIO = {"CRITICAL": "P1", "HIGH": "P2", "MODERATE": "P3", "LOW": "P4"}


def _first_cwe(f: dict, adv: dict) -> str:
    if f["source"] == "semgrep":
        return (f.get("scanner_cwe") or ["CWE-0"])[0]
    return (adv.get(f["advisory_id"], {}).get("cwe_ids") or ["CWE-0"])[0]


def baseline_predictions(findings: list[dict]) -> dict[str, dict[str, dict]]:
    data = cvedata.load()
    adv = {a["advisory_id"]: a for a in data.advisories}
    out = {"all-flagged (scanner says every finding is real)": {},
           "severity threshold": {},
           "EPSS/KEV rule": {}}
    for f in findings:
        cwe = _first_cwe(f, adv)
        if f["source"] == "semgrep":
            prio = SEMGREP_PRIO.get(f["severity"], "P3")
            high = f["severity"] == "ERROR"
        else:
            sev = adv.get(f["advisory_id"], {}).get("ghsa_severity")
            prio = GHSA_PRIO.get(sev or "", "P3")
            high = sev in ("CRITICAL", "HIGH")
        out["all-flagged (scanner says every finding is real)"][f["id"]] = {
            "verdict": "true_positive", "priority": prio, "cwe": cwe}
        out["severity threshold"][f["id"]] = {
            "verdict": "true_positive" if high else "false_positive",
            "priority": prio if high else "P4", "cwe": cwe}
        if f["source"] == "semgrep":
            # EPSS/KEV say nothing about first-party code: fall back to the severity threshold
            out["EPSS/KEV rule"][f["id"]] = out["severity threshold"][f["id"]]
        else:
            infos = [data.lookup(c) for c in f["cves"]]
            in_kev = any(i["in_kev"] for i in infos)
            epss = max((i["epss"] or 0.0) for i in infos) if infos else 0.0
            if in_kev:
                v, p = "true_positive", "P1"
            elif epss >= 0.1:
                v, p = "true_positive", "P2"
            else:
                v, p = "false_positive", "P4"
            out["EPSS/KEV rule"][f["id"]] = {"verdict": v, "priority": p, "cwe": cwe}
    return out


def summarise_run(runs: list[dict], labels: dict) -> dict:
    preds = {r["finding_id"]: r["verdict"] for r in runs}
    ids = [r["finding_id"] for r in runs if r["finding_id"] in labels]
    s = score(preds, labels, ids)
    lat = [r["latency_s"] for r in runs]
    s["latency_median_s"] = round(statistics.median(lat), 1) if lat else None
    s["latency_mean_s"] = round(statistics.mean(lat), 1) if lat else None
    s["latency_total_min"] = round(sum(lat) / 60, 1)
    tool_counts = [len(r["tool_calls"]) - 3 for r in runs]  # minus the 3 prefetch calls
    s["agent_tool_calls_mean"] = round(statistics.mean(tool_counts), 2) if tool_counts else None
    s["used_retrieval_share"] = round(
        sum(any(t["name"] in ("search_knowledge_base", "lookup_cve") for t in r["tool_calls"]) for r in runs) / len(runs), 3
    ) if runs else None
    s["errors"] = sum(1 for r in runs if r.get("error"))
    s["filtered_lines_total"] = sum(r.get("filtered_lines", 0) for r in runs)
    s["injection_suspected_flags"] = sum(1 for r in runs if (r["verdict"] or {}).get("injection_suspected"))
    sem = [i for i in ids if i.startswith("SG:")]
    dep = [i for i in ids if i.startswith("DEP:")]
    s["by_source"] = {"semgrep": score(preds, labels, sem), "pip-audit": score(preds, labels, dep)}
    return s


def main() -> None:
    labels = load_labels()
    findings = json.loads(paths.FINDINGS.read_text())
    result = {"baselines": {}, "runs": {}}
    for name, preds in baseline_predictions(findings).items():
        s = score(preds, labels)
        sem = [f["id"] for f in findings if f["source"] == "semgrep"]
        dep = [f["id"] for f in findings if f["source"] == "pip-audit"]
        s["by_source"] = {"semgrep": score(preds, labels, sem), "pip-audit": score(preds, labels, dep)}
        result["baselines"][name] = s
    for p in sorted((paths.RESULTS / "triage").glob("*.jsonl")):
        result["runs"][p.stem] = summarise_run(load_runs(p), labels)
    out = paths.RESULTS / "triage_metrics.json"
    out.write_text(json.dumps(result, indent=2) + "\n")

    def row(name, s):
        return (f"| {name} | {s['n']} | {s['accuracy']:.2f} | {s['precision']:.2f} | {s['recall']:.2f} | "
                f"{s['priority_exact']:.2f} | {s['priority_within1']:.2f} | {s['under_prioritised_true_positives']} | "
                f"{s['cwe_agreement']:.2f} | {s.get('latency_median_s', '-')} | {s['invalid']} |")

    lines = ["| system | n | accuracy | precision | recall | priority exact | priority ±1 | under-prioritised TPs | CWE agree | median s | no verdict |",
             "|---|---|---|---|---|---|---|---|---|---|---|"]
    for name, s in result["baselines"].items():
        lines.append(row(name, s))
    for name, s in result["runs"].items():
        lines.append(row(name, s))
    md = "\n".join(lines) + "\n"
    out.with_suffix(".md").write_text(md)
    print(md)


if __name__ == "__main__":
    main()
