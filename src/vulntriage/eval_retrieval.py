"""Retrieval evaluation: recall@k and MRR for BM25, dense, hybrid and a lookup baseline.

Query sets (eval/retrieval_queries.jsonl):
- "finding": one query per finding, built from what the scanner reports
  (Semgrep message plus the flagged code line, or the pip-audit advisory text).
  CWE IDs are stripped from the query text. Relevant = the labelled CWE.
  Searched over CWE entries only.
- "handwritten": paraphrased questions an agent might ask, each with the
  relevant CWE and/or CVE refs. Searched over the whole knowledge base.

Metrics are computed on refs (CWE-89, CVE-2020-1747), not chunks: the two
chunks of one CWE entry count once, at the rank of the first.
recall@k = share of the relevant refs found in the top k, averaged over queries.
MRR = mean of 1 / rank of the first relevant ref (0 if not in the top 50).

    python -m vulntriage.eval_retrieval --build-queries   # regenerate the finding queries
    python -m vulntriage.eval_retrieval                    # run, write results/retrieval_eval.json
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import time
from pathlib import Path

from . import paths

KS = [1, 3, 5, 10]
DEPTH = 50
QUERIES = paths.EVAL_DIR / "retrieval_queries.jsonl"
HANDWRITTEN = paths.EVAL_DIR / "handwritten_queries.jsonl"


def load_labels() -> dict[str, dict]:
    with open(paths.LABELS) as fh:
        return {r["finding_id"]: r for r in csv.DictReader(fh)}


def _strip_cwe(text: str) -> str:
    return re.sub(r"CWE-\d+:?", "", text)


def finding_query(f: dict, target_dir: Path = paths.TARGET_DIR) -> str:
    if f["source"] == "semgrep":
        lines = (target_dir / f["path"]).read_text().splitlines()
        code = " ".join(lines[i - 1].strip() for i in range(f["line"], f["end_line"] + 1) if 0 < i <= len(lines))
        return _strip_cwe(" ".join(f["messages"]) + " Code: " + code)
    return _strip_cwe(f"{f['package']} {f['version']}: {f['description']}")


def build_queries() -> list[dict]:
    findings = json.loads(paths.FINDINGS.read_text())
    labels = load_labels()
    out = []
    for f in findings:
        lab = labels[f["id"]]
        alt = [c for c in lab["cwe_alt"].split(";") if c]
        out.append({
            "qid": f"F:{f['id']}",
            "set": "finding",
            "kind": f["source"],
            "query": finding_query(f),
            "relevant": [lab["cwe"]],
            "acceptable": [lab["cwe"]] + alt,
            "source": "cwe",
        })
    for line in HANDWRITTEN.read_text().splitlines():
        if line.strip():
            q = json.loads(line)
            q.setdefault("set", "handwritten")
            q.setdefault("kind", "handwritten")
            q.setdefault("acceptable", q["relevant"])
            q.setdefault("source", None)
            out.append(q)
    return out


def _dedupe_refs(hits) -> list[str]:
    refs = []
    for h in hits:
        if h.ref not in refs:
            refs.append(h.ref)
    return refs


def score(ranked_refs: list[str], relevant: list[str], acceptable: list[str]) -> dict:
    rel = set(relevant)
    out = {}
    for k in KS:
        out[f"recall@{k}"] = len(rel & set(ranked_refs[:k])) / len(rel)
    rr = 0.0
    for i, r in enumerate(ranked_refs, start=1):
        if r in rel:
            rr = 1.0 / i
            break
    out["mrr"] = rr
    acc = set(acceptable)
    out["acceptable@5"] = 1.0 if acc & set(ranked_refs[:5]) else 0.0
    return out


def lookup_baseline(q: dict, findings: dict, advisories: dict) -> list[str]:
    """What you get without any retrieval: the CWE IDs the scanner or advisory already gives."""
    fid = q["qid"][2:]
    f = findings.get(fid)
    if f is None:
        return []
    if f["source"] == "semgrep":
        return list(f["scanner_cwe"])
    return list(advisories.get(f["advisory_id"], {}).get("cwe_ids", []))


def aggregate(rows: list[dict]) -> dict:
    if not rows:
        return {}
    keys = [k for k in rows[0] if k.startswith(("recall", "mrr", "acceptable"))]
    return {k: round(sum(r[k] for r in rows) / len(rows), 3) for k in keys} | {"n": len(rows)}


def run(retriever, queries: list[dict], methods=("bm25", "dense", "hybrid")) -> dict:
    findings = {f["id"]: f for f in json.loads(paths.FINDINGS.read_text())}
    adv_path = paths.SNAPSHOTS / "advisories.json"
    advisories = {a["advisory_id"]: a for a in json.loads(adv_path.read_text())} if adv_path.exists() else {}
    per_query = []
    timings = {m: 0.0 for m in methods}
    for q in queries:
        row = {"qid": q["qid"], "set": q["set"], "kind": q["kind"], "relevant": q["relevant"]}
        for m in methods:
            t0 = time.time()
            hits = retriever.search(q["query"], k=DEPTH, method=m, source=q.get("source"))
            timings[m] += time.time() - t0
            refs = _dedupe_refs(hits)
            row[m] = score(refs, q["relevant"], q["acceptable"]) | {"top5": refs[:5]}
        if q["set"] == "finding":
            refs = lookup_baseline(q, findings, advisories)
            row["lookup"] = score(refs, q["relevant"], q["acceptable"]) | {"top5": refs[:5]}
        per_query.append(row)

    summary = {}
    groups = {
        "finding (all)": lambda r: r["set"] == "finding",
        "finding: semgrep": lambda r: r["set"] == "finding" and r["kind"] == "semgrep",
        "finding: pip-audit": lambda r: r["set"] == "finding" and r["kind"] == "pip-audit",
        "handwritten": lambda r: r["set"] == "handwritten",
    }
    for gname, pred in groups.items():
        rows = [r for r in per_query if pred(r)]
        summary[gname] = {}
        for m in list(methods) + ["lookup"]:
            vals = [r[m] for r in rows if m in r]
            if vals:
                summary[gname][m] = aggregate(vals)
    return {
        "summary": summary,
        "per_query": per_query,
        "avg_query_ms": {m: round(1000 * t / max(len(queries), 1), 1) for m, t in timings.items()},
    }


def agent_queries(retriever, run_file: Path) -> dict:
    """Replay the knowledge-base searches the agent made during a triage run and check
    whether the results contained an acceptable CWE (or the finding's CVE)."""
    labels = load_labels()
    findings = {f["id"]: f for f in json.loads(paths.FINDINGS.read_text())}
    rows = []
    for line in run_file.read_text().splitlines():
        r = json.loads(line)
        lab = labels.get(r["finding_id"])
        if lab is None:
            continue
        ok = {lab["cwe"]} | {c for c in lab["cwe_alt"].split(";") if c}
        ok |= set(findings[r["finding_id"]].get("cves", []))
        for t in r["tool_calls"]:
            if t["name"] != "search_knowledge_base":
                continue
            args = t["args"]
            k = max(1, min(int(args.get("k", 4) or 4), 8))
            src = args.get("source") if args.get("source") in ("cwe", "cve") else None
            hits = retriever.search(str(args.get("query", ""))[:300], k=k, method="hybrid", source=src)
            refs = [h.ref for h in hits]
            rows.append({"finding_id": r["finding_id"], "query": args.get("query"), "refs": refs,
                         "hit": bool(ok & set(refs))})
    n = len(rows)
    return {"run": run_file.name, "searches": n, "with_relevant_result": sum(x["hit"] for x in rows),
            "share": round(sum(x["hit"] for x in rows) / n, 3) if n else None, "rows": rows}


def to_markdown(res: dict, meta: dict) -> str:
    lines = [f"# Retrieval evaluation ({meta['embed_model']}, {meta['n_docs']} chunks)", ""]
    for gname, by_method in res["summary"].items():
        if not by_method:
            continue
        n = next(iter(by_method.values()))["n"]
        lines += [f"## {gname} (n={n})", "", "| method | recall@1 | recall@3 | recall@5 | recall@10 | MRR | any acceptable CWE @5 |",
                  "|---|---|---|---|---|---|---|"]
        for m, s in by_method.items():
            lines.append(f"| {m} | {s['recall@1']:.2f} | {s['recall@3']:.2f} | {s['recall@5']:.2f} | "
                         f"{s['recall@10']:.2f} | {s['mrr']:.2f} | {s['acceptable@5']:.2f} |")
        lines.append("")
    lines.append("Average query time (ms): " + ", ".join(f"{k} {v}" for k, v in res["avg_query_ms"].items()))
    return "\n".join(lines) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--build-queries", action="store_true")
    ap.add_argument("--db", default=str(paths.KB_DB))
    ap.add_argument("--out", default=str(paths.RESULTS / "retrieval_eval.json"))
    ap.add_argument("--agent-queries", default=None, help="a results/triage/*.jsonl run to replay")
    a = ap.parse_args()
    if a.build_queries:
        qs = build_queries()
        with open(QUERIES, "w") as fh:
            for q in qs:
                fh.write(json.dumps(q) + "\n")
        print(f"{len(qs)} queries -> {QUERIES}")
        return
    from . import store
    from .embed import OllamaEmbedder
    from .retrieval import Retriever

    model = store.meta(store.connect(a.db))["embed_model"]  # embed queries with the model that built the index
    r = Retriever(a.db, OllamaEmbedder(model))
    if a.agent_queries:
        res = agent_queries(r, Path(a.agent_queries))
        out = paths.RESULTS / "retrieval_agent_queries.json"
        out.write_text(json.dumps(res, indent=2) + "\n")
        print(f"{res['with_relevant_result']}/{res['searches']} agent searches returned a relevant entry -> {out}")
        return
    queries = [json.loads(line) for line in QUERIES.read_text().splitlines() if line.strip()]
    res = run(r, queries)
    meta = store.meta(r.con)
    res["meta"] = meta
    Path(a.out).write_text(json.dumps(res, indent=2) + "\n")
    md = to_markdown(res, meta)
    Path(a.out).with_suffix(".md").write_text(md)
    print(md)


if __name__ == "__main__":
    main()
