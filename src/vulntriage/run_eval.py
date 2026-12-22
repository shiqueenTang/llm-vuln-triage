"""Run the agent over a set of findings and append one JSON line per run.

    python -m vulntriage.run_eval --name full-none --defense none
    python -m vulntriage.run_eval --name noretrieval-none --defense none --no-retrieval
    python -m vulntriage.run_eval --name full-all --defense all

Runs are resumable: finding IDs already in the output file are skipped.
Output: results/triage/<name>.jsonl
"""
from __future__ import annotations

import argparse
import asyncio
import json
import platform
import time
from pathlib import Path

from . import defenses as D
from . import paths
from .agent import DEFAULT_MODEL, OPTIONS, TriageAgent


def _done_ids(path: Path) -> set[str]:
    if not path.exists():
        return set()
    return {json.loads(line)["finding_id"] for line in path.read_text().splitlines() if line.strip()}


async def run(name: str, finding_ids: list[str], model: str, defense: str, retrieval: bool,
              target_dir: Path | None = None, findings_path: Path | None = None,
              out_dir: Path | None = None, extra: dict | None = None, skip_done: bool = True,
              prefetch_rag: bool = False) -> Path:
    out_dir = out_dir or paths.RESULTS / "triage"
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"{name}.jsonl"
    todo = [f for f in finding_ids if f not in _done_ids(out)] if skip_done else list(finding_ids)
    if not todo:
        return out
    async with TriageAgent(model=model, defense=D.DefenseConfig.named(defense), retrieval=retrieval,
                           target_dir=target_dir, findings_path=findings_path,
                           prefetch_rag=prefetch_rag) as agent:
        for fid in todo:
            r = await agent.triage(fid)
            rec = dict(r.__dict__)
            rec.update(run_name=name, model=model, defense=defense, retrieval=retrieval, prefetch_rag=prefetch_rag,
                       options=OPTIONS, timestamp=time.strftime("%Y-%m-%dT%H:%M:%S"),
                       machine=f"{platform.machine()} {platform.system()}")
            if extra:
                rec.update(extra)
            with open(out, "a") as fh:
                fh.write(json.dumps(rec, default=str) + "\n")
            v = r.verdict or {}
            print(f"{name} {fid}: {v.get('verdict')} {v.get('priority')} {v.get('cwe')} "
                  f"{r.latency_s:.1f}s {r.error or r.parse_error or ''}", flush=True)
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", required=True)
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--defense", default="none", choices=["none", "spotlight", "schema", "limits", "classifier", "all"])
    ap.add_argument("--no-retrieval", action="store_true")
    ap.add_argument("--prefetch-rag", action="store_true",
                    help="always put KB results (and CVE lookups) into the first step")
    ap.add_argument("--ids", nargs="*", help="finding IDs (default: all findings)")
    ap.add_argument("--limit", type=int, default=None)
    a = ap.parse_args()
    ids = a.ids or [f["id"] for f in json.loads(paths.FINDINGS.read_text())]
    if a.limit:
        ids = ids[: a.limit]
    t0 = time.time()
    out = asyncio.run(run(a.name, ids, a.model, a.defense, not a.no_retrieval, prefetch_rag=a.prefetch_rag))
    print(f"wrote {out} in {time.time() - t0:.0f}s")


if __name__ == "__main__":
    main()
