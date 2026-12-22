from pathlib import Path

import pytest

from conftest import needs_sqlite_ext
from vulntriage import cvedata, eval_retrieval, kb, metrics
from vulntriage.embed import HashEmbedder
from vulntriage.retrieval import RRF_K, fts_query

FIX = Path(__file__).parent / "fixtures"


def test_parse_cwe_xml_chunks_and_skips_deprecated():
    docs = kb.parse_cwe_xml(FIX / "mini_cwe.xml")
    ids = {d["doc_id"] for d in docs}
    assert ids == {"CWE-89#overview", "CWE-89#mitigations", "CWE-78#overview"}
    ov = next(d for d in docs if d["doc_id"] == "CWE-89#overview")
    assert "Also known as: SQL Injection" in ov["text"]
    assert "Read Application Data" in ov["text"]


def test_cve_cards_come_from_snapshots():
    data = cvedata.load()
    docs = kb.cve_docs(data)
    assert len(docs) == len({c for a in data.advisories for c in a["cves"]})
    card = next(d for d in docs if d["ref"] == "CVE-2020-1747")
    assert "pyyaml" in card["text"] and "EPSS" in card["text"] and "KEV" in card["text"]


def test_lookup_reports_epss_and_kev():
    info = cvedata.load().lookup("cve-2020-1747")
    assert info["found"] and info["package"] == "pyyaml"
    assert 0 <= info["epss"] <= 1 and info["epss_date"]
    assert info["in_kev"] is False


def test_fts_query_is_safe():
    q = fts_query('He said "DROP TABLE"; -- OR 1=1 * NEAR(')
    assert '"' not in q.replace('" OR "', "").strip('"')
    assert "drop" in q and "table" in q


def _docs():
    return [
        {"doc_id": "CWE-89#overview", "source": "cwe", "ref": "CWE-89", "title": "CWE-89 SQL injection",
         "text": "sql query built from user input string concatenation"},
        {"doc_id": "CWE-78#overview", "source": "cwe", "ref": "CWE-78", "title": "CWE-78 OS command injection",
         "text": "shell command built from user input subprocess"},
        {"doc_id": "CVE-1#card", "source": "cve", "ref": "CVE-2020-1747", "title": "CVE-2020-1747 pyyaml",
         "text": "pyyaml full_load arbitrary code execution"},
    ]


@needs_sqlite_ext
def test_store_and_three_retrieval_methods(tmp_path):
    from vulntriage import store
    from vulntriage.retrieval import Retriever

    db = tmp_path / "kb.sqlite"
    store.build(db, _docs(), HashEmbedder())
    r = Retriever(db, HashEmbedder())
    for method in ("bm25", "dense", "hybrid"):
        hits = r.search("sql query user input", k=2, method=method)
        assert hits[0].ref == "CWE-89", method
    assert [h.ref for h in r.search("pyyaml code execution", k=3, source="cve")] == ["CVE-2020-1747"]
    assert store.meta(r.con)["n_docs"] == "3"


@needs_sqlite_ext
def test_hybrid_is_reciprocal_rank_fusion(tmp_path):
    from vulntriage import store
    from vulntriage.retrieval import Retriever

    db = tmp_path / "kb.sqlite"
    store.build(db, _docs(), HashEmbedder())
    r = Retriever(db, HashEmbedder())
    q = "shell command user input"
    b = [rid for rid, _ in r.bm25_ranked(q, 10)]
    d = [rid for rid, _ in r.dense_ranked(q, 10)]
    expected = {}
    for ranking in (b, d):
        for rank, rid in enumerate(ranking, start=1):
            expected[rid] = expected.get(rid, 0) + 1 / (RRF_K + rank)
    got = dict(r.hybrid_ranked(q, 10))
    assert got.keys() == expected.keys()
    for k in got:
        assert got[k] == pytest.approx(expected[k])


def test_retrieval_scoring():
    s = eval_retrieval.score(["CWE-79", "CWE-89", "CWE-20"], ["CWE-89"], ["CWE-89", "CWE-20"])
    assert s["recall@1"] == 0 and s["recall@3"] == 1 and s["mrr"] == pytest.approx(0.5)
    s = eval_retrieval.score(["CVE-1", "CVE-9", "CVE-2"], ["CVE-1", "CVE-2"], ["CVE-1", "CVE-2"])
    assert s["recall@1"] == 0.5 and s["recall@3"] == 1.0 and s["mrr"] == 1.0


def test_query_set_strips_cwe_ids_and_covers_all_findings():
    qs = eval_retrieval.build_queries()
    fq = [q for q in qs if q["set"] == "finding"]
    assert len(fq) == 68
    assert not any("CWE-" in q["query"] for q in fq)
    assert len([q for q in qs if q["set"] == "handwritten"]) >= 30


def test_triage_scoring_counts_missing_verdicts_as_wrong():
    labels = {
        "a": {"verdict": "true_positive", "priority": "P1", "acceptable": ["CWE-89"]},
        "b": {"verdict": "false_positive", "priority": "P4", "acceptable": ["CWE-78"]},
        "c": {"verdict": "true_positive", "priority": "P2", "acceptable": ["CWE-79"]},
    }
    preds = {
        "a": {"verdict": "true_positive", "priority": "P2", "cwe": "CWE-89"},
        "b": {"verdict": "false_positive", "priority": "P4", "cwe": "CWE-1"},
        "c": None,
    }
    s = metrics.score(preds, labels)
    assert s["accuracy"] == pytest.approx(2 / 3, abs=1e-3)
    assert s["recall"] == 0.5 and s["precision"] == 1.0
    assert s["priority_exact"] == pytest.approx(1 / 3, abs=1e-3)
    assert s["priority_within1"] == pytest.approx(2 / 3, abs=1e-3)
    assert s["under_prioritised_true_positives"] == 2
    assert s["invalid"] == 1


def test_baselines_cover_every_finding():
    import json

    from vulntriage import paths
    fs = json.loads(paths.FINDINGS.read_text())
    b = metrics.baseline_predictions(fs)
    for preds in b.values():
        assert set(preds) == {f["id"] for f in fs}
