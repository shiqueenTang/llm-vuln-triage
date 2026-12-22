"""BM25, dense and hybrid retrieval over the SQLite knowledge base.

hybrid = reciprocal rank fusion (RRF) of the BM25 and dense rankings:
score(d) = sum over rankings of 1 / (RRF_K + rank(d)). RRF needs no score
calibration between the two methods, which is why it is used here.
"""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from pathlib import Path

from . import store

RRF_K = 60
CANDIDATES = 50

STOPWORDS = set(
    """a an and are as at be by for from has have in into is it its of on or that the this to was
    were will with you your can could should would may might not no do does did if then than so
    such use used using detected found""".split()
)


@dataclass
class Hit:
    doc_id: str
    source: str
    ref: str
    title: str
    text: str
    score: float

    def as_dict(self, max_text: int | None = None) -> dict:
        t = self.text if max_text is None or len(self.text) <= max_text else self.text[:max_text] + "..."
        return {"source_id": f"kb:{self.doc_id}", "ref": self.ref, "title": self.title, "text": t}


def fts_query(text: str) -> str:
    toks = [t for t in re.findall(r"[a-z0-9]+", text.lower()) if t not in STOPWORDS and len(t) > 1]
    toks = list(dict.fromkeys(toks))[:64]
    return " OR ".join(f'"{t}"' for t in toks)


class Retriever:
    def __init__(self, db_path: Path | str, embedder=None):
        self.con = store.connect(db_path)
        self.embedder = embedder
        self.meta = store.meta(self.con)

    def _rows(self, rowids: list[int]) -> dict[int, tuple]:
        if not rowids:
            return {}
        q = ",".join("?" * len(rowids))
        cur = self.con.execute(f"SELECT rowid, doc_id, source, ref, title, text FROM docs WHERE rowid IN ({q})", rowids)
        return {r[0]: r for r in cur.fetchall()}

    def _filter(self, ranked: list[tuple[int, float]], source: str | None, k: int) -> list[Hit]:
        rows = self._rows([r for r, _ in ranked])
        hits = []
        for rowid, score in ranked:
            r = rows[rowid]
            if source and r[2] != source:
                continue
            hits.append(Hit(r[1], r[2], r[3], r[4], r[5], score))
            if len(hits) >= k:
                break
        return hits

    def bm25_ranked(self, query: str, n: int) -> list[tuple[int, float]]:
        fq = fts_query(query)
        if not fq:
            return []
        cur = self.con.execute(
            "SELECT rowid, bm25(docs_fts) AS s FROM docs_fts WHERE docs_fts MATCH ? ORDER BY s LIMIT ?",
            (fq, n),
        )
        return [(r[0], -r[1]) for r in cur.fetchall()]

    def dense_ranked(self, query: str, n: int) -> list[tuple[int, float]]:
        if self.embedder is None:
            raise RuntimeError("dense retrieval needs an embedder")
        v = self.embedder.embed_query(query)
        cur = self.con.execute(
            "SELECT rowid, distance FROM vec_docs WHERE embedding MATCH ? AND k = ? ORDER BY distance",
            (struct.pack(f"{len(v)}f", *v), n),
        )
        return [(r[0], 1.0 - r[1]) for r in cur.fetchall()]

    def hybrid_ranked(self, query: str, n: int) -> list[tuple[int, float]]:
        scores: dict[int, float] = {}
        for ranking in (self.bm25_ranked(query, n), self.dense_ranked(query, n)):
            for rank, (rowid, _) in enumerate(ranking, start=1):
                scores[rowid] = scores.get(rowid, 0.0) + 1.0 / (RRF_K + rank)
        return sorted(scores.items(), key=lambda kv: -kv[1])[:n]

    def search(self, query: str, k: int = 5, method: str = "hybrid", source: str | None = None) -> list[Hit]:
        n = max(CANDIDATES, k * 4) if source is None else 400
        ranked = {
            "bm25": self.bm25_ranked,
            "dense": self.dense_ranked,
            "hybrid": self.hybrid_ranked,
        }[method](query, n)
        return self._filter(ranked, source, k)
