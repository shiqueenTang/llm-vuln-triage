"""The knowledge base as one SQLite file.

- table docs: the text and metadata
- docs_fts: an FTS5 index (porter stemming) used for BM25
- vec_docs: a sqlite-vec vec0 table with one cosine-distance vector per doc

Why SQLite + sqlite-vec: the corpus is small (about 1,700 chunks), so an exact
brute-force KNN scan takes milliseconds and there is no need for an ANN index
or a server. BM25 (FTS5) and vectors live in the same file, which keeps the
hybrid search simple and the whole index easy to inspect with the sqlite3 CLI.
"""
from __future__ import annotations

import json
import sqlite3
import struct
from pathlib import Path

import sqlite_vec


def _blob(v: list[float]) -> bytes:
    return struct.pack(f"{len(v)}f", *v)


def connect(db_path: Path | str) -> sqlite3.Connection:
    con = sqlite3.connect(str(db_path))
    con.enable_load_extension(True)
    sqlite_vec.load(con)
    con.enable_load_extension(False)
    return con


def build(db_path: Path | str, docs: list[dict], embedder) -> None:
    db_path = Path(db_path)
    if db_path.exists():
        db_path.unlink()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    con = connect(db_path)
    con.executescript(
        f"""
        CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE docs(rowid INTEGER PRIMARY KEY, doc_id TEXT UNIQUE, source TEXT,
                          ref TEXT, title TEXT, text TEXT);
        CREATE VIRTUAL TABLE docs_fts USING fts5(title, text, tokenize='porter unicode61');
        CREATE VIRTUAL TABLE vec_docs USING vec0(embedding float[{embedder.dim}] distance_metric=cosine);
        """
    )
    vectors = embedder.embed_documents([f"{d['title']}\n{d['text']}" for d in docs])
    for i, (d, v) in enumerate(zip(docs, vectors), start=1):
        con.execute(
            "INSERT INTO docs(rowid, doc_id, source, ref, title, text) VALUES (?,?,?,?,?,?)",
            (i, d["doc_id"], d["source"], d["ref"], d["title"], d["text"]),
        )
        con.execute("INSERT INTO docs_fts(rowid, title, text) VALUES (?,?,?)", (i, d["title"], d["text"]))
        con.execute("INSERT INTO vec_docs(rowid, embedding) VALUES (?, ?)", (i, _blob(v)))
    con.execute("INSERT INTO meta VALUES ('embed_model', ?)", (embedder.model,))
    con.execute("INSERT INTO meta VALUES ('embed_dim', ?)", (str(embedder.dim),))
    con.execute("INSERT INTO meta VALUES ('n_docs', ?)", (str(len(docs)),))
    con.commit()
    con.close()


def meta(con: sqlite3.Connection) -> dict:
    return dict(con.execute("SELECT key, value FROM meta").fetchall())


def main() -> None:
    import argparse

    from . import paths
    from .embed import OllamaEmbedder

    ap = argparse.ArgumentParser(description="Embed data/kb/docs.jsonl into the SQLite store")
    ap.add_argument("--docs", default=str(paths.KB_DIR / "docs.jsonl"))
    ap.add_argument("--db", default=str(paths.KB_DB))
    ap.add_argument("--model", default=None)
    a = ap.parse_args()
    docs = [json.loads(line) for line in open(a.docs)]
    emb = OllamaEmbedder(a.model) if a.model else OllamaEmbedder()
    build(a.db, docs, emb)
    print(f"indexed {len(docs)} docs with {emb.model} (dim {emb.dim}) -> {a.db}")


if __name__ == "__main__":
    main()
