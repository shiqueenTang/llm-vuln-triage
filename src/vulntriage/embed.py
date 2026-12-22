"""Local embeddings through Ollama.

nomic-embed-text expects a task prefix: "search_document: " for indexed text
and "search_query: " for queries. Vectors are L2-normalised so cosine
similarity and dot product agree.
"""
from __future__ import annotations

import math
import os
from typing import Protocol

DEFAULT_MODEL = os.environ.get("TRIAGE_EMBED_MODEL", "nomic-embed-text")
PREFIXES = {
    "nomic-embed-text": ("search_document: ", "search_query: "),
    "mxbai-embed-large": ("", "Represent this sentence for searching relevant passages: "),
    "all-minilm": ("", ""),
}


class Embedder(Protocol):
    model: str
    dim: int

    def embed_documents(self, texts: list[str]) -> list[list[float]]: ...
    def embed_query(self, text: str) -> list[float]: ...


def _normalise(v: list[float]) -> list[float]:
    n = math.sqrt(sum(x * x for x in v)) or 1.0
    return [x / n for x in v]


class OllamaEmbedder:
    def __init__(self, model: str = DEFAULT_MODEL, host: str | None = None, batch: int = 32):
        import ollama

        self.model = model
        self.client = ollama.Client(host=host or os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434"))
        self.batch = batch
        self.doc_prefix, self.query_prefix = PREFIXES.get(model.split(":")[0], ("", ""))
        self.dim = len(self.embed_query("dimension probe"))

    def _embed(self, texts: list[str]) -> list[list[float]]:
        out = []
        for i in range(0, len(texts), self.batch):
            resp = self.client.embed(model=self.model, input=texts[i : i + self.batch])
            out.extend(_normalise(list(v)) for v in resp["embeddings"])
        return out

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return self._embed([self.doc_prefix + t for t in texts])

    def embed_query(self, text: str) -> list[float]:
        return self._embed([self.query_prefix + text])[0]


class HashEmbedder:
    """Deterministic bag-of-words hashing embedder for unit tests (no model, no network)."""

    def __init__(self, dim: int = 64):
        self.model = f"hash-{dim}"
        self.dim = dim

    def _vec(self, text: str) -> list[float]:
        import hashlib
        import re

        v = [0.0] * self.dim
        for tok in re.findall(r"[a-z0-9]+", text.lower()):
            h = int(hashlib.sha256(tok.encode()).hexdigest(), 16)
            v[h % self.dim] += 1.0
        return _normalise(v)

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [self._vec(t) for t in texts]

    def embed_query(self, text: str) -> list[float]:
        return self._vec(text)
