"""Fingerprint -> vector.

* ``hashing`` (default): local, dependency-free, deterministic. Uses the
  fingerprint's weighted tokens with the signed hashing trick. No data leaves
  the box, which matters for firewall logs.
* ``sentence-transformers``: local neural text embedding of ``Fingerprint.text``.
* ``openai``: ``text-embedding-3-large`` as in the original PLoB write-up.

Thresholds are embedder-specific: re-run ``fortiprint tune`` after switching.
"""
from __future__ import annotations

from functools import lru_cache
from typing import Protocol, Sequence

import numpy as np

from .fingerprint import Fingerprint


class Embedder(Protocol):
    name: str
    dim: int

    def embed(self, fps: Sequence[Fingerprint]) -> np.ndarray: ...


def _normalise(m: np.ndarray) -> np.ndarray:
    norms = np.linalg.norm(m, axis=1, keepdims=True)
    norms[norms == 0] = 1.0
    return (m / norms).astype(np.float32)


@lru_cache(maxsize=1 << 16)
def token_hash(token: str) -> int:
    """FNV-1a 32-bit over UTF-8, then the murmur3 fmix32 finaliser.

    Chosen because it is trivial to reproduce bit-for-bit in JavaScript
    (Math.imul), so the browser app produces identical vectors.
    """
    h = 0x811C9DC5
    for b in token.encode("utf-8"):
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    h ^= h >> 16
    return h


class HashingEmbedder:
    name = "hashing"

    def __init__(self, dim: int = 2048):
        self.dim = dim

    def _slot(self, token: str) -> tuple[int, float]:
        h = token_hash(token)
        return h % self.dim, (1.0 if h >> 31 else -1.0)

    def embed(self, fps: Sequence[Fingerprint]) -> np.ndarray:
        m = np.zeros((len(fps), self.dim), dtype=np.float64)
        for i, fp in enumerate(fps):
            for tok in sorted(fp.tokens):  # fixed order => bit-identical sums across languages
                w = fp.tokens[tok]
                j, sign = self._slot(tok)
                m[i, j] += sign * w
        return _normalise(m)


class SentenceTransformerEmbedder:
    name = "sentence-transformers"

    def __init__(self, model: str = "all-MiniLM-L6-v2"):
        from sentence_transformers import SentenceTransformer  # optional dependency
        self.model = SentenceTransformer(model)
        self.dim = self.model.get_sentence_embedding_dimension()

    def embed(self, fps: Sequence[Fingerprint]) -> np.ndarray:
        return _normalise(np.asarray(self.model.encode([fp.text for fp in fps])))


class OpenAIEmbedder:
    name = "openai"

    def __init__(self, model: str = "text-embedding-3-large"):
        from openai import OpenAI  # optional dependency
        self.client = OpenAI()
        self.model = model
        self.dim = 3072 if model.endswith("large") else 1536

    def embed(self, fps: Sequence[Fingerprint]) -> np.ndarray:
        out = []
        for i in range(0, len(fps), 256):
            resp = self.client.embeddings.create(model=self.model, input=[f.text for f in fps[i:i + 256]])
            out.extend(d.embedding for d in resp.data)
        return _normalise(np.asarray(out))


def get_embedder(name: str, **kw) -> Embedder:
    if name == "hashing":
        return HashingEmbedder(**kw)
    if name in ("sentence-transformers", "st"):
        return SentenceTransformerEmbedder(**kw)
    if name == "openai":
        return OpenAIEmbedder(**kw)
    raise ValueError(f"unknown embedder {name!r}")
