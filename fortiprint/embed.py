"""Fingerprint -> vector.

* ``hashing`` (default): local, dependency-free, deterministic. Uses the
  fingerprint's weighted tokens with the signed hashing trick. No data leaves
  the box, which matters for firewall logs.
* ``sentence-transformers``: local neural text embedding of ``Fingerprint.text``.
* ``openai``: ``text-embedding-3-large`` as in the original PLoB write-up.

Thresholds are embedder-specific: re-run ``fortiprint tune`` after switching.
"""
from __future__ import annotations

import hashlib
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


class HashingEmbedder:
    name = "hashing"

    def __init__(self, dim: int = 2048):
        self.dim = dim

    def _slot(self, token: str) -> tuple[int, float]:
        h = int.from_bytes(hashlib.blake2b(token.encode(), digest_size=8).digest(), "little")
        return h % self.dim, (1.0 if (h >> 63) & 1 else -1.0)

    def embed(self, fps: Sequence[Fingerprint]) -> np.ndarray:
        m = np.zeros((len(fps), self.dim), dtype=np.float64)
        for i, fp in enumerate(fps):
            for tok, w in fp.tokens.items():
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
