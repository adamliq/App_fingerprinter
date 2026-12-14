"""Vector store with cosine nearest-neighbour search.

The default is an exact in-memory NumPy store persisted to disk; it handles
hundreds of thousands of sessions comfortably. ``MilvusStore`` offers the same
interface for estates that need Milvus (as in the PLoB write-up).
"""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np


class NumpyStore:
    def __init__(self, dim: int):
        self.dim = dim
        self.vectors = np.zeros((0, dim), dtype=np.float32)
        self.meta: list[dict] = []

    def __len__(self) -> int:
        return len(self.meta)

    def add(self, vectors: np.ndarray, meta: list[dict]) -> None:
        assert vectors.shape[1] == self.dim and len(vectors) == len(meta)
        self.vectors = np.vstack([self.vectors, vectors.astype(np.float32)])
        self.meta.extend(meta)

    def search(self, q: np.ndarray, k: int = 5, exclude_entity: str | None = None,
               only_entity: str | None = None) -> list[list[tuple[float, dict]]]:
        """Cosine similarity (vectors are L2-normalised so it is a dot product)."""
        if len(self) == 0:
            return [[] for _ in range(len(q))]
        sims = q @ self.vectors.T
        if exclude_entity or only_entity:
            ents = np.array([m["entity"] for m in self.meta])
            if exclude_entity:
                sims[:, ents == exclude_entity] = -np.inf
            if only_entity:
                sims[:, ents != only_entity] = -np.inf
        out = []
        for row in sims:
            idx = np.argsort(-row, kind="stable")[:k]  # ties: oldest row first, as in the browser store
            out.append([(float(row[i]), self.meta[i]) for i in idx if np.isfinite(row[i])])
        return out

    def save(self, directory: Path) -> None:
        np.save(directory / "vectors.npy", self.vectors)
        (directory / "vectors_meta.json").write_text(json.dumps(self.meta))

    @classmethod
    def load(cls, directory: Path) -> "NumpyStore":
        v = np.load(directory / "vectors.npy")
        st = cls(v.shape[1])
        st.vectors = v
        st.meta = json.loads((directory / "vectors_meta.json").read_text())
        return st


class MilvusStore:  # pragma: no cover - needs a Milvus server
    """Same interface as NumpyStore, backed by Milvus (pip install pymilvus)."""

    def __init__(self, dim: int, uri: str = "http://localhost:19530", collection: str = "fortiprint"):
        from pymilvus import MilvusClient
        self.dim, self.collection = dim, collection
        self.client = MilvusClient(uri=uri)
        if not self.client.has_collection(collection):
            self.client.create_collection(collection, dimension=dim, metric_type="COSINE",
                                          auto_id=True, enable_dynamic_field=True)

    def __len__(self) -> int:
        return int(self.client.get_collection_stats(self.collection)["row_count"])

    def add(self, vectors: np.ndarray, meta: list[dict]) -> None:
        rows = [{"vector": v.tolist(), **m} for v, m in zip(vectors, meta)]
        self.client.insert(self.collection, rows)

    def search(self, q, k=5, exclude_entity=None, only_entity=None):
        flt = ""
        if exclude_entity:
            flt = f'entity != "{exclude_entity}"'
        if only_entity:
            flt = f'entity == "{only_entity}"'
        res = self.client.search(self.collection, data=[v.tolist() for v in q], limit=k,
                                 filter=flt, output_fields=["entity", "session_id", "start"])
        return [[(float(h["distance"]), h["entity"]) for h in hits] for hits in res]
