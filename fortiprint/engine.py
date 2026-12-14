"""Baseline building, nearest-neighbour hunting (outliers + clusters), tuning."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

from .aggregate import SessionAgg, aggregate
from .baseline import ProfileStore
from .config import Config, NetClassifier
from .embed import Embedder, get_embedder
from .fingerprint import Fingerprint, fingerprint_agg
from .graph import edge_table
from .sessionize import Session


def to_aggs(sessions: list[Session], cfg: Config) -> list[SessionAgg]:
    nets = NetClassifier(cfg.internal_nets)
    return [aggregate(s, cfg, nets) for s in sessions]
from .store import NumpyStore


@dataclass
class State:
    cfg: Config
    embedder_name: str
    profiles: ProfileStore
    store: NumpyStore
    _embedder: Embedder | None = field(default=None, repr=False)

    @property
    def embedder(self) -> Embedder:
        if self._embedder is None:
            self._embedder = get_embedder(self.embedder_name)
        return self._embedder

    def save(self, d: Path) -> None:
        d.mkdir(parents=True, exist_ok=True)
        (d / "config.json").write_text(json.dumps(
            {"config": self.cfg.to_dict(), "embedder": self.embedder_name}, indent=2))
        self.profiles.save(d / "profiles.json")
        self.store.save(d)

    @classmethod
    def load(cls, d: Path) -> "State":
        meta = json.loads((d / "config.json").read_text())
        return cls(Config.from_dict(meta["config"]), meta["embedder"],
                   ProfileStore.load(d / "profiles.json"), NumpyStore.load(d))


def _meta(fp: Fingerprint) -> dict:
    return {"session_id": fp.session_id, "entity": fp.entity, "start": fp.start,
            "signals": [s.kind for s in fp.signals], "text": fp.text}


def build_baseline(aggs: list[SessionAgg], cfg: Config, embedder_name: str = "hashing") -> State:
    """Two passes: learn every host's history first, then fingerprint each
    session against it, so the baseline encodes *normal* behaviour (no
    spurious novelty from a host's first-ever session)."""
    profiles = ProfileStore()
    for a in aggs:
        profiles.update(a)
    fps = [fingerprint_agg(a, profiles, cfg) for a in aggs]
    emb = get_embedder(embedder_name)
    store = NumpyStore(emb.dim)
    if fps:
        store.add(emb.embed(fps), [_meta(fp) for fp in fps])
    return State(cfg, embedder_name, profiles, store, emb)


def _cluster_signals(fp: Fingerprint) -> bool:
    return any(s.severity >= 2 and s.kind != "new_host" for s in fp.signals)


def detect(aggs: list[SessionAgg], state: State, learn: bool = False) -> dict:
    cfg = state.cfg
    fps = [fingerprint_agg(a, state.profiles, cfg) for a in aggs]
    if not fps:
        return {"sessions": 0, "anomalies": []}
    V = state.embedder.embed(fps)

    nn_any = state.store.search(V, k=3)
    results = []
    for i, fp in enumerate(fps):
        nn = nn_any[i]
        own = state.store.search(V[i:i + 1], k=1, only_entity=fp.entity)[0]
        results.append({
            "fp": fp,
            "session": aggs[i],
            "nn_score": nn[0][0] if nn else -1.0,
            "nn_session": nn[0][1]["session_id"] if nn else None,
            "own_history_score": own[0][0] if own else None,
            "types": [],
        })

    # ---- OUTLIER hunt: nothing in the historical baseline looks like this.
    for r in results:
        if r["nn_score"] < cfg.outlier_threshold:
            r["types"].append("OUTLIER")

    # ---- CLUSTER hunt: near-identical sessions from *different* hosts.
    # Single-host repetition is normal for machines (NTP, backups), so a
    # cluster needs >= cluster_min_hosts distinct sources, and by default the
    # shared behaviour must carry at least one meaningful key signal.
    S = V @ V.T
    ents = [fp.entity for fp in fps]
    parent = list(range(len(fps)))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    eligible = [not cfg.cluster_require_signals or _cluster_signals(fp) for fp in fps]
    ii, jj = np.where(np.triu(S, 1) >= cfg.cluster_threshold)
    for i, j in zip(ii.tolist(), jj.tolist()):
        if ents[i] != ents[j] and eligible[i] and eligible[j]:
            parent[find(i)] = find(j)
    groups: dict[int, list[int]] = {}
    for i in range(len(fps)):
        groups.setdefault(find(i), []).append(i)
    cid = 0
    for members in groups.values():
        hosts = {ents[m] for m in members}
        if len(hosts) < cfg.cluster_min_hosts:
            continue
        cid += 1
        sims = [float(S[a, b]) for a in members for b in members if a < b]
        for m in members:
            results[m]["types"].append("CLUSTER")
            results[m]["cluster"] = {
                "id": f"C{cid}", "hosts": sorted(hosts), "size": len(members),
                "min_similarity": round(min(sims), 4), "max_similarity": round(max(sims), 4),
            }
            results[m]["cluster_score"] = max(float(S[m, o]) for o in members if o != m)

    anomalies = []
    for r in results:
        if not r["types"]:
            continue
        fp: Fingerprint = r["fp"]
        anomalies.append({
            "session_id": fp.session_id,
            "entity": fp.entity,
            "types": r["types"],
            "nn_score": round(r["nn_score"], 4),
            "nn_session": r["nn_session"],
            "own_history_score": None if r["own_history_score"] is None else round(r["own_history_score"], 4),
            "cluster": r.get("cluster"),
            "cluster_score": round(r["cluster_score"], 4) if "cluster_score" in r else None,
            "signals": [{"pillar": s.pillar, "kind": s.kind, "severity": s.severity, "text": s.text}
                        for s in fp.signals],
            "fingerprint": fp.text,
            "features": fp.features,
            "edges": edge_table(r["session"]),
        })

    if learn:
        clean = [r["session"] for r in results if not r["types"]]
        for a in clean:
            state.profiles.update(a)
        if clean:
            fps2 = [fingerprint_agg(a, state.profiles, cfg) for a in clean]
            state.store.add(state.embedder.embed(fps2), [_meta(fp) for fp in fps2])

    return {
        "sessions": len(fps),
        "thresholds": {"outlier": cfg.outlier_threshold, "cluster": cfg.cluster_threshold},
        "score_distribution": {
            "p1": round(float(np.percentile([r["nn_score"] for r in results], 1)), 4),
            "p50": round(float(np.median([r["nn_score"] for r in results])), 4),
        },
        "anomalies": anomalies,
    }


def tune(state: State, outlier_pct: float = 0.5, cluster_pct: float = 99.5, margin: float = 0.02) -> dict:
    """Auto-tune thresholds from the baseline's own leave-one-out NN scores.

    outlier: the `outlier_pct` percentile of each baseline session's best
    match elsewhere in the baseline, minus `margin` (a live session must be
    clearly less typical than the strangest normal sessions). cluster: the `cluster_pct` percentile of
    cross-host best matches (so normal fleet similarity sits below it).
    """
    V = state.store.vectors
    if len(V) < 10:
        raise ValueError("need at least 10 baseline sessions to tune")
    ents = np.array([m["entity"] for m in state.store.meta])
    S = V @ V.T
    np.fill_diagonal(S, -np.inf)
    loo = S.max(axis=1)
    cross = np.where(ents[:, None] == ents[None, :], -np.inf, S).max(axis=1)
    cross = cross[np.isfinite(cross)]  # a one-host baseline has no cross-host pairs
    return {
        "baseline_sessions": int(len(V)),
        "loo_nn": {p: round(float(np.percentile(loo, p)), 4) for p in (0.5, 1, 5, 50)},
        "cross_host_nn": {p: round(float(np.percentile(cross, p)), 4) for p in (50, 95, 99, 99.5)} if len(cross) else {},
        "suggested_outlier_threshold": round(float(np.percentile(loo, outlier_pct)) - margin, 4),
        "suggested_cluster_threshold": (round(min(0.995, float(np.percentile(cross, cluster_pct)) + 0.01), 4)
                                        if len(cross) else None),
    }
