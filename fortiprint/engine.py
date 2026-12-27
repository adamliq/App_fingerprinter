"""Baseline building, nearest-neighbour hunting (outliers + clusters), tuning."""
from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

from .aggregate import SessionAgg, aggregate
from .baseline import ProfileStore
from .config import Config, NetClassifier, js_text
from .embed import Embedder, get_embedder
from .fingerprint import Fingerprint, fingerprint_agg
from .graph import edge_sequence, edge_table
from .sessionize import Session
from .analyst import PATTERN_SIGNAL_KINDS, approved_on_day, pattern_matches
from .campaigns import sparse_vec
from .version import FORMAT_VERSION, StateFormatError, __version__, format_number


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
    # "in-order": baseline sessions were fingerprinted against the history before them
    # (fingerprint_in_order). States saved before that change lack it and score differently.
    fingerprints: str | None = None
    # which baseline build this is (cmd_baseline writes a new one; learning and tuning keep it): part of a campaign history
    # entry's basis (spec 3.15.4). States saved before 0.5.0 have none ("unknown": no similarity links for their entries).
    baseline_id: str | None = None

    @property
    def embedder(self) -> Embedder:
        if self._embedder is None:
            self._embedder = get_embedder(self.embedder_name)
        return self._embedder

    def save(self, d: Path) -> None:
        d.mkdir(parents=True, exist_ok=True)
        meta = {"format_version": FORMAT_VERSION, "config": self.cfg.to_dict(), "embedder": self.embedder_name,
                "fingerprints": self.fingerprints}
        if self.baseline_id is not None:
            meta["baseline_id"] = self.baseline_id
        (d / "config.json").write_text(json.dumps(meta, indent=2))
        self.profiles.save(d / "profiles.json")
        self.store.save(d)

    @classmethod
    def load(cls, d: Path) -> "State":
        """Raises StateFormatError for a state in another fingerprint format."""
        meta = json.loads((d / "config.json").read_text())
        v = format_number(meta.get("format_version", 1))
        if v > FORMAT_VERSION:
            raise StateFormatError(f"{d} was built by a newer fortiprint (fingerprint format {js_text(v)}); upgrade fortiprint to use it.")
        if v < FORMAT_VERSION:
            raise StateFormatError(
                f"{d} holds a baseline in fingerprint format {v} from an older fortiprint. This version cuts sessions "
                "at the session cap and uses new signals, so old and new fingerprints cannot be compared. "
                f"Rebuild it: fortiprint baseline LOGS --state {d}")
        return cls(Config.from_dict(meta["config"]), meta["embedder"],
                   ProfileStore.load(d / "profiles.json"), NumpyStore.load(d),
                   fingerprints=meta.get("fingerprints"),
                   baseline_id=meta["baseline_id"] if isinstance(meta.get("baseline_id"), str) else None)


def _meta(fp: Fingerprint) -> dict:
    return {"session_id": fp.session_id, "entity": fp.entity, "start": fp.start,
            "signals": [s.kind for s in fp.signals], "text": fp.text}


def fingerprint_in_order(aggs: list[SessionAgg], profiles: ProfileStore, cfg: Config) -> list[Fingerprint]:
    """Fingerprint sessions in time order, each against the host history
    *before* it, folding it into ``profiles`` afterwards.

    Live sessions are fingerprinted this way, so baseline sessions must be
    too: fingerprinting the baseline against final profiles strips every
    novelty signal from it, and ordinary novelty (a first print job, a new
    app server) then has no neighbour and reads as an outlier. On the
    2,500-host stress set (splunk_app/stress/README.md) that flagged 12% of a
    day's sessions; in time order 1.6%, with every planted attack still
    ranked below all benign sessions."""
    fps = []
    for a in sorted(aggs, key=lambda a: (a.start, a.entity)):
        fps.append(fingerprint_agg(a, profiles, cfg))
        profiles.update(a)
    return fps


def build_baseline(aggs: list[SessionAgg], cfg: Config, embedder_name: str = "hashing") -> State:
    """Fingerprint every session against the history before it (see
    fingerprint_in_order), embed and store."""
    profiles = ProfileStore()
    fps = fingerprint_in_order(aggs, profiles, cfg)
    emb = get_embedder(embedder_name)
    store = NumpyStore(emb.dim)
    if fps:
        store.add(emb.embed(fps), [_meta(fp) for fp in fps])
    return State(cfg, embedder_name, profiles, store, emb, fingerprints="in-order")


def cap_boundary(start: float, cap: float, idle: float) -> bool:
    """Whether a session starting at `start` is a cap-boundary session: with a session cap > 0, it starts less than
    `idle` (idle_gap) after a multiple of the cap (UTC), for the cap and idle gap the session was cut with. A session
    the cap started (a continuation) always starts there: its activity's previous flow was before the boundary and
    at most idle_gap earlier. A session that really begins in that interval is one too. Such a window is a snapshot
    of activity already running, which resembles other sessions less than a real start does, so these sessions may
    have their own OUTLIER threshold (cap_outlier_threshold). The same arithmetic as capBoundary in detect.js."""
    return cap > 0 and start - math.floor(start / cap) * cap < idle


# Cap-boundary sessions a baseline needs before they get a threshold of their own (CAP_TUNE_MIN in detect.js).
CAP_TUNE_MIN = 50


def cap_tune_note(n: int) -> str:
    """Why tune suggests no cap-boundary threshold: too few such sessions (capTuneNote in detect.js). A suggestion
    only: applying the result (tune --apply) clears the threshold."""
    return (f"Not enough cap-boundary sessions in the baseline for a threshold of their own ({n} of the "
            f"{CAP_TUNE_MIN} needed): applying this result clears the cap-boundary threshold, so they use the "
            "outlier threshold.")


def _cluster_signals(fp: Fingerprint) -> bool:
    return any(s.severity >= 2 and s.kind != "new_host" for s in fp.signals)


def unflagged_pattern_matches(results: list[dict], cfg: Config) -> list[dict]:
    """The report's pattern_matches: the unflagged sessions with a pattern, listed, never flagged and never assessed
    (only OUTLIER and CLUSTER flag a session): [{session_id, entity, start, end, nn_score, patterns (keys, PATTERNS
    order), approved (approved_on_day)}]. `results` are detect's ({types, fp, nn_score}). Only fingerprints with a
    signal that can give a pattern are looked at, through their Signal objects: signal dicts for every session would
    cost far more than the matching (0.8 s at 42,549 sessions)."""
    listed = []
    for r in results:
        fp = r["fp"]
        if r["types"] or not any(s.kind in PATTERN_SIGNAL_KINDS for s in fp.signals):
            continue
        keys = [m["key"] for m in pattern_matches(
            [{"kind": s.kind, "text": s.text, "details": s.details} for s in fp.signals], fp.features)]
        if keys:
            listed.append({"session_id": fp.session_id, "entity": fp.entity, "start": fp.start, "end": fp.end,
                           "nn_score": round(r["nn_score"], 4), "patterns": keys,
                           "approved": approved_on_day(cfg, fp.entity, fp.start)})
    return listed


def detect(aggs: list[SessionAgg], state: State, learn: bool = False, cut: dict | list[dict] | None = None,
           vectors_out: dict | None = None) -> dict:
    """OUTLIER and CLUSTER hunt. `cut`: the session settings the sessions were cut with (session_cap and idle_gap;
    default the state's), or a list with each session's own in the order of aggs (inputs cut in different ways),
    which decide the cap-boundary sessions; a cap-boundary session is OUTLIER below cap_outlier_threshold when that
    is set, else below outlier_threshold. `vectors_out`: a dict that receives {session_id: [[index, value], ...]} of
    every anomaly (its row of the embedding, index-sorted, values rounded to 6 decimals; for campaigns, spec 3.14)."""
    cfg = state.cfg
    cut = cut if cut is not None else {"session_cap": cfg.session_cap, "idle_gap": cfg.idle_gap}
    if isinstance(cut, list) and len(cut) != len(aggs):
        raise ValueError("detect: one cut per session is needed")
    cuts = cut if isinstance(cut, list) else [cut] * len(aggs)
    fps = [fingerprint_agg(a, state.profiles, cfg) for a in aggs]
    if not fps:
        return {"format_version": FORMAT_VERSION, "app_version": __version__, "sessions": 0, "anomalies": [],
                "pattern_matches": []}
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

    # ---- OUTLIER hunt: nothing in the historical baseline looks like this. A cap-boundary session is
    # compared with the cap-boundary threshold when one is set; it is never left out.
    cap_thr = cfg.cap_outlier_threshold
    for r, c in zip(results, cuts):
        r["cap_boundary"] = cap_boundary(r["fp"].start, c["session_cap"] or 0, c["idle_gap"])
        if r["nn_score"] < (cap_thr if r["cap_boundary"] and cap_thr is not None else cfg.outlier_threshold):
            r["types"].append("OUTLIER")

    # ---- CLUSTER hunt: near-identical sessions from *different* hosts.
    # Single-host repetition is normal for machines (NTP, backups), so a
    # cluster needs >= cluster_min_hosts distinct sources, by default the
    # shared behaviour must carry at least one meaningful key signal, and it
    # must not be something the baseline already holds (cluster_max_nn).
    S = V @ V.T
    ents = [fp.entity for fp in fps]
    parent = list(range(len(fps)))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    # signals (if required) and no near-exact match in the baseline: see Config.cluster_max_nn
    eligible = [(not cfg.cluster_require_signals or _cluster_signals(fp)) and r["nn_score"] < cfg.cluster_max_nn
                for fp, r in zip(fps, results)]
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
            "start": fp.start,
            "end": fp.end,
            "types": r["types"],
            **({"cap_boundary": True} if r["cap_boundary"] else {}),
            "nn_score": round(r["nn_score"], 4),
            "nn_session": r["nn_session"],
            "own_history_score": None if r["own_history_score"] is None else round(r["own_history_score"], 4),
            "cluster": r.get("cluster"),
            "cluster_score": round(r["cluster_score"], 4) if "cluster_score" in r else None,
            "signals": [{"pillar": s.pillar, "kind": s.kind, "severity": s.severity, "text": s.text,
                         "details": s.details} for s in fp.signals],
            "fingerprint": fp.text,
            "features": fp.features,
            "edges": edge_table(r["session"], 40, cfg.min_timing_intervals),
            "edges_in_time_order": edge_sequence(r["session"], 40, cfg.min_timing_intervals),
        })

    listed = unflagged_pattern_matches(results, cfg)
    if vectors_out is not None:
        for i, r in enumerate(results):
            if r["types"]:
                vectors_out[r["fp"].session_id] = sparse_vec(V[i])

    if learn:
        # sessions already in the baseline (overlapping inputs) are not added again, as in the browser (host.js rpc_detect)
        have = {m["session_id"] for m in state.store.meta}
        clean = [r["session"] for r in results if not r["types"] and r["session"].session_id not in have]
        if clean:
            fps2 = fingerprint_in_order(clean, state.profiles, cfg)
            state.store.add(state.embedder.embed(fps2), [_meta(fp) for fp in fps2])

    return {
        "format_version": FORMAT_VERSION,
        "sessions": len(fps),
        "thresholds": {"outlier": cfg.outlier_threshold, "cluster": cfg.cluster_threshold, "cap_outlier": cap_thr},
        "score_distribution": {
            "p1": round(float(np.percentile([r["nn_score"] for r in results], 1)), 4),
            "p50": round(float(np.median([r["nn_score"] for r in results])), 4),
        },
        "anomalies": anomalies,
        "app_version": __version__,
        "pattern_matches": listed,
    }


def _loo_percentiles(v) -> dict:
    return {p: round(float(np.percentile(v, p)), 4) for p in (0.5, 1, 5, 50)} if len(v) else {}


def tune(state: State, outlier_pct: float = 0.5, margin: float = 0.02) -> dict:
    """Auto-tune the outlier thresholds from the baseline's own leave-one-out NN scores.

    outlier: the `outlier_pct` percentile of each baseline session's best
    match elsewhere in the baseline, minus `margin` (a live session must be
    clearly less typical than the strangest normal sessions).

    With a session cap, the baseline's cap-boundary sessions (cap_boundary, with the state's own session_cap and
    idle_gap) are set apart: suggested_outlier_threshold comes from the other sessions (all, when they are fewer
    than 10), so the cap-boundary ones, which resemble each other less, do not lower it for every session, and
    suggested_cap_outlier_threshold from the cap-boundary sessions when there are at least CAP_TUNE_MIN of them
    (else None, with cap_outlier_note); groups gives each one's count and percentiles. Each session is still
    compared with the whole baseline. Without a cap, suggested_cap_outlier_threshold is None.

    The cluster threshold is not tuned (suggested_cluster_threshold is None);
    cross-host similarities are reported for reference only. Any real fleet
    has near-identical sessions on different hosts (NTP, updates, logons), so
    a high percentile of them sits at ~1.0: the old rule (p99.5 + 0.01, capped
    at 0.995) always landed on the cap and then missed the planted botnet on
    both the demo and the stress set. Benign clusters are kept out by
    cluster_require_signals and cluster_max_nn instead.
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
    cap, idle = state.cfg.session_cap or 0, state.cfg.idle_gap
    edge = np.array([cap_boundary(m["start"], cap, idle) for m in state.store.meta], dtype=bool)
    other = loo[~edge]
    out = {
        "baseline_sessions": int(len(V)),
        "loo_nn": _loo_percentiles(loo),
        "cross_host_nn": {p: round(float(np.percentile(cross, p)), 4) for p in (50, 95, 99, 99.5)} if len(cross) else {},
        # the other sessions' scores; all of them when the other sessions are too few (a baseline of cap-boundary sessions)
        "suggested_outlier_threshold": round(float(np.percentile(other if len(other) >= 10 else loo, outlier_pct)) - margin, 4),
        "suggested_cluster_threshold": None,
        "suggested_cap_outlier_threshold": None,
    }
    if cap > 0:
        n_edge = int(edge.sum())
        if n_edge >= CAP_TUNE_MIN:
            out["suggested_cap_outlier_threshold"] = round(float(np.percentile(loo[edge], outlier_pct)) - margin, 4)
        else:
            out["cap_outlier_note"] = cap_tune_note(n_edge)
        out["groups"] = {"other": {"sessions": int(len(other)), "loo_nn": _loo_percentiles(other)},
                         "cap_boundary": {"sessions": n_edge, "loo_nn": _loo_percentiles(loo[edge])}}
    return out
