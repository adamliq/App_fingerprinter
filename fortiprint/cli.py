"""Command line interface.

  fortiprint synth     --out DIR                      generate demo FortiGate logs
  fortiprint baseline  LOG... --state DIR             learn normal behaviour
  fortiprint tune      --state DIR [--apply]          suggest thresholds from the baseline
  fortiprint detect    LOG... --state DIR             hunt outliers + clusters, triage them
  fortiprint show      LOG... --state DIR [--src IP]  print fingerprints (debugging)
  fortiprint graph     LOG... --out FILE.cypher       export sessions as Neo4j Cypher
  fortiprint export    LOG... --out FILE.json         export session edge-aggregates (Splunk app format)
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from .analyst import analyse_all
from .config import Config
from .aggregate import SessionAgg
from .engine import State, build_baseline, detect, to_aggs, tune
from .fingerprint import fingerprint_agg
from .graph import to_cypher
from .parser import read_flows
from .sessionize import sessionize


def _cfg_args(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("sessionization")
    g.add_argument("--idle-gap", type=float, help="seconds of silence that start a new session (default 1800)")
    g.add_argument("--window", type=float, help="seconds after session start to analyse, 0 = all (default 900)")
    g.add_argument("--internal", action="append", help="internal CIDR (repeatable; default RFC1918)")
    g.add_argument("--sources", choices=["internal", "all"])


def _apply_cfg(cfg: Config, a: argparse.Namespace) -> Config:
    if getattr(a, "idle_gap", None) is not None:
        cfg.idle_gap = a.idle_gap
    if getattr(a, "window", None) is not None:
        cfg.window = a.window
    if getattr(a, "internal", None):
        cfg.internal_nets = a.internal
    if getattr(a, "sources", None):
        cfg.sources = a.sources
    return cfg


def _load_aggs(paths: list[str], cfg: Config) -> list[SessionAgg]:
    """Raw FortiGate logs, or JSON session aggregates written by `export`
    (or by the Splunk app's export button)."""
    aggs: list[SessionAgg] = []
    raw = []
    for p in paths:
        if p.endswith(".json"):
            data = json.loads(Path(p).read_text())
            aggs.extend(SessionAgg.from_dict(d) for d in data["sessions"])
        else:
            raw.append(p)
    if raw:
        aggs.extend(to_aggs(sessionize(read_flows(raw), cfg), cfg))
    aggs.sort(key=lambda s: (s.start, s.entity))
    return aggs


def _ts(t: float) -> str:
    return datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def cmd_synth(a):
    from .synth import generate
    b, l = generate(Path(a.out), seed=a.seed)
    print(f"wrote {b} and {l}")


def cmd_baseline(a):
    cfg = _apply_cfg(Config(), a)
    aggs = _load_aggs(a.logs, cfg)
    print(f"Sessionized baseline: {len(aggs)} sessions from "
          f"{len({s.entity for s in aggs})} source IPs")
    state = build_baseline(aggs, cfg, a.embedder)
    state.save(Path(a.state))
    print(f"Baseline stored in {a.state} ({len(state.store)} vectors, embedder={a.embedder})")
    if len(state.store) >= 10:
        t = tune(state)
        print(f"Suggested outlier threshold: {t['suggested_outlier_threshold']} "
              f"(apply with: fortiprint tune --apply)")


def _load_state(path: str) -> State:
    state = State.load(Path(path))
    if state.fingerprints != "in-order":
        print(f"warning: {path} was built by an older fortiprint, which fingerprinted the baseline "
              "against each host's final history; rebuild it with `fortiprint baseline` "
              "before tuning or detecting", file=sys.stderr)
    return state


def cmd_tune(a):
    state = _load_state(a.state)
    t = tune(state, a.outlier_pct, a.margin)
    print(json.dumps(t, indent=2))
    if a.apply:
        state.cfg.outlier_threshold = t["suggested_outlier_threshold"]
        state.save(Path(a.state))
        print("outlier threshold applied")


def cmd_detect(a):
    state = _load_state(a.state)
    cfg = state.cfg
    if a.outlier_threshold is not None:
        cfg.outlier_threshold = a.outlier_threshold
    if a.cluster_threshold is not None:
        cfg.cluster_threshold = a.cluster_threshold
    aggs = _load_aggs(a.logs, cfg)
    print("--- Running Anomaly Detection and Classification ---")
    print(f"Searching for nearest neighbours for {len(aggs)} new sessions "
          f"against {len(state.store)} baseline sessions...")
    report = detect(aggs, state, learn=a.learn)
    report = analyse_all(report, a.analyst, a.model)
    outl = [x for x in report["anomalies"] if "OUTLIER" in x["types"]]
    clus = [x for x in report["anomalies"] if "CLUSTER" in x["types"]]
    print(f"Found {len(outl)} potential Outlier anomalies (score < {cfg.outlier_threshold}).")
    print(f"Found {len(clus)} potential Cluster anomalies (cross-host score > {cfg.cluster_threshold}).\n")
    for x in report["anomalies"]:
        an = x["analysis"]
        tag = "+".join(x["types"])
        extra = f" cluster={x['cluster']['id']}({len(x['cluster']['hosts'])} hosts)" if x.get("cluster") else ""
        print(f"[{tag}] {x['session_id']}  nn={x['nn_score']}{extra}  "
              f"risk={an['risk_score']}/10 {an['verdict'].upper()}")
        for s in x["signals"][:4]:
            print(f"    - [{s['pillar']}] {s['text']}")
        print(f"    > {an['summary'][:300]}")
    if a.report:
        Path(a.report).write_text(json.dumps(report, indent=2, default=str))
        print(f"\nFull report: {a.report}")
    if a.learn:
        state.save(Path(a.state))
        print("Non-anomalous sessions added to the baseline.")
    return 0 if not report["anomalies"] else 2


def cmd_show(a):
    if a.state:
        state = State.load(Path(a.state))
        cfg, profiles = state.cfg, state.profiles
    else:
        from .baseline import ProfileStore
        cfg, profiles = _apply_cfg(Config(), a), ProfileStore()
    for s in _load_aggs(a.logs, cfg):
        if a.src and s.entity != a.src:
            continue
        fp = fingerprint_agg(s, profiles, cfg)
        print(f"=== Session {fp.session_id} ({_ts(fp.start)} - {_ts(fp.end)}) ===")
        print(fp.text)
        print()


def cmd_graph(a):
    cfg = _apply_cfg(Config(), a)
    aggs = _load_aggs(a.logs, cfg)
    if a.src:
        aggs = [s for s in aggs if s.entity == a.src]
    Path(a.out).write_text(to_cypher(aggs))
    print(f"wrote {len(aggs)} sessions to {a.out} (load with: cypher-shell -f {a.out})")


def cmd_export(a):
    cfg = _apply_cfg(Config(), a)
    aggs = _load_aggs(a.logs, cfg)
    if a.src:
        aggs = [s for s in aggs if s.entity == a.src]
    Path(a.out).write_text(json.dumps({"config": cfg.to_dict(), "sessions": [s.to_dict() for s in aggs]}))
    print(f"wrote {len(aggs)} session aggregates to {a.out}")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="fortiprint", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("synth", help="generate synthetic FortiGate logs")
    s.add_argument("--out", default="sample_data")
    s.add_argument("--seed", type=int, default=7)
    s.set_defaults(func=cmd_synth)

    s = sub.add_parser("baseline", help="build baseline from historical logs")
    s.add_argument("logs", nargs="+")
    s.add_argument("--state", required=True)
    s.add_argument("--embedder", default="hashing", choices=["hashing", "sentence-transformers", "openai"])
    _cfg_args(s)
    s.set_defaults(func=cmd_baseline)

    s = sub.add_parser("tune", help="suggest thresholds from the baseline score distribution")
    s.add_argument("--state", required=True)
    s.add_argument("--outlier-pct", type=float, default=0.5)
    s.add_argument("--margin", type=float, default=0.02)
    s.add_argument("--apply", action="store_true")
    s.set_defaults(func=cmd_tune)

    s = sub.add_parser("detect", help="detect outlier / cluster sessions in new logs")
    s.add_argument("logs", nargs="+")
    s.add_argument("--state", required=True)
    s.add_argument("--analyst", default="heuristic", choices=["heuristic", "claude"])
    s.add_argument("--model", help="Claude model for --analyst claude (default claude-opus-5-5)")
    s.add_argument("--report", help="write full JSON report here")
    s.add_argument("--learn", action="store_true", help="add non-anomalous sessions to the baseline")
    s.add_argument("--outlier-threshold", type=float)
    s.add_argument("--cluster-threshold", type=float)
    s.set_defaults(func=cmd_detect)

    s = sub.add_parser("show", help="print session fingerprints")
    s.add_argument("logs", nargs="+")
    s.add_argument("--state", help="baseline state (enables novelty signals)")
    s.add_argument("--src")
    _cfg_args(s)
    s.set_defaults(func=cmd_show)

    s = sub.add_parser("export", help="export session edge-aggregates as JSON (the Splunk app's format)")
    s.add_argument("logs", nargs="+")
    s.add_argument("--out", required=True)
    s.add_argument("--src")
    _cfg_args(s)
    s.set_defaults(func=cmd_export)

    s = sub.add_parser("graph", help="export sessions as Neo4j Cypher")
    s.add_argument("logs", nargs="+")
    s.add_argument("--out", required=True)
    s.add_argument("--src")
    _cfg_args(s)
    s.set_defaults(func=cmd_graph)

    a = p.parse_args(argv)
    return a.func(a) or 0


if __name__ == "__main__":
    sys.exit(main())
