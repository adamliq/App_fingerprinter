"""Command line interface.

  fortiprint synth     --out DIR [--inbound]          generate demo FortiGate logs
  fortiprint baseline  LOG... --state DIR             learn normal behaviour
  fortiprint tune      --state DIR [--apply]          suggest thresholds from the baseline
  fortiprint detect    LOG... --state DIR [--history] hunt outliers + clusters, triage them
                       [--no-intel] [--intel-csv FILE]... [--intel-max-age-days N]
  fortiprint campaigns --state DIR [--id K0003]       the campaign history detect --history keeps
  fortiprint show      LOG... --state DIR [--src IP]  print fingerprints (debugging)
  fortiprint graph     LOG... --out FILE.cypher       export sessions as Neo4j Cypher
  fortiprint export    LOG... --out FILE.json         export session edge-aggregates (Splunk app format)
  fortiprint patterns  REPORT [--pattern KEY]         the attack-type patterns of a detect --report
  fortiprint catalogue [--markdown]                   what FortiPrint looks for, and what traffic logs cannot show
  fortiprint intel list                               the built-in threat-intel table (id, address, shared)
  fortiprint intel show ID                            one built-in indicator (c261455:142)
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import os
import re
import sys
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import NoReturn

from .analyst import AI_SENTENCE, IMPACT_SENTENCE, PATTERNS, analyse_all, pattern_matches, plural
from .campaigns import (analysed_days, basis_of, campaign_clause, campaign_lines, clean_history, history_campaigns,
                        history_days, history_line, history_linked_by, history_newer, history_stale, link_history,
                        link_words, popularity_snapshot, relink_history, routine_only, run_campaigns, run_key)
from .catalogue import catalogue, markdown as catalogue_markdown, routine_patterns
from .config import Config, js_text
from .intel.contacts import contacts_from_flows
from .intel.match import attach_intel, intel_on, intel_popularity, intel_sources, run_intel
from .aggregate import SessionAgg
from .engine import State, build_baseline, detect, to_aggs, tune
from .version import FORMAT_VERSION, StateFormatError, format_number
from .fingerprint import fingerprint_agg
from .graph import to_cypher
from .parser import read_flows
from .sessionize import sessionize


def _cfg_args(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("sessionization")
    g.add_argument("--idle-gap", type=float, help="seconds of silence that start a new session (default 1800)")
    g.add_argument("--window", type=float, help="seconds after session start to analyse, 0 = all (default 900)")
    g.add_argument("--session-cap", type=float, help="start a new session at each UTC multiple of this many seconds, for activity "
                                                     "that began at least --window seconds before it (0 = off; default 86400)")
    g.add_argument("--internal", action="append", help="internal CIDR (repeatable; default RFC1918)")
    g.add_argument("--sources", choices=["internal", "all"])


# the dest of each _cfg_args flag (None when not given on the command line)
SESSION_FLAGS = ("idle_gap", "window", "session_cap", "internal", "sources")


def _whole(v):
    """A whole number as an int, so a state's config and an export's session_params hold 21600, not 21600.0."""
    return int(v) if isinstance(v, float) and v.is_integer() else v


def _fail(text: str) -> NoReturn:
    print(f"error: {text}", file=sys.stderr)
    raise SystemExit(1)


def _apply_cfg(cfg: Config, a: argparse.Namespace) -> Config:
    if getattr(a, "idle_gap", None) is not None:
        cfg.idle_gap = _whole(a.idle_gap)
    if getattr(a, "window", None) is not None:
        cfg.window = _whole(a.window)
    if getattr(a, "session_cap", None) is not None:
        cfg.session_cap = _whole(a.session_cap)
    if getattr(a, "internal", None):
        cfg.internal_nets = a.internal
    if getattr(a, "sources", None):
        cfg.sources = a.sources
    errs = cfg.validate()
    if errs:
        for e in errs:
            print(f"error: {e}", file=sys.stderr)
        raise SystemExit(1)
    return cfg


# The settings that decide what a session is: sessions cut with other values cannot be compared.
SESSION_PARAMS = ("idle_gap", "window", "min_flows", "session_cap", "sources", "internal_nets")


def session_params(cfg: Config) -> dict:
    return {k: getattr(cfg, k) for k in SESSION_PARAMS}


def _fmt_param(v) -> str:
    """A session setting in a text, as fmtParam and paramsDiff in host.js write it."""
    return " ".join(js_text(x) for x in v) if isinstance(v, list) else js_text(v)


# The type of each session setting a file may record (SESSION_PARAM_TYPES in splunk_app/src/worker/formats.js).
SESSION_PARAM_TYPES = {"idle_gap": "number", "window": "number", "min_flows": "number", "session_cap": "number",
                       "sources": "text", "internal_nets": "texts"}


def _finite(v) -> bool:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return False
    try:
        return math.isfinite(v)
    except OverflowError:  # an integer too large for a double: Infinity in JavaScript
        return False


def _short_text(v) -> bool:
    """A string of at most 64 characters, counted as JavaScript counts them (UTF-16 code units)."""
    return isinstance(v, str) and len(v.encode("utf-16-le")) <= 128


def clean_session_params(p) -> dict:
    """The session settings a file records that have their config type, as formats.js cleanSessionParams keeps
    them: finite numbers (not true or false), a text of at most 64 characters, a list of at most 1000 such texts.
    Anything else is ignored, as if it was not recorded."""
    if not isinstance(p, dict):
        return {}
    out = {}
    for k, t in SESSION_PARAM_TYPES.items():
        v = p.get(k)
        if (_finite(v) if t == "number" else _short_text(v) if t == "text"
                else isinstance(v, list) and len(v) <= 1000 and all(_short_text(x) for x in v)):
            out[k] = list(v) if t == "texts" else v
    return out


def _params_diff(stored: dict, cur: dict) -> str:
    """'k: old → new; …' for each session setting in `stored` that differs in `cur`
    (the same text as paramsDiff in splunk_app/src/worker/host.js)."""
    out = []
    for k in SESSION_PARAMS:
        if k not in stored or stored[k] == cur.get(k):
            continue
        out.append("internal ranges changed" if k == "internal_nets" else f"{k}: {_fmt_param(stored[k])} → {_fmt_param(cur.get(k))}")
    return "; ".join(out)


def _cut_text(p: str, own: dict, cur: dict, keys: list[str]) -> str:
    """'{p}: sessions were cut with k=v, …; the current settings are k=v, ….' for the differing `keys`."""
    return (f"{p}: sessions were cut with {', '.join(f'{k}={_fmt_param(own[k])}' for k in keys)}; "
            f"the current settings are {', '.join(f'{k}={_fmt_param(cur[k])}' for k in keys)}.")


@dataclass
class Cut:
    """How one input file's sessions were cut: only sessions cut the same way can be compared."""
    path: str
    params: dict          # the session settings (SESSION_PARAMS) they were cut with
    legacy: bool = False  # format 1 (0.3.0 or older): cut without the session cap, so params has session_cap 0


# What export and baseline say when they refuse JSON sessions cut otherwise than they would record:
# (legacy sessions while the session cap is on, other session settings)
EXPORT_REFUSAL = ("Export them again from the raw logs with this version, or pass --session-cap 0.",
                  "Export from the raw logs, or pass the same session settings.")
BASELINE_REFUSAL = ("A baseline with the session cap needs sessions cut by this version: build it from the raw logs, "
                    "or pass --session-cap 0.",
                    "Pass the same session settings, or build the baseline from the raw logs.")

# The fields of a session aggregate and of its edges, with their types ("number": finite, not true or false;
# "number?": also null); fields marked optional may be left out (they have defaults).
_SESSION_FIELDS = {"session_id": "text", "entity": "text", "start": "number", "end": "number", "flows": "number",
                   "truncated": "number optional", "burst": "number optional", "edges": "list"}
_EDGE_FIELDS = {"dst": "text", "service": "text", "internal": "bool", "flows": "number optional",
                "blocked": "number optional", "sent": "number optional", "rcvd": "number optional",
                "first": "number optional", "last": "number optional", "iv_mean": "number optional",
                "iv_cv": "number? optional"}


def _fields_ok(d: dict, fields: dict) -> bool:
    for k, t in fields.items():
        if k not in d:
            if "optional" in t:
                continue
            return False
        v = d[k]
        ok = (isinstance(v, str) if t == "text" else isinstance(v, bool) if t == "bool"
              else isinstance(v, list) if t == "list" else (v is None and "?" in t) or _finite(v))
        if not ok:
            return False
    return True


def _session_ok(d: dict) -> bool:
    """A session aggregate with every field of the type the engine reads, so a wrong file is refused before use."""
    return _fields_ok(d, _SESSION_FIELDS) and all(isinstance(e, dict) and _fields_ok(e, _EDGE_FIELDS) for e in d["edges"])


def _read_sessions(p: str) -> tuple[dict, list[SessionAgg]]:
    """A JSON sessions file and its sessions; exits with an error for any other file."""
    try:
        # utf-8-sig: a byte order mark is skipped, as the browser's TextDecoder does
        data = json.loads(Path(p).read_text(encoding="utf-8-sig"))
        if isinstance(data, dict) and isinstance(data.get("sessions"), list) \
                and all(isinstance(d, dict) for d in data["sessions"]):
            newest = max([format_number(d.get("v", 1)) for d in data["sessions"]]
                         + ([format_number(data["format_version"])] if "format_version" in data else []), default=FORMAT_VERSION)
            if newest > FORMAT_VERSION:
                _fail(f"{p}: sessions written by a newer fortiprint (format {js_text(newest)}); upgrade fortiprint to read them.")
            if all(_session_ok(d) for d in data["sessions"]):
                return data, [SessionAgg.from_dict(d) for d in data["sessions"]]
    # not JSON (or not UTF-8), nested too deeply, or edges with fields the aggregate does not have
    except (ValueError, KeyError, TypeError, RecursionError):
        pass
    _fail(f"{p} is not a fortiprint sessions file.")


# Whitespace as JavaScript's \s matches it, so a file's first character is found as the browser finds it.
_JS_SPACE = "\t\n\v\f\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
_JSON_START = re.compile(f"[{_JS_SPACE}]*[{{\\[]")


def is_sessions_file(p: str) -> bool:
    """Whether an input is a JSON sessions file rather than a log: its name ends in .json (in any case), or its text
    starts with { or [ (within its first 2000 characters), as the browser decides (formats.js isSessionsFile). A
    file that is neither is read as FortiGate logs."""
    if p.lower().endswith(".json"):
        return True
    try:
        with open(p, "rb") as fh:
            head = fh.read(8192).decode("utf-8", errors="replace")[:2000]
    except OSError:
        return False  # read_flows reports it
    return _JSON_START.match(head) is not None


def _load_aggs(paths: list[str], cfg: Config, run_warnings: list[dict] | None = None,
               cuts: list[Cut] | None = None, refuse: tuple[str, str] | None = None,
               agg_cuts: list[dict] | None = None, flows_out: list | None = None) -> list[SessionAgg]:
    """Raw FortiGate logs, or JSON session aggregates written by `export`
    (or by the Splunk app's export button). Problems with JSON files from another
    version are printed and, when `run_warnings` is given, appended to it.
    `cuts` (when given) gets how each file's sessions were cut: raw logs with `cfg`.
    `agg_cuts` (when given) gets the same for each returned session, in their order.
    With `refuse` (EXPORT_REFUSAL, BASELINE_REFUSAL), a JSON file whose sessions are legacy or
    were cut with other session settings than `cfg` is an error instead of a warning.
    `flows_out` (when given) gets every flow parsed from the raw logs (read once: threat intel contacts, spec 3.4.2)."""
    loaded_cut: list[tuple[SessionAgg, dict]] = []
    raw = []
    cur = session_params(cfg)

    def warn(text: str) -> None:
        print(f"warning: {text}", file=sys.stderr)
        if run_warnings is not None:
            run_warnings.append({"severity": "minor", "text": text})

    for p in paths:
        if is_sessions_file(p):
            data, loaded = _read_sessions(p)
            legacy = any(format_number(d.get("v", 1)) < FORMAT_VERSION for d in data["sessions"])
            # as the browser (host.js rpc_loadFiles): the recorded settings of their type over the current ones;
            # older versions had no cap, so their sessions are cut as with session_cap 0
            own = clean_session_params(data.get("session_params"))
            keys = [k for k in own if own[k] != cur[k]]
            cut = {**cur, **({"session_cap": 0} if legacy else {}), **own}
            if cuts is not None:
                cuts.append(Cut(p, cut, legacy))
            if refuse and legacy and cut["session_cap"] != cur["session_cap"]:
                _fail(f"{p} holds sessions written by an older fortiprint (cut without the session cap). {refuse[0]}")
            if refuse and keys:
                _fail(f"{_cut_text(p, own, cur, keys)} {refuse[1]}")
            if legacy:
                warn(f"{p}: sessions written by an older version, without the session cap: an always-on source IP is "
                     "one long session there. Load the raw logs, or export them again with this version, if you can.")
            if keys:
                warn(_cut_text(p, own, cur, keys))
            loaded_cut.extend((a, cut) for a in loaded)
        else:
            raw.append(p)
            if cuts is not None:
                cuts.append(Cut(p, dict(cur)))
    if raw:
        flows = read_flows(raw)
        if flows_out is not None:
            flows = list(flows)
            flows_out.extend(flows)
        loaded_cut.extend((a, dict(cur)) for a in to_aggs(sessionize(flows, cfg), cfg))
    loaded_cut.sort(key=lambda ac: (ac[0].start, ac[0].entity))
    if agg_cuts is not None:
        agg_cuts.extend(c for _, c in loaded_cut)
    return [a for a, _ in loaded_cut]


def _ts(t: float) -> str:
    return datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def cmd_synth(a):
    from .synth import generate
    truth = Path(a.out) / "truth.json"
    had_truth = truth.exists()
    b, l = generate(Path(a.out), seed=a.seed, inbound=a.inbound)
    print(f"wrote {b} and {l}")
    if had_truth and not truth.exists():
        print(f"removed {truth}: the ground truth of an earlier --inbound run, which these logs no longer hold")
    if a.inbound:
        print(f"inbound traffic from external source IPs added (analyse it with --sources all); its ground truth: {truth}")


def cmd_baseline(a):
    cfg = _apply_cfg(Config(), a)
    # the state records cfg as the settings its sessions were cut with
    aggs = _load_aggs(a.logs, cfg, refuse=BASELINE_REFUSAL)
    print(f"Sessionized baseline: {len(aggs)} sessions from "
          f"{len({s.entity for s in aggs})} source IPs")
    state = build_baseline(aggs, cfg, a.embedder)
    # a new baseline build: campaign history entries of another build are not compared by similarity (spec 3.15.4)
    state.baseline_id = str(int(time.time() * 1000))
    state.save(Path(a.state))
    print(f"Baseline stored in {a.state} ({len(state.store)} vectors, embedder={a.embedder})")
    if len(state.store) >= 10:
        t = tune(state)
        print(_suggestion_line(t))


def _suggestion_line(t: dict) -> str:
    """The thresholds `tune` suggests, as baseline prints them: the cap-boundary one only with a session cap."""
    line = f"Suggested outlier threshold: {t['suggested_outlier_threshold']}"
    if t.get("suggested_cap_outlier_threshold") is not None:
        line += f", for cap-boundary sessions: {t['suggested_cap_outlier_threshold']}"
    line += " (apply with: fortiprint tune --apply)"
    return line + (f". {t['cap_outlier_note']}" if t.get("cap_outlier_note") else "")


def _open_state(path: str) -> State:
    try:
        return State.load(Path(path))
    except StateFormatError as e:
        print(f"error: {e}", file=sys.stderr)
        raise SystemExit(1)


def _load_state(path: str) -> State:
    state = _open_state(path)
    if state.fingerprints != "in-order":
        print(f"warning: {path} was built by an older fortiprint, which fingerprinted the baseline "
              "against each host's final history; rebuild it with `fortiprint baseline` "
              "before tuning or detecting", file=sys.stderr)
    return state


# The tuning parameters' ranges, as the app's Vector DB fields allow them (TUNE_RANGES in splunk_app/src/ui/triage.js).
TUNE_RANGES = {"outlier_pct": ("--outlier-pct", 0, 50), "margin": ("--margin", 0, 0.5)}


def cmd_tune(a):
    for k, (flag, lo, hi) in TUNE_RANGES.items():
        v = getattr(a, k)
        if not (math.isfinite(v) and lo <= v <= hi):
            _fail(f"{flag} must be a number from {js_text(lo)} to {js_text(hi)} (got {js_text(v)})")
    state = _load_state(a.state)
    try:
        t = tune(state, a.outlier_pct, a.margin)
    except ValueError as e:  # too few baseline sessions
        _fail(str(e))
    print(json.dumps(t, indent=2))
    if a.apply:
        # both thresholds: no cap-boundary suggestion (too few such sessions, or no session cap) clears the
        # cap-boundary threshold, so those sessions use the outlier threshold
        state.cfg.outlier_threshold = t["suggested_outlier_threshold"]
        state.cfg.cap_outlier_threshold = t["suggested_cap_outlier_threshold"]
        # a suggestion out of range (a margin that takes it below -1) is not stored, as the app's Apply refuses it
        errs = [e for e in state.cfg.validate() if e.startswith(("outlier_threshold ", "cap_outlier_threshold "))]
        if errs:
            _fail(f"{'; '.join(errs)}: not applied")
        state.save(Path(a.state))
        if "groups" not in t:
            print("outlier threshold applied")
        elif t["suggested_cap_outlier_threshold"] is None:
            print("outlier threshold applied; cap-boundary sessions use it too")
        else:
            print("outlier threshold and cap-boundary threshold applied")


def cmd_detect(a):
    state = _load_state(a.state)
    cfg = state.cfg
    # the thresholds given on the command line, each checked as Config.validate checks it: a value out of range is an
    # error (status 1), not a run that flags every session or none (status 2 or 0)
    given = {k: getattr(a, k) for k in ("outlier_threshold", "cluster_threshold", "cap_outlier_threshold") if getattr(a, k) is not None}
    for k, v in given.items():
        setattr(cfg, k, v)
    errs = [e for e in cfg.validate() if e.split(" ", 1)[0] in given]
    if errs:
        _fail("; ".join(errs))
    # the campaign history's lock, held from before anything is written until the history is (exit 1 when another
    # fortiprint process holds it)
    lock = _history_lock(Path(a.state)) if a.history else None
    run_warnings: list[dict] = []
    cuts: list[Cut] = []
    agg_cuts: list[dict] = []
    # threat intel (spec 2.12, 3.2): the lists of this run; matched after detection, never flags
    prep = _intel_prep(a, cfg)
    flows: list | None = [] if intel_on(prep) else None
    aggs = _load_aggs(a.logs, cfg, run_warnings, cuts, agg_cuts=agg_cuts, flows_out=flows)
    # sessions cut otherwise than the baseline's are not learned (as rpc_detect in the browser)
    diffs = list(dict.fromkeys(d for d in (_params_diff(session_params(cfg), c.params) for c in cuts) if d))
    learn = a.learn and not diffs
    print("--- Running Anomaly Detection and Classification ---")
    print(f"Searching for nearest neighbours for {len(aggs)} new sessions "
          f"against {len(state.store)} baseline sessions...")
    # the baseline popularity of the run's external destinations, before detect: learning changes the profiles
    pop = popularity_snapshot(state.profiles, aggs)
    contacts, files = None, any(is_sessions_file(p) for p in a.logs)
    if flows is not None and len(flows) > 0:
        contacts = contacts_from_flows(flows, prep["entries"], cfg)
    # keyed by canonical address (spec 3.2.2): the profiles keep addresses as logged
    intel_pop = (intel_popularity(state.profiles, {e.dst for x in aggs for e in x.edges}
                                  | {v for r in (contacts or {}).get("rows", []) for v in (r["src"], r["dst"])})
                 if intel_on(prep) else {})
    have = {m["session_id"] for m in state.store.meta}
    vectors: dict = {}
    # each session's own cut decides whether it is a cap-boundary session, whatever else is loaded with it
    report = detect(aggs, state, learn=learn, cut=agg_cuts, vectors_out=vectors)
    if intel_on(prep):
        flagged = {x["session_id"] for x in report["anomalies"]}
        learned = [x.session_id for x in aggs if learn and x.session_id not in flagged and x.session_id not in have]
        note = None if contacts is not None else {"reason": "no_flows"}
        built = run_intel(aggs, report, prep, cfg, contacts=contacts, pop=intel_pop, learned=learned, contacts_note=note)
        built["intel"]["matched_over"] = {"flows": len(flows or []), "session_files": files}
        attach_intel(report, built)
    else:
        report["intel"] = {"v": 1, "sources": prep["sources"], "status": "off"}
    report = analyse_all(report, a.analyst, a.model, cfg=cfg, run_warnings=run_warnings)
    # campaigns in this run (display only: after the analyses, which never read them)
    run_campaigns(report, aggs, cfg, pop, vectors)
    outl = [x for x in report["anomalies"] if "OUTLIER" in x["types"]]
    clus = [x for x in report["anomalies"] if "CLUSTER" in x["types"]]
    cap_text = (f"; cap-boundary sessions < {cfg.cap_outlier_threshold}"
                if cfg.cap_outlier_threshold is not None and any(c["session_cap"] for c in agg_cuts) else "")
    print(f"Found {len(outl)} potential Outlier anomalies (score < {cfg.outlier_threshold}{cap_text}).")
    print(f"Found {len(clus)} potential Cluster anomalies (cross-host score > {cfg.cluster_threshold}).\n")
    for x in report["anomalies"]:
        print("\n".join(_anomaly_lines(x)))
    patterns = _patterns_lines(report.get("patterns") or {})
    if patterns:
        print("\n" + "\n".join(patterns))
    camps = campaign_lines(report["campaigns"])
    if camps:
        print("\n--- Campaigns in this run ---\n" + "\n".join(camps))
    print("\n" + "\n".join(_intel_lines(report)))
    if lock is not None:
        with lock:
            _update_history(Path(a.state), report, aggs, state)
    if a.report:
        Path(a.report).write_text(json.dumps(report, indent=2, default=str))
        print(f"\nFull report: {a.report}")
    if learn:
        state.save(Path(a.state))
        print("Non-anomalous sessions added to the baseline.")
    elif a.learn:
        for d in diffs:
            print(f"warning: Clean sessions were not added to the baseline: it was built with different session settings ({d}). "
                  "Rebuild the baseline to use the new settings.", file=sys.stderr)
    return 0 if not report["anomalies"] else 2


def _anomaly_lines(x: dict) -> list[str]:
    """One anomaly's block in the detect output: the five triage parts, the first signals and the summary."""
    an = x["analysis"]
    aa, quality = an["attack_assessment"], an["evidence_quality"]["rating"]
    if quality == "good":
        quality += " (within FortiPrint's checks)"
    tag = "+".join(x["types"])
    # a cluster has at least cluster_min_hosts (>= 2) source IPs
    extra = f" cluster={x['cluster']['id']}({len(x['cluster']['hosts'])} source IPs)" if x.get("cluster") else ""
    # the summary without its fixed tail, which has a line of its own
    body = an["summary"].removesuffix(" " + IMPACT_SENTENCE + " " + AI_SENTENCE)
    if len(body) > 300:
        body = body[:300] + "…"
    return [f"[{tag}] {x['session_id']}  nn={x['nn_score']}{extra}",
            f"    attack: {aa['label']} (score {aa['score']}/10) | execution: {an['execution']['label']} | evidence: {quality}",
            f"    impact: {an['impact']} | AI involvement: {an['ai_involvement']}",
            *_intel_line(x),
            *_campaign_line(x),
            *(f"    - [{s['pillar']}] {s['text']}" for s in x["signals"][:4]),
            f"    > {body}"]


# ------------------------------------------------------------------ threat intel (spec 2.12)
INTEL_HIT_LINES = 50


def _intel_prep(a, cfg: Config) -> dict:
    """The run's lists: the built-in one (unless --no-intel or cfg intel_builtin is off), the typed list (cfg
    intel_list) and each --intel-csv file (label: its file name). A CSV without an ip column is an error (exit 1)."""
    if a.intel_max_age_days is not None:
        # for this run only: the state's config (saved by --learn) keeps its own value
        cfg = replace(cfg, intel_max_age_days=a.intel_max_age_days)
        errs = [e for e in cfg.validate() if e.startswith("intel_max_age_days ")]
        if errs:
            _fail(errs[0].replace("intel_max_age_days", "--intel-max-age-days", 1))
    lookups = []
    for path in a.intel_csv or []:
        try:
            with open(path, newline="", encoding="utf-8-sig", errors="replace") as fh:
                reader = csv.DictReader(fh)
                if "ip" not in (reader.fieldnames or []):
                    _fail(f"{path}: no ip column (an --intel-csv file needs the columns of a threat-intel lookup: ip, "
                          "and optionally threat_key, description, weight, time, disabled)")
                rows = [{k: v for k, v in r.items() if k} for r in reader]
        except OSError as e:
            _fail(f"{path}: {e.strerror or e}")
        lookups.append({"name": Path(path).name, "label": Path(path).name, "rows": rows, "fetched_at": time.time()})
    builtin = info = None
    if cfg.intel_builtin and not a.no_intel:
        from .intel.table import builtin_entries, table_info
        builtin, info = builtin_entries(), table_info()
    return intel_sources(cfg, builtin=builtin, builtin_info=info, lookups=lookups)


def _intel_ref_text(r: dict) -> str:
    strength = ", low confidence" if r.get("source") == "builtin" else (
        f", weight {r['weight']}" if r.get("weight") is not None else "")
    return f"{r['label']} {r['key']}{strength}"


def _not_scored(m: dict) -> str:
    """Why a match that is shown is not scored, or ""."""
    if m.get("usable"):
        return ""
    if m.get("common"):
        return "; common, not scored"
    if m.get("ignored"):
        return "; ignored, not scored"
    if any(r["kind"] == "exact" and r["shared"] for r in m.get("refs") or []):
        return "; shared egress, not scored"
    return "; range match, not scored"


def _intel_line(x: dict) -> list[str]:
    """'    intel: contacted 203.0.113.9 (CISA ARTEX c261455:142, low confidence; permitted, 12 flows, 4KB received)
    [+1 more]' for an anomaly with a listed address (its first match)."""
    intel = x.get("intel") or {}
    ms = intel.get("matches") or []
    if not ms:
        return []
    m = ms[0]
    from .analyst import _shown_ref
    from .fingerprint import _fmt_bytes
    role = {"contacted": "contacted", "attempted": "attempted", "source": "listed source"}[m["role"]]
    permitted = m["flows"] > m["blocked"]
    parts = ["permitted" if permitted else "blocked", plural(m["flows"], "flow")]
    if m["rcvd"]:
        parts.append(f"{_fmt_bytes(m['rcvd'])} received")
    elif permitted:
        parts.append("nothing received")
    more = len(ms) - 1 + int(intel.get("more") or 0)
    return [f"    intel: {role} {m['address']} ({_intel_ref_text(_shown_ref(m))}; {', '.join(parts)}{_not_scored(m)})"
            + (f" [+{more} more]" if more else "")]


def _utc_span(first: float, last: float) -> str:
    a = datetime.fromtimestamp(first, tz=timezone.utc)
    b = datetime.fromtimestamp(last, tz=timezone.utc)
    return f"{a:%Y-%m-%d %H:%M}-{b:%H:%M} UTC" if a.date() == b.date() else f"{a:%Y-%m-%d %H:%M}-{b:%Y-%m-%d %H:%M} UTC"


def _source_text(s: dict) -> str:
    if s["key"] == "builtin":
        return f"{s['label']} {s['tag']} ({s['entries']}, low confidence)"
    rej = sum(s["rejected"].values())
    why = ", ".join(f"{n} {r}" for r, n in s["rejected"].items())
    if s["key"] == "typed":
        return f"{s['label']}: {s['entries']}" + (f", {rej} not used ({why})" if rej else "")
    return f"{s['label']}: {s['entries']} used" + (f", {rej} not used ({why})" if rej else "")


def _addresses(n: int) -> str:
    return f"{n} address" if n == 1 else f"{n} addresses"


def _intel_lines(report: dict) -> list[str]:
    """The Threat intel section of the detect output (spec 2.12)."""
    intel = report.get("intel") or {}
    if intel.get("status") == "off" or "counts" not in intel:
        return ["--- Threat intel: off ---"]
    out = ["--- Threat intel ---",
           "Lists: " + "; ".join(_source_text(s) for s in intel["sources"] if s["status"] != "off")]
    over = intel.get("matched_over") or {}
    if intel["contacts"]["status"] == "none":
        out.append("Matched over: analysed sessions only (session files have no flows)")
    else:
        out.append(f"Matched over: all {over.get('flows', 0):,} parsed flows"
                   + ("; sessions from session files: analysed sessions only" if over.get("session_files") else ""))
    c = intel["counts"]
    out.append(f"Source IPs with permitted contacts to listed addresses: {c['sources_permitted']} "
               f"({c['sources_permitted_flagged']} flagged above); attempted only: {c['sources_attempted_only']}; "
               f"listed source IPs: {c['listed_sources']}; inbound: {_addresses(c['inbound_addresses'])}; "
               f"common, not counted: {_addresses(c['common_addresses'])}")
    n = intel["learned_with_listed"]
    out.append(f"Learned sessions with a listed contact: {n}"
               + (" (learning is unchanged; review them in the report)" if n else ""))
    window = {"analysed": "analysed", "range": "whole load", "both": "analysed+whole load"}
    refs, listed = intel["refs"], intel["listed"]
    for h in intel["hits"][:INTEL_HIT_LINES]:
        src, dst = (h["peer"], h["addr"]) if h["dir"] == "out" else (h["addr"], h["peer"])
        keys = ", ".join(refs[i]["key"] for i in listed.get(h["addr"], []))
        flags = "".join(f"; {w}" for w, on in (("common", h["common"]), ("ignored", h["ignored"]),
                                                ("not scored", not h["usable"] and not h["common"] and not h["ignored"]))
                        if on)
        out.append(f"  {src} -> {dst}  {h['outcome']}  {h['flows']:,} flows, {h['blocked']:,} blocked  "
                   f"{_utc_span(h['first'], h['last'])}  {window[h['window']]}  [{keys}{flags}]")
    rest = len(intel["hits"]) - INTEL_HIT_LINES + intel["hits_more"]
    if rest > 0:
        out.append(f"  and {rest:,} more (see --report)")
    return out


def _campaign_line(x: dict) -> list[str]:
    """'    campaign: R2 (4 source IPs; shares 185.220.101.47)' for a member of a campaign of this run."""
    c = x.get("campaign")
    if not c:
        return []
    n = c["sources"]
    return [f"    campaign: {c['id']} ({n} source IP{'' if n == 1 else 's'}; {campaign_clause(c['reason'])})"]


# ------------------------------------------------------------------ campaign history (spec 3.15)
HISTORY_FILE = "campaigns.json"
HISTORY_BUSY = "campaign history is being updated by another fortiprint process"
HISTORY_NEWER = "campaign history written by a newer FortiPrint version; not changed"


class _HistoryLock:
    """STATE/campaigns.lock held exclusively (fcntl.flock, msvcrt.locking on Windows), without waiting: taken when made,
    released when its `with` block ends. Another fortiprint process that holds it makes this one exit 1."""

    def __init__(self, d: Path):
        d.mkdir(parents=True, exist_ok=True)
        self.f = open(d / "campaigns.lock", "a+b")
        try:
            if os.name == "nt":
                import msvcrt
                self.f.seek(0)
                msvcrt.locking(self.f.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self.f.close()
            _fail(HISTORY_BUSY)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        try:
            if os.name == "nt":
                import msvcrt
                self.f.seek(0)
                msvcrt.locking(self.f.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.f.fileno(), fcntl.LOCK_UN)
        finally:
            self.f.close()
        return False


def _history_lock(d: Path) -> _HistoryLock:
    return _HistoryLock(d)


def _read_history(path: Path) -> tuple[dict | None, str]:
    """The stored history (None when there is none) and why it could not be read ("" when it could). A history a newer
    version wrote (history_newer) is returned as it is: the callers leave it unchanged."""
    try:
        stored = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None, ""
    except (OSError, ValueError) as e:
        return None, str(e)
    if not history_newer(stored) and not (isinstance(stored, dict) and stored.get("v") == 1):
        return None, "not a campaign history"
    return stored, ""


def _keep_unreadable(path: Path) -> Path | None:
    """An unreadable history moved aside as campaigns.json.unreadable-<UTC time> (never written over); None when it could
    not be moved."""
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    keep = path.with_name(f"{path.name}.unreadable-{stamp}")
    n = 1
    while keep.exists():
        n += 1
        keep = path.with_name(f"{path.name}.unreadable-{stamp}-{n}")
    try:
        os.replace(path, keep)
    except OSError:
        return None
    return keep


def _write_history(path: Path, h: dict) -> None:
    """Written to a temporary file in the same directory and moved over the old one (os.replace): a reader never sees
    half a file."""
    fd, tmp = tempfile.mkstemp(prefix="campaigns.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(h, f, separators=(",", ":"), allow_nan=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _history_head(d: Path, h: dict) -> str:
    n = len(history_days(h))
    return f"--- Campaign history ({d / HISTORY_FILE}, {n} data day{'' if n == 1 else 's'}) ---"


def _update_history(d: Path, report: dict, aggs: list[SessionAgg], state: State) -> None:
    """detect --history: the run's flagged sessions into STATE/campaigns.json (link_history), then the history's
    campaigns that hold a session of this run. A history that cannot be read is moved aside (campaigns.json.unreadable-
    <UTC time>) and started again; one a newer version wrote is left as it is; one that cannot be written leaves the run
    as it is (a warning says each)."""
    path = d / HISTORY_FILE
    stored, why = _read_history(path)
    if history_newer(stored):
        print(f"warning: {HISTORY_NEWER} ({path})", file=sys.stderr)
        return
    if why:
        keep = _keep_unreadable(path)
        if keep is None:
            print(f"warning: the campaign history in {path} could not be read ({why}) nor moved aside; not changed",
                  file=sys.stderr)
            return
        print(f"warning: the campaign history in {path} could not be read ({why}); it was kept as {keep.name} and a new "
              "one is started", file=sys.stderr)
    out = report["campaigns"]
    frm = min((x.start for x in aggs), default=0)
    to = max((x.end for x in aggs), default=0)
    now = time.time()
    meta = {"key": run_key("cli", frm, to), "source_key": "cli", "from": frm, "to": to, "at": round(now * 1000),
            "basis": basis_of(state.baseline_id, state.cfg), "source_filter": None,
            "sources_analysed": len({x.entity for x in aggs}),
            "analysed": analysed_days([(x.entity, x.start, x.end) for x in aggs])}
    h = link_history(stored, out["entries"], meta, state.cfg, now)
    try:
        _write_history(path, h)
    except OSError as e:
        print(f"warning: the campaign history was not written to {path}: {e}", file=sys.stderr)
        return
    mine = {e["sid"] for e in out["entries"]}
    lines = [history_line(c) for c in history_campaigns(h) if not c["cluster_only"] and mine & set(c["sids"])]
    if lines:
        print("\n" + _history_head(d, h) + "\n" + "\n".join(lines))


def cmd_campaigns(a):
    """fortiprint campaigns --state DIR [--id K0003] [--json]: the campaign history detect --history keeps, linked with
    the state's current settings (relinked when they changed since: it says so, and writes nothing)."""
    d = Path(a.state)
    try:
        cfg = Config.from_dict(json.loads((d / "config.json").read_text())["config"])
    except (OSError, ValueError, KeyError, TypeError) as e:
        _fail(f"{d} holds no fortiprint state ({e})")
    path = d / HISTORY_FILE
    stored, why = _read_history(path)
    if why:
        _fail(f"the campaign history in {path} could not be read ({why})")
    if history_newer(stored):
        _fail(f"the campaign history in {path} was written by a newer FortiPrint version: this version cannot read it")
    if stored is None:
        print(f"No campaign history in {d}: run fortiprint detect LOGS --state {d} --history")
        return 0
    h = clean_history(stored)
    if history_stale(h, cfg):
        h = relink_history(h, cfg, time.time())
        print("relinked with the current settings", file=sys.stderr if a.json else sys.stdout)
    camps = history_campaigns(h)
    if a.id:
        return _campaign_detail(h, camps, a.id.strip().upper(), a.json)
    if a.json:
        print(json.dumps({"file": str(path), "days": history_days(h), "sessions": len(h["entries"]),
                          "approved_left_out": sum(1 for e in h["entries"] if e["approved"]),
                          "campaigns": camps, "merged": [c for c in h["campaigns"] if "merged_into" in c]}, indent=2))
        return 0
    print(_history_head(d, h))
    for c in camps:
        print(history_line(c))
    n, ap = len(h["entries"]), sum(1 for e in h["entries"] if e["approved"])
    print(f"{n} flagged session{'' if n == 1 else 's'} held; {ap} approved session{'' if ap == 1 else 's'} left out; "
          f"{len(camps)} campaign{'' if len(camps) == 1 else 's'}.")
    return 0


def _campaign_detail(h: dict, camps: list[dict], cid: str, as_json: bool) -> int:
    """One campaign of the history (a merged id resolves to the campaign it joined): its sessions and why they link."""
    merged = {c["id"]: c["merged_into"] for c in h["campaigns"] if "merged_into" in c}
    asked = cid
    for _ in range(len(merged) + 1):
        if cid not in merged:
            break
        cid = merged[cid]
    c = next((x for x in camps if x["id"] == cid), None)
    if c is None:
        _fail(f"no campaign {asked} in the history")
    by_sid = {e["sid"]: e for e in h["entries"]}
    members = [by_sid[s] for s in c["sids"]]
    if as_json:
        print(json.dumps({**c, "asked": asked, "sessions": [{k: v for k, v in e.items() if k != "vec"} for e in members]},
                         indent=2))
        return 0
    if asked != cid:
        print(f"{asked} was merged into {cid}.")
    n, k, dd = len(members), len(c["sources"]), len(c["days"])
    print(f"{cid}: {n} flagged session{'' if n == 1 else 's'} from {k} source IP{'' if k == 1 else 's'} over {dd} "
          f"day{'' if dd == 1 else 's'} ({c['days'][0]} → {c['days'][-1]} UTC).")
    print(f"  linked by: {'; '.join(history_linked_by(c)) or 'same CLUSTER'}"
          + (" (one source, routine pattern)" if routine_only(c) else "") + (" (cluster only)" if c["cluster_only"] else ""))
    print("  sessions:")
    for e in members:
        t = datetime.fromtimestamp(e["start"], tz=timezone.utc).strftime("%H:%M")
        print(f"    {e['day']} {t}  {e['entity']}  {e['level'] or '–'}  {'+'.join(e['types'])}  "
              f"{', '.join(e['patterns']) or 'no pattern'}  {e['sid']}")
    print("  why linked:")
    for l in c["links"]:
        print(f"    {link_words(l)}: {l['a']} and {l['b']}")
    return 0


# ------------------------------------------------------------------ patterns
_TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


def _pattern_head(key: str) -> str:
    """'horizontal scanning (T1046, at most suspected)'; a routine pattern says so."""
    name, _, qualifier, _, attack = PATTERNS[key]
    ids = "/".join(dict.fromkeys(_TECHNIQUE.findall(attack or "")))
    routine = "routine; " if key in routine_patterns() else ""
    return f"{name} ({routine}{ids or 'no ATT&CK technique'}, at most {qualifier})"


def _patterns_lines(summary: dict) -> list[str]:
    """The Patterns section of the detect output: each pattern found (flagged and not flagged; a session counts under
    each of its patterns) and how many sessions match one without being flagged. Empty when no session has a pattern."""
    rows = [r for r in summary.get("rows") or [] if r.get("key") in PATTERNS and (r["flagged"] or r["not_flagged"])]
    if not rows:
        return []
    out = ["--- Patterns (a session counts under each of its patterns) ---"]
    for r in rows:
        counts = f"{r['flagged']} flagged"
        if r["not_flagged"]:
            counts += f", {r['not_flagged']} not flagged"
            if r["not_flagged_approved"]:
                counts += f" ({r['not_flagged_approved']} approved)"
        out.append(f"  {_pattern_head(r['key'])}: {counts}; {plural(r['sources'], 'source IP')}")
    n = summary.get("not_flagged_sessions", 0)
    if n:
        out.append(f"{plural(n, 'session')} {'matches' if n == 1 else 'match'} a pattern but {'was' if n == 1 else 'were'} "
                   "not flagged (only OUTLIER and CLUSTER flag a session).")
    return out


def _read_report(path: str) -> dict:
    try:
        report = json.loads(Path(path).read_text())
    except (OSError, ValueError) as e:
        _fail(f"{path}: not a readable detect report ({e})")
    if not isinstance(report, dict) or not isinstance(report.get("anomalies"), list):
        _fail(f"{path}: not a detect report (written by fortiprint detect --report)")
    return report


def cmd_patterns(a):
    report = _read_report(a.report)
    if "pattern_matches" not in report:
        _fail(f"{a.report} was written before 0.5.0: it holds no pattern matches of unflagged sessions. Run detect again.")
    if a.pattern is None:
        summary = report.get("patterns") or {}
        if a.json:
            print(json.dumps(summary, indent=2))
        else:
            print("\n".join(_patterns_lines(summary) or ["No session matches a pattern."]))
        return 0
    if a.pattern not in PATTERNS:
        _fail(f"unknown pattern {a.pattern!r}; one of: {', '.join(PATTERNS)}")
    flagged = []
    for x in report["anomalies"]:
        m = next((m for m in pattern_matches(x.get("signals") or [], x.get("features") or {}) if m["key"] == a.pattern), None)
        if m:
            aa = (x.get("analysis") or {}).get("attack_assessment") or {}
            flagged.append({"session_id": x["session_id"], "entity": x["entity"], "start": x["start"],
                            "types": x["types"], "level": aa.get("level"), "score": aa.get("score"),
                            "evidence": m["evidence"]})
    listed = [m for m in report["pattern_matches"] if a.pattern in (m.get("patterns") or [])]
    if a.json:
        print(json.dumps({"key": a.pattern, "flagged": flagged, "not_flagged": listed}, indent=2))
        return 0
    print(f"--- {_pattern_head(a.pattern)} ---")
    print(f"Validate: {PATTERNS[a.pattern][3]}")
    for f in flagged:
        print(f"  [{'+'.join(f['types'])}] {f['session_id']}  {f['level']} {f['score']}/10: {f['evidence'][0]}")
    for m in listed:
        print(f"  [not flagged] {m['session_id']}{'  (approved source)' if m.get('approved') else ''}")
    if listed:
        print(f"{plural(len(listed), 'session')} not flagged: listed, not assessed (only OUTLIER and CLUSTER flag a session).")
    if not flagged and not listed:
        print("No session in this report matches it.")
    return 0


def cmd_catalogue(a):
    if a.markdown:
        print(catalogue_markdown(), end="")
        return 0
    for r in catalogue()["rows"]:
        what = r["signal"] or r["rule"] or "-"
        feeds = f" -> {', '.join(r['patterns'])}" if r["patterns"] else ""
        print(f"{r['id']:<9} {r['coverage']:<12} {r['title']} [{what}]{feeds}")
        if r["note"]:
            print(f"{'':<23}{r['note']}")
    return 0


def cmd_intel_show(a):
    """One built-in indicator: id, address, version, shared, and the rule it comes from."""
    from .intel.table import table, tag
    t = table()
    ind = next((i for i in t["indicators"] if i["id"] == a.id), None)
    if ind is None:
        _fail(f"unknown indicator {a.id!r}: the built-in ids are {t['indicators'][0]['id']} to {t['indicators'][-1]['id']}")
    r = t["rule"]
    print(f"{ind['id']}\t{ind['value']}\tIPv{ind['version']}\t{'shared egress' if ind['shared_egress'] else 'not shared'}")
    print(f"List: CISA ARTEX ({tag()}), confidence {t['confidence']}: a contact can make a session at most suspected.")
    print(f"Rule: {r['title']} ({r['id']}), {r['tlp']}, incident {r['incident']}; retrieved {t['provenance']['retrieved']}.")
    if ind["shared_egress"]:
        print("A shared egress address: many unrelated users share it; a match on it is shown and never scored.")
    return 0


def cmd_intel_list(a):
    """The built-in indicator table (CISA rule 261455): one line per indicator, id, address and shared or not shared."""
    from .intel.table import list_lines
    for line in list_lines():
        print(line)
    return 0


def cmd_show(a):
    if a.state:
        if any(getattr(a, k) is not None for k in SESSION_FLAGS):
            print("note: session settings given on the command line are ignored with --state; "
                  "the state's own settings are used.", file=sys.stderr)
        state = _open_state(a.state)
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
    # the file records cfg as the settings its sessions were cut with
    aggs = _load_aggs(a.logs, cfg, refuse=EXPORT_REFUSAL)
    if a.src:
        aggs = [s for s in aggs if s.entity == a.src]
    Path(a.out).write_text(json.dumps({"format_version": FORMAT_VERSION, "config": cfg.to_dict(),
                                       "session_params": session_params(cfg), "sessions": [s.to_dict() for s in aggs]}))
    print(f"wrote {len(aggs)} session aggregates to {a.out}")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="fortiprint", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("synth", help="generate synthetic FortiGate logs")
    s.add_argument("--out", default="sample_data")
    s.add_argument("--seed", type=int, default=7)
    s.add_argument("--inbound", action="store_true",
                   help="also write inbound traffic from external source IPs: clients of a published service on the baseline "
                        "days; scans, a brute-force-like burst, returning and new clients on the live day (truth.json). "
                        "Analysed only with --sources all. Off by default: the logs are then as without this option")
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
    s.add_argument("--cap-outlier-threshold", type=float,
                   help="OUTLIER threshold for cap-boundary sessions, those that start less than the idle gap after a "
                        "multiple of the session cap (UTC); default: the state's, else --outlier-threshold")
    s.add_argument("--history", action="store_true",
                   help="keep the flagged sessions in DIR/campaigns.json and link them into campaigns across days "
                        "(fortiprint campaigns lists them); without it, detect writes no campaign history "
                        "(campaigns.json, campaigns.lock)")
    s.add_argument("--no-intel", action="store_true",
                   help="turn the built-in threat-intel list (CISA rule 261455) off for this run")
    s.add_argument("--intel-csv", action="append", metavar="FILE",
                   help="a CSV of listed addresses with the columns of a threat-intel lookup (ip; optional threat_key, "
                        "description, weight, time, disabled); repeatable. Matched against every parsed flow; listed "
                        "addresses are never contacted")
    s.add_argument("--intel-max-age-days", type=int, metavar="N",
                   help="leave out --intel-csv rows whose time is more than N days old (default: the state's "
                        "intel_max_age_days, 0 = no limit)")
    s.set_defaults(func=cmd_detect)

    s = sub.add_parser("campaigns", help="the campaign history kept by detect --history")
    s.add_argument("--state", required=True)
    s.add_argument("--id", help="one campaign (K0003): its sessions and why they link")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_campaigns)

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

    s = sub.add_parser("patterns", help="the attack-type patterns of a detect --report (flagged and not flagged)")
    s.add_argument("report")
    s.add_argument("--pattern", help="list the sessions with this pattern key")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_patterns)

    s = sub.add_parser("catalogue", help="what FortiPrint looks for, and what traffic logs cannot show")
    s.add_argument("--markdown", action="store_true")
    s.set_defaults(func=cmd_catalogue)

    s = sub.add_parser("intel", help="threat intelligence: the built-in indicator table")
    isub = s.add_subparsers(dest="intel_cmd", required=True)
    isub.add_parser("list", help="the built-in table (CISA rule 261455): id, address, shared").set_defaults(func=cmd_intel_list)
    s2 = isub.add_parser("show", help="one built-in indicator (c261455:142): address, shared, the rule it comes from")
    s2.add_argument("id")
    s2.set_defaults(func=cmd_intel_show)

    a = p.parse_args(argv)
    return a.func(a) or 0


if __name__ == "__main__":
    sys.exit(main())
