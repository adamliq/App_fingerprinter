"""Triage cases: anomalies in the shape the analyst reads (spec §5.12), with config overrides
(approved sources, asset roles) and run warnings.

* the demo anomalies, from engine.detect on a synthetic demo state;
* the probe sessions of signal_fixtures.py (F1-F12, F7b) and the four F1 annotation variants of
  spec §5.11, fingerprinted against a state's profiles;
* variants that reach the remaining branches (annotation matching, IPv6, unknown, quality reasons,
  execution reasons, labels with many patterns, repeated evidence), made by editing a probe anomaly.

test_triage.py checks the expected outputs (days=6 demo), test_prompt.py the prompt, and
test_js_parity.py that the JS engine gives the same annotations and analysis for every case.
"""
from __future__ import annotations

import copy
import json
from dataclasses import replace

from fortiprint.analyst import annotate_anomaly, heuristic_analysis
from fortiprint.config import Config
from fortiprint.engine import detect
from fortiprint.fingerprint import fingerprint_agg
from fortiprint.graph import edge_sequence
from signal_fixtures import FIXTURES, fixture_agg

CASE_KEYS = ("session_id", "entity", "start", "end", "types", "nn_score", "own_history_score", "cluster", "signals",
             "fingerprint", "features", "edges_in_time_order")

APPROVED = {"cidr": "10.10.1.30/32", "purpose": "vulnerability scanner", "owner": "SecOps", "expires": "2027-06-30"}
ROLE = {"cidr": "10.10.1.0/24", "role": "workstation"}
MAJOR = {"severity": "major", "text": "The Splunk search may be incomplete: search head 2 did not answer"}
MINOR = {"severity": "minor", "text": ("Flows came from accelerated summaries (tstats): ip-conn counts as allowed, UTM "
                                       "blocks count as blocked, and timing is in whole seconds, so blocked shares and "
                                       "timing are less exact.")}
C9 = {"id": "C9", "hosts": ["10.10.1.30", "10.10.1.31", "10.10.1.32"], "min_similarity": 0.97, "max_similarity": 0.999}

# case name -> (fixture, config overrides, run warnings); probes are OUTLIERs at nn 0.62 unless PROBE_FLAGS says otherwise
PROBES = {
    **{n: (n, {}, []) for n in ("F1", "F2", "F3", "F4", "F5", "F6", "F7", "F7b", "F8", "F9", "F10", "F11", "F12")},
    "F1_not_listed": ("F1", {"approved_sources": [{"cidr": "10.30.5.10/32", "purpose": "vulnerability scanner",
                                                   "owner": "SecOps", "expires": ""}]}, []),
    "F1_approved": ("F1", {"approved_sources": [APPROVED], "asset_roles": [ROLE]}, []),
    "F1_expired": ("F1", {"approved_sources": [{**APPROVED, "expires": "2026-11-30"}]}, []),
    "F1_warnings": ("F1", {}, [MAJOR, MINOR]),
    "scan_one_rdp": ("scan_one_rdp", {}, []),  # R11
}
PROBE_FLAGS = {"F5": {"nn_score": 0.86}, "F12": {"types": ["CLUSTER"], "cluster": C9}}


def case_cfg(case: dict) -> Config:
    return replace(Config(), **case["cfg_overrides"])


def _json(x):
    return json.loads(json.dumps(x))


def probe_case(name: str, state) -> dict:
    """A probe session as a triage case, fingerprinted against state's profiles."""
    fixture, over, warnings = PROBES[name]
    overrides = {**FIXTURES[fixture][2], **over}
    cfg = replace(Config(), **overrides)
    agg = fixture_agg(fixture)
    fp = fingerprint_agg(agg, state.profiles, cfg)
    flags = PROBE_FLAGS.get(fixture, {})
    anomaly = {
        "session_id": fp.session_id, "entity": fp.entity, "start": agg.start, "end": agg.end,
        "types": flags.get("types", ["OUTLIER"]), "nn_score": flags.get("nn_score", 0.62), "own_history_score": None,
        "cluster": flags.get("cluster"),
        "signals": [{"pillar": s.pillar, "kind": s.kind, "severity": s.severity, "text": s.text, "details": s.details}
                    for s in fp.signals],
        "fingerprint": fp.text, "features": fp.features,
        "edges_in_time_order": edge_sequence(agg, 40, cfg.min_timing_intervals),
    }
    return _json({"name": name, "anomaly": anomaly, "cfg_overrides": overrides, "run_warnings": warnings})


def demo_cases(state, live_aggs) -> list[dict]:
    """The anomalies engine.detect finds in the demo's live sessions."""
    report = detect(live_aggs, state)
    return [_json({"name": f"demo {a['entity']}", "anomaly": {k: a[k] for k in CASE_KEYS}, "cfg_overrides": {},
                   "run_warnings": []}) for a in report["anomalies"]]


def _variant(base: dict, name: str, *, cfg=None, warnings=None, features=None, drop=(), add=(), **fields) -> dict:
    c = copy.deepcopy(base)
    c["name"] = name
    c["anomaly"].update(fields)
    c["anomaly"]["features"].update(features or {})
    c["anomaly"]["signals"] = [s for s in c["anomaly"]["signals"] if s["kind"] not in drop] + list(add)
    c["cfg_overrides"].update(cfg or {})
    if warnings is not None:
        c["run_warnings"] = warnings
    return _json(c)


def _sig(pillar, kind, severity, text, details=()):
    return {"pillar": pillar, "kind": kind, "severity": severity, "text": text, "details": list(details)}


def variant_cases(state) -> list[dict]:
    f1, f4, f5, f6, f8, f10, f11, f12 = (probe_case(n, state) for n in ("F1", "F4", "F5", "F6", "F8", "F10", "F11", "F12"))
    beacon_text = next(s["text"] for s in f10["anomaly"]["signals"] if s["kind"] == "periodic_beacon")
    n11 = f11["anomaly"]["features"]["flows"]
    return [
        # longest prefix wins, the first listed on a tie; entries that do not parse are skipped; an
        # expiry on the session's own UTC day has not passed yet
        _variant(f1, "annotations: longest prefix, first on a tie, bad entries skipped", cfg={
            "approved_sources": [
                {"cidr": "10.10.0.0/16", "purpose": "site", "owner": "NetOps", "expires": ""},
                {"cidr": "10.10.1.0/24", "purpose": "scanner subnet", "owner": "SecOps", "expires": "2026-12-11"},
                {"cidr": "10.10.1.0/24", "purpose": "listed second", "owner": "Nobody", "expires": ""},
                {"cidr": "not-a-cidr", "purpose": "x", "owner": "x", "expires": ""},
                {"cidr": "10.10.1.30/33", "purpose": "x", "owner": "x", "expires": ""},
                {"cidr": "10.10.1.30/ 32", "purpose": "x", "owner": "x", "expires": ""},
                {"cidr": "10.10.1.30/255.255.255.255", "purpose": "x", "owner": "x", "expires": ""},
                # "::" that stands for no group, and too many groups
                {"cidr": "1:2:3:4:5:6:7::8/128", "purpose": "x", "owner": "x", "expires": ""},
                {"cidr": "fd00:1:2:3:4:5:6:7:8::/64", "purpose": "x", "owner": "x", "expires": ""},
                {"cidr": None, "purpose": "x", "owner": "x"}, 5, ["10.10.1.30/32"]],
            "asset_roles": [{"cidr": "10.0.0.0/8", "role": "corporate"}, {"cidr": " 10.10.1.30 ", "role": "jump host"},
                            {"cidr": "10.10.1.30/32", "role": "listed second"}, {"cidr": "fd00::/8", "role": "v6 lab"},
                            {"cidr": "1:2:3:4:5:6:7::8/128", "role": "x"}, {"cidr": "fd00:1:2:3:4:5:6:7:8::/64", "role": "x"}]}),
        # an IPv6 source: only IPv6 entries match; an expired entry is shown as expired, without the owner action
        _variant(f5, "annotations: IPv6 source, expired entry", entity="fd00:10::99", session_id="fd00:10::99@20261211T100000Z",
                 cfg={"approved_sources": [{"cidr": "fd00:10::/64", "purpose": "lab scanner", "owner": "IT", "expires": "2026-01-01"},
                                           {"cidr": "10.0.0.0/8", "purpose": "v4", "owner": "x", "expires": ""},
                                           # not an address ("::" with 8 groups), although it would name this source
                                           {"cidr": "fd00:10:0:0:0:0:0:99::/128", "purpose": "x", "owner": "x", "expires": ""}],
                      "asset_roles": [{"cidr": "fd00::/8", "role": "lab"}, {"cidr": "fd00:10:0:0::/64", "role": "lab net"},
                                      {"cidr": "fd00:10:0:0:0:0:0:99::/128", "role": "x"}]}),
        # an approved entry without expiry; entry fields that are not strings read as empty
        _variant(f1, "annotations: no expiry, missing fields", cfg={
            "approved_sources": [{"cidr": "10.10.1.30", "purpose": "monitoring", "owner": "NOC"}],
            "asset_roles": [{"cidr": "10.10.1.0/24", "role": 7}]}),
        # a source IP with spaces around it is not an address (as ipaddress.ip_address reads it): no entry matches
        _variant(f1, "annotations: source IP with spaces around it", entity=" 10.10.1.30", cfg={
            "approved_sources": [{"cidr": "10.10.1.0/24", "purpose": "scanner subnet", "owner": "SecOps", "expires": ""}],
            "asset_roles": [{"cidr": "10.0.0.0/8", "role": "corporate"}]}),
        # no attack-type pattern and a major run warning: unknown, with the notable signals
        _variant(f4, "unknown: poor evidence", warnings=[MAJOR]),
        # no attack-type pattern, flagged both ways
        _variant(f12, "no indication: OUTLIER and CLUSTER", types=["OUTLIER", "CLUSTER"]),
        # a beacon to an internal destination is timing evidence only
        _variant(f10, "internal beacon: no command-and-control pattern", features={"external_beacon_dsts": []}),
        # one pattern whose evidence holds the same text twice: the summary lists it once
        _variant(f10, "summary: evidence repeated within one pattern", drop=("rare_external_peer",), add=[
            _sig("novelty", "rare_external_peer", 2, beacon_text, ["203.0.113.50"])]),
        # evidence quality reasons
        _variant(f5, "quality: some history", features={"host_history_sessions": 2}),
        _variant(f11, "quality: more flows after the window", features={"flows_after_window": 40}),
        _variant(f11, "quality: as many flows after the window", features={"flows_after_window": n11}),
        _variant(f11, "quality: fewer flows after the window", features={"flows_after_window": n11 - 1}),
        # a count from a time-sliced Splunk load that may go on past the slice's end (flows_after_window_partial)
        _variant(f11, "quality: partial count, more after the window",
                 features={"flows_after_window": 40, "flows_after_window_partial": True}),
        _variant(f11, "quality: partial count, as many after the window",
                 features={"flows_after_window": n11, "flows_after_window_partial": True}),
        _variant(f11, "quality: partial count, fewer after the window",
                 features={"flows_after_window": 3, "flows_after_window_partial": True}),
        _variant(f11, "quality: partial count, none yet", features={"flows_after_window": 0, "flows_after_window_partial": True}),
        _variant(f4, "quality: partial count with other reasons", warnings=[MINOR],
                 features={"flows_after_window": 2, "flows_after_window_partial": True}),
        _variant(f11, "execution: too few flows", features={"flows": 8}),
        # execution reasons and classes
        _variant(f1, "execution: high session-record rate", features={"record_rate_window_per_min": 31.25}),
        _variant(f4, "execution: fixed-interval retries without the signal", drop=("persistent_retry",)),
        _variant(f12, "execution: interactive", types=["OUTLIER"], cluster=None, cfg={"min_timing_intervals": 7},
                 features={"irregular_edges": 2, "regular_edges": 0}),
        _variant(f6, "execution: adaptive note, several services", features={
            "after_block": {"first_block_s": 0.0, "new_services_after": 2, "first_change_s": 12.25}}),
        _variant(f6, "execution: no adaptive note under 10 s", features={
            "after_block": {"first_block_s": 1.5, "new_services_after": 1, "first_change_s": 9.999}}),
        # many patterns in several families: the score is capped at 10 and the label lists three and "2 more patterns"
        _variant(f8, "many patterns", features={"external_beacon_dsts": ["203.0.113.50"]}, drop=("periodic_beacon",), add=[
            _sig("structure", "horizontal_sweep", 3, "Horizontal sweep: 40 hosts on 445/tcp"),
            _sig("structure", "vertical_scan", 3, "Vertical scan: 20 services (port/protocol) on 10.10.0.9"),
            _sig("structure", "lateral_admin_fanout", 3, "Permitted admin-port fan-out (SMB ports) to 5 internal hosts"),
            _sig("pace", "periodic_beacon", 3, "Metronomic periodic connections: 203.0.113.50 8443/tcp every 60s (cv 0.00 over 7 intervals)",
                 ["203.0.113.50 8443/tcp"]),
            _sig("novelty", "rare_external_peer", 2, "External peers no host in the baseline has used: 203.0.113.50", ["203.0.113.50"]),
            _sig("structure", "large_upload", 3, "Lopsided outbound transfer: 120MB to 203.0.113.50", ["120MB to 203.0.113.50"]),
            _sig("pace", "machine_speed_fanout", 3, "Machine-speed internal fan-out: 40 distinct internal peers within 10s"),
        ]),
    ]


def build_cases(state, live_aggs) -> list[dict]:
    return [*demo_cases(state, live_aggs), *(probe_case(n, state) for n in PROBES), *variant_cases(state)]


def run_case(case: dict) -> dict:
    """The Python engine's annotations and analysis of a case (the anomaly is copied)."""
    a = copy.deepcopy(case["anomaly"])
    cfg = case_cfg(case)
    annotations = annotate_anomaly(a, cfg, case["run_warnings"])
    return {"annotations": annotations, "analysis": heuristic_analysis(a, cfg)}
