"""The browser engine (splunk_app/src/engine) must reproduce the Python engine exactly.

Python builds a baseline and exports session aggregates; Node fingerprints and
embeds the same aggregates against the Python-built profiles. Fingerprint text,
signals and tokens must be identical; vectors equal to float32 precision. The
JS parser/sessionizer/aggregator is checked against Python on raw logs too.
"""
import json
import math
import shutil
import subprocess
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pytest

from fortiprint import analyst, cli
from fortiprint.aggregate import Edge, SessionAgg
from fortiprint.baseline import ProfileStore
from fortiprint.config import Config, NetClassifier, entry_network, internal_network
from fortiprint.embed import HashingEmbedder
from fortiprint.engine import build_baseline, cap_boundary, detect, to_aggs, tune
from fortiprint.fingerprint import fingerprint_agg
from fortiprint.graph import edge_sequence, edge_table
from fortiprint.parser import Flow, read_flows
from fortiprint.sessionize import sessionize
from fortiprint.synth import flow_line, generate
from analyst_cases import build_cases, run_case
from cap_cases import DAY0, agg_at, cap_aggs
from signal_fixtures import FIXTURES, fixture_agg, fixture_cfg

ROOT = Path(__file__).resolve().parents[1]
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="node not installed")


@pytest.fixture(scope="module")
def parity(tmp_path_factory):
    d = tmp_path_factory.mktemp("parity")
    base, live = generate(d / "data", days=5)
    cfg = Config()
    state = build_baseline(to_aggs(sessionize(read_flows([base]), cfg), cfg), cfg)
    state.save(d / "state")
    live_aggs = to_aggs(sessionize(read_flows([live]), cfg), cfg)
    (d / "aggs.json").write_text(json.dumps({"sessions": [a.to_dict() for a in live_aggs]}))
    out = d / "js.json"
    subprocess.run([NODE, str(ROOT / "splunk_app/tools/parity_dump.mjs"), str(d / "state"),
                    str(d / "aggs.json"), str(out), str(live)], check=True, cwd=ROOT / "splunk_app")
    js = json.loads(out.read_text())
    py_fps = [fingerprint_agg(a, state.profiles, cfg) for a in live_aggs]
    py_vecs = HashingEmbedder().embed(py_fps)
    return state, live_aggs, py_fps, py_vecs, js, d


def test_fingerprint_text_and_signals_identical(parity):
    _, _, py_fps, _, js, _ = parity
    assert len(js["fingerprints"]) == len(py_fps) > 50
    for p, j in zip(py_fps, js["fingerprints"]):
        assert j["session_id"] == p.session_id
        assert j["text"] == p.text
        assert [(s["kind"], s["severity"], s["text"], s["tags"], s["details"]) for s in j["signals"]] == \
               [(s.kind, s.severity, s.text, s.tags, s.details) for s in p.signals]


def test_tokens_identical(parity):
    _, _, py_fps, _, js, _ = parity
    for p, j in zip(py_fps, js["fingerprints"]):
        assert set(j["tokens"]) == set(p.tokens)
        for k, v in p.tokens.items():
            assert math.isclose(j["tokens"][k], v, rel_tol=1e-12, abs_tol=1e-12), k


def test_features_match(parity):
    _, _, py_fps, _, js, _ = parity
    for p, j in zip(py_fps, js["fingerprints"]):
        assert set(j["features"]) == set(p.features)
        for k, v in p.features.items():
            if isinstance(v, float):
                assert math.isclose(j["features"][k], v, abs_tol=1e-9), k
            else:
                assert j["features"][k] == v, k


def test_vectors_match(parity):
    _, _, _, py_vecs, js, _ = parity
    jv = np.asarray(js["vectors"], dtype=np.float32)
    assert jv.shape == py_vecs.shape
    assert np.max(np.abs(jv - py_vecs)) < 1e-6
    # and therefore the same similarity structure
    assert np.max(np.abs(jv @ jv.T - py_vecs @ py_vecs.T)) < 1e-5


def test_profiles_json_roundtrip(parity):
    _, _, _, _, js, d = parity
    assert js["profiles_roundtrip"] == json.loads((d / "state/profiles.json").read_text())


def test_edge_sequence_identical(parity):
    """The connections in first-contact order (LLM prompt) and the Connections table rows."""
    _, live_aggs, _, _, js, _ = parity
    assert len(js["edge_sequences"]) == len(live_aggs)
    for a, seq, table in zip(live_aggs, js["edge_sequences"], js["edge_tables"]):
        assert seq == edge_sequence(a, 40, 5)
        assert table == edge_table(a, 40, 5)


def test_system_prompt_identical(parity):
    """The LLM's system prompt, the per-type context and the fixed summary sentences are shared."""
    js = parity[4]
    assert js["system_prompt"] == analyst.SYSTEM_PROMPT
    assert js["context"] == analyst.CONTEXT
    assert (js["impact_sentence"], js["ai_sentence"]) == (analyst.IMPACT_SENTENCE, analyst.AI_SENTENCE)


def test_truncated_open_identical(parity, tmp_path):
    """A sessions file with sessions whose flows after the window were counted only to a search slice's end
    (truncated_open): both engines read the flag the same way and give the same features (flows_after_window_partial)
    and tokens."""
    state, live_aggs = parity[0], parity[1]
    cfg = Config()
    aggs = [replace(live_aggs[0], truncated_open=True), live_aggs[1]]
    dicts = [a.to_dict() for a in aggs] + [{**live_aggs[2].to_dict(), "truncated_open": "yes"}]
    assert [d.get("truncated_open") for d in dicts] == [True, None, "yes"]
    (tmp_path / "aggs.json").write_text(json.dumps({"sessions": dicts}))
    subprocess.run([NODE, str(ROOT / "splunk_app/tools/parity_dump.mjs"), str(parity[5] / "state"), str(tmp_path / "aggs.json"),
                    str(tmp_path / "js.json")], check=True, cwd=ROOT / "splunk_app")
    js = json.loads((tmp_path / "js.json").read_text())["fingerprints"]
    py = [fingerprint_agg(SessionAgg.from_dict(d), state.profiles, cfg) for d in dicts]
    assert [p.features.get("flows_after_window_partial") for p in py] == [True, None, None]
    for p, j in zip(py, js):
        assert json.loads(json.dumps(p.features)) == j["features"], p.session_id
        assert list(p.features) == list(j["features"]), p.session_id  # key order too
        assert set(p.tokens) == set(j["tokens"]) and p.text == j["text"]
    assert py[0].tokens == fingerprint_agg(live_aggs[0], state.profiles, cfg).tokens


def test_heuristic_analysis_identical(parity, tmp_path):
    """The triage (annotations and the five-part analysis) of the demo anomalies, the probes F1-F12 with the F1
    annotation variants and the edge-case variants of tests/analyst_cases.py is identical in both engines."""
    state, live_aggs = parity[0], parity[1]
    cases = build_cases(state, live_aggs)
    assert len(cases) > 30 and any(c["name"].startswith("demo ") for c in cases)
    (tmp_path / "cases.json").write_text(json.dumps(cases))
    subprocess.run([NODE, str(ROOT / "splunk_app/tools/parity_dump.mjs"), "--analyst", str(tmp_path / "cases.json"),
                    str(tmp_path / "out.json")], check=True, cwd=ROOT / "splunk_app")
    js = json.loads((tmp_path / "out.json").read_text())
    assert len(js) == len(cases)
    for case, j in zip(cases, js):
        p = json.loads(json.dumps(run_case(case)))
        assert j == p, case["name"]
        assert json.dumps(j) == json.dumps(p), case["name"]  # key order too


# odd stored list entries: non-string CIDRs, astral-plane text (one code point, two UTF-16 units), and whitespace that
# Python's str.strip() and JS String.trim() treat differently (only ASCII whitespace is ignored, in both engines)
_OK_SRC = {"cidr": "10.30.5.10/32", "purpose": "vulnerability scanner", "owner": "SecOps", "expires": "2027-06-30"}
_ODD_SOURCES = [
    {"purpose": "p", "owner": "o"}, {**_OK_SRC, "cidr": None}, {**_OK_SRC, "cidr": ["10.0.0.0/8"]}, {**_OK_SRC, "cidr": True},
    {**_OK_SRC, "cidr": 10}, {**_OK_SRC, "cidr": 1.0}, {**_OK_SRC, "cidr": {"net": "10.0.0.0/8"}}, {**_OK_SRC, "cidr": "10.0.0.0/33"},
    {**_OK_SRC, "cidr": "\ufeff10.0.0.0/8"}, {**_OK_SRC, "cidr": "\x1f10.0.0.0/8"}, {**_OK_SRC, "cidr": "\xa010.0.0.0/8"},
    {**_OK_SRC, "cidr": "\x8510.0.0.0/8"}, {**_OK_SRC, "cidr": "\u300010.0.0.0/8"}, {**_OK_SRC, "cidr": " \t10.0.0.0/8\r\n\f\v"},
    {**_OK_SRC, "purpose": "\U0001F512" * 60}, {**_OK_SRC, "purpose": "\U0001F512" * 100}, {**_OK_SRC, "purpose": "\U0001F512" * 101},
    {**_OK_SRC, "owner": "e\u0301" * 50}, {**_OK_SRC, "owner": "e\u0301" * 51},
    {**_OK_SRC, "owner": "\x1f"}, {**_OK_SRC, "owner": "\ufeff"}, {**_OK_SRC, "owner": "\xa0"}, {**_OK_SRC, "owner": "\x85"},
    {**_OK_SRC, "owner": "\u2028"}, {**_OK_SRC, "owner": " \t\n\r\f\v"}, {**_OK_SRC, "purpose": ""}, {**_OK_SRC, "purpose": 7},
    {**_OK_SRC, "expires": None}, {**_OK_SRC, "expires": 20270630}, {**_OK_SRC, "expires": "0000-01-01"}, {**_OK_SRC, "expires": "2028-02-29"},
    {**_OK_SRC, "expires": "2027-02-29"}, {**_OK_SRC, "expires": "\uff12027-06-30"}, 5, None, [], "10.0.0.0/8",
]
_ODD_ROLES = [
    {"role": "r"}, {"cidr": None, "role": "r"}, {"cidr": "10.0.0.0/8", "role": "\U0001F5A5" * 60},
    {"cidr": "10.0.0.0/8", "role": "\U0001F5A5" * 61}, {"cidr": "10.0.0.0/8", "role": "\ufeff"}, {"cidr": "10.0.0.0/8", "role": "\x1c"},
    {"cidr": "10.0.0.0/8", "role": "\u3000"}, {"cidr": "10.0.0.0/8", "role": None}, {"cidr": "10.0.0.0/8"}, {"cidr": "\u00a0fd00::/8", "role": "r"},
]


def test_list_rules_identical(tmp_path):
    """Config.validate and validateKeys judge stored approved-source and asset-role entries alike, with the same
    texts, and entry_network and cidrEntry read the same CIDRs, for odd entries too."""
    lists = [{"approved_sources": [_OK_SRC, e]} for e in _ODD_SOURCES]
    lists += [{"asset_roles": [{"cidr": "10.0.0.0/8", "role": "r"}, e]} for e in _ODD_ROLES]
    lists += [{"approved_sources": _ODD_SOURCES, "asset_roles": _ODD_ROLES}, {"approved_sources": "10.0.0.0/8", "asset_roles": None},
              {"approved_sources": [_OK_SRC] * 501, "asset_roles": [{"cidr": "10.0.0.0/8", "role": "r"}] * 2001}]
    cidrs = [e["cidr"] for e in _ODD_SOURCES + _ODD_ROLES if isinstance(e, dict) and isinstance(e.get("cidr"), str)]
    cidrs += [" 10.0.0.0/8 ", "010.0.0.1", "10.0.0.1/08", "10.0.0.1/", "::ffff:1.2.3.4/128", "1.2.3", "fe80::1%eth0", "::/0",
              "1::2::3", "10.0.0.1/ 8", "\u200b10.0.0.0/8", "\u0661\u0660.0.0.1", "10.0.0.1\n", "\u2029::1"]
    (tmp_path / "cases.json").write_text(json.dumps({"lists": lists, "cidrs": cidrs}))
    subprocess.run([NODE, str(ROOT / "splunk_app/tools/parity_dump.mjs"), "--lists", str(tmp_path / "cases.json"),
                    str(tmp_path / "out.json")], check=True, cwd=ROOT / "splunk_app")
    js = json.loads((tmp_path / "out.json").read_text())
    py = [Config(**c).validate() for c in lists]
    for c, p, j in zip(lists, py, js["problems"]):
        assert j == p, c
    # the cases do hit each rule
    first = [p[0].split(": ", 1)[1] if p else "" for p in py[:len(_ODD_SOURCES) + len(_ODD_ROLES)]]
    for why in ("not an object", "a CIDR string is required", "not a CIDR: \ufeff10.0.0.0/8", "purpose and owner are required",
                "purpose and owner can be at most 100 characters", "expiry must be YYYY-MM-DD", "a role is required",
                "a role can be at most 60 characters", ""):
        assert why in first, why
    for c, j in zip(cidrs, js["networks"]):
        n = entry_network(c)
        assert j == ([n.version, n.prefixlen] if n else None), repr(c)


# internal networks (Settings → Internal networks): the three of the release review, a prefix length past the address's,
# padding, netmask and zone-id forms (Python's ip_network alone reads those), single addresses, odd lengths
_ODD_NETS = ["192.168.1.256/24", "10.0.0.0/33", "10.0.0.0/999", "fd00::/129", "fd00::/128", "10.0.0.0/32", "10.0.0.0/0", "::/0",
             " 10.0.0.0/8", "10.0.0.0/8 ", "10.0.0.0/8\n", "10.0.0.0/255.0.0.0", "10.0.0.0/0.255.255.255", "fe80::1%eth0/64",
             "10.1.2.3", "fd00::1", "10.0.0.0/08", "10.0.0.0/", "10.0.0.0/+8", "10.0.0.0/8/8", "", "/8", "lan", "010.0.0.0/8",
             "::ffff:10.0.0.0/104", "\u0661\u0660.0.0.0/8", "10.0.0.0/\u0668"]


def test_internal_nets_rule_identical(tmp_path):
    """Config.validate and validateKeys judge internal_nets alike (one CIDR rule: internal_network / internalNet, as
    the annotation lists read a CIDR but with nothing around it), and both classifiers read the ranges they accept
    alike; NetClassifier in the browser refuses what the rule refuses instead of misreading it."""
    lists = [{"internal_nets": [n]} for n in _ODD_NETS]
    lists += [{"internal_nets": ["10.0.0.0/8", "172.16.0.0/12", "192.168.1.256/24"]}, {"internal_nets": "10.0.0.0/8"},
              {"internal_nets": [1]}, {"internal_nets": None}, {"internal_nets": []}]
    ips = ["10.0.0.0", "10.0.0.1", "10.255.255.255", "11.0.0.0", "10.1.2.3", "fd00::", "fd00::1", "fe80::1", "::1", "1.2.3.4"]
    probes = [[[n], ips] for n in _ODD_NETS]
    (tmp_path / "cases.json").write_text(json.dumps({"lists": lists, "cidrs": _ODD_NETS, "probes": probes}))
    subprocess.run([NODE, str(ROOT / "splunk_app/tools/parity_dump.mjs"), "--lists", str(tmp_path / "cases.json"),
                    str(tmp_path / "out.json")], check=True, cwd=ROOT / "splunk_app")
    js = json.loads((tmp_path / "out.json").read_text())
    py = [Config(**c).validate() for c in lists]
    for c, p, j in zip(lists, py, js["problems"]):
        assert j == p, c
    refused = {n for n, p in zip(_ODD_NETS, py) if p}
    assert {"192.168.1.256/24", "10.0.0.0/33", "10.0.0.0/999", " 10.0.0.0/8", "10.0.0.0/255.0.0.0", "fe80::1%eth0/64"} <= refused
    assert {"10.1.2.3", "10.0.0.0/32", "::/0", "fd00::/128", "10.0.0.0/08"}.isdisjoint(refused)
    assert py[len(_ODD_NETS)] == ["internal_nets must be a list of CIDR strings"]
    for n, j, p in zip(_ODD_NETS, js["internal"], py):
        net = internal_network(n)
        assert j == ([net.version, net.prefixlen] if net else None), repr(n)
        assert (net is None) == bool(p), repr(n)
    # what is accepted is read alike; the browser's classifier refuses the rest (Python's reads some of them its own way)
    for n, j in zip(_ODD_NETS, js["classified"]):
        if internal_network(n) is None:
            assert j == f"bad CIDR {n}", repr(n)
        else:
            nc = NetClassifier([n])
            assert j == [nc.is_internal(ip) for ip in ips], repr(n)


def _js_dump(tmp_path, cfg: Config, profiles_json: Path, aggs) -> dict:
    """Run parity_dump.mjs on aggs with this config and these profiles."""
    state = tmp_path / "state"
    state.mkdir()
    (state / "config.json").write_text(json.dumps({"format_version": 2, "config": cfg.to_dict(), "embedder": "hashing",
                                                   "fingerprints": "in-order"}))
    shutil.copyfile(profiles_json, state / "profiles.json")
    (tmp_path / "aggs.json").write_text(json.dumps({"sessions": [a.to_dict() for a in aggs]}))
    out = tmp_path / "js.json"
    subprocess.run([NODE, str(ROOT / "splunk_app/tools/parity_dump.mjs"), str(state), str(tmp_path / "aggs.json"), str(out)],
                   check=True, cwd=ROOT / "splunk_app")
    return json.loads(out.read_text())


def test_probe_fingerprints_identical(parity, tmp_path):
    """The fingerprint v2 probe sessions (F1-F12 and the edge cases) give the same text, signals with
    details, tokens, features and connection tables in both engines, against the parity state."""
    state, _, _, _, _, d = parity
    groups: dict[str, list[str]] = {}
    for name, (_, _, over) in FIXTURES.items():
        groups.setdefault(json.dumps(over, sort_keys=True), []).append(name)
    assert len(FIXTURES) >= 20
    for i, (over, names) in enumerate(sorted(groups.items())):
        cfg = fixture_cfg(names[0], state.cfg)
        aggs = [fixture_agg(n, state.cfg) for n in names]
        (tmp_path / str(i)).mkdir()
        js = _js_dump(tmp_path / str(i), cfg, d / "state/profiles.json", aggs)
        for name, a, j, seq, table in zip(names, aggs, js["fingerprints"], js["edge_sequences"], js["edge_tables"]):
            p = fingerprint_agg(a, state.profiles, cfg)
            assert j["text"] == p.text, name
            assert [(s["pillar"], s["kind"], s["severity"], s["text"], s["details"], s["tags"]) for s in j["signals"]] == \
                   [(s.pillar, s.kind, s.severity, s.text, s.details, s.tags) for s in p.signals], name
            assert set(j["tokens"]) == set(p.tokens), name
            for k, v in p.tokens.items():
                assert math.isclose(j["tokens"][k], v, rel_tol=1e-12, abs_tol=1e-12), (name, k)
            assert list(j["features"]) == list(p.features), name
            assert j["features"] == json.loads(json.dumps(p.features)), name
            assert seq == edge_sequence(a, 40, 5) and table == edge_table(a, 40, 5), name


def test_prototype_key_services_identical(parity, tmp_path):
    """Service texts that are names of JavaScript's Object.prototype ("constructor", "__proto__", ...) are not admin or
    authentication ports in either engine: a crafted sessions JSON or edge-row CSV can carry any service text."""
    state, _, _, _, _, d = parity
    t = 1796983200.0
    svcs = ["constructor", "toString", "__proto__", "valueOf", "hasOwnProperty", "isPrototypeOf"]
    edges = [Edge(f"10.0.0.{i}", s, True, 25, 0, 100, 100, t + i, t + i + 240, 10.0, 0.0) for i, s in enumerate(svcs, 1)]
    aggs = [SessionAgg("10.10.1.30@x", "10.10.1.30", t + 1, t + 246, 25 * len(svcs), 0, 0, edges)]
    js = _js_dump(tmp_path, state.cfg, d / "state/profiles.json", aggs)
    p, j = fingerprint_agg(aggs[0], state.profiles, state.cfg), js["fingerprints"][0]
    assert j["text"] == p.text
    assert [(s["kind"], s["severity"], s["text"], s["details"], s["tags"]) for s in j["signals"]] == \
           [(s.kind, s.severity, s.text, s.details, s.tags) for s in p.signals]
    assert j["features"] == json.loads(json.dumps(p.features))
    assert p.features["max_auth_allowed_flows"] == 0


def test_js_parser_and_aggregator_match_python(parity):
    _, live_aggs, _, _, js, _ = parity
    _assert_aggs_match(live_aggs, js["aggs_from_raw"])


def _assert_aggs_match(py_aggs, ja):
    assert [a["session_id"] for a in ja] == [a.session_id for a in py_aggs]
    for p, j in zip(py_aggs, ja):
        assert (j["flows"], j["truncated"], j["burst"]) == (p.flows, p.truncated, p.burst)
        assert math.isclose(j["start"], p.start, abs_tol=1e-6) and math.isclose(j["end"], p.end, abs_tol=1e-6)
        assert len(j["edges"]) == len(p.edges)
        for pe, je in zip(p.edges, j["edges"]):
            assert (je["dst"], je["service"], je["internal"], je["flows"], je["blocked"], je["sent"], je["rcvd"]) == \
                   (pe.dst, pe.service, pe.internal, pe.flows, pe.blocked, pe.sent, pe.rcvd)
            assert math.isclose(je["iv_mean"], pe.iv_mean, rel_tol=1e-9, abs_tol=1e-9)
            if pe.iv_cv is None:
                assert je["iv_cv"] is None
            else:
                assert math.isclose(je["iv_cv"], pe.iv_cv, rel_tol=1e-9, abs_tol=1e-12)


def _flows(src: str, t0: str, t1: str, step: float) -> list[Flow]:
    """Flows from t0 to t1 about every `step` seconds (with a little jitter), over a few edges, some blocked."""
    t = datetime.strptime(t0, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
    end = datetime.strptime(t1, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
    dsts = [("10.10.0.20", 445), ("10.10.0.21", 389), ("52.96.1.10", 443), ("10.10.0.22", 445)]
    out, i = [], 0
    while t <= end:
        dst, port = dsts[i % len(dsts)]
        out.append(Flow(ts=t, srcip=src, dstip=dst, dstport=port, proto=6, action="deny" if i % 9 == 4 else "close",
                        sentbyte=400 + 13 * (i % 7), rcvdbyte=0 if i % 9 == 4 else 1200 + 31 * (i % 5)))
        t += step + (i * 7) % 11
        i += 1
    return out


@pytest.mark.parametrize("cap", [21600, 86400])
def test_capped_sessionizer_matches(tmp_path, cap):
    """The session cap cuts the same sessions in both engines (session-cap fixtures C1, C2c, C3 as a raw log)."""
    flows = (_flows("10.0.5.11", "2026-12-09T22:00:00", "2026-12-11T02:00:00", 60)
             + _flows("10.10.1.52", "2026-12-10T11:40:00", "2026-12-10T12:20:00", 30)
             + _flows("10.10.1.60", "2026-12-09T23:40:00", "2026-12-10T00:30:00", 30))
    log = tmp_path / "cap.log"
    log.write_text("\n".join(flow_line(f) for f in sorted(flows, key=lambda f: f.ts)) + "\n")
    cfg = Config(session_cap=cap)
    state = tmp_path / "state"
    state.mkdir()
    (state / "config.json").write_text(json.dumps({"format_version": 2, "config": cfg.to_dict(), "embedder": "hashing",
                                                   "fingerprints": "in-order"}))
    ProfileStore().save(state / "profiles.json")
    (tmp_path / "aggs.json").write_text(json.dumps({"sessions": []}))
    out = tmp_path / "js.json"
    subprocess.run([NODE, str(ROOT / "splunk_app/tools/parity_dump.mjs"), str(state), str(tmp_path / "aggs.json"), str(out), str(log)],
                   check=True, cwd=ROOT / "splunk_app")
    py = to_aggs(sessionize(read_flows([log]), cfg), cfg)
    # the cap split the always-on source IP at every grid point after its first window, and the
    # activities that were at least a window old at a grid point (C2c at 12:00 only with 6 hours)
    per = {e: sum(a.entity == e for a in py) for e in ("10.0.5.11", "10.10.1.52", "10.10.1.60")}
    assert per == ({"10.0.5.11": 6, "10.10.1.52": 2, "10.10.1.60": 2} if cap == 21600 else {"10.0.5.11": 3, "10.10.1.52": 1, "10.10.1.60": 2})
    _assert_aggs_match(py, json.loads(out.read_text())["aggs_from_raw"])


def test_padded_ip_is_no_address(tmp_path):
    """An IP with spaces around it (a quoted log field) is no address in either engine, as ipaddress.ip_address reads
    it: with sources "internal" a padded source IP gets no session, and a padded destination is external."""
    flows = (_flows("10.10.1.70", "2026-12-10T09:00:00", "2026-12-10T09:20:00", 30)
             + _flows("10.10.1.71", "2026-12-10T09:00:00", "2026-12-10T09:20:00", 30))
    lines = [flow_line(f).replace("srcip=10.10.1.70 ", 'srcip=" 10.10.1.70" ').replace("dstip=10.10.0.20 ", 'dstip="10.10.0.20 " ')
             for f in sorted(flows, key=lambda f: f.ts)]
    log = tmp_path / "padded.log"
    log.write_text("\n".join(lines) + "\n")
    cfg = Config()
    assert cfg.sources == "internal"
    py = to_aggs(sessionize(read_flows([log]), cfg), cfg)
    assert {a.entity for a in py} == {"10.10.1.71"}
    padded = [e for a in py for e in a.edges if e.dst == "10.10.0.20 "]
    assert padded and not any(e.internal for e in padded)
    # the same without the filter: the padded source IP is a session of its own
    assert " 10.10.1.70" in {a.entity for a in to_aggs(sessionize(read_flows([log]), replace(cfg, sources="all")), cfg)}
    state = tmp_path / "state"
    state.mkdir()
    (state / "config.json").write_text(json.dumps({"format_version": 2, "config": cfg.to_dict(), "embedder": "hashing",
                                                   "fingerprints": "in-order"}))
    profiles = ProfileStore()
    for a in py:
        profiles.update(a)
    profiles.save(state / "profiles.json")
    (tmp_path / "aggs.json").write_text(json.dumps({"sessions": [a.to_dict() for a in py]}))
    out = tmp_path / "js.json"
    subprocess.run([NODE, str(ROOT / "splunk_app/tools/parity_dump.mjs"), str(state), str(tmp_path / "aggs.json"), str(out), str(log)],
                   check=True, cwd=ROOT / "splunk_app")
    js = json.loads(out.read_text())
    _assert_aggs_match(py, js["aggs_from_raw"])
    # the padded destination is its own /24 neighbourhood in the profiles, as Python's subnet_of returns it
    saved = json.loads((state / "profiles.json").read_text())
    assert "10.10.0.20 " in saved["hosts"]["10.10.1.71"]["subnets"]
    assert js["profiles_from_raw"] == saved
    for p, j in zip([fingerprint_agg(a, profiles, cfg) for a in py], js["fingerprints"]):
        assert (j["text"], j["features"]) == (p.text, json.loads(json.dumps(p.features)))


def _between(values: list[float], lo: float, hi: float) -> float:
    """A threshold halfway between two neighbouring distinct values in [lo, hi], at least 1e-3 from both, so float
    differences between the engines cannot move a session across it."""
    v = sorted(set(values))
    gaps = [(b - a, (a + b) / 2) for a, b in zip(v, v[1:]) if lo <= a and b <= hi and b - a >= 2e-3]
    assert gaps, values
    return round(max(gaps)[1], 6)


def test_cap_boundary_threshold_identical(tmp_path):
    """With cap_outlier_threshold set and sessions on both sides of a session-cap boundary, both engines mark the same
    cap-boundary sessions, flag the same ones and suggest the same thresholds (tune split by the baseline's own cut)."""
    g = DAY0 + 3 * 86400  # the live day's 00:00 UTC
    aggs = cap_aggs(days=4)
    base = [a for a in aggs if a.start < g]
    # midnight-like sessions just before the boundary, at it, at the last moment inside the idle gap and just after it
    odd = lambda e, t, k: agg_at(e, t, [(f"10.40.{k}.1", "445/tcp"), (f"10.41.{k % 7}.9", "1435/tcp"), (f"52.1.{k % 11}.7", "443/tcp")])
    live = sorted([a for a in aggs if a.start >= g] + [odd("10.30.0.5", g - 60, 4), odd("10.30.0.6", g, 5),
                                                       odd("10.30.0.7", g + 1799.5, 6), odd("10.30.0.8", g + 1800, 7)],
                  key=lambda a: (a.start, a.entity))
    cut = {"session_cap": 86400, "idle_gap": 1800}
    state = build_baseline(base, Config())
    V = state.embedder.embed([fingerprint_agg(a, state.profiles, state.cfg) for a in live])
    nn = {a.session_id: h[0][0] for a, h in zip(live, state.store.search(V, k=1))}
    edge = {a.session_id for a in live if cap_boundary(a.start, 86400, 1800)}
    assert {s.split("@")[1] for s in edge} == {"20261204T000030Z", "20261204T000000Z", "20261204T002959Z"}
    # the cap-boundary threshold splits the cap-boundary sessions; the outlier threshold flags the boundary's neighbours
    cap_thr = _between([nn[s] for s in edge], 0.5, 0.999)
    out_thr = _between(list(nn.values()), max(nn[a.session_id] for a in live if a.start in (g - 60, g + 1800)), 1.001)
    assert any(nn[s] < cap_thr for s in edge) and any(cap_thr <= nn[s] < out_thr for s in edge)
    # one cut, or one per session (inputs cut in different ways: every other session cut without the cap)
    mixed = [cut if i % 2 == 0 else {"session_cap": 0, "idle_gap": 1800} for i in range(len(live))]
    for case_cut in (cut, {"session_cap": 0, "idle_gap": 1800}, mixed):
        per = case_cut if isinstance(case_cut, list) else [case_cut] * len(live)
        edge_here = {a.session_id for a, c in zip(live, per) if c["session_cap"] and a.session_id in edge}
        cfg = Config(outlier_threshold=out_thr, cap_outlier_threshold=cap_thr)
        state = build_baseline(base, cfg)
        py_t, py = tune(state), detect(live, state, cut=case_cut)
        (tmp_path / "case.json").write_text(json.dumps({"config": cfg.to_dict(), "cut": case_cut, "baseline": [a.to_dict() for a in base],
                                                        "live": [a.to_dict() for a in live]}))
        subprocess.run([NODE, str(ROOT / "splunk_app/tools/parity_dump.mjs"), "--cap", str(tmp_path / "case.json"), str(tmp_path / "js.json")],
                       check=True, cwd=ROOT / "splunk_app")
        js = json.loads((tmp_path / "js.json").read_text())
        assert js["thresholds"] == py["thresholds"] == {"outlier": out_thr, "cluster": 0.97, "cap_outlier": cap_thr}
        flagged = [(s, b, t) for s, b, t, _ in js["results"] if t]
        assert flagged == [(a["session_id"], a.get("cap_boundary", False), a["types"]) for a in py["anomalies"]]
        assert {s for s, b, _, _ in js["results"] if b} == edge_here
        for s, _, _, score in js["results"]:
            assert math.isclose(score, nn[s], abs_tol=1e-5), s
        outliers = {s for s, _, t in flagged if "OUTLIER" in t}
        want = {s for s, v in nn.items() if v < (cap_thr if s in edge_here else out_thr)}
        assert outliers == want
        # tune: both suggestions, the reason and the groups (Python rounds the percentiles to 4 places)
        for k in ("suggested_outlier_threshold", "suggested_cap_outlier_threshold", "suggested_cluster_threshold"):
            assert js["tune"][k] == py_t[k], k
        assert py_t["suggested_cap_outlier_threshold"] < py_t["suggested_outlier_threshold"]
        assert js["tune"].get("cap_outlier_note") == py_t.get("cap_outlier_note")
        for grp in ("other", "cap_boundary"):
            assert js["tune"]["groups"][grp]["sessions"] == py_t["groups"][grp]["sessions"]
            for p, v in py_t["groups"][grp]["loo_nn"].items():
                assert math.isclose(js["tune"]["groups"][grp]["loo_nn"][str(p)], v, abs_tol=1e-4), (grp, p)
    assert 0 < len(edge_here) < len(edge), "the mixed case has cap-boundary sessions of both cuts"
    # too few cap-boundary sessions: the same reason in both engines
    few = cap_aggs(servers=16, days=3)
    (tmp_path / "case.json").write_text(json.dumps({"config": Config().to_dict(), "cut": cut, "baseline": [a.to_dict() for a in few], "live": []}))
    subprocess.run([NODE, str(ROOT / "splunk_app/tools/parity_dump.mjs"), "--cap", str(tmp_path / "case.json"), str(tmp_path / "js.json")],
                   check=True, cwd=ROOT / "splunk_app")
    js_t, py_t = json.loads((tmp_path / "js.json").read_text())["tune"], tune(build_baseline(few, Config()))
    assert (js_t["suggested_cap_outlier_threshold"], js_t["cap_outlier_note"]) == (None, py_t["cap_outlier_note"])
    assert js_t["suggested_outlier_threshold"] == py_t["suggested_outlier_threshold"]


def _sessions_files(live_aggs) -> dict[str, bytes]:
    """Sessions files the CLI refuses (name starts with "bad" or "newer") and ones it reads, as bytes."""
    data = {"format_version": 2, "sessions": [a.to_dict() for a in live_aggs[:4]]}
    s0, e0, rest = data["sessions"][0], data["sessions"][0]["edges"][0], data["sessions"][1:]
    one = lambda s: {**data, "sessions": [s, *rest]}
    edge = lambda e: one({**s0, "edges": [e, *s0["edges"][1:]]})
    lean = {k: v for k, v in s0.items() if k not in ("truncated", "burst")}
    cases = {
        "bad_report": {"format_version": 2, "sessions": 0, "anomalies": []}, "bad_list": [data], "bad_sessions_object": {"sessions": {}},
        "bad_rows": {"sessions": [1, 2]}, "bad_null": {"sessions": [None, *rest]}, "bad_fields": {"sessions": [{"session_id": "x"}]},
        "bad_start": one({**s0, "start": "yesterday"}), "bad_id": one({**s0, "session_id": 7}), "bad_flows": one({**s0, "flows": None}),
        "bad_burst": one({**s0, "burst": True}), "bad_edges": one({**s0, "edges": {"a": 1}}), "bad_huge": one({**s0, "flows": 10 ** 400}),
        "bad_edge_flows": edge({**e0, "flows": "many"}), "bad_edge_dst": edge({**e0, "dst": None}),
        "bad_edge_internal": edge({**e0, "internal": "yes"}), "bad_edge_cv": edge({**e0, "iv_cv": "0.1"}), "bad_edge_row": edge([1, 2]),
        "bad_edge_missing": edge({"dst": "10.0.0.1", "service": "53/udp"}), "bad_edge_extra": edge({**e0, "port": 53}),
        "bad_edge_proto": edge({**e0, "__proto__": {"internal": True}}),
        "newer_session": one({**s0, "v": 3.0}), "newer_file": {**data, "format_version": 3},
        "ok": data, "ok_empty": {"sessions": []}, "ok_float_marker": {**data, "format_version": 2.0, "sessions": [{**s, "v": 2.0} for s in data["sessions"]]},
        "ok_half_marker": one({**s0, "v": 2.5}), "ok_text_marker": one({**s0, "v": "2"}), "ok_extra_field": one({**s0, "note": "x"}),
        "ok_lean": one({**lean, "edges": [{"dst": "10.0.0.1", "service": "53/udp", "internal": True, "iv_cv": None}]}),
        "ok_open": {**data, "sessions": [{**s0, "truncated_open": True}, {**rest[0], "truncated_open": "yes"}]},
        # counts written as floats (250.0): read as integers, as JSON.parse does
        "ok_float_counts": {**data, "sessions": [{**s, **{k: float(s[k]) for k in ("flows", "truncated", "burst")},
                                                  "edges": [{**e, **{k: float(e[k]) for k in ("flows", "blocked", "sent", "rcvd")}}
                                                            for e in s["edges"]]} for s in data["sessions"]]},
        # JSON that is no sessions object, in a .json file: refused by both (not read as a log)
        "bad_json_null": None, "bad_json_text": "x", "bad_json_number": 5,
        # format markers as JavaScript reads them: beyond a double's range is Infinity there (no integer: format 1),
        # a large integer is rounded to a double, and the message writes the number as JavaScript does
        "ok_overflow_marker": one({**s0, "v": "OVERFLOW"}), "ok_overflow_file": {**data, "format_version": "OVERFLOW"},
        "newer_1e+21": {**data, "format_version": 10 ** 21}, "newer_9007199254740992": {**data, "format_version": 2 ** 53 + 1},
    }
    out = {k: json.dumps(v).encode() for k, v in cases.items()}
    for k in ("ok_overflow_marker", "ok_overflow_file"):
        out[k] = out[k].replace(b'"OVERFLOW"', b"1" + b"0" * 400)
    out["bad_empty"] = b""
    out["bad_blank"] = b" \n\t"
    # by name in any case, or by a first character of { or [: the same files are sessions files in both engines
    out["ok_upper.JSON"] = out["ok"]
    out["ok_named_txt.txt"] = b"\n  " + out["ok"]
    out["bad_empty_upper.JSON"] = b""
    out["bad_garbled"] = b'{"sessions": ['
    out["bad_infinite"] = json.dumps(one({**s0, "start": "INF"})).replace('"INF"', "1e400").encode()
    out["bad_not_utf8"] = json.dumps(one({**s0, "session_id": "BYTE"})).encode().replace(b"BYTE", b"\xff")
    out["bad_deep"] = b'{"sessions": ' + b"[" * 100000 + b"]" * 100000 + b"}"
    out["ok_bom"] = b"\xef\xbb\xbf" + out["ok"]
    return out


def test_sessions_files_are_refused_and_read_alike(parity, tmp_path, capsys):
    """The browser refuses the sessions files the CLI refuses (not JSON or UTF-8, not {"sessions": [objects]}, a field
    of the wrong type, a connection with an unknown field, a newer format) and reads the others as the CLI does: a
    float format marker as its integer, left-out optional fields as the aggregator's defaults, other fields dropped."""
    files = _sessions_files(parity[1])
    paths = []
    for name, b in files.items():
        f = tmp_path / (name if "." in name else f"{name}.json")  # a name without an extension is a .json file
        f.write_bytes(b)
        paths.append(f)
    subprocess.run([NODE, str(ROOT / "splunk_app/tools/parity_dump.mjs"), "--load", str(tmp_path / "out.json"), *map(str, paths)],
                   check=True, cwd=ROOT / "splunk_app")
    js = json.loads((tmp_path / "out.json").read_text())
    for f, j in zip(paths, js):
        capsys.readouterr()
        try:
            py = cli._load_aggs([str(f)], Config())
        except SystemExit:
            py = None
        err = capsys.readouterr().err
        if f.stem.startswith("bad"):
            assert py is None and err == f"error: {f} is not a fortiprint sessions file.\n", f.stem
            assert j["error"].startswith(f"{f.name} is not a fortiprint sessions file: "), (f.stem, j)
        elif f.stem.startswith("newer"):
            n = f.stem.split("_", 1)[1] if "_" in f.stem and f.stem.split("_", 1)[1][0].isdigit() else "3"
            assert py is None and err == f"error: {f}: sessions written by a newer fortiprint (format {n}); upgrade fortiprint to read them.\n"
            assert j["error"] == f"{f.name}: sessions written by a newer FortiPrint (format {n}); upgrade the app to read them."
        else:
            assert "error" not in j, (f.stem, j)
            assert [{k: v for k, v in a.items() if k != "v"} for a in j["aggs"]] == \
                   json.loads(json.dumps([{k: v for k, v in a.to_dict().items() if k != "v"} for a in py])), f.stem
            assert j["legacy"] == ("sessions written by an older version" in err) == (
                f.stem in ("ok_half_marker", "ok_text_marker", "ok_overflow_marker")), f.stem
    by = dict(zip((f.stem for f in paths), js))
    assert by["bad_edge_extra"]["error"].endswith(': session 1, connection 1: unknown field "port".')
    assert by["bad_start"]["error"].endswith(': session 1: "start" is not a number.')
    assert by["bad_not_utf8"]["error"].endswith(": it is not UTF-8 text.") and by["bad_garbled"]["error"].endswith(": it is not valid JSON.")
    first = {k: {a["session_id"]: a for a in by[k]["aggs"]}[parity[1][0].session_id] for k in ("ok_lean", "ok_extra_field", "ok_open")}
    assert (first["ok_lean"]["truncated"], first["ok_lean"]["burst"], first["ok_lean"]["edges"]) == (0, 0, [
        {"dst": "10.0.0.1", "service": "53/udp", "internal": True, "flows": 0, "blocked": 0, "sent": 0, "rcvd": 0, "first": 0,
         "last": 0, "iv_mean": 0, "iv_cv": None}])
    assert "note" not in first["ok_extra_field"] and first["ok_open"]["truncated_open"] is True
    assert [a.get("truncated_open") for a in by["ok_open"]["aggs"]].count(True) == 1
    for k in ("bad_json_null", "bad_json_text", "bad_json_number"):
        assert by[k]["error"].endswith(': expected {"sessions": [...]}.'), k
    assert by["bad_empty"]["error"].endswith(": it is not valid JSON.") and by["bad_empty_upper"]["error"].endswith(": it is not valid JSON.")
    assert by["ok_upper"]["aggs"] == by["ok_named_txt"]["aggs"] == by["ok"]["aggs"]
    # float counts: the same texts and connection tables as the integer file in Python (the browser reads both alike)
    ok, floats = (cli._load_aggs([str(tmp_path / f"{k}.json")], Config()) for k in ("ok", "ok_float_counts"))
    assert by["ok_float_counts"]["aggs"] == by["ok"]["aggs"]
    cfg, profiles = Config(), parity[0].profiles
    for a, b in zip(ok, floats):
        assert all(isinstance(x, int) for x in (b.flows, b.truncated, b.burst, *(getattr(e, k) for e in b.edges for k in ("flows", "blocked", "sent", "rcvd"))))
        assert fingerprint_agg(b, profiles, cfg).text == fingerprint_agg(a, profiles, cfg).text
        assert json.dumps(edge_table(b, 40, 5)) == json.dumps(edge_table(a, 40, 5))


# ------------------------------------------------------------------ pattern matches for every session (0.5.0 WP1)
@pytest.mark.parametrize("name", ["demo", "gen300"])
def test_pattern_matches_and_summary_identical(name):
    """On the demo and the gen300 day (tests/test_projection.py), the worker run and the CLI report agree on the
    unflagged sessions with a pattern, on the pattern summary, on app_version, and on every flagged session the
    result's pattern keys are triage's pattern set in both engines."""
    from test_projection import case_run
    r = case_run(name)
    report, run = r["report"], r["js"]["run"]
    assert r["js"]["pattern_matches"] == report["pattern_matches"]
    assert json.dumps(run["patterns"], sort_keys=True) == json.dumps(report["patterns"], sort_keys=True)
    assert json.dumps(run["patterns"]) == json.dumps(report["patterns"])  # key order too
    assert run["app_version"] == report["app_version"]
    by_id = {x["session_id"]: x for x in run["results"]}
    assert all(x.get("patterns") is None or x["patterns"] for x in run["results"])
    for a in report["anomalies"]:
        keys = [m["key"] for m in analyst.pattern_matches(a["signals"], a["features"])]
        assert by_id[a["session_id"]].get("patterns", []) == keys, a["session_id"]
        assert set(keys) == {p["key"] for p in a["analysis"]["attack_assessment"]["patterns"]}
    listed = {m["session_id"]: m["patterns"] for m in report["pattern_matches"]}
    assert {sid: x["patterns"] for sid, x in by_id.items() if x.get("patterns") and not x["types"]} == listed
    if name == "gen300":
        assert listed, "the gen300 day has unflagged sessions with a pattern"


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_pattern_matches_approved_identical(tmp_path):
    """With an approved-source list (tests/test_patterns.py approved_case: approved, expired the day before, expiring
    that day, not listed), the worker and the CLI record the same approval for each unflagged session with a pattern:
    the worker's JSON run export (pattern_matches) equals the Python report's, and run.patterns its summary."""
    from test_patterns import approved_case
    raw, base, live, want = approved_case()
    cfg = Config(**raw)
    report = analyst.analyse_all(detect(live, build_baseline(base, cfg)), cfg=cfg)
    paths = {}
    for name, aggs in (("baseline", base), ("live", live)):
        paths[name] = tmp_path / f"{name}.json"
        paths[name].write_text(json.dumps({"format_version": 2, "session_params": cli.session_params(cfg),
                                           "sessions": [a.to_dict() for a in aggs]}))
    out = tmp_path / "js.json"
    subprocess.run([NODE, str(ROOT / "splunk_app/tools/parity_dump.mjs"), "--patterns", str(out), "--cfg", json.dumps(raw),
                    "--baseline", str(paths["baseline"]), "--live", str(paths["live"])], check=True, cwd=ROOT / "splunk_app")
    js = json.loads(out.read_text())
    assert {m["entity"]: m["approved"] for m in report["pattern_matches"]} == want
    assert js["pattern_matches"] == report["pattern_matches"]
    assert json.dumps(js["run"]["patterns"]) == json.dumps(report["patterns"])
    row = next(r for r in js["run"]["patterns"]["rows"] if r["key"] == "management_service_access")
    assert (row["not_flagged"], row["not_flagged_approved"]) == (4, 2)
    # the worker keeps the approval on the run's results, only where it holds
    assert sorted(r["entity"] for r in js["run"]["results"] if "approved" in r) == ["10.30.0.1", "10.30.0.3"]
    assert all(r["approved"] is True for r in js["run"]["results"] if "approved" in r)


def test_threat_intel_identical(tmp_path):
    """Threat intel on the demo with the planted contacts and an --intel-csv list (WP7): the CLI's report["intel"], each
    anomaly's intel and its triage equal the JS engine's (parity_dump.mjs --intel: the worker's run, then the run's intel
    as the CLI computes it). The list's fetch time and the CLI's matched_over are left out."""
    import contextlib
    import io
    from test_intel import CSV3, PLANTED
    base, live = generate(tmp_path)
    planted, csv = tmp_path / "planted.log", tmp_path / "intel.csv"
    planted.write_text(PLANTED)
    csv.write_text(CSV3 + "52.96.1.10,feed-d,\n")
    st, rep = tmp_path / "state", tmp_path / "report.json"
    with contextlib.redirect_stdout(io.StringIO()):
        assert cli.main(["baseline", str(base), "--state", str(st)]) == 0
        assert cli.main(["detect", str(live), str(planted), "--state", str(st), "--report", str(rep),
                         "--intel-csv", str(csv)]) == 2
    py = json.loads(rep.read_text())
    out = tmp_path / "js.json"
    subprocess.run([NODE, str(ROOT / "splunk_app/tools/parity_dump.mjs"), "--intel", str(out), "--csv", str(csv),
                    "--baseline", str(base), "--live", str(live), str(planted)], check=True, cwd=ROOT / "splunk_app")
    js = json.loads(out.read_text())

    def norm(intel):
        intel = {k: v for k, v in intel.items() if k != "matched_over"}
        intel["sources"] = [{k: v for k, v in s.items() if k != "at"} for s in intel["sources"]]
        return intel
    assert norm(js["intel"]) == norm(py["intel"])
    assert py["intel"]["counts"]["sources_permitted"] == 6 and py["intel"]["common"]["52.96.1.10"][0] == 50
    assert set(js["anomalies"]) == {a["session_id"] for a in py["anomalies"]}
    for a in py["anomalies"]:
        assert js["anomalies"][a["session_id"]] == {"intel": a.get("intel"), "analysis": a["analysis"]}, a["session_id"]
    assert sum(1 for a in py["anomalies"] if a.get("intel")) == 5
