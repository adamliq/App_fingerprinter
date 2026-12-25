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

from fortiprint import analyst
from fortiprint.aggregate import Edge, SessionAgg
from fortiprint.baseline import ProfileStore
from fortiprint.config import Config, entry_network
from fortiprint.embed import HashingEmbedder
from fortiprint.engine import build_baseline, to_aggs
from fortiprint.fingerprint import fingerprint_agg
from fortiprint.graph import edge_sequence, edge_table
from fortiprint.parser import Flow, read_flows
from fortiprint.sessionize import sessionize
from fortiprint.synth import flow_line, generate
from analyst_cases import build_cases, run_case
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
