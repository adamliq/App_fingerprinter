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
from pathlib import Path

import numpy as np
import pytest

from fortiprint.config import Config
from fortiprint.embed import HashingEmbedder
from fortiprint.engine import build_baseline, to_aggs
from fortiprint.fingerprint import fingerprint_agg
from fortiprint.parser import read_flows
from fortiprint.sessionize import sessionize
from fortiprint.synth import generate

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
        assert [(s["kind"], s["severity"], s["text"], s["tags"]) for s in j["signals"]] == \
               [(s.kind, s.severity, s.text, s.tags) for s in p.signals]


def test_tokens_identical(parity):
    _, _, py_fps, _, js, _ = parity
    for p, j in zip(py_fps, js["fingerprints"]):
        assert set(j["tokens"]) == set(p.tokens)
        for k, v in p.tokens.items():
            assert math.isclose(j["tokens"][k], v, rel_tol=1e-12, abs_tol=1e-12), k


def test_features_match(parity):
    _, _, py_fps, _, js, _ = parity
    for p, j in zip(py_fps, js["fingerprints"]):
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


def test_js_parser_and_aggregator_match_python(parity):
    _, live_aggs, _, _, js, _ = parity
    ja = js["aggs_from_raw"]
    assert [a["session_id"] for a in ja] == [a.session_id for a in live_aggs]
    for p, j in zip(live_aggs, ja):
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
