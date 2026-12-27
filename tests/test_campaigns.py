"""Campaigns in a run (spec 3.14): the hand-checked vectors P13 (fixtures/campaigns; splunk_app/test/campaigns.test.mjs
checks the JS engine against the same file), the demo's campaign in both engines, the CLI's lines, display only (4.7:
campaigns change no analysis, no order and no prompt) and the campaign_similarity setting."""
import copy
import json
import subprocess
from pathlib import Path

import pytest

from fortiprint.aggregate import Edge, SessionAgg
from fortiprint.analyst import analyse_all, annotate_anomaly, build_prompt, heuristic_analysis
from fortiprint.baseline import ProfileStore
from fortiprint.campaigns import (CAMPAIGN_SIMILAR_MAX, campaign_lines, cos, link_entries, linked_by, popularity_snapshot,
                                  routine_only, run_campaigns, similar_skipped_text, sparse_vec)
from fortiprint.config import Config
from fortiprint.engine import detect
from analyst_cases import MINOR, case_cfg, probe_case
from test_projection import NODE, ROOT, case_run

P13 = json.loads((Path(__file__).parent / "fixtures" / "campaigns" / "p13_campaigns.json").read_text())
F1_SNAPSHOT = Path(__file__).parent / "fixtures" / "prompt_F1.py.txt"


def _aggs(case) -> list[SessionAgg]:
    return [SessionAgg(a["session_id"], a["entity"], a["start"], a["end"], sum(e["flows"] for e in a["edges"]), 0, 0,
                       [Edge(e["dst"], e["service"], e["internal"], e["flows"]) for e in a["edges"]]) for a in case["aggs"]]


def _run(case):
    report = {"anomalies": copy.deepcopy(case["anomalies"])}
    out = run_campaigns(report, _aggs(case), Config(**case["config"]), case["pop"], copy.deepcopy(case["vectors"]),
                        case.get("similar_max", CAMPAIGN_SIMILAR_MAX))
    return report, out


# ------------------------------------------------------------------ P13
@pytest.mark.parametrize("case", P13["cases"], ids=lambda c: c["name"])
def test_p13_campaigns(case):
    report, out = _run(case)
    exp = case["expected"]
    entries = {e["sid"]: e for e in out["entries"]}
    assert len(entries) == len(case["anomalies"])
    for field in ("dsts", "top", "intel", "patterns", "approved", "vec"):
        for sid, v in exp.get(field, {}).items():
            assert entries[sid][field] == v, f"{case['why']}: {field} of {sid}"
    assert out["approved_left_out"] == exp["approved_left_out"], case["why"]
    assert out.get("similar_skipped") == exp.get("similar_skipped"), case["why"]
    assert [{k: c[k] for k in e} for c, e in zip(out["campaigns"], exp["campaigns"])] == exp["campaigns"], case["why"]
    assert len(out["campaigns"]) == len(exp["campaigns"]), case["why"]
    by_id = {c["id"]: c for c in out["campaigns"]}
    for cid, v in exp.get("routine_only", {}).items():
        assert routine_only(by_id[cid]) is v
    for cid, v in exp.get("linked_by", {}).items():
        assert linked_by(by_id[cid]) == v
    anomalies = {a["session_id"]: a for a in report["anomalies"]}
    for sid, v in exp.get("campaign", {}).items():
        assert anomalies[sid].get("campaign") == v
    # the run's output: entries in (start, sid) order, every member anomaly with its campaign, nothing in annotations
    assert [e["sid"] for e in out["entries"]] == sorted(entries, key=lambda s: (entries[s]["start"], s))
    members = {s: c["id"] for c in out["campaigns"] for s in c["sids"]}
    assert {s: a["campaign"]["id"] for s, a in anomalies.items() if "campaign" in a} == members
    assert report["campaigns"] is out and out["v"] == 1


@pytest.mark.parametrize("case", P13["cos"], ids=lambda c: c["name"])
def test_p13_cos(case):
    assert cos(case["a"], case["b"]) == case["expected"], case["why"]
    assert cos(case["b"], case["a"]) == case["expected"]


def test_sparse_vec_rounds_and_drops_zeros():
    import numpy as np
    row = np.array([0.0, 0.1234565, -0.0000004, 0.5, 0.0000006], dtype=np.float32)
    # float32 0.1234565 is 0.12345650047063828 (above the tie): 0.123457; -4e-7 rounds to -0.0 and is left out
    assert sparse_vec(row) == [[1, 0.123457], [3, 0.5], [4, 0.000001]]


def test_popularity_map():
    p = ProfileStore()
    for ent, dst in (("10.0.0.1", "198.51.100.7"), ("10.0.0.2", "198.51.100.7"), ("10.0.0.2", "198.51.100.8")):
        p.update(SessionAgg(f"{ent}@x", ent, 0, 1, 5, 0, 0, [Edge(dst, "443/tcp", False, 5)]))
    assert p.popularity_map(["198.51.100.7", "198.51.100.8", "203.0.113.1"]) == {
        "198.51.100.7": 2, "198.51.100.8": 1, "203.0.113.1": 0}
    assert all(p.popularity_map([d])[d] == p.peer_popularity(d) for d in ("198.51.100.7", "203.0.113.1"))


def _vec_entries(n):
    """n flagged entries of n source IPs (10.9.x.y), one pattern and the same vector each: every pair L4 compares links."""
    ips = [f"10.9.{i // 250}.{i % 250 + 1}" for i in range(n)]
    return [{"sid": f"{ip}@s", "entity": ip, "start": 1000 + i, "end": 2000 + i, "day": "1970-01-01", "types": ["OUTLIER"],
             "cluster": None, "level": "possible", "score": 3, "patterns": ["horizontal_scanning"], "dsts": [], "top": [],
             "intel": [], "approved": False, "vec": [[3, 0.6], [7, 0.8]]} for i, ip in enumerate(ips)]


def test_similarity_cap_at_its_real_size():
    """L4 runs for at most CAMPAIGN_SIMILAR_MAX (2,000) linked entries with a vector; above it, it is skipped and the run
    says so (similar_skipped, and the CLI's note). Approved entries are not linked, so they do not count."""
    assert CAMPAIGN_SIMILAR_MAX == 2000
    over = link_entries(_vec_entries(2001), Config())
    assert over["similar_skipped"] == 2001 and over["campaigns"] == []
    assert campaign_lines(over) == [
        "  Similar-session links were not looked for: 2,001 flagged sessions with a pattern, more than 2,000. The campaigns "
        "rest on CLUSTER, shared addresses and the same source IP and pattern."]
    at = _vec_entries(2001)
    at[0]["approved"] = True  # 2,000 linked entries with a vector: L4 runs, and all of them link
    out = link_entries(at, Config())
    assert "similar_skipped" not in out and out["approved_left_out"] == 1
    assert [len(c["sids"]) for c in out["campaigns"]] == [2000]
    assert {l["kind"] for l in out["campaigns"][0]["links"]} == {"similar"}
    assert "similar_skipped" not in link_entries(_vec_entries(2001), Config(campaign_similarity=0))  # off: not skipped
    assert similar_skipped_text(3, 2) == ("Similar-session links were not looked for: 3 flagged sessions with a pattern, "
                                          "more than 2. The campaigns rest on CLUSTER, shared addresses and the same "
                                          "source IP and pattern.")


# ------------------------------------------------------------------ the demo
def _demo_report(demo6, campaigns: bool):
    """detect and analyse_all on the days=6 demo, with campaigns after the analyses (as cmd_detect) or without."""
    pop = popularity_snapshot(demo6.state.profiles, demo6.live_aggs)
    vectors: dict = {}
    report = detect(demo6.live_aggs, demo6.state, vectors_out=vectors)
    analyse_all(report, cfg=demo6.state.cfg)
    if campaigns:
        run_campaigns(report, demo6.live_aggs, demo6.state.cfg, pop, vectors)
    return report, pop, vectors


def test_demo_cluster_hosts_form_one_campaign(demo6):
    report, pop, vectors = _demo_report(demo6, True)
    assert set(vectors) == {a["session_id"] for a in report["anomalies"]}  # vectors_out: the anomalies' rows only
    (c,) = [c for c in report["campaigns"]["campaigns"] if "10.10.1.40" in c["sources"]]
    assert c["sources"] == ["10.10.1.40", "10.10.1.41", "10.10.1.42", "10.10.1.43"]
    assert {l["kind"] for l in c["links"]} == {"cluster"} and c["dsts"] == ["45.77.12.9"]
    assert linked_by(c) == ["same CLUSTER C1", "shared 45.77.12.9"]
    assert pop["45.77.12.9"] == 0  # baseline popularity 0
    assert not c["cluster_only"]


def test_demo_cli_output_and_report():
    """The CLI demo (fortiprint synth, seed 7): one campaign, the CLUSTER hosts, printed and in the report."""
    r = case_run("demo")
    camps = r["report"]["campaigns"]
    assert [(c["id"], c["sources"], c["dsts"]) for c in camps["campaigns"]] == [
        ("R1", ["10.10.1.40", "10.10.1.41", "10.10.1.42", "10.10.1.43"], ["45.77.12.9"])]
    assert "\n--- Campaigns in this run ---\n  R1  4 source IPs, 4 sessions, 2026-12-10: same CLUSTER C1; shared " \
           "45.77.12.9\n" in r["stdout"]
    assert r["stdout"].count("    campaign: R1 (4 source IPs; same CLUSTER C1)\n") == 4
    for a in r["report"]["anomalies"]:
        assert "campaign" not in a["annotations"] and "campaign" not in a["analysis"]
        assert ("campaign" in a) == (a["entity"] in ("10.10.1.40", "10.10.1.41", "10.10.1.42", "10.10.1.43"))
    assert campaign_lines(camps) == ["  R1  4 source IPs, 4 sessions, 2026-12-10: same CLUSTER C1; shared 45.77.12.9"]


@pytest.mark.skipif(NODE is None, reason="node not installed")
@pytest.mark.parametrize("name", ["demo", "gen300"])
def test_engines_agree_on_campaigns(name):
    """The worker's run.campaigns and anomaly.campaign equal the CLI report's (entries with their vectors included)."""
    r = case_run(name)
    js, py = r["js"]["run"], r["report"]
    assert js["campaigns"] == py["campaigns"]
    assert {a["session_id"]: a.get("campaign") for a in js["anomalies"]} == \
           {a["session_id"]: a.get("campaign") for a in py["anomalies"]}


# ------------------------------------------------------------------ display only (4.7)
def test_display_only_demo(demo6):
    """Every demo anomaly's analysis, order and prompt are the same with campaigns on and off, and analysing again an
    anomaly that carries its campaign gives the same analysis."""
    on, _, _ = _demo_report(demo6, True)
    off, _, _ = _demo_report(demo6, False)
    assert any("campaign" in a for a in on["anomalies"])
    assert [a["session_id"] for a in on["anomalies"]] == [a["session_id"] for a in off["anomalies"]]
    assert [a["analysis"] for a in on["anomalies"]] == [a["analysis"] for a in off["anomalies"]]
    for a, b in zip(on["anomalies"], off["anomalies"]):
        assert a["annotations"] == b["annotations"]
        assert build_prompt(a) == build_prompt(b)
        assert heuristic_analysis(a, demo6.state.cfg) == a["analysis"]
    again = copy.deepcopy(on)
    analyse_all(again, cfg=demo6.state.cfg)
    assert [a["analysis"] for a in again["anomalies"]] == [a["analysis"] for a in off["anomalies"]]
    assert [a["session_id"] for a in again["anomalies"]] == [a["session_id"] for a in off["anomalies"]]


def test_f1_prompt_unchanged_by_campaign(demo6):
    """F1 in a campaign (with a second source IP and the same vector): its prompt is still the snapshot, as campaign is
    a field of its own, never in annotations (which the prompt copies). The campaigns run without the approved list
    (with it, F1's source would be left out); the annotations are F1_approved's, as in the snapshot."""
    case = probe_case("F1_approved", demo6.state)
    a = case["anomaly"]
    annotate_anomaly(a, case_cfg(case), [MINOR])
    b = copy.deepcopy(a)
    b["entity"], b["session_id"] = "10.10.1.31", "10.10.1.31@" + a["session_id"].split("@")[1]
    aggs = [SessionAgg(x["session_id"], x["entity"], x["start"], x["end"], 5, 0, 0, []) for x in (a, b)]
    report = {"anomalies": [a, b]}
    run_campaigns(report, aggs, Config(), {}, {a["session_id"]: [[1, 1.0]], b["session_id"]: [[1, 1.0]]})
    assert a["campaign"]["id"] == "R1"
    assert build_prompt(a, "OUTLIER") == F1_SNAPSHOT.read_text()


# ------------------------------------------------------------------ the setting
CS_VALUES = [0, 0.9, 0.95, 1, 0.89, 1.01, -0.1, 0.5, "0.95", None, True]


def test_campaign_similarity_rule():
    assert Config().campaign_similarity == 0.95
    ok = [v for v in CS_VALUES if not Config(campaign_similarity=v).validate()]
    assert ok == [0, 0.9, 0.95, 1]
    assert Config(campaign_similarity=0.5).validate() == [
        "campaign_similarity must be 0 (off) or a number between 0.9 and 1 (got 0.5)"]
    assert Config.from_dict({"campaign_similarity": 0.97, "unknown": 1}).campaign_similarity == 0.97
    assert Config.from_dict({}).campaign_similarity == 0.95  # a 0.4.x config.json


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_campaign_similarity_texts_match_js(tmp_path):
    (tmp_path / "cases.json").write_text(json.dumps({"lists": [{"campaign_similarity": v} for v in CS_VALUES],
                                                     "cidrs": []}))
    subprocess.run([NODE, str(ROOT / "splunk_app/tools/parity_dump.mjs"), "--lists", str(tmp_path / "cases.json"),
                    str(tmp_path / "out.json")], check=True, cwd=ROOT / "splunk_app")
    js = json.loads((tmp_path / "out.json").read_text())["problems"]
    assert js == [Config(campaign_similarity=v).validate() for v in CS_VALUES]


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_p13_through_parity_dump(tmp_path):
    """parity_dump.mjs --campaigns runs every P13 case through runCampaigns: the same output as run_campaigns."""
    subprocess.run([NODE, str(ROOT / "splunk_app/tools/parity_dump.mjs"), "--campaigns",
                    str(Path(__file__).parent / "fixtures" / "campaigns" / "p13_campaigns.json"), str(tmp_path / "o.json")],
                   check=True, cwd=ROOT / "splunk_app")
    js = json.loads((tmp_path / "o.json").read_text())
    for case, j in zip(P13["cases"], js):
        report, out = _run(case)
        assert j["campaigns"] == out, case["name"]
        assert j["anomaly_campaigns"] == {a["session_id"]: a.get("campaign") for a in report["anomalies"]}
