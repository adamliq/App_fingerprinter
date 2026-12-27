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
from fortiprint.campaigns import (CAMPAIGN_SIMILAR_MAX, campaign_lines, cos, history_campaigns, history_days, link_entries,
                                  link_history, linked_by, popularity_snapshot, relink_history, routine_only, run_campaigns,
                                  run_key, similar_skipped_text, sparse_vec, utc_day)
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


# ------------------------------------------------------------------ campaign history (3.15): P14
P14 = json.loads((Path(__file__).parent / "fixtures" / "campaigns" / "p14_history.json").read_text())


def p14_entry(s: dict) -> dict:
    """An entry written short in p14_history.json (its "about" says how) as link_history takes it."""
    e = {"sid": s["sid"], "entity": s["ip"], "start": s["t"], "end": s["t"] + s.get("dur", 600), "day": utc_day(s["t"]),
         "types": s.get("types", ["OUTLIER"]), "cluster": s.get("cluster"), "level": s.get("level", "possible"),
         "score": s.get("score", 50), "patterns": s.get("patterns", []), "dsts": s.get("dsts", []), "top": [], "intel": [],
         "approved": False}
    if "vec" in s:
        e["vec"] = s["vec"]
    if "k" in s:  # a stored entry
        e.update(source_key=s["source_key"], run=s["run"], basis=s["basis"], k=s["k"], sim=s.get("sim", []))
    return e


def p14_run_entries(run: dict) -> list[dict]:
    if "gen" in run:
        g = run["gen"]
        return [p14_entry({"sid": f"{g['prefix']}{i:0{g['width']}d}", "ip": g["ip"],
                           "t": g["t0"] + (0 if i < g["same_first"] else i * g["step"])}) for i in range(g["n"])]
    return [p14_entry(s) for s in run["entries"]]


def p14_steps(case: dict):
    """Each step of a P14 case and the history after it (settings a step gives stay for the later steps); every call must
    leave its inputs unchanged."""
    h = None
    if "stored" in case:
        h = {"v": 1, "cfg_used": None, **case["stored"], "entries": [p14_entry(e) for e in case["stored"]["entries"]]}
    over = dict(case["config"])
    for step in case["steps"]:
        over.update(step.get("config", {}))
        cfg = Config(**over)
        before = copy.deepcopy(h)
        if step.get("relink"):
            out = relink_history(h, cfg, step["now"])
        else:
            run = step["run"]
            entries = p14_run_entries(run)
            meta = {"key": run_key(run["source_key"], run["from"], run["to"], run.get("filter")),
                    "source_key": run["source_key"], "from": run["from"], "to": run["to"], "at": 1, "basis": run["basis"],
                    "source_filter": run.get("filter"), "sources_analysed": len({e["entity"] for e in entries}),
                    "analysed": run.get("analysed", {})}
            given = copy.deepcopy(entries)
            out = link_history(h, entries, meta, cfg, step["now"])
            assert entries == given
        assert h == before  # pure
        h = out
        yield step, h


def p14_check(step: dict, h: dict, label: str):
    exp = step["expected"]
    why = f"{label}: {step['why']}"
    by_sid = {e["sid"]: e for e in h["entries"]}
    if "k" in exp:
        assert {e["sid"]: e["k"] for e in h["entries"]} == exp["k"], why
    for sid, v in exp.get("approved", {}).items():
        assert by_sid[sid]["approved"] is v, why
    for sid, v in exp.get("sim", {}).items():
        assert by_sid[sid]["sim"] == v, why
    for f in ("campaigns", "next", "seen"):
        if f in exp:
            assert h[f] == exp[f], f"{why} ({f})"
    if "runs" in exp:
        assert [r["key"] for r in h["runs"]] == exp["runs"], why
    if "days" in exp:
        assert history_days(h) == exp["days"], why
    if "count" in exp:
        assert len(h["entries"]) == exp["count"], why
    assert not set(exp.get("absent", [])) & set(by_sid) and set(exp.get("present", [])) <= set(by_sid), why
    # always: entries in (start, sid) order; the live campaigns are exactly the K ids the entries hold
    assert [e["sid"] for e in h["entries"]] == [e["sid"] for e in sorted(h["entries"], key=lambda e: (e["start"], e["sid"]))]
    held = {}
    for e in h["entries"]:
        if e["k"]:
            held.setdefault(e["k"], []).append(e["sid"])
    live = [c for c in h["campaigns"] if "merged_into" not in c]
    assert {c["id"]: c["sessions"] for c in live} == {k: len(v) for k, v in held.items()}, why
    assert {c["id"]: c["sids"] for c in history_campaigns(h)} == held, why
    assert all(c["merged_into"] in held for c in h["campaigns"] if "merged_into" in c), why


@pytest.mark.parametrize("case", P14["cases"], ids=lambda c: c["name"])
def test_p14_history(case):
    for i, (step, h) in enumerate(p14_steps(case)):
        p14_check(step, h, f"{case['name']} step {i + 1}")
        json.dumps(h, allow_nan=False)  # plain JSON


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_p14_through_parity_dump(tmp_path):
    """parity_dump.mjs --history runs every P14 step through linkHistory / relinkHistory: the same history, byte for byte
    after json.dumps(sort_keys=True), as link_history / relink_history (sim cosines, run rows and seen included)."""
    subprocess.run([NODE, str(ROOT / "splunk_app/tools/parity_dump.mjs"), "--history",
                    str(Path(__file__).parent / "fixtures" / "campaigns" / "p14_history.json"), str(tmp_path / "o.json")],
                   check=True, cwd=ROOT / "splunk_app")
    js = json.loads((tmp_path / "o.json").read_text())
    for case, j in zip(P14["cases"], js):
        py = [h for _, h in p14_steps(case)]
        assert len(py) == len(j)
        for i, (a, b) in enumerate(zip(py, j)):
            assert _as_js(a) == json.dumps(b, sort_keys=True), f"{case['name']} step {i + 1}"


def test_history_of_a_quiet_fleet_ages_with_its_analyses():
    """40 daily analyses without a flagged session (30 days kept): at most 31 run rows and 31 days held, the newest ones; a
    flagged session of the first day goes once 30 later days are analysed (review WP5-R2: the run rows, the days held and the
    timeline's columns used to grow to the 400-run cap while no newer flagged session came)."""
    cfg, d0, day = Config(), 1790812800, 86400
    first = [{"sid": f"q{i}", "entity": f"10.0.0.{i}", "start": d0 + 3600 * i, "end": d0 + 3600 * i + 600,
              "day": "2026-10-01", "types": ["OUTLIER"], "cluster": None, "level": "possible", "score": 50, "patterns": [],
              "dsts": ["185.220.101.47"], "top": [], "intel": [], "approved": False} for i in (1, 2)]
    for with_entries in (False, True):
        h = None
        for k in range(40):
            frm, to = d0 + k * day, d0 + (k + 1) * day
            es = first if with_entries and k == 0 else []
            meta = {"key": run_key("cli", frm, to), "source_key": "cli", "from": frm, "to": to, "at": 1, "basis": "b|2|x",
                    "source_filter": None, "sources_analysed": 2, "analysed": {}}
            h = link_history(h, es, meta, cfg, to + 3600)
            if with_entries and k == 30:  # newest d0 + 31 days, cutoff d0 + 1 day: the first day's sessions have aged out
                assert h["entries"] == [] and h["campaigns"] == [] and h["next"] == 2
            if with_entries and k == 29:
                assert [e["k"] for e in h["entries"]] == ["K0001", "K0001"]
        days = history_days(h)
        assert len(h["runs"]) == 31 and len(days) == 31, (with_entries, len(h["runs"]), len(days))
        assert (days[0], days[-1]) == ("2026-10-10", "2026-11-09")
        assert h["entries"] == [] and h["seen"] == {}


def _as_js(v) -> str:
    """json.dumps(sort_keys=True) of v as JavaScript writes its numbers: a whole float (a cosine of 1.0) as an integer."""
    def norm(x):
        if isinstance(x, float) and x.is_integer():
            return int(x)
        if isinstance(x, list):
            return [norm(y) for y in x]
        if isinstance(x, dict):
            return {k: norm(y) for k, y in x.items()}
        return x
    return json.dumps(norm(v), sort_keys=True)
