from pathlib import Path

import pytest

from fortiprint.analyst import analyse_all
from fortiprint.config import Config
from fortiprint.engine import build_baseline, detect, to_aggs, tune
from fortiprint.parser import parse_line, read_flows
from fortiprint.sessionize import sessionize
from fortiprint.synth import generate

LINE = ('date=2026-12-10 time=09:12:01 eventtime=1796893921000000000 tz="+0000" logid="0000000013" '
        'type="traffic" subtype="forward" srcip=10.10.1.5 srcport=51000 srcintf="port2" '
        'dstip=10.10.0.20 dstport=445 dstintf="port3" proto=6 action="deny" policyid=5 '
        'service="SMB" duration=0 sentbyte=60 rcvdbyte=0')


def test_parse_kv_line():
    f = parse_line(LINE)
    assert f.srcip == "10.10.1.5" and f.dstip == "10.10.0.20"
    assert f.service == "445/tcp" and f.blocked
    assert f.ts == pytest.approx(1796893921.0)


def test_parse_ignores_non_traffic():
    assert parse_line('date=2026-12-10 time=09:00:00 type="event" subtype="system" msg="x"') is None


def test_parse_skips_interim_and_start_logs():
    base = 'date=2026-12-10 time=09:00:00 type="traffic" srcip=10.0.0.1 dstip=10.0.0.2 dstport=443 proto=6'
    assert parse_line(f'logid="0000000020" {base} action="accept" sentdelta=10') is None  # 2-min statistics log
    assert parse_line(f'logid="0000000013" {base} action="start"') is None  # logtraffic-start
    assert parse_line(f'logid="0000000013" {base} action="close"') is not None


def test_date_time_fallback_and_csv(tmp_path):
    p = tmp_path / "x.csv"
    p.write_text("date,time,type,srcip,dstip,dstport,proto,action\n"
                 "2026-12-10,09:00:00,traffic,10.0.0.1,8.8.8.8,53,17,accept\n")
    (f,) = list(read_flows([p]))
    assert f.service == "53/udp" and f.ts == pytest.approx(1796893200.0)


def test_sessionize_idle_gap_and_window():
    cfg = Config(idle_gap=600, window=60, min_flows=1)
    base = parse_line(LINE)
    flows = []
    for t in [0, 10, 70, 2000, 2005]:
        f = parse_line(LINE)
        f.ts = base.ts + t
        flows.append(f)
    s1, s2 = sessionize(flows, cfg)
    assert len(s1.flows) == 2 and s1.truncated_flows == 1
    assert len(s2.flows) == 2


@pytest.fixture(scope="module")
def demo_data(tmp_path_factory):
    d = tmp_path_factory.mktemp("demo")
    base, live = generate(d, days=6)
    cfg = Config()
    state = build_baseline(to_aggs(sessionize(read_flows([base]), cfg), cfg), cfg)
    live_aggs = to_aggs(sessionize(read_flows([live]), cfg), cfg)
    return state, live_aggs, analyse_all(detect(live_aggs, state))


@pytest.fixture(scope="module")
def demo(demo_data):
    state, _, report = demo_data
    return state, report


def test_end_to_end_detects_planted_scenarios(demo):
    _, report = demo
    by_host = {a["entity"]: a for a in report["anomalies"]}
    # compromised workstation: outlier with recon + exfil signals
    kinds = {s["kind"] for s in by_host["10.10.1.23"]["signals"]}
    assert "OUTLIER" in by_host["10.10.1.23"]["types"]
    assert {"horizontal_sweep", "large_upload", "lateral_admin_fanout"} <= kinds
    assert by_host["10.10.1.23"]["analysis"]["verdict"] == "likely_malicious"
    # identical automation across 4 hosts: one cluster
    bots = {"10.10.1.40", "10.10.1.41", "10.10.1.42", "10.10.1.43"}
    assert bots <= set(by_host)
    assert all("CLUSTER" in by_host[h]["types"] for h in bots)
    assert set(by_host["10.10.1.40"]["cluster"]["hosts"]) == bots
    # no false positives on ordinary sessions
    assert set(by_host) <= bots | {"10.10.1.23", "10.10.1.15"}


def test_cluster_needs_no_near_exact_baseline_match(demo_data):
    """cluster_max_nn: a member's best baseline match must be below it."""
    from dataclasses import replace
    state, live, report = demo_data
    bots = [a for a in report["anomalies"] if "CLUSTER" in a["types"]]
    assert len(bots) == 4 and all(a["nn_score"] < state.cfg.cluster_max_nn for a in bots)
    cfg = state.cfg
    try:
        state.cfg = replace(cfg, cluster_max_nn=min(a["nn_score"] for a in bots) - 0.01)
        assert not [a for a in detect(live, state)["anomalies"] if "CLUSTER" in a["types"]]
    finally:
        state.cfg = cfg


def test_tune_suggests_sane_thresholds(demo):
    state, _ = demo
    t = tune(state)
    assert 0 < t["suggested_outlier_threshold"] < 1
    assert t["suggested_cluster_threshold"] is None  # not tuned: see engine.tune
    assert t["cross_host_nn"]
