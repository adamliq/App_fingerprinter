import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from fortiprint import cli
from fortiprint.analyst import analyse_all
from fortiprint.config import Config
from fortiprint.engine import State, detect, tune
from fortiprint.version import format_number
from fortiprint.parser import Flow, parse_line, read_flows
from fortiprint.sessionize import sessionize
from fortiprint.synth import flow_line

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
    cfg = Config(idle_gap=600, window=60, min_flows=1, session_cap=0)  # the idle rule alone
    base = parse_line(LINE)
    flows = []
    for t in [0, 10, 70, 2000, 2005]:
        f = parse_line(LINE)
        f.ts = base.ts + t
        flows.append(f)
    s1, s2 = sessionize(flows, cfg)
    assert len(s1.flows) == 2 and s1.truncated_flows == 1
    assert len(s2.flows) == 2


def _utc(s: str) -> float:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp()


def every(src: str, t0: str, t1: str, step: float, dsts=("10.10.0.20",), port: int = 445) -> list[Flow]:
    """One flow every `step` seconds from t0 to t1 (inclusive), cycling through `dsts`."""
    out, t, i = [], _utc(t0), 0
    while t <= _utc(t1):
        out.append(Flow(ts=t, srcip=src, dstip=dsts[i % len(dsts)], dstport=port, proto=6, action="accept",
                        sentbyte=500 + i % 7, rcvdbyte=900 + 3 * (i % 5)))
        t += step
        i += 1
    return out


# The session-cap fixtures (IDLE 1800, W 900, MIN 5): always-on and workstation activity
# around grid points, with the sessions the grid rule gives: (session id, flows, truncated).
CAP_FIXTURES = {
    "C1": lambda: every("10.0.5.11", "2026-12-09T22:00:00", "2026-12-11T02:00:00", 60),
    "C2": lambda: every("10.10.1.50", "2026-12-10T08:50:00", "2026-12-10T09:40:00", 40)
    + every("10.10.1.50", "2026-12-10T13:10:00", "2026-12-10T13:30:00", 40),
    "C2b": lambda: every("10.10.1.51", "2026-12-10T11:50:00", "2026-12-10T12:20:00", 30),
    "C2c": lambda: every("10.10.1.52", "2026-12-10T11:40:00", "2026-12-10T12:20:00", 30),
    "C3": lambda: every("10.10.1.60", "2026-12-09T23:40:00", "2026-12-10T00:30:00", 30),
    "C3b": lambda: every("10.10.1.61", "2026-12-09T23:50:00", "2026-12-10T00:30:00", 30),
}
CAP_EXPECTED = [
    ("C1", 86400, [("10.0.5.11@20261209T220000Z", 16, 104), ("10.0.5.11@20261210T000000Z", 16, 1424),
                   ("10.0.5.11@20261211T000000Z", 16, 105)]),
    ("C1", 21600, [("10.0.5.11@20261209T220000Z", 16, 104)]
     + [(f"10.0.5.11@20261210T{h}0000Z", 16, 344) for h in ("00", "06", "12", "18")]
     + [("10.0.5.11@20261211T000000Z", 16, 105)]),
    ("C1", 0, [("10.0.5.11@20261209T220000Z", 16, 1665)]),  # cap off: one session, today's blind spot
    ("C2", 86400, [("10.10.1.50@20261210T085000Z", 23, 53), ("10.10.1.50@20261210T131000Z", 23, 8)]),
    ("C2", 21600, [("10.10.1.50@20261210T085000Z", 23, 53), ("10.10.1.50@20261210T131000Z", 23, 8)]),
    # the grid point is 10 minutes into the activity, under the window: no split
    ("C2b", 21600, [("10.10.1.51@20261210T115000Z", 31, 30)]),
    ("C2c", 21600, [("10.10.1.52@20261210T114000Z", 31, 9), ("10.10.1.52@20261210T120000Z", 31, 10)]),
    ("C3", 86400, [("10.10.1.60@20261209T234000Z", 31, 9), ("10.10.1.60@20261210T000000Z", 31, 30)]),
    ("C3b", 86400, [("10.10.1.61@20261209T235000Z", 31, 50)]),
]


@pytest.mark.parametrize("name,cap,expected", CAP_EXPECTED, ids=[f"{n}-cap{c}" for n, c, _ in CAP_EXPECTED])
def test_session_cap_fixtures(name, cap, expected):
    cfg = Config(idle_gap=1800, window=900, min_flows=5, session_cap=cap)
    got = [(s.session_id, len(s.flows), s.truncated_flows) for s in sessionize(CAP_FIXTURES[name](), cfg)]
    assert got == expected


def test_config_validate(tmp_path, capsys):
    assert Config().validate() == []
    assert Config(session_cap=21600).validate() == []
    assert Config(session_cap=1000).validate() == [
        "session_cap must be 0 or a whole divisor of 86400 seconds, at least 900 and at least the window (got 1000)"]
    assert len(Config(session_cap=3600, window=7200).validate()) == 1  # shorter than the window
    assert Config(session_cap=0, window=100000).validate() == []
    assert any(m.startswith("min_flows must be a whole number") for m in Config(min_flows=0.5).validate())
    # the annotation lists (Settings rules, same texts as validateKeys in config.js)
    ok_src = {"cidr": "10.30.5.10/32", "purpose": "vulnerability scanner", "owner": "SecOps", "expires": "2027-06-30"}
    assert Config(approved_sources=[ok_src, {**ok_src, "cidr": " fd00::/8 ", "expires": ""}, {**ok_src, "cidr": "10.1.2.3"}],
                  asset_roles=[{"cidr": "10.30.0.0/16", "role": "server"}]).validate() == []
    assert Config(approved_sources="10.0.0.0/8").validate() == ["approved_sources must be a list"]
    for bad, why in [(5, "not an object"), ({**ok_src, "cidr": "10.0.0.0/33"}, "not a CIDR: 10.0.0.0/33"),
                     ({**ok_src, "cidr": "fe80::1%eth0"}, "not a CIDR: fe80::1%eth0"),
                     ({**ok_src, "owner": " "}, "purpose and owner are required"),
                     ({"cidr": "10.0.0.1", "owner": "x"}, "purpose and owner are required"),
                     ({**ok_src, "purpose": "p" * 101}, "purpose and owner can be at most 100 characters"),
                     ({**ok_src, "expires": "2027-02-30"}, "expiry must be YYYY-MM-DD"),
                     ({**ok_src, "expires": "30.06.2027"}, "expiry must be YYYY-MM-DD"),
                     ({**ok_src, "expires": None}, "expiry must be YYYY-MM-DD"),
                     # only a string CIDR is quoted; lengths count characters (code points); only ASCII whitespace is
                     # ignored (the same in config.js: tests/test_js_parity.py test_list_rules_identical)
                     ({**ok_src, "cidr": None}, "a CIDR string is required"), ({"purpose": "p", "owner": "o"}, "a CIDR string is required"),
                     ({**ok_src, "cidr": ["10.0.0.0/8"]}, "a CIDR string is required"),
                     ({**ok_src, "cidr": "\ufeff10.0.0.0/8"}, "not a CIDR: \ufeff10.0.0.0/8"),
                     ({**ok_src, "purpose": "\U0001F512" * 101}, "purpose and owner can be at most 100 characters"),
                     ({**ok_src, "owner": " \t\n\r\f\v"}, "purpose and owner are required")]:
        assert Config(approved_sources=[ok_src, bad]).validate() == [f"approved_sources entry 2: {why}"], bad
    assert Config(approved_sources=[{**ok_src, "purpose": "\U0001F512" * 100, "cidr": "\t10.0.0.0/8\n"}],
                  asset_roles=[{"cidr": "10.0.0.0/8", "role": "\U0001F5A5" * 60}]).validate() == []
    assert Config(approved_sources=[1, ok_src, 2, 3]).validate() == \
        ["approved_sources entry 1: not an object (and 2 more invalid entries)"]
    assert Config(asset_roles=[{"cidr": "10.0.0.0/8", "role": ""}, {"cidr": "x", "role": "y"}]).validate() == \
        ["asset_roles entry 1: a role is required (and 1 more invalid entry)"]
    assert Config(asset_roles=[{"cidr": "10.0.0.0/8", "role": "r" * 61}]).validate() == \
        ["asset_roles entry 1: a role can be at most 60 characters"]
    assert Config(approved_sources=[ok_src] * 501).validate() == ["approved_sources can hold at most 500 entries (got 501)"]
    assert Config(asset_roles=[{"cidr": "10.0.0.0/8", "role": "r"}] * 2000).validate() == []
    assert Config(asset_roles=[{"cidr": "10.0.0.0/8", "role": "r"}] * 2001).validate() == \
        ["asset_roles can hold at most 2000 entries (got 2001)"]
    # the CLI refuses an invalid value before reading anything
    with pytest.raises(SystemExit) as e:
        cli.main(["export", str(tmp_path / "none.log"), "--out", str(tmp_path / "x.json"), "--session-cap", "1000"])
    assert e.value.code == 1
    assert "error: session_cap must be 0 or a whole divisor of 86400 seconds" in capsys.readouterr().err


def test_export_records_format_and_session_settings(tmp_path):
    log = tmp_path / "c2c.log"
    log.write_text("\n".join(flow_line(f) for f in CAP_FIXTURES["C2c"]()) + "\n")
    out = tmp_path / "c2c.json"
    cli.main(["export", str(log), "--out", str(out), "--session-cap", "21600"])
    data = json.loads(out.read_text())
    assert data["format_version"] == 2
    assert data["session_params"] == {"idle_gap": 1800.0, "window": 900.0, "min_flows": 5, "session_cap": 21600.0,
                                      "sources": "internal", "internal_nets": Config().internal_nets}
    assert [(s["session_id"], s["flows"], s["truncated"], s["v"]) for s in data["sessions"]] == \
           [("10.10.1.52@20261210T114000Z", 31, 9, 2), ("10.10.1.52@20261210T120000Z", 31, 10, 2)]


@pytest.fixture(scope="module")
def demo_data(demo6):
    state, live_aggs = demo6.state, demo6.live_aggs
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
    assert by_host["10.10.1.23"]["analysis"]["attack_assessment"]["level"] == "likely"
    assert by_host["10.10.1.23"]["analysis"]["attack_assessment"]["score"] == 10
    # identical automation across 4 hosts: one cluster
    bots = {"10.10.1.40", "10.10.1.41", "10.10.1.42", "10.10.1.43"}
    assert bots <= set(by_host)
    assert all("CLUSTER" in by_host[h]["types"] for h in bots)
    assert set(by_host["10.10.1.40"]["cluster"]["hosts"]) == bots
    for h in bots:
        an = by_host[h]["analysis"]
        assert (an["attack_assessment"]["level"], an["attack_assessment"]["score"], an["execution"]["class"]) == \
               ("suspected", 6, "likely_scripted")
    # a new admin service on an otherwise ordinary workstation
    an = by_host["10.10.1.15"]["analysis"]["attack_assessment"]
    assert (an["level"], an["score"]) == ("possible", 3)
    # no false positives on ordinary sessions
    assert set(by_host) <= bots | {"10.10.1.23", "10.10.1.15"}
    # highest level first, then score
    assert [a["entity"] for a in report["anomalies"]][0] == "10.10.1.23"
    assert report["anomalies"][-1]["entity"] == "10.10.1.15"


def test_cli_output(demo6, tmp_path, capsys):
    """fortiprint detect prints each anomaly's five triage parts (spec §5.10)."""
    d = tmp_path / "state"
    demo6.state.save(d)
    capsys.readouterr()
    assert cli.main(["detect", str(demo6.live_log), "--state", str(d)]) == 2
    out = capsys.readouterr().out.splitlines()
    i = next(k for k, line in enumerate(out) if line.startswith("[OUTLIER] 10.10.1.23@"))
    block = [line.strip() for line in out[i:i + 9]]
    assert block[1].startswith("attack: likely (firewall-only): suspected horizontal scanning")
    assert block[1].endswith("(score 10/10) | execution: Likely scripted automation | evidence: good (within FortiPrint's checks)")
    assert block[2] == "impact: Not established by firewall logs. | AI involvement: Unknown; no corroborating evidence."
    assert [line[:2] for line in block[3:7]] == ["- "] * 4
    # the summary without its fixed tail (on the line above), cut at 300 characters
    body = block[7]
    assert body.startswith("> Likely automated network activity from 10.10.1.23 targeting 104 IPs and 6 services.")
    assert len(body) == 2 + 300 + 1 and body.endswith("…")
    assert "Impact is unconfirmed" not in "\n".join(out)
    j = next(k for k, line in enumerate(out) if line.startswith("[OUTLIER+CLUSTER] 10.10.1.40@"))
    assert out[j + 1].strip() == ("attack: suspected: possible command-and-control and possible new management-service access "
                                  "(score 6/10) | execution: Likely scripted automation | evidence: good (within FortiPrint's checks)")
    # .15's summary is short enough to print whole, without the impact and AI sentences
    j = next(k for k, line in enumerate(out) if line.startswith("[OUTLIER] 10.10.1.15@"))
    assert out[j + 1].strip() == ("attack: possible new management-service access (score 3/10) | execution: Mixed / unknown "
                                  "| evidence: good (within FortiPrint's checks)")
    k = next(k for k in range(j + 1, len(out)) if out[k].startswith("    > "))
    assert out[k] == ("    > Network activity from 10.10.1.15 of undetermined execution type, targeting 17 IPs and 6 services. "
                      "Attack assessment: possible new management-service access. Evidence: New admin service permitted for "
                      "this source IP: 3389/tcp (RDP port).")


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


def test_state_format(demo_data, tmp_path, capsys):
    """States and session files from another fingerprint format are refused or flagged on load."""
    state, live, _ = demo_data
    d = tmp_path / "state"
    state.save(d)
    conf = json.loads((d / "config.json").read_text())
    assert conf["format_version"] == 2

    def detect_cli(*args):
        capsys.readouterr()
        try:
            code = cli.main(["detect", *args, "--state", str(d)])
        except SystemExit as e:
            code = e.code
        return code, capsys.readouterr().err

    # a state from 0.3.0 (no format_version) and one from a newer version
    (d / "config.json").write_text(json.dumps({k: v for k, v in conf.items() if k != "format_version"}))
    code, err = detect_cli(str(tmp_path / "unused.log"))
    assert code == 1
    assert err == (f"error: {d} holds a baseline in fingerprint format 1 from an older fortiprint. This version cuts sessions "
                   "at the session cap and uses new signals, so old and new fingerprints cannot be compared. "
                   f"Rebuild it: fortiprint baseline LOGS --state {d}\n")
    (d / "config.json").write_text(json.dumps({**conf, "format_version": 3}))
    code, err = detect_cli(str(tmp_path / "unused.log"))
    assert (code, err) == (1, f"error: {d} was built by a newer fortiprint (fingerprint format 3); upgrade fortiprint to use it.\n")
    # a float marker is read as its integer, as the browser reads it (JSON.parse gives 2 for 2.0)
    (d / "config.json").write_text(json.dumps({**conf, "format_version": 3.0}))
    assert detect_cli(str(tmp_path / "unused.log")) == (1, err)
    (d / "config.json").write_text(json.dumps({**conf, "format_version": 2.0}))
    assert len(State.load(d).store) == len(state.store)
    assert [format_number(v) for v in (2, 2.0, 2.5, "2", True, None, float("inf"), float("nan"))] == [2, 2, 1, 1, 1, 1, 1, 1]
    (d / "config.json").write_text(json.dumps(conf))

    # sessions written by 0.3.0: loaded, with a warning that is also a minor run warning
    old = tmp_path / "old.json"
    old.write_text(json.dumps({"sessions": [{**a.to_dict(), "v": 1} for a in live]}))
    report = tmp_path / "report.json"
    code, err = detect_cli(str(old), "--report", str(report))
    text = (f"{old}: sessions written by an older version, without the session cap: an always-on source IP is one long "
            "session there. Load the raw logs, or export them again with this version, if you can.")
    assert code == 2 and f"warning: {text}\n" in err
    r = json.loads(report.read_text())
    assert r["format_version"] == 2 and r["sessions"] == len(live)
    assert r["run_warnings"] == [{"severity": "minor", "text": text}]

    # sessions cut with other settings: loaded, with the settings that differ
    other = tmp_path / "other.json"
    params = {"idle_gap": 1800, "window": 600, "min_flows": 5, "session_cap": 86400, "sources": "internal",
              "internal_nets": state.cfg.internal_nets}
    other.write_text(json.dumps({"format_version": 2, "session_params": params, "sessions": [a.to_dict() for a in live]}))
    code, err = detect_cli(str(other), "--report", str(report))
    assert code == 2
    assert f"warning: {other}: sessions were cut with window=600; the current settings are window=900.\n" in err
    assert "older version" not in err

    # sessions from a newer version are refused
    new = tmp_path / "new.json"
    new.write_text(json.dumps({"sessions": [{**a.to_dict(), "v": 3} for a in live]}))
    code, err = detect_cli(str(new))
    assert (code, err) == (1, f"error: {new}: sessions written by a newer fortiprint (format 3); upgrade fortiprint to read them.\n")


def test_truncated_open_round_trip():
    """A session whose flows after the window a time-sliced Splunk load counted only to a slice's end (truncated_open)
    keeps the flag through a sessions file; it adds flows_after_window_partial to the features, never to the tokens."""
    from dataclasses import replace

    from fortiprint.aggregate import SessionAgg
    from fortiprint.baseline import ProfileStore
    from fortiprint.fingerprint import fingerprint_agg
    from signal_fixtures import fixture_agg

    agg = fixture_agg("F11")
    assert agg.truncated_open is False and "truncated_open" not in agg.to_dict()
    d = replace(agg, truncated_open=True).to_dict()
    assert d["truncated_open"] is True
    back = SessionAgg.from_dict(json.loads(json.dumps(d)))
    assert back.truncated_open is True and back.to_dict() == d
    # only a true flag counts (as in the JS engine); a file without it reads as before
    assert SessionAgg.from_dict({**d, "truncated_open": "yes"}).truncated_open is False
    assert SessionAgg.from_dict({k: v for k, v in d.items() if k != "truncated_open"}) == agg
    cfg, profiles = Config(), ProfileStore()
    fp, plain = fingerprint_agg(back, profiles, cfg), fingerprint_agg(agg, profiles, cfg)
    assert fp.features["flows_after_window_partial"] is True
    assert "flows_after_window_partial" not in plain.features
    assert {k: v for k, v in fp.features.items() if k != "flows_after_window_partial"} == plain.features
    assert (fp.tokens, fp.text, fp.signals) == (plain.tokens, plain.text, plain.signals)


def test_version_matches_pyproject():
    import re

    import fortiprint
    from fortiprint.version import FORMAT_VERSION
    assert fortiprint.__version__ == "0.4.0"
    assert fortiprint.FORMAT_VERSION == FORMAT_VERSION == 2
    text = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    try:
        import tomllib  # Python 3.11+
    except ModuleNotFoundError:  # Python 3.10: the [project] table's version line
        project = text.split("[project]", 1)[1].split("\n[", 1)[0]
        version = re.search(r'^version\s*=\s*"([^"]+)"', project, re.M).group(1)
    else:
        version = tomllib.loads(text)["project"]["version"]
    assert version == fortiprint.__version__
