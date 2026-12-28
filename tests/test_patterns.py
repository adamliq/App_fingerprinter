"""Pattern matches for every session (listed, never flagged), the pattern summary, approved-on-day, upload_dsts and the
detection catalogue. The vectors P8 and P11 (fixtures/intel) hold hand-written expected outputs; splunk_app/test/
engine.test.mjs checks the JS engine against the same files."""
import json
import tomllib
from pathlib import Path

import pytest

from fortiprint import analyst, cli
from fortiprint.aggregate import SessionAgg
from fortiprint.analyst import (PATTERNS, annotate_anomaly, approved_on_day, pattern_matches, pattern_summary)
from fortiprint.baseline import ProfileStore
from fortiprint.catalogue import catalogue, markdown, pattern_gaps, routine_patterns, rows_for_pattern
from fortiprint.config import Config
from fortiprint.fingerprint import fingerprint_agg
from fortiprint.version import __version__
from test_projection import NODE, case_run

ROOT = Path(__file__).resolve().parents[1]
VECTORS = Path(__file__).parent / "fixtures" / "intel"
P8 = json.loads((VECTORS / "p8_upload_dsts.json").read_text())
P11 = json.loads((VECTORS / "p11_patterns.json").read_text())


# ------------------------------------------------------------------ P8 upload_dsts
@pytest.mark.parametrize("case", P8["cases"], ids=lambda c: c["name"])
def test_p8_upload_dsts(case):
    cfg = Config(**case["config"])
    fp = fingerprint_agg(SessionAgg.from_dict(case["agg"]), ProfileStore(), cfg)
    if case["expected"] is None:
        assert "upload_dsts" not in fp.features, case["why"]
        assert not any(s.kind == "large_upload" for s in fp.signals)
    else:
        assert fp.features["upload_dsts"] == case["expected"], case["why"]
        # the same destinations the large_upload signal names, in the same order
        up = next(s for s in fp.signals if s.kind == "large_upload")
        assert [d.split(" to ", 1)[1].removesuffix(" (nothing received)") for d in up.details] == case["expected"]


def test_upload_dsts_is_last_and_not_a_token(demo6):
    """A features key only when non-empty; never a token, so vectors do not change."""
    case = next(c for c in P8["cases"] if c["name"] == "two_destinations_text_order")
    fp = fingerprint_agg(SessionAgg.from_dict(case["agg"]), ProfileStore(), Config())
    assert list(fp.features)[-1] == "upload_dsts"
    assert not any("upload" in t and "203.0.113" in t for t in fp.tokens)
    assert all("upload_dsts" not in fingerprint_agg(a, demo6.state.profiles, Config()).features
               for a in demo6.live_aggs if a.entity != "10.10.1.23")


# ------------------------------------------------------------------ P11 pattern matches
@pytest.mark.parametrize("case", P11["matches"], ids=lambda c: c["name"])
def test_p11_pattern_matches(case):
    assert pattern_matches(case["signals"], case["features"]) == case["expected"], case["why"]


@pytest.mark.parametrize("case", P11["approved"], ids=lambda c: c["name"])
def test_p11_approved_on_day(case):
    cfg = Config(approved_sources=case["approved_sources"])
    assert approved_on_day(cfg, case["entity"], case["start"]) is case["expected"], case["why"]
    # the annotation's rule, factored out: approved and not expired exactly when approved_on_day says so
    ann = annotate_anomaly({"entity": case["entity"], "start": case["start"]}, cfg)
    ap = ann["approved_source"]
    assert bool(ap and not ap["expired"]) is case["expected"]


def test_p11_pattern_summary():
    s = P11["summary"]
    cfg = Config(**s["config"])
    assert pattern_summary(json.loads(json.dumps(s["report"])), cfg) == s["expected"], s["why"]
    # with each unflagged session's approved flag recorded (as detect records it), the same summary
    report = json.loads(json.dumps(s["report"]))
    for m in report["pattern_matches"]:
        m["approved"] = approved_on_day(cfg, m["entity"], m["start"])
    assert pattern_summary(report, Config()) == s["expected"]
    # routine-only sources: never flagged, and every pattern of theirs is routine
    flagged = {a["entity"] for a in report["anomalies"]}
    keys: dict[str, set] = {}
    for m in report["pattern_matches"]:
        keys.setdefault(m["entity"], set()).update(m["patterns"])
    routine = set(routine_patterns())
    assert sorted(e for e, ks in keys.items() if e not in flagged and ks <= routine) == \
        s["routine_only_sources"]["expected"]


def test_pattern_matches_wraps_triage_unchanged(demo6):
    """On every analysed session of the demo, pattern_matches gives triage's patterns (keys, evidence)."""
    for a in demo6.live_aggs:
        fp = fingerprint_agg(a, demo6.state.profiles, demo6.state.cfg)
        sigs = [{"kind": s.kind, "text": s.text, "details": s.details} for s in fp.signals]
        got = pattern_matches(sigs, fp.features)
        pts = analyst._patterns(sigs, fp.features)
        assert [m["key"] for m in got] == [k for k in PATTERNS if k in pts]
        assert all(m["evidence"] == pts[m["key"]][1] and m["qualifier"] == PATTERNS[m["key"]][2] for m in got)


# ------------------------------------------------------------------ detect and analyse_all
def _check_report(report: dict, cfg: Config):
    flagged = {a["session_id"] for a in report["anomalies"]}
    for a in report["anomalies"]:
        # on every flagged session the matches are the triage pattern set
        keys = {m["key"] for m in pattern_matches(a["signals"], a["features"])}
        assert keys == {p["key"] for p in a["analysis"]["attack_assessment"]["patterns"]}, a["session_id"]
    for m in report["pattern_matches"]:
        assert m["session_id"] not in flagged and m["patterns"]
        assert m["patterns"] == [k for k in PATTERNS if k in m["patterns"]]
        assert set(m) == {"session_id", "entity", "start", "end", "nn_score", "patterns", "approved"}
    assert report["patterns"] == pattern_summary(report, cfg)
    assert report["app_version"] == __version__


@pytest.mark.skipif(NODE is None, reason="node not installed")
@pytest.mark.parametrize("name", ["demo", "gen300"])
def test_detect_report_carries_pattern_matches(name):
    r = case_run(name)
    report = r["report"]
    _check_report(report, Config())
    s = report["patterns"]
    assert s["with_pattern"] == len(report["anomalies"]) - s["anomalies_without_pattern"] + s["not_flagged_sessions"]
    assert s["not_flagged_sessions"] == len(report["pattern_matches"])
    if name == "demo":
        # every demo anomaly carries a pattern; no unflagged session has one
        assert (s["anomalies_without_pattern"], s["not_flagged_sessions"]) == (0, 0)
        # the Patterns section alone: the demo's campaign section (2.12) follows it
        assert r["stdout"].split("\n\n--- Patterns", 1)[1].split("\n\nFull report:")[0].split("\n\n--- Campaigns")[0] == (
            " (a session counts under each of its patterns) ---\n"
            "  horizontal scanning (T1046, at most suspected): 1 flagged; 1 source IP\n"
            "  lateral movement (T1021, at most possible): 1 flagged; 1 source IP\n"
            "  new management-service access (routine; no ATT&CK technique, at most possible): 6 flagged; 6 source IPs\n"
            "  command-and-control (T1071, at most possible): 4 flagged; 4 source IPs\n"
            "  exfiltration (T1048/T1041, at most possible): 1 flagged; 1 source IP")
    else:
        # the gen300 day has unflagged sessions with a pattern: all of them the routine one
        assert s["not_flagged_sessions"] > 0
        assert {k for m in report["pattern_matches"] for k in m["patterns"]} == {"management_service_access"}
        assert "sessions match a pattern but were not flagged (only OUTLIER and CLUSTER flag a session)." in r["stdout"]


def test_detect_empty_and_learning():
    """No session: no matches. An unflagged session with a pattern is listed and learned as clean, as in 0.4.1: a
    match is not a verdict, and keeping it out of the baseline would change later detection."""
    from cap_cases import DAY0, agg_at
    from fortiprint.engine import build_baseline, detect
    cfg = Config(outlier_threshold=-1.0)  # nothing is OUTLIER
    base = [agg_at("10.30.0.1", DAY0 + d * 86400 + 9 * 3600, [("10.40.0.1", "443/tcp"), ("10.40.0.2", "80/tcp")])
            for d in range(4)]
    state = build_baseline(base, cfg)
    assert detect([], state) == {"format_version": 2, "app_version": __version__, "sessions": 0, "anomalies": [],
                                 "pattern_matches": []}
    live = agg_at("10.30.0.1", DAY0 + 5 * 86400 + 9 * 3600, [("10.40.0.1", "443/tcp"), ("10.40.0.9", "1433/tcp")])
    rep = detect([live], state, learn=True)
    assert rep["anomalies"] == []
    assert rep["pattern_matches"] == [{"session_id": live.session_id, "entity": "10.30.0.1", "start": live.start,
                                       "end": live.end, "nn_score": rep["pattern_matches"][0]["nn_score"],
                                       "patterns": ["management_service_access"], "approved": False}]
    assert live.session_id in {m["session_id"] for m in state.store.meta}


def approved_case() -> tuple[dict, list, list, dict]:
    """(config, baseline aggs, live aggs, {source IP: expected approved}). Four source IPs, each with four days of web
    traffic at 09:00 UTC from 2026-12-01, then on 2026-12-06 its first permitted MSSQL connection (new
    management-service access), which is not flagged (outlier_threshold -1; the four alike sessions are no CLUSTER with
    cluster_min_hosts 5). On the approved list: 10.30.0.1 without an expiry (approved), 10.30.0.2 expired on 2026-12-05
    (the day before: not approved), 10.30.0.3 expiring on 2026-12-06 (that day: approved); 10.30.0.4 is not on it.
    test_js_parity.py runs the same case through the worker."""
    from cap_cases import DAY0, agg_at
    cfg = {"outlier_threshold": -1.0, "cluster_min_hosts": 5, "approved_sources": [
        {"cidr": "10.30.0.1/32", "purpose": "backup", "owner": "IT", "expires": ""},
        {"cidr": "10.30.0.2/32", "purpose": "pilot", "owner": "IT", "expires": "2026-12-05"},
        {"cidr": "10.30.0.3/32", "purpose": "scanner", "owner": "SecOps", "expires": "2026-12-06"}]}
    hosts = [f"10.30.0.{i + 1}" for i in range(4)]
    base = sorted((agg_at(h, DAY0 + d * 86400 + 9 * 3600 + i, [(f"10.40.{i}.1", "443/tcp"), (f"10.40.{i}.2", "80/tcp")])
                   for i, h in enumerate(hosts) for d in range(4)), key=lambda a: (a.start, a.entity))
    live = [agg_at(h, DAY0 + 5 * 86400 + 9 * 3600 + i, [(f"10.40.{i}.1", "443/tcp"), (f"10.40.{i}.9", "1433/tcp")])
            for i, h in enumerate(hosts)]
    return cfg, base, live, {"10.30.0.1": True, "10.30.0.2": False, "10.30.0.3": True, "10.30.0.4": False}


def test_detect_records_approved_on_the_session_day():
    """detect records, per unflagged session with a pattern, whether a non-expired approved-source entry covered its
    source IP on the session's UTC day; the summary and the CLI's Patterns lines count the recorded flags."""
    from fortiprint.engine import build_baseline, detect
    raw, base, live, want = approved_case()
    cfg = Config(**raw)
    rep = analyst.analyse_all(detect(live, build_baseline(base, cfg)), cfg=cfg)
    assert rep["anomalies"] == [] and rep["sessions"] == 4
    assert {m["entity"]: m["approved"] for m in rep["pattern_matches"]} == want
    assert all(m["patterns"] == ["management_service_access"] for m in rep["pattern_matches"])
    _check_report(rep, cfg)
    row = next(r for r in rep["patterns"]["rows"] if r["key"] == "management_service_access")
    assert (row["not_flagged"], row["not_flagged_approved"], row["sources"]) == (4, 2, 4)
    # the summary reads the recorded flags: the same without the approved list at hand
    assert pattern_summary(rep, Config()) == rep["patterns"]
    assert ("  new management-service access (routine; no ATT&CK technique, at most possible): 0 flagged, 4 not flagged "
            "(2 approved); 4 source IPs") in cli._patterns_lines(rep["patterns"])


# ------------------------------------------------------------------ CLI
def _run(capsys, *argv):
    capsys.readouterr()
    try:
        code = cli.main([str(x) for x in argv])
    except SystemExit as e:
        code = e.code
    out, err = capsys.readouterr()
    return code, out, err


def test_patterns_lines_counts_and_wording():
    s = P11["summary"]
    lines = cli._patterns_lines(pattern_summary(json.loads(json.dumps(s["report"])), Config(**s["config"])))
    assert lines == [
        "--- Patterns (a session counts under each of its patterns) ---",
        "  horizontal scanning (T1046, at most suspected): 2 flagged, 2 not flagged; 3 source IPs",
        "  new management-service access (routine; no ATT&CK technique, at most possible): 1 flagged, 4 not flagged "
        "(2 approved); 4 source IPs",
        "  command-and-control (T1071, at most possible): 0 flagged, 1 not flagged; 1 source IP",
        "  exfiltration (T1048/T1041, at most possible): 1 flagged; 1 source IP",
        "6 sessions match a pattern but were not flagged (only OUTLIER and CLUSTER flag a session)."]
    assert cli._patterns_lines({"rows": [], "not_flagged_sessions": 0}) == []


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_cli_patterns_command(tmp_path, capsys):
    rep = tmp_path / "r.json"
    rep.write_text(json.dumps(case_run("gen300")["report"]))
    code, out, _ = _run(capsys, "patterns", rep)
    assert code == 0 and out.startswith("--- Patterns (a session counts under each of its patterns) ---\n")
    code, out, _ = _run(capsys, "patterns", rep, "--json")
    assert (code, json.loads(out)) == (0, case_run("gen300")["report"]["patterns"])
    code, out, _ = _run(capsys, "patterns", rep, "--pattern", "management_service_access", "--json")
    got = json.loads(out)
    assert code == 0 and got["key"] == "management_service_access"
    assert got["not_flagged"] == case_run("gen300")["report"]["pattern_matches"]
    code, out, _ = _run(capsys, "patterns", rep, "--pattern", "management_service_access")
    assert code == 0 and "[not flagged] " in out and "not flagged: listed, not assessed" in out
    assert _run(capsys, "patterns", rep, "--pattern", "listed")[:2] == (1, "")
    old = tmp_path / "old.json"
    old.write_text(json.dumps({k: v for k, v in case_run("demo")["report"].items() if k != "pattern_matches"}))
    code, _, err = _run(capsys, "patterns", old)
    assert code == 1 and "written before 0.5.0" in err


def test_cli_catalogue(capsys):
    code, out, _ = _run(capsys, "catalogue")
    assert code == 0 and out.splitlines()[0].startswith("DET-001   covered      Session unlike the baseline (OUTLIER)")
    code, out, _ = _run(capsys, "catalogue", "--markdown")
    assert code == 0 and out == markdown() and out.isascii()
    assert out.count("\n| ") == len(catalogue()["rows"]) + 1


# ------------------------------------------------------------------ the catalogue
def test_catalogue_files_are_byte_identical():
    """One catalogue: the browser app's copy is a byte copy of the package's."""
    assert (ROOT / "splunk_app/src/engine/generated/catalogue.json").read_bytes() == \
        (ROOT / "fortiprint/catalogue.json").read_bytes()


def test_catalogue_contents():
    cat = catalogue()
    ids = [r["id"] for r in cat["rows"]]
    assert len(ids) == len(set(ids)) == 33
    prefixes = {"DET": "detection", "NOV": "signal", "PACE": "signal", "STR": "signal", "INT": "intel", "GAP": "gap"}
    for r in cat["rows"]:
        assert prefixes[r["id"].split("-")[0]] == r["kind"]
        assert r["coverage"] in ("covered", "partly", "not covered", "not checked")
        assert set(r["patterns"]) <= set(PATTERNS) | {"listed_contact"}
        assert all(hasattr(Config(), k) for k in r["config"]), r["id"]
        assert (r["coverage"] in ("covered",)) or r["note"], f"{r['id']}: partly / not covered needs its reason"
    # every signal kind of the fingerprint has its row
    assert sorted(cat["signal_ids"]) == sorted(analyst.PATTERN_SIGNAL_KINDS | {
        "new_host", "novel_internal_peer", "novel_internal_subnet", "rare_external_peer", "machine_speed_fanout",
        "persistent_retry", "high_deny_ratio"})
    assert all(cat["signal_ids"][r["signal"]] == r["id"] for r in cat["rows"] if r["signal"])
    assert set(cat["pattern_gaps"]) == set(PATTERNS) | {"listed_contact"}
    assert all(r["kind"] == "gap" for k in cat["pattern_gaps"] for r in pattern_gaps(k))
    assert list(routine_patterns()) == ["management_service_access"]
    assert rows_for_pattern("command_and_control") == ["NOV-005", "PACE-002"]
    assert rows_for_pattern("management_service_access") == ["NOV-002"]
    # the Splunk lookup source is planned for 0.5.2 (WP10): its row is not covered and feeds no pattern (change both when it ships)
    r = {x["id"]: x for x in cat["rows"]}["INT-003"]
    assert r["coverage"] == "not covered" and r["patterns"] == [] and r["rule"] is None and "0.5.2" in r["note"]
    assert rows_for_pattern("listed_contact") == ["INT-001", "INT-002"]
    assert (ROOT / "fortiprint/catalogue.json").read_text().isascii()


def test_catalogue_is_package_data():
    """pyproject ships catalogue.json with the package (pip install . was checked in a scratch venv)."""
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert "catalogue.json" in meta["tool"]["setuptools"]["package-data"]["fortiprint"]
