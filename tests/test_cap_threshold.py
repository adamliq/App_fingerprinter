"""Cap-boundary sessions (those that start less than idle_gap after a multiple of the session cap) and their own
OUTLIER threshold, cap_outlier_threshold: detect, tune and the CLI (DESIGN.md, section 4 "Detection",
"Cap-boundary sessions")."""
import json

import numpy as np
import pytest

from fortiprint import cli
from fortiprint.config import Config
from fortiprint.engine import CAP_TUNE_MIN, build_baseline, cap_boundary, cap_tune_note, detect, tune
from fortiprint.fingerprint import fingerprint_agg
from cap_cases import DAY0, agg_at, cap_aggs
from test_cli_cuts import run

SPLIT = DAY0 + 3 * 86400


@pytest.fixture(scope="module")
def cap_state():
    """A baseline of three days of cap_aggs (180 cap-boundary sessions, 180 others) and the fourth day as live sessions."""
    aggs = cap_aggs(days=4)
    state = build_baseline([a for a in aggs if a.start < SPLIT], Config())
    return state, [a for a in aggs if a.start >= SPLIT]


def test_cap_boundary_at_the_boundaries():
    g = DAY0 + 9 * 86400
    for t, cap, idle, want in [(g, 86400, 1800, True), (g + 30, 86400, 1800, True), (g + 1799.999, 86400, 1800, True),
                               (g + 1800, 86400, 1800, False), (g - 0.001, 86400, 1800, False), (g + 900, 86400, 600, False),
                               (g + 599, 86400, 600, True), (g + 6 * 3600 + 5, 21600, 1800, True),
                               (g + 6 * 3600 + 5, 86400, 1800, False), (g + 6 * 3600 - 1, 21600, 1800, False),
                               (g, 0, 1800, False), (g + 30, 0, 1800, False), (int(g) + 30, 86400.0, 1800, True)]:
        assert cap_boundary(t, cap, idle) is want, (t - g, cap, idle)


def test_cap_outlier_threshold_config():
    assert Config().cap_outlier_threshold is None
    assert Config.from_dict({"outlier_threshold": 0.91}).cap_outlier_threshold is None  # a state saved before the key
    for ok in (None, -1, 0, 0.8561, 1):
        assert Config(cap_outlier_threshold=ok).validate() == [], ok
    for bad, got in [(1.5, "1.5"), (-1.01, "-1.01"), (float("nan"), "NaN"), ("0.9", "0.9"), (True, "true")]:
        assert Config(cap_outlier_threshold=bad).validate() == [
            f"cap_outlier_threshold must be empty or a number between -1 and 1 (got {got})"], bad


def test_detect_compares_cap_boundary_sessions_with_their_threshold(cap_state):
    state, live = cap_state
    edge_ids = [a.session_id for a in live if a.start % 86400 == 30]
    assert len(edge_ids) == 60
    V = state.embedder.embed([fingerprint_agg(a, state.profiles, state.cfg) for a in live])
    nn = {a.session_id: hits[0][0] for a, hits in zip(live, state.store.search(V, k=1))}

    def run_with(outlier=0.9, cap_outlier=None, cut=None):
        state.cfg.outlier_threshold, state.cfg.cap_outlier_threshold = outlier, cap_outlier
        try:
            r = detect(live, state, cut=cut)
        finally:
            state.cfg.outlier_threshold, state.cfg.cap_outlier_threshold = 0.9, None
        return r, {a["session_id"] for a in r["anomalies"] if "OUTLIER" in a["types"]}

    # without the key: every session against outlier_threshold, the cap-boundary ones marked
    r, flagged = run_with()
    assert r["thresholds"] == {"outlier": 0.9, "cluster": 0.97, "cap_outlier": None}
    assert flagged == {s for s, v in nn.items() if v < 0.9}
    assert all(a.get("cap_boundary", False) == (a["session_id"] in edge_ids) for a in r["anomalies"])
    assert all("cap_boundary" not in a or a["cap_boundary"] is True for a in r["anomalies"])
    # with it: the cap-boundary sessions against it, the others against outlier_threshold; nothing is left out
    r, flagged = run_with(-1, 0.95)
    assert r["thresholds"]["cap_outlier"] == 0.95
    assert flagged == {s for s in edge_ids if nn[s] < 0.95} and flagged
    _, flagged = run_with(1, -1)
    assert flagged == {s for s, v in nn.items() if s not in edge_ids and v < 1}
    # the settings the sessions were cut with decide, not the state's
    for cut in ({"session_cap": 0, "idle_gap": 1800}, {"session_cap": 86400, "idle_gap": 30}):
        r, flagged = run_with(-1, 0.95, cut)
        assert flagged == set() and not any(a.get("cap_boundary") for a in r["anomalies"]), cut
    state.cfg.session_cap = 0
    try:
        _, flagged = run_with(-1, 0.95, {"session_cap": 86400, "idle_gap": 1800})
    finally:
        state.cfg.session_cap = 86400
    assert flagged == {s for s in edge_ids if nn[s] < 0.95}
    # one cut per session (inputs cut in different ways): each session's own decides
    mixed = [{"session_cap": 0 if i % 2 else 86400, "idle_gap": 1800} for i in range(len(live))]
    even_edge = {a.session_id for i, a in enumerate(live) if i % 2 == 0 and a.session_id in edge_ids}
    assert 0 < len(even_edge) < len(edge_ids)
    r, flagged = run_with(-1, 0.95, mixed)
    assert {a["session_id"] for a in r["anomalies"] if a.get("cap_boundary")} == flagged == {s for s in even_edge if nn[s] < 0.95}
    with pytest.raises(ValueError, match="one cut per session"):
        detect(live, state, cut=mixed[1:])


def _suggest(v) -> float:
    return round(float(np.percentile(v, 0.5)) - 0.02, 4)


def test_tune_splits_the_baseline_by_its_own_cut(cap_state):
    state = cap_state[0]
    V = state.store.vectors
    S = V @ V.T
    np.fill_diagonal(S, -np.inf)
    loo = S.max(axis=1)  # against the whole baseline
    edge = np.array([m["start"] % 86400 == 30 for m in state.store.meta])
    t = tune(state)
    assert t["suggested_outlier_threshold"] == _suggest(loo[~edge])
    assert t["suggested_cap_outlier_threshold"] == _suggest(loo[edge])
    assert t["suggested_cap_outlier_threshold"] < _suggest(loo) < t["suggested_outlier_threshold"]
    assert t["groups"] == {"other": {"sessions": 180, "loo_nn": {p: round(float(np.percentile(loo[~edge], p)), 4) for p in (0.5, 1, 5, 50)}},
                           "cap_boundary": {"sessions": 180, "loo_nn": {p: round(float(np.percentile(loo[edge], p)), 4) for p in (0.5, 1, 5, 50)}}}
    assert "cap_outlier_note" not in t and t["loo_nn"][1] == round(float(np.percentile(loo, 1)), 4)
    # cut without a cap: one group, as before
    state.cfg.session_cap = 0
    try:
        t0 = tune(state)
    finally:
        state.cfg.session_cap = 86400
    assert t0["suggested_outlier_threshold"] == _suggest(loo) and t0["suggested_cap_outlier_threshold"] is None
    assert "groups" not in t0 and "cap_outlier_note" not in t0


def test_tune_with_too_few_cap_boundary_sessions():
    state = build_baseline(cap_aggs(servers=16, days=3), Config())  # 48 cap-boundary sessions
    t = tune(state)
    assert (t["suggested_cap_outlier_threshold"], t["groups"]["cap_boundary"]["sessions"]) == (None, 48)
    assert t["cap_outlier_note"] == cap_tune_note(48) == (
        "Not enough cap-boundary sessions in the baseline for a threshold of their own (48 of the 50 needed): "
        "applying this result clears the cap-boundary threshold, so they use the outlier threshold.")
    assert CAP_TUNE_MIN == 50
    # fewer than 10 other sessions: the outlier threshold from every session
    only = build_baseline([a for a in cap_aggs(days=3) if a.start % 86400 == 30 or a.entity == "10.30.0.1"], Config())
    t = tune(only)
    V = only.store.vectors
    S = V @ V.T
    np.fill_diagonal(S, -np.inf)
    assert t["groups"]["other"]["sessions"] == 3 and t["suggested_outlier_threshold"] == _suggest(S.max(axis=1))


def _export(path, aggs, **params):
    path.write_text(json.dumps({"format_version": 2, "session_params": {**cli.session_params(Config()), **params},
                                "sessions": [a.to_dict() for a in aggs]}))
    return path


def test_cli_tune_apply_and_detect(tmp_path, capsys):
    aggs = cap_aggs(days=4)
    base = _export(tmp_path / "base.json", [a for a in aggs if a.start < SPLIT])
    live = _export(tmp_path / "live.json", [a for a in aggs if a.start >= SPLIT])
    st = tmp_path / "state"
    code, out, _ = run(capsys, "baseline", base, "--state", st)
    t = tune(cli._open_state(str(st)))
    assert code == 0 and out.splitlines()[-1] == (
        f"Suggested outlier threshold: {t['suggested_outlier_threshold']}, for cap-boundary sessions: "
        f"{t['suggested_cap_outlier_threshold']} (apply with: fortiprint tune --apply)")
    code, out, _ = run(capsys, "tune", "--state", st, "--apply")
    assert code == 0 and json.loads(out[:out.rindex("}") + 1])["suggested_cap_outlier_threshold"] == t["suggested_cap_outlier_threshold"]
    assert out.splitlines()[-1] == "outlier threshold and cap-boundary threshold applied"
    cfg = json.loads((st / "config.json").read_text())["config"]
    assert (cfg["outlier_threshold"], cfg["cap_outlier_threshold"]) == (t["suggested_outlier_threshold"], t["suggested_cap_outlier_threshold"])
    code, out, _ = run(capsys, "detect", live, "--state", st, "--report", tmp_path / "r.json")
    assert f"(score < {t['suggested_outlier_threshold']}; cap-boundary sessions < {t['suggested_cap_outlier_threshold']})." in out
    report = json.loads((tmp_path / "r.json").read_text())
    assert report["thresholds"]["cap_outlier"] == t["suggested_cap_outlier_threshold"]
    # the flag overrides the state's; a value out of range is refused
    code, out, _ = run(capsys, "detect", live, "--state", st, "--cap-outlier-threshold", "-1", "--outlier-threshold", "-1")
    assert "Found 0 potential Outlier anomalies (score < -1.0; cap-boundary sessions < -1.0)." in out
    code, out, err = run(capsys, "detect", live, "--state", st, "--cap-outlier-threshold", "1.5")
    assert (code, out, err) == (1, "", "error: cap_outlier_threshold must be empty or a number between -1 and 1 (got 1.5)\n")
    # sessions cut without the cap (their file says so): no cap-boundary sessions, so the summary does not name it
    nocap = _export(tmp_path / "nocap.json", [a for a in aggs if a.start >= SPLIT], session_cap=0)
    code, out, _ = run(capsys, "detect", nocap, "--state", st, "--outlier-threshold", "-1")
    assert "Found 0 potential Outlier anomalies (score < -1.0)." in out


def test_cli_too_few_and_no_cap(tmp_path, capsys):
    st = tmp_path / "state"
    code, out, _ = run(capsys, "baseline", _export(tmp_path / "b.json", cap_aggs(servers=16, days=3)), "--state", st)
    t = tune(cli._open_state(str(st)))
    assert out.splitlines()[-1] == (f"Suggested outlier threshold: {t['suggested_outlier_threshold']} (apply with: fortiprint tune --apply). "
                                    + cap_tune_note(48))
    cfg = json.loads((st / "config.json").read_text())
    cfg["config"]["cap_outlier_threshold"] = 0.5
    (st / "config.json").write_text(json.dumps(cfg))
    code, out, _ = run(capsys, "tune", "--state", st, "--apply")
    assert out.splitlines()[-1] == "outlier threshold applied; cap-boundary sessions use it too"
    assert json.loads((st / "config.json").read_text())["config"]["cap_outlier_threshold"] is None
    # cut without a cap: as before
    st0 = tmp_path / "state0"
    code, out, _ = run(capsys, "baseline", _export(tmp_path / "b0.json", cap_aggs(days=3), session_cap=0), "--state", st0, "--session-cap", "0")
    assert code == 0 and out.splitlines()[-1].endswith("(apply with: fortiprint tune --apply)") and "cap-boundary" not in out
    code, out, _ = run(capsys, "tune", "--state", st0, "--apply")
    assert out.splitlines()[-1] == "outlier threshold applied" and '"suggested_cap_outlier_threshold": null' in out
    # a state saved before the key: read as empty
    cfg = json.loads((st0 / "config.json").read_text())
    del cfg["config"]["cap_outlier_threshold"]
    (st0 / "config.json").write_text(json.dumps(cfg))
    assert cli._open_state(str(st0)).cfg.cap_outlier_threshold is None


def test_cli_thresholds_out_of_range_are_errors(tmp_path, capsys, monkeypatch):
    """A threshold out of range on detect's command line, a tuning parameter outside the app's range, and a tuned
    suggestion out of range are errors (status 1), not a run that flags every session or none (status 2 or 0), and the
    state is left as it was."""
    aggs = cap_aggs(days=4)
    st = tmp_path / "state"
    code, _, _ = run(capsys, "baseline", _export(tmp_path / "b.json", [a for a in aggs if a.start < SPLIT]), "--state", st)
    assert code == 0
    live = _export(tmp_path / "live.json", [a for a in aggs if a.start >= SPLIT])
    before = (st / "config.json").read_text()
    for flags, err in [(("--outlier-threshold", "5"), "outlier_threshold must be a number between -1 and 1 (got 5)"),
                       (("--cluster-threshold", "-7"), "cluster_threshold must be a number between -1 and 1 (got -7)"),
                       (("--outlier-threshold", "nan"), "outlier_threshold must be a number between -1 and 1 (got NaN)"),
                       (("--outlier-threshold", "2", "--cluster-threshold", "inf"),
                        "outlier_threshold must be a number between -1 and 1 (got 2); "
                        "cluster_threshold must be a number between -1 and 1 (got Infinity)"),
                       (("--cap-outlier-threshold", "1.5", "--outlier-threshold", "0.9"),
                        "cap_outlier_threshold must be empty or a number between -1 and 1 (got 1.5)")]:
        assert run(capsys, "detect", live, "--state", st, *flags) == (1, "", f"error: {err}\n"), flags
    # the ends of the range are allowed
    code, out, _ = run(capsys, "detect", live, "--state", st, "--outlier-threshold", "-1", "--cluster-threshold", "1")
    assert code == 0 and "Found 0 potential Outlier anomalies (score < -1.0" in out
    # tune: the percentile and the margin in the ranges the app's fields allow
    for flags, err in [(("--margin", "-3"), "--margin must be a number from 0 to 0.5 (got -3)"),
                       (("--margin", "0.6"), "--margin must be a number from 0 to 0.5 (got 0.6)"),
                       (("--margin", "nan"), "--margin must be a number from 0 to 0.5 (got NaN)"),
                       (("--outlier-pct", "60"), "--outlier-pct must be a number from 0 to 50 (got 60)"),
                       (("--outlier-pct", "-1"), "--outlier-pct must be a number from 0 to 50 (got -1)")]:
        assert run(capsys, "tune", "--state", st, "--apply", *flags) == (1, "", f"error: {err}\n"), flags
    assert (st / "config.json").read_text() == before
    code, _, _ = run(capsys, "tune", "--state", st, "--margin", "0.5", "--outlier-pct", "0")
    assert code == 0
    # a suggestion out of range is shown but not applied (the app's Apply refuses it too)
    real = cli.tune
    monkeypatch.setattr(cli, "tune", lambda state, pct, margin: {**real(state, pct, margin), "suggested_outlier_threshold": -1.2})
    code, out, err = run(capsys, "tune", "--state", st, "--apply")
    assert (code, err) == (1, "error: outlier_threshold must be a number between -1 and 1 (got -1.2): not applied\n")
    assert json.loads(out)["suggested_outlier_threshold"] == -1.2
    assert (st / "config.json").read_text() == before


def test_cli_detect_judges_each_session_by_its_own_files_cut(tmp_path, capsys):
    """Files cut in different ways: a session from a 0.3.0 file (cut without the cap) is never a cap-boundary session,
    whatever is loaded with it, and one from a capped file always can be; files that differ in other settings only
    keep the cap they share."""
    aggs = cap_aggs(days=4)
    st = tmp_path / "state"
    code, _, _ = run(capsys, "baseline", _export(tmp_path / "base.json", [a for a in aggs if a.start < SPLIT]), "--state", st)
    assert code == 0
    odd = agg_at("10.99.0.1", SPLIT + 600, [("10.40.0.1", "445/tcp"), ("10.41.0.9", "1433/tcp"), ("52.1.0.7", "443/tcp")])
    old = tmp_path / "old.json"  # 0.3.0: no format, no session settings, no "v"
    old.write_text(json.dumps({"sessions": [{k: v for k, v in odd.to_dict().items() if k != "v"}]}))
    new = _export(tmp_path / "new.json", [a for a in aggs if a.start >= SPLIT])
    other = _export(tmp_path / "other.json", [odd], min_flows=3)
    flags = ("--outlier-threshold", "1", "--cap-outlier-threshold", "-1")

    def outliers(*files) -> set[str]:
        code, _, err = run(capsys, "detect", *files, "--state", st, "--report", tmp_path / "r.json", *flags)
        assert code in (0, 2), err  # 2: anomalies found
        return {a["session_id"] for a in json.loads((tmp_path / "r.json").read_text())["anomalies"] if "OUTLIER" in a["types"]}

    assert outliers(old) == {odd.session_id}
    both = outliers(old, new)
    assert odd.session_id in both, "judged by its own file's cut, not the state's"
    assert not any(a.session_id in both for a in aggs if a.start >= SPLIT and a.start % 86400 == 30)
    # cut with the cap like new.json, but with another min_flows: its 00:10 UTC session is a cap-boundary session
    assert odd.session_id not in outliers(new, other)
