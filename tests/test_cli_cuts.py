"""The CLI keeps track of how each input's sessions were cut (session settings, format), so that
`export` and `baseline` never record sessions under settings they were not cut with, and
`detect --learn` never mixes differently cut sessions into a baseline (as the browser worker)."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from fortiprint import cli
from fortiprint.config import Config
from fortiprint.engine import State, build_baseline, detect

ROOT = Path(__file__).resolve().parents[1]
NODE = shutil.which("node")


def run(capsys, *argv):
    """cli.main(argv) -> (exit status, stdout, stderr)."""
    capsys.readouterr()
    try:
        code = cli.main([str(x) for x in argv])
    except SystemExit as e:
        code = e.code
    out, err = capsys.readouterr()
    return code, out, err


@pytest.fixture(scope="module")
def files(demo6, tmp_path_factory):
    """The demo's live day exported with the default settings, as 0.3.0 wrote it, and with a 6-hour cap."""
    d = tmp_path_factory.mktemp("cuts")
    v2, cap6h = d / "v2.json", d / "cap6h.json"
    assert cli.main(["export", str(demo6.live_log), "--out", str(v2)]) == 0
    assert cli.main(["export", str(demo6.live_log), "--out", str(cap6h), "--session-cap", "21600"]) == 0
    legacy = d / "legacy.json"
    data = json.loads(v2.read_text())
    legacy.write_text(json.dumps({"sessions": [{k: x for k, x in s.items() if k != "v"} for s in data["sessions"]]}))
    return {"v2": v2, "cap6h": cap6h, "legacy": legacy, "dir": d}


LEGACY_EXPORT = "holds sessions written by an older fortiprint (cut without the session cap). " \
                "Export them again from the raw logs with this version, or pass --session-cap 0."
LEGACY_WARNING = ("sessions written by an older version, without the session cap: an always-on source IP is one long "
                  "session there. Load the raw logs, or export them again with this version, if you can.")


def test_export_refuses_legacy_or_differently_cut_json(demo6, files, tmp_path, capsys):
    out = tmp_path / "out.json"
    legacy, cap6h = files["legacy"], files["cap6h"]
    code, _, err = run(capsys, "export", legacy, "--out", out)
    assert (code, err) == (1, f"error: {legacy} {LEGACY_EXPORT}\n")
    assert not out.exists()
    # also next to raw logs, and before they are read
    code, _, err = run(capsys, "export", demo6.live_log, legacy, "--out", out)
    assert (code, err) == (1, f"error: {legacy} {LEGACY_EXPORT}\n")
    assert not out.exists()
    code, _, err = run(capsys, "export", cap6h, "--out", out)
    assert (code, err) == (1, f"error: {cap6h}: sessions were cut with session_cap=21600; the current settings are "
                              "session_cap=86400. Export from the raw logs, or pass the same session settings.\n")
    assert not out.exists()
    code, _, err = run(capsys, "export", cap6h, "--out", out, "--session-cap", "0", "--idle-gap", "600")
    assert (code, err) == (1, f"error: {cap6h}: sessions were cut with idle_gap=1800, session_cap=21600; the current "
                              "settings are idle_gap=600, session_cap=0. Export from the raw logs, or pass the same "
                              "session settings.\n")
    assert not out.exists()


def test_export_keeps_a_json_cut_with_the_current_settings(files, tmp_path, capsys):
    for name, flags in [("v2", []), ("cap6h", ["--session-cap", "21600"])]:
        out = tmp_path / f"{name}_again.json"
        code, _, err = run(capsys, "export", files[name], "--out", out, *flags)
        assert (code, err) == (0, "")
        before, after = json.loads(files[name].read_text()), json.loads(out.read_text())
        assert after == before
        assert after["format_version"] == 2 and after["sessions"]


def test_baseline_refuses_legacy_or_differently_cut_json(files, tmp_path, capsys):
    st = tmp_path / "state"
    legacy, cap6h = files["legacy"], files["cap6h"]
    code, _, err = run(capsys, "baseline", legacy, "--state", st)
    assert (code, err) == (1, f"error: {legacy} holds sessions written by an older fortiprint (cut without the session "
                              "cap). A baseline with the session cap needs sessions cut by this version: build it from "
                              "the raw logs, or pass --session-cap 0.\n")
    assert not st.exists()
    code, _, err = run(capsys, "baseline", cap6h, "--state", st)
    assert (code, err) == (1, f"error: {cap6h}: sessions were cut with session_cap=21600; the current settings are "
                              "session_cap=86400. Pass the same session settings, or build the baseline from the raw logs.\n")
    assert not st.exists()
    # with the settings the sessions were cut with, the state records them
    code, out, err = run(capsys, "baseline", cap6h, "--state", st, "--session-cap", "21600")
    assert (code, err) == (0, "") and "Baseline stored in" in out
    assert json.loads((st / "config.json").read_text())["config"]["session_cap"] == 21600
    assert len(State.load(st).store) == len(json.loads(cap6h.read_text())["sessions"])


def test_legacy_json_is_cut_as_with_session_cap_0(files, tmp_path, capsys):
    """0.3.0 sessions are the ones this version cuts with session_cap 0: export and baseline take them with
    --session-cap 0 (with the older-version warning), as `detect --learn` adds them to a cap-0 state and the
    browser builds a cap-0 baseline from them."""
    legacy, n = files["legacy"], len(json.loads(files["legacy"].read_text())["sessions"])
    st, out = tmp_path / "state", tmp_path / "again.json"
    code, stdout, err = run(capsys, "baseline", legacy, "--state", st, "--session-cap", "0")
    assert (code, err) == (0, f"warning: {legacy}: {LEGACY_WARNING}\n") and "Baseline stored in" in stdout
    assert json.loads((st / "config.json").read_text())["config"]["session_cap"] == 0
    assert len(State.load(st).store) == n
    code, _, err = run(capsys, "export", legacy, "--out", out, "--session-cap", "0")
    assert (code, err) == (0, f"warning: {legacy}: {LEGACY_WARNING}\n")
    data = json.loads(out.read_text())
    assert data["format_version"] == 2 and data["session_params"]["session_cap"] == 0 and len(data["sessions"]) == n
    # other settings than the current ones are still refused
    code, _, err = run(capsys, "export", legacy, "--out", tmp_path / "x.json", "--session-cap", "0", "--idle-gap", "600")
    assert code == 0  # a 0.3.0 file records no settings: the current ones are assumed, as in the browser
    code, _, err = run(capsys, "export", out, "--out", tmp_path / "y.json", "--session-cap", "0", "--idle-gap", "600")
    assert (code, err) == (1, f"error: {out}: sessions were cut with idle_gap=1800; the current settings are idle_gap=600. "
                              "Export from the raw logs, or pass the same session settings.\n")


LEARN_SKIPPED = ("warning: Clean sessions were not added to the baseline: it was built with different session settings "
                 "({}). Rebuild the baseline to use the new settings.\n")


def test_learn_text_is_the_browser_text():
    host = (ROOT / "splunk_app/src/worker/host.js").read_text(encoding="utf-8")
    head, tail = LEARN_SKIPPED.removeprefix("warning: ").removesuffix("\n").split("{}")
    assert tail.startswith("). ")
    assert f"`{head}${{paramDiff}}). `" in host and f'+ "{tail[3:]}", "warn")' in host
    # the diff: "k: old → new" (old: the baseline's), "internal ranges changed"
    assert "out.push(`${k}: ${stored[k]} → ${cur[k]}`)" in host and 'out.push("internal ranges changed")' in host


@pytest.fixture
def state_dir(demo6, tmp_path):
    d = tmp_path / "state"
    demo6.state.save(d)
    return d


def snapshot(d: Path) -> dict:
    return {p.name: p.read_bytes() for p in sorted(d.iterdir())}


def test_detect_learn_skips_sessions_cut_otherwise(demo6, files, state_dir, tmp_path, capsys):
    n = len(demo6.state.store)
    before = snapshot(state_dir)
    cap0 = tmp_path / "cap0.json"
    assert cli.main(["export", str(demo6.live_log), "--out", str(cap0), "--session-cap", "0", "--idle-gap", "600"]) == 0
    for f, diff in [(cap0, "idle_gap: 1800 → 600; session_cap: 86400 → 0"),
                    (files["legacy"], "session_cap: 86400 → 0"),  # 0.3.0 sessions: no cap
                    (files["cap6h"], "session_cap: 86400 → 21600")]:
        code, out, err = run(capsys, "detect", f, "--state", state_dir, "--learn")
        assert code == 2 and "Found " in out  # detection still runs and reports
        assert err.endswith(LEARN_SKIPPED.format(diff)) and err.count("Clean sessions") == 1
        assert "added to the baseline" not in out
        assert snapshot(state_dir) == before and len(State.load(state_dir).store) == n
    # one differently cut file among raw logs is enough to skip learning
    code, out, err = run(capsys, "detect", demo6.live_log, files["cap6h"], "--state", state_dir, "--learn")
    assert code == 2 and err.endswith(LEARN_SKIPPED.format("session_cap: 86400 → 21600"))
    assert snapshot(state_dir) == before


def test_detect_learn_adds_sessions_cut_the_same_way(demo6, files, state_dir, tmp_path, capsys):
    n = len(demo6.state.store)
    fresh = tmp_path / "fresh"
    shutil.copytree(state_dir, fresh)
    code, out, err = run(capsys, "detect", files["v2"], "--state", state_dir, "--learn")
    assert code == 2 and "Non-anomalous sessions added to the baseline." in out
    assert "Clean sessions" not in err
    learned = State.load(state_dir)
    assert len(learned.store) > n
    # the same sessions again (overlapping inputs) are not added twice, as in the browser
    once = snapshot(state_dir)
    code, out, err = run(capsys, "detect", files["v2"], "--state", state_dir, "--learn")
    assert code == 2 and "Clean sessions" not in err
    again = State.load(state_dir)
    assert len(again.store) == len(learned.store)
    ids = [m["session_id"] for m in again.store.meta]
    assert len(ids) == len(set(ids))
    assert snapshot(state_dir) == once  # vectors, profiles and config unchanged
    # 0.3.0 sessions are cut as with session_cap 0, so a state with session_cap 0 learns them (as the browser)
    st = State.load(fresh)
    st.cfg.session_cap = 0
    st.save(fresh)
    code, out, err = run(capsys, "detect", files["legacy"], "--state", fresh, "--learn")
    assert code == 2 and "Non-anomalous sessions added to the baseline." in out
    assert "older version" in err and "Clean sessions" not in err
    assert len(State.load(fresh).store) > n


def test_session_settings_diff():
    """The "k: old → new; …" list of the learn text, in the order and wording of host.js paramsDiff."""
    cur = cli.session_params(Config())
    assert cli._params_diff(cur, cur) == ""
    other = {**cur, "window": 600, "sources": "all", "internal_nets": ["10.0.0.0/8"], "idle_gap": 1800}
    assert cli._params_diff(cur, other) == "window: 900 → 600; sources: internal → all; internal ranges changed"
    assert cli._params_diff({"session_cap": 21600.0}, other) == "session_cap: 21600 → 86400"
    # numbers as host.js writes them (String(x)): 1e+21, not 1000000000000000000000
    assert cli._params_diff({"idle_gap": 1e21, "window": 0.5}, cur) == "idle_gap: 1e+21 → 1800; window: 0.5 → 900"
    assert cli._cut_text("f.json", {"idle_gap": 1e21}, cur, ["idle_gap"]) == \
           "f.json: sessions were cut with idle_gap=1e+21; the current settings are idle_gap=1800."


def test_session_setting_messages_print_whole_numbers(tmp_path, capsys):
    """The CLI prints the same validation texts as the JS engine (config.js), so 1000, not 1000.0."""
    none, out = tmp_path / "none.log", tmp_path / "x.json"
    cases = [(["--session-cap", "1000"], {"session_cap": 1000}),
             (["--idle-gap", "0"], {"idle_gap": 0}),
             (["--session-cap", "3600", "--window", "7200.0"], {"session_cap": 3600, "window": 7200}),
             (["--window", "-1.5"], {"window": -1.5})]
    expected = [["session_cap must be 0 or a whole divisor of 86400 seconds, at least 900 and at least the window (got 1000)"],
                ["idle_gap must be a number between 1 and ∞ (got 0)"],
                ["session_cap must be 0 or a whole divisor of 86400 seconds, at least 900 and at least the window (got 3600)"],
                ["window must be a number between 0 and ∞ (got -1.5)"]]
    for (flags, _), msgs in zip(cases, expected):
        code, _, err = run(capsys, "export", none, "--out", out, *flags)
        assert (code, err) == (1, "".join(f"error: {m}\n" for m in msgs))
    if NODE:
        script = ("import { makeConfig, validateConfig } from './src/engine/config.js';\n"
                  f"const cases = {json.dumps([c for _, c in cases])};\n"
                  "console.log(JSON.stringify(cases.map((c) => validateConfig(makeConfig(c)))));")
        js = subprocess.run([NODE, "--input-type=module", "-e", script], cwd=ROOT / "splunk_app",
                            capture_output=True, text=True, check=True)
        assert json.loads(js.stdout) == expected


# Flags whose values print as JavaScript prints them in config.js's texts (JS expressions for the values JSON lacks).
ODD_FLAGS = [(["--session-cap", "1e21"], "{session_cap: 1e21}"),
             (["--idle-gap", "nan"], "{idle_gap: NaN}"),
             (["--session-cap", "inf"], "{session_cap: Infinity}"),
             (["--window=-inf"], "{window: -Infinity}"),
             (["--window", "90000"], "{window: 90000}"),  # the default session_cap (86400.0) is below the window
             (["--idle-gap", "1e-7"], "{idle_gap: 1e-7}")]


def test_session_setting_messages_print_numbers_as_javascript(tmp_path, capsys):
    none, out = tmp_path / "none.log", tmp_path / "x.json"
    errs = []
    for flags, _ in ODD_FLAGS:
        code, _, err = run(capsys, "export", none, "--out", out, *flags)
        assert code == 1 and err.startswith("error: ")
        errs.append([line.removeprefix("error: ") for line in err.splitlines()])
    assert errs[0] == ["session_cap must be a whole number between 0 and 86400 (got 1e+21)",
                       "session_cap must be 0 or a whole divisor of 86400 seconds, at least 900 and at least the window (got 1e+21)"]
    assert errs[1] == ["idle_gap must be a number between 1 and ∞ (got NaN)"]
    assert errs[4] == ["session_cap must be 0 or a whole divisor of 86400 seconds, at least 900 and at least the window (got 86400)"]
    if NODE:
        script = ("import { makeConfig, validateConfig } from './src/engine/config.js';\n"
                  f"const cases = [{', '.join(c for _, c in ODD_FLAGS)}];\n"
                  "console.log(JSON.stringify(cases.map((c) => validateConfig(makeConfig(c)))));")
        js = subprocess.run([NODE, "--input-type=module", "-e", script], cwd=ROOT / "splunk_app",
                            capture_output=True, text=True, check=True)
        assert json.loads(js.stdout) == errs


@pytest.mark.skipif(not NODE, reason="node not installed")
def test_js_text_is_javascripts_string():
    from fortiprint.config import js_text
    values = [0, -0.0, 1, 1000.0, -1.5, 86400.0, 0.1 + 0.2, 1 / 3, 123.456, 1e-6, 1.5e-7, 1e-7, 0.000123, 1e15, 1e16,
              123456789012345680000.0, 1e21, 1.5e21, -2.5e-8, 2 ** 53 + 2, 10 ** 21, 12345678901234567891, 5e-324,
              1.7976931348623157e308, float("nan"), float("inf"), float("-inf"), True, None, "a b", ["x", "y"]]
    js_lit = lambda v: ("NaN" if v != v else "Infinity" if v == float("inf") else "-Infinity" if v == float("-inf")
                        else "-0" if v == 0 and str(v).startswith("-") else json.dumps(v))
    script = f"console.log(JSON.stringify([{', '.join(js_lit(v) for v in values)}].map((v) => `${{v}}`)));"
    js = subprocess.run([NODE, "-e", script], capture_output=True, text=True, check=True)
    assert [js_text(v) for v in values] == json.loads(js.stdout)


def test_session_cap_help_names_the_window_rule(capsys):
    """The cap splits any activity that began at least the window before a UTC multiple of it, not only always-on ones."""
    code, out, _ = run(capsys, "export", "--help")
    assert code == 0
    assert ("start a new session at each UTC multiple of this many seconds, for activity that began at least --window "
            "seconds before it (0 = off; default 86400)") in " ".join(out.split())


NOTE = "note: session settings given on the command line are ignored with --state; the state's own settings are used.\n"


def test_show_notes_session_flags_ignored_with_state(demo6, state_dir, capsys):
    src = demo6.live_aggs[0].entity
    code, out, err = run(capsys, "show", demo6.live_log, "--state", state_dir, "--src", src, "--session-cap", "21600")
    assert (code, err) == (0, NOTE) and "=== Session" in out
    code, _, err = run(capsys, "show", demo6.live_log, "--state", state_dir, "--src", src, "--internal", "10.0.0.0/8")
    assert (code, err) == (0, NOTE)
    code, _, err = run(capsys, "show", demo6.live_log, "--state", state_dir, "--src", src)
    assert (code, err) == (0, "")
    code, _, err = run(capsys, "show", demo6.live_log, "--src", src, "--session-cap", "21600")
    assert (code, err) == (0, "")


def test_no_traceback_for_a_small_state_or_a_file_that_is_not_sessions(demo6, state_dir, tmp_path, capsys):
    small = tmp_path / "small"
    build_baseline(demo6.live_aggs[:3], Config()).save(small)
    code, out, err = run(capsys, "tune", "--state", small)
    assert (code, out, err) == (1, "", "error: need at least 10 baseline sessions to tune\n")

    report = tmp_path / "report.json"
    report.write_text(json.dumps(detect([], demo6.state)))  # a detect report: "sessions" is a count
    garbled = tmp_path / "garbled.json"
    garbled.write_text('{"sessions": [')
    fields = tmp_path / "fields.json"
    fields.write_text(json.dumps({"sessions": [{"session_id": "x"}]}))
    rows = tmp_path / "rows.json"
    rows.write_text(json.dumps({"sessions": [1, 2]}))
    for f in [report, state_dir / "config.json", garbled, fields, rows]:
        for argv in [["detect", f, "--state", state_dir], ["export", f, "--out", tmp_path / "x.json"]]:
            code, out, err = run(capsys, *argv)
            assert (code, err) == (1, f"error: {f} is not a fortiprint sessions file.\n"), argv
    assert not (tmp_path / "x.json").exists()


def test_no_traceback_for_sessions_of_the_wrong_type(files, state_dir, tmp_path, capsys):
    """Every field of a session and of its edges must have the type the engine reads; nesting too deep is refused too."""
    data = json.loads(files["v2"].read_text())
    s0, e0 = data["sessions"][0], data["sessions"][0]["edges"][0]
    bad = {"start": {**s0, "start": "yesterday"}, "id": {**s0, "session_id": 7}, "flows": {**s0, "flows": None},
           "burst": {**s0, "burst": True}, "edges": {**s0, "edges": {"a": 1}},
           "edge_flows": {**s0, "edges": [{**e0, "flows": "many"}]}, "edge_dst": {**s0, "edges": [{**e0, "dst": None}]},
           "edge_internal": {**s0, "edges": [{**e0, "internal": "yes"}]}, "edge_cv": {**s0, "edges": [{**e0, "iv_cv": "0.1"}]},
           "edge_row": {**s0, "edges": [[1, 2]]}, "edge_missing": {**s0, "edges": [{"dst": "10.0.0.1", "service": "53/udp"}]}}
    cases = []
    for name, s in bad.items():
        f = tmp_path / f"{name}.json"
        f.write_text(json.dumps({**data, "sessions": [s] + data["sessions"][1:]}))
        cases.append(f)
    deep = tmp_path / "deep.json"
    deep.write_text('{"sessions": ' + "[" * 100000 + "]" * 100000 + "}")
    cases.append(deep)
    for f in cases:
        for argv in [["detect", f, "--state", state_dir], ["export", f, "--out", tmp_path / "x.json"],
                     ["graph", f, "--out", tmp_path / "x.cypher"]]:
            code, _, err = run(capsys, *argv)
            assert (code, err) == (1, f"error: {f} is not a fortiprint sessions file.\n"), argv
    assert not (tmp_path / "x.json").exists() and not (tmp_path / "x.cypher").exists()
    # optional fields may be left out, and iv_cv may be null
    ok = tmp_path / "ok.json"
    lean = {k: v for k, v in s0.items() if k not in ("truncated", "burst")}
    ok.write_text(json.dumps({**data, "sessions": [{**lean, "edges": [{"dst": "10.0.0.1", "service": "53/udp", "internal": True,
                                                                    "iv_cv": None}]}]}))
    code, _, err = run(capsys, "export", ok, "--out", tmp_path / "ok_again.json")
    assert (code, err) == (0, "")


def test_a_sessions_file_with_a_byte_order_mark_loads(files, tmp_path, capsys):
    """The browser's TextDecoder skips a UTF-8 byte order mark: the CLI reads the same file."""
    bom = tmp_path / "bom.json"
    bom.write_bytes(b"\xef\xbb\xbf" + files["v2"].read_bytes())
    code, out, err = run(capsys, "graph", bom, "--out", tmp_path / "bom.cypher")
    n = len(json.loads(files["v2"].read_text())["sessions"])
    assert (code, err) == (0, "") and f"wrote {n} sessions" in out
    code, _, err = run(capsys, "export", bom, "--out", tmp_path / "again.json")
    assert (code, err) == (0, "")
    assert json.loads((tmp_path / "again.json").read_text()) == json.loads(files["v2"].read_text())


# Recorded session settings of the wrong type, which formats.js cleanSessionParams drops: they count as not recorded.
CRAFTED_PARAMS = [{"idle_gap": "1800"}, {"session_cap": None}, {"min_flows": True}, {"window": [900]},
                  {"sources": "x" * 65}, {"sources": 1}, {"internal_nets": "10.0.0.0/8"}, {"internal_nets": ["10.0.0.0/8", 1]},
                  {"internal_nets": ["x" * 65]}, {"internal_nets": ["10.0.0.0/8"] * 1001}, {"sources": "\U0001F600" * 33},
                  {"session_cap": 10 ** 400}]


def test_session_params_of_the_wrong_type_are_ignored(demo6, files, state_dir, tmp_path, capsys):
    data = json.loads(files["v2"].read_text())
    for i, crafted in enumerate(CRAFTED_PARAMS):
        assert cli.clean_session_params({**data["session_params"], **crafted}) == \
               {k: v for k, v in data["session_params"].items() if k not in crafted}, crafted
        f, out = tmp_path / f"sp{i}.json", tmp_path / f"out{i}.json"
        f.write_text(json.dumps({**data, "session_params": {**data["session_params"], **crafted}}))
        code, _, err = run(capsys, "export", f, "--out", out)  # the value is not used: no refusal, no note
        assert (code, err) == (0, ""), crafted
    st = tmp_path / "st"
    shutil.copytree(state_dir, st)
    code, out, err = run(capsys, "detect", tmp_path / "sp0.json", "--state", st, "--learn")
    assert code == 2 and err == "" and "Non-anomalous sessions added to the baseline." in out
    assert cli.clean_session_params(None) == {} and cli.clean_session_params([1]) == {}
    # good values of each type are kept, as they are
    good = {"idle_gap": 600, "window": 0.5, "min_flows": 3, "session_cap": 0, "sources": "all", "internal_nets": []}
    assert cli.clean_session_params({**good, "junk": 1}) == good


@pytest.mark.skipif(not NODE, reason="node not installed")
def test_session_params_are_cleaned_as_in_the_browser():
    cases = [*CRAFTED_PARAMS[:-1], {"idle_gap": 600, "window": 0.5, "sources": "all", "internal_nets": ["10.0.0.0/8"]},
             {"session_cap": 21600, "min_flows": 2, "junk": 1}, [], "x", None]
    script = ("import { cleanSessionParams } from './src/worker/formats.js';\n"
              f"const cases = {json.dumps(cases)};\n"
              "cases.push({ session_cap: Infinity }, { idle_gap: NaN, window: 1e400 });\n"
              "console.log(JSON.stringify(cases.map((c) => cleanSessionParams(c) ?? {})));")
    js = subprocess.run([NODE, "--input-type=module", "-e", script], cwd=ROOT / "splunk_app",
                        capture_output=True, text=True, check=True)
    py = [cli.clean_session_params(c) for c in cases] + [cli.clean_session_params({"session_cap": float("inf")}),
                                                         cli.clean_session_params({"idle_gap": float("nan"), "window": float("inf")})]
    assert json.loads(js.stdout) == py
