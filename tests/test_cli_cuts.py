"""The CLI keeps track of how each input's sessions were cut (session settings, format), so that
`export` and `baseline` never record sessions under settings they were not cut with, and
`detect --learn` never mixes differently cut sessions into a baseline (as the browser worker)."""
import json
import re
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


# ------------------------------------------------------------------ campaign history (spec 3.15, 2.12)
def _history(d: Path) -> dict:
    return json.loads((d / "campaigns.json").read_text())


def test_detect_without_history_leaves_the_state_unchanged(demo6, state_dir, capsys):
    """Without --history, detect writes nothing to the state directory, also when a history is there already."""
    before = snapshot(state_dir)
    code, out, _ = run(capsys, "detect", demo6.live_log, "--state", state_dir)
    assert code == 2 and "Campaign history" not in out
    assert snapshot(state_dir) == before
    code, out, _ = run(capsys, "detect", demo6.live_log, "--state", state_dir, "--history")
    assert code == 2 and set(snapshot(state_dir)) == set(before) | {"campaigns.json", "campaigns.lock"}
    with_history = snapshot(state_dir)
    code, _, _ = run(capsys, "detect", demo6.live_log, "--state", state_dir)
    assert code == 2 and snapshot(state_dir) == with_history


def test_detect_history_writes_links_and_prints(demo6, state_dir, capsys):
    code, out, err = run(capsys, "detect", demo6.live_log, "--state", state_dir, "--history")
    assert code == 2 and err == ""
    h = _history(state_dir)
    assert h["v"] == 1 and h["next"] == 2 and [c["id"] for c in h["campaigns"]] == ["K0001"]
    (row,) = h["runs"]
    assert row["source_key"] == "cli" and row["key"].startswith("cli|") and row["key"].endswith("|e3b0c44298fc")
    # a state saved before 0.5.0 has no baseline id: its entries' basis is "unknown", so they get no similarity pairs
    assert all(e["basis"].startswith("unknown|2|") and e["sim"] == [] for e in h["entries"])
    assert {e["sid"] for e in h["entries"] if e["k"] == "K0001"} == {
        f"10.10.1.{n}@{s}" for n, s in [(40, "20261206T030000Z"), (41, "20261206T030007Z"), (42, "20261206T030014Z"),
                                       (43, "20261206T030021Z")]}
    head = f"--- Campaign history ({state_dir / 'campaigns.json'}, 1 data day) ---"
    assert f"\n{head}\n  K0001  4 source IPs over 1 day (2026-12-06): shared 45.77.12.9; same CLUSTER\n" in out
    assert out.index("--- Campaigns in this run ---") < out.index(head)
    assert not list(state_dir.glob("campaigns.*.tmp"))  # written through a temporary file, moved over


def test_rescoring_the_same_run_twice_changes_only_runs_at(demo6, state_dir, capsys):
    """Re-scoring the same sessions again replaces them (by sid, and by range: step 1 (a)-(c)): the history is the same
    except runs[].at."""
    assert run(capsys, "detect", demo6.live_log, "--state", state_dir, "--history")[0] == 2
    first = _history(state_dir)
    assert run(capsys, "detect", demo6.live_log, "--state", state_dir, "--history")[0] == 2
    second = _history(state_dir)
    assert len(second["runs"]) == 1 and second["runs"][0]["at"] >= first["runs"][0]["at"]
    for h in (first, second):
        h["runs"][0]["at"] = 0
    assert second == first


def test_second_process_exits_1_while_the_history_lock_is_held(demo6, state_dir, capsys):
    """Another process holds STATE/campaigns.lock: detect --history says so and exits 1 before it writes anything."""
    import fcntl
    with open(state_dir / "campaigns.lock", "a+b") as held:
        fcntl.flock(held.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        before = snapshot(state_dir)
        code, out, err = run(capsys, "detect", demo6.live_log, "--state", state_dir, "--history")
        assert (code, err) == (1, "error: campaign history is being updated by another fortiprint process\n")
        assert "Found " not in out and snapshot(state_dir) == before
        # a second fortiprint process, as the user would start it
        p = subprocess.run([shutil.which("python3") or "python3", "-m", "fortiprint", "detect", str(demo6.live_log),
                            "--state", str(state_dir), "--history"], cwd=ROOT, capture_output=True, text=True)
        assert p.returncode == 1 and p.stderr.strip().endswith(cli.HISTORY_BUSY)
        assert snapshot(state_dir) == before
    # released: the next run writes
    assert run(capsys, "detect", demo6.live_log, "--state", state_dir, "--history")[0] == 2
    assert (state_dir / "campaigns.json").exists()


def test_a_history_written_by_a_newer_version_is_left_as_it_is(demo6, state_dir, capsys):
    """campaigns.json written by a later version (v 2): detect --history says so and does not write over it (the run is
    reported as usual); `fortiprint campaigns` refuses it (review WP5-R4: it was replaced by a version 1 history)."""
    newer = json.dumps({"v": 2, "note": "a later format", "entries": [{"sid": "x@1", "anything": True}]}).encode()
    (state_dir / "campaigns.json").write_bytes(newer)
    code, out, err = run(capsys, "detect", demo6.live_log, "--state", state_dir, "--history")
    assert code == 2 and "Found " in out and "Campaign history" not in out
    assert err == f"warning: {cli.HISTORY_NEWER} ({state_dir / 'campaigns.json'})\n"
    assert (state_dir / "campaigns.json").read_bytes() == newer
    assert not list(state_dir.glob("campaigns.json.*"))
    code, _, err = run(capsys, "campaigns", "--state", state_dir)
    assert (code, err) == (1, f"error: the campaign history in {state_dir / 'campaigns.json'} was written by a newer FortiPrint "
                              "version: this version cannot read it\n")


@pytest.mark.parametrize("bad", [b'{"v": 1, "entries": [', b"[1, 2, 3]", b'{"entries": []}'], ids=["truncated", "a list", "no v"])
def test_an_unreadable_history_is_moved_aside_before_a_new_one_is_started(demo6, state_dir, capsys, bad):
    """An unreadable campaigns.json (cut short, or JSON that is not a history) is kept as campaigns.json.unreadable-<UTC
    time> before detect --history starts a new one; `fortiprint campaigns` names it and changes nothing."""
    (state_dir / "campaigns.json").write_bytes(bad)
    code, _, err = run(capsys, "campaigns", "--state", state_dir)
    assert code == 1 and err.startswith(f"error: the campaign history in {state_dir / 'campaigns.json'} could not be read (")
    assert (state_dir / "campaigns.json").read_bytes() == bad
    code, _, err = run(capsys, "detect", demo6.live_log, "--state", state_dir, "--history")
    (kept,) = state_dir.glob("campaigns.json.unreadable-*")
    assert code == 2 and kept.read_bytes() == bad
    assert re.fullmatch(r"campaigns\.json\.unreadable-\d{8}T\d{6}Z", kept.name)
    assert err.startswith(f"warning: the campaign history in {state_dir / 'campaigns.json'} could not be read (")
    assert err.endswith(f"); it was kept as {kept.name} and a new one is started\n")
    h = _history(state_dir)
    assert h["v"] == 1 and [c["id"] for c in h["campaigns"]] == ["K0001"]


def test_history_help_names_what_it_writes(capsys):
    """detect --help: without --history no campaign history is written (detect --learn still writes the baseline state)."""
    code, out, _ = run(capsys, "detect", "--help")
    text = " ".join(out.split())
    assert code == 0 and "without it, detect writes no campaign history (campaigns.json, campaigns.lock)" in text
    assert "leaves the state directory unchanged" not in text


def test_baseline_id_written_by_baseline_kept_by_tune_and_learn(demo6, tmp_path, capsys):
    st = tmp_path / "st"
    assert run(capsys, "baseline", demo6.base_log, "--state", st)[0] == 0
    bid = json.loads((st / "config.json").read_text())["baseline_id"]
    assert isinstance(bid, str) and bid.isdigit()
    assert State.load(st).baseline_id == bid
    assert run(capsys, "tune", "--state", st, "--apply")[0] == 0
    assert run(capsys, "detect", demo6.live_log, "--state", st, "--learn", "--history")[0] == 2
    assert json.loads((st / "config.json").read_text())["baseline_id"] == bid
    assert {e["basis"].split("|")[0] for e in _history(st)["entries"]} == {bid}
    assert run(capsys, "baseline", demo6.base_log, "--state", st)[0] == 0
    assert json.loads((st / "config.json").read_text())["baseline_id"] != bid  # a rebuild: a new id


def test_campaigns_command(demo6, state_dir, capsys):
    code, out, _ = run(capsys, "campaigns", "--state", state_dir)
    assert (code, out) == (0, f"No campaign history in {state_dir}: run fortiprint detect LOGS --state {state_dir} --history\n")
    assert run(capsys, "detect", demo6.live_log, "--state", state_dir, "--history")[0] == 2
    code, out, _ = run(capsys, "campaigns", "--state", state_dir)
    assert code == 0 and out == (
        f"--- Campaign history ({state_dir / 'campaigns.json'}, 1 data day) ---\n"
        "  K0001  4 source IPs over 1 day (2026-12-06): shared 45.77.12.9; same CLUSTER\n"
        "6 flagged sessions held; 0 approved sessions left out; 1 campaign.\n")
    code, out, _ = run(capsys, "campaigns", "--state", state_dir, "--id", "K0001")
    assert code == 0 and out.startswith(
        "K0001: 4 flagged sessions from 4 source IPs over 1 day (2026-12-06 → 2026-12-06 UTC).\n"
        "  linked by: shared 45.77.12.9; same CLUSTER\n  sessions:\n    2026-12-06 03:00  10.10.1.40  ")
    assert "  why linked:\n    same CLUSTER C1: 10.10.1.40@20261206T030000Z and 10.10.1.41@20261206T030007Z\n" in out
    code, out, _ = run(capsys, "campaigns", "--state", state_dir, "--json")
    j = json.loads(out)
    assert code == 0 and [c["id"] for c in j["campaigns"]] == ["K0001"] and j["sessions"] == 6 and j["days"] == ["2026-12-06"]
    code, _, err = run(capsys, "campaigns", "--state", state_dir, "--id", "K0009")
    assert (code, err) == (1, "error: no campaign K0009 in the history\n")


def test_campaigns_command_relinks_with_changed_settings_without_writing(demo6, state_dir, capsys):
    """Approving member sources in the state's config: `campaigns` relinks (it says so) and leaves the file as it was. Three
    of the four approved: the fourth, a CLUSTER member, still forms a campaign of one source (step 6); all four: none."""
    assert run(capsys, "detect", demo6.live_log, "--state", state_dir, "--history")[0] == 2
    meta = json.loads((state_dir / "config.json").read_text())
    ok = {"purpose": "scanner", "owner": "it", "expires": ""}
    for n, camp in ((3, "  K0001  1 source IP over 1 day (2026-12-06): same CLUSTER\n"), (4, "")):
        meta["config"]["approved_sources"] = [{"cidr": f"10.10.1.{40 + i}", **ok} for i in range(n)]
        (state_dir / "config.json").write_text(json.dumps(meta))
        before = snapshot(state_dir)
        code, out, _ = run(capsys, "campaigns", "--state", state_dir)
        assert code == 0 and out.startswith("relinked with the current settings\n--- Campaign history")
        assert out.endswith(f"---\n{camp}6 flagged sessions held; {n} approved sessions left out; "
                            f"{1 if camp else 0} campaign{'' if camp else 's'}.\n")
        assert snapshot(state_dir) == before
    # the next detect --history relinks and writes: the approved sessions stay stored, left out of every campaign
    assert run(capsys, "detect", demo6.live_log, "--state", state_dir, "--history")[0] == 2
    h = _history(state_dir)
    assert h["campaigns"] == [] and sum(e["approved"] for e in h["entries"]) == 4 and len(h["entries"]) == 6


def test_display_only_with_a_history_of_0_or_3_earlier_runs(demo6, state_dir, tmp_path, capsys):
    """4.7 with the history: detect's report (every anomaly's analysis, annotations, order and in-run campaign) is the same
    without --history, with a history that held nothing, and with one holding 3 earlier runs whose sessions link to this
    run's (the same source IPs and the shared address of the demo's campaign)."""
    from fortiprint.campaigns import link_history, run_key, utc_day

    def report(*extra):
        out = tmp_path / f"report{len(list(tmp_path.glob('report*.json')))}.json"
        assert run(capsys, "detect", demo6.live_log, "--state", state_dir, "--report", out, *extra)[0] == 2
        return json.loads(out.read_text())

    plain = report()
    empty = report("--history")  # 0 earlier runs: the history held nothing
    assert len(_history(state_dir)["runs"]) == 1
    h = None
    t0 = 1796266800  # 2026-12-03 03:00 UTC
    for d in range(3):
        t = t0 + d * 86400
        entries = [{"sid": f"10.10.1.{40 + i}@earlier{d}", "entity": f"10.10.1.{40 + i}", "start": t + 7 * i, "end": t + 600,
                    "day": utc_day(t), "types": ["OUTLIER"], "cluster": None, "level": "possible", "score": 50,
                    "patterns": [], "dsts": ["45.77.12.9"], "top": [], "intel": [], "approved": False} for i in range(4)]
        meta = {"key": run_key("cli", t, t + 3600), "source_key": "cli", "from": t, "to": t + 3600, "at": 1, "basis": "unknown|2|x",
                "source_filter": None, "sources_analysed": 4, "analysed": {}}
        h = link_history(h, entries, meta, demo6.state.cfg, t + 3600)
    (state_dir / "campaigns.json").write_text(json.dumps(h))
    three = report("--history")
    held = _history(state_dir)
    assert len(held["runs"]) == 4
    assert {e["k"] for e in held["entries"] if e["entity"] == "10.10.1.40"} == {"K0001"}  # the earlier runs link to this one
    for r in (empty, three):
        assert [a["session_id"] for a in r["anomalies"]] == [a["session_id"] for a in plain["anomalies"]]
        assert r["anomalies"] == plain["anomalies"]
        assert r["campaigns"] == plain["campaigns"]
