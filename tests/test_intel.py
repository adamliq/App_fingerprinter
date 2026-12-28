"""Threat intel (spec 3.2-3.6, 4.2-4.5): the hand-checked vectors of tests/fixtures/intel (P1-P7, P9, P10; the node tests
in splunk_app/test/intel.test.mjs load the same files and must give the same outputs), the triage cases the vectors do not
cover, and the CLI (planted contacts, a common address, learning, `intel show`).

Each vector file holds inputs and expected outputs written by hand, each with a one-line reason, so a bug copied into both
engines still fails. A vector whose `expected` is partial (P6, P7) names only the fields it checks: `subset` compares
those and the lengths of the lists it gives.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from fortiprint.aggregate import SessionAgg
from fortiprint.analyst import (SYSTEM_PROMPT, build_prompt, heuristic_analysis, intel_lifts, post_check,
                                prompt_intel, prompt_notes)
from fortiprint.config import Config
from fortiprint.intel import table as T
from fortiprint.intel.canon import canon_addr, canon_range
from fortiprint.intel.contacts import contacts_from_flows
from fortiprint.intel.entries import (build_lookup_entries, classify, ignore_problem, ignore_rules, intel_list_problem,
                                      typed_entries)
from fortiprint.intel.guard import guard_ranges
from fortiprint.intel.match import attach_intel, intel_popularity, match_run
from fortiprint.parser import Flow

FIX = Path(__file__).parent / "fixtures" / "intel"


def vectors(name: str) -> list[dict]:
    return json.loads((FIX / name).read_text(encoding="utf-8"))["cases"]


def subset(got, exp, path="$"):
    """Every key of `exp` equals in `got` (recursively); lists have the same length and match element by element."""
    if isinstance(exp, dict):
        assert isinstance(got, dict), f"{path}: {got!r} is not an object"
        for k, v in exp.items():
            assert k in got, f"{path}.{k} missing"
            subset(got[k], v, f"{path}.{k}")
    elif isinstance(exp, list):
        assert isinstance(got, list) and len(got) == len(exp), f"{path}: {got!r} != {exp!r}"
        for i, (g, e) in enumerate(zip(got, exp)):
            subset(g, e, f"{path}[{i}]")
    else:
        assert got == exp and isinstance(got, bool) == isinstance(exp, bool), f"{path}: {got!r} != {exp!r}"


# ------------------------------------------------------------------ helpers shared by the vector files
def agg(d: dict) -> SessionAgg:
    """A session from a vector: {session_id, entity, start, end, edges: [[dst, service, flows, blocked, sent, rcvd, first,
    last]]} (flows: the edges' sum)."""
    edges = [{"dst": e[0], "service": e[1], "internal": False, "flows": e[2], "blocked": e[3], "sent": e[4], "rcvd": e[5],
              "first": e[6], "last": e[7]} for e in d.get("edges", [])]
    return SessionAgg.from_dict({"session_id": d["session_id"], "entity": d["entity"], "start": d["start"], "end": d["end"],
                                 "flows": sum(e["flows"] for e in edges), "edges": edges})


def entry(d: dict) -> dict:
    """An entry from a vector: the full entry with defaults (typed, exact, normal confidence, not shared)."""
    e = {"source": "typed", "label": "your list", "key": d.get("entry"), "entry": None, "v": 4, "kind": "exact",
         "weight": None, "confidence": "normal", "shared": False, "description": None}
    e.update(d)
    if "v" not in d:
        e["v"] = 6 if ":" in e["entry"] else 4
    if "kind" not in d:
        e["kind"] = "range" if "/" in e["entry"] else "exact"
    return e


def gen_addresses(spec: list) -> list[str]:
    """[[first IPv4 address, count], ...] -> that many consecutive addresses from each first one."""
    import ipaddress
    out = []
    for first, n in spec:
        base = int(ipaddress.ip_address(first))
        out.extend(str(ipaddress.ip_address(base + i)) for i in range(n))
    return out


def flow(d: list) -> Flow:
    """[ts, srcip, dstip, dstport, proto, action, sentbyte, rcvdbyte]"""
    ts, src, dst, port, proto, action, sent, rcvd = d
    return Flow(ts=ts, srcip=src, dstip=dst, dstport=port, proto=proto, action=action, sentbyte=sent, rcvdbyte=rcvd,
                duration=0)


# ------------------------------------------------------------------ P1 built-in entries
def test_p1_builtin_entries():
    for c in vectors("p1_builtin.json"):
        es = T.builtin_entries()
        if c["fn"] == "ids":
            got = {"count": len(es), "first": es[0]["key"], "last": es[-1]["key"],
                   "v6": sum(1 for e in es if e["v"] == 6), "kinds": sorted({e["kind"] for e in es})}
        elif c["fn"] == "shared":
            got = [e["key"] for e in es if e["shared"]]
        else:  # fields: every field of one entry but its address
            got = {k: v for k, v in next(e for e in es if e["key"] == c["key"]).items() if k != "entry"}
        assert got == c["expected"], f"{c['name']}: {c['why']}"


# ------------------------------------------------------------------ P2 canonical addresses
def test_p2_canon():
    cases = vectors("p2_canon.json")
    assert len(cases) >= 60
    for c in cases:
        if c["fn"] == "canon_addr":
            got = canon_addr(c["input"])
        elif c["fn"] == "canon_range":
            got = canon_range(c["input"])
        else:
            reason, forms = classify(c["input"], c.get("dash", False))
            got = [reason, [list(f) for f in forms]]
        assert got == c["expected"], f"{c['name']}: {c['why']}"


# ------------------------------------------------------------------ P3 lists
def _cfg_input(d: dict) -> dict:
    return {k: (v["repeat"][1] * [v["repeat"][0]] if isinstance(v, dict) and "repeat" in v else v) for k, v in d.items()}


def ignored_on(c: dict) -> bool:
    e = typed_entries([c["entry"]], 1, [])["entries"]
    a = agg({"session_id": "s1", "entity": "10.10.1.5", "start": c["start"], "end": c["start"] + 60,
             "edges": [[c["entry"]["entry"], "443/tcp", 3, 0, 100, 100, c["start"], c["start"] + 60]]})
    res = match_run([a], e, ignore_rules([c["ignore"]]), Config())
    return res["sessions"]["s1"][0]["ignored"]


def test_p3_lists():
    for c in vectors("p3_lists.json"):
        fn = c["fn"]
        if fn == "list_problem":
            got = intel_list_problem(c["input"])
        elif fn == "ignore_problem":
            got = ignore_problem(c["input"])
        elif fn == "validate":
            got = Config(**_cfg_input(c["input"])).validate()
        elif fn == "typed_entries":
            got = typed_entries(c["input"], c["min_weight"], c["egress"])
        elif fn == "ignore_rules":
            got = [{k: r[k] for k in ("entry", "reason", "expires")} for r in ignore_rules(c["input"])]
        else:
            got = ignored_on(c)
        assert got == c["expected"], f"{c['name']}: {c['why']}"


# ------------------------------------------------------------------ P4 lookup rows
def test_p4_lookup_rows():
    for c in vectors("p4_lookup.json"):
        got = build_lookup_entries(c["rows"], c["lookup_name"], c["fetched_at"], c["max_age_days"], c["min_weight"],
                                   c["egress"], label=c.get("label"))
        if "project" in c:
            got["entries"] = [[e[k] for k in c["project"]] for e in got["entries"]]
        assert got == c["expected"], f"{c['name']}: {c['why']}"


# ------------------------------------------------------------------ P5 range guard
def test_p5_guard():
    for c in vectors("p5_guard.json"):
        got = guard_ranges([entry({"entry": r}) for r in c["ranges"]], gen_addresses(c["addresses"]), set(c["exact"]))
        got["kept"] = [e["entry"] for e in got["kept"]]
        assert got == c["expected"], f"{c['name']}: {c['why']}"


# ------------------------------------------------------------------ P6 matching, attaching, guard + matching
def _p6_match(c):
    cfg = Config(**c["config"])
    return match_run([agg(a) for a in c["aggs"]], [entry(e) for e in c["entries"]], ignore_rules(c["ignore"]), cfg,
                     contacts=c["contacts"], pop=c["pop"], flagged=c["flagged"], learned=c["learned"])


def test_p6_match():
    from fortiprint.intel.match import intel_sources, run_intel
    for c in vectors("p6_match.json"):
        why = f"{c['name']}: {c['why']}"
        if c["fn"] == "match_run":
            subset(_p6_match(c), c["expected"], why)
        elif c["fn"] == "popularity":
            from fortiprint.baseline import ProfileStore
            ps = ProfileStore()
            for k, v in c["peer_sources"].items():
                ps.peer_sources[k] = set(v)
            assert intel_popularity(ps, c["addresses"]) == c["expected"], why
            assert set(ps.peer_sources) == set(c["peer_sources"]), why  # a read never adds to the profiles
        elif c["fn"] == "attach":
            res = _p6_match(c)
            report = copy.deepcopy(c["report"])
            attach_intel(report, {"sessions": res["sessions"], "intel": res["run"]})
            subset({"anomalies": report["anomalies"], "results": report["results"]},
                   {k: v for k, v in c["expected"].items() if k != "results_without_intel"}, why)
            assert [r["session_id"] for r in report["results"] if "intel" not in r] == c["expected"]["results_without_intel"]
        else:
            cfg = Config(**c["config"])
            prep = intel_sources(cfg, builtin=None, egress=[])
            built = run_intel([agg(a) for a in c["aggs"]], {"anomalies": c["anomalies"]}, prep, cfg, contacts=c["contacts"],
                              pop=c["pop"], learned=c["learned"])
            subset(built, c["expected"], why)


# ------------------------------------------------------------------ P7 contacts over every flow
def p7_flows(c: dict) -> list[Flow]:
    import ipaddress
    out = [flow(f) for f in c["flows"]]
    for g in c.get("gen", []):
        def end(v, i):
            return str(ipaddress.ip_address(int(ipaddress.ip_address(v["from"])) + i)) if isinstance(v, dict) else v
        out.extend(flow([g["ts"], end(g["src"], i), end(g["dst"], i), g["port"], g["proto"], g["action"], g["sent"],
                         g["rcvd"]]) for i in range(g["n"]))
    return out


def test_p7_contacts():
    for c in vectors("p7_contacts.json"):
        got = contacts_from_flows(p7_flows(c), [entry(e) for e in c["entries"]], Config(**c["config"]), c["hosts"])
        got["row_count"] = len(got["rows"])
        got["classes"] = {}
        for r in got["rows"]:
            k = str(r["x"] * 2 + (0 if r["dir"] == "out" else 1))
            got["classes"][k] = got["classes"].get(k, 0) + 1
        exp = dict(c["expected"])
        if "classes" in exp:
            assert got["classes"] == exp.pop("classes"), c["name"]
        subset(got, exp, f"{c['name']}: {c['why']}")


# ------------------------------------------------------------------ P9 triage with intel
def intel_context(context: list[str]) -> list[str]:
    from fortiprint.analyst import AI_LIST_CONTEXT
    i = next((i for i, x in enumerate(context) if x.startswith("Threat intel:") or x == AI_LIST_CONTEXT), len(context))
    return context[i:]


def p9_anomaly(c: dict) -> dict:
    """The case's anomaly; with `match` ({entries, aggs}) it holds no intel yet and is matched and attached from its
    session's edges first (match_run, attach_intel), as the CLI and the worker do."""
    a = copy.deepcopy(c["anomaly"])
    if "match" in c:
        res = match_run([agg(x) for x in c["match"]["aggs"]], [entry(e) for e in c["match"]["entries"]], [], Config(),
                        flagged=[a["session_id"]])
        attach_intel({"anomalies": [a]}, {"sessions": res["sessions"], "intel": res["run"]})
    return a


def test_p9_triage():
    cases = vectors("p9_triage.json")
    assert len(cases) >= 25
    for c in cases:
        an = heuristic_analysis(p9_anomaly(c))
        exp, why = c["expected"], f"{c['name']}: {c['why']}"
        subset(an["attack_assessment"], exp["attack_assessment"], why)
        assert intel_context(an["context"]) == exp["context_intel"], why
        assert next((x for x in an["recommended_actions"] if x.startswith("Check what")), None) == exp["intel_action"], why
        if "context" in exp:
            assert an["context"] == exp["context"], why


# ------------------------------------------------------------------ P10 prompt, SYSTEM_PROMPT, post_check
def prompt_evidence(prompt: str) -> dict:
    return json.loads(prompt.split("SESSION EVIDENCE (JSON):\n", 1)[1].split("\n\n", 1)[0])


def test_p10_prompt_and_post_check():
    for c in vectors("p10_prompt.json"):
        why = f"{c['name']}: {c['why']}"
        fn = c["fn"]
        if fn == "prompt_intel":
            assert prompt_intel(copy.deepcopy(c["input"])) == c["expected"], why
        elif fn == "evidence":
            ev = prompt_evidence(build_prompt(copy.deepcopy(c["anomaly"]), "OUTLIER"))
            assert list(ev) == c["expected"]["keys"], why
            if "intel" in c["expected"]:
                assert ev["intel"] == c["expected"]["intel"], why
        elif fn == "notes":
            assert [x for x in prompt_notes(c["anomaly"]) if x.startswith("THREAT INTEL")] == c["expected"], why
        elif fn == "system_prompt":
            for s in c["expected"]:
                assert s in SYSTEM_PROMPT, why
        else:
            got = post_check(copy.deepcopy(c["answer"]), None if c["anomaly"] is None else copy.deepcopy(c["anomaly"]))
            assert got == c["expected"], why


# ------------------------------------------------------------------ the CLI on the demo (spec 2.12, WP7 acceptance)


def planted(src: str, dst: str, hhmm: str) -> str:
    """Three permitted 443/tcp flows from src to dst a minute apart from hhmm UTC on the demo's live day."""
    t0 = 1796860800 + int(hhmm[:2]) * 3600 + int(hhmm[3:]) * 60
    return "".join(
        f'date=2026-12-10 time={hhmm[:3]}{int(hhmm[3:]) + i:02d}:00 eventtime={t0 + 60 * i}000000000 tz="+0000" '
        f'logid="0000000013" type="traffic" subtype="forward" srcip={src} srcport=51000 dstip={dst} dstport=443 proto=6 '
        f'action="close" duration=2 sentbyte=1200 rcvdbyte=5400\n' for i in range(3))


PLANTED = planted("10.10.1.16", "203.0.113.77", "12:00")
CSV3 = "ip,threat_key,weight\n45.77.12.9,feed-a,\n185.220.101.47,feed-b,\n203.0.113.77,feed-c,\n"
BOTS = ("10.10.1.40", "10.10.1.41", "10.10.1.42", "10.10.1.43")


def _cli(*argv) -> tuple[int, str]:
    import contextlib
    import io
    from fortiprint import cli
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = cli.main([str(x) for x in argv])
    return code, buf.getvalue()


@pytest.fixture(scope="module")
def demo_cli(tmp_path_factory):
    """The demo (seed 7, 10 days) with its baseline state, the three planted lines and the intel CSVs; run(name, *args)
    runs detect on the live log and the planted lines with a copy of the state and gives (status, stdout, report)."""
    import shutil
    from fortiprint.synth import generate
    d = tmp_path_factory.mktemp("intel-demo")
    base, live = generate(d)
    (d / "planted.log").write_text(PLANTED)
    (d / "intel.csv").write_text(CSV3)
    (d / "c52").mkdir()
    (d / "c52" / "intel.csv").write_text(CSV3 + "52.96.1.10,feed-d,\n")  # the same file name: the same source label
    (d / "learn.log").write_text(planted("10.10.1.11", "203.0.113.78", "08:40"))  # inside a clean analysed session
    (d / "learn.csv").write_text(CSV3 + "203.0.113.78,feed-e,\n")
    assert _cli("baseline", base, "--state", d / "state")[0] == 0

    def run(name, *args, logs=(live, d / "planted.log")):
        st = d / f"state-{name}"
        shutil.copytree(d / "state", st)
        code, out = _cli("detect", *logs, "--state", st, "--report", d / f"{name}.json", *args)
        return code, out, json.loads((d / f"{name}.json").read_text()), st
    runs = {"off": run("off", "--no-intel"), "csv": run("csv", "--intel-csv", d / "intel.csv"),
            "csv52": run("csv52", "--intel-csv", d / "c52" / "intel.csv")}
    return SimpleNamespace(dir=d, live=live, run=run, runs=runs)


def _by_entity(report):
    return {a["entity"]: a for a in report["anomalies"]}


def _levels(report):
    """session id -> (level, score) of every anomaly (the CLI triages anomalies only)."""
    return {a["session_id"]: (a["analysis"]["attack_assessment"]["level"], a["analysis"]["attack_assessment"]["score"])
            for a in report["anomalies"]}


def test_planted_contacts_on_the_demo(demo_cli):
    """WP7 acceptance: contacts 6 pairs / 59 flows, 5 / 56 in analysed sessions, one contact-only source; .40-.43 likely /
    8, .23 likely / 10, .15 possible / 3, no other level change."""
    code, out, rep, _ = demo_cli.runs["csv"]
    assert code == 2
    rows = rep["intel"]["contacts"]["rows"]
    assert (len(rows), sum(r["flows"] for r in rows)) == (6, 59)
    analysed = {x["entity"] for x in rep["intel"]["session_counts"]}  # the analysed sessions with a listed contact
    inside = [r for r in rows if r["src"] in analysed]
    assert (len(inside), sum(r["flows"] for r in inside)) == (5, 56)
    assert rep["intel"]["counts"]["contact_only_sources"] == 1
    assert [r["src"] for r in rows if r["src"] not in analysed] == ["10.10.1.16"]
    by = _by_entity(rep)
    got = {e: (a["analysis"]["attack_assessment"]["level"], a["analysis"]["attack_assessment"]["score"]) for e, a in by.items()}
    assert got == {**{b: ("likely", 8) for b in BOTS}, "10.10.1.23": ("likely", 10), "10.10.1.15": ("possible", 3)}
    assert "likely (firewall-only)" in by["10.10.1.40"]["analysis"]["attack_assessment"]["label"]
    off, on = _levels(demo_cli.runs["off"][2]), _levels(rep)
    changed = sorted(s.split("@")[0] for s in on if on[s] != off[s])
    assert changed == list(BOTS) and set(on) == set(off)
    assert "    intel: contacted 45.77.12.9 (intel.csv feed-a; permitted, 13 flows, 1MB received)" in out
    assert "Matched over: all 47,524 parsed flows" in out
    assert ("Source IPs with permitted contacts to listed addresses: 6 (5 flagged above); attempted only: 0; listed source "
            "IPs: 0; inbound: 0 addresses; common, not counted: 0 addresses") in out
    assert "Learned sessions with a listed contact: 0\n" in out


def test_low_confidence_entries_give_suspected(demo_cli):
    """WP7 acceptance (unit test): the same entries with confidence "low" give 10.10.1.40-43 suspected / 6."""
    by = _by_entity(demo_cli.runs["csv"][2])
    for b in BOTS:
        a = copy.deepcopy(by[b])
        for m in a["intel"]["matches"]:
            m["confidence"] = "low"
            for r in m["refs"]:
                r["confidence"] = "low"
        aa = heuristic_analysis(a)["attack_assessment"]
        assert (aa["level"], aa["score"]) == ("suspected", 6), b
        assert intel_lifts(a)["command_and_control"]["confidence"] == "low"


def test_a_common_listed_address_changes_nothing(demo_cli):
    """WP7 acceptance: 52.96.1.10 in the CSV is common (50 baseline sources); no level, score, context line or campaign
    changes."""
    rep3, rep4 = demo_cli.runs["csv"][2], demo_cli.runs["csv52"][2]
    assert rep4["intel"]["common"]["52.96.1.10"][0] == 50
    assert rep4["intel"]["counts"]["common_addresses"] == 1
    assert _levels(rep4) == _levels(rep3)
    a3, a4 = _by_entity(rep3), _by_entity(rep4)
    assert set(a3) == set(a4)
    for e in a3:
        for k in ("level", "score", "label", "patterns"):
            assert a4[e]["analysis"]["attack_assessment"][k] == a3[e]["analysis"]["attack_assessment"][k], (e, k)
        assert a4[e]["analysis"]["context"] == a3[e]["analysis"]["context"], e
        assert a4[e].get("campaign") == a3[e].get("campaign"), e
    assert rep4.get("campaigns") == rep3.get("campaigns")
    # it scores nothing anywhere: the 24 analysed sessions that contact it (none flagged) count it as an other listed
    # address only, and the run's counts and learned sessions are as without it
    c3, c4 = rep3["intel"]["counts"], rep4["intel"]["counts"]
    rows3 = {r["session_id"]: r for r in rep3["intel"]["session_counts"]}
    new = [r for r in rep4["intel"]["session_counts"] if r["session_id"] not in rows3]
    rows52 = [r for r in rep4["intel"]["contacts"]["rows"] if r["dst"] == "52.96.1.10"]
    assert (len(rows52), sum(r["flows"] for r in rows52)) == (42, 596)  # Appendix A: 42 pairs / 596 flows over the load
    assert len({r["entity"] for r in new}) == 24  # and 24 pairs in analysed sessions
    assert all((r["o"], r["t"], r["s"], r["n"], r["flagged"]) == (0, 0, 0, 1, False) for r in new)
    assert c4 == {**c3, "common_addresses": 1, "sessions": c3["sessions"] + len(new)}
    assert rep4["intel"]["learned_with_listed"] == rep3["intel"]["learned_with_listed"] == 0
    assert [r for r in rep4["intel"]["session_counts"] if r["session_id"] in rows3] == rep3["intel"]["session_counts"]
    hits = [h for h in rep4["intel"]["hits"] if h["addr"] == "52.96.1.10"]
    assert hits and all(h["common"] and not h["usable"] for h in hits)
    assert "common, not counted: 1 address" in demo_cli.runs["csv52"][1]


def test_learning_is_unchanged_by_intel(demo_cli):
    """WP7 acceptance: after detect --learn the stored state equals the state learned with intel off (0.4.1), and the CLI
    prints the learned-with-listed count."""
    d = demo_cli.dir
    logs = (demo_cli.live, d / "planted.log", d / "learn.log")  # learn.log: 10.10.1.11 contacts 203.0.113.78 in a clean session
    code_on, out_on, rep_on, st_on = demo_cli.run("learn-on", "--learn", "--intel-csv", d / "learn.csv", logs=logs)
    code_off, _, _, st_off = demo_cli.run("learn-off", "--learn", "--no-intel", logs=logs)
    assert code_on == code_off == 2
    for f in sorted(p.name for p in st_off.iterdir()):
        assert (st_on / f).read_bytes() == (st_off / f).read_bytes(), f
    n = rep_on["intel"]["learned_with_listed"]
    assert n == 1 and "10.10.1.11" not in _by_entity(rep_on)
    assert f"Learned sessions with a listed contact: {n} (learning is unchanged; review them in the report)" in out_on


def test_intel_off_and_builtin_projection(demo_cli):
    """WP7 acceptance: the projection of the demo report equals 0.4.1's golden with intel off and with the built-in list
    on (the demo holds no listed address: no hit, no change)."""
    from test_projection import GOLDEN, project_py
    golden = json.loads((GOLDEN / "demo_py.json").read_text())
    for name, args in (("plain-off", ("--no-intel",)), ("plain-builtin", ())):
        code, out, rep, _ = demo_cli.run(name, *args, logs=(demo_cli.live,))
        assert project_py(rep, code) == golden, name
        if args:
            assert rep["intel"]["status"] == "off" and "--- Threat intel: off ---" in out
        else:
            assert [s["status"] for s in rep["intel"]["sources"]] == ["ok", "off"]
            assert rep["intel"]["hits"] == [] and rep["intel"]["listed"] == {}
            assert all("intel" not in a for a in rep["anomalies"])


def test_intel_show_and_a_csv_without_an_ip_column(demo_cli, capsys):
    e = next(x for x in T.builtin_entries() if x["key"] == "c261455:87")
    code, out = _cli("intel", "show", "c261455:87")
    assert code == 0
    first = out.splitlines()[0].split("\t")
    assert first == ["c261455:87", e["entry"], f"IPv{e['v']}", "shared egress" if e["shared"] else "not shared"]
    assert out.splitlines()[1].startswith("List: CISA ARTEX (c261455@")
    with pytest.raises(SystemExit) as ex:
        _cli("intel", "show", "c261455:9999")
    assert ex.value.code == 1
    bad = demo_cli.dir / "bad.csv"
    bad.write_text("address,label\n203.0.113.7,x\n")
    with pytest.raises(SystemExit) as ex:
        demo_cli.run("bad", "--intel-csv", bad)
    assert ex.value.code == 1
    assert "ip" in capsys.readouterr().err


def test_baseline_popularity_reads_the_logged_spelling(tmp_path):
    """The common rule's baseline popularity (spec 3.3.2) is keyed by canonical address while the profiles keep the
    address as logged: 3 baseline sources and the run's source log 2001:DB8::7, the CSV lists 2001:db8::7, so it is
    common with 3 baseline sources (review WP7 F2)."""
    def lines(src, day, t0, n=6):
        return "".join(
            f'date={day} time=10:{i:02d}:00 eventtime={t0 + 36000 + 60 * i}000000000 tz="+0000" logid="0000000013" '
            f'type="traffic" subtype="forward" srcip={src} srcport=51000 dstip=2001:DB8::7 dstport=443 proto=6 '
            f'action="close" duration=2 sentbyte=1200 rcvdbyte=5400\n' for i in range(n))
    (tmp_path / "base.log").write_text("".join(lines(f"10.10.1.{i}", "2026-12-09", 1796774400) for i in (1, 2, 3)))
    (tmp_path / "live.log").write_text(lines("10.10.1.4", "2026-12-10", 1796860800))
    (tmp_path / "intel.csv").write_text("ip,threat_key\n2001:db8::7,feed\n")
    assert _cli("baseline", tmp_path / "base.log", "--state", tmp_path / "st")[0] == 0
    code, out = _cli("detect", tmp_path / "live.log", "--state", tmp_path / "st", "--report", tmp_path / "rep.json",
                     "--intel-csv", tmp_path / "intel.csv")
    rep = json.loads((tmp_path / "rep.json").read_text())
    assert rep["intel"]["common"] == {"2001:db8::7": [3, 1]}
    assert "common, not counted: 1 address" in out


def test_the_vector_files_are_ascii():
    """Invisible, bidi and other non-ASCII characters in a vector are written as JSON escapes (\\u200b, \\u202e), so a
    review of the file sees them; both engines read the escapes as the characters (review WP7 F3)."""
    files = sorted(FIX.glob("*.json"))
    assert files
    for p in files:
        raw = p.read_bytes()
        bad = [i for i, b in enumerate(raw) if b > 127]
        assert not bad, f"{p.name}: non-ASCII byte at offset {bad[0]}"
