"""The opt-in inbound scenario of the two log generators (0.5.0; the user's answer "full external rows").

`fortiprint synth --inbound` and `splunk_app/stress/gen.mjs --inbound` add inbound traffic from external source IPs (clients
of a published service on the baseline days; two scans, a brute-force-like burst, returning clients and a new client in a
known /24 on the live day), which FortiPrint analyses only with Sources "all".

- Off by default, and then byte for byte what 0.4.1 wrote: the SHA-256 below are of the outputs of the generators of
  commit 1e13be0 (unchanged since 0.4.1), so the 0.4.1 projection goldens (tests/test_projection.py) and the documented
  stress numbers (splunk_app/stress/README.md) keep their data.
- On, it only adds lines: every other line is as without it (the lines left after the inbound ones are taken out hash to
  the default output), and what it adds agrees with the truth it writes (truth.json; gen.mjs --truth).

The baseline classes of the four kinds of external source are asserted through the worker in
splunk_app/test/inbound.test.mjs (Threat IPs is worker-only).
"""
import hashlib
import ipaddress
import json
import shutil
import subprocess
from collections import defaultdict
from pathlib import Path

import pytest

from fortiprint import cli
from fortiprint import synth
from fortiprint.config import Config
from fortiprint.engine import to_aggs
from fortiprint.parser import parse_kv_line, parse_line
from fortiprint.sessionize import sessionize

ROOT = Path(__file__).resolve().parents[1]
GEN = ROOT / "splunk_app" / "stress" / "gen.mjs"
NODE = shutil.which("node")

# `fortiprint synth` (seed 7) as 0.4.1 wrote it
SYNTH_SHA = {"baseline.log": "4fd7a50195f2780c0aa693b5a8462fb68048312ec50d82c8b83b3cd5dbfd907d",
             "live.log": "6bc6310c6bf185014f7347892cf2e33785572628e3171da0c718a8b7fade8c59"}
# gen.mjs with the projection test's gen300 settings, as 0.4.1 wrote it (the live day with --attacks --truth)
GEN_ARGS = ["--hosts", "300", "--events", "120000", "--seed", "gen300"]
GEN_SHA = {"2026-11-02.log": "9c15d4a1a57e24f1017fd4c15fc96e5ff8044fd9504cf0fa7d424ec4b24967b5",
           "2026-11-03.log": "6c2de5e60767404b74febd887dd62c3cda29b7a814af0a1b7c89b8f4388e77b2",
           "2026-11-04.log": "71e7ae4cd97f7ad654961d3aedd2e00e15241919e16b7435646b442d89acc5a5",
           "2026-11-07.log": "7919cee2da9853258dad7041f6caa1186bebe125c56e2b94e9b88c72183abcdc",
           "truth.json": "30ca50e244592272b158d26a6dc93dff76f14c1d42c8770a669958c2d8c1c931"}

INBOUND = 'srcintfrole="wan"'  # an inbound line (from the internet); no other line has it


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def text_sha(lines: list[str]) -> str:
    return hashlib.sha256(("\n".join(lines) + "\n").encode()).hexdigest()


def gen(*args) -> None:
    subprocess.run([NODE, str(GEN), *map(str, args)], check=True, capture_output=True)


def _internal(ip: str) -> bool:
    return ipaddress.ip_address(ip) in ipaddress.ip_network("10.0.0.0/8")


def _net24(ip: str) -> str:
    return str(ipaddress.ip_network(f"{ip}/24", strict=False))


def _split(path: Path) -> tuple[list[str], list[str]]:
    """A log's lines: (the other lines, the inbound lines)."""
    lines = path.read_text().splitlines()
    return [x for x in lines if INBOUND not in x], [x for x in lines if INBOUND in x]


def _check_inbound_lines(lines: list[str]) -> None:
    """Every inbound line: from wan1 (role wan) through the inbound policy, an external source IP to an internal host."""
    for x in lines:
        r = parse_kv_line(x)
        assert (r["srcintf"], r["srcintfrole"], r["policyid"]) == ("wan1", "wan", "20"), x
        assert not _internal(r["srcip"]) and _internal(r["dstip"]), x


def _by_source(lines: list[str]) -> dict[str, list]:
    """The flows of the inbound lines (statistics and start logs are not flows: the parser skips them) by source IP."""
    out = defaultdict(list)
    for x in lines:
        f = parse_line(x)
        if f is not None:
            out[f.srcip].append(f)
    return out


def _figures(flows: list) -> dict:
    """A scenario's figures as its truth states them."""
    denied = sum(1 for f in flows if f.blocked)
    return {"flows": len(flows), "denied": denied, "permitted": len(flows) - denied,
            "targets": len({f.dstip for f in flows}),
            "services": sorted({f.service for f in flows}, key=lambda s: int(s.split("/")[0]))}


def _permitted_after_block(flows: list) -> dict:
    """Threat IPs' "permitted after a block" (spec 3.10) over one session's flows: after the first fully blocked
    (destination, service) edge, the permitted flows of edges that start later on a service not seen before it."""
    edges: dict = {}
    for f in sorted(flows, key=lambda f: f.ts):
        e = edges.setdefault((f.dstip, f.service), {"service": f.service, "first": f.ts, "flows": 0, "blocked": 0})
        e["flows"] += 1
        e["blocked"] += f.blocked
    td = min((e["first"] for e in edges.values() if e["flows"] and e["blocked"] == e["flows"]), default=None)
    if td is None:
        return {"flows": 0, "services": []}
    before = {e["service"] for e in edges.values() if e["first"] <= td}
    after = [e for e in edges.values() if e["first"] > td and e["service"] not in before and e["flows"] > e["blocked"]]
    return {"flows": sum(e["flows"] - e["blocked"] for e in after), "services": sorted({e["service"] for e in after})}


def _check_scenarios(scenarios: list[dict], live: dict[str, list], baseline_sources: set[str]) -> None:
    """Each scenario's figures from the live day's inbound flows; who is (not) in the baseline; the four kinds."""
    assert [s["kind"] for s in scenarios] == ["a", "a", "b", "c", "d"]
    assert set(live) == {h for s in scenarios for h in s["hosts"]}  # no other external source on the live day
    for s in scenarios:
        flows = [f for h in s["hosts"] for f in live[h]]
        assert {k: s[k] for k in ("flows", "denied", "permitted", "targets", "services")} == _figures(flows), s["name"]
        if s["kind"] == "c":
            assert set(s["hosts"]) <= baseline_sources and s["baseline_class"] == "returning"
        else:
            assert not set(s["hosts"]) & baseline_sources, s["name"]
        if s["kind"] == "d":
            (ip,) = s["hosts"]
            assert s["known_net"] == _net24(ip) and any(_net24(b) == s["known_net"] for b in baseline_sources)
            assert s["baseline_class"] == "new_in_known_net"
        if s["kind"] in ("a", "b"):
            assert s["baseline_class"] == "new"
            assert not any(_net24(b) == _net24(h) for h in s["hosts"] for b in baseline_sources), s["name"]
    scans = [s for s in scenarios if s["kind"] == "a"]
    assert all(s["targets"] >= 90 and s["denied"] >= s["flows"] - 1 for s in scans)  # many internal hosts, almost all denied
    (brute,) = [s for s in scenarios if s["kind"] == "b"]
    assert brute["targets"] == 1 and brute["denied"] > 0 and brute["permitted"] > 0
    assert brute["permitted_after_block"] == _permitted_after_block(live[brute["hosts"][0]]) == {"flows": 10, "services": ["22/tcp"]}


# ------------------------------------------------------------------ fortiprint synth
def test_synth_default_is_the_041_output(tmp_path):
    synth.generate(tmp_path)
    assert {p.name: sha(p) for p in tmp_path.iterdir()} == SYNTH_SHA  # the same two files, no truth.json


def test_synth_cli_option_is_off_by_default(tmp_path, monkeypatch):
    seen = []

    def fake(out, seed=7, days=10, inbound=False):
        seen.append(inbound)
        return out / "baseline.log", out / "live.log"

    monkeypatch.setattr(synth, "generate", fake)
    assert cli.main(["synth", "--out", str(tmp_path)]) in (0, None)
    assert cli.main(["synth", "--out", str(tmp_path), "--inbound"]) in (0, None)
    assert seen == [False, True]


def test_synth_default_run_over_an_inbound_run_leaves_no_stale_truth(tmp_path, capsys):
    """Logs written without --inbound over an --inbound run's: its truth.json (5 scenarios, hundreds of inbound lines) no
    longer describes them, so it goes; a truth.json that run did not write (no "inbound", or unreadable) stays."""
    out = tmp_path / "d"
    assert cli.main(["synth", "--inbound", "--out", str(out)]) in (0, None)
    assert "inbound" in json.loads((out / "truth.json").read_text())
    capsys.readouterr()
    assert cli.main(["synth", "--out", str(out)]) in (0, None)
    assert {p.name: sha(p) for p in out.iterdir()} == SYNTH_SHA  # the default output, and no truth.json
    assert f"removed {out / 'truth.json'}" in capsys.readouterr().out
    # generate() itself, and an inbound run over an inbound run: one truth.json, the new run's
    synth.generate(out, inbound=True)
    synth.generate(out, inbound=True)
    assert json.loads((out / "truth.json").read_text())["inbound"]["lines"] == {"baseline": 750, "live": 500}
    synth.generate(out)
    assert not (out / "truth.json").exists()
    # a truth.json of someone else's: left alone, and no "removed" line
    for text in ('{"note": "my own notes"}\n', "[1, 2]\n", "not json\n"):
        (out / "truth.json").write_text(text)
        assert cli.main(["synth", "--out", str(out)]) in (0, None)
        assert (out / "truth.json").read_text() == text
        assert "removed" not in capsys.readouterr().out


def test_synth_inbound_adds_lines_only_and_matches_its_truth(tmp_path):
    synth.generate(tmp_path, inbound=True)
    truth = json.loads((tmp_path / "truth.json").read_text())
    ib = truth["inbound"]
    sources = {}
    for name in ("baseline.log", "live.log"):
        other, inbound = _split(tmp_path / name)
        assert text_sha(other) == SYNTH_SHA[name], name  # every other line as without the option
        _check_inbound_lines(inbound)
        assert ib["lines"][name.split(".")[0]] == len(inbound)
        sources[name] = _by_source(inbound)
    base, live = sources["baseline.log"], sources["live.log"]
    assert set(base) == set(ib["baseline_clients"])
    # a baseline client is "returning" only with min_history (3) baseline sessions: cut as the app cuts them (Sources all)
    cfg = Config(sources="all")
    counts = defaultdict(int)
    for a in to_aggs(sessionize([f for fl in base.values() for f in fl], cfg), cfg):
        counts[a.entity] += 1
    assert all(counts[c] >= cfg.min_history for c in ib["baseline_clients"]), counts
    assert {(p["host"], p["service"]) for p in ib["published"]} == {(synth.APPSRV, "443/tcp"), (synth.BASTION, "22/tcp")}
    _check_scenarios(ib["scenarios"], live, set(base))
    # each live source is one session, all of it inside the analysed window (nothing counted after it)
    aggs = to_aggs(sessionize([f for fl in live.values() for f in fl], cfg), cfg)
    assert sorted(a.entity for a in aggs) == sorted(live)
    assert all(a.truncated == 0 for a in aggs)
    # with Sources internal (the default) none of it is analysed
    assert to_aggs(sessionize([f for fl in live.values() for f in fl], Config()), Config()) == []


# ------------------------------------------------------------------ splunk_app/stress/gen.mjs
pytestmark_node = pytest.mark.skipif(NODE is None, reason="node not installed")


@pytestmark_node
def test_gen_default_is_the_041_output(tmp_path):
    for day in ("2026-11-02", "2026-11-03", "2026-11-04"):
        gen("--day", day, *GEN_ARGS, "--out", tmp_path / f"{day}.log")
    gen("--day", "2026-11-07", *GEN_ARGS, "--attacks", "--truth", tmp_path / "truth.json", "--out", tmp_path / "2026-11-07.log")
    assert {p.name: sha(p) for p in tmp_path.iterdir()} == GEN_SHA


@pytestmark_node
def test_gen_inbound_adds_lines_only_and_matches_its_truth(tmp_path):
    days = ("2026-11-02", "2026-11-03")
    for day in days:
        gen("--day", day, *GEN_ARGS, "--inbound", "--truth", tmp_path / f"truth_{day}.json", "--out", tmp_path / f"{day}.log")
    gen("--day", "2026-11-07", *GEN_ARGS, "--attacks", "--inbound", "--truth", tmp_path / "truth.json",
        "--out", tmp_path / "2026-11-07.log")
    base: dict[str, list] = defaultdict(list)
    for day in days:
        other, inbound = _split(tmp_path / f"{day}.log")
        assert text_sha(other) == GEN_SHA[f"{day}.log"]  # every other line as without the option
        _check_inbound_lines(inbound)
        t = json.loads((tmp_path / f"truth_{day}.json").read_text())
        assert t["inbound"]["scenarios"] == [] and t["inbound"]["lines"] == len(inbound)
        by = _by_source(inbound)
        assert set(by) == set(t["inbound"]["clients"]) <= set(t["inbound"]["baseline_clients"])
        for ip, fl in by.items():
            base[ip].extend(fl)
    other, inbound = _split(tmp_path / "2026-11-07.log")
    assert text_sha(other) == GEN_SHA["2026-11-07.log"]  # every other line as without the option
    _check_inbound_lines(inbound)
    truth = json.loads((tmp_path / "truth.json").read_text())
    ib = truth.pop("inbound")
    assert ib["lines"] == len(inbound) and ib["clients"] == [h for s in ib["scenarios"] if s["kind"] == "c" for h in s["hosts"]]
    live = _by_source(inbound)
    # the rest of the truth file is the default one, with the inbound lines and flows counted in
    truth["lines"] -= len(inbound)
    truth["flows"] -= sum(len(fl) for fl in live.values())
    assert hashlib.sha256(json.dumps(truth, indent=1).encode()).hexdigest() == GEN_SHA["truth.json"]
    assert {(p["host"], p["service"]) for p in ib["published"]} == {("10.0.2.10", "443/tcp"), ("10.0.5.22", "22/tcp")}
    _check_scenarios(ib["scenarios"], live, set(base))
    # the same address plan as fortiprint synth --inbound
    assert set(ib["baseline_clients"]) == set(synth.INBOUND_CLIENTS)
    assert {h for s in ib["scenarios"] for h in s["hosts"]} == {*synth.INBOUND_SCANNERS, synth.INBOUND_BRUTE,
                                                                *synth.INBOUND_RETURNING, synth.INBOUND_KNOWN_NET}
