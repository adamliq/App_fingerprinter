"""The built-in indicator table (CISA Sigma rule 261455 r1 v1): compile, check, the frozen ids, the wp-r18-v1 codec, and the
entries both engines share.

PyYAML is imported at module level: without it (the ``dev`` extra) this file fails to collect, so the compile tests fail
instead of being skipped.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
from contextlib import redirect_stdout
from pathlib import Path

import pytest
import yaml  # noqa: F401  (required: a missing PyYAML must fail these tests, never skip them)

from fortiprint import cli
from fortiprint.intel import LABEL, NON_GLOBAL, PREFIX, egress, table as T
from fortiprint.intel import __main__ as M
from fortiprint.intel import compile as C
from fortiprint.intel.codec import ENCODING, canon, decode_table, digest_of, encode_table, r18, table_json, table_py
from fortiprint.intel.compiled import c261455

ROOT = Path(__file__).resolve().parents[1]
RULE_DIR = ROOT / "rules" / "sigma" / "cisa" / "261455"
RULE = RULE_DIR / "CISA_SIGMA_261455_r1v1_ARTEX_TLP_CLEAR.txt"
PROV = json.loads((RULE_DIR / "provenance.json").read_text(encoding="utf-8"))
FIXTURE = json.loads((ROOT / "tests" / "fixtures" / "intel" / "c261455_ids.json").read_text(encoding="utf-8"))
JS_JSON = ROOT / "splunk_app" / "src" / "engine" / "generated" / "intel_c261455.json"
NODE = shutil.which("node")


def _compile(rule_bytes: bytes, ids=None) -> dict:
    """compile_rule with a provenance that matches the (changed) bytes."""
    return C.compile_rule(rule_bytes, dict(PROV, sha256=hashlib.sha256(rule_bytes).hexdigest()), ids)


def test_check_exits_0_and_a_recompile_is_byte_identical():
    r = subprocess.run([sys.executable, "-m", "fortiprint.intel", "check"], cwd=ROOT, capture_output=True, text=True)
    assert (r.returncode, r.stdout, r.stderr) == (0, "ok\n", "")
    t = C.compile_dir(RULE_DIR)
    outs = C.outputs(t)
    assert sorted(p.relative_to(ROOT).as_posix() for p in outs) == [
        "fortiprint/intel/compiled/c261455.py", "splunk_app/src/engine/generated/intel_c261455.json"]
    for p, text in outs.items():
        assert p.read_text(encoding="utf-8") == text, p
    assert C.outputs(C.compile_dir(RULE_DIR)) == outs  # deterministic


def test_209_indicators_frozen_ids_and_shared_egress():
    t = c261455.TABLE
    inds = t["indicators"]
    assert len(inds) == 209
    assert [i["id"] for i in inds] == [f"c261455:{n}" for n in range(87, 296)]
    assert [[i["id"], i["value"]] for i in inds] == FIXTURE["pairs"]
    assert FIXTURE["prefix"] == PREFIX == t["prefix"] == "c261455"
    assert FIXTURE["rule_sha256"] == PROV["sha256"] == t["provenance"]["sha256"] == hashlib.sha256(RULE.read_bytes()).hexdigest()
    assert [i["id"] for i in inds if i["shared_egress"]] == ["c261455:131", "c261455:138", "c261455:139", "c261455:140"]
    assert all(i["shared_egress"] is egress.is_shared(i["value"]) for i in inds)
    assert sum(i["version"] == 4 for i in inds) == 207 and sum(i["version"] == 6 for i in inds) == 2
    assert t["format"] == 1 and t["confidence"] == "low"
    assert t["egress"] == list(egress.EGRESS) and len(t["egress"]) == 7
    assert t["not_observable"] == C.NOT_OBSERVABLE
    assert sorted(t) == ["confidence", "egress", "format", "indicators", "not_observable", "prefix", "provenance", "rule"]
    assert sorted(t["provenance"]) == sorted(C.PROVENANCE_KEYS) and sorted(t["rule"]) == sorted(C.RULE_KEYS)
    assert t["rule"]["incident"] == "261455.r1.v1" and t["rule"]["tlp"] == "CLEAR"
    assert c261455.TEXT.isascii() and "http" not in c261455.TEXT  # every string ASCII; no URL in the table
    # the addresses are numbered after the 86 values of the two hash lists (65 + 21)
    lists = C.keyword_lists(C.load_rule(RULE.read_text(encoding="utf-8")))
    names = [n for n, _ in lists]
    assert names[:3] == ["keywords_sha256", "keywords_md5", "keywords_ips"]
    assert [len(v) for _, v in lists[:2]] == [65, 21] and len(lists[2][1]) == 209


def test_values_before_the_addresses_must_not_change():
    rule = RULE.read_bytes()
    extra = rule.replace(b"    keywords_md5:\n", b"    keywords_md5:\n        - '0123456789abcdef0123456789abcdef'\n", 1)
    assert extra != rule
    with pytest.raises(ValueError, match="the ids would shift"):
        _compile(extra)
    with pytest.raises(ValueError, match="differs from provenance.json"):
        C.compile_rule(rule + b"\n", PROV)


def test_the_ids_must_equal_the_frozen_pairs():
    pairs = [list(p) for p in FIXTURE["pairs"]]
    assert [[i["id"], i["value"]] for i in C.compile_rule(RULE.read_bytes(), PROV, pairs)["indicators"]] == pairs
    pairs[5][0] = "c261455:999"
    with pytest.raises(ValueError, match="differ from the frozen ids"):
        C.compile_rule(RULE.read_bytes(), PROV, pairs)


@pytest.mark.parametrize("value, problem", [
    ("10.20.30.40", "private or reserved"),
    ("38.244.050.120", "not an address"),
    ("38.244.50.0/24", "range"),
    ("101.53.80.20", "listed twice"),
    ("fe80::1", "private or reserved"),
    ("2001:DB8::1", "not in canonical form"),
    ("2001:0db8::1", "not in canonical form"),
    ("::ffff:198.51.100.1", "IPv4-mapped"),
])
def test_a_bad_value_fails_the_compile(value, problem):
    rule = RULE.read_bytes().replace(b"'38.244.50.120'", f"'{value}'".encode(), 1)
    with pytest.raises(ValueError, match=problem):
        _compile(rule)


@pytest.mark.parametrize("value, problem", [
    ("203.0.113.9", None), ("198.51.100.1", None), ("2001:db8::1", None), ("8.8.4.4", None),
    (" 203.0.113.9", "whitespace"), ("203.0.113.9%1", "zone id"), ("[2001:db8::1]", "brackets"), ("fe80::1%eth0", "zone id"),
    ("203.0.113.9:80", "not an address"), ("", "not an address"), (None, "not an address"), ("127.0.0.1", "private or reserved"),
    ("100.64.0.1", "private or reserved"), ("224.0.0.1", "private or reserved"), ("::1", "private or reserved"),
    ("fd00::1", "private or reserved"), ("ff02::1", "private or reserved"), ("0.1.2.3", "private or reserved"),
])
def test_check_address(value, problem):
    if problem is None:
        assert str(C.check_address(value)) == value
    else:
        with pytest.raises(ValueError, match=problem):
            C.check_address(value)
    assert len(NON_GLOBAL) == 14


def test_codec_round_trip_and_the_committed_outputs():
    t = c261455.TABLE
    assert canon(t) == c261455.TEXT
    assert hashlib.sha256(c261455.TEXT.encode("utf-8")).hexdigest() == c261455.DIGEST == digest_of(t)
    w = json.loads(JS_JSON.read_text(encoding="utf-8"))
    assert sorted(w) == ["digest", "encoding", "prefix", "table"]
    assert (w["encoding"], w["prefix"], w["digest"]) == (ENCODING, "c261455", c261455.DIGEST)
    assert decode_table(w) == t
    assert decode_table(encode_table(t)) == t
    assert table_json(t) == JS_JSON.read_text(encoding="utf-8")
    assert table_py(t) == (ROOT / "fortiprint" / "intel" / "compiled" / "c261455.py").read_text(encoding="utf-8")
    assert r18("c261455:87") == "23:009617p" and r18("203.0.113.9") == "4~866~5~857"
    for s in ("", "Hello, World. ~ 0123456789", "2001:db8::1", "x\u00e9\u4e2d\U0001f600y"):
        assert r18(r18(s)) == s and len(r18(s)) == len(s)
    with pytest.raises(ValueError, match="unknown intel table encoding"):
        decode_table(dict(w, encoding="plain"))
    bad = json.loads(JS_JSON.read_text(encoding="utf-8"))
    bad["table"]["indicators"][0]["value"] = r18("203.0.113.9")
    with pytest.raises(ValueError, match="does not hash to its digest"):
        decode_table(bad)


def test_check_reports_a_flipped_shared_flag_and_changed_ids(monkeypatch, tmp_path):
    # a browser copy whose flag for c261455:131 is flipped (re-encoded, so it decodes with its own digest)
    t = json.loads(json.dumps(c261455.TABLE))
    t["indicators"][44]["shared_egress"] = False
    assert t["indicators"][44]["id"] == "c261455:131"
    (tmp_path / "intel_c261455.json").write_text(table_json(t), encoding="utf-8")
    monkeypatch.setattr(C, "JS_OUT", tmp_path)
    bad = M.check()
    assert "intel_c261455.json: c261455:131: shared_egress disagrees with egress.py" in bad
    assert f"{tmp_path / 'intel_c261455.json'} is not the compiled output (run python -m fortiprint.intel compile)" in bad
    monkeypatch.undo()
    # ids that differ from the fixture
    ids = tmp_path / "ids"
    ids.mkdir()
    fx = json.loads(json.dumps(FIXTURE))
    fx["pairs"][0][0] = "c261455:86"
    (ids / "c261455_ids.json").write_text(json.dumps(fx), encoding="utf-8")
    monkeypatch.setattr(C, "IDS", ids)
    bad = M.check()
    assert any("differ from the frozen ids" in b for b in bad), bad
    assert "compiled/c261455.py: the (id, value) pairs differ from c261455_ids.json" in bad
    monkeypatch.undo()
    # a rule whose sha256 no longer matches provenance.json
    rules = tmp_path / "rules"
    shutil.copytree(RULE_DIR, rules / "261455")
    (rules / "261455" / RULE.name).write_bytes(RULE.read_bytes() + b"\n")
    monkeypatch.setattr(C, "RULES", rules)
    bad = M.check()
    assert len(bad) == 1 and "sha256" in bad[0] and "differs from provenance.json" in bad[0]
    r = subprocess.run([sys.executable, "-m", "fortiprint.intel", "check"], cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0  # the real tree is untouched


def test_builtin_entries_table_info_and_the_list_commands(capsys):
    e = T.builtin_entries()
    assert len(e) == 209
    assert e[44] == {"source": "builtin", "label": LABEL, "key": "c261455:131", "entry": FIXTURE["pairs"][44][1], "v": 4,
                     "kind": "exact", "weight": None, "confidence": "low", "shared": True, "description": None}
    assert list(e[0]) == ["source", "label", "key", "entry", "v", "kind", "weight", "confidence", "shared", "description"]
    assert [x["key"] for x in e if x["v"] == 6] == ["c261455:196", "c261455:197"]
    assert T.table_info() == {"tag": f"c261455@{c261455.DIGEST[:12]}", "prefix": "c261455", "digest": c261455.DIGEST,
                              "incident": "261455.r1.v1", "tlp": "CLEAR", "retrieved": "2026-12-18", "indicators": 209, "shared": 4}
    assert T.tag() == T.table_info()["tag"]
    assert T.table() == c261455.TABLE and T.table() is not c261455.TABLE
    # fortiprint intel list: one line per indicator, nothing else on stdout
    out = io.StringIO()
    with redirect_stdout(out):
        assert cli.main(["intel", "list"]) == 0
    lines = out.getvalue().splitlines()
    assert len(lines) == 209
    assert lines[0] == f"c261455:87\t{FIXTURE['pairs'][0][1]}\tnot shared"
    assert lines[44] == f"c261455:131\t{FIXTURE['pairs'][44][1]}\tshared"
    r = subprocess.run([sys.executable, "-m", "fortiprint.intel", "list"], cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0 and r.stdout.splitlines() == lines
    assert r.stderr.startswith(f"# c261455@{c261455.DIGEST[:12]} CISA Sigma rule 261455.r1.v1 (TLP:CLEAR, retrieved 2026-12-18): "
                               "209 indicators, low confidence; 4 shared egress")


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_the_browser_gives_the_same_entries_and_table_info():
    js = (ROOT / "splunk_app" / "src" / "engine" / "intel_table.js").as_uri()
    code = (f'import {{ builtinEntries, builtinTableInfo }} from "{js}";'
            'process.stdout.write(JSON.stringify({entries: builtinEntries(), info: builtinTableInfo()}));')
    r = subprocess.run([NODE, "--input-type=module", "-e", code], capture_output=True, text=True, check=True)
    got = json.loads(r.stdout)
    assert got["entries"] == T.builtin_entries()
    assert got["info"] == T.table_info()


def test_packaging_vendoring_and_attribution():
    meta = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'packages = ["fortiprint", "fortiprint.intel", "fortiprint.intel.compiled"]' in meta
    assert 'dev = ["pytest", "pyyaml"]' in meta
    assert 'dependencies = ["numpy>=1.24"]' in meta  # the engine never needs PyYAML
    # provenance: the original fields, where the copy came from, and the missing upstream commit stays visible
    assert {"author", "incident", "licence", "modified", "raw_url", "ref", "retrieved", "rule_id", "sha256", "source_url", "tlp",
            "copied_from", "copied"} == set(PROV)
    assert PROV["copied_from"] == "a vendored copy with the same sha256"
    assert "commit sha not recorded" in PROV["ref"]
    notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
    credit = (ROOT / "splunk_app" / "licenses" / "cisa-261455.txt").read_text(encoding="utf-8")
    for text in (notice, credit, PROV["licence"]):
        assert "public domain" not in text.lower() and "17 U.S.C" not in text
    for text in (notice, credit):
        assert "Indicators compiled by CISA from the sources the rule cites" in text
        assert PROV["sha256"] in text and "TLP:CLEAR" in text and "Retrieved: 2026-12-18" in text
    # the engine reads the compiled module, never the compiler (which needs PyYAML)
    r = subprocess.run([sys.executable, "-c", "import sys, fortiprint.intel.table, fortiprint.cli;"
                        "print(sorted(m for m in sys.modules if m == 'yaml' or m.endswith('intel.compile')))"],
                       cwd=ROOT, capture_output=True, text=True, check=True)
    assert r.stdout.strip() == "[]"


def test_without_pyyaml_list_works_and_compile_and_check_say_what_is_missing(tmp_path):
    shim = tmp_path / "noyaml"
    shim.mkdir()
    (shim / "yaml.py").write_text("raise ImportError(\"No module named 'yaml'\")\n", encoding="utf-8")
    env = {"PYTHONPATH": str(shim), "PATH": "/usr/bin:/bin"}
    r = subprocess.run([sys.executable, "-m", "fortiprint.intel", "list"], cwd=ROOT, capture_output=True, text=True, env=env)
    assert r.returncode == 0 and len(r.stdout.splitlines()) == 209
    for cmd in ("check", "compile"):
        r = subprocess.run([sys.executable, "-m", "fortiprint.intel", cmd], cwd=ROOT, capture_output=True, text=True, env=env)
        assert (r.returncode, r.stdout) == (1, "FAIL No module named 'yaml': compile and check need PyYAML (the dev extra: "
                                               "pip install '.[dev]')\n"), (cmd, r.stdout, r.stderr)
    assert subprocess.run([sys.executable, "-m", "fortiprint.intel", "check"], cwd=ROOT, capture_output=True).returncode == 0


# E-mail-like strings: none in the repository's files, except in the vendored CISA rule (threat indicators of its
# keywords_other list; the file is kept byte for byte, as its sha256 is the provenance, and only keywords_ips is compiled, so
# nothing of it reaches either package) and a vendor's published support contact quoted in two research notes of the
# data-model study (committed before 0.5.0). The counts are frozen, so neither exception can grow.
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
EMAIL_EXCEPTIONS = {
    "rules/sigma/cisa/261455/CISA_SIGMA_261455_r1v1_ARTEX_TLP_CLEAR.txt": 9,
    "splunk_app/stress/results/cim_datamodel/workflow/research_addon.json": 1,
    "splunk_app/stress/results/cim_datamodel/workflow/verify_research.json": 2,
}


def _repository_files() -> list[str]:
    """The files git tracks or would add (git ls-files: tracked and untracked, without the ignored ones); without git, a walk
    that leaves out .git, node_modules, dist and caches."""
    try:
        out = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=ROOT,
                             capture_output=True, check=True).stdout
        return sorted(x.decode("utf-8") for x in out.split(b"\0") if x)
    except (OSError, subprocess.CalledProcessError):
        found = []
        for d, dirs, names in os.walk(ROOT):
            dirs[:] = [x for x in dirs if x not in {".git", "node_modules", "dist", "__pycache__", ".pytest_cache"}]
            found += [(Path(d) / n).relative_to(ROOT).as_posix() for n in names]
        return sorted(found)


def test_no_email_address_in_the_repository_except_the_vendored_rule():
    at = "@"  # (so that this file holds no address itself)
    assert EMAIL.findall(f"seen from x.y-z{at}mail.example.org, not from pkg{at}1.2.3, {at}types/node or a{at}b") == [
        f"x.y-z{at}mail.example.org"]
    files = _repository_files()
    assert "tests/test_intel_table.py" in files and len(files) > 100
    counts = {}
    for rel in files:
        try:
            data = (ROOT / rel).read_bytes()
        except OSError:  # listed by git but deleted in the working tree
            continue
        if b"\0" in data:  # binary (images, packages)
            continue
        n = len(EMAIL.findall(data.decode("utf-8", errors="replace")))
        if n:
            counts[rel] = n
    assert counts == EMAIL_EXCEPTIONS

