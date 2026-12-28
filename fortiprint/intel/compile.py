"""Compile the vendored CISA Sigma rule into the built-in indicator table (development only; PyYAML, the ``dev`` extra).

``python -m fortiprint.intel compile`` reads ``rules/sigma/cisa/<incident>/`` (the rule file, byte for byte as CISA
publishes it, and provenance.json), checks it and writes two outputs from one in-memory table:

- ``fortiprint/intel/compiled/<prefix>.py``: DIGEST, TEXT (the canonical JSON) and TABLE, for the Python engine;
- ``splunk_app/src/engine/generated/intel_<prefix>.json``: the same table in the wp-r18-v1 text encoding (codec.py),
  for the browser engine.

Table (format 1, every string ASCII): ``{format, prefix, provenance {author, incident, retrieved, rule_id, sha256, tlp},
rule {id, title, incident, tlp, author, date, modified, level, status, falsepositives}, confidence "low",
indicators [{id, value, version, shared_egress}] (id order), egress [the ranges of egress.py], not_observable [...]}``.

Ids: every value of the rule's ``detection`` keyword lists is numbered 1-based across the lists in file order; the
table keeps ``keywords_ips``. The ids are frozen by ``tests/fixtures/intel/<prefix>_ids.json`` ([id, value] pairs, made
once); a later revision of the rule gets a new prefix, never renumbered ids. The rule text is data: nothing in it runs.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from pathlib import Path

from . import NON_GLOBAL, egress
from .codec import table_json, table_py

FORMAT = 1
ROOT = Path(__file__).resolve().parents[2]
RULES = ROOT / "rules" / "sigma" / "cisa"
PY_OUT = Path(__file__).resolve().parent / "compiled"
JS_OUT = ROOT / "splunk_app" / "src" / "engine" / "generated"
IDS = ROOT / "tests" / "fixtures" / "intel"
IP_LIST = "keywords_ips"
# the lists (and their sizes) numbered before the addresses: a parser or rule change that would shift the ids fails
BEFORE_IPS = {"c261455": (("keywords_sha256", 65), ("keywords_md5", 21))}
RULE_KEYS = ("id", "title", "incident", "tlp", "author", "date", "modified", "level", "status", "falsepositives")
PROVENANCE_KEYS = ("author", "incident", "retrieved", "rule_id", "sha256", "tlp")
NOT_OBSERVABLE = ["proxies or NAT in front of the FortiGate hide the listed address",
                  "traffic the FortiGate does not log",
                  "domains, hashes, user agents, command lines (not in traffic logs)"]
_NON_GLOBAL = tuple(ipaddress.ip_network(n) for n in NON_GLOBAL)


def check_address(v) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """A listed address as the table needs it: one address (no range, port or zone id), already in canonical form
    (IPv4 dotted decimal without leading zeros, IPv6 lower-case compressed, never IPv4-mapped) and global (outside the
    fixed NON_GLOBAL table). ValueError names what is wrong."""
    if not isinstance(v, str) or not v:
        raise ValueError(f"{v!r} is not an address")
    if v != v.strip() or any(c in v for c in "%/[]"):
        raise ValueError(f"{v!r} is not one canonical address (whitespace, zone id, range or brackets)")
    try:
        a = ipaddress.ip_address(v)
    except ValueError:
        raise ValueError(f"{v!r} is not an address") from None
    if a.version == 6 and a.ipv4_mapped is not None:
        raise ValueError(f"{v!r} is an IPv4-mapped IPv6 address")
    if (str(a) if a.version == 4 else a.compressed) != v:
        raise ValueError(f"{v!r} is not in canonical form ({a})")
    if any(a.version == n.version and a in n for n in _NON_GLOBAL):
        raise ValueError(f"{v!r} is a private or reserved address")
    return a


def _ascii(o, where="table"):
    if isinstance(o, str):
        if not o.isascii():
            raise ValueError(f"{where}: {o[:40]!r} is not ASCII")
    elif isinstance(o, list):
        for i, x in enumerate(o):
            _ascii(x, f"{where}[{i}]")
    elif isinstance(o, dict):
        for k, x in o.items():
            _ascii(x, f"{where}.{k}")
    elif not (o is None or isinstance(o, (bool, int))):
        raise ValueError(f"{where}: {o!r} is not JSON text, a number, a boolean or null")


def load_rule(text: str) -> dict:
    """The rule document: the text from the first line that starts with ``title:`` (CISA's files carry a README header
    before it), read with yaml.safe_load."""
    import yaml
    if text.startswith("title:"):
        body = text
    else:
        i = text.find("\ntitle:")
        if i < 0:
            raise ValueError("no 'title:' line")
        body = text[i + 1:]
    doc = yaml.safe_load(body)
    if not isinstance(doc, dict):
        raise ValueError("the rule is not a YAML mapping")
    return doc


def keyword_lists(doc: dict) -> list[tuple[str, list[str]]]:
    """[(list name, values)] of the rule's detection, in file order; only plain string lists are accepted."""
    det = doc.get("detection")
    if not isinstance(det, dict) or "condition" not in det:
        raise ValueError("detection has no condition")
    out = []
    for name, vals in det.items():
        if name == "condition":
            continue
        if not isinstance(vals, list) or not all(isinstance(v, str) for v in vals):
            raise ValueError(f"{name}: not a list of strings (keyword lists only)")
        out.append((str(name), list(vals)))
    return out


def read_ids(prefix: str, ids_dir: Path | None = None) -> list[list[str]]:
    """The frozen [id, value] pairs of a table."""
    p = (ids_dir or IDS) / f"{prefix}_ids.json"
    if not p.exists():
        raise ValueError(f"{p.name} is missing: the ids of {prefix} are frozen by it (create it once)")
    doc = json.loads(p.read_text(encoding="utf-8"))
    if doc.get("prefix") != prefix or not isinstance(doc.get("pairs"), list):
        raise ValueError(f"{p.name}: not the ids fixture of {prefix}")
    return [list(x) for x in doc["pairs"]]


def compile_rule(rule_bytes: bytes, provenance: dict, ids: list[list[str]] | None = None) -> dict:
    """The table (format 1) of one vendored rule file. ``ids``: the frozen [id, value] pairs it must give."""
    sha = hashlib.sha256(rule_bytes).hexdigest()
    if provenance.get("sha256") != sha:
        raise ValueError(f"rule sha256 {sha} differs from provenance.json {provenance.get('sha256')}")
    doc = load_rule(rule_bytes.decode("utf-8"))
    m = re.fullmatch(r"(\d+)\.r\d+\.v\d+", str(doc.get("incident", "")))
    if not m:
        raise ValueError(f"the rule's incident {doc.get('incident')!r} is not <number>.r<n>.v<n>")
    prefix = "c" + m.group(1)
    for k, rk in (("incident", "incident"), ("rule_id", "id"), ("tlp", "tlp"), ("author", "author")):
        if provenance.get(k) != doc.get(rk):
            raise ValueError(f"provenance.json {k} {provenance.get(k)!r} differs from the rule's {rk} {doc.get(rk)!r}")
    lists = keyword_lists(doc)
    names = [n for n, _ in lists]
    if names.count(IP_LIST) != 1:
        raise ValueError(f"the rule has {names.count(IP_LIST)} {IP_LIST} lists")
    before = tuple((n, len(v)) for n, v in lists[:names.index(IP_LIST)])
    want = BEFORE_IPS.get(prefix)
    if want is None or before != want:
        raise ValueError(f"lists before {IP_LIST}: {before}, expected {want} (the ids would shift)")
    n = 0
    inds, seen = [], set()
    for name, vals in lists:
        for v in vals:
            n += 1
            if name != IP_LIST:
                continue
            a = check_address(v)
            if v in seen:
                raise ValueError(f"{v} is listed twice")
            seen.add(v)
            inds.append({"id": f"{prefix}:{n}", "value": v, "version": a.version, "shared_egress": egress.is_shared(v)})
    if ids is not None:
        got = [[i["id"], i["value"]] for i in inds]
        if got != ids:
            diff = [(g, w) for g, w in zip(got, ids) if g != w][:3]
            raise ValueError(f"the (id, value) pairs differ from the frozen ids ({len(got)} against {len(ids)}; "
                             f"first differences {diff})")
    t = {"format": FORMAT, "prefix": prefix,
         "provenance": {k: provenance[k] for k in PROVENANCE_KEYS},
         "rule": {k: doc.get(k) for k in RULE_KEYS},
         "confidence": "low",
         "indicators": inds,
         "egress": list(egress.EGRESS),
         "not_observable": list(NOT_OBSERVABLE)}
    _ascii(t)
    return t


def rule_dirs(root: Path | None = None) -> list[Path]:
    root = root or RULES
    return sorted(p for p in root.iterdir() if p.is_dir()) if root.is_dir() else []


def rule_file(d: Path) -> Path:
    rules = sorted(p for p in d.iterdir() if p.name.startswith("CISA_SIGMA_"))
    if len(rules) != 1:
        raise ValueError(f"{d.name}: expected one CISA_SIGMA_* file, found {len(rules)}")
    return rules[0]


def compile_dir(d: Path, ids_dir: Path | None = None) -> dict:
    """The table of the vendored rule in directory d (one rule file and provenance.json), checked against its frozen ids."""
    prov = json.loads((d / "provenance.json").read_text(encoding="utf-8"))
    return compile_rule(rule_file(d).read_bytes(), prov, read_ids("c" + d.name, ids_dir))


def outputs(t: dict) -> dict[Path, str]:
    """The two generated files of a table and their text."""
    return {PY_OUT / f"{t['prefix']}.py": table_py(t), JS_OUT / f"intel_{t['prefix']}.json": table_json(t)}
