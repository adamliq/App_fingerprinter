"""``python -m fortiprint.intel compile | check | list``

compile  recompile the vendored rule (rules/sigma/cisa/*) and write fortiprint/intel/compiled/<prefix>.py and
         splunk_app/src/engine/generated/intel_<prefix>.json (development only: needs PyYAML, the dev extra)
check    the rule's sha256 equals provenance.json; a recompile is byte-identical to both committed outputs; every
         shared_egress flag agrees with egress.py; every value is one canonical global address; the (id, value) pairs
         equal the frozen ids (tests/fixtures/intel/<prefix>_ids.json). Prints FAIL lines and exits 1 on any failure.
list     the built-in table: one line per indicator (id, address, shared or not shared); the table's tag goes to stderr
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys


def cmd_compile(_a) -> int:
    from . import compile as C
    from .codec import tag_of
    dirs = C.rule_dirs()
    if not dirs:
        print(f"no vendored rules in {C.RULES}", file=sys.stderr)
        return 1
    for d in dirs:
        try:
            t = C.compile_dir(d)
        except ImportError as e:
            return _needs_yaml(e)
        for p, text in C.outputs(t).items():
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8", newline="\n")
            print(f"wrote {_shown(p, C.ROOT)}")
        shared = [i["id"] for i in t["indicators"] if i["shared_egress"]]
        print(f"{tag_of(t)}: {len(t['indicators'])} indicators ({t['indicators'][0]['id']} ... "
              f"{t['indicators'][-1]['id']}), shared egress {', '.join(shared) or 'none'}")
    return 0


def _shown(p, root) -> str:
    """A path relative to the repository when it is inside it."""
    try:
        return p.relative_to(root).as_posix()
    except ValueError:
        return str(p)


def check() -> list[str]:
    """The check's failures (empty: all good)."""
    import importlib

    from . import compile as C, egress
    from .codec import decode_table
    bad = []
    dirs = C.rule_dirs()
    if not dirs:
        return [f"no vendored rules in {C.RULES}"]
    for d in dirs:
        try:
            rule = C.rule_file(d)
            prov = json.loads((d / "provenance.json").read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            bad.append(f"{d.name}: {e}")
            continue
        sha = hashlib.sha256(rule.read_bytes()).hexdigest()
        if sha != prov.get("sha256"):
            bad.append(f"{rule.name}: sha256 {sha} differs from provenance.json {prov.get('sha256')}")
            continue
        prefix = "c" + d.name
        try:
            ids = C.read_ids(prefix)
        except ValueError as e:
            bad.append(str(e))
            ids = None
        try:
            t = C.compile_rule(rule.read_bytes(), prov, ids)
        except ValueError as e:
            bad.append(f"{d.name}: {e}")
            t = None
        if t is not None:
            for p, text in C.outputs(t).items():
                cur = p.read_text(encoding="utf-8") if p.exists() else None
                if cur != text:
                    bad.append(f"{_shown(p, C.ROOT)} is not the compiled output (run python -m fortiprint.intel compile)")
        # the committed tables themselves: what the engines load
        committed = []
        try:
            mod = importlib.import_module(f".compiled.{prefix}", __package__)
            if hashlib.sha256(mod.TEXT.encode("utf-8")).hexdigest() != mod.DIGEST:
                bad.append(f"compiled/{prefix}.py: TEXT does not hash to DIGEST")
            committed.append((f"compiled/{prefix}.py", mod.TABLE))
        except Exception as e:  # a broken generated module is a failure to report, not a crash
            bad.append(f"compiled/{prefix}.py does not load: {e}")
        js = C.JS_OUT / f"intel_{prefix}.json"
        try:
            committed.append((js.name, decode_table(json.loads(js.read_text(encoding="utf-8")))))
        except (OSError, ValueError, KeyError, TypeError) as e:
            bad.append(f"{js.name} does not decode: {e}")
        for where, tab in committed:
            for i in tab.get("indicators", []):
                try:
                    C.check_address(i.get("value"))
                except ValueError as e:
                    bad.append(f"{where}: {i.get('id')}: {e}")
                    continue
                if i.get("shared_egress") is not egress.is_shared(i["value"]):
                    bad.append(f"{where}: {i.get('id')}: shared_egress disagrees with egress.py")
            if ids is not None and [[i.get("id"), i.get("value")] for i in tab.get("indicators", [])] != ids:
                bad.append(f"{where}: the (id, value) pairs differ from {prefix}_ids.json")
    return bad


def _needs_yaml(e: ImportError) -> int:
    print(f"FAIL {e}: compile and check need PyYAML (the dev extra: pip install '.[dev]')")
    return 1


def cmd_check(_a) -> int:
    try:
        bad = check()
    except ImportError as e:
        return _needs_yaml(e)
    for b in bad:
        print("FAIL", b)
    if not bad:
        print("ok")
    return 1 if bad else 0


def cmd_list(_a) -> int:
    from .table import list_lines, table_info
    info = table_info()
    print(f"# {info['tag']} CISA Sigma rule {info['incident']} (TLP:{info['tlp']}, retrieved {info['retrieved']}): "
          f"{info['indicators']} indicators, low confidence; {info['shared']} shared egress", file=sys.stderr)
    for line in list_lines():
        print(line)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m fortiprint.intel", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("compile", help="recompile the vendored rule and write both outputs").set_defaults(fn=cmd_compile)
    sub.add_parser("check", help="verify sha256, outputs, shared flags, values and frozen ids").set_defaults(fn=cmd_check)
    sub.add_parser("list", help="the built-in table: id, address, shared").set_defaults(fn=cmd_list)
    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
