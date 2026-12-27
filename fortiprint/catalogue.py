"""The detection catalogue: what FortiPrint looks for in FortiGate traffic logs, what it covers only partly and what
the logs cannot show. One data file, catalogue.json (package data); the browser app carries a byte copy
(splunk_app/src/engine/generated/catalogue.json; a test in each suite checks the two are identical).

Rows: {id, title, kind (detection | signal | intel | gap), coverage (covered | partly | not covered | not checked),
signal (the signal kind or None), rule, patterns (the pattern keys it feeds), config (the settings it reads), note}.
signal_ids maps each signal kind to its row id; pattern_gaps maps a pattern key to the GAP rows of what traffic logs
cannot show about it; routine_patterns are the patterns that are routine more often than not (they lead no view).
Ids are display data: they are never stored with signals, so fingerprints and vectors do not depend on them. Ids are
never reused.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

PATH = Path(__file__).with_name("catalogue.json")
COVERAGE = ("covered", "partly", "not covered", "not checked")


@lru_cache(maxsize=1)
def _load() -> dict:
    return json.loads(PATH.read_text(encoding="utf-8"))


def catalogue() -> dict:
    """The catalogue (a fresh copy: callers may change it)."""
    return json.loads(json.dumps(_load()))


def routine_patterns() -> tuple[str, ...]:
    return tuple(_load()["routine_patterns"])


def pattern_gaps(key: str) -> list[dict]:
    """The GAP rows of what traffic logs cannot show about a pattern."""
    ids = _load()["pattern_gaps"].get(key, [])
    by_id = {r["id"]: r for r in _load()["rows"]}
    return [by_id[i] for i in ids]


def rows_for_pattern(key: str) -> list[str]:
    """The ids of the rows that feed a pattern."""
    return [r["id"] for r in _load()["rows"] if key in r["patterns"]]


def markdown() -> str:
    """The catalogue as a Markdown document (fortiprint catalogue --markdown)."""
    cat = _load()
    out = ["# FortiPrint detection catalogue", "",
           "What FortiPrint looks for in FortiGate traffic logs, what it covers only in part, and what traffic logs "
           "cannot show. Generated from fortiprint/catalogue.json by `fortiprint catalogue --markdown`.", "",
           "| Id | Title | Kind | Coverage | Signal or rule | Feeds pattern | Settings | Note |",
           "|---|---|---|---|---|---|---|---|"]
    cell = lambda s: (s or "").replace("|", "\\|")  # noqa: E731
    for r in cat["rows"]:
        sig = f"`{r['signal']}`" if r["signal"] else cell(r["rule"]) or "-"
        out.append(f"| {r['id']} | {cell(r['title'])} | {r['kind']} | {r['coverage']} | {sig} | "
                   f"{', '.join(r['patterns']) or '-'} | {', '.join(r['config']) or '-'} | {cell(r['note']) or '-'} |")
    counts = {c: sum(r["coverage"] == c for r in cat["rows"]) for c in COVERAGE}
    out += ["", f"{counts['covered']} covered, {counts['partly']} partly, {counts['not covered']} not covered, "
                f"{counts['not checked']} not checked.", "",
            "Not visible in traffic logs, by pattern:", ""]
    for k, ids in cat["pattern_gaps"].items():
        out.append(f"- {k}: {', '.join(ids)}")
    out += ["", f"Routine patterns (shown, never leading a view): {', '.join(cat['routine_patterns'])}.", ""]
    return "\n".join(out)
