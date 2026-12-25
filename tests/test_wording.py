"""The retired-wording check (spec D19): docs, code and tests must not use the retired triage and
attribution terms of spec D19, except in the places that still need them: the disclaimers that a
finding is never a confirmed one, the paths that show runs made by an older version, and the help
text that says the blocked share is not the framework's ratio of that name.

The terms are written below as adjacent string literals, so that this file does not match its own
check, or the spec's grep."""
import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# the spec's grep pattern, one alternative per entry
TERMS = (
    "likely" "_malicious", "confirmed" " compromise", "risk" "_score", "risk" " score", "BOT," " SCRIPT", "T10" "78",
    "Lateral admin-protocol" " fan-out", "AI" " triage", "context" "-aware", "AI" " analyst", "stolen" " credentials",
    "compromised" " hosts", "detects" " compromised", "credential" ".spray", "deny" " ratio", "denied" "_admin",
    "after" "_deny", "Repeated" " denied", "Denied" " admin",
)
RETIRED = re.compile("|".join(TERMS), re.I)
SUFFIXES = {".py", ".js", ".jsx", ".mjs", ".md", ".conf"}
SKIP_DIRS = {".git", "node_modules", "dist", "__pycache__"}
SKIP_PATHS = ("splunk_app/stress/results/", "splunk_app/fortiprint/appserver/static/pages/")

CONFIRMED = "confirmed" " compromise"
DISCLAIMER = re.compile(r"\b(never|not) a " + CONFIRMED, re.I)
LEGACY_TERMS = {"risk" "_score", "risk" " score", "likely" "_malicious"}
RATIO = "deny" " ratio"
BLOCKED_HELP = re.compile(r"\bframework\W?s " + RATIO, re.I)

# where the old triage (verdict and score) of runs made by 0.3.0 is still read or shown
LEGACY_RUN_FILES = {"splunk_app/src/ui/components.jsx", "splunk_app/src/ui/views/anomalies.jsx",
                    "splunk_app/src/ui/views/overview.jsx", "splunk_app/src/ui/triage.js",
                    "splunk_app/src/worker/host.js", "splunk_app/src/worker/formats.js"}
BLOCKED_HELP_FILES = {"splunk_app/src/ui/triage.js"}


def _is_test(rel: str) -> bool:
    return rel.startswith("tests/") or rel.startswith("splunk_app/test/")


def _allowed(rel: str, term: str, joined: str) -> bool:
    t = term.lower()
    if t == CONFIRMED:
        # a disclaimer, possibly split over two lines of a string literal
        return DISCLAIMER.search(joined) is not None
    if t in LEGACY_TERMS:
        return rel in LEGACY_RUN_FILES or _is_test(rel)
    if t == RATIO:
        return (rel in BLOCKED_HELP_FILES or _is_test(rel)) and BLOCKED_HELP.search(joined) is not None
    return False


def _hits():
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            path = Path(dirpath) / name
            if path.suffix not in SUFFIXES:
                continue
            rel = path.relative_to(ROOT).as_posix()
            if rel.startswith(SKIP_PATHS):
                continue
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            for i, line in enumerate(lines):
                for m in RETIRED.finditer(line):
                    prev = lines[i - 1] if i else ""
                    joined = re.sub(r"[\"'`+\s]+", " ", f"{prev} {line}")
                    yield rel, i + 1, m.group(0), joined, line.strip()


def test_no_retired_wording():
    bad = [f"{rel}:{n}: {term!r} in {text}" for rel, n, term, joined, text in _hits() if not _allowed(rel, term, joined)]
    assert not bad, "retired wording:\n" + "\n".join(bad)

