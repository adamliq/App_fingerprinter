"""docs/CATALOGUE.md is `fortiprint catalogue --markdown`, byte for byte: regenerate it when fortiprint/catalogue.json
or the Markdown writer changes (python -m fortiprint catalogue --markdown > docs/CATALOGUE.md)."""
import subprocess
import sys
from pathlib import Path

from fortiprint.catalogue import markdown

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs" / "CATALOGUE.md"


def test_catalogue_doc_is_the_generated_markdown():
    assert DOC.read_text(encoding="utf-8") == markdown(), \
        "docs/CATALOGUE.md is stale: run python -m fortiprint catalogue --markdown > docs/CATALOGUE.md"


def test_catalogue_doc_equals_the_cli_output():
    out = subprocess.run([sys.executable, "-m", "fortiprint", "catalogue", "--markdown"], cwd=ROOT, check=True,
                         capture_output=True).stdout
    assert DOC.read_bytes() == out


def test_catalogue_doc_lists_every_row_once():
    import json
    rows = json.loads((ROOT / "fortiprint" / "catalogue.json").read_text(encoding="utf-8"))["rows"]
    lines = DOC.read_text(encoding="utf-8").splitlines()
    for r in rows:
        assert sum(1 for x in lines if x.startswith(f"| {r['id']} |")) == 1, r["id"]
    assert DOC.read_bytes().isascii()
