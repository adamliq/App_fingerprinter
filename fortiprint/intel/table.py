"""The built-in indicator table (CISA Sigma rule 261455 r1 v1), as the engine uses it.

``builtin_entries()`` gives one entry per indicator in the entry model both engines share (the browser's
splunk_app/src/engine/intel_table.js returns the same JSON): ``{source "builtin", label "CISA ARTEX", key (the id),
entry (the address), v 4|6, kind "exact", weight None, confidence "low", shared (shared egress), description None}``.
``table_info()`` is what a run records about the table it was scored with. Reads only the compiled module, never
the compiler, so it needs no PyYAML.
"""
from __future__ import annotations

import json

from . import LABEL
from .compiled.c261455 import DIGEST, TABLE


def table() -> dict:
    """The table (a fresh copy: callers may change it)."""
    return json.loads(json.dumps(TABLE))


def tag() -> str:
    """'c261455@<digest12>'."""
    return f"{TABLE['prefix']}@{DIGEST[:12]}"


def table_info() -> dict:
    """{tag, prefix, digest, incident, tlp, retrieved, indicators (count), shared (count of shared egress addresses)}."""
    inds = TABLE["indicators"]
    return {"tag": tag(), "prefix": TABLE["prefix"], "digest": DIGEST, "incident": TABLE["rule"]["incident"],
            "tlp": TABLE["rule"]["tlp"], "retrieved": TABLE["provenance"]["retrieved"], "indicators": len(inds),
            "shared": sum(1 for i in inds if i["shared_egress"])}


def builtin_entries() -> list[dict]:
    """One exact entry per indicator, in id order."""
    return [{"source": "builtin", "label": LABEL, "key": i["id"], "entry": i["value"], "v": i["version"], "kind": "exact",
             "weight": None, "confidence": TABLE["confidence"], "shared": i["shared_egress"], "description": None}
            for i in TABLE["indicators"]]


def list_lines() -> list[str]:
    """`fortiprint intel list`: id, address, and whether the address is shared egress (tab-separated, one per indicator)."""
    return [f"{i['id']}\t{i['value']}\t{'shared' if i['shared_egress'] else 'not shared'}" for i in TABLE["indicators"]]
