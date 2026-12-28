"""The LLM prompt (spec §5.9): a snapshot of build_prompt for the F1 probe with F1_approved's
annotations and one minor run warning. Regenerate after an intended change with
FORTIPRINT_UPDATE_SNAPSHOTS=1 python3 -m pytest tests/test_prompt.py, then review the diff."""
import copy
import json
import os
from pathlib import Path

from fortiprint.analyst import CONTEXT, annotate_anomaly, build_prompt, heuristic_analysis
from analyst_cases import MAJOR, MINOR, case_cfg, probe_case

SNAPSHOT = Path(__file__).parent / "fixtures" / "prompt_F1.py.txt"


def _f1_prompt(state, warnings=(MINOR,)) -> tuple[str, dict]:
    case = probe_case("F1_approved", state)
    a = case["anomaly"]
    annotate_anomaly(a, case_cfg(case), list(warnings))
    return build_prompt(a, "OUTLIER"), a


def test_prompt_snapshot(demo6):
    prompt, _ = _f1_prompt(demo6.state)
    if os.environ.get("FORTIPRINT_UPDATE_SNAPSHOTS"):
        SNAPSHOT.parent.mkdir(exist_ok=True)
        SNAPSHOT.write_text(prompt)
    assert prompt == SNAPSHOT.read_text()


def test_prompt_snapshot_with_empty_intel(demo6):
    """Threat intel attached with no match (spec 4.5): the prompt is the 0.4.1 snapshot, byte for byte, and the triage is
    unchanged."""
    prompt, a = _f1_prompt(demo6.state)
    before = heuristic_analysis(copy.deepcopy(a))
    for intel in ({"matches": [], "more": 0}, {"matches": [], "more": 3}):
        b = {**copy.deepcopy(a), "intel": intel}
        assert build_prompt(b, "OUTLIER") == SNAPSHOT.read_text(), intel
        assert heuristic_analysis(b) == before


def test_prompt_parts(demo6):
    prompt, a = _f1_prompt(demo6.state)
    head, rest = prompt.split("\n\nSESSION EVIDENCE (JSON):\n", 1)
    assert head == CONTEXT["OUTLIER"]
    body, tail = rest.split("\n\n", 1)
    evidence = json.loads(body)
    assert list(evidence) == ["session_id", "entity", "start", "types", "nn_score", "own_history_score", "cluster",
                              "signals", "fingerprint", "features", "edges_in_time_order", "annotations"]
    assert "edges" not in evidence and "end" not in evidence
    assert evidence["edges_in_time_order"] == a["edges_in_time_order"]
    assert evidence["annotations"]["run_warnings"] == [MINOR]
    assert tail == (
        "APPROVED SOURCE: 10.10.1.30 is listed as an approved source (vulnerability scanner, owner SecOps, expires "
        "2027-06-30). Still assess it; an approved source can still be compromised.\n"
        "ASSET ROLE: workstation (10.10.1.0/24).\n"
        "RUN WARNINGS (data quality):\n"
        f"- [minor] {MINOR['text']}\n\n"
        "Return your assessment in the required JSON format.")


def test_prompt_notes_variants(demo6):
    """The not-listed and expired approved-source lines; no notes without annotations."""
    case = probe_case("F1_not_listed", demo6.state)
    a = case["anomaly"]
    annotate_anomaly(a, case_cfg(case), [MAJOR])
    assert build_prompt(a).endswith(
        "\n\nAPPROVED SOURCE: 10.10.1.30 is not listed as an approved source.\n"
        "RUN WARNINGS (data quality):\n"
        f"- [major] {MAJOR['text']}\n\n"
        "Return your assessment in the required JSON format.")
    case = probe_case("F1_expired", demo6.state)
    a = case["anomaly"]
    annotate_anomaly(a, case_cfg(case), [])
    assert "\n\nAPPROVED SOURCE: the entry for 10.10.1.30/32 (vulnerability scanner, owner SecOps) expired on " \
           "2026-11-30; treat 10.10.1.30 as not approved.\n\nReturn your assessment" in build_prompt(a)
    a = probe_case("F12", demo6.state)["anomaly"]
    prompt = build_prompt(a)
    assert prompt.startswith(CONTEXT["CLUSTER"]) and "APPROVED SOURCE" not in prompt
    assert prompt.endswith("}\n\nReturn your assessment in the required JSON format.")
