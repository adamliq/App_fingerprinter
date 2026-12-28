"""Triage (heuristic, optional LLM): the five-part assessment of spec §5, with the expected outputs of
§5.11 on the days=6 demo and the probe sessions (tests/analyst_cases.py)."""
import json
from types import SimpleNamespace

import pytest

from fortiprint import analyst
from fortiprint.analyst import (AI_INVOLVEMENT, AI_SENTENCE, IMPACT, IMPACT_SENTENCE, NOT_CHECKED, RESPONSE_SCHEMA,
                                ClaudeAnalyst, analyse_all, annotate_anomaly, build_prompt, heuristic_analysis,
                                post_check)
from fortiprint.config import Config
from fortiprint.engine import detect
from analyst_cases import MAJOR, MINOR, PROBES, case_cfg, probe_case, run_case, variant_cases

LIMIT = "Does not identify who created or controlled the tool."
GOOD = ["Enough history and flows, and no warnings for this run."]
T1046 = "T1046 Network Service Discovery (possible)"
T1071 = "T1071 Application Layer Protocol (possible command-and-control)"
H = "10.10.1.30"
F1_EXEC = ["Machine-speed fan-out: 21 distinct internal peers within 10s", "Systematic scanning: 250 hosts on 445/tcp",
           "Sequential target order: 100% of consecutive new destinations are numerically adjacent.", LIMIT]
OUTLIER = "OUTLIER: nearest baseline similarity 0.620; unusual is not the same as malicious."
TAIL = f" {IMPACT_SENTENCE} {AI_SENTENCE}"


def action(n: int, entity: str = H, svcs: str = "", owner: str = "", purpose: str = "") -> str:
    """Recommended action n of spec §5.7."""
    return {
        1: f"Identify the device and user behind {entity} at the session start (DHCP, VPN, NAC, AD or FSSO logs): an IP "
           "address is not a person or device.",
        2: f"Check whether {entity} is an authorised scanner, monitoring or management tool; if not, look for scanning tools "
           "on it (EDR).",
        3: "Review authentication and remote-access logs on the contacted servers: the firewall shows permitted or blocked "
           "connections, not logons.",
        4: f"Review authentication logs for {svcs} on the destinations: the firewall permitted the connections but does not "
           "show whether a logon succeeded.",
        5: "Review authentication logs on the destinations for repeated or failed logons; firewall traffic alone does not "
           "reveal failed logins.",
        6: "Validate the periodic destinations against DNS, proxy, endpoint and threat-intelligence data before blocking them.",
        7: "Compare the transfer with backups and approved business transfers; firewall logs do not show data contents.",
        8: f"Find the process on {entity} that keeps retrying the blocked destination: often a misconfiguration, sometimes "
           "blocked command-and-control.",
        9: "Find the common scheduler, deployment or management mechanism across the clustered source IPs (GPO, scheduled "
           "task, RMM); the cluster does not show who controls it.",
        10: f"Confirm with {owner} that this activity matches the approved purpose ({purpose}); an approved source can still "
            "be compromised.",
        11: f"Let the baseline collect more history for {entity} before relying on novelty signals.",
    }[n]


@pytest.fixture(scope="module")
def demo_report(demo6):
    return analyse_all(detect(demo6.live_aggs, demo6.state))


@pytest.fixture(scope="module")
def probes(demo6):
    return {name: run_case(probe_case(name, demo6.state)) for name in PROBES}


def _check_five_parts(an: dict) -> None:
    assert list(an) == ["format", "backend", "summary", "attack_assessment", "execution", "evidence_quality", "impact",
                        "ai_involvement", "context", "attack_techniques", "recommended_actions"]
    assert (an["format"], an["backend"], an["impact"], an["ai_involvement"]) == (2, "heuristic", IMPACT, AI_INVOLVEMENT)
    assert an["evidence_quality"]["not_checked"] == NOT_CHECKED
    assert an["summary"].endswith(TAIL)


def test_demo_bots(demo_report):
    by = {a["entity"]: a for a in demo_report["anomalies"]}
    bots = ["10.10.1.40", "10.10.1.41", "10.10.1.42", "10.10.1.43"]
    for h in bots:
        a, an = by[h], by[h]["analysis"]
        _check_five_parts(an)
        aa = an["attack_assessment"]
        assert (aa["level"], aa["score"]) == ("suspected", 6)
        assert aa["label"] == "suspected: possible command-and-control and possible new management-service access"
        assert [(p["key"], p["name"], p["qualifier"], p["evidence"], p["validate"]) for p in aa["patterns"]] == [
            ("command_and_control", "possible command-and-control", "possible",
             ["Metronomic periodic connections: 45.77.12.9 8443/tcp every 60s (cv 0.01 over 12 intervals)",
              "External peers no host in the baseline has used: 45.77.12.9"],
             "Validate against DNS, endpoint, proxy or threat-intelligence data."),
            ("management_service_access", "possible new management-service access", "possible",
             ["New admin service permitted for this source IP: 5985/tcp (WinRM port)"],
             "Ports suggest services: confirm with application identification and host logs.")]
        assert an["execution"] == {"class": "likely_scripted", "label": "Likely scripted automation", "reasons": [
            "Regular timing: 45.77.12.9 8443/tcp every 60s (cv 0.01 over 12 intervals)",
            "Near-identical sessions from 4 source IPs (similarity 0.988–1.000): consistent with one tool, script or "
            "schedule, sanctioned or not.", LIMIT], "adaptive_note": ""}
        assert an["evidence_quality"]["rating"] == "good" and an["evidence_quality"]["reasons"] == GOOD
        assert an["attack_techniques"] == [T1071]
        assert an["recommended_actions"] == [action(1, h), action(3), action(4, svcs="5985/tcp"), action(6), action(9)]
        nn = {"10.10.1.40": "0.536", "10.10.1.41": "0.534", "10.10.1.42": "0.536", "10.10.1.43": "0.534"}[h]
        assert an["context"] == [
            "CLUSTER C1: near-identical to sessions from 4 source IPs in this run; consistent with automation, sanctioned "
            "or not; the operator cannot be determined from firewall logs.",
            f"OUTLIER: nearest baseline similarity {nn}; unusual is not the same as malicious."]
        assert a["nn_score"] == {"10.10.1.40": 0.5363, "10.10.1.41": 0.5342, "10.10.1.42": 0.5363, "10.10.1.43": 0.5342}[h]
    assert by["10.10.1.40"]["analysis"]["summary"] == (
        "Likely automated network activity from 10.10.1.40 targeting 4 IPs and 5 services. Attack assessment: suspected: "
        "possible command-and-control and possible new management-service access. Evidence: Metronomic periodic "
        "connections: 45.77.12.9 8443/tcp every 60s (cv 0.01 over 12 intervals); External peers no host in the baseline "
        "has used: 45.77.12.9; New admin service permitted for this source IP: 5985/tcp (WinRM port). Impact is "
        "unconfirmed: not established by firewall logs. AI involvement is unconfirmed.")


def test_demo_compromised_workstation(demo_report):
    a = next(x for x in demo_report["anomalies"] if x["entity"] == "10.10.1.23")
    an = a["analysis"]
    _check_five_parts(an)
    aa = an["attack_assessment"]
    assert (aa["level"], aa["score"]) == ("likely", 10)
    assert aa["label"] == ("likely (firewall-only): suspected horizontal scanning, possible lateral movement, possible "
                           "exfiltration and 1 more pattern")
    assert [(p["name"], p["evidence"]) for p in aa["patterns"]] == [
        ("suspected horizontal scanning", ["Horizontal sweep: 88 hosts on 445/tcp, 88 hosts on 3389/tcp"]),
        ("possible lateral movement", ["Permitted admin-port fan-out (RDP ports) to 6 internal hosts"]),
        ("possible exfiltration", ["Lopsided outbound transfer: 785MB to 185.220.101.47"]),
        ("possible new management-service access", ["New admin service permitted for this source IP: 3389/tcp (RDP port)"])]
    assert an["execution"]["class"] == "likely_scripted"
    assert an["execution"]["reasons"] == ["Machine-speed fan-out: 88 distinct internal peers within 10s",
                                          "Systematic scanning: 88 hosts on 445/tcp, 88 hosts on 3389/tcp", LIMIT]
    assert a["features"]["seq_dst_share"] == 0.777  # under 0.8: no sequential reason
    assert an["attack_techniques"] == [
        "T1021 Remote Services (possible)", T1046,
        "T1048 Exfiltration Over Alternative Protocol / T1041 Exfiltration Over C2 Channel (possible)"]
    assert an["recommended_actions"] == [action(1, "10.10.1.23"), action(2, "10.10.1.23"), action(3),
                                         action(4, svcs="3389/tcp"), action(7)]
    assert an["context"] == ["OUTLIER: nearest baseline similarity 0.544; unusual is not the same as malicious.",
                             "Blocked share: 73 of 226 flows (32%)."]
    assert an["evidence_quality"] == {"rating": "good", "reasons": GOOD, "not_checked": NOT_CHECKED}
    assert an["summary"] == (
        "Likely automated network activity from 10.10.1.23 targeting 104 IPs and 6 services. Attack assessment: likely "
        "(firewall-only): suspected horizontal scanning, possible lateral movement, possible exfiltration and 1 more "
        "pattern. Evidence: Horizontal sweep: 88 hosts on 445/tcp, 88 hosts on 3389/tcp; Permitted admin-port fan-out "
        "(RDP ports) to 6 internal hosts; Lopsided outbound transfer: 785MB to 185.220.101.47; New admin service "
        "permitted for this source IP: 3389/tcp (RDP port). Impact is unconfirmed: not established by firewall logs. AI "
        "involvement is unconfirmed.")
    assert len(an["summary"]) == 569
    assert a["features"]["subnet_coverage"] == [
        {"subnet": "10.10.0.0/24", "dsts": 59, "of_254": 0.232, "known": 13, "known_targeted": 13, "of_known": 1.0,
         "unknown_targeted": 46},
        {"subnet": "10.10.2.0/24", "dsts": 29, "of_254": 0.114, "known": 0, "known_targeted": 0, "of_known": None,
         "unknown_targeted": 29}]


def test_demo_new_admin_service(demo_report):
    a = next(x for x in demo_report["anomalies"] if x["entity"] == "10.10.1.15")
    an = a["analysis"]
    _check_five_parts(an)
    assert a["nn_score"] == 0.8043
    assert (an["attack_assessment"]["level"], an["attack_assessment"]["score"], an["attack_assessment"]["label"]) == \
           ("possible", 3, "possible new management-service access")
    assert [p["evidence"] for p in an["attack_assessment"]["patterns"]] == [
        ["New admin service permitted for this source IP: 3389/tcp (RDP port)"]]
    assert an["execution"] == {"class": "mixed_unknown", "label": "Mixed / unknown",
                               "reasons": ["No timing, fan-out or scanning indicator either way."], "adaptive_note": ""}
    assert an["evidence_quality"]["rating"] == "good"
    assert an["attack_techniques"] == []
    assert an["recommended_actions"] == [action(1, "10.10.1.15"), action(3), action(4, svcs="3389/tcp")]
    assert an["summary"] == (
        "Network activity from 10.10.1.15 of undetermined execution type, targeting 17 IPs and 6 services. Attack "
        "assessment: possible new management-service access. Evidence: New admin service permitted for this source IP: "
        "3389/tcp (RDP port). Impact is unconfirmed: not established by firewall logs. AI involvement is unconfirmed.")


def test_demo_annotations_and_order(demo_report):
    """Every anomaly is annotated (nothing listed by default) and the anomalies are sorted by level, then score."""
    for a in demo_report["anomalies"]:
        assert a["annotations"] == {"approved_source": None, "approved_list_in_use": False, "asset_role": None,
                                    "run_warnings": []}
    levels = [(a["analysis"]["attack_assessment"]["level"], a["analysis"]["attack_assessment"]["score"])
              for a in demo_report["anomalies"]]
    assert levels == [("likely", 10)] + [("suspected", 6)] * 4 + [("possible", 3)]
    assert demo_report["run_warnings"] == []


# probe: (label, level, score, execution class, execution reasons, quality, quality reasons, techniques, context after OUTLIER)
PROBE_EXPECTED = {
    "F1": ("suspected horizontal scanning", "suspected", 5, "likely_scripted", F1_EXEC, "good", GOOD, [T1046],
           ["Blocked share: 200 of 250 flows (80%)."]),
    "F1_not_listed": ("suspected horizontal scanning", "suspected", 5, "likely_scripted", F1_EXEC, "good", GOOD, [T1046],
                      ["Blocked share: 200 of 250 flows (80%).", "Not listed as an approved source."]),
    "F1_approved": ("suspected horizontal scanning", "suspected", 5, "likely_scripted", F1_EXEC, "good", GOOD, [T1046],
                    ["Blocked share: 200 of 250 flows (80%).",
                     "Approved source (vulnerability scanner, owner SecOps, expires 2027-06-30): still scored; an approved "
                     "source can still be compromised.",
                     "Asset role of 10.10.1.30: workstation (10.10.1.0/24)."]),
    "F1_expired": ("suspected horizontal scanning", "suspected", 5, "likely_scripted", F1_EXEC, "good", GOOD, [T1046],
                   ["Blocked share: 200 of 250 flows (80%).",
                    "The approved-source entry for 10.10.1.30/32 (vulnerability scanner, owner SecOps) expired on "
                    "2026-11-30: treated as not approved."]),
    "F1_warnings": ("suspected horizontal scanning", "suspected", 5, "likely_scripted", F1_EXEC, "poor",
                    [MAJOR["text"], MINOR["text"]], [T1046], ["Blocked share: 200 of 250 flows (80%)."]),
    "F2": ("suspected horizontal scanning", "suspected", 5, "likely_scripted", F1_EXEC, "good", GOOD, [T1046],
           ["Blocked share: 250 of 250 flows (100%)."]),
    "F3": ("suspected horizontal scanning", "suspected", 5, "likely_scripted",
           [F1_EXEC[0], "Systematic scanning: 250 hosts on 8080/tcp", *F1_EXEC[2:]], "good", GOOD, [T1046],
           ["Blocked share: 200 of 250 flows (80%)."]),
    "F4": ("no indication of attack-type activity", "no_indication", 0, "likely_scripted",
           ["Fixed-interval retries: 198.51.100.7 8443/tcp: 8 blocked attempts every 30s (cv 0.00 over 7 intervals)", LIMIT],
           "limited", ["Only 8 flows in the analysed window: timing and ratio measures are weak."], [], []),
    "F5": ("unknown: insufficient evidence", "unknown", 0, "mixed_unknown",
           ["No timing, fan-out or scanning indicator either way."], "limited",
           ["No earlier sessions for this source IP: novelty signals other than rare external peers were not evaluated."], [], []),
    "F6": ("suspected horizontal scanning", "suspected", 5, "likely_scripted",
           ["Machine-speed fan-out: 20 distinct internal peers within 10s",
            "Systematic scanning: 20 hosts on 445/tcp, 20 hosts on 3389/tcp",
            "Sequential target order: 100% of consecutive new destinations are numerically adjacent.", LIMIT],
           "good", GOOD, [T1046], ["Blocked share: 40 of 40 flows (100%)."]),
    "F7": ("suspected broad network discovery", "suspected", 4, "likely_scripted",
           ["Systematic scanning: 12 internal hosts each contacted on 5 or more services (72 host/service pairs, 6 services)",
            LIMIT], "good", GOOD, [T1046], ["Blocked share: 0 of 72 flows (0%)."]),
    "F7b": ("suspected broad network discovery", "suspected", 4, "likely_scripted",
            ["Systematic scanning: 12 internal hosts each contacted on 5 or more services (72 host/service pairs, 6 services)",
             LIMIT], "good", GOOD, [T1046], ["Blocked share: 72 of 72 flows (100%)."]),
    "F8": ("suspected: possible new management-service access, possible authentication abuse and possible "
           "restricted-service targeting", "suspected", 5, "likely_scripted",
           ["Regular timing: 10.10.0.77 3389/tcp every 20s (cv 0.00 over 24 intervals)", LIMIT], "good", GOOD,
           ["T1021 Remote Services (possible; attempts blocked)", "T1110 Brute Force (possible)"], []),
    "F9": ("suspected horizontal scanning", "suspected", 5, "likely_scripted", F1_EXEC, "good", GOOD, [T1046],
           ["Blocked share: 200 of 250 flows (80%)."]),
    "F10": ("possible command-and-control", "possible", 3, "likely_scripted",
            ["Regular timing: 203.0.113.50 8443/tcp every 60s (cv 0.00 over 7 intervals)", LIMIT], "limited",
            ["Only 8 flows in the analysed window: timing and ratio measures are weak."], [T1071], []),
    "F11": ("possible lateral movement", "possible", 3, "mixed_unknown",
            ["No timing, fan-out or scanning indicator either way."], "good", GOOD,
            ["T1021 Remote Services (possible)"], []),
    "F12": ("no indication of attack-type activity", "no_indication", 0, "likely_scripted",
            ["Near-identical sessions from 3 source IPs (similarity 0.970–0.999): consistent with one tool, script or "
             "schedule, sanctioned or not.", LIMIT], "good", GOOD, [], []),
}


@pytest.mark.parametrize("name", list(PROBE_EXPECTED))
def test_probe_triage(probes, name):
    label, level, score, cls, reasons, rating, q_reasons, techniques, context = PROBE_EXPECTED[name]
    an = probes[name]["analysis"]
    _check_five_parts(an)
    aa = an["attack_assessment"]
    assert (aa["label"], aa["level"], aa["score"]) == (label, level, score)
    assert (an["execution"]["class"], an["execution"]["reasons"]) == (cls, reasons)
    assert (an["evidence_quality"]["rating"], an["evidence_quality"]["reasons"]) == (rating, q_reasons)
    assert an["attack_techniques"] == techniques
    if name == "F12":
        assert an["context"] == ["CLUSTER C9: near-identical to sessions from 3 source IPs in this run; consistent with "
                                 "automation, sanctioned or not; the operator cannot be determined from firewall logs."]
    else:
        nn = "0.860" if name == "F5" else "0.620"
        assert an["context"] == [f"OUTLIER: nearest baseline similarity {nn}; unusual is not the same as malicious.",
                                 *context]
    if name not in ("F6",):
        assert an["execution"]["adaptive_note"] == ""


def test_scan_with_one_permitted_rdp_flow_per_host_is_scanning(probes):
    """R11: one permitted RDP flow per swept host is the scan's probe, not lateral movement."""
    an = probes["scan_one_rdp"]["analysis"]
    aa = an["attack_assessment"]
    assert (aa["label"], aa["level"], aa["score"]) == ("suspected horizontal scanning", "suspected", 5)
    assert [p["key"] for p in aa["patterns"]] == ["horizontal_scanning"] and an["attack_techniques"] == [T1046]


def test_probe_scores_before_the_caps(probes):
    """F8: the access family is 3 + 1 + 1; F10 has 4 points (rare external beacon) but one "possible" pattern caps
    it at 3; F11 has 6 points (lateral movement) capped at 3."""
    f8 = probes["F8"]["analysis"]["attack_assessment"]["patterns"]
    assert [(p["key"], p["qualifier"]) for p in f8] == [
        ("management_service_access", "possible"), ("authentication_abuse", "possible"),
        ("restricted_service_targeting", "possible")]
    assert [p["evidence"] for p in f8] == [
        ["New admin service permitted for this source IP: 3389/tcp (RDP port)"],
        ["Repeated permitted connections to authentication ports: 10.10.0.77 3389/tcp x25"],
        ["Blocked admin-port attempts (WinRM ports) to 6 internal hosts"]]
    f10 = probes["F10"]["analysis"]["attack_assessment"]["patterns"]
    assert f10[0]["evidence"] == ["Metronomic periodic connections: 203.0.113.50 8443/tcp every 60s (cv 0.00 over 7 intervals)",
                                  "External peers no host in the baseline has used: 203.0.113.50"]
    # F3: the novel 8080/tcp is not an admin service, so it adds no pattern
    assert [p["key"] for p in probes["F3"]["analysis"]["attack_assessment"]["patterns"]] == ["horizontal_scanning"]


def test_probe_summaries_and_actions(probes):
    an = {k: probes[k]["analysis"] for k in ("F1", "F4", "F5", "F8", "F12")}
    assert an["F1"]["summary"] == (
        "Likely automated network activity from 10.10.1.30 targeting 250 IPs and 1 service. Attack assessment: suspected "
        "horizontal scanning. Evidence: Horizontal sweep: 250 hosts on 445/tcp. Impact is unconfirmed: not established by "
        "firewall logs. AI involvement is unconfirmed.")
    assert an["F1"]["attack_assessment"]["patterns"][0]["validate"] == (
        "Validate ownership, authorisation and asset context; compare with monitoring, discovery and management tools.")
    assert an["F1"]["recommended_actions"] == [action(1), action(2)]
    assert an["F4"]["summary"] == (
        "Likely automated network activity from 10.10.1.30 targeting 1 IP and 1 service. Attack assessment: no indication "
        "of attack-type activity; flagged as OUTLIER because it is unlike the baseline. Notable: Repeated blocked attempts: "
        "198.51.100.7 8443/tcp: 8 blocked attempts every 30s (cv 0.00 over 7 intervals). Impact is unconfirmed: not "
        "established by firewall logs. AI involvement is unconfirmed.")
    assert an["F4"]["recommended_actions"] == [action(1), action(8)]
    assert an["F5"]["summary"] == (
        "Network activity from 10.10.9.99 of undetermined execution type, targeting 3 IPs and 2 services. Attack "
        "assessment: unknown, insufficient evidence. Impact is unconfirmed: not established by firewall logs. AI "
        "involvement is unconfirmed.")
    assert an["F5"]["recommended_actions"] == [action(1, "10.10.9.99"), action(11, "10.10.9.99")]
    assert an["F8"]["summary"] == (
        "Likely automated network activity from 10.10.1.30 targeting 7 IPs and 2 services. Attack assessment: suspected: "
        "possible new management-service access, possible authentication abuse and possible restricted-service targeting. "
        "Evidence: New admin service permitted for this source IP: 3389/tcp (RDP port); Repeated permitted connections to "
        "authentication ports: 10.10.0.77 3389/tcp x25; Blocked admin-port attempts (WinRM ports) to 6 internal hosts. "
        "Impact is unconfirmed: not established by firewall logs. AI involvement is unconfirmed.")
    assert an["F8"]["recommended_actions"] == [action(1), action(3), action(4, svcs="3389/tcp"), action(5)]
    assert an["F12"]["summary"] == (
        "Likely automated network activity from 10.10.1.30 targeting 2 IPs and 2 services. Attack assessment: no indication "
        "of attack-type activity; flagged as CLUSTER because near-identical sessions came from several source IPs. Impact "
        "is unconfirmed: not established by firewall logs. AI involvement is unconfirmed.")
    assert an["F12"]["recommended_actions"] == [action(1), action(9)]


def test_probe_adaptive_note(probes):
    assert probes["F6"]["analysis"]["execution"]["adaptive_note"] == (
        "Adaptive behaviour candidate: 1 new service was first contacted after the first fully blocked connection (at "
        "+0.0s), the first of them 30.0s later. Observed changes in targeting after unsuccessful connections are consistent "
        "with adaptive behaviour. Firewall telemetry cannot distinguish human adjustment, conventional automation and "
        "AI-assisted control. A blocked attempt may be invisible to the initiating tool except as a timeout, and a later "
        "change in traffic does not demonstrate that the operator observed the firewall's logged decision: correlation is "
        "not proof of response-driven adaptation.")
    # F7b: the first new service 7 s after the first fully blocked connection: no note
    assert probes["F7b"]["analysis"]["execution"]["adaptive_note"] == ""


def test_probe_annotations(probes):
    """Approved sources and asset roles annotate (and add an action), but never change the assessment."""
    f1 = probes["F1"]
    for name in ("F1_not_listed", "F1_approved", "F1_expired", "F1_warnings"):
        assert probes[name]["analysis"]["attack_assessment"] == f1["analysis"]["attack_assessment"], name
        assert probes[name]["analysis"]["execution"] == f1["analysis"]["execution"], name
    assert f1["annotations"] == {"approved_source": None, "approved_list_in_use": False, "asset_role": None,
                                 "run_warnings": []}
    assert probes["F1_not_listed"]["annotations"]["approved_list_in_use"] is True
    assert probes["F1_not_listed"]["annotations"]["approved_source"] is None
    assert probes["F1_approved"]["annotations"] == {
        "approved_source": {"cidr": "10.10.1.30/32", "purpose": "vulnerability scanner", "owner": "SecOps",
                            "expires": "2027-06-30", "expired": False},
        "approved_list_in_use": True, "asset_role": {"cidr": "10.10.1.0/24", "role": "workstation"}, "run_warnings": []}
    assert probes["F1_approved"]["analysis"]["recommended_actions"] == [
        action(1), action(2), action(10, owner="SecOps", purpose="vulnerability scanner")]
    assert probes["F1_approved"]["analysis"]["recommended_actions"][-1] == (
        "Confirm with SecOps that this activity matches the approved purpose (vulnerability scanner); an approved source "
        "can still be compromised.")
    assert probes["F1_expired"]["annotations"]["approved_source"]["expired"] is True
    assert probes["F1_expired"]["analysis"]["recommended_actions"] == [action(1), action(2)]
    assert probes["F1_warnings"]["annotations"]["run_warnings"] == [MAJOR, MINOR]


@pytest.fixture(scope="module")
def variants(demo6):
    return {c["name"]: run_case(c) for c in variant_cases(demo6.state)}


def test_annotation_matching(variants):
    """The longest prefix wins and the first listed on a tie; entries that do not parse are skipped; an expiry on the
    session's own UTC day has not passed; IPv6 sources match IPv6 entries only."""
    ann = variants["annotations: longest prefix, first on a tie, bad entries skipped"]["annotations"]
    assert ann["approved_source"] == {"cidr": "10.10.1.0/24", "purpose": "scanner subnet", "owner": "SecOps",
                                      "expires": "2026-12-11", "expired": False}
    assert ann["asset_role"] == {"cidr": "10.10.1.30", "role": "jump host"}
    v6 = variants["annotations: IPv6 source, expired entry"]
    assert v6["annotations"]["approved_source"] == {"cidr": "fd00:10::/64", "purpose": "lab scanner", "owner": "IT",
                                                    "expires": "2026-01-01", "expired": True}
    assert v6["annotations"]["asset_role"] == {"cidr": "fd00:10:0:0::/64", "role": "lab net"}
    assert v6["analysis"]["context"][1] == ("The approved-source entry for fd00:10::/64 (lab scanner, owner IT) expired on "
                                            "2026-01-01: treated as not approved.")
    spaced = variants["annotations: source IP with spaces around it"]["annotations"]
    assert (spaced["approved_source"], spaced["asset_role"], spaced["approved_list_in_use"]) == (None, None, True)
    plain = variants["annotations: no expiry, missing fields"]
    assert plain["annotations"]["approved_source"]["expires"] == ""
    assert "Approved source (monitoring, owner NOC): still scored; an approved source can still be compromised." in \
           plain["analysis"]["context"]


def test_summary_evidence_without_repeats(variants):
    """§5.8 s2: a text that appears twice in one pattern's evidence is listed once in the summary."""
    an = variants["summary: evidence repeated within one pattern"]["analysis"]
    (c2,) = [p for p in an["attack_assessment"]["patterns"] if p["key"] == "command_and_control"]
    assert len(c2["evidence"]) == 2 and c2["evidence"][0] == c2["evidence"][1]
    assert f"Evidence: {c2['evidence'][0]}. " in an["summary"]
    assert an["summary"].count(c2["evidence"][0]) == 1


def test_annotate_bad_lists_and_sources():
    a = {"entity": "not-an-ip", "start": 0.0}
    cfg = Config(approved_sources=[{"cidr": "0.0.0.0/0", "purpose": "all", "owner": "x"}])
    assert annotate_anomaly(a, cfg, None) == {"approved_source": None, "approved_list_in_use": True,
                                              "asset_role": None, "run_warnings": []}
    a = {"entity": "10.1.2.3", "start": 0.0}
    assert annotate_anomaly(a, Config(approved_sources="10.0.0.0/8"), [])["approved_source"] is None
    assert annotate_anomaly(a, cfg)["approved_source"]["cidr"] == "0.0.0.0/0"


def test_variant_branches(variants, demo6):
    v = {k: x["analysis"] for k, x in variants.items()}
    poor = v["unknown: poor evidence"]
    assert (poor["attack_assessment"]["level"], poor["evidence_quality"]["rating"]) == ("unknown", "poor")
    assert poor["evidence_quality"]["reasons"] == [MAJOR["text"],
                                                   "Only 8 flows in the analysed window: timing and ratio measures are weak."]
    assert "Attack assessment: unknown, insufficient evidence. Notable: Repeated blocked attempts:" in poor["summary"]
    both = v["no indication: OUTLIER and CLUSTER"]["summary"]
    assert ("flagged as OUTLIER/CLUSTER because it is unlike the baseline and near-identical sessions came from several "
            "source IPs.") in both
    internal = v["internal beacon: no command-and-control pattern"]
    assert internal["attack_assessment"]["patterns"] == [] and internal["attack_techniques"] == []
    assert internal["execution"]["reasons"][0].startswith("Regular timing: ")
    assert v["quality: some history"]["evidence_quality"]["reasons"] == [
        "Only 2 earlier sessions for this source IP: novelty signals other than rare external peers were not evaluated."]
    q = {k[len("quality: "):]: (x["evidence_quality"]["rating"], x["evidence_quality"]["reasons"])
         for k, x in v.items() if k.startswith("quality: ") and ("after the window" in k or "partial" in k)}
    n11 = probe_case("F11", demo6.state)["anomaly"]["features"]["flows"]
    sliced = ("Flows after the analysed window were counted only to the end of a search slice ({} so far); the full number "
              "is not known.")
    assert q == {
        "more flows after the window": ("limited", [
            "40 flows after the analysed window were not scored (at least as many as inside it)."]),
        # a tie is limited too, and the text says so (docs#9)
        "as many flows after the window": ("limited", [
            f"{n11} flows after the analysed window were not scored (at least as many as inside it)."]),
        "fewer flows after the window": ("good", ["Enough history and flows, and no warnings for this run."]),
        # a count from a time-sliced load that may go on past the slice's end is a lower bound
        "partial count, more after the window": ("limited", [
            "At least 40 flows after the analysed window were not scored (at least as many as inside it)."]),
        "partial count, as many after the window": ("limited", [
            f"At least {n11} flows after the analysed window were not scored (at least as many as inside it)."]),
        "partial count, fewer after the window": ("limited", [sliced.format(3)]),
        "partial count, none yet": ("limited", [
            "No flows after the analysed window were seen before the end of a search slice; later ones were not counted."]),
        "partial count with other reasons": ("limited", [
            "Only 8 flows in the analysed window: timing and ratio measures are weak.", sliced.format(2), MINOR["text"]]),
    }
    assert v["execution: too few flows"]["execution"]["reasons"] == [
        "Too few flows (8) to judge timing.", "No timing, fan-out or scanning indicator either way."]
    assert "High session-record rate: 250 destination/service pairs at 31.2 session records a minute." in \
           v["execution: high session-record rate"]["execution"]["reasons"]
    assert v["execution: fixed-interval retries without the signal"]["execution"]["reasons"][0] == \
           "Fixed-interval retries: 1 fully blocked connection at a regular interval."
    inter = v["execution: interactive"]
    assert inter["execution"]["class"] == "consistent_with_interactive"
    assert inter["execution"]["reasons"][0] == ("Irregular timing: 2 connections with a timing CV of 0.5 or more over 7 "
                                                "or more intervals.")
    assert inter["summary"].startswith("Network activity from 10.10.1.30 consistent with interactive use (low certainty), "
                                       "targeting 2 IPs and 2 services.")
    assert v["execution: adaptive note, several services"]["execution"]["adaptive_note"].startswith(
        "Adaptive behaviour candidate: 2 new services were first contacted after the first fully blocked connection (at "
        "+0.0s), the first of them 12.2s later.")
    assert v["execution: no adaptive note under 10 s"]["execution"]["adaptive_note"] == ""
    many = v["many patterns"]["attack_assessment"]
    assert (many["level"], many["score"]) == ("likely", 10)
    assert many["label"] == ("likely (firewall-only): suspected horizontal scanning, suspected vertical scanning, possible "
                             "lateral movement and 5 more patterns")
    c2 = next(p for p in many["patterns"] if p["key"] == "command_and_control")
    assert c2["evidence"][1] == "External peers no host in the baseline has used: 203.0.113.50"


def test_analyse_all_sorts_by_level_then_score_and_keeps_warnings():
    def anomaly(entity, kinds, flows=50):
        return {"session_id": f"{entity}@x", "entity": entity, "start": 0.0, "types": ["OUTLIER"], "nn_score": 0.5,
                "cluster": None, "features": {"flows": flows, "distinct_peers": 1, "distinct_services": 1},
                "signals": [{"pillar": "structure", "kind": k, "severity": 3, "text": f"{k}: x", "details": []}
                            for k in kinds]}
    report = {"anomalies": [anomaly("10.0.0.1", []), anomaly("10.0.0.2", ["lateral_admin_fanout"]),
                            anomaly("10.0.0.3", ["new_host"]), anomaly("10.0.0.4", ["horizontal_sweep"]),
                            anomaly("10.0.0.5", ["blocked_admin_fanout"]), anomaly("10.0.0.6", ["vertical_scan", "large_upload"])]}
    out = analyse_all(report, run_warnings=[MINOR])
    assert [(a["entity"], a["analysis"]["attack_assessment"]["level"], a["analysis"]["attack_assessment"]["score"])
            for a in out["anomalies"]] == [
        ("10.0.0.6", "likely", 10), ("10.0.0.4", "suspected", 5), ("10.0.0.2", "possible", 3),
        ("10.0.0.5", "possible", 2), ("10.0.0.3", "unknown", 0), ("10.0.0.1", "no_indication", 0)]
    assert out["run_warnings"] == [MINOR]
    assert all(a["annotations"]["run_warnings"] == [MINOR] for a in out["anomalies"])
    assert all(a["analysis"]["evidence_quality"]["rating"] == "limited" for a in out["anomalies"])


def test_response_schema():
    """The LLM answers in the five-part shape: every object closed and fully required, fixed texts as enums, no
    numeric bounds (structured outputs may not support them)."""
    def walk(node, path="$"):
        if isinstance(node, dict):
            assert "minimum" not in node and "maximum" not in node, path
            if node.get("type") == "object":
                assert node["additionalProperties"] is False, path
                assert node["required"] == list(node["properties"]), path
            for k, v in node.items():
                walk(v, f"{path}.{k}")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, f"{path}[{i}]")
    walk(RESPONSE_SCHEMA)
    p = RESPONSE_SCHEMA["properties"]
    assert list(p) == ["summary", "attack_assessment", "execution", "evidence_quality", "impact", "ai_involvement",
                       "context", "attack_techniques", "recommended_actions"]
    aa = p["attack_assessment"]["properties"]
    assert aa["level"]["enum"] == ["no_indication", "possible", "suspected", "likely", "unknown"]
    assert aa["score"] == {"type": "integer", "description": "0-10: 10 is the strongest firewall-only indication, never "
                                                             "a confirmed compromise"}
    pat = aa["patterns"]["items"]["properties"]
    assert list(pat) == ["key", "name", "qualifier", "evidence", "validate"]
    assert pat["qualifier"]["enum"] == ["possible", "suspected"]
    assert pat["key"]["enum"] == ["horizontal_scanning", "vertical_scanning", "broad_discovery", "lateral_movement",
                                  "restricted_service_targeting", "management_service_access", "authentication_abuse",
                                  "command_and_control", "exfiltration", "listed_contact"]  # threat intel (spec 4.2), appended last
    assert p["execution"]["properties"]["class"]["enum"] == ["likely_scripted", "consistent_with_interactive", "mixed_unknown"]
    assert list(p["execution"]["properties"]) == ["class", "label", "reasons", "adaptive_note"]
    assert p["evidence_quality"]["properties"]["rating"]["enum"] == ["good", "limited", "poor"]
    assert p["evidence_quality"]["properties"]["not_checked"] == {"type": "string", "enum": [NOT_CHECKED]}
    assert p["impact"] == {"type": "string", "enum": ["Not established by firewall logs."]}
    assert p["ai_involvement"] == {"type": "string", "enum": ["Unknown; no corroborating evidence."]}
    assert p["attack_techniques"]["items"]["description"] == "MITRE ATT&CK technique ID and name, ending in (possible)"
    assert "format" not in p and "backend" not in p


def _llm_answer(**over):
    ans = {"summary": "s", "attack_assessment": {"level": "possible", "label": "x", "score": 9, "patterns": [
        {"key": "lateral_movement", "name": "suspected lateral movement", "qualifier": "suspected", "evidence": ["e"],
         "validate": "v"},
        {"key": "horizontal_scanning", "name": "possible horizontal scanning", "qualifier": "possible", "evidence": [],
         "validate": "v"}]},
        "execution": {"class": "mixed_unknown", "label": "Mixed / unknown", "reasons": [], "adaptive_note": ""},
        "evidence_quality": {"rating": "good", "reasons": [], "not_checked": NOT_CHECKED}, "impact": IMPACT,
        "ai_involvement": AI_INVOLVEMENT, "context": [], "attack_techniques": [], "recommended_actions": []}
    ans["attack_assessment"].update(over)
    return ans


def test_claude_answer_is_post_checked(probes, demo6):
    """ClaudeAnalyst adds format and backend, holds each pattern to its table qualifier (renaming it) and keeps the
    score in 0..10 and in its level's band. The request carries the system prompt, the schema and the prompt."""
    sent = {}

    def create(**kw):
        sent.update(kw)
        return SimpleNamespace(stop_reason="end_turn", stop_details=None,
                               content=[SimpleNamespace(type="text", text=json.dumps(_llm_answer()))])
    llm = ClaudeAnalyst.__new__(ClaudeAnalyst)
    llm.client = SimpleNamespace(beta=SimpleNamespace(messages=SimpleNamespace(create=create)))
    llm.model, llm.effort = "test-model", "medium"
    case = probe_case("F1_approved", demo6.state)
    a = case["anomaly"]
    annotate_anomaly(a, case_cfg(case), [MINOR])
    out = llm.analyse(a, "OUTLIER")
    assert (out["format"], out["backend"]) == (2, "claude")
    pats = out["attack_assessment"]["patterns"]
    assert [(p["qualifier"], p["name"]) for p in pats] == [("possible", "possible lateral movement"),
                                                           ("possible", "possible horizontal scanning")]
    assert out["attack_assessment"]["score"] == 3
    assert sent["system"] == analyst.SYSTEM_PROMPT
    assert sent["output_config"]["format"] == {"type": "json_schema", "schema": RESPONSE_SCHEMA}
    assert sent["messages"][0]["content"] == build_prompt(a, "OUTLIER")
    for level, score, want in (("likely", 15, 10), ("suspected", -3, 0), ("suspected", 5, 5), ("no_indication", 4, 0),
                               ("unknown", 2, 0)):
        assert post_check(_llm_answer(level=level, score=score))["attack_assessment"]["score"] == want


def test_analyse_all_claude_falls_back_per_anomaly(demo6, monkeypatch):
    """An answer that fails leaves the heuristic analysis on that anomaly, with the error kept."""
    class Failing:
        def __init__(self, model):
            pass

        def analyse(self, anomaly, anomaly_type):
            raise RuntimeError("no network")
    monkeypatch.setattr(analyst, "ClaudeAnalyst", Failing)
    report = analyse_all(detect(demo6.live_aggs, demo6.state), "claude")
    assert all(a["analysis"]["backend"] == "heuristic" and "no network" in a["analysis_error"] for a in report["anomalies"])
    assert report["anomalies"][0]["analysis"] == heuristic_analysis(report["anomalies"][0])
