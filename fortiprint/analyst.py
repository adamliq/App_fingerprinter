"""Triage (heuristic, optional LLM). Five separate parts, as in the framework: attack assessment,
execution, evidence quality, impact and AI involvement. As in PLoB, the LLM context depends on
why a session was flagged (OUTLIER or CLUSTER).

Backends:
* ``heuristic`` - offline, deterministic, from the key signals and features.
* ``claude``    - Claude via the Anthropic SDK with a JSON-schema response, post-checked
  against the same pattern table.

splunk_app/src/engine/analyst.js is the same in JS: keep the two identical
(tests/test_js_parity.py compares them).
"""
from __future__ import annotations

import ipaddress
import json
import math
from datetime import datetime, timezone

from .config import ADMIN_PORTS, AUTH_SERVICES, Config, entry_network
from .version import FORMAT_VERSION

SYSTEM_PROMPT = (
    "You are a SOC analyst triaging behavioural anomalies found in FortiGate firewall traffic logs. You only have "
    "network metadata: source and destination IPs, ports and protocols, the firewall's action, byte counts and timing. "
    "There are no payloads, user names or process data, so reason about what the connection pattern implies and say "
    "what IP-level data cannot show. An IP address identifies a network endpoint at a time, not a person or device. "
    "A port suggests a service; it does not establish it. A firewall allow means the policy permitted the traffic; it "
    "does not show that a connection, logon or exploit succeeded. \"Blocked\" counts policy denies and, depending on "
    "the data source, connections that got no reply (ip-conn) or UTM blocks; a blocked attempt does not show malicious "
    "intent, and it may be invisible to the initiating tool except as a timeout. Benign explanations include IT "
    "administration, software deployment, backups, vulnerability scanners and monitoring; attack-type patterns include "
    "scanning, lateral movement, authentication abuse, command-and-control and exfiltration.\n"
    "Answer in five separate parts. Execution and anomaly context must not raise the attack assessment; poor evidence "
    "may make it unknown.\n"
    "1. attack_assessment: level no_indication, possible, suspected or likely (firewall-only), or unknown when the "
    "evidence is insufficient. Give each pattern its own qualifier: horizontal scanning, vertical scanning and broad "
    "network discovery can be suspected; lateral movement, restricted-service targeting, new management-service "
    "access, authentication abuse, command-and-control and exfiltration are at most possible from firewall metadata. "
    "Command-and-control or exfiltration may be suspected when the notes list its beacon or upload destination on a "
    "threat-intelligence list; a low-confidence list never makes a session likely. A contact with a listed address "
    "(listed_contact) is at most possible and never counts as a second pattern. "
    "The overall level is at most the qualifier of a single pattern, or one step above the strongest qualifier when "
    "there are several. Score 0-10, where 10 is the strongest firewall-only indication, never a confirmed compromise; "
    "at most 3 for possible and 6 for suspected. Use attack-type evidence only: being an OUTLIER or part of a CLUSTER "
    "is not evidence of attack.\n"
    "2. execution: likely_scripted, consistent_with_interactive or mixed_unknown, with reasons. Likely scripted "
    "automation does not identify who created or controlled the tool. Changes in targeting after unsuccessful "
    "connections are at most consistent with adaptive behaviour: a later change in traffic does not demonstrate that "
    "the operator observed the firewall's logged decision, correlation is not proof of response-driven adaptation, and "
    "firewall telemetry cannot distinguish human adjustment, conventional automation and AI-assisted control.\n"
    "3. evidence_quality: good, limited or poor, with reasons (history, sample size, run warnings), and not_checked "
    "as given in the schema.\n"
    "4. impact: \"Not established by firewall logs.\"\n"
    "5. ai_involvement: \"Unknown; no corroborating evidence.\" Never estimate the probability of AI involvement from "
    "rate or timing. A threat-intelligence listing is reputation, not behaviour: it does not show who operated the "
    "activity or whether AI was involved.\n"
    "Do not name who or what operated the activity (a person, a script's author or an AI) in any field: the execution "
    "part describes how the traffic was generated, not who controlled it.\n"
    "Mark every MITRE ATT&CK label as possible, for example \"T1046 Network Service Discovery (possible)\"."
)

CONTEXT = {
    "OUTLIER": (
        "CONTEXT FOR THIS ANALYSIS: You are analysing an OUTLIER: its behaviour is less similar to anything in the "
        "historical baseline than the outlier threshold. Explain what makes it unusual: never-before-seen peers and "
        "services, admin ports (SMB/RDP/WinRM/SSH) toward new internal hosts, scan patterns, blocked connections and "
        "unusual outbound volume. Unusual is not the same as malicious."
    ),
    "CLUSTER": (
        "CONTEXT FOR THIS ANALYSIS: You are analysing a session from a CLUSTER of near-identical sessions from "
        "DIFFERENT source IPs. Near-identical behaviour is consistent with automation, sanctioned or not: deployment, "
        "backup and monitoring tools, or a worm or bot. The operator cannot be determined from firewall logs. Look at "
        "the lack of variation, the order and timing of connections and shared external peers, and say what would tell "
        "sanctioned from unsanctioned automation."
    ),
}

# The fixed texts of the five parts (the LLM schema allows only these).
IMPACT = "Not established by firewall logs."
AI_INVOLVEMENT = "Unknown; no corroborating evidence."
NOT_CHECKED = ("Not checked by this version: unrecognised firewall actions, duplicate records, whether denied traffic "
               "is logged, connection outcome and device/VDOM scope.")
# The fixed tail of every summary (framework "Recommended reporting language").
IMPACT_SENTENCE = "Impact is unconfirmed: not established by firewall logs."
AI_SENTENCE = "AI involvement is unconfirmed."
SCRIPTED_LIMIT = "Does not identify who created or controlled the tool."
GOOD_QUALITY = "Enough history and flows, and no warnings for this run."

# Attack-type patterns, in table order: key -> (name, family, qualifier, validate, ATT&CK label or None).
# The qualifier is the strongest a pattern can carry from firewall metadata alone.
PATTERNS = {
    "horizontal_scanning": (
        "horizontal scanning", "discovery", "suspected",
        "Validate ownership, authorisation and asset context; compare with monitoring, discovery and management tools.",
        "T1046 Network Service Discovery (possible)"),
    "vertical_scanning": (
        "vertical scanning", "discovery", "suspected",
        "Compare with authorised scanners, troubleshooting and the asset's role.",
        "T1046 Network Service Discovery (possible)"),
    "broad_discovery": (
        "broad network discovery", "discovery", "suspected",
        "More suspicious from an asset without a discovery function: check the asset's role and approved scanners.",
        "T1046 Network Service Discovery (possible)"),
    "lateral_movement": (
        "lateral movement", "access", "possible",
        "Correlate endpoint identity, processes and authentication events on the destinations.",
        "T1021 Remote Services (possible)"),
    "restricted_service_targeting": (
        "restricted-service targeting", "access", "possible",
        "Check the raw action: a policy deny suggests a prohibited service; ip-conn only that nothing answered. Then "
        "check the policy, asset ownership and intended access paths; a blocked attempt does not establish intent.",
        "T1021 Remote Services (possible; attempts blocked)"),
    "management_service_access": (
        "new management-service access", "access", "possible",
        "Ports suggest services: confirm with application identification and host logs.",
        None),
    "authentication_abuse": (
        "authentication abuse", "access", "possible",
        "Firewall traffic alone does not reveal failed logins: obtain identity, VPN or host authentication logs.",
        "T1110 Brute Force (possible)"),
    "command_and_control": (
        "command-and-control", "c2", "possible",
        "Validate against DNS, endpoint, proxy or threat-intelligence data.",
        "T1071 Application Layer Protocol (possible command-and-control)"),
    "exfiltration": (
        "exfiltration", "exfil", "possible",
        "Compare with backups and business transfers; firewall logs do not establish data contents.",
        "T1048 Exfiltration Over Alternative Protocol / T1041 Exfiltration Over C2 Channel (possible)"),
    # threat intel (spec 4.2): a usable listed contact of a flagged session; scored only in triage, never from signals,
    # never a second pattern and never across a band (see heuristic_analysis)
    "listed_contact": (
        "contact with a listed address", "intel", "possible",
        "A listing is reputation, not behaviour: check what the host exchanged with the address (proxy, DNS, EDR) "
        "before blocking; listed cloud and VPS addresses are often reassigned.",
        None),
}
_PATTERN_INDEX = {k: i for i, k in enumerate(PATTERNS)}
# Attack-type signals -> (pattern, points). novel_service (management access) and the beacon's
# external-destination rule are handled in _patterns.
_SIGNAL_PATTERN = {
    "horizontal_sweep": ("horizontal_scanning", 5), "vertical_scan": ("vertical_scanning", 5),
    "broad_discovery": ("broad_discovery", 4), "lateral_admin_fanout": ("lateral_movement", 6),
    "blocked_admin_fanout": ("restricted_service_targeting", 2), "auth_service_repeat": ("authentication_abuse", 3),
    "periodic_beacon": ("command_and_control", 3), "large_upload": ("exfiltration", 5),
}
_DISCOVERY = ("horizontal_scanning", "vertical_scanning", "broad_discovery")
_ACCESS_REVIEW = ("lateral_movement", "restricted_service_targeting", "management_service_access")

QUALIFIER_RANK = {"possible": 1, "suspected": 2, "likely": 3}
_BY_RANK = {1: "possible", 2: "suspected", 3: "likely"}
# The highest score each level allows (scores always lie in their level's band).
BAND_MAX = {"no_indication": 0, "unknown": 0, "possible": 3, "suspected": 6, "likely": 10}
LEVEL_RANK = {"likely": 4, "suspected": 3, "possible": 2, "unknown": 1, "no_indication": 0}
_LEVEL_TEXT = {"possible": "possible", "suspected": "suspected", "likely": "likely (firewall-only)"}
EXECUTION_LABEL = {"likely_scripted": "Likely scripted automation",
                   "consistent_with_interactive": "Consistent with interactive activity",
                   "mixed_unknown": "Mixed / unknown"}
_TYPE_WHY = {"OUTLIER": "it is unlike the baseline", "CLUSTER": "near-identical sessions came from several source IPs"}


def _string_list(description: str | None = None) -> dict:
    items = {"type": "string"}
    if description:
        items["description"] = description
    return {"type": "array", "items": items}


def _object(props: dict) -> dict:
    return {"type": "object", "properties": props, "required": list(props), "additionalProperties": False}


RESPONSE_SCHEMA = _object({
    "summary": {"type": "string"},
    "attack_assessment": _object({
        "level": {"type": "string", "enum": ["no_indication", "possible", "suspected", "likely", "unknown"]},
        "label": {"type": "string"},
        # no minimum/maximum: structured outputs may not support numeric bounds (clamped in ClaudeAnalyst)
        "score": {"type": "integer",
                  "description": "0-10: 10 is the strongest firewall-only indication, never a confirmed compromise"},
        "patterns": {"type": "array", "items": _object({
            "key": {"type": "string", "enum": list(PATTERNS)},
            "name": {"type": "string"},
            "qualifier": {"type": "string", "enum": ["possible", "suspected"]},
            "evidence": _string_list(),
            "validate": {"type": "string"},
        })},
    }),
    "execution": _object({
        "class": {"type": "string", "enum": list(EXECUTION_LABEL)},
        "label": {"type": "string"},
        "reasons": _string_list(),
        "adaptive_note": {"type": "string"},
    }),
    "evidence_quality": _object({
        "rating": {"type": "string", "enum": ["good", "limited", "poor"]},
        "reasons": _string_list(),
        "not_checked": {"type": "string", "enum": [NOT_CHECKED]},
    }),
    "impact": {"type": "string", "enum": [IMPACT]},
    "ai_involvement": {"type": "string", "enum": [AI_INVOLVEMENT]},
    "context": _string_list(),
    "attack_techniques": _string_list("MITRE ATT&CK technique ID and name, ending in (possible)"),
    "recommended_actions": _string_list(),
})


def plural(n: int, one: str) -> str:
    return f"{n} {one if n == 1 else one + 's'}"


def _join(xs: list[str]) -> str:
    """"a", "a and b", "a, b and c", or the first three and "and N more patterns"."""
    if len(xs) <= 1:
        return "".join(xs)
    if len(xs) > 3:
        return ", ".join(xs[:3]) + f" and {plural(len(xs) - 3, 'more pattern')}"
    return ", ".join(xs[:-1]) + " and " + xs[-1]


def _rest(text: str) -> str:
    """The text after the first ": " (all of it when there is none)."""
    return text.split(": ", 1)[-1]


def type_of(anomaly: dict) -> str:
    """The anomaly type that picks the LLM context: CLUSTER when the session is in one, else OUTLIER."""
    return "CLUSTER" if "CLUSTER" in anomaly["types"] else "OUTLIER"


# ------------------------------------------------------------------ annotations
# An approved-source or asset-role CIDR ("address" or "address/length") as an ip_network, else None.
_network = entry_network


def _best_entry(entries, ip):
    """The most specific (longest prefix) entry whose CIDR contains ip; the first listed on a tie."""
    best, best_len = None, -1
    if ip is None or not isinstance(entries, list):
        return None
    for e in entries:
        if not isinstance(e, dict):
            continue
        net = _network(e.get("cidr"))
        if net is not None and net.version == ip.version and ip in net and net.prefixlen > best_len:
            best, best_len = e, net.prefixlen
    return best


def _text(v) -> str:
    return v if isinstance(v, str) else ""


_YEAR_10000 = 253402300800


def _utc_day(t) -> str | None:
    """YYYY-MM-DD of a Unix time in UTC (None when it is not a time from 1970 to 9999)."""
    ok = isinstance(t, (int, float)) and not isinstance(t, bool) and 0 <= t < _YEAR_10000
    return datetime.fromtimestamp(t, tz=timezone.utc).date().isoformat() if ok else None


def _ip(entity):
    try:
        return ipaddress.ip_address(entity)
    except (ValueError, TypeError):
        return None


def _approved_entry(cfg: Config, ip, start) -> dict | None:
    """The approved-source annotation of a session of `ip` (an ip_address or None) that starts at `start`: the most
    specific entry covering the address, and whether it had expired on the session's UTC day; None when no entry covers
    it. The rule of annotate_anomaly and approved_on_day."""
    e = _best_entry(cfg.approved_sources, ip)
    if not e:
        return None
    expires = _text(e.get("expires"))
    day = _utc_day(start)
    # expired: the session started on a later UTC day than the entry's expiry (YYYY-MM-DD)
    return {"cidr": e["cidr"].strip(), "purpose": _text(e.get("purpose")), "owner": _text(e.get("owner")),
            "expires": expires, "expired": bool(expires) and day is not None and day > expires}


def approved_on_day(cfg: Config, entity, start) -> bool:
    """Whether a session of `entity` starting at `start` is from an approved source: a non-expired approved-source entry
    covers the address on the session's UTC day (the rule of annotate_anomaly; approvedOnDay in analyst.js)."""
    if not (isinstance(cfg.approved_sources, list) and cfg.approved_sources):
        return False
    e = _approved_entry(cfg, _ip(entity), start)
    return e is not None and not e["expired"]


def annotate_anomaly(anomaly: dict, cfg: Config, run_warnings: list[dict] | None = None) -> dict:
    """Set anomaly["annotations"]: the approved-source entry and asset role that match the source IP,
    whether an approved list is in use, and the run's data warnings. Annotations never change
    signals, the score or the level."""
    ip = _ip(anomaly["entity"])
    approved = _approved_entry(cfg, ip, anomaly.get("start"))
    role = None
    e = _best_entry(cfg.asset_roles, ip)
    if e:
        role = {"cidr": e["cidr"].strip(), "role": _text(e.get("role"))}
    anomaly["annotations"] = {
        "approved_source": approved,
        "approved_list_in_use": isinstance(cfg.approved_sources, list) and len(cfg.approved_sources) > 0,
        "asset_role": role,
        "run_warnings": list(run_warnings or []),
    }
    return anomaly["annotations"]


# ------------------------------------------------------------------ the heuristic
def _patterns(signals: list[dict], f: dict) -> dict:
    """pattern key -> [points, evidence texts], for the attack-type signals that count."""
    pts: dict[str, list] = {}
    for s in signals:
        k = s["kind"]
        if k in _SIGNAL_PATTERN:
            p, v = _SIGNAL_PATTERN[k]
            ev = [s["text"]]
            if k == "periodic_beacon":
                ext = set(f.get("external_beacon_dsts") or [])
                if not ext:
                    continue  # an internal beacon is execution evidence only
                rare = next((x for x in signals if x["kind"] == "rare_external_peer"), None)
                if rare and ext & set(rare.get("details") or []):
                    v += 1
                    ev.append(rare["text"])
            cur = pts.get(p)
            pts[p] = [max(v, cur[0]), cur[1] + ev] if cur else [v, ev]
        elif k == "novel_service" and f.get("novel_admin_services"):
            nas = f["novel_admin_services"]
            pts["management_service_access"] = [3, [
                f"New admin {'service' if len(nas) == 1 else 'services'} permitted for this source IP: "
                + ", ".join(f"{x} ({ADMIN_PORTS[x]} port)" for x in nas)]]
    return pts


# The signal kinds that can give a pattern (_patterns): the attack-type signals and novel_service.
PATTERN_SIGNAL_KINDS = frozenset(_SIGNAL_PATTERN) | {"novel_service"}


def pattern_matches(signals: list[dict], f: dict) -> list[dict]:
    """The attack-type patterns a session's signals and features give, as triage finds them (_patterns), in PATTERNS
    order: [{key, name (the plain pattern name), qualifier (the table's ceiling), evidence}]. For every session, flagged
    or not: in an unflagged session a match is listed, never flagged and never assessed. patternMatches in analyst.js."""
    pts = _patterns(signals, f)
    return [{"key": k, "name": PATTERNS[k][0], "qualifier": PATTERNS[k][2], "evidence": pts[k][1]}
            for k in PATTERNS if k in pts]


# The levels of pattern_summary's flagged_by_level, in its order.
_SUMMARY_LEVELS = ("likely", "suspected", "possible", "unknown", "no_indication")


def pattern_summary(report: dict, cfg: Config | None = None) -> dict:
    """Per pattern (PATTERNS order): anomalies with it (flagged, by their level), unflagged sessions with it (not_flagged,
    and of them from an approved source on their day), its source IPs (and of them with an anomaly with it) and at most 3
    top source IPs (flagged first, then by sessions with it, then the address). Flagged counts come from pattern_matches
    over each anomaly's own signals (basis "signals"), so they do not depend on the triage backend; not-flagged ones from
    report["pattern_matches"]. Identical JSON to patternSummary in analyst.js."""
    cfg = cfg or Config()
    # listed_contact (threat intel, WP7) has a row only when intel was attached to a session of the report: it is never
    # a signal pattern, so the other rows and the totals do not change with it
    intel_rows = (report.get("intel") or {}).get("session_counts") or []
    keys_all = [k for k in PATTERNS if k != LISTED_CONTACT or intel_rows]
    rows = {k: {"key": k, "flagged": 0, "flagged_by_level": {lv: 0 for lv in _SUMMARY_LEVELS}, "not_flagged": 0,
                "not_flagged_approved": 0} for k in keys_all}
    srcs: dict[str, dict[str, list[int]]] = {k: {} for k in keys_all}  # key -> entity -> [flagged, sessions]
    with_pattern = without = 0
    for a in report.get("anomalies") or []:
        keys = [m["key"] for m in pattern_matches(a.get("signals") or [], a.get("features") or {})]
        if not keys:
            without += 1
            continue
        with_pattern += 1
        level = ((a.get("analysis") or {}).get("attack_assessment") or {}).get("level")
        for k in keys:
            row = rows[k]
            row["flagged"] += 1
            if level in row["flagged_by_level"]:
                row["flagged_by_level"][level] += 1
            n = srcs[k].setdefault(a["entity"], [0, 0])
            n[0] += 1
            n[1] += 1
    if LISTED_CONTACT in rows:
        row, by = rows[LISTED_CONTACT], srcs[LISTED_CONTACT]
        for a in report.get("anomalies") or []:
            aa = (a.get("analysis") or {}).get("attack_assessment") or {}
            if any(p.get("key") == LISTED_CONTACT for p in aa.get("patterns") or []):
                row["flagged"] += 1
                if aa.get("level") in row["flagged_by_level"]:
                    row["flagged_by_level"][aa["level"]] += 1
                n = by.setdefault(a["entity"], [0, 0])
                n[0] += 1
                n[1] += 1
        for c in intel_rows:
            if c.get("flagged") or not c.get("o"):
                continue
            row["not_flagged"] += 1
            row["not_flagged_approved"] += 1 if approved_on_day(cfg, c["entity"], c["start"]) else 0
            by.setdefault(c["entity"], [0, 0])[1] += 1
    not_flagged = 0
    for m in report.get("pattern_matches") or []:
        keys = [k for k in m.get("patterns") or [] if k in rows]
        if not keys:
            continue
        not_flagged += 1
        with_pattern += 1
        approved = m["approved"] if isinstance(m.get("approved"), bool) else approved_on_day(cfg, m["entity"], m["start"])
        for k in keys:
            rows[k]["not_flagged"] += 1
            rows[k]["not_flagged_approved"] += 1 if approved else 0
            srcs[k].setdefault(m["entity"], [0, 0])[1] += 1
    for k, row in rows.items():
        by = srcs[k]
        row["sources"] = len(by)
        row["flagged_sources"] = sum(1 for n in by.values() if n[0])
        row["top_sources"] = [e for e, _ in sorted(by.items(), key=lambda kv: (kv[1][0] == 0, -kv[1][1], kv[0]))[:3]]
    return {"v": 1, "basis": "signals", "rows": list(rows.values()), "with_pattern": with_pattern,
            "not_flagged_sessions": not_flagged, "anomalies_without_pattern": without}


def _quality(signals: list[dict], f: dict, ann: dict) -> tuple[str, list[str]]:
    major, minor = [], []
    for w in ann.get("run_warnings") or []:
        if w.get("severity") == "major":
            major.append(w["text"])
    if any(s["kind"] == "new_host" for s in signals):
        h = f.get("host_history_sessions", 0)
        # rare_external_peer is judged without history: it compares mostly with the other source IPs
        minor.append("No earlier sessions for this source IP: novelty signals other than rare external peers were not evaluated."
                     if h == 0 else f"Only {plural(h, 'earlier session')} for this source IP: novelty signals other than rare "
                     "external peers were not evaluated.")
    n, t = f.get("flows", 0), f.get("flows_after_window", 0)
    if n < 10:
        minor.append(f"Only {plural(n, 'flow')} in the analysed window: timing and ratio measures are weak.")
    # a count from a time-sliced Splunk search may stop at the slice's end: then it is a lower bound
    partial = f.get("flows_after_window_partial") is True
    if t > 0 and t >= n:
        minor.append(f"{'At least ' if partial else ''}{plural(t, 'flow')} after the analysed window were not scored "
                     "(at least as many as inside it).")
    elif partial and t == 0:
        minor.append("No flows after the analysed window were seen before the end of a search slice; later ones were not counted.")
    elif partial:
        minor.append(f"Flows after the analysed window were counted only to the end of a search slice ({t} so far); "
                     "the full number is not known.")
    for w in ann.get("run_warnings") or []:
        if w.get("severity") != "major":
            minor.append(w["text"])
    rating = "poor" if major else "limited" if minor else "good"
    return rating, (major + minor) or [GOOD_QUALITY]


def _execution(a: dict, f: dict, cfg: Config) -> dict:
    signals = a["signals"]

    def sig(kind):
        return next((s for s in signals if s["kind"] == kind), None)

    reasons = []
    s = sig("machine_speed_fanout")
    if s:
        reasons.append("Machine-speed fan-out: " + _rest(s["text"]))
    for k in ("horizontal_sweep", "vertical_scan", "broad_discovery"):
        s = sig(k)
        if s:
            reasons.append("Systematic scanning: " + _rest(s["text"]))
    sq = f.get("seq_dst_share")
    if (sq is not None and sq >= 0.8 and f.get("distinct_peers", 0) >= 15
            and f.get("first_contact_ties", 0) * 10 <= f.get("distinct_pairs", 0)):
        reasons.append(f"Sequential target order: {100 * sq:.0f}% of consecutive new destinations are numerically adjacent.")
    s = sig("periodic_beacon")
    if s:
        reasons.append("Regular timing: " + _rest(s["text"]))
    k = f.get("regular_retry_edges", 0)
    if k >= 1:
        s = sig("persistent_retry")
        reasons.append("Fixed-interval retries: " + (_rest(s["text"]) if s else
                       f"{plural(k, 'fully blocked connection')} at a regular interval."))
    c = a.get("cluster")
    if "CLUSTER" in a["types"] and c:
        reasons.append(f"Near-identical sessions from {len(c['hosts'])} source IPs (similarity "
                       f"{c['min_similarity']:.3f}–{c['max_similarity']:.3f}): consistent with one tool, script or "
                       "schedule, sanctioned or not.")
    pairs, rate = f.get("distinct_pairs", 0), f.get("record_rate_window_per_min")
    if pairs >= 100 and rate is not None and rate >= 30:
        reasons.append(f"High session-record rate: {pairs} destination/service pairs at {rate:.1f} session records a minute.")

    n = f.get("flows", 0)
    note = ""
    if reasons:
        cls, reasons = "likely_scripted", reasons + [SCRIPTED_LIMIT]
        ab = f.get("after_block")
        if (ab is not None and ab.get("new_services_after", 0) >= 1 and ab.get("first_change_s") is not None
                and ab["first_change_s"] >= 10):
            k = ab["new_services_after"]
            note = (f"Adaptive behaviour candidate: {plural(k, 'new service')} {'was' if k == 1 else 'were'} first "
                    f"contacted after the first fully blocked connection (at +{ab['first_block_s']:.1f}s), the first "
                    f"of them {ab['first_change_s']:.1f}s later. Observed changes in targeting after unsuccessful "
                    "connections are consistent with adaptive behaviour. Firewall telemetry cannot distinguish human "
                    "adjustment, conventional automation and AI-assisted control. A blocked attempt may be invisible "
                    "to the initiating tool except as a timeout, and a later change in traffic does not demonstrate "
                    "that the operator observed the firewall's logged decision: correlation is not proof of "
                    "response-driven adaptation.")
    elif n >= 10 and f.get("irregular_edges", 0) >= 1 and f.get("regular_edges", 0) == 0:
        cls = "consistent_with_interactive"
        reasons = [f"Irregular timing: {plural(f['irregular_edges'], 'connection')} with a timing CV of 0.5 or more "
                   f"over {cfg.min_timing_intervals} or more intervals.",
                   "No machine-speed fan-out, systematic scanning or fixed-interval connections.",
                   "Low certainty from firewall logs alone: tools can emulate these patterns."]
    else:
        cls = "mixed_unknown"
        reasons = ([f"Too few flows ({n}) to judge timing."] if n < 10 else []) + \
                  ["No timing, fan-out or scanning indicator either way."]
    return {"class": cls, "label": EXECUTION_LABEL[cls], "reasons": reasons, "adaptive_note": note}


# ------------------------------------------------------------------ threat intel in triage (spec 4.2-4.5)
LISTED_CONTACT = "listed_contact"
_LIFT = {"command_and_control": "beacon", "exfiltration": "upload"}
AI_LIST_CONTEXT = ("The CISA ARTEX list names infrastructure linked to an AI-driven penetration-testing framework; a "
                   "contact does not show who operated the activity or whether AI was involved.")
_INTEL_CONTEXT_MAX = 3
_INTEL_NOTES_MAX = 5
_EVIDENCE_MAX = 3
# the characters a typed or lookup label or key keeps in the prompt, and its longest length (code points)
_PROMPT_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 _.:|/-")
_PROMPT_TEXT_MAX = 64


def _usable_refs(m: dict) -> list[dict]:
    return [r for r in m.get("refs") or [] if r["kind"] == "exact" and not r["shared"] and not r["ignored"]]


def _shown_ref(m: dict) -> dict:
    """The ref a match is shown with: its first usable ref with confidence normal, else its first usable ref, else its
    first ref."""
    ur = _usable_refs(m)
    return next((r for r in ur if r["confidence"] == "normal"), ur[0] if ur else (m.get("refs") or [{}])[0])


def _strength(r: dict) -> str:
    if r.get("source") == "builtin":
        return ", low confidence"
    return f", weight {r['weight']}" if r.get("weight") is not None else ""


def _intel_matches(anomaly: dict) -> list[dict]:
    return list((anomaly.get("intel") or {}).get("matches") or [])


def intel_lifts(anomaly: dict) -> dict:
    """Rule 1: {pattern: match} for command_and_control (a usable contacted beacon destination) and exfiltration (a
    usable contacted upload destination), whether or not the pattern is present: the first such match with confidence
    normal, else the first."""
    out = {}
    for p, flag in _LIFT.items():
        cand = [m for m in _intel_matches(anomaly) if m.get("usable") and m["role"] == "contacted" and m.get(flag)]
        if cand:
            out[p] = next((m for m in cand if m["confidence"] == "normal"), cand[0])
    return out


def _role_word(m: dict) -> str:
    """How a match's role is shown: contacted, attempted or listed source; a permitted one that got nothing back adds
    "nothing received"."""
    w = {"contacted": "contacted", "attempted": "attempted", "source": "listed source"}[m["role"]]
    return w + (", nothing received" if m["flows"] > m["blocked"] and not m["rcvd"] else "")


def _contact_points(others: list[dict]) -> int:
    if any(m["role"] == "contacted" or (m["role"] == "source" and m["flows"] > m["blocked"]) for m in others):
        return 2
    return 1 if any(m["role"] == "attempted" for m in others) else 0


def _contact_evidence(others: list[dict]) -> list[str]:
    verb = {"contacted": "Allowed contact with", "attempted": "Blocked attempts to", "source": "Traffic from listed source"}
    ev = []
    for m in others[:_EVIDENCE_MAX]:
        r = _shown_ref(m)
        ev.append(f"{verb[m['role']]} {m['address']} ({r['label']} {r['key']}{_strength(r)}): {m['flows']} flows, "
                  f"{m['blocked']} blocked.")
    if len(others) > _EVIDENCE_MAX:
        ev.append(f"and {_more_listed(len(others) - _EVIDENCE_MAX)}")
    return ev


def _lift_evidence(p: str, m: dict) -> str:
    r = _shown_ref(m)
    if p == "command_and_control":
        return (f"Beacon destination {m['address']} is listed by {r['label']} ({r['key']}{_strength(r)}): "
                f"{m['flows'] - m['blocked']} allowed flows in the analysed window.")
    return (f"Upload destination {m['address']} is listed by {r['label']} ({r['key']}{_strength(r)}): "
            f"{_fmt_bytes(m['sent'])} sent.")


def _fmt_bytes(n) -> str:
    from .fingerprint import _fmt_bytes as fmt
    return fmt(n)


def _intel_level(behavioural: dict, qual: dict, lifts_normal: bool) -> int:
    """Rule 3's cap over the behavioural patterns: cap_lifted with the lifted qualifiers, cap_plain with the table's;
    cap_lifted when a lift has confidence normal, else max(cap_plain, min(cap_lifted, 2))."""
    def cap(q):
        top = max(QUALIFIER_RANK[q[p]] for p in behavioural)
        return top if len(behavioural) == 1 else min(3, top + 1)
    lifted = cap(qual)
    plain = cap({p: PATTERNS[p][2] for p in behavioural})
    return lifted if lifts_normal else max(plain, min(lifted, 2))


def _intel_context(anomaly: dict) -> list[str]:
    """Context lines (spec 4.4): at most 3 listed addresses (common ones get none), then the AI line once when a
    built-in ref matches."""
    shown = [m for m in _intel_matches(anomaly) if not m.get("common")]
    lines = []
    for m in shown[:_INTEL_CONTEXT_MAX]:
        r = _shown_ref(m)
        exact = [x for x in m.get("refs") or [] if x["kind"] == "exact"]
        if m.get("usable"):
            lines.append(f"Threat intel: {m['address']} is listed by {r['label']} ({r['key']}{_strength(r)}); "
                         f"{_role_word(m)}: {plural(m['flows'], 'flow')}, {m['blocked']} blocked. A listing is "
                         "reputation, not behaviour; listed cloud and VPS addresses are often reassigned.")
        elif any(x["ignored"] and not x["shared"] for x in exact):
            x = next(x for x in exact if x["ignored"] and not x["shared"])
            reason = (m.get("ignore") or {}).get("reason", "")
            lines.append(f"Threat intel: {m['address']} matches {x['label']} ({x['key']}) but is ignored ({reason}).")
        elif exact:
            x = exact[0]
            lines.append(f"Threat intel: {m['address']} is a shared egress address on {x['label']} ({x['key']}): many "
                         "unrelated users share it; do not block on this match.")
        else:
            x = (m.get("refs") or [{}])[0]
            lines.append(f"Threat intel: {m['address']} is inside {x.get('entry')} on {x.get('label')} (range match: "
                         "shown, not scored).")
    rest = len(shown) - _INTEL_CONTEXT_MAX + int((anomaly.get("intel") or {}).get("more") or 0)
    if rest > 0 and len(shown) > _INTEL_CONTEXT_MAX:
        lines.append(f"Threat intel: and {_more_listed(rest)}.")
    if any(x.get("source") == "builtin" for m in shown for x in m.get("refs") or []):
        lines.append(AI_LIST_CONTEXT)
    return lines


def _more_listed(n: int) -> str:
    return f"{n} more listed address{'' if n == 1 else 'es'}"


def _join_addrs(xs: list[str]) -> str:
    return xs[0] if len(xs) == 1 else ", ".join(xs[:-1]) + " and " + xs[-1]


def heuristic_analysis(anomaly: dict, cfg: Config | None = None) -> dict:
    """The five-part triage of one anomaly from its signals, features and annotations (set by
    annotate_anomaly; none when missing)."""
    cfg = cfg or Config()
    a, signals = anomaly, anomaly["signals"]
    f = a.get("features") or {}
    ann = a.get("annotations") or {}
    kinds = {s["kind"] for s in signals}
    entity = a["entity"]

    # attack assessment: the signal patterns (behavioural), lifted by a listed beacon or upload destination (rule 1),
    # then listed_contact over the other usable matches (rule 2); the level from the behavioural patterns (rule 3)
    pts = _patterns(signals, f)
    qual = {p: PATTERNS[p][2] for p in pts}
    usable = [m for m in _intel_matches(a) if m.get("usable")]
    lifted = {p: m for p, m in intel_lifts(a).items() if p in pts}
    for p, m in lifted.items():
        pts[p] = [pts[p][0] + 1, pts[p][1] + [_lift_evidence(p, m)]]
        qual[p] = "suspected"
    others = [m for m in usable if not any(m is x for x in lifted.values())]
    contact = _contact_points(others)
    families: dict[str, list[int]] = {}
    for p, (v, _) in pts.items():
        families.setdefault(PATTERNS[p][1], []).append(v)
    raw = min(10, sum(max(vs) + len(vs) - 1 for vs in families.values()))
    raw_all = min(10, raw + contact)  # listed_contact in a family of its own ("intel")
    order = sorted(pts, key=lambda p: (-QUALIFIER_RANK[qual[p]], -pts[p][0], _PATTERN_INDEX[p]))
    patterns = [{"key": p, "name": f"{qual[p]} {PATTERNS[p][0]}", "qualifier": qual[p],
                 "evidence": pts[p][1], "validate": PATTERNS[p][3]} for p in order]
    if contact:
        row = PATTERNS[LISTED_CONTACT]
        patterns.append({"key": LISTED_CONTACT, "name": f"{row[2]} {row[0]}", "qualifier": row[2],
                         "evidence": _contact_evidence(others), "validate": row[3]})
    rating, q_reasons = _quality(signals, f, ann)
    if raw == 0 and contact:
        level, score = "possible", contact
        label = f"possible {PATTERNS[LISTED_CONTACT][0]}"
    elif raw == 0:
        level = "unknown" if "new_host" in kinds or rating == "poor" else "no_indication"
        score = 0
        label = "unknown: insufficient evidence" if level == "unknown" else "no indication of attack-type activity"
    else:
        band = 1 if raw <= 3 else 2 if raw <= 6 else 3
        cap = _intel_level(pts, qual, any(m["confidence"] == "normal" for m in lifted.values()))
        level = _BY_RANK[min(band, cap)]
        score = min(raw_all, BAND_MAX[level])
        label = (f"{level} {PATTERNS[order[0]][0]}" if len(order) == 1
                 else f"{_LEVEL_TEXT[level]}: {_join([x['name'] for x in patterns if x['key'] != LISTED_CONTACT])}")

    execution = _execution(a, f, cfg)

    # context
    context = []
    c = a.get("cluster")
    if "CLUSTER" in a["types"] and c:
        context.append(f"CLUSTER {c['id']}: near-identical to sessions from {len(c['hosts'])} source IPs in this run; "
                       "consistent with automation, sanctioned or not; the operator cannot be determined from "
                       "firewall logs.")
    if "OUTLIER" in a["types"]:
        context.append(f"OUTLIER: nearest baseline similarity {a['nn_score']:.3f}; unusual is not the same as malicious.")
    n = f.get("flows", 0)
    if any(p in pts for p in _DISCOVERY) and n > 0:
        b = f.get("blocked_flows", 0)
        context.append(f"Blocked share: {b} of {n} flows ({100 * b / n:.0f}%).")
    ap = ann.get("approved_source")
    if ap and not ap["expired"]:
        context.append(f"Approved source ({ap['purpose']}, owner {ap['owner']}"
                       f"{', expires ' + ap['expires'] if ap['expires'] else ''}): still scored; an approved source "
                       "can still be compromised.")
    elif ap:
        context.append(f"The approved-source entry for {ap['cidr']} ({ap['purpose']}, owner {ap['owner']}) expired on "
                       f"{ap['expires']}: treated as not approved.")
    elif ann.get("approved_list_in_use"):
        context.append("Not listed as an approved source.")
    role = ann.get("asset_role")
    if role:
        context.append(f"Asset role of {entity}: {role['role']} ({role['cidr']}).")
    context.extend(_intel_context(a))

    # recommended actions
    acts = [f"Identify the device and user behind {entity} at the session start (DHCP, VPN, NAC, AD or FSSO logs): "
            "an IP address is not a person or device."]
    if any(p in pts for p in _DISCOVERY):
        acts.append(f"Check whether {entity} is an authorised scanner, monitoring or management tool; if not, look "
                    "for scanning tools on it (EDR).")
    if any(p in pts for p in _ACCESS_REVIEW):
        acts.append("Review authentication and remote-access logs on the contacted servers: the firewall shows "
                    "permitted or blocked connections, not logons.")
    auth = sorted({x for s in signals if s["kind"] == "novel_service" for x in (s.get("details") or [])
                   if x in AUTH_SERVICES})
    if auth:
        acts.append(f"Review authentication logs for {', '.join(auth)} on the destinations: the firewall permitted "
                    "the connections but does not show whether a logon succeeded.")
    if "authentication_abuse" in pts:
        acts.append("Review authentication logs on the destinations for repeated or failed logons; firewall traffic "
                    "alone does not reveal failed logins.")
    if "command_and_control" in pts:
        acts.append("Validate the periodic destinations against DNS, proxy, endpoint and threat-intelligence data "
                    "before blocking them.")
    if "exfiltration" in pts:
        acts.append("Compare the transfer with backups and approved business transfers; firewall logs do not show "
                    "data contents.")
    if usable:
        acts.append(f"Check what {entity} exchanged with {_join_addrs([m['address'] for m in usable[:3]])} (proxy, DNS, "
                    "EDR) before blocking: a listing alone does not establish what happened.")
    if "persistent_retry" in kinds:
        acts.append(f"Find the process on {entity} that keeps retrying the blocked destination: often a "
                    "misconfiguration, sometimes blocked command-and-control.")
    if "CLUSTER" in a["types"]:
        acts.append("Find the common scheduler, deployment or management mechanism across the clustered source IPs "
                    "(GPO, scheduled task, RMM); the cluster does not show who controls it.")
    if ap and not ap["expired"]:
        acts.append(f"Confirm with {ap['owner']} that this activity matches the approved purpose ({ap['purpose']}); "
                    "an approved source can still be compromised.")
    if "new_host" in kinds:
        acts.append(f"Let the baseline collect more history for {entity} before relying on novelty signals.")

    # summary (framework "Recommended reporting language")
    tgt = (f"targeting {plural(f.get('distinct_peers', 0), 'IP')} and "
           f"{plural(f.get('distinct_services', 0), 'service')}")
    s1 = {"likely_scripted": f"Likely automated network activity from {entity} {tgt}.",
          "consistent_with_interactive": f"Network activity from {entity} consistent with interactive use (low "
                                         f"certainty), {tgt}.",
          "mixed_unknown": f"Network activity from {entity} of undetermined execution type, {tgt}."}[execution["class"]]
    if score > 0:
        evidence: list[str] = []
        for x in patterns:
            for e in x["evidence"]:
                if e not in evidence:
                    evidence.append(e)
        s2 = f"Attack assessment: {label}. Evidence: {'; '.join(evidence)}."
    elif level == "no_indication":
        s2 = (f"Attack assessment: no indication of attack-type activity; flagged as {'/'.join(a['types'])} because "
              f"{' and '.join(_TYPE_WHY[t] for t in a['types'] if t in _TYPE_WHY)}.")
    else:
        s2 = "Attack assessment: unknown, insufficient evidence."
    notable = [s["text"] for s in signals if s["kind"] != "new_host"][:3]
    if score == 0 and notable:
        s2 += f" Notable: {'; '.join(notable)}."

    return {
        "format": FORMAT_VERSION,
        "backend": "heuristic",
        "summary": " ".join([s1, s2, IMPACT_SENTENCE, AI_SENTENCE]),
        "attack_assessment": {"level": level, "label": label, "score": score, "patterns": patterns},
        "execution": execution,
        "evidence_quality": {"rating": rating, "reasons": q_reasons, "not_checked": NOT_CHECKED},
        "impact": IMPACT,
        "ai_involvement": AI_INVOLVEMENT,
        "context": context,
        "attack_techniques": sorted({PATTERNS[p][4] for p in pts if PATTERNS[p][4]}),
        "recommended_actions": acts,
    }


# ------------------------------------------------------------------ the LLM
_PROMPT_KEYS = ("session_id", "entity", "start", "types", "nn_score", "own_history_score", "cluster", "signals",
                "fingerprint", "features", "edges_in_time_order", "annotations", "intel")


def _prompt_text(s) -> str:
    """A typed or lookup label, key or ignore reason as the prompt carries it: only A-Z a-z 0-9 space _ . : | / -, at
    most 64 code points (it may come from a feed)."""
    return "".join(c for c in str(s) if c in _PROMPT_CHARS)[:_PROMPT_TEXT_MAX]


def _prompt_ref(r: dict) -> dict:
    if r.get("source") == "builtin":
        return dict(r)
    return {**r, "label": _prompt_text(r.get("label", "")), "key": _prompt_text(r.get("key", ""))}


def prompt_intel(intel: dict) -> dict:
    """The copy of anomaly["intel"] the prompt carries: typed and lookup labels and keys cleaned, ignore reasons too;
    descriptions are never in a match."""
    out = []
    for m in intel.get("matches") or []:
        c = {**m, "refs": [_prompt_ref(r) for r in m.get("refs") or []]}
        if m.get("ignore"):
            c["ignore"] = {**m["ignore"], "reason": _prompt_text(m["ignore"].get("reason", ""))}
        out.append(c)
    return {"matches": out, "more": intel.get("more", 0)}


def _intel_notes(anomaly: dict) -> list[str]:
    ms = _intel_matches(anomaly)
    lines = []
    for m in ms[:_INTEL_NOTES_MAX]:
        r = _prompt_ref(_shown_ref(m))
        flags = ""
        if not m.get("usable"):
            if any(x["kind"] == "exact" and x["shared"] for x in m.get("refs") or []):
                flags += "; shared egress: do not block"
            if m.get("common"):
                flags += f"; common: used by {max(m.get('common_sources') or [0])} source IPs"
            if m.get("ignored") and m.get("ignore"):
                flags += f"; ignored: {_prompt_text(m['ignore'].get('reason', ''))}"
            if not any(x["kind"] == "exact" for x in m.get("refs") or []):
                flags += "; range match: not scored"
        lines.append(f"THREAT INTEL (reputation, not behaviour): {m['address']} {_role_word(m)} ({r.get('label')} "
                     f"{r.get('key')}{_strength(r)}; {m['flows']} flows, {m['blocked']} blocked){flags}.")
    rest = len(ms) - _INTEL_NOTES_MAX + int((anomaly.get("intel") or {}).get("more") or 0)
    if rest > 0 and len(ms) > _INTEL_NOTES_MAX:
        lines.append(f"THREAT INTEL: and {_more_listed(rest)}.")
    return lines


def prompt_notes(anomaly: dict) -> list[str]:
    """The lines after the evidence: approved source, asset role and run warnings (from the annotations)."""
    ann = anomaly.get("annotations") or {}
    entity, lines = anomaly["entity"], []
    ap = ann.get("approved_source")
    if ap and not ap["expired"]:
        lines.append(f"APPROVED SOURCE: {entity} is listed as an approved source ({ap['purpose']}, owner {ap['owner']}"
                     f"{', expires ' + ap['expires'] if ap['expires'] else ''}). Still assess it; an approved source "
                     "can still be compromised.")
    elif ap:
        lines.append(f"APPROVED SOURCE: the entry for {ap['cidr']} ({ap['purpose']}, owner {ap['owner']}) expired on "
                     f"{ap['expires']}; treat {entity} as not approved.")
    elif ann.get("approved_list_in_use"):
        lines.append(f"APPROVED SOURCE: {entity} is not listed as an approved source.")
    role = ann.get("asset_role")
    if role:
        lines.append(f"ASSET ROLE: {role['role']} ({role['cidr']}).")
    lines.extend(_intel_notes(anomaly))
    warnings = ann.get("run_warnings") or []
    if warnings:
        lines.append("RUN WARNINGS (data quality):\n" + "\n".join(f"- [{w['severity']}] {w['text']}" for w in warnings))
    return lines


def build_prompt(anomaly: dict, anomaly_type: str | None = None) -> str:
    # intel only when it holds a match: with none the prompt is the 0.4.1 prompt, byte for byte
    evidence = {k: (prompt_intel(anomaly[k]) if k == "intel" else anomaly[k]) for k in _PROMPT_KEYS
                if k in anomaly and (k != "intel" or (anomaly[k] or {}).get("matches"))}
    notes = prompt_notes(anomaly)
    return (f"{CONTEXT[anomaly_type or type_of(anomaly)]}\n\nSESSION EVIDENCE (JSON):\n"
            f"{json.dumps(evidence, indent=1, default=str)}\n\n"
            + ("\n".join(notes) + "\n\n" if notes else "")
            + "Return your assessment in the required JSON format.")


def post_check(answer: dict, anomaly: dict | None = None) -> dict:
    """Hold an LLM answer to the pattern table: no pattern stronger than its table qualifier (and
    named after it), and a score in 0..10 within its level's band. With the anomaly (spec 4.5): (a) listed_contact
    is dropped when the anomaly has no usable match; (b) command-and-control or exfiltration may be suspected only when
    rule 1 lifts it for this anomaly; (c) an answer with listed_contact or a raised qualifier has its level capped by
    rule 3 over its other patterns (listed_contact alone: at most possible, score at most 2); (d) the score is clamped
    to the band."""
    aa = answer.get("attack_assessment") or {}
    lifts = intel_lifts(anomaly) if anomaly is not None else {}
    if anomaly is not None and isinstance(aa.get("patterns"), list) \
            and not any(m.get("usable") for m in _intel_matches(anomaly)):
        aa["patterns"] = [p for p in aa["patterns"] if not (isinstance(p, dict) and p.get("key") == LISTED_CONTACT)]
    raised = False
    for p in aa.get("patterns") or []:
        row = PATTERNS.get(p.get("key"))
        if row is None:
            continue
        ceiling = "suspected" if p.get("key") in lifts else row[2]
        q = p.get("qualifier")
        if QUALIFIER_RANK.get(q, 0) == 0 or QUALIFIER_RANK[q] > QUALIFIER_RANK[ceiling]:
            q = ceiling
        raised = raised or QUALIFIER_RANK[q] > QUALIFIER_RANK[row[2]]
        p["qualifier"] = q
        p["name"] = f"{q} {row[0]}"
    keys = [p.get("key") for p in aa.get("patterns") or [] if PATTERNS.get(p.get("key")) is not None]
    contact_only = False
    if anomaly is not None and (LISTED_CONTACT in keys or raised) and aa.get("level") in QUALIFIER_RANK:
        behavioural = {p["key"]: p["qualifier"] for p in aa["patterns"]
                       if PATTERNS.get(p.get("key")) is not None and p["key"] != LISTED_CONTACT}
        if behavioural:
            normal = any(lifts[k]["confidence"] == "normal" for k in behavioural if k in lifts)
            cap = _intel_level(behavioural, behavioural, normal)
        else:
            cap, contact_only = 1, True
        aa["level"] = _BY_RANK[min(QUALIFIER_RANK[aa["level"]], cap)]
    if "score" in aa:
        score = aa["score"]
        ok = isinstance(score, (int, float)) and not isinstance(score, bool) and math.isfinite(score)
        score = int(score) if ok else 0
        aa["score"] = min(max(0, min(10, score)), BAND_MAX.get(aa.get("level"), 10), 2 if contact_only else 10)
    return answer


class ClaudeAnalyst:
    def __init__(self, model: str = "claude-opus-5-5", effort: str = "medium"):
        import anthropic  # optional dependency: pip install anthropic
        self.client = anthropic.Anthropic()
        self.model, self.effort = model, effort

    def analyse(self, anomaly: dict, anomaly_type: str) -> dict:
        resp = self.client.beta.messages.create(
            model=self.model,
            max_tokens=16000,
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",  # re-run on a fallback model if the request is declined
            system=SYSTEM_PROMPT,
            output_config={"effort": self.effort,
                           "format": {"type": "json_schema", "schema": RESPONSE_SCHEMA}},
            messages=[{"role": "user", "content": build_prompt(anomaly, anomaly_type)}],
        )
        if resp.stop_reason == "refusal":
            raise RuntimeError(f"model declined the analysis: {resp.stop_details}")
        text = next(b.text for b in resp.content if b.type == "text")
        return {"format": FORMAT_VERSION, "backend": "claude", **post_check(json.loads(text), anomaly)}


def analyse_all(report: dict, backend: str = "heuristic", model: str | None = None, *,
                cfg: Config | None = None, run_warnings: list[dict] | None = None) -> dict:
    """Annotate and triage every anomaly, then sort them by level and score (highest first).

    run_warnings: [{"severity": "major"|"minor", "text"}] about the data (e.g. a session file
    from an older version); kept with the report and in each anomaly's annotations, where they
    set the evidence quality."""
    cfg = cfg or Config()
    report["run_warnings"] = list(run_warnings or [])
    llm = None
    if backend == "claude":
        try:
            llm = ClaudeAnalyst(model=model or "claude-opus-5-5")
        except Exception as e:  # SDK missing / no credentials: degrade to heuristic
            report["analyst_error"] = f"Claude analyst unavailable ({e!r}); used heuristic analyst"
            print(f"warning: {report['analyst_error']}")
    for a in report["anomalies"]:
        annotate_anomaly(a, cfg, report["run_warnings"])
        if llm:
            try:
                a["analysis"] = llm.analyse(a, type_of(a))
                continue
            except Exception as e:  # fall back so one failure doesn't lose the report
                a["analysis_error"] = repr(e)
        a["analysis"] = heuristic_analysis(a, cfg)
    report["anomalies"].sort(key=lambda a: (-LEVEL_RANK.get(a["analysis"]["attack_assessment"]["level"], 0),
                                            -a["analysis"]["attack_assessment"]["score"]))
    report["patterns"] = pattern_summary(report, cfg)
    return report
