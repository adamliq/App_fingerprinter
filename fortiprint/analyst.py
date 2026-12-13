"""Context-aware AI analyst.

As in PLoB, the instructions depend on *why* a session was flagged: an
OUTLIER asks "what makes this unique?", a CLUSTER asks "is this a bot?".

Backends:
* ``heuristic`` - offline, deterministic scoring from the key signals.
* ``claude``    - Claude via the Anthropic SDK with a JSON-schema response.
"""
from __future__ import annotations

import json

SYSTEM_PROMPT = """You are a senior SOC analyst triaging behavioural anomalies detected in \
FortiGate firewall traffic logs. You only have network metadata: source/destination IPs, \
ports/protocols, firewall action, byte counts and timing. There are no payloads, \
usernames or process data, so reason about what the connection pattern implies and be \
explicit about what cannot be known from IP-level data. Typical benign explanations \
include IT administration, software deployment, backup jobs, vulnerability scanners and \
monitoring. Typical malicious explanations include use of stolen credentials, internal \
reconnaissance, lateral movement, command-and-control beaconing and data exfiltration. \
Score risk from 0 (benign) to 10 (confirmed compromise); risk_score must equal the sum of \
the risk_factors score_modifiers, clamped to 0-10."""

CONTEXT = {
    "OUTLIER": (
        "CONTEXT FOR THIS ANALYSIS: You are analysing an OUTLIER. Its behaviour is less similar "
        "to anything in the historical baseline than the outlier threshold. Your primary goal is "
        "to determine WHY this session is so unique. Focus on never-before-seen peers and "
        "services, admin protocols (SMB/RDP/WinRM/SSH) used toward new internal hosts, scan "
        "patterns, blocked connections and unusual outbound volume."
    ),
    "CLUSTER": (
        "CONTEXT FOR THIS ANALYSIS: You are analysing a session from a CLUSTER of near-identical "
        "sessions originating from DIFFERENT source IPs. Your primary goal is to determine "
        "whether this is a BOT, SCRIPT, worm or other automated attack versus sanctioned "
        "automation (deployment, backup, monitoring). Focus on the lack of variation, the "
        "precision and order of connections, periodic timing and shared external peers."
    ),
}

RESPONSE_SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "verdict": {"type": "string", "enum": ["benign", "suspicious", "likely_malicious"]},
        "risk_factors": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {"score_modifier": {"type": "integer"}, "explanation": {"type": "string"}},
                "required": ["score_modifier", "explanation"],
                "additionalProperties": False,
            },
        },
        "risk_score": {"type": "integer"},
        "attack_techniques": {"type": "array", "items": {"type": "string"},
                              "description": "MITRE ATT&CK technique IDs and names suggested by the pattern"},
        "recommended_actions": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["summary", "verdict", "risk_factors", "risk_score", "attack_techniques", "recommended_actions"],
    "additionalProperties": False,
}

_TECHNIQUES = {
    "horizontal_sweep": "T1046 Network Service Discovery",
    "vertical_scan": "T1046 Network Service Discovery",
    "machine_speed_fanout": "T1046 Network Service Discovery",
    "lateral_admin_fanout": "T1021 Remote Services",
    "novel_service": "T1078 Valid Accounts (possible)",
    "periodic_beacon": "T1071 Application Layer Protocol (C2)",
    "large_upload": "T1048 Exfiltration Over Alternative Protocol / T1041",
    "rare_external_peer": "T1071 Application Layer Protocol (C2)",
}


def build_prompt(anomaly: dict, anomaly_type: str) -> str:
    evidence = {k: anomaly[k] for k in (
        "session_id", "entity", "types", "nn_score", "own_history_score", "cluster",
        "signals", "fingerprint", "features", "edges") if k in anomaly}
    return (f"{CONTEXT[anomaly_type]}\n\nSESSION EVIDENCE (JSON):\n"
            f"{json.dumps(evidence, indent=1, default=str)}\n\n"
            "Return your assessment in the required JSON format.")


def heuristic_analysis(anomaly: dict, anomaly_type: str) -> dict:
    factors = []
    for s in anomaly["signals"]:
        if s["kind"] == "new_host":
            continue
        factors.append({"score_modifier": s["severity"], "explanation": s["text"]})
    if anomaly_type == "CLUSTER" and anomaly.get("cluster"):
        c = anomaly["cluster"]
        factors.append({"score_modifier": 2, "explanation":
                        f"Near-identical behaviour from {len(c['hosts'])} hosts "
                        f"(similarity {c['min_similarity']}-{c['max_similarity']}) suggests automation"})
    if anomaly["nn_score"] < 0.5:
        factors.append({"score_modifier": 1,
                        "explanation": f"Very low similarity to any baseline session ({anomaly['nn_score']})"})
    score = max(0, min(10, sum(f["score_modifier"] for f in factors)))
    verdict = "likely_malicious" if score >= 7 else "suspicious" if score >= 3 else "benign"
    kinds = {s["kind"] for s in anomaly["signals"]}
    return {
        "summary": f"{anomaly_type} session from {anomaly['entity']}: "
                   + ("; ".join(s["text"] for s in anomaly["signals"][:3]) or "no strong key signals"),
        "verdict": verdict,
        "risk_factors": factors,
        "risk_score": score,
        "attack_techniques": sorted({_TECHNIQUES[k] for k in kinds if k in _TECHNIQUES}),
        "recommended_actions": _actions(kinds, anomaly),
    }


def _actions(kinds: set[str], a: dict) -> list[str]:
    acts = [f"Identify the user(s) logged on to {a['entity']} at the session start (AD/DHCP/FSSO logs) "
            "and confirm the activity with them"]
    if kinds & {"horizontal_sweep", "vertical_scan", "machine_speed_fanout", "lateral_admin_fanout"}:
        acts.append("Check EDR on the source for scanners/remote-admin tools and review auth logs on the contacted servers")
    if kinds & {"periodic_beacon", "rare_external_peer", "large_upload"}:
        acts.append("Look up the rare external peers in threat intel; consider blocking them on the FortiGate")
    if "CLUSTER" in a["types"]:
        acts.append("Find the common scheduler/deployment mechanism across the clustered hosts (GPO, scheduled task, RMM)")
    return acts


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
        return json.loads(text)


def analyse_all(report: dict, backend: str = "heuristic", model: str | None = None) -> dict:
    llm = None
    if backend == "claude":
        try:
            llm = ClaudeAnalyst(model=model or "claude-opus-5-5")
        except Exception as e:  # SDK missing / no credentials: degrade to heuristic
            report["analyst_error"] = f"Claude analyst unavailable ({e!r}); used heuristic analyst"
            print(f"warning: {report['analyst_error']}")
    for a in report["anomalies"]:
        atype = "CLUSTER" if "CLUSTER" in a["types"] else "OUTLIER"
        if llm:
            try:
                a["analysis"] = {"backend": "claude", **llm.analyse(a, atype)}
                continue
            except Exception as e:  # fall back so one failure doesn't lose the report
                a["analysis_error"] = repr(e)
        a["analysis"] = {"backend": "heuristic", **heuristic_analysis(a, atype)}
    report["anomalies"].sort(key=lambda a: -a["analysis"]["risk_score"])
    return report
