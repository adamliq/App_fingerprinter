// Context-aware analyst - mirrors fortiprint/analyst.py.
// heuristicAnalysis() runs fully in the browser. buildPrompt() produces the
// OUTLIER/CLUSTER-specific prompt so an analyst can hand the evidence to an LLM.
export const SYSTEM_PROMPT =
  "You are a senior SOC analyst triaging behavioural anomalies detected in FortiGate firewall traffic logs. " +
  "You only have network metadata: source/destination IPs, ports/protocols, firewall action, byte counts and timing. " +
  "There are no payloads, usernames or process data, so reason about what the connection pattern implies and be " +
  "explicit about what cannot be known from IP-level data. Typical benign explanations include IT administration, " +
  "software deployment, backup jobs, vulnerability scanners and monitoring. Typical malicious explanations include " +
  "use of stolen credentials, internal reconnaissance, lateral movement, command-and-control beaconing and data " +
  "exfiltration. Score risk from 0 (benign) to 10 (confirmed compromise); risk_score must equal the sum of the " +
  "risk_factors score_modifiers, clamped to 0-10.";

export const CONTEXT = {
  OUTLIER:
    "CONTEXT FOR THIS ANALYSIS: You are analysing an OUTLIER. Its behaviour is less similar to anything in the " +
    "historical baseline than the outlier threshold. Your primary goal is to determine WHY this session is so unique. " +
    "Focus on never-before-seen peers and services, admin protocols (SMB/RDP/WinRM/SSH) used toward new internal " +
    "hosts, scan patterns, blocked connections and unusual outbound volume.",
  CLUSTER:
    "CONTEXT FOR THIS ANALYSIS: You are analysing a session from a CLUSTER of near-identical sessions originating " +
    "from DIFFERENT source IPs. Your primary goal is to determine whether this is a BOT, SCRIPT, worm or other " +
    "automated attack versus sanctioned automation (deployment, backup, monitoring). Focus on the lack of variation, " +
    "the precision and order of connections, periodic timing and shared external peers.",
};

const TECHNIQUES = {
  horizontal_sweep: "T1046 Network Service Discovery",
  vertical_scan: "T1046 Network Service Discovery",
  machine_speed_fanout: "T1046 Network Service Discovery",
  lateral_admin_fanout: "T1021 Remote Services",
  novel_service: "T1078 Valid Accounts (possible)",
  periodic_beacon: "T1071 Application Layer Protocol (C2)",
  large_upload: "T1048 Exfiltration Over Alternative Protocol / T1041",
  rare_external_peer: "T1071 Application Layer Protocol (C2)",
};

export const anomalyType = (a) => (a.types.includes("CLUSTER") ? "CLUSTER" : "OUTLIER");

export function buildPrompt(a) {
  const t = anomalyType(a);
  const evidence = {};
  for (const k of ["session_id", "entity", "types", "nn_score", "own_history_score", "cluster",
                   "signals", "fingerprint", "features", "edges"]) if (k in a) evidence[k] = a[k];
  return `${SYSTEM_PROMPT}\n\n${CONTEXT[t]}\n\nSESSION EVIDENCE (JSON):\n${JSON.stringify(evidence, null, 1)}\n\n` +
    "Return JSON with: summary, verdict (benign|suspicious|likely_malicious), risk_factors " +
    "[{score_modifier, explanation}], risk_score, attack_techniques, recommended_actions.";
}

function actions(kinds, a) {
  const acts = [`Identify the user(s) logged on to ${a.entity} at the session start (AD/DHCP/FSSO logs) and confirm the activity with them`];
  const has = (...ks) => ks.some((k) => kinds.has(k));
  if (has("horizontal_sweep", "vertical_scan", "machine_speed_fanout", "lateral_admin_fanout"))
    acts.push("Check EDR on the source for scanners/remote-admin tools and review auth logs on the contacted servers");
  if (has("periodic_beacon", "rare_external_peer", "large_upload"))
    acts.push("Look up the rare external peers in threat intel; consider blocking them on the FortiGate");
  if (a.types.includes("CLUSTER"))
    acts.push("Find the common scheduler/deployment mechanism across the clustered hosts (GPO, scheduled task, RMM)");
  return acts;
}

export function heuristicAnalysis(a) {
  const t = anomalyType(a);
  const factors = a.signals.filter((s) => s.kind !== "new_host")
    .map((s) => ({ score_modifier: s.severity, explanation: s.text }));
  if (t === "CLUSTER" && a.cluster) {
    factors.push({ score_modifier: 2, explanation:
      `Near-identical behaviour from ${a.cluster.hosts.length} hosts (similarity ${a.cluster.min_similarity}-${a.cluster.max_similarity}) suggests automation` });
  }
  if (a.nn_score < 0.5) factors.push({ score_modifier: 1, explanation: `Very low similarity to any baseline session (${a.nn_score})` });
  const score = Math.max(0, Math.min(10, factors.reduce((s, f) => s + f.score_modifier, 0)));
  const verdict = score >= 7 ? "likely_malicious" : score >= 3 ? "suspicious" : "benign";
  const kinds = new Set(a.signals.map((s) => s.kind));
  return {
    backend: "heuristic",
    summary: `${t} session from ${a.entity}: ` + (a.signals.slice(0, 3).map((s) => s.text).join("; ") || "no strong key signals"),
    verdict, risk_factors: factors, risk_score: score,
    attack_techniques: [...new Set([...kinds].filter((k) => k in TECHNIQUES).map((k) => TECHNIQUES[k]))].sort(),
    recommended_actions: actions(kinds, a),
  };
}

export function analyseAll(report) {
  for (const a of report.anomalies) a.analysis = heuristicAnalysis(a);
  report.anomalies.sort((x, y) => y.analysis.risk_score - x.analysis.risk_score);
  return report;
}
