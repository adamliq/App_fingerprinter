// Triage (heuristic, optional LLM) - mirrors fortiprint/analyst.py. Five separate parts, as in the
// framework: attack assessment, execution, evidence quality, impact and AI involvement. As in PLoB,
// the LLM context depends on why a session was flagged (OUTLIER or CLUSTER).
// heuristicAnalysis() runs fully in the browser; buildPrompt() produces the prompt an analyst can
// hand to an LLM. Strings, ordering and rounding must equal Python's (tests/test_js_parity.py).
import { ADMIN_PORTS, AUTH_SERVICES, DEFAULT_CONFIG } from "./config.js";
import { cidrEntry } from "./net.js";
import { pyFixed } from "./pyfmt.js";
import { FORMAT_VERSION } from "./version.js";

export const SYSTEM_PROMPT =
  "You are a SOC analyst triaging behavioural anomalies found in FortiGate firewall traffic logs. You only have "
  + "network metadata: source and destination IPs, ports and protocols, the firewall's action, byte counts and timing. "
  + "There are no payloads, user names or process data, so reason about what the connection pattern implies and say "
  + "what IP-level data cannot show. An IP address identifies a network endpoint at a time, not a person or device. "
  + "A port suggests a service; it does not establish it. A firewall allow means the policy permitted the traffic; it "
  + "does not show that a connection, logon or exploit succeeded. \"Blocked\" counts policy denies and, depending on "
  + "the data source, connections that got no reply (ip-conn) or UTM blocks; a blocked attempt does not show malicious "
  + "intent, and it may be invisible to the initiating tool except as a timeout. Benign explanations include IT "
  + "administration, software deployment, backups, vulnerability scanners and monitoring; attack-type patterns include "
  + "scanning, lateral movement, authentication abuse, command-and-control and exfiltration.\n"
  + "Answer in five separate parts. Execution and anomaly context must not raise the attack assessment; poor evidence "
  + "may make it unknown.\n"
  + "1. attack_assessment: level no_indication, possible, suspected or likely (firewall-only), or unknown when the "
  + "evidence is insufficient. Give each pattern its own qualifier: horizontal scanning, vertical scanning and broad "
  + "network discovery can be suspected; lateral movement, restricted-service targeting, new management-service "
  + "access, authentication abuse, command-and-control and exfiltration are at most possible from firewall metadata. "
  + "The overall level is at most the qualifier of a single pattern, or one step above the strongest qualifier when "
  + "there are several. Score 0-10, where 10 is the strongest firewall-only indication, never a confirmed compromise; "
  + "at most 3 for possible and 6 for suspected. Use attack-type evidence only: being an OUTLIER or part of a CLUSTER "
  + "is not evidence of attack.\n"
  + "2. execution: likely_scripted, consistent_with_interactive or mixed_unknown, with reasons. Likely scripted "
  + "automation does not identify who created or controlled the tool. Changes in targeting after unsuccessful "
  + "connections are at most consistent with adaptive behaviour: a later change in traffic does not demonstrate that "
  + "the operator observed the firewall's logged decision, correlation is not proof of response-driven adaptation, and "
  + "firewall telemetry cannot distinguish human adjustment, conventional automation and AI-assisted control.\n"
  + "3. evidence_quality: good, limited or poor, with reasons (history, sample size, run warnings), and not_checked "
  + "as given in the schema.\n"
  + "4. impact: \"Not established by firewall logs.\"\n"
  + "5. ai_involvement: \"Unknown; no corroborating evidence.\" Never estimate the probability of AI involvement from "
  + "rate or timing.\n"
  + "Do not name who or what operated the activity (a person, a script's author or an AI) in any field: the execution "
  + "part describes how the traffic was generated, not who controlled it.\n"
  + "Mark every MITRE ATT&CK label as possible, for example \"T1046 Network Service Discovery (possible)\".";

export const CONTEXT = {
  OUTLIER:
    "CONTEXT FOR THIS ANALYSIS: You are analysing an OUTLIER: its behaviour is less similar to anything in the "
    + "historical baseline than the outlier threshold. Explain what makes it unusual: never-before-seen peers and "
    + "services, admin ports (SMB/RDP/WinRM/SSH) toward new internal hosts, scan patterns, blocked connections and "
    + "unusual outbound volume. Unusual is not the same as malicious.",
  CLUSTER:
    "CONTEXT FOR THIS ANALYSIS: You are analysing a session from a CLUSTER of near-identical sessions from "
    + "DIFFERENT source IPs. Near-identical behaviour is consistent with automation, sanctioned or not: deployment, "
    + "backup and monitoring tools, or a worm or bot. The operator cannot be determined from firewall logs. Look at "
    + "the lack of variation, the order and timing of connections and shared external peers, and say what would tell "
    + "sanctioned from unsanctioned automation.",
};

// The fixed texts of the five parts.
export const IMPACT = "Not established by firewall logs.";
export const AI_INVOLVEMENT = "Unknown; no corroborating evidence.";
export const NOT_CHECKED = "Not checked by this version: unrecognised firewall actions, duplicate records, whether denied "
  + "traffic is logged, connection outcome and device/VDOM scope.";
// The fixed tail of every summary (framework "Recommended reporting language").
export const IMPACT_SENTENCE = "Impact is unconfirmed: not established by firewall logs.";
export const AI_SENTENCE = "AI involvement is unconfirmed.";
const SCRIPTED_LIMIT = "Does not identify who created or controlled the tool.";
const GOOD_QUALITY = "Enough history and flows, and no warnings for this run.";

// Attack-type patterns, in table order: key -> [name, family, qualifier, validate, ATT&CK label or null].
// The qualifier is the strongest a pattern can carry from firewall metadata alone.
export const PATTERNS = {
  horizontal_scanning: [
    "horizontal scanning", "discovery", "suspected",
    "Validate ownership, authorisation and asset context; compare with monitoring, discovery and management tools.",
    "T1046 Network Service Discovery (possible)"],
  vertical_scanning: [
    "vertical scanning", "discovery", "suspected",
    "Compare with authorised scanners, troubleshooting and the asset's role.",
    "T1046 Network Service Discovery (possible)"],
  broad_discovery: [
    "broad network discovery", "discovery", "suspected",
    "More suspicious from an asset without a discovery function: check the asset's role and approved scanners.",
    "T1046 Network Service Discovery (possible)"],
  lateral_movement: [
    "lateral movement", "access", "possible",
    "Correlate endpoint identity, processes and authentication events on the destinations.",
    "T1021 Remote Services (possible)"],
  restricted_service_targeting: [
    "restricted-service targeting", "access", "possible",
    "Check the raw action: a policy deny suggests a prohibited service; ip-conn only that nothing answered. Then "
    + "check the policy, asset ownership and intended access paths; a blocked attempt does not establish intent.",
    "T1021 Remote Services (possible; attempts blocked)"],
  management_service_access: [
    "new management-service access", "access", "possible",
    "Ports suggest services: confirm with application identification and host logs.",
    null],
  authentication_abuse: [
    "authentication abuse", "access", "possible",
    "Firewall traffic alone does not reveal failed logins: obtain identity, VPN or host authentication logs.",
    "T1110 Brute Force (possible)"],
  command_and_control: [
    "command-and-control", "c2", "possible",
    "Validate against DNS, endpoint, proxy or threat-intelligence data.",
    "T1071 Application Layer Protocol (possible command-and-control)"],
  exfiltration: [
    "exfiltration", "exfil", "possible",
    "Compare with backups and business transfers; firewall logs do not establish data contents.",
    "T1048 Exfiltration Over Alternative Protocol / T1041 Exfiltration Over C2 Channel (possible)"],
};
const PATTERN_INDEX = Object.fromEntries(Object.keys(PATTERNS).map((k, i) => [k, i]));
// Attack-type signals -> [pattern, points]; novel_service and the beacon's external rule are in patternsOf.
const SIGNAL_PATTERN = {
  horizontal_sweep: ["horizontal_scanning", 5], vertical_scan: ["vertical_scanning", 5],
  broad_discovery: ["broad_discovery", 4], lateral_admin_fanout: ["lateral_movement", 6],
  blocked_admin_fanout: ["restricted_service_targeting", 2], auth_service_repeat: ["authentication_abuse", 3],
  periodic_beacon: ["command_and_control", 3], large_upload: ["exfiltration", 5],
};
const DISCOVERY = ["horizontal_scanning", "vertical_scanning", "broad_discovery"];
const ACCESS_REVIEW = ["lateral_movement", "restricted_service_targeting", "management_service_access"];

export const QUALIFIER_RANK = { possible: 1, suspected: 2, likely: 3 };
const BY_RANK = { 1: "possible", 2: "suspected", 3: "likely" };
// The highest score each level allows (scores always lie in their level's band).
export const BAND_MAX = { no_indication: 0, unknown: 0, possible: 3, suspected: 6, likely: 10 };
export const LEVEL_RANK = { likely: 4, suspected: 3, possible: 2, unknown: 1, no_indication: 0 };
const LEVEL_TEXT = { possible: "possible", suspected: "suspected", likely: "likely (firewall-only)" };
export const EXECUTION_LABEL = {
  likely_scripted: "Likely scripted automation",
  consistent_with_interactive: "Consistent with interactive activity",
  mixed_unknown: "Mixed / unknown",
};
const TYPE_WHY = { OUTLIER: "it is unlike the baseline", CLUSTER: "near-identical sessions came from several source IPs" };

export const plural = (n, one) => `${n} ${n === 1 ? one : `${one}s`}`;

/** "a", "a and b", "a, b and c", or the first three and "and N more patterns". */
function join(xs) {
  if (xs.length <= 1) return xs.join("");
  if (xs.length > 3) return `${xs.slice(0, 3).join(", ")} and ${plural(xs.length - 3, "more pattern")}`;
  return `${xs.slice(0, -1).join(", ")} and ${xs[xs.length - 1]}`;
}

/** The text after the first ": " (all of it when there is none). */
function rest(text) {
  const i = text.indexOf(": ");
  return i < 0 ? text : text.slice(i + 2);
}

export const anomalyType = (a) => (a.types.includes("CLUSTER") ? "CLUSTER" : "OUTLIER");

// ------------------------------------------------------------------ annotations
/** The most specific (longest prefix) entry whose CIDR contains ip; the first listed on a tie. */
function bestEntry(entries, ip) {
  if (!Array.isArray(entries)) return null;
  let best = null, bestLen = -1;
  for (const e of entries) {
    if (!e || typeof e !== "object" || Array.isArray(e)) continue;
    const net = cidrEntry(e.cidr);
    if (net && net.contains(ip) && net.plen > bestLen) { best = e; bestLen = net.plen; }
  }
  return best;
}

const text = (v) => (typeof v === "string" ? v : "");
// YYYY-MM-DD of a Unix time in UTC (null when it is not a time from 1970 to 9999)
const utcDay = (t) => (typeof t === "number" && t >= 0 && t < 253402300800
  ? new Date(t * 1000).toISOString().slice(0, 10) : null);

/**
 * Set a.annotations: the approved-source entry and asset role that match the source IP, whether an
 * approved list is in use, and the run's data warnings. Annotations never change signals, the score or the level.
 */
export function annotateAnomaly(a, cfg = DEFAULT_CONFIG, runWarnings = []) {
  let approved = null;
  let e = bestEntry(cfg.approved_sources, a.entity);
  if (e) {
    const expires = text(e.expires), day = utcDay(a.start);
    // expired: the session started on a later UTC day than the entry's expiry (YYYY-MM-DD)
    approved = { cidr: e.cidr.trim(), purpose: text(e.purpose), owner: text(e.owner), expires,
                 expired: Boolean(expires) && day !== null && day > expires };
  }
  let role = null;
  e = bestEntry(cfg.asset_roles, a.entity);
  if (e) role = { cidr: e.cidr.trim(), role: text(e.role) };
  a.annotations = {
    approved_source: approved,
    approved_list_in_use: Array.isArray(cfg.approved_sources) && cfg.approved_sources.length > 0,
    asset_role: role,
    run_warnings: [...(runWarnings || [])],
  };
  return a.annotations;
}

// ------------------------------------------------------------------ the heuristic
/** pattern key -> [points, evidence texts], for the attack-type signals that count. */
function patternsOf(signals, f) {
  const pts = new Map();
  for (const s of signals) {
    const k = s.kind;
    if (k in SIGNAL_PATTERN) {
      const [p, base] = SIGNAL_PATTERN[k];
      let v = base;
      const ev = [s.text];
      if (k === "periodic_beacon") {
        const ext = new Set(f.external_beacon_dsts || []);
        if (!ext.size) continue; // an internal beacon is execution evidence only
        const rare = signals.find((x) => x.kind === "rare_external_peer");
        if (rare && (rare.details || []).some((d) => ext.has(d))) {
          v += 1;
          ev.push(rare.text);
        }
      }
      const cur = pts.get(p);
      pts.set(p, cur ? [Math.max(v, cur[0]), [...cur[1], ...ev]] : [v, ev]);
    } else if (k === "novel_service" && f.novel_admin_services?.length) {
      const nas = f.novel_admin_services;
      pts.set("management_service_access", [3, [
        `New admin ${nas.length === 1 ? "service" : "services"} permitted for this source IP: `
        + nas.map((x) => `${x} (${ADMIN_PORTS[x]} port)`).join(", ")]]);
    }
  }
  return pts;
}

function quality(signals, f, ann) {
  const major = [], minor = [];
  const warnings = ann.run_warnings || [];
  for (const w of warnings) if (w.severity === "major") major.push(w.text);
  if (signals.some((s) => s.kind === "new_host")) {
    const h = f.host_history_sessions ?? 0;
    // rare_external_peer is judged without history: it compares mostly with the other source IPs
    minor.push(h === 0 ? "No earlier sessions for this source IP: novelty signals other than rare external peers were not evaluated."
      : `Only ${plural(h, "earlier session")} for this source IP: novelty signals other than rare external peers were not evaluated.`);
  }
  const n = f.flows ?? 0, t = f.flows_after_window ?? 0;
  if (n < 10) minor.push(`Only ${plural(n, "flow")} in the analysed window: timing and ratio measures are weak.`);
  // a count from a time-sliced Splunk search may stop at the slice's end: then it is a lower bound
  const partial = f.flows_after_window_partial === true;
  if (t > 0 && t >= n) {
    minor.push(`${partial ? "At least " : ""}${plural(t, "flow")} after the analysed window were not scored (at least as many as inside it).`);
  } else if (partial && t === 0) {
    minor.push("No flows after the analysed window were seen before the end of a search slice; later ones were not counted.");
  } else if (partial) {
    minor.push(`Flows after the analysed window were counted only to the end of a search slice (${t} so far); the full number is not known.`);
  }
  for (const w of warnings) if (w.severity !== "major") minor.push(w.text);
  const rating = major.length ? "poor" : minor.length ? "limited" : "good";
  const reasons = [...major, ...minor];
  return [rating, reasons.length ? reasons : [GOOD_QUALITY]];
}

function execution(a, f, cfg) {
  const sig = (kind) => a.signals.find((s) => s.kind === kind);
  let reasons = [];
  let s = sig("machine_speed_fanout");
  if (s) reasons.push(`Machine-speed fan-out: ${rest(s.text)}`);
  for (const k of ["horizontal_sweep", "vertical_scan", "broad_discovery"]) {
    s = sig(k);
    if (s) reasons.push(`Systematic scanning: ${rest(s.text)}`);
  }
  const sq = f.seq_dst_share;
  if (sq != null && sq >= 0.8 && (f.distinct_peers ?? 0) >= 15 && (f.first_contact_ties ?? 0) * 10 <= (f.distinct_pairs ?? 0)) {
    reasons.push(`Sequential target order: ${pyFixed(100 * sq, 0)}% of consecutive new destinations are numerically adjacent.`);
  }
  s = sig("periodic_beacon");
  if (s) reasons.push(`Regular timing: ${rest(s.text)}`);
  const k = f.regular_retry_edges ?? 0;
  if (k >= 1) {
    s = sig("persistent_retry");
    reasons.push(`Fixed-interval retries: ${s ? rest(s.text) : `${plural(k, "fully blocked connection")} at a regular interval.`}`);
  }
  const c = a.cluster;
  if (a.types.includes("CLUSTER") && c) {
    reasons.push(`Near-identical sessions from ${c.hosts.length} source IPs (similarity ${pyFixed(c.min_similarity, 3)}–`
      + `${pyFixed(c.max_similarity, 3)}): consistent with one tool, script or schedule, sanctioned or not.`);
  }
  const pairs = f.distinct_pairs ?? 0, rate = f.record_rate_window_per_min;
  if (pairs >= 100 && rate != null && rate >= 30) {
    reasons.push(`High session-record rate: ${pairs} destination/service pairs at ${pyFixed(rate, 1)} session records a minute.`);
  }

  const n = f.flows ?? 0;
  let cls, note = "";
  if (reasons.length) {
    cls = "likely_scripted";
    reasons = [...reasons, SCRIPTED_LIMIT];
    const ab = f.after_block;
    if (ab != null && (ab.new_services_after ?? 0) >= 1 && ab.first_change_s != null && ab.first_change_s >= 10) {
      const m = ab.new_services_after;
      note = `Adaptive behaviour candidate: ${plural(m, "new service")} ${m === 1 ? "was" : "were"} first contacted after the `
        + `first fully blocked connection (at +${pyFixed(ab.first_block_s, 1)}s), the first of them ${pyFixed(ab.first_change_s, 1)}s `
        + "later. Observed changes in targeting after unsuccessful connections are consistent with adaptive behaviour. "
        + "Firewall telemetry cannot distinguish human adjustment, conventional automation and AI-assisted control. A blocked "
        + "attempt may be invisible to the initiating tool except as a timeout, and a later change in traffic does not "
        + "demonstrate that the operator observed the firewall's logged decision: correlation is not proof of "
        + "response-driven adaptation.";
    }
  } else if (n >= 10 && (f.irregular_edges ?? 0) >= 1 && (f.regular_edges ?? 0) === 0) {
    cls = "consistent_with_interactive";
    reasons = [
      `Irregular timing: ${plural(f.irregular_edges, "connection")} with a timing CV of 0.5 or more over `
      + `${cfg.min_timing_intervals} or more intervals.`,
      "No machine-speed fan-out, systematic scanning or fixed-interval connections.",
      "Low certainty from firewall logs alone: tools can emulate these patterns.",
    ];
  } else {
    cls = "mixed_unknown";
    reasons = [...(n < 10 ? [`Too few flows (${n}) to judge timing.`] : []), "No timing, fan-out or scanning indicator either way."];
  }
  return { class: cls, label: EXECUTION_LABEL[cls], reasons, adaptive_note: note };
}

/** The five-part triage of one anomaly from its signals, features and annotations (set by annotateAnomaly). */
export function heuristicAnalysis(a, cfg = DEFAULT_CONFIG) {
  const signals = a.signals, f = a.features || {}, ann = a.annotations || {}, entity = a.entity;
  const kinds = new Set(signals.map((s) => s.kind));

  // attack assessment
  const pts = patternsOf(signals, f);
  const families = new Map();
  for (const [p, [v]] of pts) {
    const fam = PATTERNS[p][1];
    if (!families.has(fam)) families.set(fam, []);
    families.get(fam).push(v);
  }
  let raw = 0;
  for (const vs of families.values()) raw += Math.max(...vs) + vs.length - 1;
  raw = Math.min(10, raw);
  const order = [...pts.keys()].sort((x, y) => QUALIFIER_RANK[PATTERNS[y][2]] - QUALIFIER_RANK[PATTERNS[x][2]]
    || pts.get(y)[0] - pts.get(x)[0] || PATTERN_INDEX[x] - PATTERN_INDEX[y]);
  const patterns = order.map((p) => ({ key: p, name: `${PATTERNS[p][2]} ${PATTERNS[p][0]}`, qualifier: PATTERNS[p][2],
                                       evidence: pts.get(p)[1], validate: PATTERNS[p][3] }));
  const [rating, qReasons] = quality(signals, f, ann);
  let level, score, label;
  if (raw === 0) {
    level = kinds.has("new_host") || rating === "poor" ? "unknown" : "no_indication";
    score = 0;
    label = level === "unknown" ? "unknown: insufficient evidence" : "no indication of attack-type activity";
  } else {
    const band = raw <= 3 ? 1 : raw <= 6 ? 2 : 3;
    const top = Math.max(...order.map((p) => QUALIFIER_RANK[PATTERNS[p][2]]));
    const cap = order.length === 1 ? top : Math.min(3, top + 1);
    level = BY_RANK[Math.min(band, cap)];
    score = Math.min(raw, BAND_MAX[level]);
    label = order.length === 1 ? `${level} ${PATTERNS[order[0]][0]}` : `${LEVEL_TEXT[level]}: ${join(patterns.map((x) => x.name))}`;
  }

  const exec = execution(a, f, cfg);

  // context
  const context = [];
  const c = a.cluster;
  if (a.types.includes("CLUSTER") && c) {
    context.push(`CLUSTER ${c.id}: near-identical to sessions from ${c.hosts.length} source IPs in this run; consistent with `
      + "automation, sanctioned or not; the operator cannot be determined from firewall logs.");
  }
  if (a.types.includes("OUTLIER")) {
    context.push(`OUTLIER: nearest baseline similarity ${pyFixed(a.nn_score, 3)}; unusual is not the same as malicious.`);
  }
  const n = f.flows ?? 0;
  if (DISCOVERY.some((p) => pts.has(p)) && n > 0) {
    const b = f.blocked_flows ?? 0;
    context.push(`Blocked share: ${b} of ${n} flows (${pyFixed((100 * b) / n, 0)}%).`);
  }
  const ap = ann.approved_source;
  if (ap && !ap.expired) {
    context.push(`Approved source (${ap.purpose}, owner ${ap.owner}${ap.expires ? `, expires ${ap.expires}` : ""}): still scored; `
      + "an approved source can still be compromised.");
  } else if (ap) {
    context.push(`The approved-source entry for ${ap.cidr} (${ap.purpose}, owner ${ap.owner}) expired on ${ap.expires}: `
      + "treated as not approved.");
  } else if (ann.approved_list_in_use) {
    context.push("Not listed as an approved source.");
  }
  const role = ann.asset_role;
  if (role) context.push(`Asset role of ${entity}: ${role.role} (${role.cidr}).`);

  // recommended actions
  const acts = [`Identify the device and user behind ${entity} at the session start (DHCP, VPN, NAC, AD or FSSO logs): `
    + "an IP address is not a person or device."];
  if (DISCOVERY.some((p) => pts.has(p))) {
    acts.push(`Check whether ${entity} is an authorised scanner, monitoring or management tool; if not, look for scanning `
      + "tools on it (EDR).");
  }
  if (ACCESS_REVIEW.some((p) => pts.has(p))) {
    acts.push("Review authentication and remote-access logs on the contacted servers: the firewall shows permitted or "
      + "blocked connections, not logons.");
  }
  const auth = [...new Set(signals.filter((s) => s.kind === "novel_service").flatMap((s) => s.details || [])
    .filter((x) => Object.hasOwn(AUTH_SERVICES, x)))].sort();
  if (auth.length) {
    acts.push(`Review authentication logs for ${auth.join(", ")} on the destinations: the firewall permitted the connections `
      + "but does not show whether a logon succeeded.");
  }
  if (pts.has("authentication_abuse")) {
    acts.push("Review authentication logs on the destinations for repeated or failed logons; firewall traffic alone does not "
      + "reveal failed logins.");
  }
  if (pts.has("command_and_control")) {
    acts.push("Validate the periodic destinations against DNS, proxy, endpoint and threat-intelligence data before blocking them.");
  }
  if (pts.has("exfiltration")) {
    acts.push("Compare the transfer with backups and approved business transfers; firewall logs do not show data contents.");
  }
  if (kinds.has("persistent_retry")) {
    acts.push(`Find the process on ${entity} that keeps retrying the blocked destination: often a misconfiguration, sometimes `
      + "blocked command-and-control.");
  }
  if (a.types.includes("CLUSTER")) {
    acts.push("Find the common scheduler, deployment or management mechanism across the clustered source IPs (GPO, "
      + "scheduled task, RMM); the cluster does not show who controls it.");
  }
  if (ap && !ap.expired) {
    acts.push(`Confirm with ${ap.owner} that this activity matches the approved purpose (${ap.purpose}); an approved source `
      + "can still be compromised.");
  }
  if (kinds.has("new_host")) acts.push(`Let the baseline collect more history for ${entity} before relying on novelty signals.`);

  // summary (framework "Recommended reporting language")
  const tgt = `targeting ${plural(f.distinct_peers ?? 0, "IP")} and ${plural(f.distinct_services ?? 0, "service")}`;
  const s1 = {
    likely_scripted: `Likely automated network activity from ${entity} ${tgt}.`,
    consistent_with_interactive: `Network activity from ${entity} consistent with interactive use (low certainty), ${tgt}.`,
    mixed_unknown: `Network activity from ${entity} of undetermined execution type, ${tgt}.`,
  }[exec.class];
  let s2;
  if (score > 0) {
    const evidence = [];
    for (const x of patterns) for (const e of x.evidence) if (!evidence.includes(e)) evidence.push(e);
    s2 = `Attack assessment: ${label}. Evidence: ${evidence.join("; ")}.`;
  } else if (level === "no_indication") {
    s2 = `Attack assessment: no indication of attack-type activity; flagged as ${a.types.join("/")} because `
      + `${a.types.filter((t) => t in TYPE_WHY).map((t) => TYPE_WHY[t]).join(" and ")}.`;
  } else {
    s2 = "Attack assessment: unknown, insufficient evidence.";
  }
  const notable = signals.filter((s) => s.kind !== "new_host").slice(0, 3).map((s) => s.text);
  if (score === 0 && notable.length) s2 += ` Notable: ${notable.join("; ")}.`;

  return {
    format: FORMAT_VERSION,
    backend: "heuristic",
    summary: [s1, s2, IMPACT_SENTENCE, AI_SENTENCE].join(" "),
    attack_assessment: { level, label, score, patterns },
    execution: exec,
    evidence_quality: { rating, reasons: qReasons, not_checked: NOT_CHECKED },
    impact: IMPACT,
    ai_involvement: AI_INVOLVEMENT,
    context,
    attack_techniques: [...new Set([...pts.keys()].map((p) => PATTERNS[p][4]).filter(Boolean))].sort(),
    recommended_actions: acts,
  };
}

// ------------------------------------------------------------------ the LLM prompt
const PROMPT_KEYS = ["session_id", "entity", "start", "types", "nn_score", "own_history_score", "cluster", "signals",
                     "fingerprint", "features", "edges_in_time_order", "annotations"];

/** The lines after the evidence: approved source, asset role and run warnings (from the annotations). */
export function promptNotes(a) {
  const ann = a.annotations || {}, entity = a.entity, lines = [];
  const ap = ann.approved_source;
  if (ap && !ap.expired) {
    lines.push(`APPROVED SOURCE: ${entity} is listed as an approved source (${ap.purpose}, owner ${ap.owner}`
      + `${ap.expires ? `, expires ${ap.expires}` : ""}). Still assess it; an approved source can still be compromised.`);
  } else if (ap) {
    lines.push(`APPROVED SOURCE: the entry for ${ap.cidr} (${ap.purpose}, owner ${ap.owner}) expired on ${ap.expires}; `
      + `treat ${entity} as not approved.`);
  } else if (ann.approved_list_in_use) {
    lines.push(`APPROVED SOURCE: ${entity} is not listed as an approved source.`);
  }
  if (ann.asset_role) lines.push(`ASSET ROLE: ${ann.asset_role.role} (${ann.asset_role.cidr}).`);
  const warnings = ann.run_warnings || [];
  if (warnings.length) lines.push(`RUN WARNINGS (data quality):\n${warnings.map((w) => `- [${w.severity}] ${w.text}`).join("\n")}`);
  return lines;
}

export function buildPrompt(a) {
  const evidence = {};
  for (const k of PROMPT_KEYS) if (k in a) evidence[k] = a[k];
  const notes = promptNotes(a);
  return `${SYSTEM_PROMPT}\n\n${CONTEXT[anomalyType(a)]}\n\nSESSION EVIDENCE (JSON):\n${JSON.stringify(evidence, null, 1)}\n\n`
    + (notes.length ? `${notes.join("\n")}\n\n` : "")
    + "Return JSON with: summary, attack_assessment {level, label, score, patterns [{key, name, qualifier, evidence, validate}]}, "
    + "execution {class, label, reasons, adaptive_note}, evidence_quality {rating, reasons, not_checked}, impact, ai_involvement, "
    + "context, attack_techniques, recommended_actions.";
}

/**
 * Annotate and triage every anomaly of a detect() report, then sort them by level and score (highest first).
 * runWarnings: [{severity: "major"|"minor", text}] about the data; they set the evidence quality.
 */
export function analyseAll(report, { cfg = DEFAULT_CONFIG, runWarnings = [] } = {}) {
  report.run_warnings = [...(runWarnings || [])];
  for (const a of report.anomalies) {
    annotateAnomaly(a, cfg, report.run_warnings);
    a.analysis = heuristicAnalysis(a, cfg);
  }
  // stable: equal level and score keep detection order
  report.anomalies.sort((x, y) => LEVEL_RANK[y.analysis.attack_assessment.level] - LEVEL_RANK[x.analysis.attack_assessment.level]
    || y.analysis.attack_assessment.score - x.analysis.attack_assessment.score);
  return report;
}
