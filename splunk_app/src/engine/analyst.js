// Triage (heuristic, optional LLM) - mirrors fortiprint/analyst.py. Five separate parts, as in the
// framework: attack assessment, execution, evidence quality, impact and AI involvement. As in PLoB,
// the LLM context depends on why a session was flagged (OUTLIER or CLUSTER).
// heuristicAnalysis() runs fully in the browser; buildPrompt() produces the prompt an analyst can
// hand to an LLM. Strings, ordering and rounding must equal Python's (tests/test_js_parity.py).
import { ADMIN_PORTS, AUTH_SERVICES, DEFAULT_CONFIG } from "./config.js";
import { cidrEntry } from "./net.js";
import { fmtBytes, pyFixed, pyRound } from "./pyfmt.js";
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
  + "Command-and-control or exfiltration may be suspected when the notes list its beacon or upload destination on a "
  + "threat-intelligence list; a low-confidence list never makes a session likely. A contact with a listed address "
  + "(listed_contact) is at most possible and never counts as a second pattern. "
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
  + "rate or timing. A threat-intelligence listing is reputation, not behaviour: it does not show who operated the "
  + "activity or whether AI was involved.\n"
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
  // threat intel (spec 4.2): a usable listed contact of a flagged session; scored only in triage, never from signals,
  // never a second pattern and never across a band (see heuristicAnalysis)
  listed_contact: [
    "contact with a listed address", "intel", "possible",
    "A listing is reputation, not behaviour: check what the host exchanged with the address (proxy, DNS, EDR) "
    + "before blocking; listed cloud and VPS addresses are often reassigned.",
    null],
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
 * The approved-source annotation of a session of `entity` that starts at `start`: the most specific entry covering the
 * address, and whether it had expired on the session's UTC day; null when no entry covers it. The rule of
 * annotateAnomaly and approvedOnDay (_approved_entry in analyst.py).
 */
function approvedEntry(cfg, entity, start) {
  const e = bestEntry(cfg.approved_sources, entity);
  if (!e) return null;
  const expires = text(e.expires), day = utcDay(start);
  // expired: the session started on a later UTC day than the entry's expiry (YYYY-MM-DD)
  return { cidr: e.cidr.trim(), purpose: text(e.purpose), owner: text(e.owner), expires,
           expired: Boolean(expires) && day !== null && day > expires };
}

/**
 * Whether a session of `entity` starting at `start` is from an approved source: a non-expired approved-source entry
 * covers the address on the session's UTC day (the rule of annotateAnomaly; approved_on_day in analyst.py).
 */
export function approvedOnDay(cfg, entity, start) {
  if (!Array.isArray(cfg.approved_sources) || !cfg.approved_sources.length) return false;
  const e = approvedEntry(cfg, entity, start);
  return e !== null && !e.expired;
}

/**
 * Set a.annotations: the approved-source entry and asset role that match the source IP, whether an
 * approved list is in use, and the run's data warnings. Annotations never change signals, the score or the level.
 */
export function annotateAnomaly(a, cfg = DEFAULT_CONFIG, runWarnings = []) {
  const approved = approvedEntry(cfg, a.entity, a.start);
  let role = null;
  const e = bestEntry(cfg.asset_roles, a.entity);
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

// The signal kinds that can give a pattern (patternsOf): the attack-type signals and novel_service.
export const PATTERN_SIGNAL_KINDS = new Set([...Object.keys(SIGNAL_PATTERN), "novel_service"]);

/**
 * The attack-type patterns a session's signals and features give, as triage finds them (patternsOf), in PATTERNS order:
 * [{key, name (the plain pattern name), qualifier (the table's ceiling), evidence}]. For every session, flagged or not:
 * in an unflagged session a match is listed, never flagged and never assessed. pattern_matches in analyst.py.
 */
export function patternMatches(signals, f) {
  const pts = patternsOf(signals, f || {});
  return Object.keys(PATTERNS).filter((k) => pts.has(k))
    .map((k) => ({ key: k, name: PATTERNS[k][0], qualifier: PATTERNS[k][2], evidence: pts.get(k)[1] }));
}

/** The keys of patternMatches, or null when there is none (detect stores them only then). */
export function patternKeys(signals, f) {
  if (!signals.some((s) => PATTERN_SIGNAL_KINDS.has(s.kind))) return null;
  const keys = patternMatches(signals, f).map((m) => m.key);
  return keys.length ? keys : null;
}

/**
 * The unflagged sessions of detect() results that carry a pattern, in the Python report's pattern_matches shape:
 * [{session_id, entity, start, end, nn_score (rounded to 4 decimals as Python's round), patterns: [keys], approved}].
 * approved: approvedOnDay with cfg; with `recorded`, the approval the result carries (`approved: true`, which the
 * worker keeps on a run's result when detect found the session from an approved source), so an approved-source list
 * edited after the run does not change it, as in the CLI report, where it is fixed at detection.
 */
export function notFlaggedMatches(results, cfg = DEFAULT_CONFIG, { recorded = false } = {}) {
  return (results || []).filter((r) => !r.types?.length && r.patterns?.length).map((r) => listedMatch(r, cfg, recorded));
}

/**
 * One entry of notFlaggedMatches, from a result with its pattern keys (detect builds its list with it). recorded: take
 * approved from the result (`approved: true`) instead of approvedOnDay with cfg.
 */
export function listedMatch(r, cfg = DEFAULT_CONFIG, recorded = false) {
  return { session_id: r.session_id, entity: r.entity, start: r.start, end: r.end,
           nn_score: typeof r.nn_score === "number" ? pyRound(r.nn_score, 4) : null, patterns: r.patterns,
           approved: recorded ? r.approved === true : approvedOnDay(cfg, r.entity, r.start) };
}

// The levels of patternSummary's flagged_by_level, in its order.
const SUMMARY_LEVELS = ["likely", "suspected", "possible", "unknown", "no_indication"];

/**
 * Per pattern (PATTERNS order): anomalies with it (flagged, by their level), unflagged sessions with it (not_flagged, and
 * of them from an approved source on their day), its source IPs (and of them with an anomaly with it) and at most 3 top
 * source IPs (flagged first, then by sessions with it, then the address). Flagged counts come from patternMatches over
 * each anomaly's own signals (basis "signals"); not-flagged ones from report.pattern_matches (detect's list) when given,
 * else from the results' patterns. Identical JSON to pattern_summary in analyst.py.
 */
export function patternSummary(report, cfg = DEFAULT_CONFIG) {
  // listed_contact (threat intel) has a row only when intel was attached to a session of the report: it is never a signal
  // pattern, so the other rows and the totals do not change with it
  const intelRows = report.intel?.session_counts || [];
  const keysAll = Object.keys(PATTERNS).filter((k) => k !== LISTED_CONTACT || intelRows.length);
  const rows = new Map(keysAll.map((k) => [k, {
    key: k, flagged: 0, flagged_by_level: Object.fromEntries(SUMMARY_LEVELS.map((lv) => [lv, 0])), not_flagged: 0,
    not_flagged_approved: 0 }]));
  const srcs = new Map(keysAll.map((k) => [k, new Map()])); // key -> entity -> [flagged, sessions]
  let withPattern = 0, without = 0, notFlagged = 0;
  for (const a of report.anomalies || []) {
    const keys = patternMatches(a.signals || [], a.features || {}).map((m) => m.key);
    if (!keys.length) { without++; continue; }
    withPattern++;
    const level = a.analysis?.attack_assessment?.level;
    for (const k of keys) {
      const row = rows.get(k);
      row.flagged++;
      if (Object.hasOwn(row.flagged_by_level, level)) row.flagged_by_level[level]++;
      const n = srcs.get(k).get(a.entity) || [0, 0];
      n[0]++; n[1]++;
      srcs.get(k).set(a.entity, n);
    }
  }
  if (rows.has(LISTED_CONTACT)) {
    const row = rows.get(LISTED_CONTACT), by = srcs.get(LISTED_CONTACT);
    for (const a of report.anomalies || []) {
      const aa = a.analysis?.attack_assessment || {};
      if ((aa.patterns || []).some((p) => p?.key === LISTED_CONTACT)) {
        row.flagged++;
        if (Object.hasOwn(row.flagged_by_level, aa.level)) row.flagged_by_level[aa.level]++;
        const n = by.get(a.entity) || [0, 0];
        n[0]++; n[1]++;
        by.set(a.entity, n);
      }
    }
    for (const c of intelRows) {
      if (c.flagged || !c.o) continue;
      row.not_flagged++;
      if (approvedOnDay(cfg, c.entity, c.start)) row.not_flagged_approved++;
      const n = by.get(c.entity) || [0, 0];
      n[1]++;
      by.set(c.entity, n);
    }
  }
  // detect's list; for a report without one, the results' own entries (as notFlaggedMatches selects them)
  const listed = report.pattern_matches || (report.results || []).filter((r) => !r.types?.length && r.patterns?.length);
  for (const m of listed) {
    const keys = (m.patterns || []).filter((k) => rows.has(k));
    if (!keys.length) continue;
    notFlagged++; withPattern++;
    const approved = typeof m.approved === "boolean" ? m.approved : approvedOnDay(cfg, m.entity, m.start);
    for (const k of keys) {
      const row = rows.get(k);
      row.not_flagged++;
      if (approved) row.not_flagged_approved++;
      const n = srcs.get(k).get(m.entity) || [0, 0];
      n[1]++;
      srcs.get(k).set(m.entity, n);
    }
  }
  for (const [k, row] of rows) {
    const by = [...srcs.get(k)];
    row.sources = by.length;
    row.flagged_sources = by.filter(([, n]) => n[0]).length;
    row.top_sources = by.sort(([ea, a], [eb, b]) => (a[0] === 0) - (b[0] === 0) || b[1] - a[1] || (ea < eb ? -1 : ea > eb ? 1 : 0))
      .slice(0, 3).map(([e]) => e);
  }
  return { v: 1, basis: "signals", rows: [...rows.values()], with_pattern: withPattern, not_flagged_sessions: notFlagged,
           anomalies_without_pattern: without };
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

// ------------------------------------------------------------------ threat intel in triage (spec 4.2-4.5)
export const LISTED_CONTACT = "listed_contact";
const LIFT = { command_and_control: "beacon", exfiltration: "upload" };
export const AI_LIST_CONTEXT = "The CISA ARTEX list names infrastructure linked to an AI-driven penetration-testing framework; a "
  + "contact does not show who operated the activity or whether AI was involved.";
const INTEL_CONTEXT_MAX = 3, INTEL_NOTES_MAX = 5, EVIDENCE_MAX = 3;
// the characters a typed or lookup label or key keeps in the prompt, and its longest length (code points)
const PROMPT_CHARS = new Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 _.:|/-");
const PROMPT_TEXT_MAX = 64;

const usableRefs = (m) => (m.refs || []).filter((r) => r.kind === "exact" && !r.shared && !r.ignored);
/** The ref a match is shown with: its first usable ref with confidence normal, else its first usable ref, else its first ref. */
function shownRef(m) {
  const ur = usableRefs(m);
  return ur.find((r) => r.confidence === "normal") || ur[0] || (m.refs || [{}])[0];
}
const strength = (r) => (r.source === "builtin" ? ", low confidence" : r.weight !== null && r.weight !== undefined ? `, weight ${r.weight}` : "");
const intelMatches = (a) => [...(a.intel?.matches || [])];

/**
 * Rule 1: {pattern: match} for command_and_control (a usable contacted beacon destination) and exfiltration (a usable
 * contacted upload destination), whether or not the pattern is present: the first such match with confidence normal,
 * else the first.
 */
export function intelLifts(a) {
  const out = {};
  for (const [p, flag] of Object.entries(LIFT)) {
    const cand = intelMatches(a).filter((m) => m.usable && m.role === "contacted" && m[flag]);
    if (cand.length) out[p] = cand.find((m) => m.confidence === "normal") || cand[0];
  }
  return out;
}

/** How a match's role is shown; a permitted one that got nothing back adds "nothing received". */
export function roleWord(m) {
  const w = { contacted: "contacted", attempted: "attempted", source: "listed source" }[m.role];
  return w + (m.flows > m.blocked && !m.rcvd ? ", nothing received" : "");
}

function contactPoints(others) {
  if (others.some((m) => m.role === "contacted" || (m.role === "source" && m.flows > m.blocked))) return 2;
  return others.some((m) => m.role === "attempted") ? 1 : 0;
}

const moreListed = (n) => `${n} more listed address${n === 1 ? "" : "es"}`;

function contactEvidence(others) {
  const verb = { contacted: "Allowed contact with", attempted: "Blocked attempts to", source: "Traffic from listed source" };
  const ev = others.slice(0, EVIDENCE_MAX).map((m) => {
    const r = shownRef(m);
    return `${verb[m.role]} ${m.address} (${r.label} ${r.key}${strength(r)}): ${m.flows} flows, ${m.blocked} blocked.`;
  });
  if (others.length > EVIDENCE_MAX) ev.push(`and ${moreListed(others.length - EVIDENCE_MAX)}`);
  return ev;
}

function liftEvidence(p, m) {
  const r = shownRef(m);
  if (p === "command_and_control") {
    return `Beacon destination ${m.address} is listed by ${r.label} (${r.key}${strength(r)}): ${m.flows - m.blocked} allowed `
      + "flows in the analysed window.";
  }
  return `Upload destination ${m.address} is listed by ${r.label} (${r.key}${strength(r)}): ${fmtBytes(m.sent)} sent.`;
}

/**
 * Rule 3's cap over the behavioural patterns (keys): cap_lifted with the lifted qualifiers, cap_plain with the table's;
 * cap_lifted when a lift has confidence normal, else max(cap_plain, min(cap_lifted, 2)).
 */
function intelLevel(keys, qual, liftsNormal) {
  const cap = (q) => {
    const top = Math.max(...keys.map((p) => QUALIFIER_RANK[q[p]]));
    return keys.length === 1 ? top : Math.min(3, top + 1);
  };
  const lifted = cap(qual), plain = cap(Object.fromEntries(keys.map((p) => [p, PATTERNS[p][2]])));
  return liftsNormal ? lifted : Math.max(plain, Math.min(lifted, 2));
}

/** Context lines (spec 4.4): at most 3 listed addresses (common ones get none), then the AI line once when a built-in ref matches. */
function intelContext(a) {
  const shown = intelMatches(a).filter((m) => !m.common), lines = [];
  for (const m of shown.slice(0, INTEL_CONTEXT_MAX)) {
    const r = shownRef(m), exact = (m.refs || []).filter((x) => x.kind === "exact");
    if (m.usable) {
      lines.push(`Threat intel: ${m.address} is listed by ${r.label} (${r.key}${strength(r)}); ${roleWord(m)}: `
        + `${plural(m.flows, "flow")}, ${m.blocked} blocked. A listing is reputation, not behaviour; listed cloud and VPS `
        + "addresses are often reassigned.");
    } else if (exact.some((x) => x.ignored && !x.shared)) {
      const x = exact.find((y) => y.ignored && !y.shared);
      lines.push(`Threat intel: ${m.address} matches ${x.label} (${x.key}) but is ignored (${m.ignore?.reason ?? ""}).`);
    } else if (exact.length) {
      const x = exact[0];
      lines.push(`Threat intel: ${m.address} is a shared egress address on ${x.label} (${x.key}): many unrelated users share `
        + "it; do not block on this match.");
    } else {
      const x = (m.refs || [{}])[0];
      lines.push(`Threat intel: ${m.address} is inside ${x.entry} on ${x.label} (range match: shown, not scored).`);
    }
  }
  const rest = shown.length - INTEL_CONTEXT_MAX + Number(a.intel?.more || 0);
  if (rest > 0 && shown.length > INTEL_CONTEXT_MAX) lines.push(`Threat intel: and ${moreListed(rest)}.`);
  if (shown.some((m) => (m.refs || []).some((x) => x.source === "builtin"))) lines.push(AI_LIST_CONTEXT);
  return lines;
}

const joinAddrs = (xs) => (xs.length === 1 ? xs[0] : `${xs.slice(0, -1).join(", ")} and ${xs[xs.length - 1]}`);

/** The five-part triage of one anomaly from its signals, features and annotations (set by annotateAnomaly). */
export function heuristicAnalysis(a, cfg = DEFAULT_CONFIG) {
  const signals = a.signals, f = a.features || {}, ann = a.annotations || {}, entity = a.entity;
  const kinds = new Set(signals.map((s) => s.kind));

  // attack assessment: the signal patterns (behavioural), lifted by a listed beacon or upload destination (rule 1), then
  // listed_contact over the other usable matches (rule 2); the level from the behavioural patterns (rule 3)
  const pts = patternsOf(signals, f);
  const qual = Object.fromEntries([...pts.keys()].map((p) => [p, PATTERNS[p][2]]));
  const usable = intelMatches(a).filter((m) => m.usable);
  const lifted = Object.entries(intelLifts(a)).filter(([p]) => pts.has(p));
  for (const [p, m] of lifted) {
    pts.set(p, [pts.get(p)[0] + 1, [...pts.get(p)[1], liftEvidence(p, m)]]);
    qual[p] = "suspected";
  }
  const others = usable.filter((m) => !lifted.some(([, x]) => x === m));
  const contact = contactPoints(others);
  const families = new Map();
  for (const [p, [v]] of pts) {
    const fam = PATTERNS[p][1];
    if (!families.has(fam)) families.set(fam, []);
    families.get(fam).push(v);
  }
  let raw = 0;
  for (const vs of families.values()) raw += Math.max(...vs) + vs.length - 1;
  raw = Math.min(10, raw);
  const rawAll = Math.min(10, raw + contact); // listed_contact in a family of its own ("intel")
  const order = [...pts.keys()].sort((x, y) => QUALIFIER_RANK[qual[y]] - QUALIFIER_RANK[qual[x]]
    || pts.get(y)[0] - pts.get(x)[0] || PATTERN_INDEX[x] - PATTERN_INDEX[y]);
  const patterns = order.map((p) => ({ key: p, name: `${qual[p]} ${PATTERNS[p][0]}`, qualifier: qual[p],
                                       evidence: pts.get(p)[1], validate: PATTERNS[p][3] }));
  if (contact) {
    const row = PATTERNS[LISTED_CONTACT];
    patterns.push({ key: LISTED_CONTACT, name: `${row[2]} ${row[0]}`, qualifier: row[2], evidence: contactEvidence(others),
                    validate: row[3] });
  }
  const [rating, qReasons] = quality(signals, f, ann);
  let level, score, label;
  if (raw === 0 && contact) {
    level = "possible";
    score = contact;
    label = `possible ${PATTERNS[LISTED_CONTACT][0]}`;
  } else if (raw === 0) {
    level = kinds.has("new_host") || rating === "poor" ? "unknown" : "no_indication";
    score = 0;
    label = level === "unknown" ? "unknown: insufficient evidence" : "no indication of attack-type activity";
  } else {
    const band = raw <= 3 ? 1 : raw <= 6 ? 2 : 3;
    const cap = intelLevel(order, qual, lifted.some(([, m]) => m.confidence === "normal"));
    level = BY_RANK[Math.min(band, cap)];
    score = Math.min(rawAll, BAND_MAX[level]);
    label = order.length === 1 ? `${level} ${PATTERNS[order[0]][0]}`
      : `${LEVEL_TEXT[level]}: ${join(patterns.filter((x) => x.key !== LISTED_CONTACT).map((x) => x.name))}`;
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
  context.push(...intelContext(a));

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
  if (usable.length) {
    acts.push(`Check what ${entity} exchanged with ${joinAddrs(usable.slice(0, 3).map((m) => m.address))} (proxy, DNS, EDR) `
      + "before blocking: a listing alone does not establish what happened.");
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
                     "fingerprint", "features", "edges_in_time_order", "annotations", "intel"];

/** A typed or lookup label, key or ignore reason as the prompt carries it: only A-Z a-z 0-9 space _ . : | / -, at most 64. */
const promptText = (s) => [...String(s)].filter((c) => PROMPT_CHARS.has(c)).join("").slice(0, PROMPT_TEXT_MAX);
const promptRef = (r) => (r.source === "builtin" ? { ...r } : { ...r, label: promptText(r.label ?? ""), key: promptText(r.key ?? "") });

/** The copy of anomaly.intel the prompt carries: typed and lookup labels and keys cleaned, ignore reasons too. */
export function promptIntel(intel) {
  const matches = (intel.matches || []).map((m) => {
    const c = { ...m, refs: (m.refs || []).map(promptRef) };
    if (m.ignore) c.ignore = { ...m.ignore, reason: promptText(m.ignore.reason ?? "") };
    return c;
  });
  return { matches, more: intel.more ?? 0 };
}

function intelNotes(a) {
  const ms = intelMatches(a), lines = [];
  for (const m of ms.slice(0, INTEL_NOTES_MAX)) {
    const r = promptRef(shownRef(m));
    let flags = "";
    if (!m.usable) {
      if ((m.refs || []).some((x) => x.kind === "exact" && x.shared)) flags += "; shared egress: do not block";
      if (m.common) flags += `; common: used by ${Math.max(...(m.common_sources || [0]))} source IPs`;
      if (m.ignored && m.ignore) flags += `; ignored: ${promptText(m.ignore.reason ?? "")}`;
      if (!(m.refs || []).some((x) => x.kind === "exact")) flags += "; range match: not scored";
    }
    lines.push(`THREAT INTEL (reputation, not behaviour): ${m.address} ${roleWord(m)} (${r.label} ${r.key}${strength(r)}; `
      + `${m.flows} flows, ${m.blocked} blocked)${flags}.`);
  }
  const rest = ms.length - INTEL_NOTES_MAX + Number(a.intel?.more || 0);
  if (rest > 0 && ms.length > INTEL_NOTES_MAX) lines.push(`THREAT INTEL: and ${moreListed(rest)}.`);
  return lines;
}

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
  lines.push(...intelNotes(a));
  const warnings = ann.run_warnings || [];
  if (warnings.length) lines.push(`RUN WARNINGS (data quality):\n${warnings.map((w) => `- [${w.severity}] ${w.text}`).join("\n")}`);
  return lines;
}

export function buildPrompt(a) {
  const evidence = {};
  // intel only when it holds a match: with none the prompt is the 0.4.1 prompt, byte for byte
  for (const k of PROMPT_KEYS) {
    if (!(k in a)) continue;
    if (k !== "intel") evidence[k] = a[k];
    else if (a.intel?.matches?.length) evidence[k] = promptIntel(a.intel);
  }
  const notes = promptNotes(a);
  return `${SYSTEM_PROMPT}\n\n${CONTEXT[anomalyType(a)]}\n\nSESSION EVIDENCE (JSON):\n${JSON.stringify(evidence, null, 1)}\n\n`
    + (notes.length ? `${notes.join("\n")}\n\n` : "")
    + "Return JSON with: summary, attack_assessment {level, label, score, patterns [{key, name, qualifier, evidence, validate}]}, "
    + "execution {class, label, reasons, adaptive_note}, evidence_quality {rating, reasons, not_checked}, impact, ai_involvement, "
    + "context, attack_techniques, recommended_actions.";
}

/**
 * Hold an LLM answer to the pattern table (post_check in analyst.py): no pattern stronger than its table qualifier (and
 * named after it), and a score in 0..10 within its level's band. With the anomaly (spec 4.5): (a) listed_contact is
 * dropped when the anomaly has no usable match; (b) command-and-control or exfiltration may be suspected only when rule 1
 * lifts it for this anomaly; (c) an answer with listed_contact or a raised qualifier has its level capped by rule 3 over
 * its other patterns (listed_contact alone: at most possible, score at most 2); (d) the score is clamped to the band.
 */
export function postCheck(answer, a = null) {
  const aa = answer.attack_assessment || {};
  const lifts = a !== null ? intelLifts(a) : {};
  const row = (p) => (p !== null && typeof p === "object" && Object.hasOwn(PATTERNS, p.key) ? PATTERNS[p.key] : null);
  const rank = (q) => (typeof q === "string" && Object.hasOwn(QUALIFIER_RANK, q) ? QUALIFIER_RANK[q] : 0);
  if (a !== null && Array.isArray(aa.patterns) && !intelMatches(a).some((m) => m.usable)) {
    aa.patterns = aa.patterns.filter((p) => !(p !== null && typeof p === "object" && p.key === LISTED_CONTACT));
  }
  let raised = false;
  for (const p of aa.patterns || []) {
    const r = row(p);
    if (!r) continue;
    const ceiling = Object.hasOwn(lifts, p.key) ? "suspected" : r[2];
    let q = p.qualifier;
    if (rank(q) === 0 || rank(q) > QUALIFIER_RANK[ceiling]) q = ceiling;
    raised = raised || QUALIFIER_RANK[q] > QUALIFIER_RANK[r[2]];
    p.qualifier = q;
    p.name = `${q} ${r[0]}`;
  }
  const keys = (aa.patterns || []).filter((p) => row(p)).map((p) => p.key);
  let contactOnly = false;
  if (a !== null && (keys.includes(LISTED_CONTACT) || raised) && rank(aa.level) > 0) {
    const behavioural = (aa.patterns || []).filter((p) => row(p) && p.key !== LISTED_CONTACT);
    let cap;
    if (behavioural.length) {
      const ks = [...new Set(behavioural.map((p) => p.key))], qual = {};
      for (const p of behavioural) qual[p.key] = p.qualifier; // the last one of a key, as a dict comprehension keeps it
      cap = intelLevel(ks, qual, ks.some((k) => Object.hasOwn(lifts, k) && lifts[k].confidence === "normal"));
    } else {
      cap = 1;
      contactOnly = true;
    }
    aa.level = BY_RANK[Math.min(rank(aa.level), cap)];
  }
  if ("score" in aa) {
    const sc = aa.score;
    const ok = typeof sc === "number" && Number.isFinite(sc);
    const v = ok ? Math.trunc(sc) : 0;
    aa.score = Math.min(Math.max(0, Math.min(10, v)), Object.hasOwn(BAND_MAX, aa.level) ? BAND_MAX[aa.level] : 10, contactOnly ? 2 : 10);
  }
  return answer;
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
  report.patterns = patternSummary(report, cfg);
  return report;
}
