// What the views show of the triage (heuristic, optional LLM): the five parts' labels, the session measures, the
// analyst-validation tables and the texts derived from the settings. Plain JS (no JSX), so test/ui.test.mjs can run it
// in Node; components.jsx and the views render it.
import { PATTERNS, EXECUTION_LABEL, LEVEL_RANK, IMPACT_SENTENCE, patternMatches } from "../engine/analyst.js";
import { FORMAT_VERSION, formatOf } from "../engine/version.js";
import { CAP_TUNE_MIN } from "../engine/detect.js";
import { pyFixed } from "../engine/pyfmt.js";
import CATALOGUE from "../engine/generated/catalogue.json" with { type: "json" };
import { fmtNum, fmtBytes } from "./format.js";
import { parseHosts, hostPushdownNote } from "../splunk/spl.js";

/** Attack-assessment levels: label, colour and icon (status is never colour alone). */
export const LEVEL = {
  likely: { label: "Likely (firewall-only)", color: "var(--critical)", icon: "M8 1l7 13H1z M8 6v4 M8 11.5v.5" },
  suspected: { label: "Suspected", color: "var(--serious)", icon: "M8 1a7 7 0 100 14A7 7 0 008 1z M8 4.5v4.5 M8 11v.5" },
  possible: { label: "Possible", color: "var(--warning)", icon: "M8 1a7 7 0 100 14A7 7 0 008 1z M8 4.5v4.5 M8 11v.5" },
  no_indication: { label: "No indication", color: "var(--text-secondary)", icon: "M8 1a7 7 0 100 14A7 7 0 008 1z M5 8h6" },
  unknown: { label: "Unknown: insufficient evidence", color: "var(--text-secondary)", icon: "M8 1a7 7 0 100 14A7 7 0 008 1z M6 6a2 2 0 114 0c0 1.5-2 1.5-2 3 M8 11.5v.5" },
};
/** Levels from the strongest indication down (the triage's own order, LEVEL_RANK). */
export const LEVEL_ORDER = Object.keys(LEVEL_RANK).sort((a, b) => LEVEL_RANK[b] - LEVEL_RANK[a]);

export const EXEC_SHORT = { likely_scripted: "Likely scripted", consistent_with_interactive: "Interactive?", mixed_unknown: "Mixed/unknown" };
export const QUALITY = { good: "Good (within FortiPrint's checks)", limited: "Limited", poor: "Poor" };
export const QUALITY_SHORT = { good: "Good", limited: "Limited", poor: "Poor" };

/** The help on every blocked count or share. */
export const BLOCKED_HELP = "Blocked flows ÷ all flows. Blocked means the firewall action was deny, drop, reject or blocked; on raw and "
  + "data-model events also ip-conn (no reply); on accelerated summaries the data model's blocked (policy denies and UTM blocks). "
  + "Not yet the framework's deny ratio: actions FortiPrint does not recognise, and empty ones, count as allowed and are not "
  + "reported separately (needs outcome classes, planned).";
export const SCORE_HELP = "0–10 from attack-type signals only; 10 is the strongest firewall-only indication, not a confirmed compromise.";
export const ALLOWED_HELP = "The firewall permitted these flows; that does not show a connection or logon succeeded.";
/** The help on the Connections table's Intervals column (n_iv). */
export const INTERVALS_HELP = "Gaps between this connection's flows (one fewer than its flows). Every (s) and CV need at least "
  + "Settings → Minimum timing intervals of them.";
export const AFTER_BLOCK_NOTE = "A blocked attempt may be invisible to the tool except as a timeout. A later change in traffic does not "
  + "demonstrate that the operator observed the firewall's logged decision; correlation is not proof of response-driven adaptation.";
export const RECORD_RATE_NOTE = "One record per closed session or blocked attempt; not an attempt rate.";
export const LEGACY_RUN_BANNER = "This run was made by an older version: its triage shows the old verdict and risk score, and some views "
  + "lack newer measures. Load the data again and run detection for the five-part assessment.";
export const LEGACY_RESCORE = "This run was made by an older version: load the data again and run detection.";
export const LEGACY_BASELINE = "This baseline was built by an older version and cannot be used for detection: rebuild it above.";

export const DISPOSITION_LABEL = { true_positive: "True positive", false_positive: "False positive", expected: "Expected (authorised activity)", unknown: "Unknown" };
export const DISPOSITION_SHORT = { true_positive: "TP", false_positive: "FP", expected: "Expected", unknown: "Unknown" };

/** A run made by an older version (no format_version): its anomalies carry the old verdict and risk score. */
export const isLegacyRun = (run) => !!run && formatOf(run) < FORMAT_VERSION;
/** An analysis in the 0.3.0 shape (verdict, risk_score) rather than the five parts. */
export const isLegacyAnalysis = (a) => !!a && typeof a === "object" && !a.attack_assessment;

export const capitalise = (s) => (typeof s === "string" && s ? s[0].toUpperCase() + s.slice(1) : "");

/**
 * A value as the panel shows it: a string as it is, a finite number as a numeral, "" for anything else. Preact renders a
 * plain object child as if it were an element and leaves the previous session's DOM in its place, so nothing read from a
 * document reaches the page without this (or numberOf, textsOf, objectsOf).
 */
export const textOf = (v) => (typeof v === "string" ? v : typeof v === "number" && Number.isFinite(v) ? String(v) : "");
/** A finite number, else null. */
export const numberOf = (v) => (typeof v === "number" && Number.isFinite(v) ? v : null);
/** A plain object, else null. */
export const objectOf = (v) => (v !== null && typeof v === "object" && !Array.isArray(v) ? v : null);
/** The plain objects of a list (an imported bundle's documents can hold anything); [] for anything but an array. */
export const objectsOf = (xs) => (Array.isArray(xs) ? xs.filter((x) => objectOf(x) !== null) : []);
/** The strings of a list (a session's types, an analysis's texts); [] for anything but an array. */
export const textsOf = (xs) => (Array.isArray(xs) ? xs.filter((x) => typeof x === "string") : []);
/** A session's analysis when it is a plain object the panel can read, else null. */
export const analysisOf = objectOf;
/** A label from one of the maps below (LEVEL, QUALITY, ...) for a key read from a document, else undefined. */
export const labelIn = (map, k) => (typeof k === "string" && Object.hasOwn(map, k) ? map[k] : undefined);

/**
 * The text for this browser's data when a newer version wrote it (status.future), else null. The engine then refuses every
 * write but a Replace build, an import and Settings (host.js refuseFuture), so the views disable those controls with it:
 * Append, Auto-tune, Analyse and Re-score (Data), Run tuning (Vector DB), and the disposition, note, accept and undo
 * controls of the session panel.
 */
export const futureText = (status) => (typeof status?.future?.text === "string" && status.future.text ? status.future.text : null);

/** The "Notable: …" sentence of a no-indication or unknown summary (signals that are not attack-type), or "". */
export function notableText(summary) {
  if (typeof summary !== "string") return "";
  const i = summary.indexOf(" Notable: ");
  if (i < 0) return "";
  const t = summary.slice(i + 1);
  const j = t.indexOf(` ${IMPACT_SENTENCE}`);
  return j < 0 ? t : t.slice(0, j);
}

/** The attack assessment of an anomaly row (its analysis) or of a result row (level and score copied by detect). */
export function assessmentOf(r) {
  const aa = r?.analysis?.attack_assessment;
  if (aa) return aa;
  return r && typeof r.level === "string" ? { level: r.level, score: r.score ?? 0, label: r.label ?? null } : null;
}

/**
 * The assessment label without what the level badge beside it already says, for the narrow table cell:
 * "likely (firewall-only): a, b" -> "a, b", "suspected horizontal scanning" -> "horizontal scanning", and nothing for
 * "no indication ..." and "unknown: ..." (the badge says it all). Any other label is kept whole.
 */
export function labelAfterLevel(aa) {
  const label = typeof aa?.label === "string" ? aa.label.trim() : "", lv = typeof aa?.level === "string" ? aa.level : "";
  if (!label || lv === "no_indication" || lv === "unknown") return "";
  const low = label.toLowerCase(), badge = String(LEVEL[lv]?.label || "").toLowerCase();
  for (const pre of [badge && `${badge}: `, `${lv}: `, `${lv} `]) {
    if (pre && low.startsWith(pre) && label.length > pre.length) return capitalise(label.slice(pre.length));
  }
  return capitalise(label);
}

/** Table order of the Score column: level rank × 100 + score; −1 without a five-part assessment (older runs, normal sessions). */
export function rankKey(r) {
  const aa = assessmentOf(r);
  return aa && aa.level in LEVEL_RANK ? LEVEL_RANK[aa.level] * 100 + (Number.isFinite(aa.score) ? aa.score : 0) : -1;
}

const per = (s) => (s === 3600 ? "hour" : s % 3600 === 0 ? `${s / 3600} hours` : `${fmtNum(s / 60, s % 60 ? 1 : 0)} minutes`);
const minutes = (s) => (s === 60 ? "1 minute" : `${fmtNum(s / 60, s % 60 ? 1 : 0)} minutes`);

/**
 * How sessions are cut, for the Data tab's baseline card: "first 15 minutes after 30 minutes of silence, and at least one
 * session a day for source IPs that never go quiet" with the numbers of cfg (the cap clause is left out when the cap is off).
 */
export function cutPhrase(cfg) {
  const cap = cfg.session_cap > 0
    ? `, and at least one session ${cfg.session_cap === 86400 ? "a day" : `every ${per(cfg.session_cap)}`} for source IPs that never go quiet` : "";
  return `${cfg.window > 0 ? `first ${minutes(cfg.window)}` : "whole sessions"} after ${minutes(cfg.idle_gap)} of silence${cap}`;
}

/** The Overview's "Sessions over time" note: what one mark is, with the numbers of cfg. */
export function markPhrase(cfg) {
  const split = cfg.session_cap === 86400 ? "the session cap's daily split" : `the session cap's split every ${per(cfg.session_cap)}`;
  const what = cfg.window > 0
    ? `the first ${minutes(cfg.window)} after the source IP went active${cfg.session_cap > 0 ? `, or after ${split}` : ""}`
    : `the whole session from when the source IP went active${cfg.session_cap > 0 ? `, or from ${split}` : ""}`;
  return `Each mark is one session (${what}), placed by how similar it is to its nearest baseline session. Click a mark to open it.`;
}

/** markPhrase for a run: the settings it was cut with over cfg; a run made by an older version had no session cap. */
export const runMarkPhrase = (run, cfg) => markPhrase({ ...cfg, ...(run?.session_params || {}), ...(isLegacyRun(run) ? { session_cap: 0 } : {}) });

const pl = (n, one, many = `${one}s`) => `${fmtNum(n)} ${n === 1 ? one : many}`;
// numbers only: a document's "12" or [3] is not a measure (Number() would read both as one)
const num = (x, d = 3) => (numberOf(x) === null ? "–" : x.toLocaleString(undefined, { maximumFractionDigits: d }));
const pct = (x, d = 1) => (numberOf(x) === null ? "–" : `${num(100 * x, d)}%`);

/** One subnet_coverage row as text (D4). */
export function coverageLine(c) {
  const ipv6 = typeof c.subnet === "string" && c.subnet.includes(":");
  const head = `${textOf(c.subnet) || "–"}: ${pl(c.dsts, "address", "addresses")} targeted${ipv6 || numberOf(c.of_254) === null ? "" : ` (${fmtNum(c.of_254 * 100, 1)}% of .1–.254)`}`;
  if (!(numberOf(c.known) > 0)) return `${head}; no addresses with permitted traffic in the baseline`;
  return `${head}; ${fmtNum(c.known_targeted)} of the ${pl(c.known, "address", "addresses")} with permitted traffic in the baseline, `
    + `${fmtNum(c.unknown_targeted)} never seen`;
}

export const DIRECTIONS = [["east_west", "east-west"], ["outbound", "outbound"], ["inbound", "inbound"], ["transit", "transit"]];
export const PROTOCOLS = [["tcp", "tcp"], ["udp", "udp"], ["icmp", "icmp"], ["other", "other"]];

/** The rows of a "By direction" / "By protocol" mini table: non-empty splits only, the ratio cell as text (D9, D12). */
export function splitRows(split, names) {
  if (!objectOf(split)) return [];
  return names.filter(([k]) => numberOf(objectOf(split[k])?.flows) > 0).map(([k, label]) => {
    const s = split[k];
    const ratio = s.sent_rcvd_ratio !== null && s.sent_rcvd_ratio !== undefined ? num(s.sent_rcvd_ratio)
      : s.sent > 0 ? "nothing received" : "–";
    const zero = numberOf(s.zero_rcvd_edges) > 0 ? `${pl(s.zero_rcvd_edges, "connection")} received nothing` : "";
    // ratio: the cell's text; value and note: its two parts, which the panel shows on two lines
    return { key: k, label, flows: s.flows, peers: s.peers, blocked: s.blocked, ratio: zero ? `${ratio} (${zero})` : ratio, value: ratio, note: zero };
  });
}

/** blocked ÷ flows as a whole percentage, as the triage's context line writes it ("–" without flows). */
export function blockedPct(blocked, flows) {
  return Number.isFinite(blocked) && Number.isFinite(flows) && flows > 0 ? `${pyFixed((100 * blocked) / flows, 0)}%` : "–";
}

// After the count of flows after the window when a time-sliced search counted them only to its end.
export const PARTIAL_COUNT = " (counted to the end of a search slice; may be more)";

/**
 * The session panel's "Session measures" (P1.4), in order: [{label, text}] or [{label, table: rows}] for the two mini tables,
 * with title (help) and note where the spec gives one. A measure whose keys the document lacks (baseline documents,
 * documents from older versions) is skipped; a null value shows as "–".
 */
export function sessionMeasures(f, minIntervals = 5) {
  if (!f || typeof f !== "object") return [];
  const has = (...ks) => ks.every((k) => f[k] !== undefined);
  const out = [];
  const row = (label, keys, text, extra = {}) => { if (has(...keys)) out.push({ label, text: text(), ...extra }); };
  row("Flows in window", ["flows"], () => num(f.flows));
  row("Flows after window (not scored)", ["flows_after_window"], () => num(f.flows_after_window)
    + (f.flows_after_window_partial === true ? PARTIAL_COUNT : ""));
  // the share from the counts, rounded as the triage's context line rounds it, so the two never differ
  row("Blocked share", ["blocked_flows", "flows"], () => `${num(f.blocked_flows)} of ${num(f.flows)} (${blockedPct(f.blocked_flows, f.flows)})`,
    { title: BLOCKED_HELP, help: true });
  row("Mean gap between flows", ["mean_delta_s"], () => (numberOf(f.mean_delta_s) === null ? "–" : `${num(f.mean_delta_s)} s`));
  row("Earlier sessions of this source IP", ["host_history_sessions"], () => num(f.host_history_sessions));
  row("Destinations", ["distinct_peers"], () => num(f.distinct_peers)
    + (has("internal_peers", "external_peers") ? ` (${num(f.internal_peers)} internal / ${num(f.external_peers)} external)` : ""));
  row("Services", ["distinct_services"], () => num(f.distinct_services));
  row("Destination/service pairs", ["distinct_pairs"], () => num(f.distinct_pairs));
  row("Max TCP ports on one destination", ["max_tcp_ports_per_dst"], () => num(f.max_tcp_ports_per_dst));
  row("Max UDP ports on one destination", ["max_udp_ports_per_dst"], () => num(f.max_udp_ports_per_dst));
  row("Max services on one destination (any protocol)", ["max_services_per_dst"], () => num(f.max_services_per_dst));
  row("Max destinations on one service", ["max_dsts_per_service"], () => num(f.max_dsts_per_service));
  row("Session-record rate", ["record_rate_span_per_min", "record_rate_window_per_min"],
    () => `${num(f.record_rate_span_per_min)}/min of activity, ${num(f.record_rate_window_per_min)}/min of window`, { note: RECORD_RATE_NOTE });
  row("Top destination share", ["top_dst_flow_share", "top_dst_byte_share"],
    () => `${pct(f.top_dst_flow_share)} of flows, ${pct(f.top_dst_byte_share)} of bytes`);
  row("Top service share", ["top_service_flow_share", "top_service_byte_share"],
    () => `${pct(f.top_service_flow_share)} of flows, ${pct(f.top_service_byte_share)} of bytes`);
  if (has("by_direction")) out.push({ label: "By direction", head: "Direction", table: splitRows(f.by_direction, DIRECTIONS) });
  if (has("by_protocol")) out.push({ label: "By protocol", head: "Protocol", table: splitRows(f.by_protocol, PROTOCOLS) });
  row("Sequential destinations", ["seq_dst_share"], () => pct(f.seq_dst_share)
    + (f.first_contact_ties > 0 ? ` (${pl(f.first_contact_ties, "same-second tie")})` : ""));
  if (has("subnet_coverage")) {
    const cov = objectsOf(f.subnet_coverage);
    out.push({ label: "Subnet coverage", lines: cov.length ? cov.map(coverageLine) : ["–"] });
  }
  row("Retries", ["retry_flows", "fully_blocked_edges"],
    () => `${pl(f.retry_flows, "repeat flow")}, ${pl(f.fully_blocked_edges, "fully blocked connection")}`);
  row("Timing", ["regular_edges", "irregular_edges"],
    () => `${num(f.regular_edges)} regular, ${pl(f.irregular_edges, "irregular connection")} (≥ ${minIntervals} intervals)`);
  if (has("after_block")) {
    const b = objectOf(f.after_block);
    out.push(b && numberOf(b.first_block_s) !== null ? {
      label: "First contacts after the first fully blocked connection",
      text: `first fully blocked connection at +${num(b.first_block_s)}s; ${pl(b.new_services_after, "service")} first contacted later`
        + (numberOf(b.first_change_s) === null ? "" : `, the first ${num(b.first_change_s)}s later`),
      note: AFTER_BLOCK_NOTE,
    } : { label: "First contacts after the first fully blocked connection", text: "–" });
  }
  return out;
}

/** A Connections row's "Every (s)" and "CV" cells, with the reason when a value is missing (D11, F14). */
export function timingCells(e, minIntervals = 5) {
  if (!e || typeof e !== "object") return { every: "–", everyTitle: undefined, cv: "–", cvTitle: undefined };
  if (e.every_s === null || e.every_s === undefined) {
    const title = e.every_s === null ? `fewer than ${minIntervals} intervals` : undefined;
    return { every: "–", everyTitle: title, cv: "–", cvTitle: title };
  }
  const every = num(e.every_s, 1);
  if (e.cv === null || e.cv === undefined) {
    return { every, cv: "–", cvTitle: e.every_s === 0 && e.cv === null ? "mean interval 0 s: CV undefined" : undefined };
  }
  return { every, cv: num(e.cv, 2) };
}

// ---- what the session panel shows of a document, its analysis and its neighbours: strings, numbers, null and booleans
// only (an imported bundle's documents can hold anything; see textOf for why an object must never reach the page)
const EDGE_NUMBERS = ["flows", "allowed", "blocked", "sent", "rcvd", "offset_s", "last_s", "every_s", "cv", "n_iv"];
// null stays null (it means something for the timing cells), other non-numbers become undefined (not recorded)
const edgeNumber = (v) => (v === null ? null : numberOf(v) ?? undefined);

/** A Key signals row: pillar, severity, text, and the details the text does not already show. */
function signalView(s) {
  const text = textOf(s.text) || textOf(s.kind) || "–";
  const details = Array.isArray(s.details) ? s.details.map(textOf).filter(Boolean) : [];
  return { pillar: textOf(s.pillar) || "signal", severity: textOf(s.severity) || "?", text, details,
           more: details.some((d) => !text.includes(d)) };
}

/**
 * The parts of a session document the panel shows as they are: {sid, entity, start, end, text, signals, edges, edgeNote}.
 * Lists keep their objects only; a Connections row keeps dst, service, internal and its numbers.
 */
export function panelDoc(doc) {
  const d = objectOf(doc) || {};
  const rows = objectsOf(d.edges);
  return {
    sid: textOf(d.session_id), entity: textOf(d.entity), start: numberOf(d.start), end: numberOf(d.end), text: textOf(d.text),
    signals: objectsOf(d.signals).map(signalView),
    edges: rows.filter((e) => !e.note).map((e) => ({
      dst: textOf(e.dst), service: textOf(e.service), internal: e.internal === true,
      ...Object.fromEntries(EDGE_NUMBERS.map((k) => [k, edgeNumber(e[k])])),
    })),
    edgeNote: textOf(rows.find((e) => e.note)?.note),
  };
}

/** Vector-DB hits (the panel's neighbour lists, Query by example): [{sid, score, start, text}], hits without a session id left out. */
export function neighbourView(hits) {
  return objectsOf(hits).map((h) => {
    const m = objectOf(h.meta) || {};
    return { sid: textOf(m.session_id), score: numberOf(h.score), start: numberOf(m.start), text: textOf(h.text) };
  }).filter((h) => h.sid);
}

/** The five-part triage of an analysis (analysisOf) as the panel shows it. */
export function triageView(a) {
  const aa = objectOf(a.attack_assessment) || {}, ex = objectOf(a.execution) || {}, q = objectOf(a.evidence_quality) || {};
  const level = textOf(aa.level), none = level === "no_indication" || level === "unknown";
  return {
    backend: a.backend === "heuristic" ? "heuristic" : "LLM", level, label: capitalise(aa.label), score: numberOf(aa.score), none,
    notable: none ? notableText(a.summary) : "",
    patterns: none ? [] : objectsOf(aa.patterns).map((p) => ({ key: textOf(p.key), name: textOf(p.name), evidence: textsOf(p.evidence),
                                                               validate: textOf(p.validate) })),
    execution: { label: textOf(ex.label), reasons: textsOf(ex.reasons), note: textOf(ex.adaptive_note) },
    quality: { text: labelIn(QUALITY, q.rating) || textOf(q.rating) || "–", reasons: textsOf(q.reasons), notChecked: textOf(q.not_checked) },
    impact: textOf(a.impact), ai: textOf(a.ai_involvement),
    context: textsOf(a.context), techniques: textsOf(a.attack_techniques), actions: textsOf(a.recommended_actions),
  };
}

/** The 0.3.0 triage of a run made by an older version (verdict, risk score) as the panel shows it. */
export function legacyTriageView(a) {
  return {
    verdict: textOf(a.verdict), risk: numberOf(a.risk_score), summary: textOf(a.summary),
    factors: objectsOf(a.risk_factors).map((f) => ({ modifier: textOf(f.score_modifier), text: textOf(f.explanation) })),
    techniques: textsOf(a.attack_techniques), actions: textsOf(a.recommended_actions),
  };
}

const COUNTS = ["true_positive", "false_positive", "expected", "unknown", "not_reviewed"];
const EXEC_ORDER = Object.keys(EXECUTION_LABEL);

/** Confirmed rate and still-unknown share as whole percentages ("–" when the confirmed rate has no denominator). */
export const ratePct = (x) => (x === null || x === undefined ? "–" : `${Math.round(100 * x)}%`);

/**
 * The Overview's "Analyst validation" tables (P2.6, D18) for this run's anomalies and the stored dispositions
 * ({session_id: {label}}): by assessment level, by pattern (an anomaly counts once under each of its patterns, "none"
 * without one) and by execution class. Anomalies from older versions (no five-part assessment) are left out.
 */
export function analystValidation(anomalies, entries = {}) {
  const tables = { level: new Map(), pattern: new Map(), execution: new Map() };
  const add = (table, key, label, d) => {
    let r = table.get(key);
    if (!r) { r = { key, label, anomalies: 0, ...Object.fromEntries(COUNTS.map((c) => [c, 0])) }; table.set(key, r); }
    r.anomalies++;
    r[d]++;
  };
  for (const a of anomalies || []) {
    const an = a.analysis;
    if (!an?.attack_assessment) continue;
    const label = entries?.[a.session_id]?.label;
    const d = COUNTS.includes(label) && label !== "not_reviewed" ? label : "not_reviewed";
    const level = an.attack_assessment.level;
    add(tables.level, level, LEVEL[level]?.label || level, d);
    const keys = [...new Set((an.attack_assessment.patterns || []).map((p) => p.key))];
    if (!keys.length) add(tables.pattern, "none", "none", d);
    for (const k of keys) add(tables.pattern, k, PATTERNS[k]?.[0] || k, d);
    const ex = an.execution?.class;
    add(tables.execution, ex, EXECUTION_LABEL[ex] || ex || "–", d);
  }
  const order = (list) => (x, y) => {
    const i = list.indexOf(x.key), j = list.indexOf(y.key);
    return (i < 0 ? list.length : i) - (j < 0 ? list.length : j);
  };
  const finish = (table, list) => [...table.values()].sort(order(list)).map((r) => {
    const judged = r.true_positive + r.false_positive + r.expected;
    return { ...r, confirmed_rate: judged ? r.true_positive / judged : null, still_unknown: (r.unknown + r.not_reviewed) / r.anomalies };
  });
  return {
    level: finish(tables.level, LEVEL_ORDER),
    pattern: finish(tables.pattern, [...Object.keys(PATTERNS), "none"]),
    execution: finish(tables.execution, EXEC_ORDER),
  };
}

// ---- dispositions and accept as normal (§6.7) ----
/** The disposition buttons of the session panel: [value, label, {title}]; "clear" deletes the disposition. */
export const DISPOSITION_OPTIONS = [
  ["true_positive", "True positive"], ["false_positive", "False positive"],
  ["expected", "Expected", { title: DISPOSITION_LABEL.expected }], ["unknown", "Unknown"], ["clear", "Clear"],
];
export const NOTE_PLACEHOLDER = "Why? (optional; kept in this browser and in bundles or run exports you make)";
/** The session panel's Key signals when the session has none. */
export const NO_SIGNALS = "None - the session matched this source IP's history.";
/** The Vector DB view's Maintenance card: what a bundle carries, and what importing one does with dispositions. */
export const BUNDLE_SUB = "Bundles (.fpvdb) carry the baseline vectors, fingerprints, source IP profiles and thresholds, and your dispositions "
  + "with their notes - share one with a colleague, or move a baseline between browsers. Importing a bundle adds its dispositions to "
  + "yours: for a session in both, the newer one is kept.";
export const ACCEPT_HELP = "Adds this session to the baseline as normal behaviour: its fingerprint becomes a neighbour for future sessions, "
  + "and its peers and services join this source IP's history, so the same novelty is not flagged again. It does not set a disposition. "
  + "This run's results do not change until you re-score it.";
export const UNDO_ACCEPT_TOAST = "Removed from the baseline's vectors. The source IP's history keeps the peers and services the session "
  + "added: rebuild the baseline to remove them too.";

// ---- destinations (§6.5) ----
/**
 * The Destinations card's limits text, from the run's session settings (else cfg): which sessions, how much of each, and
 * which source IPs the rows are built from. Runs made by an older version add that they were cut without the session cap.
 */
export function destinationsLimits(run, cfg) {
  const p = { ...cfg, ...(run?.session_params || {}) };
  const sourceIps = Array.isArray(run?.source?.sourceIps) ? run.source.sourceIps : [];
  const sources = sourceIps.length ? "only the source IPs listed for this run"
    : p.sources === "internal" ? "internal source IPs only (Settings → Sources)" : "all source IPs";
  const part = p.window > 0 ? `the first ${minutes(p.window)} of each session (later flows are not counted)` : "whole sessions";
  return `Built from the last run's analysed sessions only: ${part}, sessions with at least ${pl(p.min_flows, "flow")}, and ${sources}. `
    + "A destination's sources are the source IPs FortiPrint sessionised, not every client of the destination. Blocked share is "
    + "blocked flows ÷ all flows, not the framework's deny ratio."
    + (isLegacyRun(run) ? " This run was cut by an older version (no session cap)." : "");
}

// ---- baseline percentiles (§6.8) ----
const SETTING_LABEL = {
  burst_distinct: "Burst distinct peers", sweep_hosts: "Sweep hosts", vscan_ports: "Scan ports", broad_hosts: "Broad discovery hosts",
  auth_repeat_flows: "Authentication repeats", deny_ratio: "Blocked share", upload_bytes: "Upload bytes",
};
/**
 * The percentiles table's rows, in order: the measure (feature), its label, the setting it informs (a config key, or a
 * fixed text), how its values are shown, and help for the label.
 */
export const PERCENTILE_ROWS = [
  { feature: "max_distinct_peers_per_burst", label: "Peers in the busiest burst window", setting: "burst_distinct" },
  { feature: "max_dsts_per_service", label: "Max destinations on one service", setting: "sweep_hosts" },
  { feature: "max_services_per_dst", label: "Max services on one destination (any protocol)", setting: "vscan_ports" },
  { feature: "max_tcp_ports_per_dst", label: "Max TCP ports on one destination", fixed: "– (port fan-out)" },
  { feature: "max_udp_ports_per_dst", label: "Max UDP ports on one destination", fixed: "– (port fan-out)" },
  { feature: "broad_hosts_count", label: (cfg) => `Hosts with ${cfg?.broad_services ?? 5}+ services`, setting: "broad_hosts" },
  { feature: "max_auth_allowed_flows", label: "Permitted flows on one authentication service", setting: "auth_repeat_flows" },
  { feature: "deny_ratio", label: "Blocked share", setting: "deny_ratio", ratio: true,
    title: `${BLOCKED_HELP} Only sessions with at least 10 flows count here, as for the signal.` },
  { feature: "bytes_sent", label: "Bytes sent", setting: "upload_bytes", note: " (per session here; the signal is per destination)", bytes: true },
  { feature: "distinct_pairs", label: "Destination/service pairs", fixed: "execution class (fixed)", current: "100" },
  { feature: "record_rate_window_per_min", label: "Session-record rate per minute of window", fixed: "execution class (fixed)", current: "30 / min" },
  { feature: "flows", label: "Flows in window", fixed: "–" },
  { feature: "flows_after_window", label: "Flows after window", fixed: "–" },
];

/**
 * The Data tab's "Baseline percentiles (your data)" rows from an auto-tune result: [{key, measure, title, setting,
 * settingKey, current, p50, p90, p99, max, sessions}] as text, and the numbers in raw (for sorting); [] when the result
 * has no percentiles.
 */
export function percentileRows(tune, cfg) {
  const fp = tune?.feature_percentiles;
  if (!fp || typeof fp !== "object") return [];
  return PERCENTILE_ROWS.filter((r) => fp[r.feature]).map((r) => {
    const v = fp[r.feature];
    const show = (x) => (r.bytes ? fmtBytes(x) : num(x));
    const cur = r.setting ? cfg?.[r.setting] : null;
    return {
      key: r.feature, measure: typeof r.label === "function" ? r.label(cfg) : r.label, title: r.title,
      setting: r.setting ? `${SETTING_LABEL[r.setting]}${r.note || ""}` : r.fixed, settingKey: r.setting || null,
      current: r.setting ? (cur === null || cur === undefined ? "–" : show(cur)) : r.current || "–",
      p50: show(v.p50), p90: show(v.p90), p99: show(v.p99), max: show(v.max), sessions: num(v.n),
      raw: { current: r.setting ? cur ?? null : null, p50: v.p50, p90: v.p90, p99: v.p99, max: v.max, sessions: v.n },
    };
  });
}

/** The note under the percentiles table. */
export function percentilesNote(tune) {
  return `Percentiles of the baseline sessions' own measures${tune?.percentiles_sampled ? ", from an even sample of 20,000 sessions" : ""}. `
    + "A signal threshold below the p99 fires on more than 1 % of normal sessions. Changing a signal threshold changes the fingerprints: "
    + "rebuild the baseline afterwards.";
}

/**
 * " Baseline p99: {v}." for a Settings field the percentiles table informs, when the last auto-tune has its p99; else "".
 * Upload bytes: the p99 of bytes sent per session, an upper bound of what the signal tests (bytes to one destination), in
 * whole bytes as the field takes them, then in the table's units.
 */
export function p99Help(tune, key) {
  const row = PERCENTILE_ROWS.find((r) => r.setting === key);
  const v = row ? tune?.feature_percentiles?.[row.feature]?.p99 : null;
  if (v === null || v === undefined || !Number.isFinite(v)) return "";
  // bytes as the field takes them (whole bytes), then as the percentiles table shows them
  return row.bytes ? ` Baseline p99 of bytes sent per session: ${num(v, 0)} (${fmtBytes(v)}).` : ` Baseline p99: ${num(v)}.`;
}

// ---- Settings help (§6.9) that says exactly what the signal or the sessionizer does ----
export const SESSION_CAP_HELP = "Activity that began at least the window before a multiple of this period (UTC) gets a new session there "
  + "(24 hours: just after midnight), so always-on source IPs are fingerprinted too. Off = only silence starts a session. Shorter caps "
  + "give always-on source IPs more looks a day but cost more: 6 hours makes about 1.8× the sessions and 3–4× the detection time on "
  + "large estates (estimated, not measured).";
export const RARE_PEER_HELP = "An external peer is rare when this source IP had no permitted traffic to it in the baseline and fewer than "
  + "this many other baseline source IPs had. 1: no other source IP. 0 turns the signal off.";
export const AUTH_REPEAT_HELP = "Permitted flows to an authentication port (SSH, RDP, SMB, Kerberos, LDAP, WinRM ports) on a destination "
  + "this source IP had no permitted traffic to on that port before.";
/** The session cap's choices in Settings (§2.3), as [seconds, label]. */
export const SESSION_CAP_OPTIONS = [[0, "off"], [14400, "4 hours"], [21600, "6 hours"], [28800, "8 hours"], [43200, "12 hours"], [86400, "24 hours"]];

/**
 * A select's options, plus the current value as "{value} s" when it is not one of them (e.g. a session cap set with the
 * Python CLI and imported), so the page shows what is in use.
 */
export function optionsWith(options, value) {
  return options.some(([v]) => String(v) === String(value)) ? options : [...options, [value, `${value} s`]];
}

// ---- signal names in the Overview heatmap, the Anomalies "Top signal" column and the graph's node info (§6.12) ----
export const SIGNAL_LABEL = {
  new_host: "new source IP", novel_service: "novel service", novel_internal_peer: "novel internal peer",
  novel_internal_subnet: "novel subnet", rare_external_peer: "rare external peer", machine_speed_fanout: "machine-speed fan-out",
  periodic_beacon: "periodic beacon", horizontal_sweep: "horizontal sweep", vertical_scan: "vertical scan",
  lateral_admin_fanout: "permitted admin-port fan-out", high_deny_ratio: "high blocked share", large_upload: "large upload",
  persistent_retry: "repeated blocked attempts", blocked_admin_fanout: "blocked admin-port attempts",
  broad_discovery: "broad discovery", auth_service_repeat: "repeated auth-port connections",
};
/** A signal kind's label; a kind without one reads as its words (a run from a newer version may have more kinds). */
export const sigLabel = (k) => (Object.hasOwn(SIGNAL_LABEL, k) ? SIGNAL_LABEL[k] : typeof k === "string" ? k.replace(/_/g, " ") : "–");

// ---- cap-boundary sessions: their own OUTLIER threshold (cap_outlier_threshold) ----
export const CAP_OUTLIER_HELP = "For sessions that start less than the idle gap after a multiple of the session cap (UTC): 00:00–00:30 UTC "
  + "with the 24-hour cap and the default idle gap. Most are an always-on source IP's activity cut at the boundary, usually a server's, "
  + "and look less like other sessions than a real start does. Auto-tune suggests it from the baseline's own such sessions and Apply "
  + "sets it; empty: they use the OUTLIER threshold.";
// the cap chosen in Settings is off: sessions cut with a cap (a stored run, a file) still have cap-boundary sessions
export const CAP_OUTLIER_OFF = " With the session cap off, it applies only to sessions cut with one: a re-score of a run made with the "
  + "cap, or files exported with it.";

const thr = (v) => (typeof v === "number" && Number.isFinite(v) ? v : null);
/**
 * Whether a run's sessions were cut with a session cap, so some can be cap-boundary sessions (never in an older version's
 * run): its session settings, or any of the ways its files were cut (session_cuts).
 */
export const runCapOn = (run) => !!run && !isLegacyRun(run)
  && [run.session_params, ...(Array.isArray(run.session_cuts) ? run.session_cuts : [])].some((p) => Number(p?.session_cap) > 0);
/** The cap-boundary threshold a run used, or null: none was set, or the run had no session cap. */
export const runCapThreshold = (run) => (runCapOn(run) ? thr(run?.thresholds?.cap_outlier) : null);

/** The Anomalies tab's "Thresholds for this run": the cap-boundary threshold only when the run had a cap and one was set. */
export function runThresholdsText(run) {
  const t = run?.thresholds || {};
  const capThr = runCapThreshold(run);
  const cap = capThr !== null ? `, cap-boundary sessions < ${capThr}` : "";
  return `OUTLIER < ${t.outlier}${cap}, CLUSTER ≥ ${t.cluster}`;
}

/** The Sessions over time chart's threshold lines as the key under the chart names them (charts.jsx draws the lines without a
 *  label: one in the plot covered the sessions beside it): the OUTLIER threshold, and the cap-boundary one (dashed) when given. */
export function timelineThresholdKeys(thresholds) {
  if (!thresholds) return [];
  const keys = [{ name: `OUTLIER threshold ${thresholds.outlier}`, value: thresholds.outlier, dashed: false }];
  if (typeof thresholds.cap_outlier === "number") keys.push({ name: `cap-boundary threshold ${thresholds.cap_outlier}`, value: thresholds.cap_outlier, dashed: true });
  return keys;
}

/** The Overview's OUTLIER tile note: the threshold, and the cap-boundary one when the run used it (as runThresholdsText). */
export function outlierTileNote(run) {
  const capThr = runCapThreshold(run);
  return `NN similarity < ${run?.thresholds?.outlier}${capThr !== null ? `; cap-boundary < ${capThr}` : ""}`;
}

/**
 * The log events the engine sent before the page listened (start()'s worker fallback, init's warnings on the stored
 * data), given to the first listener at once: its warnings and errors as one toast, a line each, or null. Toasted one
 * by one they would push each other off the stack, which keeps two.
 */
export function startupToast(events) {
  const shown = (Array.isArray(events) ? events : []).filter((e) => e?.type === "log" && (e.level === "warn" || e.level === "error"));
  if (!shown.length) return null;
  return { message: shown.map((e) => String(e.message)).join("\n"), level: shown.some((e) => e.level === "error") ? "error" : "warn",
           lines: shown.length };
}

/** Whether the configured thresholds differ from those a run used (then re-scoring changes it). */
export function thresholdsChanged(run, cfg) {
  const t = run?.thresholds || {};
  return t.outlier !== cfg.outlier_threshold || t.cluster !== cfg.cluster_threshold
    || (runCapOn(run) && thr(t.cap_outlier) !== thr(cfg.cap_outlier_threshold));
}

/** The session panel's note under Result for a cap-boundary session of a run: which OUTLIER threshold it was compared with. */
export function capBoundaryLine(doc, thresholds) {
  if (doc?.cap_boundary !== true || !thresholds || typeof thresholds !== "object") return "";
  return thr(thresholds.cap_outlier) !== null
    ? `Starts just after a session-cap boundary: compared with the cap-boundary threshold (OUTLIER below ${thresholds.cap_outlier}).`
    : `Starts just after a session-cap boundary; no cap-boundary threshold was set, so the OUTLIER threshold applied (below ${thresholds.outlier}).`;
}

/**
 * An auto-tune result's cap-boundary part: {value, note, sessions, sampled} (value null with the reason in note when
 * there were too few such sessions), or null when the baseline had no session cap or the result is from an older version.
 */
export function capSuggestion(tune) {
  const g = tune?.groups?.cap_boundary;
  if (!g || typeof g !== "object") return null;
  const value = thr(tune.suggested_cap_outlier_threshold);
  return { value, note: value === null && typeof tune.cap_outlier_note === "string" ? tune.cap_outlier_note : null,
           sessions: thr(g.sessions), sampled: thr(g.sampled) };
}

/** The Vector DB tab's sentence on the cap-boundary suggestion ("" when there is none to show). */
export function capTuneText(tune, cfg) {
  const cs = capSuggestion(tune);
  if (!cs) return "";
  if (cs.value === null) return cs.note || "";
  const cur = thr(cfg?.cap_outlier_threshold);
  return `Cap-boundary sessions (${cs.sessions === null ? "–" : fmtNum(cs.sessions)} in the baseline): suggested ${cs.value} `
    + `(current ${cur === null ? "the OUTLIER threshold" : cur}).`;
}

// ---- Data & baseline: why a button is disabled, the thresholds notice, the source IP hint ----

/** Auto-tune (Data) and Run tuning (Vector DB) need at least this many baseline sessions (the engine's leave-one-out). */
export const MIN_TUNE_SESSIONS = 10;
/** The title and note of Build baseline and Append while no baseline data is loaded (one text, so the note says it once). */
export const NO_BASELINE_DATA = "Build baseline and Append need baseline data: search Splunk or choose files above.";
/** Append's title and note for a baseline from an older version (the engine refuses to add to it). */
export const LEGACY_APPEND = "Append needs a baseline built by this version: use Build baseline to replace it.";

/**
 * Auto-tune, Run tuning, Apply and Keep current thresholds while the stored baseline is not the one this page holds (another
 * tab built, appended, learned, imported or cleared since it loaded): the engine refuses them (status.baselineChanged).
 */
export const BASELINE_CHANGED = "The baseline was changed in another browser tab: reload this page before tuning or setting thresholds.";
/** Why Apply (Data) and Apply suggestion (Vector DB) are disabled, or null. */
export const applyBlock = (status) => (status?.baselineChanged === true ? BASELINE_CHANGED : null);

/** Why auto-tuning is disabled, or null: name is the button's ("Auto-tune" on the Data tab, "Run tuning" on Vector DB). */
export function tuneBlock(status, name = "Auto-tune") {
  const b = status?.baseline || {}, n = Number(b.sessions) || 0;
  return futureText(status) || applyBlock(status) || (b.format === "legacy" ? `${name} needs a baseline built by this version: rebuild the baseline first.`
    : !n ? `${name} needs a baseline of at least ${MIN_TUNE_SESSIONS} sessions: build or import one first.`
    : n < MIN_TUNE_SESSIONS ? `${name} needs at least ${MIN_TUNE_SESSIONS} baseline sessions; this baseline has ${fmtNum(n)}.` : null);
}

/** The Vector DB tuning fields' ranges (their inputs' min and max). */
export const TUNE_RANGES = Object.freeze({ outlierPct: ["Outlier percentile", 0, 50], margin: ["Margin", 0, 0.5] });

/**
 * The Vector DB Run tuning parameters from its two fields as typed (text, each keystroke: the fields keep "0." and "2."
 * while they are typed): {params: {outlierPct, margin}} as numbers, or {error} naming each field that is empty or not a
 * number in its range, so a value the fields' range refuses never reaches the engine.
 */
export function tuneParams(text) {
  const params = {}, errors = [];
  for (const [k, [label, lo, hi]] of Object.entries(TUNE_RANGES)) {
    const t = String(text?.[k] ?? "").trim(), v = t === "" ? NaN : Number(t);
    if (Number.isFinite(v) && v >= lo && v <= hi) params[k] = v;
    else errors.push(`${label} must be a number from ${lo} to ${hi}${t === "" ? "" : ` (got ${t})`}`);
  }
  return errors.length ? { error: `Not tuned: ${errors.join("; ")}` } : { params };
}

/**
 * Why each Data & baseline action is disabled (null: it is not), for the button's title and the note beside its row
 * (blockedNote). The engine refuses the same cases.
 */
export function dataBlocks(status) {
  const b = status?.baseline || {}, n = Number(b.sessions) || 0, legacy = b.format === "legacy";
  const loadedB = Number(status?.datasets?.baseline?.sessions) > 0, loadedL = Number(status?.datasets?.live?.sessions) > 0;
  const future = futureText(status);
  return {
    build: loadedB ? null : NO_BASELINE_DATA,
    append: future || (!loadedB ? NO_BASELINE_DATA : !n ? "Append needs a baseline to add to: use Build baseline." : legacy ? LEGACY_APPEND : null),
    export: n ? null : "Export needs a baseline: build or import one first.",
    tune: tuneBlock(status),
    analyse: future || (!n ? "Analyse needs a baseline: build or import one first." : legacy ? LEGACY_BASELINE
      : !loadedL ? "Analyse needs data: search Splunk or choose files above." : null),
    rescore: future || (status?.run?.legacy ? LEGACY_RESCORE : legacy ? LEGACY_BASELINE : null),
  };
}

/** Re-score last run's title while it is enabled: it judges the run again and adds nothing to the baseline. */
export const RESCORE_HELP = "Judge the last run again with the current thresholds. It adds no sessions to the baseline, even with "
  + "\"fold clean sessions into the baseline\" ticked: only Analyse does that.";

/** The Vector DB tab's Maintenance buttons: why Export and Clear last run are disabled, or null. */
export const maintenanceBlocks = (status, run) => ({
  export: Number(status?.baseline?.sessions) > 0 ? null : "Export needs a baseline: build or import one first.",
  clearRun: run ? null : "There is no detection run to clear.",
});

/** The note beside a row of buttons: each disabled button's reason, once. "" when none is disabled. */
export const blockedNote = (...reasons) => [...new Set(reasons.filter((r) => typeof r === "string" && r))].join(" ");

/** The Data tab's Thresholds card while the thresholds were not set for this baseline (engine settings.thresholdsSet). */
export const THRESHOLDS_NOT_TUNED = "Thresholds not tuned for this baseline: run Auto-tune and Apply, or keep the current ones.";
/** The button beside the notice, and its title: it marks the thresholds in use as set for this baseline. */
export const KEEP_THRESHOLDS = "Keep current thresholds";
export const KEEP_THRESHOLDS_HELP = "Use the thresholds shown here for this baseline without tuning. The notice goes away.";
/** A session cap as Settings names it ("6 hours"), or "{seconds} s" for another value. */
export const capName = (cap) => SESSION_CAP_OPTIONS.find(([v]) => v === Number(cap))?.[1] ?? `${cap} s`;
/**
 * The notice's sentences on cap-boundary sessions when the baseline was cut with a session cap (its recorded session settings;
 * the current ones for a baseline that recorded none): which threshold they use now, and how they get their own (Apply sets
 * one only when the baseline holds at least CAP_TUNE_MIN of them, and clears it otherwise).
 */
export function capNotice(cfg, baseline = null) {
  const cut = baseline?.session_params;
  const cap = Number(cut && typeof cut === "object" && Object.hasOwn(cut, "session_cap") ? cut.session_cap : cfg?.session_cap);
  if (!(cap > 0)) return "";
  const when = `With the session cap on, sessions that start just after a cap boundary (every ${capName(cap)} from 00:00 UTC)`;
  const own = thr(cfg?.cap_outlier_threshold);
  return own === null
    ? ` ${when} use the OUTLIER threshold. Apply gives them their own when the baseline holds at least ${CAP_TUNE_MIN} of them. You can also set one in Settings → Detection.`
    : ` ${when} use the cap-boundary threshold ${own}. Apply replaces it, or clears it when the baseline holds fewer than ${CAP_TUNE_MIN} of them.`;
}
/**
 * The notice while a usable baseline's OUTLIER thresholds were neither applied from its auto-tune result, set by hand nor
 * kept (KEEP_THRESHOLDS) since it was built or imported, and Auto-tune can run (so not while another tab changed the
 * baseline: Keep would be refused, and the Auto-tune note says why); else null. THRESHOLDS_NOT_TUNED, then capNotice for the
 * session cap the baseline was cut with.
 */
export const thresholdsNotice = (status) => (Number(status?.baseline?.sessions) > 0 && status?.settings?.thresholdsSet === false
  && !tuneBlock(status) ? THRESHOLDS_NOT_TUNED + capNotice(status?.cfg, status?.baseline) : null);

/** The header's storage pill: navigator.storage.estimate() counts the whole site (origin), every user's data in this browser. */
export const STORAGE_HELP = "Browser storage used by this Splunk site, all users of this browser: everything the site stores in this "
  + "browser profile counts, including every Splunk user's FortiPrint data, not only yours.";
export const storagePill = (usage) => `${fmtBytes(usage)} browser storage (all users)`;

// What Splunk reads when the search is narrowed to the list (spl.js hostPushdown). Measured on Splunk 10.6 with raw events: on one
// day of 5,805,922 events, one address read 2.6% of them, a /24 9% or 29%, and a list of 36 single addresses 84% (4,865,016);
// over five days of 28,879,709 the same list read 82% (23,676,008). The four addresses 10.20.1.85-88 read 81,647 events of that
// day, and the /24 that holds them 1,705,833, about 21 times more. The index scan finds the events that hold an entry's numbers
// anywhere in the event, not only in the source IP field, and a range fixes fewer numbers than an address in it: it reads at least
// the events of every address it holds.
export const NARROWED = {
  raw: "Splunk then reads only the events that hold an entry's numbers anywhere (for a range, the numbers it fixes; for IPv6, at most "
    + "its first 96 bits). One or a few addresses usually read far fewer events than a full search. A range reads at least the events "
    + "of every address in it, and often many more. Each entry adds its own events, so a long list can read most events in the time range.",
  tstats: "Splunk then reads only these addresses' summary rows (a range widened to its whole octets), usually far fewer than a full search.",
};

/**
 * The hint under a Data tab source IP field: what an empty list means, what a list changes, and what Splunk reads with this
 * source. hint: { source, clusterMin, oneSearch } (oneSearch: whether the base search is one search command, undefined until
 * the engine has checked).
 */
export function hostHint(purpose, value, { source, clusterMin, oneSearch }) {
  const { hosts, errors } = parseHosts(value);
  const head = hosts.length || errors.length ? "Replaces Settings → Sources for this search."
    : "Empty: the sources picked in Settings → Sources (internal only by default). A list replaces that setting for this search.";
  const what = purpose === "baseline"
    ? " Leave it empty for a baseline: FortiPrint judges an external peer by how many baseline source IPs reached it, so a baseline of a few "
      + "source IPs makes most external peers look rare, and other source IPs have no history."
    : ` Listed source IPs get the same sessions and scores as in a full search, except that CLUSTER (alike sessions from ${clusterMin} or more `
      + "source IPs) sees only the listed source IPs. A filtered search is cut into fewer time slices. A session's flows after the window "
      + "are counted only to the end of its slice's search, so the count can differ from a full search. When the session's last flow "
      + "comes no more than the idle gap before that end, it may still be running, and its evidence quality is rated limited."
      + (source === "tstats" ? " A long connection crossing a slice boundary can also count as one flow or two, which can change scores slightly." : "");
  if (!hosts.length || errors.length || (source === "raw" && oneSearch === undefined)) return head + what;
  return `${head}${what} ${hostPushdownNote(source, hosts, { oneSearch }) || NARROWED[source] || ""}`;
}

// ---- "–" and its reasons (spec 2.1, 3.7): one table for the cells, tiles, notes and titles of the new views ----
/**
 * What "–" stands for, by reason code: "–" means only "not looked up" or "not available", always with one of these. Other
 * empties have words ("not flagged", "no analysed session", "none"). The CLI prints the same words after "-".
 */
export const REASON = Object.freeze({
  off: "threat intel is off",
  before_050: "run made before 0.5.0: re-score it on Data & baseline",
  before_040: "run made before 0.4.0: load the data again and analyse",
  not_splunk: "not looked up: not running inside Splunk Web",
  // the Splunk lookup source's codes (WP10, planned for 0.5.2): no_lookup, not_shared, no_ip_values, no_access, over_budget,
  // chunk_failed and v6_truncated have no producer in 0.5.0
  no_lookup: "lookup not found, not shared with FortiPrint, or not readable with your role",
  not_shared: "the lookup is in another app and not shared with FortiPrint",
  no_ip_values: "the lookup has no rows with a {field} value",
  no_access: "your role cannot read the lookup",
  session_expired: "your Splunk session expired: log in again",
  over_cap: "over the 20,000-address cap",
  over_budget: "over the 60-second lookup time budget",
  chunk_failed: "its lookup search failed",
  v6_truncated: "the lookup's IPv6 rows were cut at 10,000",
  not_canonical: "not a canonical address",
  not_narrowable: "could not be narrowed in this data source: matched in analysed sessions only",
  history_off: "campaign history is off",
});
/** no_lookup for Enterprise Security's ip_intel lookup (WP10, planned for 0.5.2: no producer in 0.5.0 or 0.5.1). */
export const NO_LOOKUP_ES = "lookup not found: Enterprise Security is not installed or not visible to your role";

/**
 * The words for a reason code: REASON's text with {field} filled in (no_ip_values), no_lookup's Enterprise Security
 * wording for the ip_intel lookup; a code without a text reads as its words ("–" for none).
 */
export function reasonText(code, { field = "ip", lookup = "" } = {}) {
  if (typeof code !== "string" || !code) return "–";
  // 0.5.2 (WP10): no producer in 0.5.0 or 0.5.1
  if (code === "no_lookup" && lookup === "ip_intel") return NO_LOOKUP_ES;
  return Object.hasOwn(REASON, code) ? REASON[code].replace("{field}", String(field)) : code.replace(/_/g, " ");
}

/**
 * Which version made a run, for the cells it has no data for: "before_040" (a run in an older format: re-score refuses
 * it), "before_050" (a 0.4.x run: no pattern matches of unflagged sessions, no new-vs-baseline record), else null.
 */
export function runAge(run) {
  if (!run) return null;
  if (isLegacyRun(run)) return "before_040";
  return run.patterns ? null : "before_050";
}

// ---- Patterns (spec 2.3): the library's labels ----
/** The detection catalogue (fortiprint/catalogue.json): its rows, the gaps each pattern cannot see, the routine patterns. */
export { CATALOGUE };
/** Patterns that are routine where they occur (catalogue.json routine_patterns): a "routine" tag, still counted and linked. */
export const ROUTINE = new Set(CATALOGUE.routine_patterns || []);
// listed_contact's PATTERNS row (spec 4.2), for a run that has it before this engine's PATTERNS lists it
const LISTED_CONTACT = ["contact with a listed address", "intel", "possible", "A listing is reputation, not behaviour: check what the "
  + "host exchanged with the address (proxy, DNS, EDR) before blocking; listed cloud and VPS addresses are often reassigned.", null];

/**
 * A pattern key's labels: {key, name, family, qualifier (its ceiling), validate, attack (the ATT&CK label or null), routine,
 * catalogue (the ids of the catalogue rows feeding it), gaps (the catalogue gap rows it cannot see: {id, title})}.
 */
export function patternMeta(key) {
  const p = (Object.hasOwn(PATTERNS, key) && PATTERNS[key]) || (key === "listed_contact" ? LISTED_CONTACT : null);
  const rows = CATALOGUE.rows || [];
  return {
    key, name: p ? p[0] : String(key).replace(/_/g, " "), family: p ? p[1] : "", qualifier: p ? p[2] : null, validate: p ? p[3] : "",
    attack: p ? p[4] : null, routine: ROUTINE.has(key),
    catalogue: rows.filter((r) => (r.patterns || []).includes(key)).map((r) => r.id),
    gaps: ((CATALOGUE.pattern_gaps || {})[key] || []).map((id) => ({ id, title: rows.find((r) => r.id === id)?.title || id })),
  };
}

/** A pattern's family as its tag shows it (PATTERNS' family; listed_contact's is intel). */
export const PATTERN_FAMILY = Object.freeze({ discovery: "discovery", access: "access", c2: "c2", exfil: "exfil", intel: "intel" });
/** A pattern's ceiling (PATTERNS' qualifier): what it can carry at most, never a level. */
export const CEILING = Object.freeze({ suspected: "at most suspected", possible: "at most possible", likely: "at most likely" });
export const ceilingText = (q) => (Object.hasOwn(CEILING, q) ? CEILING[q] : "–");
/** The help on a not-flagged count (cells, the chart's segment, the drill-down). */
export const NOT_FLAGGED_TITLE = "not flagged: not anomalies; no assessment";
/**
 * Why a drill-down row's Evidence is "–", by the worker's code (host.js sessionEvidence): no document was read for the
 * session, its document is not stored, the stored document holds no match for the pattern, or the assessment holds no
 * evidence line for it.
 */
export const EVIDENCE_REASON = Object.freeze({
  not_read: "not looked up: a listing is not in the session's signals; open the session for its Threat intel section",
  not_found: "not available: the session's document was not found",
  no_match: "not available: the session's stored document holds no match for this pattern (a newer run in another browser tab may have replaced it)",
  no_line: "not available: the session's assessment holds no evidence line for this pattern",
});
/** The title of a "–" Evidence cell (EVIDENCE_REASON; an unknown code reads as "not available"). */
export const evidenceReasonText = (code) => (Object.hasOwn(EVIDENCE_REASON, code) ? EVIDENCE_REASON[code] : "not available");
/** The routine pattern's help (management_service_access). */
export const ROUTINE_HELP = "A known source IP's first permitted connection to an admin or database port. Routine for new applications; a "
  + "pattern, not an alert. It is matched against the baseline, so it repeats every day until the sessions are learned (Analyse and "
  + "learn, or Accept as normal on the session).";
/** The session panel's sentence under an unflagged session's patterns. */
export const NOT_FLAGGED_SESSION = "This session was not flagged: it is listed because its signals match the pattern. No assessment was made.";
/**
 * The session panel's "Patterns (not flagged)" block (spec 2.6) for an unflagged session (listed: rpc_sessionDetail's
 * {patterns: keys, approved}): {approved, rows: [{key, name, ceiling, attack, evidence: [text], validate}]}, or null when
 * the session has no pattern. The evidence is recomputed from the stored document (its signals and features: objects only,
 * as an imported bundle's documents can hold anything); never a level or a score.
 */
export function listedView(listed, doc) {
  const l = objectOf(listed);
  const keys = Array.isArray(l?.patterns) ? l.patterns.filter((k) => typeof k === "string" && k) : [];
  if (!keys.length) return null;
  const d = objectOf(doc) || {};
  let found = [];
  try { found = patternMatches(objectsOf(d.signals), objectOf(d.features) || {}); } catch { found = []; }
  const evidence = new Map(found.map((m) => [m.key, textsOf(m.evidence)]));
  return {
    approved: l.approved === true,
    rows: keys.map((k) => {
      const m = patternMeta(k);
      return { key: k, name: m.name, ceiling: ceilingText(m.qualifier), attack: m.attack || "no technique", evidence: evidence.get(k) || [], validate: m.validate };
    }),
  };
}

/** The Patterns tab's help line (what a match is and what it never does). */
export const PATTERNS_SUB = "Attack-type patterns found in this run's sessions. Only OUTLIER and CLUSTER flag a session: a pattern found in "
  + "a session that was not flagged is listed here, with no level and no assessment, and the session is learned as clean as before "
  + "(a match is not a verdict).";

/**
 * A pattern's ATT&CK label split for the table: {id: "T1046", text: the whole label} ("T1048 / T1041" when it names two),
 * or {id: null, text: "no technique"} for a pattern without one.
 */
export function attackOf(label) {
  if (typeof label !== "string" || !label) return { id: null, text: "no technique" };
  const ids = [...label.matchAll(/\bT\d{4}(?:\.\d{3})?\b/g)].map((m) => m[0]);
  return { id: ids.length ? ids.join(" / ") : null, text: label };
}

/** "1 likely, 2 suspected": a stacked count's words (levels in LEVEL_ORDER, zeros left out); "none" without any. */
export function levelCountsText(byLevel) {
  const parts = LEVEL_ORDER.filter((l) => numberOf(byLevel?.[l]) > 0)
    .map((l) => `${fmtNum(byLevel[l])} ${l === "no_indication" ? "no indication" : l}`);
  return parts.length ? parts.join(", ") : "none";
}

/**
 * The Not flagged cell's text (a patternLibrary row): the count, and with Hide approved sources on the sessions from approved
 * sources it leaves out named ("41 (3 approved hidden)"); "–" when the run has no record of them (its reason is the
 * cell's title).
 */
export function notFlaggedText(row) {
  const n = numberOf(row?.not_flagged), hidden = numberOf(row?.not_flagged_hidden) || 0;
  if (n === null) return "–";
  return hidden ? `${fmtNum(n)} (${fmtNum(hidden)} approved hidden)` : fmtNum(n);
}

/** The library's footer lines (spec 2.3) from the RPC's totals; with an older run, its reason in place of the counts. */
export function patternsFooter(t, age = null) {
  const lines = ["A session with more than one pattern counts once in each row."];
  // a run in an older format has no counts at all; a 0.4.x run none of its unflagged sessions
  if (age) lines.push(`${age === "before_040" ? "Sessions" : "Sessions not flagged"}: – (${reasonText(age)}).`);
  else if (t) {
    lines.push(`${pl(t.with_pattern, "session")} ${t.with_pattern === 1 ? "carries" : "carry"} a pattern: ${pl(t.flagged_with, "anomaly", "anomalies")}, `
      + `${fmtNum(t.not_flagged)} not flagged (only OUTLIER and CLUSTER flag a session).`);
    if (t.not_flagged_hidden) {
      lines.push(`${pl(t.not_flagged_hidden, "not-flagged session")} from approved sources ${t.not_flagged_hidden === 1 ? "is" : "are"} hidden (Hide approved sources).`);
    }
  }
  if (t && numberOf(t.anomalies_without_pattern) !== null) {
    lines.push(`${pl(t.anomalies_without_pattern, "anomaly", "anomalies")} ${t.anomalies_without_pattern === 1 ? "carries" : "carry"} no pattern: `
      + "flagged for being unusual or clustered, with no attack-type signal.");
  }
  lines.push("Pattern names describe connection patterns; they do not identify who operated the activity, and AI involvement is unknown.");
  return lines;
}

/** The catalogue's coverage states as words, each with its icon (status is never colour alone). */
export const COVERAGE = Object.freeze({
  covered: { label: "covered", icon: "●" }, partly: { label: "partly", icon: "◐" },
  "not covered": { label: "not covered", icon: "○" }, "not checked": { label: "not checked", icon: "?" },
});
/** The catalogue view's footer: "{c} covered · {p} partly · {g} not covered · {n} not checked". */
export function catalogueFooter(rows) {
  const n = (c) => (rows || []).filter((r) => r.coverage === c).length;
  return `${fmtNum(n("covered"))} covered · ${fmtNum(n("partly"))} partly · ${fmtNum(n("not covered"))} not covered · ${fmtNum(n("not checked"))} not checked`;
}

// ---- Threat IPs (spec 2.2; WP3b): the header, the notes, the tiles' words, the baseline classes ----
/**
 * The Threat IPs header (spec 2.2), from the run's session settings (else cfg): what a row is, how much of each session is
 * analysed, the smallest session, what "seen before" means, and what an IP address is.
 */
export function threatsLimits(run, cfg) {
  const p = { ...cfg, ...(run?.session_params || {}) };
  const part = p.window > 0 ? `Only the first ${minutes(p.window)} of each session is analysed; flows after it are counted, not analysed.`
    : "Whole sessions are analysed.";
  return "One row per source IP FortiPrint analysed in the last run (internal source IPs unless Settings → Sources is all), plus hosts "
    + `that contacted a listed address outside an analysed session. ${part} Sessions under ${pl(p.min_flows, "flow")} are not analysed or `
    + "counted. 'Seen before' is the baseline at detection. An IP address is a network endpoint at a time (NAT, VPN pools, DHCP), not a "
    + "device or person.";
}
/** The Show options of the source table (spec 2.2), [value, label]; External only when the run has external source IPs. */
export const THREAT_SHOW = Object.freeze([["flagged_or_intel", "Flagged or intel"], ["likely_suspected", "Likely or suspected"], ["flagged", "Flagged"],
  ["intel", "Intel"], ["listed_not_usable", "Listed, not usable"], ["patterns_not_flagged", "Patterns, not flagged"], ["new", "New"], ["all", "All"],
  ["external", "External"]]);
/** The scope control (user answer 4): which source IPs the tiles, charts and tables count. */
export const THREAT_SCOPES = Object.freeze([["internal", "Internal"], ["external", "External"], ["all", "All"]]);
export const THREATS_EMPTY = "No flagged source IPs and no listed contacts in this run.";
export const ADDRESSES_SUB = "A rare external peer is not malicious: CDNs rotate addresses. Permitted is not success. A listing is reputation, not behaviour.";
export const AI_UNKNOWN = "AI involvement: unknown; no corroborating evidence.";
/** The note under the header for a run that loaded internal source IPs only (user answer 4: how to include external ones). */
export const SOURCES_INTERNAL_NOTE = "External source IPs are not loaded: this run's sessions were cut with Settings → Sources: internal. To include "
  + "them, set Sources: all, then build the baseline and load the live data again (both need it; more data, and every external source "
  + "is new until the baseline holds it). Listed external addresses that reached your hosts are in Listed and rare addresses either way.";
export const SOURCES_MIXED_NOTE = "This run's session files were cut with different Sources settings: external source IPs are only those of the files "
  + "cut with Sources: all.";
export const BASELINE_INTERNAL_NOTE = "The baseline was built with Sources: internal: external source IPs read \"outside the baseline's scope\", not "
  + "new, and are not counted in New vs baseline.";
/** The panel's words for a contact-only row (no analysed session). */
export const contactOnlyText = (minFlows) => "No analysed session: these contacts were found by the contacts search over the whole load "
  + `(sessions under ${pl(minFlows, "flow")} are not analysed).`;
/** The header note of a source-IP-filtered run (run.source.sourceIps). */
export function filteredNote(ips) {
  const list = ips.length > 5 ? `${ips.slice(0, 5).join(", ")} and ${fmtNum(ips.length - 5)} more` : ips.join(", ");
  return `Only these source IPs were loaded (${list}): no change over time is shown, and CLUSTER compares only them.`;
}
export const learnedNote = (n) => `${pl(n, "clean session")} ${n === 1 ? "was" : "were"} learned after this run; Baseline shows the state at detection.`;
/**
 * The learned sessions with a usable permitted listed contact (run.intel.learned_with_listed, spec 3.3, 4.6), shown beside
 * learnedNote: learning is unchanged by threat intel (skipping them would change later detection), so the analyst reviews them.
 */
export const learnedListedNote = (n) => `Learned sessions with a listed contact: ${fmtNum(n)} (learning is unchanged by threat intel; `
  + "review them: Show Intel lists their source IPs).";

/** A baseline class (spec 3.11) in words; "new in a known /64" for an IPv6 address. */
export function baselineText(cls, ip = "") {
  if (cls === "new_in_known_net") return `new in a known ${String(ip).includes(":") ? "/64" : "/24"}`;
  return { returning: "returning", thin_history: "thin history", new: "new", out_of_scope: "outside the baseline's scope" }[cls] ?? "–";
}

// what "–" stands for on this tab beyond REASON's codes (the worker's own): words only, never a count of 0
const THREAT_REASON = Object.freeze({
  sources_internal: "external source IPs are not loaded (Settings → Sources is internal)",
  not_answered: "no threat-intel source answered",
  no_flows: "no analysed flows",
});
/** The words for a reason the Threat IPs answers give (REASON's codes and the tab's own). */
export const threatReasonText = (code) => (Object.hasOwn(THREAT_REASON, code) ? THREAT_REASON[code] : reasonText(code));

const signed = (n) => `${n < 0 ? "-" : "+"}${fmtNum(Math.abs(n))}`;
/** A change ({a, b, diff, pct}) as tiles 1, 2 and 4 show it: "+12 (+4%) second half vs first half". */
export function changeText(c) {
  if (!c || numberOf(c.diff) === null) return "";
  const pct = numberOf(c.pct) === null ? "first half 0" : `${c.pct < 0 ? "-" : "+"}${fmtNum(Math.abs(c.pct))}%`;
  return `${signed(c.diff)} (${pct}) second half vs first half`;
}
const dayOf = (t) => new Date(t * 1000).toISOString().slice(0, 10);
/** The compared halves in UTC days: "2026-12-01 to 2026-12-02". */
export const halfText = ([s, e]) => (e - s <= 86400 ? dayOf(s) : `${dayOf(s)} to ${dayOf(e - 86400)}`);
const slackWords = (s) => (s >= 3600 ? "1 hour" : s > 0 ? minutes(s) : "nothing");
/**
 * The charts' subtitle line about the change (spec 3.12 and the WP2 decision): the halves compared when it is shown, else
 * the rule and how many whole UTC days this run covers.
 */
export function changeRuleText(change) {
  if (!change) return "";
  if (change.shown) return `Shaded: the compared halves, first ${halfText(change.a)} and second ${halfText(change.b)} (UTC).`;
  if (change.reason === "filtered") return "No change over time: this run loaded only some source IPs.";
  if (change.reason === "sources_internal") return threatReasonText("sources_internal");
  if (change.reason === "no_sessions") return "No analysed session in this run.";
  const n = numberOf(change.whole_days);
  return "Change is shown when the sessions cover 2 or more whole UTC days (first session start to last session end, up to "
    + `${slackWords(numberOf(change.slack_s) ?? 0)} missing at each end)${n === null ? "." : `; this run covers ${pl(n, "whole day")}.`}`;
}
/** A blocked share (0-1) as a percentage; null: "–". */
export const sharePct = (x) => pct(x, 1);

// ---- Threat intel (spec 2.2, 2.5, 2.6, 2.10, 2.11, 3.7; WP8): coverage words, the listing's words, the Settings card ----
/** Where an address was matched: every flow of the load (the contacts), or the analysed sessions only. */
export const COVERAGE_WORDS = Object.freeze({ whole_load: "whole load", analysed: "analysed sessions" });
export const coverageWords = (c) => COVERAGE_WORDS[c] || COVERAGE_WORDS.analysed;
/** "not listed" over the whole load, else "not listed (analysed sessions)" (spec 2.2 States). */
export const notListedText = (coverage) => (coverage === "whole_load" ? "not listed" : "not listed (analysed sessions)");
const GREY_WORDS = Object.freeze({ shared: "shared", common: "common", ignored: "ignored", range: "range" });
/** Why a listing is not usable, in words: "shared", "common: 50 hosts", "ignored", "range" (in that order, comma-separated). */
export function greyNotesText(notes, commonHosts = null) {
  return (Array.isArray(notes) ? notes : []).filter((k) => Object.hasOwn(GREY_WORDS, k))
    .map((k) => (k === "common" && numberOf(commonHosts) !== null ? `common: ${pl(commonHosts, "host")}` : GREY_WORDS[k])).join(", ");
}
/** The grey listing: "listed (shared)", "listed (common: 50 hosts)", ... */
export const listedGreyText = (notes, commonHosts = null) => `listed (${greyNotesText(notes, commonHosts) || "not usable"})`;
/** A listing's label and key as one text ("your list (feed-a) feed-a" reads "your list (feed-a)"; a built-in id is kept). */
export function listingText(label, key) {
  const l = textOf(label) || "", k = textOf(key) || "";
  return !k || l.includes(`(${k})`) ? l || k : l ? `${l} ${k}` : k;
}
/** The aria-label of the Anomalies chip (spec 2.5). */
export const listedAria = (label, key) => `listed by threat intel: ${listingText(label, key)}`;
/** The strength of a listing: a typed or lookup weight, or the built-in list's confidence. */
export function strengthText(x) {
  if (numberOf(x?.weight) !== null) return `weight ${fmtNum(x.weight)}`;
  return x?.confidence ? `${x.confidence} confidence` : "";
}

// why a run's contacts do not cover the whole load (run.intel.contacts.reason; spec 3.4, 3.7)
const CONTACTS_REASON = Object.freeze({
  no_flows: "session files hold no flows",
  session_files: "session files hold no flows: their sessions are matched in analysed sessions only",
  not_stored: "no contacts are stored with this run: load the data again to match every flow",
  no_contacts: "the contacts search did not run for this load",
  not_searched: "entries added after the load are matched in analysed sessions only: load the data again",
  truncated: "contact rows were cut",
  // a live Splunk load's contacts search (WP9)
  contacts_off: "the contacts search is off in Settings → Threat intelligence",
  not_narrowable: "no entry could be narrowed in this data source",
  intel_off: "threat intel was off when the data was loaded: load the data again",
  no_entries: "no usable entry to search for",
  warnings: "Splunk warned about the contacts search",
  search_failed: "the contacts search failed",
  search_errors: "the contacts search ended with errors",
  finalized: "the contacts search was stopped early",
  search_refused: "Splunk refused the contacts search",
});
export const contactsReasonText = (code) => (Object.hasOwn(CONTACTS_REASON, code) ? CONTACTS_REASON[code] : reasonText(code));
// a truncated contacts class (spec 3.4 caps)
const TRUNCATED = ["outbound rows cut at 20,000", "inbound rows cut at 5,000", "outbound range-only rows cut at 5,000", "inbound range-only rows cut at 2,000"];

/**
 * The run's intel coverage line (spec 3.7; Threat IPs' notes and the Overview's run notes): which sources were matched
 * against all traffic of the load and how many contact rows that gave, with what was not; or that they were matched in
 * analysed sessions only, and why. Null with intel off or for a run made before 0.5.0. Built-in and typed never warn:
 * `partial` is true when the coverage is not the whole load for every entry (the Overview shows the line then): the
 * contacts are not "ok", or a Splunk load's search left entries out.
 */
export function intelCoverage(intel) {
  if (!intel || typeof intel !== "object" || intel.status === "off") return null;
  // a source other than builtin and typed is a lookup (WP10, planned for 0.5.2: no producer in 0.5.0 or 0.5.1)
  const on = (Array.isArray(intel.sources) ? intel.sources : []).filter((s) => s && s.status !== "off")
    .map((s) => (s.key === "builtin" ? "the built-in list" : s.key === "typed" ? "your indicators" : textOf(s.label) || "a lookup"));
  if (!on.length) return null;
  // "your indicators" is plural on its own
  const who = on.join(" and "), were = on.length > 1 || on[0] === "your indicators" ? "were" : "was";
  const c = intel.contacts && typeof intel.contacts === "object" ? intel.contacts : {};
  if (c.status === "ok" || c.status === "partial") {
    const extra = [];
    for (const k of Array.isArray(c.truncated) ? c.truncated : []) if (TRUNCATED[k]) extra.push(TRUNCATED[k]);
    const late = numberOf(c.not_searched?.after_load);
    if (late) extra.push(`${pl(late, "entry", "entries")} added after the load matched in analysed sessions only: load the data again`);
    // entries a Splunk load's search left out (spec 3.4.1): the contacts stay ok, the line names them (and the Overview shows it)
    let left = 0;
    for (const [k, words] of LEFT_OUT) {
      const n = numberOf(c.not_searched?.[k]);
      if (n) { extra.push(`${pl(n, "entry", "entries")} in analysed sessions only: ${words}`); left += n; }
    }
    if (c.reason === "warnings") extra.push(CONTACTS_REASON.warnings);
    if (c.reason === "session_files") extra.push(CONTACTS_REASON.session_files);
    const rows = numberOf(c.rows) ?? (Array.isArray(c.rows) ? c.rows.length : 0);
    return { partial: c.status !== "ok" || left > 0, text: `Threat intel: ${who} ${were} matched against all traffic of the loaded range (${pl(rows, "contact row")}`
      + `${extra.length ? `; ${extra.join("; ")}` : ""}).` };
  }
  return { partial: true, text: `Threat intel: ${who} ${were} matched in analysed sessions only (${contactsReasonText(c.reason || "no_flows")}).` };
}

// entries a Splunk load's contacts search left out (spec 3.4.1; WP9): matched in analysed sessions only
const LEFT_OUT = Object.freeze([["not_narrowable", "not narrowable"], ["too_long", "the contacts search would be too long"]]);
const LEFT_OUT_DATA = Object.freeze({ not_narrowable: "not narrowable in this data source", too_long: "over the search's length limit" });

/**
 * The Data tab's line for a live Splunk load (spec 2.10; WP9): "Contacts search: {rows} rows for {n} listed addresses and
 * ranges over the whole range ({s} s)", then the classes it cut, the entries it did not search and why, and Splunk's
 * warnings; or that it failed or did not run, and that listed addresses are then matched in analysed sessions only.
 * INTEL_OFF_LINE while every intel source is off. source: the dataset's source; contacts: its summary.contacts
 * (host.js contactsSummary). Null for other loads, and for a summary without contacts.
 */
export function splunkContactsLine(source, contacts, intelOn = true) {
  if (source?.kind !== "splunk" || !contacts || typeof contacts !== "object") return null;
  if (!intelOn) return INTEL_OFF_LINE;
  const only = "listed addresses are matched in analysed sessions only";
  const msg = (Array.isArray(contacts.messages) ? contacts.messages : []).map((m) => textOf(m)).filter(Boolean)[0] || "";
  const shown = msg.length > 160 ? `${msg.slice(0, 159)}…` : msg;
  const rows = numberOf(contacts.rows) ?? 0;
  if (contacts.status === "none") {
    if (contacts.reason === "contacts_off") return `Contacts search is off (Settings → Threat intelligence): ${only}`;
    return `Contacts search did not run: ${only} (${contactsReasonText(contacts.reason)})`;
  }
  if (contacts.status === "failed") {
    return `Contacts search failed: ${only} (${contactsReasonText(contacts.reason)}${shown ? `: ${shown}` : ""})`
      + (rows > 0 ? `; the ${pl(rows, "row")} it returned are shown` : "");
  }
  const extra = [];
  for (const k of Array.isArray(contacts.truncated) ? contacts.truncated : []) if (TRUNCATED[k]) extra.push(TRUNCATED[k]);
  const ns = contacts.not_searched && typeof contacts.not_searched === "object" ? contacts.not_searched : {};
  const left = Object.keys(LEFT_OUT_DATA).filter((k) => numberOf(ns[k]) > 0);
  const k = left.reduce((a, key) => a + numberOf(ns[key]), 0);
  if (k) extra.push(`${pl(k, "entry", "entries")} not searched: ${left.map((key) => `${fmtNum(ns[key])} ${LEFT_OUT_DATA[key]}`).join(", ")}`);
  if (contacts.reason === "warnings" || (contacts.status === "partial" && shown)) extra.push(`Splunk warned: ${shown || "see the log"}`);
  const secs = numberOf(contacts.seconds);
  return `Contacts search: ${pl(rows, "row")} for ${fmtNum(numberOf(contacts.searched) ?? 0)} listed addresses and ranges over the whole range`
    + `${secs === null ? "" : ` (${fmtNum(secs, 1)} s)`}${extra.length ? `; ${extra.join("; ")}` : ""}`;
}

/** The Data tab's line for a file load while every intel source is off (Settings: built-in list off, no indicator typed). */
export const INTEL_OFF_LINE = "Threat intel is off (Settings → Threat intelligence): no listed address is matched";
/**
 * The Data tab's line for a file load (spec 2.10): matched over all parsed flows (raw logs), or not (session files);
 * INTEL_OFF_LINE while every intel source is off (`intelOn` false: cfg.intel_builtin off and cfg.intel_list empty, as
 * the engine's intelOn). source: the dataset's source ({kind: "files", flows, session_files}); null for other loads.
 */
export function fileContactsLine(source, intelOn = true) {
  if (source?.kind !== "files") return null;
  // every intel source off (Settings): nothing is matched, whatever the load computed
  if (!intelOn) return INTEL_OFF_LINE;
  const flows = numberOf(source.flows) || 0;
  if (!flows) return "Session files hold no flows: listed addresses are matched in analysed sessions only";
  return `Listed addresses matched over all ${fmtNum(flows)} parsed flows`
    + (source.session_files ? "; session files hold no flows: their sessions are matched in analysed sessions only" : "");
}

/** The Threat intelligence card (spec 2.11; WP10's Splunk lookup is planned for 0.5.2). */
export const INTEL_CARD_SUB = "Matching runs on the next analysis or re-score. Nothing is sent to or fetched from a listed address.";
/**
 * The built-in table's text, from status.intelTable ({tag, incident, tlp, retrieved, indicators, shared}) and
 * status.intelTableVersions ({ipv4, ipv6}).
 */
export function builtinTableText(t, versions = null) {
  if (!t || t.error) return `The built-in table cannot be read${t?.error ? ` (${t.error})` : ""}: it is not used.`;
  const rule = String(t.incident || "").split(".");
  return `CISA Sigma rule ${rule[0]}${rule.length > 2 ? ` ${rule[1]} ${rule[2]}` : ""} (TLP:${t.tlp}), retrieved ${t.retrieved}; ${fmtNum(t.indicators)} IP indicators `
    + `${versions ? `(${fmtNum(versions.ipv4)} IPv4, ${fmtNum(versions.ipv6)} IPv6), ` : ""}all low confidence: a contact can make a session at most suspected; ${fmtNum(t.shared)} are shared `
    + `egress addresses and never score. Table ${t.tag}. CISA: listed cloud and VPS infrastructure may be historical; do not block on a single match.`;
}
export const INTEL_LIST_HELP = "One per line: address or CIDR range, label (optional), weight 0–100 (optional; no weight counts as 1). Public "
  + "addresses only; ranges no wider than /16 (IPv4) or /32 (IPv6); a /32 or /128 is an address. Lines starting with # are ignored. A label "
  + "with a comma and no weight ends with a comma (203.0.113.7, feed a, b,). On a live Splunk load these entries are written into the "
  + "contacts search, so they appear in your Splunk search history and the _audit index.";
export const INTEL_IGNORE_HELP = "One per line: address, CIDR range or built-in id (c261455:142), reason, expiry (YYYY-MM-DD, optional; applies "
  + "through that UTC day of the session). A reason with no expiry whose last comma part reads as an expiry (a date, or nothing) ends with a "
  + "comma (203.0.113.7, ticket 7, 2026-01-01,). Ignored matches are shown greyed and never score.";
export const INTEL_MIN_WEIGHT_HELP = "Your indicators with a lower weight are not used (an indicator without a weight counts as 1).";
export const INTEL_CONTACTS_HELP = "One more Splunk search per live load finds the built-in list and your indicators in every flow of the range, "
  + "not only in the analysed sessions, which see about a quarter of the contacts (measured on generated data). Raw events and tstats: "
  + "narrowed by the addresses; on a 5.4 million-event day (raw events) 3.0–3.3 s with the built-in list and 13.1–13.4 s with 500 of your "
  + "indicators. With tstats, IPv6 entries are not searched and are matched in analysed sessions only. "
  + "The data model source cannot be narrowed and reads the whole range (an unnarrowed raw read of the same day took 31 s; the data model "
  + "was not measured here). Your indicators appear in Splunk search history and _audit. Log files loaded here are always matched in "
  + "every flow: nothing leaves the browser.";
export const INTEL_LOOKUP_LATER = "A Splunk lookup source (CSV, KV store or Enterprise Security ip_intel) is planned for 0.5.2.";
export const INTEL_GUARD_TEXT = "A range is matched (and shown, never scored) only when it covers at most 256 of the run's addresses, or 1 % "
  + "when that is more; all ranges are dropped when together they would add 500 or more addresses and more than 5 %. Exact addresses are "
  + "always used.";
export const INTEL_COMMON_TEXT = "An address that 3 or more baseline source IPs used, or more than 20 (or 2 %) of this run's source IPs, is "
  + "common: it is shown, never scored.";
const REJECT_WORDS = Object.freeze({ invalid: "invalid", mapped: "IPv4-mapped IPv6", non_global: "not a public address", too_broad: "range too broad",
  too_many_cidrs: "too many ranges", disabled: "disabled", expired: "expired", low_weight: "below the minimum weight", duplicate: "duplicate" });
/**
 * The open run's threat-intel record for the Settings card (spec 2.11 item 8): per source "{label}: {status}" with its
 * entries, listed addresses and rejected entries by reason; dropped ranges; common addresses. [] without a record.
 */
export function openRunIntelLines(intel) {
  if (!intel || typeof intel !== "object") return [];
  const lines = [];
  for (const s of Array.isArray(intel.sources) ? intel.sources : []) {
    if (!s || typeof s !== "object") continue;
    if (s.status === "off") { lines.push(`${textOf(s.label) || s.key}: off`); continue; }
    const rej = Object.entries(s.rejected && typeof s.rejected === "object" ? s.rejected : {}).filter(([, n]) => numberOf(n) > 0)
      .map(([k, n]) => `${fmtNum(n)} ${REJECT_WORDS[k] || k.replace(/_/g, " ")}`);
    lines.push(`${textOf(s.label) || s.key}: ${s.status}, ${pl(numberOf(s.entries) || 0, "entry", "entries")}, ${pl(numberOf(s.listed) || 0, "listed address", "listed addresses")} in this run`
      + `${rej.length ? `; not used: ${rej.join(", ")}` : ""}`);
  }
  const g = intel.guard;
  if (g && numberOf(g.total_dropped) > 0) {
    const shown = (Array.isArray(g.dropped) ? g.dropped : []).map((d) => `${textOf(d[0])} (${fmtNum(d[1])} addresses)`).join(", ");
    lines.push(`Ranges dropped by the guard: ${fmtNum(g.total_dropped)}${shown ? `: ${shown}` : ""}`);
  }
  const common = intel.common && typeof intel.common === "object" ? Object.keys(intel.common) : [];
  if (common.length) lines.push(`Common addresses (shown, never scored): ${common.slice(0, 5).join(", ")}${common.length > 5 ? ` and ${fmtNum(common.length - 5)} more` : ""}`);
  return lines;
}
