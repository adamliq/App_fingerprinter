// What the views show of the triage (heuristic, optional LLM): the five parts' labels, the session measures, the
// analyst-validation tables and the texts derived from the settings. Plain JS (no JSX), so test/ui.test.mjs can run it
// in Node; components.jsx and the views render it.
import { PATTERNS, EXECUTION_LABEL, LEVEL_RANK, IMPACT_SENTENCE } from "../engine/analyst.js";
import { FORMAT_VERSION, formatOf } from "../engine/version.js";
import { pyFixed } from "../engine/pyfmt.js";
import { fmtNum, fmtBytes } from "./format.js";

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

export const capitalise = (s) => (typeof s === "string" && s ? s[0].toUpperCase() + s.slice(1) : s ?? "");

/** The plain objects of a list (an imported bundle's documents can hold anything); [] for anything but an array. */
export const objectsOf = (xs) => (Array.isArray(xs) ? xs.filter((x) => x !== null && typeof x === "object" && !Array.isArray(x)) : []);
/** The strings of a list (a session's types, an analysis's texts); [] for anything but an array. */
export const textsOf = (xs) => (Array.isArray(xs) ? xs.filter((x) => typeof x === "string") : []);
/** A session's analysis when it is a plain object the panel can read, else null. */
export const analysisOf = (raw) => (raw !== null && typeof raw === "object" && !Array.isArray(raw) ? raw : null);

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
const num = (x, d = 3) => (x === null || x === undefined || !Number.isFinite(Number(x)) ? "–"
  : Number(x).toLocaleString(undefined, { maximumFractionDigits: d }));
const pct = (x, d = 1) => (x === null || x === undefined ? "–" : `${num(100 * x, d)}%`);

/** One subnet_coverage row as text (D4). */
export function coverageLine(c) {
  const ipv6 = typeof c.subnet === "string" && c.subnet.includes(":");
  const head = `${c.subnet}: ${pl(c.dsts, "address", "addresses")} targeted${ipv6 || c.of_254 === null || c.of_254 === undefined ? "" : ` (${fmtNum(c.of_254 * 100, 1)}% of .1–.254)`}`;
  if (!c.known) return `${head}; no addresses with permitted traffic in the baseline`;
  return `${head}; ${fmtNum(c.known_targeted)} of the ${pl(c.known, "address", "addresses")} with permitted traffic in the baseline, `
    + `${fmtNum(c.unknown_targeted)} never seen`;
}

export const DIRECTIONS = [["east_west", "east-west"], ["outbound", "outbound"], ["inbound", "inbound"], ["transit", "transit"]];
export const PROTOCOLS = [["tcp", "tcp"], ["udp", "udp"], ["icmp", "icmp"], ["other", "other"]];

/** The rows of a "By direction" / "By protocol" mini table: non-empty splits only, the ratio cell as text (D9, D12). */
export function splitRows(split, names) {
  if (!split || typeof split !== "object") return [];
  return names.filter(([k]) => split[k]?.flows > 0).map(([k, label]) => {
    const s = split[k];
    const ratio = s.sent_rcvd_ratio !== null && s.sent_rcvd_ratio !== undefined ? num(s.sent_rcvd_ratio)
      : s.sent > 0 ? "nothing received" : "–";
    const zero = s.zero_rcvd_edges > 0 ? ` (${pl(s.zero_rcvd_edges, "connection")} received nothing)` : "";
    return { key: k, label, flows: s.flows, peers: s.peers, blocked: s.blocked, ratio: ratio + zero };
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
  row("Mean gap between flows", ["mean_delta_s"], () => (f.mean_delta_s === null ? "–" : `${num(f.mean_delta_s)} s`));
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
  row("Sequential destinations", ["seq_dst_share"], () => (f.seq_dst_share === null ? "–" : pct(f.seq_dst_share))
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
    const b = f.after_block;
    out.push(b ? {
      label: "First contacts after the first fully blocked connection",
      text: `first fully blocked connection at +${num(b.first_block_s)}s; ${pl(b.new_services_after, "service")} first contacted later`
        + (b.first_change_s === null || b.first_change_s === undefined ? "" : `, the first ${num(b.first_change_s)}s later`),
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
export const BUNDLE_SUB = "Bundles (.fpvdb) carry the baseline vectors, fingerprints, host profiles and thresholds, and your dispositions "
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
  + "large estates.";
export const RARE_PEER_HELP = "An external peer is rare when this source IP had no permitted traffic to it in the baseline and fewer than "
  + "this many other baseline source IPs had. 1: no other source IP. 0 turns the signal off.";
export const AUTH_REPEAT_HELP = "Permitted flows to an authentication port (SSH, RDP, SMB, Kerberos, LDAP, WinRM ports) on a destination "
  + "this source IP had no permitted traffic to on that port before.";
