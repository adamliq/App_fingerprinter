// The views' triage helpers (src/ui/triage.js): labels, session measures, analyst validation and the texts
// derived from the settings. The JSX views render these; the views themselves are checked in a browser (§8.3).
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  LEVEL, LEVEL_ORDER, EXEC_SHORT, QUALITY, BLOCKED_HELP, SCORE_HELP, ALLOWED_HELP, LEGACY_RUN_BANNER, LEGACY_RESCORE, LEGACY_BASELINE,
  DISPOSITION_LABEL, isLegacyRun, isLegacyAnalysis, capitalise, notableText, assessmentOf, rankKey, cutPhrase, markPhrase, coverageLine,
  splitRows, DIRECTIONS, sessionMeasures, timingCells, analystValidation, ratePct,
  DISPOSITION_OPTIONS, NOTE_PLACEHOLDER, ACCEPT_HELP, UNDO_ACCEPT_TOAST, destinationsLimits, PERCENTILE_ROWS, percentileRows, percentilesNote, p99Help,
  blockedPct, objectsOf, runMarkPhrase, NO_SIGNALS, BUNDLE_SUB, SESSION_CAP_HELP, RARE_PEER_HELP, AUTH_REPEAT_HELP,
  textsOf, analysisOf, futureText,
} from "../src/ui/triage.js";
import { PERCENTILE_FEATURES } from "../src/worker/formats.js";
import { fmtBytes } from "../src/ui/format.js";
import { makeConfig } from "../src/engine/config.js";
import { pyFixed } from "../src/engine/pyfmt.js";
import { readFileSync } from "node:fs";

// a view's source (the JSX views run in a browser; these checks pin which helper or text they use)
const view = (name) => readFileSync(new URL(`../src/ui/${name}`, import.meta.url), "utf8");

// numbers as the browser formats them (the test must not depend on the machine's locale)
const L = (x, d = 3) => Number(x).toLocaleString(undefined, { maximumFractionDigits: d });

test("triage labels: levels, execution, evidence quality, dispositions and the help texts", () => {
  assert.deepEqual(Object.fromEntries(Object.entries(LEVEL).map(([k, v]) => [k, [v.label, v.color]])), {
    likely: ["Likely (firewall-only)", "var(--critical)"], suspected: ["Suspected", "var(--serious)"], possible: ["Possible", "var(--warning)"],
    no_indication: ["No indication", "var(--text-secondary)"], unknown: ["Unknown: insufficient evidence", "var(--text-secondary)"],
  });
  assert.equal(LEVEL.no_indication.icon, "M8 1a7 7 0 100 14A7 7 0 008 1z M5 8h6");
  assert.equal(LEVEL.unknown.icon, "M8 1a7 7 0 100 14A7 7 0 008 1z M6 6a2 2 0 114 0c0 1.5-2 1.5-2 3 M8 11.5v.5");
  assert.deepEqual(LEVEL_ORDER, ["likely", "suspected", "possible", "unknown", "no_indication"]);
  assert.deepEqual(EXEC_SHORT, { likely_scripted: "Likely scripted", consistent_with_interactive: "Interactive?", mixed_unknown: "Mixed/unknown" });
  assert.deepEqual(QUALITY, { good: "Good (within FortiPrint's checks)", limited: "Limited", poor: "Poor" });
  assert.deepEqual(DISPOSITION_LABEL, { true_positive: "True positive", false_positive: "False positive", expected: "Expected (authorised activity)", unknown: "Unknown" });
  assert.equal(BLOCKED_HELP, "Blocked flows ÷ all flows. Blocked means the firewall action was deny, drop, reject or blocked; on raw and "
    + "data-model events also ip-conn (no reply); on accelerated summaries the data model's blocked (policy denies and UTM blocks). Not yet "
    + "the framework's deny ratio: actions FortiPrint does not recognise, and empty ones, count as allowed and are not reported separately "
    + "(needs outcome classes, planned).");
  assert.equal(SCORE_HELP, "0–10 from attack-type signals only; 10 is the strongest firewall-only indication, not a confirmed compromise.");
  assert.equal(ALLOWED_HELP, "The firewall permitted these flows; that does not show a connection or logon succeeded.");
  assert.equal(LEGACY_RUN_BANNER, "This run was made by an older version: its triage shows the old verdict and risk score, and some views "
    + "lack newer measures. Load the data again and run detection for the five-part assessment.");
  assert.equal(LEGACY_RESCORE, "This run was made by an older version: load the data again and run detection.");
  assert.equal(LEGACY_BASELINE, "This baseline was built by an older version and cannot be used for detection: rebuild it above.");
  assert.equal(capitalise("likely (firewall-only): suspected horizontal scanning"), "Likely (firewall-only): suspected horizontal scanning");
  assert.equal(capitalise(""), "");
  assert.equal(capitalise(undefined), "");
});

test("triage rows: older runs and analyses are recognised; the Score column ranks by level, then score", () => {
  const v2 = { analysis: { attack_assessment: { level: "suspected", score: 6, label: "x" } } };
  const legacy = { analysis: { verdict: "suspicious", risk_score: 7 } };
  assert.equal(isLegacyRun({ format_version: 2 }), false);
  assert.equal(isLegacyRun({ at: 1 }), true);
  assert.equal(isLegacyRun(null), false);
  assert.equal(isLegacyAnalysis(v2.analysis), false);
  assert.equal(isLegacyAnalysis(legacy.analysis), true);
  assert.equal(isLegacyAnalysis(null), false);
  assert.equal(rankKey(v2), 306);
  assert.equal(rankKey({ analysis: { attack_assessment: { level: "likely", score: 10 } } }), 410);
  assert.equal(rankKey({ analysis: { attack_assessment: { level: "no_indication", score: 0 } } }), 0);
  assert.equal(rankKey({ analysis: { attack_assessment: { level: "unknown", score: 0 } } }), 100);
  assert.equal(rankKey(legacy), -1, "older runs sort below every assessment");
  assert.equal(rankKey({ level: "possible", score: 3 }), 203, "a result row carries level and score");
  assert.equal(rankKey({ level: null, score: null }), -1, "a normal session");
  assert.equal(rankKey({ risk: 6 }), -1, "a result row of an older run");
  assert.deepEqual(assessmentOf({ level: "possible", score: 3, label: "possible exfiltration" }), { level: "possible", score: 3, label: "possible exfiltration" });
  assert.equal(assessmentOf({ risk: 4 }), null);
});

test("triage: the summary's Notable text for no-indication and unknown assessments", () => {
  const F4 = "Likely automated network activity from 10.10.1.30 targeting 1 IP and 1 service. Attack assessment: no indication of "
    + "attack-type activity; flagged as OUTLIER because it is unlike the baseline. Notable: Repeated blocked attempts: 198.51.100.7 "
    + "8443/tcp: 8 blocked attempts every 30s (cv 0.00 over 7 intervals). Impact is unconfirmed: not established by firewall logs. AI "
    + "involvement is unconfirmed.";
  assert.equal(notableText(F4), "Notable: Repeated blocked attempts: 198.51.100.7 8443/tcp: 8 blocked attempts every 30s (cv 0.00 over 7 intervals).");
  const F5 = "Network activity from 10.10.9.99 of undetermined execution type, targeting 3 IPs and 2 services. Attack assessment: unknown, "
    + "insufficient evidence. Impact is unconfirmed: not established by firewall logs. AI involvement is unconfirmed.";
  assert.equal(notableText(F5), "");
  assert.equal(notableText(undefined), "");
});

test("triage: how sessions are cut, in words, from the settings", () => {
  const cfg = makeConfig();
  assert.equal(cutPhrase(cfg), "first 15 minutes after 30 minutes of silence, and at least one session a day for source IPs that never go quiet");
  assert.equal(cutPhrase({ ...cfg, session_cap: 21600 }), "first 15 minutes after 30 minutes of silence, and at least one session every 6 hours for source IPs that never go quiet");
  assert.equal(cutPhrase({ ...cfg, session_cap: 3600 }), "first 15 minutes after 30 minutes of silence, and at least one session every hour for source IPs that never go quiet");
  assert.equal(cutPhrase({ ...cfg, session_cap: 0 }), "first 15 minutes after 30 minutes of silence");
  assert.equal(cutPhrase({ ...cfg, session_cap: 0, window: 0, idle_gap: 60 }), "whole sessions after 1 minute of silence");
  assert.equal(cutPhrase({ ...cfg, session_cap: 0, window: 90 }), `first ${L(1.5, 1)} minutes after 30 minutes of silence`);
  assert.equal(markPhrase(cfg), "Each mark is one session (the first 15 minutes after the source IP went active, or after the session cap's "
    + "daily split), placed by how similar it is to its nearest baseline session. Click a mark to open it.");
  assert.equal(markPhrase({ ...cfg, session_cap: 21600 }), "Each mark is one session (the first 15 minutes after the source IP went active, "
    + "or after the session cap's split every 6 hours), placed by how similar it is to its nearest baseline session. Click a mark to open it.");
  assert.equal(markPhrase({ ...cfg, session_cap: 0 }), "Each mark is one session (the first 15 minutes after the source IP went active), "
    + "placed by how similar it is to its nearest baseline session. Click a mark to open it.");
  assert.equal(markPhrase({ ...cfg, window: 0 }), "Each mark is one session (the whole session from when the source IP went active, or "
    + "from the session cap's daily split), placed by how similar it is to its nearest baseline session. Click a mark to open it.");
});

test("session measures: rows in order, missing measures skipped, null shown as a dash", () => {
  const split = (o = {}) => ({ flows: 0, peers: 0, blocked: 0, sent: 0, rcvd: 0, sent_rcvd_ratio: null, zero_rcvd_edges: 0, ...o });
  const f = {
    flows: 234, flows_after_window: 0, distinct_peers: 104, internal_peers: 88, external_peers: 16, distinct_services: 6, blocked_flows: 74,
    deny_ratio: 0.316, mean_delta_s: 2.54, host_history_sessions: 15, record_rate_span_per_min: 23.725, record_rate_window_per_min: 15.6,
    max_tcp_ports_per_dst: 4, max_udp_ports_per_dst: 1, max_services_per_dst: 5, max_dsts_per_service: 88, distinct_pairs: 196,
    top_dst_flow_share: 0.073, top_service_flow_share: 0.402, top_dst_byte_share: 0.997, top_service_byte_share: null,
    by_direction: { east_west: split({ flows: 201, peers: 88, blocked: 74, sent: 102212, rcvd: 1408056, sent_rcvd_ratio: 0.073, zero_rcvd_edges: 150 }),
                    outbound: split({ flows: 33, peers: 16, sent: 796892330, rcvd: 0, zero_rcvd_edges: 1 }), inbound: split(), transit: split() },
    by_protocol: { tcp: split({ flows: 224, peers: 104, blocked: 74, sent: 5, rcvd: 0 }), udp: split({ flows: 10, peers: 1, sent: 0, rcvd: 0 }),
                   icmp: split(), other: split() },
    retry_flows: 1, fully_blocked_edges: 74, regular_edges: 0, irregular_edges: 1, seq_dst_share: 0.777, first_contact_ties: 2,
    subnet_coverage: [
      { subnet: "10.10.0.0/24", dsts: 59, of_254: 0.232, known: 13, known_targeted: 13, of_known: 1, unknown_targeted: 46 },
      { subnet: "10.10.2.0/24", dsts: 29, of_254: 0.114, known: 0, known_targeted: 0, of_known: null, unknown_targeted: 29 },
      { subnet: "fd00:10::/64", dsts: 1, of_254: null, known: 1, known_targeted: 1, of_known: 1, unknown_targeted: 0 },
    ],
    after_block: { first_block_s: 200, new_services_after: 1, first_change_s: 0.031 },
  };
  const rows = sessionMeasures(f, 5);
  assert.deepEqual(rows.map((r) => r.label), ["Flows in window", "Flows after window (not scored)", "Blocked share", "Mean gap between flows",
    "Earlier sessions of this source IP", "Destinations", "Services", "Destination/service pairs", "Max TCP ports on one destination",
    "Max UDP ports on one destination", "Max services on one destination (any protocol)", "Max destinations on one service",
    "Session-record rate", "Top destination share", "Top service share", "By direction", "By protocol", "Sequential destinations",
    "Subnet coverage", "Retries", "Timing", "First contacts after the first fully blocked connection"]);
  const get = (label) => rows.find((r) => r.label === label);
  assert.equal(get("Blocked share").text, "74 of 234 (32%)");
  assert.equal(get("Blocked share").title, BLOCKED_HELP);
  // flows after the window: a count from a time-sliced search that may go on past the slice's end says so
  assert.equal(get("Flows after window (not scored)").text, "0");
  const partial = (x) => sessionMeasures({ ...f, flows_after_window: 1234, ...x }).find((r) => r.label === "Flows after window (not scored)").text;
  assert.equal(partial({ flows_after_window_partial: true }), `${L(1234)} (counted to the end of a search slice; may be more)`);
  assert.equal(partial({}), L(1234));
  assert.equal(partial({ flows_after_window_partial: "yes" }), L(1234));
  assert.equal(get("Destinations").text, "104 (88 internal / 16 external)");
  assert.equal(get("Mean gap between flows").text, `${L(2.54)} s`);
  assert.equal(get("Session-record rate").text, `${L(23.725)}/min of activity, ${L(15.6)}/min of window`);
  assert.equal(get("Session-record rate").note, "One record per closed session or blocked attempt; not an attempt rate.");
  assert.equal(get("Top destination share").text, `${L(7.3, 1)}% of flows, ${L(99.7, 1)}% of bytes`);
  assert.equal(get("Top service share").text, `${L(40.2, 1)}% of flows, – of bytes`);
  assert.deepEqual(get("By direction").table.map((r) => [r.label, r.flows, r.peers, r.blocked, r.ratio]), [
    ["east-west", 201, 88, 74, `${L(0.073)} (150 connections received nothing)`],
    ["outbound", 33, 16, 0, "nothing received (1 connection received nothing)"],
  ]);
  assert.deepEqual(get("By protocol").table.map((r) => [r.label, r.ratio]), [["tcp", "nothing received"], ["udp", "–"]]);
  assert.equal(get("Sequential destinations").text, `${L(77.7, 1)}% (2 same-second ties)`);
  assert.deepEqual(get("Subnet coverage").lines, [
    `10.10.0.0/24: 59 addresses targeted (${L(23.2, 1)}% of .1–.254); 13 of the 13 addresses with permitted traffic in the baseline, 46 never seen`,
    `10.10.2.0/24: 29 addresses targeted (${L(11.4, 1)}% of .1–.254); no addresses with permitted traffic in the baseline`,
    "fd00:10::/64: 1 address targeted; 1 of the 1 address with permitted traffic in the baseline, 0 never seen",
  ]);
  assert.equal(get("Retries").text, "1 repeat flow, 74 fully blocked connections");
  assert.equal(get("Timing").text, "0 regular, 1 irregular connection (≥ 5 intervals)");
  const ab = get("First contacts after the first fully blocked connection");
  assert.equal(ab.text, `first fully blocked connection at +200s; 1 service first contacted later, the first ${L(0.031)}s later`);
  assert.equal(ab.note, "A blocked attempt may be invisible to the tool except as a timeout. A later change in traffic does not demonstrate "
    + "that the operator observed the firewall's logged decision; correlation is not proof of response-driven adaptation.");

  // nulls show as a dash; the last clause goes without a first change
  const nul = sessionMeasures({ ...f, deny_ratio: null, mean_delta_s: null, record_rate_window_per_min: null, seq_dst_share: null, first_contact_ties: 0,
                                subnet_coverage: [], after_block: { first_block_s: 1.5, new_services_after: 0, first_change_s: null } }, 7);
  const nget = (label) => nul.find((r) => r.label === label);
  assert.equal(nget("Blocked share").text, "74 of 234 (32%)", "from the counts, not deny_ratio");
  assert.equal(nget("Mean gap between flows").text, "–");
  assert.equal(nget("Session-record rate").text, `${L(23.725)}/min of activity, –/min of window`);
  assert.equal(nget("Sequential destinations").text, "–");
  assert.deepEqual(nget("Subnet coverage").lines, ["–"]);
  assert.equal(nget("Timing").text, "0 regular, 1 irregular connection (≥ 7 intervals)");
  assert.equal(nget("First contacts after the first fully blocked connection").text, `first fully blocked connection at +${L(1.5)}s; 0 services first contacted later`);
  assert.deepEqual(sessionMeasures({ ...f, after_block: null }).at(-1), { label: "First contacts after the first fully blocked connection", text: "–" });

  // a baseline document's trimmed features skip the per-session tables; a 0.3.0 document shows what it has
  const trimmed = { ...f };
  for (const k of ["service_order", "edge_timing", "by_direction", "by_protocol", "subnet_coverage", "after_block"]) delete trimmed[k];
  assert.deepEqual(sessionMeasures(trimmed).map((r) => r.label).filter((l) => !rows.some((x) => x.label === l)), []);
  assert.equal(sessionMeasures(trimmed).length, rows.length - 4);
  const old = sessionMeasures({ flows: 12, distinct_peers: 3, distinct_services: 2, blocked_flows: 1, deny_ratio: 0.083, mean_delta_s: 8 });
  assert.deepEqual(old.map((r) => [r.label, r.text]), [["Flows in window", "12"], ["Blocked share", "1 of 12 (8%)"],
    ["Mean gap between flows", "8 s"], ["Destinations", "3"], ["Services", "2"]]);
  assert.deepEqual(sessionMeasures(undefined), []);
  assert.deepEqual(splitRows(undefined, DIRECTIONS), []);
  assert.equal(coverageLine({ subnet: "10.1.2.0/24", dsts: 1, of_254: 0.004, known: 2, known_targeted: 0, unknown_targeted: 1 }),
    `10.1.2.0/24: 1 address targeted (${L(0.4, 1)}% of .1–.254); 0 of the 2 addresses with permitted traffic in the baseline, 1 never seen`);
});

test("connections: Every and CV cells say why they are empty", () => {
  assert.deepEqual(timingCells({ every_s: 60, cv: 0.01 }, 5), { every: "60", cv: L(0.01, 2) });
  assert.deepEqual(timingCells({ every_s: null, cv: null }, 5), { every: "–", everyTitle: "fewer than 5 intervals", cv: "–", cvTitle: "fewer than 5 intervals" });
  assert.deepEqual(timingCells({ every_s: 0, cv: null }, 5), { every: "0", cv: "–", cvTitle: "mean interval 0 s: CV undefined" });
  // rows from older documents lack the keys: a dash without a reason
  assert.deepEqual(timingCells({ dst: "10.0.0.1" }, 5), { every: "–", everyTitle: undefined, cv: "–", cvTitle: undefined });
});

test("analyst validation: counts per level, pattern and execution class; rates as whole percentages", () => {
  const an = (sid, level, patterns, cls) => ({ session_id: sid, analysis: {
    attack_assessment: { level, score: 1, patterns: patterns.map((key) => ({ key })) }, execution: { class: cls } } });
  const anomalies = [
    an("a", "likely", ["horizontal_scanning", "exfiltration"], "likely_scripted"),
    an("b", "suspected", ["command_and_control", "command_and_control"], "likely_scripted"),
    an("c", "no_indication", [], "mixed_unknown"),
    an("d", "unknown", [], "consistent_with_interactive"),
    { session_id: "old", analysis: { verdict: "suspicious", risk_score: 5 } },
  ];
  const v = analystValidation(anomalies, { a: { label: "true_positive" }, b: { label: "false_positive" }, c: { label: "unknown" },
                                           old: { label: "true_positive" }, zzz: { label: "expected" }, d: { label: "bogus" } });
  const pick = (r) => [r.key, r.label, r.anomalies, r.true_positive, r.false_positive, r.expected, r.unknown, r.not_reviewed, ratePct(r.confirmed_rate), ratePct(r.still_unknown)];
  assert.deepEqual(v.level.map(pick), [
    ["likely", "Likely (firewall-only)", 1, 1, 0, 0, 0, 0, "100%", "0%"],
    ["suspected", "Suspected", 1, 0, 1, 0, 0, 0, "0%", "0%"],
    ["unknown", "Unknown: insufficient evidence", 1, 0, 0, 0, 0, 1, "–", "100%"],
    ["no_indication", "No indication", 1, 0, 0, 0, 1, 0, "–", "100%"],
  ]);
  assert.deepEqual(v.pattern.map(pick), [
    ["horizontal_scanning", "horizontal scanning", 1, 1, 0, 0, 0, 0, "100%", "0%"],
    ["command_and_control", "command-and-control", 1, 0, 1, 0, 0, 0, "0%", "0%"], // once per anomaly
    ["exfiltration", "exfiltration", 1, 1, 0, 0, 0, 0, "100%", "0%"],
    ["none", "none", 2, 0, 0, 0, 1, 1, "–", "100%"],
  ]);
  assert.deepEqual(v.execution.map(pick), [
    ["likely_scripted", "Likely scripted automation", 2, 1, 1, 0, 0, 0, "50%", "0%"],
    ["consistent_with_interactive", "Consistent with interactive activity", 1, 0, 0, 0, 0, 1, "–", "100%"],
    ["mixed_unknown", "Mixed / unknown", 1, 0, 0, 0, 1, 0, "–", "100%"],
  ]);
  assert.equal(ratePct(2 / 3), "67%");
  assert.deepEqual(analystValidation([], {}), { level: [], pattern: [], execution: [] });
  assert.deepEqual(analystValidation(undefined, undefined), { level: [], pattern: [], execution: [] });
});

test("dispositions (§6.7): the panel's options and texts", () => {
  assert.deepEqual(DISPOSITION_OPTIONS.map(([v, l]) => [v, l]), [["true_positive", "True positive"], ["false_positive", "False positive"],
    ["expected", "Expected"], ["unknown", "Unknown"], ["clear", "Clear"]]);
  assert.equal(DISPOSITION_OPTIONS[2][2].title, "Expected (authorised activity)");
  assert.equal(NOTE_PLACEHOLDER, "Why? (optional; kept in this browser and in bundles or run exports you make)");
  assert.equal(BUNDLE_SUB, "Bundles (.fpvdb) carry the baseline vectors, fingerprints, host profiles and thresholds, and your dispositions "
    + "with their notes - share one with a colleague, or move a baseline between browsers. Importing a bundle adds its dispositions to "
    + "yours: for a session in both, the newer one is kept.");
  assert.ok(view("views/vdb.jsx").includes("sub={BUNDLE_SUB}"), "the Maintenance card says what a bundle carries");
  assert.equal(ACCEPT_HELP, "Adds this session to the baseline as normal behaviour: its fingerprint becomes a neighbour for future sessions, "
    + "and its peers and services join this source IP's history, so the same novelty is not flagged again. It does not set a disposition. "
    + "This run's results do not change until you re-score it.");
  assert.equal(UNDO_ACCEPT_TOAST, "Removed from the baseline's vectors. The source IP's history keeps the peers and services the session "
    + "added: rebuild the baseline to remove them too.");
});

test("destinations (§6.5): the limits text follows the run's session settings and source IPs", () => {
  const cfg = makeConfig();
  const run = { format_version: 2, session_params: { idle_gap: 1800, window: 900, min_flows: 5, session_cap: 86400, sources: "internal", internal_nets: [] }, source: {} };
  const tail = " A destination's sources are the source IPs FortiPrint sessionised, not every client of the destination. Blocked share is "
    + "blocked flows ÷ all flows, not the framework's deny ratio.";
  assert.equal(destinationsLimits(run, cfg), "Built from the last run's analysed sessions only: the first 15 minutes of each session (later "
    + "flows are not counted), sessions with at least 5 flows, and internal source IPs only (Settings → Sources)." + tail);
  // the run's settings, not later ones
  assert.equal(destinationsLimits(run, { ...cfg, window: 600, min_flows: 9, sources: "all" }), destinationsLimits(run, cfg));
  assert.ok(destinationsLimits({ ...run, session_params: { ...run.session_params, sources: "all" } }, cfg).includes(", and all source IPs."));
  assert.ok(destinationsLimits({ ...run, source: { sourceIps: ["10.1.2.3"] } }, cfg).includes(", and only the source IPs listed for this run."));
  assert.ok(destinationsLimits({ ...run, session_params: { ...run.session_params, window: 0, min_flows: 1 } }, cfg)
    .startsWith("Built from the last run's analysed sessions only: whole sessions, sessions with at least 1 flow, and "));
  // an older run: the current settings, and the note
  const old = destinationsLimits({ source: {} }, cfg);
  assert.ok(old.startsWith("Built from the last run's analysed sessions only: the first 15 minutes of each session"));
  assert.ok(old.endsWith(`${tail} This run was cut by an older version (no session cap).`));
});

test("baseline percentiles (§6.8): the Data tab's rows and note, the Settings help", () => {
  assert.deepEqual(PERCENTILE_ROWS.map((r) => r.feature), [...PERCENTILE_FEATURES]);
  const cfg = makeConfig();
  const fp = Object.fromEntries(PERCENTILE_FEATURES.map((k, i) => [k, { p50: i, p90: i + 0.5, p99: 1000 + i, max: 2000, n: 25 }]));
  fp.deny_ratio = { p50: 0, p90: 0.1234, p99: 0.25, max: 1, n: 20 };
  fp.bytes_sent = { p50: 2048, p90: 4096, p99: 1048576, max: null, n: 30 };
  const tune = { feature_percentiles: fp, percentiles_sampled: false, percentiles_docs: 30 };
  const rows = percentileRows(tune, cfg);
  assert.deepEqual(rows.map((r) => [r.measure, r.setting, r.current]), [
    ["Peers in the busiest burst window", "Burst distinct peers", L(cfg.burst_distinct)],
    ["Max destinations on one service", "Sweep hosts", L(cfg.sweep_hosts)],
    ["Max services on one destination (any protocol)", "Scan ports", L(cfg.vscan_ports)],
    ["Max TCP ports on one destination", "– (port fan-out)", "–"],
    ["Max UDP ports on one destination", "– (port fan-out)", "–"],
    ["Hosts with 5+ services", "Broad discovery hosts", L(cfg.broad_hosts)],
    ["Permitted flows on one authentication service", "Authentication repeats", L(cfg.auth_repeat_flows)],
    ["Blocked share", "Blocked share", L(cfg.deny_ratio)],
    ["Bytes sent", "Upload bytes (per session here; the signal is per destination)", fmtBytes(cfg.upload_bytes)],
    ["Destination/service pairs", "execution class (fixed)", "100"],
    ["Session-record rate per minute of window", "execution class (fixed)", "30 / min"],
    ["Flows in window", "–", "–"],
    ["Flows after window", "–", "–"],
  ]);
  assert.equal(cfg.broad_services, 5);
  assert.equal(percentileRows(tune, { ...cfg, broad_services: 7 })[5].measure, "Hosts with 7+ services");
  const deny = rows[7];
  assert.deepEqual([deny.p50, deny.p90, deny.p99, deny.max, deny.sessions], [L(0), L(0.1234), L(0.25), L(1), "20"]);
  assert.ok(deny.title.startsWith(BLOCKED_HELP) && deny.title.endsWith(" Only sessions with at least 10 flows count here, as for the signal."));
  assert.deepEqual([rows[8].p50, rows[8].p99, rows[8].max], ["2.0 KB", "1.0 MB", "–"]);
  assert.deepEqual(rows[0].raw, { current: cfg.burst_distinct, p50: 0, p90: 0.5, p99: 1000, max: 2000, sessions: 25 });
  assert.deepEqual(percentileRows({ feature_percentiles: null }, cfg), []);
  assert.deepEqual(percentileRows(null, cfg), []);
  assert.equal(percentilesNote(tune), "Percentiles of the baseline sessions' own measures. A signal threshold below the p99 fires on more than "
    + "1 % of normal sessions. Changing a signal threshold changes the fingerprints: rebuild the baseline afterwards.");
  assert.equal(percentilesNote({ ...tune, percentiles_sampled: true }), "Percentiles of the baseline sessions' own measures, from an even sample "
    + "of 20,000 sessions. A signal threshold below the p99 fires on more than 1 % of normal sessions. Changing a signal threshold changes "
    + "the fingerprints: rebuild the baseline afterwards.");
  // Settings: the fields the table informs get the p99 in their help
  assert.equal(p99Help(tune, "burst_distinct"), ` Baseline p99: ${L(1000)}.`);
  assert.equal(p99Help(tune, "deny_ratio"), " Baseline p99: 0.25.");
  // in whole bytes, as the Upload bytes field takes them (fmtBytes counts 1,024 bytes a KB), then as the table shows them
  assert.equal(p99Help(tune, "upload_bytes"), ` Baseline p99 of bytes sent per session: ${L(1048576, 0)} (1.0 MB).`);
  assert.equal(p99Help({ feature_percentiles: { bytes_sent: { p50: 1, p90: 2, p99: 1304939.4, max: 2e6, n: 9 } } }, "upload_bytes"),
    ` Baseline p99 of bytes sent per session: ${L(1304939, 0)} (${fmtBytes(1304939.4)}).`);
  assert.deepEqual(["sweep_hosts", "vscan_ports", "broad_hosts", "auth_repeat_flows"].map((k) => p99Help(tune, k) !== ""), [true, true, true, true]);
  assert.equal(p99Help(tune, "idle_gap"), "");
  assert.equal(p99Help({ feature_percentiles: { ...fp, max_distinct_peers_per_burst: { p50: null, p90: null, p99: null, max: null, n: 3 } } }, "burst_distinct"), "");
  assert.equal(p99Help(null, "burst_distinct"), "");
});

test("session measures (§6.2): the blocked share is rounded from the counts as the triage's context line rounds it", () => {
  // the engine's context bullet: `Blocked share: ${b} of ${n} flows (${pyFixed((100 * b) / n, 0)}%).`
  const context = (b, n) => `${pyFixed((100 * b) / n, 0)}%`;
  for (const [b, n] of [[1, 8], [5, 8], [3, 8], [5, 11], [74, 234], [1, 200], [199, 200], [0, 5], [5, 5]]) {
    assert.equal(blockedPct(b, n), context(b, n), `${b} of ${n}`);
    // deny_ratio is rounded to 3 places in the features: the row must not round it a second time
    const row = sessionMeasures({ flows: n, blocked_flows: b, deny_ratio: Math.round((b / n) * 1000) / 1000 }).find((r) => r.label === "Blocked share");
    assert.equal(row.text, `${b} of ${n} (${context(b, n)})`);
  }
  assert.deepEqual([blockedPct(1, 8), blockedPct(5, 8), blockedPct(1, 200)], ["12%", "62%", "0%"]);
  assert.equal(blockedPct(0, 0), "–");
  assert.equal(blockedPct(null, 10), "–");
  assert.equal(sessionMeasures({ flows: 0, blocked_flows: 0, deny_ratio: null }).find((r) => r.label === "Blocked share").text, "0 of 0 (–)");
  // a document without the counts has no row
  assert.equal(sessionMeasures({ deny_ratio: 0.5 }).find((r) => r.label === "Blocked share"), undefined);
});

test("session panel (§6.2): crafted or damaged documents do not break it", () => {
  assert.deepEqual(objectsOf([null, 1, "x", [], { a: 1 }, undefined, { b: 2 }]), [{ a: 1 }, { b: 2 }]);
  assert.deepEqual(objectsOf("not a list"), []);
  assert.deepEqual(objectsOf({ 0: { a: 1 } }), []);
  assert.deepEqual(objectsOf(undefined), []);
  const f = { flows: 10, blocked_flows: 0, subnet_coverage: [null, "x", 3, { subnet: "10.1.2.0/24", dsts: 1, of_254: 0.004, known: 0, known_targeted: 0, unknown_targeted: 1 }] };
  assert.deepEqual(sessionMeasures(f).find((r) => r.label === "Subnet coverage").lines,
    [`10.1.2.0/24: 1 address targeted (${L(0.4, 1)}% of .1–.254); no addresses with permitted traffic in the baseline`]);
  assert.deepEqual(sessionMeasures({ ...f, subnet_coverage: [null] }).find((r) => r.label === "Subnet coverage").lines, ["–"]);
  for (const bad of [null, undefined, 3, "x"]) {
    assert.deepEqual(timingCells(bad, 5), { every: "–", everyTitle: undefined, cv: "–", cvTitle: undefined });
  }
  assert.equal(fmtBytes(null), "–");
  assert.equal(fmtBytes("12"), "–");
  // the panel maps only objects from the document's lists, and says so when there are no signals
  assert.equal(NO_SIGNALS, "None - the session matched this source IP's history.");
  const panel = view("components.jsx");
  for (const s of ["objectsOf(doc.signals)", "objectsOf(doc.edges)", "{NO_SIGNALS}", "objectsOf(aa.patterns)", "objectsOf(a.risk_factors)"]) {
    assert.ok(panel.includes(s), s);
  }
  for (const s of ["doc.signals?.", "doc.edges.", "(doc.edges ||", "aa.patterns ||"]) assert.ok(!panel.includes(s), s);
  // the header pill counts source IPs
  assert.ok(view("app.jsx").includes("</b> source IPs</span>") && !view("app.jsx").includes("</b> hosts</span>"));
});

test("sessions over time (§6.4): a run from an older version has no session cap in its mark text", () => {
  const cfg = makeConfig();
  const v2 = { format_version: 2, session_params: { idle_gap: 1800, window: 900, min_flows: 5, session_cap: 21600 } };
  assert.equal(runMarkPhrase(v2, cfg), markPhrase({ ...cfg, session_cap: 21600 }));
  assert.ok(runMarkPhrase(v2, cfg).includes("split every 6 hours"));
  // 0.3.0 runs were cut without a cap, whatever the current setting
  const legacy = { anomalies: [], results: [] };
  assert.equal(runMarkPhrase(legacy, cfg), markPhrase({ ...cfg, session_cap: 0 }));
  assert.ok(!runMarkPhrase(legacy, { ...cfg, session_cap: 86400 }).includes("session cap"));
  assert.ok(!runMarkPhrase({ ...legacy, format_version: 1, session_params: { session_cap: 86400 } }, cfg).includes("session cap"));
  assert.equal(runMarkPhrase(null, cfg), markPhrase(cfg));
  const overview = view("views/overview.jsx");
  assert.ok(overview.includes("runMarkPhrase(run, status.cfg)") && !/\bmarkPhrase\(/.test(overview.replace(/runMarkPhrase\(/g, "")));
});

test("settings help (§6.9): the session cap, rare peer and authentication repeat texts say what the code does", () => {
  assert.equal(SESSION_CAP_HELP, "Activity that began at least the window before a multiple of this period (UTC) gets a new session there "
    + "(24 hours: just after midnight), so always-on source IPs are fingerprinted too. Off = only silence starts a session. Shorter caps "
    + "give always-on source IPs more looks a day but cost more: 6 hours makes about 1.8× the sessions and 3–4× the detection time on "
    + "large estates.");
  assert.equal(RARE_PEER_HELP, "An external peer is rare when this source IP had no permitted traffic to it in the baseline and fewer than "
    + "this many other baseline source IPs had. 1: no other source IP. 0 turns the signal off.");
  assert.equal(AUTH_REPEAT_HELP, "Permitted flows to an authentication port (SSH, RDP, SMB, Kerberos, LDAP, WinRM ports) on a destination "
    + "this source IP had no permitted traffic to on that port before.");
  const settings = view("views/settings.jsx");
  for (const [key, name] of [["session_cap", "SESSION_CAP_HELP"], ["rare_peer_max_sources", "RARE_PEER_HELP"], ["auth_repeat_flows", "AUTH_REPEAT_HELP"]]) {
    assert.match(settings, new RegExp(`\\["${key}", "[^"]+", ${name},`), key);
  }
  // the label says "fewer than", as the help and the code (< rare_peer_max_sources), not "max" (at most)
  assert.ok(settings.includes('["rare_peer_max_sources", "Rare peer: fewer source IPs than", RARE_PEER_HELP,'));
  // rare_external_peer is judged without history (fingerprint.js), the other novelty signals once min_history is reached
  assert.ok(settings.includes('"Sessions a source IP needs before novelty signals other than rare external peers fire."'));
});

test("session panel: lists and the analysis keep only what they can show (an imported bundle's documents can hold anything)", () => {
  assert.deepEqual(textsOf(["OUTLIER", null, 3, "CLUSTER", { a: 1 }, ["x"]]), ["OUTLIER", "CLUSTER"]);
  for (const x of ["OUTLIER", "abc", 3, null, undefined, { 0: "a", length: 1 }]) assert.deepEqual(textsOf(x), [], String(x));
  const a = { attack_assessment: {} };
  assert.equal(analysisOf(a), a);
  for (const x of [null, undefined, "abc", 3, ["x"], true]) assert.equal(analysisOf(x), null, String(x));
  const comp = view("components.jsx");
  // the panel reads these through the helpers: a string where a list belongs renders nothing instead of throwing
  assert.ok(comp.includes("const ts = textsOf(types);"), "TypeBadges");
  assert.ok(comp.includes("const Bullets = ({ items }) => {\n  const xs = textsOf(items);"), "Bullets");
  for (const k of ["context", "attack_techniques", "recommended_actions"]) {
    const uses = comp.match(new RegExp(`\\ba\\.${k}\\b`, "g")).length;
    assert.equal(comp.split(`textsOf(a.${k})`).length - 1, uses, `every a.${k} goes through textsOf`);
  }
  assert.ok(comp.includes("const a = analysisOf(raw);"), "the analysis");
  assert.ok(!/\btexts\(/.test(comp) && !/items\.map|types\.map/.test(comp));
});

test("a store written by a newer version: every control whose write the engine refuses is disabled with its text", () => {
  const text = "This browser's data was written by a newer FortiPrint (format 3). Update the app, or replace it with a new baseline.";
  assert.equal(futureText({ future: { format: 3, text } }), text);
  for (const st of [{ future: null }, {}, null, { future: { format: 3 } }, { future: { text: 3 } }, { future: { text: "" } }]) {
    assert.equal(futureText(st), null, JSON.stringify(st));
  }
  const line = (src, marker) => {
    const ls = src.split("\n").filter((l) => l.includes(marker));
    assert.equal(ls.length, 1, marker);
    return ls[0];
  };
  const data = view("views/data.jsx");
  assert.ok(data.includes("const future = futureText(status);"));
  for (const marker of [">Append to baseline</button>", ">Auto-tune from baseline</button>"]) {
    const l = line(data, marker);
    assert.ok(l.includes(" || !!future}") && l.includes("title={future || undefined}"), marker);
  }
  assert.ok(line(data, "disabled={!dsL?.sessions").includes(" || !!future}"), "Analyse");
  assert.ok(data.includes("const noRescore = future || ("), "Re-score");
  const vdb = view("views/vdb.jsx");
  assert.ok(vdb.includes("const future = futureText(status);"));
  const tuning = line(vdb, ">Run tuning</button>");
  assert.ok(tuning.includes("disabled={status.baseline.sessions < 10 || !!future} title={future || undefined}"), "Run tuning");
  const comp = view("components.jsx");
  assert.ok(comp.includes("[v, l, future ? { disabled: true, title: future }"), "disposition buttons");
  assert.ok(comp.includes("disabled={!!future || !label || note === saved}") && comp.includes('title={future || (label ? undefined : "Choose a disposition first")}'), "Save note");
  assert.ok(line(comp, ">Accept as normal</button>").includes("disabled={!!future} title={future || ACCEPT_HELP}"), "Accept as normal");
  assert.ok(line(comp, ">Undo</button>").includes("disabled={!!future} title={future || undefined}"), "Undo");
  assert.equal(comp.split("future={future}").length - 1, 3, "the panel passes it to the disposition and both undo lines");
  for (const v of ["views/anomalies.jsx", "views/map.jsx"]) assert.ok(view(v).includes("future={futureText(status)}"), v);
});

test("Data and Overview views: the tune result and a newer store's text come from the status", () => {
  const data = view("views/data.jsx");
  assert.ok(data.includes("const tuned = status.tune;"), "the Data tab follows status.tune");
  assert.ok(!/useState\(status\.tune\)/.test(data) && !data.includes("setTuned"));
  assert.ok(data.includes("futureText(status)"));
  for (const v of ["views/overview.jsx", "views/anomalies.jsx"]) assert.ok(view(v).includes("status.future.text"), v);
});
