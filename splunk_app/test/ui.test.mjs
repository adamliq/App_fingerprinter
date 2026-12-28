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
  textsOf, analysisOf, futureText, labelAfterLevel, textOf, numberOf, panelDoc, neighbourView, triageView, legacyTriageView,
  CAP_OUTLIER_HELP, CAP_OUTLIER_OFF, runCapOn, runThresholdsText, thresholdsChanged, capBoundaryLine, capSuggestion, capTuneText,
  runCapThreshold, outlierTileNote, startupToast,
  SESSION_CAP_OPTIONS, optionsWith, SIGNAL_LABEL, sigLabel,
  dataBlocks, tuneBlock, maintenanceBlocks, blockedNote, MIN_TUNE_SESSIONS, NO_BASELINE_DATA, THRESHOLDS_NOT_TUNED, thresholdsNotice,
  STORAGE_HELP, storagePill, NARROWED, hostHint, LEGACY_APPEND, KEEP_THRESHOLDS, KEEP_THRESHOLDS_HELP, capName, capNotice, RESCORE_HELP,
  BASELINE_CHANGED, applyBlock,
  REASON, NO_LOOKUP_ES, reasonText, runAge, CATALOGUE, ROUTINE, patternMeta, ceilingText, NOT_FLAGGED_TITLE, ROUTINE_HELP, NOT_FLAGGED_SESSION,
  attackOf, levelCountsText, notFlaggedText, patternsFooter, COVERAGE, catalogueFooter, listedView, EVIDENCE_REASON, evidenceReasonText,
  threatsLimits, THREAT_SHOW, THREAT_SCOPES, SOURCES_INTERNAL_NOTE, contactOnlyText, filteredNote, learnedNote, baselineText, threatReasonText,
  changeText, halfText, changeRuleText, sharePct,
} from "../src/ui/triage.js";
import { SHOW as WORKER_SHOW, SCOPES as WORKER_SCOPES } from "../src/worker/threats.js";
import { PATTERNS } from "../src/engine/analyst.js";
import { GROUPS, FIELD_LABEL, checkSettingsForm, refusedText, engineRefusal, labelled, changedOnly, settingsFields, pickSource, FORM_LABEL,
  shownValue, savedElsewhereNote, UNSAVED_SETTINGS, CAMPAIGN_FIELDS, INTEL_FIELDS, settingsToSave } from "../src/ui/settingsform.js";
import { sameValue, draftOf, editDraft, followStored, savedElsewhere, takeStored, dataFields, DATA_SAME } from "../src/ui/drafts.js";
import { CAP_TUNE_MIN } from "../src/engine/detect.js";
import { PERCENTILE_FEATURES } from "../src/worker/formats.js";
import { fmtBytes, fmtNum, fmtScore, fmtDur } from "../src/ui/format.js";
import { makeConfig, validateConfig, parseIntelList, parseIntelIgnore } from "../src/engine/config.js";
import { intelCoverage, coverageWords, notListedText, listingText, listedAria, listedGreyText, greyNotesText, strengthText, fileContactsLine,
  builtinTableText, INTEL_LIST_HELP, INTEL_IGNORE_HELP, INTEL_LOOKUP_LATER, INTEL_MIN_WEIGHT_HELP, openRunIntelLines, learnedListedNote,
  INTEL_OFF_LINE, INTEL_CONTACTS_HELP, INTEL_GUARD_TEXT } from "../src/ui/triage.js";
import { pyFixed } from "../src/engine/pyfmt.js";
import { readFileSync } from "node:fs";
import { FINISHING, lateCancelText } from "../src/ui/busy.js";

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
  assert.equal(BUNDLE_SUB, "Bundles (.fpvdb) carry the baseline vectors, fingerprints, source IP profiles and thresholds, and your dispositions "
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
  // the panel reads the document and its analysis through the view helpers (tested below with such a document)
  for (const s of ["const d = panelDoc(doc);", "{NO_SIGNALS}", "triageView(a)", "legacyTriageView(a)", "neighbourView(hits)"]) {
    assert.ok(panel.includes(s), s);
  }
  // Query by example lists the same stored documents
  assert.ok(view("views/vdb.jsx").includes("rows={neighbourView(res.hits)}") && !view("views/vdb.jsx").includes("h.meta"), "vdb hits");
  for (const s of ["doc.signals", "doc.edges", "doc.text", "doc.entity", "doc.session_id", "aa.patterns", "a.risk_factors", "h.meta"]) {
    assert.ok(!panel.includes(s), s);
  }
  const helpers = view("triage.js");
  for (const s of ["objectsOf(d.signals)", "objectsOf(d.edges)", "objectsOf(aa.patterns)", "objectsOf(a.risk_factors)"]) assert.ok(helpers.includes(s), s);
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
    + "large estates (estimated, not measured).");
  assert.equal(RARE_PEER_HELP, "An external peer is rare when this source IP had no permitted traffic to it in the baseline and fewer than "
    + "this many other baseline source IPs had. 1: no other source IP. 0 turns the signal off.");
  assert.equal(AUTH_REPEAT_HELP, "Permitted flows to an authentication port (SSH, RDP, SMB, Kerberos, LDAP, WinRM ports) on a destination "
    + "this source IP had no permitted traffic to on that port before.");
  const settings = view("settingsform.js"); // the form's fields (views/settings.jsx renders them)
  for (const [key, name] of [["session_cap", "SESSION_CAP_HELP"], ["rare_peer_max_sources", "RARE_PEER_HELP"], ["auth_repeat_flows", "AUTH_REPEAT_HELP"]]) {
    assert.match(settings, new RegExp(`\\["${key}", "[^"]+", ${name},`), key);
  }
  // the label names a limit, not "max" (at most): the help under it says "fewer than", as the code (< rare_peer_max_sources).
  // It no longer ends in "than", which read wrongly before "must ..." in a refused save's text
  assert.ok(settings.includes('["rare_peer_max_sources", "Rare peer limit (source IPs)", RARE_PEER_HELP,'));
  // rare_external_peer is judged without history (fingerprint.js), the other novelty signals once min_history is reached
  assert.ok(settings.includes('"Sessions a source IP needs before novelty signals other than rare external peers fire."'));
});

test("settings (§2.3): the session cap is off or 4, 6, 8, 12 or 24 hours; another value in use is shown in seconds", () => {
  assert.deepEqual(SESSION_CAP_OPTIONS, [[0, "off"], [14400, "4 hours"], [21600, "6 hours"], [28800, "8 hours"], [43200, "12 hours"], [86400, "24 hours"]]);
  // each choice is a value the engine accepts
  for (const [v] of SESSION_CAP_OPTIONS) assert.deepEqual(validateConfig(makeConfig({ session_cap: v })), [], String(v));
  assert.equal(optionsWith(SESSION_CAP_OPTIONS, 86400), SESSION_CAP_OPTIONS);
  assert.equal(optionsWith(SESSION_CAP_OPTIONS, "21600"), SESSION_CAP_OPTIONS, "the select hands back text");
  // a cap set with the Python CLI and imported (fortiprint baseline --session-cap 7200)
  assert.deepEqual(optionsWith(SESSION_CAP_OPTIONS, 7200), [...SESSION_CAP_OPTIONS, [7200, "7200 s"]]);
  assert.ok(view("settingsform.js").includes('["session_cap", "Session cap", SESSION_CAP_HELP, "select", { numeric: true, options: SESSION_CAP_OPTIONS }],'));
  assert.ok(view("views/settings.jsx").includes("{optionsWith(o.options, cfg[k]).map(([v, l]) => <option key={v} value={v}>{l}</option>)}"));
});

test("signal names (§6.12): every signal the engine emits has a label; others read as their words", () => {
  assert.deepEqual(SIGNAL_LABEL, {
    new_host: "new source IP", novel_service: "novel service", novel_internal_peer: "novel internal peer", novel_internal_subnet: "novel subnet",
    rare_external_peer: "rare external peer", machine_speed_fanout: "machine-speed fan-out", periodic_beacon: "periodic beacon",
    horizontal_sweep: "horizontal sweep", vertical_scan: "vertical scan", lateral_admin_fanout: "permitted admin-port fan-out",
    high_deny_ratio: "high blocked share", large_upload: "large upload", persistent_retry: "repeated blocked attempts",
    blocked_admin_fanout: "blocked admin-port attempts", broad_discovery: "broad discovery", auth_service_repeat: "repeated auth-port connections",
  });
  // the kinds fingerprint.js emits (sig(pillar, kind, …)), so none shows as its raw key
  const kinds = [...readFileSync(new URL("../src/engine/fingerprint.js", import.meta.url), "utf8").matchAll(/\bsig\("[a-z]+", "([a-z_]+)"/g)].map((m) => m[1]);
  assert.deepEqual(Object.keys(SIGNAL_LABEL).sort(), [...new Set(kinds)].sort());
  assert.equal(sigLabel("persistent_retry"), "repeated blocked attempts");
  assert.equal(sigLabel("high_deny_ratio"), "high blocked share");
  // a kind from a newer version, a name of Object.prototype and a value that is no text (an imported run can hold anything)
  assert.deepEqual(["dns_tunnel_guess", "constructor", "__proto__", 7, null].map(sigLabel), ["dns tunnel guess", "constructor", "  proto  ", "–", "–"]);
  for (const v of ["views/overview.jsx", "views/anomalies.jsx", "views/graph.jsx"]) assert.ok(view(v).includes("sigLabel } from \"../triage.js\";"), v);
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
  const helpers = view("triage.js");
  for (const k of ["context", "attack_techniques", "recommended_actions"]) {
    const uses = helpers.match(new RegExp(`\\ba\\.${k}\\b`, "g")).length;
    assert.ok(uses > 0 && !comp.includes(`a.${k}`), k);
    assert.equal(helpers.split(`textsOf(a.${k})`).length - 1, uses, `every a.${k} goes through textsOf`);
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
  // Data & baseline: each action's reason (dataBlocks) is the text first, so its button is disabled with it as the title
  const st = { future: { format: 3, text }, baseline: { sessions: 500, format: "future" }, datasets: { baseline: { sessions: 9 }, live: { sessions: 9 } },
               run: { at: 1 } };
  const blocks = dataBlocks(st);
  for (const k of ["append", "tune", "analyse", "rescore"]) assert.equal(blocks[k], text, k);
  assert.deepEqual([blocks.build, blocks.export], [null, null], "a Replace build and an export stay open");
  assert.equal(tuneBlock(st, "Run tuning"), text);
  const data = view("views/data.jsx");
  assert.ok(data.includes("const future = futureText(status);") && data.includes("const blocks = dataBlocks(status);"));
  for (const [marker, k] of [[">Append to baseline</button>", "append"], [">Auto-tune from baseline</button>", "tune"], [">Build baseline</button>", "build"]]) {
    const l = line(data, marker);
    assert.ok(l.includes(`disabled={!!blocks.${k}} title={blocks.${k} || undefined}`), marker);
  }
  assert.match(data, /disabled=\{!!blocks\.export\} title=\{blocks\.export \|\| undefined\}[^<]*\n[^]*?>Export baseline \(\.fpvdb\)<\/button>/, "Export");
  assert.ok(data.includes("disabled={!!blocks.analyse} title={blocks.analyse || undefined}"), "Analyse");
  assert.ok(data.includes("const noRescore = blocks.rescore;") && data.includes("disabled={!!noRescore} title={noRescore || RESCORE_HELP}"), "Re-score");
  const vdb = view("views/vdb.jsx");
  assert.ok(vdb.includes('const blocked = tuneBlock(status, "Run tuning");'));
  const tuning = line(vdb, ">Run tuning</button>");
  assert.ok(tuning.includes("disabled={!!blocked} title={blocked || undefined}"), "Run tuning");
  const comp = view("components.jsx");
  assert.ok(comp.includes("[v, l, future ? { disabled: true, title: future }"), "disposition buttons");
  // every reason it can be disabled for has a title: no disposition yet, or a note that has not changed (the box's text as
  // shown; what it does is checked rendered, forms.test.mjs)
  assert.ok(comp.includes("disabled={!!future || !label || text === saved}")
    && comp.includes('title={future || (!label ? "Choose a disposition first" : text === saved ? "The note has not changed" : undefined)}'), "Save note");
  assert.ok(comp.includes('{ disabled: !label, title: label ? "Remove the disposition and its note" : "No disposition to clear" }'), "Clear");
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

test("anomalies table: the assessment cell shows the badge and the patterns, not the level twice", () => {
  // the analyst's labels (analyst.js): several patterns after the level text, one pattern after the level
  assert.equal(labelAfterLevel({ level: "likely", label: "likely (firewall-only): suspected horizontal scanning, possible lateral movement" }),
    "Suspected horizontal scanning, possible lateral movement");
  assert.equal(labelAfterLevel({ level: "suspected", label: "suspected: possible command-and-control and possible new management-service access" }),
    "Possible command-and-control and possible new management-service access");
  assert.equal(labelAfterLevel({ level: "suspected", label: "suspected horizontal scanning" }), "Horizontal scanning");
  assert.equal(labelAfterLevel({ level: "possible", label: "possible restricted-service targeting" }), "Restricted-service targeting");
  // the badge says it all
  assert.equal(labelAfterLevel({ level: "no_indication", label: "no indication of attack-type activity" }), "");
  assert.equal(labelAfterLevel({ level: "unknown", label: "unknown: insufficient evidence" }), "");
  // anything else is kept whole; odd data shows nothing
  assert.equal(labelAfterLevel({ level: "possible", label: "an analyst's own label" }), "An analyst's own label");
  assert.equal(labelAfterLevel({ level: "likely", label: 7 }), "");
  assert.equal(labelAfterLevel(null), "");
  assert.equal(labelAfterLevel({ level: "suspected", label: "suspected" }), "Suspected");
  // the view uses it, with the whole label on hover, and the cell is clamped to two lines
  const view = readFileSync(new URL("../src/ui/views/anomalies.jsx", import.meta.url), "utf8");
  assert.ok(view.includes("labelAfterLevel(aa)") && view.includes('class="fp-assess"') && view.includes("title={aa.label ? capitalise(aa.label)"));
  const css = readFileSync(new URL("../src/ui/style.css", import.meta.url), "utf8");
  assert.match(css, /\.fp-assess \{[^}]*min-width: 13em/);
  assert.match(css, /\.fp-assess-rest \{[^}]*-webkit-line-clamp: 2/);
});

test("cap-boundary threshold: Settings help, the run's thresholds, the session panel and the auto-tune suggestion", () => {
  assert.equal(CAP_OUTLIER_HELP, "For sessions that start less than the idle gap after a multiple of the session cap (UTC): 00:00–00:30 UTC "
    + "with the 24-hour cap and the default idle gap. Most are an always-on source IP's activity cut at the boundary, usually a server's, "
    + "and look less like other sessions than a real start does. Auto-tune suggests it from the baseline's own such sessions and Apply "
    + "sets it; empty: they use the OUTLIER threshold.");
  assert.equal(CAP_OUTLIER_OFF, " With the session cap off, it applies only to sessions cut with one: a re-score of a run made with the "
    + "cap, or files exported with it.");
  const settings = view("views/settings.jsx");
  assert.ok(view("settingsform.js").includes('["cap_outlier_threshold", "Cap-boundary OUTLIER threshold", CAP_OUTLIER_HELP, "optional", { min: -1, max: 1, step: 0.005, needsCap: true }]'));
  // empty saves null; with the session cap chosen above off it stays editable (a stored run or a file cut with the cap
  // still uses it) and its help says when it applies
  const formOf = (cap) => ({ cfg: { ...makeConfig(), cap_outlier_threshold: cap }, nets: makeConfig().internal_nets.join("\n"), sliceEvents: "4000000" });
  for (const empty of ["", "  ", null, undefined]) {
    const c = checkSettingsForm(formOf(empty), makeConfig());
    assert.deepEqual([c.problems, c.cfg.cap_outlier_threshold], [[], null], String(empty));
  }
  assert.equal(checkSettingsForm(formOf("0.85"), makeConfig()).cfg.cap_outlier_threshold, 0.85);
  assert.ok(settings.includes("const capOff = !!o.needsCap && Number(cfg.session_cap) === 0;") && settings.includes("(capOff ? CAP_OUTLIER_OFF : \"\")"));
  assert.ok(!/disabled=\{(off|capOff)\}/.test(settings), "never greyed out");
  // the Data tab's Thresholds row names it whenever it is set, whatever the current cap
  assert.ok(view("views/data.jsx").includes('{typeof status.cfg.cap_outlier_threshold === "number" && <> · Cap-boundary <b>{status.cfg.cap_outlier_threshold}</b></>}'));

  // the Anomalies tab: "Thresholds for this run", and whether re-scoring would change it
  const params = { idle_gap: 1800, window: 900, min_flows: 5, session_cap: 86400, sources: "internal", internal_nets: [] };
  const run = { format_version: 2, session_params: params, thresholds: { outlier: 0.9, cluster: 0.97, cap_outlier: 0.8561 } };
  const cfg = makeConfig({ outlier_threshold: 0.9, cap_outlier_threshold: 0.8561 });
  assert.equal(runCapOn(run), true);
  assert.equal(runThresholdsText(run), "OUTLIER < 0.9, cap-boundary sessions < 0.8561, CLUSTER ≥ 0.97");
  assert.equal(thresholdsChanged(run, cfg), false);
  assert.equal(thresholdsChanged(run, { ...cfg, cap_outlier_threshold: null }), true);
  assert.equal(thresholdsChanged(run, { ...cfg, cap_outlier_threshold: 0.85 }), true);
  assert.equal(thresholdsChanged(run, { ...cfg, outlier_threshold: 0.91 }), true);
  // none set, a run from before the key, a run cut without the cap or by an older version: the cap-boundary part is left out
  const unset = { ...run, thresholds: { outlier: 0.9, cluster: 0.97, cap_outlier: null } };
  assert.equal(runThresholdsText(unset), "OUTLIER < 0.9, CLUSTER ≥ 0.97");
  const before = { ...run, thresholds: { outlier: 0.9, cluster: 0.97 } };
  assert.equal(runThresholdsText(before), "OUTLIER < 0.9, CLUSTER ≥ 0.97");
  assert.equal(thresholdsChanged(before, { ...cfg, cap_outlier_threshold: null }), false);
  const noCap = { ...run, session_params: { ...params, session_cap: 0 } };
  assert.equal(runThresholdsText(noCap), "OUTLIER < 0.9, CLUSTER ≥ 0.97");
  assert.equal(thresholdsChanged(noCap, { ...cfg, cap_outlier_threshold: 0.5 }), false, "no cap-boundary sessions: re-scoring changes nothing");
  assert.equal(runCapOn({ ...run, format_version: 1 }), false);
  // files cut in different ways: the run's session_params are the settings of the time, and one of its cuts had the cap
  const mixed = { ...noCap, session_cuts: [{ ...params, session_cap: 0 }, params] };
  assert.equal(runCapOn(mixed), true);
  assert.equal(runThresholdsText(mixed), "OUTLIER < 0.9, cap-boundary sessions < 0.8561, CLUSTER ≥ 0.97");
  assert.equal(runCapOn({ ...noCap, session_cuts: [{ ...params, session_cap: 0 }, { ...params, session_cap: 0, min_flows: 3 }] }), false);
  // the Overview's OUTLIER tile and charts: the run's thresholds, the cap-boundary one only when the run used it
  assert.deepEqual([runCapThreshold(run), runCapThreshold(unset), runCapThreshold(noCap), runCapThreshold(mixed), runCapThreshold(null)],
    [0.8561, null, null, 0.8561, null]);
  assert.equal(outlierTileNote(run), "NN similarity < 0.9; cap-boundary < 0.8561");
  for (const r of [unset, before, noCap]) assert.equal(outlierTileNote(r), "NN similarity < 0.9");
  const overview = view("views/overview.jsx");
  assert.ok(overview.includes("note={outlierTileNote(run)}") && !overview.includes("note={`NN similarity < ${s.thresholds.outlier}`}"));
  // the timeline's lines and the key under it (0.4.1) both take the run's cap-boundary threshold
  assert.ok(overview.includes("const lineThresholds = { ...s.thresholds, cap_outlier: runCapThreshold(run) };")
    && overview.includes("timelineOption({ results: run.results, thresholds: lineThresholds })") && overview.includes("timelineThresholdKeys(lineThresholds)")
    && overview.includes("thresholds: { outlier: s.thresholds.outlier, cap_outlier: runCapThreshold(run) }"));
  const charts = view("charts.jsx");
  // 0.4.1: the timeline's line names come from timelineThresholdKeys (drawn in a key under the chart, not on the lines)
  assert.ok(charts.includes("name: `cap-boundary < ${thresholds.cap_outlier}`") && charts.includes("timelineThresholdKeys(thresholds)")
    && view("triage.js").includes("name: `cap-boundary threshold ${thresholds.cap_outlier}`"));
  const anomalies = view("views/anomalies.jsx");
  assert.ok(anomalies.includes("Thresholds for this run: {runThresholdsText(run)}") && anomalies.includes("thresholdsChanged(run, status.cfg) &&"));

  // the session panel's Result line for a cap-boundary session
  assert.equal(capBoundaryLine({ cap_boundary: true }, run.thresholds),
    "Starts just after a session-cap boundary: compared with the cap-boundary threshold (OUTLIER below 0.8561).");
  assert.equal(capBoundaryLine({ cap_boundary: true }, unset.thresholds),
    "Starts just after a session-cap boundary; no cap-boundary threshold was set, so the OUTLIER threshold applied (below 0.9).");
  assert.equal(capBoundaryLine({ cap_boundary: true }, before.thresholds), capBoundaryLine({ cap_boundary: true }, unset.thresholds));
  for (const [doc, thr] of [[{}, run.thresholds], [{ cap_boundary: "yes" }, run.thresholds], [{ cap_boundary: true }, null], [null, run.thresholds]]) {
    assert.equal(capBoundaryLine(doc, thr), "");
  }
  assert.ok(view("components.jsx").includes("const capLine = capBoundaryLine(doc, detail.thresholds);"));

  // auto-tune's cap-boundary suggestion (Data & baseline, Vector DB); Apply sets both thresholds
  const groups = { other: { sessions: 18000, sampled: 3000, loo_nn: {} }, cap_boundary: { sessions: 1900, sampled: 1900, loo_nn: {} } };
  const tune = { suggested_outlier_threshold: 0.8974, suggested_cap_outlier_threshold: 0.8561, groups };
  assert.deepEqual(capSuggestion(tune), { value: 0.8561, note: null, sessions: 1900, sampled: 1900 });
  assert.equal(capTuneText(tune, cfg), `Cap-boundary sessions (${L(1900)} in the baseline): suggested 0.8561 (current 0.8561).`);
  assert.equal(capTuneText(tune, makeConfig()), `Cap-boundary sessions (${L(1900)} in the baseline): suggested 0.8561 (current the OUTLIER threshold).`);
  const note = "Not enough cap-boundary sessions in the baseline for a threshold of their own (12 of the 50 needed): applying this result "
    + "clears the cap-boundary threshold, so they use the outlier threshold.";
  const few = { suggested_outlier_threshold: 0.93, suggested_cap_outlier_threshold: null, cap_outlier_note: note,
                groups: { ...groups, cap_boundary: { sessions: 12, sampled: 12, loo_nn: {} } } };
  assert.deepEqual(capSuggestion(few), { value: null, note, sessions: 12, sampled: 12 });
  assert.equal(capTuneText(few, cfg), note);
  // no session cap when tuned, or a result from before the split: nothing to show
  for (const t of [{ suggested_outlier_threshold: 0.93, suggested_cap_outlier_threshold: null }, { suggested_outlier_threshold: 0.93 }, null]) {
    assert.equal(capSuggestion(t), null);
    assert.equal(capTuneText(t, cfg), "");
  }
  for (const v of ["views/data.jsx", "views/vdb.jsx"]) {
    assert.ok(view(v).includes('engine.call("setConfig", { cfg: appliedThresholds('), v);
    assert.ok(!view(v).includes("cfg: { outlier_threshold:"), `${v} applies both thresholds`);
  }
  assert.ok(view("views/data.jsx").includes("const capTuned = capSuggestion(tuned);") && view("views/vdb.jsx").includes("{capTuneText(t, status.cfg)}"));
});

test("start-up warnings: those the engine sent before the page listened become one toast, a line each", () => {
  // three at once (Splunk Web check): the stack keeps two toasts, so one by one the first was never seen
  const worker = "Engine worker unavailable (blocked by the page's CSP); running on the page thread.";
  const list = "approved_sources: 1 invalid entry was dropped.";
  const events = [{ type: "log", level: "warn", message: worker }, { type: "log", level: "info", message: "Loaded" },
                  { type: "log", level: "warn", message: list }, { type: "progress", op: "x" }, { type: "log", level: "warn", message: LEGACY_BASELINE }];
  assert.deepEqual(startupToast(events), { message: [worker, list, LEGACY_BASELINE].join("\n"), level: "warn", lines: 3 });
  assert.equal(startupToast([...events, { type: "log", level: "error", message: "x" }]).level, "error");
  for (const none of [[], [{ type: "log", level: "info", message: "Loaded" }], null, undefined]) assert.equal(startupToast(none), null);
  // the page collects what the engine client replays during on() and toasts it once; its lines stay lines
  const app = view("app.jsx");
  assert.ok(app.includes("const start = startupToast(early);") && app.includes("if (early) early.push(ev);"));
  assert.match(readFileSync(new URL("../src/ui/style.css", import.meta.url), "utf8"), /\.fp-toast \{[^}]*white-space: pre-line/);
});

test("table cells: only those that ask for it keep to one line", () => {
  const css = readFileSync(new URL("../src/ui/style.css", import.meta.url), "utf8");
  assert.ok(css.includes(".fp-table td.nowrap { white-space: nowrap; }"));
  assert.ok(!/td\.num[^{]*\{[^}]*white-space: nowrap/.test(css), "no rule for every numeric cell");
  const comps = view("components.jsx");
  assert.ok(comps.includes('class={[c.num && "num", (c.num || c.nowrap) && "nowrap"].filter(Boolean).join(" ")}'), "DataTable's numbers");
  assert.ok(comps.includes('<td class="num nowrap">{fmtNum(r.flows)}</td>'), "the By direction / By protocol tables");
});

test("network graph node box: addresses, session ids, counts and sizes stay whole (Splunk Web check: '185.22/0.101.4/7')", () => {
  const css = readFileSync(new URL("../src/ui/style.css", import.meta.url), "utf8");
  const graph = view("views/graph.jsx");
  // no value is broken inside: no break-all anywhere in the views or the styles
  for (const [name, src] of [["style.css", css], ["graph.jsx", graph]]) assert.ok(!/break-all|wordBreak/.test(src), name);
  // the box is wide enough for a session id, a count and a size side by side, within the graph at any width
  assert.match(css, /\.fp-graph-info \{[^}]*width: min\(440px, calc\(100% - 20px\)\)/);
  assert.ok(!/\.fp-graph-info \{[^}]*width: 320px/.test(css));
  // the Connections table: the address or session id cell never wraps; counts, services and sizes wrap only between whole
  // values; a row still too wide scrolls sideways inside the box
  assert.match(css, /\.fp-graph-links \{[^}]*overflow-x: auto/);
  assert.ok(css.includes(".fp-nw { white-space: nowrap; }"));
  assert.ok(graph.includes('<div class="fp-graph-links">'));
  assert.ok(graph.includes('<td class="fp-mono nowrap">{o.kind === "session" ? o.session_id : o.label}</td>'), "address / session id");
  assert.ok(graph.includes('<span class="fp-nw">{fmtNum(e.data.flows)} flows</span>') && graph.includes('<span class="fp-nw">{fmtNum(e.data.blocked)} blocked</span>'), "counts");
  assert.ok(graph.includes('<span class="fp-nw">{sv}</span>') && graph.includes('<span class="fp-nw">{fmtBytes(e.data.bytes)}</span>'), "services and sizes");
});

test("settings refusals: the toast and the field's note name the field as the form labels it; the refused field is marked", () => {
  // every field the form shows has its label; the engine's keys are never shown
  const formKeys = GROUPS.flatMap(([, , fields]) => fields.map(([k]) => k));
  for (const k of [...formKeys, "sliceEvents", "internal_nets", "approved_sources", "asset_roles"]) assert.ok(FIELD_LABEL[k], k);
  assert.equal(FIELD_LABEL.cap_outlier_threshold, "Cap-boundary OUTLIER threshold");
  const base = makeConfig();
  const form = (cfg = {}, more = {}) => ({ cfg: { ...base, ...cfg }, nets: base.internal_nets.join("\n"), sliceEvents: "4000000", approved: "", roles: "", ...more });
  // the Splunk Web check's case
  const c = checkSettingsForm(form({ cap_outlier_threshold: "-2" }), base);
  assert.deepEqual(c.problems, [{ key: "cap_outlier_threshold", text: "Cap-boundary OUTLIER threshold must be empty or a number between -1 and 1 (got -2)",
    note: "Must be empty or a number between -1 and 1 (got -2)" }]);
  assert.equal(refusedText(c.problems), "Settings not saved: Cap-boundary OUTLIER threshold must be empty or a number between -1 and 1 (got -2)");
  // the engine's own text is unchanged (the CLI and its tests use it)
  assert.deepEqual(validateConfig(makeConfig({ cap_outlier_threshold: -2 })), ["cap_outlier_threshold must be empty or a number between -1 and 1 (got -2)"]);
  // every number field, out of range: its label, never its key
  for (const [, , fields] of GROUPS) {
    for (const [k, label, , type] of fields) {
      if (type === "checkbox") continue;
      const v = type === "select" && k === "sources" ? "neither" : "-1000";
      const ps = checkSettingsForm(form({ [k]: v }), base).problems;
      assert.equal(ps.length, 1, k);
      assert.equal(ps[0].key, k);
      assert.ok(ps[0].text.startsWith(`${label} must `) && !ps[0].text.includes(k), ps[0].text);
      assert.ok(ps[0].note.startsWith("Must "), ps[0].note);
    }
  }
  // a range without an upper end reads "of at least N", and a label is never followed by a word that cannot start a clause
  // (the Splunk Web check's "Rare peer: fewer source IPs than must be a whole number between 0 and ∞ (got -1)")
  const one = (cfg) => checkSettingsForm(form(cfg), base).problems.map((p) => [p.key, p.text, p.note]);
  assert.deepEqual(one({ rare_peer_max_sources: "-1" }), [["rare_peer_max_sources",
    "Rare peer limit (source IPs) must be a whole number of at least 0 (got -1)", "Must be a whole number of at least 0 (got -1)"]]);
  assert.deepEqual(one({ rare_peer_max_sources: "1.5" }).map((p) => p[1]), ["Rare peer limit (source IPs) must be a whole number of at least 0 (got 1.5)"]);
  assert.deepEqual(one({ upload_bytes: "-5" }).map((p) => p[1]), ["Upload bytes must be a number of at least 0 (got -5)"]);
  assert.deepEqual(one({ cluster_min_hosts: "1" }).map((p) => p[1]), ["CLUSTER min source IPs must be a whole number of at least 2 (got 1)"]);
  for (const [, , fields] of GROUPS) {
    for (const [k, label, , type] of fields) {
      if (type === "checkbox" || type === "select") continue;
      for (const p of checkSettingsForm(form({ [k]: "-1000" }), base).problems) assert.ok(!p.text.includes("∞") && !p.note.includes("∞"), p.text);
      assert.ok(!/\b(than|of|to|from|and|or)$/.test(label), `${k}: "${label}" cannot come before "must"`);
    }
  }
  // between fields: the session cap against the window marks both fields, says it once in the toast, and names the cap as
  // the select shows it (the Splunk Web check's case)
  const clash = checkSettingsForm(form({ window: "21600", session_cap: "14400" }), base).problems;
  const CLASH = "The window (21600 s) is longer than the session cap (4 hours): shorten the window, or choose a longer cap or off";
  assert.deepEqual(clash, [{ key: "window", text: CLASH, note: "Longer than the session cap (4 hours)" },
                           { key: "session_cap", text: CLASH, note: "Shorter than the window (21600 s)" }]);
  assert.equal(refusedText(clash), `Settings not saved: ${CLASH}`);
  assert.deepEqual(checkSettingsForm(form({ window: "14400", session_cap: "14400" }), base).problems, [], "a window as long as the cap");
  assert.deepEqual(checkSettingsForm(form({ window: "21600", session_cap: "0" }), base).problems, [], "no cap");
  // a cap the form does not offer (imported from the CLI) that does not divide 24 hours: only the cap
  assert.deepEqual(one({ session_cap: "1000", window: "600" }), [["session_cap",
    "Session cap must be off, or divide 24 hours evenly and be at least 15 minutes (got 1000 s)",
    "Must be off, or divide 24 hours evenly and be at least 15 minutes (got 1000 s)"]]);
  // a window refused on its own is not also reported against the cap
  assert.deepEqual(one({ window: "-5", session_cap: "14400" }).map((p) => p[0]), ["window"]);
  assert.deepEqual(capName(86400), "24 hours");
  assert.deepEqual(capName("7200"), "7200 s");
  // a number left empty is refused (it used to save as 0: Number("") is 0), and the stored value is not overwritten
  const empty = checkSettingsForm(form({ window: "", outlier_threshold: " " }), base);
  assert.deepEqual(empty.problems.map((p) => [p.key, p.text, p.note]),
    [["window", "Window (s) must be filled in", "Must be filled in"], ["outlier_threshold", "OUTLIER threshold must be filled in", "Must be filled in"]]);
  assert.deepEqual([empty.cfg.window, empty.cfg.outlier_threshold], [base.window, base.outlier_threshold]);
  // the Data source card's and the lists' fields, in the form's order; more than three problems are counted
  const many = checkSettingsForm(form({ min_flows: "0" }, { sliceEvents: "5000", nets: "10.0.0.0/8\nlan", approved: "nope", roles: "10.0.0.0/8" }), base);
  assert.deepEqual(many.problems.map((p) => p.key), ["sliceEvents", "internal_nets", "min_flows", "approved_sources", "asset_roles"]);
  assert.deepEqual(many.problems.map((p) => p.note), ["Must be at least 100,000 (got 5000)", "Not a CIDR range: lan",
    "Must be a whole number of at least 1 (got 0)", "Line 1: not a CIDR: nope", "Line 1: a role is required"]);
  assert.equal(refusedText(many.problems), "Settings not saved: Events per Splunk search job must be at least 100,000 (got 5000); "
    + "Internal networks: not a CIDR range: lan; Minimum flows must be a whole number of at least 1 (got 0); and 2 more");
  // internal networks: the engine's CIDR rule (net.js internalNet), so a save is never followed by loads that fail with "bad
  // CIDR"; the release review's three cases, a padded or netmask form, and a single address (the form wants a range)
  for (const n of ["192.168.1.256/24", "10.0.0.0/33", "10.0.0.0/999", "fd00::/129", "10.0.0.0/255.0.0.0", "10.1.2.3"]) {
    assert.deepEqual(checkSettingsForm(form({}, { nets: `10.0.0.0/8\n172.16.0.0/12, ${n}` }), base).problems.map((p) => [p.key, p.text]),
      [["internal_nets", `Internal networks: not a CIDR range: ${n}`]], n);
  }
  assert.deepEqual(checkSettingsForm(form({}, { nets: "10.0.0.0/8\n fd00::/8 ,\t192.168.1.0/24\n::/0" }), base).problems, []);
  assert.deepEqual(checkSettingsForm(form({}, { nets: "10.0.0.0/8\n fd00::/8 ,\t192.168.1.0/24\n::/0" }), base).cfg.internal_nets,
    ["10.0.0.0/8", "fd00::/8", "192.168.1.0/24", "::/0"]);
  // a valid form: nothing refused, and the values the engine stores
  const ok = checkSettingsForm(form({ outlier_threshold: "0.85", cap_outlier_threshold: "" }), base);
  assert.deepEqual([ok.problems, ok.cfg.outlier_threshold, ok.cfg.cap_outlier_threshold, ok.slice], [[], 0.85, null, 4000000]);
  assert.deepEqual(validateConfig(makeConfig({ ...base, ...ok.cfg })), []);
  // a refusal from the engine itself (rpc_setConfig) is labelled too, and names the fields to mark
  assert.deepEqual(engineRefusal("Invalid settings: cap_outlier_threshold must be empty or a number between -1 and 1 (got 1.5); session_cap must be 0 or a whole divisor of 86400 seconds, at least 900 and at least the window (got 600)"),
    { text: "Cap-boundary OUTLIER threshold must be empty or a number between -1 and 1 (got 1.5); Session cap must be 0 or a whole divisor of 86400 seconds, at least 900 and at least the window (got 600)",
      keys: ["cap_outlier_threshold", "session_cap"] });
  assert.deepEqual(engineRefusal("busy with tune"), { text: "busy with tune", keys: [] });
  assert.equal(labelled("cluster_max_nn", "cluster_max_nn must be a number between -1 and 1 (got 2)"), "cluster_max_nn must be a number between -1 and 1 (got 2)",
    "a key the form does not show keeps its name");
  // the page: the save checks first, the refused fields stay marked (aria-invalid and the note beside them) until corrected or reset
  const settings = view("views/settings.jsx");
  assert.ok(settings.includes("const s = settingsToSave(v, status);") && settings.includes("toast(refusedText(s.problems), \"error\");"));
  assert.ok(view("settingsform.js").includes("const checked = checkSettingsForm({ cfg, nets: values.internal_nets, sliceEvents: values.sliceEvents, approved: values.approved_sources,"));
  assert.ok(settings.includes("const r = engineRefusal(e.message || e);") && settings.includes("toast(`Settings not saved: ${r.text}`, \"error\");"));
  // an input's name is its label alone: the note and the help are outside the <label> and describe it (aria-describedby);
  // the note has no live role (the toast, role=alert, announces the refusal once), so each keystroke announces nothing
  assert.ok(settings.includes("const ids = [marks[k] && `fp-set-${k}-err`, help && `fp-set-${k}-help`].filter(Boolean);"));
  assert.ok(settings.includes('return { id: `fp-set-${k}`, ...(ids.length ? { "aria-describedby": ids.join(" ") } : {}), ...(marks[k] ? { "aria-invalid": "true" } : {}) };'));
  assert.ok(settings.includes('<span id={`fp-set-${k}-err`} class="fp-small fp-errtext">{marks[k].note}</span>'));
  assert.ok(!/role="alert"[^>]*>\{marks/.test(settings) && !settings.includes('fp-errtext" role="alert">{marks'));
  assert.equal(settings.split("{...field(k)}").length - 1, 4, "the checkbox, the select, the optional and the number inputs");
  assert.equal(settings.split("{markNote(k)}").length - 1, 1);
  assert.ok(settings.includes("<label for={`fp-set-${k}`}>{label}</label>") && settings.includes('<span id={`fp-set-${k}-help`} class="fp-small"'));
  for (const [k, help] of [["sliceEvents", false], ["internal_nets", false], ["approved_sources", true], ["asset_roles", true]]) {
    assert.ok(settings.includes(`{...field("${k}"${help ? "" : ", false"})}`) && settings.includes(`{markNote("${k}")}`), k);
    assert.ok(settings.includes(`<label for="fp-set-${k}">`), k);
    if (help) assert.ok(settings.includes(`<span id="fp-set-${k}-help"`), k);
  }
  // no note or help inside a field's label: every <label ...>...</label> of the page holds no markNote and no help span
  for (const m of settings.matchAll(/<label\b[^>]*>([^]*?)<\/label>/g)) {
    assert.ok(!m[1].includes("markNote(") && !m[1].includes("-help") && !m[1].includes("{helpText}"), m[0].slice(0, 120));
  }
  // corrected: a refused field whose value passes again is unmarked; reset (and a saved or reloaded form) clears them all.
  // (Fix round 040e: a refresh or another tab's save no longer refills the form, so it no longer clears the marks either:
  // the form's save and Reset to defaults fill it again, and clear them.)
  assert.ok(settings.includes("const keep = Object.keys(refused).filter((k) => marks[k]);"));
  // (fix round 040h: refused, with the edits kept, while another operation runs: refuseBusy says why)
  assert.ok(settings.includes('if (!refuseBusy() && confirm("Reset all settings to the defaults?")) { setRefused({});'));
  assert.ok(settings.includes("setRefused({});\n    // the form shows what was saved, at once (its fields are no longer edited)\n    setStatus(saved);\n    reset(settingsFields(saved.cfg, saved.settings));"));
  assert.match(readFileSync(new URL("../src/ui/style.css", import.meta.url), "utf8"), /\.fp-root \.fp-field \[aria-invalid="true"\] \{ border-color: var\(--critical\); \}/);
});

test("disabled buttons say why: Data & baseline (title and a visible note), Vector DB, the session panel", () => {
  const st = (o = {}) => ({ baseline: { sessions: 0 }, datasets: { baseline: null, live: null }, run: null, settings: {}, ...o });
  // a fresh start
  assert.deepEqual(dataBlocks(st()), {
    build: NO_BASELINE_DATA, append: NO_BASELINE_DATA, export: "Export needs a baseline: build or import one first.",
    tune: "Auto-tune needs a baseline of at least 10 sessions: build or import one first.",
    analyse: "Analyse needs a baseline: build or import one first.", rescore: null,
  });
  assert.equal(NO_BASELINE_DATA, "Build baseline and Append need baseline data: search Splunk or choose files above.");
  assert.equal(MIN_TUNE_SESSIONS, 10);
  // the Splunk Web check's case: a baseline of 5 sessions
  assert.equal(dataBlocks(st({ baseline: { sessions: 5 } })).tune, "Auto-tune needs at least 10 baseline sessions; this baseline has 5.");
  assert.equal(tuneBlock(st({ baseline: { sessions: 5 } }), "Run tuning"), "Run tuning needs at least 10 baseline sessions; this baseline has 5.");
  // a baseline, nothing loaded (as after every build): Build and Append need data, Analyse needs data to analyse
  const built = dataBlocks(st({ baseline: { sessions: 825 } }));
  assert.deepEqual(built, { build: NO_BASELINE_DATA, append: NO_BASELINE_DATA, export: null, tune: null,
    analyse: "Analyse needs data: search Splunk or choose files above.", rescore: null });
  // everything loaded: nothing is disabled
  assert.deepEqual(Object.values(dataBlocks(st({ baseline: { sessions: 825 }, datasets: { baseline: { sessions: 3 }, live: { sessions: 3 } }, run: { at: 1 } }))),
    [null, null, null, null, null, null]);
  // data to append to nothing; a baseline from an older version; a run from an older version
  assert.equal(dataBlocks(st({ datasets: { baseline: { sessions: 3 } } })).append, "Append needs a baseline to add to: use Build baseline.");
  const legacy = dataBlocks(st({ baseline: { sessions: 825, format: "legacy" }, datasets: { live: { sessions: 3 } }, run: { at: 1, legacy: true } }));
  assert.deepEqual([legacy.tune, legacy.analyse, legacy.rescore],
    ["Auto-tune needs a baseline built by this version: rebuild the baseline first.", LEGACY_BASELINE, LEGACY_RESCORE]);
  // Append to a baseline from an older version: refused by the engine (host.js "Cannot add to a baseline built by an older
  // version"), so disabled with its reason once baseline data is loaded; Build (Replace) stays open
  const legacyB = dataBlocks(st({ baseline: { sessions: 825, format: "legacy" }, datasets: { baseline: { sessions: 3 } } }));
  assert.deepEqual([legacyB.build, legacyB.append], [null, LEGACY_APPEND]);
  assert.equal(LEGACY_APPEND, "Append needs a baseline built by this version: use Build baseline to replace it.");
  assert.equal(legacy.append, NO_BASELINE_DATA, "no data loaded: that reason first");
  // the note beside a row says each reason once
  assert.equal(blockedNote(NO_BASELINE_DATA, NO_BASELINE_DATA, null, "", undefined, "Export needs a baseline: build or import one first."),
    `${NO_BASELINE_DATA} Export needs a baseline: build or import one first.`);
  assert.equal(blockedNote(null, null), "");
  assert.deepEqual(maintenanceBlocks(st(), null), { export: "Export needs a baseline: build or import one first.", clearRun: "There is no detection run to clear." });
  assert.deepEqual(maintenanceBlocks(st({ baseline: { sessions: 1 } }), { at: 1 }), { export: null, clearRun: null });
  // the views: the reasons are shown beside the rows, not only in titles
  const data = view("views/data.jsx"), vdb = view("views/vdb.jsx");
  assert.ok(data.includes("const baselineNote = blockedNote(blocks.build, blocks.append, blocks.export);")
    && data.includes('{baselineNote && <p class="fp-small fp-muted" style={{ margin: "6px 0 0" }}>{baselineNote}</p>}'));
  assert.ok(data.includes('{blocks.tune && <span class="fp-small fp-muted">{blocks.tune}</span>}'));
  assert.ok(data.includes('{detectNote && <span class="fp-muted fp-small">{detectNote}</span>}') && !data.includes("Build or import a baseline first."));
  assert.ok(vdb.includes('{blocked && <span class="fp-small fp-muted" style={{ alignSelf: "flex-end" }}>{blocked}</span>}'));
  assert.ok(vdb.includes("{blockedNote(maint.export, maint.clearRun) && "));
  // every control a view disables has a title in the same element
  for (const name of ["components.jsx", "views/data.jsx", "views/vdb.jsx", "views/overview.jsx", "views/anomalies.jsx", "views/graph.jsx", "views/map.jsx",
    "views/destinations.jsx", "views/settings.jsx"]) {
    const src = view(name);
    for (let i = src.indexOf("disabled={"); i >= 0; i = src.indexOf("disabled={", i + 1)) {
      const open = src.lastIndexOf("<", i), end = src.indexOf("onClick=", i);
      const tag = src.slice(open, end < 0 ? i + 300 : Math.min(end, i + 300));
      assert.ok(tag.includes("title="), `${name}: ${tag.slice(0, 120)}`);
    }
  }
});

test("storage pill: the browser's figure is the whole Splunk site's, every user of this browser", () => {
  assert.equal(STORAGE_HELP, "Browser storage used by this Splunk site, all users of this browser: everything the site stores in this "
    + "browser profile counts, including every Splunk user's FortiPrint data, not only yours.");
  assert.equal(storagePill(33030144), `${fmtBytes(33030144)} browser storage (all users)`);
  const app = view("app.jsx");
  assert.ok(app.includes('{status.storage && <span class="fp-pill" title={STORAGE_HELP}>{storagePill(status.storage.usage)}</span>}'));
  assert.ok(!app.includes("Browser storage used by this origin") && !app.includes(" used</span>"));
  assert.ok(view("views/vdb.jsx").includes('<div title={STORAGE_HELP}><Tile label="Browser storage (this site, all users)"'));
});

test("source IP filter hint: what Splunk's index scan reads, as measured (2.6% for one address, 84% of a day for 36, a /24 21 times its 4 addresses)", () => {
  // a range reads at least the events of every address in it (it fixes fewer numbers): it is never advice to read less
  assert.equal(NARROWED.raw, "Splunk then reads only the events that hold an entry's numbers anywhere (for a range, the numbers it fixes; "
    + "for IPv6, at most its first 96 bits). One or a few addresses usually read far fewer events than a full search. A range reads at "
    + "least the events of every address in it, and often many more. Each entry adds its own events, so a long list can read most "
    + "events in the time range.");
  assert.ok(!/use a range|most of the index|or a range, usually/.test(NARROWED.raw));
  const hint = { source: "raw", clusterMin: 3, oneSearch: true };
  const live = hostHint("live", "10.20.0.19", hint), base = hostHint("baseline", "10.20.3.0/24", hint);
  assert.ok(live.endsWith(` ${NARROWED.raw}`) && base.endsWith(` ${NARROWED.raw}`));
  // the other parts are kept: Sources replaced, the baseline warning, the CLUSTER exception
  assert.ok(live.startsWith("Replaces Settings → Sources for this search. Listed source IPs get the same sessions and scores as in a full "
    + "search, except that CLUSTER (alike sessions from 3 or more source IPs) sees only the listed source IPs."));
  assert.ok(base.startsWith("Replaces Settings → Sources for this search. Leave it empty for a baseline: FortiPrint judges an external peer"));
  assert.ok(hostHint("live", "", hint).startsWith("Empty: the sources picked in Settings → Sources (internal only by default)."));
  assert.ok(hostHint("live", "10.1.2.3", { ...hint, source: "tstats" }).endsWith(` ${NARROWED.tstats}`));
  // not narrowed: the note says why, and no longer calls a narrowed search "much faster"
  assert.match(hostHint("live", "10.1.2.3", { ...hint, oneSearch: false }), /keeps the listed source IPs afterwards: slower than a narrowed search of one or a few addresses, though faster than a full one\./);
  // the old wording is gone from the views, the hint, the SPL notes and the user guide (its table and release notes)
  const guide = readFileSync(new URL("../fortiprint/README.md", import.meta.url), "utf8");
  const OLD = /much slower than a narrowed|contain(s)? (these|the listed) addresses anywhere|the parts of the address it fixes|listed hosts|use a range when|a few addresses or a range|most of the index/;
  for (const name of ["views/data.jsx", "triage.js", "../splunk/spl.js"]) assert.ok(!OLD.test(view(name)) && !/much faster/.test(view(name)), name);
  assert.ok(!OLD.test(guide), "fortiprint/README.md");
  // the guide's table says what the hint says
  assert.ok(guide.includes("A range reads at least the events of every address in it, and often many more."));
  assert.ok(guide.includes("slower than a narrowed search of one or a few addresses, though faster than a full one."));
  assert.ok(view("views/data.jsx").includes("hostHint(purpose, value, hint)") && !view("views/data.jsx").includes("const NARROWED"));
});

test("thresholds notice: shown after a build until this baseline's tune result is applied, the thresholds are set by hand or kept", () => {
  assert.equal(THRESHOLDS_NOT_TUNED, "Thresholds not tuned for this baseline: run Auto-tune and Apply, or keep the current ones.");
  const st = (o = {}) => ({ baseline: { sessions: 825 }, settings: { thresholdsSet: false }, datasets: {}, ...o });
  assert.equal(thresholdsNotice(st()), THRESHOLDS_NOT_TUNED, "no settings known: nothing on the session cap");
  // with the session cap on: every multiple of the cap from 00:00 UTC, which threshold those sessions use now, and that
  // Apply gives them their own only with at least 50 of them (it clears one otherwise); one can be set by hand
  const cap = (session_cap, cap_outlier_threshold = null) => thresholdsNotice(st({ cfg: { ...makeConfig(), session_cap, cap_outlier_threshold } }));
  assert.equal(cap(0), THRESHOLDS_NOT_TUNED, "cap off");
  assert.equal(cap(86400), `${THRESHOLDS_NOT_TUNED} With the session cap on, sessions that start just after a cap boundary (every 24 hours `
    + "from 00:00 UTC) use the OUTLIER threshold. Apply gives them their own when the baseline holds at least 50 of them. You can also "
    + "set one in Settings → Detection.");
  assert.ok(cap(21600).includes("(every 6 hours from 00:00 UTC)"));
  assert.ok(cap(7200).includes("(every 7200 s from 00:00 UTC)"), "a cap set with the CLI");
  assert.equal(cap(14400, 0.85), `${THRESHOLDS_NOT_TUNED} With the session cap on, sessions that start just after a cap boundary (every `
    + "4 hours from 00:00 UTC) use the cap-boundary threshold 0.85. Apply replaces it, or clears it when the baseline holds fewer than 50 of them.");
  assert.equal(capNotice(undefined), "");
  for (const t of [cap(86400), cap(14400, 0.85)]) assert.ok(!/midnight|only after tuning/.test(t), t);
  // the button that keeps the thresholds in use, beside the notice
  assert.equal(KEEP_THRESHOLDS, "Keep current thresholds");
  assert.equal(KEEP_THRESHOLDS_HELP, "Use the thresholds shown here for this baseline without tuning. The notice goes away.");
  assert.equal(RESCORE_HELP, "Judge the last run again with the current thresholds. It adds no sessions to the baseline, even with "
    + "\"fold clean sessions into the baseline\" ticked: only Analyse does that.");
  assert.equal(thresholdsNotice(st({ settings: { thresholdsSet: true } })), null, "applied or set by hand");
  assert.equal(thresholdsNotice(st({ settings: {} })), null, "an engine that does not track it");
  assert.equal(thresholdsNotice(st({ baseline: { sessions: 0 } })), null, "no baseline");
  assert.equal(thresholdsNotice(st({ baseline: { sessions: 5 } })), null, "too small to tune: the Auto-tune note says why");
  assert.equal(thresholdsNotice(st({ baseline: { sessions: 825, format: "legacy" } })), null);
  assert.equal(thresholdsNotice(st({ future: { format: 3, text: "newer" } })), null);
  const data = view("views/data.jsx");
  assert.ok(data.includes("const notTuned = thresholdsNotice(status);")
    && data.includes('<p class="fp-note" role="status" style={{ margin: 0, flex: "1 1 320px" }}>{notTuned}</p>'));
  const keep = data.slice(data.indexOf("{notTuned && "), data.indexOf("{KEEP_THRESHOLDS}</button>"));
  assert.ok(keep.includes('title={KEEP_THRESHOLDS_HELP}') && keep.includes('await engine.call("setConfig", { settings: { thresholdsSet: true } });'));
});


test("session panel: a document of odd field types shows only its own strings and numbers, never NaN", () => {
  // what a crafted bundle could hold (Splunk Web check C3): Preact renders an object child as an element and keeps the
  // previous session's text in its place, so every value the panel shows comes through these helpers as text or a number
  const odd = {
    session_id: "10.10.2.6@20261202T085459Z", entity: "10.10.2.6", start: 1796201699, end: "x",
    types: [1, "OUTLIER", null, { x: 1 }], text: { not: "a string" }, analysis: "a string", nn_score: "0.5", own_history_score: {},
    signals: [null, 5, "str", { kind: 7, text: { a: 1 }, severity: "high", pillar: [], details: "not a list" },
      { kind: "horizontal_sweep", text: "ok", details: [1, null, "x"] }],
    edges: [null, 5, "x", { dst: 3, service: {}, internal: "yes", flows: "many", allowed: [], blocked: null, sent: "1", rcvd: {}, offset_s: "a",
      every_s: "b", cv: [], n_iv: {} }, { note: 12 }],
    features: { flows: "many", blocked_flows: {}, deny_ratio: "x", by_direction: "x", by_protocol: [1, 2], top_dst_flow_share: "q",
      top_dst_byte_share: 0.5, mean_delta_s: "1", distinct_peers: [3], internal_peers: "2", external_peers: null, seq_dst_share: {},
      subnet_coverage: [null, "a", { subnet: 5, dsts: "x", of_254: "y", known: {} }, [1]], after_block: 7, retry_flows: "r",
      fully_blocked_edges: [2], regular_edges: {}, irregular_edges: "i" },
  };
  const analysis = {
    backend: {}, summary: 5, impact: [], ai_involvement: 3, context: "c", attack_techniques: [null, "T1046"], recommended_actions: {},
    attack_assessment: { level: {}, label: 5, score: "9", patterns: [{ key: 1, name: {}, evidence: "x", validate: [] }, null] },
    execution: "x", evidence_quality: { rating: "constructor", reasons: [1, "r"], not_checked: {} },
  };
  const legacy = { verdict: {}, risk_score: "7", summary: [], risk_factors: [{ score_modifier: {}, explanation: 4 }, "x"], attack_techniques: "x" };
  const hits = [{ meta: { session_id: {} }, score: "1", text: {} }, { meta: { session_id: "10.10.2.6@20261207T134424Z", start: "x" }, score: 0.9, text: { a: 1 } },
    null, { meta: null }, { meta: { session_id: "10.10.2.6@20261209T080946Z", start: 1796802586 }, score: 0.944, text: "Key Signals: None." }];
  // every value is a string, a finite number, a boolean, null or undefined, in lists and plain objects only
  const leaves = (v, at = "") => {
    if (v === null || v === undefined || typeof v === "boolean" || typeof v === "string" || (typeof v === "number" && Number.isFinite(v))) {
      assert.ok(typeof v !== "string" || !/NaN|\[object /.test(v), `${at}: ${v}`);
      return;
    }
    assert.ok(Array.isArray(v) || Object.getPrototypeOf(v) === Object.prototype, `${at} is ${typeof v}`);
    for (const [k, x] of Object.entries(v)) leaves(x, `${at}.${k}`);
  };
  const d = panelDoc(odd), t = triageView(analysis), lt = legacyTriageView(legacy), nb = neighbourView(hits);
  const measures = sessionMeasures(odd.features).map(({ label, text, lines, table, note }) => ({ label, text, lines, table, note }));
  for (const [name, v] of Object.entries({ d, t, lt, nb, measures })) leaves(v, name);
  // the document's own values where they are usable, nothing (shown as "–") where not
  assert.deepEqual([d.sid, d.entity, d.start, d.end, d.text], ["10.10.2.6@20261202T085459Z", "10.10.2.6", 1796201699, null, ""]);
  assert.deepEqual(d.signals, [
    { pillar: "signal", severity: "high", text: "7", details: [], more: false },
    { pillar: "signal", severity: "?", text: "ok", details: ["1", "x"], more: true },
  ]);
  assert.deepEqual(d.edges, [{ dst: "3", service: "", internal: false, flows: undefined, allowed: undefined, blocked: null, sent: undefined,
    rcvd: undefined, offset_s: undefined, last_s: undefined, every_s: undefined, cv: undefined, n_iv: undefined }]);
  assert.equal(d.edgeNote, "12");
  assert.deepEqual(timingCells(d.edges[0], 5), { every: "–", everyTitle: undefined, cv: "–", cvTitle: undefined });
  assert.deepEqual(nb, [{ sid: "10.10.2.6@20261207T134424Z", score: 0.9, start: null, text: "" },
    { sid: "10.10.2.6@20261209T080946Z", score: 0.944, start: 1796802586, text: "Key Signals: None." }]);
  assert.deepEqual([t.backend, t.level, t.label, t.score, t.none, t.notable], ["LLM", "", "", null, false, ""]);
  assert.deepEqual(t.patterns, [{ key: "1", name: "", evidence: [], validate: "" }]);
  // a rating that is no QUALITY key (here an Object.prototype name) shows as the document's text, not as a property of the map
  assert.deepEqual([t.execution, t.quality, t.impact, t.ai], [{ label: "", reasons: [], note: "" }, { text: "constructor", reasons: ["r"], notChecked: "" }, "", "3"]);
  assert.deepEqual([t.context, t.techniques, t.actions], [[], ["T1046"], []]);
  assert.deepEqual(lt, { verdict: "", risk: null, summary: "", factors: [{ modifier: "", text: "4" }], techniques: [], actions: [] });
  const m = Object.fromEntries(measures.map((r) => [r.label, r.text ?? r.lines ?? r.table]));
  assert.deepEqual(m, {
    "Flows in window": "–", "Blocked share": "– of – (–)", "Mean gap between flows": "–", "Destinations": "– (– internal / – external)",
    "Top destination share": `– of flows, ${L(50, 1)}% of bytes`, "By direction": [], "By protocol": [], "Sequential destinations": "–",
    "Subnet coverage": ["5: – addresses targeted; no addresses with permitted traffic in the baseline"],
    "Retries": "– repeat flows, – fully blocked connections", "Timing": "– regular, – irregular connections (≥ 5 intervals)",
    "First contacts after the first fully blocked connection": "–",
  });
  // the number formats show a dash for anything but a number
  for (const x of ["0.5", {}, [], "many", NaN, null, undefined]) {
    assert.deepEqual([fmtNum(x), fmtScore(x), fmtDur(x), fmtBytes(x)], ["–", "–", "–", "–"], String(x));
  }
  assert.deepEqual([fmtScore(0.5), fmtNum(1234), fmtDur(30), textOf(0), textOf(""), numberOf(0), numberOf(Infinity)], ["0.500", L(1234), "30s", "0", "", 0, null]);
  // a well-formed document comes through as it is
  const ok = panelDoc({ session_id: "a@b", entity: "a", start: 10, end: 20, text: "Key Signals: x.",
    signals: [{ kind: "horizontal_sweep", pillar: "structure", severity: 3, text: "Horizontal sweep: 88 hosts on 445/tcp", details: ["445/tcp"] }],
    edges: [{ dst: "10.0.0.1", service: "445/tcp", internal: true, flows: 1, allowed: 0, blocked: 1, sent: 60, rcvd: 0, offset_s: 200, last_s: 200,
      every_s: null, cv: null, n_iv: 0 }, { note: "136 more edges omitted" }] });
  assert.deepEqual([ok.text, ok.signals, ok.edges[0].service, ok.edges[0].every_s, ok.edgeNote], ["Key Signals: x.",
    [{ pillar: "structure", severity: "3", text: "Horizontal sweep: 88 hosts on 445/tcp", details: ["445/tcp"], more: false }], "445/tcp", null, "136 more edges omitted"]);
});

// ---- fix round 040d ----

test("thresholds notice: the cap sentence follows the session cap the baseline was cut with, and the engine's 50-session minimum", () => {
  const st = (cfg, session_params) => ({ baseline: { sessions: 825, ...(session_params ? { session_params } : {}) }, settings: { thresholdsSet: false },
    datasets: {}, cfg: { ...makeConfig(), ...cfg } });
  const cut = (cap) => ({ idle_gap: 1800, window: 900, min_flows: 3, session_cap: cap, sources: "internal", internal_nets: [] });
  // the cap turned off after a 24-hour build: the baseline's sessions were cut with it, so the sentence stays
  assert.ok(thresholdsNotice(st({ session_cap: 0 }, cut(86400))).includes("(every 24 hours from 00:00 UTC) use the OUTLIER threshold."));
  // a 6-hour build with the 24-hour cap chosen since
  assert.ok(thresholdsNotice(st({ session_cap: 86400 }, cut(21600))).includes("(every 6 hours from 00:00 UTC)"));
  // a baseline cut without the cap: none, whatever the current setting
  assert.equal(thresholdsNotice(st({ session_cap: 86400 }, cut(0))), THRESHOLDS_NOT_TUNED);
  // a baseline that recorded no session settings: the current ones
  assert.ok(thresholdsNotice(st({ session_cap: 14400, cap_outlier_threshold: 0.85 })).includes("(every 4 hours from 00:00 UTC) use the cap-boundary threshold 0.85."));
  assert.equal(capNotice(makeConfig(), { session_params: { idle_gap: 1800 } }), capNotice(makeConfig()), "no cap recorded: the current one");
  // the minimum is the engine's (detect.js), not a copy of it
  assert.equal(CAP_TUNE_MIN, 50);
  assert.ok(capNotice({ session_cap: 86400 }).includes(`holds at least ${CAP_TUNE_MIN} of them`));
  assert.ok(capNotice({ session_cap: 86400, cap_outlier_threshold: 0.8 }).includes(`holds fewer than ${CAP_TUNE_MIN} of them`));
  for (const name of ["triage.js", "views/data.jsx", "views/vdb.jsx"]) {
    assert.ok(!/(at least|fewer than) 50\b/.test(view(name)), name);
    assert.ok(view(name).includes("${CAP_TUNE_MIN}"), name);
  }
});

test("Keep current thresholds shows the error when the save fails, as the other handlers do", () => {
  const data = view("views/data.jsx");
  const keep = data.slice(data.indexOf("{notTuned && "), data.indexOf("{KEEP_THRESHOLDS}</button>"));
  // (and refreshes the page, which then shows why the buttons are disabled when another tab changed the baseline)
  assert.match(keep, /try \{\s*await engine\.call\("setConfig", \{ settings: \{ thresholdsSet: true \} \}\);\s*\} catch \(e\) \{ toast\(e\.message, "error"\); await refresh\(\); return; \}\s*await refresh\(\); toast\("Current thresholds kept for this baseline"\);/);
});

test("Settings save sends only the values changed on the page (another tab's save keeps the rest)", () => {
  const base = makeConfig();
  assert.deepEqual(changedOnly({ ...base }, base), {});
  assert.deepEqual(changedOnly({ ...base, cluster_threshold: 0.95, internal_nets: ["10.0.0.0/8"] }, base),
    { cluster_threshold: 0.95, internal_nets: ["10.0.0.0/8"] });
  // the same lists and objects, whatever the order of their keys
  assert.deepEqual(changedOnly({ approved_sources: [{ cidr: "10.1.2.3/32", purpose: "scanner", owner: "SecOps", expiry: null }] },
    { approved_sources: [{ purpose: "scanner", cidr: "10.1.2.3/32", expiry: null, owner: "SecOps" }] }), {});
  assert.deepEqual(changedOnly({ approved_sources: [] }, { approved_sources: [{ cidr: "10.1.2.3/32" }] }), { approved_sources: [] });
  assert.deepEqual(changedOnly({ cap_outlier_threshold: null, sliceEvents: 4000000 }, { cap_outlier_threshold: 0.85, sliceEvents: 4000000 }), { cap_outlier_threshold: null });
  // the whole form is checked (checkSettingsForm), and the changed part sent (settingsform.js settingsToSave; what it sends
  // with each data source, and the Settings tab's mark counting the same, is checked rendered in forms.test.mjs)
  const ui = view("views/settings.jsx"), form = view("settingsform.js");
  assert.ok(ui.includes('saved = await engine.call("setConfig", { cfg: s.cfg, settings: s.settings });'));
  assert.ok(form.includes("cfg: changedOnly(checked.cfg, st.cfg),") && form.includes("}, st.settings),"));
});

test("user guide: \"far fewer\" only for one or a few addresses; the thresholds notice is described with its conditions", () => {
  const guide = readFileSync(new URL("../fortiprint/README.md", import.meta.url), "utf8").replace(/\s+/g, " ");
  // every sentence that says a filtered search reads far fewer events says for what (a range or a long list can read most)
  const sentences = guide.split(/(?<=[.!?])\s+(?=[A-Z*|])/).filter((x) => /far fewer/i.test(x));
  assert.ok(sentences.length >= 3, `${sentences.length}`);
  for (const x of sentences) assert.match(x, /one or a few addresses/i, x);
  assert.ok(guide.includes("then read fewer events: far fewer for one or a few addresses, but a range reads at least the events of every "
    + "address in it, and a long list can read most events in the time range"));
  // the notice: after a Replace build, or an import without tuned thresholds; not for a baseline too small to tune
  assert.ok(guide.includes("After *Build baseline* replaces the baseline, or an import brings one whose thresholds were not tuned for it, "
    + "the *Thresholds* card says that the thresholds are not tuned for it."));
  assert.ok(guide.includes(`The note is not shown for a baseline of fewer than ${MIN_TUNE_SESSIONS} sessions, which auto-tune cannot use`));
  assert.ok(!guide.includes("After a baseline is built with *Build baseline* or imported"));
});

// ---- fix round 040d, second review ----

test("a page whose baseline another tab changed: Auto-tune, Run tuning, Apply and Apply suggestion say why they are disabled; no Keep", () => {
  assert.equal(BASELINE_CHANGED, "The baseline was changed in another browser tab: reload this page before tuning or setting thresholds.");
  const st = (o = {}) => ({ baseline: { sessions: 825 }, settings: { thresholdsSet: false }, datasets: {}, ...o });
  assert.deepEqual([applyBlock(st()), tuneBlock(st()), thresholdsNotice(st())], [null, null, THRESHOLDS_NOT_TUNED]);
  const changed = st({ baselineChanged: true });
  assert.deepEqual([applyBlock(changed), tuneBlock(changed), tuneBlock(changed, "Run tuning"), dataBlocks(changed).tune],
    [BASELINE_CHANGED, BASELINE_CHANGED, BASELINE_CHANGED, BASELINE_CHANGED]);
  assert.equal(thresholdsNotice(changed), null, "the notice and its Keep button: Keep would be refused");
  assert.equal(applyBlock(st({ baselineChanged: false })), null);
  // the views: Apply (Data) and Apply suggestion (Vector DB) are disabled with it as their title and show a refusal
  const data = view("views/data.jsx"), vdb = view("views/vdb.jsx");
  assert.ok(data.includes("const noApply = applyBlock(status);"));
  // (fix round 040h: each first refused while another operation runs, refuseBusy saying why)
  assert.ok(data.includes('<button class="fp-btn sm" type="button" disabled={!!noApply} title={noApply || undefined} onClick={async () => {\n'
    + "              if (refuseBusy()) return;\n              try {\n                await engine.call(\"setConfig\", { cfg: appliedThresholds(tuned) });\n"
    + '              } catch (e) { toast(e.message, "error"); await refresh(); return; }'));
  assert.ok(data.includes('} catch (e) { toast(e.message, "error"); await refresh(); return; }\n            await refresh(); toast("Current thresholds kept for this baseline");'),
    "a refused Keep refreshes the page, which then disables the buttons");
  assert.ok(vdb.includes("const noApply = applyBlock(status);"));
  assert.ok(vdb.includes('disabled={!!noApply} title={noApply || undefined} onClick={async () => {\n          if (refuseBusy()) return;\n          try {\n'
    + '            await engine.call("setConfig", { cfg: appliedThresholds(t) });\n          } catch (e) { toast(e.message, "error"); await refresh(); return; }'));
});

test("the page takes the engine's status patches: another tab's settings it now uses, and a baseline another tab changed", () => {
  const app = view("app.jsx");
  assert.ok(app.includes('if (ev.type === "status" && ev.patch && typeof ev.patch === "object") setStatus((s) => (s ? { ...s, ...ev.patch } : s));'));
  // in the engine's event listener, before the log events
  const on = app.slice(app.indexOf("const off = engine.on((ev) => {"), app.indexOf('if (ev.type === "log") {'));
  assert.ok(on.includes('ev.type === "status"'));
  const host = readFileSync(new URL("../src/worker/host.js", import.meta.url), "utf8");
  assert.ok(host.includes('this.emit({ type: "status", patch: { cfg: this.cfg, settings: this.settings } });'));
  assert.ok(host.includes('this.emit({ type: "status", patch: { stale: true, baselineChanged: changed } });'));
});

test("docs: search memory figures say whether they are samples (a lower bound) or exact peaks; the 0.3.0 note and the thresholds notice say what they cover", () => {
  const read = (p) => readFileSync(new URL(p, import.meta.url), "utf8");
  const guide = read("../fortiprint/README.md").replace(/\s+/g, " ");
  const dev = read("../README.md").replace(/\s+/g, " ");
  const stress = read("../stress/README.md");
  // the shipped guide: no sampled figure given as the peak; the exact peaks of the 0.4.0 search
  assert.ok(!guide.includes("flat at about 1–1.2 GB"));
  assert.ok(guide.includes("The search's memory was measured exactly with 0.4.0 (the search process's own peak, not a sample): it peaked "
    + "at 1,311–1,466 MiB on test days of 5.4–5.5 million events, and at 974–983 MiB on half a million events."));
  assert.ok(dev.includes("Search-head memory, sampled about every 10 seconds (a lower bound), was 1.0–1.35 GB for jobs up to 16M events "
    + "and 1.6 GB at 32.7M with 0.3.0. Measured exactly with 0.4.0 (the search process's own peak), it peaked at 1,311–1,466 MiB on "
    + "5.4–5.5M-event days"));
  // the developer README says how spl_bench's figure is taken and how to get an exact peak
  assert.ok(dev.includes("`stress/spl_bench.mjs` reports the largest `_introspection` sample of the job (about one every 10 s): a sampled "
    + "lower bound, null when no sample was indexed yet, and always null for a user who cannot read `_introspection`. For an exact peak, "
    + "read `VmHWM` from `/proc/<pid>/status`"));
  assert.ok(!stress.includes("Peak search memory"));
  assert.equal(stress.split("| Search memory, sampled (lower bound) |").length - 1, 2, "both tables' columns");
  // each sentence or table cell that gives a sampled figure says so
  const parts = stress.replace(/\s+/g, " ").split(/\||(?<=\.) (?=[A-Z*])/).filter((x) => /1\.0–1\.35 GB|1\.6 GB (at|for a) 32\.7M|1\.8 GB of|0\.86 GB|7\.6 GB/.test(x));
  assert.ok(parts.length >= 5, `${parts.length}`);
  for (const x of parts) assert.match(x, /sampled|lower bound/, x);
  assert.ok(stress.replace(/\s+/g, " ").includes("Measured exactly (the process's high-water mark), the 0.4.0 search peaked at 1,311–1,315 MiB on a "
    + "5.46M-event day where the samples read 871–875 MB"));
  // exact peaks (VmHWM, kB / 1024) are MiB in every doc; Splunk's samples stay MB
  const docs = ["../../README.md", "../../DESIGN.md", "../README.md", "../fortiprint/README.md", "../stress/README.md"]
    .map((p) => read(p).replace(/\s+/g, " "));
  for (const d of docs) {
    assert.ok(!/\b(1,311–1,466|1,311–1,315|1,464–1,466|974–983|1,427–1,429|1,397|1,445|1,263) MB\b/.test(d));
    assert.ok(!d.includes("about the same, about 100 MB"));
  }
  assert.ok(guide.includes("sampled (lower bound) 937–1,078 MB for jobs whose exact peak was 1,464–1,466 MiB."));
  // the 0.3.0 note: a long list reading most events is said of raw events, not of the summaries
  const note = guide.slice(guide.indexOf("* **0.3.0:**"), guide.indexOf("The hint under the field says how each source narrows."));
  assert.ok(note.includes("Raw events (with a base search that is a single search command) then read fewer events: far fewer for one or a "
    + "few addresses, but a range reads at least the events of every address in it, and a long list can read most events in the time range "
    + "(measured in 0.4.0, in that section). The accelerated summaries read only the listed addresses' summary rows, with ranges widened to whole octets."));
  assert.ok(!note.includes("and the accelerated summaries then read fewer events"));
  // the thresholds notice: only the OUTLIER thresholds of a Python state or an older bundle count
  assert.ok(guide.includes("for a Python state or an older bundle, OUTLIER thresholds that differ from the defaults count as tuned (a CLUSTER threshold does not)."));
  assert.ok(!guide.includes("older bundle, thresholds that differ from the defaults"));
});

// ---- fix round 040e: a value typed in a form is never replaced by a stored value ----

// the engine's settings as the status gives them (the Data tab's part)
const SETTINGS0 = { baselineEarliest: "-8d@d", baselineLatest: "-1d@d", detectEarliest: "-24h@h", detectLatest: "now",
  baselineSourceIps: [], detectSourceIps: [], learn: false, sliceEvents: 4000000, source: "raw", baseSearch: "`fortiprint_traffic`" };

test("Data tab fields: a typed time range survives a refresh, a status patch and another tab's search; untouched fields follow", () => {
  // filled from the settings
  const d0 = draftOf(dataFields(SETTINGS0));
  assert.deepEqual(d0.values, { baselineEarliest: "-8d@d", baselineLatest: "-1d@d", detectEarliest: "-24h@h", detectLatest: "now",
    baselineSourceIps: "", detectSourceIps: "", learn: false });
  assert.deepEqual(dataFields({}), { baselineEarliest: "", baselineLatest: "", detectEarliest: "", detectLatest: "", baselineSourceIps: "",
    detectSourceIps: "", learn: false });
  // Splunk Web, after a baseline Build: Earliest typed, then the refresh (the same settings, new objects) and a re-render
  const typed = editDraft(d0, "detectEarliest", "1796860800", DATA_SAME);
  assert.deepEqual(typed.edited, { detectEarliest: { from: "-24h@h" } });
  assert.equal(followStored(typed, dataFields({ ...SETTINGS0 }), DATA_SAME), typed, "nothing stored changed: the same state, no render");
  // ...and Latest typed after Auto-tune and Apply (whose refresh stores thresholdsSet, not a Data tab field)
  const both = editDraft(typed, "detectLatest", "1796947200", DATA_SAME);
  const afterApply = followStored(both, dataFields({ ...SETTINGS0, thresholdsSet: true }), DATA_SAME);
  assert.deepEqual([afterApply.values.detectEarliest, afterApply.values.detectLatest], ["1796860800", "1796947200"]);
  // another tab searched (its range and source IPs saved; the engine takes them over and patches the page's status): the
  // typed fields are kept, the untouched ones follow
  const other = { ...SETTINGS0, detectEarliest: "-3d@d", detectLatest: "-1d@d", detectSourceIps: ["10.1.2.3"], baselineEarliest: "-15d@d" };
  const patched = followStored(afterApply, dataFields(other), DATA_SAME);
  assert.deepEqual(patched.values, { baselineEarliest: "-15d@d", baselineLatest: "-1d@d", detectEarliest: "1796860800", detectLatest: "1796947200",
    baselineSourceIps: "", detectSourceIps: "10.1.2.3", learn: false });
  // a late status from before (an earlier operation's) does not take them back either
  assert.deepEqual(followStored(patched, dataFields(SETTINGS0), DATA_SAME).values.detectEarliest, "1796860800");
  // the search uses and saves them: no longer edited, so the next search in another tab is followed
  const used = followStored(patched, dataFields({ ...other, detectEarliest: "1796860800", detectLatest: "1796947200" }), DATA_SAME);
  assert.deepEqual(used.edited, {});
  assert.equal(followStored(used, dataFields({ ...other, detectEarliest: "-2d@d" }), DATA_SAME).values.detectEarliest, "-2d@d");
  // typed back to the stored value: not edited
  assert.deepEqual(editDraft(typed, "detectEarliest", "-24h@h", DATA_SAME).edited, {});
});

test("Data tab fields: a source IP list is the stored one however it is typed; the learn box follows the settings until clicked", () => {
  const d = draftOf(dataFields({ ...SETTINGS0, detectSourceIps: ["10.1.2.3", "10.1.5.0/24"] }));
  assert.equal(d.values.detectSourceIps, "10.1.2.3, 10.1.5.0/24");
  assert.deepEqual(editDraft(d, "detectSourceIps", "10.1.2.3,10.1.5.0/24", DATA_SAME).edited, {}, "the same list");
  assert.deepEqual(editDraft(d, "detectSourceIps", "10.1.2.3  10.1.5.0/24 ", DATA_SAME).edited, {});
  assert.deepEqual(Object.keys(editDraft(d, "detectSourceIps", "10.1.5.0/24, 10.1.2.3", DATA_SAME).edited), ["detectSourceIps"], "another order");
  assert.deepEqual(Object.keys(editDraft(d, "detectSourceIps", "10.1.2.3, 10.1.5.", DATA_SAME).edited), ["detectSourceIps"], "unfinished");
  // a list being typed that is still the stored one keeps its text when another field's stored value changes
  const comma = editDraft(d, "detectSourceIps", "10.1.2.3, 10.1.5.0/24,", DATA_SAME);
  assert.deepEqual(comma.edited, {});
  assert.equal(followStored(comma, dataFields({ ...SETTINGS0, detectSourceIps: ["10.1.2.3", "10.1.5.0/24"], detectLatest: "-1h" }), DATA_SAME)
    .values.detectSourceIps, "10.1.2.3, 10.1.5.0/24,");
  // a search stores the list it parsed from what was typed: the field is then no longer edited, and keeps its text
  const typed = editDraft(draftOf(dataFields(SETTINGS0)), "detectSourceIps", "10.9.9.9;10.8.0.0/16", DATA_SAME);
  const used = followStored(typed, dataFields({ ...SETTINGS0, detectSourceIps: ["10.9.9.9", "10.8.0.0/16"] }), DATA_SAME);
  assert.deepEqual([used.edited, used.values.detectSourceIps], [{}, "10.9.9.9;10.8.0.0/16"]);
  // learn: the box follows another tab's Analyse until clicked here
  const d0 = draftOf(dataFields(SETTINGS0));
  assert.equal(followStored(d0, dataFields({ ...SETTINGS0, learn: true })).values.learn, true);
  const clicked = editDraft(d0, "learn", true);
  assert.equal(followStored(clicked, dataFields({ ...SETTINGS0, learn: false, detectLatest: "-1h" })).values.learn, true);
  assert.equal(sameValue(0.9, "0.9") && sameValue(null, "") && sameValue(true, "true") && !sameValue("0.90", 0.9), true);
});

test("Settings form: unsaved edits survive a late refresh and another tab's save; the saved values that differ are listed", () => {
  const cfg0 = makeConfig({ internal_nets: ["10.0.0.0/8", "192.168.0.0/16"] });
  const fields0 = settingsFields(cfg0, SETTINGS0);
  // every field the form shows, by its key (the data source card's, the lists' as text)
  assert.deepEqual(Object.keys(fields0).sort(), [...GROUPS.flatMap(([, , f]) => f.map(([k]) => k)), "internal_nets", "sliceEvents", "baseSearch",
    "source", "dataModel", "dmFilter", "dmSummariesOnly", "approved_sources", "asset_roles", ...CAMPAIGN_FIELDS.map(([k]) => k),
    // the Threat intelligence card (spec 2.11): its box, number and setting, and the two lists as text
    ...INTEL_FIELDS.map(([k]) => k), "intel_list", "intel_ignore"].sort());
  assert.equal(fields0.internal_nets, "10.0.0.0/8\n192.168.0.0/16");
  assert.deepEqual(pickSource(SETTINGS0), { source: "raw", dataModel: "Network_Traffic.All_Traffic", dmFilter: "`fortiprint_dm_filter`", dmSummariesOnly: false });
  for (const k of Object.keys(fields0)) assert.ok(FORM_LABEL[k], k);
  // edits: Minimum flows and the CLUSTER threshold
  let d = editDraft(editDraft(draftOf(fields0), "min_flows", "7"), "cluster_threshold", "0.96");
  // a Build started on the Data tab ends while the page is open: its refresh (the same values) changes nothing
  assert.equal(followStored(d, settingsFields({ ...cfg0 }, { ...SETTINGS0, thresholdsSet: false })), d);
  // another tab saves OUTLIER 0.8 and CLUSTER 0.93; this tab's engine takes them over (the status patch)
  const cfg1 = makeConfig({ ...cfg0, outlier_threshold: 0.8, cluster_threshold: 0.93 });
  d = followStored(d, settingsFields(cfg1, SETTINGS0));
  assert.deepEqual([d.values.min_flows, d.values.cluster_threshold, d.values.outlier_threshold], ["7", "0.96", 0.8]);
  assert.deepEqual(savedElsewhere(d), ["cluster_threshold"], "Minimum flows was not saved elsewhere; OUTLIER was not edited here");
  assert.equal(savedElsewhereNote(savedElsewhere(d), d.stored), "The saved settings changed while you were editing (saved in another "
    + "browser tab, or set by an operation such as a baseline import). Your unsaved changes are kept; the saved values differ for CLUSTER "
    + "threshold (saved: 0.93). Save settings keeps your values, Use the saved values takes the saved ones.");
  // Save sends this page's edits only: the other tab's OUTLIER stays
  const form = { cfg: d.values, nets: d.values.internal_nets, sliceEvents: d.values.sliceEvents, approved: d.values.approved_sources, roles: d.values.asset_roles };
  const checked = checkSettingsForm(form, cfg1);
  assert.deepEqual(checked.problems, []);
  assert.deepEqual(changedOnly(checked.cfg, cfg1), { min_flows: 7, cluster_threshold: 0.96 });
  // Use the saved values: the listed fields take them, the other edits stay
  const took = takeStored(d, savedElsewhere(d));
  assert.deepEqual([took.values.cluster_threshold, took.values.min_flows, savedElsewhere(took)], [0.93, "7", []]);
  // saved elsewhere with the user's own value: no longer edited, nothing to list; and back to the value it was edited from: nothing either
  assert.deepEqual(followStored(d, settingsFields({ ...cfg1, cluster_threshold: 0.96 }, SETTINGS0)).edited, { min_flows: { from: 5 } });
  assert.deepEqual(savedElsewhere(followStored(d, settingsFields(cfg0, SETTINGS0))), []);
  // the values as the note shows them
  assert.deepEqual([shownValue("session_cap", 14400), shownValue("sources", "all"), shownValue("cluster_require_signals", false),
    shownValue("cap_outlier_threshold", null), shownValue("source", "tstats"), shownValue("internal_nets", "10.0.0.0/8\n172.16.0.0/12"),
    shownValue("baseSearch", "x".repeat(70))], ["4 hours", "all", "off", "empty", "accelerated summaries (tstats)", "10.0.0.0/8; 172.16.0.0/12",
    `${"x".repeat(59)}…`]);
});

test("views: typed text goes into the form's state at each keystroke; no refresh, status patch or late answer refills a form", () => {
  const data = view("views/data.jsx"), settings = view("views/settings.jsx"), app = view("app.jsx");
  const hook = view("usedraft.js"), components = view("components.jsx"), graph = view("views/graph.jsx"), map = view("views/map.jsx");
  // Data tab: the time fields take each keystroke (onInput); with onChange they took their text on leaving the field, and a
  // re-render before that (a toast going, a refresh, a status patch) wrote the older value back into them (Preact)
  const tr = data.slice(data.indexOf("function TimeRange("), data.indexOf("function DropZone("));
  assert.ok(tr.includes('<input value={earliest} onInput={(e) => onEdit({ earliest: e.target.value })}'));
  assert.ok(tr.includes('<input value={latest} onInput={(e) => onEdit({ latest: e.target.value })}'));
  assert.ok(!/<input[^>]*onChange/.test(tr));
  // ...filled from the settings through the draft (kept between visits of the tab), not seeded once into local state
  assert.ok(data.includes("const { draft, edit } = useDraft(dataFields(s), DATA_SAME, drafts.current.data);"));
  assert.ok(data.includes("\n  drafts.current.data = draft;\n")); // kept at each render (what it does is checked rendered, forms.test.mjs: a key typed, then another tab chosen before the effects ran)
  assert.ok(!data.includes("useState({ be: s.baselineEarliest") && !data.includes("useState(!!s.learn)"));
  // a search and Analyse show the saved status at once (the fields used then follow the settings again)
  assert.ok(data.includes('const saveRanges = async (patch) => setStatus(await engine.call("setConfig", { settings: patch }));'));
  assert.ok(data.includes('setStatus(await engine.call("setConfig", { settings: { learn } }));'));
  assert.ok(app.includes("const drafts = useRef({});") && /const ctx = \{[^}]*\bsetStatus\b[^}]*\bdrafts\b/.test(app));
  // Settings: no effect refills the fields when the status changes; the draft does, for the fields not edited
  assert.ok(settings.includes("const { draft, edit, take, reset } = useDraft(settingsFields(status.cfg, status.settings), SETTINGS_SAME, drafts.current.settings);"));
  assert.ok(!settings.includes("[status.cfg, status.settings]"), "the old refill effect");
  assert.ok(!/useState\(status\.(cfg|settings)/.test(settings));
  // (what the note and its button do is checked rendered, in forms.test.mjs)
  assert.ok(settings.includes("{elsewhere.length > 0 && ") && settings.includes("{savedElsewhereNote(elsewhere, draft.stored)}")
    && settings.includes("const elsewhere = savedElsewhere(draft, SETTINGS_SAME).filter((k) => pending.includes(k));"));
  assert.ok(settings.includes("setStatus(st); reset(settingsFields(st.cfg, st.settings));"), "Reset to defaults fills every field");
  // the hook: the draft follows the stored values from the render on; state updates are update functions on the latest state
  assert.ok(hook.includes("const draft = followStored(state, stored, same);"));
  assert.ok(hook.includes("useEffect(() => { setState((d) => followStored(d, latest.current, same)); });"));
  assert.ok(hook.includes("edit: (k, v) => setState((d) => editDraft(followStored(d, latest.current, same), k, v, same)),"));
  // the disposition note: the saved note replaces it only while it was not edited (or for another session)
  assert.ok(components.includes("setNote((n) => (was.sid !== sid || n === was.saved ? saved : n));"));
  assert.ok(!components.includes("useEffect(() => { setNote(saved); }, [sid, saved]);"));
  // the graph's and the map's number fields: each keystroke too
  assert.ok(graph.includes("onInput={(e) => setMaxText(e.target.value)} onBlur={() => setMaxText(String(maxSessions))}"));
  assert.ok(map.includes("onInput={(e) => setBaselineText(e.target.value)}") && map.includes("onInput={(e) => setKText(e.target.value)}"));
  for (const src of [data, settings, graph, map]) assert.ok(!/<input(?![^>]*type="(checkbox|file)")[^>]*onChange=/.test(src));
});

// fix round 040g, the review's F3: the 0.4.0 note says what the Settings tab's dot counts as the page counts it (settingsform.js
// pendingFields; checked rendered in forms.test.mjs: an edit Save would send, one it would refuse, none the source hides)
test("user guide: the 0.4.0 note says the Settings tab's dot shows changes not saved, those Save would refuse too, not those of hidden fields", () => {
  const guide = readFileSync(new URL("../fortiprint/README.md", import.meta.url), "utf8").replace(/\s+/g, " ");
  assert.ok(!guide.includes("shows that it has changes *Save settings* would save"), "the dot also shows a change Save refuses");
  assert.ok(guide.includes("a dot on the *Settings* tab then shows that it has changes you have not saved, until you save them or reset to "
    + "the defaults. The dot counts the changes *Save settings* would save, and those it would refuse and name, such as a number field "
    + "left empty. Fields that the source chosen under *Read traffic from* hides keep their saved values when you save, as before, so "
    + "the dot does not count a change to one of them; *Accelerated summaries only* now keeps its saved value too while *CIM data model: "
    + "events* is chosen (before, a change made to it with the accelerated summaries source chosen was saved then)."));
  // the tab's own title says the same
  assert.ok(UNSAVED_SETTINGS.startsWith("Settings has changes you have not saved."));
});

// fix round 040h: the 0.4.0 note on a long operation's progress box (checked rendered in forms.test.mjs "while detection runs")
test("user guide: the 0.4.0 note says detection's progress and Cancel stay while another tab is opened, the graph and the map wait, and other actions say why they do not run; the same for the other long operations and calls, Cancel offered where it works, the clear, the map kept", () => {
  const guide = readFileSync(new URL("../fortiprint/README.md", import.meta.url), "utf8").replace(/\s+/g, " ");
  // the 040h note and its review's F3-F8, in one bullet (checked rendered in forms.test.mjs: "while a file load, a baseline
  // build...", "while the run's export or a settings save runs", "the words refusing an action offer Cancel...",
  // "...Clear last run or Clear everything...", "an Embedding map kept from an earlier visit...", "loaded on the Embedding
  // map...", "actions asked for while detection runs")
  assert.ok(guide.includes("While detection or another long operation runs (a Splunk search, a file load, a baseline build, tuning, an "
    + "import), its progress box and *Cancel* button stay shown when you open another tab of the page. *Network graph* and *Embedding map* "
    + "wait for it by name, for example \"Waiting for detection to finish…\", and draw themselves once it has ended or been cancelled; they "
    + "also wait for a settings save or the run's export (\"Waiting for the run's export to finish…\"). Other actions that cannot run "
    + "meanwhile, such as *Save settings*, *Run tuning* or another **Analyse**, say which one is still running and are not sent; *Accept "
    + "as normal* says so without asking you to confirm first. The message offers *Cancel* only for a Splunk search, a baseline build and "
    + "detection; not for a graph layout or tuning, which run to their end, nor for a file load or the map, which it stops only in some cases."));
  assert.ok(!guide.includes("always stops"), "the note does not say Cancel always stops them");
  // fix round 040i (checked rendered in forms.test.mjs "...in their last step..." and "Cancel pressed while ... already in its
  // last step...", and with the engine in host.test.mjs "a cancel sent as a Splunk load..."); its review: a cancel is seen
  // between batches only
  assert.ok(guide.includes("*Cancel* stops a Splunk search, a baseline build or detection until their last step, which it does not stop, "
    + "so that a cancel never leaves half a baseline or half a run stored: putting together the sessions the searches returned, saving "
    + "the new baseline, and detection's triage and saves (the run, and the clean sessions folded into the baseline). In that step the "
    + "progress box shows \"Finishing: too late to cancel\" in place of *Cancel*, and the message for other actions does not offer "
    + "*Cancel*. A cancel is seen only between batches of work, so a small detection, such as the demo's 90 sessions in one batch, can be "
    + "past it at once. If you press *Cancel* too late, the page says \"Too late to cancel: … was already finishing, and has ended. Its "
    + "result is kept.\""));
  // the words the note quotes are the page's (busy.js)
  assert.equal(FINISHING, "Finishing: too late to cancel");
  assert.equal(lateCancelText("buildBaseline"), "Too late to cancel: the baseline build was already finishing, and has ended. Its result is kept.");
  assert.ok(guide.includes("After *Clear last run* or *Clear everything*, a *Network graph* or *Embedding map* that waited for the clear "
    + "says that there is nothing to show, without a red error. The progress box reads *Clearing local data*."));
  assert.ok(guide.includes("An *Embedding map* drawn earlier is shown again at once when you come back to its tab, and is drawn again once "
    + "detection stores another run, also when you opened it while detection ran. Loading the page on the *Embedding map* tab projects the "
    + "map once."));
});

// ---- 0.5.0: "–" and its reasons (spec 2.1, 3.7), the Patterns tab's labels (spec 2.3) ----

test("REASON: exactly the spec's reason codes and words; reasonText fills {field} and words the Enterprise Security lookup's no_lookup", () => {
  assert.deepEqual({ ...REASON }, {
    off: "threat intel is off",
    before_050: "run made before 0.5.0: re-score it on Data & baseline",
    before_040: "run made before 0.4.0: load the data again and analyse",
    not_splunk: "not looked up: not running inside Splunk Web",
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
  assert.ok(Object.isFrozen(REASON));
  assert.equal(reasonText("no_ip_values", { field: "dest" }), "the lookup has no rows with a dest value");
  assert.equal(reasonText("no_ip_values"), "the lookup has no rows with a ip value");
  assert.equal(reasonText("no_lookup", { lookup: "ip_intel" }), NO_LOOKUP_ES);
  assert.equal(NO_LOOKUP_ES, "lookup not found: Enterprise Security is not installed or not visible to your role");
  assert.equal(reasonText("no_lookup", { lookup: "my_list" }), REASON.no_lookup);
  assert.equal(reasonText("before_050"), REASON.before_050);
  assert.equal(reasonText(null), "–");
  assert.equal(reasonText("guard_dropped"), "guard dropped");
});

test("runAge: before_040 for a run in an older format, before_050 for a 0.4.x run (no run.patterns), null for a 0.5.0 run", () => {
  assert.equal(runAge(null), null);
  assert.equal(runAge({ format_version: 1, results: [], anomalies: [] }), "before_040");
  assert.equal(runAge({ format_version: 2, results: [], anomalies: [] }), "before_050");
  assert.equal(runAge({ format_version: 2, results: [], anomalies: [], patterns: { v: 1, rows: [] } }), null);
});

test("patternMeta: every PATTERNS key and listed_contact with name, family, ceiling, validation, ATT&CK, routine, catalogue rows and gaps", () => {
  const keys = [...Object.keys(PATTERNS), "listed_contact"];
  for (const k of keys) {
    const m = patternMeta(k);
    assert.equal(m.key, k);
    assert.ok(m.name && m.family && m.validate, k);
    assert.ok(["suspected", "possible", "likely"].includes(m.qualifier), k);
    assert.ok(ceilingText(m.qualifier).startsWith("at most "), k);
    assert.equal(m.routine, k === "management_service_access");
    // the catalogue rows that feed it name it, and only those
    assert.deepEqual(m.catalogue, CATALOGUE.rows.filter((r) => (r.patterns || []).includes(k)).map((r) => r.id), k);
    for (const g of m.gaps) assert.ok(g.id.startsWith("GAP-") && g.title, k);
  }
  assert.deepEqual([...ROUTINE], ["management_service_access"]);
  const msa = patternMeta("management_service_access");
  assert.deepEqual([msa.name, msa.qualifier, msa.attack, msa.catalogue], ["new management-service access", "possible", null, ["NOV-002"]]);
  assert.deepEqual(msa.gaps.map((g) => g.id), ["GAP-001", "GAP-008"]);
  const lc = patternMeta("listed_contact");
  assert.deepEqual([lc.name, lc.family, lc.qualifier, lc.attack], ["contact with a listed address", "intel", "possible", null]);
  assert.ok(lc.validate.startsWith("A listing is reputation, not behaviour"));
  assert.equal(ceilingText("unknown"), "–");
  assert.equal(patternMeta("nope").name, "nope");
});

test("Patterns texts: ATT&CK cell, counts by level, the Not flagged cell, the footer and its older-run line, the catalogue footer", () => {
  assert.deepEqual(attackOf(PATTERNS.vertical_scanning[4]), { id: "T1046", text: PATTERNS.vertical_scanning[4] });
  const ex = Object.values(PATTERNS).map((p) => p[4]).find((a) => a && /T1048/.test(a) && /T1041/.test(a));
  assert.ok(ex, "exfiltration names two techniques");
  assert.equal(attackOf(ex).id, "T1048 / T1041");
  assert.deepEqual(attackOf(null), { id: null, text: "no technique" });
  assert.equal(levelCountsText({ likely: 1, suspected: 2, possible: 0, unknown: 0, no_indication: 3 }), "1 likely, 2 suspected, 3 no indication");
  assert.equal(levelCountsText({}), "none");
  assert.equal(notFlaggedText({ not_flagged: 41, not_flagged_hidden: 3 }), "41 (3 approved hidden)");
  assert.equal(notFlaggedText({ not_flagged: 1234, not_flagged_hidden: 0 }), "1,234");
  assert.equal(notFlaggedText({ not_flagged: null }), "–");
  assert.equal(NOT_FLAGGED_TITLE, "not flagged: not anomalies; no assessment");
  assert.ok(ROUTINE_HELP.startsWith("A known source IP's first permitted connection to an admin or database port."));
  assert.equal(NOT_FLAGGED_SESSION, "This session was not flagged: it is listed because its signals match the pattern. No assessment was made.");
  const t = { with_pattern: 58, flagged_with: 3, not_flagged: 55, not_flagged_hidden: 2, anomalies_without_pattern: 1 };
  assert.deepEqual(patternsFooter(t), [
    "A session with more than one pattern counts once in each row.",
    "58 sessions carry a pattern: 3 anomalies, 55 not flagged (only OUTLIER and CLUSTER flag a session).",
    "2 not-flagged sessions from approved sources are hidden (Hide approved sources).",
    "1 anomaly carries no pattern: flagged for being unusual or clustered, with no attack-type signal.",
    "Pattern names describe connection patterns; they do not identify who operated the activity, and AI involvement is unknown.",
  ]);
  const old = patternsFooter({ ...t, not_flagged: null, anomalies_without_pattern: 0 }, "before_050");
  assert.ok(old.includes(`Sessions not flagged: – (${REASON.before_050}).`));
  assert.ok(old.includes("0 anomalies carry no pattern: flagged for being unusual or clustered, with no attack-type signal."));
  assert.ok(!old.some((l) => l.includes("carry a pattern")));
  assert.equal(catalogueFooter([{ coverage: "covered" }, { coverage: "covered" }, { coverage: "partly" }, { coverage: "not checked" }]),
    "2 covered · 1 partly · 0 not covered · 1 not checked");
  // every coverage state the catalogue uses has words and an icon
  for (const r of CATALOGUE.rows) assert.ok(COVERAGE[r.coverage], r.id);
});

test("views (source check): the Patterns tab and Anomalies show not-flagged sessions with NotFlagged and no Level badge; their '–' cells carry a reason", () => {
  const pat = view("views/patterns.jsx");
  assert.match(pat, /reasonText\(/);
  assert.match(pat, /NOT_FLAGGED_TITLE/);
  assert.ok(!/fp-verdict/.test(pat), "the Patterns view draws levels only through Level");
  const an = view("views/anomalies.jsx");
  assert.match(an, /NOT_FLAGGED_TITLE/);
  assert.match(an, /useSplitPanel\(/);
  // which version made the run: triage.js's runAge, one rule for the page (the worker's patternIndex says the same)
  assert.match(pat, /import \{[^}]*\brunAge\b[^}]*\} from "\.\.\/triage\.js"/);
  assert.match(pat, /runAge\(run\)/);
  // a drill-down "–" Evidence cell takes its reason from the worker's code
  assert.match(pat, /evidenceReasonText\(r\.evidence_reason\)/);
});

test("host.js (source check): percentileStats' comment sits right above it, not above the Patterns section", () => {
  const lines = readFileSync(new URL("../src/worker/host.js", import.meta.url), "utf8").split("\n");
  const at = lines.findIndex((l) => l.startsWith("export function percentileStats("));
  assert.ok(at > 0);
  assert.ok(lines[at - 1].startsWith("/** Nearest-rank percentiles"), lines[at - 1]);
  const sec = lines.findIndex((l) => l.startsWith("// ---- Patterns tab"));
  assert.ok(sec > 0 && !lines[sec - 1].includes("Nearest-rank percentiles"), lines[sec - 1]);
});

test("Patterns texts: a run in an older format says \"Sessions: –\" with its reason; a drill-down \"–\" Evidence says which of four reasons", () => {
  const t = { with_pattern: null, flagged_with: null, not_flagged: null, not_flagged_hidden: 0, anomalies_without_pattern: null };
  const lines = patternsFooter(t, "before_040");
  assert.ok(lines.includes(`Sessions: – (${REASON.before_040}).`), lines.join("|"));
  assert.ok(!lines.some((l) => l.startsWith("Sessions not flagged")));
  assert.ok(!lines.some((l) => l.includes("carry no pattern")), "no count of anomalies without a pattern");
  assert.deepEqual(Object.keys(EVIDENCE_REASON), ["not_read", "not_found", "no_match", "no_line"]);
  for (const [code, text] of Object.entries(EVIDENCE_REASON)) {
    assert.equal(evidenceReasonText(code), text);
    assert.ok(/^(not looked up|not available): /.test(text), `"–" means not looked up or not available: ${text}`);
  }
  assert.ok(EVIDENCE_REASON.not_read.includes("Threat intel section"));
  assert.equal(evidenceReasonText("other"), "not available");
  assert.equal(evidenceReasonText(undefined), "not available");
});

test("listedView: an unflagged session's patterns with their ceiling, ATT&CK, evidence from its document and validation; crafted documents do not break it", () => {
  const doc = { signals: [{ pillar: "novelty", kind: "novel_service", text: "x", value: 1, detail: { services: ["3389/tcp"] } }], features: {} };
  const v = listedView({ patterns: ["management_service_access"], approved: true }, doc);
  assert.equal(v.approved, true);
  assert.equal(v.rows.length, 1);
  const r = v.rows[0];
  assert.deepEqual([r.key, r.name, r.ceiling, r.attack], ["management_service_access", "new management-service access", "at most possible", "no technique"]);
  assert.equal(r.validate, PATTERNS.management_service_access[3]);
  assert.ok(Array.isArray(r.evidence));
  assert.ok(!("level" in r) && !("score" in r));
  assert.equal(listedView(null, doc), null);
  assert.equal(listedView({ patterns: [] }, doc), null);
  for (const bad of [null, 3, "x", { signals: "x", features: 7 }, { signals: [null, 3, { kind: 9 }] }]) {
    const w = listedView({ patterns: ["vertical_scanning", 7, null], approved: "yes" }, bad);
    assert.deepEqual(w.rows.map((x) => [x.key, x.evidence.length]), [["vertical_scanning", 0]]);
    assert.equal(w.approved, false);
  }
});

// ---- Threat IPs (spec 2.2, user answer 4; WP3b): the tab's words ----

test("Threat IPs header: what a row is, the window and the smallest session from the run's session settings, what an address is", () => {
  const cfg = makeConfig();
  const text = threatsLimits({ session_params: { window: 900, min_flows: 5 } }, cfg);
  assert.equal(text, "One row per source IP FortiPrint analysed in the last run (internal source IPs unless Settings → Sources is all), plus hosts "
    + "that contacted a listed address outside an analysed session. Only the first 15 minutes of each session is analysed; flows after it are "
    + "counted, not analysed. Sessions under 5 flows are not analysed or counted. 'Seen before' is the baseline at detection. An IP address is a "
    + "network endpoint at a time (NAT, VPN pools, DHCP), not a device or person.");
  // the run's settings, not the current ones; a window of 0: whole sessions
  const whole = threatsLimits({ session_params: { window: 0, min_flows: 1 } }, { ...cfg, window: 900 });
  assert.ok(whole.includes("Whole sessions are analysed.") && whole.includes("Sessions under 1 flow are not"));
  assert.ok(!whole.includes("15 minutes"));
});

test("Threat IPs Show options and scopes: the worker's, each with its words", () => {
  assert.deepEqual(THREAT_SHOW.map(([v]) => v), WORKER_SHOW);
  assert.deepEqual(THREAT_SHOW.map(([, l]) => l), ["Flagged or intel", "Likely or suspected", "Flagged", "Intel", "Listed, not usable", "Patterns, not flagged", "New", "All", "External"]);
  assert.deepEqual(THREAT_SCOPES.map(([v]) => v).sort(), [...WORKER_SCOPES].sort());
  assert.deepEqual(THREAT_SCOPES.map(([, l]) => l), ["Internal", "External", "All"]);
});

test("Threat IPs notes: Sources internal (user answer 4: how to include external source IPs), a filtered run, learned sessions, a contact-only row", () => {
  // both steps are named: the baseline build and the live load
  assert.ok(SOURCES_INTERNAL_NOTE.startsWith("External source IPs are not loaded"));
  assert.ok(/set Sources: all, then build the baseline and load the live data again/.test(SOURCES_INTERNAL_NOTE));
  assert.equal(filteredNote(["10.0.0.1", "10.0.0.2"]), "Only these source IPs were loaded (10.0.0.1, 10.0.0.2): no change over time is shown, and CLUSTER compares only them.");
  assert.ok(filteredNote(["a", "b", "c", "d", "e", "f", "g"]).includes("(a, b, c, d, e and 2 more)"));
  assert.equal(learnedNote(1), "1 clean session was learned after this run; Baseline shows the state at detection.");
  assert.equal(learnedNote(3), "3 clean sessions were learned after this run; Baseline shows the state at detection.");
  assert.equal(contactOnlyText(5), "No analysed session: these contacts were found by the contacts search over the whole load (sessions under 5 flows are not analysed).");
});

test("Threat IPs baseline classes in words (an IPv6 address's known net is a /64); anything else is \"–\"", () => {
  assert.deepEqual(["returning", "thin_history", "new", "out_of_scope"].map((c) => baselineText(c, "10.0.0.1")),
    ["returning", "thin history", "new", "outside the baseline's scope"]);
  assert.equal(baselineText("new_in_known_net", "10.0.0.1"), "new in a known /24");
  assert.equal(baselineText("new_in_known_net", "2001:db8::5"), "new in a known /64");
  assert.equal(baselineText(undefined), "–");
});

test("Threat IPs reasons: REASON's words, and the tab's own (external not loaded, no source answered, no analysed flows); never a 0", () => {
  assert.equal(threatReasonText("before_050"), REASON.before_050);
  assert.equal(threatReasonText("off"), reasonText("off"));
  assert.equal(threatReasonText("sources_internal"), "external source IPs are not loaded (Settings → Sources is internal)");
  assert.equal(threatReasonText("not_answered"), "no threat-intel source answered");
  assert.equal(threatReasonText("no_flows"), "no analysed flows");
  // REASON itself is unchanged (its own test checks its codes exactly)
  for (const k of ["sources_internal", "not_answered", "no_flows"]) assert.ok(!Object.hasOwn(REASON, k), k);
});

test("Threat IPs change: \"+12 (+4%) second half vs first half\", a fall with a minus, a first half of 0 without a percentage; the charts' rule line (the WP2 decision's wording)", () => {
  assert.equal(changeText({ a: 300, b: 312, diff: 12, pct: 4 }), "+12 (+4%) second half vs first half");
  assert.equal(changeText({ a: 63, b: 38, diff: -25, pct: -40 }), "-25 (-40%) second half vs first half");
  assert.equal(changeText({ a: 0, b: 1200, diff: 1200, pct: null }), "+1,200 (first half 0) second half vs first half");
  assert.equal(changeText({ a: 5, b: 5, diff: 0, pct: 0 }), "+0 (+0%) second half vs first half");
  assert.equal(changeText(null), "");
  const D = 86400, D0 = Date.UTC(2026, 11, 1) / 1000;
  assert.equal(halfText([D0, D0 + D]), "2026-12-01");
  assert.equal(halfText([D0, D0 + 3 * D]), "2026-12-01 to 2026-12-03");
  assert.equal(changeRuleText({ shown: true, a: [D0, D0 + D], b: [D0 + D, D0 + 2 * D] }), "Shaded: the compared halves, first 2026-12-01 and second 2026-12-02 (UTC).");
  assert.equal(changeRuleText({ shown: false, reason: "short", whole_days: 1, slack_s: 1800 }),
    "Change is shown when the sessions cover 2 or more whole UTC days (first session start to last session end, up to 30 minutes missing at each end); this run covers 1 whole day.");
  assert.equal(changeRuleText({ shown: false, reason: "short", whole_days: 0, slack_s: 3600 }),
    "Change is shown when the sessions cover 2 or more whole UTC days (first session start to last session end, up to 1 hour missing at each end); this run covers 0 whole days.");
  assert.equal(changeRuleText({ shown: false, reason: "filtered", whole_days: 3, slack_s: 1800 }), "No change over time: this run loaded only some source IPs.");
  assert.equal(changeRuleText({ shown: false, reason: "sources_internal" }), threatReasonText("sources_internal"));
  assert.equal(changeRuleText({ shown: false, reason: "no_sessions" }), "No analysed session in this run.");
  assert.equal(sharePct(0.1584), "15.8%");
  assert.equal(sharePct(null), "–");
});

// ---------------------------------------------------------------- threat intel words (WP8)
test("intel coverage line (spec 3.7): whole load with its contact rows, what was not searched, session files; analysed sessions only with the reason; nothing with intel off or before 0.5.0", () => {
  const on = [{ key: "builtin", label: "CISA ARTEX", status: "ok" }, { key: "typed", label: "your list", status: "ok" }];
  assert.equal(intelCoverage(undefined), null);
  assert.equal(intelCoverage({ status: "off", sources: on }), null);
  assert.equal(intelCoverage({ sources: on.map((s) => ({ ...s, status: "off" })), contacts: { status: "ok", rows: 3 } }), null);
  assert.deepEqual(intelCoverage({ sources: on, contacts: { status: "ok", rows: 6, truncated: [], not_searched: {} } }),
    { partial: false, text: "Threat intel: the built-in list and your indicators were matched against all traffic of the loaded range (6 contact rows)." });
  assert.deepEqual(intelCoverage({ sources: [on[1], { ...on[0], status: "off" }], contacts: { status: "partial", reason: "not_searched", rows: 1, not_searched: { after_load: 2 } } }),
    { partial: true, text: "Threat intel: your indicators were matched against all traffic of the loaded range (1 contact row; 2 entries added after the load matched "
      + "in analysed sessions only: load the data again)." });
  assert.ok(intelCoverage({ sources: on, contacts: { status: "partial", reason: "session_files", rows: 0 } }).text.endsWith(
    "(0 contact rows; session files hold no flows: their sessions are matched in analysed sessions only)."));
  assert.deepEqual(intelCoverage({ sources: on, contacts: { status: "none", reason: "not_stored", rows: 0 } }), { partial: true,
    text: "Threat intel: the built-in list and your indicators were matched in analysed sessions only (no contacts are stored with this run: load the data again to match every flow)." });
  assert.ok(intelCoverage({ sources: on, contacts: { status: "none", reason: "no_flows" } }).text.endsWith("(session files hold no flows)."));
  assert.equal(coverageWords("whole_load"), "whole load");
  assert.equal(coverageWords("analysed"), "analysed sessions");
  assert.equal(notListedText("whole_load"), "not listed");
  assert.equal(notListedText("analysed"), "not listed (analysed sessions)");
});

test("intel words: the listing (label and key once), the chip's aria-label, a grey listing's notes, the strength; the Data tab's line for a file load", () => {
  assert.equal(listingText("your list (feed-b)", "feed-b"), "your list (feed-b)");
  assert.equal(listingText("CISA ARTEX", "c261455:87"), "CISA ARTEX c261455:87");
  assert.equal(listingText("", "x"), "x");
  assert.equal(listedAria("CISA ARTEX", "c261455:87"), "listed by threat intel: CISA ARTEX c261455:87");
  assert.equal(listedGreyText(["common"], 50), "listed (common: 50 hosts)");
  assert.equal(listedGreyText(["shared", "range"]), "listed (shared, range)");
  assert.equal(greyNotesText(["ignored", "nonsense"]), "ignored");
  assert.equal(strengthText({ weight: 80, confidence: "normal" }), "weight 80");
  assert.equal(strengthText({ weight: null, confidence: "low" }), "low confidence");
  assert.equal(fileContactsLine({ kind: "files", flows: 47524 }), "Listed addresses matched over all 47,524 parsed flows");
  assert.equal(fileContactsLine({ kind: "files", flows: 10, session_files: true }),
    "Listed addresses matched over all 10 parsed flows; session files hold no flows: their sessions are matched in analysed sessions only");
  assert.equal(fileContactsLine({ kind: "files", flows: 0 }), "Session files hold no flows: listed addresses are matched in analysed sessions only");
  assert.equal(fileContactsLine({ kind: "splunk", flows: 10 }), null);
  // every intel source off (WP8 fix R5): no claim of matching, for raw logs and session files alike; other loads: nothing
  assert.equal(INTEL_OFF_LINE, "Threat intel is off (Settings → Threat intelligence): no listed address is matched");
  assert.equal(fileContactsLine({ kind: "files", flows: 47524 }, false), INTEL_OFF_LINE);
  assert.equal(fileContactsLine({ kind: "files", flows: 0 }, false), INTEL_OFF_LINE);
  assert.equal(fileContactsLine({ kind: "splunk", flows: 10 }, false), null);
  assert.equal(fileContactsLine({ kind: "files", flows: 47524 }, true), "Listed addresses matched over all 47,524 parsed flows");
  // the learned sessions with a listed contact (WP8 fix R3, spec 4.6), as the CLI's line
  assert.equal(learnedListedNote(1), "Learned sessions with a listed contact: 1 (learning is unchanged by threat intel; review them: Show Intel lists their source IPs).");
  assert.equal(learnedListedNote(1200), "Learned sessions with a listed contact: 1,200 (learning is unchanged by threat intel; review them: Show Intel lists their source IPs).");
});

test("Settings → Threat intelligence texts (spec 2.11): the built-in table, the comma rule, the 0.5.2 line, the open run's record", () => {
  const t = { tag: "c261455@81000ccfe0d9", incident: "261455.r1.v1", tlp: "CLEAR", retrieved: "2026-12-18", indicators: 209, shared: 4 };
  assert.equal(builtinTableText(t, { ipv4: 207, ipv6: 2 }), "CISA Sigma rule 261455 r1 v1 (TLP:CLEAR), retrieved 2026-12-18; 209 IP indicators (207 IPv4, 2 IPv6), "
    + "all low confidence: a contact can make a session at most suspected; 4 are shared egress addresses and never score. Table c261455@81000ccfe0d9. "
    + "CISA: listed cloud and VPS infrastructure may be historical; do not block on a single match.");
  assert.equal(builtinTableText({ error: "digest mismatch" }), "The built-in table cannot be read (digest mismatch): it is not used.");
  assert.ok(INTEL_LIST_HELP.includes("A label with a comma and no weight ends with a comma (203.0.113.7, feed a, b,)."));
  // the 0.5.0 release review: the range limit reads as a width (a /8 is refused, a /24 accepted); a range never scores; the contacts
  // search times are the measured ones (raw events only: tstats was not measured)
  assert.ok(INTEL_LIST_HELP.includes("ranges no wider than /16 (IPv4) or /32 (IPv6)") && !INTEL_LIST_HELP.includes("at least"), INTEL_LIST_HELP);
  assert.ok(INTEL_GUARD_TEXT.startsWith("A range is matched (and shown, never scored) only when it covers at most 256 of the run's addresses"));
  assert.ok(INTEL_CONTACTS_HELP.includes("on a 5.4 million-event day (raw events) 3.0–3.3 s with the built-in list and 13.1–13.4 s with 500 of "
    + "your indicators."), INTEL_CONTACTS_HELP);
  assert.ok(INTEL_IGNORE_HELP.includes("A reason with no expiry whose last comma part reads as an expiry (a date, or nothing) ends with a comma"));
  assert.equal(INTEL_LOOKUP_LATER, "A Splunk lookup source (CSV, KV store or Enterprise Security ip_intel) is planned for 0.5.2.");
  assert.ok(!/[Ll]ookup rows/.test(INTEL_MIN_WEIGHT_HELP));
  assert.deepEqual(openRunIntelLines({ sources: [{ key: "builtin", label: "CISA ARTEX", status: "ok", entries: 209, listed: 0, rejected: {} },
    { key: "typed", label: "your list", status: "ok", entries: 2, listed: 1, rejected: { non_global: 1, too_broad: 2 } }],
  guard: { total_dropped: 1, dropped: [["198.51.0.0/16", 900]] }, common: { "52.96.1.10": [50, 0] } }), [
    "CISA ARTEX: ok, 209 entries, 0 listed addresses in this run",
    "your list: ok, 2 entries, 1 listed address in this run; not used: 1 not a public address, 2 range too broad",
    "Ranges dropped by the guard: 1: 198.51.0.0/16 (900 addresses)",
    "Common addresses (shown, never scored): 52.96.1.10"]);
  assert.deepEqual(openRunIntelLines(null), []);
});

test("Settings form: the threat-intel lists read with the engine's texts, round-trip with the comma rule, and Search all traffic of a Splunk load is a setting", () => {
  const cfg = makeConfig({ intel_list: [{ entry: "203.0.113.8", label: "feed a, b", weight: null }, { entry: "203.0.113.7", label: "partner", weight: 80 }],
    intel_ignore: [{ entry: "203.0.113.9", reason: "ticket 8, 2026-01-01", expires: "" }] });
  const settings = { ...SETTINGS0, ...pickSource(SETTINGS0) };
  const fields = settingsFields(cfg, settings);
  assert.equal(fields.intel_list, "203.0.113.8, feed a, b,\n203.0.113.7, partner, 80");
  assert.equal(fields.intel_ignore, "203.0.113.9, ticket 8, 2026-01-01,");
  assert.deepEqual([fields.intel_builtin, fields.intel_min_weight, fields.intelContacts], [true, 1, true]);
  // read back: the same lists, so Save sends nothing
  const st = { cfg, settings };
  assert.deepEqual(settingsToSave(fields, st), { problems: [], sourceErrors: [], cfg: {}, settings: {} });
  // a refused line: the engine's text, under the field's key
  const bad = settingsToSave({ ...fields, intel_list: "10.1.2.3, private\n203.0.113.0/8, x" }, st);
  assert.deepEqual(bad.problems.map((p) => [p.key, p.text]), [["intel_list", `${parseIntelList("10.1.2.3").errors[0]} (and 1 more)`]]);
  assert.ok(bad.problems[0].note.startsWith("Line 1: 10.1.2.3"), bad.problems[0].note);
  const badIgnore = settingsToSave({ ...fields, intel_ignore: "not an address, x" }, st);
  assert.deepEqual(badIgnore.problems.map((p) => p.key), ["intel_ignore"]);
  assert.equal(badIgnore.problems[0].text, parseIntelIgnore("not an address, x").errors[0]);
  // the setting: sent only when it changes
  assert.deepEqual(settingsToSave({ ...fields, intelContacts: false }, st).settings, { intelContacts: false });
  assert.deepEqual(settingsToSave({ ...fields, intelContacts: true }, { cfg, settings: { ...settings, intelContacts: false } }).settings, { intelContacts: true });
  assert.deepEqual(settingsToSave({ ...fields, intel_builtin: false, intel_min_weight: "5" }, st).cfg, { intel_builtin: false, intel_min_weight: 5 });
  assert.equal(FIELD_LABEL.intel_list, "Your indicators");
  assert.equal(FIELD_LABEL.intel_ignore, "Ignore");
  assert.deepEqual(INTEL_FIELDS.map(([k]) => k), ["intel_builtin", "intel_min_weight", "intelContacts"]);
});
