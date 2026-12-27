// Threat IPs in the worker (src/worker/threats.js and the host's threat RPCs): the per-source rollup (spec 3.10), new vs
// baseline recorded at detection (3.11), the series and the change rule (3.12), the listed and rare addresses (3.13).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { EngineHost, destinationFilter } from "../src/worker/host.js";
import {
  threatRollup, summaryOf, changeHalves, seriesUnit, panelStep, baselineClass, sourceBaselineOf, sortSources, filterSources, sourcePanel,
  addressRows, addressHits, contactedBy, csvCell, sourcesCsv, ipCompare, defaultOrder, ADDRESS_CAP, SOURCE_CSV_COLUMNS,
  sourceSearch, addressSearch, tagsOf, wholeDays, changeSlack, listedSetOf,
} from "../src/worker/threats.js";
import { QUICK_CALLS } from "../src/ui/busy.js";
import { makeConfig, ProfileStore, approvedOnDay } from "../src/engine/index.js";
import { demoDir } from "./_demo.mjs";

const DAY = 86400;
const D0 = Date.UTC(2026, 11, 1) / 1000; // 2026-12-01T00:00:00Z
const stamp = (t) => new Date(t * 1000).toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
const internal = (ip) => ip.startsWith("10.");
/** An edge: dst, service, flows, blocked, first; the rest given or 0. */
const edge = (dst, service, flows, blocked, first, more = {}) => ({ dst, service, internal: internal(dst), flows, blocked, sent: 0, rcvd: 0,
  first, last: first + 60, iv_mean: 0, iv_cv: null, ...more });
/** A session aggregate of entity from start to end with these edges (flows: their sum). */
const agg = (entity, start, end, edges, more = {}) => ({ v: 2, session_id: `${entity}@${stamp(start)}`, entity, start, end,
  flows: edges.reduce((s, e) => s + e.flows, 0), truncated: 0, burst: 1, edges, ...more });
const result = (g, more = {}) => ({ session_id: g.session_id, entity: g.entity, start: g.start, end: g.end, nn_score: 0.9, own_history_score: null,
  types: [], cluster: null, signals: [], flows: g.flows, ...more });
const anomaly = (g, { types = ["OUTLIER"], level, score, patterns = [], exec = "likely_scripted", cluster = null, signals = [], features = {}, campaign } = {}) => ({
  session_id: g.session_id, entity: g.entity, start: g.start, end: g.end, types, cluster, signals, features,
  analysis: { attack_assessment: { level, score, patterns: patterns.map((key) => ({ key })) }, execution: { class: exec } },
  ...(campaign ? { campaign } : {}) });

/**
 * The hand-built run: seven source IPs over two days (Sources "all", a baseline built from internal source IPs only).
 *  A 10.0.0.1  two sessions; S1 flagged suspected/5 (OUTLIER + CLUSTER C1) with a fully blocked 445 edge, then a permitted new
 *              3389 edge and a permitted 443 edge (a service S1 used before the block: not "permitted after a block"), a
 *              rare external peer and an upload to 203.0.113.5; S2 not flagged, horizontal scanning (flagged in S1) and the
 *              routine pattern; baseline returning
 *  B 10.0.0.2  not flagged, vertical scanning on an approved session (recorded at detection); thin history
 *  C 10.0.0.3  not flagged, the routine pattern only, a rare external peer; new in a known /24
 *  E 10.0.5.4  not flagged, broad discovery, not approved (the one source tile 8 counts); new
 *  F 10.0.0.6  an unflagged session on day 0 (SF0), then flagged on day 1: likely/9 (SF, OUTLIER) and possible/3 (SF2, OUTLIER),
 *              so it looked normal from its first session (day 0, 00:33:20) to SF (day 1, 01:56:40); blocked flows but no
 *              new permitted service; campaign R1; returning
 *  G 198.51.100.7 an external source, not flagged: outside the baseline's scope
 *  H 10.0.0.8  flagged possible/2 (CLUSTER C1, with A), no blocked flow; returning
 */
function handRun(over = {}) {
  const S1 = agg("10.0.0.1", D0 + 1000, D0 + 1500, [
    edge("10.0.0.9", "445/tcp", 6, 6, D0 + 1000, { sent: 100 }),
    edge("203.0.113.5", "443/tcp", 6, 0, D0 + 1000, { sent: 5000, rcvd: 700 }),
    edge("10.0.0.9", "3389/tcp", 8, 2, D0 + 1200, { sent: 200, rcvd: 300 }),
    edge("10.0.0.12", "443/tcp", 4, 0, D0 + 1300),
  ], { truncated: 5, truncated_open: true, burst: 3 });
  const S2 = agg("10.0.0.1", D0 + DAY + 100, D0 + DAY + 400, [
    edge("10.0.0.10", "445/tcp", 5, 0, D0 + DAY + 100, { sent: 500, rcvd: 50 }),
    edge("10.0.0.11", "445/tcp", 5, 0, D0 + DAY + 110, { sent: 500, rcvd: 50 }),
  ]);
  const SB = agg("10.0.0.2", D0 + 3600, D0 + 3700, [edge("10.0.0.20", "22/tcp", 12, 0, D0 + 3600)]);
  const SC = agg("10.0.0.3", D0 + 7200, D0 + 7300, [edge("198.51.100.99", "443/tcp", 9, 0, D0 + 7200, { sent: 70 })]);
  const SE = agg("10.0.5.4", D0 + DAY + 5000, D0 + DAY + 5100, [edge("10.0.0.21", "135/tcp", 7, 1, D0 + DAY + 5000)]);
  const SF0 = agg("10.0.0.6", D0 + 2000, D0 + 2100, [edge("10.0.0.22", "445/tcp", 5, 0, D0 + 2000)]);
  const SF = agg("10.0.0.6", D0 + DAY + 7000, D0 + DAY + 9000, [edge("10.0.0.22", "445/tcp", 10, 4, D0 + DAY + 7000)], { burst: 2 });
  const SF2 = agg("10.0.0.6", D0 + DAY + 9500, D0 + DAY + 9800, [edge("10.0.0.24", "135/tcp", 6, 0, D0 + DAY + 9500)]);
  const SG = agg("198.51.100.7", D0 + 600, D0 + 660, [edge("10.0.0.23", "443/tcp", 4, 3, D0 + 600)]);
  const SH = agg("10.0.0.8", D0 + 1100, D0 + 1400, [edge("203.0.113.5", "443/tcp", 3, 0, D0 + 1100, { sent: 30 })]);
  const aggs = [S1, S2, SB, SC, SE, SF0, SF, SF2, SG, SH];
  const c1 = { id: "C1", hosts: ["10.0.0.1", "10.0.0.8"] };
  const anomalies = [
    anomaly(S1, { types: ["OUTLIER", "CLUSTER"], level: "suspected", score: 5, patterns: ["lateral_movement", "horizontal_scanning"], cluster: c1,
                  signals: [{ kind: "rare_external_peer", details: ["203.0.113.5"] }], features: { upload_dsts: ["203.0.113.5"] } }),
    anomaly(SF, { level: "likely", score: 9, patterns: ["restricted_service_targeting"], exec: "mixed_unknown", campaign: "R1" }),
    anomaly(SF2, { level: "possible", score: 3 }),
    anomaly(SH, { types: ["CLUSTER"], level: "possible", score: 2, patterns: [], exec: "consistent_with_interactive", cluster: c1,
                  features: { external_beacon_dsts: ["203.0.113.5"] } }),
  ];
  const flagged = new Map(anomalies.map((a) => [a.session_id, a]));
  const results = [
    result(S1, { types: ["OUTLIER", "CLUSTER"], cluster: "C1", signals: ["rare_external_peer", "horizontal_sweep"], patterns: ["horizontal_scanning", "lateral_movement"] }),
    result(S2, { signals: ["novel_service", "horizontal_sweep"], patterns: ["horizontal_scanning", "management_service_access"] }),
    result(SB, { signals: ["vertical_scan"], patterns: ["vertical_scanning"], approved: true }),
    result(SC, { signals: ["novel_service", "rare_external_peer"], patterns: ["management_service_access"] }),
    result(SE, { signals: ["broad_discovery"], patterns: ["broad_discovery"] }),
    result(SF0, { signals: [] }),
    result(SF, { types: ["OUTLIER"], signals: ["blocked_admin_fanout"], patterns: ["restricted_service_targeting"] }),
    result(SF2, { types: ["OUTLIER"], signals: [] }),
    result(SG, { signals: [] }),
    result(SH, { types: ["CLUSTER"], cluster: "C1", signals: ["periodic_beacon"] }),
  ];
  assert.equal(results.filter((r) => r.types.length).length, flagged.size);
  const run = {
    at: 1, format_version: 2, app_version: "0.5.0", session_params: { internal_nets: makeConfig().internal_nets, sources: "all" },
    source: { kind: "files" }, learned: 0, anomalies, results, patterns: { v: 1 },
    source_baseline: { "10.0.0.1": [5, 1, D0 - 100], "10.0.0.2": [1, 1, D0 - 200], "10.0.0.3": [0, 1, null], "10.0.5.4": [0, 0, null],
                       "10.0.0.6": [4, 1, D0 - 50], "198.51.100.7": [0, 0, null], "10.0.0.8": [3, 1, D0 - 10] },
    source_baseline_params: { sources: "internal", min_history: 3 },
    ...over,
  };
  return { run, aggs, S: { S1, S2, SB, SC, SE, SF0, SF, SF2, SG, SH } };
}

test("threats: every per-source metric (3.10) on hand-built aggregates", () => {
  const { run, aggs, S } = handRun();
  const roll = threatRollup(run, aggs, makeConfig());
  const a = roll.byIp.get("10.0.0.1");
  assert.deepEqual(a, {
    ip: "10.0.0.1", external: false, contact_only: false, sessions: 2, anomalies: 1, outliers: 1, clusters: 1, cluster_ids: ["C1"],
    level: "suspected", score: 5, patterns: ["horizontal_scanning", "lateral_movement"],
    patterns_not_flagged: ["management_service_access"], routine_only: true, approved: false,
    exec: { likely_scripted: 1, consistent_with_interactive: 0, mixed_unknown: 0 },
    flows: 34, after_window: 5, after_open: true, permitted: 26, blocked: 8, blocked_share: 0.235, fully_blocked_edges: 1,
    peers: 5, peers_int: 4, peers_ext: 1, services: 3, sent: 6300, rcvd: 1100, sent_ext: 5000,
    first: D0 + 1000, last: D0 + DAY + 400, active_s: 800, days: 2, first_flagged: D0 + 1000, normal_for_s: 0,
    // S1: the 445 edge is fully blocked at D0+1000; 3389 starts after it, is a new service and permitted (8 - 2); the 443 edge
    // to 10.0.0.12 also starts after it and is permitted, but 443 was used at D0+1000 (the 203.0.113.5 edge, first == the block)
    permitted_after_block: { sessions: 1, flows: 6, services: ["3389/tcp"] },
    burst_max: 3, dsts_on_one_service: 2, services_on_one_dst: 2, rare_peer: true, rare_peer_flagged: true,
    signals: ["horizontal_sweep", "novel_service", "rare_external_peer"],
    baseline: { class: "returning", sessions: 5, known_net: true, last_seen: D0 - 100 },
    intel: { rank: -1, hits: 0, contacted: false, attempted_only: false, listed_source: false, coverage: null }, campaigns: [],
  });
  const pick = (ip, keys) => Object.fromEntries(keys.map((k) => [k, roll.byIp.get(ip)[k]]));
  const K = ["anomalies", "level", "score", "patterns_not_flagged", "routine_only", "approved", "blocked", "blocked_share", "baseline", "rare_peer", "campaigns", "external"];
  assert.deepEqual(pick("10.0.0.2", K), { anomalies: 0, level: null, score: null, patterns_not_flagged: ["vertical_scanning"], routine_only: false,
    approved: true, blocked: 0, blocked_share: 0, baseline: { class: "thin_history", sessions: 1, known_net: true, last_seen: D0 - 200 },
    rare_peer: false, campaigns: [], external: false });
  assert.deepEqual(pick("10.0.0.3", K).baseline, { class: "new_in_known_net", sessions: 0, known_net: true, last_seen: null });
  assert.deepEqual([pick("10.0.0.3", K).routine_only, pick("10.0.0.3", K).rare_peer], [true, true]);
  assert.deepEqual(pick("10.0.5.4", K), { anomalies: 0, level: null, score: null, patterns_not_flagged: ["broad_discovery"], routine_only: false,
    approved: false, blocked: 1, blocked_share: 0.143, baseline: { class: "new", sessions: 0, known_net: false, last_seen: null },
    rare_peer: false, campaigns: [], external: false });
  // F: the worst level and the highest score of its two anomalies; first flagged = the start of the first anomaly (SF, not SF2),
  // and it looked normal from its first session (SF0, day 0) until then: a day and 5,000 s
  assert.deepEqual(pick("10.0.0.6", [...K, "permitted_after_block", "exec", "sessions", "outliers", "flows", "first", "last", "active_s", "days",
                                     "first_flagged", "normal_for_s"]), { anomalies: 2, level: "likely", score: 9,
    patterns_not_flagged: [], routine_only: false, approved: false, blocked: 4, blocked_share: 0.19,
    baseline: { class: "returning", sessions: 4, known_net: true, last_seen: D0 - 50 }, rare_peer: false, campaigns: ["R1"], external: false,
    permitted_after_block: { sessions: 0, flows: 0, services: [] }, exec: { likely_scripted: 1, consistent_with_interactive: 0, mixed_unknown: 1 },
    sessions: 3, outliers: 2, flows: 5 + 10 + 6, first: D0 + 2000, last: D0 + DAY + 9800, active_s: 100 + 2000 + 300, days: 2,
    first_flagged: D0 + DAY + 7000, normal_for_s: DAY + 5000 });
  assert.ok(roll.byIp.get("10.0.0.6").normal_for_s > 0);
  // an external source with a baseline of internal source IPs: outside its scope, never "new"
  assert.deepEqual(pick("198.51.100.7", ["external", "baseline", "peers_int", "permitted", "blocked"]),
    { external: true, baseline: { class: "out_of_scope", sessions: 0, known_net: false, last_seen: null }, peers_int: 1, permitted: 1, blocked: 3 });
  assert.deepEqual(pick("10.0.0.8", ["anomalies", "outliers", "clusters", "level", "score", "patterns", "rare_peer_flagged", "sent_ext"]),
    { anomalies: 1, outliers: 0, clusters: 1, level: "possible", score: 2, patterns: [], rare_peer_flagged: false, sent_ext: 30 });
  // the default order: level, score, ..., then the address in numeric order
  // flagged by level and score (F, A, H), then E (a not-flagged pattern that leads), then by flows (B 12, C 9, G 4)
  assert.deepEqual(roll.rows.map((r) => r.ip), ["10.0.0.6", "10.0.0.1", "10.0.0.8", "10.0.5.4", "10.0.0.2", "10.0.0.3", "198.51.100.7"]);
  assert.deepEqual(roll.window, { from: D0 + 600, to: D0 + DAY + 9800 });
  // a run made before 0.5.0: no pattern or baseline record, so "not computed", never empty
  const old = threatRollup({ ...run, patterns: undefined, source_baseline: undefined, source_baseline_params: undefined }, aggs, makeConfig());
  assert.deepEqual([old.byIp.get("10.0.0.2").patterns_not_flagged, old.byIp.get("10.0.0.2").baseline], [null, null]);
  assert.ok(S.S1);
});

test("threats: the nine tiles (2.2) on hand-built aggregates, by scope; tile 8 leaves out routine-only and approved sources", () => {
  const { run, aggs } = handRun();
  const roll = threatRollup(run, aggs, makeConfig());
  const s = summaryOf(roll, run, "all");
  assert.deepEqual(s.tiles, {
    sources: { value: 7, external: 1, contact_only: 0 },
    likely_suspected: { value: 2, likely: 1, suspected: 1, possible: 1, flagged: 3 },
    new: { value: 2, new: 1, new_in_known_net: 1, returning: 3, thin_history: 1, out_of_scope: 1 },
    flows: { value: 34 + 12 + 9 + 7 + 21 + 4 + 3, after_window: 5, at_least: true },
    blocked_share: { value: 0.1778, blocked: 8 + 1 + 4 + 3 },
    // A and F are likely or suspected with blocked flows; only A then had a new permitted service in the same session
    likely_suspected_blocked: { value: 2, permitted_after_block: 1 },
    intel: { value: null, reason: "off" },
    // never flagged with a pattern: B (approved), C (routine only), E (counted); A's routine match is in a flagged source
    patterns_not_flagged: { value: 1, routine: 1, approved: 1 },
    // flagged with a rare external peer in a flagged session: A; never flagged with one: C
    rare_peers: { value: 1, unflagged: 1 },
  });
  assert.deepEqual(s.notes, { filtered: null, learned: 0, sources: "all", sources_mixed: false, baseline_sources: "internal", has_external: true, scope: "all",
                              default_scope: "all" });
  const int = summaryOf(roll, run, "internal").tiles;
  assert.deepEqual([int.sources, int.new.out_of_scope, int.blocked_share.blocked], [{ value: 6, external: 0, contact_only: 0 }, 0, 13]);
  const ext = summaryOf(roll, run, "external").tiles;
  assert.deepEqual([ext.sources.value, ext.likely_suspected.value, ext.new, ext.patterns_not_flagged.value],
    [1, 0, { value: 0, new: 0, new_in_known_net: 0, returning: 0, thin_history: 0, out_of_scope: 1 }, 0]);
  assert.throws(() => summaryOf(roll, run, "outside"), /unknown scope/);
  // a run that loaded internal source IPs only: external ones were not loaded, which is not zero
  const intRun = { ...run, session_params: { ...run.session_params, sources: "internal" } };
  const intRoll = threatRollup(intRun, aggs.filter((g) => g.entity.startsWith("10.")), makeConfig());
  assert.equal(summaryOf(intRoll, intRun, "internal").tiles.sources.external, null);
  const notLoaded = summaryOf(intRoll, intRun, "external");
  assert.deepEqual(Object.values(notLoaded.tiles), Array(9).fill({ value: null, reason: "sources_internal" }));
  assert.deepEqual([notLoaded.series, notLoaded.change, notLoaded.notes.sources], [null, { shown: false, reason: "sources_internal" }, "internal"]);
  // tile 8 follows the recorded approval: B's session not approved makes B count
  const res = run.results.map((r) => (r.entity === "10.0.0.2" ? { ...r, approved: undefined } : r));
  assert.deepEqual(summaryOf(threatRollup({ ...run, results: res }, aggs, makeConfig()), run).tiles.patterns_not_flagged, { value: 2, routine: 1, approved: 0 });
  // runs made before 0.5.0 (no pattern or baseline record) and before 0.4.0 (format 1): "-" with the reason, never 0
  const r050 = { ...run, patterns: undefined, source_baseline: undefined, source_baseline_params: undefined };
  const t050 = summaryOf(threatRollup(r050, aggs, makeConfig()), r050).tiles;
  assert.deepEqual([t050.new, t050.patterns_not_flagged, t050.intel], [{ value: null, reason: "before_050" }, { value: null, reason: "before_050" },
    { value: null, reason: "before_050" }]);
  const r040 = { ...r050, format_version: undefined };
  const t040 = summaryOf(threatRollup(r040, aggs, makeConfig()), r040).tiles;
  assert.deepEqual([t040.new.reason, t040.patterns_not_flagged.reason, t040.likely_suspected.reason, t040.likely_suspected_blocked.reason],
    ["before_040", "before_040", "before_040", "before_040"]);
  // no blocked flow at all: the share is 0, a number
  const none = aggs.map((g) => ({ ...g, edges: g.edges.map((e) => ({ ...e, blocked: 0 })) }));
  assert.deepEqual(summaryOf(threatRollup(run, none, makeConfig()), run).tiles.blocked_share, { value: 0, blocked: 0 });
});

test("threats: threat-intel hits (run.intel) give each source's rank, contact-only rows and tile 7", () => {
  const { run, aggs } = handRun();
  const hit = (addr, peer, dir, usable, outcome, more = {}) => ({ addr, peer, dir, usable, outcome, flows: 3, blocked: outcome === "permitted" ? 0 : 3,
    sent: 10, rcvd: 0, first: D0 + 100, last: D0 + 200, window: "range", sessions: [], ...more });
  const intel = { v: 1, sources: [{ key: "typed", status: "ok" }, { key: "builtin", status: "off" }], contacts: { status: "ok" },
    common: { "203.0.113.5": [3, 2] },
    hits: [hit("203.0.113.77", "10.0.0.16", "out", true, "permitted"), hit("203.0.113.78", "10.0.0.2", "out", true, "attempted"),
           hit("203.0.113.5", "10.0.0.1", "out", false, "permitted", { common: true, window: "both" }),
           hit("198.51.100.7", "10.0.0.23", "in", true, "attempted")] };
  const r = { ...run, intel };
  const roll = threatRollup(r, aggs, makeConfig());
  const rank = (ip) => roll.byIp.get(ip).intel.rank;
  assert.deepEqual(["10.0.0.16", "10.0.0.2", "10.0.0.1", "198.51.100.7", "10.0.0.6"].map(rank), [3, 2, 1, 2, 0]);
  const co = roll.byIp.get("10.0.0.16");
  assert.deepEqual([co.contact_only, co.sessions, co.flows, co.blocked, co.level, co.baseline, co.intel.coverage], [true, 0, 0, null, null, null, "whole_load"]);
  const t = summaryOf(roll, r, "all").tiles;
  assert.deepEqual(t.intel, { value: 1, attempted: 1, listed_sources: 1, common: 1, coverage: "whole_load" });
  assert.deepEqual(t.sources, { value: 7, external: 1, contact_only: 1 });
  // every source on is off: "off"; on but none answered: "-"
  assert.deepEqual(summaryOf(threatRollup({ ...r, intel: { ...intel, sources: [{ status: "off" }] } }, aggs, makeConfig()), r).tiles.intel, { value: null, reason: "off" });
  assert.deepEqual(summaryOf(threatRollup({ ...r, intel: { ...intel, sources: [{ status: "not_available" }] } }, aggs, makeConfig()), r).tiles.intel,
    { value: null, reason: "not_answered" });
  // the Intel show option: rank >= 2; Listed, not usable: rank 1
  assert.deepEqual(filterSources(roll.rows, { show: "intel" }).map((x) => x.ip).sort(), ["10.0.0.16", "10.0.0.2", "198.51.100.7"]);
  assert.deepEqual(filterSources(roll.rows, { show: "listed_not_usable" }).map((x) => x.ip), ["10.0.0.1"]);
  // the second table: every listed address with the sum of its hits, usable first
  const ad = addressRows(roll, r, "all");
  assert.deepEqual(ad.rows.slice(0, 3).map((x) => [x.address, x.reasons, x.direction, x.window]), [
    ["198.51.100.7", ["listed"], "in", "range"], ["203.0.113.77", ["listed"], "out", "range"], ["203.0.113.78", ["listed"], "out", "range"]]);
  assert.deepEqual(ad.rows.find((x) => x.address === "203.0.113.5").reasons, ["listed", "common", "rare_external_peer", "beacon", "upload"]);
  assert.deepEqual(addressHits(roll, r, "203.0.113.5").map((h) => [h.peer, h.dir, h.window]), [["10.0.0.1", "out", "both"], ["10.0.0.8", "out", "analysed"]]);
});

test("threats: the change rule (3.12) - whole UTC days only, halves of whole days, the middle day of an odd count in neither", () => {
  const H = 3600;
  assert.equal(changeHalves(D0 + 13 * H, D0 + DAY + 13 * H + 300), null, "-24h@h");
  assert.equal(changeHalves(D0 + 12 * H, D0 + 12 * H + 1.9 * DAY), null, "1.9 days: one whole day");
  assert.deepEqual(changeHalves(D0, D0 + 2 * DAY), { days: 2, a: [D0, D0 + DAY], b: [D0 + DAY, D0 + 2 * DAY] });
  assert.deepEqual(changeHalves(D0, D0 + 3 * DAY), { days: 3, a: [D0, D0 + DAY], b: [D0 + 2 * DAY, D0 + 3 * DAY] });
  assert.deepEqual(changeHalves(D0 + 12 * H, D0 + 3 * DAY), { days: 2, a: [D0 + DAY, D0 + 2 * DAY], b: [D0 + 2 * DAY, D0 + 3 * DAY] });
  assert.deepEqual(changeHalves(D0 + 5, D0 + 7 * DAY), { days: 6, a: [D0 + DAY, D0 + 4 * DAY], b: [D0 + 4 * DAY, D0 + 7 * DAY] });
  assert.deepEqual(changeHalves(D0, D0 + 7 * DAY), { days: 7, a: [D0, D0 + 3 * DAY], b: [D0 + 4 * DAY, D0 + 7 * DAY] });
  assert.equal(seriesUnit(D0 + 13 * H, D0 + DAY + 13 * H), 3600);
  assert.equal(seriesUnit(D0, D0 + 2 * DAY), DAY);

  // runs: one session per (source, day) given as [ip, day offset in hours, flows, level or null]
  const runOf = (sessions, { from, to, over = {} } = {}) => {
    const aggs = [], anomalies = [], results = [];
    for (const [ip, h, flows, level] of sessions) {
      const g = agg(ip, D0 + h * H, D0 + h * H + 600, [edge("10.9.9.9", "445/tcp", flows, 0, D0 + h * H)]);
      aggs.push(g);
      results.push(result(g, level ? { types: ["OUTLIER"] } : {}));
      if (level) anomalies.push(anomaly(g, { level, score: 5 }));
    }
    // the window's ends: sessions at exactly `from` and ending exactly at `to`
    if (from !== undefined) { const g = agg("10.0.0.250", from, from + 1, [edge("10.9.9.9", "445/tcp", 1, 0, from)]); aggs.push(g); results.push(result(g)); }
    if (to !== undefined) { const g = agg("10.0.0.251", to - 1, to, [edge("10.9.9.9", "445/tcp", 1, 0, to - 1)]); aggs.push(g); results.push(result(g)); }
    const run = { at: 2, format_version: 2, session_params: { internal_nets: makeConfig().internal_nets }, source: {}, anomalies, results, patterns: { v: 1 }, ...over };
    return summaryOf(threatRollup(run, aggs, makeConfig()), run, "all");
  };
  const ch = (s) => (s.change.shown ? [s.change.days, s.change.sources, s.change.likely_suspected, s.change.flows] : s.change.reason);
  const c = (a, b) => ({ a, b, diff: b - a, pct: a ? Math.round(((b - a) / a) * 100) : null });

  // -24h@h: no change line (an equal split would compare day with night)
  assert.equal(ch(runOf([["10.0.0.1", 13, 10, null], ["10.0.0.1", 30, 50, "likely"], ["10.0.0.2", 31, 5, null]])), "short");
  // 1.9 days, one whole day
  assert.equal(ch(runOf([["10.0.0.1", 12, 10, null], ["10.0.0.2", 40, 50, null], ["10.0.0.3", 56, 5, null]])), "short");
  // 2 whole days: 1 against 1 (the window's ends are sessions of 10.0.0.250 and .251)
  assert.deepEqual(ch(runOf([["10.0.0.1", 2, 10, null], ["10.0.0.2", 5, 20, "suspected"], ["10.0.0.1", 26, 30, "likely"], ["10.0.0.2", 27, 40, null],
                             ["10.0.0.3", 30, 50, null]], { from: D0, to: D0 + 2 * DAY })),
    [2, c(3, 4), c(1, 1), c(31, 121)]);
  // a filtered run: hidden
  assert.equal(ch(runOf([["10.0.0.1", 2, 10, null], ["10.0.0.1", 26, 30, null]], { from: D0, to: D0 + 2 * DAY,
                                                                              over: { source: { sourceIps: ["10.0.0.1"] } } })), "filtered");
  // 3 whole days: the middle day's sessions (10.0.0.9, 900 flows, likely) count on neither side
  assert.deepEqual(ch(runOf([["10.0.0.1", 2, 10, null], ["10.0.0.9", 30, 900, "likely"], ["10.0.0.9", 40, 900, "likely"], ["10.0.0.2", 50, 20, null],
                             ["10.0.0.3", 60, 30, "suspected"]], { from: D0, to: D0 + 3 * DAY })),
    [3, c(2, 3), c(0, 1), c(11, 51)]);
  // 2.5 days: the first half day is in neither side; the 2 whole days are compared
  assert.deepEqual(ch(runOf([["10.0.0.1", 13, 500, "likely"], ["10.0.0.2", 30, 10, null], ["10.0.0.3", 54, 20, null], ["10.0.0.4", 60, 30, null]],
                            { to: D0 + 3 * DAY })),
    [2, c(1, 3), c(0, 0), c(10, 51)]);
  // 7 days: days 0-2 against 4-6, day 3 in neither
  const week = [];
  for (let d = 0; d < 7; d++) week.push([`10.0.1.${d + 1}`, d * 24 + 10, 10 * (d + 1), d === 5 ? "suspected" : null]);
  assert.deepEqual(ch(runOf(week, { from: D0, to: D0 + 7 * DAY })), [7, c(4, 4), c(0, 1), c(1 + 10 + 20 + 30, 50 + 60 + 70 + 1)]);
  // a session crossing midnight counts on both days it touches
  assert.deepEqual(ch(runOf([["10.0.0.1", 23.95, 10, null]], { from: D0, to: D0 + 2 * DAY })), [2, c(2, 2), c(0, 0), c(11, 1)]);
});

test("threats: the activity series and a source panel's buckets", () => {
  const { run, aggs } = handRun();
  const s = summaryOf(threatRollup(run, aggs, makeConfig()), run, "all");
  assert.equal(s.series.unit, 3600);
  assert.equal(s.series.buckets.length, 27, "from D0 00:10 to D1 02:43: 27 hourly buckets");
  const at = (t) => s.series.buckets.find((b) => b.t === t);
  // 00:00-01:00: A (S1), G, H and F (SF0, not flagged) active; A's S1 is suspected
  assert.deepEqual(at(D0), { t: D0, sources: 4, likely_suspected: 1, flows: 24 + 4 + 3 + 5, blocked: 8 + 3 });
  // D1 01:00-02:00: E (01:23) and F (likely, from 01:56); F runs to 02:30, so it is active in the next hour, its flows counted at its start
  assert.deepEqual(at(D0 + DAY + 3600), { t: D0 + DAY + 3600, sources: 2, likely_suspected: 1, flows: 7 + 10, blocked: 1 + 4 });
  // D1 02:00-03:00: F's likely SF still runs; its possible SF2 starts at 02:38 (6 flows)
  assert.deepEqual(at(D0 + DAY + 7200), { t: D0 + DAY + 7200, sources: 1, likely_suspected: 1, flows: 6, blocked: 0 });
  assert.equal(s.series.buckets.reduce((x, b) => x + b.flows, 0), 90);
  assert.equal(s.change.reason, "short");

  assert.equal(panelStep(D0, D0 + 3600), 60);
  assert.equal(panelStep(D0, D0 + 399 * 60), 60);
  assert.equal(panelStep(D0, D0 + 400 * 60), 300, "401 one-minute buckets");
  assert.equal(panelStep(D0, D0 + 2 * DAY), 900);
  assert.equal(panelStep(D0, D0 + 30 * DAY), DAY);
  assert.equal(panelStep(D0, D0 + 1000 * DAY), 4 * DAY, "a day doubled until at most 400 buckets");
  const roll = threatRollup(run, aggs, makeConfig());
  const p = sourcePanel(roll, "10.0.0.1", { "10.0.0.1@20261201T001640Z": { label: "true_positive" }, other: { label: "expected" } });
  assert.equal(p.activity.step, 300, "287 five-minute buckets over A's span");
  assert.deepEqual(p.activity.buckets.filter((b) => b.started || b.active).map((b) => [b.t - D0, b.started, b.active, b.flagged, b.flows, b.blocked]),
    [[900, 1, 1, 1, 24, 8], [1200, 0, 1, 1, 0, 0], [1500, 0, 1, 1, 0, 0], [DAY, 1, 1, 0, 10, 0], [DAY + 300, 0, 1, 0, 0, 0]]);
  assert.deepEqual(p.sessions.map((x) => [x.start - D0, x.flagged, x.level, x.patterns]), [
    [1000, true, "suspected", ["lateral_movement", "horizontal_scanning"]], [DAY + 100, false, null, ["horizontal_scanning", "management_service_access"]]]);
  assert.deepEqual(p.clusters, [{ id: "C1", hosts: ["10.0.0.1", "10.0.0.8"] }]);
  assert.deepEqual(p.top_destinations.map((d) => [d.dst, d.flows]), [["10.0.0.9", 14], ["203.0.113.5", 6], ["10.0.0.10", 5], ["10.0.0.11", 5],
    ["10.0.0.12", 4]]);
  assert.deepEqual(p.top_services, [{ service: "445/tcp", flows: 16 }, { service: "443/tcp", flows: 10 }, { service: "3389/tcp", flows: 8 }]);
  assert.deepEqual(p.dispositions, { true_positive: 1, false_positive: 0, expected: 0, unknown: 0 });
  assert.equal(sourcePanel(roll, "10.99.0.1"), null);
});

test("threats: Show options, search text, chips, header sort (ties keep the default order), the second table", () => {
  const { run, aggs } = handRun();
  const roll = threatRollup(run, aggs, makeConfig());
  const ips = (rows) => rows.map((r) => r.ip);
  const f = (o) => ips(filterSources(roll.rows, o));
  assert.deepEqual(f({}), ["10.0.0.6", "10.0.0.1", "10.0.0.8"], "default: flagged or intel");
  assert.deepEqual(f({ show: "likely_suspected" }), ["10.0.0.6", "10.0.0.1"]);
  assert.deepEqual(f({ show: "patterns_not_flagged" }), ["10.0.5.4"]);
  assert.deepEqual(f({ show: "new" }).sort(), ["10.0.0.3", "10.0.5.4"]);
  assert.deepEqual(f({ show: "external" }), ["198.51.100.7"]);
  assert.equal(f({ show: "all" }).length, 7);
  assert.deepEqual(f({ show: "all", scope: "internal" }).length, 6);
  assert.deepEqual(f({ show: "all", scope: "external" }), ["198.51.100.7"]);
  assert.deepEqual(f({ show: "all", q: "10.0.0.0/30" }).sort(), ["10.0.0.1", "10.0.0.2", "10.0.0.3"]);
  assert.deepEqual(f({ show: "all", q: "10.0.5.4" }), ["10.0.5.4"]);
  assert.deepEqual(f({ show: "all", q: "T1046" }).sort(), ["10.0.0.1", "10.0.0.2", "10.0.5.4"], "an ATT&CK id: scanning and discovery, flagged or not");
  assert.deepEqual(f({ show: "all", q: "vertical" }), ["10.0.0.2"]);
  assert.deepEqual(f({ show: "all", q: "c1" }), ["10.0.0.1", "10.0.0.8"]);
  assert.deepEqual(f({ show: "all", q: "R1" }), ["10.0.0.6"]);
  assert.deepEqual(f({ show: "all", q: "periodic_beacon" }), ["10.0.0.8"]);
  assert.deepEqual(f({ show: "all", chips: [{ kind: "pattern", key: "management_service_access" }] }).sort(), ["10.0.0.1", "10.0.0.3"], "the routine pattern too");
  assert.deepEqual(f({ show: "all", chips: [{ kind: "campaign", id: "R1" }] }), ["10.0.0.6"]);
  assert.deepEqual(f({ show: "all", chips: [{ kind: "contacted", address: "203.0.113.5" }], contacted: (x) => contactedBy(roll, run, x) }),
    ["10.0.0.1", "10.0.0.8"]);
  assert.throws(() => filterSources(roll.rows, { show: "nope" }), /unknown show option/);
  assert.throws(() => filterSources(roll.rows, { chips: [{ kind: "nope" }] }), /unknown chip/);
  // header sort over every row; ties keep the default order; nulls last both ways
  assert.deepEqual(ips(sortSources(roll.rows, "ip", "asc")), ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.6", "10.0.0.8", "10.0.5.4", "198.51.100.7"]);
  assert.deepEqual(ips(sortSources(roll.rows, "level", "asc")).slice(0, 3), ["10.0.0.8", "10.0.0.1", "10.0.0.6"]);
  assert.deepEqual(ips(sortSources(roll.rows, "level", "asc")).slice(3), ips(roll.rows).slice(3), "not flagged last, in the default order");
  assert.deepEqual(ips(sortSources(roll.rows, "flows", "desc")), ["10.0.0.1", "10.0.0.6", "10.0.0.2", "10.0.0.3", "10.0.5.4", "198.51.100.7", "10.0.0.8"]);
  assert.deepEqual(ips(sortSources(roll.rows, "baseline", "desc")), ["10.0.5.4", "10.0.0.3", "10.0.0.2", "10.0.0.6", "10.0.0.1", "10.0.0.8", "198.51.100.7"]);
  assert.deepEqual(ips(sortSources(roll.rows, "blocked_share", "asc")), ["10.0.0.8", "10.0.0.2", "10.0.0.3", "10.0.5.4", "10.0.0.6", "10.0.0.1", "198.51.100.7"],
    "the three at 0 in the default order");
  assert.throws(() => sortSources(roll.rows, "nope"), /unknown sort/);
  assert.equal(defaultOrder(roll.byIp.get("10.0.0.6"), roll.byIp.get("10.0.0.1")) < 0, true);
  assert.deepEqual(["::1", "10.0.0.10", "9.0.0.1", "x", "10.0.0.9"].sort(ipCompare), ["9.0.0.1", "10.0.0.9", "10.0.0.10", "::1", "x"]);

  // the second table: rare, beacon and upload addresses of anomalies, with the analysed figures over every session
  const ad = addressRows(roll, run, "all");
  assert.deepEqual(ad, { rows: [{ address: "203.0.113.5", reasons: ["rare_external_peer", "beacon", "upload"], usable: false, direction: "out", sources: 2,
    flagged_sources: 2, flows: 9, blocked: 0, sent: 5030, rcvd: 700, top_services: ["443/tcp x9"], first: D0 + 1000, last: D0 + 1160, window: "analysed" }],
    more: 0, total: 1 });
  assert.deepEqual(addressRows(roll, run, "external").rows, []);
  assert.deepEqual(addressHits(roll, run, "203.0.113.5").map((h) => [h.peer, h.outcome, h.flows, h.flagged, h.sessions.length]),
    [["10.0.0.1", "permitted", 6, true, 1], ["10.0.0.8", "permitted", 3, true, 1]]);
  // at most 2,000 rows built; "and N more"
  const many = Array.from({ length: ADDRESS_CAP + 37 }, (_, i) => `198.18.${Math.floor(i / 250)}.${i % 250}`);
  const big = { ...run, anomalies: [{ ...run.anomalies[0], signals: [{ kind: "rare_external_peer", details: many }] }] };
  const bad = addressRows(threatRollup(big, aggs, makeConfig()), big, "all");
  assert.deepEqual([bad.rows.length, bad.more, bad.total], [ADDRESS_CAP, 38, ADDRESS_CAP + 38]);
});

test("threats: the External columns' sorts (permitted, after a block, internal targets, services, first seen; WP3b) - each in the order of its figure, ties in the default order, rows without the figure last both ways", () => {
  const { run, aggs } = handRun();
  // a contact-only row (10.0.0.16: a listed contact outside an analysed session) has none of these figures
  const hit = { addr: "203.0.113.77", peer: "10.0.0.16", dir: "out", usable: true, outcome: "permitted", flows: 3, blocked: 0, sent: 10, rcvd: 0,
    first: D0 + 100, last: D0 + 200, window: "range", sessions: [] };
  const r = { ...run, intel: { v: 1, sources: [{ key: "typed", status: "ok" }], contacts: { status: "ok" }, hits: [hit] } };
  const roll = threatRollup(r, aggs, makeConfig());
  const ips = (rows) => rows.map((x) => x.ip);
  // the default order: the flagged by level, the contact-only row by its intel rank, 10.0.5.4 by its leading not-flagged
  // pattern, then by analysed flows
  assert.deepEqual(ips(roll.rows), ["10.0.0.6", "10.0.0.1", "10.0.0.8", "10.0.0.16", "10.0.5.4", "10.0.0.2", "10.0.0.3", "198.51.100.7"]);
  // the figures (hand-counted from handRun's edges): permitted = flows - blocked; internal targets; services; first start;
  // permitted after a block (10.0.0.1: 3389/tcp after the fully blocked 445/tcp, 8 - 2 flows)
  const fig = (ip) => { const x = roll.byIp.get(ip); return [x.permitted, x.permitted_after_block?.flows ?? null, x.peers_int, x.services, x.first]; };
  assert.deepEqual(["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.5.4", "10.0.0.6", "198.51.100.7", "10.0.0.8"].map(fig), [
    [26, 6, 4, 3, D0 + 1000], [12, 0, 1, 1, D0 + 3600], [9, 0, 0, 1, D0 + 7200], [6, 0, 1, 1, D0 + DAY + 5000], [17, 0, 2, 2, D0 + 2000],
    [1, 0, 1, 1, D0 + 600], [3, 0, 0, 1, D0 + 1100]]);
  const want = {
    permitted: [["10.0.0.1", "10.0.0.6", "10.0.0.2", "10.0.0.3", "10.0.5.4", "10.0.0.8", "198.51.100.7"],
                ["198.51.100.7", "10.0.0.8", "10.0.5.4", "10.0.0.3", "10.0.0.2", "10.0.0.6", "10.0.0.1"]],
    // one source with flows after a block; the rest tie at 0 and keep the default order both ways
    after_block: [["10.0.0.1", "10.0.0.6", "10.0.0.8", "10.0.5.4", "10.0.0.2", "10.0.0.3", "198.51.100.7"],
                  ["10.0.0.6", "10.0.0.8", "10.0.5.4", "10.0.0.2", "10.0.0.3", "198.51.100.7", "10.0.0.1"]],
    targets: [["10.0.0.1", "10.0.0.6", "10.0.5.4", "10.0.0.2", "198.51.100.7", "10.0.0.8", "10.0.0.3"],
              ["10.0.0.8", "10.0.0.3", "10.0.5.4", "10.0.0.2", "198.51.100.7", "10.0.0.6", "10.0.0.1"]],
    services: [["10.0.0.1", "10.0.0.6", "10.0.0.8", "10.0.5.4", "10.0.0.2", "10.0.0.3", "198.51.100.7"],
               ["10.0.0.8", "10.0.5.4", "10.0.0.2", "10.0.0.3", "198.51.100.7", "10.0.0.6", "10.0.0.1"]],
    seen: [["10.0.5.4", "10.0.0.3", "10.0.0.2", "10.0.0.6", "10.0.0.8", "10.0.0.1", "198.51.100.7"],
           ["198.51.100.7", "10.0.0.1", "10.0.0.8", "10.0.0.6", "10.0.0.2", "10.0.0.3", "10.0.5.4"]],
  };
  for (const [key, [desc, asc]] of Object.entries(want)) {
    assert.deepEqual(ips(sortSources(roll.rows, key, "desc")), [...desc, "10.0.0.16"], `${key} desc`);
    assert.deepEqual(ips(sortSources(roll.rows, key, "asc")), [...asc, "10.0.0.16"], `${key} asc`);
  }
});

test("threats: the \"source IP\" chip keeps that one row (a source IP another view opened); a listed or rare address's hits follow the scope as its row counts them (an \"in\" hit in every scope)", () => {
  const { run, aggs } = handRun();
  const hit = (addr, peer, dir, more = {}) => ({ addr, peer, dir, usable: true, outcome: "permitted", flows: 3, blocked: 0, sent: 10, rcvd: 0,
    first: D0 + 100, last: D0 + 200, window: "range", sessions: [], ...more });
  // 203.0.113.5: rare peer, beacon and upload of internal source IPs, and listed: an out hit of the internal 10.0.0.1; an
  // out hit of the external source 198.51.100.7 too; 198.51.100.7 is itself a listed source that reached 10.0.0.23 (in)
  const r = { ...run, intel: { v: 1, sources: [{ key: "typed", status: "ok" }], contacts: { status: "ok" },
    hits: [hit("203.0.113.5", "10.0.0.1", "out", { window: "both" }), hit("203.0.113.5", "198.51.100.7", "out"), hit("198.51.100.7", "10.0.0.23", "in")] } };
  const roll = threatRollup(r, aggs, makeConfig());
  const ips = (rows) => rows.map((x) => x.ip);
  assert.deepEqual(ips(filterSources(roll.rows, { show: "all", chips: [{ kind: "source", ip: "10.0.5.4" }] })), ["10.0.5.4"]);
  assert.deepEqual(ips(filterSources(roll.rows, { show: "all", chips: [{ kind: "source", ip: "10.9.9.9" }] })), []);
  assert.throws(() => filterSources(roll.rows, { chips: [{ kind: "source" }] }), /unknown chip/);
  const peers = (address, scope) => addressHits(roll, r, address, scope).map((h) => `${h.peer} ${h.dir} ${h.window}`);
  assert.deepEqual(peers("203.0.113.5", "all"), ["10.0.0.1 out both", "198.51.100.7 out range", "10.0.0.8 out analysed"]);
  assert.deepEqual(peers("203.0.113.5", "internal"), ["10.0.0.1 out both", "10.0.0.8 out analysed"]);
  assert.deepEqual(peers("203.0.113.5", "external"), ["198.51.100.7 out range"]);
  assert.deepEqual(peers("203.0.113.5"), peers("203.0.113.5", "all"), "every source IP by default");
  // the row's hits are those of the scope too (addressRows: the out hits of source IPs in the scope)
  const rowPeers = (scope) => addressRows(roll, r, scope).rows.find((x) => x.address === "203.0.113.5")?.sources ?? 0;
  assert.deepEqual(["all", "internal", "external"].map(rowPeers), [2, 1, 1]);
  // the listed source's inbound hit: in every scope, as its row is
  for (const scope of ["all", "internal", "external"]) {
    assert.deepEqual(peers("198.51.100.7", scope), ["10.0.0.23 in range"], scope);
    assert.ok(addressRows(roll, r, scope).rows.some((x) => x.address === "198.51.100.7"), scope);
  }
});

test("threats: CSV cells are formula-escaped as the run export; the export holds every metric", () => {
  assert.deepEqual(["=cmd", "+1", "-x", "@a", "\tz", "a,b", 'q"q', -3, null, ["a", "b"]].map(csvCell),
    ["'=cmd", "'+1", "'-x", "'@a", "'\tz", '"a,b"', '"q""q"', "-3", "", "a|b"]);
  const { run, aggs } = handRun();
  const roll = threatRollup(run, aggs, makeConfig());
  const text = sourcesCsv(roll.rows.map((r) => ({ ...r, tags: { approved_source: null, asset_role: r.ip === "10.0.0.1" ? { role: "=jump host" } : null } })));
  const lines = text.split("\n");
  assert.equal(lines[0], SOURCE_CSV_COLUMNS.join(","));
  assert.equal(lines.length, 8);
  const row = Object.fromEntries(SOURCE_CSV_COLUMNS.map((c, i) => [c, lines.find((l) => l.startsWith("10.0.0.1,")).split(",")[i]]));
  assert.deepEqual([row.level, row.patterns, row.patterns_not_flagged, row.permitted_after_block_flows, row.baseline, row.first, row.asset_role],
    ["suspected", "horizontal_scanning|lateral_movement", "management_service_access", "6", "returning", "2026-12-01T00:16:40Z", "'=jump host"]);
});

test("threats: new vs baseline (3.11) - classes and the out-of-scope rule", () => {
  const p = new ProfileStore();
  const upd = (ip, start) => p.update({ entity: ip, start, end: start + 10, edges: [] });
  for (let i = 0; i < 3; i++) upd("10.1.1.1", D0 + i);
  upd("10.1.1.2", D0 + 50);
  upd("fd00::1", D0 + 60);
  const sb = sourceBaselineOf(["10.1.1.1", "10.1.1.2", "10.1.1.3", "10.1.2.3", "fd00::2", "10.1.1.1"], p);
  assert.deepEqual(sb, { "10.1.1.1": [3, 1, D0 + 12], "10.1.1.2": [1, 1, D0 + 60], "10.1.1.3": [0, 1, null], "10.1.2.3": [0, 0, null], "fd00::2": [0, 1, null] });
  assert.deepEqual(Object.values(sb).map((r) => baselineClass(r, 3)), ["returning", "thin_history", "new_in_known_net", "new", "new_in_known_net"]);
  assert.equal(baselineClass([1, 0, null], 0), "returning", "min_history 0: one session is history");
  assert.equal(baselineClass([0, 1, null], 3, true), "out_of_scope");
  assert.equal(baselineClass(undefined, 3), null);
});

test("threats: search text - a complete address matches by value however it is written; IPv6 text ending in :: is also a prefix", () => {
  const rows = ["fd00::5", "fd00::6", "2001:db8::7", "fd00:0:0:0:0:0:0:9", "10.0.0.1", "10.0.0.12"].map((ip) => ({
    ip, address: ip, patterns: [], patterns_not_flagged: [], signals: [], cluster_ids: [], campaigns: [], reasons: [] }));
  const bySource = (q) => rows.filter(sourceSearch(q)).map((r) => r.ip);
  const byAddress = (q) => rows.filter(addressSearch(q)).map((r) => r.address);
  for (const find of [bySource, byAddress]) {
    assert.deepEqual(find("fd00:0:0:0:0:0:0:5"), ["fd00::5"], "an expanded spelling finds the compressed row");
    assert.deepEqual(find("fd00::9"), ["fd00:0:0:0:0:0:0:9"], "and the reverse");
    assert.deepEqual(find("FD00::5"), ["fd00::5"]);
    assert.deepEqual(find("fd00::"), ["fd00::5", "fd00::6"], "a prefix ending in :: (a complete address too)");
    assert.deepEqual(find("2001:db8::"), ["2001:db8::7"]);
    assert.deepEqual(find("fd00:"), ["fd00::5", "fd00::6", "fd00:0:0:0:0:0:0:9"], "other text: part of the address text");
    assert.deepEqual(find("10.0.0.1"), ["10.0.0.1"], "a complete IPv4 address is that address, not 10.0.0.12");
    assert.deepEqual(find("10.0.0.1/31"), ["10.0.0.1"]);
    assert.deepEqual(find("fd00::/16"), ["fd00::5", "fd00::6", "fd00:0:0:0:0:0:0:9"]);
  }
});

test("threats: a served row's tags are judged on the UTC day its last session started, as the engine judges approval", async () => {
  // A: its last session starts on the approved entry's expiry day (2026-12-01 23:55) and runs past midnight: approved
  // B: a session on the expiry day, then one that starts the next day: no longer approved
  const g1 = agg("10.0.0.1", D0 + 3600, D0 + 3700, [edge("10.0.0.9", "445/tcp", 6, 0, D0 + 3600)]);
  const g2 = agg("10.0.0.1", D0 + DAY - 300, D0 + DAY + 300, [edge("10.0.0.9", "445/tcp", 6, 0, D0 + DAY - 300)]);
  const b1 = agg("10.0.0.2", D0 + 7200, D0 + 7300, [edge("10.0.0.9", "445/tcp", 6, 0, D0 + 7200)]);
  const b2 = agg("10.0.0.2", D0 + DAY + 3600, D0 + DAY + 3700, [edge("10.0.0.9", "445/tcp", 6, 0, D0 + DAY + 3600)]);
  const aggs = [g2, b2, g1, b1];
  const run = { at: 5, format_version: 2, session_params: { internal_nets: makeConfig().internal_nets }, source: { kind: "files" }, anomalies: [],
                results: aggs.map((g) => result(g)), patterns: { v: 1 } };
  const entry = { cidr: "10.0.0.0/30", purpose: "scanner", owner: "secops", expires: "2026-12-01" };
  const cfg = makeConfig({ approved_sources: [entry] });
  const roll = threatRollup(run, aggs, cfg);
  const tag = (ip, c = cfg) => tagsOf(roll.byIp.get(ip), c, roll).approved_source;
  assert.deepEqual([approvedOnDay(cfg, "10.0.0.1", g2.start), approvedOnDay(cfg, "10.0.0.2", b2.start)], [true, false], "the engine's rule");
  assert.deepEqual(tag("10.0.0.1"), { ...entry, expired: false });
  assert.equal(tag("10.0.0.2"), null);
  assert.equal(tag("10.0.0.1", makeConfig({ approved_sources: [{ ...entry, expires: "2026-11-30" }] })), null, "expired the day before");
  // through the worker: the served page
  const h = new EngineHost(() => {});
  await h.call("init", { dbName: `threats-tags-${dbn++}` });
  await h.call("setConfig", { cfg: { approved_sources: [entry] } });
  h.run = run; h.runAggs = new Map(aggs.map((g) => [g.session_id, g]));
  const served = (await h.call("threatSources", { show: "all", sort: "ip", dir: "asc" })).rows;
  assert.deepEqual(served.map((r) => [r.ip, r.tags.approved_source?.cidr ?? null]), [["10.0.0.1", "10.0.0.0/30"], ["10.0.0.2", null]]);
});

test("threats: the change counts whole UTC days with the run's idle gap (at most an hour) allowed missing at each end", () => {
  const H = 3600;
  // the spec's rule with no slack; the run's slack for data that starts just after its first midnight and ends just before its last
  assert.equal(changeHalves(D0 + 5, D0 + 2 * DAY - 10), null);
  assert.deepEqual(changeHalves(D0 + 5, D0 + 2 * DAY - 10, 1800), { days: 2, a: [D0, D0 + DAY], b: [D0 + DAY, D0 + 2 * DAY] });
  assert.deepEqual(changeHalves(D0 + 5, D0 + 4 * DAY - 10, 1800), { days: 4, a: [D0, D0 + 2 * DAY], b: [D0 + 2 * DAY, D0 + 4 * DAY] });
  assert.deepEqual(wholeDays(D0 + 5, D0 + DAY - 10, 1800), { first: D0 / DAY, end: D0 / DAY + 1, n: 1 });
  // no 24-hour window ever holds 2 whole days, even with an hour missing at each end
  assert.equal(changeHalves(D0 + 13 * H, D0 + DAY + 13 * H + 300, 3600), null, "-24h@h at 13:05");
  assert.equal(changeHalves(D0 + 23 * H, D0 + DAY + 23 * H + 3000, 3600), null, "-24h@h at 23:50");
  assert.equal(changeHalves(D0 + 2400, D0 + 2 * DAY + 2100, 1800), null, "data from 00:40 to 00:35 two days later: one whole day");
  assert.deepEqual([changeSlack({ session_params: { idle_gap: 1800 } }), changeSlack({}, { idle_gap: 900 }), changeSlack({ session_params: { idle_gap: 7200 } }),
                    changeSlack({}, {})], [1800, 900, 3600, 0]);
  // through summaryOf: the slack is the run's idle gap
  const runOf = (from, to, over = {}) => {
    const a = agg("10.0.0.1", from, from + 300, [edge("10.9.9.9", "445/tcp", 5, 0, from)]);
    const b = agg("10.0.0.2", to - 300, to, [edge("10.9.9.9", "445/tcp", 7, 0, to - 300)]);
    const run = { at: 3, format_version: 2, session_params: { internal_nets: makeConfig().internal_nets, idle_gap: 1800 }, source: {}, anomalies: [],
                  results: [result(a), result(b)], patterns: { v: 1 }, ...over };
    return summaryOf(threatRollup(run, [a, b], makeConfig()), run, "all").change;
  };
  const c = (a, b) => ({ a, b, diff: b - a, pct: a ? Math.round(((b - a) / a) * 100) : null });
  assert.deepEqual(runOf(D0 + 5, D0 + 2 * DAY - 10), { shown: true, days: 2, a: [D0, D0 + DAY], b: [D0 + DAY, D0 + 2 * DAY], sources: c(1, 1),
    likely_suspected: c(0, 0), flows: c(5, 7), slack_s: 1800 }, "a -2d@d .. @d search");
  assert.deepEqual(runOf(D0 + 5, D0 + DAY - 10), { shown: false, reason: "short", whole_days: 1, slack_s: 1800 }, "a -1d@d .. @d search");
  const nets = makeConfig().internal_nets;
  assert.deepEqual(runOf(D0 + 5, D0 + 2 * DAY - 10, { session_params: { internal_nets: nets, idle_gap: 4 } }),
    { shown: false, reason: "short", whole_days: 0, slack_s: 4 }, "the run's own idle gap: 4 s");
  assert.deepEqual(runOf(D0 + 5, D0 + 2 * DAY - 10, { source: { sourceIps: ["10.0.0.1"] } }), { shown: false, reason: "filtered", whole_days: 2, slack_s: 1800 });
});

test("threats: a run of files cut in different ways (session_cuts) - external source IPs that one way loaded are counted, not '-'", () => {
  const { run, aggs } = handRun();
  const nets = run.session_params.internal_nets;
  // one file cut with Sources "internal", one with "all"; session_params then holds the settings of the load (internal)
  const mixed = { ...run, session_params: { internal_nets: nets, sources: "internal" },
                  session_cuts: [{ internal_nets: nets, sources: "internal" }, { internal_nets: nets, sources: "all" }] };
  const roll = threatRollup(mixed, aggs, makeConfig());
  const ext = summaryOf(roll, mixed, "external"), all = summaryOf(roll, mixed, "all");
  assert.deepEqual([ext.tiles.sources, ext.tiles.blocked_share, all.tiles.sources], [{ value: 1, external: 1, contact_only: 0 }, { value: 0.75, blocked: 3 },
    { value: 7, external: 1, contact_only: 0 }]);
  assert.deepEqual([all.notes.sources, all.notes.sources_mixed, all.notes.default_scope], ["all", true, "all"]);
  // a way with Sources "all" that found no external source IP: loaded, and none (0, not "-")
  const intRows = aggs.filter((g) => g.entity.startsWith("10."));
  const noneFound = summaryOf(threatRollup(mixed, intRows, makeConfig()), mixed, "external");
  assert.deepEqual([noneFound.tiles.sources, noneFound.notes.sources_mixed], [{ value: 0, external: 0, contact_only: 0 }, true]);
  // every way internal: external source IPs were not loaded
  const internalOnly = { ...mixed, session_cuts: [{ internal_nets: nets, sources: "internal" }, { internal_nets: nets, sources: "internal", idle_gap: 900 }] };
  const notLoaded = summaryOf(threatRollup(internalOnly, intRows, makeConfig()), internalOnly, "external");
  assert.deepEqual([notLoaded.tiles.sources, notLoaded.notes.sources, notLoaded.notes.sources_mixed], [{ value: null, reason: "sources_internal" }, "internal", false]);
});

test("threats: the run's listed addresses are read in one place (listedSetOf), for the Destinations filter word too", async () => {
  assert.deepEqual([...listedSetOf({ intel: { listed: { "203.0.113.5": [0], "198.51.100.7": [1, 2] } } })], ["203.0.113.5", "198.51.100.7"]);
  assert.deepEqual([...listedSetOf({ intel: { listed: ["203.0.113.5", 7] } })], ["203.0.113.5"]);
  assert.deepEqual([...listedSetOf({ intel: {} })], []);
  assert.deepEqual([...listedSetOf(null)], []);
  // the worker's Destinations view: "listed" keeps the pairs with a listed destination (or source)
  const h = new EngineHost(() => {});
  await h.call("init", { dbName: `threats-listed-${dbn++}` });
  const g = agg("10.0.0.1", D0 + 100, D0 + 400, [edge("203.0.113.5", "443/tcp", 6, 0, D0 + 100), edge("10.0.0.9", "445/tcp", 6, 0, D0 + 120)]);
  h.run = { at: 7, format_version: 2, session_params: {}, source: {}, anomalies: [], results: [result(g)], intel: { listed: { "203.0.113.5": [0] } } };
  h.runAggs = new Map([[g.session_id, g]]);
  assert.deepEqual((await h.call("destinations", { kind: "pair", q: "listed" })).rows.map((r) => [r.src, r.dst]), [["10.0.0.1", "203.0.113.5"]]);
  h.run = { ...h.run, at: 8, intel: undefined };
  assert.deepEqual((await h.call("destinations", { kind: "pair", q: "listed" })).rows, [], "no threat intel: nothing is listed");
});

// ---- through the worker ----

const file = (p) => { const b = readFileSync(p); return { name: p.split("/").pop(), data: b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) }; };
const dataset = (aggs) => ({ aggs, summary: { sessions: aggs.length, hosts: new Set(aggs.map((a) => a.entity)).size, from: aggs[0]?.start,
  to: aggs.at(-1)?.start, source: { kind: "files", flows: 1 } } });
let dbn = 0;
const newHost = async () => { const h = new EngineHost(() => {}); await h.call("init", { dbName: `threats-${dbn++}` }); return h; };
const peers = (ip, start, list, blocked = 0) => agg(ip, start, start + 300, list.map(([dst, svc], i) => edge(dst, svc, 6, blocked, start + i)));

test("threats: source_baseline is recorded before learning - after Analyse and learn the classes are those of Analyse", async () => {
  // a baseline of 10.2.0.1 (3 days) and 10.2.0.2 (2 days); live: both and a new 10.2.0.9; nothing flags
  const base = [];
  for (let d = 0; d < 3; d++) base.push(peers("10.2.0.1", D0 + d * DAY + 3600, [["10.2.9.1", "445/tcp"], ["10.2.9.2", "389/tcp"]]));
  for (let d = 0; d < 2; d++) base.push(peers("10.2.0.2", D0 + d * DAY + 3700, [["10.2.9.1", "445/tcp"]]));
  const live = [peers("10.2.0.1", D0 + 4 * DAY, [["10.2.9.1", "445/tcp"]]), peers("10.2.0.2", D0 + 4 * DAY + 10, [["10.2.9.1", "445/tcp"]]),
                peers("10.2.0.9", D0 + 4 * DAY + 20, [["10.2.9.1", "445/tcp"]])];
  const runWith = async (learn) => {
    const h = await newHost();
    await h.call("setConfig", { cfg: { outlier_threshold: -1, cluster_min_hosts: 99 } });
    h.datasets.baseline = dataset(base);
    await h.call("buildBaseline", { mode: "replace" });
    h.datasets.live = dataset(live);
    const { run } = await h.call("detect", { learn });
    return { h, run };
  };
  const plain = await runWith(false), learned = await runWith(true);
  assert.equal(plain.run.anomalies.length, 0);
  assert.equal(learned.run.learned, 3, "every live session was learned");
  assert.deepEqual(learned.run.source_baseline, plain.run.source_baseline);
  assert.deepEqual(plain.run.source_baseline, { "10.2.0.1": [3, 1, D0 + 2 * DAY + 3600 + 300], "10.2.0.2": [2, 1, D0 + DAY + 3700 + 300], "10.2.0.9": [0, 1, null] });
  assert.deepEqual(plain.run.source_baseline_params, { sources: "internal", min_history: 3 });
  const classes = async (h) => Object.fromEntries((await h.call("threatSources", { show: "all" })).rows.map((r) => [r.ip, r.baseline.class]));
  const want = { "10.2.0.1": "returning", "10.2.0.2": "thin_history", "10.2.0.9": "new_in_known_net" };
  assert.deepEqual(await classes(plain.h), want);
  assert.deepEqual(await classes(learned.h), want);
  assert.equal((await learned.h.call("threatSummary", {})).tiles.new.value, 1);
  // a re-score compares with the baseline at re-score time: the learned sessions are in it now
  const { run: again } = await learned.h.call("detect", { rescore: true });
  assert.deepEqual(again.source_baseline["10.2.0.9"], [1, 1, D0 + 4 * DAY + 20 + 300]);
  assert.deepEqual(await classes(learned.h), { "10.2.0.1": "returning", "10.2.0.2": "returning", "10.2.0.9": "thin_history" });
});

test("threats: an external source is outside the scope of a baseline of internal source IPs, new against a Sources-all baseline", async () => {
  const base = [];
  for (let d = 0; d < 3; d++) base.push(peers("10.3.0.1", D0 + d * DAY + 3600, [["10.3.9.1", "445/tcp"]]));
  for (let d = 0; d < 3; d++) base.push(peers("198.51.100.1", D0 + d * DAY + 3650, [["10.3.9.1", "443/tcp"]]));
  const live = [peers("10.3.0.1", D0 + 4 * DAY, [["10.3.9.1", "445/tcp"]]), peers("198.51.100.1", D0 + 4 * DAY + 5, [["10.3.9.1", "443/tcp"]]),
                peers("198.51.100.2", D0 + 4 * DAY + 10, [["10.3.9.1", "443/tcp"]], 6)];
  const runWith = async (baselineSources) => {
    const h = await newHost();
    await h.call("setConfig", { cfg: { outlier_threshold: -1, cluster_min_hosts: 99, sources: baselineSources } });
    h.datasets.baseline = dataset(baselineSources === "all" ? base : base.filter((a) => a.entity.startsWith("10.")));
    await h.call("buildBaseline", { mode: "replace" });
    await h.call("setConfig", { cfg: { sources: "all" } });
    h.datasets.live = dataset(live);
    await h.call("detect", {});
    return h;
  };
  const view = async (h) => {
    const s = await h.call("threatSummary", {});
    const rows = (await h.call("threatSources", { show: "all" })).rows;
    return { scope: s.notes.default_scope, new: s.tiles.new, classes: Object.fromEntries(rows.map((r) => [r.ip, [r.external, r.baseline.class]])),
             ext: (await h.call("threatSummary", { scope: "external" })).tiles.sources.value };
  };
  const internalBase = await runWith("internal");
  assert.equal(internalBase.run.source_baseline_params.sources, "internal");
  assert.deepEqual(await view(internalBase), { scope: "all", new: { value: 0, new: 0, new_in_known_net: 0, returning: 1, thin_history: 0, out_of_scope: 2 },
    classes: { "10.3.0.1": [false, "returning"], "198.51.100.1": [true, "out_of_scope"], "198.51.100.2": [true, "out_of_scope"] }, ext: 2 });
  const allBase = await runWith("all");
  assert.equal(allBase.run.source_baseline_params.sources, "all");
  assert.deepEqual(await view(allBase), { scope: "all", new: { value: 1, new: 0, new_in_known_net: 1, returning: 2, thin_history: 0, out_of_scope: 0 },
    classes: { "10.3.0.1": [false, "returning"], "198.51.100.1": [true, "returning"], "198.51.100.2": [true, "new_in_known_net"] }, ext: 2 });
  // the external row's inbound figures: blocked and permitted flows, internal targets
  const ext = (await allBase.call("threatSource", { ip: "198.51.100.2" })).row;
  assert.deepEqual([ext.flows, ext.blocked, ext.permitted, ext.peers_int, ext.services], [6, 6, 0, 1, 1]);
});

test("threats: the worker's threat RPCs - quick calls, paging, the sort cache, tags per page, caches dropped with the run", async () => {
  for (const m of ["threatSummary", "threatSources", "threatSource", "threatAddresses", "threatAddress", "threatExport"]) assert.ok(QUICK_CALLS.has(m), m);
  const h = await newHost();
  await assert.rejects(h.call("threatSummary", {}), { message: "run a detection first" });
  const base = [], live = [];
  for (let d = 0; d < 3; d++) for (let s = 1; s <= 30; s++) base.push(peers(`10.4.0.${s}`, D0 + d * DAY + 3600 + s, [[`10.4.9.${s % 5}`, "445/tcp"]]));
  for (let s = 1; s <= 30; s++) live.push(peers(`10.4.0.${s}`, D0 + 4 * DAY + s, [[`10.4.9.${s % 5}`, "445/tcp"], ["203.0.113.9", "443/tcp"]].slice(0, s % 3 ? 1 : 2)));
  await h.call("setConfig", { cfg: { outlier_threshold: -1, cluster_min_hosts: 99, approved_sources: [{ cidr: "10.4.0.3/32", purpose: "scanner", owner: "secops" }],
                                     asset_roles: [{ cidr: "10.4.0.0/24", role: "workstations" }] } });
  h.datasets.baseline = dataset(base);
  await h.call("buildBaseline", { mode: "replace" });
  h.datasets.live = dataset(live);
  const { run } = await h.call("detect", {});
  // answered while a long operation runs
  h.busy = "detect";
  const s = await h.call("threatSummary", {});
  h.busy = null;
  assert.deepEqual([s.tiles.sources.value, s.tiles.likely_suspected.value, s.notes.default_scope], [30, 0, "internal"]);
  const empty = await h.call("threatSources", {});
  assert.deepEqual([empty.rows.length, empty.total], [0, 0], "no flagged source IP and no listed contact");
  const p1 = await h.call("threatSources", { show: "all", limit: 12 });
  const p2 = await h.call("threatSources", { show: "all", limit: 12, offset: 12 });
  const p3 = await h.call("threatSources", { show: "all", limit: 12, offset: 24 });
  assert.deepEqual([p1.total, p1.rows.length, p2.rows.length, p3.rows.length, p3.offset], [30, 12, 12, 6, 24]);
  assert.equal(new Set([...p1.rows, ...p2.rows, ...p3.rows].map((r) => r.ip)).size, 30);
  // the default order of unflagged rows: flows descending, then the address in numeric order
  assert.deepEqual(p1.rows.slice(0, 3).map((r) => r.ip), ["10.4.0.3", "10.4.0.6", "10.4.0.9"]);
  // tags (current Settings) on the served page only
  const r3 = p1.rows[0];
  assert.deepEqual(r3.tags, { approved_source: { cidr: "10.4.0.3/32", purpose: "scanner", owner: "secops", expires: "", expired: false },
                              asset_role: { cidr: "10.4.0.0/24", role: "workstations" } });
  assert.ok(!("tags" in h.threatCache.roll.byIp.get("10.4.0.3")), "the cached row carries no tags");
  assert.deepEqual(r3.dispositions, { true_positive: 0, false_positive: 0, expected: 0, unknown: 0 });
  // the sort cache: two (sort, dir) lists kept, most recently used last
  await h.call("threatSources", { show: "all", sort: "ip", dir: "asc" });
  await h.call("threatSources", { show: "all", sort: "flows", dir: "asc" });
  await h.call("threatSources", { show: "all", sort: "ip", dir: "asc" });
  assert.deepEqual([...h.threatCache.sorted.keys()], ["flows|asc", "ip|asc"]);
  const asc = await h.call("threatSources", { show: "all", sort: "ip", dir: "asc", limit: 3 });
  assert.deepEqual(asc.rows.map((r) => r.ip), ["10.4.0.1", "10.4.0.2", "10.4.0.3"]);
  await assert.rejects(h.call("threatSources", { dir: "up" }), /unknown sort direction/);
  await assert.rejects(h.call("threatSummary", { scope: "x" }), /unknown scope/);
  // the panel, its search and the contacted chip
  const panel = await h.call("threatSource", { ip: "10.4.0.3" });
  assert.match(panel.spl, /srcip="10\.4\.0\.3"/);
  assert.equal(panel.sessions.length, 1);
  await assert.rejects(h.call("threatSource", { ip: "10.9.9.9" }), /unknown source IP/);
  const contacted = await h.call("threatSources", { show: "all", chips: [{ kind: "contacted", address: "203.0.113.9" }] });
  assert.deepEqual(contacted.rows.map((r) => r.ip).sort(ipCompare), ["10.4.0.3", "10.4.0.6", "10.4.0.9", "10.4.0.12", "10.4.0.15", "10.4.0.18", "10.4.0.21",
    "10.4.0.24", "10.4.0.27", "10.4.0.30"]);
  assert.deepEqual((await h.call("threatAddresses", {})).rows, [], "no anomaly, no intel: no listed or rare address");
  assert.equal((await h.call("threatAddress", { address: "203.0.113.9" })).hits.length, 10);
  const csv = await h.call("threatExport", { show: "all", sort: "ip", dir: "desc" });
  assert.equal(csv.mime, "text/csv");
  assert.deepEqual(csv.text.split("\n").slice(1, 3).map((l) => l.split(",")[0]), ["10.4.0.30", "10.4.0.29"]);
  assert.equal((await h.call("threatExport", { what: "addresses" })).text, "address,reasons,direction,sources,flagged_sources,flows,blocked,sent,rcvd,top_services,first,last,window");
  // a new run drops the cache; so does clearing the run
  const at = h.threatCache.at;
  assert.equal(at, run.at);
  await new Promise((r) => setTimeout(r, 2));
  await h.call("detect", { rescore: true });
  assert.equal(h.threatCache, null);
  await h.call("threatSummary", {});
  assert.notEqual(h.threatCache.at, at);
  await h.call("clear", { what: "run" });
  assert.equal(h.threatCache, null);
  await assert.rejects(h.call("threatSources", {}), { message: "run a detection first" });
});

test("threats: an answer that waits for the dispositions read is of one run, when the run is cleared or re-scored meanwhile", async () => {
  const base = [], live = [];
  for (let d = 0; d < 3; d++) for (let s = 1; s <= 4; s++) base.push(peers(`10.5.0.${s}`, D0 + d * DAY + 3600 + s, [["10.5.9.1", "445/tcp"]]));
  for (let s = 1; s <= 4; s++) live.push(peers(`10.5.0.${s}`, D0 + 4 * DAY + s, [["10.5.9.1", "445/tcp"]]));
  const ready = async () => {
    const h = await newHost();
    await h.call("setConfig", { cfg: { outlier_threshold: -1, cluster_min_hosts: 99 } });
    h.datasets.baseline = dataset(base);
    await h.call("buildBaseline", { mode: "replace" });
    h.datasets.live = dataset(live);
    await h.call("detect", {});
    return h;
  };
  // the RPC's first dispositions read waits until `meanwhile` has finished
  const held = async (h, method, args, meanwhile) => {
    let release, entered;
    const gate = new Promise((r) => { release = r; }), inside = new Promise((r) => { entered = r; });
    const read = h.readDispositions;
    h.readDispositions = async function () { delete h.readDispositions; entered(); await gate; return read.call(this); };
    const pending = h.call(method, args);
    await inside;
    await meanwhile();
    release();
    return pending;
  };
  const calls = [["threatSource", { ip: "10.5.0.2" }], ["threatSources", { show: "all", chips: [{ kind: "contacted", address: "10.5.9.1" }] }],
                 ["threatExport", { show: "all" }]];
  for (const [method, args] of calls) {
    const h = await ready();
    const at = h.run.at;
    const cleared = await held(h, method, args, () => h.call("clear", { what: "run" }));
    assert.equal(h.run, null);
    assert.equal(cleared.at, at, `${method}: the answer is of the run it started with`);
    if (method === "threatSource") assert.deepEqual([cleared.row.ip, cleared.rescored, /srcip="10\.5\.0\.2"/.test(cleared.spl)], ["10.5.0.2", false, true]);
    if (method === "threatSources") assert.equal(cleared.total, 4);
    if (method === "threatExport") assert.equal(cleared.text.split("\n").length, 5);
    const h2 = await ready();
    const at2 = h2.run.at;
    await new Promise((r) => setTimeout(r, 2));
    const rescored = await held(h2, method, args, () => h2.call("detect", { rescore: true }));
    assert.ok(h2.run.at > at2 && h2.run.source.rescored);
    assert.equal(rescored.at, at2, `${method}: the old run's answer, not a mix`);
    if (method === "threatSource") assert.equal(rescored.rescored, false, "the old run's flag, not the new run's");
  }
});

test("threats: destinationFilter gains src: (exact source address) and the word listed", () => {
  const rows = [{ src: "10.0.0.1", dst: "203.0.113.5", service: "443/tcp" }, { src: "10.0.0.12", dst: "10.0.0.1", service: "445/tcp" },
                { dst: "198.51.100.7", service: "22/tcp" }];
  const keep = (q, o) => rows.filter(destinationFilter(q, o));
  assert.deepEqual(keep("src:10.0.0.1"), [rows[0]]);
  assert.deepEqual(keep("SRC: 10.0.0.1"), [rows[0]]);
  assert.deepEqual(keep("src:10.0.0.1").length, 1, "an exact source address, not 10.0.0.12");
  assert.deepEqual(keep("src:10.0.0"), [rows[0], rows[1]]);
  assert.equal(destinationFilter("src:"), null);
  assert.deepEqual(keep("dst:10.0.0.1"), [rows[1]]);
  assert.deepEqual(keep("10.0.0.1"), [rows[0], rows[1]]);
  assert.deepEqual(keep("listed", { listed: new Set(["203.0.113.5", "198.51.100.7"]) }), [rows[0], rows[2]]);
  assert.deepEqual(keep("listed", { listed: new Set(["10.0.0.12"]) }), [rows[1]], "a listed source");
  assert.deepEqual(keep("listed"), [], "no intel: nothing is listed");
});

test("threats: demo (seed 7) - 50 sources, 6 anomalies, likely 1 / suspected 4 / possible 1, permitted after a block 10.10.1.23 only, all returning; learning changes no class", async () => {
  const D = demoDir();
  const h = await newHost();
  await h.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  await h.call("buildBaseline", { mode: "replace" });
  await h.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`)] });
  const { run } = await h.call("detect", { learn: false });
  const s = await h.call("threatSummary", {});
  assert.deepEqual([s.tiles.sources, s.tiles.likely_suspected, s.tiles.new, s.tiles.likely_suspected_blocked, s.tiles.patterns_not_flagged, s.tiles.rare_peers], [
    { value: 50, external: null, contact_only: 0 }, { value: 5, likely: 1, suspected: 4, possible: 1, flagged: 6 },
    { value: 0, new: 0, new_in_known_net: 0, returning: 50, thin_history: 0, out_of_scope: 0 }, { value: 1, permitted_after_block: 1 },
    { value: 0, routine: 0, approved: 0 }, { value: 5, unflagged: 0 }]);
  assert.equal(run.anomalies.length, 6);
  const all = (await h.call("threatSources", { show: "all" })).rows;
  assert.deepEqual(all.filter((r) => r.permitted_after_block.sessions).map((r) => [r.ip, r.permitted_after_block.sessions, r.permitted_after_block.flows]),
    [["10.10.1.23", 1, 60]]);
  assert.deepEqual((await h.call("threatSources", {})).rows.map((r) => [r.ip, r.level]), [["10.10.1.23", "likely"], ["10.10.1.40", "suspected"],
    ["10.10.1.42", "suspected"], ["10.10.1.41", "suspected"], ["10.10.1.43", "suspected"], ["10.10.1.15", "possible"]]);
  assert.deepEqual((await h.call("threatAddresses", {})).rows.map((r) => [r.address, r.reasons, r.flagged_sources]),
    [["45.77.12.9", ["rare_external_peer", "beacon"], 4], ["185.220.101.47", ["rare_external_peer", "upload"], 1]]);
  // Analyse and learn on the same data: the same records, so the same classes
  const { run: learned } = await h.call("detect", { learn: true });
  assert.ok(learned.learned > 0);
  assert.deepEqual(learned.source_baseline, run.source_baseline);
  // the next run compares with the grown baseline
  const { run: next } = await h.call("detect", { learn: false });
  assert.notDeepEqual(next.source_baseline, run.source_baseline);
  assert.ok(Object.values(next.source_baseline).every((r, i) => r[0] >= Object.values(run.source_baseline)[i][0]));
});
