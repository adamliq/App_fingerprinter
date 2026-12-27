// Campaigns in a run (spec 3.14; 2.4-2.7 "This run"): the JS engine against the hand-checked vectors P13
// (tests/fixtures/campaigns, which tests/test_campaigns.py checks the Python engine against), the cosine's rounding, the
// stored vectors, the popularity snapshot and the campaign_similarity setting; the worker's run.campaigns, anomaly.campaign,
// the campaigns RPC (list, timeline, detail) and the run CSV's campaign column on the demo; display only (4.7: no
// analysis, order or prompt changes, the F1 prompt snapshot with a campaign); the timeline's three cell states as ECharts
// draws them (label and decal, not colour); and the page: the Campaigns tab, the Anomalies chip, the session panel's and
// the Threat IPs panel's campaign lines, the Overview tile.
import { test, before } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as echarts from "echarts";
import {
  makeConfig, validateKeys, parseText, sessionize, aggregate, NetClassifier, HashingEmbedder, buildBaseline, fingerprintAgg,
  edgeSequence, serviceOf, annotateAnomaly, heuristicAnalysis, buildPrompt, ProfileStore,
  runCampaigns, cosine6, storedVec, linkedBy, routineOnly, popularitySnapshot, campaignPhrase, linkWords, linkEntries,
  CAMPAIGN_SIMILAR_MAX,
} from "../src/engine/index.js";
import { SparseVectorStore } from "../src/vdb/sparse.js";
import { EngineHost, parseCsvRows, campaignTimeline, campaignRows, campaignBuckets, campaignAge, campaignDetail, RUN_CSV_COLUMNS } from "../src/worker/host.js";
import { QUICK_CALLS } from "../src/ui/busy.js";
import { demoDir } from "./_demo.mjs";
import { newPage, loadUi, settle, click, find, findAll, byText, closePages } from "./_dom.mjs";
import { startWatchdog } from "./_watchdog.mjs";

startWatchdog({ file: "test/campaigns.test.mjs", stop: () => closePages({ now: true }), cleanup: () => closePages() });

const P13 = JSON.parse(readFileSync(new URL("../../tests/fixtures/campaigns/p13_campaigns.json", import.meta.url), "utf8"));
const file = (p) => { const b = readFileSync(p); return { name: p.split("/").pop(), data: b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) }; };
const LIMIT = { timeout: 60_000 };
const R1_SOURCES = ["10.10.1.40", "10.10.1.41", "10.10.1.42", "10.10.1.43"];

// ------------------------------------------------------------------ P13 (the same file and checks as test_campaigns.py)
function runCase(c) {
  const anomalies = structuredClone(c.anomalies);
  const out = runCampaigns(anomalies, c.aggs, makeConfig(c.config), c.pop, structuredClone(c.vectors), { similarMax: c.similar_max });
  return { anomalies, out };
}

for (const c of P13.cases) {
  test(`P13 ${c.name}: ${c.why}`, () => {
    const { anomalies, out } = runCase(c);
    const exp = c.expected;
    const entries = new Map(out.entries.map((e) => [e.sid, e]));
    assert.equal(entries.size, c.anomalies.length);
    for (const field of ["dsts", "top", "intel", "patterns", "approved", "vec"]) {
      for (const [sid, v] of Object.entries(exp[field] || {})) assert.deepEqual(entries.get(sid)[field], v, `${field} of ${sid}`);
    }
    assert.equal(out.approved_left_out, exp.approved_left_out);
    assert.equal(out.similar_skipped, exp.similar_skipped, "similar_skipped");
    assert.equal(out.campaigns.length, exp.campaigns.length);
    out.campaigns.forEach((got, i) => assert.deepEqual(Object.fromEntries(Object.keys(exp.campaigns[i]).map((k) => [k, got[k]])), exp.campaigns[i]));
    const byId = new Map(out.campaigns.map((x) => [x.id, x]));
    for (const [id, v] of Object.entries(exp.routine_only || {})) assert.equal(routineOnly(byId.get(id)), v);
    for (const [id, v] of Object.entries(exp.linked_by || {})) assert.deepEqual(linkedBy(byId.get(id)), v);
    const bySid = new Map(anomalies.map((a) => [a.session_id, a]));
    for (const [sid, v] of Object.entries(exp.campaign || {})) assert.deepEqual(bySid.get(sid).campaign ?? null, v);
    // entries in (start, sid) order; every member anomaly carries its campaign, and nothing is put in annotations
    const sids = out.entries.map((e) => e.sid);
    assert.deepEqual(sids, [...sids].sort((x, y) => entries.get(x).start - entries.get(y).start || (x < y ? -1 : x > y ? 1 : 0)));
    const members = Object.fromEntries(out.campaigns.flatMap((x) => x.sids.map((s) => [s, x.id])));
    assert.deepEqual(Object.fromEntries(anomalies.filter((a) => a.campaign).map((a) => [a.session_id, a.campaign.id])), members);
    for (const a of anomalies) assert.ok(!Object.hasOwn(a.annotations || {}, "campaign"));
    assert.equal(out.v, 1);
  });
}

test("P13 cos: the cosine of two stored vectors, rounded to 6 decimals, in both orders", () => {
  for (const c of P13.cos) {
    assert.equal(cosine6(c.a, c.b), c.expected, `${c.name}: ${c.why}`);
    assert.equal(cosine6(c.b, c.a), c.expected, c.name);
  }
});

/** n flagged entries of n source IPs (10.9.x.y), one pattern and the same vector each: every pair L4 compares links. */
const vecEntries = (n) => Array.from({ length: n }, (_, i) => {
  const ip = `10.9.${Math.floor(i / 250)}.${(i % 250) + 1}`;
  return { sid: `${ip}@s`, entity: ip, start: 1000 + i, end: 2000 + i, day: "1970-01-01", types: ["OUTLIER"], cluster: null, level: "possible",
           score: 3, patterns: ["horizontal_scanning"], dsts: [], top: [], intel: [], approved: false, vec: [[3, 0.6], [7, 0.8]] };
});

test("similarity cap at its real size: L4 runs for at most 2,000 linked entries with a vector; above it, it is skipped and the run says so", () => {
  assert.equal(CAMPAIGN_SIMILAR_MAX, 2000);
  const over = linkEntries(vecEntries(2001), makeConfig());
  assert.deepEqual([over.similar_skipped, over.campaigns], [2001, []]);
  const at = vecEntries(2001);
  at[0].approved = true; // approved entries are not linked, so they do not count: 2,000, L4 runs and all of them link
  const out = linkEntries(at, makeConfig());
  assert.deepEqual([out.similar_skipped, out.approved_left_out, out.campaigns.map((c) => c.sids.length)], [undefined, 1, [2000]]);
  assert.deepEqual([...new Set(out.campaigns[0].links.map((l) => l.kind))], ["similar"]);
  assert.equal(linkEntries(vecEntries(2001), makeConfig({ campaign_similarity: 0 })).similar_skipped, undefined); // off: not skipped
});

test("storedVec: a sparse row rounded to 6 decimals in index order, zeros (and values that round to 0) left out", () => {
  const val = Float32Array.from([0.5, 0.1234565, -0.0000004, 0.0000006]);
  assert.deepEqual(storedVec({ idx: [3, 1, 2, 4], val }), [[1, 0.123457], [3, 0.5], [4, 0.000001]]);
  assert.deepEqual(storedVec({ idx: [], val: new Float32Array(0) }), []);
});

test("popularityMap and popularitySnapshot: baseline source IPs per external destination, 0 for one never seen", () => {
  const p = new ProfileStore();
  const ag = (ent, dst) => ({ v: 2, session_id: `${ent}@x`, entity: ent, start: 0, end: 1, flows: 5, truncated: 0, burst: 1,
    edges: [{ dst, service: "443/tcp", internal: false, flows: 5, blocked: 0, sent: 1, rcvd: 1, first: 0, last: 1, iv_mean: 0, iv_cv: null }] });
  for (const [e, d] of [["10.0.0.1", "198.51.100.7"], ["10.0.0.2", "198.51.100.7"], ["10.0.0.2", "198.51.100.8"]]) p.update(ag(e, d));
  assert.deepEqual(p.popularityMap(["198.51.100.7", "198.51.100.8", "203.0.113.1"]), { "198.51.100.7": 2, "198.51.100.8": 1, "203.0.113.1": 0 });
  // the snapshot: the run's distinct external destinations, internal ones left out
  const live = [ag("10.0.0.9", "198.51.100.7"), { ...ag("10.0.0.9", "10.1.1.1"), edges: [{ ...ag("x", "10.1.1.1").edges[0], internal: true }] }];
  assert.deepEqual(popularitySnapshot(p, live), { "198.51.100.7": 2 });
});

test("campaign_similarity: 0.95 by default, 0 (off) or 0.9 to 1, the same text as the Python engine", () => {
  assert.equal(makeConfig().campaign_similarity, 0.95);
  const ok = [0, 0.9, 0.95, 1, 0.89, 1.01, -0.1, 0.5, "0.95", null, true].filter((v) => !validateKeys(makeConfig({ campaign_similarity: v })).length);
  assert.deepEqual(ok, [0, 0.9, 0.95, 1]);
  assert.deepEqual(validateKeys(makeConfig({ campaign_similarity: 0.5 })), ["campaign_similarity must be 0 (off) or a number between 0.9 and 1 (got 0.5)"]);
  assert.deepEqual(["cluster", "address", "host_pattern", "similar"].map((kind) => linkWords({ kind, key: kind === "cluster" ? "C1" : "45.77.12.9", cos: 0.966 })),
    ["same CLUSTER C1", "shared 45.77.12.9", "same source IP and pattern", "similar sessions (0.97)"]);
  assert.equal(campaignPhrase({ id: "R2", sources: 4, reason: "shared 185.220.101.47" }), "4 source IPs share 185.220.101.47");
  assert.equal(campaignPhrase({ id: "R1", sources: 4, reason: "same CLUSTER C1" }), "4 source IPs: same CLUSTER C1");
});

// ------------------------------------------------------------------ the worker on the demo
let demo = null;
/** The demo run (fortiprint synth, seed 7) through the worker: baseline, tune, detect. */
async function demoHost(name = "campaigns-demo") {
  const D = demoDir();
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: name });
  await host.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  await host.call("buildBaseline", { mode: "replace" });
  await host.call("tune", {});
  await host.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`)] });
  const { run } = await host.call("detect", {});
  return { host, run };
}
before(async () => { demo = await demoHost(); }, { timeout: 120_000 });

test("demo: the CLUSTER hosts 10.10.1.40-43 form one campaign R1 (CLUSTER C1 and 45.77.12.9, baseline popularity 0); members carry it, nothing else does", LIMIT, async () => {
  const { host, run } = demo;
  assert.equal(run.campaigns.v, 1);
  const [c, ...more] = run.campaigns.campaigns;
  assert.equal(more.length, 0);
  assert.deepEqual([c.id, c.sources, c.dsts, c.days, c.cluster_only, c.max_level, c.max_score],
    ["R1", R1_SOURCES, ["45.77.12.9"], ["2026-12-10"], false, "suspected", 6]);
  assert.deepEqual(c.links.map((l) => [l.kind, l.key]), [["cluster", "C1"], ["cluster", "C1"], ["cluster", "C1"]]);
  assert.deepEqual(linkedBy(c), ["same CLUSTER C1", "shared 45.77.12.9"]);
  assert.equal(popularitySnapshot(host.profiles, [...host.runAggs.values()])["45.77.12.9"], 0);
  assert.equal(run.campaigns.entries.length, run.anomalies.length);
  for (const a of run.anomalies) {
    assert.deepEqual(a.campaign ?? null, R1_SOURCES.includes(a.entity) ? { id: "R1", sources: 4, days: 1, reason: "same CLUSTER C1" } : null, a.entity);
    assert.ok(!Object.hasOwn(a.annotations || {}, "campaign") && !Object.hasOwn(a.analysis || {}, "campaign"));
  }
  assert.ok(QUICK_CALLS.has("campaigns"));
});

test("campaigns RPC (This run): the list's row, the timeline's three cell states and the detail; dispositions dim a campaign", LIMIT, async () => {
  const { host, run } = demo;
  const d = await host.call("campaigns", { scope: "run", id: "R1" });
  assert.deepEqual([d.scope, d.history.on, d.age, d.flagged, d.cluster_only, d.approved_left_out], ["run", false, null, 6, 0, 0]);
  assert.deepEqual([d.similar_skipped, d.similar_max], [0, 2000]); // the similarity links ran (the demo has 6 flagged sessions)
  const [row] = d.rows;
  assert.deepEqual([row.id, row.max_level, row.sources, row.sessions, row.days, row.linked_by, row.intel, row.dimmed, row.cluster_only, row.routine_only],
    ["R1", "suspected", R1_SOURCES, 4, ["2026-12-10"], ["same CLUSTER C1", "shared 45.77.12.9"], { keys: [], reason: "off" }, false, false, false]);
  assert.deepEqual(row.reviewed, { true_positive: 0, false_positive: 0, expected: 0, unknown: 0, not_reviewed: 4 });
  // the timeline: hours (the run lies on one UTC day), a lane for R1 with its 4 sessions in the first hour, hours with
  // sessions of its source IPs that were not flagged, and hours with none
  const tl = d.timeline;
  assert.equal(tl.unit, 3600);
  assert.equal(tl.lanes[0].id, "R1");
  const states = tl.lanes[0].cells.map((x) => (x.state === "flagged" ? `f${x.n}` : x.state === "analysed" ? `a${x.n}` : "-"));
  assert.equal(states[0], "f4");
  assert.ok(states.includes("a0") && states.includes("-"), states.join(" "));
  assert.equal(tl.lanes[0].cells.length, tl.buckets.length);
  // the detail
  const det = d.detail;
  assert.deepEqual([det.id, det.sessions_n, det.sources, det.days, det.concurrency.sources], ["R1", 4, R1_SOURCES, ["2026-12-10"], 4]);
  assert.deepEqual(det.lanes.map((l) => l.ip), R1_SOURCES);
  assert.ok(det.lanes.every((l) => l.cells[0].state === "flagged" && l.cells[0].n === 1));
  assert.deepEqual(det.addresses[0], { address: "45.77.12.9", shared: true, sources: R1_SOURCES, same24: det.addresses[0].same24 });
  assert.deepEqual(det.links.map((l) => [l.words, l.a_entity, l.b_entity]),
    [["same CLUSTER C1", "10.10.1.40", "10.10.1.41"], ["same CLUSTER C1", "10.10.1.40", "10.10.1.42"], ["same CLUSTER C1", "10.10.1.40", "10.10.1.43"]]);
  assert.deepEqual(det.sessions.map((s) => [s.entity, s.disposition]), R1_SOURCES.map((ip) => [ip, null]));
  assert.equal((await host.call("campaigns", { id: "R9" })).detail, null);
  // every session reviewed as expected or false positive: dimmed (and so last)
  const sids = run.campaigns.campaigns[0].sids;
  for (const [i, sid] of sids.entries()) await host.call("setDisposition", { sessionId: sid, label: i ? "expected" : "false_positive" });
  const dim = (await host.call("campaigns", {})).rows[0];
  assert.deepEqual([dim.dimmed, dim.reviewed.expected, dim.reviewed.false_positive, dim.reviewed.not_reviewed], [true, 3, 1, 0]);
  for (const sid of sids) await host.call("setDisposition", { sessionId: sid, label: null });
  assert.equal((await host.call("campaigns", {})).rows[0].dimmed, false);
});

test("run CSV: the campaign column holds the member's in-run campaign id; a run made before 0.5.0 has no such column and the tab shows before_050", LIMIT, async () => {
  const { host, run } = await demoHost("campaigns-csv");
  assert.equal(RUN_CSV_COLUMNS.at(-1), "campaign");
  const rows = parseCsvRows((await host.call("exportRun", { format: "csv" })).text);
  for (const r of rows) assert.equal(r.campaign, R1_SOURCES.includes(r.entity) && run.anomalies.some((a) => a.session_id === r.session_id) ? "R1" : "", r.session_id);
  const json = JSON.parse((await host.call("exportRun", { format: "json" })).text);
  assert.deepEqual(json.anomalies.filter((a) => a.campaign).map((a) => a.campaign.id), ["R1", "R1", "R1", "R1"]);
  // an older run: no run.campaigns
  host.run = { ...host.run, campaigns: undefined, anomalies: host.run.anomalies.map(({ campaign, ...a }) => a) };
  const old = (await host.call("exportRun", { format: "csv" })).text;
  assert.ok(!old.split("\n")[0].split(",").includes("campaign"));
  assert.equal(campaignAge(host.run), "before_050");
  const d = await host.call("campaigns", {});
  assert.deepEqual([d.age, d.rows, d.timeline, d.detail], ["before_050", [], null, null]);
  host.run = null;
  await assert.rejects(host.call("campaigns", {}), /run a detection first/);
});

test("timeline cells: flagged (the campaign's sessions, counted), analysed (0: sessions of its source IPs, none of them in the campaign, even a flagged one), none (no session); days for a run over more than two UTC days", () => {
  const H = 3600, T = Date.UTC(2026, 11, 10) / 1000;
  const res = (entity, start, end, types = []) => ({ session_id: `${entity}@${start}`, entity, start, end, types });
  const run = {
    // 10.0.0.1's session at 02:00 is flagged but in no campaign: its bucket is "analysed" (none in this campaign), not flagged
    results: [res("10.0.0.1", T + 60, T + 600), res("10.0.0.2", T + 120, T + 700), res("10.0.0.1", T + 2 * H + 10, T + 2 * H + 50, ["OUTLIER"]), res("10.0.0.9", T + 3 * H, T + 3 * H + 5)],
    campaigns: { v: 1, approved_left_out: 0, entries: [{ sid: "10.0.0.1@a", start: T + 60, end: T + 600 }, { sid: "10.0.0.2@b", start: T + 120, end: T + 700 }],
      campaigns: [{ id: "R1", sids: ["10.0.0.1@a", "10.0.0.2@b"], sources: ["10.0.0.1", "10.0.0.2"], days: ["2026-12-10"], patterns: [], dsts: [], intel: [],
        links: [{ a: "10.0.0.1@a", b: "10.0.0.2@b", kind: "cluster", key: "C1" }], cluster_only: true, max_level: "possible", max_score: 2 }] },
  };
  const tl = campaignTimeline(run, campaignRows(run, {}));
  assert.deepEqual([tl.unit, tl.buckets], [H, [T, T + H, T + 2 * H, T + 3 * H]]);
  assert.deepEqual(tl.lanes[0].cells.map((c) => [c.state, c.n]), [["flagged", 2], ["none", null], ["analysed", 0], ["none", null]]);
  run.results.push(res("10.0.0.9", T + 3 * 86400, T + 3 * 86400 + 5));
  assert.deepEqual(campaignBuckets(run).unit, 86400);
});

/** A run with one campaign R1 of `n` source IPs (10.30.0.1 ...), one CLUSTER member session each; the source IPs `twice` have a second. */
function bigCampaignRun(n, twice = []) {
  const T = Date.UTC(2026, 11, 10) / 1000;
  const ips = Array.from({ length: n }, (_, i) => `10.30.${Math.floor(i / 250)}.${(i % 250) + 1}`);
  const entries = ips.flatMap((ip, i) => [{ sid: `${ip}@a`, entity: ip, start: T + i, end: T + 600 + i, day: "2026-12-10", dsts: [], patterns: [], types: ["CLUSTER"], cluster: "C1" },
    ...(twice.includes(ip) ? [{ sid: `${ip}@b`, entity: ip, start: T + 7200 + i, end: T + 7800 + i, day: "2026-12-10", dsts: [], patterns: [], types: ["CLUSTER"], cluster: "C1" }] : [])]);
  return {
    ips, entries,
    results: entries.map((e) => ({ session_id: e.sid, entity: e.entity, start: e.start, end: e.end, types: ["CLUSTER"] })),
    campaign: { id: "R1", sids: entries.map((e) => e.sid), sources: ips, days: ["2026-12-10"], patterns: [], dsts: [], intel: [],
      links: entries.slice(1).map((e) => ({ a: entries[0].sid, b: e.sid, kind: "cluster", key: "C1" })), cluster_only: true, max_level: "possible",
      max_score: 2, first: T, last: T + 7800 + n },
  };
}

test("campaign detail: at most 30 source IP lanes, those with the most member sessions first, then by address; lanes_more counts the others (the member sessions list them all)", () => {
  const big = bigCampaignRun(40, ["10.30.0.40", "10.30.0.17"]);
  const run = { results: big.results, campaigns: { v: 1, approved_left_out: 0, entries: big.entries, campaigns: [big.campaign] } };
  const d = campaignDetail(run, "R1", {});
  assert.equal(d.lanes.length, 30);
  assert.equal(d.lanes_more, 10);
  assert.deepEqual(d.lanes.slice(0, 4).map((l) => l.ip), ["10.30.0.17", "10.30.0.40", "10.30.0.1", "10.30.0.2"]);
  assert.equal(d.lanes.at(-1).ip, "10.30.0.29");
  assert.equal(d.sessions.length, 42);
  assert.deepEqual(d.lanes[0].cells.filter((c) => c.state === "flagged").map((c) => c.n), [1, 1]); // its two sessions, two hours apart
  // at most 30 source IPs: every one has a lane, in address order when each has one session
  const small = bigCampaignRun(30);
  const ds = campaignDetail({ results: small.results, campaigns: { v: 1, approved_left_out: 0, entries: small.entries, campaigns: [small.campaign] } }, "R1", {});
  assert.deepEqual([ds.lanes.length, ds.lanes_more], [30, 0]);
  assert.deepEqual(ds.lanes.map((l) => l.ip), small.ips);
});

// ------------------------------------------------------------------ display only (spec 4.7)
test("display only: a campaign changes no analysis and no prompt (each member analysed again, and without its campaign)", LIMIT, () => {
  const { host, run } = demo;
  const members = run.anomalies.filter((a) => a.campaign);
  assert.equal(members.length, 4);
  for (const a of run.anomalies) {
    const without = structuredClone(a);
    delete without.campaign;
    assert.deepEqual(heuristicAnalysis(structuredClone(a), host.cfg), heuristicAnalysis(without, host.cfg), a.session_id);
    assert.deepEqual(heuristicAnalysis(structuredClone(a), host.cfg), a.analysis, a.session_id);
    assert.equal(buildPrompt(structuredClone(a)), buildPrompt(without), a.session_id);
  }
});

const APPROVED = { cidr: "10.10.1.30/32", purpose: "vulnerability scanner", owner: "SecOps", expires: "2027-06-30" };
const ROLE = { cidr: "10.10.1.0/24", role: "workstation" };
const MINOR = { severity: "minor", text: "Flows came from accelerated summaries (tstats): ip-conn counts as allowed, UTM blocks "
  + "count as blocked, and timing is in whole seconds, so blocked shares and timing are less exact." };
const T0 = 1796983200;
const f1Flows = () => Array.from({ length: 250 }, (_, i) => {
  const blocked = i % 5 !== 0;
  return { ts: T0 + i * 0.5, srcip: "10.10.1.30", dstip: `10.20.${Math.floor(i / 250)}.${(i % 250) + 1}`, dstport: 445, proto: 6,
           action: blocked ? "deny" : "accept", sentbyte: 60, rcvdbyte: blocked ? 0 : 300, duration: 0, user: "", service: serviceOf(445, 6), blocked };
});

test("display only: the F1 probe in a campaign (a second source IP, the same vector) still gives the F1 prompt snapshot", LIMIT, async () => {
  const cfg = makeConfig({ approved_sources: [APPROVED], asset_roles: [ROLE] });
  const nets = new NetClassifier(cfg.internal_nets);
  const emb = new HashingEmbedder();
  const profiles = await buildBaseline(sessionize(parseText(readFileSync(`${demoDir()}/baseline.log`, "utf8")), cfg)
    .map((s) => aggregate(s, cfg, nets)), cfg, emb, new SparseVectorStore({ dim: emb.dim }));
  const [session] = sessionize(f1Flows(), cfg);
  const agg = aggregate(session, cfg, nets);
  const fp = fingerprintAgg(agg, profiles, cfg);
  const a = {
    session_id: agg.session_id, entity: agg.entity, start: agg.start, end: agg.end, types: ["OUTLIER"], nn_score: 0.62, own_history_score: null, cluster: null,
    signals: fp.signals.map(({ pillar, kind, severity, text, details }) => ({ pillar, kind, severity, text, details })),
    fingerprint: fp.text, features: fp.features, edges_in_time_order: edgeSequence(agg, 40, cfg.min_timing_intervals),
  };
  annotateAnomaly(a, cfg, [MINOR]);
  const b = { ...structuredClone(a), entity: "10.10.1.31", session_id: `10.10.1.31@${a.session_id.split("@")[1]}` };
  const aggs = [a, b].map((x) => ({ session_id: x.session_id, entity: x.entity, start: x.start, end: x.end, edges: [] }));
  // without the approved list: with it, F1's source IP would be left out of linking
  runCampaigns([a, b], aggs, makeConfig(), {}, { [a.session_id]: [[1, 1]], [b.session_id]: [[1, 1]] });
  assert.equal(a.campaign.id, "R1");
  assert.equal(buildPrompt(a), readFileSync(new URL("./fixtures/prompt_F1.js.txt", import.meta.url), "utf8"));
});

// ------------------------------------------------------------------ the timeline as ECharts draws it
let chartUi = null;
test("campaignTimelineOption: each cell's state shows in its label and its hatching (decal), not in its colour alone: 3, 0 and –", LIMIT, async () => {
  newPage();
  globalThis.getComputedStyle = () => ({ getPropertyValue: () => "#808080" }); // one colour for every theme variable
  chartUi ||= await loadUi({ "./charts.jsx": ["campaignTimelineOption", "themeVars", "CELL_WORDS"] });
  echarts.setPlatformAPI({ measureText: (text) => ({ width: String(text).length * 7 }) });
  const option = chartUi.campaignTimelineOption({ t: chartUi.themeVars(), unit: 3600, buckets: [0, 3600, 7200],
    lanes: [{ label: "R1", cells: [{ t: 0, state: "flagged", n: 3 }, { t: 3600, state: "analysed", n: 0 }, { t: 7200, state: "none", n: null }] },
            { label: "R2", cells: [{ t: 0, state: "none", n: null }, { t: 3600, state: "flagged", n: 1 }, { t: 7200, state: "analysed", n: 0 }] }] });
  const c = echarts.init(null, null, { renderer: "svg", ssr: true, width: 600, height: 200 });
  try {
    c.setOption(option);
    const cells = [];
    for (let s = 0; s < 3; s++) {
      const data = c.getModel().getSeriesByIndex(s).getData();
      for (let i = 0; i < data.count(); i++) {
        const el = data.getItemGraphicEl(i);
        cells.push({ x: data.get("x", i), y: data.get("y", i), label: el.getTextContent()?.style?.text, hatched: !!el.style.decal });
      }
    }
    cells.sort((p, q) => p.y - q.y || p.x - q.x);
    assert.deepEqual(cells.map((x) => [x.label, x.hatched]), [["3", false], ["0", false], ["–", true], ["–", true], ["1", false], ["0", false]]);
    // the legend names the three states (a lane counts its campaign's sessions only: "analysed" claims no more than that)
    assert.deepEqual(option.series.map((s) => s.name), ["flagged", "analysed, none in this campaign", "no analysed session"]);
    assert.deepEqual(option.series.map((s) => s.name), [chartUi.CELL_WORDS.flagged, chartUi.CELL_WORDS.analysed, chartUi.CELL_WORDS.none]);
    assert.ok(c.renderToSVGString().includes("<pattern"), "the hatching is drawn");
  } finally { c.dispose(); }
});

/** The theme variables of style.css: the light ones (.fp-root) and the dark ones over them. */
const CSS = readFileSync(new URL("../src/ui/style.css", import.meta.url), "utf8");
const cssBlock = (sel) => {
  const at = CSS.indexOf(`${sel} {`);
  const body = CSS.slice(CSS.indexOf("{", at) + 1, CSS.indexOf("}", at));
  return Object.fromEntries([...body.matchAll(/(--[\w-]+):\s*([^;]+);/g)].map((m) => [m[1], m[2].trim()]));
};
const THEMES = { light: cssBlock(".fp-root") };
THEMES.dark = { ...THEMES.light, ...cssBlock('.fp-root[data-theme="dark"]') };
/** WCAG 2 contrast ratio of two #rrggbb colours. */
function contrast(a, b) {
  const lum = (hex) => {
    const [r, g, bl] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
    return 0.2126 * r + 0.7152 * g + 0.0722 * bl;
  };
  const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p);
  return (x + 0.05) / (y + 0.05);
}

test("campaignTimelineOption: every cell's label reads at WCAG AA (4.5:1) on its fill in the light and the dark theme (the flagged count is dark ink on orange)", LIMIT, async () => {
  chartUi ||= await loadUi({ "./charts.jsx": ["campaignTimelineOption", "themeVars", "CELL_WORDS"] });
  for (const [name, vars] of Object.entries(THEMES)) {
    newPage();
    if (name === "dark") document.body.setAttribute("data-theme", "dark");
    globalThis.getComputedStyle = () => ({ getPropertyValue: (v) => vars[v] ?? "" });
    const t = chartUi.themeVars();
    assert.equal(t.dark, name === "dark");
    const option = chartUi.campaignTimelineOption({ t, unit: 3600, buckets: [0], lanes: [{ label: "R1", cells: [{ t: 0, state: "flagged", n: 4 }] }] });
    const ratios = option.series.map((s) => [s.name, Math.round(contrast(s.label.color, s.itemStyle.color) * 100) / 100]);
    for (const [state, r] of ratios) assert.ok(r >= 4.5, `${name}: ${state} label ${r}:1`);
    assert.equal(option.series[0].itemStyle.color, "#f18a59"); // the fill is --serious in both themes
    assert.equal(option.series[0].label.color, "#191919", `${name}: the flagged count's ink`);
  }
});

// ------------------------------------------------------------------ the page
let pageUi = null;
const hasClass = (el, cl) => (el.getAttribute?.("class") || "").split(/\s+/).includes(cl);
const tableIn = (node, label) => find(node, (el) => el.localName === "table" && (el.getAttribute("aria-label") || "") === label);
const bodyRows = (table) => findAll(table, (el) => el.localName === "tr" && el.parentNode?.localName === "tbody");
const card = (root, title) => find(root, (el) => el.localName === "section" && find(el, (x) => x.localName === "h2")?.textContent.startsWith(title));

/** The page (app.jsx) on a host, with the Campaigns, Overview and Threat IPs views as they are and placeholder charts. */
async function appPage(host, hash) {
  pageUi ||= await loadUi({ "./app.jsx": ["App"] }, { app: true, charts: "stub", views: ["campaigns", "overview", "threats"] });
  const { h, render, App } = pageUi;
  const { document, root } = newPage({ hash: `#${hash}` });
  const listeners = new Set();
  host.emit = (ev) => { for (const fn of listeners) fn(structuredClone(ev)); };
  const engine = {
    mode: "worker", cancel() { host.cancel(); }, on(fn) { listeners.add(fn); return () => listeners.delete(fn); },
    async call(method, args = {}) { return structuredClone(await host.call(method, structuredClone(args))); },
  };
  const env = { inSplunk: true, root: "", locale: "en-US", app: "fortiprint", port: "8000", staticBase: "/static/", user: "tester", version: "Splunk 10", searchUrl: () => "#search" };
  globalThis.fpCharts = [];
  render(h(App, { engine, env }), root);
  await settle(12);
  return {
    root, document, close: () => render(null, root),
    selected: () => find(root, (el) => el.getAttribute("role") === "tab" && el.getAttribute("aria-selected") === "true")?.textContent,
    button: (text) => byText(root, "button", text),
    async open(label) { await click(find(root, (el) => el.getAttribute("role") === "tab" && el.textContent.startsWith(label))); await settle(12); },
  };
}

test("page: the Campaigns tab lists R1 in 9 columns, draws the timeline's three states, and opens the detail card; Open in Anomalies narrows the table to its members", LIMIT, async () => {
  const page = await appPage(demo.host, "campaigns");
  try {
    assert.equal(page.selected(), "Campaigns");
    const tabs = findAll(page.root, (el) => el.getAttribute("role") === "tab").map((el) => el.textContent.replace(/\d+$/, ""));
    assert.deepEqual(tabs.slice(0, 5), ["Overview", "Anomalies", "Patterns", "Campaigns", "Threat IPs"]);
    const head = card(page.root, "Campaigns: this run");
    assert.ok(head, "the header card");
    assert.ok(find(head, (el) => el.getAttribute("role") === "status" && el.textContent
      === "Campaign history: off · 6 flagged sessions in this run · 0 approved sessions left out · 1 campaign."), "the header line");
    const list = tableIn(page.root, "Campaigns in this run");
    assert.deepEqual(findAll(list, (el) => el.localName === "th").map((th) => th.textContent),
      ["Campaign", "Max level", "Source IPs", "Sessions", "Days", "Patterns", "Linked by", "Intel", "Reviewed"]);
    const [tr] = bodyRows(list);
    const cells = findAll(tr, (el) => el.localName === "td").map((td) => td.textContent);
    assert.deepEqual([cells[0], cells[2], cells[3], cells[4], cells[6], cells[8]], ["R1", "4", "4", "1", "same CLUSTER C1; shared 45.77.12.9", "4 not reviewed"]);
    assert.ok(cells[7].startsWith("–") && cells[7].includes("off"), cells[7]);
    // the reviewed checkbox is off by default
    const hide = find(page.root, (el) => el.localName === "input" && el.parentNode?.textContent.includes("Hide campaigns reviewed as expected or false positive"));
    assert.equal(hide.checked, false);
    // the timeline: the chart's option (a placeholder here gets the builder's argument) has R1's lane, in three states
    const chart = globalThis.fpCharts.at(-1);
    assert.deepEqual(chart.option.lanes.map((l) => l.label), ["R1"]);
    assert.deepEqual([...new Set(chart.option.lanes[0].cells.map((x) => x.state))].sort(), ["analysed", "flagged", "none"]);
    // the Table view: the same cells as text
    await click(page.button("Table view"));
    await settle(8);
    const tv = tableIn(page.root, "Campaigns over time (table)");
    assert.deepEqual(bodyRows(tv).map((r) => findAll(r, (el) => el.localName === "td")[1].textContent).slice(0, 2), ["4", "–"]);
    // a lane click (or a row click) opens the detail
    await click(tr);
    await settle(12);
    const det = card(page.root, "Campaign R1");
    assert.ok(det, "the detail card");
    assert.ok(find(det, (el) => el.localName === "p" && /^4 flagged sessions from 4 source IPs over 1 day \(2026-12-10 03:00:00 → 2026-12-10 03:\d\d:\d\d UTC\)\.$/.test(el.textContent)));
    assert.deepEqual(bodyRows(tableIn(det, "Sessions of R1")).map((r) => findAll(r, (el) => el.localName === "td")[1].textContent), R1_SOURCES);
    assert.ok(find(det, (el) => el.localName === "li" && el.textContent.startsWith("same CLUSTER C1: 10.10.1.40 and 10.10.1.41")));
    assert.ok(find(det, (el) => el.localName === "dd" && el.textContent.startsWith("4 source IPs active in one hour at most")));
    // Open in Anomalies: the campaign's chip and its 4 sessions
    await click(byText(det, "button", "Open in Anomalies"));
    await settle(12);
    assert.ok(page.selected().startsWith("Anomalies"));
    assert.ok(find(page.root, (el) => hasClass(el, "fp-chip") && el.textContent.startsWith("campaign R1")));
    assert.ok(find(page.root, (el) => el.localName === "h2" && el.textContent === "Anomalies (4)"));
    await click(find(page.root, (el) => el.localName === "button" && el.getAttribute("aria-label") === "Remove the filter campaign R1"));
    assert.ok(find(page.root, (el) => el.localName === "h2" && el.textContent === "Anomalies (6)"));
  } finally { page.close(); }
});

test("page: a campaign of 40 source IPs shows 30 lanes and \"and 10 more source IPs\"; a run whose similarity links were skipped says so; the help line's words", LIMIT, async () => {
  const { host } = demo;
  const saved = host.run;
  const big = bigCampaignRun(40);
  const R = { ...big.campaign, id: "R2", cluster_only: false, max_level: "suspected" }; // listed first (max level)
  host.run = { ...saved, results: [...saved.results, ...big.results],
    campaigns: { ...saved.campaigns, similar_skipped: 2345, entries: [...saved.campaigns.entries, ...big.entries], campaigns: [...saved.campaigns.campaigns, R] } };
  const page = await appPage(host, "campaigns");
  try {
    const head = card(page.root, "Campaigns: this run");
    assert.ok(find(head, (el) => el.localName === "p" && el.textContent === "Similar-session links were not looked for: 2,345 flagged sessions with a pattern, "
      + "more than 2,000. The campaigns rest on CLUSTER, shared addresses and the same source IP and pattern."), "the skipped note");
    assert.ok(find(head, (el) => el.localName === "p" && el.textContent.includes("0, outlined: its source IPs had analysed sessions, none of them in this campaign;")));
    assert.ok(!find(head, (el) => el.localName === "p" && el.textContent.includes("none flagged")));
    await click(find(tableIn(page.root, "Campaigns in this run"), (el) => el.localName === "tr" && el.getAttribute("data-row-key") === "R2"));
    await settle(12);
    const det = card(page.root, "Campaign R2");
    assert.ok(det, "the detail card");
    assert.ok(find(det, (el) => el.localName === "p" && el.textContent === "The 30 source IPs with the most member sessions."));
    assert.ok(find(det, (el) => el.localName === "p" && el.textContent === "and 10 more source IPs (see Member sessions)"));
    const chart = globalThis.fpCharts.filter((c) => c.label?.startsWith("Source IPs of R2 over time")).at(-1);
    assert.equal(chart.option.lanes.length, 30);
    assert.equal(bodyRows(tableIn(det, "Sessions of R2")).length, 40);
    // the Table view: a column per lane (30) and the hour
    await click(byText(det, "button", "Table view"));
    await settle(8);
    assert.equal(findAll(tableIn(det, "Source IPs of R2 over time (table)"), (el) => el.localName === "th").length, 31);
  } finally { page.close(); host.run = saved; }
});

test("page: the session panel's Campaign line (Part of R1: ...) opens the campaign; the Threat IPs panel's line too; the Overview tile counts campaigns that are not cluster-only", LIMIT, async () => {
  const { host, run } = demo;
  const page = await appPage(host, "anomalies");
  try {
    const member = run.anomalies.find((a) => a.entity === "10.10.1.41");
    const row = find(page.root, (el) => el.localName === "tr" && el.getAttribute("data-row-key") === member.session_id);
    await click(row);
    await settle(12);
    const line = byText(page.root, "button", "Part of R1: 4 source IPs: same CLUSTER C1");
    assert.ok(line, "the session panel's campaign line");
    // a session outside any campaign has none
    // the Threat IPs panel of the member's source IP
    await click(page.button("Source IP in Threat IPs"));
    await settle(16);
    assert.ok(page.selected().startsWith("Threat IPs"));
    const tline = byText(page.root, "button", "R1: 4 source IPs: same CLUSTER C1");
    assert.ok(tline, "the Threat IPs panel's campaign line");
    await click(tline);
    await settle(12);
    assert.equal(page.selected(), "Campaigns");
    assert.ok(card(page.root, "Campaign R1"), "the campaign's detail opened");
    // the Overview tile: R1 is not cluster-only
    await page.open("Overview");
    const tile = find(page.root, (el) => hasClass(el, "fp-tile") && find(el, (x) => hasClass(x, "label"))?.textContent === "Campaigns");
    assert.deepEqual([find(tile, (x) => hasClass(x, "value")).textContent, find(tile, (x) => hasClass(x, "note")).textContent, tile.localName], ["1", "in this run", "button"]);
    await click(tile);
    await settle(8);
    assert.equal(page.selected(), "Campaigns");
  } finally { page.close(); }
  // a session not in a campaign: no line
  const other = run.anomalies.find((a) => !a.campaign);
  const page2 = await appPage(host, "anomalies");
  try {
    await click(find(page2.root, (el) => el.localName === "tr" && el.getAttribute("data-row-key") === other.session_id));
    await settle(12);
    assert.ok(!find(page2.root, (el) => el.localName === "dt" && el.textContent === "Campaign"));
  } finally { page2.close(); }
});

test("Overview tile: only campaigns that are not cluster-only are counted (the cluster-only ones in the note); a run made before 0.5.0 shows –", LIMIT, async () => {
  const ui = await loadUi({ "./views/overview.jsx": ["campaignTile"] }, { charts: "stub" });
  const camp = (id, clusterOnly) => ({ id, cluster_only: clusterOnly });
  const run = (list) => ({ format_version: 2, patterns: {}, campaigns: list && { v: 1, campaigns: list } });
  assert.deepEqual(ui.campaignTile(run([camp("R1", true)])), { value: "0", note: "+1 cluster only" });
  assert.deepEqual(ui.campaignTile(run([camp("R1", false), camp("R2", true), camp("R3", false)])), { value: "2", note: "+1 cluster only" });
  assert.deepEqual(ui.campaignTile(run([])), { value: "0", note: "in this run" });
  assert.equal(ui.campaignTile(run(null)).value, "–");
});
