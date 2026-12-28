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
  CAMPAIGN_SIMILAR_MAX, linkHistory, relinkHistory, runKey, utcDay, historyCampaigns, sha256Hex, canonicalJson, cleanHistory, historyDays,
} from "../src/engine/index.js";
import { SparseVectorStore } from "../src/vdb/sparse.js";
import { EngineHost, parseCsvRows, campaignTimeline, campaignRows, campaignBuckets, campaignAge, campaignDetail, RUN_CSV_COLUMNS, historyRows, historyTimeline,
  historyRunMeta, looksScheduled } from "../src/worker/host.js";
import { QUICK_CALLS } from "../src/ui/busy.js";
import { demoDir } from "./_demo.mjs";
import { newPage, loadUi, settle, click, toggle, choose, find, findAll, byText, closePages } from "./_dom.mjs";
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

// ------------------------------------------------------------------ P14: campaign history (the same file and checks as test_campaigns.py)
const P14 = JSON.parse(readFileSync(new URL("../../tests/fixtures/campaigns/p14_history.json", import.meta.url), "utf8"));
const cmp = (x, y) => (x < y ? -1 : x > y ? 1 : 0);
function p14Entry(s) {
  const e = { sid: s.sid, entity: s.ip, start: s.t, end: s.t + (s.dur ?? 600), day: utcDay(s.t), types: s.types ?? ["OUTLIER"],
    cluster: s.cluster ?? null, level: s.level ?? "possible", score: s.score ?? 50, patterns: s.patterns ?? [], dsts: s.dsts ?? [],
    top: [], intel: [], approved: false };
  if (s.vec) e.vec = s.vec;
  if ("k" in s) Object.assign(e, { source_key: s.source_key, run: s.run, basis: s.basis, k: s.k, sim: s.sim ?? [] });
  return e;
}
const p14RunEntries = (run) => (run.gen
  ? Array.from({ length: run.gen.n }, (_, i) => p14Entry({ sid: `${run.gen.prefix}${String(i).padStart(run.gen.width, "0")}`, ip: run.gen.ip,
    t: run.gen.t0 + (i < run.gen.same_first ? 0 : i * run.gen.step) }))
  : run.entries.map(p14Entry));
/** Each step of a P14 case with the history after it; every call leaves its inputs unchanged. */
function* p14Steps(c) {
  let h = c.stored ? { v: 1, cfg_used: null, ...c.stored, entries: c.stored.entries.map(p14Entry) } : null;
  const over = { ...c.config };
  for (const step of c.steps) {
    Object.assign(over, step.config || {});
    const cfg = makeConfig(over);
    const before = structuredClone(h);
    let out;
    if (step.relink) out = relinkHistory(h, cfg, step.now);
    else {
      const r = step.run, es = p14RunEntries(r), given = structuredClone(es);
      out = linkHistory(h, es, { key: runKey(r.source_key, r.from, r.to, r.filter ?? null), source_key: r.source_key, from: r.from, to: r.to,
        at: 1, basis: r.basis, source_filter: r.filter ?? null, sources_analysed: new Set(es.map((e) => e.entity)).size,
        analysed: r.analysed ?? {} }, cfg, step.now);
      assert.deepEqual(es, given);
    }
    assert.deepEqual(h, before); // pure
    h = out;
    yield [step, h];
  }
}
for (const c of P14.cases) {
  test(`P14 ${c.name}: ${c.why}`, () => {
    let i = 0;
    for (const [step, h] of p14Steps(c)) {
      const why = `${c.name} step ${++i}: ${step.why}`, exp = step.expected;
      const bySid = new Map(h.entries.map((e) => [e.sid, e]));
      if (exp.k) assert.deepEqual(Object.fromEntries(h.entries.map((e) => [e.sid, e.k])), exp.k, why);
      for (const [sid, v] of Object.entries(exp.approved || {})) assert.equal(bySid.get(sid).approved, v, why);
      for (const [sid, v] of Object.entries(exp.sim || {})) assert.deepEqual(bySid.get(sid).sim, v, why);
      for (const f of ["campaigns", "next", "seen"]) if (f in exp) assert.deepEqual(h[f], exp[f], `${why} (${f})`);
      if (exp.runs) assert.deepEqual(h.runs.map((r) => r.key), exp.runs, why);
      if (exp.days) assert.deepEqual(historyDays(h), exp.days, why);
      if ("count" in exp) assert.equal(h.entries.length, exp.count, why);
      for (const sid of exp.absent || []) assert.ok(!bySid.has(sid), why);
      for (const sid of exp.present || []) assert.ok(bySid.has(sid), why);
      // always: (start, sid) order; the live campaigns are exactly the K ids the entries hold
      assert.deepEqual(h.entries.map((e) => e.sid), [...h.entries].sort((x, y) => x.start - y.start || cmp(x.sid, y.sid)).map((e) => e.sid));
      const held = {};
      for (const e of h.entries) if (e.k) (held[e.k] ||= []).push(e.sid);
      const live = h.campaigns.filter((x) => !("merged_into" in x));
      assert.deepEqual(Object.fromEntries(live.map((x) => [x.id, x.sessions])), Object.fromEntries(Object.entries(held).map(([k, v]) => [k, v.length])), why);
      assert.deepEqual(Object.fromEntries(historyCampaigns(h).map((x) => [x.id, x.sids])), held, why);
      assert.ok(h.campaigns.every((x) => !("merged_into" in x) || x.merged_into in held), why);
    }
  });
}

test("history of a quiet fleet: 40 daily analyses without a flagged session keep at most 31 run rows and 31 days (the newest); a first day's flagged sessions go once 30 later days are analysed", () => {
  // review WP5-R2: the run rows, the days held and the timeline's columns used to grow to the 400-run cap while no newer
  // flagged session came (test_history_of_a_quiet_fleet_ages_with_its_analyses in test_campaigns.py)
  const cfg = makeConfig({}), d0 = 1790812800, day = 86400;
  const first = [1, 2].map((i) => ({ sid: `q${i}`, entity: `10.0.0.${i}`, start: d0 + 3600 * i, end: d0 + 3600 * i + 600, day: "2026-10-01",
    types: ["OUTLIER"], cluster: null, level: "possible", score: 50, patterns: [], dsts: ["185.220.101.47"], top: [], intel: [], approved: false }));
  for (const withEntries of [false, true]) {
    let h = null;
    for (let k = 0; k < 40; k++) {
      const from = d0 + k * day, to = d0 + (k + 1) * day;
      h = linkHistory(h, withEntries && k === 0 ? first : [], { key: runKey("cli", from, to), source_key: "cli", from, to, at: 1, basis: "b|2|x",
        source_filter: null, sources_analysed: 2, analysed: {} }, cfg, to + 3600);
      if (withEntries && k === 29) assert.deepEqual(h.entries.map((e) => e.k), ["K0001", "K0001"]);
      if (withEntries && k === 30) assert.deepEqual([h.entries, h.campaigns, h.next], [[], [], 2]); // cutoff d0 + 1 day
    }
    const days = historyDays(h);
    assert.deepEqual([h.runs.length, days.length, days[0], days.at(-1)], [31, 31, "2026-10-10", "2026-11-09"], String(withEntries));
    assert.deepEqual([h.entries, h.seen], [[], {}]);
  }
});

test("sha256Hex (synchronous, for plain-HTTP Splunk Web) and canonicalJson: known digests, UTF-8, block edges", () => {
  assert.equal(sha256Hex(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  assert.equal(sha256Hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert.equal(sha256Hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
  assert.equal(sha256Hex("a".repeat(1000)).slice(0, 16), "41edece42d63e8d9");
  assert.equal(sha256Hex("äöü€😀").slice(0, 16), "e1581654f779d836"); // UTF-8 bytes, as Python's hashlib
  assert.equal(sha256Hex("a".repeat(55)).slice(0, 12), "9f4390f8d30c"); // 55 and 56 bytes: the length word in one block or the next
  assert.equal(sha256Hex("a".repeat(56)).slice(0, 12), "b35439a4ac6f");
  assert.equal(canonicalJson({ b: [1.0, 0.95, 1e-7, "x\"\n"], a: null, c: true, 10: 1, 9: 2 }), '{"10":1,"9":2,"a":null,"b":[1,0.95,1e-7,"x\\"\\n"],"c":true}');
});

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
  assert.deepEqual([d.scope, d.age, d.flagged, d.cluster_only, d.approved_left_out], ["run", null, 6, 0, 0]);
  // the history is kept by default: the demo's run is in it (1 UTC data day, its 6 flagged sessions)
  assert.deepEqual(d.history, { on: true, days: 1, first: "2026-12-10", last: "2026-12-10", sessions: 6, approved: 0, missing: null, error: null });
  assert.deepEqual([d.similar_skipped, d.similar_max], [0, 2000]); // the similarity links ran (the demo has 6 flagged sessions)
  const [row] = d.rows;
  assert.deepEqual([row.id, row.max_level, row.sources, row.sessions, row.days, row.linked_by, row.intel, row.dimmed, row.cluster_only, row.routine_only],
    // (the built-in intel list is on by default and lists none of the demo's addresses: no keys, and no reason)
    ["R1", "suspected", R1_SOURCES, 4, ["2026-12-10"], ["same CLUSTER C1", "shared 45.77.12.9"], { keys: [], reason: null }, false, false, false]);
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

test("display only with the history: the anomalies (analysis, annotations, order, in-run campaign) are the same with the history off, holding 0 earlier runs, or holding 3 that link to this run", LIMIT, async () => {
  const { host, run: first } = await demoHost("campaigns-display-history"); // the history held nothing before it
  assert.equal((await host.db.getValue("campaign_history")).runs.length, 1);
  // 3 earlier analyses of the same source IPs (1, 2 and 3 days before): their sessions link to this run's
  for (const days of [3, 2, 1]) {
    const r = structuredClone(first);
    for (const e of r.campaigns.entries) { e.sid = `${e.sid}#${days}`; e.start -= days * 86400; e.end -= days * 86400; e.day = utcDay(e.start); }
    for (const x of r.results) { x.start -= days * 86400; x.end -= days * 86400; } // (the run's range: its sessions' first start to last end)
    await host.writeHistory(r);
  }
  const { run: three } = await host.call("detect", {});
  const held = await host.db.getValue("campaign_history");
  assert.equal(held.runs.length, 4);
  assert.deepEqual(new Set(held.entries.filter((e) => e.entity === "10.10.1.40").map((e) => e.k)), new Set(["K0001"]));
  await host.call("setConfig", { settings: { campaignHistory: false } });
  const { run: off } = await host.call("detect", {});
  for (const r of [three, off]) {
    assert.deepEqual(r.anomalies.map((a) => a.session_id), first.anomalies.map((a) => a.session_id));
    assert.deepEqual(r.anomalies, first.anomalies);
    assert.deepEqual(r.campaigns, first.campaigns);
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

test("withUnrecorded (across days): a \"not recorded\" cell is a fourth series, \"?\" on no fill with a dashed outline (not hatched), named in the legend and the tooltip; no such cell, no change", LIMIT, async () => {
  newPage();
  globalThis.getComputedStyle = () => ({ getPropertyValue: () => "#808080" });
  const ui = await loadUi({ "./charts.jsx": ["campaignTimelineOption", "themeVars"], "./views/campaigns.jsx": ["withUnrecorded", "UNRECORDED_WORDS"] });
  echarts.setPlatformAPI({ measureText: (text) => ({ width: String(text).length * 7 }) });
  const t = ui.themeVars();
  const lanes = [{ label: "K0001", cells: [{ t: 0, state: "unrecorded", n: null }, { t: 86400, state: "flagged", n: 2 }, { t: 172800, state: "none", n: null }] },
                 { label: "K0002", cells: [{ t: 0, state: "analysed", n: 0 }, { t: 86400, state: "unrecorded", n: null }, { t: 172800, state: "flagged", n: 1 }] }];
  const base = ui.campaignTimelineOption({ t, unit: 86400, buckets: [0, 86400, 172800], lanes });
  const plain = lanes.map((l) => ({ ...l, cells: l.cells.map((c) => (c.state === "unrecorded" ? { ...c, state: "none" } : c)) }));
  const noneOnly = ui.campaignTimelineOption({ t, unit: 86400, buckets: [0, 86400, 172800], lanes: plain });
  assert.equal(ui.withUnrecorded(noneOnly, plain, t), noneOnly);
  const option = ui.withUnrecorded(base, lanes, t);
  assert.deepEqual(option.series.map((x) => x.name), ["flagged", "analysed, none in this campaign", "no analysed session", "not recorded"]);
  assert.deepEqual(option.visualMap.seriesIndex, [0, 1, 2, 3]);
  const c = echarts.init(null, null, { renderer: "svg", ssr: true, width: 600, height: 200 });
  try {
    c.setOption(option);
    const cells = [];
    for (let k = 0; k < 4; k++) {
      const data = c.getModel().getSeriesByIndex(k).getData();
      for (let i = 0; i < data.count(); i++) {
        const el = data.getItemGraphicEl(i);
        cells.push({ x: data.get("x", i), y: data.get("y", i), label: el.getTextContent()?.style?.text, hatched: !!el.style.decal, dashed: Array.isArray(el.style.lineDash) || el.style.lineDash === "dashed" });
      }
    }
    cells.sort((p, q) => p.y - q.y || p.x - q.x);
    assert.deepEqual(cells.map((x) => [x.label, x.hatched, x.dashed]), [["?", false, true], ["2", false, false], ["–", true, false],
      ["0", false, false], ["?", false, true], ["1", false, false]]);
    // the tooltip: the lane, the day and the words of the state
    const tip = option.tooltip.formatter({ value: [0, 0, 0], data: { state: "unrecorded" } });
    assert.ok(tip.startsWith("K0001<br/>") && tip.endsWith(ui.UNRECORDED_WORDS), tip);
    assert.ok(option.tooltip.formatter({ value: [2, 0, 0], data: { state: "none" } }).endsWith("no analysed session"));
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
/** The Overview's Campaigns tile: [value, note, element name]. */
const campaignsTileOf = (root) => {
  const tile = find(root, (el) => hasClass(el, "fp-tile") && find(el, (x) => hasClass(x, "label"))?.textContent === "Campaigns");
  return [find(tile, (x) => hasClass(x, "value")).textContent, find(tile, (x) => hasClass(x, "note")).textContent, tile.localName];
};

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

/** The Campaigns tab's This run (the history is on by default, so it opens Across days). */
async function thisRun(page) {
  await click(byText(page.root, "button", "This run"));
  await settle(12);
}

test("page: the Campaigns tab lists R1 in 9 columns, draws the timeline's three states, and opens the detail card; Open in Anomalies narrows the table to its members", LIMIT, async () => {
  const page = await appPage(demo.host, "campaigns");
  try {
    assert.equal(page.selected(), "Campaigns");
    const tabs = findAll(page.root, (el) => el.getAttribute("role") === "tab").map((el) => el.textContent.replace(/\d+$/, ""));
    assert.deepEqual(tabs.slice(0, 5), ["Overview", "Anomalies", "Patterns", "Campaigns", "Threat IPs"]);
    // the history is on by default, so the tab opens Across days: the demo's campaign there is K0001
    assert.ok(card(page.root, "Campaigns: across days"), "Across days first");
    assert.deepEqual(bodyRows(tableIn(page.root, "Campaigns across days")).map((r) => r.getAttribute("data-row-key")), ["K0001"]);
    await thisRun(page);
    const head = card(page.root, "Campaigns: this run");
    assert.ok(head, "the header card");
    assert.ok(find(head, (el) => el.getAttribute("role") === "status" && el.textContent
      === "Campaign history: on · 1 day held (2026-12-10 – 2026-12-10, UTC data days) · 6 flagged sessions · 0 approved sessions left out."), "the header line");
    assert.ok(find(head, (el) => el.localName === "p" && el.textContent === "6 flagged sessions in this run · 0 approved sessions left out · 1 campaign."), "the run's line");
    const list = tableIn(page.root, "Campaigns in this run");
    assert.deepEqual(findAll(list, (el) => el.localName === "th").map((th) => th.textContent),
      ["Campaign", "Max level", "Source IPs", "Sessions", "Days", "Patterns", "Linked by", "Intel", "Reviewed"]);
    const [tr] = bodyRows(list);
    const cells = findAll(tr, (el) => el.localName === "td").map((td) => td.textContent);
    assert.deepEqual([cells[0], cells[2], cells[3], cells[4], cells[6], cells[8]], ["R1", "4", "4", "1", "same CLUSTER C1; shared 45.77.12.9", "4 not reviewed"]);
    assert.equal(cells[7], "none"); // the built-in intel list is on and lists none of its addresses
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

test("page: switching Across days ↔ This run shows \"Loading…\" until the new scope's answer comes, never the other scope's campaigns under its title (review WP11-F2)", LIMIT, async () => {
  const { host } = demo;
  // the engine's answer for one scope held back until the test releases it (Splunk Web: 20-60 ms)
  const held = { scope: null, release: null };
  host.call = async function (method, args = {}) {
    if (method === "campaigns" && args.scope === held.scope) await new Promise((done) => { held.release = done; });
    return EngineHost.prototype.call.call(this, method, args);
  };
  const page = await appPage(host, "campaigns");
  const keys = () => findAll(page.root, (el) => el.localName === "tr" && el.hasAttribute("data-row-key")).map((r) => r.getAttribute("data-row-key"));
  const loading = () => !!find(page.root, (el) => el.getAttribute("role") === "status" && el.textContent === "Loading…");
  try {
    assert.ok(card(page.root, "Campaigns: across days"));
    assert.deepEqual(keys(), ["K0001"]);
    for (const [to, title, list, key] of [["run", "Campaigns: this run", "Campaigns in this run", "R1"], ["days", "Campaigns: across days", "Campaigns across days", "K0001"]]) {
      held.scope = to;
      await click(byText(page.root, "button", to === "run" ? "This run" : "Across days"));
      await settle(12);
      assert.ok(held.release, `the ${to} answer is held`);
      // while it is held: no campaign of the other scope, no card or list of this scope, but "Loading…"
      assert.deepEqual(keys(), [], `no row while the ${to} answer is held`);
      assert.ok(!card(page.root, title) && !tableIn(page.root, list), `no ${title} card yet`);
      assert.ok(loading(), "Loading…");
      held.scope = null;
      held.release();
      held.release = null;
      await settle(12);
      assert.ok(card(page.root, title), title);
      assert.deepEqual(bodyRows(tableIn(page.root, list)).map((r) => r.getAttribute("data-row-key")), [key]);
      assert.ok(!loading());
    }
  } finally { page.close(); delete host.call; held.release?.(); }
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
    await thisRun(page);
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
    // the Overview tile: R1 is not cluster-only; the history (on by default) holds the demo's run: K0001 over 1 day (spec 2.7)
    await page.open("Overview");
    assert.deepEqual(campaignsTileOf(page.root), ["1", "in this run · 1 across 1 day in history", "button"]);
    await click(find(page.root, (el) => hasClass(el, "fp-tile") && find(el, (x) => hasClass(x, "label"))?.textContent === "Campaigns"));
    await settle(8);
    assert.equal(page.selected(), "Campaigns");
  } finally { page.close(); }
  // the history off: "history off", and the Overview reads no history for it
  await host.call("setConfig", { settings: { campaignHistory: false } });
  const calls = [];
  host.call = async function (method, args = {}) { calls.push(`${method}${args?.summary ? " summary" : ""}`); return EngineHost.prototype.call.call(this, method, args); };
  const off = await appPage(host, "overview");
  try {
    assert.deepEqual(campaignsTileOf(off.root), ["1", "in this run · history off", "button"]);
    assert.ok(!calls.includes("campaigns summary"), calls.join());
  } finally { off.close(); delete host.call; await host.call("setConfig", { settings: { campaignHistory: true } }); }
  // a session not in a campaign: no line
  const other = run.anomalies.find((a) => !a.campaign);
  const page2 = await appPage(host, "anomalies");
  try {
    await click(find(page2.root, (el) => el.localName === "tr" && el.getAttribute("data-row-key") === other.session_id));
    await settle(12);
    assert.ok(!find(page2.root, (el) => el.localName === "dt" && el.textContent === "Campaign"));
  } finally { page2.close(); }
});

test("Overview tile: only campaigns that are not cluster-only are counted (the cluster-only ones in the note), then the history's part; a run made before 0.5.0 shows –", LIMIT, async () => {
  const ui = await loadUi({ "./views/overview.jsx": ["campaignTile"] }, { charts: "stub" });
  const camp = (id, clusterOnly) => ({ id, cluster_only: clusterOnly });
  const run = (list) => ({ format_version: 2, patterns: {}, campaigns: list && { v: 1, campaigns: list } });
  assert.deepEqual(ui.campaignTile(run([camp("R1", true)])), { value: "0", note: "+1 cluster only" });
  assert.deepEqual(ui.campaignTile(run([camp("R1", false), camp("R2", true), camp("R3", false)])), { value: "2", note: "+1 cluster only" });
  assert.deepEqual(ui.campaignTile(run([])), { value: "0", note: "in this run" });
  assert.equal(ui.campaignTile(run(null)).value, "–");
  // the campaign history's part (spec 2.7; review WP11-F3): "{k} across {d} days in history", "history off", "history empty";
  // none while not read (null) or for a history a newer version wrote
  const two = run([camp("R1", false), camp("R2", true)]);
  assert.deepEqual(ui.campaignTile(two, { on: true, days: 30, campaigns: 12, sessions: 80 }), { value: "1", note: "+1 cluster only · 12 across 30 days in history" });
  assert.deepEqual(ui.campaignTile(run([camp("R1", false)]), { on: true, days: 1, campaigns: 1 }), { value: "1", note: "in this run · 1 across 1 day in history" });
  assert.deepEqual(ui.campaignTile(run([]), { on: true, days: 2, campaigns: 0 }), { value: "0", note: "in this run · 0 across 2 days in history" });
  assert.deepEqual(ui.campaignTile(run([]), { on: true, days: 0, campaigns: 0, sessions: 0 }), { value: "0", note: "in this run · history empty" });
  assert.deepEqual(ui.campaignTile(two, { on: false }), { value: "1", note: "+1 cluster only · history off" });
  assert.deepEqual(ui.campaignTile(two, { on: true, newer: true, days: 0 }), { value: "1", note: "+1 cluster only" });
  assert.deepEqual(ui.campaignTile(two, { on: true, days: 3 }), { value: "1", note: "+1 cluster only" }); // (no count: not shown)
  assert.deepEqual(ui.campaignTile(run(null), { on: false }), { value: "–", note: ui.campaignTile(run(null)).note }); // a run before 0.5.0: its reason only
});

// ------------------------------------------------------------------ across days (spec 2.4, 3.15; WP5)
// the seeded history (test/fixtures/history_30d.json): 30 daily runs from files (2026-11-01 to 11-30), 40 campaigns across
// days and 4 cluster-only groups, a baseline rebuilt on 2026-11-16; campaigns 10.40.{0,10,20,30}.1 are one source IP at
// 02:00-02:10 UTC on 5 days
const H30 = JSON.parse(readFileSync(new URL("./fixtures/history_30d.json", import.meta.url), "utf8"));
const SCHEDULED = ["10.40.0.1", "10.40.10.1", "10.40.20.1", "10.40.30.1"];

test("across days: the seeded 30-day history's rows (40 campaigns, 4 cluster-only), \"looks scheduled\", \"new in this run\", and the timeline's days and rebuild", LIMIT, () => {
  const h = cleanHistory(H30);
  const camps = historyCampaigns(h);
  const rows = historyRows(h, camps, { runKey: h.runs.at(-1).key });
  assert.deepEqual([rows.filter((r) => !r.cluster_only).length, rows.filter((r) => r.cluster_only).length], [40, 4]);
  assert.deepEqual(rows.filter((r) => r.scheduled).map((r) => r.sources.join()).sort(), SCHEDULED);
  assert.ok(rows.filter((r) => r.scheduled).every((r) => r.days.length === 5 && r.sessions === 5 && r.linked_by.length === 1 && r.linked_by[0].startsWith("shared 203.0.")));
  // a run of a day later with two source IPs never seen, sharing an address: its campaign is new in this run; the others not
  const t = Date.parse("2026-12-01T05:00:00Z") / 1000;
  const fresh = ["10.43.0.1", "10.43.0.2"].map((ip, i) => ({ sid: `${ip}@x`, entity: ip, start: t + i, end: t + 600, day: "2026-12-01", types: ["OUTLIER"],
    cluster: null, level: "likely", score: 70, patterns: [], dsts: ["198.51.100.77"], top: [], intel: [], approved: false }));
  const key = runKey("files", t, t + 3600);
  const h2 = linkHistory(h, fresh, { key, source_key: "files", from: t, to: t + 3600, at: 1, basis: "1794800000000|2|0123456789ab", source_filter: null,
    sources_analysed: 2, analysed: {} }, makeConfig(), t + 3600);
  const rows2 = historyRows(h2, historyCampaigns(h2), { runKey: key });
  assert.deepEqual(rows2.filter((r) => r.new_in_run).map((r) => r.sources), [["10.43.0.1", "10.43.0.2"]]);
  assert.equal(rows.filter((r) => r.new_in_run).length, 0);
  // the timeline: a bucket per UTC day held, the rebuild day, the first 30 campaigns of the list
  const tl = historyTimeline(h, camps, rows.filter((r) => !r.cluster_only));
  assert.deepEqual([tl.unit, tl.buckets.length, utcDay(tl.buckets[0]), utcDay(tl.buckets.at(-1)), tl.rebuilt, tl.lanes.length, tl.more],
    [86400, 30, "2026-11-01", "2026-11-30", ["2026-11-16"], 30, 10]);
  // looksScheduled: within an hour, also across midnight; 2 days or 2 source IPs are not enough
  const m = (ip, day, hm) => ({ entity: ip, day, start: Date.parse(`${day}T${hm}:00Z`) / 1000 });
  assert.equal(looksScheduled([m("a", "2026-11-01", "23:50"), m("a", "2026-11-02", "00:20"), m("a", "2026-11-03", "23:40")]), true);
  assert.equal(looksScheduled([m("a", "2026-11-01", "02:00"), m("a", "2026-11-02", "03:01"), m("a", "2026-11-03", "02:30")]), false);
  assert.equal(looksScheduled([m("a", "2026-11-01", "02:00"), m("a", "2026-11-02", "02:00")]), false);
  assert.equal(looksScheduled([m("a", "2026-11-01", "02:00"), m("b", "2026-11-02", "02:00"), m("a", "2026-11-03", "02:00")]), false);
});

test("page: Across days with the seeded 30-day history and no run: the header, 40 campaigns, Show cluster-only groups (4), the rebuild in the Table view, a scheduled campaign's detail", LIMIT, async () => {
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "campaigns-h30-page" });
  await host.db.setValue("campaign_history", structuredClone(H30));
  const page = await appPage(host, "campaigns");
  try {
    const head = card(page.root, "Campaigns: across days");
    assert.ok(head, "Across days without a run");
    assert.ok(find(head, (el) => el.getAttribute("role") === "status" && el.textContent
      === "Campaign history: on · 30 days held (2026-11-01 – 2026-11-30, UTC data days) · 647 flagged sessions · 0 approved sessions left out."));
    assert.equal(byText(page.root, "button", "Across days").getAttribute("aria-pressed"), "true");
    assert.equal(byText(page.root, "button", "This run").getAttribute("aria-pressed"), "false");
    // no run: This run cannot be chosen (it would leave a page without the switch), and says why (review WP5-R5)
    const thisRunButton = byText(page.root, "button", "This run");
    assert.deepEqual([thisRunButton.disabled, thisRunButton.getAttribute("title")], [true, "No detection run yet: load data and Analyse on Data & baseline."]);
    assert.equal(bodyRows(tableIn(page.root, "Campaigns across days")).length, 40);
    const box = find(page.root, (el) => el.localName === "input" && el.parentNode?.textContent.includes("Show cluster-only groups (4)"));
    assert.equal(box.checked, false);
    await toggle(box);
    await settle(12);
    assert.equal(bodyRows(tableIn(page.root, "Campaigns across days")).length, 44);
    // the timeline over days: 30 lanes of the list, the rebuild marked in the Table view and named below it
    const chart = globalThis.fpCharts.filter((c) => c.label?.startsWith("Campaigns over time: 30 lanes over 30 days")).at(-1);
    assert.deepEqual([chart.option.unit, chart.option.buckets.length, chart.option.lanes.length], [86400, 30, 30]);
    // a day before a source IP's first flagged session that a run analysed is "not recorded" (?), never "–" (review WP5-R1):
    // every day of this history was analysed for all source IPs, so no cell of its lanes is "–"
    const states = {};
    for (const l of chart.option.lanes) for (const c of l.cells) states[c.state] = (states[c.state] || 0) + 1;
    assert.deepEqual(states, { flagged: 123, analysed: 384, unrecorded: 393 });
    assert.ok(chart.label.includes("analysed with none in this campaign (0), not recorded (?) or – (no analysed session)"), chart.label);
    assert.ok(find(head, (el) => el.localName === "p" && el.textContent.includes("–, hatched: no session of its source IPs was analysed. "
      + "?, dashed: not recorded (analysed days are kept only from a source IP's first flagged session on). Click a lane")));
    assert.ok(find(head, (el) => el.localName === "p" && el.textContent.startsWith("Baseline rebuilt: 2026-11-16. Similarity links do not cross a rebuild")));
    await click(byText(head, "button", "Table view"));
    await settle(8);
    const days = bodyRows(tableIn(page.root, "Campaigns over time (table)")).map((r) => findAll(r, (el) => el.localName === "td")[0].textContent);
    assert.equal(days.length, 30);
    const unrecorded = findAll(tableIn(page.root, "Campaigns over time (table)"), (el) => el.localName === "span" && el.textContent === "?");
    assert.equal(unrecorded.length, 393);
    assert.ok(unrecorded.every((el) => el.getAttribute("title") === "not recorded: the history keeps a source IP's analysed days only from its first flagged session on"));
    assert.deepEqual(days.filter((d) => d.includes("rebuilt")), ["2026-11-16 (baseline rebuilt)"]);
    // a scheduled campaign: its badge, and its detail's line
    const tr = bodyRows(tableIn(page.root, "Campaigns across days")).find((r) => findAll(r, (el) => el.localName === "td")[2].textContent === "1"
      && r.textContent.includes("looks scheduled"));
    assert.ok(tr, "a row badged looks scheduled");
    await click(tr);
    await settle(12);
    const det = card(page.root, `Campaign ${tr.getAttribute("data-row-key")}`);
    assert.ok(det, "the detail");
    assert.ok(find(det, (el) => el.localName === "dd" && el.textContent.startsWith("One source IP on 3 or more days, every session starting within 30 minutes")));
    // no run: every member is from an earlier run, and Open in Anomalies says why it cannot
    const rowsOf = bodyRows(tableIn(det, `Sessions of ${tr.getAttribute("data-row-key")}`));
    assert.ok(rowsOf.length === 5 && rowsOf.every((r) => r.textContent.includes("earlier run")));
    const open = byText(det, "button", "Open in Anomalies");
    assert.deepEqual([open.disabled, open.getAttribute("title")], [true, "None of its sessions is from the last analysis."]);
  } finally { page.close(); }
});

test("page: no run, and another tab turns the campaign history on while the Campaigns tab is open: Across days is shown with its switch, never a page without it (This run stays disabled)", LIMIT, async () => {
  // review WP5-R5: without a run, This run was an empty card without the switch; the tab opened with the history off starts
  // on This run, so the history turned on elsewhere must not leave it there
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "campaigns-no-run-switch" });
  await host.db.setValue("campaign_history", structuredClone(H30));
  await host.call("setConfig", { settings: { campaignHistory: false } });
  const page = await appPage(host, "campaigns");
  try {
    assert.ok(!card(page.root, "Campaigns: across days"));
    await host.call("setConfig", { settings: { campaignHistory: true } });
    host.emit({ type: "status", patch: { settings: (await host.call("status")).settings } });
    await settle(16);
    const head = card(page.root, "Campaigns: across days");
    assert.ok(head, "Across days, with the switch");
    assert.equal(byText(head, "button", "Across days").getAttribute("aria-pressed"), "true");
    assert.equal(byText(head, "button", "This run").disabled, true);
    assert.equal(bodyRows(tableIn(page.root, "Campaigns across days")).length, 40);
  } finally { page.close(); }
});

test("page: Clear campaign history… in Settings asks with the stored history's days and sessions while the history is off; a history a newer version wrote is named in the Campaigns header, and Clear asks without numbers", LIMIT, async () => {
  const { host } = await demoHost("campaigns-clear-off");
  const held = (await host.call("campaigns", { scope: "days", summary: true })).history;
  assert.ok(held.days >= 1 && held.sessions === 6);
  await host.call("setConfig", { settings: { campaignHistory: false } });
  const asked = [];
  globalThis.confirm = (q) => { asked.push(q); return false; };
  let page = await appPage(host, "settings");
  try {
    await click(byText(page.root, "button", "Clear campaign history…"));
    await settle(8);
    assert.deepEqual(asked, [`Delete the campaign history kept in this browser (${held.days} day${held.days === 1 ? "" : "s"}, 6 sessions)?`]);
    assert.equal((await host.db.getValue("campaign_history")).entries.length, 6);
  } finally { page.close(); }
  const newer = { v: 2, note: "a later format", entries: [] };
  await host.db.setValue("campaign_history", structuredClone(newer));
  await host.call("setConfig", { settings: { campaignHistory: true } });
  page = await appPage(host, "campaigns");
  try {
    assert.ok(find(page.root, (el) => el.getAttribute("role") === "status" && el.textContent === "Campaign history: on · written by a newer FortiPrint version, "
      + "so it is not read or changed here (Clear campaign history… starts a new one)."));
    assert.ok(!find(page.root, (el) => el.localName === "p" && el.textContent.startsWith("No flagged sessions are kept yet")));
    asked.length = 0;
    await click(byText(page.root, "button", "Clear campaign history…"));
    await settle(8);
    assert.deepEqual(asked, ["Delete the campaign history kept in this browser? A newer FortiPrint version wrote it, so its days and sessions cannot be counted here."]);
    assert.deepEqual(await host.db.getValue("campaign_history"), newer);
  } finally { page.close(); }
  // no run: the header still says so (not "No detection run yet" alone)
  await host.call("clear", { what: "run" });
  page = await appPage(host, "campaigns");
  try {
    assert.ok(find(page.root, (el) => el.getAttribute("role") === "status" && el.textContent.startsWith("Campaign history: on · written by a newer FortiPrint version")));
  } finally { page.close(); globalThis.confirm = undefined; }
});

test("page: Across days on the demo with an earlier run: earlier sessions do not open; Mark campaign as expected… asks first and labels all; Approve a source… fills Settings and marks its tab; Clear asks first; a failed write is named", LIMIT, async () => {
  const { host, run } = await demoHost("campaigns-days-page");
  const r = structuredClone(run);
  for (const e of r.campaigns.entries) { e.sid = `${e.sid}#e`; e.start -= 86400; e.end -= 86400; e.day = utcDay(e.start); }
  for (const x of r.results) { x.start -= 86400; x.end -= 86400; }
  await host.writeHistory(r);
  const asked = [];
  let answer = false;
  globalThis.confirm = (q) => { asked.push(q); return answer; };
  const page = await appPage(host, "campaigns");
  try {
    const head = card(page.root, "Campaigns: across days");
    assert.ok(find(head, (el) => el.getAttribute("role") === "status" && el.textContent
      === "Campaign history: on · 2 days held (2026-12-09 – 2026-12-10, UTC data days) · 12 flagged sessions · 0 approved sessions left out."));
    const list = tableIn(page.root, "Campaigns across days");
    assert.deepEqual(bodyRows(list).map((x) => x.getAttribute("data-row-key")).sort(), ["K0001", "K0002", "K0003"]);
    await click(bodyRows(list).find((x) => x.getAttribute("data-row-key") === "K0001"));
    await settle(12);
    const det = card(page.root, "Campaign K0001");
    const sessions = bodyRows(tableIn(det, "Sessions of K0001"));
    assert.equal(sessions.length, 8);
    const earlier = sessions.filter((x) => x.textContent.includes("earlier run"));
    assert.equal(earlier.length, 4);
    assert.ok(find(det, (el) => el.localName === "p" && el.textContent.startsWith("Sessions of earlier runs read \"earlier run\"")));
    // Why linked: each line names its two sessions' UTC days (the same source IPs link on both days)
    const why = findAll(det, (el) => el.localName === "li").map((el) => el.textContent);
    assert.ok(why.some((t) => /^shared 45\.77\.12\.9: 10\.10\.1\.4\d \(2026-12-09\) and 10\.10\.1\.4\d \(2026-12-10\)$/.test(t)), why.join(" | "));
    assert.ok(why.some((t) => /^same CLUSTER C1 of one run: 10\.10\.1\.40 \(2026-12-10\) and 10\.10\.1\.4\d \(2026-12-10\)$/.test(t)), why.join(" | "));
    await click(earlier[0]);
    await settle(8);
    assert.equal(page.selected(), "Campaigns", "an earlier run's session does not open");
    // Mark campaign as expected…: asked first; no: nothing labelled
    await click(byText(det, "button", "Mark campaign as expected…"));
    await settle(8);
    assert.deepEqual(asked, ["Label all 8 sessions of K0001 as expected?"]);
    assert.deepEqual(Object.keys((await host.call("dispositions")).entries), []);
    answer = true;
    await click(byText(card(page.root, "Campaign K0001"), "button", "Mark campaign as expected…"));
    await settle(12);
    const disp = (await host.call("dispositions")).entries;
    assert.equal(Object.keys(disp).length, 8);
    assert.ok(Object.keys(disp).filter((sid) => sid.endsWith("#e")).length === 4 && Object.values(disp).every((d) => d.label === "expected"));
    // reviewed: dimmed, and the list's Reviewed column says so
    assert.ok(find(tableIn(page.root, "Campaigns across days"), (el) => el.localName === "td" && el.textContent.startsWith("8 expected")));
    // Approve a source…: the chosen source IP added to Approved sources (unsaved), Settings shown at the field
    const det2 = card(page.root, "Campaign K0001");
    const pick = find(det2, (el) => el.localName === "select" && el.getAttribute("aria-label") === "Source IP to approve");
    await choose(pick, "10.10.1.42");
    await click(byText(det2, "button", "Approve a source…"));
    await settle(12);
    assert.ok(page.selected().startsWith("Settings"));
    const field = page.document.getElementById("fp-set-approved_sources");
    assert.ok(field.value.endsWith("10.10.1.42, , "), JSON.stringify(field.value));
    assert.equal(page.document.activeElement, field);
    await page.open("Overview");
    assert.ok(find(find(page.root, (el) => el.getAttribute("role") === "tab" && el.textContent.startsWith("Settings")), (el) => el.getAttribute("class") === "fp-tabdot"),
      "the Settings tab is marked: the line is an unsaved edit");
    await page.open("Campaigns");
    // a failed write of the last run: named in the header
    host.historyError = { message: "QuotaExceededError: full", run: historyRunMeta(host.run, host.cfg, host.baselineInfo).key };
    await click(byText(page.root, "button", "This run"));
    await settle(12);
    assert.ok(find(page.root, (el) => el.localName === "p" && el.textContent === "The history does not hold the last analysis: saving it failed (QuotaExceededError: full)."));
    host.historyError = null;
    // Clear campaign history…: asked first, with the days and sessions held
    answer = false;
    asked.length = 0;
    await click(byText(page.root, "button", "Clear campaign history…"));
    await settle(8);
    assert.deepEqual(asked, ["Delete the campaign history kept in this browser (2 days, 12 sessions)?"]);
    assert.ok(await host.db.getValue("campaign_history"));
    answer = true;
    await click(byText(page.root, "button", "Clear campaign history…"));
    await settle(12);
    assert.equal(await host.db.getValue("campaign_history"), undefined);
    assert.ok(find(page.root, (el) => el.getAttribute("role") === "status" && el.textContent === "Campaign history: on · nothing held yet."));
    assert.ok(find(page.root, (el) => el.localName === "p" && el.textContent.startsWith("The history does not hold the last analysis: it was analysed while the history was off, or the history was cleared")));
  } finally { page.close(); globalThis.confirm = undefined; }
});
