import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { execFileSync } from "node:child_process";
import { pathToFileURL } from "node:url";
import { EngineHost, sessionIntel, parseCsvRows, runWarningsOf, destinationRows, destinationFilter, percentileStats, featurePercentiles, historyDetail, historyTimeline,
  historyRows, HISTORY_NEWER, intelPrep, contactsFor } from "../src/worker/host.js";
import { contactsFromFlows } from "../src/engine/intel.js";
import { contactsCoverage } from "../src/worker/threats.js";
import { splunkContactsLine, intelCoverage } from "../src/ui/triage.js";
import { buildEdgesSpl, buildSkewSpl, buildRawEventsSpl, buildPairEventsSpl, validateSource, dataModelParts, dmFilterWarnings, parseHosts, hostPushdown, hostPushdownNote } from "../src/splunk/spl.js";
import { SplunkClient } from "../src/splunk/rest.js";
import { EdgeRowAssembler } from "../src/splunk/rows.js";
import { makeConfig, appliedThresholds, parseIntelList, parseIntelIgnore } from "../src/engine/config.js";
import { sessionize, serviceOf, ProfileStore, edgeSequence, aggregate, fingerprintAgg, annotateAnomaly, heuristicAnalysis, utcDay, linkHistory, runKey,
  historyCampaigns } from "../src/engine/index.js";
import { VectorDB } from "../src/vdb/db.js";
import { SparseVectorStore } from "../src/vdb/sparse.js";
import { encodeBundle, decodeBundle, cleanBaselineInfo, cleanTune, cleanDispositions, mergeDispositions, PERCENTILE_FEATURES } from "../src/worker/formats.js";
import { MemoryBackend } from "../src/vdb/storage.js";
import { demoDir, capAggs } from "./_demo.mjs";
import { EngineClient } from "../src/app/engine.js";

const file = (p) => { const b = readFileSync(p); return { name: p.split("/").pop(), data: b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) }; };
const EXPECTED = ["10.10.1.15", "10.10.1.23", "10.10.1.40", "10.10.1.41", "10.10.1.42", "10.10.1.43"];
const textFile = (name, text) => { const b = Buffer.from(text); return { name, data: b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) }; };
// the session settings of a config, as baselines and runs record them
const paramsOf = (cfg) => ({ idle_gap: cfg.idle_gap, window: cfg.window, min_flows: cfg.min_flows, session_cap: cfg.session_cap,
                             sources: cfg.sources, internal_nets: cfg.internal_nets });
const LEGACY_BUNDLE = "This bundle holds a baseline in fingerprint format 1 from an older version. Rebuild the baseline here from Splunk "
  + "or log files (or import the bundle into the version that exported it).";

test("EngineHost: files -> baseline -> tune -> detect -> graph/map -> bundle round-trip", async () => {
  const D = demoDir();
  const events = [];
  const host = new EngineHost((e) => events.push(e));
  let st = await host.call("init", { dbName: "t1" });
  assert.equal(st.backend, "memory"); // Node has no IndexedDB: in-memory fallback

  const b = await host.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  assert.ok(b.sessions > 500 && b.hosts > 20);
  st = await host.call("buildBaseline", { mode: "replace" });
  assert.equal(st.baseline.sessions, b.sessions);
  assert.deepEqual(st.baseline.readers, ["events"]); // FortiGate logs parsed here read like raw events

  const t = await host.call("tune", {});
  assert.ok(t.suggested_outlier_threshold > 0.5 && t.suggested_outlier_threshold < 1);
  assert.equal(t.loo_hist.counts.reduce((a, x) => a + x, 0), t.sampled);

  await host.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`)] });
  const { summary, run } = await host.call("detect", {});
  assert.deepEqual([...new Set(run.anomalies.map((a) => a.entity))].sort(), EXPECTED);
  assert.equal(summary.clusters, 1);
  assert.ok(events.some((e) => e.type === "progress" && e.op === "detect"));

  const top = run.anomalies[0];
  const det = await host.call("sessionDetail", { sessionId: top.session_id });
  assert.equal(det.collection, "live");
  assert.ok(det.doc.text.startsWith("Key Signals:"));
  assert.ok(det.doc.edges.length > 0);
  assert.equal(det.neighbours.any.length, 5);
  assert.ok(det.neighbours.other_hosts.every((h) => h.meta.entity !== top.entity));
  assert.ok(det.neighbours.any[0].text);
  assert.ok(Math.abs(det.neighbours.any[0].score - top.nn_score) < 1e-3);

  const q = await host.call("query", { sessionId: top.session_id, k: 3, onlyEntity: top.entity });
  assert.ok(q.hits.every((h) => h.meta.entity === top.entity));

  const g = await host.call("graph", { scope: "anomalies", layout: "columns" });
  assert.ok(g.nodes.some((n) => n.kind === "host") && g.nodes.some((n) => n.kind === "peer"));
  assert.ok(g.edges.some((e) => e.kind === "similar"));
  assert.equal(Object.keys(g.pos).length, g.nodes.length);
  const g2 = await host.call("graph", { scope: "all", layout: "force", iterations: 50 });
  assert.ok(g2.nodes.length > g.nodes.length);

  const pca = await host.call("embeddingMap", { method: "pca" });
  assert.equal(pca.points.length, st.baseline.sessions + run.sessions);
  assert.ok(pca.points.every((p) => Number.isFinite(p.x) && Number.isFinite(p.y)));
  const um = await host.call("embeddingMap", { method: "umap", maxBaseline: 300, maxLive: 100 });
  assert.ok(um.points.length >= 300 && um.points.every((p) => Number.isFinite(p.x)));
  // a tight live sample still draws every flagged session
  const few = await host.call("embeddingMap", { method: "pca", maxBaseline: 50, maxLive: 8 });
  const drawn = new Set(few.points.filter((p) => p.kind === "live").map((p) => p.session_id));
  assert.ok(run.anomalies.every((a) => drawn.has(a.session_id)));
  assert.equal(few.sampled.live[0], drawn.size);
  assert.ok(drawn.size <= Math.max(8, run.anomalies.length + 1));

  const stats = await host.call("vdbStats", {});
  assert.ok(stats.baseline.avg_nnz > 10 && stats.baseline.density < 0.1);

  const prompt = await host.call("prompt", { sessionId: top.session_id });
  assert.ok(prompt.prompt.includes("SESSION EVIDENCE"));

  // export the baseline and import it into a fresh engine: same detections
  const bundle = await host.call("exportBundle", {});
  const host2 = new EngineHost(() => {});
  await host2.call("init", { dbName: "t2" });
  await host2.call("importBundle", { data: bundle.data });
  await host2.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`)] });
  const run2 = (await host2.call("detect", {})).run;
  assert.deepEqual(run2.results.map((r) => r.nn_score), run.results.map((r) => r.nn_score));

  const csv = await host.call("exportRun", { format: "csv" });
  assert.equal(csv.text.split("\n").length, run.sessions + 1);
  // a log-supplied entity that a spreadsheet would run as a formula is neutralised
  const saved = host.run.results[0].entity;
  host.run.results[0].entity = '=HYPERLINK("http://x","y")';
  const evil = (await host.call("exportRun", { format: "csv" })).text.split("\n")[1];
  assert.ok(evil.includes(`"'=HYPERLINK(""http://x"",""y"")"`), evil);
  host.run.results[0].entity = saved;
  assert.ok(!(await host.call("exportRun", { format: "csv" })).text.includes("'"));

  // bundle metadata is rebuilt from known fields: no prototype keys, no strings in the charts
  const parts = decodeBundle(bundle.data);
  assert.equal(parts.meta.format_version, 2);
  assert.equal(parts.collections.baseline.fingerprintFormat, 2);
  assert.deepEqual(parts.meta.baseline_info.session_params, paramsOf(makeConfig()));
  const meta = JSON.parse(JSON.stringify(parts.meta));
  meta.cfg = JSON.parse('{"__proto__": {"polluted": 1}, "constructor": "x", "toString": 5, "min_flows": 7}');
  meta.baseline_info = { from: "<img src=x>", to: 1e300, built_at: 5, fingerprints: "in-order", junk: { a: 1 }, readers: ["tstats", "<b>", "events", "tstats", 3],
                         source: JSON.parse('{"kind": "files", "files": ["a.log"], "__proto__": ["p"], "nested": {"x": 1}}'),
                         format_version: 2, session_params: { ...paramsOf(makeConfig()), junk: "x" } };
  meta.tune = { ...meta.tune, loo_hist: { ...meta.tune.loo_hist, counts: ["<img src=x onerror=alert(1)>"] } };
  const host5 = new EngineHost(() => {});
  await host5.call("init", { dbName: "t5" });
  await host5.call("importBundle", { data: encodeBundle({ meta, collections: parts.collections, docs: parts.docs }) });
  const st5 = await host5.call("status");
  assert.equal(st5.cfg.min_flows, 7);
  assert.equal(Object.getPrototypeOf(host5.cfg), Object.prototype);
  assert.ok(!Object.hasOwn(host5.cfg, "constructor") && !Object.hasOwn(host5.cfg, "toString") && host5.cfg.polluted === undefined);
  assert.equal(st5.baseline.from, undefined);
  assert.equal(st5.baseline.to, 1e300); // finite, so kept; the UI's formatter turns it into "–"
  assert.equal(st5.baseline.built_at, 5);
  assert.equal(st5.baseline.outdated, false);
  assert.equal(st5.baseline.junk, undefined);
  assert.deepEqual(st5.baseline.source, { kind: "files", files: ["a.log"] });
  assert.deepEqual(st5.baseline.readers, ["events", "tstats"]); // known readers only, once each
  assert.equal(st5.baseline.format_version, 2);
  assert.equal(st5.baseline.format, 2);
  assert.deepEqual(st5.baseline.session_params, paramsOf(makeConfig()), "known session settings only");
  assert.equal(st5.tune, null); // unusable histogram: the whole tuning result is dropped
  // bundles in other formats are refused before anything is replaced; the bundle's own format wins over its info's (F5a)
  const { format_version: _fv, session_params: _sp, ...oldInfo } = meta.baseline_info;
  await assert.rejects(host5.call("importBundle", { data: encodeBundle({ meta: { ...meta, baseline_info: oldInfo, format_version: 1 }, collections: parts.collections, docs: parts.docs }) }),
    { message: LEGACY_BUNDLE });
  await assert.rejects(host5.call("importBundle", { data: encodeBundle({ meta: { ...meta, format_version: 3 }, collections: parts.collections, docs: parts.docs }) }),
    { message: "This bundle was exported by a newer FortiPrint (fingerprint format 3); upgrade the app to import it." });
  const { format_version: _mf, ...metaNoFormat } = meta;
  await assert.rejects(host5.call("importBundle", { data: encodeBundle({ meta: metaNoFormat, collections: parts.collections, docs: parts.docs }) }),
    { message: LEGACY_BUNDLE }, "a bundle from 0.3.0 records no format");
  assert.equal((await host5.call("status")).baseline.built_at, 5, "the refused bundles changed nothing");
  await host5.call("importBundle", { data: encodeBundle({ meta: { ...meta, baseline_info: oldInfo, format_version: 2 }, collections: parts.collections, docs: parts.docs }) });
  const st5b = await host5.call("status");
  assert.equal(st5b.baseline.format_version, 2);
  assert.equal(st5b.baseline.format, 2);
  assert.equal(st5b.baseline.outdated, false);
  // a well-formed tuning result survives the round trip unchanged
  const host6 = new EngineHost(() => {});
  await host6.call("init", { dbName: "t6" });
  await host6.call("importBundle", { data: bundle.data });
  assert.deepEqual((await host6.call("status")).tune, JSON.parse(JSON.stringify(t)));
  await host.call("clear", { what: "run" });
  assert.equal((await host.call("status")).run, null);
});

test("EngineHost imports a Python state directory as the baseline", async (t) => {
  const D = demoDir();
  const state = mkdtempSync(join(tmpdir(), "fp-state-"));
  t.after(() => rmSync(state, { recursive: true, force: true }));
  execFileSync("python3", ["-m", "fortiprint", "baseline", `${D}/baseline.log`, "--state", state],
               { cwd: resolve(import.meta.dirname, "../.."), stdio: "ignore" });
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "t3" });
  const files = () => readdirSync(state).map((f) => file(join(state, f)));
  const conf = JSON.parse(readFileSync(join(state, "config.json"), "utf8"));
  assert.equal(conf.format_version, 2);
  // states from other fingerprint formats are refused
  const withConf = (c) => files().map((f) => (f.name === "config.json" ? textFile("config.json", JSON.stringify(c)) : f));
  const { format_version: _v, ...oldConf } = conf;
  await assert.rejects(host.call("loadFiles", { purpose: "baseline", files: withConf(oldConf) }),
    { message: "This Python state was built by an older fortiprint (fingerprint format 1). Rebuild it with the current fortiprint (`fortiprint baseline`) before importing." });
  await assert.rejects(host.call("loadFiles", { purpose: "baseline", files: withConf({ ...conf, format_version: 3 }) }),
    { message: "This Python state was built by a newer fortiprint (fingerprint format 3); upgrade the app to import it." });
  assert.equal((await host.call("status")).baseline.sessions, 0);
  const r = await host.call("loadFiles", { purpose: "baseline", files: files() });
  assert.equal(r.imported, "python-state");
  const st = await host.call("status");
  assert.equal(st.baseline.format_version, 2);
  assert.equal(st.baseline.format, 2);
  assert.deepEqual(st.baseline.session_params, paramsOf(makeConfig()), "the settings the state was cut with");
  await host.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`)] });
  const { run } = await host.call("detect", {});
  assert.deepEqual([...new Set(run.anomalies.map((a) => a.entity))].sort(), EXPECTED);
  assert.deepEqual(run.warnings, [], "same session settings: no warning");
});

test("EngineHost: corrupt storage, cancelled append, bad bundles and other tabs leave the baseline intact", async () => {
  const D = demoDir();
  const backend = new MemoryBackend();
  const openDb = async () => new VectorDB(backend);
  const host = new EngineHost(() => {}, { openDb });
  await host.call("init", { dbName: "t4" });
  await host.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  await host.call("buildBaseline", { mode: "replace" });
  const n = host.baseline.size, hosts = host.profiles.hosts.size;
  const bundle = await host.call("exportBundle", {});

  // cancel an append half way: nothing changes, in memory or in storage
  await host.call("loadFiles", { purpose: "baseline", files: [file(`${D}/live.log`)] });
  const p = host.call("buildBaseline", { mode: "append" });
  host.cancel();
  await assert.rejects(p, { name: "AbortError" });
  assert.equal(host.baseline.size, n);
  assert.equal(host.profiles.hosts.size, hosts);
  assert.equal((await new VectorDB(backend).collection("baseline")).size, n);

  // bundles: wrong dimension / truncated data are refused before anything is replaced
  await assert.rejects(host.call("importBundle", { data: bundle.data.slice(0, 1000) }));
  assert.equal(host.baseline.size, n);

  // a second tab rebuilds the baseline; this tab's learn step then conflicts and says so
  const logs = [];
  const tab2 = new EngineHost(() => {}, { openDb });
  await tab2.call("init", { dbName: "t4" });
  await tab2.call("importBundle", { data: bundle.data });
  const host3 = new EngineHost((e) => e.type === "log" && logs.push(e), { openDb });
  await host3.call("init", { dbName: "t4" });
  await tab2.call("importBundle", { data: bundle.data }); // tab2 commits after host3 loaded
  await host3.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`)] });
  const { run } = await host3.call("detect", { learn: true });
  assert.equal(run.learned, 0);
  assert.ok(logs.some((l) => l.level === "warn" && /another browser tab/.test(l.message)));

  // neighbours never include the session itself
  const sid = run.results[0].session_id;
  const nb = await host3.call("neighbours", { sessionId: host.baseline.meta(0).session_id });
  assert.ok(nb.any.every((h) => h.meta.session_id !== host.baseline.meta(0).session_id));
  assert.ok((await host3.call("query", { sessionId: sid, collection: "live", k: 3 })).hits.every((h) => h.meta.session_id !== sid));

  // damage a stored chunk: init still works, reports the collection, and a rebuild replaces it
  const key = (await backend.keys("blobs", "baseline/")).find((k) => k.includes("/vals/"));
  await backend.put("blobs", key, new ArrayBuffer(4));
  const host4 = new EngineHost(() => {}, { openDb });
  const st = await host4.call("init", { dbName: "t4" });
  assert.deepEqual(st.corrupt, ["baseline"]);
  assert.equal(st.baseline.sessions, 0);
  await host4.call("importBundle", { data: bundle.data });
  assert.equal((await new VectorDB(backend).collection("baseline")).size, n);
});

test("a stored 0.3.0 baseline and run: init works, the old run stays viewable, nothing compares them with new sessions", async () => {
  const D = demoDir();
  const backend = new MemoryBackend();
  const openDb = async () => new VectorDB(backend);
  const v2 = new EngineHost(() => {}, { openDb });
  await v2.call("init", { dbName: "legacy" });
  await v2.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  await v2.call("buildBaseline", { mode: "replace" });
  await v2.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`)] });
  await v2.call("detect", {});
  // what 0.3.0 stored: no format anywhere, the old verdicts, aggregates without the cap
  const kv = backend.maps.kv, edit = (k, f) => { const v = structuredClone(kv.get(k)); f(v); kv.set(k, v); };
  edit("value:baseline_info", (v) => { delete v.format_version; delete v.session_params; });
  for (const c of ["collection:baseline", "collection:live"]) edit(c, (v) => { delete v.header.fingerprint_format; });
  const OLD = { verdict: "suspicious", risk_score: 0.62, summary: "old triage", mitre: ["T1046"] };
  edit("value:run", (v) => {
    delete v.format_version; delete v.session_params; delete v.run_warnings; delete v.cluster_evidence;
    for (const a of v.anomalies) { a.analysis = { ...OLD }; delete a.annotations; }
    for (const r of v.results) { for (const k of ["level", "score", "label", "exec_class", "quality"]) delete r[k]; r.risk = r.types.length ? 6 : 0; }
  });
  edit("value:run_aggs", (v) => { for (const a of v) a.v = 1; });

  const logs = [];
  const host = new EngineHost((e) => e.type === "log" && logs.push(e), { openDb });
  const st = await host.call("init", { dbName: "legacy" });
  assert.equal(st.baseline.format, "legacy");
  assert.equal(st.baseline.outdated, true);
  assert.equal(st.run.legacy, true);
  assert.deepEqual(st.run.levels, { likely: 0, suspected: 0, possible: 0, unknown: 0, no_indication: 0 }, "an older run has no levels");
  assert.equal(st.run.anomalies, 6);
  assert.ok(logs.some((l) => l.level === "warn" && l.message.startsWith("The stored baseline was built by an older version (fingerprint format 1). This version cuts sessions at the session cap")));
  assert.ok(logs.some((l) => l.level === "info" && l.message.startsWith("The last detection run was made by an older version. It stays viewable")));

  // nothing new is compared with the old fingerprints
  await host.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`)] });
  await assert.rejects(host.call("detect", {}),
    { message: "The baseline was built by an older version (fingerprint format 1) and cannot be compared with this version's sessions. Rebuild it first (Data & baseline → Build baseline)." });
  await assert.rejects(host.call("detect", { rescore: true }),
    { message: "The last run's sessions were cut by an older version. Load the data again and run detection instead of re-scoring." });
  await assert.rejects(host.call("tune", {}), { message: "Auto-tune needs a baseline built by this version: rebuild the baseline first." });
  await host.call("loadFiles", { purpose: "baseline", files: [file(`${D}/live.log`)] });
  await assert.rejects(host.call("buildBaseline", { mode: "append" }),
    { message: "Cannot add to a baseline built by an older version: build a new baseline (Replace) instead." });
  const sid = host.run.anomalies[0].session_id;
  await assert.rejects(host.call("prompt", { sessionId: sid }),
    { message: "The LLM prompt needs a detection run from this version: run detection again." });

  // ...but the old run stays viewable: its triage as it was, its export, its neighbours (both format 1)
  const det = await host.call("sessionDetail", { sessionId: sid });
  assert.deepEqual(det.anomaly.analysis, OLD);
  assert.equal(det.clusterEvidence, null);
  const bot = host.run.anomalies.find((a) => a.cluster);
  assert.equal((await host.call("sessionDetail", { sessionId: bot.session_id })).clusterEvidence, null, "older runs have no cluster evidence");
  assert.deepEqual(await host.call("dispositions"), { entries: {}, accepted: [] });
  // the UI's view of it: legacy, every row ranked below the five-part assessments, no analyst-validation rows
  const ui = await import("../src/ui/triage.js");
  const stored = await host.call("getRun");
  assert.equal(ui.isLegacyRun(stored), true);
  assert.ok(stored.anomalies.every((a) => ui.isLegacyAnalysis(a.analysis) && ui.rankKey(a) === -1));
  assert.ok(stored.results.every((r) => ui.rankKey(r) === -1 && ui.assessmentOf(r) === null));
  assert.deepEqual(ui.analystValidation(stored.anomalies, {}), { level: [], pattern: [], execution: [] });
  assert.ok(det.neighbours.any.length > 0);
  const csv = await host.call("exportRun", { format: "csv" });
  assert.equal(csv.text.split("\n").length, host.run.sessions + 1);
  // its CSV: the old verdict as the attack label, no five-part columns; its JSON says format 1
  const oldRow = parseCsvRows(csv.text).find((r) => r.session_id === sid);
  assert.deepEqual(["level", "score", "attack_label", "patterns", "execution", "execution_reasons", "impact", "ai_involvement", "disposition"].map((k) => oldRow[k]),
    ["", "", "suspicious", "", "", "", "", "", ""]);
  assert.equal(JSON.parse((await host.call("exportRun", { format: "json" })).text).format_version, 1);
  // no dispositions or accept as normal for it; its destinations still work (they need only the sessions)
  await assert.rejects(host.call("setDisposition", { sessionId: sid, label: "true_positive" }),
    { message: "Dispositions need a detection run from this version: run detection again." });
  await assert.rejects(host.call("acceptAsNormal", { sessionId: sid }), { message: "Accept as normal needs a baseline and a detection run from this version." });
  const oldDst = await host.call("destinations", { kind: "dst_service", limit: 1000 });
  assert.equal(oldDst.rows.find((r) => r.dst === "10.10.0.30" && r.service === "5985/tcp").flagged_sources, 4);
  // a legacy bundle can be exported (to move it back), and is refused here
  const old = await host.call("exportBundle", {});
  assert.equal(decodeBundle(old.data).meta.format_version, 1);
  const other = new EngineHost(() => {});
  await other.call("init", { dbName: "legacy-other" });
  await assert.rejects(other.call("importBundle", { data: old.data }), { message: LEGACY_BUNDLE });

  // a Replace build from new data replaces the baseline and removes the old run
  logs.length = 0;
  await host.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  await host.call("buildBaseline", { mode: "replace" });
  const st2 = await host.call("status");
  assert.equal(st2.run, null);
  assert.equal(st2.baseline.format, 2);
  assert.equal(st2.baseline.outdated, false);
  assert.ok(logs.some((l) => l.level === "info" && l.message === "The last detection run was made by an older version and was removed: its sessions cannot be compared with the new baseline. Run detection again."));
  const reopened = new EngineHost(() => {}, { openDb });
  const st3 = await reopened.call("init", { dbName: "legacy" });
  assert.equal(st3.run, null, "removed from storage too");
  assert.equal(st3.baseline.format, 2);
});

test("session settings: baselines and runs record them; a mismatch warns, skips learning and refuses appends", async () => {
  const D = demoDir();
  const logs = [];
  const host = new EngineHost((e) => e.type === "log" && logs.push(e));
  await host.call("init", { dbName: "params" });
  await host.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  await host.call("buildBaseline", { mode: "replace" });
  assert.deepEqual((await host.call("status")).baseline.session_params, paramsOf(makeConfig()));
  await host.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`)] });
  const { run } = await host.call("detect", {});
  assert.equal(run.format_version, 2);
  assert.deepEqual(run.session_params, paramsOf(makeConfig()));
  assert.deepEqual(run.warnings, []);

  await host.call("setConfig", { cfg: { session_cap: 21600, internal_nets: ["10.0.0.0/8"] } });
  await host.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`)] });
  logs.length = 0;
  const size = host.baseline.size;
  const { run: r2 } = await host.call("detect", { learn: true });
  const diff = "session_cap: 86400 → 21600; internal ranges changed";
  assert.deepEqual(r2.warnings, [`The baseline's sessions were cut with different settings (${diff}). Sessions are only comparable when they are cut `
    + "the same way: rebuild the baseline after changing Settings → Sessions."]);
  assert.equal(r2.learned, 0);
  assert.equal(host.baseline.size, size);
  assert.ok(logs.some((l) => l.level === "warn" && l.message === `Clean sessions were not added to the baseline: it was built with different session settings (${diff}). Rebuild the baseline to use the new settings.`));
  assert.equal(r2.session_params.session_cap, 21600);
  await host.call("loadFiles", { purpose: "baseline", files: [file(`${D}/live.log`)] });
  await assert.rejects(host.call("buildBaseline", { mode: "append" }),
    { message: `Cannot add to this baseline: it was built with different session settings (${diff}). Build a new baseline (Replace) instead.` });
  // a baseline built under the new settings records them
  await host.call("buildBaseline", { mode: "replace" });
  assert.equal((await host.call("status")).baseline.session_params.session_cap, 21600);
});

test("session settings: loaded data keeps the settings it was cut with; baselines and runs record those, not later Settings", async (t) => {
  const D = demoDir();
  const logs = [];
  const host = new EngineHost((e) => e.type === "log" && logs.push(e));
  await host.call("init", { dbName: "params-cut" });
  const def = paramsOf(makeConfig());
  const WARN = (diff) => `The baseline's sessions were cut with different settings (${diff}). Sessions are only comparable when they are cut `
    + "the same way: rebuild the baseline after changing Settings → Sessions.";
  const DIFF = "session_cap: 86400 → 21600";
  // load, then change the cap: the loaded data keeps its sessions (and the user is told), and a Replace build records how they were cut
  await host.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  await host.call("setConfig", { cfg: { session_cap: 21600 } });
  assert.ok(logs.some((l) => l.level === "warn" && l.message === `Session settings changed (${DIFF}). The data already loaded was cut with `
    + "the old settings: load it again to cut it with the new ones."));
  await host.call("buildBaseline", { mode: "replace" });
  assert.deepEqual((await host.call("status")).baseline.session_params, def);
  // live data cut with 6 hours, then Settings back to 24 hours: the run records 6 hours, warns and learns nothing
  await host.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`)] });
  await host.call("setConfig", { cfg: { session_cap: 86400 } });
  const size = host.baseline.size;
  logs.length = 0;
  const { run } = await host.call("detect", { learn: true });
  assert.equal(run.session_params.session_cap, 21600);
  assert.deepEqual(run.warnings, [WARN(DIFF)]);
  assert.equal(run.learned, 0);
  assert.equal(host.baseline.size, size);
  assert.ok(logs.some((l) => l.level === "warn" && l.message.startsWith(`Clean sessions were not added to the baseline: it was built with different session settings (${DIFF}).`)));
  // a re-score keeps the run's sessions and so their settings
  await host.call("setConfig", { cfg: { session_cap: 43200 } });
  const { run: re } = await host.call("detect", { rescore: true });
  assert.equal(re.session_params.session_cap, 21600);
  assert.deepEqual(re.warnings, [WARN(DIFF)]);
  // append: data cut like the baseline is added though the Settings differ now; data cut otherwise is refused
  await host.call("setConfig", { cfg: { session_cap: 86400 } });
  await host.call("loadFiles", { purpose: "baseline", files: [file(`${D}/live.log`)] });
  await host.call("setConfig", { cfg: { session_cap: 21600 } });
  await host.call("buildBaseline", { mode: "append" });
  assert.ok(host.baseline.size > size);
  assert.deepEqual((await host.call("status")).baseline.session_params, def);
  await host.call("loadFiles", { purpose: "baseline", files: [file(`${D}/live.log`)] });
  await assert.rejects(host.call("buildBaseline", { mode: "append" }),
    { message: `Cannot add to this baseline: it was built with different session settings (${DIFF}). Build a new baseline (Replace) instead.` });

  // a session file keeps the settings it was exported with (`fortiprint export --session-cap 21600`, loaded under 24 hours)
  await host.call("setConfig", { cfg: { session_cap: 86400 } });
  const exportDir = mkdtempSync(join(tmpdir(), "fp-export-"));
  t.after(() => rmSync(exportDir, { recursive: true, force: true }));
  const out = join(exportDir, "live.json");
  execFileSync("python3", ["-m", "fortiprint", "export", `${D}/live.log`, "--out", out, "--session-cap", "21600"],
               { cwd: resolve(import.meta.dirname, "../.."), stdio: "ignore" });
  const NOTE = "live.json: sessions were cut with session_cap=21600; the current settings are session_cap=86400.";
  const js = await host.call("loadFiles", { purpose: "live", files: [file(out)] });
  assert.deepEqual(js.source.notes, [NOTE]);
  const { run: rj } = await host.call("detect", {});
  assert.equal(rj.session_params.session_cap, 21600);
  assert.deepEqual(rj.warnings, [WARN(DIFF)]);
  // files cut in different ways have no one setting: the current ones stand for them, and the file's note says how it differs;
  // every way they were cut is kept, in file order
  const mixed = await host.call("loadFiles", { purpose: "live", files: [file(out), file(`${D}/live.log`)] });
  assert.deepEqual(mixed.source.notes, [NOTE]);
  assert.deepEqual(host.datasets.live.params, def);
  assert.deepEqual(host.datasets.live.cuts, [{ ...def, session_cap: 21600 }, def]);
});

test("session settings: files cut in different ways are each compared with the baseline; none is learned or built from", async (t) => {
  const D = demoDir();
  const logs = [];
  const host = new EngineHost((e) => e.type === "log" && logs.push(e));
  await host.call("init", { dbName: "params-mixed" });
  const def = paramsOf(makeConfig());
  await host.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  await host.call("buildBaseline", { mode: "replace" });
  const exportDir = mkdtempSync(join(tmpdir(), "fp-export-"));
  t.after(() => rmSync(exportDir, { recursive: true, force: true }));
  const out = join(exportDir, "live.json");
  execFileSync("python3", ["-m", "fortiprint", "export", `${D}/live.log`, "--out", out, "--session-cap", "21600"],
               { cwd: resolve(import.meta.dirname, "../.."), stdio: "ignore" });
  const DIFF = "session_cap: 86400 → 21600";
  const WARN = `The baseline's sessions were cut with different settings (${DIFF}). Sessions are only comparable when they are cut `
    + "the same way: rebuild the baseline after changing Settings → Sessions.";
  // the raw log is cut like the baseline, the session file is not: the current settings stand for both in params, and every
  // way they were cut is kept, in file order
  await host.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`), file(out)] });
  const both = [def, { ...def, session_cap: 21600 }];
  assert.deepEqual(host.datasets.live.params, def);
  assert.deepEqual(host.datasets.live.cuts, both);
  // detection warns about the file cut otherwise, and learns no session of the run (as `fortiprint detect --learn`)
  const before = host.baseline.size;
  logs.length = 0;
  const { run } = await host.call("detect", { learn: true });
  assert.deepEqual(run.warnings, [WARN]);
  assert.equal(run.learned, 0);
  assert.equal(host.baseline.size, before);
  assert.deepEqual(run.session_params, def);
  assert.deepEqual(run.session_cuts, both);
  assert.deepEqual(logs.filter((l) => l.level === "warn" && l.message.startsWith("Clean sessions")).map((l) => l.message),
    [`Clean sessions were not added to the baseline: it was built with different session settings (${DIFF}). Rebuild the baseline to use the new settings.`]);
  // a re-score keeps the run's ways; accept as normal refuses as learning does
  const { run: re } = await host.call("detect", { rescore: true, learn: true });
  assert.equal(re.learned, 0);
  assert.equal(host.baseline.size, before);
  assert.deepEqual(re.session_cuts, both);
  assert.deepEqual(re.warnings, [WARN]);
  await assert.rejects(host.call("acceptAsNormal", { sessionId: re.results[0].session_id }),
    { message: `Cannot add to this baseline: it was built with different session settings (${DIFF}). Build a new baseline (Replace) instead.` });
  // a baseline records one way: files cut in different ways neither build nor extend one
  await host.call("loadFiles", { purpose: "baseline", files: [file(`${D}/live.log`), file(out)] });
  const MIXED = "Cannot build a baseline from this data: its files were cut with different session settings (session_cap: 86400 and 21600). "
    + "A baseline needs sessions cut one way: load only files cut the same way.";
  await assert.rejects(host.call("buildBaseline", { mode: "replace" }), { message: MIXED });
  await assert.rejects(host.call("buildBaseline", { mode: "append" }), { message: MIXED });
  assert.equal(host.baseline.size, before);
  assert.deepEqual((await host.call("status")).baseline.session_params, def);
  // one way: the run records no session_cuts and learns
  await host.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`)] });
  const { run: one } = await host.call("detect", { learn: true });
  assert.equal(one.session_cuts, undefined);
  assert.ok(one.learned > 0 && host.baseline.size > before);
});

test("loading files: sessions exported by an older version warn and load; a newer format is refused", async () => {
  const D = demoDir();
  const logs = [];
  const host = new EngineHost((e) => e.type === "log" && logs.push(e));
  await host.call("init", { dbName: "jsonfmt" });
  const live = await host.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`)] });
  assert.deepEqual(live.source.notes, []);
  const aggs = host.datasets.live.aggs;
  const json = (name, sessions) => textFile(name, JSON.stringify({ sessions }));
  const old = await host.call("loadFiles", { purpose: "live", files: [json("old.json", aggs.map(({ v, ...a }) => a))] });
  const NOTE = "old.json: sessions written by an older version, without the session cap: an always-on source IP is one long session there. "
    + "Load the raw logs, or export them again, if you can.";
  assert.equal(old.sessions, aggs.length);
  assert.deepEqual(old.source.notes, [NOTE]);
  assert.equal(old.source.legacy_sessions, true);
  assert.ok(logs.some((l) => l.level === "warn" && l.message === NOTE));
  assert.equal(host.datasets.live.params.session_cap, 0, "older versions cut sessions without the cap");
  const cur = await host.call("loadFiles", { purpose: "live", files: [json("new.json", aggs)] });
  assert.deepEqual(cur.source.notes, []);
  assert.equal(cur.source.legacy_sessions, undefined);
  assert.deepEqual(host.datasets.live.params, paramsOf(makeConfig()), "a file that records no settings: the current ones");
  await assert.rejects(host.call("loadFiles", { purpose: "live", files: [json("future.json", aggs.map((a) => ({ ...a, v: 3 })))] }),
    { message: "future.json: sessions written by a newer FortiPrint (format 3); upgrade the app to read them." });
});

test("loading files: a sessions file the CLI refuses is refused, naming the first problem; left-out fields get their defaults", async () => {
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "jsonshape" });
  const t = 1796983200;
  const e0 = { dst: "10.10.0.10", service: "53/udp", internal: true, flows: 2, blocked: 0, sent: 80, rcvd: 200, first: t, last: t + 60, iv_mean: 60, iv_cv: null };
  const s0 = { v: 2, session_id: "10.10.1.30@20261211T100000Z", entity: "10.10.1.30", start: t, end: t + 60, flows: 2, truncated: 0, burst: 1, edges: [e0] };
  const load = (name, text) => host.call("loadFiles", { purpose: "live", files: [textFile(name, text)] });
  const refused = async (text, why) => assert.rejects(load("x.json", text), { message: `x.json is not a fortiprint sessions file: ${why}.` });
  await refused('{"sessions": [', "it is not valid JSON");
  await refused('{"sessions": 3, "anomalies": []}', 'expected {"sessions": [...]}');
  await refused("[]", 'expected {"sessions": [...]}');
  await refused('{"sessions": [null]}', "session 1 is not an object");
  await refused(JSON.stringify({ sessions: [s0, { ...s0, start: "yesterday" }] }), 'session 2: "start" is not a number');
  await refused(JSON.stringify({ sessions: [{ ...s0, flows: true }] }), 'session 1: "flows" is not a number');
  await refused(JSON.stringify({ sessions: [{ ...s0, session_id: undefined }] }), 'session 1: "session_id" is missing');
  await refused(JSON.stringify({ sessions: [{ ...s0, edges: {} }] }), 'session 1: "edges" is not a list');
  await refused(JSON.stringify({ sessions: [{ ...s0, edges: [e0, [1, 2]] }] }), "session 1, connection 2 is not an object");
  await refused(JSON.stringify({ sessions: [{ ...s0, edges: [{ ...e0, internal: "yes" }] }] }), 'session 1, connection 1: "internal" is not true or false');
  await refused(JSON.stringify({ sessions: [{ ...s0, edges: [{ ...e0, iv_cv: "0.1" }] }] }), 'session 1, connection 1: "iv_cv" is not a number or null');
  await refused(JSON.stringify({ sessions: [{ ...s0, edges: [{ ...e0, port: 53 }] }] }), 'session 1, connection 1: unknown field "port"');
  await refused(JSON.stringify({ sessions: [s0] }).replace('"flows":2,"truncated"', '"flows":1e400,"truncated"'), 'session 1: "flows" is not a number');
  // a byte that is not UTF-8 in a session id (the page reads logs leniently, sessions files strictly, as Python does)
  const text = JSON.stringify({ sessions: [{ ...s0, session_id: "#" }] }), at = text.indexOf("#");
  const bad = Buffer.concat([Buffer.from(text.slice(0, at)), Buffer.from([0xff]), Buffer.from(text.slice(at + 1))]);
  await assert.rejects(host.call("loadFiles", { purpose: "live", files: [{ name: "x.json", data: bad.buffer.slice(bad.byteOffset, bad.byteOffset + bad.length) }] }),
    { message: "x.json is not a fortiprint sessions file: it is not UTF-8 text." });
  assert.equal((await load("x.json", JSON.stringify({ sessions: [{ ...s0, session_id: "\uFFFD" }] }))).sessions, 1, "a real U+FFFD is text");
  // the file's own format counts too; a float marker reads as its integer (2.0 is format 2)
  await assert.rejects(load("x.json", JSON.stringify({ format_version: 3, sessions: [s0] })),
    { message: "x.json: sessions written by a newer FortiPrint (format 3); upgrade the app to read them." });
  const two = await load("x.json", JSON.stringify({ format_version: 2, sessions: [s0] }).replace('"v":2', '"v":2.0'));
  assert.equal(two.source.legacy_sessions, undefined);
  // optional fields left out get the aggregator's defaults; fields the engine does not read are dropped
  const { truncated, burst, ...lean } = s0;
  await load("x.json", JSON.stringify({ sessions: [{ ...lean, note: "x", edges: [{ dst: "10.10.0.10", service: "53/udp", internal: true }] }] }));
  assert.deepEqual(host.datasets.live.aggs, [{ ...lean, truncated: 0, burst: 0, edges: [{ dst: "10.10.0.10", service: "53/udp", internal: true, flows: 0,
    blocked: 0, sent: 0, rcvd: 0, first: 0, last: 0, iv_mean: 0, iv_cv: null }] }]);
});

test("imports keep this browser's approved sources and asset roles", async () => {
  const D = demoDir();
  const src = new EngineHost(() => {});
  await src.call("init", { dbName: "lists-src" });
  await src.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  await src.call("buildBaseline", { mode: "replace" });
  const parts = decodeBundle((await src.call("exportBundle", {})).data);
  const theirs = [{ cidr: "10.10.1.99/32", purpose: "vulnerability scanner", owner: "their SOC", expires: "" }];
  const mine = [{ cidr: "10.10.1.15/32", purpose: "backup agent", owner: "IT", expires: "" }];
  parts.meta.cfg = { ...parts.meta.cfg, approved_sources: theirs, asset_roles: [{ cidr: "10.10.0.10/32", role: "domain controller" }] };
  const logs = [];
  const host = new EngineHost((e) => e.type === "log" && logs.push(e));
  await host.call("init", { dbName: "lists" });
  await host.call("setConfig", { cfg: { approved_sources: mine } }); // saved: every call starts from the stored settings
  await host.call("importBundle", { data: encodeBundle(parts) });
  assert.deepEqual(host.cfg.approved_sources, mine);
  assert.deepEqual(host.cfg.asset_roles, []);
  assert.ok(logs.some((l) => l.level === "info" && l.message === "The bundle's approved sources and asset roles were not imported: this browser keeps its own (Settings → Approved sources and asset roles)."));
  // a bundle without lists of its own: nothing to say
  logs.length = 0;
  parts.meta.cfg = { ...parts.meta.cfg, approved_sources: [], asset_roles: [] };
  await host.call("importBundle", { data: encodeBundle(parts) });
  assert.deepEqual(host.cfg.approved_sources, mine);
  assert.ok(!logs.some((l) => /approved sources and asset roles were not imported/.test(l.message)));
  // their lists are thrown away unread: no notes about their invalid or surplus entries, and a list of only
  // invalid entries is still a list that was not imported
  const notImported = (l) => l.level === "info" && /approved sources and asset roles were not imported/.test(l.message);
  const listNote = (l) => /invalid entr|only the first/.test(l.message);
  for (const lists of [
    { approved_sources: [{ cidr: "not-a-cidr", purpose: "x", owner: "y" }] },
    { approved_sources: [{ cidr: "10.9.9.9/32", purpose: "x", owner: "y" }, { cidr: "10.0.0.0/33", purpose: "x", owner: "y" }],
      asset_roles: Array.from({ length: 2001 }, () => ({ cidr: "10.0.0.0/8", role: "r" })) },
  ]) {
    logs.length = 0;
    parts.meta.cfg = { ...parts.meta.cfg, approved_sources: [], asset_roles: [], ...lists };
    await host.call("importBundle", { data: encodeBundle(parts) });
    assert.deepEqual(host.cfg.approved_sources, mine);
    assert.deepEqual(host.cfg.asset_roles, []);
    assert.ok(!logs.some(listNote), JSON.stringify(logs));
    assert.equal(logs.filter(notImported).length, 1);
  }
  // the other settings are still sanitized, each note logged
  logs.length = 0;
  parts.meta.cfg = { ...parts.meta.cfg, approved_sources: [], asset_roles: [], session_cap: 600 };
  await host.call("importBundle", { data: encodeBundle(parts) });
  assert.equal(host.cfg.session_cap, 0);
  assert.ok(logs.some((l) => l.level === "warn" && /^Session cap turned off/.test(l.message)));
  assert.ok(!logs.some(notImported));
});

test("SPL builder follows the engine config", () => {
  const spl = buildEdgesSpl(makeConfig({ idle_gap: 600, window: 0, internal_nets: ["10.0.0.0/8"], burst_window: 5 }));
  assert.ok(spl.startsWith("search `fortiprint_traffic`"));
  assert.ok(spl.includes("t-prev_t>600"));
  // with the session cap (on by default) the window also decides where a cap bucket starts a session
  assert.ok(spl.split("\n").includes("| eval s_start=if(s_start-prev_t>=0, e_prev, prev_t)") && spl.includes("| eval inw=1,") && !spl.includes("t-s_start<="));
  assert.ok(buildEdgesSpl(makeConfig({ window: 0, session_cap: 0 })).includes("| eval inw=1,"));
  assert.ok(buildEdgesSpl(makeConfig({ window: 900 })).includes("t-s_start<=900"));
  assert.ok(spl.includes('cidrmatch("10.0.0.0/8",src)') && !spl.includes("192.168"));
  assert.ok(spl.includes("t-b_prev>5,") && spl.includes("b_hi+5,") && !spl.includes("time_window"));
  // FortiOS semantics survive the Fortinet add-on's CIM rewrites
  assert.ok(spl.includes("coalesce(vendor_action, action)") && spl.includes("tonumber(logid), 0)!=20"));
  assert.ok(spl.includes("sent=coalesce(tonumber(fp_sb),sentbyte,0)"));
  // parity with parser.py: only traffic records, missing port -> 0
  assert.ok(spl.includes('(isnull(type) OR type=="traffic")') && spl.includes("coalesce(dstport, dest_port, 0)"));
  // bounded memory: raw text dropped before anything buffers; eventstats only after stats
  const lines = spl.split("\n");
  const firstBuffer = lines.findIndex((l) => /^\| (sort|streamstats|eventstats|appendpipe)/.test(l));
  assert.ok(lines.findIndex((l) => l.includes("fields - _*")) < firstBuffer);
  assert.ok(lines.findIndex((l) => l.startsWith("| eventstats")) > lines.findIndex((l) => l.startsWith("| stats")));
  // search-head cost: few per-flow evals (five with the session cap, four without); the service name is
  // built on aggregated rows only
  const firstStats = lines.findIndex((l) => l.startsWith("| stats"));
  assert.ok(lines.slice(0, firstStats).filter((l) => l.startsWith("| eval")).length <= 5);
  const offLines = buildEdgesSpl(makeConfig({ session_cap: 0 })).split("\n");
  assert.ok(offLines.slice(0, offLines.findIndex((l) => l.startsWith("| stats"))).filter((l) => l.startsWith("| eval")).length <= 4);
  assert.ok(lines.findIndex((l) => l.includes("service=if(")) > firstStats);
  assert.equal(lines.filter((l) => l.startsWith("| rex")).length, 1);
  // time slices keep only the sessions that start inside the slice
  const sl = buildEdgesSpl(makeConfig({}), { starts: [1000, 4600] });
  assert.ok(sl.includes("AND s_start>=1000 AND s_start<4600"));
  // a slice's job (tRange) also returns the session's last flow, in the window or after it, and with the session cap the
  // start of the session's activity (prev_t holds it on every flow, so no field is added to the flow rows); other searches
  // do not
  const sj = buildEdgesSpl(makeConfig({}), { starts: [1000, 4600], tRange: [-800, 5500] }).split("\n");
  assert.ok(sj.includes("| stats count as flows sum(blocked) as blocked sum(sent) as sent sum(rcvd) as rcvd min(t) as first max(t) as last avg(iv) as iv_mean "
    + "stdevp(iv) as iv_sd max(burst) as burst min(prev_t) as s_act by src s_start dst dport proto"));
  assert.ok(sj.includes("| eventstats sum(in_n) as s_flows sum(out_n) as truncated max(in_last) as s_end max(burst) as burst min(s_act) as s_act max(last) as s_last by src s_start"));
  assert.equal(sj.at(-1), "| table src s_start s_end s_flows truncated burst dst service flows blocked sent rcvd first last iv_mean iv_cv s_act s_last");
  const sj0 = buildEdgesSpl(makeConfig({ session_cap: 0 }), { starts: [1000, 4600], tRange: [-800, 5500] });
  assert.ok(sj0.split("\n").includes("| eventstats sum(in_n) as s_flows sum(out_n) as truncated max(in_last) as s_end max(burst) as burst max(last) as s_last by src s_start"));
  assert.equal(sj0.split("\n").at(-1), "| table src s_start s_end s_flows truncated burst dst service flows blocked sent rcvd first last iv_mean iv_cv s_last");
  assert.ok(!sj0.includes("s_act"), "no cap: no activity start (the cap-off flow lines have no prev_t to read it from)");
  assert.ok(!sl.includes("s_last") && !spl.includes("s_last") && !sl.includes("s_act") && !spl.includes("s_act"));

  // the session cap: cap off is the SPL of 0.3.0, line for line
  const fixture = (n) => readFileSync(resolve(import.meta.dirname, "fixtures", n), "utf8");
  assert.equal(buildEdgesSpl(makeConfig({ session_cap: 0 })) + "\n", fixture("edges_spl_cap0.txt"));
  // cap on: the cap bucket and the first flow of each (activity, bucket) group, in reused fields; the
  // session lines end right before appendpipe, with no "fields -" line (see the next test)
  const capped = buildEdgesSpl(makeConfig());
  const cl = capped.split("\n");
  assert.ok(capped.includes(", s_start=floor(t/86400)*86400"));
  assert.ok(cl.includes("| streamstats min(t) as e_prev by src prev_t s_start"));
  assert.ok(cl[cl.findIndex((l) => l.startsWith("| appendpipe")) - 1].startsWith("| eval inw=if(t-s_start<=900, 1, 0), iv=if(inw==1 AND e_s==s_start, t-e_prev, null()), "));
  assert.ok(buildEdgesSpl(makeConfig({ session_cap: 21600 })).includes(", s_start=floor(t/21600)*21600"));
  // snapshot of the whole cap-on search: a change to the emitted string must be deliberate (the emulator
  // test in engine.test.mjs checks a transcription of it, not the string)
  assert.equal(capped + "\n", fixture("edges_spl_cap86400.txt"));
  const cStats = cl.findIndex((l) => l.startsWith("| stats"));
  assert.ok(cl.slice(0, cStats).filter((l) => l.startsWith("| eval")).length <= 5, "five per-flow evals with the cap");
  assert.ok(cl.findIndex((l) => l.includes("fields - _*")) < cl.findIndex((l) => /^\| (sort|streamstats|eventstats|appendpipe)/.test(l)));
});

test("SPL builder: the session cap lines add only six fields after sort and drop none; the cap-off lines are 0.3.0's", () => {
  // Splunk's memory peak, where appendpipe copies the flow rows, grows with the fields on each row, and a
  // "fields -" there frees nothing: the session lines reuse field names instead
  const NINE = ["t", "src", "dst", "dport", "proto", "blocked", "sent", "rcvd", "dst_int"];
  const between = (spl) => { const l = spl.split("\n"); return l.slice(l.indexOf("| sort 0 t") + 1, l.findIndex((x) => x.startsWith("| appendpipe"))); };
  // the fields a line sets: "as X" (streamstats) and "X=" assignments (eval; not ==, <=, >=, !=)
  const sets = (line) => [...line.matchAll(/\bas (\w+)/g)].map((m) => m[1])
    .concat(line.startsWith("| eval ") ? [...line.matchAll(/(?:^\| eval |, )(\w+)=(?!=)/g)].map((m) => m[1]) : []);
  for (const over of [{}, { window: 0 }, { session_cap: 3600 }, { session_cap: 900, window: 900 }, { session_cap: 21600, idle_gap: 600 }, { sources: "all" }]) {
    for (const opts of [{}, { starts: [1000, 4600], tRange: [-800, 5500] }, { source: "tstats", dmSummariesOnly: true }, { source: "datamodel" },
                        { hosts: ["10.1.2.3", "10.1.5.0/24"], oneSearch: true }]) {
      const label = JSON.stringify([over, opts]);
      const lines = between(buildEdgesSpl(makeConfig(over), opts));
      assert.equal(lines.length, 7, label);
      assert.deepEqual([...new Set(lines.flatMap(sets).filter((f) => !NINE.includes(f)))].sort(), ["e_prev", "e_s", "inw", "iv", "prev_t", "s_start"], label);
      assert.ok(!lines.some((l) => l.startsWith("| fields")), label);
      assert.ok(!buildEdgesSpl(makeConfig(over), opts).split("\n").some((l) => /^\| fields - (?!_\*)/.test(l)), `${label}: no "fields -" but the one for _*`);
    }
  }
  // the session lines, cap on (default settings, and window 0)
  const capOn = [
    "| streamstats current=f last(t) as prev_t by src",
    "| eval prev_t=if(isnull(prev_t) OR t-prev_t>1800, t, null()), s_start=floor(t/86400)*86400",
    "| streamstats last(prev_t) as prev_t by src",
    "| streamstats min(t) as e_prev by src prev_t s_start",
    "| eval s_start=if(s_start-prev_t>=900, e_prev, prev_t)",
    "| streamstats current=f last(t) as e_prev last(s_start) as e_s by src dst dport proto",
    '| eval inw=if(t-s_start<=900, 1, 0), iv=if(inw==1 AND e_s==s_start, t-e_prev, null()), dst=if(inw==1, dst, "~o"), dport=if(inw==1, dport, 0), proto=if(inw==1, proto, 0)',
  ];
  assert.deepEqual(between(buildEdgesSpl(makeConfig())), capOn);
  assert.deepEqual(between(buildEdgesSpl(makeConfig({ window: 0, session_cap: 3600 }))),
    capOn.map((l) => l.replace("86400)*86400", "3600)*3600").replace(">=900,", ">=0,").replace("inw=if(t-s_start<=900, 1, 0),", "inw=1,")));
  // cap off: the 0.3.0 lines, byte for byte (the whole search is pinned by fixtures/edges_spl_cap0.txt)
  const capOff = [
    "| streamstats current=f last(t) as prev_t by src",
    "| eval s0=if(isnull(prev_t) OR t-prev_t>1800, t, null())",
    "| streamstats last(s0) as s_start by src",
    "| streamstats current=f last(t) as e_prev last(s_start) as e_s by src dst dport proto",
    '| eval inw=if(t-s_start<=900, 1, 0), iv=if(inw==1 AND e_s==s_start, t-e_prev, null()), dst=if(inw==1, dst, "~o"), dport=if(inw==1, dport, 0), proto=if(inw==1, proto, 0)',
  ];
  for (const opts of [{}, { starts: [1000, 4600], tRange: [-800, 5500] }, { source: "tstats" }]) assert.deepEqual(between(buildEdgesSpl(makeConfig({ session_cap: 0 }), opts)), capOff);
  assert.deepEqual(between(buildEdgesSpl(makeConfig({ session_cap: 0, window: 0, idle_gap: 600 }))),
    capOff.map((l) => l.replace(">1800,", ">600,").replace("inw=if(t-s_start<=900, 1, 0),", "inw=1,")));
});

test("row assembler: a sliced job's count of flows after the window is marked open when the session may go on", () => {
  const H = 1_796_983_200 + 3600; // 2026-12-11 11:00 UTC
  const row = (s_start, s_last) => ({ src: "10.1.1.1", s_start, s_end: s_start + 600, s_flows: 46, truncated: 5, burst: 1, dst: "10.0.0.1",
    service: "53/udp", flows: 46, blocked: 0, sent: 100, rcvd: 200, first: s_start, last: s_start + 600, iv_mean: 20, iv_cv: 0,
    ...(s_last === undefined ? {} : { s_last }) });
  const one = (cfg, r, cut) => new EdgeRowAssembler(cfg).addAll([r], cut).aggs()[0];
  const cfg = makeConfig(), s0 = H - 1000, hi = H; // a session from 10:43, its job's flows stop at 11:00
  // the last flow at most idle_gap (1800 s) before hi, and the range goes on: open
  for (const last of [hi - 20, hi - 1800]) assert.equal(one(cfg, row(s0, last), { hi, end: hi + 3600 }).truncated_open, true, `s_last ${last}`);
  assert.equal(one(cfg, row(s0, String(hi - 20)), { hi, end: hi + 3600 }).truncated_open, true, "Splunk's values are strings");
  // not open (and no key): quiet for longer than idle_gap; the job ends with the range (hi == L), or past it; one search; no s_last
  const closed = [[row(s0, hi - 1801), { hi, end: hi + 3600 }], [row(s0, hi - 20), { hi, end: hi }], [row(s0, hi - 20), { hi, end: hi - 60 }],
    [row(s0, hi - 20), null], [row(s0), { hi, end: hi + 3600 }], [row(s0, ""), { hi, end: hi + 3600 }]];
  for (const [i, [r, cut]] of closed.entries()) {
    const a = one(cfg, r, cut);
    assert.ok(!("truncated_open" in a), `case ${i}`);
    assert.equal(a.truncated, 5);
  }
  // the session cap ends a session at its next grid point at least the window after its start: a job that reaches it saw
  // the whole session, however late its last flow came
  const G = 1_797_033_600; // 2026-12-12 00:00 UTC
  assert.ok(!("truncated_open" in one(cfg, row(G - 3600, G - 5), { hi: G + 900, end: G + 3600 })), "split at midnight");
  assert.equal(one(makeConfig({ session_cap: 0 }), row(G - 3600, G - 5), { hi: G + 900, end: G + 3600 }).truncated_open, true, "no cap");
  // a session from less than the window before midnight is not split there: it may go on
  assert.equal(one(cfg, row(G - 600, G - 5), { hi: G + 900, end: G + 3600 }).truncated_open, true, "under the window before midnight");
  assert.equal(one(cfg, row(G - 600, G + 880), { hi: G + 900, end: G + 3600 }).truncated_open, true);
  // with idle_gap + window longer than the cap, a session the cap started late in an hour, inside an older activity
  // (s_act, the activity's start), ends at the hour's end: cap 3600, window 2700, idle_gap 1800, a session from G+1100
  // whose activity started at G-3000, its last flow at G+3500, a job that ends at G+4500
  const c1h = makeConfig({ session_cap: 3600, window: 2700, idle_gap: 1800 }), late = { hi: G + 4500, end: G + 86400 };
  const lateRow = (s_act) => ({ ...row(G + 1100, G + 3500), ...(s_act === undefined ? {} : { s_act }) });
  assert.ok(!("truncated_open" in one(c1h, lateRow(G - 3000), late)), "the cap ended it at G+3600");
  assert.ok(!("truncated_open" in one(c1h, lateRow(String(G - 3000)), late)), "Splunk's values are strings");
  // a session that starts its activity there goes on to G+7200 (the first grid point the window after it); without s_act,
  // or with one that is not a time at or before the session's start, the session's own start stands in: open
  for (const s_act of [G + 1100, undefined, "", "x", G + 1200]) assert.equal(one(c1h, lateRow(s_act), late).truncated_open, true, `s_act ${s_act}`);
  // the job ends before the hour does: open
  assert.equal(one(c1h, lateRow(G - 3000), { hi: G + 3550, end: G + 86400 }).truncated_open, true);
  // the flag rides on the session, not on its edges, and survives more pages of the same job
  const asm = new EdgeRowAssembler(cfg);
  asm.addAll([row(s0, hi - 20)], { hi, end: hi + 3600 });
  asm.addAll([{ ...row(s0, hi - 20), dst: "10.0.0.2" }], { hi, end: hi + 3600 });
  const [a] = asm.aggs();
  assert.equal(a.edges.length, 2);
  assert.equal(a.truncated_open, true);
  assert.ok(a.edges.every((e) => !("truncated_open" in e) && !("s_last" in e)));
});

// The page of edge rows the edge SPL returns for a job: sessionize + aggregate cut sessions as the SPL does (the
// transcription in engine.test.mjs checks that), over the flows the job reads (its time range, cut to tRange), for the
// sessions of its slice; with s_last, the session's last flow in or after the window, and s_act, the start of the
// session's activity in the flows the job reads, when the SPL asks for them.
const EDGE_FIELDS = ["src", "s_start", "s_end", "s_flows", "truncated", "burst", "dst", "service", "flows", "blocked", "sent", "rcvd", "first",
  "last", "iv_mean", "iv_cv"];
function edgePage(flows, cfg, spl) {
  const m = spl.match(/s_start>=(-?[\d.]+) AND s_start<(-?[\d.]+)/), c = spl.match(/\| where t>=(-?[\d.]+) AND t<(-?[\d.]+)/);
  const fl = c ? flows.filter((f) => f.ts >= Number(c[1]) && f.ts < Number(c[2])) : flows;
  const starts = new Map(); // each source's session starts, however few flows: a session ends where the next one starts
  for (const x of sessionize(fl, makeConfig({ ...cfg, min_flows: 1 }))) starts.set(x.entity, [...(starts.get(x.entity) || []), x.start]);
  const withLast = / s_last$/.test(spl), withAct = / s_act s_last$/.test(spl), rows = [];
  const fields = [...EDGE_FIELDS, ...(withAct ? ["s_act"] : []), ...(withLast ? ["s_last"] : [])];
  const actOf = new Map(), lastOf = new Map(); // each flow's activity start (a flow more than idle_gap after the source's last starts one)
  for (const f of [...fl].sort((p, q) => p.ts - q.ts)) {
    const p = lastOf.get(f.srcip);
    actOf.set(`${f.srcip}@${f.ts}`, p === undefined || f.ts - p > cfg.idle_gap ? f.ts : actOf.get(`${f.srcip}@${p}`));
    lastOf.set(f.srcip, f.ts);
  }
  for (const x of sessionize(fl, cfg)) {
    if (m && !(x.start >= Number(m[1]) && x.start < Number(m[2]))) continue;
    const next = starts.get(x.entity).find((t) => t > x.start) ?? Infinity;
    const s_last = fl.reduce((l, f) => (f.srcip === x.entity && f.ts >= x.start && f.ts < next ? Math.max(l, f.ts) : l), -Infinity);
    const a = aggregate(x, cfg);
    const s_act = actOf.get(`${a.entity}@${a.start}`);
    for (const e of a.edges) rows.push({ ...e, src: a.entity, s_start: a.start, s_end: a.end, s_flows: a.flows, truncated: a.truncated, burst: a.burst, s_act, s_last });
  }
  return { fields, columns: fields.map((k) => rows.map((r) => r[k])) };
}

test("evidence quality: a time-sliced load's count of flows after the window is a lower bound; one search counts them all", async () => {
  const cfg = makeConfig();
  const at = (s) => Date.parse(`${s}Z`) / 1000;
  const DST = [["10.10.0.20", 445, 6], ["10.10.0.10", 53, 17], ["52.96.1.10", 443, 6], ["10.10.0.21", 389, 6]];
  const flowsFor = (src, from, to) => {
    const out = [];
    for (let t = at(from), i = 0; t < at(to); t += 20, i++) {
      const [d, p, pr] = DST[i % DST.length];
      out.push({ ts: t, srcip: src, dstip: d, dstport: p, proto: pr, action: "accept", blocked: false, sentbyte: 100, rcvdbyte: 200, service: serviceOf(p, pr) });
    }
    return out;
  };
  // two workstations with 12 earlier workdays of history: .77 active 08:58-10:58 UTC, .78 08:40-10:40
  const day = (d, src, from, to) => flowsFor(src, `2026-12-${d}T${from}`, `2026-12-${d}T${to}`);
  const days = Array.from({ length: 12 }, (_, i) => String(i + 1).padStart(2, "0"));
  const hist = days.flatMap((d) => [...day(d, "10.10.1.77", "08:58:00", "10:58:00"), ...day(d, "10.10.1.78", "08:40:00", "10:40:00")]);
  const all = [...hist, ...day("14", "10.10.1.77", "08:58:00", "10:58:00"), ...day("14", "10.10.1.78", "08:40:00", "10:40:00")];
  const profiles = new ProfileStore();
  for (const x of sessionize(hist, cfg)) profiles.update(aggregate(x, cfg));
  const quality = (a) => {
    const an = { ...fingerprintAgg(a, profiles, cfg), types: ["OUTLIER"] };
    annotateAnomaly(an, cfg, []);
    const q = heuristicAnalysis(an, cfg).evidence_quality;
    return [q.rating, q.reasons];
  };

  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "t_open" });
  const E = at("2026-12-14T00:00:00"), L = at("2026-12-15T00:00:00");
  const jobs = [];
  host.splunk = {
    parseTimes: async () => [E, L],
    run: async (spl, { earliest, latest, onPage }) => {
      if (/sk_lo/.test(spl)) { onPage({ fields: ["sk_lo", "sk_hi", "n"], columns: [[0], [0], [1]] }); return { sid: "P", results: 1, warnings: [], status: {} }; }
      // the live load's contacts search (WP9) finds no listed address here
      if (/fp_out=/.test(spl)) return { sid: "C", results: 0, warnings: [], status: {} };
      jobs.push(spl);
      const sliced = earliest !== undefined && earliest !== "";
      onPage(edgePage(sliced ? all.filter((f) => f.ts >= Number(earliest) && f.ts < Number(latest)) : all, cfg, spl));
      // 1,500 events/s: the day is cut into one-hour slices
      return { sid: `S${jobs.length}`, results: 1, warnings: [], status: { scanCount: sliced ? (Number(latest) - Number(earliest)) * 1500 : 1e6 } };
    },
  };
  await host.call("setConfig", { settings: { sliceEvents: 1e6 } });

  // one search over everything: every flow after the window is counted, and the rule "at least as many as inside it" holds
  await host.call("loadSplunk", { purpose: "live" });
  assert.equal(jobs.length, 1);
  assert.ok(!jobs[0].includes("s_last"));
  const single = new Map(host.datasets.live.aggs.map((a) => [a.session_id, a]));
  const s77 = single.get("10.10.1.77@20261214T085800Z"), s78 = single.get("10.10.1.78@20261214T084000Z");
  assert.deepEqual([s77.flows, s77.truncated, "truncated_open" in s77], [46, 314, false]);
  assert.deepEqual(quality(s77), ["limited", ["314 flows after the analysed window were not scored (at least as many as inside it)."]]);
  assert.deepEqual([s78.truncated, "truncated_open" in s78], [314, false]);

  // the same day in one-hour slices: the job of [08:00, 09:00) reads flows up to 09:15 only
  jobs.length = 0;
  await host.call("loadSplunk", { purpose: "live", earliest: "-1d", latest: "now" });
  assert.equal(jobs.length, 24);
  assert.ok(jobs.every((x) => x.endsWith(" s_last")));
  const sliced = new Map(host.datasets.live.aggs.map((a) => [a.session_id, a]));
  const p77 = sliced.get("10.10.1.77@20261214T085800Z"), p78 = sliced.get("10.10.1.78@20261214T084000Z");
  // .77 started 2 minutes before the slice's end: 5 flows after its window so far, fewer than inside it
  assert.deepEqual([p77.flows, p77.truncated, p77.truncated_open], [46, 5, true]);
  assert.deepEqual(quality(p77), ["limited", [
    "Flows after the analysed window were counted only to the end of a search slice (5 so far); the full number is not known."]]);
  assert.deepEqual([p78.truncated, p78.truncated_open], [59, true]);
  assert.deepEqual(quality(p78), ["limited", ["At least 59 flows after the analysed window were not scored (at least as many as inside it)."]]);
  // the 12 history days are outside the range; no other session is open, and the flag is what changes the rating
  assert.deepEqual([...sliced.keys()].sort(), [...single.keys()].filter((k) => k.includes("20261214")).sort());
  const { truncated_open, ...plain } = p77;
  assert.equal(truncated_open, true);
  assert.deepEqual(quality(plain), ["good", ["Enough history and flows, and no warnings for this run."]]);

  // a sessions file keeps the flag (the JS path that reads `fortiprint export` files and other session JSON)
  const sent = [p77, { ...s77, session_id: "10.10.1.77@one-search" }, { ...p78, truncated_open: "yes" }];
  const file = JSON.stringify({ sessions: sent });
  await host.call("loadFiles", { purpose: "live", files: [{ name: "sessions.json", data: new TextEncoder().encode(file).buffer }] });
  const back = new Map(host.datasets.live.aggs.map((a) => [a.session_id, a]));
  // only a true flag is kept, as Python's SessionAgg.from_dict reads it (formats.js readSessionsFile)
  assert.deepEqual(sent.map((a) => back.get(a.session_id).truncated_open), [true, undefined, undefined]);
  const { truncated_open: notTrue, ...p78read } = sent[2];
  assert.equal(notTrue, "yes");
  assert.deepEqual(sent.map((a) => JSON.parse(JSON.stringify(back.get(a.session_id)))), [sent[0], sent[1], p78read]);
  // only a true flag counts (as in Python's SessionAgg.from_dict)
  assert.deepEqual(sent.map((a) => fingerprintAgg(back.get(a.session_id), profiles, cfg).features.flows_after_window_partial), [true, undefined, undefined]);
  assert.deepEqual(quality(back.get(p77.session_id)), quality(p77));
  // display and evidence only: the fingerprint's tokens (its vector) do not change
  assert.deepEqual(fingerprintAgg(p77, profiles, cfg).tokens, fingerprintAgg(plain, profiles, cfg).tokens);
});

test("SPL builder: the CIM data-model sources", () => {
  const cfg = makeConfig({ internal_nets: ["10.0.0.0/8"] });
  const raw = buildEdgesSpl(cfg);
  // the data model's events: same pipeline as raw events after the generating head
  const dm = buildEdgesSpl(cfg, { source: "datamodel" });
  const [h1, h2, ...restDm] = dm.split("\n");
  assert.equal(h1, "| datamodel Network_Traffic All_Traffic strict_fields=false search");
  assert.equal(h2, "| search `fortiprint_dm_filter`");
  assert.deepEqual(restDm, raw.split("\n").slice(1));
  // an empty filter means the default macro, like the other source fields; index=* reads everything the model holds
  assert.equal(buildEdgesSpl(cfg, { source: "datamodel", dmFilter: "  " }).split("\n")[1], "| search `fortiprint_dm_filter`");
  assert.equal(buildEdgesSpl(cfg, { source: "datamodel", dmFilter: "index=*" }).split("\n")[1], "| search index=*");
  // tstats: summaries, merged FortiOS sessions, the model's fields
  const ts = buildEdgesSpl(cfg, { source: "tstats", dataModel: "My_Model.Root", dmFilter: "sourcetype=x", dmSummariesOnly: true, tRange: [10, 20] });
  const tl = ts.split("\n");
  assert.ok(tl[0].startsWith("| tstats summariesonly=true allow_old_summaries=true fillnull_value=\"~\" "));
  assert.ok(tl[0].includes("from datamodel=My_Model.Root where sourcetype=x by Root.dvc Root.session_id Root.src Root.dest Root.dest_port Root.transport _time span=1s"));
  assert.ok(tl[0].includes("sum(Root.bytes_out) as sent sum(Root.bytes_in) as rcvd values(Root.action) as fp_acts"));
  assert.equal(tl[1], "| rename Root.* as *");
  assert.ok(ts.includes('fp_k=if(session_id=="~", _time, floor(_time/86400))') && ts.includes("by dvc session_id src dest dest_port transport fp_k"));
  assert.ok(ts.includes('transport=="tcp",6') && ts.includes('in(transport,"ipv6-icmp","icmp6","icmpv6"),58') && ts.includes('transport=="ip",0'));
  // rows without a session id were grouped per second and tuple by tstats: one row per log line again
  assert.ok(ts.includes('| eval fp_x=if(session_id=="~" AND fp_n>1, fp_n, 1), fp_r=if(fp_x>1, mvrange(0, fp_x), 0)\n| mvexpand fp_r\n'));
  assert.ok(ts.includes("sent=coalesce(sent, 0)/fp_x, rcvd=coalesce(rcvd, 0)/fp_x"));
  assert.ok(ts.includes('blocked=if(isnotnull(mvfind(fp_acts, "^blocked$")), 1, 0)'));
  assert.ok(ts.includes('cidrmatch("10.0.0.0/8",src)') && ts.includes("| where t>=10 AND t<20"));
  assert.ok(!/vendor_action|logid|_raw|eventtime/.test(ts.split("| sort 0 t")[0]), "tstats sees only model fields");
  assert.ok(buildEdgesSpl(cfg, { source: "tstats" }).startsWith("| tstats summariesonly=false "));
  // everything from the sort on is shared by all three sources
  const tail = (x) => x.slice(x.indexOf("| sort 0 t"));
  assert.equal(tail(ts), tail(buildEdgesSpl(cfg, { tRange: [10, 20] })));
  assert.ok(tail(ts).includes(" max(last) as s_last by src s_start"));
  assert.equal(tail(dm), tail(raw));
  // the skew probe needs eventtime: data-model events have it, tstats rows do not
  assert.ok(buildSkewSpl({ source: "datamodel" }).startsWith("| datamodel Network_Traffic All_Traffic strict_fields=false search | search `fortiprint_dm_filter` | head 50000"));
  assert.equal(buildSkewSpl({ source: "tstats" }), null);
  assert.ok(buildRawEventsSpl(cfg, "10.0.0.5", { source: "tstats" }).includes('| search All_Traffic.src="10.0.0.5" `fortiprint_dm_filter`'));
  // strict mode drops index, so a filter on index would match nothing (measured in Splunk 10.6)
  assert.ok(buildRawEventsSpl(cfg, "10.0.0.5", { source: "tstats", dmFilter: "index=fw" })
    .startsWith('| datamodel Network_Traffic All_Traffic strict_fields=false search\n| search All_Traffic.src="10.0.0.5" index=fw\n| table _time All_Traffic.src '));
  // the data model's events drill down to the FortiOS fields that detection read from them
  assert.equal(buildRawEventsSpl(cfg, "10.0.0.5", { source: "datamodel", dmFilter: "index=fw" }),
    '| datamodel Network_Traffic All_Traffic strict_fields=false search\n| search (srcip="10.0.0.5" OR src_ip="10.0.0.5") index=fw\n'
    + "| table _time srcip dstip dstport proto service action vendor_action logid sentbyte rcvdbyte policyid app index sourcetype");
  // raw: after the whole base search, whose pipes may make srcip (the optimizer merges it into a one-command one)
  assert.ok(buildRawEventsSpl(cfg, "10.0.0.5", {}).startsWith("search `fortiprint_traffic`\n| search (srcip=\"10.0.0.5\" OR src_ip=\"10.0.0.5\")\n| table "));
  assert.ok(buildRawEventsSpl(cfg, "10.0.0.5", { baseSearch: "index=fw | eval srcip=coalesce(srcip, src)" })
    .startsWith("search index=fw | eval srcip=coalesce(srcip, src)\n| search (srcip=\"10.0.0.5\""));
  // validation
  assert.deepEqual(dataModelParts(" Network_Traffic.All_Traffic "), ["Network_Traffic", "All_Traffic"]);
  for (const bad of ["Network_Traffic", "a.b.c", "x y.z", "a.b | delete", ""]) assert.throws(() => dataModelParts(bad), /Model\.Dataset/, bad);
  assert.deepEqual(validateSource({ source: "tstats", dataModel: "A.B", dmFilter: "sourcetype=x", dmSummariesOnly: false }), []);
  assert.equal(validateSource({ source: "summary" }).length, 1);
  assert.equal(validateSource({ dmFilter: "x | delete" }).length, 1);
  assert.equal(validateSource({ dmFilter: "a\nb" }).length, 1);
  assert.equal(validateSource({ dmSummariesOnly: "yes" }).length, 1);
  // time modifiers would override each slice's time range and duplicate flows across slices
  for (const bad of ["earliest=-7d", "index=fw latest=now", "(_index_earliest=-1h)", "sourcetype=x EARLIEST = 0"]) assert.equal(validateSource({ dmFilter: bad }).length, 1, bad);
  for (const ok of ['sourcetype="earliest=1"', "All_Traffic.earliest_seen=1", "index=fw"]) assert.deepEqual(validateSource({ dmFilter: ok }), [], ok);
  assert.match(validateSource({ dmFilter: "x".repeat(4001) })[0], /at most 4,000 characters/);
  assert.deepEqual(validateSource({ dmFilter: "x".repeat(4000) }), []);
  // ...and are not also reported as fields the summaries lack
  assert.deepEqual(dmFilterWarnings({ source: "tstats", dmFilter: "index=fw earliest=-1d" }), []);

  // tstats filters: fields the summaries lack match nothing there, so they are flagged (macros are not expanded)
  const warn = (dmFilter, extra = {}) => dmFilterWarnings({ source: "tstats", dmFilter, ...extra });
  for (const ok of ["`fortiprint_dm_filter`", '(sourcetype="fortigate_traffic" OR sourcetype="fgt_traffic")',
    'sourcetype IN ("a","b") index=fw', 'NOT host="a=b"', "All_Traffic.action=blocked", "All_Traffic.dest_port>1024", ""]) {
    assert.deepEqual(warn(ok), [], ok);
  }
  for (const [bad, field] of [['type="traffic"', "type"], ["action=blocked", "action"], ["All_Traffic.sourcetype=x", "All_Traffic.sourcetype"],
    ['sourcetype="a" logid IN ("13")', "logid"]]) {
    const w = warn(bad);
    assert.equal(w.length, 1, bad);
    assert.ok(w[0].includes(field), w[0]);
  }
  assert.deepEqual(warn("Web.action=x", { dataModel: "Web.Web" }), []);
  // a single quote is an ordinary character in SPL: what follows it is still checked
  assert.ok(warn("index=fw host=o'brien type=traffic dvc='x'")[0].includes("type, dvc"));
  assert.deepEqual(dmFilterWarnings({ source: "datamodel", dmFilter: 'type="traffic"' }), []); // events keep every field
});

test("internal networks the engine cannot read are refused at the save, and a stored one falls back with a note", async () => {
  const D = demoDir();
  const file = (p) => { const b = readFileSync(p); return { name: p.split("/").pop(), data: b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) }; };
  const logs = [], backend = new MemoryBackend(), openDb = async () => new VectorDB(backend);
  const host = new EngineHost((e) => e.type === "log" && logs.push(e), { openDb });
  await host.call("init", { dbName: "t_nets" });
  // the release review's case: the save used to be stored, and every load then failed with "bad CIDR 192.168.1.256/24"
  for (const n of ["192.168.1.256/24", "10.0.0.0/33", "10.0.0.0/999"]) {
    await assert.rejects(host.call("setConfig", { cfg: { internal_nets: ["10.0.0.0/8", "172.16.0.0/12", n] } }),
      { message: "Invalid settings: internal_nets must be a list of CIDR strings" }, n);
  }
  assert.deepEqual(host.cfg.internal_nets, makeConfig().internal_nets);
  const loaded = await host.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  assert.ok(loaded.sessions > 0);
  // a store written before this check: init says so and uses the default networks
  await host.db.setValue("config", { cfg: { ...makeConfig(), internal_nets: ["10.0.0.0/8", "192.168.1.256/24"] }, settings: { learn: false } });
  const again = new EngineHost((e) => e.type === "log" && logs.push(e), { openDb });
  await again.call("init", { dbName: "t_nets" });
  assert.deepEqual(again.cfg.internal_nets, makeConfig().internal_nets);
  assert.ok(logs.some((l) => l.level === "warn" && l.message.startsWith("internal_nets: the stored internal networks include one that is not a CIDR range")));
  assert.ok((await again.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] })).sessions > 0);
});

test("data-model sources: settings are validated, tstats skips the skew probe, and mixing readers warns", async () => {
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "t_dm" });
  const warned = [];
  host.emit = (e) => { if (e.type === "log" && e.level === "warn") warned.push(e.message); };
  await assert.rejects(host.call("setConfig", { settings: { source: "bogus" } }), /source must be one of/);
  await assert.rejects(host.call("setConfig", { settings: { dataModel: "NoDataset" } }), /Model\.Dataset/);
  const st = await host.call("setConfig", { settings: { source: "tstats" } });
  assert.equal(st.settings.source, "tstats");
  assert.equal(st.settings.dataModel, "Network_Traffic.All_Traffic");
  assert.ok((await host.call("getSpl")).edges.startsWith("| tstats "));

  const E = 1_800_000_000, L = E + 86400, spls = [];
  const row = (s0) => ({ fields: ["src", "s_start", "s_end", "s_flows", "truncated", "burst", "dst", "service", "flows", "blocked", "sent", "rcvd", "first", "last", "iv_mean", "iv_cv"],
    columns: [["10.1.1.1"], [s0], [s0 + 4], [5], [0], [1], ["10.0.0.1"], ["53/udp"], [5], [0], [100], [200], [s0], [s0 + 4], [1], [0]] });
  host.splunk = {
    parseTimes: async () => [E, L],
    run: async (spl, { onPage }) => {
      spls.push(spl);
      const m = spl.match(/s_start>=(\d+) AND s_start<(\d+)/);
      if (m) onPage(row(Number(m[1]) + 5));
      return { sid: `S${spls.length}`, results: 1, warnings: [], status: { scanCount: 1_000_000 } };
    },
  };
  const ds = await host.call("loadSplunk", { purpose: "baseline", earliest: "-1d", latest: "now" });
  assert.ok(spls.length > 0 && spls.every((x) => x.startsWith("| tstats ")), "no skew probe, every job reads tstats");
  assert.equal(ds.source.mode, "tstats");
  assert.equal(ds.source.dataModel, "Network_Traffic.All_Traffic");
  await host.call("buildBaseline", { mode: "replace" });
  assert.equal((await host.call("status")).baseline.source.mode, "tstats");

  // live data from raw events against a tstats baseline: warned, still analysed
  await host.call("setConfig", { settings: { source: "raw" } });
  spls.length = 0;
  host.splunk.run = async (spl, { onPage }) => {
    spls.push(spl);
    if (/sk_lo/.test(spl)) { onPage({ fields: ["sk_lo", "sk_hi", "n"], columns: [[0], [0], [10]] }); return { sid: "P", results: 1, warnings: [], status: {} }; }
    const m = spl.match(/s_start>=(\d+) AND s_start<(\d+)/);
    if (m) onPage(row(Number(m[1]) + 7));
    return { sid: "R", results: 1, warnings: [], status: { scanCount: 1_000_000 } };
  };
  const live = await host.call("loadSplunk", { purpose: "live", earliest: "-1d", latest: "now" });
  assert.equal(live.source.mode, "raw");
  assert.ok(spls[0].includes("sk_lo"), "raw events still measure the clock skew");
  const detW = await host.call("detect", {});
  assert.ok(warned.some((w) => /built from the accelerated data model \(tstats\), but this data came from events \(raw or the datamodel command\)/.test(w)), warned.join("; "));
  // ...and kept with the run, for the Overview
  assert.equal(detW.summary.warnings.length, 1);
  assert.match(detW.summary.warnings[0], /^The baseline was built from the accelerated data model/);

  // the data model's events count as events: no warning against a raw-built baseline
  warned.length = 0;
  await host.call("setConfig", { settings: { source: "datamodel" } });
  await host.call("loadSplunk", { purpose: "baseline", earliest: "-1d", latest: "now" });
  await host.call("buildBaseline", { mode: "replace" });
  await host.call("setConfig", { settings: { source: "raw" } });
  await host.call("loadSplunk", { purpose: "live", earliest: "-1d", latest: "now" });
  await host.call("detect", {});
  assert.ok(!warned.some((w) => /describe the same traffic differently/.test(w)), warned.join("; "));

  // a tstats filter on a field the summaries do not hold is flagged when loading
  warned.length = 0;
  await host.call("setConfig", { settings: { source: "tstats", dmFilter: 'type="traffic"' } });
  await host.call("loadSplunk", { purpose: "live", earliest: "-1d", latest: "now" });
  assert.ok(warned.some((w) => /filter uses type, which accelerated summaries do not hold/.test(w)), warned.join("; "));

  // provenance: a raw baseline appended with tstats data holds both readers, so tstats live data still warns
  await host.call("setConfig", { settings: { source: "raw", dmFilter: "`fortiprint_dm_filter`" } });
  await host.call("loadSplunk", { purpose: "baseline", earliest: "-1d", latest: "now" });
  await host.call("buildBaseline", { mode: "replace" });
  assert.deepEqual((await host.call("status")).baseline.readers, ["events"]);
  await host.call("setConfig", { settings: { source: "tstats" } });
  await host.call("loadSplunk", { purpose: "baseline", earliest: "-1d", latest: "now" });
  warned.length = 0;
  const before = { ...host.baselineInfo };
  host.baselineInfo = { ...before, from: 1000, to: 2000 }; // an older range: the appended baseline covers both
  await host.call("buildBaseline", { mode: "append" });
  const after = (await host.call("status")).baseline;
  assert.equal(after.from, 1000);
  assert.ok(after.to > 2000 && after.to <= before.to, "the later end, from the appended data");
  assert.ok(warned.some((w) => /^This baseline was built from events \(raw or the datamodel command\), but this data came from the accelerated/.test(w)), warned.join("; "));
  assert.deepEqual((await host.call("status")).baseline.readers, ["events", "tstats"]);
  await host.call("loadSplunk", { purpose: "live", earliest: "-1d", latest: "now" });
  warned.length = 0;
  await host.call("detect", {});
  assert.ok(warned.some((w) => /^The baseline was built partly from events \(raw or the datamodel command\), but this data came from the accelerated/.test(w)), warned.join("; "));

  // a baseline kept from 0.1.x stored no mode or readers: it was read from raw events
  const keepInfo = host.baselineInfo;
  host.baselineInfo = { ...keepInfo, source: { kind: "splunk", earliest: "-8d@d", latest: "-1d@d" }, readers: undefined };
  assert.deepEqual((await host.call("status")).baseline.readers, ["events"], "derived for the Data tab");
  await host.call("setConfig", { settings: { source: "tstats" } });
  const oldSid = host.baseline.sessionIds.find((x) => x && host.live.rowOf(x) === undefined);
  assert.ok(oldSid, "a session only the baseline holds");
  const od = await host.call("sessionDetail", { sessionId: oldSid });
  assert.ok(od.spl.startsWith("search "), `a pre-0.2.0 baseline drills into raw events: ${od.spl.slice(0, 60)}`);
  host.baselineInfo = keepInfo;
  // appending to an already mixed baseline says "partly"
  warned.length = 0;
  await host.call("setConfig", { settings: { source: "raw" } });
  await host.call("loadSplunk", { purpose: "baseline", earliest: "-1d", latest: "now" });
  await host.call("buildBaseline", { mode: "append" });
  assert.ok(warned.some((w) => /^This baseline was built partly from the accelerated data model \(tstats\), but this data came from events/.test(w)), warned.join("; "));

  // drill-down follows the source the session was read with, not the current setting
  await host.call("setConfig", { settings: { source: "raw" } });
  const sid = [...host.runAggs.keys()][0];
  const det = await host.call("sessionDetail", { sessionId: sid });
  assert.ok(det.spl.startsWith("| datamodel Network_Traffic All_Traffic strict_fields=false search\n| search All_Traffic.src="), det.spl);
});

test("Splunk loading is cut into time slices sized from the observed event rate", async () => {
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "t5" });
  const E = 1_800_000_000, L = E + 3 * 86400, rate = 50; // events per second
  const jobs = [];
  host.splunk = {
    parseTimes: async (times) => times.map((t) => (t === "-3d" ? E : L)),
    run: async (spl, { earliest, latest, onPage }) => {
      const m = spl.match(/s_start>=(\d+) AND s_start<(\d+)/);
      const [a, b] = [Number(m[1]), Number(m[2])];
      jobs.push({ earliest: Number(earliest), latest: Number(latest), a, b });
      const s0 = a + 5; // one 5-flow session per slice
      onPage({ fields: ["src", "s_start", "s_end", "s_flows", "truncated", "burst", "dst", "service", "flows", "blocked", "sent", "rcvd", "first", "last", "iv_mean", "iv_cv"],
               columns: [["10.1.1.1"], [s0], [s0 + 4], [5], [0], [1], ["10.0.0.1"], ["53/udp"], [5], [0], [100], [200], [s0], [s0 + 4], [1], [0]] });
      return { sid: `S${jobs.length}`, results: 1, warnings: [], status: { scanCount: rate * (Number(latest) - Number(earliest)) } };
    },
  };
  await host.call("setConfig", { settings: { sliceEvents: 4_000_000 } });
  const ds = await host.call("loadSplunk", { purpose: "baseline", earliest: "-3d", latest: "now" });
  assert.equal(jobs[0].b - jobs[0].a, 3600, "first slice probes one hour");
  for (const [i, j] of jobs.entries()) {
    assert.equal(j.earliest, j.a - 1800, "idle_gap of look-back before each slice");
    assert.equal(j.latest, Math.min(L, j.b + 900), "window of look-ahead, never past the range");
    if (i) assert.equal(j.a, jobs[i - 1].b, "slices are contiguous");
  }
  assert.equal(jobs[0].a, E);
  assert.equal(jobs.at(-1).b, L);
  // 4M events / (1.5 x 50/s) - 2700 s = 50,633 s -> 14 whole hours
  assert.equal(jobs[1].b - jobs[1].a, 14 * 3600);
  assert.equal(ds.sessions, jobs.length);
  assert.equal(ds.source.searches, jobs.length);
  assert.equal(ds.source.skipped, 0);
  assert.deepEqual(ds.source.notes, []);

  // rows without a source IP, destination or session start are skipped, and the load says so (a note, not a warning)
  const logs = [];
  host.emit = (e) => { if (e.type === "log") logs.push(e); };
  host.splunk.run = async (spl, { onPage }) => {
    const m = spl.match(/s_start>=(\d+)/), s0 = Number(m[1]) + 5;
    onPage({ fields: ["src", "s_start", "s_end", "s_flows", "truncated", "burst", "dst", "service", "flows", "blocked", "sent", "rcvd", "first", "last", "iv_mean", "iv_cv"],
             columns: [["10.1.1.1", "", "10.1.1.2"], [s0, s0, ""], [s0 + 4, s0 + 4, s0 + 4], [5, 5, 5], [0, 0, 0], [1, 1, 1], ["10.0.0.1", "10.0.0.1", "10.0.0.1"],
                       ["53/udp", "53/udp", "53/udp"], [5, 5, 5], [0, 0, 0], [100, 100, 100], [200, 200, 200], [s0, s0, s0], [s0 + 4, s0 + 4, s0 + 4], [1, 1, 1], [0, 0, 0]] });
    return { sid: "S", results: 3, warnings: [], status: { scanCount: 1000 } };
  };
  const sk = await host.call("loadSplunk", { purpose: "live", earliest: "-3d", latest: "now" });
  const searches = sk.source.searches;
  assert.equal(sk.source.skipped, 2 * searches);
  assert.deepEqual(sk.source.notes, [`${2 * searches} Splunk result rows had no source IP, destination or session start and were skipped.`]);
  assert.deepEqual(sk.source.warnings, [], "skipped rows do not mean the search was incomplete");
  assert.ok(logs.some((l) => l.level === "info" && l.message === sk.source.notes[0]));
});

test("a slice that Splunk finalizes (disk quota) is retried smaller; the quota caps slice size up front", async () => {
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "t6" });
  const E = 1_800_000_000, L = E + 2 * 86400, rate = 50;
  const jobs = [], warned = [];
  host.emit = (e) => { if (e.type === "log" && e.level === "warn") warned.push(e.message); };
  const CAP = 1_200_000; // events a job may scan before splunkd finalizes it
  host.splunk = {
    diskQuotaMB: async () => 500, // 0.5 * 500 MB / 45 MB per M = 5.6M: does not bind below sliceEvents
    parseTimes: async (times) => times.map((t) => (t === "-2d" ? E : L)),
    run: async (spl, { earliest, latest, onPage, stopIfFinalized }) => {
      const m = spl.match(/s_start>=(\d+) AND s_start<(\d+)/);
      const [a, b] = [Number(m[1]), Number(m[2])];
      const scan = rate * (Number(latest) - Number(earliest));
      const finalized = scan > CAP;
      jobs.push({ a, b, scan, finalized, stopIfFinalized });
      if (finalized && stopIfFinalized) {
        throw Object.assign(new Error("finalized"), { finalized: true, messages: ["WARN: Search auto-finalized after disk usage limit (100MB) reached."], job: { scanCount: CAP } });
      }
      const s0 = a + 5;
      onPage({ fields: ["src", "s_start", "s_end", "s_flows", "truncated", "burst", "dst", "service", "flows", "blocked", "sent", "rcvd", "first", "last", "iv_mean", "iv_cv"],
               columns: [["10.1.1.1"], [s0], [s0 + 4], [5], [0], [1], ["10.0.0.1"], ["53/udp"], [5], [0], [100], [200], [s0], [s0 + 4], [1], [0]] });
      return { sid: `S${jobs.length}`, results: 1, warnings: finalized ? ["finalized"] : [], status: { scanCount: scan, isFinalized: finalized } };
    },
  };
  await host.call("setConfig", { settings: { sliceEvents: 4_000_000 } });
  const ds = await host.call("loadSplunk", { purpose: "baseline", earliest: "-2d", latest: "now" });
  const ok = jobs.filter((j) => !(j.finalized && j.stopIfFinalized));
  assert.ok(jobs.length > ok.length, "at least one slice was finalized and retried");
  assert.ok(warned.some((w) => /retrying in smaller slices/.test(w)));
  for (const [i, j] of ok.entries()) if (i) assert.equal(j.a, ok[i - 1].b, "accepted slices are contiguous, none lost or repeated");
  assert.equal(ok[0].a, E);
  assert.equal(ok.at(-1).b, L);
  assert.ok(ok.every((j) => !j.finalized), "no partial (finalized) slice was accepted");
  assert.equal(ds.sessions, ok.length, "rows of the rejected attempts were never read");
  assert.equal(ds.source.searches, ok.length);
  // after a split, slices are sized to half of what the finalized job had scanned, so it does not keep happening
  assert.equal(jobs.length - ok.length, 1, "one finalized attempt");

  // a small quota caps the target before any job runs: 0.5 * 100 MB / 45 MB per M = 1.11M events
  const plan = host.sliceRange([E, L], { quotaMB: 100 });
  assert.equal(plan.next().value.target, 1_111_111);
});

test("slices are widened by the eventtime/_time skew and cut back on eventtime; window 0 runs one job", async () => {
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "t8" });
  const E = 1_800_000_000, L = E + 86400, jobs = [], warned = [];
  host.emit = (e) => { if (e.type === "log" && e.level === "warn") warned.push(e.message); };
  let skew = [-3600.4, -3599.6];
  host.splunk = {
    parseTimes: async () => [E, L],
    run: async (spl, { earliest, latest, onPage }) => {
      if (/sk_lo/.test(spl)) { // the skew probe: eventtime - _time over recent events
        onPage({ fields: ["sk_lo", "sk_hi", "n"], columns: [[skew[0]], [skew[1]], [50000]] });
        return { sid: "P", results: 1, warnings: [], status: {} };
      }
      const m = spl.match(/s_start>=(\d+) AND s_start<(\d+)/), c = spl.match(/where t>=(\d+) AND t<(\d+)/);
      jobs.push({ earliest: Number(earliest), latest: Number(latest), a: m && Number(m[1]), b: m && Number(m[2]), lo: c && Number(c[1]), hi: c && Number(c[2]) });
      return { sid: `S${jobs.length}`, results: 0, warnings: [], status: { scanCount: 50 * (Number(latest) - Number(earliest)) } };
    },
  };
  await host.call("loadSplunk", { purpose: "baseline", earliest: "-1d", latest: "now" });
  assert.ok(jobs.length > 1);
  for (const [i, j] of jobs.entries()) {
    assert.equal(j.lo, host.lookFrom(j.a, j.b), "flows cut back to the slice's look-back (idle_gap, more near a cap's grid point), on eventtime");
    assert.equal(j.hi, Math.min(L, j.b + 900), "and to window after it");
    assert.equal(j.earliest, j.lo - 3601, "the _time range is wider by the skew (rounded up)");
    assert.equal(j.latest, j.hi + 3601);
    if (i) assert.equal(j.a, jobs[i - 1].b);
  }
  assert.ok(warned.some((w) => /differ by up to 3,601 s/.test(w)), warned.join("; "));

  // clocks that agree to the second: no widening beyond rounding, no warning
  jobs.length = 0; warned.length = 0; skew = [-0.2, 0.7];
  await host.call("loadSplunk", { purpose: "baseline", earliest: "-1d", latest: "now" });
  assert.ok(jobs.every((j) => j.earliest === j.lo - 1 && j.latest === j.hi + 1));
  assert.equal(warned.length, 0);

  // window 0 (whole sessions): a session has no end bound, so one unsliced job
  jobs.length = 0;
  await host.call("setConfig", { cfg: { window: 0 } });
  await host.call("loadSplunk", { purpose: "baseline", earliest: "-1d", latest: "now" });
  assert.equal(jobs.length, 1);
  assert.equal(jobs[0].a, null, "no session-start filter");
  assert.equal(jobs[0].lo, null, "no eventtime cut");
});

test("tstats slices read up to an hour more on each side (a sixth of the slice), within the UTC day, and cut back; thin slices grow at most 24x", async () => {
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "t9" });
  await host.call("setConfig", { settings: { source: "tstats" } });
  const D = 86400, day0 = 1_800_000_000 - (1_800_000_000 % D);
  const margins = [];
  const check = (E, L, scan) => {
    const out = [];
    for (const s of host.sliceRange([E, L])) {
      const [a, b] = s.starts, lo = host.lookFrom(a, b), hi = Math.min(L, b + 900);
      assert.deepEqual(s.tRange, [lo, hi], "flows are still cut to the slice's own range");
      const m = Math.min(3600, Math.floor((b - a) / 6));
      assert.equal(Number(s.earliest), Math.max(lo - m, Math.floor(lo / D) * D), "look-back, not before the day");
      assert.equal(Number(s.latest), Math.min(hi + m, Math.ceil(hi / D) * D), "look-ahead, not past the day");
      margins.push(m);
      out.push(b - a);
      s.done({ status: { scanCount: scan(s) } });
    }
    return out;
  };
  // from 02:00: the first job reads from 00:30; from 00:30 it starts at midnight (no merge crosses it)
  check(day0 + 7200, day0 + 3 * D, () => 0);
  const lens = check(day0 + 1800, day0 + 30 * D, () => 0);
  // nothing summarized: 1 h, then 1 day, then the rest - not the whole range after the empty first hour
  assert.deepEqual(lens.slice(0, 2), [3600, 86400]);
  assert.ok(lens.length >= 3);
  assert.ok(margins.includes(600) && margins.includes(3600), "10 minutes for a 1-hour slice, an hour for a day");
  // at high volume the margin stays a small share of what each job reads (the uncapped budget;
  // the session cap's look-back near midnight is t9c's)
  await host.call("setConfig", { cfg: { session_cap: 0 } });
  const busy = [];
  for (const s of host.sliceRange([day0, day0 + 2 * D], { quotaMB: 100 })) {
    const n = 400 * (Number(s.latest) - Number(s.earliest));
    if (n > 100 / 45 * 1e6 && s.canSplit) { s.retry({ scanCount: Math.floor(100 / 45 * 1e6) }); continue; }
    busy.push((Number(s.latest) - Number(s.earliest)) / (s.starts[1] - s.starts[0]));
    s.done({ status: { scanCount: n } });
  }
  assert.ok(busy.slice(1).every((r) => r <= 6), `each job reads at most 6x its slice, got ${Math.max(...busy.slice(1))}`);
  await host.call("setConfig", { cfg: { session_cap: 86400 } });
  // raw events: the job range is only idle_gap and window wider
  await host.call("setConfig", { settings: { source: "raw" } });
  const s = host.sliceRange([day0 + 7200, day0 + D]).next().value;
  assert.equal(Number(s.earliest), day0 + 7200 - 1800);
  assert.equal(Number(s.latest), day0 + 7200 + 3600 + 900);
});

test("tstats with summaries only warns when the time before the range is not summarized", async () => {
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "t10" });
  await host.call("setConfig", { settings: { source: "tstats", dmSummariesOnly: true } });
  const E = 1_800_000_000, L = E + 86400, probes = [];
  let counts = { true: 7255, false: 73346 };
  host.splunk = {
    parseTimes: async () => [E, L],
    run: async (spl, { earliest, latest, onPage }) => {
      const m = /^\| tstats summariesonly=(true|false) allow_old_summaries=true count as fp_cov from datamodel=Network_Traffic.All_Traffic where `fortiprint_dm_filter`$/.exec(spl);
      if (m) {
        probes.push([m[1], Number(earliest), Number(latest)]);
        onPage({ fields: ["fp_cov"], columns: [[counts[m[1]]]] });
        return { sid: "C", results: 1, warnings: [], status: {} };
      }
      return { sid: "S", results: 0, warnings: [], status: { scanCount: 1000 } };
    },
  };
  let ds = await host.call("loadSplunk", { purpose: "live", earliest: "-1d", latest: "now" });
  const x = host.lookFrom(E, L);
  assert.equal(x, E - 1800, "08:00: no grid point near the start");
  assert.deepEqual(probes, [["true", x, E], ["false", x, E]], "the look-back before the range, from summaries and from everything");
  assert.equal(ds.source.warnings.length, 1);
  assert.match(ds.source.warnings[0], /^only 9% of the events in the 30 minutes before this range are in the accelerated summaries/);
  // nothing summarized there (acceleration off, or a summary range that starts later): said so
  counts = { true: 0, false: 73346 };
  ds = await host.call("loadSplunk", { purpose: "live", earliest: "-1d", latest: "now" });
  assert.match(ds.source.warnings[0], /^none of the events in the 30 minutes before this range are in the accelerated summaries: is the data model accelerated/);
  // fully summarized (or nothing there at all): no warning
  for (const c of [{ true: 72033, false: 72033 }, { true: 0, false: 0 }]) {
    counts = c; probes.length = 0;
    ds = await host.call("loadSplunk", { purpose: "live", earliest: "-1d", latest: "now" });
    assert.deepEqual(ds.source.warnings, []);
  }
  // ten minutes after midnight the look-back reaches 45 minutes before midnight (session cap)
  const M = E - (E % 86400) + 600;
  host.splunk.parseTimes = async () => [M, M + 86400];
  counts = { true: 7255, false: 73346 }; probes.length = 0;
  ds = await host.call("loadSplunk", { purpose: "live", earliest: "-1d", latest: "now" });
  assert.deepEqual(probes[0], ["true", M - 3300, M]);
  assert.match(ds.source.warnings[0], /^only 9% of the events in the 55 minutes before this range/);
  // without "summaries only" the search reads raw events where summaries are missing: no probe
  await host.call("setConfig", { settings: { dmSummariesOnly: false } });
  probes.length = 0;
  await host.call("loadSplunk", { purpose: "live", earliest: "-1d", latest: "now" });
  assert.equal(probes.length, 0);
});

test("below an hour, slices are sized to the quota itself; a finalized tail slice still splits", async () => {
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "t7" });
  await host.call("setConfig", { cfg: { session_cap: 0 } }); // the uncapped plan (t7c has the cap)
  // 400 events/s under a 100 MB quota: a job holds about 2.22M events (100 / 45 MB per M)
  const E = 1_800_000_000, L = E + 86400, rate = 400, cap = 100 / 45 * 1e6;
  const accepted = [];
  let attempts = 0;
  for (const s of host.sliceRange([E, L], { quotaMB: 100 })) {
    assert.ok(++attempts < 500, "the plan terminates");
    const n = rate * (Number(s.latest) - Number(s.earliest));
    if (n > cap && s.canSplit) { s.retry({ scanCount: Math.floor(cap) }); continue; }
    accepted.push([...s.starts, n]);
    s.done({ status: { scanCount: n } });
  }
  for (const [i, [a]] of accepted.entries()) assert.equal(a, i ? accepted[i - 1][1] : E, "contiguous");
  assert.equal(accepted.at(-1)[1], L);
  assert.ok(accepted.every(([, , n]) => n <= cap), "every accepted job fits under the quota");
  // the half-quota target (1.11M) would allow no slice at all at this rate; 45-minute slices
  // (1.5 h searched, 2.16M events) still fit, where 15-minute ones would search 4x the range
  const lens = accepted.slice(2, -1).map(([a, b]) => b - a);
  assert.ok(lens.length > 20 && lens.every((l) => l === 2700), `45-minute slices, got ${[...new Set(lens)]}`);
  assert.equal(attempts - accepted.length, 1, "one finalized attempt (the first, probing hour)");

  // a finalized 20-minute tail is split into 15 + 5 minutes instead of being merged back whole
  const tail = host.sliceRange([E, E + 1200], { quotaMB: 100 });
  const s1 = tail.next().value;
  assert.deepEqual(s1.starts, [E, E + 1200]);
  assert.ok(s1.canSplit);
  s1.retry({ scanCount: 2_000_000 });
  const s2 = tail.next().value;
  assert.deepEqual(s2.starts, [E, E + 900]);
  assert.equal(s2.canSplit, false);
  s2.done({ status: { scanCount: 1_000_000 } });
  assert.deepEqual(tail.next().value.starts, [E + 900, E + 1200]);
  assert.ok(tail.next().done);
});

// runs a slice plan against a fake job that reads `rate` events per second of its _time range and is
// finalized above `cap` events; returns the accepted slices and the finalized attempts
function simulate(host, range, { rate, quotaMB = 100 }) {
  const cap = quotaMB / 45 * 1e6, accepted = [], finalized = [];
  for (const s of host.sliceRange(range, { quotaMB })) {
    assert.ok(accepted.length + finalized.length < 2000, "the plan terminates");
    const n = rate * (Number(s.latest) - Number(s.earliest));
    if (n > cap && s.canSplit) { finalized.push([...s.starts]); s.retry({ scanCount: Math.floor(cap) }); continue; }
    accepted.push({ a: s.starts[0], b: s.starts[1], n, lo: s.tRange[0], read: Number(s.latest) - Number(s.earliest) });
    s.done({ status: { scanCount: n } });
  }
  for (const [i, j] of accepted.entries()) assert.equal(j.a, i ? accepted[i - 1].b : range[0], "contiguous");
  assert.equal(accepted.at(-1).b, range[1]);
  return { accepted, finalized, cap };
}

test("session cap: a slice reads far enough back to cut the cap's sessions as one search does", async () => {
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "tcap" });
  const at = (s) => Date.parse(`${s}Z`) / 1000;
  const back = (a, b) => (at(a) - host.lookFrom(at(a), at(b))) / 60;
  const cfgFor = (cap) => makeConfig({ idle_gap: 1800, window: 900, min_flows: 5, session_cap: cap });
  const every = (src, from, to, step) => {
    const out = [];
    for (let t = at(from); t <= at(to); t += step) out.push({ ts: t, srcip: src, dstip: "10.0.0.53", dstport: 53, proto: 17, blocked: false, sentbyte: 1, rcvdbyte: 1 });
    return out;
  };
  // the fixtures of the spec: always-on (C1), an activity over a 6-hour grid point (C2c), one over midnight (C3, C3b)
  const C1 = every("10.0.5.11", "2026-12-09T22:00:00", "2026-12-11T02:00:00", 60);
  const C2c = every("10.10.1.51", "2026-12-10T11:40:00", "2026-12-10T12:20:00", 30);
  const C3 = every("10.10.1.52", "2026-12-09T23:40:00", "2026-12-10T00:30:00", 30);
  const C3b = every("10.10.1.53", "2026-12-09T23:50:00", "2026-12-10T00:30:00", 30);
  const table = [
    // cap, flows, slice, look-back (minutes), sessions starting in the slice
    [86400, C1, ["2026-12-10T00:00:00", "2026-12-10T06:00:00"], 45, ["10.0.5.11@20261210T000000Z"]],
    [86400, C1, ["2026-12-10T06:00:00", "2026-12-11T00:00:00"], 30, []],
    [86400, C1, ["2026-12-10T23:45:00", "2026-12-11T01:00:00"], 30, ["10.0.5.11@20261211T000000Z"]],
    [21600, C1, ["2026-12-10T05:50:00", "2026-12-10T07:00:00"], 35, ["10.0.5.11@20261210T060000Z"]],
    [21600, C1, ["2026-12-10T06:10:00", "2026-12-10T08:00:00"], 55, []],
    [0, C1, ["2026-12-10T00:00:00", "2026-12-10T06:00:00"], 30, []],
    [21600, C2c, ["2026-12-10T12:00:00", "2026-12-10T13:00:00"], 45, ["10.10.1.51@20261210T120000Z"]],
    [21600, C2c, ["2026-12-10T12:05:00", "2026-12-10T13:00:00"], 50, []],
    [86400, C3, ["2026-12-09T23:00:00", "2026-12-10T00:00:00"], 30, ["10.10.1.52@20261209T234000Z"]],
    [86400, C3, ["2026-12-10T00:00:00", "2026-12-10T01:00:00"], 45, ["10.10.1.52@20261210T000000Z"]],
    [86400, C3, ["2026-12-10T00:10:00", "2026-12-10T01:00:00"], 55, []],
    [86400, C3b, ["2026-12-10T00:00:00", "2026-12-10T01:00:00"], 45, []],
  ];
  for (const [cap, flows, [a, b], mins, ids] of table) {
    await host.call("setConfig", { cfg: { session_cap: cap } });
    assert.equal(back(a, b), mins, `cap ${cap} [${a}, ${b}) look-back`);
    // the slice's own search (flows from lookFrom to b + window) gives the whole data's sessions there
    const cfg = cfgFor(cap), A = at(a), B = at(b), lo = host.lookFrom(A, B);
    const pick = (ss) => ss.filter((x) => x.start >= A && x.start < B).map((x) => [x.session_id, x.flows.length]);
    const whole = pick(sessionize(flows, cfg));
    assert.deepEqual(whole.map(([id]) => id), ids, `cap ${cap} [${a}, ${b}) whole data`);
    assert.deepEqual(pick(sessionize(flows.filter((f) => f.ts >= lo && f.ts <= B + 900), cfg)), whole, `cap ${cap} [${a}, ${b}) slice`);
  }
  // cap off: the idle_gap alone, wherever the slice is
  await host.call("setConfig", { cfg: { session_cap: 0 } });
  for (const a of [at("2026-12-10T00:00:00"), at("2026-12-10T00:10:00"), 1_800_000_000]) assert.equal(host.lookFrom(a, a + 86400), a - 1800);

  // the nudge: over two days, no slice but the last ends less than idle_gap after midnight (rates where a
  // slice from midnight can be longer than 15 minutes; above them [00:00, 00:15) is all that fits)
  await host.call("setConfig", { cfg: { session_cap: 86400 } });
  const E = 1_800_000_000;
  for (const source of ["raw", "tstats"]) {
    await host.call("setConfig", { settings: { source } });
    for (const rate of [50, 200, 350]) {
      const { accepted } = simulate(host, [E, E + 2 * 86400], { rate });
      for (const j of accepted.slice(0, -1)) {
        const G = Math.floor(j.b / 86400) * 86400;
        assert.ok(!(j.b > G && j.b < G + 1800), `${source} ${rate}/s: slice ends at ${new Date(j.b * 1000).toISOString()}`);
      }
    }
  }
});

test("session cap: raw events at 400/s - one finalized attempt, 45-minute slices but around midnight (t7c)", async () => {
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "t7c" });
  assert.equal(host.cfg.session_cap, 86400);
  const E = 1_800_000_000, L = E + 86400, H = (h, m = 0) => E + (h - 8) * 3600 + m * 60; // E is 08:00 UTC
  const { accepted, finalized, cap } = simulate(host, [E, L], { rate: 400 });
  assert.deepEqual(finalized, [[E, E + 3600]], "only the probing hour is finalized");
  assert.deepEqual(accepted.filter((j) => j.b - j.a !== 2700).map((j) => [j.a, j.b]),
    [[H(8), H(8, 30)], [H(23, 30), H(24)], [H(24), H(24, 30)]]);
  assert.ok(accepted.every((j) => j.n <= 2.22e6 && j.n <= cap), `largest job ${Math.max(...accepted.map((j) => j.n))}`);
  const mid = accepted.find((j) => j.a === H(24));
  assert.equal(mid.a - mid.lo, 2700, "the slice from midnight reads window + idle_gap before it");
});

test("session cap: tstats at 350/s over two days - one finalized attempt, the slice over midnight (t9c)", async () => {
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "t9c" });
  await host.call("setConfig", { settings: { source: "tstats" } });
  const D = 86400, day0 = 1_800_000_000 - (1_800_000_000 % D); // 2027-01-15T00:00Z
  const { accepted, finalized, cap } = simulate(host, [day0, day0 + 2 * D], { rate: 350 });
  assert.deepEqual(finalized, [[day0, day0 + 3600]]);
  assert.deepEqual([accepted[0].a, accepted[0].b], [day0, day0 + 1800]);
  assert.equal(accepted[0].lo, day0 - 2700, "the first slice starts on a grid point: window + idle_gap of look-back");
  const over = accepted.find((j) => j.a < day0 + D && j.b > day0 + D);
  assert.deepEqual([over.a, over.b], [day0 + D - 900, day0 + D + 1800], "[23:45, 00:30)");
  assert.equal(over.a - over.lo, 1800);
  const ratios = accepted.slice(1).map((j) => j.read / (j.b - j.a));
  assert.ok(ratios.every((r) => r <= 3.2), `each later job reads at most 3.2x its slice, got ${Math.max(...ratios)}`);
  assert.ok(accepted.every((j) => j.n <= cap), "none over the quota");
});

// a fake splunkd behind the SplunkClient's fetch
function fakeSplunk({ rows = 25, cap = 10, finalized = false, messages = [], failStatusOnce = 0 } = {}) {
  const calls = [];
  let failed = 0;
  const fetchImpl = async (url, opts) => {
    calls.push(`${opts.method} ${url.replace(/^.*servicesNS\/[^/]+\/[^/]+\//, "")}`);
    const json = (status, body) => ({ ok: status < 400, status, text: async () => JSON.stringify(body) });
    if (opts.method === "POST" && url.endsWith("search/jobs")) return json(201, { sid: "S1" });
    if (url.includes("/control")) return json(200, {});
    if (url.includes("search/jobs/S1?")) {
      if (failed < failStatusOnce) { failed++; return json(503, { messages: [{ type: "ERROR", text: "busy" }] }); }
      return json(200, { entry: [{ content: { isDone: true, dispatchState: "DONE", resultCount: rows, isFinalized: finalized, messages } }] });
    }
    if (url.includes("/results?")) {
      const q = new URL(url, "http://x").searchParams;
      const off = Number(q.get("offset")), n = Math.max(0, Math.min(cap, Number(q.get("count")), rows - off));
      return json(200, { fields: ["i"], columns: [Array.from({ length: n }, (_, k) => off + k)] });
    }
    return json(404, {});
  };
  return { calls, client: new SplunkClient({ fetchImpl, pageSize: 50 }) };
}

test("REST client pages until the reported total even when splunkd caps page size", async () => {
  const { client, calls } = fakeSplunk({ rows: 25, cap: 10 });
  const seen = [];
  const r = await client.run("search x", { onPage: (p) => seen.push(...p.columns[0]) });
  assert.equal(r.results, 25);
  assert.deepEqual(seen, Array.from({ length: 25 }, (_, i) => i));
  assert.deepEqual(r.warnings, []);
  assert.ok(calls.some((c) => c.includes("/control")), "finished job is discarded");
});

test("REST client can refuse a finalized job before reading any of its results", async () => {
  const { client, calls } = fakeSplunk({ rows: 3, finalized: true, messages: [{ type: "WARN", text: "Search auto-finalized after disk usage limit (100MB) reached." }] });
  const seen = [];
  await assert.rejects(client.run("search x", { onPage: (p) => seen.push(p), stopIfFinalized: true }),
    (e) => e.finalized === true && e.job?.isFinalized === true && /disk usage limit/.test(e.messages.join(" ")));
  assert.equal(seen.length, 0);
  assert.ok(!calls.some((c) => c.includes("/results")), "no result page requested");
  assert.ok(calls.some((c) => c.includes("/control")), "the job is cancelled to free its disk");
});

test("REST client reads the user's search disk quota from their roles, best effort", async () => {
  const roles = { user: { srchDiskQuota: 100, imported_roles: [] }, analyst: { srchDiskQuota: 50, imported_roles: ["power"] }, power: { srchDiskQuota: 500, imported_roles: ["user"] } };
  const mk = (deny) => new SplunkClient({ fetchImpl: async (url) => {
    const json = (status, body) => ({ ok: status < 400, status, text: async () => JSON.stringify(body) });
    if (url.includes("authentication/current-context")) return json(200, { entry: [{ content: { username: "u", roles: ["analyst"] } }] });
    const m = url.match(/authorization\/roles\/([^?]+)/);
    if (m) return deny ? json(403, { messages: [{ type: "ERROR", text: "no" }] }) : json(200, { entry: [{ content: roles[m[1]] }] });
    return json(404, {});
  } });
  assert.equal(await mk(false).diskQuotaMB(), 500, "largest quota among the roles and the roles they import");
  assert.equal(await mk(true).diskQuotaMB(), null);
});

test("REST client reports finalized jobs and peer errors as warnings", async () => {
  const { client } = fakeSplunk({ rows: 3, finalized: true, messages: [{ type: "INFO", text: "fine" }, { type: "WARN", text: "peer down" }] });
  const r = await client.run("search x");
  assert.equal(r.warnings.length, 2);
  assert.match(r.warnings[0], /finalized/);
  assert.match(r.warnings[1], /peer down/);
});

test("REST client retries transient 5xx while polling and cancels the job on failure", async () => {
  const ok = fakeSplunk({ rows: 2, failStatusOnce: 1 });
  ok.client.jobStatus = ((orig) => (sid, o = {}) => orig.call(ok.client, sid, { ...o, retries: 1 }))(ok.client.jobStatus);
  assert.equal((await ok.client.run("search x")).results, 2);
  const bad = fakeSplunk({ rows: 2 });
  await assert.rejects(bad.client.run("search x", { onPage: () => { throw new Error("boom"); } }), /boom/);
  assert.ok(bad.calls.some((c) => c.includes("/control")), "job cancelled after an error");
});

test("CSV reader handles quotes and empty trailing cells", () => {
  const rows = parseCsvRows('a,"b",c\n"x,1","say ""hi""",\n2,3,4\n');
  assert.deepEqual(rows, [{ a: "x,1", b: 'say "hi"', c: "" }, { a: "2", b: "3", c: "4" }]);
});

test("time formatters show a dash for values that are not usable times", async () => {
  const { fmtTime, fmtWhen } = await import("../src/ui/format.js");
  assert.equal(fmtTime(1700000000), "2023-11-14 22:13:20Z");
  for (const bad of [0, null, undefined, NaN, Infinity, 1e300, "abc", "<b>", {}]) {
    assert.equal(fmtTime(bad), "–", String(bad));
    assert.equal(fmtWhen(bad), "–", String(bad));
  }
  assert.notEqual(fmtWhen(1700000000000), "–");
});

test("source IP filter: parsing, and how each source narrows its search", () => {
  const p = parseHosts(" 10.1.2.3, 10.1.0.0/20;FC00::1/128\n10.1.2.3/32 2001:DB8::/32 ::ffff:192.0.2.1 ");
  assert.deepEqual(p.errors, []);
  assert.deepEqual(p.hosts, ["10.1.2.3", "10.1.0.0/20", "fc00::1", "2001:db8::/32", "::ffff:192.0.2.1"]);
  assert.deepEqual(parseHosts(["10.0.0.1", "10.0.0.1"]).hosts, ["10.0.0.1"]);
  for (const bad of ["010.1.2.3", "10.1.2", "10.1.2.256", "1.2.3.4/33", "::1/129", "fc00:::1", "1::2::3", "fe80::1%eth0",
    "10.1.2.3/", "/24", "10.1.2.3 OR x", 'x" | delete', "`macro`", "10.1.2.*"]) {
    assert.ok(parseHosts(bad).errors.length > 0, `refused: ${bad}`);
  }
  assert.match(parseHosts(Array.from({ length: 101 }, (_, i) => `10.0.${i >> 8}.${i & 255}`)).errors[0], /at most 100/);
  // the list-level error goes first, so a cut error line never hides it
  assert.match(parseHosts([...Array.from({ length: 101 }, (_, i) => `10.0.${i >> 8}.${i & 255}`), "nope"]).errors[0], /^at most 100/);
  // a long token is shortened, so the error fits on one line
  assert.deepEqual(parseHosts("fileserver-backup-01.branch-office.example.com 2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff/129").errors,
    ['"fileserver-backup-01.br…" is not an IP address or CIDR range', '"2001:db8:aaaa:bbbb:cccc…": the prefix length must be at most 128']);
  assert.deepEqual(parseHosts("").hosts, []);

  // raw: only for a base search that is one search command (oneSearch); CIDR ranges as they are; IPv6 only in the
  // forms checked in Splunk, as a range of at most /96 (below)
  const one = { oneSearch: true };
  // IPv6 at most /96: the index scan must not need the last 32 bits, which may be logged as a dotted IPv4 tail (NAT64, ISATAP)
  assert.deepEqual(hostPushdown("raw", ["10.2.2.3", "10.1.0.0/20", "fc00::1", "2001:db8::/32", "0db8::1", "64:ff9b::c000:207", "2001:db9::c000:0/112"], one),
    ["10.2.2.3", "10.1.0.0/20", "fc00::1/96", "2001:db8::/32", "0db8::1/96", "64:ff9b::c000:207/96", "2001:db9::c000:0/96"]);
  // a value another value's range covers adds only a redundant term: left out (the exact cidrmatch after it tells them apart)
  assert.deepEqual(hostPushdown("raw", ["fc00::1", "fc00::2"], one), ["fc00::1/96"]);
  assert.deepEqual(hostPushdown("raw", Array.from({ length: 100 }, (_, i) => `fc00::${(i + 1).toString(16)}`), one), ["fc00::1/96"]);
  assert.deepEqual(hostPushdown("raw", ["10.1.2.3", "10.1.2.0/24", "10.1.2.9/24", "10.1.3.4", "2001:db8:1::5", "2001:db8::/32", "fc00::1:0:1"], one),
    ["10.1.2.0/24", "10.1.3.4", "2001:db8::/32", "fc00::1:0:1/96"]);
  for (const h of ["::ffff:192.0.2.1", "64:ff9b::192.0.2.1", "::1", "0:0::1", "fc00::/7", "10.0.0.0/7", "0.0.0.0/0"]) {
    assert.equal(hostPushdown("raw", ["10.1.2.3", h], one), null, `raw does not narrow to ${h}`);
  }
  // ...unless a pushed value's range covers it (and then the note does not name it)
  assert.deepEqual(hostPushdown("raw", ["64:ff9b::192.0.2.7", "64:ff9b::/96", "2001:db8::10.0.0.1", "2001:db8::/32"], one),
    ["64:ff9b::/96", "2001:db8::/32"]);
  assert.equal(hostPushdownNote("raw", ["64:ff9b::192.0.2.7", "64:ff9b::/96"], one), null);
  assert.match(hostPushdownNote("raw", ["64:ff9b::192.0.2.7", "::ffff:192.0.2.8", "64:ff9b::/96"], one),
    /^This search cannot be narrowed to ::ffff:192\.0\.2\.8 \(.*though faster than a full one\.$/, "no hex form: ::ffff: is never narrowed");
  // dotted entries that hex would narrow: the note says how to write them, when that narrows the whole list
  assert.match(hostPushdownNote("raw", ["2001:db8::192.0.2.0/120", "10.1.2.3"], one),
    / Written in hex, the list can be narrowed: 2001:db8::192\.0\.2\.0\/120 is 2001:db8::c000:200\/120\.$/);
  assert.match(hostPushdownNote("raw", ["2001:db8::1.2.3.4", "2001:db8:1::5.6.7.8", "10.1.2.3"], one),
    / the list can be narrowed: 2001:db8::1\.2\.3\.4 is 2001:db8::102:304; 2001:db8:1::5\.6\.7\.8 is 2001:db8:1::506:708\.$/);
  assert.match(hostPushdownNote("raw", Array.from({ length: 5 }, (_, i) => `2001:db8:${i}::1.2.3.4`), one),
    /^This search cannot be narrowed to .* and 2 more \(.*\), so the search is not narrowed: .* Written in hex, the list can be narrowed: 2001:db8:0::1\.2\.3\.4 is 2001:db8::102:304; 2001:db8:1::1\.2\.3\.4 is 2001:db8:1::102:304; 2001:db8:2::1\.2\.3\.4 is 2001:db8:2::102:304; and 2 more\.$/);
  assert.match(hostPushdownNote("raw", ["::1"], one), /, so the search is not narrowed: Splunk reads every event/, "no 'rest of the list' when every entry blocks");
  assert.match(hostPushdownNote("raw", ["10.0.0.0/4", "2001:db8::1.2.3.4"], one), /^This search cannot be narrowed to 10\.0\.0\.0\/4, 2001:db8::1\.2\.3\.4 \(.*faster than a full one\.$/,
    "no hex hint while another entry still blocks");
  assert.deepEqual(hostPushdown("raw", ["2001:db8::c000:200/120", "10.1.2.3"], one), ["2001:db8::c000:200/96", "10.1.2.3"]);
  assert.equal(hostPushdown("tstats", ["fc00::1", "10.1.0.0/16"]), null, "an IPv4 range never covers an IPv6 entry");
  assert.equal(hostPushdown("raw", ["10.1.2.3"], { oneSearch: false }), null, "a base search with pipes is not narrowed");
  assert.equal(hostPushdown("raw", ["10.1.2.3"]), null, "nor one that was not checked");
  // datamodel: never (the appendpipe turns the optimizer off)
  assert.equal(hostPushdown("datamodel", ["10.1.2.3"], one), null);
  // tstats: whole-octet wildcard prefixes, never CIDR; IPv6 or wider than /8 is not narrowed; the base search plays no part
  assert.deepEqual(hostPushdown("tstats", ["10.3.2.3", "10.1.0.0/20", "10.2.5.0/24", "172.16.0.0/12", "10.2.3.4/32"]),
    ["10.3.2.3", "10.1.*", "10.2.5.*", "172.*", "10.2.3.4"]);
  assert.deepEqual(hostPushdown("tstats", ["10.1.2.3", "10.1.5.0/24", "10.1.0.0/20", "10.2.3.4", "10.2.3.4/32"]), ["10.1.*", "10.2.3.4"]);
  assert.equal(hostPushdown("tstats", ["10.0.0.0/7"]), null);
  assert.equal(hostPushdown("tstats", ["fc00::1"]), null);
  assert.equal(hostPushdown("raw", [], one), null);
  assert.equal(hostPushdownNote("raw", ["10.1.2.3"], one), null);
  assert.equal(hostPushdownNote("datamodel", []), null);
  assert.match(hostPushdownNote("datamodel", ["10.1.2.3"]), /^The data model source cannot narrow its search to source IPs: Splunk reads every event/);
  assert.match(hostPushdownNote("raw", ["10.1.2.3"], { oneSearch: false }), /^The base search is more than one command once its macros are expanded/);
  assert.match(hostPushdownNote("raw", ["10.1.2.3"]), /^FortiPrint could not check with Splunk/);
  assert.match(hostPushdownNote("tstats", ["10.1.2.3", "fc00::1"]),
    /^This search cannot be narrowed to fc00::1 \(the accelerated data model is narrowed only to IPv4 .*\), so .*Splunk reads every summary row in the range/);
  const many = hostPushdownNote("raw", ["10.1.2.3", "::1", "::2", "::3", "::ffff:192.0.2.1"], one);
  assert.match(many, /^This search cannot be narrowed to ::1, ::2, ::3 and 1 more \(.*hold no dotted IPv4 part\), so it is not narrowed for the rest of the list either: Splunk reads every event/);

  const cfg = makeConfig({ internal_nets: ["10.0.0.0/8"], sources: "internal" });
  // raw: the terms open the first search command (a later | search is not merged into the index scan)
  const raw = buildEdgesSpl(cfg, { hosts: ["10.1.2.3", "203.0.113.0/24"], oneSearch: true }).split("\n");
  assert.equal(raw[0], "search (srcip=10.1.2.3 OR src_ip=10.1.2.3 OR srcip=203.0.113.0/24 OR src_ip=203.0.113.0/24) `fortiprint_traffic`");
  assert.ok(raw[1].startsWith("| eval src="), raw[1]);
  const w = raw.find((l) => l.startsWith("| where isnotnull(src)"));
  assert.ok(w.endsWith(' AND (cidrmatch("10.1.2.3/32",src) OR cidrmatch("203.0.113.0/24",src))'), w);
  assert.ok(!w.includes('cidrmatch("10.0.0.0/8",src)'), "the list replaces internal only");
  assert.equal(buildEdgesSpl(cfg).split("\n")[0], "search `fortiprint_traffic`", "no narrowing without hosts");
  // a one-command base search with an OR keeps it, after the terms (implicit AND binds loosest)
  assert.equal(buildEdgesSpl(cfg, { baseSearch: "search index=a OR index=b", hosts: ["10.1.2.3"], oneSearch: true }).split("\n")[0],
    "search (srcip=10.1.2.3 OR src_ip=10.1.2.3) index=a OR index=b");
  // a base search with pipes is not narrowed: a pipe could make srcip after the terms were tested
  const piped = buildEdgesSpl(cfg, { baseSearch: "index=a | rename src AS srcip", hosts: ["10.1.2.3"], oneSearch: false }).split("\n");
  assert.equal(piped[0], "search index=a | rename src AS srcip");
  assert.ok(piped.some((l) => l.includes('cidrmatch("10.1.2.3/32",src)')), "...but the exact test still applies");
  assert.equal(buildEdgesSpl(cfg, { hosts: ["10.1.2.3"] }).split("\n")[0], "search `fortiprint_traffic`", "unchecked: not narrowed");
  const raw6 = buildEdgesSpl(cfg, { hosts: ["::ffff:192.0.2.1"], oneSearch: true }).split("\n");
  assert.equal(raw6[0], "search `fortiprint_traffic`", "not narrowed");
  assert.ok(raw6.some((l) => l.includes('cidrmatch("::ffff:192.0.2.1/128",src)')), "...but the exact test still applies");

  const dm = buildEdgesSpl(cfg, { source: "datamodel", hosts: ["10.1.2.3"] }).split("\n");
  assert.deepEqual(dm.slice(0, 2), ["| datamodel Network_Traffic All_Traffic strict_fields=false search", "| search `fortiprint_dm_filter`"]);
  assert.ok(dm[2].startsWith("| eval src="), "no narrowing line for the datamodel command");
  assert.ok(dm.some((l) => l.includes('cidrmatch("10.1.2.3/32",src)')), "...but the exact test still applies");

  const ts = buildEdgesSpl(cfg, { source: "tstats", hosts: ["10.2.2.3", "10.1.0.0/20"] });
  assert.ok(ts.includes(" where (`fortiprint_dm_filter`) AND (All_Traffic.src=10.2.2.3 OR All_Traffic.src=10.1.*) by "), ts.split("\n")[0]);
  assert.ok(ts.includes('AND (cidrmatch("10.2.2.3/32",src) OR cidrmatch("10.1.0.0/20",src))'));
  // an address inside a listed range: one narrowing term, both exact tests
  const tsIn = buildEdgesSpl(cfg, { source: "tstats", hosts: ["10.1.2.3", "10.1.0.0/20"] });
  assert.ok(tsIn.includes(" AND (All_Traffic.src=10.1.*) by "), tsIn.split("\n")[0]);
  assert.ok(tsIn.includes('AND (cidrmatch("10.1.2.3/32",src) OR cidrmatch("10.1.0.0/20",src))'));
  const ts0 = buildEdgesSpl(cfg, { source: "tstats", dmFilter: "index=fw OR index=fw2", hosts: ["fc00::/7"] });
  assert.ok(ts0.includes(" where index=fw OR index=fw2 by "), "not narrowed: the filter is left as it is");
  assert.ok(ts0.includes('cidrmatch("fc00::/7",src)'));
  assert.ok(buildEdgesSpl(cfg, { source: "tstats", dmFilter: "index=fw OR index=fw2", hosts: ["10.9.9.9"] })
    .includes(" where (index=fw OR index=fw2) AND (All_Traffic.src=10.9.9.9) by "), "an OR filter is bracketed before AND");

  assert.deepEqual(validateSource({ detectSourceIps: ["10.1.2.3", "10.0.0.0/8"] }), []);
  assert.match(validateSource({ detectSourceIps: ["nope"] })[0], /^detectSourceIps: "nope" is not an IP/);
  assert.match(validateSource({ baselineSourceIps: "10.1.2.3" })[0], /must be a list/);
  assert.deepEqual(cleanBaselineInfo({ sourceIps: ["10.1.2.3", "bad", 5, "10.0.0.0/8"] }).sourceIps, ["10.1.2.3", "10.0.0.0/8"]);
  assert.equal(cleanBaselineInfo({ sourceIps: ["bad"] }).sourceIps, undefined);
});

test("source IP filter: loads record it, baselines keep it, and a filtered baseline warns", async () => {
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "t_hosts" });
  const warned = [], infos = [];
  host.emit = (e) => { if (e.type === "log") (e.level === "warn" ? warned : infos).push(e.message); };
  const E = 1_800_000_000, L = E + 86400, spls = [];
  const SRC = ["10.1.1.1", "10.1.1.2", "10.1.1.3"];
  const page = (s0, srcs) => ({ fields: ["src", "s_start", "s_end", "s_flows", "truncated", "burst", "dst", "service", "flows", "blocked", "sent", "rcvd", "first", "last", "iv_mean", "iv_cv"],
    columns: [srcs, srcs.map(() => s0), srcs.map(() => s0 + 4), srcs.map(() => 5), srcs.map(() => 0), srcs.map(() => 1), srcs.map(() => "10.0.0.1"),
      srcs.map(() => "53/udp"), srcs.map(() => 5), srcs.map(() => 0), srcs.map(() => 100), srcs.map(() => 200), srcs.map(() => s0), srcs.map(() => s0 + 4), srcs.map(() => 1), srcs.map(() => 0)] });
  let baseShape = true, parsed = 0; // the parser's answer: true = one search command, false = more, an Error = it failed
  host.splunk = {
    parseTimes: async () => [E, L],
    isOneSearch: async (q) => { parsed++; assert.equal(q, "search `fortiprint_traffic`"); if (baseShape instanceof Error) throw baseShape; return baseShape; },
    run: async (spl, { onPage }) => {
      spls.push(spl);
      if (/sk_lo/.test(spl)) { onPage({ fields: ["sk_lo", "sk_hi", "n"], columns: [[0], [0], [10]] }); return { sid: "P", results: 1, warnings: [], status: {} }; }
      const m = spl.match(/s_start>=(\d+) AND s_start<(\d+)/);
      // stand-in for Splunk: only the sources the search lets through
      const srcs = SRC.filter((x) => !/cidrmatch\("10\.1\.1\.\d\/32",src\)/.test(spl) || spl.includes(`cidrmatch("${x}/32",src)`));
      if (m) onPage(page(Number(m[1]) + 5, srcs));
      return { sid: `S${spls.length}`, results: srcs.length, warnings: [], status: { scanCount: 1_000_000 } };
    },
  };
  await assert.rejects(host.call("loadSplunk", { purpose: "live", earliest: "-1d", latest: "now", sourceIps: ["10.1.1.1", "nope"] }), /Source IPs: "nope" is not an IP/);
  await assert.rejects(host.call("setConfig", { settings: { detectSourceIps: ["nope"] } }), /detectSourceIps/);

  // a filtered baseline: recorded on the data, the baseline and the status, and warned about at detection
  let ds = await host.call("loadSplunk", { purpose: "baseline", earliest: "-1d", latest: "now", sourceIps: "10.1.1.1, 10.1.1.2" });
  assert.deepEqual(ds.source.sourceIps, ["10.1.1.1", "10.1.1.2"]);
  assert.equal(ds.hosts, 2);
  const edges = spls.filter((x) => x.includes("s_start>="));
  assert.ok(edges.length > 0 && edges.every((x) => x.startsWith("search (srcip=10.1.1.1 OR src_ip=10.1.1.1 OR srcip=10.1.1.2 OR src_ip=10.1.1.2) `fortiprint_traffic`\n")));
  assert.ok(spls.filter((x) => x.includes("sk_lo")).every((x) => !x.includes("srcip=10.1.1.1")), "the clock probe reads every source");
  assert.ok(infos.some((m) => m === "Searching only source IPs 10.1.1.1, 10.1.1.2"), infos.join("; "));
  let st = await host.call("buildBaseline", { mode: "replace" });
  assert.deepEqual(st.baseline.sourceIps, ["10.1.1.1", "10.1.1.2"]);
  assert.equal(st.baseline.hosts, 2, "still the host-profile count");

  spls.length = 0;
  ds = await host.call("loadSplunk", { purpose: "live", earliest: "-1d", latest: "now", sourceIps: ["10.1.1.3"] });
  assert.equal(ds.hosts, 1);
  warned.length = 0;
  let r = await host.call("detect", {});
  assert.deepEqual(r.summary.sourceIps, ["10.1.1.3"]);
  assert.equal(typeof r.summary.hosts, "number", "still the anomalous-host count");
  assert.equal(r.summary.warnings.length, 1);
  assert.match(r.summary.warnings[0], /^The baseline holds sessions from only 10\.1\.1\.1, 10\.1\.1\.2 \(2 source IPs\)\. FortiPrint judges an external peer by how many baseline source IPs reached it, so with few source IPs most external peers look rare, and source IPs outside the list have no history/);
  assert.ok(warned.some((w) => w.startsWith("The baseline holds sessions from only")));
  assert.deepEqual((await host.call("status")).run.sourceIps, ["10.1.1.3"]);
  r = await host.call("detect", { rescore: true });
  assert.deepEqual(r.summary.sourceIps, ["10.1.1.3"], "a re-scored run keeps the filter");

  // append: filtered + filtered = union; + unfiltered = every host again
  await host.call("loadSplunk", { purpose: "baseline", earliest: "-1d", latest: "now", sourceIps: ["10.1.1.3", "10.1.1.1"] });
  st = await host.call("buildBaseline", { mode: "append" });
  assert.deepEqual(st.baseline.sourceIps, ["10.1.1.1", "10.1.1.2", "10.1.1.3"]);
  await host.call("loadSplunk", { purpose: "baseline", earliest: "-1d", latest: "now" });
  st = await host.call("buildBaseline", { mode: "append" });
  assert.equal(st.baseline.sourceIps, undefined);
  warned.length = 0;
  await host.call("loadSplunk", { purpose: "live", earliest: "-1d", latest: "now", sourceIps: ["10.1.1.3"] });
  r = await host.call("detect", {});
  assert.equal(r.summary.warnings.length, 0, r.summary.warnings.join("; "));

  // learning from a filtered run into a filtered baseline keeps the union; an unfiltered one drops it
  await host.call("loadSplunk", { purpose: "baseline", earliest: "-1d", latest: "now", sourceIps: ["10.1.1.1"] });
  await host.call("buildBaseline", { mode: "replace" });
  await host.call("loadSplunk", { purpose: "live", earliest: "-1d", latest: "now", sourceIps: ["10.1.1.2"] });
  // later starts, so the live sessions are new to the baseline
  host.datasets.live.aggs.forEach((a) => { a.session_id = `${a.session_id}-x`; });
  r = await host.call("detect", { learn: true });
  assert.ok(r.summary.learned > 0, "clean sessions were learned");
  assert.deepEqual((await host.call("status")).baseline.sourceIps, ["10.1.1.1", "10.1.1.2"]);
  await host.call("loadSplunk", { purpose: "live", earliest: "-1d", latest: "now" });
  host.datasets.live.aggs.forEach((a) => { a.session_id = `${a.session_id}-y`; });
  r = await host.call("detect", { learn: true });
  assert.ok(r.summary.learned > 0, "clean sessions were learned");
  assert.equal((await host.call("status")).baseline.sourceIps, undefined);

  // the SPL card shows the Detect panel's source IPs and whether the base search is one command (asked once, then kept)
  parsed = 0;
  let g = await host.call("getSpl", { sourceIps: ["10.1.1.3"] });
  assert.ok(g.edges.startsWith("search (srcip=10.1.1.3 OR src_ip=10.1.1.3) "));
  assert.equal(g.oneSearch, true);
  assert.ok(!(await host.call("getSpl", { sourceIps: ["bad"] })).edges.includes("srcip=10.1.1.3"));
  assert.equal(parsed, 0, "the loads above already asked");

  // a base search with pipes: no narrowing, and a warning that says why; each load asks the parser again
  baseShape = false; spls.length = 0; warned.length = 0;
  ds = await host.call("loadSplunk", { purpose: "live", earliest: "-1d", latest: "now", sourceIps: ["10.1.1.3"] });
  assert.equal(ds.hosts, 1);
  assert.equal(parsed, 1);
  assert.ok(spls.filter((x) => x.includes("s_start>=")).every((x) => x.startsWith("search `fortiprint_traffic`\n")));
  assert.ok(warned.some((m) => /^The base search is more than one command/.test(m)), warned.join("; "));
  g = await host.call("getSpl", { sourceIps: ["10.1.1.3"] });
  assert.equal(g.oneSearch, false);
  assert.ok(g.edges.startsWith("search `fortiprint_traffic`\n"));
  // the parser fails: not narrowed either
  baseShape = new Error("HTTP 403"); spls.length = 0; warned.length = 0;
  await host.call("loadSplunk", { purpose: "live", earliest: "-1d", latest: "now", sourceIps: ["10.1.1.3"] });
  assert.ok(spls.filter((x) => x.includes("s_start>=")).every((x) => x.startsWith("search `fortiprint_traffic`\n")));
  assert.ok(warned.some((m) => /^FortiPrint could not check with Splunk/.test(m)), warned.join("; "));
  assert.equal((await host.call("getSpl", {})).oneSearch, null);
  // a failure is not kept: the next call asks again; calls in flight share one parser request
  baseShape = true; parsed = 0;
  const both = await Promise.all([host.call("getSpl", {}), host.call("getSpl", {})]);
  assert.deepEqual(both.map((x) => x.oneSearch), [true, true]);
  assert.equal(parsed, 1);
  await host.call("getSpl", {});
  assert.equal(parsed, 1, "kept for a while once known");
  // an unfiltered load does not ask for its edge searches; a live load asks once for its contacts search (WP9), which narrows
  // in the base search's first command only when it is one search command
  parsed = 0;
  await host.call("loadSplunk", { purpose: "baseline", earliest: "-1d", latest: "now" });
  assert.equal(parsed, 0);
  await host.call("loadSplunk", { purpose: "live", earliest: "-1d", latest: "now" });
  assert.equal(parsed, 1);
  baseShape = true;

  // a source that cannot narrow says so, as a warning (the page toasts only warnings and errors)
  await host.call("setConfig", { settings: { source: "tstats" } });
  warned.length = 0;
  await host.call("loadSplunk", { purpose: "live", earliest: "-1d", latest: "now", sourceIps: ["fc00::1"] });
  assert.ok(warned.some((m) => /^This search cannot be narrowed to fc00::1 /.test(m)), warned.join("; "));
  await host.call("setConfig", { settings: { source: "datamodel" } });
  warned.length = 0;
  await host.call("loadSplunk", { purpose: "live", earliest: "-1d", latest: "now", sourceIps: ["10.1.1.3"] });
  assert.ok(warned.some((m) => /^The data model source cannot narrow/.test(m)), warned.join("; "));
  await host.call("setConfig", { settings: { source: "raw" } });
  warned.length = 0;
  await host.call("loadSplunk", { purpose: "live", earliest: "-1d", latest: "now", sourceIps: ["10.1.1.3"] });
  assert.ok(!warned.some((m) => /cannot (?:narrow|be narrowed)|could not check|more than one command/.test(m)), warned.join("; "));
});

test("the base-search check: kept a minute, a fresh answer wins, a cancelled load's check is not kept", async () => {
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "t_onesearch" });
  host.emit = () => {};
  const asks = []; // the parser requests in flight, answered by the test
  host.splunk = {
    isOneSearch: (q, { signal } = {}) => new Promise((resolve, reject) => {
      asks.push({ resolve, reject });
      signal?.addEventListener("abort", () => reject(Object.assign(new Error("aborted"), { name: "AbortError" })));
    }),
  };
  const realNow = Date.now;
  let now = 1_000_000;
  Date.now = () => now;
  try {
    let p = host.baseOneSearch();
    asks[0].resolve(true);
    assert.equal(await p, true);
    now += 59_000;
    assert.equal(await host.baseOneSearch(), true);
    assert.equal(asks.length, 1, "kept for a minute");
    now += 2_000;
    p = host.baseOneSearch();
    assert.equal(asks.length, 2, "then asked again");
    asks[1].resolve(true);
    assert.equal(await p, true);

    // a fresh check (a load) that answers first wins; the older check's late answer goes to its own caller only
    now += 61_000;
    const old = host.baseOneSearch(), fresh = host.baseOneSearch({ fresh: true });
    assert.equal(asks.length, 4);
    asks[3].resolve(false);
    assert.equal(await fresh, false);
    asks[2].resolve(true);
    assert.equal(await old, true);
    assert.equal(await host.baseOneSearch(), false);
    assert.equal(asks.length, 4, "the fresh answer is kept");

    // a cancelled load: its check rejects, the SPL card sharing it is not narrowed, and nothing is kept
    const ac = new AbortController();
    const load = host.baseOneSearch({ fresh: true, signal: ac.signal });
    const card = host.call("getSpl", { sourceIps: ["10.1.1.3"] });
    assert.equal(asks.length, 5, "the card shares the load's check");
    ac.abort();
    await assert.rejects(load, { name: "AbortError" });
    const g = await card;
    assert.equal(g.oneSearch, null);
    assert.ok(g.edges.startsWith("search `fortiprint_traffic`\n"), g.edges.split("\n")[0]);
    p = host.baseOneSearch();
    assert.equal(asks.length, 6, "asked again");
    asks[5].resolve(true);
    assert.equal(await p, true);
  } finally {
    Date.now = realNow;
  }
});

test("fingerprint v2 documents: baseline documents keep a trimmed copy, live ones every measure; runs keep no connection tables", async () => {
  const D = demoDir();
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "docs-v2" });
  await host.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  await host.call("buildBaseline", { mode: "replace" });
  const TABLES = ["service_order", "edge_timing", "by_direction", "by_protocol", "subnet_coverage", "after_block"];
  // every measure the baseline percentiles read stays in the trimmed copy
  const MEASURES = ["max_distinct_peers_per_burst", "max_dsts_per_service", "max_services_per_dst", "max_tcp_ports_per_dst",
    "max_udp_ports_per_dst", "broad_hosts_count", "max_auth_allowed_flows", "deny_ratio", "bytes_sent", "distinct_pairs",
    "record_rate_window_per_min", "flows", "flows_after_window"];
  const someBase = await host.db.getDoc("baseline", host.baseline.sessionIds[host.baseline.rows().next().value]);
  assert.ok(TABLES.every((k) => !(k in someBase.features)), "baseline documents leave the per-session tables out");
  assert.ok(MEASURES.every((k) => k in someBase.features));
  assert.ok(someBase.signals.every((s) => Array.isArray(s.details)));

  await host.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`)] });
  const { run } = await host.call("detect", {});
  assert.ok(run.anomalies.every((a) => !("edges" in a) && !("edges_in_time_order" in a)), "the run keeps no connection tables");
  const a23 = run.anomalies.find((a) => a.entity === "10.10.1.23");
  const peers = a23.signals.find((s) => s.kind === "novel_internal_peer");
  assert.ok(peers.details.length > 50, "the run's anomalies keep every detail (the triage reads them)");
  assert.ok(Number.isFinite(a23.start) && a23.end >= a23.start);

  const live = await host.db.getDoc("live", a23.session_id);
  assert.ok(TABLES.every((k) => k in live.features), "live documents keep every measure");
  assert.deepEqual(live.signals.find((s) => s.kind === "novel_internal_peer").details, peers.details.slice(0, 50));
  const rows = live.edges.filter((e) => !e.note);
  assert.ok(rows.length > 0 && rows.every((e) => ["allowed", "last_s", "n_iv", "every_s", "cv"].every((k) => k in e)));
  assert.ok(rows.every((e) => e.allowed === e.flows - e.blocked && e.n_iv === e.flows - 1));

  // the same session folded into the baseline (append) is stored trimmed, with at most 10 details a signal
  await host.call("loadFiles", { purpose: "baseline", files: [file(`${D}/live.log`)] });
  await host.call("buildBaseline", { mode: "append" });
  const base23 = await host.db.getDoc("baseline", a23.session_id);
  assert.ok(base23, "appended");
  assert.ok(TABLES.every((k) => !(k in base23.features)) && MEASURES.every((k) => k in base23.features));
  const bp = base23.signals.find((s) => s.kind === "novel_internal_peer");
  assert.equal(bp.details.length, 10);
  assert.ok(base23.signals.every((s) => s.details.length <= 10));
});

test("fingerprint v2 documents: sessions learned by detect({ learn: true }) are stored trimmed", async () => {
  const D = demoDir();
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "docs-v2-learn" });
  await host.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  await host.call("buildBaseline", { mode: "replace" });
  const before = new Set(host.baseline.sessionIds.filter(Boolean));
  await host.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`)] });
  const { run } = await host.call("detect", { learn: true });
  const learned = host.baseline.sessionIds.filter((s) => s && !before.has(s));
  assert.ok(run.learned > 0 && learned.length === run.learned, `${run.learned} learned, ${learned.length} new baseline sessions`);
  const TABLES = ["service_order", "edge_timing", "by_direction", "by_protocol", "subnet_coverage", "after_block"];
  const MEASURES = ["max_distinct_peers_per_burst", "max_dsts_per_service", "max_services_per_dst", "max_tcp_ports_per_dst",
    "max_udp_ports_per_dst", "broad_hosts_count", "max_auth_allowed_flows", "deny_ratio", "bytes_sent", "distinct_pairs",
    "record_rate_window_per_min", "flows", "flows_after_window"];
  for (const sid of learned) {
    const doc = await host.db.getDoc("baseline", sid);
    assert.ok(doc, sid);
    assert.ok(TABLES.every((k) => !(k in doc.features)), `${sid}: the per-session tables are left out`);
    assert.ok(MEASURES.every((k) => k in doc.features), `${sid}: every percentile measure is kept`);
    assert.ok(doc.signals.every((s) => Array.isArray(s.details) && s.details.length <= 10), `${sid}: at most 10 details a signal`);
  }
});

test("run warnings: Splunk's own warnings are major; load notes, detect warnings and tstats data are minor", () => {
  const TSTATS = "Flows came from accelerated summaries (tstats): ip-conn counts as allowed, UTM blocks count as blocked, and "
    + "timing is in whole seconds, so blocked shares and timing are less exact.";
  assert.deepEqual(runWarningsOf({ kind: "splunk", mode: "tstats", warnings: ["peer idx2 did not answer"], notes: ["12 rows skipped"] },
    ["The baseline holds sessions from only 10.10.1.5 (1 source IP)."]), [
    { severity: "major", text: "The Splunk search may be incomplete: peer idx2 did not answer" },
    { severity: "minor", text: "12 rows skipped" },
    { severity: "minor", text: "The baseline holds sessions from only 10.10.1.5 (1 source IP)." },
    { severity: "minor", text: TSTATS }]);
  assert.deepEqual(runWarningsOf({ kind: "splunk", mode: "raw" }, []), []);
  assert.deepEqual(runWarningsOf({ kind: "files", flows: 10, notes: "not a list", warnings: [3, "x"] }, []),
    [{ severity: "major", text: "The Splunk search may be incomplete: x" }]);
  assert.deepEqual(runWarningsOf(undefined, []), []);
});

test("triage: detect keeps the run's data warnings; the LLM prompt carries them, the connections in time order and the annotations", async () => {
  const D = demoDir();
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "triage" });
  await host.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  await host.call("buildBaseline", { mode: "replace" });
  await host.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`)] });
  let { run } = await host.call("detect", {});
  assert.deepEqual(run.run_warnings, []);
  assert.deepEqual(run.anomalies.map((a) => [a.analysis.attack_assessment.level, a.analysis.attack_assessment.score]),
    [["likely", 10], ...Array(4).fill(["suspected", 6]), ["possible", 3]], "sorted by level, then score");
  const a23 = run.anomalies[0];
  assert.equal(a23.entity, "10.10.1.23");
  assert.deepEqual(a23.annotations, { approved_source: null, approved_list_in_use: false, asset_role: null, run_warnings: [] });

  const evidenceOf = (prompt) => JSON.parse(prompt.split("SESSION EVIDENCE (JSON):\n")[1].split("\n\n")[0]);
  await host.call("setConfig", { cfg: { approved_sources: [{ cidr: "10.10.1.23/32", purpose: "red team", owner: "SecOps", expires: "" }],
                                       asset_roles: [{ cidr: "10.10.1.0/24", role: "workstation" }] } });
  let { prompt } = await host.call("prompt", { sessionId: a23.session_id });
  let ev = evidenceOf(prompt);
  assert.deepEqual(ev.edges_in_time_order, edgeSequence(host.runAggs.get(a23.session_id), 40, host.cfg.min_timing_intervals));
  assert.ok(!("edges" in ev));
  assert.deepEqual(ev.annotations, {
    approved_source: { cidr: "10.10.1.23/32", purpose: "red team", owner: "SecOps", expires: "", expired: false },
    approved_list_in_use: true, asset_role: { cidr: "10.10.1.0/24", role: "workstation" }, run_warnings: [] });
  assert.ok(prompt.includes("}\n\nAPPROVED SOURCE: 10.10.1.23 is listed as an approved source (red team, owner SecOps). Still assess "
    + "it; an approved source can still be compromised.\nASSET ROLE: workstation (10.10.1.0/24).\n\nReturn JSON with: summary,"));
  assert.ok(!prompt.includes("RUN WARNINGS"));
  // the prompt annotates a copy: the stored run keeps its own annotations and no connection rows
  assert.equal(host.run.anomalies[0].annotations.approved_source, null);
  assert.ok(!("edges_in_time_order" in host.run.anomalies[0]));

  // without the run's aggregate, the stored connection table's rows in first-contact order
  const doc = await host.db.getDoc("live", a23.session_id);
  host.runAggs.delete(a23.session_id);
  ev = evidenceOf((await host.call("prompt", { sessionId: a23.session_id })).prompt);
  const rows = doc.edges.filter((e) => !e.note);
  assert.deepEqual(ev.edges_in_time_order, [...rows].sort((x, y) => x.offset_s - y.offset_s).concat(doc.edges.filter((e) => e.note)));
  assert.ok(ev.edges_in_time_order.slice(0, rows.length).every((r, i, xs) => i === 0 || xs[i - 1].offset_s <= r.offset_s));

  // sessions from an older version's export: the load note is a minor run warning, kept with the run;
  // it limits the evidence quality and reaches the prompt
  const aggs = host.datasets.live.aggs;
  await host.call("loadFiles", { purpose: "live", files: [textFile("old.json", JSON.stringify({ sessions: aggs.map(({ v, ...a }) => a) }))] });
  ({ run } = await host.call("detect", {}));
  const NOTE = "old.json: sessions written by an older version, without the session cap: an always-on source IP is one long session there. "
    + "Load the raw logs, or export them again, if you can.";
  assert.deepEqual(run.run_warnings[0], { severity: "minor", text: NOTE });
  assert.ok(run.run_warnings.every((w) => w.severity === "minor"));
  assert.deepEqual(host.run.run_warnings, run.run_warnings);
  assert.ok(run.anomalies.length === 6 && run.anomalies.every((a) => a.analysis.evidence_quality.rating === "limited"
    && a.analysis.evidence_quality.reasons.includes(NOTE) && a.annotations.run_warnings.length === run.run_warnings.length));
  ({ prompt } = await host.call("prompt", { sessionId: run.anomalies[0].session_id }));
  assert.ok(prompt.includes(`\nRUN WARNINGS (data quality):\n- [minor] ${NOTE}\n`));
  assert.deepEqual(evidenceOf(prompt).annotations.run_warnings, run.run_warnings);
});

test("detect (§6.1): results carry the five-part assessment, the summary counts levels, runs keep cluster evidence", async () => {
  const D = demoDir();
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "wp4-detect" });
  await host.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  await host.call("buildBaseline", { mode: "replace" });
  await host.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`)] });
  const { summary, run } = await host.call("detect", {});

  // results[]: level, score, label, execution class and evidence quality of the anomaly's triage; null for normal sessions
  assert.ok(run.results.every((r) => !("risk" in r)));
  const byId = new Map(run.anomalies.map((a) => [a.session_id, a]));
  for (const r of run.results) {
    const a = byId.get(r.session_id)?.analysis;
    assert.deepEqual([r.level, r.score, r.label, r.exec_class, r.quality],
      a ? [a.attack_assessment.level, a.attack_assessment.score, a.attack_assessment.label, a.execution.class, a.evidence_quality.rating]
        : [null, null, null, null, null], r.session_id);
  }
  const row = (ip) => run.results.find((r) => r.entity === ip && r.types.length);
  assert.deepEqual([row("10.10.1.23").level, row("10.10.1.23").score, row("10.10.1.23").exec_class], ["likely", 10, "likely_scripted"]);
  assert.equal(row("10.10.1.23").label, "likely (firewall-only): suspected horizontal scanning, possible lateral movement, possible exfiltration and 1 more pattern");
  for (const ip of ["10.10.1.40", "10.10.1.41", "10.10.1.42", "10.10.1.43"]) {
    assert.deepEqual([row(ip).level, row(ip).score, row(ip).exec_class, row(ip).quality], ["suspected", 6, "likely_scripted", "good"], ip);
  }
  assert.deepEqual([row("10.10.1.15").level, row("10.10.1.15").score, row("10.10.1.15").exec_class], ["possible", 3, "consistent_with_interactive"]);

  // the summary (and status) count anomalies per level; the run is not legacy
  const LEVELS = { likely: 1, suspected: 4, possible: 1, unknown: 0, no_indication: 0 };
  assert.deepEqual(summary.levels, LEVELS);
  assert.equal(summary.legacy, false);
  assert.deepEqual((await host.call("status")).run.levels, LEVELS);

  // cluster evidence (§6.6) for the demo bots, whose sessions start at 03:00:00, :07, :14 and :21
  const C1 = { sources: 4, start_spread_s: 21, shared: 5, jaccard_mean: 1,
               common_targets: ["45.77.12.9 8443/tcp", "10.10.0.10 53/udp", "10.10.0.10 88/tcp", "10.10.0.20 445/tcp", "10.10.0.30 5985/tcp"] };
  assert.deepEqual(run.cluster_evidence, { C1 });
  const bot = run.anomalies.find((a) => a.entity === "10.10.1.41");
  assert.deepEqual((await host.call("sessionDetail", { sessionId: bot.session_id })).clusterEvidence, C1);
  assert.equal((await host.call("sessionDetail", { sessionId: row("10.10.1.23").session_id })).clusterEvidence, null);
  // the stored run is the one returned, cluster evidence included
  const again = new EngineHost(() => {}, { openDb: async () => host.db });
  assert.deepEqual((await again.call("init", { dbName: "wp4-detect" })).run.levels, LEVELS);
  assert.deepEqual(again.run.cluster_evidence, { C1 });

  // the Overview's analyst-validation tables on this run (§8.3 item 4): .23 true positive, .15 expected
  const { analystValidation } = await import("../src/ui/triage.js");
  const entries = { [row("10.10.1.23").session_id]: { label: "true_positive" }, [row("10.10.1.15").session_id]: { label: "expected" } };
  const v = analystValidation(run.anomalies, entries);
  const pick = (r) => [r.label, r.anomalies, r.true_positive, r.false_positive, r.expected, r.unknown, r.not_reviewed, r.confirmed_rate, r.still_unknown];
  assert.deepEqual(v.execution.map(pick), [["Likely scripted automation", 5, 1, 0, 0, 0, 4, 1, 0.8],
                                           ["Consistent with interactive activity", 1, 0, 0, 1, 0, 0, 0, 0]]);
  assert.deepEqual(v.level.map(pick), [["Likely (firewall-only)", 1, 1, 0, 0, 0, 0, 1, 0], ["Suspected", 4, 0, 0, 0, 0, 4, null, 1],
                                       ["Possible", 1, 0, 0, 1, 0, 0, 0, 0]]);
  assert.deepEqual(v.pattern.map((r) => [r.label, r.anomalies]), [["horizontal scanning", 1], ["lateral movement", 1],
    ["new management-service access", 6], ["command-and-control", 4], ["exfiltration", 1]]);
});

test("dispositions (§6.7 storage, read side): cleaned on init, kept across runs, accepted ids only while in the baseline; quick while busy", async () => {
  const D = demoDir();
  const backend = new MemoryBackend();
  const openDb = async () => new VectorDB(backend);
  const host = new EngineHost(() => {}, { openDb });
  await host.call("init", { dbName: "disp" });
  assert.deepEqual(await host.call("dispositions"), { entries: {}, accepted: [] });
  await host.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  await host.call("buildBaseline", { mode: "replace" });
  await host.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`)] });
  const { run } = await host.call("detect", {});
  const [s23, s15] = [run.anomalies[0].session_id, run.anomalies[5].session_id];
  const inBaseline = host.baseline.sessionIds.find((x) => typeof x === "string");

  // what a later version (or a hand-edited store) might hold: only well-formed entries survive
  const good = { label: "true_positive", note: "confirmed with EDR", at: 1700000000000, entity: "10.10.1.23", start: 1796871600,
                 level: "likely", exec_class: "likely_scripted", patterns: ["horizontal_scanning"], types: ["OUTLIER"] };
  await host.db.setValue("dispositions", {
    [s23]: good, [s15]: { label: "expected", at: 1700000000001 },
    bad1: { ...good, label: "malicious" }, bad2: { ...good, note: "x".repeat(501) }, bad3: { ...good, at: "yesterday" },
    bad4: { ...good, entity: "e".repeat(201) }, bad5: { ...good, patterns: "horizontal_scanning" }, bad6: "true_positive",
  });
  const info = structuredClone(await host.db.getValue("baseline_info"));
  await host.db.setValue("baseline_info", { ...info, accepted_ids: [inBaseline, "10.9.9.9@20261210T000000Z", inBaseline] });

  const other = new EngineHost(() => {}, { openDb });
  await other.call("init", { dbName: "disp" });
  const d = await other.call("dispositions");
  assert.deepEqual(Object.keys(d.entries).sort(), [s15, s23].sort());
  assert.deepEqual(d.entries[s23], good);
  assert.deepEqual(d.entries[s15], { label: "expected", note: "", at: 1700000000001, entity: null, start: null, level: null,
                                     exec_class: null, patterns: [], types: [] });
  assert.deepEqual(d.accepted, [inBaseline], "accepted and still one of the baseline's vectors");

  // both quick RPCs answer while a long operation runs; a second long one is refused
  await other.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`)] });
  const busy = other.call("detect", {});
  assert.equal(other.busy, "detect");
  assert.deepEqual(Object.keys((await other.call("dispositions")).entries).sort(), [s15, s23].sort());
  assert.equal((await other.call("status")).busy, "detect");
  await assert.rejects(other.call("tune", {}), { message: "busy with detect" });
  await busy;

  // kept when the run is cleared, gone with everything else; a Replace rebuild drops the accepted ids with the old baseline
  await other.call("clear", { what: "run" });
  assert.equal(Object.keys((await other.call("dispositions")).entries).length, 2);
  await other.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  await other.call("buildBaseline", { mode: "replace" });
  assert.deepEqual((await other.call("dispositions")).accepted, []);
  await other.call("clear", { what: "all" });
  assert.deepEqual(await other.call("dispositions"), { entries: {}, accepted: [] });
});

// ---------------------------------------------------------------- WP4b: dispositions, accept as normal, exports, destinations, percentiles
// IndexedDB copies a value when a write is issued and applies the writes in order: so does this backend (the plain
// memory backend keeps a reference, which would hide a lost update)
class CopyingBackend extends MemoryBackend {
  put(store, key, value) {
    const copy = structuredClone(value);
    return new Promise((done) => setTimeout(() => { this.maps[store].set(key, copy); done(); }, 0));
  }
}
const demoRun = async (dbName, openDb) => {
  const D = demoDir();
  const logs = [];
  const host = new EngineHost((e) => e.type === "log" && logs.push(e), openDb ? { openDb } : {});
  await host.call("init", { dbName });
  await host.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  await host.call("buildBaseline", { mode: "replace" });
  await host.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`)] });
  const { run } = await host.call("detect", {});
  const of = (ip) => run.anomalies.find((a) => a.entity === ip).session_id;
  return { host, run, logs, of, D };
};

test("dispositions (§6.7): set, keep the note, clear, 500-character notes, anomalies only; overlapping calls both persist; quick while busy", async () => {
  const backend = new CopyingBackend();
  const openDb = async () => new VectorDB(backend);
  const { host, run, of, D } = await demoRun("disp-set", openDb);
  const [s23, s15] = [of("10.10.1.23"), of("10.10.1.15")];
  const a23 = run.anomalies.find((a) => a.session_id === s23);

  const t0 = Date.now();
  const { entry } = await host.call("setDisposition", { sessionId: s23, label: "true_positive", note: "confirmed with EDR" });
  assert.ok(entry.at >= t0 && entry.at <= Date.now());
  assert.deepEqual({ ...entry, at: 0 }, {
    label: "true_positive", note: "confirmed with EDR", at: 0, entity: "10.10.1.23", start: a23.start, level: "likely",
    exec_class: "likely_scripted", patterns: [...new Set(a23.analysis.attack_assessment.patterns.map((p) => p.key))], types: ["OUTLIER"],
  });
  assert.ok(entry.patterns.includes("horizontal_scanning"));
  // a new label without a note keeps the note; "expected" is a label of its own
  assert.equal((await host.call("setDisposition", { sessionId: s23, label: "expected" })).entry.note, "confirmed with EDR");
  assert.equal((await host.call("setDisposition", { sessionId: s23, label: "expected", note: "" })).entry.note, "");
  assert.deepEqual(Object.keys((await host.call("dispositions")).entries), [s23]);

  // the rules
  await assert.rejects(host.call("setDisposition", { sessionId: s23, label: "malicious" }),
    { message: 'Unknown disposition "malicious": use true_positive, false_positive, expected or unknown.' });
  await assert.rejects(host.call("setDisposition", { sessionId: s23, label: "unknown", note: "x".repeat(501) }),
    { message: "A note can be at most 500 characters." });
  assert.equal((await host.call("setDisposition", { sessionId: s23, label: "unknown", note: "y".repeat(500) })).entry.note.length, 500);
  const normal = run.results.find((r) => !r.types.length).session_id;
  await assert.rejects(host.call("setDisposition", { sessionId: normal, label: "false_positive" }),
    { message: "Dispositions are kept for anomalies of the last run." });
  await assert.rejects(host.call("setDisposition", { sessionId: "10.9.9.9@20261210T000000Z", label: "false_positive" }),
    { message: "Dispositions are kept for anomalies of the last run." });

  // clear
  assert.equal((await host.call("setDisposition", { sessionId: s23, label: null })).entry, null);
  assert.deepEqual((await host.call("dispositions")).entries, {});

  // two calls issued together: both changes are written (F7a)
  await Promise.all([
    host.call("setDisposition", { sessionId: s23, label: "true_positive", note: "a" }),
    host.call("setDisposition", { sessionId: s15, label: "expected", note: "approved scanner" }),
  ]);
  const fresh = new EngineHost(() => {}, { openDb });
  await fresh.call("init", { dbName: "disp-set" });
  const stored = (await fresh.call("dispositions")).entries;
  assert.deepEqual(Object.keys(stored).sort(), [s15, s23].sort());
  assert.deepEqual([stored[s23].label, stored[s23].note, stored[s15].label, stored[s15].note], ["true_positive", "a", "expected", "approved scanner"]);
  // the entries the page gets are a copy: a later change does not alter what it holds (the page thread shares objects)
  const held = (await fresh.call("dispositions")).entries;
  await fresh.call("setDisposition", { sessionId: s15, label: null });
  assert.ok(held[s15] && !(await fresh.call("dispositions")).entries[s15]);

  // both disposition RPCs answer while a long operation runs (F7c)
  await fresh.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`)] });
  const busy = fresh.call("detect", {});
  assert.equal(fresh.busy, "detect");
  assert.equal((await fresh.call("setDisposition", { sessionId: s15, label: "false_positive" })).entry.label, "false_positive");
  assert.equal((await fresh.call("dispositions")).entries[s15].label, "false_positive");
  await assert.rejects(fresh.call("acceptAsNormal", { sessionId: s15 }), { message: "busy with detect" });
  await busy;
});

test("dispositions (§6.7): at most 20,000 are kept, the oldest go first", async () => {
  const backend = new MemoryBackend();
  const { host, of } = await demoRun("disp-cap", async () => new VectorDB(backend));
  const seed = {};
  for (let i = 0; i < 20000; i++) seed[`10.1.${i >> 8}.${i & 255}@20261201T000000Z`] = { label: "unknown", note: "", at: 1000 + i };
  await host.db.setValue("dispositions", seed);
  await host.call("init", { dbName: "disp-cap" });
  assert.equal(Object.keys(host.dispositions).length, 20000);
  await host.call("setDisposition", { sessionId: of("10.10.1.23"), label: "true_positive" });
  const kept = (await host.call("dispositions")).entries;
  assert.equal(Object.keys(kept).length, 20000);
  assert.ok(!("10.1.0.0@20261201T000000Z" in kept), "the oldest went");
  assert.ok("10.1.0.1@20261201T000000Z" in kept && of("10.10.1.23") in kept);
});

test("accept as normal (§6.7, F2): the session is no longer an anomaly after a re-score; refusals; undo removes the vector and keeps the history", async () => {
  const backend = new MemoryBackend();
  const openDb = async () => new VectorDB(backend);
  const { host, run, logs, of } = await demoRun("accept", openDb);
  const s15 = of("10.10.1.15");
  const size = host.baseline.size;
  logs.length = 0;
  const r = await host.call("acceptAsNormal", { sessionId: s15 });
  assert.equal(r.sessionId, s15);
  assert.equal(host.baseline.size, size + 1);
  assert.notEqual(host.baseline.rowOf(s15), undefined);
  assert.deepEqual(logs.map((l) => l.message), [`Added ${s15} to the baseline as normal behaviour.`]);
  assert.deepEqual(host.baselineInfo.accepted_ids, [s15]);
  assert.equal(host.baselineInfo.sessions, size + 1);
  // a trimmed baseline document that records when; the panel shows it
  const doc = await host.db.getDoc("baseline", s15);
  assert.equal(doc.accepted_at, r.accepted_at);
  assert.ok(doc.features && !("service_order" in doc.features) && "flows" in doc.features);
  assert.deepEqual((await host.call("sessionDetail", { sessionId: s15 })).accepted, { at: r.accepted_at });
  assert.equal((await host.call("sessionDetail", { sessionId: of("10.10.1.23") })).accepted, null);
  assert.deepEqual((await host.call("dispositions")), { entries: {}, accepted: [s15] }, "no disposition is set");
  assert.equal(host.run, run, "the run is unchanged until it is re-scored");

  // refusals
  await assert.rejects(host.call("acceptAsNormal", { sessionId: s15 }), { message: "This session is already in the baseline." });
  await assert.rejects(host.call("acceptAsNormal", { sessionId: "10.9.9.9@20261210T000000Z" }),
    { message: "The session's data is no longer loaded: run detection again." });
  const info = host.baselineInfo;
  host.baselineInfo = { ...info, session_params: { ...info.session_params, idle_gap: 600 } };
  await assert.rejects(host.call("acceptAsNormal", { sessionId: of("10.10.1.40") }),
    { message: "Cannot add to this baseline: it was built with different session settings (idle_gap: 600 → 1800). Build a new baseline (Replace) instead." });
  host.baselineInfo = { ...info, format_version: 1 };
  await assert.rejects(host.call("acceptAsNormal", { sessionId: of("10.10.1.40") }),
    { message: "Accept as normal needs a baseline and a detection run from this version." });
  host.baselineInfo = info;
  host.run = { ...run, format_version: undefined };
  await assert.rejects(host.call("acceptAsNormal", { sessionId: of("10.10.1.40") }),
    { message: "Accept as normal needs a baseline and a detection run from this version." });
  host.run = run;

  // kept in storage
  const again = new EngineHost(() => {}, { openDb });
  await again.call("init", { dbName: "accept" });
  assert.deepEqual((await again.call("dispositions")).accepted, [s15]);

  // re-scored: .15 matches itself and is no longer an anomaly (nn_session may be another session with the same score)
  const { run: re } = await host.call("detect", { rescore: true });
  const res = re.results.find((x) => x.session_id === s15);
  assert.ok(res.nn_score >= 0.999, String(res.nn_score));
  assert.deepEqual(res.types, []);
  assert.ok(!re.anomalies.some((a) => a.session_id === s15));
  assert.deepEqual([...new Set(re.anomalies.map((a) => a.entity))].sort(), EXPECTED.filter((ip) => ip !== "10.10.1.15"));

  // undo: the vector goes, the history it added stays
  const hist = JSON.stringify(host.profiles.toJSON());
  logs.length = 0;
  await host.call("undoAccept", { sessionId: s15 });
  assert.equal(host.baseline.rowOf(s15), undefined);
  assert.equal(host.baseline.size, size);
  assert.deepEqual(host.baselineInfo.accepted_ids, []);
  assert.equal(JSON.stringify(host.profiles.toJSON()), hist, "profiles are not rolled back");
  assert.deepEqual(logs.map((l) => l.message), [`Removed ${s15} from the baseline's vectors.`]);
  assert.deepEqual((await host.call("dispositions")).accepted, []);
  assert.equal((await host.call("sessionDetail", { sessionId: s15 })).accepted, null);
  await assert.rejects(host.call("undoAccept", { sessionId: s15 }), { message: "This session was not accepted as normal." });
  await assert.rejects(host.call("undoAccept", { sessionId: of("10.10.1.23") }), { message: "This session was not accepted as normal." });
  const reopened = new EngineHost(() => {}, { openDb });
  await reopened.call("init", { dbName: "accept" });
  assert.equal(reopened.baseline.rowOf(s15), undefined);
  assert.deepEqual((await reopened.call("dispositions")).accepted, []);

  // accepted again, then a Replace rebuild drops it with the old baseline (F7b); an append keeps it
  await host.call("acceptAsNormal", { sessionId: s15 });
  assert.deepEqual((await host.call("dispositions")).accepted, [s15]);
  await host.call("loadFiles", { purpose: "baseline", files: [file(`${demoDir()}/live.log`)] });
  await host.call("buildBaseline", { mode: "append" });
  assert.deepEqual((await host.call("dispositions")).accepted, [s15]);
  await host.call("loadFiles", { purpose: "baseline", files: [file(`${demoDir()}/baseline.log`)] });
  await host.call("buildBaseline", { mode: "replace" });
  assert.deepEqual((await host.call("dispositions")).accepted, []);
  assert.equal(host.baselineInfo.accepted_ids, undefined);
  // a cleared run: nothing to accept
  await host.call("clear", { what: "run" });
  await assert.rejects(host.call("acceptAsNormal", { sessionId: s15 }), { message: "The session's data is no longer loaded: run detection again." });
});

test("accept as normal (§6.7, F15): the baseline's session settings are compared with those the run was cut with, not the current ones", async () => {
  const { host, run, of } = await demoRun("accept-f15");
  const cfg = { ...host.cfg };
  // the settings changed after the run: the run and the baseline were both cut with idle_gap 1800, so the session fits
  await host.call("setConfig", { cfg: { idle_gap: 600 } });
  const r = await host.call("acceptAsNormal", { sessionId: of("10.10.1.15") });
  assert.equal(r.sessionId, of("10.10.1.15"));
  assert.deepEqual(host.baselineInfo.accepted_ids, [of("10.10.1.15")]);
  await host.call("setConfig", { cfg: { idle_gap: cfg.idle_gap } });
  assert.equal(host.cfg.idle_gap, 1800);
  // the current settings equal the baseline's, but the run was cut with idle_gap 600: refused
  host.run = { ...run, session_params: { ...run.session_params, idle_gap: 600 } };
  const size = host.baseline.size;
  await assert.rejects(host.call("acceptAsNormal", { sessionId: of("10.10.1.40") }),
    { message: "Cannot add to this baseline: it was built with different session settings (idle_gap: 1800 → 600). Build a new baseline (Replace) instead." });
  assert.equal(host.baseline.size, size);
  host.run = run;
  await host.call("acceptAsNormal", { sessionId: of("10.10.1.40") });
  assert.equal(host.baseline.size, size + 1);
});

test("accept as normal (§6.7, F2): one bot accepted is no longer an anomaly; the other three still are", async () => {
  const { host, of } = await demoRun("accept-bot");
  const s40 = of("10.10.1.40");
  await host.call("acceptAsNormal", { sessionId: s40 });
  const { run: re } = await host.call("detect", { rescore: true });
  const res = re.results.find((x) => x.session_id === s40);
  assert.ok(res.nn_score >= 0.999, String(res.nn_score));
  assert.deepEqual(res.types, []);
  const left = new Set(re.anomalies.map((a) => a.entity));
  assert.ok(!left.has("10.10.1.40"));
  for (const ip of ["10.10.1.41", "10.10.1.42", "10.10.1.43"]) assert.ok(left.has(ip), ip);
});

test("run exports (§6.7, D8): the CSV's triage and disposition columns; JSON and bundles carry dispositions; imports merge them, newer wins", async () => {
  const { host, run, of } = await demoRun("export");
  const [s23, s15, s40] = [of("10.10.1.23"), of("10.10.1.15"), of("10.10.1.40")];
  await host.call("setDisposition", { sessionId: s23, label: "true_positive", note: "EDR: =cmd, \"quoted\"" });
  const csv = (await host.call("exportRun", { format: "csv" })).text;
  const [head, ...lines] = csv.split("\n");
  assert.equal(head, "session_id,entity,start,end,types,nn_score,own_history_score,cluster,level,score,attack_label,patterns,execution,"
    + "execution_reasons,evidence_quality,impact,ai_involvement,disposition,disposition_note,signals,intel,patterns_not_flagged,campaign");
  assert.equal(lines.length, run.sessions);
  const rows = parseCsvRows(csv);
  const row = (sid) => rows.find((r) => r.session_id === sid);
  const a23 = run.anomalies.find((a) => a.session_id === s23).analysis;
  assert.deepEqual(row(s23), {
    session_id: s23, entity: "10.10.1.23", start: String(run.results.find((r) => r.session_id === s23).start),
    end: row(s23).end, types: "OUTLIER", nn_score: row(s23).nn_score, own_history_score: row(s23).own_history_score, cluster: "",
    level: "likely", score: "10", attack_label: a23.attack_assessment.label, patterns: a23.attack_assessment.patterns.map((p) => p.name).join("|"),
    execution: "Likely scripted automation", execution_reasons: a23.execution.reasons.join(" | "), evidence_quality: a23.evidence_quality.rating,
    impact: "Not established by firewall logs.", ai_involvement: "Unknown; no corroborating evidence.",
    disposition: "true_positive", disposition_note: "EDR: =cmd, \"quoted\"", signals: row(s23).signals, intel: "", patterns_not_flagged: "",
    campaign: "",
  });
  assert.ok(row(s23).patterns.startsWith("suspected horizontal scanning|"));
  assert.equal(row(s40).cluster, "C1");
  assert.equal(row(s15).disposition, "");
  const normal = run.results.find((r) => !r.types.length);
  assert.deepEqual(["level", "score", "attack_label", "patterns", "execution", "execution_reasons", "evidence_quality", "impact", "ai_involvement", "disposition"]
    .map((k) => row(normal.session_id)[k]), ["", "", "", "", "", "", "", "", "", ""], "normal sessions have no triage");

  // JSON: the format and this run's dispositions
  const json = JSON.parse((await host.call("exportRun", { format: "json" })).text);
  assert.equal(json.format_version, 2);
  assert.deepEqual(Object.keys(json.dispositions), [s23]);
  assert.equal(json.results, undefined);
  // (the stored map: exports read it, labels saved in another tab included)
  await host.db.setValue("dispositions", { ...(await host.db.getValue("dispositions")),
    "10.9.9.9@20261201T000000Z": { label: "unknown", note: "", at: 1, entity: "10.9.9.9", start: 0, level: null, exec_class: null, patterns: [], types: [] } });
  assert.deepEqual(Object.keys(JSON.parse((await host.call("exportRun", { format: "json" })).text).dispositions), [s23], "other runs' sessions are left out");

  // bundles carry every disposition; an import merges them, the newer entry winning for a session in both
  const { data } = await host.call("exportBundle", {});
  const meta = decodeBundle(data).meta;
  assert.deepEqual(Object.keys(meta.dispositions).sort(), ["10.9.9.9@20261201T000000Z", s23].sort());
  const logs = [];
  const other = new EngineHost((e) => e.type === "log" && logs.push(e));
  await other.call("init", { dbName: "export-other" });
  await other.db.setValue("dispositions", {
    [s23]: { ...meta.dispositions[s23], label: "false_positive", at: meta.dispositions[s23].at + 1000 }, // newer here: kept
    "10.9.9.9@20261201T000000Z": { ...meta.dispositions["10.9.9.9@20261201T000000Z"], label: "expected", at: 0 }, // older here: replaced
  });
  const tampered = encodeBundle({
    meta: { ...meta, dispositions: { ...meta.dispositions, bad: { label: "malicious", at: 5 }, [s40]: { label: "expected", at: 7, note: "z".repeat(501) } } },
    collections: { baseline: host.baseline }, docs: { baseline: await host.db.allDocs("baseline") },
  });
  await other.call("importBundle", { data: tampered });
  const got = (await other.call("dispositions")).entries;
  assert.deepEqual(Object.keys(got).sort(), ["10.9.9.9@20261201T000000Z", s23].sort(), "invalid entries are dropped");
  assert.equal(got[s23].label, "false_positive");
  assert.equal(got["10.9.9.9@20261201T000000Z"].label, "unknown");
  assert.ok(logs.some((l) => l.message === "Merged 1 disposition from the bundle (for a session with two, the newer one is kept)."));
  const reopened = new EngineHost(() => {}, { openDb: async () => other.db });
  await reopened.call("init", { dbName: "export-other" });
  assert.equal((await reopened.call("dispositions")).entries["10.9.9.9@20261201T000000Z"].label, "unknown", "stored");
});

test("destinations (§6.5): per destination, per service and per pair; flagged sources; scope; filter; the sorted rows are cached per run (F17)", async () => {
  const { host, run, of } = await demoRun("dest");
  const BOTS = ["10.10.1.40", "10.10.1.41", "10.10.1.42", "10.10.1.43"];
  const svc = await host.call("destinations", { kind: "dst_service", limit: 1000 });
  assert.deepEqual([svc.kind, svc.scope, svc.total], ["dst_service", "all", svc.rows.length]);
  const winrm = svc.rows.find((r) => r.dst === "10.10.0.30" && r.service === "5985/tcp");
  assert.deepEqual(winrm, { dst: "10.10.0.30", service: "5985/tcp", internal: true, sources: 4, flagged_sources: 4, sessions: 4, flows: 4,
                            blocked: 0, blocked_share: 0 });
  // its sources are the four bots
  const pairs = await host.call("destinations", { kind: "pair", q: "10.10.0.30", limit: 1000 });
  const winrmSources = pairs.rows.filter((r) => r.service_list.includes("5985/tcp")).map((r) => r.src).sort();
  assert.deepEqual(winrmSources, BOTS);
  assert.ok(pairs.rows.every((r) => r.dst === "10.10.0.30"), "a whole address matches exactly");
  assert.deepEqual((await host.call("destinations", { kind: "pair", q: "dst:10.10.0.30", limit: 1000 })).rows, pairs.rows,
    "10.10.0.30 is no source IP here, so its pairs are those TO it (a destination row's click)");
  assert.equal(pairs.total, pairs.rows.length);
  const bot = pairs.rows.find((r) => r.src === "10.10.1.41");
  assert.deepEqual([bot.flagged, bot.first_session, bot.internal], [true, of("10.10.1.41"), true]);
  assert.ok((await host.call("destinations", { kind: "pair", q: "10.10.0.", limit: 1000 })).total > pairs.total, "part of an address matches by substring");
  assert.ok((await host.call("destinations", { kind: "pair", q: "5985/TCP" })).rows.every((r) => r.service_list.includes("5985/tcp")));

  // per destination: sorted by sources, then flows; top services by flows; the limit
  const dst = await host.call("destinations", { kind: "dst", limit: 3 });
  assert.equal(dst.rows.length, 3);
  assert.ok(dst.total > 3);
  const d30 = dst.rows.find((r) => r.dst === "10.10.0.30");
  assert.deepEqual(d30.top_services, ["443/tcp x451", "5985/tcp x4", "445/tcp x2"]);
  assert.equal(d30.flagged_sources, 6, "every anomalous source IP reached it");
  const all = (await host.call("destinations", { kind: "dst", limit: 100000 })).rows;
  for (let i = 1; i < all.length; i++) {
    const [p, c] = [all[i - 1], all[i]];
    assert.ok(p.sources > c.sources || (p.sources === c.sources && (p.flows > c.flows || (p.flows === c.flows && p.dst < c.dst))), `${p.dst} before ${c.dst}`);
  }
  const allFlows = run.results.reduce((s, r) => s + r.flows, 0);
  assert.equal(all.reduce((s, r) => s + r.flows, 0), allFlows, "every flow of the run's windows, once");
  const pairRows = (await host.call("destinations", { kind: "pair", limit: 100000 })).rows;
  assert.equal(pairRows.reduce((s, r) => s + r.flows, 0), allFlows);
  for (let i = 1; i < pairRows.length; i++) assert.ok(pairRows[i - 1].flows >= pairRows[i].flows);

  // scope: anomalies only
  const anom = await host.call("destinations", { kind: "dst", scope: "anomalies", limit: 100000 });
  const anomFlows = run.anomalies.reduce((s, a) => s + run.results.find((r) => r.session_id === a.session_id).flows, 0);
  assert.equal(anom.rows.reduce((s, r) => s + r.flows, 0), anomFlows);
  assert.ok(anom.rows.every((r) => r.flagged_sources === r.sources));

  // cached: the same run, kind and scope give the same row objects; a new detection run builds them again
  const a1 = await host.call("destinations", { kind: "dst_service", limit: 10 });
  const a2 = await host.call("destinations", { kind: "dst_service", limit: 10 });
  assert.ok(a1.rows.length === 10 && a1.rows.every((r, i) => r === a2.rows[i]));
  assert.equal(host.destCache.get(`${run.at}|dst_service|all`)[0], a1.rows[0]);
  assert.ok(host.destCache.size <= 2, "only the two lists used last are kept");
  await new Promise((r) => setTimeout(r, 2)); // a new run time
  const { run: re } = await host.call("detect", { rescore: true });
  assert.equal(host.destCache.size, 0, "a new run clears the cache");
  const a3 = await host.call("destinations", { kind: "dst_service", limit: 10 });
  assert.ok(a3.rows[0] !== a1.rows[0]);
  assert.deepEqual(a3.rows, a1.rows);
  assert.ok(host.destCache.has(`${re.at}|dst_service|all`));
  await host.call("clear", { what: "run" });
  assert.equal(host.destCache.size, 0);
  await assert.rejects(host.call("destinations", {}), { message: "run a detection first" });
});

test("destinationRows: blocked share, first and last times, sessions counted once, ties broken by name", () => {
  const e = (dst, service, flows, blocked, first, last, extra = {}) => ({ dst, service, internal: dst.startsWith("10."), flows, blocked, sent: 10 * flows, rcvd: flows, first, last, ...extra });
  const aggs = [
    { session_id: "a@1", entity: "10.0.0.1", start: 100, edges: [e("10.0.0.9", "445/tcp", 3, 1, 100, 160), e("10.0.0.9", "139/tcp", 3, 0, 101, 102), e("8.8.8.8", "53/udp", 2, 0, 103, 104)] },
    { session_id: "a@2", entity: "10.0.0.1", start: 50, edges: [e("10.0.0.9", "445/tcp", 1, 1, 50, 50)] },
    { session_id: "b@1", entity: "10.0.0.2", start: 70, edges: [e("10.0.0.9", "3389/tcp", 6, 6, 70, 99), e("8.8.8.8", "53/udp", 6, 0, 71, 72)] },
  ];
  const flagged = new Set(["b@1"]);
  assert.deepEqual(destinationRows(aggs, flagged, { kind: "dst" }), [
    { dst: "10.0.0.9", internal: true, sources: 2, flagged_sources: 1, sessions: 3, flows: 13, blocked: 8, blocked_share: 0.615, services: 3,
      top_services: ["3389/tcp x6", "445/tcp x4", "139/tcp x3"], sent: 130, rcvd: 13 },
    { dst: "8.8.8.8", internal: false, sources: 2, flagged_sources: 1, sessions: 2, flows: 8, blocked: 0, blocked_share: 0, services: 1,
      top_services: ["53/udp x8"], sent: 80, rcvd: 8 },
  ]);
  assert.deepEqual(destinationRows(aggs, flagged, { kind: "dst_service" }).map((r) => [r.dst, r.service, r.sources, r.sessions, r.flows, r.blocked_share]), [
    ["8.8.8.8", "53/udp", 2, 2, 8, 0], ["10.0.0.9", "3389/tcp", 1, 1, 6, 1], ["10.0.0.9", "445/tcp", 1, 2, 4, 0.5], ["10.0.0.9", "139/tcp", 1, 1, 3, 0],
  ]);
  assert.deepEqual(destinationRows(aggs, flagged, { kind: "pair" }), [
    { src: "10.0.0.1", dst: "10.0.0.9", internal: true, sessions: 2, flows: 7, blocked: 2, services: 2, service_list: ["139/tcp", "445/tcp"],
      sent: 70, rcvd: 7, first: 50, last: 160, flagged: false, first_session: "a@2" },
    { src: "10.0.0.2", dst: "10.0.0.9", internal: true, sessions: 1, flows: 6, blocked: 6, services: 1, service_list: ["3389/tcp"],
      sent: 60, rcvd: 6, first: 70, last: 99, flagged: true, first_session: "b@1" },
    { src: "10.0.0.2", dst: "8.8.8.8", internal: false, sessions: 1, flows: 6, blocked: 0, services: 1, service_list: ["53/udp"],
      sent: 60, rcvd: 6, first: 71, last: 72, flagged: true, first_session: "b@1" },
    { src: "10.0.0.1", dst: "8.8.8.8", internal: false, sessions: 1, flows: 2, blocked: 0, services: 1, service_list: ["53/udp"],
      sent: 20, rcvd: 2, first: 103, last: 104, flagged: false, first_session: "a@1" },
  ]);
  assert.deepEqual(destinationRows(aggs, flagged, { kind: "dst", scope: "anomalies" }).map((r) => [r.dst, r.sources, r.flows]), [["10.0.0.9", 1, 6], ["8.8.8.8", 1, 6]]);
  // the filter: a whole address matches exactly, anything else by part
  const rows = destinationRows(aggs, flagged, { kind: "pair" });
  assert.equal(rows.filter(destinationFilter("10.0.0.9")).length, 2);
  assert.equal(rows.filter(destinationFilter("10.0.0.")).length, 4);
  assert.equal(rows.filter(destinationFilter(" 139/TCP ")).length, 1);
  assert.equal(destinationFilter("  "), null);
  assert.equal(destinationFilter(" dst: "), null);
  assert.deepEqual(rows.filter(destinationFilter("DST:8.8.")).map((r) => r.src), ["10.0.0.2", "10.0.0.1"], "dst: and part of an address");
});

test("destinations (§6.5): a destination row's click shows the pairs TO it, also when the destination is a source IP itself", () => {
  const e = (dst, service, flows) => ({ dst, service, internal: dst.startsWith("10."), flows, blocked: 0, sent: 1, rcvd: 1, first: 1, last: 2 });
  const aggs = [
    { session_id: "10.0.0.1@1", entity: "10.0.0.1", start: 1, edges: [e("10.0.0.9", "445/tcp", 3)] },
    // the file server is sessionised too (sources "internal") and its own traffic has more flows
    { session_id: "10.0.0.9@1", entity: "10.0.0.9", start: 1, edges: [e("10.0.0.50", "22/tcp", 40), e("8.8.8.8", "53/udp", 5)] },
    { session_id: "10.0.0.2@1", entity: "10.0.0.2", start: 1, edges: [e("10.0.0.9", "139/tcp", 2), e("10.0.0.50", "22/tcp", 1)] },
  ];
  const row = destinationRows(aggs, new Set(), { kind: "dst" }).find((r) => r.dst === "10.0.0.9");
  assert.equal(row.sources, 2);
  const pairs = destinationRows(aggs, new Set(), { kind: "pair" });
  // what destinations.jsx sets on the click
  const shown = pairs.filter(destinationFilter(`dst:${row.dst}`));
  assert.deepEqual(shown.map((r) => `${r.src} -> ${r.dst}`), ["10.0.0.1 -> 10.0.0.9", "10.0.0.2 -> 10.0.0.9"]);
  assert.ok(shown.every((r) => r.dst === row.dst));
  assert.equal(shown.length, row.sources, "one pair per source of the destination");
  // the address alone (typed in the box) still finds both directions
  assert.equal(pairs.filter(destinationFilter(row.dst)).length, 4);
  // and the view's click really sets that filter
  const view = readFileSync(new URL("../src/ui/views/destinations.jsx", import.meta.url), "utf8");
  assert.ok(view.includes('setQ(`dst:${r.dst}`)'));
});

test("baseline percentiles (§6.8): nearest rank, at least 20 values, the blocked share from 10 flows; Python baselines have none; large baselines are sampled", async (ctx) => {
  const range = Array.from({ length: 100 }, (_, i) => i + 1);
  assert.deepEqual(percentileStats(range), { p50: 50, p90: 90, p99: 99, max: 100, n: 100 });
  assert.deepEqual(percentileStats([...range].reverse()), { p50: 50, p90: 90, p99: 99, max: 100, n: 100 });
  assert.deepEqual(percentileStats(range.slice(0, 19)), { p50: null, p90: null, p99: null, max: null, n: 19 });
  assert.deepEqual(percentileStats([...range.slice(0, 20), null, undefined, NaN]), { p50: 10, p90: 18, p99: 20, max: 20, n: 20 });
  // deny_ratio counts only sessions of 10 or more flows; documents without measures are skipped
  const docs = range.map((i) => ({ features: { flows: i, deny_ratio: i / 100, bytes_sent: i * 1000 } }));
  const fp = featurePercentiles([...docs, { text: "python" }, null]);
  assert.deepEqual(Object.keys(fp), [...PERCENTILE_FEATURES]);
  assert.deepEqual(fp.flows, { p50: 50, p90: 90, p99: 99, max: 100, n: 100 });
  assert.deepEqual(fp.deny_ratio, { p50: 0.55, p90: 0.91, p99: 1, max: 1, n: 91 });
  assert.deepEqual(fp.distinct_pairs, { p50: null, p90: null, p99: null, max: null, n: 0 });
  assert.equal(featurePercentiles([{ text: "a" }, { features: null }]), null);

  // auto-tune on the demo baseline: every measure, from every document
  const D = demoDir();
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "pct" });
  await host.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  await host.call("buildBaseline", { mode: "replace" });
  const t = await host.call("tune", {});
  assert.deepEqual([t.percentiles_sampled, t.percentiles_docs, t.percentiles_note], [false, host.baseline.size, undefined]);
  assert.deepEqual(Object.keys(t.feature_percentiles), [...PERCENTILE_FEATURES]);
  assert.ok(Object.values(t.feature_percentiles).every((v) => v.n >= 20 && v.p50 <= v.p90 && v.p90 <= v.p99 && v.p99 <= v.max));
  assert.equal(t.feature_percentiles.flows.n, host.baseline.size);
  assert.equal(t.sampled, t.loo_hist.counts.reduce((a, x) => a + x, 0), "the leave-one-out sample count is unchanged");
  assert.deepEqual((await host.call("status")).tune.feature_percentiles, t.feature_percentiles);
  // kept through a bundle (cleanTune)
  const other = new EngineHost(() => {});
  await other.call("init", { dbName: "pct-other" });
  await other.call("importBundle", { data: (await host.call("exportBundle", {})).data });
  assert.deepEqual(other.tuneResult.feature_percentiles, t.feature_percentiles);
  assert.deepEqual([other.tuneResult.percentiles_sampled, other.tuneResult.percentiles_docs], [false, host.baseline.size]);
  const clean = cleanTune({ ...t, feature_percentiles: { flows: { p50: "1", p90: 2, p99: 3, max: 4, n: 5, extra: 1 }, __proto__: {}, bogus: { p50: 1 } } });
  assert.deepEqual(clean.feature_percentiles, { flows: { p50: null, p90: 2, p99: 3, max: 4, n: 5 } });

  // a Python state's documents hold only the text
  const state = mkdtempSync(join(tmpdir(), "fp-state-"));
  ctx.after(() => rmSync(state, { recursive: true, force: true }));
  execFileSync("python3", ["-m", "fortiprint", "baseline", `${D}/baseline.log`, "--state", state], { cwd: resolve(import.meta.dirname, "../.."), stdio: "ignore" });
  const py = new EngineHost(() => {});
  await py.call("init", { dbName: "pct-py" });
  await py.call("loadFiles", { purpose: "baseline", files: readdirSync(state).map((f) => file(join(state, f))) });
  const tp = await py.call("tune", {});
  assert.equal(tp.feature_percentiles, null);
  assert.equal(tp.percentiles_note, "Not available for imported Python baselines: their documents hold no measures. Build the baseline here to see them.");

  // 25,000 baseline sessions: an even sample of 20,000 documents (F13)
  const big = new EngineHost(() => {});
  await big.call("init", { dbName: "pct-big" });
  const store = new SparseVectorStore({ name: "baseline" });
  const N = 25000, ids = Array.from({ length: N }, (_, i) => `10.2.${i >> 8}.${i & 255}@20261201T000000Z`);
  store.add(ids.map((_, i) => ({ idx: Uint16Array.of(i % 2048), val: Float32Array.of(1) })), ids.map((id, i) => ({ session_id: id, entity: id.split("@")[0], start: i })));
  await big.commitBaseline(store, { replace: true, docs: ids.map((id, i) => ({ session_id: id, text: "", features: { flows: i } })), profiles: new ProfileStore(), info: { format_version: 2 } });
  const bp = await big.baselinePercentiles();
  assert.deepEqual([bp.percentiles_sampled, bp.percentiles_docs, bp.feature_percentiles.flows.n], [true, 20000, 20000]);
  // documents i·25000/20000: rank 10,000 of the sample is document 12,498
  assert.deepEqual(bp.feature_percentiles.flows, { p50: 12498, p90: 22498, p99: 24748, max: 24998, n: 20000 });
});

// ---- storage and worker fixes (0.4.0 review) ----

// a Python state directory (vectors.npy, vectors_meta.json, config.json) of `rows` one-hot vectors
const pythonState = (dim, rows = 3) => {
  let header = `{'descr': '<f4', 'fortran_order': False, 'shape': (${rows}, ${dim}), }`;
  header += " ".repeat(63 - ((10 + header.length) % 64)) + "\n";
  const data = new Float32Array(rows * dim);
  for (let i = 0; i < rows; i++) data[i * dim + i] = 1;
  const npy = Buffer.concat([Buffer.from([0x93]), Buffer.from("NUMPY"), Buffer.from([1, 0]), Buffer.from(new Uint16Array([header.length]).buffer),
                             Buffer.from(header, "latin1"), Buffer.from(data.buffer)]);
  const meta = Array.from({ length: rows }, (_, i) => ({ session_id: `10.20.0.${i + 1}@20261201T000000Z`, entity: `10.20.0.${i + 1}`,
                                                          start: 1796083200 + i, text: "Key Signals:\n- none", signals: [] }));
  return [{ name: "vectors.npy", data: npy.buffer.slice(npy.byteOffset, npy.byteOffset + npy.byteLength) },
          textFile("vectors_meta.json", JSON.stringify(meta)), textFile("config.json", JSON.stringify({ format_version: 2, embedder: "hashing" }))];
};

test("auto-tune (§6.8): a Replace build and a Python-state import drop the stored result, in storage too; an append keeps it", async () => {
  const D = demoDir();
  const backend = new MemoryBackend();
  const openDb = async () => new VectorDB(backend);
  const host = new EngineHost(() => {}, { openDb });
  await host.call("init", { dbName: "tune-drop" });
  const reopen = async () => new EngineHost(() => {}, { openDb }).call("init", { dbName: "tune-drop" });
  await host.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  await host.call("buildBaseline", { mode: "replace" });
  const t = await host.call("tune", {});
  assert.deepEqual((await host.call("status")).tune, t);
  assert.deepEqual((await reopen()).tune, t);
  // an append adds to the same baseline: the result stays
  await host.call("loadFiles", { purpose: "baseline", files: [file(`${D}/live.log`)] });
  await host.call("buildBaseline", { mode: "append" });
  assert.deepEqual((await host.call("status")).tune, t);
  // a Replace build: the percentiles described the old baseline
  await host.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  await host.call("buildBaseline", { mode: "replace" });
  assert.equal((await host.call("status")).tune, null);
  assert.equal((await reopen()).tune, null);
  // a Python state replaces the baseline too
  await host.call("tune", {});
  assert.notEqual((await reopen()).tune, null);
  await host.call("loadFiles", { purpose: "baseline", files: pythonState(host.embedder.dim) });
  assert.equal(host.baseline.size, 3);
  assert.equal((await host.call("status")).tune, null);
  assert.equal((await reopen()).tune, null);
});

test("accept as normal, undone (§6.7): its document goes too; a bundle carries only the live rows and their documents", async () => {
  const backend = new MemoryBackend();
  const openDb = async () => new VectorDB(backend);
  const { host, of } = await demoRun("undo-docs", openDb);
  const size = host.baseline.size;
  const [a, b, c] = ["10.10.1.15", "10.10.1.23", "10.10.1.40"].map(of);
  for (const id of [a, b, c]) await host.call("acceptAsNormal", { sessionId: id });
  await host.call("undoAccept", { sessionId: a });
  await host.call("undoAccept", { sessionId: b });
  assert.equal(await host.db.getDoc("baseline", a), null);
  assert.equal(await host.db.getDoc("baseline", b), null);
  assert.ok((await host.db.getDoc("baseline", c)).accepted_at > 0);
  assert.equal((await host.db.allDocs("baseline")).length, size + 1, "one document per live row");
  assert.equal(host.baseline.n, size + 3, "the stored collection keeps its removed rows (soft-deleted)");
  // a document an undo of an earlier version left behind stays out of bundles too
  await host.db.commit("baseline", host.baseline, { docs: [{ session_id: "10.9.9.9@20261201T000000Z", entity: "10.9.9.9", start: 0, text: "left behind" }] });
  assert.equal((await host.db.allDocs("baseline")).length, size + 2);

  const { data, sessions } = await host.call("exportBundle", {});
  assert.equal(sessions, size + 1);
  const bundle = decodeBundle(data);
  const store = bundle.collections.baseline;
  assert.deepEqual([store.n, store.alive, store.fingerprintFormat], [size + 1, size + 1, 2]);
  const { header } = store.toParts();
  assert.ok(!header.session_ids.includes(a) && !header.session_ids.includes(b) && header.session_ids.includes(c));
  assert.equal(bundle.docs.baseline.length, size + 1);
  assert.ok(bundle.docs.baseline.every((d) => store.rowOf(d.session_id) !== undefined));
  assert.equal(host.baseline.n, size + 3, "exporting does not change the stored collection");
  // the compacted copy holds the same vectors
  const q = host.baseline.vector(host.baseline.rowOf(c));
  assert.deepEqual(store.search(q, 3).map((h) => h.meta.session_id), host.baseline.search(q, 3).map((h) => h.meta.session_id));

  const other = new EngineHost(() => {});
  await other.call("init", { dbName: "undo-docs-other" });
  await other.call("importBundle", { data });
  assert.equal(other.baseline.size, size + 1);
  assert.equal((await other.db.allDocs("baseline")).length, size + 1);
  assert.deepEqual((await other.call("dispositions")).accepted, [c]);
  // a compacted copy keeps its fingerprint format (a baseline of an older version exports as one)
  const old = host.baseline.clone();
  old.fingerprintFormat = 1;
  assert.equal(old.compact().fingerprintFormat, 1);
  assert.equal(old.alive, old.n);
});

test("bundle import (§6.7): documents of the wrong shape and documents without a row are not imported; their rows still open", async () => {
  const { host } = await demoRun("import-shape");
  const { data } = await host.call("exportBundle", {});
  const { meta, collections, docs } = decodeBundle(data);
  const list = docs.baseline;
  const ids = list.slice(0, 4).map((d) => d.session_id);
  const bad = [{ edges: "x" }, { signals: {} }, { features: [] }, { features: "s", signals: null }];
  const crafted = [...list.slice(4), ...ids.map((id, i) => ({ ...list[i], ...bad[i] })),
                   { session_id: "10.9.9.9@20261201T000000Z", entity: "10.9.9.9", start: 0, text: "no row" }];
  const logs = [];
  const other = new EngineHost((e) => e.type === "log" && logs.push(e));
  await other.call("init", { dbName: "import-shape-other" });
  await other.call("importBundle", { data: encodeBundle({ meta, collections, docs: { baseline: crafted } }) });
  assert.equal(other.baseline.size, host.baseline.size, "every row is imported");
  const got = await other.db.allDocs("baseline");
  assert.equal(got.length, list.length - 4);
  assert.ok(!got.some((d) => ids.includes(d.session_id) || d.session_id.startsWith("10.9.9.9")));
  assert.deepEqual(logs.filter((l) => l.level === "warn").map((l) => l.message),
    ["4 bundle documents had features, edges or signals of the wrong type and were not imported."]);
  // a row without its document opens with what the row knows
  const det = await other.call("sessionDetail", { sessionId: ids[0] });
  const row = other.baseline.meta(other.baseline.rowOf(ids[0]));
  assert.deepEqual([det.collection, det.doc], ["baseline", { session_id: ids[0], entity: row.entity, start: row.start }]);
  assert.ok(det.neighbours.any.length > 0);
  // one document
  logs.length = 0;
  await other.call("importBundle", { data: encodeBundle({ meta, collections, docs: { baseline: [...list.slice(1), { ...list[0], edges: 5 }] } }) });
  assert.deepEqual(logs.filter((l) => l.level === "warn").map((l) => l.message),
    ["1 bundle document had features, edges or signals of the wrong type and was not imported."]);
  assert.equal((await other.db.allDocs("baseline")).length, list.length - 1);
});

test("a stored older-version run next to a new baseline (F10): removed at load; live vectors never compared with baseline rows of another format", async () => {
  const backend = new MemoryBackend();
  const openDb = async () => new VectorDB(backend);
  const { host, of } = await demoRun("mixed", openDb);
  const sid = of("10.10.1.23");
  // what a 0.3.0 tab still open after the upgrade stores: a run and live vectors without a format, next to the new baseline
  const kv = backend.maps.kv, edit = (k, f) => { const v = structuredClone(kv.get(k)); f(v); kv.set(k, v); };
  edit("value:run", (v) => { delete v.format_version; delete v.session_params; });
  edit("collection:live", (v) => { delete v.header.fingerprint_format; });
  const logs = [];
  const h = new EngineHost((e) => e.type === "log" && logs.push(e), { openDb });
  const st = await h.call("init", { dbName: "mixed" });
  assert.equal(st.run, null);
  assert.equal(st.baseline.format, 2);
  assert.equal(h.live.size, 0);
  assert.deepEqual(logs.map((l) => [l.level, l.message]), [["info", "The last detection run was made by an older version and was removed: its "
    + "sessions cannot be compared with the new baseline. Run detection again."]]);
  assert.equal((await new EngineHost(() => {}, { openDb }).call("init", { dbName: "mixed" })).run, null, "removed from storage too");

  // the same state in memory (the removal failed): neighbours, the vector search and the embedding map refuse
  host.run = { ...host.run, format_version: undefined };
  await assert.rejects(host.call("neighbours", { sessionId: sid }), { message: "Neighbour search needs a detection run from this version: run detection again." });
  await assert.rejects(host.call("query", { sessionId: sid, k: 3 }), { message: "The vector search needs a detection run from this version: run detection again." });
  await assert.rejects(host.call("embeddingMap", { method: "pca" }), { message: "The embedding map needs a detection run from this version: run detection again." });
  const det = await host.call("sessionDetail", { sessionId: sid });
  assert.equal(det.neighbours, null);
  assert.equal(det.doc.session_id, sid);
  // a baseline session's own neighbours are in one format
  const base = host.baseline.meta(0).session_id;
  assert.ok((await host.call("sessionDetail", { sessionId: base })).neighbours.any.length > 0);
  assert.ok((await host.call("query", { sessionId: base, k: 3 })).hits.length > 0);
  await assert.rejects(host.call("query", { sessionId: base, k: 3, collection: "live" }), { message: "The vector search needs a detection run from this version: run detection again." });
  // the live header alone says so too
  host.run = { ...host.run, format_version: 2 };
  host.live.fingerprintFormat = 1;
  await assert.rejects(host.call("neighbours", { sessionId: sid }), { message: "Neighbour search needs a detection run from this version: run detection again." });
  host.live.fingerprintFormat = 2;
  assert.equal((await host.call("neighbours", { sessionId: sid })).any.length, 5);
});

test("a store written by a newer version (downgrade): reported, every write but a Replace build or an import refused", async () => {
  const D = demoDir();
  const FUTURE = "This browser's data was written by a newer FortiPrint (format 3). Update the app, or replace it with a new baseline.";
  const futureStore = async (dbName, what = ["info", "baseline", "live", "run"]) => {
    const backend = new MemoryBackend();
    const openDb = async () => new VectorDB(backend);
    const { host, of } = await demoRun(dbName, openDb);
    const sid = of("10.10.1.23");
    await host.call("setDisposition", { sessionId: of("10.10.1.40"), label: "expected" });
    await host.call("acceptAsNormal", { sessionId: of("10.10.1.41") });
    const kv = backend.maps.kv, edit = (k, f) => { const v = structuredClone(kv.get(k)); f(v); kv.set(k, v); };
    if (what.includes("info")) edit("value:baseline_info", (v) => { v.format_version = 3; });
    if (what.includes("baseline")) edit("collection:baseline", (v) => { v.header.fingerprint_format = 3; });
    if (what.includes("live")) edit("collection:live", (v) => { v.header.fingerprint_format = 3; });
    if (what.includes("run")) edit("value:run", (v) => { v.format_version = 3; });
    const logs = [];
    const h = new EngineHost((e) => e.type === "log" && logs.push(e), { openDb });
    const st = await h.call("init", { dbName });
    return { h, st, logs, sid, of, openDb, accepted: of("10.10.1.41") };
  };

  const { h, st, logs, sid, openDb, accepted } = await futureStore("future");
  assert.deepEqual(st.future, { format: 3, text: FUTURE });
  assert.equal(st.baseline.format, "future");
  assert.deepEqual(logs.map((l) => [l.level, l.message]), [["warn", FUTURE]]);
  await assert.rejects(h.call("detect", { rescore: true }), { message: FUTURE });
  await assert.rejects(h.call("tune", {}), { message: FUTURE });
  await assert.rejects(h.call("setDisposition", { sessionId: sid, label: "true_positive" }), { message: FUTURE });
  await assert.rejects(h.call("undoAccept", { sessionId: accepted }), { message: FUTURE });
  await assert.rejects(h.call("acceptAsNormal", { sessionId: sid }), { message: FUTURE });
  await h.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`)] });
  await assert.rejects(h.call("detect", {}), { message: FUTURE });
  await h.call("loadFiles", { purpose: "baseline", files: [file(`${D}/live.log`)] });
  await assert.rejects(h.call("buildBaseline", { mode: "append" }), { message: FUTURE });
  // nothing was written
  assert.equal((await new EngineHost(() => {}, { openDb }).call("init", { dbName: "future" })).future.format, 3);
  // reading still works
  assert.equal((await h.call("sessionDetail", { sessionId: sid })).doc.session_id, sid);
  // a Replace build replaces it, and the newer run goes with the old baseline
  logs.length = 0;
  await h.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  await h.call("buildBaseline", { mode: "replace" });
  const after = await h.call("status");
  assert.deepEqual([after.future, after.baseline.format, after.run], [null, 2, null]);
  assert.ok(logs.some((l) => l.level === "info" && l.message === "The last detection run was made by a newer version and was removed: its "
    + "sessions cannot be compared with the new baseline. Run detection again."));
  const again = await new EngineHost(() => {}, { openDb }).call("init", { dbName: "future" });
  assert.deepEqual([again.future, again.baseline.format, again.run], [null, 2, null]);
  await h.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`)] });
  assert.equal((await h.call("detect", {})).run.format_version, 2);

  // any one of the four says so
  for (const what of [["info"], ["baseline"], ["live"], ["run"]]) {
    const { st: s } = await futureStore(`future-${what[0]}`, what);
    assert.deepEqual(s.future, { format: 3, text: FUTURE }, what[0]);
    assert.equal(s.baseline.format, what[0] === "info" || what[0] === "baseline" ? "future" : 2, what[0]);
  }
  // an import replaces it too
  const { h: h2 } = await futureStore("future-import", ["run", "live"]);
  const { data } = await (await demoRun("future-source")).host.call("exportBundle", {});
  await h2.call("importBundle", { data });
  const imp = await h2.call("status");
  assert.deepEqual([imp.future, imp.run], [null, null]);
});

test("dispositions (§6.7): the accepted ids are read through a set, not searched once per id", async () => {
  const { host, of } = await demoRun("accepted-set");
  const s15 = of("10.10.1.15");
  await host.call("acceptAsNormal", { sessionId: s15 });
  // 20,000 ids (an imported bundle's), most of them not in this baseline; no linear search of the list per id
  class NoScan extends Array { includes() { throw new Error("searched the list once per id"); } indexOf() { throw new Error("searched the list once per id"); } }
  const ids = NoScan.from([...Array.from({ length: 19998 }, (_, i) => `10.99.${i >> 8}.${i & 255}@20261201T000000Z`), s15, s15]);
  host.baselineInfo = { ...host.baselineInfo, accepted_ids: ids };
  assert.deepEqual((await host.call("dispositions")).accepted, [s15]);
});

test("dispositions (§6.7): a time more than a day ahead becomes now, so a bundle's entry cannot win every later merge", () => {
  const now = Date.UTC(2026, 11, 20);
  const e = (at, label = "expected") => ({ label, note: "", at, entity: "10.1.1.1", start: 0 });
  const c = cleanDispositions({ a: e(now + 86400000), b: e(now + 86400001), c: e(8.64e15), d: e(now - 5) }, now);
  assert.deepEqual([c.a.at, c.b.at, c.c.at, c.d.at], [now + 86400000, now, now, now - 5]);
  // a later change here wins over the clamped entry
  const mine = { c: e(now + 5, "false_positive") };
  assert.equal(mergeDispositions(mine, cleanDispositions({ c: e(8.64e15) }, now)), 0);
  assert.equal(mine.c.label, "false_positive");
  assert.ok(cleanDispositions({ x: e(8.64e15) }).x.at <= Date.now(), "now by default");
});

// ---- cap-boundary sessions: their own OUTLIER threshold (DESIGN.md, section 4 "Detection", "Cap-boundary sessions") ----

test("cap-boundary threshold: auto-tune by the baseline's own cut, Apply sets both, detect and re-score by the sessions' cut", async () => {
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "cap-thr" });
  assert.equal((await host.call("status")).cfg.cap_outlier_threshold, null);
  const all = capAggs({ days: 4 }), split = Date.UTC(2026, 11, 4) / 1000, params = paramsOf(makeConfig());
  const json = (aggs) => textFile("sessions.json", JSON.stringify({ format_version: 2, session_params: params, sessions: aggs }));
  await host.call("loadFiles", { purpose: "baseline", files: [json(all.filter((a) => a.start < split))] });
  await host.call("buildBaseline", { mode: "replace" });
  await host.call("loadFiles", { purpose: "live", files: [json(all.filter((a) => a.start >= split))] });
  // the current settings turn the cap off: the baseline's and the loaded sessions' own cut still decide
  await host.call("setConfig", { cfg: { session_cap: 0, cap_outlier_threshold: 0.5 } });
  const t = await host.call("tune", { apply: true });
  assert.deepEqual([t.groups.other.sessions, t.groups.cap_boundary.sessions, t.groups.cap_boundary.sampled], [180, 180, 180]);
  assert.ok(t.suggested_cap_outlier_threshold < t.suggested_outlier_threshold);
  assert.equal(t.cap_outlier_note, undefined);
  let st = await host.call("status");
  assert.deepEqual([st.cfg.outlier_threshold, st.cfg.cap_outlier_threshold], [t.suggested_outlier_threshold, t.suggested_cap_outlier_threshold]);
  assert.deepEqual(st.tune.groups, t.groups);

  const { run } = await host.call("detect", { learn: false });
  assert.deepEqual(run.thresholds, { outlier: t.suggested_outlier_threshold, cluster: 0.97, cap_outlier: t.suggested_cap_outlier_threshold });
  const edge = run.results.filter((r) => r.cap_boundary);
  assert.equal(edge.length, 60);
  assert.ok(edge.every((r) => r.start % 86400 === 30) && run.results.every((r) => r.cap_boundary || !("cap_boundary" in r)));
  for (const r of run.results) assert.equal(r.types.includes("OUTLIER"), r.nn_score < (r.cap_boundary ? t.suggested_cap_outlier_threshold : t.suggested_outlier_threshold));
  assert.ok(run.anomalies.every((a) => (a.cap_boundary === true) === edge.some((r) => r.session_id === a.session_id)));
  // the session panel's Result line: the run's thresholds and whether the session is a cap-boundary one
  const det = await host.call("sessionDetail", { sessionId: edge[0].session_id });
  assert.deepEqual([det.doc.cap_boundary, det.thresholds], [true, run.thresholds]);
  const plain = await host.call("sessionDetail", { sessionId: run.results.find((r) => !r.cap_boundary).session_id });
  assert.equal(plain.doc.cap_boundary, undefined);
  assert.equal((await host.call("sessionDetail", { sessionId: host.baseline.meta(0).session_id })).thresholds, null, "baseline sessions have none");

  // re-score with the cap-boundary threshold cleared: the run's own cut marks the same sessions, now against outlier_threshold
  await host.call("setConfig", { cfg: { cap_outlier_threshold: null, outlier_threshold: 0.95 } });
  const { run: re } = await host.call("detect", { rescore: true, learn: false });
  assert.deepEqual(re.results.filter((r) => r.cap_boundary).map((r) => r.session_id), edge.map((r) => r.session_id));
  assert.deepEqual(re.thresholds, { outlier: 0.95, cluster: 0.97, cap_outlier: null });
  for (const r of re.results) assert.equal(r.types.includes("OUTLIER"), r.nn_score < 0.95);
  // a stored tune result with both suggestions survives a bundle (cleanTune)
  const other = new EngineHost(() => {});
  await other.call("init", { dbName: "cap-thr-bundle" });
  await other.call("importBundle", { data: (await host.call("exportBundle", {})).data });
  assert.deepEqual([other.tuneResult.suggested_cap_outlier_threshold, other.tuneResult.groups], [t.suggested_cap_outlier_threshold, t.groups]);
});

test("cap-boundary threshold: too few such sessions clear it on Apply; settings and tune results from before it read it as empty", async () => {
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "cap-thr-few" });
  const json = (aggs) => textFile("sessions.json", JSON.stringify({ format_version: 2, session_params: paramsOf(makeConfig()), sessions: aggs }));
  await host.call("loadFiles", { purpose: "baseline", files: [json(capAggs({ servers: 16, days: 3 }))] });
  await host.call("buildBaseline", { mode: "replace" });
  await host.call("setConfig", { cfg: { cap_outlier_threshold: 0.5 } });
  const t = await host.call("tune", { apply: true });
  assert.deepEqual([t.suggested_cap_outlier_threshold, t.groups.cap_boundary.sessions], [null, 48]);
  assert.match(t.cap_outlier_note, /^Not enough cap-boundary sessions in the baseline for a threshold of their own \(48 of the 50 needed\)/);
  assert.equal((await host.call("status")).cfg.cap_outlier_threshold, null);
  // a baseline cut without the cap: one group, as before
  const off = new EngineHost(() => {});
  await off.call("init", { dbName: "cap-thr-off" });
  await off.call("loadFiles", { purpose: "baseline", files: [textFile("s.json", JSON.stringify({ format_version: 2, session_params: { ...paramsOf(makeConfig()), session_cap: 0 }, sessions: capAggs({ days: 3 }) }))] });
  await off.call("buildBaseline", { mode: "replace" });
  const t0 = await off.call("tune", {});
  assert.deepEqual([t0.suggested_cap_outlier_threshold, t0.groups, t0.cap_outlier_note], [null, undefined, undefined]);

  // stored by an older 0.4.0: settings, a tune result and a run without the new keys
  const backend = new MemoryBackend(), openDb = async () => new VectorDB(backend);
  await new VectorDB(backend).setValue("config", { cfg: { outlier_threshold: 0.91 }, settings: {} });
  const old = cleanTune({ ...t, suggested_cap_outlier_threshold: undefined, groups: undefined, cap_outlier_note: undefined });
  assert.deepEqual([old.suggested_cap_outlier_threshold, "groups" in old, "cap_outlier_note" in old], [null, false, false]);
  const st = await new EngineHost(() => {}, { openDb }).call("init", { dbName: "cap-thr-old" });
  assert.deepEqual([st.cfg.outlier_threshold, st.cfg.cap_outlier_threshold], [0.91, null]);
});

test("worker texts the page shows say source IP: bundle errors and the outdated-baseline warning", async () => {
  const src = new EngineHost(() => {});
  await src.call("init", { dbName: "words-src" });
  const json = (aggs) => textFile("sessions.json", JSON.stringify({ format_version: 2, session_params: paramsOf(makeConfig()), sessions: aggs }));
  await src.call("loadFiles", { purpose: "baseline", files: [json(capAggs({ servers: 6, days: 2 }))] });
  await src.call("buildBaseline", { mode: "replace" });
  const { meta, collections, docs } = decodeBundle((await src.call("exportBundle", {})).data);
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "words" });
  await assert.rejects(host.call("importBundle", { data: encodeBundle({ meta: { ...meta, profiles: undefined }, collections, docs }) }),
    { message: "bundle has no source IP profiles" });
  await assert.rejects(host.call("importBundle", { data: encodeBundle({ meta: { ...meta, profiles: { hosts: { "10.0.0.1": { peers: 5 } } } }, collections, docs }) }),
    { message: /^bundle source IP profiles are unreadable: / });
  // a baseline fingerprinted the old way (against each source IP's final history)
  const backend = new MemoryBackend(), openDb = async () => new VectorDB(backend);
  const seed = new EngineHost(() => {}, { openDb });
  await seed.call("init", { dbName: "words-old" });
  await seed.call("importBundle", { data: encodeBundle({ meta, collections, docs }) });
  const kv = backend.maps.kv, info = structuredClone(kv.get("value:baseline_info"));
  delete info.fingerprints;
  kv.set("value:baseline_info", info);
  const logs = [];
  await new EngineHost((e) => e.type === "log" && logs.push(e), { openDb }).call("init", { dbName: "words-old" });
  assert.ok(logs.some((l) => l.level === "warn" && l.message.startsWith("The stored baseline was built by an older version, which fingerprinted "
    + "each session against its source IP's final history.")), JSON.stringify(logs));
});

test("cap-boundary threshold: an imported bundle or Python state from before it clears this browser's, tuned for the replaced baseline", async () => {
  const src = new EngineHost(() => {});
  await src.call("init", { dbName: "cap-imp-src" });
  const json = (aggs) => textFile("sessions.json", JSON.stringify({ format_version: 2, session_params: paramsOf(makeConfig()), sessions: aggs }));
  await src.call("loadFiles", { purpose: "baseline", files: [json(capAggs({ days: 3 }))] });
  await src.call("buildBaseline", { mode: "replace" });
  const { meta, collections, docs } = decodeBundle((await src.call("exportBundle", {})).data);
  delete meta.cfg.cap_outlier_threshold; // as a bundle from before the key
  meta.cfg.outlier_threshold = 0.93;
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "cap-imp" });
  await host.call("setConfig", { cfg: { cap_outlier_threshold: 0.5 } });
  await host.call("importBundle", { data: encodeBundle({ meta, collections, docs }) });
  let st = await host.call("status");
  assert.deepEqual([st.cfg.outlier_threshold, st.cfg.cap_outlier_threshold], [0.93, null]);
  // a bundle that has one brings its own
  await host.call("importBundle", { data: encodeBundle({ meta: { ...meta, cfg: { ...meta.cfg, cap_outlier_threshold: 0.8561 } }, collections, docs }) });
  st = await host.call("status");
  assert.deepEqual([st.cfg.outlier_threshold, st.cfg.cap_outlier_threshold], [0.93, 0.8561]);
  // a Python state from before the key, as Python's Config.from_dict reads it
  await host.call("setConfig", { cfg: { cap_outlier_threshold: 0.5 } });
  const files = pythonState(2048).map((f) => (f.name === "config.json"
    ? textFile("config.json", JSON.stringify({ format_version: 2, embedder: "hashing", config: { outlier_threshold: 0.91 } })) : f));
  await host.call("loadFiles", { purpose: "baseline", files });
  st = await host.call("status");
  assert.deepEqual([st.cfg.outlier_threshold, st.cfg.cap_outlier_threshold], [0.91, null]);
});

test("cap-boundary sessions: with files cut in different ways, each session's own file's cut decides, in detection and re-score", async () => {
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "cap-mixed" });
  const all = capAggs({ days: 4 }), split = Date.UTC(2026, 11, 4) / 1000, params = paramsOf(makeConfig());
  const json = (name, aggs, extra = {}) => textFile(name, JSON.stringify({ format_version: 2, session_params: params, sessions: aggs, ...extra }));
  await host.call("loadFiles", { purpose: "baseline", files: [json("base.json", all.filter((a) => a.start < split))] });
  await host.call("buildBaseline", { mode: "replace" });
  // a 0.3.0 file (no format, no session settings: cut without the cap) with a genuine start at 00:10 UTC, and one cut
  // with the 24-hour cap; whichever is loaded with which, the 0.3.0 session is no cap-boundary session
  const odd = capAggs({ servers: 1, days: 1, at: 600, from: split }).filter((a) => a.start === split + 600)
    .map((a) => ({ ...a, session_id: a.session_id.replace("10.30.0.1", "10.99.0.1"), entity: "10.99.0.1" }));
  assert.equal(odd.length, 1);
  const legacy = textFile("old.json", JSON.stringify({ sessions: odd.map(({ v, ...a }) => a) }));
  const capped = json("new.json", all.filter((a) => a.start >= split));
  await host.call("setConfig", { cfg: { outlier_threshold: 1, cap_outlier_threshold: -1 } });
  const flags = (run) => Object.fromEntries(run.results.map((r) => [r.session_id, [r.cap_boundary === true, r.types.includes("OUTLIER")]]));
  await host.call("loadFiles", { purpose: "live", files: [legacy] });
  const alone = flags((await host.call("detect", { learn: false })).run);
  assert.deepEqual(alone[odd[0].session_id], [false, true]);
  await host.call("loadFiles", { purpose: "live", files: [legacy, capped] });
  const { run } = await host.call("detect", { learn: false });
  assert.equal(run.session_cuts.length, 2);
  const both = flags(run);
  assert.deepEqual(both[odd[0].session_id], [false, true], "judged by its own cut, not the other file's");
  const edgeIds = all.filter((a) => a.start >= split && a.start % 86400 === 30).map((a) => a.session_id);
  assert.equal(edgeIds.length, 60);
  assert.ok(edgeIds.every((id) => both[id][0] && !both[id][1]), "the capped file's cap-boundary sessions against -1");
  assert.ok(run.results.every((r) => run.session_cuts[r.session_cut].session_cap === (r.session_id === odd[0].session_id ? 0 : 86400)));
  // a re-score judges each session by its recorded cut again
  const { run: re } = await host.call("detect", { rescore: true, learn: false });
  assert.deepEqual(flags(re), both);
  assert.deepEqual(re.results.map((r) => r.session_cut), run.results.map((r) => r.session_cut));
  // files that differ in other settings only (here min_flows) keep the cap they share
  await host.call("loadFiles", { purpose: "live", files: [capped, json("other.json", odd, { session_params: { ...params, min_flows: 3 } })] });
  const { run: same } = await host.call("detect", { learn: false });
  assert.equal(same.session_cuts.length, 2);
  assert.deepEqual(flags(same)[odd[0].session_id], [true, false], "10.99.0.1 at 00:10 UTC is a cap-boundary session of a capped file");
});

test("the page's engine client: log events from before the UI listens reach its first listener, in order", async (t) => {
  // main.jsx starts the engine and runs init before it renders the UI, whose listener toasts warnings: start()'s worker
  // fallback and init's warnings on the stored data (here a baseline from 0.3.0) must not be lost
  const dir = mkdtempSync(join(tmpdir(), "fp-client-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const src = (p) => pathToFileURL(resolve(import.meta.dirname, "..", p)).href;
  // the page-thread fallback imports engine.host.mjs from the static folder: here the host over one in-memory store
  writeFileSync(join(dir, "engine.host.mjs"), [
    `import { EngineHost as Host } from ${JSON.stringify(src("src/worker/host.js"))};`,
    `import { VectorDB } from ${JSON.stringify(src("src/vdb/db.js"))};`,
    `import { MemoryBackend } from ${JSON.stringify(src("src/vdb/storage.js"))};`,
    "export const backend = new MemoryBackend();",
    "export class EngineHost extends Host { constructor(emit) { super(emit, { openDb: async () => new VectorDB(backend) }); } }",
  ].join("\n"));
  const base = `${pathToFileURL(dir).href}/`;
  const { backend } = await import(`${base}engine.host.mjs`);
  const seed = new EngineHost(() => {}, { openDb: async () => new VectorDB(backend) });
  await seed.call("init", { dbName: "client" });
  const json = (aggs) => textFile("sessions.json", JSON.stringify({ format_version: 2, session_params: paramsOf(makeConfig()), sessions: aggs }));
  await seed.call("loadFiles", { purpose: "baseline", files: [json(capAggs({ servers: 6, days: 2 }))] });
  await seed.call("buildBaseline", { mode: "replace" });
  const kv = backend.maps.kv, edit = (k, f) => { const v = structuredClone(kv.get(k)); f(v); kv.set(k, v); };
  edit("value:baseline_info", (v) => { delete v.format_version; delete v.session_params; });
  edit("collection:baseline", (v) => { delete v.header.fingerprint_format; });

  const had = Object.hasOwn(globalThis, "Worker"), was = globalThis.Worker;
  globalThis.Worker = class { constructor() { throw new Error("blocked by the page's CSP"); } };
  const client = new EngineClient(base);
  try { await client.start(); } finally { if (had) globalThis.Worker = was; else delete globalThis.Worker; }
  assert.equal(client.mode, "main-thread");
  await client.call("init", { dbName: "client" });
  client.host.progress("buildBaseline", 1, 2); // progress is not kept: nothing runs any more when the UI listens
  const seen = [];
  client.on((e) => seen.push(e));
  assert.deepEqual(seen.map((e) => [e.type, e.level, e.message]), [
    ["log", "warn", "Engine worker unavailable (blocked by the page's CSP); running on the page thread"],
    ["log", "warn", "The stored baseline was built by an older version (fingerprint format 1). This version cuts sessions at the session cap "
      + "and uses new signals, so old and new fingerprints cannot be compared. Rebuild the baseline (Data & baseline → Build baseline) before running detection."],
  ]);
  // only the first listener gets them; later events go to every listener as they happen
  const later = [];
  const off = client.on((e) => later.push(e));
  assert.deepEqual(later, []);
  client.host.log("after", "warn");
  assert.deepEqual([seen.at(-1).message, later.map((e) => e.message)], ["after", ["after"]]);
  off();
  // Auto-tune on such a baseline is refused with this text, which the Data tab's button shows (runOp toasts the error)
  await assert.rejects(client.call("tune", {}), { message: "Auto-tune needs a baseline built by this version: rebuild the baseline first." });
  // a newer version's data: init's warning is kept too
  edit("value:baseline_info", (v) => { v.format_version = 3; });
  const c2 = new EngineClient(base);
  await c2.start();
  await c2.call("init", { dbName: "client" });
  const seen2 = [];
  c2.on((e) => seen2.push(e));
  assert.deepEqual(seen2.map((e) => [e.level, e.message]),
    [["warn", "This browser's data was written by a newer FortiPrint (format 3). Update the app, or replace it with a new baseline."]]);
});

// ---- fix round 040c ----

test("learning: clean sessions folded into the baseline widen the range it covers (Data tab Covers), as an append does", async () => {
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "learn-covers" });
  const all = capAggs({ days: 4 }), params = paramsOf(makeConfig());
  const day = (d) => Date.UTC(2026, 11, 1 + d) / 1000;
  const json = (aggs) => textFile("sessions.json", JSON.stringify({ format_version: 2, session_params: params, sessions: aggs }));
  // the baseline holds days 1 and 2; the run days 0 and 3, so learned sessions lie before and after its range
  const base = all.filter((a) => a.start >= day(1) && a.start < day(3)), live = all.filter((a) => a.start < day(1) || a.start >= day(3));
  await host.call("loadFiles", { purpose: "baseline", files: [json(base)] });
  let st = await host.call("buildBaseline", { mode: "replace" });
  const from = Math.min(...base.map((a) => a.start)), to = Math.max(...base.map((a) => a.end));
  assert.deepEqual([st.baseline.from, st.baseline.to], [from, to]);
  await host.call("loadFiles", { purpose: "live", files: [json(live)] });
  const { run } = await host.call("detect", { learn: true });
  const learned = live.filter((a) => host.baseline.rowOf(a.session_id) !== undefined);
  assert.ok(run.learned > 0 && learned.length === run.learned, `${run.learned} learned`);
  assert.ok(learned.some((a) => a.start < day(1)) && learned.some((a) => a.start >= day(3)), "learned on both sides of the range");
  st = await host.call("status");
  const want = [Math.min(from, ...learned.map((a) => a.start)), Math.max(to, ...learned.map((a) => a.end))];
  assert.deepEqual([st.baseline.from, st.baseline.to], want);
  assert.ok(st.baseline.from < from && st.baseline.to > to);
  assert.ok(st.baseline.learned_at > 0 && st.baseline.sessions === base.length + learned.length);
  // stored with the baseline: a reload reads the same range
  const again = new EngineHost(() => {}, { openDb: async () => host.db });
  const re = await again.call("init", { dbName: "learn-covers" });
  assert.deepEqual([re.baseline.from, re.baseline.to], want);
  // a run whose sessions all lie inside the range leaves it as it is
  const inside = capAggs({ servers: 60, days: 1, at: 30, from: day(2) }).map((a) => ({ ...a, session_id: `${a.session_id}-in` }));
  await host.call("loadFiles", { purpose: "live", files: [json(inside)] });
  const { run: r2 } = await host.call("detect", { learn: true });
  assert.ok(r2.learned > 0);
  st = await host.call("status");
  assert.deepEqual([st.baseline.from, st.baseline.to], want);
});

test("thresholds set for the baseline (settings.thresholdsSet): a Replace build, an import and a reset clear it; Apply or a change by hand sets it", async () => {
  const host = new EngineHost(() => {});
  let st = await host.call("init", { dbName: "thr-set" });
  assert.equal(st.settings.thresholdsSet, false, "a new store");
  const all = capAggs({ servers: 30, days: 3 }), params = paramsOf(makeConfig());
  const json = (aggs) => textFile("sessions.json", JSON.stringify({ format_version: 2, session_params: params, sessions: aggs }));
  const pairOf = (c) => [c.outlier_threshold, c.cap_outlier_threshold];
  const build = async (mode = "replace", aggs = all) => {
    await host.call("loadFiles", { purpose: "baseline", files: [json(aggs)] });
    return host.call("buildBaseline", { mode });
  };
  st = await build();
  assert.equal(st.settings.thresholdsSet, false, "a new baseline: its thresholds are the defaults");
  // a save of other settings (the Settings page sends every field) does not count; nor does Auto-tune without Apply
  st = await host.call("setConfig", { cfg: { ...st.cfg, cluster_min_hosts: 4, cluster_threshold: 0.96 } });
  assert.equal(st.settings.thresholdsSet, false);
  const t = await host.call("tune", {});
  assert.equal((await host.call("status")).settings.thresholdsSet, false);
  // Apply sets it, and it is stored
  st = await host.call("setConfig", { cfg: appliedThresholds(t) });
  assert.equal(st.settings.thresholdsSet, true);
  const reopen = async () => new EngineHost(() => {}, { openDb: async () => host.db }).call("init", { dbName: "thr-set" });
  assert.equal((await reopen()).settings.thresholdsSet, true);
  // an append adds to the same baseline: kept
  st = await build("append", all.map((a) => ({ ...a, session_id: `${a.session_id}-b` })));
  assert.equal(st.settings.thresholdsSet, true);
  // a Replace build clears it in the same save as the new baseline
  st = await build();
  assert.equal(st.settings.thresholdsSet, false);
  assert.equal((await host.db.getValue("config")).settings.thresholdsSet, false);
  assert.equal((await reopen()).settings.thresholdsSet, false);
  // the same data again: the tune result equals the thresholds in use, and Apply (which changes nothing) still sets it
  const t2 = await host.call("tune", {});
  assert.deepEqual(pairOf(appliedThresholds(t2)), pairOf(st.cfg));
  st = await host.call("setConfig", { cfg: appliedThresholds(t2) });
  assert.equal(st.settings.thresholdsSet, true);
  // by hand: a changed OUTLIER or cap-boundary threshold
  st = await build();
  st = await host.call("setConfig", { cfg: { ...st.cfg, cap_outlier_threshold: 0.8 } });
  assert.equal(st.settings.thresholdsSet, true);
  st = await build();
  st = await host.call("setConfig", { cfg: { outlier_threshold: 0.85 } });
  assert.equal(st.settings.thresholdsSet, true);
  // Reset to defaults: the thresholds are the defaults again
  st = await host.call("resetConfig");
  assert.equal(st.settings.thresholdsSet, false);
  // tune({ apply: true }) sets it as Apply does
  await host.call("tune", { apply: true });
  st = await host.call("status");
  assert.equal(st.settings.thresholdsSet, true);

  // a bundle carries it
  const bundle = (await host.call("exportBundle", {})).data;
  assert.equal(decodeBundle(bundle).meta.thresholds_set, true);
  const other = new EngineHost(() => {});
  await other.call("init", { dbName: "thr-set-import" });
  assert.equal((await other.call("importBundle", { data: bundle })).sessions > 0, true);
  assert.equal((await other.call("status")).settings.thresholdsSet, true);
  // a bundle from before the flag: thresholds that are not the defaults were set by someone; the defaults were not
  const old = (cfg) => { const b = decodeBundle(bundle); delete b.meta.thresholds_set; b.meta.cfg = cfg; return encodeBundle(b); };
  await other.call("importBundle", { data: old(st.cfg) });
  assert.equal((await other.call("status")).settings.thresholdsSet, true);
  await other.call("importBundle", { data: old(makeConfig()) });
  assert.equal((await other.call("status")).settings.thresholdsSet, false);
  // a Python state without a config brings no thresholds
  await other.call("setConfig", { cfg: { outlier_threshold: 0.8 } });
  await other.call("loadFiles", { purpose: "baseline", files: pythonState(other.embedder.dim) });
  assert.equal((await other.call("status")).settings.thresholdsSet, false);

  // a store from before the flag: thresholds that are not the defaults count as set
  await host.db.setValue("config", { cfg: st.cfg, settings: { learn: false } });
  assert.equal((await reopen()).settings.thresholdsSet, true);
  await host.db.setValue("config", { cfg: makeConfig(), settings: { learn: false } });
  assert.equal((await reopen()).settings.thresholdsSet, false);
});

// ---- fix round 040c review ----

test("Covers: a baseline that recorded no range (a Python state, a bundle without one) keeps its own sessions' starts when sessions are learned, accepted or appended", async () => {
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "covers-norange" });
  const params = paramsOf(makeConfig());
  const json = (name, aggs) => textFile(name, JSON.stringify({ format_version: 2, session_params: params, sessions: aggs }));
  const endOf = (aggs) => Math.max(...aggs.map((a) => a.end));
  // the state's three sessions start 2026-12-01 00:00:00, :01 and :02 UTC (pythonState); it records no range
  await host.call("loadFiles", { purpose: "baseline", files: pythonState(host.embedder.dim) });
  let st = await host.call("status");
  assert.deepEqual([st.baseline.source.kind, st.baseline.from, st.baseline.to], ["python-state", undefined, undefined]);
  const first = Date.UTC(2026, 11, 1) / 1000;
  // every session of the run is clean (no OUTLIER below -1, no CLUSTER of 1000 source IPs), so all are learned
  await host.call("setConfig", { cfg: { outlier_threshold: -1, cap_outlier_threshold: null, cluster_min_hosts: 1000 } });
  const later = capAggs({ servers: 5, days: 2, from: Date.UTC(2026, 11, 5) / 1000 });
  await host.call("loadFiles", { purpose: "live", files: [json("live.json", later)] });
  const { run } = await host.call("detect", { learn: true });
  assert.equal(run.learned, later.length);
  st = await host.call("status");
  // before: the learned sessions' span alone (2026-12-05 on), as if the baseline held only them
  assert.deepEqual([st.baseline.from, st.baseline.to], [first, endOf(later)], "from the state's first start");
  // accept as normal widens it too, and an undo leaves it (the session's history stays)
  const more = capAggs({ servers: 2, days: 1, from: Date.UTC(2026, 11, 9) / 1000 });
  await host.call("loadFiles", { purpose: "live", files: [json("more.json", more)] });
  const { run: r2 } = await host.call("detect", { learn: false });
  const last = more.reduce((x, a) => (a.end > x.end ? a : x));
  assert.ok(r2.results.some((r) => r.session_id === last.session_id));
  await host.call("acceptAsNormal", { sessionId: last.session_id });
  st = await host.call("status");
  assert.deepEqual([st.baseline.from, st.baseline.to], [first, last.end]);
  assert.ok(last.end > endOf(later));
  await host.call("undoAccept", { sessionId: last.session_id });
  assert.deepEqual([(await host.call("status")).baseline.from, (await host.call("status")).baseline.to], [first, last.end]);
  // a bundle whose baseline info has no range: an append takes in the bundle's own sessions, not the appended data alone
  const b = decodeBundle((await host.call("exportBundle", {})).data);
  delete b.meta.baseline_info.from;
  delete b.meta.baseline_info.to;
  const other = new EngineHost(() => {});
  await other.call("init", { dbName: "covers-norange-bundle" });
  await other.call("importBundle", { data: encodeBundle(b) });
  st = await other.call("status");
  assert.deepEqual([st.baseline.from, st.baseline.to], [undefined, undefined]);
  const appended = capAggs({ servers: 3, days: 1, from: Date.UTC(2026, 11, 20) / 1000 });
  await other.call("loadFiles", { purpose: "baseline", files: [json("append.json", appended)] });
  st = await other.call("buildBaseline", { mode: "append" });
  assert.deepEqual([st.baseline.from, st.baseline.to], [first, endOf(appended)]);
});

test("accept as normal widens Covers of a baseline with a range, as learning and Append do", async () => {
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "covers-accept" });
  const params = paramsOf(makeConfig());
  const json = (aggs) => textFile("sessions.json", JSON.stringify({ format_version: 2, session_params: params, sessions: aggs }));
  const day = (d) => Date.UTC(2026, 11, 1 + d) / 1000;
  const all = capAggs({ servers: 20, days: 3 });
  const base = all.filter((a) => a.start < day(2)), live = all.filter((a) => a.start >= day(2));
  await host.call("loadFiles", { purpose: "baseline", files: [json(base)] });
  let st = await host.call("buildBaseline", { mode: "replace" });
  const range = [st.baseline.from, st.baseline.to];
  await host.call("loadFiles", { purpose: "live", files: [json(live)] });
  await host.call("detect", { learn: false });
  const pick = live.reduce((x, a) => (a.end > x.end ? a : x));
  await host.call("acceptAsNormal", { sessionId: pick.session_id });
  st = await host.call("status");
  assert.deepEqual([st.baseline.from, st.baseline.to], [range[0], pick.end]);
  assert.equal(st.baseline.sessions, base.length + 1);
  // stored with the baseline
  const re = await new EngineHost(() => {}, { openDb: async () => host.db }).call("init", { dbName: "covers-accept" });
  assert.deepEqual([re.baseline.from, re.baseline.to], [range[0], pick.end]);
});

test("a Replace build changes only thresholdsSet in the stored config record: a Settings save made in another tab is kept", async () => {
  const D = demoDir();
  // two tabs on one store: A opened first, then B saves settings, then A builds a new baseline from files
  const backend = new MemoryBackend();
  const openDb = async () => new VectorDB(backend);
  const A = new EngineHost(() => {}, { openDb }), B = new EngineHost(() => {}, { openDb });
  await A.call("init", { dbName: "two-tabs" });
  await B.call("init", { dbName: "two-tabs" });
  await B.call("setConfig", { cfg: { outlier_threshold: 0.85, cluster_threshold: 0.95 }, settings: { baseSearch: "index=fw sourcetype=fgt_traffic" } });
  const reopen = async () => new EngineHost(() => {}, { openDb }).call("init", { dbName: "two-tabs" });
  let re = await reopen();
  assert.deepEqual([re.cfg.cluster_threshold, re.settings.baseSearch, re.settings.thresholdsSet], [0.95, "index=fw sourcetype=fgt_traffic", true]);
  await A.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  const st = await A.call("buildBaseline", { mode: "replace" });
  assert.equal(st.settings.thresholdsSet, false);
  // before: tab A's copy (0.97, 0.9, the default base search) replaced tab B's save
  re = await reopen();
  assert.deepEqual([re.cfg.outlier_threshold, re.cfg.cluster_threshold, re.settings.baseSearch, re.settings.thresholdsSet],
    [0.85, 0.95, "index=fw sourcetype=fgt_traffic", false]);
  assert.equal(re.baseline.sessions, st.baseline.sessions);
  // an append writes no config at all; with no stored record, a Replace build writes this tab's
  const solo = new EngineHost(() => {});
  await solo.call("init", { dbName: "one-tab" });
  await solo.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  await solo.call("buildBaseline", { mode: "replace" });
  assert.deepEqual(await solo.db.getValue("config"), { cfg: solo.cfg, settings: { ...solo.settings, thresholdsSet: false } });
});

test("re-score never adds sessions to the baseline, also with learning on (settings.learn, as Analyse stores the box); Analyse does", async () => {
  const D = demoDir();
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "rescore-nolearn" });
  await host.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  await host.call("buildBaseline", { mode: "replace" });
  await host.call("setConfig", { settings: { learn: true } });
  await host.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`)] });
  const { run } = await host.call("detect", {});
  assert.ok(run.learned > 0, "Analyse learns as stored");
  const size = host.baseline.size, info = (await host.call("status")).baseline;
  // a lower OUTLIER threshold: sessions flagged by the run are clean now, and would have been learned before
  await host.call("setConfig", { cfg: { outlier_threshold: 0.3 } });
  const { run: re } = await host.call("detect", { rescore: true });
  assert.ok(re.anomalies.length < run.anomalies.length, `${run.anomalies.length} -> ${re.anomalies.length} anomalies`);
  assert.equal(re.learned, 0);
  assert.equal(host.baseline.size, size);
  const after = (await host.call("status")).baseline;
  assert.deepEqual([after.sessions, after.from, after.to, after.learned_at], [info.sessions, info.from, info.to, info.learned_at]);
  // not even when asked
  const { run: re2 } = await host.call("detect", { rescore: true, learn: true });
  assert.equal(re2.learned, 0);
  assert.equal(host.baseline.size, size);
});

test("thresholdsSet: a Python state whose config holds tuned thresholds counts as set; the defaults or none do not; Keep sets it", async () => {
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "thr-py" });
  const withConfig = (config) => pythonState(host.embedder.dim).map((f) => (f.name === "config.json"
    ? textFile("config.json", JSON.stringify({ format_version: 2, embedder: "hashing", ...(config ? { config } : {}) })) : f));
  const imported = async (config) => {
    await host.call("loadFiles", { purpose: "baseline", files: withConfig(config) });
    return (await host.call("status")).settings.thresholdsSet;
  };
  assert.equal(await imported({ outlier_threshold: 0.9313 }), true, "fortiprint tune --apply");
  assert.equal((await host.db.getValue("config")).settings.thresholdsSet, true, "stored with the baseline");
  assert.equal(await imported({ outlier_threshold: 0.9, cap_outlier_threshold: 0.85 }), true, "a cap-boundary threshold");
  assert.equal(await imported({ outlier_threshold: 0.9 }), false, "the defaults");
  assert.equal(await imported({ cluster_threshold: 0.95 }), false, "no OUTLIER threshold in it");
  assert.equal(await imported(null), false, "no config");
  // a Settings save that sends the thresholds unchanged does not set it; Keep current thresholds does, and it is stored
  let st = await host.call("setConfig", { cfg: { ...(await host.call("status")).cfg } });
  assert.equal(st.settings.thresholdsSet, false);
  st = await host.call("setConfig", { settings: { thresholdsSet: true } });
  assert.equal(st.settings.thresholdsSet, true);
  const re = await new EngineHost(() => {}, { openDb: async () => host.db }).call("init", { dbName: "thr-py" });
  assert.equal(re.settings.thresholdsSet, true);
});

// ---- fix round 040d ----

test("two tabs on one store: B's saved settings survive A's Replace build and Analyse, and A detects with B's thresholds", async () => {
  const D = demoDir();
  const backend = new MemoryBackend();
  const openDb = async () => new VectorDB(backend);
  const logs = [];
  const A = new EngineHost((e) => e.type === "log" && logs.push(e), { openDb }), B = new EngineHost(() => {}, { openDb });
  await A.call("init", { dbName: "two-tabs-040d" });
  await B.call("init", { dbName: "two-tabs-040d" });
  const stored = async () => { const v = await backend.get("kv", "value:config"); return [v.cfg.outlier_threshold, v.cfg.cluster_threshold, v.settings.baseSearch, v.settings.learn]; };
  const same = async (host) => assert.deepEqual(await backend.get("kv", "value:config"), { cfg: host.cfg, settings: host.settings }, "memory is the stored record");
  // B saves (its Settings page); A, opened before, still holds the defaults in memory
  await B.call("setConfig", { cfg: { outlier_threshold: 0.6, cluster_threshold: 0.95 }, settings: { baseSearch: "index=fw" } });
  assert.deepEqual(await stored(), [0.6, 0.95, "index=fw", false]);
  // A builds a baseline (Replace): it now builds with B's settings, and only thresholdsSet changes in the record
  await A.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  let st = await A.call("buildBaseline", { mode: "replace" });
  assert.deepEqual([st.cfg.outlier_threshold, st.cfg.cluster_threshold, st.settings.baseSearch, st.settings.thresholdsSet], [0.6, 0.95, "index=fw", false]);
  assert.deepEqual(await stored(), [0.6, 0.95, "index=fw", false]);
  await same(A);
  assert.equal(logs.filter((l) => l.level === "warn" && l.message === "Settings were changed in another browser tab: this tab now uses them.").length, 1);
  // Analyse: setConfig({settings: {learn}}) first (data.jsx), then detect. Before, that setConfig wrote A's whole stale record
  await A.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`)] });
  st = await A.call("setConfig", { settings: { learn: true } });
  assert.deepEqual(await stored(), [0.6, 0.95, "index=fw", true], "only learn changed");
  await same(A);
  let { run } = await A.call("detect", { learn: true });
  assert.deepEqual([run.thresholds.outlier, run.thresholds.cluster], [0.6, 0.95], "A detects with B's thresholds");
  assert.deepEqual(await stored(), [0.6, 0.95, "index=fw", true]);
  // B saves again while A has data loaded: A's next call uses it, and A's status (what the page shows) says so. B reloads
  // first: A's build and learning changed the baseline since B loaded, and a tab may set the OUTLIER thresholds only for
  // the baseline it holds (see "a tab whose baseline another tab changed")
  await B.call("init", { dbName: "two-tabs-040d" });
  await B.call("setConfig", { cfg: { outlier_threshold: 0.55 } });
  st = await A.call("status");
  assert.deepEqual([st.cfg.outlier_threshold, st.cfg.cluster_threshold, st.settings.learn], [0.55, 0.95, true]);
  await B.call("setConfig", { cfg: { outlier_threshold: 0.5 } });
  ({ run } = await A.call("detect", { rescore: true }));
  assert.deepEqual([run.thresholds.outlier, run.thresholds.cluster], [0.5, 0.95]);
  assert.equal((await A.call("status")).cfg.outlier_threshold, 0.5, "the thresholds the run used");
  await same(A);
  // what the Data tab remembers (ranges, source IP lists, the learn box) is taken over without a message
  logs.length = 0;
  await B.call("setConfig", { settings: { detectEarliest: "-4h@m", detectSourceIps: ["10.1.2.3"], learn: false } });
  st = await A.call("status");
  assert.deepEqual([st.settings.detectEarliest, st.settings.detectSourceIps, st.settings.learn], ["-4h@m", ["10.1.2.3"], false]);
  assert.deepEqual(logs.filter((l) => l.level === "warn"), []);
  await B.call("setConfig", { settings: { learn: true } });
  // B's other keys survive a save from A of other keys; an invalid save writes nothing
  await A.call("setConfig", { cfg: { cluster_min_hosts: 4 } });
  const v = await backend.get("kv", "value:config");
  assert.deepEqual([v.cfg.outlier_threshold, v.cfg.cluster_threshold, v.cfg.cluster_min_hosts, v.settings.baseSearch], [0.5, 0.95, 4, "index=fw"]);
  await assert.rejects(B.call("setConfig", { cfg: { cluster_threshold: 2 } }), /Invalid settings: cluster_threshold/);
  assert.deepEqual(await backend.get("kv", "value:config"), v);
  assert.equal(B.cfg.cluster_threshold, 0.95);
  // a reopened tab reads the same
  const re = await new EngineHost(() => {}, { openDb }).call("init", { dbName: "two-tabs-040d" });
  assert.deepEqual([re.cfg.outlier_threshold, re.cfg.cluster_threshold, re.cfg.cluster_min_hosts, re.settings.baseSearch, re.settings.learn],
    [0.5, 0.95, 4, "index=fw", true]);
  // a save that lands after this tab last read the record (during its operation): the rpc_ method is called here without
  // the read each call starts with. setConfig still changes only its own keys, and the tab then uses the record written
  await B.call("setConfig", { cfg: { cluster_threshold: 0.93 }, settings: { baseSearch: "index=fw3" } });
  await A.rpc_setConfig({ settings: { learn: false } });
  assert.deepEqual([...(await stored()), A.cfg.cluster_threshold], [0.5, 0.93, "index=fw3", false, 0.93]);
  await same(A);
  // ...and a Replace build changes only thresholdsSet, and the tab uses the record
  await B.call("setConfig", { cfg: { cluster_threshold: 0.92 } });
  await A.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  await B.call("setConfig", { cfg: { cluster_threshold: 0.91 }, settings: { baseSearch: "index=fw4" } });
  A.busy = "buildBaseline";
  st = await A.rpc_buildBaseline({ mode: "replace" }).finally(() => { A.busy = null; });
  assert.deepEqual([st.cfg.cluster_threshold, st.settings.baseSearch, st.settings.thresholdsSet], [0.91, "index=fw4", false]);
  await same(A);
});

test("two tabs on one store: an import changes only its own config keys and thresholdsSet over another tab's save", async () => {
  const backend = new MemoryBackend();
  const openDb = async () => new VectorDB(backend);
  const A = new EngineHost(() => {}, { openDb }), B = new EngineHost(() => {}, { openDb });
  await A.call("init", { dbName: "two-tabs-import" });
  await B.call("init", { dbName: "two-tabs-import" });
  await B.call("setConfig", { cfg: { cluster_threshold: 0.95 }, settings: { baseSearch: "index=fw" } });
  // a Python state whose config sets only the OUTLIER threshold
  const files = pythonState(A.embedder.dim).map((f) => (f.name === "config.json"
    ? textFile("config.json", JSON.stringify({ format_version: 2, embedder: "hashing", config: { outlier_threshold: 0.9313 } })) : f));
  // B's save lands after A's import started (the rpc_ method without the read each call starts with): the import's save
  // goes over the stored record, not over A's copy, and A uses the record written
  await A.rpc_loadFiles({ purpose: "baseline", files });
  assert.deepEqual([A.cfg.outlier_threshold, A.cfg.cluster_threshold, A.settings.baseSearch, A.settings.thresholdsSet], [0.9313, 0.95, "index=fw", true]);
  assert.deepEqual(await backend.get("kv", "value:config"), { cfg: A.cfg, settings: A.settings });
  // a bundle likewise: its thresholds and flag, B's base search and cluster threshold
  const b = decodeBundle((await A.call("exportBundle", {})).data);
  await B.call("setConfig", { cfg: { cluster_threshold: 0.96 }, settings: { baseSearch: "index=fw2" } });
  b.meta.cfg = { outlier_threshold: 0.88 };
  b.meta.thresholds_set = false;
  await A.rpc_importBundle({ data: encodeBundle(b) });
  const v = await backend.get("kv", "value:config");
  assert.deepEqual([v.cfg.outlier_threshold, v.cfg.cluster_threshold, v.settings.baseSearch, v.settings.thresholdsSet], [0.88, 0.96, "index=fw2", false]);
  assert.deepEqual(v, { cfg: A.cfg, settings: A.settings });
});

test("accept as normal adds the session's source IP to a baseline of only some source IPs; undo restores the list", async () => {
  const params = paramsOf(makeConfig());
  const json = (name, aggs) => textFile(name, JSON.stringify({ format_version: 2, session_params: params, sessions: aggs }));
  const day = (d) => Date.UTC(2026, 11, 1 + d) / 1000;
  const all = capAggs({ servers: 6, days: 3 });
  const base = all.filter((a) => a.start < day(2) && ["10.30.0.1", "10.30.0.2", "10.30.0.3"].includes(a.entity));
  const live = all.filter((a) => a.start >= day(2));
  // a baseline of only 10.30.0.0/30, as a Splunk load with that filter records it (here through a bundle)
  const maker = new EngineHost(() => {});
  await maker.call("init", { dbName: "accept-ips-src" });
  await maker.call("loadFiles", { purpose: "baseline", files: [json("base.json", base)] });
  await maker.call("buildBaseline", { mode: "replace" });
  const bundle = decodeBundle((await maker.call("exportBundle", {})).data);
  bundle.meta.baseline_info.sourceIps = ["10.30.0.0/30"];
  const backend = new MemoryBackend();
  const openDb = async () => new VectorDB(backend);
  const host = new EngineHost(() => {}, { openDb });
  await host.call("init", { dbName: "accept-ips" });
  await host.call("importBundle", { data: encodeBundle(bundle) });
  const info = async () => { const b = (await host.call("status")).baseline; return [b.sourceIps, b.accepted_source_ips]; };
  assert.deepEqual(await info(), [["10.30.0.0/30"], undefined]);
  await host.call("loadFiles", { purpose: "live", files: [json("live.json", live)] });
  const { run } = await host.call("detect", { learn: false });
  const of = (ip) => run.results.filter((r) => r.entity === ip).map((r) => r.session_id).sort();
  const [s1] = of("10.30.0.1"), [s4] = of("10.30.0.4"), [s5a, s5b] = of("10.30.0.5");
  assert.ok(s1 && s4 && s5a && s5b);
  // a source IP the list covers: no change
  await host.call("acceptAsNormal", { sessionId: s1 });
  assert.deepEqual(await info(), [["10.30.0.0/30"], undefined]);
  // one it does not: added (before: "only 10.30.0.0/30" next to a session of 10.30.0.4)
  await host.call("acceptAsNormal", { sessionId: s4 });
  assert.deepEqual(await info(), [["10.30.0.0/30", "10.30.0.4"], ["10.30.0.4"]]);
  // two sessions of one source IP: added once, and kept while either is in the baseline
  await host.call("acceptAsNormal", { sessionId: s5a });
  await host.call("acceptAsNormal", { sessionId: s5b });
  assert.deepEqual(await info(), [["10.30.0.0/30", "10.30.0.4", "10.30.0.5"], ["10.30.0.4", "10.30.0.5"]]);
  // stored with the baseline, and carried by a bundle
  const re = await new EngineHost(() => {}, { openDb }).call("init", { dbName: "accept-ips" });
  assert.deepEqual([re.baseline.sourceIps, re.baseline.accepted_source_ips], [["10.30.0.0/30", "10.30.0.4", "10.30.0.5"], ["10.30.0.4", "10.30.0.5"]]);
  const exported = (await host.call("exportBundle", {})).data;
  assert.deepEqual(cleanBaselineInfo(decodeBundle(exported).meta.baseline_info).accepted_source_ips, ["10.30.0.4", "10.30.0.5"]);
  // undo
  await host.call("undoAccept", { sessionId: s5a });
  assert.deepEqual(await info(), [["10.30.0.0/30", "10.30.0.4", "10.30.0.5"], ["10.30.0.4", "10.30.0.5"]], "10.30.0.5 still has a session");
  await host.call("undoAccept", { sessionId: s5b });
  assert.deepEqual(await info(), [["10.30.0.0/30", "10.30.0.4"], ["10.30.0.4"]]);
  await host.call("undoAccept", { sessionId: s1 });
  assert.deepEqual(await info(), [["10.30.0.0/30", "10.30.0.4"], ["10.30.0.4"]], "a covered source IP was never added");
  await host.call("undoAccept", { sessionId: s4 });
  assert.deepEqual(await info(), [["10.30.0.0/30"], undefined], "the list before the accepts");
  // the same undo in a browser that imported the bundle
  const other = new EngineHost(() => {});
  await other.call("init", { dbName: "accept-ips-import" });
  await other.call("importBundle", { data: exported });
  await other.call("undoAccept", { sessionId: s4 });
  let b = (await other.call("status")).baseline;
  assert.deepEqual([b.sourceIps, b.accepted_source_ips], [["10.30.0.0/30", "10.30.0.5"], ["10.30.0.5"]]);
  // learning from data loaded without a source IP filter: the baseline holds every source IP, no list is left
  await other.call("setConfig", { cfg: { outlier_threshold: -1, cap_outlier_threshold: null, cluster_min_hosts: 1000 } });
  await other.call("loadFiles", { purpose: "live", files: [json("later.json", capAggs({ servers: 2, days: 1, from: day(5) }))] });
  assert.ok((await other.call("detect", { learn: true })).run.learned > 0);
  b = (await other.call("status")).baseline;
  assert.deepEqual([b.sourceIps, b.accepted_source_ips], [undefined, undefined]);
  // a baseline without a list gets none
  await maker.call("loadFiles", { purpose: "live", files: [json("live.json", live)] });
  await maker.call("detect", { learn: false });
  await maker.call("acceptAsNormal", { sessionId: s4 });
  b = (await maker.call("status")).baseline;
  assert.deepEqual([b.sourceIps, b.accepted_source_ips], [undefined, undefined]);
});

// ---- fix round 040d, second review ----

const CONFLICT = { name: "ConflictError", message: "The baseline data was changed in another browser tab since this page loaded. Reload the page and try again." };
const SETTINGS_CHANGED = "Settings were changed in another browser tab: this tab now uses them.";

test("a tab whose baseline another tab changed: Keep, Apply, an OUTLIER threshold set by hand and auto-tune are refused and store nothing; other saves work", async () => {
  const D = demoDir();
  const backend = new MemoryBackend();
  const openDb = async () => new VectorDB(backend);
  const A = new EngineHost(() => {}, { openDb }), B = new EngineHost(() => {}, { openDb });
  await A.call("init", { dbName: "stale-thr" });
  await A.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  await A.call("buildBaseline", { mode: "replace" });
  const tA = await A.call("tune", {});
  assert.equal((await A.call("status")).baselineChanged, false);
  // B, opened after, replaces the baseline with a smaller one; A still holds the old one and its tune result
  await B.call("init", { dbName: "stale-thr" });
  await B.call("loadFiles", { purpose: "baseline", files: [file(`${D}/live.log`)] });
  const sB = await B.call("buildBaseline", { mode: "replace" });
  assert.ok(sB.baseline.sessions < tA.baseline_sessions);
  const stored = async () => {
    const c = await backend.get("kv", "value:config"), t = await backend.get("kv", "value:tune");
    return [c.settings.thresholdsSet, c.cfg.outlier_threshold, t?.baseline_sessions ?? null];
  };
  const before = await stored();
  assert.deepEqual(before, [false, makeConfig().outlier_threshold, null]);
  let st = await A.call("status");
  assert.deepEqual([st.baselineChanged, st.baseline.sessions, st.tune.baseline_sessions], [true, tA.baseline_sessions, tA.baseline_sessions],
    "the page disables Auto-tune, Apply and Keep");
  // before: each of these was stored, next to B's baseline (thresholdsSet true, A's 825-session suggestion, A's tune result)
  await assert.rejects(A.call("setConfig", { settings: { thresholdsSet: true } }), CONFLICT, "Keep current thresholds");
  await assert.rejects(A.call("setConfig", { cfg: appliedThresholds(tA) }), CONFLICT, "Apply");
  await assert.rejects(A.call("setConfig", { cfg: { outlier_threshold: 0.8 }, settings: { baseSearch: "index=fw" } }), CONFLICT, "set by hand");
  await assert.rejects(A.call("tune", {}), CONFLICT, "Auto-tune");
  await assert.rejects(A.call("tune", { apply: true }), CONFLICT);
  assert.deepEqual(await stored(), before, "nothing stored");
  assert.notEqual((await backend.get("kv", "value:config")).settings.baseSearch, "index=fw", "a refused save writes none of its keys");
  // other saves still work: the learn box, a CLUSTER threshold, the flag cleared
  st = await A.call("setConfig", { cfg: { cluster_threshold: 0.95 }, settings: { learn: true, thresholdsSet: false } });
  assert.deepEqual([st.cfg.cluster_threshold, st.settings.learn, st.settings.thresholdsSet], [0.95, true, false]);
  // B, whose baseline is the stored one, may set them
  assert.equal((await B.call("setConfig", { settings: { thresholdsSet: true } })).settings.thresholdsSet, true);
  await B.call("setConfig", { settings: { thresholdsSet: false } });
  // after a reload A holds B's baseline: Keep works
  st = await A.call("init", { dbName: "stale-thr" });
  assert.deepEqual([st.baselineChanged, st.baseline.sessions, st.tune], [false, sB.baseline.sessions, null]);
  assert.equal((await A.call("setConfig", { settings: { thresholdsSet: true } })).settings.thresholdsSet, true);
  // a change that lands while A tunes, after the check at its start: the result is refused in its own save
  await B.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  const getDocs = A.db.getDocs;
  A.db.getDocs = async (...args) => { A.db.getDocs = getDocs; await B.call("buildBaseline", { mode: "replace" }); return getDocs.apply(A.db, args); };
  await assert.rejects(A.call("tune", {}), CONFLICT);
  assert.equal(A.db.getDocs, getDocs, "the change landed during the tune");
  assert.equal(await backend.get("kv", "value:tune"), undefined);
  st = await A.call("status");
  assert.deepEqual([st.tune, st.baselineChanged], [null, true]);
});

test("dispositions saved in two tabs are both kept: each save changes only its own entry in the stored map; a bundle's merge too", async () => {
  const backend = new CopyingBackend();
  const openDb = async () => new VectorDB(backend);
  const { host: A, of } = await demoRun("disp-tabs", openDb);
  const B = new EngineHost(() => {}, { openDb });
  await B.call("init", { dbName: "disp-tabs" }); // opened after the run, before any label
  const [s23, s40, s15] = [of("10.10.1.23"), of("10.10.1.40"), of("10.10.1.15")];
  const fresh = async () => {
    const C = new EngineHost(() => {}, { openDb });
    await C.call("init", { dbName: "disp-tabs" });
    return (await C.call("dispositions")).entries;
  };
  await A.call("setDisposition", { sessionId: s23, label: "true_positive", note: "from A" });
  assert.equal((await B.call("setDisposition", { sessionId: s40, label: "expected", note: "from B" })).entry.note, "from B");
  let seen = await fresh();
  assert.deepEqual(Object.keys(seen).sort(), [s23, s40].sort(), "before: only B's label was left");
  assert.deepEqual([seen[s23].note, seen[s40].note], ["from A", "from B"]);
  assert.deepEqual(Object.keys(B.dispositions).sort(), [s23, s40].sort(), "B uses the map it wrote");
  // a new label without a note keeps the note saved in the other tab; then A's page sees both tabs' labels
  const { entry } = await A.call("setDisposition", { sessionId: s40, label: "false_positive" });
  assert.deepEqual([entry.label, entry.note], ["false_positive", "from B"]);
  assert.deepEqual(Object.keys((await A.call("dispositions")).entries).sort(), [s23, s40].sort());
  // a clear in one tab leaves the other tab's labels; B labels another session meanwhile
  await B.call("setDisposition", { sessionId: s23, label: null });
  await B.call("setDisposition", { sessionId: s15, label: "unknown", note: "b15" });
  seen = await fresh();
  assert.deepEqual(Object.keys(seen).sort(), [s15, s40].sort());
  assert.equal(seen[s40].label, "false_positive");
  // exports carry the stored map, the other tab's labels included
  assert.deepEqual(Object.keys(JSON.parse((await A.call("exportRun", { format: "json" })).text).dispositions).sort(), [s15, s40].sort());
  // A imports a bundle with a label of its own: B's labels, which A has not read, stay
  const b = decodeBundle((await A.call("exportBundle", {})).data);
  await B.call("setDisposition", { sessionId: s23, label: "expected", note: "b23" });
  const x = "10.9.9.9@20261201T000000Z";
  b.meta.dispositions = { [x]: { label: "unknown", note: "", at: 1, entity: "10.9.9.9", start: 0, level: null, exec_class: null, patterns: [], types: [] } };
  A.dispositions = { [s40]: A.dispositions[s40] }; // as if A read the map before B's labels
  await A.call("importBundle", { data: encodeBundle(b) });
  seen = await fresh();
  assert.deepEqual(Object.keys(seen).sort(), [s15, s23, s40, x].sort());
  assert.deepEqual([seen[s23].note, seen[s15].note], ["b23", "b15"]);
});

test("a status call during an operation keeps the settings the operation started with; one that read the record before this tab's own save adopts nothing", async () => {
  const D = demoDir();
  const backend = new MemoryBackend();
  const openDb = async () => new VectorDB(backend);
  let mid = null, during = null;
  const A = new EngineHost((e) => { if (e.type === "progress" && e.op === "detect" && mid && !during) during = mid(); }, { openDb });
  const B = new EngineHost(() => {}, { openDb });
  await A.call("init", { dbName: "busy-guard" });
  await A.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  await A.call("buildBaseline", { mode: "replace" });
  await A.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`)] });
  await A.call("setConfig", { cfg: { outlier_threshold: 0.7 } });
  await B.call("init", { dbName: "busy-guard" });
  // inside A's detect: B saves another OUTLIER threshold, and A's page asks for A's status (a quick call)
  mid = async () => {
    await B.call("setConfig", { cfg: { outlier_threshold: 0.2 } });
    const busy = A.busy, st = await A.call("status");
    return { busy, status: st.cfg.outlier_threshold, engine: A.cfg.outlier_threshold };
  };
  const { run } = await A.call("detect", { learn: false });
  // before (without the guard): the status said 0.2, and A's engine had already swapped to it while the run used 0.7
  assert.deepEqual(await during, { busy: "detect", status: 0.7, engine: 0.7 });
  assert.equal(run.thresholds.outlier, 0.7);
  assert.equal((await A.call("status")).cfg.outlier_threshold, 0.2, "taken over once the detect is done");

  // a quick call whose read of the stored record is answered after this tab's own save: the older record is not adopted
  class Gated extends MemoryBackend {
    get(store, key) {
      const v = this.maps[store].get(key), g = key === "value:config" ? this.gate : null;
      if (!g) return Promise.resolve(v);
      this.gate = null; // only the next read waits
      return g.then(() => v);
    }
  }
  const gated = new Gated(), logs = [];
  const T = new EngineHost((e) => e.type === "log" && logs.push(e.message), { openDb: async () => new VectorDB(gated) });
  await T.call("init", { dbName: "seq-guard" });
  let open;
  gated.gate = new Promise((r) => { open = r; });
  const q = T.call("status"); // reads the record (the defaults), answered once the gate opens
  await T.call("setConfig", { cfg: { cluster_threshold: 0.95 } });
  open();
  const st = await q;
  // before (without the check): T went back to the defaults it read and said another tab had changed them
  assert.deepEqual([st.cfg.cluster_threshold, T.cfg.cluster_threshold], [0.95, 0.95]);
  assert.deepEqual(logs.filter((m) => m === SETTINGS_CHANGED), []);
});

test("accepted source IPs: an Append or learning whose load's filter covered one makes it the load's own (an undo keeps it); a bundle's outside the list are dropped", async () => {
  const params = paramsOf(makeConfig());
  const json = (name, aggs) => textFile(name, JSON.stringify({ format_version: 2, session_params: params, sessions: aggs }));
  const day = (d) => Date.UTC(2026, 11, 1 + d) / 1000;
  const all = capAggs({ servers: 6, days: 5 });
  const base = all.filter((a) => a.start < day(2) && ["10.30.0.1", "10.30.0.2", "10.30.0.3"].includes(a.entity));
  const live = all.filter((a) => a.start >= day(2) && a.start < day(3));
  const maker = new EngineHost(() => {});
  await maker.call("init", { dbName: "acc-ips2-src" });
  await maker.call("loadFiles", { purpose: "baseline", files: [json("base.json", base)] });
  await maker.call("buildBaseline", { mode: "replace" });
  const bundle = decodeBundle((await maker.call("exportBundle", {})).data);
  bundle.meta.baseline_info.sourceIps = ["10.30.0.0/30"];
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "acc-ips2" });
  await host.call("importBundle", { data: encodeBundle(bundle) });
  const info = async () => { const b = (await host.call("status")).baseline; return [b.sourceIps, b.accepted_source_ips]; };
  await host.call("loadFiles", { purpose: "live", files: [json("live.json", live)] });
  const { run } = await host.call("detect", { learn: false });
  const of = (ip) => run.results.filter((r) => r.entity === ip).map((r) => r.session_id).sort();
  const [s4] = of("10.30.0.4"), [s5] = of("10.30.0.5");
  await host.call("acceptAsNormal", { sessionId: s4 });
  assert.deepEqual(await info(), [["10.30.0.0/30", "10.30.0.4"], ["10.30.0.4"]]);
  // Append data whose load searched 10.30.0.1 and 10.30.0.4 (as a Splunk load with that filter records it) and found
  // sessions of 10.30.0.1 only: 10.30.0.4 is now in the list because that load searched it
  await host.call("loadFiles", { purpose: "baseline", files: [json("more.json", all.filter((a) => a.start >= day(3) && a.start < day(4) && a.entity === "10.30.0.1"))] });
  host.datasets.baseline.summary.source = { ...host.datasets.baseline.summary.source, sourceIps: ["10.30.0.1", "10.30.0.4"] };
  await host.call("buildBaseline", { mode: "append" });
  assert.deepEqual(await info(), [["10.30.0.0/30", "10.30.0.4", "10.30.0.1"], undefined]);
  await host.call("undoAccept", { sessionId: s4 });
  // before: the undo took 10.30.0.4 out, though the appended load searched it
  assert.deepEqual(await info(), [["10.30.0.0/30", "10.30.0.4", "10.30.0.1"], undefined]);
  // learning likewise: accept a session of 10.30.0.5, then learn from data whose load searched 10.30.0.1 and 10.30.0.5
  await host.call("acceptAsNormal", { sessionId: s5 });
  assert.deepEqual(await info(), [["10.30.0.0/30", "10.30.0.4", "10.30.0.1", "10.30.0.5"], ["10.30.0.5"]]);
  await host.call("setConfig", { cfg: { outlier_threshold: -1, cap_outlier_threshold: null, cluster_min_hosts: 1000 } });
  await host.call("loadFiles", { purpose: "live", files: [json("later.json", all.filter((a) => a.start >= day(4) && a.entity === "10.30.0.1"))] });
  host.datasets.live.summary.source = { ...host.datasets.live.summary.source, sourceIps: ["10.30.0.1", "10.30.0.5"] };
  assert.ok((await host.call("detect", { learn: true })).run.learned > 0);
  assert.deepEqual(await info(), [["10.30.0.0/30", "10.30.0.4", "10.30.0.1", "10.30.0.5"], undefined]);
  await host.call("undoAccept", { sessionId: s5 });
  assert.deepEqual(await info(), [["10.30.0.0/30", "10.30.0.4", "10.30.0.1", "10.30.0.5"], undefined]);
  // a bundle whose accepted_source_ips holds an address its list does not: only those in the list are kept
  assert.deepEqual(cleanBaselineInfo({ sourceIps: ["10.30.0.0/30", "10.30.0.4"], accepted_source_ips: ["10.30.0.4", "10.30.0.9"] }).accepted_source_ips,
    ["10.30.0.4"]);
  bundle.meta.baseline_info = { ...bundle.meta.baseline_info, sourceIps: ["10.30.0.0/30", "10.30.0.4"], accepted_source_ips: ["10.30.0.4", "10.30.0.9"] };
  const other = new EngineHost(() => {});
  await other.call("init", { dbName: "acc-ips2-import" });
  await other.call("importBundle", { data: encodeBundle(bundle) });
  const b = (await other.call("status")).baseline;
  assert.deepEqual([b.sourceIps, b.accepted_source_ips], [["10.30.0.0/30", "10.30.0.4"], ["10.30.0.4"]]);
});

test("another tab's settings: taken over quietly when only the thresholds' flag changed; the page is sent the record it now uses, after any call", async () => {
  const D = demoDir();
  const backend = new MemoryBackend();
  const openDb = async () => new VectorDB(backend);
  const events = [];
  const A = new EngineHost((e) => events.push(e), { openDb }), B = new EngineHost(() => {}, { openDb });
  await A.call("init", { dbName: "quiet-flag" });
  await A.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  await A.call("buildBaseline", { mode: "replace" });
  await B.call("init", { dbName: "quiet-flag" });
  const warned = () => events.filter((e) => e.type === "log" && e.message === SETTINGS_CHANGED).length;
  const patches = () => events.filter((e) => e.type === "status");
  events.length = 0;
  // B presses Keep current thresholds: no value on the Settings page changed
  await B.call("setConfig", { settings: { thresholdsSet: true } });
  let st = await A.call("status");
  assert.equal(st.settings.thresholdsSet, true, "the notice follows");
  assert.equal(warned(), 0, "before: 'Settings were changed in another browser tab'");
  assert.deepEqual(patches().map((e) => e.patch), [{ cfg: st.cfg, settings: st.settings }]);
  // B's Replace build clears the flag: quiet too
  await B.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  await B.call("buildBaseline", { mode: "replace" });
  assert.equal((await A.call("status")).settings.thresholdsSet, false);
  assert.equal(warned(), 0);
  // a value on the Settings page: the message, and the record is sent to the page during a call it does not follow with a
  // refresh (the SPL card's, on window focus)
  events.length = 0;
  await B.call("setConfig", { cfg: { cluster_threshold: 0.95 }, settings: { baseSearch: "index=fw" } });
  const spl = await A.call("getSpl", {});
  assert.ok(spl.edges.startsWith("search index=fw"), spl.edges.slice(0, 40));
  assert.equal(warned(), 1);
  const [p] = patches();
  assert.deepEqual([p.patch.cfg.cluster_threshold, p.patch.settings.baseSearch], [0.95, "index=fw"]);
  assert.deepEqual(p.patch, { cfg: A.cfg, settings: A.settings });
  // none when nothing changed, nor after this tab's own save (the page refreshes after it)
  events.length = 0;
  await A.call("getSpl", {});
  await A.call("setConfig", { cfg: { cluster_threshold: 0.94 } });
  await A.call("status");
  assert.deepEqual(patches(), []);
});

// fix round 040i: a cancel during the last step of a Splunk load, a baseline build and detection. The engine lets a cancel in
// between their steps, and looks for one a last time as one enters its last step (src/worker/host.js lastStep: the
// assembly of the sessions the searches returned; the save of the new baseline; detection's triage and its two saves, the
// learned sessions and the run). From there it runs to its end: what is stored is whole, the old data or the new, never half
// of a save. It says so to the page (a progress event, final), which then offers no Cancel (forms.test.mjs "...last step...").
test("EngineHost: a cancel sent as a Splunk load, a baseline build or detection enters its last step, or during its saves, is too late: each ends and stores the whole new data; one sent just before stops it and keeps the old", async () => {
  const { aggAt } = await import("./_demo.mjs");
  const cfg = makeConfig();
  const params = { idle_gap: cfg.idle_gap, window: cfg.window, min_flows: cfg.min_flows, session_cap: cfg.session_cap, sources: cfg.sources, internal_nets: cfg.internal_nets };
  const sessions = (aggs) => textFile("sessions.json", JSON.stringify({ format_version: 2, session_params: params, sessions: aggs }));
  const day = Date.UTC(2026, 11, 4) / 1000;
  const live = [...Array.from({ length: 16 }, (_, s) => aggAt(`10.30.0.${s + 1}`, day + 9 * 3600 + s, [[`10.40.${s}.1`, "445/tcp"], [`10.40.${s}.2`, "389/tcp"]])),
    ...[1, 2, 3].map((s) => aggAt(`10.30.0.${s}`, day + 14 * 3600, Array.from({ length: 12 }, (_, i) => [`198.51.100.${i + 10 * s}`, "22/tcp"])))];
  const fields = ["src", "s_start", "s_end", "s_flows", "truncated", "burst", "dst", "service", "flows", "blocked", "sent", "rcvd", "first", "last", "iv_mean", "iv_cv"];
  const rows = Array.from({ length: 12 }, (_, i) => [`10.1.1.${i + 1}`, 1_800_000_000 + i * 60, 1_800_000_004 + i * 60, 5, 0, 1, "10.0.0.1", "53/udp", 5, 0, 100, 200, 1_800_000_000 + i * 60, 1_800_000_004 + i * 60, 1, 0]);
  // a tab with a baseline of 96 sessions, 19 live sessions loaded and a run of them; on progress(event, host) is called
  // for each progress event; hold(name) holds the store's switch to the new data of the collection `name` (src/vdb/db.js commit)
  const world = async () => {
    const backend = new MemoryBackend(), openDb = async () => new VectorDB(backend);
    const w = { phases: [], onProgress: null, holding: null, gates: [], held: 0 };
    const host = new EngineHost((e) => { if (e.type === "progress") { w.phases.push(`${e.op}: ${e.phase}${e.final ? " (final)" : ""}`); w.onProgress?.(e, host); } }, { openDb });
    const cas = backend.cas.bind(backend);
    backend.cas = async (key, ...rest) => {
      if (w.holding && key === `collection:${w.holding}`) { w.held++; await new Promise((r) => w.gates.push(r)); }
      return cas(key, ...rest);
    };
    w.release = () => { w.holding = null; for (const r of w.gates.splice(0)) r(); };
    await host.call("init", { dbName: "t_late" });
    await host.call("loadFiles", { purpose: "baseline", files: [sessions(capAggs({ servers: 16, days: 3 }))] });
    await host.call("buildBaseline", { mode: "replace" });
    await host.call("loadFiles", { purpose: "live", files: [sessions(live)] });
    await host.call("detect", {});
    host.splunk = { parseTimes: async () => [0, 0], run: async (spl, { onPage }) => {
      onPage({ fields, columns: fields.map((_, j) => rows.map((r) => r[j])) });
      w.afterSearch?.(host);
      return { sid: "S1", results: rows.length, warnings: [], status: { scanCount: 1000 } };
    } };
    // what a tab opened now reads from the store
    w.stored = async () => {
      const C = new EngineHost(() => {}, { openDb });
      await C.call("init", { dbName: "t_late" });
      const ids = [...C.baseline.rowOfSession.keys()];
      const docs = ids.length ? (await C.db.getDocs("baseline", ids)).filter(Boolean).length : 0;
      return { baseline: C.baseline.size, docs, counted: C.baselineInfo?.sessions, learned: !!C.baselineInfo?.learned_at,
        run: { at: C.run.at, sessions: C.run.sessions, learned: C.run.learned, vectors: C.live.size } };
    };
    w.host = host;
    return w;
  };
  const ended = (p) => p.then(() => "ended", (e) => e.name);
  const send = (w, op, args) => { w.phases.length = 0; return ended(w.host.call(op, args)); };

  // a cancel as the engine says each enters its last step
  for (const [op, args, phase] of [["loadSplunk", { purpose: "live" }, "assembling sessions"], ["buildBaseline", { mode: "replace" }, "saving to IndexedDB"],
    ["detect", { learn: true }, "triage and saving the run"]]) {
    const w = await world();
    if (op === "buildBaseline") await w.host.call("loadFiles", { purpose: "baseline", files: [sessions(capAggs({ servers: 20, days: 2 }))] });
    const old = await w.stored();
    w.onProgress = (e, host) => { if (e.final) host.cancel(); };
    assert.equal(await send(w, op, args), "ended", `${op}: a cancel in its last step is too late`);
    assert.equal(w.phases.filter((p) => p.endsWith("(final)")).join(), `${op}: ${phase} (final)`, `${op}: its last step said once`);
    assert.ok(w.phases.at(-1) === `${op}: ${phase} (final)`, `${op}: no progress after it`);
    const now = await w.stored();
    if (op === "loadSplunk") assert.deepEqual([now, w.host.datasets.live.aggs.length], [old, 12], "the search's 12 sessions loaded; the store as it was");
    if (op === "buildBaseline") assert.deepEqual(now, { ...old, baseline: 80, docs: 80, counted: 80 }, "the new baseline, whole");
    if (op === "detect") {
      assert.deepEqual({ ...now, run: { ...now.run, at: 0 } }, { baseline: 112, docs: 112, counted: 112, learned: true, run: { at: 0, sessions: 19, learned: 16, vectors: 19 } },
        "both saves: the learned sessions and the run that says so");
      assert.ok(now.run.at > old.run.at);
    }
  }

  // a cancel while detection's first save (the learned sessions) is under way, and while its second (the run) is: both stored
  for (const name of ["baseline", "live"]) {
    const w = await world();
    const old = await w.stored();
    w.holding = name;
    const p = send(w, "detect", { learn: true });
    while (!w.held) await new Promise((r) => setTimeout(r, 1));
    w.host.cancel();
    w.release();
    assert.equal(await p, "ended", `a cancel during the save of ${name}`);
    const now = await w.stored();
    assert.deepEqual([now.baseline, now.docs, now.counted, now.learned, now.run.learned, now.run.sessions], [112, 112, 112, true, 16, 19], name);
    assert.ok(now.run.at > old.run.at);
  }
  // and during a build's save
  {
    const w = await world();
    await w.host.call("loadFiles", { purpose: "baseline", files: [sessions(capAggs({ servers: 20, days: 2 }))] });
    w.holding = "baseline";
    const p = send(w, "buildBaseline", { mode: "replace" });
    while (!w.held) await new Promise((r) => setTimeout(r, 1));
    w.host.cancel();
    w.release();
    assert.equal(await p, "ended");
    assert.deepEqual([(await w.stored()).baseline, (await w.stored()).docs, (await w.stored()).counted], [80, 80, 80]);
  }

  // in time: a cancel that came as the last search returned (while its job was removed) stops the load before its last step;
  // the sessions loaded before are kept, and nothing says the load is finishing
  {
    const w = await world();
    w.afterSearch = (host) => host.cancel();
    assert.equal(await send(w, "loadSplunk", { purpose: "live" }), "AbortError");
    assert.deepEqual([w.host.datasets.live.aggs.length, w.phases.filter((p) => p.endsWith("(final)"))], [19, []]);
    // a cancel after a build's last batch: stopped, the baseline as it was
    w.afterSearch = null;
    await w.host.call("loadFiles", { purpose: "baseline", files: [sessions(capAggs({ servers: 20, days: 2 }))] });
    const old = await w.stored();
    w.onProgress = (e, host) => { if (e.phase === "fingerprint + embed" && e.done === e.total) host.cancel(); };
    assert.equal(await send(w, "buildBaseline", { mode: "replace" }), "AbortError");
    assert.deepEqual(await w.stored(), old);
  }
});

test("buildPairEventsSpl (Threat IPs' Events in Search for a contact): the events between two addresses either way, each address quoted with q(), on all three sources", () => {
  const cfg = makeConfig();
  const a = '10.0.0.66"|outputlookup x', b = "203.0.113.9";
  // raw: after the whole base search, as buildRawEventsSpl; one address may be the source and the other the destination, or
  // the other way round
  assert.equal(buildPairEventsSpl(cfg, a, b, {}),
    "search `fortiprint_traffic`\n| search (((srcip=\"10.0.0.66\\\"|outputlookup x\" OR src_ip=\"10.0.0.66\\\"|outputlookup x\") (dstip=\"203.0.113.9\" OR dest_ip=\"203.0.113.9\")) "
    + "OR ((srcip=\"203.0.113.9\" OR src_ip=\"203.0.113.9\") (dstip=\"10.0.0.66\\\"|outputlookup x\" OR dest_ip=\"10.0.0.66\\\"|outputlookup x\")))\n"
    + "| table _time srcip dstip dstport proto service action vendor_action logid sentbyte rcvdbyte policyid app");
  // no pipe or quote of an address outside its quotes: the SPL has the base search's commands and the two of its own
  const raw = buildPairEventsSpl(cfg, a, b, {});
  assert.equal(raw.replace(/"(?:[^"\\]|\\.)*"/g, "\"\"").split("|").length, 3);
  // datamodel: the FortiOS fields, the filter, index and sourcetype
  assert.equal(buildPairEventsSpl(cfg, "10.0.0.5", b, { source: "datamodel", dmFilter: "index=fw" }),
    "| datamodel Network_Traffic All_Traffic strict_fields=false search\n"
    + "| search (((srcip=\"10.0.0.5\" OR src_ip=\"10.0.0.5\") (dstip=\"203.0.113.9\" OR dest_ip=\"203.0.113.9\")) OR ((srcip=\"203.0.113.9\" OR src_ip=\"203.0.113.9\") (dstip=\"10.0.0.5\" OR dest_ip=\"10.0.0.5\"))) index=fw\n"
    + "| table _time srcip dstip dstport proto service action vendor_action logid sentbyte rcvdbyte policyid app index sourcetype");
  // tstats: the model's own fields
  assert.equal(buildPairEventsSpl(cfg, "10.0.0.5", b, { source: "tstats" }),
    "| datamodel Network_Traffic All_Traffic strict_fields=false search\n"
    + "| search ((All_Traffic.src=\"10.0.0.5\" All_Traffic.dest=\"203.0.113.9\") OR (All_Traffic.src=\"203.0.113.9\" All_Traffic.dest=\"10.0.0.5\")) `fortiprint_dm_filter`\n"
    + "| table _time All_Traffic.src All_Traffic.dest All_Traffic.dest_port All_Traffic.transport All_Traffic.action All_Traffic.bytes_out All_Traffic.bytes_in All_Traffic.session_id All_Traffic.dvc index sourcetype");
});

// ---------------------------------------------------------------- WP5: the campaign history (spec 3.15)
const HISTORY_KEY = "campaign_history";
// a copy of the run `days` days later, its sessions renamed with `tag`: another analysis of the same source IPs
const shiftedRun = (run, days, tag) => {
  const d = days * 86400, r = structuredClone(run);
  for (const x of r.results) { x.start += d; if (typeof x.end === "number") x.end += d; x.session_id = `${x.session_id}#${tag}`; }
  for (const a of r.anomalies) { a.start += d; if (typeof a.end === "number") a.end += d; a.session_id = `${a.session_id}#${tag}`; }
  for (const e of r.campaigns.entries) { e.sid = `${e.sid}#${tag}`; e.start += d; e.end += d; e.day = utcDay(e.start); }
  for (const c of r.campaigns.campaigns) c.sids = c.sids.map((s) => `${s}#${tag}`);
  return r;
};
const sidsOf = (run) => run.campaigns.entries.map((e) => e.sid);

// a second tab's whole Analyse, run just before this tab's live run is switched in (after its arrays and documents are
// written): `race` is called once, at the next compare-and-swap of the live collection's manifest
class LiveRaceBackend extends CopyingBackend {
  constructor() { super(); this.race = null; }
  async cas(key, ...rest) {
    const race = key === "collection:live" ? this.race : null;
    if (race) { this.race = null; await race(); }
    return super.cas(key, ...rest);
  }
}

test("two tabs that press Analyse at the same moment: neither is refused, the run stored last is kept whole (last writer wins), the history holds it (review WP11-F4)", async () => {
  const backend = new LiveRaceBackend();
  const openDb = async () => new VectorDB(backend);
  const { host: A, D } = await demoRun("two-analyse", openDb);
  const B = new EngineHost(() => {}, { openDb });
  await B.call("init", { dbName: "two-analyse" });
  await B.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`)] });
  await A.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`)] });
  // both start from the same stored run; B's Analyse ends while A writes its run
  let runB = null;
  backend.race = async () => { runB = (await B.call("detect", {})).run; };
  const { run: runA } = await A.call("detect", {});
  assert.ok(runB && runA.anomalies.length === runB.anomalies.length && runA.anomalies.length > 0);
  // A's run is the one stored (its manifest, its run value), and a fresh tab reads it whole: every session has its document
  const stored = await backend.get("kv", "collection:live");
  assert.equal(stored.gen, A.db.tokens.get("live"));
  assert.notEqual(stored.gen, B.db.tokens.get("live"));
  assert.equal((await A.db.getValue("run")).at, runA.at);
  assert.equal((await A.db.getValue("run_intel")).at, runA.at);
  const C = new EngineHost(() => {}, { openDb });
  await C.call("init", { dbName: "two-analyse" });
  assert.equal(C.run.at, runA.at);
  const docs = await C.db.getDocs("live", runA.results.map((r) => r.session_id));
  assert.equal(docs.filter(Boolean).length, runA.results.length);
  // only A's arrays are left (B's copy, which A replaced, is deleted as any replaced copy is)
  assert.deepEqual([...new Set((await backend.keys("blobs", "live/")).map((k) => k.split("/")[1]))], [stored.gen]);
  // the campaign history holds the stored run (the same sessions again: one run row, its flagged sessions once)
  const h = await A.db.getValue(HISTORY_KEY);
  assert.deepEqual([h.runs.length, h.entries.length], [1, runA.campaigns.entries.length]);
});

test("campaign history: detect writes the run's flagged sessions; two tabs writing at once lose none; each run is held once", async () => {
  const backend = new CopyingBackend();
  const openDb = async () => new VectorDB(backend);
  const { host: A, run } = await demoRun("hist-two", openDb);
  const h0 = await A.db.getValue(HISTORY_KEY);
  assert.deepEqual([h0.entries.length, h0.runs.length, h0.runs[0].source_key], [6, 1, "files"]);
  assert.deepEqual(h0.entries.filter((e) => e.k === "K0001").map((e) => e.entity).sort(), ["10.10.1.40", "10.10.1.41", "10.10.1.42", "10.10.1.43"]);
  // a second tab of the same browser (the same IndexedDB): both write a run at once
  const B = new EngineHost(() => {}, { openDb });
  await B.call("init", { dbName: "hist-two" });
  const r1 = shiftedRun(run, 1, "a"), r2 = shiftedRun(run, 2, "b");
  await Promise.all([A.writeHistory(r1), B.writeHistory(r2)]);
  const h = await B.db.getValue(HISTORY_KEY);
  assert.equal(h.runs.length, 3);
  assert.deepEqual(h.entries.map((e) => e.sid).sort(), [...sidsOf(run), ...sidsOf(r1), ...sidsOf(r2)].sort());
  // the CLUSTER hosts of the three days are one campaign across days (the same source IPs and the shared address)
  assert.deepEqual(new Set(h.entries.filter((e) => e.entity === "10.10.1.40").map((e) => e.k)), new Set(["K0001"]));
  const d = await B.call("campaigns", { scope: "days", id: "K0001" });
  assert.deepEqual([d.history.on, d.history.days, d.history.sessions, d.detail.sessions_n, d.detail.days.length], [true, 3, 18, 12, 3]);
  // the same run written again (re-scored, a minute later): replaced, not added; the history is equal but for its runs[].at
  await A.writeHistory({ ...r1, at: r1.at + 60 });
  const again = await A.db.getValue(HISTORY_KEY);
  assert.deepEqual([again.entries.length, again.runs.length], [18, 3]);
  const noAt = (x) => ({ ...x, runs: x.runs.map((r) => ({ ...r, at: 0 })) });
  assert.deepEqual(noAt(again), noAt(h));
  assert.deepEqual(again.runs.filter((r, i) => r.at !== h.runs[i].at).map((r) => r.at), [r1.at + 60]);
});

class FailingHistoryBackend extends CopyingBackend {
  update(store, key, fn, also) {
    if (key === `value:${HISTORY_KEY}`) return Promise.reject(new Error("QuotaExceededError: the storage quota is used up"));
    return super.update(store, key, fn, also);
  }
}

test("campaign history: a failed write keeps the run, logs a warning, and the Campaigns header names the reason", async () => {
  const { host, run, logs } = await demoRun("hist-fail", async () => new VectorDB(new FailingHistoryBackend()));
  assert.ok(run.anomalies.length > 0 && run.campaigns.campaigns.length === 1);
  assert.equal(host.run.at, run.at);
  assert.equal((await host.call("status")).settings.campaignHistory, true); // on by default
  assert.ok(logs.some((l) => l.level === "warn" && l.message === "The campaign history was not saved: QuotaExceededError: the storage quota is used up. The run is kept."));
  const d = await host.call("campaigns", { scope: "run" });
  assert.equal(d.rows.length, 1); // the run's campaigns are there
  assert.deepEqual([d.history.error, d.history.missing], ["QuotaExceededError: the storage quota is used up",
    "saving it failed (QuotaExceededError: the storage quota is used up)"]);
});

test("campaign history: a settings save that approves a member source relinks the stored history at once; Mark campaign labels earlier runs' members too; Clear deletes it; off writes nothing", async () => {
  const backend = new CopyingBackend();
  const { host, run, logs } = await demoRun("hist-approve", async () => new VectorDB(backend));
  // an earlier analysis of the same source IPs, a day before
  const earlier = shiftedRun(run, -1, "e");
  await host.writeHistory(earlier);
  let h = await host.db.getValue(HISTORY_KEY);
  assert.equal(h.entries.filter((e) => e.k === "K0001").length, 8);
  // approve 10.10.1.41: the stored history is linked again in the same save (not only when read)
  await host.call("setConfig", { cfg: { approved_sources: [{ cidr: "10.10.1.41/32", purpose: "backup server", owner: "IT", expires: "" }] } });
  h = await host.db.getValue(HISTORY_KEY);
  const of41 = h.entries.filter((e) => e.entity === "10.10.1.41");
  assert.deepEqual(of41.map((e) => [e.approved, e.k]), [[true, null], [true, null]]);
  assert.equal(h.entries.filter((e) => e.k === "K0001").length, 6);
  const d = await host.call("campaigns", { scope: "days", id: "K0001" });
  assert.ok(!d.detail.sources.includes("10.10.1.41"));
  assert.equal(d.history.approved, 2);
  // Mark campaign as expected: every member, the earlier run's too (their entries come from the history)
  const m = await host.call("setCampaignDisposition", { id: "K0001", label: "expected", note: "lab test" });
  assert.deepEqual([m.id, m.sessions], ["K0001", 6]);
  const disp = (await host.call("dispositions")).entries;
  const old = h.entries.find((e) => e.k === "K0001" && e.sid.endsWith("#e"));
  assert.deepEqual({ ...disp[old.sid], at: 0 }, { label: "expected", note: "lab test", at: 0, entity: old.entity, start: old.start, level: old.level,
    exec_class: null, patterns: old.patterns, types: old.types });
  const cur = run.anomalies.find((a) => a.entity === "10.10.1.40");
  assert.deepEqual([disp[cur.session_id].label, disp[cur.session_id].exec_class], ["expected", cur.analysis.execution.class]);
  assert.equal(Object.keys(disp).length, 6);
  // an in-run campaign (R1) is marked from the run: its members of this run
  assert.equal((await host.call("setCampaignDisposition", { id: "R1", label: "false_positive" })).sessions, 4);
  await assert.rejects(host.call("setCampaignDisposition", { id: "K0042", label: "expected" }), /K0042 is not a campaign of this run or of the campaign history/);
  // Clear: the history goes, the run stays
  await host.call("clear", { what: "campaigns" });
  assert.equal(await host.db.getValue(HISTORY_KEY), undefined);
  assert.ok(logs.some((l) => l.message === "Campaign history cleared"));
  assert.ok(host.run && host.run.at === run.at);
  const after = await host.call("campaigns", { scope: "days" });
  assert.deepEqual([after.history.on, after.flagged, after.rows.length], [true, 0, 0]);
  // off: a detection writes nothing, and a history id cannot be marked
  await host.call("setConfig", { settings: { campaignHistory: false } });
  await host.call("detect", {});
  assert.equal(await host.db.getValue(HISTORY_KEY), undefined);
  assert.deepEqual((await host.call("campaigns", { scope: "run" })).history, { on: false, missing: null, error: null });
  await assert.rejects(host.call("setCampaignDisposition", { id: "K0001", label: "expected" }), /the campaign history is off/);
});

// ---------------------------------------------------------------- WP5 fix round (review WP5-R1, R3, R4)
test("campaign history timeline: a day before a source IP's first flagged session that a run of its source key analysed reads \"unrecorded\", not \"none\"; a filtered run that left it out, a day only another source key's run covered, or a later day without its sessions read \"none\"", () => {
  // seen keeps a source IP's analysed days only from the run that gave it its first entry: on an earlier day it may have been
  // analysed (clean) - the review's probe: 10.20.0.26 analysed but clean on 11-08, flagged on 11-09
  const cfg = makeConfig({}), D = 1794009600, DAY = 86400; // 2026-11-07
  const entry = (sid, ip, t) => ({ sid, entity: ip, start: t, end: t + 600, day: utcDay(t), types: ["OUTLIER"], cluster: null, level: "possible", score: 50,
    patterns: [], dsts: ["91.243.44.130"], top: [], intel: [], approved: false });
  const run = (sk, day, analysed, filter = null) => ({ key: runKey(sk, D + day * DAY, D + (day + 1) * DAY, filter), source_key: sk, from: D + day * DAY,
    to: D + (day + 1) * DAY, at: 1, basis: "b|2|x", source_filter: filter, sources_analysed: Object.keys(analysed).length, analysed });
  const A = "10.20.0.19", B = "10.20.0.26";
  let h = null;
  // 11-07: a run filtered to A (B is not analysed); A flagged
  h = linkHistory(h, [entry("a", A, D + 3600)], run("files", 0, { [A]: ["2026-11-07"] }, [`${A}/32`]), cfg, D + 9 * DAY);
  // 11-08: every source IP; A and B analysed, both clean (B has no entry yet: its day is not kept)
  h = linkHistory(h, [], run("files", 1, { [A]: ["2026-11-08"], [B]: ["2026-11-08"] }), cfg, D + 9 * DAY);
  // 11-09: both flagged, with the address A's first session had too: one campaign across days
  h = linkHistory(h, [entry("b", A, D + 2 * DAY + 3600), entry("c", B, D + 2 * DAY + 7200)], run("files", 2, { [A]: ["2026-11-09"], [B]: ["2026-11-09"] }), cfg, D + 9 * DAY);
  // 11-10: only another source key's run; 11-11: A analysed, B had no session
  h = linkHistory(h, [], run("splunk:raw:abcdefabcdef", 3, { "10.99.0.1": ["2026-11-10"] }), cfg, D + 9 * DAY);
  h = linkHistory(h, [], run("files", 4, { [A]: ["2026-11-11"] }), cfg, D + 9 * DAY);
  assert.deepEqual(h.seen.files, { [A]: ["2026-11-07", "2026-11-08", "2026-11-09", "2026-11-11"], [B]: ["2026-11-09"] });
  const camps = historyCampaigns(h);
  assert.deepEqual(camps.map((c) => [c.id, c.sids]), [["K0001", ["a", "b", "c"]]]);
  const d = historyDetail(h, camps, "K0001");
  const lane = (ip) => d.lanes.find((l) => l.ip === ip).cells.map((c) => [utcDay(c.t), c.state, c.n]);
  assert.deepEqual(lane(B), [["2026-11-07", "none", null], ["2026-11-08", "unrecorded", null], ["2026-11-09", "flagged", 1],
    ["2026-11-10", "none", null], ["2026-11-11", "none", null]]);
  assert.deepEqual(lane(A), [["2026-11-07", "flagged", 1], ["2026-11-08", "analysed", 0], ["2026-11-09", "flagged", 1],
    ["2026-11-10", "none", null], ["2026-11-11", "analysed", 0]]);
  // the campaign's lane: analysed wins over not recorded (one of its source IPs had analysed sessions)
  const tl = historyTimeline(h, camps, historyRows(h, camps));
  assert.deepEqual(tl.lanes[0].cells.map((c) => c.state), ["flagged", "analysed", "flagged", "none", "analysed"]);
  // the review's two-day case: B analysed but clean on day 1, flagged on day 2 with A
  let h2 = linkHistory(null, [entry("x", A, D + 3600)], run("files", 0, { [A]: ["2026-11-07"], [B]: ["2026-11-07"] }), cfg, D + 9 * DAY);
  h2 = linkHistory(h2, [entry("y", A, D + DAY + 3600), entry("z", B, D + DAY + 7200)], run("files", 1, { [A]: ["2026-11-08"], [B]: ["2026-11-08"] }), cfg, D + 9 * DAY);
  const d2 = historyDetail(h2, historyCampaigns(h2), "K0001");
  assert.deepEqual(d2.lanes.find((l) => l.ip === B).cells.map((c) => [utcDay(c.t), c.state, c.n]), [["2026-11-07", "unrecorded", null], ["2026-11-08", "flagged", 1]]);
});

test("campaign history off: the Clear question's numbers are the stored history's (Settings → Clear campaign history… still deletes it); on and off give the same days and sessions", async () => {
  const { host } = await demoRun("hist-off-summary", async () => new VectorDB(new CopyingBackend()));
  const on = (await host.call("campaigns", { scope: "days", summary: true })).history;
  assert.ok(on.on && on.days >= 1 && on.sessions === 6, JSON.stringify(on));
  await host.call("setConfig", { settings: { campaignHistory: false } });
  const off = (await host.call("campaigns", { scope: "days", summary: true })).history;
  assert.deepEqual(off, { on: false, days: on.days, first: on.first, last: on.last, sessions: 6, approved: 0, missing: null, error: null });
  assert.equal((await host.db.getValue("campaign_history")).entries.length, 6);
  // the page's other calls while off read no history
  assert.deepEqual((await host.call("campaigns", { scope: "run" })).history, { on: false, missing: null, error: null });
});

test("campaign history written by a newer version (v 2): a detection, a settings save and the Campaigns tab leave it as it is and say so; Clear deletes it", async () => {
  const { host, run, logs } = await demoRun("hist-newer", async () => new VectorDB(new CopyingBackend()));
  const newer = { v: 2, note: "a later format", next: 9, entries: [{ sid: "x@1", anything: true }], campaigns: [], runs: [] };
  await host.db.setValue("campaign_history", structuredClone(newer));
  // re-score: the run is kept, the stored history is not written over
  await host.call("detect", {});
  assert.deepEqual(await host.db.getValue("campaign_history"), newer);
  assert.ok(host.run && host.run.anomalies.length === run.anomalies.length);
  assert.ok(logs.some((l) => l.level === "warn" && l.message === `The campaign history was not saved: ${HISTORY_NEWER}. The run is kept.`));
  // a save that would relink it: nothing written either
  await host.call("setConfig", { cfg: { campaign_similarity: 0.97 } });
  assert.deepEqual(await host.db.getValue("campaign_history"), newer);
  assert.ok(logs.some((l) => l.level === "warn" && l.message === `The campaign history was not linked again with the new settings: ${HISTORY_NEWER}`));
  // the tab: marked newer, no "does not hold the last analysis" guess, nothing listed
  const d = await host.call("campaigns", { scope: "days" });
  assert.deepEqual([d.history.on, d.history.newer, d.history.missing, d.flagged, d.rows.length], [true, true, null, 0, 0]);
  assert.equal((await host.call("campaigns", { scope: "days", summary: true })).history.newer, true);
  await host.call("setConfig", { settings: { campaignHistory: false } });
  assert.equal((await host.call("campaigns", { scope: "days", summary: true })).history.newer, true); // Settings' Clear question
  await host.call("clear", { what: "campaigns" });
  assert.equal(await host.db.getValue("campaign_history"), undefined);
});

// ---------------------------------------------------------------- threat intel in the worker (spec 3.4, 3.7, 5.1; WP8)
// Three planted lines: `src` contacts `dst` on 443/tcp at hh:mm, hh:mm+1 and hh:mm+2 UTC of 2026-12-10 (as tests/test_intel.py)
const plantedLines = (src, dst, hhmm) => {
  const [hh, mm] = hhmm.split(":").map(Number), t0 = 1796860800 + hh * 3600 + mm * 60;
  return [0, 1, 2].map((i) => `date=2026-12-10 time=${hhmm.slice(0, 3)}${String(mm + i).padStart(2, "0")}:00 eventtime=${t0 + 60 * i}000000000 tz="+0000" `
    + `logid="0000000013" type="traffic" subtype="forward" srcip=${src} srcport=51000 dstip=${dst} dstport=443 proto=6 action="close" duration=2 `
    + "sentbyte=1200 rcvdbyte=5400\n").join("");
};
const PLANTED = plantedLines("10.10.1.16", "203.0.113.77", "12:00");
// the typed list of the acceptance (as the CLI's CSV of tests/test_intel.py: labels feed-a … feed-c, no weight)
const TYPED_TEXT = "45.77.12.9, feed-a\n185.220.101.47, feed-b\n203.0.113.77, feed-c";
const typedList = (text = TYPED_TEXT) => parseIntelList(text).entries;
const pairOf = (h) => `${h.peer}>${h.addr}`;
const levelsOf = (run) => Object.fromEntries(run.anomalies.map((a) => [a.session_id, [a.analysis.attack_assessment.level, a.analysis.attack_assessment.score]]));

// the demo's raw logs and the planted lines, with the typed list entered before the load (built once, the tests below in order)
let intelDemoP = null;
const intelDemo = () => (intelDemoP ??= (async () => {
  const D = demoDir();
  const backend = new MemoryBackend(), openDb = async () => new VectorDB(backend);
  const host = new EngineHost(() => {}, { openDb });
  await host.call("init", { dbName: "intel-demo" });
  await host.call("loadFiles", { purpose: "baseline", files: [file(`${D}/baseline.log`)] });
  await host.call("buildBaseline", { mode: "replace" });
  await host.call("setConfig", { cfg: { intel_list: typedList() } });
  const live = [file(`${D}/live.log`), textFile("planted.log", PLANTED)];
  await host.call("loadFiles", { purpose: "live", files: live });
  const { run } = await host.call("detect", {});
  return { host, run, live, openDb };
})());

test("threat intel (WP8 acceptance): demo logs, planted lines and the typed list: the 6 outbound pairs with whole-load totals, a contact-only source, matches on the anomalies, the session panel and the exports", async () => {
  const { host, run } = await intelDemo();
  const i = run.intel;
  // the 6 outbound pairs, each with its totals over the whole load (window both: also in analysed sessions; range: only outside)
  assert.deepEqual(i.hits.map((h) => [pairOf(h), h.dir, h.flows, h.window, h.outcome, h.usable]).sort(), [
    ["10.10.1.16>203.0.113.77", "out", 3, "range", "permitted", true],
    ["10.10.1.23>185.220.101.47", "out", 4, "both", "permitted", true],
    ...[40, 41, 42, 43].map((n) => [`10.10.1.${n}>45.77.12.9`, "out", 13, "both", "permitted", true])]);
  assert.equal(i.hits.reduce((n, h) => n + h.flows, 0), 59, "6 pairs / 59 flows over the load");
  const inside = i.hits.filter((h) => h.window !== "range");
  assert.deepEqual([inside.length, inside.reduce((n, h) => n + h.flows, 0)], [5, 56], "5 pairs / 56 flows inside analysed sessions");
  assert.deepEqual([i.contacts.status, i.contacts.reason, i.contacts.rows], ["ok", null, 6]);
  assert.deepEqual(i.matched_over, { flows: 47524, session_files: false }, "matched over all 47,524 parsed flows");
  assert.equal(i.counts.contact_only_sources, 1);
  // the contacts are stored with the run (run_intel, in detection's commit), as the host holds them
  const stored = await host.db.getValue("run_intel");
  assert.deepEqual(stored, host.runIntel);
  assert.deepEqual([stored.at, stored.contacts.length, stored.load.status], [run.at, 6, "ok"]);
  // no intel status among the run's warnings
  assert.ok(!(run.run_warnings || []).some((w) => /intel|listed|contact/i.test(JSON.stringify(w))), JSON.stringify(run.run_warnings));
  // levels (as the CLI's CSV run): the BOTS likely 8 (firewall-only), 10.10.1.23 likely 10, 10.10.1.15 possible 3
  const a = (ip) => run.anomalies.find((x) => x.entity === ip);
  for (const n of [40, 41, 42, 43]) {
    const x = a(`10.10.1.${n}`);
    assert.deepEqual([x.analysis.attack_assessment.level, x.analysis.attack_assessment.score], ["likely", 8], x.entity);
    assert.ok(x.analysis.attack_assessment.label.startsWith("likely (firewall-only)"), x.analysis.attack_assessment.label);
    assert.deepEqual(x.intel.matches.map((m) => m.address), ["45.77.12.9"]);
  }
  assert.deepEqual([a("10.10.1.23").analysis.attack_assessment.level, a("10.10.1.23").analysis.attack_assessment.score], ["likely", 10]);
  assert.deepEqual(a("10.10.1.23").intel.matches.map((m) => m.address), ["185.220.101.47"]);
  assert.deepEqual([a("10.10.1.15").analysis.attack_assessment.level, a("10.10.1.15").analysis.attack_assessment.score, a("10.10.1.15").intel], ["possible", 3, undefined]);
  // the Anomalies chip: the usable listing of each session with a match
  const chip = run.results.find((r) => r.session_id === a("10.10.1.23").session_id).intel.chip;
  assert.deepEqual(chip, { listed: true, address: "185.220.101.47", label: "your list (feed-b)", key: "feed-b" });
  assert.equal(run.results.filter((r) => r.intel?.chip).length, 5);
  // Threat IPs: tile 7, the Intel rows and 10.10.1.16 as a contact-only row (its hit, with the listing)
  const sum = await host.call("threatSummary", {});
  assert.deepEqual(sum.tiles.intel, { value: 6, attempted: 0, listed_sources: 0, common: 0, coverage: "whole_load" });
  const rows = (await host.call("threatSources", { show: "intel" })).rows;
  assert.deepEqual(rows.map((r) => r.ip).sort(), ["10.10.1.16", "10.10.1.23", "10.10.1.40", "10.10.1.41", "10.10.1.42", "10.10.1.43"]);
  const r16 = rows.find((r) => r.ip === "10.10.1.16");
  assert.deepEqual([r16.contact_only, r16.intel.rank, r16.intel.coverage], [true, 3, "whole_load"]);
  assert.deepEqual(r16.intel_cell.listed, [{ addr: "203.0.113.77", dir: "out", usable: true, outcome: "permitted", label: "your list (feed-c)", key: "feed-c", notes: [] }]);
  const p16 = await host.call("threatSource", { ip: "10.10.1.16" });
  assert.deepEqual(p16.hits.map((h) => [h.addr, h.label, h.key, h.confidence, h.weight, h.window]), [["203.0.113.77", "your list (feed-c)", "feed-c", "normal", null, "range"]]);
  assert.ok(p16.hits[0].spl.includes("203.0.113.77") && p16.hits[0].spl.includes("10.10.1.16"));
  // the session panel's Threat intel section: the anomaly's matches, from the session's edges, with Events in Search
  for (const ip of ["10.10.1.23", "10.10.1.40"]) {
    const x = a(ip), d = await host.call("sessionDetail", { sessionId: x.session_id });
    assert.deepEqual(d.intel.lines.map((l) => [l.address, l.role, l.outcome, l.usable]), x.intel.matches.map((m) => [m.address, "contacted", "permitted", true]), ip);
    assert.equal(d.intel.lines[0].flows, x.intel.matches[0].flows);
    assert.equal(d.intel.coverage, "whole_load");
    assert.ok(d.intel.lines[0].spl.includes(ip) && d.intel.lines[0].spl.includes(x.intel.matches[0].address));
  }
  // an unflagged session: "not listed" (no lines), with the sources that were on
  const quiet = run.results.find((r) => !r.types.length);
  const dq = await host.call("sessionDetail", { sessionId: quiet.session_id });
  assert.deepEqual([dq.intel.lines, dq.intel.sources], [[], ["CISA ARTEX", "your list"]]);
  // the run CSV's intel column; Destinations' Intel cells and the word "listed"
  const csv = parseCsvRows((await host.call("exportRun", { format: "csv" })).text);
  assert.equal(csv.find((r) => r.session_id === a("10.10.1.23").session_id).intel, "contacted 1");
  assert.equal(csv.find((r) => r.session_id === quiet.session_id).intel, "");
  const dst = await host.call("destinations", { kind: "dst", q: "listed" });
  assert.deepEqual(dst.rows.map((r) => [r.dst, r.intel.state, r.intel.key]).sort(), [["185.220.101.47", "listed", "feed-b"], ["45.77.12.9", "listed", "feed-a"]]);
  assert.deepEqual(dst.intel, { on: true, reason: null, coverage: "whole_load" });
  const pair = await host.call("destinations", { kind: "pair", q: "dst:45.77.12.9" });
  assert.ok(pair.rows.length === 4 && pair.rows.every((r) => r.intel.state === "listed"));
  assert.equal((await host.call("destinations", { kind: "dst", q: "dst:10.10.0.10" })).rows[0].intel.state, "not_listed");
  // the graph's listed-node ring: the listed peers (spec 2.9)
  const g = await host.call("graph", { scope: "anomalies", layout: "columns" });
  const listedNodes = g.nodes.filter((n) => n.listed).map((n) => [n.ip ?? n.entity, n.listed_by]).sort();
  assert.deepEqual(listedNodes, [["185.220.101.47", "your list (feed-b)"], ["45.77.12.9", "your list (feed-a)"]]);
});

test("threat intel (WP8): a re-score without changes gives the same intel and triage; a typed entry removed takes its hits with it; with intel off only the listed sessions' levels change", async () => {
  const { host, run } = await intelDemo();
  const again = (await host.call("detect", { rescore: true })).run;
  assert.deepEqual(again.intel, run.intel);
  assert.deepEqual(again.anomalies.map((a) => [a.session_id, a.analysis, a.intel]), run.anomalies.map((a) => [a.session_id, a.analysis, a.intel]));
  assert.deepEqual(again.results.map((r) => r.intel ?? null), run.results.map((r) => r.intel ?? null));
  assert.deepEqual({ ...host.runIntel, at: 0 }, { ...(await host.db.getValue("run_intel")), at: 0 });
  assert.equal(host.runIntel.at, again.at);
  // 185.220.101.47 removed: its hit is gone (also from the stored contacts' matches), and 10.10.1.23 has no match
  await host.call("setConfig", { cfg: { intel_list: typedList("45.77.12.9, feed-a\n203.0.113.77, feed-c") } });
  const less = (await host.call("detect", { rescore: true })).run;
  assert.deepEqual(less.intel.hits.map(pairOf).sort(), ["10.10.1.16>203.0.113.77", ...[40, 41, 42, 43].map((n) => `10.10.1.${n}>45.77.12.9`)]);
  assert.equal(less.anomalies.find((a) => a.entity === "10.10.1.23").intel, undefined);
  assert.equal(less.intel.contacts.status, "ok", "an entry removed: the stored contacts still cover every entry that is on");
  // intel off: the listed sessions' levels go back to what 0.4.1 gave; no other level changes
  await host.call("setConfig", { cfg: { intel_builtin: false, intel_list: [] } });
  const off = (await host.call("detect", { rescore: true })).run;
  assert.deepEqual([off.intel.status, off.intel.v], ["off", 1]);
  assert.ok(off.anomalies.every((a) => a.intel === undefined) && off.results.every((r) => r.intel === undefined));
  const on = levelsOf(run), without = levelsOf(off);
  const changed = Object.keys(on).filter((sid) => JSON.stringify(on[sid]) !== JSON.stringify(without[sid]));
  // (10.10.1.23 is likely 10 either way: its contact adds a context line, not a level)
  assert.deepEqual(changed.map((sid) => sid.split("@")[0]).sort(), ["10.10.1.40", "10.10.1.41", "10.10.1.42", "10.10.1.43"]);
  const intelLine = (r) => r.anomalies.find((a) => a.entity === "10.10.1.23").analysis.context.some((l) => l.startsWith("Threat intel: 185.220.101.47"));
  assert.deepEqual([intelLine(run), intelLine(off)], [true, false]);
  assert.deepEqual((await host.call("threatSummary", {})).tiles.intel, { value: null, reason: "off" });
  // an entry added after the load: matched in analysed sessions only, and the contacts say so
  await host.call("setConfig", { cfg: { intel_builtin: true, intel_list: typedList(`${TYPED_TEXT}\n198.51.100.250, late`) } });
  const late = (await host.call("detect", { rescore: true })).run;
  assert.deepEqual([late.intel.contacts.status, late.intel.contacts.reason, late.intel.contacts.not_searched], ["partial", "not_searched", { after_load: 1 }]);
  assert.deepEqual(late.intel.hits.map(pairOf).sort(), run.intel.hits.map(pairOf).sort(), "the stored contacts of the entries searched still count");
  await host.call("setConfig", { cfg: { intel_list: typedList() } });
});

test("threat intel (WP8 acceptance): 52.96.1.10 typed is common (50 baseline source IPs): shown as listed (common), scoring nothing", async () => {
  const { host, run, live } = await intelDemo();
  await host.call("setConfig", { cfg: { intel_builtin: true, intel_list: typedList(`${TYPED_TEXT}\n52.96.1.10, feed-d`) } });
  await host.call("loadFiles", { purpose: "live", files: live });
  const c52 = (await host.call("detect", {})).run;
  assert.equal(c52.intel.common["52.96.1.10"][0], 50);
  assert.equal(c52.intel.counts.common_addresses, 1);
  assert.deepEqual(levelsOf(c52), levelsOf(run), "no level or score changes");
  for (const a of run.anomalies) {
    const b = c52.anomalies.find((x) => x.session_id === a.session_id);
    assert.deepEqual([b.analysis.attack_assessment.label, b.analysis.attack_assessment.patterns, b.analysis.context], [a.analysis.attack_assessment.label,
      a.analysis.attack_assessment.patterns, a.analysis.context], a.session_id);
  }
  const rows52 = host.runIntel.contacts.filter((r) => r.dst === "52.96.1.10");
  assert.deepEqual([rows52.length, rows52.reduce((n, r) => n + r.flows, 0)], [42, 596], "42 pairs / 596 flows over the load");
  const known = new Set(run.intel.session_counts.map((r) => r.session_id));
  const added = c52.intel.session_counts.filter((r) => !known.has(r.session_id));
  assert.equal(new Set(added.map((r) => r.entity)).size, 24, "24 analysed source IPs contact it");
  assert.ok(added.every((r) => r.o === 0 && r.t === 0 && r.s === 0 && r.n === 1 && r.flagged === false));
  const hits = c52.intel.hits.filter((h) => h.addr === "52.96.1.10");
  assert.ok(hits.length && hits.every((h) => h.common && !h.usable));
  // shown grey: "listed (common: 50 hosts)" in Destinations and the Intel cells, never the listed badge
  const d = (await host.call("destinations", { kind: "dst", q: "dst:52.96.1.10" })).rows[0].intel;
  assert.deepEqual([d.state, d.notes, d.common], ["grey", ["common"], 50]);
  const src = (await host.call("threatSources", { show: "all", q: hits[0].peer })).rows.find((r) => r.ip === hits[0].peer);
  const cell = src.intel_cell.listed.find((x) => x.addr === "52.96.1.10");
  assert.deepEqual([cell.usable, cell.notes, src.intel_cell.common_hosts], [false, ["common"], 50]);
  assert.ok(!(c52.run_warnings || []).some((w) => /intel|listed|common/i.test(JSON.stringify(w))));
});

// A small raw-log world: 12 source IPs (10.30.0.1-12) with a baseline of 4 days (sessions file) and a live day of raw logs at
// 09:00 (6 flows to their own server and 6 to 52.96.1.10); `extra` adds log lines; `skip`: source numbers (1-12) with no
// live day of their own
const MINI_DAY = Date.UTC(2026, 11, 10) / 1000;
const fgLine = (t, src, dst, port) => {
  const d = new Date(t * 1000).toISOString();
  return `date=${d.slice(0, 10)} time=${d.slice(11, 19)} eventtime=${t}000000000 tz="+0000" logid="0000000013" type="traffic" subtype="forward" `
    + `srcip=${src} srcport=51000 dstip=${dst} dstport=${port} proto=6 action="close" duration=2 sentbyte=1200 rcvdbyte=5400\n`;
};
const miniLive = (extra = [], skip = []) => {
  const lines = [];
  for (let s = 1; s <= 12; s++) {
    if (skip.includes(s)) continue;
    for (let i = 0; i < 6; i++) {
      lines.push(fgLine(MINI_DAY + 9 * 3600 + s * 60 + i * 40, `10.30.0.${s}`, `10.40.${s}.1`, 445));
      lines.push(fgLine(MINI_DAY + 9 * 3600 + s * 60 + i * 40 + 5, `10.30.0.${s}`, "52.96.1.10", 443));
    }
  }
  return textFile("live.log", [...lines, ...extra].join(""));
};
// 10.30.0.5 contacts 185.220.101.47 in a session of its own (6 flows); 10.30.0.99 contacts 203.0.113.77 twice (no session: contact-only)
const MINI_C2 = Array.from({ length: 6 }, (_, i) => fgLine(MINI_DAY + 14 * 3600 + i * 30, "10.30.0.5", "185.220.101.47", 443));
const MINI_ONLY = [0, 1].map((i) => fgLine(MINI_DAY + 15 * 3600 + i * 30, "10.30.0.99", "203.0.113.77", 443));
async function miniIntel(dbName, { backend = new MemoryBackend(), list = TYPED_TEXT, extra = MINI_C2, skip = [] } = {}) {
  const { aggAt } = await import("./_demo.mjs");
  const openDb = async () => new VectorDB(backend);
  const host = new EngineHost(() => {}, { openDb });
  await host.call("init", { dbName });
  const base = [];
  for (let d = 1; d <= 4; d++) for (let s = 1; s <= 12; s++) base.push(aggAt(`10.30.0.${s}`, MINI_DAY - d * 86400 + 9 * 3600 + s * 60, [[`10.40.${s}.1`, "445/tcp"], ["52.96.1.10", "443/tcp"]]));
  base.sort((x, y) => x.start - y.start || (x.entity < y.entity ? -1 : 1));
  await host.call("loadFiles", { purpose: "baseline", files: [textFile("sessions.json", JSON.stringify({ format_version: 2, session_params: paramsOf(host.cfg), sessions: base }))] });
  await host.call("buildBaseline", { mode: "replace" });
  await host.call("setConfig", { cfg: { intel_list: typedList(list) } });
  await host.call("loadFiles", { purpose: "live", files: [miniLive(extra, skip)] });
  return { host, openDb, backend };
}

// a backend that crashes at the commit of the live collection ("at": its compare-and-set throws) or right after it ("after":
// every write after it throws), as a tab closed or a disk full would leave the store
class CrashBackend extends MemoryBackend {
  constructor() { super(); this.crash = null; this.crashed = false; }
  guard() { if (this.crashed) throw new Error("crashed"); }
  async put(...a) { this.guard(); return super.put(...a); }
  async putMany(...a) { this.guard(); return super.putMany(...a); }
  async del(...a) { this.guard(); return super.del(...a); }
  async delPrefix(...a) { this.guard(); return super.delPrefix(...a); }
  async update(...a) { this.guard(); return super.update(...a); }
  async cas(key, ...rest) {
    this.guard();
    if (this.crash === "at" && key === "collection:live") { this.crashed = true; throw new Error("crashed"); }
    const ok = await super.cas(key, ...rest);
    if (this.crash === "after" && key === "collection:live" && ok) this.crashed = true;
    return ok;
  }
}

test("run_intel is written in detection's commit (WP8 crash consistency): a crash at the commit or right after it leaves the run and its contacts of one run", async () => {
  const backend = new CrashBackend();
  const { host, openDb } = await miniIntel("intel-crash", { backend });
  const r1 = (await host.call("detect", {})).run;
  assert.deepEqual(host.runIntel.contacts.map((c) => `${c.src}>${c.dst}`), ["10.30.0.5>185.220.101.47"]);
  const reopen = async () => {
    backend.crash = null; backend.crashed = false;
    const C = new EngineHost(() => {}, { openDb });
    await C.call("init", { dbName: "intel-crash" });
    return C;
  };
  // a second load with another contact (the contact-only source), analysed with a crash at the commit: the first run stays,
  // with its own contacts
  await host.call("loadFiles", { purpose: "live", files: [miniLive([...MINI_C2, ...MINI_ONLY])] });
  backend.crash = "at";
  await assert.rejects(host.call("detect", {}), /crashed/);
  let C = await reopen();
  assert.equal(C.run.at, r1.at);
  assert.ok(C.runIntel, "the first run's contacts are still read with it");
  assert.equal(C.runIntel.at, r1.at);
  assert.deepEqual(C.runIntel.contacts.map((c) => `${c.src}>${c.dst}`), ["10.30.0.5>185.220.101.47"]);
  // the same, crashing right after the commit: the second run, with its contacts
  const H = await reopen();
  await H.call("loadFiles", { purpose: "live", files: [miniLive([...MINI_C2, ...MINI_ONLY])] });
  backend.crash = "after";
  try { await H.call("detect", {}); } catch { /* a write after the commit (the campaign history) may fail: the run is stored */ }
  C = await reopen();
  assert.notEqual(C.run.at, r1.at);
  assert.ok(C.runIntel, "the second run's contacts are read with it");
  assert.equal(C.runIntel.at, C.run.at);
  assert.deepEqual(C.runIntel.contacts.map((c) => `${c.src}>${c.dst}`).sort(), ["10.30.0.5>185.220.101.47", "10.30.0.99>203.0.113.77"]);
  // and a re-score there uses them: the contact-only source is still found
  const re = (await C.call("detect", { rescore: true })).run;
  assert.deepEqual([re.intel.contacts.status, re.intel.counts.contact_only_sources], ["ok", 1]);
});

test("clear run drops the run's contacts and the intel caches (WP8 stale cache): a run held afterwards is re-scored without the cleared run's contacts", async () => {
  const { host } = await miniIntel("intel-clear", { extra: [...MINI_C2, ...MINI_ONLY] });
  await host.call("detect", {});
  await host.call("destinations", { kind: "dst" }); // fills the listed-address view
  assert.ok(host.runIntel && host.intelCache);
  await host.call("clear", { what: "run" });
  assert.equal(host.runIntel, null);
  assert.equal(host.intelCache, null);
  assert.equal(await host.db.getValue("run_intel"), undefined);
  // a 0.4.1 run held now (as another tab's, read again): re-scored, it has no contacts, never the cleared run's
  const fx = JSON.parse(readFileSync(new URL("./fixtures/run_041.json", import.meta.url), "utf8"));
  host.run = fx.run;
  host.runAggs = new Map(fx.run_aggs.map((a) => [a.session_id, a]));
  const re = (await host.call("detect", { rescore: true })).run;
  assert.deepEqual([re.intel.contacts.status, re.intel.contacts.reason, re.intel.contacts.rows, re.intel.counts.contact_only_sources], ["none", "not_stored", 0, 0]);
  assert.ok(!re.intel.hits.some((h) => h.peer === "10.30.0.99"));
});

test("a run stored by 0.4.1 (fixture) opens: Threat IPs, the session panel, Destinations and the CSV say – with the reason; a re-score gives it intel and no contacts", async () => {
  const fx = JSON.parse(readFileSync(new URL("./fixtures/run_041.json", import.meta.url), "utf8"));
  const backend = new MemoryBackend(), openDb = async () => new VectorDB(backend);
  const A = new EngineHost(() => {}, { openDb });
  await A.call("init", { dbName: "run041" });
  await A.call("loadFiles", { purpose: "baseline", files: [textFile("sessions.json", JSON.stringify({ format_version: 2, session_params: fx.session_params, sessions: fx.baseline_sessions }))] });
  await A.call("buildBaseline", { mode: "replace" });
  await A.call("setConfig", { cfg: { intel_list: typedList("185.220.101.47, feed-b\n45.77.12.9, feed-a") } });
  await A.db.setValue("run", fx.run);
  await A.db.setValue("run_aggs", fx.run_aggs);
  const B = new EngineHost(() => {}, { openDb });
  await B.call("init", { dbName: "run041" });
  assert.equal(B.run.at, fx.run.at);
  assert.equal(B.runIntel, null);
  assert.equal(B.run.intel, undefined);
  // every intel view: "–" with the reason, never "not listed"
  const sum = await B.call("threatSummary", {});
  assert.deepEqual(sum.tiles.intel, { value: null, reason: "before_050" });
  const rows = (await B.call("threatSources", { show: "all" })).rows;
  assert.ok(rows.length && rows.every((r) => r.intel.rank === -1 && !r.intel_cell));
  const sid = fx.run.results.find((r) => r.entity === "10.30.0.5" && r.types.length).session_id;
  // (the session panel's section, as rpc_sessionDetail computes it: the run's documents were not stored here)
  assert.deepEqual(sessionIntel(B.run, B.runAggs.get(sid)), { reason: "before_050" });
  const dst = await B.call("destinations", { kind: "dst" });
  assert.deepEqual(dst.intel, { on: false, reason: "before_050", coverage: null });
  assert.ok(dst.rows.every((r) => r.intel === null));
  assert.ok(!(await B.call("exportRun", { format: "csv" })).text.split("\n")[0].split(",").includes("intel"));
  // re-scored: intel from the stored sessions, no contacts (none were stored with it)
  const re = (await B.call("detect", { rescore: true })).run;
  assert.deepEqual([re.intel.contacts.status, re.intel.contacts.reason, re.intel.contacts.rows], ["none", "not_stored", 0]);
  assert.deepEqual(re.intel.hits.map((h) => [pairOf(h), h.window]).sort(), [["10.30.0.5>185.220.101.47", "analysed"], ["10.30.0.7>45.77.12.9", "analysed"]]);
  assert.deepEqual([B.runIntel.at, B.runIntel.contacts, B.runIntel.load.status, B.runIntel.load.reason], [re.at, [], "none", "not_stored"]);
  assert.equal((await B.call("threatSummary", {})).tiles.intel.coverage, "analysed");
  assert.equal((await B.call("sessionDetail", { sessionId: sid })).intel.lines[0].address, "185.220.101.47");
});

test("no intel status in run_warnings (WP8): the warnings and every anomaly's evidence quality are the same with intel on, off, or the built-in table disabled, and with the contacts partial (an entry added after the load) or none (a run stored without them, a 0.4.1 run)", async () => {
  const { host } = await miniIntel("intel-quality", { extra: [...MINI_C2, ...MINI_ONLY] });
  const runs = {};
  for (const [name, cfg] of [["on", { intel_builtin: true, intel_list: typedList() }], ["off", { intel_builtin: false, intel_list: [] }],
    ["builtin_off", { intel_builtin: false, intel_list: typedList() }],
    // an entry typed after the load: the contacts become partial (not_searched)
    ["partial", { intel_builtin: true, intel_list: typedList(`${TYPED_TEXT}\n198.51.100.250, late`) }]]) {
    await host.call("setConfig", { cfg });
    runs[name] = (await host.call("detect", { rescore: name !== "on" })).run;
  }
  assert.equal(runs.on.intel.hits.length, 2);
  assert.equal(runs.off.intel.status, "off");
  assert.ok(runs.builtin_off.intel.sources.find((s) => s.key === "builtin").status === "off" && runs.builtin_off.intel.hits.length === 2);
  assert.deepEqual([runs.partial.intel.contacts.status, runs.partial.intel.contacts.reason], ["partial", "not_searched"]);
  // the same run stored without its contacts (another tab's, or one whose run_intel was not kept): re-scored, contacts none
  await host.call("setConfig", { cfg: { intel_builtin: true, intel_list: typedList() } });
  await host.db.delValue("run_intel");
  const again = new EngineHost(() => {}, { openDb: host.openDb });
  await again.call("init", { dbName: "intel-quality" });
  assert.equal(again.runIntel, null);
  runs.none = (await again.call("detect", { rescore: true })).run;
  assert.deepEqual([runs.none.intel.contacts.status, runs.none.intel.contacts.reason], ["none", "not_stored"]);
  const quality = (run) => Object.fromEntries(run.anomalies.map((a) => [a.session_id, a.analysis.evidence_quality]));
  for (const name of ["off", "builtin_off", "partial", "none"]) {
    assert.deepEqual(runs[name].run_warnings, runs.on.run_warnings, name);
    assert.deepEqual(quality(runs[name]), quality(runs.on), name);
  }
  for (const run of Object.values(runs)) assert.ok(!JSON.stringify(run.run_warnings ?? []).match(/intel|listed|contact|lookup|searched|stored/i), JSON.stringify(run.run_warnings));
  // a run stored by 0.4.1 (fixture), re-scored with intel on (contacts none: not_stored) and off: the same warnings and
  // evidence quality
  const fx = JSON.parse(readFileSync(new URL("./fixtures/run_041.json", import.meta.url), "utf8"));
  const old = {};
  for (const [name, cfg] of [["on", { intel_builtin: true, intel_list: typedList("185.220.101.47, feed-b\n45.77.12.9, feed-a") }],
    ["off", { intel_builtin: false, intel_list: [] }]]) {
    const backend = new MemoryBackend(), openDb = async () => new VectorDB(backend);
    const A = new EngineHost(() => {}, { openDb });
    await A.call("init", { dbName: `quality041-${name}` });
    await A.call("loadFiles", { purpose: "baseline", files: [textFile("sessions.json", JSON.stringify({ format_version: 2, session_params: fx.session_params, sessions: fx.baseline_sessions }))] });
    await A.call("buildBaseline", { mode: "replace" });
    await A.call("setConfig", { cfg });
    await A.db.setValue("run", fx.run);
    await A.db.setValue("run_aggs", fx.run_aggs);
    const B = new EngineHost(() => {}, { openDb });
    await B.call("init", { dbName: `quality041-${name}` });
    old[name] = (await B.call("detect", { rescore: true })).run;
  }
  assert.deepEqual([old.on.intel.contacts.status, old.on.intel.contacts.reason, old.on.intel.hits.length], ["none", "not_stored", 2]);
  assert.equal(old.off.intel.status, "off");
  assert.deepEqual(old.on.run_warnings, old.off.run_warnings);
  assert.deepEqual(quality(old.on), quality(old.off));
  assert.ok(!JSON.stringify(old.on.run_warnings ?? []).match(/intel|listed|contact|lookup|searched|stored/i), JSON.stringify(old.on.run_warnings));
});

test("contact-only peers get their standing in the baseline (WP8 fix R1, spec 3.11): a baseline source IP with no session of its own is returning, others new; tile 3 counts them, also after a re-score", async () => {
  // 10.30.0.3 is a baseline source IP with no live session of its own; 10.30.0.99 (a known /24) and 10.77.0.9 (another
  // /24) were never in the baseline: each contacts 203.0.113.77 twice, outside any analysed session
  const only = ["10.30.0.3", "10.30.0.99", "10.77.0.9"].flatMap((ip, k) => [0, 1].map((i) => fgLine(MINI_DAY + 15 * 3600 + k * 300 + i * 30, ip, "203.0.113.77", 443)));
  const { host } = await miniIntel("intel-co-baseline", { extra: [...MINI_C2, ...only], skip: [3] });
  for (const rescore of [false, true]) {
    const { run } = await host.call("detect", { rescore });
    assert.equal(run.intel.counts.contact_only_sources, 3, `rescore ${rescore}`);
    const sb = run.source_baseline;
    assert.deepEqual([sb["10.30.0.3"]?.[0], sb["10.30.0.3"]?.[1]], [4, 1], "4 baseline sessions, a known /24");
    assert.deepEqual(sb["10.30.0.99"], [0, 1, null]);
    assert.deepEqual(sb["10.77.0.9"], [0, 0, null]);
    const rows = (await host.call("threatSources", { show: "all" })).rows;
    const cls = (ip) => { const r = rows.find((x) => x.ip === ip); return [r.contact_only, r.baseline?.class ?? null]; };
    assert.deepEqual(cls("10.30.0.3"), [true, "returning"]);
    assert.deepEqual(cls("10.30.0.99"), [true, "new_in_known_net"]);
    assert.deepEqual(cls("10.77.0.9"), [true, "new"]);
    assert.ok(rows.every((r) => r.baseline !== null), "every row has a Baseline class: none reads 'run made before 0.5.0'");
    const p = await host.call("threatSource", { ip: "10.30.0.3" });
    assert.equal(p.row.baseline.class, "returning");
    // tile 3: the two new contact-only peers; 11 analysed source IPs and 10.30.0.3 returning
    assert.deepEqual((await host.call("threatSummary", {})).tiles.new, { value: 2, new: 1, new_in_known_net: 1, returning: 12, thin_history: 0, out_of_scope: 0 });
  }
});

test("an analysed source IP logged in another spelling (upper case, uncompressed IPv6) is one Threat IPs row with its listed contact (WP8 fix R2): no phantom contact-only row, no false 'not listed'", async () => {
  const V6_LIST = "2001:db8::77, feed-v6";
  for (const spelling of ["FD00::5", "fd00:0:0:0:0:0:0:5"]) {
    const extra = Array.from({ length: 6 }, (_, i) => fgLine(MINI_DAY + 14 * 3600 + i * 30, spelling, "2001:db8::77", 443));
    const { host } = await miniIntel(`intel-v6-${spelling}`, { list: V6_LIST, extra });
    const { run } = await host.call("detect", {});
    // the engine keeps the hit's peer canonical and counts the source once
    assert.deepEqual(run.intel.hits.map((h) => [h.addr, h.peer, h.dir, h.usable]), [["2001:db8::77", "fd00::5", "out", true]], spelling);
    assert.equal(run.intel.counts.contact_only_sources, 0);
    assert.ok(Object.hasOwn(run.source_baseline, spelling) && !Object.hasOwn(run.source_baseline, "fd00::5"), JSON.stringify(Object.keys(run.source_baseline)));
    const rows = (await host.call("threatSources", { show: "all" })).rows.filter((r) => r.ip.includes(":"));
    assert.deepEqual(rows.map((r) => [r.ip, r.contact_only, r.sessions, r.intel.rank, r.intel.contacted, r.intel_cell?.listed.map((x) => x.addr)]),
      [[spelling, false, 1, 3, true, ["2001:db8::77"]]], spelling);
    const sum = await host.call("threatSummary", {});
    assert.deepEqual([sum.tiles.sources.value, sum.tiles.sources.contact_only, sum.tiles.intel.value], [13, 0, 1], spelling);
    // Show Intel lists it; its panel's hit names it as logged (and its Events in Search uses that spelling)
    assert.deepEqual((await host.call("threatSources", { show: "intel" })).rows.map((r) => r.ip), [spelling]);
    const p = await host.call("threatSource", { ip: spelling });
    assert.deepEqual(p.hits.map((h) => [h.addr, h.peer, h.label]), [["2001:db8::77", spelling, "your list (feed-v6)"]]);
    assert.ok(p.hits[0].spl.includes(spelling), p.hits[0].spl);
    // the second table: one source IP (flagged when its session was), and the strip's hit opens its row
    const flagged = run.anomalies.some((a) => a.entity === spelling) ? 1 : 0;
    const addr = (await host.call("threatAddresses", {})).rows.find((r) => r.address === "2001:db8::77");
    assert.deepEqual([addr.sources, addr.flagged_sources], [1, flagged], spelling);
    const strip = await host.call("threatAddress", { address: "2001:db8::77" });
    assert.deepEqual(strip.hits.map((h) => [h.peer, h.dir, h.window]), [[spelling, "out", "both"]], "the hit once, no analysed pair beside it");
    // the "contacted" chip keeps its row
    const chip = await host.call("threatSources", { show: "all", chips: [{ kind: "contacted", address: "2001:db8::77" }] });
    assert.deepEqual(chip.rows.map((r) => r.ip), [spelling]);
  }
});

test("a listed source IP that is ignored, shared or common is not counted as a listed source IP (WP8 fix R6): Threat IPs tile 7 counts usable listed sources, as the Overview tile (run.intel.counts)", async () => {
  // Sources: all (external source IPs analysed); 203.0.113.50 (listed, ignored) and 203.0.113.60 (listed) each reach 4 hosts on 22/tcp
  const backend = new MemoryBackend(), openDb = async () => new VectorDB(backend);
  const host = new EngineHost(() => {}, { openDb });
  await host.call("init", { dbName: "intel-listed-source" });
  await host.call("setConfig", { cfg: { sources: "all" } });
  const { aggAt } = await import("./_demo.mjs");
  const base = [];
  for (let d = 1; d <= 4; d++) for (let s = 1; s <= 12; s++) base.push(aggAt(`10.30.0.${s}`, MINI_DAY - d * 86400 + 9 * 3600 + s * 60, [[`10.40.${s}.1`, "445/tcp"], ["52.96.1.10", "443/tcp"]]));
  base.sort((x, y) => x.start - y.start || (x.entity < y.entity ? -1 : 1));
  await host.call("loadFiles", { purpose: "baseline", files: [textFile("sessions.json", JSON.stringify({ format_version: 2, session_params: paramsOf(host.cfg), sessions: base }))] });
  await host.call("buildBaseline", { mode: "replace" });
  await host.call("setConfig", { cfg: { intel_list: typedList("203.0.113.50, feed-x\n203.0.113.60, feed-y"), intel_ignore: parseIntelIgnore("203.0.113.50, our scanner").entries } });
  const extra = [];
  for (const [k, src] of ["203.0.113.50", "203.0.113.60"].entries()) {
    for (let i = 0; i < 8; i++) extra.push(fgLine(MINI_DAY + (11 + k) * 3600 + i * 20, src, `10.30.0.${1 + (i % 4)}`, 22));
  }
  await host.call("loadFiles", { purpose: "live", files: [miniLive(extra)] });
  const { run } = await host.call("detect", {});
  const hit = (addr) => run.intel.hits.filter((h) => h.addr === addr && h.dir === "in");
  assert.ok(hit("203.0.113.50").length && hit("203.0.113.50").every((h) => h.ignored && !h.usable));
  assert.ok(hit("203.0.113.60").length && hit("203.0.113.60").every((h) => h.usable));
  assert.equal(run.intel.counts.listed_sources, 1);
  const sum = await host.call("threatSummary", {});
  assert.equal(sum.tiles.intel.listed_sources, run.intel.counts.listed_sources, "tile 7 and the Overview tile give one number");
  const rows = (await host.call("threatSources", { show: "all" })).rows;
  const r50 = rows.find((r) => r.ip === "203.0.113.50"), r60 = rows.find((r) => r.ip === "203.0.113.60");
  assert.deepEqual([r50.intel.listed_source, r50.intel.rank], [false, 1], "ignored: listed, not usable");
  assert.deepEqual([r60.intel.listed_source, r60.intel.rank], [true, 3]);
});

test("run.intel.matched_over names parsed flows only when the whole load's contacts were matched (WP8 fix R5): a re-score of a run stored without its contacts says 0", async () => {
  const { host, openDb } = await miniIntel("intel-matched-over", { extra: [...MINI_C2, ...MINI_ONLY] });
  const { run } = await host.call("detect", {});
  assert.deepEqual([run.intel.contacts.status, run.intel.matched_over], ["ok", { flows: 12 * 12 + 6 + 2, session_files: false }]);
  const kept = (await host.call("detect", { rescore: true })).run;
  assert.deepEqual(kept.intel.matched_over, run.intel.matched_over, "a re-score with the stored contacts: the load's flows");
  await host.db.delValue("run_intel");
  const B = new EngineHost(() => {}, { openDb });
  await B.call("init", { dbName: "intel-matched-over" });
  const re = (await B.call("detect", { rescore: true })).run;
  assert.deepEqual([re.source.kind, re.source.flows], ["files", 152], "the run's source still names the load's flows");
  assert.deepEqual([re.intel.contacts.status, re.intel.contacts.reason, re.intel.matched_over], ["none", "not_stored", { flows: 0, session_files: false }]);
});

test("imports keep this browser's threat-intel lists (LOCAL_LISTS): the bundle's indicators and ignore entries are not imported, and the log says so", async () => {
  const { host: src } = await miniIntel("intel-import-src");
  const parts = decodeBundle((await src.call("exportBundle", {})).data);
  const theirs = typedList("198.51.100.77, their feed, 90"), theirIgnore = [{ entry: "45.77.12.9", reason: "theirs", expires: "" }];
  parts.meta.cfg = { ...parts.meta.cfg, intel_list: theirs, intel_ignore: theirIgnore, approved_sources: [], asset_roles: [] };
  const logs = [];
  const host = new EngineHost((e) => e.type === "log" && logs.push(e));
  await host.call("init", { dbName: "intel-import" });
  const mine = typedList("203.0.113.77, mine"), myIgnore = [{ entry: "185.220.101.47", reason: "mine", expires: "2027-01-01" }];
  await host.call("setConfig", { cfg: { intel_list: mine, intel_ignore: myIgnore, intel_min_weight: 3 } });
  await host.call("importBundle", { data: encodeBundle(parts) });
  assert.deepEqual([host.cfg.intel_list, host.cfg.intel_ignore], [mine, myIgnore]);
  assert.ok(logs.some((l) => l.level === "info" && /threat-intel lists \(your indicators, ignore\) were not imported/.test(l.message)
    && l.message.includes("Threat intelligence")), logs.map((l) => l.message).join(" | "));
  // a bundle with no intel lists of its own: nothing to say
  logs.length = 0;
  parts.meta.cfg = { ...parts.meta.cfg, intel_list: [], intel_ignore: [] };
  await host.call("importBundle", { data: encodeBundle(parts) });
  assert.deepEqual([host.cfg.intel_list, host.cfg.intel_ignore], [mine, myIgnore]);
  assert.ok(!logs.some((l) => /were not imported/.test(l.message)));
});

// ------------------------------------------------------------------ the contacts search of a live Splunk load (spec 3.4.1; WP9)
const CONTACT_FIELDS = ["src", "dst", "fp_dir", "fp_x", "service", "flows", "blocked", "sent", "rcvd", "first", "last", "fp_c", "fp_rn"];
/**
 * A stand-in for Splunk's answer to the contacts search: the rows a file load gets from the same flows (contactsFromFlows,
 * which test/spl.test.mjs proves equal to the search's own expressions), after the search's time cut when it has one; and
 * `extra` rows (a sentinel, say). Values as strings, as json_cols gives them.
 */
function contactsPage(spl, flows, cfg, extra = []) {
  const c = spl.match(/\| where t>=(-?[\d.]+) AND t<(-?[\d.]+)/);
  const fl = c ? flows.filter((f) => f.ts >= Number(c[1]) && f.ts < Number(c[2])) : flows;
  const rows = contactsFromFlows(fl, intelPrep(cfg).entries, cfg).rows;
  const n = [0, 0, 0, 0];
  const out = [...rows.map((r) => { const k = r.x * 2 + (r.dir === "out" ? 0 : 1); return { ...r, fp_dir: r.dir, fp_x: r.x, fp_c: k, fp_rn: ++n[k] }; }), ...extra];
  return { fields: CONTACT_FIELDS, columns: CONTACT_FIELDS.map((f) => out.map((r) => String(r[f]))) };
}

/**
 * A host whose Splunk holds a baseline (2026-12-11 to 13) and a live day (2026-12-14) of six workstations; on the live day
 * 10.10.1.3 reaches the typed 203.0.113.77 in its analysed session, 10.10.1.9 reaches it once (a session under min_flows:
 * not analysed) and 203.0.113.77 probes 10.10.1.5 (blocked). contacts(spl, ctx) answers the contacts search (default: the
 * page above); the edge jobs see the internal sources' flows of their time range.
 */
async function contactsHost(name, { contacts = null, settings = {}, cfg = {} } = {}) {
  const at = (s) => Date.parse(`${s}Z`) / 1000;
  const flowsFor = (src, start, n, dsts) => Array.from({ length: n }, (_, i) => {
    const [d, p, pr] = dsts[i % dsts.length];
    return { ts: start + i * 30, srcip: src, dstip: d, dstport: p, proto: pr, action: "accept", blocked: false, sentbyte: 100, rcvdbyte: 200, service: serviceOf(p, pr) };
  });
  const NORMAL = [["10.10.0.20", 445, 6], ["52.96.1.10", 443, 6]];
  const flows = [];
  for (const d of ["11", "12", "13", "14"]) for (let h = 1; h <= 6; h++) flows.push(...flowsFor(`10.10.1.${h}`, at(`2026-12-${d}T09:00:00`) + h * 60, 20, NORMAL));
  flows.push(...flowsFor("10.10.1.3", at("2026-12-14T09:04:15"), 2, [["203.0.113.77", 443, 6]]));
  flows.push(...flowsFor("10.10.1.9", at("2026-12-14T11:00:00"), 1, [["203.0.113.77", 443, 6]]));
  flows.push({ ...flowsFor("203.0.113.77", at("2026-12-14T12:00:00"), 1, [["10.10.1.5", 22, 6]])[0], action: "deny", blocked: true });
  flows.sort((a, b) => a.ts - b.ts);
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: name });
  const logs = [];
  host.emit = (e) => { if (e.type === "log") logs.push(e); };
  const jobs = [];
  let range = [at("2026-12-11T00:00:00"), at("2026-12-14T00:00:00")];
  const internal = (f) => f.srcip.startsWith("10.");
  host.splunk = {
    parseTimes: async () => range,
    run: async (spl, opts) => {
      const { earliest, latest, onPage } = opts;
      if (/sk_lo/.test(spl)) { onPage({ fields: ["sk_lo", "sk_hi", "n"], columns: [[-5], [5], [10]] }); return { sid: "P", results: 1, warnings: [], status: {} }; }
      if (/fp_out=/.test(spl)) {
        jobs.push({ kind: "contacts", spl, earliest, latest });
        if (contacts) return contacts(spl, { flows, cfg: host.cfg, opts, onPage });
        const page = contactsPage(spl, flows, host.cfg);
        onPage(page);
        return { sid: "C1", results: page.columns[0].length, warnings: [], status: { scanCount: 42, messages: [] } };
      }
      jobs.push({ kind: "edges", spl, earliest, latest });
      const sliced = earliest !== undefined && earliest !== "";
      const fl = flows.filter((f) => internal(f) && (!sliced || (f.ts >= Number(earliest) && f.ts < Number(latest))));
      onPage(edgePage(fl, host.cfg, spl));
      return { sid: `S${jobs.length}`, results: 1, warnings: [], status: { scanCount: 1000 } };
    },
  };
  await host.call("setConfig", { settings: { sliceEvents: 1e6, ...settings }, cfg: { intel_list: typedList("203.0.113.77, test feed, 80"), ...cfg } });
  await host.call("loadSplunk", { purpose: "baseline", earliest: "-3d@d", latest: "@d" });
  await host.call("buildBaseline", { mode: "replace" });
  range = [at("2026-12-14T00:00:00"), at("2026-12-15T00:00:00")];
  jobs.length = 0;
  return { host, jobs, logs, flows, E: range[0], L: range[1] };
}

test("WP9 contacts search: one job after the edge jobs of a live sliced load, over [E - skew, L + skew] cut to [E, L); its rows reach the run (whole load)", async () => {
  const { host, jobs, logs, E, L } = await contactsHost("t_contacts_ok");
  const baselineJobs = jobs.length;
  assert.equal(baselineJobs, 0, "a baseline load runs no contacts search");
  const ds = await host.call("loadSplunk", { purpose: "live", earliest: "2026-12-14T00:00:00", latest: "2026-12-15T00:00:00" });
  const kinds = jobs.map((j) => j.kind);
  assert.deepEqual([kinds.filter((k) => k === "contacts").length, kinds.at(-1)], [1, "contacts"], "one contacts job, after every edge job");
  const c = jobs.at(-1);
  assert.deepEqual([c.earliest, c.latest], [String(E - 5), String(L + 5)], "the slices' skew widens its _time range");
  assert.ok(c.spl.split("\n").includes(`| where t>=${E} AND t<${L}`), "the flows' own time is cut to the load's range");
  assert.ok(c.spl.startsWith("search `fortiprint_traffic`\n| search (srcip="), "no parser answer: the terms follow the base search");
  // the dataset: the rows, the Data tab's line, the source's range and key; nothing in the load's warnings or notes
  assert.deepEqual(host.datasets.live.contacts.rows.map((r) => `${r.dir} ${r.src}>${r.dst} ${r.service} ${r.flows}/${r.blocked}`),
    ["out 10.10.1.3>203.0.113.77 443/tcp 2/0", "out 10.10.1.9>203.0.113.77 443/tcp 1/0", "in 203.0.113.77>10.10.1.5 22/tcp 1/1"]);
  assert.deepEqual({ ...ds.contacts, seconds: 0 }, { status: "ok", reason: null, rows: 3, searched: 210, not_searched: {}, truncated: [], seconds: 0, events: 42, messages: [] });
  assert.match(splunkContactsLine(ds.source, ds.contacts), /^Contacts search: 3 rows for 210 listed addresses and ranges over the whole range \(\d+\.\d s\)$/);
  assert.deepEqual(ds.source.range, [E, L]);
  assert.match(ds.source.source_key, /^splunk:raw:[0-9a-f]{12}$/);
  assert.deepEqual([ds.source.warnings, ds.source.notes], [[], []]);
  assert.ok(logs.some((l) => /^Contacts search: 3 rows for 210 listed addresses and ranges/.test(l.message)));
  // the run: matched over the whole load; the contact-only host and the inbound probe come from the rows
  const run = (await host.call("detect", {})).run;
  const ci = run.intel.contacts;
  assert.deepEqual([ci.status, ci.rows, ci.searched.length, ci.search.mode, ci.search.events], ["ok", 3, 210, "raw", 42]);
  assert.deepEqual(run.intel.matched_over, { flows: 0, session_files: false }, "a Splunk load has no parsed-flow count");
  const hit = (peer, dir) => run.intel.hits.find((h) => h.addr === "203.0.113.77" && h.peer === peer && h.dir === dir);
  assert.deepEqual([hit("10.10.1.3", "out")?.window, hit("10.10.1.9", "out")?.window, hit("10.10.1.5", "in")?.window], ["both", "range", "range"]);
  assert.equal(intelCoverage(run.intel).partial, false);
  assert.ok(!(run.run_warnings || []).some((w) => /contact/i.test(w.text)), "the contacts search is never a run warning");
  assert.deepEqual(run.source.range, [E, L]);
  // a re-score matches the stored rows again, with the search's record
  const re = (await host.call("detect", { rescore: true })).run;
  assert.deepEqual([re.intel.contacts.status, re.intel.contacts.rows, re.intel.contacts.search.events], ["ok", 3, 42]);
  // an unsliced load (no range to resolve): the load's own earliest and latest, no cut
  jobs.length = 0;
  await host.call("loadSplunk", { purpose: "live" });
  const u = jobs.find((j) => j.kind === "contacts");
  assert.deepEqual([u.earliest, u.latest, /\| where t>=/.test(u.spl)], [undefined, undefined, false]);
  assert.equal(host.datasets.live.summary.source.range, undefined, "no resolved range");
});

test("WP9 contacts search: a failed job fails only the contacts (load and run succeed), DONE with errors keeps its rows, warnings and a cut class are partial", async () => {
  const { SplunkError } = await import("../src/splunk/rest.js");
  let mode = "failed";
  const { host, logs } = await contactsHost("t_contacts_fail", {
    contacts: (spl, { flows, cfg, onPage }) => {
      if (mode === "failed") throw new SplunkError("search failed: ERROR: Error in 'eval' command", { messages: ["ERROR: Error in 'eval' command"] });
      if (mode === "http403") throw new SplunkError("Splunk REST POST failed: HTTP 403", { status: 403 });
      const extra = mode === "truncated" ? [{ src: "198.51.100.1", dst: "10.10.1.1", fp_dir: "in", fp_x: 0, service: "22/tcp", flows: 1, blocked: 1, sent: 0,
        rcvd: 0, first: 1, last: 1, fp_c: 1, fp_rn: 5001 }] : [];
      onPage(contactsPage(spl, flows, cfg, extra));
      const messages = mode === "errors" ? [{ type: "ERROR", text: "Streamed search execute failed" }, { type: "WARN", text: "w" }]
        : mode === "warnings" ? [{ type: "INFO", text: "fine" }, { type: "WARN", text: "Search peer p1 is down" }] : [];
      return { sid: "C", results: 3, warnings: [], status: { scanCount: 7, messages } };
    },
  });
  const live = () => host.call("loadSplunk", { purpose: "live", earliest: "2026-12-14T00:00:00", latest: "2026-12-15T00:00:00" });
  let ds = await live();
  assert.deepEqual([ds.contacts.status, ds.contacts.reason, ds.contacts.rows], ["failed", "search_failed", 0]);
  assert.equal(splunkContactsLine(ds.source, ds.contacts), "Contacts search failed: listed addresses are matched in analysed sessions only "
    + "(the contacts search failed: search failed: ERROR: Error in 'eval' command)");
  assert.ok(logs.some((l) => l.level === "warn" && /^Contacts search failed: listed addresses are matched in analysed sessions only/.test(l.message)));
  assert.deepEqual([ds.sessions > 0, ds.source.warnings, ds.source.notes], [true, [], []], "the load itself succeeds");
  let run = (await host.call("detect", {})).run;
  assert.deepEqual([run.intel.contacts.status, run.intel.contacts.rows], ["failed", 0]);
  assert.equal(intelCoverage(run.intel).text,
    "Threat intel: the built-in list and your indicators were matched in analysed sessions only (the contacts search failed).");
  assert.ok(!(run.run_warnings || []).some((w) => /contact/i.test(w.text)));
  assert.ok(!run.intel.hits.some((h) => h.peer === "10.10.1.9"), "no whole-load row: the contact-only host is not known");
  mode = "http403";
  ds = await live();
  assert.deepEqual([ds.contacts.status, ds.contacts.reason], ["failed", "search_refused"]);
  // DONE with an ERROR message: failed, and the rows it returned are kept (a listing found is real)
  mode = "errors";
  ds = await live();
  assert.deepEqual([ds.contacts.status, ds.contacts.reason, ds.contacts.rows], ["failed", "search_errors", 3]);
  assert.match(splunkContactsLine(ds.source, ds.contacts), /ended with errors: ERROR: Streamed search execute failed\); the 3 rows it returned are shown$/);
  run = (await host.call("detect", {})).run;
  assert.deepEqual([run.intel.contacts.status, run.intel.hits.some((h) => h.peer === "10.10.1.9")], ["failed", true]);
  assert.equal(intelCoverage(run.intel).partial, true, "not the whole load");
  // WARN only: partial, rows kept
  mode = "warnings";
  ds = await live();
  assert.deepEqual([ds.contacts.status, ds.contacts.reason, ds.contacts.rows, ds.contacts.messages], ["partial", "warnings", 3, ["WARN: Search peer p1 is down"]]);
  assert.ok(splunkContactsLine(ds.source, ds.contacts).endsWith("; Splunk warned: WARN: Search peer p1 is down"));
  run = (await host.call("detect", {})).run;
  assert.ok(intelCoverage(run.intel).text.endsWith("(3 contact rows; Splunk warned about the contacts search)."), intelCoverage(run.intel).text);
  assert.ok(!(run.run_warnings || []).some((w) => /peer p1/.test(w.text)), "Splunk's warning on the contacts job is not a run warning");
  // a sentinel row past the inbound class's cap: partial, truncated, the sentinel dropped
  mode = "truncated";
  ds = await live();
  assert.deepEqual([ds.contacts.status, ds.contacts.reason, ds.contacts.truncated, ds.contacts.rows], ["partial", "truncated", [1], 3]);
  assert.match(splunkContactsLine(ds.source, ds.contacts), /; inbound rows cut at 5,000$/);
});

test("WP9 contacts search: off in Settings, or every intel source off, runs none; entries tstats cannot narrow are left out and named (contacts ok, IPv6 addresses in analysed sessions only), never counted as added later", async () => {
  const { host, jobs } = await contactsHost("t_contacts_off", { settings: { intelContacts: false } });
  let ds = await host.call("loadSplunk", { purpose: "live", earliest: "2026-12-14T00:00:00", latest: "2026-12-15T00:00:00" });
  assert.ok(!jobs.some((j) => j.kind === "contacts"));
  assert.deepEqual([ds.contacts.status, ds.contacts.reason], ["none", "contacts_off"]);
  assert.equal(splunkContactsLine(ds.source, ds.contacts), "Contacts search is off (Settings → Threat intelligence): listed addresses are matched in analysed sessions only");
  let run = (await host.call("detect", {})).run;
  assert.deepEqual([run.intel.contacts.status, run.intel.contacts.reason], ["none", "contacts_off"]);
  // every intel source off: nothing is searched
  await host.call("setConfig", { settings: { intelContacts: true }, cfg: { intel_builtin: false, intel_list: [] } });
  jobs.length = 0;
  ds = await host.call("loadSplunk", { purpose: "live", earliest: "2026-12-14T00:00:00", latest: "2026-12-15T00:00:00" });
  assert.deepEqual([jobs.some((j) => j.kind === "contacts"), ds.contacts.status, ds.contacts.reason], [false, "none", "intel_off"]);
  // tstats: the IPv6 entries (the built-in list's two and one typed) cannot be narrowed: left out, the rest searched; the
  // contacts stay ok (spec 3.7: partial is for a cut class or warnings) and the left-out entries are named
  await host.call("setConfig", { settings: { source: "tstats" }, cfg: { intel_builtin: true, intel_list: typedList("203.0.113.77, a\n2001:db8::77, b") } });
  jobs.length = 0;
  ds = await host.call("loadSplunk", { purpose: "live", earliest: "2026-12-14T00:00:00", latest: "2026-12-15T00:00:00" });
  const c = jobs.find((j) => j.kind === "contacts");
  assert.ok(c.spl.startsWith("| tstats ") && !c.spl.includes("2001:db8::77"));
  assert.deepEqual([ds.contacts.status, ds.contacts.reason, ds.contacts.searched, ds.contacts.not_searched], ["ok", null, 208, { not_narrowable: 3 }]);
  const lo = host.datasets.live.contacts.left_out;
  assert.deepEqual([Object.keys(lo), lo.not_narrowable.length, lo.not_narrowable.includes("2001:db8::77"), lo.not_narrowable.every((e) => e.includes(":"))],
    [["not_narrowable"], 3, true, true], "the left-out entries, per reason");
  assert.match(splunkContactsLine(ds.source, ds.contacts), /; 3 entries not searched: 3 not narrowable in this data source$/);
  run = (await host.call("detect", {})).run;
  assert.deepEqual([run.intel.contacts.status, run.intel.contacts.not_searched, run.intel.contacts.left_out_v], ["ok", { not_narrowable: 3 }, [6]],
    "not counted as added after the load");
  const cov = intelCoverage(run.intel);
  assert.ok(cov.partial && cov.text.includes("; 3 entries in analysed sessions only: not narrowable"), "the coverage line names them (and the Overview shows it)");
  // an IPv4 host has no IPv6 contacts: every analysed (IPv4) source is covered over the whole load; an IPv6 address is not
  const all = (await host.call("threatSources", { show: "all" })).rows;
  assert.ok(all.length >= 6 && all.every((r) => r.intel.coverage === "whole_load"), JSON.stringify(all.map((r) => [r.ip, r.intel.coverage])));
  assert.equal((await host.call("threatSummary", {})).tiles.intel.coverage, "whole_load");
  const quiet = run.results.find((r) => !r.types.length);
  assert.equal((await host.call("sessionDetail", { sessionId: quiet.session_id })).intel.coverage, "whole_load");
  assert.deepEqual(["10.10.1.3", "fd00::5", "FD00:0:0:0:0:0:0:5", "x"].map((a) => contactsCoverage(run.intel, a)), ["whole_load", "analysed", "analysed", "analysed"]);
  // an entry typed after the load is counted as such, beside the left-out ones (and makes the contacts partial: WP8)
  await host.call("setConfig", { cfg: { intel_list: typedList("203.0.113.77, a\n2001:db8::77, b\n198.51.100.8, c") } });
  run = (await host.call("detect", { rescore: true })).run;
  assert.deepEqual([run.intel.contacts.status, run.intel.contacts.not_searched], ["partial", { not_narrowable: 3, after_load: 1 }]);
  assert.equal(contactsCoverage(run.intel, "10.10.1.3"), "analysed");
});

test("WP9 fix R1: entries the search left out count only while they are on: the built-in list turned off before Analyse leaves the contacts ok and whole-load", async () => {
  const { host } = await contactsHost("t_contacts_r1");
  // tstats, the built-in list and one typed IPv4 address: the built-in list's two IPv6 entries are left out
  await host.call("setConfig", { settings: { source: "tstats" }, cfg: { intel_builtin: true, intel_list: typedList("203.0.113.77, a") } });
  const ds = await host.call("loadSplunk", { purpose: "live", earliest: "2026-12-14T00:00:00", latest: "2026-12-15T00:00:00" });
  assert.deepEqual([ds.contacts.status, ds.contacts.not_searched], ["ok", { not_narrowable: 2 }]);
  // the built-in list off before Analyse: nothing that is on was left out
  await host.call("setConfig", { cfg: { intel_builtin: false } });
  for (const rescore of [false, true]) {
    const run = (await host.call("detect", { rescore })).run;
    const ci = run.intel.contacts;
    assert.deepEqual([ci.status, ci.reason, ci.not_searched, ci.left_out_v, ci.searched], ["ok", null, {}, undefined, ["203.0.113.77"]], `rescore ${rescore}`);
    const cov = intelCoverage(run.intel);
    assert.deepEqual(cov, { partial: false, text: "Threat intel: your indicators were matched against all traffic of the loaded range (3 contact rows)." });
    const rows = (await host.call("threatSources", { show: "all" })).rows;
    assert.ok(rows.every((r) => r.intel.coverage === "whole_load"));
    assert.equal(contactsCoverage(run.intel, "fd00::5"), "whole_load", "no entry left out at all");
  }
  // on again: named again (the load's record keeps every left-out entry)
  await host.call("setConfig", { cfg: { intel_builtin: true } });
  const run = (await host.call("detect", { rescore: true })).run;
  assert.deepEqual([run.intel.contacts.status, run.intel.contacts.not_searched, run.intel.contacts.left_out_v], ["ok", { not_narrowable: 2 }, [6]]);
});

test("WP9 fix R1: a typed entry dropped for the search's length is named while it is on; deleted before a re-score, the contacts are whole-load again", async () => {
  const { host, jobs } = await contactsHost("t_contacts_long");
  // 500 of your indicators (the list's limit): 203.0.113.77, then 479 IPv6 addresses written out in full (eight groups),
  // then 20 IPv4 addresses, which the length cap drops first (from the end)
  const hex = (base, i) => (base + i).toString(16);
  const v6 = Array.from({ length: 479 }, (_, i) => `2001:db8:${[0x1000, 0xa000, 0xb000, 0xc000, 0xd000, 0xe000].map((b) => hex(b, i)).join(":")}, v6 ${i}`);
  const v4 = Array.from({ length: 20 }, (_, i) => `198.51.100.${i + 1}, v4 ${i}`);
  const text = ["203.0.113.77, a", ...v6, ...v4].join("\n");
  assert.equal(typedList(text).length, 500);
  await host.call("setConfig", { cfg: { intel_list: typedList(text) } });
  jobs.length = 0;
  const ds = await host.call("loadSplunk", { purpose: "live", earliest: "2026-12-14T00:00:00", latest: "2026-12-15T00:00:00" });
  const spl = jobs.find((j) => j.kind === "contacts").spl;
  assert.ok(new TextEncoder().encode(spl).length <= 131072);
  const tooLong = host.datasets.live.contacts.left_out.too_long;
  assert.deepEqual([ds.contacts.status, ds.contacts.not_searched.too_long, ds.contacts.not_searched.not_narrowable], ["ok", tooLong.length, undefined]);
  assert.ok(tooLong.length > 20 && v4.every((l) => tooLong.includes(l.split(",")[0])), "the IPv4 entries at the end went first");
  assert.ok(!spl.includes("198.51.100.20") && spl.includes("203.0.113.77"));
  let run = (await host.call("detect", {})).run;
  assert.deepEqual([run.intel.contacts.status, run.intel.contacts.not_searched, run.intel.contacts.left_out_v], ["ok", { too_long: tooLong.length }, [4, 6]]);
  assert.ok(intelCoverage(run.intel).text.includes(`; ${tooLong.length} entries in analysed sessions only: the contacts search would be too long`));
  // IPv4 entries were left out: an IPv4 host may have reached one outside its analysed sessions (Threat IPs, session panel)
  assert.ok((await host.call("threatSources", { show: "all" })).rows.every((r) => r.intel.coverage === "analysed"));
  const sid = run.results[0].session_id;
  assert.equal((await host.call("sessionDetail", { sessionId: sid })).intel.coverage, "analysed");
  // the IPv4 ones deleted: only IPv6 entries are left out, and IPv4 hosts are covered over the whole load
  await host.call("setConfig", { cfg: { intel_list: typedList(["203.0.113.77, a", ...v6].join("\n")) } });
  run = (await host.call("detect", { rescore: true })).run;
  assert.deepEqual([run.intel.contacts.status, run.intel.contacts.not_searched, run.intel.contacts.left_out_v], ["ok", { too_long: tooLong.length - 20 }, [6]]);
  assert.ok((await host.call("threatSources", { show: "all" })).rows.every((r) => r.intel.coverage === "whole_load"));
  assert.equal((await host.call("sessionDetail", { sessionId: sid })).intel.coverage, "whole_load");
  // every dropped one deleted: nothing that is on was left out
  const kept = ["203.0.113.77, a", ...v6.filter((l) => !tooLong.includes(l.split(",")[0]))];
  await host.call("setConfig", { cfg: { intel_list: typedList(kept.join("\n")) } });
  run = (await host.call("detect", { rescore: true })).run;
  assert.deepEqual([run.intel.contacts.status, run.intel.contacts.reason, run.intel.contacts.not_searched, run.intel.contacts.left_out_v], ["ok", null, {}, undefined]);
  assert.equal(intelCoverage(run.intel).partial, false);
});

test("WP9 fix R1: contactsFor counts left-out entries per reason while they are on; a development build's partial load (left_out a list) is ok again", () => {
  const prep = (list) => intelPrep(makeConfig({ intel_builtin: false, intel_list: typedList(list) }));
  const load = { status: "ok", reason: null, rows: [], truncated: [], searched: ["203.0.113.77"], not_searched: { not_narrowable: 1, too_long: 1 },
                 left_out: { not_narrowable: ["2001:db8::77"], too_long: ["198.51.100.8"] }, scope: null };
  let c = contactsFor(load, prep("203.0.113.77, a\n2001:db8::77, b\n198.51.100.8, c")).contacts;
  assert.deepEqual([c.status, c.not_searched, c.left_out, c.left_out_v], ["ok", { not_narrowable: 1, too_long: 1 }, load.left_out, [4, 6]]);
  c = contactsFor(load, prep("203.0.113.77, a\n2001:db8::77, b")).contacts;
  assert.deepEqual([c.status, c.not_searched, c.left_out_v], ["ok", { not_narrowable: 1 }, [6]]);
  c = contactsFor(load, prep("203.0.113.77, a")).contacts;
  assert.deepEqual([c.status, c.not_searched, c.left_out, c.left_out_v], ["ok", {}, undefined, []]);
  // an entry neither searched nor left out was added after the load
  c = contactsFor(load, prep("203.0.113.77, a\n192.0.2.9, d")).contacts;
  assert.deepEqual([c.status, c.reason, c.not_searched], ["partial", "not_searched", { after_load: 1 }]);
  // a load a development build stored: partial for its left-out entries alone, left_out a list
  const old = { ...load, status: "partial", reason: "not_searched", not_searched: { not_narrowable: 1 }, left_out: ["2001:db8::77"] };
  c = contactsFor(old, prep("203.0.113.77, a")).contacts;
  assert.deepEqual([c.status, c.reason, c.not_searched], ["ok", null, {}]);
  c = contactsFor(old, prep("203.0.113.77, a\n2001:db8::77, b")).contacts;
  assert.deepEqual([c.status, c.not_searched, c.left_out_v], ["ok", { not_narrowable: 1 }, [6]]);
});

test("WP9 contacts search: Cancel while it runs stops its job and the load (no dataset is kept)", async () => {
  let saw = null;
  const { host } = await contactsHost("t_contacts_cancel", {
    contacts: (spl, { opts }) => new Promise((resolve, reject) => {
      saw = "running";
      opts.signal.addEventListener("abort", () => { saw = "aborted"; reject(new DOMException("aborted", "AbortError")); }, { once: true });
    }),
  });
  const before = host.datasets.live;
  const p = host.call("loadSplunk", { purpose: "live", earliest: "2026-12-14T00:00:00", latest: "2026-12-15T00:00:00" });
  while (saw !== "running") await new Promise((r) => setTimeout(r, 5));
  host.cancel();
  await assert.rejects(p, { name: "AbortError" });
  assert.equal(saw, "aborted", "the contacts job saw the cancel");
  assert.equal(host.datasets.live, before, "no live dataset from a cancelled load");
  assert.equal(host.busy, null);
});
