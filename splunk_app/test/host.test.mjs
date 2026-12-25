import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { execFileSync } from "node:child_process";
import { EngineHost, parseCsvRows, runWarningsOf, destinationRows, destinationFilter, percentileStats, featurePercentiles } from "../src/worker/host.js";
import { buildEdgesSpl, buildSkewSpl, buildRawEventsSpl, validateSource, dataModelParts, dmFilterWarnings, parseHosts, hostPushdown, hostPushdownNote } from "../src/splunk/spl.js";
import { SplunkClient } from "../src/splunk/rest.js";
import { EdgeRowAssembler } from "../src/splunk/rows.js";
import { makeConfig } from "../src/engine/config.js";
import { sessionize, serviceOf, ProfileStore, edgeSequence, aggregate, fingerprintAgg, annotateAnomaly, heuristicAnalysis } from "../src/engine/index.js";
import { VectorDB } from "../src/vdb/db.js";
import { SparseVectorStore } from "../src/vdb/sparse.js";
import { encodeBundle, decodeBundle, cleanBaselineInfo, cleanTune, cleanDispositions, mergeDispositions, PERCENTILE_FEATURES } from "../src/worker/formats.js";
import { MemoryBackend } from "../src/vdb/storage.js";
import { demoDir } from "./_demo.mjs";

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
  host.cfg = { ...host.cfg, approved_sources: mine };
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
  // with the session cap (on by default) the window test sits in the eval that sets s_start
  assert.ok(spl.includes("| eval s_start=if(fp_b-fp_a>=0, fp_fm, fp_a), inw=1,".replace("fp_fm", "fp_m")) && !spl.includes("t-s_start<="));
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
  // search-head cost: few per-flow evals; the service name is built on aggregated rows only
  const firstStats = lines.findIndex((l) => l.startsWith("| stats"));
  assert.ok(lines.slice(0, firstStats).filter((l) => l.startsWith("| eval")).length <= 4);
  assert.ok(lines.findIndex((l) => l.includes("service=if(")) > firstStats);
  assert.equal(lines.filter((l) => l.startsWith("| rex")).length, 1);
  // time slices keep only the sessions that start inside the slice
  const sl = buildEdgesSpl(makeConfig({}), { starts: [1000, 4600] });
  assert.ok(sl.includes("AND s_start>=1000 AND s_start<4600"));
  // a slice's job (tRange) also returns the session's last flow, in the window or after it; other searches do not
  const sj = buildEdgesSpl(makeConfig({}), { starts: [1000, 4600], tRange: [-800, 5500] }).split("\n");
  assert.ok(sj.includes("| eventstats sum(in_n) as s_flows sum(out_n) as truncated max(in_last) as s_end max(burst) as burst max(last) as s_last by src s_start"));
  assert.equal(sj.at(-1), "| table src s_start s_end s_flows truncated burst dst service flows blocked sent rcvd first last iv_mean iv_cv s_last");
  assert.ok(!sl.includes("s_last") && !spl.includes("s_last"));

  // the session cap: cap off is the SPL of 0.3.0, line for line
  const fixture = (n) => readFileSync(resolve(import.meta.dirname, "fixtures", n), "utf8");
  assert.equal(buildEdgesSpl(makeConfig({ session_cap: 0 })) + "\n", fixture("edges_spl_cap0.txt"));
  // cap on: the grid bucket, the first flow of each (activity, bucket) group, and the temporary fields
  // dropped before anything buffers rows
  const capped = buildEdgesSpl(makeConfig());
  const cl = capped.split("\n");
  assert.ok(capped.includes("fp_b=floor(t/86400)*86400"));
  assert.ok(cl.includes("| streamstats min(t) as fp_m by src fp_a fp_b"));
  assert.equal(cl[cl.findIndex((l) => l.startsWith("| appendpipe")) - 1], "| fields - prev_t s0 fp_a fp_b fp_m e_prev e_a e_b");
  assert.ok(buildEdgesSpl(makeConfig({ session_cap: 21600 })).includes("fp_b=floor(t/21600)*21600"));
  // snapshot of the whole cap-on search: a change to the emitted string must be deliberate (the emulator
  // test in engine.test.mjs checks a transcription of it, not the string)
  assert.equal(capped + "\n", fixture("edges_spl_cap86400.txt"));
  const cStats = cl.findIndex((l) => l.startsWith("| stats"));
  assert.ok(cl.slice(0, cStats).filter((l) => l.startsWith("| eval")).length <= 4, "still four per-flow evals");
  assert.ok(cl.findIndex((l) => l.includes("fields - _*")) < cl.findIndex((l) => /^\| (sort|streamstats|eventstats|appendpipe)/.test(l)));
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
// sessions of its slice; with s_last, the session's last flow in or after the window, when the SPL asks for it.
const EDGE_FIELDS = ["src", "s_start", "s_end", "s_flows", "truncated", "burst", "dst", "service", "flows", "blocked", "sent", "rcvd", "first",
  "last", "iv_mean", "iv_cv"];
function edgePage(flows, cfg, spl) {
  const m = spl.match(/s_start>=(-?[\d.]+) AND s_start<(-?[\d.]+)/), c = spl.match(/\| where t>=(-?[\d.]+) AND t<(-?[\d.]+)/);
  const fl = c ? flows.filter((f) => f.ts >= Number(c[1]) && f.ts < Number(c[2])) : flows;
  const starts = new Map(); // each source's session starts, however few flows: a session ends where the next one starts
  for (const x of sessionize(fl, makeConfig({ ...cfg, min_flows: 1 }))) starts.set(x.entity, [...(starts.get(x.entity) || []), x.start]);
  const withLast = / s_last$/.test(spl), fields = withLast ? [...EDGE_FIELDS, "s_last"] : EDGE_FIELDS, rows = [];
  for (const x of sessionize(fl, cfg)) {
    if (m && !(x.start >= Number(m[1]) && x.start < Number(m[2]))) continue;
    const next = starts.get(x.entity).find((t) => t > x.start) ?? Infinity;
    const s_last = fl.reduce((l, f) => (f.srcip === x.entity && f.ts >= x.start && f.ts < next ? Math.max(l, f.ts) : l), -Infinity);
    const a = aggregate(x, cfg);
    for (const e of a.edges) rows.push({ ...e, src: a.entity, s_start: a.start, s_end: a.end, s_flows: a.flows, truncated: a.truncated, burst: a.burst, s_last });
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
  assert.deepEqual(sent.map((a) => back.get(a.session_id).truncated_open), [true, undefined, "yes"]);
  assert.deepEqual(sent.map((a) => JSON.parse(JSON.stringify(back.get(a.session_id)))), sent);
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
  assert.match(r.summary.warnings[0], /^The baseline holds sessions from only 10\.1\.1\.1, 10\.1\.1\.2 \(2 hosts\)\. .* external peers look rare/);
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
  // an unfiltered load does not ask
  parsed = 0;
  await host.call("loadSplunk", { purpose: "live", earliest: "-1d", latest: "now" });
  assert.equal(parsed, 0);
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
    ["The baseline holds sessions from only 10.10.1.5 (1 host)."]), [
    { severity: "major", text: "The Splunk search may be incomplete: peer idx2 did not answer" },
    { severity: "minor", text: "12 rows skipped" },
    { severity: "minor", text: "The baseline holds sessions from only 10.10.1.5 (1 host)." },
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
  host.cfg = { ...host.cfg, approved_sources: [{ cidr: "10.10.1.23/32", purpose: "red team", owner: "SecOps", expires: "" }],
               asset_roles: [{ cidr: "10.10.1.0/24", role: "workstation" }] };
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
    + "execution_reasons,evidence_quality,impact,ai_involvement,disposition,disposition_note,signals");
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
    disposition: "true_positive", disposition_note: "EDR: =cmd, \"quoted\"", signals: row(s23).signals,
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
  host.dispositions["10.9.9.9@20261201T000000Z"] = { label: "unknown", note: "", at: 1, entity: "10.9.9.9", start: 0, level: null, exec_class: null, patterns: [], types: [] };
  assert.deepEqual(Object.keys(JSON.parse((await host.call("exportRun", { format: "json" })).text).dispositions), [s23], "other runs' sessions are left out");

  // bundles carry every disposition; an import merges them, the newer entry winning for a session in both
  const { data } = await host.call("exportBundle", {});
  const meta = decodeBundle(data).meta;
  assert.deepEqual(Object.keys(meta.dispositions).sort(), ["10.9.9.9@20261201T000000Z", s23].sort());
  const logs = [];
  const other = new EngineHost((e) => e.type === "log" && logs.push(e));
  await other.call("init", { dbName: "export-other" });
  other.dispositions = {
    [s23]: { ...meta.dispositions[s23], label: "false_positive", at: meta.dispositions[s23].at + 1000 }, // newer here: kept
    "10.9.9.9@20261201T000000Z": { ...meta.dispositions["10.9.9.9@20261201T000000Z"], label: "expected", at: 0 }, // older here: replaced
  };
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
