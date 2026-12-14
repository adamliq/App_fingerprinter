#!/usr/bin/env node
// Time the in-browser engine (the same EngineHost the Web Worker runs) at scale.
//
//   node --max-old-space-size=12000 stress/engine_bench.mjs \
//       --baseline rows_d1.json,rows_d2.json   (SPL edge rows saved by spl_bench --rows)
//       --live rows_live.json [--truth truth.json]
//   or  --baseline-logs d1.log.gz,d2.log.gz --live-logs live.log.gz  (parsed + sessionized here)
//
// Prints one JSON object: per-stage wall time and heap, store size, detection
// counts and (with --truth) which planted hosts were found. Storage is the
// in-memory backend here; IndexedDB timings come from the browser run.
import { readFileSync, createReadStream } from "node:fs";
import { createGunzip } from "node:zlib";
import { createInterface } from "node:readline";
import { parseArgs } from "node:util";
import { EngineHost } from "../src/worker/host.js";
import { EdgeRowAssembler } from "../src/splunk/rows.js";
import { makeConfig, parseLine, sessionize, aggregate, NetClassifier } from "../src/engine/index.js";

const { values: o } = parseArgs({ options: {
  baseline: { type: "string" }, live: { type: "string" }, "baseline-logs": { type: "string" }, "live-logs": { type: "string" },
  truth: { type: "string" }, tune: { type: "boolean", default: false }, anomalies: { type: "string" },
} });
const cfg = makeConfig({});
const mb = (b) => Math.round(b / 1048576);
const mem = () => { const m = process.memoryUsage(); return { heap_mb: mb(m.heapUsed), array_buffers_mb: mb(m.arrayBuffers), rss_mb: mb(m.rss) }; };
const report = { stages: {} };
async function stage(name, fn) {
  globalThis.gc?.();
  const t = performance.now();
  const r = await fn();
  report.stages[name] = { s: Number(((performance.now() - t) / 1000).toFixed(2)), ...mem() };
  console.error(`${name}: ${report.stages[name].s}s`, JSON.stringify(mem()));
  return r;
}

function aggsFromRows(files) {
  const asm = new EdgeRowAssembler(cfg);
  const pre = [];
  for (const f of files) {
    const x = JSON.parse(readFileSync(f, "utf8"));
    if (x[0]?.edges) pre.push(...x); else asm.addAll(x); // SessionAggs (spl_bench --sliced --rows) or edge rows
  }
  const aggs = [...asm.aggs(), ...pre].sort((a, b) => a.start - b.start || (a.entity < b.entity ? -1 : a.entity > b.entity ? 1 : 0));
  return { aggs, rows: asm.rows + pre.reduce((a, s) => a + s.edges.length, 0) };
}
async function aggsFromLogs(files) {
  const nets = new NetClassifier(cfg.internal_nets);
  const out = [];
  let lines = 0;
  for (const f of files) { // one file = one day, sessionized on its own
    const flows = [];
    const rl = createInterface({ input: f.endsWith(".gz") ? createReadStream(f).pipe(createGunzip()) : createReadStream(f), crlfDelay: Infinity });
    for await (const line of rl) { lines++; const fl = line && parseLine(line); if (fl) flows.push(fl); }
    for (const s of sessionize(flows, cfg)) out.push(aggregate(s, cfg, nets));
    console.error(`  ${f}: ${flows.length} flows -> ${out.length} sessions so far`);
  }
  out.sort((a, b) => a.start - b.start || (a.entity < b.entity ? -1 : a.entity > b.entity ? 1 : 0));
  return { aggs: out, rows: lines };
}
const list = (s) => (s ? s.split(",").filter(Boolean) : []);
const dataset = (aggs, rows, kind) => ({ aggs, summary: { sessions: aggs.length, hosts: new Set(aggs.map((a) => a.entity)).size,
  from: aggs[0]?.start, to: aggs.at(-1)?.start, source: { kind, rows } } });

const host = new EngineHost(() => {});
await host.call("init", { dbName: "bench" });

const base = await stage("baseline_ingest", () => (o.baseline ? aggsFromRows(list(o.baseline)) : aggsFromLogs(list(o["baseline-logs"]))));
const edges = base.aggs.reduce((a, s) => a + s.edges.length, 0);
report.baseline = { sessions: base.aggs.length, hosts: new Set(base.aggs.map((a) => a.entity)).size, edge_rows: edges, input_rows: base.rows };
host.datasets.baseline = dataset(base.aggs, base.rows, "bench");
await stage("baseline_build", () => host.call("buildBaseline", { mode: "replace" }));
const vs = await host.call("vdbStats", {});
{ const { posting_hist, top_dims, ...st } = vs.baseline; report.store = Object.fromEntries(Object.entries(st).filter(([, v]) => typeof v !== "object")); }
if (o.tune) {
  const t = await stage("tune", () => host.call("tune", { apply: true }));
  report.tune = { sampled: t.sampled, outlier: t.suggested_outlier_threshold, cluster: t.suggested_cluster_threshold };
}

const live = await stage("live_ingest", () => (o.live ? aggsFromRows(list(o.live)) : aggsFromLogs(list(o["live-logs"]))));
report.live = { sessions: live.aggs.length, hosts: new Set(live.aggs.map((a) => a.entity)).size };
host.datasets.live = dataset(live.aggs, live.rows, "bench");
const phases = {};
host.emit = (e) => { if (e.type === "progress" && e.op === "detect") { const p = e.phase || "?"; phases[p] ??= performance.now(); } };
const t0 = performance.now();
const { summary, run } = await stage("detect", () => host.call("detect", { learn: false }));
const marks = Object.entries(phases).sort((a, b) => a[1] - b[1]);
report.detect_phases = Object.fromEntries(marks.map(([p, t], i) => [p, Number((((marks[i + 1]?.[1] ?? performance.now()) - t) / 1000).toFixed(2))]));
report.detect_phases.startup = Number(((marks[0]?.[1] ?? t0) - t0) / 1000).toFixed(2);
host.emit = () => {};
report.detection = { anomalies: summary.anomalies, outliers: summary.outliers, clusters: summary.clusters, hosts: summary.hosts,
  rate: Number((summary.anomalies / Math.max(1, summary.sessions)).toFixed(4)), thresholds: run.thresholds };
if (o.truth) {
  const truth = JSON.parse(readFileSync(o.truth, "utf8"));
  const by = new Map();
  for (const a of run.anomalies) by.set(a.entity, [...(by.get(a.entity) || []), `${a.types.join("+")}@${new Date(a.start * 1000).toISOString().slice(11, 16)}`]);
  report.truth = truth.attacks.map((a) => ({ name: a.name, found: a.hosts.map((h) => (by.get(h) ? `${h} ${by.get(h).join(" ")}` : `${h} MISSED`)) }));
}

if (o.anomalies) { // one line per flagged session, for false-positive analysis
  const { writeFileSync } = await import("node:fs");
  writeFileSync(o.anomalies, run.anomalies.map((a) => JSON.stringify({ entity: a.entity, start: a.start, types: a.types,
    nn: a.nn_score, own: a.own_history_score, cluster: a.cluster?.id ?? a.cluster ?? null, signals: a.signals })).join("\n") + "\n");
}

// interactive calls the UI makes after a run
const top = run.anomalies[0] || run.results[0];
const lat = async (name, fn, n = 20) => { const t = performance.now(); for (let i = 0; i < n; i++) await fn(i); report.latency_ms ??= {}; report.latency_ms[name] = Number(((performance.now() - t) / n).toFixed(2)); };
const sids = run.results.slice(0, 20).map((r) => r.session_id);
await lat("sessionDetail", (i) => host.call("sessionDetail", { sessionId: sids[i % sids.length] }));
await lat("query_k10", (i) => host.call("query", { sessionId: sids[i % sids.length], k: 10 }));
await lat("query_k10_other_hosts", (i) => host.call("query", { sessionId: sids[i % sids.length], k: 10, excludeEntity: run.results[i % sids.length].entity }));
await stage("graph_anomalies", () => host.call("graph", { scope: "anomalies", layout: "columns" }));
const g = await stage("graph_all_capped", () => host.call("graph", { scope: "all", layout: "force", iterations: 100 }));
report.graph_all = { nodes: g.nodes.length, edges: g.edges.length };
await stage("map_pca", () => host.call("embeddingMap", { method: "pca" }));
await stage("map_umap", () => host.call("embeddingMap", { method: "umap" }));
const bundle = await stage("export_bundle", () => host.call("exportBundle", {}));
report.bundle_mb = Number((bundle.bytes / 1048576).toFixed(1));
const h2 = new EngineHost(() => {});
await h2.call("init", { dbName: "bench2" });
await stage("import_bundle", () => h2.call("importBundle", { data: bundle.data }));
console.log(JSON.stringify(report, null, 1));
