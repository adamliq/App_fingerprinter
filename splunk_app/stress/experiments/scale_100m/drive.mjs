#!/usr/bin/env node
// Scale driver for FortiPrint's EngineHost (the class the Web Worker runs).
//
//   node --expose-gc --max-old-space-size=4096 drive.mjs --replicas 3 --mode replace --out r3.json
//
// Baseline = d02..d06 (20k-host fleet, ~42.4k sessions/day) replicated R times as
// distinct "sites": replica r shifts the second octet of every 10.x address
// (entity, session_id, internal edge destination) by 50*r, so the vector store,
// host profiles and peer tables grow as a fleet R times as large would.
// Storage backend: "disk" (browser-like - docs and big values leave the JS heap as
// they would into IndexedDB; docs go deflated to a temp file so exportBundle can
// still read them back) or "memory" (the stock MemoryBackend, everything in heap).
// The partial report is rewritten after every stage, so an OOM still leaves data.
import { readFileSync, writeFileSync, openSync, writeSync, readSync, closeSync, unlinkSync } from "node:fs";
import { deflateRawSync, inflateRawSync } from "node:zlib";
import { parseArgs } from "node:util";
import v8 from "node:v8";
import os from "node:os";
import { EngineHost } from "../../../src/worker/host.js";
import { VectorDB } from "../../../src/vdb/db.js";
import { MemoryBackend } from "../../../src/vdb/storage.js";

const { values: o } = parseArgs({ options: {
  replicas: { type: "string", default: "1" }, mode: { type: "string", default: "replace" },
  backend: { type: "string", default: "disk" }, live: { type: "string", default: "2000" },
  "live-file": { type: "string", default: `${process.env.FP_DATA || "big"}/d07.json` },
  days: { type: "string", default: "02,03,04,05,06" }, out: { type: "string" },
  export: { type: "boolean", default: true }, tmp: { type: "string", default: os.tmpdir() },
} });
const R = Number(o.replicas), DAYS = o.days.split(",").map((d) => `${process.env.FP_DATA || "big"}/d${d}.json`);
const MB = (b) => Math.round(b / 1048576);
const report = { args: o, node: process.version, heap_limit_mb: MB(v8.getHeapStatistics().heap_size_limit),
  loadavg_start: os.loadavg(), stages: {}, probes: {}, status: "running" };
const save = () => { if (o.out) writeFileSync(o.out, JSON.stringify(report, null, 1)); };
let probeMs = 0;       // time spent in measurement GCs (excluded from stage times)
let peakHeapUsed = 0;  // max heapUsed seen at any sample (includes not-yet-collected garbage)
const sample = () => { const h = process.memoryUsage().heapUsed; if (h > peakHeapUsed) peakHeapUsed = h; };
const sampler = setInterval(sample, 100); sampler.unref();
/** Full GC, then memory: the live set at this point. */
function probe(name) {
  sample();
  const t = performance.now();
  globalThis.gc();
  const m = process.memoryUsage();
  const gcMs = performance.now() - t;
  probeMs += gcMs;
  report.probes[name] = { live_heap_mb: MB(m.heapUsed), heap_total_mb: MB(m.heapTotal), array_buffers_mb: MB(m.arrayBuffers),
    rss_mb: MB(m.rss), peak_heap_used_mb_so_far: MB(peakHeapUsed), gc_ms: Math.round(gcMs) };
  console.error(`probe ${name}:`, JSON.stringify(report.probes[name]));
  save();
  return m;
}
async function stage(name, fn) {
  const p0 = probeMs, t = performance.now();
  const r = await fn();
  const s = (performance.now() - t - (probeMs - p0)) / 1000;
  report.stages[name] = { s: Number(s.toFixed(2)) };
  console.error(`${name}: ${report.stages[name].s}s`);
  save();
  return r;
}

// ------------------------------------------------------------ browser-like backend
// Approximate JSON size of a value without building the string (big values such as
// the host profiles at 1M sessions would exceed V8's max string length).
function jsonSize(v) {
  if (v === null || v === undefined) return 4;
  switch (typeof v) {
    case "string": return v.length + 2;
    case "number": return String(v).length;
    case "boolean": return v ? 4 : 5;
    case "object": {
      if (ArrayBuffer.isView(v)) return v.byteLength;
      if (v instanceof ArrayBuffer) return v.byteLength;
      let s = 2;
      if (Array.isArray(v)) { for (const x of v) s += jsonSize(x) + 1; return s; }
      for (const k in v) s += k.length + 3 + jsonSize(v[k]) + 1;
      return s;
    }
    default: return 0;
  }
}
const KEEP_KV = new Set(["value:config", "value:baseline_info", "value:tune"]);
class DiskBackend {
  constructor(path) {
    this.kind = "disk-sim"; this.path = path;
    this.fd = openSync(path, "w+"); this.pos = 0;
    this.kv = new Map(); this.kvBytes = new Map(); this.blobBytes = new Map();
    this.docIdx = new Map(); this.offs = new Float64Array(1 << 16); this.lens = new Uint32Array(1 << 16); this.raw = new Uint32Array(1 << 16); this.nd = 0;
    this.docRawLive = 0; this.ms = 0; // time spent here (IndexedDB work in a browser)
  }
  async open() { return this; }
  _grow() {
    if (this.nd < this.offs.length) return;
    const g = (a) => { const b = new a.constructor(a.length * 2); b.set(a); return b; };
    this.offs = g(this.offs); this.lens = g(this.lens); this.raw = g(this.raw);
  }
  _putDoc(key, doc) {
    const s = JSON.stringify(doc);
    const z = deflateRawSync(Buffer.from(s), { level: 1 });
    this._delDoc(key);
    this._grow();
    const i = this.nd++;
    this.offs[i] = this.pos; this.lens[i] = z.length; this.raw[i] = Buffer.byteLength(s) + 1; // NDJSON line
    writeSync(this.fd, z, 0, z.length, this.pos); this.pos += z.length;
    this.docIdx.set(key, i); this.docRawLive += this.raw[i];
  }
  _getDoc(key) {
    const i = this.docIdx.get(key);
    if (i === undefined) return undefined;
    const b = Buffer.allocUnsafe(this.lens[i]);
    readSync(this.fd, b, 0, b.length, this.offs[i]);
    return JSON.parse(inflateRawSync(b).toString());
  }
  _delDoc(key) { const i = this.docIdx.get(key); if (i !== undefined) { this.docRawLive -= this.raw[i]; this.docIdx.delete(key); } }
  _putKv(key, value) {
    if (key.startsWith("collection:")) {
      const { header, ...m } = value;
      this.kv.set(key, { ...m, header: { name: header.name, alive: header.alive, dim: header.dim } });
      this.kvBytes.set(key, jsonSize(header));
    } else {
      if (KEEP_KV.has(key)) this.kv.set(key, value); else this.kv.delete(key);
      this.kvBytes.set(key, jsonSize(value));
    }
  }
  async get(store, key) { return store === "docs" ? this._getDoc(key) : store === "kv" ? this.kv.get(key) : undefined; }
  async put(store, key, value) {
    const t = performance.now();
    if (store === "docs") this._putDoc(key, value);
    else if (store === "blobs") this.blobBytes.set(key, value.byteLength);
    else this._putKv(key, value);
    this.ms += performance.now() - t;
  }
  async putMany(store, entries) { for (const [k, v] of entries) await this.put(store, k, v); }
  async del(store, key) {
    if (store === "docs") this._delDoc(key);
    else if (store === "blobs") this.blobBytes.delete(key);
    else { this.kv.delete(key); this.kvBytes.delete(key); }
  }
  async delPrefix(store, prefix) {
    const m = store === "docs" ? this.docIdx : store === "blobs" ? this.blobBytes : this.kvBytes;
    for (const k of [...m.keys()]) if (k.startsWith(prefix)) await this.del(store, k);
  }
  async keys(store, prefix = "") {
    const m = store === "docs" ? this.docIdx : store === "blobs" ? this.blobBytes : this.kvBytes;
    const out = [];
    for (const k of m.keys()) if (k.startsWith(prefix)) out.push(k);
    return out.sort();
  }
  async getMany(store, keys) { const out = []; for (const k of keys) out.push(await this.get(store, k)); return out; }
  async cas(key, expected, value, extra = []) {
    if ((this.kv.get(key)?.token ?? null) !== (expected ?? null)) return false;
    this._putKv(key, value);
    for (const [k, v] of extra) { if (v === undefined) { this.kv.delete(k); this.kvBytes.delete(k); } else this._putKv(k, v); }
    return true;
  }
  async clear() { this.kv.clear(); this.kvBytes.clear(); this.blobBytes.clear(); this.docIdx.clear(); this.docRawLive = 0; }
  async estimate() { return null; }
  footprint() {
    const sum = (m) => { let s = 0; for (const v of m.values()) s += v; return s; };
    const kv = Object.fromEntries([...this.kvBytes].filter(([, v]) => v > 1e5).map(([k, v]) => [k, MB(v)]));
    return { blobs_mb: MB(sum(this.blobBytes)), docs_mb: MB(this.docRawLive), docs: this.docIdx.size, kv_mb: MB(sum(this.kvBytes)),
             kv_large_values_mb: kv, total_mb: MB(sum(this.blobBytes) + this.docRawLive + sum(this.kvBytes)),
             doc_file_mb_deflated: MB(this.pos), backend_ms: Math.round(this.ms) };
  }
  close() { closeSync(this.fd); try { unlinkSync(this.path); } catch { /* gone */ } }
}

// ------------------------------------------------------------ data
const SHIFT = 50;
const RE = /"10\.(\d{1,3})\./g;
function parseReplica(text, r) {
  if (r === 0) return JSON.parse(text);
  return JSON.parse(text.replace(RE, (_, b) => `"10.${(Number(b) + SHIFT * r) % 256}.`));
}
function loadDay(file, reps, into) {
  const text = readFileSync(file, "utf8");
  for (const r of reps) for (const a of parseReplica(text, r)) into.push(a);
}
function dataset(aggs, kind) {
  let from = Infinity, to = -Infinity, flows = 0, edges = 0;
  const hosts = new Set();
  for (const a of aggs) { if (a.start < from) from = a.start; if (a.end > to) to = a.end; flows += a.flows; edges += a.edges.length; hosts.add(a.entity); }
  return { aggs, summary: { sessions: aggs.length, hosts: hosts.size, flows, edges, from, to, source: { kind } } };
}
const reps = Array.from({ length: R }, (_, r) => r);

// ------------------------------------------------------------ run
let backend;
const host = new EngineHost(() => {}, { openDb: async (name) => {
  backend = o.backend === "memory" ? new MemoryBackend() : new DiskBackend(`${o.tmp}/docs_${process.pid}.bin`);
  return new VectorDB(backend);
} });
process.on("exit", () => { try { backend?.close?.(); } catch { /* ignore */ } });
const fail = (e) => {
  report.status = "error"; report.error = String(e?.stack || e); save();
  console.error(e); process.exit(2);
};
process.on("uncaughtException", fail);
process.on("unhandledRejection", fail);

await host.call("init", { dbName: "scale" });
probe("start");
let buildEmit = (e) => {
  if (e.type !== "progress") return;
  sample();
  if (e.phase === "saving to IndexedDB") probe(`build_peak_${e.op}_${Object.keys(report.probes).length}`);
};

if (o.mode === "replace") {
  await stage("load_baseline", () => {
    const aggs = [];
    for (const f of DAYS) { loadDay(f, reps, aggs); console.error(`  ${f}: ${aggs.length} sessions`); }
    host.datasets.baseline = dataset(aggs, `replicas x${R}`);
  });
  report.baseline_input = { ...host.datasets.baseline.summary };
  probe("after_load");
  host.emit = buildEmit;
  await stage("baseline_build", () => host.call("buildBaseline", { mode: "replace" }));
} else { // append: one day (all replicas) per buildBaseline call, as "Append to baseline" in the UI
  let n = 0, hosts = 0;
  for (let d = 0; d < DAYS.length; d++) {
    await stage(`load_day${d + 1}`, () => {
      const aggs = [];
      loadDay(DAYS[d], reps, aggs);
      host.datasets.baseline = dataset(aggs, `replicas x${R} day ${d + 1}`);
      n += aggs.length;
    });
    probe(`after_load_day${d + 1}`);
    host.emit = buildEmit;
    await stage(`baseline_build_day${d + 1}`, () => host.call("buildBaseline", { mode: d === 0 ? "replace" : "append" }));
    host.emit = () => {};
  }
  report.baseline_input = { sessions: n };
  report.stages.baseline_build = { s: Number(Object.entries(report.stages).filter(([k]) => k.startsWith("baseline_build_day")).reduce((a, [, v]) => a + v.s, 0).toFixed(2)) };
}
host.emit = () => {};
probe("after_build");
{
  const vs = await host.call("vdbStats", {});
  const { posting_hist, top_dims, nnz_histogram, ...st } = vs.baseline;
  report.store = st;
  report.profiles = { hosts: host.profiles.hosts.size, peer_dsts: host.profiles.peerSources.size };
  report.storage_after_build = backend.footprint?.() ?? null;
}
save();

// inverted index (built lazily by the first query after a build; part of the first detect in the app)
await stage("index_build", () => { host.baseline._index(); });
{
  const inv = host.baseline._inv;
  report.index_bytes_mb = MB(inv.off.byteLength + inv.pid.byteLength + inv.pw.byteLength);
}
probe("after_index");

// live: a fixed, even sample over the day (time order), the same for every size
await stage("load_live", () => {
  const all = JSON.parse(readFileSync(o["live-file"], "utf8"));
  all.sort((a, b) => a.start - b.start || (a.entity < b.entity ? -1 : a.entity > b.entity ? 1 : 0));
  const N = Math.min(Number(o.live), all.length);
  const pick = N >= all.length ? all : Array.from({ length: N }, (_, i) => all[Math.floor((i * all.length) / N)]);
  host.datasets.live = dataset(pick, "d07 sample");
  report.live_input = { ...host.datasets.live.summary, day_sessions: all.length };
});
const phases = {};
host.emit = (e) => { if (e.type === "progress" && e.op === "detect") { sample(); phases[e.phase] ??= performance.now(); } };
const t0 = performance.now();
const det = await stage("detect", () => host.call("detect", { learn: false }));
{
  const end = performance.now(), marks = Object.entries(phases).sort((a, b) => a[1] - b[1]);
  report.detect_phases = { fingerprint_embed: Number((((marks[0]?.[1] ?? end) - t0) / 1000).toFixed(2)) };
  marks.forEach(([p, t], i) => { report.detect_phases[p] = Number((((marks[i + 1]?.[1] ?? end) - t) / 1000).toFixed(2)); });
  report.detection = { sessions: det.summary.sessions, anomalies: det.summary.anomalies, clusters: det.summary.clusters,
    ms_per_live_session: Number((report.stages.detect.s * 1000 / det.summary.sessions).toFixed(3)) };
}
host.emit = () => {};
probe("after_detect");
report.storage_after_detect = backend.footprint?.() ?? null;
save();

if (o.export) {
  const orig = host.db.allDocs.bind(host.db);
  host.db.allDocs = async (name) => { const d = await orig(name); probe("export_docs_in_heap"); return d; };
  const b = await stage("export_bundle", () => host.call("exportBundle", {}));
  report.bundle = { bytes: b.bytes, mb: Number((b.bytes / 1048576).toFixed(1)), sessions: b.sessions };
  probe("export_holding_bundle");
}
report.peak_heap_used_mb = MB(peakHeapUsed);
report.status = "ok";
report.loadavg_end = os.loadavg();
// heap the doc index of the simulated backend costs (not present in a browser: IndexedDB keeps its own index)
if (backend instanceof DiskBackend) {
  const h1 = probe("end").heapUsed;
  backend.docIdx.clear();
  globalThis.gc();
  report.sim_doc_index_heap_mb = MB(h1 - process.memoryUsage().heapUsed);
}
save();
console.error("done");
process.exit(0);
