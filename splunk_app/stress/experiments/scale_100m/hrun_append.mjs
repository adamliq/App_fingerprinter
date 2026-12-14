// Runs in a headless Chromium page: the built engine module, same steps as drive.mjs.
import { EngineHost } from "/pages/engine.host.mjs";

const MB = (b) => Math.round(b / 1048576);
const log = (kind, x) => console.log(`${kind} ${JSON.stringify(x)}`);

class SinkBackend { // documents and big values leave the heap (as into IndexedDB); only sizes are kept
  constructor() { this.kind = "sink"; this.kv = new Map(); this.kvBytes = new Map(); this.blobBytes = new Map(); this.docBytes = new Map(); }
  async open() { return this; }
  _putKv(key, value) {
    if (key.startsWith("collection:")) { const { header, ...m } = value; this.kv.set(key, { ...m, header: { name: header.name, alive: header.alive, dim: header.dim } }); }
    else if (["value:config", "value:baseline_info", "value:tune"].includes(key)) this.kv.set(key, value);
    this.kvBytes.set(key, 0);
  }
  async get(store, key) { return store === "kv" ? this.kv.get(key) : undefined; }
  async put(store, key, value) {
    if (store === "docs") this.docBytes.set(key, JSON.stringify(value).length + 1);
    else if (store === "blobs") this.blobBytes.set(key, value.byteLength);
    else this._putKv(key, value);
  }
  async putMany(store, entries) { for (const [k, v] of entries) await this.put(store, k, v); }
  async del(store, key) { (store === "docs" ? this.docBytes : store === "blobs" ? this.blobBytes : this.kvBytes).delete(key); if (store === "kv") this.kv.delete(key); }
  async delPrefix(store, prefix) { const m = store === "docs" ? this.docBytes : store === "blobs" ? this.blobBytes : this.kvBytes; for (const k of [...m.keys()]) if (k.startsWith(prefix)) await this.del(store, k); }
  async keys(store, prefix = "") { const m = store === "docs" ? this.docBytes : store === "blobs" ? this.blobBytes : this.kvBytes; return [...m.keys()].filter((k) => k.startsWith(prefix)).sort(); }
  async getMany(store, keys) { return keys.map(() => undefined); }
  async cas(key, expected, value, extra = []) {
    if ((this.kv.get(key)?.token ?? null) !== (expected ?? null)) return false;
    this._putKv(key, value);
    for (const [k, v] of extra) { if (v === undefined) { this.kv.delete(k); this.kvBytes.delete(k); } else this._putKv(k, v); }
    return true;
  }
  async clear() { this.kv.clear(); this.blobBytes.clear(); this.docBytes.clear(); }
  async estimate() { return null; }
  footprint() { let b = 0, d = 0; for (const v of this.blobBytes.values()) b += v; for (const v of this.docBytes.values()) d += v; return { blobs_mb: MB(b), docs_mb: MB(d), docs: this.docBytes.size }; }
}

window.runScale = async ({ replicas = 1, days = ["02", "03", "04", "05", "06"], live = 2000, backend = "idb", doExport = true }) => {
  const report = { params: { replicas, days, live, backend, doExport, mode: "append" }, ua: navigator.userAgent, stages: {}, probes: {} };
  report.js_heap_size_limit_mb = MB(performance.memory.jsHeapSizeLimit);
  let probeMs = 0;
  // V8 heap (usedSize) and ArrayBuffer/external backing stores, measured over CDP after a full GC
  const probe = async (name) => {
    const t = performance.now();
    const r = await window.cdpProbe(name);
    probeMs += performance.now() - t;
    report.probes[name] = r;
    log("PROBE", { name, ...r });
  };
  const stage = async (name, fn) => {
    const p0 = probeMs, t = performance.now(); const r = await fn();
    report.stages[name] = { s: Number(((performance.now() - t - (probeMs - p0)) / 1000).toFixed(2)) };
    log("STAGE", { name, ...report.stages[name] });
    return r;
  };
  let sink = null, openDb;
  if (backend === "sink") {
    const tmp = new EngineHost(() => {}); await tmp.call("init", { dbName: "probe" });
    const VectorDB = tmp.db.constructor; tmp.db.close();
    openDb = async () => { sink = new SinkBackend(); return new VectorDB(sink); };
  }
  const host = new EngineHost(() => {}, openDb ? { openDb } : undefined);
  await host.call("init", { dbName: `scale_x${replicas}` });
  report.db_backend = host.db.backend.kind;
  await probe("start");
  const dataset = (aggs, kind) => {
    let from = Infinity, to = -Infinity, flows = 0, edges = 0; const hosts = new Set();
    for (const a of aggs) { if (a.start < from) from = a.start; if (a.end > to) to = a.end; flows += a.flows; edges += a.edges.length; hosts.add(a.entity); }
    return { aggs, summary: { sessions: aggs.length, hosts: hosts.size, flows, edges, from, to, source: { kind } } };
  };
  const RE = /"10\.(\d{1,3})\./g;
  // append mode: one day (all replicas) per buildBaseline call, as the UI's "Append to baseline"
  let saveStart = 0, dayNo = 0, total = 0, saveS = 0;
  {
    const commit = host.db.commit.bind(host.db);
    host.db.commit = async (...a) => { if (a[0] === "baseline") { await probe(`build_peak_day${dayNo}`); saveStart = performance.now(); } return commit(...a); };
  }
  for (const d of days) {
    dayNo++;
    await stage(`load_day${dayNo}`, async () => {
      const aggs = [];
      const text = await (await fetch(`/data/d${d}.json`)).text();
      for (let r = 0; r < replicas; r++) {
        const arr = JSON.parse(r === 0 ? text : text.replace(RE, (_, b) => `"10.${(Number(b) + 50 * r) % 256}.`));
        for (const a of arr) aggs.push(a);
      }
      total += aggs.length;
      host.datasets.baseline = dataset(aggs, `replicas x${replicas} day ${d}`);
    });
    await probe(`after_load_day${dayNo}`);
    await stage(`baseline_build_day${dayNo}`, () => host.call("buildBaseline", { mode: dayNo === 1 ? "replace" : "append" }));
    saveS += (performance.now() - saveStart) / 1000;
  }
  report.stages.baseline_build = { s: Number(Object.entries(report.stages).filter(([k]) => k.startsWith("baseline_build_day")).reduce((a, [, v]) => a + v.s, 0).toFixed(2)) };
  report.save_s = Number(saveS.toFixed(2));
  report.baseline_input = { sessions: total };
  await probe("after_build");
  const vs = await host.call("vdbStats", {});
  report.store = { rows: vs.baseline.rows, entities: vs.baseline.entities, nnz: vs.baseline.nnz, vector_bytes: vs.baseline.vector_bytes };
  report.storage_after_build = sink ? sink.footprint() : await navigator.storage.estimate();
  await stage("index_build", () => { host.baseline._index(); });
  await stage("load_live", async () => {
    const all = await (await fetch("/data/d07.json")).json();
    all.sort((a, b) => a.start - b.start || (a.entity < b.entity ? -1 : a.entity > b.entity ? 1 : 0));
    const N = Math.min(live, all.length);
    const pick = N >= all.length ? all : Array.from({ length: N }, (_, i) => all[Math.floor((i * all.length) / N)]);
    host.datasets.live = dataset(pick, "d07 sample");
  });
  const det = await stage("detect", () => host.call("detect", { learn: false }));
  report.detection = { sessions: det.summary.sessions, anomalies: det.summary.anomalies, ms_per_live_session: Number((report.stages.detect.s * 1000 / det.summary.sessions).toFixed(3)) };
  await probe("after_detect");
  report.storage_after_detect = sink ? sink.footprint() : await navigator.storage.estimate();
  if (doExport && !sink) {
    const orig = host.db.allDocs.bind(host.db);
    host.db.allDocs = async (n) => { const d = await orig(n); await probe("export_docs_in_heap"); return d; };
    const b = await stage("export_bundle", () => host.call("exportBundle", {}));
    report.bundle = { bytes: b.bytes, mb: Number((b.bytes / 1048576).toFixed(1)) };
    await probe("export_holding_bundle");
  }
  if (!sink) { await host.call("clear", { what: "all" }); report.storage_after_clear = await navigator.storage.estimate(); }
  log("DONE", {});
  return report;
};
window.ready = true;
