import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { execFileSync } from "node:child_process";
import { EngineHost, parseCsvRows } from "../src/worker/host.js";
import { buildEdgesSpl } from "../src/splunk/spl.js";
import { SplunkClient } from "../src/splunk/rest.js";
import { makeConfig } from "../src/engine/config.js";
import { VectorDB } from "../src/vdb/db.js";
import { MemoryBackend } from "../src/vdb/storage.js";
import { demoDir } from "./_demo.mjs";

const file = (p) => { const b = readFileSync(p); return { name: p.split("/").pop(), data: b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) }; };
const EXPECTED = ["10.10.1.15", "10.10.1.23", "10.10.1.40", "10.10.1.41", "10.10.1.42", "10.10.1.43"];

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
  await host.call("clear", { what: "run" });
  assert.equal((await host.call("status")).run, null);
});

test("EngineHost imports a Python state directory as the baseline", async () => {
  const D = demoDir();
  const state = mkdtempSync(join(tmpdir(), "fp-state-"));
  execFileSync("python3", ["-m", "fortiprint", "baseline", `${D}/baseline.log`, "--state", state],
               { cwd: resolve(import.meta.dirname, "../.."), stdio: "ignore" });
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "t3" });
  const r = await host.call("loadFiles", { purpose: "baseline", files: readdirSync(state).map((f) => file(join(state, f))) });
  assert.equal(r.imported, "python-state");
  await host.call("loadFiles", { purpose: "live", files: [file(`${D}/live.log`)] });
  const { run } = await host.call("detect", {});
  assert.deepEqual([...new Set(run.anomalies.map((a) => a.entity))].sort(), EXPECTED);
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

test("SPL builder follows the engine config", () => {
  const spl = buildEdgesSpl(makeConfig({ idle_gap: 600, window: 0, internal_nets: ["10.0.0.0/8"], burst_window: 5 }));
  assert.ok(spl.startsWith("search `fortiprint_traffic`"));
  assert.ok(spl.includes("t-prev_t>600"));
  assert.ok(spl.includes("| eval inw=1\n") && !spl.includes("t-s_start<="));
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
