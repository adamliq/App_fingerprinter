import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { execFileSync } from "node:child_process";
import { EngineHost, parseCsvRows } from "../src/worker/host.js";
import { buildEdgesSpl } from "../src/splunk/spl.js";
import { makeConfig } from "../src/engine/config.js";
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

test("SPL builder follows the engine config", () => {
  const spl = buildEdgesSpl(makeConfig({ idle_gap: 600, window: 0, internal_nets: ["10.0.0.0/8"], burst_window: 5 }));
  assert.ok(spl.startsWith("search `fortiprint_traffic`"));
  assert.ok(spl.includes("_time-prev_t>600"));
  assert.ok(!spl.includes("_time - s_start <="));
  assert.ok(spl.includes('cidrmatch("10.0.0.0/8",src)') && !spl.includes("192.168"));
  assert.ok(spl.includes("_time-fp_dprev>5,") && spl.includes("fp_e+5,") && !spl.includes("time_window"));
  // FortiOS semantics survive the Fortinet add-on's CIM rewrites
  assert.ok(spl.includes("coalesce(vendor_action, action)") && spl.includes("tonumber(logid), 0)!=20"));
  assert.ok(spl.includes("sent=coalesce(tonumber(fp_sb),sentbyte,0)"));
});

test("CSV reader handles quotes and empty trailing cells", () => {
  const rows = parseCsvRows('a,"b",c\n"x,1","say ""hi""",\n2,3,4\n');
  assert.deepEqual(rows, [{ a: "x,1", b: 'say "hi"', c: "" }, { a: "2", b: "3", c: "4" }]);
});
