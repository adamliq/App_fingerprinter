import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { execFileSync } from "node:child_process";
import { EngineHost, parseCsvRows } from "../src/worker/host.js";
import { buildEdgesSpl, buildSkewSpl, buildRawEventsSpl, validateSource, dataModelParts, dmFilterWarnings, parseHosts, hostPushdown, hostPushdownNote } from "../src/splunk/spl.js";
import { SplunkClient } from "../src/splunk/rest.js";
import { makeConfig } from "../src/engine/config.js";
import { VectorDB } from "../src/vdb/db.js";
import { encodeBundle, decodeBundle, cleanBaselineInfo } from "../src/worker/formats.js";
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
  const meta = JSON.parse(JSON.stringify(parts.meta));
  meta.cfg = JSON.parse('{"__proto__": {"polluted": 1}, "constructor": "x", "toString": 5, "min_flows": 7}');
  meta.baseline_info = { from: "<img src=x>", to: 1e300, built_at: 5, fingerprints: "in-order", junk: { a: 1 }, readers: ["tstats", "<b>", "events", "tstats", 3],
                         source: JSON.parse('{"kind": "files", "files": ["a.log"], "__proto__": ["p"], "nested": {"x": 1}}') };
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
  assert.equal(st5.tune, null); // unusable histogram: the whole tuning result is dropped
  // a well-formed tuning result survives the round trip unchanged
  const host6 = new EngineHost(() => {});
  await host6.call("init", { dbName: "t6" });
  await host6.call("importBundle", { data: bundle.data });
  assert.deepEqual((await host6.call("status")).tune, JSON.parse(JSON.stringify(t)));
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
  assert.ok(spl.includes("| eval inw=1,") && !spl.includes("t-s_start<="));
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
  assert.equal(tail(ts), tail(raw.replace(/s_start>=\d+ AND s_start<\d+/, "")));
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
    assert.equal(j.lo, j.a - 1800, "flows cut back to idle_gap before the slice, on eventtime");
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
      const [a, b] = s.starts, lo = a - 1800, hi = Math.min(L, b + 900);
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
  // at high volume the margin stays a small share of what each job reads
  const busy = [];
  for (const s of host.sliceRange([day0, day0 + 2 * D], { quotaMB: 100 })) {
    const n = 400 * (Number(s.latest) - Number(s.earliest));
    if (n > 100 / 45 * 1e6 && s.canSplit) { s.retry({ scanCount: Math.floor(100 / 45 * 1e6) }); continue; }
    busy.push((Number(s.latest) - Number(s.earliest)) / (s.starts[1] - s.starts[0]));
    s.done({ status: { scanCount: n } });
  }
  assert.ok(busy.slice(1).every((r) => r <= 6), `each job reads at most 6x its slice, got ${Math.max(...busy.slice(1))}`);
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
  assert.deepEqual(probes, [["true", E - 1800, E], ["false", E - 1800, E]], "the idle_gap before the range, from summaries and from everything");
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
  // without "summaries only" the search reads raw events where summaries are missing: no probe
  await host.call("setConfig", { settings: { dmSummariesOnly: false } });
  probes.length = 0;
  await host.call("loadSplunk", { purpose: "live", earliest: "-1d", latest: "now" });
  assert.equal(probes.length, 0);
});

test("below an hour, slices are sized to the quota itself; a finalized tail slice still splits", async () => {
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "t7" });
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
