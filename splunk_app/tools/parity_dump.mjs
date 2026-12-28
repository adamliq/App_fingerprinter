// Usage: node tools/parity_dump.mjs <state_dir> <aggs.json> <out.json> [raw.log]
//        node tools/parity_dump.mjs --analyst <cases.json> <out.json>
//        node tools/parity_dump.mjs --lists <cases.json> <out.json>
// Fingerprints + embeds aggregates with the JS engine against a Python-built
// profiles.json, for tests/test_js_parity.py. Also writes each aggregate's
// connection tables (edgeTable, edgeSequence with 40 rows and 5 intervals), the
// triage prompt texts and, with a raw log, the JS parser/sessionizer/aggregator's
// aggregates of it and the profiles built from them. With --analyst, writes {annotations, analysis} for every
// case of tests/analyst_cases.py (annotateAnomaly + heuristicAnalysis). With --lists, writes
// {problems, networks, internal, classified}: validateKeys of each config case (the annotation lists, internal_nets),
// cidrEntry's and internalNet's [version, prefix length] (or null) of each CIDR text, and for each probe [nets, ips]
// NetClassifier's isInternal of each ip (or its error when it refuses the nets).
//        node tools/parity_dump.mjs --cap <case.json> <out.json>
// With --cap, builds a baseline from the case's baseline aggregates with its config, auto-tunes it (split by the
// config's session cap and idle gap) and detects its live aggregates with the case's cut, and writes {tune, thresholds,
// results}: each result's [session_id, cap_boundary, types, nn_score].
//        node tools/parity_dump.mjs --load <out.json> <file>...
// With --load, loads each file alone as the page does (EngineHost loadFiles) and writes, per file, {error} or
// {aggs, legacy, notes}: the loaded aggregates, whether they are from an older version, and the load's notes.
//        node tools/parity_dump.mjs --patterns <out.json> [--tune] [--cfg <json>] --baseline <file>... --live <file>...
// With --patterns, runs the worker as the page does (EngineHost: setConfig with the --cfg object when given, loadFiles,
// buildBaseline, tune with apply when asked, loadFiles, detect without learning) and writes {run, pattern_matches}: the
// run (anomalies, results with their pattern keys, run.patterns) and the JSON run export's pattern_matches (its unflagged
// sessions with a pattern in the Python report's shape, with the approval recorded at detection).
//        node tools/parity_dump.mjs --intel <out.json> [--csv <file>]... --baseline <file>... --live <file>...
// With --intel, runs the worker as --patterns does (without tune or --cfg), then the run's threat intel with the JS engine
// as the CLI's detect does (spec 2.12, 3.2-3.6): the built-in list, each --csv file as a lookup labelled with its file name,
// contacts over every parsed flow of the live files, runIntel, attachIntel and each anomaly triaged again; writes
// {intel, anomalies: {session_id: {intel, analysis}}}.
//        node tools/parity_dump.mjs --campaigns <cases.json> <out.json>
// With --campaigns, runs runCampaigns on each case of a campaigns vector file (tests/fixtures/campaigns: config, pop,
// aggs, anomalies, vectors, and similar_max when the case sets the similarity cap) and writes per case {campaigns,
// anomaly_campaigns}: run.campaigns and each anomaly's campaign field (null for none).
//        node tools/parity_dump.mjs --history <p14_history.json> <out.json>
// With --history, runs every step of each case of the campaign history vectors (tests/fixtures/campaigns/p14_history.json,
// its "about" says how an entry is written short) through linkHistory or relinkHistory and writes, per case, the history
// after each step.
import { readFileSync, writeFileSync } from "node:fs";
import { ProfileStore, fingerprintAgg, HashingEmbedder, makeConfig, sessionize, aggregate, parseText, NetClassifier,
         edgeTable, edgeSequence, annotateAnomaly, heuristicAnalysis, SYSTEM_PROMPT, CONTEXT, IMPACT_SENTENCE,
         AI_SENTENCE, validateKeys, cidrEntry, internalNet, buildBaseline, detect, tune, runCampaigns, linkHistory, relinkHistory, runKey, utcDay, intelSources, contactsFromFlows,
         runIntel, attachIntel, intelPopularity } from "../src/engine/index.js";
import { SparseVectorStore } from "../src/vdb/sparse.js";

if (process.argv[2] === "--cap") {
  const [casePath, outPath] = process.argv.slice(3);
  const c = JSON.parse(readFileSync(casePath, "utf8"));
  const cfg = makeConfig(c.config);
  const emb = new HashingEmbedder(2048), store = new SparseVectorStore({ dim: 2048 });
  const profiles = await buildBaseline(c.baseline, cfg, emb, store);
  const { loo, cross, ...t } = tune(store, { cut: cfg });
  const r = await detect(c.live, { cfg, profiles, embedder: emb, store, cut: c.cut });
  writeFileSync(outPath, JSON.stringify({ tune: t, thresholds: r.thresholds,
    results: r.results.map((x) => [x.session_id, x.cap_boundary === true, x.types, x.nn_score]) }));
  process.exit(0);
}

if (process.argv[2] === "--load") {
  const [outPath, ...paths] = process.argv.slice(3);
  const { EngineHost } = await import("../src/worker/host.js");
  const results = [];
  for (const p of paths) {
    const host = new EngineHost(() => {});
    await host.call("init", { dbName: "parity-load" });
    const b = readFileSync(p);
    try {
      await host.call("loadFiles", { purpose: "live", files: [{ name: p.split("/").pop(), data: b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) }] });
      const { aggs, summary } = host.datasets.live;
      results.push({ aggs, legacy: summary.source.legacy_sessions === true, notes: summary.source.notes });
    } catch (e) {
      results.push({ error: e.message });
    }
  }
  writeFileSync(outPath, JSON.stringify(results));
  process.exit(0);
}

if (process.argv[2] === "--patterns") {
  const [outPath, ...rest] = process.argv.slice(3);
  const opt = { baseline: [], live: [], tune: false, cfg: null };
  let cur = null;
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    if (a === "--tune") opt.tune = true;
    else if (a === "--cfg") opt.cfg = JSON.parse(rest[++i]);
    else if (a === "--baseline" || a === "--live") cur = a.slice(2);
    else if (cur) opt[cur].push(a);
    else throw new Error(`--patterns: ${a} is neither --baseline nor --live`);
  }
  const { EngineHost } = await import("../src/worker/host.js");
  const file = (p) => { const b = readFileSync(p); return { name: p.split("/").pop(), data: b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) }; };
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "parity-patterns" });
  if (opt.cfg) await host.call("setConfig", { cfg: opt.cfg });
  await host.call("loadFiles", { purpose: "baseline", files: opt.baseline.map(file) });
  await host.call("buildBaseline", { mode: "replace" });
  if (opt.tune) await host.call("tune", { apply: true });
  await host.call("loadFiles", { purpose: "live", files: opt.live.map(file) });
  const { run } = await host.call("detect", { learn: false });
  const exported = JSON.parse((await host.call("exportRun", { format: "json" })).text);
  writeFileSync(outPath, JSON.stringify({ run, pattern_matches: exported.pattern_matches }));
  process.exit(0);
}

if (process.argv[2] === "--intel") {
  const [outPath, ...rest] = process.argv.slice(3);
  const opt = { baseline: [], live: [], csv: [] };
  let cur = null;
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    if (a === "--csv") opt.csv.push(rest[++i]);
    else if (a === "--baseline" || a === "--live") cur = a.slice(2);
    else if (cur) opt[cur].push(a);
    else throw new Error(`--intel: ${a} is neither --baseline nor --live`);
  }
  const { EngineHost } = await import("../src/worker/host.js");
  const { builtinEntries, builtinTableInfo, egressRanges } = await import("../src/engine/intel_table.js");
  const file = (p) => { const b = readFileSync(p); return { name: p.split("/").pop(), data: b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) }; };
  const host = new EngineHost(() => {});
  await host.call("init", { dbName: "parity-intel" });
  await host.call("loadFiles", { purpose: "baseline", files: opt.baseline.map(file) });
  await host.call("buildBaseline", { mode: "replace" });
  await host.call("loadFiles", { purpose: "live", files: opt.live.map(file) });
  const { run } = await host.call("detect", { learn: false });
  const cfg = host.cfg, aggs = host.datasets.live.aggs;
  // an --intel-csv file: a header line and comma-separated rows without quotes (the test files)
  const lookups = opt.csv.map((p) => {
    const [head, ...lines] = readFileSync(p, "utf8").split(/\r?\n/).filter((l) => l !== "");
    const cols = head.split(",");
    const name = p.split("/").pop();
    return { name, label: name, rows: lines.map((l) => { const v = l.split(","); return Object.fromEntries(cols.map((c, i) => [c, v[i] ?? ""])); }),
             fetched_at: 0 };
  });
  const prep = intelSources(cfg, { builtin: builtinEntries(), builtinInfo: builtinTableInfo(), lookups, egress: egressRanges() });
  const flows = opt.live.flatMap((p) => parseText(readFileSync(p, "utf8")));
  const contacts = flows.length ? contactsFromFlows(flows, prep.entries, cfg) : null;
  const addrs = new Set();
  for (const a of aggs) for (const e of a.edges) addrs.add(e.dst);
  for (const r of contacts?.rows || []) { addrs.add(r.src); addrs.add(r.dst); }
  const pop = intelPopularity(host.profiles, addrs); // keyed by canonical address (spec 3.2.2)
  const report = { anomalies: run.anomalies };
  attachIntel(report, runIntel(aggs, report, prep, cfg, { contacts, pop, learned: [], contactsNote: contacts ? null : { reason: "no_flows" } }));
  const anomalies = {};
  for (const a of report.anomalies) anomalies[a.session_id] = { intel: a.intel ?? null, analysis: heuristicAnalysis(a, cfg) };
  writeFileSync(outPath, JSON.stringify({ intel: report.intel, anomalies }));
  process.exit(0);
}

if (process.argv[2] === "--history") {
  const [casesPath, outPath] = process.argv.slice(3);
  const entry = (s) => {
    const e = { sid: s.sid, entity: s.ip, start: s.t, end: s.t + (s.dur ?? 600), day: utcDay(s.t), types: s.types ?? ["OUTLIER"],
      cluster: s.cluster ?? null, level: s.level ?? "possible", score: s.score ?? 50, patterns: s.patterns ?? [], dsts: s.dsts ?? [],
      top: [], intel: [], approved: false };
    if (s.vec) e.vec = s.vec;
    if ("k" in s) Object.assign(e, { source_key: s.source_key, run: s.run, basis: s.basis, k: s.k, sim: s.sim ?? [] });
    return e;
  };
  const runEntries = (run) => (run.gen
    ? Array.from({ length: run.gen.n }, (_, i) => entry({ sid: `${run.gen.prefix}${String(i).padStart(run.gen.width, "0")}`, ip: run.gen.ip,
      t: run.gen.t0 + (i < run.gen.same_first ? 0 : i * run.gen.step) }))
    : run.entries.map(entry));
  const out = JSON.parse(readFileSync(casesPath, "utf8")).cases.map((c) => {
    let h = c.stored ? { v: 1, cfg_used: null, ...c.stored, entries: c.stored.entries.map(entry) } : null;
    const over = { ...c.config };
    return c.steps.map((step) => {
      Object.assign(over, step.config || {});
      const cfg = makeConfig(over);
      if (step.relink) h = relinkHistory(h, cfg, step.now);
      else {
        const r = step.run, es = runEntries(r);
        h = linkHistory(h, es, { key: runKey(r.source_key, r.from, r.to, r.filter ?? null), source_key: r.source_key, from: r.from,
          to: r.to, at: 1, basis: r.basis, source_filter: r.filter ?? null, sources_analysed: new Set(es.map((e) => e.entity)).size,
          analysed: r.analysed ?? {} }, cfg, step.now);
      }
      return h;
    });
  });
  writeFileSync(outPath, JSON.stringify(out));
  process.exit(0);
}

if (process.argv[2] === "--campaigns") {
  const [casesPath, outPath] = process.argv.slice(3);
  const { cases } = JSON.parse(readFileSync(casesPath, "utf8"));
  writeFileSync(outPath, JSON.stringify(cases.map((c) => {
    const anomalies = structuredClone(c.anomalies);
    const campaigns = runCampaigns(anomalies, c.aggs, makeConfig(c.config), c.pop, structuredClone(c.vectors), { similarMax: c.similar_max });
    return { campaigns, anomaly_campaigns: Object.fromEntries(anomalies.map((a) => [a.session_id, a.campaign ?? null])) };
  })));
  process.exit(0);
}

if (process.argv[2] === "--analyst") {
  const [casesPath, outPath] = process.argv.slice(3);
  const cases = JSON.parse(readFileSync(casesPath, "utf8"));
  const results = cases.map((c) => {
    const a = structuredClone(c.anomaly);
    const cfg = makeConfig(c.cfg_overrides);
    const annotations = annotateAnomaly(a, cfg, c.run_warnings);
    return { annotations, analysis: heuristicAnalysis(a, cfg) };
  });
  writeFileSync(outPath, JSON.stringify(results));
  process.exit(0);
}

if (process.argv[2] === "--lists") {
  const [casesPath, outPath] = process.argv.slice(3);
  const { lists, cidrs, probes = [] } = JSON.parse(readFileSync(casesPath, "utf8"));
  writeFileSync(outPath, JSON.stringify({
    problems: lists.map((c) => validateKeys(makeConfig(c))),
    networks: cidrs.map((c) => { const n = cidrEntry(c); return n ? [n.v, n.plen] : null; }),
    // the internal networks' rule, and how NetClassifier reads the range (its first and last address in it, or its error)
    internal: cidrs.map((c) => { const n = internalNet(c); return n ? [n.v, n.plen] : null; }),
    classified: probes.map(([nets, ips]) => {
      try { const nc = new NetClassifier(nets); return ips.map((ip) => nc.isInternal(ip)); } catch (e) { return String(e.message); }
    }),
  }));
  process.exit(0);
}

const [stateDir, aggsPath, outPath, rawLog] = process.argv.slice(2);
const meta = JSON.parse(readFileSync(`${stateDir}/config.json`, "utf8"));
const cfg = makeConfig(meta.config);
const profiles = ProfileStore.fromJSON(JSON.parse(readFileSync(`${stateDir}/profiles.json`, "utf8")));
const { sessions } = JSON.parse(readFileSync(aggsPath, "utf8"));
const emb = new HashingEmbedder(2048);
const out = { fingerprints: [], vectors: [], edge_tables: [], edge_sequences: [], profiles_roundtrip: profiles.toJSON(),
  system_prompt: SYSTEM_PROMPT, context: CONTEXT, impact_sentence: IMPACT_SENTENCE, ai_sentence: AI_SENTENCE };
for (const a of sessions) {
  const fp = fingerprintAgg(a, profiles, cfg);
  out.fingerprints.push(fp);
  out.vectors.push(Array.from(emb.embedOne(fp)));
  out.edge_tables.push(edgeTable(a, 40, 5));
  out.edge_sequences.push(edgeSequence(a, 40, 5));
}
if (rawLog) {
  const nets = new NetClassifier(cfg.internal_nets);
  out.aggs_from_raw = sessionize(parseText(readFileSync(rawLog, "utf8")), cfg).map((s) => aggregate(s, cfg, nets));
  const built = new ProfileStore();
  for (const a of out.aggs_from_raw) built.update(a);
  out.profiles_from_raw = built.toJSON();
}
writeFileSync(outPath, JSON.stringify(out));
