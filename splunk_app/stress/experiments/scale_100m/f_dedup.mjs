#!/usr/bin/env node
// Option f (browser side): how much of a 20,000-host, 5-day baseline is (near-)duplicate per host,
// and what deduplicating / capping / shortening the baseline does to detection time and results.
//   node --max-old-space-size=6000 f_dedup.mjs <bigdir> > out/f_dedup.json
// Uses the engine unchanged (fingerprintInOrder, HashingEmbedder.embedSparse, SparseVectorStore, detect).
import { readFileSync } from "node:fs";
import { makeConfig, ProfileStore, fingerprintInOrder, HashingEmbedder, detect } from "../../../src/engine/index.js";
import { SparseVectorStore, sparseDot } from "../../../src/vdb/sparse.js";

const dir = process.argv[2];
const cfg = makeConfig({ outlier_threshold: 0.9371 }); // the threshold auto-tune chose on this data (stress/README.md section 4)
const emb = new HashingEmbedder(2048);
const log = (...a) => console.error(new Date().toISOString().slice(11, 19), ...a);
const byTime = (a, b) => a.start - b.start || (a.entity < b.entity ? -1 : a.entity > b.entity ? 1 : 0);
const load = (days) => days.flatMap((d) => JSON.parse(readFileSync(`${dir}/d${d}.json`, "utf8"))).sort(byTime);

function build(aggs) {
  const profiles = new ProfileStore();
  const store = new SparseVectorStore({ name: "baseline" });
  const B = 2000;
  for (let i = 0; i < aggs.length; i += B) {
    const fps = fingerprintInOrder(aggs.slice(i, i + B), profiles, cfg);
    store.add(fps.map((fp) => emb.embedSparse(fp)), fps.map((fp) => ({ session_id: fp.session_id, entity: fp.entity, start: fp.start, signals: fp.signals.map((s) => s.kind) })));
  }
  return { store, profiles };
}
const keyOf = (sv) => `${sv.idx.join(",")}|${Array.from(sv.val, (x) => x.toFixed(6)).join(",")}`;

/** A new store with only the rows `keep` returns true for (rows in original order). */
function subset(store, keep) {
  const out = new SparseVectorStore({ name: "baseline" });
  const vecs = [], metas = [];
  for (const r of store.rows()) if (keep(r)) { vecs.push(store.sparse(r)); const m = store.meta(r); metas.push({ session_id: m.session_id, entity: m.entity, start: m.start, signals: m.signals }); }
  out.add(vecs, metas);
  return out;
}
function rowsByEntity(store) {
  const m = new Map();
  for (const r of store.rows()) { const e = store.entityOf[r]; if (!m.has(e)) m.set(e, []); m.get(e).push(r); }
  return m;
}
/** Greedy per-host near-duplicate removal: drop a row if an already kept row of the same host has cosine >= tau. */
function nearDedup(store, tau) {
  const keepSet = new Set();
  for (const rows of rowsByEntity(store).values()) {
    const kept = [];
    for (const r of rows) {
      const v = store.sparse(r);
      if (kept.some((k) => sparseDot(v, k) >= tau)) continue;
      kept.push(v); keepSet.add(r);
    }
  }
  return subset(store, (r) => keepSet.has(r));
}
/** At most k rows per host: the k most recent (rows are added in time order). */
function capPerHost(store, k) {
  const keepSet = new Set();
  for (const rows of rowsByEntity(store).values()) for (const r of rows.slice(-k)) keepSet.add(r);
  return subset(store, (r) => keepSet.has(r));
}
const pct = (xs, p) => { const s = [...xs].sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.floor((s.length - 1) * p))]; };

const report = { cfg: { outlier_threshold: cfg.outlier_threshold, cluster_threshold: cfg.cluster_threshold } };
const truth = JSON.parse(readFileSync(`${dir}/truth.json`, "utf8"));
const attackHosts = new Set(truth.attacks.flatMap((a) => a.hosts));

let t = performance.now();
const base5 = load(["02", "03", "04", "05", "06"]);
const { store: full, profiles: prof5 } = build(base5);
report.build_5d = { sessions: full.size, hosts: prof5.hosts.size, s: +((performance.now() - t) / 1000).toFixed(1) };
log("built 5d", report.build_5d);

// sessions per host and exact duplicates (same sparse vector) within a host and across hosts
{
  const per = [...rowsByEntity(full).values()].map((x) => x.length);
  const seenHost = new Set(), seenAll = new Map();
  let dupHost = 0;
  for (const r of full.rows()) {
    const k = keyOf(full.sparse(r));
    const hk = `${full.entityOf[r]}#${k}`;
    if (seenHost.has(hk)) dupHost++; else seenHost.add(hk);
    seenAll.set(k, (seenAll.get(k) || 0) + 1);
  }
  report.duplicates_5d = {
    sessions_per_host: { p50: pct(per, 0.5), p90: pct(per, 0.9), p99: pct(per, 0.99), max: Math.max(...per) },
    exact_dup_same_host: dupHost, exact_dup_same_host_share: +(dupHost / full.size).toFixed(4),
    distinct_vectors_all_hosts: seenAll.size, distinct_share: +(seenAll.size / full.size).toFixed(4),
  };
  log("dups", report.duplicates_5d);
}
base5.length = 0;

// live sample: every session of the attack hosts plus a seeded random 5,000 others
const live = JSON.parse(readFileSync(`${dir}/d07.json`, "utf8")).sort(byTime);
let seed = 12345;
const rnd = () => ((seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648);
const others = live.filter((a) => !attackHosts.has(a.entity));
for (let i = others.length - 1; i > 0; i--) { const j = Math.floor(rnd() * (i + 1)); [others[i], others[j]] = [others[j], others[i]]; }
const sample = [...live.filter((a) => attackHosts.has(a.entity)), ...others.slice(0, 5000)].sort(byTime);
report.live_sample = { sessions: sample.length, of: live.length, attack_sessions: sample.length - 5000 };
live.length = 0;

async function run(name, store, profiles) {
  globalThis.gc?.();
  const t0 = performance.now();
  const rep = await detect(sample, { cfg, profiles, embedder: emb, store });
  const s = (performance.now() - t0) / 1000;
  const res = new Map(rep.results.map((r) => [r.session_id, r]));
  const flagged = rep.results.filter((r) => r.types.length);
  const found = [...attackHosts].filter((h) => flagged.some((r) => r.entity === h));
  return { name, baseline_rows: store.size, detect_s: +s.toFixed(1), ms_per_query: +((1000 * s) / sample.length).toFixed(2),
    flagged: flagged.length, flagged_benign: flagged.filter((r) => !attackHosts.has(r.entity)).length,
    outliers: flagged.filter((r) => r.types.includes("OUTLIER")).length, cluster_members: flagged.filter((r) => r.types.includes("CLUSTER")).length,
    attack_hosts_found: `${found.length}/${attackHosts.size}`, res };
}
function compare(a, b) {
  let changed = 0, maxDrop = 0, maxRise = 0, ownChanged = 0, flagChanged = 0;
  for (const [sid, x] of a.res) {
    const y = b.res.get(sid);
    const d = y.nn_score - x.nn_score;
    if (Math.abs(d) > 1e-9) changed++;
    maxDrop = Math.min(maxDrop, d); maxRise = Math.max(maxRise, d);
    if ((x.own_history_score ?? -9) !== (y.own_history_score ?? -9) && Math.abs((x.own_history_score ?? -9) - (y.own_history_score ?? -9)) > 1e-9) ownChanged++;
    if (x.types.join() !== y.types.join()) flagChanged++;
  }
  return { nn_changed: changed, nn_max_drop: +maxDrop.toFixed(4), nn_max_rise: +maxRise.toFixed(4), own_changed: ownChanged, flag_changed: flagChanged };
}
const strip = ({ res, ...x }) => x;

const A = await run("full_5d", full, prof5);
log(strip(A));
report.variants = [strip(A)];
const variants = [
  ["exact_dedup_per_host", () => nearDedup(full, 1 - 1e-6)],
  ["near_dedup_0.999", () => nearDedup(full, 0.999)],
  ["near_dedup_0.99", () => nearDedup(full, 0.99)],
  ["cap_20_per_host", () => capPerHost(full, 20)],
  ["cap_5_per_host", () => capPerHost(full, 5)],
];
for (const [name, mk] of variants) {
  t = performance.now();
  const st = mk();
  const mkS = +((performance.now() - t) / 1000).toFixed(1);
  const V = await run(name, st, prof5);
  const row = { ...strip(V), build_s: mkS, vs_full: compare(A, V) };
  report.variants.push(row);
  log(row);
}
// a shorter baseline: the last 2 days only (profiles from those 2 days too)
{
  t = performance.now();
  const b2 = load(["05", "06"]);
  const { store: s2, profiles: p2 } = build(b2);
  const V = await run("last_2_days", s2, p2);
  const row = { ...strip(V), build_s: +((performance.now() - t) / 1000).toFixed(1), vs_full: compare(A, V) };
  report.variants.push(row);
  log(row);
}
console.log(JSON.stringify(report, null, 1));
