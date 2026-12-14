// Which CLUSTER rule keeps the botnet and drops coincidental groups?
// Scores every live session once, then re-runs only the union-find grouping with
// different link thresholds (thr), a cap on the best baseline match (maxNN, the
// cluster_max_nn rule) and a time window between members. Baselines are built in
// time order. Usage: DATA=<dir with spl_bench --rows output> node cluster_rules.mjs [demo]
import { readFileSync } from "node:fs";
const R = new URL("../../src", import.meta.url).pathname;
const E = await import(`${R}/engine/index.js`);
const { SparseVectorStore, sparseDot } = await import(`${R}/vdb/sparse.js`);
const { demoDir } = await import("../../test/_demo.mjs");
const S = process.env.DATA || "."; // aggs_baseline5.json, aggs_live.json, truth_2026-11-07.json from spl_bench --sliced --rows
const sets = process.argv[2] === "demo"
  ? (() => { const cfg = E.makeConfig(); const nets = new E.NetClassifier(cfg.internal_nets);
      const toAggs = (p) => E.sessionize(E.parseText(readFileSync(p, "utf8")), cfg).map((s) => E.aggregate(s, cfg, nets));
      return { base: toAggs(`${demoDir()}/baseline.log`), live: toAggs(`${demoDir()}/live.log`), bots: new Set(["10.10.1.40", "10.10.1.41", "10.10.1.42", "10.10.1.43"]) }; })()
  : { base: JSON.parse(readFileSync(`${S}/aggs_baseline5.json`, "utf8")), live: JSON.parse(readFileSync(`${S}/aggs_live.json`, "utf8")), bots: new Set(["10.20.1.85", "10.20.1.86", "10.20.1.87", "10.20.1.88"]) };
const cfg = E.makeConfig(); const emb = new E.HashingEmbedder();
const p = new E.ProfileStore(); const fps = E.fingerprintInOrder(sets.base, p, cfg);
const st = new SparseVectorStore({ name: "b" });
st.add(fps.map((f) => emb.embedSparse(f)), fps.map((f) => ({ session_id: f.session_id, entity: f.entity, start: f.start })));
const r = await E.detect(sets.live, { cfg: { ...cfg, cluster_threshold: 2 }, profiles: p, embedder: emb, store: st });
const res = r.results, V = r.vectors;
const elig = r.fingerprints ? null : null;
const lf = sets.live.map((a) => E.fingerprintAgg(a, p, cfg)); // same as detect's (profiles unchanged, learn=false)
const eligible = lf.map((fp) => fp.signals.some((s) => s.severity >= 2 && s.kind !== "new_host"));
const botIdx = res.map((x, i) => i).filter((i) => sets.bots.has(res[i].entity) && eligible[i]);
console.log("bot sessions eligible", botIdx.map((i) => `${res[i].entity}@${new Date(res[i].start * 1000).toISOString().slice(11, 16)} nn=${res[i].nn_score.toFixed(3)}`).join(" "));
const pairs = []; for (const a of botIdx) for (const b of botIdx) if (a < b && res[a].entity !== res[b].entity) pairs.push(sparseDot(V[a], V[b]).toFixed(4));
console.log("bot pairwise sims", pairs.join(" "));
function clusters({ thr, maxNN = Infinity, window = Infinity }) {
  const idx = res.map((x, i) => i).filter((i) => eligible[i] && res[i].nn_score < maxNN);
  const parent = new Map(idx.map((i) => [i, i])); const find = (x) => { while (parent.get(x) !== x) { parent.set(x, parent.get(parent.get(x))); x = parent.get(x); } return x; };
  for (let u = 0; u < idx.length; u++) for (let w = u + 1; w < idx.length; w++) {
    const a = idx[u], b = idx[w];
    if (res[a].entity === res[b].entity || Math.abs(res[a].start - res[b].start) > window) continue;
    if (sparseDot(V[a], V[b]) >= thr) parent.set(find(a), find(b));
  }
  const g = new Map(); for (const i of idx) { const k = find(i); g.set(k, [...(g.get(k) || []), i]); }
  const out = [...g.values()].filter((m) => new Set(m.map((i) => res[i].entity)).size >= cfg.cluster_min_hosts);
  const bot = out.filter((m) => m.some((i) => sets.bots.has(res[i].entity)));
  return { clusters: out.length, flagged: out.reduce((a, m) => a + m.length, 0), benign_flagged: out.reduce((a, m) => a + m.filter((i) => !sets.bots.has(res[i].entity)).length, 0), bot_cluster_hosts: bot.map((m) => new Set(m.filter((i) => sets.bots.has(res[i].entity)).map((i) => res[i].entity)).size) };
}
for (const thr of [0.95, 0.97, 0.99, 0.995]) for (const maxNN of [Infinity, 0.99, 0.98]) for (const window of [Infinity, 3600, 900])
  console.log(JSON.stringify({ thr, maxNN, window, ...clusters({ thr, maxNN, window }) }));
