// Rank quality: for each attack session, how many benign live sessions score lower (look stranger)?
// Compares a baseline fingerprinted against final host profiles ("final", the old behaviour)
// with one fingerprinted in time order ("progressive", what the engine does now).
// Usage: DATA=<dir with spl_bench --rows output> node rank_baseline_modes.mjs
import { readFileSync } from "node:fs";
const R = new URL("../../src", import.meta.url).pathname;
const { makeConfig, ProfileStore, fingerprintAgg, HashingEmbedder, detect } = await import(`${R}/engine/index.js`);
const { SparseVectorStore } = await import(`${R}/vdb/sparse.js`);
const S = process.env.DATA || "."; // aggs_baseline5.json, aggs_live.json, truth_2026-11-07.json from spl_bench --sliced --rows
const base = JSON.parse(readFileSync(`${S}/aggs_baseline5.json`, "utf8")).sort((a, b) => a.start - b.start);
const live = JSON.parse(readFileSync(`${S}/aggs_live.json`, "utf8")).sort((a, b) => a.start - b.start);
const truth = JSON.parse(readFileSync(`${S}/truth_2026-11-07.json`, "utf8"));
const atkAt = new Map(truth.attacks.flatMap((a) => a.hosts.map((h) => [h, a])));
const cfg = makeConfig({}); const emb = new HashingEmbedder();
const isAttack = (r) => { const a = atkAt.get(r.entity); if (!a) return false; const t0 = Date.parse(`${truth.day}T${a.at || "00:00"}:00Z`) / 1000; return Math.abs(r.start - t0) < 3600 || !a.at; };
console.log(JSON.stringify(truth.attacks.map((a) => ({ n: a.name, at: a.at, h: a.hosts.length }))));
for (const mode of ["final", "progressive"]) {
  const p = new ProfileStore(); const fps = [];
  if (mode === "final") { for (const a of base) p.update(a); for (const a of base) fps.push(fingerprintAgg(a, p, cfg)); }
  else for (const a of base) { fps.push(fingerprintAgg(a, p, cfg)); p.update(a); }
  const st = new SparseVectorStore({ name: mode });
  st.add(fps.map((f) => emb.embedSparse(f)), fps.map((f) => ({ session_id: f.session_id, entity: f.entity, start: f.start })));
  const r = await detect(live, { cfg: { ...cfg, outlier_threshold: 0 }, profiles: p, embedder: emb, store: st });
  const res = r.results;
  const benign = res.filter((x) => !atkAt.has(x.entity)).map((x) => x.nn_score).sort((a, b) => a - b);
  const atk = res.filter((x) => atkAt.has(x.entity)).map((x) => ({ h: x.entity, t: new Date(x.start * 1000).toISOString().slice(11, 16), nn: Number(x.nn_score.toFixed(4)),
    benign_below: benign.filter((b) => b <= x.nn_score).length }));
  const q = (p) => benign[Math.floor((benign.length - 1) * p / 100)].toFixed(4);
  console.log(mode, "benign", benign.length, "p0.5", q(0.5), "p1", q(1), "p2", q(2), "p5", q(5), "p10", q(10));
  for (const a of atk.sort((a, b) => a.h.localeCompare(b.h) || a.t.localeCompare(b.t))) console.log("  ", JSON.stringify(a));
}
