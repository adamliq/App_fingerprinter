// Baseline building, OUTLIER/CLUSTER hunting and threshold tuning - mirrors fortiprint/engine.py.
import { ProfileStore } from "./profiles.js";
import { fingerprintAgg } from "./fingerprint.js";
import { cosine } from "./embed.js";

export function metaOf(fp) {
  return { session_id: fp.session_id, entity: fp.entity, start: fp.start,
           signals: fp.signals.map((s) => s.kind), text: fp.text };
}

export function edgeTable(agg, limit = 40) {
  const edges = [...agg.edges].sort((a, b) =>
    (b.blocked > 0) - (a.blocked > 0) || (b.internal - a.internal) || (b.sent + b.rcvd) - (a.sent + a.rcvd));
  const out = edges.slice(0, limit).map((e) => ({
    dst: e.dst, service: e.service, internal: e.internal, flows: e.flows, blocked: e.blocked,
    sent: e.sent, rcvd: e.rcvd, offset_s: Math.round((e.first - agg.start) * 10) / 10,
  }));
  if (edges.length > limit) out.push({ note: `${edges.length - limit} more edges omitted` });
  return out;
}

/** Two passes: learn all host histories first, then fingerprint against them. */
export async function buildBaseline(aggs, cfg, embedder, store, { onProgress } = {}) {
  const profiles = new ProfileStore();
  for (const a of aggs) profiles.update(a);
  const batch = 500;
  for (let i = 0; i < aggs.length; i += batch) {
    const fps = aggs.slice(i, i + batch).map((a) => fingerprintAgg(a, profiles, cfg));
    await store.add(embedder.embed(fps), fps.map(metaOf));
    onProgress?.(Math.min(i + batch, aggs.length), aggs.length);
  }
  return profiles;
}

const clusterEligible = (fp) => fp.signals.some((s) => s.severity >= 2 && s.kind !== "new_host");

export async function detect(aggs, { cfg, profiles, embedder, store, learn = false }) {
  const fps = aggs.map((a) => fingerprintAgg(a, profiles, cfg));
  if (!fps.length) return { sessions: 0, anomalies: [], fingerprints: [], vectors: [], scores: [] };
  const V = embedder.embed(fps);

  const results = [];
  for (let i = 0; i < fps.length; i++) {
    const nn = await store.search(V[i], 3);
    const own = await store.search(V[i], 1, { onlyEntity: fps[i].entity });
    results.push({
      fp: fps[i], agg: aggs[i],
      nn_score: nn.length ? nn[0].score : -1,
      nn_session: nn.length ? nn[0].meta.session_id : null,
      own_history_score: own.length ? own[0].score : null,
      types: [],
    });
  }

  // OUTLIER: nothing in the baseline looks like this session.
  for (const r of results) if (r.nn_score < cfg.outlier_threshold) r.types.push("OUTLIER");

  // CLUSTER: near-identical sessions from different source IPs (union-find).
  const parent = fps.map((_, i) => i);
  const find = (x) => { while (parent[x] !== x) { parent[x] = parent[parent[x]]; x = parent[x]; } return x; };
  const eligible = fps.map((fp) => !cfg.cluster_require_signals || clusterEligible(fp));
  const sim = (i, j) => cosine(V[i], V[j]);
  const pairSims = new Map();
  for (let i = 0; i < fps.length; i++) {
    if (!eligible[i]) continue;
    for (let j = i + 1; j < fps.length; j++) {
      if (!eligible[j] || fps[i].entity === fps[j].entity) continue;
      const s = sim(i, j);
      if (s >= cfg.cluster_threshold) {
        parent[find(i)] = find(j);
        pairSims.set(`${i},${j}`, s);
      }
    }
  }
  const groups = new Map();
  fps.forEach((_, i) => { const r = find(i); if (!groups.has(r)) groups.set(r, []); groups.get(r).push(i); });
  let cid = 0;
  for (const members of groups.values()) {
    const hosts = [...new Set(members.map((m) => fps[m].entity))].sort();
    if (hosts.length < cfg.cluster_min_hosts) continue;
    cid++;
    const sims = [];
    for (const a of members) for (const b of members) if (a < b) sims.push(sim(a, b));
    for (const m of members) {
      results[m].types.push("CLUSTER");
      results[m].cluster = {
        id: `C${cid}`, hosts, size: members.length,
        min_similarity: Math.round(Math.min(...sims) * 1e4) / 1e4,
        max_similarity: Math.round(Math.max(...sims) * 1e4) / 1e4,
      };
      results[m].cluster_score = Math.max(...members.filter((o) => o !== m).map((o) => sim(m, o)));
    }
  }

  const r4 = (x) => (x === null || x === undefined ? null : Math.round(x * 1e4) / 1e4);
  const anomalies = results.filter((r) => r.types.length).map((r) => ({
    session_id: r.fp.session_id, entity: r.fp.entity, start: r.fp.start, end: r.fp.end, types: r.types,
    nn_score: r4(r.nn_score), nn_session: r.nn_session, own_history_score: r4(r.own_history_score),
    cluster: r.cluster || null, cluster_score: r4(r.cluster_score),
    signals: r.fp.signals.map(({ pillar, kind, severity, text }) => ({ pillar, kind, severity, text })),
    fingerprint: r.fp.text, features: r.fp.features, edges: edgeTable(r.agg),
  }));

  if (learn) {
    const clean = results.filter((r) => !r.types.length).map((r) => r.agg);
    for (const a of clean) profiles.update(a);
    if (clean.length) {
      const fps2 = clean.map((a) => fingerprintAgg(a, profiles, cfg));
      await store.add(embedder.embed(fps2), fps2.map(metaOf));
    }
  }

  const scores = results.map((r) => r.nn_score);
  const sorted = [...scores].sort((a, b) => a - b);
  return {
    sessions: fps.length,
    thresholds: { outlier: cfg.outlier_threshold, cluster: cfg.cluster_threshold },
    anomalies,
    // everything the UI needs for charts / graph / embedding map:
    results: results.map((r, i) => ({
      session_id: r.fp.session_id, entity: r.fp.entity, start: r.fp.start, end: r.fp.end,
      nn_score: r.nn_score, own_history_score: r.own_history_score, types: r.types,
      cluster: r.cluster?.id || null, signals: r.fp.signals.map((s) => s.kind), vectorIndex: i,
    })),
    vectors: V,
    aggs,
    score_distribution: { p50: sorted[Math.floor(sorted.length / 2)] },
  };
}

function percentile(xs, p) {
  const s = [...xs].sort((a, b) => a - b);
  if (!s.length) return NaN;
  const k = ((s.length - 1) * p) / 100;
  const f = Math.floor(k), c = Math.ceil(k);
  return f === c ? s[f] : s[f] + (s[c] - s[f]) * (k - f); // numpy "linear"
}

/** Thresholds from the baseline's own leave-one-out NN scores (see engine.tune in Python). */
export function tune(index, { outlierPct = 0.5, clusterPct = 99.5, margin = 0.02, maxQueries = 3000 } = {}) {
  const n = index.size;
  if (n < 10) throw new Error("need at least 10 baseline sessions to tune");
  const step = Math.max(1, Math.floor(n / maxQueries));
  const loo = [], cross = [];
  for (let i = 0; i < n; i += step) {
    const q = index.vector(i);
    const ent = index.meta[i].entity;
    let best = -Infinity, bestCross = -Infinity;
    for (let j = 0; j < n; j++) {
      if (j === i) continue;
      const s = cosine(q, index.vector(j));
      if (s > best) best = s;
      if (index.meta[j].entity !== ent && s > bestCross) bestCross = s;
    }
    loo.push(best);
    if (bestCross > -Infinity) cross.push(bestCross);
  }
  return {
    baseline_sessions: n, sampled: loo.length,
    loo_nn: { 0.5: percentile(loo, 0.5), 1: percentile(loo, 1), 5: percentile(loo, 5), 50: percentile(loo, 50) },
    cross_host_nn: { 50: percentile(cross, 50), 99: percentile(cross, 99), 99.5: percentile(cross, 99.5) },
    suggested_outlier_threshold: Math.round((percentile(loo, outlierPct) - margin) * 1e4) / 1e4,
    suggested_cluster_threshold: Math.round(Math.min(0.995, percentile(cross, clusterPct) + 0.01) * 1e4) / 1e4,
    loo, cross,
  };
}
