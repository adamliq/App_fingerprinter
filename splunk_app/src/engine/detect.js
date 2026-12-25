// Baseline building, OUTLIER/CLUSTER hunting and threshold tuning - mirrors fortiprint/engine.py.
import { ProfileStore } from "./profiles.js";
import { fingerprintAgg } from "./fingerprint.js";
import { cosine } from "./embed.js";
import { SparseVectorStore, toSparse, sparseDot } from "../vdb/sparse.js";
import { pyRound } from "./pyfmt.js";

export function metaOf(fp) {
  return { session_id: fp.session_id, entity: fp.entity, start: fp.start,
           signals: fp.signals.map((s) => s.kind), text: fp.text };
}

/**
 * One connection (as graph.py _edge_row): permitted (allowed) and blocked flows, first and last contact,
 * and the timing (mean interval, CV) once the edge has at least minIntervals intervals.
 */
function edgeRow(e, agg, minIntervals) {
  const timed = e.flows - 1 >= minIntervals;
  return {
    dst: e.dst, service: e.service, internal: e.internal, flows: e.flows, blocked: e.blocked,
    sent: e.sent, rcvd: e.rcvd, offset_s: pyRound(e.first - agg.start, 1),
    allowed: e.flows - e.blocked, last_s: pyRound(e.last - agg.start, 1), n_iv: e.flows - 1,
    every_s: timed ? pyRound(e.iv_mean, 1) : null,
    cv: !timed || e.iv_cv === null || e.iv_cv === undefined ? null : pyRound(e.iv_cv, 2),
  };
}

/** The most informative edges for an analyst: blocked/internal/high-volume first (graph.py edge_table). */
export function edgeTable(agg, limit = 40, minIntervals = 5) {
  const edges = [...agg.edges].sort((a, b) =>
    (b.blocked > 0) - (a.blocked > 0) || (b.internal - a.internal) || (b.sent + b.rcvd) - (a.sent + a.rcvd));
  const out = edges.slice(0, limit).map((e) => edgeRow(e, agg, minIntervals));
  if (edges.length > limit) out.push({ note: `${edges.length - limit} more edges omitted` });
  return out;
}

/** The first `limit` edges in first-contact order (the aggregate's edge order), as edgeTable rows (graph.py edge_sequence). */
export function edgeSequence(agg, limit = 40, minIntervals = 5) {
  return agg.edges.slice(0, limit).map((e) => edgeRow(e, agg, minIntervals));
}

const byTime = (a, b) => a.start - b.start || (a.entity < b.entity ? -1 : a.entity > b.entity ? 1 : 0);

/**
 * Fingerprint sessions for the baseline in time order, each against the host
 * history *before* it, then fold it into that history (profiles is updated in
 * place). This is how live sessions are fingerprinted, so a first visit to a
 * printer looks the same in the baseline as it does live: fingerprinting the
 * baseline against final profiles instead strips every novelty signal from it,
 * and ordinary novelty then reads as an outlier (stress/README.md: 12% of
 * sessions flagged vs 1.6%). Returns the fingerprints in time order.
 */
export function fingerprintInOrder(aggs, profiles, cfg) {
  const fps = [];
  for (const a of [...aggs].sort(byTime)) {
    fps.push(fingerprintAgg(a, profiles, cfg));
    profiles.update(a);
  }
  return fps;
}

/** Fingerprint every session against the history before it (fingerprintInOrder), embed, store. */
export async function buildBaseline(aggs, cfg, embedder, store, { onProgress } = {}) {
  const profiles = new ProfileStore();
  const all = fingerprintInOrder(aggs, profiles, cfg);
  const batch = 500;
  for (let i = 0; i < all.length; i += batch) {
    const fps = all.slice(i, i + batch);
    await store.add(embedder.embed(fps), fps.map(metaOf));
    onProgress?.(Math.min(i + batch, all.length), all.length);
  }
  return profiles;
}

const clusterEligible = (fp) => fp.signals.some((s) => s.severity >= 2 && s.kind !== "new_host");

const tick = () => new Promise((r) => setTimeout(r, 0));

export async function detect(aggs, { cfg, profiles, embedder, store, learn = false, onProgress, signal }) {
  const fps = aggs.map((a) => fingerprintAgg(a, profiles, cfg));
  if (!fps.length) {
    return { sessions: 0, thresholds: { outlier: cfg.outlier_threshold, cluster: cfg.cluster_threshold },
             anomalies: [], results: [], fingerprints: [], vectors: [], scores: [] };
  }
  // sparse vectors only: a dense 2048-float copy per live session costs 8 KB each
  const SV = fps.map((fp) => (embedder.embedSparse ? embedder.embedSparse(fp) : toSparse(embedder.embedOne(fp))));
  const dense = store.searchWithOwn ? null : embedder.embed(fps); // reference FlatIndex path (tests)

  const results = [];
  for (let i = 0; i < fps.length; i++) {
    if (i % 200 === 0) {
      onProgress?.(i, fps.length, "nearest neighbours");
      await tick();
      if (signal?.aborted) throw new DOMException("aborted", "AbortError");
    }
    const { nn, own } = store.searchWithOwn // only the nearest neighbour is used
      ? store.searchWithOwn(SV[i], 1, fps[i].entity)
      : { nn: await store.search(dense[i], 1), own: await store.search(dense[i], 1, { onlyEntity: fps[i].entity }) };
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

  // CLUSTER: near-identical sessions from different source IPs (union-find
  // over pairs found by an exact range search in a temporary sparse index).
  const parent = fps.map((_, i) => i);
  const find = (x) => { while (parent[x] !== x) { parent[x] = parent[parent[x]]; x = parent[x]; } return x; };
  // signals (if required) and no near-exact match in the baseline: see cluster_max_nn in config.py
  const maxNN = Number.isFinite(cfg.cluster_max_nn) ? cfg.cluster_max_nn : Infinity;
  const eligible = fps.map((fp, i) => (!cfg.cluster_require_signals || clusterEligible(fp)) && results[i].nn_score < maxNN);
  const live = new SparseVectorStore({ dim: embedder.dim || 2048, name: "live" });
  const rowOf = new Map();
  fps.forEach((fp, i) => {
    if (!eligible[i]) return;
    const [r] = live.add([SV[i]], [{ entity: fp.entity, start: fp.start }]);
    rowOf.set(r, i);
  });
  let scanned = 0;
  for (const [r, i] of rowOf) {
    for (const hit of live.range(SV[i], cfg.cluster_threshold, { excludeEntity: fps[i].entity, sort: false })) {
      if (hit.row > r) parent[find(i)] = find(rowOf.get(hit.row));
    }
    if (++scanned % 200 === 0) { // all-pairs within the batch: stay cancellable and show progress
      onProgress?.(scanned, rowOf.size, "cluster");
      await tick();
      if (signal?.aborted) throw new DOMException("aborted", "AbortError");
    }
  }
  const sim = (i, j) => sparseDot(SV[i], SV[j]);
  const groups = new Map();
  fps.forEach((_, i) => { const r = find(i); if (!groups.has(r)) groups.set(r, []); groups.get(r).push(i); });
  let cid = 0;
  for (const members of groups.values()) {
    const hosts = [...new Set(members.map((m) => fps[m].entity))].sort();
    if (hosts.length < cfg.cluster_min_hosts) continue;
    cid++;
    let lo = Infinity, hi = -Infinity;
    const best = new Map(members.map((m) => [m, -Infinity]));
    for (const a of members) for (const b of members) {
      if (a >= b) continue;
      const s = sim(a, b);
      lo = Math.min(lo, s); hi = Math.max(hi, s);
      best.set(a, Math.max(best.get(a), s)); best.set(b, Math.max(best.get(b), s));
    }
    for (const m of members) {
      results[m].types.push("CLUSTER");
      results[m].cluster = {
        id: `C${cid}`, hosts, size: members.length,
        min_similarity: Math.round(lo * 1e4) / 1e4,
        max_similarity: Math.round(hi * 1e4) / 1e4,
      };
      results[m].cluster_score = best.get(m);
    }
  }

  const r4 = (x) => (x === null || x === undefined ? null : Math.round(x * 1e4) / 1e4);
  const anomalies = results.filter((r) => r.types.length).map((r) => ({
    session_id: r.fp.session_id, entity: r.fp.entity, start: r.fp.start, end: r.fp.end, types: r.types,
    nn_score: r4(r.nn_score), nn_session: r.nn_session, own_history_score: r4(r.own_history_score),
    cluster: r.cluster || null, cluster_score: r4(r.cluster_score),
    signals: r.fp.signals.map(({ pillar, kind, severity, text, details }) => ({ pillar, kind, severity, text, details })),
    fingerprint: r.fp.text, features: r.fp.features,
    edges: edgeTable(r.agg, 40, cfg.min_timing_intervals),
    edges_in_time_order: edgeSequence(r.agg, 40, cfg.min_timing_intervals),
  }));

  if (learn) {
    const clean = results.filter((r) => !r.types.length).map((r) => r.agg);
    if (clean.length) {
      const fps2 = fingerprintInOrder(clean, profiles, cfg);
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
    vectors: SV,
    fingerprints: fps,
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

/**
 * Outlier threshold from the baseline's own leave-one-out NN scores (see
 * engine.tune in Python, which also says why the cluster threshold is not
 * tuned - cross-host scores are returned for reference only). `index` is a
 * SparseVectorStore (fast path) or a FlatIndex.
 */
export function tune(index, { outlierPct = 0.5, margin = 0.02, maxQueries = 3000, onProgress } = {}) {
  const rows = index.rows ? [...index.rows()] : Array.from({ length: index.size }, (_, i) => i);
  const n = rows.length;
  if (n < 10) throw new Error("need at least 10 baseline sessions to tune");
  const step = Math.max(1, Math.floor(n / maxQueries));
  const loo = [], cross = [];
  for (let k = 0; k < n; k += step) {
    const i = rows[k];
    let best = -Infinity, bestCross = -Infinity;
    if (index.looStats) {
      ({ best, bestCross } = index.looStats(i));
    } else {
      const q = index.vector(i);
      const ent = index.meta[i].entity;
      for (let j = 0; j < index.size; j++) {
        if (j === i) continue;
        const s = cosine(q, index.vector(j));
        if (s > best) best = s;
        if (index.meta[j].entity !== ent && s > bestCross) bestCross = s;
      }
    }
    loo.push(best);
    if (bestCross > -Infinity) cross.push(bestCross);
    if (onProgress && loo.length % 250 === 0) onProgress(loo.length, Math.ceil(n / step));
  }
  return {
    baseline_sessions: n, sampled: loo.length,
    loo_nn: { 0.5: percentile(loo, 0.5), 1: percentile(loo, 1), 5: percentile(loo, 5), 50: percentile(loo, 50) },
    cross_host_nn: cross.length ? { 50: percentile(cross, 50), 99: percentile(cross, 99), 99.5: percentile(cross, 99.5) } : {},
    suggested_outlier_threshold: Math.round((percentile(loo, outlierPct) - margin) * 1e4) / 1e4,
    suggested_cluster_threshold: null, // not tuned, see above
    loo, cross,
  };
}
