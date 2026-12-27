// Baseline building, OUTLIER/CLUSTER hunting and threshold tuning - mirrors fortiprint/engine.py.
import { ProfileStore } from "./profiles.js";
import { fingerprintAgg } from "./fingerprint.js";
import { cosine } from "./embed.js";
import { SparseVectorStore, toSparse, sparseDot } from "../vdb/sparse.js";
import { pyRound } from "./pyfmt.js";
import { patternKeys, listedMatch } from "./analyst.js";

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

const cmpVal = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

/**
 * Table order (graph.py _table_key): edges with measurable timing first, then permitted ones by bytes, then fully
 * blocked ones by flows; ties by destination, then service. A scan's hundreds of one-flow blocked probes no longer
 * push a large transfer or a timed connection out of the table.
 */
function tableOrder(minIntervals) {
  return (a, b) => {
    const ta = a.flows - 1 >= minIntervals, tb = b.flows - 1 >= minIntervals, oa = a.flows > a.blocked, ob = b.flows > b.blocked;
    if (ta !== tb) return ta ? -1 : 1;
    if (oa !== ob) return oa ? -1 : 1;
    return (oa ? cmpVal(b.sent + b.rcvd, a.sent + a.rcvd) : cmpVal(b.flows, a.flows)) || cmpVal(a.dst, b.dst) || cmpVal(a.service, b.service);
  };
}

/** The most telling edges for an analyst (tableOrder), at most `limit`, with a note of how many are left out (graph.py edge_table). */
export function edgeTable(agg, limit = 40, minIntervals = 5) {
  const edges = [...agg.edges].sort(tableOrder(minIntervals));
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

/**
 * Whether a session starting at `start` is a cap-boundary session: with a session cap > 0, it starts less than
 * idle_gap after a multiple of the cap (UTC), for the cap and idle gap the session was cut with. A session the cap
 * started (a continuation) always starts there: its activity's previous flow was before the boundary and at most
 * idle_gap earlier. A session that really begins in that interval is one too. Such a window is a snapshot of
 * activity already running, which resembles other sessions less than a real start does, so these sessions may have
 * their own OUTLIER threshold (cap_outlier_threshold). The same arithmetic as engine.cap_boundary in Python.
 */
export function capBoundary(start, cap, idle) {
  return cap > 0 && start - Math.floor(start / cap) * cap < idle;
}

// The cap and idle gap sessions were cut with: `cut` (a run's or a dataset's session settings), else cfg's.
const cutOf = (cut, cfg) => ({ session_cap: Number((cut ?? cfg).session_cap) || 0, idle_gap: Number((cut ?? cfg).idle_gap) });
// The cut of each of n sessions: `cut` is one cut for all of them, or a list with each session's own (inputs cut in
// different ways, e.g. files exported with and without the session cap), so a session is a cap-boundary session by
// the settings its own file was cut with, whatever is loaded with it.
const cutsFor = (cut, cfg, n) => (Array.isArray(cut) ? cut.map((c) => cutOf(c, cfg)) : new Array(n).fill(cutOf(cut, cfg)));
// the configured cap-boundary threshold, or null (unset: cap-boundary sessions use outlier_threshold)
const capThresholdOf = (cfg) => (typeof cfg.cap_outlier_threshold === "number" ? cfg.cap_outlier_threshold : null);

const clusterEligible = (fp) => fp.signals.some((s) => s.severity >= 2 && s.kind !== "new_host");

const tick = () => new Promise((r) => setTimeout(r, 0));

/**
 * OUTLIER and CLUSTER hunt. `cut`: the session settings the sessions were cut with ({session_cap, idle_gap}; default
 * cfg's), or a list with each session's own in the order of aggs, which decide the cap-boundary sessions; a
 * cap-boundary session is OUTLIER below cap_outlier_threshold when that is set, else below outlier_threshold.
 */
export async function detect(aggs, { cfg, profiles, embedder, store, learn = false, onProgress, signal, cut = null }) {
  const fps = aggs.map((a) => fingerprintAgg(a, profiles, cfg));
  const capThr = capThresholdOf(cfg);
  const thresholds = { outlier: cfg.outlier_threshold, cluster: cfg.cluster_threshold, cap_outlier: capThr };
  if (!fps.length) {
    return { sessions: 0, thresholds, anomalies: [], results: [], fingerprints: [], vectors: [], scores: [] };
  }
  if (Array.isArray(cut) && cut.length !== aggs.length) throw new Error("detect: one cut per session is needed");
  const cuts = cutsFor(cut, cfg, aggs.length);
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

  // OUTLIER: nothing in the baseline looks like this session. A cap-boundary session is compared with the
  // cap-boundary threshold when one is set; it is never left out.
  results.forEach((r, i) => {
    if (capBoundary(r.fp.start, cuts[i].session_cap, cuts[i].idle_gap)) r.cap_boundary = true;
    if (r.nn_score < (r.cap_boundary && capThr !== null ? capThr : cfg.outlier_threshold)) r.types.push("OUTLIER");
  });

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
    ...(r.cap_boundary ? { cap_boundary: true } : {}),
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
  // the unflagged sessions with a pattern: listed, never flagged and never assessed (only OUTLIER and CLUSTER flag a
  // session), in the shape of the Python report's pattern_matches; analyseAll's pattern summary reads them
  const listed = [];
  return {
    sessions: fps.length,
    thresholds,
    anomalies,
    // everything the UI needs for charts / graph / embedding map:
    // patterns: the keys of the session's pattern matches, only when it has one (flagged or not)
    results: results.map((r, i) => {
      const patterns = patternKeys(r.fp.signals, r.fp.features);
      const out = {
        session_id: r.fp.session_id, entity: r.fp.entity, start: r.fp.start, end: r.fp.end,
        nn_score: r.nn_score, own_history_score: r.own_history_score, types: r.types, ...(r.cap_boundary ? { cap_boundary: true } : {}),
        cluster: r.cluster?.id || null, signals: r.fp.signals.map((s) => s.kind), ...(patterns ? { patterns } : {}), vectorIndex: i,
      };
      if (patterns && !r.types.length) listed.push(listedMatch(out, cfg));
      return out;
    }),
    pattern_matches: listed,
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

// Cap-boundary sessions a baseline needs (in the tune sample) before they get a threshold of their own.
export const CAP_TUNE_MIN = 50;
/**
 * Why there is no cap-boundary threshold suggestion: too few such sessions (n in the baseline). A suggestion only:
 * applying the result clears the threshold. Same text in engine.py.
 */
export const capTuneNote = (n) => `Not enough cap-boundary sessions in the baseline for a threshold of their own (${n} of the `
  + `${CAP_TUNE_MIN} needed): applying this result clears the cap-boundary threshold, so they use the outlier threshold.`;
const looPercentiles = (v) => (v.length ? { 0.5: percentile(v, 0.5), 1: percentile(v, 1), 5: percentile(v, 5), 50: percentile(v, 50) } : {});
const suggest = (v, pct, margin) => Math.round((percentile(v, pct) - margin) * 1e4) / 1e4;

/**
 * Outlier thresholds from the baseline's own leave-one-out NN scores (see
 * engine.tune in Python, which also says why the cluster threshold is not
 * tuned - cross-host scores are returned for reference only). `index` is a
 * SparseVectorStore (fast path) or a FlatIndex.
 *
 * The overall figures (sampled, loo_nn, cross_host_nn, and loo and cross for the histograms) come from an even
 * sample of the baseline: every step-th row, step = max(1, floor(n / maxQueries)). `cut` ({session_cap, idle_gap}):
 * the settings the baseline's sessions were cut with. With a session cap, the cap-boundary sessions (capBoundary) and
 * the others are also sampled each on their own, every max(1, floor(n_group / maxQueries))-th row of the group, so a
 * small group is not thinned to a handful; those samples give groups and the two suggestions, while the overall
 * figures keep the even sample, so a small group is not over-represented there either. Each sampled row is searched
 * once, against the whole baseline. suggested_outlier_threshold comes from the other sessions (all of the even sample,
 * when the other sessions' sample has fewer than 10), so the cap-boundary ones do not drag it down for every session,
 * and suggested_cap_outlier_threshold from the cap-boundary sessions when their sample holds at least CAP_TUNE_MIN
 * of them (else null, with cap_outlier_note). Without a cap there is one group, the even sample, as before, and
 * suggested_cap_outlier_threshold is null.
 */
export function tune(index, { outlierPct = 0.5, margin = 0.02, maxQueries = 3000, onProgress, cut = null } = {}) {
  const rows = index.rows ? [...index.rows()] : Array.from({ length: index.size }, (_, i) => i);
  const n = rows.length;
  if (n < 10) throw new Error("need at least 10 baseline sessions to tune");
  const cap = Number(cut?.session_cap) || 0, idle = Number(cut?.idle_gap);
  const startOf = (i) => (index.rows ? index.meta(i).start : index.meta[i].start);
  const other = [], edge = [];
  for (const i of rows) (cap > 0 && capBoundary(startOf(i), cap, idle) ? edge : other).push(i);
  const every = (g, step) => { const out = []; for (let k = 0; k < g.length; k += step) out.push(g[k]); return out; };
  const even = every(rows, Math.max(1, Math.floor(n / maxQueries)));
  // without a cap the one group's sample is the even sample itself
  const samples = cap > 0 ? [other, edge].map((g) => every(g, Math.max(1, Math.floor(g.length / maxQueries)))) : [even];
  const planned = new Set([...even, ...samples.flat()]).size;
  const seen = new Map(); // row -> {best, bestCross}: each sampled row is searched once
  const stats = (i) => {
    let st = seen.get(i);
    if (st) return st;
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
    seen.set(i, (st = { best, bestCross }));
    if (onProgress && seen.size % 250 === 0) onProgress(seen.size, planned);
    return st;
  };
  const loo = [], cross = [];
  for (const i of even) {
    const { best, bestCross } = stats(i);
    loo.push(best);
    if (bestCross > -Infinity) cross.push(bestCross);
  }
  const looOf = samples.map((g) => g.map((i) => stats(i).best));
  const out = {
    baseline_sessions: n, sampled: loo.length,
    loo_nn: looPercentiles(loo),
    cross_host_nn: cross.length ? { 50: percentile(cross, 50), 99: percentile(cross, 99), 99.5: percentile(cross, 99.5) } : {},
    // the other sessions' scores; the even sample's when they are too few (a baseline of cap-boundary sessions)
    suggested_outlier_threshold: suggest(looOf[0].length >= 10 ? looOf[0] : loo, outlierPct, margin),
    suggested_cluster_threshold: null, // not tuned, see above
    suggested_cap_outlier_threshold: null,
  };
  if (cap > 0) {
    if (looOf[1].length >= CAP_TUNE_MIN) out.suggested_cap_outlier_threshold = suggest(looOf[1], outlierPct, margin);
    else out.cap_outlier_note = capTuneNote(edge.length);
    out.groups = {
      other: { sessions: other.length, sampled: looOf[0].length, loo_nn: looPercentiles(looOf[0]) },
      cap_boundary: { sessions: edge.length, sampled: looOf[1].length, loo_nn: looPercentiles(looOf[1]) },
    };
  }
  out.loo = loo;
  out.cross = cross;
  return out;
}
