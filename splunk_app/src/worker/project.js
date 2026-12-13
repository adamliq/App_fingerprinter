// 2-D "embedding maps" of session vectors, computed in the worker.
//
//  * pca2: exact linear projection onto the top-2 principal components,
//    via block power iteration that only touches the sparse non-zeros
//    (O(nnz) per iteration, no dense n x 2048 matrix).
//  * umapLayout: non-linear UMAP map (umap-js) fed with the *exact*
//    k-nearest-neighbour graph from the vector store; seeded PRNG, so the
//    same data gives the same picture.
import { UMAP } from "umap-js";
import { SparseVectorStore } from "../vdb/sparse.js";

function seeded(seed) { let s = seed >>> 0; return () => ((s = (Math.imul(s, 1664525) + 1013904223) >>> 0) / 2 ** 32); }

/** rows: [{idx, val}] sparse unit vectors. Returns {xy: Float32Array(2n), explained: [l1, l2]} */
export function pca2(rows, dim, { iterations = 60 } = {}) {
  const n = rows.length;
  const xy = new Float32Array(2 * n);
  if (n < 3) return { xy, explained: [0, 0] };
  const mu = new Float64Array(dim);
  for (const r of rows) for (let j = 0; j < r.idx.length; j++) mu[r.idx[j]] += r.val[j] / n;
  const rnd = seeded(42);
  let W = [Float64Array.from({ length: dim }, () => rnd() - 0.5), Float64Array.from({ length: dim }, () => rnd() - 0.5)];
  const dotS = (r, w) => { let s = 0; for (let j = 0; j < r.idx.length; j++) s += r.val[j] * w[r.idx[j]]; return s; };
  const dotD = (a, b) => { let s = 0; for (let i = 0; i < a.length; i++) s += a[i] * b[i]; return s; };
  const orth = (ws) => {
    const out = [];
    for (const w of ws) {
      const v = Float64Array.from(w);
      for (const u of out) { const p = dotD(v, u); for (let i = 0; i < dim; i++) v[i] -= p * u[i]; }
      const nrm = Math.sqrt(dotD(v, v)) || 1;
      for (let i = 0; i < dim; i++) v[i] /= nrm;
      out.push(v);
    }
    return out;
  };
  W = orth(W);
  let eig = [0, 0];
  for (let it = 0; it < iterations; it++) {
    const Z = W.map(() => new Float64Array(dim));
    for (let c = 0; c < 2; c++) {
      const muW = dotD(mu, W[c]);
      for (const r of rows) {
        const t = dotS(r, W[c]) - muW; // (x - mu) . w
        for (let j = 0; j < r.idx.length; j++) Z[c][r.idx[j]] += t * r.val[j];
      }
      // subtract mu * sum_i t_i ; sum_i t_i == 0 by construction of centring, kept for numeric hygiene
      let sumT = 0; for (const r of rows) sumT += dotS(r, W[c]) - muW;
      for (let i = 0; i < dim; i++) Z[c][i] = (Z[c][i] - mu[i] * sumT) / n;
    }
    eig = Z.map((z, c) => dotD(z, W[c]));
    W = orth(Z);
  }
  // stable orientation: make the largest-magnitude loading positive
  for (const w of W) {
    let m = 0; for (let i = 1; i < dim; i++) if (Math.abs(w[i]) > Math.abs(w[m])) m = i;
    if (w[m] < 0) for (let i = 0; i < dim; i++) w[i] = -w[i];
  }
  const m0 = dotD(mu, W[0]), m1 = dotD(mu, W[1]);
  rows.forEach((r, i) => { xy[2 * i] = dotS(r, W[0]) - m0; xy[2 * i + 1] = dotS(r, W[1]) - m1; });
  return { xy, explained: eig };
}

function mulberry32(a) {
  return () => { a |= 0; a = (a + 0x6d2b79f5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
}
const tick = () => new Promise((r) => setTimeout(r, 0));

/**
 * UMAP on the vector database's exact kNN graph (umap-js with
 * setPrecomputedKNN, so umap-js never runs its own approximate search).
 * items: [{entity, sparse}] -> {xy: Float32Array(2n), edges: [[i, j, sim]]}
 */
export async function umapLayout(items, dim, { k = 15, minDist = 0.1, seed = 42, onProgress, signal } = {}) {
  const n = items.length;
  k = Math.max(2, Math.min(k, n - 2));
  const store = new SparseVectorStore({ dim, name: "map" });
  store.add(items.map((x) => x.sparse), items.map((x, i) => ({ session_id: `p${i}`, entity: x.entity })));
  const knnIdx = [], knnDist = [], edges = [];
  for (let i = 0; i < n; i++) {
    const hits = store.search(items[i].sparse, k, { excludeRows: [i] });
    knnIdx.push([i, ...hits.map((h) => h.row)]);
    knnDist.push([0, ...hits.map((h) => Math.max(0, 1 - h.score))]);
    for (const h of hits.slice(0, 4)) if (i < h.row) edges.push([i, h.row, h.score]);
    if (i % 500 === 0) { onProgress?.(i, n, "exact kNN graph"); await tick(); if (signal?.aborted) throw new DOMException("cancelled", "AbortError"); }
  }
  const seedXY = pca2(items.map((x) => x.sparse), dim).xy;
  const X = Array.from({ length: n }, (_, i) => [seedXY[2 * i], seedXY[2 * i + 1]]);
  const umap = new UMAP({ nComponents: 2, nNeighbors: k + 1, minDist, random: mulberry32(seed) });
  umap.setPrecomputedKNN(knnIdx, knnDist);
  const epochs = umap.initializeFit(X);
  for (let e = 0; e < epochs; e++) {
    umap.step();
    if (e % 20 === 0) { onProgress?.(e, epochs, "UMAP epochs"); await tick(); if (signal?.aborted) throw new DOMException("cancelled", "AbortError"); }
  }
  const emb = umap.getEmbedding();
  const xy = new Float32Array(2 * n);
  emb.forEach((p, i) => { xy[2 * i] = p[0]; xy[2 * i + 1] = p[1]; });
  return { xy, edges };
}
