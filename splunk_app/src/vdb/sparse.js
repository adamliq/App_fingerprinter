// fpvdb - an exact, sparse, in-browser vector store.
//
// fortiprint vectors are signed feature-hashed bags of tokens: 2048 dims but
// only ~30-60 non-zeros per session. Storing them sparse (CSR rows plus a
// lazily rebuilt inverted index per dimension) gives *exact* cosine search -
// identical results to the Python NumpyStore - at a few milliseconds per query
// over 100k sessions, without the memory of a dense matrix (2048 x 4 bytes per
// row) or the recall loss of an ANN graph (a missed neighbour would become a
// false OUTLIER).
//
// Rows carry columnar metadata (entity, start time, session id, signal kinds)
// so searches can filter by entity ("other hosts only" / "this host only"),
// by time and by row id without touching documents. Larger per-session
// documents (fingerprint text, features, edges) live outside the store - see
// db.js - and are fetched lazily.

import { FORMAT_VERSION } from "../engine/version.js";

const ALIVE = 1;

function grow(arr, need) {
  if (need <= arr.length) return arr;
  let cap = Math.max(16, arr.length);
  while (cap < need) cap *= 2;
  const out = new arr.constructor(cap);
  out.set(arr);
  return out;
}

/** Dense Float32Array (or {idx, val}) -> {idx: Uint16Array, val: Float32Array} sorted by idx. */
export function toSparse(v) {
  if (v && v.idx && v.val) return v;
  let nz = 0;
  for (let i = 0; i < v.length; i++) if (v[i] !== 0) nz++;
  const idx = new Uint16Array(nz), val = new Float32Array(nz);
  for (let i = 0, j = 0; i < v.length; i++) if (v[i] !== 0) { idx[j] = i; val[j++] = v[i]; }
  return { idx, val };
}

export function sparseDot(a, b) {
  let i = 0, j = 0, s = 0;
  while (i < a.idx.length && j < b.idx.length) {
    const x = a.idx[i], y = b.idx[j];
    if (x === y) { s += a.val[i++] * b.val[j++]; } else if (x < y) i++; else j++;
  }
  return s;
}

export class SparseVectorStore {
  constructor({ dim = 2048, name = "default" } = {}) {
    if (dim > 65536) throw new Error("fpvdb stores dimension indices as uint16 (dim <= 65536)");
    this.name = name;
    this.dim = dim;
    // the fingerprint format of the vectors (version.js); collections saved before it was recorded are 1
    this.fingerprintFormat = FORMAT_VERSION;
    this.n = 0;        // rows, including soft-deleted ones
    this.nnz = 0;
    this.rowPtr = new Uint32Array(1025);
    this.cols = new Uint16Array(1 << 14);
    this.vals = new Float32Array(1 << 14);
    this.entityOf = new Int32Array(1024);
    this.startOf = new Float64Array(1024);
    this.flags = new Uint8Array(1024);
    this.sessionIds = [];
    this.signals = [];       // per row: array of signal kinds (strings)
    this.entities = [];      // interned entity names
    this.entityIndex = new Map();
    this.rowOfSession = new Map();
    this.alive = 0;
    this._inv = null;        // {off, pid, pw} - built on demand
    this._acc = null;
  }

  get size() { return this.alive; }

  _entityId(name, create = true) {
    let id = this.entityIndex.get(name);
    if (id === undefined && create) {
      id = this.entities.length;
      this.entities.push(name);
      this.entityIndex.set(name, id);
    }
    return id === undefined ? -1 : id;
  }

  /**
   * Append rows. vectors: dense Float32Array[] or sparse {idx,val}[];
   * metas: [{session_id, entity, start, signals}]. A session id that is
   * already stored is replaced (the old row is soft-deleted), so re-running a
   * baseline over an overlapping time range does not double-count sessions.
   * Returns the new row ids.
   */
  add(vectors, metas) {
    const ids = [];
    for (let k = 0; k < vectors.length; k++) {
      const sv = toSparse(vectors[k]);
      const m = metas[k] || {};
      const prev = m.session_id != null ? this.rowOfSession.get(m.session_id) : undefined;
      if (prev !== undefined) this._kill(prev);
      const r = this.n;
      this.rowPtr = grow(this.rowPtr, r + 2);
      this.cols = grow(this.cols, this.nnz + sv.idx.length);
      this.vals = grow(this.vals, this.nnz + sv.idx.length);
      this.entityOf = grow(this.entityOf, r + 1);
      this.startOf = grow(this.startOf, r + 1);
      this.flags = grow(this.flags, r + 1);
      this.cols.set(sv.idx, this.nnz);
      this.vals.set(sv.val, this.nnz);
      this.nnz += sv.idx.length;
      this.rowPtr[r + 1] = this.nnz;
      this.entityOf[r] = this._entityId(m.entity ?? "");
      this.startOf[r] = m.start ?? 0;
      this.flags[r] = ALIVE;
      this.sessionIds[r] = m.session_id ?? null;
      this.signals[r] = m.signals || [];
      if (m.session_id != null) this.rowOfSession.set(m.session_id, r);
      this.n++;
      this.alive++;
      ids.push(r);
    }
    this._inv = null;
    return ids;
  }

  _kill(r) {
    if (this.flags[r] & ALIVE) {
      this.flags[r] &= ~ALIVE;
      this.alive--;
      if (this.rowOfSession.get(this.sessionIds[r]) === r) this.rowOfSession.delete(this.sessionIds[r]);
      this._inv = null;
    }
  }

  /** Soft-delete rows by id or session id. */
  remove(rowsOrSessions) {
    for (const x of rowsOrSessions) {
      const r = typeof x === "number" ? x : this.rowOfSession.get(x);
      if (r !== undefined && r < this.n) this._kill(r);
    }
  }

  isAlive(r) { return (this.flags[r] & ALIVE) !== 0; }
  rowOf(sessionId) { return this.rowOfSession.get(sessionId); }

  sparse(r) {
    const a = this.rowPtr[r], b = this.rowPtr[r + 1];
    return { idx: this.cols.subarray(a, b), val: this.vals.subarray(a, b) };
  }

  vector(r) {
    const out = new Float32Array(this.dim);
    const a = this.rowPtr[r], b = this.rowPtr[r + 1];
    for (let p = a; p < b; p++) out[this.cols[p]] = this.vals[p];
    return out;
  }

  meta(r) {
    return { row: r, session_id: this.sessionIds[r], entity: this.entities[this.entityOf[r]],
             start: this.startOf[r], signals: this.signals[r] };
  }

  /** Iterate live row ids. */
  *rows() { for (let r = 0; r < this.n; r++) if (this.flags[r] & ALIVE) yield r; }

  _index() {
    if (this._inv) return this._inv;
    const D = this.dim, off = new Int32Array(D + 1);
    let live = 0;
    for (let r = 0; r < this.n; r++) {
      if (!(this.flags[r] & ALIVE)) continue;
      for (let p = this.rowPtr[r]; p < this.rowPtr[r + 1]; p++) { off[this.cols[p] + 1]++; live++; }
    }
    for (let d = 0; d < D; d++) off[d + 1] += off[d];
    const fill = off.slice(0, D);
    const pid = new Int32Array(live), pw = new Float32Array(live);
    for (let r = 0; r < this.n; r++) {
      if (!(this.flags[r] & ALIVE)) continue;
      for (let p = this.rowPtr[r]; p < this.rowPtr[r + 1]; p++) {
        const q = fill[this.cols[p]]++;
        pid[q] = r; pw[q] = this.vals[p];
      }
    }
    this._inv = { off, pid, pw };
    return this._inv;
  }

  /** Accumulate q . row for every row into a shared Float64Array (exact). */
  _scores(q) {
    const sv = toSparse(q);
    const { off, pid, pw } = this._index();
    if (!this._acc || this._acc.length < this.n) this._acc = new Float64Array(Math.max(1024, this.n * 2));
    const acc = this._acc;
    for (let j = 0; j < sv.idx.length; j++) {
      const d = sv.idx[j], qv = sv.val[j];
      for (let p = off[d], e = off[d + 1]; p < e; p++) acc[pid[p]] += qv * pw[p];
    }
    return acc;
  }

  _filter(opts = {}) {
    const ex = opts.excludeEntity !== undefined ? this._entityId(opts.excludeEntity, false) : -2;
    const only = opts.onlyEntity !== undefined ? this._entityId(opts.onlyEntity, false) : -2;
    if (opts.onlyEntity !== undefined && only === -1) return () => false; // unknown entity: nothing matches
    const exRows = opts.excludeRows instanceof Set ? opts.excludeRows : opts.excludeRows ? new Set(opts.excludeRows) : null;
    const { before, after, where } = opts;
    return (r) => {
      if (!(this.flags[r] & ALIVE)) return false;
      const e = this.entityOf[r];
      if (e === ex || (only !== -2 && e !== only)) return false;
      if (exRows && exRows.has(r)) return false;
      if (before !== undefined && !(this.startOf[r] < before)) return false;
      if (after !== undefined && !(this.startOf[r] >= after)) return false;
      if (where && !where(r)) return false;
      return true;
    };
  }

  /**
   * Exact top-k cosine search (vectors are L2-normalised, so dot = cosine).
   * opts: {excludeEntity, onlyEntity, excludeRows, before, after, where(row)}
   * Returns [{row, score, meta}] best first; ties go to the older row.
   */
  search(q, k = 5, opts = {}) {
    if (!this.n || k <= 0) return [];
    const acc = this._scores(q);
    const ok = this._filter(opts);
    const bs = new Float64Array(k).fill(-Infinity), bi = new Int32Array(k).fill(-1);
    for (let r = 0; r < this.n; r++) {
      const s = acc[r];
      acc[r] = 0;
      if (s <= bs[k - 1] || !ok(r)) continue;
      let p = k - 1;
      while (p > 0 && bs[p - 1] < s) { bs[p] = bs[p - 1]; bi[p] = bi[p - 1]; p--; }
      bs[p] = s; bi[p] = r;
    }
    const out = [];
    for (let j = 0; j < k && bi[j] >= 0; j++) out.push({ row: bi[j], score: bs[j], meta: this.meta(bi[j]) });
    return out;
  }

  /**
   * detect's hot path: the top-k rows overall and the best row of `entity`
   * from ONE accumulation and scan (search(q, k) + search(q, 1, {onlyEntity})
   * would do both twice). Same results and tie order as those two calls.
   */
  searchWithOwn(q, k, entity) {
    if (!this.n) return { nn: [], own: [] };
    const acc = this._scores(q);
    const own = this._entityId(entity, false);
    const bs = new Float64Array(k).fill(-Infinity), bi = new Int32Array(k).fill(-1);
    let os = -Infinity, oi = -1;
    for (let r = 0; r < this.n; r++) {
      const s = acc[r];
      acc[r] = 0;
      if (!(this.flags[r] & ALIVE)) continue;
      if (this.entityOf[r] === own && s > os) { os = s; oi = r; }
      if (s <= bs[k - 1]) continue;
      let p = k - 1;
      while (p > 0 && bs[p - 1] < s) { bs[p] = bs[p - 1]; bi[p] = bi[p - 1]; p--; }
      bs[p] = s; bi[p] = r;
    }
    const nn = [];
    for (let j = 0; j < k && bi[j] >= 0; j++) nn.push({ row: bi[j], score: bs[j], meta: this.meta(bi[j]) });
    return { nn, own: oi >= 0 ? [{ row: oi, score: os, meta: this.meta(oi) }] : [] };
  }

  /** All rows with cosine >= minScore (same filters as search), best first. */
  range(q, minScore, opts = {}) {
    if (!this.n) return [];
    const acc = this._scores(q);
    const ok = this._filter(opts);
    const out = [];
    for (let r = 0; r < this.n; r++) {
      const s = acc[r];
      acc[r] = 0;
      if (s >= minScore && ok(r)) out.push({ row: r, score: s });
    }
    return opts.sort === false ? out : out.sort((a, b) => b.score - a.score || a.row - b.row);
  }

  /**
   * Leave-one-out statistics for row r in one pass: best similarity to any
   * other row, and best similarity to a row of a *different* entity.
   */
  looStats(r) {
    const acc = this._scores(this.sparse(r));
    const ent = this.entityOf[r];
    let best = -Infinity, bestCross = -Infinity;
    for (let j = 0; j < this.n; j++) {
      const s = acc[j];
      acc[j] = 0;
      if (j === r || !(this.flags[j] & ALIVE)) continue;
      if (s > best) best = s;
      if (this.entityOf[j] !== ent && s > bestCross) bestCross = s;
    }
    return { best, bestCross };
  }

  /** Remove soft-deleted rows (renumbers rows). The fingerprint format is kept. */
  compact() {
    if (this.alive === this.n) return this;
    const fresh = new SparseVectorStore({ dim: this.dim, name: this.name });
    fresh.fingerprintFormat = this.fingerprintFormat;
    for (let r = 0; r < this.n; r++) {
      if (!(this.flags[r] & ALIVE)) continue;
      const m = this.meta(r);
      fresh.add([{ idx: this.sparse(r).idx.slice(), val: this.sparse(r).val.slice() }], [m]);
    }
    Object.assign(this, fresh);
    return this;
  }

  stats() {
    const dimsUsed = new Uint32Array(this.dim);
    let liveNnz = 0, minNnz = Infinity, maxNnz = 0;
    const nnzHist = new Map();
    for (let r = 0; r < this.n; r++) {
      if (!(this.flags[r] & ALIVE)) continue;
      const a = this.rowPtr[r], b = this.rowPtr[r + 1], c = b - a;
      liveNnz += c; minNnz = Math.min(minNnz, c); maxNnz = Math.max(maxNnz, c);
      nnzHist.set(c, (nnzHist.get(c) || 0) + 1);
      for (let p = a; p < b; p++) dimsUsed[this.cols[p]]++;
    }
    let used = 0, longest = 0;
    for (const c of dimsUsed) { if (c) used++; if (c > longest) longest = c; }
    const bytes = (this.n + 1) * 4 + this.nnz * 6 + this.n * (4 + 8 + 1);
    return {
      name: this.name, dim: this.dim, rows: this.alive, deleted: this.n - this.alive,
      entities: new Set([...this.rows()].map((r) => this.entityOf[r])).size,
      nnz: liveNnz, avg_nnz: this.alive ? liveNnz / this.alive : 0,
      min_nnz: this.alive ? minNnz : 0, max_nnz: maxNnz,
      density: this.alive ? liveNnz / (this.alive * this.dim) : 0,
      dims_used: used, longest_posting: longest,
      vector_bytes: bytes, dense_equivalent_bytes: this.alive * this.dim * 4,
      nnz_histogram: [...nnzHist.entries()].sort((a, b) => a[0] - b[0]),
      posting_lengths: dimsUsed,
    };
  }

  /** Independent copy (to build on, then swap in only once it is saved). */
  clone() { return SparseVectorStore.fromParts(this.toParts()); }

  // ---- (de)serialisation: typed arrays + a small JSON header ----
  toParts() {
    const n = this.n, nnz = this.nnz;
    return {
      header: {
        format: "fpvdb", version: 1, fingerprint_format: this.fingerprintFormat, name: this.name, dim: this.dim, n, nnz, alive: this.alive,
        entities: this.entities.slice(), session_ids: this.sessionIds.slice(0, n), signals: this.signals.slice(0, n),
      },
      arrays: {
        rowPtr: this.rowPtr.slice(0, n + 1), cols: this.cols.slice(0, nnz), vals: this.vals.slice(0, nnz),
        entityOf: this.entityOf.slice(0, n), startOf: this.startOf.slice(0, n), flags: this.flags.slice(0, n),
      },
    };
  }

  static fromParts({ header, arrays }) {
    validateParts({ header, arrays });
    const s = new SparseVectorStore({ dim: header.dim, name: header.name });
    s.fingerprintFormat = header.fingerprint_format ?? 1;
    s.n = header.n; s.nnz = header.nnz;
    s.rowPtr = new Uint32Array(arrays.rowPtr);
    s.cols = new Uint16Array(arrays.cols);
    s.vals = new Float32Array(arrays.vals);
    s.entityOf = new Int32Array(arrays.entityOf);
    s.startOf = new Float64Array(arrays.startOf);
    s.flags = new Uint8Array(arrays.flags);
    s.entities = header.entities;
    s.entities.forEach((e, i) => s.entityIndex.set(e, i));
    s.sessionIds = header.session_ids;
    s.signals = header.signals;
    s.alive = 0;
    for (let r = 0; r < s.n; r++) {
      if (s.flags[r] & ALIVE) { s.alive++; if (s.sessionIds[r] != null) s.rowOfSession.set(s.sessionIds[r], r); }
    }
    return s;
  }
}

export class CorruptCollectionError extends Error {
  constructor(message) { super(`fpvdb: ${message}`); this.name = "CorruptCollectionError"; }
}

/**
 * Structural checks for a stored or imported collection, so a damaged save or
 * a hand-made bundle fails loudly here instead of returning wrong neighbours.
 */
export function validateParts({ header: h, arrays: a }) {
  const bad = (m) => { throw new CorruptCollectionError(m); };
  if (!h || h.format !== "fpvdb" || h.version !== 1) bad("not an fpvdb v1 collection");
  const isInt = (x, lo, hi = Infinity) => Number.isInteger(x) && x >= lo && x <= hi;
  if (h.fingerprint_format !== undefined && !isInt(h.fingerprint_format, 1)) bad(`invalid fingerprint format ${h.fingerprint_format}`);
  if (!isInt(h.dim, 1, 65536)) bad(`invalid dimension ${h.dim}`);
  if (!isInt(h.n, 0) || !isInt(h.nnz, 0)) bad("invalid row or non-zero count");
  const { n, nnz } = h;
  for (const k of Object.keys(TYPED)) if (!(a[k] instanceof TYPED[k])) bad(`missing or mistyped array ${k}`);
  if (a.rowPtr.length !== n + 1 || a.cols.length !== nnz || a.vals.length !== nnz) bad("array lengths do not match the header");
  if (a.entityOf.length !== n || a.startOf.length !== n || a.flags.length !== n) bad("per-row arrays do not match the row count");
  if (!Array.isArray(h.entities) || !Array.isArray(h.session_ids) || h.session_ids.length !== n
      || !Array.isArray(h.signals) || h.signals.length !== n) bad("row metadata does not match the row count");
  if (a.rowPtr[0] !== 0 || a.rowPtr[n] !== nnz) bad("row pointers do not span the non-zeros");
  for (let r = 0; r < n; r++) {
    if (a.rowPtr[r + 1] < a.rowPtr[r]) bad("row pointers are not monotone");
    if (a.entityOf[r] < 0 || a.entityOf[r] >= h.entities.length) bad("entity index out of range");
  }
  for (let i = 0; i < nnz; i++) {
    if (a.cols[i] >= h.dim) bad("column index outside the dimension");
    if (!Number.isFinite(a.vals[i])) bad("non-finite vector value");
  }
}

export const TYPED = { rowPtr: Uint32Array, cols: Uint16Array, vals: Float32Array,
                       entityOf: Int32Array, startOf: Float64Array, flags: Uint8Array };
