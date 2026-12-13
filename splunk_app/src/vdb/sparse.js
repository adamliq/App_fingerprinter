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
    return out.sort((a, b) => b.score - a.score || a.row - b.row);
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

  /** Remove soft-deleted rows (renumbers rows). */
  compact() {
    if (this.alive === this.n) return this;
    const fresh = new SparseVectorStore({ dim: this.dim, name: this.name });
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

  // ---- (de)serialisation: typed arrays + a small JSON header ----
  toParts() {
    const n = this.n, nnz = this.nnz;
    return {
      header: {
        format: "fpvdb", version: 1, name: this.name, dim: this.dim, n, nnz, alive: this.alive,
        entities: this.entities, session_ids: this.sessionIds.slice(0, n), signals: this.signals.slice(0, n),
      },
      arrays: {
        rowPtr: this.rowPtr.slice(0, n + 1), cols: this.cols.slice(0, nnz), vals: this.vals.slice(0, nnz),
        entityOf: this.entityOf.slice(0, n), startOf: this.startOf.slice(0, n), flags: this.flags.slice(0, n),
      },
    };
  }

  static fromParts({ header, arrays }) {
    if (header.format !== "fpvdb" || header.version !== 1) throw new Error("not an fpvdb v1 collection");
    const s = new SparseVectorStore({ dim: header.dim, name: header.name });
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

export const TYPED = { rowPtr: Uint32Array, cols: Uint16Array, vals: Float32Array,
                       entityOf: Int32Array, startOf: Float64Array, flags: Uint8Array };
