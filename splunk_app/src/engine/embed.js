// Signed feature-hashing embedder - bit-compatible with fortiprint/embed.py.
const enc = new TextEncoder();
const hashCache = new Map();

export function tokenHash(token) {
  let h = hashCache.get(token);
  if (h !== undefined) return h;
  h = 0x811c9dc5;
  for (const b of enc.encode(token)) {
    h ^= b;
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  h ^= h >>> 16; h = Math.imul(h, 0x85ebca6b) >>> 0;
  h ^= h >>> 13; h = Math.imul(h, 0xc2b2ae35) >>> 0;
  h ^= h >>> 16; h >>>= 0;
  if (hashCache.size > 65536) hashCache.clear();
  hashCache.set(token, h);
  return h;
}

export class HashingEmbedder {
  constructor(dim = 2048) { this.name = "hashing"; this.dim = dim; }

  embedOne(fp) {
    const acc = new Float64Array(this.dim);
    for (const tok of Object.keys(fp.tokens).sort()) {
      const h = tokenHash(tok);
      acc[h % this.dim] += (h >>> 31 ? 1 : -1) * fp.tokens[tok];
    }
    let ss = 0;
    for (let i = 0; i < acc.length; i++) ss += acc[i] * acc[i];
    const norm = Math.sqrt(ss) || 1;
    const out = new Float32Array(this.dim);
    for (let i = 0; i < acc.length; i++) out[i] = acc[i] / norm;
    return out;
  }

  embed(fps) { return fps.map((fp) => this.embedOne(fp)); }

  /** Same vector as toSparse(embedOne(fp)) without the dense Float32 copy ({idx, val}). */
  embedSparse(fp) {
    const acc = (this._scratch ??= new Float64Array(this.dim));
    const seen = (this._seen ??= new Uint8Array(this.dim));
    acc.fill(0);
    const touched = [];
    for (const tok of Object.keys(fp.tokens).sort()) {
      const h = tokenHash(tok), d = h % this.dim;
      if (!seen[d]) { seen[d] = 1; touched.push(d); }
      acc[d] += (h >>> 31 ? 1 : -1) * fp.tokens[tok];
    }
    for (const d of touched) seen[d] = 0;
    let ss = 0;
    for (let i = 0; i < acc.length; i++) ss += acc[i] * acc[i];
    const norm = Math.sqrt(ss) || 1;
    touched.sort((a, b) => a - b);
    const keep = touched.filter((d) => Math.fround(acc[d] / norm) !== 0);
    const idx = new Uint16Array(keep.length), val = new Float32Array(keep.length);
    keep.forEach((d, j) => { idx[j] = d; val[j] = acc[d] / norm; });
    return { idx, val };
  }
}

export function cosine(a, b) {
  let s = 0;
  for (let i = 0; i < a.length; i++) s += a[i] * b[i];
  return s;
}
