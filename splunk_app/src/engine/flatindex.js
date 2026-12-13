// Exact (brute-force) cosine index over one contiguous Float32Array.
// Used as the reference implementation and fallback for the vector-DB adapter:
// 100k x 2048 dims is ~800 MB, so the app reduces dims or uses the ANN store
// for large baselines; for <= ~50k sessions exact search is fast and simple.
export class FlatIndex {
  constructor(dim) {
    this.dim = dim;
    this.cap = 1024;
    this.data = new Float32Array(this.cap * dim);
    this.meta = [];
  }
  get size() { return this.meta.length; }

  add(vectors, metas) {
    const need = this.meta.length + vectors.length;
    if (need > this.cap) {
      while (this.cap < need) this.cap *= 2;
      const d = new Float32Array(this.cap * this.dim);
      d.set(this.data.subarray(0, this.meta.length * this.dim));
      this.data = d;
    }
    vectors.forEach((v, i) => {
      this.data.set(v, (this.meta.length) * this.dim);
      this.meta.push(metas[i]);
    });
  }

  vector(i) { return this.data.subarray(i * this.dim, (i + 1) * this.dim); }

  /** Top-k by cosine (vectors are L2-normalised). filter: {excludeEntity, onlyEntity} */
  search(q, k = 5, filter = {}) {
    const { excludeEntity, onlyEntity } = filter;
    const top = []; // [score, idx] ascending by score, length <= k
    const dim = this.dim, data = this.data;
    for (let i = 0; i < this.meta.length; i++) {
      const ent = this.meta[i].entity;
      if (excludeEntity !== undefined && ent === excludeEntity) continue;
      if (onlyEntity !== undefined && ent !== onlyEntity) continue;
      let s = 0;
      const off = i * dim;
      for (let j = 0; j < dim; j++) s += q[j] * data[off + j];
      if (top.length < k) {
        top.push([s, i]); top.sort((a, b) => a[0] - b[0]);
      } else if (s > top[0][0]) {
        top[0] = [s, i]; top.sort((a, b) => a[0] - b[0]);
      }
    }
    return top.reverse().map(([score, i]) => ({ score, meta: this.meta[i] }));
  }

  toJSON() {
    return { dim: this.dim, meta: this.meta };
  }
}
