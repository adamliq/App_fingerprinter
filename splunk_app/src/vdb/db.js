// VectorDB: named fpvdb collections persisted in the browser.
//
// A collection is saved as a manifest in `kv` plus its typed arrays split into
// <= 8 MiB ArrayBuffer chunks in `blobs`. Saves are generation-based: the new
// arrays are written under a fresh generation, then the manifest is switched
// to it, then the old generation is deleted - an interrupted save leaves the
// previous copy intact. Session documents go to `docs` and are read on demand.
import { SparseVectorStore, TYPED } from "./sparse.js";
import { openBackend } from "./storage.js";

const CHUNK = 8 << 20;
const manifestKey = (c) => `collection:${c}`;

export class VectorDB {
  constructor(backend) {
    this.backend = backend;
    this.collections = new Map();
    this.pendingDocs = new Map(); // collection -> Map(session id -> doc)
  }

  static async open(dbName) { return new VectorDB(await openBackend(dbName)); }

  get persistent() { return this.backend.kind !== "memory"; }

  async list() {
    const keys = await this.backend.keys("kv", "collection:");
    const out = [];
    for (const k of keys) {
      const m = await this.backend.get("kv", k);
      if (m) out.push({ name: m.header.name, rows: m.header.alive, dim: m.header.dim, saved: m.saved, bytes: m.bytes });
    }
    return out;
  }

  /** Get (loading from storage if needed) or create a collection. */
  async collection(name, { dim = 2048, create = true } = {}) {
    if (this.collections.has(name)) return this.collections.get(name);
    let store = await this._load(name);
    if (!store) {
      if (!create) return null;
      store = new SparseVectorStore({ dim, name });
    }
    this.collections.set(name, store);
    return store;
  }

  replace(name, store) {
    store.name = name;
    this.collections.set(name, store);
    return store;
  }

  async _load(name) {
    const m = await this.backend.get("kv", manifestKey(name));
    if (!m) return null;
    const arrays = {};
    for (const [arr, info] of Object.entries(m.arrays)) {
      const keys = Array.from({ length: info.chunks }, (_, i) => `${name}/${m.gen}/${arr}/${i}`);
      const parts = await this.backend.getMany("blobs", keys);
      const buf = new Uint8Array(info.bytes);
      let o = 0;
      for (const p of parts) {
        if (!p) throw new Error(`fpvdb: missing chunk for ${name}/${arr}`);
        const u = new Uint8Array(p);
        buf.set(u, o);
        o += u.length;
      }
      arrays[arr] = new TYPED[arr](buf.buffer, 0, info.bytes / TYPED[arr].BYTES_PER_ELEMENT);
    }
    return SparseVectorStore.fromParts({ header: m.header, arrays });
  }

  /** Persist a collection (vectors + metadata + pending documents). */
  async save(name) {
    const store = this.collections.get(name);
    if (!store) throw new Error(`fpvdb: no collection ${name}`);
    const old = await this.backend.get("kv", manifestKey(name));
    const gen = (old?.gen || 0) + 1;
    const { header, arrays } = store.toParts();
    const manifest = { header, gen, arrays: {}, saved: Date.now(), bytes: 0 };
    for (const [arr, ta] of Object.entries(arrays)) {
      const u8 = new Uint8Array(ta.buffer, ta.byteOffset, ta.byteLength);
      const chunks = Math.max(1, Math.ceil(u8.length / CHUNK));
      const entries = Array.from({ length: chunks }, (_, i) =>
        [`${name}/${gen}/${arr}/${i}`, u8.slice(i * CHUNK, (i + 1) * CHUNK).buffer]);
      await this.backend.putMany("blobs", entries);
      manifest.arrays[arr] = { bytes: u8.length, chunks: entries.length };
      manifest.bytes += u8.length;
    }
    await this.backend.put("kv", manifestKey(name), manifest);
    if (old) await this.backend.delPrefix("blobs", `${name}/${old.gen}/`);
    await this.flushDocs(name);
    return { name, rows: header.alive, bytes: manifest.bytes, gen };
  }

  async drop(name) {
    this.collections.delete(name);
    this.pendingDocs.delete(name);
    await this.backend.del("kv", manifestKey(name));
    await this.backend.delPrefix("blobs", `${name}/`);
    await this.backend.delPrefix("docs", `${name}\u0000`);
  }

  /** Queue session documents; written on the next save()/flushDocs(). */
  putDocs(name, docs) {
    if (!this.pendingDocs.has(name)) this.pendingDocs.set(name, new Map());
    const m = this.pendingDocs.get(name);
    for (const d of docs) m.set(d.session_id, d);
  }

  async flushDocs(name) {
    const m = this.pendingDocs.get(name);
    if (!m || !m.size) return 0;
    const entries = [...m.entries()].map(([sid, d]) => [`${name}\u0000${sid}`, d]);
    for (let i = 0; i < entries.length; i += 2000) await this.backend.putMany("docs", entries.slice(i, i + 2000));
    m.clear();
    return entries.length;
  }

  async getDoc(name, sessionId) {
    const p = this.pendingDocs.get(name)?.get(sessionId);
    if (p) return p;
    return (await this.backend.get("docs", `${name}\u0000${sessionId}`)) || null;
  }

  async getDocs(name, sessionIds) {
    const out = new Array(sessionIds.length);
    const missing = [];
    sessionIds.forEach((sid, i) => {
      const p = this.pendingDocs.get(name)?.get(sid);
      if (p) out[i] = p; else missing.push(i);
    });
    if (missing.length) {
      const got = await this.backend.getMany("docs", missing.map((i) => `${name}\u0000${sessionIds[i]}`));
      missing.forEach((i, j) => { out[i] = got[j] || null; });
    }
    return out;
  }

  // ---- small JSON values (config, profiles, last run) ----
  getValue(key) { return this.backend.get("kv", `value:${key}`); }
  setValue(key, v) { return this.backend.put("kv", `value:${key}`, v); }
  delValue(key) { return this.backend.del("kv", `value:${key}`); }

  async clearAll() {
    this.collections.clear();
    this.pendingDocs.clear();
    await this.backend.clear();
  }

  estimate() { return this.backend.estimate(); }
}
