// VectorDB: named fpvdb collections persisted in the browser.
//
// A collection is a manifest in `kv` plus its typed arrays split into <= 8 MiB
// ArrayBuffer chunks in `blobs`, and per-session documents in `docs`.
//
// Every commit is all-or-nothing, also with several tabs open on the same
// database:
//  1. the arrays go under a fresh, unique generation id, and documents under
//     the collection's lineage (a replace starts a new lineage), so nothing the
//     current manifest points to is touched;
//  2. one IndexedDB transaction then compares the stored manifest's token with
//     the one this tab loaded and, only if they match, switches the manifest and
//     writes the related kv values (profiles, run, ...) with it;
//  3. the previous generation (and lineage) are deleted afterwards.
// An interrupted commit leaves the previous copy intact; a commit from a tab
// that loaded an older copy fails with ConflictError instead of overwriting
// newer data, except a forced one (the live run: the last writer wins), which
// is switched in also over a copy another tab saved while it wrote its own.
// Other tabs are told about changes over BroadcastChannel.
import { SparseVectorStore, TYPED, CorruptCollectionError } from "./sparse.js";
import { openBackend } from "./storage.js";

const CHUNK = 8 << 20;
const manifestKey = (c) => `collection:${c}`;
const uid = () => `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 10)}`;
// documents of a lineage; manifests written before lineages existed use the bare name
const docPrefix = (name, lineage) => (lineage ? `${name}:${lineage}` : name);

export class ConflictError extends Error {
  constructor(name, message = `The ${name} data was changed in another browser tab since this page loaded. Reload the page and try again.`) {
    super(message);
    this.name = "ConflictError";
  }
}

// a forced commit (last writer wins) that started a new lineage: how often it compares and swaps against the manifest
// another tab stored while it wrote its arrays and documents, before it gives up
const FORCE_TRIES = 3;
const savedAtOnce = (name) => new ConflictError(name, `Another browser tab saved its ${name} data at the same moment, so this one was not `
  + "stored. Try again.");

export class VectorDB {
  constructor(backend, { channel = null } = {}) {
    this.backend = backend;
    this.collections = new Map();
    this.tokens = new Map();    // collection -> manifest token this tab last saw (null = none)
    this.lineages = new Map();  // collection -> document lineage
    this.listeners = new Set();
    this.channel = channel;
    if (channel) channel.onmessage = ({ data }) => { for (const fn of this.listeners) fn(data); };
  }

  static async open(dbName) {
    let channel = null;
    try {
      if (typeof BroadcastChannel !== "undefined") {
        channel = new BroadcastChannel(`fpvdb:${dbName}`);
        channel.unref?.(); // Node: an open channel must not keep the process alive
      }
    } catch { /* unavailable */ }
    return new VectorDB(await openBackend(dbName), { channel });
  }

  get persistent() { return this.backend.kind !== "memory"; }

  /** Subscribe to changes made by other tabs: fn({kind, name}). */
  onExternalChange(fn) { this.listeners.add(fn); return () => this.listeners.delete(fn); }
  _announce(msg) { try { this.channel?.postMessage(msg); } catch { /* closed */ } }
  close() { try { this.channel?.close(); } catch { /* ignore */ } }

  async list() {
    const keys = await this.backend.keys("kv", "collection:");
    const out = [];
    for (const k of keys) {
      const m = await this.backend.get("kv", k);
      if (m) out.push({ name: m.header.name, rows: m.header.alive, dim: m.header.dim, saved: m.saved, bytes: m.bytes });
    }
    return out;
  }

  /** Get (loading from storage if needed) or create a collection. Throws CorruptCollectionError. */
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

  async _load(name) {
    const m = await this.backend.get("kv", manifestKey(name));
    // remember what is stored even if it turns out unreadable, so a later
    // commit may replace it
    this.tokens.set(name, m?.token ?? null);
    this.lineages.set(name, m?.lineage ?? null);
    if (!m) return null;
    const arrays = {};
    for (const [arr, info] of Object.entries(m.arrays || {})) {
      const T = TYPED[arr];
      if (!T || !Number.isInteger(info.bytes) || info.bytes % T.BYTES_PER_ELEMENT) throw new CorruptCollectionError(`${name}: bad array entry ${arr}`);
      const keys = Array.from({ length: info.chunks }, (_, i) => `${name}/${m.gen}/${arr}/${i}`);
      const parts = await this.backend.getMany("blobs", keys);
      let total = 0;
      for (const p of parts) {
        if (!p) throw new CorruptCollectionError(`${name}: missing chunk of ${arr}`);
        total += p.byteLength;
      }
      if (total !== info.bytes) throw new CorruptCollectionError(`${name}: ${arr} has ${total} bytes, manifest says ${info.bytes}`);
      const buf = new Uint8Array(info.bytes);
      let o = 0;
      for (const p of parts) { const u = new Uint8Array(p); buf.set(u, o); o += u.length; }
      arrays[arr] = new T(buf.buffer, 0, info.bytes / T.BYTES_PER_ELEMENT);
    }
    return SparseVectorStore.fromParts({ header: m.header, arrays }); // validates structure
  }

  /**
   * Atomically persist `store` as collection `name` and install it in memory.
   *   replace - start a new document lineage (the old documents go away with it)
   *   docs    - session documents to write (all of them when replacing)
   *   values  - kv values switched together with the manifest ({key: value};
   *             undefined deletes the key; a function is an update: it gets the
   *             stored value, read in the same transaction, and returns the new one)
   *   delDocs - session ids whose documents go once the manifest is switched (not with
   *             replace, which drops the old documents anyway); an interrupted delete
   *             only leaves a document that no row has
   *   force   - overwrite whatever another tab stored (last writer wins), also a manifest another tab switched while
   *             this commit wrote its arrays and documents: with a new lineage (replace, or no stored copy) nothing of
   *             this commit lies under the other copy's names, so the swap is tried again against it (FORCE_TRIES),
   *             and the copy it replaced is then deleted as on any commit
   */
  async commit(name, store, { replace = false, docs = [], values = {}, delDocs = [], force = false } = {}) {
    const key = manifestKey(name);
    let old = (await this.backend.get("kv", key)) || null;
    let expected = force ? (old?.token ?? null) : this._known(name);
    if ((old?.token ?? null) !== expected) throw new ConflictError(name);

    const gen = uid();
    const lineage = replace || !old ? uid() : (old.lineage ?? null);
    const newLineage = lineage !== (old?.lineage ?? null) || !old;
    store.name = name;
    const { header, arrays } = store.toParts();
    const manifest = { header, gen, token: gen, lineage, arrays: {}, saved: Date.now(), bytes: 0 };
    const cleanup = async () => {
      await this.backend.delPrefix("blobs", `${name}/${gen}/`);
      if (newLineage) await this.backend.delPrefix("docs", `${docPrefix(name, lineage)}\u0000`);
    };
    let ok = false, raced = false;
    try {
      for (const [arr, ta] of Object.entries(arrays)) {
        const u8 = new Uint8Array(ta.buffer, ta.byteOffset, ta.byteLength);
        const chunks = Math.max(1, Math.ceil(u8.length / CHUNK));
        for (let i = 0; i < chunks; i++) {
          await this.backend.put("blobs", `${name}/${gen}/${arr}/${i}`, u8.slice(i * CHUNK, (i + 1) * CHUNK).buffer);
        }
        manifest.arrays[arr] = { bytes: u8.length, chunks };
        manifest.bytes += u8.length;
      }
      const prefix = docPrefix(name, lineage);
      for (let i = 0; i < docs.length; i += 2000) {
        await this.backend.putMany("docs", docs.slice(i, i + 2000).map((d) => [`${prefix}\u0000${d.session_id}`, d]));
      }
      const extra = Object.entries(values).map(([k, v]) => [`value:${k}`, v]);
      ok = await this.backend.cas(key, expected, manifest, extra);
      // forced: another tab saved its copy meanwhile; with a new lineage this commit's arrays and documents are its own (a
      // commit elsewhere deletes only its own and the copy it replaced), so it swaps against that copy, read again, which
      // is then the one deleted below. Not over a removed copy: a drop or Clear all there took this commit's writes too.
      for (let tries = 1; !ok && force && newLineage && tries < FORCE_TRIES; tries++) {
        const now = (await this.backend.get("kv", key)) || null;
        if (!now) break;
        old = now;
        expected = now.token;
        raced = true;
        ok = await this.backend.cas(key, expected, manifest, extra);
      }
    } finally {
      if (!ok) await cleanup().catch(() => {});
    }
    if (!ok) throw raced ? savedAtOnce(name) : new ConflictError(name);

    this.collections.set(name, store);
    this.tokens.set(name, gen);
    this.lineages.set(name, lineage);
    if (!newLineage) {
      for (const sid of delDocs) await this.backend.del("docs", `${docPrefix(name, lineage)}\u0000${sid}`).catch(() => {});
    }
    if (old) {
      await this.backend.delPrefix("blobs", `${name}/${old.gen}/`).catch(() => {});
      if (newLineage) await this.backend.delPrefix("docs", `${docPrefix(name, old.lineage)}\u0000`).catch(() => {});
    }
    this._announce({ kind: "commit", name });
    return { name, rows: header.alive, bytes: manifest.bytes, gen };
  }

  /** Persist the in-memory collection `name` (see commit). */
  save(name, opts = {}) {
    const store = this.collections.get(name);
    if (!store) throw new Error(`fpvdb: no collection ${name}`);
    return this.commit(name, store, opts);
  }

  /** Delete a collection and its documents (explicit user action: no conflict check). */
  async drop(name) {
    this.collections.delete(name);
    this.tokens.set(name, null);
    this.lineages.set(name, null);
    await this.backend.del("kv", manifestKey(name));
    await this.backend.delPrefix("blobs", `${name}/`);
    await this.backend.delPrefix("docs", `${name}\u0000`);
    await this.backend.delPrefix("docs", `${name}:`);
    this._announce({ kind: "drop", name });
  }

  _docKey(name, sessionId) { return `${docPrefix(name, this.lineages.get(name))}\u0000${sessionId}`; }

  async getDoc(name, sessionId) {
    return (await this.backend.get("docs", this._docKey(name, sessionId))) || null;
  }

  async getDocs(name, sessionIds) {
    if (!sessionIds.length) return [];
    const got = await this.backend.getMany("docs", sessionIds.map((sid) => this._docKey(name, sid)));
    return got.map((d) => d || null);
  }

  /** Every document of the collection's current lineage. */
  async allDocs(name) {
    const keys = await this.backend.keys("docs", `${docPrefix(name, this.lineages.get(name))}\u0000`);
    const out = [];
    for (let i = 0; i < keys.length; i += 2000) for (const d of await this.backend.getMany("docs", keys.slice(i, i + 2000))) if (d) out.push(d);
    return out;
  }

  // ---- small JSON values (config, profiles, last run) ----
  getValue(key) { return this.backend.get("kv", `value:${key}`); }
  setValue(key, v) { return this.backend.put("kv", `value:${key}`, v); }
  /** Read-modify-write in one step (backend update): fn(stored) returns the new value, which this returns; a throw writes nothing. */
  updateValue(key, fn) { return this.backend.update("kv", `value:${key}`, fn); }
  /**
   * updateValue that also tells fn whether collection `name` was saved or removed in another tab since this tab loaded or
   * last saved it (its stored manifest is not the one this tab knows), read in the same step: fn(stored, changed). A value
   * that describes the collection (the auto-tune result, the thresholds set for the baseline) is then refused by throwing.
   */
  updateValueWith(key, name, fn) {
    const expected = this._known(name);
    return this.backend.update("kv", `value:${key}`, (v, m) => fn(v, (m?.token ?? null) !== expected), manifestKey(name));
  }
  /** Whether collection `name` was saved or removed in another tab since this tab loaded or last saved it. */
  async changedElsewhere(name) {
    return ((await this.backend.get("kv", manifestKey(name)))?.token ?? null) !== this._known(name);
  }
  _known(name) { return this.tokens.has(name) ? this.tokens.get(name) : null; }
  delValue(key) { return this.backend.del("kv", `value:${key}`); }

  async clearAll() {
    this.collections.clear();
    this.tokens.clear();
    this.lineages.clear();
    await this.backend.clear();
    this._announce({ kind: "clear" });
  }

  estimate() { return this.backend.estimate(); }
}
