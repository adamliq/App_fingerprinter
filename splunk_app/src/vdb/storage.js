// Persistence backends for fpvdb.
//
// IndexedDB works on plain-HTTP Splunk Web (the Enterprise default) as well as
// HTTPS, in pages and in Web Workers, and stores ArrayBuffers natively
// (structured clone, no JSON/base64 bloat). OPFS would need a secure context,
// so it is not used. When IndexedDB is unavailable (sandboxed iframe, some
// private-browsing modes) MemoryBackend keeps the app working for the session.
//
// Three object stores:
//   kv    - JSON-like values (manifests, config, host profiles, last run)
//   blobs - binary chunks of typed arrays, keyed "<collection>/<gen>/<array>/<i>"
//   docs  - per-session documents (fingerprint text, features, edges),
//           keyed "<collection>\u0000<session id>", fetched lazily.

const STORES = ["kv", "blobs", "docs"];
const req2p = (req) => new Promise((resolve, reject) => {
  req.onsuccess = () => resolve(req.result);
  req.onerror = () => reject(req.error);
});
const prefixRange = (p) => IDBKeyRange.bound(p, p + "￿");

export class IDBBackend {
  constructor(dbName) { this.dbName = dbName; this.kind = "indexeddb"; this.db = null; }

  static available() {
    try { return typeof indexedDB !== "undefined" && !!indexedDB.open; } catch { return false; }
  }

  async open() {
    if (this.db) return this;
    this.db = await new Promise((resolve, reject) => {
      const req = indexedDB.open(this.dbName, 1);
      req.onupgradeneeded = () => { for (const s of STORES) if (!req.result.objectStoreNames.contains(s)) req.result.createObjectStore(s); };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
      req.onblocked = () => reject(new Error("IndexedDB open blocked by another tab"));
    });
    // another tab deleting or upgrading the database: let go, reopen on next use
    this.db.onversionchange = () => { this.db.close(); this.db = null; };
    return this;
  }

  async _tx(stores, mode, fn) {
    if (!this.db) await this.open();
    return new Promise((resolve, reject) => {
      const tx = this.db.transaction(stores, mode);
      let out;
      Promise.resolve(fn(tx)).then((v) => { out = v; }, reject);
      tx.oncomplete = () => resolve(out);
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error || new Error("transaction aborted"));
    });
  }

  get(store, key) { return this._tx(store, "readonly", (tx) => req2p(tx.objectStore(store).get(key))); }
  put(store, key, value) { return this._tx(store, "readwrite", (tx) => { tx.objectStore(store).put(value, key); }); }
  putMany(store, entries) {
    return this._tx(store, "readwrite", (tx) => { const os = tx.objectStore(store); for (const [k, v] of entries) os.put(v, k); });
  }
  del(store, key) { return this._tx(store, "readwrite", (tx) => { tx.objectStore(store).delete(key); }); }
  delPrefix(store, prefix) {
    return this._tx(store, "readwrite", (tx) => { tx.objectStore(store).delete(prefixRange(prefix)); });
  }
  keys(store, prefix = "") {
    return this._tx(store, "readonly", (tx) => req2p(tx.objectStore(store).getAllKeys(prefix ? prefixRange(prefix) : undefined)));
  }
  getMany(store, keys) {
    return this._tx(store, "readonly", (tx) => {
      const os = tx.objectStore(store);
      return Promise.all(keys.map((k) => req2p(os.get(k))));
    });
  }
  /**
   * Atomic compare-and-swap in `kv`: if the value at `key` has `token` equal to
   * `expected` (null = absent), write `value` there plus every [key, value] in
   * `extra` (undefined value = delete), all in one transaction. IndexedDB runs
   * overlapping readwrite transactions on a store one at a time, also across
   * tabs, so this is safe without Web Locks (which need HTTPS).
   */
  cas(key, expected, value, extra = []) {
    return this._tx("kv", "readwrite", (tx) => new Promise((resolve) => {
      const os = tx.objectStore("kv");
      const r = os.get(key);
      r.onsuccess = () => {
        if ((r.result?.token ?? null) !== (expected ?? null)) { resolve(false); return; }
        os.put(value, key);
        for (const [k, v] of extra) { if (v === undefined) os.delete(k); else os.put(v, k); }
        resolve(true);
      };
    }));
  }
  async clear() {
    await this._tx(STORES, "readwrite", (tx) => { for (const s of STORES) tx.objectStore(s).clear(); });
  }
  async estimate() {
    try {
      if (typeof navigator !== "undefined" && navigator.storage?.estimate) return await navigator.storage.estimate();
    } catch { /* secure-context only */ }
    return null;
  }
}

export class MemoryBackend {
  constructor() { this.kind = "memory"; this.maps = Object.fromEntries(STORES.map((s) => [s, new Map()])); }
  async open() { return this; }
  async get(store, key) { return this.maps[store].get(key); }
  async put(store, key, value) { this.maps[store].set(key, value); }
  async putMany(store, entries) { for (const [k, v] of entries) this.maps[store].set(k, v); }
  async del(store, key) { this.maps[store].delete(key); }
  async delPrefix(store, prefix) { for (const k of [...this.maps[store].keys()]) if (k.startsWith(prefix)) this.maps[store].delete(k); }
  async keys(store, prefix = "") { return [...this.maps[store].keys()].filter((k) => k.startsWith(prefix)).sort(); }
  async getMany(store, keys) { return keys.map((k) => this.maps[store].get(k)); }
  async cas(key, expected, value, extra = []) {
    if ((this.maps.kv.get(key)?.token ?? null) !== (expected ?? null)) return false;
    this.maps.kv.set(key, value);
    for (const [k, v] of extra) { if (v === undefined) this.maps.kv.delete(k); else this.maps.kv.set(k, v); }
    return true;
  }
  async clear() { for (const m of Object.values(this.maps)) m.clear(); }
  async estimate() { return null; }
}

/** Open IndexedDB if possible, otherwise fall back to memory. */
export async function openBackend(dbName) {
  if (IDBBackend.available()) {
    try { return await new IDBBackend(dbName).open(); } catch { /* fall through */ }
  }
  return new MemoryBackend();
}
