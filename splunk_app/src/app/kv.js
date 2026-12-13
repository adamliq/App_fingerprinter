// Minimal promise-based IndexedDB key-value store for app state
// (config, host profiles, baseline metadata, last report).
// Falls back to an in-memory map when IndexedDB is unavailable (e.g. a
// sandboxed iframe without allow-same-origin, or private browsing modes).
export class KV {
  constructor(dbName = "fortiprint", store = "kv") {
    this.dbName = dbName;
    this.store = store;
    this.mem = null;
    this.dbp = null;
  }

  async _db() {
    if (this.mem) return null;
    if (!this.dbp) {
      this.dbp = new Promise((resolve) => {
        let req;
        try {
          req = indexedDB.open(this.dbName, 1);
        } catch (e) {
          resolve(null);
          return;
        }
        req.onupgradeneeded = () => req.result.createObjectStore(this.store);
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => resolve(null);
        req.onblocked = () => resolve(null);
      });
    }
    const db = await this.dbp;
    if (!db) this.mem = new Map();
    return db;
  }

  get persistent() { return !this.mem; }

  async _tx(mode, fn) {
    const db = await this._db();
    if (!db) {
      const r = fn(null);
      return r && typeof r === "object" && "result" in r ? r.result : undefined;
    }
    return new Promise((resolve, reject) => {
      const tx = db.transaction(this.store, mode);
      const os = tx.objectStore(this.store);
      const req = fn(os);
      tx.oncomplete = () => resolve(req && "result" in req ? req.result : undefined);
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error);
    });
  }

  async get(key) {
    return this._tx("readonly", (os) => (os ? os.get(key) : { result: this.mem.get(key) }));
  }

  async set(key, value) {
    return this._tx("readwrite", (os) => (os ? os.put(value, key) : (this.mem.set(key, value), null)));
  }

  async del(key) {
    return this._tx("readwrite", (os) => (os ? os.delete(key) : (this.mem.delete(key), null)));
  }

  async keys() {
    return this._tx("readonly", (os) => (os ? os.getAllKeys() : { result: [...this.mem.keys()] }));
  }
}
