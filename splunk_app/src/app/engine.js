// Page-side client for the engine.
//
// Preferred: a module Web Worker loaded from the app's static folder
// (pages/engine.worker.mjs). Splunk Web prepends an i18n preamble to static
// *.js files, which would break a worker, but serves *.mjs untouched - and a
// same-origin static URL satisfies a strict `worker-src 'self'` CSP.
// Fallback: import the same EngineHost module on the page thread.

export class EngineClient {
  constructor(staticBase) {
    this.base = staticBase; // URL of appserver/static/pages/ (with trailing slash)
    this.seq = 0;
    this.pending = new Map();
    this.listeners = new Set();
    // log events from before anyone listens (start()'s worker fallback, init's warnings on the stored data): the page
    // renders the UI only after init, so they are kept for its first listener
    this.early = [];
    this.mode = null;
  }

  async start({ timeoutMs = 8000, forceMainThread = false } = {}) {
    if (!forceMainThread && typeof Worker !== "undefined") {
      try {
        await this._startWorker(timeoutMs);
        this.mode = "worker";
        return this;
      } catch (e) {
        this._emit({ type: "log", level: "warn", message: `Engine worker unavailable (${e.message}); running on the page thread` });
      }
    }
    const { EngineHost } = await import(/* webpackIgnore: true */ `${this.base}engine.host.mjs`);
    this.host = new EngineHost((ev) => this._emit(ev));
    this.mode = "main-thread";
    return this;
  }

  _startWorker(timeoutMs) {
    return new Promise((resolve, reject) => {
      let w;
      try {
        w = new Worker(`${this.base}engine.worker.mjs`, { type: "module", name: "fortiprint-engine" });
      } catch (e) { reject(e); return; }
      const t = setTimeout(() => { w.terminate(); reject(new Error("worker did not start")); }, timeoutMs);
      w.onerror = (e) => { clearTimeout(t); w.terminate(); reject(new Error(e.message || "worker failed to load")); };
      w.onmessage = ({ data }) => {
        if (data?.type === "ready") {
          clearTimeout(t);
          w.onerror = (e) => this._emit({ type: "log", level: "error", message: `engine worker error: ${e.message}` });
          w.onmessage = ({ data: d }) => this._onMessage(d);
          this.worker = w;
          resolve();
        }
      };
    });
  }

  _emit(ev) {
    // progress needs no replay: nothing is running by the time someone listens
    if (!this.listeners.size) { if (ev?.type === "log" && this.early.length < 200) this.early.push(ev); return; }
    for (const fn of this.listeners) fn(ev);
  }

  _onMessage(msg) {
    if (msg.type === "event") { this._emit(msg.ev); return; }
    const p = this.pending.get(msg.id);
    if (!p) return;
    this.pending.delete(msg.id);
    if (msg.ok) p.resolve(msg.result);
    else {
      const e = new Error(msg.error.message);
      e.name = msg.error.name;
      p.reject(e);
    }
  }

  /** Subscribe to events; the first listener also gets the log events emitted before it, in order. */
  on(fn) {
    this.listeners.add(fn);
    const early = this.early;
    this.early = [];
    for (const ev of early) fn(ev);
    return () => this.listeners.delete(fn);
  }

  call(method, args = {}, transfer = null) {
    if (this.mode === "main-thread") return this.host.call(method, args);
    // hand file contents over instead of copying them
    transfer = transfer || [args?.data, ...(args?.files || []).map((f) => f.data)].filter((x) => x instanceof ArrayBuffer);
    const id = ++this.seq;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.worker.postMessage({ id, method, args }, transfer);
    });
  }

  cancel() {
    if (this.mode === "main-thread") this.host.cancel();
    else this.worker?.postMessage({ method: "cancel" });
  }
}
