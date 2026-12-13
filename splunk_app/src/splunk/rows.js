// SPL edge rows -> SessionAgg objects (the same shape fortiprint/aggregate.py
// produces and `fortiprint export` writes).
import { NetClassifier } from "../engine/net.js";
import { compactUtc } from "../engine/pyfmt.js";
import { SCHEMA_VERSION } from "../engine/aggregate.js";

const num = (v, d = 0) => {
  if (v === null || v === undefined || v === "") return d;
  const x = Number(v);
  return Number.isFinite(x) ? x : d;
};
const numOrNull = (v) => (v === null || v === undefined || v === "" ? null : num(v, null));
const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

/** json_cols payload {fields, columns} -> iterator of row objects. */
export function* colsToRows(payload) {
  const names = (payload.fields || []).map((f) => (typeof f === "string" ? f : f.name));
  const cols = payload.columns || [];
  const n = cols.length ? cols[0].length : 0;
  for (let i = 0; i < n; i++) {
    const r = {};
    for (let j = 0; j < names.length; j++) {
      const v = cols[j][i];
      r[names[j]] = Array.isArray(v) ? v[0] : v; // multivalue cells: first value
    }
    yield r;
  }
}

/** Incrementally group edge rows into sessions. */
export class EdgeRowAssembler {
  constructor(cfg) {
    this.nets = new NetClassifier(cfg.internal_nets);
    this.sessions = new Map();
    this.rows = 0;
    this.skipped = 0;
  }

  add(r) {
    this.rows++;
    const src = r.src, dst = r.dst, start = num(r.s_start, NaN);
    if (!src || !dst || !Number.isFinite(start)) { this.skipped++; return; }
    const key = `${src}\u0000${r.s_start}`;
    let s = this.sessions.get(key);
    if (!s) {
      s = {
        v: SCHEMA_VERSION, session_id: `${src}@${compactUtc(start)}`, entity: src,
        start, end: num(r.s_end, start), flows: num(r.s_flows), truncated: num(r.truncated),
        burst: num(r.burst), edges: [],
      };
      this.sessions.set(key, s);
    }
    const ivMean = num(r.iv_mean, 0);
    s.edges.push({
      dst, service: String(r.service), internal: this.nets.isInternal(dst),
      flows: num(r.flows), blocked: num(r.blocked), sent: num(r.sent), rcvd: num(r.rcvd),
      first: num(r.first), last: num(r.last), iv_mean: ivMean,
      iv_cv: ivMean > 0 ? numOrNull(r.iv_cv) : null,
    });
  }

  addAll(rows) { for (const r of rows) this.add(r); return this; }

  /** Finished SessionAggs, ordered like the Python pipeline (by start time). */
  aggs() {
    const out = [...this.sessions.values()];
    for (const s of out) {
      s.edges.sort((a, b) => a.first - b.first || cmp(a.dst, b.dst) || cmp(a.service, b.service));
    }
    out.sort((a, b) => a.start - b.start || cmp(a.entity, b.entity));
    return out;
  }
}

export function rowsToAggs(rows, cfg) {
  return new EdgeRowAssembler(cfg).addAll(rows).aggs();
}
