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
    this.idle = Number(cfg.idle_gap);
    this.cap = Number(cfg.session_cap) || 0;
    this.win = Number(cfg.window) || 0;
    this.sessions = new Map();
    this.rows = 0;
    this.skipped = 0;
  }

  /**
   * Whether the flows after the window of a session from a sliced job are only counted so far: the job's
   * flows stop at cut.hi, before the end of the requested range (cut.end), and the session's last flow
   * (s_last) is at most idle_gap before hi, so its activity may go on past hi. Not when the session cap
   * ends the session by hi: its next grid point at least the window after the start of its activity
   * (sAct; one cap after the grid point at or before its own start, if that is later) starts a new
   * session. A session the cap started inside an older activity thus ends at its cap bucket's next grid
   * point. Without sAct (a job that did not return it) the session's own start stands in for it, which
   * can only leave a session marked open, never clear one that may go on.
   */
  open(start, sLast, cut, sAct = NaN) {
    if (!cut || !(cut.hi < cut.end) || !Number.isFinite(sLast) || cut.hi - sLast > this.idle) return false;
    if (this.cap > 0) {
      const C = this.cap, act = Number.isFinite(sAct) && sAct <= start ? sAct : start;
      const ends = Math.max(Math.floor(start / C) * C + C, Math.ceil((act + this.win) / C) * C);
      if (ends <= cut.hi) return false;
    }
    return true;
  }

  /** cut = {hi, end} for the rows of a sliced job (see open), else null. */
  add(r, cut = null) {
    this.rows++;
    const src = r.src, dst = r.dst, start = num(r.s_start, NaN);
    if (!src || !dst || !Number.isFinite(start)) { this.skipped++; return; }
    const key = `${src}\u0000${r.s_start}`;
    let s = this.sessions.get(key);
    if (!s) {
      s = {
        v: SCHEMA_VERSION, session_id: `${src}@${compactUtc(start)}`, entity: src,
        start, end: num(r.s_end, start), flows: num(r.s_flows), truncated: num(r.truncated),
        // a lower bound: the session may have more flows after the window than the job saw
        ...(this.open(start, num(r.s_last, NaN), cut, num(r.s_act, NaN)) ? { truncated_open: true } : {}),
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

  addAll(rows, cut = null) { for (const r of rows) this.add(r, cut); return this; }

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
