// Sessionization + edge aggregation, mirroring fortiprint/sessionize.py and aggregate.py.
import { NetClassifier } from "./net.js";
import { compactUtc } from "./pyfmt.js";
import { FORMAT_VERSION } from "./version.js";

// Every session aggregate carries v: the fingerprint format it was cut and aggregated with
// (aggregates without it, or with 1, are from 0.3.0 or older).
export const SCHEMA_VERSION = FORMAT_VERSION;

/**
 * Per-source activity sessions: a new one starts after idle_gap seconds of silence and, with
 * session_cap, at the first flow after each multiple of session_cap seconds of UTC time that
 * is at least window seconds into the activity (see fortiprint/sessionize.py).
 */
export function sessionize(flows, cfg) {
  const nets = new NetClassifier(cfg.internal_nets);
  const bySrc = new Map();
  for (const f of flows) {
    if (cfg.sources === "internal" && !nets.isInternal(f.srcip)) continue;
    if (!bySrc.has(f.srcip)) bySrc.set(f.srcip, []);
    bySrc.get(f.srcip).push(f);
  }
  const sessions = [];
  const cap = Number(cfg.session_cap) || 0;
  for (const [src, fl] of bySrc) {
    fl.sort((a, b) => a.ts - b.ts); // stable, like Python's sort
    let cur = null, last = null, act = null, key = null;
    for (const f of fl) {
      const fresh = cur === null || f.ts - last > cfg.idle_gap;
      if (fresh) act = f.ts; // start of the activity period
      let g = "h" + act;
      if (cap) { const b = Math.floor(f.ts / cap) * cap; if (b - act >= cfg.window) g = "b" + b; }
      if (fresh || g !== key) {
        if (cur) sessions.push(cur);
        cur = { entity: src, start: f.ts, flows: [], truncated: 0 };
        key = g;
      }
      last = f.ts;
      if (cfg.window && f.ts - cur.start > cfg.window) cur.truncated++;
      else cur.flows.push(f);
    }
    if (cur) sessions.push(cur);
  }
  const out = sessions.filter((s) => s.flows.length >= cfg.min_flows);
  out.sort((a, b) => a.start - b.start);
  for (const s of out) s.session_id = `${s.entity}@${compactUtc(s.start)}`;
  return out;
}

export function maxDistinctInWindow(timesDsts, window) {
  let best = 0, lo = 0;
  const counts = new Map();
  for (const [t, d] of timesDsts) {
    counts.set(d, (counts.get(d) || 0) + 1);
    while (t - timesDsts[lo][0] > window) {
      const od = timesDsts[lo][1];
      const c = counts.get(od) - 1;
      if (c === 0) counts.delete(od); else counts.set(od, c);
      lo++;
    }
    if (counts.size > best) best = counts.size;
  }
  return best;
}

const fmean = (xs) => xs.reduce((a, b) => a + b, 0) / xs.length;
const pstdev = (xs, m) => Math.sqrt(xs.reduce((a, x) => a + (x - m) * (x - m), 0) / xs.length);

export function aggregate(session, cfg, nets = new NetClassifier(cfg.internal_nets)) {
  const edges = new Map();
  for (const f of session.flows) {
    const k = `${f.dstip}\u0000${f.service}`;
    let e = edges.get(k);
    if (!e) {
      e = { dst: f.dstip, service: f.service, internal: nets.isInternal(f.dstip), flows: 0, blocked: 0,
            sent: 0, rcvd: 0, first: f.ts, last: f.ts, iv_mean: 0, iv_cv: null, _ts: [] };
      edges.set(k, e);
    }
    e.flows++; e.blocked += f.blocked ? 1 : 0; e.sent += f.sentbyte; e.rcvd += f.rcvdbyte;
    e.first = Math.min(e.first, f.ts); e.last = Math.max(e.last, f.ts);
    e._ts.push(f.ts);
  }
  for (const e of edges.values()) {
    if (e._ts.length >= 2) {
      const iv = e._ts.slice(1).map((t, i) => t - e._ts[i]);
      e.iv_mean = fmean(iv);
      e.iv_cv = e.iv_mean > 0 ? pstdev(iv, e.iv_mean) / e.iv_mean : null;
    }
    delete e._ts;
  }
  const burst = maxDistinctInWindow(
    session.flows.filter((f) => nets.isInternal(f.dstip)).map((f) => [f.ts, f.dstip]), cfg.burst_window);
  const ordered = [...edges.values()].sort((a, b) =>
    a.first - b.first || (a.dst < b.dst ? -1 : a.dst > b.dst ? 1 : 0) || (a.service < b.service ? -1 : a.service > b.service ? 1 : 0));
  return {
    v: SCHEMA_VERSION, session_id: session.session_id, entity: session.entity,
    start: session.start, end: session.flows[session.flows.length - 1].ts,
    flows: session.flows.length, truncated: session.truncated, burst, edges: ordered,
  };
}

export const isOk = (e) => e.flows > e.blocked;
