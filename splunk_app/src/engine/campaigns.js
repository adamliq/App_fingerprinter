// Campaigns in one run (spec 3.14): flagged sessions linked into groups that share a CLUSTER, an indicative external
// address, a source IP and pattern, or a near-identical vector with a shared pattern. fortiprint/campaigns.py is the same
// algorithm with the same JSON; tests/fixtures/campaigns holds hand-checked vectors both engines must equal.
//
// Display only (spec 4.7): nothing here is read by triage, the prompt or the sort of analyseAll. Each member anomaly
// gets `campaign` = {id, sources, days, reason}, a field of its own, never in `annotations` (which the prompt copies)
// and never in `analysis`.
import { PATTERNS, LEVEL_RANK, approvedOnDay, patternKeys } from "./analyst.js";
import { parseIP, cidrEntry } from "./net.js";
import { pyFixed, pyRound } from "./pyfmt.js";

// The address guard (relative to the run): an address is kept when at most max(MIN_SOURCES, n_src * SHARE_PCT // 100)
// source IPs of the run reached it, or when at least FLAGGED_SHARE of those that did have a flagged session.
export const CAMPAIGN_DST_MIN_SOURCES = 5;
export const CAMPAIGN_DST_SHARE_PCT = 2;
export const CAMPAIGN_DST_FLAGGED_SHARE = 0.5;
// The similarity links (L4) compare every pair of entries with a vector, so their cost grows with the square of that
// number: above this many, L4 is skipped for the run and the output says so (similar_skipped). Normal runs hold far fewer
// (19 flagged sessions at 2,500 hosts, 100 at 20,000); a run against a mismatched baseline can flag thousands.
export const CAMPAIGN_SIMILAR_MAX = 2000;
const MAX_DSTS = 8; // indicative addresses kept per entry
const MAX_TOP = 5; // top external destinations per entry (display only)
const MAX_INTEL = 8; // intel keys per entry (display only)
export const ROUTINE_PATTERN = "management_service_access";
const PATTERN_KEYS = Object.keys(PATTERNS);

// ------------------------------------------------------------------ helpers
const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
/** Numeric address order (as addr_key in campaigns.py): IPv4 before IPv6, each by value; other text after both. */
export function addrCompare(x, y) {
  const a = parseIP(x), b = parseIP(y);
  if (a && b) {
    if (a.v !== b.v) return a.v - b.v;
    if (a.v === 4) return a.n - b.n || cmpStr(x, y);
    for (let i = 0; i < 8; i++) if (a.h[i] !== b.h[i]) return a.h[i] - b.h[i];
    return cmpStr(x, y);
  }
  if (a || b) return a ? -1 : 1;
  return cmpStr(x, y);
}

export const utcDay = (t) => new Date(Math.floor(t) * 1000).toISOString().slice(0, 10);

/**
 * A sparse vector ({idx, val}, as detect's report.vectors) as the index-sorted [[index, value], ...] an entry stores:
 * values rounded to 6 decimals, the ones that round to 0 left out.
 */
export function storedVec(v) {
  const out = [];
  const order = [...v.idx.keys()].sort((i, j) => v.idx[i] - v.idx[j]);
  for (const k of order) {
    const r = pyRound(v.val[k], 6);
    if (r !== 0) out.push([v.idx[k], r]);
  }
  return out;
}

/**
 * Cosine of two stored vectors, rounded to 6 decimals: float64, dot by one merge in index order, each norm by summing
 * squares in index order, left to right (cos in campaigns.py gives the same value).
 */
/** cosine6 with the squared norms given (summed in index order, as cosine6 sums them): the same number. */
function cosineNorms(a, b, na, nb) {
  let dot = 0, i = 0, j = 0;
  while (i < a.length && j < b.length) {
    const ia = a[i][0], ib = b[j][0];
    if (ia === ib) { dot += a[i][1] * b[j][1]; i++; j++; } else if (ia < ib) i++; else j++;
  }
  if (na === 0 || nb === 0) return 0;
  return pyRound(dot / (Math.sqrt(na) * Math.sqrt(nb)), 6);
}
// a sim list's order: cosine descending, then sid
const simOrder = (p, q) => q[1] - p[1] || cmpStr(p[0], q[0]);

export function cosine6(a, b) {
  let dot = 0, i = 0, j = 0;
  while (i < a.length && j < b.length) {
    const ia = a[i][0], ib = b[j][0];
    if (ia === ib) { dot += a[i][1] * b[j][1]; i++; j++; } else if (ia < ib) i++; else j++;
  }
  let na = 0;
  for (const [, v] of a) na += v * v;
  let nb = 0;
  for (const [, v] of b) nb += v * v;
  if (na === 0 || nb === 0) return 0;
  return pyRound(dot / (Math.sqrt(na) * Math.sqrt(nb)), 6);
}

/** The usable matches of a destination (contacted or attempted) in anomaly.intel; a common address never links. */
function usableIntel(a) {
  const m = a?.intel?.matches;
  return (Array.isArray(m) ? m : []).filter((x) => x && typeof x === "object" && x.usable === true
    && (x.role === "contacted" || x.role === "attempted") && typeof x.address === "string" && x.common !== true);
}

function intelKeys(a) {
  const keys = [];
  for (const m of usableIntel(a)) {
    for (const r of Array.isArray(m.refs) ? m.refs : []) {
      const k = r && typeof r === "object" ? r.key : undefined;
      if (typeof k === "string" && !keys.includes(k)) keys.push(k);
    }
  }
  return keys.slice(0, MAX_INTEL);
}

/** The session's flows per external destination (its edges merged), in first-seen order. */
function extFlows(agg) {
  const out = new Map();
  for (const e of agg?.edges || []) if (!e.internal) out.set(e.dst, (out.get(e.dst) || 0) + e.flows);
  return out;
}

export const isFlagged = (a) => Array.isArray(a?.types) && (a.types.includes("OUTLIER") || a.types.includes("CLUSTER"));

/**
 * {address: [srcs, flagged_srcs]} for the candidate addresses: the distinct source IPs of the run with an edge to it (any
 * outcome), and how many of them have a flagged session. One pass over the aggregates.
 */
export function dstSources(aggs, candidates, flaggedIps) {
  const seen = new Map([...candidates].map((d) => [d, new Set()]));
  for (const a of aggs) {
    for (const e of a.edges) {
      const s = seen.get(e.dst);
      if (s) s.add(a.entity);
    }
  }
  const out = {};
  for (const [d, s] of seen) {
    let f = 0;
    for (const x of s) if (flaggedIps.has(x)) f++;
    out[d] = [s.size, f];
  }
  return out;
}

/** The address guard: few source IPs of the run reached it, or at least half of those that did were flagged. */
export function guardKeeps(srcs, flaggedSrcs, nSrc) {
  const limit = Math.max(CAMPAIGN_DST_MIN_SOURCES, Math.floor((nSrc * CAMPAIGN_DST_SHARE_PCT) / 100));
  return srcs <= limit || flaggedSrcs >= CAMPAIGN_DST_FLAGGED_SHARE * srcs;
}

const byStart = (x, y) => x.start - y.start || cmpStr(x.sid, y.sid);

// ------------------------------------------------------------------ entries
/**
 * One entry per flagged session (types hold OUTLIER or CLUSTER), in (start, sid) order. `aggs`: the run's analysed
 * session aggregates; `pop`: the baseline popularity snapshot {address: source IPs in the baseline}, taken before
 * detection; `vectors`: {session_id: {idx, val} or [[index, value], ...]} of the flagged sessions.
 */
export function campaignEntries(anomalies, aggs, cfg, pop, vectors = {}) {
  const flagged = (anomalies || []).filter(isFlagged);
  const bySid = new Map(aggs.map((a) => [a.session_id, a]));
  const nSrc = new Set(aggs.map((a) => a.entity)).size;
  const flaggedIps = new Set(flagged.map((a) => a.entity));
  const commonAt = cfg.rare_peer_max_sources + 2;
  const popOf = (d) => (Object.hasOwn(pop, d) ? pop[d] : 0);
  const pre = flagged.map((a) => {
    const flows = extFlows(bySid.get(a.session_id));
    const signals = a.signals || [];
    const f = a.features || {};
    const rare = signals.find((s) => s.kind === "rare_external_peer")?.details || [];
    const rank = new Map();
    const add = (addrs, r, testPop) => {
      for (const d of addrs) {
        if (typeof d !== "string" || (testPop && popOf(d) >= commonAt)) continue;
        rank.set(d, Math.min(rank.has(d) ? rank.get(d) : r, r));
      }
    };
    add(usableIntel(a).map((m) => m.address), 0, true);
    add(f.external_beacon_dsts || [], 1, true);
    add(f.upload_dsts || [], 2, true);
    add(rare, 3, false);
    return { a, flows, rank };
  });
  const cand = new Set(pre.flatMap((p) => [...p.rank.keys()]));
  const src = dstSources(aggs, cand, flaggedIps);
  const entries = pre.map(({ a, flows, rank }) => {
    const kept = [...rank.keys()].filter((d) => guardKeeps(...(src[d] || [0, 0]), nSrc));
    kept.sort((x, y) => rank.get(x) - rank.get(y) || (flows.get(y) || 0) - (flows.get(x) || 0) || addrCompare(x, y));
    const top = [...flows.keys()].sort((x, y) => flows.get(y) - flows.get(x) || addrCompare(x, y)).slice(0, MAX_TOP);
    const patterns = patternKeys(a.signals || [], a.features || {}) || [];
    const aa = a.analysis?.attack_assessment || {};
    const e = {
      sid: a.session_id, entity: a.entity, start: a.start, end: a.end, day: utcDay(a.start), types: [...a.types],
      cluster: a.types.includes("CLUSTER") && a.cluster && typeof a.cluster === "object" ? a.cluster.id : null,
      level: aa.level ?? null, score: aa.score ?? null,
      patterns, dsts: kept.slice(0, MAX_DSTS), top, intel: intelKeys(a),
      approved: approvedOnDay(cfg, a.entity, a.start),
    };
    const v = vectors[a.session_id];
    if (patterns.length && v != null) e.vec = Array.isArray(v) ? v : storedVec(v);
    return e;
  });
  return entries.sort(byStart);
}

// ------------------------------------------------------------------ links
/** A link in words, as the Campaigns tab's Linked by column writes it (link_words in campaigns.py). */
export function linkWords(l) {
  if (l.kind === "cluster") return `same CLUSTER ${l.key}`;
  if (l.kind === "address") return `shared ${l.key}`;
  if (l.kind === "host_pattern") return "same source IP and pattern";
  return `similar sessions (${pyFixed(l.cos, 2)})`;
}

/**
 * What links a campaign, in words (the Campaigns tab's Linked by column, the CLI's campaign lines; linked_by in
 * campaigns.py): each CLUSTER of its links, each shared address (its dsts: a later member that shares an address with a
 * group it already joined adds no link), "same source IP and pattern" and the first similarity link, each once.
 */
export function linkedBy(c) {
  const words = [];
  for (const l of c.links) if (l.kind === "cluster" && !words.includes(linkWords(l))) words.push(linkWords(l));
  for (const d of c.dsts) words.push(`shared ${d}`);
  if (c.links.some((l) => l.kind === "host_pattern")) words.push("same source IP and pattern");
  const sim = c.links.find((l) => l.kind === "similar");
  if (sim) words.push(linkWords(sim));
  return words;
}

const LEVEL_OF = (x) => (Object.hasOwn(LEVEL_RANK, x) ? LEVEL_RANK[x] : -1);

/**
 * Link the entries (in (start, sid) order) into campaigns: {v: 1, campaigns, entries, approved_left_out}, and
 * similar_skipped (the entries with a vector) when more than `similarMax` of the linked entries have one, so that L4 was
 * not run (link_entries in campaigns.py).
 */
export function linkEntries(entries, cfg, { similarMax = CAMPAIGN_SIMILAR_MAX } = {}) {
  const kept = entries.filter((e) => !e.approved).sort(byStart);
  const leftOut = entries.length - kept.length;
  const n = kept.length;
  const parent = Array.from({ length: n }, (_, i) => i);
  const find = (x) => {
    while (parent[x] !== x) { parent[x] = parent[parent[x]]; x = parent[x]; }
    return x;
  };
  const links = []; // each union that joined two groups, in the order made
  const union = (i, j, link) => {
    const ri = find(i), rj = find(j);
    if (ri === rj) return false;
    parent[Math.max(ri, rj)] = Math.min(ri, rj); // the root is always the earliest member
    links.push(link);
    return true;
  };
  const first = new Map();
  kept.forEach((e, j) => {
    const keys = [];
    if (e.cluster != null) keys.push(["cluster", e.cluster]);
    for (const d of e.dsts) keys.push(["address", d]);
    for (const p of e.patterns) keys.push(["host_pattern", `${e.entity}|${p}`]);
    for (const [kind, key] of keys) {
      const k = `${kind}\u0000${key}`;
      if (!first.has(k)) { first.set(k, j); continue; }
      const i = first.get(k);
      union(i, j, { a: kept[i].sid, b: e.sid, kind, key });
    }
  });
  const thr = cfg.campaign_similarity;
  const withVec = [];
  for (let i = 0; i < n; i++) if (kept[i].vec) withVec.push(i);
  const similarSkipped = thr && withVec.length > similarMax ? withVec.length : 0;
  if (thr && !similarSkipped) {
    for (let x = 0; x < withVec.length; x++) {
      const i = withVec[x], a = kept[i];
      for (let y = x + 1; y < withVec.length; y++) {
        const j = withVec[y], b = kept[j];
        const shared = a.patterns.filter((p) => b.patterns.includes(p));
        if (!shared.length || find(i) === find(j)) continue;
        const c = cosine6(a.vec, b.vec);
        if (c >= thr) union(i, j, { a: a.sid, b: b.sid, kind: "similar", key: shared[0], cos: c });
      }
    }
  }
  const groups = new Map();
  for (let i = 0; i < n; i++) {
    const r = find(i);
    if (!groups.has(r)) groups.set(r, []);
    groups.get(r).push(i);
  }
  const idx = new Map(kept.map((e, i) => [e.sid, i]));
  const campaigns = [];
  for (const root of [...groups.keys()].sort((x, y) => x - y)) {
    const members = groups.get(root);
    const ms = members.map((i) => kept[i]);
    const sources = [...new Set(ms.map((m) => m.entity))].sort(addrCompare);
    if (sources.length < 2 && !ms.some((m) => m.types.includes("CLUSTER"))) continue;
    const mine = new Set(members);
    const ls = links.filter((l) => mine.has(idx.get(l.a)));
    const held = new Map();
    for (const m of ms) for (const d of m.dsts) held.set(d, (held.get(d) || 0) + 1);
    const dsts = [...held.keys()].filter((d) => held.get(d) >= 2).sort((x, y) => held.get(y) - held.get(x) || addrCompare(x, y));
    const patterns = PATTERN_KEYS.filter((p) => ms.some((m) => m.patterns.includes(p)));
    const intel = [...new Set(ms.flatMap((m) => m.intel))].sort(cmpStr);
    const levels = ms.map((m) => m.level).filter((x) => typeof x === "string");
    const scores = ms.map((m) => m.score).filter((x) => typeof x === "number");
    campaigns.push({
      id: `R${campaigns.length + 1}`,
      sids: ms.map((m) => m.sid),
      sources,
      days: [...new Set(ms.map((m) => m.day))].sort(cmpStr),
      patterns,
      dsts,
      intel,
      links: ls,
      cluster_only: ls.every((l) => l.kind === "cluster") && !dsts.length && !patterns.length,
      // the first of the highest (Python's max keeps the first of equal keys)
      max_level: levels.length ? levels.reduce((b, x) => (LEVEL_OF(x) > LEVEL_OF(b) ? x : b)) : null,
      max_score: scores.length ? Math.max(...scores) : null,
      first: Math.min(...ms.map((m) => m.start)),
      last: Math.max(...ms.map((m) => m.end)),
    });
  }
  const out = { v: 1, campaigns, entries, approved_left_out: leftOut };
  if (similarSkipped) out.similar_skipped = similarSkipped;
  return out;
}

/**
 * The campaign's first link in words; a campaign without a link (a CLUSTER member alone, its other members approved)
 * names its CLUSTER.
 */
export function campaignReason(c, entriesBySid = null) {
  if (c.links.length) return linkWords(c.links[0]);
  if (entriesBySid) {
    const cl = c.sids.map((s) => entriesBySid.get(s)?.cluster).find((x) => x);
    if (cl) return `same CLUSTER ${cl}`;
  }
  return "same CLUSTER";
}

/**
 * The badge "one source, routine pattern": one source IP, linked only by host_pattern or similar links through the routine
 * pattern (management_service_access).
 */
export function routineOnly(c) {
  return c.sources.length === 1 && c.links.length > 0
    && c.links.every((l) => (l.kind === "host_pattern" || l.kind === "similar")
      && (l.kind === "host_pattern" ? l.key.slice(l.key.lastIndexOf("|") + 1) : l.key) === ROUTINE_PATTERN);
}

/**
 * Campaigns of a detection run (run.campaigns), and each member anomaly's `campaign` = {id, sources, days, reason}.
 * Display only: nothing here changes an analysis or the order of the anomalies.
 */
export function runCampaigns(anomalies, aggs, cfg, pop, vectors = {}, { similarMax = CAMPAIGN_SIMILAR_MAX } = {}) {
  const entries = campaignEntries(anomalies, aggs, cfg, pop, vectors);
  const out = linkEntries(entries, cfg, { similarMax });
  const bySid = new Map(entries.map((e) => [e.sid, e]));
  const member = new Map();
  for (const c of out.campaigns) {
    const reason = campaignReason(c, bySid);
    for (const s of c.sids) member.set(s, { id: c.id, sources: c.sources.length, days: c.days.length, reason });
  }
  for (const a of anomalies || []) {
    delete a.campaign;
    if (member.has(a.session_id)) a.campaign = member.get(a.session_id);
  }
  return out;
}

/**
 * pop (3.3.2): the baseline popularity of every distinct external destination of the run's sessions, with no exclude.
 * Taken before detection.
 */
export function popularitySnapshot(profiles, aggs) {
  const dsts = new Set();
  for (const a of aggs) for (const e of a.edges) if (!e.internal) dsts.add(e.dst);
  return profiles.popularityMap([...dsts].sort(cmpStr));
}

/**
 * A member's campaign in a sentence's words: "4 source IPs share 185.220.101.47" for an address link, else
 * "{n} source IPs: {reason}" (the session panel and Threat IPs write "Part of R2: …" / "R2: …").
 */
export function campaignPhrase(c) {
  const n = typeof c?.sources === "number" ? c.sources : 0;
  const who = `${n} source IP${n === 1 ? "" : "s"}`;
  const reason = typeof c?.reason === "string" ? c.reason : "";
  if (reason.startsWith("shared ")) return `${who} ${n === 1 ? "shares" : "share"} ${reason.slice(7)}`;
  return reason ? `${who}: ${reason}` : who;
}

// ================================================================== campaign history (spec 3.15, WP5)
// The flagged sessions of each analysis, kept for linking across days: in the browser the IndexedDB value
// campaign_history, in the CLI STATE/campaigns.json (detect --history). link_history in campaigns.py is the same pure
// function with the same JSON (tests/fixtures/campaigns/p14_history.json: hand-checked vectors both engines must equal).
// Display only, as campaigns in a run: nothing here is read by triage, the prompt or learning.
const DAY = 86400;
export const HISTORY_MAX_ENTRIES = 10000; // measured (WP5): link_history at 20,000 entries took over 2 s in Python
export const HISTORY_MAX_RUNS = 400;
// the lowest allowed campaign_similarity: pairs at or above it are kept, so a later threshold change needs no
// recomputation; at most MAX_SIM per entry
export const SIM_MIN = 0.9;
const MAX_SIM = 8;
const ENTRY_KEYS = ["sid", "entity", "start", "end", "day", "types", "cluster", "level", "score", "patterns", "dsts", "top", "intel",
  "approved", "vec", "source_key", "run", "basis", "k", "sim"];
// the fingerprint settings whose change changes tokens (and so vectors): part of an entry's basis (3.15.4)
export const FINGERPRINT_KEYS = ["idle_gap", "window", "session_cap", "min_flows", "internal_nets", "sources", "min_history",
  "rare_peer_max_sources", "burst_window", "burst_distinct", "sweep_hosts", "vscan_ports", "lateral_hosts", "deny_ratio",
  "beacon_min_flows", "beacon_max_cv", "upload_bytes", "upload_ratio", "retry_min_flows", "auth_repeat_flows", "broad_hosts",
  "broad_services", "min_timing_intervals"];
const K_ID = /^K[0-9]{4,}$/;
const FORMAT = 2; // FORMAT_VERSION (version.js), the fingerprint format a basis names

// ---- SHA-256 (synchronous: crypto.subtle is async, and absent on plain-HTTP Splunk Web) ----
const SHA_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be,
  0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa,
  0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85,
  0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
  0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
  0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);
/** The SHA-256 of a text's UTF-8 bytes, as 64 hex digits. */
export function sha256Hex(text) {
  const msg = new TextEncoder().encode(String(text));
  const len = msg.length, total = Math.ceil((len + 9) / 64) * 64;
  const buf = new Uint8Array(total);
  buf.set(msg);
  buf[len] = 0x80;
  const bits = len * 8, dv = new DataView(buf.buffer);
  dv.setUint32(total - 8, Math.floor(bits / 2 ** 32));
  dv.setUint32(total - 4, bits >>> 0);
  const h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const w = new Uint32Array(64);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  for (let off = 0; off < total; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i++) {
      const t1 = (hh + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + SHA_K[i] + w[i]) >>> 0;
      const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
      hh = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
  }
  return [...h].map((x) => x.toString(16).padStart(8, "0")).join("");
}
/** The first 12 hex digits of the SHA-256 of the text's UTF-8 bytes (sha12 in campaigns.py). */
export const sha12 = (text) => sha256Hex(text).slice(0, 12);

/** Sorted keys, no spaces, numbers as JavaScript writes them: the same text as canonical_json in campaigns.py. */
export function canonicalJson(v) {
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(",")}]`;
  if (v !== null && typeof v === "object") {
    return `{${Object.keys(v).sort(cmpStr).map((k) => `${JSON.stringify(k)}:${canonicalJson(v[k])}`).join(",")}}`;
  }
  return typeof v === "number" || typeof v === "string" || typeof v === "boolean" ? JSON.stringify(v) : "null";
}

/** baseline id | FORMAT_VERSION | settings hash (3.15.4). No baseline id ("unknown") turns L4 off for the entries. */
export function basisOf(baselineId, cfg) {
  const bid = baselineId === null || baselineId === undefined || baselineId === "" ? "unknown" : String(baselineId);
  return `${bid}|${FORMAT}|${sha12(canonicalJson(Object.fromEntries(FINGERPRINT_KEYS.map((k) => [k, cfg[k]]))))}`;
}
export const approvedDigest = (cfg) => sha12(canonicalJson(Array.isArray(cfg.approved_sources) ? cfg.approved_sources : []));
/** What a history was linked with (cfg_used): a history whose settings differ is relinked before it is shown. */
export const historyCfg = (cfg) => ({ campaign_similarity: cfg.campaign_similarity, campaign_history_days: cfg.campaign_history_days,
  approved_digest: approvedDigest(cfg) });
/** source_key|from|to|sha256(the sorted source IP filter, or "")[:12] (3.15.1). */
export function runKey(sourceKey, from, to, sourceFilter = null) {
  const filt = Array.isArray(sourceFilter) && sourceFilter.length ? sourceFilter.map(String).sort(cmpStr).join(",") : "";
  return `${sourceKey}|${from}|${to}|${sha12(filt)}`;
}

/** {source IP: [UTC days its analysed sessions touch]} of a run; sessions: [[entity, start, end], ...]. */
export function analysedDays(sessions) {
  const out = new Map();
  for (const [ent, start, end] of sessions) {
    const d0 = Math.floor(start / DAY), d1 = Math.floor(Math.max(start, end) / DAY);
    if (!out.has(ent)) out.set(ent, new Set());
    const days = out.get(ent);
    for (let d = d0; d <= Math.min(d1, d0 + 366); d++) days.add(utcDay(d * DAY));
  }
  return Object.fromEntries([...out].map(([ip, days]) => [ip, [...days].sort(cmpStr)]));
}

export const emptyHistory = () => ({ v: 1, next: 1, cfg_used: null, entries: [], campaigns: [], seen: {}, runs: [] });
const num = (v) => typeof v === "number" && Number.isFinite(v);
const strs = (v) => (Array.isArray(v) ? v.filter((x) => typeof x === "string") : []);
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const kNum = (k) => Number(k.slice(1));
const bySidOrder = (x, y) => x.start - y.start || cmpStr(x.sid, y.sid);

function cleanEntry(e) {
  if (!isObj(e)) return null;
  if (!["sid", "entity", "day", "source_key", "run", "basis"].every((k) => typeof e[k] === "string")) return null;
  if (!num(e.start) || !num(e.end)) return null;
  const out = {
    sid: e.sid, entity: e.entity, start: e.start, end: e.end, day: e.day, types: strs(e.types),
    cluster: typeof e.cluster === "string" ? e.cluster : null, level: typeof e.level === "string" ? e.level : null,
    score: num(e.score) ? e.score : null, patterns: strs(e.patterns), dsts: strs(e.dsts), top: strs(e.top), intel: strs(e.intel),
    approved: e.approved === true, source_key: e.source_key, run: e.run, basis: e.basis,
    k: typeof e.k === "string" && K_ID.test(e.k) ? e.k : null,
    sim: (Array.isArray(e.sim) ? e.sim : []).filter((p) => Array.isArray(p) && p.length === 2 && typeof p[0] === "string" && num(p[1]))
      .map((p) => [p[0], p[1]]),
  };
  if (Array.isArray(e.vec) && e.vec.every((x) => Array.isArray(x) && x.length === 2 && Number.isInteger(x[0]) && num(x[1]))) {
    out.vec = e.vec.map((x) => [x[0], x[1]]);
  }
  return out;
}

/**
 * Whether a stored history was written by a newer version (a numeric v above 1): this version neither reads nor replaces it
 * (the browser and the CLI leave it as it is and say so; history_newer in campaigns.py).
 */
export const historyNewer = (stored) => isObj(stored) && num(stored.v) && stored.v > 1;

/**
 * A stored history as this version reads it (a copy: the input is never changed): anything that is not one is an empty
 * history, and an entry, campaign, run or seen day it cannot read is left out (clean_history in campaigns.py).
 */
export function cleanHistory(stored) {
  if (!isObj(stored) || stored.v !== 1) return emptyHistory();
  const entries = [], sids = new Set();
  for (const e of Array.isArray(stored.entries) ? stored.entries : []) {
    const c = cleanEntry(e);
    if (c && !sids.has(c.sid)) { sids.add(c.sid); entries.push(c); }
  }
  entries.sort(bySidOrder);
  const campaigns = [];
  for (const c of Array.isArray(stored.campaigns) ? stored.campaigns : []) {
    if (!isObj(c) || typeof c.id !== "string" || !K_ID.test(c.id)) continue;
    if (typeof c.merged_into === "string") campaigns.push({ id: c.id, merged_into: c.merged_into });
    else campaigns.push({ id: c.id, first_day: c.first_day ?? null, last_day: c.last_day ?? null, sources: c.sources ?? null, sessions: c.sessions ?? null });
  }
  const seen = {};
  for (const [sk, ips] of Object.entries(isObj(stored.seen) ? stored.seen : {})) {
    if (!isObj(ips)) continue;
    seen[sk] = Object.fromEntries(Object.entries(ips).map(([ip, days]) => [ip, [...new Set(strs(days))].sort(cmpStr)]));
  }
  const runs = [];
  for (const r of Array.isArray(stored.runs) ? stored.runs : []) {
    if (!isObj(r) || typeof r.key !== "string" || typeof r.source_key !== "string" || !num(r.from) || !num(r.to)) continue;
    const f = strs(r.source_filter);
    runs.push({ key: r.key, source_key: r.source_key, from: r.from, to: r.to, at: num(r.at) ? r.at : null,
      sources_analysed: num(r.sources_analysed) ? r.sources_analysed : 0, source_filter: f.length ? f : null,
      approved_left_out: num(r.approved_left_out) ? r.approved_left_out : 0, basis: typeof r.basis === "string" ? r.basis : "unknown" });
  }
  let next = Number.isInteger(stored.next) && stored.next >= 1 ? stored.next : 1;
  // never below an id already given out (ids are never reused)
  for (const e of entries) if (e.k) next = Math.max(next, kNum(e.k) + 1);
  for (const c of campaigns) next = Math.max(next, kNum(c.id) + 1);
  return { v: 1, next, cfg_used: isObj(stored.cfg_used) ? { ...stored.cfg_used } : null, entries, campaigns, seen, runs };
}

/** Whether a source IP is in a run's selection: every source IP without a filter, else one its entries cover. */
export function sourceSelector(sourceFilter) {
  if (!Array.isArray(sourceFilter) || !sourceFilter.length) return () => true;
  const nets = sourceFilter.map(cidrEntry).filter(Boolean);
  return (ip) => nets.some((n) => n.contains(ip));
}

/**
 * Links L1-L4 over the entries that are not approved, in (start, sid) order (3.15.3 step 5), and which groups qualify
 * (step 6). L1: the same CLUSTER of the same run; L2: a shared indicative address (across source keys); L3: the same source
 * IP and a pattern, within one source key; L4: a kept similarity pair (sim) at or above `similarity`. Returns {kept: the
 * linked entries, groups: in order of their earliest member, {members (indexes), links, qualifies}} (history_groups).
 */
export function historyGroups(entries, similarity) {
  const kept = entries.filter((e) => !e.approved).sort(bySidOrder);
  const n = kept.length;
  const parent = Array.from({ length: n }, (_, i) => i);
  const find = (x) => {
    while (parent[x] !== x) { parent[x] = parent[parent[x]]; x = parent[x]; }
    return x;
  };
  const links = [];
  const union = (i, j, link) => {
    const ri = find(i), rj = find(j);
    if (ri === rj) return;
    parent[Math.max(ri, rj)] = Math.min(ri, rj);
    links.push(link);
  };
  const first = new Map();
  kept.forEach((e, j) => {
    const keys = [];
    if (e.cluster !== null) keys.push(["cluster", `${e.run}|${e.cluster}`, e.cluster]);
    for (const d of e.dsts) keys.push(["address", d, d]);
    for (const p of e.patterns) keys.push(["host_pattern", `${e.source_key}|${e.entity}|${p}`, `${e.entity}|${p}`]);
    for (const [kind, ukey, key] of keys) {
      const k = `${kind}\u0000${ukey}`;
      if (!first.has(k)) { first.set(k, j); continue; }
      const i = first.get(k);
      if (i !== j) union(i, j, { a: kept[i].sid, b: e.sid, kind, key });
    }
  });
  if (similarity) {
    const idx = new Map(kept.map((e, i) => [e.sid, i]));
    const pairs = [];
    kept.forEach((e, j) => {
      for (const [sid, c] of e.sim) {
        const i = idx.get(sid);
        if (i !== undefined && i !== j && c >= similarity) pairs.push([Math.min(i, j), Math.max(i, j), c]);
      }
    });
    pairs.sort((x, y) => x[0] - y[0] || x[1] - y[1]);
    for (const [a, b, c] of pairs) {
      if (find(a) === find(b)) continue;
      const shared = kept[a].patterns.filter((p) => kept[b].patterns.includes(p));
      if (shared.length) union(a, b, { a: kept[a].sid, b: kept[b].sid, kind: "similar", key: shared[0], cos: c });
    }
  }
  const members = new Map();
  for (let i = 0; i < n; i++) {
    const r = find(i);
    if (!members.has(r)) members.set(r, []);
    members.get(r).push(i);
  }
  // each link with the group of its first session, in the links' order (one pass: 10,000 entries are mostly groups of one)
  const idxOf = new Map(kept.map((e, i) => [e.sid, i]));
  const linksOf = new Map();
  for (const l of links) {
    const r = find(idxOf.get(l.a));
    if (!linksOf.has(r)) linksOf.set(r, []);
    linksOf.get(r).push(l);
  }
  const groups = [...members.keys()].sort((x, y) => x - y).map((root) => {
    const ms = members.get(root), es = ms.map((i) => kept[i]);
    return { members: ms, links: linksOf.get(root) || [],
      qualifies: new Set(es.map((e) => e.entity)).size >= 2 || es.some((e) => e.types.includes("CLUSTER")) || new Set(es.map((e) => e.run)).size >= 2 };
  });
  return { kept, groups };
}

/** Steps 2-8 of linkHistory (and the relink without a run, which has no added entries and no analysed days). */
function finish(h, entries, cfg, now, added = null, analysed = null) {
  const days = cfg.campaign_history_days;
  let cutoff = null;
  // 2. retention in data time: the newest data analysed (the newest entry's end or run row's end: a quiet fleet's later
  // analyses age what is held as flagged sessions would), at most a day after now (one far-future timestamp in a bad log
  // cannot age everything out); entries, run rows and seen days before it go; then the 10,000 newest entries by (end, sid)
  if (entries.length || h.runs.length) {
    let newest = -Infinity;
    for (const e of entries) if (e.end > newest) newest = e.end;
    for (const r of h.runs) if (r.to > newest) newest = r.to;
    newest = Math.min(newest, now + DAY);
    cutoff = newest - days * DAY;
    entries = entries.filter((e) => e.end >= cutoff);
  }
  if (entries.length > HISTORY_MAX_ENTRIES) {
    entries.sort((x, y) => x.end - y.end || cmpStr(x.sid, y.sid));
    entries = entries.slice(entries.length - HISTORY_MAX_ENTRIES);
  }
  entries.sort(bySidOrder);
  const alive = new Set(entries.map((e) => e.sid));
  for (const e of entries) e.sim = e.sim.filter((p) => alive.has(p[0]));
  // 3. the similarity cache: each added entry with a vector against every kept one with a vector, the same source key and
  // basis (a known baseline) and a shared pattern; a pair at or above SIM_MIN is kept in the newer entry's sim (its 8 best,
  // by -cos then sid). The candidates come from one index by (source key, basis, pattern), each entry's squared norm is
  // summed once (as cosine6 sums it: the same cosine), and each newer entry's new pairs are kept to its best few while
  // they are found (exact: a pair outside the best 8 new ones cannot be in the best 8 at the end)
  if (added && added.length) {
    const order = new Map(entries.map((e, i) => [e.sid, i]));
    const bySid = new Map(entries.map((e) => [e.sid, e]));
    const fresh = new Set(added);
    const known = (e) => e.vec && e.patterns.length && !e.basis.startsWith("unknown|");
    const bucket = new Map(), norm = new Map();
    for (const y of entries) {
      if (!known(y)) continue;
      let nb = 0;
      for (const [, v] of y.vec) nb += v * v;
      norm.set(y, nb);
      for (const p of new Set(y.patterns)) {
        const key = `${y.source_key}\u0000${y.basis}\u0000${p}`;
        if (!bucket.has(key)) bucket.set(key, []);
        bucket.get(key).push(y);
      }
    }
    const acc = new Map(); // newer entry -> {over: older sids of its stored pairs found again, top: its best new pairs}
    const keep = (newer, older, c) => {
      let r = acc.get(newer);
      if (!r) acc.set(newer, (r = { over: new Set(), top: [] }));
      if (newer.sim.some((q) => q[0] === older.sid)) r.over.add(older.sid);
      r.top.push([older.sid, c]);
      if (r.top.length >= 8 * MAX_SIM) { r.top.sort(simOrder); r.top.length = MAX_SIM; }
    };
    const xs = [...fresh].filter((s) => bySid.has(s)).map((s) => bySid.get(s)).sort((x, y) => order.get(x.sid) - order.get(y.sid));
    for (const x of xs) {
      if (!known(x)) continue;
      const done = new Set();
      const ox = order.get(x.sid), na = norm.get(x);
      for (const p of new Set(x.patterns)) {
        for (const y of bucket.get(`${x.source_key}\u0000${x.basis}\u0000${p}`) || []) {
          if (y === x || done.has(y)) continue;
          done.add(y);
          const oy = order.get(y.sid);
          if (fresh.has(y.sid) && oy < ox) continue;
          const c = cosineNorms(x.vec, y.vec, na, norm.get(y));
          if (c < SIM_MIN) continue;
          if (ox > oy) keep(x, y, c); else keep(y, x, c);
        }
      }
    }
    for (const [e, r] of acc) e.sim = [...e.sim.filter((q) => !r.over.has(q[0])), ...r.top].sort(simOrder).slice(0, MAX_SIM);
  }
  // 4. approved, from the current list on each entry's own day (never the wall clock)
  for (const e of entries) e.approved = approvedOnDay(cfg, e.entity, e.start);
  // 5-6. links and which groups qualify
  const { kept, groups } = historyGroups(entries, cfg.campaign_similarity);
  // 7. ids: K numbers are never reused; a group keeps the smallest id its members own (by number) that no earlier group
  // took, else gets a new one; the other ids it owned become stubs (merged_into), kept while their target lives
  let next = h.next;
  const live = new Map(); // id -> group index
  const ownedOf = groups.map((g) => [...new Set(g.members.map((i) => kept[i].k).filter(Boolean))].sort((x, y) => kNum(x) - kNum(y)));
  groups.forEach((g, gi) => {
    if (!g.qualifies) return;
    let gid = ownedOf[gi].find((k) => !live.has(k));
    if (gid === undefined) { gid = `K${String(next).padStart(4, "0")}`; next++; }
    live.set(gid, gi);
  });
  const gidOf = new Map([...live].map(([k, gi]) => [gi, k]));
  const stubs = new Map();
  groups.forEach((g, gi) => {
    if (!gidOf.has(gi)) return;
    for (const k of ownedOf[gi]) if (!live.has(k) && !stubs.has(k)) stubs.set(k, gidOf.get(gi));
  });
  const old = new Map(h.campaigns.filter((c) => "merged_into" in c).map((c) => [c.id, c.merged_into]));
  const resolve = (t) => {
    for (let i = 0; i <= old.size + stubs.size; i++) {
      if (live.has(t)) return t;
      t = stubs.has(t) ? stubs.get(t) : old.has(t) ? old.get(t) : null;
      if (t === null) return null;
    }
    return null;
  };
  for (const [k, t] of old) {
    if (live.has(k) || stubs.has(k)) continue;
    const r = resolve(t);
    if (r !== null) stubs.set(k, r);
  }
  for (const e of entries) e.k = null;
  const campaigns = [];
  for (const [k, gi] of live) {
    const ms = groups[gi].members.map((i) => kept[i]);
    for (const e of ms) e.k = k;
    const ds = ms.map((e) => e.day).sort(cmpStr);
    campaigns.push({ id: k, first_day: ds[0], last_day: ds.at(-1), sources: new Set(ms.map((e) => e.entity)).size, sessions: ms.length });
  }
  for (const [k, t] of stubs) campaigns.push({ id: k, merged_into: t });
  campaigns.sort((x, y) => kNum(x.id) - kNum(y.id));
  // 8. seen (the days each source IP with an entry was analysed), runs and cfg_used
  const seen = h.seen;
  if (analysed) {
    const [sk, byIp] = analysed;
    const has = new Set(entries.filter((e) => e.source_key === sk).map((e) => e.entity));
    const mine = seen[sk] || (seen[sk] = {});
    for (const [ip, ds] of Object.entries(byIp)) {
      if (has.has(ip)) mine[ip] = [...new Set([...(mine[ip] || []), ...ds])].sort(cmpStr);
    }
  }
  const cutDay = cutoff === null ? null : utcDay(cutoff);
  const withEntry = new Map();
  for (const e of entries) {
    if (!withEntry.has(e.source_key)) withEntry.set(e.source_key, new Set());
    withEntry.get(e.source_key).add(e.entity);
  }
  const outSeen = {};
  for (const sk of Object.keys(seen).sort(cmpStr)) {
    const ips = {};
    for (const [ip, ds] of Object.entries(seen[sk])) {
      if (!withEntry.get(sk)?.has(ip)) continue;
      const keep = ds.filter((d) => cutDay === null || d >= cutDay);
      if (keep.length) ips[ip] = keep;
    }
    if (Object.keys(ips).length) outSeen[sk] = ips;
  }
  let runs = h.runs.filter((r) => cutoff === null || r.to >= cutoff);
  runs.sort((x, y) => x.to - y.to || cmpStr(x.key, y.key));
  runs = runs.slice(Math.max(0, runs.length - HISTORY_MAX_RUNS));
  runs.sort((x, y) => x.from - y.from || x.to - y.to || cmpStr(x.key, y.key));
  return { v: 1, next, cfg_used: historyCfg(cfg), entries, campaigns, seen: outSeen, runs };
}

/**
 * The campaign history after a run (3.15.3; pure: `now` is an input, nothing given is changed; link_history in
 * campaigns.py). runEntries: the run's campaign entries (3.14); meta: {key, source_key, from, to, at, basis, source_filter
 * (list or null), sources_analysed, analysed: {source IP: [UTC days]}}.
 * 1. Replace: stored entries with the sid of a run entry go (a re-score; the run entry keeps their K id), and so do those of
 *    the run's source key that start in [from, to) from a source IP in the run's selection (a re-analysis of the range
 *    replaces what was there, sessions it no longer flags included); the run's row replaces the one of its key.
 * 2-8: finish (retention, similarity cache, approved, links, qualify, ids, seen, runs, cfg_used).
 */
export function linkHistory(stored, runEntries, meta, cfg, now) {
  const h = cleanHistory(stored);
  const sk = meta.source_key, from = meta.from, to = meta.to;
  const selected = sourceSelector(meta.source_filter);
  const runSids = new Set(runEntries.map((e) => e.sid));
  const inherited = new Map(h.entries.filter((e) => runSids.has(e.sid) && e.k).map((e) => [e.sid, e.k]));
  const entries = [];
  for (const e of h.entries) {
    if (runSids.has(e.sid)) continue; // (a)
    if (e.source_key === sk && from <= e.start && e.start < to && selected(e.entity)) continue; // (b)
    e.sim = e.sim.filter((p) => !runSids.has(p[0]));
    entries.push(e);
  }
  const added = runEntries.map((r) => {
    const e = {};
    for (const k of ENTRY_KEYS) if (Object.hasOwn(r, k)) e[k] = structuredClone(r[k]);
    return Object.assign(e, { source_key: sk, run: meta.key, basis: meta.basis, k: inherited.get(r.sid) ?? null, sim: [] });
  });
  entries.push(...added);
  const filt = Array.isArray(meta.source_filter) && meta.source_filter.length ? meta.source_filter.map(String).sort(cmpStr) : null;
  const row = { key: meta.key, source_key: sk, from, to, at: meta.at ?? null, sources_analysed: meta.sources_analysed ?? 0,
    source_filter: filt, approved_left_out: runEntries.filter((e) => approvedOnDay(cfg, e.entity, e.start)).length, basis: meta.basis };
  h.runs = [...h.runs.filter((r) => r.key !== row.key), row]; // (c)
  return finish(h, entries, cfg, now, added.map((e) => e.sid), [sk, meta.analysed || {}]);
}

/**
 * The stored history linked again with the current settings, without a run (3.15.3 steps 2 and 4-8): after a change of
 * approved_sources, campaign_similarity or campaign_history_days (relink_history in campaigns.py).
 */
export function relinkHistory(stored, cfg, now) {
  const h = cleanHistory(stored);
  return finish(h, h.entries, cfg, now);
}

/** Whether the history was linked with other settings than cfg's (it is relinked before it is shown). */
export const historyStale = (h, cfg) => canonicalJson(h?.cfg_used ?? null) !== canonicalJson(historyCfg(cfg));

/**
 * The campaigns of a linked history, as full objects (the in-run campaign's fields, id = the K id), by number: the links
 * are computed again from the stored entries with the settings they were linked with (cfg_used), so they are the ones
 * linkHistory made. Each also has runs (its members' run keys) and source_keys (history_campaigns in campaigns.py).
 */
export function historyCampaigns(h) {
  const sim = h?.cfg_used?.campaign_similarity || 0;
  const { kept, groups } = historyGroups(h.entries, sim);
  const out = [];
  for (const g of groups) {
    const ms = g.members.map((i) => kept[i]);
    const k = ms[0].k;
    if (!g.qualifies || !k) continue;
    const ls = g.links;
    const held = new Map();
    for (const m of ms) for (const d of m.dsts) held.set(d, (held.get(d) || 0) + 1);
    const dsts = [...held.keys()].filter((d) => held.get(d) >= 2).sort((x, y) => held.get(y) - held.get(x) || addrCompare(x, y));
    const patterns = PATTERN_KEYS.filter((p) => ms.some((m) => m.patterns.includes(p)));
    const levels = ms.map((m) => m.level).filter((x) => typeof x === "string");
    const scores = ms.map((m) => m.score).filter(num);
    out.push({
      id: k, sids: ms.map((m) => m.sid), sources: [...new Set(ms.map((m) => m.entity))].sort(addrCompare),
      days: [...new Set(ms.map((m) => m.day))].sort(cmpStr), patterns, dsts, intel: [...new Set(ms.flatMap((m) => m.intel))].sort(cmpStr),
      links: ls, cluster_only: ls.every((l) => l.kind === "cluster") && !dsts.length && !patterns.length,
      max_level: levels.length ? levels.reduce((b, x) => (LEVEL_OF(x) > LEVEL_OF(b) ? x : b)) : null,
      max_score: scores.length ? Math.max(...scores) : null,
      first: Math.min(...ms.map((m) => m.start)), last: Math.max(...ms.map((m) => m.end)),
      runs: [...new Set(ms.map((m) => m.run))].sort(cmpStr), source_keys: [...new Set(ms.map((m) => m.source_key))].sort(cmpStr),
    });
  }
  return out.sort((x, y) => kNum(x.id) - kNum(y.id));
}

/** The UTC days a run row covers, from its start to its end (at most 401; run_days in campaigns.py). */
export function runDays(r) {
  const d0 = Math.floor(r.from / DAY), d1 = Math.floor(Math.max(r.from, r.to - 1) / DAY), out = [];
  for (let d = d0; d <= Math.min(d1, d0 + 400); d++) out.push(utcDay(d * DAY));
  return out;
}

/** The UTC data days the history holds: those its runs cover (from their start to their end), else its entries'. */
export function historyDays(h) {
  const days = new Set();
  for (const r of h.runs) for (const d of runDays(r)) days.add(d);
  if (!days.size) for (const e of h.entries) days.add(e.day);
  return [...days].sort(cmpStr);
}

/**
 * What links a campaign across days, in words (the Campaigns tab and the CLI; history_linked_by in campaigns.py): each
 * shared address, "same CLUSTER" (CLUSTER ids restart in every run, so none is named), "same source IP and pattern" and
 * the first similarity link, each once.
 */
export function historyLinkedBy(c) {
  const words = c.dsts.map((d) => `shared ${d}`);
  if (c.links.some((l) => l.kind === "cluster")) words.push("same CLUSTER");
  if (c.links.some((l) => l.kind === "host_pattern")) words.push("same source IP and pattern");
  const sim = c.links.find((l) => l.kind === "similar");
  if (sim) words.push(linkWords(sim));
  return words;
}
