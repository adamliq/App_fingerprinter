// Campaigns in one run (spec 3.14): flagged sessions linked into groups that share a CLUSTER, an indicative external
// address, a source IP and pattern, or a near-identical vector with a shared pattern. fortiprint/campaigns.py is the same
// algorithm with the same JSON; tests/fixtures/campaigns holds hand-checked vectors both engines must equal.
//
// Display only (spec 4.7): nothing here is read by triage, the prompt or the sort of analyseAll. Each member anomaly
// gets `campaign` = {id, sources, days, reason}, a field of its own, never in `annotations` (which the prompt copies)
// and never in `analysis`.
import { PATTERNS, LEVEL_RANK, approvedOnDay, patternKeys } from "./analyst.js";
import { parseIP } from "./net.js";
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
