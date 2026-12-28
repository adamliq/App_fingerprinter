// Threat IPs (worker only, as the Destinations view): one row per source IP of the last detection run, computed when asked
// from the run's session aggregates, results and anomalies. The rows are never stored and never reach triage, the report or
// the CLI; the one thing recorded is each source IP's standing in the baseline (sourceBaselineOf, taken at detection), which
// the run keeps as run.source_baseline and the JSON run export carries.
//  * sourceBaselineOf / baselineClass: each source IP's standing in the baseline, recorded at detection (run.source_baseline)
//  * threatRollup: the per-source metrics, the contact-only rows (listed contacts outside an analysed session) and the
//    listed and rare addresses
//  * summaryOf: the nine tiles, the activity series and the change between the first and the second half of the window
//  * sortSources / filterSources: the source table's order and filters; sourcePanel: one source's panel
//  * addressRows / addressHits: the second table (listed and rare addresses) and one address's hits
//  * sourcesCsv / addressesCsv: the exports
import {
  CATALOGUE, LEVEL_RANK, PATTERNS, NetClassifier, subnetOf, parseIP, cidrEntry, annotateAnomaly, formatOf, FORMAT_VERSION, pyRound, canonAddr,
} from "../engine/index.js";

const DAY = 86400;
const cmpStr = (x, y) => (x < y ? -1 : x > y ? 1 : 0);
/** The patterns that are routine (catalogue.json routine_patterns): kept out of the not-flagged counts that lead the views. */
export const ROUTINE_PATTERNS = new Set(Array.isArray(CATALOGUE.routine_patterns) ? CATALOGUE.routine_patterns : []);
const PATTERN_ORDER = new Map(Object.keys(PATTERNS).map((k, i) => [k, i]));
const inPatternOrder = (keys) => [...keys].sort((x, y) => (PATTERN_ORDER.get(x) ?? 1e9) - (PATTERN_ORDER.get(y) ?? 1e9) || cmpStr(x, y));
const levelRank = (l) => (typeof l === "string" && Object.hasOwn(LEVEL_RANK, l) ? LEVEL_RANK[l] : -1);
const isLS = (l) => l === "likely" || l === "suspected";
const EXEC_CLASSES = ["likely_scripted", "consistent_with_interactive", "mixed_unknown"];
const DISPOSITIONS = ["true_positive", "false_positive", "expected", "unknown"];
export const SCOPES = ["internal", "external", "all"];

// ------------------------------------------------------------------ addresses
/**
 * Two addresses in numeric order: IPv4 before IPv6, each by value; text that is no address after both, by code point.
 */
const PARSED = new Map(); // address text -> parseIP's answer (sorting 20,000 rows parses each address once)
function parsedIP(s) {
  let p = PARSED.get(s);
  if (p === undefined) {
    if (PARSED.size >= 200000) PARSED.clear();
    p = parseIP(s) ?? null;
    PARSED.set(s, p);
  }
  return p;
}
export function ipCompare(x, y) {
  const a = parsedIP(x), b = parsedIP(y);
  if (a && b) {
    if (a.v !== b.v) return a.v - b.v;
    if (a.v === 4) return a.n - b.n;
    for (let i = 0; i < 8; i++) if (a.h[i] !== b.h[i]) return a.h[i] - b.h[i];
    return cmpStr(x, y);
  }
  if (a || b) return a ? -1 : 1;
  return cmpStr(x, y);
}

/**
 * The search text `needle` (trimmed, lower case) as a complete address: a test of an address text by value (so "fd00::5"
 * finds a row written "fd00:0:0:0:0:0:0:5" and the reverse); for IPv6 text that ends in "::" also the addresses whose text
 * starts with it (the prefix "fd00::" finds "fd00::5"). Null when the text is no complete address.
 */
function addressTest(needle) {
  const p = parseIP(needle);
  if (!p) return null;
  const same = (s) => {
    const x = typeof s === "string" ? parsedIP(s.toLowerCase()) : null;
    return !!x && x.v === p.v && (p.v === 4 ? x.n === p.n : x.h.every((v, i) => v === p.h[i]));
  };
  if (p.v === 6 && needle.endsWith("::")) return (s) => same(s) || (typeof s === "string" && s.toLowerCase().startsWith(needle));
  return same;
}

// ------------------------------------------------------------------ new vs baseline (spec 3.11)
/**
 * Each source IP's standing in the baseline (`profiles`, a ProfileStore) as detection finds it, before learning changes
 * the profiles: {ip: [sessions in the baseline, known_net 0|1, last_seen | null]}; known_net: the address's /24 (/64) is
 * the /24 (/64) of a baseline source IP. Every address of `ips` once.
 */
export function sourceBaselineOf(ips, profiles) {
  const nets = new Set();
  for (const h of profiles.hosts.keys()) nets.add(subnetOf(h));
  const out = new Map();
  for (const ip of ips) {
    if (typeof ip !== "string" || out.has(ip)) continue;
    const p = profiles.get(ip);
    out.set(ip, [p?.sessions ?? 0, nets.has(subnetOf(ip)) ? 1 : 0, p && Number.isFinite(p.last_seen) ? p.last_seen : null]);
  }
  return Object.fromEntries(out);
}

/**
 * The baseline class of a source_baseline record: "returning" (sessions >= max(1, min_history)), "thin_history" (1 <=
 * sessions < min_history: novelty is not evaluated), "new_in_known_net" (no session, its /24 or /64 is a baseline source
 * IP's), "new"; "out_of_scope" for an external source IP when the baseline was built from internal source IPs only
 * (Settings -> Sources "internal"): it could never be in it. Null without a record (a run made before 0.5.0).
 */
export function baselineClass(rec, minHistory, outOfScope = false) {
  if (!Array.isArray(rec)) return null;
  if (outOfScope) return "out_of_scope";
  const sessions = Number(rec[0]) || 0;
  const min = Number.isFinite(minHistory) ? minHistory : 0;
  if (sessions >= Math.max(1, min)) return "returning";
  if (sessions >= 1) return "thin_history";
  return rec[1] ? "new_in_known_net" : "new";
}
const NEW_CLASSES = new Set(["new", "new_in_known_net"]);

// ------------------------------------------------------------------ the change rule (spec 3.12)
/**
 * The whole UTC days the window [from, to] covers, allowing `slack` seconds missing at each end: days D with D*86400 >=
 * from - slack and (D+1)*86400 <= to + slack, as [first, end) day numbers. The window is the run's first session start to
 * its last session end, so a search of whole days starts a little after its first midnight and ends a little before its
 * last. The run's slack (changeSlack) is its idle gap, at most an hour: a quiet time shorter than that does not even end a
 * session.
 */
export function wholeDays(from, to, slack = 0) {
  if (!Number.isFinite(from) || !Number.isFinite(to)) return null;
  const s = Number.isFinite(slack) && slack > 0 ? slack : 0;
  const first = Math.ceil((from - s) / DAY), end = Math.floor((to + s) / DAY);
  return { first, end, n: Math.max(0, end - first) };
}
/** The change's slack (wholeDays): the idle gap the run's sessions were cut with (else the current one), at most an hour. */
export function changeSlack(run, cfg = {}) {
  const g = Number(run?.session_params?.idle_gap ?? cfg.idle_gap);
  return Number.isFinite(g) && g > 0 ? Math.min(g, 3600) : 0;
}

/**
 * The two halves the change compares, over the whole UTC days of the window [from, to] (wholeDays, with `slack`): n days,
 * h = floor(n / 2); side a the first h days, side b the last h (the middle day of an odd count is in neither), each
 * [start, end) in epoch seconds. Null below 2 whole days: an equal split of one day compares day with night.
 */
export function changeHalves(from, to, slack = 0) {
  const w = wholeDays(from, to, slack);
  if (!w) return null;
  const { first, end, n } = w;
  if (n < 2) return null;
  const h = Math.floor(n / 2);
  return { days: n, a: [first * DAY, (first + h) * DAY], b: [(end - h) * DAY, end * DAY] };
}
const touches = (s, e, [lo, hi]) => s < hi && e >= lo;
const startsIn = (s, [lo, hi]) => s >= lo && s < hi;
/** One change line: b - a and the change in percent (null when a is 0). */
export const changeOf = (a, b) => ({ a, b, diff: b - a, pct: a ? pyRound(((b - a) / a) * 100, 0) : null });

/** The series' unit: an hour when the window spans at most two UTC days (today and yesterday), else a day. */
export const seriesUnit = (from, to) => (Math.floor(to / DAY) - Math.floor(from / DAY) <= 1 ? 3600 : DAY);

/**
 * A source panel's bucket: the smallest of 1, 5, 15, 60 minutes and a day that gives at most 400 buckets over its span,
 * a day doubled beyond that.
 */
export function panelStep(from, to) {
  const count = (step) => Math.floor(to / step) - Math.floor(from / step) + 1;
  for (const s of [60, 300, 900, 3600, DAY]) if (count(s) <= 400) return s;
  let s = DAY;
  while (count(s) > 400) s *= 2;
  return s;
}

// ------------------------------------------------------------------ the rollup (spec 3.10)
const maxValue = (m) => { let x = 0; for (const v of m.values()) if (v > x) x = v; return x; };
// a session's figures from its edges: blocked, sent, received, sent to external addresses, the permitted new services
// after its first fully blocked edge, the most destinations on one service and the most services on one destination
function sessionFigures(agg) {
  let blocked = 0, sent = 0, rcvd = 0, sentExt = 0, fullyBlocked = 0, td = Infinity;
  const dstsBySvc = new Map(), svcsByDst = new Map();
  const edges = Array.isArray(agg.edges) ? agg.edges : [];
  for (const e of edges) {
    const fl = Number(e.flows) || 0, bl = Number(e.blocked) || 0;
    blocked += bl; sent += Number(e.sent) || 0; rcvd += Number(e.rcvd) || 0;
    if (!e.internal) sentExt += Number(e.sent) || 0;
    if (fl > 0 && bl === fl) { fullyBlocked++; if (e.first < td) td = e.first; }
    dstsBySvc.set(e.service, (dstsBySvc.get(e.service) || 0) + 1); // one edge per (dst, service)
    svcsByDst.set(e.dst, (svcsByDst.get(e.dst) || 0) + 1);
  }
  let pabFlows = 0;
  const pabServices = new Set();
  if (td < Infinity) {
    const before = new Set();
    for (const e of edges) if (e.first <= td) before.add(e.service);
    for (const e of edges) {
      if (e.first > td && !before.has(e.service) && e.flows > e.blocked) { pabFlows += e.flows - e.blocked; pabServices.add(e.service); }
    }
  }
  return { blocked, sent, rcvd, sentExt, fullyBlocked, pabFlows, pabServices, dstsOnOneService: maxValue(dstsBySvc), servicesOnOneDst: maxValue(svcsByDst) };
}

const campaignIdsOf = (c) => (Array.isArray(c) ? c.flatMap(campaignIdsOf) : typeof c === "string" ? [c] : typeof c?.id === "string" ? [c.id] : []);

/**
 * The run's internal networks: those its sessions were cut with (run.session_params), else the current ones.
 */
function classifierOf(run, cfg) {
  const nets = run?.session_params?.internal_nets;
  if (Array.isArray(nets)) { try { return new NetClassifier(nets); } catch { /* the current ones */ } }
  return new NetClassifier(cfg.internal_nets);
}

/**
 * Where an address of the run was matched with the intel lists (spec 2.2 States): "whole_load" when the run's contacts
 * (run.intel.contacts) are "ok" and no entry of the address's IP version was left out of a Splunk load's contacts search
 * (contacts.left_out_v: not narrowable in its data source, or past the search's length cap; spec 3.4.1), else "analysed"
 * (analysed sessions). An IPv4 address has IPv4 contacts only, so the IPv6 entries tstats cannot narrow leave it covered
 * over the whole load. Without an address: the run's coverage (its status alone).
 */
export function contactsCoverage(intel, addr = null) {
  const c = intel?.contacts;
  if (c?.status !== "ok") return "analysed";
  const vs = Array.isArray(c.left_out_v) ? c.left_out_v : [];
  if (addr === null || !vs.length) return "whole_load";
  const p = typeof addr === "string" ? parseIP(addr) : null;
  return p && !vs.includes(p.v) ? "whole_load" : "analysed";
}

/**
 * The row a canonical hit address belongs to (spec 3.2.2: run.intel keeps addresses canonical, the sessions their
 * entities as logged, such as an upper-case or uncompressed IPv6 address): the entity of `entities` with that canonical
 * address (an entity logged canonically first, else the first seen), else the address itself (a contact-only peer, an
 * address of no row).
 */
export function rowKeyOf(entities) {
  const all = new Set(entities), byCanon = new Map();
  for (const e of all) {
    const c = typeof e === "string" ? canonAddr(e) : null;
    if (c !== null && c !== e && !all.has(c) && !byCanon.has(c)) byCanon.set(c, e);
  }
  return (addr) => byCanon.get(addr) ?? addr;
}

/**
 * The run's threat-intel hits per source IP (spec 3.3, run.intel): each source's best rank - 3 a usable permitted contact
 * (or a usable listed source with a permitted flow), 2 usable attempts only, 1 listed but not usable (shared, common,
 * ignored, range), 0 looked up and not listed, -1 not looked up - with its hits; and the peers of outbound hits that are
 * no analysed source (contact-only rows). Hits: {addr, peer, dir "out"|"in", usable, outcome "permitted"|"attempted",
 * flows, blocked, sent, rcvd, first, last, window, sessions, common, shared, ignored, range}. The hits' addresses are
 * canonical (spec 3.2.2) and the sessions' entities as logged: `rowKey` (rowKeyOf) gives the row a hit address belongs to,
 * so per is keyed by the rows' own spelling. listed_source: a usable listed source (an "in" hit that may score), as
 * run.intel.counts.listed_sources counts them.
 */
function intelOf(run, rowKey = (a) => a) {
  const intel = run?.intel;
  const hits = Array.isArray(intel?.hits) ? intel.hits : [];
  const per = new Map();
  const of = (ip) => {
    const k = rowKey(ip);
    let x = per.get(k);
    if (!x) { x = { rank: 0, hits: [], contacted: false, attempted: false, listed_source: false }; per.set(k, x); }
    return x;
  };
  for (const h of hits) {
    if (!h || typeof h.addr !== "string" || typeof h.peer !== "string") continue;
    const permitted = h.outcome === "permitted";
    const rank = h.usable ? (permitted ? 3 : 2) : 1;
    const x = h.dir === "out" ? of(h.peer) : h.dir === "in" ? of(h.addr) : null;
    if (!x) continue;
    x.hits.push(h);
    if (rank > x.rank) x.rank = rank;
    if (h.dir === "out" && h.usable) { if (permitted) x.contacted = true; else x.attempted = true; }
    if (h.dir === "in" && h.usable) x.listed_source = true;
  }
  const sources = Array.isArray(intel?.sources) ? intel.sources : [];
  const on = sources.filter((s) => s && s.status !== "off");
  return { on: !!intel, anyOn: on.length > 0, answered: on.some((s) => s.status === "ok" || s.status === "partial"), per,
           coverage: contactsCoverage(intel) };
}

/**
 * Every source IP's row of the Threat IPs table (spec 3.10) from the run (`run`), its session aggregates (`aggs`) and the
 * config (`cfg`, for the internal networks when the run recorded none). Returns {rows (in the default order), byIp, sessionsOf
 * (ip -> its aggs in start order), anomalyById, resultById, intel (intelOf: per-source hits and ranks), window {from, to} (null
 * without sessions), slack (changeSlack), hasExternal, withPatterns (results carry pattern keys: a run since 0.5.0),
 * withBaseline (run.source_baseline recorded), legacy (a format-1 run, before 0.4.0)}. Each row: ip; external; contact_only; sessions; anomalies,
 * outliers, clusters, cluster_ids; level and score (null when not flagged); patterns (its anomalies' triage patterns);
 * patterns_not_flagged (null for a run made before 0.5.0), routine_only, approved; exec; flows, after_window, after_open,
 * permitted, blocked, blocked_share, fully_blocked_edges; peers, peers_int, peers_ext, services; sent, rcvd, sent_ext; first, last, active_s,
 * days; first_flagged, normal_for_s; permitted_after_block {sessions, flows, services}; burst_max,
 * dsts_on_one_service, services_on_one_dst; rare_peer, rare_peer_flagged; signals; baseline (null for a run made before
 * 0.5.0); intel {rank, hits, listed_source, coverage}; campaigns. Contact-only rows carry ip, external, intel and baseline,
 * and null analysed metrics.
 */
export function threatRollup(run, aggs, cfg) {
  const nets = classifierOf(run, cfg);
  const anomalyById = new Map((run?.anomalies || []).map((a) => [a.session_id, a]));
  const resultById = new Map((run?.results || []).map((r) => [r.session_id, r]));
  const withPatterns = !!run?.patterns; // results carry their pattern keys since 0.5.0
  const sb = run?.source_baseline && typeof run.source_baseline === "object" ? run.source_baseline : null;
  const sbParams = run?.source_baseline_params || {};
  const baselineInternalOnly = sbParams.sources !== "all";
  const sessionsOf = new Map();
  let from = Infinity, to = -Infinity;
  for (const a of aggs) {
    if (!sessionsOf.has(a.entity)) sessionsOf.set(a.entity, []);
    sessionsOf.get(a.entity).push(a);
    if (a.start < from) from = a.start;
    if (a.end > to) to = a.end;
  }
  const rowKey = rowKeyOf(sessionsOf.keys());
  const intel = intelOf(run, rowKey);
  const baselineOf = (ip, external) => {
    if (!sb) return null;
    const rec = Object.hasOwn(sb, ip) ? sb[ip] : null;
    const cls = baselineClass(rec, sbParams.min_history ?? cfg.min_history, external && baselineInternalOnly);
    return cls === null ? null : { class: cls, sessions: rec[0], known_net: !!rec[1], last_seen: rec[2] ?? null };
  };
  const intelRow = (ip) => {
    const x = intel.per.get(ip);
    if (!intel.on || !intel.answered) return { rank: -1, hits: 0, contacted: false, attempted_only: false, listed_source: false, coverage: null };
    return { rank: x ? x.rank : 0, hits: x ? x.hits.length : 0, contacted: !!x?.contacted, attempted_only: !!x && x.attempted && !x.contacted,
             listed_source: !!x?.listed_source, coverage: contactsCoverage(run?.intel, ip) };
  };
  const rows = [];
  let hasExternal = false;
  for (const [ip, list] of sessionsOf) {
    list.sort((x, y) => x.start - y.start || cmpStr(x.session_id, y.session_id));
    const external = !nets.isInternal(ip);
    if (external) hasExternal = true;
    let flows = 0, after = 0, open = false, blocked = 0, fullyBlocked = 0, sent = 0, rcvd = 0, sentExt = 0, first = Infinity, last = -Infinity, active = 0;
    let burst = 0, dstsOne = 0, svcsOne = 0, pabSessions = 0, pabFlows = 0, rarePeer = false, rareFlagged = false;
    let level = null, score = null, anomalies = 0, outliers = 0, firstFlagged = null;
    const peers = new Set(), peersInt = new Set(), services = new Set(), days = new Set(), pabServices = new Set(), clusters = new Set();
    const pat = new Set(), pnf = new Map(), signals = new Set(), campaigns = new Set();
    const exec = Object.fromEntries(EXEC_CLASSES.map((k) => [k, 0]));
    for (const g of list) {
      flows += Number(g.flows) || 0;
      after += Number(g.truncated) || 0;
      if (g.truncated_open === true) open = true;
      if (g.start < first) first = g.start;
      if (g.end > last) last = g.end;
      active += Math.max(0, g.end - g.start);
      days.add(Math.floor(g.start / DAY));
      if (Number(g.burst) > burst) burst = Number(g.burst);
      for (const e of g.edges || []) {
        peers.add(e.dst);
        if (e.internal) peersInt.add(e.dst);
        services.add(e.service);
      }
      const f = sessionFigures(g);
      blocked += f.blocked; fullyBlocked += f.fullyBlocked; sent += f.sent; rcvd += f.rcvd; sentExt += f.sentExt;
      if (f.dstsOnOneService > dstsOne) dstsOne = f.dstsOnOneService;
      if (f.servicesOnOneDst > svcsOne) svcsOne = f.servicesOnOneDst;
      if (f.pabServices.size) { pabSessions++; pabFlows += f.pabFlows; for (const s of f.pabServices) pabServices.add(s); }
      const r = resultById.get(g.session_id);
      for (const k of r?.signals || []) signals.add(k);
      const hasRare = (r?.signals || []).includes("rare_external_peer");
      if (hasRare) rarePeer = true;
      const a = anomalyById.get(g.session_id);
      if (a) {
        anomalies++;
        if ((a.types || []).includes("OUTLIER")) outliers++;
        if (a.cluster?.id) clusters.add(a.cluster.id);
        const aa = a.analysis?.attack_assessment;
        if (aa && levelRank(aa.level) > levelRank(level)) level = aa.level;
        if (aa && Number.isFinite(aa.score) && (score === null || aa.score > score)) score = aa.score;
        for (const p of aa?.patterns || []) if (p?.key) pat.add(p.key);
        const cls = a.analysis?.execution?.class;
        if (Object.hasOwn(exec, cls)) exec[cls]++;
        if (firstFlagged === null || g.start < firstFlagged) firstFlagged = g.start;
        if (hasRare || (a.signals || []).some((s) => s.kind === "rare_external_peer")) { rareFlagged = true; rarePeer = true; }
        for (const c of campaignIdsOf(a.campaign)) campaigns.add(c);
      } else if (r?.patterns?.length) {
        // the session's approval as detection recorded it (results[].approved), as run.patterns counted it
        for (const k of r.patterns) { if (!pnf.has(k)) pnf.set(k, []); pnf.get(k).push(r.approved === true); }
      }
    }
    let notFlagged = null, routineOnly = false, approved = false;
    if (withPatterns) {
      const keys = [...pnf.keys()].filter((k) => !pat.has(k));
      notFlagged = inPatternOrder(keys);
      routineOnly = keys.length > 0 && keys.every((k) => ROUTINE_PATTERNS.has(k));
      approved = keys.length > 0 && keys.every((k) => pnf.get(k).every(Boolean));
    }
    rows.push({
      ip, external, contact_only: false, sessions: list.length, anomalies, outliers, clusters: clusters.size, cluster_ids: [...clusters].sort(cmpStr),
      level, score, patterns: inPatternOrder(pat), patterns_not_flagged: notFlagged, routine_only: routineOnly, approved, exec,
      flows, after_window: after, after_open: open, permitted: flows - blocked, blocked, blocked_share: flows > 0 ? pyRound(blocked / flows, 3) : null,
      fully_blocked_edges: fullyBlocked,
      peers: peers.size, peers_int: peersInt.size, peers_ext: peers.size - peersInt.size, services: services.size,
      sent, rcvd, sent_ext: sentExt, first, last, active_s: active, days: days.size,
      first_flagged: firstFlagged, normal_for_s: firstFlagged === null ? null : firstFlagged - first,
      permitted_after_block: { sessions: pabSessions, flows: pabFlows, services: [...pabServices].sort(cmpStr) },
      burst_max: burst, dsts_on_one_service: dstsOne, services_on_one_dst: svcsOne,
      rare_peer: rarePeer, rare_peer_flagged: rareFlagged, signals: [...signals].sort(cmpStr),
      baseline: baselineOf(ip, external), intel: intelRow(ip), campaigns: [...campaigns].sort(cmpStr),
    });
  }
  // contact-only rows: hosts that contacted a listed address outside an analysed session (outbound hits only; a peer that
  // is an analysed source in another spelling is that source's row, rowKey)
  for (const ip of intel.per.keys()) {
    if (sessionsOf.has(ip) || !intel.per.get(ip).hits.some((h) => h.dir === "out" && rowKey(h.peer) === ip)) continue;
    const external = !nets.isInternal(ip);
    rows.push({ ip, external, contact_only: true, sessions: 0, anomalies: 0, outliers: 0, clusters: 0, cluster_ids: [], level: null, score: null,
      patterns: [], patterns_not_flagged: withPatterns ? [] : null, routine_only: false, approved: false, exec: null, flows: 0, after_window: null,
      after_open: false, permitted: null, blocked: null, blocked_share: null, fully_blocked_edges: null, peers: null, peers_int: null, peers_ext: null, services: null,
      sent: null, rcvd: null, sent_ext: null, first: null, last: null, active_s: null, days: null, first_flagged: null, normal_for_s: null,
      permitted_after_block: null, burst_max: null, dsts_on_one_service: null, services_on_one_dst: null, rare_peer: false,
      rare_peer_flagged: false, signals: [], baseline: baselineOf(ip, external), intel: intelRow(ip), campaigns: [] });
  }
  const byIp = new Map(rows.map((r) => [r.ip, r]));
  return { rows: rows.sort(defaultOrder), byIp, sessionsOf, anomalyById, resultById, intel, rowKey,
           window: from <= to ? { from, to } : null, slack: changeSlack(run, cfg), hasExternal, withPatterns, withBaseline: !!sb,
           legacy: formatOf(run) < FORMAT_VERSION };
}

/** Whether a row leads "Patterns, not flagged" (tile 8, the Show option, the sort): a non-routine match, not approved. */
export const leadsNotFlagged = (r) => !!r.patterns_not_flagged?.length && !r.routine_only && !r.approved;

// ------------------------------------------------------------------ order
const levelKey = (r) => (r.anomalies > 0 ? levelRank(r.level) : -1);
const scoreKey = (r) => (Number.isFinite(r.score) ? r.score : -1);
/**
 * The default order (spec 2.2): level (likely 4 ... no indication 0; not flagged and contact-only -1), score (empty -1),
 * intel rank, a leading not-flagged pattern, anomalies, analysed flows, each descending; then the address in numeric order.
 */
export function defaultOrder(x, y) {
  return levelKey(y) - levelKey(x) || scoreKey(y) - scoreKey(x) || (y.intel?.rank ?? -1) - (x.intel?.rank ?? -1)
    || Number(leadsNotFlagged(y)) - Number(leadsNotFlagged(x)) || y.anomalies - x.anomalies || (y.flows || 0) - (x.flows || 0)
    || ipCompare(x.ip, y.ip);
}
const BASELINE_ORDER = { new: 5, new_in_known_net: 4, thin_history: 3, returning: 2, out_of_scope: 1 };
// a column's sort value; null sorts last in both directions
const SORT_KEYS = {
  level: (r) => (r.anomalies > 0 ? levelRank(r.level) : null),
  score: (r) => (Number.isFinite(r.score) ? r.score : null),
  ip: null, // numeric address order
  patterns: (r) => (r.patterns.length || r.patterns_not_flagged?.length ? r.patterns.length * 1000 + (r.patterns_not_flagged?.length || 0) : null),
  intel: (r) => (r.intel && r.intel.rank >= 0 ? r.intel.rank : null),
  flagged: (r) => (r.contact_only ? null : r.anomalies * 1e9 + r.sessions),
  flows: (r) => (r.contact_only ? null : r.flows),
  blocked_share: (r) => r.blocked_share,
  baseline: (r) => (r.baseline ? BASELINE_ORDER[r.baseline.class] ?? 0 : null),
  // the External scope's inbound columns (user answer 4; WP3b): permitted flows, permitted after a block, distinct internal
  // targets, services, first seen
  permitted: (r) => (r.contact_only ? null : r.permitted),
  after_block: (r) => (r.contact_only ? null : r.permitted_after_block?.flows ?? null),
  targets: (r) => (r.contact_only ? null : r.peers_int),
  services: (r) => (r.contact_only ? null : r.services),
  seen: (r) => (Number.isFinite(r.first) ? r.first : null),
};
export const SOURCE_SORTS = Object.keys(SORT_KEYS);

/** The rows (in the default order) sorted by a column (SOURCE_SORTS), "asc" or "desc"; ties keep the default order. */
export function sortSources(rows, sort, dir = "desc") {
  if (!sort || sort === "default") return rows;
  if (!Object.hasOwn(SORT_KEYS, sort)) throw new Error(`unknown sort ${sort}`);
  const sign = dir === "asc" ? 1 : -1;
  if (sort === "ip") return [...rows].sort((x, y) => sign * ipCompare(x.ip, y.ip));
  const key = SORT_KEYS[sort];
  const vals = new Map(rows.map((r) => [r, key(r)]));
  return [...rows].sort((x, y) => {
    const a = vals.get(x), b = vals.get(y);
    if (a === null || b === null) return a === null ? (b === null ? 0 : 1) : -1;
    return sign * (a - b);
  });
}

// ------------------------------------------------------------------ filters
export const SHOW = ["flagged_or_intel", "likely_suspected", "flagged", "intel", "listed_not_usable", "patterns_not_flagged", "new", "all", "external"];
const SHOWS = {
  flagged_or_intel: (r) => r.anomalies > 0 || (r.intel?.rank ?? -1) >= 2,
  likely_suspected: (r) => r.anomalies > 0 && isLS(r.level),
  flagged: (r) => r.anomalies > 0,
  intel: (r) => (r.intel?.rank ?? -1) >= 2,
  listed_not_usable: (r) => r.intel?.rank === 1,
  patterns_not_flagged: (r) => r.anomalies === 0 && leadsNotFlagged(r),
  new: (r) => NEW_CLASSES.has(r.baseline?.class),
  all: () => true,
  external: (r) => r.external,
};
export const inScope = (scope) => (scope === "external" ? (r) => r.external : scope === "internal" ? (r) => !r.external : () => true);

/**
 * The source table's search text: a CIDR selects the addresses it holds, a complete address that address however it is
 * written (an IPv6 one ending in "::" also the addresses that start with it); other text matches part of the address, a pattern key or name (flagged or not), an ATT&CK id, a signal kind, a CLUSTER id or a
 * campaign id (case-insensitive). Null for an empty text.
 */
export function sourceSearch(q) {
  const needle = typeof q === "string" ? q.trim().toLowerCase() : "";
  if (!needle) return null;
  if (needle.includes("/")) {
    const net = cidrEntry(needle);
    if (net) return (r) => net.contains(r.ip);
  }
  const addr = addressTest(needle);
  if (addr) return (r) => addr(r.ip);
  const has = (v) => typeof v === "string" && v.toLowerCase().includes(needle);
  const patternHas = (k) => has(k) || has(PATTERNS[k]?.[0]) || has(PATTERNS[k]?.[4]);
  return (r) => has(r.ip) || r.patterns.some(patternHas) || (r.patterns_not_flagged || []).some(patternHas)
    || r.signals.some(has) || r.cluster_ids.some(has) || r.campaigns.some(has);
}

/**
 * The rows that pass the scope, the Show option, the search text and the chips ([{kind: "pattern", key} | {kind:
 * "campaign", id} | {kind: "contacted", address} | {kind: "source", ip}]); `contacted(address)` gives the Set of source IPs
 * that contacted it. The "source" chip (a source IP another view opened, WP3b fix round) keeps that one row.
 */
export function filterSources(rows, { scope = "all", show = "flagged_or_intel", q = "", chips = [], contacted = () => new Set() } = {}) {
  if (!SCOPES.includes(scope)) throw new Error(`unknown scope ${scope}`);
  if (!Object.hasOwn(SHOWS, show)) throw new Error(`unknown show option ${show}`);
  const tests = [inScope(scope), SHOWS[show]];
  const text = sourceSearch(q);
  if (text) tests.push(text);
  for (const c of Array.isArray(chips) ? chips : []) {
    if (c?.kind === "pattern" && typeof c.key === "string") {
      tests.push((r) => r.patterns.includes(c.key) || (r.patterns_not_flagged || []).includes(c.key));
    } else if (c?.kind === "campaign" && typeof c.id === "string") tests.push((r) => r.campaigns.includes(c.id));
    else if (c?.kind === "source" && typeof c.ip === "string") tests.push((r) => r.ip === c.ip);
    else if (c?.kind === "contacted" && typeof c.address === "string") {
      const set = contacted(c.address);
      tests.push((r) => set.has(r.ip));
    } else throw new Error("unknown chip");
  }
  return rows.filter((r) => tests.every((t) => t(r)));
}

// ------------------------------------------------------------------ tiles, series, change
export const TILES = ["sources", "likely_suspected", "new", "flows", "blocked_share", "likely_suspected_blocked", "intel", "patterns_not_flagged", "rare_peers"];
const ratio = (n, d) => (d > 0 ? pyRound(n / d, 4) : null);

/**
 * The tiles (spec 2.2), the activity series and the change line of the rows in `scope`, from a rollup (threatRollup)
 * and the run: tiles {sources, likely_suspected, new, flows, blocked_share, likely_suspected_blocked, intel,
 * patterns_not_flagged, rare_peers}, each {value, ...note figures} or {value: null, reason}; series {unit, buckets:
 * [{t, sources, likely_suspected, flows, blocked}]}; change {shown, reason?, days, a, b, sources, likely_suspected, flows};
 * notes {filtered, learned, sources, sources_mixed, baseline_sources, has_external, scope, default_scope}. The scope "external"
 * of a run that loaded internal source IPs only (Sources "internal" in every way its sessions were cut, and no external row)
 * gives every tile null with the reason "sources_internal". The change line counts whole UTC days with the rollup's slack
 * (wholeDays): {shown: true, days, a, b, sources, likely_suspected, flows, slack_s} or {shown: false, reason, whole_days,
 * slack_s} (whole_days and slack_s when the run has sessions).
 */
export function summaryOf(roll, run, scope = "all") {
  if (!SCOPES.includes(scope)) throw new Error(`unknown scope ${scope}`);
  // external source IPs are analysed only when the run loaded them (Settings -> Sources "all"): not loaded is not zero. Files
  // cut in different ways keep each way in run.session_cuts (session_params then holds the settings of the load): some of
  // them with Sources "all" loaded external source IPs (sources_mixed: only some did)
  const cuts = Array.isArray(run?.session_cuts) ? run.session_cuts.map((p) => p?.sources === "all") : [];
  const externalLoaded = run?.session_params?.sources === "all" || cuts.includes(true) || roll.hasExternal;
  const notes = { filtered: run?.source?.sourceIps?.length ? [...run.source.sourceIps] : null, learned: Number(run?.learned) || 0,
                  sources: externalLoaded ? "all" : "internal", sources_mixed: cuts.includes(true) && cuts.includes(false),
                  baseline_sources: run?.source_baseline_params ? (run.source_baseline_params.sources === "all" ? "all" : "internal") : null,
                  has_external: roll.hasExternal, scope, default_scope: roll.hasExternal ? "all" : "internal" };
  if (scope === "external" && !externalLoaded) {
    const none = { value: null, reason: "sources_internal" };
    return { tiles: Object.fromEntries(TILES.map((k) => [k, none])), series: null, change: { shown: false, reason: "sources_internal" }, notes,
             window: roll.window };
  }
  const ok = inScope(scope);
  const rows = roll.rows.filter(ok);
  const analysed = rows.filter((r) => !r.contact_only);
  const flagged = analysed.filter((r) => r.anomalies > 0);
  const byLevel = (l) => flagged.filter((r) => r.level === l).length;
  const ls = flagged.filter((r) => isLS(r.level));
  const flows = analysed.reduce((s, r) => s + r.flows, 0), blocked = analysed.reduce((s, r) => s + r.blocked, 0);
  const tiles = {};
  tiles.sources = { value: analysed.length, external: externalLoaded ? analysed.filter((r) => r.external).length : null,
                    contact_only: rows.length - analysed.length };
  tiles.likely_suspected = roll.legacy ? { value: null, reason: "before_040" }
    : { value: ls.length, likely: byLevel("likely"), suspected: byLevel("suspected"), possible: byLevel("possible"), flagged: flagged.length };
  if (!roll.withBaseline) tiles.new = { value: null, reason: roll.legacy ? "before_040" : "before_050" };
  else {
    const n = (c) => rows.filter((r) => r.baseline?.class === c).length;
    tiles.new = { value: n("new") + n("new_in_known_net"), new: n("new"), new_in_known_net: n("new_in_known_net"), returning: n("returning"),
                  thin_history: n("thin_history"), out_of_scope: n("out_of_scope") };
  }
  tiles.flows = { value: flows, after_window: analysed.reduce((s, r) => s + r.after_window, 0), at_least: analysed.some((r) => r.after_open) };
  tiles.blocked_share = { value: ratio(blocked, flows), blocked };
  tiles.likely_suspected_blocked = roll.legacy ? { value: null, reason: "before_040" } : {
    value: ls.filter((r) => r.blocked > 0).length,
    permitted_after_block: ls.filter((r) => r.blocked > 0 && r.permitted_after_block.sessions > 0).length,
  };
  if (!roll.intel.on) tiles.intel = { value: null, reason: roll.withPatterns ? "off" : roll.legacy ? "before_040" : "before_050" };
  else if (!roll.intel.anyOn) tiles.intel = { value: null, reason: "off" };
  else if (!roll.intel.answered) tiles.intel = { value: null, reason: "not_answered" };
  else {
    const common = run?.intel?.common && typeof run.intel.common === "object" ? Object.keys(run.intel.common).length : 0;
    tiles.intel = { value: rows.filter((r) => r.intel.contacted).length, attempted: rows.filter((r) => r.intel.attempted_only).length,
                    listed_sources: rows.filter((r) => r.intel.listed_source).length, common, coverage: roll.intel.coverage };
  }
  if (!roll.withPatterns) tiles.patterns_not_flagged = { value: null, reason: roll.legacy ? "before_040" : "before_050" };
  else {
    const never = analysed.filter((r) => r.anomalies === 0 && r.patterns_not_flagged.length);
    const approved = never.filter((r) => r.approved).length;
    const routine = never.filter((r) => !r.approved && r.routine_only).length;
    tiles.patterns_not_flagged = { value: never.filter(leadsNotFlagged).length, routine, approved };
  }
  tiles.rare_peers = { value: flagged.filter((r) => r.rare_peer_flagged).length, unflagged: analysed.filter((r) => r.anomalies === 0 && r.rare_peer).length };

  // the series and the change, over the whole run's window
  const w = roll.window;
  let series = null, change = { shown: false, reason: "no_sessions" };
  if (w) {
    const unit = seriesUnit(w.from, w.to);
    const b0 = Math.floor(w.from / unit), nb = Math.floor(w.to / unit) - b0 + 1;
    const active = Array.from({ length: nb }, () => new Set()), lsSets = Array.from({ length: nb }, () => new Set());
    const bf = new Array(nb).fill(0), bb = new Array(nb).fill(0);
    const slack = Number.isFinite(roll.slack) ? roll.slack : 0;
    const halves = changeHalves(w.from, w.to, slack);
    const side = halves ? { a: [new Set(), new Set(), 0], b: [new Set(), new Set(), 0] } : null;
    for (const r of analysed) {
      for (const g of roll.sessionsOf.get(r.ip) || []) {
        const lo = Math.floor(g.start / unit) - b0, hi = Math.floor(g.end / unit) - b0;
        const level = roll.anomalyById.get(g.session_id)?.analysis?.attack_assessment?.level;
        for (let i = lo; i <= hi; i++) { active[i].add(r.ip); if (isLS(level)) lsSets[i].add(r.ip); }
        const gb = (g.edges || []).reduce((s, e) => s + (Number(e.blocked) || 0), 0);
        bf[lo] += Number(g.flows) || 0; bb[lo] += gb;
        if (side) {
          for (const k of ["a", "b"]) {
            if (touches(g.start, g.end, halves[k])) { side[k][0].add(r.ip); if (isLS(level)) side[k][1].add(r.ip); }
            if (startsIn(g.start, halves[k])) side[k][2] += Number(g.flows) || 0;
          }
        }
      }
    }
    series = { unit, buckets: active.map((s, i) => ({ t: (b0 + i) * unit, sources: s.size, likely_suspected: lsSets[i].size, flows: bf[i], blocked: bb[i] })) };
    const rule = { whole_days: wholeDays(w.from, w.to, slack).n, slack_s: slack };
    if (run?.source?.sourceIps?.length) change = { shown: false, reason: "filtered", ...rule };
    else if (!halves) change = { shown: false, reason: "short", ...rule };
    else {
      change = { shown: true, days: halves.days, a: halves.a, b: halves.b, sources: changeOf(side.a[0].size, side.b[0].size),
                 likely_suspected: changeOf(side.a[1].size, side.b[1].size), flows: changeOf(side.a[2], side.b[2]), slack_s: slack };
    }
  }
  return { tiles, series, change, notes, window: w };
}

// ------------------------------------------------------------------ one source's panel
/**
 * The panel of one source IP: its row, its sessions (start order: start, end, flows, after window, blocked, level or null,
 * score, types, cluster, patterns (triage's for an anomaly; the result's, not flagged, else), intel), the activity buckets
 * (panelStep: started, active, flagged, flows and blocked by start), its threat-intel hits and the first of them, its CLUSTERs with their
 * source IPs, the top 5 destinations and services by flows and its dispositions' counts. Null for an unknown address.
 */
export function sourcePanel(roll, ip, dispositions = {}) {
  const row = roll.byIp.get(ip);
  if (!row) return null;
  const list = roll.sessionsOf.get(ip) || [];
  const sessions = list.map((g) => {
    const a = roll.anomalyById.get(g.session_id), r = roll.resultById.get(g.session_id), aa = a?.analysis?.attack_assessment;
    return {
      session_id: g.session_id, start: g.start, end: g.end, flows: g.flows, after_window: g.truncated || 0,
      blocked: (g.edges || []).reduce((s, e) => s + (Number(e.blocked) || 0), 0), flagged: !!a, types: a?.types || [],
      level: aa?.level ?? null, score: aa?.score ?? null, cluster: a?.cluster?.id ?? null,
      patterns: a ? (aa?.patterns || []).map((p) => p.key) : (r?.patterns || []), not_flagged: !a, intel: r?.intel ?? null,
    };
  });
  let activity = null;
  if (list.length) {
    const from = row.first, to = row.last, step = panelStep(from, to), b0 = Math.floor(from / step), nb = Math.floor(to / step) - b0 + 1;
    const buckets = Array.from({ length: nb }, (_, i) => ({ t: (b0 + i) * step, started: 0, active: 0, flagged: 0, flows: 0, blocked: 0 }));
    for (const s of sessions) {
      const lo = Math.floor(s.start / step) - b0, hi = Math.floor(s.end / step) - b0;
      buckets[lo].started++; buckets[lo].flows += Number(s.flows) || 0; buckets[lo].blocked += s.blocked;
      for (let i = lo; i <= hi; i++) { buckets[i].active++; if (s.flagged) buckets[i].flagged++; }
    }
    activity = { step, buckets };
  }
  const dst = new Map(), svc = new Map();
  for (const g of list) {
    for (const e of g.edges || []) {
      const fl = Number(e.flows) || 0;
      const d = dst.get(e.dst) || { dst: e.dst, internal: !!e.internal, flows: 0, blocked: 0, services: new Set() };
      d.flows += fl; d.blocked += Number(e.blocked) || 0; d.services.add(e.service);
      dst.set(e.dst, d);
      svc.set(e.service, (svc.get(e.service) || 0) + fl);
    }
  }
  const top = (xs) => xs.slice(0, 5);
  const clusters = new Map();
  for (const g of list) {
    const c = roll.anomalyById.get(g.session_id)?.cluster;
    if (c?.id && !clusters.has(c.id)) clusters.set(c.id, Array.isArray(c.hosts) ? [...c.hosts] : []);
  }
  const counts = Object.fromEntries(DISPOSITIONS.map((k) => [k, 0]));
  for (const g of list) {
    const d = Object.hasOwn(dispositions, g.session_id) ? dispositions[g.session_id] : null;
    if (d && Object.hasOwn(counts, d.label)) counts[d.label]++;
  }
  // an outbound hit's peer is this row's source IP: as the row spells it (the hits keep it canonical, rowKeyOf)
  const hits = (roll.intel.per.get(ip)?.hits || []).map((h) => (h.dir === "out" && h.peer !== ip ? { ...h, peer: ip } : h));
  let firstListed = null;
  for (const h of hits) if (Number.isFinite(h.first) && (firstListed === null || h.first < firstListed)) firstListed = h.first;
  return {
    row, sessions, activity, hits, first_listed: firstListed,
    clusters: [...clusters].map(([id, hosts]) => ({ id, hosts })),
    top_destinations: top([...dst.values()].sort((x, y) => y.flows - x.flows || ipCompare(x.dst, y.dst))
      .map((d) => ({ dst: d.dst, internal: d.internal, flows: d.flows, blocked: d.blocked, services: [...d.services].sort(cmpStr) }))),
    top_services: top([...svc].sort((x, y) => y[1] - x[1] || cmpStr(x[0], y[0])).map(([service, flows]) => ({ service, flows }))),
    dispositions: counts,
  };
}

/** The dispositions of a source IP's sessions, by label. */
export function dispositionCounts(roll, ip, dispositions = {}) {
  const counts = Object.fromEntries(DISPOSITIONS.map((k) => [k, 0]));
  for (const g of roll.sessionsOf.get(ip) || []) {
    const d = Object.hasOwn(dispositions, g.session_id) ? dispositions[g.session_id] : null;
    if (d && Object.hasOwn(counts, d.label)) counts[d.label]++;
  }
  return counts;
}

/**
 * A served row's tags (the current approved-source and asset-role entries, which change with Settings, so they are added to
 * the served page only): {approved_source: {cidr, purpose, owner, expires} | null, asset_role: {cidr, role} | null}, judged
 * as the engine judges a session (annotateAnomaly, approvedOnDay): on the UTC day its last session STARTED, so a session
 * that started on an entry's expiry day and ran past midnight is still approved (contact-only rows: the day of the run's
 * window end). `roll`: the rollup the row is from (threatRollup).
 */
export function tagsOf(row, cfg, roll) {
  const list = roll?.sessionsOf?.get(row.ip);
  const at = !row.contact_only && list?.length ? list.at(-1).start : (roll?.window?.to ?? null); // start order: the last start
  const ann = annotateAnomaly({ entity: row.ip, start: at }, cfg);
  const ap = ann.approved_source && !ann.approved_source.expired ? ann.approved_source : null;
  return { approved_source: ap, asset_role: ann.asset_role };
}

// ------------------------------------------------------------------ listed and rare addresses (spec 3.13)
export const ADDRESS_CAP = 2000;

/**
 * The run's listed addresses (the Destinations filter word "listed"): the keys of run.intel.listed, the shape spec 3.3
 * gives it ({address: [ref index, ...]}); an empty Set without threat intel. Like intelOf, it reads the assumed run.intel
 * shape, which the intel work package (WP8) defines: change it here if that shape differs.
 */
export function listedSetOf(run) {
  const l = run?.intel?.listed;
  if (Array.isArray(l)) return new Set(l.filter((x) => typeof x === "string"));
  return new Set(l && typeof l === "object" ? Object.keys(l) : []);
}

/**
 * The second table: every listed address of the run's threat-intel hits (any direction and usability), every address in
 * the rare_external_peer details of an anomaly and every external beacon or upload destination of one, for the source
 * IPs in `scope`. A listed address's figures sum its hits; the others' are the analysed sessions' figures for it (every
 * session, flagged or not; "Source IPs (flagged)"). Sorted: usable listed first, then flagged sources, sent, flows (each
 * descending), then the address; the first ADDRESS_CAP kept, `more` counts the rest.
 */
export function addressRows(roll, run, scope = "all") {
  const ok = inScope(scope);
  const external = (ip) => roll.byIp.get(ip)?.external ?? false;
  const srcOk = (ip) => ok({ external: external(ip) });
  const key = roll.rowKey ?? ((a) => a); // a hit's peer (canonical) as its row spells it
  const rows = new Map();
  const rowOf = (addr) => {
    let x = rows.get(addr);
    if (!x) {
      x = { address: addr, reasons: new Set(), dirs: new Set(), usable: false, sources: new Set(), flagged: new Set(), flows: 0, blocked: 0, sent: 0,
            rcvd: 0, services: new Map(), first: null, last: null, windows: new Set(), listed: false };
      rows.set(addr, x);
    }
    return x;
  };
  // (a) listed addresses: the sum of their hits
  for (const h of Array.isArray(run?.intel?.hits) ? run.intel.hits : []) {
    if (!h || typeof h.addr !== "string") continue;
    const peer = key(h.peer);
    if (h.dir === "out" && !srcOk(peer)) continue;
    const x = rowOf(h.addr);
    x.listed = true;
    x.reasons.add("listed");
    for (const f of ["shared", "common", "ignored", "range"]) if (h[f]) x.reasons.add(f);
    if (h.usable) x.usable = true;
    x.dirs.add(h.dir);
    x.sources.add(peer);
    if (roll.byIp.get(peer)?.anomalies > 0) x.flagged.add(peer);
    x.flows += Number(h.flows) || 0; x.blocked += Number(h.blocked) || 0; x.sent += Number(h.sent) || 0; x.rcvd += Number(h.rcvd) || 0;
    if (h.service) x.services.set(h.service, (x.services.get(h.service) || 0) + (Number(h.flows) || 0));
    if (Number.isFinite(h.first) && (x.first === null || h.first < x.first)) x.first = h.first;
    if (Number.isFinite(h.last) && (x.last === null || h.last > x.last)) x.last = h.last;
    if (h.window) x.windows.add(h.window);
  }
  // (b, c) the rare external peers, beacon and upload destinations of anomalies
  const extra = new Map(); // address -> reasons
  for (const a of run?.anomalies || []) {
    if (!srcOk(a.entity)) continue;
    const put = (addr, why) => { if (typeof addr !== "string") return; if (!extra.has(addr)) extra.set(addr, new Set()); extra.get(addr).add(why); };
    for (const s of a.signals || []) if (s.kind === "rare_external_peer") for (const d of s.details || []) put(d, "rare_external_peer");
    for (const d of a.features?.external_beacon_dsts || []) put(d, "beacon");
    for (const d of a.features?.upload_dsts || []) put(d, "upload");
  }
  for (const [addr, why] of extra) { const x = rowOf(addr); for (const w of why) x.reasons.add(w); }
  // analysed figures for the addresses that are not listed
  const want = new Set([...extra.keys()].filter((addr) => !rows.get(addr).listed));
  if (want.size) {
    for (const [ip, list] of roll.sessionsOf) {
      if (!srcOk(ip)) continue;
      for (const g of list) {
        const flaggedSession = roll.anomalyById.has(g.session_id);
        for (const e of g.edges || []) {
          if (!want.has(e.dst)) continue;
          const x = rows.get(e.dst);
          x.dirs.add("out"); x.windows.add("analysed"); x.sources.add(ip);
          if (flaggedSession) x.flagged.add(ip);
          const fl = Number(e.flows) || 0;
          x.flows += fl; x.blocked += Number(e.blocked) || 0; x.sent += Number(e.sent) || 0; x.rcvd += Number(e.rcvd) || 0;
          x.services.set(e.service, (x.services.get(e.service) || 0) + fl);
          if (Number.isFinite(e.first) && (x.first === null || e.first < x.first)) x.first = e.first;
          if (Number.isFinite(e.last) && (x.last === null || e.last > x.last)) x.last = e.last;
        }
      }
    }
  }
  const order = ["listed", "shared", "common", "ignored", "range", "rare_external_peer", "beacon", "upload"];
  const all = [...rows.values()].map((x) => ({
    address: x.address, reasons: order.filter((k) => x.reasons.has(k)), usable: x.usable,
    direction: x.dirs.has("out") && x.dirs.has("in") ? "both" : x.dirs.has("in") ? "in" : "out",
    sources: x.sources.size, flagged_sources: x.flagged.size, flows: x.flows, blocked: x.blocked, sent: x.sent, rcvd: x.rcvd,
    top_services: [...x.services].sort((p, q) => q[1] - p[1] || cmpStr(p[0], q[0])).slice(0, 3).map(([s, n]) => `${s} x${n}`),
    first: x.first, last: x.last,
    window: x.windows.has("both") || (x.windows.has("range") && x.windows.has("analysed")) ? "both" : x.windows.has("range") ? "range" : "analysed",
  }));
  all.sort((x, y) => Number(y.usable) - Number(x.usable) || y.flagged_sources - x.flagged_sources || y.sent - x.sent || y.flows - x.flows
    || ipCompare(x.address, y.address));
  return { rows: all.slice(0, ADDRESS_CAP), more: Math.max(0, all.length - ADDRESS_CAP), total: all.length };
}

/** The second table's search text: a CIDR, a complete address (as sourceSearch reads one), or part of an address or a reason. */
export function addressSearch(q) {
  const needle = typeof q === "string" ? q.trim().toLowerCase() : "";
  if (!needle) return null;
  if (needle.includes("/")) { const net = cidrEntry(needle); if (net) return (r) => net.contains(r.address); }
  const addr = addressTest(needle);
  if (addr) return (r) => addr(r.address);
  return (r) => r.address.toLowerCase().includes(needle) || r.reasons.some((k) => k.includes(needle));
}

/**
 * One address's hits: its threat-intel hits, then, per source IP that reached it in an analysed session and has no hit
 * for it, the analysed pair (peer, direction "out", outcome, flows, blocked, sent, received, first, last, at most 8
 * session ids, flagged). For the source IPs in `scope`, as addressRows counts them (so the strip lists the peers its row
 * counts): an "out" hit and an analysed pair by its source IP (the peer); an "in" hit (a listed source that reached a host)
 * in every scope.
 */
export function addressHits(roll, run, address, scope = "all") {
  const ok = inScope(scope);
  const srcOk = (ip) => ok({ external: roll.byIp.get(ip)?.external ?? false });
  const key = roll.rowKey ?? ((a) => a); // a hit's peer (canonical) as its row spells it
  const hits = (Array.isArray(run?.intel?.hits) ? run.intel.hits : []).filter((h) => h?.addr === address && (h.dir !== "out" || srcOk(key(h.peer))));
  const have = new Set(hits.map((h) => key(h.peer)));
  const pairs = new Map();
  for (const [ip, list] of roll.sessionsOf) {
    if (have.has(ip) || !srcOk(ip)) continue;
    for (const g of list) {
      for (const e of g.edges || []) {
        if (e.dst !== address) continue;
        let p = pairs.get(ip);
        if (!p) { p = { addr: address, peer: ip, dir: "out", flows: 0, blocked: 0, sent: 0, rcvd: 0, first: null, last: null, window: "analysed", sessions: [], flagged: false }; pairs.set(ip, p); }
        p.flows += Number(e.flows) || 0; p.blocked += Number(e.blocked) || 0; p.sent += Number(e.sent) || 0; p.rcvd += Number(e.rcvd) || 0;
        if (Number.isFinite(e.first) && (p.first === null || e.first < p.first)) p.first = e.first;
        if (Number.isFinite(e.last) && (p.last === null || e.last > p.last)) p.last = e.last;
        if (!p.sessions.includes(g.session_id) && p.sessions.length < 8) p.sessions.push(g.session_id);
        if (roll.anomalyById.has(g.session_id)) p.flagged = true;
      }
    }
  }
  const analysed = [...pairs.values()].map((p) => ({ ...p, outcome: p.flows > p.blocked ? "permitted" : "attempted" }))
    .sort((x, y) => y.flows - x.flows || ipCompare(x.peer, y.peer));
  // each hit's peer as its row spells it, so "Source IP in this tab" opens that row
  return [...hits.map((h) => (key(h.peer) !== h.peer ? { ...h, peer: key(h.peer) } : h)), ...analysed];
}

/** The source IPs that contacted `address`: in an analysed session, through a threat-intel hit, or the address itself. */
export function contactedBy(roll, run, address) {
  const out = new Set();
  if (roll.byIp.has(address)) out.add(address);
  const key = roll.rowKey ?? ((a) => a); // a hit's peer (canonical) as its row spells it
  for (const h of Array.isArray(run?.intel?.hits) ? run.intel.hits : []) if (h?.addr === address && h.dir === "out") out.add(key(h.peer));
  for (const [ip, list] of roll.sessionsOf) {
    if (out.has(ip)) continue;
    if (list.some((g) => (g.edges || []).some((e) => e.dst === address))) out.add(ip);
  }
  return out;
}

// ------------------------------------------------------------------ exports
/**
 * A CSV cell, as the run export writes them: lists joined by "|", text that a spreadsheet would run as a formula (=, +, -,
 * @, tab, CR) behind a leading apostrophe (numbers are left alone), quoted when it holds a comma, quote or line break.
 */
export function csvCell(v) {
  let s = Array.isArray(v) ? v.join("|") : v === null || v === undefined ? "" : String(v);
  if (typeof v !== "number" && /^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}
const utc = (t) => (Number.isFinite(t) ? new Date(t * 1000).toISOString().replace(".000Z", "Z") : null);

/** The Threat IPs CSV columns (every metric of spec 3.10). */
export const SOURCE_CSV_COLUMNS = ["ip", "external", "contact_only", "level", "score", "sessions", "anomalies", "outliers", "clusters", "cluster_ids",
  "patterns", "patterns_not_flagged", "patterns_not_flagged_routine_only", "patterns_not_flagged_approved", "exec_likely_scripted",
  "exec_consistent_with_interactive", "exec_mixed_unknown", "flows", "after_window", "after_window_partial", "permitted", "blocked",
  "blocked_share", "fully_blocked_edges", "peers", "peers_internal", "peers_external", "services", "sent", "rcvd", "sent_external", "first", "last", "active_s",
  "days", "first_flagged", "normal_for_s", "permitted_after_block_sessions", "permitted_after_block_flows", "permitted_after_block_services",
  "burst_max", "dsts_on_one_service", "services_on_one_dst", "rare_peer", "rare_peer_flagged", "baseline", "baseline_sessions",
  "baseline_last_seen", "intel_rank", "intel_hits", "intel_coverage", "campaigns", "disposition_true_positive", "disposition_false_positive",
  "disposition_expected", "disposition_unknown", "approved_source", "asset_role"];

/** The CSV of source rows (in their order), each with its tags and dispositions (served rows). */
export function sourcesCsv(rows) {
  const lines = [SOURCE_CSV_COLUMNS.join(",")];
  for (const r of rows) {
    const pab = r.permitted_after_block, d = r.dispositions || {};
    const v = {
      ip: r.ip, external: r.external, contact_only: r.contact_only, level: r.anomalies > 0 ? r.level : null, score: r.score,
      sessions: r.sessions, anomalies: r.anomalies, outliers: r.outliers, clusters: r.clusters, cluster_ids: r.cluster_ids,
      patterns: r.patterns, patterns_not_flagged: r.patterns_not_flagged, patterns_not_flagged_routine_only: r.patterns_not_flagged ? r.routine_only : null,
      patterns_not_flagged_approved: r.patterns_not_flagged ? r.approved : null,
      exec_likely_scripted: r.exec?.likely_scripted, exec_consistent_with_interactive: r.exec?.consistent_with_interactive,
      exec_mixed_unknown: r.exec?.mixed_unknown, flows: r.flows, after_window: r.after_window, after_window_partial: r.contact_only ? null : r.after_open,
      permitted: r.permitted, blocked: r.blocked, blocked_share: r.blocked_share, fully_blocked_edges: r.fully_blocked_edges, peers: r.peers, peers_internal: r.peers_int,
      peers_external: r.peers_ext, services: r.services, sent: r.sent, rcvd: r.rcvd, sent_external: r.sent_ext, first: utc(r.first),
      last: utc(r.last), active_s: r.active_s, days: r.days, first_flagged: utc(r.first_flagged), normal_for_s: r.normal_for_s,
      permitted_after_block_sessions: pab?.sessions, permitted_after_block_flows: pab?.flows, permitted_after_block_services: pab?.services,
      burst_max: r.burst_max, dsts_on_one_service: r.dsts_on_one_service, services_on_one_dst: r.services_on_one_dst, rare_peer: r.rare_peer,
      rare_peer_flagged: r.rare_peer_flagged, baseline: r.baseline?.class, baseline_sessions: r.baseline?.sessions,
      baseline_last_seen: utc(r.baseline?.last_seen), intel_rank: r.intel?.rank, intel_hits: r.intel?.hits, intel_coverage: r.intel?.coverage, campaigns: r.campaigns,
      disposition_true_positive: d.true_positive, disposition_false_positive: d.false_positive, disposition_expected: d.expected,
      disposition_unknown: d.unknown, approved_source: r.tags?.approved_source?.cidr, asset_role: r.tags?.asset_role?.role,
    };
    lines.push(SOURCE_CSV_COLUMNS.map((c) => csvCell(v[c])).join(","));
  }
  return lines.join("\n");
}

export const ADDRESS_CSV_COLUMNS = ["address", "reasons", "direction", "sources", "flagged_sources", "flows", "blocked", "sent", "rcvd", "top_services",
  "first", "last", "window"];
/** The CSV of the second table's rows. */
export function addressesCsv(rows) {
  const lines = [ADDRESS_CSV_COLUMNS.join(",")];
  for (const r of rows) lines.push(ADDRESS_CSV_COLUMNS.map((c) => csvCell(c === "first" || c === "last" ? utc(r[c]) : r[c])).join(","));
  return lines.join("\n");
}
