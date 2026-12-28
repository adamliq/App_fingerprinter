// EngineHost: everything heavy runs here, inside a Web Worker - Splunk search
// paging, parsing, fingerprinting, embedding, the vector database, detection,
// tuning, graph layout and embedding maps. The page only renders.
//
// Persistent state (IndexedDB, per Splunk user):
//   collection "baseline" + docs   - baseline session vectors and fingerprints
//   collection "live" + docs       - vectors and fingerprints of the last detection run
//   value:config  {cfg, settings}  value:profiles  value:baseline_info
//   value:run (last detection run) value:run_aggs   value:tune
import {
  makeConfig, sanitizeConfigWithNotes, validateConfig, appliedThresholds, ProfileStore, fingerprintInOrder, fingerprintAgg, HashingEmbedder, detect, tune, analyseAll,
  parseText, sessionize, aggregate, NetClassifier, edgeTable, edgeSequence, buildPrompt, annotateAnomaly, FORMAT_VERSION, formatOf, pyRound, parseIP,
  cidrEntry, APP_VERSION, PATTERNS, notFlaggedMatches, patternMatches, LEVEL_RANK, CATALOGUE,
  runCampaigns, popularitySnapshot, linkedBy, routineOnly, addrCompare, utcDay, linkWords, isFlagged, CAMPAIGN_SIMILAR_MAX,
  linkHistory, relinkHistory, cleanHistory, historyStale, historyCampaigns, historyDays, historyLinkedBy, basisOf, runKey, sha12, analysedDays,
  historyNewer, emptyHistory, runDays, sourceSelector,
  intelSources, intelOn, intelPopularity, contactsFromFlows, runIntel, attachIntel, typedEntries, canonAddr, Matcher,
} from "../engine/index.js";
import { VectorDB, ConflictError } from "../vdb/db.js";
import { SparseVectorStore, toSparse } from "../vdb/sparse.js";
import { SplunkClient } from "../splunk/rest.js";
import {
  buildEdgesSpl, buildRawEventsSpl, buildPairEventsSpl, buildSkewSpl, buildSummaryCountSpl, sourceOf, validateSource,
  DEFAULT_BASE_SEARCH, DEFAULT_DATA_MODEL, DEFAULT_DM_FILTER, SOURCES, dmFilterWarnings, parseHosts, hostPushdownNote, rawHead,
} from "../splunk/spl.js";
import { EdgeRowAssembler, colsToRows } from "../splunk/rows.js";
import { buildContactsSpl, readContactRows, classifyContactsJob, contactsFailure } from "../splunk/intel_spl.js";
import { pca2, umapLayout } from "./project.js";
import {
  threatRollup, summaryOf, sortSources, filterSources, sourcePanel, dispositionCounts, tagsOf, addressRows, addressSearch, addressHits,
  contactedBy, sourcesCsv, addressesCsv, sourceBaselineOf, listedSetOf, SCOPES, contactsCoverage,
} from "./threats.js";
import { buildGraph, columnsLayout, forceLayout } from "./graph.js";
import {
  parseNpy, encodeBundle, decodeBundle, cleanBaselineInfo, cleanSessionParams, cleanTune, cleanDispositions, trimDispositions, mergeDispositions,
  DISPOSITION_LABELS, DISPOSITION_NOTE_MAX, PERCENTILE_FEATURES, readSessionsFile, isSessionsFile,
} from "./formats.js";
// the built-in indicator table (WP6): imported here only, so it is bundled into engine.host.mjs and never into the page
import { builtinTableInfo, builtinEntries, builtinTable, egressRanges } from "../engine/intel_table.js";

const tick = () => new Promise((r) => setTimeout(r, 0));
// Peak dispatch disk of one edge search per million events scanned (sort spill files).
// Measured on Splunk 10.6: 32-46 MB per million for jobs of 0.5M events or more (48 jobs over
// three runs), 10-26 MB for smaller jobs (stress/README.md). 45 is near the top of that range.
const DISK_MB_PER_M_EVENTS = 45;
// tstats merges each FortiOS session's rows (statistics logs, close log) inside one search job, so a
// slice's job reads up to this much more before and after it - a sixth of the slice at most, so short
// (high-volume) slices do not multiply what they read, and never past the UTC day, which ends every
// merge anyway. Sessions shorter than the margin that cross a slice edge still come out whole.
const TSTATS_MERGE_MARGIN = 3600;
const marginOf = (len) => Math.min(TSTATS_MERGE_MARGIN, Math.floor(len / 6));

const DEFAULT_SETTINGS = Object.freeze({
  // where flows come from: "raw" (baseSearch), "datamodel" (the CIM model's events, every field)
  // or "tstats" (the accelerated CIM model's summaries; lower fidelity, not faster - see spl.js)
  source: "raw",
  baseSearch: DEFAULT_BASE_SEARCH,
  dataModel: DEFAULT_DATA_MODEL,
  dmFilter: DEFAULT_DM_FILTER,
  dmSummariesOnly: false,
  baselineEarliest: "-8d@d", baselineLatest: "-1d@d",
  detectEarliest: "-24h@h", detectLatest: "now",
  // the source IP / CIDR lists last searched for on the Data tab; empty = the sources cfg.sources picks
  baselineSourceIps: [], detectSourceIps: [],
  learn: false,
  // time-sliced Splunk loading: aim for at most this many events per search job
  sliceEvents: 4000000,
  // the OUTLIER thresholds were set for the current baseline: an auto-tune result applied, or changed by hand, since it was
  // built or imported (a Replace build, an import and Reset to defaults clear it). The Data tab says so while it is false.
  thresholdsSet: false,
  // Settings → Campaigns: keep the flagged sessions of each analysis in this browser (campaign_history), for campaigns
  // across days (spec 3.15)
  campaignHistory: true,
  // Settings → Threat intelligence: search all traffic of a live Splunk load for the listed addresses (the contacts search,
  // spec 3.4.1; the Splunk load fills it). File loads always match every parsed flow: nothing leaves the browser.
  intelContacts: true,
});

// The OUTLIER thresholds as a config holds them, and whether they were set at all (not the defaults): what an imported
// Python state or older bundle says about its thresholds, and a store from before thresholdsSet.
const outlierPair = (cfg) => [cfg.outlier_threshold, cfg.cap_outlier_threshold ?? null];
const DEFAULT_OUTLIER = outlierPair(makeConfig());
const thresholdsNotDefault = (cfg) => outlierPair(cfg).some((v, i) => v !== DEFAULT_OUTLIER[i]);
// ...for an imported config (theirs, as the file holds it; cfg, as imported): one that holds no OUTLIER threshold brought none
const importedThresholdsSet = (theirs, cfg) => !!theirs && typeof theirs === "object" && Object.hasOwn(theirs, "outlier_threshold")
  && thresholdsNotDefault(cfg);

/**
 * The stored config record ({cfg, settings}) as this version reads it: invalid values fall back to their defaults (notes says
 * which), the settings over the defaults, and thresholdsSet for a store from before the flag (thresholds that are not the
 * defaults were set by someone). What init adopts, what every config write starts from, and what a tab adopts after another
 * tab's save.
 */
function configRecord(stored) {
  const conf = stored || {};
  const { cfg, notes } = sanitizeConfigWithNotes(conf.cfg || {});
  const settings = { ...DEFAULT_SETTINGS, ...(conf.settings || {}) };
  if (typeof conf.settings?.thresholdsSet !== "boolean") settings.thresholdsSet = thresholdsNotDefault(cfg);
  return { cfg, settings, notes };
}
// the same values, whatever the order of their keys
const canonical = (v) => (Array.isArray(v) ? v.map(canonical) : v && typeof v === "object"
  ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, canonical(v[k])])) : v);
const sameRecord = (a, b) => JSON.stringify(canonical(a)) === JSON.stringify(canonical(b));
const CONFIG_CHANGED = "Settings were changed in another browser tab: this tab now uses them.";
// what the Data tab remembers between visits (its time ranges, source IP lists and learn box), saved at each search and Analyse,
// and whether the thresholds were set for the baseline (Keep current thresholds, a Replace build, an import: no value on the
// Settings page, and the Thresholds card's notice shows it): another tab's are taken over without a message
const REMEMBERED = ["baselineEarliest", "baselineLatest", "detectEarliest", "detectLatest", "baselineSourceIps", "detectSourceIps", "learn"];
const QUIET = [...REMEMBERED, "thresholdsSet"];
const withoutQuiet = (settings) => Object.fromEntries(Object.entries(settings || {}).filter(([k]) => !QUIET.includes(k)));

// The first and last start of a store's live sessions ({} when it has none): the range of a baseline that recorded none.
function startsSpan(store) {
  let from = Infinity, to = -Infinity;
  if (store) {
    for (const r of store.rows()) {
      const s = store.startOf[r];
      if (Number.isFinite(s) && s > 0) { if (s < from) from = s; if (s > to) to = s; }
    }
  }
  return from <= to ? { from, to } : {};
}

/**
 * The range a baseline covers after sessions from..to are added to it: both ranges. A baseline whose info recorded no
 * range (an imported Python state, a bundle without one) gets its sessions' starts in store, the vectors before the new
 * sessions were added: its own range then ends at its last session's start, since the store keeps no end.
 */
const widen = (info, from, to, store = null) => {
  const own = Number.isFinite(info?.from) && Number.isFinite(info?.to) ? {} : startsSpan(store);
  const pick = (xs, f) => { const ok = xs.filter(Number.isFinite); return ok.length ? f(...ok) : undefined; };
  return { from: pick([info?.from, own.from, from], Math.min), to: pick([info?.to, own.to, to], Math.max) };
};

function summarize(aggs, source) {
  if (!aggs.length) return { sessions: 0, hosts: 0, source };
  let from = Infinity, to = -Infinity, flows = 0, edges = 0;
  const hosts = new Set();
  for (const a of aggs) { from = Math.min(from, a.start); to = Math.max(to, a.end); flows += a.flows; edges += a.edges.length; hosts.add(a.entity); }
  return { sessions: aggs.length, hosts: hosts.size, flows, edges, from, to, source };
}

// Which reader produced a dataset: "tstats" (the accelerated data model's summaries) or "events"
// (raw events, the data model's events, FortiGate logs parsed here, a Python state); null when
// unknown (session exports in JSON or CSV).
const readerOf = (source) => {
  if (source?.kind === "splunk") return source.mode === "tstats" ? "tstats" : "events";
  if (source?.kind === "files") return source.flows > 0 ? "events" : null;
  if (source?.kind === "python-state") return "events";
  return null;
};
const READER_NAME = { tstats: "the accelerated data model (tstats)", events: "events (raw or the datamodel command)" };

/**
 * The run's data warnings for the triage's evidence quality: Splunk's own warnings (the results may
 * be incomplete) are major; load notes, the detect warnings (reader mismatch, session settings,
 * filtered baseline) and tstats data are minor.
 */
export function runWarningsOf(source, warnings) {
  const strings = (xs) => (Array.isArray(xs) ? xs.filter((x) => typeof x === "string") : []);
  return [
    ...strings(source?.warnings).map((w) => ({ severity: "major", text: `The Splunk search may be incomplete: ${w}` })),
    ...strings(source?.notes).map((text) => ({ severity: "minor", text })),
    ...warnings.map((text) => ({ severity: "minor", text })),
    ...(readerOf(source) === "tstats" ? [{ severity: "minor", text: "Flows came from accelerated summaries (tstats): ip-conn "
      + "counts as allowed, UTM blocks count as blocked, and timing is in whole seconds, so blocked shares and timing are less "
      + "exact." }] : []),
  ];
}
// every reader a baseline was built from: appending and learning can mix them
const readersOf = (info) => {
  const out = new Set(Array.isArray(info?.readers) ? info.readers.filter((r) => r in READER_NAME) : []);
  const r = readerOf(info?.source);
  if (r) out.add(r);
  return out;
};
const withReader = (info, source) => {
  const set = readersOf(info), r = readerOf(source);
  if (r) set.add(r);
  return [...set].sort();
};
// "The baseline was built from X" when it holds sessions from a reader other than the live data's
const otherReaders = (info, now) => (now ? [...readersOf(info)].filter((r) => r !== now) : []);

// A baseline's source IP filter after adding data loaded with filter `b`: the union when both
// parts were filtered, none (every host) as soon as either part was not.
const hostsUnion = (a, b) => (a?.length && b?.length ? parseHosts([...a, ...b]).hosts : undefined);
// The addresses that accepting sessions as normal added to a baseline's source IP list (baseline_info.accepted_source_ips;
// undoing the accept takes them out again), after sessions loaded with filter `b` were added and the list became `list`:
// none without a list, and not those b covers, which are b's own now.
function acceptedIps(info, list, b) {
  const had = Array.isArray(info?.accepted_source_ips) ? info.accepted_source_ips : [];
  const kept = list?.length ? had.filter((ip) => !(b || []).some((h) => cidrEntry(h)?.contains(ip))) : [];
  return kept.length ? { accepted_source_ips: kept } : {};
}
const hostList = (hosts, n = 5) => (hosts.length > n ? `${hosts.slice(0, n).join(", ")} and ${hosts.length - n} more` : hosts.join(", "));

const minOf = (xs) => { let m = Infinity; for (const x of xs) if (x < m) m = x; return m; };
const maxOf = (xs) => { let m = -Infinity; for (const x of xs) if (x > m) m = x; return m; };
const pushAll = (dst, src) => { for (const x of src) dst.push(x); return dst; };

// The settings that decide what a session is (baseline_info.session_params, run.session_params):
// sessions cut with other values cannot be compared.
const SESSION_PARAMS = ["idle_gap", "window", "min_flows", "session_cap", "sources", "internal_nets"];
const sessionParams = (cfg) => Object.fromEntries(SESSION_PARAMS.map((k) => [k, Array.isArray(cfg[k]) ? [...cfg[k]] : cfg[k]]));
// "k: old → new; ..." for each stored session setting that differs from cur (a config, or the settings other sessions were
// cut with); "" when none differs or none is stored
function paramsDiff(stored, cur) {
  if (!stored || typeof stored !== "object") return "";
  const out = [];
  for (const k of SESSION_PARAMS) {
    if (!Object.hasOwn(stored, k)) continue;
    if (k === "internal_nets") { if (JSON.stringify(stored[k]) !== JSON.stringify(cur[k])) out.push("internal ranges changed"); }
    else if (stored[k] !== cur[k]) out.push(`${k}: ${stored[k]} → ${cur[k]}`);
  }
  return out.join("; ");
}
// The settings some sessions were cut with: those recorded (a session file's, a run's) over cfg for the keys not recorded.
// A dataset is stamped with them when it is loaded, because Settings may change before it is used.
const cutWith = (recorded, cfg) => sessionParams({ ...cfg, ...cleanSessionParams(recorded) });
const fmtParam = (v) => (Array.isArray(v) ? v.join(" ") : String(v));
// paramsDiff for each way some sessions were cut (cuts), each different text once
const paramsDiffs = (stored, cuts) => [...new Set(cuts.map((c) => paramsDiff(stored, c)).filter(Boolean))];
// The ways a loaded dataset's sessions were cut: one, unless files cut in different ways were loaded together.
const cutsOf = (ds, cfg) => (ds.cuts?.length ? ds.cuts : [ds.params ?? sessionParams(cfg)]);
// The ways a run's sessions were cut: its session_cuts when they were loaded from files cut in different ways, else its
// session_params (both over cfg for keys not recorded).
const runCuts = (run, cfg) => (Array.isArray(run?.session_cuts) && run.session_cuts.length
  ? run.session_cuts.map((c) => cutWith(c, cfg)) : [cutWith(run?.session_params, cfg)]);
// "k: a and b; ..." for each session setting on which some cuts differ
function cutsDiffer(cuts) {
  const out = [];
  for (const k of SESSION_PARAMS) {
    const vs = [...new Set(cuts.map((c) => (k === "internal_nets" ? JSON.stringify(c[k]) : fmtParam(c[k]))))];
    if (vs.length > 1) out.push(k === "internal_nets" ? "internal ranges differ" : `${k}: ${vs.join(" and ")}`);
  }
  return out.join("; ");
}
const sameParam = (a, b) => (Array.isArray(a) || Array.isArray(b) ? JSON.stringify(a) === JSON.stringify(b) : a === b);
// user lists that are site policy: an imported bundle or Python state never replaces them (Settings)
const LOCAL_LISTS = ["approved_sources", "asset_roles", "intel_list", "intel_ignore"];

const LEGACY_BASELINE = "The stored baseline was built by an older version (fingerprint format 1). This version cuts sessions at the session cap "
  + "and uses new signals, so old and new fingerprints cannot be compared. Rebuild the baseline (Data & baseline → Build baseline) before running detection.";
const LEGACY_RUN_REMOVED = "The last detection run was made by an older version and was removed: its sessions cannot be compared with the new baseline. Run detection again.";
const FUTURE_RUN_REMOVED = "The last detection run was made by a newer version and was removed: its sessions cannot be compared with the new baseline. Run detection again.";
// this browser's data was written by a newer version: only a Replace build or an import, which replace it, may write
const futureStore = (n) => `This browser's data was written by a newer FortiPrint (format ${n}). Update the app, or replace it with a new baseline.`;
// live vectors and baseline rows in different formats are never compared (a run made by an older version next to a new baseline)
const otherFormat = (what) => `${what} needs a detection run from this version: run detection again.`;
// a bundle document's lists and measures must be what the UI reads: features an object, edges and signals arrays (or absent)
const docShapeOk = (d) => [[d.features, false], [d.edges, true], [d.signals, true]]
  .every(([v, list]) => v === undefined || v === null || (list ? Array.isArray(v) : typeof v === "object" && !Array.isArray(v)));

function histogram(xs, { bins = 40, lo = null, hi = null } = {}) {
  const v = xs.filter(Number.isFinite);
  if (!v.length) return { lo: 0, hi: 1, counts: [] };
  const a = lo ?? minOf(v), b = hi ?? maxOf(v);
  const w = (b - a) / bins || 1;
  const counts = new Array(bins).fill(0);
  for (const x of v) counts[Math.min(bins - 1, Math.max(0, Math.floor((x - a) / w)))]++;
  return { lo: a, hi: b, counts };
}

// Features left out of baseline documents: the per-session tables (about 1.8 KB a session on the demo)
// are only shown for live sessions; every measure the percentiles use stays.
const BASELINE_DROPPED_FEATURES = ["service_order", "edge_timing", "by_direction", "by_protocol", "subnet_coverage", "after_block"];

function docOf(fp, extra = {}, { baseline = false } = {}) {
  let features = fp.features;
  if (baseline && features) {
    features = { ...features };
    for (const k of BASELINE_DROPPED_FEATURES) delete features[k];
  }
  return {
    session_id: fp.session_id, entity: fp.entity, start: fp.start, end: fp.end, text: fp.text,
    signals: fp.signals.map(({ pillar, kind, severity, text, tags, details }) =>
      ({ pillar, kind, severity, text, tags, details: (details || []).slice(0, baseline ? 10 : 50) })),
    features, ...extra,
  };
}

// The run's per-level anomaly counts (zeros for a run made by an older version, whose triage has no levels).
const LEVELS = ["likely", "suspected", "possible", "unknown", "no_indication"];
function levelCounts(run) {
  const out = Object.fromEntries(LEVELS.map((l) => [l, 0]));
  if (formatOf(run) < FORMAT_VERSION) return out;
  for (const a of run.anomalies) {
    const l = a.analysis?.attack_assessment?.level;
    if (Object.hasOwn(out, l)) out[l]++;
  }
  return out;
}

/**
 * What the members of each CLUSTER have in common (the session panel and the Overview's CLUSTER card): source IPs, how far
 * apart their sessions started, the destination/service pairs every member contacted and how alike their pair sets are.
 */
export function clusterEvidence(anomalies, aggById) {
  const members = new Map();
  for (const a of anomalies) {
    const agg = a.cluster?.id ? aggById.get(a.session_id) : null;
    if (!agg) continue;
    if (!members.has(a.cluster.id)) members.set(a.cluster.id, []);
    members.get(a.cluster.id).push(agg);
  }
  const out = {};
  for (const [id, aggs] of members) {
    const sets = aggs.map((g) => new Set(g.edges.map((e) => `${e.dst}|${e.service}`)));
    const flows = new Map();
    for (const g of aggs) for (const e of g.edges) { const k = `${e.dst}|${e.service}`; flows.set(k, (flows.get(k) || 0) + e.flows); }
    const shared = [...sets[0]].filter((k) => sets.every((x) => x.has(k)));
    let sum = 0, pairs = 0;
    for (let i = 0; i < sets.length; i++) {
      for (let j = i + 1; j < sets.length; j++) {
        let both = 0;
        for (const k of sets[i]) if (sets[j].has(k)) both++;
        const union = sets[i].size + sets[j].size - both;
        sum += union ? both / union : 1;
        pairs++;
      }
    }
    const starts = aggs.map((g) => g.start);
    out[id] = {
      sources: new Set(aggs.map((g) => g.entity)).size,
      start_spread_s: maxOf(starts) - minOf(starts),
      shared: shared.length,
      jaccard_mean: pairs ? pyRound(sum / pairs, 3) : null,
      common_targets: shared.sort((x, y) => flows.get(y) - flows.get(x) || (x < y ? -1 : x > y ? 1 : 0)).slice(0, 5).map((k) => k.replace("|", " ")),
    };
  }
  return out;
}

const cmpStr = (x, y) => (x < y ? -1 : x > y ? 1 : 0);
export const DEST_KINDS = ["dst", "dst_service", "pair"];

/**
 * The Destinations view's rows (P2.5) over a run's analysed sessions (aggs: the run's aggregates; anomalous: the session
 * ids of its anomalies), from each session's edges, so only the first window of each session counts:
 *  * "dst": per destination - sources, flagged sources (with an anomalous session touching it), sessions, flows, blocked,
 *    blocked share, services and the top 3 by flows ("445/tcp x91"), bytes sent and received; by (-sources, -flows, dst);
 *  * "dst_service": the same per destination and service; by (-sources, -flows, dst, service);
 *  * "pair": per source -> destination - sessions, flows, blocked, services (the first 5 by name), bytes, first and last
 *    flow time, whether any of its sessions is anomalous, and its first session (first_session); by (-flows, src, dst).
 * scope "anomalies" keeps the anomalous sessions only.
 */
export function destinationRows(aggs, anomalous, { kind = "dst", scope = "all" } = {}) {
  const groups = new Map();
  const keyOf = kind === "pair" ? (a, e) => `${a.entity}|${e.dst}` : kind === "dst_service" ? (a, e) => `${e.dst}|${e.service}` : (a, e) => e.dst;
  for (const a of aggs) {
    const flagged = anomalous.has(a.session_id);
    if (scope === "anomalies" && !flagged) continue;
    for (const e of a.edges || []) {
      const k = keyOf(a, e);
      let g = groups.get(k);
      if (!g) {
        g = { src: a.entity, dst: e.dst, service: e.service, internal: !!e.internal, sources: new Set(), flaggedSources: new Set(),
              lastSession: null, sessions: 0, flows: 0, blocked: 0, sent: 0, rcvd: 0, services: new Map(), first: null, last: null,
              flagged: false, firstSession: null, firstStart: Infinity };
        groups.set(k, g);
      }
      if (g.lastSession !== a.session_id) { // one session's edges come together
        g.lastSession = a.session_id;
        g.sessions++;
        if (a.start < g.firstStart || (a.start === g.firstStart && cmpStr(a.session_id, g.firstSession) < 0)) {
          g.firstStart = a.start; g.firstSession = a.session_id;
        }
      }
      g.sources.add(a.entity);
      if (flagged) { g.flaggedSources.add(a.entity); g.flagged = true; }
      const flows = Number(e.flows) || 0;
      g.flows += flows; g.blocked += Number(e.blocked) || 0; g.sent += Number(e.sent) || 0; g.rcvd += Number(e.rcvd) || 0;
      g.services.set(e.service, (g.services.get(e.service) || 0) + flows);
      if (Number.isFinite(e.first) && (g.first === null || e.first < g.first)) g.first = e.first;
      if (Number.isFinite(e.last) && (g.last === null || e.last > g.last)) g.last = e.last;
    }
  }
  const share = (g) => (g.flows > 0 ? pyRound(g.blocked / g.flows, 3) : null);
  const rows = [];
  for (const g of groups.values()) {
    if (kind === "pair") {
      rows.push({ src: g.src, dst: g.dst, internal: g.internal, sessions: g.sessions, flows: g.flows, blocked: g.blocked,
                  services: g.services.size, service_list: [...g.services.keys()].sort(cmpStr).slice(0, 5), sent: g.sent, rcvd: g.rcvd,
                  first: g.first, last: g.last, flagged: g.flagged, first_session: g.firstSession });
    } else {
      const row = { dst: g.dst, ...(kind === "dst_service" ? { service: g.service } : {}), internal: g.internal, sources: g.sources.size,
                    flagged_sources: g.flaggedSources.size, sessions: g.sessions, flows: g.flows, blocked: g.blocked, blocked_share: share(g) };
      if (kind === "dst") {
        const top = [...g.services].sort((x, y) => y[1] - x[1] || cmpStr(x[0], y[0]));
        Object.assign(row, { services: g.services.size, top_services: top.slice(0, 3).map(([s, n]) => `${s} x${n}`), sent: g.sent, rcvd: g.rcvd });
      }
      rows.push(row);
    }
  }
  if (kind === "pair") rows.sort((x, y) => y.flows - x.flows || cmpStr(x.src, y.src) || cmpStr(x.dst, y.dst));
  else rows.sort((x, y) => y.sources - x.sources || y.flows - x.flows || cmpStr(x.dst, y.dst) || cmpStr(x.service ?? "", y.service ?? ""));
  return rows;
}

/**
 * The Destinations view's text filter: "dst:" and a complete IP address selects rows whose destination is that address
 * (what a click on a destination row sets), "dst:" and other text rows whose destination contains it; "src:" the same for
 * the source (pair rows; what Threat IPs' "Its destinations" sets); the word "listed" rows whose destination or source is
 * a listed address (`listed`, a Set: the run's threat-intel listed addresses; none without one); a complete IP address
 * alone selects rows whose source or destination is that address; other text matches part of the source, destination or
 * service (case-insensitive). Null for an empty filter.
 */
export function destinationFilter(q, { listed = null } = {}) {
  let needle = typeof q === "string" ? q.trim().toLowerCase() : "";
  for (const side of ["dst", "src"]) {
    if (!needle.startsWith(`${side}:`)) continue;
    needle = needle.slice(4).trim();
    if (!needle) return null;
    if (parseIP(needle)) return (r) => r[side]?.toLowerCase() === needle;
    return (r) => typeof r[side] === "string" && r[side].toLowerCase().includes(needle);
  }
  if (needle === "listed") return (r) => !!listed && (listed.has(r.dst) || (typeof r.src === "string" && listed.has(r.src)));
  if (!needle) return null;
  if (parseIP(needle)) return (r) => r.dst?.toLowerCase() === needle || r.src?.toLowerCase() === needle;
  const has = (v) => typeof v === "string" && v.toLowerCase().includes(needle);
  return (r) => has(r.dst) || has(r.src) || has(r.service) || (r.service_list || []).some(has);
}

// ---- Patterns tab (spec 2.3) ----
/** The drill-down's page: at most this many sessions, so a page reads at most this many live documents. */
export const PATTERN_PAGE = 50;
const PATTERN_LEVELS = ["likely", "suspected", "possible", "unknown", "no_indication"];

/** Whether the run looked up threat intel with any source on (run.intel.sources, spec 3.3): then the tab lists listed_contact. */
export function intelOnFor(run) {
  const sources = Array.isArray(run?.intel?.sources) ? run.intel.sources : [];
  return sources.some((s) => s && s.status !== "off");
}

/**
 * The run's sessions per pattern (spec 2.3): keys (PATTERNS' attack-type rows in table order, then listed_contact when an
 * intel source was on) and per key its flagged sessions (anomalies whose patterns hold it: results[].patterns, which detect
 * takes from patternMatches over the anomaly's own signals, as run.patterns counts them; listed_contact from the
 * anomaly's triage) and its unflagged ones (results[].patterns; listed_contact: a permitted contact with a usable listed
 * address, results[].intel.o > 0), each {session_id, entity, start, flagged, types, level, score, approved}. approved is
 * what detect recorded (results[].approved), never the approved list as it is now. age: "before_040" (a run in an older
 * format: no assessment levels, no counts), "before_050" (a 0.4.x run: flagged sessions from the stored analyses' patterns,
 * no record of unflagged ones) or null. anomalies_without_pattern counts the anomalies with no attack-type pattern.
 */
export function patternIndex(run) {
  const age = formatOf(run) < FORMAT_VERSION ? "before_040" : run?.patterns ? null : "before_050";
  const intel = age === null && intelOnFor(run);
  const keys = [...Object.keys(PATTERNS).filter((k) => k !== "listed_contact"), ...(intel ? ["listed_contact"] : [])];
  const by = new Map(keys.map((k) => [k, { flagged: [], unflagged: [] }]));
  const out = { age, intel, keys, by, with_pattern: 0, flagged_with: 0, not_flagged: 0, anomalies_without_pattern: age === "before_040" ? null : 0 };
  if (age === "before_040") return out;
  const anomalyById = new Map((run.anomalies || []).map((a) => [a.session_id, a]));
  const triageKeys = (a) => [...new Set((a?.analysis?.attack_assessment?.patterns || []).map((p) => p?.key).filter((k) => typeof k === "string"))];
  for (const r of run.results || []) {
    if (!r || typeof r.session_id !== "string") continue;
    const flagged = Array.isArray(r.types) && r.types.length > 0;
    const a = flagged ? anomalyById.get(r.session_id) : null;
    const own = age ? [] : Array.isArray(r.patterns) ? r.patterns : [];
    let ks;
    if (flagged) {
      const tk = triageKeys(a);
      ks = age ? tk : [...own, ...(tk.includes("listed_contact") ? ["listed_contact"] : [])];
    } else ks = [...own, ...(intel && r.intel?.o > 0 ? ["listed_contact"] : [])];
    ks = [...new Set(ks)].filter((k) => by.has(k));
    if (flagged && !ks.some((k) => k !== "listed_contact")) out.anomalies_without_pattern++;
    if (!ks.length) continue;
    const aa = a?.analysis?.attack_assessment;
    const e = { session_id: r.session_id, entity: typeof r.entity === "string" ? r.entity : "", start: typeof r.start === "number" ? r.start : null,
                flagged, types: flagged ? [...r.types] : [],
                level: flagged ? (typeof aa?.level === "string" ? aa.level : null) : null,
                score: flagged && typeof aa?.score === "number" ? aa.score : null,
                // an unflagged session: what detect recorded; an anomaly: its approved-source annotation (it is still scored)
                approved: flagged ? !!(a?.annotations?.approved_source && !a.annotations.approved_source.expired) : r.approved === true };
    for (const k of ks) by.get(k)[flagged ? "flagged" : "unflagged"].push(e);
  }
  return out;
}

const bySource = (ea, eb) => (ea < eb ? -1 : ea > eb ? 1 : 0);

/**
 * The Patterns library (spec 2.3) from patternIndex: a row per key, in its order, at 0 too: flagged (by level), not_flagged
 * (with hideApproved: without the sessions from approved sources, not_flagged_hidden of them), not_flagged_approved,
 * sources ("{a} flagged" of them), top_sources (at most 3: flagged first, then by sessions, then the address; patternSummary's
 * order); a count the run has no record of is null (age), and so is top_sources for a run in an older format. The totals
 * are the footer's.
 */
export function patternLibrary(index, { hideApproved = true } = {}) {
  const { age } = index;
  let notFlagged = 0, hiddenAll = 0;
  const sessions = new Set(), flaggedWith = new Set();
  const rows = index.keys.map((key) => {
    const { flagged, unflagged } = index.by.get(key);
    const shown = hideApproved ? unflagged.filter((e) => !e.approved) : unflagged;
    const byLevel = Object.fromEntries(PATTERN_LEVELS.map((l) => [l, 0]));
    const srcs = new Map(); // entity -> [flagged sessions, sessions, the highest level of its flagged sessions]
    for (const e of flagged) {
      if (Object.hasOwn(byLevel, e.level)) byLevel[e.level]++;
      const n = srcs.get(e.entity) || [0, 0, null];
      n[0]++; n[1]++;
      if (Object.hasOwn(LEVEL_RANK, e.level) && (n[2] === null || LEVEL_RANK[e.level] > LEVEL_RANK[n[2]])) n[2] = e.level;
      srcs.set(e.entity, n);
      sessions.add(e.session_id); flaggedWith.add(e.session_id);
    }
    for (const e of shown) {
      const n = srcs.get(e.entity) || [0, 0, null];
      n[1]++;
      srcs.set(e.entity, n);
      sessions.add(e.session_id);
    }
    const ranked = [...srcs].sort(([ea, a], [eb, b]) => (a[0] === 0) - (b[0] === 0) || b[1] - a[1] || bySource(ea, eb));
    const approved = unflagged.filter((e) => e.approved).length;
    // the chart's bar: its source IPs by the highest level of their flagged sessions with the pattern, else not flagged
    const sourcesBy = Object.fromEntries([...PATTERN_LEVELS, "not_flagged"].map((l) => [l, 0]));
    for (const [, n] of srcs) sourcesBy[n[0] ? n[2] ?? "unknown" : "not_flagged"]++;
    return {
      key, flagged: age === "before_040" ? null : flagged.length, flagged_by_level: byLevel,
      not_flagged: age ? null : shown.length, not_flagged_hidden: age ? 0 : unflagged.length - shown.length,
      not_flagged_approved: age ? null : approved,
      sources: age ? null : srcs.size, flagged_sources: age === "before_040" ? null : ranked.filter(([, n]) => n[0]).length,
      // none known for a run in an older format (no assessment levels): null, never an empty list ("none")
      top_sources: age === "before_040" ? null : ranked.slice(0, 3).map(([ip, n]) => ({ ip, flagged: n[0], sessions: n[1] })),
      sources_by_level: age ? null : sourcesBy,
    };
  });
  // the sessions (each once) and how many of the unflagged ones were left out
  const unflaggedIds = new Set(), hiddenIds = new Set();
  // (an anomaly's approved flag is its annotation: Hide approved sources leaves out unflagged sessions only)
  for (const key of index.keys) {
    for (const e of index.by.get(key).unflagged) {
      if (hideApproved && e.approved) hiddenIds.add(e.session_id); else unflaggedIds.add(e.session_id);
    }
  }
  notFlagged = unflaggedIds.size; hiddenAll = hiddenIds.size;
  return {
    rows, age, intel: index.intel, hideApproved: !!hideApproved,
    totals: { with_pattern: age ? null : sessions.size, flagged_with: age === "before_040" ? null : flaggedWith.size,
              not_flagged: age ? null : notFlagged, not_flagged_hidden: age ? 0 : hiddenAll, anomalies_without_pattern: index.anomalies_without_pattern },
  };
}

/**
 * One pattern's drill-down list (spec 2.3): its flagged sessions first (level, then score, highest first), then its
 * unflagged ones by start (with hideApproved: without those from approved sources).
 */
export function patternSessions(index, key, { hideApproved = true } = {}) {
  const e = index.by.get(key);
  if (!e) return [];
  const rank = (l) => (Object.hasOwn(LEVEL_RANK, l) ? LEVEL_RANK[l] : -1);
  const tie = (a, b) => (a.start ?? 0) - (b.start ?? 0) || bySource(a.session_id, b.session_id);
  const flagged = [...e.flagged].sort((a, b) => rank(b.level) - rank(a.level) || (b.score ?? -1) - (a.score ?? -1) || tie(a, b));
  const unflagged = (hideApproved ? e.unflagged.filter((x) => !x.approved) : [...e.unflagged]).sort(tie);
  return [...flagged, ...unflagged];
}

/**
 * A drill-down row's first evidence line for the pattern, and why there is none: {evidence, evidence_reason}. An anomaly's
 * comes from its triage (the pattern's own evidence; reason "no_line" when the triage holds none for the pattern). An
 * unflagged session's comes from patternMatches over its live document's signals and features: reason "not_read" when no
 * document was read for it (`read` false: listed_contact, which a listing feeds, not the signals; the session panel's
 * Threat intel section shows it), "not_found" when the document is not stored, "no_match" when the stored document holds
 * no match for the pattern (another browser tab's newer run replaced the live documents).
 */
export function sessionEvidence(e, key, anomaly, doc, { read = true } = {}) {
  const first = (ev) => (Array.isArray(ev) ? ev.find((x) => typeof x === "string" && x) ?? null : null);
  const of = (text, reason) => (text ? { evidence: text, evidence_reason: null } : { evidence: null, evidence_reason: reason });
  if (e.flagged) {
    const p = (anomaly?.analysis?.attack_assessment?.patterns || []).find((x) => x?.key === key);
    return of(first(p?.evidence), "no_line");
  }
  if (!read) return of(null, "not_read");
  if (!doc || typeof doc !== "object") return of(null, "not_found");
  let text = null;
  try { text = Array.isArray(doc.signals) ? first(patternMatches(doc.signals, doc.features || {}).find((m) => m.key === key)?.evidence) : null; } catch { text = null; }
  return of(text, "no_match");
}

/**
 * The Catalogue view (spec 2.3, 3.9): the catalogue rows with, for a row with a signal, this run's sessions carrying it
 * (flagged / not flagged, from results[].signals), and the current Settings value of each threshold it names.
 */
export function patternCatalogue(run, cfg) {
  const counts = new Map();
  for (const r of run?.results || []) {
    const flagged = Array.isArray(r?.types) && r.types.length > 0;
    for (const k of new Set(Array.isArray(r?.signals) ? r.signals : [])) {
      const c = counts.get(k) || { flagged: 0, not_flagged: 0 };
      c[flagged ? "flagged" : "not_flagged"]++;
      counts.set(k, c);
    }
  }
  const rows = CATALOGUE.rows.map((row) => ({
    ...row, thresholds: (row.config || []).map((k) => [k, cfg?.[k] ?? null]),
    run: row.signal ? counts.get(row.signal) || { flagged: 0, not_flagged: 0 } : null,
  }));
  return { rows, pattern_gaps: CATALOGUE.pattern_gaps, routine_patterns: CATALOGUE.routine_patterns };
}

/** Nearest-rank percentiles (q 0.5, 0.9, 0.99) and the maximum of a list of numbers: {p50, p90, p99, max, n}; nulls below 20 values. */
export function percentileStats(values) {
  const v = values.filter(Number.isFinite).sort((a, b) => a - b);
  const n = v.length;
  if (n < 20) return { p50: null, p90: null, p99: null, max: null, n };
  // nearest rank: v[ceil(q·n) − 1]; the tolerance keeps q·n from rounding up past a whole number
  const at = (q) => v[Math.max(0, Math.ceil(q * n - 1e-9) - 1)];
  return { p50: at(0.5), p90: at(0.9), p99: at(0.99), max: v[n - 1], n };
}

/**
 * Percentiles of the baseline documents' measures (PERCENTILE_FEATURES; the blocked share only over sessions of 10 or
 * more flows). Documents without features (imported Python baselines) are skipped; null when none has features.
 */
export function featurePercentiles(docs) {
  const withFeatures = docs.filter((d) => d && d.features && typeof d.features === "object");
  if (!withFeatures.length) return null;
  const out = {};
  for (const k of PERCENTILE_FEATURES) {
    const rows = k === "deny_ratio" ? withFeatures.filter((d) => d.features.flows >= 10) : withFeatures;
    out[k] = percentileStats(rows.map((d) => d.features[k]));
  }
  return out;
}
const PERCENTILES_MAX_DOCS = 20000;
const PYTHON_PERCENTILES_NOTE = "Not available for imported Python baselines: their documents hold no measures. Build the baseline here to see them.";

// The run export's CSV columns (one row per analysed session; the triage columns only for anomalies). patterns: the triage
// pattern names of an anomaly; patterns_not_flagged: the pattern names of an unflagged session (listed, not assessed);
// campaign: the id of the anomaly's campaign in this run (R1, ...); intel: the session's usable threat-intel matches
// ("contacted N · attempted N · listed source", spec 5.1).
export const RUN_CSV_COLUMNS = ["session_id", "entity", "start", "end", "types", "nn_score", "own_history_score", "cluster", "level", "score",
  "attack_label", "patterns", "execution", "execution_reasons", "evidence_quality", "impact", "ai_involvement", "disposition",
  "disposition_note", "signals", "intel", "patterns_not_flagged", "campaign"];

/**
 * The CSV columns of `run`'s export: RUN_CSV_COLUMNS, without patterns_not_flagged for a run that has no pattern data
 * (made before 0.5.0, no run.patterns), as the JSON export leaves its pattern_matches out: an empty cell in that column
 * always means "no pattern", never "not computed" (re-score the run to compute them). Likewise without campaign for a run
 * that has no campaigns (run.campaigns), and without intel for a run that has no threat-intel record (run.intel).
 */
export function runCsvColumns(run) {
  return RUN_CSV_COLUMNS.filter((c) => (c !== "patterns_not_flagged" || run?.patterns) && (c !== "campaign" || run?.campaigns)
    && (c !== "intel" || run?.intel));
}

/**
 * One CSV row of the run export: the result `r`, the triage `a` of its anomaly (null for normal sessions), its
 * disposition `d` and the id of its campaign in the run (`camp`, null for none). A triage from an older version fills
 * only attack_label, with its verdict.
 */
function runCsvRow(r, a, d, camp = null) {
  const five = a?.attack_assessment ? a : null;
  const aa = five?.attack_assessment, ex = five?.execution;
  return {
    session_id: r.session_id, entity: r.entity, start: r.start, end: r.end, types: r.types, nn_score: r.nn_score,
    own_history_score: r.own_history_score, cluster: r.cluster,
    level: aa?.level, score: aa?.score, attack_label: five ? aa.label : a?.verdict,
    patterns: five ? (aa.patterns || []).map((p) => p.name) : null,
    execution: ex?.label, execution_reasons: ex ? (ex.reasons || []).join(" | ") : null,
    evidence_quality: five?.evidence_quality?.rating, impact: five?.impact, ai_involvement: five?.ai_involvement,
    disposition: d?.label, disposition_note: d?.note, signals: r.signals, intel: intelCsvCell(r.intel),
    patterns_not_flagged: !r.types?.length && r.patterns?.length ? r.patterns.map((k) => PATTERNS[k]?.[0] ?? k) : null,
    campaign: camp,
  };
}

// ------------------------------------------------------------------ threat intel of a run (spec 3.3, 3.4, 3.7, 5.1; WP8)
// the shared egress ranges of the built-in table (typed entries inside them are shared); none when the table cannot be read
const egressSafe = () => { try { return egressRanges(); } catch { return []; } };

/**
 * The entries a live file load's contacts are matched with (spec 3.4.2): the built-in list, on or not, and every valid
 * typed entry whatever its weight, so that turning the built-in list on or lowering the minimum weight later needs no new
 * load (the rows of entries that are off are left out when the run is matched, contactsFor). Entries typed after the load
 * were not searched: their addresses are matched in analysed sessions only, and the coverage line says so.
 */
export function loadEntries(cfg) {
  let builtin = [];
  try { builtin = builtinEntries(); } catch { builtin = []; }
  return [...builtin, ...typedEntries(cfg.intel_list, 0, egressSafe()).entries];
}

/** The intel sources and entries of a run with the settings `cfg` (intel.js intelSources): the built-in list when it is on. */
export function intelPrep(cfg) {
  let builtin = null;
  if (cfg.intel_builtin) { try { builtin = builtinEntries(); } catch { builtin = null; } }
  return intelSources(cfg, { builtin, builtinInfo: builtinTableInfo(), egress: egressSafe() });
}

/**
 * The built-in table's IPv4 and IPv6 indicator counts, as Settings shows them beside status.intelTable (spec 2.11):
 * {ipv4, ipv6}, or null when the bundled copy cannot be decoded.
 */
let tableVersions;
export function intelTableVersions() {
  if (tableVersions === undefined) {
    try {
      const t = builtinTable(), ipv6 = t.indicators.filter((i) => i.version === 6).length;
      tableVersions = Object.freeze({ ipv4: t.indicators.length - ipv6, ipv6 });
    } catch { tableVersions = null; }
  }
  return tableVersions;
}

/**
 * A load's contacts as kept with a dataset and stored with a run (run_intel.load): {status, reason, truncated, not_searched,
 * scope}; a Splunk load's also {left_out {not_narrowable, too_long} (the entries its search left out, per reason), search
 * {mode, seconds, events, sid}} (WP9).
 */
const loadMeta = (c) => {
  const lo = leftOutOf(c);
  return { status: c.status, reason: c.reason ?? null, truncated: [...(c.truncated || [])], not_searched: { ...(c.not_searched || {}) },
           scope: c.scope ?? null, ...(Object.keys(lo).length ? { left_out: lo } : {}),
           ...(c.search && typeof c.search === "object" ? { search: { ...c.search } } : {}) };
};
/** Why a Splunk load's contacts search leaves an entry out (spec 3.4.1): not narrowable in its data source, or too long. */
export const LEFT_OUT_REASONS = Object.freeze(["not_narrowable", "too_long"]);
/**
 * The entries a load's contacts search left out, per reason ({not_narrowable: [...], too_long: [...]}, keys with entries
 * only). A list without reasons (a 0.5.0 development build stored one) counts as not narrowable.
 */
function leftOutOf(c) {
  const lo = c?.left_out, out = {};
  if (Array.isArray(lo)) { if (lo.length) out.not_narrowable = lo.filter((e) => typeof e === "string"); return out; }
  if (!lo || typeof lo !== "object") return out;
  for (const k of LEFT_OUT_REASONS) {
    const xs = Array.isArray(lo[k]) ? lo[k].filter((e) => typeof e === "string") : [];
    if (xs.length) out[k] = xs;
  }
  return out;
}
/**
 * What the Data tab shows of a Splunk load's contacts (spec 2.10; WP9): {status, reason, rows (count), searched (count),
 * not_searched, truncated, seconds, events, messages (at most 3)}.
 */
export function contactsSummary(c) {
  return { status: c.status, reason: c.reason ?? null, rows: Array.isArray(c.rows) ? c.rows.length : 0,
           searched: Array.isArray(c.searched) ? c.searched.length : 0, not_searched: { ...(c.not_searched || {}) }, truncated: [...(c.truncated || [])],
           seconds: c.search?.seconds ?? null, events: c.search?.events ?? null, messages: (c.messages || []).slice(0, 3) };
}
/** Contacts of no load: status "none" and why (no_flows: session files; not_stored: a run stored without them; ...). */
export const noContacts = (reason) => ({ status: "none", reason, rows: [], truncated: [], searched: [], not_searched: {}, scope: null });

/**
 * The contacts a run's intel is matched with (runIntel's `contacts` and `contactsNote`), from the load's (or, on a
 * re-score, those stored with the run): the rows whose listed side an entry that is on lists, as the CLI's, which searches
 * with those entries only; `searched` narrowed to them. Entries that are on and were not searched (typed after the load)
 * are counted in not_searched.after_load, and an "ok" search becomes "partial" (reason not_searched): their addresses
 * are matched in analysed sessions only. Entries a Splunk load's search left out on purpose (not narrowable, too long;
 * spec 3.4.1) are counted per reason, only while they are on, and leave the status as it is: left_out_v names their IP
 * versions, whose addresses alone are matched in analysed sessions only (contactsCoverage). A load without contacts gives
 * {contacts: null, note: {reason}}.
 */
export function contactsFor(load, prep) {
  if (!load || load.status === "none" || !Array.isArray(load.rows)) return { contacts: null, note: { reason: load?.reason || "no_flows" } };
  const m = new Matcher(prep.entries);
  const rows = load.rows.filter((r) => m.refs(r.dir === "out" ? r.dst : r.src).length > 0);
  const on = new Set(prep.entries.map((e) => e.entry)), searched = new Set(load.searched || []);
  const c = { ...loadMeta(load), rows, searched: [...searched].filter((e) => on.has(e)).sort(cmpStr) };
  // a load a 0.5.0 development build made partial for its left-out entries alone covers the whole load for the rest
  if (c.status === "partial" && c.reason === "not_searched") { c.status = "ok"; c.reason = null; }
  // the entries the search left out, counted while they are on (an entry turned off or deleted since is not named)
  const lo = leftOutOf(load), left = new Set(), leftOn = {};
  for (const k of LEFT_OUT_REASONS) {
    delete c.not_searched[k];
    for (const e of lo[k] || []) left.add(e);
    const xs = (lo[k] || []).filter((e) => on.has(e));
    if (xs.length) { c.not_searched[k] = xs.length; leftOn[k] = xs; }
  }
  if (Object.keys(leftOn).length) c.left_out = leftOn; else delete c.left_out;
  c.left_out_v = [4, 6].filter((v) => Object.values(leftOn).some((xs) => xs.some((e) => (e.includes(":") ? 6 : 4) === v)));
  // entries on and not searched for another reason were added after the load
  const missing = [...on].filter((e) => !searched.has(e) && !left.has(e)).length;
  if (missing) {
    c.not_searched.after_load = missing;
    if (c.status === "ok") { c.status = "partial"; c.reason = "not_searched"; }
  }
  return { contacts: c, note: null };
}

/**
 * The stored hits (run.intel.hits) with what the views show of them (threats.js addressRows reads these): range (listed
 * by ranges only), shared (its exact entries are all shared egress addresses) and service (the pair's service with the
 * most flows, in the analysed sessions and the contact rows). Changes `intel` in place.
 */
export function enrichHits(intel, aggs, contacts) {
  const listed = intel.listed || {}, refs = intel.refs || [];
  const keys = new Set(intel.hits.map((h) => `${h.addr}|${h.peer}|${h.dir}`)), tallies = new Map();
  const memo = new Map();
  const canon = (s) => { let c = memo.get(s); if (c === undefined) { c = canonAddr(s) ?? s; memo.set(s, c); } return c; };
  const tally = (k, service, flows) => {
    if (!keys.has(k)) return;
    if (!tallies.has(k)) tallies.set(k, new Map());
    const t = tallies.get(k);
    t.set(service, (t.get(service) || 0) + (Number(flows) || 0));
  };
  for (const a of aggs) {
    const ent = canon(a.entity);
    for (const e of a.edges) {
      const d = canon(e.dst);
      tally(`${d}|${ent}|out`, e.service, e.flows);
      tally(`${ent}|${d}|in`, e.service, e.flows);
    }
  }
  for (const r of contacts?.rows || []) {
    if (r.dir === "out") tally(`${r.dst}|${r.src}|out`, r.service, r.flows);
    else tally(`${r.src}|${r.dst}|in`, r.service, r.flows);
  }
  for (const h of intel.hits) {
    const rs = (listed[h.addr] || []).map((i) => refs[i]).filter(Boolean), exact = rs.filter((r) => r.kind === "exact");
    h.range = rs.length > 0 && !exact.length;
    h.shared = exact.length > 0 && exact.every((r) => r.shared === true);
    const t = tallies.get(`${h.addr}|${h.peer}|${h.dir}`);
    if (t?.size) h.service = [...t].sort((x, y) => y[1] - x[1] || cmpStr(x[0], y[0]))[0][0];
  }
  return intel;
}

const GREY_ORDER = ["shared", "common", "ignored", "range"];
/**
 * What the Anomalies table shows of a session's threat-intel matches (spec 2.5): {listed: true, address, label, key} for a
 * usable match (the first, and its first usable entry), else {listed: false, address, notes} with why none is usable
 * (shared, common, ignored, range); null without a match.
 */
export function listedChip(matches) {
  if (!Array.isArray(matches) || !matches.length) return null;
  const u = matches.find((m) => m?.usable);
  if (u) {
    const ref = (u.refs || []).find((r) => r.kind === "exact" && !r.shared && !r.ignored) || (u.refs || [])[0] || {};
    return { listed: true, address: u.address, label: ref.label ?? "", key: ref.key ?? "" };
  }
  const notes = new Set();
  for (const m of matches) {
    if (m.common) notes.add("common");
    if (m.ignored) notes.add("ignored");
    const exact = (m.refs || []).filter((r) => r.kind === "exact");
    if (!exact.length) notes.add("range");
    else if (exact.every((r) => r.shared)) notes.add("shared");
  }
  return { listed: false, address: matches[0].address, notes: GREY_ORDER.filter((k) => notes.has(k)) };
}

const SESSION_INTEL_LINES = 16;
const ROLE_RANK = { source: 0, contacted: 1, attempted: 2 };
const ignoreActive = (ig, day) => !!ig && !(ig.expires && day !== null && day > ig.expires);
/**
 * The session panel's Threat intel section (spec 2.6): a session's matches, computed from its edges (`agg`, run_aggs) and
 * run.intel's listed addresses and their entries, for flagged and unflagged sessions alike: {lines (at most 16, usable
 * first, then source, contacted, attempted, flows, address), more, sources (the labels of the sources that were on)}, or
 * {reason} ("off": every source off; "before_050": a run made before 0.5.0). Each line: {address, role, outcome
 * (permitted/attempted), flows, blocked, sent, rcvd, first, last, services (top 5), refs (with ignored on the session's
 * day), usable, common (baseline and run source IPs), ignored, shared, range}.
 */
export function sessionIntel(run, agg) {
  const intel = run?.intel;
  if (!intel || typeof intel !== "object") return { reason: "before_050" };
  const sources = (Array.isArray(intel.sources) ? intel.sources : []).filter((x) => x && x.status !== "off");
  if (intel.status === "off" || !sources.length) return { reason: "off" };
  const listed = intel.listed && typeof intel.listed === "object" ? intel.listed : {}, refs = Array.isArray(intel.refs) ? intel.refs : [];
  const common = intel.common && typeof intel.common === "object" ? intel.common : {};
  const day = utcDay(agg.start), memo = new Map();
  const canon = (s) => { let c = memo.get(s); if (c === undefined) { c = canonAddr(s); memo.set(s, c); } return c; };
  const isListed = (x) => x !== null && Object.hasOwn(listed, x) && Array.isArray(listed[x]);
  const groups = new Map();
  const groupOf = (addr, role) => {
    const k = `${role === "source" ? "s" : "d"}|${addr}`;
    if (!groups.has(k)) groups.set(k, { address: addr, source: role === "source", flows: 0, blocked: 0, sent: 0, rcvd: 0, first: null, last: null, services: new Map() });
    return groups.get(k);
  };
  const add = (g, e) => {
    const fl = Number(e.flows) || 0;
    g.flows += fl; g.blocked += Number(e.blocked) || 0; g.sent += Number(e.sent) || 0; g.rcvd += Number(e.rcvd) || 0;
    if (Number.isFinite(e.first) && (g.first === null || e.first < g.first)) g.first = e.first;
    if (Number.isFinite(e.last) && (g.last === null || e.last > g.last)) g.last = e.last;
    g.services.set(e.service, (g.services.get(e.service) || 0) + fl);
  };
  const ent = canon(agg.entity);
  for (const e of agg.edges || []) {
    if (isListed(ent)) add(groupOf(ent, "source"), e);
    const d = canon(e.dst);
    if (isListed(d)) add(groupOf(d, "dst"), e);
  }
  const lines = [...groups.values()].map((g) => {
    const rs = listed[g.address].map((i) => refs[i]).filter(Boolean).map((r) => ({ ...r, ignored: ignoreActive(r.ignore, day) }));
    const isCommon = Object.hasOwn(common, g.address), exact = rs.filter((r) => r.kind === "exact");
    const usable = !isCommon && exact.some((r) => !r.shared && !r.ignored);
    const role = g.source ? "source" : g.flows > g.blocked ? "contacted" : "attempted";
    return { address: g.address, role, outcome: g.flows > g.blocked ? "permitted" : "attempted", flows: g.flows, blocked: g.blocked, sent: g.sent,
             rcvd: g.rcvd, first: g.source ? agg.start : g.first, last: g.source ? agg.end : g.last,
             services: [...g.services].sort((x, y) => y[1] - x[1] || cmpStr(x[0], y[0])).slice(0, 5).map(([sv]) => sv),
             refs: rs, usable, common: isCommon ? common[g.address] : null, ignored: rs.some((r) => r.ignored),
             shared: exact.length > 0 && exact.every((r) => r.shared === true), range: rs.length > 0 && !exact.length };
  });
  lines.sort((x, y) => Number(y.usable) - Number(x.usable) || ROLE_RANK[x.role] - ROLE_RANK[y.role] || y.flows - x.flows || addrCompare(x.address, y.address));
  return { lines: lines.slice(0, SESSION_INTEL_LINES), more: Math.max(0, lines.length - SESSION_INTEL_LINES), sources: sources.map((x) => x.label) };
}

/**
 * The run's listed-address view for the Destinations Intel column and the graph's ring (spec 2.8, 2.9): {on, reason,
 * coverage, state(addr)} where state gives {state: "listed" (a usable permitted contact), "listed_blocked" (usable, attempted
 * only), "grey" (listed, not usable: notes), "not_listed"}, with the first entry's label and key. Off or a run made before
 * 0.5.0: {on: false, reason}.
 */
export function intelView(run) {
  const intel = run?.intel;
  if (!intel || typeof intel !== "object") return { on: false, reason: "before_050", state: () => null };
  const sources = (Array.isArray(intel.sources) ? intel.sources : []).filter((x) => x && x.status !== "off");
  if (intel.status === "off" || !sources.length) return { on: false, reason: "off", state: () => null };
  const listed = intel.listed && typeof intel.listed === "object" ? intel.listed : {}, refs = Array.isArray(intel.refs) ? intel.refs : [];
  const common = intel.common && typeof intel.common === "object" ? intel.common : {};
  const byAddr = new Map();
  for (const h of Array.isArray(intel.hits) ? intel.hits : []) {
    if (!h || typeof h.addr !== "string") continue;
    const x = byAddr.get(h.addr) || { permitted: false, attempted: false, notes: new Set() };
    if (h.usable) { if (h.outcome === "permitted") x.permitted = true; else x.attempted = true; }
    for (const k of GREY_ORDER) if (h[k]) x.notes.add(k);
    byAddr.set(h.addr, x);
  }
  const memo = new Map();
  const state = (raw) => {
    if (memo.has(raw)) return memo.get(raw);
    const addr = canonAddr(raw);
    let out = { state: "not_listed" };
    if (addr !== null && Object.hasOwn(listed, addr) && Array.isArray(listed[addr])) {
      const rs = listed[addr].map((i) => refs[i]).filter(Boolean), x = byAddr.get(addr);
      const ref = rs.find((r) => r.kind === "exact" && !r.shared) || rs[0] || {};
      const notes = new Set(x ? x.notes : []);
      if (Object.hasOwn(common, addr)) notes.add("common");
      if (rs.length && !rs.some((r) => r.kind === "exact")) notes.add("range");
      out = { state: x?.permitted ? "listed" : x?.attempted ? "listed_blocked" : "grey", label: ref.label ?? "", key: ref.key ?? "",
              notes: GREY_ORDER.filter((k) => notes.has(k)), common: Object.hasOwn(common, addr) ? common[addr][0] : null };
    }
    memo.set(raw, out);
    return out;
  };
  return { on: true, reason: null, coverage: intel.contacts?.status === "ok" ? "whole_load" : "analysed", state };
}

/**
 * What a hit shows of its listing (spec 2.2: the panel's hit line): the entries that list its address ({label, key, kind,
 * shared, weight, confidence}, the run's refs), the first usable one's label, key, confidence and weight, and the common
 * address's baseline source IPs; {} for an address the run does not list.
 */
export function hitRefs(run, addr) {
  const intel = run?.intel, listed = intel?.listed;
  if (!listed || typeof listed !== "object" || !Object.hasOwn(listed, addr) || !Array.isArray(listed[addr])) return {};
  const refs = listed[addr].map((i) => intel.refs?.[i]).filter(Boolean)
    .map((r) => ({ label: r.label, key: r.key, kind: r.kind, shared: r.shared === true, weight: r.weight ?? null, confidence: r.confidence }));
  const first = refs.find((r) => r.kind === "exact" && !r.shared) || refs[0] || {};
  const common = intel.common && Object.hasOwn(intel.common, addr) ? intel.common[addr][0] : null;
  return { refs, label: first.label ?? "", key: first.key ?? "", confidence: first.confidence ?? null, weight: first.weight ?? null, common_sources: common };
}

/**
 * The source table's Intel cell (spec 2.2, 3.10) from a source IP's hits: up to 3 listed addresses ({addr, dir, usable,
 * outcome, label, key, notes}) usable first, how many more, and the notes of the listings that are not usable (shared,
 * common: {n} hosts, ignored, range).
 */
export function intelCellOf(run, hits) {
  const byAddr = new Map();
  for (const h of hits || []) {
    const x = byAddr.get(h.addr) || { addr: h.addr, dir: h.dir, usable: false, permitted: false, notes: new Set() };
    if (h.usable) { x.usable = true; if (h.outcome === "permitted") x.permitted = true; }
    for (const k of GREY_ORDER) if (h[k]) x.notes.add(k);
    byAddr.set(h.addr, x);
  }
  const all = [...byAddr.values()].sort((x, y) => Number(y.usable) - Number(x.usable) || Number(y.permitted) - Number(x.permitted) || addrCompare(x.addr, y.addr));
  const common = run?.intel?.common || {};
  const notes = new Set();
  for (const x of all) if (!x.usable) for (const k of x.notes) notes.add(k);
  const commonHosts = all.filter((x) => !x.usable && x.notes.has("common")).map((x) => (Object.hasOwn(common, x.addr) ? common[x.addr][0] : null))
    .filter((n) => Number.isFinite(n));
  return {
    listed: all.slice(0, 3).map((x) => {
      const r = hitRefs(run, x.addr);
      return { addr: x.addr, dir: x.dir, usable: x.usable, outcome: x.permitted ? "permitted" : "attempted", label: r.label ?? "", key: r.key ?? "",
               notes: GREY_ORDER.filter((k) => x.notes.has(k)) };
    }),
    more: Math.max(0, all.length - 3), notes: GREY_ORDER.filter((k) => notes.has(k)), common_hosts: commonHosts.length ? Math.max(...commonHosts) : null,
  };
}

/**
 * The contact-only peers of a run's intel (spec 3.4): the peers of its outbound hits that are no analysed source IP, compared
 * canonically (the hits' peers are canonical, the sessions' entities as logged), in hit order; the rows Threat IPs makes
 * of them (threats.js threatRollup) get a run.source_baseline record too (spec 3.11). None without intel.
 */
export function contactOnlyPeers(intel, aggs) {
  const hits = Array.isArray(intel?.hits) ? intel.hits : [];
  if (!hits.length) return [];
  const entities = new Set();
  for (const a of aggs) entities.add(canonAddr(a.entity) ?? a.entity);
  const out = new Set();
  for (const h of hits) if (h?.dir === "out" && typeof h.peer === "string" && !entities.has(h.peer)) out.add(h.peer);
  return [...out];
}

/** The run CSV's intel cell (spec 5.1): "contacted N · attempted N · listed source" from results[].intel, or empty. */
export function intelCsvCell(x) {
  if (!x || typeof x !== "object") return null;
  const parts = [x.o > 0 && `contacted ${x.o}`, x.t > 0 && `attempted ${x.t}`, x.s > 0 && "listed source"].filter(Boolean);
  return parts.length ? parts.join(" · ") : null;
}

/**
 * The stored contacts of a run (IndexedDB value run_intel, spec 5.1), as init reads them: only those stored with this run
 * (their `at` is the run's: a run another version stored keeps none) and of the shape written here; else null.
 */
export function cleanRunIntel(v, run) {
  if (!v || typeof v !== "object" || !run || v.at !== run.at) return null;
  if (!Array.isArray(v.contacts) || !Array.isArray(v.searched) || !v.load || typeof v.load !== "object" || typeof v.load.status !== "string") return null;
  if (v.contacts.some((r) => !r || typeof r !== "object" || typeof r.src !== "string" || typeof r.dst !== "string")) return null;
  return v;
}

// ------------------------------------------------------------------ campaigns in a run (spec 2.4, 3.14)
const CAMPAIGN_LANES = 30; // the timeline's lanes: the first campaigns of the list order; a campaign's detail: its source IPs
const DISPO_ORDER = ["true_positive", "false_positive", "expected", "unknown"];
const levelRank = (x) => (Object.hasOwn(LEVEL_RANK, x) ? LEVEL_RANK[x] : -1);
const idNumber = (id) => Number(String(id).replace(/^[A-Z]+/, "")) || 0;

/**
 * Which version made a run, for the Campaigns tab: "before_040" (an older format), "before_050" (no run.campaigns: made
 * before 0.5.0; re-score it), else null.
 */
export function campaignAge(run) {
  if (formatOf(run) < FORMAT_VERSION) return "before_040";
  return run?.campaigns && Array.isArray(run.campaigns.campaigns) ? null : "before_050";
}

/**
 * The Campaigns tab's list of a run ("This run"; spec 2.4), in the default order: max level, source IPs, last day (each
 * descending), id (numeric); campaigns whose every session is reviewed as expected or false positive are dimmed and last.
 * Each row: {id, max_level, max_score, sources (addresses), sessions, days, first_day, last_day, patterns, linked_by
 * (words), intel {keys, reason}, reviewed {true_positive, false_positive, expected, unknown, not_reviewed}, dimmed,
 * cluster_only, routine_only}. `dispositions`: {session_id: {label}}.
 */
export function campaignRows(run, dispositions = {}) {
  const intelOn = intelOnFor(run);
  const rows = (run?.campaigns?.campaigns || []).map((c) => {
    const reviewed = { true_positive: 0, false_positive: 0, expected: 0, unknown: 0, not_reviewed: 0 };
    for (const sid of c.sids) {
      const label = Object.hasOwn(dispositions, sid) ? dispositions[sid]?.label : null;
      if (DISPO_ORDER.includes(label)) reviewed[label]++; else reviewed.not_reviewed++;
    }
    return {
      id: c.id, max_level: c.max_level, max_score: c.max_score, sources: [...c.sources], sessions: c.sids.length,
      days: [...c.days], first_day: c.days[0] ?? null, last_day: c.days.at(-1) ?? null, first: c.first, last: c.last,
      patterns: [...c.patterns], linked_by: linkedBy(c),
      intel: intelOn ? { keys: [...c.intel], reason: null } : { keys: [], reason: "off" },
      reviewed, dimmed: c.sids.length > 0 && reviewed.expected + reviewed.false_positive === c.sids.length,
      cluster_only: c.cluster_only === true, routine_only: routineOnly(c),
    };
  });
  return rows.sort(campaignOrder);
}

/** The default order of campaign rows (campaignRows). */
export function campaignOrder(a, b) {
  return (a.dimmed - b.dimmed) || levelRank(b.max_level) - levelRank(a.max_level) || b.sources.length - a.sources.length
    || (a.last_day < b.last_day ? 1 : a.last_day > b.last_day ? -1 : 0) || idNumber(a.id) - idNumber(b.id);
}

/**
 * The time buckets of a run's timeline: the run's window [first session start, last session end] in hours when it lies on
 * at most two UTC days (as the Threat IPs series, spec 3.12), else in UTC days. {unit, buckets: [bucket start, ...]}.
 */
export function campaignBuckets(run) {
  let from = Infinity, to = -Infinity;
  for (const r of run?.results || []) {
    if (typeof r.start === "number") from = Math.min(from, r.start);
    const end = typeof r.end === "number" ? r.end : r.start;
    if (typeof end === "number") to = Math.max(to, end);
  }
  if (!Number.isFinite(from)) return { unit: 3600, buckets: [] };
  const unit = Math.floor(to / 86400) - Math.floor(from / 86400) <= 1 ? 3600 : 86400;
  const buckets = [];
  for (let b = Math.floor(from / unit); b <= Math.floor(to / unit); b++) buckets.push(b * unit);
  return { unit, buckets };
}

/** The sessions of the run per source IP: [[start, end], ...]. */
function sessionsBySource(run) {
  const out = new Map();
  for (const r of run?.results || []) {
    if (typeof r.entity !== "string" || typeof r.start !== "number") continue;
    if (!out.has(r.entity)) out.set(r.entity, []);
    out.get(r.entity).push([r.start, typeof r.end === "number" ? r.end : r.start]);
  }
  return out;
}

/**
 * One timeline lane: per bucket a cell {t, state, n}. state "flagged" (n of the given flagged sessions, the campaign's
 * members, touch it), "analysed" (a session of the source IPs touches it, none of the campaign's: n 0; it may be a flagged
 * session that is in no campaign or in another one) or "none" (no analysed session of those source IPs touches it: shown
 * "–"). A session touches a bucket when [start, end] meets [t, t + unit).
 */
function laneCells(buckets, unit, flagged, sources, bySource) {
  const touches = ([s, e], t) => s < t + unit && e >= t;
  return buckets.map((t) => {
    const n = flagged.filter((x) => touches(x, t)).length;
    if (n) return { t, state: "flagged", n };
    const seen = sources.some((ip) => (bySource.get(ip) || []).some((x) => touches(x, t)));
    return { t, state: seen ? "analysed" : "none", n: seen ? 0 : null };
  });
}

/**
 * The run's timeline (spec 2.4, "This run"): lanes for the first 30 campaigns of `rows` (the list order), cells by
 * laneCells. {unit, buckets, lanes: [{id, cells}], more (campaigns beyond the lanes)}.
 */
export function campaignTimeline(run, rows) {
  const { unit, buckets } = campaignBuckets(run);
  const bySource = sessionsBySource(run);
  const byId = new Map((run?.campaigns?.campaigns || []).map((c) => [c.id, c]));
  const entryBySid = new Map((run?.campaigns?.entries || []).map((e) => [e.sid, e]));
  const lanes = rows.slice(0, CAMPAIGN_LANES).map((row) => {
    const c = byId.get(row.id);
    const flagged = c.sids.map((sid) => entryBySid.get(sid)).filter(Boolean).map((e) => [e.start, e.end]);
    return { id: row.id, cells: laneCells(buckets, unit, flagged, c.sources, bySource) };
  });
  return { unit, buckets, lanes, more: Math.max(0, rows.length - CAMPAIGN_LANES) };
}

/** a.b.c of an IPv4 address (its /24), else null. */
const slash24 = (ip) => (parseIP(ip)?.v === 4 ? ip.trim().split(".").slice(0, 3).join(".") : null);

/**
 * A campaign's detail card (spec 2.4): its sentence's numbers, member lanes (one per source IP, laneCells: at most 30, as
 * the run's timeline, the source IPs with the most member sessions first, then by address; lanes_more counts the others,
 * whose sessions the member sessions still list), member sessions, addresses (every indicative address of its members,
 * with the source IPs whose sessions hold it, shared ones first, and "same /24 as" notes: shown, never a link), why linked
 * (each link with its two sessions' source IPs, in words), concurrency (the most source IPs with a member session in one
 * hour) and the run's approved sessions left out.
 */
export function campaignDetail(run, id, dispositions = {}) {
  const c = (run?.campaigns?.campaigns || []).find((x) => x.id === id);
  if (!c) return null;
  const entryBySid = new Map((run.campaigns.entries || []).map((e) => [e.sid, e]));
  const members = c.sids.map((sid) => entryBySid.get(sid)).filter(Boolean);
  const { unit, buckets } = campaignBuckets(run);
  const bySource = sessionsBySource(run);
  const ofSource = new Map(c.sources.map((ip) => [ip, []]));
  for (const m of members) ofSource.get(m.entity)?.push([m.start, m.end]);
  const laneIps = [...c.sources].sort((x, y) => ofSource.get(y).length - ofSource.get(x).length || addrCompare(x, y)).slice(0, CAMPAIGN_LANES);
  const lanes = laneIps.map((ip) => ({ ip, cells: laneCells(buckets, unit, ofSource.get(ip), [ip], bySource) }));
  const sessions = members.map((m) => ({
    session_id: m.sid, day: m.day, entity: m.entity, start: m.start, end: m.end, level: m.level, score: m.score,
    patterns: [...m.patterns], types: [...m.types], cluster: m.cluster,
    disposition: Object.hasOwn(dispositions, m.sid) ? dispositions[m.sid]?.label ?? null : null,
  }));
  const holders = new Map();
  for (const m of members) {
    for (const d of m.dsts) {
      if (!holders.has(d)) holders.set(d, new Set());
      holders.get(d).add(m.entity);
    }
  }
  const shared = new Set(c.dsts);
  const addrs = [...holders.keys()].sort((x, y) => (shared.has(y) - shared.has(x)) || holders.get(y).size - holders.get(x).size || addrCompare(x, y));
  const addresses = addrs.map((d) => {
    const net = slash24(d);
    return { address: d, shared: shared.has(d), sources: [...holders.get(d)].sort(addrCompare),
             same24: net ? addrs.filter((o) => o !== d && slash24(o) === net) : [] };
  });
  const entityOf = (sid) => entryBySid.get(sid)?.entity ?? sid.split("@")[0];
  const links = c.links.map((l) => ({ ...l, a_entity: entityOf(l.a), b_entity: entityOf(l.b), words: linkWords(l) }));
  // concurrency: the hour with the most source IPs that have a member session in it
  const perHour = new Map();
  for (const m of members) {
    for (let h = Math.floor(m.start / 3600); h <= Math.floor(m.end / 3600); h++) {
      if (!perHour.has(h)) perHour.set(h, new Set());
      perHour.get(h).add(m.entity);
    }
  }
  let concurrency = null;
  for (const [h, set] of [...perHour].sort((x, y) => x[0] - y[0])) {
    if (!concurrency || set.size > concurrency.sources) concurrency = { sources: set.size, hour: h * 3600 };
  }
  return {
    id: c.id, sessions_n: members.length, sources: [...c.sources], days: [...c.days], first: c.first, last: c.last,
    first_day: c.days[0] ?? null, last_day: c.days.at(-1) ?? null, max_level: c.max_level, max_score: c.max_score,
    patterns: [...c.patterns], linked_by: linkedBy(c), cluster_only: c.cluster_only === true, routine_only: routineOnly(c),
    intel: intelOnFor(run) ? { keys: [...c.intel], reason: null } : { keys: [], reason: "off" },
    unit, buckets, lanes, lanes_more: c.sources.length - lanes.length, sessions, addresses, links, concurrency,
    approved_left_out: run.campaigns.approved_left_out || 0,
  };
}

// ------------------------------------------------------------------ campaign history (spec 2.4, 3.15)
// The IndexedDB value campaign_history: the flagged sessions of each analysis (linkHistory, written after the run commit
// while Settings → Campaigns keeps it), read only on detect, on a settings save and by the campaigns RPC (never at init).
const HISTORY = "campaign_history";
const RELINK_KEYS = ["approved_sources", "campaign_similarity", "campaign_history_days"];
/** A stored history a newer version wrote (historyNewer): neither read nor written over; the Campaigns header says so. */
export const HISTORY_NEWER = "campaign history written by a newer FortiPrint version; not changed";

/**
 * Where a run's sessions came from (3.15.1): a live Splunk load "splunk:{mode}:{sha256(base search, or data model name +
 * filter)[:12]}", a file load "files" (the run's own source_key when it records one).
 */
export function historySourceKey(source) {
  if (typeof source?.source_key === "string" && source.source_key) return source.source_key;
  if (source?.kind === "splunk") {
    const mode = source.mode || "raw";
    return `splunk:${mode}:${sha12(mode === "raw" ? String(source.baseSearch ?? "") : `${source.dataModel ?? ""}${source.dmFilter ?? ""}`)}`;
  }
  return "files";
}

/**
 * The run's row for linkHistory (3.15.1): its key, source key, range [from, to) (the load's resolved range when the run
 * records one, else its first session start to its last session end), the source IP filter of a Splunk load, the basis
 * (the baseline's built_at, FORMAT_VERSION and the fingerprint settings), the source IPs analysed and their UTC days.
 */
export function historyRunMeta(run, cfg, baselineInfo) {
  const sk = historySourceKey(run?.source);
  let from = Infinity, to = -Infinity;
  const sessions = [];
  for (const r of run?.results || []) {
    if (typeof r.entity !== "string" || typeof r.start !== "number") continue;
    const end = typeof r.end === "number" ? r.end : r.start;
    from = Math.min(from, r.start);
    to = Math.max(to, end);
    sessions.push([r.entity, r.start, end]);
  }
  const range = run?.source?.range;
  if (Array.isArray(range) && range.length === 2 && range.every(Number.isFinite)) [from, to] = range;
  if (!Number.isFinite(from)) from = to = 0;
  const filter = Array.isArray(run?.source?.sourceIps) && run.source.sourceIps.length ? [...run.source.sourceIps] : null;
  return { key: runKey(sk, from, to, filter), source_key: sk, from, to, at: run?.at ?? null, basis: basisOf(baselineInfo?.built_at, cfg),
           source_filter: filter, sources_analysed: new Set(sessions.map((s) => s[0])).size, analysed: analysedDays(sessions) };
}

/**
 * "looks scheduled" (3.15.5): one source IP, members on at least 3 UTC days, every start within 30 minutes of one time of
 * day (UTC): the start times of day fit in an hour, also across midnight.
 */
export function looksScheduled(members) {
  if (new Set(members.map((m) => m.entity)).size !== 1 || new Set(members.map((m) => m.day)).size < 3) return false;
  const tod = [...new Set(members.map((m) => ((Math.floor(m.start) % 86400) + 86400) % 86400))].sort((a, b) => a - b);
  // the widest gap between neighbouring times (around the clock): the rest of the day is what the times span
  let gap = tod[0] + 86400 - tod.at(-1);
  for (let i = 1; i < tod.length; i++) gap = Math.max(gap, tod[i] - tod[i - 1]);
  return 86400 - gap <= 3600;
}

/** The days a baseline rebuild shows on the timeline: a run whose basis differs from the one before it of its source key. */
export function historyRebuilds(h) {
  const last = new Map(), days = new Set();
  for (const r of [...h.runs].sort((x, y) => x.from - y.from || x.to - y.to || (x.key < y.key ? -1 : x.key > y.key ? 1 : 0))) {
    if (last.has(r.source_key) && last.get(r.source_key) !== r.basis) days.add(utcDay(r.from));
    last.set(r.source_key, r.basis);
  }
  return [...days].sort();
}

/** The UTC days of the history as the timeline's buckets (epoch seconds of each day's start). */
const dayBuckets = (h) => historyDays(h).map((d) => Date.parse(`${d}T00:00:00Z`) / 1000);

/**
 * The Campaigns tab's list across days (spec 2.4): the history's campaigns (historyCampaigns) as campaignRows' rows, with
 * linked_by in the history's words and the badges "looks scheduled" and "new in this run" (every member a session of the
 * run of `runKey`). `dispositions`: {session_id: {label}}.
 */
export function historyRows(h, camps, { runKey: rk = null, intelOn = false, dispositions = {} } = {}) {
  const bySid = new Map(h.entries.map((e) => [e.sid, e]));
  return camps.map((c) => {
    const members = c.sids.map((s) => bySid.get(s)).filter(Boolean);
    const reviewed = { true_positive: 0, false_positive: 0, expected: 0, unknown: 0, not_reviewed: 0 };
    for (const sid of c.sids) {
      const label = Object.hasOwn(dispositions, sid) ? dispositions[sid]?.label : null;
      if (DISPO_ORDER.includes(label)) reviewed[label]++; else reviewed.not_reviewed++;
    }
    return {
      id: c.id, max_level: c.max_level, max_score: c.max_score, sources: [...c.sources], sessions: c.sids.length,
      days: [...c.days], first_day: c.days[0] ?? null, last_day: c.days.at(-1) ?? null, first: c.first, last: c.last,
      patterns: [...c.patterns], linked_by: historyLinkedBy(c),
      intel: intelOn ? { keys: [...c.intel], reason: null } : { keys: [], reason: "off" },
      reviewed, dimmed: c.sids.length > 0 && reviewed.expected + reviewed.false_positive === c.sids.length,
      cluster_only: c.cluster_only === true, routine_only: routineOnly(c), scheduled: looksScheduled(members),
      new_in_run: rk !== null && members.length > 0 && members.every((m) => m.run === rk),
    };
  }).sort(campaignOrder);
}

/** The UTC days each source key's run rows cover, each with its selection (the source IPs it analysed): {sk: [{days, sel}]}. */
function runCover(h) {
  const out = new Map();
  for (const r of h.runs || []) {
    if (!out.has(r.source_key)) out.set(r.source_key, []);
    out.get(r.source_key).push({ days: new Set(runDays(r)), sel: sourceSelector(r.source_filter) });
  }
  return out;
}

/**
 * Per UTC day of the history, a lane's cell (laneCells' states): flagged from the members, analysed from `seen`, else
 * "unrecorded" or "none". `seen` keeps a source IP's analysed days only from the run that gave it its first entry (3.15.2),
 * so on an earlier day that a run of its source key covered (and selected it) whether it was analysed is not known:
 * "unrecorded", never "none". "none": no run of its source key covered the day, or one did after its days
 * are kept and it had no session. `cover`: runCover(h).
 */
function historyCells(h, buckets, members, sources, sourceKeys, cover = runCover(h)) {
  const analysed = new Set();
  for (const sk of sourceKeys) for (const ip of sources) for (const d of h.seen?.[sk]?.[ip] || []) analysed.add(d);
  // each member's source IP in its source key, with the first day kept for it (null: none kept)
  const firsts = new Map();
  for (const m of members) {
    const k = `${m.source_key}\u0000${m.entity}`;
    if (!firsts.has(k)) firsts.set(k, { sk: m.source_key, ip: m.entity, first: (h.seen?.[m.source_key]?.[m.entity] || []).reduce((a, d) => (a === null || d < a ? d : a), null) });
  }
  return buckets.map((t) => {
    const n = members.filter((m) => m.start < t + 86400 && m.end >= t).length;
    if (n) return { t, state: "flagged", n };
    const day = utcDay(t);
    if (analysed.has(day)) return { t, state: "analysed", n: 0 };
    const unknown = [...firsts.values()].some((f) => (f.first === null || day < f.first)
      && (cover.get(f.sk) || []).some((r) => r.days.has(day) && r.sel(f.ip)));
    return { t, state: unknown ? "unrecorded" : "none", n: null };
  });
}

/**
 * The timeline across days (spec 2.4): x = the history's UTC days, lanes for the first 30 rows; the days a baseline was
 * rebuilt (rebuilt). {unit: 86400, buckets, lanes: [{id, cells}], more, rebuilt}.
 */
export function historyTimeline(h, camps, rows) {
  const buckets = dayBuckets(h);
  const byId = new Map(camps.map((c) => [c.id, c]));
  const bySid = new Map(h.entries.map((e) => [e.sid, e]));
  const cover = runCover(h);
  const lanes = rows.slice(0, CAMPAIGN_LANES).map((row) => {
    const c = byId.get(row.id);
    const members = c.sids.map((s) => bySid.get(s)).filter(Boolean);
    return { id: row.id, cells: historyCells(h, buckets, members, c.sources, c.source_keys, cover) };
  });
  return { unit: 86400, buckets, lanes, more: Math.max(0, rows.length - CAMPAIGN_LANES), rebuilt: historyRebuilds(h) };
}

/**
 * A campaign of the history (spec 2.4 Detail): campaignDetail's fields over UTC days, for the id asked or the campaign a
 * merged id joined (merged_from). Sessions of the open run (`runSids`) open in Anomalies; the others are from an earlier
 * run. Also: the baseline rebuilds inside it, "looks scheduled", the history's approved sessions left out.
 */
export function historyDetail(h, camps, id, { runSids = new Set(), intelOn = false, dispositions = {} } = {}) {
  const merged = new Map(h.campaigns.filter((x) => "merged_into" in x).map((x) => [x.id, x.merged_into]));
  let cid = id;
  for (let i = 0; i <= merged.size && merged.has(cid); i++) cid = merged.get(cid);
  const c = camps.find((x) => x.id === cid);
  if (!c) return null;
  const bySid = new Map(h.entries.map((e) => [e.sid, e]));
  const members = c.sids.map((s) => bySid.get(s)).filter(Boolean);
  const buckets = dayBuckets(h);
  const ofSource = new Map(c.sources.map((ip) => [ip, []]));
  for (const m of members) ofSource.get(m.entity)?.push(m);
  const laneIps = [...c.sources].sort((x, y) => ofSource.get(y).length - ofSource.get(x).length || addrCompare(x, y)).slice(0, CAMPAIGN_LANES);
  const cover = runCover(h);
  const lanes = laneIps.map((ip) => ({ ip, cells: historyCells(h, buckets, ofSource.get(ip), [ip], c.source_keys, cover) }));
  const sessions = members.map((m) => ({
    session_id: m.sid, day: m.day, entity: m.entity, start: m.start, end: m.end, level: m.level, score: m.score,
    patterns: [...m.patterns], types: [...m.types], cluster: m.cluster, current: runSids.has(m.sid),
    disposition: Object.hasOwn(dispositions, m.sid) ? dispositions[m.sid]?.label ?? null : null,
  }));
  const holders = new Map();
  for (const m of members) {
    for (const d of m.dsts) {
      if (!holders.has(d)) holders.set(d, new Set());
      holders.get(d).add(m.entity);
    }
  }
  const shared = new Set(c.dsts);
  const addrs = [...holders.keys()].sort((x, y) => (shared.has(y) - shared.has(x)) || holders.get(y).size - holders.get(x).size || addrCompare(x, y));
  const addresses = addrs.map((d) => {
    const net = slash24(d);
    return { address: d, shared: shared.has(d), sources: [...holders.get(d)].sort(addrCompare),
             same24: net ? addrs.filter((o) => o !== d && slash24(o) === net) : [] };
  });
  const entityOf = (sid) => bySid.get(sid)?.entity ?? sid.split("@")[0];
  // across days the same two source IPs link on several days: each line names its sessions' UTC days
  const dayOf = (sid) => bySid.get(sid)?.day ?? null;
  const links = c.links.map((l) => ({ ...l, a_entity: entityOf(l.a), b_entity: entityOf(l.b), a_day: dayOf(l.a), b_day: dayOf(l.b),
    words: l.kind === "cluster" ? `same CLUSTER ${l.key} of one run` : linkWords(l) }));
  const perHour = new Map();
  for (const m of members) {
    for (let hr = Math.floor(m.start / 3600); hr <= Math.floor(m.end / 3600); hr++) {
      if (!perHour.has(hr)) perHour.set(hr, new Set());
      perHour.get(hr).add(m.entity);
    }
  }
  let concurrency = null;
  for (const [hr, set] of [...perHour].sort((x, y) => x[0] - y[0])) {
    if (!concurrency || set.size > concurrency.sources) concurrency = { sources: set.size, hour: hr * 3600 };
  }
  const first = c.days[0] ?? null, last = c.days.at(-1) ?? null;
  return {
    id: c.id, merged_from: cid !== id ? id : null, sessions_n: members.length, sources: [...c.sources], days: [...c.days], first: c.first,
    last: c.last, first_day: first, last_day: last, max_level: c.max_level, max_score: c.max_score, patterns: [...c.patterns],
    linked_by: historyLinkedBy(c), cluster_only: c.cluster_only === true, routine_only: routineOnly(c), scheduled: looksScheduled(members),
    intel: intelOn ? { keys: [...c.intel], reason: null } : { keys: [], reason: "off" },
    unit: 86400, buckets, lanes, lanes_more: c.sources.length - lanes.length, sessions, addresses, links, concurrency,
    rebuilt: historyRebuilds(h).filter((d) => first !== null && d >= first && d <= last),
    approved_left_out: h.entries.filter((e) => e.approved).length, earlier: sessions.filter((s) => !s.current).length,
  };
}

/** The header's numbers of a history: {days (count), first, last (UTC days), sessions (flagged held), approved (left out)}. */
export function historyHead(h) {
  const days = historyDays(h);
  return { days: days.length, first: days[0] ?? null, last: days.at(-1) ?? null, sessions: h.entries.length,
           approved: h.entries.filter((e) => e.approved).length };
}

const sortAggs = (aggs) => aggs.sort((a, b) => a.start - b.start || (a.entity < b.entity ? -1 : a.entity > b.entity ? 1 : 0));

export class EngineHost {
  constructor(emit = () => {}, { openDb = (name) => VectorDB.open(name) } = {}) {
    this.emit = emit;
    this.openDb = openDb; // tests share one in-memory backend between hosts
    this.embedder = new HashingEmbedder(2048);
    this.datasets = { baseline: null, live: null };
    this.busy = null;
    this.abort = null;
    this.configSeq = 0; // counts the config records this tab adopted (syncConfig)
  }

  progress(op, done, total, phase = "") { this.emit({ type: "progress", op, done, total, phase }); }
  /**
   * The operation `op` (a Splunk load, a baseline build, detection) enters its last step, `phase`: the assembly of the
   * sessions the searches returned, or the save of its result. A cancel is looked for here one last time (one that came
   * while the last search's job was being removed, say), and no more after it: the last step runs to its end, so that a
   * cancel never leaves half a baseline or run stored. The page is told (final), so that its progress box no longer offers
   * Cancel, and a Cancel pressed before it knew is answered as too late (app.jsx).
   */
  lastStep(op, done, total, phase) {
    this.checkAbort();
    this.emit({ type: "progress", op, done, total, phase, final: true });
  }
  log(message, level = "info") { this.emit({ type: "log", level, message, at: Date.now() }); }

  cancel() { this.abort?.abort(); }

  /** Dispatch an RPC call; one long operation at a time. */
  async call(method, args = {}) {
    const quick = new Set(["status", "sessionDetail", "neighbours", "query", "vdbStats", "getSpl", "prompt", "destinations", "dispositions", "setDisposition",
      "threatSummary", "threatSources", "threatSource", "threatAddresses", "threatAddress", "threatExport", "patterns", "campaigns",
      "setCampaignDisposition"]);
    if (typeof this[`rpc_${method}`] !== "function") throw new Error(`unknown method ${method}`);
    if (!quick.has(method)) {
      if (this.busy) throw new Error(`busy with ${this.busy}`);
      this.busy = method;
      this.abort = new AbortController();
    }
    try {
      // another tab may have saved settings since this one read them: every call starts from the stored record
      if (method !== "init" && this.db) await this.syncConfig({ quick: quick.has(method) });
      return await this[`rpc_${method}`](args || {});
    } finally {
      if (!quick.has(method)) { this.busy = null; this.abort = null; }
    }
  }

  /**
   * Adopt the stored config record when it differs from this tab's (another tab saved settings, or cleared the data), and
   * say so unless only what the Data tab remembers or the thresholds' flag changed (QUIET). The page is sent the record
   * ({type: "status", patch}), so it shows what this tab now uses, also after a call it does not follow with a refresh.
   * A quick call (status, the SPL card...) leaves the settings alone while an operation runs, which keeps the ones it
   * started with, and when this tab adopted a record while it read.
   */
  async syncConfig({ quick = false } = {}) {
    if (quick && this.busy) return;
    const seq = this.configSeq;
    let stored;
    try { stored = await this.db.getValue("config"); } catch (e) { if (quick) return; throw e; }
    if (seq !== this.configSeq || (quick && this.busy)) return;
    const rec = configRecord(stored);
    if (sameRecord([rec.cfg, rec.settings], [this.cfg, this.settings])) return;
    const was = this.cfg, quiet = sameRecord([rec.cfg, withoutQuiet(rec.settings)], [this.cfg, withoutQuiet(this.settings)]);
    this.adoptConfig(rec);
    this.emit({ type: "status", patch: { cfg: this.cfg, settings: this.settings } });
    if (!quiet) this.log(CONFIG_CHANGED, "warn");
    this.noteSessionChange(was);
  }

  /** Use a config record ({cfg, settings}) as stored: after reading it, and after each config write. */
  adoptConfig({ cfg, settings }) {
    this.cfg = cfg;
    this.settings = settings;
    this.configSeq++;
  }

  get signal() { return this.abort?.signal; }
  checkAbort() { if (this.signal?.aborted) throw new DOMException("cancelled", "AbortError"); }

  // ------------------------------------------------------------------ state
  async rpc_init({ dbName = "fortiprint", splunk = null }) {
    this.dbName = dbName;
    this.splunkOpts = splunk;
    this.db?.close();
    this.db = await this.openDb(dbName);
    this.db.onExternalChange(({ kind, name }) => {
      this.stale = true;
      this.log(kind === "clear" ? "Local data was cleared in another browser tab - reload this page."
        : `The ${name} data was changed in another browser tab - reload this page to use the newer copy.`, "warn");
      // the page disables what the engine now refuses (tuning and setting thresholds for a baseline it no longer holds)
      const db = this.db;
      db.changedElsewhere("baseline").then((changed) => { if (db === this.db) this.emit({ type: "status", patch: { stale: true, baselineChanged: changed } }); },
        () => {});
    });
    this.stale = false;
    this.corrupt = [];
    this.historyError = null; // the history itself is read only when needed (spec 3.15.1), never here
    const conf = configRecord(await this.db.getValue("config"));
    this.adoptConfig(conf);
    for (const n of conf.notes) this.log(n, "warn");
    const prof = await this.db.getValue("profiles");
    try { this.profiles = prof ? ProfileStore.fromJSON(prof) : new ProfileStore(); } catch (e) { this.corrupt.push("profiles"); this.profiles = new ProfileStore(); }
    // a damaged collection must not lock the user out: start empty, say so, and
    // let the next build/import replace it
    const load = async (name) => {
      try { return (await this.db.collection(name, { create: false })) || new SparseVectorStore({ name }); } catch (e) {
        this.corrupt.push(name);
        console.warn(`fortiprint: stored ${name} collection unreadable`, e);
        return new SparseVectorStore({ name });
      }
    };
    this.baseline = await load("baseline");
    this.live = await load("live");
    this.baselineInfo = (await this.db.getValue("baseline_info")) || null;
    this.run = (await this.db.getValue("run")) || null;
    this.runAggs = new Map(((await this.db.getValue("run_aggs")) || []).map((a) => [a.session_id, a]));
    // the contacts stored with the run (spec 5.1), for its re-score: only those of this run
    this.runIntel = cleanRunIntel(await this.db.getValue("run_intel"), this.run);
    this.tuneResult = (await this.db.getValue("tune")) || null;
    // analyst dispositions per session id, kept across runs (session ids are stable for the same data)
    this.dispositions = cleanDispositions(await this.db.getValue("dispositions"));
    this.destCache = new Map(); // the Destinations view's sorted rows of the last run (rpc_destinations)
    this.threatCache = null; // Threat IPs: the last run's per-source rollup and its sorted rows (threatState)
    this.patternCache = null; // Patterns: the last run's pattern index and its drill-down lists (patternState)
    this.intelCache = null; // the last run's listed-address view (runIntelView: Destinations, the graph)
    if (splunk) this.splunk = new SplunkClient(splunk);
    const future = this.futureFormat();
    if (future) {
      this.log(futureStore(future), "warn");
      return this.rpc_status();
    }
    if (this.baselineLegacy()) this.log(LEGACY_BASELINE, "warn");
    else if (this.baselineOutdated()) {
      this.log("The stored baseline was built by an older version, which fingerprinted each session against its "
        + "source IP's final history. It scores live traffic too low and flags too much: rebuild it (Data & baseline → Build baseline).", "warn");
    }
    if (this.runLegacy() && this.baseline.size > 0 && !this.baselineLegacy()) {
      // a new baseline next to an older run: the run's removal after the baseline was saved did not happen (the tab closed
      // in between, or a tab of the older version saved a run since)
      await this.dropLegacyRun();
    } else if (this.runLegacy()) {
      this.log("The last detection run was made by an older version. It stays viewable, but its triage uses the old verdicts; "
        + "run detection again for the five-part assessment.", "info");
    }
    return this.rpc_status();
  }

  /** A stored baseline in an older fingerprint format (0.3.0 or before): it cannot be compared with this version's sessions. */
  baselineLegacy() {
    return this.baseline.size > 0 && (formatOf(this.baselineInfo) < FORMAT_VERSION || this.baseline.fingerprintFormat < FORMAT_VERSION);
  }

  /** A stored detection run made by an older version: viewable, but never re-scored or compared with a new baseline. */
  runLegacy() { return !!this.run && formatOf(this.run) < FORMAT_VERSION; }

  /** A stored baseline written by a newer version. */
  baselineFuture() {
    return this.baseline.size > 0 && (formatOf(this.baselineInfo) > FORMAT_VERSION || this.baseline.fingerprintFormat > FORMAT_VERSION);
  }

  /** The format of this browser's data when a newer version wrote it (the baseline, the live vectors or the run), else null. */
  futureFormat() {
    const v = Math.max(this.baselineInfo ? formatOf(this.baselineInfo) : 0, this.baseline.size ? this.baseline.fingerprintFormat : 0,
                       this.live.size ? this.live.fingerprintFormat : 0, this.run ? formatOf(this.run) : 0);
    return v > FORMAT_VERSION ? v : null;
  }

  /** Every write but a Replace build or an import (which replace the data) is refused while a newer version's data is stored. */
  refuseFuture() {
    const v = this.futureFormat();
    if (v) throw new Error(futureStore(v));
  }

  /**
   * Live vectors and baseline rows in different fingerprint formats (each the older of what the collection's header and
   * its record, the run or the baseline info, say): neighbours, queries and the embedding map never compare them.
   */
  mixedFormats() {
    if (!this.live.size || !this.baseline.size) return false;
    const live = Math.min(this.live.fingerprintFormat, this.run ? formatOf(this.run) : this.live.fingerprintFormat);
    const base = Math.min(this.baseline.fingerprintFormat, formatOf(this.baselineInfo));
    return live !== base;
  }

  /** A stored baseline from before time-ordered fingerprinting (see rpc_buildBaseline), or in an older format. */
  baselineOutdated() { return this.baseline.size > 0 && (this.baselineInfo?.fingerprints !== "in-order" || this.baselineLegacy()); }

  /** After a new-format baseline is committed: a run in an older (or a newer) format cannot be compared with it. */
  async dropLegacyRun() {
    const newer = (this.run && formatOf(this.run) > FORMAT_VERSION) || (this.live.size > 0 && this.live.fingerprintFormat > FORMAT_VERSION);
    if (!this.runLegacy() && !newer) return;
    await this.rpc_clear({ what: "run" });
    this.log(newer ? FUTURE_RUN_REMOVED : LEGACY_RUN_REMOVED, "info");
  }

  async rpc_status() {
    const est = await this.db.estimate();
    const future = this.futureFormat();
    // the stored baseline is not the one this tab holds (another tab built, appended, learned, imported or cleared since this
    // tab loaded it): tuning and setting thresholds are refused until the page is reloaded (BASELINE_CHANGED)
    const baselineChanged = await this.db.changedElsewhere("baseline").catch(() => false);
    return {
      persistent: this.db.persistent, backend: this.db.backend.kind, storage: est ? { usage: est.usage, quota: est.quota } : null,
      splunk: !!this.splunk, cfg: this.cfg, settings: this.settings,
      // readers also derived from the source, for baselines kept from older versions, Python states and old bundles
      baseline: { ...(this.baselineInfo || {}), readers: [...readersOf(this.baselineInfo)].sort(), sessions: this.baseline.size,
                  hosts: this.profiles.hosts.size, outdated: this.baselineOutdated(),
                  format: this.baselineLegacy() ? "legacy" : this.baselineFuture() ? "future" : FORMAT_VERSION },
      // data written by a newer version: {format, text}, the text the UI shows in place of the older-version banners
      future: future ? { format: future, text: futureStore(future) } : null,
      datasets: Object.fromEntries(Object.entries(this.datasets).map(([k, v]) => [k, v ? v.summary : null])),
      run: this.run ? this.runSummary() : null,
      tune: this.tuneResult,
      // the built-in indicator table this engine carries ({tag, prefix, digest, incident, tlp, retrieved, indicators, shared}; {error} when damaged)
      intelTable: builtinTableInfo(), intelTableVersions: intelTableVersions(),
      busy: this.busy,
      corrupt: this.corrupt, stale: this.stale, baselineChanged,
    };
  }

  runSummary() {
    const r = this.run;
    return { at: r.at, source: r.source, sessions: r.sessions, thresholds: r.thresholds, anomalies: r.anomalies.length,
             outliers: r.anomalies.filter((a) => a.types.includes("OUTLIER")).length,
             clusters: new Set(r.anomalies.filter((a) => a.cluster).map((a) => a.cluster.id)).size,
             hosts: new Set(r.anomalies.map((a) => a.entity)).size, learned: r.learned || 0, legacy: formatOf(r) < FORMAT_VERSION,
             levels: levelCounts(r),
             warnings: Array.isArray(r.warnings) ? r.warnings.filter((w) => typeof w === "string") : [],
             sourceIps: Array.isArray(r.source?.sourceIps) ? r.source.sourceIps.filter((h) => typeof h === "string") : [] };
  }

  /**
   * Change the config keys and settings given, and only those: over the stored record, read and written in one step, so a
   * save another tab made since this tab read it is kept; this tab then uses the record written. Refused (nothing written)
   * when the result is invalid, and when it would set the thresholds for the baseline (thresholdsSet: Keep current
   * thresholds, an Apply, an OUTLIER threshold changed by hand) while the stored baseline is not the one this tab holds:
   * another tab replaced or changed it, so this tab's tune result and view describe another baseline (ConflictError).
   */
  async rpc_setConfig({ cfg = {}, settings = {} }) {
    let was;
    const rec = await this.db.updateValueWith("config", "baseline", (stored, baselineChanged) => {
      const cur = configRecord(stored);
      const next = makeConfig({ ...cur.cfg, ...cfg });
      const errs = [...validateConfig(next), ...validateSource(settings)];
      if (errs.length) throw new Error(`Invalid settings: ${errs.join("; ")}`);
      const s = { ...cur.settings, ...settings };
      // the OUTLIER thresholds are now set for this baseline when they changed (by hand, or an Apply) or are its auto-tune
      // result's (an Apply that changed nothing, as after rebuilding a baseline from the same data)
      let sets = settings.thresholdsSet === true;
      if ("outlier_threshold" in cfg || "cap_outlier_threshold" in cfg) {
        const now = outlierPair(next), tuned = this.tuneResult ? outlierPair(makeConfig(appliedThresholds(this.tuneResult))) : null;
        if (now.some((v, i) => v !== outlierPair(cur.cfg)[i]) || (tuned && now.every((v, i) => v === tuned[i]))) s.thresholdsSet = sets = true;
      }
      if (sets && baselineChanged) throw new ConflictError("baseline");
      was = cur.cfg;
      return { cfg: next, settings: s };
    });
    this.adoptConfig(rec);
    this.noteSessionChange(was);
    await this.relinkHistory(was);
    return this.rpc_status();
  }

  async rpc_resetConfig() {
    const was = this.cfg;
    const rec = { cfg: makeConfig(), settings: { ...DEFAULT_SETTINGS } };
    await this.db.setValue("config", rec);
    this.adoptConfig(rec);
    this.noteSessionChange(was);
    await this.relinkHistory(was);
    return this.rpc_status();
  }

  // ------------------------------------------------------------------ campaign history (spec 3.15)
  historyOn() { return this.settings?.campaignHistory !== false; }

  /**
   * The run's flagged sessions into the stored history (linkHistory), after the run is committed and only while the history
   * is kept: one read-modify-write step (db.updateValue), so another tab's write lands before or after it, never in between.
   * A failed write is logged and kept (historyError: the message and the run's key, shown by the Campaigns tab); the run stays.
   */
  async writeHistory(run) {
    if (!this.historyOn()) return;
    const meta = historyRunMeta(run, this.cfg, this.baselineInfo);
    const entries = run.campaigns?.entries || [];
    try {
      // a history a newer version wrote is left as it is (a throw writes nothing): the header says so
      await this.db.updateValue(HISTORY, (stored) => {
        if (historyNewer(stored)) throw new Error(HISTORY_NEWER);
        return linkHistory(stored, entries, meta, this.cfg, Date.now() / 1000);
      });
      this.historyError = null;
    } catch (e) {
      this.historyError = { message: String(e?.message || e), run: meta.key };
      this.log(`The campaign history was not saved: ${this.historyError.message}. The run is kept.`, "warn");
    }
  }

  /**
   * A settings save that changed the approved sources, the similarity or the days kept: the stored history is linked again
   * with them at once (relinkHistory, one db.updateValue step after the config write). Nothing when no history is stored.
   */
  async relinkHistory(was) {
    if (!this.historyOn() || !this.db) return;
    if (RELINK_KEYS.every((k) => JSON.stringify(was?.[k]) === JSON.stringify(this.cfg[k]))) return;
    const cfg = this.cfg;
    try {
      await this.db.updateValue(HISTORY, (stored) => {
        if (historyNewer(stored)) throw new Error(HISTORY_NEWER);
        return stored === undefined || stored === null ? stored ?? undefined : relinkHistory(stored, cfg, Date.now() / 1000);
      });
    } catch (e) {
      this.log(`The campaign history was not linked again with the new settings: ${e.message}`, "warn");
    }
  }

  /** The stored history as this version reads it (cleanHistory), or an empty one marked `newer` when a newer version wrote it. */
  async storedHistory() {
    const stored = await this.db.getValue(HISTORY);
    return historyNewer(stored) ? { ...emptyHistory(), newer: true } : cleanHistory(stored);
  }

  /** The stored history, linked with the current settings (in memory, when it was linked with others: another tab's save). */
  async readHistory() {
    const h = await this.storedHistory();
    return h.entries.length && historyStale(h, this.cfg) ? relinkHistory(h, this.cfg, Date.now() / 1000) : h;
  }

  /**
   * Label every session of campaign `id` (spec 3.15.5) in one updateDispositions step: members in the last run's anomalies
   * get the entry rpc_setDisposition makes, those from earlier runs one from their history entry. An in-run id (R) needs no
   * history; a history id (K, or a merged one) is refused while the history is off.
   */
  async rpc_setCampaignDisposition({ id, label, note } = {}) {
    if (!DISPOSITION_LABELS.includes(label)) throw new Error(`Unknown disposition "${label}": use true_positive, false_positive, expected or unknown.`);
    if (note !== undefined && note !== null && typeof note !== "string") throw new Error("A note must be text.");
    if (typeof note === "string" && note.length > DISPOSITION_NOTE_MAX) throw new Error("A note can be at most 500 characters.");
    if (typeof id !== "string" || !id) throw new Error("No campaign given.");
    this.refuseFuture();
    const run = this.run && !this.runLegacy() && !campaignAge(this.run) ? this.run : null;
    let sids, fromHistory = new Map();
    const inRun = run?.campaigns.campaigns.find((c) => c.id === id);
    if (inRun) sids = inRun.sids;
    else {
      if (!this.historyOn()) throw new Error(`${id} is not a campaign of this run, and the campaign history is off (Settings → Campaigns).`);
      const h = await this.readHistory();
      const d = historyDetail(h, historyCampaigns(h), id);
      if (!d) throw new Error(`${id} is not a campaign of this run or of the campaign history.`);
      sids = d.sessions.map((x) => x.session_id);
      fromHistory = new Map(h.entries.filter((e) => sids.includes(e.sid)).map((e) => [e.sid, e]));
    }
    const anomalies = new Map((run?.anomalies || []).map((a) => [a.session_id, a]));
    const at = Date.now();
    const d = await this.updateDispositions((m) => {
      for (const sid of sids) {
        const prev = Object.hasOwn(m, sid) ? m[sid] : null;
        const a = anomalies.get(sid), e = fromHistory.get(sid);
        if (a) {
          const aa = a.analysis?.attack_assessment;
          m[sid] = { label, note: note ?? prev?.note ?? "", at, entity: a.entity, start: a.start, level: aa?.level ?? null,
                     exec_class: a.analysis?.execution?.class ?? null, patterns: [...new Set((aa?.patterns || []).map((p) => p.key))], types: [...(a.types || [])] };
        } else if (e) {
          m[sid] = { label, note: note ?? prev?.note ?? "", at, entity: e.entity, start: e.start, level: e.level, exec_class: null,
                     patterns: [...e.patterns], types: [...e.types] };
        }
      }
    });
    return { id, label, sessions: sids.filter((sid) => Object.hasOwn(d, sid)).length };
  }

  /**
   * Loaded data keeps the sessions it was cut with (its dataset's params), and baselines and runs record
   * those: after a change of the session settings, say that the loaded data has to be loaded again to use them.
   */
  noteSessionChange(was) {
    const diff = paramsDiff(sessionParams(was), this.cfg);
    if (diff && (this.datasets.baseline || this.datasets.live)) {
      this.log(`Session settings changed (${diff}). The data already loaded was cut with the old settings: load it again to cut it with the new ones.`, "warn");
    }
  }

  /**
   * Whether the raw base search is one search command once Splunk expands its
   * macros: true, false, or null when it is not the raw source or Splunk could
   * not tell. Only then can source IP terms go first in it (spl.js
   * hostPushdown). For the page's hints and SPL card an answer is kept for a
   * minute per base search (a failure is not kept), and calls in flight are
   * shared; fresh = ask again, as each load does: the macro may have changed.
   */
  async baseOneSearch({ fresh = false, signal } = {}) {
    const src = sourceOf(this.settings);
    if (src.source !== "raw" || !this.splunk?.isOneSearch) return null;
    if (!this.oneSearchOf) this.oneSearchOf = new Map();
    const key = src.baseSearch, hit = this.oneSearchOf.get(key);
    if (!fresh && hit && (hit.pending || Date.now() - hit.at < 60000)) return hit.pending || hit.value;
    const pending = this.splunk.isOneSearch(rawHead(key), { signal }).then((v) => v, (e) => {
      if (e?.name === "AbortError") throw e;
      if (fresh) this.log(`Could not check the base search with Splunk: ${e.message}`, "info");
      return null;
    });
    this.oneSearchOf.set(key, { pending });
    try {
      const value = await pending;
      if (this.oneSearchOf.get(key)?.pending === pending) {
        if (value === null) this.oneSearchOf.delete(key); else this.oneSearchOf.set(key, { value, at: Date.now() });
      }
      return value;
    } catch (e) {
      if (this.oneSearchOf.get(key)?.pending === pending) this.oneSearchOf.delete(key);
      throw e;
    }
  }

  async rpc_getSpl({ entity = null, sourceIps = [], csrf = null } = {}) {
    const src = sourceOf(this.settings);
    const only = parseHosts(sourceIps);
    if (csrf && this.splunk) this.splunk.csrf = csrf; // the parser check is a POST
    const oneSearch = await this.baseOneSearch().catch(() => null); // a load sharing the check may have been cancelled
    return { edges: buildEdgesSpl(this.cfg, { ...src, hosts: only.errors.length ? null : only.hosts, oneSearch }), source: src.source,
             oneSearch, raw: entity ? buildRawEventsSpl(this.cfg, entity, src) : null };
  }

  // ------------------------------------------------------------------ data in
  async rpc_loadSplunk({ purpose = "live", earliest, latest, csrf = null, sourceIps = [] }) {
    if (!this.splunk) throw new Error("not running inside Splunk Web - use file upload instead");
    // only these source IPs / ranges: each host's sessions come out as in a full search (spl.js)
    const only = parseHosts(sourceIps);
    if (only.errors.length) throw new Error(`Source IPs: ${only.errors.join("; ")}`);
    const filter = only.hosts.length ? only.hosts : null;
    if (csrf) this.splunk.csrf = csrf; // the page re-reads the cookie each time (it changes on re-login)
    const params = sessionParams(this.cfg); // what the edge SPL cuts sessions with
    const asm = new EdgeRowAssembler(this.cfg);
    const jobs = [], warnings = [];
    for (const w of dmFilterWarnings(this.settings)) this.log(w, "warn");
    const oneSearch = filter ? await this.baseOneSearch({ fresh: true, signal: this.signal }) : null;
    if (filter) {
      this.log(`Searching only source IP${filter.length > 1 ? "s" : ""} ${hostList(filter)}`);
      const note = hostPushdownNote(sourceOf(this.settings).source, filter, { oneSearch });
      if (note) this.log(note, "warn");
    }
    let range = null;
    if (earliest && latest !== undefined && latest !== "") {
      try { range = await this.splunk.parseTimes([earliest, latest || "now"], { signal: this.signal }); } catch (e) {
        if (e.name === "AbortError") throw e;
        this.log(`Could not resolve ${earliest} → ${latest} (${e.message}); running one unsliced search`, "warn");
      }
    }
    // the resolved range, kept with a live load's source (run.source.range, spec 3.15.1) also when it is searched unsliced
    const resolved = Array.isArray(range) && range.length === 2 && range.every(Number.isFinite) && range[1] > range[0] ? [range[0], range[1]] : null;
    let skew = 0; // the slices' widening, which the contacts search uses too
    if (range && !(Number(this.cfg.window) > 0)) {
      // window 0 = the whole session: a session has no upper bound, so no slice could be exact
      this.log("The session window is 0 (whole sessions), so the range is searched as one job", "info");
      range = null;
    }
    if (!range || !(range[1] > range[0])) {
      this.log(`Dispatching ${purpose} search (${earliest || "all time"} to ${latest || "now"})`);
      const res = await this.runEdgeSearch(asm, { earliest, latest, label: "search" }, { hosts: filter, oneSearch });
      jobs.push(res); warnings.push(...res.warnings);
    } else {
      const quotaMB = await this.splunk.diskQuotaMB?.({ signal: this.signal }) ?? null;
      skew = await this.timeSkew(range);
      const cover = await this.summaryCoverage(range);
      if (cover) warnings.push(cover);
      for (const slice of this.sliceRange(range, { quotaMB, skew })) {
        let res;
        try {
          // a slice that can still be split is retried smaller rather than read finalized (partial)
          res = await this.runEdgeSearch(asm, slice, { stopIfFinalized: slice.canSplit, hosts: filter, oneSearch, rangeEnd: range[1] });
        } catch (e) {
          if (!e?.finalized || !slice.canSplit) throw e;
          slice.retry(e.job);
          this.log(`${slice.label} was stopped early by Splunk (${e.messages.find((m) => /disk|quota|limit/i.test(m)) || "finalized"}); retrying in smaller slices`, "warn");
          continue;
        }
        jobs.push(res);
        warnings.push(...res.warnings.map((w) => `${slice.label}: ${w}`));
        slice.done(res);
      }
    }
    // threat intel over the whole load (spec 3.4.1): one more job before the last step, so Cancel stops it; a live load only.
    // Its status never becomes a load warning or note (those feed the run's evidence quality)
    const sliced = !!range && range[1] > range[0];
    const contacts = purpose === "live"
      ? await this.contactsSearch({ earliest, latest, cut: sliced ? [range[0], range[1]] : null, skew, hosts: filter, oneSearch }) : null;
    this.lastStep("loadSplunk", 100, 100, "assembling sessions");
    const aggs = asm.aggs();
    const scanned = jobs.reduce((a, j) => a + Number(j.status?.scanCount || 0), 0);
    const src = sourceOf(this.settings);
    // data-quality notes that do not mean "the search may be incomplete" (those are warnings)
    const notes = [];
    if (asm.skipped > 0) notes.push(`${asm.skipped} Splunk result rows had no source IP, destination or session start and were skipped.`);
    const source = { kind: "splunk", mode: src.source,
                     ...(src.source === "raw" ? { baseSearch: src.baseSearch } : { dataModel: src.dataModel, dmFilter: src.dmFilter }),
                     earliest, latest, sid: jobs.map((j) => j.sid).join(", "), searches: jobs.length,
                     rows: asm.rows, skipped: asm.skipped, events: scanned, warnings, notes, ...(filter ? { sourceIps: filter } : {}) };
    if (purpose === "live") {
      // where the sessions came from, for the campaign history (spec 3.15.1): the source key and the resolved range
      source.source_key = historySourceKey(source);
      if (resolved) source.range = resolved;
    }
    this.datasets[purpose] = { aggs, summary: { ...summarize(aggs, source), ...(contacts ? { contacts: contactsSummary(contacts) } : {}) }, params,
                               ...(contacts ? { contacts } : {}) };
    this.log(`Loaded ${aggs.length} sessions (${asm.rows} edge rows from ${scanned} events, ${jobs.length} search${jobs.length > 1 ? "es" : ""}) from Splunk`);
    for (const w of warnings) this.log(`Splunk results may be incomplete: ${w}`, "warn");
    for (const n of notes) this.log(n, "info");
    return this.datasets[purpose].summary;
  }

  /**
   * The contacts search of a live Splunk load (spec 3.4.1; WP9): one job over the load's range that finds the entries that
   * are on (the built-in list, your indicators) in every flow, not only in the analysed sessions. A sliced load (cut = its
   * resolved range [E, L]) searches _time from E - skew to L + skew and cuts the flows' own time to [E, L), as the slices
   * do; an unsliced one uses the load's earliest and latest and no cut. Returns the dataset's contacts ({status, reason,
   * rows, truncated, searched, not_searched, scope, left_out {not_narrowable, too_long}, search {mode, seconds, events,
   * sid}, messages}); status "none" when it does not run (the setting off, every intel source off, nothing to search). A
   * failed job does not fail the load: status "failed" (rows kept when the job ended DONE with errors); a cancel stops the
   * job and the load. Entries left out (not narrowable in this data source, or past the length cap) do not make it
   * partial (spec 3.7): they are counted and named, and only addresses of their IP versions are matched in analysed
   * sessions only (contactsFor, contactsCoverage).
   */
  async contactsSearch({ earliest, latest, cut = null, skew = 0, hosts = null, oneSearch = null }) {
    const scope = { sources: this.cfg.sources, hosts: hosts ? [...hosts].sort(cmpStr) : null };
    const none = (reason, extra = {}) => ({ ...noContacts(reason), scope, ...extra });
    if (this.settings.intelContacts === false) return none("contacts_off");
    const prep = intelPrep(this.cfg);
    if (!intelOn(prep)) return none("intel_off");
    const src = sourceOf(this.settings);
    // the raw source narrows in the base search's first command only when Splunk says it is one search command
    const one = src.source !== "raw" ? null : hosts ? oneSearch : await this.baseOneSearch({ fresh: true, signal: this.signal });
    const builtinCount = prep.entries.filter((e) => e.source === "builtin").length;
    let built;
    try {
      built = buildContactsSpl(this.cfg, prep.entries, { ...src, hosts, oneSearch: one, tRange: cut, builtinCount });
    } catch (e) {
      const f = contactsFailure(e);
      this.log(`Contacts search not run: ${f.messages[0]}`, "warn");
      return { ...none("search_failed"), status: "failed", messages: f.messages };
    }
    const all = [...new Set(prep.entries.map((e) => e.entry))];
    const left_out = built.left_out;
    const ns = Object.values(built.not_searched).reduce((a, b) => a + b, 0);
    if (ns) {
      const why = [built.not_searched.not_narrowable && `${built.not_searched.not_narrowable} not narrowable in this data source`,
                   built.not_searched.too_long && `${built.not_searched.too_long} over the search's length limit`].filter(Boolean).join(", ");
      this.log(`Contacts search: ${ns} entr${ns === 1 ? "y is" : "ies are"} matched in analysed sessions only (${why})`, "info");
    }
    if (!built.spl) return none(all.length ? "not_narrowable" : "no_entries", { not_searched: built.not_searched, left_out });
    const [E, L] = cut || [null, null];
    const job = cut ? { earliest: String(E - skew), latest: String(L + skew) } : { earliest, latest };
    const t0 = Date.now(), objs = [];
    const base = { rows: [], truncated: [], searched: built.searched, not_searched: built.not_searched, scope, left_out };
    let res;
    try {
      res = await this.splunk.run(built.spl, {
        ...job, signal: this.signal,
        onProgress: (p) => {
          const what = p.fetched !== undefined ? `reading ${p.fetched.toLocaleString()} / ${p.results.toLocaleString()} rows`
            : `${String(p.state || "").toLowerCase()}${p.scanned ? `, ${p.scanned.toLocaleString()} events` : ""}`;
          this.emit({ type: "progress", op: "loadSplunk", phase: `contacts search: ${what}`, done: 100, total: 100, detail: p });
        },
        onPage: (page) => { for (const r of colsToRows(page)) objs.push(r); },
      });
    } catch (e) {
      if (e?.name === "AbortError") throw e;
      const f = contactsFailure(e);
      this.log(`Contacts search failed: listed addresses are matched in analysed sessions only (${f.messages[0]})`, "warn");
      return { ...base, status: "failed", reason: f.reason, messages: f.messages,
               search: { mode: src.source, seconds: Math.round((Date.now() - t0) / 100) / 10, events: null, sid: null } };
    }
    const read = readContactRows(objs);
    const cls = classifyContactsJob(res.status, read.truncated);
    // entries left out of the search are matched in analysed sessions only: counted and named (left_out), not partial
    const { status, reason } = cls;
    const search = { mode: src.source, seconds: Math.round((Date.now() - t0) / 100) / 10, events: Number(res.status?.scanCount ?? NaN), sid: res.sid ?? null };
    if (!Number.isFinite(search.events)) search.events = null;
    for (const m of cls.messages) this.log(`Contacts search: ${m}`, "warn");
    if (read.skipped) this.log(`Contacts search: ${read.skipped} result rows were not contact rows and were skipped`, "warn");
    this.log(`Contacts search: ${read.rows.length} rows for ${built.searched.length} listed addresses and ranges (${search.seconds} s)`);
    return { ...base, status, reason, rows: read.rows, truncated: read.truncated, search, messages: cls.messages };
  }

  /**
   * With tstats and "summaries only": a warning (string) when the time before
   * the range that its first slice reads (the idle_gap, or with a session cap
   * up to window + idle_gap before a grid point: lookFrom) is not fully
   * summarized, else null. Sessions start after idle_gap seconds of silence,
   * so a host that was busy just before the range but whose events there are
   * missing from the summaries looks like it starts a new session at the
   * range's start - on a test day 350 such false sessions against 3,431.
   * Counts the events there from the summaries and from everything; the second
   * count reads raw events only where summaries are missing, i.e. exactly when
   * the warning is due.
   */
  async summaryCoverage([E, L]) {
    const src = sourceOf(this.settings);
    if (!buildSummaryCountSpl(src)) return null;
    const x = this.lookFrom(E, L);
    const count = async (only) => {
      let n = NaN;
      await this.splunk.run(buildSummaryCountSpl(src, only), {
        earliest: String(x), latest: String(E), signal: this.signal,
        onPage: (page) => { n = Number(page.columns[page.fields.indexOf("fp_cov")]?.[0]); },
      });
      return n;
    };
    try {
      const summarized = await count(true), all = await count(false);
      if (!(all > 0) || summarized >= 0.98 * all) return null;
      const mins = Math.round((E - x) / 60);
      if (!(summarized > 0)) {
        return `none of the events in the ${mins} minutes before this range are in the accelerated summaries: is the data model `
          + "accelerated, and does its summary range reach this far back? Hosts already active then look like new sessions at the "
          + `range's start, and time that is not summarized is left out. Untick "Accelerated summaries only", or search a range `
          + "that starts inside the summary range.";
      }
      return `only ${Math.floor((100 * summarized) / all)}% of the events in the ${mins} minutes before this range are in the `
        + `accelerated summaries, so hosts already active then look like new sessions at its start. Untick "Accelerated summaries only", `
        + "or search a range that starts inside the summary range.";
    } catch (e) {
      if (e.name === "AbortError") throw e;
      this.log(`Could not check how much of the time before the range is summarized (${e.message})`, "info");
      return null;
    }
  }

  /**
   * Seconds by which a flow's own time (eventtime, which sessions use) can
   * differ from Splunk's _time (which bounds a job), measured on the newest
   * 50,000 events of the range. Normally under a second; a FortiGate whose
   * local time was indexed as UTC is off by hours, and slices are widened by
   * that much so that no session is lost or invented at their edges.
   */
  async timeSkew([E, L]) {
    let lo = 0, hi = 0, n = 0;
    const spl = buildSkewSpl(sourceOf(this.settings));
    if (!spl) return 0; // tstats: flows are timed by _time itself, so the two clocks cannot disagree
    try {
      await this.splunk.run(spl, {
        earliest: String(E), latest: String(L), signal: this.signal,
        onPage: (page) => {
          const col = (f) => Number(page.columns[page.fields.indexOf(f)]?.[0]);
          lo = col("sk_lo") || 0; hi = col("sk_hi") || 0; n = col("n") || 0;
        },
      });
    } catch (e) {
      if (e.name === "AbortError") throw e;
      this.log(`Could not compare eventtime with _time (${e.message}); slices assume they agree`, "warn");
      return 0;
    }
    const skew = Math.ceil(Math.max(Math.abs(lo), Math.abs(hi)));
    if (skew > 60) {
      this.log(`eventtime and _time differ by up to ${skew.toLocaleString()} s in ${n.toLocaleString()} recent events `
        + "(a time zone setting?); each search slice is widened by that much", "warn");
    }
    return skew;
  }

  /** Earliest flow time a slice [a, b) must read so its sessions are cut as in one search. */
  lookFrom(a, b) {
    const idle = Number(this.cfg.idle_gap), win = Number(this.cfg.window) || 0, cap = Number(this.cfg.session_cap) || 0;
    let x = a - idle;
    if (cap > 0) {
      const G = Math.ceil(a / cap) * cap, B0 = Math.floor(a / cap) * cap;
      if (G < b) x = Math.min(x, G - win - idle);                       // grid point inside the slice
      if (a - B0 > 0 && a - B0 < idle) x = Math.min(x, B0 - win - idle); // slice starts just after one
    }
    return x;
  }

  /**
   * Cut [E, L) into consecutive slices of session start times, each searched
   * as its own job over [lookFrom(a, b), b + window] (capped at L), so a slice
   * sees exactly what a single search would for its sessions - except that
   * flows after the window are only counted up to the slice's end (a session
   * that may go on past it is marked truncated_open, and the triage rates its
   * evidence limited). The first
   * slice is one hour; later ones are sized from the busiest slice rate seen
   * so far so a job handles about `target` events - with 1.5x headroom until
   * a whole day has been seen (night-time rates say little about office
   * hours), 1.25x after that. Overshooting costs nothing without a quota and
   * one retried job with one.
   *
   * target is settings.sliceEvents, capped at half the user's search disk
   * quota (quotaMB): a job peaks at about DISK_MB_PER_M_EVENTS of dispatch
   * disk per million events (sort spills), and splunkd finalizes - cuts short
   * - a job that fills the quota. When the target allows less than an hour,
   * the slice is instead the longest (15 min to 1 h) that fits under the
   * quota itself: with slices that short, the 45 minutes of look-back and
   * look-ahead cost more than the target's margin buys. A slice that gets
   * finalized anyway is retried (slice.retry) with the quota estimate lowered
   * to what that job had scanned, the target to half of that, and a length
   * sized for them - at most half the old one, at least 15 minutes.
   * Sessions that started before E are left out, so the time before E
   * (lookFrom) is searched only to tell real session starts from the edge of
   * the range.
   * Those bounds are on the flows' own time (eventtime): the job's _time range
   * is wider by `skew` seconds and the SPL cuts it back (tRange).
   * With tstats the job is also wider on each side by an hour or a sixth of the
   * slice, whichever is less (marginOf), so the rows of a session that crosses
   * the slice's edge are merged into one flow (as a single search would) before
   * the cut; only sessions longer than that can still be split there.
   * Until a slice has held a tenth of the target, the next one is at most 24
   * times as long: a thin first slice (a quiet hour, or time the acceleration
   * has not summarized) says little about the rate further on.
   * With a session cap, a slice that contains a multiple of the cap, or starts
   * less than idle_gap after one, reads up to window + idle_gap before the grid
   * point, so the cap's splits come out as in one search; slices are sized with
   * that look-back (lenIn) and end on a multiple of the cap when one falls in
   * their last idle_gap. The slice holding starts 15 to 30 minutes after a grid
   * point reads at least 2 × (idle_gap + window) of events however the range is
   * cut, so near a grid point the quota allows about two thirds of the event
   * rate it allows elsewhere.
   */
  *sliceRange([E, L], { quotaMB = null, skew = 0 } = {}) {
    const idle = Number(this.cfg.idle_gap), win = Number(this.cfg.window) || 0, DAY = 86400;
    const capS = Number(this.cfg.session_cap) || 0;
    const merge = sourceOf(this.settings).source === "tstats";
    // the longest slice whose job reads at most `secs` seconds: the slice, idle_gap + window, and
    // with tstats twice its margin (an hour, or a sixth of the slice below six hours)
    const closed = (secs) => {
      const free = secs - idle - win;
      if (!merge) return free;
      return free >= 8 * TSTATS_MERGE_MARGIN ? free - 2 * TSTATS_MERGE_MARGIN : (free * 3) / 4;
    };
    // the same for a slice starting at `a`, less the session cap's extra look-back there (lookFrom)
    const lenIn = (a, secs) => {
      const x0 = closed(secs);
      if (!(x0 > 0)) return x0;
      const extra = (a - idle) - this.lookFrom(a, a + x0);
      return closed(secs - extra);
    };
    let target = Math.max(1e5, Number(this.settings.sliceEvents) || DEFAULT_SETTINGS.sliceEvents);
    let cap = quotaMB > 0 ? (quotaMB / DISK_MB_PER_M_EVENTS) * 1e6 : Infinity; // events a job holds before it is finalized
    if (quotaMB > 0) target = Math.max(1e5, Math.min(target, Math.floor(0.5 * cap)));
    // seconds of session starts per job at `rate` events/s (with headroom h) for a slice at `a`, in whole quarter hours
    const lenFor = (rate, h, a) => {
      const fit = lenIn(a, target / (h * rate));
      if (fit >= 3600) return Math.floor(Math.min(fit, 366 * 86400) / 900) * 900;
      return Math.max(900, Math.floor(Math.min(3600, lenIn(a, cap / rate)) / 900) * 900);
    };
    let a = E, len = Math.min(3600, L - E), peak = 0, k = 0, seen = 0, split = false, sized = false;
    while (a < L) {
      // no tiny tail slice - except right after a split, which must come out shorter than the slice it replaces
      let b = !split && L - a - len < 600 ? L : Math.min(L, a + len);
      // end on a grid point that falls in the slice's last idle_gap: the next slice then starts on it and
      // needs window + idle_gap of look-back, not up to 2 × idle_gap + window
      if (capS > 0 && b < L) { const G = Math.floor(b / capS) * capS; if (G < b && b - G < idle && G - a >= 900) b = G; }
      split = false;
      const lo = this.lookFrom(a, b), hi = Math.min(L, b + win), margin = merge ? marginOf(b - a) : 0;
      const from = lo - skew - Math.min(margin, lo - Math.floor(lo / DAY) * DAY);
      const to = hi + skew + Math.min(margin, Math.ceil(hi / DAY) * DAY - hi);
      let retried = 0; // events the finalized attempt had scanned
      const slice = {
        earliest: String(from), latest: String(to), starts: [a, b], index: ++k, progress: [a - E, L - E],
        tRange: [lo, hi],
        label: `slice ${k} (${new Date(a * 1000).toISOString().slice(0, 16).replace("T", " ")} → ${new Date(b * 1000).toISOString().slice(0, 16).replace("T", " ")} UTC)`,
        target, canSplit: b - a > 900,
        done: (res) => {
          const n = Number(res.status?.scanCount || res.status?.eventCount || 0);
          peak = Math.max(peak, n / Math.max(1, to - from));
          if (n >= target / 10) sized = true;
        },
        retry: (job) => {
          const n = Number(job?.scanCount || job?.eventCount || 0);
          retried = Math.max(1, n);
          if (n > 0) {
            cap = Math.min(cap, n);
            target = Math.max(1e5, Math.min(target, Math.floor(n / 2)));
          }
        },
      };
      yield slice;
      if (retried) { // same start: at most half the length, sized for the lowered target and quota
        const rate = Math.max(peak, retried / Math.max(1, to - from));
        len = Math.max(900, Math.min(Math.floor((b - a) / 2 / 900) * 900, lenFor(rate, 1, a)));
        split = true;
        continue;
      }
      const was = b - a;
      seen += was;
      a = b;
      len = peak > 0 ? lenFor(peak, seen >= 86400 ? 1.25 : 1.5, a) : 366 * 86400;
      if (!sized) len = Math.min(len, 24 * was);
    }
  }

  /**
   * One edge search job; rows go straight into the assembler page by page. A slice's job (tRange, with
   * rangeEnd the end of the whole range) counts flows after the window only up to tRange's end: the
   * assembler marks the sessions that may go on past it (truncated_open).
   */
  async runEdgeSearch(asm, { earliest, latest, starts = null, tRange = null, label, progress = null }, { stopIfFinalized = false, hosts = null, oneSearch = null, rangeEnd = null } = {}) {
    const spl = buildEdgesSpl(this.cfg, { ...sourceOf(this.settings), starts, tRange, hosts, oneSearch });
    const cut = tRange && rangeEnd !== null ? { hi: Number(tRange[1]), end: Number(rangeEnd) } : null;
    const [off, total] = progress || [0, 0];
    const span = starts ? starts[1] - starts[0] : 0;
    return this.splunk.run(spl, {
      earliest, latest, signal: this.signal, stopIfFinalized,
      onProgress: (p) => {
        const frac = p.fetched !== undefined ? 1 : Math.min(1, Number(p.progress) || 0);
        const pct = total ? Math.round((100 * (off + frac * span)) / total) : Math.round(frac * 100);
        const what = p.fetched !== undefined ? `reading ${p.fetched.toLocaleString()} / ${p.results.toLocaleString()} rows`
          : `${String(p.state || "").toLowerCase()}${p.scanned ? `, ${p.scanned.toLocaleString()} events` : ""}`;
        this.emit({ type: "progress", op: "loadSplunk", phase: `${label}: ${what}`, done: pct, total: 100, detail: p });
      },
      onPage: (page) => asm.addAll(colsToRows(page), cut),
    });
  }

  /** files: [{name, data: ArrayBuffer}] */
  async rpc_loadFiles({ purpose = "live", files = [] }) {
    const byName = new Map(files.map((f) => [f.name.split(/[\\/]/).pop(), f]));
    const dec = new TextDecoder();
    // a whole Python state directory (or an .fpvdb bundle) becomes the baseline directly
    if (byName.has("vectors.npy") && byName.has("vectors_meta.json")) return this.importPythonState(byName);
    const bundle = files.find((f) => /\.fpvdb$/i.test(f.name));
    if (bundle) return this.rpc_importBundle({ data: bundle.data });

    const aggs = [];
    const flowsAll = [];
    const notes = [];
    let legacy = false, sessionFiles = 0;
    // the session settings each file's sessions were cut with: logs and edge-row CSVs here, with cfg; cutOfAgg: each
    // session's, so a session is judged by its own file's cut when files cut in different ways are loaded together
    const cur = sessionParams(this.cfg), cuts = [], cutOfAgg = new Map();
    for (const f of files) {
      const text = dec.decode(f.data);
      const head = text.slice(0, 2000);
      if (isSessionsFile(f.name, head)) {
        // refused, naming the problem, when the Python CLI refuses it too (formats.js readSessionsFile); each
        // aggregate's v is the format it was cut with (aggregate.js SCHEMA_VERSION); none or 1: 0.3.0 or older
        const { data: j, sessions, formats: vs } = readSessionsFile(f.name, text, f.data);
        const old = vs.some((v) => v < FORMAT_VERSION);
        if (old) {
          legacy = true;
          notes.push(`${f.name}: sessions written by an older version, without the session cap: an always-on source IP is one long session there. `
            + "Load the raw logs, or export them again, if you can.");
        }
        // as recorded by `fortiprint export`; older versions had no cap; else assume the current settings
        const own = cleanSessionParams(j.session_params);
        const keys = own ? SESSION_PARAMS.filter((k) => Object.hasOwn(own, k) && !sameParam(own[k], cur[k])) : [];
        if (keys.length) {
          notes.push(`${f.name}: sessions were cut with ${keys.map((k) => `${k}=${fmtParam(own[k])}`).join(", ")}; `
            + `the current settings are ${keys.map((k) => `${k}=${fmtParam(cur[k])}`).join(", ")}.`);
        }
        const cut = cutWith({ ...(old ? { session_cap: 0 } : {}), ...own }, this.cfg);
        cuts.push(cut);
        for (const a of sessions) cutOfAgg.set(a, cut);
        pushAll(aggs, sessions);
        sessionFiles++;
        continue;
      }
      const firstLine = head.split(/\r?\n/, 1)[0];
      if (/\bs_start\b/.test(firstLine) && /\bservice\b/.test(firstLine)) {
        pushAll(aggs, new EdgeRowAssembler(this.cfg).addAll(parseCsvRows(text)).aggs());
        cuts.push(cur);
        sessionFiles++;
        continue;
      }
      pushAll(flowsAll, parseText(text));
      cuts.push(cur); // in file order, as the Python CLI lists them
      this.checkAbort();
    }
    // threat intel over the whole load (spec 3.4.2): every parsed flow, before sessionising, for a live load; session and
    // edge-row files hold no flows, so their sessions are matched in analysed sessions only (status none, or partial with
    // raw logs beside them)
    let contacts = null;
    if (purpose === "live") {
      if (!flowsAll.length) contacts = noContacts("no_flows");
      else {
        contacts = contactsFromFlows(flowsAll, loadEntries(this.cfg), this.cfg);
        if (sessionFiles && contacts.status === "ok") { contacts.status = "partial"; contacts.reason = "session_files"; }
      }
      this.checkAbort();
    }
    if (flowsAll.length) {
      const nets = new NetClassifier(this.cfg.internal_nets);
      pushAll(aggs, sessionize(flowsAll, this.cfg).map((s) => aggregate(s, this.cfg, nets)));
    }
    sortAggs(aggs);
    const source = { kind: "files", files: files.map((f) => f.name), flows: flowsAll.length, notes, ...(legacy ? { legacy_sessions: true } : {}),
                     ...(sessionFiles ? { session_files: true } : {}) };
    // each way the files were cut, once: files cut in different ways have no one setting, so the current ones stand for them
    // in params (each file's differences are noted above), and cuts keeps every way for detection, learning and builds
    const distinct = [];
    for (const c of cuts) if (!distinct.some((d) => !paramsDiff(d, c))) distinct.push(c);
    const params = distinct.length === 1 ? distinct[0] : cur;
    // with more than one way, each session's index in cuts (logs and edge-row CSVs: the current settings)
    const wayOfCut = new Map();
    const wayOf = (c) => {
      if (!wayOfCut.has(c)) wayOfCut.set(c, distinct.findIndex((d) => !paramsDiff(d, c)));
      return wayOfCut.get(c);
    };
    const cutIndex = distinct.length > 1 ? aggs.map((a) => wayOf(cutOfAgg.get(a) ?? cur)) : null;
    this.datasets[purpose] = { aggs, summary: summarize(aggs, source), params, cuts: distinct.length ? distinct : [cur], ...(cutIndex ? { cutIndex } : {}),
                               ...(contacts ? { contacts } : {}) };
    this.log(`Loaded ${aggs.length} sessions from ${files.length} file(s)`);
    for (const n of notes) this.log(n, "warn");
    return this.datasets[purpose].summary;
  }

  /** Detection embeds with the hashing embedder; a baseline must live in the same space. */
  checkEmbedding(dim, embedderName = "hashing") {
    if (embedderName && embedderName !== "hashing") {
      throw new Error(`This baseline was built with the "${embedderName}" embedder; the browser engine uses the hashing embedder. Rebuild it with --embedder hashing.`);
    }
    if (dim !== this.embedder.dim) {
      throw new Error(`This baseline has ${dim}-dimension vectors; the browser engine uses ${this.embedder.dim}. Rebuild it with the default hashing embedder.`);
    }
  }

  async importPythonState(byName) {
    const dec = new TextDecoder();
    const json = (name) => JSON.parse(dec.decode(byName.get(name).data));
    // validate everything before touching the current baseline
    const conf = byName.has("config.json") ? json("config.json") : {};
    const v = formatOf(conf);
    if (v > FORMAT_VERSION) throw new Error(`This Python state was built by a newer fortiprint (fingerprint format ${v}); upgrade the app to import it.`);
    if (v < FORMAT_VERSION) {
      throw new Error(`This Python state was built by an older fortiprint (fingerprint format ${v}). Rebuild it with the current fortiprint (\`fortiprint baseline\`) before importing.`);
    }
    const { shape, data } = parseNpy(byName.get("vectors.npy").data);
    this.checkEmbedding(shape[1], conf.embedder);
    const meta = json("vectors_meta.json");
    if (!Array.isArray(meta) || meta.length !== shape[0]) throw new Error("vectors.npy and vectors_meta.json disagree on row count");
    const profiles = byName.has("profiles.json") ? ProfileStore.fromJSON(json("profiles.json")) : this.profiles;
    const cfg = conf.config ? this.importedConfig(conf.config) : this.cfg;
    const store = new SparseVectorStore({ dim: shape[1], name: "baseline" });
    const rows = [];
    for (let i = 0; i < shape[0]; i++) rows.push(toSparse(data.subarray(i * shape[1], (i + 1) * shape[1])));
    store.add(rows, meta.map((m) => ({ session_id: m.session_id, entity: m.entity, start: m.start, signals: m.signals || [] })));
    const docs = meta.map((m) => ({ session_id: m.session_id, entity: m.entity, start: m.start, text: m.text, signals: (m.signals || []).map((k) => ({ kind: k })) }));
    const info = { built_at: Date.now(), source: { kind: "python-state", files: [...byName.keys()] }, sessions: store.size,
                   fingerprints: conf.fingerprints ?? null, format_version: FORMAT_VERSION, session_params: sessionParams(cfg) };
    // the stored auto-tune result described the replaced baseline: it goes with it. The state's thresholds count as set for
    // it when they are not the defaults (fortiprint tune --apply, or set by hand). Its config keys and thresholdsSet go over
    // the stored record in the same save; the other settings stay as stored
    let rec = null;
    const config = (stored) => {
      const cur = configRecord(stored);
      const c = conf.config ? this.importedConfig(conf.config, cur.cfg, { quiet: true }) : cur.cfg;
      rec = { cfg: c, settings: { ...cur.settings, thresholdsSet: importedThresholdsSet(conf.config, c) } };
      return rec;
    };
    await this.commitBaseline(store, { replace: true, docs, profiles, info, values: { config, tune: undefined } });
    this.tuneResult = null;
    const was = this.cfg;
    this.adoptConfig(rec);
    this.noteSessionChange(was);
    this.log(`Imported Python baseline: ${store.size} sessions, ${profiles.hosts.size} source IP profiles`);
    await this.dropLegacyRun();
    return { imported: "python-state", sessions: store.size };
  }

  /**
   * The config of an imported bundle or Python state over `base` (the current one): invalid values fall back
   * (each note logged unless quiet), and the local approved-source and asset-role lists are kept.
   */
  importedConfig(theirs, base = this.cfg, { quiet = false } = {}) {
    const raw = theirs && typeof theirs === "object" && !Array.isArray(theirs) ? theirs : {};
    // their lists are never used, so they are not sanitized either: no notes about entries this browser does not keep
    const own = Object.fromEntries(Object.entries(raw).filter(([k]) => !LOCAL_LISTS.includes(k)));
    // a threshold belongs to the baseline it was tuned on: one from before cap_outlier_threshold has none (as Python's
    // Config.from_dict reads it), not this browser's, tuned for the baseline being replaced
    const { cfg, notes } = sanitizeConfigWithNotes({ ...base, cap_outlier_threshold: null, ...own });
    for (const k of LOCAL_LISTS) cfg[k] = base[k];
    if (quiet) return cfg;
    for (const n of notes) this.log(n, "warn");
    const dropped = LOCAL_LISTS.filter((k) => Array.isArray(raw[k]) && raw[k].length && JSON.stringify(raw[k]) !== JSON.stringify(base[k]));
    if (dropped.length) {
      const annotations = dropped.some((k) => k === "approved_sources" || k === "asset_roles"), intel = dropped.some((k) => k.startsWith("intel_"));
      this.log(`The bundle's ${[annotations && "approved sources and asset roles", intel && "threat-intel lists (your indicators, ignore)"].filter(Boolean).join(" and ")} `
        + `were not imported: this browser keeps its own (Settings → ${[annotations && "Approved sources and asset roles", intel && "Threat intelligence"].filter(Boolean).join(", ")}).`, "info");
    }
    return cfg;
  }

  /**
   * Persist a new baseline state - vectors, documents, host profiles and
   * baseline info switch together or not at all - then adopt it in memory.
   */
  async commitBaseline(store, { replace, docs = [], profiles, info, values = {}, delDocs = [] }) {
    await this.db.commit("baseline", store, {
      replace, docs, delDocs, values: { profiles: profiles.toJSON(), baseline_info: info, ...values },
    });
    this.baseline = store;
    this.profiles = profiles;
    this.baselineInfo = info;
  }

  // ------------------------------------------------------------------ baseline
  async rpc_buildBaseline({ mode = "replace" }) {
    const append = mode === "append" && this.baseline.size > 0;
    if (append) this.refuseFuture();
    if (append && this.baselineLegacy()) throw new Error("Cannot add to a baseline built by an older version: build a new baseline (Replace) instead.");
    const ds = this.datasets.baseline;
    if (!ds?.aggs.length) throw new Error("load baseline data first (Splunk search or files)");
    // the settings the loaded sessions were cut with, which the current ones need not be (Settings may have changed since);
    // a baseline records one way, so files cut in different ways cannot make one
    const cuts = cutsOf(ds, this.cfg);
    if (cuts.length > 1) {
      throw new Error(`Cannot build a baseline from this data: its files were cut with different session settings (${cutsDiffer(cuts)}). `
        + "A baseline needs sessions cut one way: load only files cut the same way.");
    }
    const params = cuts[0];
    if (append) {
      const diff = paramsDiff(this.baselineInfo?.session_params, params);
      if (diff) throw new Error(`Cannot add to this baseline: it was built with different session settings (${diff}). Build a new baseline (Replace) instead.`);
    }
    let aggs = ds.aggs;
    let store, profiles;
    const now = readerOf(ds.summary.source), was = append ? otherReaders(this.baselineInfo, now) : [];
    if (was.length) {
      this.log(`This baseline was built ${readersOf(this.baselineInfo).size > 1 ? "partly " : ""}from ${was.map((r) => READER_NAME[r]).join(" and ")}, but this data came from ${READER_NAME[now]}. `
        + "The two describe the same traffic differently, so mixing them blurs the baseline: rebuild it from one source.", "warn");
    }
    if (append) {
      // work on copies: a cancel or failed save must leave the current baseline untouched
      store = this.baseline.clone();
      profiles = ProfileStore.fromJSON(this.profiles.toJSON());
      aggs = aggs.filter((a) => store.rowOf(a.session_id) === undefined);
    } else {
      store = new SparseVectorStore({ name: "baseline" });
      profiles = new ProfileStore();
    }
    // in time order, each session against the history before it - as live sessions are (fingerprintInOrder)
    const docs = [];
    const B = 500;
    aggs = [...aggs].sort((x, y) => x.start - y.start || (x.entity < y.entity ? -1 : x.entity > y.entity ? 1 : 0));
    for (let i = 0; i < aggs.length; i += B) {
      const fps = fingerprintInOrder(aggs.slice(i, i + B), profiles, this.cfg);
      store.add(fps.map((fp) => this.embedder.embedSparse(fp)), fps.map((fp) => ({ session_id: fp.session_id, entity: fp.entity, start: fp.start, signals: fp.signals.map((s) => s.kind) })));
      for (const fp of fps) docs.push(docOf(fp, {}, { baseline: true }));
      this.progress("buildBaseline", Math.min(i + B, aggs.length), aggs.length, "fingerprint + embed");
      await tick();
      this.checkAbort();
    }
    this.lastStep("buildBaseline", aggs.length, aggs.length, "saving to IndexedDB");
    // "in-order": each session fingerprinted against the history before it (fingerprintInOrder);
    // an appended-to baseline keeps whatever the older part was built with
    const fingerprints = mode === "replace" || this.baselineInfo?.fingerprints === "in-order" || !this.baseline.size ? "in-order" : null;
    const readers = append ? withReader(this.baselineInfo, ds.summary.source) : withReader(null, ds.summary.source);
    // an appended baseline covers both ranges
    const span = widen(append ? this.baselineInfo : null, ds.summary.from, ds.summary.to, append ? this.baseline : null);
    // the source IPs it holds, when every part of it was loaded with a source IP filter
    const sourceIps = append ? hostsUnion(this.baselineInfo?.sourceIps, ds.summary.source?.sourceIps) : ds.summary.source?.sourceIps;
    // sessions accepted as normal (Anomalies) stay listed while their vectors are kept: append keeps them, and the source IPs
    // accepting them added to the list; Replace drops both
    const accepted = append ? { ...(Array.isArray(this.baselineInfo?.accepted_ids) ? { accepted_ids: this.baselineInfo.accepted_ids } : {}),
      ...acceptedIps(this.baselineInfo, sourceIps, ds.summary.source?.sourceIps) } : {};
    const info = { built_at: Date.now(), mode, source: ds.summary.source, readers, from: span.from, to: span.to,
                   sessions: store.size, added: aggs.length, fingerprints, ...(sourceIps?.length ? { sourceIps } : {}),
                   format_version: FORMAT_VERSION, session_params: sessionParams(params), ...accepted };
    // a Replace build drops the stored auto-tune result, which described the old baseline, and the thresholds are no longer
    // set for the baseline (thresholdsSet), in the same save. Only that flag changes in the stored config record, read in the
    // save's own transaction: a Settings save made in another tab since this one loaded is kept, and this tab then uses it
    let rec = null;
    const unset = (stored) => {
      const cur = configRecord(stored);
      rec = { cfg: cur.cfg, settings: { ...cur.settings, thresholdsSet: false } };
      return rec;
    };
    await this.commitBaseline(store, { replace: !append, docs, profiles, info,
      ...(append ? {} : { values: { tune: undefined, config: unset } }) });
    if (!append) {
      this.tuneResult = null;
      const was = this.cfg;
      this.adoptConfig(rec);
      this.noteSessionChange(was);
    }
    this.datasets.baseline = null;
    this.log(`Baseline ${mode === "append" ? "extended" : "built"}: ${aggs.length} sessions added, ${store.size} total`);
    if (!append) await this.dropLegacyRun();
    return this.rpc_status();
  }

  /**
   * Auto-tune this tab's baseline and store the result with it. Refused (ConflictError, nothing stored) while the stored
   * baseline is not the one this tab holds, checked first and again in the result's save: the result would describe a
   * baseline that is no longer stored.
   */
  async rpc_tune({ outlierPct = 0.5, margin = 0.02, apply = false }) {
    this.refuseFuture();
    if (this.baselineLegacy()) throw new Error("Auto-tune needs a baseline built by this version: rebuild the baseline first.");
    if (await this.db.changedElsewhere("baseline")) throw new ConflictError("baseline");
    // the cap-boundary sessions are those of the session settings the baseline was cut with, not the current ones
    const cut = cutWith(this.baselineInfo?.session_params, this.cfg);
    const t = tune(this.baseline, { outlierPct, margin, cut, onProgress: (d, n) => this.progress("tune", d, n, "leave-one-out NN") });
    const result = {
      at: Date.now(), baseline_sessions: t.baseline_sessions, sampled: t.sampled, loo_nn: t.loo_nn, cross_host_nn: t.cross_host_nn,
      suggested_outlier_threshold: t.suggested_outlier_threshold, suggested_cluster_threshold: t.suggested_cluster_threshold,
      suggested_cap_outlier_threshold: t.suggested_cap_outlier_threshold,
      ...(t.cap_outlier_note ? { cap_outlier_note: t.cap_outlier_note } : {}), ...(t.groups ? { groups: t.groups } : {}),
      loo_hist: histogram(t.loo, { bins: 50, lo: Math.min(0, minOf(t.loo)), hi: 1 }),
      cross_hist: histogram(t.cross, { bins: 50, lo: Math.min(0, minOf(t.cross)), hi: 1 }),
      params: { outlierPct, margin },
      ...(await this.baselinePercentiles()),
    };
    await this.db.updateValueWith("tune", "baseline", (_, baselineChanged) => {
      if (baselineChanged) throw new ConflictError("baseline");
      return result;
    });
    this.tuneResult = result;
    if (apply) await this.rpc_setConfig({ cfg: appliedThresholds(result) });
    return result;
  }

  /**
   * The baseline's own measures for the threshold guidance (P2.7): percentiles over an even sample of at most 20,000
   * baseline documents. {feature_percentiles, percentiles_sampled, percentiles_docs}, plus percentiles_note when no
   * document holds measures (feature_percentiles null).
   */
  async baselinePercentiles() {
    const ids = [...this.baseline.rowOfSession.keys()];
    const m = Math.min(PERCENTILES_MAX_DOCS, ids.length);
    const sample = [];
    for (let i = 0; i < m; i++) sample.push(ids[Math.floor((i * ids.length) / m)]);
    const fp = featurePercentiles(m ? await this.db.getDocs("baseline", sample) : []);
    return { feature_percentiles: fp, percentiles_sampled: m < ids.length, percentiles_docs: m, ...(fp ? {} : { percentiles_note: PYTHON_PERCENTILES_NOTE }) };
  }

  // ------------------------------------------------------------------ detection
  async rpc_detect({ learn: wantLearn, rescore = false }) {
    this.refuseFuture();
    // a re-score judges the last run again and never adds to the baseline: its clean sessions had their chance when the
    // run was made, and one flagged then may be clean only under the new thresholds. Analyse learns as asked, else as stored
    const learn = !rescore && (wantLearn ?? this.settings.learn);
    if (rescore && this.runAggs.size && this.runLegacy()) {
      throw new Error("The last run's sessions were cut by an older version. Load the data again and run detection instead of re-scoring.");
    }
    if (this.baselineLegacy()) {
      throw new Error("The baseline was built by an older version (fingerprint format 1) and cannot be compared with this version's sessions. "
        + "Rebuild it first (Data & baseline → Build baseline).");
    }
    // params: the settings the sessions were cut with (the last run's, or the loaded data's), which the current ones need not be;
    // cuts: every way they were cut (more than one for files cut in different ways, when params holds the current settings);
    // cutIndex: then each session's way (its index in cuts), which decides whether it is a cap-boundary session
    // load: the contacts of the whole load (spec 3.4), the loaded data's, or on a re-score those stored with the run (none
    // for a run stored without them: a run made before 0.5.0 or by a tab of an older version)
    let aggs, source, params, cuts, cutIndex = null, load;
    if (rescore) {
      if (!this.runAggs.size) throw new Error("no previous run to re-score");
      aggs = sortAggs([...this.runAggs.values()]);
      source = { ...(this.run?.source || {}), rescored: true };
      load = this.runIntel ? { ...this.runIntel.load, rows: this.runIntel.contacts, searched: this.runIntel.searched } : noContacts("not_stored");
      params = cutWith(this.run?.session_params, this.cfg);
      cuts = runCuts(this.run, this.cfg);
      if (cuts.length > 1) {
        // as recorded with each result; a run from before kept none, and its session_params stand for them all
        const wayOf = new Map((this.run.results || []).map((r) => [r.session_id, r.session_cut]));
        cutIndex = aggs.map((a) => wayOf.get(a.session_id));
      }
    } else {
      const ds = this.datasets.live;
      if (!ds?.aggs.length) throw new Error("load data to analyse first (Splunk search or files)");
      aggs = ds.aggs; source = ds.summary.source;
      // a Splunk load whose contacts search did not run (or this version has none for it) keeps none
      load = ds.contacts ?? noContacts(source?.kind === "splunk" ? "no_contacts" : "no_flows");
      params = ds.params ?? sessionParams(this.cfg);
      cuts = cutsOf(ds, this.cfg);
      if (cuts.length > 1 && Array.isArray(ds.cutIndex)) cutIndex = ds.cutIndex;
    }
    const aggCuts = cutIndex ? cutIndex.map((k) => (Number.isInteger(k) && cuts[k]) || params) : params;
    if (!this.baseline.size) throw new Error("build or import a baseline first");
    const now = readerOf(source), was = otherReaders(this.baselineInfo, now);
    const warnings = []; // kept with the run, so the Overview can still show them after the toast
    if (was.length) {
      warnings.push(`The baseline was built ${readersOf(this.baselineInfo).size > 1 ? "partly " : ""}from ${was.map((r) => READER_NAME[r]).join(" and ")}, `
        + `but this data came from ${READER_NAME[now]}. They describe the same traffic differently (statistics and start logs, `
        + "ip-conn and UTM blocks, timing), so expect extra anomalies: use the same data source for both, or rebuild the baseline.");
    }
    // one text per way the sessions were cut otherwise than the baseline's (as the Python CLI)
    const paramDiffs = paramsDiffs(this.baselineInfo?.session_params, cuts);
    for (const paramDiff of paramDiffs) {
      warnings.push(`The baseline's sessions were cut with different settings (${paramDiff}). Sessions are only comparable when they are cut `
        + "the same way: rebuild the baseline after changing Settings → Sessions.");
    }
    const bh = this.baselineInfo?.sourceIps;
    if (Array.isArray(bh) && bh.length) {
      const n = this.profiles.hosts.size;
      warnings.push(`The baseline holds sessions from only ${hostList(bh)} (${n} source IP${n === 1 ? "" : "s"}). FortiPrint judges an external `
        + "peer by how many baseline source IPs reached it, so with few source IPs most external peers look rare, and source IPs outside the list "
        + "have no history: expect extra anomalies. For normal use, build the baseline without a source IP filter.");
    }
    for (const w of warnings) this.log(w, "warn");
    const runWarnings = runWarningsOf(source, warnings);
    // campaigns (spec 3.14): the baseline popularity of the run's external destinations, taken before detection
    const pop = popularitySnapshot(this.profiles, aggs);
    const report = await detect(aggs, {
      cfg: this.cfg, profiles: this.profiles, embedder: this.embedder, store: this.baseline, cut: aggCuts,
      onProgress: (d, n, phase) => this.progress("detect", d, n, phase), signal: this.signal,
    });
    // from here on: triage, the learned sessions' save and the run's save, which run to their end (lastStep)
    this.lastStep("detect", report.sessions, report.sessions, "triage and saving the run");
    // threat intel (spec 3.3, 4.1): after detection, before triage and campaigns; the clean sessions learning will add, for
    // run.intel.learned_with_listed (learning itself is unchanged by intel, spec 4.6)
    const learnable = learn && !paramDiffs.length
      ? report.results.filter((r) => !r.types.length && this.baseline.rowOf(r.session_id) === undefined).map((r) => r.session_id) : [];
    const runIntelValue = this.intelStep(aggs, report, { load, learned: learnable, source });
    analyseAll(report, { cfg: this.cfg, runWarnings });
    const fpById = new Map(report.fingerprints.map((fp) => [fp.session_id, fp]));
    const aggById = new Map(aggs.map((a) => [a.session_id, a]));
    const anomalyById = new Map(report.anomalies.map((a) => [a.session_id, a]));
    // new vs baseline (Threat IPs): each source IP's standing in the baseline as detection compared it, taken before learning
    // replaces the profiles; with the baseline's Sources setting (none recorded: internal) and min_history, so the classes stay
    // those of detection whatever the baseline or Settings become
    // (spec 3.11: for every entity and every contact-only peer, the Threat IPs rows threats.js makes of the intel hits)
    const sourceBaseline = sourceBaselineOf([...aggs.map((a) => a.entity), ...contactOnlyPeers(report.intel, aggs)], this.profiles);
    const sourceBaselineParams = { sources: this.baselineInfo?.session_params?.sources === "all" ? "all" : "internal", min_history: this.cfg.min_history };
    // campaigns in this run (display only: after the analyses, which never read them): each member anomaly gets campaign
    const flaggedVectors = {};
    for (const r of report.results) if (isFlagged(r)) flaggedVectors[r.session_id] = report.vectors[r.vectorIndex];
    const campaigns = runCampaigns(report.anomalies, aggs, this.cfg, pop, flaggedVectors);

    let learned = 0;
    if (learn && paramDiffs.length) {
      // no session of the run is added when any of them was cut otherwise
      for (const paramDiff of paramDiffs) {
        this.log(`Clean sessions were not added to the baseline: it was built with different session settings (${paramDiff}). `
          + "Rebuild the baseline to use the new settings.", "warn");
      }
    } else if (learn) {
      // same as the Python `detect --learn`: fold clean sessions into profiles and the baseline
      const clean = report.results.filter((r) => !r.types.length).map((r) => aggById.get(r.session_id))
        .filter((a) => this.baseline.rowOf(a.session_id) === undefined);
      if (clean.length) {
        const store = this.baseline.clone(), profiles = ProfileStore.fromJSON(this.profiles.toJSON());
        const fps = fingerprintInOrder(clean, profiles, this.cfg);
        store.add(fps.map((fp) => this.embedder.embedSparse(fp)), fps.map((fp) => ({ session_id: fp.session_id, entity: fp.entity, start: fp.start, signals: fp.signals.map((s) => s.kind) })));
        const { sourceIps: had, accepted_source_ips: _a, ...rest } = this.baselineInfo || {};
        const sourceIps = hostsUnion(had, source?.sourceIps);
        // the range it covers takes in the learned sessions, as an append's takes in the appended data
        const span = widen(rest, minOf(clean.map((a) => a.start)), maxOf(clean.map((a) => a.end)), this.baseline);
        const info = { ...rest, readers: withReader(this.baselineInfo, source), sessions: store.size, learned_at: Date.now(),
                       ...(span.from !== undefined ? span : {}), ...(sourceIps ? { sourceIps } : {}),
                       ...acceptedIps(this.baselineInfo, sourceIps, source?.sourceIps) };
        try {
          await this.commitBaseline(store, { replace: false, docs: fps.map((fp) => docOf(fp, {}, { baseline: true })), profiles, info });
          learned = clean.length;
        } catch (e) {
          if (!(e instanceof ConflictError)) throw e;
          this.log(`Clean sessions were not added to the baseline: ${e.message}`, "warn");
        }
      }
    }
    // none were learned after all (another tab changed the baseline): none were learned with a listed contact either
    if (!learned && report.intel?.learned_with_listed) report.intel.learned_with_listed = 0;

    const scores = report.results.map((r) => r.nn_score);
    // the unflagged sessions with a pattern that detect found from an approved source on their day: kept on their results
    // (approved: true), so the JSON export's pattern_matches say what run.patterns counted, whatever the approved list
    // says later (a re-score records them again)
    const approvedIds = new Set((report.pattern_matches || []).filter((m) => m.approved).map((m) => m.session_id));
    const run = {
      at: Date.now(), format_version: FORMAT_VERSION, app_version: APP_VERSION, session_params: sessionParams(params),
      ...(cuts.length > 1 ? { session_cuts: cuts.map(sessionParams) } : {}),
      source, sessions: report.sessions, thresholds: report.thresholds, learned, warnings, run_warnings: runWarnings,
      anomalies: report.anomalies.map(({ edges, edges_in_time_order, ...a }) => a), // edges live in the docs; the time-ordered ones come from run_aggs when needed
      results: report.results.map(({ vectorIndex, ...r }) => {
        const a = anomalyById.get(r.session_id)?.analysis;
        // with session_cuts: the session's way in them, so a re-score judges it by its own cut again
        const way = cutIndex?.[vectorIndex];
        return { ...r, ...(Number.isInteger(way) ? { session_cut: way } : {}), ...(approvedIds.has(r.session_id) ? { approved: true } : {}),
                 flows: aggById.get(r.session_id).flows,
                 level: a?.attack_assessment.level ?? null, score: a?.attack_assessment.score ?? null, label: a?.attack_assessment.label ?? null,
                 exec_class: a?.execution.class ?? null, quality: a?.evidence_quality.rating ?? null };
      }),
      cluster_evidence: clusterEvidence(report.anomalies, aggById),
      score_hist: histogram(scores, { bins: 50, lo: Math.min(0, minOf(scores)), hi: 1 }),
      // per pattern: anomalies and unflagged sessions with it (results[].patterns holds each session's keys)
      patterns: report.patterns,
      source_baseline: sourceBaseline, source_baseline_params: sourceBaselineParams,
      campaigns,
      // threat intel (spec 5.1): the sources, the matches of the run and its contacts' status and count (the rows: run_intel)
      intel: report.intel,
    };
    // live collection: every analysed session, for neighbour search and the
    // embedding map; saved together with the run (the last run wins across tabs)
    const live = new SparseVectorStore({ name: "live" });
    live.add(report.vectors, report.results.map((r) => ({ session_id: r.session_id, entity: r.entity, start: r.start, signals: r.signals })));
    const liveDocs = report.results.map((r) => docOf(fpById.get(r.session_id), {
      nn_score: r.nn_score, own_history_score: r.own_history_score, types: r.types, cluster: r.cluster,
      ...(r.cap_boundary ? { cap_boundary: true } : {}),
      edges: edgeTable(aggById.get(r.session_id), 60, this.cfg.min_timing_intervals), analysis: anomalyById.get(r.session_id)?.analysis || null,
    }));
    // run_intel: the load's contacts, stored with the run in the same commit (a re-score matches them again), tied to it by `at`
    const runIntelStored = { ...runIntelValue, at: run.at };
    await this.db.commit("live", live, { replace: true, docs: liveDocs, values: { run, run_aggs: aggs, run_intel: runIntelStored }, force: true });
    this.run = run;
    this.live = live;
    this.runAggs = aggById;
    this.runIntel = runIntelStored;
    this.destCache = new Map();
    this.threatCache = null;
    this.patternCache = null;
    this.intelCache = null;
    this.log(`Detection: ${report.sessions} sessions, ${report.anomalies.length} anomalies${learned ? `, ${learned} clean sessions learned` : ""}`);
    // the campaign history (spec 3.15): after the run is stored; a failed write keeps the run
    await this.writeHistory(run);
    return { summary: this.runSummary(), run: this.run };
  }

  /**
   * Threat intel of a detection (spec 3.3, 4.1; WP8): after detect, before triage and campaigns. With a source on, matches
   * the run's sessions and the load's contacts (attachIntel: anomaly.intel, results[].intel with the Anomalies chip, and
   * report.intel, whose contacts keep only their count: the rows are stored beside the run, run_intel); with every source
   * off, records so ({v, sources, status: "off"}, as the CLI). Never adds to run_warnings: intel does not change evidence
   * quality. Returns the run_intel value to store with the run: the load's contacts, also with intel off, for a re-score.
   */
  intelStep(aggs, report, { load, learned = [], source = null }) {
    const prep = intelPrep(this.cfg);
    const none = load.status === "none" || !Array.isArray(load.rows);
    const stored = { v: 1, contacts: none ? [] : load.rows, searched: none ? [] : [...(load.searched || [])], load: loadMeta(load), lookup_input: null };
    for (const r of report.results || []) delete r.intel;
    if (!intelOn(prep)) {
      report.intel = { v: 1, sources: prep.sources, status: "off" };
      return stored;
    }
    const { contacts, note } = contactsFor(load, prep);
    // the baseline popularity of the addresses (keyed canonical, spec 3.3.2), read before learning changes the profiles
    const addrs = new Set();
    for (const a of aggs) for (const e of a.edges) addrs.add(e.dst);
    for (const r of contacts?.rows || []) { addrs.add(r.src); addrs.add(r.dst); }
    const built = runIntel(aggs, report, prep, this.cfg, { contacts, pop: intelPopularity(this.profiles, addrs), learned, contactsNote: note });
    // the parsed flows of a file load the contacts were matched over (as the CLI records them); 0 when no contacts were
    // matched over the whole load (none stored with a re-scored run, a load without flows, a Splunk load)
    const wholeLoad = source?.kind === "files" && (contacts?.status === "ok" || contacts?.status === "partial");
    built.intel.matched_over = { flows: wholeLoad ? Number(source?.flows) || 0 : 0, session_files: !!source?.session_files };
    enrichHits(built.intel, aggs, contacts);
    built.intel.contacts = { ...built.intel.contacts, rows: built.intel.contacts.rows.length };
    // a Splunk load's contacts search (WP9): its source, time and events read, the whole-load evidence of a Splunk load
    // (matched_over.flows stays 0 there: a Splunk load has no parsed-flow count)
    if (contacts?.search) built.intel.contacts.search = { ...contacts.search };
    // the IP versions of the entries on that the search left out (not narrowable, too long): addresses of these versions
    // are matched in analysed sessions only (threats.js contactsCoverage); recorded only when there are some
    if (contacts?.left_out_v?.length) built.intel.contacts.left_out_v = [...contacts.left_out_v];
    attachIntel(report, built);
    for (const r of report.results || []) if (r.intel) r.intel.chip = listedChip(built.sessions.get(r.session_id));
    return stored;
  }

  /** Settings → Threat intelligence → Show indicators (spec 2.11): the built-in table's indicators, decoded here, in id order. */
  async rpc_intelIndicators() {
    const t = builtinTable();
    const num = (id) => Number(String(id).split(":").pop()) || 0;
    return { tag: builtinTableInfo().tag ?? null,
             indicators: t.indicators.map((i) => ({ id: i.id, value: i.value, shared: !!i.shared_egress })).sort((x, y) => num(x.id) - num(y.id)) };
  }

  async rpc_getRun() { return this.run; }

  // ------------------------------------------------------------------ analyst dispositions
  /** Accepted as normal: listed in the baseline's accepted_ids and still one of its vectors (a Replace rebuild drops both). */
  accepted(sessionId) {
    return (this.baselineInfo?.accepted_ids || []).includes(sessionId) && this.baseline.rowOf(sessionId) !== undefined;
  }

  /** Every stored disposition, and the session ids accepted as normal that are still in the baseline. */
  async rpc_dispositions() {
    await this.readDispositions();
    // a Set: the list can hold 20,000 ids (an imported bundle's), and the UI asks after every disposition change
    const ids = new Set(Array.isArray(this.baselineInfo?.accepted_ids) ? this.baselineInfo.accepted_ids : []);
    // a copy: on the page thread (no worker) the page would otherwise hold the object that later changes mutate
    return { entries: { ...this.dispositions }, accepted: [...ids].filter((id) => this.baseline.rowOf(id) !== undefined) };
  }

  /** The stored dispositions, those saved in another tab included (this tab's copy when they cannot be read). */
  async readDispositions() {
    try { this.dispositions = cleanDispositions(await this.db.getValue("dispositions")); } catch { /* keep this tab's copy */ }
    return this.dispositions;
  }

  /**
   * Change the stored dispositions in one step with fn(map), which changes the cleaned stored map in place: entries another
   * tab saved since this tab read them are kept, and calls that overlap never lose one another's changes (IndexedDB runs the
   * steps in order). This tab then uses the map written. A new object each time: what the page was given is never changed.
   */
  async updateDispositions(fn) {
    this.dispositions = await this.db.updateValue("dispositions", (stored) => {
      const d = cleanDispositions(stored);
      fn(d);
      trimDispositions(d);
      return d;
    });
    return this.dispositions;
  }

  /**
   * Record the analyst's disposition of an anomaly of the last run (label null deletes it). The note is kept when none is
   * given. Only this session's entry changes in the stored map (updateDispositions).
   */
  async rpc_setDisposition({ sessionId, label = null, note } = {}) {
    if (label !== null && !DISPOSITION_LABELS.includes(label)) {
      throw new Error(`Unknown disposition "${label}": use true_positive, false_positive, expected or unknown.`);
    }
    if (note !== undefined && note !== null && typeof note !== "string") throw new Error("A note must be text.");
    if (typeof note === "string" && note.length > DISPOSITION_NOTE_MAX) throw new Error("A note can be at most 500 characters.");
    this.refuseFuture();
    let entryOf = null; // the new entry from the stored one (whose note it keeps)
    if (label !== null) {
      if (this.runLegacy()) throw new Error("Dispositions need a detection run from this version: run detection again.");
      const a = typeof sessionId === "string" ? this.run?.anomalies.find((x) => x.session_id === sessionId) : null;
      if (!a) throw new Error("Dispositions are kept for anomalies of the last run.");
      const aa = a.analysis?.attack_assessment;
      entryOf = (prev) => ({
        label, note: note ?? prev?.note ?? "", at: Date.now(), entity: a.entity, start: a.start,
        level: aa?.level ?? null, exec_class: a.analysis?.execution?.class ?? null,
        patterns: [...new Set((aa?.patterns || []).map((p) => p.key))], types: [...(a.types || [])],
      });
    }
    const d = await this.updateDispositions((m) => {
      if (entryOf) m[sessionId] = entryOf(Object.hasOwn(m, sessionId) ? m[sessionId] : null);
      else if (typeof sessionId === "string" && Object.hasOwn(m, sessionId)) delete m[sessionId];
    });
    return { sessionId, entry: typeof sessionId === "string" && Object.hasOwn(d, sessionId) ? d[sessionId] : null };
  }

  /**
   * Add a session of the last run to the baseline as normal behaviour (P2.6): its host's history is updated first and the
   * session is then fingerprinted against it, so the vector stored is the one a re-score computes. No disposition is set;
   * the run itself is unchanged until it is re-scored.
   */
  async rpc_acceptAsNormal({ sessionId } = {}) {
    this.refuseFuture();
    if (this.baselineLegacy() || this.runLegacy()) throw new Error("Accept as normal needs a baseline and a detection run from this version.");
    if (this.baseline.rowOf(sessionId) !== undefined) throw new Error("This session is already in the baseline.");
    const agg = this.runAggs.get(sessionId);
    if (!agg) throw new Error("The session's data is no longer loaded: run detection again.");
    // the settings the session was cut with (the run's), which the current ones need not be; a run from files cut in
    // different ways is refused when any of them differs, as learning is
    const diff = paramsDiffs(this.baselineInfo?.session_params, runCuts(this.run, this.cfg)).join("; ");
    if (diff) throw new Error(`Cannot add to this baseline: it was built with different session settings (${diff}). Build a new baseline (Replace) instead.`);
    // work on copies: a failed save must leave the current baseline untouched
    const store = this.baseline.clone(), profiles = ProfileStore.fromJSON(this.profiles.toJSON());
    profiles.update(agg);
    const fp = fingerprintAgg(agg, profiles, this.cfg);
    store.add([this.embedder.embedSparse(fp)], [{ session_id: fp.session_id, entity: fp.entity, start: fp.start, signals: fp.signals.map((s) => s.kind) }]);
    const at = Date.now();
    const info = this.baselineInfo || {};
    const ids = Array.isArray(info.accepted_ids) ? info.accepted_ids.filter((x) => x !== sessionId) : [];
    // the range it covers takes in the session, as learning does (an undo leaves it: the session's history stays)
    const span = widen(info, agg.start, agg.end, this.baseline);
    // a baseline of only some source IPs holds this session's too now, as learning adds the run's: its source IP joins the
    // list unless an entry covers it, and is kept in accepted_source_ips so that an undo can take it out again
    const ip = parseHosts([agg.entity]).hosts[0], list = Array.isArray(info.sourceIps) && info.sourceIps.length ? info.sourceIps : null;
    const add = list && ip && !list.some((h) => cidrEntry(h)?.contains(agg.entity)) ? ip : null;
    const ips = add ? { sourceIps: parseHosts([...list, add]).hosts,
                        accepted_source_ips: [...new Set([...(Array.isArray(info.accepted_source_ips) ? info.accepted_source_ips : []), add])] } : {};
    await this.commitBaseline(store, {
      replace: false, docs: [docOf(fp, { accepted_at: at }, { baseline: true })], profiles,
      info: { ...info, ...(span.from !== undefined ? span : {}), sessions: store.size, accepted_ids: [...ids, sessionId], ...ips },
    });
    this.log(`Added ${sessionId} to the baseline as normal behaviour.`);
    return { sessionId, accepted_at: at, sessions: store.size };
  }

  /** Take a session accepted as normal out of the baseline's vectors, and its document with it; the history it added to its host stays. */
  async rpc_undoAccept({ sessionId } = {}) {
    this.refuseFuture();
    if (!this.accepted(sessionId)) throw new Error("This session was not accepted as normal.");
    const store = this.baseline.clone();
    const { entity } = store.meta(store.rowOf(sessionId));
    store.remove([sessionId]);
    const { sourceIps, accepted_source_ips: added, ...info } = this.baselineInfo;
    // the source IP its accept added to the list goes again, unless another session of the baseline is from it
    const ip = parseHosts([entity]).hosts[0];
    const drop = Array.isArray(added) && added.includes(ip) && ![...store.rows()].some((r) => store.meta(r).entity === entity);
    const list = Array.isArray(sourceIps) ? sourceIps.filter((h) => !drop || h !== ip) : sourceIps;
    const left = Array.isArray(added) ? added.filter((h) => !drop || h !== ip) : [];
    await this.commitBaseline(store, {
      replace: false, profiles: this.profiles, delDocs: [sessionId],
      info: { ...info, sessions: store.size, accepted_ids: info.accepted_ids.filter((x) => x !== sessionId),
              ...(list?.length ? { sourceIps: list } : {}), ...(left.length ? { accepted_source_ips: left } : {}) },
    });
    this.log(`Removed ${sessionId} from the baseline's vectors.`);
    return { sessionId, sessions: store.size };
  }

  // ------------------------------------------------------------------ destinations
  /**
   * The Destinations view (P2.5): destinationRows of the last run for kind and scope, the first `limit` of those matching
   * the text filter q (destinationFilter); total counts every match. The full sorted list is kept per run, kind and scope,
   * so another page or filter only slices it; the two lists used last are kept.
   */
  async rpc_destinations({ kind = "dst", scope = "all", limit = 500, q = "" } = {}) {
    if (!this.run) throw new Error("run a detection first");
    if (!DEST_KINDS.includes(kind)) throw new Error(`unknown destinations kind ${kind}`);
    if (scope !== "all" && scope !== "anomalies") throw new Error(`unknown destinations scope ${scope}`);
    const key = `${this.run.at}|${kind}|${scope}`;
    let rows = this.destCache.get(key);
    if (rows) this.destCache.delete(key); // re-inserted below: most recently used last
    else rows = destinationRows(this.runAggs.values(), new Set(this.run.anomalies.map((a) => a.session_id)), { kind, scope });
    this.destCache.set(key, rows);
    while (this.destCache.size > 2) this.destCache.delete(this.destCache.keys().next().value);
    const hit = destinationFilter(q, { listed: listedSetOf(this.run) });
    const matched = hit ? rows.filter(hit) : rows;
    const n = Number.isInteger(limit) && limit > 0 ? limit : 500;
    // the Intel column (spec 2.8): a destination's listing, for kinds dst and pair; null with the reason when not looked up
    const view = this.runIntelView();
    const page = kind === "dst_service" ? matched.slice(0, n) : matched.slice(0, n).map((r) => ({ ...r, intel: view.on ? view.state(r.dst) : null }));
    return { rows: page, total: matched.length, kind, scope, intel: { on: view.on, reason: view.reason, coverage: view.coverage ?? null } };
  }

  /** The run's listed-address view (intelView), built once per run: dropped with the run, a new run and a reload. */
  runIntelView(run = this.run) {
    if (this.intelCache?.run !== run) this.intelCache = { run, view: intelView(run) };
    return this.intelCache.view;
  }

  // ------------------------------------------------------------------ Threat IPs
  /**
   * The last run's Threat IPs state (threats.js): the run it is of (`run`: every threat RPC reads this, never this.run, so an
   * answer that waits for a read while a detection or a clear ends is still of one run), its per-source rollup, the summary
   * per scope, the sorted source rows per (sort, dir) with the two used last kept (as the Destinations lists), the listed and
   * rare addresses per scope and the source IPs that contacted an address. Built at the first call for a run; dropped with
   * the run, a new run and a reload. Each answer carries `at`, the run's time, so the page can tell answers of another run.
   */
  threatState() {
    if (!this.run) throw new Error("run a detection first");
    if (this.threatCache?.at !== this.run.at) {
      this.threatCache = { at: this.run.at, run: this.run, roll: threatRollup(this.run, this.runAggs.values(), this.cfg), summaries: new Map(),
                           sorted: new Map(), addresses: new Map(), contacted: new Map() };
    }
    return this.threatCache;
  }

  /** The scope asked for, else the default: every source IP when the run analysed external ones, else the internal ones. */
  threatScope(st, scope) {
    const sc = scope ?? (st.roll.hasExternal ? "all" : "internal");
    if (!SCOPES.includes(sc)) throw new Error(`unknown scope ${sc}`);
    return sc;
  }

  /** The source rows of a filter in the order asked for (threats.js sortSources, filterSources). */
  threatRows(st, { show = "flagged_or_intel", q = "", chips = [], sort = "default", dir = "desc", scope = null } = {}) {
    if (dir !== "asc" && dir !== "desc") throw new Error(`unknown sort direction ${dir}`);
    const key = `${sort}|${dir}`;
    let rows = st.sorted.get(key);
    if (rows) st.sorted.delete(key); // re-inserted below: most recently used last
    else rows = sortSources(st.roll.rows, sort, dir);
    st.sorted.set(key, rows);
    while (st.sorted.size > 2) st.sorted.delete(st.sorted.keys().next().value);
    const contacted = (address) => {
      if (!st.contacted.has(address)) {
        st.contacted.set(address, contactedBy(st.roll, st.run, address));
        while (st.contacted.size > 8) st.contacted.delete(st.contacted.keys().next().value);
      }
      return st.contacted.get(address);
    };
    return filterSources(rows, { scope: this.threatScope(st, scope), show, q, chips, contacted });
  }

  /** A row as served: with its current tags (Settings: approved sources, asset roles) and its sessions' dispositions. */
  servedThreatRow(st, row, dispositions) {
    // the Intel cell's listed addresses (spec 2.2) for a source IP with hits
    const hits = row.intel?.rank > 0 ? st.roll.intel.per.get(row.ip)?.hits : null;
    return { ...row, tags: tagsOf(row, this.cfg, st.roll), dispositions: dispositionCounts(st.roll, row.ip, dispositions),
             ...(hits?.length ? { intel_cell: intelCellOf(st.run, hits) } : {}) };
  }

  /** Threat IPs: the tiles, the activity series, the change line and the notes of the last run, for a scope. */
  async rpc_threatSummary({ scope = null } = {}) {
    const st = this.threatState();
    const sc = this.threatScope(st, scope);
    if (!st.summaries.has(sc)) st.summaries.set(sc, summaryOf(st.roll, st.run, sc));
    return { ...st.summaries.get(sc), at: st.at };
  }

  /** Threat IPs: a page of the source table (offset, limit) for a Show option, search text, chips, sort and scope. */
  async rpc_threatSources({ show, q, chips, sort, dir, scope, offset = 0, limit = 500 } = {}) {
    const st = this.threatState();
    const rows = this.threatRows(st, { show, q, chips, sort, dir, scope }), sc = this.threatScope(st, scope);
    const from = Number.isInteger(offset) && offset > 0 ? offset : 0, n = Number.isInteger(limit) && limit > 0 ? limit : 500;
    const disp = await this.readDispositions(); // st only from here on: a run may end or be cleared meanwhile
    return { rows: rows.slice(from, from + n).map((r) => this.servedThreatRow(st, r, disp)), total: rows.length, offset: from, scope: sc, at: st.at };
  }

  /** Threat IPs: one source IP's panel (threats.js sourcePanel), with its raw-events search and each hit's. */
  async rpc_threatSource({ ip } = {}) {
    const st = this.threatState();
    if (typeof ip !== "string" || !st.roll.byIp.has(ip)) throw new Error(`unknown source IP ${ip}`);
    // everything of the run before the dispositions read: a run may end or be cleared meanwhile
    const rescored = !!st.run.source?.rescored;
    const spl = st.roll.byIp.get(ip).contact_only ? null : buildRawEventsSpl(this.cfg, ip, this.drillSource("live"));
    const drill = this.drillSource("live");
    const disp = await this.readDispositions();
    const p = sourcePanel(st.roll, ip, disp);
    // each threat-intel hit with the SPL of the raw events between its two addresses (its "Events in Search")
    const hits = p.hits.map((h) => ({ ...h, ...hitRefs(st.run, h.addr), spl: buildPairEventsSpl(this.cfg, h.peer, h.addr, drill) }));
    return { ...p, hits, row: this.servedThreatRow(st, p.row, disp), rescored, spl, at: st.at };
  }

  /** Threat IPs: a page of the listed and rare addresses (at most 2,000 built; `more` the rest) for a search text and scope. */
  async rpc_threatAddresses({ q = "", scope = null, offset = 0, limit = 500 } = {}) {
    const st = this.threatState();
    const sc = this.threatScope(st, scope);
    if (!st.addresses.has(sc)) st.addresses.set(sc, addressRows(st.roll, st.run, sc));
    const all = st.addresses.get(sc), hit = addressSearch(q);
    const rows = hit ? all.rows.filter(hit) : all.rows;
    const from = Number.isInteger(offset) && offset > 0 ? offset : 0, n = Number.isInteger(limit) && limit > 0 ? limit : 500;
    return { rows: rows.slice(from, from + n), total: rows.length, more: all.more, offset: from, scope: sc, at: st.at };
  }

  /**
   * Threat IPs: one listed or rare address's hits (threats.js addressHits) for the source IPs in the scope (as its row in
   * the second table counts them), each with the SPL of the raw events between its two addresses (spl.js
   * buildPairEventsSpl, both quoted: they come from events) for its "Events in Search".
   */
  async rpc_threatAddress({ address, scope = null } = {}) {
    const st = this.threatState();
    if (typeof address !== "string" || !address) throw new Error("no address");
    const sc = this.threatScope(st, scope);
    const drill = this.drillSource("live");
    const hits = addressHits(st.roll, st.run, address, sc).map((h) => ({ ...h, ...hitRefs(st.run, h.addr), spl: buildPairEventsSpl(this.cfg, h.peer, h.addr, drill) }));
    return { address, hits, scope: sc, at: st.at };
  }

  /** Threat IPs: the CSV of every row of the current filter and order: the source table (what "sources") or the addresses. */
  async rpc_threatExport({ what = "sources", show, q, chips, sort, dir, scope } = {}) {
    const st = this.threatState();
    if (what === "addresses") {
      const sc = this.threatScope(st, scope);
      if (!st.addresses.has(sc)) st.addresses.set(sc, addressRows(st.roll, st.run, sc));
      const hit = addressSearch(q), rows = st.addresses.get(sc).rows;
      return { text: addressesCsv(hit ? rows.filter(hit) : rows), mime: "text/csv", at: st.at };
    }
    if (what !== "sources") throw new Error(`unknown export ${what}`);
    const rows = this.threatRows(st, { show, q, chips, sort, dir, scope });
    const disp = await this.readDispositions(); // st only from here on
    return { text: sourcesCsv(rows.map((r) => this.servedThreatRow(st, r, disp))), mime: "text/csv", at: st.at };
  }

  // ------------------------------------------------------------------ Patterns
  /**
   * The last run's Patterns state: the run it is of (`run`: rpc_patterns reads this, never this.run, so an answer that
   * waits for the documents' read while a detection or a clear ends is still of one run), its pattern index
   * (patternIndex) and the drill-down lists per (pattern, Hide approved sources), the two used last kept. Built at the
   * first call for a run; dropped with the run, a new run and a reload.
   */
  patternState() {
    if (!this.run) throw new Error("run a detection first");
    if (this.patternCache?.at !== this.run.at) this.patternCache = { at: this.run.at, run: this.run, index: patternIndex(this.run), lists: new Map() };
    return this.patternCache;
  }

  /**
   * The Patterns tab (spec 2.3), from run.patterns, run.results and run.anomalies: view "library" (the pattern rows and the
   * footer's totals), "sessions" (one pattern's drill-down: a page of at most 50 sessions from offset, flagged first, with
   * the first evidence line of each, or the reason for none (sessionEvidence): an anomaly's from its triage, an unflagged
   * session's from its live document, so a page reads at most 50 documents) or "catalogue" (the detection catalogue with this run's sessions per signal and the
   * current thresholds). hideApproved (on by default) leaves the unflagged sessions from approved sources out of the
   * not-flagged counts and the drill-down, and names how many. Each answer carries `at`, the run's time.
   */
  async rpc_patterns({ view = "library", key = null, offset = 0, limit = PATTERN_PAGE, hideApproved = true } = {}) {
    const st = this.patternState();
    const hide = hideApproved !== false;
    if (view === "library") return { ...patternLibrary(st.index, { hideApproved: hide }), at: st.at };
    if (view === "catalogue") return { ...patternCatalogue(st.run, this.cfg), at: st.at };
    if (view !== "sessions") throw new Error(`unknown patterns view ${view}`);
    if (!st.index.keys.includes(key)) throw new Error(`unknown pattern ${key}`);
    const lk = `${key}|${hide}`;
    let list = st.lists.get(lk);
    if (list) st.lists.delete(lk); // re-inserted below: most recently used last
    else list = patternSessions(st.index, key, { hideApproved: hide });
    st.lists.set(lk, list);
    while (st.lists.size > 2) st.lists.delete(st.lists.keys().next().value);
    const from = Number.isInteger(offset) && offset > 0 ? offset : 0;
    const n = Number.isInteger(limit) && limit > 0 ? Math.min(limit, PATTERN_PAGE) : PATTERN_PAGE;
    const page = list.slice(from, from + n);
    // the unflagged sessions' evidence: their live documents hold their signals and features (docOf in rpc_detect);
    // listed_contact's are not read (a listing is not in the signals)
    const read = key !== "listed_contact";
    const ids = read ? page.filter((e) => !e.flagged).map((e) => e.session_id) : [];
    const docs = ids.length ? await this.db.getDocs("live", ids) : [];
    const docById = new Map(ids.map((sid, i) => [sid, docs[i]]));
    const anomalyById = new Map(st.run.anomalies.map((a) => [a.session_id, a]));
    const rows = page.map((e) => ({ ...e, ...sessionEvidence(e, key, e.flagged ? anomalyById.get(e.session_id) : null, docById.get(e.session_id), { read }) }));
    const hidden = hide ? st.index.by.get(key).unflagged.filter((e) => e.approved).length : 0;
    // its source IPs in the list's order (flagged first), for "Show in network graph"
    const sources = [...new Set(list.map((e) => e.entity))];
    return { key, rows, total: list.length, offset: from, limit: n, hidden, sources, age: st.index.age, at: st.at };
  }

  /**
   * The Campaigns tab (spec 2.4). Scope "run" ("This run": run.campaigns) or "days" (the campaign history, read here, never
   * at init). {scope, history: {on, days, first, last, sessions, approved, missing (why the history does not hold the last
   * analysis, or null), error}, age (campaignAge; "days" also without a run), rows (in the default order; across days the
   * cluster-only groups only with showClusterOnly), cluster_only (how many), approved_left_out, flagged, similar_skipped and
   * similar_max (This run), timeline, detail (of `id`; across days a merged id gives the campaign it joined), at}. With
   * summary, only {scope, history, at}: the Settings page's Clear campaign history… asks for the numbers, which are the
   * stored history's also while the history is off (it still deletes it); while it is on, history.campaigns also counts its
   * campaigns that are not cluster-only (the Overview's Campaigns tile). history.newer: a newer version
   * wrote the stored history (it is neither read nor changed).
   */
  async rpc_campaigns({ scope = "run", id = null, showClusterOnly = false, summary = false } = {}) {
    if (scope !== "run" && scope !== "days") throw new Error(`unknown campaigns scope ${scope}`);
    const run = this.run;
    const on = this.historyOn();
    const h = on ? await this.readHistory() : summary ? await this.storedHistory() : null;
    const history = { on, ...(h ? historyHead(h) : {}), ...(h?.newer ? { newer: true } : {}), missing: null, error: this.historyError?.message ?? null };
    const meta = run ? historyRunMeta(run, this.cfg, this.baselineInfo) : null;
    if (on && h && !h.newer && run) {
      const age = campaignAge(run);
      if (age) history.missing = age === "before_050" ? "it was made before 0.5.0 (re-score it to add it)" : "it was made by an older version";
      else if (this.historyError && this.historyError.run === meta.key) history.missing = `saving it failed (${this.historyError.message})`;
      else if (!h.runs.some((r) => r.key === meta.key)) {
        history.missing = "it was analysed while the history was off, or the history was cleared or has aged it out since";
      }
    }
    if (summary) {
      // the Overview's Campaigns tile (spec 2.7): the campaigns across days that the list shows by default (not cluster-only)
      if (on && h && !h.newer) history.campaigns = historyCampaigns(h).filter((c) => c.cluster_only !== true).length;
      return { scope, history, at: run?.at ?? null };
    }
    if (scope === "days") {
      if (!on) return { scope, history, age: null, rows: [], cluster_only: 0, approved_left_out: 0, flagged: 0, timeline: null, detail: null, at: run?.at ?? null };
      await this.readDispositions();
      const camps = historyCampaigns(h);
      const intelOn = run ? intelOnFor(run) : false;
      const all = historyRows(h, camps, { runKey: meta?.key ?? null, intelOn, dispositions: this.dispositions });
      const rows = showClusterOnly ? all : all.filter((r) => !r.cluster_only);
      const runSids = new Set((run?.anomalies || []).map((a) => a.session_id));
      return {
        scope, history, age: null, rows, cluster_only: all.filter((r) => r.cluster_only).length, approved_left_out: history.approved,
        flagged: h.entries.length, timeline: historyTimeline(h, camps, rows),
        detail: typeof id === "string" ? historyDetail(h, camps, id, { runSids, intelOn, dispositions: this.dispositions }) : null, at: run?.at ?? null,
      };
    }
    if (!run) throw new Error("run a detection first");
    const base = { scope: "run", history, at: run.at, flagged: (run.anomalies || []).filter(isFlagged).length };
    const age = campaignAge(run);
    if (age) return { ...base, age, rows: [], cluster_only: 0, approved_left_out: 0, timeline: null, detail: null };
    await this.readDispositions(); // those saved in another tab too
    const dispositions = this.runLegacy() ? {} : this.dispositions;
    const rows = campaignRows(run, dispositions);
    return {
      ...base, age: null, rows, cluster_only: rows.filter((r) => r.cluster_only).length,
      approved_left_out: run.campaigns.approved_left_out || 0, similar_skipped: run.campaigns.similar_skipped || 0,
      similar_max: CAMPAIGN_SIMILAR_MAX, timeline: campaignTimeline(run, rows),
      detail: typeof id === "string" ? campaignDetail(run, id, dispositions) : null,
    };
  }

  // ------------------------------------------------------------------ vector DB queries
  collectionOf(sessionId) {
    if (this.live.rowOf(sessionId) !== undefined) return ["live", this.live];
    if (this.baseline.rowOf(sessionId) !== undefined) return ["baseline", this.baseline];
    return [null, null];
  }

  async rpc_sessionDetail({ sessionId }) {
    const [name, coll] = this.collectionOf(sessionId);
    if (!name) throw new Error(`unknown session ${sessionId}`);
    // a session without a document (an imported bundle's malformed one was dropped) shows what its row knows
    const row = coll.meta(coll.rowOf(sessionId));
    const doc = (await this.db.getDoc(name, sessionId)) || { session_id: sessionId, entity: row.entity, start: row.start };
    const anomaly = this.run?.anomalies.find((a) => a.session_id === sessionId) || null;
    // none for a live session whose vectors are in another format than the baseline's (rpc_neighbours refuses)
    const neighbours = name === "live" && this.mixedFormats() ? null : await this.rpc_neighbours({ sessionId, k: 5 });
    // what the session's CLUSTER has in common (runs made by an older version have none)
    const clusterEvidence = (anomaly?.cluster?.id && this.run.cluster_evidence?.[anomaly.cluster.id]) || null;
    // accepted as normal: when (its baseline document's accepted_at)
    const accepted = this.accepted(sessionId) ? { at: (await this.db.getDoc("baseline", sessionId))?.accepted_at ?? null } : null;
    // the thresholds the run compared the session with (the session panel's Result line)
    const thresholds = name === "live" ? this.run?.thresholds ?? null : null;
    // an unflagged session of the run with pattern matches (listed, not assessed): its keys and whether detect found it
    // from an approved source (recorded on the result, as run.patterns counted it)
    const result = name === "live" && this.run?.patterns ? this.run.results.find((r) => r.session_id === sessionId) : null;
    const listed = result && !result.types?.length && result.patterns?.length ? { patterns: [...result.patterns], approved: result.approved === true } : null;
    return { collection: name, doc, anomaly, neighbours, clusterEvidence, accepted, thresholds, listed, intel: this.sessionIntelOf(name, sessionId),
             spl: buildRawEventsSpl(this.cfg, doc?.entity || sessionId.split("@")[0], this.drillSource(name)) };
  }

  /**
   * The session panel's Threat intel section of a session of the last run (sessionIntel), each line with the SPL of its
   * Events in Search (the raw events between the session's source IP and the address; a listed source IP: its own), the
   * coverage of the run's contacts and, for a run made before 0.5.0, its reason; null for a baseline session.
   */
  sessionIntelOf(name, sessionId) {
    const agg = name === "live" ? this.runAggs.get(sessionId) : null;
    if (!agg || !this.run) return null;
    if (this.runLegacy()) return { reason: "before_040" };
    const si = sessionIntel(this.run, agg);
    if (!si.lines) return si;
    const drill = this.drillSource("live");
    return { ...si, coverage: contactsCoverage(this.run.intel, agg.entity),
             lines: si.lines.map((l) => ({ ...l, spl: l.role === "source" ? buildRawEventsSpl(this.cfg, agg.entity, drill)
               : buildPairEventsSpl(this.cfg, agg.entity, l.address, drill) })) };
  }

  /** The source settings a collection's sessions were read with (else the current ones), for drill-down. */
  drillSource(collection) {
    const s = collection === "live" ? (this.run?.source || this.datasets.live?.summary.source) : this.baselineInfo?.source;
    // versions before 0.2.0 read raw events only and stored no mode
    const mode = s?.kind === "splunk" ? s.mode ?? "raw" : null;
    if (!SOURCES.includes(mode)) return sourceOf(this.settings);
    // never a stored base search: an imported bundle's could carry any SPL into the Search link.
    // The data model and filter are validated below (one line, no pipes).
    const keep = Object.fromEntries(["dataModel", "dmFilter"].filter((k) => typeof s[k] === "string").map((k) => [k, s[k]]));
    const out = sourceOf({ ...this.settings, source: mode, ...keep });
    return validateSource(out).length ? sourceOf(this.settings) : out;
  }

  /** Nearest baseline sessions: any host, same host, other hosts. */
  async rpc_neighbours({ sessionId, k = 5 }) {
    const [name, coll] = this.collectionOf(sessionId);
    if (!coll) return null;
    if (name === "live" && this.mixedFormats()) throw new Error(otherFormat("Neighbour search"));
    const row = coll.rowOf(sessionId);
    const q = coll.sparse(row);
    const entity = coll.entities[coll.entityOf[row]];
    // never return the session as its own neighbour - also when a learned live
    // session has a copy in the baseline
    const own = this.baseline.rowOf(sessionId);
    const ex = own !== undefined ? { excludeRows: [own] } : {};
    const groups = {
      any: this.baseline.search(q, k, ex),
      same_host: this.baseline.search(q, 3, { ...ex, onlyEntity: entity }),
      other_hosts: this.baseline.search(q, k, { excludeEntity: entity }),
    };
    const sids = [...new Set(Object.values(groups).flat().map((h) => h.meta.session_id))];
    const docs = await this.db.getDocs("baseline", sids);
    const text = new Map(sids.map((s, i) => [s, docs[i]?.text || null]));
    for (const g of Object.values(groups)) for (const h of g) h.text = text.get(h.meta.session_id);
    return groups;
  }

  /** Vector DB console: query-by-example with filters. */
  async rpc_query({ sessionId, k = 10, collection = "baseline", excludeEntity, onlyEntity, after, before, minScore }) {
    const [, src] = this.collectionOf(sessionId);
    if (!src) throw new Error(`unknown session ${sessionId}`);
    const q = src.sparse(src.rowOf(sessionId));
    const target = collection === "live" ? this.live : this.baseline;
    if (src !== target && this.mixedFormats()) throw new Error(otherFormat("The vector search"));
    const opts = {};
    if (excludeEntity) opts.excludeEntity = excludeEntity;
    if (onlyEntity) opts.onlyEntity = onlyEntity;
    if (after) opts.after = after;
    if (before) opts.before = before;
    const own = target.rowOf(sessionId);
    if (own !== undefined) opts.excludeRows = [own];
    const t0 = performance.now();
    let hits = target.search(q, k, opts);
    const ms = performance.now() - t0;
    if (minScore !== undefined && minScore !== null && minScore !== "") hits = hits.filter((h) => h.score >= Number(minScore));
    const docs = await this.db.getDocs(collection, hits.map((h) => h.meta.session_id));
    hits.forEach((h, i) => { h.text = docs[i]?.text || null; });
    return { hits, ms, searched: target.size, query: { sessionId, nnz: q.idx.length } };
  }

  async rpc_vdbStats() {
    const summarise = (s) => {
      const st = s.stats();
      const pl = [...st.posting_lengths].filter((x) => x > 0);
      delete st.posting_lengths;
      return { ...st, posting_hist: histogram(pl.map((x) => Math.log10(x)), { bins: 30 }) };
    };
    return { backend: this.db.backend.kind, persistent: this.db.persistent, storage: await this.db.estimate(),
             collections: await this.db.list(), baseline: summarise(this.baseline), live: summarise(this.live) };
  }

  async rpc_prompt({ sessionId }) {
    if (this.runLegacy()) throw new Error("The LLM prompt needs a detection run from this version: run detection again.");
    const a = this.run?.anomalies.find((x) => x.session_id === sessionId);
    if (!a) throw new Error("prompts are built for anomalies of the last run");
    // the connections in first-contact order from the run's aggregate, else the stored table's rows
    // sorted by first contact (its "more edges omitted" note last)
    const agg = this.runAggs.get(sessionId);
    let edges;
    if (agg) edges = edgeSequence(agg, 40, this.cfg.min_timing_intervals);
    else {
      const rows = (await this.db.getDoc("live", sessionId))?.edges || [];
      const timed = rows.filter((e) => Number.isFinite(e?.offset_s));
      edges = [...timed.sort((x, y) => x.offset_s - y.offset_s), ...rows.filter((e) => !timed.includes(e))];
    }
    const ev = { ...a, edges_in_time_order: edges };
    annotateAnomaly(ev, this.cfg, this.run.run_warnings || []); // on a copy: the stored run keeps its own
    return { prompt: buildPrompt(ev) };
  }

  // ------------------------------------------------------------------ visual data
  async rpc_graph({ scope = "anomalies", entity = null, entities = null, maxSessions = 2500, layout = "force", iterations = 300 }) {
    if (!this.run) throw new Error("run a detection first");
    const view = this.runIntelView();
    const data = buildGraph(this.run, this.runAggs, {
      scope, entity, entities, maxSessions, peerPopularity: (dst) => this.profiles.peerPopularity(dst, null),
      // the listed-node ring (spec 2.9): addresses with a usable permitted or attempted match
      listedOf: view.on ? (addr) => { const st = view.state(addr); return st && (st.state === "listed" || st.state === "listed_blocked") ? st : null; } : null,
    });
    data.pos = layout === "columns" ? columnsLayout(data)
      : forceLayout(data, { iterations, onProgress: (d, n, p) => this.progress("graph", d, n, p) });
    return data;
  }

  async rpc_embeddingMap({ method = "pca", maxBaseline = 4000, maxLive = 4000, k = 15 }) {
    if (this.mixedFormats()) throw new Error(otherFormat("The embedding map"));
    const items = [];
    const flagged = new Set((this.run?.anomalies || []).map((a) => a.session_id));
    // an even sample of each store - but every flagged live session is drawn, however many sessions there are
    const pick = (store, max, kind) => {
      const rows = [...store.rows()];
      const must = kind === "live" ? rows.filter((r) => flagged.has(store.sessionIds[r])) : [];
      const rest = must.length ? rows.filter((r) => !flagged.has(store.sessionIds[r])) : rows;
      const step = Math.max(1, Math.ceil(rest.length / Math.max(1, max - must.length)));
      const add = (r) => items.push({ kind, row: r, sparse: store.sparse(r), entity: store.entities[store.entityOf[r]], session_id: store.sessionIds[r] });
      must.forEach(add);
      for (let i = 0; i < rest.length; i += step) add(rest[i]);
      return rows.length;
    };
    const nb = pick(this.baseline, maxBaseline, "baseline");
    const nl = pick(this.live, maxLive, "live");
    if (items.length < 3) throw new Error("need a baseline (and ideally a detection run) to draw the map");
    const runById = new Map((this.run?.results || []).map((r) => [r.session_id, r]));
    let xy, edges = [];
    if (method === "umap") {
      ({ xy, edges } = await umapLayout(items, this.baseline.dim, { k, signal: this.signal, onProgress: (d, n, p) => this.progress("embeddingMap", d, n, p) }));
    } else {
      ({ xy } = pca2(items.map((x) => x.sparse), this.baseline.dim));
    }
    const points = items.map((x, i) => {
      const r = x.kind === "live" ? runById.get(x.session_id) : null;
      return { session_id: x.session_id, entity: x.entity, kind: x.kind, x: xy[2 * i], y: xy[2 * i + 1],
               types: r?.types || [], cluster: r?.cluster || null, nn_score: r?.nn_score ?? null };
    });
    const drawn = (kind) => points.reduce((a, p) => a + (p.kind === kind), 0);
    return { method, points, edges, sampled: { baseline: [drawn("baseline"), nb], live: [drawn("live"), nl] } };
  }

  // ------------------------------------------------------------------ portability
  async rpc_exportBundle() {
    await this.readDispositions(); // those saved in another tab too
    // the live rows and their documents only: rows taken out (an undone accept as normal, a session built again) stay in the
    // stored collection, so a copy of it is compacted; the stored collection is not changed
    const store = this.baseline.alive === this.baseline.n ? this.baseline : this.baseline.clone().compact();
    const docs = (await this.db.allDocs("baseline")).filter((d) => store.rowOf(d.session_id) !== undefined);
    const buf = encodeBundle({
      // a legacy baseline exports as legacy, so it can only be imported where it can be used
      meta: { exported_at: Date.now(), format_version: formatOf(this.baselineInfo), cfg: this.cfg, profiles: this.profiles.toJSON(),
              tune: this.tuneResult, baseline_info: this.baselineInfo, dispositions: this.dispositions,
              thresholds_set: this.settings.thresholdsSet === true },
      collections: { baseline: store }, docs: { baseline: docs },
    });
    return { data: buf, bytes: buf.byteLength, sessions: this.baseline.size };
  }

  async rpc_importBundle({ data }) {
    // decode + validate everything first; the current baseline is only replaced
    // once the whole bundle is known to be usable
    const { meta, collections, docs } = decodeBundle(data); // validates the collection structure
    const store = collections.baseline;
    if (!store) throw new Error("bundle has no baseline collection");
    // the format the bundle says, and the one its vectors were saved with (bundles before 0.4.0 record neither)
    const newest = Math.max(formatOf(meta), store.fingerprintFormat), oldest = Math.min(formatOf(meta), store.fingerprintFormat);
    if (newest > FORMAT_VERSION) throw new Error(`This bundle was exported by a newer FortiPrint (fingerprint format ${newest}); upgrade the app to import it.`);
    if (oldest < FORMAT_VERSION) {
      throw new Error(`This bundle holds a baseline in fingerprint format ${oldest} from an older version. Rebuild the baseline here from Splunk `
        + "or log files (or import the bundle into the version that exported it).");
    }
    this.checkEmbedding(store.dim);
    if (!meta.profiles) throw new Error("bundle has no source IP profiles");
    let profiles;
    try { profiles = ProfileStore.fromJSON(meta.profiles); } catch (e) { throw new Error(`bundle source IP profiles are unreadable: ${e.message}`); }
    const all = docs.baseline || [];
    if (!Array.isArray(all) || all.some((d) => !d || typeof d.session_id !== "string")) throw new Error("bundle documents are malformed");
    // documents of sessions the bundle's collection holds (older bundles can carry those of removed rows), each of the shape the
    // UI reads; the rows of dropped ones stay and show what the row knows
    const held = all.filter((d) => store.rowOf(d.session_id) !== undefined);
    const bdocs = held.filter(docShapeOk);
    if (bdocs.length < held.length) {
      const n = held.length - bdocs.length;
      this.log(`${n} bundle document${n === 1 ? "" : "s"} had features, edges or signals of the wrong type and ${n === 1 ? "was" : "were"} not imported.`, "warn");
    }
    this.importedConfig(meta.cfg || {}); // says what falls back; the save takes it over the stored record (below)
    // keep only known, well-typed fields: the UI renders these and charts the histograms; the format and
    // session settings are set after cleaning, from the bundle itself, so they cannot be lost
    const cleaned = cleanBaselineInfo(meta.baseline_info);
    const params = cleanSessionParams(meta.baseline_info?.session_params);
    const info = { ...cleaned, sessions: store.size, imported_at: Date.now(), format_version: meta.format_version, ...(params ? { session_params: params } : {}) };
    const tuneResult = cleanTune(meta.tune);
    // whether the bundle's thresholds were set for its baseline, as it says; a bundle from before says nothing: then
    // thresholds that are not the defaults were set by someone. Its config keys and thresholdsSet go over the stored record
    // in the same save; the other settings stay as stored
    let rec = null;
    const config = (stored) => {
      const cur = configRecord(stored);
      const c = this.importedConfig(meta.cfg || {}, cur.cfg, { quiet: true });
      rec = { cfg: c, settings: { ...cur.settings,
        thresholdsSet: typeof meta.thresholds_set === "boolean" ? meta.thresholds_set : importedThresholdsSet(meta.cfg, c) } };
      return rec;
    };
    await this.commitBaseline(store, { replace: true, docs: bdocs, profiles, info,
      values: { config, tune: tuneResult ?? undefined } });
    const was = this.cfg;
    this.adoptConfig(rec);
    this.noteSessionChange(was);
    this.tuneResult = tuneResult;
    this.log(`Imported baseline bundle: ${store.size} sessions`);
    // the bundle's dispositions join this browser's, as stored (another tab's included); for a session both have, the newer
    // one wins
    const theirs = cleanDispositions(meta.dispositions);
    let merged = 0;
    if (Object.keys(theirs).length) await this.updateDispositions((m) => { merged = mergeDispositions(m, theirs); });
    if (merged) this.log(`Merged ${merged} disposition${merged === 1 ? "" : "s"} from the bundle (for a session with two, the newer one is kept).`);
    await this.dropLegacyRun();
    return { imported: "bundle", sessions: store.size };
  }

  async rpc_exportRun({ format = "json" }) {
    if (!this.run) throw new Error("no detection run");
    await this.readDispositions(); // those saved in another tab too
    // dispositions of this run's sessions (runs made by an older version have none)
    const legacy = this.runLegacy();
    const dispositionOf = (id) => (!legacy && Object.hasOwn(this.dispositions, id) ? this.dispositions[id] : null);
    if (format === "csv") {
      // text that a spreadsheet would run as a formula (=, +, -, @, tab, CR) gets a leading
      // apostrophe; entity names come from log data. Numbers (negative scores) are left alone.
      const esc = (v) => {
        let s = Array.isArray(v) ? v.join("|") : v === null || v === undefined ? "" : String(v);
        if (typeof v !== "number" && /^[=+\-@\t\r]/.test(s)) s = `'${s}`;
        return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
      };
      const analysisOf = new Map(this.run.anomalies.map((a) => [a.session_id, a.analysis]));
      const campaignOf = new Map(this.run.anomalies.filter((a) => typeof a.campaign?.id === "string").map((a) => [a.session_id, a.campaign.id]));
      const columns = runCsvColumns(this.run);
      const lines = [columns.join(",")];
      for (const r of this.run.results) {
        const row = runCsvRow(r, analysisOf.get(r.session_id) || null, dispositionOf(r.session_id), campaignOf.get(r.session_id) ?? null);
        lines.push(columns.map((c) => esc(row[c])).join(","));
      }
      return { text: lines.join("\n"), mime: "text/csv" };
    }
    const dispositions = Object.fromEntries(this.run.results.map((r) => [r.session_id, dispositionOf(r.session_id)]).filter(([, d]) => d));
    // the unflagged sessions with a pattern, in the CLI report's shape, with the approval recorded at detection (as
    // run.patterns counted it); a run made before 0.5.0 has none recorded, so none are written (not an empty list)
    const listed = this.run.patterns ? { pattern_matches: notFlaggedMatches(this.run.results, null, { recorded: true }) } : {};
    return { text: JSON.stringify({ ...this.run, results: undefined, format_version: formatOf(this.run), ...listed, dispositions }, null, 1),
             mime: "application/json" };
  }

  async rpc_clear({ what = "all" }) {
    if (what === "campaigns") {
      // Clear campaign history… (Settings, Campaigns): the history only; the run, its campaigns and the baseline stay
      await this.db.delValue(HISTORY);
      this.historyError = null;
      this.log("Campaign history cleared");
      return this.rpc_status();
    }
    if (what === "run") {
      await this.db.drop("live");
      this.live = new SparseVectorStore({ name: "live" });
      this.run = null; this.runAggs = new Map(); this.destCache = new Map(); this.threatCache = null; this.patternCache = null;
      this.runIntel = null; this.intelCache = null;
      await this.db.delValue("run"); await this.db.delValue("run_aggs"); await this.db.delValue("run_intel");
    } else {
      await this.db.clearAll();
      this.datasets = { baseline: null, live: null };
      return this.rpc_init({ dbName: this.dbName, splunk: this.splunkOpts });
    }
    return this.rpc_status();
  }
}

/** Small CSV reader (quoted fields, "" escapes) for SPL result exports. */
export function parseCsvRows(text) {
  const rows = [];
  let i = 0, field = "", row = [], q = false;
  const out = [];
  while (i < text.length) {
    const ch = text[i++];
    if (q) {
      if (ch === '"') { if (text[i] === '"') { field += '"'; i++; } else q = false; } else field += ch;
    } else if (ch === '"') q = true;
    else if (ch === ",") { row.push(field); field = ""; }
    else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && text[i] === "\n") i++;
      row.push(field); field = "";
      rows.push(row); row = [];
    } else field += ch;
  }
  if (field || row.length) { row.push(field); rows.push(row); }
  const header = rows.shift() || [];
  for (const r of rows) if (r.length > 1 || r[0]) out.push(Object.fromEntries(header.map((h, j) => [h, r[j]])));
  return out;
}
