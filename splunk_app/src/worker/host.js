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
  makeConfig, sanitizeConfig, validateConfig, ProfileStore, fingerprintInOrder, HashingEmbedder, detect, tune, analyseAll,
  parseText, sessionize, aggregate, NetClassifier, edgeTable, buildPrompt,
} from "../engine/index.js";
import { VectorDB, ConflictError } from "../vdb/db.js";
import { SparseVectorStore, toSparse } from "../vdb/sparse.js";
import { SplunkClient } from "../splunk/rest.js";
import {
  buildEdgesSpl, buildRawEventsSpl, buildSkewSpl, buildSummaryCountSpl, sourceOf, validateSource,
  DEFAULT_BASE_SEARCH, DEFAULT_DATA_MODEL, DEFAULT_DM_FILTER, SOURCES, dmFilterWarnings, parseHosts, hostPushdownNote, rawHead,
} from "../splunk/spl.js";
import { EdgeRowAssembler, colsToRows } from "../splunk/rows.js";
import { pca2, umapLayout } from "./project.js";
import { buildGraph, columnsLayout, forceLayout } from "./graph.js";
import { parseNpy, encodeBundle, decodeBundle, cleanBaselineInfo, cleanTune } from "./formats.js";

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
});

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
const hostList = (hosts, n = 5) => (hosts.length > n ? `${hosts.slice(0, n).join(", ")} and ${hosts.length - n} more` : hosts.join(", "));

const minOf = (xs) => { let m = Infinity; for (const x of xs) if (x < m) m = x; return m; };
const maxOf = (xs) => { let m = -Infinity; for (const x of xs) if (x > m) m = x; return m; };
const pushAll = (dst, src) => { for (const x of src) dst.push(x); return dst; };

function histogram(xs, { bins = 40, lo = null, hi = null } = {}) {
  const v = xs.filter(Number.isFinite);
  if (!v.length) return { lo: 0, hi: 1, counts: [] };
  const a = lo ?? minOf(v), b = hi ?? maxOf(v);
  const w = (b - a) / bins || 1;
  const counts = new Array(bins).fill(0);
  for (const x of v) counts[Math.min(bins - 1, Math.max(0, Math.floor((x - a) / w)))]++;
  return { lo: a, hi: b, counts };
}

function docOf(fp, extra = {}) {
  return {
    session_id: fp.session_id, entity: fp.entity, start: fp.start, end: fp.end, text: fp.text,
    signals: fp.signals.map(({ pillar, kind, severity, text, tags }) => ({ pillar, kind, severity, text, tags })),
    features: fp.features, ...extra,
  };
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
  }

  progress(op, done, total, phase = "") { this.emit({ type: "progress", op, done, total, phase }); }
  log(message, level = "info") { this.emit({ type: "log", level, message, at: Date.now() }); }

  cancel() { this.abort?.abort(); }

  /** Dispatch an RPC call; one long operation at a time. */
  async call(method, args = {}) {
    const quick = new Set(["status", "sessionDetail", "neighbours", "query", "vdbStats", "getSpl", "prompt"]);
    if (typeof this[`rpc_${method}`] !== "function") throw new Error(`unknown method ${method}`);
    if (!quick.has(method)) {
      if (this.busy) throw new Error(`busy with ${this.busy}`);
      this.busy = method;
      this.abort = new AbortController();
    }
    try {
      return await this[`rpc_${method}`](args || {});
    } finally {
      if (!quick.has(method)) { this.busy = null; this.abort = null; }
    }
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
    });
    this.stale = false;
    this.corrupt = [];
    const conf = (await this.db.getValue("config")) || {};
    this.cfg = sanitizeConfig(conf.cfg || {});
    this.settings = { ...DEFAULT_SETTINGS, ...(conf.settings || {}) };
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
    this.tuneResult = (await this.db.getValue("tune")) || null;
    if (splunk) this.splunk = new SplunkClient(splunk);
    if (this.baselineOutdated()) {
      this.log("The stored baseline was built by an older version, which fingerprinted each session against its "
        + "host's final history. It scores live traffic too low and flags too much: rebuild it (Data & baseline → Build baseline).", "warn");
    }
    return this.rpc_status();
  }

  /** A stored baseline from before time-ordered fingerprinting (see rpc_buildBaseline). */
  baselineOutdated() { return this.baseline.size > 0 && this.baselineInfo?.fingerprints !== "in-order"; }

  async rpc_status() {
    const est = await this.db.estimate();
    return {
      persistent: this.db.persistent, backend: this.db.backend.kind, storage: est ? { usage: est.usage, quota: est.quota } : null,
      splunk: !!this.splunk, cfg: this.cfg, settings: this.settings,
      // readers also derived from the source, for baselines kept from older versions, Python states and old bundles
      baseline: { ...(this.baselineInfo || {}), readers: [...readersOf(this.baselineInfo)].sort(), sessions: this.baseline.size,
                  hosts: this.profiles.hosts.size, outdated: this.baselineOutdated() },
      datasets: Object.fromEntries(Object.entries(this.datasets).map(([k, v]) => [k, v ? v.summary : null])),
      run: this.run ? this.runSummary() : null,
      tune: this.tuneResult,
      busy: this.busy,
      corrupt: this.corrupt, stale: this.stale,
    };
  }

  runSummary() {
    const r = this.run;
    return { at: r.at, source: r.source, sessions: r.sessions, thresholds: r.thresholds, anomalies: r.anomalies.length,
             outliers: r.anomalies.filter((a) => a.types.includes("OUTLIER")).length,
             clusters: new Set(r.anomalies.filter((a) => a.cluster).map((a) => a.cluster.id)).size,
             hosts: new Set(r.anomalies.map((a) => a.entity)).size, learned: r.learned || 0,
             warnings: Array.isArray(r.warnings) ? r.warnings.filter((w) => typeof w === "string") : [],
             sourceIps: Array.isArray(r.source?.sourceIps) ? r.source.sourceIps.filter((h) => typeof h === "string") : [] };
  }

  async rpc_setConfig({ cfg = {}, settings = {} }) {
    const next = makeConfig({ ...this.cfg, ...cfg });
    const errs = [...validateConfig(next), ...validateSource(settings)];
    if (errs.length) throw new Error(`Invalid settings: ${errs.join("; ")}`);
    this.cfg = next;
    this.settings = { ...this.settings, ...settings };
    await this.db.setValue("config", { cfg: this.cfg, settings: this.settings });
    return this.rpc_status();
  }

  async rpc_resetConfig() {
    this.cfg = makeConfig();
    this.settings = { ...DEFAULT_SETTINGS };
    await this.db.setValue("config", { cfg: this.cfg, settings: this.settings });
    return this.rpc_status();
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
      const skew = await this.timeSkew(range);
      const cover = await this.summaryCoverage(range);
      if (cover) warnings.push(cover);
      for (const slice of this.sliceRange(range, { quotaMB, skew })) {
        let res;
        try {
          // a slice that can still be split is retried smaller rather than read finalized (partial)
          res = await this.runEdgeSearch(asm, slice, { stopIfFinalized: slice.canSplit, hosts: filter, oneSearch });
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
    const aggs = asm.aggs();
    const scanned = jobs.reduce((a, j) => a + Number(j.status?.scanCount || 0), 0);
    const src = sourceOf(this.settings);
    const source = { kind: "splunk", mode: src.source,
                     ...(src.source === "raw" ? { baseSearch: src.baseSearch } : { dataModel: src.dataModel, dmFilter: src.dmFilter }),
                     earliest, latest, sid: jobs.map((j) => j.sid).join(", "), searches: jobs.length,
                     rows: asm.rows, events: scanned, warnings, ...(filter ? { sourceIps: filter } : {}) };
    this.datasets[purpose] = { aggs, summary: summarize(aggs, source) };
    this.log(`Loaded ${aggs.length} sessions (${asm.rows} edge rows from ${scanned} events, ${jobs.length} search${jobs.length > 1 ? "es" : ""}) from Splunk`);
    for (const w of warnings) this.log(`Splunk results may be incomplete: ${w}`, "warn");
    return this.datasets[purpose].summary;
  }

  /**
   * With tstats and "summaries only": a warning (string) when the idle_gap
   * before the range is not fully summarized, else null. Sessions start after
   * idle_gap seconds of silence, so a host that was busy just before the range
   * but whose events there are missing from the summaries looks like it starts
   * a new session at the range's start - on a test day 350 such false sessions
   * against 3,431. Counts the events there from the summaries and from
   * everything; the second count reads raw events only where summaries are
   * missing, i.e. exactly when the warning is due.
   */
  async summaryCoverage([E]) {
    const src = sourceOf(this.settings);
    if (!buildSummaryCountSpl(src)) return null;
    const idle = Number(this.cfg.idle_gap);
    const count = async (only) => {
      let n = NaN;
      await this.splunk.run(buildSummaryCountSpl(src, only), {
        earliest: String(E - idle), latest: String(E), signal: this.signal,
        onPage: (page) => { n = Number(page.columns[page.fields.indexOf("fp_cov")]?.[0]); },
      });
      return n;
    };
    try {
      const summarized = await count(true), all = await count(false);
      if (!(all > 0) || summarized >= 0.98 * all) return null;
      const mins = Math.round(idle / 60);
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

  /**
   * Cut [E, L) into consecutive slices of session start times, each searched
   * as its own job over [a - idle_gap, b + window] (capped at L), so a slice
   * sees exactly what a single search would for its sessions - except that
   * flows after the window are only counted up to the slice's end. The first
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
   * Sessions that started before E are left out, so the idle_gap before E is
   * searched only to tell real session starts from the edge of the range.
   * Those bounds are on the flows' own time (eventtime): the job's _time range
   * is wider by `skew` seconds and the SPL cuts it back (tRange).
   * With tstats the job is also wider on each side by an hour or a sixth of the
   * slice, whichever is less (marginOf), so the rows of a session that crosses
   * the slice's edge are merged into one flow (as a single search would) before
   * the cut; only sessions longer than that can still be split there.
   * Until a slice has held a tenth of the target, the next one is at most 24
   * times as long: a thin first slice (a quiet hour, or time the acceleration
   * has not summarized) says little about the rate further on.
   */
  *sliceRange([E, L], { quotaMB = null, skew = 0 } = {}) {
    const idle = Number(this.cfg.idle_gap), win = Number(this.cfg.window) || 0, DAY = 86400;
    const merge = sourceOf(this.settings).source === "tstats";
    // the longest slice whose job reads at most `secs` seconds: the slice, idle_gap + window, and
    // with tstats twice its margin (an hour, or a sixth of the slice below six hours)
    const lenIn = (secs) => {
      const free = secs - idle - win;
      if (!merge) return free;
      return free >= 8 * TSTATS_MERGE_MARGIN ? free - 2 * TSTATS_MERGE_MARGIN : (free * 3) / 4;
    };
    let target = Math.max(1e5, Number(this.settings.sliceEvents) || DEFAULT_SETTINGS.sliceEvents);
    let cap = quotaMB > 0 ? (quotaMB / DISK_MB_PER_M_EVENTS) * 1e6 : Infinity; // events a job holds before it is finalized
    if (quotaMB > 0) target = Math.max(1e5, Math.min(target, Math.floor(0.5 * cap)));
    // seconds of session starts per job at `rate` events/s (with headroom h), in whole quarter hours
    const lenFor = (rate, h) => {
      const fit = lenIn(target / (h * rate));
      if (fit >= 3600) return Math.floor(Math.min(fit, 366 * 86400) / 900) * 900;
      return Math.max(900, Math.floor(Math.min(3600, lenIn(cap / rate)) / 900) * 900);
    };
    let a = E, len = Math.min(3600, L - E), peak = 0, k = 0, seen = 0, split = false, sized = false;
    while (a < L) {
      // no tiny tail slice - except right after a split, which must come out shorter than the slice it replaces
      const b = !split && L - a - len < 600 ? L : Math.min(L, a + len);
      split = false;
      const lo = a - idle, hi = Math.min(L, b + win), margin = merge ? marginOf(b - a) : 0;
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
        len = Math.max(900, Math.min(Math.floor((b - a) / 2 / 900) * 900, lenFor(rate, 1)));
        split = true;
        continue;
      }
      const was = b - a;
      seen += was;
      a = b;
      len = peak > 0 ? lenFor(peak, seen >= 86400 ? 1.25 : 1.5) : 366 * 86400;
      if (!sized) len = Math.min(len, 24 * was);
    }
  }

  /** One edge search job; rows go straight into the assembler page by page. */
  async runEdgeSearch(asm, { earliest, latest, starts = null, tRange = null, label, progress = null }, { stopIfFinalized = false, hosts = null, oneSearch = null } = {}) {
    const spl = buildEdgesSpl(this.cfg, { ...sourceOf(this.settings), starts, tRange, hosts, oneSearch });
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
      onPage: (page) => asm.addAll(colsToRows(page)),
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
    for (const f of files) {
      const text = dec.decode(f.data);
      const head = text.slice(0, 2000);
      if (/^\s*[{[]/.test(head)) {
        const j = JSON.parse(text);
        if (Array.isArray(j?.sessions)) { pushAll(aggs, j.sessions); continue; }
        throw new Error(`${f.name}: JSON is not a fortiprint export ({"sessions": [...]})`);
      }
      const firstLine = head.split(/\r?\n/, 1)[0];
      if (/\bs_start\b/.test(firstLine) && /\bservice\b/.test(firstLine)) {
        pushAll(aggs, new EdgeRowAssembler(this.cfg).addAll(parseCsvRows(text)).aggs());
        continue;
      }
      pushAll(flowsAll, parseText(text));
      this.checkAbort();
    }
    if (flowsAll.length) {
      const nets = new NetClassifier(this.cfg.internal_nets);
      pushAll(aggs, sessionize(flowsAll, this.cfg).map((s) => aggregate(s, this.cfg, nets)));
    }
    sortAggs(aggs);
    const source = { kind: "files", files: files.map((f) => f.name), flows: flowsAll.length };
    this.datasets[purpose] = { aggs, summary: summarize(aggs, source) };
    this.log(`Loaded ${aggs.length} sessions from ${files.length} file(s)`);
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
    const { shape, data } = parseNpy(byName.get("vectors.npy").data);
    this.checkEmbedding(shape[1], conf.embedder);
    const meta = json("vectors_meta.json");
    if (!Array.isArray(meta) || meta.length !== shape[0]) throw new Error("vectors.npy and vectors_meta.json disagree on row count");
    const profiles = byName.has("profiles.json") ? ProfileStore.fromJSON(json("profiles.json")) : this.profiles;
    const cfg = conf.config ? sanitizeConfig({ ...this.cfg, ...conf.config }) : this.cfg;
    const store = new SparseVectorStore({ dim: shape[1], name: "baseline" });
    const rows = [];
    for (let i = 0; i < shape[0]; i++) rows.push(toSparse(data.subarray(i * shape[1], (i + 1) * shape[1])));
    store.add(rows, meta.map((m) => ({ session_id: m.session_id, entity: m.entity, start: m.start, signals: m.signals || [] })));
    const docs = meta.map((m) => ({ session_id: m.session_id, entity: m.entity, start: m.start, text: m.text, signals: (m.signals || []).map((k) => ({ kind: k })) }));
    const info = { built_at: Date.now(), source: { kind: "python-state", files: [...byName.keys()] }, sessions: store.size,
                   fingerprints: conf.fingerprints ?? null };
    await this.commitBaseline(store, { replace: true, docs, profiles, info, values: { config: { cfg, settings: this.settings } } });
    this.cfg = cfg;
    this.log(`Imported Python baseline: ${store.size} sessions, ${profiles.hosts.size} host profiles`);
    return { imported: "python-state", sessions: store.size };
  }

  /**
   * Persist a new baseline state - vectors, documents, host profiles and
   * baseline info switch together or not at all - then adopt it in memory.
   */
  async commitBaseline(store, { replace, docs = [], profiles, info, values = {} }) {
    await this.db.commit("baseline", store, {
      replace, docs, values: { profiles: profiles.toJSON(), baseline_info: info, ...values },
    });
    this.baseline = store;
    this.profiles = profiles;
    this.baselineInfo = info;
  }

  // ------------------------------------------------------------------ baseline
  async rpc_buildBaseline({ mode = "replace" }) {
    const ds = this.datasets.baseline;
    if (!ds?.aggs.length) throw new Error("load baseline data first (Splunk search or files)");
    let aggs = ds.aggs;
    let store, profiles;
    const append = mode === "append" && this.baseline.size > 0;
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
      for (const fp of fps) docs.push(docOf(fp));
      this.progress("buildBaseline", Math.min(i + B, aggs.length), aggs.length, "fingerprint + embed");
      await tick();
      this.checkAbort();
    }
    this.progress("buildBaseline", aggs.length, aggs.length, "saving to IndexedDB");
    // "in-order": each session fingerprinted against the history before it (fingerprintInOrder);
    // an appended-to baseline keeps whatever the older part was built with
    const fingerprints = mode === "replace" || this.baselineInfo?.fingerprints === "in-order" || !this.baseline.size ? "in-order" : null;
    const readers = append ? withReader(this.baselineInfo, ds.summary.source) : withReader(null, ds.summary.source);
    // an appended baseline covers both ranges
    const span = (k, pick) => {
      const v = [append ? this.baselineInfo?.[k] : undefined, ds.summary[k]].filter(Number.isFinite);
      return v.length ? pick(...v) : undefined;
    };
    // the source IPs it holds, when every part of it was loaded with a source IP filter
    const sourceIps = append ? hostsUnion(this.baselineInfo?.sourceIps, ds.summary.source?.sourceIps) : ds.summary.source?.sourceIps;
    const info = { built_at: Date.now(), mode, source: ds.summary.source, readers, from: span("from", Math.min), to: span("to", Math.max),
                   sessions: store.size, added: aggs.length, fingerprints, ...(sourceIps?.length ? { sourceIps } : {}) };
    await this.commitBaseline(store, { replace: !append, docs, profiles, info });
    this.datasets.baseline = null;
    this.log(`Baseline ${mode === "append" ? "extended" : "built"}: ${aggs.length} sessions added, ${store.size} total`);
    return this.rpc_status();
  }

  async rpc_tune({ outlierPct = 0.5, margin = 0.02, apply = false }) {
    const t = tune(this.baseline, { outlierPct, margin, onProgress: (d, n) => this.progress("tune", d, n, "leave-one-out NN") });
    const result = {
      at: Date.now(), baseline_sessions: t.baseline_sessions, sampled: t.sampled, loo_nn: t.loo_nn, cross_host_nn: t.cross_host_nn,
      suggested_outlier_threshold: t.suggested_outlier_threshold, suggested_cluster_threshold: t.suggested_cluster_threshold,
      loo_hist: histogram(t.loo, { bins: 50, lo: Math.min(0, minOf(t.loo)), hi: 1 }),
      cross_hist: histogram(t.cross, { bins: 50, lo: Math.min(0, minOf(t.cross)), hi: 1 }),
      params: { outlierPct, margin },
    };
    this.tuneResult = result;
    await this.db.setValue("tune", result);
    if (apply) {
      await this.rpc_setConfig({ cfg: { outlier_threshold: result.suggested_outlier_threshold } });
    }
    return result;
  }

  // ------------------------------------------------------------------ detection
  async rpc_detect({ learn = this.settings.learn, rescore = false }) {
    let aggs, source;
    if (rescore) {
      if (!this.runAggs.size) throw new Error("no previous run to re-score");
      aggs = sortAggs([...this.runAggs.values()]);
      source = { ...(this.run?.source || {}), rescored: true };
    } else {
      const ds = this.datasets.live;
      if (!ds?.aggs.length) throw new Error("load data to analyse first (Splunk search or files)");
      aggs = ds.aggs; source = ds.summary.source;
    }
    if (!this.baseline.size) throw new Error("build or import a baseline first");
    const now = readerOf(source), was = otherReaders(this.baselineInfo, now);
    const warnings = []; // kept with the run, so the Overview can still show them after the toast
    if (was.length) {
      warnings.push(`The baseline was built ${readersOf(this.baselineInfo).size > 1 ? "partly " : ""}from ${was.map((r) => READER_NAME[r]).join(" and ")}, `
        + `but this data came from ${READER_NAME[now]}. They describe the same traffic differently (statistics and start logs, `
        + "ip-conn and UTM blocks, timing), so expect extra anomalies: use the same data source for both, or rebuild the baseline.");
    }
    const bh = this.baselineInfo?.sourceIps;
    if (Array.isArray(bh) && bh.length) {
      const n = this.profiles.hosts.size;
      warnings.push(`The baseline holds sessions from only ${hostList(bh)} (${n} host${n === 1 ? "" : "s"}). FortiPrint judges an external `
        + "peer by how many baseline hosts reached it, so with few hosts most external peers look rare, and hosts outside the list "
        + "have no history: expect extra anomalies. For normal use, build the baseline without a source IP filter.");
    }
    for (const w of warnings) this.log(w, "warn");
    const report = await detect(aggs, {
      cfg: this.cfg, profiles: this.profiles, embedder: this.embedder, store: this.baseline,
      onProgress: (d, n, phase) => this.progress("detect", d, n, phase), signal: this.signal,
    });
    analyseAll(report);
    const fpById = new Map(report.fingerprints.map((fp) => [fp.session_id, fp]));
    const aggById = new Map(aggs.map((a) => [a.session_id, a]));
    const anomalyById = new Map(report.anomalies.map((a) => [a.session_id, a]));

    let learned = 0;
    if (learn) {
      // same as the Python `detect --learn`: fold clean sessions into profiles and the baseline
      const clean = report.results.filter((r) => !r.types.length).map((r) => aggById.get(r.session_id))
        .filter((a) => this.baseline.rowOf(a.session_id) === undefined);
      if (clean.length) {
        const store = this.baseline.clone(), profiles = ProfileStore.fromJSON(this.profiles.toJSON());
        const fps = fingerprintInOrder(clean, profiles, this.cfg);
        store.add(fps.map((fp) => this.embedder.embedSparse(fp)), fps.map((fp) => ({ session_id: fp.session_id, entity: fp.entity, start: fp.start, signals: fp.signals.map((s) => s.kind) })));
        const { sourceIps: had, ...rest } = this.baselineInfo || {};
        const sourceIps = hostsUnion(had, source?.sourceIps);
        const info = { ...rest, readers: withReader(this.baselineInfo, source), sessions: store.size, learned_at: Date.now(), ...(sourceIps ? { sourceIps } : {}) };
        try {
          await this.commitBaseline(store, { replace: false, docs: fps.map((fp) => docOf(fp)), profiles, info });
          learned = clean.length;
        } catch (e) {
          if (!(e instanceof ConflictError)) throw e;
          this.log(`Clean sessions were not added to the baseline: ${e.message}`, "warn");
        }
      }
    }

    const scores = report.results.map((r) => r.nn_score);
    const run = {
      at: Date.now(), source, sessions: report.sessions, thresholds: report.thresholds, learned, warnings,
      anomalies: report.anomalies.map(({ edges, ...a }) => a), // edges live in the docs
      results: report.results.map(({ vectorIndex, ...r }) => ({ ...r, flows: aggById.get(r.session_id).flows,
        risk: anomalyById.get(r.session_id)?.analysis?.risk_score ?? 0 })),
      score_hist: histogram(scores, { bins: 50, lo: Math.min(0, minOf(scores)), hi: 1 }),
    };
    // live collection: every analysed session, for neighbour search and the
    // embedding map; saved together with the run (the last run wins across tabs)
    const live = new SparseVectorStore({ name: "live" });
    live.add(report.vectors, report.results.map((r) => ({ session_id: r.session_id, entity: r.entity, start: r.start, signals: r.signals })));
    const liveDocs = report.results.map((r) => docOf(fpById.get(r.session_id), {
      nn_score: r.nn_score, own_history_score: r.own_history_score, types: r.types, cluster: r.cluster,
      edges: edgeTable(aggById.get(r.session_id), 60), analysis: anomalyById.get(r.session_id)?.analysis || null,
    }));
    await this.db.commit("live", live, { replace: true, docs: liveDocs, values: { run, run_aggs: aggs }, force: true });
    this.run = run;
    this.live = live;
    this.runAggs = aggById;
    this.log(`Detection: ${report.sessions} sessions, ${report.anomalies.length} anomalies${learned ? `, ${learned} clean sessions learned` : ""}`);
    return { summary: this.runSummary(), run: this.run };
  }

  async rpc_getRun() { return this.run; }

  // ------------------------------------------------------------------ vector DB queries
  collectionOf(sessionId) {
    if (this.live.rowOf(sessionId) !== undefined) return ["live", this.live];
    if (this.baseline.rowOf(sessionId) !== undefined) return ["baseline", this.baseline];
    return [null, null];
  }

  async rpc_sessionDetail({ sessionId }) {
    const [name] = this.collectionOf(sessionId);
    if (!name) throw new Error(`unknown session ${sessionId}`);
    const doc = await this.db.getDoc(name, sessionId);
    const anomaly = this.run?.anomalies.find((a) => a.session_id === sessionId) || null;
    const neighbours = await this.rpc_neighbours({ sessionId, k: 5 });
    return { collection: name, doc, anomaly, neighbours,
             spl: buildRawEventsSpl(this.cfg, doc?.entity || sessionId.split("@")[0], this.drillSource(name)) };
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
    const a = this.run?.anomalies.find((x) => x.session_id === sessionId);
    if (!a) throw new Error("prompts are built for anomalies of the last run");
    const doc = await this.db.getDoc("live", sessionId);
    return { prompt: buildPrompt({ ...a, edges: doc?.edges || [] }) };
  }

  // ------------------------------------------------------------------ visual data
  async rpc_graph({ scope = "anomalies", entity = null, maxSessions = 2500, layout = "force", iterations = 300 }) {
    if (!this.run) throw new Error("run a detection first");
    const data = buildGraph(this.run, this.runAggs, {
      scope, entity, maxSessions, peerPopularity: (dst) => this.profiles.peerPopularity(dst, null),
    });
    data.pos = layout === "columns" ? columnsLayout(data)
      : forceLayout(data, { iterations, onProgress: (d, n, p) => this.progress("graph", d, n, p) });
    return data;
  }

  async rpc_embeddingMap({ method = "pca", maxBaseline = 4000, maxLive = 4000, k = 15 }) {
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
    const docs = await this.db.allDocs("baseline");
    const buf = encodeBundle({
      meta: { exported_at: Date.now(), cfg: this.cfg, profiles: this.profiles.toJSON(), tune: this.tuneResult, baseline_info: this.baselineInfo },
      collections: { baseline: this.baseline }, docs: { baseline: docs },
    });
    return { data: buf, bytes: buf.byteLength, sessions: this.baseline.size };
  }

  async rpc_importBundle({ data }) {
    // decode + validate everything first; the current baseline is only replaced
    // once the whole bundle is known to be usable
    const { meta, collections, docs } = decodeBundle(data); // validates the collection structure
    const store = collections.baseline;
    if (!store) throw new Error("bundle has no baseline collection");
    this.checkEmbedding(store.dim);
    if (!meta.profiles) throw new Error("bundle has no host profiles");
    let profiles;
    try { profiles = ProfileStore.fromJSON(meta.profiles); } catch (e) { throw new Error(`bundle host profiles are unreadable: ${e.message}`); }
    const bdocs = docs.baseline || [];
    if (!Array.isArray(bdocs) || bdocs.some((d) => !d || typeof d.session_id !== "string")) throw new Error("bundle documents are malformed");
    const cfg = sanitizeConfig({ ...this.cfg, ...(meta.cfg || {}) });
    // keep only known, well-typed fields: the UI renders these and charts the histograms
    const info = { ...cleanBaselineInfo(meta.baseline_info), sessions: store.size, imported_at: Date.now() };
    const tuneResult = cleanTune(meta.tune);
    await this.commitBaseline(store, { replace: true, docs: bdocs, profiles, info,
      values: { config: { cfg, settings: this.settings }, tune: tuneResult ?? undefined } });
    this.cfg = cfg;
    this.tuneResult = tuneResult;
    this.log(`Imported baseline bundle: ${store.size} sessions`);
    return { imported: "bundle", sessions: store.size };
  }

  async rpc_exportRun({ format = "json" }) {
    if (!this.run) throw new Error("no detection run");
    if (format === "csv") {
      const cols = ["session_id", "entity", "start", "end", "types", "nn_score", "own_history_score", "cluster", "risk", "signals"];
      // text that a spreadsheet would run as a formula (=, +, -, @, tab, CR) gets a leading
      // apostrophe; entity names come from log data. Numbers (negative scores) are left alone.
      const esc = (v) => {
        let s = Array.isArray(v) ? v.join("|") : v === null || v === undefined ? "" : String(v);
        if (typeof v !== "number" && /^[=+\-@\t\r]/.test(s)) s = `'${s}`;
        return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
      };
      const lines = [cols.join(",")];
      for (const r of this.run.results) lines.push(cols.map((c) => esc(r[c])).join(","));
      return { text: lines.join("\n"), mime: "text/csv" };
    }
    return { text: JSON.stringify({ ...this.run, results: undefined }, null, 1), mime: "application/json" };
  }

  async rpc_clear({ what = "all" }) {
    if (what === "run") {
      await this.db.drop("live");
      this.live = new SparseVectorStore({ name: "live" });
      this.run = null; this.runAggs = new Map();
      await this.db.delValue("run"); await this.db.delValue("run_aggs");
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
