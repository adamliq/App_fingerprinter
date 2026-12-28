// SPL that turns raw FortiGate traffic logs into fortiprint's edge-aggregate IR:
// one row per (session, destination, service). The browser then builds the
// SessionAgg objects (rows.js) and everything downstream is identical to the
// Python tool. Sessionisation parameters come from the engine config, so the
// SPL and the in-browser parser can never disagree about what a session is.
//
// Notes (all verified against Splunk Enterprise 10.6):
//  * _time is stored with microsecond precision, so nanosecond eventtime
//    values are rounded to 6 decimals before they replace _time.
//  * The session id is derived in the browser from s_start (UTC) - SPL
//    strftime would use the searching user's timezone.
//  * The Fortinet add-on rewrites `action` to CIM values (ip-conn -> allowed)
//    and keeps the FortiOS value in `vendor_action`; it can also shadow
//    sentbyte/rcvdbyte with per-interval deltas. The SPL therefore reads the
//    vendor action and the cumulative byte counters from _raw.
//  * Like parser.py, statistics logs (logid 20, every 2 min for long-lived
//    sessions) and logtraffic-start logs are dropped: only close logs are flows.
//
// Three sources feed the same session/edge pipeline (settings.source):
//  * "raw"       - the base search (the fortiprint_traffic macro) over raw events;
//  * "datamodel" - `| datamodel <model> <dataset> strict_fields=false search`:
//                  the same raw events chosen by the CIM model's constraint (its
//                  tags and indexes), with every field kept, so the result is
//                  the same as "raw" at the same speed;
//  * "tstats"    - `| tstats` over the (ideally accelerated) data model. It reads
//                  summaries, not raw events, but only the model's fields exist: no
//                  logid or FortiOS action. Statistics and start logs therefore
//                  cannot be dropped; instead every row of one FortiOS session
//                  (same device, session id, addresses, destination port and transport -
//                  the source port is not a model key - same UTC day) is merged
//                  into one flow at its latest time, with the add-on's bytes_in /
//                  bytes_out (FortiOS's per-interval deltas when it logs them) summed.
//                  "blocked" is the CIM action: policy denies and UTM blocks,
//                  but not ip-conn (CIM "allowed"). Time is Splunk's _time,
//                  not eventtime. Summed bytes are right only where FortiOS logs
//                  per-interval deltas; cumulative counters are over-counted.
//                  A search job merges only the rows inside its own time range,
//                  so a long session crossing a slice boundary is split there.
//
// A load can be limited to source IPs and CIDR ranges (parseHosts). Every per-session
// value is computed per source IP, so those hosts' sessions come out as in a full search
// (except where a session crosses a time slice's edge: a filtered load is cut into fewer
// slices). The search is narrowed where the source allows (hostPushdown) and always
// cut exactly with cidrmatch, so a narrowing Splunk does not honour costs speed, never
// correctness. Narrowing must be in the first search command: the burst's appendpipe
// turns Splunk's search optimizer off, so a later | search is never merged into the
// index scan (checked on Splunk 10.6: a host's 147,611 events read instead of 5,443,667).
// Terms there are tested before any pipe of the base search runs, so the raw source
// narrows only a base search that is one search command once its macros are expanded
// (oneSearch, checked with Splunk's parser): a pipe could make or rename srcip.

import { parseIP, compressV6 } from "../engine/net.js";

/** A string as an SPL string literal (double quotes; backslashes and quotes escaped). */
export const q = (s) => `"${String(s).replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;

export function cidrExpr(field, nets) {
  if (!nets || !nets.length) return "false()";
  return nets.map((n) => `cidrmatch(${q(n)},${field})`).join(" OR ");
}

// ---------------------------------------------------------------- source IP filter
const V4_OCTET = "(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)";
const V4 = new RegExp(`^${V4_OCTET}(?:\\.${V4_OCTET}){3}$`);
export const isIPv4 = (s) => V4.test(s);
export function isIPv6(s) {
  if (typeof s !== "string" || s.length > 45 || !/^[0-9a-f:.]+$/i.test(s) || !s.includes(":")) return false;
  let body = s;
  const m = /^(.*:)([0-9]+(?:\.[0-9]+)+)$/.exec(s); // an embedded IPv4 address takes the last two groups
  if (m) { if (!isIPv4(m[2])) return false; body = `${m[1]}0:0`; }
  const halves = body.split("::");
  if (halves.length > 2) return false;
  const groups = halves.flatMap((h) => (h === "" ? [] : h.split(":")));
  if (!groups.every((g) => /^[0-9a-f]{1,4}$/i.test(g))) return false;
  return halves.length === 2 ? groups.length <= 7 : groups.length === 8;
}
export const MAX_HOSTS = 100;

/**
 * A list of source IPs and CIDR ranges (IPv4 or IPv6), from text (separated by
 * spaces, commas, semicolons or new lines) or an array. Returns the entries,
 * lower-cased and without duplicates (a /32 or /128 range becomes the bare
 * address), and user-facing errors; anything else is refused, so an entry is
 * always safe to put into SPL.
 */
export function parseHosts(input) {
  const tokens = (Array.isArray(input) ? input.map((x) => String(x ?? "")) : [String(input ?? "")])
    .flatMap((t) => t.split(/[\s,;]+/)).filter(Boolean);
  const hosts = [], errors = [], seen = new Set();
  const shown = (tok) => `"${tok.length > 24 ? `${tok.slice(0, 23)}…` : tok}"`; // errors fit on one line
  for (const tok of tokens) {
    const t = tok.toLowerCase();
    const m = /^([^/]+)(?:\/(\d{1,3}))?$/.exec(t);
    const ip = m?.[1], bits = m?.[2] !== undefined ? Number(m[2]) : null;
    const v4 = !!ip && isIPv4(ip), v6 = !v4 && !!ip && isIPv6(ip);
    if (!v4 && !v6) { errors.push(`${shown(tok)} is not an IP address or CIDR range`); continue; }
    if (bits !== null && bits > (v4 ? 32 : 128)) { errors.push(`${shown(tok)}: the prefix length must be at most ${v4 ? 32 : 128}`); continue; }
    const e = bits === null || bits === (v4 ? 32 : 128) ? ip : `${ip}/${bits}`;
    if (!seen.has(e)) { seen.add(e); hosts.push(e); }
  }
  if (hosts.length > MAX_HOSTS) errors.unshift(`at most ${MAX_HOSTS} source IPs or ranges: use CIDR ranges to cover more`);
  return { hosts, errors };
}

const hostRange = (h) => (h.includes("/") ? h : `${h}/${h.includes(":") ? 128 : 32}`);
/** The exact test, for `where`: true when `field` is one of the hosts. */
export const hostsExpr = (field, hosts) => cidrExpr(field, hosts.map(hostRange));

// One entry's narrowing value, or null when this source cannot be narrowed to it (see hostPushdown).
function pushOne(source, h) {
  const [ip, b] = h.split("/");
  const v6 = ip.includes(":"), bits = b === undefined ? (v6 ? 128 : 32) : Number(b);
  if (v6) {
    if (source !== "raw" || ip.includes(".") || bits < 16 || !/^0*[1-9a-f][0-9a-f]*:/.test(ip)) return null;
    // at most /96: only an address's last 32 bits can be logged as a dotted IPv4 tail (NAT64, ISATAP), and Splunk's
    // index scan looks them up as hex groups, so it must not need them
    return `${ip}/${Math.min(bits, 96)}`;
  }
  const keep = Math.floor(bits / 8);
  if (keep < 1) return null;
  return source === "raw" ? h : keep >= 4 ? ip : `${ip.split(".").slice(0, keep).join(".")}.*`;
}

/**
 * How a source can narrow its search to the hosts before any processing, as
 * values for `<field>=<value>` terms ORed together; null when it cannot (see
 * hostPushdownNote for why). The narrowing is a superset: the exact cidrmatch
 * test after it decides. One entry that cannot be narrowed leaves the whole
 * list unnarrowed, since leaving it out would drop its events - unless a pushed
 * value's range covers it (64:ff9b::192.0.2.7 inside 64:ff9b::/96). A value whose
 * range another value covers is left out (it would only repeat a term).
 *  raw: only with opts.oneSearch === true (the base search is one search command
 *    once its macros are expanded): the terms go first in it, before its own
 *    terms, and are tested on the fields as the events are read. That command
 *    matches CIDR ranges (checked on Splunk 10.6, IPv4 and IPv6), and its index
 *    scan looks only at events holding the tokens of the address parts a range
 *    fixes (octets, or hex groups). IPv6 entries are pushed only in the forms
 *    checked there: no embedded IPv4 address, a non-zero first group, a prefix
 *    of at least /16, and as a range of at most /96 - the scan looks up the last
 *    32 bits as hex groups, so an address logged with a dotted IPv4 tail
 *    (::ffff:192.0.2.7, a NAT64 or ISATAP address) would be missed at /128. A
 *    /96 range matched the compressed, expanded and dotted spellings. IPv4
 *    ranges wider than /8 are not pushed.
 *  datamodel: never - the burst's appendpipe turns off the optimizer that would
 *    translate a filter on the model's src into the model's base search.
 *  tstats: its own where clause. CIDR matching on accelerated summaries is not
 *    reliable across Splunk versions, so a range becomes the wildcard prefix of
 *    its whole octets (10.1.0.0/20 -> 10.1.*); IPv4 only, at least /8.
 */
export function hostPushdown(source, hosts, { oneSearch = null } = {}) {
  if (!hosts?.length || source === "datamodel" || (source === "raw" && oneSearch !== true)) return null;
  const { values, blocked } = pushPlan(source, hosts);
  return blocked.length ? null : values;
}

/**
 * The pushed values, and the entries that cannot be pushed and that no pushed value's range covers (hostPushdown; the
 * contacts search, intel_spl.js, narrows by the values and leaves the blocked entries out).
 */
export function pushPlan(source, hosts) {
  const out = hosts.map((h) => pushOne(source, h));
  const values = withoutCovered(out.filter((v) => v !== null)), ranges = values.map(pushedRange);
  const covered = (h) => { const r = pushedRange(h); return ranges.some((k) => coversRange(k, r)); };
  return { values, blocked: hosts.filter((h, i) => out[i] === null && !covered(h)) };
}

// A pushed value as an address family, its first `bits` bits (one bit string) and `bits`; "10.1.*" is 10.1.0.0/16.
function pushedRange(v) {
  const [ip, b] = v.split("/"), star = ip.endsWith(".*");
  const parts = star ? ip.slice(0, -2).split(".") : null;
  const a = parseIP(star ? [...parts, ...Array(4 - parts.length).fill("0")].join(".") : ip);
  if (!a) return null;
  const bits = star ? 8 * parts.length : b !== undefined ? Number(b) : a.v === 4 ? 32 : 128;
  const all = a.v === 4 ? a.n.toString(2).padStart(32, "0") : a.h.map((x) => x.toString(2).padStart(16, "0")).join("");
  return { v: a.v, bits, net: all.slice(0, bits) };
}
const coversRange = (k, r) => !!k && !!r && k.v === r.v && k.bits <= r.bits && r.net.startsWith(k.net);

// The values whose range no other value's covers (the first of equal ranges stays), in their order and spelling:
// an address inside a listed range, or a second address of the same IPv6 /96, adds only a redundant term.
function withoutCovered(values) {
  const uniq = [...new Set(values)], r = uniq.map(pushedRange);
  const covers = (j, i) => coversRange(r[j], r[i]);
  return uniq.filter((_, i) => !uniq.some((__, j) => j !== i && covers(j, i) && (r[j].bits < r[i].bits || j < i)));
}

// An IPv6 entry with its dotted IPv4 part written as hex groups (64:ff9b::192.0.2.7 -> 64:ff9b::c000:207).
const hexForm = (h) => { const [ip, b] = h.split("/"); return `${compressV6(parseIP(ip).h)}${b === undefined ? "" : `/${b}`}`; };

const listShort = (xs, n = 3) => (xs.length > n ? `${xs.slice(0, n).join(", ")} and ${xs.length - n} more` : xs.join(", "));

/**
 * Why hostPushdown cannot narrow this source's search to the hosts (user-facing),
 * or null when it can. opts.oneSearch as for hostPushdown: true, false (the base
 * search is more than one command) or null (not known).
 */
export function hostPushdownNote(source, hosts, { oneSearch = null } = {}) {
  if (!hosts?.length || hostPushdown(source, hosts, { oneSearch })) return null;
  // a narrowed search of a long list of addresses, or of a range, can also read most events (the index scan matches an
  // entry's numbers anywhere in an event; a range fixes fewer of them): "slower than a narrowed search" holds for one or a few
  // addresses (triage.js NARROWED has the measurements)
  const tail = `Splunk reads every ${source === "tstats" ? "summary row" : "event"} in the range and FortiPrint keeps the listed source `
    + "IPs afterwards: slower than a narrowed search of one or a few addresses, though faster than a full one.";
  if (source === "datamodel") {
    return `The data model source cannot narrow its search to source IPs: ${tail} To narrow a filtered search, choose raw `
      + "events or the accelerated data model (tstats) in Settings → Data source.";
  }
  if (source === "raw" && oneSearch === false) {
    return "The base search is more than one command once its macros are expanded, so FortiPrint cannot put the source IPs into its "
      + `first command: ${tail} To narrow it, make the base search (Settings → Base search, or the fortiprint_traffic macro) a single `
      + "search without pipes.";
  }
  if (source === "raw" && oneSearch !== true) {
    return `FortiPrint could not check with Splunk that the base search is a single command, so it does not narrow it: ${tail}`;
  }
  const bad = pushPlan(source, hosts).blocked;
  const why = source === "tstats" ? "the accelerated data model is narrowed only to IPv4 addresses and ranges of /8 or longer"
    : "raw events are narrowed only to IPv4 entries of /8 or longer, and to IPv6 entries of /16 or longer that start with a "
      + "non-zero group and hold no dotted IPv4 part";
  // IPv6 entries written with a dotted IPv4 part: when hex spellings would let the whole list be narrowed, say so
  const fix = source === "raw" ? bad.filter((h) => h.includes(":") && h.includes(".") && pushOne(source, hexForm(h)) !== null) : [];
  const fixes = fix.length > 0 && !pushPlan(source, hosts.map((h) => (fix.includes(h) ? hexForm(h) : h))).blocked.length;
  const pairs = fix.map((h) => `${h} is ${hexForm(h)}`);
  const hex = fixes ? ` Written in hex, the list can be narrowed: ${pairs.slice(0, 3).join("; ")}${pairs.length > 3 ? `; and ${pairs.length - 3} more` : ""}.` : "";
  const rest = bad.length < hosts.length ? "it is not narrowed for the rest of the list either" : "the search is not narrowed";
  return `This search cannot be narrowed to ${listShort(bad)} (${why}), so ${rest}: ${tail}${hex}`;
}

/** The first command of a raw-event search: the base search, as a search command. */
export const rawHead = (baseSearch) => `search ${String(baseSearch).replace(/^search\s+/i, "")}`;

export const DEFAULT_BASE_SEARCH = "`fortiprint_traffic`";
export const SOURCES = Object.freeze(["raw", "datamodel", "tstats"]);
export const DEFAULT_DATA_MODEL = "Network_Traffic.All_Traffic";
export const DEFAULT_DM_FILTER = "`fortiprint_dm_filter`";
export const MAX_DM_FILTER = 4000;
const TIME_TERMS = /^(?:earliest|latest|_index_earliest|_index_latest)$/i;

/** "Model.Dataset" -> [model, dataset]; the dataset is the root dataset whose name prefixes the fields. */
export function dataModelParts(dm = DEFAULT_DATA_MODEL) {
  const m = /^\s*([A-Za-z0-9_][A-Za-z0-9_-]*)\.([A-Za-z_][A-Za-z0-9_]*)\s*$/.exec(String(dm ?? ""));
  if (!m) throw new Error(`Data model must be "Model.Dataset" (letters, digits, _ and -), e.g. ${DEFAULT_DATA_MODEL}; got "${dm}"`);
  return [m[1], m[2]];
}

/** The search-source part of the app settings, with defaults filled in. */
export function sourceOf(settings = {}) {
  const source = SOURCES.includes(settings.source) ? settings.source : "raw";
  return {
    source,
    baseSearch: String(settings.baseSearch ?? "").trim() || DEFAULT_BASE_SEARCH,
    dataModel: String(settings.dataModel ?? "").trim() || DEFAULT_DATA_MODEL,
    // empty = the default macro, as for the other two; `index=*` reads everything the model holds
    dmFilter: String(settings.dmFilter ?? "").trim() || DEFAULT_DM_FILTER,
    dmSummariesOnly: !!settings.dmSummariesOnly,
  };
}

/** Problems with the source settings, as user-facing strings (empty when valid). */
export function validateSource(settings = {}) {
  const errs = [];
  if (settings.source !== undefined && !SOURCES.includes(settings.source)) errs.push(`source must be one of ${SOURCES.join(", ")}`);
  if (settings.dataModel !== undefined) { try { dataModelParts(settings.dataModel); } catch (e) { errs.push(e.message); } }
  if (settings.dmFilter !== undefined && (typeof settings.dmFilter !== "string" || /[\r\n|]/.test(settings.dmFilter))) {
    errs.push("the data model filter must be a single-line search expression without pipes");
  } else if (settings.dmFilter !== undefined && settings.dmFilter.length > MAX_DM_FILTER) {
    errs.push(`the data model filter must be at most ${MAX_DM_FILTER.toLocaleString("en-US")} characters`);
  }
  if (typeof settings.dmFilter === "string" && /(?:^|[\s(])(?:earliest|latest|_index_earliest|_index_latest)\s*=/i.test(settings.dmFilter.replace(/"(?:[^"\\]|\\.)*"/g, '""'))) {
    errs.push("the data model filter must not set earliest or latest: FortiPrint sets each search's time range itself");
  }
  if (settings.dmSummariesOnly !== undefined && typeof settings.dmSummariesOnly !== "boolean") errs.push("dmSummariesOnly must be true or false");
  for (const k of ["baselineSourceIps", "detectSourceIps"]) {
    if (settings[k] === undefined) continue;
    if (!Array.isArray(settings[k])) { errs.push(`${k} must be a list of source IPs or CIDR ranges`); continue; }
    errs.push(...parseHosts(settings[k]).errors.map((e) => `${k}: ${e}`));
  }
  return errs;
}

// Fields every tstats summary row holds besides the model's own (prefixed) fields; nodename picks a child dataset.
const SUMMARY_FIELDS = new Set(["index", "sourcetype", "source", "host", "splunk_server", "nodename", "_time", "_indextime"]);

/**
 * Warnings (user-facing strings) about the tstats filter: field names that the
 * accelerated summaries do not hold. tstats accepts them without an error, but
 * on summarized data they match nothing, while on ranges it reads from raw
 * events they still match - so results silently change as acceleration catches
 * up. Model fields must carry the dataset prefix (All_Traffic.action), and the
 * summary's own fields must not (index, sourcetype, source, host). Macros are
 * not expanded here.
 */
export function dmFilterWarnings(settings = {}) {
  const src = sourceOf(settings);
  if (src.source !== "tstats" || !src.dmFilter) return [];
  let ds;
  try { [, ds] = dataModelParts(src.dataModel); } catch { return []; }
  // only double quotes delimit strings in SPL search terms; a single quote is an ordinary character
  const text = src.dmFilter.replace(/`[^`]*`/g, " ").replace(/"(?:[^"\\]|\\.)*"/g, '""');
  const bad = new Set();
  for (const m of text.matchAll(/(?<![\w.])([A-Za-z_][\w.:-]*)\s*(?:!=|<=|>=|=|<|>|\s+IN\s*\()/gi)) {
    const name = m[1];
    if (TIME_TERMS.test(name)) continue; // refused by validateSource, with its own message
    const own = name.startsWith(`${ds}.`) ? name.slice(ds.length + 1) : null;
    if (SUMMARY_FIELDS.has(name.toLowerCase()) || (own && !SUMMARY_FIELDS.has(own.toLowerCase()))) continue;
    bad.add(name);
  }
  if (!bad.size) return [];
  return [`The data model filter uses ${[...bad].join(", ")}, which accelerated summaries do not hold: tstats then matches nothing `
    + `on summarized data. Use index, sourcetype, source or host, or the model's own fields with their prefix (${ds}.<field>).`];
}

// The generating head of a raw-event search: the base search, or the data model's events with every field.
// `narrow` (raw only, when the base search is one search command) goes first in it; implicit AND binds
// loosest in a search command, so an OR in the base search stays inside its own terms.
function eventsHead(src, narrow = "") {
  if (src.source === "datamodel") {
    const [model, ds] = dataModelParts(src.dataModel);
    return [`| datamodel ${model} ${ds} strict_fields=false search`, ...(src.dmFilter ? [`| search ${src.dmFilter}`] : [])];
  }
  return [narrow ? `search ${narrow} ${src.baseSearch.replace(/^search\s+/i, "")}` : rawHead(src.baseSearch)];
}

// a flow's time: FortiOS eventtime (s, ms, us or ns) when present, else _time
const T_EXPR = "round(case(isnum(eventtime) AND eventtime>1e17, eventtime/1e9, isnum(eventtime) AND eventtime>1e14, eventtime/1e6, "
  + "isnum(eventtime) AND eventtime>1e11, eventtime/1e3, isnum(eventtime), eventtime, true(), _time), 6)";

/**
 * The largest gap between a flow's time (eventtime) and Splunk's _time, over
 * the newest 50,000 events: slices are bounded on _time but sessions on
 * eventtime, so the slices are widened by this much (see buildEdgesSpl tRange).
 * One row: sk_lo, sk_hi (seconds, eventtime - _time), n.
 */
export function buildSkewSpl(opts = {}) {
  const src = sourceOf(opts);
  if (src.source === "tstats") return null; // _time is the only clock there: nothing to compare
  return `${eventsHead(src).join(" ")} | head 50000 | eval sk=${T_EXPR}-_time | stats min(sk) as sk_lo max(sk) as sk_hi count as n`;
}

/**
 * tstats with "summaries only": how many events the model selects in a range,
 * counted from the summaries (summariesOnly) or from everything (summaries,
 * then raw events where there are none). Run over the idle_gap before a load's
 * range to tell whether its start can be sessionised (see EngineHost.summaryCoverage).
 * One row: fp_cov. null for other sources.
 */
export function buildSummaryCountSpl(opts = {}, summariesOnly = true) {
  const src = sourceOf(opts);
  if (src.source !== "tstats" || !src.dmSummariesOnly) return null;
  const [model, ds] = dataModelParts(src.dataModel);
  return `| tstats summariesonly=${summariesOnly ? "true" : "false"} allow_old_summaries=true count as fp_cov `
    + `from datamodel=${model}.${ds}${src.dmFilter ? ` where ${src.dmFilter}` : ""}`;
}

export const PROTO_NAME = `case(proto==1,"icmp",proto==6,"tcp",proto==17,"udp",proto==47,"gre",proto==50,"esp",proto==58,"icmp6",proto==132,"sctp",true(),tostring(proto))`;
// the data model's transport name (the Fortinet add-on's protocol lookup) back to FortiOS's protocol
// number, so services are keyed exactly as on raw events
const PROTO_NUM = `case(transport=="tcp",6,transport=="udp",17,transport=="icmp",1,in(transport,"ipv6-icmp","icmp6","icmpv6"),58,`
  + `transport=="gre",47,transport=="esp",50,transport=="ah",51,transport=="sctp",132,transport=="igmp",2,transport=="ospf",89,transport=="ip",0,`
  + `isnum(tonumber(transport)),tonumber(transport),true(),transport)`;

/**
 * The lines that turn the source's records into one row per flow with the
 * fields t src dst dport proto blocked sent rcvd dst_int (nothing else).
 * Contacts mode (opts.contacts = {terms}, the contacts search of intel_spl.js):
 * every source, whatever cfg.sources and hosts say (the search's tail picks the
 * rows), no dst_int, and narrowed by `terms` (pushPlan values) on both the
 * source and the destination: raw events in the base search's first command
 * when it is one search command (oneSearch === true), else in a `| search`
 * right after it (with no appendpipe in that search, Splunk's optimizer still
 * merges it into the index scan); tstats in its where clause; the data model
 * source never (it reads the whole range).
 */
export function flowLines(cfg, src, { hosts = null, tRange = null, oneSearch = null, contacts = null } = {}) {
  const nets = cfg.internal_nets;
  hosts = contacts ? null : hosts?.length ? hosts : null;
  // a host list names the sources itself, so it replaces "internal only"; the contacts search keeps every source
  const srcFilter = contacts ? "" : hosts ? ` AND (${hostsExpr("src", hosts)})` : cfg.sources === "internal" ? ` AND (${cidrExpr("src", nets)})` : "";
  const push = contacts ? (src.source === "datamodel" || !contacts.terms?.length ? null : contacts.terms) : hostPushdown(src.source, hosts, { oneSearch });
  const terms = (fields) => (push ? `(${push.flatMap((v) => fields.map((f) => `${f}=${v}`)).join(" OR ")})` : "");
  const tCut = tRange ? [`| where t>=${Number(tRange[0])} AND t<${Number(tRange[1])}`] : [];
  const dstInt = contacts ? "" : " dst_int";
  const keep = [`| fields t src dst dport proto blocked sent rcvd${dstInt} | fields - _*`];
  if (src.source === "tstats") {
    const [model, ds] = dataModelParts(src.dataModel);
    const f = (x) => `${ds}.${x}`;
    const where = [src.dmFilter && (push ? `(${src.dmFilter})` : src.dmFilter), terms(contacts ? [f("src"), f("dest")] : [f("src")])].filter(Boolean).join(" AND ");
    // Group by the FortiOS session (device, session id, addresses, destination port, transport) AND the second; the eval/stats
    // below then merge each session's rows - statistics and start logs included - into one flow.
    // Rows without a session id ("~") are not merged across seconds, but tstats has grouped
    // those of one second and tuple (the source port is not a model key): mvexpand gives each
    // log line its own flow again, with an equal share of the bytes.
    // Only rows of the same UTC day merge: FortiOS session ids wrap and get reused, and a
    // search slice can span days (a long session crossing midnight becomes two flows).
    return [
      `| tstats summariesonly=${src.dmSummariesOnly ? "true" : "false"} allow_old_summaries=true fillnull_value="~" `
        + `count as fp_n max(_time) as t sum(${f("bytes_out")}) as sent sum(${f("bytes_in")}) as rcvd values(${f("action")}) as fp_acts `
        + `from datamodel=${model}.${ds}${where ? ` where ${where}` : ""} `
        + `by ${f("dvc")} ${f("session_id")} ${f("src")} ${f("dest")} ${f("dest_port")} ${f("transport")} _time span=1s`,
      `| rename ${ds}.* as *`,
      `| eval fp_k=if(session_id=="~", _time, floor(_time/86400))`,
      `| stats sum(fp_n) as fp_n max(t) as t sum(sent) as sent sum(rcvd) as rcvd values(fp_acts) as fp_acts by dvc session_id src dest dest_port transport fp_k`,
      // fp_r is 0 rather than null on the other rows, so Splunk does not warn that the field is missing
      `| eval fp_x=if(session_id=="~" AND fp_n>1, fp_n, 1), fp_r=if(fp_x>1, mvrange(0, fp_x), 0)`,
      `| mvexpand fp_r`,
      `| eval dst=dest, dport=coalesce(tonumber(dest_port), 0), proto=${PROTO_NUM}, blocked=if(isnotnull(mvfind(fp_acts, "^blocked$")), 1, 0), `
        + `sent=coalesce(sent, 0)/fp_x, rcvd=coalesce(rcvd, 0)/fp_x`,
      `| where isnotnull(t) AND NOT in(src, "unknown", "~") AND NOT in(dst, "unknown", "~")${srcFilter}`,
      ...(contacts ? [] : [`| eval dst_int=if(${cidrExpr("dst", nets)}, dst, null())`]),
      ...tCut,
      ...keep,
    ];
  }
  // the contacts search narrows on both addresses: first in the base search when it is one search command, else right after it
  const both = ["srcip", "src_ip", "dstip", "dest_ip"];
  const head = !contacts ? eventsHead(src, terms(["srcip", "src_ip"]))
    : src.source === "raw" && push && oneSearch !== true ? [...eventsHead(src), `| search ${terms(both)}`]
    : eventsHead(src, src.source === "raw" ? terms(both) : "");
  return [
    ...head,
    `| eval src=coalesce(srcip, src_ip), dst=coalesce(dstip, dest_ip), fp_act=lower(coalesce(vendor_action, action))`,
    `| where isnotnull(src) AND isnotnull(dst) AND (isnull(type) OR type=="traffic") AND coalesce(tonumber(logid), 0)!=20 AND coalesce(fp_act, "")!="start"${srcFilter}`,
    // one pass over _raw for both cumulative byte counters (FortiOS writes sentbyte first)
    `| rex field=_raw "(?:^|[\\s,])sentbyte=\\"?(?<fp_sb>\\d+)(?:.*?[\\s,]rcvdbyte=\\"?(?<fp_rb>\\d+))?"`,
    `| eval t=${T_EXPR}, `
      + `dport=coalesce(dstport, dest_port, 0), proto=coalesce(proto, 6), blocked=if(in(fp_act,"deny","ip-conn","blocked","drop","reject"),1,0), `
      + `sent=coalesce(tonumber(fp_sb),sentbyte,0), rcvd=coalesce(tonumber(fp_rb),rcvdbyte,0)${contacts ? "" : `, dst_int=if(${cidrExpr("dst", nets)}, dst, null())`}`,
    ...tCut,
    ...keep,
  ];
}

/**
 * opts.starts = [a, b]: keep only sessions that start in [a, b) (epoch s). Used
 * for time-sliced loading: the slice's flows must then cover
 * [a - idle_gap, b + window) so session starts and windows are exact.
 * opts.tRange = [lo, hi]: keep only flows whose own time (eventtime) is in
 * [lo, hi) - the slice's job searches a wider _time range when the two clocks
 * disagree, and this cuts it back exactly. Such a job also returns s_last, the
 * session's last flow (in the window or after it): its flows after the window
 * are counted only up to hi, and s_last tells whether the session may go on
 * past hi (EdgeRowAssembler). With the session cap it also returns s_act, the
 * start of the session's activity, which tells where the cap ends the session.
 * opts.hosts: only these source IPs and CIDR ranges (parseHosts entries); they
 * replace cfg.sources. opts.oneSearch: whether the base search is one search
 * command once its macros are expanded (see hostPushdown); the raw source is
 * narrowed only when it is true.
 */
export function buildEdgesSpl(cfg, { baseSearch = DEFAULT_BASE_SEARCH, hosts = null, oneSearch = null, starts = null, tRange = null, ...rest } = {}) {
  const src = sourceOf({ ...rest, baseSearch });
  const W = Number(cfg.burst_window), IDLE = Number(cfg.idle_gap), MIN = Number(cfg.min_flows);
  const C = Number(cfg.session_cap) || 0, WIN = Number(cfg.window) || 0;
  const inWindow = cfg.window ? `if(t-s_start<=${Number(cfg.window)}, 1, 0)` : "1";
  const slice = starts ? ` AND s_start>=${Number(starts[0])} AND s_start<${Number(starts[1])}` : "";
  // a sliced job (tRange) also returns the session's last flow, in the window or after it (rows.js), and with
  // the session cap the start of the session's activity (prev_t holds it on every flow): a session the cap
  // started inside an older activity ends at its cap bucket's next grid point (EdgeRowAssembler.open)
  const sLast = tRange ? [" max(last) as s_last", " s_last"] : ["", ""];
  const sAct = tRange && C > 0 ? [" min(prev_t) as s_act", " min(s_act) as s_act", " s_act"] : ["", "", ""];
  // Cost: every command below `sort` runs on the search head over every flow,
  // so per-flow work is kept to a few evals (several assignments each) and the
  // service name is only built on the aggregated rows. Memory: _raw and the
  // other internal fields are dropped before anything buffers rows, and
  // eventstats only ever runs on edge rows. Measured in Splunk: the search's
  // memory peaks where appendpipe copies the flow rows, and fewer fields per
  // row keep that peak lower; a "fields -" before appendpipe frees nothing.
  // So the session lines reuse field names instead of adding temporary ones.
  // Session totals ride along as sentinel edges: dst "~o" counts the flows
  // after the window, "~b" carries the burst.
  return [
    ...flowLines(cfg, src, { hosts, tRange, oneSearch }),
    `| sort 0 t`,
    ...(C > 0 ? [
      // Sessions (fortiprint/sessionize.py): an activity starts after idle_gap seconds of silence from
      // the source; with the session cap a new session also starts at the first flow on or after each
      // multiple of the cap that is at least the window into the activity. Field names are reused (see
      // Memory above): prev_t ends up holding the activity start; s_start holds the flow's cap bucket,
      // then the session start; e_prev holds the first flow of the (activity, bucket) group (rows are
      // in time order, so min is the first), then the edge's previous flow (state keyed by edge, not
      // session; on an edge's first flow e_s is missing, so iv never reads a left-over e_prev).
      // e_s==s_start, the session identity that stats groups by (src s_start), tells whether that
      // previous flow is in the same session: flows of two activities never share a start (each start
      // is a flow of its own activity), nor do flows of one activity in two buckets when the later
      // bucket starts a session (its start is on or after the boundary, the earlier one before it).
      // This holds for window 0, a window as long as the cap, a session starting exactly on a boundary
      // (the activity's and the bucket's first flow are then one flow) and same-second flows (same
      // activity and bucket).
      `| streamstats current=f last(t) as prev_t by src`,
      `| eval prev_t=if(isnull(prev_t) OR t-prev_t>${IDLE}, t, null()), s_start=floor(t/${C})*${C}`,
      `| streamstats last(prev_t) as prev_t by src`,
      `| streamstats min(t) as e_prev by src prev_t s_start`,
      `| eval s_start=if(s_start-prev_t>=${WIN}, e_prev, prev_t)`,
      `| streamstats current=f last(t) as e_prev last(s_start) as e_s by src dst dport proto`,
      `| eval inw=${inWindow}, iv=if(inw==1 AND e_s==s_start, t-e_prev, null()), dst=if(inw==1, dst, "~o"), dport=if(inw==1, dport, 0), proto=if(inw==1, proto, 0)`,
    ] : [
      // sessions: a new one starts after idle_gap seconds of silence from the source
      `| streamstats current=f last(t) as prev_t by src`,
      `| eval s0=if(isnull(prev_t) OR t-prev_t>${IDLE}, t, null())`,
      `| streamstats last(s0) as s_start by src`,
      // inter-arrival per edge within one session (state keyed by edge, not session)
      `| streamstats current=f last(t) as e_prev last(s_start) as e_s by src dst dport proto`,
      `| eval inw=${inWindow}, iv=if(inw==1 AND e_s==s_start, t-e_prev, null()), dst=if(inw==1, dst, "~o"), dport=if(inw==1, dport, 0), proto=if(inw==1, proto, 0)`,
    ]),
    // Burst = most distinct internal peers within any burst_window seconds (as
    // max_distinct_in_window). streamstats time_window is not used: its window is
    // capped at max_stream_window (10k) events across ALL groups, so a busy
    // firewall would undercount. Each peer's flows merge into covered intervals
    // [first, last+W] instead, and the burst is their maximum overlap, found by
    // a cumulative sweep with no window limit.
    `| appendpipe [ where inw==1 AND isnotnull(dst_int)`
      + ` | streamstats current=f last(t) as b_prev last(s_start) as b_s by src dst_int`
      + ` | eval b_new=if(isnull(b_prev) OR b_s!=s_start OR t-b_prev>${W}, 1, 0)`
      + ` | streamstats sum(b_new) as b_iv by src dst_int`
      + ` | stats min(t) as b_lo max(t) as b_hi by src s_start dst_int b_iv`
      + ` | eval b_end=mvappend("0","1") | fields src s_start b_lo b_hi b_end | mvexpand b_end`
      + ` | eval b_end=tonumber(b_end), b_t=if(b_end==1, b_hi+${W}, b_lo), b_d=if(b_end==1, -1, 1)`
      + ` | sort 0 src s_start b_t b_end`
      + ` | streamstats sum(b_d) as b_open by src s_start`
      + ` | stats max(b_open) as burst by src s_start | eval dst="~b", dport=0, proto=0, inw=1 ]`,
    `| stats count as flows sum(blocked) as blocked sum(sent) as sent sum(rcvd) as rcvd min(t) as first max(t) as last avg(iv) as iv_mean stdevp(iv) as iv_sd max(burst) as burst${sAct[0]} by src s_start dst dport proto`,
    `| eval fp_edge=if(dst=="~o" OR dst=="~b", 0, 1), in_n=if(fp_edge==1, flows, 0), out_n=if(dst=="~o", flows, 0), in_last=if(fp_edge==1, last, null())`,
    `| eventstats sum(in_n) as s_flows sum(out_n) as truncated max(in_last) as s_end max(burst) as burst${sAct[1]}${sLast[0]} by src s_start`,
    `| where fp_edge==1 AND s_flows>=${MIN}${slice}`,
    `| eval pname=${PROTO_NAME}, service=if(proto==1 OR proto==58, pname, dport."/".pname), `
      + `burst=coalesce(burst, 0), iv_mean=coalesce(iv_mean, 0), iv_cv=if(iv_mean>0, iv_sd/iv_mean, null())`,
    `| table src s_start s_end s_flows truncated burst dst service flows blocked sent rcvd first last iv_mean iv_cv${sAct[2]}${sLast[1]}`,
  ].join("\n");
}

/** SPL to pull the raw events behind one session (for drill-down into Splunk search). */
export function buildRawEventsSpl(cfg, entity, opts = {}) {
  const src = sourceOf(opts);
  // what the raw and | datamodel sources read: the FortiOS fields (vendor_action is the FortiOS
  // action where the Fortinet add-on maps action to CIM values)
  const rawTable = "| table _time srcip dstip dstport proto service action vendor_action logid sentbyte rcvdbyte policyid app";
  const who = `(srcip=${q(entity)} OR src_ip=${q(entity)})`;
  // after the whole base search, whose pipes may make srcip; with no appendpipe in this search, Splunk's
  // optimizer still merges it into a one-command base search's index scan
  if (src.source === "raw") return `${rawHead(src.baseSearch)}\n| search ${who}\n${rawTable}`;
  // strict_fields=false keeps index (and every other event field), so a filter on index still matches
  const [model, ds] = dataModelParts(src.dataModel);
  const head = `| datamodel ${model} ${ds} strict_fields=false search\n| search `;
  const filter = src.dmFilter ? ` ${src.dmFilter}` : "";
  if (src.source === "datamodel") return `${head}${who}${filter}\n${rawTable} index sourcetype`;
  // the model's own fields: what the tstats source reads
  const f = (x) => `${ds}.${x}`;
  return `${head}${f("src")}=${q(entity)}${filter}\n`
    + `| table _time ${["src", "dest", "dest_port", "transport", "action", "bytes_out", "bytes_in", "session_id", "dvc"].map(f).join(" ")} index sourcetype`;
}

/**
 * SPL to pull the raw events between two addresses, either way (Threat IPs' "Events in Search" for a contact: the source
 * IP and the address it reached, or the listed source and the host it reached). Both addresses come from events and are not
 * validated (rows.js), so each is quoted with q(); the same sources and tables as buildRawEventsSpl.
 */
export function buildPairEventsSpl(cfg, a, b, opts = {}) {
  const src = sourceOf(opts);
  const rawTable = "| table _time srcip dstip dstport proto service action vendor_action logid sentbyte rcvdbyte policyid app";
  const from = (x) => `(srcip=${q(x)} OR src_ip=${q(x)})`, to = (x) => `(dstip=${q(x)} OR dest_ip=${q(x)})`;
  const who = `((${from(a)} ${to(b)}) OR (${from(b)} ${to(a)}))`;
  if (src.source === "raw") return `${rawHead(src.baseSearch)}\n| search ${who}\n${rawTable}`;
  const [model, ds] = dataModelParts(src.dataModel);
  const head = `| datamodel ${model} ${ds} strict_fields=false search\n| search `;
  const filter = src.dmFilter ? ` ${src.dmFilter}` : "";
  if (src.source === "datamodel") return `${head}${who}${filter}\n${rawTable} index sourcetype`;
  const f = (x) => `${ds}.${x}`;
  const pair = (x, y) => `(${f("src")}=${q(x)} ${f("dest")}=${q(y)})`;
  return `${head}(${pair(a, b)} OR ${pair(b, a)})${filter}\n`
    + `| table _time ${["src", "dest", "dest_port", "transport", "action", "bytes_out", "bytes_in", "session_id", "dvc"].map(f).join(" ")} index sourcetype`;
}
