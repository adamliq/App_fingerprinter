// SPL for threat intel (spec 3.4.1): the contacts search, which finds the addresses of the built-in list and of the
// user's indicators in every flow of a live Splunk load, not only in the analysed sessions. One job after the edge jobs:
// the same flows as the edge search (flowLines in contacts mode), narrowed by the listed addresses and ranges, then one
// row per (source IP, listed address, service) out and per (listed source, target) in, in four classes with caps.
//
// Only canonical addresses and ranges (canonAddr / canonRange of the engine, unchanged by them), validated source-IP
// filter entries and the internal networks of the config are written into the SPL, always through q(): the builder
// throws on anything else. The whole search is at most CONTACTS_MAX_BYTES; your indicators are dropped from the end
// until it fits.

import { canonAddr, canonRange } from "../engine/intel.js";
import { flowLines, pushPlan, sourceOf, hostsExpr, cidrExpr, parseHosts, q, PROTO_NAME, DEFAULT_BASE_SEARCH } from "./spl.js";

/** The longest contacts search, in bytes of UTF-8 (webprint's cap for its context searches). */
export const CONTACTS_MAX_BYTES = 131072;
/** The rows kept per class (0 outbound exact, 1 inbound exact, 2 outbound range-only, 3 inbound range-only), as intel.js contactsFromFlows. */
export const CONTACT_CLASS_CAPS = Object.freeze([20000, 5000, 5000, 2000]);

const bytes = (s) => new TextEncoder().encode(s).length;

/** An entry string as it may go into SPL: exact (canonAddr(e) === e) or a range (canonRange(e) === e), by its own form; else throws. */
export function checkedEntry(e) {
  const ok = typeof e === "string" && (e.includes("/") ? canonRange(e) === e : canonAddr(e) === e);
  if (!ok) throw new Error(`not a canonical address or range: ${JSON.stringify(String(e)).slice(0, 80)}`);
  return e;
}

/** A source-IP filter entry as parseHosts writes it; else throws. */
function checkedHost(h) {
  const p = typeof h === "string" ? parseHosts([h]) : null;
  if (!p || p.errors.length || p.hosts.length !== 1 || p.hosts[0] !== h) {
    throw new Error(`not a source IP or range: ${JSON.stringify(String(h)).slice(0, 80)}`);
  }
  return h;
}

// LISTED(f): IPv4 addresses by in() (FortiOS logs IPv4 in dotted decimal), IPv6 addresses as /128 and every range by cidrmatch
// (any spelling); EXACT(f): the same without the ranges
function listedExpr(field, exact, ranges) {
  const v4 = exact.filter((e) => !e.includes(":")), v6 = exact.filter((e) => e.includes(":"));
  const parts = [];
  if (v4.length) parts.push(`in(${field}, ${v4.map(q).join(", ")})`);
  for (const a of v6) parts.push(`cidrmatch(${q(`${a}/128`)}, ${field})`);
  for (const r of ranges) parts.push(`cidrmatch(${q(r)}, ${field})`);
  return parts.length ? `(${parts.join(" OR ")})` : "false()";
}

/**
 * The contacts search of a live Splunk load (spec 3.4.1).
 * entries: the intel entries that are on ({entry} objects or entry strings; built-in first, then yours, in list order).
 * opts: the source settings (sourceOf: source, baseSearch, dataModel, dmFilter, dmSummariesOnly), hosts (the load's
 * source-IP filter, parseHosts entries, or null), oneSearch (whether the raw base search is one search command), tRange
 * ([E, L] of a sliced load: flows are cut to it; null for an unsliced one), maxBytes, and builtinCount (how many of the
 * first entries are the built-in list's: they are never dropped for length).
 * Returns {spl, searched (entry strings in the search), not_searched {not_narrowable, too_long} (counts), left_out
 * {not_narrowable, too_long} (the entries left out, sorted; a key only when it has some), terms (the narrowing values, null
 * for the data model)}; spl is null when nothing can be searched.
 */
export function buildContactsSpl(cfg, entries, { hosts = null, oneSearch = null, tRange = null, maxBytes = CONTACTS_MAX_BYTES, builtinCount = 0,
  baseSearch = DEFAULT_BASE_SEARCH, ...rest } = {}) {
  const src = sourceOf({ ...rest, baseSearch });
  const list = [], seen = new Set();
  (Array.isArray(entries) ? entries : []).forEach((x, i) => {
    const e = checkedEntry(typeof x === "string" ? x : x?.entry);
    if (seen.has(e)) return;
    seen.add(e);
    list.push({ e, builtin: i < builtinCount });
  });
  const filter = Array.isArray(hosts) && hosts.length ? hosts.map(checkedHost) : null;
  if (tRange && !(tRange.length === 2 && tRange.every(Number.isFinite))) throw new Error("the time cut must be two epoch times");
  const not_searched = {}, left_out = {};
  // entries this source cannot be narrowed to are left out (the search is never left unnarrowed for one of them)
  let usable = list;
  if (src.source !== "datamodel") {
    const blocked = new Set(pushPlan(src.source, list.map((x) => x.e)).blocked);
    if (blocked.size) {
      not_searched.not_narrowable = blocked.size;
      left_out.not_narrowable = [...blocked].sort(cmpStr);
      usable = list.filter((x) => !blocked.has(x.e));
    }
  }
  const build = (xs) => {
    const strs = xs.map((x) => x.e);
    const terms = src.source === "datamodel" ? null : pushPlan(src.source, strs).values;
    const exact = strs.filter((e) => !e.includes("/")), ranges = strs.filter((e) => e.includes("/"));
    const LISTED = (f) => listedExpr(f, exact, ranges), EXACT = (f) => listedExpr(f, exact, []);
    const SELECTED = filter ? hostsExpr("src", filter) : cfg.sources === "all" ? "true()" : cidrExpr("src", cfg.internal_nets);
    const SCOPE = filter ? hostsExpr("dst", filter) : "true()";
    const fpX = ranges.length ? `if(fp_dir=="out", if(${EXACT("dst")}, 0, 1), if(${EXACT("src")}, 0, 1))` : "0";
    const caps = CONTACT_CLASS_CAPS.map((c) => c + 1); // one sentinel row past each class's cap marks it truncated
    const lines = [
      ...flowLines(cfg, src, { tRange, oneSearch, contacts: { terms } }),
      `| eval fp_out=if((${LISTED("dst")}) AND (${SELECTED}), 1, 0), fp_in=if((${LISTED("src")}) AND (${SCOPE}), 1, 0)`,
      "| where fp_out==1 OR fp_in==1",
      // a flow between two listed addresses counts both ways, as on files (contactsFromFlows)
      '| eval fp_dir=if(fp_out==1 AND fp_in==1, mvappend("out", "in"), if(fp_out==1, "out", "in"))',
      "| mvexpand fp_dir",
      `| eval fp_x=${fpX}`,
      `| eval pname=${PROTO_NAME}, service=if(proto==1 OR proto==58, pname, dport."/".pname), fp_k=if(fp_dir=="in", "*", service)`,
      "| stats count as flows sum(blocked) as blocked sum(sent) as sent sum(rcvd) as rcvd min(t) as first max(t) as last "
        + "dc(service) as fp_ns min(service) as fp_s1 by src dst fp_dir fp_x fp_k",
      '| eval service=if(fp_dir=="in", if(fp_ns==1, fp_s1, fp_ns." services"), fp_k), fp_c=fp_x*2+if(fp_dir=="out", 0, 1)',
      // str(): addresses in text order, as contactsFromFlows (Splunk's default would order IPv4 numerically, and a class
      // cut at its cap would keep other rows than a file load of the same flows)
      "| sort 0 fp_c -flows str(src) str(dst) str(service)",
      "| streamstats count as fp_rn by fp_c",
      `| where fp_rn<=case(fp_c==0, ${caps[0]}, fp_c==1, ${caps[1]}, fp_c==2, ${caps[2]}, true(), ${caps[3]})`,
      "| table src dst fp_dir fp_x service flows blocked sent rcvd first last fp_c fp_rn",
    ];
    return { spl: lines.join("\n"), terms };
  };
  if (!usable.length) return { spl: null, searched: [], not_searched, left_out, terms: null };
  // too long: your indicators are dropped from the end until it fits (the longest prefix that fits, then shorter while a
  // range that covered other values made a shorter list longer)
  const fixed = usable.filter((x) => x.builtin), typed = usable.filter((x) => !x.builtin);
  const fits = (k) => bytes(build([...fixed, ...typed.slice(0, k)]).spl) <= maxBytes;
  let k = typed.length;
  if (!fits(k)) {
    let lo = 0, hi = k; // fits(lo) unknown; search the largest k with fits(k)
    while (lo < hi) { const mid = Math.ceil((lo + hi) / 2); if (fits(mid)) lo = mid; else hi = mid - 1; }
    k = lo;
    while (k > 0 && !fits(k)) k--;
    if (!fits(k)) throw new Error(`the contacts search is longer than ${maxBytes} bytes even without your indicators`);
    not_searched.too_long = typed.length - k;
    left_out.too_long = typed.slice(k).map((x) => x.e).sort(cmpStr);
  }
  const kept = [...fixed, ...typed.slice(0, k)];
  if (!kept.length) return { spl: null, searched: [], not_searched, left_out, terms: null };
  const { spl, terms } = build(kept);
  return { spl, searched: kept.map((x) => x.e).sort(cmpStr), not_searched, left_out, terms };
}

const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const num = (v) => { const x = Number(v); return v === null || v === undefined || v === "" || !Number.isFinite(x) ? null : x; };
const contactClass = (r) => r.x * 2 + (r.dir === "out" ? 0 : 1);

/**
 * The contacts search's result rows (rows.js colsToRows objects) as contact rows ({src, dst, dir, x, service, flows,
 * blocked, sent, rcvd, first, last}; addresses canonical where they are addresses, spec 3.2.2), in contactsFromFlows'
 * order. A sentinel row past a class's cap marks the class truncated and is dropped; a row without the fields is skipped.
 * Returns {rows, truncated [classes], skipped}.
 */
export function readContactRows(rowObjs) {
  const rows = [], truncated = new Set();
  let skipped = 0;
  const memo = new Map();
  const canon = (s) => { let c = memo.get(s); if (c === undefined) { c = canonAddr(s) ?? s; memo.set(s, c); } return c; };
  for (const r of rowObjs) {
    const dir = r.fp_dir, x = num(r.fp_x), c = num(r.fp_c), rn = num(r.fp_rn), flows = num(r.flows);
    if ((dir !== "out" && dir !== "in") || (x !== 0 && x !== 1) || typeof r.src !== "string" || typeof r.dst !== "string" || !r.src || !r.dst
        || flows === null || c === null || rn === null) { skipped++; continue; }
    if (c !== x * 2 + (dir === "out" ? 0 : 1)) { skipped++; continue; }
    if (rn > CONTACT_CLASS_CAPS[c]) { truncated.add(c); continue; }
    rows.push({ src: canon(r.src), dst: canon(r.dst), dir, x, service: String(r.service ?? ""), flows, blocked: num(r.blocked) ?? 0,
                sent: num(r.sent) ?? 0, rcvd: num(r.rcvd) ?? 0, first: num(r.first), last: num(r.last) });
  }
  rows.sort((a, b) => contactClass(a) - contactClass(b) || b.flows - a.flows || cmpStr(a.src, b.src) || cmpStr(a.dst, b.dst)
    || cmpStr(a.service, b.service));
  return { rows, truncated: [...truncated].sort((a, b) => a - b), skipped };
}

const messageType = (m) => String(m?.type || "").toUpperCase();
const isFinalized = (st) => st?.isFinalized === true || st?.isFinalized === "1" || st?.isFinalized === 1;

/**
 * The status of a contacts job that ran to the end (spec 3.4.1): {status, reason, messages}. A DONE job with an ERROR or
 * FATAL message, or finalized, is "failed" (its rows are kept, for display: a listing found is real); WARN messages only
 * give "partial" (reason "warnings"); a truncated class gives "partial" (reason "truncated", first); else "ok". INFO and
 * DEBUG messages are benign. messages: the ERROR, FATAL and WARN texts, for the log.
 */
export function classifyContactsJob(st, truncated = []) {
  const ms = Array.isArray(st?.messages) ? st.messages : [];
  const bad = ms.filter((m) => ["ERROR", "FATAL"].includes(messageType(m))), warn = ms.filter((m) => messageType(m) === "WARN");
  const messages = [...bad, ...warn].map((m) => `${messageType(m)}: ${String(m.text ?? "")}`);
  if (bad.length) return { status: "failed", reason: "search_errors", messages };
  if (isFinalized(st)) return { status: "failed", reason: "finalized", messages };
  if (truncated.length) return { status: "partial", reason: "truncated", messages };
  if (warn.length) return { status: "partial", reason: "warnings", messages };
  return { status: "ok", reason: null, messages };
}

/** The status of a contacts job that did not run to the end (a thrown error, not a cancel): {status "failed", reason, messages}. */
export function contactsFailure(e) {
  const reason = e?.status === 401 ? "session_expired" : e?.status === 403 ? "search_refused" : "search_failed";
  return { status: "failed", reason, messages: [String(e?.message || e || "error").replace(/[\u0000-\u001f\u007f]/g, " ").slice(0, 300)] };
}
