// Threat intel (spec 3.2-3.6, 4.1): canonical addresses, entries, the range guard, contacts over every flow, matching a
// run and attaching it to anomalies. Mirrors fortiprint/intel/{canon,entries,guard,match,contacts}.py with the same JSON;
// tests/fixtures/intel holds hand-checked vectors both engines must equal.
//
// No listed address is in this file: the built-in entries (src/engine/intel_table.js, imported by the worker only) and the
// shared egress ranges are passed in as data, so the page bundle never carries the table. Listed addresses are matched,
// never contacted.
import { parseIP, compressV6, NetClassifier } from "./net.js";

// ------------------------------------------------------------------ canonical addresses (3.2.2, 3.2.3)
// Addresses no public list may list (fixed, the same as NON_GLOBAL in fortiprint/intel/__init__.py).
export const NON_GLOBAL = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
  "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"];
export const MIN_PREFIX = { 4: 16, 6: 32 };
const FULL = { 4: 32, 6: 128 };
const MAX_DASH_CIDRS = 64;
const ADDR_CHARS = /^[0-9A-Fa-f.:]+$/;
const PREFIX_RE = /^(0|[1-9][0-9]{0,2})$/;
export const REJECT_ORDER = ["invalid", "mapped", "non_global", "too_broad", "too_many_cidrs", "disabled", "expired",
  "low_weight", "duplicate"];
const SPACE = " \t\n\r\f\v";
export const INTEL_LIST_LIMIT = 500;
const LABEL_MAX = 60, REASON_MAX = 100, KEY_MAX = 128, DESCRIPTION_MAX = 256;
const TYPED_LABEL = "your list";
const WEIGHT_RE = /^-?[0-9]{1,6}(\.0{1,6})?$/;
const TIME_RE = /^[0-9]{1,12}(\.[0-9]{1,6})?$/;
const ID_RE = /^c261455:[1-9][0-9]{0,5}$/;
const DAY_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;

const trim = (s) => {
  let i = 0, j = s.length;
  while (i < j && SPACE.includes(s[i])) i++;
  while (j > i && SPACE.includes(s[j - 1])) j--;
  return s.slice(i, j);
};
const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const chars = (s) => [...s].length;

/** {v, n (BigInt), h (IPv6 hextets)} of a string that may be an address at all, else null (IPv4 leading zeros refused). */
export function parseAddr(s) {
  if (typeof s !== "string" || !ADDR_CHARS.test(s)) return null;
  const a = parseIP(s);
  if (!a) return null;
  if (a.v === 4) return { v: 4, n: BigInt(a.n) };
  let n = 0n;
  for (const x of a.h) n = (n << 16n) | BigInt(x);
  return { v: 6, n, h: a.h };
}

const isMappedA = (a) => a.v === 6 && (a.n >> 32n) === 0xffffn;
const v4Text = (n) => [24n, 16n, 8n, 0n].map((s) => String((n >> s) & 255n)).join(".");
const hextets = (n) => Array.from({ length: 8 }, (_, i) => Number((n >> BigInt(16 * (7 - i))) & 0xffffn));

/** An address as canonAddr writes it: dotted IPv4, compressed lower-case IPv6, an IPv4-mapped IPv6 address as IPv4. */
function addrText(a) {
  if (a.v === 4) return v4Text(a.n);
  if (isMappedA(a)) return v4Text(a.n & 0xffffffffn);
  return compressV6(hextets(a.n));
}

/** The canonical form of an address, or null (spec 3.2.2). */
export function canonAddr(s) {
  const a = parseAddr(s);
  return a ? addrText(a) : null;
}

/** Whether a string is an IPv4-mapped IPv6 address. */
export function isMapped(s) {
  const a = parseAddr(s);
  return Boolean(a) && isMappedA(a);
}

const bits = (v) => BigInt(FULL[v]);
const maskOf = (v, p) => ((1n << bits(v)) - 1n) ^ ((1n << (bits(v) - BigInt(p))) - 1n);
/** A network {v, p, lo, hi} (host bits masked). */
const netOf = (a, p) => { const lo = a.n & maskOf(a.v, p); return { v: a.v, p, lo, hi: lo + (1n << (bits(a.v) - BigInt(p))) - 1n }; };
const netText = (n) => `${addrText({ v: n.v, n: n.lo })}/${n.p}`;
function parseNet(s) {
  const r = splitRange(s);
  return r ? netOf(r.a, r.p) : null;
}

/** A range string's {a, p}, the prefix as canonRange reads it (digits, no sign, no leading zero, at most full), else null. */
function splitRange(s) {
  if (typeof s !== "string") return null;
  const parts = s.split("/");
  if (parts.length !== 2) return null;
  const a = parseAddr(parts[0]);
  if (!a || !PREFIX_RE.test(parts[1])) return null;
  const p = Number(parts[1]);
  return p <= FULL[a.v] ? { a, p } : null;
}

const NON_GLOBAL_NETS = NON_GLOBAL.map(parseNet);
const overlaps = (x, y) => x.v === y.v && x.lo <= y.hi && y.lo <= x.hi;
/** Whether a network overlaps the non-global table (3.2.3). */
const nonGlobal = (n) => NON_GLOBAL_NETS.some((g) => overlaps(n, g));
/** Whether a canonical address lies outside the non-global table. */
export function addrIsGlobal(addr) {
  const a = parseAddr(addr);
  return Boolean(a) && !nonGlobal(netOf(a, FULL[a.v]));
}

/** canonAddr(address part) + "/" + the prefix, host bits masked, within the 3.2.3 limits; else null. */
export function canonRange(s) {
  const r = splitRange(s);
  if (!r || isMappedA(r.a) || r.p < MIN_PREFIX[r.a.v]) return null;
  return netText(netOf(r.a, r.p));
}

/** The CIDRs of a dash range "a-b" (both canonical, one version, a <= b), as ipaddress.summarize_address_range; else null. */
function dashCidrs(s) {
  if (typeof s !== "string") return null;
  const parts = s.split("-");
  if (parts.length !== 2) return null;
  const [lo, hi] = parts.map(parseAddr);
  if (!lo || !hi || lo.v !== hi.v || addrText(lo) !== parts[0] || addrText(hi) !== parts[1] || lo.n > hi.n) return null;
  if (isMappedA(lo) || isMappedA(hi)) return null;
  const out = [], b = bits(lo.v);
  let cur = lo.n;
  while (cur <= hi.n) {
    let size = 0n; // the largest aligned block at cur that ends at or before hi
    while (size < b && (cur & ((1n << (size + 1n)) - 1n)) === 0n && cur + (1n << (size + 1n)) - 1n <= hi.n) size++;
    out.push({ v: lo.v, p: Number(b - size), lo: cur, hi: cur + (1n << size) - 1n }); // at most 254 (IPv6)
    cur += 1n << size;
  }
  return out;
}

/**
 * [reason, forms] for one entry text: reason null and forms [[kind, entry, v]] when usable, else a rejection reason of
 * REJECT_ORDER and no forms. dash: a range a-b is allowed (lookup rows), as at most 64 CIDRs.
 */
export function classify(text, dash = false) {
  if (typeof text !== "string") return ["invalid", []];
  if (text.includes("/")) {
    const r = splitRange(text);
    if (!r) return ["invalid", []];
    if (isMappedA(r.a)) return ["mapped", []];
    const n = netOf(r.a, r.p);
    if (nonGlobal(n)) return ["non_global", []];
    if (r.p === FULL[r.a.v]) return [null, [["exact", addrText(r.a), r.a.v]]];
    if (r.p < MIN_PREFIX[r.a.v]) return ["too_broad", []];
    return [null, [["range", netText(n), r.a.v]]];
  }
  if (dash && text.includes("-")) {
    const i = text.indexOf("-");
    if ([text.slice(0, i), text.slice(i + 1)].some((x) => { const a = parseAddr(x); return a && isMappedA(a); })) return ["mapped", []];
    const nets = dashCidrs(text);
    if (!nets) return ["invalid", []];
    if (nets.some(nonGlobal)) return ["non_global", []];
    if (nets.some((n) => n.p < MIN_PREFIX[n.v])) return ["too_broad", []];
    if (nets.length > MAX_DASH_CIDRS) return ["too_many_cidrs", []];
    return [null, nets.map((n) => (n.p === FULL[n.v] ? ["exact", addrText({ v: n.v, n: n.lo }), n.v] : ["range", netText(n), n.v]))];
  }
  const a = parseAddr(text);
  if (!a) return ["invalid", []];
  if (isMappedA(a)) return ["mapped", []];
  if (a.v === 4 && addrText(a) !== text) return ["invalid", []];
  if (nonGlobal(netOf(a, FULL[a.v]))) return ["non_global", []];
  return [null, [["exact", addrText(a), a.v]]];
}

// ------------------------------------------------------------------ lists (3.2.4)
const isWhole = (v) => typeof v === "number" && Number.isInteger(v);
const given = (v) => v !== undefined && v !== null && v !== "";
const isObj = (e) => e !== null && typeof e === "object" && !Array.isArray(e);

/** Why a stored intel_list entry {entry, label, weight} is not usable, or "" (the same texts as entries.py). */
export function intelListProblem(e) {
  if (!isObj(e)) return "not an object";
  if (typeof e.entry !== "string" || !trim(e.entry)) return "an address or CIDR range is required";
  const t = trim(e.entry);
  const [reason] = classify(t);
  const kind = t.includes("/") ? "range" : "address";
  if (reason === "invalid") return `not an address or CIDR range: ${t}`;
  if (reason === "mapped") return `${t} is an IPv4-mapped address: write the IPv4 address`;
  if (reason === "non_global") return `${t} is a private or reserved ${kind}: public lists never list it`;
  if (reason === "too_broad") return `${t} is too broad: a range must be at least /16 (IPv4) or /32 (IPv6)`;
  if (given(e.label) && typeof e.label !== "string") return "a label must be text";
  if (typeof e.label === "string" && chars(trim(e.label)) > LABEL_MAX) return `a label can be at most ${LABEL_MAX} characters`;
  if (given(e.weight) && !(isWhole(e.weight) && e.weight >= 0 && e.weight <= 100)) return "weight must be a whole number from 0 to 100";
  return "";
}

/** "YYYY-MM-DD" naming a real calendar day. */
function isDay(s) {
  if (typeof s !== "string" || !DAY_RE.test(s)) return false;
  const [y, m, d] = s.split("-").map(Number);
  const t = new Date(Date.UTC(2000, m - 1, d));
  t.setUTCFullYear(y);
  return y >= 1 && t.getUTCFullYear() === y && t.getUTCMonth() === m - 1 && t.getUTCDate() === d;
}

/** An ignore entry's target: {kind "id", id} or {kind "net", net} (an address or a CIDR of any prefix); null otherwise. */
export function ignoreTarget(entry) {
  if (typeof entry !== "string") return null;
  const t = trim(entry);
  if (ID_RE.test(t)) return { kind: "id", id: t };
  if (t.includes("/")) {
    const r = splitRange(t);
    if (!r || isMappedA(r.a)) return null;
    return { kind: "net", net: netOf(r.a, r.p) };
  }
  let a = parseAddr(t);
  if (!a) return null;
  if (isMappedA(a)) a = { v: 4, n: a.n & 0xffffffffn };
  return { kind: "net", net: netOf(a, FULL[a.v]) };
}

/** Why a stored intel_ignore entry {entry, reason, expires} is not usable, or "" (the same texts as entries.py). */
export function ignoreProblem(e) {
  if (!isObj(e)) return "not an object";
  if (typeof e.entry !== "string" || !trim(e.entry)) return "an address, CIDR range or built-in id is required";
  if (!ignoreTarget(e.entry)) return `not an address, CIDR range or built-in id: ${trim(e.entry)}`;
  if (typeof e.reason !== "string" || !trim(e.reason)) return "a reason is required";
  if (chars(trim(e.reason)) > REASON_MAX) return `a reason can be at most ${REASON_MAX} characters`;
  if (given(e.expires) && !isDay(e.expires)) return "expiry must be YYYY-MM-DD";
  return "";
}

/** The usable ignore entries, in list order: [{entry, reason, expires, target}]. */
export function ignoreRules(list) {
  return (Array.isArray(list) ? list : []).filter((e) => !ignoreProblem(e)).map((e) => ({
    entry: trim(e.entry), reason: trim(e.reason), expires: given(e.expires) ? e.expires : "", target: ignoreTarget(e.entry) }));
}

// bidi, zero-width and other invisible format characters removed from untrusted text (as entries.py clean)
const STRIP = new Set([0x00ad, 0x061c, 0x180e, 0x2028, 0x2029, 0xfeff]);
for (const [a, b] of [[0x200b, 0x2010], [0x202a, 0x202f], [0x2060, 0x2065], [0x2066, 0x206a]]) for (let c = a; c < b; c++) STRIP.add(c);

/** Untrusted text (a lookup's threat_key or description) cleaned and cut to `cap` code points; null when empty. */
export function cleanText(s, cap) {
  if (typeof s !== "string") return null;
  let out = "";
  for (const ch of s) {
    const o = ch.codePointAt(0);
    if (SPACE.includes(ch)) out += " ";
    else if (o < 0x20 || (o >= 0x7f && o <= 0x9f) || (o >= 0xd800 && o <= 0xdfff) || STRIP.has(o)) continue;
    else if ((o >= 0xfdd0 && o <= 0xfdef) || (o & 0xfffe) === 0xfffe) continue;
    else out += ch;
  }
  let t = out.replace(/ +/g, " ");
  while (t.startsWith(" ")) t = t.slice(1);
  while (t.endsWith(" ")) t = t.slice(0, -1);
  if (!t) return null;
  const cp = [...t];
  if (cp.length > cap) {
    let head = cp.slice(0, cap - 1).join("");
    while (head.endsWith(" ")) head = head.slice(0, -1);
    t = `${head}\u2026`;
  }
  return t;
}

const counted = (c) => Object.fromEntries(REJECT_ORDER.filter((r) => c[r]).map((r) => [r, c[r]]));
const inRanges = (addr, nets) => { const a = parseAddr(addr); return Boolean(a) && nets.some((n) => n.v === a.v && a.n >= n.lo && a.n <= n.hi); };
const egressNets = (egress) => (egress || []).map(parseNet).filter(Boolean);

function makeEntry(source, label, key, kind, entry, v, weight, description, egress) {
  return { source, label, key, entry, v, kind, weight, confidence: "normal", shared: kind === "exact" && inRanges(entry, egress),
           description };
}

/**
 * The typed list (cfg intel_list) as entries: {entries, rejected {reason: n}}. `egress`: the shared egress ranges (the
 * built-in table's, egressRanges() in intel_table.js).
 */
export function typedEntries(list, minWeight = 1, egress = []) {
  const nets = egressNets(egress), entries = [], rejected = {}, seen = new Set();
  const bump = (r) => { rejected[r] = (rejected[r] || 0) + 1; };
  for (const e of Array.isArray(list) ? list : []) {
    if (intelListProblem(e)) {
      const r = isObj(e) && typeof e.entry === "string" && trim(e.entry) ? classify(trim(e.entry))[0] : "invalid";
      bump(r || "invalid");
      continue;
    }
    const t = trim(e.entry), [, forms] = classify(t);
    const label = typeof e.label === "string" ? trim(e.label) : "";
    const w = given(e.weight) ? e.weight : null;
    if ((w ?? 1) < minWeight) { bump("low_weight"); continue; }
    const [kind, entry, v] = forms[0];
    const key = label || entry;
    const id = JSON.stringify([entry, key]);
    if (seen.has(id)) { bump("duplicate"); continue; }
    seen.add(id);
    entries.push(makeEntry("typed", label ? `${TYPED_LABEL} (${label})` : TYPED_LABEL, key, kind, entry, v, w, null, nets));
  }
  return { entries, rejected: counted(rejected) };
}

const flag = (v) => typeof v === "string" && ["1", "true"].includes(trim(v).toLowerCase());

/**
 * Lookup or CSV rows as entries (spec 3.2.4): {entries, rejected {reason: n}, weight_unreadable, time_unreadable, rows}.
 * Label "lookup {name}" (or `label`), key the cleaned threat_key (else the name), description cleaned.
 */
export function buildLookupEntries(rows, name, fetchedAt, maxAgeDays = 0, minWeight = 1, egress = [], label = null) {
  const nets = egressNets(egress), entries = [], rejected = {}, seen = new Set();
  let wu = 0, tu = 0;
  const lab = label || `lookup ${name}`;
  const list = [...(rows || [])];
  for (const raw of list) {
    const row = isObj(raw) ? raw : {};
    let weight = null, t = null;
    if (given(row.weight)) {
      const ws = typeof row.weight === "string" ? trim(row.weight) : null;
      if (ws !== null && WEIGHT_RE.test(ws)) weight = Math.max(0, Math.min(100, Number.parseInt(ws.split(".")[0], 10)));
      else wu++;
    }
    if (given(row.time)) {
      const ts = typeof row.time === "string" ? trim(row.time) : null;
      if (ts !== null && TIME_RE.test(ts)) t = Number(ts);
      else tu++;
    }
    const ip = Object.hasOwn(row, "fp_ip") ? row.fp_ip : row.ip;
    let [reason, forms] = classify(ip, true);
    if (reason === null && flag(row.disabled)) reason = "disabled";
    if (reason === null && maxAgeDays > 0 && t !== null && t < fetchedAt - maxAgeDays * 86400) reason = "expired";
    if (reason === null && (weight ?? 1) < minWeight) reason = "low_weight";
    if (reason === null) {
      const key = cleanText(row.threat_key, KEY_MAX) || name;
      const desc = cleanText(row.description, DESCRIPTION_MAX);
      const fresh = forms.filter(([, e]) => !seen.has(JSON.stringify([e, key])));
      if (!fresh.length) reason = "duplicate";
      for (const [kind, entry, v] of fresh) {
        seen.add(JSON.stringify([entry, key]));
        entries.push(makeEntry("lookup", lab, key, kind, entry, v, weight, desc, nets));
      }
    }
    if (reason !== null) rejected[reason] = (rejected[reason] || 0) + 1;
  }
  return { entries, rejected: counted(rejected), weight_unreadable: wu, time_unreadable: tu, rows: list.length };
}

// ------------------------------------------------------------------ matching (3.3)
export const ROLE_ORDER = { source: 0, contacted: 1, attempted: 2 };
const MAX_MATCHES = 16, MAX_SERVICES = 5, MAX_REFS = 4, MAX_LISTED = 20000, MAX_HITS = 20000, MAX_HIT_SESSIONS = 8;
const REF_FIELDS = ["source", "label", "key", "entry", "kind", "shared", "weight", "confidence"];

/** Numeric address order (addr_key in match.py): IPv4 before IPv6, each by value; other text after both, by code point. */
export function addrOrder(x, y) {
  const a = parseAddr(x), b = parseAddr(y);
  if (a && b) {
    if (a.v !== b.v) return a.v - b.v;
    return a.n < b.n ? -1 : a.n > b.n ? 1 : cmpStr(x, y);
  }
  if (a || b) return a ? -1 : 1;
  return cmpStr(String(x), String(y));
}

const utcDay = (t) => (typeof t === "number" && t >= 0 && t < 253402300800 ? new Date(t * 1000).toISOString().slice(0, 10) : null);

/** Exact and range lookups over a list of entries (spec 3.3, S9). */
export class Matcher {
  constructor(entries) {
    this.entries = entries;
    this.exact = new Map();
    this.ranges = new Map(); // "v/p" -> Map(network -> [index])
    entries.forEach((e, i) => {
      if (e.kind === "exact") {
        if (!this.exact.has(e.entry)) this.exact.set(e.entry, []);
        this.exact.get(e.entry).push(i);
      } else {
        const n = parseNet(e.entry), k = `${n.v}/${n.p}`;
        if (!this.ranges.has(k)) this.ranges.set(k, new Map());
        const m = this.ranges.get(k), nk = String(n.lo);
        if (!m.has(nk)) m.set(nk, []);
        m.get(nk).push(i);
      }
    });
    this.lengths = { 4: [], 6: [] };
    for (const k of this.ranges.keys()) { const [v, p] = k.split("/").map(Number); this.lengths[v].push(p); }
    for (const v of [4, 6]) this.lengths[v].sort((x, y) => x - y);
    this.memo = new Map();
  }

  /** The indices of the entries that list a canonical address, ascending; [] for null. */
  refs(addr) {
    if (addr === null || addr === undefined) return [];
    let r = this.memo.get(addr);
    if (r === undefined) {
      const out = [...(this.exact.get(addr) || [])];
      if (this.ranges.size) {
        const a = parseAddr(addr);
        if (a) {
          for (const p of this.lengths[a.v]) {
            const hit = this.ranges.get(`${a.v}/${p}`).get(String(a.n & maskOf(a.v, p)));
            if (hit) out.push(...hit);
          }
        }
      }
      r = [...new Set(out)].sort((x, y) => x - y);
      this.memo.set(addr, r);
    }
    return r;
  }
}

/** The first ignore rule that applies to a ref matched on addr: its id is the ref's key, or its range holds the address. */
function ignoreFor(rules, entry, addr) {
  let a = null;
  for (const r of rules) {
    if (r.target.kind === "id") {
      if (entry.source === "builtin" && entry.key === r.target.id) return r;
    } else {
      a = a || parseAddr(addr);
      const n = r.target.net;
      if (a && a.v === n.v && a.n >= n.lo && a.n <= n.hi) return r;
    }
  }
  return null;
}

/** The ignore rule recorded on a run ref: its id is the ref's key, or its range holds the ref's whole entry. */
function ignoreForRef(rules, entry) {
  const e = entry.kind === "exact" ? (() => { const a = parseAddr(entry.entry); return netOf(a, FULL[a.v]); })() : parseNet(entry.entry);
  for (const r of rules) {
    if (r.target.kind === "id") {
      if (entry.source === "builtin" && entry.key === r.target.id) return r;
    } else {
      const n = r.target.net;
      if (n.v === e.v && e.lo >= n.lo && e.hi <= n.hi) return r;
    }
  }
  return null;
}

const ignoreOut = (r) => (r ? { entry: r.entry, reason: r.reason, expires: r.expires } : null);
const active = (r, day) => r !== null && !(r.expires && day !== null && day > r.expires);

/**
 * The baseline popularity snapshot `pop` of matchRun (spec 3.3.2), keyed by canonical address: for each canonical address
 * among `addresses` (the run's edge destinations and contact-row addresses, as logged), the number of distinct baseline
 * sources with permitted traffic to it in any of its spellings seen here or in the canonical one (the profiles keep each
 * address as it was logged). Addresses that are not canonical are left out: they never match. Read before detect
 * (learning changes the profiles). intel_popularity in match.py is the same.
 */
export function intelPopularity(profiles, addresses) {
  const spellings = new Map();
  for (const d of addresses) {
    const c = canonAddr(d);
    if (c === null) continue;
    if (!spellings.has(c)) spellings.set(c, new Set([c]));
    spellings.get(c).add(d);
  }
  const out = {};
  for (const [c, names] of spellings) {
    const found = [...names].map((d) => profiles.peerSources.get(d)).filter((x) => x && x.size);
    out[c] = found.length === 1 ? found[0].size : new Set(found.flatMap((x) => [...x])).size;
  }
  return out;
}

/** {address: [baseline_sources, run_sources]} of the common addresses (spec 3.3.2). */
export function commonAddresses(addrs, pop, use, nSrc, rarePeerMaxSources) {
  const limPop = Math.max(3, rarePeerMaxSources + 2), limUse = Math.max(20, Math.floor((nSrc * 2) / 100));
  const out = new Map();
  for (const a of addrs) {
    const p = Number(pop?.[a] || 0), u = use.get(a)?.size || 0;
    if (p >= limPop || u > limUse) out.set(a, [p, u]);
  }
  return out;
}

const topServices = (by) => [...by].sort((x, y) => y[1] - x[1] || cmpStr(x[0], y[0])).slice(0, MAX_SERVICES).map(([s]) => s);

function sumEdges(edges) {
  const tot = { flows: 0, blocked: 0, sent: 0, rcvd: 0, first: null, last: null }, svc = new Map();
  for (const e of edges) {
    tot.flows += e.flows; tot.blocked += e.blocked; tot.sent += e.sent; tot.rcvd += e.rcvd;
    tot.first = tot.first === null ? e.first : Math.min(tot.first, e.first);
    tot.last = tot.last === null ? e.last : Math.max(tot.last, e.last);
    svc.set(e.service, (svc.get(e.service) || 0) + e.flows);
  }
  return [tot, svc];
}

/** The order of a session's matches: usable first, then role (source, contacted, attempted), flows descending, address. */
export const matchOrder = (x, y) => (x.usable === y.usable ? 0 : x.usable ? -1 : 1) || ROLE_ORDER[x.role] - ROLE_ORDER[y.role]
  || y.flows - x.flows || addrOrder(x.address, y.address);

class RunState {
  constructor(entries, rules) {
    this.entries = entries;
    this.matcher = new Matcher(entries);
    this.rules = rules;
    this.common = new Map();
    this.canonMemo = new Map();
    this.notCanonical = new Set();
  }

  canon(s) {
    let c = this.canonMemo.get(s);
    if (c === undefined) {
      c = canonAddr(s);
      this.canonMemo.set(s, c);
      if (c === null) this.notCanonical.add(s);
    }
    return c;
  }

  match(addr, role, tot, svc, day) {
    const refs = [], usableRefs = [];
    let ign = null;
    for (const i of this.matcher.refs(addr)) {
      const e = this.entries[i];
      const r = ignoreFor(this.rules, e, addr), ignored = active(r, day);
      if (ignored && ign === null) ign = r;
      const ref = {};
      for (const k of REF_FIELDS) ref[k] = e[k];
      ref.ignored = ignored;
      refs.push(ref);
      if (e.kind === "exact" && !e.shared && !ignored) usableRefs.push(e);
    }
    const common = this.common.has(addr), usable = usableRefs.length > 0 && !common;
    return { address: addr, role, flows: tot.flows, blocked: tot.blocked, sent: tot.sent, rcvd: tot.rcvd, first: tot.first,
             last: tot.last, services: topServices(svc), refs, beacon: false, upload: false, common,
             common_sources: this.common.get(addr) ?? null, ignored: refs.some((r) => r.ignored), ignore: ignoreOut(ign), usable,
             confidence: usable && usableRefs.some((e) => e.confidence === "normal") ? "normal" : "low" };
  }

  usableOn(addr, day) {
    if (this.common.has(addr)) return false;
    return this.matcher.refs(addr).some((i) => {
      const e = this.entries[i];
      return e.kind === "exact" && !e.shared && !active(ignoreFor(this.rules, e, addr), day);
    });
  }
}

function sessionMatches(run, agg) {
  const day = utcDay(agg.start), out = [];
  const ent = run.canon(agg.entity);
  if (ent !== null && run.matcher.refs(ent).length) {
    const [tot, svc] = sumEdges(agg.edges);
    tot.first = agg.start; tot.last = agg.end;
    out.push(run.match(ent, "source", tot, svc, day));
  }
  const byDst = new Map();
  for (const e of agg.edges) {
    const d = run.canon(e.dst);
    if (d !== null && run.matcher.refs(d).length) {
      if (!byDst.has(d)) byDst.set(d, []);
      byDst.get(d).push(e);
    }
  }
  for (const [d, edges] of byDst) {
    const [tot, svc] = sumEdges(edges);
    out.push(run.match(d, tot.flows > tot.blocked ? "contacted" : "attempted", tot, svc, day));
  }
  return out.sort(matchOrder);
}

/** {o, t, s, n}: usable contacted, usable attempted, usable listed source, other listed addresses; null when all 0. */
export function sessionCounts(matches) {
  const c = { o: 0, t: 0, s: 0, n: 0 };
  for (const m of matches) {
    if (!m.usable) c.n++;
    else c[{ contacted: "o", attempted: "t", source: "s" }[m.role]]++;
  }
  return c.o || c.t || c.s || c.n ? c : null;
}

const permittedUsable = (ms) => ms.some((m) => m.usable && (m.role === "contacted" || (m.role === "source" && m.flows > m.blocked)));
const blank = () => ({ flows: 0, blocked: 0, sent: 0, rcvd: 0, first: null, last: null });
function add(h, s) {
  h.flows += s.flows; h.blocked += s.blocked; h.sent += s.sent; h.rcvd += s.rcvd;
  h.first = h.first === null ? s.first : Math.min(h.first, s.first);
  h.last = h.last === null ? s.last : Math.max(h.last, s.last);
}
const byAddrKey = (m) => [...m.keys()].sort(addrOrder);

/**
 * Match a run (match_run in match.py): aggs (every edge), entries in use (exact and the kept ranges), ignore rules,
 * contacts (contactsFromFlows or a stored search), pop {canonical address: baseline sources} (intelPopularity), flagged
 * and learned session ids. Returns {sessions: Map(session_id -> matches), run: {refs, listed, listed_more, common, hits,
 * hits_more, counts, learned_with_listed, session_counts}}.
 */
export function matchRun(aggs, entries, rules, cfg, { contacts = null, pop = null, flagged = [], learned = [] } = {}) {
  pop = pop || {};
  const flaggedSet = new Set(flagged), learnedSet = new Set(learned);
  const run = new RunState(entries, rules), m = run.matcher;
  const entities = new Set(), use = new Map();
  const useAdd = (a, s) => { if (!use.has(a)) use.set(a, new Set()); use.get(a).add(s); };
  for (const a of aggs) {
    const ent = run.canon(a.entity);
    const src = ent !== null ? ent : a.entity; // a source counts once whatever its spelling (spec 3.2.2)
    entities.add(src);
    for (const e of a.edges) {
      if (e.flows > e.blocked) {
        const d = run.canon(e.dst);
        if (d !== null && m.refs(d).length) useAdd(d, src);
      }
    }
  }
  const searched = new Set(contacts?.searched || []);
  const rows = [];
  for (const r of contacts?.rows || []) {
    const la = run.canon(r.dir === "out" ? r.dst : r.src);
    if (la === null) continue;
    if (!m.refs(la).some((i) => searched.has(entries[i].entry))) continue; // not searched, or a range the guard dropped
    rows.push([r, la]);
    if (r.dir === "out" && r.flows > r.blocked) useAdd(la, run.canon(r.src) ?? r.src);
  }
  const listedAddrs = new Set(use.keys());
  for (const a of aggs) {
    const ent = run.canon(a.entity);
    if (ent !== null && m.refs(ent).length) listedAddrs.add(ent);
    for (const e of a.edges) {
      const d = run.canon(e.dst);
      if (d !== null && m.refs(d).length) listedAddrs.add(d);
    }
  }
  for (const [, la] of rows) listedAddrs.add(la);
  run.common = commonAddresses(listedAddrs, pop, use, entities.size, cfg.rare_peer_max_sources);

  const sessions = new Map(), countsRows = [], hits = new Map();
  let learnedWith = 0;
  const hit = (addr, peer, dir) => {
    const k = JSON.stringify([addr, peer, dir]);
    if (!hits.has(k)) hits.set(k, { addr, peer, dir, s: null, c: null, sessions: [] });
    return hits.get(k);
  };
  for (const a of aggs) {
    const ms = sessionMatches(run, a);
    if (!ms.length) continue;
    sessions.set(a.session_id, ms);
    const c = sessionCounts(ms);
    if (c) countsRows.push({ session_id: a.session_id, entity: a.entity, start: a.start, flagged: flaggedSet.has(a.session_id), ...c });
    if (learnedSet.has(a.session_id) && permittedUsable(ms)) learnedWith++;
    const peer = run.canon(a.entity) ?? a.entity;
    for (const x of ms) {
      if (x.role === "source") {
        const byPeer = new Map();
        for (const e of a.edges) {
          const p = run.canon(e.dst) ?? e.dst;
          if (!byPeer.has(p)) byPeer.set(p, []);
          byPeer.get(p).push(e);
        }
        for (const [p, edges] of byPeer) {
          const h = hit(x.address, p, "in");
          if (!h.s) h.s = blank();
          add(h.s, sumEdges(edges)[0]);
          if (!h.sessions.includes(a.session_id)) h.sessions.push(a.session_id);
        }
      } else {
        const h = hit(x.address, peer, "out");
        if (!h.s) h.s = blank();
        add(h.s, x);
        if (!h.sessions.includes(a.session_id)) h.sessions.push(a.session_id);
      }
    }
  }
  for (const [r, la] of rows) {
    const h = r.dir === "out" ? hit(la, run.canon(r.src) ?? r.src, "out") : hit(la, run.canon(r.dst) ?? r.dst, "in");
    if (!h.c) h.c = blank();
    add(h.c, r);
  }

  const hitList = [];
  for (const h of hits.values()) {
    const s = h.s && h.s.first !== null ? h.s : null, c = h.c;
    let tot, window;
    if (s && c) {
      tot = {};
      for (const k of ["flows", "blocked", "sent", "rcvd"]) tot[k] = Math.max(s[k], c[k]);
      tot.first = Math.min(s.first, c.first); tot.last = Math.max(s.last, c.last);
      window = "both";
    } else if (s) { tot = s; window = "analysed"; } else { tot = c; window = "range"; }
    const day = utcDay(tot.first);
    const ignored = m.refs(h.addr).some((i) => active(ignoreFor(rules, entries[i], h.addr), day));
    hitList.push({ addr: h.addr, peer: h.peer, dir: h.dir, outcome: tot.flows > tot.blocked ? "permitted" : "attempted", window,
                   flows: tot.flows, blocked: tot.blocked, sent: tot.sent, rcvd: tot.rcvd, first: tot.first, last: tot.last,
                   sessions: h.sessions.slice(0, MAX_HIT_SESSIONS), usable: run.usableOn(h.addr, day), common: run.common.has(h.addr),
                   ignored });
  }
  hitList.sort((x, y) => (x.usable === y.usable ? 0 : x.usable ? -1 : 1)
    || (x.outcome === y.outcome ? 0 : x.outcome === "permitted" ? -1 : 1) || y.flows - x.flows
    || addrOrder(x.addr, y.addr) || addrOrder(x.peer, y.peer) || cmpStr(x.dir, y.dir));

  // listed addresses: usable first, then by flows (their hits), then the address
  const flowsOf = new Map(), usableOf = new Map();
  for (const h of hitList) {
    flowsOf.set(h.addr, (flowsOf.get(h.addr) || 0) + h.flows);
    usableOf.set(h.addr, usableOf.get(h.addr) || h.usable);
  }
  const order = [...listedAddrs].sort((x, y) => (Boolean(usableOf.get(x)) === Boolean(usableOf.get(y)) ? 0 : usableOf.get(x) ? -1 : 1)
    || (flowsOf.get(y) || 0) - (flowsOf.get(x) || 0) || addrOrder(x, y));
  const kept = order.slice(0, MAX_LISTED);
  const plen = (e) => (e.kind === "exact" ? FULL[e.v] : Number(e.entry.split("/")[1]));
  const used = new Set(), listedIdx = new Map();
  for (const x of [...kept].sort(addrOrder)) {
    const idx = [...m.refs(x)].sort((i, j) => (entries[i].kind === "exact" ? 0 : 1) - (entries[j].kind === "exact" ? 0 : 1)
      || plen(entries[j]) - plen(entries[i]) || i - j).slice(0, MAX_REFS);
    for (const i of idx) used.add(i);
    listedIdx.set(x, idx);
  }
  const refIndex = new Map(), refList = [];
  for (const i of [...used].sort((x, y) => x - y)) {
    refIndex.set(i, refList.length);
    const e = entries[i], ref = {};
    for (const k of REF_FIELDS) ref[k] = e[k];
    ref.ignore = ignoreOut(ignoreForRef(rules, e));
    refList.push(ref);
  }
  const listed = {};
  for (const [x, idx] of listedIdx) listed[x] = idx.map((i) => refIndex.get(i));

  // counts (the CLI's summary line and tile 7)
  const permittedSrc = new Set(), attemptedSrc = new Set(), inbound = new Set(), contactOnly = new Set();
  // as the hits' peers: canonical
  const flaggedEntities = new Set(aggs.filter((a) => flaggedSet.has(a.session_id)).map((a) => run.canon(a.entity) ?? a.entity));
  for (const h of hitList) {
    if (h.dir === "out") {
      if (!entities.has(h.peer)) contactOnly.add(h.peer);
      if (h.usable) (h.outcome === "permitted" ? permittedSrc : attemptedSrc).add(h.peer);
    } else if (h.usable) inbound.add(h.addr);
  }
  const listedSources = new Set();
  for (const ms of sessions.values()) for (const x of ms) if (x.role === "source" && x.usable) listedSources.add(x.address);
  const counts = {
    sources_permitted: permittedSrc.size,
    sources_permitted_flagged: [...permittedSrc].filter((s) => flaggedEntities.has(s)).length,
    sources_attempted_only: [...attemptedSrc].filter((s) => !permittedSrc.has(s)).length,
    listed_sources: listedSources.size, inbound_addresses: inbound.size, common_addresses: run.common.size,
    contact_only_sources: contactOnly.size, sessions: sessions.size,
    anomalies: [...sessions.keys()].filter((s) => flaggedSet.has(s)).length, not_canonical: run.notCanonical.size,
  };
  countsRows.sort((x, y) => cmpStr(x.session_id, y.session_id));
  const common = {};
  for (const x of byAddrKey(run.common)) common[x] = run.common.get(x);
  return {
    sessions,
    run: { refs: refList, listed, listed_more: order.length - kept.length, common, hits: hitList.slice(0, MAX_HITS),
           hits_more: Math.max(0, hitList.length - MAX_HITS), counts, learned_with_listed: learnedWith, session_counts: countsRows },
  };
}

// ------------------------------------------------------------------ the range guard (3.6)
/**
 * {window_total, per_max, range_effect {only, limit, dropped_all}, total_dropped, dropped [[entry, m]], kept [ranges]} for
 * the range entries, the run's global canonical addresses and the addresses an exact entry lists (guard_ranges in guard.py).
 */
export function guardRanges(ranges, addresses, exactAddresses) {
  const set = new Set(addresses), wt = set.size, perMax = Math.max(256, Math.floor(wt / 100));
  const m = new Matcher(ranges), count = ranges.map(() => 0);
  for (const a of set) for (const i of m.refs(a)) count[i]++;
  let drops = [];
  let kept = [];
  ranges.forEach((e, i) => { if (count[i] > perMax) drops.push([e.entry, count[i]]); else kept.push(i); });
  const keep = new Set(kept), exact = new Set(exactAddresses);
  let only = 0;
  for (const a of set) if (!exact.has(a) && m.refs(a).some((i) => keep.has(i))) only++;
  const limit = Math.floor((wt * 5) / 100), droppedAll = only > limit && only >= 500;
  const byCount = (x, y) => y[1] - x[1] || cmpStr(x[0], y[0]);
  let total = drops.length;
  if (droppedAll) {
    drops = [...drops, ...kept.map((i) => [ranges[i].entry, count[i]]).sort(byCount).slice(0, 5)];
    total += kept.length;
    kept = [];
  }
  return { window_total: wt, per_max: perMax, range_effect: { only, limit, dropped_all: droppedAll }, total_dropped: total,
           dropped: drops.sort(byCount).slice(0, 16), kept: kept.map((i) => ranges[i]) };
}

// ------------------------------------------------------------------ contacts over every flow (3.4.2)
const CONTACT_CAPS = [20000, 5000, 5000, 2000];
const contactClass = (r) => r.x * 2 + (r.dir === "out" ? 0 : 1);

/**
 * {status "ok"|"partial", reason, rows, truncated [classes], searched [entries], not_searched {}, scope} over every parsed
 * flow ({srcip, dstip, service, blocked, sentbyte, rcvdbyte, ts}); hosts: a load's source-IP filter (null: none).
 */
export function contactsFromFlows(flows, entries, cfg, hosts = null) {
  const m = new Matcher(entries), nets = new NetClassifier(cfg.internal_nets);
  const memo = new Map();
  const canon = (s) => { let c = memo.get(s); if (c === undefined) { c = canonAddr(s); memo.set(s, c); } return c; };
  const hostSet = hosts === null ? null : new Set(hosts), selMemo = new Map();
  const selected = (src) => {
    let r = selMemo.get(src);
    if (r === undefined) {
      r = (cfg.sources === "all" || nets.isInternal(src)) && (hostSet === null || hostSet.has(src));
      selMemo.set(src, r);
    }
    return r;
  };
  const exactOf = (refs) => (refs.some((i) => entries[i].kind === "exact") ? 0 : 1);
  const out = new Map(), inb = new Map();
  const acc = (g, f) => {
    g.flows++; if (f.blocked) g.blocked++; g.sent += f.sentbyte; g.rcvd += f.rcvdbyte;
    g.first = Math.min(g.first, f.ts); g.last = Math.max(g.last, f.ts);
  };
  for (const f of flows) {
    const s = canon(f.srcip), d = canon(f.dstip);
    const rd = d !== null ? m.refs(d) : [];
    if (rd.length && selected(f.srcip)) {
      const src = s ?? f.srcip, k = JSON.stringify([src, d, f.service]);
      let g = out.get(k);
      if (!g) { g = { src, dst: d, service: f.service, flows: 0, blocked: 0, sent: 0, rcvd: 0, first: f.ts, last: f.ts, x: exactOf(rd) }; out.set(k, g); }
      acc(g, f);
    }
    const rs = s !== null ? m.refs(s) : [];
    if (rs.length && (hostSet === null || hostSet.has(f.dstip))) {
      const dst = d ?? f.dstip, k = JSON.stringify([s, dst]);
      let g = inb.get(k);
      if (!g) { g = { src: s, dst, flows: 0, blocked: 0, sent: 0, rcvd: 0, first: f.ts, last: f.ts, x: exactOf(rs), services: new Set() }; inb.set(k, g); }
      acc(g, f);
      g.services.add(f.service);
    }
  }
  const row = (g, dir, service) => ({ src: g.src, dst: g.dst, dir, x: g.x, service, flows: g.flows, blocked: g.blocked,
                                       sent: g.sent, rcvd: g.rcvd, first: g.first, last: g.last });
  const rows = [...[...out.values()].map((g) => row(g, "out", g.service)),
                ...[...inb.values()].map((g) => row(g, "in", g.services.size === 1 ? [...g.services][0] : `${g.services.size} services`))];
  rows.sort((x, y) => contactClass(x) - contactClass(y) || y.flows - x.flows || cmpStr(x.src, y.src) || cmpStr(x.dst, y.dst)
    || cmpStr(x.service, y.service));
  const kept = [], n = [0, 0, 0, 0], truncated = [];
  for (const r of rows) {
    const c = contactClass(r);
    n[c]++;
    if (n[c] <= CONTACT_CAPS[c]) kept.push(r);
    else if (!truncated.includes(c)) truncated.push(c);
  }
  return { status: truncated.length ? "partial" : "ok", reason: truncated.length ? "truncated" : null, rows: kept, truncated,
           searched: [...new Set(entries.map((e) => e.entry))].sort(cmpStr), not_searched: {},
           scope: { sources: cfg.sources, hosts: hostSet === null ? null : [...hostSet].sort(cmpStr) } };
}

// ------------------------------------------------------------------ a run's intel (the worker; the CLI in match.py)
/**
 * The entries of a run and its sources (run.intel.sources): builtin the built-in entries when the list is on (null: off),
 * builtinInfo builtinTableInfo(), lookups [{name, label, rows, fetched_at}], egress the shared egress ranges.
 * Returns {sources, entries, rules, table}.
 */
export function intelSources(cfg, { builtin = null, builtinInfo = null, lookups = [], egress = [] } = {}) {
  const sources = [], entries = [];
  const source = (key, label, status, n, { rejected = {}, wu = 0, tu = 0, tag = null, at = null, rows } = {}) => ({
    key, label, status, reason: status === "off" ? "off" : null, reasons: [], entries: n, rejected, weight_unreadable: wu,
    time_unreadable: tu, looked_up: null, of: null, listed: 0, tag, at, ...(rows !== undefined ? { rows } : {}) });
  const on = builtin !== null;
  sources.push(source("builtin", "CISA ARTEX", on ? "ok" : "off", on ? builtin.length : 0, { tag: builtinInfo?.tag ?? null }));
  if (on) entries.push(...builtin);
  const list = Array.isArray(cfg.intel_list) ? cfg.intel_list : [];
  const t = typedEntries(list, cfg.intel_min_weight, egress);
  sources.push(source("typed", "your list", list.length ? "ok" : "off", t.entries.length, { rejected: t.rejected }));
  entries.push(...t.entries);
  for (const lk of lookups) {
    const r = buildLookupEntries(lk.rows, lk.name, lk.fetched_at, cfg.intel_max_age_days, cfg.intel_min_weight, egress, lk.label ?? null);
    sources.push(source(`lookup:${lk.name}`, lk.label || `lookup ${lk.name}`, "ok", r.entries.length, {
      rejected: r.rejected, wu: r.weight_unreadable, tu: r.time_unreadable, at: lk.fetched_at, rows: r.rows }));
    entries.push(...r.entries);
  }
  return { sources, entries, rules: ignoreRules(cfg.intel_ignore), table: on ? builtinInfo : null };
}

/** Whether any intel source is on. */
export const intelOn = (prep) => prep.sources.some((s) => s.status !== "off");

/** A (spec 3.5.2) as the guard counts it: the global canonical entities, analysed edge destinations and contact-row addresses. */
export function windowAddresses(aggs, contacts) {
  const out = new Set(), memo = new Map();
  const addOne = (s) => {
    if (memo.has(s)) return;
    const c = canonAddr(s);
    memo.set(s, c);
    if (c !== null && addrIsGlobal(c)) out.add(c);
  };
  for (const a of aggs) { addOne(a.entity); for (const e of a.edges) addOne(e.dst); }
  for (const r of contacts?.rows || []) { addOne(r.src); addOne(r.dst); }
  return out;
}

/**
 * Guard the ranges and match the run (after detect, before analyseAll): run_intel in match.py. Returns `built` for
 * attachIntel: {sessions, intel (run.intel)}.
 */
export function runIntel(aggs, report, prep, cfg, { contacts = null, pop = null, learned = [], contactsNote = null } = {}) {
  const exact = prep.entries.filter((e) => e.kind === "exact"), ranges = prep.entries.filter((e) => e.kind === "range");
  const g = guardRanges(ranges, windowAddresses(aggs, contacts), new Set(exact.map((e) => e.entry)));
  const kept = new Set(g.kept);
  delete g.kept;
  const use = prep.entries.filter((e) => e.kind === "exact" || kept.has(e));
  const flagged = (report.anomalies || []).map((x) => x.session_id);
  const res = matchRun(aggs, use, prep.rules, cfg, { contacts, pop, flagged, learned });
  const run = res.run;
  const bySource = new Map();
  for (const [addr, idx] of Object.entries(run.listed)) {
    for (const i of idx) {
      const r = run.refs[i], k = r.source === "lookup" ? `lookup:${r.label}` : r.source;
      if (!bySource.has(k)) bySource.set(k, new Set());
      bySource.get(k).add(addr);
    }
  }
  const sources = prep.sources.map((s) => {
    const k = ["builtin", "typed"].includes(s.key) ? s.key : `lookup:${s.label}`;
    return { ...s, listed: bySource.get(k)?.size || 0 };
  });
  const c = contacts
    ? Object.fromEntries(["status", "reason", "rows", "truncated", "searched", "not_searched", "scope"].map((k) => [k, contacts[k]]))
    : { status: "none", reason: null, rows: [], truncated: [], searched: [], not_searched: {}, scope: null, ...(contactsNote || {}) };
  const intel = { v: 1, sources, table: prep.table, contacts: c, guard: g, refs: run.refs, listed: run.listed,
                  listed_more: run.listed_more, common: run.common, hits: run.hits, hits_more: run.hits_more, missed: [],
                  not_looked_up: {}, counts: run.counts, learned_with_listed: run.learned_with_listed, session_counts: run.session_counts };
  return { sessions: res.sessions, intel };
}

/**
 * Set anomaly.intel = {matches (at most 16), more} on each anomaly with a match (beacon and upload from its features),
 * results[].intel = {o, t, s, n} when non-zero (when the report has results), and report.intel. Never touches annotations.
 */
export function attachIntel(report, built) {
  for (const a of report.anomalies || []) {
    const ms = built.sessions.get(a.session_id);
    if (!ms?.length) continue;
    const f = a.features || {};
    // the features keep addresses as logged, the matches are canonical (spec 3.2.2)
    const canonSet = (xs) => new Set((xs || []).map(canonAddr).filter((c) => c !== null));
    const beacon = canonSet(f.external_beacon_dsts), upload = canonSet(f.upload_dsts);
    a.intel = {
      matches: ms.slice(0, MAX_MATCHES).map((m) => ({ ...structuredClone(m), beacon: m.role === "contacted" && beacon.has(m.address),
                                                      upload: m.role === "contacted" && upload.has(m.address) })),
      more: Math.max(0, ms.length - MAX_MATCHES),
    };
  }
  if (Array.isArray(report.results)) {
    for (const r of report.results) {
      const ms = built.sessions.get(r.session_id);
      const c = ms ? sessionCounts(ms) : null;
      if (c) r.intel = c;
      else delete r.intel;
    }
  }
  report.intel = built.intel;
  return report;
}
