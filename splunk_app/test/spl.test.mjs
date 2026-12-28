// The contacts search of a live Splunk load (spec 3.4.1; WP9): the SPL text for each source, the narrowing, the time cut,
// the class caps, the length cap, SPL safety, the job's status, the rows read back, and the Data tab's and the coverage
// line's words. A stand-in for Splunk (runContacts) takes flows for the output of the flow lines and reads two things from
// them: the source condition at the end of their flow filter (none in contacts mode) and the time cut. Every line from
// "| eval fp_out=" to the end - eval, where, mvexpand, stats, sort, streamstats and table, with the eval functions and
// operators the tail uses - is then carried out from its own text as Splunk would, and anything it does not know throws.
// Its rows are compared with the rows a file load gets from the same flows (intel.js contactsFromFlows).
import { test } from "node:test";
import assert from "node:assert/strict";
import { isDeepStrictEqual } from "node:util";
import { buildContactsSpl, readContactRows, classifyContactsJob, contactsFailure, checkedEntry, CONTACTS_MAX_BYTES, CONTACT_CLASS_CAPS }
  from "../src/splunk/intel_spl.js";
import { flowLines, pushPlan, sourceOf } from "../src/splunk/spl.js";
import { colsToRows } from "../src/splunk/rows.js";
import { makeConfig, contactsFromFlows, parseAddr, serviceOf } from "../src/engine/index.js";
import { intelPrep } from "../src/worker/host.js";
import { splunkContactsLine, intelCoverage, INTEL_OFF_LINE, INTEL_CONTACTS_HELP } from "../src/ui/triage.js";

const NETS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"];
const cfgOf = (over = {}) => makeConfig({ internal_nets: NETS, ...over });
const lines = (spl) => spl.split("\n");
const E = 1_800_000_000, L = E + 86400;

// ------------------------------------------------------------------ a stand-in for Splunk running the contacts search
// tokens of an eval/where expression: ( ) , "strings", numbers, operators, words (functions, fields, AND OR NOT)
function tokens(s) {
  const out = [];
  for (let i = 0; i < s.length;) {
    const c = s[i], rest = s.slice(i);
    if (/\s/.test(c)) { i++; continue; }
    if ("(),".includes(c)) { out.push({ t: c }); i++; continue; }
    if (c === '"') {
      let j = i + 1, v = "";
      while (s[j] !== '"') { if (j >= s.length) throw new Error(`unterminated string in ${s.slice(0, 80)}`); if (s[j] === "\\") j++; v += s[j]; j++; }
      out.push({ t: "str", v }); i = j + 1; continue;
    }
    const op = /^(==|!=|<=|>=|<|>|=|\+|-|\*|\/|%|\.)/.exec(rest);
    const num = /^\d+(?:\.\d+)?(?![\w])/.exec(rest);
    if (num) { out.push({ t: "num", v: Number(num[0]) }); i += num[0].length; continue; }
    if (op) { out.push({ t: "op", v: op[0] }); i += op[0].length; continue; }
    const m = /^[A-Za-z_][A-Za-z0-9_]*/.exec(rest);
    if (!m) throw new Error(`cannot read ${rest.slice(0, 20)}`);
    out.push({ t: "word", v: m[0] }); i += m[0].length;
  }
  return out;
}
const inCidr = (cidr, addr) => {
  const [a, p] = String(cidr).split("/"), n = parseAddr(a), x = parseAddr(String(addr ?? ""));
  if (!n || !x || n.v !== x.v) return false;
  const bits = BigInt(n.v === 4 ? 32 : 128), keep = bits - BigInt(Number(p));
  return (n.n >> keep) === (x.n >> keep);
};
const isNum = (v) => typeof v === "number" || (typeof v === "string" && v.trim() !== "" && Number.isFinite(Number(v)));
const truthy = (v) => v === true || (Array.isArray(v) ? v.length > 0 : false);
const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
// Splunk's eval functions that the contacts tail uses; any other throws
const FUNCS = {
  true: () => true, false: () => false,
  if: (c, a, b) => (truthy(c) ? a : b),
  case: (...xs) => { for (let i = 0; i + 1 < xs.length; i += 2) if (truthy(xs[i])) return xs[i + 1]; return null; },
  in: (v, ...xs) => v !== null && xs.some((x) => String(x) === String(v)),
  cidrmatch: (c, v) => v !== null && inCidr(c, v),
  mvappend: (...xs) => xs.flat().filter((x) => x !== null),
  tostring: (v) => (v === null ? null : String(v)),
};
/** An eval expression (precedence: OR < AND < NOT < comparison < + - . < * / %) as a function of a row. */
function expr(ts, at = 0) {
  let i = at;
  const peek = () => ts[i], next = () => ts[i++];
  const isOp = (...vs) => peek()?.t === "op" && vs.includes(peek().v);
  const isWord = (v) => peek()?.t === "word" && peek().v === v;
  const expect = (t) => { const x = next(); if (x?.t !== t) throw new Error(`expected ${t}, got ${JSON.stringify(x)}`); };
  const or = () => { let f = and(); while (isWord("OR")) { next(); const g = f, h = and(); f = (r) => truthy(g(r)) || truthy(h(r)); } return f; };
  const and = () => { let f = not(); while (isWord("AND")) { next(); const g = f, h = not(); f = (r) => truthy(g(r)) && truthy(h(r)); } return f; };
  const not = () => { if (isWord("NOT")) { next(); const f = not(); return (r) => !truthy(f(r)); } return comparison(); };
  const comparison = () => {
    const f = additive();
    if (!isOp("==", "!=", "<=", ">=", "<", ">")) return f;
    const o = next().v, g = additive();
    return (r) => {
      const a = f(r), b = g(r);
      if (a === null || b === null) return false;
      const c = isNum(a) && isNum(b) ? Number(a) - Number(b) : cmp(String(a), String(b));
      return { "==": c === 0, "!=": c !== 0, "<=": c <= 0, ">=": c >= 0, "<": c < 0, ">": c > 0 }[o];
    };
  };
  const additive = () => {
    let f = multiplicative();
    while (isOp("+", "-", ".")) {
      const o = next().v, g = f, h = multiplicative();
      f = (r) => {
        const a = g(r), b = h(r);
        if (a === null || b === null) return null;
        if (o === ".") return `${a}${b}`;
        if (!isNum(a) || !isNum(b)) throw new Error(`${o} of a non-number`);
        return o === "+" ? Number(a) + Number(b) : Number(a) - Number(b);
      };
    }
    return f;
  };
  const multiplicative = () => {
    let f = primary();
    while (isOp("*", "/", "%")) {
      const o = next().v, g = f, h = primary();
      f = (r) => {
        const a = g(r), b = h(r);
        if (a === null || b === null) return null;
        if (!isNum(a) || !isNum(b)) throw new Error(`${o} of a non-number`);
        return o === "*" ? Number(a) * Number(b) : o === "/" ? Number(a) / Number(b) : Number(a) % Number(b);
      };
    }
    return f;
  };
  const primary = () => {
    const x = next();
    if (!x) throw new Error("the expression ends early");
    if (x.t === "num" || x.t === "str") return () => x.v;
    if (x.t === "(") { const f = or(); expect(")"); return f; }
    if (x.t !== "word" || ["AND", "OR", "NOT"].includes(x.v)) throw new Error(`unexpected ${JSON.stringify(x)}`);
    if (peek()?.t !== "(") return (r) => (r[x.v] === undefined ? null : r[x.v]); // a field
    if (!Object.hasOwn(FUNCS, x.v)) throw new Error(`unknown function ${x.v}`);
    next();
    const args = [];
    while (peek()?.t !== ")") { args.push(or()); if (peek()?.t === ",") next(); else if (peek()?.t !== ")") throw new Error(`bad arguments of ${x.v}`); }
    next();
    const fn = FUNCS[x.v];
    return (r) => fn(...args.map((a) => a(r)));
  };
  const f = or();
  return { f, end: i };
}
const whole = (text) => { const ts = tokens(text), { f, end } = expr(ts); if (end !== ts.length) throw new Error(`left over in ${text.slice(0, 80)}`); return f; };
// Splunk's sort orders: str() as text, num() as numbers; by default numbers as numbers, IPv4 addresses as addresses (each
// octet a number, as measured on Splunk 10.6), anything else as text
const v4 = (s) => (typeof s === "string" && /^\d{1,3}(\.\d{1,3}){3}$/.test(s) ? s.split(".").reduce((n, o) => n * 256 + Number(o), 0) : null);
const ORDER = {
  str: (a, b) => cmp(String(a), String(b)),
  num: (a, b) => Number(a) - Number(b),
  auto: (a, b) => (isNum(a) && isNum(b) ? Number(a) - Number(b) : v4(a) !== null && v4(b) !== null ? v4(a) - v4(b) : cmp(String(a), String(b))),
};
// one line of the tail, from its own text
const COMMANDS = {
  eval: (rest, rows) => {
    const ts = tokens(rest), steps = [];
    for (let i = 0; i < ts.length;) {
      const name = ts[i], eq = ts[i + 1];
      if (name?.t !== "word" || eq?.t !== "op" || eq.v !== "=") throw new Error(`eval: expected field=… in ${rest.slice(0, 80)}`);
      const { f, end } = expr(ts, i + 2);
      steps.push([name.v, f]);
      i = end;
      if (i < ts.length) { if (ts[i].t !== ",") throw new Error(`eval: left over in ${rest.slice(0, 80)}`); i++; }
    }
    return rows.map((r) => { const o = { ...r }; for (const [k, f] of steps) o[k] = f(o); return o; });
  },
  where: (rest, rows) => { const f = whole(rest); return rows.filter((r) => truthy(f(r))); },
  mvexpand: (rest, rows) => {
    if (!/^\w+$/.test(rest)) throw new Error(`mvexpand ${rest}`);
    return rows.flatMap((r) => (Array.isArray(r[rest]) ? r[rest].map((v) => ({ ...r, [rest]: v })) : [r]));
  },
  stats: (rest, rows) => {
    const [aggText, byText] = rest.split(" by ");
    const by = byText.trim().split(/\s+/), aggs = [];
    const re = /\s*(count|(sum|min|max|dc)\((\w+)\)) as (\w+)/y;
    let m, at = 0;
    while (at < aggText.length && (re.lastIndex = at, m = re.exec(aggText))) { aggs.push({ fn: m[2] || "count", field: m[3], as: m[4] }); at = re.lastIndex; }
    if (aggText.slice(at).trim()) throw new Error(`stats: cannot read ${aggText.slice(at, at + 40)}`);
    const groups = new Map();
    for (const r of rows) {
      if (by.some((k) => r[k] === null || r[k] === undefined)) continue;
      if (by.some((k) => Array.isArray(r[k]))) throw new Error("stats: a multivalue by field");
      const key = JSON.stringify(by.map((k) => r[k]));
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(r);
    }
    const lo = (xs) => (xs.every(isNum) ? Math.min(...xs.map(Number)) : [...xs].map(String).sort(cmp)[0]);
    const hi = (xs) => (xs.every(isNum) ? Math.max(...xs.map(Number)) : [...xs].map(String).sort(cmp).at(-1));
    return [...groups.values()].map((g) => {
      const o = Object.fromEntries(by.map((k) => [k, g[0][k]]));
      for (const a of aggs) {
        const xs = a.fn === "count" ? g : g.map((r) => r[a.field]).filter((v) => v !== null && v !== undefined);
        o[a.as] = a.fn === "count" ? g.length : a.fn === "sum" ? xs.reduce((n, v) => n + Number(v), 0) : a.fn === "dc" ? new Set(xs.map(String)).size
          : xs.length ? (a.fn === "min" ? lo(xs) : hi(xs)) : null;
      }
      return o;
    });
  },
  sort: (rest, rows) => {
    const [limit, ...keys] = rest.split(/\s+/);
    if (limit !== "0") throw new Error(`sort: limit ${limit}`);
    const ks = keys.map((k) => {
      const m = /^([+-]?)(?:(str|num|auto)\((\w+)\)|(\w+))$/.exec(k);
      if (!m) throw new Error(`sort: key ${k}`);
      return { desc: m[1] === "-", order: ORDER[m[2] || "auto"], field: m[3] || m[4] };
    });
    return [...rows].sort((a, b) => { for (const k of ks) { const c = k.order(a[k.field], b[k.field]); if (c) return k.desc ? -c : c; } return 0; });
  },
  streamstats: (rest, rows) => {
    const m = /^count as (\w+) by (\w+)$/.exec(rest);
    if (!m) throw new Error(`streamstats ${rest}`);
    const n = new Map();
    return rows.map((r) => { const k = String(r[m[2]]); n.set(k, (n.get(k) || 0) + 1); return { ...r, [m[1]]: n.get(k) }; });
  },
};

/**
 * Runs a contacts search on flows ({src, dst, dport, proto, blocked 0|1, sent, rcvd, t}: the flow lines' output) as Splunk
 * would, and returns the result page ({fields, columns}, values as strings, as json_cols gives them).
 */
function runContacts(spl, flows) {
  const ls = lines(spl);
  // the flow filter's source part (the edge search's "internal only" or host list), if any
  const fl = ls.find((l) => l.startsWith("| where isnotnull(src) AND isnotnull(dst)") || l.startsWith("| where isnotnull(t) AND NOT in(src"));
  const tail = fl.startsWith("| where isnotnull(src)") ? fl.split('!="start"')[1] : fl.split('NOT in(dst, "unknown", "~")')[1];
  const srcFilter = tail ? whole(tail.replace(/^ AND /, "")) : () => true;
  const cut = ls.map((l) => /^\| where t>=(\d+(?:\.\d+)?) AND t<(\d+(?:\.\d+)?)$/.exec(l)).find(Boolean);
  let rows = flows.filter((f) => truthy(srcFilter(f)) && (!cut || (f.t >= Number(cut[1]) && f.t < Number(cut[2])))).map((f) => ({ ...f }));
  const at = ls.findIndex((l) => l.startsWith("| eval fp_out="));
  assert.ok(at > 0, "the tail starts with | eval fp_out=");
  let fields = null;
  for (const l of ls.slice(at)) {
    const m = /^\| (\w+) (.*)$/.exec(l);
    if (!m) throw new Error(`not a command: ${l.slice(0, 60)}`);
    if (fields) throw new Error(`a command after table: ${m[1]}`);
    if (m[1] === "table") { fields = m[2].trim().split(/\s+/); continue; }
    if (!Object.hasOwn(COMMANDS, m[1])) throw new Error(`unknown command ${m[1]}`);
    rows = COMMANDS[m[1]](m[2], rows);
  }
  if (!fields) throw new Error("no table line");
  const val = (v) => (v === null || v === undefined ? null : Array.isArray(v) ? v.map(String) : String(v));
  return { fields, columns: fields.map((f) => rows.map((r) => val(r[f]))) };
}
/** The same flows as a file load parses them (contactsFromFlows' input). */
const asParsed = (flows) => flows.map((f) => ({ srcip: f.src, dstip: f.dst, service: serviceOf(f.dport, f.proto), blocked: f.blocked === 1,
  sentbyte: f.sent, rcvdbyte: f.rcvd, ts: f.t }));
const flow = (src, dst, dport, t, { proto = 6, blocked = 0, sent = 100, rcvd = 200 } = {}) => ({ src, dst, dport, proto, blocked, sent, rcvd, t });

// listed: 203.0.113.7 (exact), 198.51.100.0/24 (range), 2001:db8::7 (exact IPv6); not listed: 192.0.2.50
const ENTRIES = ["203.0.113.7", "198.51.100.0/24", "2001:db8::7"];
const typed = (xs) => xs.map((entry) => ({ source: "typed", entry, kind: entry.includes("/") ? "range" : "exact" }));
const FLOWS = [
  flow("10.1.1.1", "203.0.113.7", 443, E + 10), flow("10.1.1.1", "203.0.113.7", 443, E + 20, { blocked: 1 }), flow("10.1.1.1", "203.0.113.7", 80, E + 30),
  flow("10.1.1.2", "198.51.100.9", 22, E + 40, { blocked: 1 }), flow("10.1.1.2", "192.0.2.50", 443, E + 50),
  // inbound: a listed scanner probing one host on three ports, another listed source once
  flow("198.51.100.20", "10.1.1.3", 22, E + 60, { blocked: 1 }), flow("198.51.100.20", "10.1.1.3", 23, E + 61, { blocked: 1 }),
  flow("198.51.100.20", "10.1.1.3", 3389, E + 62), flow("203.0.113.7", "10.1.1.4", 8443, E + 63, { rcvd: 0 }),
  // an external source reaching a listed address: not selected with Sources internal
  flow("192.0.2.99", "203.0.113.7", 443, E + 70),
  // IPv6 in an expanded spelling, and an ICMP flow
  flow("fd00::5", "2001:0db8:0000:0000:0000:0000:0000:0007", 443, E + 80), flow("10.1.1.5", "203.0.113.7", 0, E + 90, { proto: 1 }),
  // two listed addresses talking: both ways (Sources all only, the source being external)
  flow("198.51.100.30", "203.0.113.7", 443, E + 95),
  // outside a sliced load's range [E, L)
  flow("10.1.1.1", "203.0.113.7", 443, E - 5), flow("10.1.1.1", "203.0.113.7", 443, L),
];

test("contacts SPL, raw events: narrowed in the base search's first command when it is one search command, else right after it", () => {
  const cfg = cfgOf();
  const one = buildContactsSpl(cfg, ENTRIES, { oneSearch: true });
  const head = lines(one.spl)[0];
  assert.ok(head.startsWith("search (srcip=203.0.113.7 OR src_ip=203.0.113.7 OR dstip=203.0.113.7 OR dest_ip=203.0.113.7 OR "), head);
  assert.ok(head.includes("srcip=198.51.100.0/24 OR src_ip=198.51.100.0/24 OR dstip=198.51.100.0/24 OR dest_ip=198.51.100.0/24"), "ranges are in the narrowing");
  assert.ok(head.includes("srcip=2001:db8::7/96"), "IPv6 at most /96 on raw events");
  assert.ok(head.endsWith(") `fortiprint_traffic`"), head);
  assert.ok(!lines(one.spl)[1].startsWith("| search"));
  assert.deepEqual(one.searched, ["198.51.100.0/24", "2001:db8::7", "203.0.113.7"]);
  assert.deepEqual([one.not_searched, one.left_out], [{}, {}]);
  // a base search of two commands (or one Splunk could not check): the terms in a | search right after it
  for (const oneSearch of [false, null]) {
    const two = buildContactsSpl(cfg, ENTRIES, { oneSearch, baseSearch: "index=fw | eval x=1" });
    assert.deepEqual(lines(two.spl).slice(0, 2), ["search index=fw | eval x=1", `| search ${head.slice("search ".length, head.indexOf(") `") + 1)}`]);
  }
});

test("contacts SPL: no source filter in the flow lines (the tail picks outbound sources and inbound targets), a time cut only for a sliced load", () => {
  for (const source of ["raw", "datamodel", "tstats"]) {
    for (const sources of ["internal", "all"]) {
      const { spl } = buildContactsSpl(cfgOf({ sources }), ENTRIES, { source, oneSearch: true });
      const before = spl.slice(0, spl.indexOf("| eval fp_out="));
      assert.ok(!/cidrmatch\("10\.0\.0\.0\/8",src\)/.test(before), `${source}/${sources}: no internal-only filter before the tail`);
      assert.ok(!before.includes("dst_int"), "no dst_int");
      const fo = lines(spl).find((l) => l.startsWith("| eval fp_out="));
      assert.equal(fo.includes('cidrmatch("10.0.0.0/8",src)'), sources === "internal", "SELECTED(src): the internal networks with Sources internal");
      assert.ok(fo.includes("fp_in=if((") && fo.endsWith("AND (true()), 1, 0)"), "SCOPE(dst) is every target without a filter");
      assert.ok(!/\| where t>=/.test(spl), "an unsliced load: no time cut");
    }
  }
  // a load's source-IP filter: SELECTED(src) and SCOPE(dst) are the hosts, and the flow lines still keep every source
  const { spl } = buildContactsSpl(cfgOf(), ENTRIES, { hosts: ["10.1.1.1", "10.1.2.0/24"], oneSearch: true });
  const fo = lines(spl).find((l) => l.startsWith("| eval fp_out="));
  assert.ok(fo.includes('AND (cidrmatch("10.1.1.1/32",src) OR cidrmatch("10.1.2.0/24",src)), 1, 0)'), fo);
  assert.ok(fo.endsWith('AND (cidrmatch("10.1.1.1/32",dst) OR cidrmatch("10.1.2.0/24",dst)), 1, 0)'), fo);
  assert.ok(!spl.slice(0, spl.indexOf("| eval fp_out=")).includes("10.1.2.0/24"), "the filter is not in the flow lines");
  // a sliced load: the flows' own time is cut to [E, L), as the edge slices' tRange
  const cut = buildContactsSpl(cfgOf(), ENTRIES, { oneSearch: true, tRange: [E, L] }).spl;
  const at = lines(cut).indexOf(`| where t>=${E} AND t<${L}`);
  assert.ok(at > 0 && lines(cut)[at + 1].startsWith("| fields t src dst dport proto blocked sent rcvd | fields - _*"), "cut before the fields line");
  assert.throws(() => buildContactsSpl(cfgOf(), ENTRIES, { tRange: [E, "x"] }), /two epoch times/);
});

test("contacts SPL, data model: never narrowed (a full read), every entry searched; tstats: narrowed in its where clause, IPv6 not narrowable", () => {
  const dm = buildContactsSpl(cfgOf(), ENTRIES, { source: "datamodel", oneSearch: true });
  const ls = lines(dm.spl);
  assert.deepEqual(ls.slice(0, 2), ["| datamodel Network_Traffic All_Traffic strict_fields=false search", "| search `fortiprint_dm_filter`"]);
  assert.ok(ls[2].startsWith("| eval src=coalesce(srcip, src_ip)"), ls[2]);
  assert.ok(!/(?:srcip|src_ip|dstip|dest_ip|All_Traffic\.src|All_Traffic\.dest)=/.test(dm.spl), "no narrowing term anywhere");
  assert.equal(dm.terms, null);
  assert.deepEqual([dm.searched, dm.not_searched], [["198.51.100.0/24", "2001:db8::7", "203.0.113.7"], {}]);
  const ts = buildContactsSpl(cfgOf(), ENTRIES, { source: "tstats" });
  const head = lines(ts.spl)[0];
  assert.ok(head.includes(" where (`fortiprint_dm_filter`) AND (All_Traffic.src=203.0.113.7 OR All_Traffic.dest=203.0.113.7 OR "
    + "All_Traffic.src=198.51.100.* OR All_Traffic.dest=198.51.100.*) by "), head);
  assert.deepEqual(ts.not_searched, { not_narrowable: 1 });
  assert.deepEqual(ts.left_out, { not_narrowable: ["2001:db8::7"] }, "the entries left out, per reason");
  assert.deepEqual(ts.searched, ["198.51.100.0/24", "203.0.113.7"]);
  assert.ok(!ts.spl.includes("2001:db8::7"), "a left-out entry is in neither the narrowing nor LISTED");
  assert.ok(!/AND \(cidrmatch\("10\.0\.0\.0\/8",src\)/.test(ts.spl.slice(0, ts.spl.indexOf("| eval fp_out="))));
  // raw: an IPv6 entry with a zero first group cannot be narrowed either (spl.js pushOne), and the rest still is
  const z = buildContactsSpl(cfgOf(), ["203.0.113.7", "0:db8::1"], { oneSearch: true });
  assert.deepEqual([z.searched, z.not_searched, z.left_out], [["203.0.113.7"], { not_narrowable: 1 }, { not_narrowable: ["0:db8::1"] }]);
  // nothing narrowable: no search at all, never an unnarrowed one
  const none = buildContactsSpl(cfgOf(), ["2001:db8::7"], { source: "tstats" });
  assert.deepEqual([none.spl, none.searched, none.not_searched, none.left_out], [null, [], { not_narrowable: 1 }, { not_narrowable: ["2001:db8::7"] }]);
  // the narrowing values are pushPlan's (spl.js), the same planner as the source-IP filter's
  assert.deepEqual(buildContactsSpl(cfgOf(), ["203.0.113.7", "203.0.113.0/24"], { oneSearch: true }).terms, pushPlan("raw", ["203.0.113.7", "203.0.113.0/24"]).values);
  assert.deepEqual(pushPlan("raw", ["203.0.113.7", "203.0.113.0/24"]).values, ["203.0.113.0/24"], "an address inside a range adds no term");
});

test("contacts SPL, as Splunk runs it: the rows a file load gets from the same flows (contactsFromFlows), for each source and Sources setting", () => {
  for (const source of ["raw", "datamodel", "tstats"]) {
    for (const sources of ["internal", "all"]) {
      const cfg = cfgOf({ sources });
      const ents = source === "tstats" ? ENTRIES.filter((e) => !e.includes(":")) : ENTRIES;
      const { spl, searched } = buildContactsSpl(cfg, ents, { source, oneSearch: true });
      const got = readContactRows(colsToRows(runContacts(spl, FLOWS)));
      const want = contactsFromFlows(asParsed(FLOWS), typed(searched), cfg);
      assert.deepEqual(got.rows, want.rows, `${source}/${sources}`);
      assert.deepEqual([got.truncated, got.skipped], [[], 0]);
    }
  }
  // what the rows hold (raw, Sources internal)
  const { spl } = buildContactsSpl(cfgOf(), ENTRIES, { oneSearch: true });
  const rows = readContactRows(colsToRows(runContacts(spl, FLOWS))).rows;
  const key = (r) => `${r.dir} ${r.src} ${r.dst} ${r.service} x${r.x} ${r.flows}/${r.blocked}`;
  assert.deepEqual(rows.map(key), [
    // class 0 (outbound exact) by flows, then 1 (inbound exact), 2 (outbound range-only), 3 (inbound range-only)
    "out 10.1.1.1 203.0.113.7 443/tcp x0 4/1", "out 10.1.1.1 203.0.113.7 80/tcp x0 1/0", "out 10.1.1.5 203.0.113.7 icmp x0 1/0",
    "out fd00::5 2001:db8::7 443/tcp x0 1/0", "in 203.0.113.7 10.1.1.4 8443/tcp x0 1/0", "out 10.1.1.2 198.51.100.9 22/tcp x1 1/1",
    "in 198.51.100.20 10.1.1.3 3 services x1 3/2", "in 198.51.100.30 203.0.113.7 443/tcp x1 1/0"]);
  const out443 = rows.find((r) => r.dir === "out" && r.service === "443/tcp" && r.src === "10.1.1.1");
  assert.deepEqual([out443.flows, out443.blocked, out443.first, out443.last], [4, 1, E - 5, L], "no time cut on an unsliced load");
  assert.ok(rows.some((r) => r.dir === "in" && r.src === "198.51.100.20" && r.dst === "10.1.1.3" && r.service === "3 services" && r.x === 1 && r.flows === 3),
    "a listed scanner's ports: one inbound row per target");
  assert.ok(!rows.some((r) => r.src === "192.0.2.99"), "an external source is not selected with Sources internal");
  assert.ok(rows.some((r) => r.src === "fd00::5" && r.dst === "2001:db8::7"), "an expanded IPv6 spelling comes back canonical");
  // a sliced load: the time cut keeps the flows of [E, L) only
  const sliced = buildContactsSpl(cfgOf(), ENTRIES, { oneSearch: true, tRange: [E, L] }).spl;
  const s443 = readContactRows(colsToRows(runContacts(sliced, FLOWS))).rows.find((r) => r.dir === "out" && r.service === "443/tcp" && r.src === "10.1.1.1");
  assert.deepEqual([s443.flows, s443.first, s443.last], [2, E + 10, E + 20]);
  // with Sources all, the flow between two listed addresses counts both ways, as on files
  const all = buildContactsSpl(cfgOf({ sources: "all" }), ENTRIES, { oneSearch: true }).spl;
  const both = readContactRows(colsToRows(runContacts(all, FLOWS))).rows.filter((r) => r.src === "198.51.100.30");
  assert.deepEqual(both.map((r) => `${r.dir} x${r.x}`).sort(), ["in x1", "out x0"]);
  // a load's source-IP filter: outbound from the hosts, inbound to them (contactsFromFlows' hosts with Sources all agree)
  const hosts = ["10.1.1.1", "10.1.1.3"];
  const f = buildContactsSpl(cfgOf(), ENTRIES, { oneSearch: true, hosts }).spl;
  assert.deepEqual(readContactRows(colsToRows(runContacts(f, FLOWS))).rows, contactsFromFlows(asParsed(FLOWS), typed(ENTRIES), cfgOf({ sources: "all" }), hosts).rows);
});

test("the stand-in carries out every line of the tail from its text: a changed line changes its rows, an unknown command throws", () => {
  const cfg = cfgOf({ sources: "all" });
  const { spl, searched } = buildContactsSpl(cfg, ENTRIES, { oneSearch: true });
  const want = contactsFromFlows(asParsed(FLOWS), typed(searched), cfg).rows;
  const run = (text) => readContactRows(colsToRows(runContacts(text, FLOWS)));
  assert.deepEqual(run(spl).rows, want);
  // each of these lines is the search's own; the stand-in must not hold its own copy of any of them
  const changed = {
    "no where line": spl.replace("| where fp_out==1 OR fp_in==1\n", ""),
    "one way (the spec's fp_dir)": spl.replace('| eval fp_dir=if(fp_out==1 AND fp_in==1, mvappend("out", "in"), if(fp_out==1, "out", "in"))',
      '| eval fp_dir=if(fp_out==1, "out", "in")'),
    "an inbound row per port": spl.replace('fp_k=if(fp_dir=="in", "*", service)', "fp_k=service"),
    "another class formula": spl.replace('fp_c=fp_x*2+if(fp_dir=="out", 0, 1)', 'fp_c=fp_x+if(fp_dir=="out", 0, 2)'),
    "no ICMP service": spl.replace('service=if(proto==1 OR proto==58, pname, dport."/".pname)', 'service=dport."/".pname'),
    "exact and range swapped": spl.replace("fp_x=if(", "fp_x=1-if("),
  };
  for (const [what, text] of Object.entries(changed)) {
    assert.notEqual(text, spl, `${what}: the line is in the search`);
    const got = run(text);
    assert.ok(got.skipped > 0 || !isDeepStrictEqual(got.rows, want), what);
  }
  assert.throws(() => runContacts(`${spl}\n| dedup src`, FLOWS), /a command after table|unknown command/);
  assert.throws(() => runContacts(spl.replace("| mvexpand fp_dir", "| makemv fp_dir"), FLOWS), /unknown command makemv/);
  assert.throws(() => runContacts(spl.replace("mvappend(", "mvzip("), FLOWS), /unknown function mvzip/);
});

test("contacts SPL: class caps with a sentinel row each; a class past its cap is truncated, the others are whole", () => {
  const { spl } = buildContactsSpl(cfgOf(), ENTRIES, { oneSearch: true });
  assert.ok(spl.includes("| where fp_rn<=case(fp_c==0, 20001, fp_c==1, 5001, fp_c==2, 5001, true(), 2001)"));
  // the order within a class: flows, then the addresses and the service as text (Splunk's default orders IPv4 numerically)
  assert.ok(lines(spl).includes("| sort 0 fp_c -flows str(src) str(dst) str(service)"));
  assert.deepEqual(CONTACT_CLASS_CAPS, [20000, 5000, 5000, 2000]);
  // 2,001 listed sources in the range reach one host (class 3, inbound range-only) and two exact contacts (class 0)
  const many = Array.from({ length: 2001 }, (_, i) => flow(`198.51.${100 + Math.floor(i / 250)}.${i % 250}`, "10.9.9.9", 22, E + i));
  const ents = ["203.0.113.7", "198.51.0.0/16"];
  const flows = [...many, flow("10.1.1.1", "203.0.113.7", 443, E), flow("10.1.1.2", "203.0.113.7", 443, E)];
  const big = buildContactsSpl(cfgOf(), ents, { oneSearch: true }).spl;
  const got = readContactRows(colsToRows(runContacts(big, flows)));
  const want = contactsFromFlows(asParsed(flows), typed(ents), cfgOf());
  assert.deepEqual([got.truncated, want.truncated], [[3], [3]]);
  assert.deepEqual(got.rows, want.rows);
  assert.equal(got.rows.filter((r) => r.dir === "in").length, 2000);
  // a tie at the cap where text and numeric order differ: 198.51.109.9 sorts after 198.51.109.10 as text, before it as
  // numbers; the search keeps the rows a file load keeps (it drops .9), and the default sort would not (it would drop .10)
  const tie = [...many.slice(0, 1999), flow("198.51.109.10", "10.9.9.9", 22, E), flow("198.51.109.9", "10.9.9.9", 22, E)];
  const tieWant = contactsFromFlows(asParsed(tie), typed(ents), cfgOf());
  const tieGot = readContactRows(colsToRows(runContacts(big, tie)));
  assert.deepEqual([tieGot.truncated, tieWant.truncated], [[3], [3]]);
  assert.deepEqual(tieGot.rows, tieWant.rows);
  assert.ok(tieGot.rows.some((r) => r.src === "198.51.109.10") && !tieGot.rows.some((r) => r.src === "198.51.109.9"));
  const numeric = big.replace("str(src) str(dst) str(service)", "src dst service");
  assert.ok(readContactRows(colsToRows(runContacts(numeric, tie))).rows.some((r) => r.src === "198.51.109.9"), "the default order keeps other rows");
  // the reader: a sentinel row of each class marks it; rows without the fields, or a class that does not fit its row, are skipped
  const page = (rs) => ({ fields: ["src", "dst", "fp_dir", "fp_x", "service", "flows", "blocked", "sent", "rcvd", "first", "last", "fp_c", "fp_rn"],
    columns: ["src", "dst", "fp_dir", "fp_x", "service", "flows", "blocked", "sent", "rcvd", "first", "last", "fp_c", "fp_rn"].map((f) => rs.map((r) => r[f])) });
  const row = (c, rn, over = {}) => ({ src: "10.1.1.1", dst: "203.0.113.7", fp_dir: c % 2 ? "in" : "out", fp_x: String(c >> 1), service: "443/tcp", flows: "2",
    blocked: "0", sent: "1", rcvd: "2", first: String(E), last: String(E + 1), fp_c: String(c), fp_rn: String(rn), ...over });
  const r = readContactRows(colsToRows(page([row(0, 20001), row(1, 5001), row(2, 5001), row(3, 2001), row(0, 20000), row(3, 2000),
    row(0, 1, { fp_dir: "sideways" }), row(1, 1, { fp_x: "0", fp_c: "0" }), row(0, 2, { flows: "" })])));
  assert.deepEqual([r.truncated, r.rows.length, r.skipped], [[0, 1, 2, 3], 2, 3]);
});

test("contacts SPL: at most 131,072 bytes; your indicators are dropped from the end until it fits, the built-in list never", () => {
  const prep = intelPrep(cfgOf());
  const builtin = prep.entries.filter((e) => e.source === "builtin");
  assert.equal(builtin.length, 209);
  // 500 of your indicators besides the built-in list (as measured on the stress day): the whole list fits
  const five = Array.from({ length: 500 }, (_, i) => ({ source: "typed", entry: `${23 + (i % 150)}.${(i * 7) % 250}.${(i * 13) % 250}.${(i % 200) + 1}`, kind: "exact" }));
  const full = buildContactsSpl(cfgOf(), [...builtin, ...five], { oneSearch: true, builtinCount: builtin.length });
  const size = new TextEncoder().encode(full.spl).length;
  assert.ok(size <= CONTACTS_MAX_BYTES && size > 60000, `${size} bytes`);
  assert.deepEqual(full.not_searched, {});
  // a lower limit: the last ones go first
  const B = ["203.0.113.7", "203.0.113.8"], T = ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"];
  const sizeWith = (k) => new TextEncoder().encode(buildContactsSpl(cfgOf(), [...B, ...T.slice(0, k)], { oneSearch: true, builtinCount: 2 }).spl).length;
  const cut = buildContactsSpl(cfgOf(), [...B, ...T], { oneSearch: true, builtinCount: 2, maxBytes: sizeWith(3) });
  assert.deepEqual(cut.not_searched, { too_long: 2 });
  assert.deepEqual(cut.left_out, { too_long: ["192.0.2.4", "192.0.2.5"] }, "the last two of your indicators");
  assert.deepEqual(cut.searched, [...B, ...T.slice(0, 3)].sort());
  assert.ok(new TextEncoder().encode(cut.spl).length <= sizeWith(3));
  // even the built-in list does not fit: an error, never a search without it
  assert.throws(() => buildContactsSpl(cfgOf(), [...B, ...T], { oneSearch: true, builtinCount: 2, maxBytes: sizeWith(0) - 1 }), /longer than/);
  // without built-in entries every entry is yours and can go
  const mine = buildContactsSpl(cfgOf(), T, { oneSearch: true, maxBytes: sizeWith(0) });
  assert.ok(mine.not_searched.too_long >= 1 && mine.searched.length === T.length - mine.not_searched.too_long);
});

test("contacts SPL safety: only canonical addresses and ranges, valid filter hosts; anything else makes the builder throw", () => {
  const bad = ['203.0.113.7" OR 1=1', "203.0.113.7 | delete", "203.0.113.7 ", " 203.0.113.7", "203.0.113.07", "203.0.113.7/24", "2001:DB8::7",
    "2001:0db8::7", "203.0.113.7:443", "[2001:db8::7]", "fe80::1%eth0", "203.0.113.7`x`", "203.0.113.7\nindex=*", "203.0.113.0/8",
    "203.0.113.0/024", "203.0.113.0/-1", "::ffff:203.0.113.7", "", "*", "203.0.113.7,198.51.100.1", null, 42, { entry: "x" }];
  for (const e of bad) {
    assert.throws(() => checkedEntry(typeof e === "object" && e ? e.entry : e), /not a canonical address or range/, JSON.stringify(e));
    assert.throws(() => buildContactsSpl(cfgOf(), ["203.0.113.7", e]), /not a canonical address or range/, JSON.stringify(e));
  }
  for (const h of ['10.1.1.1" OR', "10.1.1.1/33", "10.1.1.1 10.1.1.2", "host", "10.1.1.1/32", "FD00::1"]) {
    assert.throws(() => buildContactsSpl(cfgOf(), ENTRIES, { hosts: [h] }), /not a source IP or range/, h);
  }
  // what is written is quoted: every value of LISTED is a q() string
  const { spl } = buildContactsSpl(cfgOf(), ENTRIES, { oneSearch: true });
  assert.ok(lines(spl).find((l) => l.startsWith("| eval fp_out=")).includes('in(dst, "203.0.113.7") OR cidrmatch("2001:db8::7/128", dst) OR cidrmatch("198.51.100.0/24", dst)'));
});

test("contacts job status: DONE with ERROR or FATAL, or finalized, is failed (rows kept); WARN only is partial; a truncated class is partial first", () => {
  assert.deepEqual(classifyContactsJob({ messages: [] }), { status: "ok", reason: null, messages: [] });
  assert.deepEqual(classifyContactsJob({ messages: [{ type: "INFO", text: "fine" }, { type: "DEBUG", text: "x" }] }), { status: "ok", reason: null, messages: [] });
  assert.deepEqual(classifyContactsJob({ messages: [{ type: "WARN", text: "peer down" }] }), { status: "partial", reason: "warnings", messages: ["WARN: peer down"] });
  assert.deepEqual(classifyContactsJob({ messages: [{ type: "WARN", text: "w" }] }, [1]).reason, "truncated");
  assert.deepEqual(classifyContactsJob({ messages: [{ type: "error", text: "Error in 'eval'" }, { type: "WARN", text: "w" }] }),
    { status: "failed", reason: "search_errors", messages: ["ERROR: Error in 'eval'", "WARN: w"] });
  assert.equal(classifyContactsJob({ messages: [{ type: "FATAL", text: "x" }] }, [0]).status, "failed");
  for (const isFinalized of [true, "1", 1]) assert.deepEqual(classifyContactsJob({ isFinalized }).status, "failed");
  assert.equal(classifyContactsJob({ isFinalized: false }).status, "ok");
  assert.deepEqual(contactsFailure(Object.assign(new Error("HTTP 401"), { status: 401 })).reason, "session_expired");
  assert.deepEqual(contactsFailure(Object.assign(new Error("HTTP 403"), { status: 403 })).reason, "search_refused");
  assert.deepEqual(contactsFailure(new Error("search failed: ERROR: Unknown search command 'x'.\nmore")),
    { status: "failed", reason: "search_failed", messages: ["search failed: ERROR: Unknown search command 'x'. more"] });
});

test("contacts lines: the Data tab's line after a live Splunk load, and the run's coverage line with entries left out", () => {
  const S = { kind: "splunk" };
  assert.equal(splunkContactsLine(S, { status: "ok", rows: 12, searched: 212, not_searched: {}, truncated: [], seconds: 4.34 }),
    "Contacts search: 12 rows for 212 listed addresses and ranges over the whole range (4.3 s)");
  assert.equal(splunkContactsLine(S, { status: "partial", reason: "truncated", rows: 5000, searched: 3, not_searched: {}, truncated: [1], seconds: 2 }),
    "Contacts search: 5,000 rows for 3 listed addresses and ranges over the whole range (2.0 s); inbound rows cut at 5,000");
  assert.equal(splunkContactsLine(S, { status: "ok", reason: null, rows: 1, searched: 209, not_searched: { not_narrowable: 2, too_long: 3 }, truncated: [], seconds: 1 }),
    "Contacts search: 1 row for 209 listed addresses and ranges over the whole range (1.0 s); 5 entries not searched: 2 not narrowable in this data source, "
    + "3 over the search's length limit");
  assert.equal(splunkContactsLine(S, { status: "partial", reason: "warnings", rows: 0, searched: 1, truncated: [], seconds: 1, messages: ["WARN: peer down"] }),
    "Contacts search: 0 rows for 1 listed addresses and ranges over the whole range (1.0 s); Splunk warned: WARN: peer down");
  assert.equal(splunkContactsLine(S, { status: "failed", reason: "search_failed", rows: 0, messages: ["search failed: boom"] }),
    "Contacts search failed: listed addresses are matched in analysed sessions only (the contacts search failed: search failed: boom)");
  assert.equal(splunkContactsLine(S, { status: "failed", reason: "search_errors", rows: 3, messages: ["ERROR: x"] }),
    "Contacts search failed: listed addresses are matched in analysed sessions only (the contacts search ended with errors: ERROR: x); the 3 rows it returned are shown");
  assert.equal(splunkContactsLine(S, { status: "none", reason: "contacts_off" }),
    "Contacts search is off (Settings → Threat intelligence): listed addresses are matched in analysed sessions only");
  assert.equal(splunkContactsLine(S, { status: "none", reason: "not_narrowable" }),
    "Contacts search did not run: listed addresses are matched in analysed sessions only (no entry could be narrowed in this data source)");
  assert.equal(splunkContactsLine(S, { status: "ok", rows: 1 }, false), INTEL_OFF_LINE);
  assert.equal(splunkContactsLine({ kind: "files", flows: 3 }, { status: "ok" }), null);
  assert.equal(splunkContactsLine(S, null), null, "a load of an older version");
  // the run's coverage line (Threat IPs, Overview): entries the search left out are named
  const intel = (contacts) => ({ v: 1, sources: [{ key: "builtin", status: "ok" }, { key: "typed", status: "ok" }], contacts });
  // entries left out keep the contacts ok (spec 3.7) and are named; the Overview shows the line (partial)
  assert.deepEqual(intelCoverage(intel({ status: "ok", reason: null, rows: 7, truncated: [], not_searched: { not_narrowable: 2 }, left_out_v: [6] })), {
    partial: true, text: "Threat intel: the built-in list and your indicators were matched against all traffic of the loaded range (7 contact rows; "
      + "2 entries in analysed sessions only: not narrowable)." });
  assert.equal(intelCoverage(intel({ status: "ok", reason: null, rows: 7, truncated: [], not_searched: {} })).partial, false);
  assert.equal(intelCoverage(intel({ status: "partial", reason: "warnings", rows: 1, truncated: [], not_searched: { too_long: 1 } })).text,
    "Threat intel: the built-in list and your indicators were matched against all traffic of the loaded range (1 contact row; 1 entry in analysed "
    + "sessions only: the contacts search would be too long; Splunk warned about the contacts search).");
  assert.deepEqual(intelCoverage(intel({ status: "failed", reason: "search_failed", rows: 0 })), { partial: true,
    text: "Threat intel: the built-in list and your indicators were matched in analysed sessions only (the contacts search failed)." });
  assert.equal(intelCoverage(intel({ status: "none", reason: "contacts_off", rows: 0 })).text,
    "Threat intel: the built-in list and your indicators were matched in analysed sessions only (the contacts search is off in Settings → Threat intelligence).");
  assert.equal(intelCoverage(intel({ status: "none", reason: "not_narrowable", rows: 0 })).text,
    "Threat intel: the built-in list and your indicators were matched in analysed sessions only (no entry could be narrowed in this data source).");
  // Settings' help says which entries tstats leaves out
  assert.ok(INTEL_CONTACTS_HELP.includes("With tstats, IPv6 entries are not searched and are matched in analysed sessions only."), INTEL_CONTACTS_HELP);
  // "your indicators" alone is plural; one list is singular
  const one = (key, contacts) => intelCoverage({ v: 1, sources: [{ key: "builtin", status: key === "builtin" ? "ok" : "off" }, { key: "typed", status: key === "typed" ? "ok" : "off" }], contacts });
  assert.equal(one("typed", { status: "ok", rows: 3, truncated: [], not_searched: {} }).text,
    "Threat intel: your indicators were matched against all traffic of the loaded range (3 contact rows).");
  assert.equal(one("builtin", { status: "ok", rows: 1, truncated: [], not_searched: {} }).text,
    "Threat intel: the built-in list was matched against all traffic of the loaded range (1 contact row).");
});

test("flow lines: the edge search is unchanged by the contacts mode (internal only, dst_int, its own narrowing)", () => {
  const cfg = cfgOf();
  const edge = flowLines(cfg, sourceOf({}), { hosts: ["10.1.1.1"], oneSearch: true });
  assert.ok(edge[0].startsWith("search (srcip=10.1.1.1 OR src_ip=10.1.1.1) `fortiprint_traffic`"), edge[0]);
  assert.ok(edge.some((l) => l.endsWith('AND (cidrmatch("10.1.1.1/32",src))')));
  assert.ok(edge.at(-1).startsWith("| fields t src dst dport proto blocked sent rcvd dst_int"));
  const internal = flowLines(cfg, sourceOf({}), {});
  assert.ok(internal.some((l) => l.endsWith('AND (cidrmatch("10.0.0.0/8",src) OR cidrmatch("172.16.0.0/12",src) OR cidrmatch("192.168.0.0/16",src) '
    + 'OR cidrmatch("fc00::/7",src))')));
  assert.ok(internal.some((l) => l.includes(", dst_int=if(cidrmatch(")));
});
