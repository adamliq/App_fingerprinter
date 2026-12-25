#!/usr/bin/env node
// Compare two sets of session aggregates for the sessions that start in [T0, T1):
//
//   node stress/compare_aggs.mjs single.json sliced.json --from 1793664000 --to 1793836800
//
// Each file is what stress/spl_bench.mjs --rows writes (the single job's edge rows, or the sliced
// load's sessions), what stress/sessionize_logs.mjs writes, or a {"sessions": [...]} export.
// Sessions are matched by session_id. They differ when flows, burst, start or the edge list
// (dst, service, flows, blocked, sent, rcvd, first, last, and iv_mean / iv_cv within 1e-9) differ;
// truncated and truncated_open are not compared: a slice counts flows after the window only up to its own end,
// and marks the sessions that may go on past it (truncated_open).
// Prints one JSON line {a, b, only_a, only_b, differing, examples}.
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { rowsToAggs } from "../src/splunk/rows.js";
import { makeConfig } from "../src/engine/config.js";

const { values: o, positionals } = parseArgs({ allowPositionals: true, options: {
  from: { type: "string" }, to: { type: "string" }, examples: { type: "string", default: "10" },
} });
if (positionals.length !== 2) { console.error("usage: compare_aggs.mjs A.json B.json [--from T0] [--to T1] [--examples N]"); process.exit(2); }
const epoch = (s) => (/^-?\d+(\.\d+)?$/.test(s) ? Number(s) : Date.parse(s.length === 10 ? `${s}T00:00:00Z` : s) / 1000);
const T0 = o.from === undefined ? -Infinity : epoch(o.from), T1 = o.to === undefined ? Infinity : epoch(o.to);
if (Number.isNaN(T0) || Number.isNaN(T1)) { console.error("compare_aggs: --from and --to take epoch seconds or ISO times"); process.exit(2); }

/** Sessions in [T0, T1) of one file, by session id. */
function load(path) {
  const j = JSON.parse(readFileSync(path, "utf8"));
  let list = Array.isArray(j) ? j : j?.sessions;
  if (!Array.isArray(list)) throw new Error(`${path}: not a list of sessions or edge rows`);
  // edge rows from a single search job: assembled as the app does (rows.js)
  if (list.length && !("session_id" in list[0]) && "s_start" in list[0]) list = rowsToAggs(list, makeConfig());
  const out = new Map();
  for (const s of list) if (s.start >= T0 && s.start < T1) out.set(s.session_id, s);
  return out;
}

const close = (x, y) => (x === null || x === undefined || y === null || y === undefined ? (x ?? null) === (y ?? null)
  : Math.abs(x - y) <= 1e-9 * Math.max(1, Math.abs(x), Math.abs(y)));

/** What differs between two sessions with the same id: [] when they agree. */
function diff(a, b) {
  const out = [];
  for (const k of ["flows", "burst", "start"]) if (a[k] !== b[k]) out.push(`${k} ${a[k]} vs ${b[k]}`);
  const key = (e) => `${e.dst} ${e.service}`;
  const eb = new Map(b.edges.map((e) => [key(e), e]));
  if (a.edges.length !== b.edges.length) out.push(`edges ${a.edges.length} vs ${b.edges.length}`);
  for (const e of a.edges) {
    const f = eb.get(key(e));
    if (!f) { out.push(`edge ${key(e)} only in A`); continue; }
    for (const k of ["flows", "blocked", "sent", "rcvd", "first", "last"]) if (e[k] !== f[k]) out.push(`${key(e)} ${k} ${e[k]} vs ${f[k]}`);
    for (const k of ["iv_mean", "iv_cv"]) if (!close(e[k], f[k])) out.push(`${key(e)} ${k} ${e[k]} vs ${f[k]}`);
  }
  return out;
}

const A = load(positionals[0]), B = load(positionals[1]);
const onlyA = [...A.keys()].filter((k) => !B.has(k)), onlyB = [...B.keys()].filter((k) => !A.has(k));
const differing = [];
for (const [id, a] of A) {
  const b = B.get(id);
  if (!b) continue;
  const d = diff(a, b);
  if (d.length) differing.push({ session_id: id, diff: d.slice(0, 5) });
}
const n = Number(o.examples);
console.log(JSON.stringify({
  a: A.size, b: B.size, only_a: onlyA.length, only_b: onlyB.length, differing: differing.length,
  examples: { only_a: onlyA.slice(0, n), only_b: onlyB.slice(0, n), differing: differing.slice(0, n) },
}));
