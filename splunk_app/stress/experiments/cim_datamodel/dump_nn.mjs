#!/usr/bin/env node
// Same detection as analyze.mjs (EngineHost: buildBaseline replace, tune apply, detect learn=false),
// but writes every live session's nn score, types and signal kinds, so variants can be compared
// session by session (threshold moved vs score moved).
//   node dump_nn.mjs APP_ROOT NAME BASELINE_DIR LIVE_DIR > nn.json
import { readFileSync } from "node:fs";
const [root, name, bdir, ldir] = process.argv.slice(2);
const { EngineHost } = await import(`${root}/src/worker/host.js`);
const load = (f) => JSON.parse(readFileSync(f, "utf8"));
const byTime = (a, b) => a.start - b.start || (a.entity < b.entity ? -1 : a.entity > b.entity ? 1 : 0);
const base = ["02", "03", "04", "05", "06"].flatMap((d) => load(`${bdir}/d${d}.json`)).sort(byTime);
const live = load(`${ldir}/d07.json`).sort(byTime);
const sumEdges = (aggs) => aggs.reduce((a, s) => a + s.edges.length, 0);
const dataset = (aggs) => ({ aggs, summary: { sessions: aggs.length, hosts: new Set(aggs.map((a) => a.entity)).size,
  from: aggs[0]?.start, to: aggs.at(-1)?.start, source: { kind: "bench", rows: sumEdges(aggs) } } });
const host = new EngineHost(() => {});
await host.call("init", { dbName: `nn-${name}` });
host.datasets.baseline = dataset(base);
await host.call("buildBaseline", { mode: "replace" });
await host.call("tune", { apply: true });
host.datasets.live = dataset(live);
const { run } = await host.call("detect", { learn: false });
const hhmm = (s) => new Date(s * 1000).toISOString().slice(11, 19);
console.log(JSON.stringify({ variant: name, thresholds: run.thresholds,
  sessions: run.results.map((r) => [r.entity, hhmm(r.start), Number(r.nn_score.toFixed(4)), r.types.join("+"), r.flows, r.signals]) }));
