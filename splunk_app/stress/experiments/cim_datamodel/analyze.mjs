#!/usr/bin/env node
// Same detection as stress/engine_bench.mjs --tune (EngineHost: buildBaseline replace, tune apply,
// detect learn=false), plus the detail engine_bench does not print: every live session of the
// attack hosts (nn score, types, signals, features), signal counts over all live / baseline
// sessions, flagged benign sessions, clusters, edge totals.
//
//   node analyze.mjs APP_ROOT NAME BASELINE_DIR LIVE_DIR > analysis.json
import { readFileSync } from "node:fs";

const [root, name, bdir, ldir] = process.argv.slice(2);
const { EngineHost } = await import(`${root}/src/worker/host.js`);
const { makeConfig, ProfileStore, fingerprintInOrder, fingerprintAgg } = await import(`${root}/src/engine/index.js`);

const cfg = makeConfig({});
const load = (f) => JSON.parse(readFileSync(f, "utf8"));
const byTime = (a, b) => a.start - b.start || (a.entity < b.entity ? -1 : a.entity > b.entity ? 1 : 0);
const base = ["02", "03", "04", "05", "06"].flatMap((d) => load(`${bdir}/d${d}.json`)).sort(byTime);
const live = load(`${ldir}/d07.json`).sort(byTime);
const truth = load(`${ldir}/truth.json`);
const attackOf = new Map(truth.attacks.flatMap((a) => a.hosts.map((h) => [h, a.name])));
const sumEdges = (aggs) => aggs.reduce((a, s) => a + s.edges.length, 0);
const sumFlows = (aggs) => aggs.reduce((a, s) => a + s.flows, 0);
const sumBlocked = (aggs) => aggs.reduce((a, s) => a + s.edges.reduce((b, e) => b + e.blocked, 0), 0);
const dataset = (aggs) => ({ aggs, summary: { sessions: aggs.length, hosts: new Set(aggs.map((a) => a.entity)).size,
  from: aggs[0]?.start, to: aggs.at(-1)?.start, source: { kind: "bench", rows: sumEdges(aggs) } } });

// signal counts over the baseline, fingerprinted in time order (as buildBaseline does)
const baseFps = fingerprintInOrder(base, new ProfileStore(), cfg);
const countSignals = (sigLists) => { const c = {}; for (const l of sigLists) for (const k of new Set(l)) c[k] = (c[k] || 0) + 1; return Object.fromEntries(Object.entries(c).sort()); };

const host = new EngineHost(() => {});
await host.call("init", { dbName: `analyze-${name}` });
host.datasets.baseline = dataset(base);
await host.call("buildBaseline", { mode: "replace" });
const t = await host.call("tune", { apply: true });
host.datasets.live = dataset(live);
const { summary, run } = await host.call("detect", { learn: false });

const hhmm = (s) => new Date(s * 1000).toISOString().slice(11, 19);
const aggById = new Map(live.map((a) => [a.session_id, a]));
const anomById = new Map(run.anomalies.map((a) => [a.session_id, a]));
const attackSessions = run.results.filter((r) => attackOf.has(r.entity)).map((r) => {
  const fp = fingerprintAgg(aggById.get(r.session_id), host.profiles, host.cfg);
  const an = anomById.get(r.session_id);
  return { attack: attackOf.get(r.entity), entity: r.entity, start: hhmm(r.start), types: r.types,
    nn: Number(r.nn_score.toFixed(4)), own: r.own_history_score === null ? null : Number(r.own_history_score.toFixed(4)),
    cluster: an?.cluster ? `${an.cluster.id} hosts=${an.cluster.hosts.length} sim=${an.cluster.min_similarity}-${an.cluster.max_similarity}` : null,
    signals: fp.signals.map((s) => s.text),
    features: { flows: fp.features.flows, flows_after_window: fp.features.flows_after_window, peers: fp.features.distinct_peers,
      blocked: fp.features.blocked_flows, deny_ratio: fp.features.deny_ratio, bytes_sent: fp.features.bytes_sent,
      bytes_rcvd: fp.features.bytes_rcvd, burst: fp.features.max_distinct_peers_per_burst } };
});
const flagged = run.results.filter((r) => r.types.length);
const benignFlagged = flagged.filter((r) => !attackOf.has(r.entity));
const clusters = {};
for (const a of run.anomalies) if (a.cluster) clusters[a.cluster.id] ??= { hosts: a.cluster.hosts, size: a.cluster.size,
  sim: `${a.cluster.min_similarity}-${a.cluster.max_similarity}`, attack_hosts: a.cluster.hosts.filter((h) => attackOf.has(h)).length };
const foundHosts = [...attackOf.keys()].filter((h) => flagged.some((r) => r.entity === h));

console.log(JSON.stringify({
  variant: name,
  baseline: { sessions: base.length, hosts: new Set(base.map((a) => a.entity)).size, edges: sumEdges(base), flows: sumFlows(base),
    blocked_flows: sumBlocked(base), signals_sessions: countSignals(baseFps.map((f) => f.signals.map((s) => s.kind))) },
  tune: { outlier: t.suggested_outlier_threshold, loo_nn: t.loo_nn },
  live: { sessions: live.length, hosts: new Set(live.map((a) => a.entity)).size, edges: sumEdges(live), flows: sumFlows(live),
    blocked_flows: sumBlocked(live), signals_sessions: countSignals(run.results.map((r) => r.signals)) },
  detection: { anomalies: summary.anomalies, outliers: summary.outliers, clusters: summary.clusters, thresholds: run.thresholds,
    attack_hosts_found: foundHosts.length, attack_hosts_found_list: foundHosts.map((h) => `${attackOf.get(h)}:${h}`),
    attack_hosts_missed: [...attackOf.keys()].filter((h) => !foundHosts.includes(h)).map((h) => `${attackOf.get(h)}:${h}`),
    benign_flagged: benignFlagged.length, benign_outlier_only: benignFlagged.filter((r) => !r.types.includes("CLUSTER")).length,
    benign_in_cluster: benignFlagged.filter((r) => r.types.includes("CLUSTER")).length,
    benign_flagged_signals: countSignals(benignFlagged.map((r) => r.signals)) },
  clusters,
  attack_sessions: attackSessions,
  benign_flagged: benignFlagged.map((r) => ({ entity: r.entity, start: hhmm(r.start), types: r.types, nn: Number(r.nn_score.toFixed(4)),
    flows: r.flows, signals: r.signals })),
}, null, 1));
