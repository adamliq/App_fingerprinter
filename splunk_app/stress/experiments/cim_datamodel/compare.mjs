#!/usr/bin/env node
// Summarise measure/<variant>/analysis.json (+ engine.json, filter.log, run.log) into one table.
//   node compare.mjs MEASURE_DIR V0 V0i V1 V2 V3 V4 V5 > summary.txt
import { readFileSync, existsSync } from "node:fs";
const [dir, ...names] = process.argv.slice(2);
const rd = (f) => (existsSync(f) ? readFileSync(f, "utf8") : null);
const A = {};
for (const n of names) {
  const a = rd(`${dir}/${n}/analysis.json`); if (!a) continue;
  A[n] = JSON.parse(a);
  const e = rd(`${dir}/${n}/engine.json`); A[n].engine = e ? JSON.parse(e) : null;
}
const ref = A[names[0]];
const pad = (s, w) => String(s).padEnd(w);
const rows = [["variant", "base_sess", "base_edges", "base_flows", "live_sess", "live_edges", "live_flows", "live_blocked", "outlier_thr",
  "anomalies", "attack_found", "benign_flagged(out/clu)", "clusters", "botnet_cluster", "eb_anoms", "eb_thr"]];
for (const [n, a] of Object.entries(A)) {
  const d = a.detection;
  const botnet = Object.values(a.clusters).filter((c) => c.attack_hosts > 0).map((c) => `${c.attack_hosts}/${c.hosts.length} sim ${c.sim}`).join("; ") || "no";
  rows.push([n, a.baseline.sessions, a.baseline.edges, a.baseline.flows, a.live.sessions, a.live.edges, a.live.flows, a.live.blocked_flows,
    a.tune.outlier, d.anomalies, `${d.attack_hosts_found}/7`, `${d.benign_flagged} (${d.benign_outlier_only}/${d.benign_in_cluster})`,
    d.clusters, botnet, a.engine?.detection?.anomalies ?? "-", a.engine?.detection?.thresholds?.outlier ?? "-"]);
}
const w = rows[0].map((_, i) => Math.max(...rows.map((r) => String(r[i]).length)) + 1);
console.log(rows.map((r) => r.map((c, i) => pad(c, w[i])).join("")).join("\n"));

console.log("\n# missed attack hosts");
for (const [n, a] of Object.entries(A)) console.log(`${n}: ${a.detection.attack_hosts_missed.join(", ") || "none"}`);

console.log("\n# live sessions per signal (delta vs first variant)");
const kinds = [...new Set(Object.values(A).flatMap((a) => Object.keys(a.live.signals_sessions)))].sort();
console.log(pad("signal", 24) + Object.keys(A).map((n) => pad(n, 14)).join(""));
for (const k of kinds) console.log(pad(k, 24) + Object.values(A).map((a) => {
  const v = a.live.signals_sessions[k] || 0, r = ref.live.signals_sessions[k] || 0;
  return pad(a === ref ? v : `${v} (${v - r >= 0 ? "+" : ""}${v - r})`, 14);
}).join(""));
console.log("\n# baseline sessions per signal (delta vs first variant)");
const bk = [...new Set(Object.values(A).flatMap((a) => Object.keys(a.baseline.signals_sessions)))].sort();
for (const k of bk) console.log(pad(k, 24) + Object.values(A).map((a) => {
  const v = a.baseline.signals_sessions[k] || 0, r = ref.baseline.signals_sessions[k] || 0;
  return pad(a === ref ? v : `${v} (${v - r >= 0 ? "+" : ""}${v - r})`, 14);
}).join(""));
console.log("\n# benign flagged sessions by signal");
for (const [n, a] of Object.entries(A)) console.log(`${n}: ${JSON.stringify(a.detection.benign_flagged_signals)}`);

console.log("\n# attack sessions (first 15 min windows) per variant");
for (const [n, a] of Object.entries(A)) {
  console.log(`-- ${n}`);
  for (const s of a.attack_sessions) console.log(`  ${pad(s.attack, 8)}${pad(s.entity, 12)}${pad(s.start, 9)}${pad(s.types.join("+") || "-", 16)}nn=${pad(s.nn, 7)}`
    + ` flows=${pad(s.features.flows, 4)} blk=${pad(s.features.blocked, 3)} sent=${pad(s.features.bytes_sent, 11)} | ${s.signals.map((x) => x.split(":")[0]).join("; ")}`);
}
console.log("\n# runtime (run.log) and filter counters");
for (const n of Object.keys(A)) {
  const log = rd(`${dir}/${n}/run.log`) || "";
  const walls = [...log.matchAll(/day (\d+) rc=0 wall=([\d.]+)s/g)].map((m) => `${m[1]}:${m[2]}s`);
  const eng = [...log.matchAll(/engine_bench .* wall=([\d.]+)s/g)].map((m) => m[1]).pop();
  console.log(`${n}: days ${walls.join(" ")} | engine_bench ${eng ?? "-"}s | detect ${A[n].engine?.stages?.detect?.s ?? "-"}s`);
}
