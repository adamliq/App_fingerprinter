#!/usr/bin/env node
// Small Splunk job runner for the design analysis (one job at a time, <= 1 h of data).
//   node run.mjs <spl-file> <earliest-epoch> <latest-epoch> <out-prefix>
// Writes <out-prefix>.job.json (job status: run time, scan/event/result counts,
// disk usage, per-command performance) and <out-prefix>.results.json (all rows).
// The password is read from the file in SPLUNK_PASSWORD_FILE and never printed.
import https from "node:https";
import { readFileSync, writeFileSync } from "node:fs";

const [splFile, earliest, latest, out] = process.argv.slice(2);
if (!out) { console.error("usage: run.mjs spl earliest latest outprefix"); process.exit(2); }
if (Number(latest) - Number(earliest) > 3600) { console.error("refusing: more than one hour of data"); process.exit(2); }
const pw = readFileSync(process.env.SPLUNK_PASSWORD_FILE, "utf8").trim();
const auth = "Basic " + Buffer.from(`${process.env.SPLUNK_USER || "admin"}:${pw}`).toString("base64");
const agent = new https.Agent({ rejectUnauthorized: false, keepAlive: true });
const base = `${process.env.SPLUNK_URL || "https://localhost:8089"}/servicesNS/${encodeURIComponent(process.env.SPLUNK_USER || "admin")}/search`;

function req(path, { method = "GET", form = null, params = null } = {}) {
  const qs = params ? "?" + new URLSearchParams(params) : "";
  const body = form ? new URLSearchParams(form).toString() : null;
  return new Promise((resolve, reject) => {
    const r = https.request(base + path + qs, { method, agent, headers: { Authorization: auth,
      ...(body ? { "Content-Type": "application/x-www-form-urlencoded", "Content-Length": Buffer.byteLength(body) } : {}) } }, (res) => {
      const c = []; res.on("data", (x) => c.push(x));
      res.on("end", () => { const t = Buffer.concat(c).toString("utf8"); res.statusCode < 300 ? resolve(JSON.parse(t)) : reject(new Error(`${res.statusCode} ${t.slice(0, 500)}`)); });
    });
    r.on("error", reject); if (body) r.write(body); r.end();
  });
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const search = readFileSync(splFile, "utf8").trim();
const t0 = Date.now();
const { sid } = await req("/search/jobs", { method: "POST", form: { search: search.startsWith("|") || search.startsWith("search ") ? search : `search ${search}`,
  earliest_time: earliest, latest_time: latest, output_mode: "json", exec_mode: "normal", ttl: "600" } });
let c;
for (;;) {
  const j = await req(`/search/jobs/${sid}`, { params: { output_mode: "json" } });
  c = j.entry[0].content;
  if (c.isDone || c.isFailed) break;
  await sleep(1000);
}
const wall = (Date.now() - t0) / 1000;
const rows = [];
for (let off = 0; ; off += 50000) {
  const r = await req(`/search/jobs/${sid}/results`, { params: { output_mode: "json", count: "50000", offset: String(off) } });
  rows.push(...(r.results || []));
  if ((r.results || []).length < 50000) break;
}
const perf = Object.fromEntries(Object.entries(c.performance || {}).map(([k, v]) => [k, { s: v.duration_secs, in: v.input_count, out: v.output_count }]));
const job = { sid, wall_s: wall, runDuration: c.runDuration, scanCount: c.scanCount, eventCount: c.eventCount, resultCount: c.resultCount,
  diskUsage: c.diskUsage, isFailed: c.isFailed, isFinalized: c.isFinalized, messages: c.messages, earliest, latest, search, performance: perf };
writeFileSync(`${out}.job.json`, JSON.stringify(job, null, 1));
writeFileSync(`${out}.results.json`, JSON.stringify(rows));
console.log(JSON.stringify({ sid, wall_s: wall, runDuration: c.runDuration, scanCount: c.scanCount, eventCount: c.eventCount, resultCount: c.resultCount,
  diskMB: Math.round(c.diskUsage / 1e5) / 10, failed: c.isFailed, msgs: (c.messages || []).map((m) => m.text || m).slice(0, 3) }));
await req(`/search/jobs/${sid}/control`, { method: "POST", form: { action: "cancel", output_mode: "json" } }).catch(() => {});
