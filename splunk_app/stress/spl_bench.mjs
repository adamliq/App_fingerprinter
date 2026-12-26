#!/usr/bin/env node
// Run the app's edge search against a Splunk instance and measure it, using
// the app's own REST client (paging, warnings) and row assembler.
//
//   SPLUNK_PASSWORD_FILE=... node stress/spl_bench.mjs --base 'index=fortiprint_stress sourcetype=fortigate_traffic' \
//       --earliest 2026-11-02 --latest 2026-11-03 [--user admin] [--mgmt https://localhost:8089] [--rows out.json]
//
// One job (default): prints one JSON line with the events scanned, job run
// time, result rows, sessions, the search process's memory (peak.mem_mb: the
// largest of _introspection's samples, about one per 10 s, so a lower bound
// that can miss a short spike; peak.mem_samples says how many samples there
// were, and with none mem_mb is null), warnings, transfer time (from the poll
// that saw the job done to the last page assembled), the final dispatch size (disk_mb) and the
// largest dispatch size seen while polling (peak_disk_mb; splunkd refreshes it
// only about every 10 s, so a lower bound).
// --source raw|datamodel|tstats [--dm-filter F] [--data-model M.D] [--summaries-only]:
// read through the CIM data model instead of the base search (spl.js).
// --sliced [--slice-events N]: loads the range the way the app does, through
// EngineHost.loadSplunk (time slices sized to the user's disk quota, retried
// smaller when Splunk finalizes one), and prints the per-job figures.
// --source-ips '10.1.2.3, 10.1.5.0/24': only these source IPs (the Data tab's field).
// --session-cap N: the session cap in seconds (default: the app's, 86400; 0 = off).
// The management port's self-signed certificate is accepted for this one
// local connection only (like `curl -k`); point --mgmt only at a test instance.
import https from "node:https";
import { readFileSync, writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { SplunkClient } from "../src/splunk/rest.js";
import { buildEdgesSpl, validateSource, parseHosts, rawHead } from "../src/splunk/spl.js";
import { EdgeRowAssembler, colsToRows } from "../src/splunk/rows.js";
import { makeConfig, validateConfig } from "../src/engine/config.js";
import { EngineHost } from "../src/worker/host.js";

const { values: o } = parseArgs({ options: {
  base: { type: "string", default: "`fortiprint_traffic`" }, earliest: { type: "string" }, latest: { type: "string" },
  mgmt: { type: "string", default: "https://localhost:8089" }, user: { type: "string", default: "admin" },
  app: { type: "string", default: "fortiprint" }, rows: { type: "string" }, "page-size": { type: "string", default: "50000" },
  sliced: { type: "boolean", default: false }, "slice-events": { type: "string" },
  source: { type: "string", default: "raw" }, "dm-filter": { type: "string" }, "data-model": { type: "string" },
  "summaries-only": { type: "boolean", default: false }, "source-ips": { type: "string" }, "session-cap": { type: "string" },
} });
const ips = parseHosts(o["source-ips"] ?? "");
if (ips.errors.length) { console.error(`spl_bench: --source-ips: ${ips.errors.join("; ")}`); process.exit(2); }
const sourceIps = ips.hosts;
const srcOpts = { source: o.source, ...(o["dm-filter"] !== undefined ? { dmFilter: o["dm-filter"] } : {}),
                  ...(o["data-model"] ? { dataModel: o["data-model"] } : {}), dmSummariesOnly: o["summaries-only"] };
{ // a typo would otherwise silently run (and be labelled as) another source
  const errs = validateSource(srcOpts);
  if (errs.length) { console.error(`spl_bench: ${errs.join("; ")}`); process.exit(2); }
}
const password = process.env.SPLUNK_PASSWORD ?? readFileSync(process.env.SPLUNK_PASSWORD_FILE, "utf8").trim();
const agent = new https.Agent({ rejectUnauthorized: false, keepAlive: true });
const auth = "Basic " + Buffer.from(`${o.user}:${password}`).toString("base64");

/** fetch() over node:https for the local management port. */
function fetchImpl(url, { method = "GET", headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = https.request(url, { method, agent, headers: { ...headers, Authorization: auth } }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const text = Buffer.concat(chunks).toString("utf8");
        resolve({ ok: res.statusCode < 300, status: res.statusCode, text: async () => text });
      });
    });
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

const epoch = (s) => (/^\d+(\.\d+)?$/.test(s) ? Number(s) : Date.parse(s.length === 10 ? `${s}T00:00:00Z` : s) / 1000);
const client = new SplunkClient({ splunkdPath: o.mgmt, user: o.user, app: o.app, fetchImpl, pageSize: Number(o["page-size"]) });
const cfgOver = o["session-cap"] !== undefined ? { session_cap: Number(o["session-cap"]) } : {};
const cfg = makeConfig(cfgOver);
{
  const errs = validateConfig(cfg);
  if (errs.length) { console.error(`spl_bench: ${errs.join("; ")}`); process.exit(2); }
}
// as the app does: the raw source narrows to source IPs only when the base search is one search command
const oneSearch = o.source === "raw" && sourceIps.length && !o.sliced ? await client.isOneSearch(rawHead(o.base)).catch(() => null) : null;
const spl = buildEdgesSpl(cfg, { baseSearch: o.base, ...srcOpts, hosts: sourceIps, oneSearch });

async function oneshot(search) {
  const rows = [];
  await client.run(search, { onPage: (page) => rows.push(...colsToRows(page)) });
  return rows;
}

const MEM_NOTE = "largest of about-10-second samples; a lower bound";
/** The job's search-process memory from _introspection: a sampled lower bound, not the exact peak. */
async function peakOf(sid) {
  try {
    const r = await oneshot(`search index=_introspection sourcetype=splunk_resource_usage component=PerProcess data.search_props.sid="${sid}" `
      + `| stats count as n max(data.mem_used) as mem_mb max(data.pct_cpu) as cpu`);
    const n = Number(r?.[0]?.n) || 0;
    if (!n) return { mem_mb: null, pct_cpu: null, mem_samples: 0, mem_note: "no introspection sample of this job (none taken, or not indexed yet): no memory figure" };
    return { mem_mb: Number(r[0].mem_mb), pct_cpu: Number(r[0].cpu), mem_samples: n, mem_note: MEM_NOTE };
  } catch (e) { return { error: e.message }; }
}

if (o.sliced) {
  // the app's own loader: EngineHost.rpc_loadSplunk slices the range and runs one job per slice
  let lastPhase = "";
  const host = new EngineHost((e) => {
    if (e.type === "log") console.error(new Date().toISOString().slice(11, 19), e.message);
    if (e.type === "progress" && e.phase !== lastPhase && !/reading/.test(e.phase)) { lastPhase = e.phase; console.error(new Date().toISOString().slice(11, 19), e.done + "%", e.phase); }
  });
  await host.call("init", { dbName: "splbench" });
  await host.call("setConfig", { cfg: cfgOver, settings: { baseSearch: o.base, ...srcOpts, ...(o["slice-events"] ? { sliceEvents: Number(o["slice-events"]) } : {}) } });
  host.splunk = client;
  const jobs = [], probes = []; // probes: the raw sources' clock-skew check, which is not a slice
  const run = client.run.bind(client);
  const attempts = []; // every job, including the ones Splunk finalized and the loader retried smaller
  client.run = async (spl, opts) => {
    const t = performance.now();
    let disk = 0;
    const onProgress = (p) => { disk = Math.max(disk, Number(p.disk) || 0); opts.onProgress?.(p); };
    try {
      const r = await run(spl, { ...opts, onProgress });
      const job = { sid: r.sid, earliest: opts.earliest, latest: opts.latest, events: Number(r.status.scanCount), run_s: Number(r.status.runDuration),
                    wall_s: Number(((performance.now() - t) / 1000).toFixed(1)), rows: r.results, peak_disk_mb: Number((disk / 1e6).toFixed(1)),
                    finalized: Boolean(r.status.isFinalized) };
      if (/\b(?:sk_lo|fp_cov)\b/.test(spl)) probes.push(job); // clock-skew and summary-coverage probes
      else { jobs.push(job); attempts.push(job); }
      return r;
    } catch (e) {
      if (e.finalized) attempts.push({ earliest: opts.earliest, latest: opts.latest, events: Number(e.job?.scanCount), retried: true,
        wall_s: Number(((performance.now() - t) / 1000).toFixed(1)), peak_disk_mb: Number((Math.max(disk, Number(e.job?.diskUsage) || 0) / 1e6).toFixed(1)) });
      throw e;
    }
  };
  const t = performance.now();
  const ds = await host.call("loadSplunk", { purpose: "baseline", earliest: String(epoch(o.earliest)), latest: String(epoch(o.latest)), sourceIps });
  const wall = (performance.now() - t) / 1000;
  client.run = run; // the look-ups below are not slices
  if (o.rows) writeFileSync(o.rows, JSON.stringify(host.datasets.baseline.aggs));
  console.error("slices done; reading peak memory");
  for (const j of jobs) j.peak = await peakOf(j.sid);
  const memJobs = jobs.filter((j) => j.peak?.mem_samples > 0);
  console.log(JSON.stringify({ mode: "sliced", source: o.source, base: o.base, source_ips: sourceIps, session_cap: cfg.session_cap, earliest: o.earliest, latest: o.latest, wall_s: Number(wall.toFixed(1)),
    jobs: jobs.length, events: jobs.reduce((a, j) => a + j.events, 0), sessions: ds.sessions, hosts: ds.hosts, rows: ds.source.rows,
    max_job_mem_mb: memJobs.length ? Math.max(...memJobs.map((j) => j.peak.mem_mb)) : null,
    mem_note: memJobs.length ? MEM_NOTE : "no introspection sample of any job: no memory figure",
    jobs_without_mem_samples: jobs.length - memJobs.length, max_job_disk_mb: Math.max(...jobs.map((j) => j.peak_disk_mb || 0)),
    retried: attempts.filter((j) => j.retried).length, warnings: ds.source.warnings, per_job: jobs, retries: attempts.filter((j) => j.retried),
    probes }));
  process.exit(0);
}

const t0 = performance.now();
const asm = new EdgeRowAssembler(cfg);
let pages = 0, rowsIn = 0, fetchMs = 0, lastPage = performance.now(), diskPeak = 0;
const keep = o.rows ? [] : null;
const res = await client.run(spl, {
  earliest: String(epoch(o.earliest)), latest: String(epoch(o.latest)),
  // job polls (every 750 ms): the largest dispatch size seen; the transfer is timed from the last
  // poll, the one that saw the job done
  onProgress: (p) => { if (p.state !== "FETCHING") { diskPeak = Math.max(diskPeak, Number(p.disk) || 0); lastPage = performance.now(); } },
  onPage: (page) => {
    const now = performance.now(); fetchMs += now - lastPage;
    const rows = [...colsToRows(page)]; pages++; rowsIn += rows.length;
    asm.addAll(rows); if (keep) keep.push(...rows);
    lastPage = performance.now();
  },
});
const wall = (performance.now() - t0) / 1000;
const job = res.status || {};
const aggs = asm.aggs();
// the search process's memory, sampled by the introspection add-on about every 10 s (a lower bound)
const memPeak = await peakOf(res.sid);
const out = {
  source: o.source, base: o.base, source_ips: sourceIps, session_cap: cfg.session_cap, earliest: o.earliest, latest: o.latest, sid: res.sid,
  events_scanned: Number(job.scanCount ?? job.eventCount ?? NaN), run_s: Number(job.runDuration), wall_s: Number(wall.toFixed(1)),
  result_rows: rowsIn, pages, fetch_and_assemble_s: Number((fetchMs / 1000).toFixed(1)), sessions: aggs.length,
  hosts: new Set(aggs.map((a) => a.entity)).size, warnings: res.warnings, peak: memPeak,
  disk_mb: Number(job.diskUsage ?? 0) / 1e6, peak_disk_mb: Number((Math.max(diskPeak, Number(job.diskUsage) || 0) / 1e6).toFixed(1)),
};
console.log(JSON.stringify(out));
if (keep) writeFileSync(o.rows, JSON.stringify(keep));
