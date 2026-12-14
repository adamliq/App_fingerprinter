#!/usr/bin/env node
// What does time slicing cost under a search disk quota at other volumes?
//
// Replays the app's own slice planner (EngineHost.sliceRange) against a day's
// measured event-rate profile (15-minute counts from Splunk), scaled to each
// volume. Each slice's events are counted over the window it searches; a job
// "fills" the quota at MB_PER_M MB of dispatch disk per million events (the
// top of the measured range) and is then finalized: the planner sees what
// Splunk would report and retries the slice smaller, down to 15 minutes.
//
//   node stress/experiments/quota_sizing.mjs profile.csv [--days 5] [--quota 100] [--slice-events 4000000]
//
// profile.csv: `| tstats count where index=... by _time span=15m` over one day,
// exported as CSV (header, then "time",count lines).
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { EngineHost } from "../../src/worker/host.js";
import { makeConfig } from "../../src/engine/config.js";

const { values: o, positionals } = parseArgs({ allowPositionals: true, options: {
  days: { type: "string", default: "5" }, quota: { type: "string", default: "100" },
  "mb-per-m": { type: "string", default: "46.5" }, "slice-events": { type: "string", default: "4000000" }, volumes: { type: "string", default: "2,4,5.44,6,8,10,15,20,25,30,40,50" },
} });
const counts = readFileSync(positionals[0], "utf8").trim().split("\n").slice(1).map((l) => Number(l.split(",").pop()));
if (counts.length !== 96) throw new Error(`expected 96 quarter-hour counts, got ${counts.length}`);
const dayTotal = counts.reduce((a, b) => a + b, 0);
const Q = 900, DAYS = Number(o.days), QUOTA = Number(o.quota), MB_PER_M = Number(o["mb-per-m"]);

/** events in [t0, t1) at `perDay` events a day, uniform within each quarter hour */
function eventsIn(t0, t1, perDay, E) {
  let n = 0;
  for (let q = Math.floor((t0 - E) / Q); q * Q + E < t1; q++) {
    const qs = E + q * Q, lo = Math.max(t0, qs), hi = Math.min(t1, qs + Q);
    if (hi > lo) n += counts[((q % 96) + 96) % 96] * (perDay / dayTotal) * (hi - lo) / Q;
  }
  return n;
}

function simulate(perDay) {
  const host = new EngineHost(() => {});
  host.cfg = makeConfig(); host.settings = { sliceEvents: Number(o["slice-events"]) }; // default idle_gap / window
  const E = 1_800_000_000 - (1_800_000_000 % 86400), L = E + DAYS * 86400;
  const capEvents = QUOTA / MB_PER_M * 1e6;
  let jobs = 0, scanned = 0, retries = 0, partial = 0;
  const lens = {};
  for (const s of host.sliceRange([E, L], { quotaMB: QUOTA })) {
    jobs++;
    const n = eventsIn(Number(s.earliest), Number(s.latest), perDay, E);
    if (n > capEvents) {
      scanned += capEvents;
      if (s.canSplit) { retries++; s.retry({ scanCount: Math.round(capEvents) }); continue; }
      partial++; // a 15-minute slice that still does not fit: accepted with Splunk's warning
    } else scanned += n;
    const h = (s.starts[1] - s.starts[0]) / 3600;
    lens[h] = (lens[h] || 0) + 1;
    s.done({ status: { scanCount: Math.round(Math.min(n, capEvents)) } });
  }
  const inRange = perDay * DAYS;
  const busy = Object.entries(lens).sort((a, b) => b[1] - a[1])[0][0];
  return { per_day_M: perDay / 1e6, jobs, retries, partial_slices: partial, scanned_ratio: Number((scanned / inRange).toFixed(2)),
           commonest_slice_h: Number(busy), shortest_slice_h: Math.min(...Object.keys(lens).map(Number)) };
}

console.log(JSON.stringify({ profile_peak_to_avg: Number((Math.max(...counts) / (dayTotal / 96)).toFixed(2)), days: DAYS, quota_mb: QUOTA, mb_per_m: MB_PER_M, slice_events: Number(o["slice-events"]) }));
for (const v of o.volumes.split(",").map(Number)) console.log(JSON.stringify(simulate(v * 1e6)));
