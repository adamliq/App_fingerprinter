// Step-5 extrapolations (pure arithmetic on measured inputs). Every input is listed in raw/projection_inputs.json.
import { readFileSync } from "node:fs";
const P = JSON.parse(readFileSync(process.argv[2], "utf8"));
const h = (s) => s < 5400 ? `${(s / 60).toFixed(0)} min` : `${(s / 3600).toFixed(1)} h`;
const rng = (a, b) => `${h(a)} - ${h(b)}`;
for (const sc of P.scenarios) {
  const N = sc.events, perDay = N / sc.days;
  const [qLo, qHi] = P.us_per_scanned_event_single_instance;          // quiet host .. busy host (measured)
  const [cLo, cHi] = P.us_per_scanned_event_centralised;               // centralised only (SH core)
  const [hLo, hHi] = P.us_per_scanned_event_handoff;                   // map->reduce hand-off (SH side on a cluster)
  const memMB = (n) => P.mem_intercept_mb + P.mem_slope_mb_per_M * n / 1e6;
  const sliceEv = perDay / 4, quotaMB = 2 * P.planner_mb_per_M * sliceEv / 1e6;
  const scanned = N * sc.overlap_recommended, scannedAdmin = N * sc.overlap_admin_default;
  // largest job under the recommended plan: (slice + 45 min) at the busiest rate (peak/avg 1.65) with the planner's sizing
  const biggestJob = Math.min(P.peak_to_avg * (sc.slice_h + 0.75) * 3600 * perDay / 86400, 2 * sliceEv);
  console.log(JSON.stringify({ scenario: sc.name, events: N, days: sc.days, events_per_day: Math.round(perDay),
    i_single_job_unsliced: { time: rng(N * qLo / 1e6, N * qHi / 1e6), peak_dispatch_gb: +(N / 1e6 * P.peak_mb_per_M / 1000).toFixed(1),
      over_admin_10gb_quota: N / 1e6 * P.peak_mb_per_M > 10000, peak_mem_gb_linear_fit: +(memMB(N) / 1000).toFixed(1) },
    i_sliced_recommended: { overlap: sc.overlap_recommended, scanned_M: Math.round(scanned / 1e6), jobs: sc.jobs_recommended, time: rng(scanned * qLo / 1e6, scanned * qHi / 1e6),
      biggest_job_M: Math.round(biggestJob / 1e6), biggest_job_peak_dispatch_gb: +(biggestJob / 1e6 * P.peak_mb_per_M / 1000).toFixed(1), biggest_job_mem_gb: +(memMB(biggestJob) / 1000).toFixed(1) },
    i_sliced_admin_default_4M_per_job: { overlap: sc.overlap_admin_default, time: rng(scannedAdmin * qLo / 1e6, scannedAdmin * qHi / 1e6) },
    ii_distributed_lower_bound_one_sh_core: { unsliced: rng(N * cLo / 1e6, N * cHi / 1e6), sliced_recommended: rng(scanned * cLo / 1e6, scanned * cHi / 1e6),
      sliced_recommended_plus_handoff: rng(scanned * (cLo + hLo) / 1e6, scanned * (cHi + hHi) / 1e6) },
    iii_quota: { recommended_events_per_job: Math.round(sliceEv), recommended_srchDiskQuota_mb: Math.round(quotaMB), overlap: sc.overlap_recommended,
      slice_h: sc.slice_h, exceeds_admin_default_10000mb: quotaMB > 10000 },
  }));
}
