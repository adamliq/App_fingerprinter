# Scalability stress test

This folder holds the stress test for FortiPrint for Splunk at millions of firewall events a
day. It covers the three places the work happens:

1. the SPL search in Splunk, which is the only server-side part;
2. the in-browser engine and vector database;
3. the UI in a real browser.

The raw results are in [`results/`](results/). The scripts that produced them are in this
folder and in [`experiments/`](experiments/).

**Which version was measured.** Unless a section says otherwise, the figures here were
measured with FortiPrint 0.3.0 or earlier, before the session cap and the 0.4.0 fingerprint.
Version 0.4.0 starts a session at midnight UTC for every source IP that never goes 30 minutes
quiet (*Session cap*, default 24 hours), so session and row counts, slice look-backs near midnight,
detection times and flag rates differ from the figures below until they are measured again.
[Session cap near midnight UTC](#session-cap-near-midnight-utc-040) describes what 0.4.0
changes in slicing; its figures are computed and simulated, not measured in Splunk.

## Summary

The test used a single 4-vCPU Splunk 10.6 instance. The data was 2,500 hosts producing
5.4 million events a day: a 5-day baseline of 27 million events plus one live day with planted
attacks.

| | Result |
|---|---|
| Splunk search | About 20 µs per event on one search-head core; a 5.4M-event day takes about 2 minutes. Memory was about 1.0–1.35 GB up to 16M events in a job (repeat runs vary), and 1.6 GB at 32.7M. |
| Several hundred million events | A sliced batch load of hours, not an interactive one, and not at that volume per day without precomputed edge rows ([section 6](#6-hundreds-of-millions-of-events)). |
| Reading through the CIM `Network_Traffic` data model | The model captures FortiGate traffic (with the Fortinet add-on), but it adds statistics and start logs as flows and maps `ip-conn` to allowed. Version 0.2.0 can read it, as events or from accelerated summaries (`tstats`), and keeps raw events as the default. On the live day, `tstats` found all 7 attack hosts with 12–13 benign flags (raw events: 11) but took 247 s against 194 s; it is not faster, because FortiPrint needs a row per connection ([section 7](#7-reading-through-the-cim-network_traffic-data-model)). |
| Loading only some source IPs (0.3.0) | On the 5.4M-event stress day (127 s in full, raw events): one host in 4.2 s, a /24 in 16.2 s, with the same edges as the full load. The data model's `datamodel` source cannot be narrowed (62 s for one host) ([section 8](#8-loading-only-some-source-ips)). |
| 5-day baseline through the real UI | 565 s across 10 time-sliced searches (28.9M events scanned for 27.3M in range). Building and saving to IndexedDB took 3.3 s, 24 MB. |
| Live day through the real UI | 132 s in Splunk, then 3.1 s to detect and save. |
| Interactive views | All under 1.5 s, except UMAP at 8 s. Reload from IndexedDB takes 1 s. The renderer peaked at 641 MB. |
| Default Splunk `user` role (100 MB search disk quota) | One unsliced 2-day search was **cut short silently**: 7.6M of 10.9M events. Sliced loading is complete and identical to the admin run, but scans about 1.45× the events. |
| Detection on the live day | **Before the fixes:** 400 of 3,351 benign sessions flagged (12%). **After:** 8–11 (0.3%), with all 7 attack hosts found and the botnet labelled CLUSTER. |
| 20,000 hosts, 12M events a day (engine only) | A 5-day baseline of 212,000 sessions builds in 22 s. Detecting a 42,500-session day takes 165 s, which grows with live × baseline sessions. Peak heap 1.7 GB. All 7 attack hosts found, with 0.21–0.31% of sessions flagged ([section 4](#4-a-20000-host-fleet-engine-only)). |

The test found six problems, all now fixed. Every one depended on scale:

1. **Disk quota.** At the default `user` role's 100 MB quota, Splunk *finalizes* (stops) a big
   search, and the app read the partial results as if they were complete. The app now slices
   long ranges into several jobs. It sizes the slices from the user's quota, and if Splunk still
   finalizes a slice, it retries that slice smaller instead of accepting partial data.
2. **Baseline calibration.** The baseline was fingerprinted against each host's *final*
   history, so it never contained "first time" behaviour, while live sessions did. Ordinary
   novelty, which is common across 2,000 hosts, then looked like an outlier. Baselines are now
   fingerprinted in time order, the same way live sessions are.
3. **Coincidental clusters.** Among thousands of workstations, a few always do the same mildly
   new thing on the same day. A cluster now also needs its members to have no near-exact match
   in the baseline (`cluster_max_nn`).
4. **Cluster threshold tuning.** The auto-tuned cluster threshold always landed on its 0.995
   cap and then missed real clusters. The cluster threshold is no longer auto-tuned.
5. **Embedding map sampling.** With large live sets, the map's even sample could leave out
   flagged sessions. Every flagged session is now drawn.
6. **Slice planning at 19–30M events a day.** After one finalized slice, every later slice
   dropped to 15 minutes, which scanned about 4× the events. Short slices are now sized to the
   quota itself, giving 2.0–2.5× at 19–25M a day. The fix also closed a loop: a finalized last
   slice of 15–25 minutes was "split" back into the same slice and retried for ever.

An adversarial review of these fixes found two more ways slicing could lose sessions, also
fixed:

7. **Whole-session mode.** With *session window* set to 0 (score whole sessions), a session
   can run past any slice's lookahead, so slices would cut sessions short. Such ranges now run
   as one job.
8. **`_time` and `eventtime` disagree.** Splunk picks events by `_time`, but the app builds
   sessions on the FortiGate's `eventtime`. If an input's time zone setting puts them hours
   apart, events near a slice's edges would be missed. The app now measures the difference on
   the latest 50,000 events in the range, widens each slice's `_time` range by it, and then
   cuts exactly on `eventtime`. It warns when the difference is over a minute.

A baseline built before fix 2 keeps flagging too much. The app and the `fortiprint` CLI now
mark baselines built in time order and warn about older ones, asking for a rebuild.

## Test set-up

* **Machine:** 4 vCPU, 15 GB RAM.
* **Splunk:** Splunk Enterprise 10.6.2 in Docker. One instance is both search head and
  indexer, with default limits.
* **Browser:** headless Chromium driven by Playwright.
* **Data:** [`gen.mjs`](gen.mjs) generates FortiGate forward-traffic logs in key=value form,
  about 406 bytes a line. There are 2,500 hosts:
  * 1,875 workstations, with a logon burst, office hours, an optional lunch break, and some
    left on overnight;
  * 375 servers;
  * 250 IoT devices.

  Each host keeps its own peers and schedule from day to day. About 5% extra lines are FortiOS
  noise that the app must skip: interim (`logid 20`) and session-start logs.
* **Volume:** 6 days of about 5.45M lines each, 32.7M events in total, indexed into
  `fortiprint_stress`. Each day is about 2.2 GB raw and 0.93 GB in the index.
* **Live day (2026-11-07):** four planted attacks on 7 hosts, listed in
  [`results/truth_2026-11-07.json`](results/truth_2026-11-07.json):
  * lateral movement from one workstation at 02:41;
  * a 4-host botnet at 03:00;
  * a workstation doing admin work at 14:00;
  * an exfiltration at 09:00.

To rerun (the Splunk password is read from a file; the scripts never print it):

```sh
node stress/gen.mjs --day 2026-11-02 --hosts 2500 --events 5000000 --out d1.log.gz        # x5 days
node stress/gen.mjs --day 2026-11-07 --hosts 2500 --events 5000000 --attacks --truth truth.json --out live.log.gz
# index the files into fortiprint_stress (sourcetype fortigate_traffic), then:
SPLUNK_PASSWORD_FILE=pw node stress/spl_bench.mjs --base 'index=fortiprint_stress sourcetype=fortigate_traffic' \
    --earliest 2026-11-02 --latest 2026-11-04                                  # one search job
SPLUNK_PASSWORD_FILE=pw node stress/spl_bench.mjs --sliced --base '...' --earliest 2026-11-02 --latest 2026-11-07 \
    --rows aggs_baseline5.json                                                 # what the app does
SPLUNK_PASSWORD_FILE=pw node stress/spl_bench.mjs --sliced --base '...' --earliest 2026-11-07 --latest 2026-11-08 \
    --rows aggs_live.json                                                      # the live day
node stress/engine_bench.mjs --baseline aggs_baseline5.json --live aggs_live.json --truth truth.json --tune
BASE=http://localhost:8000 SPLUNK_PASSWORD_FILE=pw INDEX_SEARCH='index=fortiprint_stress sourcetype=fortigate_traffic' \
    BASELINE=2026-11-02/2026-11-07 LIVE=2026-11-07/2026-11-08 APPLY_TUNE=1 node stress/ui_bench.cjs
```

## 1. The Splunk search

### One job

The edge search ([`src/splunk/spl.js`](../src/splunk/spl.js)) has two parts:

* **A streaming part:** search, `eval`, `where`, `rex`, `fields`.
* **A time-ordered part:** `sort 0 t`, then the `streamstats` that cut sessions, then the
  `stats` per edge.

| Range | Events scanned | Job run time | Result rows | Sessions | Peak search memory | Final dispatch size |
|---|---|---|---|---|---|---|
| 1 day | 5.46M | 113 s | 51,377 | 3,755 | 1.01 GB | 77 MB |
| 2 days | 10.9M | 225 s | 99,277 | 7,163 | 1.07 GB | 163 MB |
| 3 days | 16.4M | 331 s | 146,652 | 10,483 | 1.22 GB | 282 MB |

The 2- and 3-day rows are in [`results/single_job_2d_3d.jsonl`](results/single_job_2d_3d.jsonl).

* **Run time is linear at about 20 µs an event.** On a single instance, every command runs on
  one search-head core. A day's search takes about 2 minutes at 5M events a day. Extrapolated,
  one job would take about 17 minutes at 50M. Sliced loading also scans the overlap described
  below: at 50M a day that is about 23 minutes with the recommended settings and about
  30 minutes with the defaults.
* **Memory grows slowly,** because `sort` spills to disk: about 1.0–1.35 GB up to 16M events
  (repeat runs vary), and 1.6 GB for a 32.7M-event job ([section 6](#6-hundreds-of-millions-of-events)).
* **The browser receives little.** Reading and reassembling 51,000 rows takes under half a
  second.

The job's per-command profile for one day (5.46M events) showed where the time goes:

| Component | Time |
|---|---|
| Reading events (search, field extraction, raw data) | about 27 s |
| `eval` | 19 s |
| `sort` | 18–20 s |
| `streamstats` | 11 s |
| `rex` | 6 s (9 s before the SPL was reworked) |
| Everything else | the rest |

The SPL was reworked to merge passes, giving the same rows. The remaining `eval` cost is in
the expressions themselves, not the number of passes.

On a distributed deployment the streaming part runs on the indexers in parallel. Only `sort`
and later run on the search head.

### Time slicing

A long range is cut into slices of session *start* times, and each slice is searched as its
own job. A slice `[a, b)` is searched over `[a − 30 min, b + 15 min]`:

* the 30-minute lookback (`idle_gap`) tells a real session start from activity that continues
  from before `a`;
* the 15-minute lookahead (`window`) completes the sessions that start just before `b`.

The SPL then keeps only the sessions with `a ≤ start < b`. A slice therefore returns exactly
what a single search returns for those sessions. The one exception is the count of flows
after the window, which stops at the end of the slice's search (`b + 15 min`). Since 0.4.0
that count feeds the evidence quality, so the app marks a session that may go on past that
end (`truncated_open`, from the session's last flow `s_last`), and its evidence is rated
limited.

Since 0.4.0, with the session cap, a slice that contains midnight UTC, or starts less than 30
minutes after it, reads from 45 minutes before midnight at the latest, which is up to 75
minutes before its own start (`lookFrom` in [`host.js`](../src/worker/host.js)), so that the
sessions the cap starts at midnight come out as in a single search
([below](#session-cap-near-midnight-utc-040)).

Slices are sized from the busiest event rate seen so far, aiming at *Settings → Events per
Splunk search job* (default 4M). They use 1.5× headroom until a full day has been seen and
1.25× after that.

Through the real UI, the 5-day baseline ran as **10 jobs: 28.9M events scanned for 27.3M in
range (6% overlap), 565 s.** The rows, 242,125 edge rows for 17,232 sessions, were identical to
the Node benchmark's.

### Search disk quota (the default `user` role)

Splunk limits the dispatch disk a user's jobs may hold (`srchDiskQuota`):

| Role | `srchDiskQuota` |
|---|---|
| `user` | 100 MB |
| `power` | 500 MB |
| `admin` | 10,000 MB |

When a job fills the quota, splunkd **finalizes** it: it stops reading events and returns what
it has, with a warning. Measured as a `user`-role account:

| | Jobs | Events scanned | Sessions | Rows | Result |
|---|---|---|---|---|---|
| One 2-day job | 1 | 7.59M of 10.9M | 6,616 | 91,611 | Finalized, **partial** ([`quota_unsliced.json`](results/quota_unsliced.json)) |
| Sliced, before the fix | 6 | 11.8M | 7,163 | 99,277 | 3 of 6 slices finalized and accepted ([`quota_sliced_before_fix.json`](results/quota_sliced_before_fix.json)) |
| Sliced, quota-aware, whole-hour slices | 40 | 17.8M | 7,163 | 99,277 | **Complete**: no finalized slices, peak 62 MB ([`quota_sliced.json`](results/quota_sliced.json)) |
| Sliced, quota-aware, quarter-hour slices (current) | 29 | 15.8M | 7,163 | 99,277 | **Complete**: no finalized slices, peak 56 MB, 321 s ([`quota_sliced_quarter_hours.json`](results/quota_sliced_quarter_hours.json)) |

The finalized slices before the fix happened to be complete. Splunk hit the limit after the
last event had been read, during the sort. Nothing guarantees that, and the one-job case shows
the opposite. The fix:

* **Quota-aware sizing.** The app reads the user's quota from their roles and the roles those
  import (`authentication/current-context` and `authorization/roles`, both readable by a
  `user`). It aims each job at half the quota, assuming 45 MB of peak dispatch disk per
  million events. When that would allow less than an hour of session starts, it uses the whole
  quota instead (see below). 45 MB is near the top of the measured range: jobs of 500,000 events or more peaked
  at 32–46 MB per million (48 jobs over three runs, for example
  [`quota_sliced_hourly_2_5x_headroom.json`](results/quota_sliced_hourly_2_5x_headroom.json)),
  and smaller jobs at 10–26 MB. The sort spill files make the peak about three times the final
  size.
* **Retry instead of partial data.** A job that is finalized anyway is cancelled before any of
  its rows are read. The slice is retried at most half as long, sized to what the finalized
  job had scanned. Only a 15-minute slice that still cannot fit is accepted with its warning.

The cost is overlap. Under a 100 MB quota the app aims a job at about 1.1M events. The first
slices are sized before the busiest hours have been seen and can overshoot: the largest
scanned 1.42M events and peaked at 56 MB. This data peaks at about 100 events a second,
measured over each job's window; the daily average is 63. Every slice also searches 45 extra
minutes for lookback and lookahead. With slices rounded to whole hours, that gave 1-hour
slices and 17.8M events scanned for 10.9M (1.6×). Slices are now sized in quarter hours. The
first three, sized from the quieter night-time rate, were 1, 6.25 and 4 hours. After that the
planner used 1.25-hour slices for the rest of the first day, and 1.5-hour slices once it had
seen a full day and dropped its headroom from 1.5× to 1.25×. In all, **15.8M events were
scanned for 10.9M (1.45×)**, in 29 jobs and 321 s, about 2.7 minutes a day. As `admin` a day
takes about 2 minutes.

### How the cost grows with volume

[`experiments/quota_sizing.mjs`](experiments/quota_sizing.mjs) replays the app's own slice
planner against this data's measured 15-minute event counts
([`event_profile_15m.csv`](results/event_profile_15m.csv)), scaled to other volumes. It counts
the events each job would scan, and treats a job as finalized once it would pass 46.5 MB per
million events, the top of the measured range. It reproduces the measured run: for the 2-day
range above it gives 30 jobs and 1.47×, against 29 jobs and 1.45× measured. For a 5-day range
([`quota_sizing_sim.txt`](results/quota_sizing_sim.txt)):

| Events a day | Under 100 MB (`user`) | Under 500 MB (`power`) |
|---|---|---|
| 2M | 1.09× (slices of about 8 hours) | 1.02× |
| 5.4M | 1.49× (1.5 hours) | 1.07× (10.5 hours) |
| 10M | 1.73× (1 hour) | 1.18× (4 hours) |
| 20M | 2.04× (45 minutes) | 1.49× (1.5 hours) |
| 25M | 2.52× (30 minutes) | 1.72× (1 hour) |
| 30M | 3.95× (15 minutes) | 1.72× |
| 35M and more | Some 15-minute slices still do not fit: 130 of 457 jobs at 35M a day. They are accepted with Splunk's "finalized" warning, which the app shows, because they cannot be split further. | 1.75× at 50M |

The simulation also found a weakness in the planner, now fixed. After one finalized slice,
every later slice dropped to 15 minutes, so at 19–25M events a day under 100 MB, loading
scanned 3.9× the events. Below an hour, the planner now takes the longest slice that still fits
under the quota itself, instead of under half of it, which gives 2.0–2.5× at those volumes.

**Recommendation.** Overlap stops mattering at slices of about 2 hours. That needs a job to
hold about a quarter of a day's events:

* set *Settings → Events per Splunk search job* to about a quarter of the daily volume;
* give the analysts who run FortiPrint a role with about 90 MB of `srchDiskQuota` per million
  of that, which is about 225 MB per 10M events a day.

Simulated at 10M, 20M and 50M events a day, this gives 2-hour slices and 1.36× the events
scanned. With the default 4M events per job, 50M a day runs in 1-hour slices and 1.75×, even
as `admin`. Allow more if your busiest quarter hour is sharper than this data's 1.65× the daily
average.

### Session cap near midnight UTC (0.4.0)

With the session cap (default 24 hours), a source IP that never goes 30 minutes quiet starts a
new session at its first flow after midnight UTC, if its activity began at least `window`
(15 minutes) before midnight. A slice must see where that activity began, so slices near
midnight read further back (`lookFrom` in [`host.js`](../src/worker/host.js)):

* a slice that contains midnight reads from 45 minutes (`window` + `idle_gap`) before
  midnight at the latest;
* a slice that starts less than 30 minutes after midnight also reads from 45 minutes before
  midnight, that is up to 75 minutes before its own start;
* the planner sizes each slice with its look-back, and ends a slice on midnight when midnight
  falls in its last 30 minutes, so that the next slice starts there and needs only 45 minutes.

Slices are whole quarter hours, so however a range is cut, the slice that holds the session
starts from 00:15 to 00:30 reads at least 90 minutes of events (60 minutes without the cap).
Under the default `user` quota (100 MB, planned at 45 MB per million events, so about 2.22M
events per job) that lowers the event rate around midnight UTC at which a load is still
complete:

| Source | Without the cap | With the 24-hour cap |
|---|---|---|
| Raw or data-model events | 617 events/s | about 411 events/s |
| Accelerated summaries (`tstats`) | 570 events/s | about 390 events/s |

Above that, the slice at midnight is finalized at its 15-minute minimum and read partially,
with Splunk's incomplete-results warning. The quota needed is about 0.243 MB per event per
second around midnight UTC with raw events, and 0.257 MB with `tstats`. Midnight UTC is 08:00
to 10:00 local time in UTC+8 to UTC+10, a morning peak there.

The slice planner was simulated with the 24-hour cap and a 100 MB quota (`test/host.test.mjs`,
tests t7c and t9c; simulations, not Splunk runs):

* **Raw events, 400 events/s, one day from 08:00 UTC:** one finalized attempt
  ([08:00, 09:00)), then none over the quota. The slices are 45 minutes long except
  [08:00, 08:30) (the retry), [23:30, 00:00) (ended on midnight) and [00:00, 00:30), which
  reads 45 minutes before midnight. No job reads more than 2.22M events.
* **`tstats`, 350 events/s, two days from midnight:** one finalized attempt ([00:00, 01:00)).
  The accepted first slice, [00:00, 00:30), reads from 45 minutes before midnight; the slice
  over the second midnight is [23:45, 00:30), with a 30-minute look-back. Every later job
  reads at most 3.2 times its slice, and none is over the quota.
* At 400 events/s (`tstats`) or 450 events/s (raw) from midnight, the 15-minute slice
  [00:15, 00:30) cannot fit (its job reads 6 times its length, 6.33 with `tstats`): it is
  finalized and read partially, with the warning.

Not yet measured in Splunk.

## 2. The in-browser engine

[`engine_bench.mjs`](engine_bench.mjs) times the same `EngineHost` that runs in the Web Worker,
in Node, with the in-memory storage backend. The input is the 5-day baseline and the live day
as loaded from Splunk ([`results/engine_tuned.json`](results/engine_tuned.json)):

| Stage | Time | Heap after |
|---|---|---|
| Baseline build: 17,232 sessions, 242,125 edges → 2048-d sparse vectors | 2.1 s | 209 MB |
| Auto-tune: 3,447 leave-one-out queries | 1.2 s | 127 MB |
| Detect: 3,363 live sessions, nearest neighbours, own-history and cluster hunt | 1.5 s | 177 MB |
| Session detail / top-10 query | 1.2 ms / 0.3 ms | |
| Graph of every session (capped at 2,500), force layout | 5.0 s | 421 MB |
| Embedding map, PCA / UMAP (an even sample of up to 4,000 baseline points, 3,447 here, plus the live day) | 0.3 s / 11.4 s | 587 MB |
| Export / import the `.fpvdb` bundle (25 MB) | 0.3 s / 0.2 s | |

The vector store holds 17,232 vectors with an average of 33 non-zero dimensions each: 3.7 MB,
against 141 MB as dense float32.

The real UI matched this ([`results/ui_bench.json`](results/ui_bench.json)):

| Step | Time |
|---|---|
| Build and save to IndexedDB (24 MB) | 3.3 s |
| Auto-tune | 1.8 s |
| Detect and save | 3.1 s |
| Graph view | 1.3 s |
| Embedding map, PCA / UMAP | 0.5 s / 7.9 s |
| Vector query | 0.8 ms |
| Reload and restore from IndexedDB | 1 s |

IndexedDB used 32 MB after the run, and the renderer peaked at 641 MB.

Two memory fixes came out of this:

* Live vectors are built sparse directly (`embedSparse`), instead of a dense 8 KB copy per
  session.
* The nearest-neighbour and own-history searches share one scan (`searchWithOwn`).

## 3. Detection quality at scale

Scale changes what the detector sees. With 2,500 hosts, one day holds thousands of harmless
"first times". Measured on the live day, with the auto-tuned outlier threshold unless noted:

| | Benign sessions flagged | Attack hosts found | Botnet as CLUSTER |
|---|---|---|---|
| Before ([`engine_before_fix.json`](results/engine_before_fix.json)) | 400 of 3,351 (11.9%): 351 OUTLIER, 49 OUTLIER + CLUSTER | 7 / 7 | no (outliers only) |
| Time-ordered baseline only | 54 (1.6%): 5 OUTLIER, 49 CLUSTER | 7 / 7 | no |
| Plus `cluster_max_nn`, no cluster tuning ([`engine_tuned.json`](results/engine_tuned.json)) | **11** (5 OUTLIER, 6 CLUSTER) | 7 / 7 | yes |
| Same, default thresholds 0.90 / 0.97 ([`engine_default.json`](results/engine_default.json)) | **8** (2 OUTLIER, 6 CLUSTER) | 7 / 7 | yes |

### Why 12% were flagged

All 400 benign flagged sessions were workstations, mostly at 07:00–09:00 and 13:00
([`anomalies_before_fix.jsonl`](results/anomalies_before_fix.jsonl), 408 lines including the
attack sessions). Their signals were
`novel_service` (a first print job on 9100/tcp, a first database port) and
`novel_internal_peer`.

The baseline had been fingerprinted against each host's *final* history. A baseline session
therefore never carried a novelty token, and every live session with one had no neighbour.
Fingerprinting the baseline in time order, each session against the history *before* it,
matches how live sessions are scored. It moves the bulk of benign scores from 0.56–0.88 up to
0.94–0.98 at the 0.5–10th percentiles.

It also improves the ranking. Each planted attack session now scores below every one of the
3,351 benign sessions. Before, 160 benign sessions scored below the exfiltration and 11 below
the admin session
([`rank_final_vs_time_ordered.txt`](results/rank_final_vs_time_ordered.txt),
[`experiments/rank_baseline_modes.mjs`](experiments/rank_baseline_modes.mjs)).

### Why clusters needed another rule

Once outliers were calibrated, 49 sessions were flagged as clusters. They were 14 groups of 3–6
workstations whose 15-minute logon sessions were near-identical and carried a mild novelty
signal. Their nearest baseline neighbour scored 0.991–0.999, meaning other hosts had already
done exactly this in the baseline.

The new rule, `cluster_max_nn` (0.98), requires every cluster member to have no near-exact
baseline match. That cut benign cluster flags from 245 at the default threshold (0.97) to 6.
The botnet's sessions score 0.75–0.78 against the baseline, so they are unaffected
([`cluster_rules.txt`](results/cluster_rules.txt),
[`experiments/cluster_rules.mjs`](experiments/cluster_rules.mjs)). The experiment also tried a
time window between members; that rule was not adopted, because it would miss staggered
campaigns.

The cluster threshold is no longer auto-tuned. The old rule (99.5th percentile of cross-host
similarity + 0.01, capped at 0.995) landed on the cap on both the demo and this data. The
botnet's pairwise similarity is 0.985–0.996 here and 0.988–1.0 on the demo, so the capped
threshold split it into pairs below the 3-host minimum.

### Limits that remain

* **Only the first 15 minutes are scored.** An attack that starts more than 15 minutes into
  an existing session is not in the window. This is a property of the PLoB design.
  * In an early run of the generator, a night-time update check at 02:19 opened a session, and
    the 02:41 lateral movement fell outside it and was missed.
  * The `flows_after_window` count shows that later activity exists, but it is not scored.
* **Quiet devices form no sessions.** IoT devices with a few beacons an hour never reach
  `min_flows` (5) in 15 minutes.
* **The baseline needs history.** Hosts with fewer than `min_history` (3) sessions are marked
  `new_host`, not judged on novelty against their own history (rare external peers still are). This data averages 1.5 sessions per host a day, so that
  covers about the first 2 days of a host's baseline.

## 4. A 20,000-host fleet (engine only)

A single test Splunk instance cannot index 72M events in reasonable time, so this run skips
Splunk. [`gen.mjs`](gen.mjs) generated 20,000 hosts (15,000 workstations, 3,000 servers,
2,000 IoT devices) at about 12M lines a day. [`sessionize_logs.mjs`](sessionize_logs.mjs)
turned each day into the same session rows the SPL returns, using the engine's own parser and
sessionizer: about 42,500 sessions from 17,400 hosts a day
([`sessionize_20k_hosts.log`](results/sessionize_20k_hosts.log)). The baseline was 5 days
(2026-11-02 to 11-06) and the live day 2026-11-07, with the same four planted attacks
([`truth_20k_hosts_2026-11-07.json`](results/truth_20k_hosts_2026-11-07.json)). Results are in
[`engine_20k_hosts.json`](results/engine_20k_hosts.json):

| Stage | Time | Heap after |
|---|---|---|
| Read the baseline: 212,063 sessions from 18,230 hosts, 1.81M edge rows | 2.8 s | 538 MB |
| Baseline build (fingerprint in time order, embed, index) | 22.4 s | 1.0 GB |
| Auto-tune: 3,030 leave-one-out queries | 11.2 s | 1.0 GB |
| Detect: 42,549 live sessions from 17,464 hosts | **165 s** (161 s of it nearest-neighbour search) | 1.4 GB |
| Session detail / top-10 query | 7.2 ms / 2.4 ms | |
| Graph of the anomalies / of every session (capped at 2,500: 8,266 nodes, 28,921 edges) | 1.2 s / 4.8 s | 1.5 GB |
| Embedding map, PCA / UMAP (up to 4,000 points from each store) | 0.5 s / 13.1 s | 1.7 GB |
| Export / import the `.fpvdb` bundle (250 MB) | 8.9 s / 3.6 s | 1.6 GB (process 2.4 GB) |

The vector store holds 212,063 vectors with an average of 24 non-zero dimensions: 34 MB,
against 1.74 GB as dense float32. This ran in Node with the in-memory store; it was not run
through the UI at this size. At 2,500 hosts IndexedDB held about as much as the bundle (24 MB
against 25 MB), so expect about 250 MB here.

### Detection is the slow step

Detection compares every live session with every baseline session, so its time grows with
*live × baseline* sessions. Here that is 156 times the 2,500-host run, and detection took 110
times as long (165 s against 1.5 s). Each query took about 3.8 ms. Most of that is the sparse
dot products: a few hashed dimensions occur in most sessions (11 of the 2,048 are in more than
half, and the longest posting list holds 200,286 of the 212,063 rows), so each query touches
about 2.1M posting entries.

Two ways to speed up the search were built and measured on this data, and neither was kept:

* **An exact pruned search,** which skips rows whose upper bound cannot beat the best match so
  far. It matched the full scan on all 5,319 test queries, but it was only 1.2× faster. About
  10% of queries, ordinary sessions whose best match scores about 0.998, carry about 70% of
  the work, and bounds cannot prune those.
* **Dense columns for the commonest dimensions.** These were slower (0.34–0.88× the speed).

Detection runs in the Web Worker with a progress bar, so the page stays usable while it runs.
To make it shorter:

* **Detect more often, over shorter ranges.** A run's time is proportional to its live
  sessions. An hour of this fleet takes about 7 s on average, and about 25 s for the busiest
  hour (6,496 sessions).
* **Use a shorter baseline,** or narrow the `fortiprint_traffic` macro to the hosts you need.

### Detection quality

141 sessions were flagged (0.33%), all as OUTLIER, one per host
([`anomalies_20k_hosts.jsonl`](results/anomalies_20k_hosts.jsonl)). The tuned outlier
threshold was 0.9371.

* **All 7 attack hosts were found.** Their nearest-neighbour scores were 0.60–0.82; the 134
  benign flags scored 0.83–0.937.
* **43 of the benign flags were servers whose session started in the first 30 seconds after
  midnight.** This benchmark (0.3.0, without the session cap) sessionized each day's file on
  its own, so every session running across midnight was cut, and about 3,000 a day (7% of all
  sessions) appeared to start at 00:00. The 0.3.0 Splunk search did not cut there: it looked
  back 30 minutes before a range and dropped sessions that started earlier. Since 0.4.0 the
  session cap (default 24 hours) does start a new session at the first flow after midnight UTC
  for a source IP whose activity began at least 15 minutes before midnight, in the app too, so most
  such sessions are now real ones. Their flag rate with 0.4.0 has not been measured yet.
* **The other 91 (0.21%)** are workstations between 07:00 and 21:00, mostly with a first-time
  internal peer or service, as at 2,500 hosts.

**The botnet was flagged as four OUTLIERs, not as a CLUSTER.** A CLUSTER needs at least three
hosts linked by similarity of at least 0.97. The four bots did the same thing at 03:00, but
novelty is judged against each host's own history, so their signals differ
([`botnet_20k_hosts.txt`](results/botnet_20k_hosts.txt),
[`experiments/botnet_similarity.mjs`](experiments/botnet_similarity.mjs)):

| Host | Best baseline match | Signals besides novel service, beacon and rare external peer |
|---|---|---|
| 10.20.1.85 | 0.776 | novel internal peer (severity 1) |
| 10.20.1.86 | 0.815 | novel internal peer (2), novel internal subnet (2) |
| 10.20.1.87 | 0.791 | novel internal peer (2) |
| 10.20.1.88 | 0.815 | novel internal peer (2), novel internal subnet (2) |

Their pairwise similarities are 0.946–0.9999. Only two pairs reach 0.97, .86 with .88 and .85
with .87, and two pairs are below the 3-host minimum. At 2,500 hosts the bots' histories were
alike and they linked at 0.985–0.996. A threshold of 0.94 would link all four here, but at
2,500 hosts lowering it to 0.95 tripled the benign cluster flags, from 6 to 19
([`cluster_rules.txt`](results/cluster_rules.txt)). The default stays at 0.97.

To rerun:

```sh
for d in 02 03 04 05 06; do
  node stress/gen.mjs --day 2026-11-$d --hosts 20000 --events 10000000 --out /dev/stdout \
    | node --max-old-space-size=7000 stress/sessionize_logs.mjs - > d$d.json
done
node stress/gen.mjs --day 2026-11-07 --hosts 20000 --events 10000000 --attacks --truth truth_20k.json --out /dev/stdout \
  | node --max-old-space-size=7000 stress/sessionize_logs.mjs - > d07.json
node --max-old-space-size=12000 stress/engine_bench.mjs --baseline d02.json,d03.json,d04.json,d05.json,d06.json \
  --live d07.json --truth truth_20k.json --tune --anomalies anomalies_20k.jsonl
node --max-old-space-size=8000 stress/experiments/botnet_similarity.mjs . d02.json,d03.json,d04.json,d05.json,d06.json d07.json
```

## 5. Recommendations by volume

| Events a day | Splunk | Browser |
|---|---|---|
| Up to about 6M | Works on default roles. A day loads in about 2 minutes on one search-head core. | A 1–2 week baseline is comfortable. |
| 6–50M | Set *Events per Splunk search job* to about a quarter of a day's events, and give analysts about 225 MB of `srchDiskQuota` per 10M events a day (section 1). A day takes about 3–23 minutes on a single instance, overlap included; indexers parallelise the streaming half. | Tested up to 20,000 hosts and a 5-day baseline of 212,000 sessions: the baseline builds in 22 s, a day's detection takes about 3 minutes and the heap peaks at 1.7 GB (section 4). Detect over a few hours at a time. |
| Over 50M | Narrow the `fortiprint_traffic` macro with index-time terms (one site's firewalls, or `TERM(srcip=…)` prefixes), or precompute the edge rows. A scheduled search can write them to a summary index, and the app's base search then reads that instead of raw events. That is not built yet; [section 6](#6-hundreds-of-millions-of-events) measures it. | Split baselines by site and detect an hour at a time: detection time grows with live × baseline sessions, and one tab holds about 1.1 million baseline sessions built in one go (2.1 million appended a day at a time). |

## 6. Hundreds of millions of events

Can FortiPrint read several hundred million events from an index? This was measured on the
same 4-vCPU single instance and the same data, then extrapolated. Each part below says whether its
figures are **measured** or **extrapolated**. Raw files are in [`results/scale_100m/`](results/scale_100m/);
the scripts and SPL are in [`experiments/scale_100m/`](experiments/scale_100m/).

### Short answer

* **Several hundred million events in total**, for example a 7-day baseline at 40–50M a day:
  yes, as a sliced batch load of about 2–4 hours. The analyst's role needs about 1 GB of
  `srchDiskQuota` (section 1).
* **Several hundred million events a day:** not as built. At 300M a day, one day of data takes
  about 2–3 hours to load on a single instance, and a week's baseline most of a day
  (extrapolated). Even the shortest (15-minute) slice needs about 0.5–1.1 GB of dispatch disk,
  so under the default `user` role (100 MB) nearly every slice is partial, and under `power`
  (500 MB) about half are.
* **The browser** depends on hosts, not events. Several hundred million events come to about
  0.2–1.1 million sessions on these data shapes. Built in one go, one tab held 1.27 million baseline
  sessions and crashed at about 1.48 million (measured), so plan on about 1.1 million; built a
  day at a time it held 2.1 million. The practical limit is detection time, which grows with live × baseline
  sessions.
* **What would make it cope** (not built): a scheduled search that precomputes the edge rows
  into a summary index, with a two-pass search inside it that sends only about 3% of events to
  the search head, plus baselines split by site.

### Splunk: measured

| Job | Events scanned | Run time | µs per event | Peak search memory | Dispatch disk, peak / final |
|---|---|---|---|---|---|
| 1 day (before a host reboot) | 5.46M | 113 s | 20.7 | 1.01 GB | – / 77 MB |
| 3 days (before) | 16.4M | 331 s | 20.2 | 1.22 GB | – / 282 MB |
| 3 days (after) | 16.4M | 408 s | 24.9 | 1.23 GB | 762 / 282 MB |
| 6 days (after) | 32.7M | 932 s | 28.5 | 1.59 GB | 1,748 / 756 MB |

The 6-day job returned 289,932 rows for 20,595 sessions from 2,281 hosts, with no warnings.

* **Cost per event depends on the machine's state.** After a host reboot the same searches cost
  25–34 µs per event, and 1-hour jobs on an idle host cost 30 µs. The extrapolations use
  20.5–28.5 µs; on a slower or busier search head, scale them up.
* **Memory is not flat at this size.** A straight line through the 1-, 2-, 3- and 6-day jobs is
  about 0.86 GB plus 22 MB per million events in one job. Peak dispatch disk was 47 MB per million up
  to 16M events and 53 MB per million at 32.7M.
* **The 6-day job pushed free disk below Splunk's minimum.** Free disk on the host fell below Splunk's
  `minFreeSpace` (5,000 MB) for about 8 minutes. In that time the scheduler refused every
  scheduled search. The app checks the role's quota but not the search head's free disk.
* **Where the time goes** (one day, three runs): the streaming part, which indexers would run in
  parallel, took 45–49%. The hand-off took 10–11%. The time-ordered part, from `sort` on, took
  42–44% and always runs on one search-head core: `sort` 25–30 s, `streamstats` 16–20 s,
  `stats` about 10 s, the burst `appendpipe` about 9.5 s. That is 13–15 µs per event.

**How far each event matters (one day, 5.18M events after the app's filter):**

| Reduction | Rows | Share | Factor |
|---|---|---|---|
| Distinct (src, dst, port, proto) per second | 3,956,692 | 76% | 1.31× |
| The same per 10 seconds | 3,315,318 | 64% | 1.56× |
| Distinct (src, minute) | 1,000,971 | 19% | 5.2× |
| **Events inside a session's first 15 minutes** | **156,538** | **3.0%** | **33×** |

Only the events in a session's first 15 minutes reach a fingerprint. Pre-aggregating per
second or per 10 seconds barely helps. A search that first finds the session windows and then
reads only the events inside them sends about 19–33 times fewer rows to the search head: 33×
for the in-window events alone, at least 19× once the first pass's one row per source per
30 minutes is counted.

### Splunk: extrapolated

Single instance, with the recommended slicing (a quarter of a day per job, 1.3–1.4× overlap):

| Volume | Load time | `srchDiskQuota` needed | Largest job |
|---|---|---|---|
| 100M a day | 44–62 min per day of data | 2.25 GB | 31M events (planner replay) |
| 300M a day | 2.2–3.1 h per day of data | 6.75 GB | 92M events |
| 1,000M a day | 7.4–10.3 h per day of data | 22.5 GB, more than `admin`'s 10 GB default | 306M events: 16 GB dispatch, about 7.6 GB memory |
| 300M over 14 days | 2.3–3.3 h in total | 0.5 GB | 6.6M events |

On a distributed deployment the indexers take the streaming part, but the time-ordered part
still runs on one search-head core: about 1.3–1.9 hours per day of data at 300M a day,
counting the hand-off (extrapolated from the single instance; not tested on a cluster).
Every step of that part is per source, so Splunk's parallel reduce (`redistribute`) could in
principle share it out; whether it can run this search's `sort` and `appendpipe` was not
tested.

### Weaknesses that matter only at this scale

Found while testing; none is fixed yet.

* **A long load cannot resume.** Each slice's rows are kept in memory until the end. Any error
  other than Splunk finalizing a slice ends the whole load and throws away the slices already
  read ([`host.js`](../src/worker/host.js) `rpc_loadSplunk`). Only job-status polls ride out
  transient errors, for about 7 seconds; job creation and result reads are not retried.
* **A sleeping tab cancels the load.** Jobs are created with `auto_cancel=120`
  ([`rest.js`](../src/splunk/rest.js) `createJob`), so if the browser freezes the tab, or the
  laptop sleeps, for more than 2 minutes, Splunk cancels the job and the load fails.
* **The planner can make one huge job.** Slices are sized from the busiest rate seen so far.
  If the first hour has no events (the range starts before the data), the next slice covers the
  whole rest of the range ([`host.js`](../src/worker/host.js) `sliceRange`). With a readable
  quota that job runs until Splunk finalizes it and is then retried smaller; without one it
  runs to the end. A quiet night-time
  first slice makes the morning slice 5¼ hours long, holding about 31% of the day's events.
* **`mvexpand` in the burst `appendpipe`** has a 500 MB memory limit by default and was not
  tested on jobs of 90M events or more.

### The browser: measured

Headless Chromium 158 on a 15.7 GiB machine (`jsHeapSizeLimit` 4,192 MB). The 20,000-host,
5-day baseline from section 4 was copied 1–10 times as separate sites to grow the fleet.

| Baseline sessions | Hosts | Build | Live heap at the build peak (after GC) | Detection per live session |
|---|---|---|---|---|
| 212,063 | 18,230 | replace | 0.53 GB | 4.9 ms |
| 636,189 | 54,690 | replace | 1.60 GB | 14.9 ms |
| 1,060,315 | 91,150 | replace | 2.68 GB | 24.1 ms |
| 1,272,378 | 109,380 | replace | 3.21 GB | 37.9 ms |
| about 1.48M | about 128k | replace | **page crashed** while saving | – |
| 2,120,630 | 182,300 | append, one day at a time | 2.05 GB | 64.7 ms |

* A full live day of 42,549 sessions against the 212,063-session baseline took 210 s.
  Detection time is about live × baseline sessions × 24 ns, rising to about 30 ns above
  1.2 million.
* At 212,063 sessions, IndexedDB held 131 MB, saving took 22 s, and the export bundle was
  262 MB (about 1.2 GB per million sessions).
* Sessions follow hosts, not events: 3.5 sessions per 1,000 events in the 20,000-host fleet,
  0.64 in the 2,500-host set. Both fleets had about 1.5–2.4 sessions and 21 edge rows per host
  per day.
* Rebuilding over a stored baseline keeps the old one in memory too: with a stored baseline and
  run, the peak rose by 17% at 212,063 sessions.

What this means for a 5-day baseline, at the measured 2.33 sessions per active host per day
(extrapolated from the table; planning at 1.1 million sessions for a one-go build):

| Active hosts | Sessions a day | Days of baseline in one tab | Detect one live day |
|---|---|---|---|
| 18,230 (section 4) | 42,400 | about 26 | 210 s (measured) |
| 50,000 | 116,000 | about 9 | about 27 min |
| 100,000 | 233,000 | about 4.7: a 5-day baseline is at the limit, and the default 7 days needs *Append to baseline* | about 2 hours |

Not measured, so treat as risks:

* **Machines with less memory.** The 4 GB tab limit was seen on a 16 GB machine. Chrome may
  give less on 8–12 GB laptops, which would roughly halve the ceilings above.
* **Export** writes one JSON header holding every host profile and every baseline session's id:
  43 MB per 18,230 hosts and 212,063 sessions here. It would pass V8's maximum string length
  (about 512 MB) at about 2.5 million sessions.
* **Transfer** of baseline rows at 100,000 hosts: about 9–10.5 million edge rows, roughly 3 GB
  of JSON for a 5-day baseline. The browser runs read local files.
* **A very busy live day.** At 300M events a day from a large fleet, about a million live
  sessions a day would take hours to detect. Detect an hour at a time.

### What would make it cope

Measured on one hour of the test data, compared row by row with the app's own search. None of
it is built.

1. **Narrow the `fortiprint_traffic` macro with index-time terms**: site firewalls, or
   `TERM(srcip=10.20.1.*)`-style prefixes for raw key=value FortiGate logs. For a /24 this read
   32,383 events in 0.43 s instead of 370,787 in 4.5 s, with the same results. The internal-source
   filter inside the search saves search-head work but reads every event.
2. **Precompute the edge rows** with an hourly scheduled search into a summary index. Each run
   owns the sessions that start in its hour and reads 30 minutes back and 15 minutes ahead, so
   no session is split or counted twice. The app then reads rows, not events: about 362,000 rows
   (about 115 MB) a day at 20,000 hosts. It needs a summary index, a service account with
   `schedule_search` and `run_collect`, a re-run for late events, and the settings frozen into
   the search (about a week of work).
3. **Two passes inside that search.** Pass 1 finds session starts from one row per source per
   30 minutes; with `tstats` on the raw index this took 0.23–0.40 s for the hour, against 4.4–7 s
   reading events, with the same 2,360 starts. Pass 2 reads only events inside those windows,
   about 3% of them, before the `sort`. All 222 edge rows for the sessions compared were
   identical in all 11 fields, and the flows-after-window count came out the same in 22 of 22
   sessions. Extrapolated at 300M a day: about 1.5–2 minutes of search-head time a day and about
   30 MB of dispatch disk per hourly run, which fits the default quota. Pass 2 must get the
   windows through a lookup, not a subsearch: 2,360 windows as search clauses took 109 s. Still
   to test: a lookup written by `outputlookup` reaching every indexer in time, and multivalue
   lookup output. The `tstats` pass 1 works on `_time`, so use the raw pass 1 if `_time` and
   `eventtime` differ (about two more weeks).
4. **Split baselines by site** in the browser, about 200,000 sessions each, and detect hourly.
   Optionally drop near-duplicate baseline sessions: at cosine 0.99 that removed 21% of rows
   with no change to any flag on the 20,000-host test. Capping to 5 sessions per host or
   keeping only 2 days changed 3 and 31 flags.

Not recommended: pre-aggregating per second or per 10 seconds (1.3–1.6× fewer rows), and
`tstats` on an accelerated CIM `Network_Traffic` data model. That model cannot separate interim
logs, rewrites the action field and keeps whole-second times, so it loses accuracy, and the
time-ordered part still runs on the search head.

**Effort:** about 3–4 engineer-weeks for 2–4, plus a test on a distributed or Splunk Cloud
deployment, which a single instance cannot provide.

### To measure your own data

The extrapolations assume this synthetic data's shape: 95% of events pass the filters, 3% are
in a session window, and the busiest hour is 1.65× the average. Before planning, run
[`in_window_share.spl`](experiments/scale_100m/spl/in_window_share.spl) in Splunk Web over one
real hour, then one real day, with your index in the first line. It returns counts of events,
events in a session window (`inw_events`; the share is `inw_events / events`), sessions,
sources and edge rows. `run.mjs` below runs at most an hour of data.

```sh
cd stress/experiments/scale_100m && mkdir -p out
# one job, at most one hour of data (the runner refuses more); password read from a file
SPLUNK_PASSWORD_FILE=pw node run.mjs spl/pass1_tstats_prefix.spl 1793872800 1793876400 out/p1
# browser engine at 1x-10x the 20,000-host fleet (day files from section 4)
FP_DATA=/path/to/day/files node --expose-gc --max-old-space-size=4096 drive.mjs --replicas 3 --out r3.json
FP_DATA=/path/to/day/files node chrome_run.cjs 5 sink c5.json 2000
FP_DATA=/path/to/day/files node chrome_run_append.cjs 10 sink a10.json 2000
node --max-old-space-size=6000 f_dedup.mjs /path/to/day/files > f_dedup.json
```

## 7. Reading through the CIM Network_Traffic data model

Does the CIM `Network_Traffic` data model capture FortiGate traffic? And could FortiPrint read
it from there, for example with `tstats` over an accelerated model, instead of from raw events?
This section answers both. Its first part is the offline study made before version 0.2.0.
Version 0.2.0 then added the data model as an option, and
[the app's data model option, measured in Splunk](#the-apps-data-model-option-measured-in-splunk)
at the end of this section tests it in a real Splunk instance. It draws on the CIM 8.9.0 documentation and the Fortinet add-on's
configuration. The effect on detection was measured offline on the same synthetic data as
sections 1–3. Raw files are in [`results/cim_datamodel/`](results/cim_datamodel/), and the
scripts are in [`experiments/cim_datamodel/`](experiments/cim_datamodel/).

### Short answer

* **Yes, the data model captures FortiGate traffic,** as long as the *Fortinet FortiGate Add-On
  for Splunk* (Splunkbase 2846) is installed. Fortinet builds the add-on; Splunkbase lists it as
  not supported by Splunk.
  * The `All_Traffic` dataset selects events only by tags: `tag=network tag=communicate`, in
    the indexes the `cim_Network_Traffic_indexes` macro allows.
  * The add-on gives those tags to every `type=traffic` log (forward, local, multicast, sniffer,
    ZTNA and sFlow) and to its UTM app-control logs.
* **The data model captures more than FortiPrint wants, and it loses distinctions FortiPrint
  needs:**
  * statistics logs and session-start logs come in as ordinary allowed flows;
  * `ip-conn` (a failed connection attempt) becomes `allowed`;
  * bytes are per-interval deltas.
  * `All_Traffic` has no `logid`, `vendor_action` or subtype field, so a `tstats` search
    cannot take these records out again or recover the original values.
* **Measured effect on detection:**
  * All 7 attack hosts were still found in every variant.
  * Benign sessions flagged rose from 11 to 16.
  * The botnet cluster went from 4 hosts to 3.
  * At a higher share of statistics and start logs (a third of all lines), the periodic-beacon
    signal disappeared. The botnet's margin below the outlier threshold fell from 0.14–0.16 to
    0.03–0.04.
* **So raw events stayed the default.** The data-model search that keeps every field
  (`| datamodel Network_Traffic All_Traffic strict_fields=false search`) compiles to an ordinary
  raw search, so it would return the same rows at the same speed. This study only reasoned
  that from the search string. The later in-Splunk test confirmed it.

### What lands in All_Traffic

The add-on's mappings below were read from a public third-party copy of version 1.6.9. The
current version is 1.6.10, whose release note mentions only a field-order regex fix.

| FortiOS record | In `All_Traffic` | CIM `action` | FortiPrint on raw events |
|---|---|---|---|
| Session end, `action=close` / `accept` / `deny` | yes | `allowed` / `allowed` / `blocked` | kept; `deny` counts as blocked |
| Failed connection, `action=ip-conn` | yes | `allowed` | kept, counted as blocked |
| Session timeout, `action=timeout` | yes | `teardown` | kept |
| Statistics log (logid 20, every 2 minutes during a long session), `action=accept` | yes | `allowed` | dropped |
| Session start (`logtraffic-start`), `action=start` | yes | `allowed` | dropped |
| Sniffer statistics (logid 21) | yes | mapped from its action | **kept: a gap, see below** |
| Local-in, multicast, sniffer, ZTNA and sFlow traffic | yes | as above | kept |

Other mappings that matter:

* **Action.** A UTM action (`utmaction`) takes precedence over the session action. An action
  value missing from the add-on's lookup becomes null, which the model shows as `unknown`.
* **Bytes and packets.** `bytes_in` is `coalesce(rcvddelta, rcvdbyte)`, and `bytes_out` is the
  same for sent bytes, so a statistics log carries only its own interval. The add-on also
  overrides `sentbyte` and `rcvdbyte` with the deltas at search time, which is why the app reads
  bytes from `_raw`. Packet counts stay cumulative.
* **Time.** The add-on does not use `eventtime`. `_time` comes from automatic timestamp
  recognition, in whole seconds. SC4S parses `eventtime` to microseconds.
* **What `tstats` returns** (measured on Splunk 10.6.2.5):
  * over an index's own tsidx data, `_time` comes back in whole seconds;
  * over an unaccelerated data model, `span=100ms` was accepted and kept milliseconds;
  * the precision of accelerated summaries was not measured.
* **Acceleration.**
  * CIM ships with acceleration off.
  * Turning it on needs the `accelerate_datamodel` capability (admin; `sc_admin` on Splunk
    Cloud).
  * Enterprise Security uses a 3-month summary range for network traffic, and sizes the
    storage at about 3.4 × the daily volume per year. Whether ES accelerates this model by
    default is likely but was not confirmed.

An admin can keep statistics and start logs out of the model in either of two ways: edit the
`cim_Network_Traffic_indexes` macro, or override the add-on's `ftnt_fortigate_traffic`
eventtype in `local/`. Both change the model for every user of it, Enterprise Security
included. And because bytes are deltas, dropping the statistics logs undercounts the bytes of
long sessions. Custom tags on those records would be visible to `tstats` through
`All_Traffic.tag` without changing the model; that idea was reasoned, not tested.

### What the test did

A filter, [`dm_filter.mjs`](experiments/cim_datamodel/dm_filter.mjs), sits between the
generator and the sessioniser. It rewrites each FortiGate log line the way the data model would
present it:

```
gen.mjs | dm_filter.mjs [flags] | sessionize_logs.mjs | engine_bench.mjs --tune + analyze.mjs
```

| Flag | What it emulates |
|---|---|
| `--stats-as-flows` | Statistics and start logs stay in as allowed flows. |
| `--cim-action` | The add-on's action lookup. |
| `--floor-time` | `_time` in whole seconds. |
| `--delta-bytes` | Bytes taken from the per-interval deltas. |
| `--timeout-as-ipconn` | FortiOS writing `ip-conn` for failed connections. The generator itself writes `timeout`. |

Each run used the same data as before:

* 2,500 hosts and about 5.4M lines a day;
* a 5-day baseline (2–6 November) and a live day (7 November) with 7 attack hosts: a lateral
  mover, a botnet of 4, an exfiltrator and a rogue admin.

Every variant's days come from the same generator seed, and each variant tunes its own threshold. At the
default noise, statistics and start logs are 4.7% of lines.

### Results

The live day had about 3,770 sessions.

| Variant | What changes | Benign sessions flagged | Botnet hosts in the cluster | Other effects |
|---|---|---|---|---|
| V0 | nothing (control) | 11 (5 outlier, 6 cluster) | 4 of 4 | outlier threshold 0.880 |
| V0i | FortiOS `ip-conn` on raw events | 11 | 4 of 4 | the lateral host's blocked flows go from 28 to 61, and it gains *high blocked-connection ratio* |
| V2i | `ip-conn` through the data model (`allowed`) | 11 | 4 of 4 | that signal is lost again: 28 blocked |
| V1 | statistics and start logs as flows | 15 | 3 of 3 | 10.20.1.88 loses its beacon signal and is flagged as an outlier only; baseline beacon sessions fall from 375 to 178; live *new host* sessions rise from 3 to 13 |
| V2 | CIM action only | 11 | 4 of 4 | no effect: without `ip-conn` lines, nothing changes |
| V3 | whole-second time | 12 | 4 of 4 | beacons unchanged |
| V4 | delta bytes | 11 | 4 of 4 | no change |
| V5 | V1 + V2 + V3 + V4 | 16 | 3 of 3 | as V1 |
| V5i | V5 + `ip-conn` | 16 | 3 of 3 | as V5, with no blocked-ratio signal |
| VN0 | control at noise 0.5 (a third of lines are statistics or start logs) | 12 | 4 of 4 | botnet margin below the threshold 0.14–0.16 |
| VN5 | V5 at noise 0.5 | 15 | 4 of 4 | beacons wiped out (baseline 375 → 1, live 5 → 0); live *new host* 3 → 40; botnet margin 0.03–0.04 |

What this shows:

* **Statistics and start logs do the damage.**
  * They add sessions: the baseline grows from 18,856 to 19,200 sessions.
  * They break the regular spacing that makes a beacon.
  * They make hosts look new.
* **`ip-conn` matters only for one signal.** Through the data model, the blocked-connection
  ratio is lost. The lateral host was still found by its other signals.
* **Whole-second time did no harm in this data.** The dev README used to say that 1-second
  timestamps blur beacon timing; this test did not bear that out. The one extra flag in V3
  (10.20.3.173) was not traced.
* **Delta bytes do no harm while a session's rows are summed.** In V5, the bytes of about 89% of
  live sessions match V0. The rest differ because a statistics row can fall outside the
  15-minute window, leaving the window with only the remainder.

### Caveats

* **Emulated, not run in Splunk.** In this study no `tstats` search was written or run, and
  neither CIM nor the add-on was installed. The in-Splunk test below did both. A `tstats` search returns aggregated rows by split fields, and
  `All_Traffic` gives `transport` (`tcp`/`udp`) where FortiPrint uses the protocol number, which
  changes its service key. Neither effect was tested.
* **The control is the offline path.** V0 runs the engine's own log parser, not the app's SPL.
  On the same logs it gives 18,856 baseline and 3,770 live sessions, with threshold 0.880. The
  in-Splunk run in section 3 gave 17,232 and 3,363 sessions, with threshold 0.908. Compare the
  variants with each other, not with section 3.
* **The generator's timing is simplified.** It writes a statistics log 120 s after the close,
  even for short sessions, and writes start logs at the close timestamp. Real FortiOS writes
  statistics logs during the session, and start logs at its start. The size of the beacon loss
  therefore depends on this model. `logtraffic-start` on every policy was not run.
* **Some records were not emulated:** UTM app-control rows, `utmaction` overriding the action,
  and unknown actions becoming null.
* **Accelerated summaries were not measured in this study.** They were measured later, in the
  in-Splunk test below: `_time` there is whole seconds.
* **A checker re-ran V0, V5, VN0 and VN5 end to end.** It hash-checked and re-analysed the
  other variants' stored day files instead of regenerating them.

### The app's data model option, measured in Splunk

Version 0.2.0 reads the data model in two ways besides raw events (*Settings → Data source*):
as events through the `datamodel` command, and from accelerated summaries through `tstats`
([dev README](../README.md#reading-the-cim-data-model-settingssource)). Both were tested on
the local Splunk 10.6 instance. Neither CIM nor the add-on was installed, so a test-only app
stood in for them: a `Network_Traffic` model with the `All_Traffic` dataset, and the add-on's
field mappings for FortiGate traffic (`action` through its lookup, `bytes_in`/`bytes_out` from
the deltas, `transport` from the protocol number). The model was accelerated over the demo
index and over the stress index's live day. Nothing from that test app ships with FortiPrint.

**Demo data** (52 hosts; an 11-day baseline of 471,211 events and a live day of 47,521 events,
with 6 planted hosts), loaded with `spl_bench.mjs --sliced` and checked with `engine_bench`:

| Source | Baseline: edge rows | Baseline: job time | Live: sessions | Flagged |
|---|---|---|---|---|
| Raw events | 22,810 | 11.0 s | 90 | the 6 planted hosts, nothing else |
| Data model events | 22,810 | 14.2 s | 90 | the same 6, same scores |
| `tstats` | 22,818 | 17.0 s | 90 | the same 6, same scores |
| `tstats`, summaries only | 22,818 | 16.9 s | 90 | the same 6, same scores |

* **Data model events are raw events.** Sessions and edges were byte-identical to raw events
  for both ranges, as admin and as a `user`-role account.
* **`tstats` found the same anomalies with the same scores** (to 4 decimals), with default and
  tuned thresholds, and also with a raw baseline and `tstats` live data, or the reverse. Every
  difference from raw events came from whole-second `_time`:
  * first, last and interval times lose their fractions;
  * a flow at 900.1 s lands at exactly 900 s and counts inside the window (32 baseline sessions
    gained 1–5 flows);
  * ties in the burst count raised the burst from 2 to 3 in 20 sessions.
* **No false merges.** The demo reuses 706 session-id-and-tuple pairs about 10 days apart; one
  11-day job merged none of them, because a merge never crosses a UTC day.
* **`tstats` was slower, not faster.** The job profile of the baseline search shows why:
  `tstats` itself took 6.0 s and emitted one row per event (471,211), because each connection
  is its own row, and merging FortiOS sessions took another 3.9 s. Raw events took 12.5 s in
  all. FortiPrint needs a row per connection, so the summaries cannot shorten its search.
* **A filter on a field the summaries do not hold** (`type="traffic"`) returned 0 sessions
  with summaries only, and the app warned about it, as designed.
* **Through the app's UI**, as a `user`-role account in headless Chromium, the same 6 hosts
  were flagged from a `tstats` baseline, the source-mismatch warning appeared when the live
  day came from raw events, and the drill-down returned the host's events. The UI test found
  bugs in the settings save path, which are fixed.

**Stress data** (the live day of sections 1–3: 2,500 hosts, 5.4 million events, 7 attack
hosts), loaded with `spl_bench.mjs --sliced` and checked with `engine_bench --tune` against
the planted attacks. The summaries covered only the live day, from midnight.

| Live day read from | Wall time | Jobs | Events read | Sessions | Hosts |
|---|---|---|---|---|---|
| Raw events | 194 s | 3 | 5,769,232 | 3,363 | 1,787 |
| `tstats` | 247 s | 3 | 6,554,363 | 3,431 | 1,787 |
| `tstats`, summaries only (2M events per job) | 374 s | 8 | 8,181,762 | 3,781 | 2,137 |

| Baseline (5 days) | Live day | Anomalies | Benign flagged |
|---|---|---|---|
| Raw events | Raw events | 18 | 11 |
| Raw events | `tstats` | 20 | 13 |
| `tstats` | `tstats` | 19 | 12 |
| Raw events | `tstats`, summaries only | 370 | 363 |
| `tstats` | `tstats`, summaries only | 61 | 54 |

All 7 attack hosts were found in every pairing.

* **`tstats` was about 1.3 times as slow as raw events** and its largest job used 1.8 GB of
  search memory against 1.0 GB. It read more events because the summaries cannot drop the
  statistics logs (logid 20) that raw events skip, and each slice reads up to an hour more
  on each side to merge sessions that cross it.
* **Summaries only, with a summary that starts at midnight, flagged 350 extra hosts.** The
  app warned ("only 9% of the events in the 30 minutes before this range are in the
  accelerated summaries"). Hosts already active before midnight had no history in the
  summaries, so each one started a new session at 00:00:00–00:00:29, and those sessions looked
  new. The other 3,431 sessions matched `summariesonly=false`. A range that starts inside
  the summary range avoids this, which is what the warning says.
* **The `tstats` baseline** (5 days, 17,516 sessions) took 2,799 s in 74 jobs of 2 million
  events, on code before the slice margin was sized to the slice; the raw baseline took 929 s
  in 10 jobs. Most of those days were not summarized, so `tstats` read them as events
  through the data model, the slowest path. A slicing simulation of the
  current code puts `tstats` at about 2.1 times the events of the range, against 1.7 times for
  raw events, at 10 million events a day and a 100 MB quota.
* **Temporary disk.** `tstats` jobs used about 100 MB of the search head's temporary disk per
  million events, and about 155–170 MB with summaries only, which the search disk quota does
  not count. A summaries-only run at the default 4 million events per job briefly took
  about 850 MB, which tripped the test's disk guard; the summaries-only row above was rerun at
  2 million events per job.
* **This data does not test the session merge.** The generator gives each log line its own
  session id, so a flow's statistics and start logs never share an id with its close log and
  `tstats` keeps them as separate flows. These results do not show how well the merge joins
  a real FortiOS session's logs.

### A gap this found in FortiPrint

FortiPrint drops statistics logs (logid 20) but not *sniffer* statistics logs (logid 21,
`LOG_ID_TRAFFIC_SNIFFER_STAT`). This matters only for FortiGates in one-arm sniffer mode. It is
not fixed yet.

### To rerun

Each day takes about 2–3 minutes, and the sessioniser peaks at about 3.3 GB of memory. A day
file is about 11 MB, or 2 MB once compressed. Run the scripts from a scratch folder outside the
repository, because they write to `./cim_out`, or to `$M` if it is set.

```sh
E=/path/to/splunk_app/stress/experiments/cim_datamodel
$E/run_variant_gen.sh V0 ""                                                       # control, 6 days
$E/run_variant_gen.sh V5 "--stats-as-flows --cim-action --floor-time --delta-bytes"
GEN_EXTRA="--noise 0.5" $E/run_variant_gen.sh VN5 "--stats-as-flows --cim-action --floor-time --delta-bytes"
$E/compress_done.sh             # gzip finished days and record their hashes (engines.sh needs these)
$E/engines.sh V0 V5             # engine_bench --tune + analyze.mjs, one variant at a time
node $E/compare.mjs cim_out V0 V5 > summary.txt
```

`run_variant_gen.sh` stops when free disk drops below 5,600 MB; adjust `MIN_FREE_MB` to suit
your machine. `engines.sh` deletes the uncompressed day files when it finishes, so run
`compress_done.sh` first. To see the share of statistics and start logs in your own data, run
this over one real hour:

```
`fortiprint_traffic` | eval kind=case(tonumber(logid)==20, "statistics", tonumber(logid)==21, "sniffer statistics", coalesce(vendor_action, action)=="start", "start", true(), "other") | stats count by kind
```

## 8. Loading only some source IPs

Version 0.3.0 can load only listed source IPs and CIDR ranges (the app's README has the
details). The question here is whether Splunk then reads less, and whether the listed hosts
come out as in a full load. Measured on 0.3.0, on the stress day (2026-11-07: 5.4 million events, 5.8
million read by the full sliced load, whose slices overlap) and the demo day, on an otherwise
idle Splunk 10.6, with `spl_bench.mjs --sliced --source-ips …`:

| Load | Source | Time | Events read | Sessions |
|---|---|---|---|---|
| Whole day | raw events | 126.9 s | 5,769,232 | 3,363 |
| Whole day | `tstats` | 188.3 s | 6,554,363 | 3,431 |
| One host (10.20.0.19) | raw events | 4.2 s | 148,519 | 2 |
| One host | `tstats` | 5.9 s | 149,979 | 2 |
| One host | `datamodel` command | 62.0 s | 5,769,232 | 2 |
| A /24 (10.20.1.0/24) | raw events | 16.2 s | 1,702,210 | 444 |
| A /24 | `tstats` | 16.9 s | 1,713,442 | 456 |

**The listed hosts come out as in a full load.** Every filtered load had the same sessions, edges,
flow counts and bursts as the full load from the same source, restricted to those hosts. Only
`truncated`, the flows after the window, differed: on 36 of the /24's raw-event sessions and 135
of its `tstats` sessions. A filtered load reads fewer events, so it is cut into fewer time
slices, and a session still running at a slice's end counts its later flows only up to there;
the filtered counts were all higher, that is, more complete, by up to 2.6 times. `truncated` is
shown in a session's details but is not part of its fingerprint vector, so scores did not
change. On the demo day, the engine flagged the same anomalies for the listed hosts as in the
full run, CLUSTER included; on the stress day's /24 from `tstats`, one host lost a CLUSTER whose
other six hosts were outside the list.

**The narrowing has to be in the first search command.** The edge search's burst step uses
`appendpipe`, which turns Splunk's search optimizer off for the whole search. A `| search
srcip=…` after the base search is then never merged into the index scan: in a single job over
the stress day, one host read all 5,443,667 events (34.1 s) and a /24 the same (37.3 s). With
the same terms first in the first search command, one host read 147,611 events (1.5 s) and the
/24 read 1,691,636 (14.5 s), with identical rows. The same holds for the `datamodel` command:
a filter on `All_Traffic.src` after it is not pushed into the model's search, so that source
reads every event. `tstats` filters in its own `where` clause and is not affected.

Terms first in the first search command are tested before any pipe of the base search runs. A
base search that makes `srcip` in a pipe (`index=… | rename src AS srcip`) then loses the listed
hosts' events: a review's check kept 0 of 3,336, where the piped form kept all. FortiPrint
therefore narrows raw events only when Splunk's search parser says the base search, macros
expanded, is a single `search` command, and otherwise reads every event and says so.

**CIDR ranges and IPv6.** The search command matched CIDR ranges for IPv4 and IPv6, quoted or
not, with the same result as `cidrmatch`, and `srcip=fc00::1/128` matched the address in its
compressed and expanded forms. An IPv4-mapped address did not: `srcip=::ffff:192.0.2.7/128` is
looked up as the hex groups `c000` and `0207` and found 0 of 3 events logged in dotted form (1 of
3 in an OR list). The same lookup would miss a NAT64 or ISATAP address logged with a dotted
IPv4 tail (`64:ff9b::192.0.2.7`). FortiPrint therefore narrows an IPv6 entry to at most its
/96, whose lookup needs no tokens from the last 32 bits and which matched the compressed,
expanded and dotted spellings, and only when it has no dotted part, a non-zero first group and a
prefix of at least /16; it leaves IPv4 ranges wider than /8 unnarrowed. Ranges read a superset:
the lookup uses the address parts a range fixes, so `10.20.0.0/20` and `10.20.0.0/16` both read
2.4 million events.
FortiPrint cuts every load exactly with `cidrmatch` afterwards. For `tstats`, CIDR
matching on accelerated summaries is reported to be unreliable across Splunk versions, so
ranges become whole-octet wildcard prefixes (`10.20.1.*`), and IPv6 is not narrowed.
