# FortiPrint for Splunk (browser-only)

FortiPrint for Splunk brings the [fortiprint](../README.md) detector into Splunk Web with **no
server-side components**. Splunk is only the data source: one SPL search summarises FortiGate
traffic (plus, on a live load with threat intel on, one contacts search that finds the listed
addresses in every flow). Everything else runs in the analyst's browser tab, including the
vector database and the graphs:

* sessionisation and fingerprinting
* embedding
* the vector database
* OUTLIER and CLUSTER detection
* threshold tuning
* triage
* the graphs

There are no Python search commands, no KV Store collections and no external services.

```
Splunk search head                       Browser tab (Splunk Web page)
-----------------                        ------------------------------------------------------
`fortiprint_traffic` (macro)             page (Preact)               module Web Worker
  -> SPL: sessionise + aggregate  --->   Overview  Anomalies        EngineHost
     one row per                         Patterns  Campaigns          rows -> SessionAgg
     (session, peer, service)            Threat IPs  Destinations     fingerprint + embed (2048-d)
  REST v2 jobs via Splunk Web proxy      Network graph (sigma.js)     sparse vector DB  <-> IndexedDB
  json_cols, 50k rows per page           Embedding map (ECharts)      detect / tune / layouts
  + one contacts search per live load    Vector DB  Data  Settings    triage, threat intel, campaigns,
    (threat intel on)                              ^   RPC  |         Threat IPs rollup
                                                   +--------+
```

## What it does

1. **Baseline.** It searches a week or more of traffic. The SPL cuts it into per-source-IP
   activity sessions: a new session starts after 30 minutes of silence, or at the first flow
   after midnight UTC for activity that began 15 minutes or more before midnight, such as a
   source IP that never goes quiet (*Session cap*), and only the first 15 minutes of each
   session are used. The browser turns each session into a signal-first fingerprint and a
   2048-dimension vector, and stores them in the in-browser vector database.
2. **Detect.** It searches recent traffic and fingerprints it the same way. For each session it
   asks the vector database for its nearest baseline neighbours.
   * **OUTLIER** means the session is unlike anything in the baseline.
   * **CLUSTER** means near-identical sessions came from three or more source IPs (by
     default): consistent with automation, sanctioned or not; the operator cannot be
     determined from firewall logs.

   Each anomaly gets a triage computed in the browser, in five separate parts: an attack
   assessment (no indication, possible, suspected, likely (firewall-only) or unknown, with a
   0–10 score and a qualifier per pattern), the execution class, evidence quality, and the
   fixed impact and AI-involvement lines, plus ATT&CK hints marked *possible* and recommended
   actions. A *Copy LLM prompt* button lets the analyst ask an LLM of their choice for a second
   opinion with the same five parts. The app never calls one itself.
3. **Explore.**
   * **Overview:** charts.
   * **Anomalies:** a triage table and a session panel. The panel shows the fingerprint, key
     signals, nearest baseline sessions, connections and a drill-down to the raw events in
     Search, with dispositions (true positive, false positive, expected, unknown) and *accept
     as normal*.
   * **Patterns** (0.5.0): the attack-type patterns of every analysed session (a match in a
     session that was not flagged is listed, never flagged) and the catalogue of what
     FortiPrint looks for and what traffic logs cannot show.
   * **Campaigns** (0.5.0): flagged sessions that belong together, in the run and across days
     from a campaign history kept in this browser. Display only.
   * **Threat IPs** (0.5.0): one row per analysed source IP with its level, patterns, threat
     intel, flows and class against the baseline, with tiles, charts and a panel per source IP.
     Threat intel matches the built-in CISA ARTEX IP indicators and the analyst's own list; a
     listing never flags a session.
   * **Destinations:** destinations and services contacted by many source IPs in the run, and
     by flagged ones.
   * **Network graph:** WebGL graph of Host → Session → Peer, with a filter (session and peer
     kinds, listed peers, minimum flows, a service) and Save image (PNG) up to 8K wide (0.5.1).
   * **Embedding map:** PCA or UMAP of the vector space.
   * **Vector DB:** storage statistics, query-by-example and threshold tuning.

On the bundled synthetic data, the Splunk path and the Python tool gave the same anomalies, in
the same order, with the same levels and scores, and auto-tune suggested 0.9313 in both. Session
times differ only within Splunk's microsecond rounding (at most 7.15e-07 s). This was checked in
Splunk Web with 0.4.0 (`stress/results/demo_splunk_parity_040d.json`):

* **Baseline:** 825 sessions from 52 source IPs.
* **Live day:** 90 sessions with 6 anomalies, on 10.10.1.15, .23 and .40–.43. One cluster spans
  4 source IPs.

## Requirements

* **Splunk 10.4 or later** for the full-page view, which uses the built-in
  `pages/splunk_ui_app.html` template. This was tested on Splunk Enterprise 10.6.2 only; the
  10.4 floor comes from the research notes and has not been tested. No Splunk-shipped app uses
  the template. The template
  is not formally documented by Splunk, so if it is missing use the *FortiPrint (classic)*
  Simple XML view (`version="1.1"`), which loads the same bundle.
* **FortiGate traffic logs** indexed in Splunk, as key=value syslog (`type=traffic`). The Fortinet
  add-on or SC4S sourcetypes both work.
* **A current browser.**
  * The build targets Chrome/Edge 109+, Firefox 115+ and Safari 16.4+.
  * The engine runs in a module Web Worker. If one cannot start, it falls back to the page
    thread.
  * The network graph needs WebGL2. Chrome no longer falls back to SwiftShader, so GPU-less
    Linux or macOS VDI may have no WebGL. The rest of the app still works.
  * Storage uses IndexedDB.

## Install

The package is `splunk_app/dist/fortiprint-<version>.spl`, with its SHA-256 beside it. In
Splunk Web, open **Apps → Manage Apps → Install app from file** and upload it. You can also
build the package yourself, or copy the app folder in directly:

```bash
cd splunk_app && npm ci --ignore-scripts && npm run package   # builds the bundles, then dist/fortiprint-<version>.spl
# or copy splunk_app/fortiprint to $SPLUNK_HOME/etc/apps/ and restart Splunk
```

Point the base search at your data in **Settings → Advanced search → Search macros →
`fortiprint_traffic`** (or in `local/macros.conf`):

```
[fortiprint_traffic]
definition = index=firewall sourcetype IN ("fortigate_traffic", "fgt_traffic")
```

To read through the CIM `Network_Traffic` data model instead, choose it in the app's Settings →
Data source; the `fortiprint_dm_filter` macro then selects the FortiGate events (see
[Reading the CIM data model](#reading-the-cim-data-model-settingssource)).

The search reads these fields, using the FortiGate names with CIM names as fallback:

* `srcip|src_ip`
* `dstip|dest_ip`
* `dstport|dest_port`
* `proto`
* `action`
* `sentbyte`
* `rcvdbyte`
* `eventtime`, which is optional; `_time` is used if it is missing.

The search keeps FortiOS semantics even when the Fortinet add-on rewrites fields for CIM:

* The action comes from `vendor_action` when present, so `ip-conn` still counts as blocked.
* Byte counters are read from `_raw`.
* Statistics logs (logid 20, written every 2 minutes for long-lived sessions) and
  `logtraffic-start` logs are skipped, so a long-lived connection does not look like a
  120-second beacon.

Internal networks (RFC1918 by default) and every detection parameter are set on the app's
**Settings** tab.

## Using it

Open **Apps → FortiPrint**.

1. **Data & baseline.** Pick a baseline range, for example the previous 7 days, and press
   **Search Splunk**, then **Build baseline**. Optionally press **Auto-tune** to set thresholds
   from the baseline's own similarity distribution: the OUTLIER threshold from the sessions
   that do not start just after a session-cap boundary, and with the session cap on a separate
   cap-boundary threshold from those that do (see *Settings added in 0.4.0*).
2. **Detect.** In the same tab, pick a recent range, press **Search Splunk**, then **Analyse**.
   To look at a few source IPs only, list them or their CIDR ranges under the range first; for
   the baseline, leave that field empty (see *Searching only some source IPs* below).
3. **Investigate.** Work through **Overview → Anomalies → Network graph / Embedding map**.

Files work as well as Splunk searches:

* FortiGate logs (key=value or CSV)
* an SPL edge export (CSV)
* a Python `fortiprint` state directory (`vectors.npy`, `vectors_meta.json`, `profiles.json`,
  `config.json`)
* a `.fpvdb` baseline bundle exported from another browser

### Settings added in 0.4.0

| Setting (key) | Default | Notes |
|---|---|---|
| Session cap (`session_cap`) | 86400 | 0 = off; UTC multiples. The UI offers off, 4, 6, 8, 12 and 24 hours; the CLI takes any whole divisor of 86400 s of at least 900 s and the window. A session setting: rebuild the baseline after changing it. |
| Cap-boundary OUTLIER threshold (`cap_outlier_threshold`) | empty | For cap-boundary sessions: those that start less than the idle gap after a multiple of the session cap (UTC), 00:00–00:30 UTC with the defaults; a session that really begins then is one too. Empty: they use the OUTLIER threshold. Auto-tune suggests it from the baseline's own cap-boundary sessions (at least 50) and computes the OUTLIER threshold from the other sessions; Apply sets both. It stays editable while the session cap is off, because sessions cut with a cap (a re-score of a run made with it, files exported with it) still use it. Settings, bundles and Python states from before it read as empty; importing one clears this browser's. The browser's auto-tune samples each group (every `max(1, floor(n / 3000))`-th row of it); the Python tool's takes every row, so the two suggestions can differ slightly (0.9062 and 0.9074 for the ordinary threshold on the 2,500-host stress baseline, with the same detection result for 10.20.0.19). The defaults give these sessions no threshold of their own: on that stress set's live day, 10 of 395 sessions starting in the 120 s after midnight UTC were flagged with the defaults, and 2 after Auto-tune and Apply. |
| Retry flows (`retry_min_flows`) | 6 | Fully blocked flows on one destination and service that make `persistent_retry`. |
| Authentication repeats (`auth_repeat_flows`) | 20 | Permitted flows that make `auth_service_repeat`: to one authentication port, on a destination this source IP had no permitted traffic to on that port before. |
| Broad discovery hosts (`broad_hosts`) | 10 | Internal destinations for `broad_discovery`. |
| Broad discovery services (`broad_services`) | 5 | Non-web services per destination that count towards `broad_discovery`. |
| Minimum timing intervals (`min_timing_intervals`) | 5 | Intervals a connection needs before its timing CV is used (execution, Connections table). |
| Approved sources (`approved_sources`) | none | One `CIDR, purpose, owner, expiry` entry per line (expiry optional; at most 500). Annotation only: approved sources are still scored. |
| Asset roles (`asset_roles`) | none | One `CIDR, role` entry per line (at most 2,000). Annotation only. |

## Where the data lives

* Vectors, fingerprints, source IP profiles, settings, the last run and your dispositions are
  stored in **IndexedDB in this browser profile, per Splunk user** (database `fortiprint:<user>`). Nothing is written
  back to Splunk. Two analysts share a baseline by exchanging `.fpvdb` bundles from the
  **Vector DB** tab. Bundles and run exports (CSV and JSON) include your dispositions and
  their notes, and importing a bundle merges its dispositions into yours: for a session both
  have, the newer entry replaces yours.
* **Several tabs of one user share that database.** Baseline and run saves are all-or-nothing,
  and a tab that loaded an older baseline cannot overwrite a newer one (`ConflictError`). A
  settings save changes only the values changed on the page, and a disposition only its own
  entry, over what is stored, so saves from two tabs are both kept. A tab takes over another
  tab's settings at its next call and sends them to its page (a `status` event). While the
  stored baseline is not the one a tab holds (`status.baselineChanged`), that tab refuses
  auto-tune and any save that sets the thresholds for the baseline, checked in the same
  IndexedDB transaction as the save, until the page is reloaded.
* **Plain-HTTP Splunk Web.** Splunk Enterprise serves plain HTTP by default. On HTTP, browsers
  treat IndexedDB as best-effort storage and may evict it under storage pressure. The header
  then shows *HTTP · storage best-effort*. Keep an exported bundle as a backup, or enable HTTPS
  on Splunk Web. On HTTPS the app asks for persistent storage after a baseline is built.
* **IndexedDB is per origin, not per app.** Other Splunk apps' JavaScript on the same Splunk
  Web origin could read it, and so could anyone using the same browser profile. The user name
  in the database name keeps Splunk users apart; it is not access control. Use a personal
  browser profile on shared analyst workstations.
* **What leaves the browser.** The only network traffic is the Splunk searches, which run as the
  signed-in user through Splunk Web's own REST proxy with the user's CSRF token. The
  fingerprints contain internal IPs, so treat exported bundles and copied LLM prompts as
  sensitive.
* **Campaign history (0.5.0).** With *Settings → Campaigns → Keep a campaign history in this
  browser* on, the flagged sessions of each analysis are kept in the same database
  (`fortiprint:<user>`, value `campaign_history`). It is not carried in bundles, so another
  browser starts with an empty history.
* **Threat-intel indicators (0.5.0).** The analyst's indicators and ignore list are kept with
  the settings. A live Splunk load writes the built-in list and the analyst's indicators into
  its contacts search, so they appear in the user's Splunk search history and in the `_audit`
  index; the contact rows it returns are stored with the run. No listed address is contacted
  and no list is fetched.
* **Imported bundles are untrusted input.** `decodeBundle` checks the vector and document
  layout; the settings merge takes known keys only, and the baseline info and tuning result
  are rebuilt from known, well-typed fields (`cleanBaselineInfo`, `cleanTune` in
  `src/worker/formats.js`). Dispositions keep known labels and well-typed fields
  (`cleanDispositions`), and a date more than a day ahead becomes now, so an entry cannot win
  every later merge. Documents of sessions the bundle's collection does not hold, or whose
  features, edges or signals have the wrong type, are left out. CSV exports prefix cells
  starting with `= + - @`, tab or CR with `'`, so entity names from log data cannot run as
  spreadsheet formulas.
* **Sessions files are checked as the CLI checks them.** A file whose name ends in `.json` (in
  any case) or whose text starts with `{` or `[` is a sessions file in both engines
  (`isSessionsFile`, `is_sessions_file`). It must be UTF-8 JSON of the form `{"sessions": [...]}`,
  every session and connection field the engine reads must have its type, and a connection may
  have no other field (`readSessionsFile` in `src/worker/formats.js`, `_read_sessions` in
  `fortiprint/cli.py`). Both engines refuse the same files, an empty `.json` file included; the
  page names the first problem it found. Counts written as `250.0` read as `250`, and format
  markers are read as JavaScript reads numbers, in both.

## Development

```bash
cd splunk_app
npm ci --ignore-scripts      # pinned, exact versions
npm test                     # node --test: engine parity, vector DB, worker host (generates demo data with python3 -m fortiprint synth)
npm run build                # esbuild -> fortiprint/appserver/static/pages/*, fortiprint/THIRD-PARTY-NOTICES.txt
npm run build -- --dev       # unminified with inline source maps
npm run package              # build, then dist/fortiprint-<version>.spl (reproducible: see Releasing below)
npm run check                # heuristic AppInspect-style checks of dist/fortiprint-<version>.spl (app.conf's version)
npm run check:ui             # the Settings tab's dot and name in headless Chromium, on the built page (needs Playwright)
npm run check:layout         # the 0.4.1 display checks (histogram bars, the Anomalies table's width, Settings hints, chart and graph labels) plus the 0.5.0 tabs, threat intel and every tab, and the 0.5.1 graph filter and Save image, in headless Chromium at 1600 and 1280 px and dark at 1600 px (needs Playwright)
```

At 0.4.0, `npm test` runs 233 tests in 9 files and `python3 -m pytest -q` in the repository root
runs 141; all pass. At 0.4.1, `npm test` runs 255 tests in 10 files (the new
`test/display.test.mjs` holds the histogram, timeline, label-placement and scroll-hint checks) and
pytest still runs 141; all pass. At 0.5.0, `npm test` runs 477 tests in 16 files and
`python3 -m pytest -q` runs 321; all pass. At 0.5.1, `npm test` runs 486 tests in 17 files (the new
`test/graphtools.test.mjs` holds the graph filter's rules and the saved image's sizes, file name, footer
and caption) and pytest still runs 321; all pass. Some test comments and section headers name the
internal review round or audit item a test came from (for example "fix round 040d", "the 040h
review's F3", "040g audit A3"); those reviews are not part of this repository, and each test's
name and comments say what it checks.

| Path | What it is |
|---|---|
| `src/engine/` | JavaScript port of the Python engine: parse, sessionise, aggregate, profiles, fingerprint, hashing embedder, detect, tune, triage (`analyst.js`). `tests/test_js_parity.py` in the repository root keeps it identical to Python. 0.5.0 adds `intel.js` (threat-intel matching, the common rule, the range guard), `intel_table.js` (the built-in CISA table, encoded), `campaigns.js` (campaign links and history) and `generated/` (the catalogue's byte copy and the compiled CISA table). |
| `src/vdb/` | The vector database. `sparse.js` holds the CSR store, inverted index, exact cosine search with filters, upsert, soft delete, compact and leave-one-out stats. `storage.js` is the IndexedDB/memory backend. `db.js` handles collections and generation-based chunked saves. |
| `src/splunk/` | `spl.js` generates the SPL from the engine config. `rest.js` is the REST v2 job client. `rows.js` turns json_cols rows into SessionAggs. `intel_spl.js` (0.5.0) builds the contacts search. |
| `src/worker/` | `host.js` (EngineHost: every operation the UI calls), `graph.js` (graph data plus ForceAtlas2), `project.js` (PCA, and UMAP seeded with exact kNN from the vector DB), `formats.js` (.fpvdb bundles, .npy, sessions JSON), `entry.js` (worker shell), `threats.js` (0.5.0: the *Threat IPs* rollup, tiles, series and tables). |
| `src/ui/` | Preact UI: `main.jsx` entry, `app.jsx` shell, `charts.jsx` (ECharts builders), `presshold.js` (holds an answer back while a press is under way; tested in `test/presshold.test.mjs`), `busy.js` (one long engine operation at a time: the engine's quick calls, and what the page says while one runs; `app.jsx` knows each long call while the engine runs it, runOp's and those made outside it, refuses another asked for meanwhile, and the Network graph and Embedding map wait with `components.jsx` useViewOp; once the engine says a Splunk search, a baseline build or detection has reached its last step, which Cancel does not stop (`host.js` lastStep: the sessions' assembly, the saves), the progress box shows "Finishing: too late to cancel" in place of Cancel, and a Cancel pressed too late is answered), `views/*`. |
| `fortiprint/` | The Splunk app: config, views and nav, the `fortiprint_traffic` and `fortiprint_dm_filter` macros, and the built bundles. |
| `package.mjs` | Packages `fortiprint/` as `dist/fortiprint-<version>.spl`. It checks that `[install] build` follows the version (major × 10000 + minor × 100 + patch), so every release changes Splunk Web's static-file cache key. Every entry is dated by `SOURCE_DATE_EPOCH`, else by the last commit that touched `fortiprint/`; without `SOURCE_DATE_EPOCH` it refuses a `fortiprint/` with uncommitted changes, and it prints the time it used. |
| `tools/parity_dump.mjs` | Runs the JavaScript engine on test inputs and writes its outputs for the Python tests that compare the two engines (`tests/test_js_parity.py`, `test_projection.py`, `test_campaigns.py`). 0.5.0 adds `--patterns` (the worker's run on the demo day and a generated day), `--intel` (a run's threat intel), and `--campaigns` and `--history` (the campaign vectors; DESIGN.md section 7). |
| `tools/check_package.mjs` | `npm run check`: heuristic, AppInspect-style checks of the packaged `.spl` (layout, permissions, `app.conf` and `default.meta` rules, XML, icons, risky JavaScript patterns). It does not replace AppInspect, which has not been run on this package. |
| `tools/ui_dot_check.cjs` | `npm run check:ui [pages folder]`: the Settings tab's "unsaved changes" dot as headless Chromium draws it, which the rendered tests cannot see (they read the style sheet's rules, not paint). It builds nothing: it serves the built page (default `fortiprint/appserver/static/pages`, after `npm run build`) on 127.0.0.1, edits *Minimum flows* without saving, opens *Overview*, and checks in the light and dark themes at 1480 and 760 px that the dot has a box, sits beside the word, is what the browser finds at its centre, has at least 20 pixels and its centre pixel in the theme's accent colour, and that the tab's accessible name is "Settings (unsaved changes)" ("Settings" with nothing edited). Exit 0 when all pass, 1 when one fails, 2 when it cannot run; `--json <file>` and `--shots <folder>` keep the results and screenshots. It needs Playwright and its Chromium (`npm i -g playwright && npx playwright install chromium`), so it is not part of `npm test`, which needs node only; run it after changing the tab bar's styles or markup. |
| `test/_watchdog.mjs` | Used by `test/forms.test.mjs`, whose tests each have a time limit, and tested in `test/watchdog.test.mjs`; it also registers the hooks that name each test to it. node:test's own timer does not keep the event loop alive, so a test that awaits a promise that never settles, with nothing else pending, would be cancelled together with every test after it, none failing by name: while a test or the file's before hooks run, the watchdog's heartbeat keeps the loop alive, so the limit fires, the test fails by name ("test timed out after 30000ms") and the next one runs. A test stuck in a loop of promises never lets a timer run, so neither its limit nor the file's end can stop it. A worker thread watches the file's heartbeat; after 10 s without one it names the test and, through the inspector, unmounts the pages the test rendered (`test/_dom.mjs` closePages), which ends a page's loop and fails the test; if the file still does not answer, or runs on 30 s after its last test, it ends the file's process. A hang therefore usually fails the named tests in about 75 s; sometimes the watchdog ends the file instead, naming the stuck test on stderr. Either way no process is left behind. |
| `licenses/` | `<name>.LICENSE.txt`: upstream licence texts for bundled packages whose npm package ships none (sigma). `<name>.NOTICE.txt`: attributions only the upstream sources carry (umap-js's Apache-2.0 and BSD-3-Clause headers). `build.mjs` adds them, every package NOTICE file and every licence comment esbuild finds in the bundled code to `THIRD-PARTY-NOTICES.txt`. |

The build writes three files and the notices:

| File | Format | Why |
|---|---|---|
| `fortiprint/appserver/static/pages/fortiprint.js` | Classic IIFE script | `pages/splunk_ui_app.html` loads `pages/<view>.js` as a classic script. |
| `.../pages/engine.host.mjs` | ES module | The engine. Splunk Web prepends an i18n preamble to static `.js` files but serves `.mjs` files untouched, so the engine and worker ship as `.mjs`. |
| `.../pages/engine.worker.mjs` | Module-worker shell | Imports `engine.host.mjs` as a sibling module. If a module worker cannot start, the page imports `engine.host.mjs` and runs the engine on the page thread. |
| `fortiprint/THIRD-PARTY-NOTICES.txt` | Text | Generated from the packages that actually end up in the bundles. |

**Releasing.** The package is dated by the last commit that touched `fortiprint/`, so the same
files give the same bytes only with the same date. Run `npm run build` and commit the release,
built page files included. Then run `npm run package` (it builds again, and refuses if that
leaves `fortiprint/` different from the commit) and `npm run check`, and commit
`dist/fortiprint-<version>.spl` and its `.sha256` in a second commit that changes nothing in
`fortiprint/`. `npm run package` at either commit then gives the same bytes. To rebuild a
published package, check out its release commit and run `npm run package`; the output names
the date it used (`SOURCE_DATE_EPOCH=<n>`). The 0.3.0 package was dated by an earlier commit:
at its release commit, `SOURCE_DATE_EPOCH=1797627981 node package.mjs` gives its bytes. A test
package from a checkout with uncommitted changes needs `SOURCE_DATE_EPOCH` set.

**Splunk caches static files** server-side under `/static/@<hash>.<n>:<build>/`, where `<n>`
goes up with each visit to `/<locale>/_bump` and `<build>` is `app.conf`'s `[install] build`.
After rebuilding against a running Splunk, bump the cache by visiting `/<locale>/_bump` or
restart Splunk Web.

## Choices and the options considered

These choices come from a research pass in December 2026. Packages were inspected from their
npm tarballs without running their install scripts, and benchmarked in V8. Every claim was then
checked by an independent verifier. The key constraint was that everything must run in the
browser, served from the app's own static folder, with no CDN and no server process. It also
has to work on Splunk Enterprise's default plain-HTTP Splunk Web.

### Vector database: an in-house sparse exact store

fortiprint vectors are signed feature hashes, with about 40 non-zeros out of 2048 dimensions on
the demo data. For vectors like that, an inverted index gives **exact** cosine search in
milliseconds. One detect query (top-3 overall plus top-1 within the same source IP) was measured at
100,000 vectors derived from the demo baseline, in Node 22 on a 4-vCPU VM:

* p50 5.3 ms, p95 7.0 ms.
* About 100 MiB of memory, against 781 MiB for dense float32.

Exactness matters here. An approximate index that misses the true nearest neighbour creates a
false OUTLIER. The store holds:

* CSR rows (`Uint16` columns, `Float32` values)
* columnar metadata (entity id, start time, flags)
* a lazily built inverted index

It persists as generation-switched chunks of at most 8 MiB in IndexedDB, plus a portable `.fpvdb`
bundle. It needs no WASM, no `import.meta.url`, no CDN and no OPFS, so it bundles cleanly and
works on HTTP. (OPFS requires a secure context.)

| Option | Verdict |
|---|---|
| **Own sparse exact store** (chosen) | Exact, which gives parity with the Python/numpy results; fast; small; no WASM; works on HTTP. |
| EdgeVec 0.9.0 (Rust/WASM, Flat + HNSW, sparse, filters) | Best third-party fit, but it has had no release since 2026-02. In npm 0.9.0, save/load round-trips are reported broken and HNSW with cosine returns the least similar results first. Both are fixed only on unreleased main, so only the Flat index can be trusted. |
| PGlite 0.6.3 + pgvector 0.8.7 | The most robust and best maintained, with SQL filters and `sparsevec`. It is heavy (about 16.5 MB raw, 5.5 MB gzipped) and its WASM heap is capped at 2 GiB. |
| hnswlib-wasm | Solid core (HNSW with a filter callback), but ANN only, a 2 GiB heap cap, and no release since 2023. |
| Orama | Pure JS, but serialises vectors poorly and is only usable up to about 20k vectors. |
| sqlite-vec WASM | Published only as a demo package, and its OPFS persistence needs HTTPS. |
| DuckDB-WASM + vss | About 36 MB, loads extensions from a CDN, and its index persistence is experimental. |
| Voy, EntityDB, TinkerBird, client-vector-search, MeMemo | Stale, slow, or missing scores or filters. |
| LanceDB, USearch (npm), FAISS | No browser build. |
| RxDB vector plugin | Its IndexedDB and OPFS storages are paid. |
| @sqliteai sqlite-vector | Elastic License 2.0. |
| ferrovec and other OPFS-only stores | Need HTTPS. |

Revisit HNSW only if baselines grow well beyond 200k sessions, or if vectors become dense.

### Hosting inside Splunk: a full-page view on the built-in template

| Option | Verdict |
|---|---|
| **Page view using `pages/splunk_ui_app.html`** (chosen, 10.4+) | Splunk's first-party template loads `/config` and our page script. The page gets workers, IndexedDB and the REST proxy, and no Splunk chrome gets in the way. |
| **Simple XML `version="1.1"` with a JS extension** (fallback, shipped as *FortiPrint (classic)*) | Works on older versions. It mounts the same bundle into an HTML panel. |
| Legacy Mako page template | Only for Enterprise ≤ 10.3. |
| Dashboard Studio custom visualization framework | Runs in a sandboxed iframe with no search API, and IndexedDB and worker support there are undocumented. |
| Raw static HTML page | Has no `/config`, no CSRF integration and no navigation. |
| Legacy custom visualization API | A single-panel API, not suitable for an application. |

### Network graph: sigma.js 4 + graphology

| Option | Verdict |
|---|---|
| **sigma 4.1 + graphology 0.26** (chosen) | WebGL2 handles tens of thousands of nodes. Its SDF node shapes let OUTLIER and CLUSTER differ in shape as well as colour. ForceAtlas2 and noverlap layouts run in the worker. |
| Cytoscape.js 3.35 (+ fcose) | Strong fallback with richer styling. It is Canvas-based, so it becomes slow beyond a few thousand elements. |
| cosmos.gl | GPU force layout, but has few graph-analysis features. |
| AntV G6 5 | Capable, but @antv/g6 5.2.1 and 5.3.1 (May 2026) were malicious releases from an npm worm, since removed. Usable only with exact pins and lockfile integrity hashes. |
| vis-network, force-graph, D3 force, the ECharts graph series | Fine for small graphs, but slower or more DIY at the scale of a few thousand nodes. |
| Splunk `NetworkGraph` / Splunkbase graph apps | Need SPL-shaped data. They cannot show vector-database neighbours. |
| KeyLines, ReGraph, yFiles, Ogma | Commercial licences. |

The always-shown labels (OUTLIER, CLUSTER and source IP nodes) are placed in the page, not in the worker's layout:
`src/ui/graphlabels.js` gives each, most important first (OUTLIER and CLUSTER, then source IPs), the side of its node
(sigma's `labelPosition`: right, left, below or above) that overlaps the fewest other labels, then covers the fewest
nodes, stays inside the graph's box, and crosses the fewest edges, measured with sigma's own label boxes for the view
as drawn, again once the camera keeps still for 200 ms. A label overlaps another only where every side does (8 pairs in
the demo's *All source IPs* view, none in its default view). It tests each side only against the items in the 32 px grid
cells under it and skips labels out of view; past `PLACE_BUDGET` (10^6 cell entries looked at: 30 to 60 ms in headless
Chromium on the test machine, up to about 95 ms on a first run) the labels not yet reached, the least important, stay on
the right. A label's text is in its node's layer (`labelDepth` "nodes", over the nodes drawn before it) and its
background is a backdrop around the label alone (`backdropArea` "label"), which sigma draws in that layer before the
nodes: it hides no node, and no node is drawn over the text. `npm run check:layout` measures both graph scopes in
Chromium.

The filter (0.5.1, `src/ui/graphfilter.js`) works on the graph the worker laid out, in the page: it gives the nodes and
edges to show, and the view sets sigma's `isHidden` state on the others (nodes and edges have a `visibility` style), so the
layout, the camera and the colours stay and nothing is laid out again; the labels are placed again among the nodes shown,
and the listed-node rings skip hidden nodes. A session is shown when its kind is ticked and, with a connection filter set,
one of its flow edges passes (peer kind, listed, flows, service); a peer when a shown session reached it; a source IP
when one of its sessions is shown; a `similar` edge when both its sessions are.

Save image (0.5.1, `src/ui/graphexport.js`) draws the graph again at the width asked (1920, 3840 or 7680 px) rather than
scaling the screen's canvas: it makes a second sigma renderer in an off-screen box of the same CSS size while
`window.devicePixelRatio` reads as width / box width (sigma reads its pixel ratio, and sizes its label atlas, when it is
made), copies the camera and the filter's states, renders once, and copies the WebGL canvas into a 2D canvas in the same
task (the context has no `preserveDrawingBuffer`). It then draws the listed-node rings and a footer (the key, and a caption
with the scope, the counts shown, the filter and the times in UTC), restores `devicePixelRatio` and ends the second
renderer. The width is cut to the GPU's largest drawing (the least of `MAX_VIEWPORT_DIMS`, `MAX_RENDERBUFFER_SIZE` and
`MAX_TEXTURE_SIZE`), and the page says so. `npm run check:layout` (item 12) saves an image at 3840 px and a filtered one at
1920 px in Chromium and checks their size and drawn pixels.

### Charts and embedding map: ECharts 6.1, own PCA and umap-js

| Option | Verdict |
|---|---|
| **Apache ECharts 6.1** (chosen, tree-shaken) | One library covers histograms with threshold lines, a timeline scatter, a heatmap, ranked bars, and a large-mode scatter with box and lasso selection. It is Apache-2.0, never calls `eval` and works offline. |
| Chart.js 4.6 | A lighter fallback, but needs plugins for heatmaps and annotations. |
| Vega-Lite / Vega | Declarative charts. Without `ast: true` (the expression interpreter) it compiles expressions with `Function()`. |
| uPlot, Observable Plot, Plotly | uPlot only does time series. Observable Plot renders SVG, which slows down at large point counts. Plotly is about 1.5 MB gzipped and its WebGL traces need `unsafe-eval`. |
| ApexCharts, Highcharts | Licence terms: ApexCharts 5.x is no longer MIT and restricts larger organisations; Highcharts is commercial. |
| **Own sparse PCA** (chosen) | Power iteration directly on the sparse rows. It is deterministic and instant. |
| **umap-js 1.4** (chosen) | `setPrecomputedKNN` is seeded with **exact** k-nearest neighbours from the vector database, so no approximate kNN graph is involved. |
| Embedding Atlas (WASM/GPU UMAP) | An optional accelerator; not needed at this scale. |
| t-SNE | Slow, and its maps are unstable between runs. |
| druidjs | LGPL licence. |

### Embeddings: keep the hashing embedder

The signed feature-hashing embedder is deterministic and byte-identical with the Python tool,
which keeps parity tests possible. It also needs no model download. transformers.js sentence
models were considered and rejected for now:

* They cost 10–90 MB of weights and an ONNX/WASM runtime.
* They give no parity with the Python tool.
* They add nothing for a vocabulary made of IPs, ports and signal tokens.

### Getting the data out of Splunk: edge aggregates

Sending raw flows to the browser does not scale. Splunk Web pages REST results at 50,000 rows,
and baseline weeks run to millions of events. The SPL therefore does the sessionising
(`streamstats` and `eventstats`) and the per-edge aggregation (`stats`). It returns one row per
(session, peer, service). Each row carries:

* the session fields: start, end, flow count, truncation and burst
* the edge fields: flows, blocked, bytes, first and last seen, inter-arrival mean and coefficient
  of variation

`rows.js` rebuilds the `SessionAgg` objects that the local log parser produces. Checked in Splunk
with 0.4.0 on the demo data, the SPL rows and `fortiprint export` gave the same 90 live and 825
baseline sessions with the same flows, identical within Splunk's microsecond rounding: Splunk
rounds times to 6 decimals and the Python parser keeps the float of `eventtime`, so times differ
by at most 7.15e-07 s and the inter-arrival statistics in their last digits
(`stress/results/demo_splunk_parity_040d.json`). An exact `stress/compare_aggs.mjs` therefore
reports nearly every session as differing; compare with a time tolerance.

### Reading the CIM data model (settings.source)

Settings → Data source chooses where the flows come from (`spl.js`, `sourceOf`):

* **Raw events** (`raw`, the default): the base search, the `fortiprint_traffic` macro. This is
  the reference reader.
* **CIM data model: events** (`datamodel`):
  `| datamodel Network_Traffic All_Traffic strict_fields=false search | search <filter>`. These
  are the same raw events, chosen by the model's tags and indexes, with every field kept, and
  the rest of the pipeline is the raw one. On the demo data its output was byte-identical to
  raw events.
* **CIM data model: accelerated summaries** (`tstats`): `| tstats` over the model, split by
  device, session id, source and destination address, destination port, transport and second
  (the source port is not a model key). The summaries hold only the model's fields (no
  `logid` and no `vendor_action`). The SPL therefore merges every row of one FortiOS session
  (same device, session id and tuple, same UTC day) into one flow at its latest time and sums
  `bytes_out`/`bytes_in`. Rows without a session id are expanded back to one flow per log
  line. What still differs from raw events:
  * `blocked` is the data model's action, which covers policy denies and UTM blocks but not
    `ip-conn` (no reply), so blocked shares differ from raw events;
  * flows are timed by `_time` (whole seconds), not `eventtime`, so the skew probe is skipped;
  * byte totals are right only where FortiOS logs per-interval deltas (`sentdelta`); cumulative
    counters are over-counted;
  * each slice's job reads more on each side, an hour or a sixth of the slice, whichever is less
    (`marginOf`, never past the UTC day), and cuts back to the slice. A session that crosses a
    slice edge is therefore merged whole unless it lasts longer than that margin. The margin is
    capped so that short (high-volume) slices do not multiply what each job reads: replaying
    the measured stress-day profile, a 10M-event day under a 100 MB quota takes 118 jobs that
    read 2.1 times the events (raw events: 116 jobs, 1.7 times);
  * with *Accelerated summaries only*, the loader first compares two counts for the look-back
    before the range (`lookFrom`: `idle_gap`, or up to `window` + 2 × `idle_gap` when the range
    starts near a multiple of the session cap): from the summaries and from everything
    (`summaryCoverage`). If that time is not summarized, source IPs already active then look
    like new sessions at the range's start (350 false sessions against 3,431 on a test day), so
    it warns.

The filter (the `fortiprint_dm_filter` macro) selects the FortiGate events. It must be one line,
must not set `earliest` or `latest`, and for `tstats` should use only fields the summaries hold:
`index`, `sourcetype`, `source`, `host`, or the model's own fields with their prefix. Other
fields match nothing on summarized data but still match where `tstats` falls back to raw events.
`dmFilterWarnings` flags them. A baseline records which readers built it
(`baseline_info.readers`). Appending, detecting and learning warn when the data came from the
other reader, and the warning is kept with the run.

These sources were tested on Splunk 10.6 with a test-only stand-in for CIM's `Network_Traffic`
model and the add-on's field mappings, accelerated over the demo index and one stress day. On the
demo data, `tstats` flagged the same 6 planted source IPs with the same scores as raw events. It
is **not faster**: the demo baseline took 16–20 s against 10.5–12.7 s for raw events (both
measured with 0.3.0, before the session cap and the five-part triage). FortiPrint
needs one row per connection, which the summaries cannot shorten, and those rows still go through
the same search-head sort and `streamstats`. Section 7 of
[stress/README.md](stress/README.md#7-reading-through-the-cim-network_traffic-data-model) has the
stress-day numbers and the earlier offline study of what the model changes.

Neither data-model source was run in Splunk with 0.4.0: the test stand-in for the model was
removed before 0.4.0 was measured. The 0.4.0 session lines are the same text for every source;
they were checked in Splunk on raw events, and against a model of the SPL commands' semantics
(1,620 flow sets, 772,420 rows, 0 differences).

### Searching only some source IPs (sourceIps)

Each *Search Splunk* panel takes an optional list of source IPs and CIDR ranges (`parseHosts`:
IPv4 or IPv6, at most 100, normalised and validated, so an entry is always safe in SPL). The
list replaces `cfg.sources` for that load and is cut exactly with `cidrmatch` on `src`. Every
per-session value in the SPL is computed `by src`, and `detect()` compares each session with the
baseline only (nearest neighbours, own history, profiles), so the listed source IPs' sessions
and scores do not depend on which other source IPs were loaded. The exceptions are CLUSTER, the one step
that compares live sessions with each other, and slice boundaries: a filtered load reads fewer
events, so `sliceRange` cuts it into fewer slices. `truncated` (flows after the window, shown in
the session's details but not part of the fingerprint vector) is counted only up to the end of
a slice's search; a session that may go on past it gets `truncated_open` (from the SPL's
`s_last`, the session's last flow, and with the session cap `s_act`, the start of its activity,
which tells where the cap ends it), which rates its evidence quality limited. And `tstats`
merges a FortiOS session only within a job's range plus its margin.

Splunk must be told about the list early to read less (`hostPushdown`):

* The edge SPL's burst `appendpipe` turns Splunk's search optimizer off for the whole search,
  so a later `| search srcip=…` is never merged into the index scan: on the stress day a
  one-source-IP job still read all 5,443,667 events (measured with 0.3.0). The raw source therefore puts
  `(srcip=V OR src_ip=V …)` first in the first search command, before the base search's own
  terms (a top-level `OR` there stays intact: implicit AND binds loosest).
* Terms there are tested on the fields as the events are read, before any pipe of the base
  search runs. A base search such as `index=fw | rename src AS srcip` would then lose every
  listed source IP's events (a reviewer's check kept 0 of 3,336). So the raw source narrows only
  when the base search is one `search` command once its macros are expanded: each filtered
  load asks Splunk's parser (`search/parser` with `parse_only`, which starts no job;
  `SplunkClient.isOneSearch`, `EngineHost.baseOneSearch`). With pipes, or when the parser
  cannot be asked, the load is not narrowed and says why.
* The search command matches CIDR ranges itself; its index scan looks for the tokens of the
  address parts a range fixes (octets, or hex groups), so it reads a superset: on the stress day
  `10.20.0.0/20` and `/16` read the same 2.4 million events. The scan looks up an IPv6
  address's last 32 bits as hex groups, so `srcip=::ffff:192.0.2.7/128` found none of 3 events
  logged in dotted form (1 of 3 inside an OR list), and a NAT64 or ISATAP address logged with a
  dotted IPv4 tail would be missed the same way. IPv6 entries are therefore pushed as ranges of
  at most /96, which matched the compressed, expanded and dotted spellings, and only when they
  hold no dotted part, start with a non-zero group and are /16 or longer. IPv4 ranges wider
  than /8 are not pushed. One entry that cannot be pushed leaves the whole list unnarrowed, as
  leaving it out would drop its events, unless a pushed value's range covers it
  (`64:ff9b::192.0.2.7` inside `64:ff9b::/96`). A value whose range another value covers is left out
  (`fc00::1` and `fc00::2` give one `fc00::1/96` term; `10.1.2.3` is dropped next to
  `10.1.2.0/24`): it would only repeat a term, and the exact `cidrmatch` decides afterwards.
* The drill-down search (`buildRawEventsSpl`) has no `appendpipe`, so it filters after the
  whole base search, which is safe with pipes and still merged into a one-command base search
  by the optimizer.
* The `datamodel` source cannot be narrowed: its filter on `All_Traffic.src` would need the
  same optimizer to reach the model's base search.
* `tstats` narrows in its own `where`. CIDR matching on accelerated summaries is reported to be
  unreliable across Splunk versions, so ranges become whole-octet wildcard prefixes
  (`10.1.0.0/20` → `All_Traffic.src=10.1.*`); IPv6 entries and ranges wider than /8 are not
  narrowed.

`hostPushdownNote` explains a search that cannot be narrowed, naming the entries at fault (and
giving the hex spellings of IPv6 entries written with a dotted IPv4 part, when those would let
the whole list be narrowed); the
page shows it under the field (with the engine's answer for the base search, kept for a minute
and asked again when the page's window or tab regains focus; an answer arriving while the
primary button or a finger is down anywhere on the page, or between a finger lifting and its
click (at most 700 ms), waits until the click has landed, since it can move the buttons;
`src/ui/presshold.js`), and the
load logs it as a
warning. The list is kept on the dataset (`source.sourceIps`), the baseline
(`baseline_info.sourceIps`: the union when every appended part was filtered, dropped as soon as
one was not) and the run. Detection warns when the baseline was filtered, because peer rarity
counts baseline source IPs.

Measured with 0.3.0 on Splunk 10.6 against full loads (`stress/spl_bench.mjs --sliced
--source-ips`): on the demo day, two entries (one source IP and a /30) gave the same 13 sessions
and 272 edge rows from all three sources, and the engine gave the same anomalies as the full
run, CLUSTER included. On the stress day (5.4 million events; the sliced full load read 5.8
million in 127 s), raw events: one source IP in 4.2 s (148,519 events read, 2 sessions), a /24 in 16.2 s (1.7 million
events, 444 sessions); `tstats`: 5.9 s and 16.9 s; the `datamodel` command: 62 s for one source IP.
Edges, flow counts and bursts were identical to the full load from the same source. `truncated`
differed on 36 of the raw /24's sessions and 135 of the `tstats` /24's, all higher (more
complete) in the filtered load: up to 2.6 times.

Measured with 0.4.0 in Splunk Web on the same stress day, raw events only
(`stress/results/single_ip_040b.json`, on a day the machine ran 1.2–1.5 times slower): one
source IP loaded in 3.65–5.16 s over 7 loads (149,072 events read, 2 slices); 10.20.3.0/24 in
12.1 s (540,345 events) and 10.20.1.0/24 in 20.4 s (1,705,833 events); the full load in 175.7 s
(5,805,922 events read; `spl_bench.mjs` took 159.2 s for it the same day). The 917 listed
sessions compared had the same flows, nearest-neighbour similarities and scores as in the full
load (largest difference 0), except that each /24 lost one anomaly that was only a CLUSTER (3
anomalies to 2, and 5 to 4), its other members being outside the list. `truncated` was higher
in the filtered load for 35 of 459 and 36 of 444 sessions, and `truncated_open` was set on 5
and 2 of them against 66 and 59 in the full load. A user with only the `user` role got the
same 2 slices for the one-source-IP load in about the same time (3.66–3.68 s). A list of 36
single addresses read 84% as many events as the full live-day load (4,865,016 against
5,805,922) and 82% as many as the full 5-day baseline load (23,676,008 against 28,879,709).

## Limitations

* **Scale.** The app was stress-tested with 5.4 million events a day from 2,500 hosts: a 5-day
  baseline of 27 million events plus a live day. The measurements, the method and how to rerun
  them are in [stress/README.md](stress/README.md). The figures below were measured with 0.4.0
  unless marked 0.3.0 or computed. The Splunk timings, disk and quota figures come from an
  earlier 0.4.0 build; the released search returns the same rows in about the same time, with
  an exact memory peak 20–39% lower (about the same, about 100 MiB, for jobs limited to a few
  source IPs: one address and a /24). A MiB is 1,048,576 bytes. Splunk's memory samples are in
  MB as Splunk reports them, and the engine's heap figures in GB mean 1,000 MiB.
  On the generator's data the session cap adds about 12% more sessions for each day after the
  first (+410 and +408 sessions a day, about one per always-on source IP): one job over 1, 2 and
  3 days returned +0, +5.72% and +7.80% sessions, and the 5-day baseline +9.4%. Near midnight
  UTC it also lengthens slice look-backs. In short:
  * **The Splunk search sets the pace.** It cost 18.0–20.5 µs per event on one search-head
    core in one-job runs, so a 5.4M-event day takes about 2 minutes. Extrapolated, a 50M-event
    day would take about 17 minutes as one job, or 23–30 minutes once slicing overlap (below)
    is added. With the cap, run time was about 4–19% longer than without it in same-session
    runs (one interleaved one-job pair was 10% faster), on a test machine whose load varied.
    Search-head memory, sampled about every 10 seconds (a lower bound), was
    1.0–1.35 GB for jobs up to 16M events and 1.6 GB at 32.7M with 0.3.0. Measured exactly
    with 0.4.0 (the search process's own peak), it peaked at 1,311–1,466 MiB on 5.4–5.5M-event
    days, where the samples read 871–1,078 MB. With the cap off, the same day peaked at
    1,427–1,429 MiB against 1,464–1,466 MiB. In time-sliced loads the largest job peaked at
    1,397 MiB (live day) and 1,445 MiB (5-day baseline) as admin, and at 1,263 MiB as a `user`-role
    account (`stress/results/spl_memory_040d.json`).
    `stress/spl_bench.mjs` reports the largest `_introspection` sample of the job (about one
    every 10 s): a sampled lower bound, null when no sample was indexed yet, and always null
    for a user who cannot read `_introspection`. For an exact peak, read `VmHWM` from
    `/proc/<pid>/status` of the job's search process while it runs (every 50 ms in
    `spl_memory_040d.json`), after writing 5 to `/proc/<pid>/clear_refs` while that pre-forked
    process is idle, so that the high-water mark is the job's own.
    Several hundred million events a day need precomputed edge rows; see
    [stress/README.md section 6](stress/README.md#6-hundreds-of-millions-of-events) (0.3.0
    extrapolations).
  * **Long ranges are time-sliced.** Each slice runs as its own search job, sized to
    *Settings → Events per Splunk search job* (default 4 million).
  * **The search disk quota limits slice size.** Slices are capped by the user's role quota
    (`srchDiskQuota`): each job aims at half the quota, at `DISK_MB_PER_M_EVENTS` = 45 MB of
    peak dispatch disk per million events (`src/worker/host.js`). The constant stays 45. With
    0.4.0, one-job runs peaked at 33.4–46.4 MB per million events, and sliced jobs of 500,000
    events or more at up to 46.8 (some as low as 16.9); all are lower bounds, because splunkd
    refreshes a job's disk use only about every 10 s. A slice that Splunk still cuts short is
    retried smaller, never read as partial data. Each slice also searches 45 extra minutes (30
    before, 15 after), so short slices cost more. With the session cap, a slice that contains
    midnight UTC or starts within the idle gap after it reads up to 75 minutes before it
    (`lookFrom`), so the cap's splits match one search; test loads read 30 to 74 minutes. Slices
    are sized with that look-back, and a slice whose end falls less than the idle gap after
    midnight is ended on midnight, if that leaves it at least 15 minutes. As a `user`-role
    account (100 MB), a 2-day load of 10.9M events ran as 29 jobs that scanned 15.8M events
    (1.45×), completed, and peaked at no less than 69.7 MB of dispatch disk in one job; it took
    471.6 s with the cap and 437.0 s without it, in the same session. One job over the same range was finalized at 7.2–7.8M events.
    Computed, not measured: near midnight UTC the 100 MB quota allows about 411 events/s (raw)
    or 390 (tstats), against 617 and 570 elsewhere, and the required quota is about 0.25 MB
    per event per second at midnight UTC. In Splunk this was checked only at about 40 events/s
    around midnight, where no slice was finalized and the slices matched one search. Simulated
    with the 0.4.0 planner and the cap, the default 100 MB `user` role keeps loading complete
    up to about 30M events a day, but it scans 1.49× the events at 5.4M a day, 2.04× at 20M and
    3.97× at 30M. Beyond that, some 15-minute slices cannot fit; they are accepted with
    Splunk's warning, which the app shows.
  * **Sizing for high volumes:** set *Events per Splunk search job* to about a quarter of a
    day's events, and give the analysts' role about 90 MB of quota per million of it. That is
    about 225 MB per 10M events a day, and it keeps slices at about 2 hours (1.36× scanned,
    simulated).
  * **The browser side is fast.** On the 5-day baseline (18,856 sessions, 257,100 edge rows),
    the engine builds the baseline in 4.2–4.3 s, tunes in 2.9–3.3 s and scores the live day
    (3,770 sessions) in 2.3–2.4 s in Node. In Splunk Web, build and save took 5.2 s, auto-tune
    5.0 s and detect and save 4.1 s; IndexedDB held 42 MiB after the build and 60 MiB after the
    run, and the exported bundle is 37.6 MiB (`engine_final_040b*.json`, `ui_bench_040b.json`,
    on a day the machine ran 1.2–1.5 times slower). Auto-tune samples the cap-boundary and the
    other sessions separately, so it makes up to three times as many comparisons: 1.4 s before
    that change and 3.1 s after it on the same day, with detection unchanged.
  * **20,000 hosts (engine only).** A 5-day baseline of 212,063 sessions builds in about 29 s,
    and the heap peaks at about 2.2 GB (2.4 GB with a second engine host for a bundle import);
    the bundle is 367.4 MiB. Detection compares every live session with every baseline session,
    so a 42,549-session day takes about 3 minutes (167–170 s; 225–228 s with the cap-boundary
    threshold, on a day the machine ran slower, when tune took 45.5–48.9 s); it runs in the
    background with a progress bar. Detect over a few hours at a time, or shorten the baseline,
    to keep runs short. The embedding map and the graph sample large sets.
  * **Beyond that,** narrow the macro to the networks you care about or shorten the baseline
    window.
* **Not in 0.5.0 or 0.5.1.** The Splunk lookup source (CSV, KV store) and the Enterprise Security
  `ip_intel` preset are planned for 0.5.2. The planned time-of-day token in the fingerprint
  was not done, nor the plan's later phases: new fields from the SPL (connection outcomes,
  duration, packets, device and VDOM scope, interfaces, NAT) and data beyond FortiGate traffic
  logs (IPS, identity, assets). Baselines, bundles and Python states from 0.3.0 must be rebuilt
  (fingerprint format 2). Signal texts shared with the Python tool still say *host*. A run
  loaded from files cut in different ways refuses *accept as normal* for all its sessions when
  any cut differs from the baseline's, as learning does.
* **Edge-heavy sessions.** A wide scan produces one row per peer and service. Very large sweeps
  inflate the result set, although their structure signals stay exact.
* **Per browser.** The baseline lives in one browser profile. There is no shared server copy;
  use bundles to share a baseline.
* **Same assumptions as fortiprint.** Visibility is limited to traffic the FortiGate logs, and
  the source IP stands in for identity. See [DESIGN.md](../DESIGN.md#6-deployment-notes-and-limitations).
